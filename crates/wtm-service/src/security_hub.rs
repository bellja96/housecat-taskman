//! 24/7 `LocalSystem` Security Hub inside `wtm-service`.
//!
//! Hosts Real-Time Anti-Virus (`RealtimeAvEngine`), Behavioral Threat Heuristics
//! (with automatic HIGH/CRITICAL process-tree suspension), the machine-wide
//! AES-256-GCM Quarantine Vault, and authoritative `SelfDefenseState` so
//! protection continues even when `housecat-taskman.exe` is closed or running
//! unelevated.
//!
//! Exposes a monotonic `revision` counter so IPC clients polling
//! `Request::SecurityIfChanged` receive lightweight `Response::Unchanged` frames
//! whenever no counters, events, holds, or settings have changed.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wtm_core::ProcessInfo;
use wtm_core::av::{SignatureStatus, SignatureUpdateProgress};
use wtm_core::heuristics::{
    HeuristicExceptions, HeuristicLog, HeuristicLogEntry, Severity, analyze_processes,
    collect_tree_pids_to_hold, resume_pids, suspend_pids, terminate_pids,
};
use wtm_core::quarantine::{Exclusions, QuarantineVault};
use wtm_core::realtime_av::{RealtimeAvEngine, RealtimeConfig};
use wtm_core::security::SecuritySettings;
use wtm_core::self_defense::SelfDefenseState;
use wtm_core::vault_guard::VaultGuardEngine;
use wtm_ipc::{
    HeuristicAction, SecurityAction, ServiceHeuristicHold, ServiceSecurityReport,
};

use crate::events::EventLog;

#[derive(Default)]
struct Inner {
    realtime: Option<RealtimeAvEngine>,
    vault_guard: Option<VaultGuardEngine>,
    saved_flags_before_pause: Option<(bool, bool, bool)>,
    paused_until: Option<Instant>,
    pending_holds: Vec<ServiceHeuristicHold>,
    allowed_once: HashSet<String>,
    notified_alerts: HashSet<String>,
    heuristic_exceptions: HeuristicExceptions,
    heuristic_log: HeuristicLog,
    last_stats_fingerprint: (u64, u64, u64, usize, u64, u64, usize, usize),
}

#[derive(Default)]
struct SigUpdateShared {
    busy: bool,
    progress: Option<SignatureUpdateProgress>,
    last_status: Option<SignatureStatus>,
    last_run_at: Option<Instant>,
    last_schedule_probe: Option<Instant>,
}

pub struct SecurityHub {
    active_in_service: bool,
    revision: Arc<AtomicU64>,
    inner: Mutex<Inner>,
    events: Mutex<Option<EventLog>>,
    sig_updater: Arc<Mutex<SigUpdateShared>>,
    needs_rule_reload: Arc<AtomicBool>,
}

impl std::fmt::Debug for SecurityHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityHub")
            .field("active_in_service", &self.active_in_service)
            .field("revision", &self.revision.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for SecurityHub {
    /// Passive default used by isolated unit-test `Shared::default()` instances
    /// so parallel engine tests never spawn duplicate file-system watchers or
    /// ETW process tracers unless `activate_live()` is called on the real service pipe.
    fn default() -> Self {
        Self {
            active_in_service: false,
            revision: Arc::new(AtomicU64::new(1)),
            inner: Mutex::new(Inner::default()),
            events: Mutex::new(None),
            sig_updater: Arc::new(Mutex::new(SigUpdateShared::default())),
            needs_rule_reload: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl SecurityHub {
    /// Enables 24/7 `LocalSystem` Real-Time AV, Infostealer Vault Guard, and
    /// Behavioral Heuristics when running as the production service (`\\.\pipe\HousecatTaskMan`).
    pub fn activate_live(&self, events: EventLog) {
        if let Ok(mut ev) = self.events.lock() {
            *ev = Some(events.clone());
        }
        let mut settings = SecuritySettings::load();
        // Always check third-party AV coexistence on every service start (including
        // immediately after an MSI update) so `clamd.exe` never spawns alongside
        // another resident AV unless the user explicitly overrode Low-Memory Mode.
        if !settings.low_memory_user_override {
            let coex = wtm_core::av_coexistence::detect_running();
            let want_low_mem = coex.has_third_party_av();
            if settings.low_memory_mode != want_low_mem {
                settings.low_memory_mode = want_low_mem;
                let _ = settings.save();
            }
        }
        let initial_cfg = RealtimeConfig::from(&settings);
        let rev = Arc::clone(&self.revision);
        let ev_log = events.clone();
        let engine = RealtimeAvEngine::start(initial_cfg, move |alert| {
            ev_log.alert(
                None,
                format!(
                    "{}: {} in {} ({})",
                    alert.kind, alert.threat_name, alert.path, alert.action
                ),
            );
            rev.fetch_add(1, Ordering::Release);
        });
        let rev_vg = Arc::clone(&self.revision);
        let ev_vg = events;
        let vg_engine = VaultGuardEngine::start(settings.vault_guard_enabled, move |hold| {
            ev_vg.alert(
                None,
                format!(
                    "Data Defence blocked {} (PID {}) accessing {} ({})",
                    hold.process_name, hold.pid, hold.vault_label, hold.target_file
                ),
            );
            rev_vg.fetch_add(1, Ordering::Release);
        });
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.heuristic_exceptions = HeuristicExceptions::load();
        guard.heuristic_log = HeuristicLog::load();
        guard.realtime = Some(engine);
        guard.vault_guard = Some(vg_engine);
        self.bump_revision();
    }

    pub fn stop(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.realtime = None;
        guard.vault_guard = None;
        self.bump_revision();
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    fn bump_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn log_info(&self, msg: String) {
        if let Ok(g) = self.events.lock()
            && let Some(ev) = g.as_ref()
        {
            ev.info(None, msg);
        }
    }

    fn log_alert(&self, msg: String) {
        if let Ok(g) = self.events.lock()
            && let Some(ev) = g.as_ref()
        {
            ev.alert(None, msg);
        }
    }

    /// Starts (or joins an already running) `LocalSystem` signature & YARA update
    /// inside `wtm-service` so unelevated and elevated clients share one
    /// canonical `%ProgramData%\HousecatTaskMan\signatures` store.
    pub fn start_signature_update(
        &self,
        requested_engine_enabled: bool,
    ) -> (
        bool,
        Option<SignatureUpdateProgress>,
        Option<SignatureStatus>,
    ) {
        let rt_engine_on = {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .realtime
                .as_ref()
                .map(|rt| rt.config().engine_enabled)
                .unwrap_or(false)
        };
        let engine_enabled = requested_engine_enabled || rt_engine_on;
        let total_steps =
            wtm_core::av::YARA_COMMUNITY_FEEDS.len() + 1 + if engine_enabled { 2 } else { 1 };

        let mut st = self
            .sig_updater
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if st.busy {
            return (true, st.progress.clone(), st.last_status.clone());
        }
        let initial_prog = SignatureUpdateProgress {
            stage: "Starting Housecat Security Updates…".into(),
            detail: "Connecting to Housecat security update servers…".into(),
            step: 0,
            total_steps,
            fraction: 0.03,
        };
        st.busy = true;
        st.last_run_at = Some(Instant::now());
        st.progress = Some(initial_prog.clone());
        let prev_status = st.last_status.clone();
        drop(st);

        let sig_arc = Arc::clone(&self.sig_updater);
        let reload_flag = Arc::clone(&self.needs_rule_reload);
        let rev_arc = Arc::clone(&self.revision);

        let _ = std::thread::Builder::new()
            .name("service-sig-updater".into())
            .spawn(move || {
                let sig_prog = Arc::clone(&sig_arc);
                let status =
                    wtm_core::av::update_signatures_with_progress(engine_enabled, move |p| {
                        let mut g = sig_prog.lock().unwrap_or_else(PoisonError::into_inner);
                        g.progress = Some(p);
                    });
                {
                    let mut g = sig_arc.lock().unwrap_or_else(PoisonError::into_inner);
                    g.busy = false;
                    g.progress = None;
                    g.last_run_at = Some(Instant::now());
                    g.last_status = Some(status);
                }
                reload_flag.store(true, Ordering::Release);
                rev_arc.fetch_add(1, Ordering::AcqRel);
            });

        (true, Some(initial_prog), prev_status)
    }

    pub fn poll_signature_update(
        &self,
    ) -> (
        bool,
        Option<SignatureUpdateProgress>,
        Option<SignatureStatus>,
    ) {
        if self.needs_rule_reload.swap(false, Ordering::AcqRel) {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rt) = &guard.realtime {
                rt.reload_rules();
            }
            self.bump_revision();
        }
        let st = self
            .sig_updater
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (st.busy, st.progress.clone(), st.last_status.clone())
    }

    /// Evaluates behavioral threat heuristics when new processes appear (or on
    /// periodic sweeps) and auto-resumes protection once a timed pause expires.
    pub fn on_tick(
        &self,
        live_mode: bool,
        run_process_heuristics: bool,
        processes: &[ProcessInfo],
        paths: &HashMap<(u32, i64), String>,
        cmdlines: &HashMap<(u32, i64), String>,
    ) {
        if self.needs_rule_reload.swap(false, Ordering::AcqRel) {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rt) = &guard.realtime {
                rt.reload_rules();
            }
            self.bump_revision();
        }
        if live_mode {
            let should_trigger = {
                let mut st = self
                    .sig_updater
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if st.busy
                    || st
                        .last_schedule_probe
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
                {
                    false
                } else {
                    st.last_schedule_probe = Some(Instant::now());
                    let hourly = Duration::from_secs(3600);
                    if let Some(last) = st.last_run_at {
                        last.elapsed() >= hourly
                            && SecuritySettings::load().auto_update_signatures_hourly
                    } else {
                        let settings = SecuritySettings::load();
                        if !settings.auto_update_signatures_hourly {
                            st.last_run_at = Some(Instant::now());
                            false
                        } else {
                            let cur = wtm_core::av::current_signature_status();
                            let latest = cur.yara_updated_at_unix.max(cur.engine_updated_at_unix);
                            let missing = cur.yara_community_count == 0
                                || (settings.clamav_enabled && cur.engine_db_files.is_empty());
                            let now_u = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs());
                            if !missing && latest > 0 && now_u.saturating_sub(latest) < 3600 {
                                let age = Duration::from_secs(now_u.saturating_sub(latest));
                                st.last_run_at = Some(
                                    Instant::now().checked_sub(age).unwrap_or_else(Instant::now),
                                );
                                false
                            } else {
                                true
                            }
                        }
                    }
                }
            };
            if should_trigger {
                let clam_on = SecuritySettings::load().clamav_enabled;
                let _ = self.start_signature_update(clam_on);
            }
        }
        let mut changed = false;
        let mut alerts_to_log = Vec::new();
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

            // 1. Auto-resume timed protection pause once expired.
            if let Some(until) = guard.paused_until
                && Instant::now() >= until
            {
                guard.paused_until = None;
                let (shield, exec, vg_on) = guard
                    .saved_flags_before_pause
                    .take()
                    .unwrap_or((true, true, true));
                if let Some(rt) = &guard.realtime {
                    let mut cfg = rt.config();
                    cfg.file_shield = shield;
                    cfg.execution_blocker = exec;
                    rt.update_config(cfg);
                }
                if let Some(vg) = &guard.vault_guard {
                    vg.set_enabled(vg_on);
                }
                let _ = SelfDefenseState::resume();
                changed = true;
            }

            // 2. Detect counter updates in RealtimeAvEngine & VaultGuardEngine so delta IPC wakes clients.
            if guard.realtime.is_some() || guard.vault_guard.is_some() {
                let st = guard
                    .realtime
                    .as_ref()
                    .map(RealtimeAvEngine::stats)
                    .unwrap_or_default();
                let vg = guard
                    .vault_guard
                    .as_ref()
                    .map(VaultGuardEngine::report)
                    .unwrap_or_default();
                let fp = (
                    st.files_scanned,
                    st.processes_inspected,
                    st.threats_blocked,
                    st.recent_events.len(),
                    vg.accesses_inspected,
                    vg.attacks_blocked,
                    vg.pending_holds.len(),
                    vg.recent_events.len(),
                );
                if fp != guard.last_stats_fingerprint {
                    guard.last_stats_fingerprint = fp;
                    changed = true;
                }
            }

            // 3. Prune any pending heuristic or vault holds whose suspended processes all exited.
            let live_pids: HashSet<u32> = if !guard.pending_holds.is_empty()
                || guard.vault_guard.is_some()
            {
                processes.iter().map(|p| p.pid).collect()
            } else {
                HashSet::new()
            };
            if !guard.pending_holds.is_empty() {
                let before = guard.pending_holds.len();
                guard
                    .pending_holds
                    .retain(|h| h.held_pids.iter().any(|pid| live_pids.contains(pid)));
                if guard.pending_holds.len() != before {
                    changed = true;
                }
            }
            if let Some(vg) = &guard.vault_guard
                && vg.prune_exited_holds(&live_pids)
            {
                changed = true;
            }

            // 4. Run 24/7 LocalSystem behavioral heuristics when live, unpaused, and due.
            if live_mode
                && run_process_heuristics
                && guard.realtime.is_some()
                && guard.paused_until.is_none()
            {
                let findings = analyze_processes(processes, paths, cmdlines);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());

                for f in findings {
                    if guard.heuristic_exceptions.is_excepted(&f) {
                        continue;
                    }
                    let key = format!("{}:{}", f.rule_id, f.pid);
                    if guard.allowed_once.contains(&key)
                        || !guard.notified_alerts.insert(key.clone())
                    {
                        continue;
                    }
                    let hold_id = format!("{now}-{}-{}", f.pid, f.rule_id);
                    let chain_text = f.execution_chain.join(" -> ");

                    if f.severity >= Severity::High {
                        let to_hold = collect_tree_pids_to_hold(processes, f.pid);
                        let held = suspend_pids(&to_hold);
                        // Never emit a spurious hold or "Paused" entry when the target is a
                        // protected OS system process that cannot and should not be suspended.
                        if held.is_empty()
                            && wtm_core::protection_reason(f.pid, &f.name).is_some()
                        {
                            continue;
                        }
                        guard.heuristic_log.record(HeuristicLogEntry {
                            id: hold_id.clone(),
                            detected_at_unix: now,
                            rule_id: f.rule_id.clone(),
                            category: f.category.clone(),
                            severity: f.severity,
                            pid: f.pid,
                            name: f.name.clone(),
                            path: f.path.clone(),
                            execution_chain: chain_text,
                            explanation: f.explanation.clone(),
                            held_pids: held.clone(),
                            status: if held.is_empty() {
                                "Detected (Process Exited)".into()
                            } else {
                                format!("Halted ({} PIDs suspended)", held.len())
                            },
                        });
                        if !held.is_empty() {
                            guard.pending_holds.push(ServiceHeuristicHold {
                                id: hold_id,
                                finding: f.clone(),
                                held_pids: held.clone(),
                            });
                            alerts_to_log.push(format!(
                                "Threat Halted ({}): {} (PID {}) — {}",
                                f.severity.label(),
                                f.name,
                                f.pid,
                                f.explanation
                            ));
                        }
                        changed = true;
                    }
                }
            }
        }

        for msg in alerts_to_log {
            self.log_alert(msg);
        }
        if changed {
            self.bump_revision();
        }
    }

    pub fn snapshot(&self) -> (u64, ServiceSecurityReport) {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let active = guard.realtime.is_some();
        let realtime = guard
            .realtime
            .as_ref()
            .map(RealtimeAvEngine::stats)
            .unwrap_or_default();
        let vault_guard = guard
            .vault_guard
            .as_ref()
            .map(VaultGuardEngine::report)
            .unwrap_or_default();
        let pending_holds = guard.pending_holds.clone();
        let paused_remaining_secs = guard
            .paused_until
            .map(|u| u.saturating_duration_since(Instant::now()).as_secs())
            .filter(|&s| s > 0);
        drop(guard);

        let self_defense = SelfDefenseState::load();
        let quarantine_items = QuarantineVault::open_default()
            .map(|v| v.list())
            .unwrap_or_default();
        let rev = self.revision();

        (
            rev,
            ServiceSecurityReport {
                active_in_service: active,
                realtime,
                vault_guard,
                self_defense,
                pending_holds,
                quarantine_items,
                paused_remaining_secs,
            },
        )
    }

    /// Applies an admin-authenticated `SecurityAction` inside `wtm-service`
    /// (`LocalSystem`), returning a human-readable confirmation or error.
    pub fn execute(&self, action: SecurityAction) -> Result<String, String> {
        let outcome = match action {
            SecurityAction::SetRealtimeConfig(cfg) => {
                {
                    let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(rt) = &guard.realtime {
                        rt.update_config(cfg.clone());
                    }
                }
                let mut settings = SecuritySettings::load();
                settings.realtime_file_shield = cfg.file_shield;
                settings.execution_blocker = cfg.execution_blocker;
                settings.auto_quarantine = cfg.auto_quarantine;
                settings.yara_enabled = cfg.yara_enabled;
                settings.clamav_enabled = cfg.engine_enabled;
                settings.low_memory_mode = cfg.low_memory_mode;
                settings.low_memory_user_override = cfg.low_memory_user_override;
                settings.extra_watched_paths = cfg.extra_watched_paths;
                let _ = settings.save();
                Ok("Real-time protection configuration updated.".to_owned())
            }
            SecurityAction::SetVaultGuard { enabled } => {
                {
                    let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(vg) = &guard.vault_guard {
                        vg.set_enabled(enabled);
                    }
                }
                let mut settings = SecuritySettings::load();
                settings.vault_guard_enabled = enabled;
                let _ = settings.save();
                let verb = if enabled { "enabled" } else { "disabled" };
                self.log_info(format!("Data Defence {verb} via IPC"));
                Ok(format!("Data Defence {verb}."))
            }
            SecurityAction::AddCustomVault {
                label,
                folder,
                allowed_exes,
            } => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(vg) = &guard.vault_guard {
                    vg.add_custom_rule(label.clone(), folder.clone(), allowed_exes)?;
                }
                self.log_info(format!("Data Defence added protected folder: {folder}"));
                Ok(format!("Protected folder added ({label})."))
            }
            SecurityAction::RemoveCustomVault { id } => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(vg) = &guard.vault_guard {
                    vg.remove_custom_rule(&id);
                }
                Ok("Custom protected folder removed.".to_owned())
            }
            SecurityAction::AddVaultException { vault_id, exe_path } => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(vg) = &guard.vault_guard {
                    vg.add_trusted_exception(&vault_id, &exe_path);
                } else {
                    VaultGuardEngine::add_trusted_exception_offline(&vault_id, &exe_path);
                }
                self.log_info(format!(
                    "Data Defence whitelisted application ({vault_id}): {exe_path}"
                ));
                Ok(format!("Allowed always through Data Defence: {exe_path}"))
            }
            SecurityAction::RemoveVaultException { vault_id, exe_path } => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(vg) = &guard.vault_guard {
                    vg.remove_trusted_exception(&vault_id, &exe_path);
                }
                Ok("Trusted app exception removed.".to_owned())
            }
            SecurityAction::ResolveVaultHold { hold_id, decision } => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(vg) = &guard.vault_guard else {
                    return Err("Data Defence is not active in service.".into());
                };
                vg.resolve_hold(&hold_id, decision)
                    .ok_or_else(|| "Vault hold is no longer pending.".to_owned())
            }
            SecurityAction::SetSelfDefense { enabled } => {
                SelfDefenseState::set_enabled(enabled)?;
                let verb = if enabled { "enabled" } else { "disabled" };
                self.log_info(format!("Self-Defense {verb} via IPC"));
                Ok(format!("Self-Defense {verb}."))
            }
            SecurityAction::PauseProtection { seconds } => {
                let dur = Duration::from_secs(seconds.clamp(60, 86_400));
                {
                    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let was_unpaused = guard.paused_until.is_none();
                    let vg_prev = guard
                        .vault_guard
                        .as_ref()
                        .map(|vg| {
                            let prev = vg.is_enabled();
                            vg.set_enabled(false);
                            prev
                        })
                        .unwrap_or(true);
                    let saved = guard.realtime.as_ref().map(|rt| {
                        let mut cfg = rt.config();
                        let prev = (cfg.file_shield, cfg.execution_blocker, vg_prev);
                        cfg.file_shield = false;
                        cfg.execution_blocker = false;
                        rt.update_config(cfg);
                        prev
                    });
                    if was_unpaused && let Some(prev) = saved {
                        guard.saved_flags_before_pause = Some(prev);
                    }
                    guard.paused_until = Some(Instant::now() + dur);
                }
                SelfDefenseState::pause_for(dur)?;
                self.log_info(format!("All protection paused for {}s via IPC", dur.as_secs()));
                Ok("All protection modules paused.".to_owned())
            }
            SecurityAction::ResumeProtection => {
                {
                    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.paused_until = None;
                    let (shield, exec, vg_on) = guard
                        .saved_flags_before_pause
                        .take()
                        .unwrap_or((true, true, true));
                    if let Some(rt) = &guard.realtime {
                        let mut cfg = rt.config();
                        cfg.file_shield = shield;
                        cfg.execution_blocker = exec;
                        rt.update_config(cfg);
                    }
                    if let Some(vg) = &guard.vault_guard {
                        vg.set_enabled(vg_on);
                    }
                }
                SelfDefenseState::resume()?;
                self.log_info("All protection modules resumed via IPC".into());
                Ok("All protection modules resumed.".to_owned())
            }
            SecurityAction::ClearTamperLog => {
                SelfDefenseState::clear_tamper_log()?;
                Ok("Tamper log cleared.".to_owned())
            }
            SecurityAction::ResolveHeuristicHold { hold_id, decision } => {
                let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(pos) = guard.pending_holds.iter().position(|h| h.id == hold_id) else {
                    return Err("Heuristic hold is no longer pending.".into());
                };
                let hold = guard.pending_holds.remove(pos);
                let key = format!("{}:{}", hold.finding.rule_id, hold.finding.pid);
                let msg = match decision {
                    HeuristicAction::AllowOnce => {
                        let n = resume_pids(&hold.held_pids);
                        guard.allowed_once.insert(key);
                        guard
                            .heuristic_log
                            .update_status(&hold.id, &format!("Allowed Once ({n} resumed)"));
                        format!("Resumed {} ({n} process(es)).", hold.finding.name)
                    }
                    HeuristicAction::AllowAndExclude => {
                        let n = resume_pids(&hold.held_pids);
                        let target = if !hold.finding.path.is_empty() {
                            hold.finding.path.clone()
                        } else {
                            hold.finding.name.clone()
                        };
                        guard
                            .heuristic_exceptions
                            .add(&hold.finding.rule_id, &target);
                        guard.allowed_once.insert(key);
                        guard.heuristic_log.update_status(
                            &hold.id,
                            &format!("Allowed & Excepted ({n} resumed)"),
                        );
                        format!(
                            "Resumed {} and added permanent exception.",
                            hold.finding.name
                        )
                    }
                    HeuristicAction::Block => {
                        let n = terminate_pids(&hold.held_pids);
                        guard
                            .heuristic_log
                            .update_status(&hold.id, &format!("Blocked ({n} terminated)"));
                        format!("Terminated {} ({n} process(es)).", hold.finding.name)
                    }
                };
                Ok(msg)
            }
            SecurityAction::QuarantineRestore { id, exclude } => {
                let vault = QuarantineVault::open_default()?;
                let items = vault.list();
                let item = items.into_iter().find(|i| i.id == id);
                let dest = vault.restore(&id)?;
                if exclude {
                    let mut ex = Exclusions::load();
                    ex.add_path(&dest.to_string_lossy());
                    if let Some(it) = item
                        && !it.sha256.is_empty()
                    {
                        ex.add_sha256(&it.sha256);
                    }
                    let _ = ex.save();
                    let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(rt) = &guard.realtime {
                        rt.reload_exclusions();
                    }
                }
                Ok(format!("Restored {}", dest.display()))
            }
            SecurityAction::QuarantineDelete { id } => {
                let vault = QuarantineVault::open_default()?;
                vault.delete(&id)?;
                Ok("Quarantine item permanently deleted.".to_owned())
            }
            SecurityAction::QuarantineEmpty => {
                let vault = QuarantineVault::open_default()?;
                let n = vault.empty()?;
                Ok(format!("Emptied quarantine vault ({n} item(s) removed)."))
            }
            SecurityAction::ReloadSignatures => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(rt) = &guard.realtime {
                    rt.reload_rules();
                }
                Ok("Reloaded YARA-X & resident engine signatures.".to_owned())
            }
            SecurityAction::ReloadExclusions => {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(rt) = &guard.realtime {
                    rt.reload_exclusions();
                }
                Ok("Reloaded exclusion rules.".to_owned())
            }
        };

        if outcome.is_ok() {
            self.bump_revision();
        }
        outcome
    }
}
