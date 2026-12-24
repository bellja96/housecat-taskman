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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wtm_core::ProcessInfo;
use wtm_core::heuristics::{
    HeuristicExceptions, HeuristicLog, HeuristicLogEntry, Severity, analyze_processes,
    collect_tree_pids_to_hold, resume_pids, suspend_pids, terminate_pids,
};
use wtm_core::quarantine::{Exclusions, QuarantineVault};
use wtm_core::realtime_av::{RealtimeAvEngine, RealtimeConfig};
use wtm_core::security::SecuritySettings;
use wtm_core::self_defense::SelfDefenseState;
use wtm_ipc::{
    HeuristicAction, SecurityAction, ServiceHeuristicHold, ServiceSecurityReport,
};

use crate::events::EventLog;

#[derive(Default)]
struct Inner {
    realtime: Option<RealtimeAvEngine>,
    saved_flags_before_pause: Option<(bool, bool)>,
    paused_until: Option<Instant>,
    pending_holds: Vec<ServiceHeuristicHold>,
    allowed_once: HashSet<String>,
    notified_alerts: HashSet<String>,
    heuristic_exceptions: HeuristicExceptions,
    heuristic_log: HeuristicLog,
    last_stats_fingerprint: (u64, u64, u64, usize),
}

pub struct SecurityHub {
    active_in_service: bool,
    revision: Arc<AtomicU64>,
    inner: Mutex<Inner>,
    events: Mutex<Option<EventLog>>,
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
        }
    }
}

impl SecurityHub {
    /// Enables 24/7 `LocalSystem` Real-Time AV and Behavioral Heuristics when
    /// running as the production service (`\\.\pipe\HousecatTaskMan`).
    pub fn activate_live(&self, events: EventLog) {
        if let Ok(mut ev) = self.events.lock() {
            *ev = Some(events.clone());
        }
        let settings = SecuritySettings::load();
        let initial_cfg = RealtimeConfig::from(&settings);
        let rev = Arc::clone(&self.revision);
        let ev_log = events;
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
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.heuristic_exceptions = HeuristicExceptions::load();
        guard.heuristic_log = HeuristicLog::load();
        guard.realtime = Some(engine);
        self.bump_revision();
    }

    pub fn stop(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.realtime = None;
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

    /// Evaluates behavioral threat heuristics once per service tick (when live)
    /// and auto-resumes protection once a timed pause expires.
    pub fn on_tick(
        &self,
        live_mode: bool,
        processes: &[ProcessInfo],
        paths: &HashMap<(u32, i64), String>,
        cmdlines: &HashMap<(u32, i64), String>,
    ) {
        let mut changed = false;
        let mut alerts_to_log = Vec::new();
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

            // 1. Auto-resume timed protection pause once expired.
            if let Some(until) = guard.paused_until
                && Instant::now() >= until
            {
                guard.paused_until = None;
                let (shield, exec) = guard.saved_flags_before_pause.take().unwrap_or((true, true));
                if let Some(rt) = &guard.realtime {
                    let mut cfg = rt.config();
                    cfg.file_shield = shield;
                    cfg.execution_blocker = exec;
                    rt.update_config(cfg);
                }
                let _ = SelfDefenseState::resume();
                changed = true;
            }

            // 2. Detect counter updates in RealtimeAvEngine so delta IPC wakes clients.
            if let Some(rt) = &guard.realtime {
                let st = rt.stats();
                let fp = (
                    st.files_scanned,
                    st.processes_inspected,
                    st.threats_blocked,
                    st.recent_events.len(),
                );
                if fp != guard.last_stats_fingerprint {
                    guard.last_stats_fingerprint = fp;
                    changed = true;
                }
            }

            // 3. Prune any pending heuristic holds whose suspended processes all exited.
            if !guard.pending_holds.is_empty() {
                let live_pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
                let before = guard.pending_holds.len();
                guard
                    .pending_holds
                    .retain(|h| h.held_pids.iter().any(|pid| live_pids.contains(pid)));
                if guard.pending_holds.len() != before {
                    changed = true;
                }
            }

            // 4. Run 24/7 LocalSystem behavioral heuristics when live & unpaused.
            if live_mode && guard.realtime.is_some() && guard.paused_until.is_none() {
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
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(rt) = &guard.realtime {
                    rt.update_config(cfg);
                }
                Ok("Real-time protection configuration updated.".to_owned())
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
                    let saved = guard.realtime.as_ref().map(|rt| {
                        let mut cfg = rt.config();
                        let prev = (cfg.file_shield, cfg.execution_blocker);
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
                    let (shield, exec) =
                        guard.saved_flags_before_pause.take().unwrap_or((true, true));
                    if let Some(rt) = &guard.realtime {
                        let mut cfg = rt.config();
                        cfg.file_shield = shield;
                        cfg.execution_blocker = exec;
                        rt.update_config(cfg);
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
