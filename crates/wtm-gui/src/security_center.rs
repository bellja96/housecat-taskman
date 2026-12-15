//! Dedicated Security Center views:
//! - Security Overview (OS Security Posture Audit, engine status, VirusTotal & quiet alerts)
//! - Packet & Connection Trace (Tier 1 TCP/UDP flows + abuse.ch Threat-Intel + Firewall block)
//! - Virus Scanner & Real-Time Protection (YARA-X + default-on ClamAV + hourly signature updater)
//! - Threat Heuristics (execution-chain & process-tree analysis + optional VirusTotal lookup)

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Ui};
use wtm_core::av::{AvScanReport, DaemonStatus, ScanProgress, SignatureStatus};
use wtm_core::heuristics::{
    HeuristicExceptions, HeuristicFinding, HeuristicLog, HeuristicLogEntry, Severity,
};
use wtm_core::quarantine::{Exclusions, QuarantineItem, QuarantineVault};
use wtm_core::realtime_av::{ProtectionEvent, RealtimeAvEngine, RealtimeConfig, RealtimeStats};
use wtm_core::security::{AlertSeverity, PostureReport, PostureStatus, SecuritySettings};
use wtm_core::threat_intel::ThreatIntelFeed;
use wtm_core::virustotal::VtVerdict;

use crate::backend::{Data, Mode, UiCommand};
use crate::i18n::bytes as format_bytes;
use crate::theme::{ACCENT, BAD, GOOD, WARN};

const HOURLY: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeuristicDecision {
    AllowOnce,
    AllowAndExclude,
    Block,
}

#[derive(Debug, Clone)]
pub struct PendingHeuristicHold {
    pub id: String,
    pub finding: HeuristicFinding,
    pub held_pids: Vec<u32>,
}

enum WorkerEvent {
    FeedUpdated(Result<ThreatIntelFeed, String>),
    SignaturesUpdated(SignatureStatus),
    ScanProgress(ScanProgress),
    ScanFinished(AvScanReport),
    RealtimeAlert(ProtectionEvent),
    HeuristicToastAction {
        hold_id: String,
        action: String,
    },
    VtResult {
        key: String,
        result: Result<VtVerdict, String>,
    },
}

pub struct SecurityCenterState {
    pub settings: SecuritySettings,
    pub posture: Option<PostureReport>,
    pub vt_key_input: String,
    pub status_notice: Option<(Color32, String)>,

    // Packet Trace & abuse.ch feed
    pub packet_filter: String,
    pub threats_only: bool,
    pub threat_feed: ThreatIntelFeed,
    pub feed_busy: bool,
    last_feed_sync: Option<Instant>,

    // Anti-Virus (Real-Time Shield, Execution Blocker, Quarantine, On-Demand Scanner)
    pub scan_path: String,
    pub scan_busy: bool,
    pub scan_progress: Option<ScanProgress>,
    scan_cancel: Option<Arc<AtomicBool>>,
    pub scan_report: Option<AvScanReport>,
    pub sig_status: SignatureStatus,
    pub sig_busy: bool,
    last_sig_sync: Option<Instant>,
    realtime: Option<RealtimeAvEngine>,
    pub quarantine_items: Vec<QuarantineItem>,
    pub exclusions: Exclusions,
    pub new_watch_input: String,
    pub new_excl_input: String,

    // Threat Heuristics & VirusTotal verdicts
    pub heuristics_filter: String,
    pub vt_results: HashMap<String, Result<VtVerdict, String>>,
    pub vt_pending: HashSet<String>,
    notified_alerts: HashSet<String>,
    pub heuristic_log: HeuristicLog,
    pub heuristic_exceptions: HeuristicExceptions,
    pub pending_holds: Vec<PendingHeuristicHold>,
    allowed_once: HashSet<String>,
    last_heuristics_poll: Option<Instant>,
    /// When set, all real-time protection modules are paused until this instant
    /// and automatically re-enable once the 1-hour timer expires.
    pub protection_paused_until: Option<Instant>,
    paused_saved_flags: Option<(bool, bool)>,
    pub self_defense: wtm_core::self_defense::SelfDefenseState,
    pub sd_main_running: bool,
    pub sd_watchdog_running: bool,
    last_sd_poll: Option<Instant>,

    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
}

impl Default for SecurityCenterState {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        let settings = SecuritySettings::load();
        let threat_feed = ThreatIntelFeed::load_cached();
        let sig_status = wtm_core::av::current_signature_status();
        let quarantine_items = QuarantineVault::open_default()
            .map(|v| v.list())
            .unwrap_or_default();
        let exclusions = Exclusions::load();
        Self {
            settings,
            posture: None,
            vt_key_input: String::new(),
            status_notice: None,
            packet_filter: String::new(),
            threats_only: false,
            threat_feed,
            feed_busy: false,
            last_feed_sync: None,
            scan_path: std::env::var("USERPROFILE")
                .map(|u| format!(r"{u}\Downloads"))
                .unwrap_or_default(),
            scan_busy: false,
            scan_progress: None,
            scan_cancel: None,
            scan_report: None,
            sig_status,
            sig_busy: false,
            last_sig_sync: None,
            realtime: None,
            quarantine_items,
            exclusions,
            new_watch_input: String::new(),
            new_excl_input: String::new(),
            heuristics_filter: String::new(),
            vt_results: HashMap::new(),
            vt_pending: HashSet::new(),
            notified_alerts: HashSet::new(),
            heuristic_log: HeuristicLog::load(),
            heuristic_exceptions: HeuristicExceptions::load(),
            pending_holds: Vec::new(),
            allowed_once: HashSet::new(),
            last_heuristics_poll: None,
            protection_paused_until: None,
            paused_saved_flags: None,
            self_defense: wtm_core::self_defense::SelfDefenseState::ensure_active_on_startup(),
            sd_main_running: true,
            sd_watchdog_running: true,
            last_sd_poll: None,
            tx,
            rx,
        }
    }
}

impl SecurityCenterState {
    pub fn ensure_posture(&mut self) {
        if self.posture.is_none() {
            self.posture = Some(wtm_core::security::audit_posture());
        }
    }

    /// Starts the background Real-Time File Shield, Execution Blocker, and
    /// resident Housecat Security Engine daemon once on app startup.
    pub fn ensure_realtime_started(&mut self, ctx: &egui::Context) {
        if self.realtime.is_some() {
            return;
        }
        // Ensure Anti-Tamper is active right after install/update and refresh service health.
        self.self_defense = wtm_core::self_defense::SelfDefenseState::ensure_active_on_startup();
        let (main_ok, wd_ok) = wtm_core::self_defense::service_health();
        self.sd_main_running = main_ok;
        self.sd_watchdog_running = wd_ok;
        self.last_sd_poll = Some(Instant::now());
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        let quiet = self.settings.quiet_notifications;
        let notify_enabled = self.settings.notification_severity != AlertSeverity::Off;
        let engine = RealtimeAvEngine::start(RealtimeConfig::from(&self.settings), move |ev| {
            if notify_enabled {
                crate::backend::register_app_id();
                let title = format!("Housecat Anti-Virus — {}", ev.kind);
                let file_name = std::path::Path::new(&ev.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&ev.path);
                let body = format!(
                    "Threat: {} ({})\nFile: {}\nAction: {}",
                    ev.threat_name, ev.engine, file_name, ev.action
                );
                crate::backend::show_ephemeral(crate::backend::security_notification(
                    &title, &body, quiet,
                ));
            }
            let _ = tx.send(WorkerEvent::RealtimeAlert(ev.clone()));
            ctx_clone.request_repaint();
        });
        self.realtime = Some(engine);
    }

    pub fn refresh_quarantine(&mut self) {
        if let Ok(v) = QuarantineVault::open_default() {
            self.quarantine_items = v.list();
        }
    }

    pub fn realtime_stats(&self) -> RealtimeStats {
        self.realtime
            .as_ref()
            .map(RealtimeAvEngine::stats)
            .unwrap_or_default()
    }

    pub fn pause_all_protection(&mut self, duration: Duration) {
        if self.protection_paused_until.is_none() {
            self.paused_saved_flags = Some((
                self.settings.realtime_file_shield,
                self.settings.execution_blocker,
            ));
        }
        self.protection_paused_until = Some(Instant::now() + duration);
        self.settings.realtime_file_shield = false;
        self.settings.execution_blocker = false;
        if let Some(rt) = &self.realtime {
            rt.update_config(RealtimeConfig::from(&self.settings));
        }
        if let Ok(sd) = wtm_core::self_defense::SelfDefenseState::pause_for(duration) {
            self.self_defense = sd;
        }
        self.status_notice = Some((
            WARN,
            "All protection modules & Self-Defense paused for 1 hour (will automatically re-enable).".into(),
        ));
    }

    pub fn resume_all_protection(&mut self) {
        self.protection_paused_until = None;
        let (shield, exec) = self.paused_saved_flags.take().unwrap_or((true, true));
        self.settings.realtime_file_shield = shield;
        self.settings.execution_blocker = exec;
        if let Some(rt) = &self.realtime {
            rt.update_config(RealtimeConfig::from(&self.settings));
        }
        if let Ok(sd) = wtm_core::self_defense::SelfDefenseState::resume() {
            self.self_defense = sd;
        }
        let _ = self.settings.save();
        self.status_notice = Some((GOOD, "All protection modules & Self-Defense resumed.".into()));
    }

    /// Computes the dynamic Green ("All good") / Red ("At risk") security bar
    /// displayed on the Overview page directly underneath the system health bar.
    pub fn overview_banner(&self) -> crate::overview::SecurityBanner {
        if let Some(until) = self.protection_paused_until {
            let rem_secs = until.saturating_duration_since(Instant::now()).as_secs();
            let rem_mins = rem_secs.div_ceil(60).max(1);
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: true,
                detail: format!(
                    "All protection modules paused · auto-resumes in {rem_mins} min"
                ),
            };
        }
        let pending = self.pending_holds.len();
        if pending > 0 {
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: false,
                detail: format!(
                    "{pending} halted behavioral threat(s) awaiting your decision in Threat heuristics"
                ),
            };
        }
        if !self.settings.realtime_file_shield || !self.settings.execution_blocker {
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: false,
                detail: "Real-Time Anti-Virus protection is partially or fully paused".into(),
            };
        }
        let isolated = self.quarantine_items.len();
        let detail = if isolated > 0 {
            format!(
                "Real-time protection active · {isolated} blocked threat(s) safely isolated in Quarantine"
            )
        } else {
            "Real-time protection active · No pending threats".into()
        };
        crate::overview::SecurityBanner {
            at_risk: false,
            paused: false,
            detail,
        }
    }

    /// Drains background worker completions and triggers hourly automatic
    /// signature and abuse.ch threat-intel refreshes when enabled.
    pub fn poll_background(&mut self, ctx: &egui::Context) {
        // Automatically re-enable all protection modules after the 1-hour pause expires.
        if let Some(until) = self.protection_paused_until
            && Instant::now() >= until
        {
            self.resume_all_protection();
            ctx.request_repaint();
        }
        // Periodically refresh live Self-Defense service health (~3s) directly from SCM.
        if self
            .last_sd_poll
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
        {
            self.last_sd_poll = Some(Instant::now());
            self.self_defense = wtm_core::self_defense::SelfDefenseState::load();
            let (main_ok, wd_ok) = wtm_core::self_defense::service_health();
            self.sd_main_running = main_ok;
            self.sd_watchdog_running = wd_ok;
        }
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::FeedUpdated(Ok(feed)) => {
                    self.feed_busy = false;
                    let ips = feed.malicious_ips.len();
                    let domains = feed.malicious_domains.len();
                    self.threat_feed = feed;
                    self.status_notice = Some((
                        GOOD,
                        format!("abuse.ch threat feed updated ({ips} C2 IPs, {domains} malicious domains)."),
                    ));
                }
                WorkerEvent::FeedUpdated(Err(e)) => {
                    self.feed_busy = false;
                    self.status_notice = Some((WARN, format!("abuse.ch feed update failed: {e}")));
                }
                WorkerEvent::SignaturesUpdated(status) => {
                    self.sig_busy = false;
                    if !status.last_message.is_empty() {
                        self.status_notice = Some((GOOD, status.last_message.clone()));
                    }
                    self.sig_status = status;
                    if let Some(rt) = &self.realtime {
                        rt.reload_rules();
                    }
                }
                WorkerEvent::ScanProgress(p) => {
                    self.scan_progress = Some(p);
                }
                WorkerEvent::ScanFinished(report) => {
                    self.scan_busy = false;
                    self.scan_progress = None;
                    self.scan_cancel = None;
                    if report.cancelled {
                        self.status_notice = Some((WARN, "Scan cancelled.".into()));
                    } else if self
                        .status_notice
                        .as_ref()
                        .is_some_and(|(_, m)| m.contains("Cancelling active scan"))
                    {
                        self.status_notice = None;
                    }
                    self.scan_report = Some(report);
                }
                WorkerEvent::RealtimeAlert(ev) => {
                    self.refresh_quarantine();
                    self.status_notice = Some((
                        BAD,
                        format!(
                            "{}: {} ({})",
                            ev.kind, ev.threat_name, ev.action
                        ),
                    ));
                }
                WorkerEvent::HeuristicToastAction { hold_id, action } => match action.as_str() {
                    "allow" => self.resolve_heuristic_hold(&hold_id, HeuristicDecision::AllowOnce),
                    "block" => self.resolve_heuristic_hold(&hold_id, HeuristicDecision::Block),
                    _ => {}
                },
                WorkerEvent::VtResult { key, result } => {
                    self.vt_pending.remove(&key);
                    self.vt_results.insert(key, result);
                }
            }
            ctx.request_repaint();
        }

        // Hourly automatic signature refresh (YARA-X + ClamAV)
        if self.settings.auto_update_signatures_hourly
            && !self.sig_busy
            && self
                .last_sig_sync
                .is_some_and(|t| t.elapsed() >= HOURLY)
        {
            self.start_signature_update(ctx);
        }

        // Hourly automatic abuse.ch threat-intel refresh
        if self.settings.abuse_ch_feed_enabled
            && !self.feed_busy
            && self
                .last_feed_sync
                .is_some_and(|t| t.elapsed() >= HOURLY)
        {
            self.start_feed_update(ctx);
        }
    }

    pub fn start_feed_update(&mut self, ctx: &egui::Context) {
        if self.feed_busy {
            return;
        }
        self.feed_busy = true;
        self.last_feed_sync = Some(Instant::now());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = ThreatIntelFeed::refresh_from_network();
            let _ = tx.send(WorkerEvent::FeedUpdated(res));
            ctx.request_repaint();
        });
    }

    pub fn start_signature_update(&mut self, ctx: &egui::Context) {
        if self.sig_busy {
            return;
        }
        self.sig_busy = true;
        self.last_sig_sync = Some(Instant::now());
        let clam_on = self.settings.clamav_enabled;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let status = wtm_core::av::update_signatures(clam_on);
            let _ = tx.send(WorkerEvent::SignaturesUpdated(status));
            ctx.request_repaint();
        });
    }

    pub fn start_scan(&mut self, path: PathBuf, ctx: &egui::Context) {
        if self.scan_busy {
            return;
        }
        self.scan_busy = true;
        self.status_notice = None;
        self.scan_progress = Some(ScanProgress {
            stage: "Starting scan…".into(),
            current_file: path.to_string_lossy().into_owned(),
            files_scanned: 0,
            total_files: 0,
            detections_so_far: 0,
        });
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_cancel = Some(Arc::clone(&cancel));
        let yara = self.settings.yara_enabled;
        let clam = self.settings.clamav_enabled;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let tx_prog = tx.clone();
            let ctx_prog = ctx.clone();
            let report =
                wtm_core::av::scan_path_with_progress(&path, yara, clam, &cancel, move |p| {
                    let _ = tx_prog.send(WorkerEvent::ScanProgress(p));
                    ctx_prog.request_repaint();
                });
            let _ = tx.send(WorkerEvent::ScanFinished(report));
            ctx.request_repaint();
        });
    }

    pub fn cancel_scan(&mut self) {
        if let Some(flag) = &self.scan_cancel {
            flag.store(true, Ordering::Relaxed);
            self.status_notice = Some((WARN, "Cancelling active scan…".into()));
        }
    }

    pub fn start_vt_file_lookup(&mut self, path: String, ctx: &egui::Context) {
        if self.vt_pending.contains(&path) {
            return;
        }
        let Ok(Some(api_key)) = self.settings.virustotal_key() else {
            self.status_notice = Some((WARN, "VirusTotal API key is not configured.".into()));
            return;
        };
        self.vt_pending.insert(path.clone());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = wtm_core::virustotal::file_sha256_hex(std::path::Path::new(&path))
                .and_then(|hash| wtm_core::virustotal::lookup_file_hash(&hash, &api_key));
            let _ = tx.send(WorkerEvent::VtResult { key: path, result });
            ctx.request_repaint();
        });
    }

    /// Continuously evaluates process heuristics (~1 Hz), logs all detections
    /// into the rolling 24-hour log, notifies the user, and halts HIGH/CRITICAL
    /// parent+child process trees in memory until the user chooses Allow/Block.
    pub fn poll_heuristics(&mut self, data: &Data, ctx: &egui::Context) {
        if self.protection_paused_until.is_some() {
            return;
        }
        if self
            .last_heuristics_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.last_heuristics_poll = Some(Instant::now());
        let Some(snap) = data.snapshot.as_ref() else {
            return;
        };
        let findings = wtm_core::heuristics::analyze_processes(
            &snap.processes,
            &data.image_paths,
            &data.command_lines,
        );
        for f in findings {
            if self.heuristic_exceptions.is_excepted(&f) {
                continue;
            }
            let key = format!("{}:{}", f.rule_id, f.pid);
            if self.allowed_once.contains(&key) || !self.notified_alerts.insert(key.clone()) {
                continue;
            }

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let hold_id = format!("{now}-{}-{}", f.pid, f.rule_id);
            let chain_text = f.execution_chain.join(" → ");

            if f.severity >= Severity::High {
                let to_hold =
                    wtm_core::heuristics::collect_tree_pids_to_hold(&snap.processes, f.pid);
                let held = wtm_core::heuristics::suspend_pids(&to_hold);

                self.heuristic_log.record(HeuristicLogEntry {
                    id: hold_id.clone(),
                    detected_at_unix: now,
                    rule_id: f.rule_id.clone(),
                    category: f.category.clone(),
                    severity: f.severity,
                    pid: f.pid,
                    name: f.name.clone(),
                    path: f.path.clone(),
                    execution_chain: chain_text.clone(),
                    explanation: f.explanation.clone(),
                    held_pids: held.clone(),
                    status: if held.is_empty() {
                        "Detected (Process Exited)".into()
                    } else {
                        format!("Halted ({} PIDs suspended)", held.len())
                    },
                });

                if !held.is_empty() {
                    self.pending_holds.push(PendingHeuristicHold {
                        id: hold_id.clone(),
                        finding: f.clone(),
                        held_pids: held.clone(),
                    });
                }

                // Fire interactive Windows 11 notification with Allow / Block buttons
                crate::backend::register_app_id();
                let title = format!(
                    "Threat Halted ({}): {}",
                    f.severity.label(),
                    f.name
                );
                let body = format!(
                    "{} (PID {} · {} process(es) halted in memory)\nChoose Allow or Block.",
                    f.explanation,
                    f.pid,
                    held.len().max(1)
                );
                let notif = crate::backend::security_action_notification(
                    &title,
                    &body,
                    self.settings.quiet_notifications,
                );
                let tx = self.tx.clone();
                let ctx_clone = ctx.clone();
                let id_for_thread = hold_id;
                std::thread::spawn(move || {
                    if let Ok(handle) = notif.show() {
                        handle.wait_for_action(|action| {
                            if matches!(action, "allow" | "block") {
                                let _ = tx.send(WorkerEvent::HeuristicToastAction {
                                    hold_id: id_for_thread.clone(),
                                    action: action.to_owned(),
                                });
                                ctx_clone.request_repaint();
                            }
                        });
                        crate::backend::clear_notification_center();
                    }
                });
            } else {
                let should_notify = match self.settings.notification_severity {
                    AlertSeverity::Off => false,
                    AlertSeverity::Critical => f.severity >= Severity::Critical,
                    AlertSeverity::High => f.severity >= Severity::High,
                    AlertSeverity::All => true,
                };
                self.heuristic_log.record(HeuristicLogEntry {
                    id: hold_id,
                    detected_at_unix: now,
                    rule_id: f.rule_id.clone(),
                    category: f.category.clone(),
                    severity: f.severity,
                    pid: f.pid,
                    name: f.name.clone(),
                    path: f.path.clone(),
                    execution_chain: chain_text,
                    explanation: f.explanation.clone(),
                    held_pids: Vec::new(),
                    status: if should_notify {
                        "Notified".into()
                    } else {
                        "Logged".into()
                    },
                });
                if should_notify {
                    crate::backend::register_app_id();
                    let title = format!(
                        "Behavioral Detection ({}): {}",
                        f.severity.label(),
                        f.name
                    );
                    crate::backend::show_ephemeral(crate::backend::security_notification(
                        &title,
                        &f.explanation,
                        self.settings.quiet_notifications,
                    ));
                }
            }
        }
    }

    pub fn resolve_heuristic_hold(&mut self, hold_id: &str, decision: HeuristicDecision) {
        let Some(pos) = self.pending_holds.iter().position(|h| h.id == hold_id) else {
            return;
        };
        let hold = self.pending_holds.remove(pos);
        let key = format!("{}:{}", hold.finding.rule_id, hold.finding.pid);
        match decision {
            HeuristicDecision::AllowOnce => {
                let n = wtm_core::heuristics::resume_pids(&hold.held_pids);
                self.allowed_once.insert(key);
                self.heuristic_log
                    .update_status(&hold.id, &format!("Allowed Once ({n} resumed)"));
                self.status_notice = Some((
                    GOOD,
                    format!("Allowed {} once ({n} process(es) resumed).", hold.finding.name),
                ));
            }
            HeuristicDecision::AllowAndExclude => {
                let n = wtm_core::heuristics::resume_pids(&hold.held_pids);
                let target = if !hold.finding.path.is_empty() {
                    hold.finding.path.as_str()
                } else {
                    hold.finding.name.as_str()
                };
                self.heuristic_exceptions.add(&hold.finding.rule_id, target);
                self.allowed_once.insert(key);
                self.heuristic_log.update_status(
                    &hold.id,
                    &format!("Allowed & Exception Added ({n} resumed)"),
                );
                self.status_notice = Some((
                    GOOD,
                    format!(
                        "Allowed {} and added exception for {}.",
                        hold.finding.name, hold.finding.rule_id
                    ),
                ));
            }
            HeuristicDecision::Block => {
                let n = wtm_core::heuristics::terminate_pids(&hold.held_pids);
                self.heuristic_log
                    .update_status(&hold.id, &format!("Blocked ({n} terminated)"));
                self.status_notice = Some((
                    WARN,
                    format!(
                        "Blocked {} ({n} process(es) terminated).",
                        hold.finding.name
                    ),
                ));
            }
        }
    }

    fn persist_settings(&mut self) {
        if let Some(rt) = &self.realtime {
            rt.update_config(RealtimeConfig::from(&self.settings));
        }
        match self.settings.save() {
            Ok(()) => self.status_notice = Some((GOOD, "Security settings saved.".into())),
            Err(e) => self.status_notice = Some((BAD, format!("Could not save settings: {e}"))),
        }
    }
}

fn status_badge(ui: &mut Ui, label: &str, color: Color32) {
    let text_color = crate::theme::text_color(ui, color);
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(label).small().strong().color(text_color));
        });
}

fn severity_color(sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => BAD,
        Severity::High => ACCENT,
        Severity::Medium => WARN,
        Severity::Low => Color32::GRAY,
    }
}

fn service_privilege_banner(ui: &mut Ui, data: &Data, cmds: &mut Vec<UiCommand>) {
    let service_running = matches!(data.mode, Mode::Service { .. });
    crate::theme::panel(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if service_running {
                status_badge(ui, "Backend service: Elevated (LocalSystem)", GOOD);
            } else {
                status_badge(ui, "Backend service: Not connected", WARN);
            }
            if data.elevated {
                status_badge(ui, "Frontend: Administrator", ACCENT);
            } else {
                status_badge(ui, "Frontend: Standard User", GOOD);
                ui.weak("System-level actions will request elevation only when needed.");
                if ui.small_button("Elevate now").clicked() {
                    cmds.push(UiCommand::RestartElevated);
                }
            }
        });
    });
}

pub fn show_overview(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.ensure_posture();
    state.poll_background(ui.ctx());

    egui::ScrollArea::vertical()
        .id_salt("security_overview_scroll")
        .show(ui, |ui| {
            service_privilege_banner(ui, data, cmds);
            ui.add_space(6.0);

            if let Some((color, msg)) = &state.status_notice {
                ui.colored_label(crate::theme::text_color(ui, *color), msg);
                ui.add_space(4.0);
            }

            // Self-Defense (Anti-Tamper) Module
            crate::theme::card(ui, "Self-Defense (Anti-Tamper)", |ui| {
                let sd_active = state.self_defense.is_actively_enforcing();
                let main_running = state.sd_main_running;
                let wd_running = state.sd_watchdog_running;

                ui.horizontal_wrapped(|ui| {
                    let paused_mins = state.self_defense.remaining_pause_mins();
                    let (label, color) = if !state.self_defense.init_error.is_empty() {
                        ("Self-Defense: Init Error".to_owned(), BAD)
                    } else if sd_active {
                        ("Self-Defense: Active".to_owned(), GOOD)
                    } else if state.self_defense.updater_active {
                        ("Self-Defense: Paused (Updater)".to_owned(), ACCENT)
                    } else if let Some(mins) = paused_mins {
                        (format!("Self-Defense: Paused ({mins}m)"), WARN)
                    } else if state.protection_paused_until.is_some() {
                        ("Self-Defense: Paused (1h)".to_owned(), WARN)
                    } else {
                        ("Self-Defense: Disabled".to_owned(), WARN)
                    };
                    status_badge(ui, &label, color);
                    status_badge(
                        ui,
                        if main_running {
                            "Governor Service: Running"
                        } else {
                            "Governor Service: Stopped"
                        },
                        if main_running { GOOD } else { BAD },
                    );
                    status_badge(
                        ui,
                        if wd_running {
                            "Mutual Watchdog: Running"
                        } else {
                            "Mutual Watchdog: Stopped"
                        },
                        if wd_running { GOOD } else { WARN },
                    );
                    if state.self_defense.tamper_events > 0 {
                        status_badge(
                            ui,
                            &format!("Tamper attempts blocked: {}", state.self_defense.tamper_events),
                            BAD,
                        );
                        if ui.small_button("Clear").clicked()
                            && let Ok(cleared) =
                                wtm_core::self_defense::SelfDefenseState::clear_tamper_log()
                        {
                            state.self_defense = cleared;
                        }
                    }
                });
                ui.add_space(6.0);
                let mut sd_enabled = state.self_defense.enabled;
                if ui
                    .checkbox(
                        &mut sd_enabled,
                        "Enable Self-Defense (hardens process & service DACLs, runs mutual watchdog services, and blocks external tamper commands)",
                    )
                    .changed()
                {
                    match wtm_core::self_defense::SelfDefenseState::set_enabled(sd_enabled) {
                        Ok(updated) => {
                            state.self_defense = updated;
                            state.status_notice = Some((
                                GOOD,
                                if sd_enabled {
                                    "Self-Defense enabled.".into()
                                } else {
                                    "Self-Defense disabled.".into()
                                },
                            ));
                        }
                        Err(e) => {
                            state.status_notice =
                                Some((BAD, format!("Could not update Self-Defense: {e}")));
                        }
                    }
                }
                ui.weak("Automatically pauses when you click 'Pause all protection (1h)' and while TaskCat Updater is installing an update.");
                if !state.self_defense.init_error.is_empty() {
                    ui.colored_label(
                        crate::theme::text_color(ui, BAD),
                        format!("Initialization issue: {}", state.self_defense.init_error),
                    );
                }
                if !state.self_defense.last_tamper_message.is_empty() {
                    ui.colored_label(
                        crate::theme::text_color(ui, WARN),
                        format!("Last remediation: {}", state.self_defense.last_tamper_message),
                    );
                }
            });

            ui.add_space(6.0);

            // Protection Engines Overview
            crate::theme::card(ui, "Active Security Engines", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if state.settings.yara_enabled {
                            "YARA-X: On"
                        } else {
                            "YARA-X: Off"
                        },
                        if state.settings.yara_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        if state.settings.clamav_enabled {
                            "Housecat Security Engine: On"
                        } else {
                            "Housecat Security Engine: Off"
                        },
                        if state.settings.clamav_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        if state.settings.abuse_ch_feed_enabled {
                            "abuse.ch Threat Feed: On"
                        } else {
                            "abuse.ch Threat Feed: Off"
                        },
                        if state.settings.abuse_ch_feed_enabled {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    status_badge(
                        ui,
                        if state.settings.virustotal_enabled() {
                            "VirusTotal: Ready"
                        } else {
                            "VirusTotal: Disabled (no API key)"
                        },
                        if state.settings.virustotal_enabled() {
                            GOOD
                        } else {
                            Color32::GRAY
                        },
                    );
                });
                ui.add_space(6.0);
                let mut changed = false;
                changed |= ui
                    .checkbox(
                        &mut state.settings.yara_enabled,
                        "Enable lightweight YARA-X real-time process & drop-folder scanning",
                    )
                    .changed();
                changed |= ui
                    .checkbox(
                        &mut state.settings.clamav_enabled,
                        "Enable Housecat Security Engine antivirus scanner (on by default; disable to save RAM)",
                    )
                    .changed();
                changed |= ui
                    .checkbox(
                        &mut state.settings.auto_update_signatures_hourly,
                        "Automatically update Housecat Security Engine & YARA-X signatures every hour",
                    )
                    .changed();
                changed |= ui
                    .checkbox(
                        &mut state.settings.abuse_ch_feed_enabled,
                        "Enable free abuse.ch Threat-Intel IP/Domain blocklist feed",
                    )
                    .changed();
                if changed {
                    state.persist_settings();
                }
            });

            ui.add_space(6.0);

            // OS Security Posture Audit
            let score = state.posture.as_ref().map_or(0, |p| p.score_percent);
            let passed = state.posture.as_ref().map_or(0, |p| p.passed);
            let total = state.posture.as_ref().map_or(0, |p| p.total);
            let score_color = if score >= 85 {
                GOOD
            } else if score >= 60 {
                WARN
            } else {
                BAD
            };
            let score_badge = format!("{score}% ({passed}/{total} checks passed)");
            crate::theme::card_with(
                ui,
                "OS Security Posture Audit",
                &[(&score_badge, score_color)],
                |ui| {
                    ui.horizontal(|ui| {
                        ui.weak("Read-only Windows 11 / 10 platform security baseline.");
                        if ui.small_button("Re-run audit").clicked() {
                            state.posture = Some(wtm_core::security::audit_posture());
                        }
                    });
                    ui.add_space(4.0);
                    if let Some(report) = &state.posture {
                        egui::Grid::new("security_posture_grid")
                            .num_columns(3)
                            .striped(true)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                ui.strong("Control");
                                ui.strong("Status");
                                ui.strong("Details");
                                ui.end_row();
                                for check in &report.checks {
                                    ui.label(&check.name);
                                    let c = match check.status {
                                        PostureStatus::Pass => GOOD,
                                        PostureStatus::Warn => WARN,
                                        PostureStatus::Fail => BAD,
                                        PostureStatus::Unknown => Color32::GRAY,
                                    };
                                    status_badge(ui, check.status.label(), c);
                                    ui.weak(&check.detail);
                                    ui.end_row();
                                }
                            });
                    }
                },
            );

            ui.add_space(6.0);

            // Quiet Windows 11 Notification Center Settings
            crate::theme::card(ui, "Quiet Windows 11 Notifications", |ui| {
                let mut changed = false;
                changed |= ui
                    .checkbox(
                        &mut state.settings.quiet_notifications,
                        "Deliver security alerts silently to Windows 11 Notification Center (respects Focus Assist)",
                    )
                    .changed();
                ui.horizontal(|ui| {
                    ui.label("Alert threshold:");
                    egui::ComboBox::from_id_salt("security_alert_severity")
                        .selected_text(state.settings.notification_severity.label())
                        .show_ui(ui, |ui| {
                            for sev in AlertSeverity::ALL {
                                if ui
                                    .selectable_value(
                                        &mut state.settings.notification_severity,
                                        sev,
                                        sev.label(),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        });
                    if ui.small_button("Send test notification").clicked() {
                        cmds.push(UiCommand::TestSecurityNotification {
                            quiet: state.settings.quiet_notifications,
                        });
                    }
                });
                if changed {
                    state.persist_settings();
                }
            });

            ui.add_space(6.0);

            // Optional VirusTotal Integration
            crate::theme::card(ui, "VirusTotal Integration (Optional)", |ui| {
                if state.settings.virustotal_enabled() {
                    ui.horizontal_wrapped(|ui| {
                        status_badge(ui, "API Key Stored (DPAPI Encrypted)", GOOD);
                        ui.weak("Hash-only lookups enabled (files are never uploaded automatically).");
                        if ui.small_button("Remove API key").clicked() {
                            if let Err(e) = state.settings.set_virustotal_key(None) {
                                state.status_notice = Some((BAD, e));
                            } else {
                                state.vt_key_input.clear();
                                state.persist_settings();
                            }
                        }
                    });
                } else {
                    ui.weak(
                        "VirusTotal lookups are disabled until you enter an API key. Keys are encrypted per-user with Windows DPAPI.",
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.vt_key_input)
                                .password(true)
                                .hint_text("Paste VirusTotal v3 API key…")
                                .desired_width(300.0),
                        );
                        let can_save = !state.vt_key_input.trim().is_empty();
                        if ui
                            .add_enabled(can_save, egui::Button::new("Save API key"))
                            .clicked()
                        {
                            let key = state.vt_key_input.trim().to_owned();
                            match state.settings.set_virustotal_key(Some(&key)) {
                                Ok(()) => {
                                    state.vt_key_input.clear();
                                    state.persist_settings();
                                }
                                Err(e) => state.status_notice = Some((BAD, e)),
                            }
                        }
                    });
                }
            });
        });
}

pub fn show_packet_trace(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    if state.settings.abuse_ch_feed_enabled
        && state.last_feed_sync.is_none()
        && state.threat_feed.malicious_ips.is_empty()
        && !state.feed_busy
    {
        state.start_feed_update(ui.ctx());
    }

    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    // Dynamic color status bar summarizing active connection security
    {
        let (bar_color, glyph, headline, detail, threat_count) = match &data.connections {
            None => (
                GOOD,
                "✔",
                "Network activity: Scanning active connections…",
                "Checking live TCP/UDP connections against threat intelligence.".to_owned(),
                0usize,
            ),
            Some(Err(e)) => (
                BAD,
                "!",
                "Network activity: Attention required",
                format!("Unable to inspect live connections ({e})."),
                0usize,
            ),
            Some(Ok(conns)) => {
                let total = conns.len();
                let threats = if state.settings.abuse_ch_feed_enabled {
                    conns
                        .iter()
                        .filter(|c| {
                            c.remote
                                .map(|r| r.ip().to_string())
                                .as_deref()
                                .and_then(|ip| state.threat_feed.check_ip(ip))
                                .is_some()
                        })
                        .count()
                } else {
                    0
                };
                if threats > 0 {
                    (
                        BAD,
                        "!",
                        "Network activity: Attention required",
                        format!(
                            "{threats} of {total} active connection(s) matched threat intelligence indicators — review and block below."
                        ),
                        threats,
                    )
                } else {
                    (
                        GOOD,
                        "✔",
                        "Network activity: All connections safe",
                        format!(
                            "{total} active connections checked — all recognised and clear of known threat indicators."
                        ),
                        0,
                    )
                }
            }
        };

        egui::Frame::group(ui.style())
            .fill(bar_color.gamma_multiply(0.14))
            .stroke(egui::Stroke::new(1.0, bar_color.gamma_multiply(0.55)))
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 11.0, bar_color);
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        glyph,
                        egui::FontId::proportional(14.0),
                        Color32::WHITE,
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(headline)
                            .size(15.0)
                            .strong()
                            .color(crate::theme::text_color(ui, bar_color)),
                    );
                    ui.add_space(8.0);
                    ui.weak(detail);
                    if threat_count > 0 && !state.threats_only {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Show threats only").clicked() {
                                state.threats_only = true;
                            }
                        });
                    }
                });
            });
    }
    ui.add_space(6.0);

    crate::theme::card(ui, "Network Activity — Live Connections & Threat Intel", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.packet_filter)
                    .hint_text("Filter by process, IP, port, or state…")
                    .desired_width(260.0),
            );
            ui.checkbox(&mut state.threats_only, "Threats only");
            if ui
                .add_enabled(
                    !state.feed_busy,
                    egui::Button::new(if state.feed_busy {
                        "Updating abuse.ch…"
                    } else {
                        "Refresh abuse.ch feed"
                    }),
                )
                .clicked()
            {
                state.start_feed_update(ui.ctx());
            }
            let feed_label = format!(
                "abuse.ch: {} C2 IPs · {} malicious domains",
                state.threat_feed.malicious_ips.len(),
                state.threat_feed.malicious_domains.len()
            );
            status_badge(
                ui,
                &feed_label,
                if state.threat_feed.malicious_ips.is_empty() {
                    WARN
                } else {
                    GOOD
                },
            );
        });
        ui.add_space(6.0);

        let proc_map: HashMap<u32, (&str, f64, f64, Option<&str>)> = data
            .snapshot
            .as_ref()
            .map(|snap| {
                snap.processes
                    .iter()
                    .map(|p| {
                        let path = data
                            .image_paths
                            .get(&(p.pid, p.create_time))
                            .map(String::as_str);
                        (p.pid, (p.name.as_str(), p.net_rx_rate, p.net_tx_rate, path))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let filter = state.packet_filter.trim().to_ascii_lowercase();

        egui::ScrollArea::vertical()
            .id_salt("packet_trace_table_scroll")
            .show(ui, |ui| match &data.connections {
                None => {
                    ui.weak("Loading live TCP/UDP connections…");
                }
                Some(Err(e)) => {
                    ui.colored_label(crate::theme::text_color(ui, BAD), format!("Trace error: {e}"));
                }
                Some(Ok(conns)) => {
                    let mut shown = 0usize;
                    egui::Grid::new("packet_trace_grid")
                        .num_columns(7)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            for h in [
                                "Process",
                                "Proto",
                                "Local",
                                "Remote",
                                "Traffic (In / Out)",
                                "Threat Intel",
                                "Action",
                            ] {
                                ui.strong(h);
                            }
                            ui.end_row();

                            for c in conns.iter().take(400) {
                                let (pname, rx_rate, tx_rate, path) = proc_map
                                    .get(&c.pid)
                                    .copied()
                                    .unwrap_or(("<exited>", 0.0, 0.0, None));
                                let remote_ip = c.remote.map(|r| r.ip().to_string());
                                let remote_str = c
                                    .remote
                                    .map_or_else(|| "*:*".into(), |r| r.to_string());
                                let threat = if state.settings.abuse_ch_feed_enabled {
                                    remote_ip
                                        .as_deref()
                                        .and_then(|ip| state.threat_feed.check_ip(ip))
                                } else {
                                    None
                                };
                                if state.threats_only && threat.is_none() {
                                    continue;
                                }
                                let proto = format!("{:?}", c.protocol);
                                let local_str = c.local.to_string();
                                if !filter.is_empty()
                                    && !pname.to_ascii_lowercase().contains(&filter)
                                    && !remote_str.to_ascii_lowercase().contains(&filter)
                                    && !local_str.to_ascii_lowercase().contains(&filter)
                                    && !proto.to_ascii_lowercase().contains(&filter)
                                {
                                    continue;
                                }
                                shown += 1;
                                ui.label(format!("{pname} ({})", c.pid));
                                ui.weak(proto);
                                ui.monospace(local_str);
                                ui.monospace(remote_str);
                                ui.weak(format!(
                                    "{}/s · {}/s",
                                    format_bytes(rx_rate),
                                    format_bytes(tx_rate)
                                ));
                                if let Some(t) = threat {
                                    status_badge(ui, &format!("{} ({})", t.category, t.source), BAD);
                                } else {
                                    ui.weak("Clean");
                                }
                                if let Some(exe_path) = path {
                                    if ui.small_button("Block").clicked() {
                                        cmds.push(UiCommand::Firewall {
                                            path: exe_path.to_owned(),
                                            block: true,
                                        });
                                    }
                                } else {
                                    ui.weak("—");
                                }
                                ui.end_row();
                            }
                        });
                    if shown == 0 {
                        ui.add_space(6.0);
                        ui.weak(if state.threats_only {
                            "No connections match abuse.ch threat intelligence indicators."
                        } else {
                            "No connections match the current filter."
                        });
                    }
                }
            });
    });
}

pub fn show_virus_scanner(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.ensure_realtime_started(ui.ctx());
    state.poll_background(ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let rt_stats = state.realtime_stats();

    egui::ScrollArea::vertical()
        .id_salt("anti_virus_scroll")
        .show(ui, |ui| {
            // 1. Real-Time Protection & Resident Engine
            crate::theme::card(ui, "Real-Time Protection — Housecat Security Engine", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if rt_stats.file_shield_active {
                            "File Shield: Active"
                        } else {
                            "File Shield: Paused"
                        },
                        if rt_stats.file_shield_active { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        if rt_stats.execution_blocker_active {
                            "Execution Blocker: Active"
                        } else {
                            "Execution Blocker: Paused"
                        },
                        if rt_stats.execution_blocker_active {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    let daemon_color = match rt_stats.daemon_status {
                        DaemonStatus::Running => GOOD,
                        DaemonStatus::LowMemoryMode | DaemonStatus::Starting => ACCENT,
                        _ => WARN,
                    };
                    status_badge(ui, rt_stats.daemon_status.label(), daemon_color);
                    status_badge(
                        ui,
                        &format!("Files scanned: {}", rt_stats.files_scanned),
                        ACCENT,
                    );
                    status_badge(
                        ui,
                        &format!("Processes inspected: {}", rt_stats.processes_inspected),
                        ACCENT,
                    );
                    status_badge(
                        ui,
                        &format!("Threats blocked: {}", rt_stats.threats_blocked),
                        if rt_stats.threats_blocked > 0 {
                            BAD
                        } else {
                            GOOD
                        },
                    );
                });

                ui.add_space(8.0);
                let mut changed = false;
                ui.horizontal_wrapped(|ui| {
                    changed |= ui
                        .checkbox(
                            &mut state.settings.realtime_file_shield,
                            "Real-Time File Shield (on-write & downloads)",
                        )
                        .changed();
                    changed |= ui
                        .checkbox(
                            &mut state.settings.execution_blocker,
                            "Proactive Execution Blocker (suspend-scan-block)",
                        )
                        .changed();
                    changed |= ui
                        .checkbox(
                            &mut state.settings.auto_quarantine,
                            "Auto-Quarantine detected threats",
                        )
                        .changed();
                });
                ui.horizontal_wrapped(|ui| {
                    changed |= ui
                        .checkbox(
                            &mut state.settings.low_memory_mode,
                            "Low-Memory Mode (YARA-X only in real-time; full engine on-demand)",
                        )
                        .changed();
                });
                if changed {
                    state.persist_settings();
                }

                if let Some((color, msg)) = &state.status_notice {
                    ui.add_space(4.0);
                    ui.colored_label(crate::theme::text_color(ui, *color), msg);
                }
            });

            ui.add_space(6.0);

            // 2. On-Demand Scanner
            crate::theme::card(ui, "On-Demand Anti-Virus Scanner", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if state.settings.clamav_enabled {
                            "Housecat Security Engine: On"
                        } else {
                            "Housecat Security Engine: Off"
                        },
                        if state.settings.clamav_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        &format!("YARA-X Rules: {}", state.sig_status.yara_rule_count),
                        if state.settings.yara_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        &format!(
                            "Signature DB files: {}",
                            state.sig_status.engine_db_files.len()
                        ),
                        if state.sig_status.engine_db_files.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.scan_path)
                            .hint_text("File or folder path to scan…")
                            .desired_width(340.0),
                    );
                    let can_scan = !state.scan_busy && !state.scan_path.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_scan,
                            egui::Button::new(if state.scan_busy {
                                "Scanning…"
                            } else {
                                "Scan now"
                            }),
                        )
                        .clicked()
                    {
                        state.start_scan(PathBuf::from(state.scan_path.trim()), ui.ctx());
                    }
                    if ui
                        .add_enabled(!state.scan_busy, egui::Button::new("Quick scan Downloads"))
                        .clicked()
                    {
                        if let Ok(profile) = std::env::var("USERPROFILE") {
                            let dl = PathBuf::from(profile).join("Downloads");
                            state.scan_path = dl.to_string_lossy().into_owned();
                            state.start_scan(dl, ui.ctx());
                        }
                    }
                    if ui
                        .add_enabled(!state.scan_busy, egui::Button::new("Quick scan Temp"))
                        .clicked()
                    {
                        let tmp = std::env::temp_dir();
                        state.scan_path = tmp.to_string_lossy().into_owned();
                        state.start_scan(tmp, ui.ctx());
                    }
                    if state.scan_busy
                        && ui
                            .button(
                                RichText::new("Cancel scan")
                                    .strong()
                                    .color(crate::theme::text_color(ui, BAD)),
                            )
                            .clicked()
                    {
                        state.cancel_scan();
                    }
                });

                // Live scan progress panel with sweeping animated bar
                if state.scan_busy {
                    ui.add_space(8.0);
                    crate::theme::panel(ui, |ui| {
                        let prog = state.scan_progress.clone().unwrap_or_default();
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&prog.stage);
                            if prog.total_files > 0 {
                                status_badge(
                                    ui,
                                    &format!("{} / {} files", prog.files_scanned, prog.total_files),
                                    ACCENT,
                                );
                            } else {
                                status_badge(ui, "Indexing…", ACCENT);
                            }
                            if prog.detections_so_far > 0 {
                                status_badge(
                                    ui,
                                    &format!("{} threat(s) found", prog.detections_so_far),
                                    BAD,
                                );
                            }
                        });
                        ui.add_space(4.0);
                        // Custom sweeping progress bar (determinate fill + animated sweep highlight)
                        let desired = egui::vec2(ui.available_width().max(200.0), 10.0);
                        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
                        let painter = ui.painter();
                        let bg = ui.visuals().extreme_bg_color;
                        painter.rect_filled(rect, 5.0, bg);

                        let frac = if prog.total_files > 0 {
                            (prog.files_scanned as f32 / prog.total_files as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        if frac > 0.0 {
                            let fill_rect = egui::Rect::from_min_max(
                                rect.min,
                                egui::pos2(rect.left() + rect.width() * frac, rect.bottom()),
                            );
                            painter.rect_filled(fill_rect, 5.0, ACCENT.gamma_multiply(0.75));
                        }
                        // Continuous sweeping bar highlight across the track
                        let t = (ui.input(|i| i.time) * 0.75) as f32;
                        let sweep_w = (rect.width() * 0.24).clamp(48.0, 140.0);
                        let phase = t.fract();
                        let sx0 = (rect.left() - sweep_w) + (rect.width() + sweep_w) * phase;
                        let sx1 = sx0 + sweep_w;
                        let clamped = egui::Rect::from_min_max(
                            egui::pos2(sx0.max(rect.left()), rect.top()),
                            egui::pos2(sx1.min(rect.right()), rect.bottom()),
                        );
                        if clamped.width() > 0.5 {
                            painter.rect_filled(clamped, 5.0, ACCENT);
                        }
                        ui.ctx().request_repaint();

                        if !prog.current_file.is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.weak("Current:");
                                ui.monospace(&prog.current_file);
                            });
                        }
                    });
                }

                if let Some(report) = &state.scan_report {
                    ui.add_space(8.0);
                    let summary_color = if report.detections.is_empty() { GOOD } else { BAD };
                    status_badge(
                        ui,
                        &format!(
                            "Scanned {} files · {} detections · YARA-X rules: {} · Housecat Security Engine: {}",
                            report.files_scanned,
                            report.detections.len(),
                            report.yara_rules_loaded,
                            if report.engine_used { "Active" } else { "Skipped" }
                        ),
                        summary_color,
                    );
                    for note in &report.notes {
                        ui.weak(note);
                    }
                    if !report.detections.is_empty() {
                        ui.add_space(6.0);
                        let vt_on = state.settings.virustotal_enabled();
                        let mut vt_request: Option<String> = None;
                        let mut quarantine_request: Option<(String, String, String)> = None;
                        egui::Grid::new("av_detections_grid")
                            .num_columns(4)
                            .striped(true)
                            .spacing([10.0, 4.0])
                            .show(ui, |ui| {
                                ui.strong("Engine");
                                ui.strong("Rule / Signature");
                                ui.strong("File Path");
                                ui.strong("Actions");
                                ui.end_row();
                                for det in &report.detections {
                                    status_badge(ui, &det.engine, BAD);
                                    ui.label(&det.rule);
                                    ui.monospace(&det.path);
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Quarantine").clicked() {
                                            quarantine_request = Some((
                                                det.path.clone(),
                                                det.rule.clone(),
                                                det.engine.clone(),
                                            ));
                                        }
                                        if vt_on {
                                            if let Some(res) = state.vt_results.get(&det.path) {
                                                match res {
                                                    Ok(v) => ui.label(v.summary()),
                                                    Err(e) => ui.weak(e),
                                                };
                                            } else if state.vt_pending.contains(&det.path) {
                                                ui.weak("Checking VT…");
                                            } else if ui.small_button("VirusTotal").clicked() {
                                                vt_request = Some(det.path.clone());
                                            }
                                        }
                                    });
                                    ui.end_row();
                                }
                            });
                        if let Some((path, rule, engine)) = quarantine_request {
                            match QuarantineVault::open_default().and_then(|v| {
                                v.quarantine_file(
                                    std::path::Path::new(&path),
                                    &rule,
                                    &engine,
                                    "Quarantined (On-Demand)",
                                )
                            }) {
                                Ok(_) => {
                                    state.refresh_quarantine();
                                    state.status_notice =
                                        Some((GOOD, format!("Quarantined {path}")));
                                }
                                Err(e) => {
                                    state.status_notice =
                                        Some((BAD, format!("Quarantine failed: {e}")));
                                }
                            }
                        }
                        if let Some(path) = vt_request {
                            state.start_vt_file_lookup(path, ui.ctx());
                        }
                    }
                }
            });

            ui.add_space(6.0);

            // 3. Quarantine Vault
            crate::theme::card(ui, "Quarantine Vault", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        &format!("Isolated threats: {}", state.quarantine_items.len()),
                        if state.quarantine_items.is_empty() {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    if ui.small_button("Refresh").clicked() {
                        state.refresh_quarantine();
                    }
                    if !state.quarantine_items.is_empty()
                        && ui.small_button("Empty Quarantine").clicked()
                    {
                        match QuarantineVault::open_default().and_then(|v| v.empty()) {
                            Ok(n) => {
                                state.refresh_quarantine();
                                state.status_notice = Some((
                                    GOOD,
                                    format!("Permanently deleted {n} quarantined item(s)."),
                                ));
                            }
                            Err(e) => {
                                state.status_notice =
                                    Some((BAD, format!("Could not empty quarantine: {e}")));
                            }
                        }
                    }
                });
                ui.add_space(4.0);
                if state.quarantine_items.is_empty() {
                    ui.weak("Quarantine Vault is empty. Threats blocked by real-time protection or on-demand scans are safely isolated here.");
                } else {
                    let mut restore_id: Option<(String, bool, String)> = None;
                    let mut delete_id: Option<String> = None;
                    egui::Grid::new("quarantine_vault_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Threat");
                            ui.strong("Engine");
                            ui.strong("Original Path");
                            ui.strong("Size");
                            ui.strong("Actions");
                            ui.end_row();
                            for item in &state.quarantine_items {
                                ui.colored_label(
                                    crate::theme::text_color(ui, BAD),
                                    &item.threat_name,
                                );
                                ui.label(&item.engine);
                                ui.monospace(&item.original_path);
                                ui.label(format_bytes(item.size_bytes as f64));
                                ui.horizontal(|ui| {
                                    if ui.small_button("Restore").clicked() {
                                        restore_id = Some((
                                            item.id.clone(),
                                            false,
                                            item.original_path.clone(),
                                        ));
                                    }
                                    if ui.small_button("Restore & Exclude").clicked() {
                                        restore_id = Some((
                                            item.id.clone(),
                                            true,
                                            item.original_path.clone(),
                                        ));
                                    }
                                    if ui.small_button("Delete").clicked() {
                                        delete_id = Some(item.id.clone());
                                    }
                                });
                                ui.end_row();
                            }
                        });
                    if let Some((id, add_excl, orig_path)) = restore_id {
                        if add_excl {
                            state.exclusions.add_path(&orig_path);
                            let _ = state.exclusions.save();
                            if let Some(rt) = &state.realtime {
                                rt.reload_exclusions();
                            }
                        }
                        match QuarantineVault::open_default().and_then(|v| v.restore(&id)) {
                            Ok(dest) => {
                                state.refresh_quarantine();
                                state.status_notice = Some((
                                    GOOD,
                                    format!(
                                        "Restored {}{}",
                                        dest.display(),
                                        if add_excl {
                                            " and added to exclusions"
                                        } else {
                                            ""
                                        }
                                    ),
                                ));
                            }
                            Err(e) => {
                                state.status_notice =
                                    Some((BAD, format!("Restore failed: {e}")));
                            }
                        }
                    }
                    if let Some(id) = delete_id {
                        match QuarantineVault::open_default().and_then(|v| v.delete(&id)) {
                            Ok(()) => {
                                state.refresh_quarantine();
                                state.status_notice =
                                    Some((GOOD, "Quarantined item permanently deleted.".into()));
                            }
                            Err(e) => {
                                state.status_notice =
                                    Some((BAD, format!("Delete failed: {e}")));
                            }
                        }
                    }
                }
            });

            ui.add_space(6.0);

            // 4. Watched Folders & Exclusions
            crate::theme::card(ui, "Watched Folders & Exclusions", |ui| {
                ui.strong("Smart Protection Watched Folders");
                ui.weak(format!(
                    "Monitoring {} folder(s): {}",
                    rt_stats.watched_folders.len(),
                    if rt_stats.watched_folders.is_empty() {
                        "None (File Shield paused)".to_owned()
                    } else {
                        rt_stats.watched_folders.join(" · ")
                    }
                ));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let has_c = state
                        .settings
                        .extra_watched_paths
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(r"C:\"));
                    if ui
                        .button(if has_c {
                            "Remove C:\\ (Full Drive)"
                        } else {
                            "+ Watch C:\\ (Full Drive)"
                        })
                        .clicked()
                    {
                        if has_c {
                            state
                                .settings
                                .extra_watched_paths
                                .retain(|p| !p.eq_ignore_ascii_case(r"C:\"));
                        } else {
                            state.settings.extra_watched_paths.push(r"C:\".into());
                        }
                        state.persist_settings();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_watch_input)
                            .hint_text("Add custom folder to watch…")
                            .desired_width(240.0),
                    );
                    if ui.button("Add folder").clicked() {
                        let p = state.new_watch_input.trim().to_owned();
                        if !p.is_empty()
                            && !state
                                .settings
                                .extra_watched_paths
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(&p))
                        {
                            state.settings.extra_watched_paths.push(p);
                            state.new_watch_input.clear();
                            state.persist_settings();
                        }
                    }
                });
                if !state.settings.extra_watched_paths.is_empty() {
                    let mut remove_watch: Option<String> = None;
                    ui.horizontal_wrapped(|ui| {
                        ui.weak("Custom watched:");
                        for w in &state.settings.extra_watched_paths {
                            if ui.small_button(format!("✕ {w}")).clicked() {
                                remove_watch = Some(w.clone());
                            }
                        }
                    });
                    if let Some(w) = remove_watch {
                        state
                            .settings
                            .extra_watched_paths
                            .retain(|x| !x.eq_ignore_ascii_case(&w));
                        state.persist_settings();
                    }
                }

                ui.add_space(8.0);
                ui.strong("Trusted Exclusions (Paths, Folders, or SHA-256)");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_excl_input)
                            .hint_text("File path, folder path, or 64-char SHA-256…")
                            .desired_width(320.0),
                    );
                    if ui.button("Add exclusion").clicked() {
                        let raw = state.new_excl_input.trim().to_owned();
                        if !raw.is_empty() {
                            if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
                                state.exclusions.add_sha256(&raw);
                            } else {
                                state.exclusions.add_path(&raw);
                            }
                            let _ = state.exclusions.save();
                            if let Some(rt) = &state.realtime {
                                rt.reload_exclusions();
                            }
                            state.new_excl_input.clear();
                        }
                    }
                });
                if state.exclusions.paths.is_empty() && state.exclusions.sha256s.is_empty() {
                    ui.weak("No exclusions configured.");
                } else {
                    let mut rm_path: Option<String> = None;
                    let mut rm_hash: Option<String> = None;
                    ui.horizontal_wrapped(|ui| {
                        for p in &state.exclusions.paths {
                            if ui.small_button(format!("✕ {p}")).clicked() {
                                rm_path = Some(p.clone());
                            }
                        }
                        for h in &state.exclusions.sha256s {
                            let short = &h[..12.min(h.len())];
                            if ui.small_button(format!("✕ sha256:{short}…")).clicked() {
                                rm_hash = Some(h.clone());
                            }
                        }
                    });
                    if let Some(p) = rm_path {
                        state.exclusions.remove_path(&p);
                        let _ = state.exclusions.save();
                        if let Some(rt) = &state.realtime {
                            rt.reload_exclusions();
                        }
                    }
                    if let Some(h) = rm_hash {
                        state.exclusions.remove_sha256(&h);
                        let _ = state.exclusions.save();
                        if let Some(rt) = &state.realtime {
                            rt.reload_exclusions();
                        }
                    }
                }
            });

            ui.add_space(6.0);

            // 5. Recent Protection Activity
            crate::theme::card(ui, "Recent Real-Time Protection Activity", |ui| {
                if rt_stats.recent_events.is_empty() {
                    ui.weak("No threats blocked during this session. Real-Time File Shield and Execution Blocker are actively monitoring in the background.");
                } else {
                    egui::Grid::new("realtime_activity_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Event");
                            ui.strong("Threat");
                            ui.strong("Engine");
                            ui.strong("Action");
                            ui.strong("Path");
                            ui.end_row();
                            for ev in &rt_stats.recent_events {
                                status_badge(ui, &ev.kind, BAD);
                                ui.label(&ev.threat_name);
                                ui.label(&ev.engine);
                                status_badge(ui, &ev.action, WARN);
                                ui.monospace(&ev.path);
                                ui.end_row();
                            }
                        });
                }
            });
        });
}

pub fn show_security_updates(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    egui::ScrollArea::vertical()
        .id_salt("security_updates_scroll")
        .show(ui, |ui| {
            // Master Update Controls
            crate::theme::card(ui, "Security Definition & Rule Updates", |ui| {
                ui.horizontal_wrapped(|ui| {
                    let busy = state.sig_busy || state.feed_busy;
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(
                                RichText::new(if busy {
                                    "Updating signatures & threat feeds…"
                                } else {
                                    "Update all signatures now"
                                })
                                .strong(),
                            ),
                        )
                        .clicked()
                    {
                        state.start_signature_update(ui.ctx());
                        if state.settings.abuse_ch_feed_enabled {
                            state.start_feed_update(ui.ctx());
                        }
                    }
                    let mut auto = state.settings.auto_update_signatures_hourly;
                    if ui
                        .checkbox(&mut auto, "Automatically check & update every hour")
                        .changed()
                    {
                        state.settings.auto_update_signatures_hourly = auto;
                        state.persist_settings();
                    }
                });
                if let Some((color, msg)) = &state.status_notice {
                    ui.add_space(4.0);
                    ui.colored_label(crate::theme::text_color(ui, *color), msg);
                }
                if !state.sig_status.last_message.is_empty() {
                    ui.add_space(2.0);
                    ui.weak(&state.sig_status.last_message);
                }
            });

            ui.add_space(6.0);

            // Housecat Security Engine Signatures
            crate::theme::card(ui, "Housecat Security Engine Signatures", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if !state.settings.clamav_enabled {
                            "Engine: Disabled in Settings"
                        } else if state.sig_status.engine_ready {
                            "Engine: Bundled & Ready"
                        } else {
                            "Engine: Runtime Missing"
                        },
                        if state.settings.clamav_enabled && state.sig_status.engine_ready {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                    let total_bytes: u64 = state
                        .sig_status
                        .engine_db_files
                        .iter()
                        .map(|f| f.bytes)
                        .sum();
                    status_badge(
                        ui,
                        &format!(
                            "Database: {} files ({})",
                            state.sig_status.engine_db_files.len(),
                            format_bytes(total_bytes as f64)
                        ),
                        if state.sig_status.engine_db_files.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                });
                ui.add_space(4.0);
                if let Some(db_dir) = wtm_core::av::engine_db_dir() {
                    ui.weak(format!("Database folder: {}", db_dir.display()));
                }
                if state.sig_status.engine_db_files.is_empty() {
                    ui.add_space(4.0);
                    ui.weak("No signature database files downloaded yet. Click 'Update all signatures now' to fetch the latest definitions.");
                } else {
                    ui.add_space(4.0);
                    egui::Grid::new("engine_db_files_grid")
                        .num_columns(2)
                        .striped(true)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Database File");
                            ui.strong("Size");
                            ui.end_row();
                            for f in &state.sig_status.engine_db_files {
                                ui.monospace(&f.name);
                                ui.weak(format_bytes(f.bytes as f64));
                                ui.end_row();
                            }
                        });
                }
            });

            ui.add_space(6.0);

            // YARA-X Signatures
            crate::theme::card(ui, "YARA-X Behavioral & Script Signatures", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        if state.settings.yara_enabled {
                            "YARA-X: Active"
                        } else {
                            "YARA-X: Disabled"
                        },
                        if state.settings.yara_enabled { GOOD } else { WARN },
                    );
                    status_badge(
                        ui,
                        &format!("Total rules: {}", state.sig_status.yara_rule_count),
                        GOOD,
                    );
                    status_badge(
                        ui,
                        &format!("Built-in: {}", state.sig_status.yara_builtin_count),
                        ACCENT,
                    );
                    status_badge(
                        ui,
                        &format!("Community feed: {}", state.sig_status.yara_community_count),
                        if state.sig_status.yara_community_count > 0 {
                            GOOD
                        } else {
                            WARN
                        },
                    );
                });
                ui.add_space(4.0);
                if let Some(dir) = wtm_core::av::signatures_dir().map(|d| d.join("yara")) {
                    ui.weak(format!("Rules folder: {}", dir.display()));
                }
                ui.weak("Subscribes to 6 curated, low-false-positive Nextron Signature-Base feeds updated automatically every hour.");
                if !state.sig_status.yara_feeds.is_empty() {
                    ui.add_space(6.0);
                    egui::Grid::new("yara_feeds_grid")
                        .num_columns(4)
                        .striped(true)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Feed");
                            ui.strong("Category");
                            ui.strong("Rules");
                            ui.strong("Status");
                            ui.end_row();
                            for feed in &state.sig_status.yara_feeds {
                                ui.label(&feed.label);
                                ui.weak(&feed.category);
                                ui.monospace(feed.rule_count.to_string());
                                status_badge(
                                    ui,
                                    if feed.downloaded { "Synced" } else { "Pending" },
                                    if feed.downloaded { GOOD } else { WARN },
                                );
                                ui.end_row();
                            }
                        });
                }
            });

            ui.add_space(6.0);

            // abuse.ch Threat-Intel Feed
            crate::theme::card(ui, "abuse.ch Threat-Intel Network Feed", |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_badge(
                        ui,
                        &format!("C2 IPs: {}", state.threat_feed.malicious_ips.len()),
                        if state.threat_feed.malicious_ips.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                    status_badge(
                        ui,
                        &format!(
                            "Malicious domains: {}",
                            state.threat_feed.malicious_domains.len()
                        ),
                        if state.threat_feed.malicious_domains.is_empty() {
                            WARN
                        } else {
                            GOOD
                        },
                    );
                    if ui
                        .add_enabled(
                            !state.feed_busy,
                            egui::Button::new(if state.feed_busy {
                                "Refreshing…"
                            } else {
                                "Refresh feed"
                            }),
                        )
                        .clicked()
                    {
                        state.start_feed_update(ui.ctx());
                    }
                });
                ui.add_space(4.0);
                ui.weak("Combines Feodo Tracker botnet C2 IPs and URLhaus malicious domains for local Network activity matching.");
            });
        });
}

pub fn show_threat_heuristics(
    ui: &mut Ui,
    data: &Data,
    state: &mut SecurityCenterState,
    cmds: &mut Vec<UiCommand>,
) {
    state.poll_background(ui.ctx());
    state.poll_heuristics(data, ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let findings: Vec<HeuristicFinding> = data
        .snapshot
        .as_ref()
        .map(|snap| {
            wtm_core::heuristics::analyze_processes(
                &snap.processes,
                &data.image_paths,
                &data.command_lines,
            )
            .into_iter()
            .filter(|f| !state.heuristic_exceptions.is_excepted(f))
            .collect()
        })
        .unwrap_or_default();

    egui::ScrollArea::vertical()
        .id_salt("heuristics_page_scroll")
        .show(ui, |ui| {
            // 1. Halted HIGH/CRITICAL Process Trees Awaiting User Decision
            if !state.pending_holds.is_empty() {
                let mut decision_req: Option<(String, HeuristicDecision)> = None;
                crate::theme::card(ui, "Halted Processes — Action Required", |ui| {
                    ui.colored_label(
                        crate::theme::text_color(ui, BAD),
                        "HIGH / CRITICAL behavioral detections have been suspended in memory (parent & children) pending your decision:",
                    );
                    ui.add_space(6.0);
                    for hold in &state.pending_holds {
                        let pids_str: Vec<String> =
                            hold.held_pids.iter().map(u32::to_string).collect();
                        crate::theme::panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_badge(
                                    ui,
                                    hold.finding.severity.label(),
                                    severity_color(hold.finding.severity),
                                );
                                ui.strong(format!(
                                    "{} (PID {})",
                                    hold.finding.name, hold.finding.pid
                                ));
                                ui.weak(format!(
                                    "{} · Suspended PIDs: {}",
                                    hold.finding.rule_id,
                                    pids_str.join(", ")
                                ));
                            });
                            ui.label(&hold.finding.explanation);
                            if !hold.finding.execution_chain.is_empty() {
                                ui.weak(format!(
                                    "Execution chain: {}",
                                    hold.finding.execution_chain.join(" → ")
                                ));
                            }
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("Allow Once").clicked() {
                                    decision_req =
                                        Some((hold.id.clone(), HeuristicDecision::AllowOnce));
                                }
                                if ui.button("Allow & Add Exception").clicked() {
                                    decision_req = Some((
                                        hold.id.clone(),
                                        HeuristicDecision::AllowAndExclude,
                                    ));
                                }
                                if ui
                                    .button(
                                        RichText::new("Block (Terminate)")
                                            .color(crate::theme::text_color(ui, BAD)),
                                    )
                                    .clicked()
                                {
                                    decision_req =
                                        Some((hold.id.clone(), HeuristicDecision::Block));
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
                if let Some((id, dec)) = decision_req {
                    state.resolve_heuristic_hold(&id, dec);
                }
                ui.add_space(6.0);
            }

            // 2. Live Execution-Chain & Process-Tree Heuristics
            crate::theme::card(
                ui,
                "Live Execution-Chain & Process-Tree Heuristics (LOLBAS / Sigma / Known-Safe)",
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.heuristics_filter)
                                .hint_text("Filter by process, rule, chain, or command line…")
                                .desired_width(300.0),
                        );
                        status_badge(
                            ui,
                            &format!("{} active behavioral findings", findings.len()),
                            if findings.is_empty() { GOOD } else { WARN },
                        );
                        status_badge(
                            ui,
                            &format!("{} halted in memory", state.pending_holds.len()),
                            if state.pending_holds.is_empty() {
                                GOOD
                            } else {
                                BAD
                            },
                        );
                    });
                    if let Some((color, msg)) = &state.status_notice {
                        ui.add_space(4.0);
                        ui.colored_label(crate::theme::text_color(ui, *color), msg);
                    }
                    ui.add_space(6.0);

                    let filter = state.heuristics_filter.trim().to_ascii_lowercase();
                    let vt_on = state.settings.virustotal_enabled();
                    let mut vt_request: Option<String> = None;

                    let mut shown = 0usize;
                    for f in &findings {
                        let chain_text = f.execution_chain.join(" → ");
                        if !filter.is_empty()
                            && !f.name.to_ascii_lowercase().contains(&filter)
                            && !f.rule_id.to_ascii_lowercase().contains(&filter)
                            && !chain_text.to_ascii_lowercase().contains(&filter)
                            && !f.cmdline.to_ascii_lowercase().contains(&filter)
                        {
                            continue;
                        }
                        shown += 1;
                        crate::theme::panel(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_badge(ui, f.severity.label(), severity_color(f.severity));
                                status_badge(ui, &f.category, ACCENT);
                                ui.strong(format!("{} (PID {})", f.name, f.pid));
                                ui.weak(&f.rule_id);
                            });
                            ui.label(&f.explanation);
                            if !chain_text.is_empty() {
                                ui.weak(format!("Execution chain: {chain_text}"));
                            }
                            if !f.path.is_empty() {
                                ui.monospace(&f.path);
                            }
                            if !f.cmdline.is_empty() {
                                ui.weak(format!("Command line: {}", f.cmdline));
                            }
                            if vt_on && !f.path.is_empty() {
                                ui.horizontal(|ui| {
                                    if let Some(res) = state.vt_results.get(&f.path) {
                                        match res {
                                            Ok(v) => {
                                                let c = if v.malicious > 0 { BAD } else { GOOD };
                                                status_badge(
                                                    ui,
                                                    &format!("VirusTotal: {}", v.summary()),
                                                    c,
                                                );
                                            }
                                            Err(e) => {
                                                ui.weak(format!("VirusTotal: {e}"));
                                            }
                                        }
                                    } else if state.vt_pending.contains(&f.path) {
                                        ui.weak("Checking VirusTotal hash…");
                                    } else if ui
                                        .small_button("Check SHA-256 on VirusTotal")
                                        .clicked()
                                    {
                                        vt_request = Some(f.path.clone());
                                    }
                                });
                            }
                        });
                        ui.add_space(4.0);
                    }
                    if shown == 0 {
                        ui.weak("No suspicious process execution chains or LOLBAS/Sigma patterns detected right now.");
                    }

                    if let Some(path) = vt_request {
                        state.start_vt_file_lookup(path, ui.ctx());
                    }
                },
            );

            ui.add_space(6.0);

            // 3. Last 24 Hours Detections Log
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            state.heuristic_log.prune_older_than_24h(now);
            crate::theme::card(ui, "Behavioral Detections — Last 24 Hours", |ui| {
                status_badge(
                    ui,
                    &format!("{} detection(s) in last 24h", state.heuristic_log.entries.len()),
                    if state.heuristic_log.entries.is_empty() {
                        GOOD
                    } else {
                        WARN
                    },
                );
                ui.add_space(4.0);
                if state.heuristic_log.entries.is_empty() {
                    ui.weak("No behavioral detections logged in the past 24 hours.");
                } else {
                    egui::Grid::new("heuristics_24h_log_grid")
                        .num_columns(6)
                        .striped(true)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Age");
                            ui.strong("Severity");
                            ui.strong("Process");
                            ui.strong("Rule");
                            ui.strong("Status");
                            ui.strong("Detail");
                            ui.end_row();
                            for entry in &state.heuristic_log.entries {
                                let age_secs = now.saturating_sub(entry.detected_at_unix);
                                let age_str = if age_secs < 60 {
                                    format!("{age_secs}s ago")
                                } else if age_secs < 3600 {
                                    format!("{}m ago", age_secs / 60)
                                } else {
                                    format!("{}h ago", age_secs / 3600)
                                };
                                ui.weak(age_str);
                                status_badge(
                                    ui,
                                    entry.severity.label(),
                                    severity_color(entry.severity),
                                );
                                ui.label(format!("{} ({})", entry.name, entry.pid));
                                ui.monospace(&entry.rule_id);
                                ui.label(&entry.status);
                                ui.weak(&entry.explanation);
                                ui.end_row();
                            }
                        });
                }
            });

            if !state.heuristic_exceptions.entries.is_empty() {
                ui.add_space(6.0);
                let mut rm_exc: Option<(String, String)> = None;
                crate::theme::card(ui, "Behavioral Exceptions", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for (rule, target) in &state.heuristic_exceptions.entries {
                            if ui.small_button(format!("✕ {rule} :: {target}")).clicked() {
                                rm_exc = Some((rule.clone(), target.clone()));
                            }
                        }
                    });
                });
                if let Some((r, t)) = rm_exc {
                    state.heuristic_exceptions.remove(&r, &t);
                }
            }
        });
}
