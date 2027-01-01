//! Dedicated Security Center views:
//! - Security Overview (OS Security Posture Audit, engine status, VirusTotal & quiet alerts)
//! - Packet & Connection Trace (Tier 1 TCP/UDP flows + abuse.ch Threat-Intel + Firewall block)
//! - Virus Scanner & Real-Time Protection (YARA-X + default-on ClamAV + hourly signature updater)
//! - Threat Heuristics (execution-chain & process-tree analysis + optional VirusTotal lookup)

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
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
use wtm_core::vault_guard::{VaultDecision, VaultGuardEngine, VaultGuardReport, VaultHold};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FirewallTab {
    #[default]
    Apps,
    Connections,
    Ports,
    Rules,
}

#[derive(Debug, Clone)]
pub struct PendingHeuristicHold {
    pub id: String,
    pub finding: HeuristicFinding,
    pub held_pids: Vec<u32>,
}

enum WorkerEvent {
    #[cfg_attr(test, expect(dead_code))]
    StartupHydrated {
        coexistence: wtm_core::av_coexistence::CoexistenceReport,
        sig_status: SignatureStatus,
        quarantine_items: Vec<QuarantineItem>,
        self_defense: wtm_core::self_defense::SelfDefenseState,
        main_ok: bool,
        wd_ok: bool,
    },
    SelfDefensePolled {
        state: Option<wtm_core::self_defense::SelfDefenseState>,
        main_ok: bool,
        wd_ok: bool,
    },
    PostureUpdated(PostureReport),
    QuarantineUpdated(Vec<QuarantineItem>),
    FeedUpdated(Result<ThreatIntelFeed, String>),
    SignatureUpdateProgress(wtm_core::av::SignatureUpdateProgress),
    SignaturesUpdated(SignatureStatus),
    ScanProgress(ScanProgress),
    ScanFinished(AvScanReport),
    RealtimeAlert(ProtectionEvent),
    VaultGuardAlert(VaultHold),
    HeuristicToastAction {
        hold_id: String,
        action: String,
    },
    VaultToastAction {
        hold_id: String,
        action: String,
    },
    VtResult {
        key: String,
        result: Result<VtVerdict, String>,
    },
    DnsUpdated(wtm_core::dns_monitor::DnsSnapshot),
    FwRulesUpdated {
        rules: Vec<wtm_core::firewall::FirewallRuleInfo>,
        profiles: Option<(bool, bool, bool)>,
    },
    FwYaraVerdict {
        path: String,
        name: String,
        match_name: Option<String>,
    },
}

pub struct SecurityCenterState {
    pub settings: SecuritySettings,
    pub coexistence: wtm_core::av_coexistence::CoexistenceReport,
    pub posture: Option<PostureReport>,
    posture_busy: bool,
    pub vt_key_input: String,
    pub status_notice: Option<(Color32, String)>,

    // Firewall, DNS analysis & abuse.ch feed
    pub firewall_tab: FirewallTab,
    pub packet_filter: String,
    pub threats_only: bool,
    pub threat_feed: ThreatIntelFeed,
    pub feed_busy: bool,
    pub feed_error: Option<String>,
    last_feed_sync: Option<Instant>,
    pub dns_snapshot: wtm_core::dns_monitor::DnsSnapshot,
    dns_busy: bool,
    last_dns_sync: Option<Instant>,
    pub fw_rules: Vec<wtm_core::firewall::FirewallRuleInfo>,
    pub fw_rules_all: bool,
    pub fw_profiles: Option<(bool, bool, bool)>,
    fw_busy: bool,
    last_fw_sync: Option<Instant>,
    pub fw_expanded_apps: HashSet<String>,
    pub fw_custom_ip: String,
    fw_yara_rules: Arc<OnceLock<Arc<wtm_core::av::CompiledYaraRuleSet>>>,
    fw_yara_scanned: HashSet<String>,
    pub fw_yara_blocked: HashMap<String, String>,
    fw_auto_blocked_ips: HashSet<String>,
    last_fw_conns_sig: (usize, usize),

    // Anti-Virus (Real-Time Shield, Execution Blocker, Quarantine, On-Demand Scanner)
    pub scan_path: String,
    pub scan_busy: bool,
    pub scan_progress: Option<ScanProgress>,
    scan_cancel: Option<Arc<AtomicBool>>,
    pub scan_report: Option<AvScanReport>,
    pub sig_status: SignatureStatus,
    pub sig_busy: bool,
    pub sig_progress: Option<wtm_core::av::SignatureUpdateProgress>,
    pub last_sig_check_unix: u64,
    last_sig_sync: Option<Instant>,
    realtime: Option<RealtimeAvEngine>,
    realtime_starting: bool,
    pub quarantine_items: Vec<QuarantineItem>,
    quarantine_busy: bool,
    pub exclusions: Exclusions,
    pub new_watch_input: String,
    pub new_excl_input: String,

    // Infostealer Vault Guard (cookie, login token & launcher isolation)
    local_vault_guard: Option<VaultGuardEngine>,
    vault_guard_starting: bool,
    offline_vault_preview: Option<VaultGuardReport>,
    pub new_vault_label: String,
    pub new_vault_folder: String,
    pub new_vault_exes: String,

    // Threat Heuristics & VirusTotal verdicts
    pub heuristics_filter: String,
    pub vt_results: HashMap<String, Result<VtVerdict, String>>,
    pub vt_pending: HashSet<String>,
    notified_alerts: HashSet<String>,
    pub heuristic_log: HeuristicLog,
    pub heuristic_exceptions: HeuristicExceptions,
    exceptions_gen: usize,
    cached_heuristics_key: Option<(u64, usize)>,
    cached_findings: Vec<HeuristicFinding>,
    pub pending_holds: Vec<PendingHeuristicHold>,
    allowed_once: HashSet<String>,
    last_heuristics_poll: Option<Instant>,
    /// When set, all real-time protection modules are paused until this instant
    /// and automatically re-enable once the 1-hour timer expires.
    pub protection_paused_until: Option<Instant>,
    paused_saved_flags: Option<(bool, bool, bool)>,
    pub self_defense: wtm_core::self_defense::SelfDefenseState,
    pub sd_main_running: bool,
    pub sd_watchdog_running: bool,
    sd_poll_busy: bool,
    last_sd_poll: Option<Instant>,
    service_report: Option<wtm_ipc::ServiceSecurityReport>,
    synced_service_rev: u64,
    service_admin: bool,
    pending_ipc_actions: Vec<wtm_ipc::SecurityAction>,
    toasted_service_holds: HashSet<String>,

    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
}

impl Default for SecurityCenterState {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        let settings = SecuritySettings::load();
        let threat_feed = ThreatIntelFeed::load_cached();
        let exclusions = Exclusions::load();
        let self_defense = wtm_core::self_defense::SelfDefenseState::load();

        #[cfg(not(test))]
        {
            let tx_init = tx.clone();
            let _ = std::thread::Builder::new()
                .name("hck-sec-init".into())
                .spawn(move || {
                    let sd = wtm_core::self_defense::SelfDefenseState::ensure_active_on_startup();
                    let (main_ok, wd_ok) = wtm_core::self_defense::service_health();
                    let coexistence = wtm_core::av_coexistence::detect_running();
                    let sig_status = wtm_core::av::current_signature_status();
                    let quarantine_items = QuarantineVault::open_default()
                        .map(|v| v.list())
                        .unwrap_or_default();
                    let _ = tx_init.send(WorkerEvent::StartupHydrated {
                        coexistence,
                        sig_status,
                        quarantine_items,
                        self_defense: sd,
                        main_ok,
                        wd_ok,
                    });
                });
        }

        Self {
            settings,
            coexistence: wtm_core::av_coexistence::CoexistenceReport::default(),
            posture: None,
            posture_busy: false,
            vt_key_input: String::new(),
            status_notice: None,
            firewall_tab: FirewallTab::Apps,
            packet_filter: String::new(),
            threats_only: false,
            threat_feed,
            feed_busy: false,
            feed_error: None,
            last_feed_sync: None,
            dns_snapshot: wtm_core::dns_monitor::DnsSnapshot::default(),
            dns_busy: false,
            last_dns_sync: None,
            fw_rules: Vec::new(),
            fw_rules_all: false,
            fw_profiles: None,
            fw_busy: false,
            last_fw_sync: None,
            fw_expanded_apps: HashSet::new(),
            fw_custom_ip: String::new(),
            fw_yara_rules: Arc::new(OnceLock::new()),
            fw_yara_scanned: HashSet::new(),
            fw_yara_blocked: HashMap::new(),
            fw_auto_blocked_ips: HashSet::new(),
            last_fw_conns_sig: (0, 0),
            scan_path: std::env::var("USERPROFILE")
                .map(|u| format!(r"{u}\Downloads"))
                .unwrap_or_default(),
            scan_busy: false,
            scan_progress: None,
            scan_cancel: None,
            scan_report: None,
            sig_status: SignatureStatus::default(),
            sig_busy: false,
            sig_progress: None,
            last_sig_check_unix: 0,
            last_sig_sync: None,
            realtime: None,
            realtime_starting: false,
            quarantine_items: Vec::new(),
            quarantine_busy: false,
            exclusions,
            new_watch_input: String::new(),
            new_excl_input: String::new(),
            local_vault_guard: None,
            vault_guard_starting: false,
            offline_vault_preview: None,
            new_vault_label: String::new(),
            new_vault_folder: String::new(),
            new_vault_exes: String::new(),
            heuristics_filter: String::new(),
            vt_results: HashMap::new(),
            vt_pending: HashSet::new(),
            notified_alerts: HashSet::new(),
            heuristic_log: HeuristicLog::load(),
            heuristic_exceptions: HeuristicExceptions::load(),
            exceptions_gen: 0,
            cached_heuristics_key: None,
            cached_findings: Vec::new(),
            pending_holds: Vec::new(),
            allowed_once: HashSet::new(),
            last_heuristics_poll: None,
            protection_paused_until: None,
            paused_saved_flags: None,
            self_defense,
            sd_main_running: true,
            sd_watchdog_running: true,
            sd_poll_busy: false,
            last_sd_poll: Some(Instant::now()),
            service_report: None,
            synced_service_rev: 0,
            service_admin: false,
            pending_ipc_actions: Vec::new(),
            toasted_service_holds: HashSet::new(),
            tx,
            rx,
        }
    }
}

impl SecurityCenterState {
    /// True when `wtm-service` is actively running the 24/7 `LocalSystem`
    /// Real-Time AV and Threat Heuristics engine.
    pub fn is_service_managed(&self) -> bool {
        self.service_report
            .as_ref()
            .is_some_and(|r| r.active_in_service)
    }

    pub fn drain_ipc_actions(&mut self, out: &mut Vec<UiCommand>) {
        for act in self.pending_ipc_actions.drain(..) {
            out.push(UiCommand::SecurityAction(act));
        }
    }

    /// Synchronizes GUI Security Center state with the 24/7 `LocalSystem`
    /// `SecurityHub` in `wtm-service` when connected, or runs the local GUI
    /// fallback engine only when `wtm-service` is confirmed unavailable.
    pub fn sync_with_service(&mut self, data: &Data, ctx: &egui::Context) {
        self.service_admin = matches!(data.mode, Mode::Service { admin: true, .. });
        if let Some(rep) = &data.service_security
            && rep.active_in_service
        {
            // Stop any duplicate user-session engine off the UI thread so
            // `wtm-service` is the sole owner and joining worker threads never stalls rendering.
            if let Some(rt) = self.realtime.take() {
                std::thread::spawn(move || drop(rt));
            }
            if let Some(vg) = self.local_vault_guard.take() {
                std::thread::spawn(move || drop(vg));
            }
            if self.service_report.is_some()
                && data.service_security_rev != 0
                && self.synced_service_rev == data.service_security_rev
            {
                return;
            }
            self.synced_service_rev = data.service_security_rev;
            self.self_defense = rep.self_defense.clone();
            self.quarantine_items = rep.quarantine_items.clone();
            self.protection_paused_until = rep
                .paused_remaining_secs
                .map(|s| Instant::now() + Duration::from_secs(s));
            self.pending_holds = rep
                .pending_holds
                .iter()
                .map(|h| PendingHeuristicHold {
                    id: h.id.clone(),
                    finding: h.finding.clone(),
                    held_pids: h.held_pids.clone(),
                })
                .collect();

            // Surface interactive Windows 11 Allow/Block toasts once per new service hold.
            for h in &rep.pending_holds {
                if self.toasted_service_holds.insert(h.id.clone()) {
                    crate::backend::register_app_id();
                    let title = format!(
                        "Threat Halted ({}): {}",
                        h.finding.severity.label(),
                        h.finding.name
                    );
                    let body = format!(
                        "{} (PID {} · {} process(es) halted in memory)\nChoose Allow or Block.",
                        h.finding.explanation,
                        h.finding.pid,
                        h.held_pids.len().max(1)
                    );
                    let notif = crate::backend::security_action_notification(
                        &title,
                        &body,
                        self.settings.quiet_notifications,
                    );
                    let tx = self.tx.clone();
                    let ctx_clone = ctx.clone();
                    let id_for_thread = h.id.clone();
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
                }
            }
            // Surface interactive Windows 11 Allow Once / Allow always / Block toasts once per new service Data Defence hold.
            for vh in &rep.vault_guard.pending_holds {
                if self.toasted_service_holds.insert(vh.id.clone()) {
                    crate::backend::register_app_id();
                    let title = format!(
                        "Data Defence Blocked: {} → {}",
                        vh.process_name, vh.vault_label
                    );
                    let body = format!(
                        "{} (PID {}) tried to access {} and was paused.\nChoose Allow Once, Allow always, or Block.",
                        vh.process_name, vh.pid, vh.target_file
                    );
                    let notif = crate::backend::vault_action_notification(
                        &title,
                        &body,
                        self.settings.quiet_notifications,
                    );
                    let tx = self.tx.clone();
                    let ctx_clone = ctx.clone();
                    let id_for_thread = vh.id.clone();
                    std::thread::spawn(move || {
                        if let Ok(handle) = notif.show() {
                            handle.wait_for_action(|action| {
                                if matches!(action, "allow" | "allow_always" | "block") {
                                    let _ = tx.send(WorkerEvent::VaultToastAction {
                                        hold_id: id_for_thread.clone(),
                                        action: action.to_owned(),
                                    });
                                    ctx_clone.request_repaint();
                                }
                            });
                            crate::backend::clear_notification_center();
                        }
                    });
                }
            }
            self.service_report = Some(rep.clone());
            return;
        }
        self.service_report = None;
        self.synced_service_rev = 0;
        if matches!(data.mode, Mode::Local) {
            self.ensure_realtime_started(ctx);
            self.ensure_vault_guard_started(ctx);
        }
    }

    pub fn ensure_posture(&mut self, ctx: &egui::Context) {
        if self.posture.is_none() && !self.posture_busy {
            self.start_posture_audit(ctx);
        }
    }

    pub fn start_posture_audit(&mut self, ctx: &egui::Context) {
        if self.posture_busy {
            return;
        }
        self.posture_busy = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let report = wtm_core::security::audit_posture();
            let _ = tx.send(WorkerEvent::PostureUpdated(report));
            ctx.request_repaint();
        });
    }

    /// Starts the local fallback Real-Time File Shield, Execution Blocker, and
    /// resident Housecat Security Engine daemon when `wtm-service` is unavailable.
    pub fn ensure_realtime_started(&mut self, ctx: &egui::Context) {
        if self.realtime.is_some() || self.realtime_starting || self.is_service_managed() {
            return;
        }
        self.realtime_starting = true;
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
        self.realtime_starting = false;
    }

    pub fn ensure_vault_guard_started(&mut self, ctx: &egui::Context) {
        if self.local_vault_guard.is_some()
            || self.vault_guard_starting
            || self.is_service_managed()
        {
            return;
        }
        self.vault_guard_starting = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        let enabled = self.settings.vault_guard_enabled;
        let engine = VaultGuardEngine::start(enabled, move |hold| {
            let _ = tx.send(WorkerEvent::VaultGuardAlert(hold.clone()));
            ctx_clone.request_repaint();
        });
        self.local_vault_guard = Some(engine);
        self.vault_guard_starting = false;
    }

    pub fn vault_guard_report(&mut self) -> VaultGuardReport {
        if let Some(rep) = &self.service_report
            && rep.active_in_service
        {
            return rep.vault_guard.clone();
        }
        if let Some(vg) = &self.local_vault_guard {
            return vg.report();
        }
        let enabled = self.settings.vault_guard_enabled;
        let preview = self
            .offline_vault_preview
            .get_or_insert_with(|| VaultGuardEngine::offline_report(enabled));
        preview.enabled = enabled;
        preview.clone()
    }

    pub fn pending_vault_holds_count(&self) -> usize {
        if let Some(rep) = &self.service_report
            && rep.active_in_service
        {
            return rep.vault_guard.pending_holds.len();
        }
        self.local_vault_guard
            .as_ref()
            .map_or(0, |vg| vg.report().pending_holds.len())
    }

    pub fn set_vault_guard_enabled(&mut self, enabled: bool) {
        self.settings.vault_guard_enabled = enabled;
        let _ = self.settings.save();
        if let Some(p) = &mut self.offline_vault_preview {
            p.enabled = enabled;
        }
        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::SetVaultGuard { enabled });
        } else if let Some(vg) = &self.local_vault_guard {
            vg.set_enabled(enabled);
        }
        self.status_notice = Some((
            if enabled { GOOD } else { WARN },
            if enabled {
                "Data Defence enabled.".into()
            } else {
                "Data Defence turned off.".into()
            },
        ));
    }

    pub fn add_custom_vault_from_inputs(&mut self) {
        let folder = self.new_vault_folder.trim().to_owned();
        if folder.is_empty() {
            return;
        }
        let label = if self.new_vault_label.trim().is_empty() {
            std::path::Path::new(&folder)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Custom Vault")
                .to_owned()
        } else {
            self.new_vault_label.trim().to_owned()
        };
        let allowed_exes: Vec<String> = self
            .new_vault_exes
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();

        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::AddCustomVault {
                    label: label.clone(),
                    folder,
                    allowed_exes,
                });
            self.status_notice = Some((GOOD, format!("Protected folder added ({label}).")));
        } else if let Some(vg) = &self.local_vault_guard {
            match vg.add_custom_rule(label.clone(), folder, allowed_exes) {
                Ok(()) => {
                    self.offline_vault_preview = None;
                    self.status_notice =
                        Some((GOOD, format!("Protected folder added ({label}).")));
                }
                Err(e) => {
                    self.status_notice = Some((BAD, e));
                    return;
                }
            }
        } else {
            if let Err(e) =
                VaultGuardEngine::add_custom_rule_offline(label.clone(), folder, allowed_exes)
            {
                self.status_notice = Some((BAD, e));
                return;
            }
            self.offline_vault_preview = None;
            self.status_notice = Some((GOOD, format!("Protected folder added ({label}).")));
        }
        self.new_vault_label.clear();
        self.new_vault_folder.clear();
        self.new_vault_exes.clear();
    }

    pub fn remove_custom_vault(&mut self, id: &str) {
        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::RemoveCustomVault { id: id.to_owned() });
        } else if let Some(vg) = &self.local_vault_guard {
            vg.remove_custom_rule(id);
        } else {
            VaultGuardEngine::remove_custom_rule_offline(id);
        }
        self.offline_vault_preview = None;
        self.status_notice = Some((GOOD, "Removed custom protected folder.".into()));
    }

    pub fn whitelist_vault_app_always(&mut self, exe_path: &str) {
        let trimmed = exe_path.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.is_service_managed() && self.service_admin {
            if let Some(rep) = &mut self.service_report {
                let exists = rep.vault_guard.trusted_exceptions.iter().any(|e| {
                    e.vault_id == "*" && e.exe_path.eq_ignore_ascii_case(trimmed)
                });
                if !exists {
                    rep.vault_guard.trusted_exceptions.push(
                        wtm_core::vault_guard::TrustedVaultException {
                            vault_id: "*".to_owned(),
                            exe_path: trimmed.to_owned(),
                        },
                    );
                }
            }
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::AddVaultException {
                    vault_id: "*".to_owned(),
                    exe_path: trimmed.to_owned(),
                });
        } else if let Some(vg) = &self.local_vault_guard {
            vg.add_trusted_exception("*", trimmed);
        } else {
            VaultGuardEngine::add_trusted_exception_offline("*", trimmed);
        }
        self.offline_vault_preview = None;
        self.status_notice = Some((
            GOOD,
            format!("Allowed always through Data Defence: {trimmed}"),
        ));
    }

    pub fn remove_vault_exception(&mut self, vault_id: &str, exe_path: &str) {
        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::RemoveVaultException {
                    vault_id: vault_id.to_owned(),
                    exe_path: exe_path.to_owned(),
                });
        } else if let Some(vg) = &self.local_vault_guard {
            vg.remove_trusted_exception(vault_id, exe_path);
        } else {
            VaultGuardEngine::remove_trusted_exception_offline(vault_id, exe_path);
        }
        self.offline_vault_preview = None;
        self.status_notice = Some((GOOD, "Removed trusted app exception.".into()));
    }

    pub fn resolve_vault_hold(&mut self, hold_id: &str, decision: VaultDecision) {
        if self.is_service_managed() && self.service_admin {
            if let Some(rep) = &mut self.service_report {
                rep.vault_guard.pending_holds.retain(|h| h.id != hold_id);
            }
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::ResolveVaultHold {
                    hold_id: hold_id.to_owned(),
                    decision,
                });
            return;
        }
        if let Some(vg) = &self.local_vault_guard
            && let Some(msg) = vg.resolve_hold(hold_id, decision)
        {
            self.status_notice = Some((GOOD, msg));
        }
    }

    pub fn refresh_quarantine(&mut self, ctx: &egui::Context) {
        if self.quarantine_busy {
            return;
        }
        self.quarantine_busy = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let items = QuarantineVault::open_default()
                .map(|v| v.list())
                .unwrap_or_default();
            let _ = tx.send(WorkerEvent::QuarantineUpdated(items));
            ctx.request_repaint();
        });
    }

    pub fn realtime_stats(&self) -> RealtimeStats {
        if let Some(rep) = &self.service_report
            && rep.active_in_service
        {
            return rep.realtime.clone();
        }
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
                self.settings.vault_guard_enabled,
            ));
        }
        self.protection_paused_until = Some(Instant::now() + duration);
        self.settings.realtime_file_shield = false;
        self.settings.execution_blocker = false;
        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::PauseProtection {
                    seconds: duration.as_secs(),
                });
        } else {
            if let Some(rt) = &self.realtime {
                rt.update_config(RealtimeConfig::from(&self.settings));
            }
            if let Some(vg) = &self.local_vault_guard {
                vg.set_enabled(false);
            }
            if let Ok(sd) = wtm_core::self_defense::SelfDefenseState::pause_for(duration) {
                self.self_defense = sd;
            }
        }
        self.status_notice = Some((
            WARN,
            "All protection modules & Self-Defense paused for 1 hour (will automatically re-enable).".into(),
        ));
    }

    pub fn resume_all_protection(&mut self) {
        self.protection_paused_until = None;
        let (shield, exec, vg_on) = self
            .paused_saved_flags
            .take()
            .unwrap_or((true, true, true));
        self.settings.realtime_file_shield = shield;
        self.settings.execution_blocker = exec;
        self.settings.vault_guard_enabled = vg_on;
        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::ResumeProtection);
        } else {
            if let Some(rt) = &self.realtime {
                rt.update_config(RealtimeConfig::from(&self.settings));
            }
            if let Some(vg) = &self.local_vault_guard {
                vg.set_enabled(vg_on);
            }
            if let Ok(sd) = wtm_core::self_defense::SelfDefenseState::resume() {
                self.self_defense = sd;
            }
        }
        let _ = self.settings.save();
        self.status_notice = Some((GOOD, "Protection resumed.".into()));
    }

    /// Computes the concise security summary displayed in the Overview hero strip.
    pub fn overview_banner(&self) -> crate::overview::SecurityBanner {
        if let Some(until) = self.protection_paused_until {
            let rem_secs = until.saturating_duration_since(Instant::now()).as_secs();
            let rem_mins = rem_secs.div_ceil(60).max(1);
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: true,
                detail: format!("Paused · resumes in {rem_mins}m"),
            };
        }
        let vault_holds = self.pending_vault_holds_count();
        if vault_holds > 0 {
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: false,
                detail: format!("{vault_holds} Data Defence alert(s) paused for review"),
            };
        }
        let pending = self.pending_holds.len();
        if pending > 0 {
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: false,
                detail: format!("{pending} suspicious app(s) paused for review"),
            };
        }
        if !self.settings.realtime_file_shield || !self.settings.execution_blocker {
            return crate::overview::SecurityBanner {
                at_risk: true,
                paused: false,
                detail: "Real-time file or app protection is turned off".into(),
            };
        }
        let isolated = self.quarantine_items.len();
        let detail = if isolated > 0 {
            format!("Active · {isolated} item(s) in quarantine")
        } else {
            "Active · No threats found".into()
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
        // Periodically refresh live Self-Defense service health off the UI thread
        // (15s when connected to `wtm-service` since `SecurityIfChanged` already streams
        // `SelfDefenseState`; 5s in standalone local mode).
        let sd_poll_every = if self.is_service_managed() {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(5)
        };
        if !self.sd_poll_busy
            && self
                .last_sd_poll
                .is_none_or(|t| t.elapsed() >= sd_poll_every)
        {
            self.sd_poll_busy = true;
            self.last_sd_poll = Some(Instant::now());
            let load_disk_sd = !self.is_service_managed();
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let state = load_disk_sd.then(wtm_core::self_defense::SelfDefenseState::load);
                let (main_ok, wd_ok) = wtm_core::self_defense::service_health();
                let _ = tx.send(WorkerEvent::SelfDefensePolled {
                    state,
                    main_ok,
                    wd_ok,
                });
            });
        }
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::StartupHydrated {
                    coexistence,
                    sig_status,
                    quarantine_items,
                    self_defense,
                    main_ok,
                    wd_ok,
                } => {
                    if !self.settings.low_memory_user_override {
                        let want_low_mem = coexistence.has_third_party_av();
                        if self.settings.low_memory_mode != want_low_mem {
                            self.settings.low_memory_mode = want_low_mem;
                            let _ = self.settings.save();
                        }
                    }
                    self.coexistence = coexistence;
                    let disk_latest = sig_status
                        .yara_updated_at_unix
                        .max(sig_status.engine_updated_at_unix);
                    if self.last_sig_check_unix == 0 {
                        self.last_sig_check_unix = disk_latest;
                    }
                    let missing_defs = sig_status.yara_community_count == 0
                        || (self.settings.clamav_enabled && sig_status.engine_db_files.is_empty());
                    if !self.sig_busy {
                        self.sig_status = sig_status;
                    }
                    if !self.is_service_managed() {
                        self.quarantine_items = quarantine_items;
                        self.self_defense = self_defense;
                    }
                    self.sd_main_running = main_ok;
                    self.sd_watchdog_running = wd_ok;

                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    if disk_latest > 0
                        && !missing_defs
                        && now_unix.saturating_sub(disk_latest) < HOURLY.as_secs()
                    {
                        let elapsed = Duration::from_secs(now_unix.saturating_sub(disk_latest));
                        self.last_sig_sync = Some(
                            Instant::now()
                                .checked_sub(elapsed)
                                .unwrap_or_else(Instant::now),
                        );
                    } else if self.settings.auto_update_signatures_hourly {
                        self.start_housecat_security_update(ctx);
                    } else {
                        self.last_sig_sync = Some(Instant::now());
                    }
                }
                WorkerEvent::SelfDefensePolled {
                    state,
                    main_ok,
                    wd_ok,
                } => {
                    self.sd_poll_busy = false;
                    let changed =
                        self.sd_main_running != main_ok || self.sd_watchdog_running != wd_ok;
                    self.sd_main_running = main_ok;
                    self.sd_watchdog_running = wd_ok;
                    if let Some(sd) = state
                        && !self.is_service_managed()
                    {
                        let sd_changed = self.self_defense != sd;
                        self.self_defense = sd;
                        if changed || sd_changed {
                            ctx.request_repaint();
                        }
                    } else if changed {
                        ctx.request_repaint();
                    }
                    continue;
                }
                WorkerEvent::PostureUpdated(report) => {
                    self.posture_busy = false;
                    self.posture = Some(report);
                }
                WorkerEvent::QuarantineUpdated(items) => {
                    self.quarantine_busy = false;
                    self.quarantine_items = items;
                }
                WorkerEvent::FeedUpdated(Ok(feed)) => {
                    self.feed_busy = false;
                    self.feed_error = None;
                    let ips = feed.malicious_ips.len();
                    let domains = feed.malicious_domains.len();
                    self.threat_feed = feed;
                    self.last_fw_conns_sig = (0, 0);
                    self.status_notice = Some((
                        GOOD,
                        format!("Blocklist updated ({ips} IPs, {domains} domains)."),
                    ));
                }
                WorkerEvent::FeedUpdated(Err(e)) => {
                    self.feed_busy = false;
                    self.feed_error = Some(format!("Network blocklist check failed: {e}"));
                    self.status_notice = Some((WARN, format!("Blocklist update failed: {e}")));
                }
                WorkerEvent::SignatureUpdateProgress(prog) => {
                    self.sig_progress = Some(prog);
                }
                WorkerEvent::SignaturesUpdated(status) => {
                    self.sig_busy = false;
                    self.sig_progress = None;
                    self.last_sig_check_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    if status.had_error {
                        self.status_notice = Some((
                            BAD,
                            status
                                .error_detail
                                .clone()
                                .unwrap_or_else(|| "Security update check failed.".into()),
                        ));
                    } else if !status.last_message.is_empty() {
                        self.status_notice = Some((GOOD, status.last_message.clone()));
                    }
                    self.sig_status = status;
                    self.fw_yara_rules = Arc::new(OnceLock::new());
                    self.last_fw_conns_sig = (0, 0);
                    if self.is_service_managed() && self.service_admin {
                        self.pending_ipc_actions
                            .push(wtm_ipc::SecurityAction::ReloadSignatures);
                    } else if let Some(rt) = &self.realtime {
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
                    self.refresh_quarantine(ctx);
                    self.status_notice = Some((
                        BAD,
                        format!(
                            "{}: {} ({})",
                            ev.kind, ev.threat_name, ev.action
                        ),
                    ));
                }
                WorkerEvent::VaultGuardAlert(hold) => {
                    self.status_notice = Some((
                        BAD,
                        format!(
                            "Data Defence paused {} (PID {}) accessing {}.",
                            hold.process_name, hold.pid, hold.vault_label
                        ),
                    ));
                    if self.settings.notification_severity != AlertSeverity::Off {
                        crate::backend::register_app_id();
                        let title = format!(
                            "Data Defence Blocked: {} → {}",
                            hold.process_name, hold.vault_label
                        );
                        let body = format!(
                            "{} (PID {}) tried to read {} and was paused.\nChoose Allow Once, Allow always, or Block.",
                            hold.process_name, hold.pid, hold.target_file
                        );
                        let notif = crate::backend::vault_action_notification(
                            &title,
                            &body,
                            self.settings.quiet_notifications,
                        );
                        let tx = self.tx.clone();
                        let ctx_clone = ctx.clone();
                        let id_for_thread = hold.id;
                        std::thread::spawn(move || {
                            if let Ok(handle) = notif.show() {
                                handle.wait_for_action(|action| {
                                    if matches!(action, "allow" | "allow_always" | "block") {
                                        let _ = tx.send(WorkerEvent::VaultToastAction {
                                            hold_id: id_for_thread.clone(),
                                            action: action.to_owned(),
                                        });
                                        ctx_clone.request_repaint();
                                    }
                                });
                                crate::backend::clear_notification_center();
                            }
                        });
                    }
                }
                WorkerEvent::HeuristicToastAction { hold_id, action } => match action.as_str() {
                    "allow" => self.resolve_heuristic_hold(&hold_id, HeuristicDecision::AllowOnce),
                    "block" => self.resolve_heuristic_hold(&hold_id, HeuristicDecision::Block),
                    _ => {}
                },
                WorkerEvent::VaultToastAction { hold_id, action } => match action.as_str() {
                    "allow" => self.resolve_vault_hold(&hold_id, VaultDecision::AllowOnce),
                    "allow_always" => {
                        self.resolve_vault_hold(&hold_id, VaultDecision::AllowAlways);
                    }
                    "block" => self.resolve_vault_hold(&hold_id, VaultDecision::BlockAndTerminate),
                    _ => {}
                },
                WorkerEvent::VtResult { key, result } => {
                    self.vt_pending.remove(&key);
                    self.vt_results.insert(key, result);
                }
                WorkerEvent::DnsUpdated(snap) => {
                    self.dns_busy = false;
                    self.dns_snapshot = snap;
                }
                WorkerEvent::FwRulesUpdated { rules, profiles } => {
                    self.fw_busy = false;
                    self.fw_rules = rules;
                    self.fw_profiles = profiles;
                }
                WorkerEvent::FwYaraVerdict {
                    path,
                    name,
                    match_name,
                } => {
                    if let Some(rule) = match_name {
                        let key = path.to_ascii_lowercase();
                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            self.fw_yara_blocked.entry(key)
                        {
                            entry.insert(rule.clone());
                            let p = path.clone();
                            std::thread::spawn(move || {
                                let _ = wtm_core::firewall::block(&p);
                            });
                            if self.settings.notification_severity != AlertSeverity::Off {
                                crate::backend::register_app_id();
                                let title = format!("Firewall Blocked Malicious App: {name}");
                                let body = format!(
                                    "Outbound connection from {name} matched a threat protection rule and was blocked in Windows Firewall."
                                );
                                crate::backend::show_ephemeral(
                                    crate::backend::security_notification(
                                        &title,
                                        &body,
                                        self.settings.quiet_notifications,
                                    ),
                                );
                            }
                            self.status_notice = Some((
                                BAD,
                                format!(
                                    "Firewall blocked {name} (matched threat protection rule)."
                                ),
                            ));
                        }
                    }
                }
            }
            ctx.request_repaint();
        }

        // Hourly automatic Housecat Security Updates refresh (YARA + Signature DB + Blocklist)
        if self.settings.auto_update_signatures_hourly {
            if self.last_sig_sync.is_none() {
                self.last_sig_sync = Some(Instant::now());
            } else if !self.sig_busy
                && self
                    .last_sig_sync
                    .is_some_and(|t| t.elapsed() >= HOURLY)
            {
                self.start_housecat_security_update(ctx);
            }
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
        self.feed_error = None;
        self.last_feed_sync = Some(Instant::now());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = ThreatIntelFeed::refresh_from_network();
            let _ = tx.send(WorkerEvent::FeedUpdated(res));
            ctx.request_repaint();
        });
    }

    pub fn start_dns_refresh(&mut self, active_ips: Vec<String>, ctx: &egui::Context) {
        if self.dns_busy {
            return;
        }
        self.dns_busy = true;
        self.last_dns_sync = Some(Instant::now());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let snap = wtm_core::dns_monitor::capture_snapshot(&active_ips);
            let _ = tx.send(WorkerEvent::DnsUpdated(snap));
            ctx.request_repaint();
        });
    }

    pub fn start_fw_rules_refresh(&mut self, ctx: &egui::Context) {
        if self.fw_busy {
            return;
        }
        self.fw_busy = true;
        self.last_fw_sync = Some(Instant::now());
        let owned_only = !self.fw_rules_all;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let rules = wtm_core::firewall::list_rules(owned_only).unwrap_or_default();
            let profiles = wtm_core::firewall::profiles_enabled().ok();
            let _ = tx.send(WorkerEvent::FwRulesUpdated { rules, profiles });
            ctx.request_repaint();
        });
    }

    /// Quiet autonomous Firewall protection:
    /// 1. Auto-blocks active connections to known `abuse.ch` C2 IPs.
    /// 2. Scans unknown outbound app binaries once with YARA-X in the background;
    ///    ONLY blocks and notifies if the executable matches a YARA-X threat rule.
    pub fn poll_firewall_guard(&mut self, data: &Data, ctx: &egui::Context) {
        if self.protection_paused_until.is_some() {
            return;
        }
        let Some(Ok(conns)) = &data.connections else {
            return;
        };
        let conns_sig = (conns.as_ptr() as usize, conns.len());
        if conns_sig == self.last_fw_conns_sig {
            return;
        }
        let Some(snap) = &data.snapshot else {
            return;
        };

        // 1. Auto-block active abuse.ch C2 IP matches quietly
        if self.settings.abuse_ch_feed_enabled && !self.threat_feed.malicious_ips.is_empty() {
            for c in conns {
                if let Some(remote) = c.remote {
                    let ip = remote.ip().to_string();
                    if let Some(t) = self.threat_feed.check_ip(&ip)
                        && self.fw_auto_blocked_ips.insert(ip.clone())
                    {
                        let ip_bg = ip.clone();
                        let reason = format!("{} ({})", t.category, t.source);
                        let reason_bg = reason.clone();
                        std::thread::spawn(move || {
                            let _ = wtm_core::firewall::block_ip(&ip_bg, &reason_bg);
                        });
                        if self.settings.notification_severity != AlertSeverity::Off {
                            crate::backend::register_app_id();
                            let title = format!("Firewall Blocked Malicious IP: {ip}");
                            let body = format!(
                                "Connection to {ip} matched {reason} and was blocked in Windows Firewall."
                            );
                            crate::backend::show_ephemeral(
                                crate::backend::security_notification(
                                    &title,
                                    &body,
                                    self.settings.quiet_notifications,
                                ),
                            );
                        }
                    }
                }
            }
        }

        // 2. Quiet Pattern/YARA outbound app scan (standalone `Mode::Local` fallback only;
        // when `wtm-service` is active, 24/7 LocalSystem Execution Blocker & File Shield
        // already inspect running binaries without duplicating YARA scans in the GUI).
        if !self.settings.yara_enabled || self.is_service_managed() {
            self.last_fw_conns_sig = conns_sig;
            return;
        }

        let mut pid_paths: HashMap<u32, (&str, &str)> = HashMap::new();
        for p in &snap.processes {
            if let Some(path) = data.image_paths.get(&(p.pid, p.create_time))
                && !path.is_empty()
            {
                pid_paths.insert(p.pid, (p.name.as_str(), path.as_str()));
            }
        }

        let mut launched = 0usize;
        let mut more_unscanned = false;
        for c in conns {
            if c.remote.is_none() {
                continue;
            }
            let Some(&(name, path)) = pid_paths.get(&c.pid) else {
                continue;
            };
            let key = path.to_ascii_lowercase();
            if self.fw_yara_scanned.contains(&key) {
                continue;
            }
            let path_ref = std::path::Path::new(path);
            let is_taskcat_self = wtm_core::self_defense::is_trusted_own_binary(path_ref)
                || wtm_core::self_defense::is_trusted_internal_data_path(path_ref);
            if is_taskcat_self || self.exclusions.is_excluded(path_ref, None) {
                self.fw_yara_scanned.insert(key);
                continue;
            }
            if launched >= 2 {
                more_unscanned = true;
                break;
            }
            self.fw_yara_scanned.insert(key);
            let path_owned = path.to_owned();
            let name_owned = name.to_owned();
            let rules_cell = Arc::clone(&self.fw_yara_rules);
            let tx = self.tx.clone();
            let ctx_bg = ctx.clone();
            std::thread::spawn(move || {
                let p_ref = std::path::Path::new(&path_owned);
                let match_name = if wtm_core::av::is_trusted_microsoft_signed(p_ref) {
                    None
                } else {
                    let rules = rules_cell.get_or_init(wtm_core::av::load_yara_ruleset);
                    if rules.is_empty() {
                        None
                    } else {
                        wtm_core::av::scan_single_file_yara_set(p_ref, rules).map(|d| d.rule)
                    }
                };
                let _ = tx.send(WorkerEvent::FwYaraVerdict {
                    path: path_owned,
                    name: name_owned,
                    match_name,
                });
                ctx_bg.request_repaint();
            });
            launched += 1;
        }
        if !more_unscanned {
            self.last_fw_conns_sig = conns_sig;
        }
    }

    /// Minutes remaining until the next scheduled hourly Housecat Security Updates check.
    pub fn next_hourly_check_mins(&self) -> Option<u64> {
        if !self.settings.auto_update_signatures_hourly || self.sig_busy {
            return None;
        }
        let last = self.last_sig_sync?;
        let rem = HOURLY.saturating_sub(last.elapsed());
        Some(rem.as_secs().div_ceil(60).max(1))
    }

    #[cfg(test)]
    pub fn inject_signature_progress_for_test(&self, p: wtm_core::av::SignatureUpdateProgress) {
        let _ = self.tx.send(WorkerEvent::SignatureUpdateProgress(p));
    }

    #[cfg(test)]
    pub fn inject_signatures_updated_for_test(&self, status: SignatureStatus) {
        let _ = self.tx.send(WorkerEvent::SignaturesUpdated(status));
    }

    /// Runs a full Housecat Security Updates check (signature database, YARA
    /// rule feeds, and network blocklist) with live stage-by-stage progress.
    pub fn start_housecat_security_update(&mut self, ctx: &egui::Context) {
        self.start_signature_update(ctx);
        if self.settings.abuse_ch_feed_enabled && !self.feed_busy {
            self.start_feed_update(ctx);
        }
    }

    pub fn start_signature_update(&mut self, ctx: &egui::Context) {
        if self.sig_busy {
            return;
        }
        self.sig_busy = true;
        self.sig_status.had_error = false;
        self.sig_status.error_detail = None;
        self.last_sig_sync = Some(Instant::now());
        let clam_on = self.settings.clamav_enabled;
        let total_steps =
            wtm_core::av::YARA_COMMUNITY_FEEDS.len() + 1 + if clam_on { 2 } else { 1 };
        self.sig_progress = Some(wtm_core::av::SignatureUpdateProgress {
            stage: "Starting Housecat Security Updates…".into(),
            detail: "Connecting to Housecat security update servers…".into(),
            step: 0,
            total_steps,
            fraction: 0.03,
        });
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let tx_prog = tx.clone();
            let ctx_prog = ctx.clone();

            // Prefer running Housecat Security Updates inside `wtm-service` (`LocalSystem`)
            // over IPC whenever the service is reachable so unelevated and elevated GUI
            // sessions always update the single canonical `%ProgramData%\HousecatTaskMan\signatures`
            // database without duplicating 113 MiB into `%LOCALAPPDATA%`.
            if let Ok(mut client) = wtm_ipc::Client::connect()
                && let Ok(wtm_ipc::Response::SignatureUpdateState {
                    mut busy,
                    mut progress,
                    mut status,
                }) = client.call(&wtm_ipc::Request::StartSignatureUpdate {
                    engine_enabled: clam_on,
                })
            {
                loop {
                    if let Some(p) = progress.take() {
                        let _ = tx_prog.send(WorkerEvent::SignatureUpdateProgress(p));
                        ctx_prog.request_repaint();
                    }
                    if !busy {
                        let final_status = status
                            .map(|b| *b)
                            .unwrap_or_else(wtm_core::av::current_signature_status);
                        let _ = tx.send(WorkerEvent::SignaturesUpdated(final_status));
                        ctx.request_repaint();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(120));
                    match client.call(&wtm_ipc::Request::PollSignatureUpdate) {
                        Ok(wtm_ipc::Response::SignatureUpdateState {
                            busy: next_busy,
                            progress: next_prog,
                            status: next_status,
                        }) => {
                            busy = next_busy;
                            progress = next_prog;
                            status = next_status;
                        }
                        _ => break,
                    }
                }
            }

            // Standalone / portable `Mode::Local` fallback when `wtm-service` is offline.
            let status = wtm_core::av::update_signatures_with_progress(clam_on, move |p| {
                let _ = tx_prog.send(WorkerEvent::SignatureUpdateProgress(p));
                ctx_prog.request_repaint();
            });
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

    /// Returns cached behavioral findings for `data.revision`, recomputing only
    /// when the process snapshot revision or user exception list changes.
    pub fn active_heuristic_findings(&mut self, data: &Data) -> &[HeuristicFinding] {
        let Some(snap) = data.snapshot.as_ref() else {
            self.cached_findings.clear();
            self.cached_heuristics_key = None;
            return &self.cached_findings;
        };
        let key = (data.revision, self.exceptions_gen);
        if self.cached_heuristics_key != Some(key) {
            self.cached_findings = wtm_core::heuristics::analyze_processes(
                &snap.processes,
                &data.image_paths,
                &data.command_lines,
            )
            .into_iter()
            .filter(|f| !self.heuristic_exceptions.is_excepted(f))
            .collect();
            self.cached_heuristics_key = Some(key);
        }
        &self.cached_findings
    }

    pub fn remove_heuristic_exception(&mut self, rule_id: &str, target: &str) {
        self.heuristic_exceptions.remove(rule_id, target);
        self.exceptions_gen = self.exceptions_gen.wrapping_add(1);
    }
    /// Continuously evaluates process heuristics (~1 Hz), logs all detections
    /// into the rolling 24-hour log, notifies the user, and halts HIGH/CRITICAL
    /// parent+child process trees in memory until the user chooses Allow/Block.
    pub fn poll_heuristics(&mut self, data: &Data, ctx: &egui::Context) {
        // When connected to `wtm-service`, 24/7 LocalSystem heuristics run in the service.
        if self.is_service_managed() || self.protection_paused_until.is_some() {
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
                if held.is_empty() && wtm_core::protection_reason(f.pid, &f.name).is_some() {
                    continue;
                }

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
                        held.len()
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
                }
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
        if self.is_service_managed() && self.service_admin {
            self.pending_holds.retain(|h| h.id != hold_id);
            let ipc_dec = match decision {
                HeuristicDecision::AllowOnce => wtm_ipc::HeuristicAction::AllowOnce,
                HeuristicDecision::AllowAndExclude => wtm_ipc::HeuristicAction::AllowAndExclude,
                HeuristicDecision::Block => wtm_ipc::HeuristicAction::Block,
            };
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::ResolveHeuristicHold {
                    hold_id: hold_id.to_owned(),
                    decision: ipc_dec,
                });
            return;
        }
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
                self.exceptions_gen = self.exceptions_gen.wrapping_add(1);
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
        let rt_cfg = RealtimeConfig::from(&self.settings);
        let vg_on = self.settings.vault_guard_enabled;
        if let Some(p) = &mut self.offline_vault_preview {
            p.enabled = vg_on;
        }
        if self.is_service_managed() && self.service_admin {
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::SetRealtimeConfig(rt_cfg));
            self.pending_ipc_actions
                .push(wtm_ipc::SecurityAction::SetVaultGuard { enabled: vg_on });
        } else {
            if let Some(rt) = &self.realtime {
                rt.update_config(rt_cfg);
            }
            if let Some(vg) = &self.local_vault_guard {
                vg.set_enabled(vg_on);
            }
        }
        match self.settings.save() {
            Ok(()) => self.status_notice = Some((GOOD, "Security settings saved.".into())),
            Err(e) => self.status_notice = Some((BAD, format!("Could not save settings: {e}"))),
        }
    }
}

fn status_badge(ui: &mut Ui, label: &str, color: Color32) {
    crate::theme::pill(ui, color, label);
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
    if service_running && data.elevated {
        return;
    }
    crate::theme::panel(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if !service_running {
                status_badge(ui, "Background service offline", WARN);
                ui.weak("Protection is active while this window stays open.");
            }
            if !data.elevated {
                status_badge(ui, "Standard user", GOOD);
                ui.weak("Some security changes require admin access.");
                if ui.small_button("Unlock admin controls").clicked() {
                    cmds.push(UiCommand::RestartElevated);
                }
            }
        });
    });
}


fn draw_app_icon(ui: &mut Ui, data: &Data, exe_path: Option<&str>) {
    let Some(path) = exe_path else {
        return;
    };
    let Some(Some(icon)) = data.icons.get(path) else {
        return;
    };
    let tex_id = egui::Id::unique(("fw-app-icon", path));
    let tex = ui
        .data(|d| d.get_temp::<egui::TextureHandle>(tex_id))
        .unwrap_or_else(|| {
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [icon.size as usize, icon.size as usize],
                &icon.rgba,
            );
            let handle = ui
                .ctx()
                .load_texture(format!("fw-icon-{path}"), image, egui::TextureOptions::LINEAR);
            ui.data_mut(|d| d.insert_temp(tex_id, handle.clone()));
            handle
        });
    ui.add(egui::Image::new(&tex).fit_to_exact_size(egui::vec2(16.0, 16.0)));
}

fn format_ago(unix_secs: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let diff = now.saturating_sub(unix_secs);
    if diff < 5 {
        "just now".into()
    } else if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else {
        format!("{}h ago", diff / 3600)
    }
}


mod firewall;
mod overview_settings;
mod scanner_heuristics;
mod vault_guard;

pub use firewall::show_packet_trace;
pub use overview_settings::{OverviewNav, show_overview, show_security_settings};
pub use scanner_heuristics::{
    show_security_updates, show_threat_heuristics, show_virus_scanner,
};
pub use vault_guard::show_vault_guard;
