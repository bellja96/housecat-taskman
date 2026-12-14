//! Dedicated Security Center views:
//! - Security Overview (OS Security Posture Audit, engine status, VirusTotal & quiet alerts)
//! - Packet & Connection Trace (Tier 1 TCP/UDP flows + abuse.ch Threat-Intel + Firewall block)
//! - Virus Scanner & Real-Time Protection (YARA-X + default-on ClamAV + hourly signature updater)
//! - Threat Heuristics (execution-chain & process-tree analysis + optional VirusTotal lookup)

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Ui};
use wtm_core::av::{AvScanReport, SignatureStatus};
use wtm_core::heuristics::{HeuristicFinding, Severity};
use wtm_core::security::{AlertSeverity, PostureReport, PostureStatus, SecuritySettings};
use wtm_core::threat_intel::ThreatIntelFeed;
use wtm_core::virustotal::VtVerdict;

use crate::backend::{Data, Mode, UiCommand};
use crate::i18n::bytes as format_bytes;
use crate::theme::{ACCENT, BAD, GOOD, WARN};

const HOURLY: Duration = Duration::from_secs(3600);

enum WorkerEvent {
    FeedUpdated(Result<ThreatIntelFeed, String>),
    SignaturesUpdated(SignatureStatus),
    ScanFinished(AvScanReport),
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

    // Virus Scanner (YARA-X + ClamAV + hourly signatures)
    pub scan_path: String,
    pub scan_busy: bool,
    pub scan_report: Option<AvScanReport>,
    pub sig_status: SignatureStatus,
    pub sig_busy: bool,
    last_sig_sync: Option<Instant>,

    // Threat Heuristics & VirusTotal verdicts
    pub heuristics_filter: String,
    pub vt_results: HashMap<String, Result<VtVerdict, String>>,
    pub vt_pending: HashSet<String>,
    notified_alerts: HashSet<String>,

    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
}

impl Default for SecurityCenterState {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        let settings = SecuritySettings::load();
        let threat_feed = ThreatIntelFeed::load_cached();
        let sig_status = wtm_core::av::current_signature_status();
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
            scan_report: None,
            sig_status,
            sig_busy: false,
            last_sig_sync: None,
            heuristics_filter: String::new(),
            vt_results: HashMap::new(),
            vt_pending: HashSet::new(),
            notified_alerts: HashSet::new(),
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

    /// Drains background worker completions and triggers hourly automatic
    /// signature and abuse.ch threat-intel refreshes when enabled.
    pub fn poll_background(&mut self, ctx: &egui::Context) {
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
                }
                WorkerEvent::ScanFinished(report) => {
                    self.scan_busy = false;
                    self.scan_report = Some(report);
                }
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
        let yara = self.settings.yara_enabled;
        let clam = self.settings.clamav_enabled;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let report = wtm_core::av::scan_path(&path, yara, clam);
            let _ = tx.send(WorkerEvent::ScanFinished(report));
            ctx.request_repaint();
        });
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

    fn maybe_notify_finding(&mut self, finding: &HeuristicFinding) {
        let should_alert = match self.settings.notification_severity {
            AlertSeverity::Off => false,
            AlertSeverity::Critical => finding.severity == Severity::Critical,
            AlertSeverity::High => finding.severity >= Severity::High,
            AlertSeverity::All => true,
        };
        if !should_alert {
            return;
        }
        let key = format!("{}:{}", finding.rule_id, finding.pid);
        if !self.notified_alerts.insert(key) {
            return;
        }
        crate::backend::register_app_id();
        let title = format!(
            "Security Alert ({}): {}",
            finding.severity.label(),
            finding.name
        );
        let _ = crate::backend::security_notification(
            &title,
            &finding.explanation,
            self.settings.quiet_notifications,
        )
        .show();
    }

    fn persist_settings(&mut self) {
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

    crate::theme::card(ui, "Tier 1 Kernel ETW Packet & Connection Trace", |ui| {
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
    state.poll_background(ui.ctx());
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    egui::ScrollArea::vertical()
        .id_salt("virus_scanner_scroll")
        .show(ui, |ui| {
            crate::theme::card(ui, "Housecat Security Engine & YARA-X Scanner", |ui| {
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
                            .desired_width(360.0),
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
                        .add_enabled(!state.scan_busy, egui::Button::new("Quick scan Temp"))
                        .clicked()
                    {
                        let tmp = std::env::temp_dir();
                        state.scan_path = tmp.to_string_lossy().into_owned();
                        state.start_scan(tmp, ui.ctx());
                    }
                });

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
                        if let Some(path) = vt_request {
                            state.start_vt_file_lookup(path, ui.ctx());
                        }
                    }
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
                ui.weak("Includes built-in high-signal rules plus community YARA malware script signatures updated automatically every hour.");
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
                ui.weak("Combines Feodo Tracker botnet C2 IPs and URLhaus malicious domains for local Packet Trace matching.");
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
    service_privilege_banner(ui, data, cmds);
    ui.add_space(6.0);

    let findings = data
        .snapshot
        .as_ref()
        .map(|snap| {
            wtm_core::heuristics::analyze_processes(
                &snap.processes,
                &data.image_paths,
                &data.command_lines,
            )
        })
        .unwrap_or_default();

    for f in &findings {
        state.maybe_notify_finding(f);
    }

    crate::theme::card(ui, "Execution-Chain & Process-Tree Heuristics (LOLBAS / Sigma / Known-Safe)", |ui| {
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
        });
        ui.add_space(6.0);

        let filter = state.heuristics_filter.trim().to_ascii_lowercase();
        let vt_on = state.settings.virustotal_enabled();
        let mut vt_request: Option<String> = None;

        egui::ScrollArea::vertical()
            .id_salt("heuristics_findings_scroll")
            .show(ui, |ui| {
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
                                } else if ui.small_button("Check SHA-256 on VirusTotal").clicked() {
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
            });

        if let Some(path) = vt_request {
            state.start_vt_file_lookup(path, ui.ctx());
        }
    });
}
