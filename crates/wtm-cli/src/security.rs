//! CLI subcommands for TaskCat Security Center:
//! - `hck av` (on-demand YARA-X + Housecat Security Engine scan, status, signature update)
//! - `hck posture` (OS Security Posture Audit)
//! - `hck quarantine` (AES-256-GCM Quarantine Vault list, restore, delete, empty)
//! - `hck heuristics` (behavioral execution-chain & LOLBAS/Sigma scan)
//! - `hck self-defense` (status, enable, disable, pause, resume via `wtm-service` IPC)

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use serde_json::json;
use wtm_core::control::{self, ProcessRef};
use wtm_core::quarantine::{Exclusions, QuarantineVault};
use wtm_core::self_defense::SelfDefenseState;
use wtm_core::{Sampler, format_bytes};
use wtm_ipc::{Client, Request, Response, SecurityAction};

#[derive(Subcommand)]
pub enum AvCommand {
    /// Show signature database counts, resident engine status, and 24/7 service counters
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Scan a file or directory with YARA-X and Housecat Security Engine
    Scan {
        path: PathBuf,
        /// Scan only with YARA-X rules (skip ClamAV engine)
        #[arg(long)]
        yara_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Download latest YARA-X community feeds and Housecat Security Engine definitions
    Update {
        #[arg(long)]
        yara_only: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum QuarantineCommand {
    /// List isolated threats in the AES-256-GCM Quarantine Vault
    List {
        #[arg(long)]
        json: bool,
    },
    /// Decrypt, authenticate, and restore a quarantined item by ID
    Restore {
        id: String,
        /// Also add the restored file path & SHA-256 to exclusions
        #[arg(long)]
        exclude: bool,
    },
    /// Permanently delete a quarantined item by ID
    Delete { id: String },
    /// Permanently delete all items in the Quarantine Vault
    Empty,
}

#[derive(Subcommand)]
pub enum SelfDefenseCommand {
    /// Show Self-Defense enforcement status and mutual-watchdog service health
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable Self-Defense DACL and service locks (requires admin)
    Enable,
    /// Disable Self-Defense DACL and service locks (requires admin)
    Disable,
    /// Pause all protection & Self-Defense for N minutes (default: 60, auto-resumes)
    Pause {
        #[arg(long, default_value_t = 60)]
        minutes: u64,
    },
    /// Resume all protection & Self-Defense immediately
    Resume,
}

fn try_service_security_action(action: SecurityAction) -> Option<Result<String, String>> {
    let mut client = Client::connect().ok()?;
    if !client.is_verified() || !client.is_admin() {
        return None;
    }
    Some(match client.call(&Request::SecurityControl(action)) {
        Ok(Response::Text(msg)) => Ok(msg),
        Ok(Response::Error(e)) => Err(e),
        Ok(other) => Err(format!("unexpected service response: {other:?}")),
        Err(e) => Err(e.to_string()),
    })
}

pub fn run_av(cmd: AvCommand) -> ExitCode {
    match cmd {
        AvCommand::Status { json } => {
            let sig = wtm_core::av::current_signature_status();
            let listener = format!("{:?}", wtm_core::av::verify_resident_daemon_owner());
            let svc_report = Client::connect()
                .ok()
                .filter(Client::is_verified)
                .and_then(|mut c| match c.call(&Request::SecurityIfChanged { since: 0 }) {
                    Ok(Response::SecurityChanged { report, .. }) => Some(*report),
                    _ => None,
                });
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "signatures": sig,
                        "resident_port_3310": listener,
                        "service_security": svc_report,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Protection Rules:   {} ({} built-in, {} downloaded)",
                    sig.yara_rule_count, sig.yara_builtin_count, sig.yara_community_count
                );
                println!(
                    "Engine Runtime:     {} ({} DB files)",
                    if sig.engine_ready { "Ready" } else { "Not staged" },
                    sig.engine_db_files.len()
                );
                println!("Resident Port 3310: {listener}");
                if let Some(rep) = svc_report {
                    println!(
                        "24/7 Service AV:    {} (files scanned: {}, processes inspected: {}, threats blocked: {})",
                        if rep.active_in_service { "Active" } else { "Inactive" },
                        rep.realtime.files_scanned,
                        rep.realtime.processes_inspected,
                        rep.realtime.threats_blocked,
                    );
                }
            }
            ExitCode::SUCCESS
        }
        AvCommand::Scan {
            path,
            yara_only,
            json,
        } => {
            let report = wtm_core::av::scan_path(&path, true, !yara_only);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "Scanned {} file(s) ({} protection rules, engine_used={}) -> {} detection(s)",
                    report.files_scanned,
                    report.yara_rules_loaded,
                    report.engine_used,
                    report.detections.len()
                );
                for d in &report.detections {
                    println!("  [{}] {} -> {} ({})", d.engine, d.rule, d.path, d.detail);
                }
                for n in &report.notes {
                    println!("  Note: {n}");
                }
            }
            if report.detections.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        AvCommand::Update { yara_only, json } => {
            let status = wtm_core::av::update_signatures(!yara_only);
            let _ = try_service_security_action(SecurityAction::ReloadSignatures);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status).unwrap_or_default()
                );
            } else {
                println!("{}", status.last_message);
                println!(
                    "Active protection rules: {} | Engine DB files: {}",
                    status.yara_rule_count,
                    status.engine_db_files.len()
                );
            }
            ExitCode::SUCCESS
        }
    }
}

pub fn run_posture(json: bool) -> ExitCode {
    let report = wtm_core::security::audit_posture();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "OS Security Posture Score: {}% ({}/{} checks passed)",
            report.score_percent, report.passed, report.total
        );
        for c in &report.checks {
            println!("  [{:<8}] {:<34} {}", c.status.label(), c.name, c.detail);
        }
    }
    ExitCode::SUCCESS
}

pub fn run_quarantine(cmd: QuarantineCommand) -> ExitCode {
    match cmd {
        QuarantineCommand::List { json } => {
            let items = Client::connect()
                .ok()
                .filter(Client::is_verified)
                .and_then(|mut c| match c.call(&Request::SecurityIfChanged { since: 0 }) {
                    Ok(Response::SecurityChanged { report, .. }) if report.active_in_service => {
                        Some(report.quarantine_items)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| {
                    QuarantineVault::open_default()
                        .map(|v| v.list())
                        .unwrap_or_default()
                });
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).unwrap_or_default()
                );
            } else if items.is_empty() {
                println!("Quarantine Vault is empty.");
            } else {
                for item in &items {
                    println!(
                        "{} | {} ({}) | {} | {}",
                        item.id,
                        item.threat_name,
                        item.engine,
                        format_bytes(item.size_bytes as f64),
                        item.original_path
                    );
                }
            }
            ExitCode::SUCCESS
        }
        QuarantineCommand::Restore { id, exclude } => {
            if let Some(res) = try_service_security_action(SecurityAction::QuarantineRestore {
                id: id.clone(),
                exclude,
            }) {
                return finish(res);
            }
            let res = QuarantineVault::open_default().and_then(|v| {
                let items = v.list();
                let found = items.into_iter().find(|i| i.id == id);
                let dest = v.restore(&id)?;
                if exclude {
                    let mut ex = Exclusions::load();
                    ex.add_path(&dest.to_string_lossy());
                    if let Some(it) = found
                        && !it.sha256.is_empty()
                    {
                        ex.add_sha256(&it.sha256);
                    }
                    let _ = ex.save();
                }
                Ok(format!("Restored {}", dest.display()))
            });
            finish(res)
        }
        QuarantineCommand::Delete { id } => {
            if let Some(res) =
                try_service_security_action(SecurityAction::QuarantineDelete { id: id.clone() })
            {
                return finish(res);
            }
            finish(
                QuarantineVault::open_default()
                    .and_then(|v| v.delete(&id))
                    .map(|()| "Deleted quarantine item.".to_owned()),
            )
        }
        QuarantineCommand::Empty => {
            if let Some(res) = try_service_security_action(SecurityAction::QuarantineEmpty) {
                return finish(res);
            }
            finish(
                QuarantineVault::open_default()
                    .and_then(|v| v.empty())
                    .map(|n| format!("Emptied quarantine vault ({n} item(s) deleted).")),
            )
        }
    }
}

pub fn run_heuristics(json: bool) -> ExitCode {
    let mut sampler = Sampler::new();
    let _ = sampler.sample();
    std::thread::sleep(Duration::from_millis(150));
    let Ok(snap) = sampler.sample() else {
        eprintln!("Failed to sample running processes.");
        return ExitCode::FAILURE;
    };
    let mut paths = HashMap::new();
    let mut cmds = HashMap::new();
    for p in &snap.processes {
        if p.pid <= 4 {
            continue;
        }
        let pref = ProcessRef::from(p);
        if let Ok(img) = control::image_path(&pref) {
            paths.insert((p.pid, p.create_time), img);
        }
        if let Ok(cmd) = control::command_line(&pref) {
            cmds.insert((p.pid, p.create_time), cmd);
        }
    }
    let findings = wtm_core::heuristics::analyze_processes(&snap.processes, &paths, &cmds);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&findings).unwrap_or_default()
        );
    } else if findings.is_empty() {
        println!(
            "No behavioral heuristic anomalies detected across {} processes.",
            snap.processes.len()
        );
    } else {
        for f in &findings {
            println!(
                "[{:<8}] {:<26} {} (PID {}) — {}",
                f.severity.label(),
                f.rule_id,
                f.name,
                f.pid,
                f.explanation
            );
            if !f.execution_chain.is_empty() {
                println!("           Chain: {}", f.execution_chain.join(" -> "));
            }
        }
    }
    ExitCode::SUCCESS
}

pub fn run_self_defense(cmd: SelfDefenseCommand) -> ExitCode {
    match cmd {
        SelfDefenseCommand::Status { json } => {
            let sd = SelfDefenseState::load();
            let (main_running, watchdog_running) = wtm_core::self_defense::service_health();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state": sd,
                        "enforcing": sd.is_actively_enforcing(),
                        "main_service_running": main_running,
                        "watchdog_service_running": watchdog_running,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Self-Defense:       {}",
                    if sd.is_actively_enforcing() {
                        "Enforcing"
                    } else if !sd.enabled {
                        "Disabled"
                    } else {
                        "Paused / Maintenance"
                    }
                );
                println!("HousecatTaskMan:    {}", if main_running { "Running" } else { "Stopped" });
                println!("HousecatWatchdog:   {}", if watchdog_running { "Running" } else { "Stopped" });
                println!("Tamper Events:      {}", sd.tamper_events);
                if !sd.last_tamper_message.is_empty() {
                    println!("Last Remediation:   {}", sd.last_tamper_message);
                }
            }
            ExitCode::SUCCESS
        }
        SelfDefenseCommand::Enable => {
            if let Some(res) =
                try_service_security_action(SecurityAction::SetSelfDefense { enabled: true })
            {
                return finish(res);
            }
            finish(SelfDefenseState::set_enabled(true).map(|_| "Self-Defense enabled.".into()))
        }
        SelfDefenseCommand::Disable => {
            if let Some(res) =
                try_service_security_action(SecurityAction::SetSelfDefense { enabled: false })
            {
                return finish(res);
            }
            finish(SelfDefenseState::set_enabled(false).map(|_| "Self-Defense disabled.".into()))
        }
        SelfDefenseCommand::Pause { minutes } => {
            let secs = minutes.clamp(1, 1440) * 60;
            if let Some(res) =
                try_service_security_action(SecurityAction::PauseProtection { seconds: secs })
            {
                return finish(res);
            }
            finish(
                SelfDefenseState::pause_for(Duration::from_secs(secs))
                    .map(|_| format!("Paused Self-Defense for {minutes} minute(s).")),
            )
        }
        SelfDefenseCommand::Resume => {
            if let Some(res) = try_service_security_action(SecurityAction::ResumeProtection) {
                return finish(res);
            }
            finish(SelfDefenseState::resume().map(|_| "Resumed Self-Defense.".into()))
        }
    }
}

fn finish(res: Result<String, String>) -> ExitCode {
    match res {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
