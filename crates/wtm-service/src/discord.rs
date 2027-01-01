//! Outbound-only Discord channel webhook notifier for `wtm-service`.
//!
//! Forwards notable security detections (Data Defence blocks, Anti-Virus
//! quarantines, Behavior Shield holds, Self-Defense tamper remediation) and
//! sustained resource spike interventions to the user's configured Discord
//! channel webhook as color-coded embeds — with zero inbound command polling.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;
use tracing::{debug, warn};
use wtm_ipc::{Event, EventLevel};
use wtm_policy::{DISCORD_SDDL, DiscordConfig, webhook_url_looks_valid};

use crate::ipc_server::Shared;

const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));
const SEND_TIMEOUT_MS: i32 = 10_000;
const COLOR_ORANGE: u32 = 0xF97316;
const COLOR_GOOD: u32 = 0x50B464;
const COLOR_WARN: u32 = 0xE68C28;
const COLOR_BAD: u32 = 0xDC4646;

fn computer_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Windows PC".into())
}

fn post_webhook_payload(webhook_url: &str, payload: &serde_json::Value) -> Result<(), String> {
    let trimmed = webhook_url.trim().trim_end_matches('/');
    if !webhook_url_looks_valid(trimmed) {
        return Err("invalid Discord webhook URL".into());
    }
    let body = payload.to_string();
    let (status, reply) =
        wtm_sys::http::post(trimmed, "application/json", body.as_bytes(), USER_AGENT, SEND_TIMEOUT_MS)
            .map_err(|e| format!("could not reach Discord: {e}"))?;

    match status {
        200..=299 => Ok(()),
        401 | 404 => Err(
            "Discord rejected this webhook URL (check that the webhook still exists in your channel settings)"
                .into(),
        ),
        429 => Err("Discord rate-limited this webhook; try again in a few seconds".into()),
        _ => {
            let detail = serde_json::from_slice::<serde_json::Value>(&reply)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_owned))
                .unwrap_or_else(|| format!("HTTP {status}"));
            Err(format!("Discord webhook error: {detail}"))
        }
    }
}

/// Sends an immediate verification embed using the saved `discord.toml` settings.
pub fn test(cfg: &DiscordConfig) -> Result<String, String> {
    if !webhook_url_looks_valid(&cfg.webhook_url) {
        return Err(
            "Save a valid Discord channel webhook URL first before sending a test alert.".into(),
        );
    }
    let host = computer_name();
    let payload = json!({
        "username": "TaskCat Alerts",
        "embeds": [{
            "title": "✔ TaskCat Discord Alerts Connected",
            "description": format!(
                "**{}** is now connected to this Discord channel.\nSecurity & performance alerts you enabled in **Settings → Discord Alerts** will appear here.",
                host
            ),
            "color": COLOR_GOOD,
            "footer": {
                "text": format!("TaskCat v{}", env!("CARGO_PKG_VERSION"))
            }
        }]
    });
    post_webhook_payload(&cfg.webhook_url, &payload)?;
    Ok(format!("Test alert delivered to Discord from {host}."))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertKind {
    Security,
    Performance,
    Focus,
}

fn classify_event(ev: &Event) -> Option<AlertKind> {
    let msg_lower = ev.message.to_ascii_lowercase();
    let is_security = msg_lower.contains("data defence")
        || msg_lower.contains("vault guard")
        || msg_lower.contains("quarantine")
        || msg_lower.contains("threat")
        || msg_lower.contains("malware")
        || msg_lower.contains("tamper")
        || msg_lower.contains("self-defense")
        || msg_lower.contains("firewall blocked");
    if is_security {
        return Some(AlertKind::Security);
    }
    if msg_lower.contains("focus mode:") || msg_lower.contains("switched to ") && msg_lower.contains("focus") {
        return Some(AlertKind::Focus);
    }
    if ev.notify || ev.level == EventLevel::Error || ev.level == EventLevel::Warn {
        return Some(AlertKind::Performance);
    }
    None
}

fn should_forward(ev: &Event, cfg: &DiscordConfig) -> bool {
    match classify_event(ev) {
        Some(AlertKind::Security) => cfg.security_alerts,
        Some(AlertKind::Performance) => cfg.performance_alerts,
        Some(AlertKind::Focus) => cfg.focus_transitions,
        None => false,
    }
}

fn event_to_embed(ev: &Event, host: &str) -> serde_json::Value {
    let kind = classify_event(ev).unwrap_or(AlertKind::Performance);
    let (title, color) = match (kind, ev.level) {
        (AlertKind::Security, EventLevel::Info) => ("🛡 TaskCat Security Notice", COLOR_ORANGE),
        (AlertKind::Security, _) => ("🛡 TaskCat Security Alert", COLOR_BAD),
        (AlertKind::Focus, _) => ("⚡ TaskCat Focus Mode Changed", COLOR_ORANGE),
        (AlertKind::Performance, EventLevel::Error) => ("⚠ TaskCat System Alert", COLOR_BAD),
        (AlertKind::Performance, EventLevel::Warn) => ("⚡ TaskCat Resource Alert", COLOR_WARN),
        (AlertKind::Performance, EventLevel::Info) => ("⚡ TaskCat Performance Action", COLOR_ORANGE),
    };
    let target_line = match (&ev.name, ev.pid) {
        (Some(name), Some(pid)) => format!("\nProcess: `{name}` (PID {pid})"),
        (Some(name), None) => format!("\nProcess: `{name}`"),
        _ => String::new(),
    };
    let desc = format!("{}{}", ev.message, target_line);
    let clipped: String = desc.chars().take(1800).collect();
    json!({
        "title": title,
        "description": clipped,
        "color": color,
        "footer": {
            "text": format!("{host} · TaskCat v{}", env!("CARGO_PKG_VERSION"))
        }
    })
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Spawns the lightweight background Discord alert forwarder until `stop` is set.
pub fn spawn(
    path: PathBuf,
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("discord-webhook".into())
        .spawn(move || run_loop(&path, &shared, &stop))
}

fn run_loop(path: &Path, shared: &Shared, stop: &AtomicBool) {
    let host = computer_name();
    let mut last_mtime: Option<SystemTime> = None;
    let mut active_cfg = DiscordConfig::default();
    // Start forwarding only events occurring after service boot so historical
    // startup lines do not flood the Discord channel on every reboot.
    let mut cursor = shared
        .events
        .after(0)
        .last()
        .map_or(0, |e| e.id);
    let mut backoff_until: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        let cur_mtime = file_mtime(path);
        if cur_mtime != last_mtime {
            last_mtime = cur_mtime;
            if cur_mtime.is_some()
                && let Err(e) = wtm_sys::security::set_dacl(path, DISCORD_SDDL)
            {
                warn!(error = %e, "could not restrict discord.toml ACL");
            }
            match DiscordConfig::load(path) {
                Ok(cfg) => {
                    if cfg.enabled != active_cfg.enabled {
                        shared.events.info(
                            None,
                            if cfg.enabled {
                                "Discord webhook alerts enabled"
                            } else {
                                "Discord webhook alerts disabled"
                            },
                        );
                    }
                    active_cfg = cfg;
                }
                Err(e) => {
                    shared
                        .events
                        .warn(None, format!("Discord webhook settings invalid: {e}"));
                    active_cfg = DiscordConfig::default();
                }
            }
        }

        if active_cfg.enabled
            && webhook_url_looks_valid(&active_cfg.webhook_url)
            && backoff_until.is_none_or(|until| Instant::now() >= until)
        {
            let new_events = shared.events.after(cursor);
            if let Some(last) = new_events.last() {
                let next_cursor = last.id;
                let matching: Vec<&Event> = new_events
                    .iter()
                    .filter(|ev| should_forward(ev, &active_cfg))
                    .collect();
                if matching.is_empty() {
                    cursor = next_cursor;
                } else {
                    for chunk in matching.chunks(5) {
                        let embeds: Vec<serde_json::Value> =
                            chunk.iter().map(|ev| event_to_embed(ev, &host)).collect();
                        let payload = json!({
                            "username": "TaskCat Alerts",
                            "embeds": embeds,
                        });
                        match post_webhook_payload(&active_cfg.webhook_url, &payload) {
                            Ok(()) => {
                                backoff_until = None;
                            }
                            Err(e) => {
                                debug!(error = %e, "discord webhook delivery failed");
                                backoff_until = Some(Instant::now() + Duration::from_secs(15));
                                break;
                            }
                        }
                    }
                    if backoff_until.is_none() {
                        cursor = next_cursor;
                    }
                }
            }
        } else {
            // Keep cursor advancing while disabled so enabling later doesn't replay old events.
            if let Some(last) = shared.events.after(cursor).last() {
                cursor = last.id;
            }
        }

        for _ in 0..8 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_security_focus_and_performance_events_accurately() {
        let sec_ev = Event {
            id: 1,
            unix_ms: 1000,
            level: EventLevel::Warn,
            pid: Some(400),
            name: Some("stealer.exe".into()),
            message: "Data Defence blocked stealer.exe accessing Chrome cookies".into(),
            notify: true,
        };
        assert_eq!(classify_event(&sec_ev), Some(AlertKind::Security));

        let perf_ev = Event {
            id: 2,
            unix_ms: 2000,
            level: EventLevel::Info,
            pid: Some(500),
            name: Some("hog.exe".into()),
            message: "Calmed background CPU hog".into(),
            notify: true,
        };
        assert_eq!(classify_event(&perf_ev), Some(AlertKind::Performance));

        let quiet_info = Event {
            id: 3,
            unix_ms: 3000,
            level: EventLevel::Info,
            pid: None,
            name: None,
            message: "Discord settings replaced via IPC".into(),
            notify: false,
        };
        assert_eq!(classify_event(&quiet_info), None);
    }

    #[test]
    fn test_rejects_missing_or_invalid_url_without_network_call() {
        assert!(test(&DiscordConfig::default()).is_err());
    }
}
