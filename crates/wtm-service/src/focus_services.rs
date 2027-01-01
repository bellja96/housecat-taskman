//! Crash-safe allowlisted Windows service pause/restore manager for Focus Modes.
//!
//! Only pauses non-essential background services from [`ALLOWED_PAUSE_SERVICES`]
//! that were actually `Running` when Focus Mode engaged, writes
//! `focus-services-lease.json` BEFORE stopping any service, and restores every
//! leased service on mode exit, service shutdown, or next-boot crash recovery.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use wtm_core::ServiceState;

use crate::events::EventLog;

/// Strict allowlist of non-essential background Windows services safe to pause
/// temporarily during `Game`, `Productivity`, or `Media` focus.
pub const ALLOWED_PAUSE_SERVICES: &[(&str, &str)] = &[
    ("WSearch", "Windows Search Indexer"),
    ("SysMain", "SysMain Disk Prefetch"),
    ("DiagTrack", "Connected Telemetry"),
    ("MapsBroker", "Downloaded Maps Manager"),
    ("fhsvc", "File History Backup"),
    ("WerSvc", "Error Reporting Queue"),
];

pub fn is_allowlisted_service(name: &str) -> Option<(&'static str, &'static str)> {
    ALLOWED_PAUSE_SERVICES
        .iter()
        .copied()
        .find(|(svc, _)| svc.eq_ignore_ascii_case(name))
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ServiceLeaseFile {
    paused_services: Vec<String>,
}

impl ServiceLeaseFile {
    fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &Path) {
        if self.paused_services.is_empty() {
            let _ = std::fs::remove_file(path);
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_string_pretty(self)
            && std::fs::write(&tmp, json).is_ok()
        {
            let _ = std::fs::rename(&tmp, path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Restores any allowlisted services recorded in `lease_path` from an earlier
/// crash or unclean power loss. Safe to call at service startup and MSI cleanup.
pub fn restore_saved_service_leases(lease_path: &Path, say: &mut dyn FnMut(String)) {
    let lease = ServiceLeaseFile::load(lease_path);
    if lease.paused_services.is_empty() {
        return;
    }
    for raw_name in &lease.paused_services {
        let Some((canonical, label)) = is_allowlisted_service(raw_name) else {
            continue;
        };
        match wtm_core::start_service(canonical) {
            Ok(()) => say(format!("Focus Mode recovery: restarted {label} ({canonical})")),
            Err(e) => say(format!(
                "Focus Mode recovery: could not restart {label} ({canonical}): {e}"
            )),
        }
    }
    let _ = std::fs::remove_file(lease_path);
}

enum WorkerCmd {
    SyncDesired {
        wanted: Vec<&'static str>,
        dry_run: bool,
    },
    ReleaseAll,
}

/// Non-blocking service lease manager owned by `engine::run`.
pub struct FocusServiceKeeper {
    tx: Option<Sender<WorkerCmd>>,
    last_sent: (Vec<&'static str>, bool),
    paused_labels: Arc<Mutex<Vec<String>>>,
    live_system: bool,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FocusServiceKeeper {
    /// `live_system`: `true` only when running on the production service pipe
    /// (`\\.\pipe\HousecatTaskMan`), so isolated unit/integration tests never
    /// stop or start real host Windows services.
    pub fn start(lease_path: PathBuf, events: EventLog, live_system: bool) -> Self {
        let paused_labels = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        if !live_system {
            return Self {
                tx: None,
                last_sent: (Vec::new(), true),
                paused_labels,
                live_system: false,
                stop,
                worker: None,
            };
        }

        // Recover any services left paused by a previous crash before starting.
        restore_saved_service_leases(&lease_path, &mut |line| {
            info!("{line}");
            events.info(None, line);
        });

        let (tx, rx) = mpsc::channel::<WorkerCmd>();
        let labels_arc = Arc::clone(&paused_labels);
        let stop_flag = Arc::clone(&stop);
        let worker = std::thread::Builder::new()
            .name("focus-services".into())
            .spawn(move || {
                let mut leased: Vec<&'static str> = Vec::new();
                while let Ok(cmd) = rx.recv() {
                    if stop_flag.load(Ordering::Relaxed) && !matches!(cmd, WorkerCmd::ReleaseAll) {
                        continue;
                    }
                    match cmd {
                        WorkerCmd::SyncDesired { wanted, dry_run } => {
                            let effective: HashSet<&'static str> = if dry_run {
                                HashSet::new()
                            } else {
                                wanted
                                    .into_iter()
                                    .filter_map(|w| is_allowlisted_service(w).map(|(c, _)| c))
                                    .collect()
                            };

                            // 1. Restart any leased service no longer wanted.
                            let mut remaining = Vec::new();
                            for &svc in &leased {
                                if effective.contains(svc) {
                                    remaining.push(svc);
                                } else {
                                    let label = is_allowlisted_service(svc)
                                        .map_or(svc, |(_, l)| l);
                                    if let Err(e) = wtm_core::start_service(svc) {
                                        warn!(service = svc, error = %e, "could not restart paused focus service");
                                    } else {
                                        events.info(
                                            None,
                                            format!("Focus mode: resumed {label} ({svc})"),
                                        );
                                    }
                                }
                            }
                            leased = remaining;
                            persist_and_publish(&lease_path, &leased, &labels_arc);

                            // 2. Pause newly wanted services that are currently Running.
                            let to_pause: Vec<&'static str> = effective
                                .iter()
                                .copied()
                                .filter(|s| !leased.contains(s))
                                .collect();
                            if !to_pause.is_empty()
                                && let Ok(running_list) = wtm_core::list_services()
                            {
                                for svc in to_pause {
                                    let is_running = running_list.iter().any(|entry| {
                                        entry.name.eq_ignore_ascii_case(svc)
                                            && entry.state == ServiceState::Running
                                    });
                                    if !is_running {
                                        continue;
                                    }
                                    // Write crash-recovery lease BEFORE stopping!
                                    leased.push(svc);
                                    persist_and_publish(&lease_path, &leased, &labels_arc);
                                    let label = is_allowlisted_service(svc)
                                        .map_or(svc, |(_, l)| l);
                                    match wtm_core::stop_service(svc) {
                                        Ok(()) => {
                                            events.info(
                                                None,
                                                format!("Focus mode: paused {label} ({svc})"),
                                            );
                                        }
                                        Err(e) => {
                                            warn!(service = svc, error = %e, "could not pause non-essential service");
                                            leased.retain(|&x| x != svc);
                                            persist_and_publish(&lease_path, &leased, &labels_arc);
                                        }
                                    }
                                }
                            }
                        }
                        WorkerCmd::ReleaseAll => {
                            for &svc in &leased {
                                let _ = wtm_core::start_service(svc);
                            }
                            leased.clear();
                            persist_and_publish(&lease_path, &leased, &labels_arc);
                            break;
                        }
                    }
                }
            })
            .ok();

        Self {
            tx: Some(tx),
            last_sent: (Vec::new(), true),
            paused_labels,
            live_system: true,
            stop,
            worker,
        }
    }

    pub fn sync(&mut self, wanted: &[&'static str], dry_run: bool) {
        if !self.live_system {
            return;
        }
        let next = (wanted.to_vec(), dry_run);
        if next != self.last_sent {
            self.last_sent = next.clone();
            if let Some(tx) = &self.tx {
                let _ = tx.send(WorkerCmd::SyncDesired {
                    wanted: next.0,
                    dry_run: next.1,
                });
            }
        }
    }

    pub fn paused_labels(&self) -> Vec<String> {
        self.paused_labels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn release(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(WorkerCmd::ReleaseAll);
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

fn persist_and_publish(
    lease_path: &Path,
    leased: &[&'static str],
    labels_arc: &Arc<Mutex<Vec<String>>>,
) {
    let file = ServiceLeaseFile {
        paused_services: leased.iter().map(|s| (*s).to_owned()).collect(),
    };
    file.save(lease_path);
    let friendly: Vec<String> = leased
        .iter()
        .map(|&svc| match is_allowlisted_service(svc) {
            Some((c, label)) => format!("{label} ({c})"),
            None => svc.to_owned(),
        })
        .collect();
    *labels_arc.lock().unwrap_or_else(PoisonError::into_inner) = friendly;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_accepts_only_safe_nonessential_services() {
        assert_eq!(
            is_allowlisted_service("wsearch"),
            Some(("WSearch", "Windows Search Indexer"))
        );
        assert_eq!(
            is_allowlisted_service("DiagTrack"),
            Some(("DiagTrack", "Connected Telemetry"))
        );
        for critical in ["RpcSs", "DcomLaunch", "WinDefend", "HousecatTaskMan", "Audiosrv"] {
            assert!(is_allowlisted_service(critical).is_none(), "{critical}");
        }
    }

    #[test]
    fn lease_file_round_trips_and_removes_when_empty() {
        let dir = std::env::temp_dir().join(format!("wtm-focus-lease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("focus-services-lease.json");

        let lease = ServiceLeaseFile {
            paused_services: vec!["WSearch".into(), "DiagTrack".into()],
        };
        lease.save(&path);
        assert!(path.is_file());
        assert_eq!(ServiceLeaseFile::load(&path), lease);

        ServiceLeaseFile::default().save(&path);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
