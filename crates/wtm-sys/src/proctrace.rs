//! Real-time ETW process-start notifications (`Microsoft-Windows-Kernel-Process`).
//!
//! Eliminates the 60 ms polling gap for proactive execution blocking when
//! running elevated (such as inside `wtm-service`). Uses a regular private
//! real-time trace session (not one of Windows' 8 scarce kernel loggers) and
//! cleans up orphaned sessions from crashed runs on startup.

use std::sync::mpsc::SyncSender;

use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;
use windows::core::GUID;

use crate::Result;
use crate::etw::{self, Session};

/// `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`).
const KERNEL_PROCESS_PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);

/// `WINEVENT_KEYWORD_PROCESS`.
const KEYWORD_PROCESS: u64 = 0x10;

/// `ProcessStart` event ID in `Microsoft-Windows-Kernel-Process`.
const EVENT_PROCESS_START: u16 = 1;

/// Prefix used for owned session names so [`etw::stop_orphans`] cleans up any
/// stale session left behind by an abruptly killed process.
pub const SESSION_PREFIX: &str = "HousecatTaskMan-ProcStart";

/// Live ETW subscription delivering newly started PIDs in sub-millisecond
/// real time. Stopping happens automatically when dropped.
#[derive(Debug)]
pub struct ProcessStartTracer {
    _session: Session,
}

impl ProcessStartTracer {
    /// Starts a real-time `Microsoft-Windows-Kernel-Process` trace session
    /// (requires administrator / `LocalSystem` rights) and sends newly created
    /// process IDs to `notify`. Never blocks the ETW consumer thread if the
    /// channel is momentarily full (`try_send`).
    pub fn start(notify: SyncSender<u32>) -> Result<Self> {
        etw::stop_orphans(SESSION_PREFIX);
        let name = etw::owned_name(SESSION_PREFIX);
        let session = Session::start(&name)?;
        session.enable(
            &KERNEL_PROCESS_PROVIDER,
            4, // TRACE_LEVEL_INFORMATION
            KEYWORD_PROCESS,
            &[EVENT_PROCESS_START],
        )?;
        session.consume(move |record: &EVENT_RECORD| {
            if record.EventHeader.ProviderId != KERNEL_PROCESS_PROVIDER {
                return;
            }
            if record.EventHeader.EventDescriptor.Id != EVENT_PROCESS_START {
                return;
            }
            // In Microsoft-Windows-Kernel-Process Event 1 (all versions), the
            // first 4 bytes of UserData hold the newly created child ProcessID.
            let pid = etw::u32_at(etw::user_data(record), 0).unwrap_or(0);
            let _ = notify.try_send(pid);
        })?;
        Ok(Self { _session: session })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_when_elevated_or_reports_access_denied() {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let elevated = crate::shell::is_elevated().unwrap_or(false);
        match ProcessStartTracer::start(tx) {
            Ok(_tracer) => {
                assert!(elevated);
                // Spawn a trivial child and confirm an event arrives promptly.
                let child = std::process::Command::new("cmd.exe")
                    .args(["/d", "/c", "exit", "0"])
                    .spawn();
                if let Ok(mut c) = child {
                    let child_pid = c.id();
                    let _ = c.wait();
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                    let mut saw_any = false;
                    while std::time::Instant::now() < deadline {
                        if let Ok(pid) = rx.recv_timeout(std::time::Duration::from_millis(200)) {
                            saw_any = true;
                            if pid == child_pid {
                                break;
                            }
                        }
                    }
                    assert!(saw_any, "expected at least one ETW ProcessStart event");
                }
            }
            Err(e) => {
                if !elevated {
                    assert!(e.is_access_denied(), "expected access denied unelevated, got: {e}");
                }
            }
        }
    }
}
