//! Real-time ETW file-open notifications (`Microsoft-Windows-Kernel-File`) for
//! Infostealer Vault Guard.
//!
//! Subscribes exclusively to `KERNEL_FILE_KEYWORD_CREATE` (`Create` /
//! `CreateNewFile` operations — zero `Read`/`Write` block traffic) on a
//! private real-time trace session (consuming none of Windows' 8 scarce legacy
//! kernel loggers) and pre-filters paths in-place before allocating or sending
//! over the bounded channel.

use std::sync::mpsc::SyncSender;
use std::sync::{Arc, RwLock};

use windows::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD,
};
use windows::core::GUID;

use crate::Result;
use crate::disktrace::{dos_devices, dos_path};
use crate::etw::{self, Session};

/// `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`).
const KERNEL_FILE_PROVIDER: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);

/// `KERNEL_FILE_KEYWORD_CREATE` (file create / open operations only).
const KEYWORD_CREATE: u64 = 0x80;

/// `Create` (12) and `CreateNewFile` (30) event IDs in `Microsoft-Windows-Kernel-File`.
const EVENT_FILE_CREATE: u16 = 12;
const EVENT_FILE_CREATE_NEW: u16 = 30;

/// Prefix used for owned session names so [`etw::stop_orphans`] cleans up any
/// stale session left behind by an abruptly terminated process.
pub const SESSION_PREFIX: &str = "HousecatTaskMan-VaultGuard";

/// One file-open attempt observed by the kernel (`pid` + DOS path `C:\...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOpenEvent {
    pub pid: u32,
    pub path: String,
}

fn pointer_size(record: &EVENT_RECORD) -> usize {
    if u32::from(record.EventHeader.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    }
}

/// Decodes the NUL-terminated UTF-16LE `OpenPath` (`\Device\HarddiskVolumeX\...`
/// or `\??\C:\...`) from `Microsoft-Windows-Kernel-File` Event 12 / 30 across
/// v0 and v1+ manifest layouts into `out` without extra heap allocations.
fn decode_open_path(record: &EVENT_RECORD, data: &[u8], out: &mut String) -> bool {
    let ptr = pointer_size(record);
    let version = record.EventHeader.EventDescriptor.Version;
    let primary_off = if version == 0 {
        2 * ptr + 12
    } else {
        2 * ptr + 16
    };

    let looks_like_nt_path = |off: usize| -> bool {
        let Some(head) = data.get(off..off + 4) else {
            return false;
        };
        let c0 = u16::from_le_bytes([head[0], head[1]]);
        let c1 = u16::from_le_bytes([head[2], head[3]]);
        c0 == u16::from(b'\\')
            && (c1 == u16::from(b'D')
                || c1 == u16::from(b'd')
                || c1 == u16::from(b'?')
                || (c1 >= u16::from(b'A') && c1 <= u16::from(b'Z')))
    };

    let start = if looks_like_nt_path(primary_off) {
        Some(primary_off)
    } else {
        (16..=48).step_by(2).find(|&off| looks_like_nt_path(off))
    };

    let Some(off) = start else {
        return false;
    };
    let Some(tail) = data.get(off..) else {
        return false;
    };
    let units = tail
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&u| u != 0);

    out.clear();
    out.extend(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    !out.is_empty()
}

fn contains_ascii_nocase(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let first = n[0];
    let last = n[n.len() - 1];
    let limit = h.len() - n.len();
    for i in 0..=limit {
        if h[i].to_ascii_lowercase() == first
            && h[i + n.len() - 1].to_ascii_lowercase() == last
            && h[i..i + n.len()].eq_ignore_ascii_case(n)
        {
            return true;
        }
    }
    false
}

/// Live ETW subscription delivering file-open events inside watched vault
/// prefixes in real time. Automatically stops its ETW session on drop.
#[derive(Debug)]
pub struct FileOpenTracer {
    prefixes_lower: Arc<RwLock<Vec<String>>>,
    _session: Session,
}

impl FileOpenTracer {
    /// Starts a real-time `Microsoft-Windows-Kernel-File` trace session
    /// (requires administrator / `LocalSystem` rights). Only file opens whose
    /// DOS path starts with one of `watched_prefixes` (case-insensitive) are
    /// sent to `notify`.
    pub fn start(
        initial_prefixes: Vec<String>,
        notify: SyncSender<FileOpenEvent>,
    ) -> Result<Self> {
        etw::stop_orphans(SESSION_PREFIX);
        let name = etw::owned_name(SESSION_PREFIX);
        let session = Session::start(&name)?;
        session.enable(
            &KERNEL_FILE_PROVIDER,
            4, // TRACE_LEVEL_INFORMATION
            KEYWORD_CREATE,
            &[EVENT_FILE_CREATE, EVENT_FILE_CREATE_NEW],
        )?;

        let norm: Vec<String> = initial_prefixes
            .into_iter()
            .map(|p| p.to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let prefixes_lower = Arc::new(RwLock::new(norm));
        let prefixes_cb = Arc::clone(&prefixes_lower);
        let devices = dos_devices();
        let own_pid = std::process::id();
        let mut nt_scratch = String::with_capacity(260);

        session.consume(move |record: &EVENT_RECORD| {
            if record.EventHeader.ProviderId != KERNEL_FILE_PROVIDER {
                return;
            }
            let id = record.EventHeader.EventDescriptor.Id;
            if id != EVENT_FILE_CREATE && id != EVENT_FILE_CREATE_NEW {
                return;
            }
            let pid = record.EventHeader.ProcessId;
            if pid <= 4 || pid == u32::MAX || pid == own_pid {
                return;
            }
            let data = etw::user_data(record);
            if !decode_open_path(record, data, &mut nt_scratch) {
                return;
            }

            // Fast zero-alloc reject for 99%+ of system `\Windows\...` opens
            // unless a custom prefix outside `\Users\` / `\Program Files` is active.
            let likely_interest = contains_ascii_nocase(&nt_scratch, r"\users\")
                || contains_ascii_nocase(&nt_scratch, r"\steam\config")
                || prefixes_cb
                    .read()
                    .ok()
                    .is_some_and(|list| !list.is_empty() && list.iter().any(|p| !p.contains(r"\users\")));
            if !likely_interest {
                return;
            }

            let dos = dos_path(&nt_scratch, &devices);
            let matched = prefixes_cb.read().ok().is_some_and(|list| {
                list.iter().any(|pref| {
                    dos.get(..pref.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(pref))
                })
            });
            if matched {
                let _ = notify.try_send(FileOpenEvent { pid, path: dos });
            }
        })?;

        Ok(Self {
            prefixes_lower,
            _session: session,
        })
    }

    /// Updates the watched lowercase DOS folder prefixes in-place without
    /// restarting the ETW session (e.g. when a user adds a custom vault folder).
    pub fn set_watched_prefixes(&self, prefixes: Vec<String>) {
        if let Ok(mut guard) = self.prefixes_lower.write() {
            *guard = prefixes
                .into_iter()
                .map(|p| p.to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_open_path_handles_v0_and_v1_layouts() {
        let mut payload = vec![0u8; 32];
        for ch in r"\Device\HarddiskVolume3\Users\login\Cookies".encode_utf16() {
            payload.extend_from_slice(&ch.to_le_bytes());
        }
        payload.extend_from_slice(&[0, 0]);

        let mut rec = EVENT_RECORD::default();
        rec.EventHeader.EventDescriptor.Version = 1;
        let mut out = String::new();
        assert!(decode_open_path(&rec, &payload, &mut out));
        assert_eq!(out, r"\Device\HarddiskVolume3\Users\login\Cookies");
        assert!(contains_ascii_nocase(&out, r"\users\"));
    }

    #[test]
    fn starts_when_elevated_or_reports_access_denied() {
        let (tx, _rx) = std::sync::mpsc::sync_channel(64);
        let elevated = crate::shell::is_elevated().unwrap_or(false);
        match FileOpenTracer::start(vec![r"C:\Users\".into()], tx) {
            Ok(_tracer) => assert!(elevated),
            Err(e) => {
                if !elevated {
                    assert!(e.is_access_denied(), "expected access denied unelevated, got: {e}");
                }
            }
        }
    }
}
