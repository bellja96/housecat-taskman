//! Real-time ETW file-open & write notifications (`Microsoft-Windows-Kernel-File`)
//! for Infostealer Vault Guard.
//!
//! Subscribes to `Create`, `CreateNewFile`, `DeletePath`, `RenamePath`, and
//! `Write` on a private real-time trace session (consuming none of Windows' 8
//! scarce legacy kernel loggers), distinguishing read-only file opens from
//! file creations, overwrites, writes, renames, and deletions while keeping
//! non-vault `Write` callbacks zero-alloc (`O(1)` `FileObject` map check).

use std::sync::mpsc::SyncSender;
use std::sync::{Arc, RwLock};

use windows::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD,
};
use windows::Win32::System::Threading::{
    GetProcessIdOfThread, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
};
use windows::core::GUID;

use crate::Result;
use crate::disktrace::{dos_devices, dos_path};
use crate::etw::{self, Session, u32_at, u64_at};
use crate::fasthash::{FastMap, FastSet};
use crate::handle::OwnedHandle;

/// `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`).
const KERNEL_FILE_PROVIDER: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);

/// `KERNEL_FILE_KEYWORD_CREATE` (0x80)
/// | `KERNEL_FILE_KEYWORD_WRITE` (0x200)
/// | `KERNEL_FILE_KEYWORD_DELETE_PATH` (0x400)
/// | `KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH` (0x800)
/// | `KERNEL_FILE_KEYWORD_CREATE_NEW_FILE` (0x1000).
const KEYWORDS_VAULT_GUARD: u64 = 0x80 | 0x200 | 0x400 | 0x800 | 0x1000;

/// Event IDs in `Microsoft-Windows-Kernel-File`.
const EVENT_FILE_CREATE: u16 = 12;
const EVENT_FILE_WRITE: u16 = 16;
const EVENT_FILE_DELETE_PATH: u16 = 26;
const EVENT_FILE_RENAME_PATH: u16 = 27;
const EVENT_FILE_CREATE_NEW: u16 = 30;

/// NT `IRP_MJ_CREATE` disposition & option constants (`IrpSp->Parameters.Create.Options`).
const FILE_OPEN_DISPOSITION: u32 = 1;
const FILE_DELETE_ON_CLOSE_OPTION: u32 = 0x0000_1000;
const MAX_TRACKED_VAULT_OBJECTS: usize = 4096;

/// Prefix used for owned session names so [`etw::stop_orphans`] cleans up any
/// stale session left behind by an abruptly terminated process.
pub const SESSION_PREFIX: &str = "HousecatTaskMan-VaultGuard";

/// One file-open or file-write/modify attempt observed by the kernel
/// (`pid` + DOS path `C:\...` + `is_write`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOpenEvent {
    pub pid: u32,
    pub path: String,
    /// `true` when the operation creates, writes, overwrites, truncates,
    /// renames, or deletes the target file; `false` for a read-only open.
    pub is_write: bool,
}

fn pointer_size(record: &EVENT_RECORD) -> usize {
    if u32::from(record.EventHeader.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    }
}

fn pointer_at(d: &[u8], at: usize, ptr: usize) -> Option<u64> {
    if ptr == 4 {
        u32_at(d, at).map(u64::from)
    } else {
        u64_at(d, at)
    }
}

/// Resolves the true process ID that issued a `Microsoft-Windows-Kernel-File`
/// IRP from the payload's `IssuingThreadId` field (`v1+`), preventing false PID
/// attribution when a filesystem minifilter pends/completes an IRP on a
/// different thread/process context than `EventHeader.ProcessId`.
fn resolve_issuing_pid(record: &EVENT_RECORD, data: &[u8]) -> Option<u32> {
    let version = record.EventHeader.EventDescriptor.Version;
    if version >= 1 {
        let ptr = pointer_size(record);
        let id = record.EventHeader.EventDescriptor.Id;
        let tid_off = match id {
            EVENT_FILE_CREATE | EVENT_FILE_CREATE_NEW => Some(2 * ptr),
            EVENT_FILE_WRITE => Some(8 + 3 * ptr),
            EVENT_FILE_DELETE_PATH | EVENT_FILE_RENAME_PATH => Some(4 * ptr),
            _ => None,
        };
        if let Some(off) = tid_off
            && let Some(tid) = u32_at(data, off)
            && tid != 0
            && tid != u32::MAX
        {
            // SAFETY: `OpenThread` with `THREAD_QUERY_LIMITED_INFORMATION` returns
            // an owned Win32 handle closed immediately by `OwnedHandle` on drop.
            if let Ok(raw) = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid) } {
                let h = OwnedHandle::new(raw);
                // SAFETY: `h.raw()` is a valid thread handle with query rights.
                let pid = unsafe { GetProcessIdOfThread(h.raw()) };
                if pid > 4 && pid != u32::MAX {
                    return Some(pid);
                }
            }
            // If `IssuingThreadId` was present in v1+ but the short-lived thread
            // already exited before the ETW buffer flushed, do NOT fall back to a
            // potentially unrelated preempted `EventHeader.ProcessId`.
            return None;
        }
    }
    let header_pid = record.EventHeader.ProcessId;
    (header_pid > 4 && header_pid != u32::MAX).then_some(header_pid)
}

/// Returns `true` when an Event 12 (`Create`) `CreateOptions` field indicates
/// a file creation, overwrite, supersede, truncation, or delete-on-close rather
/// than an existing-file `FILE_OPEN` (`1`).
fn create_options_imply_write(record: &EVENT_RECORD, data: &[u8]) -> bool {
    let ptr = pointer_size(record);
    let version = record.EventHeader.EventDescriptor.Version;
    // Event 12 layout:
    // v0: [0] Irp (ptr), [1] ThreadId/FileObject (ptr), [2] CreateOptions (u32)
    // v1: [0] Irp (ptr), [1] FileObject (ptr), [2] IssuingThreadId (u32), [3] CreateOptions (u32)
    let opt_off = if version == 0 { 2 * ptr } else { 2 * ptr + 4 };
    let Some(create_options) = u32_at(data, opt_off) else {
        return false;
    };
    let disposition = (create_options >> 24) & 0xFF;
    disposition != FILE_OPEN_DISPOSITION || (create_options & FILE_DELETE_ON_CLOSE_OPTION) != 0
}

/// Decodes the NUL-terminated UTF-16LE `FileName` / `FilePath`
/// (`\Device\HarddiskVolumeX\...` or `\??\C:\...`) from
/// `Microsoft-Windows-Kernel-File` Events 12, 26, 27, and 30 across v0 and v1+
/// manifest layouts into `out` without extra heap allocations.
fn decode_open_path(record: &EVENT_RECORD, data: &[u8], out: &mut String) -> bool {
    let ptr = pointer_size(record);
    let id = record.EventHeader.EventDescriptor.Id;
    let version = record.EventHeader.EventDescriptor.Version;
    let primary_off = if id == EVENT_FILE_DELETE_PATH || id == EVENT_FILE_RENAME_PATH {
        // Event 26 / 27: 4 pointers + (IssuingThreadId u32 in v1) + InfoClass u32
        if version == 0 {
            4 * ptr + 4
        } else {
            4 * ptr + 8
        }
    } else if version == 0 {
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
        (16..=56).step_by(2).find(|&off| looks_like_nt_path(off))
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
            KEYWORDS_VAULT_GUARD,
            &[
                EVENT_FILE_CREATE,
                EVENT_FILE_WRITE,
                EVENT_FILE_DELETE_PATH,
                EVENT_FILE_RENAME_PATH,
                EVENT_FILE_CREATE_NEW,
            ],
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
        // Tracks `FileObject -> DOS path` strictly for files opened inside
        // watched vault prefixes so subsequent `WriteFile` (`EVENT_FILE_WRITE`)
        // operations on an `OPEN_EXISTING` handle are caught immediately while
        // non-vault disk writes exit in one `O(1)` hash check.
        let mut watched_file_objects: FastMap<u64, String> = FastMap::default();
        let mut notified_writes: FastSet<(u32, u64)> = FastSet::default();

        session.consume(move |record: &EVENT_RECORD| {
            if record.EventHeader.ProviderId != KERNEL_FILE_PROVIDER {
                return;
            }
            let id = record.EventHeader.EventDescriptor.Id;
            let data = etw::user_data(record);
            let ptr = pointer_size(record);

            if id == EVENT_FILE_WRITE {
                if watched_file_objects.is_empty() {
                    return;
                }
                // Event 16 layout: [0] ByteOffset (u64), [1] Irp (ptr), [2] FileObject (ptr)
                let Some(file_obj) = pointer_at(data, 8 + ptr, ptr).filter(|&fo| fo != 0) else {
                    return;
                };
                if let Some(dos_path_ref) = watched_file_objects.get(&file_obj)
                    && let Some(pid) = resolve_issuing_pid(record, data).filter(|&p| p != own_pid)
                    && notified_writes.insert((pid, file_obj))
                {
                    let _ = notify.try_send(FileOpenEvent {
                        pid,
                        path: dos_path_ref.clone(),
                        is_write: true,
                    });
                    if notified_writes.len() >= MAX_TRACKED_VAULT_OBJECTS {
                        notified_writes.clear();
                    }
                }
                return;
            }

            if !matches!(
                id,
                EVENT_FILE_CREATE
                    | EVENT_FILE_CREATE_NEW
                    | EVENT_FILE_DELETE_PATH
                    | EVENT_FILE_RENAME_PATH
            ) {
                return;
            }
            if !decode_open_path(record, data, &mut nt_scratch) {
                return;
            }

            // Fast zero-alloc reject for 99%+ of system `\Windows\...` opens
            // unless a custom prefix outside `\Users\` / `\Steam\config` is active.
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
                let Some(pid) = resolve_issuing_pid(record, data).filter(|&p| p != own_pid) else {
                    return;
                };
                let is_write = match id {
                    EVENT_FILE_CREATE_NEW | EVENT_FILE_DELETE_PATH | EVENT_FILE_RENAME_PATH => true,
                    EVENT_FILE_CREATE => create_options_imply_write(record, data),
                    _ => false,
                };
                if matches!(id, EVENT_FILE_CREATE | EVENT_FILE_CREATE_NEW)
                    && let Some(file_obj) = pointer_at(data, ptr, ptr).filter(|&fo| fo != 0)
                {
                    if watched_file_objects.len() >= MAX_TRACKED_VAULT_OBJECTS {
                        watched_file_objects.clear();
                    }
                    notified_writes.remove(&(pid, file_obj));
                    watched_file_objects.insert(file_obj, dos.clone());
                }
                let _ = notify.try_send(FileOpenEvent {
                    pid,
                    path: dos,
                    is_write,
                });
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
        // Set CreateOptions at offset 20 (v1 64-bit: 2*8 + 4 = 20) to FILE_OPEN (1 << 24).
        let file_open_opts = (FILE_OPEN_DISPOSITION << 24).to_le_bytes();
        payload[20..24].copy_from_slice(&file_open_opts);
        for ch in r"\Device\HarddiskVolume3\Users\login\Cookies".encode_utf16() {
            payload.extend_from_slice(&ch.to_le_bytes());
        }
        payload.extend_from_slice(&[0, 0]);

        let mut rec = EVENT_RECORD::default();
        rec.EventHeader.EventDescriptor.Id = EVENT_FILE_CREATE;
        rec.EventHeader.EventDescriptor.Version = 1;
        let mut out = String::new();
        assert!(decode_open_path(&rec, &payload, &mut out));
        assert_eq!(out, r"\Device\HarddiskVolume3\Users\login\Cookies");
        assert!(contains_ascii_nocase(&out, r"\users\"));
        assert!(!create_options_imply_write(&rec, &payload));

        // FILE_OVERWRITE_IF (5 << 24, i.e. CREATE_ALWAYS) must be flagged as a write open!
        let overwrite_opts = (5u32 << 24).to_le_bytes();
        payload[20..24].copy_from_slice(&overwrite_opts);
        assert!(create_options_imply_write(&rec, &payload));

        // FILE_OPEN with FILE_DELETE_ON_CLOSE must also be flagged as a write/modify open!
        let del_opts = ((FILE_OPEN_DISPOSITION << 24) | FILE_DELETE_ON_CLOSE_OPTION).to_le_bytes();
        payload[20..24].copy_from_slice(&del_opts);
        assert!(create_options_imply_write(&rec, &payload));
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
