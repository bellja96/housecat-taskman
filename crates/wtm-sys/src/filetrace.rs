//! Real-time ETW file-open & path-mutation notifications (`Microsoft-Windows-Kernel-File`)
//! for Infostealer Vault Guard.
//!
//! Design guarantees against lazy-writer & kernel pool-reuse misattribution:
//! - Subscribes exclusively to handle-creation and path-mutation events
//!   (`Create`, `CreateNewFile`, `DeletePath`, `RenamePath`) on a low-latency
//!   `FILETIME`-stamped private real-time trace session — intentionally omitting
//!   `KERNEL_FILE_KEYWORD_WRITE` (`Event 16`), which fires on NT Cache Manager
//!   (`Cc`) lazy-writer flushes, memory-mapped section writebacks, and recycled
//!   per-CPU `FILE_OBJECT` lookaside pointers.
//! - Uses two-path timestamp-verified attribution (`EventHeader.ThreadId ==
//!   IssuingThreadId` -> `EventHeader.ProcessId` verified via `GetProcessTimes <=
//!   EventHeader.TimeStamp`; minifilter-pended IRPs -> `OpenThread(IssuingThreadId)`
//!   verified via `GetThreadTimes <= EventHeader.TimeStamp`), rejecting `System`
//!   (`PID <= 4`) worker threads and recycled `TID`/`PID`s.
//! - Filters `FILE_DIRECTORY_FILE` directory-only opens, NTFS metadata files,
//!   and read-only `:Zone.Identifier` ADS probes while normalizing `::$DATA`
//!   default data stream suffixes so `Cookies::$DATA` cannot bypass matching.

use std::sync::mpsc::SyncSender;
use std::sync::{Arc, RwLock};

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD};
use windows::Win32::System::Threading::{
    GetProcessIdOfThread, GetProcessTimes, GetThreadTimes, OpenProcess, OpenThread,
    PROCESS_QUERY_LIMITED_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
};
use windows::core::GUID;

use crate::Result;
use crate::disktrace::{dos_devices, dos_path};
use crate::etw::{self, Session, u32_at};
use crate::handle::OwnedHandle;

/// `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`).
const KERNEL_FILE_PROVIDER: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);

/// `KERNEL_FILE_KEYWORD_CREATE` (0x80)
/// | `KERNEL_FILE_KEYWORD_DELETE_PATH` (0x400)
/// | `KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH` (0x800)
/// | `KERNEL_FILE_KEYWORD_CREATE_NEW_FILE` (0x1000).
///
/// Intentionally omits `KERNEL_FILE_KEYWORD_WRITE` (0x200) so NTFS / Cache Manager
/// lazy-writer flushes and memory-mapped database writebacks never enter Vault Guard.
const KEYWORDS_VAULT_GUARD: u64 = 0x80 | 0x400 | 0x800 | 0x1000;

/// Event IDs in `Microsoft-Windows-Kernel-File`.
const EVENT_FILE_CREATE: u16 = 12;
const EVENT_FILE_DELETE_PATH: u16 = 26;
const EVENT_FILE_RENAME_PATH: u16 = 27;
const EVENT_FILE_CREATE_NEW: u16 = 30;

/// NT `IRP_MJ_CREATE` disposition & option constants (`IrpSp->Parameters.Create.Options`).
const FILE_OPEN_DISPOSITION: u32 = 1;
const FILE_DIRECTORY_FILE_OPTION: u32 = 0x0000_0001;
const FILE_DELETE_ON_CLOSE_OPTION: u32 = 0x0000_1000;

/// Low-latency 16 KiB ETW buffer size so Vault Guard file-open buffers flush
/// rapidly under burst I/O.
const VAULT_BUFFER_KB: u32 = 16;

/// Tolerance (`25 ms` = `250_000 * 100 ns`) between coarse `KeQuerySystemTime`
/// (`ETHREAD`/`EPROCESS` `CreateTime`, ~15.6 ms interrupt tick) and precise
/// `KeQuerySystemTimePrecise` (`EVENT_HEADER::TimeStamp`) when `EventHeader`
/// synchronously matched the issuing thread.
const SAME_THREAD_CLOCK_SKEW_100NS: i64 = 250_000;

/// Stricter tolerance (`5 ms` = `50_000 * 100 ns`) when resolving a pended
/// minifilter IRP across different threads via `OpenThread(IssuingThreadId)`.
const PENDED_THREAD_CLOCK_SKEW_100NS: i64 = 50_000;

/// Prefix used for owned session names so [`etw::stop_orphans`] cleans up any
/// stale session left behind by an abruptly terminated process.
pub const SESSION_PREFIX: &str = "HousecatTaskMan-VaultGuard";

/// One file-open or path-mutation attempt observed by the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOpenEvent {
    pub pid: u32,
    pub path: String,
    /// `true` when the operation creates, overwrites, supersedes, truncates,
    /// marks delete-on-close, renames, or deletes the target file; `false` for
    /// a read-only existing-file open (`FILE_OPEN`).
    pub is_write: bool,
    /// Kernel event timestamp in 100-nanosecond `FILETIME` units (`0` in offline tests).
    pub timestamp_filetime: i64,
}

fn pointer_size(record: &EVENT_RECORD) -> usize {
    if u32::from(record.EventHeader.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    }
}

fn filetime_to_i64(ft: FILETIME) -> i64 {
    ((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)) as i64
}

fn process_created_before(pid: u32, event_ts: i64, max_skew_100ns: i64) -> bool {
    if pid <= 4 || pid == u32::MAX {
        return false;
    }
    if event_ts <= 0 {
        return true;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` returns an
    // owned handle closed immediately on drop.
    let Ok(raw) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };
    let h = OwnedHandle::new(raw);
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: `h.raw()` has `PROCESS_QUERY_LIMITED_INFORMATION` and out-pointers are valid.
    if unsafe { GetProcessTimes(h.raw(), &mut created, &mut exited, &mut kernel, &mut user) }
        .is_err()
    {
        return false;
    }
    filetime_to_i64(created) <= event_ts.saturating_add(max_skew_100ns)
}

fn payload_issuing_tid(record: &EVENT_RECORD, data: &[u8]) -> Option<u32> {
    if record.EventHeader.EventDescriptor.Version < 1 {
        return None;
    }
    let ptr = pointer_size(record);
    let tid_off = match record.EventHeader.EventDescriptor.Id {
        EVENT_FILE_CREATE | EVENT_FILE_CREATE_NEW => Some(2 * ptr),
        EVENT_FILE_DELETE_PATH | EVENT_FILE_RENAME_PATH => Some(4 * ptr),
        _ => None,
    }?;
    u32_at(data, tid_off).filter(|&tid| tid != 0 && tid != u32::MAX)
}

/// Resolves the true user-mode process ID that issued a `Microsoft-Windows-Kernel-File`
/// operation while preventing both minifilter worker-thread misattribution AND
/// post-exit `TID`/`PID` recycling misattribution:
///
/// 1. **Direct path (`EventHeader.ThreadId == IssuingThreadId`)**: the event was
///    logged synchronously on the issuing thread itself, so the kernel-captured
///    `EventHeader.ProcessId` is authoritative even if the worker thread exits
///    microseconds later (verified against `GetProcessTimes <= event_ts`).
/// 2. **Minifilter-pended path (`EventHeader.ThreadId != IssuingThreadId`)**: a
///    filesystem/AV minifilter completed the IRP on a different worker thread
///    (typically `System` `PID 4`); we open `IssuingThreadId` and accept its
///    owning process only when `pid > 4` AND `GetThreadTimes` proves that thread
///    was created at or before `EventHeader.TimeStamp` (never a recycled `TID`).
fn resolve_issuing_pid(record: &EVENT_RECORD, data: &[u8]) -> Option<u32> {
    let event_ts = record.EventHeader.TimeStamp;
    let header_pid = record.EventHeader.ProcessId;
    let header_tid = record.EventHeader.ThreadId;

    if let Some(issuing_tid) = payload_issuing_tid(record, data) {
        if issuing_tid == header_tid {
            return process_created_before(header_pid, event_ts, SAME_THREAD_CLOCK_SKEW_100NS)
                .then_some(header_pid);
        }

        // SAFETY: `OpenThread` returns an owned handle closed on drop.
        let raw = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, issuing_tid) }.ok()?;
        let h = OwnedHandle::new(raw);
        // SAFETY: `h.raw()` is a valid thread handle with query rights.
        let pid = unsafe { GetProcessIdOfThread(h.raw()) };
        if pid <= 4 || pid == u32::MAX {
            return None;
        }
        if event_ts > 0 {
            let (mut created, mut exited, mut kernel, mut user) = (
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
            );
            // SAFETY: `h.raw()` is valid and out-pointers reference stack FILETIMEs.
            unsafe { GetThreadTimes(h.raw(), &mut created, &mut exited, &mut kernel, &mut user) }
                .ok()?;
            if filetime_to_i64(created) > event_ts.saturating_add(PENDED_THREAD_CLOCK_SKEW_100NS) {
                // `issuing_tid` was created AFTER the kernel logged this IRP -> TID reuse!
                return None;
            }
        }
        return process_created_before(pid, event_ts, SAME_THREAD_CLOCK_SKEW_100NS).then_some(pid);
    }

    // Legacy v0 fallback (no `IssuingThreadId` in payload): accept `header_pid`
    // only for live user-mode processes created at or before `event_ts`.
    process_created_before(header_pid, event_ts, SAME_THREAD_CLOCK_SKEW_100NS).then_some(header_pid)
}

fn create_options_raw(record: &EVENT_RECORD, data: &[u8]) -> Option<u32> {
    let id = record.EventHeader.EventDescriptor.Id;
    if !matches!(id, EVENT_FILE_CREATE | EVENT_FILE_CREATE_NEW) {
        return None;
    }
    let ptr = pointer_size(record);
    let version = record.EventHeader.EventDescriptor.Version;
    // Event 12 / 30 layout:
    // v0: [0] Irp (ptr), [1] FileObject (ptr), [2] CreateOptions (u32)
    // v1: [0] Irp (ptr), [1] FileObject (ptr), [2] IssuingThreadId (u32), [3] CreateOptions (u32)
    let opt_off = if version == 0 { 2 * ptr } else { 2 * ptr + 4 };
    u32_at(data, opt_off)
}

/// Returns `true` when an Event 12 (`Create`) `CreateOptions` field explicitly
/// opens a directory (`FILE_DIRECTORY_FILE`) rather than a data file.
fn is_directory_only_create(record: &EVENT_RECORD, data: &[u8]) -> bool {
    create_options_raw(record, data)
        .is_some_and(|opts| (opts & FILE_DIRECTORY_FILE_OPTION) != 0)
}

/// Returns `true` when an Event 12 (`Create`) `CreateOptions` field indicates
/// a file creation, overwrite, supersede, truncation, or delete-on-close rather
/// than an existing-file `FILE_OPEN` (`1`).
fn create_options_imply_write(record: &EVENT_RECORD, data: &[u8]) -> bool {
    let Some(create_options) = create_options_raw(record, data) else {
        return false;
    };
    let disposition = (create_options >> 24) & 0xFF;
    disposition != FILE_OPEN_DISPOSITION || (create_options & FILE_DELETE_ON_CLOSE_OPTION) != 0
}

/// Strips trailing NTFS default data-stream suffixes (`::$DATA` / `:$DATA`) so
/// `Cookies::$DATA` maps cleanly to `Cookies`, and returns `None` when the path
/// targets a directory root, an NTFS internal `$` metadata stream (`$Mft`,
/// `$LogFile`, `$UsnJrnl`, `$Extend`), or a non-data read-only Alternate Data
/// Stream probe (`:Zone.Identifier`, `:encryptable`, `:favicon`).
fn sanitize_target_dos_path(dos: &str, is_write: bool) -> Option<String> {
    let trimmed = dos.trim();
    if trimmed.is_empty() || trimmed.ends_with('\\') || trimmed.ends_with('/') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for ntfs_meta in [
        r"\$mft",
        r"\$logfile",
        r"\$usnjrnl",
        r"\$extend\",
        r"\$secure",
        r"\$bitmap",
    ] {
        if lower.contains(ntfs_meta) {
            return None;
        }
    }

    // Strip explicit default data stream suffix `::$data` if present.
    let base = if lower.ends_with("::$data") {
        &trimmed[..trimmed.len() - "::$data".len()]
    } else {
        trimmed
    };

    // Inspect the final path component for secondary Alternate Data Streams (`file:stream`).
    let file_part = base.rsplit(['\\', '/']).next().unwrap_or(base);
    if let Some((_, stream_part)) = file_part.split_once(':') {
        let stream_lower = stream_part.trim_end_matches(":$data").to_ascii_lowercase();
        if !stream_lower.is_empty() {
            // Non-primary ADS (such as SmartScreen / Explorer `:Zone.Identifier` MOTW probes)
            // never contains browser cookie/password bytes on read-only opens.
            if !is_write
                && matches!(
                    stream_lower.as_str(),
                    "zone.identifier" | "encryptable" | "favicon" | "smartscreen"
                )
            {
                return None;
            }
        }
    }

    Some(base.to_owned())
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

/// Live ETW subscription delivering file-open and path-mutation events inside
/// watched vault prefixes in real time. Automatically stops its ETW session on drop.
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
        let session = Session::start_low_latency_filetime(&name, VAULT_BUFFER_KB)?;
        session.enable(
            &KERNEL_FILE_PROVIDER,
            4, // TRACE_LEVEL_INFORMATION
            KEYWORDS_VAULT_GUARD,
            &[
                EVENT_FILE_CREATE,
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

        session.consume(move |record: &EVENT_RECORD| {
            if record.EventHeader.ProviderId != KERNEL_FILE_PROVIDER {
                return;
            }
            let id = record.EventHeader.EventDescriptor.Id;
            if !matches!(
                id,
                EVENT_FILE_CREATE
                    | EVENT_FILE_CREATE_NEW
                    | EVENT_FILE_DELETE_PATH
                    | EVENT_FILE_RENAME_PATH
            ) {
                return;
            }

            let data = etw::user_data(record);
            if matches!(id, EVENT_FILE_CREATE | EVENT_FILE_CREATE_NEW)
                && is_directory_only_create(record, data)
            {
                return;
            }
            if !decode_open_path(record, data, &mut nt_scratch) {
                return;
            }

            // Fast zero-alloc reject for 99%+ of system `\Windows\...` opens
            // unless a custom prefix outside `\Users\` / `\Steam\config` is active.
            let likely_interest = contains_ascii_nocase(&nt_scratch, r"\users\")
                || contains_ascii_nocase(&nt_scratch, r"\steam\config")
                || prefixes_cb.read().ok().is_some_and(|list| {
                    !list.is_empty() && list.iter().any(|p| !p.contains(r"\users\"))
                });
            if !likely_interest {
                return;
            }

            let raw_dos = dos_path(&nt_scratch, &devices);
            let is_write = match id {
                EVENT_FILE_CREATE_NEW | EVENT_FILE_DELETE_PATH | EVENT_FILE_RENAME_PATH => true,
                EVENT_FILE_CREATE => create_options_imply_write(record, data),
                _ => false,
            };
            let Some(dos) = sanitize_target_dos_path(&raw_dos, is_write) else {
                return;
            };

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
                let _ = notify.try_send(FileOpenEvent {
                    pid,
                    path: dos,
                    is_write,
                    timestamp_filetime: record.EventHeader.TimeStamp,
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
    fn decode_open_path_and_create_options_filter_directory_opens_and_ads_noise() {
        let mut payload = vec![0u8; 24];
        // v1 64-bit: [0] Irp (0..8), [1] FileObject (8..16), [2] IssuingThreadId (16..20), [3] CreateOptions (20..24),
        // [4] CreateAttributes (24..28), [5] ShareAccess (28..32), [6] FileName (32..)
        payload.resize(32, 0);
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
        assert!(!is_directory_only_create(&rec, &payload));

        // Directory-only handle probes (`FILE_DIRECTORY_FILE`) must be filtered out.
        let dir_opts = ((FILE_OPEN_DISPOSITION << 24) | FILE_DIRECTORY_FILE_OPTION).to_le_bytes();
        payload[20..24].copy_from_slice(&dir_opts);
        assert!(is_directory_only_create(&rec, &payload));

        // FILE_OVERWRITE_IF (5 << 24, i.e. CREATE_ALWAYS) must be flagged as a write open!
        let overwrite_opts = (5u32 << 24).to_le_bytes();
        payload[20..24].copy_from_slice(&overwrite_opts);
        assert!(create_options_imply_write(&rec, &payload));

        // FILE_OPEN with FILE_DELETE_ON_CLOSE must also be flagged as a write/modify open!
        let del_opts = ((FILE_OPEN_DISPOSITION << 24) | FILE_DELETE_ON_CLOSE_OPTION).to_le_bytes();
        payload[20..24].copy_from_slice(&del_opts);
        assert!(create_options_imply_write(&rec, &payload));

        // Default `::$DATA` stream suffix is normalized so `Cookies::$DATA` cannot bypass Vault Guard,
        // while NTFS metadata and read-only `:Zone.Identifier` ADS checks are ignored.
        assert_eq!(
            sanitize_target_dos_path(r"C:\Users\login\Cookies::$DATA", false).as_deref(),
            Some(r"C:\Users\login\Cookies")
        );
        assert_eq!(
            sanitize_target_dos_path(r"C:\Users\login\Cookies:Zone.Identifier", false),
            None
        );
        assert_eq!(sanitize_target_dos_path(r"C:\$UsnJrnl:$J", false), None);
        assert_eq!(sanitize_target_dos_path(r"C:\Users\login\Cookies\", false), None);
    }

    #[test]
    fn resolve_issuing_pid_rejects_kernel_pids_and_recycled_tids_after_event_timestamp() {
        let mut payload = vec![0u8; 32];
        let mut rec = EVENT_RECORD::default();
        rec.EventHeader.EventDescriptor.Id = EVENT_FILE_CREATE;
        rec.EventHeader.EventDescriptor.Version = 1;

        // 1. Kernel System PID 4 is always rejected even on direct same-thread match.
        rec.EventHeader.ProcessId = 4;
        rec.EventHeader.ThreadId = 88;
        payload[16..20].copy_from_slice(&88u32.to_le_bytes());
        assert_eq!(resolve_issuing_pid(&rec, &payload), None);

        // 2. Minifilter-pended IRP (`EventHeader.ThreadId != IssuingThreadId`) whose
        // `IssuingThreadId` belongs to a thread created AFTER `EventHeader.TimeStamp`
        // (simulating post-exit TID recycling) MUST be rejected (`None`)!
        // SAFETY: `GetCurrentThreadId` has no preconditions and reads TEB state.
        let cur_tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
        rec.EventHeader.ProcessId = 4; // completed on System worker thread
        rec.EventHeader.ThreadId = cur_tid.wrapping_add(10_000);
        // Stamp the event far in the past (year 2000 FILETIME) so our current thread's
        // `CreateTime` is guaranteed to be newer than `EventHeader.TimeStamp`.
        rec.EventHeader.TimeStamp = 125_911_584_000_000_000;
        payload[16..20].copy_from_slice(&cur_tid.to_le_bytes());
        assert_eq!(resolve_issuing_pid(&rec, &payload), None);

        // 3. Conversely, when `EventHeader.TimeStamp` is >= our thread & process creation
        // time, the pended IRP resolves cleanly to our current PID!
        // SAFETY: `GetSystemTimeAsFileTime` has no preconditions and returns by value.
        let now_ft =
            unsafe { windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime() };
        rec.EventHeader.TimeStamp = filetime_to_i64(now_ft);
        assert_eq!(
            resolve_issuing_pid(&rec, &payload),
            Some(std::process::id())
        );
    }

    #[test]
    fn starts_when_elevated_or_reports_access_denied() {
        let (tx, _rx) = std::sync::mpsc::sync_channel(64);
        let elevated = crate::shell::is_elevated().unwrap_or(false);
        match FileOpenTracer::start(vec![r"C:\Users\".into()], tx) {
            Ok(_tracer) => assert!(elevated),
            Err(e) => {
                if !elevated {
                    assert!(
                        e.is_access_denied(),
                        "expected access denied unelevated, got: {e}"
                    );
                }
            }
        }
    }
}
