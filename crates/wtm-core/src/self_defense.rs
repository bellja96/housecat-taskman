//! TaskCat Self-Defense (Anti-Tamper) shared policy, canonical install-path
//! verification, and maintenance handshake.
//!
//! Persisted exclusively under `%ProgramData%\HousecatTaskMan\self-defense.json`
//! with an explicit DACL (`SYSTEM` and `Administrators` write; `Users` read-only)
//! so unprivileged user-session processes cannot spoof or desynchronize
//! `LocalSystem` protection state.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

pub const MAIN_SERVICE: &str = "HousecatTaskMan";
pub const WATCHDOG_SERVICE: &str = "HousecatWatchdog";

/// `SYSTEM` and `Administrators` full control; `Built-in Users` read-only.
pub const SELF_DEFENSE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

const KNOWN_OWN_BINARIES: &[&str] = &[
    "housecat-taskman.exe",
    "hck.exe",
    "hck-service.exe",
    "hck-updater.exe",
    "wtm-hardware.exe",
    "clamd.exe",
    "clamscan.exe",
    "freshclam.exe",
    "pawnio_setup.exe",
];

/// Fast filename-only check used to avoid unnecessary process handle opens on
/// unrelated processes before full canonical path verification.
pub fn is_known_own_binary_name(name: &str) -> bool {
    KNOWN_OWN_BINARIES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn normalize_dir(path: &Path) -> String {
    let raw = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    lexical_normalize(&raw)
}

/// Pure in-memory Windows path normalization (lowercase, backslash-separated,
/// stripped of `\\?\` prefix and trailing separators) with zero disk syscalls.
fn lexical_normalize(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut s = raw.replace('/', "\\");
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_owned();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s.to_ascii_lowercase()
}

fn has_traversal_or_short_name(lex: &str) -> bool {
    lex.contains('~')
        || lex
            .split('\\')
            .any(|seg| seg == "." || seg == "..")
}

/// Returns the verified machine installation directory recorded by the MSI
/// installer (`HKLM\Software\HousecatTaskMan\InstallDir`), falling back to
/// `C:\Program Files\Housecat TaskMan` when present on disk.
pub fn verified_install_dir() -> Option<PathBuf> {
    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"Software\HousecatTaskMan", KEY_READ)
        && let Ok(dir) = key.get_value::<String, _>("InstallDir")
    {
        let p = PathBuf::from(dir.trim());
        if p.is_dir() && wtm_sys::security::only_admins_control(&p).unwrap_or(false) {
            return Some(p);
        }
    }
    let default_pf = PathBuf::from(r"C:\Program Files\Housecat TaskMan");
    if default_pf.is_dir() && wtm_sys::security::only_admins_control(&default_pf).unwrap_or(false) {
        return Some(default_pf);
    }
    None
}

fn cached_trusted_binary_roots() -> &'static [String] {
    static ROOTS: OnceLock<Vec<String>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = Vec::with_capacity(3);
        if let Some(install) = verified_install_dir() {
            roots.push(normalize_dir(&install));
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let admin_owned = wtm_sys::security::only_admins_control(&exe).unwrap_or(false);
            let dev_target = cfg!(debug_assertions)
                && dir
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(r"\target\");
            if admin_owned || dev_target {
                let norm = normalize_dir(dir);
                if !roots.contains(&norm) {
                    roots.push(norm);
                }
            }
        }
        roots
    })
}

fn cached_internal_data_prefixes() -> &'static [String] {
    static PREFIXES: OnceLock<Vec<String>> = OnceLock::new();
    PREFIXES.get_or_init(|| {
        let mut prefixes = Vec::with_capacity(6);
        for root in cached_trusted_binary_roots() {
            if !root.is_empty() {
                prefixes.push(root.clone());
            }
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            let norm = normalize_dir(&PathBuf::from(pd).join("HousecatTaskMan"));
            if !norm.is_empty() && !prefixes.contains(&norm) {
                prefixes.push(norm);
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local).join("HousecatTaskMan");
            for sub in ["quarantine", "signatures"] {
                let norm = normalize_dir(&base.join(sub));
                if !norm.is_empty() && !prefixes.contains(&norm) {
                    prefixes.push(norm);
                }
            }
        }
        prefixes
    })
}

/// Returns trusted root directories where genuine TaskCat binaries may reside:
/// 1. The MSI `InstallDir` (when ACL-verified as admin/SYSTEM controlled), and
/// 2. The current executable's own directory ONLY when it too is admin-controlled
///    (or during `#[cfg(test)]` / debug runs from a `target\` build folder).
pub fn trusted_binary_roots() -> Vec<String> {
    cached_trusted_binary_roots().to_vec()
}

fn matches_binary_root(parent_norm: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| {
        parent_norm == root
            || (parent_norm.starts_with(root)
                && matches!(
                    &parent_norm[root.len()..],
                    r"\hardware" | r"\security"
                ))
    })
}

/// Returns `true` ONLY when `path` is one of TaskCat's own binaries AND resides
/// inside a verified TaskCat installation directory (`InstallDir`,
/// `InstallDir\hardware`, or `InstallDir\security`).
///
/// Prevents malware dropped as `Downloads\hck.exe` or `Temp\clamd.exe` from
/// matching self-exclusions.
pub fn is_trusted_own_binary(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name_lc = name.to_ascii_lowercase();
    if !KNOWN_OWN_BINARIES.contains(&name_lc.as_str()) {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if parent.as_os_str().is_empty() {
        return false;
    }
    let roots = cached_trusted_binary_roots();
    if roots.is_empty() {
        return false;
    }
    let lex_parent = lexical_normalize(parent);
    if !has_traversal_or_short_name(&lex_parent) && !matches_binary_root(&lex_parent, roots) {
        return false;
    }
    let parent_norm = normalize_dir(parent);
    matches_binary_root(&parent_norm, roots)
}

fn matches_prefix(target: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|pref| {
        target == pref
            || (target.starts_with(pref)
                && target.as_bytes().get(pref.len()) == Some(&b'\\'))
    })
}

/// Returns `true` ONLY for TaskCat's own quarantine vault, signature database
/// folders, `%ProgramData%\HousecatTaskMan`, or verified `InstallDir`.
/// Never matches arbitrary substrings such as `\taskcat-update\` in user paths.
pub fn is_trusted_internal_data_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    let prefixes = cached_internal_data_prefixes();
    if prefixes.is_empty() {
        return false;
    }
    let lex = lexical_normalize(path);
    if lex.is_empty() {
        return false;
    }
    // Fast fail-closed lexical check: rejects 99.9% of external OS/user paths in
    // nanoseconds with zero disk/handle syscalls; any candidate matching lexically
    // (or containing `.` / `..` / `~` 8.3 short names) is still canonicalized on
    // disk so junctions or path traversals escaping a trusted root are rejected.
    if !has_traversal_or_short_name(&lex) && !matches_prefix(&lex, prefixes) {
        return false;
    }
    let canonical = normalize_dir(path);
    !canonical.is_empty() && matches_prefix(&canonical, prefixes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SelfDefenseState {
    /// Master Self-Defense toggle (On by default).
    pub enabled: bool,
    /// Unix timestamp until which Self-Defense is paused (e.g. during 1h Pause All Protection).
    pub paused_until_unix: u64,
    /// Set to `true` by `hck-updater.exe` while an update is installing so MSI can
    /// stop/upgrade both services cleanly, then cleared once services are verified.
    pub updater_active: bool,
    /// Total tamper attempts detected and remediated.
    pub tamper_events: u64,
    /// Human-readable description of the most recent tamper remediation.
    pub last_tamper_message: String,
    /// Non-empty only if Self-Defense initialization failed on this machine.
    pub init_error: String,
}

impl Default for SelfDefenseState {
    fn default() -> Self {
        Self {
            enabled: true,
            paused_until_unix: 0,
            updater_active: false,
            tamper_events: 0,
            last_tamper_message: String::new(),
            init_error: String::new(),
        }
    }
}

impl SelfDefenseState {
    pub fn program_data_path() -> Option<PathBuf> {
        let pd = std::env::var("ProgramData").ok()?;
        Some(
            PathBuf::from(pd)
                .join("HousecatTaskMan")
                .join("self-defense.json"),
        )
    }

    /// Loads the authoritative machine-wide Self-Defense state from
    /// `%ProgramData%\HousecatTaskMan\self-defense.json`. Never falls back to
    /// `%LOCALAPPDATA%`, so unprivileged processes cannot spoof policy.
    pub fn load() -> Self {
        if let Some(path) = Self::program_data_path()
            && let Ok(bytes) = fs::read(&path)
            && let Ok(state) = serde_json::from_slice::<Self>(&bytes)
        {
            return state;
        }
        Self::default()
    }

    /// High-frequency watchdog variant of [`Self::load`] that caches the parsed
    /// JSON state by `(file_len, modified_time)` so 250 ms polling loops only
    /// read and parse `self-defense.json` when the file actually changes on disk.
    pub fn load_cached() -> Self {
        type CacheSlot = Option<(Option<(u64, SystemTime)>, SelfDefenseState)>;
        static CACHE: OnceLock<Mutex<CacheSlot>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(None));

        let disk_stamp = Self::program_data_path()
            .and_then(|p| fs::metadata(p).ok())
            .and_then(|m| Some((m.len(), m.modified().ok()?)));

        if let Ok(guard) = cache.lock()
            && let Some((prev_stamp, cached_state)) = guard.as_ref()
            && *prev_stamp == disk_stamp
        {
            return cached_state.clone();
        }

        let fresh = Self::load();
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((disk_stamp, fresh.clone()));
        }
        fresh
    }

    /// Atomically persists `self-defense.json` under `%ProgramData%\HousecatTaskMan`
    /// with `SYSTEM` + `Administrators` write-only ACLs (`SELF_DEFENSE_SDDL`).
    /// Requires administrator or `LocalSystem` privileges (use `wtm-ipc` from
    /// unelevated clients).
    pub fn save(&self) -> Result<(), String> {
        let path = Self::program_data_path()
            .ok_or_else(|| "ProgramData environment variable is not set".to_owned())?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create ProgramData dir: {e}"))?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.new");
        let write_res = wtm_sys::security::create_private(&tmp, SELF_DEFENSE_SDDL)
            .map_err(|e| e.to_string())
            .and_then(|mut f| {
                f.write_all(&json).map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())
            })
            .and_then(|()| fs::rename(&tmp, &path).map_err(|e| e.to_string()));
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_res
    }

    /// True when Self-Defense should actively enforce DACLs and mutual watchdogs.
    pub fn is_actively_enforcing(&self) -> bool {
        self.enabled && !self.updater_active && now_unix() >= self.paused_until_unix
    }

    /// Returns remaining pause minutes if Self-Defense is currently paused.
    pub fn remaining_pause_mins(&self) -> Option<u64> {
        let now = now_unix();
        if self.paused_until_unix > now {
            Some((self.paused_until_unix - now).div_ceil(60).max(1))
        } else {
            None
        }
    }

    pub fn set_enabled(enabled: bool) -> Result<Self, String> {
        let mut s = Self::load();
        s.enabled = enabled;
        if enabled {
            s.paused_until_unix = 0;
        }
        s.save()?;
        apply_process_dacl(s.is_actively_enforcing());
        apply_service_locks(s.is_actively_enforcing());
        Ok(s)
    }

    pub fn pause_for(duration: Duration) -> Result<Self, String> {
        let mut s = Self::load();
        s.paused_until_unix = now_unix().saturating_add(duration.as_secs());
        s.save()?;
        apply_process_dacl(false);
        apply_service_locks(false);
        Ok(s)
    }

    pub fn resume() -> Result<Self, String> {
        let mut s = Self::load();
        s.paused_until_unix = 0;
        s.updater_active = false;
        s.save()?;
        apply_process_dacl(s.is_actively_enforcing());
        apply_service_locks(s.is_actively_enforcing());
        Ok(s)
    }

    pub fn set_updater_maintenance(active: bool) {
        let mut s = Self::load();
        s.updater_active = active;
        let _ = s.save();
        apply_service_locks(!active && s.is_actively_enforcing());
    }

    /// Signals maintenance mode in `%ProgramData%\HousecatTaskMan\self-defense.json`
    /// without invoking SCM security-descriptor mutation APIs directly from the
    /// GUI updater process (`wtm-service` running as `LocalSystem` observes the
    /// flag within 250 ms and unlocks/relocks its own SCM controls cleanly).
    pub fn signal_updater_maintenance(active: bool) {
        let mut s = Self::load();
        s.updater_active = active;
        let _ = s.save();
    }

    pub fn record_tamper(message: &str) {
        let mut s = Self::load();
        s.tamper_events = s.tamper_events.saturating_add(1);
        s.last_tamper_message = message.to_owned();
        let _ = s.save();
    }

    pub fn clear_tamper_log() -> Result<Self, String> {
        let mut s = Self::load();
        s.tamper_events = 0;
        s.last_tamper_message.clear();
        s.save()?;
        Ok(s)
    }

    /// Applies local process DACL hardening on GUI/service startup. Only
    /// mutates `%ProgramData%\HousecatTaskMan\self-defense.json` when running
    /// elevated / as `LocalSystem`, so unelevated GUI launches never fail or
    /// write shadow files in `%LOCALAPPDATA%`.
    pub fn ensure_active_on_startup() -> Self {
        let mut s = Self::load();
        let elevated = wtm_sys::shell::is_elevated().unwrap_or(false);
        if elevated {
            s.updater_active = false;
            s.paused_until_unix = 0;
            s.init_error.clear();
        }
        if s.is_actively_enforcing() {
            if let Err(e) = wtm_sys::self_defense::set_current_process_dacl(true) {
                s.init_error = format!("Process DACL hardening failed: {e}");
            }
            if elevated {
                apply_service_locks(true);
            }
        }
        if elevated {
            let _ = s.save();
        }
        s
    }
}

/// Directly queries the Windows Service Control Manager for the live running
/// state of `(HousecatTaskMan, HousecatWatchdog)` via targeted single-service
/// status queries (~0.05 ms instead of enumerating all system services).
pub fn service_health() -> (bool, bool) {
    (
        wtm_sys::services::is_running(MAIN_SERVICE),
        wtm_sys::services::is_running(WATCHDOG_SERVICE),
    )
}

/// Outcome of waiting on the peer Self-Defense Windows service's live process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerWait {
    /// Peer process stayed alive across the wait slice.
    Alive,
    /// Peer service is stopped or its process just exited (`< 1 ms` kernel signal).
    StoppedOrExited,
}

/// Waits up to `timeout_ms` on `peer_service`'s live PID using a kernel
/// `PROCESS_SYNCHRONIZE` handle so termination wakes the surviving peer in
/// sub-millisecond time instead of waiting on a multi-second polling timer.
pub fn wait_for_service_peer(peer_service: &str, timeout_ms: u32) -> PeerWait {
    let Some(pid) = wtm_sys::services::service_pid(peer_service).filter(|&p| p > 0) else {
        return PeerWait::StoppedOrExited;
    };
    match wtm_sys::self_defense::wait_for_process_exit(pid, timeout_ms) {
        wtm_sys::self_defense::ProcessWait::AliveTimeout => PeerWait::Alive,
        wtm_sys::self_defense::ProcessWait::Exited
        | wtm_sys::self_defense::ProcessWait::Unavailable => PeerWait::StoppedOrExited,
    }
}

/// Applies or relaxes the hardened DACL on the current process.
pub fn apply_process_dacl(locked: bool) {
    let _ = wtm_sys::self_defense::set_current_process_dacl(locked);
}

/// Locks or unlocks both `HousecatTaskMan` and `HousecatWatchdog` SCM service
/// security descriptors (`LocalSystem` Owner SID + protected DACL) and enables
/// zero-delay (`0 ms`) non-crash SCM restart recovery when locked.
pub fn apply_service_locks(locked: bool) {
    for name in [MAIN_SERVICE, WATCHDOG_SERVICE] {
        let _ = wtm_sys::self_defense::set_service_dacl(name, locked);
        if locked {
            let _ = wtm_sys::self_defense::enable_non_crash_recovery(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_impostor_engine_filenames_in_untrusted_folders() {
        assert!(!is_trusted_own_binary(Path::new(
            r"C:\Users\Public\Downloads\hck.exe"
        )));
        assert!(!is_trusted_own_binary(Path::new(
            r"C:\Users\Public\Temp\clamd.exe"
        )));
        assert!(!is_trusted_own_binary(Path::new(r"hck.exe")));
        assert!(!is_trusted_internal_data_path(Path::new(
            r"C:\Users\Public\taskcat-update\payload.exe"
        )));
    }
}
