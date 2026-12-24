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

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn normalize_dir(path: &Path) -> String {
    let raw = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = raw.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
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

/// Returns trusted root directories where genuine TaskCat binaries may reside:
/// 1. The MSI `InstallDir` (when ACL-verified as admin/SYSTEM controlled), and
/// 2. The current executable's own directory ONLY when it too is admin-controlled
///    (or during `#[cfg(test)]` / debug runs from a `target\` build folder).
pub fn trusted_binary_roots() -> Vec<String> {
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
    let parent_norm = normalize_dir(parent);
    for root in trusted_binary_roots() {
        if parent_norm == root
            || parent_norm == format!(r"{root}\hardware")
            || parent_norm == format!(r"{root}\security")
        {
            return true;
        }
    }
    false
}

/// Returns `true` ONLY for TaskCat's own quarantine vault, signature database
/// folders, `%ProgramData%\HousecatTaskMan`, or verified `InstallDir`.
/// Never matches arbitrary substrings such as `\taskcat-update\` in user paths.
pub fn is_trusted_internal_data_path(path: &Path) -> bool {
    let target = normalize_dir(path);
    if target.is_empty() {
        return false;
    }
    let mut prefixes = Vec::with_capacity(6);
    for root in trusted_binary_roots() {
        prefixes.push(root);
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        prefixes.push(normalize_dir(&PathBuf::from(pd).join("HousecatTaskMan")));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local).join("HousecatTaskMan");
        prefixes.push(normalize_dir(&base.join("quarantine")));
        prefixes.push(normalize_dir(&base.join("signatures")));
    }
    prefixes.into_iter().any(|pref| {
        !pref.is_empty() && (target == pref || target.starts_with(&format!(r"{pref}\")))
    })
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
/// state of `(HousecatTaskMan, HousecatWatchdog)`.
pub fn service_health() -> (bool, bool) {
    let Ok(svcs) = crate::list_services() else {
        return (false, false);
    };
    let is_running = |name: &str| {
        svcs.iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .is_some_and(|s| s.state == crate::ServiceState::Running)
    };
    (is_running(MAIN_SERVICE), is_running(WATCHDOG_SERVICE))
}

/// Applies or relaxes the hardened DACL on the current process.
pub fn apply_process_dacl(locked: bool) {
    let _ = wtm_sys::self_defense::set_current_process_dacl(locked);
}

/// Locks or unlocks both `HousecatTaskMan` and `HousecatWatchdog` SCM service
/// DACLs and enables non-crash restart recovery when locked.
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
