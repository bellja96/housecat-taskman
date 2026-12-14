//! TaskCat Self-Defense (Anti-Tamper) shared policy and maintenance handshake.
//!
//! Persisted under `%ProgramData%\HousecatTaskMan\self-defense.json` so the
//! elevated `HousecatTaskMan` governor service, the `HousecatWatchdog` mutual
//! watchdog service, the `housecat-taskman.exe` GUI, and `hck-updater.exe` all
//! coordinate cleanly without locking out updates or user-requested pauses.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const MAIN_SERVICE: &str = "HousecatTaskMan";
pub const WATCHDOG_SERVICE: &str = "HousecatWatchdog";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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
    fn program_data_path() -> Option<PathBuf> {
        let pd = std::env::var("ProgramData").ok()?;
        Some(PathBuf::from(pd).join("HousecatTaskMan").join("self-defense.json"))
    }

    fn local_data_path() -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("self-defense.json"),
        )
    }

    pub fn load() -> Self {
        for path in [Self::program_data_path(), Self::local_data_path()]
            .into_iter()
            .flatten()
        {
            if let Ok(bytes) = fs::read(&path)
                && let Ok(state) = serde_json::from_slice::<Self>(&bytes)
            {
                return state;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut saved = false;
        let mut last_err = String::new();
        for path in [Self::program_data_path(), Self::local_data_path()]
            .into_iter()
            .flatten()
        {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::write(&path, &json) {
                Ok(()) => saved = true,
                Err(e) => last_err = e.to_string(),
            }
        }
        if saved { Ok(()) } else { Err(last_err) }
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

    /// Called on normal app startup (after install or update) to clear any stale
    /// updater maintenance flag or pre-restart pause, apply hardened DACLs, and
    /// record an error only if initialization actually fails.
    pub fn ensure_active_on_startup() -> Self {
        let mut s = Self::load();
        s.updater_active = false;
        s.paused_until_unix = 0;
        s.init_error.clear();
        if s.is_actively_enforcing() {
            if let Err(e) = wtm_sys::self_defense::set_current_process_dacl(true) {
                s.init_error = format!("Process DACL hardening failed: {e}");
            }
            apply_service_locks(true);
        }
        let _ = s.save();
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
