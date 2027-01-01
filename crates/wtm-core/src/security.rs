//! Security Center core: OS Security Posture Audit and DPAPI-protected
//! security settings (YARA-X, ClamAV, hourly signature updates, abuse.ch
//! threat-intel feed, optional VirusTotal API key, and quiet notifications).

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

const VT_ENTROPY: &[u8] = b"HousecatTaskMan.VirusTotal.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostureStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

impl PostureStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "Enabled",
            Self::Warn => "Review",
            Self::Fail => "Disabled",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureCheck {
    pub id: String,
    pub name: String,
    pub status: PostureStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PostureReport {
    pub score_percent: u8,
    pub passed: usize,
    pub total: usize,
    pub checks: Vec<PostureCheck>,
}

fn read_hklm_dword(path: &str, name: &str) -> Option<u32> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<u32, _>(name).ok())
}

/// Runs a read-only audit of Windows 11 / 10 OS security posture.
pub fn audit_posture() -> PostureReport {
    let mut checks = Vec::with_capacity(8);

    // 1. UEFI Secure Boot
    let secure_boot = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    );
    checks.push(match secure_boot {
        Some(1) => PostureCheck {
            id: "secure_boot".into(),
            name: "UEFI Secure Boot".into(),
            status: PostureStatus::Pass,
            detail: "Firmware verifies bootloaders before Windows starts.".into(),
        },
        Some(0) => PostureCheck {
            id: "secure_boot".into(),
            name: "UEFI Secure Boot".into(),
            status: PostureStatus::Fail,
            detail: "Secure Boot is disabled in UEFI firmware.".into(),
        },
        _ => PostureCheck {
            id: "secure_boot".into(),
            name: "UEFI Secure Boot".into(),
            status: PostureStatus::Unknown,
            detail: "Secure Boot state could not be read.".into(),
        },
    });

    // 2. HVCI (Memory Integrity)
    let hvci = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );
    checks.push(match hvci {
        Some(1) => PostureCheck {
            id: "hvci".into(),
            name: "Memory Integrity (HVCI)".into(),
            status: PostureStatus::Pass,
            detail: "Hypervisor-protected code integrity guards kernel memory.".into(),
        },
        Some(0) | None => PostureCheck {
            id: "hvci".into(),
            name: "Memory Integrity (HVCI)".into(),
            status: PostureStatus::Warn,
            detail: "Memory Integrity is off (enable in Windows Security → Core Isolation).".into(),
        },
        _ => PostureCheck {
            id: "hvci".into(),
            name: "Memory Integrity (HVCI)".into(),
            status: PostureStatus::Unknown,
            detail: "Memory Integrity state is unavailable.".into(),
        },
    });

    // 3. TPM 2.0 Driver
    let tpm_start = read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\TPM", "Start");
    checks.push(match tpm_start {
        Some(0..=3) => PostureCheck {
            id: "tpm".into(),
            name: "TPM 2.0 Security Module".into(),
            status: PostureStatus::Pass,
            detail: "TPM kernel driver is present and enabled.".into(),
        },
        Some(4) => PostureCheck {
            id: "tpm".into(),
            name: "TPM 2.0 Security Module".into(),
            status: PostureStatus::Fail,
            detail: "TPM driver is disabled.".into(),
        },
        _ => PostureCheck {
            id: "tpm".into(),
            name: "TPM 2.0 Security Module".into(),
            status: PostureStatus::Unknown,
            detail: "TPM state could not be determined.".into(),
        },
    });

    // 4. Windows Firewall (Domain / Private / Public)
    let fw_domain = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        "EnableFirewall",
    );
    let fw_private = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "EnableFirewall",
    );
    let fw_public = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        "EnableFirewall",
    );
    let all_fw = [fw_domain, fw_private, fw_public];
    let fw_enabled_count = all_fw.iter().filter(|&&v| v == Some(1)).count();
    checks.push(if fw_enabled_count == 3 {
        PostureCheck {
            id: "firewall".into(),
            name: "Windows Firewall".into(),
            status: PostureStatus::Pass,
            detail: "Enabled on Domain, Private, and Public network profiles.".into(),
        }
    } else if fw_enabled_count > 0 {
        PostureCheck {
            id: "firewall".into(),
            name: "Windows Firewall".into(),
            status: PostureStatus::Warn,
            detail: format!("Enabled on {fw_enabled_count} of 3 network profiles."),
        }
    } else {
        PostureCheck {
            id: "firewall".into(),
            name: "Windows Firewall".into(),
            status: PostureStatus::Fail,
            detail: "Windows Firewall appears disabled across profiles.".into(),
        }
    });

    // 5. SMBv1 Protocol Disabled
    let smb1 = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    );
    checks.push(match smb1 {
        None | Some(0) => PostureCheck {
            id: "smbv1".into(),
            name: "SMBv1 Legacy Protocol Disabled".into(),
            status: PostureStatus::Pass,
            detail: "Legacy SMBv1 server protocol is disabled.".into(),
        },
        Some(_) => PostureCheck {
            id: "smbv1".into(),
            name: "SMBv1 Legacy Protocol Disabled".into(),
            status: PostureStatus::Fail,
            detail: "SMBv1 is enabled (vulnerable to wormable exploits like EternalBlue).".into(),
        },
    });

    // 6. Remote Desktop (RDP) Exposure
    let rdp_denied = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    );
    checks.push(match rdp_denied {
        Some(1) | None => PostureCheck {
            id: "rdp".into(),
            name: "Remote Desktop (RDP) Closed".into(),
            status: PostureStatus::Pass,
            detail: "Inbound Remote Desktop connections are disabled.".into(),
        },
        Some(0) => PostureCheck {
            id: "rdp".into(),
            name: "Remote Desktop (RDP) Closed".into(),
            status: PostureStatus::Warn,
            detail: "Remote Desktop is enabled; ensure NLA and firewall restrictions are active."
                .into(),
        },
        _ => PostureCheck {
            id: "rdp".into(),
            name: "Remote Desktop (RDP) Closed".into(),
            status: PostureStatus::Unknown,
            detail: "RDP state could not be read.".into(),
        },
    });

    // 7. User Account Control (UAC)
    let uac = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    );
    checks.push(match uac {
        Some(1) => PostureCheck {
            id: "uac".into(),
            name: "User Account Control (UAC)".into(),
            status: PostureStatus::Pass,
            detail: "Elevation prompts guard administrative actions.".into(),
        },
        Some(0) => PostureCheck {
            id: "uac".into(),
            name: "User Account Control (UAC)".into(),
            status: PostureStatus::Fail,
            detail: "UAC is turned off; processes can elevate silently.".into(),
        },
        _ => PostureCheck {
            id: "uac".into(),
            name: "User Account Control (UAC)".into(),
            status: PostureStatus::Unknown,
            detail: "UAC state could not be read.".into(),
        },
    });

    // 8. Real-Time Antivirus Protection (Windows Defender)
    let defender_off = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    );
    checks.push(match defender_off {
        None | Some(0) => PostureCheck {
            id: "defender_rtp".into(),
            name: "Windows Real-Time Protection".into(),
            status: PostureStatus::Pass,
            detail: "Windows Defender real-time monitoring is not disabled by policy.".into(),
        },
        Some(_) => PostureCheck {
            id: "defender_rtp".into(),
            name: "Windows Real-Time Protection".into(),
            status: PostureStatus::Warn,
            detail: "Windows Defender real-time monitoring is paused or managed by another AV."
                .into(),
        },
    });

    let total = checks.len();
    let passed = checks
        .iter()
        .filter(|c| c.status == PostureStatus::Pass)
        .count();
    let score_percent = (passed * 100).checked_div(total).unwrap_or(0) as u8;
    PostureReport {
        score_percent,
        passed,
        total,
        checks,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSeverity {
    Off,
    Critical,
    High,
    All,
}

impl AlertSeverity {
    pub const ALL: [Self; 4] = [Self::Critical, Self::High, Self::All, Self::Off];

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Critical => "Critical only",
            Self::High => "High & critical",
            Self::All => "All suspicious events",
        }
    }
}

/// Persisted Security Center preferences.
///
/// The optional VirusTotal API key is stored encrypted with Windows DPAPI
/// (`virustotal_key_sealed`, hex-encoded) and is disabled when empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySettings {
    pub yara_enabled: bool,
    pub clamav_enabled: bool,
    pub auto_update_signatures_hourly: bool,
    pub abuse_ch_feed_enabled: bool,
    pub quiet_notifications: bool,
    pub notification_severity: AlertSeverity,
    pub virustotal_key_sealed: Option<String>,
    /// Real-time on-write / on-download file monitoring.
    pub realtime_file_shield: bool,
    /// Proactive process-start suspend-scan-terminate execution blocker.
    pub execution_blocker: bool,
    /// Automatically isolate detected threats in the Quarantine Vault.
    pub auto_quarantine: bool,
    /// When true, real-time protection uses YARA-X only (low RAM) and runs
    /// the full Housecat Security Engine on-demand instead of keeping the
    /// resident daemon in memory.
    pub low_memory_mode: bool,
    /// When true, the user explicitly chose `low_memory_mode`, so automatic
    /// third-party AV coexistence detection will not override it on launch.
    pub low_memory_user_override: bool,
    /// Optional additional folders or drive roots (e.g. `C:\`) watched by the
    /// Real-Time File Shield alongside the default Smart Protection folders.
    pub extra_watched_paths: Vec<String>,
    /// Real-time Data Defence protecting browser cookies/tokens and
    /// launcher/messaging session stores from unauthorized processes.
    #[serde(alias = "data_defence_enabled")]
    pub vault_guard_enabled: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            yara_enabled: true,
            clamav_enabled: true,
            auto_update_signatures_hourly: true,
            abuse_ch_feed_enabled: true,
            quiet_notifications: true,
            notification_severity: AlertSeverity::High,
            virustotal_key_sealed: None,
            realtime_file_shield: true,
            execution_blocker: true,
            auto_quarantine: true,
            low_memory_mode: false,
            low_memory_user_override: false,
            extra_watched_paths: Vec::new(),
            vault_guard_enabled: true,
        }
    }
}

impl SecuritySettings {
    /// Machine-wide shared security configuration read by both `wtm-service`
    /// (`LocalSystem`) and desktop GUI sessions so settings such as
    /// `low_memory_mode` and `vault_guard_enabled` persist across MSI updates
    /// and service restarts.
    pub fn shared_config_path() -> Option<PathBuf> {
        let pd = std::env::var("ProgramData").ok()?;
        Some(
            PathBuf::from(pd)
                .join("HousecatTaskMan")
                .join("security.json"),
        )
    }

    pub fn config_path() -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("security.json"),
        )
    }

    /// Discovers an existing interactive user's `security.json` when running as
    /// `LocalSystem` before `%ProgramData%\HousecatTaskMan\security.json` exists
    /// (seamless one-time migration across MSI upgrades).
    fn migrate_existing_user_settings() -> Option<Self> {
        let entries = fs::read_dir(r"C:\Users").ok()?;
        for entry in entries.flatten() {
            let candidate = entry
                .path()
                .join(r"AppData\Local\HousecatTaskMan\security.json");
            if let Ok(bytes) = fs::read(&candidate)
                && let Ok(parsed) = serde_json::from_slice::<Self>(&bytes)
            {
                return Some(parsed);
            }
        }
        None
    }

    pub fn load() -> Self {
        let is_system = wtm_sys::self_defense::is_local_system().unwrap_or(false);
        let shared = Self::shared_config_path()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Self>(&b).ok());
        let user = (!is_system)
            .then(Self::config_path)
            .flatten()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Self>(&b).ok());

        let mut resolved = match (shared, user.clone()) {
            (Some(s), _) => s,
            (None, Some(u)) => u,
            (None, None) if is_system => Self::migrate_existing_user_settings().unwrap_or_default(),
            (None, None) => Self::default(),
        };

        // Overlay per-user DPAPI-sealed VirusTotal key from `%LOCALAPPDATA%`.
        if let Some(u) = user
            && u.virustotal_key_sealed.is_some()
        {
            resolved.virustotal_key_sealed = u.virustotal_key_sealed;
        }
        resolved
    }

    pub fn save(&self) -> Result<(), String> {
        let is_system = wtm_sys::self_defense::is_local_system().unwrap_or(false);
        let mut wrote_any = false;
        let mut last_err = String::new();

        if !is_system && let Some(user_path) = Self::config_path() {
            if let Some(parent) = user_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match serde_json::to_vec_pretty(self)
                .map_err(|e| e.to_string())
                .and_then(|json| fs::write(&user_path, json).map_err(|e| e.to_string()))
            {
                Ok(()) => wrote_any = true,
                Err(e) => last_err = e,
            }
        }

        // Persist machine-wide engine configuration (excluding per-user DPAPI
        // `virustotal_key_sealed`) whenever writable (elevated GUI or LocalSystem).
        if let Some(shared_path) = Self::shared_config_path() {
            if let Some(parent) = shared_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let mut machine_copy = self.clone();
            machine_copy.virustotal_key_sealed = None;
            let tmp = shared_path.with_extension("json.tmp");
            match serde_json::to_vec_pretty(&machine_copy)
                .map_err(|e| e.to_string())
                .and_then(|json| {
                    fs::write(&tmp, json)
                        .and_then(|()| fs::rename(&tmp, &shared_path))
                        .map_err(|e| {
                            let _ = fs::remove_file(&tmp);
                            e.to_string()
                        })
                }) {
                Ok(()) => wrote_any = true,
                Err(e) if !wrote_any => last_err = e,
                Err(_) => {}
            }
        }

        if wrote_any {
            Ok(())
        } else if last_err.is_empty() {
            Err("No writable security configuration path available".into())
        } else {
            Err(last_err)
        }
    }

    pub fn virustotal_enabled(&self) -> bool {
        self.virustotal_key_sealed
            .as_deref()
            .is_some_and(|s| !s.is_empty())
    }

    /// Encrypts and stores an optional VirusTotal API key using Windows DPAPI.
    /// Passing `None` or an empty/whitespace string clears and disables it.
    pub fn set_virustotal_key(&mut self, key: Option<&str>) -> Result<(), String> {
        let trimmed = key.map(str::trim).filter(|s| !s.is_empty());
        match trimmed {
            None => {
                self.virustotal_key_sealed = None;
                Ok(())
            }
            Some(plain) => {
                let sealed = wtm_sys::dpapi::protect(plain.as_bytes(), VT_ENTROPY)
                    .map_err(|e| format!("could not seal VirusTotal API key: {e}"))?;
                self.virustotal_key_sealed = Some(hex_encode(&sealed));
                Ok(())
            }
        }
    }

    /// Decrypts the stored VirusTotal API key via Windows DPAPI, if configured.
    pub fn virustotal_key(&self) -> Result<Option<String>, String> {
        let Some(hex) = self
            .virustotal_key_sealed
            .as_deref()
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let sealed = hex_decode(hex).ok_or("stored VirusTotal key is corrupted")?;
        let plain = wtm_sys::dpapi::unprotect(&sealed, VT_ENTROPY)
            .map_err(|e| format!("could not unseal VirusTotal API key: {e}"))?;
        let text = String::from_utf8(plain).map_err(|_| "stored VirusTotal key is not UTF-8")?;
        Ok(Some(text))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posture_audit_returns_consistent_score() {
        let report = audit_posture();
        assert_eq!(report.total, 8);
        assert_eq!(report.checks.len(), 8);
        assert!(report.passed <= report.total);
        assert!(report.score_percent <= 100);
    }

    #[test]
    fn security_settings_defaults_and_vt_dpapi_round_trip() {
        let mut s = SecuritySettings::default();
        assert!(s.yara_enabled);
        assert!(s.clamav_enabled);
        assert!(s.auto_update_signatures_hourly);
        assert!(s.abuse_ch_feed_enabled);
        assert!(s.quiet_notifications);
        assert!(!s.virustotal_enabled());
        assert_eq!(s.virustotal_key().unwrap(), None);

        s.set_virustotal_key(Some("vt-test-api-key-12345")).unwrap();
        assert!(s.virustotal_enabled());
        assert!(!s.virustotal_key_sealed.as_deref().unwrap().contains("vt-test"));
        assert_eq!(
            s.virustotal_key().unwrap().as_deref(),
            Some("vt-test-api-key-12345")
        );

        s.set_virustotal_key(Some("   ")).unwrap();
        assert!(!s.virustotal_enabled());
        assert_eq!(s.virustotal_key().unwrap(), None);
    }
}
