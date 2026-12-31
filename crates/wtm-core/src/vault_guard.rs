//! Infostealer Vault Guard: isolates browser cookies, saved credentials, DPAPI
//! `Local State` keys, messenger tokens, game-launcher sessions, and SSH/cloud
//! credentials from unauthorized processes.
//!
//! Architecture:
//! - Auto-discovers installed browser, messenger, game-launcher, and developer
//!   credential vaults across all interactive user profiles (`C:\Users\*`).
//! - Subscribes in real time to `Microsoft-Windows-Kernel-File` (`FileOpenTracer`)
//!   when running elevated / inside `wtm-service` (`LocalSystem`).
//! - Verifies every accessing PID's canonical image path and Authenticode
//!   publisher against that vault's authorized owner policy (plus verified OS
//!   system services and installed AV engines, explicitly excluding LOLBins
//!   like `powershell.exe`, `cmd.exe`, `curl.exe`, `tar.exe`, `esentutl.exe`,
//!   `python.exe`, `rundll32.exe`, `7z.exe`).
//! - Immediately suspends unauthorized processes (`NtSuspendProcess`), blocks
//!   their executable in Windows Firewall to prevent token exfiltration, and
//!   surfaces actionable Allow Once / Trust App / Block & Terminate controls.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wtm_sys::control::{Access, ProcessHandle};
use wtm_sys::filetrace::{FileOpenEvent, FileOpenTracer};
use wtm_sys::modules::{Signature, signature};

use crate::heuristics::{resume_pids, suspend_pids, terminate_pids};
use crate::self_defense::{is_trusted_internal_data_path, is_trusted_own_binary};

const MAX_RECENT_VAULT_EVENTS: usize = 100;
const MAX_PID_AUTH_CACHE: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultDecision {
    AllowOnce,
    TrustForVault,
    AllowAlways,
    BlockAndTerminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedVaultStatus {
    pub id: String,
    pub label: String,
    pub category: String,
    pub folder: String,
    pub allowed_apps: String,
    pub custom: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomVaultRule {
    pub id: String,
    pub label: String,
    pub folder: String,
    pub allowed_exes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedVaultException {
    pub vault_id: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHold {
    pub id: String,
    pub detected_at_unix: u64,
    pub vault_id: String,
    pub vault_label: String,
    pub target_file: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub signer: Option<String>,
    pub held_pids: Vec<u32>,
    pub firewall_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultGuardEvent {
    pub id: String,
    pub detected_at_unix: u64,
    pub vault_label: String,
    pub target_file: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub action: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultGuardReport {
    pub enabled: bool,
    pub kernel_etw_active: bool,
    pub protected_vaults: Vec<ProtectedVaultStatus>,
    pub custom_rules: Vec<CustomVaultRule>,
    pub trusted_exceptions: Vec<TrustedVaultException>,
    pub pending_holds: Vec<VaultHold>,
    pub recent_events: Vec<VaultGuardEvent>,
    pub accesses_inspected: u64,
    pub attacks_blocked: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedVaultPolicy {
    pub custom_rules: Vec<CustomVaultRule>,
    pub trusted_exceptions: Vec<TrustedVaultException>,
}

impl PersistedVaultPolicy {
    fn shared_path() -> Option<PathBuf> {
        let pd = std::env::var("ProgramData").ok()?;
        Some(
            PathBuf::from(pd)
                .join("HousecatTaskMan")
                .join("vault-guard.json"),
        )
    }

    fn user_path() -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("vault-guard.json"),
        )
    }

    fn load() -> Self {
        Self::shared_path()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Self>(&b).ok())
            .or_else(|| {
                Self::user_path()
                    .and_then(|p| fs::read(p).ok())
                    .and_then(|b| serde_json::from_slice::<Self>(&b).ok())
            })
            .unwrap_or_default()
    }

    fn save(&self) {
        let Ok(json) = serde_json::to_vec_pretty(self) else {
            return;
        };
        let mut wrote_shared = false;
        if let Some(shared) = Self::shared_path() {
            if let Some(parent) = shared.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = shared.with_extension("json.tmp");
            if fs::write(&tmp, &json)
                .and_then(|()| fs::rename(&tmp, &shared))
                .is_ok()
            {
                wrote_shared = true;
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
        if (!wrote_shared || !wtm_sys::self_defense::is_local_system().unwrap_or(false))
            && let Some(user) = Self::user_path()
        {
            if let Some(parent) = user.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(user, &json);
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveVaultRule {
    id: String,
    label: String,
    category: String,
    folder: String,
    folder_lower: String,
    allowed_exes: Vec<String>,
    allowed_publishers: Vec<String>,
    allowed_path_hints: Vec<String>,
    allowed_summary: String,
    /// When true, every file inside `folder` is guarded (e.g. `tdata`, `.ssh`,
    /// `leveldb`, or user custom vaults). When false (broad browser `User Data`
    /// folders), only sensitive credential/cookie/key files trigger interdiction.
    guard_all_files: bool,
    custom: bool,
}

fn ensure_trailing_sep(p: &str) -> String {
    let trimmed = p.trim().trim_end_matches(['/', '\\']);
    format!(r"{trimmed}\")
}

/// Interactive user profile roots (`C:\Users\<name>`).
fn discover_user_profiles() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(up) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(&up);
        let lo = up.to_ascii_lowercase();
        if !lo.contains(r"\systemprofile") && p.is_dir() && seen.insert(lo) {
            out.push(p);
        }
    }
    if let Ok(entries) = fs::read_dir(r"C:\Users") {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if p.is_dir()
                && !matches!(
                    name.as_str(),
                    "all users" | "default" | "default user" | "public"
                )
            {
                let key = p.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(p);
                }
            }
        }
    }
    out
}

struct BuiltinSpec {
    id: &'static str,
    label: &'static str,
    category: &'static str,
    rel_paths: &'static [&'static str],
    fixed_paths: &'static [&'static str],
    allowed_exes: &'static [&'static str],
    allowed_publishers: &'static [&'static str],
    allowed_path_hints: &'static [&'static str],
    allowed_summary: &'static str,
    guard_all_files: bool,
}

const BUILTIN_VAULTS: &[BuiltinSpec] = &[
    BuiltinSpec {
        id: "chrome",
        label: "Google Chrome",
        category: "Browser",
        rel_paths: &[r"AppData\Local\Google\Chrome\User Data"],
        fixed_paths: &[],
        allowed_exes: &[
            "chrome.exe",
            "googleupdate.exe",
            "chrome_pwa_launcher.exe",
            "elevation_service.exe",
        ],
        allowed_publishers: &["google llc", "google inc"],
        allowed_path_hints: &[r"\google\chrome\application\"],
        allowed_summary: "chrome.exe (Google LLC)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "helium",
        label: "Helium Browser",
        category: "Browser",
        rel_paths: &[
            r"AppData\Local\imput\Helium\User Data",
            r"AppData\Local\Helium\User Data",
        ],
        fixed_paths: &[],
        allowed_exes: &["helium.exe", "chrome.exe", "elevation_service.exe"],
        allowed_publishers: &["imput", "helium"],
        allowed_path_hints: &[r"\helium\"],
        allowed_summary: "helium.exe (Helium)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "firefox",
        label: "Mozilla Firefox",
        category: "Browser",
        rel_paths: &[r"AppData\Roaming\Mozilla\Firefox\Profiles"],
        fixed_paths: &[],
        allowed_exes: &[
            "firefox.exe",
            "plugin-container.exe",
            "updater.exe",
            "default-browser-agent.exe",
            "pingsender.exe",
        ],
        allowed_publishers: &["mozilla corporation"],
        allowed_path_hints: &[r"\mozilla firefox\"],
        allowed_summary: "firefox.exe (Mozilla)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "edge",
        label: "Microsoft Edge",
        category: "Browser",
        rel_paths: &[r"AppData\Local\Microsoft\Edge\User Data"],
        fixed_paths: &[],
        allowed_exes: &[
            "msedge.exe",
            "msedgewebview2.exe",
            "microsoftedgeupdate.exe",
            "elevation_service.exe",
            "identity_helper.exe",
        ],
        allowed_publishers: &["microsoft corporation"],
        allowed_path_hints: &[r"\microsoft\edge\application\", r"\microsoft\edgewebview\"],
        allowed_summary: "msedge.exe (Microsoft)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "brave",
        label: "Brave Browser",
        category: "Browser",
        rel_paths: &[r"AppData\Local\BraveSoftware\Brave-Browser\User Data"],
        fixed_paths: &[],
        allowed_exes: &["brave.exe", "braveupdate.exe", "elevation_service.exe"],
        allowed_publishers: &["brave software"],
        allowed_path_hints: &[r"\bravesoftware\brave-browser\application\"],
        allowed_summary: "brave.exe (Brave Software)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "opera",
        label: "Opera / Opera GX",
        category: "Browser",
        rel_paths: &[
            r"AppData\Roaming\Opera Software\Opera Stable",
            r"AppData\Roaming\Opera Software\Opera GX Stable",
        ],
        fixed_paths: &[],
        allowed_exes: &["opera.exe", "launcher.exe", "opera_autoupdate.exe"],
        allowed_publishers: &["opera norway", "opera software"],
        allowed_path_hints: &[r"\programs\opera"],
        allowed_summary: "opera.exe (Opera)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "vivaldi",
        label: "Vivaldi",
        category: "Browser",
        rel_paths: &[r"AppData\Local\Vivaldi\User Data"],
        fixed_paths: &[],
        allowed_exes: &["vivaldi.exe", "update_notifier.exe"],
        allowed_publishers: &["vivaldi technologies"],
        allowed_path_hints: &[r"\vivaldi\application\"],
        allowed_summary: "vivaldi.exe (Vivaldi)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "zen",
        label: "Zen Browser",
        category: "Browser",
        rel_paths: &[r"AppData\Roaming\zen\Profiles"],
        fixed_paths: &[],
        allowed_exes: &["zen.exe", "updater.exe"],
        allowed_publishers: &["zen"],
        allowed_path_hints: &[r"\zen browser\", r"\programs\zen\"],
        allowed_summary: "zen.exe (Zen Browser)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "librewolf",
        label: "LibreWolf",
        category: "Browser",
        rel_paths: &[r"AppData\Roaming\librewolf\Profiles"],
        fixed_paths: &[],
        allowed_exes: &["librewolf.exe"],
        allowed_publishers: &["librewolf"],
        allowed_path_hints: &[r"\librewolf\"],
        allowed_summary: "librewolf.exe",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "discord",
        label: "Discord",
        category: "Messenger",
        rel_paths: &[
            r"AppData\Roaming\discord\Local Storage\leveldb",
            r"AppData\Roaming\discord\Network",
            r"AppData\Roaming\discordptb\Local Storage\leveldb",
            r"AppData\Roaming\discordcanary\Local Storage\leveldb",
        ],
        fixed_paths: &[],
        allowed_exes: &[
            "discord.exe",
            "discordptb.exe",
            "discordcanary.exe",
            "update.exe",
        ],
        allowed_publishers: &["discord inc"],
        allowed_path_hints: &[r"\appdata\local\discord"],
        allowed_summary: "Discord.exe (Discord Inc.)",
        guard_all_files: true,
    },
    BuiltinSpec {
        id: "telegram",
        label: "Telegram Desktop",
        category: "Messenger",
        rel_paths: &[r"AppData\Roaming\Telegram Desktop\tdata"],
        fixed_paths: &[],
        allowed_exes: &["telegram.exe", "updater.exe"],
        allowed_publishers: &["telegram fz-llc", "telegram messenger"],
        allowed_path_hints: &[r"\telegram desktop\"],
        allowed_summary: "Telegram.exe (Telegram)",
        guard_all_files: true,
    },
    BuiltinSpec {
        id: "steam",
        label: "Steam",
        category: "Game Launcher",
        rel_paths: &[r"AppData\Local\Steam\htmlcache"],
        fixed_paths: &[r"C:\Program Files (x86)\Steam\config", r"C:\Program Files\Steam\config"],
        allowed_exes: &[
            "steam.exe",
            "steamwebhelper.exe",
            "steamservice.exe",
            "steamservicetmp.exe",
            "msedgewebview2.exe",
        ],
        allowed_publishers: &["valve corp", "valve", "microsoft corporation"],
        allowed_path_hints: &[r"\steam\", r"\microsoft\edgewebview\"],
        allowed_summary: "steam.exe (Valve) & signed trusted apps",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "epic",
        label: "Epic Games Launcher",
        category: "Game Launcher",
        rel_paths: &[r"AppData\Local\EpicGamesLauncher\Saved"],
        fixed_paths: &[],
        allowed_exes: &[
            "epicgameslauncher.exe",
            "epicwebhelper.exe",
            "unrealcefsubprocess.exe",
        ],
        allowed_publishers: &["epic games"],
        allowed_path_hints: &[r"\epic games\"],
        allowed_summary: "EpicGamesLauncher.exe (Epic Games)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "battlenet",
        label: "Battle.net",
        category: "Game Launcher",
        rel_paths: &[r"AppData\Roaming\Battle.net", r"AppData\Local\Battle.net"],
        fixed_paths: &[],
        allowed_exes: &["battle.net.exe", "agent.exe"],
        allowed_publishers: &["blizzard entertainment"],
        allowed_path_hints: &[r"\battle.net\"],
        allowed_summary: "Battle.net.exe (Blizzard)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "ubisoft",
        label: "Ubisoft Connect",
        category: "Game Launcher",
        rel_paths: &[r"AppData\Local\Ubisoft Game Launcher"],
        fixed_paths: &[],
        allowed_exes: &["upc.exe", "ubisoftgamelauncher.exe", "uplaywebcore.exe"],
        allowed_publishers: &["ubisoft"],
        allowed_path_hints: &[r"\ubisoft\ubisoft game launcher\"],
        allowed_summary: "upc.exe (Ubisoft)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "ea_app",
        label: "EA App",
        category: "Game Launcher",
        rel_paths: &[r"AppData\Local\Electronic Arts\EA Desktop"],
        fixed_paths: &[],
        allowed_exes: &[
            "eadesktop.exe",
            "eabackgroundservice.exe",
            "ealauncher.exe",
        ],
        allowed_publishers: &["electronic arts"],
        allowed_path_hints: &[r"\electronic arts\ea desktop\"],
        allowed_summary: "EADesktop.exe (EA)",
        guard_all_files: false,
    },
    BuiltinSpec {
        id: "ssh_keys",
        label: "SSH & Cloud Keys",
        category: "Developer Keys",
        rel_paths: &[r".ssh", r".aws"],
        fixed_paths: &[],
        allowed_exes: &[
            "ssh.exe",
            "ssh-agent.exe",
            "ssh-keygen.exe",
            "scp.exe",
            "sftp.exe",
            "git.exe",
            "git-remote-https.exe",
            "code.exe",
            "aws.exe",
        ],
        allowed_publishers: &["microsoft corporation", "git for windows", "amazon"],
        allowed_path_hints: &[r"\openssh\", r"\git\"],
        allowed_summary: "ssh.exe, git.exe, aws.exe",
        guard_all_files: true,
    },
];

fn build_active_rules(custom: &[CustomVaultRule]) -> Vec<ActiveVaultRule> {
    let profiles = discover_user_profiles();
    let mut rules = Vec::new();
    let mut seen_folders = HashSet::new();

    for spec in BUILTIN_VAULTS {
        let mut candidate_dirs = Vec::new();
        for prof in &profiles {
            for rel in spec.rel_paths {
                let p = prof.join(rel);
                if p.exists() {
                    candidate_dirs.push(p);
                }
            }
        }
        for fixed in spec.fixed_paths {
            let p = PathBuf::from(fixed);
            if p.exists() {
                candidate_dirs.push(p);
            }
        }
        for dir in candidate_dirs {
            let folder = dir.to_string_lossy().into_owned();
            let folder_lower = ensure_trailing_sep(&folder).to_ascii_lowercase();
            if seen_folders.insert(folder_lower.clone()) {
                rules.push(ActiveVaultRule {
                    id: spec.id.to_owned(),
                    label: spec.label.to_owned(),
                    category: spec.category.to_owned(),
                    folder,
                    folder_lower,
                    allowed_exes: spec.allowed_exes.iter().map(|s| (*s).to_owned()).collect(),
                    allowed_publishers: spec
                        .allowed_publishers
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                    allowed_path_hints: spec
                        .allowed_path_hints
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                    allowed_summary: spec.allowed_summary.to_owned(),
                    guard_all_files: spec.guard_all_files,
                    custom: false,
                });
            }
        }
    }

    for c in custom {
        let trimmed = c.folder.trim();
        if trimmed.is_empty() {
            continue;
        }
        let folder_lower = ensure_trailing_sep(trimmed).to_ascii_lowercase();
        if seen_folders.insert(folder_lower.clone()) {
            let exes: Vec<String> = c
                .allowed_exes
                .iter()
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect();
            let summary = if exes.is_empty() {
                "Signed OS only (strict lock)".to_owned()
            } else {
                exes.join(", ")
            };
            rules.push(ActiveVaultRule {
                id: c.id.clone(),
                label: c.label.clone(),
                category: "Custom Vault".into(),
                folder: trimmed.to_owned(),
                folder_lower,
                allowed_exes: exes,
                allowed_publishers: Vec::new(),
                allowed_path_hints: Vec::new(),
                allowed_summary: summary,
                guard_all_files: true,
                custom: true,
            });
        }
    }

    rules
}

/// Returns `true` when `rel_lower` (path inside a browser/launcher `User Data`
/// root) targets sensitive credentials, cookies, DPAPI `Local State`, tokens,
/// or session databases rather than benign cache/font/crashpad files.
pub fn is_sensitive_vault_subpath(rel_lower: &str, guard_all_files: bool) -> bool {
    let rel_lower = rel_lower
        .trim_end_matches("::$data")
        .trim_end_matches(['\\', '/']);
    if rel_lower.is_empty() {
        return false;
    }
    if rel_lower.ends_with(":zone.identifier")
        || rel_lower.ends_with(":encryptable")
        || rel_lower.ends_with(":favicon")
    {
        return false;
    }
    // Never trigger on benign crash reports, HTTP/shader/font caches, or web extensions.
    for benign in [
        "crashpad",
        "grshadercache",
        "shadercache",
        "graphitecache",
        "dawncache",
        "code cache",
        "gpucache",
        "cache_data",
        "browsermetrics",
        r"\extensions\",
        "service worker",
        "component_crx_cache",
        "safe browsing",
        "widevinecdm",
    ] {
        if rel_lower.contains(benign) {
            return false;
        }
    }
    if guard_all_files {
        return true;
    }
    let file_name = rel_lower.rsplit(['\\', '/']).next().unwrap_or(rel_lower);
    matches!(
        file_name,
        "login data"
            | "login data-journal"
            | "login data for account"
            | "cookies"
            | "cookies-journal"
            | "extension cookies"
            | "web data"
            | "web data-journal"
            | "local state"
            | "cookies.sqlite"
            | "cookies.sqlite-wal"
            | "key4.db"
            | "key3.db"
            | "logins.json"
            | "sessionstore.jsonlz4"
            | "recovery.jsonlz4"
            | "loginusers.vdf"
            | "config.vdf"
            | "libraryfolders.vdf"
            | "gameusersettings.ini"
            | "users.dat"
    ) || rel_lower.contains(r"\local storage\leveldb\")
        || rel_lower.contains(r"\session storage\")
        || rel_lower.contains(r"\network\cookies")
        || file_name.starts_with("ssfn")
}

/// LOLBins and scripting/archiving tools that infostealers abuse to copy or
/// exfiltrate browser cookies & tokens — NEVER exempted even if Microsoft-signed!
fn is_abused_lolbin_or_script_engine(exe_name_lower: &str) -> bool {
    matches!(
        exe_name_lower,
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "certutil.exe"
            | "bitsadmin.exe"
            | "curl.exe"
            | "tar.exe"
            | "esentutl.exe"
            | "xcopy.exe"
            | "robocopy.exe"
            | "makecab.exe"
            | "expand.exe"
            | "extrac32.exe"
            | "findstr.exe"
            | "python.exe"
            | "pythonw.exe"
            | "python3.exe"
            | "node.exe"
            | "7z.exe"
            | "7za.exe"
            | "rar.exe"
            | "winrar.exe"
    )
}

#[derive(Debug, Clone)]
struct PidIdentity {
    exe_name_lower: String,
    exe_path: String,
    exe_path_lower: String,
    signer: Option<String>,
    signer_lower: String,
    has_valid_signature: bool,
    catalog_or_ms_os: bool,
}

fn inspect_pid_identity(pid: u32) -> Option<PidIdentity> {
    let handle = ProcessHandle::open(pid, Access::QUERY).ok()?;
    let exe_path = handle.image_path().ok()?;
    if exe_path.is_empty() {
        return None;
    }
    let exe_path_lower = exe_path.to_ascii_lowercase();
    let exe_name_lower = Path::new(&exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (signer, has_valid_signature, catalog_or_ms_os) = match signature(&exe_path) {
        Signature::Signed {
            signer, catalog, ..
        } => {
            let s_lo = signer
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let ms_os = catalog
                || s_lo == "microsoft windows"
                || s_lo == "microsoft windows publisher"
                || s_lo.starts_with("microsoft windows ");
            (signer, true, ms_os)
        }
        _ => (None, false, false),
    };
    let signer_lower = signer
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    Some(PidIdentity {
        exe_name_lower,
        exe_path,
        exe_path_lower,
        signer,
        signer_lower,
        has_valid_signature,
        catalog_or_ms_os,
    })
}

/// Checks whether `ident` is a verified Authenticode/Catalog-signed trusted
/// binary (excluding abused command-line, scripting, and archiving LOLBins such
/// as `powershell.exe`, `cmd.exe`, `curl.exe`, `tar.exe`, `esentutl.exe`,
/// `python.exe`, `7z.exe`, `rundll32.exe`, `mshta.exe`, etc.).
///
/// Granting verified signed non-LOLBin executables access prevents embedded
/// browser/WebView2 helpers (`msedgewebview2.exe`), cloud sync clients, and
/// legitimate signed desktop integrations from breaking while still catching
/// unsigned/unverified infostealers, impostor binaries, and LOLBin scripts.
fn is_exempt_signed_trusted_binary(ident: &PidIdentity) -> bool {
    if is_abused_lolbin_or_script_engine(&ident.exe_name_lower) {
        return false;
    }
    let p = Path::new(&ident.exe_path);
    if is_trusted_own_binary(p) || is_trusted_internal_data_path(p) {
        return true;
    }
    if ident.has_valid_signature || ident.catalog_or_ms_os || !ident.signer_lower.is_empty() {
        return true;
    }
    false
}

/// Returns `true` when `ident` is any of our protected Vault Guard applications
/// (`BUILTIN_VAULTS`: browsers, messengers, game launchers, or developer tools)
/// running from its expected vendor install path or with its vendor publisher,
/// allowing protected applications to interact seamlessly with each other.
fn is_known_protected_vault_application(ident: &PidIdentity) -> bool {
    if is_abused_lolbin_or_script_engine(&ident.exe_name_lower) {
        return false;
    }
    let in_untrusted_staging = ident.exe_path_lower.contains(r"\appdata\local\temp\")
        || ident.exe_path_lower.contains(r"\downloads\")
        || ident.exe_path_lower.contains(r"\users\public\");
    if in_untrusted_staging {
        return false;
    }
    BUILTIN_VAULTS.iter().any(|spec| {
        if !spec.allowed_exes.contains(&ident.exe_name_lower.as_str()) {
            return false;
        }
        let pub_ok = !ident.signer_lower.is_empty()
            && spec
                .allowed_publishers
                .iter()
                .any(|p| ident.signer_lower.contains(p));
        let path_ok = spec
            .allowed_path_hints
            .iter()
            .any(|hint| ident.exe_path_lower.contains(hint));
        pub_ok || path_ok
    })
}

fn exception_matches_identity(ex: &TrustedVaultException, vault_id: &str, ident: &PidIdentity) -> bool {
    if ex.vault_id != vault_id && ex.vault_id != "*" {
        return false;
    }
    if ex.exe_path.contains(['\\', '/']) {
        ex.exe_path.eq_ignore_ascii_case(&ident.exe_path)
    } else {
        ex.exe_path.eq_ignore_ascii_case(&ident.exe_name_lower)
    }
}

/// Verifies whether `ident` is authorized for `vault`.
fn is_authorized_vault_owner(
    ident: &PidIdentity,
    vault: &ActiveVaultRule,
    exceptions: &[TrustedVaultException],
) -> bool {
    if is_exempt_signed_trusted_binary(ident) || is_known_protected_vault_application(ident) {
        return true;
    }
    if exceptions
        .iter()
        .any(|ex| exception_matches_identity(ex, &vault.id, ident))
    {
        return true;
    }
    if !vault.allowed_exes.contains(&ident.exe_name_lower) {
        return false;
    }
    // Custom user vaults match by allowed executable name(s) directly.
    if vault.custom {
        return true;
    }
    let publisher_ok = !ident.signer_lower.is_empty()
        && vault
            .allowed_publishers
            .iter()
            .any(|pub_sub| ident.signer_lower.contains(pub_sub));
    let path_ok = !ident.exe_path_lower.contains(r"\appdata\local\temp\")
        && !ident.exe_path_lower.contains(r"\downloads\")
        && !ident.exe_path_lower.contains(r"\users\public\")
        && vault
            .allowed_path_hints
            .iter()
            .any(|hint| ident.exe_path_lower.contains(hint));
    publisher_ok || path_ok
}

/// Evaluates whether `ident` is permitted to perform the requested read or
/// write operation (`is_write`) against `vault`.
fn is_authorized_vault_access(
    ident: &PidIdentity,
    vault: &ActiveVaultRule,
    _is_write: bool,
    exceptions: &[TrustedVaultException],
) -> bool {
    is_authorized_vault_owner(ident, vault, exceptions)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct SharedVaultState {
    enabled: AtomicBool,
    etw_active: AtomicBool,
    stop: AtomicBool,
    accesses_inspected: AtomicU64,
    attacks_blocked: AtomicU64,
    policy: Mutex<PersistedVaultPolicy>,
    active_rules: Mutex<Vec<ActiveVaultRule>>,
    pending_holds: Mutex<Vec<VaultHold>>,
    recent_events: Mutex<VecDeque<VaultGuardEvent>>,
    allowed_once_pids: Mutex<HashSet<(u32, String)>>,
    on_alert: Box<dyn Fn(&VaultHold) + Send + Sync>,
}

pub struct VaultGuardEngine {
    shared: Arc<SharedVaultState>,
    tracer: Mutex<Option<FileOpenTracer>>,
    worker: Option<JoinHandle<()>>,
}

impl VaultGuardEngine {
    pub fn start(
        enabled: bool,
        on_alert: impl Fn(&VaultHold) + Send + Sync + 'static,
    ) -> Self {
        let policy = PersistedVaultPolicy::load();
        let active_rules = build_active_rules(&policy.custom_rules);
        let prefixes: Vec<String> = active_rules
            .iter()
            .map(|r| r.folder_lower.clone())
            .collect();

        let (tx, rx) = mpsc::sync_channel::<FileOpenEvent>(1024);
        let tracer_opt = FileOpenTracer::start(prefixes, tx).ok();
        let etw_ok = tracer_opt.is_some();

        let shared = Arc::new(SharedVaultState {
            enabled: AtomicBool::new(enabled),
            etw_active: AtomicBool::new(etw_ok),
            stop: AtomicBool::new(false),
            accesses_inspected: AtomicU64::new(0),
            attacks_blocked: AtomicU64::new(0),
            policy: Mutex::new(policy),
            active_rules: Mutex::new(active_rules),
            pending_holds: Mutex::new(Vec::new()),
            recent_events: Mutex::new(VecDeque::new()),
            allowed_once_pids: Mutex::new(HashSet::new()),
            on_alert: Box::new(on_alert),
        });

        let s_worker = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("hck-vault-guard".into())
            .spawn(move || vault_worker_loop(s_worker, rx))
            .ok();

        Self {
            shared,
            tracer: Mutex::new(tracer_opt),
            worker,
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.shared.enabled.store(enabled, Ordering::Release);
    }

    pub fn is_enabled(&self) -> bool {
        self.shared.enabled.load(Ordering::Acquire)
    }

    /// Builds an offline policy/discovery snapshot when the kernel ETW session
    /// is not running in the current process (e.g. unelevated local fallback).
    pub fn offline_report(enabled: bool) -> VaultGuardReport {
        let policy = PersistedVaultPolicy::load();
        let active = build_active_rules(&policy.custom_rules);
        let protected_vaults = active
            .into_iter()
            .map(|r| ProtectedVaultStatus {
                id: r.id,
                label: r.label,
                category: r.category,
                folder: r.folder,
                allowed_apps: r.allowed_summary,
                custom: r.custom,
            })
            .collect();
        VaultGuardReport {
            enabled,
            kernel_etw_active: false,
            protected_vaults,
            custom_rules: policy.custom_rules,
            trusted_exceptions: policy.trusted_exceptions,
            pending_holds: Vec::new(),
            recent_events: Vec::new(),
            accesses_inspected: 0,
            attacks_blocked: 0,
        }
    }

    /// Offline helper to persist a custom protected vault rule when no live
    /// ETW `VaultGuardEngine` instance is running in the current process.
    pub fn add_custom_rule_offline(
        label: String,
        folder: String,
        allowed_exes: Vec<String>,
    ) -> Result<(), String> {
        let trimmed_folder = folder.trim();
        if trimmed_folder.is_empty() {
            return Err("Folder path cannot be empty.".into());
        }
        let clean_label = if label.trim().is_empty() {
            Path::new(trimmed_folder)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Custom Vault")
                .to_owned()
        } else {
            label.trim().to_owned()
        };
        let mut pol = PersistedVaultPolicy::load();
        pol.custom_rules.push(CustomVaultRule {
            id: format!("custom-{}", now_unix()),
            label: clean_label,
            folder: trimmed_folder.to_owned(),
            allowed_exes,
        });
        pol.save();
        Ok(())
    }

    pub fn remove_custom_rule_offline(rule_id: &str) {
        let mut pol = PersistedVaultPolicy::load();
        pol.custom_rules.retain(|r| r.id != rule_id);
        pol.save();
    }

    pub fn add_trusted_exception_offline(vault_id: &str, exe_path: &str) {
        let trimmed = exe_path.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut pol = PersistedVaultPolicy::load();
        let exists = pol.trusted_exceptions.iter().any(|e| {
            e.vault_id == vault_id && e.exe_path.eq_ignore_ascii_case(trimmed)
        });
        if !exists {
            pol.trusted_exceptions.push(TrustedVaultException {
                vault_id: vault_id.to_owned(),
                exe_path: trimmed.to_owned(),
            });
            pol.save();
        }
    }

    pub fn remove_trusted_exception_offline(vault_id: &str, exe_path: &str) {
        let mut pol = PersistedVaultPolicy::load();
        pol.trusted_exceptions.retain(|e| {
            !(e.vault_id == vault_id && e.exe_path.eq_ignore_ascii_case(exe_path))
        });
        pol.save();
    }

    /// Drops any pending vault hold whose suspended process IDs have all exited.
    pub fn prune_exited_holds(&self, live_pids: &HashSet<u32>) -> bool {
        let Ok(mut holds) = self.shared.pending_holds.lock() else {
            return false;
        };
        if holds.is_empty() {
            return false;
        }
        let before = holds.len();
        holds.retain(|h| h.held_pids.iter().any(|pid| live_pids.contains(pid)));
        holds.len() != before
    }

    fn rebuild_rules_locked(&self, custom_rules: &[CustomVaultRule]) {
        let rebuilt = build_active_rules(custom_rules);
        let prefixes: Vec<String> = rebuilt.iter().map(|r| r.folder_lower.clone()).collect();
        if let Ok(mut guard) = self.shared.active_rules.lock() {
            *guard = rebuilt;
        }
        if let Ok(t_guard) = self.tracer.lock()
            && let Some(tracer) = t_guard.as_ref()
        {
            tracer.set_watched_prefixes(prefixes);
        }
    }

    pub fn add_custom_rule(
        &self,
        label: String,
        folder: String,
        allowed_exes: Vec<String>,
    ) -> Result<(), String> {
        let trimmed_folder = folder.trim();
        if trimmed_folder.is_empty() {
            return Err("Folder path cannot be empty.".into());
        }
        let clean_label = if label.trim().is_empty() {
            Path::new(trimmed_folder)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Custom Vault")
                .to_owned()
        } else {
            label.trim().to_owned()
        };
        let mut pol = self
            .shared
            .policy
            .lock()
            .map_err(|_| "Vault policy lock poisoned".to_owned())?;
        let id = format!("custom-{}", now_unix());
        pol.custom_rules.push(CustomVaultRule {
            id,
            label: clean_label,
            folder: trimmed_folder.to_owned(),
            allowed_exes,
        });
        pol.save();
        let rules_snapshot = pol.custom_rules.clone();
        drop(pol);
        self.rebuild_rules_locked(&rules_snapshot);
        Ok(())
    }

    pub fn remove_custom_rule(&self, rule_id: &str) {
        if let Ok(mut pol) = self.shared.policy.lock() {
            pol.custom_rules.retain(|r| r.id != rule_id);
            pol.save();
            let rules_snapshot = pol.custom_rules.clone();
            drop(pol);
            self.rebuild_rules_locked(&rules_snapshot);
        }
    }

    pub fn add_trusted_exception(&self, vault_id: &str, exe_path: &str) {
        let trimmed = exe_path.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut pol) = self.shared.policy.lock() {
            let exists = pol.trusted_exceptions.iter().any(|e| {
                e.vault_id == vault_id && e.exe_path.eq_ignore_ascii_case(trimmed)
            });
            if !exists {
                pol.trusted_exceptions.push(TrustedVaultException {
                    vault_id: vault_id.to_owned(),
                    exe_path: trimmed.to_owned(),
                });
                pol.save();
            }
        }
        // If any pending holds currently match this newly whitelisted app,
        // automatically unblock and resume them immediately.
        let mut matched_holds = Vec::new();
        if let Ok(mut holds) = self.shared.pending_holds.lock() {
            let mut i = 0;
            while i < holds.len() {
                let vault_ok = vault_id == "*" || holds[i].vault_id == vault_id;
                let path_ok = if trimmed.contains(['\\', '/']) {
                    holds[i].process_path.eq_ignore_ascii_case(trimmed)
                } else {
                    holds[i].process_name.eq_ignore_ascii_case(trimmed)
                };
                if vault_ok && path_ok {
                    matched_holds.push(holds.remove(i));
                } else {
                    i += 1;
                }
            }
        }
        for h in matched_holds {
            if h.firewall_blocked && !h.process_path.is_empty() {
                let p = h.process_path.clone();
                thread::spawn(move || {
                    let _ = wtm_sys::firewall::unblock(&p);
                });
            }
            let n = resume_pids(&h.held_pids);
            if let Ok(mut rec) = self.shared.recent_events.lock()
                && let Some(existing) = rec.iter_mut().find(|e| e.id == h.id)
            {
                existing.action = format!("Allowed always ({n} resumed)");
            }
        }
    }

    pub fn remove_trusted_exception(&self, vault_id: &str, exe_path: &str) {
        if let Ok(mut pol) = self.shared.policy.lock() {
            pol.trusted_exceptions.retain(|e| {
                !(e.vault_id == vault_id && e.exe_path.eq_ignore_ascii_case(exe_path))
            });
            pol.save();
        }
    }

    pub fn resolve_hold(&self, hold_id: &str, decision: VaultDecision) -> Option<String> {
        let hold = {
            let mut holds = self.shared.pending_holds.lock().ok()?;
            let pos = holds.iter().position(|h| h.id == hold_id)?;
            holds.remove(pos)
        };

        let action_label = match decision {
            VaultDecision::AllowOnce => {
                if let Ok(mut once) = self.shared.allowed_once_pids.lock() {
                    once.insert((hold.pid, hold.vault_id.clone()));
                }
                if hold.firewall_blocked && !hold.process_path.is_empty() {
                    let p = hold.process_path.clone();
                    thread::spawn(move || {
                        let _ = wtm_sys::firewall::unblock(&p);
                    });
                }
                let n = resume_pids(&hold.held_pids);
                format!("Allowed once ({n} resumed)")
            }
            VaultDecision::TrustForVault => {
                let target = if !hold.process_path.is_empty() {
                    hold.process_path.clone()
                } else {
                    hold.process_name.clone()
                };
                if !target.is_empty()
                    && let Ok(mut pol) = self.shared.policy.lock()
                {
                    let exists = pol.trusted_exceptions.iter().any(|e| {
                        e.vault_id == hold.vault_id && e.exe_path.eq_ignore_ascii_case(&target)
                    });
                    if !exists {
                        pol.trusted_exceptions.push(TrustedVaultException {
                            vault_id: hold.vault_id.clone(),
                            exe_path: target,
                        });
                        pol.save();
                    }
                }
                if hold.firewall_blocked && !hold.process_path.is_empty() {
                    let p = hold.process_path.clone();
                    thread::spawn(move || {
                        let _ = wtm_sys::firewall::unblock(&p);
                    });
                }
                let n = resume_pids(&hold.held_pids);
                format!("Trusted for {} ({n} resumed)", hold.vault_label)
            }
            VaultDecision::AllowAlways => {
                let target = if !hold.process_path.is_empty() {
                    hold.process_path.clone()
                } else {
                    hold.process_name.clone()
                };
                if !target.is_empty()
                    && let Ok(mut pol) = self.shared.policy.lock()
                {
                    // Remove narrower single-vault entries for the same binary
                    // now superseded by the global `*` ("Allow always") whitelist.
                    pol.trusted_exceptions.retain(|e| {
                        !(e.vault_id != "*" && e.exe_path.eq_ignore_ascii_case(&target))
                    });
                    let exists = pol.trusted_exceptions.iter().any(|e| {
                        e.vault_id == "*" && e.exe_path.eq_ignore_ascii_case(&target)
                    });
                    if !exists {
                        pol.trusted_exceptions.push(TrustedVaultException {
                            vault_id: "*".to_owned(),
                            exe_path: target.clone(),
                        });
                        pol.save();
                    }
                }
                if hold.firewall_blocked && !hold.process_path.is_empty() {
                    let p = hold.process_path.clone();
                    thread::spawn(move || {
                        let _ = wtm_sys::firewall::unblock(&p);
                    });
                }
                let mut resumed_total = resume_pids(&hold.held_pids);
                // Also release any sibling pending holds for this same application across other vaults.
                let mut sibling_holds = Vec::new();
                if !target.is_empty()
                    && let Ok(mut holds) = self.shared.pending_holds.lock()
                {
                    let mut i = 0;
                    while i < holds.len() {
                        let same = if !hold.process_path.is_empty() {
                            holds[i].process_path.eq_ignore_ascii_case(&target)
                        } else {
                            holds[i].process_name.eq_ignore_ascii_case(&target)
                        };
                        if same {
                            sibling_holds.push(holds.remove(i));
                        } else {
                            i += 1;
                        }
                    }
                }
                for sib in sibling_holds {
                    let n_sib = resume_pids(&sib.held_pids);
                    resumed_total += n_sib;
                    if let Ok(mut rec) = self.shared.recent_events.lock()
                        && let Some(existing) = rec.iter_mut().find(|e| e.id == sib.id)
                    {
                        existing.action = format!("Allowed always ({n_sib} resumed)");
                    }
                }
                format!("Allowed always ({resumed_total} resumed)")
            }
            VaultDecision::BlockAndTerminate => {
                let n = terminate_pids(&hold.held_pids);
                format!("Blocked & terminated ({n} stopped)")
            }
        };

        if let Ok(mut rec) = self.shared.recent_events.lock()
            && let Some(existing) = rec.iter_mut().find(|e| e.id == hold.id)
        {
            existing.action = action_label.clone();
        }
        Some(format!("{}: {}", hold.process_name, action_label))
    }

    pub fn report(&self) -> VaultGuardReport {
        let protected_vaults = self
            .shared
            .active_rules
            .lock()
            .map(|list| {
                list.iter()
                    .map(|r| ProtectedVaultStatus {
                        id: r.id.clone(),
                        label: r.label.clone(),
                        category: r.category.clone(),
                        folder: r.folder.clone(),
                        allowed_apps: r.allowed_summary.clone(),
                        custom: r.custom,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (custom_rules, trusted_exceptions) = self
            .shared
            .policy
            .lock()
            .map(|p| (p.custom_rules.clone(), p.trusted_exceptions.clone()))
            .unwrap_or_default();
        let pending_holds = self
            .shared
            .pending_holds
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default();
        let recent_events = self
            .shared
            .recent_events
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();

        VaultGuardReport {
            enabled: self.shared.enabled.load(Ordering::Relaxed),
            kernel_etw_active: self.shared.etw_active.load(Ordering::Relaxed),
            protected_vaults,
            custom_rules,
            trusted_exceptions,
            pending_holds,
            recent_events,
            accesses_inspected: self.shared.accesses_inspected.load(Ordering::Relaxed),
            attacks_blocked: self.shared.attacks_blocked.load(Ordering::Relaxed),
        }
    }
}

impl Drop for VaultGuardEngine {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Ok(mut t) = self.tracer.lock() {
            *t = None;
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

fn vault_worker_loop(shared: Arc<SharedVaultState>, rx: mpsc::Receiver<FileOpenEvent>) {
    // Keyed by `(pid, process_create_filetime)` so PID recycling never hits a
    // stale cached identity and cached lookups require zero extra path syscalls.
    let mut pid_cache: HashMap<(u32, i64), PidIdentity> = HashMap::new();

    while !shared.stop.load(Ordering::Relaxed) {
        let ev = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(e) => e,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        if !shared.enabled.load(Ordering::Relaxed) {
            continue;
        }

        let path_lower = ev.path.to_ascii_lowercase();
        let matched_rule = {
            let Ok(rules) = shared.active_rules.lock() else {
                continue;
            };
            rules
                .iter()
                .find(|r| path_lower.starts_with(&r.folder_lower))
                .cloned()
        };
        let Some(vault) = matched_rule else {
            continue;
        };

        let rel_lower = &path_lower[vault.folder_lower.len()..];
        if !is_sensitive_vault_subpath(rel_lower, vault.guard_all_files) {
            continue;
        }

        shared.accesses_inspected.fetch_add(1, Ordering::Relaxed);

        if shared
            .allowed_once_pids
            .lock()
            .ok()
            .is_some_and(|s| s.contains(&(ev.pid, vault.id.clone())))
        {
            continue;
        }

        // Open process and verify its creation FILETIME predates the kernel ETW
        // event timestamp (50 ms coarse-clock tolerance) so a process spawned
        // after an earlier process exited and recycled its PID is never blamed.
        let Ok(proc_handle) = ProcessHandle::open(ev.pid, Access::QUERY) else {
            continue;
        };
        let Ok(proc_created) = proc_handle.create_time() else {
            continue;
        };
        if ev.timestamp_filetime > 0 && proc_created > ev.timestamp_filetime.saturating_add(500_000)
        {
            continue;
        }

        // Resolve and cache PID executable path & Authenticode signature by `(pid, create_time)`.
        let cache_key = (ev.pid, proc_created);
        let ident = if let Some(cached) = pid_cache.get(&cache_key) {
            Some(cached.clone())
        } else {
            let fresh = inspect_pid_identity(ev.pid);
            if let Some(f) = &fresh {
                if pid_cache.len() >= MAX_PID_AUTH_CACHE {
                    pid_cache.clear();
                }
                pid_cache.insert(cache_key, f.clone());
            }
            fresh
        };

        let Some(ident) = ident else {
            continue;
        };

        let exceptions = shared
            .policy
            .lock()
            .map(|p| p.trusted_exceptions.clone())
            .unwrap_or_default();

        if is_authorized_vault_access(&ident, &vault, ev.is_write, &exceptions) {
            continue;
        }

        // Already holding this PID for this vault? Skip duplicate alerts.
        if shared
            .pending_holds
            .lock()
            .ok()
            .is_some_and(|holds| holds.iter().any(|h| h.pid == ev.pid && h.vault_id == vault.id))
        {
            continue;
        }

        // UNAUTHORIZED ACCESS TO PROTECTED VAULT DETECTED (unsigned/untrusted process or abused LOLBin):
        // 1. Immediately suspend the offending process in memory.
        let held_pids = suspend_pids(&[ev.pid]);
        // 2. Block outbound network access ONLY for unsigned non-Windows binaries
        //    so a legitimate signed application is never cut off from the network.
        let can_fw_block = !ident.has_valid_signature
            && !ident.exe_path.is_empty()
            && !ident.exe_path_lower.starts_with(r"c:\windows\");
        let fw_blocked = if can_fw_block {
            wtm_sys::firewall::block(&ident.exe_path).is_ok()
        } else {
            false
        };

        shared.attacks_blocked.fetch_add(1, Ordering::Relaxed);
        let ts = now_unix();
        let hold_id = format!("vault-{ts}-{}-{}", ev.pid, vault.id);
        let action = if ev.is_write {
            match (!held_pids.is_empty(), fw_blocked) {
                (true, true) => "Write Paused & Firewall Blocked".to_owned(),
                (true, false) => "Write Paused for Approval".to_owned(),
                (false, true) => "Write Detected & Firewall Blocked".to_owned(),
                (false, false) => "Unauthorized Write Detected".to_owned(),
            }
        } else {
            match (!held_pids.is_empty(), fw_blocked) {
                (true, true) => "Paused & Firewall Blocked".to_owned(),
                (true, false) => "Paused in Memory".to_owned(),
                (false, true) => "Detected & Firewall Blocked".to_owned(),
                (false, false) => "Unauthorized Access Detected".to_owned(),
            }
        };

        let proc_display = Path::new(&ident.exe_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&ident.exe_name_lower)
            .to_owned();

        let hold = VaultHold {
            id: hold_id.clone(),
            detected_at_unix: ts,
            vault_id: vault.id.clone(),
            vault_label: vault.label.clone(),
            target_file: ev.path.clone(),
            pid: ev.pid,
            process_name: proc_display.clone(),
            process_path: ident.exe_path.clone(),
            signer: ident.signer.clone(),
            held_pids: held_pids.clone(),
            firewall_blocked: fw_blocked,
        };

        if let Ok(mut q) = shared.recent_events.lock() {
            q.push_front(VaultGuardEvent {
                id: hold_id,
                detected_at_unix: ts,
                vault_label: vault.label,
                target_file: ev.path,
                pid: ev.pid,
                process_name: proc_display,
                process_path: ident.exe_path,
                action,
            });
            while q.len() > MAX_RECENT_VAULT_EVENTS {
                q.pop_back();
            }
        }

        if !held_pids.is_empty()
            && let Ok(mut holds) = shared.pending_holds.lock()
        {
            holds.push(hold.clone());
        }
        (shared.on_alert)(&hold);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chrome_rule() -> ActiveVaultRule {
        ActiveVaultRule {
            id: "chrome".into(),
            label: "Google Chrome".into(),
            category: "Browser".into(),
            folder: r"C:\Users\login\AppData\Local\Google\Chrome\User Data".into(),
            folder_lower: r"c:\users\login\appdata\local\google\chrome\user data\".into(),
            allowed_exes: vec!["chrome.exe".into()],
            allowed_publishers: vec!["google llc".into()],
            allowed_path_hints: vec![r"\google\chrome\application\".into()],
            allowed_summary: "chrome.exe (Google LLC)".into(),
            guard_all_files: false,
            custom: false,
        }
    }

    #[test]
    fn sensitive_vault_subpaths_flag_cookies_and_keys_but_ignore_shader_and_http_caches() {
        assert!(is_sensitive_vault_subpath(r"default\network\cookies", false));
        assert!(is_sensitive_vault_subpath(r"default\network\cookies::$data", false));
        assert!(!is_sensitive_vault_subpath(r"default\network\cookies:zone.identifier", false));
        assert!(is_sensitive_vault_subpath(r"default\login data", false));
        assert!(is_sensitive_vault_subpath(r"local state", false));
        assert!(is_sensitive_vault_subpath(r"profile 1\local storage\leveldb\000005.ldb", false));
        assert!(!is_sensitive_vault_subpath(r"grshadercache\gpu_cache.bin", false));
        assert!(!is_sensitive_vault_subpath(r"crashpad\reports\dump.dmp", false));
        assert!(!is_sensitive_vault_subpath(r"default\cache\cache_data\f_00014d", false));
        assert!(!is_sensitive_vault_subpath(r"browsermetrics-spare.pma", false));
        assert!(!is_sensitive_vault_subpath(
            r"default\extensions\cfnpidifppmenkapgihekkeednfoenal\4.1.1_0\assets\font.woff2",
            false
        ));
    }

    #[test]
    fn owner_policy_allows_signed_trusted_binaries_and_protected_apps_while_blocking_unsigned_and_lolbins() {
        let rule = chrome_rule();

        let real_chrome = PidIdentity {
            exe_name_lower: "chrome.exe".into(),
            exe_path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
            exe_path_lower: r"c:\program files\google\chrome\application\chrome.exe".into(),
            signer: Some("Google LLC".into()),
            signer_lower: "google llc".into(),
            has_valid_signature: true,
            catalog_or_ms_os: false,
        };
        assert!(is_authorized_vault_owner(&real_chrome, &rule, &[]));

        // Signed WebView2 (`msedgewebview2.exe`) and signed desktop apps are automatically trusted!
        let webview2 = PidIdentity {
            exe_name_lower: "msedgewebview2.exe".into(),
            exe_path:
                r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0\msedgewebview2.exe"
                    .into(),
            exe_path_lower:
                r"c:\program files (x86)\microsoft\edgewebview\application\159.0\msedgewebview2.exe"
                    .into(),
            signer: Some("Microsoft Corporation".into()),
            signer_lower: "microsoft corporation".into(),
            has_valid_signature: true,
            catalog_or_ms_os: false,
        };
        assert!(is_authorized_vault_access(&webview2, &rule, false, &[]));
        assert!(is_authorized_vault_access(&webview2, &rule, true, &[]));

        // Unsigned impostor named `chrome.exe` in Temp/Downloads must be BLOCKED!
        let fake_chrome = PidIdentity {
            exe_name_lower: "chrome.exe".into(),
            exe_path: r"C:\Users\login\Downloads\chrome.exe".into(),
            exe_path_lower: r"c:\users\login\downloads\chrome.exe".into(),
            signer: None,
            signer_lower: String::new(),
            has_valid_signature: false,
            catalog_or_ms_os: false,
        };
        assert!(!is_authorized_vault_owner(&fake_chrome, &rule, &[]));

        // Unsigned infostealer binary anywhere on disk must be BLOCKED!
        let stealer = PidIdentity {
            exe_name_lower: "lumma_loader.exe".into(),
            exe_path: r"C:\Users\login\AppData\Roaming\lumma_loader.exe".into(),
            exe_path_lower: r"c:\users\login\appdata\roaming\lumma_loader.exe".into(),
            signer: None,
            signer_lower: String::new(),
            has_valid_signature: false,
            catalog_or_ms_os: false,
        };
        assert!(!is_authorized_vault_access(&stealer, &rule, false, &[]));

        // Microsoft-signed PowerShell / curl / tar / esentutl LOLBins must NEVER be exempted!
        for lolbin in ["powershell.exe", "curl.exe", "esentutl.exe", "tar.exe"] {
            let ident = PidIdentity {
                exe_name_lower: lolbin.into(),
                exe_path: format!(r"C:\Windows\System32\{lolbin}"),
                exe_path_lower: format!(r"c:\windows\system32\{lolbin}"),
                signer: Some("Microsoft Windows".into()),
                signer_lower: "microsoft windows".into(),
                has_valid_signature: true,
                catalog_or_ms_os: true,
            };
            assert!(
                !is_authorized_vault_owner(&ident, &rule, &[]),
                "{lolbin} must be blocked from reading Chrome Cookies"
            );
        }
    }

    #[test]
    fn protected_applications_can_interact_with_each_other_while_unsigned_impostors_are_blocked() {
        let steam = ActiveVaultRule {
            id: "steam".into(),
            label: "Steam".into(),
            category: "Game Launcher".into(),
            folder: r"C:\Program Files (x86)\Steam\config".into(),
            folder_lower: r"c:\program files (x86)\steam\config\".into(),
            allowed_exes: vec!["steam.exe".into(), "steamwebhelper.exe".into()],
            allowed_publishers: vec!["valve".into()],
            allowed_path_hints: vec![r"\steam\".into()],
            allowed_summary: "steam.exe (Valve) & signed trusted apps".into(),
            guard_all_files: false,
            custom: false,
        };
        let chrome = chrome_rule();

        let signed_discord = PidIdentity {
            exe_name_lower: "discord.exe".into(),
            exe_path: r"C:\Users\login\AppData\Local\Discord\phoenix-2.0.102170\Discord.exe".into(),
            exe_path_lower:
                r"c:\users\login\appdata\local\discord\phoenix-2.0.102170\discord.exe".into(),
            signer: Some("Discord Inc.".into()),
            signer_lower: "discord inc.".into(),
            has_valid_signature: true,
            catalog_or_ms_os: false,
        };

        // Signed Discord & protected apps can freely interact across Steam & other protected apps!
        assert!(is_authorized_vault_access(&signed_discord, &steam, false, &[]));
        assert!(is_authorized_vault_access(&signed_discord, &steam, true, &[]));
        assert!(is_authorized_vault_access(&signed_discord, &chrome, false, &[]));

        //Even an unsigned protected app installed in its genuine vendor folder (e.g. LibreWolf)
        // is recognized as a known protected application and allowed to interact:
        let librewolf = PidIdentity {
            exe_name_lower: "librewolf.exe".into(),
            exe_path: r"C:\Program Files\LibreWolf\librewolf.exe".into(),
            exe_path_lower: r"c:\program files\librewolf\librewolf.exe".into(),
            signer: None,
            signer_lower: String::new(),
            has_valid_signature: false,
            catalog_or_ms_os: false,
        };
        assert!(is_authorized_vault_access(&librewolf, &steam, false, &[]));

        // Unsigned impostor `Discord.exe` in Downloads/Temp MUST still be blocked!
        let fake_discord = PidIdentity {
            exe_name_lower: "discord.exe".into(),
            exe_path: r"C:\Users\login\Downloads\Discord.exe".into(),
            exe_path_lower: r"c:\users\login\downloads\discord.exe".into(),
            signer: None,
            signer_lower: String::new(),
            has_valid_signature: false,
            catalog_or_ms_os: false,
        };
        assert!(!is_authorized_vault_access(&fake_discord, &steam, false, &[]));
    }

    #[test]
    fn allow_always_whitelist_grants_access_across_all_vaults() {
        let chrome = chrome_rule();
        let steam = ActiveVaultRule {
            id: "steam".into(),
            label: "Steam".into(),
            category: "Game Launcher".into(),
            folder: r"C:\Program Files (x86)\Steam\config".into(),
            folder_lower: r"c:\program files (x86)\steam\config\".into(),
            allowed_exes: vec!["steam.exe".into()],
            allowed_publishers: vec!["valve".into()],
            allowed_path_hints: vec![r"\steam\".into()],
            allowed_summary: "steam.exe (Valve)".into(),
            guard_all_files: false,
            custom: false,
        };

        let custom_tool = PidIdentity {
            exe_name_lower: "my_backup_tool.exe".into(),
            exe_path: r"C:\Tools\Backup\my_backup_tool.exe".into(),
            exe_path_lower: r"c:\tools\backup\my_backup_tool.exe".into(),
            signer: None,
            signer_lower: String::new(),
            has_valid_signature: false,
            catalog_or_ms_os: false,
        };

        // Blocked by default before whitelisting
        assert!(!is_authorized_vault_access(&custom_tool, &chrome, false, &[]));
        assert!(!is_authorized_vault_access(&custom_tool, &steam, false, &[]));

        // Single-vault trust allows Chrome only, not Steam
        let chrome_only = [TrustedVaultException {
            vault_id: "chrome".into(),
            exe_path: r"C:\Tools\Backup\my_backup_tool.exe".into(),
        }];
        assert!(is_authorized_vault_access(
            &custom_tool,
            &chrome,
            false,
            &chrome_only
        ));
        assert!(!is_authorized_vault_access(
            &custom_tool,
            &steam,
            false,
            &chrome_only
        ));

        // Global `*` ("Allow always") whitelist allows the application across ALL vaults!
        let allow_always = [TrustedVaultException {
            vault_id: "*".into(),
            exe_path: r"C:\Tools\Backup\my_backup_tool.exe".into(),
        }];
        assert!(is_authorized_vault_access(
            &custom_tool,
            &chrome,
            false,
            &allow_always
        ));
        assert!(is_authorized_vault_access(
            &custom_tool,
            &steam,
            true,
            &allow_always
        ));
    }
}
