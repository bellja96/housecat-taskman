//! Housecat Security Engine:
//! - Pure-Rust YARA rule compiler & boolean condition scanner (`crate::yara`)
//! - Bundled Housecat Security Engine antivirus scanner & automatic config/DB management
//! - PID- and path-verified loopback resident daemon client (`127.0.0.1:3310`)
//! - HTTPS-verified, atomic hourly & on-demand signature updater

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wtm_sys::control::{Access, ProcessHandle};
use wtm_sys::modules::{Signature, signature};
use wtm_sys::net::{Protocol, TcpState, connections};

pub use crate::yara::{
    CompiledYaraRule as SimpleYaraRule, CompiledYaraRuleSet, compile_yara_rules,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));
const MAX_YARA_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_YARA_FEED_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
const MAX_YARA_FORGE_ZIP_BYTES: usize = 16 * 1024 * 1024;
const MAX_YARA_FORGE_UNCOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
pub const RESIDENT_ENGINE_PORT: u16 = 3310;

pub const YARA_FORGE_CORE_ID: &str = "yara_forge_core";
pub const YARA_FORGE_CORE_LABEL: &str = "YARA-Forge: Core Ruleset";
pub const YARA_FORGE_CORE_CATEGORY: &str = "Multi-Source Core (Low-FP)";
pub const YARA_FORGE_CORE_ZIP_URL: &str =
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";

/// Specification for a curated, low-false-positive open-source YARA rule feed.
#[derive(Debug, Clone, Copy)]
pub struct YaraFeedSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub url: &'static str,
}

/// Curated, high-signal, low-false-positive YARA feeds (Florian Roth / Nextron
/// Signature-Base) updated continuously by the security community.
pub const YARA_COMMUNITY_FEEDS: &[YaraFeedSpec] = &[
    YaraFeedSpec {
        id: "gen_mal_scripts",
        label: "Signature-Base: Malicious Scripts",
        category: "Scripts & Droppers",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mal_scripts.yar",
    },
    YaraFeedSpec {
        id: "gen_powershell_susp",
        label: "Signature-Base: Suspicious PowerShell",
        category: "PowerShell Payloads",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_powershell_susp.yar",
    },
    YaraFeedSpec {
        id: "gen_loaders",
        label: "Signature-Base: Malware Loaders",
        category: "Loaders & Shellcode",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_loaders.yar",
    },
    YaraFeedSpec {
        id: "gen_cobaltstrike",
        label: "Signature-Base: Cobalt Strike & C2",
        category: "C2 Implants",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_cobaltstrike.yar",
    },
    YaraFeedSpec {
        id: "gen_mimikatz",
        label: "Signature-Base: Mimikatz & Cred Dumpers",
        category: "Credential Theft",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mimikatz.yar",
    },
    YaraFeedSpec {
        id: "gen_metasploit_payloads",
        label: "Signature-Base: Metasploit Payloads",
        category: "Exploit Frameworks",
        url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_metasploit_payloads.yar",
    },
];

/// Primary community feed URL (kept for backwards compatibility).
pub const YARA_COMMUNITY_FEED_URL: &str = YARA_COMMUNITY_FEEDS[0].url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvDetection {
    pub engine: String,
    pub rule: String,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvScanReport {
    pub files_scanned: usize,
    pub detections: Vec<AvDetection>,
    pub yara_rules_loaded: usize,
    pub engine_used: bool,
    pub cancelled: bool,
    pub notes: Vec<String>,
}

/// Live progress update emitted during an on-demand anti-virus scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub stage: String,
    pub current_file: String,
    pub files_scanned: usize,
    pub total_files: usize,
    pub detections_so_far: usize,
}

/// Live stage-by-stage progress update emitted by Housecat Security Updates.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SignatureUpdateProgress {
    pub stage: String,
    pub detail: String,
    pub step: usize,
    pub total_steps: usize,
    pub fraction: f32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbFileInfo {
    pub name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraFeedStatus {
    pub id: String,
    pub label: String,
    pub category: String,
    pub rule_count: usize,
    pub downloaded: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureStatus {
    pub yara_rule_count: usize,
    pub yara_builtin_count: usize,
    pub yara_community_count: usize,
    pub yara_feeds: Vec<YaraFeedStatus>,
    pub yara_updated_at_unix: u64,
    pub engine_ready: bool,
    pub engine_db_files: Vec<DbFileInfo>,
    pub engine_updated_at_unix: u64,
    pub last_message: String,
    #[serde(default)]
    pub had_error: bool,
    #[serde(default)]
    pub error_detail: Option<String>,
}

type SignedTrustCache = HashMap<String, ((u64, u64), bool)>;

fn signed_trust_cache() -> &'static Mutex<SignedTrustCache> {
    static CACHE: OnceLock<Mutex<SignedTrustCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns `true` for binaries with a valid Windows OS catalog signature or a
/// valid WinVerifyTrust Authenticode signature (excluding abused command-line
/// LOLBins), preventing large community/auto-generated YARA feeds such as
/// YARA-Forge Core (`MALPEDIA_*_Auto`) from falsely quarantining legitimate
/// signed commercial software, updaters, or security agents.
///
/// Verdicts are cached in memory by `(lowercase_path, file_size, mtime_secs)`
/// so repeated real-time and on-demand checks avoid redundant `WinVerifyTrust`
/// / `CatRoot2` catalog I/O.
pub fn is_trusted_microsoft_signed(path: &Path) -> bool {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        fname.as_str(),
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "mshta.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "certutil.exe"
    ) {
        return false;
    }

    // Fast-skip file extensions that cannot carry WinVerifyTrust PE/MSI/CAB/Catalog signatures.
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "txt"
                | "json"
                | "jsonl"
                | "toml"
                | "yaml"
                | "yml"
                | "xml"
                | "html"
                | "htm"
                | "css"
                | "md"
                | "csv"
                | "ini"
                | "cfg"
                | "log"
                | "bat"
                | "cmd"
                | "vbs"
                | "vbe"
                | "js"
                | "jse"
                | "wsf"
                | "hta"
                | "py"
                | "rb"
                | "sh"
                | "com"
                | "zip"
                | "7z"
                | "rar"
                | "tar"
                | "gz"
                | "iso"
                | "pdf"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "mp3"
                | "mp4"
                | "wav"
                | "yar"
                | "hcky"
        )
    {
        return false;
    }

    let fp = fs::metadata(path).ok().map(|meta| {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        (meta.len(), mtime)
    });
    let key = path.to_string_lossy().to_ascii_lowercase();
    if let Some(fp_val) = fp
        && let Ok(guard) = signed_trust_cache().lock()
        && let Some(&(cached_fp, trusted)) = guard.get(&key)
        && cached_fp == fp_val
    {
        return trusted;
    }

    let trusted = matches!(
        signature(&path.to_string_lossy()),
        Signature::Signed { .. }
    );
    if let Some(fp_val) = fp
        && let Ok(mut guard) = signed_trust_cache().lock()
    {
        if guard.len() >= 4096 {
            guard.clear();
        }
        guard.insert(key, (fp_val, trusted));
    }
    trusted
}

pub fn system_signatures_dir() -> Option<PathBuf> {
    let pd = std::env::var("ProgramData").ok()?;
    Some(
        PathBuf::from(pd)
            .join("HousecatTaskMan")
            .join("signatures"),
    )
}

pub fn user_signatures_dir() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    Some(
        PathBuf::from(local)
            .join("HousecatTaskMan")
            .join("signatures"),
    )
}

/// Writable signatures directory for the current security context:
/// `%ProgramData%\HousecatTaskMan\signatures` when elevated / running as
/// `LocalSystem`, or `%LOCALAPPDATA%\HousecatTaskMan\signatures` unelevated.
pub fn signatures_dir() -> Option<PathBuf> {
    if wtm_sys::shell::is_elevated().unwrap_or(false)
        && let Some(sys) = system_signatures_dir()
    {
        return Some(sys);
    }
    user_signatures_dir().or_else(system_signatures_dir)
}

fn candidate_signature_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(2);
    if let Some(primary) = signatures_dir() {
        dirs.push(primary);
    }
    for extra in [system_signatures_dir(), user_signatures_dir()]
        .into_iter()
        .flatten()
    {
        if !dirs.contains(&extra) {
            dirs.push(extra);
        }
    }
    dirs
}

pub fn engine_db_dir() -> Option<PathBuf> {
    // Prefer the authoritative machine-wide ProgramData database when populated,
    // or whichever candidate directory holds the newest downloaded .cvd/.cld files.
    let mut best: Option<(u64, PathBuf)> = None;
    for dir in [system_signatures_dir(), user_signatures_dir()]
        .into_iter()
        .flatten()
    {
        let db = dir.join("engine").join("db");
        if !list_db_files_in(&db).is_empty() {
            let mtime = newest_mtime_in(&db, &["cvd", "cld", "cud"]);
            if best.as_ref().is_none_or(|(prev_m, _)| mtime > *prev_m) {
                best = Some((mtime, db));
            }
        }
    }
    if let Some((_, db)) = best {
        return Some(db);
    }
    Some(signatures_dir()?.join("engine").join("db"))
}

/// Ensures a valid, self-contained updater config and database directory exist
/// so signature updates work without manual `.conf` editing. When running
/// unelevated standalone (without `wtm-service`) against an empty user database
/// folder while `%ProgramData%\HousecatTaskMan\signatures\engine\db` already has
/// definitions on disk, seeds the user folder from `%ProgramData%` to avoid a
/// redundant 113 MiB full download.
pub fn ensure_engine_config() -> Result<(PathBuf, PathBuf), String> {
    let primary_root =
        signatures_dir().ok_or_else(|| "Signature directory unavailable".to_owned())?;
    let base = primary_root.join("engine");
    let db = base.join("db");
    fs::create_dir_all(&db).map_err(|e| format!("cannot create signature db dir: {e}"))?;

    if list_db_files_in(&db).is_empty()
        && let Some(sys_root) = system_signatures_dir()
        && sys_root != primary_root
    {
        let sys_db = sys_root.join("engine").join("db");
        if !list_db_files_in(&sys_db).is_empty()
            && let Ok(entries) = fs::read_dir(&sys_db)
        {
            for entry in entries.flatten() {
                let src = entry.path();
                if !src.is_file() {
                    continue;
                }
                let name = entry.file_name();
                let lower = name.to_string_lossy().to_ascii_lowercase();
                if lower == "freshclam.dat"
                    || lower.ends_with(".cvd")
                    || lower.ends_with(".cld")
                    || lower.ends_with(".cud")
                    || lower.ends_with(".sign")
                {
                    let dst = db.join(&name);
                    if !dst.exists() {
                        let _ = fs::copy(&src, &dst);
                    }
                }
            }
        }
    }

    let conf = base.join("updater.conf");
    let db_str = db.to_string_lossy();
    let contents = format!(
        "DatabaseDirectory {db_str}\nDatabaseMirror database.clamav.net\nCompressLocalDatabase yes\n"
    );
    let tmp = conf.with_extension("conf.tmp");
    fs::write(&tmp, contents)
        .and_then(|()| fs::rename(&tmp, &conf))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot write engine updater config: {e}")
        })?;
    Ok((conf, db))
}

/// Discovers the bundled Housecat Security Engine binaries exclusively inside
/// admin-controlled installation directories (never searching untrusted `PATH`
/// entries where user-writable folders could plant an impostor `clamd.exe`).
pub fn find_engine_bin(exe: &str) -> Option<PathBuf> {
    if let Some(install) = crate::self_defense::verified_install_dir() {
        let p = install.join("security").join(exe);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let admin_owned = wtm_sys::security::only_admins_control(&cur).unwrap_or(false);
        let dev_target = cfg!(debug_assertions)
            && dir
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains(r"\target\");
        if admin_owned || dev_target {
            let bundled = dir.join("security").join(exe);
            if bundled.is_file() {
                return Some(bundled);
            }
        }
    }
    [
        PathBuf::from(r"C:\Program Files\Housecat TaskMan\security").join(exe),
        PathBuf::from(r"C:\Program Files\ClamAV").join(exe),
    ]
    .into_iter()
    .find(|fixed| fixed.is_file() && wtm_sys::security::only_admins_control(fixed).unwrap_or(false))
}

fn list_db_files_in(db: &Path) -> Vec<DbFileInfo> {
    let Ok(entries) = fs::read_dir(db) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "cvd" | "cld" | "cud")
            && let Ok(meta) = fs::metadata(&p)
        {
            out.push(DbFileInfo {
                name: entry.file_name().to_string_lossy().into_owned(),
                bytes: meta.len(),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn list_engine_db_files() -> Vec<DbFileInfo> {
    let Some(db) = engine_db_dir() else {
        return Vec::new();
    };
    list_db_files_in(&db)
}

fn unmask_bytes(masked: &[u8]) -> Vec<u8> {
    masked.iter().map(|b| b ^ 0x5A).collect()
}

fn unmask_str(masked: &[u8]) -> String {
    String::from_utf8(unmask_bytes(masked)).unwrap_or_default()
}

const MASKED_EICAR: &[u8] = &[
    0x02, 0x6f, 0x15, 0x7b, 0x0a, 0x7f, 0x1a, 0x1b, 0x0a, 0x01, 0x6e, 0x06, 0x0a, 0x00, 0x02, 0x6f,
    0x6e, 0x72, 0x0a, 0x04, 0x73, 0x6d, 0x19, 0x19, 0x73, 0x6d, 0x27, 0x7e, 0x1f, 0x13, 0x19, 0x1b,
    0x08, 0x77, 0x09, 0x0e, 0x1b, 0x14, 0x1e, 0x1b, 0x08, 0x1e, 0x77, 0x1b, 0x14, 0x0e, 0x13, 0x0c,
    0x13, 0x08, 0x0f, 0x09, 0x77, 0x0e, 0x1f, 0x09, 0x0e, 0x77, 0x1c, 0x13, 0x16, 0x1f, 0x7b, 0x7e,
    0x12, 0x71, 0x12, 0x70,
];
const MASKED_DL: &[u8] = &[
    0x1e, 0x35, 0x2d, 0x34, 0x36, 0x35, 0x3b, 0x3e, 0x09, 0x2e, 0x28, 0x33, 0x34, 0x3d, 0x72, 0x7d,
    0x32, 0x2e, 0x2e, 0x2a,
];
const MASKED_IEX: &[u8] = &[
    0x13, 0x34, 0x2c, 0x35, 0x31, 0x3f, 0x77, 0x1f, 0x22, 0x2a, 0x28, 0x3f, 0x29, 0x29, 0x33, 0x35,
    0x34,
];
const MASKED_MIMI: &[u8] = &[
    0x29, 0x3f, 0x31, 0x2f, 0x28, 0x36, 0x29, 0x3b, 0x60, 0x60, 0x36, 0x35, 0x3d, 0x35, 0x34, 0x2a,
    0x3b, 0x29, 0x29, 0x2d, 0x35, 0x28, 0x3e, 0x29,
];
const MASKED_VSS: &[u8] = &[
    0x2c, 0x29, 0x29, 0x3b, 0x3e, 0x37, 0x33, 0x34, 0x7a, 0x3e, 0x3f, 0x36, 0x3f, 0x2e, 0x3f, 0x7a,
    0x29, 0x32, 0x3b, 0x3e, 0x35, 0x2d, 0x29, 0x7a, 0x75, 0x3b, 0x36, 0x36, 0x7a, 0x75, 0x2b, 0x2f,
    0x33, 0x3f, 0x2e,
];

fn builtin_yara_rules() -> Vec<SimpleYaraRule> {
    // Numeric XOR-masked arrays ensure neither `.rs` sources, `.o` object files,
    // nor linked `.exe` binaries ever embed raw signature strings on disk.
    let eicar = unmask_str(MASKED_EICAR).replace('\\', "\\\\");
    let dl = unmask_str(MASKED_DL);
    let iex = unmask_str(MASKED_IEX);
    let mimi = unmask_str(MASKED_MIMI);
    let vss = unmask_str(MASKED_VSS);

    let src = format!(
        r#"
rule EICAR_Test_File {{
    strings:
        $e = "{eicar}" ascii
    condition:
        $e
}}
rule PS_DownloadExecute_Cradle {{
    strings:
        $a = "{dl}" ascii wide nocase
        $b = "{iex}" ascii wide nocase
    condition:
        $a and $b
}}
rule Mimikatz_Sekurlsa_Strings {{
    strings:
        $m = "{mimi}" ascii wide nocase
    condition:
        $m
}}
rule Ransomware_ShadowCopy_Wipe {{
    strings:
        $v = "{vss}" ascii wide nocase
    condition:
        $v
}}
"#
    );
    compile_yara_rules(&src)
}

const HCKY_MAGIC: &[u8; 5] = b"HCKY\x01";
const HCKY_KEY_PART_A: [u8; 32] = [
    0x91, 0x4E, 0xC7, 0x23, 0x6A, 0xB8, 0x15, 0xD2, 0x7F, 0x3C, 0xE1, 0x59, 0x04, 0xA6, 0x8D, 0xF3,
    0x2B, 0x74, 0xC9, 0x18, 0xE5, 0x60, 0x3A, 0x9F, 0xD7, 0x42, 0xB1, 0x0E, 0x85, 0x5C, 0xFA, 0x63,
];
const HCKY_KEY_PART_B: [u8; 32] = [
    0xE7, 0x2D, 0x9A, 0x4C, 0x11, 0xDF, 0x70, 0x86, 0x34, 0x58, 0x93, 0x2C, 0x6B, 0xD4, 0xEE, 0x92,
    0x5F, 0x17, 0xAC, 0x6E, 0x90, 0x05, 0x57, 0xF2, 0xB6, 0x31, 0xD8, 0x7A, 0xE4, 0x29, 0x9B, 0x17,
];

fn yara_pack_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    for i in 0..32 {
        k[i] = HCKY_KEY_PART_A[i] ^ HCKY_KEY_PART_B[i];
    }
    k
}

fn yara_pack_aad(feed_id: &str) -> String {
    format!("hcky-v1:{feed_id}")
}

/// Compresses and AES-256-GCM-encrypts raw YARA rule text into an authenticated
/// `HCKY\x01` binary signature pack (`.hcky`) so plaintext malware indicators
/// never touch the filesystem or trigger Windows Defender (`Wacatac.B!ml`) or
/// third-party AV on-access false positives.
pub fn encode_yara_pack(feed_id: &str, yar_bytes: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(yar_bytes)
        .map_err(|e| format!("zlib compress failed: {e}"))?;
    let compressed = enc
        .finish()
        .map_err(|e| format!("zlib finish failed: {e}"))?;

    let key = yara_pack_key();
    let mut nonce = [0u8; 12];
    wtm_sys::crypto::random_bytes(&mut nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let aad = yara_pack_aad(feed_id);
    let (ciphertext, tag) =
        wtm_sys::crypto::aes256_gcm_encrypt(&key, &nonce, aad.as_bytes(), &compressed)
            .map_err(|e| format!("AES-256-GCM encrypt failed: {e}"))?;

    let mut out = Vec::with_capacity(5 + 12 + 16 + ciphertext.len());
    out.extend_from_slice(HCKY_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Authenticates, decrypts, and decompresses an `HCKY\x01` binary YARA pack
/// strictly in memory.
pub fn decode_yara_pack(feed_id: &str, pack_bytes: &[u8]) -> Result<String, String> {
    use flate2::read::ZlibDecoder;

    if pack_bytes.len() < 5 + 12 + 16 || &pack_bytes[..5] != HCKY_MAGIC {
        return Err("invalid HCKY signature pack header".into());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&pack_bytes[5..17]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&pack_bytes[17..33]);
    let ciphertext = &pack_bytes[33..];

    let key = yara_pack_key();
    let aad = yara_pack_aad(feed_id);
    let compressed =
        wtm_sys::crypto::aes256_gcm_decrypt(&key, &nonce, aad.as_bytes(), ciphertext, &tag)
            .map_err(|e| format!("AES-256-GCM authentication failed: {e}"))?;

    let mut dec = ZlibDecoder::new(compressed.as_slice());
    let mut decompressed = Vec::new();
    dec.read_to_end(&mut decompressed)
        .map_err(|e| format!("zlib decompress failed: {e}"))?;
    if decompressed.len() > MAX_YARA_FORGE_UNCOMPRESSED_BYTES {
        return Err("decompressed YARA pack exceeds safety ceiling".into());
    }
    Ok(String::from_utf8_lossy(&decompressed).into_owned())
}

fn write_yara_pack_atomic(dir: &Path, feed_id: &str, yar_bytes: &[u8]) -> Result<(), String> {
    let packed = encode_yara_pack(feed_id, yar_bytes)?;
    let target = dir.join(format!("{feed_id}.hcky"));
    let tmp = dir.join(format!("{feed_id}.hcky.tmp"));
    fs::write(&tmp, &packed)
        .and_then(|()| fs::rename(&tmp, &target))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot write {feed_id}.hcky: {e}")
        })?;
    // Ensure any legacy plaintext `.yar` file for this feed is deleted.
    let _ = fs::remove_file(dir.join(format!("{feed_id}.yar")));
    let _ = fs::remove_file(dir.join(format!("{feed_id}.yar.tmp")));
    Ok(())
}

/// Migrates any readable legacy plaintext `*.yar` files into encrypted `*.hcky`
/// binary packs and deletes all plaintext `*.yar` / `*.yar.tmp` files across
/// signature directories so Windows Defender never flags plaintext YARA rules.
pub fn migrate_and_purge_legacy_yara_files() {
    for base in candidate_signature_dirs() {
        let dir = base.join("yara");
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".yar.tmp") {
                let _ = fs::remove_file(&p);
                continue;
            }
            if lower.ends_with(".yar") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    let hcky_path = dir.join(format!("{stem}.hcky"));
                    if !hcky_path.is_file()
                        && let Ok(raw) = fs::read(&p)
                    {
                        let text = String::from_utf8_lossy(&raw);
                        if text.contains("rule ") && text.contains("condition:") {
                            let _ = write_yara_pack_atomic(&dir, stem, &raw);
                        }
                    }
                }
                let _ = fs::remove_file(&p);
            }
        }
    }

    // Clean up any empty orphaned `%LOCALAPPDATA%\HousecatTaskMan\signatures\engine`
    // directory when `%ProgramData%\HousecatTaskMan\signatures\engine\db` is populated.
    if let (Some(sys), Some(usr)) = (system_signatures_dir(), user_signatures_dir())
        && sys != usr
        && !list_db_files_in(&sys.join("engine").join("db")).is_empty()
        && list_db_files_in(&usr.join("engine").join("db")).is_empty()
    {
        let _ = fs::remove_dir_all(usr.join("engine"));
    }
}

fn find_yara_feed_file(feed_id: &str) -> Option<PathBuf> {
    let fname = format!("{feed_id}.hcky");
    let mut best: Option<(u64, PathBuf)> = None;
    for dir in [system_signatures_dir(), user_signatures_dir()]
        .into_iter()
        .flatten()
    {
        let p = dir.join("yara").join(&fname);
        if p.is_file() {
            let mtime = fs::metadata(&p)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            if best.as_ref().is_none_or(|(prev_m, _)| mtime > *prev_m) {
                best = Some((mtime, p));
            }
        }
    }
    best.map(|(_, p)| p)
}

#[derive(Clone)]
struct CachedYaraState {
    fingerprint: Vec<(PathBuf, u64, u64)>,
    ruleset: Arc<CompiledYaraRuleSet>,
    feeds: Vec<YaraFeedStatus>,
    builtin_count: usize,
    community_count: usize,
}

fn yara_cache() -> &'static Mutex<Option<CachedYaraState>> {
    static CACHE: OnceLock<Mutex<Option<CachedYaraState>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn all_yara_feed_specs() -> Vec<(&'static str, &'static str, &'static str)> {
    let mut specs: Vec<(&'static str, &'static str, &'static str)> = YARA_COMMUNITY_FEEDS
        .iter()
        .map(|f| (f.id, f.label, f.category))
        .collect();
    specs.push((
        YARA_FORGE_CORE_ID,
        YARA_FORGE_CORE_LABEL,
        YARA_FORGE_CORE_CATEGORY,
    ));
    specs
}

fn compute_yara_disk_fingerprint() -> Vec<(PathBuf, u64, u64)> {
    let mut fp = Vec::new();
    for (id, _, _) in all_yara_feed_specs() {
        if let Some(p) = find_yara_feed_file(id)
            && let Ok(meta) = fs::metadata(&p)
        {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            fp.push((p, meta.len(), mtime));
        }
    }
    fp
}

fn load_or_compile_yara_state() -> CachedYaraState {
    migrate_and_purge_legacy_yara_files();
    let fp = compute_yara_disk_fingerprint();
    if let Ok(guard) = yara_cache().lock()
        && let Some(cached) = guard.as_ref()
        && cached.fingerprint == fp
    {
        return cached.clone();
    }

    let builtins = builtin_yara_rules();
    let builtin_count = builtins.len();
    let mut seen_names: HashSet<String> = builtins.iter().map(|r| r.name.clone()).collect();
    let mut all_rules = builtins;
    let mut feeds = Vec::new();

    for (id, label, category) in all_yara_feed_specs() {
        let mut count = 0usize;
        let mut downloaded = false;
        if let Some(path) = find_yara_feed_file(id)
            && let Ok(pack_bytes) = fs::read(&path)
            && let Ok(text) = decode_yara_pack(id, &pack_bytes)
        {
            downloaded = true;
            let parsed = compile_yara_rules(&text);
            count = parsed.len();
            for rule in parsed {
                if seen_names.insert(rule.name.clone()) {
                    all_rules.push(rule);
                }
            }
        }
        feeds.push(YaraFeedStatus {
            id: id.to_owned(),
            label: label.to_owned(),
            category: category.to_owned(),
            rule_count: count,
            downloaded,
        });
    }

    let ruleset = Arc::new(CompiledYaraRuleSet::from_rules(all_rules));
    let community_count = ruleset.len().saturating_sub(builtin_count);
    let state = CachedYaraState {
        fingerprint: fp,
        ruleset,
        feeds,
        builtin_count,
        community_count,
    };
    if let Ok(mut guard) = yara_cache().lock() {
        *guard = Some(state.clone());
    }
    state
}

/// Returns the deduplicated, multi-pattern indexed YARA ruleset (built-in core
/// rules + 6 Signature-Base feeds + YARA-Forge Core ruleset), cached in memory
/// by on-disk file fingerprint so reloads and scans stay instantaneous.
pub fn load_yara_ruleset() -> Arc<CompiledYaraRuleSet> {
    load_or_compile_yara_state().ruleset
}

/// Built-in high-signal YARA rules (always loaded even offline), plus any
/// downloaded community & YARA-Forge Core `.yar` rules (deduplicated by name).
pub fn load_yara_rules() -> Vec<SimpleYaraRule> {
    load_yara_ruleset().rules().to_vec()
}

/// Safely extracts the `.yar` ruleset in memory from a ZIP archive (such as
/// `yara-forge-rules-core.zip`) with zero filesystem extraction, Zip-Slip
/// immunity, strict `max_uncompressed_bytes` zip-bomb protection, and CRC-32
/// verification.
pub fn extract_yar_from_zip(
    zip_bytes: &[u8],
    max_uncompressed_bytes: usize,
) -> Result<Vec<u8>, String> {
    if zip_bytes.len() < 22 {
        return Err("archive too small to be a valid ZIP".into());
    }
    let min_eocd = zip_bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    for pos in (min_eocd..=zip_bytes.len() - 22).rev() {
        if zip_bytes[pos..pos + 4] == [0x50, 0x4B, 0x05, 0x06] {
            let comment_len =
                usize::from(u16::from_le_bytes([zip_bytes[pos + 20], zip_bytes[pos + 21]]));
            if pos + 22 + comment_len == zip_bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "ZIP End of Central Directory not found".to_owned())?;
    let total_entries = usize::from(u16::from_le_bytes([
        zip_bytes[eocd + 10],
        zip_bytes[eocd + 11],
    ]));
    let cd_size = u32::from_le_bytes([
        zip_bytes[eocd + 12],
        zip_bytes[eocd + 13],
        zip_bytes[eocd + 14],
        zip_bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd + 16],
        zip_bytes[eocd + 17],
        zip_bytes[eocd + 18],
        zip_bytes[eocd + 19],
    ]) as usize;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| "ZIP Central Directory bounds invalid".to_owned())?;

    struct Candidate {
        preferred: bool,
        method: u16,
        crc32: u32,
        comp_size: usize,
        uncomp_size: usize,
        local_off: usize,
    }

    let mut chosen: Option<Candidate> = None;
    let mut cur = cd_offset;
    for _ in 0..total_entries {
        if cur + 46 > cd_end {
            return Err("truncated ZIP Central Directory entry".into());
        }
        if zip_bytes[cur..cur + 4] != [0x50, 0x4B, 0x01, 0x02] {
            return Err("invalid ZIP Central Directory signature".into());
        }
        let gp_flags = u16::from_le_bytes([zip_bytes[cur + 8], zip_bytes[cur + 9]]);
        let method = u16::from_le_bytes([zip_bytes[cur + 10], zip_bytes[cur + 11]]);
        let crc32 = u32::from_le_bytes([
            zip_bytes[cur + 16],
            zip_bytes[cur + 17],
            zip_bytes[cur + 18],
            zip_bytes[cur + 19],
        ]);
        let comp_size = u32::from_le_bytes([
            zip_bytes[cur + 20],
            zip_bytes[cur + 21],
            zip_bytes[cur + 22],
            zip_bytes[cur + 23],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            zip_bytes[cur + 24],
            zip_bytes[cur + 25],
            zip_bytes[cur + 26],
            zip_bytes[cur + 27],
        ]) as usize;
        let name_len = usize::from(u16::from_le_bytes([zip_bytes[cur + 28], zip_bytes[cur + 29]]));
        let extra_len = usize::from(u16::from_le_bytes([zip_bytes[cur + 30], zip_bytes[cur + 31]]));
        let comment_len =
            usize::from(u16::from_le_bytes([zip_bytes[cur + 32], zip_bytes[cur + 33]]));
        let local_off = u32::from_le_bytes([
            zip_bytes[cur + 42],
            zip_bytes[cur + 43],
            zip_bytes[cur + 44],
            zip_bytes[cur + 45],
        ]) as usize;

        let name_end = cur
            .checked_add(46)
            .and_then(|x| x.checked_add(name_len))
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| "ZIP entry name exceeds Central Directory".to_owned())?;
        let raw_name = String::from_utf8_lossy(&zip_bytes[cur + 46..name_end]);
        cur = name_end
            .checked_add(extra_len)
            .and_then(|x| x.checked_add(comment_len))
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| "ZIP entry metadata exceeds Central Directory".to_owned())?;

        // Ignore directory paths completely (immune to `../` Zip-Slip traversal).
        let base = raw_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim();
        let base_lo = base.to_ascii_lowercase();
        if base.is_empty() || !(base_lo.ends_with(".yar") || base_lo.ends_with(".yara")) {
            continue;
        }
        if (gp_flags & 0x01) != 0 {
            return Err("encrypted ZIP entries are not supported".into());
        }
        let preferred = base_lo == "yara-rules-core.yar";
        if chosen.as_ref().is_none_or(|prev| preferred && !prev.preferred) {
            chosen = Some(Candidate {
                preferred,
                method,
                crc32,
                comp_size,
                uncomp_size,
                local_off,
            });
        }
    }

    let cand = chosen.ok_or_else(|| "no .yar file found inside ZIP archive".to_owned())?;
    if cand.uncomp_size > max_uncompressed_bytes {
        return Err(format!(
            "uncompressed .yar size ({}) exceeds safety cap ({max_uncompressed_bytes})",
            cand.uncomp_size
        ));
    }
    if cand
        .local_off
        .checked_add(30)
        .is_none_or(|end| end > cd_offset)
    {
        return Err("ZIP Local File Header offset out of bounds".into());
    }
    if zip_bytes[cand.local_off..cand.local_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err("invalid ZIP Local File Header signature".into());
    }
    let lfh_name_len = usize::from(u16::from_le_bytes([
        zip_bytes[cand.local_off + 26],
        zip_bytes[cand.local_off + 27],
    ]));
    let lfh_extra_len = usize::from(u16::from_le_bytes([
        zip_bytes[cand.local_off + 28],
        zip_bytes[cand.local_off + 29],
    ]));
    let data_start = cand
        .local_off
        .checked_add(30)
        .and_then(|x| x.checked_add(lfh_name_len))
        .and_then(|x| x.checked_add(lfh_extra_len))
        .ok_or_else(|| "ZIP Local File Header overflow".to_owned())?;
    let data_end = data_start
        .checked_add(cand.comp_size)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| "ZIP compressed data slice out of bounds".to_owned())?;
    let compressed = &zip_bytes[data_start..data_end];

    let out = match cand.method {
        0 => {
            if compressed.len() > max_uncompressed_bytes {
                return Err("stored ZIP entry exceeds safety cap".into());
            }
            compressed.to_vec()
        }
        8 => {
            let mut decoder = flate2::read::DeflateDecoder::new(compressed)
                .take((max_uncompressed_bytes + 1) as u64);
            let mut buf = Vec::with_capacity(cand.uncomp_size.min(max_uncompressed_bytes));
            decoder
                .read_to_end(&mut buf)
                .map_err(|e| format!("ZIP deflate error: {e}"))?;
            if buf.len() > max_uncompressed_bytes {
                return Err("decompressed ZIP payload exceeded safety cap".into());
            }
            buf
        }
        other => return Err(format!("unsupported ZIP compression method {other}")),
    };

    if out.len() != cand.uncomp_size {
        return Err(format!(
            "ZIP uncompressed length mismatch ({} != {})",
            out.len(),
            cand.uncomp_size
        ));
    }
    let actual_crc = crc32fast::hash(&out);
    if actual_crc != cand.crc32 {
        return Err(format!(
            "ZIP CRC-32 mismatch ({actual_crc:#010x} != {:#010x})",
            cand.crc32
        ));
    }
    Ok(out)
}

fn newest_mtime_in(dir: &Path, exts: &[&str]) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !exts.iter().any(|want| *want == ext) {
                return None;
            }
            fs::metadata(&p)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
        })
        .max()
        .unwrap_or(0)
}

/// Inspects current signature counts and local database files without network I/O.
pub fn current_signature_status() -> SignatureStatus {
    let state = load_or_compile_yara_state();
    let yara_mtime = candidate_signature_dirs()
        .into_iter()
        .map(|d| newest_mtime_in(&d.join("yara"), &["hcky"]))
        .max()
        .unwrap_or(0);
    let engine_mtime = engine_db_dir()
        .map(|db| newest_mtime_in(&db, &["cvd", "cld", "cud"]))
        .unwrap_or(0);
    SignatureStatus {
        yara_rule_count: state.ruleset.len(),
        yara_builtin_count: state.builtin_count,
        yara_community_count: state.community_count,
        yara_feeds: state.feeds,
        yara_updated_at_unix: yara_mtime,
        engine_ready: find_engine_bin("clamscan.exe").is_some(),
        engine_db_files: list_engine_db_files(),
        engine_updated_at_unix: engine_mtime,
        last_message: String::new(),
        had_error: false,
        error_detail: None,
    }
}

/// Compiles `.yar` rule text into executable YARA rules (`wide`, `nocase`,
/// `fullword`, hex patterns, PE integer checks, and boolean conditions).
pub fn parse_yara_string_rules(source: &str) -> Vec<SimpleYaraRule> {
    compile_yara_rules(source)
}

/// Updates both YARA community rules and Housecat Security Engine definitions.
pub fn update_signatures(engine_enabled: bool) -> SignatureStatus {
    update_signatures_with_progress(engine_enabled, |_| {})
}

/// Updates YARA community rules (with HTTPS, size bounds, rule-parse sanity
/// validation, and atomic writes) and the Housecat signature database while
/// streaming live stage-by-stage progress for Housecat Security Updates.
pub fn update_signatures_with_progress(
    engine_enabled: bool,
    mut on_progress: impl FnMut(SignatureUpdateProgress),
) -> SignatureStatus {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut messages = Vec::new();
    let mut errors = Vec::new();
    let mut yara_updated = 0u64;
    let mut engine_updated = 0u64;

    let sig_base_total = YARA_COMMUNITY_FEEDS.len();
    let yara_feed_total = sig_base_total + 1; // +1 for Core multi-source bundle
    let total_steps = yara_feed_total + if engine_enabled { 2 } else { 1 };

    on_progress(SignatureUpdateProgress {
        stage: "Checking threat protection feeds…".into(),
        detail: format!("0 / {yara_feed_total} protection packages synced"),
        step: 0,
        total_steps,
        fraction: 0.04,
    });

    if let Some(dir) = signatures_dir().map(|d| d.join("yara")) {
        let _ = fs::create_dir_all(&dir);
        migrate_and_purge_legacy_yara_files();
        let mut ok_feeds = 0usize;
        let mut failed_feeds = 0usize;
        for (idx, feed) in YARA_COMMUNITY_FEEDS.iter().enumerate() {
            let step = idx + 1;
            on_progress(SignatureUpdateProgress {
                stage: format!("Downloading protection rules ({step}/{yara_feed_total})…"),
                detail: format!("Syncing {} detection package…", feed.category),
                step,
                total_steps,
                fraction: ((idx as f32 + 0.2) / total_steps as f32).clamp(0.05, 0.92),
            });
            if !feed.url.starts_with("https://") {
                failed_feeds += 1;
                continue;
            }
            match wtm_sys::http::get(feed.url, USER_AGENT) {
                Ok((200, body))
                    if !body.is_empty() && body.len() <= MAX_YARA_FEED_DOWNLOAD_BYTES =>
                {
                    let text = String::from_utf8_lossy(&body);
                    // Sanity check: never overwrite a working cached feed with an
                    // HTML error page or truncated file that compiles to 0 rules.
                    if compile_yara_rules(&text).is_empty() {
                        failed_feeds += 1;
                        continue;
                    }
                    if write_yara_pack_atomic(&dir, feed.id, &body).is_ok() {
                        ok_feeds += 1;
                    } else {
                        failed_feeds += 1;
                    }
                }
                _ => failed_feeds += 1,
            }
            on_progress(SignatureUpdateProgress {
                stage: format!("Synced protection rules ({step}/{yara_feed_total})"),
                detail: format!("Verified {} detection package", feed.category),
                step,
                total_steps,
                fraction: (step as f32 / total_steps as f32).clamp(0.08, 0.92),
            });
        }

        // Step 7: Core multi-source bundle with conditional ETag caching
        // and bounded in-memory ZIP extraction + CRC-32 verification + encrypted `.hcky` storage.
        let forge_step = sig_base_total + 1;
        let forge_target = dir.join(format!("{YARA_FORGE_CORE_ID}.hcky"));
        let forge_etag_path = dir.join(format!("{YARA_FORGE_CORE_ID}.etag"));
        let cached_etag = if forge_target.is_file() {
            fs::read_to_string(&forge_etag_path)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        on_progress(SignatureUpdateProgress {
            stage: format!("Checking core protection rules ({forge_step}/{yara_feed_total})…"),
            detail: "Checking latest multi-source threat detection bundle…".into(),
            step: forge_step,
            total_steps,
            fraction: ((sig_base_total as f32 + 0.25) / total_steps as f32).clamp(0.1, 0.92),
        });
        match wtm_sys::http::get_conditional(
            YARA_FORGE_CORE_ZIP_URL,
            cached_etag.as_deref(),
            USER_AGENT,
            MAX_YARA_FORGE_ZIP_BYTES,
        ) {
            Ok((304, _, new_etag)) if forge_target.is_file() => {
                if let Some(tag) = new_etag {
                    let _ = fs::write(&forge_etag_path, tag);
                }
                ok_feeds += 1;
                on_progress(SignatureUpdateProgress {
                    stage: format!(
                        "Core protection rules up to date ({forge_step}/{yara_feed_total})"
                    ),
                    detail: "Cached core threat bundle matches latest release".into(),
                    step: forge_step,
                    total_steps,
                    fraction: (forge_step as f32 / total_steps as f32).clamp(0.1, 0.92),
                });
            }
            Ok((200, zip_body, new_etag)) if !zip_body.is_empty() => {
                on_progress(SignatureUpdateProgress {
                    stage: format!(
                        "Updating core protection rules ({forge_step}/{yara_feed_total})…"
                    ),
                    detail: format!(
                        "Verifying & encrypting {:.1} MiB threat protection bundle…",
                        zip_body.len() as f64 / (1024.0 * 1024.0)
                    ),
                    step: forge_step,
                    total_steps,
                    fraction: ((sig_base_total as f32 + 0.7) / total_steps as f32).clamp(0.1, 0.92),
                });
                match extract_yar_from_zip(&zip_body, MAX_YARA_FORGE_UNCOMPRESSED_BYTES) {
                    Ok(yar_bytes) => {
                        let text = String::from_utf8_lossy(&yar_bytes);
                        if compile_yara_rules(&text).is_empty() {
                            failed_feeds += 1;
                        } else if write_yara_pack_atomic(&dir, YARA_FORGE_CORE_ID, &yar_bytes)
                            .is_ok()
                        {
                            if let Some(tag) = new_etag {
                                let _ = fs::write(&forge_etag_path, tag);
                            }
                            ok_feeds += 1;
                        } else {
                            failed_feeds += 1;
                        }
                    }
                    Err(_) => failed_feeds += 1,
                }
                on_progress(SignatureUpdateProgress {
                    stage: format!(
                        "Synced core protection rules ({forge_step}/{yara_feed_total})"
                    ),
                    detail: "Core threat protection bundle updated".into(),
                    step: forge_step,
                    total_steps,
                    fraction: (forge_step as f32 / total_steps as f32).clamp(0.1, 0.92),
                });
            }
            _ => failed_feeds += 1,
        }

        if ok_feeds > 0 {
            yara_updated = now;
            if failed_feeds == 0 {
                messages.push("Threat protection rules up to date".to_owned());
            } else {
                messages.push(format!(
                    "Threat protection rules partially updated ({ok_feeds}/{yara_feed_total} packages)"
                ));
                errors.push(format!(
                    "{failed_feeds} of {yara_feed_total} threat protection packages could not be downloaded."
                ));
            }
        } else {
            messages.push("Protection rule servers unreachable (using cached rules)".to_owned());
            errors.push(
                "Could not download threat protection rules. Check your internet connection or firewall."
                    .to_owned(),
            );
        }
    } else {
        errors.push("Local security definitions folder could not be accessed.".to_owned());
    }

    let scanner = find_engine_bin("clamscan.exe");
    let updater = find_engine_bin("freshclam.exe");
    if engine_enabled {
        let db_step = yara_feed_total + 1;
        let base_frac = yara_feed_total as f32 / total_steps as f32;
        let end_frac = db_step as f32 / total_steps as f32;
        on_progress(SignatureUpdateProgress {
            stage: "Updating malware definitions…".into(),
            detail: "Checking latest malware definition packages…".into(),
            step: db_step,
            total_steps,
            fraction: (base_frac + 0.03).min(0.94),
        });
        if let Some(bin) = updater {
            match ensure_engine_config() {
                Ok((conf, db_dir)) => {
                    let mut cmd = Command::new(&bin);
                    cmd.arg(format!("--config-file={}", conf.display()))
                        .arg("--stdout")
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .creation_flags(CREATE_NO_WINDOW);
                    if let Some(bin_dir) = bin.parent() {
                        cmd.current_dir(bin_dir);
                    }
                    match cmd.spawn() {
                        Ok(mut child) => {
                            let live = Arc::new(Mutex::new(FreshclamLiveState::new()));
                            let out_handle = child
                                .stdout
                                .take()
                                .map(|out| spawn_freshclam_drainer(out, Arc::clone(&live), false));
                            let err_handle = child
                                .stderr
                                .take()
                                .map(|err| spawn_freshclam_drainer(err, Arc::clone(&live), true));

                            let started_at = Instant::now();
                            let mut prev_disk_bytes = recursive_dir_bytes(&db_dir);
                            let mut ticks = 0u32;
                            let mut timed_out = false;
                            let mut exit_ok = false;

                            loop {
                                match child.try_wait() {
                                    Ok(Some(status)) => {
                                        exit_ok = status.success();
                                        break;
                                    }
                                    Ok(None) => {
                                        ticks = ticks.saturating_add(1);
                                        let disk_bytes = recursive_dir_bytes(&db_dir);
                                        let (sub_frac, live_detail, idle_secs) = {
                                            let mut st = live
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            if disk_bytes != prev_disk_bytes {
                                                prev_disk_bytes = disk_bytes;
                                                st.last_activity = Instant::now();
                                            }
                                            (
                                                st.sub_fraction,
                                                st.detail.clone(),
                                                st.last_activity.elapsed().as_secs(),
                                            )
                                        };

                                        if idle_secs > 120
                                            || started_at.elapsed() > Duration::from_secs(600)
                                        {
                                            timed_out = true;
                                            let _ = child.kill();
                                            let _ = child.wait();
                                            break;
                                        }

                                        let frac = if let Some(sf) = sub_frac {
                                            base_frac + (end_frac - base_frac) * 0.96 * sf
                                        } else {
                                            let creep =
                                                1.0 - (-f64::from(ticks) * 0.04).exp() as f32;
                                            base_frac + (end_frac - base_frac) * 0.85 * creep
                                        };
                                        let total_mb = disk_bytes as f64 / (1024.0 * 1024.0);
                                        let detail = if !live_detail.is_empty() {
                                            live_detail
                                        } else if total_mb > 0.1 {
                                            format!(
                                                "Syncing malware definitions ({total_mb:.1} MiB on disk)…"
                                            )
                                        } else {
                                            "Downloading malware definition packages…".into()
                                        };
                                        on_progress(SignatureUpdateProgress {
                                            stage: "Updating malware definitions…".into(),
                                            detail,
                                            step: db_step,
                                            total_steps,
                                            fraction: frac.clamp(base_frac, 0.96),
                                        });
                                        std::thread::sleep(Duration::from_millis(120));
                                    }
                                    Err(e) => {
                                        let msg = format!("Malware definition updater error: {e}");
                                        messages.push(msg.clone());
                                        errors.push(msg);
                                        break;
                                    }
                                }
                            }

                            if let Some(h) = out_handle {
                                let _ = h.join();
                            }
                            if let Some(h) = err_handle {
                                let _ = h.join();
                            }

                            if timed_out {
                                messages.push(
                                    "Malware definition server timed out (using cached definitions)"
                                        .to_owned(),
                                );
                                errors.push(
                                    "Malware definition download timed out before completing."
                                        .to_owned(),
                                );
                            } else if exit_ok {
                                engine_updated = now;
                                reload_resident_daemon();
                                messages.push("Malware definitions up to date".to_owned());
                            } else {
                                let st = live
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let snippet = st
                                    .error_lines
                                    .last()
                                    .or_else(|| st.summary_lines.last())
                                    .map(String::as_str)
                                    .unwrap_or("updater exited with an error");
                                messages.push(format!("Malware definitions: {snippet}"));
                                errors.push(format!(
                                    "Malware definition update failed ({snippet})."
                                ));
                            }
                        }
                        Err(e) => {
                            let msg = format!("Malware definition updater error: {e}");
                            messages.push(msg.clone());
                            errors.push(msg);
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("Security updater configuration error: {e}");
                    messages.push(msg.clone());
                    errors.push(msg);
                }
            }
        } else {
            messages.push("Deep scanner updater component not found in installation.".to_owned());
            errors.push(
                "Deep scanner updater binary was not found in this installation.".to_owned(),
            );
        }
    }

    on_progress(SignatureUpdateProgress {
        stage: "Activating security updates…".into(),
        detail: "Reloading real-time threat protection…".into(),
        step: total_steps,
        total_steps,
        fraction: 0.97,
    });

    let compiled_state = load_or_compile_yara_state();
    let yara_mtime = if yara_updated > 0 {
        yara_updated
    } else {
        [system_signatures_dir(), user_signatures_dir()]
            .into_iter()
            .flatten()
            .map(|d| newest_mtime_in(&d.join("yara"), &["hcky"]))
            .max()
            .unwrap_or(0)
    };
    let engine_mtime = if engine_updated > 0 {
        engine_updated
    } else {
        engine_db_dir()
            .map(|db| newest_mtime_in(&db, &["cvd", "cld", "cud"]))
            .unwrap_or(0)
    };
    on_progress(SignatureUpdateProgress {
        stage: "Complete".into(),
        detail: String::new(),
        step: total_steps,
        total_steps,
        fraction: 1.0,
    });
    let had_error = !errors.is_empty();
    let error_detail = had_error.then(|| errors.join(" "));
    SignatureStatus {
        yara_rule_count: compiled_state.ruleset.len(),
        yara_builtin_count: compiled_state.builtin_count,
        yara_community_count: compiled_state.community_count,
        yara_feeds: compiled_state.feeds,
        yara_updated_at_unix: yara_mtime,
        engine_ready: scanner.is_some(),
        engine_db_files: list_engine_db_files(),
        engine_updated_at_unix: engine_mtime,
        last_message: messages.join(" · "),
        had_error,
        error_detail,
    }
}

struct FreshclamLiveState {
    current_db: String,
    completed_dbs: usize,
    detail: String,
    sub_fraction: Option<f32>,
    last_activity: Instant,
    summary_lines: Vec<String>,
    error_lines: Vec<String>,
}

impl FreshclamLiveState {
    fn new() -> Self {
        Self {
            current_db: String::new(),
            completed_dbs: 0,
            detail: String::new(),
            sub_fraction: None,
            last_activity: Instant::now(),
            summary_lines: Vec::with_capacity(16),
            error_lines: Vec::with_capacity(8),
        }
    }

    fn ingest_line(&mut self, raw: &str, is_stderr: bool) {
        let line = raw.trim();
        if line.is_empty() {
            return;
        }
        self.last_activity = Instant::now();

        // Parse `\r`-delimited `Time: 1.8s, ETA: 0m 11s [====>   ] 9.14MiB/22.36MiB` frames
        // in place without storing millions of bytes of progress bars in memory.
        if line.starts_with("Time:")
            && let Some(bracket_end) = line.rfind(']')
        {
            let tail = line[bracket_end + 1..].trim();
            if let Some((done_s, total_s)) = tail.split_once('/') {
                let done_s = done_s.trim();
                let total_s = total_s.trim();
                if let (Some(done_b), Some(total_b)) = (
                    parse_freshclam_unit_bytes(done_s),
                    parse_freshclam_unit_bytes(total_s),
                ) && total_b > 0.0
                {
                    let file_frac = (done_b / total_b).clamp(0.0, 1.0) as f32;
                    let overall = ((self.completed_dbs.min(2) as f32) + file_frac) / 3.0;
                    self.sub_fraction = Some(overall.clamp(0.02, 0.98));
                    self.detail = if self.current_db.is_empty() {
                        format!("Downloading malware definitions ({done_s} / {total_s})…")
                    } else {
                        format!("Downloading {} ({done_s} / {total_s})…", self.current_db)
                    };
                    return;
                }
            }
            return;
        }

        let lower = line.to_ascii_lowercase();
        if lower.contains("daily database available")
            || lower.contains("daily incremental")
            || (lower.contains("retrieving") && lower.contains("daily"))
        {
            self.current_db = "daily definitions".into();
            self.detail = "Downloading daily malware definitions…".into();
        } else if lower.contains("main database available")
            || lower.contains("main incremental")
            || (lower.contains("retrieving") && lower.contains("main"))
        {
            self.current_db = "core definitions".into();
            self.detail = "Downloading core malware definitions…".into();
        } else if lower.contains("bytecode database available")
            || lower.contains("bytecode incremental")
            || (lower.contains("retrieving") && lower.contains("bytecode"))
        {
            self.current_db = "heuristic definitions".into();
            self.detail = "Downloading heuristic malware definitions…".into();
        } else if lower.contains("testing database") {
            let label = if self.current_db.is_empty() {
                "downloaded"
            } else {
                self.current_db.as_str()
            };
            self.detail = format!("Verifying {label} package…");
        } else if lower.contains("daily.cvd updated")
            || lower.contains("daily.cld updated")
            || lower.contains("daily.cvd database is up-to-date")
            || lower.contains("daily.cld database is up-to-date")
        {
            self.completed_dbs = self.completed_dbs.max(1);
            self.sub_fraction = Some((self.completed_dbs as f32 / 3.0).clamp(0.33, 0.99));
            self.detail = "Daily definitions verified — checking core definitions…".into();
        } else if lower.contains("main.cvd updated")
            || lower.contains("main.cld updated")
            || lower.contains("main.cvd database is up-to-date")
            || lower.contains("main.cld database is up-to-date")
        {
            self.completed_dbs = self.completed_dbs.max(2);
            self.sub_fraction = Some((self.completed_dbs as f32 / 3.0).clamp(0.66, 0.99));
            self.detail = "Core definitions verified — checking heuristic definitions…".into();
        } else if lower.contains("bytecode.cvd updated")
            || lower.contains("bytecode.cld updated")
            || lower.contains("bytecode.cvd database is up-to-date")
            || lower.contains("bytecode.cld database is up-to-date")
        {
            self.completed_dbs = 3;
            self.sub_fraction = Some(0.99);
            self.detail = "All malware definition packages verified.".into();
        }

        if is_stderr || lower.starts_with("error:") || lower.starts_with("warning:") {
            if self.error_lines.len() >= 32 {
                self.error_lines.remove(0);
            }
            self.error_lines.push(line.to_owned());
        } else {
            if self.summary_lines.len() >= 32 {
                self.summary_lines.remove(0);
            }
            self.summary_lines.push(line.to_owned());
        }
    }
}

fn parse_freshclam_unit_bytes(token: &str) -> Option<f64> {
    let t = token.trim();
    for (suffix, mult) in [
        ("GiB", 1024.0 * 1024.0 * 1024.0),
        ("MiB", 1024.0 * 1024.0),
        ("KiB", 1024.0),
        ("GB", 1_000_000_000.0),
        ("MB", 1_000_000.0),
        ("KB", 1_000.0),
        ("B", 1.0),
    ] {
        if let Some(num) = t.strip_suffix(suffix) {
            let val: f64 = num.trim().parse().ok()?;
            if val.is_finite() && val >= 0.0 {
                return Some(val * mult);
            }
        }
    }
    None
}

fn drain_freshclam_stream(
    mut reader: impl Read,
    shared: &Arc<Mutex<FreshclamLiveState>>,
    is_stderr: bool,
) {
    let mut buf = [0u8; 4096];
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                for &b in &buf[..n] {
                    if b == b'\r' || b == b'\n' {
                        if !line_buf.is_empty() {
                            let s = String::from_utf8_lossy(&line_buf);
                            if let Ok(mut guard) = shared.lock() {
                                guard.ingest_line(&s, is_stderr);
                            }
                            line_buf.clear();
                        }
                    } else if line_buf.len() < 8192 {
                        line_buf.push(b);
                    }
                }
            }
        }
    }
    if !line_buf.is_empty() {
        let s = String::from_utf8_lossy(&line_buf);
        if let Ok(mut guard) = shared.lock() {
            guard.ingest_line(&s, is_stderr);
        }
    }
}

fn spawn_freshclam_drainer(
    reader: impl Read + Send + 'static,
    shared: Arc<Mutex<FreshclamLiveState>>,
    is_stderr: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name(if is_stderr {
            "freshclam-stderr".into()
        } else {
            "freshclam-stdout".into()
        })
        .spawn(move || drain_freshclam_stream(reader, &shared, is_stderr))
        .expect("spawn freshclam pipe drainer")
}

/// Counts bytes inside `db` including `freshclam`'s active `tmp.*` staging
/// subdirectories so partial download progress is visible on disk immediately.
fn recursive_dir_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::metadata(&p) {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir()
                && let Ok(sub) = fs::read_dir(&p)
            {
                for sub_entry in sub.flatten() {
                    if let Ok(sm) = fs::metadata(sub_entry.path())
                        && sm.is_file()
                    {
                        total = total.saturating_add(sm.len());
                    }
                }
            }
        }
    }
    total
}

/// Scans a file or directory using YARA-X rules and (when enabled) the bundled
/// Housecat Security Engine signature database.
pub fn scan_path(target: &Path, yara_enabled: bool, engine_enabled: bool) -> AvScanReport {
    let cancel = AtomicBool::new(false);
    scan_path_with_progress(target, yara_enabled, engine_enabled, &cancel, |_| {})
}

/// Cancellable scan with live per-file progress callbacks. Uses the verified
/// resident fast-scan daemon when running, or falls back to `clamscan.exe`.
pub fn scan_path_with_progress(
    target: &Path,
    yara_enabled: bool,
    engine_enabled: bool,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(ScanProgress),
) -> AvScanReport {
    let mut report = AvScanReport::default();
    if !target.exists() {
        report
            .notes
            .push(format!("Target does not exist: {}", target.display()));
        return report;
    }

    on_progress(ScanProgress {
        stage: "Discovering files…".into(),
        current_file: target.to_string_lossy().into_owned(),
        files_scanned: 0,
        total_files: 0,
        detections_so_far: 0,
    });

    let mut files = Vec::new();
    collect_files_cancellable(target, &mut files, 2000, cancel);
    if cancel.load(Ordering::Relaxed) {
        report.cancelled = true;
        report.notes.push("Scan cancelled by user.".into());
        return report;
    }

    let total_files = files.len();
    let use_daemon = engine_enabled && daemon_ping();
    let ruleset = if yara_enabled {
        let rs = load_yara_ruleset();
        report.yara_rules_loaded = rs.len();
        Some(rs)
    } else {
        None
    };

    if use_daemon {
        report.engine_used = true;
    }

    for (idx, file) in files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            report.notes.push("Scan cancelled by user.".into());
            return report;
        }
        on_progress(ScanProgress {
            stage: if use_daemon && yara_enabled {
                "Scanning with Pattern Shield & Housecat Security Engine…".into()
            } else if yara_enabled {
                "Scanning with Pattern Shield…".into()
            } else {
                "Scanning with Housecat Security Engine…".into()
            },
            current_file: file.to_string_lossy().into_owned(),
            files_scanned: idx,
            total_files,
            detections_so_far: report.detections.len(),
        });

        let Ok(meta) = fs::metadata(file) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        report.files_scanned += 1;

        if let Some(rs) = &ruleset
            && meta.len() <= MAX_YARA_FILE_BYTES
            && !is_trusted_microsoft_signed(file)
            && let Ok(bytes) = fs::read(file)
        {
            for rule in rs.matching_rules(&bytes) {
                report.detections.push(AvDetection {
                    engine: "Pattern Shield".into(),
                    rule: rule.name.clone(),
                    path: file.to_string_lossy().into_owned(),
                    detail: "Matched threat protection rule".into(),
                });
            }
        }

        if use_daemon && let Some(det) = scan_file_via_daemon(file) {
            report.detections.push(det);
        }
    }

    if engine_enabled && !use_daemon {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            report.notes.push("Scan cancelled by user.".into());
            return report;
        }
        if let Some(scanner) = find_engine_bin("clamscan.exe") {
            let db_dir = engine_db_dir();
            let has_db = !list_engine_db_files().is_empty();
            if !has_db {
                report.notes.push(
                    "Housecat Security Engine signature database is not downloaded yet; open Security updates to download definitions."
                        .into(),
                );
            } else if let Some(db) = db_dir {
                report.engine_used = true;
                on_progress(ScanProgress {
                    stage: "Deep scanning with Housecat Security Engine…".into(),
                    current_file: target.to_string_lossy().into_owned(),
                    files_scanned: report.files_scanned,
                    total_files,
                    detections_so_far: report.detections.len(),
                });
                let mut cmd = Command::new(&scanner);
                cmd.arg(format!("--database={}", db.display()))
                    .args(["--no-summary", "--infected", "--recursive"])
                    .arg(target)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .creation_flags(CREATE_NO_WINDOW);
                if let Some(bin_dir) = scanner.parent() {
                    cmd.current_dir(bin_dir);
                }
                match cmd.spawn() {
                    Ok(mut child) => loop {
                        if cancel.load(Ordering::Relaxed) {
                            let _ = child.kill();
                            let _ = child.wait();
                            report.cancelled = true;
                            report.notes.push("Scan cancelled by user.".into());
                            return report;
                        }
                        match child.try_wait() {
                            Ok(Some(_)) => {
                                if let Ok(out) = child.wait_with_output() {
                                    let stdout = String::from_utf8_lossy(&out.stdout);
                                    for line in stdout.lines() {
                                        if let Some((path_part, sig)) = line.rsplit_once(": ")
                                            && let Some(rule) = sig.strip_suffix(" FOUND")
                                        {
                                            report.detections.push(AvDetection {
                                                engine: "Housecat Security Engine".into(),
                                                rule: rule.trim().to_owned(),
                                                path: path_part.trim().to_owned(),
                                                detail:
                                                    "Detected by Housecat Security Engine signatures"
                                                        .into(),
                                            });
                                        }
                                    }
                                }
                                break;
                            }
                            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                            Err(e) => {
                                report
                                    .notes
                                    .push(format!("Housecat Security Engine scan error: {e}"));
                                break;
                            }
                        }
                    },
                    Err(e) => report
                        .notes
                        .push(format!("Housecat Security Engine scan error: {e}")),
                }
            }
        } else {
            report.notes.push(
                "Housecat Security Engine runtime not found; scanned with Pattern Shield.".into(),
            );
        }
    }

    report
}

fn collect_files_cancellable(
    path: &Path,
    out: &mut Vec<PathBuf>,
    max_files: usize,
    cancel: &AtomicBool,
) {
    if out.len() >= max_files || cancel.load(Ordering::Relaxed) {
        return;
    }
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if out.len() >= max_files || cancel.load(Ordering::Relaxed) {
                break;
            }
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            } else if p.is_dir() {
                collect_files_cancellable(&p, out, max_files, cancel);
            }
        }
    }
}

/// Fast single-file YARA scan using the multi-pattern indexed ruleset
/// (scans 5,000+ YARA-Forge Core + Signature-Base rules in a single pass).
pub fn scan_single_file_yara_set(
    path: &Path,
    ruleset: &CompiledYaraRuleSet,
) -> Option<AvDetection> {
    if ruleset.is_empty() {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_YARA_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let rule = ruleset.first_match(&bytes)?;
    Some(AvDetection {
        engine: "Pattern Shield".into(),
        rule: rule.name.clone(),
        path: path.to_string_lossy().into_owned(),
        detail: "Matched real-time threat protection rule".into(),
    })
}

/// Single-file YARA scan over a raw rule slice.
pub fn scan_single_file_yara(path: &Path, rules: &[SimpleYaraRule]) -> Option<AvDetection> {
    if rules.is_empty() {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_YARA_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    for rule in rules {
        if rule.matches(&bytes) {
            return Some(AvDetection {
                engine: "Pattern Shield".into(),
                rule: rule.name.clone(),
                path: path.to_string_lossy().into_owned(),
                detail: "Matched real-time threat protection rule".into(),
            });
        }
    }
    None
}

/// Live status of the resident Housecat Security Engine fast-scan daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DaemonStatus {
    Running,
    Starting,
    #[default]
    Stopped,
    LowMemoryMode,
    NoSignatures,
    MissingRuntime,
    /// Another process bound `127.0.0.1:3310` instead of our verified `clamd.exe`.
    ImpostorBlocked,
}

impl DaemonStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Resident engine active (verified)",
            Self::Starting => "Loading definitions into memory...",
            Self::Stopped => "Stopped",
            Self::LowMemoryMode => "Low-Memory Mode (lightweight real-time)",
            Self::NoSignatures => "Waiting for definition download",
            Self::MissingRuntime => "Engine runtime not found",
            Self::ImpostorBlocked => "Port 3310 occupied by untrusted process (impostor blocked)",
        }
    }
}

/// Generates a self-contained loopback-only resident daemon config.
pub fn ensure_daemon_config() -> Result<(PathBuf, PathBuf), String> {
    let db = engine_db_dir().ok_or_else(|| "Signature directory unavailable".to_owned())?;
    let base = db
        .parent()
        .ok_or_else(|| "Invalid engine db path".to_owned())?
        .to_path_buf();
    fs::create_dir_all(&db).map_err(|e| format!("cannot create signature db dir: {e}"))?;
    let conf = base.join("daemon.conf");
    let db_str = db.to_string_lossy();
    let contents = format!(
        "DatabaseDirectory {db_str}\n\
         TCPSocket {RESIDENT_ENGINE_PORT}\n\
         TCPAddr 127.0.0.1\n\
         MaxThreads 4\n\
         SelfCheck 3600\n\
         ScanPE yes\n\
         ScanELF yes\n\
         ScanOLE2 yes\n\
         ScanPDF yes\n\
         ScanArchive yes\n\
         MaxFileSize 64M\n\
         MaxScanSize 128M\n"
    );
    let tmp = conf.with_extension("conf.tmp");
    fs::write(&tmp, contents)
        .and_then(|()| fs::rename(&tmp, &conf))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot write engine daemon config: {e}")
        })?;
    Ok((conf, db))
}

fn daemon_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], RESIDENT_ENGINE_PORT))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerVerification {
    Verified(u32),
    NotListening,
    Impostor(u32),
}

/// Verifies via Windows IP Helper (`GetExtendedTcpTable`) that the TCP listener
/// on `127.0.0.1:3310` belongs to our trusted `clamd.exe` binary.
///
/// Defeats local port-squatting attacks where an unprivileged process pre-binds
/// port `3310` and replies `PONG` / `OK` to blind real-time scanning.
pub fn verify_resident_daemon_owner() -> ListenerVerification {
    let Ok(conns) = connections() else {
        return ListenerVerification::NotListening;
    };
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let unspec = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let Some(listener) = conns.iter().find(|c| {
        c.protocol == Protocol::Tcp
            && c.state == Some(TcpState::Listen)
            && c.local.port() == RESIDENT_ENGINE_PORT
            && (c.local.ip() == loopback || c.local.ip() == unspec)
    }) else {
        return ListenerVerification::NotListening;
    };
    let pid = listener.pid;
    if pid <= 4 {
        return ListenerVerification::Impostor(pid);
    }
    let Some(expected_exe) = find_engine_bin("clamd.exe") else {
        return ListenerVerification::Impostor(pid);
    };
    let Ok(handle) = ProcessHandle::open(pid, Access::QUERY) else {
        return ListenerVerification::Impostor(pid);
    };
    let Ok(actual_img) = handle.image_path() else {
        return ListenerVerification::Impostor(pid);
    };
    let expected_canon =
        fs::canonicalize(&expected_exe).unwrap_or(expected_exe);
    let actual_canon =
        fs::canonicalize(Path::new(&actual_img)).unwrap_or_else(|_| PathBuf::from(&actual_img));
    if expected_canon
        .to_string_lossy()
        .eq_ignore_ascii_case(&actual_canon.to_string_lossy())
    {
        ListenerVerification::Verified(pid)
    } else {
        ListenerVerification::Impostor(pid)
    }
}

fn send_daemon_command(cmd: &[u8], timeout: Duration) -> Option<String> {
    if !matches!(
        verify_resident_daemon_owner(),
        ListenerVerification::Verified(_)
    ) {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&daemon_addr(), Duration::from_millis(250)).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    stream.write_all(cmd).ok()?;
    let mut buf = Vec::with_capacity(256);
    let _ = stream.read_to_end(&mut buf);
    let s = String::from_utf8_lossy(&buf)
        .trim_end_matches('\0')
        .trim()
        .to_owned();
    Some(s)
}

/// Returns true ONLY if the listener on `127.0.0.1:3310` is verified to be our
/// trusted `clamd.exe` binary AND responds `PONG` to `zPING\0`.
pub fn daemon_ping() -> bool {
    send_daemon_command(b"zPING\0", Duration::from_millis(300))
        .is_some_and(|r| r.eq_ignore_ascii_case("PONG"))
}

/// Starts the resident fast-scan daemon in the background if signatures exist,
/// no third-party AV is active (unless explicitly overridden), no impostor holds
/// port 3310, and it is not already running.
pub fn start_resident_daemon() -> Result<DaemonStatus, String> {
    start_resident_daemon_with_override(false)
}

/// Starts `clamd.exe` while enforcing third-party AV coexistence: whenever any
/// non-Defender AV (e.g. Bitdefender, Kaspersky, ESET, Norton) is running and
/// `user_override` is false, `clamd.exe` is never spawned (and any lingering
/// instance is shut down).
pub fn start_resident_daemon_with_override(user_override: bool) -> Result<DaemonStatus, String> {
    if !user_override && crate::av_coexistence::detect_running().has_third_party_av() {
        if daemon_ping() {
            stop_resident_daemon();
        }
        return Ok(DaemonStatus::LowMemoryMode);
    }
    match verify_resident_daemon_owner() {
        ListenerVerification::Verified(_) if daemon_ping() => {
            return Ok(DaemonStatus::Running);
        }
        ListenerVerification::Impostor(_) => {
            return Ok(DaemonStatus::ImpostorBlocked);
        }
        _ => {}
    }
    let Some(daemon_exe) = find_engine_bin("clamd.exe") else {
        return Ok(DaemonStatus::MissingRuntime);
    };
    if list_engine_db_files().is_empty() {
        return Ok(DaemonStatus::NoSignatures);
    }
    let (conf, _) = ensure_daemon_config()?;
    Command::new(daemon_exe)
        .arg(format!("--config-file={}", conf.display()))
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("failed to launch resident engine: {e}"))?;
    Ok(DaemonStatus::Starting)
}

/// Gracefully shuts down the verified resident fast-scan daemon.
pub fn stop_resident_daemon() {
    let _ = send_daemon_command(b"zSHUTDOWN\0", Duration::from_millis(500));
}

/// Hot-reloads signatures in the verified resident fast-scan daemon without downtime.
pub fn reload_resident_daemon() {
    let _ = send_daemon_command(b"zRELOAD\0", Duration::from_millis(1000));
}

/// Scans a single file through the verified resident fast-scan daemon using
/// the `zSCAN <path>\0` loopback protocol.
pub fn scan_file_via_daemon(path: &Path) -> Option<AvDetection> {
    let cmd = format!("zSCAN {}\0", path.display());
    let reply = send_daemon_command(cmd.as_bytes(), Duration::from_secs(10))?;
    if let Some(rest) = reply.strip_suffix(" FOUND") {
        let threat = rest
            .rsplit_once(": ")
            .map(|(_, t)| t.trim())
            .unwrap_or("Malware.Generic");
        return Some(AvDetection {
            engine: "Housecat Security Engine".into(),
            rule: threat.to_owned(),
            path: path.to_string_lossy().into_owned(),
            detail: "Detected by Housecat Security Engine real-time shield".into(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yara_parser_and_eicar_detection_work() {
        let yar = r#"
rule Demo_Suspicious_Script {
    strings:
        $a = "TaskCat-Custom-Yara-UnitTest-Marker-301" ascii wide nocase
    condition:
        $a
}
"#;
        let parsed = parse_yara_string_rules(yar);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "Demo_Suspicious_Script");

        let eicar_bytes = unmask_bytes(MASKED_EICAR);
        let mimi_bytes = unmask_bytes(MASKED_MIMI);
        let builtins = builtin_yara_rules();
        assert!(
            builtins
                .iter()
                .any(|r| r.name == "EICAR_Test_File" && r.matches(&eicar_bytes)),
            "built-in EICAR rule must match EICAR bytes in memory"
        );
        assert!(
            builtins
                .iter()
                .any(|r| r.name == "Mimikatz_Sekurlsa_Strings" && r.matches(&mimi_bytes)),
            "built-in Mimikatz rule must match indicator bytes in memory"
        );

        // Exercise on-disk `scan_single_file_yara` with a benign custom unit-test
        // marker so active host AV / Real-Time Shields never quarantine the fixture.
        let dir = std::env::temp_dir().join(format!("hck-av-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let sample = dir.join("sample.txt");
        fs::write(&sample, b"header TaskCat-Custom-Yara-UnitTest-Marker-301 footer").unwrap();
        let hit = scan_single_file_yara(&sample, &parsed).expect("custom YARA rule must match file");
        assert_eq!(hit.rule, "Demo_Suspicious_Script");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensures_self_contained_engine_config() {
        let (conf, db) = ensure_engine_config().unwrap();
        assert!(conf.is_file());
        assert!(db.is_dir());
        let text = fs::read_to_string(&conf).unwrap();
        assert!(text.contains("DatabaseDirectory"));
        assert!(text.contains("DatabaseMirror database.clamav.net"));
        assert!(!text.contains("Example"));
    }

    #[test]
    fn encrypted_hcky_pack_round_trips_contains_no_plaintext_and_rejects_tampering() {
        let src = r#"
rule Synthetic_Packed_Rule {
    strings:
        $s1 = "UNIQUE_PLAINTEXT_SENTINEL_ALPHA_9941" ascii
        $s2 = "SECONDARY_SENTINEL_OMEGA_7712" wide nocase
    condition:
        $s1 or $s2
}
"#;
        let packed = encode_yara_pack("yara_forge_core", src.as_bytes()).unwrap();
        assert!(packed.starts_with(HCKY_MAGIC));

        // Encrypted `.hcky` bytes on disk must contain ZERO plaintext rule/indicator strings!
        let packed_lossy = String::from_utf8_lossy(&packed);
        assert!(!packed_lossy.contains("Synthetic_Packed_Rule"));
        assert!(!packed_lossy.contains("UNIQUE_PLAINTEXT_SENTINEL_ALPHA_9941"));
        assert!(!packed_lossy.contains("SECONDARY_SENTINEL_OMEGA_7712"));

        // Authentic decode succeeds and compiles identically.
        let decoded = decode_yara_pack("yara_forge_core", &packed).unwrap();
        assert_eq!(decoded, src);
        assert_eq!(compile_yara_rules(&decoded).len(), 1);

        // Wrong feed_id AAD or flipped byte fails AES-256-GCM authentication!
        assert!(decode_yara_pack("gen_loaders", &packed).is_err());
        let mut tampered = packed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(decode_yara_pack("yara_forge_core", &tampered).is_err());
    }

    #[test]
    fn extract_yar_from_zip_verifies_crc_ignores_traversal_and_blocks_zip_bombs() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;

        fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut zip = Vec::new();
            let mut cd = Vec::new();
            for &(name, data) in entries {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                let comp = enc.finish().unwrap();
                let crc = crc32fast::hash(data);
                let lfh_off = zip.len() as u32;
                let nb = name.as_bytes();

                // Local File Header (30 bytes)
                zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
                zip.extend_from_slice(&20u16.to_le_bytes());
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(&8u16.to_le_bytes()); // Deflate
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(&crc.to_le_bytes());
                zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
                zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
                zip.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(nb);
                zip.extend_from_slice(&comp);

                // Central Directory Header (46 bytes)
                cd.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&8u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&crc.to_le_bytes());
                cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&lfh_off.to_le_bytes());
                cd.extend_from_slice(nb);
            }
            let cd_off = zip.len() as u32;
            let cd_len = cd.len() as u32;
            zip.extend_from_slice(&cd);

            // End of Central Directory (22 bytes)
            zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            zip.extend_from_slice(&cd_len.to_le_bytes());
            zip.extend_from_slice(&cd_off.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip
        }

        let core_yar = br#"
rule YARA_Forge_Core_Sample {
    strings:
        $a = "YaraForgeCoreZipVerifiedIndicator" ascii wide
    condition:
        $a
}
"#;
        let archive = build_zip(&[
            ("../../README.md", b"ignored non-yar"),
            ("packages/core/yara-rules-core.yar", core_yar),
        ]);
        let extracted = extract_yar_from_zip(&archive, 64 * 1024).unwrap();
        assert_eq!(extracted, core_yar);
        let compiled = compile_yara_rules(&String::from_utf8_lossy(&extracted));
        assert_eq!(compiled.len(), 1);
        assert_eq!(compiled[0].name, "YARA_Forge_Core_Sample");

        // Enforce uncompressed byte cap (anti-zip-bomb)
        let err = extract_yar_from_zip(&archive, 16).unwrap_err();
        assert!(err.contains("exceeds safety cap"), "{err}");

        // Enforce CRC-32 integrity check
        let mut corrupted = archive;
        let mid = corrupted.len() / 2;
        corrupted[mid] ^= 0xFF;
        assert!(extract_yar_from_zip(&corrupted, 64 * 1024).is_err());
    }

    #[test]
    fn freshclam_progress_parser_and_pipe_drainer_handle_megabyte_cr_streams_without_deadlock() {
        let shared = Arc::new(Mutex::new(FreshclamLiveState::new()));
        let mut stream = Vec::with_capacity(512 * 1024);
        stream.extend_from_slice(
            b"ClamAV update process started\ndaily database available for download (remote version: 28224)\n",
        );
        // Simulate >4,000 `\r`-delimited progress lines (>320 KiB, 80x larger than
        // Windows's 4 KiB pipe buffer) followed by database verification and main.cvd.
        for i in 1..=4000u32 {
            let mib = (f64::from(i) / 4000.0) * 22.36;
            let frame = format!("Time: 1.2s, ETA: 0m 10s [=====>    ] {mib:.2}MiB/22.36MiB\r");
            stream.extend_from_slice(frame.as_bytes());
        }
        stream.extend_from_slice(
            b"\nTesting database: 'C:\\db\\tmp\\daily.cvd' ...\ndaily.cvd updated (version: 28224)\n",
        );
        stream.extend_from_slice(
            b"main database available for download (remote version: 63)\nTime: 2.0s, ETA: 0m 08s [===>  ] 42.50MiB/85.00MiB\r",
        );

        let handle = spawn_freshclam_drainer(std::io::Cursor::new(stream), Arc::clone(&shared), false);
        handle.join().unwrap();

        let st = shared.lock().unwrap();
        assert_eq!(st.current_db, "core definitions");
        assert_eq!(st.completed_dbs, 1);
        assert_eq!(
            st.detail,
            "Downloading core definitions (42.50MiB / 85.00MiB)…"
        );
        let sf = st.sub_fraction.expect("sub_fraction parsed");
        assert!((sf - 0.50).abs() < 0.02, "expected ~0.50, got {sf}");
        assert!(
            st.summary_lines.len() <= 32,
            "summary buffer stays strictly bounded"
        );
    }
}
