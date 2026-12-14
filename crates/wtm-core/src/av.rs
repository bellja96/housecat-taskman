//! Housecat Security Engine:
//! - Built-in YARA-X-compatible signature scanner
//! - Bundled Housecat Security Engine antivirus scanner & automatic config/DB management
//! - Hourly & on-demand signature updater

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));
const MAX_YARA_FILE_BYTES: u64 = 32 * 1024 * 1024;
pub const RESIDENT_ENGINE_PORT: u16 = 3310;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvDetection {
    pub engine: String,
    pub rule: String,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AvScanReport {
    pub files_scanned: usize,
    pub detections: Vec<AvDetection>,
    pub yara_rules_loaded: usize,
    pub engine_used: bool,
    pub cancelled: bool,
    pub notes: Vec<String>,
}

/// Live progress update emitted during an on-demand anti-virus scan.
#[derive(Debug, Clone, Default)]
pub struct ScanProgress {
    pub stage: String,
    pub current_file: String,
    pub files_scanned: usize,
    pub total_files: usize,
    pub detections_so_far: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DbFileInfo {
    pub name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct YaraFeedStatus {
    pub id: String,
    pub label: String,
    pub category: String,
    pub rule_count: usize,
    pub downloaded: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone)]
pub struct SimpleYaraRule {
    pub name: String,
    pub needles: Vec<Vec<u8>>,
    pub min_matches: usize,
}

impl SimpleYaraRule {
    pub fn matches(&self, bytes: &[u8]) -> bool {
        if self.needles.is_empty() {
            return false;
        }
        let needed = self.min_matches.max(1).min(self.needles.len());
        let mut hits = 0usize;
        for needle in &self.needles {
            if contains_bytes(bytes, needle) {
                hits += 1;
                if hits >= needed {
                    return true;
                }
            }
        }
        false
    }
}

pub fn signatures_dir() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    Some(
        PathBuf::from(local)
            .join("HousecatTaskMan")
            .join("signatures"),
    )
}

pub fn engine_db_dir() -> Option<PathBuf> {
    Some(signatures_dir()?.join("engine").join("db"))
}

/// Ensures a valid, self-contained updater config and database directory exist
/// under `%LOCALAPPDATA%\HousecatTaskMan\signatures\engine\` so signature
/// updates work without administrator rights or manual `.conf` editing.
pub fn ensure_engine_config() -> Result<(PathBuf, PathBuf), String> {
    let base = signatures_dir()
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?
        .join("engine");
    let db = base.join("db");
    fs::create_dir_all(&db).map_err(|e| format!("cannot create signature db dir: {e}"))?;
    let conf = base.join("updater.conf");
    let db_str = db.to_string_lossy();
    let contents = format!(
        "DatabaseDirectory {db_str}\nDatabaseMirror database.clamav.net\nCompressLocalDatabase yes\n"
    );
    fs::write(&conf, contents).map_err(|e| format!("cannot write engine updater config: {e}"))?;
    Ok((conf, db))
}

/// Discovers the bundled Housecat Security Engine binaries (`security\` next to
/// our executable first, then standard install directory, then dev fallbacks).
pub fn find_engine_bin(exe: &str) -> Option<PathBuf> {
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let bundled = dir.join("security").join(exe);
        if bundled.is_file() {
            return Some(bundled);
        }
    }
    let candidates = [
        PathBuf::from(r"C:\Program Files\Housecat TaskMan\security").join(exe),
        PathBuf::from(r"C:\Program Files\ClamAV").join(exe),
        PathBuf::from(r"C:\Program Files (x86)\ClamAV").join(exe),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(exe);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn list_engine_db_files() -> Vec<DbFileInfo> {
    let Some(db) = engine_db_dir() else {
        return Vec::new();
    };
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

fn builtin_yara_rules() -> Vec<SimpleYaraRule> {
    vec![
        SimpleYaraRule {
            name: "EICAR_Test_File".into(),
            // Constructed in two halves at runtime so our own compiled binary
            // never contains the contiguous EICAR test signature on disk.
            needles: vec![
                [
                    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$".as_slice(),
                    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".as_slice(),
                ]
                .concat(),
            ],
            min_matches: 1,
        },
        SimpleYaraRule {
            name: "PS_DownloadExecute_Cradle".into(),
            needles: vec![
                [b"DownloadString(".as_slice(), b"'http".as_slice()].concat(),
                [b"Invoke-".as_slice(), b"Expression".as_slice()].concat(),
            ],
            min_matches: 2,
        },
        SimpleYaraRule {
            name: "Mimikatz_Sekurlsa_Strings".into(),
            needles: vec![[b"sekurlsa::".as_slice(), b"logonpasswords".as_slice()].concat()],
            min_matches: 1,
        },
        SimpleYaraRule {
            name: "Ransomware_ShadowCopy_Wipe".into(),
            needles: vec![
                [b"vssadmin delete ".as_slice(), b"shadows /all /quiet".as_slice()].concat(),
            ],
            min_matches: 1,
        },
    ]
}

fn inspect_yara_feeds() -> (Vec<YaraFeedStatus>, usize) {
    let yara_dir = signatures_dir().map(|d| d.join("yara"));
    let mut statuses = Vec::with_capacity(YARA_COMMUNITY_FEEDS.len());
    let mut total = 0usize;
    for feed in YARA_COMMUNITY_FEEDS {
        let mut count = 0usize;
        let mut downloaded = false;
        if let Some(ref dir) = yara_dir {
            let path = dir.join(format!("{}.yar", feed.id));
            if let Ok(text) = fs::read_to_string(&path) {
                downloaded = true;
                count = parse_yara_string_rules(&text).len();
            }
        }
        total += count;
        statuses.push(YaraFeedStatus {
            id: feed.id.to_owned(),
            label: feed.label.to_owned(),
            category: feed.category.to_owned(),
            rule_count: count,
            downloaded,
        });
    }
    (statuses, total)
}

fn load_community_yara_rules() -> Vec<SimpleYaraRule> {
    let mut rules = Vec::new();
    let Some(dir) = signatures_dir().map(|d| d.join("yara")) else {
        return rules;
    };
    // Only load rules from the currently subscribed low-FP feeds (ignoring any
    // previously cached noisy feeds like gen_cn_hacktools.yar / gen_webshells.yar).
    for feed in YARA_COMMUNITY_FEEDS {
        let path = dir.join(format!("{}.yar", feed.id));
        if let Ok(text) = fs::read_to_string(&path) {
            rules.extend(parse_yara_string_rules(&text));
        }
    }
    rules
}

/// Built-in high-signal YARA-X rules (always loaded even offline), plus any
/// downloaded community `.yar` rules under `%LOCALAPPDATA%\HousecatTaskMan\signatures\yara`.
pub fn load_yara_rules() -> Vec<SimpleYaraRule> {
    let mut rules = builtin_yara_rules();
    rules.extend(load_community_yara_rules());
    rules
}

/// Inspects current signature counts and local database files without network I/O.
pub fn current_signature_status() -> SignatureStatus {
    let builtin = builtin_yara_rules().len();
    let (yara_feeds, community) = inspect_yara_feeds();
    SignatureStatus {
        yara_rule_count: builtin + community,
        yara_builtin_count: builtin,
        yara_community_count: community,
        yara_feeds,
        yara_updated_at_unix: 0,
        engine_ready: find_engine_bin("clamscan.exe").is_some(),
        engine_db_files: list_engine_db_files(),
        engine_updated_at_unix: 0,
        last_message: String::new(),
    }
}

fn push_filtered_rule(rules: &mut Vec<SimpleYaraRule>, name: String, needles: Vec<Vec<u8>>) {
    if needles.is_empty() {
        return;
    }
    // Strict low-FP guard:
    // - Single-string rules must have a long, high-specificity literal (>= 20 bytes).
    // - Multi-string rules must match ALL extracted literals (never partial 2-of-N
    //   which can match generic HTTP/WinAPI strings inside browsers & apps).
    if needles.len() == 1 && needles[0].len() < 20 {
        return;
    }
    let min_matches = needles.len();
    rules.push(SimpleYaraRule {
        name,
        needles,
        min_matches,
    });
}

/// Parses literal string indicators (`$s = "..."`) from standard `.yar` files
/// into fast native byte-pattern rules with low-FP specificity filtering.
pub fn parse_yara_string_rules(source: &str) -> Vec<SimpleYaraRule> {
    let mut rules = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_needles: Vec<Vec<u8>> = Vec::new();
    let mut in_strings = false;

    for raw_line in source.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("rule ") {
            if let Some(name) = current_name.take() {
                push_filtered_rule(&mut rules, name, std::mem::take(&mut current_needles));
            }
            let name = rest
                .split(|c: char| c.is_whitespace() || c == ':' || c == '{')
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                current_name = Some(name.to_owned());
            }
            in_strings = false;
        } else if line.starts_with("strings:") {
            in_strings = true;
        } else if line.starts_with("condition:") || line == "}" {
            in_strings = false;
        } else if in_strings
            && line.starts_with('$')
            && let Some((_, rhs)) = line.split_once('=')
        {
            let rhs = rhs.trim();
            if let Some(quoted) = rhs.strip_prefix('"')
                && let Some(end) = quoted.find('"')
            {
                let literal = &quoted[..end];
                if literal.len() >= 12 {
                    current_needles.push(literal.as_bytes().to_vec());
                }
            }
        }
    }
    if let Some(name) = current_name {
        push_filtered_rule(&mut rules, name, current_needles);
    }
    rules
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Updates both YARA-X community rules and Housecat Security Engine virus definitions.
pub fn update_signatures(engine_enabled: bool) -> SignatureStatus {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut messages = Vec::new();
    let mut yara_updated = 0u64;
    let mut engine_updated = 0u64;

    if let Some(dir) = signatures_dir().map(|d| d.join("yara")) {
        let _ = fs::create_dir_all(&dir);
        let mut ok_feeds = 0usize;
        let mut failed_feeds = 0usize;
        for feed in YARA_COMMUNITY_FEEDS {
            match wtm_sys::http::get(feed.url, USER_AGENT) {
                Ok((200, body)) => {
                    let target = dir.join(format!("{}.yar", feed.id));
                    if fs::write(&target, &body).is_ok() {
                        ok_feeds += 1;
                    } else {
                        failed_feeds += 1;
                    }
                }
                _ => failed_feeds += 1,
            }
        }
        if ok_feeds > 0 {
            yara_updated = now;
            if failed_feeds == 0 {
                messages.push(format!("YARA-X: all {ok_feeds} feeds updated"));
            } else {
                messages.push(format!(
                    "YARA-X: {ok_feeds}/{} feeds updated",
                    YARA_COMMUNITY_FEEDS.len()
                ));
            }
        } else {
            messages.push("YARA-X feeds unreachable (using cached & built-in rules)".to_owned());
        }
    }

    let scanner = find_engine_bin("clamscan.exe");
    let updater = find_engine_bin("freshclam.exe");
    if engine_enabled {
        if let Some(bin) = updater {
            match ensure_engine_config() {
                Ok((conf, _db)) => {
                    let mut cmd = Command::new(&bin);
                    cmd.arg(format!("--config-file={}", conf.display()))
                        .creation_flags(CREATE_NO_WINDOW);
                    if let Some(bin_dir) = bin.parent() {
                        cmd.current_dir(bin_dir);
                    }
                    match cmd.output() {
                        Ok(out) if out.status.success() => {
                            engine_updated = now;
                            reload_resident_daemon();
                            messages.push(
                                "Housecat Security Engine signatures updated".to_owned(),
                            );
                        }
                        Ok(out) => {
                            let combined = format!(
                                "{}\n{}",
                                String::from_utf8_lossy(&out.stderr),
                                String::from_utf8_lossy(&out.stdout)
                            );
                            let snippet = combined
                                .lines()
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or("signature updater returned non-zero");
                            messages.push(format!("Housecat Security Engine update: {snippet}"));
                        }
                        Err(e) => {
                            messages.push(format!("Housecat Security Engine updater error: {e}"))
                        }
                    }
                }
                Err(e) => messages.push(format!("Housecat Security Engine config error: {e}")),
            }
        } else {
            messages.push("Housecat Security Engine runtime not found in installation.".to_owned());
        }
    }

    let builtin = builtin_yara_rules().len();
    let (yara_feeds, community) = inspect_yara_feeds();
    SignatureStatus {
        yara_rule_count: builtin + community,
        yara_builtin_count: builtin,
        yara_community_count: community,
        yara_feeds,
        yara_updated_at_unix: yara_updated,
        engine_ready: scanner.is_some(),
        engine_db_files: list_engine_db_files(),
        engine_updated_at_unix: engine_updated,
        last_message: messages.join(" · "),
    }
}

/// Scans a file or directory using YARA-X rules and (when enabled) the bundled
/// Housecat Security Engine signature database.
pub fn scan_path(target: &Path, yara_enabled: bool, engine_enabled: bool) -> AvScanReport {
    let cancel = AtomicBool::new(false);
    scan_path_with_progress(target, yara_enabled, engine_enabled, &cancel, |_| {})
}

/// Cancellable scan with live per-file progress callbacks. Uses the resident
/// fast-scan daemon when running (giving instant per-file progress & cancel),
/// or falls back to a cancellable `clamscan.exe` child process.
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
    let rules = if yara_enabled {
        let r = load_yara_rules();
        report.yara_rules_loaded = r.len();
        r
    } else {
        Vec::new()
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
                "Scanning with YARA-X & Housecat Security Engine…".into()
            } else if yara_enabled {
                "Scanning with YARA-X…".into()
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

        if yara_enabled && meta.len() <= MAX_YARA_FILE_BYTES {
            let is_signed = matches!(
                wtm_sys::modules::signature(&file.to_string_lossy()),
                wtm_sys::modules::Signature::Signed { .. }
            );
            if !is_signed && let Ok(bytes) = fs::read(file) {
                for rule in &rules {
                    if rule.matches(&bytes) {
                        report.detections.push(AvDetection {
                            engine: "YARA-X".into(),
                            rule: rule.name.clone(),
                            path: file.to_string_lossy().into_owned(),
                            detail: "Matched YARA-X signature rule".into(),
                        });
                    }
                }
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
                "Housecat Security Engine runtime not found; scanned with YARA-X.".into(),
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

/// Fast single-file YARA-X scan using preloaded rules (used by Real-Time Shield
/// and Execution Blocker so rules are never re-parsed per file event).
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
                engine: "YARA-X".into(),
                rule: rule.name.clone(),
                path: path.to_string_lossy().into_owned(),
                detail: "Matched real-time YARA-X signature".into(),
            });
        }
    }
    None
}

/// Live status of the resident Housecat Security Engine fast-scan daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DaemonStatus {
    Running,
    Starting,
    #[default]
    Stopped,
    LowMemoryMode,
    NoSignatures,
    MissingRuntime,
}

impl DaemonStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Resident engine active",
            Self::Starting => "Loading signatures into memory...",
            Self::Stopped => "Stopped",
            Self::LowMemoryMode => "Low-Memory Mode (YARA-X real-time)",
            Self::NoSignatures => "Waiting for signature download",
            Self::MissingRuntime => "Engine runtime not found",
        }
    }
}

/// Generates a self-contained loopback-only resident daemon config under
/// `%LOCALAPPDATA%\HousecatTaskMan\signatures\engine\daemon.conf`.
pub fn ensure_daemon_config() -> Result<(PathBuf, PathBuf), String> {
    let base = signatures_dir()
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?
        .join("engine");
    let db = base.join("db");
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
    fs::write(&conf, contents).map_err(|e| format!("cannot write engine daemon config: {e}"))?;
    Ok((conf, db))
}

fn daemon_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], RESIDENT_ENGINE_PORT))
}

fn send_daemon_command(cmd: &[u8], timeout: Duration) -> Option<String> {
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

/// Returns true if the resident fast-scan daemon responds to `PING`.
pub fn daemon_ping() -> bool {
    send_daemon_command(b"zPING\0", Duration::from_millis(300))
        .is_some_and(|r| r.eq_ignore_ascii_case("PONG"))
}

/// Starts the resident fast-scan daemon in the background if signatures exist
/// and it is not already running.
pub fn start_resident_daemon() -> Result<DaemonStatus, String> {
    if daemon_ping() {
        return Ok(DaemonStatus::Running);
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

/// Gracefully shuts down the resident fast-scan daemon (e.g. when entering
/// Low-Memory Mode or shutting down).
pub fn stop_resident_daemon() {
    let _ = send_daemon_command(b"zSHUTDOWN\0", Duration::from_millis(500));
}

/// Hot-reloads signatures in the resident fast-scan daemon without downtime.
pub fn reload_resident_daemon() {
    let _ = send_daemon_command(b"zRELOAD\0", Duration::from_millis(1000));
}

/// Scans a single file through the resident fast-scan daemon in milliseconds
/// using the `zSCAN <path>\0` loopback protocol.
pub fn scan_file_via_daemon(path: &Path) -> Option<AvDetection> {
    let cmd = format!("zSCAN {}\0", path.display());
    let reply = send_daemon_command(cmd.as_bytes(), Duration::from_secs(10))?;
    // Format: `<path>: <ThreatName> FOUND` or `<path>: OK`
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
        $a = "Invoke-Mimikatz-Test-Marker"
    condition:
        $a
}
"#;
        let parsed = parse_yara_string_rules(yar);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "Demo_Suspicious_Script");

        let dir = std::env::temp_dir().join(format!("hck-av-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let eicar = dir.join("eicar.txt");
        let eicar_bytes = [
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$".as_slice(),
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".as_slice(),
        ]
        .concat();
        let _ = fs::write(&eicar, &eicar_bytes);
        let report = scan_path(&eicar, true, false);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(report.files_scanned, 1);
        assert!(report.detections.iter().any(|d| d.rule == "EICAR_Test_File"));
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
}
