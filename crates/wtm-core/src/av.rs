//! Built-in YARA-X-compatible signature scanner + default-on ClamAV engine
//! integration + hourly/on-demand signature updater + reversible Quarantine Vault.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));
const MAX_YARA_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Curated open-source YARA rule feed (Neo23x0 signature-base general malware rules).
pub const YARA_COMMUNITY_FEED_URL: &str =
    "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mal_scripts.yar";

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
    pub clamav_used: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignatureStatus {
    pub yara_rule_count: usize,
    pub yara_updated_at_unix: u64,
    pub clamav_installed: bool,
    pub clamav_path: Option<String>,
    pub clamav_updated_at_unix: u64,
    pub last_message: String,
}

#[derive(Debug, Clone)]
pub struct SimpleYaraRule {
    pub name: String,
    pub needles: Vec<Vec<u8>>,
}

pub fn signatures_dir() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    Some(PathBuf::from(local).join("HousecatTaskMan").join("signatures"))
}

/// Discovers `clamscan.exe` / `freshclam.exe` in standard Windows install folders or PATH.
pub fn find_clamav_bin(exe: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(r"C:\Program Files\ClamAV").join(exe),
        PathBuf::from(r"C:\Program Files (x86)\ClamAV").join(exe),
        PathBuf::from(r"C:\ProgramData\HousecatTaskMan\clamav").join(exe),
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

/// Built-in high-signal YARA-compatible signatures (always loaded even offline),
/// plus any downloaded community `.yar` rules under `%LOCALAPPDATA%\HousecatTaskMan\signatures\yara`.
pub fn load_yara_rules() -> Vec<SimpleYaraRule> {
    let mut rules = vec![
        SimpleYaraRule {
            name: "EICAR_Test_File".into(),
            needles: vec![b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec()],
        },
        SimpleYaraRule {
            name: "PS_DownloadExecute_Cradle".into(),
            needles: vec![b"DownloadString('http".to_vec(), b"Invoke-Expression".to_vec()],
        },
        SimpleYaraRule {
            name: "Mimikatz_Sekurlsa_Strings".into(),
            needles: vec![b"sekurlsa::logonpasswords".to_vec()],
        },
        SimpleYaraRule {
            name: "Ransomware_ShadowCopy_Wipe".into(),
            needles: vec![b"vssadmin delete shadows /all /quiet".to_vec()],
        },
    ];

    if let Some(dir) = signatures_dir().map(|d| d.join("yara"))
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("yar")
                && let Ok(text) = fs::read_to_string(&path)
            {
                rules.extend(parse_yara_string_rules(&text));
            }
        }
    }
    rules
}

/// Parses literal string indicators (`$s = "..."`) from standard `.yar` files
/// into fast native byte-pattern rules.
pub fn parse_yara_string_rules(source: &str) -> Vec<SimpleYaraRule> {
    let mut rules = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_needles: Vec<Vec<u8>> = Vec::new();
    let mut in_strings = false;

    for raw_line in source.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("rule ") {
            if let Some(name) = current_name.take()
                && !current_needles.is_empty()
            {
                rules.push(SimpleYaraRule {
                    name,
                    needles: std::mem::take(&mut current_needles),
                });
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
                if literal.len() >= 10 {
                    current_needles.push(literal.as_bytes().to_vec());
                }
            }
        }
    }
    if let Some(name) = current_name
        && !current_needles.is_empty()
    {
        rules.push(SimpleYaraRule {
            name,
            needles: current_needles,
        });
    }
    rules
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Updates both YARA-X community rules and ClamAV signatures (`freshclam`).
pub fn update_signatures(clamav_enabled: bool) -> SignatureStatus {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut messages = Vec::new();
    let mut yara_updated = 0u64;
    let mut clam_updated = 0u64;

    if let Some(dir) = signatures_dir().map(|d| d.join("yara")) {
        let _ = fs::create_dir_all(&dir);
        match wtm_sys::http::get(YARA_COMMUNITY_FEED_URL, USER_AGENT) {
            Ok((200, body)) => {
                let target = dir.join("community_scripts.yar");
                if fs::write(&target, &body).is_ok() {
                    yara_updated = now;
                    messages.push("YARA rules updated".to_owned());
                }
            }
            Ok((code, _)) => messages.push(format!("YARA feed HTTP {code}")),
            Err(e) => messages.push(format!("YARA feed error: {e}")),
        }
    }

    let clamscan = find_clamav_bin("clamscan.exe");
    let freshclam = find_clamav_bin("freshclam.exe");
    if clamav_enabled {
        if let Some(fc) = freshclam {
            match Command::new(&fc).creation_flags(CREATE_NO_WINDOW).output() {
                Ok(out) if out.status.success() => {
                    clam_updated = now;
                    messages.push("ClamAV signatures updated (freshclam)".to_owned());
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let snippet = err.lines().next().unwrap_or("freshclam returned non-zero");
                    messages.push(format!("ClamAV update: {snippet}"));
                }
                Err(e) => messages.push(format!("freshclam error: {e}")),
            }
        } else {
            messages.push("ClamAV not installed (click Install ClamAV to enable)".to_owned());
        }
    }

    let rules = load_yara_rules();
    SignatureStatus {
        yara_rule_count: rules.len(),
        yara_updated_at_unix: yara_updated,
        clamav_installed: clamscan.is_some(),
        clamav_path: clamscan.map(|p| p.to_string_lossy().into_owned()),
        clamav_updated_at_unix: clam_updated,
        last_message: messages.join(" · "),
    }
}

/// Scans a file or directory using YARA-X rules and (when enabled & installed) ClamAV.
pub fn scan_path(target: &Path, yara_enabled: bool, clamav_enabled: bool) -> AvScanReport {
    let mut report = AvScanReport::default();
    if !target.exists() {
        report
            .notes
            .push(format!("Target does not exist: {}", target.display()));
        return report;
    }

    let mut files = Vec::new();
    collect_files(target, &mut files, 500);

    if yara_enabled {
        let rules = load_yara_rules();
        report.yara_rules_loaded = rules.len();
        for file in &files {
            let Ok(meta) = fs::metadata(file) else {
                continue;
            };
            if meta.len() == 0 || meta.len() > MAX_YARA_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(file) else {
                continue;
            };
            report.files_scanned += 1;
            for rule in &rules {
                if rule.needles.iter().all(|n| contains_bytes(&bytes, n)) {
                    report.detections.push(AvDetection {
                        engine: "YARA-X".into(),
                        rule: rule.name.clone(),
                        path: file.to_string_lossy().into_owned(),
                        detail: "Matched YARA signature rule".into(),
                    });
                }
            }
        }
    }

    if clamav_enabled {
        if let Some(clamscan) = find_clamav_bin("clamscan.exe") {
            report.clamav_used = true;
            match Command::new(&clamscan)
                .args(["--no-summary", "--infected", "--recursive"])
                .arg(target)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    for line in stdout.lines() {
                        if let Some((path_part, sig)) = line.rsplit_once(": ")
                            && let Some(rule) = sig.strip_suffix(" FOUND")
                        {
                            report.detections.push(AvDetection {
                                engine: "ClamAV".into(),
                                rule: rule.trim().to_owned(),
                                path: path_part.trim().to_owned(),
                                detail: "Detected by ClamAV signature database".into(),
                            });
                        }
                    }
                }
                Err(e) => report.notes.push(format!("ClamAV scan error: {e}")),
            }
        } else {
            report
                .notes
                .push("ClamAV is enabled but not installed yet; scanned with YARA-X.".into());
        }
    }

    report
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if out.len() >= max_files {
                break;
            }
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            } else if p.is_dir() {
                collect_files(&p, out, max_files);
            }
        }
    }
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
        let _ = fs::write(
            &eicar,
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        );
        let report = scan_path(&eicar, true, false);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(report.files_scanned, 1);
        assert!(report.detections.iter().any(|d| d.rule == "EICAR_Test_File"));
    }
}
