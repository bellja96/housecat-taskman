//! Deep process execution-chain and behavioral heuristics:
//! - Canonical Windows known-safe baseline (parent, path, single-instance checks)
//! - System binary masquerading / typosquatting detection
//! - LOLBAS (Living Off The Land Binaries & Scripts) command-line patterns
//! - Sigma-derived suspicious parent -> child execution chains
//! - Risky drop-folder execution detection

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::ProcessInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeuristicFinding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub cmdline: String,
    pub execution_chain: Vec<String>,
    pub explanation: String,
}

/// Canonical Windows system processes: expected parent(s) and required `\windows\system32\` path.
const CANONICAL_SYSTEM: &[(&str, &[&str])] = &[
    ("svchost.exe", &["services.exe"]),
    ("lsass.exe", &["wininit.exe"]),
    ("services.exe", &["wininit.exe"]),
    ("wininit.exe", &["smss.exe"]),
    ("csrss.exe", &["smss.exe"]),
    ("winlogon.exe", &["smss.exe"]),
    ("lsm.exe", &["wininit.exe"]),
    ("runtimebroker.exe", &["svchost.exe"]),
    ("taskhostw.exe", &["svchost.exe"]),
];

/// Document / browser / mail apps that should not normally spawn shells or script engines.
const OFFICE_AND_BROWSERS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "msaccess.exe",
    "acrord32.exe",
    "acrobat.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
];

const SHELL_AND_SCRIPT_ENGINES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "regsvr32.exe",
    "rundll32.exe",
];

const RISKY_DIRS: &[&str] = &[
    r"\appdata\local\temp\",
    r"\windows\temp\",
    r"\users\public\",
    r"\$recycle.bin\",
    r"\downloads\",
];

/// Returns `child`'s live parent process ONLY if that PID has not been
/// recycled to a newer process (`parent.create_time <= child.create_time`).
///
/// At Windows boot, temporary Session-0/1 `smss.exe` workers spawn `csrss.exe`,
/// `wininit.exe`, and `winlogon.exe` and immediately exit; seconds later
/// Windows commonly recycles those freed PIDs to `dwm.exe` or `svchost.exe`.
fn live_parent<'a>(
    child: &ProcessInfo,
    by_pid: &HashMap<u32, &'a ProcessInfo>,
) -> Option<&'a ProcessInfo> {
    if child.parent_pid == 0 || child.parent_pid == child.pid {
        return None;
    }
    let cand = *by_pid.get(&child.parent_pid)?;
    if child.create_time > 0 && cand.create_time > 0 && cand.create_time > child.create_time {
        return None;
    }
    Some(cand)
}

/// Builds a human-readable ancestor execution chain (root -> ... -> process),
/// stopping cleanly whenever an original parent exited and its PID was recycled.
pub fn build_execution_chain(pid: u32, by_pid: &HashMap<u32, &ProcessInfo>) -> Vec<String> {
    let mut chain = Vec::new();
    let mut cur = pid;
    let mut seen = std::collections::HashSet::new();
    while let Some(p) = by_pid.get(&cur) {
        if !seen.insert(cur) || chain.len() >= 10 {
            break;
        }
        chain.push(format!("{} ({})", p.name, p.pid));
        let Some(parent) = live_parent(p, by_pid) else {
            break;
        };
        cur = parent.pid;
    }
    chain.reverse();
    chain
}

/// Evaluates all running processes against canonical baselines, LOLBAS, and Sigma chains.
pub fn analyze_processes(
    processes: &[ProcessInfo],
    paths: &HashMap<(u32, i64), String>,
    cmdlines: &HashMap<(u32, i64), String>,
) -> Vec<HeuristicFinding> {
    let by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let own_tree_pids = collect_own_tree_pids(processes, &by_pid, paths);
    let mut findings = Vec::new();

    for p in processes {
        if p.pid <= 4 {
            continue;
        }
        // Hard-whitelist all TaskCat / Housecat processes, their install/update
        // folders, and every descendant child process (including PowerShell /
        // msiexec tasks spawned at launch or during updates).
        if own_tree_pids.contains(&p.pid) {
            continue;
        }
        let name_lc = p.name.to_ascii_lowercase();
        let path = paths
            .get(&(p.pid, p.create_time))
            .cloned()
            .unwrap_or_default();
        let path_lc = path.to_ascii_lowercase();
        let cmdline = cmdlines
            .get(&(p.pid, p.create_time))
            .cloned()
            .unwrap_or_default();
        let cmd_lc = cmdline.to_ascii_lowercase();
        let parent_name = live_parent(p, &by_pid)
            .map(|parent| parent.name.to_ascii_lowercase())
            .unwrap_or_default();

        let chain = || build_execution_chain(p.pid, &by_pid);

        // 1. Canonical Windows System Baseline (path & parent verification)
        if let Some((_, expected_parents)) = CANONICAL_SYSTEM.iter().find(|(n, _)| *n == name_lc) {
            if !path_lc.is_empty()
                && !path_lc.contains(r"\windows\system32\")
                && !path_lc.contains(r"\windows\syswow64\")
            {
                findings.push(HeuristicFinding {
                    rule_id: "BASELINE-SYS-PATH".into(),
                    category: "Masquerading".into(),
                    severity: Severity::Critical,
                    pid: p.pid,
                    name: p.name.clone(),
                    path: path.clone(),
                    cmdline: cmdline.clone(),
                    execution_chain: chain(),
                    explanation: format!(
                        "{} is running outside Windows\\System32 ({})",
                        p.name, path
                    ),
                });
            } else if !parent_name.is_empty()
                && !expected_parents.iter().any(|ep| *ep == parent_name)
                && !matches!(name_lc.as_str(), "csrss.exe" | "wininit.exe" | "winlogon.exe")
            {
                findings.push(HeuristicFinding {
                    rule_id: "BASELINE-SYS-PARENT".into(),
                    category: "Known-Safe Violation".into(),
                    severity: Severity::High,
                    pid: p.pid,
                    name: p.name.clone(),
                    path: path.clone(),
                    cmdline: cmdline.clone(),
                    execution_chain: chain(),
                    explanation: format!(
                        "{} has unexpected parent '{}' (expected: {})",
                        p.name,
                        parent_name,
                        expected_parents.join(" / ")
                    ),
                });
            }
        }

        // 2. Masquerading / Typosquatting of core Windows binaries
        if looks_like_masquerade(&name_lc) {
            findings.push(HeuristicFinding {
                rule_id: "HEUR-TYPOSQUAT".into(),
                category: "Masquerading".into(),
                severity: Severity::Critical,
                pid: p.pid,
                name: p.name.clone(),
                path: path.clone(),
                cmdline: cmdline.clone(),
                execution_chain: chain(),
                explanation: format!(
                    "Process name '{}' closely mimics a core Windows system binary.",
                    p.name
                ),
            });
        }

        // 3. Sigma Execution Chain: Office / PDF / Browser spawning shell or LOLBin
        if OFFICE_AND_BROWSERS.contains(&parent_name.as_str())
            && SHELL_AND_SCRIPT_ENGINES.contains(&name_lc.as_str())
        {
            findings.push(HeuristicFinding {
                rule_id: "SIGMA-OFFICE-BROWSER-SHELL".into(),
                category: "Sigma Chain".into(),
                severity: Severity::High,
                pid: p.pid,
                name: p.name.clone(),
                path: path.clone(),
                cmdline: cmdline.clone(),
                execution_chain: chain(),
                explanation: format!(
                    "Suspicious execution chain: {} spawned {}.",
                    parent_name, p.name
                ),
            });
        }

        // 4. LOLBAS Command-Line Patterns
        if let Some((rule_id, severity, desc)) = match_lolbas(&name_lc, &cmd_lc) {
            findings.push(HeuristicFinding {
                rule_id: rule_id.into(),
                category: "LOLBAS".into(),
                severity,
                pid: p.pid,
                name: p.name.clone(),
                path: path.clone(),
                cmdline: cmdline.clone(),
                execution_chain: chain(),
                explanation: desc.into(),
            });
        }

        // 4b. Anti-Tamper Self-Defense (external attempts to kill/disable TaskCat)
        if let Some(desc) = match_self_defense_tamper(&name_lc, &cmd_lc) {
            findings.push(HeuristicFinding {
                rule_id: "TAMPER-KILL-TASKCAT".into(),
                category: "Anti-Tamper".into(),
                severity: Severity::Critical,
                pid: p.pid,
                name: p.name.clone(),
                path: path.clone(),
                cmdline: cmdline.clone(),
                execution_chain: chain(),
                explanation: desc.into(),
            });
        }

        // 4c. Infostealer Vault Guard (headless remote-debug cookie theft & vault scraping)
        if let Some((rule_id, desc)) = match_infostealer_cmdline(&name_lc, &cmd_lc) {
            findings.push(HeuristicFinding {
                rule_id: rule_id.into(),
                category: "Infostealer Guard".into(),
                severity: Severity::Critical,
                pid: p.pid,
                name: p.name.clone(),
                path: path.clone(),
                cmdline: cmdline.clone(),
                execution_chain: chain(),
                explanation: desc.into(),
            });
        }

        // 5. Execution from high-risk drop folder
        if !path_lc.is_empty() && RISKY_DIRS.iter().any(|d| path_lc.contains(d)) {
            findings.push(HeuristicFinding {
                rule_id: "HEUR-RISKY-DROP-DIR".into(),
                category: "Drop Location".into(),
                severity: Severity::Medium,
                pid: p.pid,
                name: p.name.clone(),
                path: path.clone(),
                cmdline: cmdline.clone(),
                execution_chain: chain(),
                explanation: format!(
                    "{} is executing directly from a high-risk temporary or public folder.",
                    p.name
                ),
            });
        }
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.pid.cmp(&b.pid)));
    findings
}

/// Detects external command-line attempts to terminate, stop, disable, or delete
/// TaskCat's processes, services, or startup registration.
fn match_self_defense_tamper(name: &str, cmd: &str) -> Option<&'static str> {
    if cmd.is_empty() {
        return None;
    }
    let targets_taskcat = cmd.contains("housecattaskman")
        || cmd.contains("housecatwatchdog")
        || cmd.contains("housecat-taskman")
        || cmd.contains("hck-service")
        || cmd.contains("clamd.exe")
        || cmd.contains("housecat taskman");
    if !targets_taskcat {
        return None;
    }
    match name {
        "taskkill.exe" | "tskill.exe" => {
            Some("External process attempted to terminate a TaskCat security process.")
        }
        "sc.exe" if cmd.contains("stop") || cmd.contains("delete") || cmd.contains("config") => {
            Some("External process attempted to stop, disable, or delete a TaskCat service.")
        }
        "net.exe" | "net1.exe" if cmd.contains("stop") => {
            Some("External process attempted to stop a TaskCat service via net.exe.")
        }
        "reg.exe" if cmd.contains("delete") => {
            Some("External process attempted to delete TaskCat registry keys.")
        }
        "powershell.exe" | "pwsh.exe" | "cmd.exe"
            if cmd.contains("stop-service")
                || cmd.contains("set-service")
                || cmd.contains("stop-process")
                || cmd.contains("taskkill")
                || cmd.contains("sc stop")
                || cmd.contains("sc delete") =>
        {
            Some("External shell attempted to tamper with TaskCat services or processes.")
        }
        _ => None,
    }
}

/// Detects infostealer command-line attacks:
/// 1. Chromium App-Bound Encryption bypasses spawning a real browser headless with
///    `--remote-debugging-port` / `--remote-debugging-pipe` against a live user profile.
/// 2. Scripts, archivers, or LOLBins directly copying or reading browser `Login Data`,
///    `Network\Cookies`, `Local State`, Firefox `key4.db`/`cookies.sqlite`, Discord
///    `leveldb`, or Telegram `tdata`.
fn match_infostealer_cmdline(name: &str, cmd: &str) -> Option<(&'static str, &'static str)> {
    if cmd.is_empty() {
        return None;
    }

    // 1. Headless / Remote-Debug Browser Cookie-Dumping Bypass
    if matches!(
        name,
        "chrome.exe"
            | "msedge.exe"
            | "brave.exe"
            | "helium.exe"
            | "vivaldi.exe"
            | "opera.exe"
            | "arc.exe"
    ) && (cmd.contains("--remote-debugging-port") || cmd.contains("--remote-debugging-pipe"))
    {
        let dev_temp_profile = cmd.contains("temp")
            || cmd.contains("playwright")
            || cmd.contains("puppeteer")
            || cmd.contains("selenium")
            || cmd.contains("cypress")
            || cmd.contains("webdriver");
        let targets_real_vault = cmd.contains(r"\user data")
            || cmd.contains("--headless")
            || cmd.contains("--restore-last-session");
        if targets_real_vault && !dev_temp_profile {
            return Some((
                "INFOSTEALER-REMOTE-DEBUG",
                "Browser launched with remote-debugging cookie-extraction flags against a user profile.",
            ));
        }
    }

    // 2. Non-owner script / archiver / LOLBin targeting protected credential & cookie vaults
    let is_script_or_copier = matches!(
        name,
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "curl.exe"
            | "tar.exe"
            | "7z.exe"
            | "7za.exe"
            | "rar.exe"
            | "esentutl.exe"
            | "xcopy.exe"
            | "robocopy.exe"
            | "python.exe"
            | "pythonw.exe"
            | "node.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "rundll32.exe"
    );
    if is_script_or_copier
        && (cmd.contains(r"\network\cookies")
            || cmd.contains(r"\login data")
            || (cmd.contains(r"\user data") && cmd.contains("local state"))
            || cmd.contains("cookies.sqlite")
            || cmd.contains("key4.db")
            || cmd.contains(r"\discord\local storage\leveldb")
            || cmd.contains(r"\telegram desktop\tdata"))
    {
        return Some((
            "INFOSTEALER-VAULT-CMD",
            "Script or utility attempted to access protected browser cookies, login tokens, or app session files.",
        ));
    }

    None
}

fn match_lolbas(name: &str, cmd: &str) -> Option<(&'static str, Severity, &'static str)> {
    if cmd.is_empty() {
        return None;
    }
    match name {
        "powershell.exe" | "pwsh.exe" => {
            if cmd.contains("-enc") || cmd.contains("-encodedcommand") {
                return Some((
                    "LOLBAS-PS-ENCODED",
                    Severity::High,
                    "PowerShell invoked with Base64 -EncodedCommand.",
                ));
            }
            if (cmd.contains("downloadstring")
                || cmd.contains("downloadfile")
                || cmd.contains("frombase64string"))
                && (cmd.contains("iex") || cmd.contains("invoke-expression"))
            {
                return Some((
                    "LOLBAS-PS-IEX-CRADLE",
                    Severity::Critical,
                    "PowerShell download-and-execute cradle (IEX / DownloadString) detected.",
                ));
            }
            if cmd.contains("-w hidden") || cmd.contains("-windowstyle hidden") {
                return Some((
                    "LOLBAS-PS-HIDDEN",
                    Severity::Medium,
                    "PowerShell started with a hidden window style.",
                ));
            }
        }
        "certutil.exe" => {
            if cmd.contains("-urlcache") || cmd.contains("-decode") {
                return Some((
                    "LOLBAS-CERTUTIL",
                    Severity::High,
                    "certutil.exe used for file download (-urlcache) or payload decoding (-decode).",
                ));
            }
        }
        "mshta.exe" => {
            if cmd.contains("http://")
                || cmd.contains("https://")
                || cmd.contains("javascript:")
                || cmd.contains("vbscript:")
            {
                return Some((
                    "LOLBAS-MSHTA",
                    Severity::Critical,
                    "mshta.exe executing remote URL or inline script.",
                ));
            }
        }
        "regsvr32.exe" => {
            if cmd.contains("scrobj.dll") || cmd.contains("/i:http") {
                return Some((
                    "LOLBAS-REGSVR32-SQUIBBLYDOO",
                    Severity::Critical,
                    "regsvr32.exe remote scriptlet execution (Squiblydoo technique).",
                ));
            }
        }
        "rundll32.exe" => {
            if cmd.contains("javascript:") || cmd.contains("http://") || cmd.contains("https://") {
                return Some((
                    "LOLBAS-RUNDLL32-SCRIPT",
                    Severity::Critical,
                    "rundll32.exe executing inline script or remote payload.",
                ));
            }
        }
        "vssadmin.exe" | "wbadmin.exe" => {
            if cmd.contains("delete") && (cmd.contains("shadows") || cmd.contains("catalog")) {
                return Some((
                    "SIGMA-SHADOW-DELETE",
                    Severity::Critical,
                    "Volume shadow copy / backup deletion detected (common ransomware behavior).",
                ));
            }
        }
        "bcdedit.exe" => {
            if cmd.contains("recoveryenabled") && cmd.contains("no") {
                return Some((
                    "SIGMA-BCDEDIT-RECOVERY",
                    Severity::Critical,
                    "bcdedit disabling Windows recovery mode (common ransomware behavior).",
                ));
            }
        }
        "bitsadmin.exe" if cmd.contains("/transfer") => {
            return Some((
                "LOLBAS-BITSADMIN",
                Severity::High,
                "bitsadmin.exe background file transfer detected.",
            ));
        }
        _ => {}
    }
    None
}

fn looks_like_masquerade(name_lc: &str) -> bool {
    const TYPOS: &[&str] = &[
        "svch0st.exe",
        "scvhost.exe",
        "svhost.exe",
        "svchosl.exe",
        "lssas.exe",
        "lsasss.exe",
        "isass.exe",
        "csrs.exe",
        "cssrs.exe",
        "expl0rer.exe",
        "expiorer.exe",
        "winlog0n.exe",
    ];
    TYPOS.contains(&name_lc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, parent_pid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid,
            name: name.into(),
            create_time: 100,
            ..Default::default()
        }
    }

    #[test]
    fn detects_office_to_powershell_chain_and_lolbas_and_masquerade() {
        let procs = vec![
            proc(100, 4, "winword.exe"),
            proc(200, 100, "powershell.exe"),
            proc(300, 4, "svchost.exe"),
            proc(400, 4, "svch0st.exe"),
        ];
        let mut paths = HashMap::new();
        paths.insert((300, 100), r"C:\Users\Public\svchost.exe".into());
        let mut cmds = HashMap::new();
        cmds.insert(
            (200, 100),
            "powershell.exe -WindowStyle Hidden -EncodedCommand AAAA".into(),
        );

        let findings = analyze_processes(&procs, &paths, &cmds);
        assert!(findings.iter().any(|f| f.rule_id == "SIGMA-OFFICE-BROWSER-SHELL"));
        assert!(findings.iter().any(|f| f.rule_id == "LOLBAS-PS-ENCODED"));
        assert!(findings.iter().any(|f| f.rule_id == "BASELINE-SYS-PATH"));
        assert!(findings.iter().any(|f| f.rule_id == "HEUR-TYPOSQUAT"));
    }

    #[test]
    fn collects_safe_parent_and_children_excluding_shell() {
        let procs = vec![
            proc(50, 4, "explorer.exe"),
            proc(100, 50, "winword.exe"),
            proc(200, 100, "powershell.exe"),
            proc(300, 200, "whoami.exe"),
        ];
        // Target is powershell (200): should include winword (100) + powershell (200) + whoami (300),
        // NOT explorer.exe (50).
        let pids = collect_tree_pids_to_hold(&procs, 200);
        assert!(pids.contains(&100));
        assert!(pids.contains(&200));
        assert!(pids.contains(&300));
        assert!(!pids.contains(&50));
    }

    #[test]
    fn pid_reuse_after_boot_smss_exit_does_not_flag_wininit_under_dwm() {
        // Exact boot scenario: temporary smss.exe (PID 1228) spawns wininit.exe
        // (PID 1428) at t=100 and exits; winlogon.exe (PID 1512, t=100) then
        // spawns dwm.exe at t=101 which recycles PID 1228.
        let wininit = ProcessInfo {
            pid: 1428,
            parent_pid: 1228,
            name: "wininit.exe".into(),
            create_time: 100,
            ..Default::default()
        };
        let winlogon = ProcessInfo {
            pid: 1512,
            parent_pid: 1420,
            name: "winlogon.exe".into(),
            create_time: 100,
            ..Default::default()
        };
        let dwm = ProcessInfo {
            pid: 1228,
            parent_pid: 1512,
            name: "dwm.exe".into(),
            create_time: 101,
            ..Default::default()
        };
        let procs = vec![wininit, winlogon, dwm];
        let mut paths = HashMap::new();
        paths.insert((1428, 100), r"C:\Windows\System32\wininit.exe".into());
        paths.insert((1512, 100), r"C:\Windows\System32\winlogon.exe".into());
        paths.insert((1228, 101), r"C:\Windows\System32\dwm.exe".into());
        let cmds = HashMap::new();

        let findings = analyze_processes(&procs, &paths, &cmds);
        assert!(
            findings.is_empty(),
            "recycled dwm PID must never flag wininit.exe: {findings:?}"
        );
        let by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        assert_eq!(
            build_execution_chain(1428, &by_pid),
            vec!["wininit.exe (1428)"]
        );
    }

    #[test]
    fn detects_headless_remote_debug_cookie_dump_and_vault_copy_commands() {
        let procs = vec![
            proc(500, 4, "chrome.exe"),
            proc(600, 4, "powershell.exe"),
            proc(700, 4, "chrome.exe"),
        ];
        let paths = HashMap::new();
        let mut cmds = HashMap::new();
        cmds.insert(
            (500, 100),
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --headless --remote-debugging-port=9222 --user-data-dir="C:\Users\login\AppData\Local\Google\Chrome\User Data""#.into(),
        );
        cmds.insert(
            (600, 100),
            r#"powershell.exe Copy-Item "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Network\Cookies" C:\Temp\c.db"#.into(),
        );
        // Legitimate Playwright dev temp profile must NOT false-positive
        cmds.insert(
            (700, 100),
            r#"chrome.exe --headless --remote-debugging-port=9222 --user-data-dir="C:\Users\login\AppData\Local\Temp\playwright_chromiumdev_profile-123""#.into(),
        );

        let findings = analyze_processes(&procs, &paths, &cmds);
        assert!(findings.iter().any(|f| f.pid == 500 && f.rule_id == "INFOSTEALER-REMOTE-DEBUG"));
        assert!(findings.iter().any(|f| f.pid == 600 && f.rule_id == "INFOSTEALER-VAULT-CMD"));
        assert!(!findings.iter().any(|f| f.pid == 700));
    }

    #[test]
    fn heuristic_log_prunes_entries_older_than_24_hours() {
        let mut log = HeuristicLog::default();
        let now = now_unix();
        log.entries.push(HeuristicLogEntry {
            id: "old".into(),
            detected_at_unix: now.saturating_sub(90_000),
            rule_id: "R1".into(),
            category: "LOLBAS".into(),
            severity: Severity::High,
            pid: 10,
            name: "old.exe".into(),
            path: String::new(),
            execution_chain: String::new(),
            explanation: String::new(),
            held_pids: Vec::new(),
            status: "Blocked".into(),
        });
        log.entries.push(HeuristicLogEntry {
            id: "recent".into(),
            detected_at_unix: now.saturating_sub(60),
            rule_id: "R2".into(),
            category: "LOLBAS".into(),
            severity: Severity::High,
            pid: 20,
            name: "recent.exe".into(),
            path: String::new(),
            execution_chain: String::new(),
            explanation: String::new(),
            held_pids: vec![20],
            status: "Halted (Awaiting Decision)".into(),
        });
        log.prune_older_than_24h(now);
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0].id, "recent");
    }
}

const LOG_RETENTION_SECS: u64 = 24 * 3600;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One behavioral detection recorded in the rolling 24-hour Threat Heuristics log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicLogEntry {
    pub id: String,
    pub detected_at_unix: u64,
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub execution_chain: String,
    pub explanation: String,
    pub held_pids: Vec<u32>,
    pub status: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HeuristicLog {
    pub entries: Vec<HeuristicLogEntry>,
}

impl HeuristicLog {
    fn path() -> Option<std::path::PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            std::path::PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("heuristic-log.json"),
        )
    }

    pub fn load() -> Self {
        let mut log: Self = Self::path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        log.prune_older_than_24h(now_unix());
        log
    }

    pub fn save(&self) {
        let Some(p) = Self::path() else { return };
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec_pretty(self) {
            let _ = std::fs::write(p, json);
        }
    }

    pub fn prune_older_than_24h(&mut self, now: u64) {
        let cutoff = now.saturating_sub(LOG_RETENTION_SECS);
        self.entries.retain(|e| e.detected_at_unix >= cutoff);
    }

    pub fn record(&mut self, entry: HeuristicLogEntry) {
        let now = now_unix();
        self.prune_older_than_24h(now);
        self.entries.insert(0, entry);
        if self.entries.len() > 500 {
            self.entries.truncate(500);
        }
        self.save();
    }

    pub fn update_status(&mut self, id: &str, status: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.status = status.to_owned();
            self.save();
        }
    }
}

/// Persisted user exceptions for Threat Heuristics (`Allow & Add Exception`).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HeuristicExceptions {
    /// Pairs of `(rule_id, lowercase process path or name)`.
    pub entries: Vec<(String, String)>,
}

impl HeuristicExceptions {
    fn path() -> Option<std::path::PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            std::path::PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("heuristic-exceptions.json"),
        )
    }

    pub fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(p) = Self::path() else { return };
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec_pretty(self) {
            let _ = std::fs::write(p, json);
        }
    }

    fn key_for(finding: &HeuristicFinding) -> String {
        if !finding.path.is_empty() {
            finding.path.to_ascii_lowercase()
        } else {
            finding.name.to_ascii_lowercase()
        }
    }

    pub fn is_excepted(&self, finding: &HeuristicFinding) -> bool {
        let k = Self::key_for(finding);
        self.entries
            .iter()
            .any(|(r, p)| r.eq_ignore_ascii_case(&finding.rule_id) && *p == k)
    }

    pub fn add(&mut self, rule_id: &str, path_or_name: &str) {
        let k = path_or_name.trim().to_ascii_lowercase();
        if k.is_empty() {
            return;
        }
        if !self
            .entries
            .iter()
            .any(|(r, p)| r.eq_ignore_ascii_case(rule_id) && *p == k)
        {
            self.entries.push((rule_id.to_owned(), k));
            self.save();
        }
    }

    pub fn remove(&mut self, rule_id: &str, path_or_name: &str) {
        let k = path_or_name.trim().to_ascii_lowercase();
        self.entries
            .retain(|(r, p)| !(r.eq_ignore_ascii_case(rule_id) && *p == k));
        self.save();
    }
}

fn is_verified_own_path(path_raw: &str) -> bool {
    if path_raw.is_empty() {
        return false;
    }
    let p = std::path::Path::new(path_raw);
    crate::self_defense::is_trusted_own_binary(p)
        || crate::self_defense::is_trusted_internal_data_path(p)
}

/// Precomputes in `O(N)` all PIDs that belong to verified TaskCat binaries or
/// their descendant child processes so `analyze_processes` never repeats
/// ancestor walks or process-handle queries per process.
fn collect_own_tree_pids(
    processes: &[ProcessInfo],
    by_pid: &HashMap<u32, &ProcessInfo>,
    image_paths: &HashMap<(u32, i64), String>,
) -> std::collections::HashSet<u32> {
    use wtm_sys::control::{Access, ProcessHandle};
    let own_pid = std::process::id();
    let mut direct_own = std::collections::HashSet::new();
    direct_own.insert(own_pid);

    for p in processes {
        if p.pid <= 4 || p.pid == own_pid {
            continue;
        }
        if let Some(img) = image_paths.get(&(p.pid, p.create_time)) {
            if is_verified_own_path(img) {
                direct_own.insert(p.pid);
            }
        } else if crate::self_defense::is_known_own_binary_name(&p.name)
            && let Ok(h) = ProcessHandle::open(p.pid, Access::QUERY)
            && let Ok(img) = h.image_path()
            && is_verified_own_path(&img)
        {
            direct_own.insert(p.pid);
        }
    }

    let mut all_own = direct_own.clone();
    let mut visited = Vec::with_capacity(16);
    for p in processes {
        if p.pid <= 4 || all_own.contains(&p.pid) {
            continue;
        }
        visited.clear();
        let mut cur = p.pid;
        let mut is_descendant = false;
        for _ in 0..16 {
            if visited.contains(&cur) {
                break;
            }
            visited.push(cur);
            if all_own.contains(&cur) {
                is_descendant = true;
                break;
            }
            let Some(node) = by_pid.get(&cur) else {
                break;
            };
            let Some(parent) = live_parent(node, by_pid) else {
                break;
            };
            if parent.pid <= 4 {
                break;
            }
            cur = parent.pid;
        }
        if is_descendant {
            for &pid in &visited {
                all_own.insert(pid);
            }
        }
    }
    all_own
}

/// Core Windows shell and OS processes that must never be suspended as a parent.
fn is_protected_system_parent(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "housecat-taskman.exe"
            | "hck-service.exe"
            | "hck.exe"
            | "hck-updater.exe"
            | "wtm-hardware.exe"
    )
}

/// Collects `target_pid`, its non-system parent PID, and all non-system
/// descendant child PIDs so a HIGH/CRITICAL behavioral detection can be
/// halted in memory safely without freezing Windows or Explorer.
pub fn collect_tree_pids_to_hold(processes: &[ProcessInfo], target_pid: u32) -> Vec<u32> {
    let own_pid = std::process::id();
    let by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut result = Vec::new();
    let push_safe = |pid: u32, out: &mut Vec<u32>| -> bool {
        if pid <= 4 || pid == own_pid || out.contains(&pid) {
            return false;
        }
        if let Some(p) = by_pid.get(&pid)
            && is_protected_system_parent(&p.name)
        {
            return false;
        }
        out.push(pid);
        true
    };

    if let Some(target) = by_pid.get(&target_pid) {
        // Include immediate live parent if its PID was not recycled and it is
        // not a protected OS/shell process.
        if let Some(parent) = live_parent(target, &by_pid)
            && parent.pid > 4
        {
            push_safe(parent.pid, &mut result);
        }
        push_safe(target_pid, &mut result);
    } else if target_pid > 4 && target_pid != own_pid {
        result.push(target_pid);
    }

    // BFS for all true descendant children of target_pid.
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(target_pid);
    while let Some(parent_pid) = queue.pop_front() {
        let parent_ct = by_pid.get(&parent_pid).map_or(0, |p| p.create_time);
        for p in processes {
            let ct_ok = parent_ct == 0 || p.create_time == 0 || p.create_time >= parent_ct;
            if p.parent_pid == parent_pid
                && p.pid != parent_pid
                && ct_ok
                && push_safe(p.pid, &mut result)
            {
                queue.push_back(p.pid);
            }
        }
    }
    result
}

/// Suspends every non-critical PID in `pids` in memory and returns those that
/// were successfully halted.
pub fn suspend_pids(pids: &[u32]) -> Vec<u32> {
    use wtm_sys::control::{Access, ProcessHandle};
    let mut suspended = Vec::new();
    for &pid in pids {
        if let Ok(h) = ProcessHandle::open(pid, Access::SUSPEND_RESUME | Access::QUERY) {
            if h.is_critical().unwrap_or(false) {
                continue;
            }
            if h.suspend().is_ok() {
                suspended.push(pid);
            }
        }
    }
    suspended
}

/// Resumes previously halted PIDs (`Allow Once` / `Allow & Add Exception`).
pub fn resume_pids(pids: &[u32]) -> usize {
    use wtm_sys::control::{Access, ProcessHandle};
    let mut resumed = 0;
    for &pid in pids {
        if let Ok(h) = ProcessHandle::open(pid, Access::SUSPEND_RESUME)
            && h.resume().is_ok()
        {
            resumed += 1;
        }
    }
    resumed
}

/// Terminates previously halted PIDs (`Block`).
pub fn terminate_pids(pids: &[u32]) -> usize {
    use wtm_sys::control::{Access, ProcessHandle};
    let mut terminated = 0;
    for &pid in pids {
        if let Ok(h) = ProcessHandle::open(pid, Access::TERMINATE | Access::QUERY) {
            if h.is_critical().unwrap_or(false) {
                continue;
            }
            if h.terminate(1).is_ok() {
                terminated += 1;
            }
        }
    }
    terminated
}
