//! Real-Time Anti-Virus Engine for Housecat Security Engine:
//! - Real-Time File Shield (`ReadDirectoryChangesW` on Smart Protection & custom folders)
//! - Proactive Execution Blocker (real-time ETW `Microsoft-Windows-Kernel-Process`
//!   + `StartWatcher` reconciliation -> suspend -> scan -> resume/terminate)
//! - PID-verified resident fast-scan daemon lifecycle (with Low-Memory Mode toggle)
//! - Automatic AES-256-GCM Quarantine Vault isolation + live alert callback

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use wtm_sys::control::{Access, ProcessHandle};
use wtm_sys::fs_watch::{DirWatcher, FsEvent, has_mark_of_the_web};
use wtm_sys::proctrace::ProcessStartTracer;

use crate::av::{
    self, AvDetection, CompiledYaraRuleSet, DaemonStatus, ListenerVerification, daemon_ping,
    is_trusted_microsoft_signed, load_yara_ruleset, scan_file_via_daemon,
    scan_single_file_yara_set, start_resident_daemon_with_override, stop_resident_daemon,
    verify_resident_daemon_owner,
};
use crate::quarantine::{Exclusions, QuarantineVault};
use crate::sampler::StartWatcher;
use crate::security::SecuritySettings;
use crate::self_defense::{is_trusted_internal_data_path, is_trusted_own_binary};
use crate::virustotal::file_sha256_hex;

const MAX_RECENT_EVENTS: usize = 100;
const MAX_CLEAN_CACHE: usize = 4096;
/// Real-Time File Shield & Execution Blocker file size ceiling (16 MiB); larger
/// archives/installers are covered by On-Demand Scanner (64 MiB) and execution
/// heuristics without stalling real-time file notifications.
const MAX_SCAN_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PENDING_SHIELD_FILES: usize = 512;
const MAX_READY_BATCH_PER_TICK: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeConfig {
    pub file_shield: bool,
    pub execution_blocker: bool,
    pub auto_quarantine: bool,
    pub yara_enabled: bool,
    pub engine_enabled: bool,
    pub low_memory_mode: bool,
    #[serde(default)]
    pub low_memory_user_override: bool,
    pub extra_watched_paths: Vec<String>,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            file_shield: true,
            execution_blocker: true,
            auto_quarantine: true,
            yara_enabled: true,
            engine_enabled: true,
            low_memory_mode: false,
            low_memory_user_override: false,
            extra_watched_paths: Vec::new(),
        }
    }
}

impl From<&SecuritySettings> for RealtimeConfig {
    fn from(s: &SecuritySettings) -> Self {
        Self {
            file_shield: s.realtime_file_shield,
            execution_blocker: s.execution_blocker,
            auto_quarantine: s.auto_quarantine,
            yara_enabled: s.yara_enabled,
            engine_enabled: s.clamav_enabled,
            low_memory_mode: s.low_memory_mode,
            low_memory_user_override: s.low_memory_user_override,
            extra_watched_paths: s.extra_watched_paths.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionEvent {
    pub detected_at_unix: u64,
    pub kind: String,
    pub threat_name: String,
    pub engine: String,
    pub path: String,
    pub action: String,
    pub sha256: String,
    pub motw: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastScanned {
    pub name: String,
    pub path: String,
    pub verdict: String,
    pub unix_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeStats {
    pub file_shield_active: bool,
    pub execution_blocker_active: bool,
    pub daemon_status: DaemonStatus,
    pub watched_folders: Vec<String>,
    pub files_scanned: u64,
    pub processes_inspected: u64,
    pub threats_blocked: u64,
    pub recent_events: Vec<ProtectionEvent>,
    pub last_scanned_file: Option<LastScanned>,
    pub last_scanned_process: Option<LastScanned>,
}

/// Returns the default Smart Protection watched directories, including active
/// user profiles under `C:\Users\*` when running as `LocalSystem` in `wtm-service`.
pub fn default_watched_paths() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        push_profile_dirs(&PathBuf::from(profile), &mut candidates);
    }
    // When running inside `wtm-service` as `LocalSystem`, `USERPROFILE` points
    // to `systemprofile`, so also enumerate real interactive user folders under `C:\Users`.
    if let Ok(entries) = fs::read_dir(r"C:\Users") {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if p.is_dir() && !matches!(name.as_str(), "all users" | "default" | "default user") {
                push_profile_dirs(&p, &mut candidates);
            }
        }
    }
    if let Ok(temp) = std::env::var("TEMP") {
        candidates.push(PathBuf::from(temp));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let l = PathBuf::from(&local);
        candidates.push(l.join("Temp"));
        candidates.push(l.join("Programs"));
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        let r = PathBuf::from(&roaming);
        candidates.push(r.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Ok(progdata) = std::env::var("ProgramData") {
        candidates.push(
            PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in candidates {
        if dir.is_dir() {
            let key = dir.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                out.push(dir);
            }
        }
    }
    out
}

fn push_profile_dirs(profile: &Path, out: &mut Vec<PathBuf>) {
    out.push(profile.join("Downloads"));
    out.push(profile.join("Desktop"));
    out.push(profile.join("Documents"));
    out.push(profile.join(r"AppData\Local\Temp"));
    out.push(profile.join(r"AppData\Local\Programs"));
    out.push(profile.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
}

fn effective_watched_paths(extra: &[String]) -> Vec<PathBuf> {
    let mut paths = default_watched_paths();
    let mut seen: HashSet<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect();
    for raw in extra {
        let p = PathBuf::from(raw.trim());
        if p.is_dir() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                paths.push(p);
            }
        }
    }
    paths
}

fn has_pe_mz_header(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).is_ok() && magic == *b"MZ"
}

/// Returns `true` when `path` is an in-progress download, compiler/linker
/// intermediate, database WAL/journal, inert media/config asset, or local
/// build-tree artifact lacking Mark-of-the-Web (MOTW) that the Real-Time File
/// Shield should not queue.
fn should_ignore_realtime_shield_event(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext_lo = ext.to_ascii_lowercase();
        if matches!(
            ext_lo.as_str(),
            "crdownload"
                | "part"
                | "opdownload"
                | "tmp"
                | "download"
                | "pdb"
                | "wixpdb"
                | "ilk"
                | "ipdb"
                | "iobj"
                | "rmeta"
                | "rlib"
                | "o"
                | "obj"
                | "d"
                | "lib"
                | "exp"
                | "tlog"
                | "lastbuildstate"
                | "cvd"
                | "cld"
                | "sqlite"
                | "sqlite-wal"
                | "sqlite-shm"
                | "pack"
                | "idx"
                | "log"
                | "lock"
                | "etag"
        ) {
            return true;
        }
        // Skip high-churn inert media/font/config files unless disguised with a PE `MZ` header.
        if matches!(
            ext_lo.as_str(),
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "bmp"
                | "ico"
                | "mp3"
                | "wav"
                | "ogg"
                | "flac"
                | "mp4"
                | "mkv"
                | "webm"
                | "mov"
                | "ttf"
                | "otf"
                | "woff"
                | "woff2"
                | "json"
                | "jsonl"
                | "toml"
                | "yaml"
                | "yml"
                | "ini"
                | "cfg"
                | "csv"
        ) && !has_pe_mz_header(path)
        {
            return true;
        }
    }

    let lower = path.to_string_lossy().to_ascii_lowercase();
    let in_local_build_tree = lower.contains(r"\target\debug\")
        || lower.contains(r"\target\release\")
        || lower.contains(r"\obj\debug\")
        || lower.contains(r"\obj\release\")
        || lower.contains(r"\.git\objects\")
        || lower.contains(r"\node_modules\.cache\");
    if in_local_build_tree && !has_mark_of_the_web(path) {
        return true;
    }

    false
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

type FileFingerprint = (u64, u64); // (len, mtime_secs)

struct SharedState {
    config: Mutex<RealtimeConfig>,
    exclusions: Mutex<Exclusions>,
    yara_rules: Mutex<Arc<CompiledYaraRuleSet>>,
    daemon_status: Mutex<DaemonStatus>,
    watched_folders: Mutex<Vec<String>>,
    clean_cache: Mutex<HashMap<String, FileFingerprint>>,
    threat_hashes: Mutex<HashMap<String, String>>,
    recent_events: Mutex<VecDeque<ProtectionEvent>>,
    last_scanned_file: Mutex<Option<LastScanned>>,
    last_scanned_process: Mutex<Option<LastScanned>>,
    files_scanned: AtomicU64,
    processes_inspected: AtomicU64,
    threats_blocked: AtomicU64,
    stop: AtomicBool,
    on_alert: Box<dyn Fn(&ProtectionEvent) + Send + Sync>,
}

impl SharedState {
    fn record_event(&self, ev: ProtectionEvent) {
        if let Ok(mut q) = self.recent_events.lock() {
            q.push_front(ev.clone());
            while q.len() > MAX_RECENT_EVENTS {
                q.pop_back();
            }
        }
        (self.on_alert)(&ev);
    }

    fn is_cached_clean(&self, path: &Path, fp: FileFingerprint) -> bool {
        let key = path.to_string_lossy().to_ascii_lowercase();
        self.clean_cache
            .lock()
            .ok()
            .and_then(|c| c.get(&key).copied())
            == Some(fp)
    }

    fn mark_cached_clean(&self, path: &Path, fp: FileFingerprint) {
        if let Ok(mut c) = self.clean_cache.lock() {
            if c.len() >= MAX_CLEAN_CACHE {
                c.clear();
            }
            c.insert(path.to_string_lossy().to_ascii_lowercase(), fp);
        }
    }

    fn scan_file_now(&self, path: &Path, cfg: &RealtimeConfig) -> Option<AvDetection> {
        // 1. Instant local threat-hash blocklist & hash exclusion check.
        // Only pay for a full-file SHA-256 read when at least one SHA-256 exclusion
        // or cached threat hash actually exists.
        let need_hash_lookup = self
            .exclusions
            .lock()
            .ok()
            .is_some_and(|ex| !ex.sha256s.is_empty())
            || self
                .threat_hashes
                .lock()
                .ok()
                .is_some_and(|th| !th.is_empty());
        if need_hash_lookup && let Ok(hash) = file_sha256_hex(path) {
            if let Ok(ex) = self.exclusions.lock()
                && ex.is_excluded(path, Some(&hash))
            {
                return None;
            }
            if let Ok(threats) = self.threat_hashes.lock()
                && let Some(threat_name) = threats.get(&hash)
            {
                return Some(AvDetection {
                    engine: "Housecat Security Engine".into(),
                    rule: threat_name.clone(),
                    path: path.to_string_lossy().into_owned(),
                    detail: "Matched blocked threat hash cache".into(),
                });
            }
        }

        // 2. Fast in-memory Pattern/YARA scan
        // Skip verified Authenticode / Windows OS catalog-signed non-LOLBin binaries
        // (cached by `(path, size, mtime)`).
        if cfg.yara_enabled
            && !is_trusted_microsoft_signed(path)
            && let Ok(rules) = self.yara_rules.lock().map(|g| Arc::clone(&g))
            && let Some(hit) = scan_single_file_yara_set(path, &rules)
        {
            return Some(hit);
        }

        // 3. PID-verified resident Housecat Security Engine fast-scan daemon (5-15 ms)
        if cfg.engine_enabled && !cfg.low_memory_mode {
            let daemon_running = self
                .daemon_status
                .lock()
                .ok()
                .is_some_and(|s| *s == DaemonStatus::Running);
            if daemon_running && let Some(hit) = scan_file_via_daemon(path) {
                return Some(hit);
            }
        }

        None
    }
}

pub struct RealtimeAvEngine {
    shared: Arc<SharedState>,
    threads: Vec<JoinHandle<()>>,
    done_rx: Option<mpsc::Receiver<()>>,
    worker_count: usize,
}

impl RealtimeAvEngine {
    pub fn start(
        mut initial: RealtimeConfig,
        on_alert: impl Fn(&ProtectionEvent) + Send + Sync + 'static,
    ) -> Self {
        // Always evaluate third-party AV coexistence on every start (including
        // post-MSI service restarts) before the daemon supervisor can spawn clamd.
        if !initial.low_memory_user_override
            && crate::av_coexistence::detect_running().has_third_party_av()
        {
            initial.low_memory_mode = true;
            if daemon_ping() {
                stop_resident_daemon();
            }
        }
        let initial_daemon_status = if initial.low_memory_mode {
            DaemonStatus::LowMemoryMode
        } else {
            DaemonStatus::Stopped
        };
        let shared = Arc::new(SharedState {
            config: Mutex::new(initial),
            exclusions: Mutex::new(Exclusions::load()),
            yara_rules: Mutex::new(load_yara_ruleset()),
            daemon_status: Mutex::new(initial_daemon_status),
            watched_folders: Mutex::new(Vec::new()),
            clean_cache: Mutex::new(HashMap::new()),
            threat_hashes: Mutex::new(HashMap::new()),
            recent_events: Mutex::new(VecDeque::new()),
            last_scanned_file: Mutex::new(None),
            last_scanned_process: Mutex::new(None),
            files_scanned: AtomicU64::new(0),
            processes_inspected: AtomicU64::new(0),
            threats_blocked: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            on_alert: Box::new(on_alert),
        });

        let mut threads = Vec::new();
        let (done_tx, done_rx) = mpsc::sync_channel::<()>(4);

        // 1. Resident Engine Daemon Supervisor
        {
            let s = Arc::clone(&shared);
            let tx = done_tx.clone();
            if let Ok(h) = thread::Builder::new()
                .name("hck-av-daemon".into())
                .spawn(move || {
                    daemon_supervisor_loop(s);
                    let _ = tx.send(());
                })
            {
                threads.push(h);
            }
        }

        // 2. Real-Time File Shield
        {
            let s = Arc::clone(&shared);
            let tx = done_tx.clone();
            if let Ok(h) = thread::Builder::new()
                .name("hck-av-fileshield".into())
                .spawn(move || {
                    file_shield_loop(s);
                    let _ = tx.send(());
                })
            {
                threads.push(h);
            }
        }

        // 3. Proactive Execution Blocker (ETW + StartWatcher reconciliation)
        {
            let s = Arc::clone(&shared);
            let tx = done_tx;
            if let Ok(h) = thread::Builder::new()
                .name("hck-av-execblock".into())
                .spawn(move || {
                    execution_blocker_loop(s);
                    let _ = tx.send(());
                })
            {
                threads.push(h);
            }
        }

        let worker_count = threads.len();
        Self {
            shared,
            threads,
            done_rx: Some(done_rx),
            worker_count,
        }
    }

    pub fn update_config(&self, cfg: RealtimeConfig) {
        if let Ok(mut c) = self.shared.config.lock() {
            *c = cfg;
        }
    }

    pub fn config(&self) -> RealtimeConfig {
        self.shared
            .config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    pub fn reload_rules(&self) {
        let rules = load_yara_ruleset();
        if let Ok(mut r) = self.shared.yara_rules.lock() {
            *r = rules;
        }
        av::reload_resident_daemon();
    }

    pub fn reload_exclusions(&self) {
        let ex = Exclusions::load();
        if let Ok(mut e) = self.shared.exclusions.lock() {
            *e = ex;
        }
    }

    pub fn stats(&self) -> RealtimeStats {
        let cfg = self.config();
        let daemon_status = self
            .shared
            .daemon_status
            .lock()
            .map(|s| *s)
            .unwrap_or(DaemonStatus::Stopped);
        let watched_folders = self
            .shared
            .watched_folders
            .lock()
            .map(|w| w.clone())
            .unwrap_or_default();
        let recent_events = self
            .shared
            .recent_events
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        let last_scanned_file = self
            .shared
            .last_scanned_file
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let last_scanned_process = self
            .shared
            .last_scanned_process
            .lock()
            .ok()
            .and_then(|g| g.clone());
        RealtimeStats {
            file_shield_active: cfg.file_shield,
            execution_blocker_active: cfg.execution_blocker,
            daemon_status,
            watched_folders,
            files_scanned: self.shared.files_scanned.load(Ordering::Relaxed),
            processes_inspected: self.shared.processes_inspected.load(Ordering::Relaxed),
            threats_blocked: self.shared.threats_blocked.load(Ordering::Relaxed),
            recent_events,
            last_scanned_file,
            last_scanned_process,
        }
    }
}

impl Drop for RealtimeAvEngine {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        // Wait up to 2.0s total for worker loops to exit cleanly; if a single
        // thread is still inside an external disk/socket syscall, detach rather
        // than blocking `SERVICE_CONTROL_STOP` or MSI upgrades indefinitely.
        let deadline = Instant::now() + Duration::from_millis(2000);
        let mut exited = 0usize;
        if let Some(rx) = self.done_rx.take() {
            while exited < self.worker_count {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match rx.recv_timeout(deadline - now) {
                    Ok(()) => exited += 1,
                    Err(_) => break,
                }
            }
        }
        if exited == self.worker_count {
            for h in self.threads.drain(..) {
                let _ = h.join();
            }
        } else {
            self.threads.clear();
        }
        if daemon_ping() {
            stop_resident_daemon();
        }
    }
}

fn daemon_supervisor_loop(shared: Arc<SharedState>) {
    let mut last_launch = Instant::now() - Duration::from_secs(60);
    while !shared.stop.load(Ordering::Relaxed) {
        let cfg = shared.config.lock().map(|c| c.clone()).ok();
        if let Some(mut cfg) = cfg {
            if !cfg.low_memory_user_override
                && !cfg.low_memory_mode
                && crate::av_coexistence::detect_running().has_third_party_av()
            {
                cfg.low_memory_mode = true;
                if let Ok(mut guard) = shared.config.lock()
                    && !guard.low_memory_user_override
                {
                    guard.low_memory_mode = true;
                }
            }
            let want_daemon = cfg.engine_enabled
                && !cfg.low_memory_mode
                && (cfg.file_shield || cfg.execution_blocker);
            let status = if cfg.low_memory_mode {
                if daemon_ping() {
                    stop_resident_daemon();
                }
                DaemonStatus::LowMemoryMode
            } else if !want_daemon {
                if daemon_ping() {
                    stop_resident_daemon();
                }
                DaemonStatus::Stopped
            } else {
                match verify_resident_daemon_owner() {
                    ListenerVerification::Impostor(_) => DaemonStatus::ImpostorBlocked,
                    ListenerVerification::Verified(_) if daemon_ping() => DaemonStatus::Running,
                    _ if last_launch.elapsed() >= Duration::from_secs(20) => {
                        last_launch = Instant::now();
                        start_resident_daemon_with_override(cfg.low_memory_user_override)
                            .unwrap_or(DaemonStatus::Stopped)
                    }
                    _ => DaemonStatus::Starting,
                }
            };
            if let Ok(mut st) = shared.daemon_status.lock() {
                *st = status;
            }
        }
        for _ in 0..30 {
            if shared.stop.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn file_shield_loop(shared: Arc<SharedState>) {
    let mut active_paths: Vec<PathBuf> = Vec::new();
    let mut watchers: Vec<DirWatcher> = Vec::new();
    let (mut _tx, mut rx) = mpsc::channel::<FsEvent>();
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();

    while !shared.stop.load(Ordering::Relaxed) {
        let cfg = match shared.config.lock() {
            Ok(c) => c.clone(),
            Err(_) => break,
        };

        let desired_paths = if cfg.file_shield {
            effective_watched_paths(&cfg.extra_watched_paths)
        } else {
            Vec::new()
        };

        if desired_paths != active_paths {
            watchers.clear();
            let (new_tx, new_rx) = mpsc::channel();
            let mut mounted = Vec::new();
            for p in &desired_paths {
                if let Ok(w) = DirWatcher::watch(p, new_tx.clone()) {
                    watchers.push(w);
                    mounted.push(p.to_string_lossy().into_owned());
                }
            }
            _tx = new_tx;
            rx = new_rx;
            active_paths = desired_paths;
            if let Ok(mut wf) = shared.watched_folders.lock() {
                *wf = mounted;
            }
        }

        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(ev) => {
                if pending.len() < MAX_PENDING_SHIELD_FILES
                    && !is_trusted_internal_data_path(&ev.path)
                    && !should_ignore_realtime_shield_event(&ev.path)
                {
                    pending.insert(ev.path, Instant::now());
                }
                while let Ok(ev2) = rx.try_recv() {
                    if shared.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if pending.len() < MAX_PENDING_SHIELD_FILES
                        && !is_trusted_internal_data_path(&ev2.path)
                        && !should_ignore_realtime_shield_event(&ev2.path)
                    {
                        pending.insert(ev2.path, Instant::now());
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                thread::sleep(Duration::from_millis(150));
            }
        }

        if shared.stop.load(Ordering::Relaxed) {
            break;
        }

        let now = Instant::now();
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, ts)| now.duration_since(**ts) >= Duration::from_millis(180))
            .take(MAX_READY_BATCH_PER_TICK)
            .map(|(p, _)| p.clone())
            .collect();

        for path in ready {
            if shared.stop.load(Ordering::Relaxed) {
                break;
            }
            pending.remove(&path);
            if !cfg.file_shield {
                continue;
            }
            // If a writer (such as `link.exe` or a browser finishing a file write)
            // still holds an active write handle, defer scanning until closed.
            if path.is_file() && wtm_sys::crypto::open_read_locked(&path).is_err() {
                continue;
            }
            inspect_disk_file(&shared, &path, &cfg);
        }
    }

    drop(watchers);
}

fn inspect_disk_file(shared: &SharedState, path: &Path, cfg: &RealtimeConfig) {
    if is_trusted_internal_data_path(path) || is_trusted_own_binary(path) {
        return;
    }
    if let Ok(ex) = shared.exclusions.lock()
        && ex.is_excluded(path, None)
    {
        return;
    }
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SCAN_FILE_BYTES {
        return;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let fp = (meta.len(), mtime);
    if shared.is_cached_clean(path, fp) {
        return;
    }

    shared.files_scanned.fetch_add(1, Ordering::Relaxed);
    let motw = has_mark_of_the_web(path);
    let file_display = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_owned();
    let now_s = now_unix();

    if let Some(hit) = shared.scan_file_now(path, cfg) {
        if let Ok(mut g) = shared.last_scanned_file.lock() {
            *g = Some(LastScanned {
                name: file_display,
                path: path.display().to_string(),
                verdict: format!("Threat: {}", hit.rule),
                unix_secs: now_s,
            });
        }
        let sha256 = file_sha256_hex(path).unwrap_or_default();
        if !sha256.is_empty()
            && let Ok(mut th) = shared.threat_hashes.lock()
        {
            th.insert(sha256.clone(), hit.rule.clone());
        }
        let action = if cfg.auto_quarantine {
            match QuarantineVault::open_default()
                .and_then(|v| v.quarantine_file(path, &hit.rule, &hit.engine, "Quarantined"))
            {
                Ok(_) => "Quarantined".to_owned(),
                Err(e) => format!("Quarantine failed: {e}"),
            }
        } else {
            "Detected (Auto-Quarantine Off)".to_owned()
        };
        shared.threats_blocked.fetch_add(1, Ordering::Relaxed);
        shared.record_event(ProtectionEvent {
            detected_at_unix: now_s,
            kind: if motw {
                "Malicious Download Blocked".into()
            } else {
                "File Threat Blocked".into()
            },
            threat_name: hit.rule,
            engine: hit.engine,
            path: path.to_string_lossy().into_owned(),
            action,
            sha256,
            motw,
        });
    } else {
        if let Ok(mut g) = shared.last_scanned_file.lock() {
            *g = Some(LastScanned {
                name: file_display,
                path: path.display().to_string(),
                verdict: "Clean".into(),
                unix_secs: now_s,
            });
        }
        shared.mark_cached_clean(path, fp);
    }
}

fn execution_blocker_loop(shared: Arc<SharedState>) {
    let mut watcher = StartWatcher::new();
    // Warm up baseline with already-running processes so we only inspect new launches.
    let _ = watcher.poll();
    let own_pid = std::process::id();
    let mut trusted_windows_bins: HashMap<String, FileFingerprint> = HashMap::new();
    let mut inspected_instances: HashSet<(u32, i64)> = HashSet::new();

    // Real-time sub-millisecond ETW subscription when running elevated / as LocalSystem.
    let (etw_tx, etw_rx) = mpsc::sync_channel::<u32>(512);
    let _etw_tracer = ProcessStartTracer::start(etw_tx).ok();
    let etw_active = _etw_tracer.is_some();
    let wait_interval = if etw_active {
        Duration::from_millis(500)
    } else {
        Duration::from_millis(120)
    };
    let reconcile_every = Duration::from_secs(3);
    let mut last_reconcile = Instant::now();

    while !shared.stop.load(Ordering::Relaxed) {
        let mut fast_etw_pids = Vec::new();
        match etw_rx.recv_timeout(wait_interval) {
            Ok(pid) => {
                if pid > 4 {
                    fast_etw_pids.push(pid);
                }
                while let Ok(more) = etw_rx.try_recv() {
                    if more > 4 {
                        fast_etw_pids.push(more);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                thread::sleep(Duration::from_millis(120));
            }
        }

        let cfg = match shared.config.lock() {
            Ok(c) => c.clone(),
            Err(_) => break,
        };
        if !cfg.execution_blocker {
            if !etw_active || last_reconcile.elapsed() >= reconcile_every {
                let _ = watcher.poll();
                last_reconcile = Instant::now();
            }
            continue;
        }

        if inspected_instances.len() > 8192 {
            inspected_instances.clear();
        }

        // 1. Immediate sub-millisecond inspection for PIDs delivered by ETW before
        // even paying for a full system process snapshot!
        for pid in fast_etw_pids {
            if shared.stop.load(Ordering::Relaxed) {
                break;
            }
            inspect_newly_started_pid(
                &shared,
                &cfg,
                pid,
                None,
                own_pid,
                &mut trusted_windows_bins,
                &mut inspected_instances,
            );
        }

        if shared.stop.load(Ordering::Relaxed) {
            break;
        }

        // 2. Reconcile with StartWatcher periodically (every 3s when kernel ETW
        // is active, or each cycle in non-ETW fallback mode) so we don't hammer
        // `NtQuerySystemInformation` 5+ times per second while ETW is streaming.
        if (!etw_active || last_reconcile.elapsed() >= reconcile_every)
            && let Ok(started) = watcher.poll()
        {
            last_reconcile = Instant::now();
            for proc_info in started {
                if shared.stop.load(Ordering::Relaxed) {
                    break;
                }
                inspect_newly_started_pid(
                    &shared,
                    &cfg,
                    proc_info.pid,
                    Some(proc_info.parent_pid),
                    own_pid,
                    &mut trusted_windows_bins,
                    &mut inspected_instances,
                );
            }
        }
    }
}

fn inspect_newly_started_pid(
    shared: &SharedState,
    cfg: &RealtimeConfig,
    pid: u32,
    known_parent: Option<u32>,
    own_pid: u32,
    trusted_windows_bins: &mut HashMap<String, FileFingerprint>,
    inspected_instances: &mut HashSet<(u32, i64)>,
) {
    if pid <= 4 || pid == own_pid {
        return;
    }
    let Ok(query_handle) = ProcessHandle::open(pid, Access::QUERY) else {
        return;
    };
    let create_time = query_handle.create_time().unwrap_or(0);
    if create_time != 0 && !inspected_instances.insert((pid, create_time)) {
        return;
    }
    let Ok(img) = query_handle.image_path() else {
        return;
    };
    if img.is_empty() {
        return;
    }
    let image_path = PathBuf::from(&img);
    drop(query_handle);

    // Path-anchored self-exclusion (rejects impostor `Downloads\hck.exe`!).
    if is_trusted_own_binary(&image_path) || is_trusted_internal_data_path(&image_path) {
        return;
    }
    if known_parent == Some(own_pid) {
        return;
    }
    if let Some(ppid) = known_parent
        && ppid > 4
        && let Ok(parent_h) = ProcessHandle::open(ppid, Access::QUERY)
        && let Ok(parent_img) = parent_h.image_path()
    {
        let parent_path = PathBuf::from(&parent_img);
        if is_trusted_own_binary(&parent_path) {
            return;
        }
    }
    if let Ok(ex) = shared.exclusions.lock()
        && ex.is_excluded(&image_path, None)
    {
        return;
    }

    let Ok(meta) = fs::metadata(&image_path) else {
        return;
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let fp = (meta.len(), mtime);

    let lower = image_path.to_string_lossy().to_ascii_lowercase();
    // Fast-path skip Microsoft-signed Windows system executables, fingerprinted by (size, mtime).
    if trusted_windows_bins.get(&lower) == Some(&fp) {
        return;
    }
    if (lower.starts_with(r"c:\windows\system32\") || lower.starts_with(r"c:\windows\syswow64\"))
        && is_trusted_microsoft_signed(&image_path)
    {
        if trusted_windows_bins.len() >= 2048 {
            trusted_windows_bins.clear();
        }
        trusted_windows_bins.insert(lower, fp);
        return;
    }

    if shared.is_cached_clean(&image_path, fp) {
        return;
    }

    shared.processes_inspected.fetch_add(1, Ordering::Relaxed);
    let pname = image_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("process")
        .to_owned();
    let now_s = now_unix();

    // Suspend-Scan-Resume/Terminate
    let handle = ProcessHandle::open(
        pid,
        Access::SUSPEND_RESUME | Access::TERMINATE | Access::QUERY,
    )
    .ok();
    let is_critical = handle
        .as_ref()
        .and_then(|p| p.is_critical().ok())
        .unwrap_or(false);
    if is_critical {
        return;
    }
    let suspended = handle.as_ref().is_some_and(|p| p.suspend().is_ok());

    if let Some(det) = shared.scan_file_now(&image_path, cfg) {
        if let Ok(mut g) = shared.last_scanned_process.lock() {
            *g = Some(LastScanned {
                name: format!("{pname} (PID {pid})"),
                path: image_path.display().to_string(),
                verdict: format!("Blocked: {}", det.rule),
                unix_secs: now_s,
            });
        }
        let terminated = handle.as_ref().is_some_and(|p| p.terminate(1).is_ok());
        drop(handle);
        thread::sleep(Duration::from_millis(80));

        let sha256 = file_sha256_hex(&image_path).unwrap_or_default();
        if !sha256.is_empty()
            && let Ok(mut th) = shared.threat_hashes.lock()
        {
            th.insert(sha256.clone(), det.rule.clone());
        }
        let action = if cfg.auto_quarantine {
            match QuarantineVault::open_default().and_then(|v| {
                v.quarantine_file(
                    &image_path,
                    &det.rule,
                    &det.engine,
                    if terminated {
                        "Terminated & Quarantined"
                    } else {
                        "Quarantined"
                    },
                )
            }) {
                Ok(_) if terminated => "Terminated & Quarantined".to_owned(),
                Ok(_) => "Quarantined".to_owned(),
                Err(e) if terminated => format!("Terminated (quarantine error: {e})"),
                Err(e) => format!("Detection logged (error: {e})"),
            }
        } else if terminated {
            "Terminated (Auto-Quarantine Off)".to_owned()
        } else {
            "Detected".to_owned()
        };

        shared.threats_blocked.fetch_add(1, Ordering::Relaxed);
        shared.record_event(ProtectionEvent {
            detected_at_unix: now_s,
            kind: "Malicious Execution Blocked".into(),
            threat_name: det.rule,
            engine: det.engine,
            path: image_path.to_string_lossy().into_owned(),
            action,
            sha256,
            motw: has_mark_of_the_web(&image_path),
        });
    } else {
        if suspended && let Some(ref p) = handle {
            let _ = p.resume();
        }
        if let Ok(mut g) = shared.last_scanned_process.lock() {
            *g = Some(LastScanned {
                name: format!("{pname} (PID {pid})"),
                path: image_path.display().to_string(),
                verdict: "Clean".into(),
                unix_secs: now_s,
            });
        }
        shared.mark_cached_clean(&image_path, fp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_filter_skips_local_cargo_and_compiler_artifacts_but_keeps_user_downloads() {
        assert!(should_ignore_realtime_shield_event(Path::new(
            r"C:\Users\login\Documents\TaskCat\housecat-taskman\target\release\housecat-taskman.exe"
        )));
        assert!(should_ignore_realtime_shield_event(Path::new(
            r"C:\Users\login\Documents\TaskCat\housecat-taskman\target\debug\deps\wtm_core-1234.exe"
        )));
        assert!(should_ignore_realtime_shield_event(Path::new(
            r"C:\Users\login\Documents\TaskCat\housecat-taskman\dist\HousecatTaskMan-3.2.1-x64.wixpdb"
        )));
        assert!(should_ignore_realtime_shield_event(Path::new(
            r"C:\Users\login\Documents\TaskCat\housecat-taskman\dist\security\db\main.cvd"
        )));
        assert!(!should_ignore_realtime_shield_event(Path::new(
            r"C:\Users\login\Downloads\invoice_payload.exe"
        )));
        assert!(!should_ignore_realtime_shield_event(Path::new(
            r"C:\Users\login\Documents\quarterly_report.vbs"
        )));
    }
}
