//! Safe, reversible Quarantine Vault and Exclusions manager for Housecat Anti-Virus.
//!
//! Quarantined files are moved out of their original locations and stored as
//! XOR-obfuscated `.hckq` payloads with a fixed magic header so neither Windows,
//! malware, nor third-party AV products can execute or double-trigger on them.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::virustotal::file_sha256_hex;

const HCKQ_MAGIC: &[u8; 5] = b"HCKQ\x01";
const HCKQ_KEY: &[u8] = b"HousecatTaskManQuarantineShield!";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub threat_name: String,
    pub engine: String,
    pub detected_at_unix: u64,
    pub size_bytes: u64,
    pub action: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct QuarantineIndex {
    items: Vec<QuarantineItem>,
}

/// User-configured exclusions (file paths, folder prefixes, or SHA-256 hashes).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exclusions {
    pub paths: Vec<String>,
    pub sha256s: Vec<String>,
}

impl Exclusions {
    pub fn config_path() -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("exclusions.json"),
        )
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let Some(path) = Self::config_path() else {
            return Err("LOCALAPPDATA is not set".into());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, json).map_err(|e| e.to_string())
    }

    pub fn add_path(&mut self, path: &str) {
        let norm = normalize_path(path);
        if norm.is_empty() {
            return;
        }
        if !self.paths.iter().any(|p| normalize_path(p) == norm) {
            self.paths.push(path.trim().to_owned());
        }
    }

    pub fn remove_path(&mut self, path: &str) {
        let norm = normalize_path(path);
        self.paths.retain(|p| normalize_path(p) != norm);
    }

    pub fn add_sha256(&mut self, hash: &str) {
        let h = hash.trim().to_ascii_lowercase();
        if h.len() == 64 && !self.sha256s.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
            self.sha256s.push(h);
        }
    }

    pub fn remove_sha256(&mut self, hash: &str) {
        let h = hash.trim().to_ascii_lowercase();
        self.sha256s.retain(|x| !x.eq_ignore_ascii_case(&h));
    }

    /// Returns true if `path` matches an excluded file or falls under an excluded
    /// directory, or if `sha256` (when provided) is in the trusted hash list.
    pub fn is_excluded(&self, path: &Path, sha256: Option<&str>) -> bool {
        let target = normalize_path(&path.to_string_lossy());
        for entry in &self.paths {
            let norm = normalize_path(entry);
            if norm.is_empty() {
                continue;
            }
            if target == norm {
                return true;
            }
            let prefix = if norm.ends_with('\\') {
                norm
            } else {
                format!("{norm}\\")
            };
            if target.starts_with(&prefix) {
                return true;
            }
        }
        if let Some(h) = sha256
            && !h.is_empty()
            && self.sha256s.iter().any(|x| x.eq_ignore_ascii_case(h))
        {
            return true;
        }
        false
    }
}

fn normalize_path(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn xor_transform(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        out.push(b ^ HCKQ_KEY[i % HCKQ_KEY.len()]);
    }
    out
}

pub fn default_vault_dir() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    Some(
        PathBuf::from(local)
            .join("HousecatTaskMan")
            .join("quarantine"),
    )
}

#[derive(Debug, Clone)]
pub struct QuarantineVault {
    dir: PathBuf,
}

impl QuarantineVault {
    pub fn open_default() -> Result<Self, String> {
        let dir = default_vault_dir().ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
        Self::open_at(dir)
    }

    pub fn open_at(dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create quarantine dir: {e}"))?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("quarantine.json")
    }

    fn payload_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.hckq"))
    }

    fn load_index(&self) -> QuarantineIndex {
        let Ok(bytes) = fs::read(self.index_path()) else {
            return QuarantineIndex::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    fn save_index(&self, idx: &QuarantineIndex) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(idx).map_err(|e| e.to_string())?;
        fs::write(self.index_path(), json).map_err(|e| e.to_string())
    }

    pub fn list(&self) -> Vec<QuarantineItem> {
        let mut items = self.load_index().items;
        items.sort_by(|a, b| b.detected_at_unix.cmp(&a.detected_at_unix));
        items
    }

    /// Moves `path` into the quarantine vault as an obfuscated `.hckq` blob and
    /// removes the original file from disk.
    pub fn quarantine_file(
        &self,
        path: &Path,
        threat_name: &str,
        engine: &str,
        action: &str,
    ) -> Result<QuarantineItem, String> {
        let bytes = fs::read(path)
            .map_err(|e| format!("cannot read threat file {}: {e}", path.display()))?;
        let sha256 = file_sha256_hex(path).unwrap_or_default();
        let size_bytes = bytes.len() as u64;
        let now = now_unix();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let id = format!("{now}-{nanos:09}");

        let mut payload = Vec::with_capacity(HCKQ_MAGIC.len() + bytes.len());
        payload.extend_from_slice(HCKQ_MAGIC);
        payload.extend_from_slice(&xor_transform(&bytes));
        fs::write(self.payload_path(&id), &payload)
            .map_err(|e| format!("cannot write quarantine payload: {e}"))?;

        // Remove original file (brief retry loop in case a scanner/browser just closed it).
        let mut removed = false;
        let mut last_err = String::new();
        for _ in 0..5 {
            match fs::remove_file(path) {
                Ok(()) => {
                    removed = true;
                    break;
                }
                Err(e) => {
                    last_err = e.to_string();
                    std::thread::sleep(std::time::Duration::from_millis(60));
                }
            }
        }
        if !removed {
            // Roll back payload if original couldn't be removed.
            let _ = fs::remove_file(self.payload_path(&id));
            return Err(format!(
                "quarantined copy written, but could not remove {}: {last_err}",
                path.display()
            ));
        }

        let item = QuarantineItem {
            id,
            original_path: path.to_string_lossy().into_owned(),
            sha256,
            threat_name: threat_name.to_owned(),
            engine: engine.to_owned(),
            detected_at_unix: now,
            size_bytes,
            action: action.to_owned(),
        };

        let mut idx = self.load_index();
        idx.items.push(item.clone());
        self.save_index(&idx)?;
        Ok(item)
    }

    /// Restores a quarantined file back to its original path and removes it from
    /// the vault.
    pub fn restore(&self, id: &str) -> Result<PathBuf, String> {
        let mut idx = self.load_index();
        let pos = idx
            .items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| format!("quarantine item {id} not found"))?;
        let item = idx.items[pos].clone();
        let payload_path = self.payload_path(id);
        let raw = fs::read(&payload_path)
            .map_err(|e| format!("cannot read quarantine payload: {e}"))?;
        if !raw.starts_with(HCKQ_MAGIC) {
            return Err("corrupt quarantine payload header".into());
        }
        let plain = xor_transform(&raw[HCKQ_MAGIC.len()..]);
        let dest = PathBuf::from(&item.original_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create restore folder: {e}"))?;
        }
        fs::write(&dest, plain).map_err(|e| format!("cannot restore {}: {e}", dest.display()))?;
        let _ = fs::remove_file(&payload_path);
        idx.items.remove(pos);
        self.save_index(&idx)?;
        Ok(dest)
    }

    /// Permanently deletes a single quarantined item.
    pub fn delete(&self, id: &str) -> Result<(), String> {
        let mut idx = self.load_index();
        idx.items.retain(|i| i.id != id);
        let _ = fs::remove_file(self.payload_path(id));
        self.save_index(&idx)
    }

    /// Permanently deletes every item in the quarantine vault.
    pub fn empty(&self) -> Result<usize, String> {
        let idx = self.load_index();
        let count = idx.items.len();
        for item in &idx.items {
            let _ = fs::remove_file(self.payload_path(&item.id));
        }
        self.save_index(&QuarantineIndex::default())?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_obfuscates_and_restores_exact_bytes() {
        let root = std::env::temp_dir().join(format!("hck-qtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vault_dir = root.join("vault");
        let work_dir = root.join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let sample = work_dir.join("suspect.bin");
        let original_bytes = b"MALWARE-TEST-PAYLOAD-1234567890";
        fs::write(&sample, original_bytes).unwrap();

        let vault = QuarantineVault::open_at(vault_dir.clone()).unwrap();
        let item = vault
            .quarantine_file(&sample, "Test.Threat", "Housecat Security Engine", "Quarantined")
            .unwrap();

        assert!(!sample.exists(), "original file should be removed");
        let payload = fs::read(vault_dir.join(format!("{}.hckq", item.id))).unwrap();
        assert!(payload.starts_with(HCKQ_MAGIC));
        assert!(
            !payload.windows(original_bytes.len()).any(|w| w == original_bytes),
            "quarantined payload must be obfuscated"
        );
        assert_eq!(vault.list().len(), 1);

        let restored = vault.restore(&item.id).unwrap();
        assert_eq!(restored, sample);
        assert_eq!(fs::read(&sample).unwrap(), original_bytes);
        assert!(vault.list().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusions_match_exact_file_folder_and_hash() {
        let mut ex = Exclusions::default();
        ex.add_path(r"C:\Tools\Safe");
        ex.add_path(r"C:\Temp\allowed.exe");
        ex.add_sha256("a".repeat(64).as_str());

        assert!(ex.is_excluded(Path::new(r"C:\Tools\Safe\sub\app.exe"), None));
        assert!(ex.is_excluded(Path::new(r"C:\Temp\allowed.exe"), None));
        assert!(!ex.is_excluded(Path::new(r"C:\Tools\Safe2\app.exe"), None));
        assert!(ex.is_excluded(Path::new(r"C:\Other\file.exe"), Some(&"a".repeat(64))));
    }
}
