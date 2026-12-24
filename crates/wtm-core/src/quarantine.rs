//! Safe, reversible, authenticated AES-256-GCM Quarantine Vault and Exclusions
//! manager for Housecat Anti-Virus.
//!
//! Quarantined files are moved out of their original locations and encrypted
//! at rest with **AES-256-GCM** (`HCKQ\x02` header, 12-byte random CSPRNG nonce,
//! 16-byte authentication tag, and ciphertext binding `id:sha256` as AAD) using
//! a random 256-bit vault master key sealed via Windows DPAPI (`vault.key`).
//!
//! Legacy `HCKQ\x01` items remain restorable so existing user quarantines
//! survive upgrades seamlessly.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const HCKQ_V1_MAGIC: &[u8; 5] = b"HCKQ\x01";
const HCKQ_V1_LEGACY_KEY: &[u8] = b"HousecatTaskManQuarantineShield!";

const HCKQ_V2_MAGIC: &[u8; 5] = b"HCKQ\x02";
const VAULT_DPAPI_ENTROPY: &[u8] = b"HousecatTaskMan.QuarantineVault.v2";
const INDEX_AAD: &[u8] = b"HousecatTaskMan.QuarantineIndex.v2";
/// `SYSTEM` and `Administrators` full control (`%ProgramData%` vault key & files).
const SYSTEM_VAULT_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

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

/// User- and admin-configured exclusions (file paths, folder prefixes, or SHA-256 hashes).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exclusions {
    pub paths: Vec<String>,
    pub sha256s: Vec<String>,
}

impl Exclusions {
    pub fn system_config_path() -> Option<PathBuf> {
        let pd = std::env::var("ProgramData").ok()?;
        Some(
            PathBuf::from(pd)
                .join("HousecatTaskMan")
                .join("exclusions.json"),
        )
    }

    pub fn config_path() -> Option<PathBuf> {
        if wtm_sys::shell::is_elevated().unwrap_or(false)
            && let Some(sys) = Self::system_config_path()
        {
            return Some(sys);
        }
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("exclusions.json"),
        )
    }

    pub fn load() -> Self {
        let mut combined = Self::default();
        for path in [Self::system_config_path(), Self::user_config_path()]
            .into_iter()
            .flatten()
        {
            if let Ok(bytes) = fs::read(&path)
                && let Ok(parsed) = serde_json::from_slice::<Self>(&bytes)
            {
                for p in parsed.paths {
                    combined.add_path(&p);
                }
                for h in parsed.sha256s {
                    combined.add_sha256(&h);
                }
            }
        }
        combined
    }

    fn user_config_path() -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("exclusions.json"),
        )
    }

    pub fn save(&self) -> Result<(), String> {
        let Some(path) = Self::config_path() else {
            return Err("Neither ProgramData nor LOCALAPPDATA is set".into());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })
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

fn legacy_xor_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        out.push(b ^ HCKQ_V1_LEGACY_KEY[i % HCKQ_V1_LEGACY_KEY.len()]);
    }
    out
}

/// Machine-wide quarantine vault directory (`%ProgramData%\HousecatTaskMan\quarantine`),
/// used by `wtm-service` and elevated sessions.
pub fn system_vault_dir() -> Option<PathBuf> {
    let pd = std::env::var("ProgramData").ok()?;
    Some(
        PathBuf::from(pd)
            .join("HousecatTaskMan")
            .join("quarantine"),
    )
}

/// Per-user fallback vault directory (`%LOCALAPPDATA%\HousecatTaskMan\quarantine`),
/// used only when running unelevated without `wtm-service`.
pub fn default_vault_dir() -> Option<PathBuf> {
    if wtm_sys::shell::is_elevated().unwrap_or(false)
        && let Some(sys) = system_vault_dir()
    {
        return Some(sys);
    }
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
    machine_scope: bool,
}

impl QuarantineVault {
    pub fn open_system() -> Result<Self, String> {
        let dir = system_vault_dir().ok_or_else(|| "ProgramData is not set".to_owned())?;
        Self::open_with_scope(dir, true)
    }

    pub fn open_default() -> Result<Self, String> {
        let elevated = wtm_sys::shell::is_elevated().unwrap_or(false);
        if elevated && let Some(sys) = system_vault_dir() {
            return Self::open_with_scope(sys, true);
        }
        let dir = default_vault_dir().ok_or_else(|| "LOCALAPPDATA is not set".to_owned())?;
        Self::open_with_scope(dir, false)
    }

    pub fn open_at(dir: PathBuf) -> Result<Self, String> {
        Self::open_with_scope(dir, false)
    }

    fn open_with_scope(dir: PathBuf, machine_scope: bool) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create quarantine dir: {e}"))?;
        if machine_scope {
            let _ = wtm_sys::security::set_dacl(&dir, SYSTEM_VAULT_SDDL);
        }
        let vault = Self { dir, machine_scope };
        vault.migrate_legacy_index_if_present();
        Ok(vault)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("vault.key")
    }

    fn encrypted_index_path(&self) -> PathBuf {
        self.dir.join("quarantine.idx")
    }

    fn legacy_index_path(&self) -> PathBuf {
        self.dir.join("quarantine.json")
    }

    fn payload_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.hckq"))
    }

    fn load_or_create_key(&self) -> Result<[u8; 32], String> {
        let kp = self.key_path();
        if let Ok(sealed) = fs::read(&kp)
            && let Ok(raw) = wtm_sys::dpapi::unprotect(&sealed, VAULT_DPAPI_ENTROPY)
            && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
        {
            return Ok(arr);
        }

        let mut key = [0u8; 32];
        wtm_sys::crypto::random_bytes(&mut key)
            .map_err(|e| format!("CSPRNG failure creating quarantine key: {e}"))?;
        let sealed = if self.machine_scope {
            wtm_sys::dpapi::protect_machine(&key, VAULT_DPAPI_ENTROPY)
        } else {
            wtm_sys::dpapi::protect(&key, VAULT_DPAPI_ENTROPY)
        }
        .map_err(|e| format!("DPAPI failure sealing quarantine key: {e}"))?;

        let tmp = kp.with_extension("key.tmp");
        if self.machine_scope {
            use std::io::Write;
            let mut f = wtm_sys::security::create_private(&tmp, SYSTEM_VAULT_SDDL)
                .map_err(|e| format!("cannot create protected vault key: {e}"))?;
            f.write_all(&sealed)
                .map_err(|e| format!("cannot write vault key: {e}"))?;
        } else {
            fs::write(&tmp, &sealed).map_err(|e| format!("cannot write vault key: {e}"))?;
        }
        fs::rename(&tmp, &kp).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot finalize vault key: {e}")
        })?;
        Ok(key)
    }

    fn encrypt_v2(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
        let key = self.load_or_create_key()?;
        let mut nonce = [0u8; 12];
        wtm_sys::crypto::random_bytes(&mut nonce).map_err(|e| e.to_string())?;
        let (ct, tag) = wtm_sys::crypto::aes256_gcm_encrypt(&key, &nonce, aad, plain)
            .map_err(|e| format!("AES-256-GCM encryption error: {e}"))?;
        let mut out = Vec::with_capacity(HCKQ_V2_MAGIC.len() + 12 + 16 + ct.len());
        out.extend_from_slice(HCKQ_V2_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn decrypt_v2(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, String> {
        const HEADER_LEN: usize = 5 + 12 + 16;
        if !blob.starts_with(HCKQ_V2_MAGIC) || blob.len() < HEADER_LEN {
            return Err("invalid HCKQ v2 header".into());
        }
        let key = self.load_or_create_key()?;
        let nonce: [u8; 12] = blob[5..17].try_into().map_err(|_| "bad nonce")?;
        let tag: [u8; 16] = blob[17..33].try_into().map_err(|_| "bad tag")?;
        let ct = &blob[HEADER_LEN..];
        wtm_sys::crypto::aes256_gcm_decrypt(&key, &nonce, aad, ct, &tag)
            .map_err(|_| "quarantine payload failed AES-256-GCM integrity verification".into())
    }

    fn migrate_legacy_index_if_present(&self) {
        let legacy = self.legacy_index_path();
        if !self.encrypted_index_path().exists()
            && let Ok(bytes) = fs::read(&legacy)
            && let Ok(idx) = serde_json::from_slice::<QuarantineIndex>(&bytes)
            && self.save_index(&idx).is_ok()
        {
            let _ = fs::remove_file(&legacy);
        }
    }

    fn load_index(&self) -> QuarantineIndex {
        if let Ok(blob) = fs::read(self.encrypted_index_path())
            && let Ok(plain) = self.decrypt_v2(INDEX_AAD, &blob)
            && let Ok(idx) = serde_json::from_slice(&plain)
        {
            return idx;
        }
        if let Ok(bytes) = fs::read(self.legacy_index_path()) {
            return serde_json::from_slice(&bytes).unwrap_or_default();
        }
        QuarantineIndex::default()
    }

    fn save_index(&self, idx: &QuarantineIndex) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(idx).map_err(|e| e.to_string())?;
        let encrypted = self.encrypt_v2(INDEX_AAD, &json)?;
        let dest = self.encrypted_index_path();
        let tmp = dest.with_extension("idx.tmp");
        fs::write(&tmp, encrypted).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })
    }

    pub fn list(&self) -> Vec<QuarantineItem> {
        let mut items = self.load_index().items;
        items.sort_by_key(|a| std::cmp::Reverse(a.detected_at_unix));
        items
    }

    /// Reads `path` through a write-denying file lock (`FILE_SHARE_READ`),
    /// encrypts it into the quarantine vault as an authenticated AES-256-GCM
    /// `.hckq` v2 blob, and removes the original file from disk.
    pub fn quarantine_file(
        &self,
        path: &Path,
        threat_name: &str,
        engine: &str,
        action: &str,
    ) -> Result<QuarantineItem, String> {
        let bytes = {
            let mut locked = wtm_sys::crypto::open_read_locked(path)
                .map_err(|e| format!("cannot lock threat file {}: {e}", path.display()))?;
            let mut buf = Vec::new();
            locked
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read threat file {}: {e}", path.display()))?;
            buf
        };
        let digest = wtm_sys::http::sha256(&bytes).map_err(|e| e.to_string())?;
        let mut sha256 = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut sha256, "{b:02x}");
        }
        let size_bytes = bytes.len() as u64;
        let now = now_unix();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let id = format!("{now}-{nanos:09}");
        let aad = format!("{id}:{sha256}");

        let payload = self.encrypt_v2(aad.as_bytes(), &bytes)?;
        let dest_payload = self.payload_path(&id);
        let tmp_payload = dest_payload.with_extension("hckq.tmp");
        fs::write(&tmp_payload, &payload)
            .and_then(|()| fs::rename(&tmp_payload, &dest_payload))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_payload);
                format!("cannot write quarantine payload: {e}")
            })?;

        // Remove original file (brief retry loop in case a scanner/browser just closed its handle).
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
            let _ = fs::remove_file(&dest_payload);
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

    /// Authenticates and decrypts a quarantined item (`HCKQ\x02` AES-256-GCM or
    /// legacy `HCKQ\x01`) back to its original path and removes it from the vault.
    pub fn restore(&self, id: &str) -> Result<PathBuf, String> {
        let mut idx = self.load_index();
        let pos = idx
            .items
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| format!("quarantine item {id} not found"))?;
        let item = idx.items[pos].clone();
        let payload_path = self.payload_path(id);
        let raw =
            fs::read(&payload_path).map_err(|e| format!("cannot read quarantine payload: {e}"))?;
        let plain = if raw.starts_with(HCKQ_V2_MAGIC) {
            let aad = format!("{}:{}", item.id, item.sha256);
            self.decrypt_v2(aad.as_bytes(), &raw)?
        } else if raw.starts_with(HCKQ_V1_MAGIC) {
            legacy_xor_decode(&raw[HCKQ_V1_MAGIC.len()..])
        } else {
            return Err("corrupt or unrecognized quarantine payload header".into());
        };
        let dest = PathBuf::from(&item.original_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create restore folder: {e}"))?;
        }
        let tmp_dest = dest.with_extension("restore.tmp");
        fs::write(&tmp_dest, plain)
            .and_then(|()| fs::rename(&tmp_dest, &dest))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_dest);
                format!("cannot restore {}: {e}", dest.display())
            })?;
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
    fn quarantine_aes256_gcm_encrypts_detects_tampering_and_restores_exact_bytes() {
        let root = std::env::temp_dir().join(format!("hck-qtest-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vault_dir = root.join("vault");
        let work_dir = root.join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let sample = work_dir.join("suspect.bin");
        let original_bytes = b"MALWARE-TEST-PAYLOAD-AES256-GCM-1234567890";
        fs::write(&sample, original_bytes).unwrap();

        let vault = QuarantineVault::open_at(vault_dir.clone()).unwrap();
        let item = vault
            .quarantine_file(
                &sample,
                "Test.Threat",
                "Housecat Security Engine",
                "Quarantined",
            )
            .unwrap();

        assert!(!sample.exists(), "original file should be removed");
        assert!(vault_dir.join("vault.key").is_file(), "DPAPI-sealed key created");
        assert!(vault_dir.join("quarantine.idx").is_file(), "encrypted index created");
        assert!(!vault_dir.join("quarantine.json").exists(), "no plaintext index");

        let payload_file = vault_dir.join(format!("{}.hckq", item.id));
        let mut payload = fs::read(&payload_file).unwrap();
        assert!(payload.starts_with(HCKQ_V2_MAGIC));
        assert!(
            !payload
                .windows(original_bytes.len())
                .any(|w| w == original_bytes),
            "quarantined payload must be encrypted"
        );

        // Flip 1 bit in ciphertext and verify GCM authentication blocks restoration!
        let last = payload.len() - 1;
        payload[last] ^= 0x01;
        fs::write(&payload_file, &payload).unwrap();
        assert!(
            vault.restore(&item.id).is_err(),
            "tampered ciphertext must fail AES-256-GCM integrity verification"
        );

        // Restore original valid ciphertext and verify exact round-trip restore.
        payload[last] ^= 0x01;
        fs::write(&payload_file, &payload).unwrap();
        let restored = vault.restore(&item.id).unwrap();
        assert_eq!(restored, sample);
        assert_eq!(fs::read(&sample).unwrap(), original_bytes);
        assert!(vault.list().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_v1_quarantine_items_still_migrate_and_restore() {
        let root = std::env::temp_dir().join(format!("hck-qtest-v1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vault_dir = root.join("vault");
        let work_dir = root.join("work");
        fs::create_dir_all(&vault_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        let dest = work_dir.join("legacy.bin");
        let plain = b"legacy-v1-quarantined-sample";
        let mut v1_blob = HCKQ_V1_MAGIC.to_vec();
        v1_blob.extend_from_slice(&legacy_xor_decode(plain));
        fs::write(vault_dir.join("100-001.hckq"), v1_blob).unwrap();

        let legacy_idx = QuarantineIndex {
            items: vec![QuarantineItem {
                id: "100-001".into(),
                original_path: dest.to_string_lossy().into_owned(),
                sha256: "0".repeat(64),
                threat_name: "Legacy.Test".into(),
                engine: "YARA-X".into(),
                detected_at_unix: 100,
                size_bytes: plain.len() as u64,
                action: "Quarantined".into(),
            }],
        };
        fs::write(
            vault_dir.join("quarantine.json"),
            serde_json::to_vec(&legacy_idx).unwrap(),
        )
        .unwrap();

        let vault = QuarantineVault::open_at(vault_dir).unwrap();
        assert_eq!(vault.list().len(), 1);
        assert_eq!(vault.restore("100-001").unwrap(), dest);
        assert_eq!(fs::read(&dest).unwrap(), plain);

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
