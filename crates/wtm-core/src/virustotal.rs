//! Privacy-first VirusTotal v3 lookup client.
//!
//! Disabled automatically when no API key is configured in [`SecuritySettings`].
//! Performs hash-only file lookups (never uploads files) and caches verdicts
//! locally for 24 hours to respect API rate limits.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));
const CACHE_TTL_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtVerdict {
    pub indicator: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    pub label: String,
    pub checked_at_unix: u64,
    pub cached: bool,
}

impl VtVerdict {
    pub fn total(&self) -> u32 {
        self.malicious + self.suspicious + self.harmless + self.undetected
    }

    pub fn summary(&self) -> String {
        if self.malicious > 0 {
            format!("{}/{} malicious ({})", self.malicious, self.total(), self.label)
        } else if self.suspicious > 0 {
            format!("{}/{} suspicious", self.suspicious, self.total())
        } else {
            format!("0/{} clean", self.total())
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VtCache {
    entries: HashMap<String, VtVerdict>,
}

fn cache_path() -> Option<PathBuf> {
    let local = std::env::var("LOCALAPPDATA").ok()?;
    Some(
        PathBuf::from(local)
            .join("HousecatTaskMan")
            .join("vt-cache.json"),
    )
}

fn load_cache() -> VtCache {
    let Some(path) = cache_path() else {
        return VtCache::default();
    };
    let Ok(bytes) = fs::read(path) else {
        return VtCache::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_cache(cache: &VtCache) {
    let Some(path) = cache_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_vec(cache) {
        let _ = fs::write(path, json);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Computes the hex SHA-256 of a local file without uploading anything.
pub fn file_sha256_hex(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let digest = wtm_sys::http::sha256(&bytes).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Queries VirusTotal v3 for a file hash (`sha256`). Returns `Err` if no API key
/// is provided or the request fails.
pub fn lookup_file_hash(sha256: &str, api_key: &str) -> Result<VtVerdict, String> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err("VirusTotal is disabled (no API key configured)".into());
    }
    let hash = sha256.trim().to_ascii_lowercase();
    let cache_key = format!("file:{hash}");
    let now = now_unix();

    let mut cache = load_cache();
    if let Some(hit) = cache.entries.get(&cache_key)
        && now.saturating_sub(hit.checked_at_unix) < CACHE_TTL_SECS
    {
        let mut v = hit.clone();
        v.cached = true;
        return Ok(v);
    }

    let url = format!("https://www.virustotal.com/api/v3/files/{hash}");
    let (status, body) = wtm_sys::http::call(
        "GET",
        &url,
        &[("x-apikey", key)],
        None,
        USER_AGENT,
        15_000,
    )
    .map_err(|e| format!("VirusTotal request failed: {e}"))?;

    if status == 404 {
        return Err("Hash not found in VirusTotal database".into());
    }
    if status == 401 || status == 403 {
        return Err("VirusTotal rejected the API key (HTTP 401/403)".into());
    }
    if status == 429 {
        return Err("VirusTotal rate limit reached; try again shortly".into());
    }
    if status != 200 {
        return Err(format!("VirusTotal returned HTTP {status}"));
    }

    let verdict = parse_vt_response(&hash, &body, now)?;
    cache.entries.insert(cache_key, verdict.clone());
    save_cache(&cache);
    Ok(verdict)
}

pub fn parse_vt_response(indicator: &str, json_bytes: &[u8], now: u64) -> Result<VtVerdict, String> {
    let v: serde_json::Value =
        serde_json::from_slice(json_bytes).map_err(|e| format!("invalid VirusTotal JSON: {e}"))?;
    let attrs = v
        .get("data")
        .and_then(|d| d.get("attributes"))
        .ok_or("missing data.attributes in VirusTotal response")?;
    let stats = attrs
        .get("last_analysis_stats")
        .ok_or("missing last_analysis_stats")?;
    let count = |k: &str| stats.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0) as u32;
    let label = attrs
        .get("popular_threat_classification")
        .and_then(|c| c.get("suggested_threat_label"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("clean")
        .to_owned();
    Ok(VtVerdict {
        indicator: indicator.to_owned(),
        malicious: count("malicious"),
        suspicious: count("suspicious"),
        harmless: count("harmless"),
        undetected: count("undetected"),
        label,
        checked_at_unix: now,
        cached: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_virustotal_v3_file_stats() {
        let sample = br#"{
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 14,
                        "suspicious": 2,
                        "harmless": 0,
                        "undetected": 56
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.agent/test"
                    }
                }
            }
        }"#;
        let v = parse_vt_response("abcd", sample, 1_700_000_000).unwrap();
        assert_eq!(v.malicious, 14);
        assert_eq!(v.total(), 72);
        assert_eq!(v.summary(), "14/72 malicious (trojan.agent/test)");
    }
}
