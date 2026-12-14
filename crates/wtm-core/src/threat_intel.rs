//! Free open-source threat intelligence feeds from abuse.ch (Feodo Tracker
//! botnet C2 IPs and URLhaus malicious domains) with local disk caching.
//!
//! No API key required. Matched locally in memory against live Packet Trace
//! connections and DNS hosts.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const FEODO_IP_FEED_URL: &str =
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
pub const URLHAUS_HOST_FEED_URL: &str = "https://urlhaus.abuse.ch/downloads/hostfile/";
const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatMatch {
    pub source: String,
    pub indicator: String,
    pub category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatIntelFeed {
    pub malicious_ips: HashSet<String>,
    pub malicious_domains: HashSet<String>,
    pub updated_at_unix: u64,
    pub last_error: Option<String>,
}

impl ThreatIntelFeed {
    pub fn cache_path() -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        Some(
            PathBuf::from(local)
                .join("HousecatTaskMan")
                .join("threat-intel")
                .join("abuse_ch_cache.json"),
        )
    }

    /// Loads the cached feed from disk if present.
    pub fn load_cached() -> Self {
        let Some(path) = Self::cache_path() else {
            return Self::default();
        };
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    pub fn save_cache(&self) -> Result<(), String> {
        let Some(path) = Self::cache_path() else {
            return Err("LOCALAPPDATA is not set".into());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        fs::write(path, json).map_err(|e| e.to_string())
    }

    /// Downloads fresh Feodo Tracker C2 IPs and URLhaus malicious domains.
    pub fn refresh_from_network() -> Result<Self, String> {
        let mut feed = Self::default();
        let mut errors = Vec::new();

        match wtm_sys::http::get(FEODO_IP_FEED_URL, USER_AGENT) {
            Ok((200, body)) => {
                parse_feodo_ips(&String::from_utf8_lossy(&body), &mut feed.malicious_ips);
            }
            Ok((code, _)) => errors.push(format!("Feodo Tracker HTTP {code}")),
            Err(e) => errors.push(format!("Feodo Tracker: {e}")),
        }

        match wtm_sys::http::get(URLHAUS_HOST_FEED_URL, USER_AGENT) {
            Ok((200, body)) => {
                parse_urlhaus_hosts(&String::from_utf8_lossy(&body), &mut feed.malicious_domains);
            }
            Ok((code, _)) => errors.push(format!("URLhaus HTTP {code}")),
            Err(e) => errors.push(format!("URLhaus: {e}")),
        }

        if feed.malicious_ips.is_empty() && feed.malicious_domains.is_empty() && !errors.is_empty()
        {
            return Err(errors.join("; "));
        }

        feed.updated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if !errors.is_empty() {
            feed.last_error = Some(errors.join("; "));
        }
        let _ = feed.save_cache();
        Ok(feed)
    }

    pub fn check_ip(&self, ip: &str) -> Option<ThreatMatch> {
        let clean = ip.trim();
        if self.malicious_ips.contains(clean) {
            Some(ThreatMatch {
                source: "abuse.ch Feodo Tracker".into(),
                indicator: clean.to_owned(),
                category: "Botnet C2 IP".into(),
            })
        } else {
            None
        }
    }

    pub fn check_domain(&self, domain: &str) -> Option<ThreatMatch> {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        if self.malicious_domains.contains(&clean) {
            return Some(ThreatMatch {
                source: "abuse.ch URLhaus".into(),
                indicator: clean,
                category: "Malicious Host".into(),
            });
        }
        None
    }
}

pub fn parse_feodo_ips(text: &str, out: &mut HashSet<String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.parse::<std::net::IpAddr>().is_ok() {
            out.insert(line.to_owned());
        }
    }
}

pub fn parse_urlhaus_hosts(text: &str, out: &mut HashSet<String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let host = match parts.next() {
            Some(h) if first == "127.0.0.1" || first == "0.0.0.0" => h,
            _ => first,
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if !host.is_empty()
            && host != "localhost"
            && host.contains('.')
            && host.parse::<std::net::IpAddr>().is_err()
        {
            out.insert(host);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_feodo_and_urlhaus_feeds_and_matches() {
        let mut feed = ThreatIntelFeed::default();
        parse_feodo_ips(
            "# Feodo Tracker\n198.51.100.42\nnot-an-ip\n203.0.113.7\n",
            &mut feed.malicious_ips,
        );
        parse_urlhaus_hosts(
            "# URLhaus\n127.0.0.1 evil.example.test\n0.0.0.0 dropper.bad.invalid\n127.0.0.1 localhost\n",
            &mut feed.malicious_domains,
        );
        assert_eq!(feed.malicious_ips.len(), 2);
        assert_eq!(feed.malicious_domains.len(), 2);
        assert!(feed.check_ip("198.51.100.42").is_some());
        assert!(feed.check_ip("8.8.8.8").is_none());
        assert!(feed.check_domain("EVIL.EXAMPLE.TEST.").is_some());
        assert!(feed.check_domain("example.com").is_none());
    }
}
