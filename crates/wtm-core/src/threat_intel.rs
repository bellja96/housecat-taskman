//! Free open-source threat intelligence feeds from abuse.ch (Feodo Tracker
//! botnet C2 IPs and URLhaus malicious domains) with local disk caching,
//! HTTPS enforcement, atomic updates, and RFC1918/loopback poisoning guards.
//!
//! No API key required. Matched locally in memory against live Packet Trace
//! connections and DNS hosts.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const FEODO_IP_FEED_URL: &str =
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
pub const URLHAUS_HOST_FEED_URL: &str = "https://urlhaus.abuse.ch/downloads/hostfile/";
const USER_AGENT: &str = concat!("HousecatTaskMan/", env!("CARGO_PKG_VERSION"));
const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;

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

/// Returns `true` for loopback, unspecified, private RFC1918, link-local,
/// CGNAT, multicast, broadcast, or IPv6 unique-local addresses that must never
/// be flagged or auto-blocked in Windows Firewall even if an upstream feed is
/// malformed or poisoned.
pub fn is_protected_non_routable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_protected_v4(*v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_protected_v4(mapped);
            }
            is_protected_v6(*v6)
        }
    }
}

fn is_protected_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // Shared address space / CGNAT 100.64.0.0/10
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
        // This network 0.0.0.0/8
        || oct[0] == 0
}

fn is_protected_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Unique local fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
}

/// Returns `true` for local/mDNS/intranet hostnames that must never be treated
/// as external URLhaus threat indicators.
pub fn is_protected_local_domain(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    clean.is_empty()
        || clean == "localhost"
        || clean == "wpad"
        || clean == "isatap"
        || clean == "broadcasthost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".home.arpa")
        || clean.ends_with(".lan")
        || clean.ends_with(".localdomain")
}

fn fetch_https_feed(url: &str) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS threat feed URL: {url}"));
    }
    match wtm_sys::http::get(url, USER_AGENT) {
        Ok((200, body)) => {
            if body.is_empty() {
                return Err("empty feed body".into());
            }
            if body.len() > MAX_FEED_BYTES {
                return Err("feed exceeded 32 MiB safety limit".into());
            }
            Ok(String::from_utf8_lossy(&body).into_owned())
        }
        Ok((code, _)) => Err(format!("HTTP {code}")),
        Err(e) => Err(e.to_string()),
    }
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

    /// Loads the cached feed from disk if present, re-applying non-routable IP
    /// and local-domain safety filters in case an older cache had unfiltered entries.
    pub fn load_cached() -> Self {
        let Some(path) = Self::cache_path() else {
            return Self::default();
        };
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        let mut feed: Self = serde_json::from_slice(&bytes).unwrap_or_default();
        feed.malicious_ips.retain(|s| {
            s.parse::<IpAddr>()
                .is_ok_and(|ip| !is_protected_non_routable_ip(&ip))
        });
        feed.malicious_domains
            .retain(|d| !is_protected_local_domain(d));
        feed
    }

    /// Atomically persists the feed cache via a sibling `.tmp` file rename so an
    /// interrupted write never leaves a half-written cache on disk.
    pub fn save_cache(&self) -> Result<(), String> {
        let Some(path) = Self::cache_path() else {
            return Err("LOCALAPPDATA is not set".into());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        Ok(())
    }

    /// Downloads fresh Feodo Tracker C2 IPs and URLhaus malicious domains over
    /// HTTPS. Preserves previously cached indicators for either sub-feed if
    /// one upstream endpoint fails or returns an empty response.
    pub fn refresh_from_network() -> Result<Self, String> {
        let prev = Self::load_cached();
        let mut feed = Self::default();
        let mut errors = Vec::new();

        match fetch_https_feed(FEODO_IP_FEED_URL) {
            Ok(text) => {
                parse_feodo_ips(&text, &mut feed.malicious_ips);
                if feed.malicious_ips.is_empty() && !prev.malicious_ips.is_empty() {
                    feed.malicious_ips = prev.malicious_ips;
                    errors.push("Feodo Tracker returned 0 public IPs (kept cached set)".into());
                }
            }
            Err(e) => {
                feed.malicious_ips = prev.malicious_ips;
                errors.push(format!("Feodo Tracker: {e}"));
            }
        }

        match fetch_https_feed(URLHAUS_HOST_FEED_URL) {
            Ok(text) => {
                parse_urlhaus_hosts(&text, &mut feed.malicious_domains);
                if feed.malicious_domains.is_empty() && !prev.malicious_domains.is_empty() {
                    feed.malicious_domains = prev.malicious_domains;
                    errors.push("URLhaus returned 0 valid domains (kept cached set)".into());
                }
            }
            Err(e) => {
                feed.malicious_domains = prev.malicious_domains;
                errors.push(format!("URLhaus: {e}"));
            }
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
        let parsed = clean.parse::<IpAddr>().ok()?;
        if is_protected_non_routable_ip(&parsed) {
            return None;
        }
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
        if is_protected_local_domain(&clean) {
            return None;
        }
        if self.malicious_domains.contains(&clean) {
            Some(ThreatMatch {
                source: "abuse.ch URLhaus".into(),
                indicator: clean,
                category: "Malicious Host".into(),
            })
        } else {
            None
        }
    }
}

pub fn parse_feodo_ips(text: &str, out: &mut HashSet<String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(ip) = line.parse::<IpAddr>()
            && !is_protected_non_routable_ip(&ip)
        {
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
            && !is_protected_local_domain(&host)
            && host.contains('.')
            && host.parse::<IpAddr>().is_err()
        {
            out.insert(host);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_feodo_and_urlhaus_feeds_and_rejects_local_or_private_indicators() {
        let mut feed = ThreatIntelFeed::default();
        // Note: use global routable test addresses (93.184.216.34, 8.8.4.4) and ensure
        // RFC1918 / loopback / link-local / TEST-NET documentation blocks are filtered!
        parse_feodo_ips(
            "# Feodo Tracker\n93.184.216.34\n127.0.0.1\n192.168.1.1\n10.0.0.5\n169.254.1.1\n::1\nnot-an-ip\n1.1.1.2\n",
            &mut feed.malicious_ips,
        );
        parse_urlhaus_hosts(
            "# URLhaus\n127.0.0.1 evil.example.org\n0.0.0.0 dropper.bad.invalid\n127.0.0.1 localhost\n127.0.0.1 printer.local\n127.0.0.1 gateway.home.arpa\n",
            &mut feed.malicious_domains,
        );
        assert_eq!(feed.malicious_ips.len(), 2);
        assert_eq!(feed.malicious_domains.len(), 2);
        assert!(feed.check_ip("93.184.216.34").is_some());
        assert!(feed.check_ip("192.168.1.1").is_none());
        assert!(feed.check_ip("127.0.0.1").is_none());
        assert!(feed.check_domain("EVIL.EXAMPLE.ORG.").is_some());
        assert!(feed.check_domain("printer.local").is_none());
        assert!(feed.check_domain("gateway.home.arpa").is_none());
    }
}
