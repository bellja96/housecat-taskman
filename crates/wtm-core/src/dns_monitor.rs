//! Live DNS domain snapshot and IP-to-domain enrichment for TaskCat Firewall.
//!
//! Combines Windows' local DNS resolver cache (`DnsGetCacheDataTable`) with a
//! cached background reverse-DNS (`getnameinfo` PTR) resolver for active remote
//! IPs so even DNS-over-HTTPS (Chrome/Edge) and CDN connections resolve to
//! human-readable domain names and match against abuse.ch URLhaus feeds.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Default)]
pub struct DnsSnapshot {
    /// All recently queried domains found in Windows' local DNS cache + resolved PTRs.
    pub domains: Vec<String>,
    /// Mapping of remote IP string -> resolved domain name.
    pub ip_to_domain: HashMap<String, String>,
}

static PTR_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

fn ptr_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    PTR_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Captures the current Windows DNS cache, resolves cached domains locally, and
/// performs bounded cached reverse-DNS lookups for `active_ips`.
pub fn capture_snapshot(active_ips: &[String]) -> DnsSnapshot {
    let mut domains = wtm_sys::dns_cache::cached_domains();
    let mut ip_to_domain = HashMap::new();

    // 1. Forward cache resolution (local OS cache)
    for domain in domains.iter().take(160) {
        if domain.ends_with(".local")
            || domain.ends_with(".arpa")
            || domain.eq_ignore_ascii_case("localhost")
        {
            continue;
        }
        if let Ok(addrs) = (domain.as_str(), 0u16).to_socket_addrs() {
            for sa in addrs {
                let ip = sa.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    ip_to_domain
                        .entry(ip.to_string())
                        .or_insert_with(|| domain.clone());
                }
            }
        }
    }

    // 2. Pull any previously cached reverse-DNS results & resolve up to 20 new active IPs
    let mut to_resolve = Vec::new();
    if let Ok(cache) = ptr_cache().lock() {
        for ip_str in active_ips {
            if ip_to_domain.contains_key(ip_str) {
                continue;
            }
            if let Some(cached) = cache.get(ip_str) {
                if let Some(dom) = cached {
                    ip_to_domain.insert(ip_str.clone(), dom.clone());
                }
            } else if to_resolve.len() < 20 && !to_resolve.contains(ip_str) {
                to_resolve.push(ip_str.clone());
            }
        }
    }

    let mut newly_resolved = Vec::new();
    for ip_str in to_resolve {
        let resolved = ip_str
            .parse::<IpAddr>()
            .ok()
            .and_then(wtm_sys::dns_cache::reverse_lookup);
        newly_resolved.push((ip_str, resolved));
    }

    if let Ok(mut cache) = ptr_cache().lock() {
        if cache.len() > 2048 {
            cache.clear();
        }
        for (ip_str, resolved) in newly_resolved {
            if let Some(dom) = &resolved {
                ip_to_domain.insert(ip_str.clone(), dom.clone());
                domains.push(dom.clone());
            }
            cache.insert(ip_str, resolved);
        }
    }

    domains.sort();
    domains.dedup();
    DnsSnapshot {
        domains,
        ip_to_domain,
    }
}
