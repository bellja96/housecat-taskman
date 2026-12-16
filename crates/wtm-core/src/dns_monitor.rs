//! Live DNS domain snapshot and IP-to-domain enrichment for TaskCat Firewall.
//!
//! Reads Windows' local DNS resolver cache (`DnsGetCacheDataTable`) with zero
//! subprocess overhead and maps cached domains to their resolved IPs so both
//! remote IP addresses and domain names can be checked against abuse.ch feeds.

use std::collections::HashMap;
use std::net::ToSocketAddrs;

#[derive(Debug, Clone, Default)]
pub struct DnsSnapshot {
    /// All recently queried domains found in Windows' local DNS cache.
    pub domains: Vec<String>,
    /// Mapping of remote IP string -> resolved domain name.
    pub ip_to_domain: HashMap<String, String>,
}

/// Captures the current Windows DNS cache and resolves a bounded set of cached
/// domains locally (hitting the OS cache) to build an IP -> domain lookup table.
pub fn capture_snapshot() -> DnsSnapshot {
    let domains = wtm_sys::dns_cache::cached_domains();
    let mut ip_to_domain = HashMap::new();
    // Resolve up to 160 cached domains (these are already in the Windows DNS
    // client cache, so resolution is fast and local).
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
    DnsSnapshot {
        domains,
        ip_to_domain,
    }
}
