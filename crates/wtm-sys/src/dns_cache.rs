//! Reads Windows' local DNS client resolver cache (`DnsGetCacheDataTable` in
//! `dnsapi.dll`) with zero subprocess overhead so TaskCat Firewall can inspect
//! recently queried domains and enrich active connections with domain names.

use std::ffi::c_void;
use windows::Win32::Foundation::FreeLibrary;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{PCSTR, w};

#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    record_type: u16,
    data_length: u16,
    flags: u32,
}

type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;
type DnsFreeFn = unsafe extern "system" fn(*mut c_void, u32);

/// Returns deduplicated lowercase domain names currently held in Windows'
/// local DNS resolver cache.
pub fn cached_domains() -> Vec<String> {
    let mut domains = Vec::new();
    // SAFETY: `dnsapi.dll` is a standard Windows system library. We dynamically
    // resolve `DnsGetCacheDataTable` and `DnsFree`, walk the returned linked list
    // until null, copy UTF-16 names, and free each node and name buffer.
    unsafe {
        let Ok(module) = LoadLibraryW(w!("dnsapi.dll")) else {
            return domains;
        };
        let get_table = GetProcAddress(module, PCSTR(c"DnsGetCacheDataTable".as_ptr().cast()));
        let dns_free = GetProcAddress(module, PCSTR(c"DnsFree".as_ptr().cast()));
        if let (Some(get_table_fn), Some(dns_free_fn)) = (get_table, dns_free) {
            let get_table: DnsGetCacheDataTableFn = std::mem::transmute(get_table_fn);
            let dns_free: DnsFreeFn = std::mem::transmute(dns_free_fn);
            let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
            if get_table(&mut head) != 0 && !head.is_null() {
                let mut cur = head;
                let mut guard = 0usize;
                while !cur.is_null() && guard < 4096 {
                    guard += 1;
                    let entry = &*cur;
                    let next = entry.next;
                    if !entry.name.is_null() {
                        let mut len = 0usize;
                        while len < 256 && *entry.name.add(len) != 0 {
                            len += 1;
                        }
                        if len > 0 {
                            let slice = std::slice::from_raw_parts(entry.name, len);
                            let name = String::from_utf16_lossy(slice)
                                .trim()
                                .trim_end_matches('.')
                                .to_ascii_lowercase();
                            if !name.is_empty() && name.contains('.') {
                                domains.push(name);
                            }
                        }
                        // DnsFreeFlat = 0
                        dns_free(entry.name.cast(), 0);
                    }
                    dns_free(cur.cast(), 0);
                    cur = next;
                }
            }
        }
        let _ = FreeLibrary(module);
    }
    domains.sort();
    domains.dedup();
    domains
}

/// Performs a reverse DNS (PTR) lookup for `ip` using WinSock `getnameinfo`
/// (`NI_NAMEREQD`). Returns `None` if no hostname/PTR record exists.
pub fn reverse_lookup(ip: std::net::IpAddr) -> Option<String> {
    use std::net::IpAddr;
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
        WSADATA, WSAStartup, getnameinfo, socklen_t,
    };

    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }

    static WSA_INIT: std::sync::Once = std::sync::Once::new();
    WSA_INIT.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: `WSAStartup` initializes WinSock for this process once.
        let _ = unsafe { WSAStartup(0x0202, &mut data) };
    });

    let mut host = [0u8; 256];
    let rc = match ip {
        IpAddr::V4(v4) => {
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: windows::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                ..Default::default()
            };
            // SAFETY: `sa` is a valid `SOCKADDR_IN`, `host` is a writable 256-byte buffer.
            unsafe {
                getnameinfo(
                    (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                    socklen_t(size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: windows::Win32::Networking::WinSock::IN6_ADDR_0 {
                        Byte: v6.octets(),
                    },
                },
                ..Default::default()
            };
            // SAFETY: `sa` is a valid `SOCKADDR_IN6`, `host` is a writable 256-byte buffer.
            unsafe {
                getnameinfo(
                    (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                    socklen_t(size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let nul = host.iter().position(|&b| b == 0).unwrap_or(host.len());
    let name = String::from_utf8_lossy(&host[..nul])
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(name)
    }
}
