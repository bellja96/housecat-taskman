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
