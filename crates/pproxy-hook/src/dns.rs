//! DNS hooks: `getaddrinfo` / `GetAddrInfoW` return fake IPs from
//! 198.18.0.0/15 when remote DNS resolution is enabled. The hooked TCP/UDP
//! layers translate the fake IP back to the hostname and send it to the proxy,
//! so hostnames are resolved by the proxy instead of the local resolver.

use std::collections::HashMap;
use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::sync::{LazyLock, Mutex};

use pproxy_core::ipc::{EventCategory, LogLevel};
use pproxy_core::is_fake_ip;
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA, ADDRINFOW, AF_INET, AF_INET6, AI_NUMERICHOST, IPPROTO_TCP, IPPROTO_UDP, SOCK_DGRAM,
    SOCK_STREAM, SOCKADDR, SOCKADDR_IN,
};

use crate::state::{current_config, log_event, passthrough, pool, tr_format};
use crate::sys::{self, SockAddrBuf, fill_sockaddr};

struct FakeNode4 {
    ai: ADDRINFOA,
    addr: SOCKADDR_IN,
}
unsafe impl Send for FakeNode4 {}

struct FakeNodeW {
    ai: ADDRINFOW,
    addr: SOCKADDR_IN,
}
unsafe impl Send for FakeNodeW {}

type NodeVec4 = Vec<Box<FakeNode4>>;
type NodeVecW = Vec<Box<FakeNodeW>>;

static ALLOCS4: LazyLock<Mutex<HashMap<usize, NodeVec4>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static ALLOCSW: LazyLock<Mutex<HashMap<usize, NodeVecW>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Number of fake ADDRINFO lists still owned by the application. Unload waits
/// for this to reach zero before disabling the freeaddrinfo hooks so the
/// application can never pass a hook-owned pointer to the original free.
pub fn outstanding_allocations() -> usize {
    let count4 = ALLOCS4.lock().unwrap_or_else(|e| e.into_inner()).len();
    let countw = ALLOCSW.lock().unwrap_or_else(|e| e.into_inner()).len();
    count4 + countw
}

/// Release the hash-map backing allocations (call only when empty).
pub fn cleanup_maps() {
    *ALLOCS4.lock().unwrap_or_else(|e| e.into_inner()) = HashMap::new();
    *ALLOCSW.lock().unwrap_or_else(|e| e.into_inner()) = HashMap::new();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsDecision {
    Fake,
    Original,
}

/// Pure decision function: should this hostname be answered with a fake IP?
pub fn decide_dns(
    host: &str,
    flags: i32,
    family_hint: i32,
    remote_dns: bool,
    bypass_lan: bool,
    lookup_fake: impl FnOnce(Ipv4Addr) -> bool,
) -> DnsDecision {
    let _ = lookup_fake;
    let host = host.trim().trim_end_matches('.');
    if !remote_dns || host.is_empty() {
        return DnsDecision::Original;
    }
    // Numeric hostnames are handled locally (no DNS involved).
    if host.parse::<std::net::IpAddr>().is_ok() || flags & (AI_NUMERICHOST as i32) != 0 {
        return DnsDecision::Original;
    }
    // Local mDNS / loopback names should stay on the local resolver.
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower == "localhost.localdomain"
    {
        return DnsDecision::Original;
    }
    // Single-label names (no dot) usually refer to LAN hosts; let the local
    // resolver handle them when LAN bypass is enabled.
    if bypass_lan && !lower.contains('.') {
        return DnsDecision::Original;
    }
    // IPv6-only queries: fake-IP delivery is IPv4-only for now, leave them to
    // the original resolver rather than breaking the caller's expectations.
    if family_hint == AF_INET6 as i32 {
        return DnsDecision::Original;
    }
    if family_hint != 0 && family_hint != AF_INET as i32 {
        return DnsDecision::Original;
    }
    if flags & windows_sys::Win32::Networking::WinSock::AI_PASSIVE as i32 != 0 {
        return DnsDecision::Original;
    }
    DnsDecision::Fake
}

/// Resolve a service name/number into a port. Returns `None` for unknown
/// service names (caller falls back to the original resolver).
pub fn service_port(service: Option<&str>) -> Option<u16> {
    let Some(service) = service else {
        return Some(0);
    };
    let service = service.trim();
    if service.is_empty() {
        return Some(0);
    }
    if let Ok(port) = service.parse::<u16>() {
        return Some(port);
    }
    let port = match service.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        "domain" | "dns" => 53,
        "ftp" => 21,
        "ssh" => 22,
        "smtp" => 25,
        "imap" => 143,
        "pop3" => 110,
        "ntp" => 123,
        "ws" => 80,
        "wss" => 443,
        _ => return None,
    };
    Some(port)
}

unsafe fn wide_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 1024 {
        let c = unsafe { *ptr.add(len) };
        if c == 0 {
            break;
        }
        len += 1;
    }
    if len == 1024 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice).ok()
}

unsafe fn narrow_to_string(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr as *const i8) }
        .to_str()
        .ok()
        .map(|s| s.to_string())
}

fn build_fake_nodes(
    ip: Ipv4Addr,
    port: u16,
    entries: &[(i32, i32)],
) -> Option<(*mut ADDRINFOA, NodeVec4)> {
    if entries.is_empty() {
        return None;
    }
    let mut nodes: NodeVec4 = Vec::with_capacity(entries.len());
    let mut sockaddr = SockAddrBuf::zeroed();
    let addr_len = fill_sockaddr(&mut sockaddr, std::net::IpAddr::V4(ip), port);
    let sin: SOCKADDR_IN = unsafe { std::ptr::read(sockaddr.0.as_ptr() as *const SOCKADDR_IN) };
    for &(socktype, protocol) in entries {
        nodes.push(Box::new(FakeNode4 {
            ai: ADDRINFOA {
                ai_flags: 0,
                ai_family: AF_INET as i32,
                ai_socktype: socktype,
                ai_protocol: protocol,
                ai_addrlen: addr_len as usize,
                ai_canonname: std::ptr::null_mut(),
                ai_addr: std::ptr::null_mut(),
                ai_next: std::ptr::null_mut(),
            },
            addr: sin,
        }));
    }
    let count = nodes.len();
    let mut ai_ptrs: Vec<*mut ADDRINFOA> = nodes
        .iter_mut()
        .map(|n| {
            n.ai.ai_addr = &mut n.addr as *mut SOCKADDR_IN as *mut SOCKADDR;
            &mut n.ai as *mut ADDRINFOA
        })
        .collect();
    for i in 0..count {
        if i + 1 < count {
            unsafe { (*ai_ptrs[i]).ai_next = ai_ptrs[i + 1] };
        }
    }
    Some((ai_ptrs[0], nodes))
}

fn build_fake_nodes_w(
    ip: Ipv4Addr,
    port: u16,
    entries: &[(i32, i32)],
) -> Option<(*mut ADDRINFOW, NodeVecW)> {
    if entries.is_empty() {
        return None;
    }
    let mut nodes: NodeVecW = Vec::with_capacity(entries.len());
    let mut sockaddr = SockAddrBuf::zeroed();
    let addr_len = fill_sockaddr(&mut sockaddr, std::net::IpAddr::V4(ip), port);
    let sin: SOCKADDR_IN = unsafe { std::ptr::read(sockaddr.0.as_ptr() as *const SOCKADDR_IN) };
    for &(socktype, protocol) in entries {
        nodes.push(Box::new(FakeNodeW {
            ai: ADDRINFOW {
                ai_flags: 0,
                ai_family: AF_INET as i32,
                ai_socktype: socktype,
                ai_protocol: protocol,
                ai_addrlen: addr_len as usize,
                ai_canonname: std::ptr::null_mut(),
                ai_addr: std::ptr::null_mut(),
                ai_next: std::ptr::null_mut(),
            },
            addr: sin,
        }));
    }
    let count = nodes.len();
    let mut ai_ptrs: Vec<*mut ADDRINFOW> = nodes
        .iter_mut()
        .map(|n| {
            n.ai.ai_addr = &mut n.addr as *mut SOCKADDR_IN as *mut SOCKADDR;
            &mut n.ai as *mut ADDRINFOW
        })
        .collect();
    for i in 0..count {
        if i + 1 < count {
            unsafe { (*ai_ptrs[i]).ai_next = ai_ptrs[i + 1] };
        }
    }
    Some((ai_ptrs[0], nodes))
}

fn entries_from_hints(
    family: i32,
    socktype: i32,
    protocol: i32,
    known_socket: bool,
) -> Option<Vec<(i32, i32)>> {
    if !known_socket {
        return None;
    }
    if family == AF_INET6 as i32 || (family != 0 && family != AF_INET as i32) {
        return None;
    }
    if socktype == 0 {
        return Some(vec![(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)]);
    }
    match socktype {
        SOCK_STREAM => Some(vec![(
            SOCK_STREAM,
            if protocol != 0 { protocol } else { IPPROTO_TCP },
        )]),
        SOCK_DGRAM => Some(vec![(
            SOCK_DGRAM,
            if protocol != 0 { protocol } else { IPPROTO_UDP },
        )]),
        _ => None,
    }
}

/// Look up a fake IP for a hostname; `None` when remote DNS is off.
unsafe fn maybe_fake_host(
    host: &str,
    flags: i32,
    family: i32,
    socktype: i32,
    protocol: i32,
    known_socket: bool,
) -> Option<(Ipv4Addr, Vec<(i32, i32)>)> {
    let cfg = current_config()?;
    if decide_dns(
        host,
        flags,
        family,
        cfg.remote_dns,
        cfg.bypass_lan,
        is_fake_ip,
    ) != DnsDecision::Fake
    {
        return None;
    }
    let entries = entries_from_hints(family, socktype, protocol, known_socket)?;
    let ip = pool().allocate(host);
    Some((ip, entries))
}

#[allow(non_snake_case)]
pub unsafe extern "system" fn getaddrinfo_detour(
    pnodename: *const u8,
    pservicename: *const u8,
    phints: *const ADDRINFOA,
    ppresult: *mut *mut ADDRINFOA,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return windows_sys::Win32::Networking::WinSock::WSAHOST_NOT_FOUND;
    };
    let call_original =
        || unsafe { (originals.getaddrinfo)(pnodename, pservicename, phints, ppresult) };
    if passthrough() || ppresult.is_null() || pnodename.is_null() {
        return call_original();
    }
    let Some(host) = (unsafe { narrow_to_string(pnodename) }) else {
        return call_original();
    };
    let (flags, family, socktype, protocol) = if phints.is_null() {
        (0, 0, 0, 0)
    } else {
        unsafe {
            (
                (*phints).ai_flags,
                (*phints).ai_family,
                (*phints).ai_socktype,
                (*phints).ai_protocol,
            )
        }
    };
    let service = unsafe { narrow_to_string(pservicename) };
    let Some(port) = service_port(service.as_deref()) else {
        return call_original();
    };
    let Some((ip, entries)) =
        (unsafe { maybe_fake_host(&host, flags, family, socktype, protocol, true) })
    else {
        return call_original();
    };
    let Some((head, nodes)) = build_fake_nodes(ip, port, &entries) else {
        return call_original();
    };
    ALLOCS4
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(head as usize, nodes);
    log_event(
        LogLevel::Info,
        EventCategory::Dns,
        tr_format(
            || format!("getaddrinfo {host} → {ip}（由代理解析）"),
            || format!("getaddrinfo {host} → {ip} (resolved by proxy)"),
        ),
    );
    sys::set_error(0);
    unsafe {
        *ppresult = head;
    }
    0
}

#[allow(non_snake_case)]
pub unsafe extern "system" fn getaddrinfo_w_detour(
    pnodename: *const u16,
    pservicename: *const u16,
    phints: *const ADDRINFOW,
    ppresult: *mut *mut ADDRINFOW,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return windows_sys::Win32::Networking::WinSock::WSAHOST_NOT_FOUND;
    };
    let call_original =
        || unsafe { (originals.getaddrinfo_w)(pnodename, pservicename, phints, ppresult) };
    if passthrough() || ppresult.is_null() || pnodename.is_null() {
        return call_original();
    }
    let Some(host) = (unsafe { wide_to_string(pnodename) }) else {
        return call_original();
    };
    let (flags, family, socktype, protocol) = if phints.is_null() {
        (0, 0, 0, 0)
    } else {
        unsafe {
            (
                (*phints).ai_flags,
                (*phints).ai_family,
                (*phints).ai_socktype,
                (*phints).ai_protocol,
            )
        }
    };
    let service = unsafe { wide_to_string(pservicename) };
    let Some(port) = service_port(service.as_deref()) else {
        return call_original();
    };
    let Some((ip, entries)) =
        (unsafe { maybe_fake_host(&host, flags, family, socktype, protocol, true) })
    else {
        return call_original();
    };
    let Some((head, nodes)) = build_fake_nodes_w(ip, port, &entries) else {
        return call_original();
    };
    ALLOCSW
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(head as usize, nodes);
    log_event(
        LogLevel::Info,
        EventCategory::Dns,
        tr_format(
            || format!("GetAddrInfoW {host} → {ip}（由代理解析）"),
            || format!("GetAddrInfoW {host} → {ip} (resolved by proxy)"),
        ),
    );
    sys::set_error(0);
    unsafe {
        *ppresult = head;
    }
    0
}

pub unsafe extern "system" fn freeaddrinfo_detour(paddrinfo: *const ADDRINFOA) {
    let _detour = crate::state::DetourGuard::enter();
    if paddrinfo.is_null() {
        return;
    }
    // On some Windows versions `freeaddrinfo` and `FreeAddrInfoW` share one
    // implementation, so this detour frees fake nodes from both registries.
    let key = paddrinfo as usize;
    let removed4 = ALLOCS4
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    if removed4.is_some() {
        return;
    }
    let removedw = ALLOCSW
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    if removedw.is_some() {
        return;
    }
    if let Some(originals) = sys::originals() {
        unsafe { (originals.freeaddrinfo)(paddrinfo) };
    }
}

#[allow(non_snake_case)]
pub unsafe extern "system" fn freeaddrinfo_w_detour(paddrinfo: *const ADDRINFOW) {
    let _detour = crate::state::DetourGuard::enter();
    if paddrinfo.is_null() {
        return;
    }
    let key = paddrinfo as usize;
    let removedw = ALLOCSW
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    if removedw.is_some() {
        return;
    }
    let removed4 = ALLOCS4
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    if removed4.is_some() {
        return;
    }
    if let Some(originals) = sys::originals() {
        unsafe { (originals.freeaddrinfo_w)(paddrinfo) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_core::Target;

    #[test]
    fn decision_matrix() {
        let no_fake = |_ip: Ipv4Addr| false;
        assert_eq!(
            decide_dns("example.com", 0, 0, true, true, no_fake),
            DnsDecision::Fake
        );
        assert_eq!(
            decide_dns("example.com", 0, 0, false, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns("localhost", 0, 0, true, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns("app.local", 0, 0, true, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns("192.168.1.1", 0, 0, true, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns("example.com", AI_NUMERICHOST as i32, 0, true, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns("example.com", 0, AF_INET6 as i32, true, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns(
                "example.com",
                windows_sys::Win32::Networking::WinSock::AI_PASSIVE as i32,
                0,
                true,
                true,
                no_fake
            ),
            DnsDecision::Original
        );
        // Single-label LAN names bypass only when LAN bypass is enabled.
        assert_eq!(
            decide_dns("router", 0, 0, true, true, no_fake),
            DnsDecision::Original
        );
        assert_eq!(
            decide_dns("router", 0, 0, true, false, no_fake),
            DnsDecision::Fake
        );
        // Trailing dot and whitespace are normalized.
        assert_eq!(
            decide_dns("  Example.COM. ", 0, 0, true, true, no_fake),
            DnsDecision::Fake
        );
    }

    #[test]
    fn service_ports() {
        assert_eq!(service_port(None), Some(0));
        assert_eq!(service_port(Some("")), Some(0));
        assert_eq!(service_port(Some("443")), Some(443));
        assert_eq!(service_port(Some("https")), Some(443));
        assert_eq!(service_port(Some("HTTP")), Some(80));
        assert_eq!(service_port(Some("domain")), Some(53));
        assert_eq!(service_port(Some("not-a-service")), None);
        assert_eq!(service_port(Some("99999")), None);
    }

    #[test]
    fn hints_to_entries() {
        assert_eq!(
            entries_from_hints(0, 0, 0, true),
            Some(vec![(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)])
        );
        assert_eq!(
            entries_from_hints(0, SOCK_STREAM, 0, true),
            Some(vec![(SOCK_STREAM, IPPROTO_TCP)])
        );
        assert_eq!(
            entries_from_hints(0, SOCK_DGRAM, 0, true),
            Some(vec![(SOCK_DGRAM, IPPROTO_UDP)])
        );
        assert_eq!(entries_from_hints(AF_INET6 as i32, 0, 0, true), None);
        assert_eq!(entries_from_hints(0, 99, 0, true), None);
    }

    #[test]
    fn builds_linked_fake_nodes() {
        let ip = Ipv4Addr::new(198, 18, 0, 7);
        let (head, nodes) = build_fake_nodes(ip, 443, &[(SOCK_STREAM, IPPROTO_TCP)]).unwrap();
        assert_eq!(nodes.len(), 1);
        let ai = unsafe { &*head };
        assert_eq!(ai.ai_family, AF_INET as i32);
        assert_eq!(ai.ai_socktype, SOCK_STREAM);
        assert!(ai.ai_next.is_null());
        let target = unsafe { sys::sockaddr_to_target(ai.ai_addr, ai.ai_addrlen as i32) }.unwrap();
        assert_eq!(target, Target::Ip("198.18.0.7:443".parse().unwrap()));
        drop(nodes);
    }

    #[test]
    fn builds_two_entries_when_socktype_unspecified() {
        let ip = Ipv4Addr::new(198, 18, 0, 8);
        let (head, nodes) = build_fake_nodes(
            ip,
            80,
            &[(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)],
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        let first = unsafe { &*head };
        let second = unsafe { &*first.ai_next };
        assert_eq!(first.ai_socktype, SOCK_STREAM);
        assert_eq!(second.ai_socktype, SOCK_DGRAM);
        assert!(second.ai_next.is_null());
        drop(nodes);
    }
}
