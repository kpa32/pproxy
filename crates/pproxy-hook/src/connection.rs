//! Live connection / traffic tracking for proxied sockets.
//!
//! The hook keeps a small table of proxied TCP sockets and UDP sessions,
//! counts application-visible bytes in the send/recv detours and reports
//! structured events (open / periodic traffic / close) to PProxy over the
//! existing event pipe. Direct bypass / blocked / failed TCP decisions are
//! reported as one-shot history events. Payload contents are never recorded.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Instant;

use pproxy_core::BypassReason;
use pproxy_core::ipc::{ConnectionProtocol, ConnectionReason, ConnectionRoute, HookMessage};
use pproxy_core::socks5::Target;
use windows_sys::Win32::Networking::WinSock::SOCKET;

use crate::state::send_message;

/// Minimum interval between periodic traffic updates per hook process.
const FLUSH_INTERVAL_MS: u64 = 500;

struct Tracked {
    id: u64,
    protocol: ConnectionProtocol,
    target: String,
    port: u16,
    egress: String,
    up: AtomicU64,
    down: AtomicU64,
    reported_up: AtomicU64,
    reported_down: AtomicU64,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static START: LazyLock<Instant> = LazyLock::new(Instant::now);
static FLUSH_LAST_MS: AtomicU64 = AtomicU64::new(0);
static TRACKED: LazyLock<RwLock<HashMap<usize, Arc<Tracked>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn target_parts(target: &Target) -> (String, u16) {
    match target {
        Target::Domain(domain, port) => (domain.clone(), *port),
        Target::Ip(addr) => (addr.ip().to_string(), addr.port()),
    }
}

fn socket_key(socket: SOCKET) -> usize {
    socket
}

fn insert_tracked(socket: SOCKET, protocol: ConnectionProtocol, target: &Target, egress: &str) {
    let (host, port) = target_parts(target);
    let id = next_id();
    let entry = Arc::new(Tracked {
        id,
        protocol,
        target: host.clone(),
        port,
        egress: egress.to_string(),
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
        reported_up: AtomicU64::new(0),
        reported_down: AtomicU64::new(0),
    });
    let key = socket_key(socket);
    let old = {
        let mut map = TRACKED.write().unwrap_or_else(|e| e.into_inner());
        let old = map.remove(&key);
        map.insert(key, entry.clone());
        old
    };
    if let Some(old) = old {
        emit_close(&old);
    }
    let _ = send_message(HookMessage::ConnectionOpened {
        id,
        protocol,
        target: host,
        port,
        route: ConnectionRoute::Proxy,
        egress: egress.to_string(),
    });
}

/// Start tracking a successful proxied TCP connection. Replaces any previous
/// entry associated with the same socket handle.
pub fn track_tcp(socket: SOCKET, target: &Target, egress: &str) {
    insert_tracked(socket, ConnectionProtocol::Tcp, target, egress);
}

/// Start tracking a proxied UDP session if this socket is not tracked yet.
pub fn track_udp_if_absent(socket: SOCKET, target: &Target, egress: &str) {
    let key = socket_key(socket);
    let present = {
        let map = TRACKED.read().unwrap_or_else(|e| e.into_inner());
        map.contains_key(&key)
    };
    if !present {
        insert_tracked(socket, ConnectionProtocol::Udp, target, egress);
    }
}

fn emit_close(entry: &Tracked) {
    let up = entry.up.load(Ordering::Relaxed);
    let down = entry.down.load(Ordering::Relaxed);
    entry.reported_up.store(up, Ordering::Relaxed);
    entry.reported_down.store(down, Ordering::Relaxed);
    let _ = send_message(HookMessage::ConnectionClosed {
        id: entry.id,
        up_bytes: up,
        down_bytes: down,
    });
}

/// Stop tracking a socket (called from the closesocket detour) and emit its
/// final counters.
pub fn forget(socket: SOCKET) {
    let removed = {
        let mut map = TRACKED.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&socket_key(socket))
    };
    if let Some(entry) = removed {
        emit_close(&entry);
    }
}

/// Emit final counters for every active tracked connection and clear the
/// table (used when proxying is paused).
pub fn close_all() {
    let entries: Vec<Arc<Tracked>> = {
        let mut map = TRACKED.write().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *map).into_values().collect()
    };
    for entry in entries {
        emit_close(&entry);
    }
}

/// Drop tracking state without emitting events (used before DLL unmap; the
/// engine closes active rows when the session disappears).
pub fn clear() {
    let mut map = TRACKED.write().unwrap_or_else(|e| e.into_inner());
    map.clear();
}

/// Re-announce currently tracked connections after a new PProxy client
/// connects (e.g. PProxy restarted while the hook stayed resident). The new
/// engine has an empty table, so replay open + current counters; subsequent
/// traffic/close events update the same hook connection id.
pub fn replay_active() {
    let entries: Vec<Arc<Tracked>> = {
        let map = TRACKED.read().unwrap_or_else(|e| e.into_inner());
        map.values().cloned().collect()
    };
    for entry in entries {
        let up = entry.up.load(Ordering::Relaxed);
        let down = entry.down.load(Ordering::Relaxed);
        let _ = send_message(HookMessage::ConnectionOpened {
            id: entry.id,
            protocol: entry.protocol,
            target: entry.target.clone(),
            port: entry.port,
            route: ConnectionRoute::Proxy,
            egress: entry.egress.clone(),
        });
        if up > 0 || down > 0 {
            let _ = send_message(HookMessage::ConnectionTraffic {
                id: entry.id,
                up_bytes: up,
                down_bytes: down,
            });
        }
        entry.reported_up.store(up, Ordering::Relaxed);
        entry.reported_down.store(down, Ordering::Relaxed);
    }
}

fn lookup(socket: SOCKET) -> Option<Arc<Tracked>> {
    let map = TRACKED.read().unwrap_or_else(|e| e.into_inner());
    map.get(&socket_key(socket)).cloned()
}

/// Count bytes sent by the application on a tracked proxied socket.
#[inline]
pub fn add_tx(socket: SOCKET, bytes: u64) {
    if bytes == 0 {
        return;
    }
    if let Some(entry) = lookup(socket) {
        entry.up.fetch_add(bytes, Ordering::Relaxed);
        flush_if_due();
    }
}

/// Count bytes received by the application on a tracked proxied socket.
#[inline]
pub fn add_rx(socket: SOCKET, bytes: u64) {
    if bytes == 0 {
        return;
    }
    if let Some(entry) = lookup(socket) {
        entry.down.fetch_add(bytes, Ordering::Relaxed);
        flush_if_due();
    }
}

/// Emit absolute byte counters for active connections at most twice a second.
/// Called on the data path and periodically from the event thread so idle
/// active connections still receive their final active counters.
pub(crate) fn flush_if_due() {
    let now = START.elapsed().as_millis() as u64;
    let last = FLUSH_LAST_MS.load(Ordering::Relaxed);
    if now < last + FLUSH_INTERVAL_MS {
        return;
    }
    if FLUSH_LAST_MS
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let entries: Vec<Arc<Tracked>> = {
        let map = TRACKED.read().unwrap_or_else(|e| e.into_inner());
        map.values().cloned().collect()
    };
    for entry in entries {
        let up = entry.up.load(Ordering::Relaxed);
        let down = entry.down.load(Ordering::Relaxed);
        if up == entry.reported_up.load(Ordering::Relaxed)
            && down == entry.reported_down.load(Ordering::Relaxed)
        {
            continue;
        }
        if send_message(HookMessage::ConnectionTraffic {
            id: entry.id,
            up_bytes: up,
            down_bytes: down,
        }) {
            entry.reported_up.store(up, Ordering::Relaxed);
            entry.reported_down.store(down, Ordering::Relaxed);
        }
    }
}

fn emit_event(
    protocol: ConnectionProtocol,
    target: &Target,
    route: ConnectionRoute,
    reason: ConnectionReason,
    detail: String,
) {
    let (host, port) = target_parts(target);
    let _ = send_message(HookMessage::ConnectionEvent {
        id: next_id(),
        protocol,
        target: host,
        port,
        route,
        reason,
        detail,
    });
}

/// Record a direct bypass decision. Fixed loopback traffic is intentionally
/// not recorded to avoid flooding the connection history with local IPC.
pub fn record_bypass(protocol: ConnectionProtocol, target: &Target, why: BypassReason) {
    let reason = match why {
        BypassReason::Loopback => return,
        BypassReason::Special => ConnectionReason::SpecialAddress,
        BypassReason::Cidr => ConnectionReason::DirectCidr,
    };
    emit_event(
        protocol,
        target,
        ConnectionRoute::Direct,
        reason,
        String::new(),
    );
}

pub fn record_direct_fallback(protocol: ConnectionProtocol, target: &Target) {
    emit_event(
        protocol,
        target,
        ConnectionRoute::Direct,
        ConnectionReason::FallbackDirect,
        String::new(),
    );
}

pub fn record_blocked(protocol: ConnectionProtocol, target: &Target, reason: ConnectionReason) {
    emit_event(
        protocol,
        target,
        ConnectionRoute::Blocked,
        reason,
        String::new(),
    );
}

pub fn record_failed(
    protocol: ConnectionProtocol,
    target: &Target,
    reason: ConnectionReason,
    detail: String,
) {
    emit_event(protocol, target, ConnectionRoute::Failed, reason, detail);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_parts_formats_domain_and_ip() {
        let domain = Target::Domain("example.com".into(), 443);
        assert_eq!(target_parts(&domain), ("example.com".to_string(), 443));
        let ip = Target::Ip("192.168.1.5:53".parse().unwrap());
        assert_eq!(target_parts(&ip), ("192.168.1.5".to_string(), 53));
        let v6 = Target::Ip("[fd00::1]:8443".parse().unwrap());
        assert_eq!(target_parts(&v6), ("fd00::1".to_string(), 8443));
    }
}
