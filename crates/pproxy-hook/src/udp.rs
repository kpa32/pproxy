//! UDP hooks: SOCKS5 UDP ASSOCIATE with one control connection + relay
//! socket per application UDP socket, plus `sendto`/`recvfrom`/`send`/`recv`/
//! `WSASend`/`WSARecv`/`WSASendTo`/`WSARecvFrom`/`select`/`WSAPoll`/
//! `closesocket` interception.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use pproxy_core::ipc::{EventCategory, LogLevel};
use pproxy_core::socks5::{self, Reply, Target};
use pproxy_core::{ProxyFailurePolicy, ProxyProtocol};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, FD_SET, IPPROTO_TCP, IPPROTO_UDP, LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    MSG_PEEK, POLLERR, POLLHUP, POLLRDBAND, POLLRDNORM, SOCK_DGRAM, SOCK_STREAM, SOCKADDR, SOCKET,
    SOCKET_ERROR, TIMEVAL, WSABUF, WSAEHOSTUNREACH, WSAEINVAL, WSAEMSGSIZE, WSAENETUNREACH,
    WSAETIMEDOUT, WSAEWOULDBLOCK, WSAPOLLFD,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::connection;
use crate::state::{
    HookGuard, ProxyAttemptMode, RuntimeConfig, current_config, in_hook, log_event, passthrough,
    pool, proxy_attempt_mode, record_proxy_failure, record_proxy_success, tr, tr_format,
};
use crate::sys::{self, SockAddrBuf};
use crate::tcp::{self, Route};

struct RecentDest {
    /// Destination as the application sees it (real IP or fake IP).
    app: Target,
    /// Destination sent to the proxy (domain name or real IP).
    wire: Target,
}

/// One proxied UDP socket on the application side.
pub struct UdpSession {
    app_socket: SOCKET,
    app_family: u16,
    control: SOCKET,
    relay: SOCKET,
    /// `(app-visible destination, wire destination)` for connected sockets.
    connected: Mutex<Option<(Target, Target)>>,
    recent: Mutex<VecDeque<RecentDest>>,
    closed: AtomicBool,
    egress: String,
}

// Raw socket handles are just integers from Winsock's perspective; all
// mutable state is guarded by std Mutexes.
unsafe impl Send for UdpSession {}
unsafe impl Sync for UdpSession {}

impl Drop for UdpSession {
    fn drop(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(originals) = sys::originals() {
            unsafe {
                (originals.closesocket)(self.relay);
                (originals.closesocket)(self.control);
            }
        }
    }
}

static SESSIONS: LazyLock<Mutex<HashMap<SOCKET, Arc<UdpSession>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Close all active UDP sessions (called during orderly shutdown).
pub fn shutdown_all() {
    let sessions: Vec<Arc<UdpSession>> = {
        let mut map = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *map).into_values().collect()
    };
    drop(sessions);
}

fn get_session(s: SOCKET) -> Option<Arc<UdpSession>> {
    SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&s)
        .cloned()
}

struct UdpSetupError {
    message: String,
    /// True when the proxy itself could not be reached / did not respond.
    outage: bool,
}

impl UdpSetupError {
    fn outage(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            outage: true,
        }
    }

    fn rejected(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            outage: false,
        }
    }
}

enum UdpDecision {
    Session(Arc<UdpSession>),
    Direct,
    Blocked,
}

unsafe fn create_session(
    app_socket: SOCKET,
    app_family: u16,
    cfg: &RuntimeConfig,
) -> Result<Arc<UdpSession>, UdpSetupError> {
    if cfg.protocol != ProxyProtocol::Socks5 {
        return Err(UdpSetupError::rejected(tr(
            "当前出口不是 SOCKS5，不支持 UDP",
            "Current egress is not SOCKS5; UDP is unsupported",
        )));
    }
    let _guard = HookGuard::enter();
    let Some(originals) = sys::originals() else {
        return Err(UdpSetupError::rejected(tr(
            "套接字未初始化",
            "Sockets are not initialized",
        )));
    };
    let deadline = Instant::now() + tcp::HANDSHAKE_TIMEOUT;
    let ctrl_family = if cfg.proxy_addr.is_ipv4() {
        AF_INET as i32
    } else {
        AF_INET6 as i32
    };
    let control = sys::new_socket(ctrl_family, SOCK_STREAM, IPPROTO_TCP).ok_or_else(|| {
        let err = sys::last_error();
        UdpSetupError::rejected(tr_format(
            || format!("创建控制套接字失败 (错误码 {err})"),
            || format!("Failed to create control socket (error {err})"),
        ))
    })?;

    let attempt = (|| -> Result<SOCKET, UdpSetupError> {
        unsafe { sys::connect_socket(control, cfg.proxy_addr) }.map_err(|err| {
            UdpSetupError::outage(tr_format(
                || format!("连接代理 {} 失败 (错误码 {err})", cfg.proxy_label),
                || {
                    format!(
                        "Failed to connect to proxy {} (error {err})",
                        cfg.proxy_label
                    )
                },
            ))
        })?;
        unsafe { tcp::negotiate_socks5(control, cfg, deadline) }.map_err(|e| {
            if e.is_proxy_outage() {
                UdpSetupError::outage(e.describe())
            } else {
                UdpSetupError::rejected(e.describe())
            }
        })?;
        let req = socks5::udp_associate_request();
        unsafe { sys::send_all_deadline(control, &req, deadline) }.map_err(|err| {
            UdpSetupError::outage(tr_format(
                || format!("发送 UDP ASSOCIATE 失败 (错误码 {err})"),
                || format!("Failed to send UDP ASSOCIATE (error {err})"),
            ))
        })?;
        let reply = unsafe { tcp::read_socks5_reply(control, deadline) }.map_err(|e| {
            if e.is_proxy_outage() {
                UdpSetupError::outage(e.describe())
            } else {
                UdpSetupError::rejected(e.describe())
            }
        })?;
        let bind = match reply {
            Reply::Success {
                bind: Some(addr), ..
            } => addr,
            Reply::Success { bind: None, .. } => {
                return Err(UdpSetupError::rejected(tr(
                    "UDP ASSOCIATE 响应缺少可用的中继地址",
                    "UDP ASSOCIATE response has no usable relay address",
                )));
            }
            Reply::Failed { code, .. } => {
                return Err(UdpSetupError::rejected(tr_format(
                    || {
                        format!(
                            "UDP ASSOCIATE 被拒绝: {} (0x{code:02x})",
                            socks5::reply_error_message(code)
                        )
                    },
                    || {
                        format!(
                            "UDP ASSOCIATE rejected: {} (0x{code:02x})",
                            socks5::reply_error_message(code)
                        )
                    },
                )));
            }
        };
        let relay_ip = if bind.ip().is_unspecified() {
            cfg.proxy_addr.ip()
        } else {
            bind.ip()
        };
        let relay_addr = SocketAddr::new(relay_ip, bind.port());
        let relay_family = if relay_ip.is_ipv4() {
            AF_INET as i32
        } else {
            AF_INET6 as i32
        };
        let relay = sys::new_socket(relay_family, SOCK_DGRAM, IPPROTO_UDP).ok_or_else(|| {
            let err = sys::last_error();
            UdpSetupError::rejected(tr_format(
                || format!("创建 UDP 中继套接字失败 (错误码 {err})"),
                || format!("Failed to create UDP relay socket (error {err})"),
            ))
        })?;
        if let Err(err) = unsafe { sys::connect_socket(relay, relay_addr) } {
            unsafe { (originals.closesocket)(relay) };
            return Err(UdpSetupError::outage(tr_format(
                || format!("连接 UDP 中继 {relay_addr} 失败 (错误码 {err})"),
                || format!("Failed to connect to UDP relay {relay_addr} (error {err})"),
            )));
        }
        Ok(relay)
    })();

    match attempt {
        Ok(relay) => Ok(Arc::new(UdpSession {
            app_socket,
            app_family,
            control,
            relay,
            connected: Mutex::new(None),
            recent: Mutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            egress: cfg.proxy_label.clone(),
        })),
        Err(err) => {
            unsafe { (originals.closesocket)(control) };
            Err(err)
        }
    }
}

/// Decide the path for a UDP socket that needs the proxy: reuse/create a
/// SOCKS5 relay session, fall back to direct (policy `Direct`), or block
/// (policy `Block`) when the proxy is unavailable.
unsafe fn resolve_udp_session(
    app_socket: SOCKET,
    app_family: u16,
    cfg: &RuntimeConfig,
) -> UdpDecision {
    if let Some(existing) = get_session(app_socket) {
        return UdpDecision::Session(existing);
    }
    match proxy_attempt_mode(cfg.proxy_failure) {
        ProxyAttemptMode::SkipToBlock => return UdpDecision::Blocked,
        ProxyAttemptMode::SkipToDirect => return UdpDecision::Direct,
        ProxyAttemptMode::TryProxy => {}
    }
    match unsafe { create_session(app_socket, app_family, cfg) } {
        Ok(session) => {
            let mut map = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&app_socket) {
                return UdpDecision::Session(existing.clone());
            }
            map.insert(app_socket, session.clone());
            if record_proxy_success() {
                log_event(
                    LogLevel::Info,
                    EventCategory::Udp,
                    tr_format(
                        || format!("代理已恢复 → {}", cfg.proxy_label),
                        || format!("Proxy recovered → {}", cfg.proxy_label),
                    ),
                );
            }
            log_event(
                LogLevel::Info,
                EventCategory::Udp,
                tr_format(
                    || {
                        format!(
                            "UDP 中继已建立 → {} (SOCKS5 UDP ASSOCIATE)",
                            cfg.proxy_label
                        )
                    },
                    || {
                        format!(
                            "UDP relay established → {} (SOCKS5 UDP ASSOCIATE)",
                            cfg.proxy_label
                        )
                    },
                ),
            );
            UdpDecision::Session(session)
        }
        Err(err) => {
            if err.outage {
                let first = record_proxy_failure();
                match cfg.proxy_failure {
                    ProxyFailurePolicy::Direct => {
                        if first {
                            log_event(
                                LogLevel::Warn,
                                EventCategory::Udp,
                                tr_format(
                                    || {
                                        format!(
                                            "UDP 代理 {} 不可用，回退直连: {}",
                                            cfg.proxy_label, err.message
                                        )
                                    },
                                    || {
                                        format!(
                                            "UDP proxy {} unavailable, falling back to direct: {}",
                                            cfg.proxy_label, err.message
                                        )
                                    },
                                ),
                            );
                        }
                        UdpDecision::Direct
                    }
                    ProxyFailurePolicy::Block => {
                        if first {
                            log_event(
                                LogLevel::Warn,
                                EventCategory::Udp,
                                tr_format(
                                    || {
                                        format!(
                                            "UDP 代理 {} 不可用，已阻断 UDP: {}",
                                            cfg.proxy_label, err.message
                                        )
                                    },
                                    || {
                                        format!(
                                            "UDP proxy {} unavailable, UDP blocked: {}",
                                            cfg.proxy_label, err.message
                                        )
                                    },
                                ),
                            );
                        }
                        UdpDecision::Blocked
                    }
                }
            } else {
                log_event(
                    LogLevel::Warn,
                    EventCategory::Udp,
                    tr_format(
                        || format!("UDP 代理失败: {}", err.message),
                        || format!("UDP proxy failed: {}", err.message),
                    ),
                );
                UdpDecision::Blocked
            }
        }
    }
}

/// Policy decision when the protocol itself cannot carry UDP (HTTP egress).
fn udp_unsupported_decision(cfg: &RuntimeConfig) -> UdpDecision {
    match cfg.proxy_failure {
        ProxyFailurePolicy::Direct => UdpDecision::Direct,
        ProxyFailurePolicy::Block => UdpDecision::Blocked,
    }
}

unsafe fn connect_direct_target(s: SOCKET, family: u16, target: &Target) -> i32 {
    let Some(originals) = sys::originals() else {
        sys::set_error(WSAENETUNREACH);
        return SOCKET_ERROR;
    };
    let Some((buf, len)) = (unsafe { tcp::resolve_direct_sockaddr(target, family, SOCK_DGRAM) })
    else {
        sys::set_error(WSAEHOSTUNREACH);
        return SOCKET_ERROR;
    };
    let _guard = HookGuard::enter();
    let rc = unsafe { (originals.connect)(s, buf.as_sockaddr(), len) };
    if rc != 0 {
        let err = sys::last_error();
        sys::set_error(err);
    }
    rc
}

fn record_recent(session: &UdpSession, app: &Target, wire: &Target) {
    let mut recent = session.recent.lock().unwrap_or_else(|e| e.into_inner());
    recent.push_front(RecentDest {
        app: app.clone(),
        wire: wire.clone(),
    });
    while recent.len() > 16 {
        recent.pop_back();
    }
}

fn visible_source(session: &UdpSession, wire_src: &Target) -> Target {
    {
        let recent = session.recent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = recent.iter().find(|d| &d.wire == wire_src) {
            return found.app.clone();
        }
    }
    {
        let connected = session.connected.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((app, wire)) = connected.as_ref()
            && wire == wire_src
        {
            return app.clone();
        }
    }
    match wire_src {
        Target::Ip(addr) => Target::Ip(*addr),
        Target::Domain(domain, port) => {
            let fake = pool().allocate(domain);
            Target::Ip(SocketAddr::new(IpAddr::V4(fake), *port))
        }
    }
}

fn fd_set_contains(set: &FD_SET, fd: SOCKET) -> bool {
    set.fd_array[..set.fd_count as usize].contains(&fd)
}

fn timeval_from_ms(ms: u64) -> TIMEVAL {
    TIMEVAL {
        tv_sec: (ms / 1000) as i32,
        tv_usec: ((ms % 1000) * 1000) as i32,
    }
}

unsafe fn send_through_session(
    session: &UdpSession,
    data: &[u8],
    wire: &Target,
    app: &Target,
) -> i32 {
    let Some(originals) = sys::originals() else {
        sys::set_error(WSAEWOULDBLOCK);
        return SOCKET_ERROR;
    };
    let datagram = match socks5::encode_udp_datagram(wire, data) {
        Ok(datagram) => datagram,
        Err(err) => {
            log_event(
                LogLevel::Error,
                EventCategory::Udp,
                tr_format(
                    || format!("编码 UDP 报文失败: {err}"),
                    || format!("Failed to encode UDP datagram: {err}"),
                ),
            );
            sys::set_error(WSAEINVAL);
            return SOCKET_ERROR;
        }
    };
    let _guard = HookGuard::enter();
    let rc =
        unsafe { (originals.send)(session.relay, datagram.as_ptr(), datagram.len() as i32, 0) };
    if rc == SOCKET_ERROR {
        let err = sys::last_error();
        sys::set_error(err);
        log_event(
            LogLevel::Warn,
            EventCategory::Udp,
            tr_format(
                || format!("UDP 中继发送失败 (错误码 {err}): {wire}"),
                || format!("UDP relay send failed (error {err}): {wire}"),
            ),
        );
        return SOCKET_ERROR;
    }
    record_recent(session, app, wire);
    connection::track_udp_if_absent(session.app_socket, wire, &session.egress);
    connection::add_tx(session.app_socket, data.len() as u64);
    data.len() as i32
}

/// Shared receive implementation for `recvfrom`/`recv`/`WSARecv*`.
/// Returns the copied byte count or `SOCKET_ERROR` with WSA error set.
unsafe fn session_read(
    session: &UdpSession,
    buf: &mut [u8],
    from: *mut SOCKADDR,
    from_len: *mut i32,
    want_from: bool,
) -> i32 {
    let Some(originals) = sys::originals() else {
        sys::set_error(WSAEWOULDBLOCK);
        return SOCKET_ERROR;
    };
    let nonblocking = sys::is_nonblocking(session.app_socket);
    let timeout_ms: Option<u64> = if nonblocking {
        Some(0)
    } else {
        unsafe { sys::socket_rcv_timeout_ms(session.app_socket) }
    };

    for _attempt in 0..16 {
        let mut set = FD_SET {
            fd_count: 0,
            fd_array: [0; 64],
        };
        set.fd_array[0] = session.app_socket;
        set.fd_count = 1;
        if session.relay != session.app_socket {
            set.fd_array[1] = session.relay;
            set.fd_count = 2;
        }
        let tv = timeout_ms.map(timeval_from_ms);
        let tv_ptr = tv
            .as_ref()
            .map_or(std::ptr::null(), |t| t as *const TIMEVAL);
        let rc = unsafe {
            (originals.select)(
                0,
                &mut set,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                tv_ptr,
            )
        };
        if rc == SOCKET_ERROR {
            let err = sys::last_error();
            sys::set_error(err);
            return SOCKET_ERROR;
        }
        if rc == 0 {
            sys::set_error(if nonblocking {
                WSAEWOULDBLOCK
            } else {
                WSAETIMEDOUT
            });
            return SOCKET_ERROR;
        }
        if fd_set_contains(&set, session.app_socket) {
            // A directly-sent (bypassed / fail-open) datagram arrived on the
            // application socket itself.
            let flen = if from_len.is_null() {
                0
            } else {
                unsafe { *from_len }
            };
            let mut flen_mut = flen;
            let n = unsafe {
                (originals.recvfrom)(
                    session.app_socket,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    0,
                    from,
                    if from.is_null() {
                        std::ptr::null_mut()
                    } else {
                        &mut flen_mut
                    },
                )
            };
            if n >= 0 && !from.is_null() && !from_len.is_null() {
                unsafe { *from_len = flen_mut };
            }
            return n;
        }
        if !fd_set_contains(&set, session.relay) {
            continue;
        }
        let mut tmp = vec![0u8; 65535 + 512];
        let mut from_storage = SockAddrBuf::zeroed();
        let mut flen: i32 = std::mem::size_of::<SockAddrBuf>() as i32;
        let n = unsafe {
            (originals.recvfrom)(
                session.relay,
                tmp.as_mut_ptr(),
                tmp.len() as i32,
                0,
                from_storage.as_sockaddr_mut(),
                &mut flen,
            )
        };
        if n < 0 {
            let err = sys::last_error();
            if err == WSAEWOULDBLOCK {
                continue;
            }
            sys::set_error(err);
            return SOCKET_ERROR;
        }
        let data = &tmp[..n as usize];
        let Ok((wire_src, payload)) = socks5::parse_udp_datagram(data) else {
            log_event(
                LogLevel::Warn,
                EventCategory::Udp,
                crate::state::tr(
                    "收到无法解析的 SOCKS5 UDP 响应，已丢弃",
                    "Discarding unparseable SOCKS5 UDP response",
                ),
            );
            continue;
        };
        if payload.len() > buf.len() {
            buf.copy_from_slice(&payload[..buf.len()]);
            sys::set_error(WSAEMSGSIZE);
            return SOCKET_ERROR;
        }
        buf[..payload.len()].copy_from_slice(payload);
        if want_from && !from.is_null() && !from_len.is_null() {
            let app_source = visible_source(session, &wire_src);
            let mut sbuf = SockAddrBuf::zeroed();
            if let Some(len) = sys::target_to_sockaddr(&app_source, session.app_family, &mut sbuf) {
                let cap = unsafe { *from_len };
                let copy = cap.min(len).max(0) as usize;
                unsafe {
                    std::ptr::copy_nonoverlapping(sbuf.0.as_ptr(), from as *mut u8, copy);
                    *from_len = copy as i32;
                }
            }
        }
        connection::add_rx(session.app_socket, payload.len() as u64);
        return payload.len() as i32;
    }
    sys::set_error(WSAETIMEDOUT);
    SOCKET_ERROR
}

unsafe fn gather_wsabufs(buffers: *const WSABUF, count: u32) -> Option<Vec<u8>> {
    if buffers.is_null() || count > 1024 {
        return None;
    }
    let mut total = 0usize;
    for i in 0..count as usize {
        let b = unsafe { &*buffers.add(i) };
        if b.len > 0 && b.buf.is_null() {
            return None;
        }
        total = total.checked_add(b.len as usize)?;
        if total > 1024 * 1024 {
            return None;
        }
    }
    let mut out = Vec::with_capacity(total);
    for i in 0..count as usize {
        let b = unsafe { &*buffers.add(i) };
        if b.len > 0 {
            out.extend_from_slice(unsafe { std::slice::from_raw_parts(b.buf, b.len as usize) });
        }
    }
    Some(out)
}

/// Total capacity of a WSABUF array, capped at 1 MiB.
unsafe fn wsabuf_capacity(buffers: *const WSABUF, count: u32) -> Option<usize> {
    if buffers.is_null() || count == 0 || count > 1024 {
        return None;
    }
    let mut total = 0usize;
    for i in 0..count as usize {
        let b = unsafe { &*buffers.add(i) };
        total = total.checked_add(b.len as usize)?;
        if total > 1024 * 1024 {
            return None;
        }
    }
    Some(total)
}

unsafe fn scatter_wsabufs(buffers: *const WSABUF, count: u32, data: &[u8]) {
    let mut offset = 0usize;
    for i in 0..count as usize {
        let b = unsafe { &*buffers.add(i) };
        let take = (b.len as usize).min(data.len() - offset);
        if take > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(data[offset..].as_ptr(), b.buf, take);
            }
            offset += take;
        }
        if offset >= data.len() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Connect / send / recv hooks
// ---------------------------------------------------------------------------

/// Called from the `connect` hook for datagram sockets.
pub unsafe fn connect_dgram(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    target: &Target,
    family: u16,
    cfg: &RuntimeConfig,
) -> i32 {
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe { (originals.connect)(s, name, namelen) };
    match tcp::route_for_target(target, cfg) {
        Route::Bypass(_) => call_original(),
        Route::Proxy(wire) => {
            if !cfg.proxy_udp {
                // UDP proxying explicitly disabled by the user.
                return unsafe { connect_direct_target(s, family, &wire) };
            }
            if cfg.protocol != ProxyProtocol::Socks5 {
                return match udp_unsupported_decision(cfg) {
                    UdpDecision::Direct => unsafe { connect_direct_target(s, family, &wire) },
                    UdpDecision::Blocked | UdpDecision::Session(_) => {
                        sys::set_error(WSAENETUNREACH);
                        SOCKET_ERROR
                    }
                };
            }
            match unsafe { resolve_udp_session(s, family, cfg) } {
                UdpDecision::Session(session) => {
                    *session.connected.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some((target.clone(), wire.clone()));
                    record_recent(&session, target, &wire);
                    connection::track_udp_if_absent(s, &wire, &cfg.proxy_label);
                    0
                }
                UdpDecision::Direct => unsafe { connect_direct_target(s, family, &wire) },
                UdpDecision::Blocked => {
                    sys::set_error(WSAENETUNREACH);
                    SOCKET_ERROR
                }
            }
        }
    }
}

pub unsafe extern "system" fn sendto_detour(
    s: SOCKET,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const SOCKADDR,
    tolen: i32,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe { (originals.sendto)(s, buf, len, flags, to, tolen) };
    if passthrough() || len < 0 || buf.is_null() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        let rc = call_original();
        if rc > 0 {
            connection::add_tx(s, rc as u64);
        }
        return rc;
    }
    if flags & MSG_PEEK != 0 {
        return call_original();
    }
    let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    if !to.is_null() && tolen > 0 {
        let Some(target) = (unsafe { sys::sockaddr_to_target(to, tolen) }) else {
            return call_original();
        };
        let Some(family) = (unsafe { sys::sockaddr_family(to) }) else {
            return call_original();
        };
        match tcp::route_for_target(&target, &cfg) {
            Route::Bypass(_) => call_original(),
            Route::Proxy(wire) => {
                if !cfg.proxy_udp {
                    let Some((direct, direct_len)) =
                        (unsafe { tcp::resolve_direct_sockaddr(&wire, family, SOCK_DGRAM) })
                    else {
                        sys::set_error(WSAEHOSTUNREACH);
                        return SOCKET_ERROR;
                    };
                    return unsafe {
                        (originals.sendto)(s, buf, len, flags, direct.as_sockaddr(), direct_len)
                    };
                }
                if cfg.protocol != ProxyProtocol::Socks5 {
                    return match udp_unsupported_decision(&cfg) {
                        UdpDecision::Direct => {
                            let Some((direct, direct_len)) = (unsafe {
                                tcp::resolve_direct_sockaddr(&wire, family, SOCK_DGRAM)
                            }) else {
                                sys::set_error(WSAEHOSTUNREACH);
                                return SOCKET_ERROR;
                            };
                            unsafe {
                                (originals.sendto)(
                                    s,
                                    buf,
                                    len,
                                    flags,
                                    direct.as_sockaddr(),
                                    direct_len,
                                )
                            }
                        }
                        UdpDecision::Blocked | UdpDecision::Session(_) => {
                            sys::set_error(WSAENETUNREACH);
                            SOCKET_ERROR
                        }
                    };
                }
                match unsafe { resolve_udp_session(s, family, &cfg) } {
                    UdpDecision::Session(session) => unsafe {
                        send_through_session(&session, data, &wire, &target)
                    },
                    UdpDecision::Direct => {
                        let Some((direct, direct_len)) =
                            (unsafe { tcp::resolve_direct_sockaddr(&wire, family, SOCK_DGRAM) })
                        else {
                            sys::set_error(WSAEHOSTUNREACH);
                            return SOCKET_ERROR;
                        };
                        unsafe {
                            (originals.sendto)(s, buf, len, flags, direct.as_sockaddr(), direct_len)
                        }
                    }
                    UdpDecision::Blocked => {
                        sys::set_error(WSAENETUNREACH);
                        SOCKET_ERROR
                    }
                }
            }
        }
    } else {
        // `to == NULL`: send on a connected UDP socket.
        let Some(session) = get_session(s) else {
            return call_original();
        };
        let connected = session
            .connected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some((app, wire)) = connected else {
            return call_original();
        };
        unsafe { send_through_session(&session, data, &wire, &app) }
    }
}

pub unsafe extern "system" fn send_detour(s: SOCKET, buf: *const u8, len: i32, flags: i32) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe { (originals.send)(s, buf, len, flags) };
    if passthrough() || len < 0 || buf.is_null() {
        return call_original();
    }
    if current_config().is_none() {
        return call_original();
    }
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        let rc = call_original();
        if rc > 0 {
            connection::add_tx(s, rc as u64);
        }
        return rc;
    }
    if flags & MSG_PEEK != 0 {
        return call_original();
    }
    let Some(session) = get_session(s) else {
        return call_original();
    };
    let connected = session
        .connected
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some((app, wire)) = connected else {
        return call_original();
    };
    let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    unsafe { send_through_session(&session, data, &wire, &app) }
}

pub unsafe extern "system" fn recvfrom_detour(
    s: SOCKET,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut SOCKADDR,
    fromlen: *mut i32,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe { (originals.recvfrom)(s, buf, len, flags, from, fromlen) };
    if passthrough() || len < 0 || buf.is_null() || flags & MSG_PEEK != 0 {
        return call_original();
    }
    if current_config().is_none() {
        return call_original();
    }
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        let rc = call_original();
        if rc > 0 {
            connection::add_rx(s, rc as u64);
        }
        return rc;
    }
    let Some(session) = get_session(s) else {
        return call_original();
    };
    let target_buf = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    let _guard = HookGuard::enter();
    unsafe { session_read(&session, target_buf, from, fromlen, true) }
}

pub unsafe extern "system" fn recv_detour(s: SOCKET, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe { (originals.recv)(s, buf, len, flags) };
    if passthrough() || len < 0 || buf.is_null() || flags & MSG_PEEK != 0 {
        return call_original();
    }
    if current_config().is_none() {
        return call_original();
    }
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        let rc = call_original();
        if rc > 0 {
            connection::add_rx(s, rc as u64);
        }
        return rc;
    }
    let Some(session) = get_session(s) else {
        return call_original();
    };
    let target_buf = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    let _guard = HookGuard::enter();
    unsafe {
        session_read(
            &session,
            target_buf,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            false,
        )
    }
}

pub unsafe extern "system" fn wsasendto_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    to: *const SOCKADDR,
    tolen: i32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe {
        (originals.wsasendto)(
            s,
            buffers,
            buffer_count,
            bytes_sent,
            flags,
            to,
            tolen,
            overlapped,
            completion,
        )
    };
    if passthrough() || !overlapped.is_null() || completion.is_some() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        return call_original();
    }
    let Some(data) = (unsafe { gather_wsabufs(buffers, buffer_count) }) else {
        return call_original();
    };
    let rc = if !to.is_null() && tolen > 0 {
        let Some(target) = (unsafe { sys::sockaddr_to_target(to, tolen) }) else {
            return call_original();
        };
        let Some(family) = (unsafe { sys::sockaddr_family(to) }) else {
            return call_original();
        };
        match tcp::route_for_target(&target, &cfg) {
            Route::Bypass(_) => return call_original(),
            Route::Proxy(wire) => {
                if !cfg.proxy_udp {
                    let Some((direct, direct_len)) =
                        (unsafe { tcp::resolve_direct_sockaddr(&wire, family, SOCK_DGRAM) })
                    else {
                        sys::set_error(WSAEHOSTUNREACH);
                        return SOCKET_ERROR;
                    };
                    let rc = unsafe {
                        (originals.wsasendto)(
                            s,
                            buffers,
                            buffer_count,
                            bytes_sent,
                            flags,
                            direct.as_sockaddr(),
                            direct_len,
                            overlapped,
                            completion,
                        )
                    };
                    return if rc == 0 { 0 } else { SOCKET_ERROR };
                }
                if cfg.protocol != ProxyProtocol::Socks5 {
                    return match udp_unsupported_decision(&cfg) {
                        UdpDecision::Direct => {
                            let Some((direct, direct_len)) = (unsafe {
                                tcp::resolve_direct_sockaddr(&wire, family, SOCK_DGRAM)
                            }) else {
                                sys::set_error(WSAEHOSTUNREACH);
                                return SOCKET_ERROR;
                            };
                            let rc = unsafe {
                                (originals.wsasendto)(
                                    s,
                                    buffers,
                                    buffer_count,
                                    bytes_sent,
                                    flags,
                                    direct.as_sockaddr(),
                                    direct_len,
                                    overlapped,
                                    completion,
                                )
                            };
                            if rc == 0 { 0 } else { SOCKET_ERROR }
                        }
                        UdpDecision::Blocked | UdpDecision::Session(_) => {
                            sys::set_error(WSAENETUNREACH);
                            SOCKET_ERROR
                        }
                    };
                }
                match unsafe { resolve_udp_session(s, family, &cfg) } {
                    UdpDecision::Session(session) => unsafe {
                        send_through_session(&session, &data, &wire, &target)
                    },
                    UdpDecision::Direct => {
                        let Some((direct, direct_len)) =
                            (unsafe { tcp::resolve_direct_sockaddr(&wire, family, SOCK_DGRAM) })
                        else {
                            sys::set_error(WSAEHOSTUNREACH);
                            return SOCKET_ERROR;
                        };
                        let rc = unsafe {
                            (originals.wsasendto)(
                                s,
                                buffers,
                                buffer_count,
                                bytes_sent,
                                flags,
                                direct.as_sockaddr(),
                                direct_len,
                                overlapped,
                                completion,
                            )
                        };
                        if rc == 0 { 0 } else { SOCKET_ERROR }
                    }
                    UdpDecision::Blocked => {
                        sys::set_error(WSAENETUNREACH);
                        SOCKET_ERROR
                    }
                }
            }
        }
    } else {
        let Some(session) = get_session(s) else {
            return call_original();
        };
        let connected = session
            .connected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some((app, wire)) = connected else {
            return call_original();
        };
        unsafe { send_through_session(&session, &data, &wire, &app) }
    };
    if rc < 0 {
        return SOCKET_ERROR;
    }
    if !bytes_sent.is_null() {
        unsafe { *bytes_sent = rc as u32 };
    }
    0
}

pub unsafe extern "system" fn wsasend_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe {
        (originals.wsasend)(
            s,
            buffers,
            buffer_count,
            bytes_sent,
            flags,
            overlapped,
            completion,
        )
    };
    if passthrough() || !overlapped.is_null() || completion.is_some() {
        return call_original();
    }
    if current_config().is_none() {
        return call_original();
    }
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        let rc = call_original();
        if rc == 0 && !bytes_sent.is_null() {
            connection::add_tx(s, unsafe { *bytes_sent } as u64);
        }
        return rc;
    }
    let Some(session) = get_session(s) else {
        return call_original();
    };
    let connected = session
        .connected
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some((app, wire)) = connected else {
        return call_original();
    };
    let Some(data) = (unsafe { gather_wsabufs(buffers, buffer_count) }) else {
        return call_original();
    };
    let rc = unsafe { send_through_session(&session, &data, &wire, &app) };
    if rc < 0 {
        return SOCKET_ERROR;
    }
    if !bytes_sent.is_null() {
        unsafe { *bytes_sent = rc as u32 };
    }
    0
}

pub unsafe extern "system" fn wsarecvfrom_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    from: *mut SOCKADDR,
    fromlen: *mut i32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe {
        (originals.wsarecvfrom)(
            s,
            buffers,
            buffer_count,
            bytes_recvd,
            flags,
            from,
            fromlen,
            overlapped,
            completion,
        )
    };
    if passthrough() || !overlapped.is_null() || completion.is_some() {
        return call_original();
    }
    if current_config().is_none() {
        return call_original();
    }
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        return call_original();
    }
    if !flags.is_null() && unsafe { *flags } & MSG_PEEK as u32 != 0 {
        return call_original();
    }
    let Some(session) = get_session(s) else {
        return call_original();
    };
    let Some(capacity) = (unsafe { wsabuf_capacity(buffers, buffer_count) }) else {
        return call_original();
    };
    let mut tmp = vec![0u8; capacity];
    let _guard = HookGuard::enter();
    let n = unsafe { session_read(&session, &mut tmp, from, fromlen, true) };
    if n < 0 {
        return SOCKET_ERROR;
    }
    unsafe { scatter_wsabufs(buffers, buffer_count, &tmp[..n as usize]) };
    if !bytes_recvd.is_null() {
        unsafe { *bytes_recvd = n as u32 };
    }
    if !flags.is_null() {
        unsafe { *flags = 0 };
    }
    0
}

pub unsafe extern "system" fn wsarecv_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe {
        (originals.wsarecv)(
            s,
            buffers,
            buffer_count,
            bytes_recvd,
            flags,
            overlapped,
            completion,
        )
    };
    if passthrough() || !overlapped.is_null() || completion.is_some() {
        return call_original();
    }
    if current_config().is_none() {
        return call_original();
    }
    if unsafe { sys::is_datagram_socket(s) } != Some(true) {
        let rc = call_original();
        if rc == 0 && !bytes_recvd.is_null() {
            connection::add_rx(s, unsafe { *bytes_recvd } as u64);
        }
        return rc;
    }
    if !flags.is_null() && unsafe { *flags } & MSG_PEEK as u32 != 0 {
        return call_original();
    }
    let Some(session) = get_session(s) else {
        return call_original();
    };
    let Some(capacity) = (unsafe { wsabuf_capacity(buffers, buffer_count) }) else {
        return call_original();
    };
    let mut tmp = vec![0u8; capacity];
    let _guard = HookGuard::enter();
    let n = unsafe {
        session_read(
            &session,
            &mut tmp,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            false,
        )
    };
    if n < 0 {
        return SOCKET_ERROR;
    }
    unsafe { scatter_wsabufs(buffers, buffer_count, &tmp[..n as usize]) };
    if !bytes_recvd.is_null() {
        unsafe { *bytes_recvd = n as u32 };
    }
    if !flags.is_null() {
        unsafe { *flags = 0 };
    }
    0
}

// ---------------------------------------------------------------------------
// Readiness multiplexing / cleanup
// ---------------------------------------------------------------------------

pub unsafe extern "system" fn select_detour(
    nfds: i32,
    readfds: *mut FD_SET,
    writefds: *mut FD_SET,
    exceptfds: *mut FD_SET,
    timeout: *const TIMEVAL,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    if passthrough() || readfds.is_null() {
        return unsafe { (originals.select)(nfds, readfds, writefds, exceptfds, timeout) };
    }
    let sessions = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    if sessions.is_empty() {
        drop(sessions);
        return unsafe { (originals.select)(nfds, readfds, writefds, exceptfds, timeout) };
    }
    let orig_set: FD_SET = unsafe { *readfds };
    let mut work = FD_SET {
        fd_count: 0,
        fd_array: [0; 64],
    };
    let mut pairs: Vec<(SOCKET, SOCKET)> = Vec::new();
    let orig_fds = orig_set.fd_array;
    let orig_count = orig_set.fd_count as usize;
    for &fd in &orig_fds[..orig_count] {
        if work.fd_count as usize >= work.fd_array.len() {
            drop(sessions);
            return unsafe { (originals.select)(nfds, readfds, writefds, exceptfds, timeout) };
        }
        work.fd_array[work.fd_count as usize] = fd;
        work.fd_count += 1;
        if let Some(session) = sessions.get(&fd)
            && (work.fd_count as usize) < work.fd_array.len()
        {
            work.fd_array[work.fd_count as usize] = session.relay;
            work.fd_count += 1;
            pairs.push((fd, session.relay));
        }
    }
    drop(sessions);
    let rc = unsafe { (originals.select)(nfds, &mut work, writefds, exceptfds, timeout) };
    if rc == SOCKET_ERROR {
        let err = sys::last_error();
        sys::set_error(err);
        return SOCKET_ERROR;
    }
    let ready = |fd: SOCKET| fd_set_contains(&work, fd);
    let mut out = FD_SET {
        fd_count: 0,
        fd_array: [0; 64],
    };
    for &fd in &orig_fds[..orig_count] {
        let relay_ready = pairs
            .iter()
            .find(|(app, _)| *app == fd)
            .map(|(_, relay)| ready(*relay))
            .unwrap_or(false);
        if (ready(fd) || relay_ready) && (out.fd_count as usize) < out.fd_array.len() {
            out.fd_array[out.fd_count as usize] = fd;
            out.fd_count += 1;
        }
    }
    unsafe { *readfds = out };
    if rc == 0 {
        return 0;
    }
    let mut total = out.fd_count as i32;
    if !writefds.is_null() {
        total += unsafe { (*writefds).fd_count as i32 };
    }
    if !exceptfds.is_null() {
        total += unsafe { (*exceptfds).fd_count as i32 };
    }
    if total == 0 { rc } else { total }
}

pub unsafe extern "system" fn wsapoll_detour(
    fd_array: *mut WSAPOLLFD,
    fds: u32,
    timeout: i32,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    if passthrough() || fd_array.is_null() || fds == 0 {
        return unsafe { (originals.wsapoll)(fd_array, fds, timeout) };
    }
    let sessions = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    if sessions.is_empty() {
        drop(sessions);
        return unsafe { (originals.wsapoll)(fd_array, fds, timeout) };
    }
    let original_entries: Vec<WSAPOLLFD> =
        unsafe { std::slice::from_raw_parts(fd_array, fds as usize) }.to_vec();
    const POLL_READ: i16 = POLLRDNORM | POLLRDBAND;
    let mut work: Vec<WSAPOLLFD> = Vec::with_capacity(fds as usize * 2);
    let mut relay_index: Vec<Option<usize>> = vec![None; fds as usize];
    for (i, entry) in original_entries.iter().enumerate() {
        work.push(WSAPOLLFD {
            fd: entry.fd,
            events: entry.events,
            revents: 0,
        });
        if entry.events & POLL_READ != 0
            && let Some(session) = sessions.get(&entry.fd)
        {
            relay_index[i] = Some(work.len());
            work.push(WSAPOLLFD {
                fd: session.relay,
                events: POLL_READ,
                revents: 0,
            });
        }
    }
    drop(sessions);
    let rc = unsafe { (originals.wsapoll)(work.as_mut_ptr(), work.len() as u32, timeout) };
    if rc == SOCKET_ERROR {
        let err = sys::last_error();
        sys::set_error(err);
        return SOCKET_ERROR;
    }
    let mut ready_count = 0i32;
    const READ_AND_ERRORS: i16 = POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR;
    for (i, original) in original_entries.iter().enumerate() {
        let mut revents = work[i].revents;
        if let Some(relay_idx) = relay_index[i] {
            revents |= work[relay_idx].revents & READ_AND_ERRORS;
        }
        unsafe {
            fd_array.add(i).write(WSAPOLLFD {
                fd: original.fd,
                events: original.events,
                revents,
            });
        }
        if revents != 0 {
            ready_count += 1;
        }
    }
    if rc == 0 { 0 } else { ready_count }
}

pub unsafe extern "system" fn closesocket_detour(s: SOCKET) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    if !in_hook() {
        connection::forget(s);
        let removed = SESSIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&s);
        sys::forget_socket(s);
        drop(removed);
    }
    unsafe { (originals.closesocket)(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_set_membership() {
        let mut set = FD_SET {
            fd_count: 2,
            fd_array: [0; 64],
        };
        set.fd_array[0] = 10;
        set.fd_array[1] = 20;
        assert!(fd_set_contains(&set, 10));
        assert!(fd_set_contains(&set, 20));
        assert!(!fd_set_contains(&set, 30));
    }

    #[test]
    fn timeval_conversion() {
        let tv = timeval_from_ms(1500);
        assert_eq!(tv.tv_sec, 1);
        assert_eq!(tv.tv_usec, 500_000);
        let tv = timeval_from_ms(0);
        assert_eq!(tv.tv_sec, 0);
        assert_eq!(tv.tv_usec, 0);
    }

    #[test]
    fn visible_source_maps_fake_ip_destinations() {
        let pool = pool();
        let fake = pool.allocate("udp-source-test.example");
        let app = Target::Ip(SocketAddr::new(IpAddr::V4(fake), 5353));
        let wire = Target::Domain("udp-source-test.example".into(), 5353);
        let session = UdpSession {
            app_socket: 1,
            app_family: AF_INET,
            control: 2,
            relay: 3,
            connected: Mutex::new(None),
            recent: Mutex::new(VecDeque::new()),
            closed: AtomicBool::new(true), // do not touch sockets on drop
            egress: String::new(),
        };
        record_recent(&session, &app, &wire);
        assert_eq!(visible_source(&session, &wire), app);
        let real = Target::Ip("8.8.8.8:53".parse().unwrap());
        assert_eq!(visible_source(&session, &real), real);
    }

    #[test]
    fn wsabuf_gather_and_scatter() {
        let a = b"hello ";
        let b = b"world";
        let bufs = [
            WSABUF {
                len: a.len() as u32,
                buf: a.as_ptr() as *mut u8,
            },
            WSABUF {
                len: b.len() as u32,
                buf: b.as_ptr() as *mut u8,
            },
        ];
        let gathered = unsafe { gather_wsabufs(bufs.as_ptr(), 2) }.unwrap();
        assert_eq!(gathered, b"hello world");

        let mut out1 = [0u8; 4];
        let mut out2 = [0u8; 8];
        let outputs = [
            WSABUF {
                len: out1.len() as u32,
                buf: out1.as_mut_ptr(),
            },
            WSABUF {
                len: out2.len() as u32,
                buf: out2.as_mut_ptr(),
            },
        ];
        unsafe { scatter_wsabufs(outputs.as_ptr(), 2, &gathered) };
        assert_eq!(&out1, b"hell");
        assert_eq!(&out2[..7], b"o world");
    }
}
