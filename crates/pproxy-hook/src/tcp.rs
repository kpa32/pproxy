//! TCP hooks: `connect` / `WSAConnect` / `WSAConnectByName*` / `WSAConnectByList`
//! / `ConnectEx` + `ioctlsocket` / `WSAEventSelect` bookkeeping.

use std::ffi::{CString, c_void};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use pproxy_core::http::{self, ConnectResponse};
use pproxy_core::ipc::{ConnectionProtocol, ConnectionReason, EventCategory, LogLevel};
use pproxy_core::socks5::{self, Reply, Target};
use pproxy_core::{BypassReason, ProxyFailurePolicy, ProxyProtocol, bypass_reason};
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA, FIONBIO, IPPROTO_TCP, QOS, SD_BOTH, SOCK_STREAM, SOCKADDR, SOCKET,
    SOCKET_ADDRESS_LIST, SOCKET_ERROR, WSABUF, WSAEAFNOSUPPORT, WSAECONNREFUSED, WSAECONNRESET,
    WSAETIMEDOUT, WSAEVENT, WSAHOST_NOT_FOUND,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::connection;
use crate::dns::service_port;
use crate::state::{
    HookGuard, ProxyAttemptMode, RuntimeConfig, current_config, in_hook, log_event, passthrough,
    pool, proxy_attempt_mode, record_proxy_failure, record_proxy_success, tr, tr_format,
};
use crate::sys::{self, BlockingScope, SockAddrBuf};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Bypass(BypassReason),
    Proxy(Target),
}

/// Decide whether a resolved target should bypass the proxy or be sent
/// through it. Fake IPs are translated back into their domain names.
pub fn route_for_target(target: &Target, cfg: &RuntimeConfig) -> Route {
    match target {
        Target::Domain(_, _) => Route::Proxy(target.clone()),
        Target::Ip(addr) => {
            let canonical = pproxy_core::rules::canonical_ip(addr.ip());
            if let Some(reason) = bypass_reason(canonical, cfg.bypass_lan, &cfg.bypass_cidrs) {
                return Route::Bypass(reason);
            }
            if let IpAddr::V4(v4) = canonical
                && let Some(domain) = pool().lookup(v4)
            {
                return Route::Proxy(Target::Domain(domain, addr.port()));
            }
            Route::Proxy(Target::Ip(SocketAddr::new(canonical, addr.port())))
        }
    }
}

#[derive(Debug)]
pub enum HandshakeError {
    Timeout,
    Io(i32),
    Protocol(String),
    Auth(String),
    Rejected(u8),
    HttpStatus(u16),
}

impl HandshakeError {
    /// True when the failure indicates the proxy itself is unreachable or
    /// unresponsive (eligible for the proxy-failure policy), as opposed to a
    /// reachable proxy rejecting our authentication or request.
    pub fn is_proxy_outage(&self) -> bool {
        matches!(self, Self::Timeout | Self::Io(_))
    }

    pub fn to_wsa(&self) -> i32 {
        match self {
            Self::Timeout => WSAETIMEDOUT,
            Self::Io(code) => *code,
            Self::Protocol(_) => WSAECONNRESET,
            Self::Auth(_) => WSAECONNREFUSED,
            Self::Rejected(_) => WSAECONNREFUSED,
            Self::HttpStatus(status) => {
                if *status == 407 {
                    WSAECONNREFUSED
                } else {
                    WSAECONNRESET
                }
            }
        }
    }

    pub fn describe(&self) -> String {
        let lang = crate::state::language();
        let tr = |zh: &'static str, en: &'static str| pproxy_core::i18n::t(lang, zh, en);
        match self {
            Self::Timeout => tr("握手超时", "Handshake timed out").into(),
            Self::Io(code) => match lang {
                pproxy_core::Language::ZhCn => format!("网络错误 (错误码 {code})"),
                pproxy_core::Language::En => format!("Network error (code {code})"),
            },
            Self::Protocol(msg) => format!("{}: {msg}", tr("协议错误", "Protocol error")),
            Self::Auth(msg) => format!("{}: {msg}", tr("认证失败", "Authentication failed")),
            Self::Rejected(code) => match lang {
                pproxy_core::Language::ZhCn => format!(
                    "代理拒绝连接: {} (0x{code:02x})",
                    socks5::reply_error_message(*code)
                ),
                pproxy_core::Language::En => format!(
                    "Proxy rejected connection: {} (0x{code:02x})",
                    socks5::reply_error_message(*code)
                ),
            },
            Self::HttpStatus(status) => {
                if *status == 407 {
                    tr(
                        "HTTP 代理要求认证 (407)",
                        "HTTP proxy requires authentication (407)",
                    )
                    .into()
                } else {
                    match lang {
                        pproxy_core::Language::ZhCn => {
                            format!("HTTP 代理返回状态 {status}")
                        }
                        pproxy_core::Language::En => {
                            format!("HTTP proxy returned status {status}")
                        }
                    }
                }
            }
        }
    }
}

fn map_io_error(err: i32) -> HandshakeError {
    if err == WSAETIMEDOUT {
        HandshakeError::Timeout
    } else {
        HandshakeError::Io(err)
    }
}

unsafe fn send_all(s: SOCKET, data: &[u8], deadline: Instant) -> Result<(), HandshakeError> {
    unsafe { sys::send_all_deadline(s, data, deadline) }.map_err(map_io_error)
}

unsafe fn recv_exact(s: SOCKET, buf: &mut [u8], deadline: Instant) -> Result<(), HandshakeError> {
    unsafe { sys::recv_exact_deadline(s, buf, deadline) }.map_err(map_io_error)
}

/// Perform the SOCKS5 method negotiation and optional username/password auth.
pub(crate) unsafe fn negotiate_socks5(
    s: SOCKET,
    cfg: &RuntimeConfig,
    deadline: Instant,
) -> Result<(), HandshakeError> {
    let greeting = socks5::greeting(cfg.has_credentials());
    unsafe { send_all(s, &greeting, deadline) }?;
    let mut method_reply = [0u8; 2];
    unsafe { recv_exact(s, &mut method_reply, deadline) }?;
    let method = socks5::parse_method_reply(&method_reply)
        .map_err(|e| HandshakeError::Protocol(e.to_string()))?;
    match method {
        socks5::METHOD_NO_AUTH => Ok(()),
        socks5::METHOD_USER_PASS => {
            if !cfg.has_credentials() {
                return Err(HandshakeError::Auth(
                    tr(
                        "代理要求用户名密码认证",
                        "Proxy requires username/password authentication",
                    )
                    .into(),
                ));
            }
            let req = socks5::auth_request(&cfg.username, &cfg.password)
                .map_err(|e| HandshakeError::Auth(e.to_string()))?;
            unsafe { send_all(s, &req, deadline) }?;
            let mut auth_reply = [0u8; 2];
            unsafe { recv_exact(s, &mut auth_reply, deadline) }?;
            socks5::parse_auth_reply(&auth_reply).map_err(|e| HandshakeError::Auth(e.to_string()))
        }
        other => Err(HandshakeError::Auth(tr_format(
            || format!("代理选择了未知认证方式: {other:#x}"),
            || format!("Proxy chose an unknown authentication method: {other:#x}"),
        ))),
    }
}

/// Read and parse a SOCKS5 reply (used for both CONNECT and UDP ASSOCIATE).
pub(crate) unsafe fn read_socks5_reply(
    s: SOCKET,
    deadline: Instant,
) -> Result<socks5::Reply, HandshakeError> {
    let mut head = [0u8; 4];
    unsafe { recv_exact(s, &mut head, deadline) }?;
    let mut full = head.to_vec();
    match head[3] {
        socks5::ATYP_IPV4 => {
            let mut tail = [0u8; 6];
            unsafe { recv_exact(s, &mut tail, deadline) }?;
            full.extend_from_slice(&tail);
        }
        socks5::ATYP_IPV6 => {
            let mut tail = [0u8; 18];
            unsafe { recv_exact(s, &mut tail, deadline) }?;
            full.extend_from_slice(&tail);
        }
        socks5::ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            unsafe { recv_exact(s, &mut len, deadline) }?;
            full.push(len[0]);
            let mut tail = vec![0u8; len[0] as usize + 2];
            unsafe { recv_exact(s, &mut tail, deadline) }?;
            full.extend_from_slice(&tail);
        }
        other => {
            return Err(HandshakeError::Protocol(tr_format(
                || format!("不支持的 ATYP: {other}"),
                || format!("Unsupported ATYP: {other}"),
            )));
        }
    }
    match socks5::parse_reply(&full).map_err(|e| HandshakeError::Protocol(e.to_string()))? {
        Some(reply) => Ok(reply),
        None => Err(HandshakeError::Protocol(
            tr("SOCKS5 响应不完整", "Incomplete SOCKS5 response").into(),
        )),
    }
}

pub(crate) unsafe fn socks5_connect(
    s: SOCKET,
    cfg: &RuntimeConfig,
    target: &Target,
    deadline: Instant,
) -> Result<(), HandshakeError> {
    unsafe { negotiate_socks5(s, cfg, deadline) }?;
    let req =
        socks5::connect_request(target).map_err(|e| HandshakeError::Protocol(e.to_string()))?;
    unsafe { send_all(s, &req, deadline) }?;
    match unsafe { read_socks5_reply(s, deadline) }? {
        Reply::Success { .. } => Ok(()),
        Reply::Failed { code, .. } => Err(HandshakeError::Rejected(code)),
    }
}

pub(crate) unsafe fn http_connect(
    s: SOCKET,
    cfg: &RuntimeConfig,
    target: &Target,
    deadline: Instant,
) -> Result<(), HandshakeError> {
    let auth = cfg
        .has_credentials()
        .then_some((cfg.username.as_str(), cfg.password.as_str()));
    let req = http::connect_request(&target.host(), target.port(), auth);
    unsafe { send_all(s, &req, deadline) }?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n =
            unsafe { sys::recv_some_deadline(s, &mut chunk, deadline) }.map_err(map_io_error)?;
        if n == 0 {
            return Err(HandshakeError::Protocol(
                tr(
                    "HTTP 代理提前关闭连接",
                    "HTTP proxy closed the connection early",
                )
                .into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        match http::parse_connect_response(&buf) {
            Ok(ConnectResponse::NeedMore) => continue,
            Ok(ConnectResponse::Success { .. }) => return Ok(()),
            Ok(ConnectResponse::Failed { status, .. }) => {
                return Err(HandshakeError::HttpStatus(status));
            }
            Err(e) => return Err(HandshakeError::Protocol(e.to_string())),
        }
    }
}

pub(crate) unsafe fn proxy_handshake(
    s: SOCKET,
    cfg: &RuntimeConfig,
    target: &Target,
) -> Result<(), HandshakeError> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    match cfg.protocol {
        ProxyProtocol::Socks5 => unsafe { socks5_connect(s, cfg, target, deadline) },
        ProxyProtocol::Http => unsafe { http_connect(s, cfg, target, deadline) },
    }
}

/// Create a direct connection on the application's socket to `target`.
/// For domain targets (including fake-IP mapped domains) the name is resolved
/// through the original local `getaddrinfo` before connecting.
unsafe fn connect_direct_target(s: SOCKET, target: &Target) -> i32 {
    let Some(originals) = sys::originals() else {
        sys::set_error(WSAECONNRESET);
        return SOCKET_ERROR;
    };
    let _guard = HookGuard::enter();
    let _blocking = BlockingScope::enter(s);
    match target {
        Target::Ip(_) => {
            let family = unsafe { socket_family_of(s) };
            let mut buf = SockAddrBuf::zeroed();
            let Some(len) = sys::target_to_sockaddr(target, family, &mut buf) else {
                sys::set_error(WSAEAFNOSUPPORT);
                return SOCKET_ERROR;
            };
            let rc = unsafe { (originals.connect)(s, buf.as_sockaddr(), len) };
            if rc != 0 {
                let err = sys::last_error();
                sys::set_error(err);
            }
            rc
        }
        Target::Domain(domain, port) => {
            let Ok(host) = CString::new(domain.as_str()) else {
                sys::set_error(WSAHOST_NOT_FOUND);
                return SOCKET_ERROR;
            };
            let service_text = port.to_string();
            let Ok(service) = CString::new(service_text) else {
                sys::set_error(WSAHOST_NOT_FOUND);
                return SOCKET_ERROR;
            };
            let family = unsafe { socket_family_of(s) };
            let hints = ADDRINFOA {
                ai_flags: 0,
                ai_family: family as i32,
                ai_socktype: SOCK_STREAM,
                ai_protocol: IPPROTO_TCP,
                ai_addrlen: 0,
                ai_canonname: std::ptr::null_mut(),
                ai_addr: std::ptr::null_mut(),
                ai_next: std::ptr::null_mut(),
            };
            let mut result: *mut ADDRINFOA = std::ptr::null_mut();
            let rc = unsafe {
                (originals.getaddrinfo)(
                    host.as_ptr() as *const u8,
                    service.as_ptr() as *const u8,
                    &hints,
                    &mut result,
                )
            };
            if rc != 0 || result.is_null() {
                sys::set_error(WSAHOST_NOT_FOUND);
                return SOCKET_ERROR;
            }
            let mut last_err = WSAECONNREFUSED;
            let mut node = result;
            while !node.is_null() {
                let entry = unsafe { &*node };
                let rc = unsafe { (originals.connect)(s, entry.ai_addr, entry.ai_addrlen as i32) };
                if rc == 0 {
                    last_err = 0;
                    break;
                }
                last_err = sys::last_error();
                node = entry.ai_next;
            }
            unsafe { (originals.freeaddrinfo)(result) };
            if last_err == 0 {
                0
            } else {
                sys::set_error(last_err);
                SOCKET_ERROR
            }
        }
    }
}

/// Resolve a direct destination (real IP or local DNS for a domain) into a
/// sockaddr buffer compatible with `family` and `socktype`.
pub(crate) unsafe fn resolve_direct_sockaddr(
    target: &Target,
    family: u16,
    socktype: i32,
) -> Option<(SockAddrBuf, i32)> {
    match target {
        Target::Ip(_) => {
            let mut buf = SockAddrBuf::zeroed();
            let len = sys::target_to_sockaddr(target, family, &mut buf)?;
            Some((buf, len))
        }
        Target::Domain(domain, port) => {
            let originals = sys::originals()?;
            let _guard = HookGuard::enter();
            let host = CString::new(domain.as_str()).ok()?;
            let service_text = port.to_string();
            let service = CString::new(service_text).ok()?;
            let hints = ADDRINFOA {
                ai_flags: 0,
                ai_family: family as i32,
                ai_socktype: socktype,
                ai_protocol: if socktype == SOCK_STREAM {
                    IPPROTO_TCP
                } else {
                    windows_sys::Win32::Networking::WinSock::IPPROTO_UDP
                },
                ai_addrlen: 0,
                ai_canonname: std::ptr::null_mut(),
                ai_addr: std::ptr::null_mut(),
                ai_next: std::ptr::null_mut(),
            };
            let mut result: *mut ADDRINFOA = std::ptr::null_mut();
            let rc = unsafe {
                (originals.getaddrinfo)(
                    host.as_ptr() as *const u8,
                    service.as_ptr() as *const u8,
                    &hints,
                    &mut result,
                )
            };
            if rc != 0 || result.is_null() {
                return None;
            }
            let entry = unsafe { &*result };
            let len = entry.ai_addrlen as i32;
            let mut buf = SockAddrBuf::zeroed();
            let copy_ok = len > 0 && (len as usize) <= buf.0.len() && !entry.ai_addr.is_null();
            if copy_ok {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        entry.ai_addr as *const u8,
                        buf.0.as_mut_ptr(),
                        len as usize,
                    );
                }
            }
            unsafe { (originals.freeaddrinfo)(result) };
            copy_ok.then_some((buf, len))
        }
    }
}

/// Connect `s` directly and log the first fallback in a failure window.
unsafe fn fallback_direct(s: SOCKET, target: &Target, cfg: &RuntimeConfig, err: i32) -> i32 {
    if record_proxy_failure() {
        log_event(
            LogLevel::Warn,
            EventCategory::Tcp,
            tr_format(
                || {
                    format!(
                        "代理 {} 不可用 (错误码 {err})，已回退直连: {target}",
                        cfg.proxy_label
                    )
                },
                || {
                    format!(
                        "Proxy {} unavailable (error {err}); falling back to direct: {target}",
                        cfg.proxy_label
                    )
                },
            ),
        );
    }
    unsafe { connect_direct_target(s, target) }
}

/// Replace the destination of `s` with the proxy, connect and complete the
/// tunnel handshake. Returns 0 on success or `SOCKET_ERROR` with the WSA
/// error set.
pub(crate) unsafe fn connect_via_proxy(
    s: SOCKET,
    target: &Target,
    cfg: &RuntimeConfig,
    socket_family: u16,
) -> i32 {
    let Some(originals) = sys::originals() else {
        sys::set_error(WSAECONNRESET);
        return SOCKET_ERROR;
    };

    match proxy_attempt_mode(cfg.proxy_failure) {
        ProxyAttemptMode::SkipToBlock => {
            connection::record_blocked(
                ConnectionProtocol::Tcp,
                target,
                ConnectionReason::ProxyBlocked,
            );
            sys::set_error(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        ProxyAttemptMode::SkipToDirect => {
            connection::record_direct_fallback(ConnectionProtocol::Tcp, target);
            return unsafe { connect_direct_target(s, target) };
        }
        ProxyAttemptMode::TryProxy => {}
    }

    let mut proxy_buf = SockAddrBuf::zeroed();
    let Some(proxy_len) = sys::fill_proxy_sockaddr(&mut proxy_buf, cfg.proxy_addr, socket_family)
    else {
        log_event(
            LogLevel::Error,
            EventCategory::Tcp,
            tr_format(
                || {
                    format!(
                        "无法代理 {target}: 代理地址 {} 与套接字地址族不兼容",
                        cfg.proxy_label
                    )
                },
                || {
                    format!(
                        "Cannot proxy {target}: proxy address {} is incompatible with the socket address family",
                        cfg.proxy_label
                    )
                },
            ),
        );
        connection::record_failed(
            ConnectionProtocol::Tcp,
            target,
            ConnectionReason::ConnectFailed,
            tr(
                "代理地址与套接字地址族不兼容",
                "Proxy address is incompatible with the socket address family",
            )
            .to_string(),
        );
        sys::set_error(WSAEAFNOSUPPORT);
        return SOCKET_ERROR;
    };

    let _guard = HookGuard::enter();
    let _blocking = BlockingScope::enter(s);
    let rc = unsafe { (originals.connect)(s, proxy_buf.as_sockaddr(), proxy_len) };
    if rc != 0 {
        let err = sys::last_error();
        match cfg.proxy_failure {
            ProxyFailurePolicy::Direct => {
                connection::record_direct_fallback(ConnectionProtocol::Tcp, target);
                // A failed connect leaves the socket reusable on Windows.
                return unsafe { fallback_direct(s, target, cfg, err) };
            }
            ProxyFailurePolicy::Block => {
                connection::record_blocked(
                    ConnectionProtocol::Tcp,
                    target,
                    ConnectionReason::ProxyBlocked,
                );
                if record_proxy_failure() {
                    log_event(
                        LogLevel::Warn,
                        EventCategory::Tcp,
                        tr_format(
                            || {
                                format!(
                                    "代理 {} 不可用 (错误码 {err})，已阻断连接: {target}",
                                    cfg.proxy_label
                                )
                            },
                            || {
                                format!(
                                    "Proxy {} unavailable (error {err}); connection blocked: {target}",
                                    cfg.proxy_label
                                )
                            },
                        ),
                    );
                }
                sys::set_error(err);
                return SOCKET_ERROR;
            }
        }
    }
    if let Err(err) = unsafe { proxy_handshake(s, cfg, target) } {
        unsafe {
            windows_sys::Win32::Networking::WinSock::shutdown(s, SD_BOTH);
        }
        if err.is_proxy_outage() && record_proxy_failure() {
            log_event(
                LogLevel::Warn,
                EventCategory::Tcp,
                tr_format(
                    || format!("代理 {} 无响应，进入失败冷却: {target}", cfg.proxy_label),
                    || {
                        format!(
                            "Proxy {} is unresponsive; entering failure cooldown: {target}",
                            cfg.proxy_label
                        )
                    },
                ),
            );
        }
        sys::set_error(err.to_wsa());
        log_event(
            LogLevel::Error,
            EventCategory::Tcp,
            format!(
                "{} {target}: {}",
                tr("代理握手失败", "Proxy handshake failed"),
                err.describe()
            ),
        );
        connection::record_failed(
            ConnectionProtocol::Tcp,
            target,
            ConnectionReason::HandshakeFailed,
            err.describe(),
        );
        return SOCKET_ERROR;
    }
    if record_proxy_success() {
        log_event(
            LogLevel::Info,
            EventCategory::Tcp,
            tr_format(
                || format!("代理已恢复 → {}", cfg.proxy_label),
                || format!("Proxy recovered → {}", cfg.proxy_label),
            ),
        );
    }
    log_event(
        LogLevel::Info,
        EventCategory::Tcp,
        format!(
            "TCP {target} → {} ({})",
            cfg.proxy_label,
            cfg.protocol.label()
        ),
    );
    connection::track_tcp(s, target, &cfg.proxy_label);
    0
}

fn is_local_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower == "localhost.localdomain"
}

fn host_to_target(host: &str, port: u16) -> Target {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => Target::Ip(SocketAddr::new(ip, port)),
        Err(_) => Target::Domain(trimmed.to_string(), port),
    }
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

unsafe fn narrow_to_string(ptr: *const i8) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(|s| s.to_string())
}

/// Determine the address family of a socket (used by APIs that take a
/// hostname instead of a sockaddr).
pub(crate) unsafe fn socket_family_of(s: SOCKET) -> u16 {
    let mut buf = SockAddrBuf::zeroed();
    let mut len: i32 = std::mem::size_of::<SockAddrBuf>() as i32;
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::getsockname(s, buf.as_sockaddr_mut(), &mut len)
    };
    if rc == 0
        && let Some(family) = unsafe { sys::sockaddr_family(buf.as_sockaddr()) }
    {
        return family;
    }
    windows_sys::Win32::Networking::WinSock::AF_INET
}

unsafe fn fill_connect_outputs(
    s: SOCKET,
    local_address_length: *mut u32,
    local_address: *mut SOCKADDR,
    remote_address_length: *mut u32,
    remote_address: *mut SOCKADDR,
) {
    if !local_address.is_null() && !local_address_length.is_null() {
        let mut buf = SockAddrBuf::zeroed();
        let mut len: i32 = std::mem::size_of::<SockAddrBuf>() as i32;
        let rc = unsafe {
            windows_sys::Win32::Networking::WinSock::getsockname(s, buf.as_sockaddr_mut(), &mut len)
        };
        if rc == 0 {
            let cap = unsafe { *local_address_length } as i32;
            let copy = cap.min(len).max(0) as usize;
            unsafe {
                std::ptr::copy_nonoverlapping(buf.0.as_ptr(), local_address as *mut u8, copy);
                *local_address_length = copy as u32;
            }
        }
    }
    if !remote_address.is_null() && !remote_address_length.is_null() {
        let mut buf = SockAddrBuf::zeroed();
        let mut len: i32 = std::mem::size_of::<SockAddrBuf>() as i32;
        let rc = unsafe {
            windows_sys::Win32::Networking::WinSock::getpeername(s, buf.as_sockaddr_mut(), &mut len)
        };
        if rc == 0 {
            let cap = unsafe { *remote_address_length } as i32;
            let copy = cap.min(len).max(0) as usize;
            unsafe {
                std::ptr::copy_nonoverlapping(buf.0.as_ptr(), remote_address as *mut u8, copy);
                *remote_address_length = copy as u32;
            }
        }
    }
}

unsafe fn connect_hostname(s: SOCKET, host: &str, port: u16, cfg: &RuntimeConfig) -> Option<i32> {
    let target = host_to_target(host, port);
    match route_for_target(&target, cfg) {
        Route::Bypass(reason) => {
            connection::record_bypass(ConnectionProtocol::Tcp, &target, reason);
            None
        }
        Route::Proxy(mapped) => {
            let family = unsafe { socket_family_of(s) };
            Some(unsafe { connect_via_proxy(s, &mapped, cfg, family) })
        }
    }
}

// ---------------------------------------------------------------------------
// Detours
// ---------------------------------------------------------------------------

pub unsafe extern "system" fn connect_detour(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    if passthrough() {
        return unsafe { (originals.connect)(s, name, namelen) };
    }
    let Some(cfg) = current_config() else {
        return unsafe { (originals.connect)(s, name, namelen) };
    };
    let Some(target) = (unsafe { sys::sockaddr_to_target(name, namelen) }) else {
        return unsafe { (originals.connect)(s, name, namelen) };
    };
    let Some(family) = (unsafe { sys::sockaddr_family(name) }) else {
        return unsafe { (originals.connect)(s, name, namelen) };
    };
    if unsafe { sys::is_datagram_socket(s) } == Some(true) {
        return unsafe { crate::udp::connect_dgram(s, name, namelen, &target, family, &cfg) };
    }
    match route_for_target(&target, &cfg) {
        Route::Bypass(reason) => {
            connection::record_bypass(ConnectionProtocol::Tcp, &target, reason);
            unsafe { (originals.connect)(s, name, namelen) }
        }
        Route::Proxy(mapped) => unsafe { connect_via_proxy(s, &mapped, &cfg, family) },
    }
}

pub unsafe extern "system" fn wsa_connect_detour(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    lpcallerdata: *const WSABUF,
    lpcalleedata: *mut WSABUF,
    lpsqos: *const QOS,
    lpgqos: *const QOS,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let call_original = || unsafe {
        (originals.wsa_connect)(s, name, namelen, lpcallerdata, lpcalleedata, lpsqos, lpgqos)
    };
    if passthrough() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    let Some(target) = (unsafe { sys::sockaddr_to_target(name, namelen) }) else {
        return call_original();
    };
    let Some(family) = (unsafe { sys::sockaddr_family(name) }) else {
        return call_original();
    };
    if unsafe { sys::is_datagram_socket(s) } == Some(true) {
        return unsafe { crate::udp::connect_dgram(s, name, namelen, &target, family, &cfg) };
    }
    match route_for_target(&target, &cfg) {
        Route::Bypass(reason) => {
            connection::record_bypass(ConnectionProtocol::Tcp, &target, reason);
            call_original()
        }
        Route::Proxy(mapped) => unsafe { connect_via_proxy(s, &mapped, &cfg, family) },
    }
}

#[allow(non_snake_case)]
pub unsafe extern "system" fn wsa_connect_by_name_w_detour(
    s: SOCKET,
    nodename: *const u16,
    servicename: *const u16,
    local_address_length: *mut u32,
    local_address: *mut SOCKADDR,
    remote_address_length: *mut u32,
    remote_address: *mut SOCKADDR,
    timeout: *const windows_sys::Win32::Networking::WinSock::TIMEVAL,
    reserved: *const OVERLAPPED,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return 0;
    };
    let call_original = || unsafe {
        (originals.wsa_connect_by_name_w)(
            s,
            nodename,
            servicename,
            local_address_length,
            local_address,
            remote_address_length,
            remote_address,
            timeout,
            reserved,
        )
    };
    if passthrough() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    let Some(host) = (unsafe { wide_to_string(nodename) }) else {
        return call_original();
    };
    if is_local_hostname(&host) {
        return call_original();
    }
    let service = unsafe { wide_to_string(servicename) };
    let Some(port) = service_port(service.as_deref()) else {
        return call_original();
    };
    if unsafe { sys::is_datagram_socket(s) } == Some(true) {
        return call_original();
    }
    match unsafe { connect_hostname(s, &host, port, &cfg) } {
        None => call_original(),
        Some(rc) => {
            if rc == 0 {
                unsafe {
                    fill_connect_outputs(
                        s,
                        local_address_length,
                        local_address,
                        remote_address_length,
                        remote_address,
                    )
                };
                1
            } else {
                0
            }
        }
    }
}

#[allow(non_snake_case)]
pub unsafe extern "system" fn wsa_connect_by_name_a_detour(
    s: SOCKET,
    nodename: *const i8,
    servicename: *const i8,
    local_address_length: *mut u32,
    local_address: *mut SOCKADDR,
    remote_address_length: *mut u32,
    remote_address: *mut SOCKADDR,
    timeout: *const windows_sys::Win32::Networking::WinSock::TIMEVAL,
    reserved: *const OVERLAPPED,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return 0;
    };
    let call_original = || unsafe {
        (originals.wsa_connect_by_name_a)(
            s,
            nodename,
            servicename,
            local_address_length,
            local_address,
            remote_address_length,
            remote_address,
            timeout,
            reserved,
        )
    };
    if passthrough() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    let Some(host) = (unsafe { narrow_to_string(nodename) }) else {
        return call_original();
    };
    if is_local_hostname(&host) {
        return call_original();
    }
    let service = unsafe { narrow_to_string(servicename) };
    let Some(port) = service_port(service.as_deref()) else {
        return call_original();
    };
    if unsafe { sys::is_datagram_socket(s) } == Some(true) {
        return call_original();
    }
    match unsafe { connect_hostname(s, &host, port, &cfg) } {
        None => call_original(),
        Some(rc) => {
            if rc == 0 {
                unsafe {
                    fill_connect_outputs(
                        s,
                        local_address_length,
                        local_address,
                        remote_address_length,
                        remote_address,
                    )
                };
                1
            } else {
                0
            }
        }
    }
}

pub unsafe extern "system" fn wsa_connect_by_list_detour(
    s: SOCKET,
    socket_address: *const SOCKET_ADDRESS_LIST,
    local_address_length: *mut u32,
    local_address: *mut SOCKADDR,
    remote_address_length: *mut u32,
    remote_address: *mut SOCKADDR,
    timeout: *const windows_sys::Win32::Networking::WinSock::TIMEVAL,
    reserved: *const OVERLAPPED,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return 0;
    };
    let call_original = || unsafe {
        (originals.wsa_connect_by_list)(
            s,
            socket_address,
            local_address_length,
            local_address,
            remote_address_length,
            remote_address,
            timeout,
            reserved,
        )
    };
    if passthrough() || socket_address.is_null() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    let count = unsafe { (*socket_address).iAddressCount };
    if count <= 0 || count > 64 {
        return call_original();
    }
    let family = unsafe { socket_family_of(s) };
    let mut last_error = WSAECONNREFUSED;
    for i in 0..count as usize {
        let addr = unsafe { &*(*socket_address).Address.as_ptr().add(i) };
        if addr.lpSockaddr.is_null() {
            continue;
        }
        let Some(target) =
            (unsafe { sys::sockaddr_to_target(addr.lpSockaddr, addr.iSockaddrLength) })
        else {
            continue;
        };
        match route_for_target(&target, &cfg) {
            Route::Bypass(reason) => {
                connection::record_bypass(ConnectionProtocol::Tcp, &target, reason);
                return call_original();
            }
            Route::Proxy(mapped) => {
                let rc = unsafe { connect_via_proxy(s, &mapped, &cfg, family) };
                if rc == 0 {
                    unsafe {
                        fill_connect_outputs(
                            s,
                            local_address_length,
                            local_address,
                            remote_address_length,
                            remote_address,
                        )
                    };
                    return 1;
                }
                last_error = sys::last_error();
            }
        }
    }
    sys::set_error(last_error);
    0
}

/// ConnectEx detour. Overlapped completions are handled synchronously from the
/// caller's point of view (the tunnel is established before returning TRUE).
pub unsafe extern "system" fn connect_ex_detour(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    send_buffer: *const c_void,
    send_data_length: u32,
    bytes_sent: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return 0;
    };
    let call_original = || unsafe {
        (originals.connect_ex)(
            s,
            name,
            namelen,
            send_buffer,
            send_data_length,
            bytes_sent,
            overlapped,
        )
    };
    if passthrough() {
        return call_original();
    }
    let Some(cfg) = current_config() else {
        return call_original();
    };
    let Some(target) = (unsafe { sys::sockaddr_to_target(name, namelen) }) else {
        return call_original();
    };
    let Some(family) = (unsafe { sys::sockaddr_family(name) }) else {
        return call_original();
    };
    match route_for_target(&target, &cfg) {
        Route::Bypass(reason) => {
            connection::record_bypass(ConnectionProtocol::Tcp, &target, reason);
            call_original()
        }
        Route::Proxy(mapped) => {
            let rc = unsafe { connect_via_proxy(s, &mapped, &cfg, family) };
            if rc != 0 {
                return 0;
            }
            let mut total_sent = 0u32;
            if !send_buffer.is_null() && send_data_length > 0 {
                let _guard = HookGuard::enter();
                let _blocking = BlockingScope::enter(s);
                let data = unsafe {
                    std::slice::from_raw_parts(send_buffer as *const u8, send_data_length as usize)
                };
                let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                if let Err(err) = unsafe { sys::send_all_deadline(s, data, deadline) } {
                    sys::set_error(err);
                    log_event(
                        LogLevel::Error,
                        EventCategory::Tcp,
                        tr_format(
                            || format!("ConnectEx 初始数据发送失败 (错误码 {err})"),
                            || format!("ConnectEx initial data send failed (error {err})"),
                        ),
                    );
                    return 0;
                }
                total_sent = send_data_length;
                connection::add_tx(s, send_data_length as u64);
            }
            if !bytes_sent.is_null() {
                unsafe { *bytes_sent = total_sent };
            }
            1
        }
    }
}

pub unsafe extern "system" fn ioctlsocket_detour(s: SOCKET, cmd: i32, argp: *mut u32) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let rc = unsafe { (originals.ioctlsocket)(s, cmd, argp) };
    if rc == 0 && cmd == FIONBIO && !argp.is_null() && !in_hook() {
        sys::record_nonblocking(s, unsafe { *argp } != 0);
    }
    rc
}

pub unsafe extern "system" fn wsa_event_select_detour(
    s: SOCKET,
    event: WSAEVENT,
    network_events: i32,
) -> i32 {
    let _detour = crate::state::DetourGuard::enter();
    let Some(originals) = sys::originals() else {
        return SOCKET_ERROR;
    };
    let rc = unsafe { (originals.wsa_event_select)(s, event, network_events) };
    if rc == 0 && !in_hook() {
        // WSAEventSelect implicitly puts the socket into non-blocking mode.
        sys::record_nonblocking(s, true);
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(bypass_lan: bool) -> RuntimeConfig {
        RuntimeConfig {
            protocol: ProxyProtocol::Socks5,
            proxy_addr: "127.0.0.1:7890".parse().unwrap(),
            proxy_label: "127.0.0.1:7890".into(),
            username: String::new(),
            password: String::new(),
            remote_dns: true,
            proxy_udp: true,
            bypass_lan,
            bypass_cidrs: pproxy_core::default_bypass_cidrs(),
            proxy_failure: pproxy_core::ProxyFailurePolicy::Block,
        }
    }

    #[test]
    fn windows_socket_reuse_after_failed_connect() {
        use std::net::TcpListener;
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, INVALID_SOCKET, IPPROTO_TCP, SOCK_STREAM, closesocket, connect, socket,
        };
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let s = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
        assert_ne!(s, INVALID_SOCKET);
        let mut buf = SockAddrBuf::zeroed();
        let len = crate::sys::fill_sockaddr(&mut buf, addr.ip(), addr.port());
        let rc1 = unsafe { connect(s, buf.as_sockaddr(), len) };
        assert_eq!(rc1, SOCKET_ERROR, "closed port should refuse");
        let _listener = TcpListener::bind(addr).expect("rebind same port");
        let rc2 = unsafe { connect(s, buf.as_sockaddr(), len) };
        let err2 = crate::sys::last_error();
        unsafe { closesocket(s) };
        assert_eq!(rc2, 0, "reconnect after failed connect failed with {err2}");
    }

    #[test]
    fn routes_loopback_and_lan_to_bypass() {
        let c = cfg(true);
        let loopback = Target::Ip("127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            route_for_target(&loopback, &c),
            Route::Bypass(BypassReason::Loopback)
        );
        let lan = Target::Ip("192.168.1.20:445".parse().unwrap());
        assert_eq!(
            route_for_target(&lan, &c),
            Route::Bypass(BypassReason::Cidr)
        );
        let lan_off = cfg(false);
        assert_eq!(route_for_target(&lan, &lan_off), Route::Proxy(lan.clone()));
    }

    #[test]
    fn custom_bypass_cidrs_override_default_lan_ranges() {
        let mut c = cfg(true);
        c.bypass_cidrs = vec!["192.168.50.0/24".parse().unwrap()];
        let office = Target::Ip("192.168.50.10:445".parse().unwrap());
        assert_eq!(
            route_for_target(&office, &c),
            Route::Bypass(BypassReason::Cidr)
        );
        let other_lan = Target::Ip("192.168.1.20:445".parse().unwrap());
        assert_eq!(
            route_for_target(&other_lan, &c),
            Route::Proxy(other_lan.clone())
        );
        // Empty list proxies all non-loopback traffic when enabled.
        c.bypass_cidrs.clear();
        assert_eq!(
            route_for_target(&other_lan, &c),
            Route::Proxy(other_lan.clone())
        );
        let public = Target::Ip("93.184.216.34:443".parse().unwrap());
        assert_eq!(route_for_target(&public, &c), Route::Proxy(public.clone()));
        assert_eq!(
            route_for_target(&loopback_target(), &c),
            Route::Bypass(BypassReason::Loopback)
        );
    }

    fn loopback_target() -> Target {
        Target::Ip("127.0.0.1:8080".parse().unwrap())
    }

    #[test]
    fn routes_public_ip_unchanged() {
        let c = cfg(true);
        let public = Target::Ip("93.184.216.34:443".parse().unwrap());
        assert_eq!(route_for_target(&public, &c), Route::Proxy(public.clone()));
    }

    #[test]
    fn routes_fake_ip_to_domain() {
        let c = cfg(true);
        let fake = pool().allocate("tcp-route-test.example");
        let target = Target::Ip(SocketAddr::new(IpAddr::V4(fake), 443));
        assert_eq!(
            route_for_target(&target, &c),
            Route::Proxy(Target::Domain("tcp-route-test.example".into(), 443))
        );
    }

    #[test]
    fn host_to_target_handles_literals_and_brackets() {
        assert_eq!(
            host_to_target("1.2.3.4", 80),
            Target::Ip("1.2.3.4:80".parse().unwrap())
        );
        assert_eq!(
            host_to_target("[2001:db8::1]", 443),
            Target::Ip("[2001:db8::1]:443".parse().unwrap())
        );
        assert_eq!(
            host_to_target("example.com", 443),
            Target::Domain("example.com".into(), 443)
        );
    }

    #[test]
    fn local_hostname_detection() {
        assert!(is_local_hostname("localhost"));
        assert!(is_local_hostname("LOCALHOST."));
        assert!(is_local_hostname("foo.localhost"));
        assert!(is_local_hostname("printer.local"));
        assert!(!is_local_hostname("example.com"));
        // Empty hostnames are treated as local so callers fall back to the
        // original API instead of sending an empty domain to the proxy.
        assert!(is_local_hostname(""));
    }

    #[test]
    fn handshake_errors_map_to_wsa_codes() {
        assert_eq!(HandshakeError::Timeout.to_wsa(), WSAETIMEDOUT);
        assert_eq!(HandshakeError::Rejected(5).to_wsa(), WSAECONNREFUSED);
        assert_eq!(HandshakeError::HttpStatus(407).to_wsa(), WSAECONNREFUSED);
        assert_eq!(HandshakeError::Protocol("x".into()).to_wsa(), WSAECONNRESET);
        assert_eq!(HandshakeError::Io(10054).to_wsa(), 10054);
        assert!(
            HandshakeError::Auth("bad".into())
                .describe()
                .contains("认证")
        );
    }
}
