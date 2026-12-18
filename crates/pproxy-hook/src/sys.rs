//! Raw Winsock helpers shared by the TCP, UDP and DNS hooks.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::OnceLock;
use std::time::Instant;

use pproxy_core::Target;
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA, ADDRINFOW, AF_INET, AF_INET6, FD_SET, FIONBIO, LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    QOS, SO_RCVTIMEO, SO_TYPE, SOCK_DGRAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
    SOCKET, SOCKET_ADDRESS_LIST, SOL_SOCKET, TIMEVAL, WSABUF, WSAECONNRESET, WSAEVENT,
    WSAEWOULDBLOCK, WSAGetLastError, WSAPOLLFD, WSASetLastError,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

// Function pointer aliases matching the WinSock exports.

pub type FnConnect = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
pub type FnWsaConnect = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const WSABUF,
    *mut WSABUF,
    *const QOS,
    *const QOS,
) -> i32;
pub type FnWsaConnectByNameW = unsafe extern "system" fn(
    SOCKET,
    *const u16,
    *const u16,
    *mut u32,
    *mut SOCKADDR,
    *mut u32,
    *mut SOCKADDR,
    *const TIMEVAL,
    *const OVERLAPPED,
) -> i32;
pub type FnWsaConnectByNameA = unsafe extern "system" fn(
    SOCKET,
    *const i8,
    *const i8,
    *mut u32,
    *mut SOCKADDR,
    *mut u32,
    *mut SOCKADDR,
    *const TIMEVAL,
    *const OVERLAPPED,
) -> i32;
pub type FnWsaConnectByList = unsafe extern "system" fn(
    SOCKET,
    *const SOCKET_ADDRESS_LIST,
    *mut u32,
    *mut SOCKADDR,
    *mut u32,
    *mut SOCKADDR,
    *const TIMEVAL,
    *const OVERLAPPED,
) -> i32;
pub type FnConnectEx = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
pub type FnSend = unsafe extern "system" fn(SOCKET, *const u8, i32, i32) -> i32;
pub type FnRecv = unsafe extern "system" fn(SOCKET, *mut u8, i32, i32) -> i32;
pub type FnSendTo =
    unsafe extern "system" fn(SOCKET, *const u8, i32, i32, *const SOCKADDR, i32) -> i32;
pub type FnRecvFrom =
    unsafe extern "system" fn(SOCKET, *mut u8, i32, i32, *mut SOCKADDR, *mut i32) -> i32;
pub type FnWsaSend = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
pub type FnWsaRecv = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
pub type FnWsaSendTo = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *const SOCKADDR,
    i32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
pub type FnWsaRecvFrom = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    *mut u32,
    *mut SOCKADDR,
    *mut i32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
pub type FnCloseSocket = unsafe extern "system" fn(SOCKET) -> i32;
pub type FnIoctlSocket = unsafe extern "system" fn(SOCKET, i32, *mut u32) -> i32;
pub type FnWsaEventSelect = unsafe extern "system" fn(SOCKET, WSAEVENT, i32) -> i32;
pub type FnSelect =
    unsafe extern "system" fn(i32, *mut FD_SET, *mut FD_SET, *mut FD_SET, *const TIMEVAL) -> i32;
pub type FnWsapoll = unsafe extern "system" fn(*mut WSAPOLLFD, u32, i32) -> i32;
pub type FnGetAddrInfo =
    unsafe extern "system" fn(*const u8, *const u8, *const ADDRINFOA, *mut *mut ADDRINFOA) -> i32;
pub type FnGetAddrInfoW =
    unsafe extern "system" fn(*const u16, *const u16, *const ADDRINFOW, *mut *mut ADDRINFOW) -> i32;
pub type FnFreeAddrInfo = unsafe extern "system" fn(*const ADDRINFOA);
pub type FnFreeAddrInfoW = unsafe extern "system" fn(*const ADDRINFOW);

/// Original (unhooked) WinSock function pointers captured from MinHook.
#[derive(Clone, Copy)]
pub struct Originals {
    pub connect: FnConnect,
    pub wsa_connect: FnWsaConnect,
    pub wsa_connect_by_name_w: FnWsaConnectByNameW,
    pub wsa_connect_by_name_a: FnWsaConnectByNameA,
    pub wsa_connect_by_list: FnWsaConnectByList,
    pub connect_ex: FnConnectEx,
    pub send: FnSend,
    pub recv: FnRecv,
    pub sendto: FnSendTo,
    pub recvfrom: FnRecvFrom,
    pub wsasend: FnWsaSend,
    pub wsarecv: FnWsaRecv,
    pub wsasendto: FnWsaSendTo,
    pub wsarecvfrom: FnWsaRecvFrom,
    pub closesocket: FnCloseSocket,
    pub ioctlsocket: FnIoctlSocket,
    pub wsa_event_select: FnWsaEventSelect,
    pub select: FnSelect,
    pub wsapoll: FnWsapoll,
    pub getaddrinfo: FnGetAddrInfo,
    pub getaddrinfo_w: FnGetAddrInfoW,
    pub freeaddrinfo: FnFreeAddrInfo,
    pub freeaddrinfo_w: FnFreeAddrInfoW,
}

static ORIGINALS: OnceLock<Originals> = OnceLock::new();

pub fn originals() -> Option<&'static Originals> {
    ORIGINALS.get()
}

/// Publish the original function table. Returns `false` if already set.
pub fn set_originals(originals: Originals) -> bool {
    ORIGINALS.set(originals).is_ok()
}

pub fn last_error() -> i32 {
    unsafe { WSAGetLastError() }
}

pub fn set_error(code: i32) {
    unsafe { WSASetLastError(code) }
}

/// Fixed-size buffer holding either `sockaddr_in` or `sockaddr_in6`.
#[repr(C, align(8))]
pub struct SockAddrBuf(pub [u8; 128]);

impl SockAddrBuf {
    pub fn zeroed() -> Self {
        Self([0u8; 128])
    }

    pub fn as_sockaddr(&self) -> *const SOCKADDR {
        self.0.as_ptr() as *const SOCKADDR
    }

    pub fn as_sockaddr_mut(&mut self) -> *mut SOCKADDR {
        self.0.as_ptr() as *mut SOCKADDR
    }
}

pub const SOCKADDR_IN_LEN: i32 = std::mem::size_of::<SOCKADDR_IN>() as i32;
pub const SOCKADDR_IN6_LEN: i32 = std::mem::size_of::<SOCKADDR_IN6>() as i32;

/// Convert a raw sockaddr pointer into a protocol [`Target`].
///
/// Returns `None` for unsupported families (e.g. AF_UNIX) or short buffers.
pub unsafe fn sockaddr_to_target(sa: *const SOCKADDR, len: i32) -> Option<Target> {
    if sa.is_null() || len < 2 {
        return None;
    }
    let family = unsafe { (*sa).sa_family };
    match family {
        AF_INET => {
            if len < SOCKADDR_IN_LEN {
                return None;
            }
            let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
            let b = unsafe { sin.sin_addr.S_un.S_un_b };
            let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
            let port = u16::from_be(sin.sin_port);
            Some(Target::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))))
        }
        AF_INET6 => {
            if len < SOCKADDR_IN6_LEN {
                return None;
            }
            let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
            let octets = unsafe { sin6.sin6_addr.u.Byte };
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be(sin6.sin6_port);
            let scope = unsafe { sin6.Anonymous.sin6_scope_id };
            Some(Target::Ip(SocketAddr::V6(SocketAddrV6::new(
                ip, port, 0, scope,
            ))))
        }
        _ => None,
    }
}

/// Family of a raw sockaddr pointer, if it is AF_INET / AF_INET6.
pub unsafe fn sockaddr_family(sa: *const SOCKADDR) -> Option<u16> {
    if sa.is_null() {
        return None;
    }
    let family = unsafe { (*sa).sa_family };
    matches!(family, AF_INET | AF_INET6).then_some(family)
}

/// Write an IPv4 or IPv6 address into `buf`, returning the sockaddr length.
pub fn fill_sockaddr(buf: &mut SockAddrBuf, ip: IpAddr, port: u16) -> i32 {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let sin = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: port.to_be(),
                sin_addr: windows_sys::Win32::Networking::WinSock::IN_ADDR {
                    S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_un_b: windows_sys::Win32::Networking::WinSock::IN_ADDR_0_0 {
                            s_b1: o[0],
                            s_b2: o[1],
                            s_b3: o[2],
                            s_b4: o[3],
                        },
                    },
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write(buf.0.as_mut_ptr() as *mut SOCKADDR_IN, sin);
            }
            SOCKADDR_IN_LEN
        }
        IpAddr::V6(v6) => {
            let sin6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: port.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: windows_sys::Win32::Networking::WinSock::IN6_ADDR {
                    u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
            unsafe {
                std::ptr::write(buf.0.as_mut_ptr() as *mut SOCKADDR_IN6, sin6);
            }
            SOCKADDR_IN6_LEN
        }
    }
}

/// Build the sockaddr used to connect `socket_family` to the configured proxy.
///
/// An AF_INET socket can only reach an IPv4 proxy; an AF_INET6 socket reaches
/// IPv6 proxies directly and IPv4 proxies through the IPv4-mapped range.
pub fn fill_proxy_sockaddr(
    buf: &mut SockAddrBuf,
    proxy: SocketAddr,
    socket_family: u16,
) -> Option<i32> {
    match (socket_family, proxy) {
        (AF_INET, SocketAddr::V4(v4)) => Some(fill_sockaddr(buf, IpAddr::V4(*v4.ip()), v4.port())),
        (AF_INET6, SocketAddr::V4(v4)) => {
            let mapped = v4.ip().to_ipv6_mapped();
            Some(fill_sockaddr(buf, IpAddr::V6(mapped), v4.port()))
        }
        (AF_INET6, SocketAddr::V6(v6)) => Some(fill_sockaddr(buf, IpAddr::V6(*v6.ip()), v6.port())),
        _ => None,
    }
}

/// Convert a [`Target`] into a sockaddr for reporting to the application,
/// honouring the address family of the application's socket.
pub fn target_to_sockaddr(target: &Target, app_family: u16, buf: &mut SockAddrBuf) -> Option<i32> {
    match target {
        Target::Ip(addr) => match (app_family, addr) {
            (AF_INET, SocketAddr::V4(v4)) => {
                Some(fill_sockaddr(buf, IpAddr::V4(*v4.ip()), v4.port()))
            }
            (AF_INET6, SocketAddr::V4(v4)) => Some(fill_sockaddr(
                buf,
                IpAddr::V6(v4.ip().to_ipv6_mapped()),
                v4.port(),
            )),
            (AF_INET6, SocketAddr::V6(v6)) => {
                Some(fill_sockaddr(buf, IpAddr::V6(*v6.ip()), v6.port()))
            }
            (AF_INET, SocketAddr::V6(v6)) => v6
                .ip()
                .to_ipv4_mapped()
                .map(|v4| fill_sockaddr(buf, IpAddr::V4(v4), v6.port())),
            _ => None,
        },
        Target::Domain(_, _) => None,
    }
}

/// Read `SO_TYPE`; `Some(true)` for datagram sockets.
pub unsafe fn is_datagram_socket(s: SOCKET) -> Option<bool> {
    let mut ty: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as i32;
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::getsockopt(
            s,
            SOL_SOCKET,
            SO_TYPE,
            &mut ty as *mut i32 as *mut u8,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(ty == SOCK_DGRAM)
}

/// Query `SO_RCVTIMEO` in milliseconds. `None` means infinite / not set.
pub unsafe fn socket_rcv_timeout_ms(s: SOCKET) -> Option<u64> {
    let mut timeout: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as i32;
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::getsockopt(
            s,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &mut timeout as *mut u32 as *mut u8,
            &mut len,
        )
    };
    if rc != 0 || timeout == 0 {
        None
    } else {
        Some(timeout as u64)
    }
}

/// Whether the socket is currently in non-blocking mode (tracked by our
/// `ioctlsocket` / `WSAEventSelect` hooks).
pub fn is_nonblocking(s: SOCKET) -> bool {
    let Some(st) = crate::state::state() else {
        return false;
    };
    st.nbio
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&s)
        .copied()
        .unwrap_or(false)
}

pub fn record_nonblocking(s: SOCKET, nonblocking: bool) {
    if let Some(st) = crate::state::state() {
        st.nbio
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(s, nonblocking);
    }
}

pub fn forget_socket(s: SOCKET) {
    if let Some(st) = crate::state::state() {
        st.nbio.lock().unwrap_or_else(|e| e.into_inner()).remove(&s);
    }
}

/// Temporarily force a socket into blocking mode; restores the previous mode
/// on drop. Used around synchronous proxy handshakes.
pub struct BlockingScope {
    sock: SOCKET,
    previously_nonblocking: bool,
}

impl BlockingScope {
    pub fn enter(sock: SOCKET) -> Option<Self> {
        let originals = originals()?;
        let previously_nonblocking = is_nonblocking(sock);
        let mut zero: u32 = 0;
        unsafe {
            (originals.ioctlsocket)(sock, FIONBIO, &mut zero);
        }
        Some(Self {
            sock,
            previously_nonblocking,
        })
    }
}

impl Drop for BlockingScope {
    fn drop(&mut self) {
        if let Some(originals) = originals() {
            let mut value: u32 = u32::from(self.previously_nonblocking);
            unsafe {
                (originals.ioctlsocket)(self.sock, FIONBIO, &mut value);
            }
        }
    }
}

fn timeval_from_ms(ms: u64) -> TIMEVAL {
    TIMEVAL {
        tv_sec: (ms / 1000) as i32,
        tv_usec: ((ms % 1000) * 1000) as i32,
    }
}

/// Wait until `s` is readable or the timeout (milliseconds) expires.
pub unsafe fn wait_readable(s: SOCKET, timeout_ms: u64) -> bool {
    let Some(originals) = originals() else {
        return false;
    };
    let mut set = FD_SET {
        fd_count: 1,
        fd_array: [0; 64],
    };
    set.fd_array[0] = s;
    let tv = timeval_from_ms(timeout_ms);
    let rc =
        unsafe { (originals.select)(0, &mut set, std::ptr::null_mut(), std::ptr::null_mut(), &tv) };
    rc > 0
}

/// Wait until `s` is writable or the timeout (milliseconds) expires.
pub unsafe fn wait_writable(s: SOCKET, timeout_ms: u64) -> bool {
    let Some(originals) = originals() else {
        return false;
    };
    let mut set = FD_SET {
        fd_count: 1,
        fd_array: [0; 64],
    };
    set.fd_array[0] = s;
    let tv = timeval_from_ms(timeout_ms);
    let rc =
        unsafe { (originals.select)(0, std::ptr::null_mut(), &mut set, std::ptr::null_mut(), &tv) };
    rc > 0
}

/// Remaining milliseconds until `deadline`; `0` when expired.
pub fn remaining_ms(deadline: Instant) -> u64 {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64
}

/// Read exactly `buf.len()` bytes before `deadline`.
pub unsafe fn recv_exact_deadline(s: SOCKET, buf: &mut [u8], deadline: Instant) -> Result<(), i32> {
    let Some(originals) = originals() else {
        return Err(WSAECONNRESET);
    };
    let mut offset = 0usize;
    while offset < buf.len() {
        let remaining = remaining_ms(deadline);
        if remaining == 0 {
            return Err(windows_sys::Win32::Networking::WinSock::WSAETIMEDOUT);
        }
        if !unsafe { wait_readable(s, remaining.min(250)) } {
            if Instant::now() >= deadline {
                return Err(windows_sys::Win32::Networking::WinSock::WSAETIMEDOUT);
            }
            continue;
        }
        let n = unsafe {
            (originals.recv)(
                s,
                buf[offset..].as_mut_ptr(),
                (buf.len() - offset) as i32,
                0,
            )
        };
        if n > 0 {
            offset += n as usize;
            continue;
        }
        if n == 0 {
            return Err(WSAECONNRESET);
        }
        let err = last_error();
        if err == WSAEWOULDBLOCK {
            continue;
        }
        return Err(err);
    }
    Ok(())
}

/// Read whatever data is available (at least 1 byte) before `deadline`.
/// Returns the number of bytes read; `0` means the peer closed the connection.
pub unsafe fn recv_some_deadline(
    s: SOCKET,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, i32> {
    let Some(originals) = originals() else {
        return Err(WSAECONNRESET);
    };
    loop {
        let remaining = remaining_ms(deadline);
        if remaining == 0 {
            return Err(windows_sys::Win32::Networking::WinSock::WSAETIMEDOUT);
        }
        if !unsafe { wait_readable(s, remaining.min(250)) } {
            if Instant::now() >= deadline {
                return Err(windows_sys::Win32::Networking::WinSock::WSAETIMEDOUT);
            }
            continue;
        }
        let n = unsafe { (originals.recv)(s, buf.as_mut_ptr(), buf.len() as i32, 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = last_error();
        if err == WSAEWOULDBLOCK {
            continue;
        }
        return Err(err);
    }
}

/// Write all bytes before `deadline`.
pub unsafe fn send_all_deadline(s: SOCKET, data: &[u8], deadline: Instant) -> Result<(), i32> {
    let Some(originals) = originals() else {
        return Err(WSAECONNRESET);
    };
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = remaining_ms(deadline);
        if remaining == 0 {
            return Err(windows_sys::Win32::Networking::WinSock::WSAETIMEDOUT);
        }
        if !unsafe { wait_writable(s, remaining.min(250)) } {
            if Instant::now() >= deadline {
                return Err(windows_sys::Win32::Networking::WinSock::WSAETIMEDOUT);
            }
            continue;
        }
        let n = unsafe {
            (originals.send)(s, data[offset..].as_ptr(), (data.len() - offset) as i32, 0)
        };
        if n > 0 {
            offset += n as usize;
            continue;
        }
        if n == 0 {
            return Err(WSAECONNRESET);
        }
        let err = last_error();
        if err == WSAEWOULDBLOCK {
            continue;
        }
        return Err(err);
    }
    Ok(())
}

/// Connect `s` to `addr` using the original `connect`.
pub unsafe fn connect_socket(s: SOCKET, addr: SocketAddr) -> Result<(), i32> {
    let Some(originals) = originals() else {
        return Err(WSAECONNRESET);
    };
    let mut buf = SockAddrBuf::zeroed();
    let len = fill_sockaddr(&mut buf, addr.ip(), addr.port());
    let rc = unsafe { (originals.connect)(s, buf.as_sockaddr(), len) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

/// Create a fresh socket (not hooked; `socket()` is never detoured).
pub fn new_socket(family: i32, sock_type: i32, protocol: i32) -> Option<SOCKET> {
    let s = unsafe { windows_sys::Win32::Networking::WinSock::socket(family, sock_type, protocol) };
    if s == windows_sys::Win32::Networking::WinSock::INVALID_SOCKET {
        None
    } else {
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipv4_sockaddr() {
        let mut buf = SockAddrBuf::zeroed();
        let len = fill_sockaddr(&mut buf, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 8080);
        assert_eq!(len, SOCKADDR_IN_LEN);
        let target = unsafe { sockaddr_to_target(buf.as_sockaddr(), len) }.unwrap();
        assert_eq!(target, Target::Ip("192.168.1.10:8080".parse().unwrap()));
    }

    #[test]
    fn roundtrip_ipv6_sockaddr() {
        let mut buf = SockAddrBuf::zeroed();
        let ip: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let len = fill_sockaddr(&mut buf, IpAddr::V6(ip), 443);
        assert_eq!(len, SOCKADDR_IN6_LEN);
        let target = unsafe { sockaddr_to_target(buf.as_sockaddr(), len) }.unwrap();
        match target {
            Target::Ip(SocketAddr::V6(v6)) => {
                assert_eq!(*v6.ip(), ip);
                assert_eq!(v6.port(), 443);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_short_or_foreign_sockaddr() {
        let mut buf = SockAddrBuf::zeroed();
        let len = fill_sockaddr(&mut buf, IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
        assert!(unsafe { sockaddr_to_target(buf.as_sockaddr(), len - 1) }.is_none());
        assert!(unsafe { sockaddr_to_target(std::ptr::null(), len) }.is_none());
        // AF_UNIX (1) is not an IP family.
        let mut unix = [0u8; 16];
        unix[0] = 1;
        assert!(unsafe { sockaddr_to_target(unix.as_ptr() as *const SOCKADDR, 16) }.is_none());
    }

    #[test]
    fn proxy_sockaddr_maps_v4_into_v6_socket() {
        let mut buf = SockAddrBuf::zeroed();
        let proxy: SocketAddr = "127.0.0.1:7890".parse().unwrap();
        let len = fill_proxy_sockaddr(&mut buf, proxy, AF_INET).unwrap();
        assert_eq!(len, SOCKADDR_IN_LEN);
        assert_eq!(
            unsafe { sockaddr_to_target(buf.as_sockaddr(), len) }.unwrap(),
            Target::Ip(proxy)
        );

        let mut buf6 = SockAddrBuf::zeroed();
        let len6 = fill_proxy_sockaddr(&mut buf6, proxy, AF_INET6).unwrap();
        assert_eq!(len6, SOCKADDR_IN6_LEN);
        match unsafe { sockaddr_to_target(buf6.as_sockaddr(), len6) }.unwrap() {
            Target::Ip(SocketAddr::V6(v6)) => {
                assert_eq!(v6.ip().to_ipv4_mapped(), Some(Ipv4Addr::new(127, 0, 0, 1)));
                assert_eq!(v6.port(), 7890);
            }
            other => panic!("unexpected {other:?}"),
        }
        // IPv6 proxy is unreachable from an AF_INET socket.
        let proxy6: SocketAddr = "[::1]:7890".parse().unwrap();
        assert!(fill_proxy_sockaddr(&mut buf, proxy6, AF_INET).is_none());
        assert!(fill_proxy_sockaddr(&mut buf6, proxy6, AF_INET6).is_some());
    }

    #[test]
    fn target_to_sockaddr_converts_families() {
        let mut buf = SockAddrBuf::zeroed();
        let v4 = Target::Ip("1.2.3.4:80".parse().unwrap());
        assert!(target_to_sockaddr(&v4, AF_INET, &mut buf).is_some());
        assert!(target_to_sockaddr(&v4, AF_INET6, &mut buf).is_some());
        let v6 = Target::Ip("[2001:db8::1]:80".parse().unwrap());
        assert!(target_to_sockaddr(&v6, AF_INET6, &mut buf).is_some());
        assert!(target_to_sockaddr(&v6, AF_INET, &mut buf).is_none());
        // Domains cannot be rendered without a resolved address.
        assert!(target_to_sockaddr(&Target::Domain("a.b".into(), 80), AF_INET, &mut buf).is_none());
    }
}
