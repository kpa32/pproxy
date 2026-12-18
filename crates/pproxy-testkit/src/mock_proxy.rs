//! In-process mock upstream proxy used by the integration tests.
//!
//! Supports:
//! - SOCKS5 (no-auth or RFC 1929 username/password), CONNECT + UDP ASSOCIATE
//! - HTTP CONNECT (optional Basic auth)
//!
//! Tunneled TCP connections behave like an echo service: every byte received
//! is sent back. UDP datagrams receive the reply payload `b"pong"`.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;
use pproxy_core::socks5::{self, Target};

/// Recorded proxy-side events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEvent {
    Socks5Auth { username: String, accepted: bool },
    Socks5Connect { target: String },
    Socks5UdpAssociate,
    Socks5UdpDatagram { target: String, payload: Vec<u8> },
    HttpConnect { authority: String, authorized: bool },
}

#[derive(Debug, Clone, Default)]
pub struct MockConfig {
    pub socks5_credentials: Option<(String, String)>,
    pub http_credentials: Option<(String, String)>,
}

pub struct MockProxy {
    addr: SocketAddr,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl MockProxy {
    pub fn start(config: MockConfig) -> std::io::Result<Self> {
        Self::start_on(SocketAddr::from(([127, 0, 0, 1], 0)), config)
    }

    /// Start the proxy bound to an explicit address (used to simulate the
    /// proxy coming back online on the same port after a failure test).
    pub fn start_on(addr: SocketAddr, config: MockConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let events = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let events_thread = events.clone();
        let stop_thread = stop.clone();
        let accept_thread = thread::Builder::new()
            .name("mock-proxy-accept".into())
            .spawn(move || accept_loop(listener, config, events_thread, stop_thread))?;
        Ok(Self {
            addr,
            events,
            stop,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn events(&self) -> Vec<ProxyEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn clear_events(&self) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

impl Drop for MockProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    config: MockConfig,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
    stop: Arc<AtomicBool>,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let config = config.clone();
                let events = events.clone();
                let stop = stop.clone();
                let _ = thread::Builder::new()
                    .name("mock-proxy-conn".into())
                    .spawn(move || {
                        let _ = handle_connection(stream, config, events, stop);
                    });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn push_event(events: &Arc<Mutex<Vec<ProxyEvent>>>, event: ProxyEvent) {
    events.lock().unwrap_or_else(|e| e.into_inner()).push(event);
}

fn read_timeout_loop<F>(stream: &mut TcpStream, mut on_data: F) -> std::io::Result<()>
where
    F: FnMut(&mut TcpStream, &[u8]) -> std::io::Result<bool>,
{
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if !on_data(stream, &buf[..n])? {
                    return Ok(());
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
}

fn echo_loop(stream: &mut TcpStream) -> std::io::Result<()> {
    read_timeout_loop(stream, |stream, data| {
        stream.write_all(data)?;
        stream.flush()?;
        Ok(true)
    })
}

fn handle_connection(
    mut stream: TcpStream,
    config: MockConfig,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut first = [0u8; 1];
    stream.read_exact(&mut first)?;
    match first[0] {
        0x05 => handle_socks5(stream, config, events, stop),
        b'C' => handle_http(stream, config, events, stop),
        _ => Ok(()),
    }
}

struct Socks5Reader<'a> {
    stream: &'a mut TcpStream,
}

impl Socks5Reader<'_> {
    fn read_u8(&mut self) -> std::io::Result<u8> {
        let mut b = [0u8; 1];
        self.stream.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn read_target(&mut self) -> std::io::Result<Target> {
        let atyp = self.read_u8()?;
        match atyp {
            socks5::ATYP_IPV4 => {
                let mut ip = [0u8; 4];
                self.stream.read_exact(&mut ip)?;
                let port = self.read_port()?;
                Ok(Target::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(ip)),
                    port,
                )))
            }
            socks5::ATYP_IPV6 => {
                let mut ip = [0u8; 16];
                self.stream.read_exact(&mut ip)?;
                let port = self.read_port()?;
                Ok(Target::Ip(SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                    port,
                )))
            }
            socks5::ATYP_DOMAIN => {
                let len = self.read_u8()? as usize;
                let mut domain = vec![0u8; len];
                self.stream.read_exact(&mut domain)?;
                let port = self.read_port()?;
                let domain = String::from_utf8_lossy(&domain).to_string();
                Ok(Target::Domain(domain, port))
            }
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unsupported atyp {other}"),
            )),
        }
    }

    fn read_port(&mut self) -> std::io::Result<u16> {
        let mut port = [0u8; 2];
        self.stream.read_exact(&mut port)?;
        Ok(u16::from_be_bytes(port))
    }
}

fn handle_socks5(
    mut stream: TcpStream,
    config: MockConfig,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    // The version byte (0x05) was already consumed by handle_connection.
    let mut reader = Socks5Reader {
        stream: &mut stream,
    };
    let nmethods = reader.read_u8()? as usize;
    let mut methods = vec![0u8; nmethods];
    reader.stream.read_exact(&mut methods)?;

    // Method negotiation.
    match &config.socks5_credentials {
        Some((user, pass)) => {
            if !methods.contains(&socks5::METHOD_USER_PASS) {
                reader.stream.write_all(&[5, 0xFF])?;
                return Ok(());
            }
            reader.stream.write_all(&[5, socks5::METHOD_USER_PASS])?;
            let auth_ver = reader.read_u8()?;
            if auth_ver != 1 {
                return Ok(());
            }
            let ulen = reader.read_u8()? as usize;
            let mut uname = vec![0u8; ulen];
            reader.stream.read_exact(&mut uname)?;
            let plen = reader.read_u8()? as usize;
            let mut password = vec![0u8; plen];
            reader.stream.read_exact(&mut password)?;
            let uname_s = String::from_utf8_lossy(&uname).to_string();
            let accepted = uname_s == *user && password.as_slice() == pass.as_bytes();
            push_event(
                &events,
                ProxyEvent::Socks5Auth {
                    username: uname_s,
                    accepted,
                },
            );
            if accepted {
                reader.stream.write_all(&[1, 0])?;
            } else {
                reader.stream.write_all(&[1, 1])?;
                return Ok(());
            }
        }
        None => {
            if !methods.contains(&socks5::METHOD_NO_AUTH) {
                reader.stream.write_all(&[5, 0xFF])?;
                return Ok(());
            }
            reader.stream.write_all(&[5, socks5::METHOD_NO_AUTH])?;
        }
    }

    // Request: VER CMD RSV ATYP ...
    let _ver = reader.read_u8()?;
    let cmd = reader.read_u8()?;
    let _rsv = reader.read_u8()?;
    let target = reader.read_target()?;

    match cmd {
        socks5::CMD_CONNECT => {
            push_event(
                &events,
                ProxyEvent::Socks5Connect {
                    target: target.to_string(),
                },
            );
            reader.stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
            reader.stream.flush()?;
            echo_loop(reader.stream)
        }
        socks5::CMD_UDP_ASSOCIATE => {
            let relay = UdpSocket::bind("127.0.0.1:0")?;
            relay.set_read_timeout(Some(Duration::from_millis(200)))?;
            let relay_addr = relay.local_addr()?;
            push_event(&events, ProxyEvent::Socks5UdpAssociate);
            let port = relay_addr.port().to_be_bytes();
            reader
                .stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])?;
            reader.stream.flush()?;

            let relay_stop = Arc::new(AtomicBool::new(false));
            let relay_stop_thread = relay_stop.clone();
            let relay_events = events.clone();
            let relay_thread = thread::Builder::new()
                .name("mock-proxy-udp".into())
                .spawn(move || udp_relay_loop(relay, relay_stop_thread, relay_events))?;

            // Keep the association alive until the client closes the control
            // connection or the proxy stops.
            let control = reader.stream;
            control.set_read_timeout(Some(Duration::from_millis(200)))?;
            let mut buf = [0u8; 64];
            loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match control.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(err)
                        if err.kind() == std::io::ErrorKind::WouldBlock
                            || err.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            relay_stop.store(true, Ordering::SeqCst);
            let _ = relay_thread.join();
            Ok(())
        }
        _ => {
            reader
                .stream
                .write_all(&[5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0])?;
            Ok(())
        }
    }
}

fn udp_relay_loop(socket: UdpSocket, stop: Arc<AtomicBool>, events: Arc<Mutex<Vec<ProxyEvent>>>) {
    let mut buf = vec![0u8; 65535];
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                let Ok((target, payload)) = socks5::parse_udp_datagram(&buf[..n]) else {
                    continue;
                };
                push_event(
                    &events,
                    ProxyEvent::Socks5UdpDatagram {
                        target: target.to_string(),
                        payload: payload.to_vec(),
                    },
                );
                let reply_target = match &target {
                    Target::Ip(addr) => Target::Ip(*addr),
                    Target::Domain(_, port) => {
                        // Simulate the proxy resolving the domain to a public IP.
                        Target::Ip(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                            *port,
                        ))
                    }
                };
                if let Ok(datagram) = socks5::encode_udp_datagram(&reply_target, b"pong") {
                    let _ = socket.send_to(&datagram, src);
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

fn handle_http(
    mut stream: TcpStream,
    config: MockConfig,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    // We already consumed the 'C' of "CONNECT".
    let mut head = vec![b'C'];
    let mut byte = [0u8; 1];
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 {
            return Ok(());
        }
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(());
    };
    let header_text = String::from_utf8_lossy(&head[..end]).to_string();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("").to_string();
    if method != "CONNECT" {
        let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return Ok(());
    }

    let authorized = match &config.http_credentials {
        Some((user, pass)) => {
            let expected =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            let header = lines.find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("Proxy-Authorization") {
                    Some(value.trim().to_string())
                } else {
                    None
                }
            });
            header
                .as_deref()
                .map(|value| value == format!("Basic {expected}"))
                .unwrap_or(false)
        }
        None => true,
    };
    push_event(
        &events,
        ProxyEvent::HttpConnect {
            authority,
            authorized,
        },
    );
    if !authorized {
        stream.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        stream.flush()?;
        return Ok(());
    }
    stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    stream.flush()?;
    let _ = stop;
    echo_loop(&mut stream)
}
