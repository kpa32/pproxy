//! Connectivity probe for an egress profile ("测试连接").

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use pproxy_core::http::{self, ConnectResponse};
use pproxy_core::socks5::{self, Reply, Target};
use pproxy_core::{ProxyProfile, ProxyProtocol};

/// Default probe target used to verify that a proxy allows tunneling.
pub const DEFAULT_PROBE_HOST: &str = "example.com";
pub const DEFAULT_PROBE_PORT: u16 = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOutcome {
    pub latency_ms: u64,
    pub proxy_addr: SocketAddr,
    pub probe: String,
}

#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error("无法解析代理主机 {0}: {1}")]
    Resolve(String, String),
    #[error("连接代理失败: {0}")]
    Connect(String),
    #[error("代理握手失败: {0}")]
    Handshake(String),
    #[error("代理认证失败: {0}")]
    Auth(String),
    #[error("代理拒绝连接: {0}")]
    Rejected(String),
}

/// Resolve a host/port pair to socket addresses, IPv4 first so the hook can
/// use the most compatible family.
pub fn resolve_addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>, TestError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(TestError::Resolve(host.to_string(), "主机为空".into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| TestError::Resolve(host.to_string(), e.to_string()))?
        .collect();
    addrs.sort_by_key(|a| !a.is_ipv4());
    addrs.dedup();
    if addrs.is_empty() {
        return Err(TestError::Resolve(
            host.to_string(),
            "没有解析到任何地址".into(),
        ));
    }
    Ok(addrs)
}

/// Resolve to a single preferred address (IPv4 first).
pub fn resolve_preferred(host: &str, port: u16) -> Result<SocketAddr, TestError> {
    resolve_addresses(host, port).map(|mut v| v.remove(0))
}

/// Open a tunnel to `probe_host:probe_port` through `profile` and report the
/// time it took. Closes the connection immediately afterwards.
pub fn test_profile(
    profile: &ProxyProfile,
    probe_host: &str,
    probe_port: u16,
    timeout: Duration,
) -> Result<TestOutcome, TestError> {
    let addr = resolve_preferred(&profile.host, profile.port)?;
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| TestError::Connect(format!("{addr}: {e}")))?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| TestError::Connect(e.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| TestError::Connect(e.to_string()))?;

    let probe = format!("{probe_host}:{probe_port}");
    match profile.protocol {
        ProxyProtocol::Socks5 => {
            socks5_handshake(
                &mut stream,
                profile,
                &Target::Domain(probe_host.to_string(), probe_port),
            )?;
        }
        ProxyProtocol::Http => {
            http_handshake(&mut stream, profile, probe_host, probe_port)?;
        }
    }
    let latency_ms = started.elapsed().as_millis() as u64;
    Ok(TestOutcome {
        latency_ms,
        proxy_addr: addr,
        probe,
    })
}

fn write_all(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), TestError> {
    stream
        .write_all(bytes)
        .map_err(|e| TestError::Handshake(format!("写入失败: {e}")))
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), TestError> {
    stream.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock {
            TestError::Handshake("等待代理响应超时".into())
        } else {
            TestError::Handshake(format!("读取失败: {e}"))
        }
    })
}

fn socks5_handshake(
    stream: &mut TcpStream,
    profile: &ProxyProfile,
    target: &Target,
) -> Result<(), TestError> {
    let has_creds = profile.has_auth();
    write_all(stream, &socks5::greeting(has_creds))?;
    let mut method = [0u8; 2];
    read_exact(stream, &mut method)?;
    let method = socks5::parse_method_reply(&method).map_err(|e| TestError::Auth(e.to_string()))?;
    if method == socks5::METHOD_USER_PASS {
        if !has_creds {
            return Err(TestError::Auth("代理要求用户名密码认证".into()));
        }
        let req = socks5::auth_request(&profile.username, &profile.password)
            .map_err(|e| TestError::Auth(e.to_string()))?;
        write_all(stream, &req)?;
        let mut reply = [0u8; 2];
        read_exact(stream, &mut reply)?;
        socks5::parse_auth_reply(&reply).map_err(|e| TestError::Auth(e.to_string()))?;
    }
    let req = socks5::connect_request(target).map_err(|e| TestError::Handshake(e.to_string()))?;
    write_all(stream, &req)?;
    // Read reply incrementally: 4 fixed header bytes, then address + port.
    let mut buf = [0u8; 4];
    read_exact(stream, &mut buf)?;
    let mut header = buf.to_vec();
    let atyp = header[3];
    let tail_len = match atyp {
        socks5::ATYP_IPV4 => 4 + 2,
        socks5::ATYP_IPV6 => 16 + 2,
        socks5::ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len)?;
            header.push(len[0]);
            len[0] as usize + 2
        }
        other => {
            return Err(TestError::Handshake(format!("不支持的 ATYP: {other}")));
        }
    };
    let mut tail = vec![0u8; tail_len];
    read_exact(stream, &mut tail)?;
    header.extend_from_slice(&tail);
    match socks5::parse_reply(&header).map_err(|e| TestError::Handshake(e.to_string()))? {
        Some(Reply::Success { .. }) => Ok(()),
        Some(Reply::Failed { code, .. }) => Err(TestError::Rejected(format!(
            "{} (0x{code:02x})",
            socks5::reply_error_message(code)
        ))),
        None => Err(TestError::Handshake("响应不完整".into())),
    }
}

fn http_handshake(
    stream: &mut TcpStream,
    profile: &ProxyProfile,
    host: &str,
    port: u16,
) -> Result<(), TestError> {
    let auth = profile
        .has_auth()
        .then_some((profile.username.as_str(), profile.password.as_str()));
    let req = http::connect_request(host, port, auth);
    write_all(stream, &req)?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock
            {
                TestError::Handshake("等待代理响应超时".into())
            } else {
                TestError::Handshake(format!("读取失败: {e}"))
            }
        })?;
        if n == 0 {
            return Err(TestError::Handshake("代理提前关闭连接".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
        match http::parse_connect_response(&buf) {
            Ok(ConnectResponse::NeedMore) => continue,
            Ok(ConnectResponse::Success { .. }) => return Ok(()),
            Ok(ConnectResponse::Failed { status, .. }) => {
                if status == 407 {
                    return Err(TestError::Auth("HTTP 代理要求认证 (407)".into()));
                }
                return Err(TestError::Rejected(format!("HTTP {status}")));
            }
            Err(e) => return Err(TestError::Handshake(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_literal_ip() {
        let addrs = resolve_addresses("127.0.0.1", 7890).unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:7890".parse().unwrap()]);
        let preferred = resolve_preferred("::1", 1080).unwrap();
        assert_eq!(preferred, "[::1]:1080".parse().unwrap());
    }

    #[test]
    fn resolves_localhost_prefers_ipv4() {
        let addrs = resolve_addresses("localhost", 7890).unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs[0].is_ipv4(), "expected IPv4 first, got {addrs:?}");
    }

    #[test]
    fn rejects_empty_and_invalid_hosts() {
        assert!(matches!(
            resolve_addresses("", 80),
            Err(TestError::Resolve(_, _))
        ));
        // ".invalid" is reserved by RFC 2606 and never resolves.
        assert!(matches!(
            resolve_addresses("nonexistent.invalid", 80),
            Err(TestError::Resolve(_, _))
        ));
    }

    #[test]
    fn connection_refused_is_reported() {
        // Port 1 on loopback is not listening; Windows returns immediately.
        let profile = ProxyProfile::new("test", ProxyProtocol::Socks5, "127.0.0.1", 1, "", "");
        let err = test_profile(
            &profile,
            DEFAULT_PROBE_HOST,
            DEFAULT_PROBE_PORT,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(matches!(err, TestError::Connect(_)), "got {err:?}");
    }
}
