//! SOCKS5 client-side wire codec (RFC 1928 + RFC 1929 username/password).
//!
//! The functions here are pure byte-in/byte-out transforms so they can be
//! reused by the hook DLL (on raw Winsock sockets) and exhaustively tested.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const AUTH_VERSION: u8 = 0x01;

pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_USER_PASS: u8 = 0x02;
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Socks5Error {
    #[error("SOCKS5 响应不完整")]
    Incomplete,
    #[error("SOCKS5 协议错误: {0}")]
    Protocol(String),
    #[error("SOCKS5 认证失败: {0}")]
    AuthFailed(String),
    #[error("SOCKS5 代理返回错误: {0}")]
    ReplyError(u8),
    #[error("目标域名过长 (最大 255 字节)")]
    DomainTooLong,
    #[error("认证字段过长 (最大 255 字节)")]
    CredentialTooLong,
    #[error("不支持的 ATYP: {0}")]
    UnsupportedAtyp(u8),
    #[error("不支持的分片 UDP 报文 (FRAG={0})")]
    FragmentedUdp(u8),
    #[error("无效的 UTF-8 域名")]
    InvalidDomain,
}

/// Destination address of a proxied connection or datagram.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// Numeric IP literal (IPv4 or IPv6) and port.
    Ip(SocketAddr),
    /// Hostname (resolved remotely by the proxy) and port.
    Domain(String, u16),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn host(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(domain, _) => domain.clone(),
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(addr) => match addr {
                SocketAddr::V4(v4) => write!(f, "{}:{}", v4.ip(), v4.port()),
                SocketAddr::V6(v6) => write!(f, "[{}]:{}", v6.ip(), v6.port()),
            },
            Self::Domain(domain, port) => write!(f, "{domain}:{port}"),
        }
    }
}

/// Greeting sent by the client. Offers "no auth" plus username/password when
/// credentials are configured (a proxy may accept either).
pub fn greeting(has_credentials: bool) -> Vec<u8> {
    if has_credentials {
        vec![SOCKS5_VERSION, 2, METHOD_NO_AUTH, METHOD_USER_PASS]
    } else {
        vec![SOCKS5_VERSION, 1, METHOD_NO_AUTH]
    }
}

/// RFC 1929 username/password sub-negotiation request.
pub fn auth_request(username: &str, password: &str) -> Result<Vec<u8>, Socks5Error> {
    let user = username.as_bytes();
    let pass = password.as_bytes();
    if user.len() > 255 || pass.len() > 255 {
        return Err(Socks5Error::CredentialTooLong);
    }
    let mut out = Vec::with_capacity(3 + user.len() + pass.len());
    out.push(AUTH_VERSION);
    out.push(user.len() as u8);
    out.extend_from_slice(user);
    out.push(pass.len() as u8);
    out.extend_from_slice(pass);
    Ok(out)
}

/// Encode an address field (ATYP + ADDR + PORT) into `out`.
fn encode_address(out: &mut Vec<u8>, target: &Target) -> Result<(), Socks5Error> {
    match target {
        Target::Ip(addr) => {
            let port = addr.port().to_be_bytes();
            match addr.ip() {
                IpAddr::V4(v4) => {
                    out.push(ATYP_IPV4);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(ATYP_IPV6);
                    out.extend_from_slice(&v6.octets());
                }
            }
            out.extend_from_slice(&port);
        }
        Target::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(Socks5Error::DomainTooLong);
            }
            out.push(ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Build a CONNECT request for `target`.
pub fn connect_request(target: &Target) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[SOCKS5_VERSION, CMD_CONNECT, 0x00]);
    encode_address(&mut out, target)?;
    Ok(out)
}

/// Build a UDP ASSOCIATE request (client address hint is 0.0.0.0:0).
pub fn udp_associate_request() -> Vec<u8> {
    vec![
        SOCKS5_VERSION,
        CMD_UDP_ASSOCIATE,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

/// Parse the two-byte method selection reply.
pub fn parse_method_reply(reply: &[u8]) -> Result<u8, Socks5Error> {
    if reply.len() < 2 {
        return Err(Socks5Error::Incomplete);
    }
    if reply[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "响应版本号错误: {}",
            reply[0]
        )));
    }
    match reply[1] {
        METHOD_NO_AUTH | METHOD_USER_PASS => Ok(reply[1]),
        METHOD_NONE_ACCEPTABLE => Err(Socks5Error::AuthFailed("代理不接受任何认证方式".into())),
        other => Err(Socks5Error::AuthFailed(format!(
            "代理选择了未知认证方式: {other:#x}"
        ))),
    }
}

/// Parse the two-byte RFC 1929 auth reply.
pub fn parse_auth_reply(reply: &[u8]) -> Result<(), Socks5Error> {
    if reply.len() < 2 {
        return Err(Socks5Error::Incomplete);
    }
    if reply[0] != AUTH_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "认证响应版本号错误: {}",
            reply[0]
        )));
    }
    if reply[1] != 0 {
        return Err(Socks5Error::AuthFailed(format!(
            "用户名或密码错误 (status={})",
            reply[1]
        )));
    }
    Ok(())
}

/// Result of parsing a SOCKS5 reply (method-independent address tail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// REP == 0 with the bound address and the number of bytes consumed.
    Success {
        bind: Option<SocketAddr>,
        consumed: usize,
    },
    /// REP != 0 with the error code and the number of bytes consumed.
    Failed { code: u8, consumed: usize },
}

/// Parse a SOCKS5 reply header.
///
/// Returns `Ok(None)` when more bytes are required from the peer.
pub fn parse_reply(buf: &[u8]) -> Result<Option<Reply>, Socks5Error> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Protocol(format!("响应版本号错误: {}", buf[0])));
    }
    let rep = buf[1];
    let atyp = buf[3];
    let (addr_len, host_off, port_off) = match atyp {
        ATYP_IPV4 => (4usize, 4usize, 8usize),
        ATYP_DOMAIN => {
            if buf.len() < 5 {
                return Ok(None);
            }
            let len = buf[4] as usize;
            (1 + len, 5usize, 5 + len)
        }
        ATYP_IPV6 => (16usize, 4usize, 20usize),
        other => return Err(Socks5Error::UnsupportedAtyp(other)),
    };
    let total = port_off + 2;
    if buf.len() < total {
        return Ok(None);
    }
    if rep != 0 {
        return Ok(Some(Reply::Failed {
            code: rep,
            consumed: total,
        }));
    }
    let bind = match atyp {
        ATYP_IPV4 => {
            let ip = Ipv4Addr::new(
                buf[host_off],
                buf[host_off + 1],
                buf[host_off + 2],
                buf[host_off + 3],
            );
            let port = u16::from_be_bytes([buf[port_off], buf[port_off + 1]]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[host_off..host_off + 16]);
            let port = u16::from_be_bytes([buf[port_off], buf[port_off + 1]]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        ATYP_DOMAIN => {
            // A domain in a reply is unusual but legal; represent as unknown
            // bind address. Callers that need it can inspect the raw buffer.
            None
        }
        _ => unreachable!(),
    };
    let _ = addr_len;
    Ok(Some(Reply::Success {
        bind,
        consumed: total,
    }))
}

/// Human-readable explanation for a SOCKS5 REP code.
pub fn reply_error_message(code: u8) -> &'static str {
    match code {
        0x01 => "代理服务器内部错误",
        0x02 => "规则不允许连接",
        0x03 => "网络不可达",
        0x04 => "主机不可达",
        0x05 => "连接被拒绝",
        0x06 => "TTL 超时",
        0x07 => "不支持的命令",
        0x08 => "不支持的地址类型",
        _ => "未知错误",
    }
}

/// Build a SOCKS5 UDP request datagram (header + payload).
pub fn encode_udp_datagram(target: &Target, payload: &[u8]) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV, RSV, FRAG=0
    encode_address(&mut out, target)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse a SOCKS5 UDP response datagram, returning the source target and the
/// payload slice (zero-copy).
pub fn parse_udp_datagram(data: &[u8]) -> Result<(Target, &[u8]), Socks5Error> {
    if data.len() < 4 {
        return Err(Socks5Error::Incomplete);
    }
    if data[2] != 0 {
        return Err(Socks5Error::FragmentedUdp(data[2]));
    }
    let atyp = data[3];
    let (target, payload_off) = match atyp {
        ATYP_IPV4 => {
            if data.len() < 10 {
                return Err(Socks5Error::Incomplete);
            }
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            let port = u16::from_be_bytes([data[8], data[9]]);
            (Target::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 10)
        }
        ATYP_IPV6 => {
            if data.len() < 22 {
                return Err(Socks5Error::Incomplete);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[4..20]);
            let port = u16::from_be_bytes([data[20], data[21]]);
            (
                Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                22,
            )
        }
        ATYP_DOMAIN => {
            if data.len() < 5 {
                return Err(Socks5Error::Incomplete);
            }
            let len = data[4] as usize;
            let end = 5 + len;
            if data.len() < end + 2 {
                return Err(Socks5Error::Incomplete);
            }
            let domain = std::str::from_utf8(&data[5..end])
                .map_err(|_| Socks5Error::InvalidDomain)?
                .to_string();
            let port = u16::from_be_bytes([data[end], data[end + 1]]);
            (Target::Domain(domain, port), end + 2)
        }
        other => return Err(Socks5Error::UnsupportedAtyp(other)),
    };
    Ok((target, &data[payload_off..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str, port: u16) -> Target {
        Target::Ip(SocketAddr::new(
            IpAddr::V4(s.parse::<Ipv4Addr>().unwrap()),
            port,
        ))
    }

    #[test]
    fn greeting_variants() {
        assert_eq!(greeting(false), vec![5, 1, 0]);
        assert_eq!(greeting(true), vec![5, 2, 0, 2]);
    }

    #[test]
    fn auth_request_layout() {
        let req = auth_request("user", "pass").unwrap();
        assert_eq!(
            req,
            vec![1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's']
        );
        assert_eq!(
            auth_request(&"u".repeat(256), ""),
            Err(Socks5Error::CredentialTooLong)
        );
        assert_eq!(
            auth_request("", &"p".repeat(256)),
            Err(Socks5Error::CredentialTooLong)
        );
    }

    #[test]
    fn connect_request_ipv4() {
        let req = connect_request(&v4("1.2.3.4", 80)).unwrap();
        assert_eq!(req, vec![5, 1, 0, 1, 1, 2, 3, 4, 0, 80]);
    }

    #[test]
    fn connect_request_domain() {
        let req = connect_request(&Target::Domain("example.com".into(), 443)).unwrap();
        assert_eq!(req[0..4], [5, 1, 0, 3]);
        assert_eq!(req[4], 11);
        assert_eq!(&req[5..16], b"example.com");
        assert_eq!(&req[16..18], &[0x01, 0xBB]);
    }

    #[test]
    fn connect_request_ipv6() {
        let addr: SocketAddr = "[2001:db8::1]:8080".parse().unwrap();
        let req = connect_request(&Target::Ip(addr)).unwrap();
        assert_eq!(req[0..4], [5, 1, 0, 4]);
        assert_eq!(req.len(), 4 + 16 + 2);
        assert_eq!(&req[req.len() - 2..], &[0x1F, 0x90]);
    }

    #[test]
    fn connect_request_rejects_long_or_empty_domain() {
        let long = "a".repeat(256);
        assert_eq!(
            connect_request(&Target::Domain(long, 80)),
            Err(Socks5Error::DomainTooLong)
        );
        assert_eq!(
            connect_request(&Target::Domain(String::new(), 80)),
            Err(Socks5Error::DomainTooLong)
        );
    }

    #[test]
    fn udp_associate_request_layout() {
        assert_eq!(udp_associate_request(), vec![5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn method_reply_parsing() {
        assert_eq!(parse_method_reply(&[5, 0]), Ok(0));
        assert_eq!(parse_method_reply(&[5, 2]), Ok(2));
        assert_eq!(parse_method_reply(&[5]), Err(Socks5Error::Incomplete));
        assert!(matches!(
            parse_method_reply(&[5, 0xFF]),
            Err(Socks5Error::AuthFailed(_))
        ));
        assert!(matches!(
            parse_method_reply(&[4, 0]),
            Err(Socks5Error::Protocol(_))
        ));
    }

    #[test]
    fn auth_reply_parsing() {
        assert_eq!(parse_auth_reply(&[1, 0]), Ok(()));
        assert!(matches!(
            parse_auth_reply(&[1, 1]),
            Err(Socks5Error::AuthFailed(_))
        ));
        assert_eq!(parse_auth_reply(&[1]), Err(Socks5Error::Incomplete));
        assert!(matches!(
            parse_auth_reply(&[2, 0]),
            Err(Socks5Error::Protocol(_))
        ));
    }

    #[test]
    fn reply_parsing_ipv4() {
        let buf = [5u8, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90];
        let parsed = parse_reply(&buf).unwrap().unwrap();
        assert_eq!(
            parsed,
            Reply::Success {
                bind: Some("127.0.0.1:8080".parse().unwrap()),
                consumed: 10
            }
        );
        assert_eq!(parse_reply(&buf[..9]).unwrap(), None);
    }

    #[test]
    fn reply_parsing_domain_and_error() {
        let mut buf = vec![5u8, 0, 0, 3, 3];
        buf.extend_from_slice(b"abc");
        buf.extend_from_slice(&[0, 80]);
        let parsed = parse_reply(&buf).unwrap().unwrap();
        assert_eq!(
            parsed,
            Reply::Success {
                bind: None,
                consumed: 10
            }
        );

        let err = [5u8, 5, 0, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_reply(&err).unwrap().unwrap(),
            Reply::Failed {
                code: 5,
                consumed: 10
            }
        );
    }

    #[test]
    fn reply_parsing_ipv6_and_protocol_errors() {
        let mut buf = vec![5u8, 0, 0, 4];
        buf.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        buf.extend_from_slice(&[0x01, 0xBB]);
        let parsed = parse_reply(&buf).unwrap().unwrap();
        match parsed {
            Reply::Success {
                bind: Some(SocketAddr::V6(a)),
                consumed,
            } => {
                assert_eq!(a.port(), 443);
                assert_eq!(consumed, 22);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(matches!(
            parse_reply(&[4, 0, 0, 1]),
            Err(Socks5Error::Protocol(_))
        ));
        assert!(matches!(
            parse_reply(&[5, 0, 0, 9]),
            Err(Socks5Error::UnsupportedAtyp(9))
        ));
    }

    #[test]
    fn udp_datagram_roundtrip_ipv4() {
        let target = v4("8.8.8.8", 53);
        let payload = b"hello dns";
        let encoded = encode_udp_datagram(&target, payload).unwrap();
        assert_eq!(encoded[0..4], [0, 0, 0, 1]);
        let (parsed_target, parsed_payload) = parse_udp_datagram(&encoded).unwrap();
        assert_eq!(parsed_target, target);
        assert_eq!(parsed_payload, payload);
    }

    #[test]
    fn udp_datagram_roundtrip_domain_and_ipv6() {
        let target = Target::Domain("example.org".into(), 443);
        let encoded = encode_udp_datagram(&target, b"x").unwrap();
        let (t, p) = parse_udp_datagram(&encoded).unwrap();
        assert_eq!(t, target);
        assert_eq!(p, b"x");

        let target = Target::Ip("[2001:db8::5]:5353".parse().unwrap());
        let encoded = encode_udp_datagram(&target, b"y").unwrap();
        let (t, p) = parse_udp_datagram(&encoded).unwrap();
        assert_eq!(t, target);
        assert_eq!(p, b"y");
    }

    #[test]
    fn udp_datagram_errors() {
        assert_eq!(parse_udp_datagram(&[0, 0, 0]), Err(Socks5Error::Incomplete));
        assert_eq!(
            parse_udp_datagram(&[0, 0, 1, 1, 8, 8, 8, 8, 0, 53]),
            Err(Socks5Error::FragmentedUdp(1))
        );
        assert_eq!(
            parse_udp_datagram(&[0, 0, 0, 1, 8, 8]),
            Err(Socks5Error::Incomplete)
        );
        assert!(matches!(
            parse_udp_datagram(&[0, 0, 0, 7]),
            Err(Socks5Error::UnsupportedAtyp(7))
        ));
        // Missing port bytes after domain.
        assert_eq!(
            parse_udp_datagram(&[0, 0, 0, 3, 1, b'a', 0]),
            Err(Socks5Error::Incomplete)
        );
    }

    #[test]
    fn error_messages_are_non_empty() {
        for code in 0u8..=8 {
            assert!(!reply_error_message(code).is_empty());
        }
    }
}
