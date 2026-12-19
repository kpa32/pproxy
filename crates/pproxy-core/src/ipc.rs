//! Length-free, newline-delimited JSON protocol between the injector process
//! and an injected hook DLL over a per-process Windows named pipe.

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::config::{Language, ProxyFailurePolicy, ProxyProtocol};

/// Maximum accepted frame size (1 MiB) to bound memory use on malformed input.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("IPC IO 错误: {0}")]
    Io(#[from] io::Error),
    #[error("IPC 帧过大 ({0} 字节)")]
    FrameTooLarge(usize),
    #[error("IPC 消息格式错误: {0}")]
    Decode(#[from] serde_json::Error),
}

/// Named pipe the resident hook DLL serves for commands (`Init`/`Update`/
/// `Disable`) from PProxy. The hook owns the pipe server and accepts a new
/// PProxy connection whenever the app restarts.
///
/// Commands and events use two separate pipes: synchronous Windows pipe
/// handles serialize concurrent I/O on the same file object, so sharing one
/// handle would stall event writes while the hook waits for the next command.
pub fn command_pipe_name(pid: u32) -> String {
    format!(r"\\.\pipe\pproxy-{pid}-cmd")
}

/// Named pipe the resident hook DLL serves for `Hello`, `State` and log
/// events to PProxy.
pub fn event_pipe_name(pid: u32) -> String {
    format!(r"\\.\pipe\pproxy-{pid}-evt")
}

/// Fully resolved configuration handed to a hook DLL at injection time.
///
/// The proxy hostname is resolved by the injector (which is not hooked), so
/// the hook never needs a local DNS lookup just to reach the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookConfig {
    pub protocol: ProxyProtocol,
    /// Resolved socket address of the upstream proxy.
    pub proxy_addr: SocketAddr,
    /// Human readable proxy address for logs, e.g. `127.0.0.1:7890`.
    pub proxy_label: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub remote_dns: bool,
    pub proxy_udp: bool,
    pub bypass_lan: bool,
    /// Direct (bypass) CIDR list; absent in older frames defaults to the
    /// historical LAN ranges.
    #[serde(default = "crate::rules::default_bypass_cidrs_strings")]
    pub bypass_cidrs: Vec<String>,
    #[serde(default)]
    pub language: Language,
    #[serde(default)]
    pub proxy_failure: ProxyFailurePolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionRoute {
    Proxy,
    Direct,
    Blocked,
    Failed,
}

/// Structured reason for a direct / blocked / failed connection row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionReason {
    Loopback,
    SpecialAddress,
    DirectCidr,
    FallbackDirect,
    UdpDisabled,
    UdpUnsupported,
    ProxyBlocked,
    HandshakeFailed,
    ConnectFailed,
    SessionEnded,
    Disabled,
    ProcessExited,
}

/// Messages sent from PProxy to the resident hook DLL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InjectorMessage {
    /// Enable proxying with this configuration (used for initial injection or
    /// re-enabling a disabled resident hook).
    Init { config: HookConfig },
    /// Live configuration update for an enabled hook.
    Update { config: HookConfig },
    /// Pause proxying: detours pass through to the original WinSock APIs while
    /// the DLL stays resident for a later `Init`.
    Disable,
    /// Safely unload the hook DLL: restore all original APIs, stop internal
    /// threads and free the module. The command pipe closes during unload;
    /// callers confirm completion by observing the module disappear.
    Unload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Lifecycle,
    Dns,
    Tcp,
    Udp,
    System,
}

/// Messages sent from the hook DLL to PProxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HookMessage {
    /// Sent immediately when a PProxy client connects to the event pipe;
    /// carries the hook's current state so a restarted PProxy can reattach.
    Hello {
        pid: u32,
        arch: String,
        version: String,
        enabled: bool,
        proxy_label: String,
    },
    /// Emitted after `Init` / `Update` / `Disable` has been applied.
    State { enabled: bool, proxy_label: String },
    Event {
        level: LogLevel,
        category: EventCategory,
        message: String,
    },
    /// A proxied TCP/UDP connection has been established.
    ConnectionOpened {
        id: u64,
        protocol: ConnectionProtocol,
        target: String,
        port: u16,
        route: ConnectionRoute,
        egress: String,
    },
    /// Periodic absolute byte counters for an active proxied connection.
    ConnectionTraffic {
        id: u64,
        up_bytes: u64,
        down_bytes: u64,
    },
    /// A proxied connection ended (closed by the app, hook disabled/closed or
    /// target process exited); carries final absolute counters.
    ConnectionClosed {
        id: u64,
        up_bytes: u64,
        down_bytes: u64,
    },
    /// One-shot non-proxied connection decision (direct bypass / fallback,
    /// blocked by policy, or failed before establishment).
    ConnectionEvent {
        id: u64,
        protocol: ConnectionProtocol,
        target: String,
        port: u16,
        route: ConnectionRoute,
        reason: ConnectionReason,
        #[serde(default)]
        detail: String,
    },
}

/// Serialize a message as one JSON line.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decode a single JSON line (tolerating a trailing `\n` / `\r\n`).
pub fn decode_frame_bytes<T: DeserializeOwned>(line: &[u8]) -> Result<T, IpcError> {
    let mut slice = line;
    if let Some(rest) = slice.strip_suffix(b"\n") {
        slice = rest;
    }
    if let Some(rest) = slice.strip_suffix(b"\r") {
        slice = rest;
    }
    Ok(serde_json::from_slice(slice)?)
}

/// Write one JSON line and flush it.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), IpcError> {
    let bytes = encode_frame(msg)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Read one JSON line. Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: BufRead, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, IpcError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break; // tolerate a final frame without trailing newline
        }
        let pos = available.iter().position(|&b| b == b'\n');
        let take = pos.unwrap_or(available.len());
        if line.len() + take > MAX_FRAME_LEN {
            return Err(IpcError::FrameTooLarge(line.len() + take));
        }
        line.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(pos.is_some()));
        if pos.is_some() {
            break;
        }
    }
    let msg = serde_json::from_slice(&line)?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_config() -> HookConfig {
        HookConfig {
            protocol: ProxyProtocol::Socks5,
            proxy_addr: "127.0.0.1:7890".parse().unwrap(),
            proxy_label: "127.0.0.1:7890".into(),
            username: "u".into(),
            password: "p".into(),
            remote_dns: true,
            proxy_udp: true,
            bypass_lan: true,
            bypass_cidrs: vec!["192.168.1.0/24".into(), "10.8.0.0/16".into()],
            language: Language::ZhCn,
            proxy_failure: ProxyFailurePolicy::Block,
        }
    }

    #[test]
    fn pipe_names_include_pid_and_direction() {
        assert_eq!(command_pipe_name(1234), r"\\.\pipe\pproxy-1234-cmd");
        assert_eq!(event_pipe_name(1234), r"\\.\pipe\pproxy-1234-evt");
        assert_ne!(command_pipe_name(1234), event_pipe_name(1234));
    }

    #[test]
    fn injector_messages_roundtrip() {
        let msgs = vec![
            InjectorMessage::Init {
                config: sample_config(),
            },
            InjectorMessage::Update {
                config: sample_config(),
            },
            InjectorMessage::Disable,
            InjectorMessage::Unload,
        ];
        let mut buf = Vec::new();
        for msg in &msgs {
            write_frame(&mut buf, msg).unwrap();
        }
        let mut reader = Cursor::new(buf);
        for expected in &msgs {
            let got: InjectorMessage = read_frame(&mut reader).unwrap().unwrap();
            assert_eq!(&got, expected);
        }
        let end: Option<InjectorMessage> = read_frame(&mut reader).unwrap();
        assert!(end.is_none());
    }

    #[test]
    fn hook_messages_roundtrip() {
        let msgs = vec![
            HookMessage::Hello {
                pid: 42,
                arch: "x64".into(),
                version: "0.1.0".into(),
                enabled: true,
                proxy_label: "127.0.0.1:7890".into(),
            },
            HookMessage::State {
                enabled: false,
                proxy_label: String::new(),
            },
            HookMessage::Event {
                level: LogLevel::Info,
                category: EventCategory::Tcp,
                message: "connect example.com:443 via SOCKS5".into(),
            },
            HookMessage::ConnectionOpened {
                id: 1,
                protocol: ConnectionProtocol::Tcp,
                target: "example.com".into(),
                port: 443,
                route: ConnectionRoute::Proxy,
                egress: "127.0.0.1:7890".into(),
            },
            HookMessage::ConnectionTraffic {
                id: 1,
                up_bytes: 10,
                down_bytes: 20,
            },
            HookMessage::ConnectionClosed {
                id: 1,
                up_bytes: 10,
                down_bytes: 20,
            },
            HookMessage::ConnectionEvent {
                id: 2,
                protocol: ConnectionProtocol::Udp,
                target: "192.168.1.5".into(),
                port: 53,
                route: ConnectionRoute::Direct,
                reason: ConnectionReason::DirectCidr,
                detail: String::new(),
            },
        ];
        let mut buf = Vec::new();
        for msg in &msgs {
            write_frame(&mut buf, msg).unwrap();
        }
        let mut reader = Cursor::new(buf);
        for expected in &msgs {
            let got: HookMessage = read_frame(&mut reader).unwrap().unwrap();
            assert_eq!(&got, expected);
        }
    }

    #[test]
    fn old_hook_config_without_cidrs_defaults_to_standard_ranges() {
        let json = r#"{
            "protocol":"socks5",
            "proxy_addr":"127.0.0.1:7890",
            "proxy_label":"127.0.0.1:7890",
            "remote_dns":true,
            "proxy_udp":true,
            "bypass_lan":true
        }"#;
        let cfg: HookConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            cfg.bypass_cidrs,
            crate::rules::default_bypass_cidrs_strings()
        );
    }

    #[test]
    fn json_wire_format_is_tagged() {
        let encoded = encode_frame(&InjectorMessage::Disable).unwrap();
        assert_eq!(
            String::from_utf8(encoded).unwrap(),
            "{\"type\":\"disable\"}\n"
        );
        let encoded = encode_frame(&HookMessage::Hello {
            pid: 7,
            arch: "x64".into(),
            version: "1".into(),
            enabled: true,
            proxy_label: "127.0.0.1:7890".into(),
        })
        .unwrap();
        let text = String::from_utf8(encoded).unwrap();
        assert!(text.contains("\"type\":\"hello\""), "{text}");
        let encoded = encode_frame(&HookMessage::State {
            enabled: false,
            proxy_label: String::new(),
        })
        .unwrap();
        let text = String::from_utf8(encoded).unwrap();
        assert!(text.contains("\"type\":\"state\""), "{text}");
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let mut data = vec![b' '; MAX_FRAME_LEN + 10];
        data.push(b'\n');
        let mut reader = Cursor::new(data);
        let err = read_frame::<_, HookMessage>(&mut reader).unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge(_)));
    }

    #[test]
    fn invalid_json_is_reported() {
        let mut reader = Cursor::new(b"not json\n".to_vec());
        let err = read_frame::<_, InjectorMessage>(&mut reader).unwrap_err();
        assert!(matches!(err, IpcError::Decode(_)));
    }

    #[test]
    fn final_frame_without_newline_is_accepted() {
        let bytes = br#"{"type":"disable"}"#.to_vec();
        let mut reader = Cursor::new(bytes);
        let msg: InjectorMessage = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(msg, InjectorMessage::Disable);
        let end: Option<InjectorMessage> = read_frame(&mut reader).unwrap();
        assert!(end.is_none());
    }
}
