//! Length-free, newline-delimited JSON protocol between the injector process
//! and an injected hook DLL over a per-process Windows named pipe.

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::config::ProxyProtocol;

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

/// Named pipe the injector uses to send commands (`Init`/`Update`/`Shutdown`)
/// to the hook DLL.
///
/// Commands and events use two separate pipes: synchronous Windows pipe
/// handles serialize concurrent I/O on the same file object, so a blocking
/// read on the command pipe would otherwise stall event writes from the
/// target process's threads (and vice versa).
pub fn command_pipe_name(pid: u32) -> String {
    format!(r"\\.\pipe\pproxy-{pid}-cmd")
}

/// Named pipe the hook DLL uses to send `Hello` and log events to the
/// injector.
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
}

/// Messages sent from the injector to the hook DLL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InjectorMessage {
    /// First message after the hook connects; contains the active config.
    Init { config: HookConfig },
    /// Live configuration update for an already running hook.
    Update { config: HookConfig },
    /// Ask the hook to unhook everything and unload itself.
    Shutdown,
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

/// Messages sent from the hook DLL to the injector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HookMessage {
    Hello {
        pid: u32,
        arch: String,
        version: String,
    },
    Event {
        level: LogLevel,
        category: EventCategory,
        message: String,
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
            InjectorMessage::Shutdown,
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
            },
            HookMessage::Event {
                level: LogLevel::Info,
                category: EventCategory::Tcp,
                message: "connect example.com:443 via SOCKS5".into(),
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
    fn json_wire_format_is_tagged() {
        let encoded = encode_frame(&InjectorMessage::Shutdown).unwrap();
        assert_eq!(
            String::from_utf8(encoded).unwrap(),
            "{\"type\":\"shutdown\"}\n"
        );
        let encoded = encode_frame(&HookMessage::Hello {
            pid: 7,
            arch: "x64".into(),
            version: "1".into(),
        })
        .unwrap();
        let text = String::from_utf8(encoded).unwrap();
        assert!(text.contains("\"type\":\"hello\""), "{text}");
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
        let bytes = br#"{"type":"shutdown"}"#.to_vec();
        let mut reader = Cursor::new(bytes);
        let msg: InjectorMessage = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(msg, InjectorMessage::Shutdown);
        let end: Option<InjectorMessage> = read_frame(&mut reader).unwrap();
        assert!(end.is_none());
    }
}
