//! Named pipe server used by the injector to talk to an injected hook DLL.
//!
//! The hook DLL connects to `\\.\pipe\pproxy-<pid>` (via normal file APIs).
//! All server-side I/O uses overlapped operations with finite timeouts so a
//! vanished or stuck target process can never block the UI or engine threads.

use std::sync::Mutex;
use std::time::Duration;

use pproxy_core::ipc::{
    HookMessage, InjectorMessage, MAX_FRAME_LEN, decode_frame_bytes, encode_frame,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::winutil::{to_wide, win_error};

const PIPE_BUFFER_SIZE: u32 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PipeError {
    #[error("创建命名管道失败: {0}")]
    Create(String),
    #[error("等待 hook 连接超时 ({0:?})")]
    Timeout(Duration),
    #[error("命名管道错误: {0}")]
    Win32(String),
    #[error("IPC 编解码错误: {0}")]
    Codec(String),
}

/// Outcome of a timed read.
#[derive(Debug)]
pub enum ReadOutcome {
    Message(HookMessage),
    Timeout,
    Eof,
}

struct EventGuard(HANDLE);
impl EventGuard {
    fn new() -> Result<Self, PipeError> {
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() {
            return Err(PipeError::Win32(win_error("CreateEventW", unsafe {
                GetLastError()
            })));
        }
        Ok(Self(handle))
    }
}
impl Drop for EventGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Listening end of the per-process pipe.
pub struct PipeServer {
    name: String,
    handle: Option<HANDLE>,
}

// The raw handle is an owned kernel object; moving it to another thread is
// safe as long as it is only used by one thread at a time.
unsafe impl Send for PipeServer {}

impl PipeServer {
    /// Listening pipe for command messages written to the hook DLL.
    pub fn for_commands(pid: u32) -> Result<Self, PipeError> {
        Self::with_name(&pproxy_core::command_pipe_name(pid))
    }

    /// Listening pipe for event messages read from the hook DLL.
    pub fn for_events(pid: u32) -> Result<Self, PipeError> {
        Self::with_name(&pproxy_core::event_pipe_name(pid))
    }

    /// Create a listening pipe with an explicit name (used by tests too).
    pub fn with_name(name: &str) -> Result<Self, PipeError> {
        let wide = to_wide(name);
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1, // one instance per process
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                std::ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(PipeError::Create(win_error("CreateNamedPipeW", unsafe {
                GetLastError()
            })));
        }
        Ok(Self {
            name: name.to_string(),
            handle: Some(handle),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Wait for the injected hook DLL to connect, up to `timeout`.
    ///
    /// On success the pipe handle is moved into the returned [`ConnectedPipe`].
    pub fn wait_for_client(&mut self, timeout: Duration) -> Result<ConnectedPipe, PipeError> {
        let handle = self
            .handle
            .take()
            .ok_or_else(|| PipeError::Win32("管道已移交或已关闭".into()))?;
        let event = match EventGuard::new() {
            Ok(event) => event,
            Err(err) => {
                self.handle = Some(handle);
                return Err(err);
            }
        };
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };
        let ok = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            match err {
                ERROR_PIPE_CONNECTED => {}
                ERROR_IO_PENDING | ERROR_NO_DATA => {
                    let wait = unsafe { WaitForSingleObject(event.0, duration_ms(timeout)) };
                    if wait == WAIT_TIMEOUT {
                        unsafe { CancelIoEx(handle, &overlapped) };
                        let mut dummy = 0u32;
                        unsafe { GetOverlappedResult(handle, &overlapped, &mut dummy, 1) };
                        unsafe { CloseHandle(handle) };
                        return Err(PipeError::Timeout(timeout));
                    }
                    if wait != WAIT_OBJECT_0 {
                        unsafe { CloseHandle(handle) };
                        return Err(PipeError::Win32(win_error("WaitForSingleObject", unsafe {
                            GetLastError()
                        })));
                    }
                    let mut transferred = 0u32;
                    if unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, 0) } == 0
                    {
                        let code = unsafe { GetLastError() };
                        unsafe { CloseHandle(handle) };
                        return Err(PipeError::Win32(win_error("ConnectNamedPipe", code)));
                    }
                }
                other => {
                    unsafe { CloseHandle(handle) };
                    return Err(PipeError::Win32(win_error("ConnectNamedPipe", other)));
                }
            }
        }
        Ok(ConnectedPipe::from_handle(handle))
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            unsafe { CloseHandle(handle) };
        }
    }
}

fn duration_ms(duration: Duration) -> u32 {
    duration.as_millis().min(u32::MAX as u128) as u32
}

/// Connected end of the pipe. Supports concurrent timed reads and writes.
pub struct ConnectedPipe {
    handle: HANDLE,
    read_buffer: Mutex<Vec<u8>>,
    write_lock: Mutex<()>,
}

unsafe impl Send for ConnectedPipe {}
unsafe impl Sync for ConnectedPipe {}

impl std::fmt::Debug for ConnectedPipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectedPipe").finish_non_exhaustive()
    }
}

impl ConnectedPipe {
    fn from_handle(handle: HANDLE) -> Self {
        Self {
            handle,
            read_buffer: Mutex::new(Vec::new()),
            write_lock: Mutex::new(()),
        }
    }

    /// Send a message to the hook DLL. Serialized so concurrent callers can
    /// never interleave bytes on the pipe.
    pub fn write_message(&self, msg: &InjectorMessage) -> Result<(), PipeError> {
        let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = encode_frame(msg).map_err(|e| PipeError::Codec(e.to_string()))?;
        self.write_all(&bytes)
    }

    fn write_all(&self, data: &[u8]) -> Result<(), PipeError> {
        let mut offset = 0usize;
        while offset < data.len() {
            let event = EventGuard::new()?;
            let mut overlapped = OVERLAPPED {
                hEvent: event.0,
                ..Default::default()
            };
            let remaining = &data[offset..];
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    remaining.as_ptr(),
                    remaining.len() as u32,
                    std::ptr::null_mut(),
                    &mut overlapped,
                )
            };
            let written: u32;
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    let wait = unsafe { WaitForSingleObject(event.0, 5_000) };
                    if wait != WAIT_OBJECT_0 {
                        unsafe { CancelIoEx(self.handle, &overlapped) };
                        return Err(PipeError::Win32(win_error("WriteFile(wait)", unsafe {
                            GetLastError()
                        })));
                    }
                    let mut n = 0u32;
                    if unsafe { GetOverlappedResult(self.handle, &overlapped, &mut n, 0) } == 0 {
                        let code = unsafe { GetLastError() };
                        return Err(PipeError::Win32(win_error("WriteFile", code)));
                    }
                    written = n;
                } else {
                    return Err(PipeError::Win32(win_error("WriteFile", err)));
                }
            } else {
                let mut n = 0u32;
                unsafe { GetOverlappedResult(self.handle, &overlapped, &mut n, 0) };
                written = if n == 0 {
                    (remaining.len() as u32).min(remaining.len() as u32)
                } else {
                    n
                };
            }
            if written == 0 {
                return Err(PipeError::Win32("WriteFile 写入 0 字节".into()));
            }
            offset += written as usize;
        }
        Ok(())
    }

    /// Read the next message, waiting at most `timeout`.
    pub fn read_message_timeout(&self, timeout: Duration) -> Result<ReadOutcome, PipeError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            // Try to extract a complete line from the buffer first.
            {
                let mut buf = self.read_buffer.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    let msg = decode_frame_bytes::<HookMessage>(&line)
                        .map_err(|e| PipeError::Codec(e.to_string()))?;
                    return Ok(ReadOutcome::Message(msg));
                }
                if buf.len() > MAX_FRAME_LEN {
                    return Err(PipeError::Codec("帧过大".into()));
                }
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(ReadOutcome::Timeout);
            }
            match self.read_chunk(remaining)? {
                Chunk::Data(bytes) => {
                    let mut buf = self.read_buffer.lock().unwrap_or_else(|e| e.into_inner());
                    buf.extend_from_slice(&bytes);
                }
                Chunk::Timeout => return Ok(ReadOutcome::Timeout),
                Chunk::Eof => {
                    // A final frame without trailing newline is still valid.
                    let mut buf = self.read_buffer.lock().unwrap_or_else(|e| e.into_inner());
                    if buf.is_empty() {
                        return Ok(ReadOutcome::Eof);
                    }
                    let line: Vec<u8> = buf.drain(..).collect();
                    drop(buf);
                    if line.iter().all(|b| b.is_ascii_whitespace()) {
                        return Ok(ReadOutcome::Eof);
                    }
                    let msg = decode_frame_bytes::<HookMessage>(&line)
                        .map_err(|e| PipeError::Codec(e.to_string()))?;
                    return Ok(ReadOutcome::Message(msg));
                }
            }
        }
    }

    fn read_chunk(&self, timeout: Duration) -> Result<Chunk, PipeError> {
        let event = EventGuard::new()?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };
        let mut chunk = vec![0u8; 8192];
        let ok = unsafe {
            ReadFile(
                self.handle,
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                std::ptr::null_mut(),
                &mut overlapped,
            )
        };
        let read: u32;
        if ok == 0 {
            let err = unsafe { GetLastError() };
            match err {
                ERROR_IO_PENDING => {
                    let wait = unsafe { WaitForSingleObject(event.0, duration_ms(timeout)) };
                    if wait == WAIT_TIMEOUT {
                        unsafe { CancelIoEx(self.handle, &overlapped) };
                        let mut dummy = 0u32;
                        unsafe { GetOverlappedResult(self.handle, &overlapped, &mut dummy, 1) };
                        return Ok(Chunk::Timeout);
                    }
                    if wait != WAIT_OBJECT_0 {
                        return Err(PipeError::Win32(win_error("WaitForSingleObject", unsafe {
                            GetLastError()
                        })));
                    }
                    let mut n = 0u32;
                    if unsafe { GetOverlappedResult(self.handle, &overlapped, &mut n, 0) } == 0 {
                        let code = unsafe { GetLastError() };
                        if is_eof_error(code) {
                            return Ok(Chunk::Eof);
                        }
                        return Err(PipeError::Win32(win_error("ReadFile", code)));
                    }
                    read = n;
                }
                code if is_eof_error(code) => return Ok(Chunk::Eof),
                code => return Err(PipeError::Win32(win_error("ReadFile", code))),
            }
        } else {
            let mut n = 0u32;
            unsafe { GetOverlappedResult(self.handle, &overlapped, &mut n, 0) };
            read = n;
        }
        if read == 0 {
            return Ok(Chunk::Eof);
        }
        chunk.truncate(read as usize);
        Ok(Chunk::Data(chunk))
    }
}

fn is_eof_error(code: u32) -> bool {
    code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED || code == ERROR_NO_DATA
}

impl Drop for ConnectedPipe {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

enum Chunk {
    Data(Vec<u8>),
    Timeout,
    Eof,
}

/// Client helper used by integration tests: open the client end of a pipe.
#[cfg(test)]
fn open_client(name: &str) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_OVERLAPPED is not needed for the synchronous std client.
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0)
        .open(name)
        .expect("open pipe client")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_core::ipc::HookConfig;
    use pproxy_core::{ProxyProtocol, write_frame};
    use std::io::{BufRead, BufReader, Write};

    fn unique_pipe_name(tag: &str) -> String {
        format!(
            r"\\.\pipe\pproxy-test-{tag}-{}-{}",
            std::process::id(),
            pproxy_core::now_unix_ms()
        )
    }

    fn sample_config() -> HookConfig {
        HookConfig {
            protocol: ProxyProtocol::Socks5,
            proxy_addr: "127.0.0.1:7890".parse().unwrap(),
            proxy_label: "127.0.0.1:7890".into(),
            username: String::new(),
            password: String::new(),
            remote_dns: true,
            proxy_udp: true,
            bypass_lan: true,
        }
    }

    #[test]
    fn connect_timeout_when_no_client() {
        let name = unique_pipe_name("timeout");
        let mut server = PipeServer::with_name(&name).unwrap();
        let start = std::time::Instant::now();
        let err = server
            .wait_for_client(Duration::from_millis(80))
            .unwrap_err();
        assert!(matches!(err, PipeError::Timeout(_)), "got {err:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn roundtrip_init_hello_and_eof() {
        let name = unique_pipe_name("roundtrip");
        let mut server = PipeServer::with_name(&name).unwrap();
        let server_thread = std::thread::spawn(move || {
            let connected = server.wait_for_client(Duration::from_secs(3)).unwrap();
            // Expect Init from the injector side.
            let msg = connected
                .read_message_timeout(Duration::from_secs(3))
                .unwrap();
            assert!(matches!(
                msg,
                ReadOutcome::Message(HookMessage::Hello { .. })
            ));
            connected
                .write_message(&InjectorMessage::Init {
                    config: sample_config(),
                })
                .unwrap();
            connected
        });

        let client = open_client(&name);
        let mut writer = client.try_clone().unwrap();
        write_frame(
            &mut writer,
            &HookMessage::Hello {
                pid: 7,
                arch: "x64".into(),
                version: "0.1.0".into(),
            },
        )
        .unwrap();
        let connected = server_thread.join().unwrap();
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let msg: InjectorMessage = serde_json::from_str(line.trim()).unwrap();
        assert!(matches!(msg, InjectorMessage::Init { .. }));
        drop(reader);
        drop(writer);
        // Client closed: server observes EOF.
        let outcome = connected
            .read_message_timeout(Duration::from_secs(3))
            .unwrap();
        assert!(matches!(outcome, ReadOutcome::Eof), "got {outcome:?}");
    }

    #[test]
    fn read_timeout_then_message_still_works() {
        let name = unique_pipe_name("timeout-msg");
        let mut server = PipeServer::with_name(&name).unwrap();
        let server_thread = std::thread::spawn(move || {
            let connected = server.wait_for_client(Duration::from_secs(3)).unwrap();
            // No data yet -> timeout without breaking the pipe.
            assert!(matches!(
                connected
                    .read_message_timeout(Duration::from_millis(60))
                    .unwrap(),
                ReadOutcome::Timeout
            ));
            connected
        });
        let client = open_client(&name);
        let connected = server_thread.join().unwrap();
        let mut writer = client.try_clone().unwrap();
        write_frame(
            &mut writer,
            &HookMessage::Event {
                level: pproxy_core::LogLevel::Info,
                category: pproxy_core::EventCategory::Tcp,
                message: "hello".into(),
            },
        )
        .unwrap();
        let outcome = connected
            .read_message_timeout(Duration::from_secs(3))
            .unwrap();
        match outcome {
            ReadOutcome::Message(HookMessage::Event { message, .. }) => {
                assert_eq!(message, "hello")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn multiple_queued_messages_are_framed_correctly() {
        let name = unique_pipe_name("queued");
        let mut server = PipeServer::with_name(&name).unwrap();
        let server_thread = std::thread::spawn(move || {
            let connected = server.wait_for_client(Duration::from_secs(3)).unwrap();
            let mut messages = Vec::new();
            for _ in 0..3 {
                match connected
                    .read_message_timeout(Duration::from_secs(3))
                    .unwrap()
                {
                    ReadOutcome::Message(m) => messages.push(m),
                    other => panic!("unexpected {other:?}"),
                }
            }
            messages
        });
        let client = open_client(&name);
        let mut writer = client.try_clone().unwrap();
        // Write all three frames in one go to exercise buffering.
        let mut batch = Vec::new();
        for i in 0..3 {
            write_frame(
                &mut batch,
                &HookMessage::Event {
                    level: pproxy_core::LogLevel::Info,
                    category: pproxy_core::EventCategory::System,
                    message: format!("m{i}"),
                },
            )
            .unwrap();
        }
        writer.write_all(&batch).unwrap();
        writer.flush().unwrap();
        let messages = server_thread.join().unwrap();
        assert_eq!(messages.len(), 3);
    }

    #[test]
    fn create_same_pipe_twice_fails_while_first_is_alive() {
        let name = unique_pipe_name("duplicate");
        let first = PipeServer::with_name(&name).unwrap();
        let second = PipeServer::with_name(&name);
        assert!(second.is_err());
        drop(first);
        // Once released the name can be reused.
        let _reused = PipeServer::with_name(&name).unwrap();
    }
}
