//! Client connections to the resident hook DLL's per-process named pipes.
//!
//! The hook DLL owns the pipe servers (`\\.\pipe\pproxy-<pid>-cmd` / `-evt`)
//! and accepts a fresh PProxy connection whenever the app starts or restarts.
//! All client-side I/O uses overlapped operations with finite timeouts so a
//! vanished or stuck target process can never block the UI or engine threads.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use pproxy_core::ipc::{
    HookMessage, InjectorMessage, MAX_FRAME_LEN, decode_frame_bytes, encode_frame,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::winutil::{to_wide, win_error};

#[derive(Debug, thiserror::Error)]
pub enum PipeError {
    #[error("连接 hook 管道超时 ({0:?})")]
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

/// Connect to the hook's command pipe for `pid`.
pub fn connect_command(pid: u32, timeout: Duration) -> Result<ConnectedPipe, PipeError> {
    connect_client(&pproxy_core::command_pipe_name(pid), timeout)
}

/// Connect to the hook's event pipe for `pid`.
pub fn connect_event(pid: u32, timeout: Duration) -> Result<ConnectedPipe, PipeError> {
    connect_client(&pproxy_core::event_pipe_name(pid), timeout)
}

/// Open the client end of a named pipe server, retrying until `timeout`.
pub fn connect_client(name: &str, timeout: Duration) -> Result<ConnectedPipe, PipeError> {
    let wide = to_wide(name);
    let deadline = Instant::now() + timeout;
    loop {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            return Ok(ConnectedPipe::from_handle(handle));
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Err(PipeError::Win32(win_error("CreateFileW", err)));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(PipeError::Timeout(timeout));
        }
        let step = remaining.min(Duration::from_millis(20));
        match err {
            ERROR_PIPE_BUSY => {
                let wait_ms = remaining.min(Duration::from_millis(100)).as_millis().max(1) as u32;
                unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms) };
            }
            ERROR_FILE_NOT_FOUND => std::thread::sleep(step),
            _ => std::thread::sleep(step),
        }
    }
}

/// Try once (no waiting) to open the client end of a named pipe.
pub fn try_connect_client(name: &str) -> Option<ConnectedPipe> {
    let wide = to_wide(name);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        None
    } else {
        Some(ConnectedPipe::from_handle(handle))
    }
}

fn duration_ms(duration: Duration) -> u32 {
    duration.as_millis().min(u32::MAX as u128) as u32
}

/// Connected end of a pipe. Supports concurrent timed reads and writes.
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
                written = if n == 0 { remaining.len() as u32 } else { n };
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
        let deadline = Instant::now() + timeout;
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
            let remaining = deadline.saturating_duration_since(Instant::now());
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
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

enum Chunk {
    Data(Vec<u8>),
    Timeout,
    Eof,
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_core::ipc::HookConfig;
    use pproxy_core::{ProxyProtocol, read_frame, write_frame};
    use std::fs::File;
    use std::io::BufReader;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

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
            bypass_cidrs: pproxy_core::default_bypass_cidrs_strings(),
            language: pproxy_core::Language::ZhCn,
            proxy_failure: pproxy_core::ProxyFailurePolicy::Block,
        }
    }

    /// Minimal synchronous named-pipe server used to exercise the client.
    fn create_server(name: &str) -> File {
        let wide = to_wide(name);
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                64 * 1024,
                64 * 1024,
                0,
                std::ptr::null(),
            )
        };
        assert!(
            handle != INVALID_HANDLE_VALUE && !handle.is_null(),
            "CreateNamedPipeW failed"
        );
        let ok = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        if ok == 0 {
            assert_eq!(
                unsafe { GetLastError() },
                ERROR_PIPE_CONNECTED,
                "ConnectNamedPipe failed"
            );
        }
        unsafe { File::from_raw_handle(handle as RawHandle) }
    }

    #[test]
    fn connect_times_out_when_no_server() {
        let name = unique_pipe_name("timeout");
        let start = Instant::now();
        let err = connect_client(&name, Duration::from_millis(80)).unwrap_err();
        assert!(matches!(err, PipeError::Timeout(_)), "got {err:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn try_connect_returns_none_without_server() {
        let name = unique_pipe_name("try-none");
        assert!(try_connect_client(&name).is_none());
    }

    #[test]
    fn roundtrip_init_hello_and_eof() {
        let name = unique_pipe_name("roundtrip");
        let server_name = name.clone();
        let server_thread = std::thread::spawn(move || {
            let file = create_server(&server_name);
            let mut reader = BufReader::new(file.try_clone().unwrap());
            let msg: Option<InjectorMessage> = read_frame(&mut reader).unwrap();
            assert!(matches!(
                msg,
                Some(InjectorMessage::Init { .. } | InjectorMessage::Update { .. })
            ));
            let mut writer = file;
            write_frame(
                &mut writer,
                &HookMessage::Hello {
                    pid: 7,
                    arch: "x64".into(),
                    version: "0.1.0".into(),
                    enabled: true,
                    proxy_label: "127.0.0.1:7890".into(),
                },
            )
            .unwrap();
            // Keep the connection open until the client closes its end.
            let mut buf = [0u8; 1];
            use std::io::Read as _;
            let _ = reader.read(&mut buf);
        });

        let pipe = connect_client(&name, Duration::from_secs(3)).unwrap();
        pipe.write_message(&InjectorMessage::Init {
            config: sample_config(),
        })
        .unwrap();
        match pipe.read_message_timeout(Duration::from_secs(3)).unwrap() {
            ReadOutcome::Message(HookMessage::Hello { pid, enabled, .. }) => {
                assert_eq!(pid, 7);
                assert!(enabled);
            }
            other => panic!("unexpected {other:?}"),
        }
        drop(pipe);
        server_thread.join().unwrap();
    }

    #[test]
    fn try_connect_succeeds_when_server_is_listening() {
        let name = unique_pipe_name("try-some");
        let server_name = name.clone();
        let server_thread = std::thread::spawn(move || {
            let file = create_server(&server_name);
            let mut buf = [0u8; 1];
            use std::io::Read as _;
            let _ = (&file).read(&mut buf);
            drop(file);
        });
        // Wait for the listening instance to exist.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut connected = None;
        while Instant::now() < deadline {
            if let Some(pipe) = try_connect_client(&name) {
                connected = Some(pipe);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let pipe = connected.expect("server should be connectable");
        drop(pipe);
        server_thread.join().unwrap();
    }

    #[test]
    fn read_timeout_then_message_still_works() {
        let name = unique_pipe_name("timeout-msg");
        let server_name = name.clone();
        let server_thread = std::thread::spawn(move || {
            let mut file = create_server(&server_name);
            std::thread::sleep(Duration::from_millis(120));
            write_frame(
                &mut file,
                &HookMessage::Event {
                    level: pproxy_core::LogLevel::Info,
                    category: pproxy_core::EventCategory::Tcp,
                    message: "hello".into(),
                },
            )
            .unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        let pipe = connect_client(&name, Duration::from_secs(3)).unwrap();
        assert!(matches!(
            pipe.read_message_timeout(Duration::from_millis(40))
                .unwrap(),
            ReadOutcome::Timeout
        ));
        match pipe.read_message_timeout(Duration::from_secs(3)).unwrap() {
            ReadOutcome::Message(HookMessage::Event { message, .. }) => {
                assert_eq!(message, "hello")
            }
            other => panic!("unexpected {other:?}"),
        }
        server_thread.join().unwrap();
    }

    #[test]
    fn multiple_queued_messages_are_framed_correctly() {
        let name = unique_pipe_name("queued");
        let server_name = name.clone();
        let server_thread = std::thread::spawn(move || {
            let mut file = create_server(&server_name);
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
            use std::io::Write as _;
            file.write_all(&batch).unwrap();
            file.flush().unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        let pipe = connect_client(&name, Duration::from_secs(3)).unwrap();
        let mut messages = Vec::new();
        for _ in 0..3 {
            match pipe.read_message_timeout(Duration::from_secs(3)).unwrap() {
                ReadOutcome::Message(HookMessage::Event { message, .. }) => messages.push(message),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(messages, ["m0", "m1", "m2"]);
        server_thread.join().unwrap();
    }

    #[test]
    fn eof_is_reported_when_server_closes() {
        let name = unique_pipe_name("eof");
        let server_name = name.clone();
        let server_thread = std::thread::spawn(move || {
            let _file = create_server(&server_name);
        });
        let pipe = connect_client(&name, Duration::from_secs(3)).unwrap();
        server_thread.join().unwrap();
        assert!(matches!(
            pipe.read_message_timeout(Duration::from_secs(3)).unwrap(),
            ReadOutcome::Eof
        ));
    }
}
