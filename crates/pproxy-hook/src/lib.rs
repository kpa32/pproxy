//! PProxy injected hook DLL.
//!
//! Lifecycle (inject once, stay resident):
//! 1. `DllMain(PROCESS_ATTACH)` disables thread notifications and spawns a
//!    worker thread (nothing else happens under the loader lock).
//! 2. The worker installs the WinSock / DNS hooks once (all detours pass
//!    through while proxying is disabled), starts the event pipe writer
//!    thread and then serves the per-process command pipe forever.
//! 3. PProxy connects to `\\.\pipe\pproxy-<pid>-cmd` / `-evt` whenever it is
//!    running. `Init` / `Update` enable proxying with a configuration,
//!    `Disable` pauses proxying while the DLL stays loaded. If PProxy exits
//!    or crashes, the hook keeps its current state and waits for the next
//!    connection; the target process never needs to be injected again.

mod api;
mod dns;
mod state;
mod sys;
mod tcp;
mod udp;

use std::ffi::c_void;
use std::fs::File;
use std::io::BufReader;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use pproxy_core::ipc::{
    EventCategory, HookMessage, InjectorMessage, LogLevel, command_pipe_name, event_pipe_name,
    read_frame, write_frame,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{CreateThread, GetCurrentProcessId};

const DLL_PROCESS_ATTACH: u32 = 1;
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const EVENT_QUEUE_CAPACITY: usize = 512;

fn arch_label() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "unknown"
    }
}

/// DLL entry point invoked by the Windows loader.
///
/// # Safety
///
/// Must only be called by the loader with a valid module handle and a
/// documented `fdwReason` value. The function performs no work under the
/// loader lock other than disabling thread notifications and spawning the
/// worker thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    hmodule: HMODULE,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            DisableThreadLibraryCalls(hmodule);
        }
        // The DLL is intentionally never unloaded by PProxy: it stays resident
        // for the target's lifetime so PProxy can reconnect at any time.
        let thread = unsafe {
            CreateThread(
                std::ptr::null(),
                0,
                Some(worker_thread),
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            )
        };
        if !thread.is_null() {
            unsafe {
                CloseHandle(thread);
            }
        }
    }
    1 // TRUE for both attach and detach
}

unsafe extern "system" fn worker_thread(_param: *mut c_void) -> u32 {
    run_worker();
    0
}

fn create_pipe_server(name: &str) -> Option<HANDLE> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, // one PProxy client per hook process
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            std::ptr::null(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        None
    } else {
        Some(handle)
    }
}

unsafe fn wait_for_client(handle: HANDLE) -> bool {
    let ok = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
    if ok != 0 {
        return true;
    }
    let err = unsafe { GetLastError() };
    err == ERROR_PIPE_CONNECTED
}

unsafe fn client_alive(handle: HANDLE) -> bool {
    let mut available = 0u32;
    let ok = unsafe {
        PeekNamedPipe(
            handle,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return true;
    }
    let err = unsafe { GetLastError() };
    !(err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA)
}

fn run_worker() {
    let hook_state = state::init_state();
    let pid = unsafe { GetCurrentProcessId() };

    let (tx, rx) = mpsc::sync_channel::<HookMessage>(EVENT_QUEUE_CAPACITY);
    if !hook_state.init_event_sender(tx) {
        return;
    }
    if thread::Builder::new()
        .name("pproxy-ipc-evt".into())
        .spawn(move || run_event_server(pid, rx))
        .is_err()
    {
        return;
    }

    // Install all detours once. While proxying is disabled every detour is a
    // transparent passthrough, so installing before the first PProxy
    // connection is harmless and avoids a race on the first enabled request.
    match api::install_hooks() {
        Ok(()) => {
            hook_state.mark_hooks_ready();
            state::log_event(
                LogLevel::Info,
                EventCategory::Lifecycle,
                state::tr(
                    "Hook 已安装（常驻，等待 PProxy 连接）",
                    "Hook installed (resident, waiting for PProxy)",
                ),
            );
        }
        Err(err) => {
            state::log_event(
                LogLevel::Error,
                EventCategory::System,
                state::tr_format(
                    || format!("Hook 安装失败: {err}"),
                    || format!("Hook installation failed: {err}"),
                ),
            );
        }
    }

    // Serve commands forever; the DLL never unloads itself.
    run_command_server(pid);
}

fn run_command_server(pid: u32) {
    let name = command_pipe_name(pid);
    let hook_state = state::init_state();
    loop {
        let Some(handle) = create_pipe_server(&name) else {
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        if !unsafe { wait_for_client(handle) } {
            unsafe { CloseHandle(handle) };
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        // Wrap the server handle in `File`; dropping it closes the handle and
        // the loop immediately recreates the listening instance for the next
        // PProxy instance.
        let file = unsafe { File::from_raw_handle(handle as RawHandle) };
        let mut reader = BufReader::new(file);
        loop {
            match read_frame::<_, InjectorMessage>(&mut reader) {
                Ok(Some(InjectorMessage::Init { config }))
                | Ok(Some(InjectorMessage::Update { config })) => {
                    let label = config.proxy_label.clone();
                    if hook_state.enable(config) {
                        state::send_message(HookMessage::State {
                            enabled: true,
                            proxy_label: label.clone(),
                        });
                        state::log_event(
                            LogLevel::Info,
                            EventCategory::System,
                            state::tr_format(
                                || format!("代理已启用 → {label}"),
                                || format!("Proxy enabled → {label}"),
                            ),
                        );
                    } else {
                        state::send_message(HookMessage::State {
                            enabled: false,
                            proxy_label: String::new(),
                        });
                        state::log_event(
                            LogLevel::Warn,
                            EventCategory::System,
                            state::tr(
                                "Hook 未就绪，无法启用代理",
                                "Hook not ready; cannot enable proxy",
                            ),
                        );
                    }
                }
                Ok(Some(InjectorMessage::Disable)) => {
                    hook_state.disable();
                    udp::shutdown_all();
                    state::send_message(HookMessage::State {
                        enabled: false,
                        proxy_label: String::new(),
                    });
                    state::log_event(
                        LogLevel::Info,
                        EventCategory::System,
                        state::tr(
                            "已暂停代理（恢复直连，Hook 保持常驻）",
                            "Proxy paused (direct connection restored; hook stays resident)",
                        ),
                    );
                }
                Ok(None) => break, // PProxy disconnected; wait for reconnection
                Err(err) => {
                    state::log_event(
                        LogLevel::Warn,
                        EventCategory::System,
                        state::tr_format(
                            || format!("IPC 命令读取错误: {err}"),
                            || format!("IPC command read error: {err}"),
                        ),
                    );
                    break;
                }
            }
        }
    }
}

fn run_event_server(pid: u32, rx: Receiver<HookMessage>) {
    let name = event_pipe_name(pid);
    loop {
        let Some(handle) = create_pipe_server(&name) else {
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        if !unsafe { wait_for_client(handle) } {
            unsafe { CloseHandle(handle) };
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        let mut file = unsafe { File::from_raw_handle(handle as RawHandle) };
        // Discard log events accumulated while PProxy was disconnected.
        while rx.try_recv().is_ok() {}

        let (enabled, proxy_label) = match state::current_config() {
            Some(cfg) => (true, cfg.proxy_label),
            None => (false, String::new()),
        };
        let hello = HookMessage::Hello {
            pid,
            arch: arch_label().to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            enabled,
            proxy_label,
        };
        if write_frame(&mut file, &hello).is_err() {
            continue;
        }
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(msg) => {
                    if write_frame(&mut file, &msg).is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if !unsafe { client_alive(handle) } {
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        // Dropping `file` closes the connection; recreate the server so a
        // restarted PProxy can connect again.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_core::write_frame;

    #[test]
    fn arch_label_is_known() {
        assert!(matches!(arch_label(), "x64" | "x86"));
    }

    #[test]
    fn hook_message_wire_roundtrip() {
        let mut buffer: Vec<u8> = Vec::new();
        write_frame(
            &mut buffer,
            &HookMessage::Hello {
                pid: 1,
                arch: arch_label().into(),
                version: "0.1.0".into(),
                enabled: false,
                proxy_label: String::new(),
            },
        )
        .unwrap();
        let mut cursor = std::io::Cursor::new(buffer);
        let msg: HookMessage = read_frame(&mut cursor).unwrap().unwrap();
        assert!(matches!(msg, HookMessage::Hello { pid: 1, .. }));
    }

    #[test]
    fn pipe_server_accepts_client_and_recreates_after_disconnect() {
        let name = format!(
            r"\\.\pipe\pproxy-hook-test-{}-{}",
            std::process::id(),
            pproxy_core::now_unix_ms()
        );
        let server = create_pipe_server(&name).expect("create pipe server");
        let server_addr = server as usize;
        let thread_name = name.clone();
        let acceptor = thread::spawn(move || {
            let server = server_addr as HANDLE;
            assert!(unsafe { wait_for_client(server) });
            let mut file = unsafe { File::from_raw_handle(server as RawHandle) };
            write_frame(
                &mut file,
                &HookMessage::Hello {
                    pid: 9,
                    arch: "x64".into(),
                    version: "1".into(),
                    enabled: true,
                    proxy_label: "127.0.0.1:7890".into(),
                },
            )
            .unwrap();
            // Wait for client disconnect, then close the server handle.
            let mut byte = [0u8; 1];
            use std::io::Read as _;
            let _ = file.read(&mut byte);
        });
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&thread_name)
            .expect("open pipe client");
        let mut reader = BufReader::new(client);
        let hello: HookMessage = read_frame(&mut reader).unwrap().unwrap();
        assert!(matches!(hello, HookMessage::Hello { enabled: true, .. }));
        drop(reader);
        acceptor.join().unwrap();
    }
}
