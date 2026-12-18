//! PProxy injected hook DLL.
//!
//! Lifecycle:
//! 1. `DllMain(PROCESS_ATTACH)` stores the module handle and spawns a worker
//!    thread (nothing else happens under the loader lock).
//! 2. The worker connects to the per-process named pipe, sends `Hello`, waits
//!    for `Init` with the resolved proxy configuration, then installs the
//!    WinSock / DNS hooks through MinHook.
//! 3. A message loop applies `Update` messages live and handles `Shutdown`
//!    by uninstalling hooks, closing UDP sessions and calling
//!    `FreeLibraryAndExitThread` so the DLL unloads itself cleanly.
//!
//! If the injector is gone or the configuration never arrives, the DLL fails
//! open: it installs no hooks and the target process keeps working normally.

mod api;
mod dns;
mod state;
mod sys;
mod tcp;
mod udp;

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::BufReader;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pproxy_core::ipc::{
    EventCategory, HookMessage, InjectorMessage, LogLevel, command_pipe_name, event_pipe_name,
    read_frame,
};
use windows_sys::Win32::Foundation::{CloseHandle, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, FreeLibraryAndExitThread,
};
use windows_sys::Win32::System::Threading::{CreateThread, GetCurrentProcessId};

const DLL_PROCESS_ATTACH: u32 = 1;

static MODULE_HANDLE: AtomicUsize = AtomicUsize::new(0);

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
/// loader lock other than storing the handle and spawning a worker thread.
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
        MODULE_HANDLE.store(hmodule as usize, Ordering::SeqCst);
        // Only CreateThread is allowed here; everything else runs on the new
        // thread outside the loader lock.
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

fn run_worker() {
    let hmodule = MODULE_HANDLE.load(Ordering::SeqCst) as HMODULE;
    let hook_state = state::init_state();
    let pid = unsafe { GetCurrentProcessId() };

    // 1. Connect to the injector's two per-process pipes. Commands are read
    //    from one handle and events are written to another: a synchronous
    //    Windows pipe handle serializes concurrent I/O on the same file
    //    object, so sharing one handle would stall event writes while the
    //    worker thread blocks waiting for the next command.
    let cmd_name = command_pipe_name(pid);
    let evt_name = event_pipe_name(pid);
    let open_with_retry = |name: &str, read: bool, write: bool| -> Option<std::fs::File> {
        for _ in 0..200 {
            let mut options = OpenOptions::new();
            options.read(read).write(write);
            match options.open(name) {
                Ok(opened) => return Some(opened),
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        None
    };
    let Some(cmd_file) = open_with_retry(&cmd_name, true, false) else {
        return; // injector vanished: fail open, no hooks
    };
    let Some(evt_writer) = open_with_retry(&evt_name, false, true) else {
        return;
    };
    hook_state.set_log_writer(evt_writer);

    // 2. Wait for the initial configuration.
    let mut reader = BufReader::new(cmd_file);
    let config = match read_frame::<_, InjectorMessage>(&mut reader) {
        Ok(Some(InjectorMessage::Init { config })) => config,
        _ => {
            hook_state.clear_log_writer();
            return;
        }
    };
    hook_state.set_config(config);

    // 3. Install hooks (paused creation + single enable).
    if let Err(err) = api::install_hooks() {
        state::log_event(
            LogLevel::Error,
            EventCategory::System,
            format!("Hook 安装失败: {err}"),
        );
        hook_state.begin_stop();
        hook_state.clear_log_writer();
        return;
    }
    // 4. Only announce readiness after every hook is active, so the injector
    //    (and tests) can never race a request against a partially installed
    //    hook set.
    let hello = HookMessage::Hello {
        pid,
        arch: arch_label().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };
    if !hook_state.send_message(&hello) {
        hook_state.begin_stop();
        udp::shutdown_all();
        api::uninstall_hooks();
        hook_state.clear_log_writer();
        return;
    }
    let config = hook_state
        .config()
        .map(|c| format!("{} ({})", c.proxy_label, c.protocol.label()))
        .unwrap_or_default();
    state::log_event(
        LogLevel::Info,
        EventCategory::Lifecycle,
        format!("Hook 已安装 → {config}"),
    );

    // 4. Message loop: config updates and shutdown.
    loop {
        match read_frame::<_, InjectorMessage>(&mut reader) {
            Ok(Some(InjectorMessage::Update { config })) => {
                hook_state.set_config(config);
                state::log_event(LogLevel::Info, EventCategory::System, "配置已热更新");
            }
            Ok(Some(InjectorMessage::Init { config })) => {
                hook_state.set_config(config);
            }
            Ok(Some(InjectorMessage::Shutdown)) | Ok(None) => break,
            Err(_) => break,
        }
    }

    // 5. Ordered shutdown: stop intercepting, release sessions, remove hooks,
    //    then unload this DLL and exit the thread.
    hook_state.begin_stop();
    udp::shutdown_all();
    api::uninstall_hooks();
    hook_state.clear_log_writer();
    if !hmodule.is_null() {
        unsafe {
            FreeLibraryAndExitThread(hmodule, 0);
        }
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
            },
        )
        .unwrap();
        let mut cursor = std::io::Cursor::new(buffer);
        let msg: HookMessage = read_frame(&mut cursor).unwrap().unwrap();
        assert!(matches!(msg, HookMessage::Hello { pid: 1, .. }));
    }
}
