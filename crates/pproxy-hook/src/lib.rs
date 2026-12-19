//! PProxy injected hook DLL.
//!
//! Lifecycle:
//! 1. `DllMain(PROCESS_ATTACH)` disables thread notifications and spawns a
//!    worker thread (nothing else happens under the loader lock).
//! 2. The worker starts the event pipe writer thread, installs the WinSock /
//!    DNS detours once (all detours pass through while proxying is disabled),
//!    and then serves the per-process command pipe.
//! 3. PProxy connects to `\\.\pipe\pproxy-<pid>-cmd` / `-evt`. `Init` / `Update`
//!    enable proxying, `Disable` pauses proxying while the DLL stays loaded,
//!    and `Unload` safely restores all original APIs, stops internal threads
//!    and unloads the DLL so it can be injected again later.

mod api;
mod connection;
mod dns;
mod state;
mod sys;
mod tcp;
mod udp;

use std::ffi::c_void;
use std::fs::File;
use std::io::BufReader;
use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pproxy_core::ipc::{
    EventCategory, HookMessage, InjectorMessage, LogLevel, command_pipe_name, event_pipe_name,
    read_frame, write_frame,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_INVALID_PARAMETER, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, GetThreadContext};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, FreeLibraryAndExitThread,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread, SuspendThread,
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME, THREAD_TERMINATE,
};

const DLL_PROCESS_ATTACH: u32 = 1;
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const EVENT_QUEUE_CAPACITY: usize = 512;
const UNLOAD_DRAIN_TIMEOUT: Duration = Duration::from_secs(8);
const UNLOAD_DETOUR_TIMEOUT: Duration = Duration::from_secs(2);
const UNLOAD_THREAD_VERIFY_TIMEOUT: Duration = Duration::from_secs(2);

static MODULE_HANDLE: AtomicIsize = AtomicIsize::new(0);
static EVENT_THREAD_STOP: AtomicBool = AtomicBool::new(false);
static EVENT_THREAD_CANCEL: AtomicIsize = AtomicIsize::new(0);
static EVENT_THREAD_ID: AtomicU32 = AtomicU32::new(0);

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
        MODULE_HANDLE.store(hmodule as usize as isize, Ordering::SeqCst);
        unsafe {
            DisableThreadLibraryCalls(hmodule);
        }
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
    let Some(event_thread) = start_event_server(event_pipe_name(pid), pid, rx) else {
        return;
    };
    let mut event_thread = Some(event_thread);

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

    run_command_server(pid, &mut event_thread);
}

fn run_command_server(pid: u32, event_thread: &mut Option<JoinHandle<()>>) {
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
                    connection::close_all();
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
                Ok(Some(InjectorMessage::Unload)) => {
                    if prepare_unload(event_thread).is_ok() {
                        let hmodule = MODULE_HANDLE.load(Ordering::SeqCst) as usize as HMODULE;
                        // Close the command pipe before unmapping the DLL.
                        drop(reader);
                        unsafe { FreeLibraryAndExitThread(hmodule, 0) };
                    }
                    // Unload aborted: state and hooks were restored; keep
                    // serving commands on this connection.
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

fn start_event_server(name: String, pid: u32, rx: Receiver<HookMessage>) -> Option<JoinHandle<()>> {
    EVENT_THREAD_STOP.store(false, Ordering::SeqCst);
    EVENT_THREAD_ID.store(0, Ordering::SeqCst);
    EVENT_THREAD_CANCEL.store(0, Ordering::SeqCst);
    thread::Builder::new()
        .name("pproxy-ipc-evt".into())
        .spawn(move || {
            let tid = unsafe { GetCurrentThreadId() };
            let cancel = unsafe { OpenThread(THREAD_TERMINATE, 0, tid) };
            EVENT_THREAD_ID.store(tid, Ordering::SeqCst);
            EVENT_THREAD_CANCEL.store(cancel as usize as isize, Ordering::SeqCst);
            run_event_server_named(&name, pid, rx);
        })
        .ok()
}

fn stop_event_thread(event_thread: &mut Option<JoinHandle<()>>) {
    EVENT_THREAD_STOP.store(true, Ordering::SeqCst);
    for _ in 0..100 {
        if EVENT_THREAD_ID.load(Ordering::SeqCst) != 0 {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let cancel = EVENT_THREAD_CANCEL.swap(0, Ordering::SeqCst);
    if cancel != 0 {
        unsafe {
            CancelSynchronousIo(cancel as usize as HANDLE);
        }
    }
    if let Some(handle) = event_thread.take() {
        let _ = handle.join();
    }
    if cancel != 0 {
        unsafe {
            CloseHandle(cancel as usize as HANDLE);
        }
    }
    EVENT_THREAD_ID.store(0, Ordering::SeqCst);
}

fn event_stop_requested() -> bool {
    EVENT_THREAD_STOP.load(Ordering::SeqCst)
}

fn run_event_server_named(name: &str, pid: u32, rx: Receiver<HookMessage>) {
    while !event_stop_requested() {
        let Some(handle) = create_pipe_server(name) else {
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        if !unsafe { wait_for_client(handle) } {
            unsafe { CloseHandle(handle) };
            if event_stop_requested() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        if event_stop_requested() {
            unsafe { CloseHandle(handle) };
            break;
        }
        let mut file = unsafe { File::from_raw_handle(handle as RawHandle) };
        // Discard log events accumulated while PProxy was disconnected.
        while rx.try_recv().is_ok() {}
        if event_stop_requested() {
            break;
        }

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
            if event_stop_requested() {
                break;
            }
            continue;
        }
        // Re-announce active connections so a reattached PProxy sees them.
        connection::replay_active();
        loop {
            if event_stop_requested() {
                break;
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(msg) => {
                    if write_frame(&mut file, &msg).is_err() {
                        break;
                    }
                    if event_stop_requested() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    connection::flush_if_due();
                    if event_stop_requested() || !unsafe { client_alive(handle) } {
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        if event_stop_requested() {
            break;
        }
        // Dropping `file` closes the connection; recreate the server so a
        // restarted PProxy can connect again.
    }
}

/// Abort an in-progress unload: restore the previous enabled state and tell
/// PProxy why the hook stayed resident.
fn abort_unload(was_enabled: bool, message: String) -> Result<(), String> {
    state::init_state().resume_after_failed_unload(was_enabled);
    let (enabled, proxy_label) = match state::current_config() {
        Some(cfg) => (true, cfg.proxy_label),
        None => (false, String::new()),
    };
    state::send_message(HookMessage::State {
        enabled,
        proxy_label,
    });
    state::log_event(
        LogLevel::Warn,
        EventCategory::System,
        state::tr_format(
            || format!("卸载 Hook 已中止: {message}"),
            || format!("Hook unload aborted: {message}"),
        ),
    );
    Err(message)
}

/// Safely prepare the DLL for unmapping. On success no other thread executes
/// hook DLL code, all original WinSock/DNS prologues are restored, internal
/// threads are stopped and the module's owned heap allocations are released.
/// On failure everything is restored so the hook can keep serving.
fn prepare_unload(event_thread: &mut Option<JoinHandle<()>>) -> Result<(), String> {
    let hook_state = state::init_state();
    let was_enabled = hook_state.pause_for_unload();
    udp::shutdown_all();

    // 1. Wait for in-flight detours (including any active proxy handshake) and
    //    for the application to release every fake ADDRINFO list. Once
    //    UNLOADING is set no new fake DNS results can be created.
    let deadline = Instant::now() + UNLOAD_DRAIN_TIMEOUT;
    loop {
        let detours = state::active_detours();
        let dns_allocs = dns::outstanding_allocations();
        if detours == 0 && dns_allocs == 0 {
            break;
        }
        if Instant::now() >= deadline {
            let reason = if detours != 0 {
                state::tr(
                    "仍有网络调用正在 Hook 中执行",
                    "network calls are still executing inside the hook",
                )
                .to_string()
            } else {
                state::tr(
                    "应用仍持有未释放的 DNS 解析结果",
                    "the application still owns unresolved DNS results",
                )
                .to_string()
            };
            return abort_unload(was_enabled, reason);
        }
        thread::sleep(Duration::from_millis(10));
    }

    // 2. Restore all original API prologues (MinHook freezes threads while
    //    patching and relocates instruction pointers inside overwritten code).
    if let Err(err) = api::disable_hooks() {
        return abort_unload(was_enabled, err);
    }

    // 3. Drain detours that slipped in between the first check and disabling.
    let deadline = Instant::now() + UNLOAD_DETOUR_TIMEOUT;
    while state::active_detours() != 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if state::active_detours() != 0 {
        let _ = api::enable_hooks();
        return abort_unload(
            was_enabled,
            state::tr(
                "等待在途 Hook 调用结束超时",
                "timed out waiting for in-flight hook calls",
            )
            .to_string(),
        );
    }

    // 4. Verify no target-process thread has its instruction pointer inside
    //    the hook DLL image (closes the entry-prologue race). Retry briefly:
    //    with hooks disabled any such thread finishes the passthrough detour
    //    and leaves the DLL.
    let Some(range) = module_image_range() else {
        let _ = api::enable_hooks();
        return abort_unload(was_enabled, "无法定位 Hook 模块范围".to_string());
    };
    let my_tid = unsafe { GetCurrentThreadId() };
    let excluded_tid = EVENT_THREAD_ID.load(Ordering::SeqCst);
    let deadline = Instant::now() + UNLOAD_THREAD_VERIFY_TIMEOUT;
    loop {
        match verify_other_threads_outside_dll(excluded_tid, my_tid, range) {
            Ok(ThreadCheck::Clean) => break,
            Ok(ThreadCheck::Dirty { tid, ip }) => {
                if Instant::now() >= deadline {
                    let _ = api::enable_hooks();
                    return abort_unload(
                        was_enabled,
                        match ip {
                            Some(ip) => state::tr_format(
                                || format!("仍有线程停留在 Hook 代码中 (tid={tid}, ip={ip:#x})"),
                                || {
                                    format!(
                                        "a thread is still executing inside the hook DLL (tid={tid}, ip={ip:#x})"
                                    )
                                },
                            ),
                            None => state::tr_format(
                                || format!("无法确认线程 {tid} 的执行位置"),
                                || format!("could not verify instruction pointer of thread {tid}"),
                            ),
                        },
                    );
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                let _ = api::enable_hooks();
                return abort_unload(was_enabled, err);
            }
        }
    }

    // 5. Stop the internal event thread and join it; with hooks disabled no
    //    target thread can enter the DLL anymore.
    stop_event_thread(event_thread);

    // 6. Free MinHook state, hook-owned heap allocations, then unmap.
    api::uninitialize_hooks();
    dns::cleanup_maps();
    state::cleanup_before_unload();
    Ok(())
}

enum ThreadCheck {
    Clean,
    Dirty { tid: u32, ip: Option<usize> },
}

/// `GetThreadContext` requires a 16-byte aligned CONTEXT on x64.
#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

fn module_image_range() -> Option<(usize, usize)> {
    let base = MODULE_HANDLE.load(Ordering::SeqCst) as usize;
    if base == 0 {
        return None;
    }
    unsafe {
        let dos = base as *const u8;
        if *(dos as *const u16) != 0x5A4D {
            return None;
        }
        let e_lfanew = *(dos.add(0x3C) as *const u32) as usize;
        let nt = dos.add(e_lfanew);
        if *(nt as *const u32) != 0x0000_4550 {
            return None;
        }
        // Signature (4) + FileHeader (20) + OptionalHeader.SizeOfImage (56).
        let size = *(nt.add(0x50) as *const u32) as usize;
        (size != 0).then_some((base, base.saturating_add(size)))
    }
}

#[cfg(target_arch = "x86_64")]
fn context_control_flags() -> u32 {
    windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64
}

#[cfg(target_arch = "x86_64")]
fn context_ip(ctx: &CONTEXT) -> usize {
    ctx.Rip as usize
}

#[cfg(target_arch = "x86")]
fn context_control_flags() -> u32 {
    windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_X86
}

#[cfg(target_arch = "x86")]
fn context_ip(ctx: &CONTEXT) -> usize {
    ctx.Eip as usize
}

/// Suspend every thread of this process except the caller and the event thread
/// and check that none of them has an instruction pointer inside the hook DLL.
/// All suspended threads are resumed before returning.
fn verify_other_threads_outside_dll(
    excluded_tid: u32,
    my_tid: u32,
    dll_range: (usize, usize),
) -> Result<ThreadCheck, String> {
    // Fixed stack storage: while target threads are suspended we must not
    // allocate on the process heap (a suspended thread may own the heap lock).
    const MAX_THREADS: usize = 1024;
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return Err(state::tr(
            "无法枚举目标进程线程",
            "failed to enumerate target process threads",
        )
        .to_string());
    }
    let pid = unsafe { GetCurrentProcessId() };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut suspended: [HANDLE; MAX_THREADS] = [std::ptr::null_mut(); MAX_THREADS];
    let mut suspended_count = 0usize;
    let mut dirty: Option<(u32, Option<usize>)> = None;
    // (thread id, win32 error); formatted after threads are resumed.
    let mut error: Option<(u32, u32)> = None;

    let mut ok = unsafe { Thread32First(snapshot, &mut entry) };
    while ok != 0 {
        let tid = entry.th32ThreadID;
        if entry.th32OwnerProcessID == pid && tid != my_tid && tid != excluded_tid {
            let thread = unsafe {
                OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                    0,
                    tid,
                )
            };
            if thread.is_null() {
                let code = unsafe { GetLastError() };
                // ERROR_INVALID_PARAMETER: the thread exited between snapshot
                // and OpenThread; it cannot be inside the DLL anymore.
                if code != ERROR_INVALID_PARAMETER {
                    error = Some((tid, code));
                    break;
                }
            } else if suspended_count >= MAX_THREADS {
                unsafe { CloseHandle(thread) };
                error = Some((tid, 0));
                break;
            } else {
                let prev = unsafe { SuspendThread(thread) };
                if prev == u32::MAX {
                    unsafe { CloseHandle(thread) };
                    if dirty.is_none() {
                        dirty = Some((tid, None));
                    }
                } else {
                    suspended[suspended_count] = thread;
                    suspended_count += 1;
                    let mut ctx = AlignedContext(CONTEXT::default());
                    ctx.0.ContextFlags = context_control_flags();
                    if unsafe { GetThreadContext(thread, &mut ctx.0) } != 0 {
                        let ip = context_ip(&ctx.0);
                        if ip >= dll_range.0 && ip < dll_range.1 && dirty.is_none() {
                            dirty = Some((tid, Some(ip)));
                        }
                    } else if dirty.is_none() {
                        dirty = Some((tid, None));
                    }
                }
            }
        }
        ok = unsafe { Thread32Next(snapshot, &mut entry) };
    }
    unsafe { CloseHandle(snapshot) };
    for thread in &suspended[..suspended_count] {
        unsafe {
            ResumeThread(*thread);
            CloseHandle(*thread);
        }
    }
    if let Some((tid, code)) = error {
        return Err(if code == 0 {
            state::tr_format(
                || format!("目标进程线程过多（超过 {MAX_THREADS}）"),
                || format!("too many threads in target process (>{MAX_THREADS})"),
            )
        } else {
            state::tr_format(
                || format!("无法检查线程 {tid}（错误码 {code}）"),
                || format!("failed to inspect thread {tid} (error {code})"),
            )
        });
    }
    Ok(match dirty {
        Some((tid, ip)) => ThreadCheck::Dirty { tid, ip },
        None => ThreadCheck::Clean,
    })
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

    #[test]
    fn stopping_event_thread_cancels_blocked_pipe_connect() {
        let name = format!(
            r"\\.\pipe\pproxy-hook-stop-test-{}-{}",
            std::process::id(),
            pproxy_core::now_unix_ms()
        );
        let (_tx, rx) = mpsc::sync_channel::<HookMessage>(8);
        let mut handle = start_event_server(name, 999_999, rx);
        assert!(handle.is_some());
        // Let the event thread create the pipe server and block in ConnectNamedPipe.
        thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        stop_event_thread(&mut handle);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "event thread did not stop promptly"
        );
        assert!(handle.is_none());
    }
}
