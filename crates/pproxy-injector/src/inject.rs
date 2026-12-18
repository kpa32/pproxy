//! Remote DLL injection and ejection using `CreateRemoteThread` +
//! `LoadLibraryW` / `FreeLibrary`.

use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateRemoteThread, GetExitCodeThread, LPTHREAD_START_ROUTINE, OpenProcess,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE, WaitForSingleObject,
};

use crate::hook_dll::{dll_file_name, wow64_helper_path};
use crate::process::{Arch, arch_of_pid, current_pid, module_base, process_info};
use crate::winutil::{to_wide, win_error};

const INJECT_TIMEOUT: Duration = Duration::from_secs(15);
const EJECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum InjectError {
    #[error("进程不存在: PID {0}")]
    ProcessNotFound(u32),
    #[error("无法打开进程 PID {0} (错误码 {1})，请尝试以管理员身份运行")]
    OpenProcess(u32, u32),
    #[error("拒绝注入当前进程")]
    SelfInject,
    #[error("找不到注入用 DLL: {0}")]
    DllNotFound(String),
    #[error("缺少 32 位注入支持组件: {0}")]
    MissingWow64Helper(String),
    #[error("WOW64 地址探测失败: {0}")]
    Wow64Helper(String),
    #[error("远程内存操作失败: {0}")]
    Remote(String),
    #[error("等待远程线程超时")]
    Timeout,
    #[error("LoadLibraryW 在目标进程中失败 (错误码 {0})")]
    LoadLibraryFailed(u32),
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
}

/// Win32 API addresses valid inside a target process of a given architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteApis {
    pub load_library_w: usize,
    pub free_library_w: usize,
}

/// Result of a successful injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Injection {
    pub pid: u32,
    pub arch: Arch,
    pub dll_name: String,
    /// Remote base address of the loaded DLL (0 if the module snapshot raced).
    pub module_base: usize,
}

static WOW64_APIS: Mutex<Option<RemoteApis>> = Mutex::new(None);

/// Resolve `LoadLibraryW` / `FreeLibraryW` addresses valid inside a process of
/// `arch`.
///
/// For native-architecture targets these are simply the current process's
/// `kernel32.dll` exports (kernel32 is a KnownDLL mapped at the same base in
/// every process of that architecture). For 32-bit WOW64 targets a tiny x86
/// helper reports its own addresses once per boot.
pub fn resolve_remote_apis(arch: Arch) -> Result<RemoteApis, InjectError> {
    resolve_remote_apis_with(arch, None)
}

/// Like [`resolve_remote_apis`], with an optional explicit WOW64 helper path
/// (used by tests and embedders that ship the helper elsewhere).
pub fn resolve_remote_apis_with(
    arch: Arch,
    wow64_helper: Option<&Path>,
) -> Result<RemoteApis, InjectError> {
    if arch == Arch::host() {
        let kernel32 = unsafe { GetModuleHandleW(to_wide("kernel32.dll").as_ptr()) };
        if kernel32.is_null() {
            return Err(InjectError::Remote("无法获取 kernel32.dll 模块句柄".into()));
        }
        let load = unsafe { GetProcAddress(kernel32, c"LoadLibraryW".as_ptr() as *const u8) };
        let free = unsafe { GetProcAddress(kernel32, c"FreeLibrary".as_ptr() as *const u8) };
        let (Some(load), Some(free)) = (load, free) else {
            return Err(InjectError::Remote(format!(
                "无法解析 kernel32.dll 导出函数 (err={})",
                unsafe { GetLastError() }
            )));
        };
        return Ok(RemoteApis {
            load_library_w: load as usize,
            free_library_w: free as usize,
        });
    }

    // Cross-architecture (WOW64): query the 32-bit helper, cached per boot.
    let mut cache = WOW64_APIS.lock().unwrap_or_else(|e| e.into_inner());
    if wow64_helper.is_none()
        && let Some(apis) = *cache
    {
        return Ok(apis);
    }
    let helper = match wow64_helper {
        Some(path) => path.to_path_buf(),
        None => wow64_helper_path()?,
    };
    let apis = run_wow64_helper(&helper)?;
    if wow64_helper.is_none() {
        *cache = Some(apis);
    }
    Ok(apis)
}

/// Run the 32-bit helper executable and parse its reported addresses.
pub fn run_wow64_helper(helper: &Path) -> Result<RemoteApis, InjectError> {
    // The helper is a console-subsystem binary; hide it so spawning it from the
    // GUI app never flashes a console window.
    let output = Command::new(helper)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| InjectError::Wow64Helper(format!("无法启动 {}: {err}", helper.display())))?;
    if !output.status.success() {
        return Err(InjectError::Wow64Helper(format!(
            "辅助程序退出码 {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    parse_apis_output(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| InjectError::Wow64Helper("辅助程序输出无法解析".into()))
}

/// Parse `load_library_w=0x...` / `free_library_w=0x...` lines.
pub fn parse_apis_output(text: &str) -> Option<RemoteApis> {
    let mut load = None;
    let mut free = None;
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let hex = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .unwrap_or(value);
        let Ok(addr) = usize::from_str_radix(hex, 16) else {
            continue;
        };
        if addr == 0 {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "load_library_w" => load = Some(addr),
            "free_library_w" => free = Some(addr),
            _ => {}
        }
    }
    Some(RemoteApis {
        load_library_w: load?,
        free_library_w: free?,
    })
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Inject `dll_path` into the process `pid`. Returns the remote module base.
pub fn inject_dll(pid: u32, dll_path: &Path) -> Result<Injection, InjectError> {
    inject_dll_with_helper(pid, dll_path, None)
}

/// Like [`inject_dll`], with an optional explicit WOW64 helper executable.
pub fn inject_dll_with_helper(
    pid: u32,
    dll_path: &Path,
    wow64_helper: Option<&Path>,
) -> Result<Injection, InjectError> {
    if pid == current_pid() {
        return Err(InjectError::SelfInject);
    }
    let arch = arch_of_pid(pid).ok_or_else(|| {
        let code = unsafe { GetLastError() };
        if code == 5 {
            InjectError::OpenProcess(pid, code)
        } else {
            InjectError::ProcessNotFound(pid)
        }
    })?;
    let canonical = std::fs::canonicalize(dll_path)?;
    if !canonical.is_file() {
        return Err(InjectError::DllNotFound(canonical.display().to_string()));
    }
    let apis = resolve_remote_apis_with(arch, wow64_helper)?;

    let access = PROCESS_CREATE_THREAD
        | PROCESS_VM_OPERATION
        | PROCESS_VM_WRITE
        | PROCESS_VM_READ
        | PROCESS_QUERY_INFORMATION;
    let process = unsafe { OpenProcess(access, 0, pid) };
    if process.is_null() {
        return Err(InjectError::OpenProcess(pid, unsafe { GetLastError() }));
    }
    let process = HandleGuard(process);

    let wide_path = to_wide(&canonical.to_string_lossy());
    let byte_len = wide_path.len() * std::mem::size_of::<u16>();
    let remote_buf = unsafe {
        VirtualAllocEx(
            process.0,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote_buf.is_null() {
        return Err(InjectError::Remote(win_error("VirtualAllocEx", unsafe {
            GetLastError()
        })));
    }

    let result = (|| -> Result<Injection, InjectError> {
        let mut written = 0usize;
        let ok = unsafe {
            WriteProcessMemory(
                process.0,
                remote_buf as *const c_void,
                wide_path.as_ptr() as *const c_void,
                byte_len,
                &mut written,
            )
        };
        if ok == 0 || written != byte_len {
            return Err(InjectError::Remote(win_error(
                "WriteProcessMemory",
                unsafe { GetLastError() },
            )));
        }

        let start: LPTHREAD_START_ROUTINE =
            unsafe { std::mem::transmute(apis.load_library_w as *const c_void) };
        let thread = unsafe {
            CreateRemoteThread(
                process.0,
                std::ptr::null(),
                0,
                start,
                remote_buf,
                0,
                std::ptr::null_mut(),
            )
        };
        if thread.is_null() {
            return Err(InjectError::Remote(win_error(
                "CreateRemoteThread",
                unsafe { GetLastError() },
            )));
        }
        let thread = HandleGuard(thread);

        let wait = unsafe { WaitForSingleObject(thread.0, INJECT_TIMEOUT.as_millis() as u32) };
        if wait == WAIT_TIMEOUT {
            return Err(InjectError::Timeout);
        }
        if wait != WAIT_OBJECT_0 {
            return Err(InjectError::Remote(win_error(
                "WaitForSingleObject",
                unsafe { GetLastError() },
            )));
        }
        let mut exit_code: u32 = 0;
        if unsafe { GetExitCodeThread(thread.0, &mut exit_code) } == 0 {
            return Err(InjectError::Remote(win_error(
                "GetExitCodeThread",
                unsafe { GetLastError() },
            )));
        }
        if exit_code == 0 {
            return Err(InjectError::LoadLibraryFailed(unsafe { GetLastError() }));
        }

        let file_name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| dll_file_name(arch).to_string());
        // Verify the module actually appeared in the target; retry briefly
        // because the loader may still be finishing the mapping.
        let mut base = 0usize;
        let deadline = Instant::now() + Duration::from_millis(800);
        loop {
            if let Some(found) = module_base(pid, &file_name) {
                base = found;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(Injection {
            pid,
            arch,
            dll_name: file_name,
            module_base: base,
        })
    })();

    // Free the remote path buffer once the remote thread has finished (or
    // failed before starting). On timeout the thread may still read it, so we
    // deliberately leak the small buffer instead of risking a crash.
    if !matches!(result, Err(InjectError::Timeout)) {
        unsafe { VirtualFreeEx(process.0, remote_buf, 0, MEM_RELEASE) };
    }
    result
}

/// Eject a previously injected hook DLL by calling `FreeLibrary` in the target
/// process. Returns `Ok(false)` when the module is not loaded.
pub fn eject_dll(pid: u32, arch: Arch, dll_name: &str) -> Result<bool, InjectError> {
    eject_dll_with_helper(pid, arch, dll_name, None)
}

/// Like [`eject_dll`], with an optional explicit WOW64 helper executable.
pub fn eject_dll_with_helper(
    pid: u32,
    arch: Arch,
    dll_name: &str,
    wow64_helper: Option<&Path>,
) -> Result<bool, InjectError> {
    let Some(base) = module_base(pid, dll_name) else {
        return Ok(false);
    };
    let apis = resolve_remote_apis_with(arch, wow64_helper)?;
    let access = PROCESS_CREATE_THREAD
        | PROCESS_VM_OPERATION
        | PROCESS_VM_WRITE
        | PROCESS_VM_READ
        | PROCESS_QUERY_INFORMATION;
    let process = unsafe { OpenProcess(access, 0, pid) };
    if process.is_null() {
        return Err(InjectError::OpenProcess(pid, unsafe { GetLastError() }));
    }
    let process = HandleGuard(process);
    let start: LPTHREAD_START_ROUTINE =
        unsafe { std::mem::transmute(apis.free_library_w as *const c_void) };
    let thread = unsafe {
        CreateRemoteThread(
            process.0,
            std::ptr::null(),
            0,
            start,
            base as *const c_void,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread.is_null() {
        return Err(InjectError::Remote(win_error(
            "CreateRemoteThread(FreeLibrary)",
            unsafe { GetLastError() },
        )));
    }
    let thread = HandleGuard(thread);
    let wait = unsafe { WaitForSingleObject(thread.0, EJECT_TIMEOUT.as_millis() as u32) };
    if wait == WAIT_TIMEOUT {
        return Err(InjectError::Timeout);
    }
    let mut exit_code: u32 = 0;
    if unsafe { GetExitCodeThread(thread.0, &mut exit_code) } == 0 {
        return Err(InjectError::Remote(win_error(
            "GetExitCodeThread",
            unsafe { GetLastError() },
        )));
    }
    if exit_code == 0 {
        return Err(InjectError::Remote(
            "FreeLibrary 在目标进程中返回 FALSE".into(),
        ));
    }
    // Give the loader a short moment to unmap the module.
    let deadline = Instant::now() + Duration::from_millis(500);
    while module_base(pid, dll_name).is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(module_base(pid, dll_name).is_none())
}

/// Sanity helper used by tests and logging: current process name.
pub fn describe_process(pid: u32) -> String {
    process_info(pid)
        .map(|p| p.name)
        .unwrap_or_else(|| format!("pid-{pid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_helper_output_variants() {
        let text = "noise\nload_library_w=0x7ffb12345678\nfree_library_w=7FFB12345690\n";
        let apis = parse_apis_output(text).unwrap();
        assert_eq!(apis.load_library_w, 0x7ffb12345678);
        assert_eq!(apis.free_library_w, 0x7ffb12345690);

        assert!(parse_apis_output("load_library_w=0x1234").is_none());
        assert!(parse_apis_output("load_library_w=0x0\nfree_library_w=0x1").is_none());
        assert!(parse_apis_output("load_library_w=zzz\nfree_library_w=0x1").is_none());
        assert!(parse_apis_output("").is_none());
    }

    #[test]
    fn resolves_native_apis() {
        let apis = resolve_remote_apis(Arch::host()).unwrap();
        assert_ne!(apis.load_library_w, 0);
        assert_ne!(apis.free_library_w, 0);
        assert_ne!(apis.load_library_w, apis.free_library_w);
    }

    #[test]
    fn self_injection_is_rejected() {
        let err = inject_dll(current_pid(), Path::new("whatever.dll")).unwrap_err();
        assert!(matches!(err, InjectError::SelfInject));
    }

    #[test]
    fn missing_dll_is_reported() {
        let err = inject_dll(current_pid() + 4_000_000, Path::new("nope.dll")).unwrap_err();
        assert!(matches!(
            err,
            InjectError::ProcessNotFound(_) | InjectError::OpenProcess(_, _)
        ));
    }

    #[test]
    fn describe_current_process_returns_exe_name() {
        let name = describe_process(current_pid());
        assert!(name.ends_with(".exe"), "unexpected name: {name}");
    }
}
