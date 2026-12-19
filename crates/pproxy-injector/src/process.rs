//! Process enumeration and inspection via Toolhelp32 snapshots.

use std::collections::HashMap;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W,
    Process32FirstW, Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_I386};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, IsWow64Process2, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW, WaitForSingleObject,
};

use crate::winutil::from_wide_slice;

/// Bitness of a target process. The hook DLL must match this architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arch {
    X64,
    X86,
}

impl Arch {
    pub fn label(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
        }
    }

    /// Architecture of the running injector binary.
    pub fn host() -> Self {
        if cfg!(target_arch = "x86_64") {
            Self::X64
        } else {
            Self::X86
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Executable file name, e.g. `notepad.exe`.
    pub name: String,
    /// Full executable path when it could be queried.
    pub path: Option<String>,
    pub arch: Arch,
}

impl ProcessInfo {
    pub fn name_lower(&self) -> String {
        self.name.to_ascii_lowercase()
    }
}

/// Owned Win32 handle that closes on drop.
pub(crate) struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Reusable process snapshot cache. A process's image path and architecture
/// never change while its PID is alive, so periodic scans only inspect PIDs
/// that are new since the previous call (avoiding hundreds of `OpenProcess` +
/// image queries every second).
pub struct ProcessCache {
    entries: HashMap<u32, ProcessInfo>,
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Enumerate running processes, reusing cached path/arch for unchanged
    /// PIDs. Never fails: an inaccessible snapshot simply yields an empty list.
    pub fn refresh(&mut self) -> Vec<ProcessInfo> {
        let mut result = Vec::new();
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            self.entries.clear();
            return result;
        }
        let snapshot = OwnedHandle(snapshot);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut next_entries = HashMap::new();
        let mut ok = unsafe { Process32FirstW(snapshot.0, &mut entry) };
        while ok != 0 {
            let pid = entry.th32ProcessID;
            if pid != 0 && pid != 4 {
                let name = from_wide_slice(&entry.szExeFile);
                if !name.is_empty() {
                    let info = match self.entries.remove(&pid) {
                        Some(previous) if previous.name.eq_ignore_ascii_case(&name) => previous,
                        _ => {
                            let (path, arch) = inspect_process(pid);
                            ProcessInfo {
                                pid,
                                name,
                                path,
                                arch: arch.unwrap_or_else(Arch::host),
                            }
                        }
                    };
                    next_entries.insert(pid, info.clone());
                    result.push(info);
                }
            }
            ok = unsafe { Process32NextW(snapshot.0, &mut entry) };
        }
        self.entries = next_entries;
        result.sort_by_cached_key(|p| (p.name.to_ascii_lowercase(), p.pid));
        result
    }
}

/// Enumerate running processes. Never fails: an inaccessible snapshot simply
/// yields an empty list.
pub fn list_processes() -> Vec<ProcessInfo> {
    ProcessCache::new().refresh()
}

/// Query the executable path and architecture of a process.
pub fn inspect_process(pid: u32) -> (Option<String>, Option<Arch>) {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return (None, None);
    }
    let handle = OwnedHandle(handle);
    let path = query_image_path(handle.0);
    let arch = query_arch(handle.0);
    (path, arch)
}

/// Get information about a single process. `None` if it does not exist or
/// cannot be queried at all.
pub fn process_info(pid: u32) -> Option<ProcessInfo> {
    if pid == 0 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let (path, arch) = if handle.is_null() {
        (None, arch_of_pid(pid))
    } else {
        let handle = OwnedHandle(handle);
        (query_image_path(handle.0), query_arch(handle.0))
    };
    let path = path?;
    let name = PathBuf::from(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .or_else(|| name_from_snapshot(pid))
        .unwrap_or_else(|| format!("pid-{pid}.exe"));
    Some(ProcessInfo {
        pid,
        name,
        path: Some(path),
        arch: arch.unwrap_or_else(Arch::host),
    })
}

/// Name of the executable from the process snapshot (works even when the
/// image path is not readable).
pub fn name_from_snapshot(pid: u32) -> Option<String> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return None;
    }
    let snapshot = OwnedHandle(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ok = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while ok != 0 {
        if entry.th32ProcessID == pid {
            let name = from_wide_slice(&entry.szExeFile);
            return (!name.is_empty()).then_some(name);
        }
        ok = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    None
}

/// Architecture of a process by PID.
pub fn arch_of_pid(pid: u32) -> Option<Arch> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let handle = OwnedHandle(handle);
    query_arch(handle.0)
}

fn query_image_path(handle: HANDLE) -> Option<String> {
    // Most image paths fit in 1024 UTF-16 code units; avoid allocating a
    // 64 KiB zeroed buffer for every process in every scan.
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let mut ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        // ERROR_INSUFFICIENT_BUFFER (122): retry with the maximum path size.
        if unsafe { GetLastError() } != 122 {
            return None;
        }
        let mut big = vec![0u16; 32768];
        len = big.len() as u32;
        ok = unsafe { QueryFullProcessImageNameW(handle, 0, big.as_mut_ptr(), &mut len) };
        if ok == 0 {
            return None;
        }
        let path = from_wide_slice(&big[..len as usize]);
        return (!path.is_empty()).then_some(path);
    }
    let path = from_wide_slice(&buf[..len as usize]);
    (!path.is_empty()).then_some(path)
}

fn query_arch(handle: HANDLE) -> Option<Arch> {
    let mut process_machine: IMAGE_FILE_MACHINE = 0;
    let mut native_machine: IMAGE_FILE_MACHINE = 0;
    let ok = unsafe { IsWow64Process2(handle, &mut process_machine, &mut native_machine) };
    if ok == 0 {
        return None;
    }
    if process_machine == IMAGE_FILE_MACHINE_I386 {
        Some(Arch::X86)
    } else {
        Some(Arch::X64)
    }
}

/// Whether a process still exists.
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SYNCHRONIZE is enough to wait on the process object and is granted more
    // broadly than PROCESS_QUERY_INFORMATION.
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let handle = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // Access denied still means the process exists; invalid parameter
        // means it does not.
        return unsafe { GetLastError() } == 5; // ERROR_ACCESS_DENIED
    }
    let handle = OwnedHandle(handle);
    let wait = unsafe { WaitForSingleObject(handle.0, 0) };
    wait == WAIT_TIMEOUT
}

/// Find the base address of a loaded module by file name (case-insensitive).
pub fn module_base(pid: u32, module_name: &str) -> Option<usize> {
    let snapshot =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return None;
    }
    let snapshot = OwnedHandle(snapshot);
    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let target = module_name.to_ascii_lowercase();
    let mut ok = unsafe { Module32FirstW(snapshot.0, &mut entry) };
    while ok != 0 {
        let name = from_wide_slice(&entry.szModule).to_ascii_lowercase();
        if name == target {
            return Some(entry.modBaseAddr as usize);
        }
        ok = unsafe { Module32NextW(snapshot.0, &mut entry) };
    }
    None
}

/// Base address of the PProxy hook DLL if it is loaded in `pid`. Accepts both
/// the release names (`pproxy_hook_x64/x86.dll`) and the plain cargo output
/// (`pproxy_hook.dll`).
pub fn hook_module_base(pid: u32) -> Option<usize> {
    let snapshot =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return None;
    }
    let snapshot = OwnedHandle(snapshot);
    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ok = unsafe { Module32FirstW(snapshot.0, &mut entry) };
    while ok != 0 {
        let name = from_wide_slice(&entry.szModule).to_ascii_lowercase();
        if name.starts_with("pproxy_hook") && name.ends_with(".dll") {
            return Some(entry.modBaseAddr as usize);
        }
        ok = unsafe { Module32NextW(snapshot.0, &mut entry) };
    }
    None
}

/// Current process id.
pub fn current_pid() -> u32 {
    unsafe { GetCurrentProcessId() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_process_info() -> ProcessInfo {
        let pid = current_pid();

        list_processes()
            .into_iter()
            .find(|p| p.pid == pid)
            .expect("current process must be listed")
    }

    #[test]
    fn lists_current_process_with_expected_fields() {
        let info = current_process_info();
        let exe = std::env::current_exe().unwrap();
        let expected_name = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(info.name, expected_name);
        let expected_path = exe.to_string_lossy().into_owned();
        assert_eq!(info.path.as_deref(), Some(expected_path.as_str()));
        assert_eq!(info.arch, Arch::host());
    }

    #[test]
    fn process_info_matches_list_entry() {
        let pid = current_pid();
        let info = process_info(pid).expect("own process info");
        assert_eq!(info.name, current_process_info().name);
        assert_eq!(info.arch, Arch::host());
        assert_eq!(arch_of_pid(pid), Some(Arch::host()));
    }

    #[test]
    fn current_process_is_alive() {
        assert!(is_process_alive(current_pid()));
    }

    #[test]
    fn nonexistent_pid_handling() {
        // 0 is never a real user process.
        assert!(!is_process_alive(0));
        assert!(process_info(0).is_none());
        assert!(arch_of_pid(0).is_none());
        // A very high pid is not running on a normal desktop.
        let bogus = u32::MAX - 7;
        assert!(!is_process_alive(bogus));
        assert!(process_info(bogus).is_none());
    }

    #[test]
    fn arch_labels() {
        assert_eq!(Arch::X64.label(), "x64");
        assert_eq!(Arch::X86.label(), "x86");
        assert_eq!(Arch::host(), Arch::X64);
    }

    #[test]
    fn process_cache_refreshes_repeatedly() {
        let mut cache = ProcessCache::new();
        let first = cache.refresh();
        let pid = current_pid();
        let info = first
            .iter()
            .find(|p| p.pid == pid)
            .expect("current process in first refresh");
        let second = cache.refresh();
        let again = second
            .iter()
            .find(|p| p.pid == pid)
            .expect("current process in second refresh");
        assert_eq!(again, info);
        // The cached snapshot still reports our own process accurately.
        assert!(second.iter().any(|p| p.pid == pid && p.path.is_some()));
    }

    #[test]
    fn lists_many_processes_sorted_case_insensitively() {
        let list = list_processes();
        assert!(list.len() >= 2, "expected more than just our process");
        for pair in list.windows(2) {
            let a = pair[0].name.to_ascii_lowercase();
            let b = pair[1].name.to_ascii_lowercase();
            assert!(a <= b || (a == b && pair[0].pid <= pair[1].pid));
        }
        assert!(module_base(current_pid(), "kernel32.dll").is_some());
        assert!(module_base(current_pid(), "definitely-not-loaded.dll").is_none());
    }
}
