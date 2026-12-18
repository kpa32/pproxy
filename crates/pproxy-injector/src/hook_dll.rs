//! Locating the injected hook DLL and the 32-bit address helper.

use std::path::{Path, PathBuf};

use crate::inject::InjectError;
use crate::process::Arch;

/// File name expected for a given target architecture.
pub fn dll_file_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X64 => "pproxy_hook_x64.dll",
        Arch::X86 => "pproxy_hook_x86.dll",
    }
}

/// Locate the hook DLL for `arch`.
///
/// Search order:
/// 1. `PPROXY_HOOK_DLL_X64` / `PPROXY_HOOK_DLL_X86` environment override
/// 2. executable directory: `pproxy_hook_{x64,x86}.dll` (and `pproxy_hook.dll`
///    for x64, the name produced by a plain `cargo build`)
pub fn hook_dll_path(arch: Arch) -> Result<PathBuf, InjectError> {
    let env_key = match arch {
        Arch::X64 => "PPROXY_HOOK_DLL_X64",
        Arch::X86 => "PPROXY_HOOK_DLL_X86",
    };
    if let Some(value) = std::env::var_os(env_key) {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        && let Some(found) = find_dll_in_dir(&dir, arch)
    {
        return Ok(found);
    }
    Err(InjectError::DllNotFound(format!(
        "{}（设置环境变量 {env_key} 或将其放在程序目录）",
        dll_file_name(arch)
    )))
}

/// Pure directory lookup, split out for unit testing.
pub fn find_dll_in_dir(dir: &Path, arch: Arch) -> Option<PathBuf> {
    let mut candidates = vec![dll_file_name(arch)];
    if arch == Arch::X64 {
        candidates.push("pproxy_hook.dll");
    }
    for name in candidates {
        let path = dir.join(name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Locate the 32-bit helper executable that reports `LoadLibraryW` /
/// `FreeLibraryW` addresses for WOW64 targets.
pub fn wow64_helper_path() -> Result<PathBuf, InjectError> {
    if let Some(value) = std::env::var_os("PPROXY_WOW64_HELPER") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        && let Some(found) = find_helper_in_dir(&dir)
    {
        return Ok(found);
    }
    Err(InjectError::MissingWow64Helper(
        "pproxy-wow64.exe（设置环境变量 PPROXY_WOW64_HELPER 或将其放在程序目录）".into(),
    ))
}

pub fn find_helper_in_dir(dir: &Path) -> Option<PathBuf> {
    let path = dir.join("pproxy-wow64.exe");
    path.is_file().then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pproxy-injector-dll-{tag}-{}-{}",
                std::process::id(),
                pproxy_core::now_unix_ms()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn finds_arch_specific_dll_first() {
        let dir = TempDir::new("x64");
        std::fs::write(dir.0.join("pproxy_hook.dll"), b"dummy").unwrap();
        assert_eq!(
            find_dll_in_dir(&dir.0, Arch::X64).unwrap(),
            dir.0.join("pproxy_hook.dll")
        );
        std::fs::write(dir.0.join("pproxy_hook_x64.dll"), b"dummy").unwrap();
        assert_eq!(
            find_dll_in_dir(&dir.0, Arch::X64).unwrap(),
            dir.0.join("pproxy_hook_x64.dll")
        );
        // The x64 dll must never satisfy an x86 lookup.
        assert!(find_dll_in_dir(&dir.0, Arch::X86).is_none());
        std::fs::write(dir.0.join("pproxy_hook_x86.dll"), b"dummy").unwrap();
        assert_eq!(
            find_dll_in_dir(&dir.0, Arch::X86).unwrap(),
            dir.0.join("pproxy_hook_x86.dll")
        );
    }

    #[test]
    fn finds_wow64_helper_in_dir() {
        let dir = TempDir::new("helper");
        assert!(find_helper_in_dir(&dir.0).is_none());
        std::fs::write(dir.0.join("pproxy-wow64.exe"), b"dummy").unwrap();
        assert_eq!(
            find_helper_in_dir(&dir.0).unwrap(),
            dir.0.join("pproxy-wow64.exe")
        );
    }

    #[test]
    fn file_names_match_convention() {
        assert_eq!(dll_file_name(Arch::X64), "pproxy_hook_x64.dll");
        assert_eq!(dll_file_name(Arch::X86), "pproxy_hook_x86.dll");
    }
}
