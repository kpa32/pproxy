//! Tiny helper that reports `LoadLibraryW` / `FreeLibrary` addresses of the
//! architecture it was built for (x86 when injected into WOW64 processes).
//!
//! kernel32.dll is a KnownDLL mapped at the same base address in every
//! process of the same architecture for the lifetime of a boot, so the 64-bit
//! injector can use these addresses inside 32-bit targets.

use std::ffi::c_void;

use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn resolve(module: &str, export: &str) -> Option<usize> {
    let module_w = wide(module);
    let kernel32 = unsafe { GetModuleHandleW(module_w.as_ptr()) };
    if kernel32.is_null() {
        return None;
    }
    let export_c = std::ffi::CString::new(export).ok()?;
    let proc = unsafe { GetProcAddress(kernel32, export_c.as_ptr() as *const u8) };
    proc.map(|f| f as *const c_void as usize)
}

fn main() {
    let Some(load) = resolve("kernel32.dll", "LoadLibraryW") else {
        eprintln!("failed to resolve LoadLibraryW");
        std::process::exit(1);
    };
    let Some(free) = resolve("kernel32.dll", "FreeLibrary") else {
        eprintln!("failed to resolve FreeLibrary");
        std::process::exit(1);
    };
    println!("load_library_w=0x{load:x}");
    println!("free_library_w=0x{free:x}");
}
