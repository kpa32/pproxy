//! Small Win32 helpers shared across the injector crate.

/// Encode a Rust string as a NUL-terminated UTF-16 buffer.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decode a NUL-terminated (or fixed-size) UTF-16 buffer to a `String`.
pub fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// True when the current process token is elevated (UAC-approved administrator).
#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation: TOKEN_ELEVATION = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    } != 0;
    unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}

/// Format the last Win32 error as `api failed: code (message)`.
pub fn win_error(api: &str, code: u32) -> String {
    let message = std::io::Error::from_raw_os_error(code as i32).to_string();
    format!("{api} 失败 (错误码 {code}: {message})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_roundtrip() {
        let w = to_wide("abc中文");
        assert_eq!(w.last(), Some(&0));
        assert_eq!(from_wide_slice(&w), "abc中文");
    }

    #[test]
    fn from_wide_stops_at_nul_and_handles_fixed_buffers() {
        let buf = [b'a' as u16, b'b' as u16, 0, b'c' as u16];
        assert_eq!(from_wide_slice(&buf), "ab");
        assert_eq!(from_wide_slice(&[b'x' as u16, b'y' as u16]), "xy");
        assert_eq!(from_wide_slice(&[]), "");
    }

    #[test]
    fn win_error_contains_api_and_code() {
        let msg = win_error("OpenProcess", 5);
        assert!(msg.contains("OpenProcess"));
        assert!(msg.contains("5"));
    }
}
