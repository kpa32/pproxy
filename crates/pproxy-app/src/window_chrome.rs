//! Native window chrome helpers.
//!
//! Rounded corners:
//! - Windows 11: `DwmSetWindowAttribute(DWMWA_WINDOW_CORNER_PREFERENCE,
//!   DWMWCP_ROUND)` lets DWM round the window smoothly.
//! - Windows 10 (no DWM corner support): subclasses the window proc and applies
//!   a `CreateRoundRectRgn` window region, updating it on every `WM_SIZE`
//!   (maximized windows stay square).

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicIsize, Ordering};

use gpui_kit::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
};
use windows_sys::Win32::Graphics::Gdi::{CreateRoundRectRgn, DeleteObject, SetWindowRgn};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, GWLP_WNDPROC, GetWindowRect, IsZoomed, SetWindowLongPtrW, WM_NCDESTROY,
    WM_SIZE, WNDPROC,
};

const CORNER_RADIUS_LOGICAL: f32 = 10.0;

static ORIGINAL_WNDPROC: AtomicIsize = AtomicIsize::new(0);

fn corner_radius_for_dpi(dpi: u32) -> i32 {
    let scale = dpi.max(96) as f32 / 96.0;
    (CORNER_RADIUS_LOGICAL * scale).round().max(2.0) as i32
}

fn hwnd_of(window: &Window) -> Option<HWND> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get() as HWND),
        _ => None,
    }
}

/// Apply rounded corners to the main window (idempotent).
pub fn apply_rounded_corners(window: &mut Window) {
    let Some(hwnd) = hwnd_of(window) else {
        return;
    };
    apply_to_hwnd(hwnd);
}

fn apply_to_hwnd(hwnd: HWND) {
    // Windows 11: let DWM draw anti-aliased rounded corners (and keep them
    // in sync across resizes, maximize and DPI changes automatically).
    let preference: u32 = DWMWCP_ROUND as u32;
    let hr = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &preference as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        )
    };
    if hr >= 0 {
        return;
    }

    // Windows 10 and older: fall back to a rounded window region.
    let previous = ORIGINAL_WNDPROC.load(Ordering::SeqCst);
    if previous == 0 {
        let replaced =
            unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, rounded_wndproc as *const () as isize) };
        if replaced == 0 {
            return;
        }
        // `SetWindowLongPtrW` returns the previous proc; chain to it.
        ORIGINAL_WNDPROC.store(replaced, Ordering::SeqCst);
    }
    unsafe { apply_region(hwnd) };
}

unsafe extern "system" fn rounded_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let original = ORIGINAL_WNDPROC.load(Ordering::SeqCst);
    if original == 0 {
        return unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW(hwnd, msg, wparam, lparam)
        };
    }
    if msg == WM_NCDESTROY {
        unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, original) };
        ORIGINAL_WNDPROC.store(0, Ordering::SeqCst);
    }
    let proc: WNDPROC = unsafe { std::mem::transmute::<isize, WNDPROC>(original) };
    let result = unsafe { CallWindowProcW(proc, hwnd, msg, wparam, lparam) };
    if msg == WM_SIZE {
        unsafe { apply_region(hwnd) };
    }
    result
}

unsafe fn apply_region(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    if unsafe { IsZoomed(hwnd) } != 0 {
        // Maximized windows use the full work area; keep them square.
        unsafe { SetWindowRgn(hwnd, std::ptr::null_mut(), 1) };
        return;
    }
    let mut rect = RECT::default();
    if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
        return;
    }
    let width = rect.right - rect.left;
    let height = rect.bottom - rect.top;
    if width <= 0 || height <= 0 {
        return;
    }
    let radius = corner_radius_for_dpi(unsafe { GetDpiForWindow(hwnd) });
    let region = unsafe { CreateRoundRectRgn(0, 0, width + 1, height + 1, radius * 2, radius * 2) };
    if region.is_null() {
        return;
    }
    // On success the system owns the region; on failure we must delete it.
    if unsafe { SetWindowRgn(hwnd, region, 1) } == 0 {
        unsafe { DeleteObject(region) };
    }
}

#[cfg(test)]
mod tests {
    use super::corner_radius_for_dpi;

    #[test]
    fn corner_radius_scales_with_dpi() {
        assert_eq!(corner_radius_for_dpi(96), 10);
        assert_eq!(corner_radius_for_dpi(144), 15);
        assert_eq!(corner_radius_for_dpi(0), 10);
    }
}
