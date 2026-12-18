//! Windows system tray icon, context menu and show/hide-to-tray plumbing.
//!
//! Runs a dedicated thread with a message-only window that owns the
//! `Shell_NotifyIconW` icon. The main window handle is discovered by PID via
//! `EnumWindows`, so GPUI does not need to expose platform handles.

use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pproxy_core::Language;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, EnumWindows, GW_OWNER, GetClientRect, GetCursorPos,
    GetMessageW, GetWindow, GetWindowThreadProcessId, HICON, HWND_MESSAGE, ICON_BIG, ICON_SMALL,
    MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SW_HIDE,
    SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindowAsync, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    TrackPopupMenu, TranslateMessage, WM_APP, WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WM_SETICON, WNDCLASSEXW,
};

use crate::icons::create_brand_icon;

const TRAY_CALLBACK: u32 = WM_APP + 1;
const TRAY_SHUTDOWN: u32 = WM_APP + 2;
const MENU_SHOW: usize = 1;
const MENU_HIDE: usize = 2;
const MENU_QUIT: usize = 3;
const IDI_APPLICATION: *const u16 = 32512 as *const u16;

struct TrayRuntime {
    main_hwnd: AtomicIsize,
    tray_hwnd: AtomicIsize,
    icon: AtomicIsize,
    /// Set by the tray thread when the user picks "显示主窗口".
    show_flag: Arc<AtomicBool>,
    /// Set by the tray thread when the user picks "退出 PProxy".
    quit_flag: Arc<AtomicBool>,
    language: AtomicU8,
}

fn language_code(language: Language) -> u8 {
    match language {
        Language::ZhCn => 0,
        Language::En => 1,
    }
}

fn decode_language(code: u8) -> Language {
    if code == 1 {
        Language::En
    } else {
        Language::ZhCn
    }
}

fn localize(lang: Language, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Language::ZhCn => zh,
        Language::En => en,
    }
}

fn tooltip_text(lang: Language) -> &'static str {
    localize(lang, "PProxy - 按进程代理", "PProxy - Per-process proxy")
}

static RUNTIME: OnceLock<Arc<TrayRuntime>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wide(s: &str, slot: &mut [u16]) {
    let encoded: Vec<u16> = s
        .encode_utf16()
        .take(slot.len().saturating_sub(1))
        .collect();
    for (dst, ch) in slot.iter_mut().zip(encoded) {
        *dst = ch;
    }
}

struct EnumContext {
    pid: u32,
    visible: HWND,
    any: HWND,
}

unsafe extern "system" fn enum_main_windows(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = unsafe { &mut *(lparam as *mut EnumContext) };
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == ctx.pid && unsafe { GetWindow(hwnd, GW_OWNER) }.is_null() {
        let mut rect = RECT::default();
        let has_area = unsafe { GetClientRect(hwnd, &mut rect) } != 0
            && rect.right - rect.left >= 300
            && rect.bottom - rect.top >= 200;
        if has_area {
            if ctx.any.is_null() {
                ctx.any = hwnd;
            }
            if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible(hwnd) } != 0 {
                ctx.visible = hwnd;
                return 0; // stop enumeration: preferred match
            }
        }
    }
    1
}

/// Find the main top-level window of the current process.
pub fn find_main_window() -> HWND {
    let mut ctx = EnumContext {
        pid: unsafe { GetCurrentProcessId() },
        visible: std::ptr::null_mut(),
        any: std::ptr::null_mut(),
    };
    unsafe {
        EnumWindows(
            Some(enum_main_windows),
            &mut ctx as *mut EnumContext as LPARAM,
        );
    }
    if !ctx.visible.is_null() {
        ctx.visible
    } else {
        ctx.any
    }
}

fn base_nid(hwnd: HWND, icon: HICON) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        hIcon: icon,
        ..Default::default()
    }
}

fn show_main_window() {
    let Some(rt) = RUNTIME.get() else { return };
    let mut hwnd = rt.main_hwnd.load(Ordering::SeqCst) as HWND;
    if hwnd.is_null() {
        hwnd = find_main_window();
        if !hwnd.is_null() {
            rt.main_hwnd.store(hwnd as isize, Ordering::SeqCst);
        }
    }
    if hwnd.is_null() {
        return;
    }
    unsafe {
        ShowWindowAsync(hwnd, SW_SHOW);
        ShowWindowAsync(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
    rt.show_flag.store(true, Ordering::SeqCst);
}

fn hide_main_window() {
    let Some(rt) = RUNTIME.get() else { return };
    let mut hwnd = rt.main_hwnd.load(Ordering::SeqCst) as HWND;
    if hwnd.is_null() {
        hwnd = find_main_window();
        if !hwnd.is_null() {
            rt.main_hwnd.store(hwnd as isize, Ordering::SeqCst);
        }
    }
    if !hwnd.is_null() {
        unsafe { ShowWindowAsync(hwnd, SW_HIDE) };
    }
}

fn show_tray_menu(owner: HWND) {
    let Some(rt) = RUNTIME.get() else { return };
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    let lang = decode_language(rt.language.load(Ordering::SeqCst));
    let show = wide(localize(lang, "显示主窗口", "Show Window"));
    let hide = wide(localize(lang, "隐藏到托盘", "Hide to Tray"));
    let quit = wide(localize(lang, "退出 PProxy", "Quit PProxy"));
    unsafe {
        AppendMenuW(menu, MF_STRING, MENU_SHOW, show.as_ptr());
        AppendMenuW(menu, MF_STRING, MENU_HIDE, hide.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(menu, MF_STRING, MENU_QUIT, quit.as_ptr());
    }
    let mut pt = POINT::default();
    unsafe {
        GetCursorPos(&mut pt);
        SetForegroundWindow(owner);
    }
    let cmd = unsafe {
        TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            owner,
            std::ptr::null(),
        )
    } as usize;
    unsafe {
        DestroyMenu(menu);
        PostMessageW(owner, 0, 0, 0);
    }
    match cmd {
        MENU_SHOW => show_main_window(),
        MENU_HIDE => hide_main_window(),
        MENU_QUIT => rt.quit_flag.store(true, Ordering::SeqCst),
        _ => {}
    }
}

unsafe extern "system" fn tray_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        TRAY_CALLBACK => {
            let event = (lparam & 0xFFFF) as u32;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => show_main_window(),
                WM_RBUTTONUP | WM_CONTEXTMENU => show_tray_menu(hwnd),
                _ => {}
            }
            0
        }
        TRAY_SHUTDOWN => {
            if let Some(rt) = RUNTIME.get() {
                let icon = rt.icon.load(Ordering::SeqCst) as HICON;
                let nid = base_nid(hwnd, icon);
                unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
                if !icon.is_null() {
                    unsafe { DestroyIcon(icon) };
                }
                rt.icon.store(0, Ordering::SeqCst);
                rt.tray_hwnd.store(0, Ordering::SeqCst);
            }
            unsafe { DestroyWindow(hwnd) };
            0
        }
        windows_sys::Win32::UI::WindowsAndMessaging::WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn tray_thread(rt: Arc<TrayRuntime>) {
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class_name = wide("PProxyTrayWindow");
    let icon = create_brand_icon().unwrap_or_else(|| unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::LoadIconW(
            std::ptr::null_mut(),
            IDI_APPLICATION,
        )
    });
    rt.icon.store(icon as isize, Ordering::SeqCst);

    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfnWndProc: Some(tray_wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: icon,
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: icon,
    };
    if unsafe { RegisterClassExW(&wc) } == 0 {
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        eprintln!("[pproxy] RegisterClassExW failed: {err}");
    }
    let title = wide("PProxyTray");
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        eprintln!("[pproxy] CreateWindowExW(tray) failed: {err}");
        if !icon.is_null() {
            unsafe { DestroyIcon(icon) };
        }
        return;
    }
    rt.tray_hwnd.store(hwnd as isize, Ordering::SeqCst);

    // Resolve the GPUI main window (it may still be starting up) and set the
    // window icon so the taskbar matches the tray icon.
    let mut main = rt.main_hwnd.load(Ordering::SeqCst) as HWND;
    for _ in 0..20 {
        if !main.is_null() {
            break;
        }
        main = find_main_window();
        if main.is_null() {
            thread::sleep(Duration::from_millis(50));
        }
    }
    if !main.is_null() {
        rt.main_hwnd.store(main as isize, Ordering::SeqCst);
        unsafe {
            PostMessageW(main, WM_SETICON, ICON_BIG as WPARAM, icon as LPARAM);
            PostMessageW(main, WM_SETICON, ICON_SMALL as WPARAM, icon as LPARAM);
        }
    }

    let lang = decode_language(rt.language.load(Ordering::SeqCst));
    let mut nid = base_nid(hwnd, icon);
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = TRAY_CALLBACK;
    copy_wide(tooltip_text(lang), &mut nid.szTip);
    if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } == 0 {
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        eprintln!("[pproxy] Shell_NotifyIconW(NIM_ADD) failed: {err}");
    }

    let mut msg = MSG::default();
    loop {
        let ret = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
        if ret <= 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    let icon_now = rt.icon.swap(0, Ordering::SeqCst) as HICON;
    if !icon_now.is_null() {
        unsafe {
            DestroyIcon(icon_now);
        }
    }
}

/// Handle to the tray thread and its shared flags.
pub struct TrayHandle {
    runtime: Arc<TrayRuntime>,
    thread: Mutex<Option<JoinHandle<()>>>,
    stopped: AtomicBool,
}

impl TrayHandle {
    /// Start the tray thread. Returns `None` if the thread could not spawn.
    pub fn start(language: Language) -> Option<Arc<Self>> {
        let runtime = Arc::new(TrayRuntime {
            main_hwnd: AtomicIsize::new(find_main_window() as isize),
            tray_hwnd: AtomicIsize::new(0),
            icon: AtomicIsize::new(0),
            show_flag: Arc::new(AtomicBool::new(false)),
            quit_flag: Arc::new(AtomicBool::new(false)),
            language: AtomicU8::new(language_code(language)),
        });
        let _ = RUNTIME.set(runtime.clone());
        let rt = runtime.clone();
        let handle = thread::Builder::new()
            .name("pproxy-tray".into())
            .spawn(move || tray_thread(rt))
            .ok()?;
        Some(Arc::new(Self {
            runtime,
            thread: Mutex::new(Some(handle)),
            stopped: AtomicBool::new(false),
        }))
    }

    /// Hide the main window (close button / Alt+F4). Returns false if the
    /// window handle is not known.
    pub fn hide_main_window(&self) -> bool {
        let mut hwnd = self.runtime.main_hwnd.load(Ordering::SeqCst) as HWND;
        if hwnd.is_null() {
            hwnd = find_main_window();
            if !hwnd.is_null() {
                self.runtime
                    .main_hwnd
                    .store(hwnd as isize, Ordering::SeqCst);
            }
        }
        if hwnd.is_null() {
            return false;
        }
        unsafe { ShowWindowAsync(hwnd, SW_HIDE) };
        true
    }

    /// Update the tray language and refresh its tooltip.
    pub fn set_language(&self, language: Language) {
        self.runtime
            .language
            .store(language_code(language), Ordering::SeqCst);
        let tray_hwnd = self.runtime.tray_hwnd.load(Ordering::SeqCst) as HWND;
        if tray_hwnd.is_null() {
            return;
        }
        let icon = self.runtime.icon.load(Ordering::SeqCst) as HICON;
        let mut nid = base_nid(tray_hwnd, icon);
        nid.uFlags = NIF_TIP;
        copy_wide(tooltip_text(language), &mut nid.szTip);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    pub fn show_flag(&self) -> Arc<AtomicBool> {
        self.runtime.show_flag.clone()
    }

    pub fn quit_flag(&self) -> Arc<AtomicBool> {
        self.runtime.quit_flag.clone()
    }

    /// Remove the tray icon and stop the tray thread. Idempotent.
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let tray_hwnd = self.runtime.tray_hwnd.load(Ordering::SeqCst) as HWND;
        if !tray_hwnd.is_null() {
            unsafe { PostMessageW(tray_hwnd, TRAY_SHUTDOWN, 0, 0) };
        }
        if let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_wide_truncates_and_nul_terminates() {
        let mut slot = [0u16; 6];
        copy_wide("abcdef", &mut slot);
        assert_eq!(
            &slot[..],
            &[
                b'a' as u16,
                b'b' as u16,
                b'c' as u16,
                b'd' as u16,
                b'e' as u16,
                0
            ]
        );
        let mut slot = [0u16; 8];
        copy_wide("hi", &mut slot);
        assert_eq!(slot[0], b'h' as u16);
        assert_eq!(slot[1], b'i' as u16);
        assert_eq!(slot[2], 0);
    }

    #[test]
    fn tray_thread_creates_message_window_and_shuts_down() {
        let tray = TrayHandle::start(Language::ZhCn).expect("tray handle");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while tray.runtime.tray_hwnd.load(Ordering::SeqCst) == 0
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(20));
        }
        let tray_hwnd = tray.runtime.tray_hwnd.load(Ordering::SeqCst);
        assert_ne!(tray_hwnd, 0, "tray message window must be created");
        tray.shutdown();
        assert_eq!(tray.runtime.tray_hwnd.load(Ordering::SeqCst), 0);
    }
}
