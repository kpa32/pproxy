//! PProxy desktop app entry point.

// GUI subsystem: launching the executable must not open a console window.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod connection_view;
mod i18n;
mod icons;
mod pages;
mod process_view;
mod theme;
mod tray;
mod ui;
mod window_chrome;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui_kit::component::TitleBar;
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_injector::{Engine, EngineOptions};

use crate::app::PProxyApp;

/// Windows elevation helpers. PProxy needs an administrator token to inject
/// into elevated targets (games/launchers/tools). GPUI embeds an `asInvoker`
/// manifest, so instead of embedding a conflicting `requireAdministrator`
/// manifest we check the token at startup and immediately relaunch through
/// `ShellExecuteW("runas")`, which shows the standard Windows UAC prompt.
#[cfg(windows)]
mod elevation {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONWARNING, MB_OK, MessageBoxW, SW_SHOWNORMAL,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// True when the current process token is elevated (UAC-approved admin).
    pub fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0;
        if !opened {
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

    /// Ask Windows to start an elevated copy of this executable (UAC prompt).
    pub fn relaunch_elevated() -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let exe_w = wide(&exe.to_string_lossy());
        let verb_w = wide("runas");
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb_w.as_ptr(),
                exe_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        result as usize > 32
    }

    /// Explain why the app is exiting when the UAC prompt is cancelled or fails.
    pub fn show_elevation_required() {
        let title = wide("PProxy");
        let text = wide(
            "PProxy 需要管理员权限才能注入目标进程。\n\nPProxy requires administrator privileges to run.",
        );
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONWARNING,
            );
        }
    }
}

/// Ensure the app is running with administrator privileges; otherwise trigger
/// UAC immediately and exit this unelevated instance.
fn ensure_elevated() {
    #[cfg(windows)]
    {
        if elevation::is_elevated() {
            return;
        }
        if elevation::relaunch_elevated() {
            std::process::exit(0);
        }
        // User cancelled UAC or elevation failed: do not run without admin.
        elevation::show_elevation_required();
        std::process::exit(1);
    }
}

/// Resolve the config file path: `PPROXY_CONFIG_PATH` wins, then a portable
/// marker (`portable.txt` next to the executable) keeps config beside the exe,
/// otherwise the per-user `~/.pproxy/config.json` is used.
fn resolve_config_path(exe_dir: Option<&Path>, env_override: Option<OsString>) -> PathBuf {
    if let Some(path) = env_override {
        return PathBuf::from(path);
    }
    if let Some(dir) = exe_dir
        && dir.join("portable.txt").is_file()
    {
        return dir.join("config.json");
    }
    pproxy_core::default_config_path()
}

/// Compute the default 16:9 window size and minimum size for the available
/// logical work area. On high-DPI small screens the fixed 1152x648 default
/// would overflow the display, so it is scaled down to fit.
fn window_sizes_for_display(visible: Option<(f32, f32)>) -> ((f32, f32), (f32, f32)) {
    let desired = (1152.0f32, 648.0f32);
    let mut size_now = desired;
    let mut min_size = (820.0f32, 460.0f32);
    if let Some((vw, vh)) = visible
        && vw > 0.0
        && vh > 0.0
    {
        let avail_w = (vw - 32.0).max(320.0);
        let avail_h = (vh - 32.0).max(240.0);
        let scale = (avail_w / desired.0).min(avail_h / desired.1).min(1.0);
        size_now = ((desired.0 * scale).round(), (desired.1 * scale).round());
        min_size = (
            min_size.0.min(avail_w.floor()).max(320.0),
            min_size.1.min(avail_h.floor()).max(240.0),
        );
    }
    (size_now, min_size)
}

fn main() {
    ensure_elevated();
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx| {
            gpui_kit::init(cx);

            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf));
            let engine_options = EngineOptions {
                config_path: resolve_config_path(
                    exe_dir.as_deref(),
                    std::env::var_os("PPROXY_CONFIG_PATH"),
                ),
                ..EngineOptions::default()
            };
            let engine = Arc::new(Engine::new(engine_options));

            // 16:9 default size (resizable, clamped to the display work area);
            // custom client-side title bar.
            let visible = cx.primary_display().map(|display| {
                let s = display.visible_bounds().size;
                (s.width.as_f32(), s.height.as_f32())
            });
            let (default_size, min_size) = window_sizes_for_display(visible);
            let bounds = Bounds::centered(None, size(px(default_size.0), px(default_size.1)), cx);
            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(bounds));
            options.window_min_size = Some(size(px(min_size.0), px(min_size.1)));
            options.titlebar = Some(TitlebarOptions {
                title: Some("PProxy".into()),
                ..TitleBar::title_bar_options()
            });
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| PProxyApp::new(engine, window, cx))
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests {
    use super::{resolve_config_path, window_sizes_for_display};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pproxy-app-config-{tag}-{}-{}-{}",
                std::process::id(),
                pproxy_core::now_unix_ms(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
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
    fn env_override_wins_over_portable_marker() {
        let dir = TempDir::new("env");
        std::fs::write(dir.0.join("portable.txt"), "marker").unwrap();
        let custom = dir.0.join("custom.json");
        let resolved = resolve_config_path(Some(&dir.0), Some(custom.clone().into_os_string()));
        assert_eq!(resolved, custom);
    }

    #[test]
    fn portable_marker_keeps_config_beside_executable() {
        let dir = TempDir::new("portable");
        std::fs::write(dir.0.join("portable.txt"), "marker").unwrap();
        let resolved = resolve_config_path(Some(&dir.0), None);
        assert_eq!(resolved, dir.0.join("config.json"));
    }

    #[test]
    fn window_size_keeps_16_9_and_fits_display() {
        let ((w, h), (min_w, min_h)) = window_sizes_for_display(Some((1600.0, 900.0)));
        assert_eq!((w, h), (1152.0, 648.0));
        assert_eq!((min_w, min_h), (820.0, 460.0));

        // 1920x1080 at 200% scaling (960x540 logical, minus taskbar/margins).
        let ((w, h), (min_w, min_h)) = window_sizes_for_display(Some((960.0, 500.0)));
        assert!(w <= 928.0 && h <= 468.0, "got {w}x{h}");
        assert!((w / h - 16.0 / 9.0).abs() < 0.02, "got {w}x{h}");
        assert!(min_w <= 928.0 && min_h <= 468.0);
        assert!(min_w <= w && min_h <= h);
    }

    #[test]
    fn default_path_uses_dot_pproxy_dir_without_marker() {
        let dir = TempDir::new("default");
        let resolved = resolve_config_path(Some(&dir.0), None);
        assert_eq!(resolved, pproxy_core::default_config_path());
        assert!(
            resolved.ends_with(std::path::Path::new(".pproxy").join("config.json")),
            "unexpected config path: {}",
            resolved.display()
        );
    }
}
