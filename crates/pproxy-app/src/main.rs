//! PProxy desktop app entry point.

// GUI subsystem: launching the executable must not open a console window.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod icons;
mod pages;
mod theme;
mod tray;
mod ui;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui_kit::component::TitleBar;
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_injector::{Engine, EngineOptions};

use crate::app::PProxyApp;

/// Resolve the config file path: `PPROXY_CONFIG_PATH` wins, then a portable
/// marker (`portable.txt` next to the executable) keeps config beside the exe,
/// otherwise the per-user `%APPDATA%\PProxy\config.json` is used.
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

fn main() {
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

            // 16:9 default size (resizable); custom client-side title bar.
            let bounds = Bounds::centered(None, size(px(1152.), px(648.)), cx);
            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(bounds));
            options.window_min_size = Some(size(px(960.), px(600.)));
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
    use super::resolve_config_path;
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
    fn default_path_is_appdata_without_marker() {
        let dir = TempDir::new("default");
        let resolved = resolve_config_path(Some(&dir.0), None);
        assert_eq!(resolved, pproxy_core::default_config_path());
    }
}
