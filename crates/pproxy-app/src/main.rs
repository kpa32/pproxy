//! PProxy desktop app entry point.

mod app;
mod icons;
mod pages;
mod theme;
mod tray;
mod ui;

use std::sync::Arc;

use gpui_kit::component::TitleBar;
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_injector::{Engine, EngineOptions};

use crate::app::PProxyApp;

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx| {
            gpui_kit::init(cx);

            let mut engine_options = EngineOptions::default();
            if let Some(path) = std::env::var_os("PPROXY_CONFIG_PATH") {
                engine_options.config_path = path.into();
            }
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
