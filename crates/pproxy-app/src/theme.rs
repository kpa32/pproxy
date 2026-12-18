//! Theme handling and the palette snapshot used while rendering.

use gpui_kit::component::{ActiveTheme as _, Theme, ThemeMode};
use gpui_kit::*;
use pproxy_core::ThemePreference;

/// Brand accent (indigo-600) used for the logo, active navigation and badges.
pub fn brand() -> Hsla {
    rgb(0x4f46e5).into()
}

pub fn with_alpha(mut color: Hsla, alpha: f32) -> Hsla {
    color.a = alpha;
    color
}

pub fn brand_soft(is_dark: bool) -> Hsla {
    with_alpha(brand(), if is_dark { 0.20 } else { 0.10 })
}

/// Copy of the theme colors needed while rendering, so closures can borrow
/// `cx` mutably without conflicting with the theme borrow.
#[derive(Clone)]
pub struct Palette {
    pub bg: Hsla,
    pub fg: Hsla,
    pub border: Hsla,
    pub muted: Hsla,
    pub muted_fg: Hsla,
    pub sidebar: Hsla,
    pub sidebar_border: Hsla,
    pub sidebar_fg: Hsla,
    pub accent: Hsla,
    pub danger: Hsla,
    pub success: Hsla,
    pub warning: Hsla,
    pub info: Hsla,
    pub list_hover: Hsla,
    pub mono_font: SharedString,
    pub is_dark: bool,
}

impl Palette {
    pub fn new(cx: &App) -> Self {
        let t = cx.theme();
        Self {
            bg: t.background,
            fg: t.foreground,
            border: t.border,
            muted: t.muted,
            muted_fg: t.muted_foreground,
            sidebar: t.sidebar,
            sidebar_border: t.sidebar_border,
            sidebar_fg: t.sidebar_foreground,
            accent: t.accent,
            danger: t.danger,
            success: t.success,
            warning: t.warning,
            info: t.info,
            list_hover: t.list_hover,
            mono_font: t.mono_font_family.clone(),
            is_dark: t.is_dark(),
        }
    }

    pub fn brand_soft(&self) -> Hsla {
        brand_soft(self.is_dark)
    }

    pub fn soft(&self, color: Hsla) -> Hsla {
        with_alpha(color, if self.is_dark { 0.20 } else { 0.12 })
    }
}

/// Apply a user theme preference to the GPUI component theme.
pub fn apply_theme(pref: ThemePreference, window: Option<&Window>, cx: &mut App) {
    let mode = match pref {
        ThemePreference::Light => ThemeMode::Light,
        ThemePreference::Dark => ThemeMode::Dark,
        ThemePreference::System => match window.map(|w| w.appearance()) {
            Some(WindowAppearance::Dark) | Some(WindowAppearance::VibrantDark) => ThemeMode::Dark,
            _ => ThemeMode::Light,
        },
    };
    Theme::change(mode, None, cx);
}
