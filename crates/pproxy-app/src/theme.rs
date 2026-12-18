//! Quiet security-tool theme: soft charcoal/gray neutrals (never pure black)
//! with an emerald accent that reads as safe/trustworthy, and restrained
//! semantic colors. Typography and spacing follow the `ZCode` reference.

use gpui_kit::component::{ActiveTheme as _, Theme, ThemeMode};
use gpui_kit::*;
use pproxy_core::ThemePreference;

pub fn with_alpha(mut color: Hsla, alpha: f32) -> Hsla {
    color.a = alpha;
    color
}

/// Copy of the theme colors needed while rendering, so closures can borrow
/// `cx` mutably without conflicting with the theme borrow.
#[derive(Clone)]
pub struct Palette {
    pub bg: Hsla,
    pub fg: Hsla,
    pub border: Hsla,
    /// Distinct gray title bar surface so the light window stays visible
    /// against other white windows.
    pub title_bg: Hsla,
    /// Subtle 1px outer window frame.
    pub window_border: Hsla,
    pub muted: Hsla,
    pub muted_fg: Hsla,
    pub sidebar: Hsla,
    pub sidebar_border: Hsla,
    pub sidebar_fg: Hsla,
    /// Neutral hover/selected surface (not the brand accent).
    pub accent: Hsla,
    pub danger: Hsla,
    pub success: Hsla,
    pub warning: Hsla,
    pub info: Hsla,
    pub list_hover: Hsla,
    /// Primary button/brand background: deep emerald in light mode, forest
    /// green in dark mode; always paired with white `ink_fg`.
    pub ink: Hsla,
    pub ink_fg: Hsla,
    pub ink_hover: Hsla,
    /// Em dash / icon-accent green that stays readable on the theme surface.
    pub accent_text: Hsla,
    /// Very subtle green tint for selected navigation / proxied rows.
    pub accent_soft: Hsla,
    pub row_active: Hsla,
    /// Subtle inset surface (picker tiles, grouped controls).
    pub field: Hsla,
    pub mono_font: SharedString,
    pub is_dark: bool,
}

impl Palette {
    pub fn new(cx: &App) -> Self {
        Self::for_dark(cx.theme().is_dark(), cx.theme().mono_font_family.clone())
    }

    fn for_dark(is_dark: bool, mono_font: SharedString) -> Self {
        if is_dark {
            Self {
                bg: rgb(0x15171a).into(),
                fg: rgb(0xe6e8eb).into(),
                border: rgb(0x2a2f36).into(),
                title_bg: rgb(0x0f1114).into(),
                window_border: rgb(0x3a424c).into(),
                muted: rgb(0x1c2024).into(),
                muted_fg: rgb(0x8b949e).into(),
                sidebar: rgb(0x111316).into(),
                sidebar_border: rgb(0x242a30).into(),
                sidebar_fg: rgb(0xc9d1d9).into(),
                accent: rgb(0x22272e).into(),
                danger: rgb(0xf47067).into(),
                success: rgb(0x3fb950).into(),
                warning: rgb(0xd29922).into(),
                info: rgb(0x8b949e).into(),
                list_hover: rgb(0x1f2429).into(),
                ink: rgb(0x238636).into(),
                ink_fg: rgb(0xffffff).into(),
                ink_hover: rgb(0x2ea043).into(),
                accent_text: rgb(0x3fb950).into(),
                accent_soft: rgb(0x14261b).into(),
                row_active: rgb(0x17261d).into(),
                field: rgb(0x1b1e22).into(),
                mono_font,
                is_dark,
            }
        } else {
            Self {
                bg: rgb(0xffffff).into(),
                fg: rgb(0x24292f).into(),
                border: rgb(0xe5e8eb).into(),
                title_bg: rgb(0xe8ecef).into(),
                window_border: rgb(0xc5ced6).into(),
                muted: rgb(0xf6f8fa).into(),
                muted_fg: rgb(0x6b7280).into(),
                sidebar: rgb(0xf6f8fa).into(),
                sidebar_border: rgb(0xdfe4e9).into(),
                sidebar_fg: rgb(0x424a53).into(),
                accent: rgb(0xeef1f4).into(),
                danger: rgb(0xb42318).into(),
                success: rgb(0x15803d).into(),
                warning: rgb(0xa15c07).into(),
                info: rgb(0x57606a).into(),
                list_hover: rgb(0xf3f5f7).into(),
                ink: rgb(0x047857).into(),
                ink_fg: rgb(0xffffff).into(),
                ink_hover: rgb(0x065f46).into(),
                accent_text: rgb(0x047857).into(),
                accent_soft: rgb(0xecfdf5).into(),
                row_active: rgb(0xf0faf5).into(),
                field: rgb(0xf6f8fa).into(),
                mono_font,
                is_dark,
            }
        }
    }

    pub fn soft(&self, color: Hsla) -> Hsla {
        with_alpha(color, if self.is_dark { 0.18 } else { 0.10 })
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
    // Project our palette onto the component library so buttons, switches,
    // focus rings and notifications share the emerald accent and soft grays.
    let is_dark = cx.theme().is_dark();
    let mono_font = cx.theme().mono_font_family.clone();
    let p = Palette::for_dark(is_dark, mono_font);
    Theme::update(cx, |t| {
        t.background = p.bg;
        t.foreground = p.fg;
        t.border = p.border;
        t.muted = p.muted;
        t.muted_foreground = p.muted_fg;
        t.sidebar = p.sidebar;
        t.sidebar_border = p.sidebar_border;
        t.sidebar_foreground = p.sidebar_fg;
        t.accent = p.accent;
        t.accent_foreground = p.fg;
        t.colors.list = p.bg;
        t.list_hover = p.list_hover;
        t.list_active = p.accent_soft;
        t.list_active_border = p.accent_text;
        t.primary = p.ink;
        t.primary_foreground = p.ink_fg;
        t.primary_hover = p.ink_hover;
        t.primary_active = p.ink_hover;
        t.button_primary = p.ink;
        t.button_primary_foreground = p.ink_fg;
        t.button_primary_hover = p.ink_hover;
        t.button_primary_active = p.ink_hover;
        t.secondary = p.muted;
        t.secondary_foreground = p.fg;
        t.secondary_hover = p.accent;
        t.secondary_active = p.accent;
        t.danger = p.danger;
        t.button_danger = p.danger;
        t.button_danger_foreground = p.ink_fg;
        t.success = p.success;
        t.warning = p.warning;
        t.info = p.info;
        t.input = p.border;
        t.ring = with_alpha(p.accent_text, if is_dark { 0.45 } else { 0.35 });
        t.caret = p.fg;
        t.popover = p.bg;
        t.popover_foreground = p.fg;
        t.link = p.accent_text;
        t.link_hover = p.accent_text;
        t.radius = px(7.0);
        t.radius_lg = px(11.0);
        t.window_radius = px(10.0);
    });
}
