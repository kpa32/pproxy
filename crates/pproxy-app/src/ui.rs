//! Small presentation helpers shared by all pages.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::{Scrollbar, ScrollbarHandle, ScrollbarMode};
use gpui_kit::component::{Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;

use crate::theme::{Palette, with_alpha};

/// Always-visible themed vertical scrollbar overlaid on a relative wrapper
/// around a list (works with `UniformListScrollHandle` and `ScrollHandle`).
pub fn vertical_scrollbar<H: ScrollbarHandle + Clone>(handle: &H, p: &Palette) -> Scrollbar {
    let thumb_color = with_alpha(p.muted_fg, if p.is_dark { 0.45 } else { 0.42 });
    let thumb_hover = with_alpha(p.muted_fg, 0.64);
    let thumb_active = with_alpha(p.muted_fg, 0.80);
    let track_color = with_alpha(p.muted_fg, if p.is_dark { 0.10 } else { 0.08 });
    Scrollbar::vertical(handle)
        .viewport_from_layout()
        .mode(ScrollbarMode::Always)
        .styles(move |styles| {
            styles
                .track(|style| style.width(px(11.)).bg(track_color))
                .thumb(|style| {
                    style
                        .width(px(6.))
                        .inset(px(2.5))
                        .radius(px(999.))
                        .min_length(px(28.))
                        .bg(thumb_color)
                })
                .thumb_hover(|style| style.width(px(7.)).inset(px(2.)).bg(thumb_hover))
                .thumb_active(|style| style.width(px(7.)).inset(px(2.)).bg(thumb_active))
        })
}

pub fn page_header(title: &str, subtitle: &str, actions: impl IntoElement, p: &Palette) -> Div {
    h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap(px(16.))
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(px(21.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.fg)
                        .child(title.to_string()),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(p.muted_fg)
                        .child(subtitle.to_string()),
                ),
        )
        .child(
            h_flex()
                .flex_none()
                .items_center()
                .gap(px(8.))
                .child(actions),
        )
}

pub fn card(p: &Palette) -> Div {
    div()
        .bg(p.bg)
        .border_1()
        .border_color(p.border)
        .rounded(px(10.))
}

pub fn process_avatar(name: &str, p: &Palette) -> Div {
    let letter = name
        .chars()
        .next()
        .unwrap_or('?')
        .to_ascii_uppercase()
        .to_string();
    div()
        .size(px(30.))
        .flex_none()
        .rounded(px(7.))
        .border_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_center()
        .bg(p.field)
        .text_color(p.muted_fg)
        .text_size(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .child(letter)
}

pub fn chip(label: impl Into<SharedString>, color: Hsla, p: &Palette) -> Div {
    h_flex()
        .items_center()
        .gap(px(5.))
        .px(px(7.))
        .py(px(2.))
        .rounded(px(999.))
        .bg(p.soft(color))
        .text_color(color)
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .child(div().size(px(5.)).rounded(px(999.)).bg(color).flex_none())
        .child(label.into())
}

pub fn neutral_chip(label: impl Into<SharedString>, p: &Palette) -> Div {
    h_flex()
        .items_center()
        .gap(px(5.))
        .px(px(7.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(p.muted)
        .text_color(p.muted_fg)
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .child(label.into())
}

pub fn error_banner(message: &str, p: &Palette) -> Div {
    h_flex()
        .gap(px(8.))
        .items_start()
        .p(px(10.))
        .rounded(px(9.))
        .bg(p.soft(p.danger))
        .text_color(p.danger)
        .text_xs()
        .child(
            Icon::new(IconName::CircleAlert)
                .with_size(px(14.))
                .text_color(p.danger),
        )
        .child(div().flex_1().child(message.to_string()))
}

/// A segmented selection button used for theme / protocol / filters.
pub fn segment_button(
    id: impl Into<ElementId>,
    label: &str,
    selected: bool,
    p: &Palette,
) -> Button {
    if selected {
        Button::new(id).primary().small().label(label.to_string())
    } else {
        Button::new(id)
            .ghost()
            .small()
            .label(label.to_string())
            .text_color(p.muted_fg)
    }
}

/// Full-window modal overlay. `body` is rendered inside a centered rounded card.
pub fn modal_overlay(p: &Palette, width: f32, body: impl IntoElement) -> Div {
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(hsla(0., 0., 0., 0.40))
        .occlude()
        .child(
            div()
                .w(px(width))
                .max_h(px(640.))
                .id("modal-body")
                .overflow_y_scroll()
                .bg(p.bg)
                .border_1()
                .border_color(p.border)
                .rounded(px(12.))
                .p(px(20.))
                .child(body),
        )
}

pub fn form_field(label: &str, control: impl IntoElement, p: &Palette) -> Div {
    v_flex()
        .gap(px(6.))
        .w_full()
        .child(
            div()
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(p.muted_fg)
                .child(label.to_string()),
        )
        .child(control)
}

pub fn modal_title(title: &str, subtitle: Option<&str>, p: &Palette) -> Div {
    v_flex()
        .gap(px(3.))
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.fg)
                .child(title.to_string()),
        )
        .when_some(subtitle, |el, sub| {
            el.child(
                div()
                    .text_xs()
                    .text_color(p.muted_fg)
                    .child(sub.to_string()),
            )
        })
}
