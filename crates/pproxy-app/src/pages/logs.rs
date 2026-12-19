//! Live log page fed by hook events, lifecycle messages and errors.
//!
//! The list is virtualized with `uniform_list` so only visible rows are built
//! and laid out; the filtered view is cached in `LogsState` and updated
//! incrementally as batches arrive.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::Button;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{Language, LogLevel};

use crate::app::PProxyApp;
use crate::i18n::t;
use crate::theme::Palette;
use crate::ui;

const LOG_ROW_HEIGHT: f32 = 30.0;

impl PProxyApp {
    pub fn render_logs(&self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let lang = self.lang();
        let level_filters: [(Option<LogLevel>, &str); 4] = [
            (None, t(lang, "全部", "All")),
            (Some(LogLevel::Info), t(lang, "信息", "Info")),
            (Some(LogLevel::Warn), t(lang, "警告", "Warn")),
            (Some(LogLevel::Error), t(lang, "错误", "Error")),
        ];
        let mut filter_buttons = Vec::new();
        for (index, (level, label)) in level_filters.into_iter().enumerate() {
            let selected = self.logs.level == level;
            let button = ui::segment_button(
                ElementId::Name(format!("log-filter-{index}").into()),
                label,
                selected,
                p,
            )
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.logs.set_level(level);
                this.log_scroll.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify();
            }));
            filter_buttons.push(button);
        }

        let pause_label = if self.logs.paused {
            t(lang, "继续", "Resume")
        } else {
            t(lang, "暂停", "Pause")
        };
        let pause_icon = if self.logs.paused {
            IconName::Play
        } else {
            IconName::Pause
        };
        let pause_btn = Button::new("log-pause")
            .outline()
            .small()
            .label(pause_label)
            .icon(Icon::new(pause_icon))
            .on_click(cx.listener(|this, _, _window, cx| {
                this.logs.paused = !this.logs.paused;
                cx.notify();
            }));
        let clear_btn = Button::new("log-clear")
            .outline()
            .small()
            .label(t(lang, "清空", "Clear"))
            .on_click(cx.listener(|this, _, _window, cx| this.clear_logs(cx)));

        let actions = h_flex()
            .items_center()
            .gap(px(3.))
            .children(filter_buttons)
            .child(div().w(px(4.)))
            .child(pause_btn)
            .child(clear_btn);

        let header = ui::page_header(
            t(lang, "运行日志", "Logs"),
            t(
                lang,
                "注入、连接、DNS 与 UDP 代理事件（最新在上）",
                "Injection, connection, DNS and UDP events (newest first)",
            ),
            actions,
            p,
        );

        let total = self.logs.total_len();
        let shown = self.logs.filtered_len();
        let palette = p.clone();
        let list_lang = lang;
        let list = uniform_list(
            "log-list",
            shown,
            cx.processor(
                move |this: &mut PProxyApp, range: std::ops::Range<usize>, _window, _cx| {
                    let mut rows = Vec::with_capacity(range.len());
                    for ix in range {
                        let Some(entry) = this.logs.visible_entry(ix) else {
                            continue;
                        };
                        rows.push(
                            div()
                                .h(px(LOG_ROW_HEIGHT))
                                .px(px(6.))
                                .child(Self::log_row(entry, list_lang, &palette))
                                .into_any_element(),
                        );
                    }
                    rows
                },
            ),
        )
        .size_full()
        .track_scroll(&self.log_scroll);

        let empty_state: AnyElement = v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap(px(8.))
            .py(px(48.))
            .child(
                Icon::new(IconName::FileText)
                    .with_size(px(24.))
                    .text_color(p.muted_fg),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(p.muted_fg)
                    .child(if total == 0 {
                        t(lang, "暂无日志", "No logs yet")
                    } else {
                        t(
                            lang,
                            "当前筛选条件下没有日志",
                            "No logs match the current filter",
                        )
                    }),
            )
            .into_any_element();

        let scrollbar = ui::vertical_scrollbar(&self.log_scroll, p);
        let list_wrap = v_flex().relative().flex_1().min_h_0().w_full();
        let list_wrap = if shown == 0 {
            list_wrap.child(empty_state)
        } else {
            list_wrap.child(list).child(scrollbar)
        };

        let footer_text = match lang {
            Language::ZhCn => format!(
                "显示 {shown} 条 · 共 {total} 条{}",
                if self.logs.paused {
                    " · 已暂停"
                } else {
                    ""
                }
            ),
            Language::En => format!(
                "Showing {shown} of {total} entries{}",
                if self.logs.paused { " · Paused" } else { "" }
            ),
        };

        v_flex()
            .size_full()
            .p(px(22.))
            .gap(px(12.))
            .child(header)
            .child(
                ui::card(p)
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(list_wrap)
                    .child(
                        h_flex()
                            .flex_none()
                            .border_t_1()
                            .border_color(p.border)
                            .px(px(14.))
                            .py(px(7.))
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .child(footer_text),
                    ),
            )
    }

    fn log_row(
        entry: &pproxy_injector::LogEntry,
        lang: Language,
        p: &Palette,
    ) -> impl IntoElement + use<> {
        let time = chrono::DateTime::from_timestamp_millis(entry.timestamp_ms as i64)
            .map(|dt| {
                dt.with_timezone(&chrono::Local)
                    .format("%H:%M:%S")
                    .to_string()
            })
            .unwrap_or_else(|| "--:--:--".into());
        let (label, color) = match entry.level {
            LogLevel::Info => (t(lang, "信息", "INFO"), p.info),
            LogLevel::Warn => (t(lang, "警告", "WARN"), p.warning),
            LogLevel::Error => (t(lang, "错误", "ERROR"), p.danger),
        };
        h_flex()
            .w_full()
            .h_full()
            .items_center()
            .gap(px(8.))
            .px(px(8.))
            .rounded(px(6.))
            .hover(|style| style.bg(p.list_hover))
            .child(
                div()
                    .w(px(56.))
                    .flex_none()
                    .font_family(p.mono_font.clone())
                    .text_size(px(11.))
                    .text_color(p.muted_fg)
                    .child(time),
            )
            .child(
                div()
                    .w(px(42.))
                    .flex_none()
                    .text_size(px(10.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(color)
                    .child(label),
            )
            .when_some(entry.process_name.clone(), |el, name| {
                el.child(
                    div()
                        .flex_none()
                        .max_w(px(150.))
                        .truncate()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded(px(4.))
                        .bg(p.muted)
                        .text_size(px(10.5))
                        .text_color(p.muted_fg)
                        .child(name),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(12.))
                    .text_color(p.fg)
                    .child(entry.message.clone()),
            )
    }
}
