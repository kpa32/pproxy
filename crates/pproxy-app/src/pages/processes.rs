//! Processes page: search, pick an egress binding and start/stop proxying.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::Language;
use pproxy_injector::{ProcessInfo, SessionState};

use crate::app::{NavPage, PProxyApp, ProfilePicker};
use crate::i18n::t;
use crate::theme::Palette;
use crate::ui;

impl PProxyApp {
    pub fn render_processes(&mut self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        if self.process_view_dirty {
            self.rebuild_process_view(cx);
        }
        let lang = self.lang();
        let total = self.processes.len();
        let matched = self.filtered_processes.len();
        let proxied: usize = self.sessions.iter().filter(|s| s.state.is_live()).count();

        // Only render the visible slice of rows. Building hundreds of rows on
        // every tick/frame is what made the list feel sluggish.
        let palette = p.clone();
        let list = uniform_list(
            "process-list",
            matched,
            cx.processor(
                move |this: &mut PProxyApp, range: std::ops::Range<usize>, _window, cx| {
                    let mut rows = Vec::with_capacity(range.len());
                    for ix in range {
                        let Some(proc_info) = this.filtered_processes.get(ix) else {
                            continue;
                        };
                        rows.push(
                            div()
                                .h(px(52.))
                                .px(px(6.))
                                .py(px(2.))
                                .child(this.process_row(proc_info, &palette, cx))
                                .into_any_element(),
                        );
                    }
                    rows
                },
            ),
        )
        .size_full()
        .track_scroll(&self.process_scroll);

        let list_body: AnyElement = if matched == 0 {
            v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .gap(px(6.))
                .py(px(48.))
                .child(
                    Icon::new(IconName::Search)
                        .with_size(px(24.))
                        .text_color(p.muted_fg),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(t(lang, "没有匹配的进程", "No matching processes")),
                )
                .child(div().text_size(px(11.5)).text_color(p.muted_fg).child(t(
                    lang,
                    "试试清空搜索词或切换筛选条件",
                    "Try clearing the search or changing the filter",
                )))
                .into_any_element()
        } else {
            list.into_any_element()
        };

        let search = Input::new(&self.process_search).w(px(240.)).prefix(
            Icon::new(IconName::Search)
                .with_size(px(14.))
                .text_color(p.muted_fg),
        );
        let all_btn = ui::segment_button(
            "filter-all",
            t(lang, "全部", "All"),
            !self.filter_proxied,
            p,
        )
        .on_click(cx.listener(|this, _, _window, cx| {
            this.filter_proxied = false;
            this.process_view_dirty = true;
            this.scroll_process_list_top();
            cx.notify();
        }));
        let proxied_btn = ui::segment_button(
            "filter-proxied",
            t(lang, "已代理", "Proxied"),
            self.filter_proxied,
            p,
        )
        .on_click(cx.listener(|this, _, _window, cx| {
            this.filter_proxied = true;
            this.process_view_dirty = true;
            this.scroll_process_list_top();
            cx.notify();
        }));
        let refresh_btn = Button::new("refresh-processes")
            .outline()
            .small()
            .label(t(lang, "刷新", "Refresh"))
            .icon(Icon::new(IconName::RefreshCw))
            .on_click(cx.listener(|this, _, window, cx| this.refresh_processes(window, cx)));

        let actions = h_flex()
            .items_center()
            .gap(px(8.))
            .child(search)
            .child(
                h_flex()
                    .items_center()
                    .gap(px(3.))
                    .child(all_btn)
                    .child(proxied_btn),
            )
            .child(refresh_btn);

        let header = ui::page_header(
            t(lang, "进程", "Processes"),
            t(
                lang,
                "为任意进程选择出口并开启代理，无需修改目标程序或全局系统代理",
                "Route any process through an egress without a system proxy",
            ),
            actions,
            p,
        );

        let banner = if self.config.profiles.is_empty() {
            Some(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(10.))
                    .p(px(11.))
                    .rounded(px(9.))
                    .bg(p.muted)
                    .border_1()
                    .border_color(p.border)
                    .child(
                        Icon::new(IconName::Info)
                            .with_size(px(15.))
                            .text_color(p.muted_fg),
                    )
                    .child(div().flex_1().text_size(px(12.5)).text_color(p.fg).child(t(
                        lang,
                        "还没有配置出口。先添加一个 SOCKS5 或 HTTP 代理，就可以把进程接入代理。",
                        "No egress configured yet. Add a SOCKS5 or HTTP proxy to route a process.",
                    )))
                    .child(
                        Button::new("goto-proxies")
                            .primary()
                            .small()
                            .label(t(lang, "去配置出口", "Configure egress"))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.navigate(NavPage::Proxies, cx);
                            })),
                    ),
            )
        } else {
            None
        };

        let column_header = h_flex()
            .flex_none()
            .px(px(16.))
            .py(px(8.))
            .gap(px(10.))
            .border_b_1()
            .border_color(p.border)
            .bg(p.muted)
            .text_size(px(11.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(p.muted_fg)
            .child(div().flex_1().child(t(lang, "进程", "Process")))
            .child(
                div()
                    .w(px(170.))
                    .flex_none()
                    .child(t(lang, "出口", "Egress")),
            )
            .child(
                div()
                    .w(px(92.))
                    .flex_none()
                    .child(t(lang, "状态", "Status")),
            )
            .child(
                div()
                    .w(px(78.))
                    .flex_none()
                    .text_right()
                    .child(t(lang, "操作", "Action")),
            );

        let footer = h_flex()
            .flex_none()
            .px(px(16.))
            .py(px(7.))
            .border_t_1()
            .border_color(p.border)
            .text_size(px(11.))
            .text_color(p.muted_fg)
            .child(match lang {
                Language::ZhCn => {
                    format!("共 {total} 个进程 · 匹配 {matched} 个 · 已代理 {proxied} 个")
                }
                Language::En => {
                    format!("{total} processes · {matched} matched · {proxied} proxied")
                }
            });

        v_flex()
            .size_full()
            .p(px(22.))
            .gap(px(12.))
            .child(header)
            .when_some(banner, |el, banner| el.child(banner))
            .child(
                ui::card(p)
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(column_header)
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .child(list_body),
                    )
                    .child(footer),
            )
    }

    fn process_row(
        &self,
        proc_info: &ProcessInfo,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let lang = self.lang();
        let pid = proc_info.pid;
        let name = proc_info.name.clone();
        let session = self.session_for(pid).cloned();
        let live = session.as_ref().map(|s| s.state.is_live()).unwrap_or(false);
        let state = session.as_ref().map(|s| s.state.clone());
        let bound_profile = self.config.rule_for_profile(&proc_info.name).cloned();
        let is_injecting = self.injecting.contains(&pid);

        let status: AnyElement = match &state {
            Some(SessionState::Active) => {
                ui::chip(t(lang, "已代理", "Proxied"), p.success, p).into_any_element()
            }
            Some(SessionState::Connecting) => {
                ui::chip(t(lang, "连接中", "Connecting"), p.warning, p).into_any_element()
            }
            Some(SessionState::Failed(_)) => {
                ui::chip(t(lang, "异常", "Error"), p.danger, p).into_any_element()
            }
            Some(SessionState::Disabled) | None => {
                ui::neutral_chip(t(lang, "未代理", "Not proxied"), p).into_any_element()
            }
        };

        let pill_label: SharedString = match &bound_profile {
            Some(profile) => profile.name.clone().into(),
            None => match self.config.default_profile() {
                Some(default) => match lang {
                    Language::ZhCn => format!("默认 · {}", default.name).into(),
                    Language::En => format!("Default · {}", default.name).into(),
                },
                None => t(lang, "未配置", "None").into(),
            },
        };
        let pill_color = if bound_profile.is_some() {
            p.fg
        } else {
            p.muted_fg
        };
        let name_for_picker = proc_info.name.clone();
        let pill = h_flex()
            .id(ElementId::Name(format!("picker-{pid}").into()))
            .w_full()
            .items_center()
            .gap(px(6.))
            .px(px(8.))
            .py(px(4.))
            .rounded(px(6.))
            .border_1()
            .border_color(p.border)
            .bg(p.bg)
            .cursor_pointer()
            .hover(|style| style.bg(p.list_hover))
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.picker = Some(ProfilePicker {
                    process_name: name_for_picker.clone(),
                });
                cx.notify();
            }))
            .child(
                Icon::new(IconName::Globe)
                    .with_size(px(12.))
                    .text_color(p.muted_fg),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(11.5))
                    .text_color(pill_color)
                    .child(pill_label),
            )
            .child(
                Icon::new(IconName::ChevronDown)
                    .with_size(px(12.))
                    .text_color(p.muted_fg),
            );

        let action: AnyElement = if live {
            let name_for_stop = name.clone();
            let stop_id = ElementId::Name(format!("stop-{pid}").into());
            let can_click = !is_injecting;
            Button::new(stop_id)
                .outline()
                .small()
                .label(t(lang, "停止", "Stop"))
                .loading(is_injecting)
                .on_click(cx.listener(move |this, _, window, cx| {
                    if can_click {
                        this.stop_process(pid, name_for_stop.clone(), window, cx);
                    }
                }))
                .into_any_element()
        } else {
            let name_for_inject = name.clone();
            let inject_id = ElementId::Name(format!("inject-{pid}").into());
            let can_click = !is_injecting;
            Button::new(inject_id)
                .primary()
                .small()
                .label(t(lang, "代理", "Proxy"))
                .loading(is_injecting)
                .on_click(cx.listener(move |this, _, window, cx| {
                    if can_click {
                        this.inject_process(pid, name_for_inject.clone(), window, cx);
                    }
                }))
                .into_any_element()
        };

        let arch = proc_info.arch.label();
        let path_text = proc_info
            .path
            .as_deref()
            .unwrap_or(t(lang, "路径不可见", "Path unavailable"))
            .to_string();
        let icon_image = proc_info
            .path
            .as_deref()
            .map(|path| path.to_ascii_lowercase())
            .and_then(|key| self.icon_cache.get(&key).cloned());
        let avatar: AnyElement = match icon_image {
            Some(image) => div()
                .size(px(30.))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .child(img(image).size(px(26.)).object_fit(ObjectFit::Contain))
                .into_any_element(),
            None => ui::process_avatar(&name, p).into_any_element(),
        };

        h_flex()
            .id(ElementId::Name(format!("proc-row-{pid}").into()))
            .w_full()
            .h_full()
            .items_center()
            .gap(px(10.))
            .px(px(10.))
            .rounded(px(7.))
            .when(live, |el| el.bg(p.row_active))
            .when(!live, |el| el.hover(|style| style.bg(p.list_hover)))
            .child(avatar)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(1.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(7.))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .truncate()
                                    .child(name.clone()),
                            )
                            .child(ui::neutral_chip(arch, p))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .font_family(p.mono_font.clone())
                                    .text_color(p.muted_fg)
                                    .child(format!("PID {pid}")),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(p.muted_fg)
                            .truncate()
                            .child(path_text),
                    ),
            )
            .child(div().w(px(170.)).flex_none().child(pill))
            .child(h_flex().w(px(92.)).flex_none().items_center().child(status))
            .child(
                div()
                    .w(px(78.))
                    .flex_none()
                    .flex()
                    .justify_end()
                    .child(action),
            )
    }
}
