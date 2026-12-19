//! Processes page: search, grouped process list, egress binding and
//! start/stop proxying.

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
use crate::i18n::{t, tf};
use crate::process_view::ProcessGroup;
use crate::theme::Palette;
use crate::ui;

fn status_chip(
    state: Option<&SessionState>,
    failure: Option<&str>,
    lang: Language,
    p: &Palette,
) -> AnyElement {
    match state {
        Some(SessionState::Active) => {
            ui::chip(t(lang, "已代理", "Proxied"), p.success, p).into_any_element()
        }
        Some(SessionState::Connecting) => {
            ui::chip(t(lang, "连接中", "Connecting"), p.warning, p).into_any_element()
        }
        Some(SessionState::Disabled) => {
            ui::chip(t(lang, "已注入·暂停", "Injected · paused"), p.info, p).into_any_element()
        }
        Some(SessionState::Unloading) => {
            ui::chip(t(lang, "卸载中", "Unloading"), p.warning, p).into_any_element()
        }
        Some(SessionState::Failed(_)) => {
            ui::chip(t(lang, "异常", "Error"), p.danger, p).into_any_element()
        }
        None if failure.is_some() => {
            ui::chip(t(lang, "注入失败", "Injection failed"), p.danger, p).into_any_element()
        }
        None => ui::neutral_chip(t(lang, "未注入", "Not injected"), p).into_any_element(),
    }
}

impl PProxyApp {
    pub fn render_processes(&mut self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        if self.process_view_dirty {
            self.rebuild_process_view(cx);
        }
        let lang = self.lang();
        let total = self.processes.len();
        let matched_groups = self.filtered_groups.len();
        let matched_processes: usize = self
            .filtered_groups
            .iter()
            .map(|group| group.processes.len())
            .sum();
        let proxied: usize = self.sessions.iter().filter(|s| s.state.is_live()).count();

        // Only render the visible slice of rows. Processes sharing an
        // executable name are merged into one row; groups with several
        // instances open a secondary list when clicked.
        let palette = p.clone();
        let list = uniform_list(
            "process-list",
            matched_groups,
            cx.processor(
                move |this: &mut PProxyApp, range: std::ops::Range<usize>, _window, cx| {
                    let mut rows = Vec::with_capacity(range.len());
                    for ix in range {
                        let Some(group) = this.filtered_groups.get(ix) else {
                            continue;
                        };
                        let row: AnyElement = if group.processes.len() == 1 {
                            this.process_row(&group.processes[0], &palette, cx)
                                .into_any_element()
                        } else {
                            this.process_group_row(group, &palette, cx)
                                .into_any_element()
                        };
                        rows.push(
                            div()
                                .h(px(52.))
                                .px(px(6.))
                                .py(px(2.))
                                .child(row)
                                .into_any_element(),
                        );
                    }
                    rows
                },
            ),
        )
        .size_full()
        .track_scroll(&self.process_scroll);

        let empty_state: AnyElement = v_flex()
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
            .into_any_element();

        let scrollbar = ui::vertical_scrollbar(&self.process_scroll, p);

        let list_wrap = v_flex().relative().flex_1().min_h_0().w_full();
        let list_wrap = if matched_groups == 0 {
            list_wrap.child(empty_state)
        } else {
            list_wrap.child(list).child(scrollbar)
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
                "为任意进程选择出口并开启代理；相同可执行文件的进程合并显示，点击可查看全部实例",
                "Route any process through an egress; processes sharing an executable are grouped — click to see every instance",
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
                    .w(px(168.))
                    .flex_none()
                    .child(t(lang, "出口", "Egress")),
            )
            .child(
                div()
                    .w(px(118.))
                    .flex_none()
                    .child(t(lang, "状态", "Status")),
            )
            .child(
                div()
                    .w(px(116.))
                    .flex_none()
                    .text_right()
                    .child(t(lang, "操作", "Action")),
            );

        let injected = self.sessions.len();
        let footer_text = match lang {
            Language::ZhCn => format!(
                "共 {total} 个进程 · 显示 {matched_groups} 组 / {matched_processes} 个 · 已注入 {injected} 个 · 已代理 {proxied} 个"
            ),
            Language::En => {
                let total_word = if total == 1 { "process" } else { "processes" };
                let group_word = if matched_groups == 1 {
                    "group"
                } else {
                    "groups"
                };
                let matched_word = if matched_processes == 1 {
                    "process"
                } else {
                    "processes"
                };
                format!(
                    "{total} {total_word} · showing {matched_groups} {group_word} / {matched_processes} {matched_word} · {injected} injected · {proxied} proxied"
                )
            }
        };
        let unload_all = (injected > 0).then(|| {
            Button::new("unload-all-processes")
                .outline()
                .small()
                .label(t(lang, "卸载全部", "Unload all"))
                .text_color(p.danger)
                .on_click(cx.listener(|this, _, window, cx| this.unload_all_async(window, cx)))
        });
        let footer = h_flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(px(10.))
            .px(px(16.))
            .py(px(6.))
            .border_t_1()
            .border_color(p.border)
            .text_size(px(11.))
            .text_color(p.muted_fg)
            .child(div().flex_1().min_w_0().truncate().child(footer_text))
            .when_some(unload_all, |el, button| el.child(button));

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
                    .child(list_wrap)
                    .child(footer),
            )
    }

    fn egress_pill(
        &self,
        process_name: &str,
        id: ElementId,
        lang: Language,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let label = self.egress_label(process_name, lang);
        let has_rule = self.config.rule_for(process_name).is_some();
        let color = if has_rule { p.fg } else { p.muted_fg };
        let name_for_picker = process_name.to_string();
        h_flex()
            .id(id)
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
                    .text_color(color)
                    .child(label),
            )
            .child(
                Icon::new(IconName::ChevronDown)
                    .with_size(px(12.))
                    .text_color(p.muted_fg),
            )
    }

    fn process_avatar_for(&self, name: &str, path: Option<&str>, p: &Palette) -> AnyElement {
        let icon_image = path
            .map(|path| path.to_ascii_lowercase())
            .and_then(|key| self.icon_cache.get(&key).cloned());
        match icon_image {
            Some(image) => div()
                .size(px(30.))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .child(img(image).size(px(26.)).object_fit(ObjectFit::Contain))
                .into_any_element(),
            None => ui::process_avatar(name, p).into_any_element(),
        }
    }

    fn process_action_button(
        &self,
        pid: u32,
        name: &str,
        id_prefix: &str,
        lang: Language,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let session = self.session_for(pid).cloned();
        let live = session
            .as_ref()
            .map(|session| session.state.is_live())
            .unwrap_or(false);
        let injected = session.is_some();
        let failed = session.is_none() && self.injection_failures.contains_key(&pid);
        let is_injecting = self.injecting.contains(&pid);
        let is_unloading = self.unloading.contains(&pid)
            || matches!(
                session.as_ref().map(|s| &s.state),
                Some(SessionState::Unloading)
            );
        if is_unloading {
            return h_flex()
                .items_center()
                .justify_end()
                .child(
                    Button::new(ElementId::Name(
                        format!("{id_prefix}-unloading-{pid}").into(),
                    ))
                    .outline()
                    .small()
                    .label(t(lang, "卸载中", "Unloading"))
                    .loading(true),
                )
                .into_any_element();
        }
        let primary: AnyElement = if live {
            let name_for_stop = name.to_string();
            let stop_id = ElementId::Name(format!("{id_prefix}-stop-{pid}").into());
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
            let name_for_inject = name.to_string();
            let inject_id = ElementId::Name(format!("{id_prefix}-inject-{pid}").into());
            let can_click = !is_injecting;
            Button::new(inject_id)
                .primary()
                .small()
                .label(if failed {
                    t(lang, "重试", "Retry")
                } else {
                    t(lang, "代理", "Proxy")
                })
                .loading(is_injecting)
                .on_click(cx.listener(move |this, _, window, cx| {
                    if can_click {
                        this.inject_process(pid, name_for_inject.clone(), window, cx);
                    }
                }))
                .into_any_element()
        };
        let unload: Option<AnyElement> = injected.then(|| {
            let name_for_unload = name.to_string();
            let unload_id = ElementId::Name(format!("{id_prefix}-unload-{pid}").into());
            let can_click = !is_injecting && !is_unloading;
            Button::new(unload_id)
                .ghost()
                .small()
                .label(t(lang, "卸载", "Unload"))
                .text_color(p.danger)
                .on_click(cx.listener(move |this, _, window, cx| {
                    if can_click {
                        this.unload_process(pid, name_for_unload.clone(), window, cx);
                    }
                }))
                .into_any_element()
        });
        h_flex()
            .items_center()
            .justify_end()
            .gap(px(3.))
            .child(primary)
            .when_some(unload, |el, unload| el.child(unload))
            .into_any_element()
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
        let failure = if session.is_none() {
            self.injection_failures.get(&pid).cloned()
        } else {
            None
        };
        let status = status_chip(state.as_ref(), failure.as_deref(), lang, p);

        let pill = self.egress_pill(
            &proc_info.name,
            ElementId::Name(format!("picker-{pid}").into()),
            lang,
            p,
            cx,
        );

        let action = self.process_action_button(pid, &name, "proc", lang, p, cx);

        let arch = proc_info.arch.label();
        let path_text = match &failure {
            Some(reason) => tf(
                lang,
                || format!("无法注入: {reason}"),
                || format!("Injection failed: {reason}"),
            ),
            None => proc_info
                .path
                .as_deref()
                .unwrap_or(t(lang, "路径不可见", "Path unavailable"))
                .to_string(),
        };
        let path_color = if failure.is_some() {
            p.danger
        } else {
            p.muted_fg
        };
        let avatar = self.process_avatar_for(&name, proc_info.path.as_deref(), p);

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
                            .text_color(path_color)
                            .truncate()
                            .child(path_text),
                    ),
            )
            .child(div().w(px(168.)).flex_none().child(pill))
            .child(
                h_flex()
                    .w(px(118.))
                    .flex_none()
                    .items_center()
                    .child(status),
            )
            .child(
                div()
                    .w(px(116.))
                    .flex_none()
                    .flex()
                    .justify_end()
                    .child(action),
            )
    }

    fn process_group_row(
        &self,
        group: &ProcessGroup,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let lang = self.lang();
        let total = group.processes.len();
        let live = group.live_count(&self.sessions);
        let injected = group
            .processes
            .iter()
            .filter(|proc_info| self.session_for(proc_info.pid).is_some())
            .count();
        let failed = group
            .processes
            .iter()
            .filter(|proc_info| {
                self.session_for(proc_info.pid).is_none()
                    && self.injection_failures.contains_key(&proc_info.pid)
            })
            .count();
        let any_unloading = group.processes.iter().any(|proc_info| {
            self.unloading.contains(&proc_info.pid)
                || matches!(
                    self.session_for(proc_info.pid).map(|s| &s.state),
                    Some(SessionState::Unloading)
                )
        });
        let name = group.name.clone();
        let key_for_open = group.key.clone();
        let key_for_button = group.key.clone();
        let group_live = live > 0;

        let count_chip = ui::neutral_chip(
            tf(
                lang,
                || format!("{total} 个实例"),
                || format!("{total} instances"),
            ),
            p,
        );
        let status: AnyElement = if live > 0 {
            if live == total {
                ui::chip(t(lang, "已代理", "Proxied"), p.success, p).into_any_element()
            } else {
                ui::chip(
                    tf(
                        lang,
                        || format!("已代理 {live}/{total}"),
                        || format!("{live}/{total} proxied"),
                    ),
                    p.success,
                    p,
                )
                .into_any_element()
            }
        } else if any_unloading {
            ui::chip(t(lang, "卸载中", "Unloading"), p.warning, p).into_any_element()
        } else if injected > 0 {
            ui::chip(
                tf(
                    lang,
                    || format!("{injected}/{total} 已注入"),
                    || format!("{injected}/{total} injected"),
                ),
                p.info,
                p,
            )
            .into_any_element()
        } else if failed > 0 {
            ui::chip(
                tf(
                    lang,
                    || format!("{failed}/{total} 无法注入"),
                    || format!("{failed}/{total} failed"),
                ),
                p.danger,
                p,
            )
            .into_any_element()
        } else {
            ui::neutral_chip(t(lang, "未注入", "Not injected"), p).into_any_element()
        };

        let pill = self.egress_pill(
            &group.name,
            ElementId::Name(format!("picker-group-{}", group.key).into()),
            lang,
            p,
            cx,
        );

        let open_modal = move |this: &mut PProxyApp, cx: &mut Context<PProxyApp>| {
            this.process_group_modal = Some(key_for_open.clone());
            cx.notify();
        };
        let open_for_left = open_modal.clone();
        let avatar = self.process_avatar_for(&name, group.path.as_deref(), p);
        let path_text = match &group.path {
            Some(path) if failed > 0 && injected > 0 => tf(
                lang,
                || format!("{path} · {failed} 个辅助进程已跳过"),
                || format!("{path} · {failed} helper process(es) skipped"),
            ),
            Some(path) if failed > 0 => tf(
                lang,
                || format!("{path} · {failed} 个进程无法注入"),
                || format!("{path} · {failed} process(es) failed injection"),
            ),
            Some(path) => path.clone(),
            None if failed > 0 && injected == 0 => group
                .processes
                .iter()
                .find_map(|proc_info| self.injection_failures.get(&proc_info.pid))
                .map(|failure| {
                    tf(
                        lang,
                        || format!("无法注入: {failure}"),
                        || format!("Injection failed: {failure}"),
                    )
                })
                .unwrap_or_else(|| {
                    t(lang, "点击查看全部实例", "Click to view all instances").to_string()
                }),
            None => t(lang, "点击查看全部实例", "Click to view all instances").to_string(),
        };
        let path_color = if failed > 0 && injected == 0 {
            p.danger
        } else {
            p.muted_fg
        };

        h_flex()
            .id(ElementId::Name(format!("proc-group-{}", group.key).into()))
            .w_full()
            .h_full()
            .items_center()
            .gap(px(10.))
            .px(px(10.))
            .rounded(px(7.))
            .when(group_live, |el| el.bg(p.row_active))
            .when(!group_live, |el| el.hover(|style| style.bg(p.list_hover)))
            .child(
                h_flex()
                    .id(ElementId::Name(
                        format!("proc-group-open-{}", group.key).into(),
                    ))
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .items_center()
                    .gap(px(10.))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        open_for_left(this, cx);
                    }))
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
                                    .child(count_chip),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(path_color)
                                    .truncate()
                                    .child(path_text),
                            ),
                    )
                    .child(
                        Icon::new(IconName::ChevronRight)
                            .with_size(px(14.))
                            .text_color(p.muted_fg),
                    ),
            )
            .child(div().w(px(168.)).flex_none().child(pill))
            .child(
                h_flex()
                    .w(px(118.))
                    .flex_none()
                    .items_center()
                    .child(status),
            )
            .child(
                div().w(px(116.)).flex_none().flex().justify_end().child(
                    Button::new(ElementId::Name(
                        format!("proc-group-manage-{}", group.key).into(),
                    ))
                    .outline()
                    .small()
                    .label(t(lang, "查看", "View"))
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.process_group_modal = Some(key_for_button.clone());
                        cx.notify();
                    })),
                ),
            )
    }

    pub fn render_process_group_modal(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let Some(key) = self.process_group_modal.clone() else {
            return div();
        };
        let Some(group) = self.process_group_for(&key) else {
            return div();
        };
        let lang = self.lang();
        let total = group.processes.len();
        let live = group.live_count(&self.sessions);
        let injected = group
            .processes
            .iter()
            .filter(|proc_info| self.session_for(proc_info.pid).is_some())
            .count();
        let failed = group
            .processes
            .iter()
            .filter(|proc_info| {
                self.session_for(proc_info.pid).is_none()
                    && self.injection_failures.contains_key(&proc_info.pid)
            })
            .count();
        let has_injected = injected > 0;
        let egress = self.egress_label(&group.name, lang);
        let subtitle = tf(
            lang,
            || {
                let failed_part = if failed > 0 && has_injected {
                    format!(" · {failed} 个辅助进程已跳过")
                } else if failed > 0 {
                    format!(" · 无法注入 {failed}")
                } else {
                    String::new()
                };
                format!(
                    "{total} 个实例 · 已注入 {injected} · 已代理 {live}{failed_part} · 出口 {egress}"
                )
            },
            || {
                let word = if total == 1 { "instance" } else { "instances" };
                let failed_part = if failed > 0 && has_injected {
                    format!(" · {failed} helper process(es) skipped")
                } else if failed > 0 {
                    format!(" · {failed} failed injection")
                } else {
                    String::new()
                };
                format!(
                    "{total} {word} · {injected} injected · {live} proxied{failed_part} · egress {egress}"
                )
            },
        );

        let close_btn = Button::new("group-modal-close-icon")
            .ghost()
            .small()
            .icon(Icon::new(IconName::Close))
            .on_click(cx.listener(|this, _, _window, cx| {
                this.process_group_modal = None;
                cx.notify();
            }));

        let mut instance_rows: Vec<AnyElement> = Vec::new();
        let mut live_pids: Vec<u32> = Vec::new();
        let mut idle_pids: Vec<u32> = Vec::new();
        let mut injected_pids: Vec<u32> = Vec::new();
        let mut skipped_pids: Vec<u32> = Vec::new();
        let mut any_injecting = false;
        let mut any_unloading = false;
        for proc_info in &group.processes {
            let pid = proc_info.pid;
            let session = self.session_for(pid).cloned();
            let is_live = session.as_ref().map(|s| s.state.is_live()).unwrap_or(false);
            let state = session.as_ref().map(|s| s.state.clone());
            let is_injecting = self.injecting.contains(&pid);
            let is_unloading = self.unloading.contains(&pid)
                || matches!(state.as_ref(), Some(SessionState::Unloading));
            any_injecting |= is_injecting;
            any_unloading |= is_unloading;
            if session.is_some() {
                injected_pids.push(pid);
            }
            let failure = if session.is_none() {
                self.injection_failures.get(&pid).cloned()
            } else {
                None
            };
            // Once the main process (or any sibling) is injected, failures on
            // remaining instances are almost always sandboxed helper processes
            // that do not handle networking. Collapse them into a single
            // neutral "skipped" notice instead of a red wall with retries.
            if has_injected && failure.is_some() {
                skipped_pids.push(pid);
                continue;
            }
            if is_live {
                live_pids.push(pid);
            } else {
                idle_pids.push(pid);
            }
            let status = status_chip(state.as_ref(), failure.as_deref(), lang, p);
            let action = self.process_action_button(pid, &group.name, "group", lang, p, cx);
            let path_text = match &failure {
                Some(reason) => tf(
                    lang,
                    || format!("无法注入: {reason}"),
                    || format!("Injection failed: {reason}"),
                ),
                None => proc_info
                    .path
                    .as_deref()
                    .unwrap_or(t(lang, "路径不可见", "Path unavailable"))
                    .to_string(),
            };
            let path_color = if failure.is_some() {
                p.danger
            } else {
                p.muted_fg
            };
            instance_rows.push(
                h_flex()
                    .id(ElementId::Name(format!("group-instance-{pid}").into()))
                    .w_full()
                    .items_center()
                    .gap(px(10.))
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(p.border)
                    .when(is_live, |el| el.bg(p.row_active))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(3.))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(7.))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_family(p.mono_font.clone())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(p.fg)
                                            .child(format!("PID {pid}")),
                                    )
                                    .child(ui::neutral_chip(proc_info.arch.label(), p)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(path_color)
                                    .truncate()
                                    .child(path_text),
                            ),
                    )
                    .child(h_flex().flex_none().items_center().child(status))
                    .child(
                        div()
                            .w(px(116.))
                            .flex_none()
                            .flex()
                            .justify_end()
                            .child(action),
                    )
                    .into_any_element(),
            );
        }

        if has_injected && !skipped_pids.is_empty() {
            let skipped_count = skipped_pids.len();
            let pid_list = skipped_pids
                .iter()
                .map(|pid| pid.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            instance_rows.push(
                v_flex()
                    .w_full()
                    .gap(px(3.))
                    .px(px(12.))
                    .py(px(10.))
                    .rounded(px(8.))
                    .bg(p.muted)
                    .border_1()
                    .border_color(p.border)
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                Icon::new(IconName::Info)
                                    .with_size(px(14.))
                                    .text_color(p.muted_fg),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(tf(
                                        lang,
                                        || {
                                            format!(
                                                "{skipped_count} 个辅助进程受沙箱/安全策略保护，已跳过"
                                            )
                                        },
                                        || {
                                            format!(
                                                "{skipped_count} helper process(es) skipped (sandbox/security protected)"
                                            )
                                        },
                                    )),
                            ),
                    )
                    .child(
                        div().text_size(px(11.)).text_color(p.muted_fg).child(t(
                            lang,
                            "这些辅助进程不直接处理联网（如浏览器由主进程联网），无需注入也不会重试；技术细节见日志。",
                            "These helper processes do not handle networking (browsers route through the main process), so they are not injected or retried; see Logs for details.",
                        )),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_family(p.mono_font.clone())
                            .text_color(p.muted_fg)
                            .truncate()
                            .child(format!("PID {pid_list}")),
                    )
                    .into_any_element(),
            );
        }

        let name_for_all_inject = group.name.clone();
        let idle_for_all_inject = idle_pids.clone();
        let proxy_all_btn: Option<Button> = (!idle_pids.is_empty()).then(|| {
            Button::new("group-proxy-all")
                .primary()
                .small()
                .label(t(lang, "全部代理", "Proxy all"))
                .loading(any_injecting)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.inject_group(
                        idle_for_all_inject.clone(),
                        name_for_all_inject.clone(),
                        window,
                        cx,
                    );
                }))
        });
        let name_for_all_stop = group.name.clone();
        let live_for_all_stop = live_pids.clone();
        let stop_all_btn: Option<Button> = (!live_pids.is_empty()).then(|| {
            Button::new("group-stop-all")
                .outline()
                .small()
                .label(t(lang, "全部停止", "Stop all"))
                .loading(any_injecting)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.stop_group(
                        live_for_all_stop.clone(),
                        name_for_all_stop.clone(),
                        window,
                        cx,
                    );
                }))
        });

        let name_for_all_unload = group.name.clone();
        let injected_for_all_unload = injected_pids.clone();
        let unload_all_btn: Option<Button> = (!injected_pids.is_empty()).then(|| {
            Button::new("group-unload-all")
                .outline()
                .small()
                .label(t(lang, "全部卸载", "Unload all"))
                .text_color(p.danger)
                .loading(any_unloading)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.unload_group(
                        injected_for_all_unload.clone(),
                        name_for_all_unload.clone(),
                        window,
                        cx,
                    );
                }))
        });

        let body = v_flex()
            .w_full()
            .gap(px(13.))
            .child(
                h_flex()
                    .items_start()
                    .justify_between()
                    .gap(px(12.))
                    .child(ui::modal_title(&group.name, Some(&subtitle), p))
                    .child(close_btn),
            )
            .child(
                v_flex()
                    .id("group-instances-scroll")
                    .w_full()
                    .max_h(px(380.))
                    .overflow_y_scroll()
                    .gap(px(6.))
                    .children(instance_rows),
            )
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .mt(px(2.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .when_some(proxy_all_btn, |el, btn| el.child(btn))
                            .when_some(stop_all_btn, |el, btn| el.child(btn))
                            .when_some(unload_all_btn, |el, btn| el.child(btn)),
                    )
                    .child(
                        Button::new("group-modal-close")
                            .outline()
                            .small()
                            .label(t(lang, "关闭", "Close"))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.process_group_modal = None;
                                cx.notify();
                            })),
                    ),
            );

        ui::modal_overlay(p, 500., body)
    }
}
