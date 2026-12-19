//! Rules page: bind executable names to egress profiles ahead of time.
//!
//! Rules are persisted by executable file name, so they can be created while
//! the target application is not running; the watcher auto-injects matching
//! processes when they start. Child processes are never inherited implicitly.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::Language;
use pproxy_injector::ProcessInfo;

use crate::app::{PProxyApp, ProfilePicker};
use crate::i18n::{t, tf};
use crate::theme::Palette;
use crate::ui;

impl PProxyApp {
    pub fn render_rules(&self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let lang = self.lang();
        let new_btn = Button::new("new-rule")
            .primary()
            .label(t(lang, "新建规则", "New Rule"))
            .icon(Icon::new(IconName::Plus))
            .on_click(cx.listener(|this, _, window, cx| this.open_rule_form(window, cx)));

        let header = ui::page_header(
            t(lang, "进程规则", "Process Rules"),
            t(
                lang,
                "按可执行文件名预先绑定出口：程序未启动时也可保存，启动后自动注入；仅匹配该 exe，不自动接管子进程",
                "Bind an executable name to an egress ahead of time: save before the app runs and inject on launch. Matches this exe only — child processes are not inherited",
            ),
            new_btn,
            p,
        );

        let auto_banner = (!self.config.settings.auto_inject).then(|| {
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
                .child(
                    div().flex_1().text_size(px(12.5)).text_color(p.fg).child(t(
                        lang,
                        "设置中的「自动注入进程规则」总开关已关闭，规则不会随程序启动自动生效。",
                        "The global \"Auto-inject process rules\" switch is off in Settings, so rules will not inject on launch.",
                    )),
                )
                .child(
                    Button::new("rule-enable-auto")
                        .primary()
                        .small()
                        .label(t(lang, "开启自动注入", "Enable auto-inject"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.update_settings(window, cx, |settings| {
                                settings.auto_inject = true;
                            });
                        })),
                )
        });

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
            .child(div().flex_1().child(t(lang, "可执行文件", "Executable")))
            .child(
                div()
                    .w(px(150.))
                    .flex_none()
                    .child(t(lang, "出口", "Egress")),
            )
            .child(
                div()
                    .w(px(112.))
                    .flex_none()
                    .child(t(lang, "运行状态", "Status")),
            )
            .child(div().w(px(80.)).flex_none().text_right().child(t(
                lang,
                "自动注入",
                "Auto-inject",
            )))
            .child(
                div()
                    .w(px(64.))
                    .flex_none()
                    .text_right()
                    .child(t(lang, "操作", "Action")),
            );

        let rules = self.config.rules.clone();
        let list_body: AnyElement = if rules.is_empty() {
            let create_btn = Button::new("new-rule-empty")
                .primary()
                .small()
                .label(t(lang, "新建规则", "New Rule"))
                .icon(Icon::new(IconName::Plus))
                .on_click(cx.listener(|this, _, window, cx| this.open_rule_form(window, cx)));
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(7.))
                .py(px(48.))
                .child(
                    div()
                        .size(px(46.))
                        .rounded(px(12.))
                        .bg(p.field)
                        .border_1()
                        .border_color(p.border)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            Icon::new(IconName::ListChecks)
                                .with_size(px(21.))
                                .text_color(p.muted_fg),
                        ),
                )
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.fg)
                        .child(t(lang, "还没有进程规则", "No process rules yet")),
                )
                .child(
                    div()
                        .max_w(px(430.))
                        .text_size(px(12.))
                        .text_color(p.muted_fg)
                        .child(t(
                            lang,
                            "输入可执行文件名（如 firefox.exe）并选择出口。即使程序当前未运行，启动后也会自动注入。",
                            "Enter an executable name (e.g. firefox.exe) and choose an egress. It will be injected automatically when launched, even if it is not running now.",
                        )),
                )
                .child(div().mt(px(4.)).child(create_btn))
                .into_any_element()
        } else {
            let mut rows: Vec<AnyElement> = Vec::new();
            for (index, rule) in rules.iter().enumerate() {
                let name = rule.process_name.clone();
                let matching: Vec<&ProcessInfo> = self
                    .processes
                    .iter()
                    .filter(|proc_info| proc_info.name.eq_ignore_ascii_case(&name))
                    .collect();
                let running = matching.len();
                let live = matching
                    .iter()
                    .filter(|proc_info| {
                        self.session_for(proc_info.pid)
                            .map(|session| session.state.is_live())
                            .unwrap_or(false)
                    })
                    .count();
                let injected = matching
                    .iter()
                    .filter(|proc_info| self.session_for(proc_info.pid).is_some())
                    .count();
                let failed = matching
                    .iter()
                    .filter(|proc_info| {
                        self.session_for(proc_info.pid).is_none()
                            && self.injection_failures.contains_key(&proc_info.pid)
                    })
                    .count();
                let first_path = matching.iter().find_map(|proc_info| proc_info.path.clone());
                let icon_image = first_path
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

                let subtitle: String = match first_path {
                    Some(path) if failed > 0 && injected == 0 && live == 0 => tf(
                        lang,
                        || format!("{path} · {failed} 个进程无法注入"),
                        || format!("{path} · {failed} process(es) failed injection"),
                    ),
                    Some(path) if failed > 0 => tf(
                        lang,
                        || format!("{path} · {failed} 个辅助进程已跳过"),
                        || format!("{path} · {failed} helper process(es) skipped"),
                    ),
                    Some(path) => path,
                    None if rule.auto_inject => t(
                        lang,
                        "程序未运行 · 启动时将自动注入",
                        "Not running · auto-inject on launch",
                    )
                    .to_string(),
                    None => t(lang, "程序未运行", "Not running").to_string(),
                };

                let bound = self.config.profile(&rule.profile_id);
                let pill_label = match bound {
                    Some(profile) => profile.name.clone(),
                    None => t(lang, "出口不存在", "Egress missing").to_string(),
                };
                let pill_color = if bound.is_some() { p.fg } else { p.danger };
                let name_for_pick = name.clone();
                let pill = h_flex()
                    .id(ElementId::Name(format!("rule-picker-{index}").into()))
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
                            process_name: name_for_pick.clone(),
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

                let status: AnyElement = if running == 0 {
                    ui::neutral_chip(t(lang, "未运行", "Not running"), p).into_any_element()
                } else if live > 0 {
                    ui::chip(
                        tf(
                            lang,
                            || format!("{live}/{running} 已代理"),
                            || format!("{live}/{running} proxied"),
                        ),
                        p.success,
                        p,
                    )
                    .into_any_element()
                } else if injected > 0 {
                    ui::chip(
                        tf(
                            lang,
                            || format!("{injected}/{running} 已注入"),
                            || format!("{injected}/{running} injected"),
                        ),
                        p.info,
                        p,
                    )
                    .into_any_element()
                } else if failed > 0 {
                    ui::chip(
                        tf(
                            lang,
                            || format!("{failed}/{running} 无法注入"),
                            || format!("{failed}/{running} failed"),
                        ),
                        p.danger,
                        p,
                    )
                    .into_any_element()
                } else {
                    ui::neutral_chip(
                        tf(
                            lang,
                            || format!("运行中 {running}"),
                            || format!("Running {running}"),
                        ),
                        p,
                    )
                    .into_any_element()
                };

                let name_for_switch = name.clone();
                let switch = Switch::new(ElementId::Name(format!("rule-auto-{index}").into()))
                    .checked(rule.auto_inject)
                    .on_change(cx.listener(move |this, next: &bool, window, cx| {
                        this.toggle_rule_auto(&name_for_switch, *next, window, cx);
                    }));
                let name_for_delete = name.clone();
                let delete = Button::new(ElementId::Name(format!("rule-del-{index}").into()))
                    .ghost()
                    .small()
                    .label(t(lang, "删除", "Delete"))
                    .text_color(p.danger)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.remove_rule(&name_for_delete, window, cx);
                    }));

                rows.push(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(10.))
                        .h(px(52.))
                        .px(px(10.))
                        .rounded(px(7.))
                        .when(live > 0, |el| el.bg(p.row_active))
                        .when(live == 0, |el| el.hover(|style| style.bg(p.list_hover)))
                        .child(avatar)
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(1.))
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(p.fg)
                                        .truncate()
                                        .child(name),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(p.muted_fg)
                                        .truncate()
                                        .child(subtitle),
                                ),
                        )
                        .child(div().w(px(150.)).flex_none().child(pill))
                        .child(
                            h_flex()
                                .w(px(112.))
                                .flex_none()
                                .items_center()
                                .child(status),
                        )
                        .child(h_flex().w(px(80.)).flex_none().justify_end().child(switch))
                        .child(h_flex().w(px(64.)).flex_none().justify_end().child(delete))
                        .into_any_element(),
                );
            }
            v_flex()
                .id("rules-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(6.))
                .gap(px(1.))
                .children(rows)
                .into_any_element()
        };

        let footer = h_flex()
            .flex_none()
            .px(px(16.))
            .py(px(7.))
            .border_t_1()
            .border_color(p.border)
            .text_size(px(11.))
            .text_color(p.muted_fg)
            .child(match lang {
                Language::ZhCn => format!(
                    "共 {} 条规则 · 只按可执行文件名精确匹配，子进程请单独添加规则",
                    self.config.rules.len()
                ),
                Language::En => {
                    let count = self.config.rules.len();
                    let word = if count == 1 { "rule" } else { "rules" };
                    format!(
                        "{count} {word} · matched by executable name only; add a separate rule for child processes"
                    )
                }
            });

        v_flex()
            .size_full()
            .p(px(22.))
            .gap(px(12.))
            .child(header)
            .when_some(auto_banner, |el, banner| el.child(banner))
            .child(
                ui::card(p)
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(column_header)
                    .child(list_body)
                    .child(footer),
            )
    }

    pub fn render_rule_form_modal(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let Some(form) = self.rule_form.as_ref() else {
            return div();
        };
        let lang = self.lang();
        let selected_id = form.profile_id.clone();
        let auto_inject = form.auto_inject;
        let error = form.error.clone();
        let profiles = self.config.profiles.clone();

        let close_btn = Button::new("rule-form-close")
            .ghost()
            .small()
            .icon(Icon::new(IconName::Close))
            .on_click(cx.listener(|this, _, _window, cx| this.close_rule_form(cx)));

        let profile_list: AnyElement = if profiles.is_empty() {
            v_flex()
                .w_full()
                .items_center()
                .gap(px(8.))
                .py(px(14.))
                .px(px(12.))
                .rounded(px(8.))
                .bg(p.muted)
                .border_1()
                .border_color(p.border)
                .child(div().text_size(px(12.5)).text_color(p.muted_fg).child(t(
                    lang,
                    "还没有出口配置，请先创建一个出口",
                    "No proxies yet — create an egress first",
                )))
                .child(
                    Button::new("rule-form-new-profile")
                        .primary()
                        .small()
                        .label(t(lang, "新建出口", "New Proxy"))
                        .icon(Icon::new(IconName::Plus))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_profile_form(None, window, cx);
                        })),
                )
                .into_any_element()
        } else {
            let mut rows: Vec<AnyElement> = Vec::new();
            for (index, profile) in profiles.iter().enumerate() {
                let is_selected = selected_id.as_deref() == Some(profile.id.as_str());
                let profile_id = profile.id.clone();
                rows.push(
                    h_flex()
                        .id(ElementId::Name(format!("rule-profile-{index}").into()))
                        .w_full()
                        .items_center()
                        .gap(px(10.))
                        .px(px(11.))
                        .py(px(8.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(if is_selected { p.accent_text } else { p.border })
                        .when(is_selected, |el| el.bg(p.accent_soft))
                        .cursor_pointer()
                        .hover(|style| style.bg(p.list_hover))
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            if let Some(form) = this.rule_form.as_mut() {
                                form.profile_id = Some(profile_id.clone());
                                form.error = None;
                            }
                            cx.notify();
                        }))
                        .child(Icon::new(IconName::Globe).with_size(px(15.)).text_color(
                            if is_selected {
                                p.accent_text
                            } else {
                                p.muted_fg
                            },
                        ))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(1.))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(p.fg)
                                        .truncate()
                                        .child(profile.name.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(p.muted_fg)
                                        .truncate()
                                        .child(format!(
                                            "{} · {}",
                                            profile.protocol.label(),
                                            profile.host_port()
                                        )),
                                ),
                        )
                        .when(is_selected, |el| {
                            el.child(
                                Icon::new(IconName::Check)
                                    .with_size(px(15.))
                                    .text_color(p.accent_text),
                            )
                        })
                        .into_any_element(),
                );
            }
            v_flex()
                .id("rule-profiles-scroll")
                .w_full()
                .max_h(px(180.))
                .overflow_y_scroll()
                .gap(px(5.))
                .children(rows)
                .into_any_element()
        };

        let switch_id = ElementId::Name("rule-form-auto".into());
        let auto_switch = Switch::new(switch_id)
            .checked(auto_inject)
            .on_change(cx.listener(|this, next: &bool, _window, cx| {
                if let Some(form) = this.rule_form.as_mut() {
                    form.auto_inject = *next;
                }
                cx.notify();
            }));

        let body = v_flex()
            .w_full()
            .gap(px(13.))
            .child(
                h_flex()
                    .items_start()
                    .justify_between()
                    .child(ui::modal_title(
                        t(lang, "新建规则", "New Rule"),
                        Some(t(
                            lang,
                            "按可执行文件名预先绑定出口，程序未启动也可以保存",
                            "Bind an executable name to an egress ahead of time, even before it runs",
                        )),
                        p,
                    ))
                    .child(close_btn),
            )
            .child(
                v_flex()
                    .gap(px(5.))
                    .child(ui::form_field(
                        t(lang, "可执行文件名", "Executable name"),
                        Input::new(&form.process_name).w_full(),
                        p,
                    ))
                    .child(div().text_size(px(11.)).text_color(p.muted_fg).child(t(
                        lang,
                        "只填文件名（不区分大小写），不需要写路径；不会自动接管子进程，需要时请为子进程单独添加规则。",
                        "File name only (case-insensitive), no path. Child processes are not inherited — add a rule for them separately if needed.",
                    ))),
            )
            .child(ui::form_field(
                t(lang, "出口", "Egress"),
                profile_list,
                p,
            ))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .py(px(4.))
                    .child(
                        v_flex()
                            .gap(px(2.))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(t(lang, "启动时自动注入", "Auto-inject on launch")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(p.muted_fg)
                                    .child(t(
                                        lang,
                                        "程序启动后自动注入并接入所选出口（需开启设置的自动注入总开关）",
                                        "Inject matching processes on start and attach the chosen egress (global auto-inject must be on)",
                                    )),
                            ),
                    )
                    .child(auto_switch),
            )
            .when_some(error, |el, err| el.child(ui::error_banner(&err, p)))
            .child(
                h_flex()
                    .justify_end()
                    .gap(px(8.))
                    .mt(px(2.))
                    .child(
                        Button::new("rule-form-cancel")
                            .outline()
                            .label(t(lang, "取消", "Cancel"))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.close_rule_form(cx);
                            })),
                    )
                    .child(
                        Button::new("rule-form-save")
                            .primary()
                            .label(t(lang, "保存", "Save"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save_rule_form(window, cx);
                            })),
                    ),
            );

        ui::modal_overlay(p, 460., body)
    }
}
