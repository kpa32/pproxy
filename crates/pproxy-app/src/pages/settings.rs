//! Settings page: appearance, traffic switches, process rules and about.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{Settings, ThemePreference};
use pproxy_injector::process::Arch;

use crate::app::{PProxyApp, hook_dll_available};
use crate::theme::{Palette, brand};
use crate::ui;

fn section_heading(title: &str, desc: &str, p: &Palette) -> Div {
    v_flex()
        .gap(px(2.))
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.fg)
                .child(title.to_string()),
        )
        .child(
            div()
                .text_xs()
                .text_color(p.muted_fg)
                .child(desc.to_string()),
        )
}

fn divider(p: &Palette) -> Div {
    div().h(px(1.)).w_full().bg(p.border)
}

struct ToggleRow<'a> {
    id: &'static str,
    title: &'a str,
    desc: &'a str,
    checked: bool,
}

impl PProxyApp {
    pub fn render_settings(&self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let scroll = div()
            .id("settings-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .gap(px(14.))
                    .pb(px(10.))
                    .child(self.card_appearance(p, cx))
                    .child(self.card_traffic(p, cx))
                    .child(self.card_rules(p, cx))
                    .child(self.card_about(p)),
            );
        v_flex()
            .size_full()
            .p(px(24.))
            .gap(px(16.))
            .child(ui::page_header(
                "设置",
                "外观、流量处理与进程规则",
                div(),
                p,
            ))
            .child(scroll)
    }

    fn card_appearance(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let current = self.config.settings.theme;
        let mut segments = Vec::new();
        for (index, (pref, label)) in [
            (ThemePreference::System, "跟随系统"),
            (ThemePreference::Light, "浅色"),
            (ThemePreference::Dark, "深色"),
        ]
        .into_iter()
        .enumerate()
        {
            let selected = current == pref;
            let button = ui::segment_button(
                ElementId::Name(format!("theme-{index}").into()),
                label,
                selected,
                p,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.update_settings(window, cx, move |settings| {
                    settings.theme = pref;
                });
            }));
            segments.push(button);
        }
        ui::card(p)
            .w_full()
            .p(px(18.))
            .flex()
            .flex_col()
            .child(section_heading(
                "外观",
                "选择界面主题；跟随系统时会随 Windows 深浅色自动切换",
                p,
            ))
            .child(
                h_flex()
                    .mt(px(12.))
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child("主题"),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(4.))
                            .p(px(3.))
                            .rounded(px(9.))
                            .bg(p.muted)
                            .children(segments),
                    ),
            )
    }

    fn switch_row<F>(
        &self,
        row: ToggleRow<'_>,
        p: &Palette,
        cx: &mut Context<Self>,
        on_change: F,
    ) -> Div
    where
        F: Fn(&mut Settings, bool) + 'static,
    {
        let ToggleRow {
            id,
            title,
            desc,
            checked,
        } = row;
        let on_change = std::rc::Rc::new(on_change);
        let switch = Switch::new(ElementId::Name(format!("switch-{id}").into()))
            .checked(checked)
            .on_change(cx.listener(move |this, next: &bool, window, cx| {
                let value = *next;
                let on_change = on_change.clone();
                this.update_settings(window, cx, move |settings| on_change(settings, value));
            }));
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap(px(16.))
            .py(px(10.))
            .child(
                v_flex()
                    .gap(px(2.))
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(title.to_string()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.muted_fg)
                            .child(desc.to_string()),
                    ),
            )
            .child(switch)
    }

    fn card_traffic(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let settings = self.config.settings.clone();
        let rows = v_flex()
            .mt(px(8.))
            .child(self.switch_row(
                ToggleRow {
                    id: "remote-dns",
                    title: "远程 DNS 解析",
                    desc: "通过代理解析域名（SOCKS5 域名请求 / HTTP CONNECT），本地不发起 DNS 查询，避免 DNS 泄露",
                    checked: settings.remote_dns,
                },
                p,
                cx,
                |settings, value| settings.remote_dns = value,
            ))
            .child(divider(p))
            .child(self.switch_row(
                ToggleRow {
                    id: "proxy-udp",
                    title: "代理 UDP 流量",
                    desc: "通过 SOCKS5 UDP ASSOCIATE 转发 UDP 数据报；HTTP 出口不支持时自动回退直连",
                    checked: settings.proxy_udp,
                },
                p,
                cx,
                |settings, value| settings.proxy_udp = value,
            ))
            .child(divider(p))
            .child(self.switch_row(
                ToggleRow {
                    id: "bypass-lan",
                    title: "绕过本地与局域网地址",
                    desc: "127.0.0.1、192.168.x.x 等地址直接连接，避免破坏本机与内网通信",
                    checked: settings.bypass_lan,
                },
                p,
                cx,
                |settings, value| settings.bypass_lan = value,
            ))
            .child(divider(p))
            .child(self.switch_row(
                ToggleRow {
                    id: "auto-inject",
                    title: "自动注入进程规则",
                    desc: "当匹配规则的可执行文件启动时，自动注入并接入其绑定的出口",
                    checked: settings.auto_inject,
                },
                p,
                cx,
                |settings, value| settings.auto_inject = value,
            ));
        ui::card(p)
            .w_full()
            .p(px(18.))
            .flex()
            .flex_col()
            .child(section_heading(
                "流量处理",
                "控制 Hook 如何转发目标进程的连接与域名解析",
                p,
            ))
            .child(rows)
    }

    fn card_rules(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let rules = self.config.rules.clone();
        let content: AnyElement = if rules.is_empty() {
            v_flex()
                .items_center()
                .gap(px(4.))
                .py(px(20.))
                .child(div().text_sm().text_color(p.muted_fg).child("暂无进程规则"))
                .child(
                    div()
                        .text_xs()
                        .text_color(p.muted_fg)
                        .child("在「进程」页为进程选择出口并开启代理后，这里会自动保存绑定"),
                )
                .into_any_element()
        } else {
            let mut items: Vec<AnyElement> = Vec::new();
            for (index, rule) in rules.iter().enumerate() {
                let profile_name = self
                    .config
                    .profile(&rule.profile_id)
                    .map(|profile| profile.name.clone());
                let name = rule.process_name.clone();
                let name_for_switch = name.clone();
                let name_for_delete = name.clone();
                let switch = Switch::new(ElementId::Name(format!("rule-auto-{index}").into()))
                    .checked(rule.auto_inject)
                    .on_change(cx.listener(move |this, next: &bool, window, cx| {
                        this.toggle_rule_auto(&name_for_switch, *next, window, cx);
                    }));
                let delete = Button::new(ElementId::Name(format!("rule-del-{index}").into()))
                    .ghost()
                    .small()
                    .label("删除")
                    .text_color(p.danger)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.remove_rule(&name_for_delete, window, cx);
                    }));
                let target_line: AnyElement = match profile_name {
                    Some(profile_name) => div()
                        .text_xs()
                        .text_color(p.muted_fg)
                        .child(format!("出口 · {profile_name}"))
                        .into_any_element(),
                    None => div()
                        .text_xs()
                        .text_color(p.danger)
                        .child("绑定的出口已被删除")
                        .into_any_element(),
                };
                items.push(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(12.))
                        .py(px(9.))
                        .when(index > 0, |el| el.border_t_1().border_color(p.border))
                        .child(
                            div()
                                .size(px(28.))
                                .flex_none()
                                .rounded(px(8.))
                                .bg(p.muted)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    Icon::new(IconName::Cpu)
                                        .with_size(px(14.))
                                        .text_color(p.muted_fg),
                                ),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(1.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(p.fg)
                                        .truncate()
                                        .child(name),
                                )
                                .child(target_line),
                        )
                        .child(
                            h_flex()
                                .flex_none()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(p.muted_fg)
                                        .child("自动注入"),
                                )
                                .child(switch)
                                .child(delete),
                        )
                        .into_any_element(),
                );
            }
            v_flex().mt(px(6.)).children(items).into_any_element()
        };
        ui::card(p)
            .w_full()
            .p(px(18.))
            .flex()
            .flex_col()
            .child(section_heading(
                "进程规则",
                "按可执行文件名保存的出口绑定；开启自动注入后，进程启动时会自动接入代理",
                p,
            ))
            .child(content)
    }

    fn card_about(&self, p: &Palette) -> Div {
        let x64_ready = hook_dll_available(Arch::X64);
        let x86_ready =
            hook_dll_available(Arch::X86) && pproxy_injector::hook_dll::wow64_helper_path().is_ok();
        let info_row = |label: &str, value: AnyElement| -> Div {
            h_flex()
                .w_full()
                .items_center()
                .gap(px(16.))
                .py(px(8.))
                .child(
                    div()
                        .w(px(92.))
                        .flex_none()
                        .text_xs()
                        .text_color(p.muted_fg)
                        .child(label.to_string()),
                )
                .child(div().flex_1().min_w_0().child(value))
        };
        let hook_chips = h_flex()
            .gap(px(6.))
            .child(if x64_ready {
                ui::chip("64 位 Hook 已就绪 · pproxy_hook_x64.dll", p.success, p)
            } else {
                ui::chip("缺少 pproxy_hook_x64.dll", p.danger, p)
            })
            .child(if x86_ready {
                ui::chip("32 位注入支持已就绪", p.success, p)
            } else {
                ui::neutral_chip("未安装 32 位注入组件", p)
            });
        let config_path = self.engine.config_path().display().to_string();
        ui::card(p)
            .w_full()
            .p(px(18.))
            .flex()
            .flex_col()
            .child(section_heading("关于", "PProxy 按进程代理工具", p))
            .child(
                v_flex()
                    .mt(px(6.))
                    .child(info_row(
                        "版本",
                        div()
                            .text_sm()
                            .text_color(p.fg)
                            .child(format!("PProxy v{}", env!("CARGO_PKG_VERSION")))
                            .into_any_element(),
                    ))
                    .child(divider(p))
                    .child(info_row(
                        "注入组件",
                        hook_chips.into_any_element(),
                    ))
                    .child(divider(p))
                    .child(info_row(
                        "配置文件",
                        div()
                            .text_xs()
                            .font_family(p.mono_font.clone())
                            .text_color(p.muted_fg)
                            .truncate()
                            .child(config_path)
                            .into_any_element(),
                    ))
                    .child(divider(p))
                    .child(info_row(
                        "工作原理",
                        div()
                            .text_xs()
                            .text_color(p.muted_fg)
                            .child(
                                "向目标进程注入轻量 Hook DLL，在 Winsock 层拦截 TCP / UDP / DNS 调用，并通过 SOCKS5 或 HTTP 出口转发；停止代理时自动卸载 Hook，无需虚拟网卡或系统代理。",
                            )
                            .into_any_element(),
                    )),
            )
    }
}

#[allow(dead_code)]
fn _brand_used() -> Hsla {
    brand()
}
