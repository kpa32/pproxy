//! Settings page: appearance, language, traffic switches, process rules and about.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{Language, ProxyFailurePolicy, Settings, ThemePreference};
use pproxy_injector::process::Arch;

use crate::app::{PProxyApp, hook_dll_available};
use crate::i18n::t;
use crate::theme::Palette;
use crate::ui;

fn section_heading(title: &str, desc: &str, p: &Palette) -> Div {
    v_flex()
        .gap(px(2.))
        .child(
            div()
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.fg)
                .child(title.to_string()),
        )
        .child(
            div()
                .text_size(px(11.5))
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
        let lang = self.lang();
        let scroll = div()
            .id("settings-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                v_flex()
                    .gap(px(12.))
                    .pb(px(10.))
                    .child(self.card_appearance(p, cx))
                    .child(self.card_traffic(p, cx))
                    .child(self.card_rules(p, cx))
                    .child(self.card_about(p)),
            );
        v_flex()
            .size_full()
            .p(px(22.))
            .gap(px(12.))
            .child(ui::page_header(
                t(lang, "设置", "Settings"),
                t(
                    lang,
                    "外观、语言、流量处理与进程规则",
                    "Appearance, language, traffic handling and process rules",
                ),
                div(),
                p,
            ))
            .child(scroll)
    }

    fn card_appearance(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let current = self.config.settings.theme;
        let mut segments = Vec::new();
        for (index, (pref, label)) in [
            (ThemePreference::System, t(lang, "跟随系统", "System")),
            (ThemePreference::Light, t(lang, "浅色", "Light")),
            (ThemePreference::Dark, t(lang, "深色", "Dark")),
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

        let current_lang = self.config.settings.language;
        let zh_btn =
            ui::segment_button("language-zh", "简体中文", current_lang == Language::ZhCn, p)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.update_settings(window, cx, |settings| {
                        settings.language = Language::ZhCn;
                    });
                }));
        let en_btn = ui::segment_button("language-en", "English", current_lang == Language::En, p)
            .on_click(cx.listener(|this, _, window, cx| {
                this.update_settings(window, cx, |settings| {
                    settings.language = Language::En;
                });
            }));

        ui::card(p)
            .w_full()
            .p(px(16.))
            .flex()
            .flex_col()
            .child(section_heading(
                t(lang, "外观", "Appearance"),
                t(
                    lang,
                    "选择界面主题与语言；跟随系统时会随 Windows 深浅色自动切换",
                    "Choose the interface theme and language; System follows Windows light/dark mode",
                ),
                p,
            ))
            .child(
                h_flex()
                    .mt(px(10.))
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .py(px(6.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(t(lang, "主题", "Theme")),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(3.))
                            .p(px(3.))
                            .rounded(px(7.))
                            .bg(p.muted)
                            .children(segments),
                    ),
            )
            .child(divider(p))
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .py(px(8.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(t(lang, "语言", "Language")),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(3.))
                            .p(px(3.))
                            .rounded(px(7.))
                            .bg(p.muted)
                            .child(zh_btn)
                            .child(en_btn),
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
            .py(px(9.))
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
                            .child(title.to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(p.muted_fg)
                            .child(desc.to_string()),
                    ),
            )
            .child(switch)
    }

    fn card_traffic(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let settings = self.config.settings.clone();
        let current_policy = settings.proxy_failure;
        let block_btn = ui::segment_button(
            "failure-block",
            t(lang, "禁止网络", "Block"),
            current_policy == ProxyFailurePolicy::Block,
            p,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.update_settings(window, cx, |settings| {
                settings.proxy_failure = ProxyFailurePolicy::Block;
            });
        }));
        let direct_btn = ui::segment_button(
            "failure-direct",
            t(lang, "回退直连", "Direct"),
            current_policy == ProxyFailurePolicy::Direct,
            p,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.update_settings(window, cx, |settings| {
                settings.proxy_failure = ProxyFailurePolicy::Direct;
            });
        }));
        let failure_row = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap(px(16.))
            .py(px(9.))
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
                            .child(t(lang, "代理不可用时", "When proxy is unavailable")),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(p.muted_fg)
                            .child(t(
                                lang,
                                "上游代理连不上或握手超时：禁止网络会直接阻断连接，避免本地直连造成 IP/DNS 泄露；回退直连会在冷却后自动重试代理",
                                "If the upstream proxy is unreachable or times out: Block fails closed to avoid IP/DNS leaks; Direct falls back locally and retries the proxy after a cooldown",
                            )),
                    ),
            )
            .child(
                h_flex()
                    .flex_none()
                    .items_center()
                    .gap(px(3.))
                    .p(px(3.))
                    .rounded(px(7.))
                    .bg(p.muted)
                    .child(block_btn)
                    .child(direct_btn),
            );
        let rows = v_flex()
            .mt(px(8.))
            .child(failure_row)
            .child(divider(p))
            .child(self.switch_row(
                ToggleRow {
                    id: "remote-dns",
                    title: t(lang, "远程 DNS 解析", "Remote DNS"),
                    desc: t(
                        lang,
                        "通过代理解析域名（SOCKS5 域名请求 / HTTP CONNECT），本地不发起 DNS 查询，避免 DNS 泄露",
                        "Resolve hostnames through the proxy (SOCKS5 domain request / HTTP CONNECT) without local DNS lookups",
                    ),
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
                    title: t(lang, "代理 UDP 流量", "Proxy UDP traffic"),
                    desc: t(
                        lang,
                        "通过 SOCKS5 UDP ASSOCIATE 转发 UDP 数据报；HTTP 出口或代理不可用时按上方策略处理",
                        "Relay UDP datagrams via SOCKS5 UDP ASSOCIATE; HTTP egress or proxy outage follows the policy above",
                    ),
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
                    title: t(lang, "绕过本地与局域网地址", "Bypass local and LAN addresses"),
                    desc: t(
                        lang,
                        "127.0.0.1、192.168.x.x 等地址直接连接，避免破坏本机与内网通信",
                        "Connect to 127.0.0.1, 192.168.x.x and other private addresses directly",
                    ),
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
                    title: t(lang, "自动注入进程规则", "Auto-inject process rules"),
                    desc: t(
                        lang,
                        "当匹配规则的可执行文件启动时，自动注入并接入其绑定的出口",
                        "Automatically inject matching executables when they start and attach their bound egress",
                    ),
                    checked: settings.auto_inject,
                },
                p,
                cx,
                |settings, value| settings.auto_inject = value,
            ));
        ui::card(p)
            .w_full()
            .p(px(16.))
            .flex()
            .flex_col()
            .child(section_heading(
                t(lang, "流量处理", "Traffic"),
                t(
                    lang,
                    "控制 Hook 如何转发目标进程的连接与域名解析",
                    "Control how the hook routes connections and DNS lookups of target processes",
                ),
                p,
            ))
            .child(rows)
    }

    fn card_rules(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let rules = self.config.rules.clone();
        let content: AnyElement = if rules.is_empty() {
            v_flex()
                .items_center()
                .gap(px(4.))
                .py(px(18.))
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(p.muted_fg)
                        .child(t(lang, "暂无进程规则", "No process rules yet")),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(p.muted_fg)
                        .child(t(
                            lang,
                            "在「进程」页为进程选择出口并开启代理后，这里会自动保存绑定",
                            "Choose an egress and enable proxying on the Processes page to save a binding here",
                        )),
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
                    .label(t(lang, "删除", "Delete"))
                    .text_color(p.danger)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.remove_rule(&name_for_delete, window, cx);
                    }));
                let target_line: AnyElement = match profile_name {
                    Some(profile_name) => div()
                        .text_size(px(11.5))
                        .text_color(p.muted_fg)
                        .child(match lang {
                            Language::ZhCn => format!("出口 · {profile_name}"),
                            Language::En => format!("Egress · {profile_name}"),
                        })
                        .into_any_element(),
                    None => div()
                        .text_size(px(11.5))
                        .text_color(p.danger)
                        .child(t(lang, "绑定的出口已被删除", "Bound egress was deleted"))
                        .into_any_element(),
                };
                items.push(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(10.))
                        .py(px(8.))
                        .when(index > 0, |el| el.border_t_1().border_color(p.border))
                        .child(
                            div()
                                .size(px(26.))
                                .flex_none()
                                .rounded(px(6.))
                                .bg(p.field)
                                .border_1()
                                .border_color(p.border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    Icon::new(IconName::Cpu)
                                        .with_size(px(13.))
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
                                        .text_size(px(12.5))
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
                                .child(div().text_size(px(11.)).text_color(p.muted_fg).child(t(
                                    lang,
                                    "自动注入",
                                    "Auto-inject",
                                )))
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
            .p(px(16.))
            .flex()
            .flex_col()
            .child(section_heading(
                t(lang, "进程规则", "Process rules"),
                t(
                    lang,
                    "按可执行文件名保存的出口绑定；开启自动注入后，进程启动时会自动接入代理",
                    "Egress bindings saved by executable name; auto-inject attaches matching processes on start",
                ),
                p,
            ))
            .child(content)
    }

    fn card_about(&self, p: &Palette) -> Div {
        let lang = self.lang();
        let x64_ready = hook_dll_available(Arch::X64);
        let x86_ready =
            hook_dll_available(Arch::X86) && pproxy_injector::hook_dll::wow64_helper_path().is_ok();
        let info_row = |label: &str, value: AnyElement| -> Div {
            h_flex()
                .w_full()
                .items_center()
                .gap(px(16.))
                .py(px(7.))
                .child(
                    div()
                        .w(px(88.))
                        .flex_none()
                        .text_size(px(11.5))
                        .text_color(p.muted_fg)
                        .child(label.to_string()),
                )
                .child(div().flex_1().min_w_0().child(value))
        };
        let hook_chips = h_flex()
            .gap(px(6.))
            .child(if x64_ready {
                ui::chip(
                    t(
                        lang,
                        "64 位 Hook 已就绪 · pproxy_hook_x64.dll",
                        "64-bit hook ready · pproxy_hook_x64.dll",
                    ),
                    p.success,
                    p,
                )
            } else {
                ui::chip(
                    t(
                        lang,
                        "缺少 pproxy_hook_x64.dll",
                        "Missing pproxy_hook_x64.dll",
                    ),
                    p.danger,
                    p,
                )
            })
            .child(if x86_ready {
                ui::chip(
                    t(lang, "32 位注入支持已就绪", "32-bit injection ready"),
                    p.success,
                    p,
                )
            } else {
                ui::neutral_chip(
                    t(
                        lang,
                        "未安装 32 位注入组件",
                        "32-bit injection components missing",
                    ),
                    p,
                )
            });
        let config_path = self.engine.config_path().display().to_string();
        ui::card(p)
            .w_full()
            .p(px(16.))
            .flex()
            .flex_col()
            .child(section_heading(
                t(lang, "关于", "About"),
                t(
                    lang,
                    "PProxy 按进程代理工具",
                    "PProxy — per-process proxy tool",
                ),
                p,
            ))
            .child(
                v_flex()
                    .mt(px(6.))
                    .child(info_row(
                        t(lang, "版本", "Version"),
                        div()
                            .text_size(px(12.5))
                            .text_color(p.fg)
                            .child(format!("PProxy v{}", env!("CARGO_PKG_VERSION")))
                            .into_any_element(),
                    ))
                    .child(divider(p))
                    .child(info_row(
                        t(lang, "注入组件", "Components"),
                        hook_chips.into_any_element(),
                    ))
                    .child(divider(p))
                    .child(info_row(
                        t(lang, "配置文件", "Config file"),
                        div()
                            .text_size(px(11.5))
                            .font_family(p.mono_font.clone())
                            .text_color(p.muted_fg)
                            .truncate()
                            .child(config_path)
                            .into_any_element(),
                    ))
                    .child(divider(p))
                    .child(info_row(
                        t(lang, "工作原理", "How it works"),
                        div()
                            .text_size(px(11.5))
                            .text_color(p.muted_fg)
                            .child(t(
                                lang,
                                "向目标进程注入一次轻量常驻 Hook DLL，在 Winsock 层拦截 TCP / UDP / DNS；停止代理仅暂停转发而保持 Hook 常驻，PProxy 退出或重启后可自动重连；无需虚拟网卡或系统代理。",
                                "Inject a lightweight resident hook DLL once per process to intercept TCP / UDP / DNS at the Winsock layer. Stopping only pauses routing while the hook stays resident, so PProxy can reconnect after any restart — no virtual NIC or system proxy required.",
                            ))
                            .into_any_element(),
                    )),
            )
    }
}
