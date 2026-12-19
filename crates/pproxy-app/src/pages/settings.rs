//! Settings page: appearance, language, traffic switches, process rules and about.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{Language, ProxyFailurePolicy, Settings, ThemePreference};
use pproxy_injector::process::Arch;

use crate::app::{BypassInputError, PProxyApp, hook_dll_available};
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
                    "外观、语言与流量处理；进程规则请在「规则」页管理",
                    "Appearance, language and traffic handling; manage process rules on the Rules page",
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
                    title: t(lang, "绕过指定内网 / 直连网段", "Bypass configured networks"),
                    desc: t(
                        lang,
                        "开启后，下方直连网段列表中的 IP / CIDR 直接连接；127.0.0.1、::1、localhost 等回环地址始终直连",
                        "When enabled, IPs/CIDRs in the direct-network list below connect directly; loopback addresses (127.0.0.1, ::1, localhost) are always direct",
                    ),
                    checked: settings.bypass_lan,
                },
                p,
                cx,
                |settings, value| settings.bypass_lan = value,
            ))
            .child(self.bypass_editor(p, cx))
            .child(divider(p))
            .child(self.switch_row(
                ToggleRow {
                    id: "auto-inject",
                    title: t(lang, "自动注入进程规则", "Auto-inject process rules"),
                    desc: t(
                        lang,
                        "当匹配规则的可执行文件启动时，自动注入并接入其绑定的出口（仅按 exe 名匹配，不继承子进程）",
                        "Automatically inject matching executables when they start and attach their bound egress (executable name only; child processes are not inherited)",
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

    fn bypass_editor(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let lang = self.lang();
        let settings = &self.config.settings;
        let input = Input::new(&self.bypass_input).w(px(250.)).small();
        let add_btn = Button::new("bypass-add")
            .primary()
            .small()
            .label(t(lang, "添加", "Add"))
            .on_click(cx.listener(|this, _, window, cx| this.add_bypass_cidr(window, cx)));
        let reset_btn = Button::new("bypass-reset")
            .outline()
            .small()
            .label(t(lang, "恢复默认", "Reset defaults"))
            .on_click(cx.listener(|this, _, window, cx| this.reset_bypass_cidrs(window, cx)));

        let error_text: Option<&'static str> = self.bypass_error.map(|err| match err {
            BypassInputError::Empty => t(lang, "请输入 IP 或 CIDR", "Enter an IP address or CIDR"),
            BypassInputError::InvalidAddress => t(lang, "IP 地址格式无效", "Invalid IP address"),
            BypassInputError::InvalidPrefix => t(
                lang,
                "前缀长度无效（IPv4 0-32，IPv6 0-128）",
                "Invalid prefix length (IPv4 0-32, IPv6 0-128)",
            ),
            BypassInputError::Duplicate => t(
                lang,
                "该网段已在列表中",
                "This network is already in the list",
            ),
            BypassInputError::Limit => {
                t(lang, "直连网段最多 256 条", "At most 256 direct networks")
            }
        });

        let mut rows: Vec<AnyElement> = Vec::new();
        for (index, cidr) in settings.bypass_cidrs.iter().enumerate() {
            let remove = Button::new(ElementId::Name(format!("bypass-del-{index}").into()))
                .ghost()
                .small()
                .icon(Icon::new(IconName::Close))
                .tooltip(t(lang, "移除", "Remove"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.remove_bypass_cidr(index, window, cx);
                }));
            rows.push(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .px(px(10.))
                    .py(px(4.))
                    .rounded(px(6.))
                    .bg(p.field)
                    .border_1()
                    .border_color(p.border)
                    .child(
                        div()
                            .font_family(p.mono_font.clone())
                            .text_size(px(12.))
                            .text_color(p.fg)
                            .child(cidr.clone()),
                    )
                    .child(remove)
                    .into_any_element(),
            );
        }

        let list: AnyElement = if settings.bypass_cidrs.is_empty() {
            div()
                .text_size(px(11.5))
                .text_color(p.muted_fg)
                .py(px(4.))
                .child(t(
                    lang,
                    "列表为空：仅固定的回环/特殊地址直连，其余全部走代理",
                    "List is empty: only fixed loopback/special addresses are direct; everything else uses the proxy",
                ))
                .into_any_element()
        } else {
            v_flex().gap(px(4.)).children(rows).into_any_element()
        };

        v_flex()
            .w_full()
            .gap(px(7.))
            .pl(px(2.))
            .pb(px(8.))
            .child(div().text_size(px(11.5)).text_color(p.muted_fg).child(t(
                lang,
                "直连网段（单个 IP 或 CIDR，IPv4 / IPv6）",
                "Direct networks (single IP or CIDR, IPv4 / IPv6)",
            )))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(8.))
                    .child(input)
                    .child(add_btn)
                    .child(reset_btn),
            )
            .when_some(error_text, |el, message| {
                el.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(p.danger)
                        .child(message),
                )
            })
            .when(!settings.bypass_lan, |el| {
                el.child(div().text_size(px(11.5)).text_color(p.warning).child(t(
                    lang,
                    "当前「绕过指定内网 / 直连网段」开关已关闭，下方列表不会生效。",
                    "The bypass switch is off, so the list below is not applied.",
                )))
            })
            .child(list)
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
