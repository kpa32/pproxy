//! Connection monitor page: live proxied connections, recent routing
//! decisions and cumulative traffic counters.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::Button;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{ConnectionProtocol, ConnectionReason, ConnectionRoute, Language, now_unix_ms};
use pproxy_injector::ConnectionInfo;

use crate::app::PProxyApp;
use crate::connection_view::{format_bytes, format_duration, format_rate, format_target};
use crate::i18n::t;
use crate::theme::Palette;
use crate::ui;

const CONNECTION_ROW_HEIGHT: f32 = 50.0;

fn route_label(route: ConnectionRoute, lang: Language) -> &'static str {
    match route {
        ConnectionRoute::Proxy => t(lang, "代理", "Proxy"),
        ConnectionRoute::Direct => t(lang, "直连", "Direct"),
        ConnectionRoute::Blocked => t(lang, "阻断", "Blocked"),
        ConnectionRoute::Failed => t(lang, "失败", "Failed"),
    }
}

fn route_color(route: ConnectionRoute, p: &Palette) -> Hsla {
    match route {
        ConnectionRoute::Proxy => p.success,
        ConnectionRoute::Direct => p.info,
        ConnectionRoute::Blocked => p.warning,
        ConnectionRoute::Failed => p.danger,
    }
}

fn reason_text(reason: ConnectionReason, detail: &str, lang: Language) -> String {
    let base = match reason {
        ConnectionReason::Loopback => t(lang, "回环地址", "Loopback address"),
        ConnectionReason::SpecialAddress => t(lang, "特殊地址直连", "Special-purpose address"),
        ConnectionReason::DirectCidr => t(lang, "匹配直连网段", "Matched direct network"),
        ConnectionReason::FallbackDirect => t(
            lang,
            "代理不可用，回退直连",
            "Proxy unavailable — direct fallback",
        ),
        ConnectionReason::UdpDisabled => t(lang, "UDP 代理已关闭", "UDP proxying disabled"),
        ConnectionReason::UdpUnsupported => {
            t(lang, "出口不支持 UDP", "Egress does not support UDP")
        }
        ConnectionReason::ProxyBlocked => {
            t(lang, "代理不可用，已阻断", "Proxy unavailable — blocked")
        }
        ConnectionReason::HandshakeFailed => t(lang, "代理握手失败", "Proxy handshake failed"),
        ConnectionReason::ConnectFailed => t(lang, "连接代理失败", "Failed to connect to proxy"),
        ConnectionReason::SessionEnded => t(lang, "代理会话结束", "Proxy session ended"),
        ConnectionReason::Disabled => t(lang, "代理已暂停", "Proxying paused"),
        ConnectionReason::ProcessExited => t(lang, "进程已退出", "Process exited"),
    };
    if detail.is_empty() {
        base.to_string()
    } else {
        format!("{base}: {detail}")
    }
}

fn route_detail(row: &ConnectionInfo, lang: Language) -> String {
    match row.reason {
        Some(reason) => reason_text(reason, &row.detail, lang),
        None if row.egress.is_empty() => "—".to_string(),
        None => row.egress.clone(),
    }
}

fn connection_time(timestamp_ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(timestamp_ms as i64)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "--:--:--".into())
}

impl PProxyApp {
    pub fn render_connections(&mut self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        if self.connections_view_dirty {
            self.rebuild_connection_view(cx);
        }
        let lang = self.lang();
        let total = self.connections.connections.len();
        let shown = self.filtered_connections.len();
        let active_proxied = self.connections.active_proxied;

        let search = Input::new(&self.connection_search).w(px(230.)).prefix(
            Icon::new(IconName::Search)
                .with_size(px(14.))
                .text_color(p.muted_fg),
        );
        let clear_btn = Button::new("connections-clear")
            .outline()
            .small()
            .label(t(lang, "清空记录", "Clear"))
            .on_click(cx.listener(|this, _, _window, cx| this.clear_connection_history(cx)));
        let actions = h_flex()
            .items_center()
            .gap(px(8.))
            .child(search)
            .child(clear_btn);
        let header = ui::page_header(
            t(lang, "连接监视", "Connections"),
            t(
                lang,
                "经代理的连接、直连/阻断决策与流量实时统计（不记录载荷）",
                "Live proxied connections, routing decisions and traffic counters (no payloads)",
            ),
            actions,
            p,
        );

        let stat_tile = |label: &str, value: String, sub: String, color: Hsla| -> Div {
            ui::card(p).flex_1().min_w_0().p(px(12.)).child(
                v_flex()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .child(label.to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(19.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(color)
                            .child(value),
                    )
                    .child(div().text_size(px(11.)).text_color(p.muted_fg).child(sub)),
            )
        };
        let stats = h_flex()
            .w_full()
            .gap(px(10.))
            .child(stat_tile(
                t(lang, "活跃代理连接", "Active proxied connections"),
                active_proxied.to_string(),
                t(lang, "当前正在经代理通信", "Currently routing via proxy").to_string(),
                if active_proxied > 0 { p.success } else { p.fg },
            ))
            .child(stat_tile(
                t(lang, "已记录连接", "Recorded connections"),
                total.to_string(),
                t(
                    lang,
                    "内存中最多保留 2,000 条",
                    "Up to 2,000 rows in memory",
                )
                .to_string(),
                p.fg,
            ))
            .child(stat_tile(
                t(lang, "上传流量", "Uploaded"),
                format_bytes(self.connections.total_up_bytes),
                format!(
                    "{} · {}",
                    t(lang, "实时", "rate"),
                    format_rate(self.connection_rate_up)
                ),
                p.fg,
            ))
            .child(stat_tile(
                t(lang, "下载流量", "Downloaded"),
                format_bytes(self.connections.total_down_bytes),
                format!(
                    "{} · {}",
                    t(lang, "实时", "rate"),
                    format_rate(self.connection_rate_down)
                ),
                p.fg,
            ));

        let route_filters: [(Option<ConnectionRoute>, &str); 5] = [
            (None, t(lang, "全部", "All")),
            (Some(ConnectionRoute::Proxy), t(lang, "代理", "Proxy")),
            (Some(ConnectionRoute::Direct), t(lang, "直连", "Direct")),
            (Some(ConnectionRoute::Blocked), t(lang, "阻断", "Blocked")),
            (Some(ConnectionRoute::Failed), t(lang, "失败", "Failed")),
        ];
        let mut filter_buttons = Vec::new();
        for (index, (route, label)) in route_filters.into_iter().enumerate() {
            let selected = self.connection_route_filter == route;
            let button = ui::segment_button(
                ElementId::Name(format!("connection-filter-{index}").into()),
                label,
                selected,
                p,
            )
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.connection_route_filter = route;
                this.connections_view_dirty = true;
                this.scroll_connections_top();
                cx.notify();
            }));
            filter_buttons.push(button);
        }
        let active_only_btn = ui::segment_button(
            "connection-active-only",
            t(lang, "仅活跃", "Active only"),
            self.connection_active_only,
            p,
        )
        .on_click(cx.listener(|this, _, _window, cx| {
            this.connection_active_only = !this.connection_active_only;
            this.connections_view_dirty = true;
            this.scroll_connections_top();
            cx.notify();
        }));

        let toolbar = h_flex()
            .flex_none()
            .w_full()
            .items_center()
            .justify_between()
            .gap(px(10.))
            .px(px(14.))
            .py(px(8.))
            .border_b_1()
            .border_color(p.border)
            .child(h_flex().items_center().gap(px(3.)).children(filter_buttons))
            .child(active_only_btn);

        let column_header = h_flex()
            .flex_none()
            .px(px(14.))
            .py(px(8.))
            .gap(px(10.))
            .border_b_1()
            .border_color(p.border)
            .bg(p.muted)
            .text_size(px(11.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(p.muted_fg)
            .child(
                div()
                    .w(px(86.))
                    .flex_none()
                    .child(t(lang, "状态", "Status")),
            )
            .child(div().flex_1().min_w_0().child(t(lang, "进程", "Process")))
            .child(div().flex_1().min_w_0().child(t(lang, "目标", "Target")))
            .child(
                div()
                    .w(px(190.))
                    .flex_none()
                    .child(t(lang, "路径 / 出口", "Route / Egress")),
            )
            .child(
                div()
                    .w(px(126.))
                    .flex_none()
                    .child(t(lang, "流量", "Traffic")),
            )
            .child(div().w(px(104.)).flex_none().child(t(lang, "时间", "Time")));

        let palette = p.clone();
        let list_lang = lang;
        let list = uniform_list(
            "connection-list",
            shown,
            cx.processor(
                move |this: &mut PProxyApp, range: std::ops::Range<usize>, _window, _cx| {
                    let mut rows = Vec::with_capacity(range.len());
                    for ix in range {
                        let Some(conn) = this.filtered_connections.get(ix) else {
                            continue;
                        };
                        rows.push(
                            div()
                                .h(px(CONNECTION_ROW_HEIGHT))
                                .px(px(6.))
                                .py(px(2.))
                                .child(Self::connection_row(conn, list_lang, &palette))
                                .into_any_element(),
                        );
                    }
                    rows
                },
            ),
        )
        .size_full()
        .track_scroll(&self.connections_scroll);

        let empty_state: AnyElement = v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap(px(8.))
            .py(px(48.))
            .child(
                Icon::new(IconName::Activity)
                    .with_size(px(24.))
                    .text_color(p.muted_fg),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(p.muted_fg)
                    .child(if total == 0 {
                        t(lang, "暂无连接记录", "No connections yet")
                    } else {
                        t(
                            lang,
                            "当前筛选条件下没有连接",
                            "No connections match the current filter",
                        )
                    }),
            )
            .when(total == 0, |el| {
                el.child(
                    div()
                        .max_w(px(460.))
                        .text_center()
                        .text_size(px(11.5))
                        .text_color(p.muted_fg)
                        .child(t(
                            lang,
                            "被代理进程建立 TCP/UDP 连接后会显示在这里；流量统计基于应用层同步 I/O 与 UDP 数据报。",
                            "TCP/UDP connections made by injected processes appear here; byte counters cover application-level synchronous I/O and UDP datagrams.",
                        )),
                )
            })
            .into_any_element();

        let scrollbar = ui::vertical_scrollbar(&self.connections_scroll, p);
        let list_wrap = v_flex().relative().flex_1().min_h_0().w_full();
        let list_wrap = if shown == 0 {
            list_wrap.child(empty_state)
        } else {
            list_wrap.child(list).child(scrollbar)
        };

        let footer_text = match lang {
            Language::ZhCn => format!(
                "显示 {shown} 条 · 共 {total} 条 · 活跃代理连接 {active_proxied} 条 · 累计 ↑ {} ↓ {}",
                format_bytes(self.connections.total_up_bytes),
                format_bytes(self.connections.total_down_bytes)
            ),
            Language::En => format!(
                "Showing {shown} of {total} · {active_proxied} active proxied · total ↑ {} ↓ {}",
                format_bytes(self.connections.total_up_bytes),
                format_bytes(self.connections.total_down_bytes)
            ),
        };

        v_flex()
            .size_full()
            .p(px(22.))
            .gap(px(12.))
            .child(header)
            .child(stats)
            .child(
                ui::card(p)
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(toolbar)
                    .child(column_header)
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

    fn connection_row(
        conn: &ConnectionInfo,
        lang: Language,
        p: &Palette,
    ) -> impl IntoElement + use<> {
        let route_color = route_color(conn.route, p);
        let status_label = if conn.active {
            t(lang, "活跃", "Active")
        } else {
            t(lang, "已结束", "Closed")
        };
        let status_color = if conn.active { p.success } else { p.muted_fg };
        let protocol = match conn.protocol {
            ConnectionProtocol::Tcp => "TCP",
            ConnectionProtocol::Udp => "UDP",
        };
        let now = now_unix_ms();
        let end = conn.ended_ms.unwrap_or(now);
        let duration = format_duration(end.saturating_sub(conn.started_ms));
        let detail = route_detail(conn, lang);
        let target = format_target(&conn.target, conn.port);
        let time = connection_time(conn.started_ms);
        let row_bg = if conn.active { p.row_active } else { p.bg };
        h_flex()
            .w_full()
            .h_full()
            .items_center()
            .gap(px(10.))
            .px(px(8.))
            .rounded(px(7.))
            .bg(row_bg)
            .hover(|style| style.bg(p.list_hover))
            .child(
                v_flex()
                    .w(px(86.))
                    .flex_none()
                    .gap(px(2.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(5.))
                            .child(
                                div()
                                    .size(px(6.))
                                    .flex_none()
                                    .rounded(px(999.))
                                    .bg(status_color),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(status_color)
                                    .child(status_label),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_family(p.mono_font.clone())
                            .text_color(p.muted_fg)
                            .child(protocol),
                    ),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.fg)
                            .truncate()
                            .child(conn.process_name.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_family(p.mono_font.clone())
                            .text_color(p.muted_fg)
                            .child(format!("PID {}", conn.pid)),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(12.))
                    .font_family(p.mono_font.clone())
                    .text_color(p.fg)
                    .child(target),
            )
            .child(
                v_flex()
                    .w(px(190.))
                    .flex_none()
                    .gap(px(2.))
                    .child(h_flex().items_center().gap(px(6.)).child(ui::chip(
                        route_label(conn.route, lang),
                        route_color,
                        p,
                    )))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .truncate()
                            .child(detail),
                    ),
            )
            .child(
                v_flex()
                    .w(px(126.))
                    .flex_none()
                    .gap(px(1.))
                    .font_family(p.mono_font.clone())
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.fg)
                            .child(format!("↑ {}", format_bytes(conn.up_bytes))),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .child(format!("↓ {}", format_bytes(conn.down_bytes))),
                    ),
            )
            .child(
                v_flex()
                    .w(px(104.))
                    .flex_none()
                    .gap(px(1.))
                    .child(
                        div()
                            .font_family(p.mono_font.clone())
                            .text_size(px(11.))
                            .text_color(p.muted_fg)
                            .child(time),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(p.muted_fg)
                            .child(duration),
                    ),
            )
    }
}
