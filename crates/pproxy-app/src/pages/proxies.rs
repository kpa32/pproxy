//! Egress profiles page plus the add/edit/delete/picker modals.

use gpui_kit::assets::IconName;
use gpui_kit::component::Sizable as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::Input;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use pproxy_core::{ProxyProfile, ProxyProtocol};

use crate::app::{PProxyApp, ProbeState};
use crate::theme::{Palette, brand};
use crate::ui;

impl PProxyApp {
    pub fn render_proxies(&self, p: &Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let new_btn = Button::new("new-profile")
            .primary()
            .label("新建出口")
            .icon(Icon::new(IconName::Plus))
            .on_click(cx.listener(|this, _, window, cx| this.open_profile_form(None, window, cx)));
        let header = ui::page_header(
            "出口配置",
            "管理 SOCKS5 / HTTP 代理出口，让指定进程通过它访问网络",
            new_btn,
            p,
        );

        let content: AnyElement = if self.config.profiles.is_empty() {
            let create_btn = Button::new("new-profile-empty")
                .primary()
                .label("新建出口")
                .icon(Icon::new(IconName::Plus))
                .on_click(
                    cx.listener(|this, _, window, cx| this.open_profile_form(None, window, cx)),
                );
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(10.))
                .pb(px(40.))
                .child(
                    div()
                        .size(px(58.))
                        .rounded(px(16.))
                        .bg(p.muted)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            Icon::new(IconName::Globe)
                                .with_size(px(28.))
                                .text_color(p.muted_fg),
                        ),
                )
                .child(
                    div()
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.fg)
                        .child("还没有出口配置"),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(p.muted_fg)
                        .child("添加一个 SOCKS5 或 HTTP 代理，就能把任意进程接入代理"),
                )
                .child(div().mt(px(6.)).child(create_btn))
                .into_any_element()
        } else {
            let cards: Vec<AnyElement> = self
                .config
                .profiles
                .iter()
                .map(|profile| self.profile_card(profile, p, cx).into_any_element())
                .collect();
            v_flex()
                .id("profiles-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .gap(px(10.))
                .pb(px(8.))
                .children(cards)
                .into_any_element()
        };

        v_flex()
            .size_full()
            .p(px(24.))
            .gap(px(16.))
            .child(header)
            .child(content)
    }

    fn profile_card(
        &self,
        profile: &ProxyProfile,
        p: &Palette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_default = self
            .config
            .default_profile()
            .map(|d| d.id == profile.id)
            .unwrap_or(false);
        let probe = self.probe_states.get(&profile.id).cloned();
        let testing = matches!(probe, Some(ProbeState::Testing));

        let test_btn = Button::new(ElementId::Name(format!("test-{}", profile.id).into()))
            .outline()
            .small()
            .label("测试")
            .loading(testing)
            .on_click(cx.listener({
                let profile = profile.clone();
                move |this, _, window, cx| {
                    this.test_profile(profile.clone(), window, cx);
                }
            }));

        let default_btn: AnyElement = if is_default {
            ui::chip("默认出口", brand(), p).into_any_element()
        } else {
            let id = profile.id.clone();
            Button::new(ElementId::Name(format!("default-{}", id).into()))
                .ghost()
                .small()
                .label("设为默认")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.set_default_profile(&id, window, cx);
                }))
                .into_any_element()
        };

        let edit_btn = Button::new(ElementId::Name(format!("edit-{}", profile.id).into()))
            .ghost()
            .small()
            .label("编辑")
            .on_click(cx.listener({
                let profile = profile.clone();
                move |this, _, window, cx| {
                    this.open_profile_form(Some(profile.clone()), window, cx);
                }
            }));

        let delete_id = profile.id.clone();
        let delete_btn = Button::new(ElementId::Name(format!("delete-{}", profile.id).into()))
            .ghost()
            .small()
            .label("删除")
            .text_color(p.danger)
            .on_click(cx.listener(move |this, _, _window, cx| {
                this.pending_delete = Some(delete_id.clone());
                cx.notify();
            }));

        let probe_line: Option<AnyElement> = match &probe {
            Some(ProbeState::Testing) => Some(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .text_size(px(11.))
                    .text_color(p.muted_fg)
                    .child(Icon::new(IconName::LoaderCircle).with_size(px(12.)))
                    .child("正在测试连接…")
                    .into_any_element(),
            ),
            Some(ProbeState::Ok { latency_ms, probe }) => Some(
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .text_size(px(11.))
                    .text_color(p.success)
                    .child(Icon::new(IconName::CircleCheck).with_size(px(12.)))
                    .child(format!("连接成功 · {latency_ms} ms · 经由 {probe}"))
                    .into_any_element(),
            ),
            Some(ProbeState::Err(message)) => Some(
                h_flex()
                    .gap(px(6.))
                    .items_start()
                    .text_size(px(11.))
                    .text_color(p.danger)
                    .child(Icon::new(IconName::CircleAlert).with_size(px(12.)))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .child(format!("测试失败: {message}")),
                    )
                    .into_any_element(),
            ),
            None => None,
        };

        let auth_text = if profile.has_auth() {
            if profile.username.is_empty() {
                "已设置密码".to_string()
            } else {
                format!("认证 · {}", profile.username)
            }
        } else {
            "无认证".to_string()
        };

        h_flex()
            .w_full()
            .items_center()
            .gap(px(14.))
            .p(px(16.))
            .rounded(px(14.))
            .bg(p.bg)
            .border_1()
            .border_color(p.border)
            .child(
                div()
                    .size(px(42.))
                    .flex_none()
                    .rounded(px(11.))
                    .bg(p.brand_soft())
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        Icon::new(IconName::Globe)
                            .with_size(px(20.))
                            .text_color(brand()),
                    ),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(4.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.fg)
                                    .truncate()
                                    .child(profile.name.clone()),
                            )
                            .child(ui::neutral_chip(profile.protocol.label(), p)),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.))
                            .text_size(px(11.5))
                            .text_color(p.muted_fg)
                            .child(
                                div()
                                    .font_family(p.mono_font.clone())
                                    .child(profile.host_port()),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(4.))
                                    .when(profile.has_auth(), |el| {
                                        el.child(
                                            Icon::new(IconName::CircleUser)
                                                .with_size(px(11.))
                                                .text_color(p.muted_fg),
                                        )
                                    })
                                    .child(auth_text),
                            ),
                    )
                    .when_some(probe_line, |el, line| el.child(line)),
            )
            .child(
                h_flex()
                    .flex_none()
                    .items_center()
                    .gap(px(4.))
                    .child(test_btn)
                    .child(default_btn)
                    .child(edit_btn)
                    .child(delete_btn),
            )
    }

    pub fn render_profile_form_modal(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let Some(form) = self.profile_form.as_ref() else {
            return div();
        };
        let is_edit = form.editing_id.is_some();
        let title = if is_edit {
            "编辑出口"
        } else {
            "新建出口"
        };

        let close_btn = Button::new("profile-close")
            .ghost()
            .small()
            .icon(Icon::new(IconName::Close))
            .on_click(cx.listener(|this, _, _window, cx| this.close_profile_form(cx)));

        let socks_btn = ui::segment_button(
            "proto-socks5",
            "SOCKS5",
            form.protocol == ProxyProtocol::Socks5,
            p,
        )
        .on_click(cx.listener(|this, _, _window, cx| {
            if let Some(form) = this.profile_form.as_mut() {
                form.protocol = ProxyProtocol::Socks5;
            }
            cx.notify();
        }));
        let http_btn = ui::segment_button(
            "proto-http",
            "HTTP",
            form.protocol == ProxyProtocol::Http,
            p,
        )
        .on_click(cx.listener(|this, _, _window, cx| {
            if let Some(form) = this.profile_form.as_mut() {
                form.protocol = ProxyProtocol::Http;
            }
            cx.notify();
        }));

        let protocol_row = h_flex()
            .items_center()
            .gap(px(4.))
            .p(px(3.))
            .rounded(px(8.))
            .bg(p.muted)
            .w_full()
            .child(socks_btn)
            .child(http_btn)
            .child(
                div()
                    .ml_auto()
                    .pr(px(8.))
                    .text_size(px(11.))
                    .text_color(p.muted_fg)
                    .child(match form.protocol {
                        ProxyProtocol::Socks5 => "支持 TCP / UDP / 远程 DNS",
                        ProxyProtocol::Http => "支持 TCP CONNECT / 远程 DNS",
                    }),
            );

        let body = v_flex()
            .w_full()
            .gap(px(14.))
            .child(
                h_flex()
                    .items_start()
                    .justify_between()
                    .child(ui::modal_title(title, Some("配置代理服务器的连接参数"), p))
                    .child(close_btn),
            )
            .child(ui::form_field("名称", Input::new(&form.name).w_full(), p))
            .child(ui::form_field("类型", protocol_row, p))
            .child(
                h_flex()
                    .gap(px(10.))
                    .w_full()
                    .child(div().flex_1().min_w_0().child(ui::form_field(
                        "主机",
                        Input::new(&form.host).w_full(),
                        p,
                    )))
                    .child(div().w(px(118.)).flex_none().child(ui::form_field(
                        "端口",
                        Input::new(&form.port).w_full(),
                        p,
                    ))),
            )
            .child(
                h_flex()
                    .gap(px(10.))
                    .w_full()
                    .child(div().flex_1().min_w_0().child(ui::form_field(
                        "用户名",
                        Input::new(&form.username).w_full(),
                        p,
                    )))
                    .child(div().flex_1().min_w_0().child(ui::form_field(
                        "密码",
                        Input::new(&form.password).w_full().mask_toggle(),
                        p,
                    ))),
            )
            .when_some(form.error.clone(), |el, err| {
                el.child(ui::error_banner(&err, p))
            })
            .child(
                h_flex()
                    .justify_end()
                    .gap(px(8.))
                    .mt(px(2.))
                    .child(
                        Button::new("profile-cancel")
                            .outline()
                            .label("取消")
                            .on_click(
                                cx.listener(|this, _, _window, cx| this.close_profile_form(cx)),
                            ),
                    )
                    .child(
                        Button::new("profile-save")
                            .primary()
                            .label("保存")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save_profile_form(window, cx)
                            })),
                    ),
            );

        ui::modal_overlay(p, 480., body)
    }

    pub fn render_delete_modal(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let Some(id) = self.pending_delete.clone() else {
            return div();
        };
        let name = self
            .config
            .profile(&id)
            .map(|profile| profile.name.clone())
            .unwrap_or_else(|| "该出口".into());
        let delete_id = id.clone();
        let body = v_flex()
            .w_full()
            .gap(px(14.))
            .child(ui::modal_title("删除出口", None, p))
            .child(div().text_sm().text_color(p.muted_fg).child(format!(
                "确定要删除「{name}」吗？使用该出口的进程会立即停止代理，相关进程规则也会一并移除。"
            )))
            .child(
                h_flex()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        Button::new("delete-cancel")
                            .outline()
                            .label("取消")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.pending_delete = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("delete-confirm")
                            .danger()
                            .label("删除")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.delete_profile(delete_id.clone(), window, cx)
                            })),
                    ),
            );
        ui::modal_overlay(p, 420., body)
    }

    pub fn render_picker_modal(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let Some(picker) = self.picker.as_ref() else {
            return div();
        };
        let process_name = picker.process_name.clone();
        let current_rule = self.config.rule_for(&process_name).cloned();
        let profiles = self.config.profiles.clone();

        let mut rows: Vec<AnyElement> = Vec::new();
        for (index, profile) in profiles.iter().enumerate() {
            let is_current = current_rule
                .as_ref()
                .map(|rule| rule.profile_id == profile.id)
                .unwrap_or(false);
            let profile_id = profile.id.clone();
            let name_for_bind = process_name.clone();
            let row = h_flex()
                .id(ElementId::Name(format!("picker-row-{index}").into()))
                .w_full()
                .items_center()
                .gap(px(10.))
                .px(px(12.))
                .py(px(10.))
                .rounded(px(10.))
                .border_1()
                .border_color(if is_current { brand() } else { p.border })
                .cursor_pointer()
                .hover(|style| style.bg(p.list_hover))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.bind_rule(&name_for_bind, &profile_id, window, cx);
                }))
                .child(
                    Icon::new(IconName::Globe)
                        .with_size(px(16.))
                        .text_color(p.muted_fg),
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
                                .child(profile.name.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(p.muted_fg)
                                .child(format!(
                                    "{} · {}",
                                    profile.protocol.label(),
                                    profile.host_port()
                                )),
                        ),
                )
                .when(is_current, |el| {
                    el.child(
                        Icon::new(IconName::Check)
                            .with_size(px(16.))
                            .text_color(brand()),
                    )
                });
            rows.push(row.into_any_element());
        }

        let list: AnyElement = if rows.is_empty() {
            v_flex()
                .items_center()
                .gap(px(10.))
                .py(px(18.))
                .child(
                    div()
                        .text_sm()
                        .text_color(p.muted_fg)
                        .child("还没有出口配置"),
                )
                .child(
                    Button::new("picker-new")
                        .primary()
                        .small()
                        .label("新建出口")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.picker = None;
                            this.navigate(crate::app::NavPage::Proxies, cx);
                            this.open_profile_form(None, window, cx);
                        })),
                )
                .into_any_element()
        } else {
            v_flex().gap(px(6.)).children(rows).into_any_element()
        };

        let unbind: AnyElement = if current_rule.is_some() {
            let name_for_unbind = process_name.clone();
            Button::new("picker-unbind")
                .ghost()
                .small()
                .label("解除绑定")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.unbind_rule(&name_for_unbind, window, cx);
                }))
                .into_any_element()
        } else {
            div().into_any_element()
        };

        let body = v_flex()
            .w_full()
            .gap(px(14.))
            .child(ui::modal_title("选择出口", Some(&process_name), p))
            .child(list)
            .child(
                h_flex()
                    .justify_between()
                    .items_center()
                    .mt(px(2.))
                    .child(unbind)
                    .child(
                        Button::new("picker-cancel")
                            .outline()
                            .small()
                            .label("关闭")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.picker = None;
                                cx.notify();
                            })),
                    ),
            );
        ui::modal_overlay(p, 440., body)
    }
}
