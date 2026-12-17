use gpui_kit::AppContext as _;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, Textarea, TextareaState};
use gpui_kit::component::setting::{
    NumberFieldOptions, SettingField, SettingGroup, SettingItem, SettingPage, Settings,
};
use gpui_kit::component::*;
use gpui_kit::*;

use screc_core::config::SegmentMode;

use super::{AppView, helpers};

impl AppView {
    // ─── 设置页（使用 gpui-component settings 组件）───────────────

    pub(super) fn build_recording_page(&self) -> SettingPage {
        let state = self.gui_state.clone();

        SettingPage::new("录制").default_open(true).groups(vec![
            SettingGroup::new().title("录制设置").items(vec![
                {
                    let s = state.clone();
                    SettingItem::new(
                        "输出目录",
                        SettingField::input(
                            {
                                let sc = s.clone();
                                move |_: &App| {
                                    sc.with_app_config(|c| SharedString::from(c.get_output_dir()))
                                }
                            },
                            move |val: SharedString, _cx: &mut App| {
                                let v = val.to_string();
                                s.with_app_config_mut(|c| c.output_dir = Some(v.clone()));
                                Self::debounced_update_field(
                                    "output_dir",
                                    serde_json::Value::String(v),
                                    &s,
                                );
                            },
                        ),
                    )
                    .description("录制视频的保存目录（重新启动录制后生效）")
                },
                {
                    let s = state.clone();
                    SettingItem::new(
                        "分辨率",
                        SettingField::number_input(
                            NumberFieldOptions {
                                min: 240.0,
                                max: 2160.0,
                                step: 120.0,
                            },
                            {
                                let sc = s.clone();
                                move |_: &App| sc.with_app_config(|c| c.get_resolution() as f64)
                            },
                            move |val: f64, _cx: &mut App| {
                                let v = val as u32;
                                s.with_app_config_mut(|c| c.resolution = Some(v));
                                Self::debounced_update_field(
                                    "resolution",
                                    serde_json::Value::from(v),
                                    &s,
                                );
                            },
                        ),
                    )
                    .description("视频分辨率 (240-2160，步长 120，重新启动录制后生效)")
                },
                {
                    let s = state.clone();
                    SettingItem::new(
                        "检查间隔 (秒)",
                        SettingField::number_input(
                            NumberFieldOptions {
                                min: 10.0,
                                max: 300.0,
                                step: 5.0,
                            },
                            {
                                let sc = s.clone();
                                move |_: &App| sc.with_app_config(|c| c.get_check_interval() as f64)
                            },
                            move |val: f64, _cx: &mut App| {
                                let v = val as u64;
                                s.with_app_config_mut(|c| c.check_interval = Some(v));
                                Self::debounced_update_field(
                                    "check_interval",
                                    serde_json::Value::from(v),
                                    &s,
                                );
                            },
                        ),
                    )
                    .description("检查模特在线状态的时间间隔（即时生效）")
                },
                {
                    let s = state.clone();
                    SettingItem::new(
                        "录制分段",
                        SettingField::dropdown(
                            vec![
                                (
                                    SharedString::from("none"),
                                    SharedString::from("不分段（单个文件）"),
                                ),
                                (
                                    SharedString::from("duration"),
                                    SharedString::from("按时长分段"),
                                ),
                                (
                                    SharedString::from("size"),
                                    SharedString::from("按文件大小分段"),
                                ),
                            ],
                            {
                                let sc = s.clone();
                                move |_: &App| {
                                    SharedString::from(
                                        sc.with_app_config(|c| c.get_segment_mode().as_str()),
                                    )
                                }
                            },
                            move |val: SharedString, _cx: &mut App| {
                                let mode = SegmentMode::parse(&val).unwrap_or_default();
                                s.with_app_config_mut(|c| c.segment_mode = Some(mode));
                                Self::debounced_update_field(
                                    "segment_mode",
                                    serde_json::Value::String(mode.as_str().to_string()),
                                    &s,
                                );
                            },
                        ),
                    )
                    .description("默认不分段；新启动的录制任务生效")
                },
                {
                    let s = state.clone();
                    SettingItem::new(
                        "分段时长 (分钟)",
                        SettingField::number_input(
                            NumberFieldOptions {
                                min: 1.0,
                                max: 1440.0,
                                step: 5.0,
                            },
                            {
                                let sc = s.clone();
                                move |_: &App| {
                                    sc.with_app_config(|c| c.get_segment_duration_minutes() as f64)
                                }
                            },
                            move |val: f64, _cx: &mut App| {
                                let v = (val as u64).max(1);
                                s.with_app_config_mut(|c| c.segment_duration_minutes = Some(v));
                                Self::debounced_update_field(
                                    "segment_duration_minutes",
                                    serde_json::Value::from(v),
                                    &s,
                                );
                            },
                        ),
                    )
                    .description("「按时长分段」模式下的单段时长（新启动的录制任务生效）")
                },
                {
                    let s = state.clone();
                    SettingItem::new(
                        "分段大小 (MB)",
                        SettingField::number_input(
                            NumberFieldOptions {
                                min: 1.0,
                                max: 102400.0,
                                step: 64.0,
                            },
                            {
                                let sc = s.clone();
                                move |_: &App| sc.with_app_config(|c| c.get_segment_size_mb() as f64)
                            },
                            move |val: f64, _cx: &mut App| {
                                let v = (val as u64).max(1);
                                s.with_app_config_mut(|c| c.segment_size_mb = Some(v));
                                Self::debounced_update_field(
                                    "segment_size_mb",
                                    serde_json::Value::from(v),
                                    &s,
                                );
                            },
                        ),
                    )
                    .description("「按文件大小分段」模式下的单段大小（新启动的录制任务生效）")
                },
                {
                    let s = state.clone();
                    SettingItem::new(
                        "输出目录快捷操作",
                        SettingField::render({
                            let gui = s.clone();
                            move |_options, _window, _cx| {
                                let dir = gui.with_app_config(|c| c.get_output_dir());
                                Button::new("open-output-dir")
                                    .compact()
                                    .outline()
                                    .icon(IconName::FolderOpen)
                                    .label("打开输出目录")
                                    .on_click(move |_, window, cx| {
                                        match helpers::open_directory(std::path::Path::new(&dir)) {
                                            Ok(()) => window.push_notification(
                                                Notification::info("已在文件管理器中打开输出目录"),
                                                cx,
                                            ),
                                            Err(e) => window.push_notification(
                                                Notification::error(format!(
                                                    "打开输出目录失败: {}",
                                                    e
                                                )),
                                                cx,
                                            ),
                                        }
                                    })
                                    .into_any_element()
                            }
                        }),
                    )
                    .description("在系统文件管理器中打开当前配置的录制输出目录")
                },
            ]),
        ])
    }

    pub(super) fn build_network_page(&self) -> SettingPage {
        let state = self.gui_state.clone();

        SettingPage::new("网络").groups(vec![SettingGroup::new().title("网络与代理").items(vec![
            {
                let s = state.clone();
                SettingItem::new(
                    "代理地址",
                    SettingField::input(
                        {
                            let sc = s.clone();
                            move |_: &App| {
                                sc.with_app_config(|c| {
                                    SharedString::from(c.get_proxy().unwrap_or_default())
                                })
                            }
                        },
                        move |val: SharedString, _cx: &mut App| {
                            let v = val.to_string();
                            s.with_app_config_mut(|c| {
                                c.proxy = if v.is_empty() { None } else { Some(v.clone()) }
                            });
                            Self::debounced_update_field("proxy", serde_json::Value::String(v), &s);
                        },
                    ),
                )
                .description("新启动的录制任务生效，正在录制的模特需停止后重启")
            },
            {
                let s = state.clone();
                SettingItem::new(
                    "代理用户名",
                    SettingField::input(
                        {
                            let sc = s.clone();
                            move |_: &App| {
                                sc.with_app_config(|c| {
                                    SharedString::from(c.get_proxy_username().unwrap_or_default())
                                })
                            }
                        },
                        move |val: SharedString, _cx: &mut App| {
                            let v = val.to_string();
                            s.with_app_config_mut(|c| {
                                c.proxy_username = if v.is_empty() { None } else { Some(v.clone()) }
                            });
                            Self::debounced_update_field(
                                "proxy_username",
                                serde_json::Value::String(v),
                                &s,
                            );
                        },
                    ),
                )
                .description("新启动的录制任务生效，正在录制的模特需停止后重启")
            },
            {
                let s = state.clone();
                SettingItem::new(
                    "代理密码",
                    SettingField::input(
                        {
                            let sc = s.clone();
                            move |_: &App| {
                                sc.with_app_config(|c| {
                                    SharedString::from(c.get_proxy_password().unwrap_or_default())
                                })
                            }
                        },
                        move |val: SharedString, _cx: &mut App| {
                            let v = val.to_string();
                            s.with_app_config_mut(|c| {
                                c.proxy_password = if v.is_empty() { None } else { Some(v.clone()) }
                            });
                            Self::debounced_update_field(
                                "proxy_password",
                                serde_json::Value::String(v),
                                &s,
                            );
                        },
                    ),
                )
                .description("新启动的录制任务生效，正在录制的模特需停止后重启")
            },
            {
                let s = state.clone();
                SettingItem::new(
                    "User-Agent",
                    SettingField::render({
                        let gui = s.clone();
                        move |options, window, cx| {
                            let ua =
                                gui.with_app_config(|c| SharedString::from(c.get_user_agent()));
                            let state_key = format!(
                                "ua-field-p{}g{}i{}",
                                options.page_ix(),
                                options.group_ix(),
                                options.item_ix()
                            );

                            let state = window
                                .use_keyed_state(SharedString::from(state_key), cx, |window, cx| {
                                    let input = cx.new(|cx| {
                                        TextareaState::new(window, cx).rows(3).default_value(ua)
                                    });
                                    let g = gui.clone();
                                    let _sub = cx.subscribe(
                                        &input,
                                        move |_, input, event: &InputEvent, cx| {
                                            if let InputEvent::Change = event {
                                                let val = input.read(cx).value().to_string();
                                                g.with_app_config_mut(|c| {
                                                    c.user_agent = Some(val.clone())
                                                });
                                                Self::debounced_update_field(
                                                    "user_agent",
                                                    serde_json::Value::String(val),
                                                    &g,
                                                );
                                            }
                                        },
                                    );
                                    (input, _sub)
                                })
                                .read(cx);

                            let (input, _) = state;
                            Textarea::new(input).w_full().h(px(72.)).into_any_element()
                        }
                    }),
                )
                .description("新启动的录制任务生效，正在录制的模特需停止后重启")
                .layout(Axis::Vertical)
            },
            {
                let s = state.clone();
                SettingItem::new(
                    "Cookies",
                    SettingField::render({
                        let gui = s.clone();
                        move |options, window, cx| {
                            let recording_active = gui.is_recording_active();
                            let cookies = gui.with_app_config(|c| {
                                SharedString::from(c.get_cookies().unwrap_or_default())
                            });
                            let state_key = format!(
                                "cookies-field-p{}g{}i{}",
                                options.page_ix(),
                                options.group_ix(),
                                options.item_ix()
                            );

                            let state = window
                                .use_keyed_state(SharedString::from(state_key), cx, |window, cx| {
                                    let input = cx.new(|cx| {
                                        TextareaState::new(window, cx)
                                            .rows(4)
                                            .placeholder("输入 Cookie 字符串...")
                                            .default_value(cookies)
                                    });
                                    let g = gui.clone();
                                    let _sub = cx.subscribe(
                                        &input,
                                        move |_, input, event: &InputEvent, cx| {
                                            if let InputEvent::Change = event {
                                                if !g.is_recording_active() {
                                                    let val = input.read(cx).value().to_string();
                                                    g.with_app_config_mut(|c| {
                                                        c.cookies = if val.is_empty() {
                                                            None
                                                        } else {
                                                            Some(val.clone())
                                                        }
                                                    });
                                                    Self::debounced_update_field(
                                                        "cookies",
                                                        serde_json::Value::String(val),
                                                        &g,
                                                    );
                                                }
                                            }
                                        },
                                    );
                                    (input, _sub)
                                })
                                .read(cx);

                            let (input, _) = state;
                            Textarea::new(input)
                                .disabled(recording_active)
                                .w_full()
                                .h(px(100.))
                                .into_any_element()
                        }
                    }),
                )
                .description("录制运行中不可编辑；修改后新录制任务生效")
                .layout(Axis::Vertical)
            },
        ])])
    }

    pub(super) fn build_logging_page(&self) -> SettingPage {
        let state = self.gui_state.clone();

        SettingPage::new("日志").groups(vec![SettingGroup::new().title("日志设置").items(vec![
            {
                let s = state.clone();
                SettingItem::new(
                    "调试日志",
                    SettingField::switch(
                        {
                            let sc = s.clone();
                            move |_: &App| sc.with_app_config(|c| c.get_debug())
                        },
                        move |val: bool, _cx: &mut App| {
                            s.with_app_config_mut(|c| c.debug = Some(val));
                            // 即时生效：动态切换日志级别
                            log::set_max_level(if val {
                                log::LevelFilter::Debug
                            } else {
                                log::LevelFilter::Info
                            });
                            Self::debounced_update_field("debug", serde_json::Value::Bool(val), &s);
                        },
                    ),
                )
                .description("启用详细的调试日志输出（即时生效）")
            },
            {
                let s = state.clone();
                SettingItem::new(
                    "输出日志到文件",
                    SettingField::switch(
                        {
                            let sc = s.clone();
                            move |_: &App| sc.with_app_config(|c| c.get_log_to_file())
                        },
                        move |val: bool, _cx: &mut App| {
                            s.with_app_config_mut(|c| c.log_to_file = Some(val));
                            Self::debounced_update_field(
                                "log_to_file",
                                serde_json::Value::Bool(val),
                                &s,
                            );
                        },
                    ),
                )
                .description("将日志同时写入文件（重启应用后生效）")
            },
            {
                let s = state.clone();
                SettingItem::new(
                    "日志文件路径",
                    SettingField::input(
                        {
                            let sc = s.clone();
                            move |_: &App| {
                                sc.with_app_config(|c| SharedString::from(c.get_log_file_path()))
                            }
                        },
                        move |val: SharedString, _cx: &mut App| {
                            let v = val.to_string();
                            s.with_app_config_mut(|c| c.log_file_path = Some(v.clone()));
                            Self::debounced_update_field(
                                "log_file_path",
                                serde_json::Value::String(v),
                                &s,
                            );
                        },
                    ),
                )
                .description("日志文件的保存路径（重启应用后生效）")
            },
        ])])
    }

    pub(super) fn render_settings_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let recording_page = self.build_recording_page();
        let network_page = self.build_network_page();
        let logging_page = self.build_logging_page();

        let current_path = self
            .gui_state
            .get_config_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "未设置".to_string());
        let error_message = self.settings_config_switch_error.clone();
        let recording_active = self.gui_state.is_recording_active();

        let foreground = cx.theme().foreground;
        let muted = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let danger = cx.theme().danger;
        let primary = cx.theme().primary;
        let accent = cx.theme().accent;
        let radius_lg = cx.theme().radius_lg;
        let mono_font = self.log_font.clone();

        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .v_flex()
            .gap_4()
            .child(
                Settings::new(format!("app-settings-v{}", self.gui_state.config_version()))
                    .pages(vec![recording_page, network_page, logging_page]),
            )
            .child(
                // 配置文件切换卡片
                v_flex()
                    .w_full()
                    .gap_2p5()
                    .p_4()
                    .rounded(radius_lg)
                    .bg(cx.theme().group_box)
                    .border_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .w_full()
                            .min_w_0()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                h_flex()
                                    .flex_none()
                                    .items_center()
                                    .gap_2p5()
                                    .child(
                                        div()
                                            .size(px(28.))
                                            .rounded(px(8.))
                                            .bg(accent)
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(
                                                Icon::new(IconName::FileText)
                                                    .size(px(15.))
                                                    .text_color(primary),
                                            ),
                                    )
                                    .child(
                                        v_flex()
                                            .gap_0()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(foreground)
                                                    .child("配置文件"),
                                            )
                                            .child(
                                                div().text_xs().text_color(muted).child(
                                                    if recording_active {
                                                        "停止录制后可切换配置文件"
                                                    } else {
                                                        "切换后立即加载新配置，并重新扫描录制库"
                                                    },
                                                ),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .id("settings-current-path")
                                    .flex_1()
                                    .min_w_0()
                                    .text_right()
                                    .text_xs()
                                    .font_family(mono_font)
                                    .text_color(muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(current_path),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .items_center()
                            .child(
                                div().flex_1().min_w_0().child(
                                    Input::new(&self.settings_new_config_path)
                                        .disabled(recording_active),
                                ),
                            )
                            .child({
                                let gui_state = self.gui_state.clone();
                                let new_path_input = self.settings_new_config_path.clone();
                                let mut btn = Button::new("switch-config")
                                    .compact()
                                    .primary()
                                    .label("校验并切换");
                                if !recording_active {
                                    btn =
                                        btn.on_click(cx.listener(move |this, _ev, _window, cx| {
                                            let path_str =
                                                new_path_input.read(cx).value().to_string();
                                            let path = std::path::PathBuf::from(path_str.trim());
                                            if path_str.trim().is_empty() {
                                                this.settings_config_switch_error =
                                                    Some("请输入配置文件路径".into());
                                                cx.notify();
                                                return;
                                            }
                                            match gui_state.switch_config(&path) {
                                                Ok(()) => {
                                                    this.settings_config_switch_error = None;
                                                }
                                                Err(e) => {
                                                    this.settings_config_switch_error =
                                                        Some(format!("切换失败: {}", e));
                                                }
                                            }
                                            cx.notify();
                                        }));
                                }
                                btn
                            }),
                    )
                    .when_some(error_message, |this, err| {
                        this.child(div().text_xs().text_color(danger).child(err))
                    }),
            )
    }
}
