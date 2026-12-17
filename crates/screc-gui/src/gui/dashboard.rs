use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::*;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use screc_core::config::SegmentMode;
use screc_core::recordings::RecordingKind;

use super::helpers;
use super::{AppView, LogFilter, Page, theme};
use crate::shared_state::{LogLevel, ModelStreamStatus};

/// 顶部指标卡的展示数据
struct Kpi {
    icon: IconName,
    label: &'static str,
    value: String,
    unit: Option<&'static str>,
    sub: String,
    /// 图标底色与图标颜色
    tone: Hsla,
    value_color: Hsla,
}

impl AppView {
    /// 渲染总览页：指标卡 + 录制主面板 + 最近录制 + 需要关注
    pub(super) fn render_dashboard_page(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let models = self.gui_state.models_snapshot();
        let recordings = self.gui_state.recordings_snapshot();
        let recordings_error = self.gui_state.recordings_error();
        let recording_active = self.gui_state.is_recording_active();
        let output_dir = self.gui_state.with_app_config(|c| c.get_output_dir());
        let (check_interval, resolution, segment_mode, segment_minutes, segment_mb) =
            self.gui_state.with_app_config(|c| {
                (
                    c.get_check_interval(),
                    c.get_resolution(),
                    c.get_segment_mode(),
                    c.get_segment_duration_minutes(),
                    c.get_segment_size_mb(),
                )
            });
        let mono_font = self.log_font.clone();
        let display_font = self.display_font.clone();

        let online_count = models
            .iter()
            .filter(|m| m.status == ModelStreamStatus::Public)
            .count();
        let enabled_count = models.iter().filter(|m| m.enabled).count();
        let recording_models: Vec<_> = models.iter().filter(|m| m.is_recording).collect();

        let mut today_count = 0usize;
        let mut today_bytes = 0u64;
        let mut completed_count = 0usize;
        let mut completed_bytes = 0u64;
        for file in recordings.iter() {
            if file.kind != RecordingKind::Completed {
                continue;
            }
            completed_count += 1;
            completed_bytes += file.size_bytes;
            if file.modified_unix_secs.is_some_and(helpers::is_today_unix) {
                today_count += 1;
                today_bytes += file.size_bytes;
            }
        }

        let theme_ref = cx.theme();
        let success = theme_ref.success;
        let danger = theme_ref.danger;
        let warning = theme_ref.warning;
        let info = theme_ref.info;
        let primary = theme_ref.primary;
        let foreground = theme_ref.foreground;
        let muted = theme_ref.muted_foreground;
        let border = theme_ref.border;
        let surface = theme_ref.group_box;
        let hover_bg = theme_ref.table_hover;
        let radius = theme_ref.radius;
        let radius_lg = theme_ref.radius_lg;

        let output_dir_name = std::path::Path::new(&output_dir)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| output_dir.clone());

        // ── 指标卡 ───────────────────────────────────────────────
        let library_kpi = match &recordings_error {
            Some(err) if recordings.is_empty() => Kpi {
                icon: IconName::HardDrive,
                label: "录制库",
                value: "-".to_string(),
                unit: None,
                sub: format!("扫描失败: {}", err),
                tone: danger,
                value_color: danger,
            },
            _ => Kpi {
                icon: IconName::HardDrive,
                label: "录制库",
                value: completed_count.to_string(),
                unit: Some("个"),
                sub: format!(
                    "{} · {}",
                    helpers::format_bytes(completed_bytes),
                    output_dir_name
                ),
                tone: info,
                value_color: foreground,
            },
        };
        let kpis = [
            Kpi {
                icon: IconName::User,
                label: "在线模特",
                value: online_count.to_string(),
                unit: Some("位"),
                sub: format!("已启用 {} / 共 {} 位", enabled_count, models.len()),
                tone: if online_count > 0 { success } else { muted },
                value_color: foreground,
            },
            Kpi {
                icon: IconName::Play,
                label: "正在录制",
                value: recording_models.len().to_string(),
                unit: Some("路"),
                sub: if recording_models.is_empty() {
                    "当前没有进行中的录制".to_string()
                } else {
                    "正在写入分段文件".to_string()
                },
                tone: if recording_models.is_empty() {
                    muted
                } else {
                    primary
                },
                value_color: if recording_models.is_empty() {
                    foreground
                } else {
                    primary
                },
            },
            Kpi {
                icon: IconName::Calendar,
                label: "今日录制",
                value: today_count.to_string(),
                unit: Some("个"),
                sub: format!(
                    "共 {} · 自今日 00:00 起",
                    helpers::format_bytes(today_bytes)
                ),
                tone: info,
                value_color: foreground,
            },
            library_kpi,
        ];

        let metrics_row =
            h_flex()
                .w_full()
                .gap_3()
                .items_stretch()
                .children(kpis.into_iter().enumerate().map(|(ix, kpi)| {
                    let display_font = display_font.clone();
                    v_flex()
                        .id(ElementId::Name(format!("metric-{}", ix).into()))
                        .flex_1()
                        .min_w_0()
                        .gap_2()
                        .p_4()
                        .rounded(radius_lg)
                        .bg(surface)
                        .border_1()
                        .border_color(border)
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(muted)
                                        .child(kpi.label),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .size(px(28.))
                                        .rounded(px(8.))
                                        .bg(kpi.tone.opacity(0.14))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(
                                            Icon::new(kpi.icon).size(px(15.)).text_color(kpi.tone),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .items_end()
                                .gap_1p5()
                                .child(
                                    div()
                                        .text_size(px(30.))
                                        .line_height(px(32.))
                                        .font_family(display_font)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(kpi.value_color)
                                        .child(kpi.value),
                                )
                                .when_some(kpi.unit, |this, unit| {
                                    this.child(
                                        div().pb(px(3.)).text_xs().text_color(muted).child(unit),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .text_xs()
                                .text_color(muted)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(kpi.sub),
                        )
                }));

        // ── 正在录制 / 待命主面板 ────────────────────────────────
        let mut live_rows = Vec::new();
        for (ix, model) in recording_models.iter().enumerate() {
            let username = model.username.clone();
            let timer = model
                .recording_start
                .as_ref()
                .map(helpers::format_recording_timer)
                .unwrap_or_else(|| "--:--:--".to_string());
            let file_full = model.file_path.clone().unwrap_or_default();
            let file_name = std::path::Path::new(&file_full)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "-".to_string());
            let dir_path = std::path::Path::new(&file_full)
                .parent()
                .map(|p| p.to_path_buf());
            let tooltip_path = file_full.clone();
            let tone = theme::status_tone(&model.status, cx.theme());
            let status_pill = theme::pill(model.status.label(), tone, true);

            let open_dir_listener = {
                let dir_path = dir_path.clone();
                cx.listener(
                    move |_this, _: &ClickEvent, window, cx| match dir_path.as_deref() {
                        Some(dir) => {
                            if let Err(e) = helpers::open_directory(dir) {
                                window.push_notification(Notification::error(e), cx);
                            }
                        }
                        None => window.push_notification(
                            Notification::error("当前文件路径为空，无法打开目录"),
                            cx,
                        ),
                    },
                )
            };

            live_rows.push(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .items_center()
                    .gap_3()
                    .p_3()
                    .rounded(radius)
                    .bg(cx.theme().background)
                    .border_1()
                    .border_color(border)
                    .child(theme::status_dot(
                        ElementId::Name(format!("dash-live-dot-{}", ix).into()),
                        primary,
                        px(7.),
                        true,
                    ))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(foreground)
                                            .child(username),
                                    )
                                    .child(status_pill),
                            )
                            .child(
                                div()
                                    .id(ElementId::Name(format!("dash-file-{}", ix).into()))
                                    .w_full()
                                    .min_w_0()
                                    .text_xs()
                                    .font_family(mono_font.clone())
                                    .text_color(muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(tooltip_path.clone()).build(window, cx)
                                    })
                                    .child(file_name),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(21.))
                            .font_family(display_font.clone())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(primary)
                            .child(timer),
                    )
                    .child(
                        Button::new(ElementId::Name(format!("dash-dir-{}", ix).into()))
                            .xsmall()
                            .compact()
                            .ghost()
                            .icon(IconName::FolderOpen)
                            .tooltip("打开所在目录")
                            .on_click(open_dir_listener),
                    ),
            );
        }

        // 当前策略速览：待命 / 监听状态下告诉用户「打开总开关后会发生什么」
        let segment_label = match segment_mode {
            SegmentMode::None => "不分段".to_string(),
            SegmentMode::Duration => format!("每 {} 分钟分段", segment_minutes),
            SegmentMode::Size => format!("每 {} MB 分段", segment_mb),
        };
        let strategy_fact = |label: &'static str, value: String| -> AnyElement {
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .px_3()
                .child(div().text_xs().text_color(muted).child(label))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(foreground)
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(value),
                )
                .into_any_element()
        };
        let strategy_strip = h_flex()
            .w_full()
            .items_center()
            .pt_3()
            .border_t_1()
            .border_color(border)
            .child(strategy_fact("检查间隔", format!("{} 秒", check_interval)))
            .child(div().h(px(26.)).w(px(1.)).bg(border))
            .child(strategy_fact("目标分辨率", format!("{}p", resolution)))
            .child(div().h(px(26.)).w(px(1.)).bg(border))
            .child(strategy_fact("分段方式", segment_label))
            .child(div().h(px(26.)).w(px(1.)).bg(border))
            .child(strategy_fact(
                "已启用",
                format!("{} / {} 位", enabled_count, models.len()),
            ));

        let live_state: AnyElement = if !live_rows.is_empty() {
            v_flex()
                .w_full()
                .gap_2()
                .children(live_rows)
                .into_any_element()
        } else if !recording_active {
            v_flex()
                .w_full()
                .gap_3()
                .pt_4()
                .pb_2()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(div().size(px(7.)).rounded_full().bg(muted))
                        .child(div().text_xs().text_color(muted).child("总开关已关闭")),
                )
                .child(
                    div()
                        .text_size(px(24.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(foreground)
                        .child("录制已暂停"),
                )
                .child(
                    div()
                        .max_w(px(540.))
                        .text_sm()
                        .text_color(muted)
                        .child(format!(
                            "开始后，Screc 每 {} 秒检查一次已启用的 {} 位模特；开播即自动录制，完成的视频保存到输出目录。",
                            check_interval, enabled_count
                        )),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .pt_1()
                        .child({
                            let gui_state = self.gui_state.clone();
                            Button::new("dash-start-recording")
                                .primary()
                                .icon(IconName::Play)
                                .label("开始录制")
                                .on_click(cx.listener(move |_this, _: &ClickEvent, _window, cx| {
                                    gui_state.set_recording_active(true);
                                    cx.notify();
                                }))
                        })
                        .child(
                            Button::new("dash-manage-models")
                                .outline()
                                .icon(IconName::User)
                                .label("管理模特")
                                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                    this.select_page(Page::Models, cx);
                                })),
                        ),
                )
                .child(div().flex_1())
                .child(strategy_strip)
                .into_any_element()
        } else if enabled_count == 0 {
            v_flex()
                .w_full()
                .gap_3()
                .pt_4()
                .pb_2()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(theme::status_dot("dash-empty-dot", warning, px(7.), false))
                        .child(div().text_xs().text_color(warning).child("没有可录制的模特")),
                )
                .child(
                    div()
                        .text_size(px(24.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(foreground)
                        .child("先添加并启用模特"),
                )
                .child(
                    div()
                        .max_w(px(540.))
                        .text_sm()
                        .text_color(muted)
                        .child("总开关已经打开，但目前没有已启用的模特。到「模特」页添加要监控的用户名，启用后会自动开始监听。"),
                )
                .child(
                    h_flex().gap_2().items_center().pt_1().child(
                        Button::new("dash-goto-models")
                            .primary()
                            .icon(IconName::User)
                            .label("去添加模特")
                            .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                this.select_page(Page::Models, cx);
                            })),
                    ),
                )
                .child(div().flex_1())
                .child(strategy_strip)
                .into_any_element()
        } else {
            v_flex()
                .w_full()
                .gap_3()
                .pt_4()
                .pb_2()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(theme::status_dot("dash-waiting-dot", primary, px(7.), true))
                        .child(div().text_xs().text_color(primary).child("正在监听")),
                )
                .child(
                    div()
                        .text_size(px(24.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(foreground)
                        .child("等待开播"),
                )
                .child(
                    div()
                        .max_w(px(540.))
                        .text_sm()
                        .text_color(muted)
                        .child(format!(
                            "正在监视已启用的 {} 位模特，每 {} 秒检查一次；检测到开播后会自动开始录制。",
                            enabled_count, check_interval
                        )),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .pt_1()
                        .child({
                            let gui_state = self.gui_state.clone();
                            Button::new("dash-stop-recording")
                                .outline()
                                .icon(IconName::Square)
                                .label("停止录制")
                                .on_click(cx.listener(move |_this, _: &ClickEvent, _window, cx| {
                                    gui_state.set_recording_active(false);
                                    cx.notify();
                                }))
                        })
                        .child(
                            Button::new("dash-view-models")
                                .ghost()
                                .icon(IconName::User)
                                .label("查看模特")
                                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                    this.select_page(Page::Models, cx);
                                })),
                        ),
                )
                .child(div().flex_1())
                .child(strategy_strip)
                .into_any_element()
        };

        let live_count = recording_models.len();
        let output_dir_for_button = output_dir.clone();
        let live_section = theme::panel(cx)
            .p_5()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(foreground)
                                    .child("正在录制"),
                            )
                            .when(live_count > 0, |this| {
                                this.child(theme::pill(live_count.to_string(), primary, false))
                            }),
                    )
                    .child(
                        Button::new("dash-open-output-dir")
                            .xsmall()
                            .compact()
                            .ghost()
                            .icon(IconName::FolderOpen)
                            .label("输出目录")
                            .on_click(cx.listener(move |_this, _: &ClickEvent, window, cx| {
                                if let Err(e) = helpers::open_directory(std::path::Path::new(
                                    &output_dir_for_button,
                                )) {
                                    window.push_notification(Notification::error(e), cx);
                                }
                            })),
                    ),
            )
            .child(live_state);

        // ── 最近录制 ──────────────────────────────────────────────
        let recent: Vec<_> = recordings
            .iter()
            .filter(|f| f.kind == RecordingKind::Completed)
            .take(5)
            .collect();
        let mut recent_rows = Vec::new();
        for (ix, file) in recent.iter().enumerate() {
            let file_name = file.file_name.clone();
            let full_path = file.path.clone();
            let tooltip_path = full_path.display().to_string();
            let duration = file
                .duration_secs
                .map(helpers::format_playback_duration)
                .unwrap_or_else(|| "-".to_string());
            let meta = format!(
                "{} · {} · {}",
                file.username,
                helpers::format_bytes(file.size_bytes),
                duration
            );
            let play_listener = {
                let path = full_path.clone();
                cx.listener(move |_this, _: &ClickEvent, window, cx| {
                    if let Err(e) = helpers::open_path(&path) {
                        window.push_notification(Notification::error(e), cx);
                    }
                })
            };
            let reveal_listener = {
                let path = full_path.clone();
                cx.listener(move |_this, _: &ClickEvent, window, cx| {
                    if let Err(e) = helpers::reveal_path(&path) {
                        window.push_notification(Notification::error(e), cx);
                    }
                })
            };
            recent_rows.push(
                theme::hover_row(cx, hover_bg)
                    .px_2()
                    .py_2()
                    .gap_2()
                    .child(
                        div()
                            .w(px(20.))
                            .flex_none()
                            .text_xs()
                            .font_family(display_font.clone())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(muted.opacity(0.7))
                            .child(format!("{:02}", ix + 1)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .id(ElementId::Name(format!("dash-recent-{}", ix).into()))
                                    .w_full()
                                    .min_w_0()
                                    .text_size(px(12.5))
                                    .font_family(mono_font.clone())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(foreground)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(tooltip_path.clone()).build(window, cx)
                                    })
                                    .child(file_name),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(meta),
                            ),
                    )
                    .child(
                        Button::new(ElementId::Name(format!("dash-recent-play-{}", ix).into()))
                            .xsmall()
                            .compact()
                            .ghost()
                            .icon(IconName::Play)
                            .tooltip("播放")
                            .on_click(play_listener),
                    )
                    .child(
                        Button::new(ElementId::Name(format!("dash-recent-dir-{}", ix).into()))
                            .xsmall()
                            .compact()
                            .ghost()
                            .icon(IconName::FolderOpen)
                            .tooltip("打开所在目录")
                            .on_click(reveal_listener),
                    ),
            );
        }

        let recent_content: AnyElement = if recent_rows.is_empty() {
            v_flex()
                .w_full()
                .items_center()
                .gap_2()
                .py_10()
                .child(
                    div()
                        .size(px(44.))
                        .rounded_full()
                        .bg(cx.theme().accent)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            Icon::new(IconName::FolderOpen)
                                .size(px(20.))
                                .text_color(muted),
                        ),
                )
                .child(div().text_sm().text_color(foreground).child("暂无录制文件"))
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child("录制完成的视频会出现在这里"),
                )
                .into_any_element()
        } else {
            v_flex().w_full().children(recent_rows).into_any_element()
        };

        let recent_section = theme::panel(cx)
            .w(px(360.))
            .flex_shrink_0()
            .p_4()
            .gap_1()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .pb_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(foreground)
                            .child("最近录制"),
                    )
                    .child(
                        Button::new("dash-view-recordings")
                            .xsmall()
                            .compact()
                            .ghost()
                            .label("查看全部 →")
                            .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                this.select_page(Page::Recordings, cx);
                            })),
                    ),
            )
            .child(recent_content);

        // ── 需要关注 ──────────────────────────────────────────────
        let problems = self.gui_state.recent_problem_logs(5);
        let problem_count = problems.len();
        let problem_rows: Vec<AnyElement> = problems
            .into_iter()
            .enumerate()
            .map(|(ix, entry)| {
                let time = entry.timestamp.strftime("%H:%M:%S").to_string();
                let tone = match entry.level {
                    LogLevel::Error => danger,
                    _ => warning,
                };
                let level = entry.level.label().to_string();
                let message = entry.message.clone();
                let tooltip_msg = message.clone();
                theme::hover_row(cx, hover_bg)
                    .items_start()
                    .gap_2p5()
                    .px_2()
                    .py_1p5()
                    .child(
                        div()
                            .flex_none()
                            .pt(px(3.))
                            .text_xs()
                            .font_family(mono_font.clone())
                            .text_color(muted)
                            .child(time),
                    )
                    .child(
                        div()
                            .flex_none()
                            .pt(px(1.))
                            .child(theme::pill(level, tone, true)),
                    )
                    .child(
                        div()
                            .id(ElementId::Name(format!("dash-problem-{}", ix).into()))
                            .flex_1()
                            .min_w_0()
                            .pt(px(2.))
                            .text_xs()
                            .text_color(foreground)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .tooltip(move |window, cx| {
                                Tooltip::new(tooltip_msg.clone()).build(window, cx)
                            })
                            .child(message),
                    )
                    .into_any_element()
            })
            .collect();

        let alert_content: AnyElement = if problem_rows.is_empty() {
            h_flex()
                .items_center()
                .gap_2()
                .px_2()
                .py_2()
                .child(theme::status_dot("dash-health-dot", success, px(6.), false))
                .child(div().text_sm().text_color(foreground).child("运行正常"))
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child("最近没有警告或错误日志"),
                )
                .into_any_element()
        } else {
            v_flex().w_full().children(problem_rows).into_any_element()
        };

        let alert_section = theme::panel(cx)
            .p_4()
            .gap_1()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .pb_1()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(foreground)
                                    .child("需要关注"),
                            )
                            .when(problem_count > 0, |this| {
                                this.child(theme::pill(problem_count.to_string(), warning, false))
                            }),
                    )
                    .child(
                        Button::new("dash-view-logs")
                            .xsmall()
                            .compact()
                            .ghost()
                            .label("查看日志 →")
                            .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                this.log_level_filter = LogFilter::Warn;
                                this.select_page(Page::Logs, cx);
                            })),
                    ),
            )
            .child(alert_content);

        v_flex()
            .id("dashboard-scroll")
            .size_full()
            .gap_4()
            .overflow_y_scroll()
            .child(metrics_row)
            .child(
                h_flex()
                    .w_full()
                    .items_stretch()
                    .gap_4()
                    .child(live_section)
                    .child(recent_section),
            )
            .child(alert_section)
            .into_any_element()
    }
}
