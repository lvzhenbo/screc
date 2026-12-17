use std::path::Path;

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui_kit::component::empty::{
    Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyMediaVariant, EmptyTitle,
};
use gpui_kit::component::input::Input;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::table::{TableBody, TableCell, TableHead, TableHeader, TableRow};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::*;
use gpui_kit::*;

use screc_core::recordings::RecordingKind;

use super::helpers;
use super::{AppView, ModelFilter, Page, theme};
use crate::shared_state::ModelStatus;

impl AppView {
    fn add_model_from_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let username = self.new_model_input.read(cx).value().trim().to_string();
        if username.is_empty() {
            return;
        }
        if self
            .gui_state
            .models_snapshot()
            .iter()
            .any(|m| m.username == username)
        {
            self.model_feedback = Some((format!("模特 {} 已存在", username), false));
            cx.notify();
            return;
        }
        let enabled = self.new_model_enabled;
        self.gui_state.add_model(&username, enabled);
        self.new_model_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.model_feedback = Some((format!("已添加模特 {}", username), true));
        window.push_notification(
            Notification::success(format!("已添加模特 {}", username)),
            cx,
        );
        cx.notify();
    }

    fn delete_model_with_confirm(
        &mut self,
        username: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let model = self
            .gui_state
            .models_snapshot()
            .iter()
            .find(|m| m.username == username)
            .cloned();
        let needs_confirm = model.as_ref().is_some_and(|m| m.enabled || m.is_recording);
        if needs_confirm {
            let gui_state = self.gui_state.clone();
            window.open_alert_dialog(cx, move |alert, _, _| {
                let gs = gui_state.clone();
                let name = username.clone();
                alert
                    .confirm()
                    .title("删除模特")
                    .description(format!(
                        "确定删除模特「{}」吗？如果正在录制，将停止其录制任务。",
                        name
                    ))
                    .ok_text("删除")
                    .ok_variant(ButtonVariant::Danger)
                    .cancel_text("取消")
                    .on_ok(move |_, window, cx| {
                        gs.remove_model(&name);
                        window.push_notification(
                            Notification::success(format!("已删除模特 {}", name)),
                            cx,
                        );
                        true
                    })
            });
        } else {
            self.gui_state.remove_model(&username);
            window.push_notification(
                Notification::success(format!("已删除模特 {}", username)),
                cx,
            );
        }
    }

    fn disable_all_models(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let models = self.gui_state.models_snapshot();
        if !models.iter().any(|m| m.enabled) {
            window.push_notification(Notification::info("没有已启用的模特"), cx);
            return;
        }
        let any_recording = models.iter().any(|m| m.is_recording);
        if any_recording {
            let gui_state = self.gui_state.clone();
            window.open_alert_dialog(cx, move |alert, _, _| {
                let gs = gui_state.clone();
                alert
                    .confirm()
                    .title("停用全部模特")
                    .description("当前有模特正在录制，停用将停止其录制任务。确定继续吗？")
                    .ok_text("全部停用")
                    .ok_variant(ButtonVariant::Danger)
                    .cancel_text("取消")
                    .on_ok(move |_, window, cx| {
                        let snapshot = gs.models_snapshot();
                        for model in snapshot.iter().filter(|m| m.enabled) {
                            gs.set_model_enabled(&model.username, false);
                        }
                        window.push_notification(Notification::info("已停用全部模特"), cx);
                        true
                    })
            });
        } else {
            for model in models.iter().filter(|m| m.enabled) {
                self.gui_state.set_model_enabled(&model.username, false);
            }
            window.push_notification(Notification::info("已停用全部模特"), cx);
        }
    }

    /// 渲染模特页：筛选/批量操作/添加栏/表格 + 右侧详情面板
    pub(super) fn render_models_page(
        &mut self,
        models: &[ModelStatus],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        // 处理回车添加后遗留的清空请求（订阅回调里没有 window）
        if self.model_input_clear_pending {
            self.model_input_clear_pending = false;
            self.new_model_input
                .update(cx, |state, cx| state.set_value("", window, cx));
        }

        // 选中的模特已不存在时自动关闭详情面板
        if let Some(ref selected) = self.selected_model
            && !models.iter().any(|m| &m.username == selected)
        {
            self.selected_model = None;
        }

        let search = self.model_search_text.trim().to_lowercase();
        let filter = self.model_filter;
        let filtered: Vec<&ModelStatus> = models
            .iter()
            .filter(|m| {
                filter.matches(m)
                    && (search.is_empty() || m.username.to_lowercase().contains(&search))
            })
            .collect();
        let shown_count = filtered.len();
        let total_count = models.len();
        let enabled_count = models.iter().filter(|m| m.enabled).count();
        let all_enabled = enabled_count == total_count && total_count > 0;

        let foreground = cx.theme().foreground;
        let muted = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let surface = cx.theme().group_box;
        let accent = cx.theme().accent;
        let primary = cx.theme().primary;
        let success = cx.theme().success;
        let danger = cx.theme().danger;
        let radius_lg = cx.theme().radius_lg;
        let mono_font = self.log_font.clone();
        let display_font = self.display_font.clone();

        // ── 筛选条：状态胶囊 + 搜索 + 计数 + 批量启停 ──────────────
        let filter_pills: Vec<AnyElement> = ModelFilter::ALL
            .into_iter()
            .map(|f| {
                theme::filter_pill(
                    ElementId::Name(format!("model-filter-{}", f.key()).into()),
                    f.label(),
                    self.model_filter == f,
                    primary.opacity(0.16),
                    primary,
                    muted,
                    accent,
                    cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.model_filter = f;
                        cx.notify();
                    }),
                )
            })
            .collect();

        let toolbar = h_flex()
            .w_full()
            .min_w_0()
            .items_center()
            .flex_wrap()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(radius_lg)
            .bg(surface)
            .border_1()
            .border_color(border)
            .child(h_flex().items_center().gap_1().children(filter_pills))
            .child(
                div()
                    .w(px(210.))
                    .child(Input::new(&self.model_search).cleanable(true)),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(muted)
                    .child(format!("显示 {} / 共 {} 个", shown_count, total_count)),
            )
            .child(div().flex_1())
            .child(
                Button::new("enable-all-models")
                    .small()
                    .compact()
                    .ghost()
                    .label("全部启用")
                    .disabled(all_enabled)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        let snapshot = this.gui_state.models_snapshot();
                        for model in snapshot.iter().filter(|m| !m.enabled) {
                            this.gui_state.set_model_enabled(&model.username, true);
                        }
                        window.push_notification(Notification::info("已启用全部模特"), cx);
                        cx.notify();
                    })),
            )
            .child(
                Button::new("disable-all-models")
                    .small()
                    .compact()
                    .ghost()
                    .label("全部停用")
                    .disabled(enabled_count == 0)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.disable_all_models(window, cx);
                        cx.notify();
                    })),
            );

        // ── 添加栏 ───────────────────────────────────────────────
        let add_bar = h_flex()
            .w_full()
            .min_w_0()
            .gap_2p5()
            .items_center()
            .flex_wrap()
            .px_3()
            .py_2()
            .rounded(radius_lg)
            .bg(surface)
            .border_1()
            .border_color(border)
            .child(
                div()
                    .flex_none()
                    .size(px(28.))
                    .rounded(px(8.))
                    .bg(primary.opacity(0.14))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(Icon::new(IconName::Plus).size(px(15.)).text_color(primary)),
            )
            .child(
                div()
                    .flex_none()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(foreground)
                    .child("添加模特"),
            )
            .child(
                div()
                    .w(px(260.))
                    .child(Input::new(&self.new_model_input).cleanable(true)),
            )
            .child(
                h_flex()
                    .flex_none()
                    .gap_1p5()
                    .items_center()
                    .child(div().text_xs().text_color(muted).child("添加后启用"))
                    .child(
                        Switch::new("new-model-enabled")
                            .checked(self.new_model_enabled)
                            .xsmall()
                            .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                this.new_model_enabled = *checked;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                Button::new("add-model")
                    .compact()
                    .primary()
                    .icon(IconName::Plus)
                    .label("添加")
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.add_model_from_input(window, cx);
                    })),
            )
            .children(self.model_feedback.clone().map(|(msg, ok)| {
                h_flex()
                    .flex_none()
                    .items_center()
                    .gap_1p5()
                    .child(
                        Icon::new(if ok {
                            IconName::CircleCheck
                        } else {
                            IconName::CircleAlert
                        })
                        .size(px(14.))
                        .text_color(if ok { success } else { danger }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if ok { success } else { danger })
                            .child(msg),
                    )
            }));

        // ── 表格行 ───────────────────────────────────────────────
        let mut rows: Vec<TableRow> = Vec::new();
        for (row_ix, model) in filtered.iter().enumerate() {
            let enabled = model.enabled;
            let username = model.username.clone();
            let is_recording = model.is_recording;
            let can_move_up = row_ix > 0;
            let can_move_down = row_ix + 1 < filtered.len();
            let timer_text = if let Some(ref start) = model.recording_start {
                helpers::format_recording_timer(start)
            } else {
                "-".to_string()
            };
            let rec_cell: AnyElement = if is_recording {
                h_flex()
                    .gap_1p5()
                    .items_center()
                    .child(theme::status_dot(
                        ElementId::Name(format!("model-rec-dot-{username}").into()),
                        primary,
                        px(6.),
                        true,
                    ))
                    .child(
                        div()
                            .text_sm()
                            .font_family(display_font.clone())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(primary)
                            .child(timer_text),
                    )
                    .into_any_element()
            } else {
                h_flex()
                    .gap_1p5()
                    .items_center()
                    .child(
                        div()
                            .size(px(6.))
                            .rounded_full()
                            .border_1()
                            .border_color(muted),
                    )
                    .child(div().text_xs().text_color(muted).child("待机"))
                    .into_any_element()
            };
            let file_full = model.file_path.clone().unwrap_or_default();
            let file_name = if file_full.is_empty() {
                "-".to_string()
            } else {
                Path::new(&file_full)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| file_full.clone())
            };
            let file_tooltip = if file_full.is_empty() {
                "无当前文件".to_string()
            } else {
                file_full.clone()
            };
            let tone = theme::status_tone(&model.status, cx.theme());
            let status_pill = theme::pill(model.status.label(), tone, true);
            let disabled_pill = (!enabled).then(|| theme::pill("已停用", muted, false));

            let gui_state_toggle = self.gui_state.clone();
            let username_toggle = username.clone();
            let on_toggle = cx.listener(move |_this, checked: &bool, _window, cx| {
                gui_state_toggle.set_model_enabled(&username_toggle, *checked);
                cx.notify();
            });

            let username_detail = username.clone();
            let on_detail = cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.selected_model = Some(username_detail.clone());
                this.gui_state.request_recordings_refresh();
                cx.notify();
            });

            let username_detail_icon = username.clone();
            let on_detail_icon = cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.selected_model = Some(username_detail_icon.clone());
                this.gui_state.request_recordings_refresh();
                cx.notify();
            });

            let username_move_up = username.clone();
            let on_move_up = cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.gui_state.move_model(&username_move_up, -1);
                cx.notify();
            });

            let username_move_down = username.clone();
            let on_move_down = cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.gui_state.move_model(&username_move_down, 1);
                cx.notify();
            });

            let username_delete = username.clone();
            let on_delete = cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.delete_model_with_confirm(username_delete.clone(), window, cx);
                cx.notify();
            });

            let row = TableRow::new()
                .child(
                    TableCell::new().w(px(56.)).child(
                        Switch::new(ElementId::Name(format!("model-enabled-{username}").into()))
                            .checked(enabled)
                            .xsmall()
                            .on_click(on_toggle),
                    ),
                )
                .child(
                    TableCell::new().w(px(130.)).child(
                        Button::new(ElementId::Name(format!("model-name-{username}").into()))
                            .ghost()
                            .compact()
                            .label(username.clone())
                            .tooltip("查看详情")
                            .on_click(on_detail),
                    ),
                )
                .child(
                    TableCell::new().w(px(150.)).child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(status_pill)
                            .children(disabled_pill),
                    ),
                )
                .child(TableCell::new().w(px(116.)).child(rec_cell))
                .child(
                    TableCell::new().flex_1().min_w_0().child(
                        div()
                            .id(ElementId::Name(format!("filepath-{username}").into()))
                            .w_full()
                            .min_w_0()
                            .text_xs()
                            .font_family(mono_font.clone())
                            .text_color(muted)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .tooltip(move |window, cx| {
                                Tooltip::new(file_tooltip.clone()).build(window, cx)
                            })
                            .child(file_name),
                    ),
                )
                .child(
                    TableCell::new().w(px(132.)).child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                Button::new(ElementId::Name(format!("detail-{username}").into()))
                                    .xsmall()
                                    .compact()
                                    .ghost()
                                    .icon(IconName::Eye)
                                    .tooltip("查看详情")
                                    .on_click(on_detail_icon),
                            )
                            .child(
                                Button::new(ElementId::Name(format!("move-up-{username}").into()))
                                    .xsmall()
                                    .compact()
                                    .ghost()
                                    .icon(IconName::ChevronUp)
                                    .disabled(!can_move_up)
                                    .tooltip("上移")
                                    .on_click(on_move_up),
                            )
                            .child(
                                Button::new(ElementId::Name(
                                    format!("move-down-{username}").into(),
                                ))
                                .xsmall()
                                .compact()
                                .ghost()
                                .icon(IconName::ChevronDown)
                                .disabled(!can_move_down)
                                .tooltip("下移")
                                .on_click(on_move_down),
                            )
                            .child(
                                Button::new(ElementId::Name(
                                    format!("delete-model-{username}").into(),
                                ))
                                .xsmall()
                                .compact()
                                .ghost()
                                .icon(IconName::Delete)
                                .tooltip("删除")
                                .on_click(on_delete),
                            ),
                    ),
                );

            rows.push(row);
        }

        let table_area = if rows.is_empty() {
            let (title, description) = if total_count == 0 {
                ("还没有模特", "在上方输入用户名添加并启用")
            } else {
                ("没有匹配的结果", "试试清除搜索或切换筛选")
            };
            Empty::new()
                .header(
                    EmptyHeader::new()
                        .media(
                            EmptyMedia::new()
                                .with_variant(EmptyMediaVariant::Icon)
                                .child(Icon::new(IconName::User).size(px(24.))),
                        )
                        .title(EmptyTitle::new().child(title))
                        .description(EmptyDescription::new().child(description)),
                )
                .flex_1()
                .min_h_0()
                .self_stretch()
                .into_any_element()
        } else {
            v_flex()
                .flex_1()
                .min_h_0()
                .self_stretch()
                .w_full()
                .overflow_hidden()
                .rounded(radius_lg)
                .bg(cx.theme().table)
                .border_1()
                .border_color(border)
                .child(
                    TableHeader::new().child(
                        TableRow::new()
                            .child(TableHead::new().w(px(56.)).child("启用"))
                            .child(TableHead::new().w(px(130.)).child("模特"))
                            .child(TableHead::new().w(px(150.)).child("状态"))
                            .child(TableHead::new().w(px(116.)).child("录制"))
                            .child(TableHead::new().flex_1().child("当前文件"))
                            .child(TableHead::new().w(px(132.)).child("操作")),
                    ),
                )
                .child(
                    div()
                        .relative()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(
                            div()
                                .id("model-table-body")
                                .size_full()
                                .overflow_y_scroll()
                                .track_scroll(&self.table_scroll_handle)
                                .child(TableBody::new().children(rows)),
                        )
                        .vertical_scrollbar(&self.table_scroll_handle),
                )
                .into_any_element()
        };

        // ── 详情面板 ─────────────────────────────────────────────
        let selected_info = self
            .selected_model
            .as_ref()
            .and_then(|sel| models.iter().find(|m| &m.username == sel).cloned());

        let detail_panel: Option<AnyElement> =
            selected_info.map(|model| self.render_model_detail(model, cx));

        let body = h_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .items_stretch()
            .gap_3()
            .child(table_area)
            .children(detail_panel);

        v_flex()
            .size_full()
            .gap_3()
            .child(toolbar)
            .child(add_bar)
            .child(body)
            .into_any_element()
    }

    /// 渲染单个模特的详情面板（启用开关、当前录制、历史与日志）
    fn render_model_detail(&mut self, model: ModelStatus, cx: &mut Context<Self>) -> AnyElement {
        let foreground = cx.theme().foreground;
        let muted = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let primary = cx.theme().primary;
        let success = cx.theme().success;
        let warning = cx.theme().warning;
        let danger = cx.theme().danger;
        let info = cx.theme().info;
        let radius = cx.theme().radius;
        let table_hover = cx.theme().table_hover;
        let mono_font = self.log_font.clone();
        let display_font = self.display_font.clone();
        let username = model.username.clone();
        let tone = theme::status_tone(&model.status, cx.theme());
        let status_pill = theme::pill(model.status.label(), tone, true);
        let gui_state_toggle = self.gui_state.clone();
        let username_toggle = username.clone();
        let username_delete = username.clone();

        let current_file = model.file_path.clone().unwrap_or_default();
        let current_timer = model
            .recording_start
            .as_ref()
            .map(helpers::format_recording_timer)
            .unwrap_or_default();
        let current_file_tooltip = current_file.clone();
        let open_dir_path = (!current_file.is_empty())
            .then(|| Path::new(&current_file).parent().map(Path::to_path_buf))
            .flatten();
        let open_dir_listener =
            cx.listener(
                move |_this, _: &ClickEvent, window, cx| match open_dir_path.as_deref() {
                    Some(dir) => {
                        if let Err(e) = helpers::open_directory(dir) {
                            window.push_notification(Notification::error(e), cx);
                        }
                    }
                    None => window.push_notification(
                        Notification::error("当前没有录制文件，无法打开目录"),
                        cx,
                    ),
                },
            );

        // 该模特的录制历史
        let recordings = self.gui_state.recordings_snapshot();
        let history: Vec<_> = recordings
            .iter()
            .filter(|f| f.kind == RecordingKind::Completed && f.username == username)
            .take(5)
            .collect();
        let mut history_rows = Vec::new();
        for (ix, file) in history.iter().enumerate() {
            let full_path = file.path.clone();
            let file_name = file.file_name.clone();
            let tooltip_path = full_path.display().to_string();
            let meta = format!(
                "{} · {}",
                helpers::format_bytes(file.size_bytes),
                file.duration_secs
                    .map(helpers::format_playback_duration)
                    .unwrap_or_else(|| "-".to_string())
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
            history_rows.push(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_1()
                    .px_1()
                    .py_1()
                    .rounded(radius)
                    .hover(move |style| style.bg(table_hover))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .id(ElementId::Name(
                                        format!("history-file-{username}-{ix}").into(),
                                    ))
                                    .w_full()
                                    .min_w_0()
                                    .text_xs()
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
                            .child(div().text_xs().text_color(muted).child(meta)),
                    )
                    .child(
                        Button::new(ElementId::Name(
                            format!("history-play-{username}-{ix}").into(),
                        ))
                        .xsmall()
                        .compact()
                        .ghost()
                        .icon(IconName::Play)
                        .tooltip("播放")
                        .on_click(play_listener),
                    )
                    .child(
                        Button::new(ElementId::Name(
                            format!("history-dir-{username}-{ix}").into(),
                        ))
                        .xsmall()
                        .compact()
                        .ghost()
                        .icon(IconName::FolderOpen)
                        .tooltip("打开所在目录")
                        .on_click(reveal_listener),
                    ),
            );
        }

        // 该模特最近日志
        let logs = self.gui_state.logs_for_model(&username, 5);
        let log_rows: Vec<AnyElement> = logs
            .into_iter()
            .enumerate()
            .map(|(ix, entry)| {
                let time = entry.timestamp.strftime("%H:%M:%S").to_string();
                let level_color = match entry.level {
                    crate::shared_state::LogLevel::Error => danger,
                    crate::shared_state::LogLevel::Warn => warning,
                    crate::shared_state::LogLevel::Info => success,
                    crate::shared_state::LogLevel::Debug => info,
                };
                let level = entry.level.label().to_string();
                let message = entry.message.clone();
                let tooltip_msg = message.clone();
                h_flex()
                    .w_full()
                    .items_start()
                    .gap_1p5()
                    .px_1()
                    .child(
                        div()
                            .text_xs()
                            .font_family(mono_font.clone())
                            .text_color(muted)
                            .flex_shrink_0()
                            .child(time),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(level_color)
                            .flex_shrink_0()
                            .child(level),
                    )
                    .child(
                        div()
                            .id(ElementId::Name(format!("model-log-{username}-{ix}").into()))
                            .flex_1()
                            .min_w_0()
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

        let view_all_username = username.clone();
        let view_all_listener = cx.listener(move |this, _: &ClickEvent, window, cx| {
            let name = view_all_username.clone();
            this.recordings_search_text = name.clone();
            this.recordings_search
                .update(cx, |state, cx| state.set_value(name, window, cx));
            this.recordings_status_filter = super::RecordingFilter::All;
            this.select_page(Page::Recordings, cx);
        });

        let section_label = |text: &'static str| -> Div {
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(muted)
                .child(text)
        };

        theme::panel(cx)
            .id("model-detail")
            .w(px(320.))
            .flex_shrink_0()
            .h_full()
            .overflow_y_scroll()
            .p_4()
            .gap_3()
            // 头部
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_base()
                            .font_weight(FontWeight::BOLD)
                            .text_color(foreground)
                            .child(username.clone()),
                    )
                    .child(status_pill)
                    .child(div().flex_1())
                    .child(
                        Button::new("close-model-detail")
                            .xsmall()
                            .compact()
                            .ghost()
                            .icon(IconName::Close)
                            .tooltip("关闭详情")
                            .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                                this.selected_model = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(div().w_full().h(px(1.)).bg(border))
            // 启用开关
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(div().text_sm().text_color(foreground).child("启用录制"))
                    .child(
                        Switch::new(ElementId::Name(format!("detail-enabled-{username}").into()))
                            .checked(model.enabled)
                            .xsmall()
                            .on_click(cx.listener(move |_this, checked: &bool, _window, cx| {
                                gui_state_toggle.set_model_enabled(&username_toggle, *checked);
                                cx.notify();
                            })),
                    ),
            )
            // 当前录制
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .child(section_label("当前录制"))
                    .child(if model.is_recording {
                        v_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(theme::status_dot(
                                        ElementId::Name(
                                            format!("detail-rec-dot-{username}").into(),
                                        ),
                                        primary,
                                        px(6.),
                                        true,
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(20.))
                                            .font_family(display_font.clone())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(primary)
                                            .child(current_timer),
                                    ),
                            )
                            .child(
                                div()
                                    .id("detail-current-file")
                                    .w_full()
                                    .min_w_0()
                                    .text_xs()
                                    .font_family(mono_font.clone())
                                    .text_color(muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(current_file_tooltip.clone()).build(window, cx)
                                    })
                                    .child(current_file.clone()),
                            )
                            .child(
                                h_flex().w_full().child(
                                    Button::new("detail-open-dir")
                                        .xsmall()
                                        .compact()
                                        .outline()
                                        .icon(IconName::FolderOpen)
                                        .label("打开所在目录")
                                        .on_click(open_dir_listener),
                                ),
                            )
                            .into_any_element()
                    } else {
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child("当前未录制")
                            .into_any_element()
                    }),
            )
            .child(div().w_full().h(px(1.)).bg(border))
            // 录制历史
            .child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(section_label("录制历史"))
                            .child(
                                Button::new("detail-view-all-recordings")
                                    .xsmall()
                                    .compact()
                                    .ghost()
                                    .label("查看全部 →")
                                    .on_click(view_all_listener),
                            ),
                    )
                    .child(if history_rows.is_empty() {
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child("暂无已完成录制")
                            .into_any_element()
                    } else {
                        v_flex()
                            .w_full()
                            .gap_0p5()
                            .children(history_rows)
                            .into_any_element()
                    }),
            )
            .child(div().w_full().h(px(1.)).bg(border))
            // 最近日志
            .child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(section_label("最近日志"))
                    .child(if log_rows.is_empty() {
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child("暂无相关日志")
                            .into_any_element()
                    } else {
                        v_flex()
                            .w_full()
                            .gap_1()
                            .children(log_rows)
                            .into_any_element()
                    }),
            )
            // 底部危险操作
            .child(
                h_flex().w_full().child(
                    Button::new("detail-delete-model")
                        .xsmall()
                        .compact()
                        .ghost()
                        .icon(IconName::Delete)
                        .label("删除模特")
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.delete_model_with_confirm(username_delete.clone(), window, cx);
                            cx.notify();
                        })),
                ),
            )
            .into_any_element()
    }
}
