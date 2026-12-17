use std::path::Path;

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui_kit::component::empty::{
    Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyMediaVariant, EmptyTitle,
};
use gpui_kit::component::input::Input;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::table::{TableBody, TableCell, TableHead, TableHeader, TableRow};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::*;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use screc_core::recordings::RecordingFile;

use super::helpers::{self, RecordingDisplayState};
use super::{AppView, RecordingFilter, RecordingSort, theme};

impl AppView {
    /// 渲染录制文件管理页：概览统计条 + 筛选排序 + 文件表格
    pub(super) fn render_recordings_page(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let files_snapshot = self.gui_state.recordings_snapshot();
        let models = self.gui_state.models_snapshot();
        let scanning = self.gui_state.is_scanning_recordings();
        let scan_error = self.gui_state.recordings_error();
        let output_dir = self.gui_state.with_app_config(|c| c.get_output_dir());

        // 派生视图缓存：仅在录制库版本 / 模特状态 / 收尾集合变化时重新分类，
        // 避免每帧克隆全部 recording 文件并逐个加锁查询收尾状态
        let classified_key = (
            self.gui_state.recordings_version(),
            self.gui_state.models_version(),
            self.gui_state.finalizing_version(),
        );
        if self.recordings_classified_key != Some(classified_key) {
            self.recordings_classified = files_snapshot
                .iter()
                .map(|file| {
                    let state = helpers::classify_recording(
                        file,
                        &models,
                        self.gui_state.is_file_finalizing(&file.path),
                    );
                    (file.clone(), state)
                })
                .collect();
            self.recordings_classified_key = Some(classified_key);
        }
        let all = &self.recordings_classified;

        let total_files = all.len();
        let total_bytes: u64 = all.iter().map(|(f, _)| f.size_bytes).sum();
        let completed_count = all
            .iter()
            .filter(|(_, state)| *state == RecordingDisplayState::Completed)
            .count();
        let residue_count = all
            .iter()
            .filter(|(_, state)| *state == RecordingDisplayState::Residue)
            .count();

        // 搜索 + 状态筛选 + 排序
        let search = self.recordings_search_text.trim().to_lowercase();
        let status_filter = self.recordings_status_filter;
        let mut filtered: Vec<&(RecordingFile, RecordingDisplayState)> = all
            .iter()
            .filter(|(file, state)| {
                let status_ok = match status_filter {
                    RecordingFilter::All => true,
                    RecordingFilter::Completed => *state == RecordingDisplayState::Completed,
                    RecordingFilter::Active => matches!(
                        state,
                        RecordingDisplayState::Recording | RecordingDisplayState::Finalizing
                    ),
                    RecordingFilter::Residue => *state == RecordingDisplayState::Residue,
                };
                let search_ok = search.is_empty()
                    || file.username.to_lowercase().contains(&search)
                    || file.file_name.to_lowercase().contains(&search);
                status_ok && search_ok
            })
            .collect();
        match self.recordings_sort {
            RecordingSort::Newest => {
                filtered.sort_by_key(|item| std::cmp::Reverse(item.0.modified_unix_secs));
            }
            RecordingSort::Largest => {
                filtered.sort_by_key(|item| std::cmp::Reverse(item.0.size_bytes));
            }
            RecordingSort::Longest => filtered.sort_by(|a, b| {
                b.0.duration_secs
                    .unwrap_or(-1.0)
                    .partial_cmp(&a.0.duration_secs.unwrap_or(-1.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
        }

        let foreground = cx.theme().foreground;
        let muted = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let surface = cx.theme().group_box;
        let accent = cx.theme().accent;
        let primary = cx.theme().primary;
        let danger = cx.theme().danger;
        let success = cx.theme().success;
        let warning = cx.theme().warning;
        let info = cx.theme().info;
        let radius = cx.theme().radius;
        let radius_lg = cx.theme().radius_lg;
        let mono_font = self.log_font.clone();
        let display_font = self.display_font.clone();

        // ── 概览统计条 ───────────────────────────────────────────
        let output_dir_tooltip = output_dir.clone();
        let output_dir_for_button = output_dir.clone();
        let refresh_state = self.gui_state.clone();
        let open_dir_listener = cx.listener(move |_this, _: &ClickEvent, window, cx| {
            if let Err(e) = helpers::open_directory(Path::new(&output_dir_for_button)) {
                window.push_notification(Notification::error(e), cx);
            }
        });
        let refresh_listener = cx.listener(move |_this, _: &ClickEvent, _window, cx| {
            refresh_state.request_recordings_refresh();
            cx.notify();
        });

        let cleanup_button = (residue_count > 0).then(|| {
            let cleanup_state = self.gui_state.clone();
            Button::new("cleanup-residue")
                .small()
                .compact()
                .outline()
                .icon(IconName::Delete)
                .label(format!("清理残留 ({})", residue_count))
                .on_click(cx.listener(move |_this, _: &ClickEvent, window, cx| {
                    let gs = cleanup_state.clone();
                    let _ = window.open_alert_dialog(cx, move |alert, _, _| {
                        let gs = gs.clone();
                        let files = gs.recordings_snapshot();
                        let models = gs.models_snapshot();
                        let residue: Vec<_> = files
                            .iter()
                            .filter(|f| {
                                helpers::classify_recording(
                                    f,
                                    &models,
                                    gs.is_file_finalizing(&f.path),
                                ) == RecordingDisplayState::Residue
                            })
                            .cloned()
                            .collect();
                        let bytes: u64 = residue.iter().map(|f| f.size_bytes).sum();
                        alert
                            .confirm()
                            .title("清理残留文件")
                            .description(format!(
                                "将永久删除 {} 个未完成的临时文件（共 {}），确定继续吗？",
                                residue.len(),
                                helpers::format_bytes(bytes)
                            ))
                            .ok_text("清理")
                            .ok_variant(ButtonVariant::Danger)
                            .cancel_text("取消")
                            .on_ok(move |_, window, cx| {
                                let mut removed = 0usize;
                                let mut failed = 0usize;
                                for file in &residue {
                                    match std::fs::remove_file(&file.path) {
                                        Ok(()) => removed += 1,
                                        Err(e) => {
                                            failed += 1;
                                            log::warn!(
                                                "清理残留文件失败 {}: {}",
                                                file.path.display(),
                                                e
                                            );
                                        }
                                    }
                                }
                                if failed == 0 {
                                    window.push_notification(
                                        Notification::success(format!(
                                            "清理完成：已删除 {} 个文件",
                                            removed
                                        )),
                                        cx,
                                    );
                                } else {
                                    window.push_notification(
                                        Notification::warning(format!(
                                            "清理完成：删除 {} 个，失败 {} 个",
                                            removed, failed
                                        )),
                                        cx,
                                    );
                                }
                                gs.request_recordings_refresh();
                                true
                            })
                    });
                }))
        });

        let stat_block = |label: &'static str, value: String, color: Hsla| -> AnyElement {
            let display_font = display_font.clone();
            v_flex()
                .flex_none()
                .gap_0p5()
                .child(div().text_xs().text_color(muted).child(label))
                .child(
                    div()
                        .text_size(px(20.))
                        .line_height(px(24.))
                        .font_family(display_font)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(color)
                        .child(value),
                )
                .into_any_element()
        };

        let overview_bar = h_flex()
            .w_full()
            .min_w_0()
            .items_center()
            .justify_between()
            .gap_4()
            .px_4()
            .py_2p5()
            .rounded(radius_lg)
            .bg(surface)
            .border_1()
            .border_color(border)
            .child(
                h_flex()
                    .items_center()
                    .gap_6()
                    .min_w_0()
                    .child(stat_block("文件", total_files.to_string(), foreground))
                    .child(stat_block(
                        "已完成",
                        completed_count.to_string(),
                        foreground,
                    ))
                    .child(stat_block(
                        "总大小",
                        helpers::format_bytes(total_bytes),
                        foreground,
                    ))
                    .when(residue_count > 0, |this| {
                        this.child(stat_block("残留", residue_count.to_string(), warning))
                    })
                    .when(scanning, |this| {
                        this.child(div().text_xs().text_color(muted).child("扫描中…"))
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .flex_shrink_0()
                    .child(
                        div()
                            .id("recordings-output-dir")
                            .h(px(32.))
                            .max_w(px(230.))
                            .min_w_0()
                            .px_2p5()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .rounded(radius)
                            .bg(cx.theme().background)
                            .border_1()
                            .border_color(border)
                            .child(
                                Icon::new(IconName::FolderOpen)
                                    .size(px(14.))
                                    .text_color(muted)
                                    .flex_none(),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .font_family(mono_font.clone())
                                    .text_color(muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(output_dir.clone()),
                            )
                            .tooltip(move |window, cx| {
                                Tooltip::new(output_dir_tooltip.clone()).build(window, cx)
                            }),
                    )
                    .children(cleanup_button)
                    .child(
                        Button::new("open-recordings-dir")
                            .small()
                            .compact()
                            .outline()
                            .icon(IconName::FolderOpen)
                            .label("打开输出目录")
                            .on_click(open_dir_listener),
                    )
                    .child(
                        Button::new("refresh-recordings")
                            .small()
                            .compact()
                            .outline()
                            .icon(IconName::RefreshCw)
                            .label(if scanning { "扫描中…" } else { "刷新" })
                            .loading(scanning)
                            .disabled(scanning)
                            .on_click(refresh_listener),
                    ),
            );

        // ── 筛选条：状态胶囊 + 搜索 + 排序胶囊 ────────────────────
        let status_pills: Vec<AnyElement> = RecordingFilter::ALL
            .into_iter()
            .map(|f| {
                theme::filter_pill(
                    ElementId::Name(format!("recording-filter-{}", f.key()).into()),
                    f.label(),
                    self.recordings_status_filter == f,
                    primary.opacity(0.16),
                    primary,
                    muted,
                    accent,
                    cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.recordings_status_filter = f;
                        cx.notify();
                    }),
                )
            })
            .collect();
        let sort_pills: Vec<AnyElement> = RecordingSort::ALL
            .into_iter()
            .map(|s| {
                theme::filter_pill(
                    ElementId::Name(format!("recording-sort-{}", s.key()).into()),
                    s.label(),
                    self.recordings_sort == s,
                    accent,
                    foreground,
                    muted,
                    accent,
                    cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.recordings_sort = s;
                        cx.notify();
                    }),
                )
            })
            .collect();

        let filter_bar = h_flex()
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
            .child(h_flex().items_center().gap_1().children(status_pills))
            .child(
                div()
                    .w(px(230.))
                    .child(Input::new(&self.recordings_search).cleanable(true)),
            )
            .child(div().h(px(18.)).w(px(1.)).bg(border))
            .child(
                h_flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        Icon::new(IconName::ChevronsUpDown)
                            .size(px(14.))
                            .text_color(muted),
                    )
                    .child(div().text_xs().text_color(muted).child("排序"))
                    .child(h_flex().items_center().gap_1().children(sort_pills)),
            )
            .child(div().flex_1())
            .child(div().text_xs().text_color(muted).child(format!(
                "显示 {} / 共 {} 个",
                filtered.len(),
                total_files
            )));

        // ── 表格 ─────────────────────────────────────────────────
        let mut rows: Vec<TableRow> = Vec::new();
        for (ix, (file, state)) in filtered.iter().enumerate() {
            let state = *state;
            let file_path = file.path.clone();
            let file_name = file.file_name.clone();
            let tooltip_path = file_path.display().to_string();
            let duration = file
                .duration_secs
                .map(helpers::format_playback_duration)
                .unwrap_or_else(|| "-".to_string());
            let size_text = helpers::format_bytes(file.size_bytes);
            let modified_text = file
                .modified_unix_secs
                .map(helpers::format_unix_time)
                .unwrap_or_else(|| "-".to_string());

            let state_pill = match state {
                RecordingDisplayState::Completed => theme::pill("已完成", success, true),
                RecordingDisplayState::Recording => theme::pill("录制中", danger, true),
                RecordingDisplayState::Finalizing => theme::pill("转换中", info, true),
                RecordingDisplayState::Residue => theme::pill("残留", warning, true),
            };
            let state_tip = match state {
                RecordingDisplayState::Completed => "已完成的录制文件",
                RecordingDisplayState::Recording => "正在写入的临时文件，录制结束后会自动转换",
                RecordingDisplayState::Finalizing => "正在后台修复并转换为 MP4，请勿删除",
                RecordingDisplayState::Residue => {
                    "可能是录制中断或转换失败留下的原始数据，确认无用后可删除"
                }
            };

            let can_play = matches!(
                state,
                RecordingDisplayState::Completed | RecordingDisplayState::Residue
            );
            let can_delete = !matches!(
                state,
                RecordingDisplayState::Recording | RecordingDisplayState::Finalizing
            );

            let play_listener = {
                let path = file_path.clone();
                cx.listener(move |_this, _: &ClickEvent, window, cx| {
                    if let Err(e) = helpers::open_path(&path) {
                        window.push_notification(Notification::error(e), cx);
                    }
                })
            };
            let reveal_listener = {
                let path = file_path.clone();
                cx.listener(move |_this, _: &ClickEvent, window, cx| {
                    if let Err(e) = helpers::reveal_path(&path) {
                        window.push_notification(Notification::error(e), cx);
                    }
                })
            };
            let delete_listener = {
                let path = file_path.clone();
                let name = file_name.clone();
                let size = file.size_bytes;
                let gui_state = self.gui_state.clone();
                cx.listener(move |_this, _: &ClickEvent, window, cx| {
                    let gs = gui_state.clone();
                    let delete_path = path.clone();
                    let delete_name = name.clone();
                    let _ = window.open_alert_dialog(cx, move |alert, _, _| {
                        let gs = gs.clone();
                        let delete_path = delete_path.clone();
                        let delete_name = delete_name.clone();
                        alert
                            .confirm()
                            .title("删除录制文件")
                            .description(format!(
                                "确定删除 {}（{}）吗？此操作不可恢复。",
                                delete_name,
                                helpers::format_bytes(size)
                            ))
                            .ok_text("删除")
                            .ok_variant(ButtonVariant::Danger)
                            .cancel_text("取消")
                            .on_ok(move |_, window, cx| {
                                match std::fs::remove_file(&delete_path) {
                                    Ok(()) => window.push_notification(
                                        Notification::success(format!("已删除 {}", delete_name)),
                                        cx,
                                    ),
                                    Err(e) => window.push_notification(
                                        Notification::error(format!("删除失败: {}", e)),
                                        cx,
                                    ),
                                }
                                gs.request_recordings_refresh();
                                true
                            })
                    });
                })
            };

            let row = TableRow::new()
                .child(
                    TableCell::new().w(px(120.)).child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(foreground)
                            .child(file.username.clone()),
                    ),
                )
                .child(
                    TableCell::new().flex_1().min_w_0().child(
                        h_flex()
                            .gap_1p5()
                            .items_center()
                            .min_w_0()
                            .child(
                                Icon::new(IconName::File)
                                    .size(px(14.))
                                    .text_color(muted)
                                    .flex_shrink_0(),
                            )
                            .child(
                                div()
                                    .id(ElementId::Name(format!("recording-file-{}", ix).into()))
                                    .flex_1()
                                    .min_w_0()
                                    .text_sm()
                                    .font_family(mono_font.clone())
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(tooltip_path.clone()).build(window, cx)
                                    })
                                    .child(file_name.clone()),
                            ),
                    ),
                )
                .child(
                    TableCell::new().w(px(90.)).child(
                        div()
                            .text_sm()
                            .font_family(mono_font.clone())
                            .text_color(foreground)
                            .child(duration),
                    ),
                )
                .child(
                    TableCell::new().w(px(100.)).child(
                        div()
                            .text_sm()
                            .font_family(mono_font.clone())
                            .text_color(foreground)
                            .child(size_text),
                    ),
                )
                .child(
                    TableCell::new().w(px(140.)).child(
                        div()
                            .text_xs()
                            .font_family(mono_font.clone())
                            .text_color(muted)
                            .child(modified_text),
                    ),
                )
                .child(
                    TableCell::new().w(px(100.)).child(
                        div()
                            .id(ElementId::Name(format!("recording-state-{}", ix).into()))
                            .tooltip(move |window, cx| Tooltip::new(state_tip).build(window, cx))
                            .child(state_pill),
                    ),
                )
                .child(
                    TableCell::new().w(px(140.)).child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                Button::new(ElementId::Name(
                                    format!("recording-play-{}", ix).into(),
                                ))
                                .xsmall()
                                .compact()
                                .ghost()
                                .icon(IconName::Play)
                                .disabled(!can_play)
                                .tooltip("播放")
                                .on_click(play_listener),
                            )
                            .child(
                                Button::new(ElementId::Name(
                                    format!("recording-reveal-{}", ix).into(),
                                ))
                                .xsmall()
                                .compact()
                                .ghost()
                                .icon(IconName::FolderOpen)
                                .tooltip("打开所在目录")
                                .on_click(reveal_listener),
                            )
                            .child(
                                Button::new(ElementId::Name(
                                    format!("recording-delete-{}", ix).into(),
                                ))
                                .xsmall()
                                .compact()
                                .ghost()
                                .icon(IconName::Delete)
                                .disabled(!can_delete)
                                .tooltip(if can_delete {
                                    "删除文件"
                                } else {
                                    "录制中/转换中的文件暂不可删除"
                                })
                                .on_click(delete_listener),
                            ),
                    ),
                );

            rows.push(row);
        }

        let table_area = if all.is_empty() {
            let header = if let Some(err) = &scan_error {
                EmptyHeader::new()
                    .media(
                        EmptyMedia::new()
                            .with_variant(EmptyMediaVariant::Icon)
                            .child(Icon::new(IconName::FolderOpen).size(px(24.))),
                    )
                    .title(EmptyTitle::new().child("无法读取录制目录"))
                    .description(EmptyDescription::new().child(err.clone()))
            } else {
                EmptyHeader::new()
                    .media(
                        EmptyMedia::new()
                            .with_variant(EmptyMediaVariant::Icon)
                            .child(Icon::new(IconName::FolderOpen).size(px(24.))),
                    )
                    .title(EmptyTitle::new().child("暂无录制文件"))
                    .description(
                        EmptyDescription::new().child("开始录制后，录制完成的文件会出现在这里"),
                    )
            };
            let refresh_state_empty = self.gui_state.clone();
            Empty::new()
                .header(header)
                .child(
                    v_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .font_family(mono_font.clone())
                                .text_color(muted)
                                .child(output_dir.clone()),
                        )
                        .child(
                            Button::new("empty-refresh-recordings")
                                .small()
                                .outline()
                                .icon(IconName::RefreshCw)
                                .label("刷新")
                                .on_click(cx.listener(
                                    move |_this, _: &ClickEvent, _window, cx| {
                                        refresh_state_empty.request_recordings_refresh();
                                        cx.notify();
                                    },
                                )),
                        ),
                )
                .flex_1()
                .min_h_0()
                .into_any_element()
        } else if rows.is_empty() {
            Empty::new()
                .header(
                    EmptyHeader::new()
                        .media(
                            EmptyMedia::new()
                                .with_variant(EmptyMediaVariant::Icon)
                                .child(Icon::new(IconName::Search).size(px(24.))),
                        )
                        .title(EmptyTitle::new().child("没有匹配的结果"))
                        .description(EmptyDescription::new().child("试试清除搜索或切换筛选")),
                )
                .flex_1()
                .min_h_0()
                .into_any_element()
        } else {
            v_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .rounded(radius_lg)
                .bg(cx.theme().table)
                .border_1()
                .border_color(border)
                .child(
                    TableHeader::new().child(
                        TableRow::new()
                            .child(TableHead::new().w(px(120.)).child("模特"))
                            .child(TableHead::new().flex_1().child("文件名"))
                            .child(TableHead::new().w(px(90.)).child("时长"))
                            .child(TableHead::new().w(px(100.)).child("大小"))
                            .child(TableHead::new().w(px(140.)).child("修改时间"))
                            .child(TableHead::new().w(px(100.)).child("状态"))
                            .child(TableHead::new().w(px(140.)).child("操作")),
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
                                .id("recordings-table-body")
                                .size_full()
                                .overflow_y_scroll()
                                .track_scroll(&self.recordings_scroll_handle)
                                .child(TableBody::new().children(rows)),
                        )
                        .vertical_scrollbar(&self.recordings_scroll_handle),
                )
                .into_any_element()
        };

        v_flex()
            .size_full()
            .gap_3()
            .child(overview_bar)
            .child(filter_bar)
            .child(table_area)
            .into_any_element()
    }
}
