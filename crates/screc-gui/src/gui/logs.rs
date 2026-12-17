use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::empty::{
    Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyMediaVariant, EmptyTitle,
};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::{ScrollableMask, Scrollbar, ScrollbarMode};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::*;
use gpui_kit::*;
use jiff::ZonedDateTime;

use crate::shared_state::{LogEntry, LogLevel};
use super::{theme, AppView, LogFilter};

/// GUI 日志缓存上限（与 SharedGuiState::max_logs 保持一致）
const MAX_LOG_CACHE: usize = 100_000;

impl AppView {
    /// 渲染日志页：级别过滤（阈值语义）+ 关键字搜索 + 导出 + 清空
    pub(super) fn render_logs_page(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        // 每行固定高度（虚拟列表要求），与渲染时 .h(row_height) 保持一致
        let row_height = px(20.);
        let log_font = self.log_font.clone();
        let text_color = cx.theme().foreground;

        // 增量同步日志缓存
        let log_version = self.gui_state.log_version();
        let generation = self.gui_state.log_generation();
        let mut full_rebuild = false;
        let mut appended_range: Option<(usize, usize)> = None;
        if log_version != self.log_cache_version || generation != self.log_generation_seen {
            let delta = self
                .gui_state
                .logs_delta(self.log_cache_version, self.log_generation_seen);
            if delta.reset || delta.dropped > self.log_cache.len() {
                self.log_cache = self.gui_state.get_logs();
                self.log_entry_widths = self
                    .log_cache
                    .iter()
                    .map(|entry| measure_log_row_width(window, &log_font, entry, text_color))
                    .collect();
                full_rebuild = true;
            } else {
                if delta.dropped > 0 {
                    self.log_cache.drain(..delta.dropped);
                    self.log_entry_widths.drain(..delta.dropped);
                    full_rebuild = true;
                }
                let new_widths: Vec<Pixels> = delta
                    .entries
                    .iter()
                    .map(|entry| measure_log_row_width(window, &log_font, entry, text_color))
                    .collect();
                let start = self.log_cache.len();
                let added = delta.entries.len();
                self.log_cache.extend(delta.entries);
                self.log_entry_widths.extend(new_widths);
                appended_range = Some((start, start + added));
                // 防御：缓存超过上限时从头部截断并整体重建索引
                if self.log_cache.len() > MAX_LOG_CACHE {
                    let excess = self.log_cache.len() - MAX_LOG_CACHE;
                    self.log_cache.drain(..excess);
                    self.log_entry_widths.drain(..excess);
                    full_rebuild = true;
                }
            }
            self.log_cache_version = delta.serial;
            self.log_generation_seen = generation;
        }

        // 过滤条件（级别阈值 + 关键字）变化或缓存被截断/重置时整体重建过滤索引；
        // 仅追加新日志时只评估新增条目，避免每来一条日志都全量扫描 10 万条缓存
        let criteria = (
            self.log_level_filter,
            self.log_search_text.trim().to_lowercase(),
        );
        let matches_entry = |filter: LogFilter, needle: &str, entry: &LogEntry| {
            filter.matches(&entry.level)
                && (needle.is_empty() || entry.message.to_lowercase().contains(needle))
        };
        if full_rebuild || criteria != self.log_filter_key {
            self.log_filtered_indices = self
                .log_cache
                .iter()
                .enumerate()
                .filter(|(_, entry)| matches_entry(criteria.0, &criteria.1, entry))
                .map(|(ix, _)| ix)
                .collect();
            self.log_item_sizes =
                Rc::new(vec![size(px(0.), row_height); self.log_filtered_indices.len()]);
            self.log_max_row_width = self
                .log_filtered_indices
                .iter()
                .filter_map(|&ix| self.log_entry_widths.get(ix).copied())
                .fold(px(0.), Pixels::max);
            self.log_filter_key = criteria;
        } else if let Some((start, end)) = appended_range
            && start < end
        {
            let mut new_indices = Vec::new();
            for ix in start..end {
                if let Some(entry) = self.log_cache.get(ix)
                    && matches_entry(criteria.0, &criteria.1, entry)
                {
                    new_indices.push(ix);
                }
            }
            if !new_indices.is_empty() {
                for &ix in &new_indices {
                    if let Some(&width) = self.log_entry_widths.get(ix)
                        && width > self.log_max_row_width
                    {
                        self.log_max_row_width = width;
                    }
                }
                self.log_filtered_indices.extend(new_indices.iter().copied());
                let sizes = Rc::make_mut(&mut self.log_item_sizes);
                sizes.extend(std::iter::repeat_n(
                    size(px(0.), row_height),
                    new_indices.len(),
                ));
            }
        }

        let filtered_count = self.log_filtered_indices.len();
        let total_count = self.log_cache.len();

        // 自动滚动到底部（仅在新日志到达或重新开启自动滚动时触发）
        if self.auto_scroll_logs
            && filtered_count > 0
            && (log_version != self.last_auto_scroll_version || self.auto_scroll_pending)
        {
            self.log_scroll_handle
                .scroll_to_item(filtered_count - 1, ScrollStrategy::Top);
            self.last_auto_scroll_version = log_version;
            self.auto_scroll_pending = false;
        }

        let item_sizes = self.log_item_sizes.clone();
        let log_font_clone = self.log_font.clone();
        let muted_color = cx.theme().muted_foreground;
        let primary = cx.theme().primary;
        let accent = cx.theme().accent;

        let level_pills: Vec<AnyElement> = LogFilter::ALL
            .into_iter()
            .map(|filter| {
                theme::filter_pill(
                    ElementId::Name(format!("log-filter-{}", filter.key()).into()),
                    filter.label(),
                    self.log_level_filter == filter,
                    primary.opacity(0.16),
                    primary,
                    muted_color,
                    accent,
                    cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.log_level_filter = filter;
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
            .rounded(cx.theme().radius_lg)
            .bg(cx.theme().group_box)
            .border_1()
            .border_color(cx.theme().border)
            .child(h_flex().items_center().gap_1().children(level_pills))
            .child(div().w(px(220.)).child(Input::new(&self.log_search).cleanable(true)))
            .child(
                div()
                    .text_xs()
                    .text_color(muted_color)
                    .child(format!("显示 {} / 共 {} 条", filtered_count, total_count)),
            )
            .child(div().flex_1())
            .child(
                h_flex()
                    .gap_1p5()
                    .items_center()
                    .child(div().text_xs().text_color(muted_color).child("自动滚动"))
                    .child(
                        Switch::new("auto-scroll")
                            .checked(self.auto_scroll_logs)
                            .xsmall()
                            .on_click(cx.listener(|this, checked, _window, cx| {
                                this.auto_scroll_logs = *checked;
                                if *checked {
                                    this.auto_scroll_pending = true;
                                }
                                cx.notify();
                            })),
                    ),
            )
            .child(
                Button::new("export-logs")
                    .small()
                    .compact()
                    .outline()
                    .icon(IconName::ExternalLink)
                    .label("导出")
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        let mut content = String::new();
                        for &ix in &this.log_filtered_indices {
                            if let Some(entry) = this.log_cache.get(ix) {
                                content.push_str(&format!(
                                    "{} [{}] {}\n",
                                    entry.timestamp.strftime("%Y-%m-%d %H:%M:%S%.3f"),
                                    entry.level.label(),
                                    entry.message
                                ));
                            }
                        }
                        let log_dir = this.gui_state.with_app_config(|c| c.get_log_file_path());
                        let timestamp = ZonedDateTime::now()
                            .strftime("%Y-%m-%d-%H-%M-%S")
                            .to_string();
                        let export_path = std::path::Path::new(&log_dir)
                            .join(format!("screc-export-{}.log", timestamp));
                        let result = std::fs::create_dir_all(&log_dir)
                            .and_then(|_| std::fs::write(&export_path, content));
                        match result {
                            Ok(()) => window.push_notification(
                                Notification::success(format!(
                                    "日志已导出: {}",
                                    export_path.display()
                                )),
                                cx,
                            ),
                            Err(e) => window.push_notification(
                                Notification::error(format!("导出日志失败: {}", e)),
                                cx,
                            ),
                        }
                    })),
            )
            .child(
                Button::new("clear-logs")
                    .small()
                    .compact()
                    .ghost()
                    .icon(IconName::Delete)
                    .label("清空")
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.gui_state.clear_logs();
                        this.log_cache.clear();
                        this.log_entry_widths.clear();
                        this.log_max_row_width = px(0.);
                        this.log_filtered_indices.clear();
                        this.log_item_sizes = Rc::new(Vec::new());
                        this.log_h_scroll_handle.set_offset(point(px(0.), px(0.)));
                        this.log_cache_version = this.gui_state.log_version();
                        this.log_generation_seen = this.gui_state.log_generation();
                        this.log_filter_key = (
                            this.log_level_filter,
                            this.log_search_text.trim().to_lowercase(),
                        );
                        window.push_notification(Notification::info("已清空当前日志视图"), cx);
                        cx.notify();
                    })),
            );

        v_flex()
            .size_full()
            .gap_3()
            // 工具栏
            .child(toolbar)
            // 日志内容（虚拟滚动）
            .child(if filtered_count == 0 {
                Empty::new()
                    .header(
                        EmptyHeader::new()
                            .media(
                                EmptyMedia::new()
                                    .with_variant(EmptyMediaVariant::Icon)
                                    .child(Icon::new(IconName::FileText).size(px(24.))),
                            )
                            .title(EmptyTitle::new().child(if total_count == 0 {
                                "暂无日志"
                            } else {
                                "没有匹配的日志"
                            }))
                            .description(EmptyDescription::new().child(if total_count == 0 {
                                "程序运行日志会实时显示在这里"
                            } else {
                                "试试调整级别筛选或搜索关键字"
                            })),
                    )
                    .flex_1()
                    .min_h_0()
                    .into_any_element()
            } else {
                let content_width = px(self.log_max_row_width.as_f32().max(1.0));
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .bg(cx.theme().background)
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded(cx.theme().radius_lg)
                    .relative()
                    .overflow_hidden()
                    .child(
                        div()
                            .id("log-horizontal")
                            .size_full()
                            .overflow_x_hidden()
                            .track_scroll(&self.log_h_scroll_handle)
                            .child(
                                v_virtual_list(
                                    cx.entity().clone(),
                                    "log-list",
                                    item_sizes,
                                    move |this: &mut AppView, range, _, cx| {
                                        range
                                            .filter_map(|ix| {
                                                let log_ix =
                                                    *this.log_filtered_indices.get(ix)?;
                                                let entry = this.log_cache.get(log_ix)?;
                                                let level_color = match entry.level {
                                                    LogLevel::Info => cx.theme().success,
                                                    LogLevel::Warn => cx.theme().warning,
                                                    LogLevel::Error => cx.theme().danger,
                                                    LogLevel::Debug => cx.theme().info,
                                                };
                                                let level_label = entry.level.label().to_string();
                                                let time_str = entry
                                                    .timestamp
                                                    .strftime("%H:%M:%S%.3f")
                                                    .to_string();

                                                Some(
                                                    div()
                                                        .h(row_height)
                                                        .h_flex()
                                                        .items_center()
                                                        .gap_2()
                                                        .text_xs()
                                                        .font_family(log_font_clone.clone())
                                                        .child(
                                                            div()
                                                                .text_color(
                                                                    cx.theme().muted_foreground,
                                                                )
                                                                .flex_shrink_0()
                                                                .child(time_str),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_color(level_color)
                                                                .flex_shrink_0()
                                                                .font_weight(FontWeight::BOLD)
                                                                .child(level_label),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_color(cx.theme().foreground)
                                                                .child(entry.message.clone()),
                                                        ),
                                                )
                                            })
                                            .collect::<Vec<_>>()
                                    },
                                )
                                .track_scroll(&self.log_scroll_handle)
                                .w(content_width)
                                .h_full()
                                .p_2(),
                            ),
                    )
                    .child(
                        ScrollableMask::new(Axis::Horizontal, &self.log_h_scroll_handle)
                            .id("log-horizontal-wheel"),
                    )
                    .child(
                        div()
                            .absolute()
                            .inset_0()
                            .child(
                                Scrollbar::vertical(&self.log_scroll_handle)
                                    .viewport_from_layout(),
                            ),
                    )
                    .child(
                        Scrollbar::horizontal(&self.log_h_scroll_handle)
                            .mode(ScrollbarMode::Always),
                    )
                    .into_any_element()
            })
            .into_any_element()
    }
}

/// 测量单条日志行的实际渲染宽度（等宽字体），用于确定横向滚动内容宽度
fn measure_log_row_width(
    window: &mut Window,
    font_family: &SharedString,
    entry: &LogEntry,
    text_color: Hsla,
) -> Pixels {
    let font_size = px(window.rem_size().as_f32() * 0.75);
    let font = Font {
        family: font_family.clone(),
        ..Default::default()
    };
    let bold_font = Font {
        weight: FontWeight::BOLD,
        ..font.clone()
    };
    let measure = |text: &str, font: &Font| -> Pixels {
        if text.is_empty() {
            return px(0.);
        }
        let single_line: String = text
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        let run = TextRun {
            len: single_line.len(),
            font: font.clone(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        window
            .text_system()
            .shape_line(SharedString::from(single_line), font_size, &[run], None)
            .width()
    };

    let time_text = entry.timestamp.strftime("%H:%M:%S%.3f").to_string();
    let level_text = entry.level.label();
    let content = measure(&time_text, &font)
        + px(8.)
        + measure(level_text, &bold_font)
        + px(8.)
        + measure(&entry.message, &font);
    // 左右 padding（p_2）+ 尾部余量，避免最后一个字形贴边被裁剪
    content + px(28.)
}
