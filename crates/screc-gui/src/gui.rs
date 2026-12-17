use std::rc::Rc;
use std::time::Duration;

use gpui_kit::AppContext as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::setting::{
    NumberFieldOptions, SettingField, SettingGroup, SettingItem, SettingPage, Settings,
};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::table::{TableBody, TableCell, TableHead, TableHeader, TableRow};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::*;
use gpui_kit::*;
use gpui_kit::{Pixels, Size};
use jiff::ZonedDateTime;

use screc_core::config::{AppConfig, SegmentMode};

use crate::shared_state::{LogEntry, LogLevel, ModelStatus, ModelStreamStatus, SharedGuiState};

/// 底部状态栏时钟：独立实体每秒自刷新，避免拖动主视图全量重渲染
struct ClockView {
    _tick: Task<()>,
}

impl ClockView {
    fn new(cx: &mut Context<Self>) -> Self {
        let tick = cx.spawn(async |entity: WeakEntity<ClockView>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                if entity.update(cx, |_this, cx| cx.notify()).is_err() {
                    break;
                }
            }
        });
        Self { _tick: tick }
    }
}

impl Render for ClockView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .text_xs()
            .text_color(cx.theme().muted_foreground)
            .child(format!(
                "{}",
                ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S")
            ))
    }
}

/// GUI 主视图
pub struct AppView {
    gui_state: SharedGuiState,
    selected_tab: usize,
    auto_scroll_logs: bool,
    log_scroll_handle: VirtualListScrollHandle,
    table_scroll_handle: ScrollHandle,
    log_font: SharedString,
    new_model_input: Entity<InputState>,
    new_model_enabled: bool,
    focus_handle: FocusHandle,
    _refresh_task: Task<()>,
    _appearance_subscription: Subscription,

    // 底部状态栏时钟（独立实体每秒自刷新，避免主视图全量重渲染）
    clock: Entity<ClockView>,
    // 上次刷新时看到的版本号，用于判断数据是否变化
    last_seen_models_version: u64,
    last_seen_log_version: u64,

    // 配置切换
    settings_new_config_path: Entity<InputState>,
    settings_config_switch_error: Option<String>,

    // 日志列表缓存（只追加新增条目，避免每次刷新全量克隆）
    log_cache: Vec<LogEntry>,
    log_item_sizes: Rc<Vec<Size<Pixels>>>,
    log_cache_version: u64,
    /// 已自动滚动到的日志版本
    last_auto_scroll_version: u64,
    /// 重新开启自动滚动时，强制下一次渲染滚动到底
    auto_scroll_pending: bool,
}

impl AppView {
    pub fn new(gui_state: SharedGuiState, window: &mut Window, cx: &mut Context<Self>) -> Self {
        // 检测可用的等宽字体
        let preferred = ["Cascadia Mono", "Consolas", "Courier New"];
        let available = cx.text_system().all_font_names();
        let log_font = preferred
            .iter()
            .find(|f| available.iter().any(|a| a == *f))
            .unwrap_or(&"Microsoft YaHei UI")
            .to_string()
            .into();

        let new_model_input = cx.new(|cx| InputState::new(window, cx).placeholder("输入用户名..."));
        let focus_handle = cx.focus_handle();

        // 同步系统主题并监听变化
        Theme::sync_system_appearance(Some(window), &mut *cx);
        let appearance_subscription = cx.observe_window_appearance(window, |_this, window, cx| {
            Theme::sync_system_appearance(Some(window), &mut *cx);
            cx.notify();
        });

        // 底部状态栏时钟：独立实体每秒自刷新
        let clock = cx.new(|cx| ClockView::new(cx));

        // 每秒检查一次是否需要刷新：
        // - 有录制进行中时，录制时长每秒变化需要刷新
        // - 模特状态 / 日志新增时触发刷新
        // 空闲时（无录制、无变化）不重渲染，避免无谓开销
        let last_seen_models_version = gui_state.models_version();
        let last_seen_log_version = gui_state.log_version();
        let refresh_task = cx.spawn(async |entity: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_secs(1))
                    .await;
                let should_refresh = entity.update(cx, |this, _cx| {
                    let models_version = this.gui_state.models_version();
                    let log_version = this.gui_state.log_version();
                    let changed = models_version != this.last_seen_models_version
                        || log_version != this.last_seen_log_version;
                    this.last_seen_models_version = models_version;
                    this.last_seen_log_version = log_version;
                    changed || this.gui_state.is_recording_active()
                });
                match should_refresh {
                    Ok(true) => {
                        if entity.update(cx, |_this, cx| cx.notify()).is_err() {
                            break;
                        }
                    }
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        });

        let settings_new_config_path = cx.new(|cx| InputState::new(window, cx));

        // 拦截窗口关闭：录制中阻止关闭，请先用顶部开关停止录制
        let gs_close = gui_state.clone();
        window.on_window_should_close(&*cx, move |_window, _app| {
            if !gs_close.is_recording_active() {
                return true;
            }
            log::warn!("窗口关闭被阻止：当前正在录制中，请先停止录制后再关闭窗口");
            gs_close.push_log(
                crate::shared_state::LogLevel::Warn,
                "窗口关闭被阻止：请先停止录制后再关闭窗口".to_string(),
            );
            false
        });

        Self {
            gui_state,
            selected_tab: 0,
            auto_scroll_logs: true,
            log_scroll_handle: VirtualListScrollHandle::new(),
            table_scroll_handle: ScrollHandle::new(),
            log_font,
            new_model_input,
            new_model_enabled: true,
            focus_handle,
            _refresh_task: refresh_task,
            _appearance_subscription: appearance_subscription,

            settings_new_config_path,
            settings_config_switch_error: None,

            log_cache: Vec::new(),
            log_item_sizes: Rc::new(Vec::new()),
            log_cache_version: 0,
            last_auto_scroll_version: 0,
            auto_scroll_pending: false,

            clock,
            last_seen_models_version,
            last_seen_log_version,
        }
    }

    /// 防抖保存辅助：异步写入配置文件，合并同一字段的连续多次写入
    /// 如果配置文件不存在，会先用完整默认配置创建文件，再更新指定字段
    fn debounced_update_field(
        key: &'static str,
        value: serde_json::Value,
        gui_state: &SharedGuiState,
    ) {
        let state = gui_state.clone();
        let key = key.to_string();
        let generation = state.begin_config_write(&key);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            // 若期间已有更新的写入，跳过本次过期写入，避免冗余写盘
            if !state.is_latest_config_write(&key, generation) {
                return;
            }
            if let Some(ref path) = state.get_config_path() {
                // 如果配置文件不存在，先写入完整配置
                if !path.exists() {
                    let _ = state.with_app_config(|config| config.save_to_file(path));
                }
                let _ = AppConfig::update_field(path, &key, value);
            }
        });
    }

    /// 状态对应的标签颜色
    fn status_tag(status: &ModelStreamStatus, _cx: &App) -> Tag {
        let label = status.label().to_string();
        match status {
            ModelStreamStatus::Public => Tag::success().child(label),
            ModelStreamStatus::Private => Tag::warning().child(label),
            ModelStreamStatus::Offline => Tag::secondary().child(label),
            ModelStreamStatus::LongOffline => Tag::secondary().child(label),
            ModelStreamStatus::Error => Tag::danger().child(label),
            ModelStreamStatus::Unknown => Tag::secondary().child(label),
            ModelStreamStatus::NotExist => Tag::danger().child(label),
            ModelStreamStatus::Restricted => Tag::warning().child(label),
            ModelStreamStatus::Blocked => Tag::danger().child(label),
        }
    }

    /// 格式化录制时长
    fn format_duration(start: &ZonedDateTime) -> String {
        let elapsed = (ZonedDateTime::now().timestamp() - start.timestamp())
            .as_secs()
            .max(0);
        let hours = elapsed / 3600;
        let mins = (elapsed % 3600) / 60;
        let secs = elapsed % 60;
        format!("{:02}:{:02}:{:02}", hours, mins, secs)
    }

    /// 渲染模特状态列表（models 由 render 统一获取，避免一帧内重复克隆）
    fn render_model_list(
        &mut self,
        models: &[ModelStatus],
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        // 逐行构建表格数据
        let mut rows: Vec<TableRow> = Vec::new();
        for (row_ix, model) in models.iter().enumerate() {
            let enabled = model.enabled;
            let username = model.username.clone();
            let is_recording = model.is_recording;
            let can_move_up = row_ix > 0;
            let can_move_down = row_ix + 1 < models.len();
            let duration_text = if let Some(ref start) = model.recording_start {
                AppView::format_duration(start)
            } else {
                "-".to_string()
            };
            let file_path_text = model.file_path.as_deref().unwrap_or("-").to_string();
            let file_path_full = file_path_text.clone();
            let status_tag = AppView::status_tag(&model.status, cx);
            let (rec_text, rec_color) = if is_recording {
                ("● 录制中", cx.theme().success)
            } else {
                ("○ 待机", cx.theme().muted_foreground)
            };
            let fg_color = cx.theme().foreground;
            let muted_color = cx.theme().muted_foreground;

            let gui_state_toggle = self.gui_state.clone();
            let username_toggle = username.clone();
            let on_toggle = cx.listener(move |_this, checked: &bool, _window, cx| {
                gui_state_toggle.set_model_enabled(&username_toggle, *checked);
                cx.notify();
            });

            let gui_state_delete = self.gui_state.clone();
            let username_delete = username.clone();
            let on_delete = cx.listener(move |_this, _ev, _window, cx| {
                gui_state_delete.remove_model(&username_delete);
                cx.notify();
            });

            let gui_state_move_up = self.gui_state.clone();
            let username_move_up = username.clone();
            let on_move_up = cx.listener(move |_this, _ev, _window, cx| {
                gui_state_move_up.move_model(&username_move_up, -1);
                cx.notify();
            });

            let gui_state_move_down = self.gui_state.clone();
            let username_move_down = username.clone();
            let on_move_down = cx.listener(move |_this, _ev, _window, cx| {
                gui_state_move_down.move_model(&username_move_down, 1);
                cx.notify();
            });

            let row = TableRow::new()
                .child(
                    TableCell::new().w(px(50.)).child(
                        Switch::new(ElementId::Name(format!("model-enabled-{username}").into()))
                            .checked(enabled)
                            .xsmall()
                            .on_click(on_toggle),
                    ),
                )
                .child(
                    TableCell::new().w(px(120.)).child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .child(username.clone()),
                    ),
                )
                .child(TableCell::new().w(px(80.)).child(status_tag))
                .child(
                    TableCell::new()
                        .w(px(80.))
                        .child(div().text_sm().text_color(rec_color).child(rec_text)),
                )
                .child(
                    TableCell::new()
                        .w(px(90.))
                        .child(div().text_sm().text_color(fg_color).child(duration_text)),
                )
                .child(
                    TableCell::new().flex_1().child(
                        div()
                            .id(ElementId::Name(format!("filepath-{username}").into()))
                            .text_xs()
                            .text_color(muted_color)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .tooltip(move |window, cx| {
                                Tooltip::new(file_path_full.clone()).build(window, cx)
                            })
                            .child(file_path_text),
                    ),
                )
                .child(
                    TableCell::new().w(px(130.)).child(
                        div()
                            .h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                Button::new(ElementId::Name(format!("move-up-{username}").into()))
                                    .xsmall()
                                    .compact()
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
                                .danger()
                                .label("删除")
                                .on_click(on_delete),
                            ),
                    ),
                );

            rows.push(row);
        }

        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .v_flex()
            .gap_2()
            // 新增模特工具栏
            .child(
                div()
                    .h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .w(px(300.))
                            .child(Input::new(&self.new_model_input).cleanable(true)),
                    )
                    .child(
                        div()
                            .h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("启用"),
                            )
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
                    .child({
                        let input_state = self.new_model_input.clone();
                        let gui_state = self.gui_state.clone();
                        let enabled = self.new_model_enabled;
                        Button::new("add-model")
                            .compact()
                            .primary()
                            .label("添加")
                            .on_click(cx.listener(move |_this, _ev, window, cx| {
                                let username = input_state.read(cx).value().to_string();
                                let username = username.trim().to_string();
                                if !username.is_empty() {
                                    gui_state.add_model(&username, enabled);
                                    input_state.update(cx, |state, cx| {
                                        state.set_value("", window, cx);
                                    });
                                    cx.notify();
                                }
                            }))
                    }),
            )
            // 模特表格（固定表头 + 可滚动表体）
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .v_flex()
                    .w_full()
                    .overflow_hidden()
                    .rounded(cx.theme().radius)
                    .bg(cx.theme().table)
                    // 固定表头
                    .child(
                        TableHeader::new().child(
                            TableRow::new()
                                .child(TableHead::new().w(px(50.)).child("启用"))
                                .child(TableHead::new().w(px(120.)).child("用户名"))
                                .child(TableHead::new().w(px(80.)).child("状态"))
                                .child(TableHead::new().w(px(80.)).child("录制"))
                                .child(TableHead::new().w(px(90.)).child("录制时长"))
                                .child(TableHead::new().flex_1().child("文件路径"))
                                .child(TableHead::new().w(px(130.)).child("操作")),
                        ),
                    )
                    // 可滚动表体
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
                    ),
            )
    }

    /// 渲染日志面板
    fn render_log_panel(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        // 每行固定高度（虚拟列表要求），与渲染时 .h(row_height) 保持一致
        let row_height = px(20.);

        // 仅追加新增日志（最多 10 万条），避免每次刷新全量克隆
        let log_version = self.gui_state.log_version();
        if log_version != self.log_cache_version {
            let delta = self.gui_state.logs_delta(self.log_cache_version);
            if delta.dropped > self.log_cache.len() {
                // 与共享状态不同步（例如刚切换过配置），退回全量重建
                self.log_cache = self.gui_state.get_logs();
            } else {
                self.log_cache.drain(..delta.dropped);
                self.log_cache.extend(delta.entries);
            }
            self.log_item_sizes = Rc::new(vec![size(px(0.), row_height); self.log_cache.len()]);
            self.log_cache_version = delta.serial;
        }
        let log_count = self.log_cache.len();
        let item_sizes = self.log_item_sizes.clone();
        let log_font_clone = self.log_font.clone();

        // 自动滚动到底部（仅在新日志到达或重新开启自动滚动时触发）
        if self.auto_scroll_logs
            && log_count > 0
            && (log_version != self.last_auto_scroll_version || self.auto_scroll_pending)
        {
            // 用缓存里的真实下标，而不是 scroll_to_bottom()（它依赖上一帧的 items_count）
            self.log_scroll_handle
                .scroll_to_item(log_count - 1, ScrollStrategy::Top);
            self.last_auto_scroll_version = log_version;
            self.auto_scroll_pending = false;
        }

        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .v_flex()
            .gap_2()
            // 日志工具栏
            .child(
                div()
                    .h_flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("共 {} 条日志", log_count)),
                    )
                    .child(
                        div()
                            .h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("自动滚动"),
                            )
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
                    ),
            )
            // 日志内容（虚拟滚动）
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .bg(cx.theme().background)
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded(cx.theme().radius)
                    .relative()
                    .child(
                        v_virtual_list(
                            cx.entity().clone(),
                            "log-list",
                            item_sizes,
                            move |this: &mut AppView, range, _, cx| {
                                range
                                    .map(|ix| {
                                        let entry = &this.log_cache[ix];
                                        let level_color = match entry.level {
                                            LogLevel::Info => cx.theme().success,
                                            LogLevel::Warn => cx.theme().warning,
                                            LogLevel::Error => cx.theme().danger,
                                            LogLevel::Debug => cx.theme().info,
                                        };
                                        let level_label = entry.level.label().to_string();
                                        let time_str =
                                            entry.timestamp.strftime("%H:%M:%S%.3f").to_string();

                                        div()
                                            .h(row_height)
                                            .h_flex()
                                            .items_center()
                                            .gap_2()
                                            .text_xs()
                                            .font_family(log_font_clone.clone())
                                            .child(
                                                div()
                                                    .text_color(cx.theme().muted_foreground)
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
                                            )
                                    })
                                    .collect()
                            },
                        )
                        .track_scroll(&self.log_scroll_handle)
                        .size_full()
                        .p_2(),
                    )
                    .vertical_scrollbar(&self.log_scroll_handle),
            )
    }

    // ─── 设置页（使用 gpui-component settings 组件）───────────────

    fn build_recording_page(&self) -> SettingPage {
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
            ]),
        ])
    }

    fn build_network_page(&self) -> SettingPage {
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

    fn build_logging_page(&self) -> SettingPage {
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

    fn render_settings_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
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
                div()
                    .v_flex()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .child("配置文件"),
                    )
                    .child(
                        div().v_flex().gap_1().child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child(format!(
                                    "当前: {}{}",
                                    current_path,
                                    if recording_active {
                                        "（停止录制后可切换）"
                                    } else {
                                        ""
                                    }
                                )),
                        ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div().flex_1().child(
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
                    .child(if let Some(ref err) = error_message {
                        div()
                            .text_xs()
                            .text_color(cx.theme().danger)
                            .child(err.clone())
                    } else {
                        div()
                    }),
            )
    }
}

impl Render for AppView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // 快照只克隆 Arc，标题栏计数和表格共用同一份数据
        let models = self.gui_state.models_snapshot();
        let online_count = models
            .iter()
            .filter(|m| m.status == ModelStreamStatus::Public)
            .count();
        let recording_count = models.iter().filter(|m| m.is_recording).count();
        let total_count = models.len();

        div()
            .id("app-root")
            .track_focus(&self.focus_handle)
            .v_flex()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            // 顶部标题栏
            .child(
                div()
                    .h_flex()
                    .w_full()
                    .px_4()
                    .py_3()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().title_bar)
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .h_flex()
                            .gap_3()
                            .items_center()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::BOLD)
                                    .child("Screc 录制监控"),
                            )
                            .child({
                                let is_active = self.gui_state.is_recording_active();
                                let gui_state = self.gui_state.clone();
                                let (label, color) = if is_active {
                                    ("录制中", cx.theme().success)
                                } else {
                                    ("已停止", cx.theme().muted_foreground)
                                };
                                div()
                                    .h_flex()
                                    .gap_1p5()
                                    .items_center()
                                    .pl_2()
                                    .border_l_1()
                                    .border_color(cx.theme().border)
                                    .child(div().text_sm().text_color(color).child(label))
                                    .child(
                                        Switch::new("master-recording")
                                            .checked(is_active)
                                            .xsmall()
                                            .on_click(cx.listener(
                                                move |_this, checked: &bool, _window, cx| {
                                                    gui_state.set_recording_active(*checked);
                                                    cx.notify();
                                                },
                                            )),
                                    )
                            }),
                    )
                    .child(
                        div()
                            .h_flex()
                            .gap_4()
                            .items_center()
                            .child(
                                div()
                                    .h_flex()
                                    .gap_1()
                                    .items_center()
                                    .child(div().size(px(8.)).rounded_full().bg(cx.theme().success))
                                    .child(div().text_sm().child(format!("在线 {}", online_count))),
                            )
                            .child(
                                div()
                                    .h_flex()
                                    .gap_1()
                                    .items_center()
                                    .child(div().size(px(8.)).rounded_full().bg(cx.theme().danger))
                                    .child(
                                        div().text_sm().child(format!("录制 {}", recording_count)),
                                    ),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("总计 {}", total_count)),
                            ),
                    ),
            )
            // Tab 栏
            .child(
                div().w_full().px_4().pt_2().child(
                    TabBar::new("main-tabs")
                        .selected_index(self.selected_tab)
                        .on_click(cx.listener(|this, ix, _window, cx| {
                            this.selected_tab = *ix;
                            cx.notify();
                        }))
                        .child(Tab::new().label("模特状态"))
                        .child(Tab::new().label("日志"))
                        .child(Tab::new().label("设置")),
                ),
            )
            // 内容区域
            .child(div().v_flex().flex_1().min_h_0().w_full().p_4().child(
                if self.selected_tab == 0 {
                    self.render_model_list(&models, cx).into_any_element()
                } else if self.selected_tab == 1 {
                    self.render_log_panel(cx).into_any_element()
                } else {
                    self.render_settings_page(cx).into_any_element()
                },
            ))
            // 底部状态栏
            .child(
                div()
                    .h_flex()
                    .w_full()
                    .px_4()
                    .py_1()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().title_bar)
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(self.clock.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("Screc v0.1.0"),
                    ),
            )
    }
}

/// 启动 GUI 窗口（阻塞调用，在主线程运行）
pub fn run_gui(gui_state: SharedGuiState) {
    let app = gpui_kit::application().with_assets(gpui_kit::assets::Assets);

    app.run(move |cx: &mut App| {
        gpui_kit::component::set_locale("zh-CN");
        gpui_kit::init(cx);

        let gui_state_clone = gui_state.clone();
        // 0.13 起 open_window 异步开窗并返回 Task，需 detach 才不会在返回时被取消
        // （gpui-kit 的 open_window 会自动包一层 Root，通知/对话框依赖它）
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1280.), px(720.)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from("Screc 录制监控")),
                    ..Default::default()
                }),
                ..Default::default()
            },
            cx,
            |window, cx| cx.new(|cx| AppView::new(gui_state_clone, window, cx)),
        )
        .detach_and_log_err(cx);
    });
}
