mod dashboard;
mod helpers;
mod logs;
mod models;
mod recordings;
mod settings;
mod theme;

use std::rc::Rc;
use std::time::Duration;

use gpui_kit::AppContext as _;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::sidebar::{
    Sidebar, SidebarCollapsible, SidebarGroup, SidebarMenu, SidebarMenuItem,
    SidebarToggleButton,
};
use gpui_kit::component::status_bar::StatusBar;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::*;
use gpui_kit::*;
use gpui_kit::{Pixels, Size};
use jiff::ZonedDateTime;

use screc_core::config::AppConfig;

use crate::shared_state::{LogEntry, LogLevel, ModelStatus, ModelStreamStatus, SharedGuiState};

/// 主导航页面
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Dashboard,
    Models,
    Recordings,
    Logs,
    Settings,
}

impl Page {
    fn key(&self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::Models => "models",
            Self::Recordings => "recordings",
            Self::Logs => "logs",
            Self::Settings => "settings",
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::Dashboard => "总览",
            Self::Models => "模特",
            Self::Recordings => "录制文件",
            Self::Logs => "日志",
            Self::Settings => "设置",
        }
    }

    fn subtitle(&self) -> &'static str {
        match self {
            Self::Dashboard => "实时掌握开播、录制与存储状态",
            Self::Models => "管理要监控和录制的模特",
            Self::Recordings => "管理录制输出目录中的文件",
            Self::Logs => "查看运行日志，快速定位问题",
            Self::Settings => "录制、网络、日志与配置文件设置",
        }
    }
}

/// 模特页状态筛选
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModelFilter {
    All,
    Online,
    Recording,
    Offline,
    Abnormal,
    Disabled,
}

impl ModelFilter {
    pub(crate) const ALL: [Self; 6] = [
        Self::All,
        Self::Online,
        Self::Recording,
        Self::Offline,
        Self::Abnormal,
        Self::Disabled,
    ];

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Online => "在线",
            Self::Recording => "录制中",
            Self::Offline => "离线",
            Self::Abnormal => "异常",
            Self::Disabled => "已停用",
        }
    }

    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Online => "online",
            Self::Recording => "recording",
            Self::Offline => "offline",
            Self::Abnormal => "abnormal",
            Self::Disabled => "disabled",
        }
    }

    pub(crate) fn matches(&self, model: &ModelStatus) -> bool {
        match self {
            Self::All => true,
            Self::Online => matches!(
                model.status,
                ModelStreamStatus::Public | ModelStreamStatus::Private
            ),
            Self::Recording => model.is_recording,
            Self::Offline => matches!(
                model.status,
                ModelStreamStatus::Offline
                    | ModelStreamStatus::LongOffline
                    | ModelStreamStatus::Unknown
            ),
            Self::Abnormal => matches!(
                model.status,
                ModelStreamStatus::Error
                    | ModelStreamStatus::Restricted
                    | ModelStreamStatus::Blocked
                    | ModelStreamStatus::NotExist
            ),
            Self::Disabled => !model.enabled,
        }
    }
}

/// 录制文件页状态筛选
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordingFilter {
    All,
    Completed,
    Active,
    Residue,
}

impl RecordingFilter {
    pub(crate) const ALL: [Self; 4] = [Self::All, Self::Completed, Self::Active, Self::Residue];

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Completed => "已完成",
            Self::Active => "进行中",
            Self::Residue => "残留",
        }
    }

    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Completed => "completed",
            Self::Active => "active",
            Self::Residue => "residue",
        }
    }
}

/// 录制文件排序方式
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordingSort {
    Newest,
    Largest,
    Longest,
}

impl RecordingSort {
    pub(crate) const ALL: [Self; 3] = [Self::Newest, Self::Largest, Self::Longest];

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Newest => "最新",
            Self::Largest => "最大",
            Self::Longest => "最长",
        }
    }

    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Largest => "largest",
            Self::Longest => "longest",
        }
    }
}

/// 日志级别筛选（阈值语义：显示所选级别及以上）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogFilter {
    All,
    Info,
    Warn,
    Error,
}

impl LogFilter {
    pub(crate) const ALL: [Self; 4] = [Self::All, Self::Info, Self::Warn, Self::Error];

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Info => "信息",
            Self::Warn => "警告",
            Self::Error => "错误",
        }
    }

    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub(crate) fn matches(&self, level: &LogLevel) -> bool {
        match self {
            Self::All => true,
            Self::Info => !matches!(level, LogLevel::Debug),
            Self::Warn => matches!(level, LogLevel::Warn | LogLevel::Error),
            Self::Error => matches!(level, LogLevel::Error),
        }
    }
}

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
    selected_page: Page,
    sidebar_collapsed: bool,
    auto_scroll_logs: bool,
    log_scroll_handle: VirtualListScrollHandle,
    log_h_scroll_handle: ScrollHandle,
    table_scroll_handle: ScrollHandle,
    recordings_scroll_handle: ScrollHandle,
    log_font: SharedString,
    /// 数字与指标展示字体（如 Bahnschrift），用于大号统计数字和计时
    display_font: SharedString,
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
    last_seen_recordings_version: u64,

    // 配置切换
    settings_new_config_path: Entity<InputState>,
    settings_config_switch_error: Option<String>,

    // 日志列表缓存（只追加新增条目，避免每次刷新全量克隆）
    log_cache: Vec<LogEntry>,
    log_entry_widths: Vec<Pixels>,
    log_max_row_width: Pixels,
    log_item_sizes: Rc<Vec<Size<Pixels>>>,
    log_cache_version: u64,
    log_generation_seen: u64,
    log_filtered_indices: Vec<usize>,
    log_filter_key: (LogFilter, String),
    /// 已自动滚动到的日志版本
    last_auto_scroll_version: u64,
    /// 重新开启自动滚动时，强制下一次渲染滚动到底
    auto_scroll_pending: bool,

    // 模特页筛选与详情
    model_search: Entity<InputState>,
    model_search_text: String,
    model_filter: ModelFilter,
    selected_model: Option<String>,
    model_feedback: Option<(String, bool)>,
    model_input_clear_pending: bool,

    // 录制文件页筛选与排序
    recordings_search: Entity<InputState>,
    recordings_search_text: String,
    recordings_status_filter: RecordingFilter,
    recordings_sort: RecordingSort,

    recordings_classified: Vec<(screc_core::recordings::RecordingFile, helpers::RecordingDisplayState)>,
    recordings_classified_key: Option<(u64, u64, u64)>,

    // 日志页筛选与搜索
    log_search: Entity<InputState>,
    log_search_text: String,
    log_level_filter: LogFilter,

    _search_subs: Vec<Subscription>,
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

        let display_preferred = ["Bahnschrift", "Segoe UI Variable Display", "Segoe UI"];
        let display_font = display_preferred
            .iter()
            .find(|f| available.iter().any(|a| a == *f))
            .unwrap_or(&"Microsoft YaHei UI")
            .to_string()
            .into();

        let new_model_input = cx.new(|cx| InputState::new(window, cx).placeholder("输入用户名..."));
        let model_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索用户名…"));
        let recordings_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索模特或文件名…"));
        let log_search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索日志内容…"));
        let focus_handle = cx.focus_handle();

        let search_subs = vec![
            cx.subscribe(
                &model_search,
                |this: &mut AppView, input, event: &InputEvent, cx| {
                    if let InputEvent::Change = event {
                        this.model_search_text = input.read(cx).value().to_string();
                        cx.notify();
                    }
                },
            ),
            cx.subscribe(
                &recordings_search,
                |this: &mut AppView, input, event: &InputEvent, cx| {
                    if let InputEvent::Change = event {
                        this.recordings_search_text = input.read(cx).value().to_string();
                        cx.notify();
                    }
                },
            ),
            cx.subscribe(
                &log_search,
                |this: &mut AppView, input, event: &InputEvent, cx| {
                    if let InputEvent::Change = event {
                        this.log_search_text = input.read(cx).value().to_string();
                        cx.notify();
                    }
                },
            ),
            cx.subscribe(
                &new_model_input,
                |this: &mut AppView, input, event: &InputEvent, cx| match event {
                    InputEvent::Change => {
                        this.model_feedback = None;
                    }
                    InputEvent::PressEnter { .. } => {
                        let username = input.read(cx).value().trim().to_string();
                        if !username.is_empty() {
                            if this
                                .gui_state
                                .models_snapshot()
                                .iter()
                                .any(|m| m.username == username)
                            {
                                this.model_feedback =
                                    Some((format!("模特 {} 已存在", username), false));
                            } else {
                                let enabled = this.new_model_enabled;
                                this.gui_state.add_model(&username, enabled);
                                this.model_feedback =
                                    Some((format!("已添加模特 {}", username), true));
                                this.model_input_clear_pending = true;
                            }
                            cx.notify();
                        }
                    }
                    _ => {}
                },
            ),
        ];

        // 直接使用 gpui-kit 默认主题，跟随系统明暗模式
        Theme::sync_system_appearance(Some(window), &mut *cx);
        let appearance_subscription = cx.observe_window_appearance(window, |_this, window, cx| {
            Theme::sync_system_appearance(Some(window), &mut *cx);
            cx.notify();
        });

        // 底部状态栏时钟：独立实体每秒自刷新
        let clock = cx.new(|cx| ClockView::new(cx));

        // 每秒检查一次是否需要刷新，并驱动录制库的周期扫描：
        // - 有录制进行中时，录制时长每秒变化需要刷新
        // - 模特状态 / 日志 / 录制库变化时触发刷新
        // - 空闲时（无录制、无变化）不重渲染，避免无谓开销
        let last_seen_models_version = gui_state.models_version();
        let last_seen_log_version = gui_state.log_version();
        let last_seen_recordings_version = gui_state.recordings_version();
        let log_generation_seen = gui_state.log_generation();
        let refresh_task = cx.spawn(async |entity: WeakEntity<Self>, cx: &mut AsyncApp| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_secs(1))
                    .await;
                let should_refresh = entity.update(cx, |this, _cx| {
                    let models_version = this.gui_state.models_version();
                    let log_version = this.gui_state.log_version();
                    let recordings_version = this.gui_state.recordings_version();
                    let changed = models_version != this.last_seen_models_version
                        || log_version != this.last_seen_log_version
                        || recordings_version != this.last_seen_recordings_version;
                    this.last_seen_models_version = models_version;
                    this.last_seen_log_version = log_version;
                    this.last_seen_recordings_version = recordings_version;
                    this.gui_state
                        .request_recordings_refresh_if_stale(Duration::from_secs(5));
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

        let settings_new_config_path =
            cx.new(|cx| InputState::new(window, cx).placeholder("输入配置文件路径…"));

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
            selected_page: Page::Dashboard,
            sidebar_collapsed: false,
            auto_scroll_logs: true,
            log_scroll_handle: VirtualListScrollHandle::new(),
            log_h_scroll_handle: ScrollHandle::new(),
            table_scroll_handle: ScrollHandle::new(),
            recordings_scroll_handle: ScrollHandle::new(),
            log_font,
            display_font,
            new_model_input,
            new_model_enabled: true,
            focus_handle,
            _refresh_task: refresh_task,
            _appearance_subscription: appearance_subscription,

            settings_new_config_path,
            settings_config_switch_error: None,

            log_cache: Vec::new(),
            log_entry_widths: Vec::new(),
            log_max_row_width: px(0.),
            log_item_sizes: Rc::new(Vec::new()),
            log_cache_version: 0,
            log_generation_seen,
            log_filtered_indices: Vec::new(),
            log_filter_key: (LogFilter::All, String::new()),
            last_auto_scroll_version: 0,
            auto_scroll_pending: false,

            model_search,
            model_search_text: String::new(),
            model_filter: ModelFilter::All,
            selected_model: None,
            model_feedback: None,
            model_input_clear_pending: false,

            recordings_search,
            recordings_search_text: String::new(),
            recordings_status_filter: RecordingFilter::All,
            recordings_sort: RecordingSort::Newest,
            recordings_classified: Vec::new(),
            recordings_classified_key: None,

            log_search,
            log_search_text: String::new(),
            log_level_filter: LogFilter::All,

            _search_subs: search_subs,

            clock,
            last_seen_models_version,
            last_seen_log_version,
            last_seen_recordings_version,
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

    /// 切换主导航页面
    pub(super) fn select_page(&mut self, page: Page, cx: &mut Context<Self>) {
        self.selected_page = page;
        match page {
            Page::Dashboard | Page::Recordings => self.gui_state.request_recordings_refresh(),
            Page::Models if self.selected_model.is_some() => {
                self.gui_state.request_recordings_refresh();
            }
            _ => {}
        }
        cx.notify();
    }

    /// 构建一个侧栏导航项（gpui-component SidebarMenuItem）
    fn nav_item(
        &self,
        page: Page,
        label: &'static str,
        icon: IconName,
        suffix: Option<(String, Hsla, Option<Hsla>)>,
        cx: &mut Context<Self>,
    ) -> SidebarMenuItem {
        let mut item = SidebarMenuItem::new(label)
            .id(ElementId::Name(format!("nav-{}", page.key()).into()))
            .icon(icon)
            .active(self.selected_page == page)
            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.select_page(page, cx);
            }));
        if let Some((text, color, bg)) = suffix {
            item = item.suffix(move |_, _| match bg {
                Some(bg) => theme::count_badge(text.clone(), color, bg),
                None => div()
                    .text_xs()
                    .font_family(".SystemUIFont")
                    .text_color(color)
                    .child(text.clone())
                    .into_any_element(),
            });
        }
        item
    }

    /// 左侧导航栏：品牌标识 + 分组导航（支持折叠为图标栏）+ 底部配置文件卡片
    fn render_sidebar(
        &self,
        online_count: usize,
        total_count: usize,
        recordings_count: usize,
        problem_count: usize,
        config_name: String,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme_ref = cx.theme();
        let muted = theme_ref.muted_foreground;
        let danger = theme_ref.danger;
        let primary = theme_ref.primary;
        let primary_foreground = theme_ref.primary_foreground;
        let foreground = theme_ref.foreground;
        let accent = theme_ref.accent;
        let sidebar_accent = theme_ref.sidebar_accent;
        let collapsed = self.sidebar_collapsed;

        let work_group = SidebarGroup::new("工作台").child(
            SidebarMenu::new().children(vec![
                self.nav_item(Page::Dashboard, "总览", IconName::LayoutDashboard, None, cx),
                self.nav_item(
                    Page::Models,
                    "模特",
                    IconName::User,
                    Some((format!("{}/{}", online_count, total_count), muted, None)),
                    cx,
                ),
                self.nav_item(
                    Page::Recordings,
                    "录制文件",
                    IconName::Folder,
                    Some((recordings_count.to_string(), muted, Some(accent))),
                    cx,
                ),
            ]),
        );
        let system_group = SidebarGroup::new("系统").child(
            SidebarMenu::new().children(vec![
                self.nav_item(
                    Page::Logs,
                    "日志",
                    IconName::FileText,
                    (problem_count > 0).then(|| {
                        (
                            problem_count.to_string(),
                            danger,
                            Some(danger.opacity(0.16)),
                        )
                    }),
                    cx,
                ),
                self.nav_item(Page::Settings, "设置", IconName::Settings, None, cx),
            ]),
        );

        let entity = cx.entity();
        let toggle = SidebarToggleButton::new()
            .collapsed(collapsed)
            .accessibility_label("折叠或展开侧栏")
            .on_click(move |_: &ClickEvent, _window, cx: &mut App| {
                let entity = entity.clone();
                entity.update(cx, |this, cx| {
                    this.sidebar_collapsed = !this.sidebar_collapsed;
                    cx.notify();
                });
            });

        // 品牌标识：余烬橙圆角方块内嵌录制圆点，像录音键
        let brand_mark = div()
            .size(px(34.))
            .flex_none()
            .rounded(px(10.))
            .bg(primary)
            .flex()
            .items_center()
            .justify_center()
            .child(div().size(px(11.)).rounded_full().bg(primary_foreground));

        let header = h_flex()
            .flex_1()
            .min_w_0()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                h_flex()
                    .min_w_0()
                    .items_center()
                    .gap_2()
                    .child(brand_mark)
                    .when(!collapsed, |this| {
                        this.child(
                            v_flex()
                                .min_w_0()
                                .gap_0()
                                .child(
                                    div()
                                        .text_size(px(17.))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(foreground)
                                        .child("Screc"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(muted)
                                        .child("直播录制管理器"),
                                ),
                        )
                    }),
            )
            .child(toggle);

        let config_tooltip = config_name.clone();
        let footer = if collapsed {
            h_flex()
                .w_full()
                .justify_center()
                .child(Icon::new(IconName::HardDrive).size(px(16.)).text_color(muted))
        } else {
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .gap_2()
                .px_2p5()
                .py_2()
                .rounded(px(10.))
                .bg(sidebar_accent)
                .child(Icon::new(IconName::HardDrive).size(px(16.)).text_color(primary))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_0()
                        .child(
                            div()
                                .id("sidebar-config")
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(foreground)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .tooltip(move |window, cx| {
                                    Tooltip::new(config_tooltip.clone()).build(window, cx)
                                })
                                .child(config_name),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(muted)
                                .child("配置文件 · 自动保存"),
                        ),
                )
        };

        Sidebar::new("app-sidebar")
            .collapsible(SidebarCollapsible::Icon)
            .collapsed(collapsed)
            .header(header)
            .footer(footer)
            .child(work_group)
            .child(system_group)
    }

    /// 顶栏：页面标题 + 实时状态胶囊 + 录制总开关
    fn render_top_bar(
        &self,
        online_count: usize,
        recording_count: usize,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let title = self.selected_page.title();
        let subtitle = self.selected_page.subtitle();
        let is_active = self.gui_state.is_recording_active();
        let gui_state = self.gui_state.clone();
        let theme_ref = cx.theme();
        let success = theme_ref.success;
        let danger = theme_ref.danger;
        let muted = theme_ref.muted_foreground;
        let border = theme_ref.border;
        let surface = theme_ref.group_box;
        let fg = theme_ref.foreground;
        let display_font = self.display_font.clone();

        let status_chip = |dot: Hsla, label: &'static str, value: String, value_color: Hsla| {
            h_flex()
                .items_center()
                .gap_1p5()
                .h(px(30.))
                .px_2p5()
                .rounded_full()
                .bg(surface)
                .border_1()
                .border_color(border)
                .child(div().size(px(6.)).rounded_full().bg(dot))
                .child(div().text_xs().text_color(muted).child(label))
                .child(
                    div()
                        .text_sm()
                        .font_family(display_font.clone())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(value_color)
                        .child(value),
                )
        };

        let online_chip = status_chip(
            if online_count > 0 { success } else { muted },
            "在线",
            online_count.to_string(),
            if online_count > 0 { fg } else { muted },
        );
        let recording_chip = status_chip(
            if recording_count > 0 { danger } else { muted },
            "录制中",
            recording_count.to_string(),
            if recording_count > 0 { danger } else { muted },
        );

        let control = h_flex()
            .items_center()
            .gap_2()
            .h(px(36.))
            .pl_2p5()
            .pr_1p5()
            .rounded_full()
            .bg(if is_active {
                danger.opacity(0.12)
            } else {
                surface
            })
            .border_1()
            .border_color(if is_active {
                danger.opacity(0.5)
            } else {
                border
            })
            .child(theme::status_dot(
                "topbar-master-dot",
                if is_active { danger } else { muted },
                px(6.),
                is_active,
            ))
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(if is_active { danger } else { muted })
                    .child(if is_active { "录制中" } else { "已停止" }),
            )
            .child(
                div()
                    .h(px(18.))
                    .w(px(1.))
                    .bg(if is_active {
                        danger.opacity(0.35)
                    } else {
                        border
                    }),
            )
            .child(
                Switch::new("master-recording")
                    .checked(is_active)
                    .xsmall()
                    .on_click(cx.listener(move |_this, checked: &bool, _window, cx| {
                        gui_state.set_recording_active(*checked);
                        cx.notify();
                    })),
            );

        h_flex()
            .w_full()
            .h(px(76.))
            .flex_shrink_0()
            .px_6()
            .pt_2()
            .justify_between()
            .items_center()
            .child(
                v_flex()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        div()
                            .text_size(px(21.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(fg)
                            .child(title),
                    )
                    .child(div().text_xs().text_color(muted).child(subtitle)),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .flex_shrink_0()
                    .child(online_chip)
                    .child(recording_chip)
                    .child(div().h(px(22.)).w(px(1.)).bg(border))
                    .child(control),
            )
    }

    fn render_status_bar(
        &self,
        recording_count: usize,
        config_name: String,
        _cx: &Context<Self>,
    ) -> impl IntoElement {
        StatusBar::new()
            .left(self.clock.clone())
            .child(format!("配置 {} · 录制任务 {} 个", config_name, recording_count))
            .right("Screc v0.1.0")
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // 快照只克隆 Arc，标题栏计数和页面内容共用同一份数据
        let models = self.gui_state.models_snapshot();
        let online_count = models
            .iter()
            .filter(|m| m.status == ModelStreamStatus::Public)
            .count();
        let recording_count = models.iter().filter(|m| m.is_recording).count();
        let total_count = models.len();
        let recordings = self.gui_state.recordings_snapshot();
        let problem_count = self.gui_state.problem_log_count();
        let config_name = self
            .gui_state
            .get_config_path()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_else(|| "未设置".to_string());

        h_flex()
            .id("app-root")
            .track_focus(&self.focus_handle)
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_sidebar(
                online_count,
                total_count,
                recordings.len(),
                problem_count,
                config_name.clone(),
                cx,
            ))
            .child(
                div()
                    .v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(self.render_top_bar(online_count, recording_count, cx))
                    .child(
                        div()
                            .v_flex()
                            .flex_1()
                            .min_h_0()
                            .min_w_0()
                            .w_full()
                            .px_6()
                            .pb_4()
                            .child(match self.selected_page {
                                Page::Dashboard => self.render_dashboard_page(cx),
                                Page::Models => self.render_models_page(&models, window, cx),
                                Page::Recordings => self.render_recordings_page(cx),
                                Page::Logs => self.render_logs_page(window, cx),
                                Page::Settings => self.render_settings_page(cx).into_any_element(),
                            }),
                    )
                    .child(self.render_status_bar(recording_count, config_name, cx)),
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
                    size(px(1360.), px(840.)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from("Screc 录制管理器")),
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