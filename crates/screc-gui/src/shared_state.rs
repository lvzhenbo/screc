use jiff::ZonedDateTime;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use screc_core::config::{AppConfig, ModelEntry};
use screc_core::recordings::{RecordingFile, RecordingsScan};

/// GUI → 录制管理器的命令
pub enum ModelCommand {
    Enable(String),
    Disable(String),
    Add(String, bool),
    Remove(String),
    /// 启动所有已启用模特的录制
    StartAll,
    /// 停止所有录制
    StopAll,
}

/// 模特状态信息（用于 GUI 展示）
#[derive(Debug, Clone)]
pub struct ModelStatus {
    pub username: String,
    pub enabled: bool,
    pub status: ModelStreamStatus,
    pub is_recording: bool,
    pub recording_start: Option<ZonedDateTime>,
    pub last_check: Option<ZonedDateTime>,
    pub file_path: Option<String>,
}

/// 模特直播状态（映射自 StreamStatus）
#[derive(Debug, Clone, PartialEq)]
pub enum ModelStreamStatus {
    Public,
    Private,
    Offline,
    LongOffline,
    Error,
    Unknown,
    NotExist,
    Restricted,
    Blocked,
}

impl ModelStreamStatus {
    pub fn label(&self) -> &str {
        match self {
            Self::Public => "在线",
            Self::Private => "私人秀",
            Self::Offline => "离线",
            Self::LongOffline => "长时间离线",
            Self::Error => "错误",
            Self::Unknown => "未知",
            Self::NotExist => "不存在",
            Self::Restricted => "受限",
            Self::Blocked => "已封禁",
        }
    }
}

/// 日志条目
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: ZonedDateTime,
    pub level: LogLevel,
    pub message: String,
}

/// 日志增量：GUI 只需追加新增条目，避免每次刷新都全量克隆
#[derive(Debug, Default)]
pub struct LogDelta {
    /// 前端需要从头部丢弃的旧日志数量（达到上限后会滚动删除）
    pub dropped: usize,
    /// 自上次版本号之后新增的日志
    pub entries: Vec<LogEntry>,
    /// 拉取后的版本号
    pub serial: u64,
    /// 日志被清空/重置，前端需要全量重建缓存
    pub reset: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Debug,
}

impl LogLevel {
    pub fn label(&self) -> &str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Debug => "DEBUG",
        }
    }
}

/// 全局共享状态
#[derive(Clone)]
pub struct SharedGuiState {
    inner: Arc<Mutex<SharedGuiStateInner>>,
}

struct SharedGuiStateInner {
    models: Vec<ModelStatus>,
    /// 模特数据快照：GUI 每帧直接读这里，避免深拷贝与长时间持锁
    models_snapshot: Arc<Vec<ModelStatus>>,
    /// 模特数据变化时递增，供 GUI 判断是否需要刷新
    models_version: u64,
    logs: VecDeque<LogEntry>,
    /// 每次追加日志时递增，供 GUI 增量刷新判断
    log_serial: u64,
    max_logs: usize,
    config_path: Option<PathBuf>,
    command_tx: Option<tokio::sync::mpsc::UnboundedSender<ModelCommand>>,
    recording_active: bool,
    app_config: Option<Arc<tokio::sync::Mutex<AppConfig>>>,
    config_version: u64,
    /// 配置字段 → 写入代数，用于合并连续防抖写入
    config_write_generations: HashMap<String, u64>,
    /// 日志重置代数：clear_logs 时递增，前端据此全量重建日志缓存
    log_generation: u64,
    recordings_snapshot: Arc<Vec<RecordingFile>>,
    recordings_version: u64,
    recordings_scanning: bool,
    recordings_pending_rescan: bool,
    recordings_error: Option<String>,
    last_recordings_scan: Option<Instant>,
    /// 正在后台修复/转封装的分段临时文件
    finalizing_files: HashSet<PathBuf>,
    /// 收尾文件集合变化时递增，供页面判断派生视图缓存是否失效
    finalizing_version: u64,
}

impl SharedGuiStateInner {
    /// 模特数据变化后重建快照，并递增版本号
    fn rebuild_models_snapshot(&mut self) {
        self.models_snapshot = Arc::new(self.models.clone());
        self.models_version += 1;
    }
}

impl SharedGuiState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SharedGuiStateInner {
                models: Vec::new(),
                models_snapshot: Arc::new(Vec::new()),
                models_version: 0,
                logs: VecDeque::new(),
                log_serial: 0,
                max_logs: 100_000,
                config_path: None,
                command_tx: None,
                recording_active: false,
                app_config: None,
                config_version: 0,
                config_write_generations: HashMap::new(),
                log_generation: 0,
                recordings_snapshot: Arc::new(Vec::new()),
                recordings_version: 0,
                recordings_scanning: false,
                recordings_pending_rescan: false,
                recordings_error: None,
                last_recordings_scan: None,
                finalizing_files: HashSet::new(),
                finalizing_version: 0,
            })),
        }
    }

    /// 设置配置文件路径（用于保存开关状态）
    pub fn set_config_path(&self, path: PathBuf) {
        self.inner.lock().unwrap().config_path = Some(path);
    }

    pub fn get_config_path(&self) -> Option<PathBuf> {
        self.inner.lock().unwrap().config_path.clone()
    }

    pub fn config_version(&self) -> u64 {
        self.inner.lock().unwrap().config_version
    }

    /// 切换配置文件：停止录制 → 重载配置 → 重建模型列表
    pub fn switch_config(&self, new_path: &std::path::Path) -> anyhow::Result<()> {
        // 0. 从新路径加载配置（在锁外完成，避免 I/O 阻塞 GUI）
        let new_config = AppConfig::from_file(new_path)?;

        // 1. 停止所有录制，并取出 app_config 的 Arc（短暂持锁）
        let app_config = {
            let mut inner = self.inner.lock().unwrap();
            inner.recording_active = false;
            if let Some(ref tx) = inner.command_tx {
                let _ = tx.send(ModelCommand::StopAll);
            }
            inner
                .app_config
                .as_ref()
                .expect("app_config not set; call set_app_config() during initialization")
                .clone()
        };

        // 2. 更新 shared_app_config（锁外等待，避免持锁期间被录制回调阻塞）
        *tokio::task::block_in_place(|| app_config.blocking_lock()) = new_config.clone();

        // 3. 更新 config_path / version，并重建模型列表
        let mut inner = self.inner.lock().unwrap();
        inner.config_path = Some(new_path.to_path_buf());
        inner.config_version += 1;

        let entries = new_config.get_model_entries();
        inner.models = entries
            .iter()
            .map(|e| ModelStatus {
                username: e.username.clone(),
                enabled: e.enabled,
                status: ModelStreamStatus::Unknown,
                is_recording: false,
                recording_start: None,
                last_check: None,
                file_path: None,
            })
            .collect();
        inner.rebuild_models_snapshot();
        drop(inner);

        // 配置切换后输出目录可能变化，立即重新扫描录制库
        self.request_recordings_refresh();
        Ok(())
    }

    /// 设置命令发送器（用于通知管理器启停模特）
    pub fn set_command_sender(&self, tx: tokio::sync::mpsc::UnboundedSender<ModelCommand>) {
        self.inner.lock().unwrap().command_tx = Some(tx);
    }

    pub fn set_app_config(&self, config: Arc<tokio::sync::Mutex<AppConfig>>) {
        self.inner.lock().unwrap().app_config = Some(config);
    }

    pub fn with_app_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&AppConfig) -> R,
    {
        let app_config = {
            let inner = self.inner.lock().unwrap();
            inner
                .app_config
                .as_ref()
                .expect("app_config not set; call set_app_config() during initialization")
                .clone()
        };
        let config = tokio::task::block_in_place(|| app_config.blocking_lock());
        f(&config)
    }

    pub fn with_app_config_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut AppConfig) -> R,
    {
        let app_config = {
            let inner = self.inner.lock().unwrap();
            inner
                .app_config
                .as_ref()
                .expect("app_config not set; call set_app_config() during initialization")
                .clone()
        };
        let mut config = tokio::task::block_in_place(|| app_config.blocking_lock());
        f(&mut config)
    }

    /// 设置 / 初始化模特列表
    pub fn init_models(&self, entries: &[ModelEntry]) {
        let mut inner = self.inner.lock().unwrap();
        inner.models = entries
            .iter()
            .map(|e| ModelStatus {
                username: e.username.clone(),
                enabled: e.enabled,
                status: ModelStreamStatus::Unknown,
                is_recording: false,
                recording_start: None,
                last_check: None,
                file_path: None,
            })
            .collect();
        inner.rebuild_models_snapshot();
    }

    /// 更新某个模特的直播状态
    pub fn update_status(&self, username: &str, status: ModelStreamStatus) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(m) = inner.models.iter_mut().find(|m| m.username == username) {
            m.status = status;
            m.last_check = Some(ZonedDateTime::now());
            inner.rebuild_models_snapshot();
        }
    }

    /// 标记模特开始录制
    pub fn set_recording(&self, username: &str, recording: bool, file_path: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(m) = inner.models.iter_mut().find(|m| m.username == username) {
            m.is_recording = recording;
            if recording {
                m.recording_start = Some(ZonedDateTime::now());
                m.file_path = file_path;
            } else {
                m.recording_start = None;
                m.file_path = None;
            }
            inner.rebuild_models_snapshot();
        }
    }

    /// 分段切换时更新当前录制文件路径（不重置录制开始时间）
    pub fn update_file_path(&self, username: &str, file_path: String) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(m) = inner.models.iter_mut().find(|m| m.username == username) {
            m.file_path = Some(file_path);
            inner.rebuild_models_snapshot();
        }
    }

    /// 追加一条日志
    pub fn push_log(&self, level: LogLevel, message: String) {
        let mut inner = self.inner.lock().unwrap();
        let entry = LogEntry {
            timestamp: ZonedDateTime::now(),
            level,
            message,
        };
        if inner.logs.len() >= inner.max_logs {
            inner.logs.pop_front();
        }
        inner.logs.push_back(entry);
        inner.log_serial = inner.log_serial.wrapping_add(1);
    }

    /// 日志版本号：每次追加日志时递增（用于 GUI 增量刷新，避免全量克隆）
    pub fn log_version(&self) -> u64 {
        self.inner.lock().unwrap().log_serial
    }

    /// 日志重置代数：清空日志时递增
    pub fn log_generation(&self) -> u64 {
        self.inner.lock().unwrap().log_generation
    }

    /// 清空 GUI 内存中的日志（不影响日志文件）
    pub fn clear_logs(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.logs.clear();
        inner.log_serial = inner.log_serial.wrapping_add(1);
        inner.log_generation = inner.log_generation.wrapping_add(1);
    }

    /// 最近 N 条 Warn/Error 日志（最新在前），用于总览“需要关注”
    pub fn recent_problem_logs(&self, limit: usize) -> Vec<LogEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let inner = self.inner.lock().unwrap();
        inner
            .logs
            .iter()
            .rev()
            .filter(|e| matches!(e.level, LogLevel::Warn | LogLevel::Error))
            .take(limit)
            .cloned()
            .collect()
    }

    /// 消息中包含用户名的最近 N 条日志（忽略大小写，最新在前）
    pub fn logs_for_model(&self, username: &str, limit: usize) -> Vec<LogEntry> {
        if limit == 0 || username.is_empty() {
            return Vec::new();
        }
        let needle = username.to_lowercase();
        let inner = self.inner.lock().unwrap();
        inner
            .logs
            .iter()
            .rev()
            .filter(|e| e.message.to_lowercase().contains(&needle))
            .take(limit)
            .cloned()
            .collect()
    }

    /// 录制库快照（只克隆 Arc）
    pub fn recordings_snapshot(&self) -> Arc<Vec<RecordingFile>> {
        self.inner.lock().unwrap().recordings_snapshot.clone()
    }

    pub fn recordings_version(&self) -> u64 {
        self.inner.lock().unwrap().recordings_version
    }

    pub fn is_scanning_recordings(&self) -> bool {
        self.inner.lock().unwrap().recordings_scanning
    }

    pub fn recordings_error(&self) -> Option<String> {
        self.inner.lock().unwrap().recordings_error.clone()
    }

    /// 请求后台重新扫描录制库；扫描期间的重复请求合并为一次补扫
    pub fn request_recordings_refresh(&self) {
        let app_config = {
            let mut inner = self.inner.lock().unwrap();
            if inner.recordings_scanning {
                inner.recordings_pending_rescan = true;
                return;
            }
            inner.recordings_scanning = true;
            inner.app_config.clone()
        };
        let Some(app_config) = app_config else {
            self.inner.lock().unwrap().recordings_scanning = false;
            return;
        };

        let state = self.clone();
        tokio::spawn(async move {
            let scan_result = tokio::task::spawn_blocking(move || {
                let output_dir =
                    tokio::task::block_in_place(|| app_config.blocking_lock()).get_output_dir();
                screc_core::recordings::scan_recordings(Path::new(&output_dir))
            })
            .await;

            let scan = match scan_result {
                Ok(scan) => scan,
                Err(e) => RecordingsScan {
                    error: Some(format!("扫描录制库失败: {}", e)),
                    ..Default::default()
                },
            };
            state.apply_recordings_scan(scan);
        });
    }

    /// 距上次扫描完成超过 max_age 才触发刷新
    pub fn request_recordings_refresh_if_stale(&self, max_age: Duration) {
        let should_refresh = {
            let inner = self.inner.lock().unwrap();
            !inner.recordings_scanning
                && inner
                    .last_recordings_scan
                    .is_none_or(|t| t.elapsed() >= max_age)
        };
        if should_refresh {
            self.request_recordings_refresh();
        }
    }

    fn apply_recordings_scan(&self, scan: RecordingsScan) {
        let pending = {
            let mut inner = self.inner.lock().unwrap();
            inner.recordings_snapshot = Arc::new(scan.files);
            inner.recordings_version += 1;
            inner.recordings_error = scan.error;
            inner.recordings_scanning = false;
            inner.last_recordings_scan = Some(Instant::now());
            std::mem::take(&mut inner.recordings_pending_rescan)
        };
        if pending {
            self.request_recordings_refresh();
        }
    }

    /// 标记某个临时文件是否正在后台收尾（修复/FFmpeg 转封装）
    pub fn set_file_finalizing(&self, path: PathBuf, finalizing: bool) {
        let mut inner = self.inner.lock().unwrap();
        let changed = if finalizing {
            inner.finalizing_files.insert(path)
        } else {
            inner.finalizing_files.remove(&path)
        };
        if changed {
            inner.finalizing_version += 1;
        }
    }

    pub fn is_file_finalizing(&self, path: &Path) -> bool {
        self.inner.lock().unwrap().finalizing_files.contains(path)
    }

    pub fn finalizing_version(&self) -> u64 {
        self.inner.lock().unwrap().finalizing_version
    }

    /// 当前 Warn/Error 日志总数，用于侧栏日志徽标
    pub fn problem_log_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .logs
            .iter()
            .filter(|e| matches!(e.level, LogLevel::Warn | LogLevel::Error))
            .count()
    }

    /// 模特数据版本号：任何模特数据变化时递增（用于 GUI 判断是否需要刷新）
    pub fn models_version(&self) -> u64 {
        self.inner.lock().unwrap().models_version
    }

    /// 记录一次待执行的配置写入，返回本次写入的代数
    /// 同一字段连续多次调用时，只有最后一代会被真正写入文件
    pub fn begin_config_write(&self, key: &str) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner
            .config_write_generations
            .entry(key.to_string())
            .or_insert(0);
        *entry += 1;
        *entry
    }

    /// 判断指定代数是否仍是最新（用于跳过过期的防抖写入）
    pub fn is_latest_config_write(&self, key: &str, generation: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .config_write_generations
            .get(key)
            .copied()
            == Some(generation)
    }

    /// 获取模特列表快照（只克隆 Arc，不复制数据）
    pub fn models_snapshot(&self) -> Arc<Vec<ModelStatus>> {
        self.inner.lock().unwrap().models_snapshot.clone()
    }

    /// 增量拉取日志：只克隆自 `serial` 之后新增的条目
    /// `generation` 与当前不一致（日志被清空过）时返回 reset=true 与全部当前日志
    pub fn logs_delta(&self, serial: u64, generation: u64) -> LogDelta {
        let inner = self.inner.lock().unwrap();
        let current = inner.log_serial;
        if generation != inner.log_generation {
            return LogDelta {
                dropped: 0,
                entries: inner.logs.iter().cloned().collect(),
                serial: current,
                reset: true,
            };
        }
        // logs 里保存的是最后 N 条，用总数减去长度即最早一条的序号
        let base = current - inner.logs.len() as u64;
        let skip = serial.saturating_sub(base) as usize;

        LogDelta {
            dropped: base.saturating_sub(serial) as usize,
            entries: inner.logs.iter().skip(skip).cloned().collect(),
            serial: current,
            reset: false,
        }
    }

    /// 切换模特启用状态，发送启停命令并同步到配置文件
    pub fn set_model_enabled(&self, username: &str, enabled: bool) {
        {
            let mut inner = self.inner.lock().unwrap();
            if let Some(m) = inner.models.iter_mut().find(|m| m.username == username) {
                m.enabled = enabled;
                inner.rebuild_models_snapshot();
            }
            // 发送启停命令到管理器
            if let Some(ref tx) = inner.command_tx {
                let cmd = if enabled {
                    ModelCommand::Enable(username.to_string())
                } else {
                    ModelCommand::Disable(username.to_string())
                };
                let _ = tx.send(cmd);
            }
        }
        // 同步到配置文件（I/O 在锁外执行）
        self.sync_config();
    }

    /// 获取所有日志快照
    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.inner.lock().unwrap().logs.iter().cloned().collect()
    }

    /// 新增模特
    pub fn add_model(&self, username: &str, enabled: bool) {
        {
            let mut inner = self.inner.lock().unwrap();
            // 检查是否已存在
            if inner.models.iter().any(|m| m.username == username) {
                return;
            }
            inner.models.push(ModelStatus {
                username: username.to_string(),
                enabled,
                status: ModelStreamStatus::Unknown,
                is_recording: false,
                recording_start: None,
                last_check: None,
                file_path: None,
            });
            inner.rebuild_models_snapshot();
            // 发送命令到管理器
            if enabled {
                if let Some(ref tx) = inner.command_tx {
                    let _ = tx.send(ModelCommand::Add(username.to_string(), true));
                }
            }
        }
        self.sync_config();
    }

    /// 获取总录制开关状态
    pub fn is_recording_active(&self) -> bool {
        self.inner.lock().unwrap().recording_active
    }

    /// 设置总录制开关
    pub fn set_recording_active(&self, active: bool) {
        let mut inner = self.inner.lock().unwrap();
        inner.recording_active = active;
        if let Some(ref tx) = inner.command_tx {
            let cmd = if active {
                ModelCommand::StartAll
            } else {
                ModelCommand::StopAll
            };
            let _ = tx.send(cmd);
        }
    }

    /// 删除模特
    pub fn remove_model(&self, username: &str) {
        {
            let mut inner = self.inner.lock().unwrap();
            // 发送移除命令（管理器会停止录制）
            if let Some(ref tx) = inner.command_tx {
                let _ = tx.send(ModelCommand::Remove(username.to_string()));
            }
            inner.models.retain(|m| m.username != username);
            inner.rebuild_models_snapshot();
        }
        self.sync_config();
    }

    /// 上移/下移模特（手动排序）：delta 为 -1 表示上移，1 表示下移
    pub fn move_model(&self, username: &str, delta: i32) {
        {
            let mut inner = self.inner.lock().unwrap();
            let Some(ix) = inner.models.iter().position(|m| m.username == username) else {
                return;
            };
            let len = inner.models.len() as i32;
            let new_ix = (ix as i32 + delta).clamp(0, len - 1) as usize;
            if new_ix == ix {
                return;
            }
            let m = inner.models.remove(ix);
            inner.models.insert(new_ix, m);
            inner.rebuild_models_snapshot();
        }
        // 排序结果同步到配置文件（保持 usernames 数组顺序）
        self.sync_config();
    }

    /// 同步模特列表到配置文件（I/O 与锁等待均在锁外执行，避免阻塞 GUI）
    fn sync_config(&self) {
        // 锁内只收集数据，不执行任何 I/O
        let (config_path, app_config, entries) = {
            let inner = self.inner.lock().unwrap();
            let config_path = inner.config_path.clone();
            let app_config = inner.app_config.clone();
            let entries: Vec<serde_json::Value> = inner
                .models
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "username": m.username,
                        "enabled": m.enabled
                    })
                })
                .collect();
            (config_path, app_config, entries)
        };

        let Some(ref config_path) = config_path else {
            return;
        };

        // 如果配置文件不存在，先写入完整默认配置（锁外 I/O）
        if !config_path.exists() {
            if let Some(ref app_config) = app_config {
                let config = tokio::task::block_in_place(|| app_config.blocking_lock());
                let _ = config.save_to_file(config_path);
            }
        }

        let _ =
            AppConfig::update_field(config_path, "usernames", serde_json::Value::Array(entries));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_delta_resets_after_clear() {
        let s = SharedGuiState::new();
        s.push_log(LogLevel::Info, "a".into());
        s.push_log(LogLevel::Warn, "b".into());
        let gen0 = s.log_generation();
        let serial0 = s.log_version();
        let d = s.logs_delta(serial0, gen0);
        assert!(!d.reset);
        assert!(d.entries.is_empty());

        s.clear_logs();
        let d = s.logs_delta(serial0, gen0);
        assert!(d.reset);
        assert!(d.entries.is_empty());
        assert_eq!(s.get_logs().len(), 0);

        s.push_log(LogLevel::Error, "c".into());
        let d = s.logs_delta(d.serial, s.log_generation());
        assert!(!d.reset);
        assert_eq!(d.entries.len(), 1);
    }

    #[test]
    fn recent_problem_logs_and_model_logs_filter_newest_first() {
        let s = SharedGuiState::new();
        s.push_log(LogLevel::Info, "[luna] 开始录制".into());
        s.push_log(LogLevel::Warn, "[LUNA] 分片重试".into());
        s.push_log(LogLevel::Error, "[mia] 录制失败".into());
        s.push_log(LogLevel::Debug, "[luna] debug".into());

        let problems = s.recent_problem_logs(10);
        assert_eq!(problems.len(), 2);
        assert_eq!(problems[0].message, "[mia] 录制失败");
        assert_eq!(problems[1].message, "[LUNA] 分片重试");
        assert_eq!(s.recent_problem_logs(1).len(), 1);
        assert_eq!(s.problem_log_count(), 2);

        let luna = s.logs_for_model("luna", 10);
        assert_eq!(luna.len(), 3);
        assert_eq!(luna[0].message, "[luna] debug");
        assert_eq!(luna[2].message, "[luna] 开始录制");
        assert_eq!(s.logs_for_model("luna", 1).len(), 1);
    }

    #[test]
    fn finalizing_files_set_tracks_paths() {
        let s = SharedGuiState::new();
        let p = std::path::PathBuf::from("downloads/luna/luna-1.tmp.mp4");
        assert!(!s.is_file_finalizing(&p));
        let v0 = s.finalizing_version();
        s.set_file_finalizing(p.clone(), true);
        assert!(s.is_file_finalizing(&p));
        assert_eq!(s.finalizing_version(), v0 + 1);
        // 重复设置同一状态不应改变版本号
        s.set_file_finalizing(p.clone(), true);
        assert_eq!(s.finalizing_version(), v0 + 1);
        s.set_file_finalizing(p.clone(), false);
        assert!(!s.is_file_finalizing(&p));
        assert_eq!(s.finalizing_version(), v0 + 2);
    }
}
