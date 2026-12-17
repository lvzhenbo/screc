use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

/// 全局配置文件写锁，防止并发写入导致文件损坏
static CONFIG_FILE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// 模特条目：用户名 + 启用状态
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEntry {
    pub username: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// 录制分段模式
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentMode {
    /// 不分段（单个文件）
    #[default]
    None,
    /// 达到录制时长后切分
    Duration,
    /// 达到文件大小后切分
    Size,
}

impl SegmentMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Duration => "duration",
            Self::Size => "size",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "duration" => Some(Self::Duration),
            "size" => Some(Self::Size),
            _ => None,
        }
    }
}

/// 运行时的分段阈值
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentThreshold {
    /// 单个分段达到该时长后切分
    Duration(std::time::Duration),
    /// 单个分段达到该字节数后切分
    Size(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub usernames: Option<Vec<ModelEntry>>, // 用户名列表（含启用状态）
    pub output_dir: Option<String>,         // 输出目录
    pub resolution: Option<u32>,            // 视频分辨率
    pub check_interval: Option<u64>,        // 检查间隔
    pub segment_mode: Option<SegmentMode>,  // 录制分段模式
    pub segment_duration_minutes: Option<u64>, // 按时长分段时的单段时长（分钟）
    pub segment_size_mb: Option<u64>,       // 按大小分段时的单段大小（MB）
    pub debug: Option<bool>,                // 调试模式
    pub proxy: Option<String>,              // 代理地址
    pub proxy_username: Option<String>,     // 代理用户名
    pub proxy_password: Option<String>,     // 代理密码
    pub user_agent: Option<String>,         // 用户代理
    pub log_to_file: Option<bool>,          // 是否输出日志到文件
    pub log_file_path: Option<String>,      // 日志文件路径
    pub cookies: Option<String>,            // Cookie 字符串
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            usernames: Some(vec![]),
            output_dir: Some("downloads".to_string()),
            resolution: Some(1080),
            check_interval: Some(30),
            segment_mode: Some(SegmentMode::None),
            segment_duration_minutes: Some(60),
            segment_size_mb: Some(1024),
            debug: Some(false),
            proxy: None,
            proxy_username: None,
            proxy_password: None,
            user_agent: Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36".to_string()),
            log_to_file: Some(true),
            log_file_path: Some("logs".to_string()),
            cookies: None,
        }
    }
}

impl AppConfig {
    /// 从配置文件加载配置
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("无法读取配置文件: {}", path.as_ref().display()))?;

        let config: AppConfig = serde_json::from_str(&content)
            .with_context(|| format!("无法解析配置文件: {}", path.as_ref().display()))?;

        Ok(config)
    }

    /// 保存配置到文件（覆盖整个文件）
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let _guard = CONFIG_FILE_LOCK.lock().unwrap();
        let content = serde_json::to_string_pretty(self).context("无法序列化配置")?;

        std::fs::write(path.as_ref(), content)
            .with_context(|| format!("无法写入配置文件: {}", path.as_ref().display()))?;

        Ok(())
    }

    /// 更新配置文件中的指定字段（只修改指定字段，保留其他字段）
    pub fn update_field<P: AsRef<Path>>(
        path: P,
        field: &str,
        value: serde_json::Value,
    ) -> Result<()> {
        let _guard = CONFIG_FILE_LOCK.lock().unwrap();
        let path = path.as_ref();

        // 读取现有配置文件内容（如果存在）
        let mut existing: serde_json::Value = if path.exists() {
            let content = std::fs::read_to_string(path)
                .with_context(|| format!("无法读取配置文件: {}", path.display()))?;
            serde_json::from_str(&content)
                .with_context(|| format!("无法解析配置文件: {}", path.display()))?
        } else {
            serde_json::json!({})
        };

        // 更新指定字段
        if let Some(obj) = existing.as_object_mut() {
            obj.insert(field.to_string(), value);
        }

        // 写入配置
        let content = serde_json::to_string_pretty(&existing).context("无法序列化配置")?;
        std::fs::write(path, content)
            .with_context(|| format!("无法写入配置文件: {}", path.display()))?;

        Ok(())
    }

    /// 获取默认配置文件路径
    pub fn get_default_config_path() -> PathBuf {
        // 尝试获取程序所在目录
        if let Ok(exe_path) = std::env::current_exe()
            && let Some(exe_dir) = exe_path.parent()
        {
            return exe_dir.join("config.json");
        }

        // 如果获取失败，使用当前工作目录
        PathBuf::from("config.json")
    }

    /// 合并命令行参数到配置中（命令行参数优先，CLI 指定的用户名全部启用）
    pub fn merge_with_cli(&mut self, cli_args: &CliArgs) {
        if let Some(usernames_str) = &cli_args.usernames {
            let entries: Vec<ModelEntry> = usernames_str
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| ModelEntry {
                    username: s.to_string(),
                    enabled: true,
                })
                .collect();
            if !entries.is_empty() {
                self.usernames = Some(entries);
            }
        }

        // 使用更简洁的Option赋值
        self.output_dir = cli_args.output_dir.clone().or(self.output_dir.take());
        self.resolution = cli_args.resolution.or(self.resolution);
        self.check_interval = cli_args.check_interval.or(self.check_interval);
        self.segment_mode = cli_args.segment_mode.or(self.segment_mode);
        self.segment_duration_minutes = cli_args
            .segment_duration
            .or(self.segment_duration_minutes);
        self.segment_size_mb = cli_args.segment_size.or(self.segment_size_mb);
        self.debug = cli_args.debug.or(self.debug);
        self.proxy = cli_args.proxy.clone().or(self.proxy.take());
        self.proxy_username = cli_args
            .proxy_username
            .clone()
            .or(self.proxy_username.take());
        self.proxy_password = cli_args
            .proxy_password
            .clone()
            .or(self.proxy_password.take());
        self.log_to_file = cli_args.log_to_file.or(self.log_to_file);
        self.log_file_path = cli_args.log_file_path.clone().or(self.log_file_path.take());
        self.cookies = cli_args.cookies.clone().or(self.cookies.take());
    }

    /// 获取启用的用户名列表（仅返回 enabled=true 的）
    pub fn get_usernames(&self) -> Result<Vec<String>> {
        self.usernames
            .as_ref()
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| e.enabled)
                    .map(|e| e.username.clone())
                    .collect()
            })
            .ok_or_else(|| anyhow::anyhow!("未指定用户名"))
    }

    /// 获取所有模特条目（含启用/禁用）
    pub fn get_model_entries(&self) -> Vec<ModelEntry> {
        self.usernames.as_ref().cloned().unwrap_or_default()
    }

    pub fn get_output_dir(&self) -> String {
        self.output_dir
            .as_deref()
            .unwrap_or("downloads")
            .to_string()
    }

    pub fn get_resolution(&self) -> u32 {
        self.resolution.unwrap_or(1080)
    }

    pub fn get_check_interval(&self) -> u64 {
        self.check_interval.unwrap_or(30)
    }

    pub fn get_segment_mode(&self) -> SegmentMode {
        self.segment_mode.unwrap_or_default()
    }

    pub fn get_segment_duration_minutes(&self) -> u64 {
        self.segment_duration_minutes.unwrap_or(60).max(1)
    }

    pub fn get_segment_size_mb(&self) -> u64 {
        self.segment_size_mb.unwrap_or(1024).max(1)
    }

    /// 根据分段模式生成运行时阈值，不分段返回 None
    pub fn get_segment_threshold(&self) -> Option<SegmentThreshold> {
        match self.get_segment_mode() {
            SegmentMode::None => None,
            SegmentMode::Duration => Some(SegmentThreshold::Duration(
                std::time::Duration::from_secs(self.get_segment_duration_minutes().saturating_mul(60)),
            )),
            SegmentMode::Size => Some(SegmentThreshold::Size(
                self.get_segment_size_mb().saturating_mul(1024 * 1024),
            )),
        }
    }

    pub fn get_debug(&self) -> bool {
        self.debug.unwrap_or(false)
    }

    pub fn get_proxy(&self) -> Option<String> {
        self.proxy.clone()
    }

    pub fn get_proxy_username(&self) -> Option<String> {
        self.proxy_username.clone()
    }

    pub fn get_proxy_password(&self) -> Option<String> {
        self.proxy_password.clone()
    }

    pub fn get_cookies(&self) -> Option<String> {
        self.cookies.clone()
    }

    pub fn get_log_to_file(&self) -> bool {
        self.log_to_file.unwrap_or(true)
    }

    pub fn get_log_file_path(&self) -> String {
        self.log_file_path.as_deref().unwrap_or("logs").to_string()
    }

    pub fn get_user_agent(&self) -> String {
        self.user_agent.as_deref().unwrap_or(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        ).to_string()
    }

    /// 生成默认的日志文件路径
    pub fn generate_log_path(&self) -> PathBuf {
        let timestamp = jiff::ZonedDateTime::now()
            .strftime("%Y-%m-%d-%H-%M-%S")
            .to_string();
        let filename = format!("screc-{}.log", timestamp);
        let log_dir = self.get_log_file_path();

        // 尝试获取程序所在目录
        if let Ok(exe_path) = std::env::current_exe()
            && let Some(exe_dir) = exe_path.parent()
        {
            return exe_dir.join(&log_dir).join(filename);
        }

        // 如果获取失败，使用当前工作目录的logs文件夹
        PathBuf::from(&log_dir).join(filename)
    }
}

/// 命令行参数结构
#[derive(Debug, Clone)]
pub struct CliArgs {
    #[allow(dead_code)]
    pub config_file: Option<String>, // 配置文件路径
    pub usernames: Option<String>,      // 用户名字符串
    pub output_dir: Option<String>,     // 输出目录
    pub resolution: Option<u32>,        // 视频分辨率
    pub check_interval: Option<u64>,    // 检查间隔
    pub segment_mode: Option<SegmentMode>, // 录制分段模式
    pub segment_duration: Option<u64>,  // 分段时长（分钟）
    pub segment_size: Option<u64>,      // 分段大小（MB）
    pub debug: Option<bool>,            // 调试模式
    pub proxy: Option<String>,          // 代理地址
    pub proxy_username: Option<String>, // 代理用户名
    pub proxy_password: Option<String>, // 代理密码
    pub log_to_file: Option<bool>,      // 是否输出日志到文件
    pub log_file_path: Option<String>,  // 日志文件路径
    pub cookies: Option<String>,        // Cookie 字符串
}

#[derive(Debug, Clone)]
pub struct Config {
    pub username: String,               // 用户名
    pub output_dir: String,             // 输出目录
    pub resolution: u32,                // 视频分辨率
    pub check_interval: u64,            // 检查间隔
    pub segment: Option<SegmentThreshold>, // 录制分段阈值
    pub proxy: Option<String>,          // 代理地址
    pub proxy_username: Option<String>, // 代理用户名
    pub proxy_password: Option<String>, // 代理密码
    pub cookies: Option<String>,        // Cookie 字符串
    pub user_agent: String,             // 用户代理
}

impl Config {
    /// 从 AppConfig 创建运行时配置
    pub fn from_app_config(
        app_config: &AppConfig,
        username: String,
        proxy: Option<String>,
        proxy_username: Option<String>,
        proxy_password: Option<String>,
    ) -> Self {
        Self {
            username,
            output_dir: app_config.get_output_dir(),
            resolution: app_config.get_resolution(),
            check_interval: app_config.get_check_interval(),
            segment: app_config.get_segment_threshold(),
            proxy,
            proxy_username,
            proxy_password,
            cookies: app_config.get_cookies(),
            user_agent: app_config.get_user_agent(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_defaults_disable_splitting() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.get_segment_mode(), SegmentMode::None);
        assert_eq!(cfg.get_segment_duration_minutes(), 60);
        assert_eq!(cfg.get_segment_size_mb(), 1024);
        assert_eq!(cfg.get_segment_threshold(), None);
    }

    #[test]
    fn segment_threshold_follows_selected_mode() {
        let mut cfg = AppConfig::default();
        cfg.segment_mode = Some(SegmentMode::Duration);
        cfg.segment_duration_minutes = Some(30);
        cfg.segment_size_mb = Some(1024);
        assert_eq!(
            cfg.get_segment_threshold(),
            Some(SegmentThreshold::Duration(std::time::Duration::from_secs(1800)))
        );

        cfg.segment_mode = Some(SegmentMode::Size);
        assert_eq!(
            cfg.get_segment_threshold(),
            Some(SegmentThreshold::Size(1024 * 1024 * 1024))
        );

        // 非正值按 1 处理
        cfg.segment_size_mb = Some(0);
        assert_eq!(
            cfg.get_segment_threshold(),
            Some(SegmentThreshold::Size(1024 * 1024))
        );
    }

    #[test]
    fn segment_config_uses_snake_case_json() {
        let mut cfg = AppConfig::default();
        cfg.segment_mode = Some(SegmentMode::Size);
        cfg.segment_size_mb = Some(256);
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json["segment_mode"], "size");
        assert_eq!(json["segment_size_mb"], 256);

        let parsed: AppConfig = serde_json::from_str(
            r#"{"segment_mode":"duration","segment_duration_minutes":15}"#,
        )
        .unwrap();
        assert_eq!(parsed.get_segment_mode(), SegmentMode::Duration);
        assert_eq!(parsed.get_segment_duration_minutes(), 15);
        assert_eq!(parsed.get_segment_size_mb(), 1024);
    }
}
