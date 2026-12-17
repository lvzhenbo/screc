use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose};
use jiff::ZonedDateTime;
use log::{debug, error, info, warn};
use reqwest::{
    Client,
    cookie::{CookieStore, Jar},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{Mutex, broadcast};
use url::Url;

use crate::config::{AppConfig, Config};
use crate::downloader::HlsDownloader;
use crate::utils::create_client;

/// 录制器回调 trait，用于向外部（如 GUI）报告状态
pub trait RecorderCallback: Send + Sync {
    /// 直播状态变化
    fn on_status_change(&self, username: &str, status: &StreamStatus);
    /// 开始录制
    fn on_recording_start(&self, username: &str, file_path: &str);
    /// 停止录制
    fn on_recording_stop(&self, username: &str);
    /// 录制切换到新分段文件
    fn on_segment_change(&self, _username: &str, _file_path: &str) {}
    /// 分段收尾（修复/FFmpeg 转封装）开始，供 GUI 区分“转换中”与“残留”文件
    fn on_segment_finalize_start(&self, _username: &str, _temp_path: &str) {}
    /// 分段收尾结束（无论成功或失败）
    fn on_segment_finalize_end(&self, _username: &str, _temp_path: &str) {}
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StreamStatus {
    Public,      // 公开
    Private,     // 私人
    Offline,     // 离线
    LongOffline, // 长时间离线
    Error,       // 错误
    Unknown,     // 未知
    NotExist,    // 不存在（模特已删除）
    Restricted,  // 受限（地理封锁）
    Blocked,     // 已被封禁
}

#[derive(Debug, Clone)]
enum CookieSource {
    ConfigFile,  // 来自配置文件
    CommandLine, // 来自命令行参数
    None,        // 没有cookie
}

/// 自定义反序列化：cam 字段可能是对象或空数组 []
fn deserialize_cam_info<'de, D>(deserializer: D) -> Result<Option<CamInfo>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde_json::Value;
    let value = Value::deserialize(deserializer)?;
    match value {
        Value::Object(_) => serde_json::from_value(value)
            .map(Some)
            .map_err(serde::de::Error::custom),
        Value::Null | Value::Array(_) => Ok(None),
        _ => Ok(None),
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ApiResponse {
    #[serde(rename = "user")]
    user: Option<UserInfoWrapper>, // 用户信息 (新API格式)
    model: Option<ModelInfo>, // 模特信息 (兼容旧格式)
    #[serde(deserialize_with = "deserialize_cam_info", default)]
    cam: Option<CamInfo>, // 摄像头信息（可能是对象或空数组）
    error: Option<String>,    // 错误信息
}

#[derive(Debug, Clone, Deserialize)]
struct UserInfoWrapper {
    user: ModelInfo, // 嵌套的用户信息
    #[serde(rename = "isGeoBanned")]
    is_geo_banned: Option<bool>, // 是否地理封锁
}

#[derive(Debug, Clone, Deserialize)]
struct ModelInfo {
    #[allow(dead_code)]
    id: Option<i64>, // 模特 ID
    status: String, // 状态
    #[serde(rename = "isDeleted")]
    is_deleted: Option<bool>, // 是否已删除
    #[serde(rename = "isBlocked")]
    is_blocked: Option<bool>, // 是否已被封禁
}

#[derive(Debug, Clone, Deserialize)]
struct CamInfo {
    #[serde(rename = "isCamAvailable")]
    is_cam_available: bool, // 摄像头是否可用
    #[allow(dead_code)]
    #[serde(rename = "userStreamName", alias = "streamName", default)]
    stream_name: String, // 流名称（保留用于反序列化，URL 构建改用 model_id）
    #[serde(rename = "modelToken", default)]
    model_token: Option<String>, // 模特令牌（用于私人秀等场景）
}

#[derive(Debug, Clone, Deserialize)]
struct PlaylistVariant {
    url: String,            // 播放列表URL
    resolution: (u32, u32), // 分辨率 (宽度, 高度)
}

pub struct StripChatRecorder {
    config: Config,                                          // 配置
    app_config: Arc<Mutex<AppConfig>>,                       // 全局配置
    config_file_path: Option<PathBuf>,                       // 配置文件路径
    cookie_source: CookieSource,                             // Cookie来源
    cookie_jar: Arc<Jar>,                                    // Cookie存储
    client: Client,                                          // HTTP客户端
    last_info: Option<ApiResponse>,                          // 最后一次API响应
    psch: Option<String>,                                    // PSCH参数
    pkey: Option<String>,                                    // PKEY参数
    status: StreamStatus,                                    // 流状态
    shutdown_rx: Option<broadcast::Receiver<()>>,            // 关闭信号接收器
    mouflon_keys: std::collections::HashMap<String, String>, // MOUFLON密钥缓存
    user_id_cache: HashMap<String, i64>,                     // 用户名 -> 用户ID 缓存
    callback: Option<Arc<dyn RecorderCallback>>,             // 外部回调（如 GUI）
}

impl StripChatRecorder {
    /// 创建新的 StripChat 录制器实例
    pub async fn new(
        config: Config,
        app_config: Arc<Mutex<AppConfig>>,
        config_file_path: Option<PathBuf>,
        cli_has_cookies: bool,
    ) -> Result<Self> {
        // 确定cookie来源（config.cookies 为创建任务时的动态快照，支持 GUI 修改后即时判断）
        let cookie_source = if cli_has_cookies {
            CookieSource::CommandLine
        } else if config
            .cookies
            .as_ref()
            .is_some_and(|c| !c.trim().is_empty())
        {
            CookieSource::ConfigFile
        } else {
            CookieSource::None
        };

        // 使用统一的代理客户端创建函数
        let (client, cookie_jar) = create_client(
            config.proxy.as_deref(),
            config.proxy_username.as_deref(),
            config.proxy_password.as_deref(),
            &config.user_agent,
            config.cookies.as_deref(),
        )?;

        // 初始化已知的 MOUFLON 密钥映射（参考 cbstream 项目）
        // pkey（密钥ID）-> actual_key（实际解密密钥）
        let mouflon_keys = std::collections::HashMap::from([
            (
                "Zeechoej4aleeshi".to_string(),
                "ubahjae7goPoodi6".to_string(),
            ),
            (
                "Zokee2OhPh9kugh4".to_string(),
                "Quean4cai9boJa5a".to_string(),
            ),
            (
                "Ook7quaiNgiyuhai".to_string(),
                "EQueeGh2kaewa3ch".to_string(),
            ),
            (
                "Fq6m2TO2ZeBkRPm9".to_string(),
                "xb6di1NF9EFXHUwb".to_string(),
            ),
        ]);

        let instance = Self {
            config,
            app_config: app_config.clone(),
            config_file_path,
            cookie_source,
            cookie_jar,
            client,
            last_info: None,
            psch: None,
            pkey: None,
            status: StreamStatus::Unknown,
            shutdown_rx: None,
            mouflon_keys,
            user_id_cache: HashMap::new(),
            callback: None,
        };

        // 根据cookie来源处理初始化
        match instance.cookie_source {
            CookieSource::None => {
                debug!(
                    "[{}] 没有配置cookie，将获取并保存到配置文件",
                    instance.config.username
                );
                instance.initialize_cookies().await?;
            }
            CookieSource::ConfigFile => {
                debug!("[{}] 使用配置文件中的cookies", instance.config.username);
            }
            CookieSource::CommandLine => {
                debug!("[{}] 使用命令行传入的cookies", instance.config.username);
            }
        }

        Ok(instance)
    }

    /// 生成随机uniq参数
    fn generate_uniq() -> String {
        use rand::RngExt;
        let mut rng = rand::rng();
        let chars: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        (0..16)
            .map(|_| {
                let idx = rng.random_range(0..chars.len());
                chars[idx] as char
            })
            .collect()
    }

    /// 可中断的 GET 请求（支持关闭信号）
    async fn interruptible_get(&mut self, url: &str) -> Result<reqwest::Response> {
        if let Some(ref mut shutdown_rx) = self.shutdown_rx {
            let mut shutdown_rx = shutdown_rx.resubscribe();
            tokio::select! {
                response = self.client.get(url).send() => Ok(response?),
                _ = shutdown_rx.recv() => {
                    info!("[{}] 请求期间收到关闭信号", self.config.username);
                    Err(anyhow!("收到关闭信号，中断请求"))
                }
            }
        } else {
            Ok(self.client.get(url).send().await?)
        }
    }

    /// 通过用户名解析用户ID
    ///
    /// 2026-08 起 StripChat 将 `/api/front/v2/models/username/{username}/cam` 端点
    /// 置于 Cloudflare 反机器人拦截（返回 HTTP 418），必须先通过
    /// `/api/front/users/user-ids/{username}` 解析出用户ID（响应为 `{"id":<user_id>}`），
    /// 再使用 `/api/front/v2/models/{user_id}/cam` 查询状态（响应结构一致）。
    ///
    /// 返回 `Ok(None)` 表示用户不存在（HTTP 404）。用户ID在用户名修改后保持稳定，
    /// 因此会缓存结果，避免每次轮询都重新解析。
    async fn resolve_user_id(&mut self, username: &str) -> Result<Option<i64>> {
        // 优先使用缓存
        if let Some(cached) = self.user_id_cache.get(username) {
            return Ok(Some(*cached));
        }

        let url = format!(
            "https://stripchat.com/api/front/users/user-ids/{}",
            username
        );
        debug!("[{}] 解析用户ID: {}", username, url);

        let response = self.interruptible_get(&url).await?;
        match response.status() {
            reqwest::StatusCode::NOT_FOUND => {
                debug!("[{}] 用户不存在 (HTTP 404)", username);
                Ok(None)
            }
            status if !status.is_success() => Err(anyhow!("解析用户ID失败: HTTP {}", status)),
            _ => {
                let json: serde_json::Value = response.json().await?;
                let user_id = json["id"]
                    .as_i64()
                    .or_else(|| json["id"].as_str().and_then(|s| s.parse().ok()))
                    .or_else(|| json["item"]["id"].as_i64())
                    .or_else(|| json["item"]["id"].as_str().and_then(|s| s.parse().ok()))
                    .ok_or_else(|| anyhow!("无法从响应中提取用户ID"))?;
                self.user_id_cache.insert(username.to_string(), user_id);
                debug!("[{}] 用户ID: {}", username, user_id);
                Ok(Some(user_id))
            }
        }
    }

    /// 检查错误是否可重试
    fn is_retryable_error(error: &anyhow::Error) -> bool {
        if let Some(reqwest_error) = error.downcast_ref::<reqwest::Error>() {
            // 网络错误通常可重试
            return reqwest_error.is_connect()
                || reqwest_error.is_timeout()
                || reqwest_error.is_request();
        }

        // 检查是否为暂时性HTTP错误
        let error_str = error.to_string().to_lowercase();
        error_str.contains("timeout")
            || error_str.contains("connection")
            || error_str.contains("temporarily")
            || error_str.contains("503")
            || error_str.contains("502")
            || error_str.contains("500")
    }

    /// 设置关闭信号接收器
    pub fn set_shutdown_receiver(&mut self, shutdown_rx: broadcast::Receiver<()>) {
        self.shutdown_rx = Some(shutdown_rx);
    }

    /// 设置外部回调（如 GUI 状态报告）
    pub fn set_callback(&mut self, callback: Arc<dyn RecorderCallback>) {
        self.callback = Some(callback);
    }

    /// 从共享配置动态读取检查间隔（支持即时生效）
    async fn get_check_interval(&self) -> u64 {
        self.app_config.lock().await.get_check_interval()
    }

    /// 报告状态变化到外部回调
    fn report_status(&self) {
        if let Some(ref cb) = self.callback {
            cb.on_status_change(&self.config.username, &self.status);
        }
    }

    /// 检查是否收到关闭信号
    /// 返回 true 表示应该停止，false 表示继续运行
    fn check_shutdown_signal(&mut self) -> bool {
        if let Some(ref mut shutdown_rx) = self.shutdown_rx {
            match shutdown_rx.try_recv() {
                Ok(_) => {
                    info!("收到关闭信号，停止 {} 的录制循环", self.config.username);
                    true
                }
                Err(broadcast::error::TryRecvError::Empty) => {
                    // 没有关闭信号，继续运行
                    false
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    info!(
                        "关闭信号通道已关闭，停止 {} 的录制循环",
                        self.config.username
                    );
                    true
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    info!("错过了关闭信号，停止 {} 的录制循环", self.config.username);
                    true
                }
            }
        } else {
            false
        }
    }

    /// 可中断的等待函数
    /// 返回 true 表示收到关闭信号应该停止，false 表示等待完成可以继续
    async fn interruptible_sleep(&mut self, duration: tokio::time::Duration) -> bool {
        if let Some(ref mut shutdown_rx) = self.shutdown_rx {
            let mut shutdown_rx = shutdown_rx.resubscribe();
            let result = tokio::select! {
                _ = tokio::time::sleep(duration) => {
                    // 等待完成，检查一次关闭信号
                    self.check_shutdown_signal()
                }
                _ = shutdown_rx.recv() => {
                    info!("等待期间收到关闭信号，停止 {} 的录制循环", self.config.username);
                    true
                }
            };
            result
        } else {
            tokio::time::sleep(duration).await;
            false
        }
    }

    /// 将cookies保存到配置中
    async fn save_cookies_to_config(&self) -> Result<()> {
        // 从client的cookie存储中获取cookies
        let cookies = self.extract_cookies_from_client().await?;

        if !cookies.is_empty() {
            // 更新AppConfig中的cookies
            {
                let mut app_config = self.app_config.lock().await;
                app_config.cookies = Some(cookies.clone());
            }

            // 如果有配置文件路径，只更新cookies字段到文件
            if let Some(config_path) = &self.config_file_path {
                if let Err(e) =
                    AppConfig::update_field(config_path, "cookies", serde_json::json!(cookies))
                {
                    debug!("[{}] 保存配置文件失败: {}", self.config.username, e);
                } else {
                    debug!(
                        "[{}] 配置文件已更新: {}",
                        self.config.username,
                        config_path.display()
                    );
                }
            }

            debug!("[{}] cookies已更新到配置", self.config.username);
        }

        Ok(())
    }

    /// 从HTTP客户端提取cookies
    async fn extract_cookies_from_client(&self) -> Result<String> {
        let stripchat_url = "https://stripchat.com"
            .parse::<Url>()
            .map_err(|e| anyhow!("解析URL失败: {}", e))?;

        // 使用CookieStore trait方法从cookie jar中获取cookies
        if let Some(cookie_header) = self.cookie_jar.cookies(&stripchat_url)
            && let Ok(cookie_str) = cookie_header.to_str()
        {
            debug!(
                "[{}] 从cookie jar提取到的cookies: {}",
                self.config.username, cookie_str
            );
            return Ok(cookie_str.to_string());
        }

        debug!("[{}] cookie jar中没有找到cookies", self.config.username);
        Ok(String::new())
    }

    /// 通过访问主页初始化 cookies
    async fn initialize_cookies(&self) -> Result<()> {
        let website_url = format!("https://stripchat.com/{}", self.config.username);
        debug!(
            "[{}] 通过访问以下地址初始化 cookies: {}",
            self.config.username, website_url
        );

        let response = self
            .client
            .get(&website_url)
            .header(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            )
            .header("Accept-Language", "en-US,en;q=0.5")
            .header("DNT", "1")
            .header("Connection", "keep-alive")
            .header("Upgrade-Insecure-Requests", "1")
            .send()
            .await?;

        if response.status().is_success() {
            // 只有在没有配置cookie时才获取并保存cookies到配置中
            match self.cookie_source {
                CookieSource::None => {
                    if let Err(e) = self.save_cookies_to_config().await {
                        debug!("[{}] 保存cookies到配置失败: {}", self.config.username, e);
                    } else {
                        debug!("[{}] 成功获取并保存cookies到配置", self.config.username);
                    }
                }
                _ => {
                    debug!("[{}] 使用现有cookies，无需获取新的", self.config.username);
                }
            }
        } else {
            warn!(
                "[{}] 访问主页失败: {}",
                self.config.username,
                response.status()
            );
        }

        Ok(())
    }

    /// 开始录制循环
    pub async fn start_recording(&mut self) -> Result<()> {
        debug!("开始为用户 {} 录制循环", self.config.username);

        let mut offline_time = 0u64;
        let long_offline_timeout = 600u64; // 10分钟
        let mut previous_status = StreamStatus::Unknown;
        let mut last_cookie_save = std::time::Instant::now();
        let cookie_save_interval = std::time::Duration::from_secs(1800); // 30分钟保存一次cookies

        loop {
            // 统一检查关闭信号
            if self.check_shutdown_signal() {
                return Ok(());
            }

            // 定期保存cookies到配置文件
            if last_cookie_save.elapsed() > cookie_save_interval {
                if let Err(e) = self.save_current_cookies_to_config().await {
                    debug!("[{}] 定期保存cookies失败: {}", self.config.username, e);
                } else {
                    debug!("[{}] 定期保存cookies成功", self.config.username);
                }
                last_cookie_save = std::time::Instant::now();
            }

            // 检查状态并处理状态变化日志
            let status = match self.check_status_with_logging(&mut previous_status).await {
                Ok(status) => status,
                Err(e) => {
                    error!("[{}] 检查状态失败: {}", self.config.username, e);
                    StreamStatus::Error
                }
            };

            self.status = status.clone();
            self.report_status();

            match self.status {
                StreamStatus::Public => {
                    offline_time = 0; // 重置离线计数器

                    // 为长时间录制会话启动 cookie 刷新任务
                    let client_clone = self.client.clone();
                    let username_clone = self.config.username.clone();
                    let shutdown_rx_clone = self
                        .shutdown_rx
                        .as_ref()
                        .map(|shutdown_rx| shutdown_rx.resubscribe());

                    tokio::spawn(async move {
                        let mut interval =
                            tokio::time::interval(tokio::time::Duration::from_secs(1800)); // 30分钟

                        if let Some(mut shutdown_rx) = shutdown_rx_clone {
                            loop {
                                tokio::select! {
                                    _ = interval.tick() => {
                                        if let Err(e) =
                                            Self::refresh_cookies_only(&client_clone, &username_clone).await
                                        {
                                            debug!("[{}] 刷新 cookie 失败: {}", username_clone, e);
                                        } else {
                                            debug!("[{}] cookie 刷新成功", username_clone);
                                        }
                                    }
                                    _ = shutdown_rx.recv() => {
                                        debug!("[{}] cookie 刷新任务收到关闭信号", username_clone);
                                        break;
                                    }
                                }
                            }
                        } else {
                            // 没有关闭信号接收器的情况下，使用原有逻辑
                            loop {
                                interval.tick().await;
                                if let Err(e) =
                                    Self::refresh_cookies_only(&client_clone, &username_clone).await
                                {
                                    debug!("[{}] 刷新 cookie 失败: {}", username_clone, e);
                                } else {
                                    debug!("[{}] cookie 刷新成功", username_clone);
                                }
                            }
                        }
                    });

                    if let Err(e) = self.record_stream().await {
                        error!("[{}] 录制失败: {}", self.config.username, e);
                        self.status = StreamStatus::Error;
                        if self
                            .interruptible_sleep(tokio::time::Duration::from_secs(20))
                            .await
                        {
                            return Ok(());
                        }
                    }
                }
                StreamStatus::Private => {
                    offline_time = 0; // 重置离线计数器

                    // 检查是否有modelToken，如果有且不为空则尝试录制
                    if let Some(ref last_info) = self.last_info {
                        if let Some(ref cam) = last_info.cam {
                            if cam.model_token.as_ref().is_some_and(|t| !t.is_empty()) {
                                info!(
                                    "[{}] 私人秀检测到modelToken，尝试录制",
                                    self.config.username
                                );
                                if let Err(e) = self.record_stream().await {
                                    error!("[{}] 私人秀录制失败: {}", self.config.username, e);
                                    self.status = StreamStatus::Error;
                                }
                                // 录制完成后等待一段时间再检查
                                let ci = self.get_check_interval().await;
                                if self
                                    .interruptible_sleep(tokio::time::Duration::from_secs(ci))
                                    .await
                                {
                                    return Ok(());
                                }
                                continue;
                            }
                        }
                    }

                    // 没有modelToken，按原逻辑等待
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(5))
                        .await
                    {
                        return Ok(());
                    }
                }
                StreamStatus::Offline => {
                    offline_time += self.get_check_interval().await;
                    if offline_time > long_offline_timeout {
                        self.status = StreamStatus::LongOffline;
                        // 只有当状态实际变化时才记录日志
                        if std::mem::discriminant(&StreamStatus::LongOffline)
                            != std::mem::discriminant(&previous_status)
                        {
                            info!("[{}] 直播已离线一段时间", self.config.username);
                            previous_status = StreamStatus::LongOffline;
                        }
                        if self
                            .interruptible_sleep(tokio::time::Duration::from_secs(300))
                            .await
                        {
                            return Ok(());
                        }
                    } else {
                        let ci = self.get_check_interval().await;
                        if self
                            .interruptible_sleep(tokio::time::Duration::from_secs(ci))
                            .await
                        {
                            return Ok(());
                        }
                    }
                }
                StreamStatus::LongOffline => {
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(300))
                        .await
                    {
                        return Ok(());
                    }
                }
                StreamStatus::Error => {
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(20))
                        .await
                    {
                        return Ok(());
                    }
                }
                StreamStatus::Unknown => {
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(30))
                        .await
                    {
                        return Ok(());
                    }
                }
                StreamStatus::NotExist => {
                    // 模特已删除，停止监控
                    info!("[{}] 模特账号已删除，停止监控", self.config.username);
                    return Ok(());
                }
                StreamStatus::Restricted => {
                    // 地理封锁，每5分钟检查一次
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(300))
                        .await
                    {
                        return Ok(());
                    }
                }
                StreamStatus::Blocked => {
                    // 模特已被封禁，每5分钟检查一次是否解封
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(300))
                        .await
                    {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// 检查直播状态并记录结果
    async fn check_status_with_logging(
        &mut self,
        previous_status: &mut StreamStatus,
    ) -> Result<StreamStatus> {
        let mut retry_count = 0;
        const MAX_RETRIES: u32 = 3;

        loop {
            match self.check_status_internal(previous_status).await {
                Ok(status) => return Ok(status),
                Err(e) if retry_count < MAX_RETRIES && Self::is_retryable_error(&e) => {
                    retry_count += 1;
                    warn!(
                        "[{}] 状态检查失败 (尝试 {}/{}): {}",
                        self.config.username, retry_count, MAX_RETRIES, e
                    );

                    // 指数退避: 2^retry_count 秒
                    let delay = std::time::Duration::from_secs(2u64.pow(retry_count));
                    if self.interruptible_sleep(delay).await {
                        return Err(anyhow!("收到关闭信号，中断状态检查重试"));
                    }
                }
                Err(e) => {
                    if retry_count > 0 {
                        error!(
                            "[{}] 状态检查最终失败 (尝试了 {} 次): {}",
                            self.config.username,
                            retry_count + 1,
                            e
                        );
                    }
                    return Err(e);
                }
            }
        }
    }

    /// 内部状态检查实现
    ///
    /// 2026-08 起 StripChat 改用基于用户ID的 cam 端点：
    /// 旧的 `/models/username/{username}/cam` 端点被 Cloudflare 拦截并返回 418，
    /// 需先通过用户名解析用户ID（带缓存），再查询 cam 状态。
    /// 响应结构与旧端点完全一致，下游解析逻辑无需改动。
    async fn check_status_internal(
        &mut self,
        previous_status: &mut StreamStatus,
    ) -> Result<StreamStatus> {
        let username = self.config.username.clone();
        // 每次检查生成随机 uniq 参数
        let uniq = Self::generate_uniq();

        // 解析用户ID（带缓存，避免每次轮询都重新解析）
        let mut user_id = match self.resolve_user_id(&username).await {
            Ok(Some(id)) => id,
            Ok(None) => {
                // 用户不存在
                let status = StreamStatus::Offline;
                info!("[{}] 状态: 离线 (用户不存在)", username);
                if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                    *previous_status = status.clone();
                }
                return Ok(status);
            }
            Err(e) => {
                warn!("[{}] 解析用户ID失败: {}", username, e);
                return Err(e);
            }
        };

        let mut url = format!(
            "https://stripchat.com/api/front/v2/models/{}/cam?uniq={}",
            user_id, uniq
        );
        debug!("[{}] 检查状态: {}", username, url);

        // 可中断的网络请求
        let mut response = self.interruptible_get(&url).await?;

        // 404: 模型不存在或已重命名 → 使ID缓存失效并重新解析一次
        //（用户ID在用户名修改后保持稳定，重试可应对刚改名的场景）
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            self.user_id_cache.remove(&username);
            if let Ok(Some(new_id)) = self.resolve_user_id(&username).await
                && new_id != user_id
            {
                user_id = new_id;
                url = format!(
                    "https://stripchat.com/api/front/v2/models/{}/cam?uniq={}",
                    user_id, uniq
                );
                debug!("[{}] 用户ID已更新，重新检查状态: {}", username, url);
                response = self.interruptible_get(&url).await?;
            }
            // 重新解析失败或 ID 未变化时，保持原始 404 响应，走下方 NOT_FOUND 分支
        }

        let api_response: ApiResponse = match response.status() {
            reqwest::StatusCode::NOT_FOUND => {
                let status = StreamStatus::Offline;
                info!("[{}] 状态: 离线 (用户不存在)", username);
                // 只在状态变化时更新 previous_status
                if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                    *previous_status = status.clone();
                }
                return Ok(status);
            }
            reqwest::StatusCode::IM_A_TEAPOT => {
                // Cloudflare 反机器人拦截（新端点一般不会出现，保留以便诊断）
                warn!("[{}] 状态检查被 Cloudflare 拦截 (HTTP 418)", username);
                let error_status = StreamStatus::Error;
                if std::mem::discriminant(&error_status) != std::mem::discriminant(previous_status)
                {
                    *previous_status = error_status.clone();
                }
                return Err(anyhow!("API 请求被 Cloudflare 拦截: HTTP 418"));
            }
            status if !status.is_success() => {
                // 检查是否为认证相关错误
                if status == reqwest::StatusCode::UNAUTHORIZED
                    || status == reqwest::StatusCode::FORBIDDEN
                {
                    warn!(
                        "[{}] 检测到认证错误 (HTTP {}), 尝试刷新cookies",
                        username, status
                    );

                    // 尝试刷新cookies
                    if let Err(e) = Self::refresh_cookies_only(&self.client, &username).await {
                        debug!("[{}] Cookie刷新失败: {}", username, e);
                    }

                    return Err(anyhow!("认证失败，已尝试刷新cookies: HTTP {}", status));
                }

                let error_status = StreamStatus::Error;
                error!("[{}] 状态: 错误 (HTTP {})", username, status);
                // 只在状态变化时更新 previous_status
                if std::mem::discriminant(&error_status) != std::mem::discriminant(previous_status)
                {
                    *previous_status = error_status.clone();
                }
                return Err(anyhow!("API 请求失败: {}", status));
            }
            _ => {
                let body = response.text().await?;
                // 直接用 serde_json 解析，避免 reqwest 丢失具体的字段错误信息
                serde_json::from_str::<ApiResponse>(&body)
                    .map_err(|e| anyhow!("解析状态响应失败: {}", e))?
            }
        };

        self.last_info = Some(api_response.clone());

        // 处理错误响应
        if let Some(error) = &api_response.error {
            let error_status = match error.as_str() {
                "Not Found" => StreamStatus::Offline,
                _ => StreamStatus::Error,
            };
            info!(
                "[{}] 状态: {} ({})",
                self.config.username,
                if matches!(error_status, StreamStatus::Offline) {
                    "离线"
                } else {
                    "错误"
                },
                error
            );
            if std::mem::discriminant(&error_status) != std::mem::discriminant(previous_status) {
                *previous_status = error_status.clone();
            }
            return Ok(error_status);
        }

        // 获取模型信息，优先使用新格式
        let model_info = api_response
            .user
            .as_ref()
            .map(|u| &u.user)
            .or(api_response.model.as_ref())
            .ok_or_else(|| anyhow!("API响应中缺少用户/模型信息"))?;

        // 检查是否已删除
        if model_info.is_deleted.unwrap_or(false) {
            let status = StreamStatus::NotExist;
            info!("[{}] 状态: 模特已删除", self.config.username);
            if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                *previous_status = status.clone();
            }
            return Ok(status);
        }

        // 检查是否已被封禁
        if model_info.is_blocked.unwrap_or(false) {
            let status = StreamStatus::Blocked;
            info!("[{}] 状态: 模特已被封禁", self.config.username);
            if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                *previous_status = status.clone();
            }
            return Ok(status);
        }

        // 检查是否地理封锁
        if api_response
            .user
            .as_ref()
            .and_then(|u| u.is_geo_banned)
            .unwrap_or(false)
        {
            let status = StreamStatus::Restricted;
            info!("[{}] 状态: 地理封锁", self.config.username);
            if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                *previous_status = status.clone();
            }
            return Ok(status);
        }

        let is_cam_available = api_response
            .cam
            .as_ref()
            .map(|c| c.is_cam_available)
            .unwrap_or(false);

        let status = match model_info.status.as_str() {
            "public" if is_cam_available => {
                let final_status = api_response
                    .cam
                    .as_ref()
                    .filter(|cam| cam.is_cam_available)
                    .map_or(StreamStatus::Offline, |_| StreamStatus::Public);

                // 每次都输出状态日志
                match final_status {
                    StreamStatus::Public => info!("[{}] 状态: 公开直播", self.config.username),
                    StreamStatus::Offline => info!("[{}] 状态: 离线", self.config.username),
                    _ => {}
                }
                // 只在状态变化时更新 previous_status
                if std::mem::discriminant(&final_status) != std::mem::discriminant(previous_status)
                {
                    *previous_status = final_status.clone();
                }
                final_status
            }
            "private" | "groupShow" | "p2p" | "virtualPrivate" | "p2pVoice" => {
                let status = StreamStatus::Private;
                info!("[{}] 状态: 私人秀", self.config.username);
                // 只在状态变化时更新 previous_status
                if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                    *previous_status = status.clone();
                }
                status
            }
            "off" | "idle" => {
                let status = StreamStatus::Offline;
                info!("[{}] 状态: 离线", self.config.username);
                // 只在状态变化时更新 previous_status
                if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                    *previous_status = status.clone();
                }
                status
            }
            unknown_status => {
                let status = StreamStatus::Unknown;
                warn!("[{}] 状态: 未知 ({})", self.config.username, unknown_status);
                // 只在状态变化时更新 previous_status
                if std::mem::discriminant(&status) != std::mem::discriminant(previous_status) {
                    *previous_status = status.clone();
                }
                status
            }
        };

        Ok(status)
    }

    /// 录制视频流
    async fn record_stream(&mut self) -> Result<()> {
        let video_url = self.get_video_url().await?;
        let output_path = self.generate_output_filename();

        info!("[{}] 录制到: {:?}", self.config.username, output_path);

        // 通知开始录制
        if let Some(ref cb) = self.callback {
            cb.on_recording_start(&self.config.username, &output_path.display().to_string());
        }

        let mut downloader = HlsDownloader::new(self.client.clone(), self.config.username.clone());

        // 如果可用，将关闭接收器传递给下载器
        if let Some(ref shutdown_rx) = self.shutdown_rx {
            downloader = downloader.with_shutdown_receiver(shutdown_rx.resubscribe());
        }
        if let Some(threshold) = self.config.segment {
            downloader = downloader.with_segment_threshold(threshold);
        }
        if let Some(ref cb) = self.callback {
            downloader = downloader.with_callback(cb.clone());
        }

        let username = self.config.username.clone();
        let mouflon_keys = self.mouflon_keys.clone();
        let processor = move |content: &str| {
            Self::m3u_decoder_with_dynamic_keys(content, &username, &mouflon_keys)
        };
        let result = downloader
            .download_hls_stream(&video_url, &output_path, Some(&processor))
            .await;

        // 通知录制结束
        if let Some(ref cb) = self.callback {
            cb.on_recording_stop(&self.config.username);
        }

        result
    }

    /// 获取视频URL
    async fn get_video_url(&mut self) -> Result<String> {
        let variants = self.get_playlist_variants().await?;
        if variants.is_empty() {
            return Err(anyhow!("没有可用的视频版本"));
        }

        // 根据分辨率偏好选择最佳版本
        let selected_variant = self.select_best_variant(&variants)?;
        info!(
            "[{}] 选择的分辨率: {}x{}",
            self.config.username, selected_variant.resolution.0, selected_variant.resolution.1
        );

        Ok(selected_variant.url)
    }

    /// 获取 HLS CDN 前缀（参考 cbstream 项目：从 API 动态获取）
    async fn get_hls_prefix(&self) -> Result<String> {
        let url = "https://stripchat.com/api/front/models?primaryTag=girls";
        debug!("[{}] 获取 HLS CDN 前缀: {}", self.config.username, url);

        let response = self.client.get(url).send().await?;
        if !response.status().is_success() {
            return Err(anyhow!("获取 HLS 前缀失败: {}", response.status()));
        }

        let json: serde_json::Value = response.json().await?;
        let ref_hls = json["models"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|m| m["hlsPlaylist"].as_str())
            .ok_or_else(|| anyhow!("无法从 API 响应中提取 hlsPlaylist"))?;

        // 提取前缀：取 URL 前 3 段（如 "https://edge-hls.doppiocdn.com"）
        let parts: Vec<&str> = ref_hls.split('/').collect();
        let hls_prefix = parts
            .get(..3)
            .ok_or_else(|| anyhow!("hlsPlaylist URL 格式异常: {}", ref_hls))?
            .join("/");

        debug!("[{}] HLS CDN 前缀: {}", self.config.username, hls_prefix);
        Ok(hls_prefix)
    }

    /// 获取播放列表版本（参考 cbstream 项目：使用 model_id 和动态 CDN 前缀）
    async fn get_playlist_variants(&mut self) -> Result<Vec<PlaylistVariant>> {
        let Some(ref last_info) = self.last_info else {
            return Err(anyhow!("没有可用的直播信息"));
        };

        let Some(ref cam) = last_info.cam else {
            return Err(anyhow!("没有可用的摄像头信息"));
        };

        let model_token = cam.model_token.clone();

        // 获取 model_id（参考 cbstream: json["user"]["user"]["id"]）
        let model_id = last_info
            .user
            .as_ref()
            .and_then(|u| u.user.id)
            .or_else(|| last_info.model.as_ref().and_then(|m| m.id))
            .ok_or_else(|| anyhow!("无法获取模特 ID"))?;

        // 动态获取 HLS CDN 前缀（参考 cbstream 项目）
        let hls_prefix = match self.get_hls_prefix().await {
            Ok(prefix) => prefix,
            Err(e) => {
                // 降级使用硬编码的 CDN 主机
                warn!(
                    "[{}] 获取 HLS 前缀失败，使用备用 CDN: {}",
                    self.config.username, e
                );
                use rand::prelude::IndexedRandom;
                let cdn_hosts = ["doppiocdn.org", "doppiocdn.com", "doppiocdn.net"];
                let selected_host = cdn_hosts
                    .choose(&mut rand::rng())
                    .unwrap_or(&"doppiocdn.com");
                format!("https://edge-hls.{}", selected_host)
            }
        };

        // 构建主播放列表 URL（参考 cbstream: {hls_prefix}/hls/{model_id}/master/{model_id}_auto.m3u8）
        let master_url = format!(
            "{}/hls/{}/master/{}_auto.m3u8",
            hls_prefix, model_id, model_id
        );

        // 如果有 modelToken 且不为空，添加到 URL 参数中
        let master_url = if let Some(ref token) = model_token {
            if !token.is_empty() {
                debug!("[{}] 使用modelToken添加认证参数到URL", self.config.username);
                format!("{}?aclAuth={}", master_url, token)
            } else {
                master_url
            }
        } else {
            master_url
        };

        debug!("[{}] 获取主播放列表: {}", self.config.username, master_url);

        // 可中断的网络请求
        let response = self.interruptible_get(&master_url).await?;

        if !response.status().is_success() {
            return Err(anyhow!("获取主播放列表失败: {}", response.status()));
        }

        let content = response.text().await?;

        // 提取用于解密的 MOUFLON 参数
        self.extract_mouflon_params(&content);

        self.parse_master_playlist(&content, &master_url)
    }

    /// 提取 MOUFLON 参数 (修改：提取所有 PSCH 行中的第一个有效映射)
    fn extract_mouflon_params(&mut self, content: &str) {
        let mut found_psch = None;
        let mut found_pkey = None;

        // 遍历所有行查找 MOUFLON 行
        // 优先使用我们有密钥映射的 pkey
        for line in content.lines() {
            if line.starts_with("#EXT-X-MOUFLON:PSCH:") {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 4 {
                    let psch = parts[2].to_string();
                    let pkey = parts[3].to_string();

                    // 如果我们有这个 pkey 的密钥映射，优先使用它
                    if self.mouflon_keys.contains_key(&pkey) {
                        debug!("[{}] 找到有密钥映射的 pkey: {}", self.config.username, pkey);
                        found_psch = Some(psch);
                        found_pkey = Some(pkey);
                        break; // 找到有映射的就停止
                    }

                    // 否则保存第一个找到的（作为备用）
                    if found_psch.is_none() {
                        found_psch = Some(psch);
                        found_pkey = Some(pkey);
                    }
                }
            }
        }

        // Assign the found values
        self.psch = found_psch;
        self.pkey = found_pkey.clone();

        if self.psch.is_some() && self.pkey.is_some() {
            let pkey = found_pkey.as_ref().unwrap();
            if self.mouflon_keys.contains_key(pkey) {
                debug!(
                    "[{}] 提取 MOUFLON 参数: pkey={} (有密钥映射)",
                    self.config.username, pkey
                );
            } else {
                debug!(
                    "[{}] 提取 MOUFLON 参数: pkey={} (无密钥映射，可能解密失败)",
                    self.config.username, pkey
                );
            }
        } else {
            debug!("[{}] 未在内容中找到 MOUFLON 参数", self.config.username);
        }
    }

    /// 从主播放列表内容中反向搜索最后一条 MOUFLON 行（备用策略）
    fn find_last_mouflon_in_content(
        content: &str,
        username: &str,
    ) -> (Option<String>, Option<String>) {
        if content.contains("EXT-X-MOUFLON") {
            for line in content.lines().rev() {
                if !line.contains("EXT-X-MOUFLON") {
                    continue;
                }
                let segments: Vec<&str> = line.split(':').collect();
                if segments.len() >= 4 {
                    debug!(
                        "[{}] 从主播放列表提取 MOUFLON (反向搜索): psch={}, pkey={}",
                        username, segments[2], segments[3]
                    );
                    return (Some(segments[2].to_string()), Some(segments[3].to_string()));
                }
            }
        }
        (None, None)
    }

    /// 解析主播放列表（参考 cbstream：从 MOUFLON 行提取 psch/pkey 并附加到变体 URL）
    fn parse_master_playlist(&self, content: &str, base_url: &str) -> Result<Vec<PlaylistVariant>> {
        // 优先使用 extract_mouflon_params 已找到的参数（尤其是已知密钥映射的）
        // 如果 self.psch/self.pkey 中有已知映射的 pkey，直接使用
        let (mouflon_psch, mouflon_pkey) =
            if let (Some(psch), Some(pkey)) = (&self.psch, &self.pkey) {
                if self.mouflon_keys.contains_key(pkey) {
                    debug!(
                        "[{}] 使用已提取的 MOUFLON 参数 (有密钥映射): psch={}, pkey={}",
                        self.config.username, psch, pkey
                    );
                    (Some(psch.clone()), Some(pkey.clone()))
                } else {
                    // 已存储的 pkey 无映射，回退到反向搜索最后一个 MOUFLON 行
                    debug!(
                        "[{}] 已提取的 pkey={} 无密钥映射，回退到主播放列表反向搜索",
                        self.config.username, pkey
                    );
                    Self::find_last_mouflon_in_content(content, &self.config.username)
                }
            } else {
                // extract_mouflon_params 未找到，反向搜索
                Self::find_last_mouflon_in_content(content, &self.config.username)
            };

        let playlist = m3u8_rs::parse_playlist_res(content.as_bytes())
            .map_err(|e| anyhow!("解析主播放列表失败: {:?}", e))?;

        let mut variants = Vec::new();

        if let m3u8_rs::Playlist::MasterPlaylist(master_playlist) = playlist {
            for stream in &master_playlist.variants {
                let resolution = if let Some(res) = &stream.resolution {
                    (res.width as u32, res.height as u32)
                } else {
                    (0, 0)
                };

                let mut url = if stream.uri.starts_with("http") {
                    stream.uri.clone()
                } else {
                    let base = url::Url::parse(base_url)?;
                    base.join(&stream.uri)?.to_string()
                };

                // 如果存在 MOUFLON 参数，附加到变体 URL（参考 cbstream）
                if let (Some(psch), Some(pkey)) = (&mouflon_psch, &mouflon_pkey) {
                    let separator = if url.contains('?') { "&" } else { "?" };
                    url = format!("{}{}&psch={}&pkey={}", url, separator, psch, pkey);
                }

                variants.push(PlaylistVariant { url, resolution });
            }
        }

        Ok(variants)
    }

    /// 选择最佳播放列表版本
    fn select_best_variant(&self, variants: &[PlaylistVariant]) -> Result<PlaylistVariant> {
        if variants.is_empty() {
            return Err(anyhow!("没有可用的版本"));
        }

        // 计算分辨率差异
        let target_height = self.config.resolution;
        let mut variants_with_diff: Vec<(PlaylistVariant, i32)> = variants
            .iter()
            .map(|variant| {
                let (width, height) = variant.resolution;
                // 对于竖屏视频使用较小的尺寸，对于横屏使用高度
                let resolution_diff = if width < height {
                    width as i32 - target_height as i32
                } else {
                    height as i32 - target_height as i32
                };
                (variant.clone(), resolution_diff)
            })
            .collect();

        // 按绝对差值排序（最接近的匹配在前）
        variants_with_diff.sort_by_key(|(_, diff)| diff.abs());

        // 根据偏好选择（为简化现在选择"最接近的"）
        let (selected_variant, diff) = &variants_with_diff[0];

        if selected_variant.resolution.1 != 0 {
            info!(
                "[{}] 选择 {}x{} 分辨率 (差异: {})",
                self.config.username,
                selected_variant.resolution.0,
                selected_variant.resolution.1,
                diff
            );
        }

        Ok(selected_variant.clone())
    }

    /// 生成输出文件名
    fn generate_output_filename(&self) -> PathBuf {
        let timestamp = ZonedDateTime::now()
            .strftime("%Y-%m-%d-%H-%M-%S")
            .to_string();
        let filename = format!("{}-{}.mp4", self.config.username, timestamp);

        let mut path = PathBuf::from(&self.config.output_dir);
        path.push(&self.config.username);

        // 如果不存在则创建目录
        if let Err(e) = std::fs::create_dir_all(&path) {
            error!("[{}] 创建输出目录失败: {}", self.config.username, e);
        }

        path.push(filename);
        path
    }

    // M3U8 解密函数 - 参考 cbstream 项目的正则表达式方法
    fn m3u_decoder_with_dynamic_keys(
        content: &str,
        username: &str,
        mouflon_keys: &HashMap<String, String>,
    ) -> String {
        debug!("[{}] M3U8 解码器开始处理", username);

        // 使用改进的提取函数，直接获取解密密钥
        let (_psch, _pkey, decryption_key) =
            Self::extract_mouflon_from_m3u_with_key(content, mouflon_keys);

        let decryption_key = match decryption_key {
            Some(key) => key,
            None => {
                debug!(
                    "[{}] 未发现MOUFLON参数或无法获取解密密钥，返回原始内容",
                    username
                );
                return content.to_string();
            }
        };

        // 参考 cbstream 使用正则提取加密字符串
        // 匹配模式: _ENCRYPTED_123.mp4 或 _ENCRYPTED_123_part1.mp4
        let re = regex::Regex::new(r"_([^_]+)_(\d+(?:_part\d+)?)\.mp4(?:[?#].*)?$").unwrap();

        let mut decoded = Vec::new();
        let lines: Vec<&str> = content.lines().collect();
        let mut i = 0;
        let mut last_decoded_uri: Option<String> = None;

        while i < lines.len() {
            let line = lines[i];

            // 跳过 MOUFLON PSCH 行（密钥标识行）
            if line.starts_with("#EXT-X-MOUFLON:PSCH:") {
                i += 1;
                continue;
            }

            // 处理 MOUFLON URI 行（参考 cbstream 的 URL 提取方式）
            if line.contains("#EXT-X-MOUFLON:URI:") || line.contains("#EXT-X-MOUFLON:FILE:") {
                // 参考 cbstream: mouflon.split(":").last() 获取 URL 部分
                if let Some(last_part) = line.split(':').last() {
                    let encoded_url = format!("https:{}", last_part);

                    // 使用正则提取加密字符串（参考 cbstream）
                    if let Some(captures) = re.captures(&encoded_url) {
                        if let Some(encrypted_match) = captures.get(1) {
                            let encrypted_str = encrypted_match.as_str();

                            match Self::decode_mouflon(encrypted_str, &decryption_key) {
                                Ok(decrypted) => {
                                    let result_url = encoded_url.replace(encrypted_str, &decrypted);
                                    last_decoded_uri = Some(result_url);
                                    debug!("[{}] 成功解码 MOUFLON URI (行 {})", username, i);
                                }
                                Err(e) => {
                                    debug!("[{}] MOUFLON URI 解密失败 (行 {}): {}", username, i, e);
                                    last_decoded_uri = None;
                                }
                            }
                        }
                    } else {
                        debug!(
                            "[{}] MOUFLON URI 正则匹配失败 (行 {}): {}",
                            username, i, encoded_url
                        );
                        last_decoded_uri = None;
                    }
                }

                i += 1;
                continue;
            }

            // 处理分片 URL 行：如果前一行是 MOUFLON，使用解密后的 URL 替换
            if !line.is_empty() && !line.starts_with('#') {
                if let Some(uri) = last_decoded_uri.take() {
                    decoded.push(uri);
                    i += 1;
                    continue;
                }
            }

            decoded.push(line.to_string());
            i += 1;
        }

        debug!("[{}] M3U8 解码器完成处理", username);
        decoded.join("\n")
    }

    /// 提取MOUFLON参数 - 改进版，支持多个MOUFLON头并返回解密密钥
    ///
    /// 重要说明：pkey 不是解密密钥，而是密钥的 ID！
    /// 需要通过 mouflon_keys 映射查找实际的解密密钥。
    /// 例如：pkey="Zeechoej4aleeshi" -> actual_key="ubahjae7goPoodi6"
    fn extract_mouflon_from_m3u_with_key(
        content: &str,
        mouflon_keys: &HashMap<String, String>,
    ) -> (Option<String>, Option<String>, Option<String>) {
        let needle = "#EXT-X-MOUFLON:PSCH:";
        let mut start = 0;

        // 遍历内容查找所有MOUFLON PSCH头
        while let Some(pos) = content[start..].find(needle) {
            let mouflon_start = start + pos;
            if let Some(line_end) = content[mouflon_start..].find('\n') {
                let line = &content[mouflon_start..mouflon_start + line_end];
                // 格式: #EXT-X-MOUFLON:PSCH:v1:Zeechoej4aleeshi
                // parts[0] = "#EXT-X-MOUFLON"
                // parts[1] = "PSCH"
                // parts[2] = "v1" (scheme)
                // parts[3] = "Zeechoej4aleeshi" (key ID, 不是实际密钥!)
                let parts: Vec<&str> = line.split(':').collect();

                if parts.len() >= 4 {
                    let psch = parts[2].to_string();
                    let pkey = parts[3].to_string();

                    // 从映射中查找实际的解密密钥
                    // pkey 是密钥 ID，需要查找对应的实际密钥
                    let decryption_key = mouflon_keys.get(&pkey).cloned().unwrap_or_else(|| {
                        // 如果映射中没有找到，记录警告并尝试使用 pkey 本身
                        // （这可能不会工作，但至少可以继续运行）
                        debug!(
                            "未在密钥映射中找到 pkey '{}' 的实际密钥，尝试使用 pkey 本身",
                            pkey
                        );
                        pkey.clone()
                    });

                    debug!(
                        "MOUFLON: psch={}, pkey={}, decryption_key={}",
                        psch, pkey, decryption_key
                    );

                    return (Some(psch), Some(pkey), Some(decryption_key));
                }
            }
            start = mouflon_start + needle.len();
        }

        (None, None, None)
    }

    /// 解码 MOUFLON 加密数据
    fn decode_mouflon(encrypted_b64: &str, key: &str) -> Result<String> {
        fn decode_inner(encrypted_b64: &str, key: &str, reverse_first: bool) -> Result<String> {
            let mut working: String = if reverse_first {
                encrypted_b64.chars().rev().collect()
            } else {
                encrypted_b64.to_string()
            };

            while working.len() % 4 != 0 {
                working.push('=');
            }

            let encrypted_data = general_purpose::STANDARD
                .decode(working.as_bytes())
                .map_err(|e| anyhow!("Base64 解码失败: {}", e))?;

            let mut hasher = Sha256::new();
            hasher.update(key.as_bytes());
            let hash_bytes = hasher.finalize();

            let decrypted_bytes: Vec<u8> = encrypted_data
                .iter()
                .zip(hash_bytes.iter().cycle())
                .map(|(&cipher_byte, &key_byte)| cipher_byte ^ key_byte)
                .collect();

            String::from_utf8(decrypted_bytes).map_err(|e| anyhow!("UTF-8 解码错误: {}", e))
        }

        debug!(
            "尝试解码 MOUFLON: 长度={}, 数据={}",
            encrypted_b64.len(),
            encrypted_b64
        );

        decode_inner(encrypted_b64, key, true).or_else(|err| {
            debug!("MOUFLON 反向解码失败，尝试旧版算法: {}", err);
            decode_inner(encrypted_b64, key, false)
        })
    }

    /// 刷新 cookies（仅访问网站刷新，不保存到配置）
    async fn refresh_cookies_only(client: &Client, username: &str) -> Result<()> {
        let website_url = format!("https://stripchat.com/{}", username);
        debug!(
            "[{}] 使用现有cookies访问以下地址刷新: {}",
            username, website_url
        );

        // 发送带有现有cookies的请求以刷新cookies
        // client会自动使用之前设置的cookie jar中的cookies
        let response = client
            .get(&website_url)
            .header(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            )
            .header("Accept-Language", "en-US,en;q=0.5")
            .header("DNT", "1")
            .header("Connection", "keep-alive")
            .header("Upgrade-Insecure-Requests", "1")
            .send()
            .await?;

        if response.status().is_success() {
            // 检查服务器是否返回了新的Set-Cookie头
            let set_cookie_headers: Vec<_> = response
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();

            if !set_cookie_headers.is_empty() {
                debug!(
                    "[{}] 服务器返回了 {} 个新的cookie设置",
                    username,
                    set_cookie_headers.len()
                );
                debug!("[{}] cookies已自动更新到cookie jar", username);
            } else {
                debug!(
                    "[{}] 服务器没有返回新的Set-Cookie头，现有cookies仍然有效",
                    username
                );
            }
        } else {
            warn!("[{}] cookie 刷新请求失败: {}", username, response.status());
        }

        Ok(())
    }

    /// 保存当前cookie jar中的cookies到配置文件
    async fn save_current_cookies_to_config(&self) -> Result<()> {
        // 只有在非命令行cookie时才保存到配置文件
        match self.cookie_source {
            CookieSource::CommandLine => {
                debug!(
                    "[{}] 来自命令行的cookies，不保存到配置文件",
                    self.config.username
                );
                return Ok(());
            }
            CookieSource::ConfigFile | CookieSource::None => {
                // 从cookie jar提取cookies
                if let Ok(cookies) = self.extract_cookies_from_client().await
                    && !cookies.is_empty()
                {
                    // 更新AppConfig中的cookies
                    {
                        let mut app_config = self.app_config.lock().await;
                        app_config.cookies = Some(cookies.clone());
                    }

                    // 如果有配置文件路径，只更新cookies字段到文件
                    if let Some(config_path) = &self.config_file_path {
                        if let Err(e) = AppConfig::update_field(
                            config_path,
                            "cookies",
                            serde_json::json!(cookies),
                        ) {
                            debug!("[{}] 保存配置文件失败: {}", self.config.username, e);
                        } else {
                            debug!(
                                "[{}] 配置文件已更新: {}",
                                self.config.username,
                                config_path.display()
                            );
                        }
                    }

                    debug!("[{}] cookies已保存到配置", self.config.username);
                }
            }
        }

        Ok(())
    }
}
