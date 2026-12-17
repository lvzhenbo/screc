use crate::config::SegmentThreshold;
use crate::mp4;
use crate::stripchat::RecorderCallback;
use anyhow::{Result, anyhow};
use jiff::ZonedDateTime;
use log::{debug, error, info, warn};
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs::File;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::broadcast;
use url::Url;

/// 每 N 个分片后执行一次 flush（减少磁盘同步开销）
const FLUSH_INTERVAL: usize = 10;
/// 空播放列表连续出现多少次后认为直播结束
const MAX_EMPTY_PLAYLISTS: u32 = 10;
/// 单个分片最大失败次数（跨多轮播放列表），超过后放弃该分片
const MAX_SEGMENT_FAILURES: u32 = 5;
/// 单个分片单次下载超时（秒）
const SEGMENT_DOWNLOAD_TIMEOUT_SECS: u64 = 30;
/// 有效分片的最小字节数（低于此值视为无效数据）
const MIN_SEGMENT_SIZE: usize = 128;
/// 连续 PendingRetry 轮次上限，防止 CDN 全面故障时无限自旋
const MAX_CONSECUTIVE_PENDING_RETRIES: u32 = 20;

/// 每轮播放列表处理的结果分类
/// 用于主循环正确区分"真没新分片"和"有新分片但暂时下载失败"
#[derive(Debug, PartialEq)]
enum RoundOutcome {
    /// 至少有一个分片成功下载并写入磁盘
    DownloadedContent,
    /// 播放列表中确实没有新分片（全部 URI 已知）
    NoNewSegments,
    /// 播放列表中有新分片但全部下载失败（将在下轮重试，不计入空轮计数）
    PendingRetry,
}

/// 分片类型，决定下载后使用哪种结构校验
#[derive(Debug, Clone, Copy)]
enum SegmentKind {
    /// 初始化分片（ftyp + moov），可携带 EXT-X-MAP 的字节范围 (长度, 偏移)
    Init { byte_range: Option<(u64, u64)> },
    /// 媒体分片（moof + mdat）
    Media,
}

pub struct HlsDownloader {
    client: Client,                                // HTTP客户端
    downloaded_segments: HashSet<String>,          // 已成功写入的分片集合
    failed_segment_attempts: HashMap<String, u32>, // 失败分片的跨轮重试计数
    init_segment_downloaded: bool,                 // 是否已下载初始化分片
    shutdown_rx: Option<broadcast::Receiver<()>>,  // 关闭信号接收器
    username: String,                              // 用户名
    total_processed_segments: usize,               // 已处理的分片总数
    segments_since_flush: usize,                   // 自上次 flush 以来的分片数
    last_fragment_sequence: Option<u32>,           // 上一个分片的 mfhd 序列号（用于发现直播重启）
    has_init_header: bool,                         // 文件开头是否已有可解析的初始化数据
    warned_missing_init: bool,                     // 是否已提示过缺少初始化分片
    rebaser: mp4::TimestampRebaser,                // 跨分片修正时间戳（直播重启后时间归零）
    segment_threshold: Option<SegmentThreshold>,   // 分段阈值（None = 不分段）
    callback: Option<Arc<dyn RecorderCallback>>,   // 外部回调（分段切换时通知）
    cached_init_segment: Option<Vec<u8>>,          // 缓存的初始化分片（新分段开头需要补写）
    current_segment_duration: f64,                 // 当前分段已写入的媒体时长（秒）
    current_segment_bytes: u64,                    // 当前分段已写入的字节数
    current_is_mpegts: bool,                       // 当前流是否为自包含的 MPEG-TS
    split_warned_unsupported: bool,                // 是否已提示过当前流无法分段
    used_output_paths: HashSet<PathBuf>,           // 已占用的分段输出路径（避免重名）
    pending_finalizes: Vec<tokio::task::JoinHandle<()>>, // 后台分段收尾任务
}

impl HlsDownloader {
    /// 创建新的 HLS 下载器
    pub fn new(client: Client, username: String) -> Self {
        Self {
            client,
            downloaded_segments: HashSet::new(),
            failed_segment_attempts: HashMap::new(),
            init_segment_downloaded: false,
            shutdown_rx: None,
            username,
            total_processed_segments: 0,
            segments_since_flush: 0,
            last_fragment_sequence: None,
            has_init_header: false,
            warned_missing_init: false,
            rebaser: mp4::TimestampRebaser::default(),
            segment_threshold: None,
            callback: None,
            cached_init_segment: None,
            current_segment_duration: 0.0,
            current_segment_bytes: 0,
            current_is_mpegts: false,
            split_warned_unsupported: false,
            used_output_paths: HashSet::new(),
            pending_finalizes: Vec::new(),
        }
    }

    /// 设置分段阈值
    pub fn with_segment_threshold(mut self, threshold: SegmentThreshold) -> Self {
        self.segment_threshold = Some(threshold);
        self
    }

    /// 设置外部回调（分段切换时通知）
    pub fn with_callback(mut self, callback: Arc<dyn RecorderCallback>) -> Self {
        self.callback = Some(callback);
        self
    }

    /// 当前分段是否已达到阈值
    fn segment_limit_reached(&self) -> bool {
        match self.segment_threshold {
            Some(SegmentThreshold::Duration(limit)) => {
                self.current_segment_duration >= limit.as_secs_f64()
            }
            Some(SegmentThreshold::Size(limit)) => self.current_segment_bytes >= limit,
            None => false,
        }
    }

    /// 当前流能否切分：fMP4 需要缓存的初始化分片，MPEG-TS 分片自包含
    fn can_split_segment(&self) -> bool {
        self.cached_init_segment.is_some() || self.current_is_mpegts
    }

    /// 生成下一分段的输出文件名（同目录按时间戳命名，重名时追加序号）
    fn next_segment_output_path(&mut self, original: &Path) -> PathBuf {
        let dir = original.parent().map(Path::to_path_buf).unwrap_or_default();
        let mut attempt = 0u32;
        loop {
            let timestamp = ZonedDateTime::now()
                .strftime("%Y-%m-%d-%H-%M-%S")
                .to_string();
            let filename = if attempt == 0 {
                format!("{}-{}.mp4", self.username, timestamp)
            } else {
                format!("{}-{}-{}.mp4", self.username, timestamp, attempt)
            };
            let candidate = dir.join(filename);
            if !self.used_output_paths.contains(&candidate) && !candidate.exists() {
                self.used_output_paths.insert(candidate.clone());
                return candidate;
            }
            attempt += 1;
        }
    }

    /// 把播放列表中的相对 URI 转换为绝对 URL
    fn resolve_url(base_url: &Url, uri: &str) -> String {
        if uri.starts_with("http") {
            uri.to_string()
        } else {
            base_url
                .join(uri)
                .map(|url| url.to_string())
                .unwrap_or_else(|_| uri.to_string())
        }
    }

    /// 添加关闭信号接收器
    pub fn with_shutdown_receiver(mut self, shutdown_rx: broadcast::Receiver<()>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    /// 检查是否收到关闭信号
    /// 返回 true 表示应该停止，false 表示继续运行
    fn check_shutdown_signal(&mut self) -> bool {
        if let Some(ref mut shutdown_rx) = self.shutdown_rx {
            match shutdown_rx.try_recv() {
                Ok(_) => {
                    info!("[{}] 下载器收到关闭信号，停止下载", self.username);
                    true
                }
                Err(broadcast::error::TryRecvError::Empty) => {
                    // 没有关闭信号，继续运行
                    false
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    info!("[{}] 下载器关闭信号通道已关闭，停止下载", self.username);
                    true
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    info!("[{}] 下载器错过了关闭信号，停止下载", self.username);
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
            tokio::select! {
                _ = tokio::time::sleep(duration) => {
                    // 等待完成，检查一次关闭信号
                    self.check_shutdown_signal()
                }
                _ = shutdown_rx.recv() => {
                    info!("[{}] 下载器等待期间收到关闭信号，停止下载", self.username);
                    true
                }
            }
        } else {
            tokio::time::sleep(duration).await;
            false
        }
    }

    /// 下载 HLS 流（统一循环，消除代码重复）
    pub async fn download_hls_stream<F>(
        &mut self,
        playlist_url: &str,
        output_path: &Path,
        m3u_processor: Option<&F>,
    ) -> Result<()>
    where
        F: Fn(&str) -> String,
    {
        debug!("[{}] 开始 HLS 下载到: {:?}", self.username, output_path);

        // 为原始 MP4 分片创建临时文件（fMP4），使用 BufWriter 减少系统调用
        let mut current_output_path = output_path.to_path_buf();
        self.used_output_paths.insert(current_output_path.clone());
        let mut temp_path = current_output_path.with_extension("tmp.mp4");
        let file = File::create(&temp_path).await?;
        let mut output_file = BufWriter::with_capacity(256 * 1024, file); // 256KB 缓冲
        let mut has_downloaded_content = false;
        let mut consecutive_empty_playlists = 0u32;
        let mut consecutive_pending_retries = 0u32; // PendingRetry 连续计数器

        // 计算动态等待时间的辅助函数
        let calc_wait_time = |target_duration: u64| -> u64 {
            if target_duration <= 2 {
                1
            } else if target_duration <= 6 {
                target_duration / 2
            } else {
                3
            }
        };

        // 统一循环：通过 Option<&mut broadcast::Receiver> 处理有无 shutdown 的情况
        let mut shutdown_rx = self.shutdown_rx.as_mut().map(|rx| rx.resubscribe());

        let download_result = 'main: loop {
            // 根据是否有 shutdown_rx 选择不同的等待方式
            let round_result = if let Some(ref mut rx) = shutdown_rx {
                tokio::select! {
                    r = self.download_playlist_segments(playlist_url, &mut output_file, m3u_processor) => r,
                    _ = rx.recv() => {
                        info!("[{}] 收到关闭信号，停止下载新分片", self.username);
                        break 'main Ok(());
                    }
                }
            } else {
                self.download_playlist_segments(playlist_url, &mut output_file, m3u_processor)
                    .await
            };

            match round_result {
                Ok((RoundOutcome::DownloadedContent, _)) => {
                    // 成功获取内容：重置所有计数器，立即继续下一轮
                    has_downloaded_content = true;
                    consecutive_empty_playlists = 0;
                    consecutive_pending_retries = 0;
                    if self.segment_limit_reached() {
                        if !self.can_split_segment() {
                            if !self.split_warned_unsupported {
                                self.split_warned_unsupported = true;
                                warn!(
                                    "[{}] 当前流缺少初始化分片，无法分段，将继续录制为单个文件",
                                    self.username
                                );
                            }
                        } else {
                            let next_output = self.next_segment_output_path(output_path);
                            let next_temp = next_output.with_extension("tmp.mp4");
                            match File::create(&next_temp).await {
                                Ok(new_file) => {
                                    if let Err(e) = output_file.flush().await {
                                        error!(
                                            "[{}] 刷新分段文件缓冲区失败: {}",
                                            self.username, e
                                        );
                                    }
                                    let finished_temp = std::mem::replace(&mut temp_path, next_temp);
                                    let finished_output = std::mem::replace(
                                        &mut current_output_path,
                                        next_output.clone(),
                                    );
                                    let username = self.username.clone();
                                    let has_init = self.has_init_header;
                                    let callback = self.callback.clone();
                                    self.pending_finalizes.push(tokio::spawn(
                                        Self::finalize_segment(
                                            username,
                                            finished_temp,
                                            finished_output,
                                            has_init,
                                            callback,
                                        ),
                                    ));

                                    // 旧 writer 在此被 drop 并关闭文件
                                    output_file = BufWriter::with_capacity(256 * 1024, new_file);
                                    if let Some(ref init) = self.cached_init_segment {
                                        if let Err(e) = output_file.write_all(init).await {
                                            error!(
                                                "[{}] 写入初始化分片到新分段失败: {}",
                                                self.username, e
                                            );
                                            // 走统一的收尾路径，确保已启动的分段收尾任务都被等待
                                            break 'main Err(anyhow!(
                                                "写入初始化分片到新分段失败: {}",
                                                e
                                            ));
                                        }
                                        self.rebaser.reset_with_zero_base(Some(init));
                                        self.current_segment_bytes = init.len() as u64;
                                    } else {
                                        self.rebaser.reset_with_zero_base(None);
                                        self.current_segment_bytes = 0;
                                    }
                                    self.current_segment_duration = 0.0;
                                    info!(
                                        "[{}] 分段达到阈值，开始录制到新文件: {:?}",
                                        self.username, next_output
                                    );
                                    if let Some(ref cb) = self.callback {
                                        cb.on_segment_change(
                                            &self.username,
                                            &next_output.display().to_string(),
                                        );
                                    }
                                }
                                Err(e) => {
                                    error!(
                                        "[{}] 创建新分段文件失败，将继续写入当前文件: {}",
                                        self.username, e
                                    );
                                }
                            }
                        }
                    }
                    continue;
                }
                Ok((RoundOutcome::NoNewSegments, target_duration)) => {
                    // 真没有新分片：计入空轮计数，重置 PendingRetry 计数
                    consecutive_pending_retries = 0;
                    consecutive_empty_playlists += 1;
                    debug!(
                        "[{}] 播放列表中没有新分片 ({}/{})",
                        self.username, consecutive_empty_playlists, MAX_EMPTY_PLAYLISTS
                    );
                    if consecutive_empty_playlists >= MAX_EMPTY_PLAYLISTS {
                        info!(
                            "[{}] 连续 {} 次未发现新分片，直播可能已结束",
                            self.username, MAX_EMPTY_PLAYLISTS
                        );
                        break 'main Ok(());
                    }
                    let wait_time = calc_wait_time(target_duration);
                    debug!("[{}] 等待 {} 秒后重新检查", self.username, wait_time);
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(wait_time))
                        .await
                    {
                        break 'main Ok(());
                    }
                }
                Ok((RoundOutcome::PendingRetry, _)) => {
                    // 有分片但全部失败：不计入空轮计数，快速重试
                    // 但连续 PendingRetry 过多说明 CDN 可能全面故障
                    consecutive_pending_retries += 1;
                    if consecutive_pending_retries >= MAX_CONSECUTIVE_PENDING_RETRIES {
                        warn!(
                            "[{}] 连续 {} 轮分片下载失败，CDN 可能不可用，停止下载",
                            self.username, MAX_CONSECUTIVE_PENDING_RETRIES
                        );
                        break 'main Ok(());
                    }
                    debug!(
                        "[{}] 分片下载暂时失败 (连续第 {} 轮)，1秒后重试",
                        self.username, consecutive_pending_retries
                    );
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(1))
                        .await
                    {
                        break 'main Ok(());
                    }
                }
                Err(e) => {
                    // 播放列表获取失败（网络错误、HTTP 错误）：计入空轮计数
                    error!("[{}] 下载轮次出错: {}", self.username, e);
                    consecutive_empty_playlists += 1;
                    if consecutive_empty_playlists >= MAX_EMPTY_PLAYLISTS {
                        break 'main Err(e);
                    }
                    if self
                        .interruptible_sleep(tokio::time::Duration::from_secs(3))
                        .await
                    {
                        break 'main Ok(());
                    }
                }
            }
        };

        // 确保缓冲数据写入磁盘
        if let Err(e) = output_file.flush().await {
            error!("[{}] 刷新文件缓冲区失败: {}", self.username, e);
        }
        drop(output_file);

        // 只有在实际下载了内容时才进行转换
        if has_downloaded_content {
            Self::finalize_segment(
                self.username.clone(),
                temp_path.clone(),
                current_output_path.clone(),
                self.has_init_header,
                self.callback.clone(),
            )
            .await;
        } else {
            debug!("[{}] 没有下载任何内容，跳过视频转换", self.username);
            // 清理空临时文件
            if let Err(e) = tokio::fs::remove_file(&temp_path).await {
                debug!("[{}] 清理空临时文件失败: {}", self.username, e);
            }
        }

        // 等待后台分段收尾任务全部完成
        for handle in self.pending_finalizes.drain(..) {
            if let Err(e) = handle.await {
                error!("[{}] 分段收尾任务执行失败: {}", self.username, e);
            }
        }

        download_result
    }

    /// 收尾一个临时文件：修复结构、校验数据，再用 FFmpeg 转封装为最终 MP4
    async fn finalize_segment(
        username: String,
        temp_path: PathBuf,
        output_path: PathBuf,
        has_init_header: bool,
        callback: Option<Arc<dyn RecorderCallback>>,
    ) {
        let temp_path_str = temp_path.display().to_string();
        if let Some(ref cb) = callback {
            cb.on_segment_finalize_start(&username, &temp_path_str);
        }

        let original_len = std::fs::metadata(&temp_path).map(|m| m.len()).unwrap_or(0);
        // 转换前先修复结构损坏：写入过程被中断或混入损坏分片都会让 box 错位
        // 录制文件可能很大，放到阻塞线程池里扫描，避免卡住其他下载任务
        let repair_path = temp_path.clone();
        let repair_result =
            match tokio::task::spawn_blocking(move || mp4::repair_file(&repair_path)).await {
                Ok(result) => result,
                Err(e) => Err(anyhow!("修复临时文件的任务执行失败: {}", e)),
            };
        match repair_result {
            Ok(Some(report)) => {
                if report.dropped_bytes > 0 {
                    warn!(
                        "[{}] 临时文件结构损坏，已修复：丢弃 {} 字节（{} -> {} 字节）{}",
                        username,
                        report.dropped_bytes,
                        report.original_len,
                        report.final_len,
                        if report.resynced {
                            "，已跳过损坏区域并保留后续数据"
                        } else {
                            ""
                        }
                    );
                }
                if report.empty_samples_removed > 0 {
                    warn!(
                        "[{}] 已移除 {} 个长度为 0 的采样（否则播放器会拒绝整个文件）",
                        username, report.empty_samples_removed
                    );
                }
            }
            Ok(None) => debug!("[{}] 临时文件结构完整，无需修复", username),
            Err(e) => warn!("[{}] 修复临时文件失败: {}", username, e),
        }

        let usable_len = std::fs::metadata(&temp_path).map(|m| m.len()).unwrap_or(0);
        if usable_len < MIN_SEGMENT_SIZE as u64 {
            if original_len < MIN_SEGMENT_SIZE as u64 {
                error!(
                    "[{}] 没有可用的视频数据 ({} 字节)，跳过转换",
                    username, usable_len
                );
                if let Err(e) = tokio::fs::remove_file(&temp_path).await {
                    debug!("[{}] 清理无效临时文件失败: {}", username, e);
                }
            } else {
                // 本来有数据却变成不可用：保留原始文件，避免误删仅剩的内容
                error!(
                    "[{}] 修复后数据异常 ({} -> {} 字节)，跳过转换；原始数据已保留在: {:?}",
                    username, original_len, usable_len, temp_path
                );
            }
        } else if !has_init_header {
            // 没有 moov 时 FFmpeg 必然无法解析，保留原始数据供人工恢复
            error!(
                "[{}] 录制数据缺少初始化分片（moov），跳过转换；原始数据已保留在: {:?}",
                username, temp_path
            );
        } else {
            debug!("[{}] 正在将录制内容转换为 MP4 格式...", username);
            match Self::convert_ts_to_mp4(&username, &temp_path, &output_path).await {
                Ok(()) => {
                    info!("[{}] 视频转换成功完成", username);
                    // 转换成功，清理临时文件
                    if let Err(e) = tokio::fs::remove_file(&temp_path).await {
                        error!("[{}] 清理临时文件失败: {}", username, e);
                    }
                }
                Err(e) => {
                    error!("[{}] 视频转换失败: {}", username, e);
                    // 保留临时文件以便手动恢复
                    warn!(
                        "[{}] 原始数据已保留在: {:?}，可手动用 ffmpeg 修复",
                        username, temp_path
                    );
                }
            }
        }

        if let Some(ref cb) = callback {
            cb.on_segment_finalize_end(&username, &temp_path_str);
        }
    }

    /// 下载播放列表分片（单线程顺序下载）
    async fn download_playlist_segments<F>(
        &mut self,
        playlist_url: &str,
        output_file: &mut BufWriter<File>,
        m3u_processor: Option<&F>,
    ) -> Result<(RoundOutcome, u64)>
    where
        F: Fn(&str) -> String,
    {
        debug!("[{}] 获取播放列表: {}", self.username, playlist_url);

        let response = self
            .client
            .get(playlist_url)
            .header("Accept", "*/*")
            .header("Accept-Language", "en-US,en;q=0.5")
            .header("DNT", "1")
            .header("Connection", "keep-alive")
            .header("Sec-Fetch-Dest", "empty")
            .header("Sec-Fetch-Mode", "cors")
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(anyhow!("获取播放列表失败: {}", response.status()));
        }

        let mut content = response.text().await?;

        // 如果提供了 M3U8 处理器，则应用（用于解密）
        if let Some(processor) = m3u_processor {
            debug!(
                "[{}] 原始 M3U8 内容 (前 500 字符): {}",
                self.username,
                &content.chars().take(500).collect::<String>()
            );
            content = processor(&content);
            debug!(
                "[{}] 处理后的 M3U8 内容 (前 500 字符): {}",
                self.username,
                &content.chars().take(500).collect::<String>()
            );
        }

        let mut target_duration = 6u64;
        let mut init_failed = false; // 初始化分片是否下载失败
        let mut init_just_downloaded = false; // 本轮是否刚下载了初始化分片

        // 从 M3U8 内容提取分片目标持续时间
        for line in content.lines() {
            if let Some(duration_str) = line.strip_prefix("#EXT-X-TARGETDURATION:")
                && let Ok(duration) = duration_str.parse::<u64>()
            {
                target_duration = duration;
                debug!(
                    "[{}] 检测到分片目标持续时间: {} 秒",
                    self.username, target_duration
                );
                break;
            }
        }

        let playlist = m3u8_rs::parse_playlist_res(content.as_bytes())
            .map_err(|e| anyhow!("解析 M3U8 失败: {:?}", e))?;

        match playlist {
            m3u8_rs::Playlist::MediaPlaylist(media_playlist) => {
                let base_url = Url::parse(playlist_url)?;

                // 检查 #EXT-X-MAP 初始化分片（必须在媒体分片之前）
                if !self.init_segment_downloaded
                    && let Some(map) = media_playlist
                        .segments
                        .iter()
                        .find_map(|segment| segment.map.as_ref())
                {
                    let init_url = Self::resolve_url(&base_url, &map.uri);
                    let byte_range = map
                        .byte_range
                        .as_ref()
                        .map(|range| (range.length, range.offset.unwrap_or(0)));
                    debug!("[{}] 下载初始化分片: {}", self.username, init_url);

                    match self
                        .download_with_retry(&init_url, SegmentKind::Init { byte_range })
                        .await
                    {
                        Ok(data) => {
                            self.rebaser.register_init(&data);
                            output_file.write_all(&data).await?;
                            self.current_segment_bytes += data.len() as u64;
                            debug!(
                                "[{}] 初始化分片下载成功 ({} 字节)",
                                self.username,
                                data.len()
                            );
                            self.cached_init_segment = Some(data);
                            self.init_segment_downloaded = true;
                            self.has_init_header = true;
                            init_just_downloaded = true;
                        }
                        Err(e) => {
                            error!("[{}] 初始化分片下载失败: {}", self.username, e);
                            init_failed = true;
                        }
                    }
                }

                // 收集新分片信息：(segment_url, segment_uri, duration_secs)
                let new_segments: Vec<(String, String, f32)> = media_playlist
                    .segments
                    .iter()
                    .filter(|seg| !self.downloaded_segments.contains(&seg.uri))
                    .map(|seg| {
                        (
                            Self::resolve_url(&base_url, &seg.uri),
                            seg.uri.clone(),
                            seg.duration,
                        )
                    })
                    .collect();

                if new_segments.is_empty() {
                    debug!("[{}] 播放列表中没有新分片", self.username);
                    let outcome = if init_failed {
                        RoundOutcome::PendingRetry
                    } else if init_just_downloaded {
                        // 刚下载了 init 分片但还没有媒体分片，算作有内容
                        RoundOutcome::DownloadedContent
                    } else {
                        RoundOutcome::NoNewSegments
                    };
                    return Ok((outcome, target_duration));
                }

                // 如果初始化分片失败，跳过媒体分片处理（fMP4 需要 init 在前）
                if init_failed {
                    warn!(
                        "[{}] 初始化分片未就绪，暂缓处理 {} 个媒体分片",
                        self.username,
                        new_segments.len()
                    );
                    return Ok((RoundOutcome::PendingRetry, target_duration));
                }

                let new_count = new_segments.len();
                debug!(
                    "[{}] 发现 {} 个新分片，顺序下载中…",
                    self.username, new_count
                );

                // 顺序下载所有分片（单线程，保证写入顺序）
                let mut any_succeeded = false;
                let mut any_failed_pending = false;
                let total_visible = self.total_processed_segments + new_count;

                for (seg_url, seg_uri, seg_duration) in &new_segments {
                    let result = self.download_with_retry(seg_url, SegmentKind::Media).await;

                    match &result {
                        Ok(data) if data.is_empty() => {
                            // 404/403：分片已过期，永久跳过
                            debug!("[{}] 分片 {} 不可用，永久跳过", self.username, seg_uri);
                            self.downloaded_segments.insert(seg_uri.clone());
                            self.failed_segment_attempts.remove(seg_uri);
                        }
                        Ok(data) => {
                            // 有效数据：写入磁盘（try_download_segment_data 已校验结构完整）
                            self.check_segment(data);
                            info!(
                                "[{}] 正在处理分片 {}/{} ({} 字节)",
                                self.username,
                                self.total_processed_segments + 1,
                                total_visible,
                                data.len()
                            );
                            output_file.write_all(data).await?;
                            self.total_processed_segments += 1;
                            self.current_segment_duration += f64::from(*seg_duration);
                            self.current_segment_bytes += data.len() as u64;
                            self.segments_since_flush += 1;
                            if self.segments_since_flush >= FLUSH_INTERVAL {
                                output_file.flush().await?;
                                self.segments_since_flush = 0;
                            }
                            self.downloaded_segments.insert(seg_uri.clone());
                            self.failed_segment_attempts.remove(seg_uri);
                            any_succeeded = true;
                        }
                        Err(e) => {
                            let attempts = self
                                .failed_segment_attempts
                                .entry(seg_uri.clone())
                                .and_modify(|c| *c += 1)
                                .or_insert(1);

                            if *attempts >= MAX_SEGMENT_FAILURES {
                                // 超过最大重试次数：永久放弃，该位置将产生空隙
                                error!(
                                    "[{}] 分片 {} 已失败 {} 次，放弃重试（该位置将产生空隙）: {}",
                                    self.username, seg_uri, attempts, e
                                );
                                self.downloaded_segments.insert(seg_uri.clone());
                                self.failed_segment_attempts.remove(seg_uri);
                            } else {
                                // 仍可重试：本轮停止，下轮重试
                                warn!(
                                    "[{}] 分片 {} 下载失败 (第 {} 次)，本轮停止: {}",
                                    self.username, seg_uri, attempts, e
                                );
                                any_failed_pending = true;
                                break;
                            }
                        }
                    }
                }

                let outcome = if any_succeeded {
                    RoundOutcome::DownloadedContent
                } else if any_failed_pending {
                    RoundOutcome::PendingRetry
                } else {
                    RoundOutcome::NoNewSegments
                };

                debug!(
                    "[{}] 本轮结果: {:?} ({} 个分片)",
                    self.username, outcome, new_count
                );
                return Ok((outcome, target_duration));
            }
            m3u8_rs::Playlist::MasterPlaylist(_) => {
                return Err(anyhow!("此上下文不支持主播放列表"));
            }
        }
    }

    /// 检查分片的初始化信息与 mfhd 序列号（只扫描一次 box 结构）
    fn check_segment(&mut self, data: &[u8]) {
        // MPEG-TS 分片自带完整数据，既不需要初始化分片也没有 mfhd
        if mp4::looks_like_mpegts(data) {
            self.has_init_header = true;
            self.current_is_mpegts = true;
            return;
        }

        let Ok(scan) = mp4::scan_segment(data) else {
            return;
        };

        // 自包含的首个分片（内含 moov）不需要额外的初始化分片
        if !self.has_init_header {
            if scan.has_moov {
                self.has_init_header = true;
            } else if !self.warned_missing_init {
                self.warned_missing_init = true;
                error!(
                    "[{}] 缺少初始化分片（未找到 EXT-X-MAP 且分片内无 moov），录制文件可能无法播放",
                    self.username
                );
            }
        }

        let Some(sequence) = scan.first_sequence else {
            return;
        };
        if let Some(previous) = self.last_fragment_sequence
            && sequence <= previous
        {
            warn!(
                "[{}] 分片序列号未递增 ({} <= {})，直播可能已重启",
                self.username, sequence, previous
            );
        }
        self.last_fragment_sequence = Some(sequence);
    }

    /// 带重试和超时的单个分片下载
    async fn download_with_retry(
        &mut self,
        segment_url: &str,
        kind: SegmentKind,
    ) -> Result<Vec<u8>> {
        const MAX_RETRIES: u32 = 3;
        let mut last_error = None;

        for attempt in 0..MAX_RETRIES {
            // 每次尝试都有独立超时
            let download_future = self.try_download_segment_data(segment_url, kind);

            match tokio::time::timeout(
                tokio::time::Duration::from_secs(SEGMENT_DOWNLOAD_TIMEOUT_SECS),
                download_future,
            )
            .await
            {
                Ok(Ok(data)) => return Ok(data),
                Ok(Err(e)) => {
                    last_error = Some(e);
                }
                Err(_elapsed) => {
                    last_error = Some(anyhow!(
                        "分片下载超时 ({}秒)",
                        SEGMENT_DOWNLOAD_TIMEOUT_SECS
                    ));
                }
            }

            if attempt + 1 < MAX_RETRIES {
                let delay_ms = 500 * (attempt + 1) as u64;
                debug!(
                    "[{}] 分片下载失败 (尝试 {}/{}): {}，{}ms 后重试...",
                    self.username,
                    attempt + 1,
                    MAX_RETRIES,
                    last_error.as_ref().unwrap(),
                    delay_ms
                );
                tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
            }
        }

        Err(last_error.unwrap())
    }

    /// 下载单个分片的原始数据，并校验其结构完整性
    async fn try_download_segment_data(
        &mut self,
        segment_url: &str,
        kind: SegmentKind,
    ) -> Result<Vec<u8>> {
        let response = self
            .client
            .get(segment_url)
            .header("Accept", "*/*")
            .header("Accept-Language", "en-US,en;q=0.5")
            .header("DNT", "1")
            .header("Connection", "keep-alive")
            .header("Sec-Fetch-Dest", "empty")
            .header("Sec-Fetch-Mode", "cors")
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await?;

        // 处理特定的 HTTP 状态码
        match response.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::IM_A_TEAPOT => {
                // 418 = CDN 分片尚未就绪，应触发重试（而非永久跳过）
                debug!(
                    "[{}] 分片 {} 返回 418 (teapot)，CDN 分片尚未就绪，将重试",
                    self.username, segment_url
                );
                return Err(anyhow!("分片尚未就绪 (418)，将重试"));
            }
            reqwest::StatusCode::NOT_FOUND => {
                debug!(
                    "[{}] 分片 {} 未找到 (404)，跳过",
                    self.username, segment_url
                );
                return Ok(Vec::new());
            }
            reqwest::StatusCode::FORBIDDEN => {
                debug!(
                    "[{}] 分片 {} 被禁止访问 (403)，跳过",
                    self.username, segment_url
                );
                return Ok(Vec::new());
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                return Err(anyhow!("请求过于频繁 (429)，将重试"));
            }
            status => {
                return Err(anyhow!(
                    "下载分片失败: {} {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("未知")
                ));
            }
        }

        // 验证 Content-Type 是否为视频/二进制数据（CDN 可能返回 HTML 错误页）
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if content_type.to_lowercase().contains("text/html") {
            warn!(
                "[{}] 分片 {} 返回 HTML 而非视频数据，将重试",
                self.username, segment_url
            );
            return Err(anyhow!("分片返回了 HTML 而非视频数据"));
        }

        // 记录 Content-Length 用于校验
        let expected_len = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());

        let bytes = response.bytes().await?;
        let actual_len = bytes.len();

        // 校验下载数据完整性
        if actual_len < MIN_SEGMENT_SIZE {
            if actual_len == 0 {
                warn!(
                    "[{}] 分片 {} 下载为空 (0 字节)，将重试",
                    self.username, segment_url
                );
                return Err(anyhow!("分片下载数据为空"));
            }
            warn!(
                "[{}] 分片 {} 数据过小 ({} 字节 < {})，将重试",
                self.username, segment_url, actual_len, MIN_SEGMENT_SIZE
            );
            return Err(anyhow!("分片数据过小: {} 字节", actual_len));
        }

        if let Some(expected) = expected_len {
            if actual_len != expected {
                warn!(
                    "[{}] 分片 {} 数据不完整 (期望 {} 字节，实际 {} 字节)，将重试",
                    self.username, segment_url, expected, actual_len
                );
                return Err(anyhow!(
                    "分片数据不完整: 期望 {} 字节，实际 {} 字节",
                    expected,
                    actual_len
                ));
            }
        }

        // EXT-X-MAP 可能只引用文件中的一段字节范围
        let raw = match kind {
            SegmentKind::Init {
                byte_range: Some((length, offset)),
            } => {
                // usize 溢出或越界时 get 直接返回 None，统一按“范围非法”处理
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let end = start.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
                bytes.get(start..end).ok_or_else(|| {
                    anyhow!(
                        "初始化分片字节范围 {}+{} 超出数据长度 {}",
                        offset,
                        length,
                        actual_len
                    )
                })?
            }
            _ => bytes.as_ref(),
        };
        let mut data = raw.to_vec();

        // CDN 偶尔会在 trun 里给出长度为 0 的采样，FFmpeg 遇到会直接拒绝整个文件，
        // 空采样不占用媒体数据，删掉条目即可
        if matches!(kind, SegmentKind::Media) && !mp4::looks_like_mpegts(&data) {
            let removed = mp4::drop_empty_samples(&mut data);
            if removed > 0 {
                warn!(
                    "[{}] 分片 {} 含 {} 个长度为 0 的采样，已移除",
                    self.username, segment_url, removed
                );
            }
        }

        // 结构校验：字节数正确也可能混入错误页面、未解密数据或截断的 box
        let validation = match kind {
            SegmentKind::Init { .. } => mp4::validate_init_segment(&data),
            SegmentKind::Media => mp4::validate_media_segment(&data),
        };
        if let Err(e) = validation {
            let hint = match kind {
                SegmentKind::Media if !mp4::looks_like_mpegts(&data) => {
                    "（数据可能未解密、是错误页面或已被截断）"
                }
                _ => "",
            };
            warn!(
                "[{}] 分片 {} 结构校验失败，将重试{}: {}",
                self.username, segment_url, hint, e
            );
            return Err(anyhow!("分片结构校验失败: {}", e));
        }

        debug!(
            "[{}] 分片下载成功: {} ({} 字节)",
            self.username,
            segment_url,
            data.len()
        );

        // 直播重启后分片时间戳会归零，直接拼接会让 FFmpeg 把后面的帧压到同一时刻
        if matches!(kind, SegmentKind::Media)
            && !mp4::looks_like_mpegts(&data)
            && let Some(report) = self.rebaser.rebase(&mut data)
        {
            if report.rebased_tracks > 0 {
                info!(
                    "[{}] 检测到分片时间戳回退（直播可能已重启），已为 {} 个轨道重定基准，偏移 {} 个时间刻度",
                    self.username, report.rebased_tracks, report.offset_ticks
                );
            }
            if report.overflowed_tracks > 0 {
                warn!(
                    "[{}] 录制时长超出 32 位 tfdt 上限，后续分片无法继续重定基准时间戳，建议分段录制",
                    self.username
                );
            }
        }

        Ok(data)
    }

    /// 使用 FFmpeg 将 fMP4 转换为 MP4（异步，不阻塞 tokio 工作线程）
    ///
    /// 先按常规参数转封装；失败后用宽松参数（忽略损坏数据）再试一次，
    /// 尽量抢救出可播放的内容。
    async fn convert_ts_to_mp4(username: &str, input_path: &Path, output_path: &Path) -> Result<()> {
        info!("[{}] 使用 FFmpeg 将 fMP4 转换为 MP4...", username);

        if let Err(e) = Self::run_ffmpeg_remux(input_path, output_path, false).await {
            warn!("[{}] FFmpeg 常规转换失败，改用宽松模式重试: {}", username, e);
            Self::run_ffmpeg_remux(input_path, output_path, true)
                .await
                .map_err(|e| anyhow!("FFmpeg 转换失败: {}", e))?;
        }

        info!("[{}] 录制已保存到: {:?}", username, output_path);
        Ok(())
    }

    /// 执行一次 FFmpeg 转封装
    async fn run_ffmpeg_remux(
        input_path: &Path,
        output_path: &Path,
        tolerant: bool,
    ) -> Result<()> {
        use std::process::Command;

        let mut std_cmd = Command::new("ffmpeg");
        std_cmd
            .arg("-hide_banner")
            .arg("-nostdin")
            .arg("-loglevel")
            .arg("error")
            .arg("-y");
        if tolerant {
            // 忽略解码/容器错误，尽量把还能识别的内容写出来
            std_cmd
                .arg("-err_detect")
                .arg("ignore_err")
                .arg("-fflags")
                .arg("+genpts+igndts+discardcorrupt");
        } else {
            std_cmd.arg("-fflags").arg("+genpts+igndts");
        }
        std_cmd.arg("-i").arg(input_path).arg("-c").arg("copy");
        if tolerant {
            // 输出侧选项，必须写在输入文件之后，否则 FFmpeg 会报选项位置错误
            std_cmd.arg("-max_muxing_queue_size").arg("4096");
        }
        std_cmd.arg("-movflags").arg("+faststart").arg(output_path);

        // Windows GUI 模式下隐藏 ffmpeg 控制台窗口，并使其脱离父进程生命周期
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | DETACHED_PROCESS
            std_cmd.creation_flags(0x08000000 | 0x00000008);
        }

        let mut cmd = tokio::process::Command::from(std_cmd);

        let output = cmd.output().await.map_err(|e| {
            anyhow!(
                "运行 FFmpeg 失败: {}。请确保 FFmpeg 已安装并在 PATH 中。",
                e
            )
        })?;

        if !output.status.success() {
            return Err(anyhow!("{}", summarize_ffmpeg_stderr(&output.stderr)));
        }

        Ok(())
    }
}

/// 把 FFmpeg 的 stderr 压缩成单行摘要，避免日志只剩第一行（版本信息）
fn summarize_ffmpeg_stderr(stderr: &[u8]) -> String {
    const MAX_LINES: usize = 12;
    const MAX_CHARS: usize = 2000;

    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return "FFmpeg 未输出任何错误信息".to_string();
    }

    let start = lines.len().saturating_sub(MAX_LINES);
    lines[start..].join(" | ").chars().take(MAX_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn downloader(threshold: Option<SegmentThreshold>) -> HlsDownloader {
        let mut d = HlsDownloader::new(Client::new(), "tester".to_string());
        if let Some(t) = threshold {
            d = d.with_segment_threshold(t);
        }
        d
    }

    #[test]
    fn limit_not_reached_without_threshold_or_below_limit() {
        let mut d = downloader(None);
        d.current_segment_duration = 10_000.0;
        d.current_segment_bytes = u64::MAX;
        assert!(!d.segment_limit_reached());

        let mut d = downloader(Some(SegmentThreshold::Duration(Duration::from_secs(60))));
        d.current_segment_duration = 59.9;
        assert!(!d.segment_limit_reached());
        d.current_segment_duration = 60.0;
        assert!(d.segment_limit_reached());

        let mut d = downloader(Some(SegmentThreshold::Size(1000)));
        d.current_segment_bytes = 999;
        assert!(!d.segment_limit_reached());
        d.current_segment_bytes = 1000;
        assert!(d.segment_limit_reached());
    }

    #[test]
    fn split_supported_only_with_cached_init_or_mpegts() {
        let mut d = downloader(Some(SegmentThreshold::Size(1000)));
        assert!(!d.can_split_segment());
        d.cached_init_segment = Some(vec![0u8; 8]);
        assert!(d.can_split_segment());

        let mut d = downloader(Some(SegmentThreshold::Size(1000)));
        d.current_is_mpegts = true;
        assert!(d.can_split_segment());
    }

    #[test]
    fn next_segment_output_path_is_unique() {
        let dir = std::env::temp_dir().join(format!("screc-seg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("tester-2026-01-01-00-00-00.mp4");
        let mut d = downloader(Some(SegmentThreshold::Size(1000)));
        d.used_output_paths.insert(original.clone());

        let a = d.next_segment_output_path(&original);
        let b = d.next_segment_output_path(&original);
        assert_eq!(a.parent(), Some(dir.as_path()));
        assert_ne!(a, original);
        assert_ne!(a, b);
        assert!(a.file_name().unwrap().to_string_lossy().starts_with("tester-"));
        assert_eq!(a.extension().and_then(|e| e.to_str()), Some("mp4"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct FinalizeEvents(Arc<std::sync::Mutex<Vec<String>>>);

    impl RecorderCallback for FinalizeEvents {
        fn on_status_change(&self, _: &str, _: &crate::stripchat::StreamStatus) {}
        fn on_recording_start(&self, _: &str, _: &str) {}
        fn on_recording_stop(&self, _: &str) {}
        fn on_segment_finalize_start(&self, _: &str, temp_path: &str) {
            self.0.lock().unwrap().push(format!("start:{temp_path}"));
        }
        fn on_segment_finalize_end(&self, _: &str, temp_path: &str) {
            self.0.lock().unwrap().push(format!("end:{temp_path}"));
        }
    }

    #[tokio::test]
    async fn finalize_segment_notifies_start_and_end() {
        let dir = std::env::temp_dir().join(format!("screc-finalize-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let temp = dir.join("tester-2026-01-01-00-00-00.tmp.mp4");
        // 小于 MIN_SEGMENT_SIZE：不会调用 ffmpeg，删除临时文件后返回
        std::fs::write(&temp, vec![0u8; 16]).unwrap();
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        HlsDownloader::finalize_segment(
            "tester".into(),
            temp.clone(),
            dir.join("tester-2026-01-01-00-00-00.mp4"),
            false,
            Some(Arc::new(FinalizeEvents(events.clone()))),
        )
        .await;
        let temp_str = temp.display().to_string();
        assert_eq!(
            *events.lock().unwrap(),
            vec![format!("start:{temp_str}"), format!("end:{temp_str}")]
        );
        assert!(!temp.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
