use jiff::ZonedDateTime;
use screc_core::recordings::{RecordingFile, RecordingKind};
use std::path::Path;

use crate::shared_state::ModelStatus;

/// 录制文件在 GUI 中的展示状态（core 扫描器只区分 Completed/Temp）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingDisplayState {
    /// 已完成的 MP4
    Completed,
    /// 正在录制的临时文件
    Recording,
    /// 后台正在修复/转封装的临时文件
    Finalizing,
    /// 录制中断或转换失败留下的残留临时文件
    Residue,
}


/// 结合当前录制状态与收尾集合，派生临时文件的展示状态
pub fn classify_recording(
    file: &RecordingFile,
    models: &[ModelStatus],
    is_finalizing: bool,
) -> RecordingDisplayState {
    if file.kind == RecordingKind::Completed {
        return RecordingDisplayState::Completed;
    }
    let is_live = models.iter().any(|m| {
        m.is_recording
            && m.file_path.as_ref().is_some_and(|fp| {
                Path::new(fp).with_extension("tmp.mp4") == file.path
            })
    });
    if is_live {
        RecordingDisplayState::Recording
    } else if is_finalizing {
        RecordingDisplayState::Finalizing
    } else {
        RecordingDisplayState::Residue
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let value = bytes as f64;
    let units = ["KB", "MB", "GB", "TB"];
    let mut scaled = value / KB;
    let mut unit = units[0];
    for next in &units[1..] {
        if scaled < KB {
            break;
        }
        scaled /= KB;
        unit = next;
    }
    format!("{:.1} {}", scaled, unit)
}

/// 播放/录制时长：`h:mm:ss`
pub fn format_playback_duration(secs: f64) -> String {
    let total = if secs.is_finite() {
        secs.max(0.0).round() as u64
    } else {
        0
    };
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;
    format!("{}:{:02}:{:02}", hours, mins, secs)
}

/// 录制中计时：`HH:MM:SS`
pub fn format_recording_timer(start: &ZonedDateTime) -> String {
    let elapsed = (ZonedDateTime::now().timestamp() - start.timestamp())
        .as_secs()
        .max(0);
    let hours = elapsed / 3600;
    let mins = (elapsed % 3600) / 60;
    let secs = elapsed % 60;
    format!("{:02}:{:02}:{:02}", hours, mins, secs)
}

fn local_zoned(unix_secs: i64) -> Option<ZonedDateTime> {
    let ts = jiff::Timestamp::from_second(unix_secs).ok()?;
    Some(ts.to_zoned_datetime(ZonedDateTime::now().time_zone().clone()))
}

/// 本地时间 `YYYY-MM-DD HH:MM`
pub fn format_unix_time(unix_secs: i64) -> String {
    local_zoned(unix_secs)
        .map(|zdt| zdt.strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".to_string())
}

pub fn is_today_unix(unix_secs: i64) -> bool {
    local_zoned(unix_secs).is_some_and(|zdt| zdt.date() == ZonedDateTime::now().date())
}

/// 用系统默认程序打开文件
pub fn open_path(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("文件不存在: {}", path.display()));
    }
    launch_open(path).map_err(|e| format!("打开文件失败: {}", e))
}

/// 在系统文件管理器中定位并选中文件
pub fn reveal_path(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("文件不存在: {}", path.display()));
    }
    launch_reveal(path).map_err(|e| format!("打开所在目录失败: {}", e))
}

/// 在系统文件管理器中打开目录
pub fn open_directory(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Err(format!("目录不存在: {}", dir.display()));
    }
    launch_directory(dir).map_err(|e| format!("打开目录失败: {}", e))
}

#[cfg(target_os = "windows")]
fn launch_open(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("cmd")
        .arg("/C")
        .arg("start")
        .arg("")
        .arg(path)
        .spawn()
        .map(|_| ())
}

#[cfg(target_os = "macos")]
fn launch_open(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("open")
        .arg(path)
        .spawn()
        .map(|_| ())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn launch_open(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("xdg-open")
        .arg(path)
        .spawn()
        .map(|_| ())
}

#[cfg(target_os = "windows")]
fn launch_reveal(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("explorer")
        .arg(format!("/select,{}", path.display()))
        .spawn()
        .map(|_| ())
}

#[cfg(target_os = "macos")]
fn launch_reveal(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("open")
        .arg("-R")
        .arg(path)
        .spawn()
        .map(|_| ())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn launch_reveal(path: &Path) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or(path);
    std::process::Command::new("xdg-open")
        .arg(parent)
        .spawn()
        .map(|_| ())
}

#[cfg(target_os = "windows")]
fn launch_directory(dir: &Path) -> std::io::Result<()> {
    std::process::Command::new("explorer").arg(dir).spawn().map(|_| ())
}

#[cfg(target_os = "macos")]
fn launch_directory(dir: &Path) -> std::io::Result<()> {
    std::process::Command::new("open")
        .arg(dir)
        .spawn()
        .map(|_| ())
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn launch_directory(dir: &Path) -> std::io::Result<()> {
    std::process::Command::new("xdg-open")
        .arg(dir)
        .spawn()
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_state::{ModelStatus, ModelStreamStatus};
    use screc_core::recordings::RecordingKind;
    use std::path::PathBuf;

    fn rec(path: &str, kind: RecordingKind) -> RecordingFile {
        let path = PathBuf::from(path);
        RecordingFile {
            file_name: path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            path,
            username: "luna".into(),
            kind,
            size_bytes: 10,
            modified_unix_secs: None,
            duration_secs: None,
        }
    }

    fn model(username: &str) -> ModelStatus {
        ModelStatus {
            username: username.into(),
            enabled: true,
            status: ModelStreamStatus::Public,
            is_recording: false,
            recording_start: None,
            last_check: None,
            file_path: None,
        }
    }

    fn filter_model(status: ModelStreamStatus) -> ModelStatus {
        ModelStatus {
            username: "m".into(),
            enabled: true,
            status,
            is_recording: false,
            recording_start: None,
            last_check: None,
            file_path: None,
        }
    }

    #[test]
    fn model_filter_online_includes_public_and_private() {
        use super::super::ModelFilter;
        assert!(ModelFilter::Online.matches(&filter_model(ModelStreamStatus::Public)));
        assert!(ModelFilter::Online.matches(&filter_model(ModelStreamStatus::Private)));
        assert!(!ModelFilter::Online.matches(&filter_model(ModelStreamStatus::Offline)));
        assert!(ModelFilter::Offline.matches(&filter_model(ModelStreamStatus::Offline)));
        assert!(ModelFilter::Abnormal.matches(&filter_model(ModelStreamStatus::Error)));
    }

    #[test]
    fn log_filter_is_threshold_based() {
        use super::super::LogFilter;
        use crate::shared_state::LogLevel;
        assert!(LogFilter::All.matches(&LogLevel::Debug));
        assert!(!LogFilter::Info.matches(&LogLevel::Debug));
        assert!(LogFilter::Info.matches(&LogLevel::Info));
        assert!(LogFilter::Warn.matches(&LogLevel::Warn));
        assert!(LogFilter::Warn.matches(&LogLevel::Error));
        assert!(!LogFilter::Warn.matches(&LogLevel::Info));
        assert!(!LogFilter::Error.matches(&LogLevel::Warn));
        assert!(LogFilter::Error.matches(&LogLevel::Error));
    }

    #[test]
    fn format_bytes_scales_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1024 * 1024 * 3 / 2), "1.5 MB");
        assert_eq!(
            format_bytes(1024 * 1024 * 1024 * 12 + 400 * 1024 * 1024),
            "12.4 GB"
        );
    }

    #[test]
    fn format_playback_duration_pads() {
        assert_eq!(format_playback_duration(0.0), "0:00:00");
        assert_eq!(format_playback_duration(65.4), "0:01:05");
        assert_eq!(format_playback_duration(3725.0), "1:02:05");
    }

    #[test]
    fn classify_recording_covers_all_states() {
        let done = rec("downloads/luna/luna-1.mp4", RecordingKind::Completed);
        assert_eq!(
            classify_recording(&done, &[], false),
            RecordingDisplayState::Completed
        );

        let tmp = rec("downloads/luna/luna-2.tmp.mp4", RecordingKind::Temp);
        let mut live = model("luna");
        live.is_recording = true;
        live.file_path = Some("downloads/luna/luna-2.mp4".into());
        assert_eq!(
            classify_recording(&tmp, &[live.clone()], false),
            RecordingDisplayState::Recording
        );
        assert_eq!(
            classify_recording(&tmp, &[], true),
            RecordingDisplayState::Finalizing
        );
        assert_eq!(
            classify_recording(&tmp, &[], false),
            RecordingDisplayState::Residue
        );
    }
}
