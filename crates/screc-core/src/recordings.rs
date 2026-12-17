use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// mvhd 盒子的最大合理载荷大小（正常只有几十字节），异常文件直接拒绝
const MAX_MVHD_SIZE: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingKind {
    /// 已完成转封装的 MP4
    Completed,
    /// 临时文件（.tmp.mp4）：正在录制/转换，或录制中断留下的残留
    Temp,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordingFile {
    pub path: PathBuf,
    pub file_name: String,
    pub username: String,
    pub kind: RecordingKind,
    pub size_bytes: u64,
    pub modified_unix_secs: Option<i64>,
    pub duration_secs: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RecordingsScan {
    pub files: Vec<RecordingFile>,
    pub completed_count: usize,
    pub completed_bytes: u64,
    pub temp_count: usize,
    pub temp_bytes: u64,
    pub error: Option<String>,
}

impl RecordingsScan {
    pub fn total_bytes(&self) -> u64 {
        self.completed_bytes + self.temp_bytes
    }
}

/// 扫描输出目录下的录制文件：`<output_dir>/<username>/*.mp4`
pub fn scan_recordings(output_dir: &Path) -> RecordingsScan {
    let mut scan = RecordingsScan::default();

    let dirs = match std::fs::read_dir(output_dir) {
        Ok(entries) => entries,
        Err(e) => {
            scan.error = Some(format!("{}: {}", output_dir.display(), e));
            return scan;
        }
    };

    // 排序用毫秒精度（modified_unix_secs 只有秒级精度，可能分不出先后）
    let mut sortable: Vec<(Option<i64>, RecordingFile)> = Vec::new();

    for dir_entry in dirs.flatten() {
        let Ok(file_type) = dir_entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let username = dir_entry.file_name().to_string_lossy().to_string();
        let Ok(entries) = std::fs::read_dir(dir_entry.path()) else {
            continue;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let is_mp4 = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("mp4"));
            if !is_mp4 {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }

            let file_name = entry.file_name().to_string_lossy().to_string();
            let kind = if file_name.to_ascii_lowercase().ends_with(".tmp.mp4") {
                RecordingKind::Temp
            } else {
                RecordingKind::Completed
            };
            let size_bytes = metadata.len();
            let modified = metadata.modified().ok();
            let modified_unix_secs = modified
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok());
            let modified_millis = modified
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_millis()).ok());
            let duration_secs = read_mp4_duration(&path);

            match kind {
                RecordingKind::Completed => {
                    scan.completed_count += 1;
                    scan.completed_bytes += size_bytes;
                }
                RecordingKind::Temp => {
                    scan.temp_count += 1;
                    scan.temp_bytes += size_bytes;
                }
            }

            sortable.push((
                modified_millis,
                RecordingFile {
                    path,
                    file_name,
                    username: username.clone(),
                    kind,
                    size_bytes,
                    modified_unix_secs,
                    duration_secs,
                },
            ));
        }
    }

    sortable.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.file_name.cmp(&b.1.file_name)));
    scan.files = sortable.into_iter().map(|(_, file)| file).collect();

    scan
}

/// 读取 MP4 的媒体时长（秒）：顶层找 `moov`，再在 `moov` 内流式跳过子 box 找 `mvhd`
/// 只读取 `mvhd` 载荷本身，不把整个 `moov`（可能包含数千条 stbl 表项）读进内存
pub fn read_mp4_duration(path: &Path) -> Option<f64> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let mut offset = 0u64;

    while offset < file_len {
        let header = read_box_header(&mut file, offset, file_len)?;
        let end = offset.checked_add(header.size)?;
        if header.size < header.header_len || end > file_len || end <= offset {
            return None;
        }
        if &header.kind == b"moov" {
            return read_moov_mvhd(&mut file, offset + header.header_len, end);
        }
        offset = end;
    }

    None
}

/// 在 `moov` 子 box 中查找 `mvhd`；畸形 box 返回 None 而不是 panic/死循环
fn read_moov_mvhd(file: &mut File, start: u64, moov_end: u64) -> Option<f64> {
    let mut pos = start;
    while pos + 8 <= moov_end {
        let header = read_box_header(file, pos, moov_end)?;
        let end = pos.checked_add(header.size)?;
        if header.size < header.header_len || end > moov_end || end <= pos {
            return None;
        }
        if &header.kind == b"mvhd" {
            let payload_len = header.size - header.header_len;
            if payload_len > MAX_MVHD_SIZE {
                return None;
            }
            let mut payload = vec![0u8; usize::try_from(payload_len).ok()?];
            file.seek(SeekFrom::Start(pos + header.header_len)).ok()?;
            file.read_exact(&mut payload).ok()?;
            return parse_mvhd(&payload);
        }
        pos = end;
    }
    None
}

struct BoxHeader {
    size: u64,
    header_len: u64,
    kind: [u8; 4],
}

/// 读取 `[offset, limit)` 范围内的 box 头；`size == 0` 表示延伸到 `limit`
fn read_box_header(file: &mut File, offset: u64, limit: u64) -> Option<BoxHeader> {
    if offset.checked_add(8)? > limit {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut head = [0u8; 8];
    file.read_exact(&mut head).ok()?;
    let size32 = u32::from_be_bytes(head[0..4].try_into().ok()?);
    let kind = head[4..8].try_into().ok()?;

    match size32 {
        0 => Some(BoxHeader {
            size: limit.checked_sub(offset)?,
            header_len: 8,
            kind,
        }),
        1 => {
            if offset.checked_add(16)? > limit {
                return None;
            }
            let mut ext = [0u8; 8];
            file.read_exact(&mut ext).ok()?;
            Some(BoxHeader {
                size: u64::from_be_bytes(ext),
                header_len: 16,
                kind,
            })
        }
        n if n < 8 => None,
        n => Some(BoxHeader {
            size: u64::from(n),
            header_len: 8,
            kind,
        }),
    }
}

fn parse_mvhd(payload: &[u8]) -> Option<f64> {
    let version = *payload.first()?;
    let (timescale, duration) = match version {
        0 => {
            if payload.len() < 20 {
                return None;
            }
            (
                u32::from_be_bytes(payload[12..16].try_into().ok()?),
                u64::from(u32::from_be_bytes(payload[16..20].try_into().ok()?)),
            )
        }
        1 => {
            if payload.len() < 32 {
                return None;
            }
            (
                u32::from_be_bytes(payload[20..24].try_into().ok()?),
                u64::from_be_bytes(payload[24..32].try_into().ok()?),
            )
        }
        _ => return None,
    };
    if timescale == 0 || duration == 0 {
        return None;
    }
    Some(duration as f64 / timescale as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    fn mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
        let mut body = vec![0u8; 100];
        body[12..16].copy_from_slice(&timescale.to_be_bytes());
        body[16..20].copy_from_slice(&duration.to_be_bytes());
        mp4_box(b"mvhd", &body)
    }

    fn mvhd_v1(timescale: u32, duration: u64) -> Vec<u8> {
        let mut body = vec![0u8; 112];
        body[0] = 1;
        body[20..24].copy_from_slice(&timescale.to_be_bytes());
        body[24..32].copy_from_slice(&duration.to_be_bytes());
        mp4_box(b"mvhd", &body)
    }

    fn mp4_file(mvhd: Vec<u8>, mdat_len: usize) -> Vec<u8> {
        let mut out = mp4_box(b"ftyp", b"isomiso6");
        out.extend(mp4_box(b"moov", &mvhd));
        out.extend(mp4_box(b"mdat", &vec![0u8; mdat_len]));
        out
    }

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "screc-recordings-{}-{}-{}",
            std::process::id(),
            nanos,
            name
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_mp4_duration_reads_v0_and_v1() {
        let dir = temp_dir("dur");
        let p0 = dir.join("v0.mp4");
        fs::write(&p0, mp4_file(mvhd_v0(1000, 61_500), 32)).unwrap();
        assert_eq!(read_mp4_duration(&p0), Some(61.5));

        let p1 = dir.join("v1.mp4");
        fs::write(&p1, mp4_file(mvhd_v1(90_000, 90_000 * 3725), 32)).unwrap();
        assert_eq!(read_mp4_duration(&p1), Some(3725.0));

        let p2 = dir.join("zero-duration.mp4");
        fs::write(&p2, mp4_file(mvhd_v0(1000, 0), 32)).unwrap();
        assert_eq!(read_mp4_duration(&p2), None);

        let p3 = dir.join("zero-timescale.mp4");
        fs::write(&p3, mp4_file(mvhd_v0(0, 1000), 32)).unwrap();
        assert_eq!(read_mp4_duration(&p3), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_mp4_duration_returns_none_for_bad_files() {
        let dir = temp_dir("bad");
        let text = dir.join("text.mp4");
        fs::write(&text, b"not an mp4 file at all").unwrap();
        assert_eq!(read_mp4_duration(&text), None);

        let full = mp4_file(mvhd_v0(1000, 5000), 32);
        let truncated = dir.join("truncated.mp4");
        fs::write(&truncated, &full[..60]).unwrap();
        assert_eq!(read_mp4_duration(&truncated), None);

        let no_moov = dir.join("no-moov.mp4");
        fs::write(&no_moov, mp4_box(b"mdat", &[0u8; 64])).unwrap();
        assert_eq!(read_mp4_duration(&no_moov), None);

        assert_eq!(read_mp4_duration(&dir.join("missing.mp4")), None);
        let _ = fs::remove_dir_all(&dir);
    }

    fn large_box(kind: &[u8; 4], large_size: u64, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(&large_size.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn read_mp4_duration_rejects_malformed_largesize_subboxes() {
        let dir = temp_dir("largesize");

        // 64 位 largesize 小于头部长度：不能 panic，直接返回 None
        let too_small = dir.join("too-small.mp4");
        let mut out = mp4_box(b"ftyp", b"isomiso6");
        out.extend(mp4_box(
            b"moov",
            &large_box(b"mvhd", 8, &[0u8; 16]),
        ));
        fs::write(&too_small, &out).unwrap();
        assert_eq!(read_mp4_duration(&too_small), None);

        // 非 mvhd 的 largesize 为 0（延伸到 moov 末尾）：必须正常结束而不是死循环
        let zero_size = dir.join("zero-size.mp4");
        let mut out = mp4_box(b"ftyp", b"isomiso6");
        out.extend(mp4_box(b"moov", &large_box(b"free", 0, &[])));
        fs::write(&zero_size, &out).unwrap();
        assert_eq!(read_mp4_duration(&zero_size), None);

        // 正常的 64 位 largesize 子 box 应被跳过，继续找到后面的 mvhd
        let valid = dir.join("valid-large.mp4");
        let mut moov_body = large_box(b"free", 16, &[]);
        moov_body.extend(mvhd_v0(1000, 5000));
        let mut out = mp4_box(b"ftyp", b"isomiso6");
        out.extend(mp4_box(b"moov", &moov_body));
        fs::write(&valid, &out).unwrap();
        assert_eq!(read_mp4_duration(&valid), Some(5.0));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_classifies_files_and_totals() {
        let out = temp_dir("scan");
        let luna = out.join("luna");
        fs::create_dir_all(&luna).unwrap();
        let done = luna.join("luna-2026-12-17-04-15-30.mp4");
        fs::write(&done, mp4_file(mvhd_v0(1000, 12_500), 60)).unwrap();

        let temp = luna.join("luna-2026-12-17-05-00-00.tmp.mp4");
        fs::write(&temp, vec![0xAB; 500]).unwrap();

        let mia = out.join("mia");
        fs::create_dir_all(&mia).unwrap();
        let other = mia.join("mia-2026-12-17-03-00-00.mp4");
        fs::write(&other, vec![0u8; 100]).unwrap();

        fs::write(luna.join("notes.txt"), b"ignore").unwrap();

        let scan = scan_recordings(&out);
        assert_eq!(scan.error, None);
        assert_eq!(scan.completed_count, 2);
        assert_eq!(scan.completed_bytes, 300);
        assert_eq!(scan.temp_count, 1);
        assert_eq!(scan.temp_bytes, 500);
        assert_eq!(scan.total_bytes(), 800);
        assert_eq!(scan.files.len(), 3);

        let done_rec = scan.files.iter().find(|f| f.path == done).unwrap();
        assert_eq!(done_rec.kind, RecordingKind::Completed);
        assert_eq!(done_rec.username, "luna");
        assert_eq!(done_rec.file_name, "luna-2026-12-17-04-15-30.mp4");
        assert_eq!(done_rec.size_bytes, 200);
        assert_eq!(done_rec.duration_secs, Some(12.5));
        assert!(done_rec.modified_unix_secs.is_some());

        let tmp_rec = scan.files.iter().find(|f| f.path == temp).unwrap();
        assert_eq!(tmp_rec.kind, RecordingKind::Temp);
        assert_eq!(tmp_rec.username, "luna");
        assert_eq!(tmp_rec.duration_secs, None);

        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn scan_missing_dir_reports_error() {
        let missing = std::env::temp_dir().join(format!(
            "screc-recordings-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let scan = scan_recordings(&missing);
        assert!(scan.files.is_empty());
        assert!(scan.error.is_some());

        let out = temp_dir("empty");
        let scan = scan_recordings(&out);
        assert!(scan.files.is_empty());
        assert_eq!(scan.error, None);
        assert_eq!(scan.total_bytes(), 0);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn scan_sorts_by_modified_desc() {
        let out = temp_dir("sort");
        let luna = out.join("luna");
        fs::create_dir_all(&luna).unwrap();
        let older = luna.join("luna-2026-12-17-01-00-00.mp4");
        let newer = luna.join("luna-2026-12-17-02-00-00.mp4");
        fs::write(&older, vec![0u8; 32]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&newer, vec![0u8; 32]).unwrap();

        let scan = scan_recordings(&out);
        assert_eq!(scan.files.len(), 2);
        assert_eq!(scan.files[0].path, newer);
        assert_eq!(scan.files[1].path, older);
        let _ = fs::remove_dir_all(&out);
    }
}
