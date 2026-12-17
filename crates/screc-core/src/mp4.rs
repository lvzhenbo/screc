use anyhow::{Result, anyhow};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// box 头的最大长度：32 位长度 8 字节，64 位 largesize 16 字节
const MAX_BOX_HEADER_LEN: usize = 16;
/// 修复文件时的复制缓冲区大小
const COPY_BUFFER_SIZE: usize = 256 * 1024;
/// 重新同步时最多尝试的候选 moof 数量
const MAX_RESYNC_ATTEMPTS: usize = 32;
/// 重新同步时的总扫描预算，超过后放弃（避免在大文件上反复全量扫描）
const MAX_RESYNC_SCAN_BYTES: u64 = 512 * 1024 * 1024;
/// 重新同步时每次读取的搜索块大小
const RESYNC_CHUNK_SIZE: usize = 1024 * 1024;
/// MPEG-TS 的包长度
const TS_PACKET_SIZE: usize = 188;

/// 解析出的 MP4 box 头
#[derive(Debug, Clone, Copy)]
pub struct BoxHeader {
    pub kind: [u8; 4],     // box 类型（如 moof / mdat）
    pub size: Option<u64>, // 声明的长度，None 表示一直延伸到文件末尾（size 字段为 0）
    pub header_len: u64,   // box 头自身的长度（8 或 16）
}

impl BoxHeader {
    /// 转为可读的 box 类型名，用于错误信息
    pub fn kind_str(&self) -> String {
        String::from_utf8_lossy(&self.kind).into_owned()
    }
}

/// 一个分片（或整个文件）的结构扫描结果
#[derive(Debug, Default)]
pub struct SegmentScan {
    pub box_count: usize,            // 完整的 box 数量
    pub has_ftyp: bool,              // 是否包含文件类型 box
    pub has_moov: bool,              // 是否包含媒体信息 box（只有初始化分片才有）
    pub has_moof: bool,              // 是否包含分片头 box
    pub has_mdat: bool,              // 是否包含媒体数据 box
    pub first_sequence: Option<u32>, // 第一个 moof 中 mfhd 的序列号（用于识别重复分片）
}

/// 解析 box 头
fn parse_box_header(buf: &[u8]) -> Result<BoxHeader> {
    if buf.len() < 8 {
        return Err(anyhow!("box 头不足 8 字节"));
    }

    let kind = [buf[4], buf[5], buf[6], buf[7]];
    if !kind.iter().all(|b| b.is_ascii_graphic()) {
        return Err(anyhow!(
            "非法的 box 类型 0x{:02X}{:02X}{:02X}{:02X}",
            kind[0],
            kind[1],
            kind[2],
            kind[3]
        ));
    }

    let size32 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
    match size32 {
        // size 为 0：一直延伸到末尾
        0 => Ok(BoxHeader {
            kind,
            size: None,
            header_len: 8,
        }),
        // size 为 1：后面紧跟 64 位长度
        1 => {
            if buf.len() < 16 {
                return Err(anyhow!(
                    "box {} 的 64 位长度字段不完整",
                    String::from_utf8_lossy(&kind)
                ));
            }
            let size64 = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            if size64 < 16 {
                return Err(anyhow!(
                    "box {} 声明长度 {} 非法",
                    String::from_utf8_lossy(&kind),
                    size64
                ));
            }
            Ok(BoxHeader {
                kind,
                size: Some(size64),
                header_len: 16,
            })
        }
        size if size < 8 => Err(anyhow!(
            "box {} 声明长度 {} 非法",
            String::from_utf8_lossy(&kind),
            size
        )),
        size => Ok(BoxHeader {
            kind,
            size: Some(size),
            header_len: 8,
        }),
    }
}

/// 从 moof 的内容中取出 mfhd 的序列号
fn mfhd_sequence(moof_body: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    while pos + 8 <= moof_body.len() {
        let size = u32::from_be_bytes(moof_body[pos..pos + 4].try_into().ok()?) as usize;
        if size < 8 || pos + size > moof_body.len() {
            return None;
        }
        if &moof_body[pos + 4..pos + 8] == b"mfhd" && size >= 16 {
            return Some(u32::from_be_bytes(
                moof_body[pos + 12..pos + 16].try_into().ok()?,
            ));
        }
        pos += size;
    }
    None
}

/// 扫描一段 fMP4 数据的 box 结构（要求首尾闭合，不允许截断）
pub fn scan_segment(data: &[u8]) -> Result<SegmentScan> {
    let mut scan = SegmentScan::default();
    let mut pos = 0usize;

    while pos < data.len() {
        let rest = &data[pos..];
        if rest.len() < 8 {
            return Err(anyhow!("尾部残留 {} 字节不足以构成 box 头", rest.len()));
        }

        let header = parse_box_header(rest)?;
        let size = header.size.unwrap_or((data.len() - pos) as u64);
        if size > (data.len() - pos) as u64 {
            return Err(anyhow!(
                "box {} 声明 {} 字节，实际仅剩 {} 字节（分片被截断）",
                header.kind_str(),
                size,
                data.len() - pos
            ));
        }

        scan.box_count += 1;
        match &header.kind {
            b"ftyp" => scan.has_ftyp = true,
            b"moov" => scan.has_moov = true,
            b"mdat" => scan.has_mdat = true,
            b"moof" => {
                scan.has_moof = true;
                if scan.first_sequence.is_none() {
                    let body_start = header.header_len as usize;
                    scan.first_sequence = mfhd_sequence(&rest[body_start..size as usize]);
                }
            }
            _ => {}
        }

        pos += size as usize;
    }

    if scan.box_count == 0 {
        return Err(anyhow!("未找到任何 box"));
    }

    Ok(scan)
}

/// 判断数据是否像 MPEG-TS（这种情况下不是 fMP4，不需要做 box 校验）
pub fn looks_like_mpegts(data: &[u8]) -> bool {
    data.len() >= TS_PACKET_SIZE * 2 && data[0] == 0x47 && data[TS_PACKET_SIZE] == 0x47
}

/// 校验媒体分片：必须是完整的 fMP4（moof + mdat）或 MPEG-TS
pub fn validate_media_segment(data: &[u8]) -> Result<SegmentScan> {
    if looks_like_mpegts(data) {
        return Ok(SegmentScan::default());
    }

    let scan = scan_segment(data)?;
    if !scan.has_moof || !scan.has_mdat {
        return Err(anyhow!("缺少 moof/mdat（可能是错误页面或非 fMP4 数据）"));
    }
    Ok(scan)
}

/// 校验初始化分片：结构必须完整，且包含 ftyp 或 moov（允许编码器省略 ftyp）
///
/// 这样可以避免 CDN 返回的错误页面被当作初始化分片写入文件开头。
pub fn validate_init_segment(data: &[u8]) -> Result<SegmentScan> {
    let scan = scan_segment(data)?;
    if !scan.has_ftyp && !scan.has_moov {
        return Err(anyhow!("初始化分片缺少 ftyp/moov"));
    }
    Ok(scan)
}

/// 移除 `trun` 中长度为 0 的采样
///
/// 部分 CDN 给出的分片里会混入空采样，FFmpeg 读到这种采样会直接报
/// "error reading header" 并拒绝整个文件（哪怕只有一个）。空采样本身不占用
/// 媒体数据，删掉它不会改变后面采样的偏移，只是少了一个时间步长。
///
/// 返回移除的采样数量。
pub fn drop_empty_samples(data: &mut [u8]) -> usize {
    let mut removed = 0usize;
    let mut pos = 0usize;

    while pos + 8 <= data.len() {
        let Ok(header) = parse_box_header(&data[pos..]) else {
            break;
        };
        let size = header.size.unwrap_or((data.len() - pos) as u64) as usize;
        if size < 8 || pos + size > data.len() {
            break;
        }
        if &header.kind == b"moof" {
            removed +=
                drop_empty_samples_in_moof(&mut data[pos..pos + size], header.header_len as usize);
        }
        pos += size;
    }

    removed
}

/// 处理一个 `moof` 里所有 `traf` 中的 `trun`
fn drop_empty_samples_in_moof(moof: &mut [u8], moof_header_len: usize) -> usize {
    let Ok(children) = box_list(moof, moof_header_len, moof.len()) else {
        return 0;
    };
    let mut removed = 0usize;

    for traf in children {
        if &traf.kind != b"traf" {
            continue;
        }
        let Ok(entries) = box_list(moof, traf.pos + traf.header_len, traf.pos + traf.size) else {
            continue;
        };
        for trun in entries {
            if &trun.kind != b"trun" || trun.size < trun.header_len + 8 {
                continue;
            }

            let body = trun.pos + trun.header_len;
            let flags = u32::from_be_bytes(moof[body..body + 4].try_into().unwrap()) & 0x00FF_FFFF;
            // 没有逐采样大小时无法判断，交给上层校验
            if flags & 0x0200 == 0 {
                continue;
            }
            let count = u32::from_be_bytes(moof[body + 4..body + 8].try_into().unwrap()) as usize;
            let step = [0x0100u32, 0x0200, 0x0400, 0x0800]
                .iter()
                .filter(|flag| flags & **flag != 0)
                .count()
                * 4;
            if step == 0 {
                continue;
            }

            // 头部：version+flags(4) sample_count(4) [data_offset] [first_sample_flags]
            let mut start = body + 8;
            if flags & 0x0001 != 0 {
                start += 4;
            }
            if flags & 0x0004 != 0 {
                start += 4;
            }
            if start + count * step > trun.pos + trun.size {
                continue;
            }
            // 采样条目内字段顺序：时长、大小、标志、偏移
            let size_offset = if flags & 0x0100 != 0 { 4 } else { 0 };

            let mut kept = Vec::with_capacity(count);
            for index in 0..count {
                let at = start + index * step + size_offset;
                let size = u32::from_be_bytes(moof[at..at + 4].try_into().unwrap());
                if size != 0 {
                    kept.push(index);
                }
            }
            if kept.len() == count {
                continue;
            }

            // 把保留的条目前移，条数相应减少；box 长度不变，尾部多余字节解析器会忽略
            for (slot, &index) in kept.iter().enumerate() {
                let from = start + index * step;
                let to = start + slot * step;
                moof.copy_within(from..from + step, to);
            }
            moof[body + 4..body + 8].copy_from_slice(&(kept.len() as u32).to_be_bytes());
            removed += count - kept.len();
        }
    }

    removed
}

/// 修复结果
#[derive(Debug)]
pub struct RepairReport {
    pub original_len: u64,          // 修复前的文件长度
    pub final_len: u64,             // 修复后的文件长度
    pub dropped_bytes: u64,         // 被丢弃的字节数
    pub resynced: bool,             // 是否跳过了中间的损坏区域（保留了其后的数据）
    pub empty_samples_removed: u64, // 移除的空采样数量
}

/// 文件 box 遍历结果
#[derive(Debug, Default)]
struct WalkOutcome {
    /// 是否完整解析到文件末尾，且没有悬空的 moof
    clean: bool,
    /// 解析中断的位置（存在残缺 box 时）
    break_at: Option<u64>,
    /// 最后一个没有对应 mdat 的 moof 起点
    dangling_moof: Option<u64>,
    has_mdat: bool,
}

/// 读取 `offset` 处的 box 头，并返回其声明的长度
fn read_box_at(file: &mut File, offset: u64, len: u64) -> Result<(BoxHeader, u64)> {
    let remaining = len - offset;
    if remaining < 8 {
        return Err(anyhow!("剩余 {} 字节不足以构成 box 头", remaining));
    }

    file.seek(SeekFrom::Start(offset))?;
    let want = remaining.min(MAX_BOX_HEADER_LEN as u64) as usize;
    let mut buf = [0u8; MAX_BOX_HEADER_LEN];
    file.read_exact(&mut buf[..want])?;

    let header = parse_box_header(&buf[..want])?;
    let size = header.size.unwrap_or(remaining);
    if size > remaining {
        return Err(anyhow!(
            "box {} 声明 {} 字节，实际仅剩 {} 字节",
            header.kind_str(),
            size,
            remaining
        ));
    }

    Ok((header, size))
}

/// 从 `start` 开始遍历 box 结构
fn walk_from(file: &mut File, start: u64, len: u64) -> Result<WalkOutcome> {
    let mut outcome = WalkOutcome::default();
    let mut pos = start;

    while pos < len {
        match read_box_at(file, pos, len) {
            Ok((header, size)) => {
                match &header.kind {
                    b"moof" => outcome.dangling_moof = Some(pos),
                    b"mdat" => {
                        outcome.has_mdat = true;
                        outcome.dangling_moof = None;
                    }
                    _ => {}
                }
                pos += size;
            }
            Err(_) => {
                outcome.break_at = Some(pos);
                break;
            }
        }
    }

    outcome.clean = outcome.break_at.is_none() && outcome.dangling_moof.is_none();
    Ok(outcome)
}

/// 在 `from` 之后寻找下一个能完整解析到文件末尾的 moof
fn find_resync_point(file: &mut File, from: u64, len: u64) -> Result<Option<u64>> {
    let mut search_start = from;
    let mut attempts = 0usize;
    let mut scanned = 0u64;
    let mut chunk = vec![0u8; RESYNC_CHUNK_SIZE];

    while search_start + 8 <= len && attempts < MAX_RESYNC_ATTEMPTS {
        let Some(candidate) = find_next_moof(file, search_start, len, &mut chunk)? else {
            return Ok(None);
        };
        attempts += 1;

        // 候选点必须能一路解析到文件末尾，且包含实际的媒体数据
        let outcome = walk_from(file, candidate, len)?;
        if outcome.clean && outcome.has_mdat {
            return Ok(Some(candidate));
        }

        // 避免在大文件上反复扫描
        scanned += len - candidate;
        if scanned >= MAX_RESYNC_SCAN_BYTES {
            return Ok(None);
        }

        search_start = candidate + 1;
    }

    Ok(None)
}

/// 在 `[from, len)` 范围内查找下一个 `moof` box 的起点
fn find_next_moof(file: &mut File, from: u64, len: u64, chunk: &mut [u8]) -> Result<Option<u64>> {
    let mut pos = from;
    while pos + 8 <= len {
        let want = (len - pos).min(chunk.len() as u64) as usize;
        file.seek(SeekFrom::Start(pos))?;
        let read = file.read(&mut chunk[..want])?;
        if read < 8 {
            return Ok(None);
        }

        // "moof" 是 box 类型，box 起点在它前面 4 字节（长度字段）
        let data = &chunk[..read];
        let mut offset = 0usize;
        while let Some(found) = data[offset..].windows(4).position(|w| w == b"moof") {
            let index = offset + found;
            offset = index + 1;

            let Some(candidate) = (pos + index as u64).checked_sub(4) else {
                continue;
            };
            if candidate + 8 > len {
                continue;
            }
            if read_box_at(file, candidate, len).is_ok() {
                return Ok(Some(candidate));
            }
        }

        pos += read as u64;
    }

    Ok(None)
}

/// 复制文件的 `[start, end)` 区间
fn copy_range(src: &mut File, dst: &mut File, start: u64, end: u64) -> Result<u64> {
    if end <= start {
        return Ok(0);
    }

    src.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; COPY_BUFFER_SIZE];
    let mut remaining = end - start;
    let mut copied = 0u64;

    while remaining > 0 {
        let want = remaining.min(COPY_BUFFER_SIZE as u64) as usize;
        let read = src.read(&mut buf[..want])?;
        if read == 0 {
            return Err(anyhow!("读取源文件时意外结束"));
        }
        dst.write_all(&buf[..read])?;
        remaining -= read as u64;
        copied += read as u64;
    }

    Ok(copied)
}

/// 逐个 `moof` 修掉空采样（只读取 `moof` 自身，不必把大文件读进内存）
fn fix_empty_samples_in_file(file: &mut File, len: u64) -> Result<u64> {
    let mut buf = Vec::new();
    let mut removed = 0u64;
    let mut pos = 0u64;

    while pos + 8 <= len {
        let (header, size) = match read_box_at(file, pos, len) {
            Ok(value) => value,
            Err(_) => break,
        };
        if &header.kind == b"moof" {
            buf.clear();
            buf.resize(size as usize, 0);
            file.seek(SeekFrom::Start(pos))?;
            file.read_exact(&mut buf)?;

            let fixed = drop_empty_samples_in_moof(&mut buf, header.header_len as usize);
            if fixed > 0 {
                file.seek(SeekFrom::Start(pos))?;
                file.write_all(&buf)?;
                removed += fixed as u64;
            }
        }
        pos += size;
    }

    Ok(removed)
}

/// 修复 fMP4 文件的结构损坏
///
/// - 截掉结尾残缺的 box，以及没有对应 `mdat` 的 `moof`
/// - 若损坏出现在中间，尝试重新同步到下一个完整的分片，保留其后的数据
/// - 去掉 `trun` 中长度为 0 的采样（会让播放器/FFmpeg 直接拒绝整个文件）
///
/// 返回 `Ok(None)` 表示结构完好、无需修复。
pub fn repair_file(path: &Path) -> Result<Option<RepairReport>> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let original_len = file.metadata()?.len();
    if original_len == 0 {
        return Ok(None);
    }

    // MPEG-TS 没有 box 结构，按 fMP4 规则遍历只会把一个完整录制判成"损坏"
    if original_len >= (TS_PACKET_SIZE * 2) as u64 {
        let mut head = [0u8; TS_PACKET_SIZE * 2];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut head)?;
        if looks_like_mpegts(&head) {
            return Ok(None);
        }
    }

    let outcome = walk_from(&mut file, 0, original_len)?;
    let cut = match (outcome.dangling_moof, outcome.break_at) {
        (Some(start), _) => start,
        (None, Some(at)) => at,
        (None, None) => original_len,
    };
    // cut 为 0 表示一个完整的 box 都解析不出来（不是 fMP4）：宁可不动，也不要把数据截空
    let plan = if cut == 0 || cut >= original_len {
        None
    } else {
        // 损坏区之后如果还能找到完整分片，则把它们接回去
        let resume = match outcome.break_at {
            Some(at) => find_resync_point(&mut file, at, original_len)?,
            None => None,
        };
        Some((cut, resume))
    };

    let (final_len, resynced) = match plan {
        Some((cut, Some(resume))) => {
            drop(file);
            let mut repaired_path = path.to_path_buf();
            repaired_path.set_extension("repaired.mp4");
            {
                let mut src = File::open(path)?;
                let mut dst = File::create(&repaired_path)?;
                copy_range(&mut src, &mut dst, 0, cut)?;
                copy_range(&mut src, &mut dst, resume, original_len)?;
                dst.sync_all()?;
            }
            std::fs::rename(&repaired_path, path)
                .map_err(|e| anyhow!("替换修复后的文件失败: {}", e))?;
            (cut + (original_len - resume), true)
        }
        Some((cut, None)) => {
            file.set_len(cut)?;
            file.sync_all()?;
            (cut, false)
        }
        None => (original_len, false),
    };

    // 结构修复可能替换了文件，重新打开后再清理空采样
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let empty_samples_removed = fix_empty_samples_in_file(&mut file, final_len)?;

    let dropped_bytes = original_len - final_len;
    if dropped_bytes == 0 && empty_samples_removed == 0 {
        return Ok(None);
    }

    Ok(Some(RepairReport {
        original_len,
        final_len,
        dropped_bytes,
        resynced,
        empty_samples_removed,
    }))
}

/// 顶层（或子级）box 的位置信息
#[derive(Debug, Clone, Copy)]
struct BoxRef {
    pos: usize,        // box 起点
    size: usize,       // box 总长度
    header_len: usize, // box 头长度
    kind: [u8; 4],     // box 类型
}

/// 解析区间内的所有 box
fn box_list(data: &[u8], start: usize, end: usize) -> Result<Vec<BoxRef>> {
    let mut boxes = Vec::new();
    let mut pos = start;
    while pos + 8 <= end {
        let header = parse_box_header(&data[pos..end])?;
        let size = header.size.unwrap_or((end - pos) as u64);
        if size > (end - pos) as u64 {
            return Err(anyhow!(
                "box {} 声明 {} 字节，实际仅剩 {} 字节",
                header.kind_str(),
                size,
                end - pos
            ));
        }
        boxes.push(BoxRef {
            pos,
            size: size as usize,
            header_len: header.header_len as usize,
            kind: header.kind,
        });
        pos += size as usize;
    }
    Ok(boxes)
}

/// 一个 `traf` 的时间线信息
struct FragmentTiming {
    track_id: u32,
    tfdt_pos: usize, // tfdt 数值在数据中的偏移
    tfdt_version: u8,
    tfdt_value: u64,
    samples: u64,
    default_duration: Option<u32>,
    /// 所有 trun 都带每采样时长时的总时长
    duration_sum: Option<u64>,
}

/// 解析 `traf` 里的 tfhd / tfdt / trun
fn parse_traf(data: &[u8], start: usize, end: usize) -> Option<FragmentTiming> {
    let mut track_id = None;
    let mut default_duration = None;
    let mut tfdt = None;
    let mut samples = 0u64;
    let mut duration_sum: Option<u64> = Some(0);

    for entry in box_list(data, start, end).ok()? {
        let (pos, size, header_len, kind) = (entry.pos, entry.size, entry.header_len, entry.kind);
        let body = &data[pos + header_len..pos + size];
        match &kind {
            b"tfhd" => {
                if body.len() < 8 {
                    return None;
                }
                let flags = u32::from_be_bytes(body[0..4].try_into().ok()?) & 0x00FF_FFFF;
                track_id = Some(u32::from_be_bytes(body[4..8].try_into().ok()?));
                let mut offset = 8;
                if flags & 0x01 != 0 {
                    offset += 8;
                }
                if flags & 0x02 != 0 {
                    offset += 4;
                }
                if flags & 0x08 != 0 {
                    let bytes = body.get(offset..offset + 4)?;
                    default_duration = Some(u32::from_be_bytes(bytes.try_into().ok()?));
                }
            }
            b"tfdt" => {
                if body.len() < 8 {
                    return None;
                }
                let version = body[0];
                let value = if version == 1 {
                    u64::from_be_bytes(body.get(4..12)?.try_into().ok()?)
                } else {
                    u32::from_be_bytes(body[4..8].try_into().ok()?) as u64
                };
                tfdt = Some((pos + header_len + 4, version, value));
            }
            b"trun" => {
                if body.len() < 8 {
                    return None;
                }
                let flags = u32::from_be_bytes(body[0..4].try_into().ok()?) & 0x00FF_FFFF;
                let sample_count = u32::from_be_bytes(body[4..8].try_into().ok()?) as usize;
                samples += sample_count as u64;

                let mut offset = 8;
                if flags & 0x01 != 0 {
                    offset += 4;
                }
                if flags & 0x04 != 0 {
                    offset += 4;
                }
                if flags & 0x100 != 0 {
                    let entry_len = [0x100u32, 0x200, 0x400, 0x800]
                        .iter()
                        .filter(|flag| flags & **flag != 0)
                        .count()
                        * 4;
                    let mut sum = 0u64;
                    for index in 0..sample_count {
                        let at = offset + index * entry_len;
                        let duration = u32::from_be_bytes(body.get(at..at + 4)?.try_into().ok()?);
                        sum += duration as u64;
                    }
                    if let Some(total) = duration_sum.as_mut() {
                        *total += sum;
                    }
                } else {
                    // 缺少每采样时长时只能用 tfhd/trex 的默认值
                    duration_sum = None;
                }
            }
            _ => {}
        }
    }

    let (tfdt_pos, tfdt_version, tfdt_value) = tfdt?;
    Some(FragmentTiming {
        track_id: track_id?,
        tfdt_pos,
        tfdt_version,
        tfdt_value,
        samples,
        default_duration,
        duration_sum,
    })
}

/// 单个轨道的时间线状态
#[derive(Debug, Clone, Copy, Default)]
struct TrackTimeline {
    /// 当前需要加到原始 tfdt 上的偏移（可为负，用于把分段起点平移到 0）
    offset: i64,
    /// 上一个分片的原始 tfdt
    last_raw: u64,
    /// 上一个分片结束时间（已含偏移）
    last_end: u64,
    /// 是否已处理过该轨道的分片
    seen: bool,
    /// 32 位 tfdt 已放不下偏移，后续分片不再尝试重定基准
    gave_up: bool,
}

/// 时间戳重定基准的结果
#[derive(Debug, Clone, Copy)]
pub struct RebaseReport {
    /// 检测到时间戳回退并成功重定基准的轨道数量
    pub rebased_tracks: usize,
    /// 因 32 位 tfdt 装不下而放弃重定基准的轨道数量
    pub overflowed_tracks: usize,
    /// 最大的时间戳偏移（单位是轨道时间刻度）
    pub offset_ticks: u64,
}

/// 跨分片修正 fMP4 时间戳
///
/// 直播重启后分片序列号和 tfdt 都会归零。若把新分片直接接在旧分片后面，
/// FFmpeg 会把"时间倒流"的帧全部压到同一个时间点（Non-monotonic DTS），
/// 录制的后半段在播放时就等于全部丢失。这里把重启后的 tfdt 顺延到上一个分片之后。
#[derive(Debug, Default)]
pub struct TimestampRebaser {
    /// trex 里的默认采样时长
    trex_defaults: HashMap<u32, u32>,
    /// 各轨道的时间线状态
    tracks: HashMap<u32, TrackTimeline>,
    /// 下一次 rebase 是否把各轨道首个分片的 tfdt 平移为 0
    zero_base_pending: bool,
}

impl TimestampRebaser {
    /// 清空时间线状态，并让下一次 rebase 的首个分片从 0 开始计时（用于分段录制的新文件）
    pub fn reset_with_zero_base(&mut self, init_data: Option<&[u8]>) {
        *self = Self {
            zero_base_pending: true,
            ..Self::default()
        };
        if let Some(data) = init_data {
            self.register_init(data);
        }
    }

    /// 记录初始化分片里的 trex 默认采样时长
    pub fn register_init(&mut self, data: &[u8]) {
        let Ok(top) = box_list(data, 0, data.len()) else {
            return;
        };
        for entry in top {
            let (pos, size, header_len, kind) =
                (entry.pos, entry.size, entry.header_len, entry.kind);
            if &kind != b"moov" {
                continue;
            }
            let Ok(children) = box_list(data, pos + header_len, pos + size) else {
                continue;
            };
            for mvex in children {
                let (mpos, msize, mheader, mkind) =
                    (mvex.pos, mvex.size, mvex.header_len, mvex.kind);
                if &mkind != b"mvex" {
                    continue;
                }
                let Ok(entries) = box_list(data, mpos + mheader, mpos + msize) else {
                    continue;
                };
                for trex in entries {
                    let (epos, esize, eheader, ekind) =
                        (trex.pos, trex.size, trex.header_len, trex.kind);
                    if &ekind != b"trex" {
                        continue;
                    }
                    let body = &data[epos + eheader..epos + esize];
                    // version+flags(4) track_ID(4) sample_description_index(4) default_sample_duration(4)
                    if body.len() < 16 {
                        continue;
                    }
                    let track_id = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    let duration = u32::from_be_bytes(body[12..16].try_into().unwrap());
                    self.trex_defaults.insert(track_id, duration);
                }
            }
        }
    }

    /// 修正 `data` 中时间倒退的 tfdt；没有检测到回退时返回 `None`
    pub fn rebase(&mut self, data: &mut [u8]) -> Option<RebaseReport> {
        let boxes = box_list(data, 0, data.len()).ok()?;
        let zero_base = std::mem::take(&mut self.zero_base_pending);
        let mut patches: Vec<(usize, u8, u64)> = Vec::new();
        let mut rebased_tracks = 0usize;
        let mut overflowed_tracks = 0usize;
        let mut max_offset = 0u64;

        for entry in boxes {
            let (pos, size, header_len, kind) =
                (entry.pos, entry.size, entry.header_len, entry.kind);
            if &kind != b"moof" {
                continue;
            }
            let Ok(children) = box_list(data, pos + header_len, pos + size) else {
                continue;
            };
            for traf in children {
                let (cpos, csize, cheader, ckind) =
                    (traf.pos, traf.size, traf.header_len, traf.kind);
                if &ckind != b"traf" {
                    continue;
                }
                let Some(timing) = parse_traf(data, cpos + cheader, cpos + csize) else {
                    continue;
                };

                let default_duration = timing
                    .default_duration
                    .map(u64::from)
                    .or_else(|| {
                        self.trex_defaults
                            .get(&timing.track_id)
                            .copied()
                            .map(u64::from)
                    })
                    .unwrap_or(0);
                let duration = timing
                    .duration_sum
                    .unwrap_or(timing.samples * default_duration);

                // tfdt 使用各轨道自己的时间刻度，零基准必须按轨道分别平移
                let zero_base_offset = if zero_base {
                    i64::try_from(timing.tfdt_value)
                        .map(|value| -value)
                        .unwrap_or(0)
                } else {
                    0
                };
                let state = self.tracks.entry(timing.track_id).or_insert_with(|| TrackTimeline {
                    offset: zero_base_offset,
                    ..Default::default()
                });
                if state.gave_up {
                    state.last_raw = timing.tfdt_value;
                    continue;
                }

                if state.seen && timing.tfdt_value < state.last_raw {
                    // 时间戳回退：把新分片顺延到上一个分片之后
                    let offset = state.last_end.saturating_sub(timing.tfdt_value) as i64;
                    let value = timing.tfdt_value as i128 + offset as i128;
                    if timing.tfdt_version == 0 && !(0..=u32::MAX as i128).contains(&value) {
                        // 32 位 tfdt 装不下，原地修改做不到（需要改变 box 大小）
                        state.gave_up = true;
                        overflowed_tracks += 1;
                        state.last_raw = timing.tfdt_value;
                        continue;
                    }
                    state.offset = offset;
                    rebased_tracks += 1;
                    max_offset = max_offset.max(offset as u64);
                }

                let new_value =
                    (timing.tfdt_value as i128 + state.offset as i128).clamp(0, u64::MAX as i128)
                        as u64;
                if new_value != timing.tfdt_value {
                    patches.push((timing.tfdt_pos, timing.tfdt_version, new_value));
                }
                state.last_end = new_value.saturating_add(duration);
                state.last_raw = timing.tfdt_value;
                state.seen = true;
            }
        }

        for (pos, version, value) in patches {
            if version == 0 {
                data[pos..pos + 4].copy_from_slice(&(value as u32).to_be_bytes());
            } else {
                data[pos..pos + 8].copy_from_slice(&value.to_be_bytes());
            }
        }

        if rebased_tracks == 0 && overflowed_tracks == 0 {
            None
        } else {
            Some(RebaseReport {
                rebased_tracks,
                overflowed_tracks,
                offset_ticks: max_offset,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn box_bytes(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    fn mfhd(sequence: u32) -> Vec<u8> {
        let mut body = vec![0u8; 8];
        body[4..8].copy_from_slice(&sequence.to_be_bytes());
        box_bytes(b"mfhd", &body)
    }

    fn init_segment() -> Vec<u8> {
        let mut out = box_bytes(b"ftyp", b"isomiso6");
        out.extend(box_bytes(b"moov", b"moovbody"));
        out
    }

    fn media_fragment(sequence: u32, payload_len: usize) -> Vec<u8> {
        let mut out = box_bytes(b"moof", &mfhd(sequence));
        out.extend(box_bytes(b"mdat", &vec![0xAB; payload_len]));
        out
    }

    fn temp_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "screc-mp4-{}-{}-{}",
            std::process::id(),
            nanos,
            name
        ))
    }

    fn write_temp(name: &str, data: &[u8]) -> PathBuf {
        let path = temp_path(name);
        let mut file = File::create(&path).unwrap();
        file.write_all(data).unwrap();
        file.sync_all().unwrap();
        path
    }

    #[test]
    fn scan_media_segment_reports_sequence() {
        let data = media_fragment(7, 32);
        let scan = validate_media_segment(&data).unwrap();
        assert!(scan.has_moof && scan.has_mdat);
        assert_eq!(scan.first_sequence, Some(7));
    }

    #[test]
    fn validate_media_segment_rejects_truncated_data() {
        let mut data = media_fragment(1, 256);
        data.truncate(data.len() - 10);
        let err = validate_media_segment(&data).unwrap_err().to_string();
        assert!(err.contains("截断"), "unexpected error: {err}");
    }

    #[test]
    fn validate_media_segment_rejects_html() {
        let data = b"<!DOCTYPE html><html><body>error</body></html>".to_vec();
        assert!(validate_media_segment(&data).is_err());
    }

    #[test]
    fn validate_init_segment_requires_reasonable_header() {
        assert!(validate_init_segment(&init_segment()).is_ok());
        // 部分编码器只写 moov，没有 ftyp
        assert!(validate_init_segment(&box_bytes(b"moov", b"moovbody")).is_ok());
        // 完全不含文件头的数据一律拒绝
        assert!(validate_init_segment(&media_fragment(1, 16)).is_err());
        assert!(validate_init_segment(b"<!DOCTYPE html>").is_err());
    }

    #[test]
    fn looks_like_mpegts_detects_sync_bytes() {
        let mut ts = vec![0u8; TS_PACKET_SIZE * 2];
        ts[0] = 0x47;
        ts[TS_PACKET_SIZE] = 0x47;
        assert!(looks_like_mpegts(&ts));
        assert!(!looks_like_mpegts(&media_fragment(1, 16)));
    }

    #[test]
    fn repair_file_returns_none_for_clean_file() {
        let mut data = init_segment();
        data.extend(media_fragment(1, 64));
        let path = write_temp("clean.mp4", &data);

        let report = repair_file(&path).unwrap();
        assert!(report.is_none());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), data.len() as u64);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn repair_file_truncates_broken_tail() {
        let mut data = init_segment();
        let fragment = media_fragment(1, 256);
        data.extend(&fragment);
        let expected_len = data.len() as u64;
        data.extend(media_fragment(2, 256));
        data.truncate(data.len() - 100);
        let path = write_temp("tail.mp4", &data);

        let report = repair_file(&path).unwrap().expect("should detect damage");
        assert!(!report.resynced);
        assert_eq!(report.final_len, expected_len);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), expected_len);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn repair_file_resyncs_after_invalid_box() {
        let mut data = init_segment();
        let first = media_fragment(1, 128);
        data.extend(&first);
        let keep_len = data.len() as u64;

        // 一段声明长度远超实际内容的残缺 box（模拟被截断的分片）
        data.extend_from_slice(&10_000_000u32.to_be_bytes());
        data.extend_from_slice(b"moof");
        data.extend_from_slice(&[0x00; 32]);

        let second = media_fragment(2, 128);
        data.extend(&second);
        let path = write_temp("resync.mp4", &data);

        let report = repair_file(&path).unwrap().expect("should detect damage");
        assert!(report.resynced);

        let repaired = std::fs::read(&path).unwrap();
        assert_eq!(&repaired[..keep_len as usize], &data[..keep_len as usize]);
        assert_eq!(&repaired[keep_len as usize..], &second[..]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn repair_file_ignores_mpegts_stream() {
        let mut data = vec![0u8; TS_PACKET_SIZE * 4];
        for packet in data.chunks_mut(TS_PACKET_SIZE) {
            packet[0] = 0x47;
        }
        let path = write_temp("mpegts.mp4", &data);

        assert!(repair_file(&path).unwrap().is_none());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), data.len() as u64);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn repair_file_keeps_unrecognizable_data() {
        let data = vec![0x13u8; 1024];
        let path = write_temp("unknown.mp4", &data);

        assert!(repair_file(&path).unwrap().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), data);
        let _ = std::fs::remove_file(&path);
    }

    /// 构造带逐采样大小的分片：sizes 为每个采样的字节数（0 表示空采样）
    fn sized_fragment(sequence: u32, sizes: &[u32]) -> Vec<u8> {
        fragment_with_trun_flags(sequence, 0x000300, sizes)
    }

    /// 构造分片，`flags` 决定 trun 里包含哪些字段（偏移/首采样标志/时长/大小/标志/偏移）
    fn fragment_with_trun_flags(sequence: u32, flags: u32, sizes: &[u32]) -> Vec<u8> {
        let mut trun_body = flags.to_be_bytes().to_vec();
        trun_body.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        if flags & 0x0001 != 0 {
            trun_body.extend_from_slice(&0u32.to_be_bytes());
        }
        if flags & 0x0004 != 0 {
            trun_body.extend_from_slice(&0x0200_0000u32.to_be_bytes());
        }
        for size in sizes {
            if flags & 0x0100 != 0 {
                trun_body.extend_from_slice(&1000u32.to_be_bytes());
            }
            if flags & 0x0200 != 0 {
                trun_body.extend_from_slice(&size.to_be_bytes());
            }
            if flags & 0x0400 != 0 {
                trun_body.extend_from_slice(&0x0200_0000u32.to_be_bytes());
            }
            if flags & 0x0800 != 0 {
                trun_body.extend_from_slice(&0u32.to_be_bytes());
            }
        }

        let mut traf_body = tfhd(1, 1000);
        traf_body.extend(box_bytes(b"trun", &trun_body));

        let mut moof_body = mfhd(sequence);
        moof_body.extend(box_bytes(b"traf", &traf_body));
        let mut out = box_bytes(b"moof", &moof_body);
        out.extend(box_bytes(
            b"mdat",
            &vec![0u8; sizes.iter().sum::<u32>() as usize],
        ));
        out
    }

    /// 读取分片里第一个 trun 的采样条数
    fn trun_entry_count(data: &[u8]) -> usize {
        let boxes = box_list(data, 0, data.len()).unwrap();
        let moof = boxes.iter().find(|b| &b.kind == b"moof").unwrap();
        let traf = box_list(data, moof.pos + moof.header_len, moof.pos + moof.size)
            .unwrap()
            .into_iter()
            .find(|b| &b.kind == b"traf")
            .unwrap();
        let trun = box_list(data, traf.pos + traf.header_len, traf.pos + traf.size)
            .unwrap()
            .into_iter()
            .find(|b| &b.kind == b"trun")
            .unwrap();
        let body = trun.pos + trun.header_len;
        u32::from_be_bytes(data[body + 4..body + 8].try_into().unwrap()) as usize
    }

    /// 读取分片里第一个 trun 的逐采样大小
    fn trun_sample_sizes(data: &[u8]) -> Vec<u32> {
        let boxes = box_list(data, 0, data.len()).unwrap();
        let moof = boxes.iter().find(|b| &b.kind == b"moof").unwrap();
        let traf = box_list(data, moof.pos + moof.header_len, moof.pos + moof.size)
            .unwrap()
            .into_iter()
            .find(|b| &b.kind == b"traf")
            .unwrap();
        let trun = box_list(data, traf.pos + traf.header_len, traf.pos + traf.size)
            .unwrap()
            .into_iter()
            .find(|b| &b.kind == b"trun")
            .unwrap();
        let body = trun.pos + trun.header_len;
        let flags = u32::from_be_bytes(data[body..body + 4].try_into().unwrap()) & 0x00FF_FFFF;
        let count = u32::from_be_bytes(data[body + 4..body + 8].try_into().unwrap()) as usize;
        let step = [0x0100u32, 0x0200, 0x0400, 0x0800]
            .iter()
            .filter(|flag| flags & **flag != 0)
            .count()
            * 4;
        let mut start = body + 8;
        if flags & 0x0001 != 0 {
            start += 4;
        }
        if flags & 0x0004 != 0 {
            start += 4;
        }
        let size_offset = if flags & 0x0100 != 0 { 4 } else { 0 };

        (0..count)
            .map(|index| {
                let at = start + index * step + size_offset;
                u32::from_be_bytes(data[at..at + 4].try_into().unwrap())
            })
            .collect()
    }

    #[test]
    fn drop_empty_samples_removes_zero_sized_entries() {
        let mut data = sized_fragment(1, &[512, 0, 256, 0, 128]);
        assert_eq!(drop_empty_samples(&mut data), 2);

        let scan = validate_media_segment(&data).unwrap();
        assert!(scan.has_moof && scan.has_mdat);
        // 保留的采样顺序与大小不变
        assert_eq!(trun_entry_count(&data), 3);
        assert_eq!(trun_sample_sizes(&data), vec![512, 256, 128]);
    }

    #[test]
    fn drop_empty_samples_handles_full_entry_layout() {
        // 时长 + 大小 + 标志 + 偏移：真实直播流常见的 0x305 布局
        let mut data = fragment_with_trun_flags(1, 0x0305, &[512, 0, 256]);
        assert_eq!(drop_empty_samples(&mut data), 1);
        assert_eq!(trun_entry_count(&data), 2);
        assert_eq!(trun_sample_sizes(&data), vec![512, 256]);
    }

    #[test]
    fn drop_empty_samples_keeps_clean_fragment() {
        let original = sized_fragment(1, &[512, 256]);
        let mut data = original.clone();
        assert_eq!(drop_empty_samples(&mut data), 0);
        assert_eq!(data, original);
    }

    #[test]
    fn repair_file_removes_empty_samples() {
        let mut data = init_segment();
        data.extend(sized_fragment(1, &[512, 0, 256]));
        let path = write_temp("empty-samples.mp4", &data);

        let report = repair_file(&path).unwrap().expect("应修复空采样");
        assert_eq!(report.empty_samples_removed, 1);
        assert_eq!(report.dropped_bytes, 0);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), data.len() as u64);
        assert!(validate_media_segment(&std::fs::read(&path).unwrap()).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    fn tfhd(track_id: u32, default_duration: u32) -> Vec<u8> {
        let mut body = 0x08u32.to_be_bytes().to_vec();
        body.extend_from_slice(&track_id.to_be_bytes());
        body.extend_from_slice(&default_duration.to_be_bytes());
        box_bytes(b"tfhd", &body)
    }

    fn tfdt(version: u8, value: u64) -> Vec<u8> {
        let mut body = vec![version, 0, 0, 0];
        if version == 1 {
            body.extend_from_slice(&value.to_be_bytes());
        } else {
            body.extend_from_slice(&(value as u32).to_be_bytes());
        }
        box_bytes(b"tfdt", &body)
    }

    /// 构造只含一个 traf 的分片，每个采样 1000 个时间刻度
    fn timestamped_fragment(
        track_id: u32,
        sequence: u32,
        decode_time: u64,
        samples: u32,
    ) -> Vec<u8> {
        timestamped_fragment_with_version(track_id, sequence, decode_time, samples, 0)
    }

    fn timestamped_fragment_with_version(
        track_id: u32,
        sequence: u32,
        decode_time: u64,
        samples: u32,
        version: u8,
    ) -> Vec<u8> {
        let mut trun_body = 0u32.to_be_bytes().to_vec();
        trun_body.extend_from_slice(&samples.to_be_bytes());

        let mut traf_body = tfhd(track_id, 1000);
        traf_body.extend(tfdt(version, decode_time));
        traf_body.extend(box_bytes(b"trun", &trun_body));

        let mut moof_body = mfhd(sequence);
        moof_body.extend(box_bytes(b"traf", &traf_body));
        let mut out = box_bytes(b"moof", &moof_body);
        out.extend(box_bytes(b"mdat", &[0xCD; 16]));
        out
    }

    fn fragment_decode_time(data: &[u8]) -> u64 {
        let boxes = box_list(data, 0, data.len()).unwrap();
        for entry in boxes {
            let (pos, size, header_len, kind) =
                (entry.pos, entry.size, entry.header_len, entry.kind);
            if &kind != b"moof" {
                continue;
            }
            for traf in box_list(data, pos + header_len, pos + size).unwrap() {
                let (cpos, csize, cheader, ckind) =
                    (traf.pos, traf.size, traf.header_len, traf.kind);
                if &ckind != b"traf" {
                    continue;
                }
                return parse_traf(data, cpos + cheader, cpos + csize)
                    .unwrap()
                    .tfdt_value;
            }
        }
        panic!("no traf found");
    }

    #[test]
    fn rebase_keeps_continuous_timeline() {
        let mut rebaser = TimestampRebaser::default();
        let mut first = timestamped_fragment(1, 1, 0, 10);
        let mut second = timestamped_fragment(1, 2, 10_000, 10);

        assert!(rebaser.rebase(&mut first).is_none());
        assert!(rebaser.rebase(&mut second).is_none());
        assert_eq!(fragment_decode_time(&first), 0);
        assert_eq!(fragment_decode_time(&second), 10_000);
    }

    #[test]
    fn rebase_continues_after_timestamp_reset() {
        let mut rebaser = TimestampRebaser::default();
        let mut first = timestamped_fragment(1, 1, 0, 10);
        let mut second = timestamped_fragment(1, 2, 10_000, 10);
        rebaser.rebase(&mut first);
        rebaser.rebase(&mut second);

        // 直播重启：序列号和 tfdt 都从 0 重新开始
        let mut restarted = timestamped_fragment(1, 1, 0, 10);
        let report = rebaser.rebase(&mut restarted).expect("应检测到时间戳回退");
        assert_eq!(report.rebased_tracks, 1);
        assert_eq!(report.offset_ticks, 20_000);
        assert_eq!(fragment_decode_time(&restarted), 20_000);

        // 重启后的后续分片沿用同一偏移
        let mut after = timestamped_fragment(1, 2, 10_000, 10);
        assert!(rebaser.rebase(&mut after).is_none());
        assert_eq!(fragment_decode_time(&after), 30_000);
    }

    #[test]
    fn rebase_handles_64bit_tfdt() {
        let mut rebaser = TimestampRebaser::default();
        let mut first = timestamped_fragment_with_version(1, 1, 0, 10, 1);
        let mut second = timestamped_fragment_with_version(1, 2, 10_000, 10, 1);
        assert!(rebaser.rebase(&mut first).is_none());
        assert!(rebaser.rebase(&mut second).is_none());

        let mut reset = timestamped_fragment_with_version(1, 1, 0, 10, 1);
        assert!(rebaser.rebase(&mut reset).is_some());
        assert_eq!(fragment_decode_time(&reset), 20_000);
    }

    #[test]
    fn rebase_gives_up_when_32bit_tfdt_overflows() {
        let mut rebaser = TimestampRebaser::default();
        let mut first = timestamped_fragment(1, 1, u64::from(u32::MAX) - 1_000, 10);
        rebaser.rebase(&mut first);

        // 回退后需要的时间戳超出 32 位，只能保持原样并放弃该轨道
        let mut reset = timestamped_fragment(1, 1, 0, 10);
        let report = rebaser.rebase(&mut reset).expect("应报告为无法重定基准");
        assert_eq!(report.rebased_tracks, 0);
        assert_eq!(report.overflowed_tracks, 1);
        assert_eq!(fragment_decode_time(&reset), 0);

        // 后续分片不再被修改
        let mut after = timestamped_fragment(1, 2, 10_000, 10);
        assert!(rebaser.rebase(&mut after).is_none());
        assert_eq!(fragment_decode_time(&after), 10_000);
    }

    #[test]
    fn rebase_zero_base_starts_new_file_at_zero() {
        let mut rebaser = TimestampRebaser::default();
        // 模拟直播已进行一段时间（tfdt = 50_000）
        let mut first = timestamped_fragment(1, 7, 50_000, 10);
        rebaser.rebase(&mut first);

        rebaser.reset_with_zero_base(None);
        let mut seg_first = timestamped_fragment(1, 8, 60_000, 10);
        let mut seg_second = timestamped_fragment(1, 9, 70_000, 10);
        assert!(rebaser.rebase(&mut seg_first).is_none());
        assert!(rebaser.rebase(&mut seg_second).is_none());
        assert_eq!(fragment_decode_time(&seg_first), 0);
        assert_eq!(fragment_decode_time(&seg_second), 10_000);
    }

    #[test]
    fn rebase_zero_base_keeps_restart_handling() {
        let mut rebaser = TimestampRebaser::default();
        rebaser.reset_with_zero_base(None);
        let mut a = timestamped_fragment(1, 1, 60_000, 10);
        let mut b = timestamped_fragment(1, 2, 70_000, 10);
        rebaser.rebase(&mut a);
        rebaser.rebase(&mut b);

        // 新分段内再次直播重启：tfdt 归零，应顺延而不是再归零
        let mut restarted = timestamped_fragment(1, 1, 0, 10);
        let report = rebaser.rebase(&mut restarted).expect("应检测到时间戳回退");
        assert_eq!(report.rebased_tracks, 1);
        assert_eq!(fragment_decode_time(&restarted), 20_000);
    }

    /// 构造含多个轨道 traf 的分片，每项为 (track_id, decode_time, samples)
    fn multi_track_fragment(sequence: u32, tracks: &[(u32, u64, u32)]) -> Vec<u8> {
        let mut moof_body = mfhd(sequence);
        for &(track_id, decode_time, samples) in tracks {
            let mut trun_body = 0u32.to_be_bytes().to_vec();
            trun_body.extend_from_slice(&samples.to_be_bytes());
            let mut traf_body = tfhd(track_id, 1000);
            traf_body.extend(tfdt(0, decode_time));
            traf_body.extend(box_bytes(b"trun", &trun_body));
            moof_body.extend(box_bytes(b"traf", &traf_body));
        }
        let mut out = box_bytes(b"moof", &moof_body);
        out.extend(box_bytes(b"mdat", &[0xCD; 16]));
        out
    }

    fn fragment_decode_times(data: &[u8]) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        for entry in box_list(data, 0, data.len()).unwrap() {
            let (pos, size, header_len, kind) =
                (entry.pos, entry.size, entry.header_len, entry.kind);
            if &kind != b"moof" {
                continue;
            }
            for traf in box_list(data, pos + header_len, pos + size).unwrap() {
                let (cpos, csize, cheader, ckind) =
                    (traf.pos, traf.size, traf.header_len, traf.kind);
                if &ckind != b"traf" {
                    continue;
                }
                let timing = parse_traf(data, cpos + cheader, cpos + csize).unwrap();
                out.push((timing.track_id, timing.tfdt_value));
            }
        }
        out
    }

    #[test]
    fn rebase_zero_base_handles_multiple_tracks_with_different_timescales() {
        let mut rebaser = TimestampRebaser::default();
        rebaser.reset_with_zero_base(None);

        // 视频 90000Hz、音频 48000Hz：同一时刻的 tfdt 数值不同
        let mut first = multi_track_fragment(8, &[(1, 90_000 * 60, 10), (2, 48_000 * 60, 10)]);
        assert!(rebaser.rebase(&mut first).is_none());
        assert_eq!(fragment_decode_times(&first), vec![(1, 0), (2, 0)]);

        // 下一分片各轨道按自己的时间刻度前进
        let mut second = multi_track_fragment(
            9,
            &[
                (1, 90_000 * 60 + 90_000 * 5, 10),
                (2, 48_000 * 60 + 48_000 * 5, 10),
            ],
        );
        assert!(rebaser.rebase(&mut second).is_none());
        assert_eq!(
            fragment_decode_times(&second),
            vec![(1, 90_000 * 5), (2, 48_000 * 5)]
        );
    }
}
