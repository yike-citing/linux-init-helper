use crate::models::{
    BundledLiveIsoEntry, BundledLiveIsosStatus, IpxeHttpIsoBuildReq, IpxeHttpIsoBuildRes,
    IsoInspectResult, LiveIsoBuildProgressEvent, LiveIsoBuildReq, LiveIsoBuildResult,
    LiveIsoSlotConfig, LiveIsoSlotPatchReq, LiveIsoSlotPatchRes, OsEditionEntry,
};
use crate::ops::vlan_scan::build_boot_vlan_scanner_scripts;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tauri::Emitter;

const SECTOR_SIZE: usize = 2048;

/// CoreOS 风格 64KB 固定配置槽位魔数（精确 32 字节，全盘仅允许在 2048B 对齐处唯一命中 1 次）
pub const LINIT_CFG_SLOT_MAGIC: &[u8; 32] = b"LINIT_CFG_SLOT_V1_8F3A2C91_MAGI\0";
/// CoreOS 风格固定配置槽位总长度（64 KiB，严格 2048B 扇区对齐）
pub const LINIT_CFG_SLOT_SIZE: usize = 65536;
const LINIT_CFG_SLOT_HEADER_LEN: usize = 32 + 4 + 32; // Magic(32) + Len(u32 LE) + SHA-256(32)
const LINIT_CFG_SLOT_MAX_JSON_LEN: usize = LINIT_CFG_SLOT_SIZE - LINIT_CFG_SLOT_HEADER_LEN;

// ==================== Pure-Rust ISO9660 Reader & Inspector ====================

#[derive(Debug, Clone)]
pub struct IsoEntry {
    pub path: String, // normalized lowercase-free path starting with "/"
    pub is_dir: bool,
    pub lba: u32,
    pub size: u64,
    pub raw_id: Vec<u8>,
    /// 扇区内起始字节偏移（标准 ISO9660/区段 UDF 文件为 0；UDF alloc_type==3 内联文件为其真实扇区内偏移）
    pub byte_offset_in_sector: u16,
    /// UDF 多区段/稀疏区段列表（`Some(abs_lba)` 为物理扇区，`None` 为未记录/稀疏零填充区段）
    pub udf_extents: Vec<(Option<u32>, u32)>,
}

#[derive(Debug, Clone)]
pub struct ParsedIso {
    pub volume_id: String,
    pub size_bytes: u64,
    pub boot_catalog_lba: Option<u32>,
    pub bios_boot_lba: Option<u32>,
    pub bios_boot_sectors_512: u16,
    pub efi_boot_lba: Option<u32>,
    pub efi_boot_sectors_512: u16,
    pub entries: Vec<IsoEntry>,
    /// 兼容映射（小写路径 -> 已记录物理区段 `Vec<(abs_lba, byte_len)>`，供旧调用方读取）
    pub udf_extents: HashMap<String, Vec<(u32, u32)>>,
    /// 完整 UDF 多 Allocation Descriptors 映射表（小写路径 -> `Vec<(Option<abs_lba>, byte_len)>`，保留 `ext_type==1/2` 稀疏零填充区段 `None` 以防逻辑偏移错位）
    pub udf_extents_v2: HashMap<String, Vec<(Option<u32>, u32)>>,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn write_both_endian_u16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
    out[off + 2..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn write_both_endian_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&v.to_be_bytes());
}

fn clean_iso_ident(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let s = s.split(';').next().unwrap_or(&s);
    s.trim_end_matches('.').to_string()
}

fn extract_rock_ridge_nm(su: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut name_bytes = Vec::new();
    let mut found = false;
    while pos + 4 <= su.len() {
        let sig0 = su[pos];
        let sig1 = su[pos + 1];
        let len = su[pos + 2] as usize;
        if len < 4 || pos + len > su.len() {
            break;
        }
        if sig0 == b'N' && sig1 == b'M' && len >= 5 {
            let flags = su[pos + 4];
            if (flags & 0x06) == 0 {
                name_bytes.extend_from_slice(&su[pos + 5..pos + len]);
                found = true;
                if (flags & 0x01) == 0 {
                    break;
                }
            }
        }
        pos += len;
    }
    if found && !name_bytes.is_empty() {
        Some(String::from_utf8_lossy(&name_bytes).to_string())
    } else {
        None
    }
}

fn read_sector(f: &mut File, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), String> {
    f.seek(SeekFrom::Start(lba as u64 * SECTOR_SIZE as u64))
        .map_err(|e| format!("ISO seek 失败: {}", e))?;
    f.read_exact(buf)
        .map_err(|e| format!("ISO 读取扇区 {} 失败: {}", lba, e))
}

pub fn read_iso_file_bytes(f: &mut File, entry: &IsoEntry, max_bytes: u64) -> Result<Vec<u8>, String> {
    let to_read = entry.size.min(max_bytes) as usize;
    if to_read == 0 {
        return Ok(Vec::new());
    }
    if !entry.udf_extents.is_empty() {
        let iso_size = f.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
        return read_udf_extents_slice(f, iso_size, &entry.udf_extents, 0, to_read)
            .ok_or_else(|| format!("ISO 读取多区段 UDF 文件 {} 失败", entry.path));
    }
    let start_off = (entry.lba as u64)
        .saturating_mul(SECTOR_SIZE as u64)
        .saturating_add(entry.byte_offset_in_sector as u64);
    f.seek(SeekFrom::Start(start_off))
        .map_err(|e| format!("ISO 文件 seek 失败: {}", e))?;
    let mut out = vec![0u8; to_read];
    f.read_exact(&mut out)
        .map_err(|e| format!("ISO 读取文件 {} 失败: {}", entry.path, e))?;
    Ok(out)
}

pub fn parse_iso_structure(path: &Path) -> Result<ParsedIso, String> {
    let meta = fs::metadata(path).map_err(|e| format!("无法读取 ISO 文件元数据: {}", e))?;
    let size_bytes = meta.len();
    if size_bytes < (18 * SECTOR_SIZE) as u64 {
        return Err("文件过小，不是有效的 ISO9660 镜像".to_string());
    }

    let mut f = File::open(path).map_err(|e| format!("打开 ISO 失败: {}", e))?;
    let mut sec = [0u8; SECTOR_SIZE];
    let mut pvd_found = false;
    let mut volume_id = String::new();
    let mut root_lba = 0u32;
    let mut root_size = 0u32;
    let mut boot_catalog_lba: Option<u32> = None;

    for lba in 16..32u32 {
        read_sector(&mut f, lba, &mut sec)?;
        if &sec[1..6] != b"CD001" {
            break;
        }
        let vd_type = sec[0];
        if vd_type == 1 && !pvd_found {
            pvd_found = true;
            volume_id = String::from_utf8_lossy(&sec[40..72]).trim().to_string();
            // Root directory record starts at offset 156 (34 bytes)
            root_lba = read_u32_le(&sec, 156 + 2);
            root_size = read_u32_le(&sec, 156 + 10);
        } else if vd_type == 0 {
            let boot_sys = String::from_utf8_lossy(&sec[7..39]);
            if boot_sys.contains("EL TORITO") {
                boot_catalog_lba = Some(read_u32_le(&sec, 71));
            }
        } else if vd_type == 255 {
            break;
        }
    }

    if !pvd_found || root_lba == 0 {
        return Err("未找到有效的 ISO9660 Primary Volume Descriptor".to_string());
    }

    let mut bios_boot_lba = None;
    let mut bios_boot_sectors_512 = 4u16;
    let mut efi_boot_lba = None;
    let mut efi_boot_sectors_512 = 0u16;

    if let Some(cat_lba) = boot_catalog_lba {
        if cat_lba as u64 * SECTOR_SIZE as u64 + SECTOR_SIZE as u64 <= size_bytes {
            let mut cat = [0u8; SECTOR_SIZE];
            if read_sector(&mut f, cat_lba, &mut cat).is_ok() && cat[0] == 1 {
                // Default Initial Entry at offset 32
                if cat[32] == 0x88 {
                    let platform = cat[1];
                    let load_lba = read_u32_le(&cat, 32 + 8);
                    let sec_cnt = read_u16_le(&cat, 32 + 6);
                    if platform == 0xEF {
                        efi_boot_lba = Some(load_lba);
                        efi_boot_sectors_512 = sec_cnt;
                    } else {
                        bios_boot_lba = Some(load_lba);
                        bios_boot_sectors_512 = sec_cnt;
                    }
                }
                // Walk subsequent Section Headers (0x90/0x91) & Section Entries
                let mut off = 64usize;
                let mut current_platform = 0u8;
                while off + 32 <= SECTOR_SIZE {
                    let ind = cat[off];
                    if ind == 0x90 || ind == 0x91 {
                        current_platform = cat[off + 1];
                        off += 32;
                        continue;
                    }
                    if ind == 0x88 {
                        let load_lba = read_u32_le(&cat, off + 8);
                        let sec_cnt = read_u16_le(&cat, off + 6);
                        if current_platform == 0xEF && efi_boot_lba.is_none() {
                            efi_boot_lba = Some(load_lba);
                            efi_boot_sectors_512 = sec_cnt;
                        } else if current_platform == 0 && bios_boot_lba.is_none() {
                            bios_boot_lba = Some(load_lba);
                            bios_boot_sectors_512 = sec_cnt;
                        }
                        off += 32;
                        continue;
                    }
                    break;
                }
            }
        }
    }

    // BFS walk ISO9660 directory tree (with Rock Ridge NM decoding)
    let mut entries = Vec::new();
    let mut queue: VecDeque<(String, u32, u32)> = VecDeque::new();
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    queue.push_back(("/".to_string(), root_lba, root_size));
    visited_dirs.insert(root_lba);

    let mut dir_buf = Vec::new();
    while let Some((dir_path, dir_lba, dir_sz)) = queue.pop_front() {
        let clamped_sz = (dir_sz as usize).min(16 * 1024 * 1024);
        dir_buf.resize(clamped_sz, 0);
        if f.seek(SeekFrom::Start(dir_lba as u64 * SECTOR_SIZE as u64)).is_err() {
            continue;
        }
        if f.read_exact(&mut dir_buf).is_err() {
            continue;
        }

        let mut pos = 0usize;
        while pos < clamped_sz {
            let rec_len = dir_buf[pos] as usize;
            if rec_len == 0 {
                // Skip to next 2048-byte sector boundary
                let next_sec = ((pos / SECTOR_SIZE) + 1) * SECTOR_SIZE;
                if next_sec <= pos || next_sec >= clamped_sz {
                    break;
                }
                pos = next_sec;
                continue;
            }
            if pos + rec_len > clamped_sz || rec_len < 34 {
                break;
            }
            let rec = &dir_buf[pos..pos + rec_len];
            let ext_lba = read_u32_le(rec, 2);
            let data_len = read_u32_le(rec, 10) as u64;
            let flags = rec[25];
            let id_len = rec[32] as usize;
            if 33 + id_len > rec_len {
                pos += rec_len;
                continue;
            }
            let raw_id = &rec[33..33 + id_len];
            // Skip "." (0x00) and ".." (0x01)
            if raw_id == [0x00] || raw_id == [0x01] {
                pos += rec_len;
                continue;
            }
            let su_start = 33 + id_len + (if id_len % 2 == 0 { 1 } else { 0 });
            let rr_name = if su_start < rec_len {
                extract_rock_ridge_nm(&rec[su_start..])
            } else {
                None
            };
            let name = rr_name.unwrap_or_else(|| clean_iso_ident(raw_id));
            let is_dir = (flags & 0x02) != 0;
            let full_path = if dir_path == "/" {
                format!("/{}", name)
            } else {
                format!("{}/{}", dir_path, name)
            };

            if is_dir {
                if visited_dirs.insert(ext_lba) && entries.len() < 12000 {
                    entries.push(IsoEntry {
                        path: full_path.clone(),
                        is_dir: true,
                        lba: ext_lba,
                        size: data_len,
                        raw_id: raw_id.to_vec(),
                        byte_offset_in_sector: 0,
                        udf_extents: Vec::new(),
                    });
                    queue.push_back((full_path, ext_lba, data_len as u32));
                }
            } else if entries.len() < 12000 {
                // Multi-extent coalescing if same path already pushed
                let is_multi_cont = (flags & 0x80) != 0;
                if let Some(prev) = entries.last_mut().filter(|e| !e.is_dir && e.path == full_path) {
                    prev.size = prev.size.saturating_add(data_len);
                } else {
                    entries.push(IsoEntry {
                        path: full_path,
                        is_dir: false,
                        lba: ext_lba,
                        size: data_len,
                        raw_id: raw_id.to_vec(),
                        byte_offset_in_sector: 0,
                        udf_extents: Vec::new(),
                    });
                }
                let _ = is_multi_cont;
            }

            pos += rec_len;
        }
    }

    // Official Windows 10/11/Server ISOs (>4 GiB) use UDF Bridge where ISO9660
    // only contains a stub /README.TXT. Fall back to pure-Rust UDF 1.02/1.50 reader.
    let needs_udf = entries.len() <= 4
        && !entries.iter().any(|e| {
            let lp = e.path.to_lowercase();
            lp.starts_with("/sources")
                || lp.starts_with("/casper")
                || lp.starts_with("/apks")
                || lp == "/.alpine-release"
                || lp == "/boot.cfg"
        });
    let mut udf_extents: HashMap<String, Vec<(u32, u32)>> = HashMap::new();
    let mut udf_extents_v2: HashMap<String, Vec<(Option<u32>, u32)>> = HashMap::new();
    let final_entries = if needs_udf {
        if let Some((udf_entries, ext_map, ext_map_v2)) =
            parse_udf_bridge_entries_with_extents(&mut f, size_bytes)
        {
            if udf_entries.len() > entries.len() {
                udf_extents = ext_map;
                udf_extents_v2 = ext_map_v2;
                udf_entries
            } else {
                entries
            }
        } else {
            entries
        }
    } else {
        entries
    };

    Ok(ParsedIso {
        volume_id,
        size_bytes,
        boot_catalog_lba,
        bios_boot_lba,
        bios_boot_sectors_512,
        efi_boot_lba,
        efi_boot_sectors_512,
        entries: final_entries,
        udf_extents,
        udf_extents_v2,
    })
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// 解码 UDF OSTA CS0 dstring / dchars (compId 8 = Latin1/ASCII, 16 = UTF-16BE)
fn decode_udf_dchars(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    match raw[0] {
        8 => raw[1..].iter().map(|&b| b as char).collect(),
        16 => {
            let mut u16s = Vec::with_capacity((raw.len() - 1) / 2);
            let mut i = 1usize;
            while i + 1 < raw.len() {
                u16s.push(u16::from_be_bytes([raw[i], raw[i + 1]]));
                i += 2;
            }
            String::from_utf16_lossy(&u16s).to_string()
        }
        _ => String::from_utf8_lossy(raw).to_string(),
    }
}

#[derive(Debug, Clone)]
struct UdfFileEntryInfo {
    is_dir: bool,
    info_len: u64,
    is_inline: bool,
    inline_lba: u32,
    inline_offset: usize,
    extents: Vec<(Option<u32>, u32)>, // (Some(abs_lba) = recorded, None = sparse/unrecorded zero-fill; byte_len)
}

/// 解析 UDF File Entry (Tag 261) 或 Extended File Entry (Tag 266) 的**全部** Allocation Descriptors
/// 支持 `short_ad` / `long_ad` / `ext_ad`、多区段碎片文件（消除 >1GB 碎片 UDF 文件读取截断 Bug）及 Allocation Extent Descriptor (Tag 258) 链
fn parse_udf_file_entry(
    f: &mut File,
    size_bytes: u64,
    abs_lba: u32,
    part_start: u32,
) -> Option<UdfFileEntryInfo> {
    let mut sec = [0u8; SECTOR_SIZE];
    if (abs_lba as u64 + 1) * SECTOR_SIZE as u64 > size_bytes {
        return None;
    }
    read_sector(f, abs_lba, &mut sec).ok()?;
    let tag_id = read_u16_le(&sec, 0);
    if tag_id != 261 && tag_id != 266 {
        return None;
    }
    // ICB Tag file type at offset 16 + 11 = 27 (4 = directory, 5 = regular file)
    let file_type = sec[27];
    let is_dir = file_type == 4;
    let flags = read_u16_le(&sec, 34);
    let alloc_type = flags & 0x03; // 0 = short_ad (8B), 1 = long_ad (16B), 2 = ext_ad (20B), 3 = inline
    let (info_len, l_ea, l_ad, ad_off) = if tag_id == 261 {
        let info_len = read_u64_le(&sec, 56);
        let l_ea = read_u32_le(&sec, 168) as usize;
        let l_ad = read_u32_le(&sec, 172) as usize;
        (info_len, l_ea, l_ad, 176usize)
    } else {
        let info_len = read_u64_le(&sec, 56);
        let l_ea = read_u32_le(&sec, 208) as usize;
        let l_ad = read_u32_le(&sec, 212) as usize;
        (info_len, l_ea, l_ad, 216usize)
    };
    let start = ad_off.saturating_add(l_ea);
    if start > SECTOR_SIZE {
        return None;
    }
    if alloc_type == 3 {
        return Some(UdfFileEntryInfo {
            is_dir,
            info_len,
            is_inline: true,
            inline_lba: abs_lba,
            inline_offset: start,
            extents: Vec::new(),
        });
    }

    let ad_size: usize = match alloc_type {
        0 => 8,
        1 => 16,
        2 => 20,
        _ => return None,
    };

    let mut extents: Vec<(Option<u32>, u32)> = Vec::new();
    let mut cur_buf = sec;
    let mut cur_start = start;
    let mut cur_ad_len = l_ad.min(SECTOR_SIZE.saturating_sub(start));
    let mut aed_hops = 0usize;

    'chain: loop {
        let mut pos = cur_start;
        let end = cur_start.saturating_add(cur_ad_len).min(SECTOR_SIZE);
        let mut next_aed_lba: Option<u32> = None;

        while pos + ad_size <= end {
            let raw_len = read_u32_le(&cur_buf, pos);
            let ext_type = (raw_len >> 30) & 0x03;
            let ext_len = raw_len & 0x3FFF_FFFF;
            let rel_lba = match alloc_type {
                0 | 1 => read_u32_le(&cur_buf, pos + 4),
                2 => read_u32_le(&cur_buf, pos + 12),
                _ => 0,
            };
            pos += ad_size;

            if ext_len == 0 {
                break;
            }
            if ext_type == 3 {
                // Next Extent of Allocation Descriptors (Tag 258 AED)
                next_aed_lba = Some(part_start.saturating_add(rel_lba));
                break;
            }
            // ext_type 0 = recorded & allocated; 1 = allocated not recorded (zero-fill), 2 = unallocated/sparse (zero-fill)
            // MUST preserve ext_type 1/2 as None so subsequent recorded extents keep exact logical offsets!
            if ext_type == 0 {
                extents.push((Some(part_start.saturating_add(rel_lba)), ext_len));
            } else if ext_type == 1 || ext_type == 2 {
                extents.push((None, ext_len));
            }
            if extents.len() >= 4096 {
                break 'chain;
            }
        }

        if let Some(aed_lba) = next_aed_lba {
            aed_hops += 1;
            if aed_hops > 32 || (aed_lba as u64 + 1) * SECTOR_SIZE as u64 > size_bytes {
                break;
            }
            if read_sector(f, aed_lba, &mut cur_buf).is_err() {
                break;
            }
            if read_u16_le(&cur_buf, 0) != 258 {
                break;
            }
            // Allocation Extent Descriptor (Tag 258): lengthOfAllocationDescriptors at offset 20, ADs start at offset 24
            cur_start = 24;
            cur_ad_len = (read_u32_le(&cur_buf, 20) as usize).min(SECTOR_SIZE - 24);
        } else {
            break;
        }
    }

    if extents.is_empty() && info_len > 0 {
        return None;
    }

    Some(UdfFileEntryInfo {
        is_dir,
        info_len,
        is_inline: false,
        inline_lba: abs_lba,
        inline_offset: 0,
        extents,
    })
}

/// 从多 Allocation Descriptors 列表中按逻辑文件偏移 `file_offset` 精确读取 `want_len` 字节（支持跨碎片区段及 `None` 稀疏零填充区段）
fn read_udf_extents_slice(
    f: &mut File,
    iso_size: u64,
    extents: &[(Option<u32>, u32)],
    file_offset: u64,
    want_len: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(want_len);
    let mut logical_pos: u64 = 0;
    let target_end = file_offset.saturating_add(want_len as u64);

    for &(opt_lba, ext_len) in extents {
        let ext_len_u64 = ext_len as u64;
        let ext_end = logical_pos.saturating_add(ext_len_u64);
        if ext_end <= file_offset {
            logical_pos = ext_end;
            continue;
        }
        if logical_pos >= target_end {
            break;
        }
        let skip_in_ext = file_offset.saturating_sub(logical_pos);
        let avail_in_ext = ext_len_u64.saturating_sub(skip_in_ext);
        let need_now = ((want_len - out.len()) as u64).min(avail_in_ext) as usize;
        if need_now == 0 {
            break;
        }
        match opt_lba {
            Some(abs_lba) => {
                let phys_off = (abs_lba as u64)
                    .saturating_mul(SECTOR_SIZE as u64)
                    .saturating_add(skip_in_ext);
                if phys_off.saturating_add(need_now as u64) > iso_size {
                    return None;
                }
                let mut chunk = vec![0u8; need_now];
                f.seek(SeekFrom::Start(phys_off)).ok()?;
                f.read_exact(&mut chunk).ok()?;
                out.extend_from_slice(&chunk);
            }
            None => {
                // Unrecorded / sparse extent -> zero-filled per ECMA-167
                out.resize(out.len() + need_now, 0);
            }
        }
        logical_pos = ext_end;
        if out.len() >= want_len {
            break;
        }
    }

    if out.len() == want_len {
        Some(out)
    } else {
        None
    }
}

/// 纯 Rust 只读 UDF 1.02/1.50 Bridge 目录树解析（用于识别 Windows 10/11/Server >4GB ISO）
pub fn parse_udf_bridge_entries(f: &mut File, size_bytes: u64) -> Option<Vec<IsoEntry>> {
    parse_udf_bridge_entries_with_extents(f, size_bytes).map(|(entries, _, _)| entries)
}

#[allow(clippy::type_complexity)]
fn parse_udf_bridge_entries_with_extents(
    f: &mut File,
    size_bytes: u64,
) -> Option<(
    Vec<IsoEntry>,
    HashMap<String, Vec<(u32, u32)>>,
    HashMap<String, Vec<(Option<u32>, u32)>>,
)> {
    // 1. Anchor Volume Descriptor Pointer at sector 256 (or fallback last sector)
    let mut avdp = [0u8; SECTOR_SIZE];
    let mut found_avdp = false;
    for cand in [256u32, (size_bytes / SECTOR_SIZE as u64).saturating_sub(1) as u32] {
        if (cand as u64 + 1) * SECTOR_SIZE as u64 <= size_bytes
            && read_sector(f, cand, &mut avdp).is_ok()
            && read_u16_le(&avdp, 0) == 2
        {
            found_avdp = true;
            break;
        }
    }
    if !found_avdp {
        return None;
    }

    // 2. Main Volume Descriptor Sequence Extent (offset 16: len u32, loc u32)
    let mvds_len = read_u32_le(&avdp, 16);
    let mvds_loc = read_u32_le(&avdp, 20);
    let mvds_sectors = ((mvds_len as usize + SECTOR_SIZE - 1) / SECTOR_SIZE).min(64);
    let mut part_start: Option<u32> = None;
    let mut fsd_rel_lba: Option<u32> = None;

    let mut sec = [0u8; SECTOR_SIZE];
    for i in 0..mvds_sectors {
        let lba = mvds_loc.saturating_add(i as u32);
        if read_sector(f, lba, &mut sec).is_err() {
            break;
        }
        let tag_id = read_u16_le(&sec, 0);
        if tag_id == 8 {
            break; // Terminating Descriptor
        } else if tag_id == 5 {
            // Partition Descriptor: PartitionStartingLocation at offset 188
            part_start = Some(read_u32_le(&sec, 188));
        } else if tag_id == 6 {
            // Logical Volume Descriptor: LogicalVolumeContentsUse (long_ad) at offset 248
            fsd_rel_lba = Some(read_u32_le(&sec, 248 + 4));
        }
    }
    let part_start = part_start?;
    let fsd_abs_lba = part_start.saturating_add(fsd_rel_lba?);

    // 3. File Set Descriptor (Tag 256) -> RootDirectoryICB (long_ad) at offset 400
    read_sector(f, fsd_abs_lba, &mut sec).ok()?;
    if read_u16_le(&sec, 0) != 256 {
        return None;
    }
    let root_icb_rel = read_u32_le(&sec, 400 + 4);
    let root_fe_lba = part_start.saturating_add(root_icb_rel);

    // 4. BFS walk directory File Entries & File Identifier Descriptors (Tag 257)
    let mut entries = Vec::new();
    let mut ext_map: HashMap<String, Vec<(u32, u32)>> = HashMap::new();
    let mut ext_map_v2: HashMap<String, Vec<(Option<u32>, u32)>> = HashMap::new();
    let mut queue: VecDeque<(String, u32)> = VecDeque::new();
    let mut visited: HashSet<u32> = HashSet::new();
    queue.push_back(("/".to_string(), root_fe_lba));
    visited.insert(root_fe_lba);

    while let Some((dir_path, dir_fe_lba)) = queue.pop_front() {
        let Some(fe) = parse_udf_file_entry(f, size_bytes, dir_fe_lba, part_start) else {
            continue;
        };
        if !fe.is_dir {
            continue;
        }
        let clamped_len = (fe.info_len as usize).min(4 * 1024 * 1024);
        let dir_bytes = if fe.is_inline {
            let mut fe_sec = [0u8; SECTOR_SIZE];
            if read_sector(f, fe.inline_lba, &mut fe_sec).is_err() {
                continue;
            }
            if fe.inline_offset >= SECTOR_SIZE {
                continue;
            }
            let take = clamped_len.min(SECTOR_SIZE - fe.inline_offset);
            fe_sec[fe.inline_offset..fe.inline_offset + take].to_vec()
        } else {
            let Some(buf) = read_udf_extents_slice(f, size_bytes, &fe.extents, 0, clamped_len) else {
                continue;
            };
            buf
        };

        let mut pos = 0usize;
        while pos + 38 <= dir_bytes.len() {
            let tag = read_u16_le(&dir_bytes, pos);
            if tag != 257 {
                break;
            }
            let chars = dir_bytes[pos + 18];
            let l_fi = dir_bytes[pos + 19] as usize;
            let icb_rel = read_u32_le(&dir_bytes, pos + 20 + 4);
            let l_iu = read_u16_le(&dir_bytes, pos + 36) as usize;
            let fi_off = pos + 38 + l_iu;
            let rec_len = (38 + l_iu + l_fi + 3) & !3;
            if fi_off + l_fi > dir_bytes.len() || rec_len == 0 {
                break;
            }
            let is_parent = (chars & 0x08) != 0;
            let is_deleted = (chars & 0x04) != 0;
            let is_dir = (chars & 0x02) != 0;
            if !is_parent && !is_deleted && l_fi > 0 {
                let name = decode_udf_dchars(&dir_bytes[fi_off..fi_off + l_fi]);
                if !name.is_empty() && entries.len() < 12000 {
                    let full_path = if dir_path == "/" {
                        format!("/{}", name)
                    } else {
                        format!("{}/{}", dir_path, name)
                    };
                    let child_fe_lba = part_start.saturating_add(icb_rel);
                    if is_dir {
                        if visited.insert(child_fe_lba) {
                            entries.push(IsoEntry {
                                path: full_path.clone(),
                                is_dir: true,
                                lba: child_fe_lba,
                                size: 0,
                                raw_id: name.into_bytes(),
                                byte_offset_in_sector: 0,
                                udf_extents: Vec::new(),
                            });
                            queue.push_back((full_path, child_fe_lba));
                        }
                    } else if let Some(child_fe) =
                        parse_udf_file_entry(f, size_bytes, child_fe_lba, part_start)
                    {
                        if child_fe.is_inline {
                            entries.push(IsoEntry {
                                path: full_path,
                                is_dir: false,
                                lba: child_fe.inline_lba,
                                size: child_fe.info_len,
                                raw_id: name.into_bytes(),
                                byte_offset_in_sector: child_fe
                                    .inline_offset
                                    .min(u16::MAX as usize)
                                    as u16,
                                udf_extents: Vec::new(),
                            });
                        } else {
                            let first_lba = child_fe
                                .extents
                                .iter()
                                .find_map(|&(lba, _)| lba)
                                .unwrap_or(child_fe.inline_lba);
                            let has_multi_or_sparse = child_fe.extents.len() > 1
                                || child_fe.extents.iter().any(|(lba, _)| lba.is_none());
                            if has_multi_or_sparse {
                                let lc = full_path.to_lowercase();
                                ext_map_v2.insert(lc.clone(), child_fe.extents.clone());
                                let compat: Vec<(u32, u32)> = child_fe
                                    .extents
                                    .iter()
                                    .filter_map(|&(lba, len)| lba.map(|v| (v, len)))
                                    .collect();
                                if compat.len() > 1 {
                                    ext_map.insert(lc, compat);
                                }
                            }
                            entries.push(IsoEntry {
                                path: full_path,
                                is_dir: false,
                                lba: first_lba,
                                size: child_fe.info_len,
                                raw_id: name.into_bytes(),
                                byte_offset_in_sector: 0,
                                udf_extents: if has_multi_or_sparse {
                                    child_fe.extents
                                } else {
                                    Vec::new()
                                },
                            });
                        }
                    }
                }
            }
            pos += rec_len;
        }
    }

    if entries.is_empty() {
        None
    } else {
        Some((entries, ext_map, ext_map_v2))
    }
}

/// 纯 Rust 解析 Windows `.wim` / `.esd` 二进制头与 UTF-16LE XML 元数据，提取所有系统版本（Index / Name / DisplayName / Language）
pub fn parse_wim_editions_from_xml(xml: &str) -> Vec<OsEditionEntry> {
    let mut editions = Vec::new();
    let extract_tag = |block: &str, tag: &str| -> String {
        let open = format!("<{}>", tag);
        let close = format!("</{}>", tag);
        if let Some(s) = block.find(&open) {
            let after = &block[s + open.len()..];
            if let Some(e) = after.find(&close) {
                return after[..e].trim().to_string();
            }
        }
        String::new()
    };

    let mut search = xml;
    while let Some(idx_pos) = search.find("<IMAGE ") {
        let after_start = &search[idx_pos..];
        let Some(end_pos) = after_start.find("</IMAGE>") else {
            break;
        };
        let block = &after_start[..end_pos + 8];
        let index = if let Some(ip) = block.find("INDEX=\"") {
            let rest = &block[ip + 7..];
            rest.split('"')
                .next()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or((editions.len() + 1) as u32)
        } else {
            (editions.len() + 1) as u32
        };
        let name = extract_tag(block, "NAME");
        let display_name = {
            let d = extract_tag(block, "DISPLAYNAME");
            if d.is_empty() {
                name.clone()
            } else {
                d
            }
        };
        let default_lang = {
            let l = extract_tag(block, "DEFAULT");
            if l.is_empty() {
                "zh-CN".to_string()
            } else {
                l
            }
        };
        if !name.is_empty() || !display_name.is_empty() {
            editions.push(OsEditionEntry {
                index,
                name: if name.is_empty() {
                    display_name.clone()
                } else {
                    name
                },
                display_name,
                default_lang,
            });
        }
        search = &after_start[end_pos + 8..];
    }
    editions
}

pub fn parse_wim_editions_from_file(
    f: &mut File,
    wim_byte_offset: u64,
    wim_size: u64,
) -> Vec<OsEditionEntry> {
    if wim_size < 96 {
        return Vec::new();
    }
    let mut hdr = [0u8; 96];
    if f.seek(SeekFrom::Start(wim_byte_offset)).is_err() || f.read_exact(&mut hdr).is_err() {
        return Vec::new();
    }
    if &hdr[0..8] != b"MSWIM\0\0\0" && &hdr[0..8] != b"WLPWM\0\0\0" {
        return Vec::new();
    }
    // WIMHEADER_V1_PACKED: rhXmlData RESHDR_DISK_SHORT starts at offset 72 (24 bytes):
    //   [72..80]: size & flags in top byte [79]
    //   [80..88]: liOffset relative to start of WIM file
    let raw_size = read_u64_le(&hdr, 72) & 0x00FF_FFFF_FFFF_FFFF;
    let xml_rel_off = read_u64_le(&hdr, 80);
    if raw_size == 0 || raw_size > 4 * 1024 * 1024 || xml_rel_off.saturating_add(raw_size) > wim_size
    {
        return Vec::new();
    }
    let mut xml_bytes = vec![0u8; raw_size as usize];
    if f.seek(SeekFrom::Start(wim_byte_offset.saturating_add(xml_rel_off)))
        .is_err()
        || f.read_exact(&mut xml_bytes).is_err()
    {
        return Vec::new();
    }
    let xml_str = if xml_bytes.len() >= 2 && xml_bytes[0] == 0xFF && xml_bytes[1] == 0xFE {
        let mut u16s = Vec::with_capacity((xml_bytes.len() - 2) / 2);
        let mut i = 2usize;
        while i + 1 < xml_bytes.len() {
            u16s.push(u16::from_le_bytes([xml_bytes[i], xml_bytes[i + 1]]));
            i += 2;
        }
        String::from_utf16_lossy(&u16s).to_string()
    } else {
        String::from_utf8_lossy(&xml_bytes).to_string()
    };
    parse_wim_editions_from_xml(&xml_str)
}

fn parse_wim_editions_from_udf_extents(
    f: &mut File,
    iso_size: u64,
    extents: &[(Option<u32>, u32)],
    wim_size: u64,
) -> Vec<OsEditionEntry> {
    if wim_size < 96 {
        return Vec::new();
    }
    let Some(hdr) = read_udf_extents_slice(f, iso_size, extents, 0, 96) else {
        return Vec::new();
    };
    if &hdr[0..8] != b"MSWIM\0\0\0" && &hdr[0..8] != b"WLPWM\0\0\0" {
        return Vec::new();
    }
    let raw_size = read_u64_le(&hdr, 72) & 0x00FF_FFFF_FFFF_FFFF;
    let xml_rel_off = read_u64_le(&hdr, 80);
    if raw_size == 0
        || raw_size > 4 * 1024 * 1024
        || xml_rel_off.saturating_add(raw_size) > wim_size
    {
        return Vec::new();
    }
    let Some(xml_bytes) = read_udf_extents_slice(f, iso_size, extents, xml_rel_off, raw_size as usize)
    else {
        return Vec::new();
    };
    let xml_str = if xml_bytes.len() >= 2 && xml_bytes[0] == 0xFF && xml_bytes[1] == 0xFE {
        let mut u16s = Vec::with_capacity((xml_bytes.len() - 2) / 2);
        let mut i = 2usize;
        while i + 1 < xml_bytes.len() {
            u16s.push(u16::from_le_bytes([xml_bytes[i], xml_bytes[i + 1]]));
            i += 2;
        }
        String::from_utf16_lossy(&u16s).to_string()
    } else {
        String::from_utf8_lossy(&xml_bytes).to_string()
    };
    parse_wim_editions_from_xml(&xml_str)
}

/// 识别并分类任意本地 OS 安装 ISO（Linux / Windows 10/11/Server / VMware ESXi 7/8）
pub fn inspect_local_iso(path: &Path) -> Result<IsoInspectResult, String> {
    let parsed = parse_iso_structure(path)?;
    let mut f = File::open(path).map_err(|e| format!("打开 ISO 失败: {}", e))?;

    let find_ci = |target: &str| -> Option<&IsoEntry> {
        let t = target.to_lowercase();
        parsed.entries.iter().find(|e| !e.is_dir && e.path.to_lowercase() == t)
    };

    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    // 1. Check Windows 10 / 11 / Server ISO (/sources/install.wim | install.esd | install.swm)
    let win_wim_entry = find_ci("/sources/install.wim")
        .or_else(|| find_ci("/sources/install.esd"))
        .or_else(|| find_ci("/sources/install.swm"));
    if let Some(wim_e) = win_wim_entry {
        let editions = if let Some(exts) = parsed.udf_extents_v2.get(&wim_e.path.to_lowercase()) {
            parse_wim_editions_from_udf_extents(&mut f, parsed.size_bytes, exts, wim_e.size)
        } else {
            parse_wim_editions_from_file(&mut f, wim_e.lba as u64 * SECTOR_SIZE as u64, wim_e.size)
        };
        let pretty = editions
            .first()
            .map(|e| e.display_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if parsed.volume_id.is_empty() {
                    "Windows Setup ISO".to_string()
                } else {
                    parsed.volume_id.clone()
                }
            });
        let has_uefi = parsed.efi_boot_lba.is_some()
            || find_ci("/efi/boot/bootx64.efi").is_some()
            || find_ci("/efi/microsoft/boot/bootx64.efi").is_some();
        let detail = if editions.is_empty() {
            format!(
                "检测到 Windows 安装镜像（{}），将使用 Autounattend.xml + 单分区 FAT32/wimlib 分片引擎无人值守安装并自动开启 RDP/OpenSSH",
                wim_e.path
            )
        } else {
            format!(
                "检测到 Windows 安装镜像（含 {} 个可选版本，首项：{}），支持 Autounattend.xml 全自动装机、VirtIO 驱动注入、静态IP/VLAN、RDP 与 OpenSSH 公钥登录",
                editions.len(),
                pretty
            )
        };
        return Ok(IsoInspectResult {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            size_bytes: parsed.size_bytes,
            volume_id: parsed.volume_id,
            distro_id: "windows".to_string(),
            distro_pretty_name: pretty,
            arch: if find_ci("/efi/boot/bootaa64.efi").is_some() {
                "aarch64".to_string()
            } else {
                "x86_64".to_string()
            },
            installer_engine: "windows_unattend".to_string(),
            squashfs_paths: Vec::new(),
            kernel_path: "/sources/boot.wim".to_string(),
            initrd_path: wim_e.path.clone(),
            boot_bios: parsed.bios_boot_lba.is_some() || find_ci("/bootmgr").is_some(),
            boot_uefi: has_uefi,
            detail,
            os_family: "windows".to_string(),
            editions,
        });
    }

    // 2. Check VMware ESXi (7.0 / 8.0) ISO
    let esxi_boot_cfg = find_ci("/efi/boot/boot.cfg").or_else(|| find_ci("/boot.cfg"));
    let is_esxi = esxi_boot_cfg.is_some()
        && (find_ci("/b.b00").is_some()
            || find_ci("/k.b00").is_some()
            || find_ci("/s.vgz").is_some()
            || find_ci("/tboot.b00").is_some()
            || find_ci("/mboot.c32").is_some());
    if is_esxi {
        let mut pretty = if parsed.volume_id.is_empty() {
            "VMware ESXi".to_string()
        } else {
            parsed.volume_id.clone()
        };
        if let Some(bc) = esxi_boot_cfg {
            if let Ok(raw) = read_iso_file_bytes(&mut f, bc, 65536) {
                let text = String::from_utf8_lossy(&raw);
                for line in text.lines() {
                    if let Some(t) = line.trim().strip_prefix("title=") {
                        let cleaned = t.trim().trim_start_matches('+').trim();
                        if !cleaned.is_empty() {
                            pretty = cleaned.to_string();
                            break;
                        }
                    }
                }
            }
        }
        return Ok(IsoInspectResult {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            size_bytes: parsed.size_bytes,
            volume_id: parsed.volume_id,
            distro_id: "esxi".to_string(),
            distro_pretty_name: pretty,
            arch: "x86_64".to_string(),
            installer_engine: "esxi_kickstart".to_string(),
            squashfs_paths: Vec::new(),
            kernel_path: "/efi/boot/bootx64.efi".to_string(),
            initrd_path: esxi_boot_cfg
                .map(|e| e.path.clone())
                .unwrap_or_else(|| "/boot.cfg".to_string()),
            boot_bios: parsed.bios_boot_lba.is_some(),
            boot_uefi: parsed.efi_boot_lba.is_some() || find_ci("/efi/boot/bootx64.efi").is_some(),
            detail: "检测到 VMware ESXi 安装镜像，支持 RAM 全模块预加载 + KS.CFG %pre 自清理单盘覆盖安装与 %firstboot 自动开启 SSH/VLAN 管理网".to_string(),
            os_family: "esxi".to_string(),
            editions: Vec::new(),
        });
    }

    let mut distro_pretty = parsed.volume_id.clone();
    let mut distro_id = "linux".to_string();
    let mut arch = "x86_64".to_string();
    let vol_lc = parsed.volume_id.to_lowercase();
    if vol_lc.contains("arm64") || vol_lc.contains("aarch64") {
        arch = "aarch64".to_string();
    }

    // Try /.disk/info (Debian/Ubuntu)
    if let Some(info_e) = find_ci("/.disk/info") {
        if let Ok(b) = read_iso_file_bytes(&mut f, info_e, 4096) {
            let s = String::from_utf8_lossy(&b).trim().to_string();
            if !s.is_empty() {
                distro_pretty = s;
            }
        }
    }
    // Try /.treeinfo (RHEL/Rocky/Alma/CentOS/openEuler/Fedora)
    if let Some(ti_e) = find_ci("/.treeinfo") {
        if let Ok(b) = read_iso_file_bytes(&mut f, ti_e, 16384) {
            let s = String::from_utf8_lossy(&b);
            for line in s.lines() {
                if let Some(v) = line.strip_prefix("name =") {
                    if !v.trim().is_empty() {
                        distro_pretty = v.trim().to_string();
                    }
                } else if let Some(v) = line.strip_prefix("arch =") {
                    if !v.trim().is_empty() {
                        arch = v.trim().to_string();
                    }
                }
            }
        }
    }
    // Try /.alpine-release
    let is_alpine = find_ci("/.alpine-release").is_some();
    if is_alpine {
        if let Some(ar) = find_ci("/.alpine-release") {
            if let Ok(b) = read_iso_file_bytes(&mut f, ar, 1024) {
                distro_pretty = format!("Alpine Linux ({})", String::from_utf8_lossy(&b).trim());
            }
        }
        distro_id = "alpine".to_string();
    }

    let dp_lc = format!("{} {}", distro_pretty, vol_lc).to_lowercase();
    if distro_id == "linux" {
        if dp_lc.contains("ubuntu") {
            distro_id = "ubuntu".to_string();
        } else if dp_lc.contains("debian") {
            distro_id = "debian".to_string();
        } else if dp_lc.contains("rocky") {
            distro_id = "rocky".to_string();
        } else if dp_lc.contains("alma") {
            distro_id = "almalinux".to_string();
        } else if dp_lc.contains("openeuler") {
            distro_id = "openeuler".to_string();
        } else if dp_lc.contains("centos") {
            distro_id = "centos".to_string();
        } else if dp_lc.contains("fedora") {
            distro_id = "fedora".to_string();
        } else if dp_lc.contains("arch") {
            distro_id = "arch".to_string();
        } else if dp_lc.contains("kali") {
            distro_id = "kali".to_string();
        } else if dp_lc.contains("mint") {
            distro_id = "linuxmint".to_string();
        }
    }

    // Locate SquashFS layers (ordered for Ubuntu multi-layer live server ISOs)
    let mut squashfs_paths: Vec<String> = parsed
        .entries
        .iter()
        .filter(|e| {
            !e.is_dir && {
                let lp = e.path.to_lowercase();
                (lp.starts_with("/casper/")
                    && lp.ends_with(".squashfs")
                    && !lp.contains(".installer.")
                    && !lp.ends_with("/installer.squashfs"))
                    || lp == "/live/filesystem.squashfs"
                    || lp == "/liveos/squashfs.img"
                    || (lp.starts_with("/arch/") && lp.ends_with("/airootfs.sfs"))
                    || (lp.starts_with("/manjaro/") && lp.ends_with("/rootfs.sfs"))
            }
        })
        .map(|e| e.path.clone())
        .collect();
    squashfs_paths.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));

    // Locate kernel & initrd
    let kernel_path = [
        "/casper/vmlinuz",
        "/live/vmlinuz",
        "/images/pxeboot/vmlinuz",
        "/install.amd/vmlinuz",
        "/install.a64/vmlinuz",
        "/boot/vmlinuz-lts",
        "/boot/vmlinuz-virt",
        "/arch/boot/x86_64/vmlinuz-linux",
    ]
    .iter()
    .find_map(|p| find_ci(p).map(|e| e.path.clone()))
    .unwrap_or_default();

    let initrd_path = [
        "/casper/initrd",
        "/casper/initrd.lz",
        "/casper/initrd.gz",
        "/live/initrd.img",
        "/images/pxeboot/initrd.img",
        "/install.amd/initrd.gz",
        "/install.a64/initrd.gz",
        "/boot/initramfs-lts",
        "/boot/initramfs-virt",
        "/arch/boot/x86_64/initramfs-linux.img",
    ]
    .iter()
    .find_map(|p| find_ci(p).map(|e| e.path.clone()))
    .unwrap_or_default();

    let (installer_engine, detail) = if is_alpine {
        (
            "alpine_sys".to_string(),
            "检测到 Alpine Live ISO，支持直接通过 setup-disk/apk 离线安装到目标磁盘并写入全部初始化配置".to_string(),
        )
    } else if !squashfs_paths.is_empty() {
        (
            "squashfs_direct".to_string(),
            format!(
                "检测到 {} 个 SquashFS 系统镜像层，将使用引擎 A（SquashFS 直写 + chroot 安装 GRUB 与全量初始化，全程不掉 SSH）",
                squashfs_paths.len()
            ),
        )
    } else if find_ci("/images/pxeboot/vmlinuz").is_some()
        && (find_ci("/.treeinfo").is_some()
            || parsed.entries.iter().any(|e| {
                let lp = e.path.to_lowercase();
                lp.starts_with("/baseos") || lp.starts_with("/packages")
            }))
    {
        (
            "kickstart_kexec".to_string(),
            "检测到 RHEL/Rocky/Alma/openEuler 包仓库 ISO，将使用引擎 B（Kickstart ks.cfg + kexec 热引导无人值守安装）".to_string(),
        )
    } else if find_ci("/install.amd/vmlinuz").is_some() || find_ci("/install.a64/vmlinuz").is_some()
    {
        (
            "preseed_kexec".to_string(),
            "检测到 Debian Netinst/DVD 安装器 ISO，将使用引擎 B（Preseed preseed.cfg + kexec 热引导无人值守安装）".to_string(),
        )
    } else {
        (
            "unknown".to_string(),
            "未匹配到标准 SquashFS / Kickstart / Preseed 结构，请确认是否为标准官方安装 ISO".to_string(),
        )
    };

    Ok(IsoInspectResult {
        file_path: path.to_string_lossy().to_string(),
        file_name,
        size_bytes: parsed.size_bytes,
        volume_id: parsed.volume_id,
        distro_id,
        distro_pretty_name: if distro_pretty.is_empty() {
            "Linux OS ISO".to_string()
        } else {
            distro_pretty
        },
        arch,
        installer_engine,
        squashfs_paths,
        kernel_path,
        initrd_path,
        boot_bios: parsed.bios_boot_lba.is_some(),
        boot_uefi: parsed.efi_boot_lba.is_some(),
        detail,
        os_family: "linux".to_string(),
        editions: Vec::new(),
    })
}

// ==================== Pure-Rust USTAR Tar + Gzip (`headless.apkovl.tar.gz`) ====================

pub struct TarBuilder {
    buf: Vec<u8>,
}

impl Default for TarBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TarBuilder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn write_header(
        &mut self,
        path: &str,
        mode: u32,
        size: u64,
        typeflag: u8,
        linkname: &str,
    ) {
        let mut hdr = [0u8; 512];
        let clean = path.trim_start_matches('/');
        let name_bytes = clean.as_bytes();
        if name_bytes.len() <= 100 {
            hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        } else {
            // Split into prefix (max 155) + name (max 100)
            let split_at = clean[..clean.len().min(155)]
                .rfind('/')
                .unwrap_or(clean.len().saturating_sub(100));
            let prefix = &clean[..split_at];
            let name = &clean[split_at + 1..];
            let nb = &name.as_bytes()[..name.len().min(100)];
            let pb = &prefix.as_bytes()[..prefix.len().min(155)];
            hdr[..nb.len()].copy_from_slice(nb);
            hdr[345..345 + pb.len()].copy_from_slice(pb);
        }

        let put_oct = |h: &mut [u8], off: usize, len: usize, val: u64| {
            let s = format!("{:0width$o}\0", val, width = len - 1);
            let sb = s.as_bytes();
            let copy_len = sb.len().min(len);
            h[off..off + copy_len].copy_from_slice(&sb[..copy_len]);
        };

        put_oct(&mut hdr, 100, 8, mode as u64);
        put_oct(&mut hdr, 108, 8, 0); // uid 0
        put_oct(&mut hdr, 116, 8, 0); // gid 0
        put_oct(&mut hdr, 124, 12, size);
        put_oct(&mut hdr, 136, 12, 1735689600); // deterministic mtime
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let ln_bytes = linkname.as_bytes();
        let ln_copy = ln_bytes.len().min(100);
        hdr[157..157 + ln_copy].copy_from_slice(&ln_bytes[..ln_copy]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        hdr[265..269].copy_from_slice(b"root");
        hdr[297..301].copy_from_slice(b"root");

        let chksum: u32 = hdr.iter().map(|b| *b as u32).sum();
        let chk_str = format!("{:06o}\0 ", chksum);
        hdr[148..156].copy_from_slice(chk_str.as_bytes());
        self.buf.extend_from_slice(&hdr);
    }

    pub fn add_dir(&mut self, path: &str, mode: u32) {
        let p = if path.ends_with('/') {
            path.to_string()
        } else {
            format!("{}/", path)
        };
        self.write_header(&p, mode, 0, b'5', "");
    }

    pub fn add_file(&mut self, path: &str, mode: u32, data: &[u8]) {
        self.write_header(path, mode, data.len() as u64, b'0', "");
        self.buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (512 - rem), 0);
        }
    }

    pub fn add_symlink(&mut self, path: &str, target: &str) {
        self.write_header(path, 0o777, 0, b'2', target);
    }

    pub fn finish_gzip(mut self) -> Result<Vec<u8>, String> {
        self.buf.resize(self.buf.len() + 1024, 0);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&self.buf)
            .map_err(|e| format!("压缩 apkovl.tar.gz 失败: {}", e))?;
        enc.finish()
            .map_err(|e| format!("完成 apkovl.tar.gz 压缩失败: {}", e))
    }
}

// ==================== Pure-Rust SHA-512 Crypt (`$6$`) & CoreOS-Style 64KB Config Slot ====================

const CRYPT_B64_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crypt_b64_from_24bit(b2: u8, b1: u8, b0: u8, count: usize, out: &mut String) {
    let mut w: u32 = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..count {
        out.push(CRYPT_B64_ALPHABET[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

/// 纯 Rust 标准 POSIX/glibc/musl SHA-512 crypt (`$6$<salt>$<hash>`, 5000 rounds)
/// 严格遵循 Ulrich Drepper 规范，可被 Alpine/BusyBox/Linux `chpasswd -e` 原生验证
pub fn sha512_crypt_with_salt(password: &str, salt: &str) -> Result<String, String> {
    let salt_trimmed: String = salt
        .chars()
        .take(16)
        .filter(|c| CRYPT_B64_ALPHABET.contains(&(*c as u8)))
        .collect();
    if salt_trimmed.is_empty() {
        return Err("SHA-512 crypt 盐值无效".to_string());
    }
    let key = password.as_bytes();
    let salt_b = salt_trimmed.as_bytes();
    let key_len = key.len();
    let salt_len = salt_b.len();

    // Step 4-8: Digest B = SHA512(key || salt || key)
    let mut h_b = Sha512::new();
    h_b.update(key);
    h_b.update(salt_b);
    h_b.update(key);
    let digest_b = h_b.finalize();

    // Step 1-3, 9-12: Digest A
    let mut h_a = Sha512::new();
    h_a.update(key);
    h_a.update(salt_b);
    let mut rem = key_len;
    while rem > 64 {
        h_a.update(&digest_b[..]);
        rem -= 64;
    }
    h_a.update(&digest_b[..rem]);

    let mut cnt = key_len;
    while cnt > 0 {
        if (cnt & 1) != 0 {
            h_a.update(&digest_b[..]);
        } else {
            h_a.update(key);
        }
        cnt >>= 1;
    }
    let mut digest_a = h_a.finalize();

    // Step 13-16: Digest DP -> P sequence of length key_len
    let mut h_dp = Sha512::new();
    for _ in 0..key_len {
        h_dp.update(key);
    }
    let digest_dp = h_dp.finalize();
    let mut p_bytes = Vec::with_capacity(key_len);
    let mut p_rem = key_len;
    while p_rem > 64 {
        p_bytes.extend_from_slice(&digest_dp[..]);
        p_rem -= 64;
    }
    p_bytes.extend_from_slice(&digest_dp[..p_rem]);

    // Step 17-20: Digest DS -> S sequence of length salt_len
    let mut h_ds = Sha512::new();
    for _ in 0..(16 + digest_a[0] as usize) {
        h_ds.update(salt_b);
    }
    let digest_ds = h_ds.finalize();
    let s_bytes = &digest_ds[..salt_len];

    // Step 21: 5000 rounds
    for round in 0..5000usize {
        let mut h_c = Sha512::new();
        if (round & 1) != 0 {
            h_c.update(&p_bytes);
        } else {
            h_c.update(&digest_a[..]);
        }
        if (round % 3) != 0 {
            h_c.update(s_bytes);
        }
        if (round % 7) != 0 {
            h_c.update(&p_bytes);
        }
        if (round & 1) != 0 {
            h_c.update(&digest_a[..]);
        } else {
            h_c.update(&p_bytes);
        }
        digest_a = h_c.finalize();
    }

    // Step 22: Crypt Base64 output in exact SHA-512 permutation order
    let mut encoded = String::with_capacity(86);
    const TRIPLES: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    for (i2, i1, i0) in TRIPLES {
        crypt_b64_from_24bit(digest_a[i2], digest_a[i1], digest_a[i0], 4, &mut encoded);
    }
    crypt_b64_from_24bit(0, 0, digest_a[63], 2, &mut encoded);

    Ok(format!("$6${}${}", salt_trimmed, encoded))
}

/// 生成随机 16 字节盐值并计算纯 Rust SHA-512 crypt (`$6$...`) 密码哈希（绝不落明文）
pub fn hash_password_sha512_crypt(password: &str) -> Result<String, String> {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let salt: String = raw
        .iter()
        .map(|&b| CRYPT_B64_ALPHABET[(b as usize) % CRYPT_B64_ALPHABET.len()] as char)
        .collect();
    sha512_crypt_with_salt(password, &salt)
}

fn slot_default_true() -> bool {
    true
}

/// 写入 `/linit-cfg.bin` 槽位的严格无明文 JSON 载荷结构
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LiveIsoSlotJsonPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    root_password_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    l2_auth_token: Option<String>,
    #[serde(default)]
    ssh_authorized_keys: Vec<String>,
    #[serde(default = "slot_default_true")]
    passive_vlan_sniff: bool,
    #[serde(default)]
    vlan_allowlist: Vec<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    console_hint: Option<String>,
}

/// 将 `LiveIsoSlotConfig` 编码为 64 KiB 固定槽位帧（自动将明文密码转为 `$6$` SHA-512 哈希，绝不明文存储密码！）
pub fn encode_live_iso_config_slot(cfg: &LiveIsoSlotConfig) -> Result<(Vec<u8>, String), String> {
    let mut l2_auth_token: Option<String> = None;
    let resolved_hash = if let Some(h) = cfg
        .root_password_sha512
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if !h.starts_with('$') || h.contains('\n') || h.contains('\r') || h.contains(':') {
            return Err("root_password_sha512 格式无效（必须为 $6$.../$5$.../$y$... 等标准 crypt 哈希，禁止明文）".to_string());
        }
        Some(h.to_string())
    } else if let Some(plain) = cfg
        .root_password_plain
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        l2_auth_token = Some(crate::ops::l2_discover::compute_l2_auth_token_from_password(
            plain,
        ));
        Some(hash_password_sha512_crypt(plain)?)
    } else {
        None
    };

    let clean_keys: Vec<String> = cfg
        .ssh_authorized_keys
        .iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty() && !k.contains('\n') && !k.contains('\r'))
        .collect();
    let mut clean_vlans: Vec<u16> = cfg
        .vlan_allowlist
        .iter()
        .copied()
        .filter(|&v| v >= 1 && v <= 4094)
        .collect();
    clean_vlans.sort_unstable();
    clean_vlans.dedup();

    let payload = LiveIsoSlotJsonPayload {
        root_password_sha512: resolved_hash,
        l2_auth_token,
        ssh_authorized_keys: clean_keys,
        passive_vlan_sniff: cfg.passive_vlan_sniff,
        vlan_allowlist: clean_vlans,
        console_hint: cfg
            .console_hint
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    };

    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("序列化 /linit-cfg.bin JSON 失败: {}", e))?;
    if json_bytes.len() > LINIT_CFG_SLOT_MAX_JSON_LEN {
        return Err(format!(
            "配置槽位 JSON 载荷 ({} B) 超出 64 KiB 槽位上限 ({} B)",
            json_bytes.len(),
            LINIT_CFG_SLOT_MAX_JSON_LEN
        ));
    }

    let digest = Sha256::digest(&json_bytes);
    let sha_hex = hex::encode(digest);

    let mut slot = vec![0u8; LINIT_CFG_SLOT_SIZE];
    slot[0..32].copy_from_slice(LINIT_CFG_SLOT_MAGIC);
    slot[32..36].copy_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    slot[36..68].copy_from_slice(&digest[..]);
    slot[68..68 + json_bytes.len()].copy_from_slice(&json_bytes);
    Ok((slot, sha_hex))
}

/// 校验并解码 64 KiB `/linit-cfg.bin` 槽位字节（严格验证 Magic、长度与 SHA-256 完整性防篡改）
pub fn decode_live_iso_config_slot(slot: &[u8]) -> Result<(LiveIsoSlotConfig, String), String> {
    if slot.len() != LINIT_CFG_SLOT_SIZE {
        return Err(format!(
            "配置槽位长度无效：期望 {} 字节，实际 {} 字节",
            LINIT_CFG_SLOT_SIZE,
            slot.len()
        ));
    }
    if &slot[0..32] != LINIT_CFG_SLOT_MAGIC {
        return Err("配置槽位魔数不匹配".to_string());
    }
    let payload_len = read_u32_le(slot, 32) as usize;
    if payload_len == 0 || payload_len > LINIT_CFG_SLOT_MAX_JSON_LEN {
        return Err(format!("配置槽位 JSON 长度越界: {}", payload_len));
    }
    let expected_sha = &slot[36..68];
    let json_slice = &slot[68..68 + payload_len];
    let actual_sha = Sha256::digest(json_slice);
    if actual_sha.as_slice() != expected_sha {
        return Err("配置槽位 SHA-256 完整性校验失败（镜像槽位可能已损坏或被篡改）".to_string());
    }
    let parsed: LiveIsoSlotJsonPayload = serde_json::from_slice(json_slice)
        .map_err(|e| format!("解析配置槽位 JSON 失败: {}", e))?;
    Ok((
        LiveIsoSlotConfig {
            root_password_sha512: parsed.root_password_sha512,
            root_password_plain: None,
            ssh_authorized_keys: parsed.ssh_authorized_keys,
            passive_vlan_sniff: parsed.passive_vlan_sniff,
            vlan_allowlist: parsed.vlan_allowlist,
            console_hint: parsed.console_hint,
        },
        hex::encode(actual_sha),
    ))
}

fn scan_iso_for_slot_magic(path: &Path) -> Result<(u64, Vec<u64>), String> {
    let meta = fs::metadata(path).map_err(|e| format!("无法读取母盘 ISO 元数据: {}", e))?;
    let file_len = meta.len();
    if file_len < LINIT_CFG_SLOT_SIZE as u64 {
        return Err("母盘 ISO 体积过小，不包含 64KB 配置槽位".to_string());
    }
    let mut f = File::open(path).map_err(|e| format!("打开母盘 ISO 失败: {}", e))?;
    let magic = LINIT_CFG_SLOT_MAGIC;
    let overlap = magic.len() - 1;
    let chunk_size = 4 * 1024 * 1024;
    let mut buf = vec![0u8; chunk_size + overlap];
    let mut carry = 0usize;
    let mut file_pos: u64 = 0;
    let mut hits: Vec<u64> = Vec::new();

    loop {
        let n = f
            .read(&mut buf[carry..carry + chunk_size])
            .map_err(|e| format!("流式扫描母盘 ISO 失败: {}", e))?;
        if n == 0 {
            break;
        }
        let valid_len = carry + n;
        let window_base_off = file_pos - carry as u64;
        if valid_len >= magic.len() {
            let mut search_from = 0usize;
            while search_from + magic.len() <= valid_len {
                if let Some(rel) = buf[search_from..valid_len]
                    .windows(magic.len())
                    .position(|w| w == magic)
                {
                    let abs_off = window_base_off + (search_from + rel) as u64;
                    if hits.last().copied() != Some(abs_off) {
                        hits.push(abs_off);
                        if hits.len() >= 8 {
                            return Ok((file_len, hits));
                        }
                    }
                    search_from += rel + 1;
                } else {
                    break;
                }
            }
        }
        file_pos += n as u64;
        if valid_len >= overlap {
            buf.copy_within(valid_len - overlap..valid_len, 0);
            carry = overlap;
        } else {
            carry = valid_len;
        }
    }

    Ok((file_len, hits))
}

/// CoreOS 风格 64KB 固定槽位 `/linit-cfg.bin` 原地秒级 Patch：
/// 流式扫描母盘中 `LINIT_CFG_SLOT_MAGIC`，严格校验全盘仅唯一 1 处命中且 2048B 扇区对齐，
/// 复制或原地仅覆写该 64KB 槽位（不动目录表、El Torito、MBR/GPT 与 Secure Boot 签名链，耗时 `<50ms`）
pub fn patch_live_iso_config_slot(req: &LiveIsoSlotPatchReq) -> Result<LiveIsoSlotPatchRes, String> {
    let t0 = Instant::now();
    let base_raw = req.base_iso_path.trim();
    let out_raw = req.output_iso_path.trim();
    if base_raw.is_empty() || out_raw.is_empty() {
        return Err("base_iso_path 与 output_iso_path 均不能为空".to_string());
    }
    let base_path = PathBuf::from(base_raw);
    let out_path = PathBuf::from(out_raw);
    if !base_path.is_file() {
        return Err(format!("找不到母盘 ISO 文件: {}", base_path.display()));
    }

    let (slot_bytes, payload_sha256) = encode_live_iso_config_slot(&req.config)?;
    let (file_len, hits) = scan_iso_for_slot_magic(&base_path)?;

    if hits.is_empty() {
        return Err(
            "母盘 ISO 中未找到 LINIT_CFG_SLOT_MAGIC 64KB 配置槽位，请先使用 v0.5.0 重新制作或获取新版预置母盘"
                .to_string(),
        );
    }
    if hits.len() > 1 {
        return Err(format!(
            "安全拦截：母盘 ISO 中检测到 {} 处 LINIT_CFG_SLOT_MAGIC 命中（偏移 {:?}），必须全盘唯一 1 处命中才允许原地补丁",
            hits.len(),
            hits
        ));
    }
    let slot_offset = hits[0];
    if slot_offset % (SECTOR_SIZE as u64) != 0 {
        return Err(format!(
            "安全拦截：配置槽位偏移 {} 未按 2048B 扇区对齐，拒绝写入",
            slot_offset
        ));
    }
    if slot_offset.saturating_add(LINIT_CFG_SLOT_SIZE as u64) > file_len {
        return Err(format!(
            "安全拦截：配置槽位范围 [{}..{}] 超出 ISO 文件长度 {}",
            slot_offset,
            slot_offset.saturating_add(LINIT_CFG_SLOT_SIZE as u64),
            file_len
        ));
    }

    let same_file = match (fs::canonicalize(&base_path), fs::canonicalize(&out_path)) {
        (Ok(a), Ok(b)) => a == b,
        _ => base_path == out_path,
    };
    if !same_file {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建输出目录失败: {}", e))?;
        }
        fs::copy(&base_path, &out_path)
            .map_err(|e| format!("复制母盘 ISO 到输出路径失败: {}", e))?;
    }

    let mut target_f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&out_path)
        .map_err(|e| format!("以读写方式打开目标 ISO 失败: {}", e))?;
    target_f
        .seek(SeekFrom::Start(slot_offset))
        .map_err(|e| format!("定位配置槽位偏移 {} 失败: {}", slot_offset, e))?;
    target_f
        .write_all(&slot_bytes)
        .map_err(|e| format!("写入 64KB 配置槽位失败: {}", e))?;
    target_f
        .sync_data()
        .map_err(|e| format!("刷盘同步目标 ISO 失败: {}", e))?;

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(LiveIsoSlotPatchRes {
        output_path: out_path.to_string_lossy().to_string(),
        slot_offset,
        elapsed_ms,
        payload_sha256: payload_sha256.clone(),
        message: format!(
            "已在 {} ms 内完成 64KB 配置槽位无损补丁（偏移 0x{:X}，2048B 对齐，未改动目录表/El Torito/Secure Boot 签名链，SHA-256={}）",
            elapsed_ms,
            slot_offset,
            &payload_sha256[..12]
        ),
    })
}

/// 生成包含 OpenSSH/Dropbear、mDNS (Avahi + UDP 53535 双栈)、安全被动 VLAN 嗅探与 64KB 槽位读取逻辑的 `headless.apkovl.tar.gz`
pub fn build_apkovl_tar_gz(req: &LiveIsoBuildReq, resolved_pubkey: Option<&str>) -> Result<Vec<u8>, String> {
    let mut tar = TarBuilder::new();
    for dir in [
        "etc",
        "etc/apk",
        "etc/avahi",
        "etc/avahi/services",
        "etc/local.d",
        "etc/runlevels",
        "etc/runlevels/sysinit",
        "etc/runlevels/boot",
        "etc/runlevels/default",
        "etc/runlevels/shutdown",
        "etc/ssh",
        "etc/dropbear",
        "root",
        "root/.ssh",
        "usr",
        "usr/local",
        "usr/local/bin",
        "usr/local/libexec",
    ] {
        tar.add_dir(
            dir,
            if dir == "root" || dir == "root/.ssh" || dir == "etc/dropbear" {
                0o700
            } else {
                0o755
            },
        );
    }

    let hn_prefix = {
        let cleaned: String = req
            .hostname_prefix
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if cleaned.is_empty() {
            "linux-init-live".to_string()
        } else {
            cleaned
        }
    };

    tar.add_file(
        "etc/linux-init-live.marker",
        0o644,
        format!(
            "mode=live_installer\nversion=0.3.1\nslot_version=0.5.0\nhostname_prefix={}\nvlan_scan={}\nmdns={}\n",
            hn_prefix,
            if req.enable_vlan_scan { 1 } else { 0 },
            if req.enable_mdns { 1 } else { 0 }
        )
        .as_bytes(),
    );
    tar.add_file("etc/hostname", 0o644, format!("{}\n", hn_prefix).as_bytes());
    // Always keep initramfs etc/apk/world strictly to alpine-base so initramfs-init
    // never stalls looking for pruned/external packages before 10-linux-init-bootstrap.start runs.
    tar.add_file("etc/apk/world", 0o644, b"alpine-base\n");

    // OpenRC runlevel symlinks (minimal headless boot + local.d bootstrap which starts dropbear or sshd)
    for (rl, svcs) in [
        ("sysinit", &["devfs", "dmesg", "mdev", "hwdrivers", "modloop"][..]),
        ("boot", &["modules", "sysctl", "hostname", "bootmisc", "syslog"][..]),
        ("default", &["local"][..]),
        ("shutdown", &["mount-ro", "killprocs", "savecache"][..]),
    ] {
        for svc in svcs {
            tar.add_symlink(
                &format!("etc/runlevels/{}/{}", rl, svc),
                &format!("/etc/init.d/{}", svc),
            );
        }
    }

    let sshd_cfg = "\
# Generated by LinuxInitTool Live ISO Builder
Port 22
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication yes
PermitEmptyPasswords no
KbdInteractiveAuthentication no
AllowTcpForwarding yes
GatewayPorts no
X11Forwarding no
Subsystem sftp /usr/lib/ssh/sftp-server
VersionAddendum LinuxInitLive
";
    tar.add_file("etc/ssh/sshd_config", 0o644, sshd_cfg.as_bytes());

    if let Some(pk) = resolved_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        tar.add_file("root/.ssh/authorized_keys", 0o600, format!("{}\n", pk).as_bytes());
    }

    // Layer-2 auth token store: ONLY independent pre-shared password hash (NEVER public SSH key!)
    if !req.root_password.is_empty() {
        let pw_tok = crate::ops::l2_discover::compute_l2_auth_token_from_password(&req.root_password);
        tar.add_file(
            "etc/linux-init-l2.token",
            0o600,
            format!("PW_TOKEN={}\n", pw_tok).as_bytes(),
        );
    }

    // Zero-DHCP APIPA (169.254.x.x) zcip hook
    let zcip_hook = r#"#!/bin/sh
case "${1:-}" in
  config)
    [ -n "${ip:-}" ] && [ -n "${interface:-}" ] && ip addr replace "${ip}/16" dev "$interface" 2>/dev/null || true
    ;;
esac
exit 0
"#;
    tar.add_file("usr/local/libexec/linux-init-zcip-hook.sh", 0o755, zcip_hook.as_bytes());

    if req.enable_mdns {
        let avahi_conf = "\
[server]
use-ipv4=yes
use-ipv6=yes
enable-dbus=no
disallow-other-stacks=no
allow-point-to-point=yes

[wide-area]
enable-wide-area=no

[publish]
publish-addresses=yes
publish-hinfo=yes
publish-workstation=yes
publish-domain=yes
";
        tar.add_file("etc/avahi/avahi-daemon.conf", 0o644, avahi_conf.as_bytes());

        let avahi_svc = r#"<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="yes">%h</name>
  <service>
    <type>_linux-init._tcp</type>
    <port>22</port>
    <txt-record>mode=live_installer</txt-record>
    <txt-record>os=LinuxInitLive</txt-record>
    <txt-record>auth=default</txt-record>
  </service>
  <service>
    <type>_ssh._tcp</type>
    <port>22</port>
  </service>
</service-group>
"#;
        tar.add_file("etc/avahi/services/linux-init-live.service", 0o644, avahi_svc.as_bytes());

        let update_mdns_sh = r#"#!/bin/sh
# Updates Avahi service TXT metadata using active carrier==1 physical NICs (never blind alphabetical first NIC!)
set -u
read_dmi() {
  VAL=$(cat "/sys/class/dmi/id/$1" 2>/dev/null | tr -d '\r\n' || true)
  case "$VAL" in
    ""|"To be filled by O.E.M."|"Default string"|"None"|"System Serial Number"|"Not Specified"|"N/A") echo "" ;;
    *) echo "$VAL" ;;
  esac
}
list_carrier_phys_nics() {
  for p in /sys/class/net/*; do
    [ -d "$p" ] || continue
    d=$(basename "$p")
    case "$d" in
      lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
    esac
    [ -d "$p/wireless" ] && continue
    [ -e "$p/device" ] || continue
    [ "$(cat "$p/carrier" 2>/dev/null || echo 0)" = "1" ] && echo "$d"
  done
}
pick_active_nic() {
  _c=$(list_carrier_phys_nics | head -n1)
  if [ -n "$_c" ]; then
    echo "$_c"
    return 0
  fi
  for p in /sys/class/net/*; do
    [ -d "$p" ] || continue
    d=$(basename "$p")
    case "$d" in
      lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
    esac
    [ -d "$p/wireless" ] && continue
    [ -e "$p/device" ] && { echo "$d"; return 0; }
  done
}
HN=$(hostname 2>/dev/null || echo linux-init-live)
ACTIVE_NICS=$(list_carrier_phys_nics)
BEST_NIC=$(pick_active_nic)
MAC=""
[ -n "$BEST_NIC" ] && MAC=$(cat "/sys/class/net/${BEST_NIC}/address" 2>/dev/null || echo "")
SN=$(read_dmi product_serial)
UUID=$(read_dmi product_uuid)
VENDOR=$(read_dmi sys_vendor)
PROD=$(read_dmi product_name)
MODEL=$(printf '%s %s' "$VENDOR" "$PROD" | sed 's/^ *//;s/ *$//' | cut -c1-64)
VLANS=""
if [ -s /run/linux-init/vlan_report.tsv ]; then
  VLANS=$(awk -F'|' '{v=($3==""?"untag":$3); printf "%s%s:%s", (NR>1?",":""), v, $6}' /run/linux-init/vlan_report.tsv 2>/dev/null | cut -c1-120)
else
  for _n in $ACTIVE_NICS; do
    _v4=$(ip -4 -o addr show dev "$_n" 2>/dev/null | awk '{print $4; exit}' || true)
    [ -n "$_v4" ] && VLANS="${VLANS}${VLANS:+,}untag:${_v4}"
  done
fi
MEM_MB=$(awk '/MemTotal/ {printf "%dM", $2/1024}' /proc/meminfo 2>/dev/null || echo "")
DISKS=$(lsblk -dno NAME,SIZE 2>/dev/null | grep -Ev '^(loop|ram|zram|sr)' | tr '\n' ',' | sed 's/,$//' | cut -c1-80 || true)
HW="RAM:${MEM_MB} ${DISKS}"
SW_HINT=""
[ -f /run/linux-init/lldp_switch.txt ] && SW_HINT=$(head -n1 /run/linux-init/lldp_switch.txt 2>/dev/null | cut -c1-64)
AUTH_MODE="default"
[ -f /run/linux-init/auth_mode.txt ] && AUTH_MODE=$(head -n1 /run/linux-init/auth_mode.txt 2>/dev/null | tr -d '\r\n' || echo "default")
[ -z "$AUTH_MODE" ] && AUTH_MODE="default"

if [ -d /etc/avahi/services ]; then
  cat > /etc/avahi/services/linux-init-live.service <<EOF
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="yes">%h</name>
  <service>
    <type>_linux-init._tcp</type>
    <port>22</port>
    <txt-record>mode=live_installer</txt-record>
    <txt-record>os=LinuxInitLive</txt-record>
    <txt-record>auth=${AUTH_MODE}</txt-record>
    <txt-record>mac=${MAC}</txt-record>
    <txt-record>sn=${SN}</txt-record>
    <txt-record>uuid=${UUID}</txt-record>
    <txt-record>model=${MODEL}</txt-record>
    <txt-record>vlans=${VLANS}</txt-record>
    <txt-record>hw=${HW}</txt-record>
    <txt-record>sw=${SW_HINT}</txt-record>
  </service>
  <service>
    <type>_ssh._tcp</type>
    <port>22</port>
  </service>
</service-group>
EOF
  if command -v avahi-daemon >/dev/null 2>&1; then
    avahi-daemon --reload >/dev/null 2>&1 || (killall avahi-daemon 2>/dev/null; avahi-daemon -D >/dev/null 2>&1 || true)
  fi
fi
"#;
        tar.add_file("usr/local/bin/linux-init-update-mdns", 0o755, update_mdns_sh.as_bytes());

        // Lightweight UDP4/UDP6 53535 responder (zero python3, carrier==1 multi-NIC aware!)
        let udp_reply_sh = r#"#!/bin/sh
# Reads one UDP datagram on stdin (dd returns immediately without waiting for EOF!);
# replies using the matching carrier==1 physical NIC's own MAC & fe80:: (never blind alphabetical first NIC!)
set -u
REQ=$(dd bs=512 count=1 2>/dev/null | tr -d '\0\r\n' || true)
[ -z "$REQ" ] && exit 0

list_carrier_phys_nics() {
  for p in /sys/class/net/*; do
    [ -d "$p" ] || continue
    d=$(basename "$p")
    case "$d" in
      lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
    esac
    [ -d "$p/wireless" ] && continue
    [ -e "$p/device" ] || continue
    [ "$(cat "$p/carrier" 2>/dev/null || echo 0)" = "1" ] && echo "$d"
  done
}

pick_reply_nic() {
  # 1. If socat provides peer address, preserve %iface scope (IPv6 link-local) before falling back to routing table
  if [ -n "${SOCAT_PEERADDR:-}" ]; then
    _peer="${SOCAT_PEERADDR#[}"
    _peer="${_peer%]}"
    _rt_dev=""
    case "$_peer" in
      *%*)
        _scope="${_peer#*%}"
        if [ -n "$_scope" ]; then
          if [ -e "/sys/class/net/${_scope}" ]; then
            _rt_dev="$_scope"
          else
            # Numeric ifindex scope (e.g. fe80::1%3) -> resolve via /sys/class/net/*/ifindex
            for _np in /sys/class/net/*; do
              if [ "$(cat "$_np/ifindex" 2>/dev/null || echo '')" = "$_scope" ]; then
                _rt_dev=$(basename "$_np")
                break
              fi
            done
          fi
        fi
        ;;
    esac
    if [ -z "$_rt_dev" ]; then
      _peer_noscope="${_peer%%\%*}"
      _rt_dev=$(ip route get "$_peer_noscope" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)
    fi
    if [ -n "$_rt_dev" ] && [ ! -e "/sys/class/net/${_rt_dev}/device" ]; then
      # Unwrap VLAN subinterface (e.g. vl.100 or eth0.100) via kernel lower_* symlink to physical NIC
      for _low in "/sys/class/net/${_rt_dev}"/lower_*; do
        if [ -e "$_low" ]; then
          _rt_dev=$(basename "$(readlink -f "$_low" 2>/dev/null || echo "$_low")")
          break
        fi
      done
    fi
    if [ -n "$_rt_dev" ] && [ -e "/sys/class/net/${_rt_dev}/device" ] && [ "$(cat "/sys/class/net/${_rt_dev}/carrier" 2>/dev/null || echo 0)" = "1" ]; then
      echo "$_rt_dev"
      return 0
    fi
  fi
  # 2. Prefer carrier==1 physical NIC that already has an IPv4 lease
  for _n in $(list_carrier_phys_nics); do
    if ip -4 addr show dev "$_n" 2>/dev/null | grep -q 'inet '; then
      echo "$_n"
      return 0
    fi
  done
  # 3. Any carrier==1 physical NIC
  _c=$(list_carrier_phys_nics | head -n1)
  if [ -n "$_c" ]; then
    echo "$_c"
    return 0
  fi
  # 4. Last fallback: first physical device
  for p in /sys/class/net/*; do
    [ -e "$p/device" ] || continue
    d=$(basename "$p")
    case "$d" in
      lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
    esac
    [ -d "$p/wireless" ] && continue
    echo "$d"
    return 0
  done
}

read_dmi() {
  VAL=$(cat "/sys/class/dmi/id/$1" 2>/dev/null | tr -d '\r\n' || true)
  case "$VAL" in
    ""|"To be filled by O.E.M."|"Default string"|"None"|"System Serial Number"|"Not Specified"|"N/A") echo "" ;;
    *) echo "$VAL" ;;
  esac
}

verify_and_apply_setip() {
  _msg="$1"
  _tmac=$(echo "$_msg" | awk -F'|' '{print tolower($3)}' | tr -d ':-')
  _cidr=$(echo "$_msg" | awk -F'|' '{print $4}')
  _nonce=$(echo "$_msg" | awk -F'|' '{print $5}')
  _sig=$(echo "$_msg" | awk -F'|' '{print tolower($6)}')
  # Match target MAC across ALL carrier==1 physical NICs (not just one)
  _nic=""
  _my_mac=""
  for _cand in $(list_carrier_phys_nics); do
    _cmac=$(cat "/sys/class/net/${_cand}/address" 2>/dev/null | tr -d ':-' | tr 'A-Z' 'a-z')
    if [ "$_tmac" = "$_cmac" ]; then
      _nic="$_cand"
      _my_mac="$_cmac"
      break
    fi
  done
  [ -z "$_nic" ] && exit 0
  echo "$_cidr" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[12][0-9]|3[0-2])$' || exit 0
  [ ! -f /etc/linux-init-l2.token ] && exit 0
  _ok=0
  while IFS='=' read -r _k _tok; do
    [ "$_k" != "PW_TOKEN" ] && continue
    [ -z "$_tok" ] && continue
    _exp=$(printf 'LINIT2-SETIP|%s|%s|%s|%s' "$_tmac" "$_cidr" "$_nonce" "$_tok" | sha256sum | awk '{print $1}')
    if [ "$_exp" = "$_sig" ]; then
      _ok=1
      break
    fi
  done < /etc/linux-init-l2.token
  if [ "$_ok" = "1" ]; then
    ip addr add "$_cidr" dev "$_nic" 2>/dev/null || ip addr replace "$_cidr" dev "$_nic" 2>/dev/null || true
    printf 'LINIT2|SETIP_OK|%s|%s' "$_my_mac" "$_cidr"
  fi
}

case "$REQ" in
  LINIT2\|SETIP\|*)
    verify_and_apply_setip "$REQ"
    exit 0
    ;;
  *LINUX_INIT_DISCOVER*) ;;
  *) exit 0 ;;
esac

HN=$(hostname 2>/dev/null || echo linux-init-live)
NIC=$(pick_reply_nic)
MAC=""
FE80=""
if [ -n "$NIC" ]; then
  MAC=$(cat "/sys/class/net/${NIC}/address" 2>/dev/null || echo "")
  FE80=$(ip -6 -o addr show dev "$NIC" scope link 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || echo "")
fi
SN=$(read_dmi product_serial)
UUID=$(read_dmi product_uuid)
VENDOR=$(read_dmi sys_vendor)
PROD=$(read_dmi product_name)
MODEL=$(printf '%s %s' "$VENDOR" "$PROD" | sed 's/^ *//;s/ *$//' | cut -c1-64)
SW_HINT=""
[ -f /run/linux-init/lldp_switch.txt ] && SW_HINT=$(head -n1 /run/linux-init/lldp_switch.txt 2>/dev/null | cut -c1-64)
VLANS=""
if [ -s /run/linux-init/vlan_report.tsv ]; then
  VLANS=$(awk -F'|' '{v=($3==""?"untag":$3); printf "%s%s:%s", (NR>1?",":""), v, $6}' /run/linux-init/vlan_report.tsv 2>/dev/null | cut -c1-120)
elif [ -n "$NIC" ]; then
  VLANS=$(ip -4 -o addr show dev "$NIC" 2>/dev/null | awk '{printf "untag:%s", $4; exit}' || true)
fi
MEM_MB=$(awk '/MemTotal/ {printf "%dM", $2/1024}' /proc/meminfo 2>/dev/null || echo "")
AUTH_MODE="default"
[ -f /run/linux-init/auth_mode.txt ] && AUTH_MODE=$(head -n1 /run/linux-init/auth_mode.txt 2>/dev/null | tr -d '\r\n' || echo "default")
[ -z "$AUTH_MODE" ] && AUTH_MODE="default"
printf 'LINUX_INIT_ALIVE|%s|22|%s|%s|RAM:%s|LinuxInitLive|%s|%s|%s|%s|%s|%s' "$HN" "$MAC" "$VLANS" "$MEM_MB" "$SN" "$UUID" "$MODEL" "$SW_HINT" "$FE80" "$AUTH_MODE"
"#;
        tar.add_file("usr/local/libexec/linux-init-udp-reply.sh", 0o755, udp_reply_sh.as_bytes());

        // Zero-python dual-stack UDP4 + UDP6 53535 responder (socat primary + BusyBox udpsvd fallback)
        let udp_resp_sh = r#"#!/bin/sh
# Zero-python dual-stack UDP4 (broadcast) + UDP6 (ff02::1 link-local) 53535 responder
set -u
if command -v socat >/dev/null 2>&1; then
  socat -T 2 UDP6-RECVFROM:53535,reuseaddr,ipv6only=1,fork EXEC:/usr/local/libexec/linux-init-udp-reply.sh >/dev/null 2>&1 &
  exec socat -T 2 UDP4-RECVFROM:53535,broadcast,reuseaddr,fork EXEC:/usr/local/libexec/linux-init-udp-reply.sh
elif command -v udpsvd >/dev/null 2>&1; then
  exec udpsvd -E 0.0.0.0 53535 /usr/local/libexec/linux-init-udp-reply.sh
fi
exit 0
"#;
        tar.add_file("usr/local/bin/linux-init-udp-responder", 0o755, udp_resp_sh.as_bytes());

        // Zero-python pure passive L2 sniffer (802.1Q VLAN / LLDP / ARP / IPv6 RA via /proc/net + ip + tcpdump)
        let l2_sniff_sh = r#"#!/bin/sh
# Zero-python passive L2 sniffer: inspects kernel /proc/net, ip neigh/route, and short read-only tcpdump
# to discover 802.1Q VLAN tags & LLDP switch/port hints with 0 transmitted packets!
set -u
mkdir -p /run/linux-init
NIC="${1:-}"
if [ -z "$NIC" ]; then
  for p in /sys/class/net/*; do
    [ -e "$p/device" ] || continue
    d=$(basename "$p")
    case "$d" in
      lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
    esac
    [ -d "$p/wireless" ] && continue
    if [ "$(cat "$p/carrier" 2>/dev/null || echo 0)" = "1" ]; then
      NIC="$d"
      break
    fi
  done
fi
[ -z "$NIC" ] && exit 0

VLANS_TMP="/tmp/l2_vlans.$$"
: > "$VLANS_TMP"

# 1. Inspect existing kernel 802.1Q VLAN table (/proc/net/vlan/config)
if [ -r /proc/net/vlan/config ]; then
  awk -F'|' -v n="$NIC" 'NR>2{gsub(/ /,"",$1); gsub(/ /,"",$2); gsub(/ /,"",$3); if($3==n && $2+0>=1 && $2+0<=4094) print $2}' /proc/net/vlan/config >> "$VLANS_TMP" 2>/dev/null || true
fi

# 2. Record passive ARP & IPv6 RA / neighbor observations (zero packets transmitted)
{
  ip -6 route show dev "$NIC" 2>/dev/null | grep -i 'ra' || true
  ip -6 neigh show dev "$NIC" 2>/dev/null | head -n 16 || true
  awk -v n="$NIC" 'NR>1 && $6==n {print "ARP",$1,$4}' /proc/net/arp 2>/dev/null | head -n 16 || true
} > /run/linux-init/l2_passive_obs.txt 2>/dev/null || true

# 3. Short passive read-only tcpdump capture for 802.1Q VLAN tags & LLDP only (never fill -c budget with ARP/ICMPv6!)
if command -v tcpdump >/dev/null 2>&1; then
  CAP_OUT="/tmp/l2_cap.$$"
  if command -v timeout >/dev/null 2>&1; then
    timeout 3 tcpdump -nn -e -l -i "$NIC" -c 64 '(vlan or ether proto 0x88cc)' > "$CAP_OUT" 2>/dev/null || true
  else
    tcpdump -nn -e -l -i "$NIC" -c 32 '(vlan or ether proto 0x88cc)' > "$CAP_OUT" 2>/dev/null &
    _tpid=$!
    sleep 2
    kill "$_tpid" 2>/dev/null || true
  fi
  if [ -s "$CAP_OUT" ]; then
    awk '{
      for(i=1;i<=NF;i++){
        if($i=="vlan"){
          v=$(i+1); gsub(/[^0-9]/,"",v);
          if(v+0>=1 && v+0<=4094) print v;
        }
      }
    }' "$CAP_OUT" >> "$VLANS_TMP" 2>/dev/null || true

    # Extract LLDP System Name / Port ID if present in verbose/summary output
    SW_LINE=$(grep -i 'LLDP' "$CAP_OUT" 2>/dev/null | head -n1 | cut -c1-64 || true)
    if [ -n "$SW_LINE" ] && [ ! -s /run/linux-init/lldp_switch.txt ]; then
      echo "$SW_LINE" > /run/linux-init/lldp_switch.txt
    fi
  fi
  rm -f "$CAP_OUT"
fi

# Isolate per-NIC sniff results into l2_vlans_${NIC}.txt, then merge & deduplicate into global l2_vlans.txt
rm -f "/run/linux-init/l2_vlans_${NIC}.txt"
if [ -s "$VLANS_TMP" ]; then
  sort -nu "$VLANS_TMP" | tr '\n' ' ' | sed 's/ $/\n/' > "/run/linux-init/l2_vlans_${NIC}.txt"
fi
cat /run/linux-init/l2_vlans_*.txt 2>/dev/null | tr ' ' '\n' | awk '/^[0-9]+$/ && $1+0>=1 && $1+0<=4094' | sort -nu | tr '\n' ' ' | sed 's/ $/\n/' > /run/linux-init/l2_vlans.txt 2>/dev/null || true
[ ! -s /run/linux-init/l2_vlans.txt ] && rm -f /run/linux-init/l2_vlans.txt
rm -f "$VLANS_TMP"
exit 0
"#;
        tar.add_file("usr/local/bin/linux-init-l2-sniff", 0o755, l2_sniff_sh.as_bytes());

        // Zero-python L2 responder companion: periodically refreshes per-carrier-NIC IPv6 fe80:: presence & mDNS TXT
        let l2_resp_sh = r#"#!/bin/sh
# Carrier-NIC L2 presence helper (pure BusyBox/POSIX shell, no external interpreter required)
# Relies on dual-stack UDP4/UDP6 53535 (socat), Avahi mDNS, and IPv6 fe80:: direct SSH.
set -u
mkdir -p /run/linux-init
while true; do
  if [ -x /usr/local/bin/linux-init-update-mdns ]; then
    /usr/local/bin/linux-init-update-mdns >/dev/null 2>&1 || true
  fi
  sleep 30
done
"#;
        tar.add_file("usr/local/bin/linux-init-l2-responder", 0o755, l2_resp_sh.as_bytes());
    }

    let (dhcp_hook, vlan_scanner) = build_boot_vlan_scanner_scripts(req.vlan_scan_max);
    tar.add_file("usr/local/libexec/linux-init-dhcp-probe.sh", 0o755, dhcp_hook.as_bytes());
    tar.add_file("usr/local/bin/linux-init-vlan-scan", 0o755, vlan_scanner.as_bytes());

    // Pre-hash default root password using pure-Rust SHA-512 crypt ($6$...) — NEVER store plaintext in scripts!
    let default_root_hash = if req.root_password.is_empty() {
        String::new()
    } else {
        hash_password_sha512_crypt(&req.root_password)?
    };
    let default_root_hash_q = default_root_hash.replace('\'', "'\"'\"'");

    let bootstrap_sh = format!(
        r#"#!/bin/sh
# LinuxInitLive automatic boot bootstrap script (chmod 0700, pure POSIX shell, hashed credentials only)
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
STATE_DIR="/run/linux-init"
mkdir -p "$STATE_DIR"

list_phys_nics() {{
  for p in /sys/class/net/*; do
    [ -d "$p" ] || continue
    d=$(basename "$p")
    case "$d" in
      lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
    esac
    [ -d "$p/wireless" ] && continue
    [ -e "$p/device" ] && echo "$d"
  done
}}

list_carrier_nics() {{
  for d in $(list_phys_nics); do
    [ "$(cat "/sys/class/net/${{d}}/carrier" 2>/dev/null || echo 0)" = "1" ] && echo "$d"
  done
}}

# 1. Bring up loopback and all physical NICs first so link carrier negotiates early
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 || true
FOUND_NIC=0
for dev in $(list_phys_nics); do
  FOUND_NIC=1
  ip link set "$dev" up 2>/dev/null || true
done
if [ "$FOUND_NIC" = "1" ]; then
  for _w in 1 2 3; do
    [ -n "$(list_carrier_nics)" ] && break
    sleep 1
  done
fi

# Pick first carrier==1 physical NIC (never blind alphabetical first NIC!) for unique hostname suffix
ID_NIC=$(list_carrier_nics | head -n1)
[ -z "$ID_NIC" ] && ID_NIC=$(list_phys_nics | head -n1)
MAC_HEX="000000"
if [ -n "$ID_NIC" ]; then
  MAC_HEX=$(cat "/sys/class/net/${{ID_NIC}}/address" 2>/dev/null | tr -d ':' | tail -c 7 | head -c 6 || echo "000000")
fi
[ -z "$MAC_HEX" ] && MAC_HEX="000000"
HOST_NAME="{hn_prefix}-${{MAC_HEX}}"
echo "$HOST_NAME" > /etc/hostname
hostname "$HOST_NAME" 2>/dev/null || echo "$HOST_NAME" > /proc/sys/kernel/hostname

# 2. Ensure /etc/shells lists /bin/sh & /bin/ash (Dropbear checks valid login shell)
touch /etc/shells
grep -qx '/bin/sh' /etc/shells 2>/dev/null || echo '/bin/sh' >> /etc/shells
grep -qx '/bin/ash' /etc/shells 2>/dev/null || echo '/bin/ash' >> /etc/shells

# 3. Install core seed APKs baked inside initramfs first (guarantees Dropbear+socat even on Ventoy!)
if [ -d /linux-init-seed-apks ] && ls /linux-init-seed-apks/*.apk >/dev/null 2>&1; then
  apk add --no-network --allow-untrusted --force-non-repository /linux-init-seed-apks/*.apk >/tmp/linux-init-seed.log 2>&1 || true
fi

# 3a. Locate boot medium (/media/* case-insensitive, or fallback probe /dev/sr0 /dev/sd* /dev/nvme*)
MEDIA_ROOT=""
APK_DIR_NAME=""
for m in /media/*; do
  [ -d "$m" ] || continue
  if [ -d "$m/linux-init-apks" ]; then
    MEDIA_ROOT="$m"; APK_DIR_NAME="linux-init-apks"; break
  elif [ -d "$m/LINUX_INIT_APKS" ]; then
    MEDIA_ROOT="$m"; APK_DIR_NAME="LINUX_INIT_APKS"; break
  elif [ -d "$m/apks" ] || [ -d "$m/APKS" ]; then
    MEDIA_ROOT="$m"; break
  fi
done
if [ -z "$MEDIA_ROOT" ]; then
  mkdir -p /mnt/linux-init-media
  for dev in /dev/sr0 /dev/cdrom /dev/sd[a-z][0-9]* /dev/sd[a-z] /dev/nvme[0-9]*n[0-9]*p[0-9]*; do
    [ -b "$dev" ] || continue
    if mount -o ro "$dev" /mnt/linux-init-media 2>/dev/null; then
      if [ -f /mnt/linux-init-media/linux-init-live.marker ] || [ -f /mnt/linux-init-media/linit-cfg.bin ] || [ -d /mnt/linux-init-media/linux-init-apks ] || [ -d /mnt/linux-init-media/LINUX_INIT_APKS ]; then
        MEDIA_ROOT="/mnt/linux-init-media"
        [ -d "$MEDIA_ROOT/linux-init-apks" ] && APK_DIR_NAME="linux-init-apks"
        [ -z "$APK_DIR_NAME" ] && [ -d "$MEDIA_ROOT/LINUX_INIT_APKS" ] && APK_DIR_NAME="LINUX_INIT_APKS"
        break
      fi
      umount /mnt/linux-init-media 2>/dev/null || true
    fi
  done
fi

# 3b. Load configuration by strict priority:
#     (1) Writable USB partition linit-config.json > (2) ISO /linit-cfg.bin (SHA-256 verified) > (3) Built-in defaults
CFG_JSON_FILE=""
CFG_SOURCE="default"
USB_CFG_MNT=""

for cand in /media/*/linit-config.json "$MEDIA_ROOT/linit-config.json"; do
  if [ -n "$cand" ] && [ -f "$cand" ]; then
    CFG_JSON_FILE="$cand"
    CFG_SOURCE="usb:$cand"
    break
  fi
done

if [ -z "$CFG_JSON_FILE" ]; then
  mkdir -p /mnt/linit-usb-cfg
  # Only scan removable media (/sys/block/*/removable == 1) or explicitly labeled config volumes;
  # NEVER mount internal host data/RAID/NVMe disks!
  for _blk in /sys/block/*; do
    [ -d "$_blk" ] || continue
    _bname=$(basename "$_blk")
    case "$_bname" in
      loop*|ram*|zram*|dm-*|md*|sr*) continue ;;
    esac
    _rem=$(cat "$_blk/removable" 2>/dev/null || echo 0)
    for _cand in "/dev/${{_bname}}" "/dev/${{_bname}}"[0-9]* "/dev/${{_bname}}p"[0-9]*; do
      [ -b "$_cand" ] || continue
      _allow=0
      if [ "$_rem" = "1" ]; then
        _allow=1
      elif command -v blkid >/dev/null 2>&1; then
        _bline=$(blkid "$_cand" 2>/dev/null || true)
        case "$_bline" in
          *'LABEL="LINIT_CFG"'*|*'LABEL="LINUX_INIT_CFG"'*|*'LABEL="LINIT-CFG"'*) _allow=1 ;;
        esac
      fi
      [ "$_allow" = "1" ] || continue
      if mount -o ro "$_cand" /mnt/linit-usb-cfg 2>/dev/null; then
        if [ -f /mnt/linit-usb-cfg/linit-config.json ]; then
          (umask 077; cp -f /mnt/linit-usb-cfg/linit-config.json /tmp/linit-usb-cfg.json 2>/dev/null || true)
          chmod 600 /tmp/linit-usb-cfg.json 2>/dev/null || true
          CFG_JSON_FILE="/tmp/linit-usb-cfg.json"
          CFG_SOURCE="usb:$_cand"
          umount /mnt/linit-usb-cfg 2>/dev/null || true
          break 2
        fi
        umount /mnt/linit-usb-cfg 2>/dev/null || true
      fi
    done
  done
fi

if [ -z "$CFG_JSON_FILE" ] && [ -n "$MEDIA_ROOT" ]; then
  SLOT_FILE=""
  for sc in "$MEDIA_ROOT/linit-cfg.bin" "$MEDIA_ROOT/LINIT_CFG.BIN" "$MEDIA_ROOT/LINIT-CFG.BIN"; do
    if [ -f "$sc" ]; then
      SLOT_FILE="$sc"
      break
    fi
  done
  if [ -n "$SLOT_FILE" ]; then
    # Split magic literal into two pieces so this script itself never triggers a false double-magic hit in the ISO
    M_P1="LINIT_CFG_SLOT_V1_"
    M_P2="8F3A2C91_MAGI"
    EXP_MAGIC_HEX=$(printf '%s%s\0' "$M_P1" "$M_P2" | od -v -An -tx1 | tr -d ' \n' | tr 'A-Z' 'a-z')
    GOT_MAGIC_HEX=$(dd if="$SLOT_FILE" bs=1 count=32 2>/dev/null | od -v -An -tx1 | tr -d ' \n' | tr 'A-Z' 'a-z')
    if [ "$GOT_MAGIC_HEX" = "$EXP_MAGIC_HEX" ]; then
      SLOT_LEN=$(dd if="$SLOT_FILE" bs=1 skip=32 count=4 2>/dev/null | od -v -An -tu1 | awk '{{for(i=1;i<=NF;i++){{a[n++]=$i}}}} END{{if(n==4) print a[0]+a[1]*256+a[2]*65536+a[3]*16777216; else print 0}}')
      EXP_SHA=$(dd if="$SLOT_FILE" bs=1 skip=36 count=32 2>/dev/null | od -v -An -tx1 | tr -d ' \n' | tr 'A-Z' 'a-z')
      if [ "$SLOT_LEN" -gt 0 ] && [ "$SLOT_LEN" -le 65468 ]; then
        # Isolate umask 077 in a subshell so main shell keeps default umask 022 (avoids crashing avahi-daemon!)
        (umask 077; dd if="$SLOT_FILE" bs=68 skip=1 2>/dev/null | head -c "$SLOT_LEN" > /tmp/linit-slot.json 2>/dev/null || true)
        GOT_SHA=$(sha256sum /tmp/linit-slot.json 2>/dev/null | awk '{{print tolower($1)}}')
        if [ -n "$EXP_SHA" ] && [ "$GOT_SHA" = "$EXP_SHA" ]; then
          CFG_JSON_FILE="/tmp/linit-slot.json"
          CFG_SOURCE="iso-slot:/linit-cfg.bin"
        else
          echo "[WARN] /linit-cfg.bin SHA-256 校验失败，已拒绝加载并回退默认配置" > /dev/tty1 2>/dev/null || true
          rm -f /tmp/linit-slot.json
        fi
      fi
    fi
  fi
fi

# Zero-python POSIX awk character-by-character JSON string/array/bool/int state-machine extractor
# Correctly decodes \", \\, \/, \t, \uXXXX and OpenSSH keys containing [fe80::1] or command="..."!
json_extract() {{
  _jf="$1"
  _jkey="$2"
  _jmode="$3"
  awk -v target="$_jkey" -v mode="$_jmode" '
    function skip_ws(   c) {{
      while (p <= n) {{
        c = substr(doc, p, 1)
        if (c == " " || c == "\t" || c == "\r" || c == "\n") p++
        else break
      }}
    }}
    function hexval(h,   idx) {{
      idx = index("0123456789abcdef", tolower(h))
      return idx > 0 ? idx - 1 : -1
    }}
    function parse_str(   out, ch, esc, h1, h2, h3, h4, code) {{
      out = ""
      if (substr(doc, p, 1) != "\"") return ""
      p++
      while (p <= n) {{
        ch = substr(doc, p, 1)
        p++
        if (ch == "\"") return out
        if (ch == "\\") {{
          if (p > n) break
          esc = substr(doc, p, 1)
          p++
          if (esc == "\"" || esc == "\\" || esc == "/") out = out esc
          else if (esc == "n") out = out "\n"
          else if (esc == "r") out = out "\r"
          else if (esc == "t") out = out "\t"
          else if (esc == "b") out = out "\b"
          else if (esc == "f") out = out "\f"
          else if (esc == "u" && p + 3 <= n) {{
            h1 = hexval(substr(doc, p, 1))
            h2 = hexval(substr(doc, p + 1, 1))
            h3 = hexval(substr(doc, p + 2, 1))
            h4 = hexval(substr(doc, p + 3, 1))
            p += 4
            if (h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0) {{
              code = ((h1 * 16 + h2) * 16 + h3) * 16 + h4
              if (code >= 32 && code <= 126) out = out sprintf("%c", code)
            }}
          }} else out = out esc
        }} else {{
          out = out ch
        }}
      }}
      return out
    }}
    function skip_val(   ch, depth) {{
      skip_ws()
      ch = substr(doc, p, 1)
      if (ch == "\"") {{ parse_str(); return }}
      if (ch == "{{" || ch == "[") {{
        depth = 0
        while (p <= n) {{
          ch = substr(doc, p, 1)
          if (ch == "\"") {{ parse_str(); continue }}
          if (ch == "{{" || ch == "[") depth++
          else if (ch == "}}" || ch == "]") {{
            depth--
            p++
            if (depth <= 0) return
            continue
          }}
          p++
        }}
        return
      }}
      while (p <= n) {{
        ch = substr(doc, p, 1)
        if (ch == "," || ch == "}}" || ch == "]" || ch == " " || ch == "\t" || ch == "\r" || ch == "\n") break
        p++
      }}
    }}
    {{ doc = doc $0 "\n" }}
    END {{
      n = length(doc)
      p = 1
      if (substr(doc, 1, 3) == "\357\273\277") p = 4
      skip_ws()
      if (substr(doc, p, 1) != "{{") exit 0
      p++
      while (p <= n) {{
        skip_ws()
        if (p > n || substr(doc, p, 1) == "}}") break
        if (substr(doc, p, 1) != "\"") break
        k = parse_str()
        skip_ws()
        if (substr(doc, p, 1) != ":") break
        p++
        skip_ws()
        if (k == target) {{
          if (mode == "str") {{
            if (substr(doc, p, 1) == "\"") print parse_str()
            exit 0
          }} else if (mode == "str_arr") {{
            if (substr(doc, p, 1) == "[") {{
              p++
              while (p <= n) {{
                skip_ws()
                if (p > n || substr(doc, p, 1) == "]") break
                if (substr(doc, p, 1) == "\"") {{
                  v = parse_str()
                  if (length(v) > 0) print v
                }} else {{
                  skip_val()
                }}
                skip_ws()
                if (substr(doc, p, 1) == ",") p++
                else if (substr(doc, p, 1) == "]") break
                else break
              }}
            }}
            exit 0
          }} else if (mode == "int_arr") {{
            if (substr(doc, p, 1) == "[") {{
              p++
              while (p <= n) {{
                skip_ws()
                if (p > n || substr(doc, p, 1) == "]") break
                num = ""
                while (p <= n && substr(doc, p, 1) ~ /^[0-9]$/) {{
                  num = num substr(doc, p, 1)
                  p++
                }}
                if (length(num) > 0) print num
                else skip_val()
                skip_ws()
                if (substr(doc, p, 1) == ",") p++
                else if (substr(doc, p, 1) == "]") break
                else break
              }}
            }}
            exit 0
          }} else if (mode == "bool") {{
            if (substr(doc, p, 4) == "true") print "true"
            else if (substr(doc, p, 5) == "false") print "false"
            exit 0
          }}
          exit 0
        }} else {{
          skip_val()
        }}
        skip_ws()
        if (substr(doc, p, 1) == ",") p++
        else break
      }}
    }}
  ' "$_jf"
}}

# Apply resolved credentials & policy (using chpasswd -e with SHA-512 crypt hashes!)
ROOT_HASH='{default_root_hash_q}'
PASSIVE_VLAN="1"
VLAN_ALLOWLIST=""
CONSOLE_HINT=""

if [ -n "$CFG_JSON_FILE" ] && [ -f "$CFG_JSON_FILE" ]; then
  SLOT_HASH=$(json_extract "$CFG_JSON_FILE" "root_password_sha512" "str" 2>/dev/null | head -n1)
  SLOT_PLAIN=$(json_extract "$CFG_JSON_FILE" "root_password_plain" "str" 2>/dev/null | head -n1)
  SLOT_L2_TOK=$(json_extract "$CFG_JSON_FILE" "l2_auth_token" "str" 2>/dev/null | head -n1)
  if [ -n "$SLOT_L2_TOK" ]; then
    (umask 077; printf 'PW_TOKEN=%s\n' "$SLOT_L2_TOK" > /etc/linux-init-l2.token)
    chmod 600 /etc/linux-init-l2.token 2>/dev/null || true
  fi
  if [ -n "$SLOT_HASH" ]; then
    if [ "$SLOT_HASH" != "$ROOT_HASH" ] && [ -z "$SLOT_L2_TOK" ]; then
      # Password hash changed via slot without matching L2 token -> purge stale master ISO L2 token
      rm -f /etc/linux-init-l2.token
    fi
    ROOT_HASH="$SLOT_HASH"
  elif [ -n "$SLOT_PLAIN" ]; then
    # Legacy plaintext fallback from writable USB JSON: convert immediately via chpasswd -c sha512 and sync L2 token
    printf 'root:%s\n' "$SLOT_PLAIN" | chpasswd -c sha512 2>/dev/null || true
    passwd -u root >/dev/null 2>&1 || true
    if [ -z "$SLOT_L2_TOK" ]; then
      _usb_l2=$(printf 'linit-l2-pw|%s' "$SLOT_PLAIN" | sha256sum | awk '{{print $1}}')
      (umask 077; printf 'PW_TOKEN=%s\n' "$_usb_l2" > /etc/linux-init-l2.token)
      chmod 600 /etc/linux-init-l2.token 2>/dev/null || true
    fi
    ROOT_HASH=""
  fi
  unset SLOT_PLAIN SLOT_L2_TOK

  # Extract ssh_authorized_keys via POSIX awk JSON state machine & OVERWRITE (not append!) to allow key revocation
  KEYS_TMP="/tmp/linit-slot-keys.$$"
  (umask 077; json_extract "$CFG_JSON_FILE" "ssh_authorized_keys" "str_arr" > "$KEYS_TMP" 2>/dev/null || true)
  if [ -s "$KEYS_TMP" ]; then
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    (umask 077; awk 'length($0) > 10 && !seen[$0]++' "$KEYS_TMP" > /root/.ssh/authorized_keys)
    chmod 600 /root/.ssh/authorized_keys
  fi
  rm -f "$KEYS_TMP"

  SLOT_PASSIVE=$(json_extract "$CFG_JSON_FILE" "passive_vlan_sniff" "bool" 2>/dev/null | head -n1)
  if [ "$SLOT_PASSIVE" = "false" ]; then
    PASSIVE_VLAN="0"
  fi
  VLAN_ALLOWLIST=$(json_extract "$CFG_JSON_FILE" "vlan_allowlist" "int_arr" 2>/dev/null | tr '\n' ' ')
  CONSOLE_HINT=$(json_extract "$CFG_JSON_FILE" "console_hint" "str" 2>/dev/null | head -n1)
  rm -f /tmp/linit-slot.json /tmp/linit-usb-cfg.json
fi

if [ -n "$ROOT_HASH" ]; then
  printf 'root:%s\n' "$ROOT_HASH" | chpasswd -e 2>/dev/null || true
  passwd -u root >/dev/null 2>&1 || true
fi
DEFAULT_L2_TOK=$(printf 'linit-l2-pw|linuxinit' | sha256sum | awk '{{print $1}}')
CUR_L2_TOK=$(awk -F= '$1=="PW_TOKEN"{{print $2; exit}}' /etc/linux-init-l2.token 2>/dev/null || true)
if [ -n "$CUR_L2_TOK" ] && [ "$CUR_L2_TOK" = "$DEFAULT_L2_TOK" ]; then
  AUTH_MODE="default"
else
  AUTH_MODE="custom"
fi
echo "$AUTH_MODE" > "$STATE_DIR/auth_mode.txt"
echo "$PASSIVE_VLAN" > "$STATE_DIR/slot_passive_vlan"
[ -n "$VLAN_ALLOWLIST" ] && echo "$VLAN_ALLOWLIST" > "$STATE_DIR/slot_vlan_allowlist"
[ -n "$CONSOLE_HINT" ] && echo "$CONSOLE_HINT" > "$STATE_DIR/console_hint.txt"
echo "$CFG_SOURCE" > "$STATE_DIR/cfg_source.txt"

# 3c. Install offline APKs with full shared-library fallback bundle
if [ -n "$MEDIA_ROOT" ]; then
  if [ -n "$APK_DIR_NAME" ] && ls "$MEDIA_ROOT/$APK_DIR_NAME"/*.apk >/dev/null 2>&1; then
    APK_DIR="$MEDIA_ROOT/$APK_DIR_NAME"
    REPO_ARG=""
    [ -d "$MEDIA_ROOT/apks" ] && REPO_ARG="--repository $MEDIA_ROOT/apks"
    if ! apk add --no-network --allow-untrusted --force-non-repository $REPO_ARG "$APK_DIR"/*.apk >/tmp/linux-init-apk.log 2>&1; then
      apk add --no-network --allow-untrusted --force-non-repository "$APK_DIR"/*.apk >>/tmp/linux-init-apk.log 2>&1 || true
    fi
    if ! command -v dropbear >/dev/null 2>&1 || ! command -v wimlib-imagex >/dev/null 2>&1 || ! command -v parted >/dev/null 2>&1; then
      # Collect all shared-library APKs so per-package fallback installs NEVER fail due to missing .so dependencies!
      LIB_APKS=""
      for _lf in "$APK_DIR"/lib*.apk "$APK_DIR"/*-libs-*.apk "$APK_DIR"/musl-*.apk "$APK_DIR"/zlib-*.apk "$APK_DIR"/zstd-*.apk "$APK_DIR"/xz-*.apk "$APK_DIR"/lz4-*.apk "$APK_DIR"/lzo-*.apk "$APK_DIR"/expat-*.apk "$APK_DIR"/popt-*.apk "$APK_DIR"/ncurses-*.apk "$APK_DIR"/readline-*.apk "$APK_DIR"/openssl-*.apk "$APK_DIR"/fuse*.apk "$APK_DIR"/skalibs-*.apk "$APK_DIR"/utmps-*.apk "$APK_DIR"/efivar-*.apk "$APK_DIR"/device-mapper-*.apk "$APK_DIR"/e2fsprogs-libs-*.apk; do
        [ -f "$_lf" ] && LIB_APKS="${{LIB_APKS}} $_lf"
      done
      for pkg_pat in 'dropbear-*.apk' 'socat-*.apk' 'nbd-client-*.apk' 'sfdisk-*.apk' 'parted-*.apk' 'util-linux-misc-*.apk' 'partx-*.apk' 'wipefs-*.apk' 'dosfstools-*.apk' 'exfatprogs-*.apk' 'btrfs-progs-*.apk' 'ntfs-3g-*.apk' 'wimlib-*.apk' 'efibootmgr-*.apk' 'squashfs-tools-*.apk' 'grub-*.apk' 'tcpdump-*.apk' 'avahi-*.apk'; do
        if ls "$APK_DIR"/$pkg_pat >/dev/null 2>&1; then
          apk add --no-network --allow-untrusted --force-non-repository $LIB_APKS "$APK_DIR"/$pkg_pat >>/tmp/linux-init-apk.log 2>&1 || true
        fi
      done
    fi
  fi
  if [ -d "$MEDIA_ROOT/apks" ]; then
    apk add --no-network --repository "$MEDIA_ROOT/apks" sfdisk e2fsprogs partx >>/tmp/linux-init-apk.log 2>&1 || true
    if ! command -v dropbear >/dev/null 2>&1 && ! command -v sshd >/dev/null 2>&1; then
      apk add --no-network --repository "$MEDIA_ROOT/apks" dropbear openssh-server openssh-sftp-server >>/tmp/linux-init-apk.log 2>&1 \
        || apk add --no-network --allow-untrusted --force-non-repository "$MEDIA_ROOT"/apks/*/*.apk >>/tmp/linux-init-apk.log 2>&1 \
        || true
    fi
  fi
else
  # Diskless UEFI HTTP Boot / iPXE RAMOS mode: fetch extra APKs via HTTP manifest
  APKOVL_URL=$(tr ' ' '\n' < /proc/cmdline 2>/dev/null | awk -F= '$1=="apkovl"{{print substr($0,8); exit}}')
  if [ -n "$APKOVL_URL" ]; then
    BASE_HTTP="${{APKOVL_URL%/*}}"
    mkdir -p /tmp/netboot-apks
    if wget -q -T 5 -O /tmp/netboot-apks/manifest.txt "${{BASE_HTTP}}/apk-manifest.txt" 2>/dev/null; then
      while read -r rel_apk; do
        [ -z "$rel_apk" ] && continue
        bn=$(basename "$rel_apk")
        wget -q -T 15 -O "/tmp/netboot-apks/${{bn}}" "${{BASE_HTTP}}/${{rel_apk}}" 2>/dev/null || true
      done < /tmp/netboot-apks/manifest.txt
      if ls /tmp/netboot-apks/*.apk >/dev/null 2>&1; then
        apk add --no-network --allow-untrusted --force-non-repository /tmp/netboot-apks/*.apk >/dev/null 2>&1 || true
      fi
    fi
  fi
fi

# 3d. Fast DHCP on ALL carrier==1 physical NICs (preserves each NIC's IPv6 fe80::)
if [ "$FOUND_NIC" = "0" ]; then
  {{
    echo "=================================================================="
    echo "  [警告] 当前内核未识别到任何物理/虚拟以太网卡！"
    echo "  若为物理机/ESXi/e1000e，请改用 linux-init-live-x86_64-standard.iso"
    echo "=================================================================="
  }} > /dev/tty1 2>/dev/null || true
else
  if [ -x /usr/local/libexec/linux-init-dhcp-probe.sh ]; then
    for dev in $(list_carrier_nics); do
      if ! ip -4 addr show dev "$dev" 2>/dev/null | grep -q 'inet '; then
        if ! udhcpc -i "$dev" -n -q -t 4 -T 1 -s /usr/local/libexec/linux-init-dhcp-probe.sh >/dev/null 2>&1; then
          udhcpc -i "$dev" -t 4 -T 1 -A 3 -b -s /usr/local/libexec/linux-init-dhcp-probe.sh >/dev/null 2>&1 || true
        fi
      fi
    done
  fi
fi

# 4. Strict permissions for Dropbear & OpenSSH, then start SSH server (reverse tunnel -R enabled!)
chmod 700 /root 2>/dev/null || true
chmod 700 /root/.ssh 2>/dev/null || true
chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true
mkdir -p /etc/dropbear
chmod 700 /etc/dropbear
SSH_STATUS="MISSING"
if command -v dropbear >/dev/null 2>&1; then
  # Note: Dropbear -R auto-creates host keys; TCP port forwarding (-R reverse tunnel) is enabled
  # as long as -j and -k are NOT passed.
  dropbear -R -W 4194304 -p 22 >/dev/null 2>&1 || true
  SSH_STATUS="Dropbear READY (:22)"
elif command -v sshd >/dev/null 2>&1; then
  ssh-keygen -A >/dev/null 2>&1 || true
  /etc/init.d/sshd start >/dev/null 2>&1 || /usr/sbin/sshd >/dev/null 2>&1 || true
  SSH_STATUS="OpenSSH READY (:22)"
fi

{{
  if [ "$AUTH_MODE" = "default" ]; then
    echo "LinuxInitLive v0.5.0 ($HOST_NAME) — $SSH_STATUS (user: root, default pass: linuxinit, cfg: $CFG_SOURCE)"
  else
    echo "LinuxInitLive v0.5.0 ($HOST_NAME) — $SSH_STATUS (user: root, auth: custom, cfg: $CFG_SOURCE)"
  fi
  [ -n "$CONSOLE_HINT" ] && echo "  Console: $CONSOLE_HINT"
  ip -4 -o addr show 2>/dev/null | awk '$2!="lo"{{printf "  IPv4: %s %s\n", $2, $4}}'
  ip -6 -o addr show scope link 2>/dev/null | awk '$2!="lo"{{printf "  IPv6 L2: %s %s\n", $2, $4}}'
  [ "$FOUND_NIC" = "0" ] && echo "  [警告] 未检测到网卡驱动，物理机请改用 standard 全驱版 ISO"
  echo ""
}} > /etc/issue 2>/dev/null || true

# 5. Start safe passive VLAN & network discovery (Stage 1 = 0-packet passive sniff by default)
if [ "{enable_vlan}" = "1" ] && [ -x /usr/local/bin/linux-init-vlan-scan ]; then
  /usr/local/bin/linux-init-vlan-scan &
fi

# 6. Start mDNS (avahi-daemon) & dual-stack UDP 53535 responder for Console batch discovery
if [ "{enable_mdns}" = "1" ]; then
  if command -v avahi-daemon >/dev/null 2>&1; then
    grep -q '^avahi:' /etc/group 2>/dev/null || addgroup -S avahi 2>/dev/null || true
    grep -q '^avahi:' /etc/passwd 2>/dev/null || adduser -S -D -H -G avahi avahi 2>/dev/null || true
    mkdir -p /var/run/avahi-daemon
    chmod 755 /var/run/avahi-daemon 2>/dev/null || true
    /usr/local/bin/linux-init-update-mdns >/dev/null 2>&1 || true
    avahi-daemon -D >/dev/null 2>&1 || true
  fi
  if [ -x /usr/local/bin/linux-init-udp-responder ]; then
    nohup /usr/local/bin/linux-init-udp-responder >/dev/null 2>&1 &
  fi
  if [ -x /usr/local/bin/linux-init-l2-responder ]; then
    nohup /usr/local/bin/linux-init-l2-responder >/dev/null 2>&1 &
  fi
fi
"#,
        hn_prefix = hn_prefix,
        default_root_hash_q = default_root_hash_q,
        enable_vlan = if req.enable_vlan_scan { 1 } else { 0 },
        enable_mdns = if req.enable_mdns { 1 } else { 0 },
    );

    // Tighten bootstrap script permission to 0o700 (root-only, never world-readable!)
    tar.add_file("etc/local.d/10-linux-init-bootstrap.start", 0o700, bootstrap_sh.as_bytes());
    tar.finish_gzip()
}

// ==================== Pure-Rust Streaming ISO9660 + Rock Ridge + El Torito + Hybrid MBR Repacker ====================

#[derive(Clone)]
enum FileSource {
    InMemory(Vec<u8>),
    BaseIsoSlice { offset: u64, size: u64 },
    LocalFile { path: PathBuf, size: u64 },
}

impl FileSource {
    fn size(&self) -> u64 {
        match self {
            FileSource::InMemory(v) => v.len() as u64,
            FileSource::BaseIsoSlice { size, .. } => *size,
            FileSource::LocalFile { size, .. } => *size,
        }
    }
}

struct DirNode {
    iso_id: Vec<u8>,
    children_dirs: BTreeMap<String, DirNode>,
    children_files: BTreeMap<String, FileSource>,
}

impl DirNode {
    fn new(name: &str) -> Self {
        Self {
            iso_id: make_iso_id(name, true),
            children_dirs: BTreeMap::new(),
            children_files: BTreeMap::new(),
        }
    }

    fn insert_file(&mut self, full_path: &str, src: FileSource) {
        let parts: Vec<&str> = full_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            return;
        }
        let mut cur = self;
        for d in &parts[..parts.len() - 1] {
            cur = cur
                .children_dirs
                .entry((*d).to_string())
                .or_insert_with(|| DirNode::new(d));
        }
        cur.children_files
            .insert(parts[parts.len() - 1].to_string(), src);
    }
}

fn make_iso_id(name: &str, is_dir: bool) -> Vec<u8> {
    let mut out = String::new();
    for ch in name.chars() {
        let u = ch.to_ascii_uppercase();
        if u.is_ascii_alphanumeric() || u == '_' || (!is_dir && u == '.') {
            out.push(u);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("ITEM");
    }
    if out.len() > 28 {
        out.truncate(28);
    }
    if !is_dir {
        out.push_str(";1");
    }
    out.into_bytes()
}

/// 生成同目录内保证 100% 唯一的 ISO9660 标识符（当长文件名截断至 28 字符发生碰撞时自动附加 `_1`/`_2`... 去重后缀）
fn make_unique_iso_id(name: &str, is_dir: bool, used: &mut HashSet<Vec<u8>>) -> Vec<u8> {
    let base_raw = make_iso_id(name, is_dir);
    if used.insert(base_raw.clone()) {
        return base_raw;
    }

    let cleaned = String::from_utf8_lossy(&base_raw).to_string();
    let no_ver = cleaned.strip_suffix(";1").unwrap_or(&cleaned);
    let (stem, ext) = if !is_dir {
        if let Some(dot) = no_ver.rfind('.') {
            let ext_part = &no_ver[dot..];
            if ext_part.len() <= 8 && dot > 0 {
                (&no_ver[..dot], ext_part)
            } else {
                (no_ver, "")
            }
        } else {
            (no_ver, "")
        }
    } else {
        (no_ver, "")
    };

    for idx in 1u32..100_000 {
        let suffix = format!("_{}", idx);
        let max_stem = 28usize.saturating_sub(suffix.len() + ext.len());
        let mut cand = String::with_capacity(30);
        cand.push_str(&stem[..stem.len().min(max_stem)]);
        cand.push_str(&suffix);
        cand.push_str(ext);
        if !is_dir {
            cand.push_str(";1");
        }
        let cand_bytes = cand.into_bytes();
        if used.insert(cand_bytes.clone()) {
            return cand_bytes;
        }
    }
    base_raw
}

const MAX_ISO_DIR_RECORD_LEN: usize = 254;

fn build_rr_nm_field_bounded(name: &str, max_nm_bytes: usize) -> Vec<u8> {
    if max_nm_bytes < 6 {
        return Vec::new();
    }
    let max_name_bytes = (max_nm_bytes - 5).min(200);
    let mut cut = name.len().min(max_name_bytes);
    while cut > 0 && !name.is_char_boundary(cut) {
        cut -= 1;
    }
    if cut == 0 {
        return Vec::new();
    }
    let nb = &name.as_bytes()[..cut];
    let mut su = Vec::with_capacity(5 + nb.len());
    su.push(b'N');
    su.push(b'M');
    su.push((5 + nb.len()) as u8);
    su.push(1);
    su.push(0);
    su.extend_from_slice(nb);
    su
}

fn clamp_susp_entries_for_dir_record(su: &[u8], max_su_len: usize) -> Vec<u8> {
    if su.len() <= max_su_len {
        return su.to_vec();
    }
    let mut out = Vec::with_capacity(max_su_len);
    let mut pos = 0usize;
    while pos + 4 <= su.len() {
        let sig0 = su[pos];
        let sig1 = su[pos + 1];
        let elen = su[pos + 2] as usize;
        if elen < 4 || pos + elen > su.len() {
            break;
        }
        let avail = max_su_len.saturating_sub(out.len());
        if elen <= avail {
            out.extend_from_slice(&su[pos..pos + elen]);
        } else if sig0 == b'N' && sig1 == b'M' && elen >= 5 && avail >= 6 {
            let raw_name = &su[pos + 5..pos + elen];
            let mut cut = raw_name.len().min(avail - 5);
            if let Ok(s) = std::str::from_utf8(raw_name) {
                while cut > 0 && !s.is_char_boundary(cut) {
                    cut -= 1;
                }
            }
            if cut > 0 {
                out.push(b'N');
                out.push(b'M');
                out.push((5 + cut) as u8);
                out.push(su[pos + 3]);
                out.push(su[pos + 4]);
                out.extend_from_slice(&raw_name[..cut]);
            }
        }
        pos += elen;
    }
    out
}

/// SUSP SP (Sharing Protocol indicator) + RRIP ER (Rock Ridge 1.12 Extension Reference)
/// Required on the root directory's "." entry so GRUB 2 & Linux kernel enable Rock Ridge NM decoding!
fn build_susp_root_fields() -> Vec<u8> {
    let mut su = Vec::new();
    // SP entry: "SP", len=7, ver=1, check bytes 0xBE 0xEF, len_skp=0
    su.extend_from_slice(&[b'S', b'P', 7, 1, 0xBE, 0xEF, 0]);
    // ER entry advertising RRIP_1991A
    let ext_id = b"RRIP_1991A";
    let ext_des = b"THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS";
    let ext_src = b"PLEASE CONTACT DISC PUBLISHER FOR SPECIFICATION SOURCE.";
    let er_len = 8 + ext_id.len() + ext_des.len() + ext_src.len();
    su.extend_from_slice(&[
        b'E',
        b'R',
        er_len as u8,
        1,
        ext_id.len() as u8,
        ext_des.len() as u8,
        ext_src.len() as u8,
        1,
    ]);
    su.extend_from_slice(ext_id);
    su.extend_from_slice(ext_des);
    su.extend_from_slice(ext_src);
    su
}

/// Rock Ridge PX (POSIX file attributes, 44 bytes)
fn build_rr_px_field(is_dir: bool) -> Vec<u8> {
    let mut px = vec![0u8; 44];
    px[0] = b'P';
    px[1] = b'X';
    px[2] = 44;
    px[3] = 1;
    let mode: u32 = if is_dir { 0o040755 } else { 0o100644 };
    write_both_endian_u32(&mut px, 4, mode);
    write_both_endian_u32(&mut px, 12, if is_dir { 2 } else { 1 }); // nlink
    write_both_endian_u32(&mut px, 20, 0); // uid
    write_both_endian_u32(&mut px, 28, 0); // gid
    write_both_endian_u32(&mut px, 36, 0); // ino
    px
}

fn build_dir_record_with_su(
    lba: u32,
    size: u32,
    flags: u8,
    id: &[u8],
    su: &[u8],
) -> Vec<u8> {
    let pad_after_id = if id.len() % 2 == 0 { 1 } else { 0 };
    let base_len = 33 + id.len() + pad_after_id;
    // Dynamically clamp SUSP/RR (especially NM) so total ISO9660 directory record length NEVER exceeds 254B (u8 max even)
    let max_su_len = MAX_ISO_DIR_RECORD_LEN.saturating_sub(base_len);
    let eff_su = clamp_susp_entries_for_dir_record(su, max_su_len);
    let mut rec_len = base_len + eff_su.len();
    if rec_len % 2 != 0 {
        rec_len += 1;
    }
    debug_assert!(rec_len <= MAX_ISO_DIR_RECORD_LEN);
    let mut rec = vec![0u8; rec_len];
    rec[0] = rec_len as u8;
    rec[1] = 0; // ext attr length
    write_both_endian_u32(&mut rec, 2, lba);
    write_both_endian_u32(&mut rec, 10, size);
    // Recording date: 2025-01-01 00:00:00 UTC
    rec[18..25].copy_from_slice(&[125, 1, 1, 0, 0, 0, 0]);
    rec[25] = flags;
    rec[26] = 0;
    rec[27] = 0;
    write_both_endian_u16(&mut rec, 28, 1); // volume sequence number
    rec[32] = id.len() as u8;
    rec[33..33 + id.len()].copy_from_slice(id);
    let su_off = base_len;
    rec[su_off..su_off + eff_su.len()].copy_from_slice(&eff_su);
    rec
}

fn build_dir_record(
    lba: u32,
    size: u32,
    flags: u8,
    id: &[u8],
    rr_name: Option<&str>,
) -> Vec<u8> {
    let pad_after_id = if id.len() % 2 == 0 { 1 } else { 0 };
    let base_len = 33 + id.len() + pad_after_id;
    let mut su = build_rr_px_field((flags & 0x02) != 0);
    if let Some(name) = rr_name {
        let max_nm_bytes = MAX_ISO_DIR_RECORD_LEN.saturating_sub(base_len + su.len());
        su.extend_from_slice(&build_rr_nm_field_bounded(name, max_nm_bytes));
    }
    build_dir_record_with_su(lba, size, flags, id, &su)
}

fn pack_dir_records(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut sector_pos = 0usize;
    for r in records {
        if sector_pos + r.len() > SECTOR_SIZE {
            let pad = SECTOR_SIZE - sector_pos;
            out.resize(out.len() + pad, 0);
            sector_pos = 0;
        }
        out.extend_from_slice(r);
        sector_pos += r.len();
    }
    if sector_pos != 0 {
        out.resize(out.len() + (SECTOR_SIZE - sector_pos), 0);
    }
    if out.is_empty() {
        out.resize(SECTOR_SIZE, 0);
    }
    out
}

fn patch_syslinux_cfg(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = Vec::new();
    let mut has_timeout = false;
    for line in text.lines() {
        let up = line.trim_start().to_ascii_uppercase();
        if up.starts_with("TIMEOUT ") {
            lines.push("TIMEOUT 20".to_string());
            has_timeout = true;
        } else if up.starts_with("APPEND ") && !line.contains("usbdelay=") {
            lines.push(format!("{} usbdelay=3", line));
        } else {
            lines.push(line.to_string());
        }
    }
    if !has_timeout {
        lines.insert(0, "TIMEOUT 20".to_string());
    }
    lines.join("\n").into_bytes()
}

fn patch_grub_cfg(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = Vec::new();
    let mut has_timeout = false;
    let mut has_default = false;
    for line in text.lines() {
        let ts = line.trim_start();
        if ts.starts_with("set timeout=") {
            lines.push("set timeout=1".to_string());
            has_timeout = true;
        } else if ts.starts_with("set default=") {
            lines.push(line.to_string());
            has_default = true;
        } else if ts.starts_with("linux\t") || ts.starts_with("linux ") {
            let mut l = line.replace(" quiet", "");
            if !l.contains("console=tty0") {
                l.push_str(" console=tty0");
            }
            if !l.contains("usbdelay=") {
                l.push_str(" usbdelay=3");
            }
            lines.push(l);
        } else {
            lines.push(line.to_string());
        }
    }
    if !has_default {
        lines.insert(0, "set default=0".to_string());
    }
    if !has_timeout {
        lines.insert(0, "set timeout=1".to_string());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out.into_bytes()
}

// ==================== Joliet (UCS-2BE) Encoding & Initramfs `newc cpio.gz` Seed ====================

fn encode_joliet_id(name: &str, is_dir: bool) -> Vec<u8> {
    let suf = if is_dir { "" } else { ";1" };
    let max_u16 = if is_dir { 64usize } else { 62usize };
    let mut units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > max_u16 {
        units.truncate(max_u16);
    }
    for ch in suf.encode_utf16() {
        units.push(ch);
    }
    let mut out = Vec::with_capacity(units.len() * 2);
    for u in units {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out
}

fn encode_joliet_label(label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut units: Vec<u16> = label.encode_utf16().take(16).collect();
    while units.len() < 16 {
        units.push(0x0020);
    }
    for (i, u) in units.into_iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&u.to_be_bytes());
    }
    out
}

struct CpioNewcBuilder {
    buf: Vec<u8>,
    next_ino: u32,
}

impl CpioNewcBuilder {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            next_ino: 900_000,
        }
    }

    fn pad4(&mut self) {
        while self.buf.len() % 4 != 0 {
            self.buf.push(0);
        }
    }

    fn write_entry(&mut self, name: &str, mode: u32, data: &[u8]) {
        let clean = name.trim_start_matches('/');
        let name_bytes = clean.as_bytes();
        let namesize = name_bytes.len() + 1;
        let ino = self.next_ino;
        self.next_ino += 1;
        let hdr = format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            ino,
            mode,
            0u32,
            0u32,
            if (mode & 0o170000) == 0o040000 { 2u32 } else { 1u32 },
            1735689600u32,
            data.len() as u32,
            0u32,
            0u32,
            0u32,
            0u32,
            namesize as u32,
            0u32
        );
        self.buf.extend_from_slice(hdr.as_bytes());
        self.buf.extend_from_slice(name_bytes);
        self.buf.push(0);
        self.pad4();
        self.buf.extend_from_slice(data);
        self.pad4();
    }

    fn add_dir(&mut self, name: &str, mode: u32) {
        self.write_entry(name, 0o040000 | (mode & 0o7777), &[]);
    }

    fn add_file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.write_entry(name, 0o100000 | (mode & 0o7777), data);
    }

    fn finish_gzip(mut self) -> Result<Vec<u8>, String> {
        self.write_entry("TRAILER!!!", 0, &[]);
        while self.buf.len() % 512 != 0 {
            self.buf.push(0);
        }
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&self.buf)
            .map_err(|e| format!("压缩 initramfs seed 失败: {}", e))?;
        enc.finish()
            .map_err(|e| format!("完成 initramfs seed 压缩失败: {}", e))
    }
}

/// 从 gzipped Alpine `initramfs` 中只读提取 `/init` 脚本
fn extract_init_from_gzip_initramfs(initrd_bytes: &[u8]) -> Option<String> {
    if initrd_bytes.len() < 2 || initrd_bytes[0] != 0x1F || initrd_bytes[1] != 0x8B {
        return None;
    }
    let mut gz = MultiGzDecoder::new(initrd_bytes);
    let mut cpio = Vec::new();
    gz.read_to_end(&mut cpio).ok()?;
    let mut pos = 0usize;
    while pos + 110 <= cpio.len() {
        let magic = std::str::from_utf8(&cpio[pos..pos + 6]).ok()?;
        if magic != "070701" && magic != "070702" {
            return None;
        }
        let filesize = usize::from_str_radix(std::str::from_utf8(&cpio[pos + 54..pos + 62]).ok()?, 16).ok()?;
        let namesize = usize::from_str_radix(std::str::from_utf8(&cpio[pos + 94..pos + 102]).ok()?, 16).ok()?;
        if pos + 110 + namesize > cpio.len() {
            return None;
        }
        let name = std::str::from_utf8(&cpio[pos + 110..pos + 110 + namesize])
            .ok()?
            .trim_end_matches('\0');
        if name == "TRAILER!!!" {
            break;
        }
        let data_start = (pos + 110 + namesize + 3) & !3;
        let data_end = data_start.saturating_add(filesize);
        if data_end > cpio.len() {
            return None;
        }
        if name == "init" {
            return String::from_utf8(cpio[data_start..data_end].to_vec()).ok();
        }
        pos = (data_end + 3) & !3;
    }
    None
}

/// 为 Alpine `initramfs` 构造追加式 `newc cpio.gz` 兜底种子（含 fallback apkovl + Dropbear/socat 离线包 + 最小 /init 兜底钩子）
fn build_initramfs_seed_cpio_gz(
    base_initrd: &[u8],
    apkovl_gz: &[u8],
    seed_apks: &[(String, Vec<u8>)],
) -> Result<Vec<u8>, String> {
    let mut cpio = CpioNewcBuilder::new();
    cpio.add_file("linux-init-fallback.apkovl.tar.gz", 0o644, apkovl_gz);
    if !seed_apks.is_empty() {
        cpio.add_dir("linux-init-seed-apks", 0o755);
        for (fname, data) in seed_apks {
            cpio.add_file(&format!("linux-init-seed-apks/{}", fname), 0o644, data);
        }
    }

    if let Some(orig_init) = extract_init_from_gzip_initramfs(base_initrd) {
        let mut patched = orig_init;
        let mut changed = false;

        let anchor_ovl = "if [ -e \"$ROOT\"/tmp/apkovls ]; then\n\t\tovl=$(head -n 1 \"$ROOT\"/tmp/apkovls)\n\tfi";
        if patched.contains(anchor_ovl) {
            let repl = "if [ -s \"$ROOT\"/tmp/apkovls ]; then\n\t\tovl=$(head -n 1 \"$ROOT\"/tmp/apkovls)\n\tfi\n\tif [ ! -f \"$ovl\" ] && [ -f /linux-init-fallback.apkovl.tar.gz ]; then\n\t\tovl=/linux-init-fallback.apkovl.tar.gz\n\tfi";
            patched = patched.replacen(anchor_ovl, repl, 1);
            changed = true;
        }

        let anchor_switch = "# switch over to new root";
        if patched.contains(anchor_switch) {
            let repl = "if [ -d /linux-init-seed-apks ]; then\n\tmkdir -p \"$sysroot/linux-init-seed-apks\"\n\tcp -f /linux-init-seed-apks/*.apk \"$sysroot/linux-init-seed-apks/\" 2>/dev/null || true\nfi\n\n# switch over to new root";
            patched = patched.replacen(anchor_switch, repl, 1);
            changed = true;
        }

        if changed {
            cpio.add_file("init", 0o755, patched.as_bytes());
        }
    }

    cpio.finish_gzip()
}

fn update_isolinux_boot_info_table(isolinux_bytes: &mut [u8], new_lba_2048: u32) {
    if isolinux_bytes.len() < 64 {
        return;
    }
    let len = isolinux_bytes.len() as u32;
    // Checksum of 32-bit LE words from byte 64 to end
    let mut csum: u32 = 0;
    let mut i = 64usize;
    while i < isolinux_bytes.len() {
        let mut w = [0u8; 4];
        let avail = (isolinux_bytes.len() - i).min(4);
        w[..avail].copy_from_slice(&isolinux_bytes[i..i + avail]);
        csum = csum.wrapping_add(u32::from_le_bytes(w));
        i += 4;
    }
    isolinux_bytes[8..12].copy_from_slice(&16u32.to_le_bytes()); // bi_pvd
    isolinux_bytes[12..16].copy_from_slice(&new_lba_2048.to_le_bytes()); // bi_file
    isolinux_bytes[16..20].copy_from_slice(&len.to_le_bytes()); // bi_length
    isolinux_bytes[20..24].copy_from_slice(&csum.to_le_bytes()); // bi_csum
    isolinux_bytes[24..64].fill(0);
}

fn build_el_torito_catalog(
    bios_lba: Option<u32>,
    bios_sectors_512: u16,
    bios_media_type: u8,
    efi_lba: Option<u32>,
    efi_sectors_512: u16,
) -> Vec<u8> {
    let mut cat = vec![0u8; SECTOR_SIZE];
    // Validation Entry (offset 0..32)
    // Pure-EFI ISO MUST set Platform ID = 0xEF BEFORE computing Validation Entry checksum!
    cat[0] = 0x01; // Header ID
    cat[1] = if bios_lba.is_none() && efi_lba.is_some() {
        0xEF // UEFI
    } else {
        0x00 // 80x86 BIOS
    };
    cat[4..28].copy_from_slice(b"LinuxInitTool\0\0\0\0\0\0\0\0\0\0\0");
    cat[30] = 0x55;
    cat[31] = 0xAA;
    let mut sum: u16 = 0;
    for i in (0..32).step_by(2) {
        if i == 28 {
            continue;
        }
        sum = sum.wrapping_add(u16::from_le_bytes([cat[i], cat[i + 1]]));
    }
    let chk = (0u16).wrapping_sub(sum);
    cat[28..30].copy_from_slice(&chk.to_le_bytes());

    // Initial/Default Entry (offset 32..64)
    let mut off = 64usize;
    if let Some(blba) = bios_lba {
        cat[32] = 0x88; // Bootable
        cat[33] = bios_media_type; // 0x00 = No emulation (isolinux.bin), 0x02 = 1.44MB floppy emulation
        let load_cnt = if bios_media_type == 0x02 {
            1u16
        } else {
            bios_sectors_512.max(4)
        };
        cat[38..40].copy_from_slice(&load_cnt.to_le_bytes());
        cat[40..44].copy_from_slice(&blba.to_le_bytes());
    } else if let Some(elba) = efi_lba {
        cat[32] = 0x88;
        cat[33] = 0x00;
        cat[38..40].copy_from_slice(&efi_sectors_512.to_le_bytes());
        cat[40..44].copy_from_slice(&elba.to_le_bytes());
        return cat;
    }

    if let Some(elba) = efi_lba {
        // Section Header (final section = 0x91, platform = 0xEF EFI)
        cat[off] = 0x91;
        cat[off + 1] = 0xEF;
        cat[off + 2..off + 4].copy_from_slice(&1u16.to_le_bytes());
        off += 32;
        // Section Entry (EFI boot image)
        cat[off] = 0x88;
        cat[off + 1] = 0x00;
        cat[off + 6..off + 8].copy_from_slice(&efi_sectors_512.to_le_bytes());
        cat[off + 8..off + 12].copy_from_slice(&elba.to_le_bytes());
    }

    cat
}

fn stream_copy_slice<W: Write>(
    src_file: &mut File,
    offset: u64,
    size: u64,
    out: &mut W,
    hasher: &mut Sha256,
) -> Result<(), String> {
    src_file
        .seek(SeekFrom::Start(offset))
        .map_err(|e| format!("读取源 ISO 偏移失败: {}", e))?;
    let mut rem = size;
    let mut buf = vec![0u8; 1024 * 1024];
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        let n = src_file
            .read(&mut buf[..want])
            .map_err(|e| format!("读取源数据失败: {}", e))?;
        if n == 0 {
            return Err("源 ISO/Payload 文件意外提前结束".to_string());
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("写入输出 ISO 失败: {}", e))?;
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    Ok(())
}

/// 判断基础 Alpine ISO 中某个文件在无损极致瘦身模式下是否可安全剔除
fn should_prune_in_slim_mode(entry_path: &str, has_bundled_dropbear: bool) -> bool {
    let lc = entry_path.to_lowercase();
    // 1. Strip kernel symbol debug tables (~5 MB)
    if lc.starts_with("/boot/system.map") {
        return true;
    }
    // 2. Whitelist-prune bloated/duplicate APKs inside /apks/
    if lc.starts_with("/apks/") && lc.ends_with(".apk") {
        let fname = lc.rsplit('/').next().unwrap_or(&lc);
        let drop_prefixes = [
            "linux-virt-",
            "linux-lts-",
            "linux-edge-",
            "linux-firmware",
            "xtables-addons-",
            "dahdi-",
            "zfs-",
            "wpa_supplicant-",
            "wireless-tools-",
            "wireless-regdb-",
            "iw-",
            "ppp-",
            "usb-modeswitch-",
            "chrony-",
            "syslinux-",
            "xen-",
            "man-pages-",
            "docs-",
            "vim-",
            "nano-",
        ];
        if drop_prefixes.iter().any(|p| fname.starts_with(p)) {
            return true;
        }
        // Only drop openssh (~3.5 MB) when lightweight dropbear (~180 KB) is bundled!
        if has_bundled_dropbear && fname.starts_with("openssh") {
            return true;
        }
    }
    false
}

/// 通用纯 Rust 流式 ISO9660 + Rock Ridge + Joliet Level 3 + El Torito (+ 可选 Hybrid MBR) 写入器
fn write_iso9660_tree_to_file(
    root: DirNode,
    mut base_file: Option<&mut File>,
    mut sys_area: Vec<u8>,
    bios_boot_rel_path: Option<&str>,
    efi_boot_rel_path: Option<&str>,
    effective_volume_label: &str,
    output_iso_path: &Path,
) -> Result<(u64, String), String> {
    // Flatten directory list in strict ECMA-119 BFS order (level -> parent -> sorted name)
    // Required by Windows cdfs.sys Joliet Path Table lookup and Rufus/UltraISO extraction!
    struct FlatDir {
        path: String,
        iso_id: Vec<u8>,
        joliet_id: Vec<u8>,
        parent_idx: usize,
        child_dir_indices: Vec<usize>,
        files: Vec<(String, Vec<u8>, Vec<u8>, FileSource)>,
        lba: u32,
        dir_size: u32,
        j_lba: u32,
        j_dir_size: u32,
    }

    let mut dirs: Vec<FlatDir> = Vec::new();
    let mut bfs_queue: VecDeque<(usize, String, Vec<u8>, DirNode)> = VecDeque::new();
    bfs_queue.push_back((0, "/".to_string(), vec![0x00], root));

    while let Some((parent_idx, full_path, assigned_iso_id, node)) = bfs_queue.pop_front() {
        let my_idx = dirs.len();
        let base_name = if my_idx == 0 {
            ""
        } else {
            full_path.rsplit('/').next().unwrap_or("")
        };
        let DirNode {
            iso_id: _orig_id,
            children_dirs,
            children_files,
        } = node;

        // Per-directory unique ISO9660 identifier allocator (eliminates truncate(28) collisions!)
        let mut used_ids: HashSet<Vec<u8>> = HashSet::new();
        let mut queued_children: Vec<(String, Vec<u8>, DirNode)> =
            Vec::with_capacity(children_dirs.len());
        for (cname, cnode) in children_dirs {
            let unique_dir_id = make_unique_iso_id(&cname, true, &mut used_ids);
            queued_children.push((cname, unique_dir_id, cnode));
        }

        let files: Vec<(String, Vec<u8>, Vec<u8>, FileSource)> = children_files
            .into_iter()
            .map(|(n, s)| {
                let iso_id = make_unique_iso_id(&n, false, &mut used_ids);
                let joliet_id = encode_joliet_id(&n, false);
                (n, iso_id, joliet_id, s)
            })
            .collect();

        dirs.push(FlatDir {
            path: full_path.clone(),
            iso_id: if my_idx == 0 { vec![0x00] } else { assigned_iso_id },
            joliet_id: if my_idx == 0 {
                vec![0x00]
            } else {
                encode_joliet_id(base_name, true)
            },
            parent_idx,
            child_dir_indices: Vec::new(),
            files,
            lba: 0,
            dir_size: 0,
            j_lba: 0,
            j_dir_size: 0,
        });
        if my_idx != 0 {
            dirs[parent_idx].child_dir_indices.push(my_idx);
        }
        // BTreeMap keeps children sorted alphabetically by name
        for (cname, unique_dir_id, cnode) in queued_children {
            let child_path = if full_path == "/" {
                format!("/{}", cname)
            } else {
                format!("{}/{}", full_path, cname)
            };
            bfs_queue.push_back((my_idx, child_path, unique_dir_id, cnode));
        }
    }

    // Precompute exact path table sector counts for both ISO9660 and Joliet
    let iso_pt_raw_len: usize = dirs
        .iter()
        .map(|d| 8 + d.iso_id.len() + (d.iso_id.len() % 2))
        .sum();
    let iso_pt_sectors = ((iso_pt_raw_len + SECTOR_SIZE - 1) / SECTOR_SIZE).max(1) as u32;
    let joliet_pt_raw_len: usize = dirs
        .iter()
        .map(|d| 8 + d.joliet_id.len() + (d.joliet_id.len() % 2))
        .sum();
    let joliet_pt_sectors = ((joliet_pt_raw_len + SECTOR_SIZE - 1) / SECTOR_SIZE).max(1) as u32;

    let pvd_lba = 16u32;
    let boot_rec_lba = 17u32;
    let svd_lba = 18u32;
    let vdst_lba = 19u32;
    let l_path_lba = 20u32;
    let m_path_lba = l_path_lba + iso_pt_sectors;
    let j_l_path_lba = m_path_lba + iso_pt_sectors;
    let j_m_path_lba = j_l_path_lba + joliet_pt_sectors;
    let boot_cat_lba = j_m_path_lba + joliet_pt_sectors;

    // Pass 1a: assign exact LBAs to ISO9660+RockRidge directory sectors
    let mut cur_lba = boot_cat_lba + 1;
    let root_susp = {
        let mut s = build_susp_root_fields();
        s.extend_from_slice(&build_rr_px_field(true));
        s
    };
    for i in 0..dirs.len() {
        let mut recs = Vec::new();
        if i == 0 {
            recs.push(build_dir_record_with_su(0, 0, 0x02, &[0x00], &root_susp));
        } else {
            recs.push(build_dir_record(0, 0, 0x02, &[0x00], None));
        }
        recs.push(build_dir_record(0, 0, 0x02, &[0x01], None));
        for &ci in &dirs[i].child_dir_indices {
            let cname = dirs[ci].path.rsplit('/').next().unwrap_or("");
            recs.push(build_dir_record(0, 0, 0x02, &dirs[ci].iso_id, Some(cname)));
        }
        for (fname, f_iso_id, _f_j_id, f_src) in &dirs[i].files {
            let fsz = f_src.size();
            if fsz <= 0xFFFF_FFFF {
                recs.push(build_dir_record(0, fsz as u32, 0x00, f_iso_id, Some(fname)));
            } else {
                let max_ext: u64 = 0xFFFF_F800;
                let mut rem = fsz;
                while rem > max_ext {
                    recs.push(build_dir_record(0, max_ext as u32, 0x80, f_iso_id, Some(fname)));
                    rem -= max_ext;
                }
                recs.push(build_dir_record(0, rem as u32, 0x00, f_iso_id, Some(fname)));
            }
        }
        let packed = pack_dir_records(&recs);
        dirs[i].lba = cur_lba;
        dirs[i].dir_size = packed.len() as u32;
        cur_lba += (packed.len() / SECTOR_SIZE) as u32;
    }

    // Pass 1b: assign exact LBAs to Joliet UCS-2BE directory sectors (no SUSP/RR needed)
    for i in 0..dirs.len() {
        let mut recs = Vec::new();
        recs.push(build_dir_record_with_su(0, 0, 0x02, &[0x00], &[]));
        recs.push(build_dir_record_with_su(0, 0, 0x02, &[0x01], &[]));
        for &ci in &dirs[i].child_dir_indices {
            recs.push(build_dir_record_with_su(0, 0, 0x02, &dirs[ci].joliet_id, &[]));
        }
        for (_fname, _f_iso_id, f_j_id, f_src) in &dirs[i].files {
            let fsz = f_src.size();
            if fsz <= 0xFFFF_FFFF {
                recs.push(build_dir_record_with_su(0, fsz as u32, 0x00, f_j_id, &[]));
            } else {
                let max_ext: u64 = 0xFFFF_F800;
                let mut rem = fsz;
                while rem > max_ext {
                    recs.push(build_dir_record_with_su(0, max_ext as u32, 0x80, f_j_id, &[]));
                    rem -= max_ext;
                }
                recs.push(build_dir_record_with_su(0, rem as u32, 0x00, f_j_id, &[]));
            }
        }
        let packed = pack_dir_records(&recs);
        dirs[i].j_lba = cur_lba;
        dirs[i].j_dir_size = packed.len() as u32;
        cur_lba += (packed.len() / SECTOR_SIZE) as u32;
    }

    // Pass 2: assign exact LBAs to all file extents (shared between ISO9660+RR and Joliet!)
    // Every file extent begins at cur_lba * 2048 -> strictly 2048B sector aligned!
    struct FileExtent {
        lba: u32,
        src: FileSource,
        padded_len: u64,
    }
    let mut extents: Vec<FileExtent> = Vec::new();
    let mut file_first_lba: HashMap<(usize, usize), u32> = HashMap::new();
    let mut new_bios_lba: Option<u32> = None;
    let mut new_bios_sz: u64 = 0;
    let mut new_efi_lba: Option<u32> = None;
    let mut new_efi_sz: u64 = 0;

    for di in 0..dirs.len() {
        for fi in 0..dirs[di].files.len() {
            let fname = dirs[di].files[fi].0.clone();
            let full_p = if dirs[di].path == "/" {
                format!("/{}", fname)
            } else {
                format!("{}/{}", dirs[di].path, fname)
            };
            let src = dirs[di].files[fi].3.clone();
            let sz = src.size();
            let sectors = ((sz + SECTOR_SIZE as u64 - 1) / SECTOR_SIZE as u64).max(1);
            let flba = cur_lba;
            file_first_lba.insert((di, fi), flba);

            if bios_boot_rel_path == Some(full_p.as_str()) {
                new_bios_lba = Some(flba);
                new_bios_sz = sz;
            }
            if efi_boot_rel_path == Some(full_p.as_str()) {
                new_efi_lba = Some(flba);
                new_efi_sz = sz;
            }

            extents.push(FileExtent {
                lba: flba,
                src,
                padded_len: sectors * SECTOR_SIZE as u64,
            });
            cur_lba += sectors as u32;
        }
    }

    // Patch isolinux.bin boot-info-table with new exact LBA!
    if let (Some(bpath), Some(blba)) = (bios_boot_rel_path, new_bios_lba) {
        if bpath.to_lowercase().ends_with("isolinux.bin") {
            for ext in &mut extents {
                if ext.lba == blba {
                    if let FileSource::InMemory(ref mut bytes) = ext.src {
                        update_isolinux_boot_info_table(bytes, blba);
                    }
                    break;
                }
            }
        }
    }

    let total_sectors = cur_lba;

    // Build L-Path & M-Path tables for both ISO9660 and Joliet (multi-sector safe!)
    let mut l_pt = Vec::new();
    let mut m_pt = Vec::new();
    let mut j_l_pt = Vec::new();
    let mut j_m_pt = Vec::new();
    for d in &dirs {
        let p_num = (d.parent_idx + 1) as u16;
        let id = &d.iso_id;
        l_pt.push(id.len() as u8);
        l_pt.push(0);
        l_pt.extend_from_slice(&d.lba.to_le_bytes());
        l_pt.extend_from_slice(&p_num.to_le_bytes());
        l_pt.extend_from_slice(id);
        if id.len() % 2 != 0 {
            l_pt.push(0);
        }

        m_pt.push(id.len() as u8);
        m_pt.push(0);
        m_pt.extend_from_slice(&d.lba.to_be_bytes());
        m_pt.extend_from_slice(&p_num.to_be_bytes());
        m_pt.extend_from_slice(id);
        if id.len() % 2 != 0 {
            m_pt.push(0);
        }

        let jid = &d.joliet_id;
        j_l_pt.push(jid.len() as u8);
        j_l_pt.push(0);
        j_l_pt.extend_from_slice(&d.j_lba.to_le_bytes());
        j_l_pt.extend_from_slice(&p_num.to_le_bytes());
        j_l_pt.extend_from_slice(jid);
        if jid.len() % 2 != 0 {
            j_l_pt.push(0);
        }

        j_m_pt.push(jid.len() as u8);
        j_m_pt.push(0);
        j_m_pt.extend_from_slice(&d.j_lba.to_be_bytes());
        j_m_pt.extend_from_slice(&p_num.to_be_bytes());
        j_m_pt.extend_from_slice(jid);
        if jid.len() % 2 != 0 {
            j_m_pt.push(0);
        }
    }
    let pt_size = l_pt.len() as u32;
    let j_pt_size = j_l_pt.len() as u32;
    l_pt.resize(iso_pt_sectors as usize * SECTOR_SIZE, 0);
    m_pt.resize(iso_pt_sectors as usize * SECTOR_SIZE, 0);
    j_l_pt.resize(joliet_pt_sectors as usize * SECTOR_SIZE, 0);
    j_m_pt.resize(joliet_pt_sectors as usize * SECTOR_SIZE, 0);

    // Build Primary Volume Descriptor (sector 16)
    let mut pvd = vec![0u8; SECTOR_SIZE];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[8..40].fill(b' ');
    pvd[8..13].copy_from_slice(b"LINUX");
    pvd[40..72].fill(b' ');
    let vl_bytes = effective_volume_label.as_bytes();
    let vl_len = vl_bytes.len().min(32);
    pvd[40..40 + vl_len].copy_from_slice(&vl_bytes[..vl_len]);
    write_both_endian_u32(&mut pvd, 80, total_sectors);
    write_both_endian_u16(&mut pvd, 120, 1);
    write_both_endian_u16(&mut pvd, 124, 1);
    write_both_endian_u16(&mut pvd, 128, SECTOR_SIZE as u16);
    write_both_endian_u32(&mut pvd, 132, pt_size);
    pvd[140..144].copy_from_slice(&l_path_lba.to_le_bytes());
    pvd[148..152].copy_from_slice(&m_path_lba.to_be_bytes());
    let root_rec = build_dir_record_with_su(dirs[0].lba, dirs[0].dir_size, 0x02, &[0x00], &[]);
    pvd[156..156 + root_rec.len().min(34)].copy_from_slice(&root_rec[..root_rec.len().min(34)]);
    pvd[190..813].fill(b' ');
    pvd[881] = 1;

    // Build El Torito Boot Record (sector 17)
    let mut boot_rec = vec![0u8; SECTOR_SIZE];
    boot_rec[0] = 0;
    boot_rec[1..6].copy_from_slice(b"CD001");
    boot_rec[6] = 1;
    let bsys = b"EL TORITO SPECIFICATION";
    boot_rec[7..7 + bsys.len()].copy_from_slice(bsys);
    boot_rec[71..75].copy_from_slice(&boot_cat_lba.to_le_bytes());

    // Build Joliet Level 3 Supplementary Volume Descriptor (sector 18)
    let mut svd = vec![0u8; SECTOR_SIZE];
    svd[0] = 2; // Supplementary Volume Descriptor
    svd[1..6].copy_from_slice(b"CD001");
    svd[6] = 1;
    svd[8..40].copy_from_slice(&encode_joliet_label("LINUX"));
    svd[40..72].copy_from_slice(&encode_joliet_label(effective_volume_label));
    write_both_endian_u32(&mut svd, 80, total_sectors);
    svd[88..91].copy_from_slice(&[0x25, 0x2F, 0x45]); // UCS-2 Level 3 escape sequence "%/E"
    write_both_endian_u16(&mut svd, 120, 1);
    write_both_endian_u16(&mut svd, 124, 1);
    write_both_endian_u16(&mut svd, 128, SECTOR_SIZE as u16);
    write_both_endian_u32(&mut svd, 132, j_pt_size);
    svd[140..144].copy_from_slice(&j_l_path_lba.to_le_bytes());
    svd[148..152].copy_from_slice(&j_m_path_lba.to_be_bytes());
    let j_root_rec = build_dir_record_with_su(dirs[0].j_lba, dirs[0].j_dir_size, 0x02, &[0x00], &[]);
    svd[156..156 + j_root_rec.len().min(34)].copy_from_slice(&j_root_rec[..j_root_rec.len().min(34)]);
    svd[881] = 1;

    // Build VDST (sector 19)
    let mut vdst = vec![0u8; SECTOR_SIZE];
    vdst[0] = 255;
    vdst[1..6].copy_from_slice(b"CD001");
    vdst[6] = 1;

    // Build El Torito Boot Catalog
    // Support 1.44MB floppy emulation (media_type=0x02, sector_count=1) when BIOS image is 1,474,560 bytes,
    // no-emulation (media_type=0x00, 4 sectors) for isolinux.bin, or Pure UEFI (Platform ID 0xEF) when bios_lba is None.
    let (bios_media_type, bios_sec_512) = if new_bios_sz == 1_474_560 {
        (0x02u8, 1u16)
    } else if new_bios_sz > 0 {
        (0x00u8, 4u16)
    } else {
        (0x00u8, 0u16)
    };
    let efi_sec_512 = ((new_efi_sz + 511) / 512).min(u16::MAX as u64) as u16;
    let boot_cat = build_el_torito_catalog(
        new_bios_lba,
        bios_sec_512,
        bios_media_type,
        new_efi_lba,
        efi_sec_512,
    );

    // Patch Syslinux Hybrid MBR (sector 0) if present
    if sys_area.len() >= 512 && sys_area[510] == 0x55 && sys_area[511] == 0xAA {
        if let Some(blba) = new_bios_lba {
            let lba_512 = blba.saturating_mul(4);
            sys_area[432..436].copy_from_slice(&lba_512.to_le_bytes());
        }
        let total_512 = total_sectors.saturating_mul(4);
        sys_area[446] = 0x80;
        sys_area[446 + 4] = 0x00;
        sys_area[446 + 8..446 + 12].copy_from_slice(&0u32.to_le_bytes());
        sys_area[446 + 12..446 + 16].copy_from_slice(&total_512.to_le_bytes());
        if let Some(elba) = new_efi_lba {
            let e_start_512 = elba.saturating_mul(4);
            let e_cnt_512 = ((new_efi_sz + 511) / 512) as u32;
            sys_area[462] = 0x00;
            sys_area[462 + 4] = 0xEF;
            sys_area[462 + 8..462 + 12].copy_from_slice(&e_start_512.to_le_bytes());
            sys_area[462 + 12..462 + 16].copy_from_slice(&e_cnt_512.to_le_bytes());
        }
    }

    // Stream write final output ISO
    if let Some(parent) = output_iso_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建输出目录失败: {}", e))?;
    }
    let out_file =
        File::create(output_iso_path).map_err(|e| format!("创建输出 ISO 文件失败: {}", e))?;
    let mut writer = std::io::BufWriter::with_capacity(2 * 1024 * 1024, out_file);
    let mut hasher = Sha256::new();

    let mut write_block = |data: &[u8]| -> Result<(), String> {
        writer
            .write_all(data)
            .map_err(|e| format!("写出 ISO 数据失败: {}", e))?;
        hasher.update(data);
        Ok(())
    };

    let _ = (pvd_lba, boot_rec_lba, svd_lba, vdst_lba, l_path_lba, m_path_lba);
    write_block(&sys_area)?;
    write_block(&pvd)?;
    write_block(&boot_rec)?;
    write_block(&svd)?;
    write_block(&vdst)?;
    write_block(&l_pt)?;
    write_block(&m_pt)?;
    write_block(&j_l_pt)?;
    write_block(&j_m_pt)?;
    write_block(&boot_cat)?;

    // Write exact ISO9660+RockRidge directory sectors
    for di in 0..dirs.len() {
        let mut recs = Vec::new();
        let self_lba = dirs[di].lba;
        let self_sz = dirs[di].dir_size;
        let par_idx = dirs[di].parent_idx;
        let par_lba = dirs[par_idx].lba;
        let par_sz = dirs[par_idx].dir_size;
        if di == 0 {
            recs.push(build_dir_record_with_su(
                self_lba,
                self_sz,
                0x02,
                &[0x00],
                &root_susp,
            ));
        } else {
            recs.push(build_dir_record(self_lba, self_sz, 0x02, &[0x00], None));
        }
        recs.push(build_dir_record(par_lba, par_sz, 0x02, &[0x01], None));
        for &ci in &dirs[di].child_dir_indices {
            let cname = dirs[ci].path.rsplit('/').next().unwrap_or("");
            recs.push(build_dir_record(
                dirs[ci].lba,
                dirs[ci].dir_size,
                0x02,
                &dirs[ci].iso_id,
                Some(cname),
            ));
        }
        for fi in 0..dirs[di].files.len() {
            let (ref fname, ref f_iso_id, ref _f_j_id, ref f_src) = dirs[di].files[fi];
            let fsz = f_src.size();
            let mut ext_lba = file_first_lba[&(di, fi)];
            if fsz <= 0xFFFF_FFFF {
                recs.push(build_dir_record(ext_lba, fsz as u32, 0x00, f_iso_id, Some(fname)));
            } else {
                let max_ext: u64 = 0xFFFF_F800;
                let mut rem = fsz;
                while rem > max_ext {
                    recs.push(build_dir_record(ext_lba, max_ext as u32, 0x80, f_iso_id, Some(fname)));
                    ext_lba += (max_ext / SECTOR_SIZE as u64) as u32;
                    rem -= max_ext;
                }
                recs.push(build_dir_record(ext_lba, rem as u32, 0x00, f_iso_id, Some(fname)));
            }
        }
        let packed = pack_dir_records(&recs);
        write_block(&packed)?;
    }

    // Write exact Joliet UCS-2BE directory sectors
    for di in 0..dirs.len() {
        let mut recs = Vec::new();
        let self_lba = dirs[di].j_lba;
        let self_sz = dirs[di].j_dir_size;
        let par_idx = dirs[di].parent_idx;
        let par_lba = dirs[par_idx].j_lba;
        let par_sz = dirs[par_idx].j_dir_size;
        recs.push(build_dir_record_with_su(self_lba, self_sz, 0x02, &[0x00], &[]));
        recs.push(build_dir_record_with_su(par_lba, par_sz, 0x02, &[0x01], &[]));
        for &ci in &dirs[di].child_dir_indices {
            recs.push(build_dir_record_with_su(
                dirs[ci].j_lba,
                dirs[ci].j_dir_size,
                0x02,
                &dirs[ci].joliet_id,
                &[],
            ));
        }
        for fi in 0..dirs[di].files.len() {
            let (ref _fname, ref _f_iso_id, ref f_j_id, ref f_src) = dirs[di].files[fi];
            let fsz = f_src.size();
            let mut ext_lba = file_first_lba[&(di, fi)];
            if fsz <= 0xFFFF_FFFF {
                recs.push(build_dir_record_with_su(ext_lba, fsz as u32, 0x00, f_j_id, &[]));
            } else {
                let max_ext: u64 = 0xFFFF_F800;
                let mut rem = fsz;
                while rem > max_ext {
                    recs.push(build_dir_record_with_su(ext_lba, max_ext as u32, 0x80, f_j_id, &[]));
                    ext_lba += (max_ext / SECTOR_SIZE as u64) as u32;
                    rem -= max_ext;
                }
                recs.push(build_dir_record_with_su(ext_lba, rem as u32, 0x00, f_j_id, &[]));
            }
        }
        let packed = pack_dir_records(&recs);
        write_block(&packed)?;
    }

    // Stream write file extents
    let zeros_buf = [0u8; SECTOR_SIZE];
    for ext in extents {
        let actual_sz = ext.src.size();
        match ext.src {
            FileSource::InMemory(bytes) => {
                writer
                    .write_all(&bytes)
                    .map_err(|e| format!("写出内存文件失败: {}", e))?;
                hasher.update(&bytes);
            }
            FileSource::BaseIsoSlice { offset, size } => {
                let bf = base_file
                    .as_deref_mut()
                    .ok_or_else(|| "内部错误：缺少基础 ISO 文件句柄".to_string())?;
                stream_copy_slice(bf, offset, size, &mut writer, &mut hasher)?;
            }
            FileSource::LocalFile { path, size } => {
                let mut pf = File::open(&path)
                    .map_err(|e| format!("打开内嵌 ISO {} 失败: {}", path.display(), e))?;
                stream_copy_slice(&mut pf, 0, size, &mut writer, &mut hasher)?;
            }
        }
        let pad = ext.padded_len.saturating_sub(actual_sz) as usize;
        if pad > 0 {
            writer
                .write_all(&zeros_buf[..pad])
                .map_err(|e| format!("写入扇区填充失败: {}", e))?;
            hasher.update(&zeros_buf[..pad]);
        }
    }

    writer
        .flush()
        .map_err(|e| format!("刷新输出 ISO 缓冲失败: {}", e))?;
    let total_bytes = total_sectors as u64 * SECTOR_SIZE as u64;
    let sha256_hex = hex::encode(hasher.finalize());
    Ok((total_bytes, sha256_hex))
}

fn repack_minimal_live_iso_with_slot(
    base_iso_path: &Path,
    output_iso_path: &Path,
    apkovl_gz: Vec<u8>,
    extra_apks: &[(String, Vec<u8>)],
    payload_isos: &[PathBuf],
    volume_label: &str,
    slim_image: bool,
    initial_slot_cfg: Option<&LiveIsoSlotConfig>,
) -> Result<(u64, String), String> {
    let has_bundled_dropbear = extra_apks
        .iter()
        .any(|(name, _)| name.to_lowercase().starts_with("dropbear-"));
    let parsed = parse_iso_structure(base_iso_path)?;
    let mut base_file = File::open(base_iso_path).map_err(|e| format!("打开基础 ISO 失败: {}", e))?;

    // Preserve Sector 0 Syslinux Hybrid MBR (isohdpfx.bin) if present
    let mut sys_area = vec![0u8; 16 * SECTOR_SIZE];
    base_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek sector 0 失败: {}", e))?;
    base_file
        .read_exact(&mut sys_area)
        .map_err(|e| format!("读取 system area 失败: {}", e))?;
    // Clear stale GPT headers/entries from sectors 1..15 while keeping sector 0 Hybrid MBR (isohdpfx.bin)
    sys_area[512..].fill(0);

    let mut root = DirNode::new("");
    let mut bios_boot_rel_path: Option<String> = None;
    let mut efi_boot_rel_path: Option<String> = None;

    // Check if base ISO already carries /linux-init-orig-initrd-size (re-customizing a bundled Live ISO!)
    let prev_orig_initrd_size: Option<u64> = parsed
        .entries
        .iter()
        .find(|e| !e.is_dir && e.path.eq_ignore_ascii_case("/linux-init-orig-initrd-size"))
        .and_then(|e| read_iso_file_bytes(&mut base_file, e, 128).ok())
        .and_then(|b| String::from_utf8_lossy(&b).trim().parse::<u64>().ok());

    // Collect core seed APKs (skalibs-libs, utmps-libs, dropbear, readline, socat) from extra_apks OR existing /linux-init-apks/
    let seed_prefixes = ["skalibs-libs-", "utmps-libs-", "dropbear-", "readline-", "socat-"];
    let mut seed_apks: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seed_seen: HashSet<String> = HashSet::new();
    for (fname, data) in extra_apks {
        let lc = fname.to_lowercase();
        if seed_prefixes.iter().any(|p| lc.starts_with(p)) && seed_seen.insert(lc) {
            seed_apks.push((fname.clone(), data.clone()));
        }
    }
    for e in &parsed.entries {
        if !e.is_dir && e.path.to_lowercase().starts_with("/linux-init-apks/") {
            if let Some(fname) = e.path.rsplit('/').next() {
                let lc = fname.to_lowercase();
                if seed_prefixes.iter().any(|p| lc.starts_with(p)) && seed_seen.insert(lc) {
                    if let Ok(bytes) = read_iso_file_bytes(&mut base_file, e, 4 * 1024 * 1024) {
                        seed_apks.push((fname.to_string(), bytes));
                    }
                }
            }
        }
    }

    let mut orig_initrd_size_recorded: Option<u64> = prev_orig_initrd_size;

    for e in &parsed.entries {
        if e.is_dir {
            continue;
        }
        let lc = e.path.to_lowercase();
        if lc == "/linux-init-orig-initrd-size"
            || lc == "/headless.apkovl.tar.gz"
            || lc == "/linux-init-live.marker"
            || lc == "/linit-cfg.bin"
        {
            continue;
        }
        if slim_image && should_prune_in_slim_mode(&e.path, has_bundled_dropbear) {
            continue;
        }
        if parsed.bios_boot_lba == Some(e.lba) || lc.ends_with("/isolinux.bin") {
            bios_boot_rel_path = Some(e.path.clone());
        }
        if parsed.efi_boot_lba == Some(e.lba)
            || lc.ends_with("/efi.img")
            || lc.ends_with("/efiboot.img")
        {
            efi_boot_rel_path = Some(e.path.clone());
        }

        // Bake fallback apkovl + Dropbear/socat seed APKs + patched /init into Alpine initramfs
        if lc.starts_with("/boot/initramfs-") && e.size <= 96 * 1024 * 1024 {
            let max_base = prev_orig_initrd_size
                .filter(|s| *s > 0 && *s <= e.size)
                .unwrap_or(e.size);
            let mut base_initrd = vec![0u8; max_base as usize];
            if base_file
                .seek(SeekFrom::Start(e.lba as u64 * SECTOR_SIZE as u64))
                .is_ok()
                && base_file.read_exact(&mut base_initrd).is_ok()
            {
                if let Ok(seed_gz) = build_initramfs_seed_cpio_gz(&base_initrd, &apkovl_gz, &seed_apks) {
                    orig_initrd_size_recorded = Some(max_base);
                    base_initrd.extend_from_slice(&seed_gz);
                    root.insert_file(&e.path, FileSource::InMemory(base_initrd));
                    continue;
                }
            }
        }

        // Fast-boot patch for syslinux.cfg / grub.cfg
        if lc == "/boot/syslinux/syslinux.cfg" || lc == "/isolinux/isolinux.cfg" {
            if let Ok(raw) = read_iso_file_bytes(&mut base_file, e, 256 * 1024) {
                root.insert_file(&e.path, FileSource::InMemory(patch_syslinux_cfg(&raw)));
                continue;
            }
        }
        if lc == "/boot/grub/grub.cfg" {
            if let Ok(raw) = read_iso_file_bytes(&mut base_file, e, 256 * 1024) {
                root.insert_file(&e.path, FileSource::InMemory(patch_grub_cfg(&raw)));
                continue;
            }
        }

        if lc.ends_with("/isolinux.bin") {
            let raw = read_iso_file_bytes(&mut base_file, e, 4 * 1024 * 1024)?;
            root.insert_file(&e.path, FileSource::InMemory(raw));
            continue;
        }

        root.insert_file(
            &e.path,
            FileSource::BaseIsoSlice {
                offset: e.lba as u64 * SECTOR_SIZE as u64,
                size: e.size,
            },
        );
    }

    // Always embed CoreOS-style 64 KiB 2048B-aligned /linit-cfg.bin slot in ISO root
    let default_slot_cfg = LiveIsoSlotConfig {
        passive_vlan_sniff: true,
        ..Default::default()
    };
    let (slot_bytes, _slot_sha) =
        encode_live_iso_config_slot(initial_slot_cfg.unwrap_or(&default_slot_cfg))?;
    root.insert_file("/linit-cfg.bin", FileSource::InMemory(slot_bytes));

    // Inject headless.apkovl.tar.gz, offline apks, marker, orig-initrd-size, and optional payload ISOs
    root.insert_file("/headless.apkovl.tar.gz", FileSource::InMemory(apkovl_gz));
    root.insert_file(
        "/linux-init-live.marker",
        FileSource::InMemory(b"LinuxInitLive\n".to_vec()),
    );
    if let Some(orig_sz) = orig_initrd_size_recorded {
        root.insert_file(
            "/linux-init-orig-initrd-size",
            FileSource::InMemory(format!("{}\n", orig_sz).into_bytes()),
        );
    }
    for (fname, data) in extra_apks {
        root.insert_file(
            &format!("/linux-init-apks/{}", fname),
            FileSource::InMemory(data.clone()),
        );
    }
    for p_iso in payload_isos {
        let meta = fs::metadata(p_iso)
            .map_err(|e| format!("无法读取待内嵌 ISO {}: {}", p_iso.display(), e))?;
        let fname = p_iso
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "payload.iso".to_string());
        root.insert_file(
            &format!("/payload/{}", fname),
            FileSource::LocalFile {
                path: p_iso.clone(),
                size: meta.len(),
            },
        );
    }

    let effective_volume_label = if volume_label == "LINUX_INIT_LIVE"
        && payload_isos.is_empty()
        && !parsed.volume_id.trim().is_empty()
    {
        parsed.volume_id.trim()
    } else {
        volume_label
    };

    write_iso9660_tree_to_file(
        root,
        Some(&mut base_file),
        sys_area,
        bios_boot_rel_path.as_deref(),
        efi_boot_rel_path.as_deref(),
        effective_volume_label,
        output_iso_path,
    )
}

/// 纯 Rust 流式重打包 Minimal Bootable Live ISO（保留 BIOS/UEFI El Torito 与 Syslinux Hybrid MBR，默认嵌入 2048B 对齐 64KB `/linit-cfg.bin` 槽位，可选无损瘦身）
pub fn repack_minimal_live_iso_with_opts(
    base_iso_path: &Path,
    output_iso_path: &Path,
    apkovl_gz: Vec<u8>,
    extra_apks: &[(String, Vec<u8>)],
    payload_isos: &[PathBuf],
    volume_label: &str,
    slim_image: bool,
) -> Result<(u64, String), String> {
    repack_minimal_live_iso_with_slot(
        base_iso_path,
        output_iso_path,
        apkovl_gz,
        extra_apks,
        payload_isos,
        volume_label,
        slim_image,
        None,
    )
}

/// 向后兼容 6 参数重打包入口（默认关闭瘦身过滤）
pub fn repack_minimal_live_iso(
    base_iso_path: &Path,
    output_iso_path: &Path,
    apkovl_gz: Vec<u8>,
    extra_apks: &[(String, Vec<u8>)],
    payload_isos: &[PathBuf],
    volume_label: &str,
) -> Result<(u64, String), String> {
    repack_minimal_live_iso_with_opts(
        base_iso_path,
        output_iso_path,
        apkovl_gz,
        extra_apks,
        payload_isos,
        volume_label,
        false,
    )
}

// ==================== Mirror Download & Offline APK Resolution ====================

fn mirror_base_url(mirror_id: &str) -> &'static str {
    match mirror_id {
        "official" => "https://dl-cdn.alpinelinux.org/alpine",
        "aliyun" => "https://mirrors.aliyun.com/alpine",
        "ustc" => "https://mirrors.ustc.edu.cn/alpine",
        "huawei" => "https://repo.huaweicloud.com/alpine",
        _ => "https://mirrors.tuna.tsinghua.edu.cn/alpine",
    }
}

fn mirror_candidate_urls(primary_id: &str) -> Vec<&'static str> {
    let mut list = vec![
        mirror_base_url(primary_id),
        "https://dl-cdn.alpinelinux.org/alpine",
        "https://mirrors.ustc.edu.cn/alpine",
        "https://mirrors.aliyun.com/alpine",
        "https://mirrors.tuna.tsinghua.edu.cn/alpine",
        "https://repo.huaweicloud.com/alpine",
    ];
    let mut out = Vec::new();
    for u in list.drain(..) {
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

fn emit_build_progress(
    app: Option<&tauri::AppHandle>,
    stage: &str,
    percent: u8,
    downloaded: u64,
    total: u64,
    msg: impl Into<String>,
) {
    if let Some(h) = app {
        let _ = h.emit(
            "live-iso-progress",
            LiveIsoBuildProgressEvent {
                stage: stage.to_string(),
                percent,
                downloaded_bytes: downloaded,
                total_bytes: total,
                message: msg.into(),
            },
        );
    }
}

fn curl_download_file(url: &str, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建缓存目录失败: {}", e))?;
    }
    #[cfg(target_os = "windows")]
    let curl_bin = "C:\\Windows\\System32\\curl.exe";
    #[cfg(not(target_os = "windows"))]
    let curl_bin = "curl";

    let out = std::process::Command::new(curl_bin)
        .args([
            "-fL",
            "--connect-timeout",
            "15",
            "--max-time",
            "600",
            "-sS",
            "-o",
            &dest.to_string_lossy(),
            url,
        ])
        .output()
        .map_err(|e| format!("调用 curl 下载 {} 失败: {}", url, e))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let _ = fs::remove_file(dest);
        return Err(format!("下载 {} 失败: {}", url, err.trim()));
    }
    Ok(())
}

fn curl_fetch_text(url: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    let curl_bin = "C:\\Windows\\System32\\curl.exe";
    #[cfg(not(target_os = "windows"))]
    let curl_bin = "curl";

    let out = std::process::Command::new(curl_bin)
        .args(["-fL", "--connect-timeout", "5", "--max-time", "15", "-sS", url])
        .output()
        .map_err(|e| format!("调用 curl 获取 {} 失败: {}", url, e))?;

    if !out.status.success() {
        return Err(format!(
            "获取 {} 失败: {}",
            url,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn file_sha256_hex(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("打开文件校验 SHA256 失败: {}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn parse_alpine_latest_release(yaml: &str, flavor: &str) -> Option<(String, String)> {
    // flavor: "alpine-virt" or "alpine-standard"
    let mut cur_file = String::new();
    let mut cur_sha = String::new();
    for line in yaml.lines() {
        let t = line.trim();
        if t.starts_with("- title:") || t == "-" {
            if !cur_file.is_empty() && cur_file.starts_with(flavor) && !cur_sha.is_empty() {
                return Some((cur_file, cur_sha));
            }
            cur_file.clear();
            cur_sha.clear();
        } else if let Some(v) = t.strip_prefix("file:") {
            cur_file = v.trim().trim_matches('"').to_string();
        } else if let Some(v) = t.strip_prefix("sha256:") {
            cur_sha = v.trim().trim_matches('"').to_string();
        }
    }
    if !cur_file.is_empty() && cur_file.starts_with(flavor) && !cur_sha.is_empty() {
        return Some((cur_file, cur_sha));
    }
    None
}

fn download_or_get_cached_alpine_iso(
    base_source: &str,
    mirror_id: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<PathBuf, String> {
    let candidates = mirror_candidate_urls(mirror_id);
    let flavor = if base_source == "mirror_standard" {
        "alpine-standard"
    } else {
        "alpine-virt"
    };
    let cache_dir = crate::storage::app_data_dir()
        .map_err(|e| e.to_string())?
        .join("iso_cache");
    fs::create_dir_all(&cache_dir).map_err(|e| format!("创建 iso_cache 目录失败: {}", e))?;

    let mut active_base_url = candidates[0];
    let mut yaml_opt = None;
    let mut last_err = String::new();
    for url in &candidates {
        emit_build_progress(
            app,
            "fetch_meta",
            5,
            0,
            0,
            format!("正在从镜像站 {} 查询最新 Alpine {} 版本...", url, flavor),
        );
        let yaml_url = format!("{}/latest-stable/releases/x86_64/latest-releases.yaml", url);
        match curl_fetch_text(&yaml_url) {
            Ok(txt) => {
                active_base_url = *url;
                yaml_opt = Some(txt);
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    let yaml = yaml_opt.ok_or_else(|| format!("所有 Alpine 镜像站均不可达，最后错误: {}", last_err))?;
    let (iso_filename, expected_sha256) = parse_alpine_latest_release(&yaml, flavor)
        .ok_or_else(|| format!("未能从 latest-releases.yaml 解析到 {} ISO 信息", flavor))?;

    let cached_path = cache_dir.join(&iso_filename);
    if cached_path.exists() {
        if let Ok(actual) = file_sha256_hex(&cached_path) {
            if actual.eq_ignore_ascii_case(&expected_sha256) {
                emit_build_progress(
                    app,
                    "cache_hit",
                    35,
                    0,
                    0,
                    format!("命中本地缓存并校验 SHA256 通过: {}", iso_filename),
                );
                return Ok(cached_path);
            }
        }
    }

    // Try active_base_url first, then fail over across remaining mirrors if ISO download returns 403/404/timeout
    let mut dl_order = vec![active_base_url];
    for c in &candidates {
        if *c != active_base_url {
            dl_order.push(*c);
        }
    }
    let mut dl_ok = false;
    let mut dl_err = String::new();
    for base in dl_order {
        let iso_url = format!("{}/latest-stable/releases/x86_64/{}", base, iso_filename);
        emit_build_progress(
            app,
            "downloading",
            15,
            0,
            0,
            format!("正在高速下载基础镜像 {} ({})...", iso_filename, base),
        );
        match curl_download_file(&iso_url, &cached_path) {
            Ok(()) => {
                dl_ok = true;
                break;
            }
            Err(e) => {
                dl_err = e;
            }
        }
    }
    if !dl_ok {
        return Err(dl_err);
    }

    let actual_sha = file_sha256_hex(&cached_path)?;
    if !actual_sha.eq_ignore_ascii_case(&expected_sha256) {
        let _ = fs::remove_file(&cached_path);
        return Err(format!(
            "基础镜像 {} SHA256 校验失败（期望 {}，实际 {}）",
            iso_filename, expected_sha256, actual_sha
        ));
    }

    emit_build_progress(
        app,
        "downloaded",
        40,
        fs::metadata(&cached_path).map(|m| m.len()).unwrap_or(0),
        0,
        format!("基础镜像下载并校验通过: {}", iso_filename),
    );
    Ok(cached_path)
}

#[derive(Debug, Clone)]
struct ApkEntry {
    name: String,
    version: String,
    deps: Vec<String>,
    repo: String,
}

fn extract_apkindex_text(tar_gz: &[u8]) -> Result<String, String> {
    let mut gz = MultiGzDecoder::new(tar_gz);
    let mut tar_bytes = Vec::new();
    gz.read_to_end(&mut tar_bytes)
        .map_err(|e| format!("解压 APKINDEX.tar.gz 失败: {}", e))?;
    let mut pos = 0usize;
    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&hdr[..100])
            .trim_end_matches('\0')
            .to_string();
        let size_s = String::from_utf8_lossy(&hdr[124..136])
            .trim_matches(|c: char| c == '\0' || c == ' ')
            .to_string();
        let size = usize::from_str_radix(&size_s, 8).unwrap_or(0);
        pos += 512;
        if name == "APKINDEX" && pos + size <= tar_bytes.len() {
            return Ok(String::from_utf8_lossy(&tar_bytes[pos..pos + size]).to_string());
        }
        let padded = (size + 511) & !511;
        pos += padded;
    }
    Err("APKINDEX.tar.gz 中未找到 APKINDEX 条目".to_string())
}

fn parse_apkindex(text: &str, repo: &str, pkgs: &mut HashMap<String, ApkEntry>, provides: &mut HashMap<String, String>) {
    for stanza in text.split("\n\n") {
        let mut p_name = String::new();
        let mut p_ver = String::new();
        let mut p_deps = Vec::new();
        let mut p_prov = Vec::new();
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("P:") {
                p_name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("V:") {
                p_ver = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("D:") {
                p_deps = v.split_whitespace().map(|s| s.to_string()).collect();
            } else if let Some(v) = line.strip_prefix("p:") {
                p_prov = v.split_whitespace().map(|s| s.to_string()).collect();
            }
        }
        if !p_name.is_empty() && !p_ver.is_empty() {
            for pr in p_prov {
                let pn = pr.split('=').next().unwrap_or(&pr).trim().to_string();
                provides.entry(pn).or_insert_with(|| p_name.clone());
            }
            pkgs.entry(p_name.clone()).or_insert(ApkEntry {
                name: p_name,
                version: p_ver,
                deps: p_deps,
                repo: repo.to_string(),
            });
        }
    }
}

fn try_bundle_offline_apks(
    base_iso_path: &Path,
    mirror_id: &str,
    slim_image: bool,
    include_fallback_grub: bool,
    app: Option<&tauri::AppHandle>,
) -> Vec<(String, Vec<u8>)> {
    let mut collected = Vec::new();
    let parsed = match parse_iso_structure(base_iso_path) {
        Ok(p) => p,
        Err(_) => return collected,
    };
    let mut f = match File::open(base_iso_path) {
        Ok(f) => f,
        Err(_) => return collected,
    };

    // Detect Alpine branch from /.alpine-release (handles both "3.21.0" and "alpine-virt-3.25.1 261215")
    let branch = parsed
        .entries
        .iter()
        .find(|e| !e.is_dir && e.path.to_lowercase() == "/.alpine-release")
        .and_then(|e| read_iso_file_bytes(&mut f, e, 256).ok())
        .and_then(|b| {
            let s = String::from_utf8_lossy(&b);
            let first_tok = s.split_whitespace().next().unwrap_or("");
            // Extract trailing numeric version like "3.25.1" from "alpine-virt-3.25.1"
            let ver_tok = first_tok
                .rsplit('-')
                .find(|seg| seg.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
                .unwrap_or(first_tok);
            let mut parts = ver_tok.split('.');
            let maj = parts.next()?.trim();
            let min = parts.next()?.trim();
            if maj.chars().all(|c| c.is_ascii_digit())
                && !maj.is_empty()
                && min.chars().all(|c| c.is_ascii_digit())
                && !min.is_empty()
            {
                Some(format!("v{}.{}", maj, min))
            } else {
                None
            }
        })
        .unwrap_or_else(|| "latest-stable".to_string());

    let existing_apks: HashSet<String> = parsed
        .entries
        .iter()
        .filter(|e| !e.is_dir && e.path.to_lowercase().ends_with(".apk"))
        .filter_map(|e| e.path.rsplit('/').next().map(|s| s.to_lowercase()))
        .collect();

    // Extract base package names already present on the base ISO (e.g. "busybox-1.38.0-r9.apk" -> "busybox")
    // so we never bundle conflicting newer versions (like busybox-r13 breaking busybox-openrc=r9!).
    let existing_pkg_names: HashSet<String> = existing_apks
        .iter()
        .filter_map(|fname| {
            let stem = fname.strip_suffix(".apk")?;
            let bytes = stem.as_bytes();
            for i in 1..bytes.len().saturating_sub(1) {
                if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
                    return Some(stem[..i].to_string());
                }
            }
            None
        })
        .collect();

    let cache_dir = match crate::storage::app_data_dir() {
        Ok(d) => d.join("iso_cache").join(format!("apks_{}", branch)),
        Err(_) => return collected,
    };
    let _ = fs::create_dir_all(&cache_dir);

    let candidates = mirror_candidate_urls(mirror_id);
    let mut base_url = candidates[0];
    let mut pkgs: HashMap<String, ApkEntry> = HashMap::new();
    let mut provides: HashMap<String, String> = HashMap::new();

    for (attempt, cand) in candidates.iter().enumerate() {
        pkgs.clear();
        provides.clear();
        let mut ok_main = false;
        for repo in ["main", "community"] {
            let idx_path = cache_dir.join(format!("APKINDEX_{}.tar.gz", repo));
            if attempt > 0 || !idx_path.exists() {
                let url = format!("{}/{}/{}/x86_64/APKINDEX.tar.gz", cand, branch, repo);
                let _ = curl_download_file(&url, &idx_path);
            }
            if let Ok(bytes) = fs::read(&idx_path) {
                if let Ok(text) = extract_apkindex_text(&bytes) {
                    parse_apkindex(&text, repo, &mut pkgs, &mut provides);
                    if repo == "main" {
                        ok_main = true;
                    }
                }
            }
        }
        if ok_main && !pkgs.is_empty() {
            base_url = *cand;
            break;
        }
    }
    if pkgs.is_empty() {
        return collected;
    }

    // Ensure complete offline storage/partition/bootloader toolset regardless of slim_image flag!
    let mut wanted_roots: Vec<&str> = vec![
        if slim_image { "dropbear" } else { "openssh" },
        "avahi",
        "parted",
        "sfdisk",
        "e2fsprogs",
        "dosfstools",
        "exfatprogs",
        "btrfs-progs",
        "xfsprogs",
        "ntfs-3g-progs",
        "util-linux-misc",
        "partx",
        "wipefs",
        "grub",
        "grub-bios",
        "grub-efi",
        "wimlib",
        "efibootmgr",
        "squashfs-tools",
        "kexec-tools",
        "lsblk",
        "nbd-client",
        "socat",
        "cpio",
        "tcpdump",
    ];
    let _ = include_fallback_grub;
    wanted_roots.dedup();
    let mut queue: VecDeque<String> = wanted_roots.iter().map(|s| (*s).to_string()).collect();
    let mut resolved: HashSet<String> = HashSet::new();

    while let Some(dep_raw) = queue.pop_front() {
        if dep_raw.starts_with('!') {
            continue;
        }
        let dep = dep_raw
            .split(&['=', '<', '>', '~'][..])
            .next()
            .unwrap_or(&dep_raw)
            .trim();
        if dep.is_empty() || dep == "/bin/sh" || dep == "sh" || dep == "busybox" || dep == "busybox-binsh" || dep == "bash-binsh" {
            continue;
        }
        let pkg_name = if pkgs.contains_key(dep) {
            dep.to_string()
        } else if let Some(prov) = provides.get(dep) {
            prov.clone()
        } else {
            continue;
        };
        let pkg_lc = pkg_name.to_lowercase();
        if pkg_lc == "busybox" || pkg_lc == "busybox-binsh" || pkg_lc == "bash-binsh" || pkg_lc == "bash" {
            continue;
        }
        if existing_pkg_names.contains(&pkg_lc) && !wanted_roots.contains(&pkg_name.as_str()) {
            continue;
        }
        if !resolved.insert(pkg_name.clone()) {
            continue;
        }
        if let Some(entry) = pkgs.get(&pkg_name) {
            for sub in &entry.deps {
                queue.push_back(sub.clone());
            }
        }
    }

    let total_need = resolved.len().max(1);
    for (idx, name) in resolved.into_iter().enumerate() {
        let Some(entry) = pkgs.get(&name) else {
            continue;
        };
        let fname = format!("{}-{}.apk", entry.name, entry.version);
        if existing_apks.contains(&fname.to_lowercase()) {
            continue;
        }
        let dest = cache_dir.join(&fname);
        if !dest.exists() {
            let url = format!(
                "{}/{}/{}/x86_64/{}",
                base_url, branch, entry.repo, fname
            );
            if curl_download_file(&url, &dest).is_err() {
                for fallback in &candidates {
                    if *fallback == base_url {
                        continue;
                    }
                    let fb_url = format!(
                        "{}/{}/{}/x86_64/{}",
                        fallback, branch, entry.repo, fname
                    );
                    if curl_download_file(&fb_url, &dest).is_ok() {
                        break;
                    }
                }
            }
        }
        if let Ok(bytes) = fs::read(&dest) {
            collected.push((fname, bytes));
        }
        if idx % 5 == 0 {
            let pct = 45 + ((idx * 25) / total_need) as u8;
            emit_build_progress(
                app,
                "bundle_apks",
                pct.min(70),
                0,
                0,
                format!("正在缓存离线装机组件 ({}/{})...", idx + 1, total_need),
            );
        }
    }
    collected
}

/// 顶层入口：一键构建带 mDNS + `VLAN 1..4094` 扫描 + 预置 SSH 凭据的 Minimal Bootable Live ISO
pub async fn build_minimal_live_iso(
    req: LiveIsoBuildReq,
    app: Option<tauri::AppHandle>,
) -> Result<LiveIsoBuildResult, String> {
    tokio::task::spawn_blocking(move || build_minimal_live_iso_blocking(req, app.as_ref()))
        .await
        .map_err(|e| format!("ISO 构建任务线程异常: {}", e))?
}

/// 自动检索随软件 release 打包/同级携带的预置 Minimal Live 引导镜像（`virt` / `standard`）
pub fn find_bundled_live_isos() -> BundledLiveIsosStatus {
    let mut dirs_to_scan: Vec<PathBuf> = Vec::new();
    let mut push_dir = |d: PathBuf| {
        if d.is_dir() && !dirs_to_scan.iter().any(|x| x == &d) {
            dirs_to_scan.push(d);
        }
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            push_dir(exe_dir.to_path_buf());
            push_dir(exe_dir.join("iso"));
            push_dir(exe_dir.join("data"));
            // Walk up to detect dev repo's release/ directory (e.g. target/debug/deps -> repo/release)
            let mut anc = exe_dir.to_path_buf();
            for _ in 0..5 {
                let rel = anc.join("release");
                if rel.is_dir() {
                    push_dir(rel);
                }
                if !anc.pop() {
                    break;
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        push_dir(cwd.join("release"));
        push_dir(cwd);
    }
    if let Ok(data_dir) = crate::storage::app_data_dir() {
        push_dir(data_dir.join("iso_cache"));
    }

    let mut virt: Option<BundledLiveIsoEntry> = None;
    let mut standard: Option<BundledLiveIsoEntry> = None;
    let mut search_dirs = Vec::new();

    for dir in &dirs_to_scan {
        search_dirs.push(dir.to_string_lossy().to_string());
        let Ok(rd) = fs::read_dir(dir) else { continue };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for p in files {
            let Some(name) = p.file_name().map(|s| s.to_string_lossy().to_string()) else {
                continue;
            };
            let lc = name.to_lowercase();
            if !lc.ends_with(".iso") || !lc.starts_with("linux-init-live-") {
                continue;
            }
            let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if sz < 20 * 1024 * 1024 {
                continue;
            }
            if virt.is_none() && lc.contains("virt") {
                virt = Some(BundledLiveIsoEntry {
                    flavor: "virt".to_string(),
                    file_name: name,
                    file_path: p.to_string_lossy().to_string(),
                    size_bytes: sz,
                });
            } else if standard.is_none() && lc.contains("standard") {
                standard = Some(BundledLiveIsoEntry {
                    flavor: "standard".to_string(),
                    file_name: name,
                    file_path: p.to_string_lossy().to_string(),
                    size_bytes: sz,
                });
            }
        }
    }

    BundledLiveIsosStatus {
        virt,
        standard,
        search_dirs,
    }
}

pub fn build_minimal_live_iso_blocking(
    req: LiveIsoBuildReq,
    app: Option<&tauri::AppHandle>,
) -> Result<LiveIsoBuildResult, String> {
    if req.output_iso_path.trim().is_empty() {
        return Err("请指定输出 ISO 保存路径".to_string());
    }

    // 1. Resolve SSH public key (optional direct paste or auto-derived from selected private key)
    let mut resolved_pubkey = req
        .inject_ssh_public_key
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if resolved_pubkey.is_none() {
        if let Some(kp) = req
            .private_key_path_for_pub
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let inspected =
                crate::ssh::keys::inspect_local_private_key(kp, req.passphrase.as_deref())
                    .map_err(|e| format!("从所选私钥推导公钥失败: {}", e))?;
            resolved_pubkey = Some(inspected.public_key_openssh);
        }
    }

    // 2. Obtain base ISO (prefer pre-packaged release Live ISOs — zero mirror download!)
    let bundled = find_bundled_live_isos();
    let base_iso_path = match req.base_source.as_str() {
        "local_file" => {
            let lp = req
                .local_base_iso_path
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "请选择本地基础 Alpine Live ISO 文件".to_string())?;
            let p = PathBuf::from(lp);
            if !p.exists() {
                return Err(format!("找不到本地基础 ISO 文件: {}", lp));
            }
            p
        }
        "bundled_virt" => {
            let ent = bundled
                .virt
                .ok_or_else(|| "未在 release/ 目录找到预置虚拟机极速版 ISO，请改选镜像源在线制作或手动浏览本地 ISO".to_string())?;
            emit_build_progress(
                app,
                "cache_hit",
                35,
                ent.size_bytes,
                ent.size_bytes,
                format!("直接使用随包预置引导镜像（零下载离线秒级定制）: {}", ent.file_name),
            );
            PathBuf::from(ent.file_path)
        }
        "bundled_standard" => {
            let ent = bundled
                .standard
                .ok_or_else(|| "未在 release/ 目录找到预置物理机全驱版 ISO，请改选镜像源在线制作或手动浏览本地 ISO".to_string())?;
            emit_build_progress(
                app,
                "cache_hit",
                35,
                ent.size_bytes,
                ent.size_bytes,
                format!("直接使用随包预置物理机全驱引导镜像（零下载离线秒级定制）: {}", ent.file_name),
            );
            PathBuf::from(ent.file_path)
        }
        _ => download_or_get_cached_alpine_iso(&req.base_source, &req.mirror_id, app)?,
    };

    // 3. Detect if base ISO already carries /linux-init-apks/*.apk -> 100% offline fast-path (0 network calls!)
    let (base_has_bundled_apks, base_has_grub_apk, base_apk_count) = parse_iso_structure(&base_iso_path)
        .map(|p| {
            let apks: Vec<_> = p
                .entries
                .iter()
                .filter(|e| !e.is_dir && e.path.to_lowercase().starts_with("/linux-init-apks/") && e.path.to_lowercase().ends_with(".apk"))
                .collect();
            let has_grub = apks.iter().any(|e| e.path.to_lowercase().contains("/grub-"));
            (!apks.is_empty(), has_grub, apks.len())
        })
        .unwrap_or((false, false, 0));

    let extra_apks = if req.bundle_offline_apks {
        if base_has_bundled_apks && (!req.include_fallback_grub || base_has_grub_apk) {
            emit_build_progress(
                app,
                "bundle_apks",
                70,
                0,
                0,
                format!("复用预置镜像内置的 {} 个离线装机组件（零网络请求）", base_apk_count),
            );
            Vec::new()
        } else {
            try_bundle_offline_apks(
                &base_iso_path,
                &req.mirror_id,
                req.slim_image,
                req.include_fallback_grub,
                app,
            )
        }
    } else {
        Vec::new()
    };

    // 4. Generate headless.apkovl.tar.gz with VLAN 1..4094 scanner + mDNS responder + SSH credentials
    emit_build_progress(
        app,
        "build_apkovl",
        75,
        0,
        0,
        "正在生成开机初始化叠加包 headless.apkovl.tar.gz（内嵌 VLAN 探测与 mDNS 广播）...",
    );
    let apkovl_gz = build_apkovl_tar_gz(&req, resolved_pubkey.as_deref())?;

    // 5. Validate optional embedded payload ISOs
    let payload_paths: Vec<PathBuf> = req
        .embedded_payload_isos
        .iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();

    // 6. Stream-repack Isohybrid BIOS + UEFI image
    emit_build_progress(
        app,
        "repack_iso",
        85,
        0,
        0,
        format!(
            "正在流式合成 BIOS/UEFI 双引导 ISO（附加 {} 个离线包、{} 个内嵌系统镜像）...",
            extra_apks.len(),
            payload_paths.len()
        ),
    );
    let out_path = PathBuf::from(req.output_iso_path.trim());
    let initial_slot = LiveIsoSlotConfig {
        root_password_sha512: if req.root_password.is_empty() {
            None
        } else {
            Some(hash_password_sha512_crypt(&req.root_password)?)
        },
        root_password_plain: None,
        ssh_authorized_keys: resolved_pubkey.into_iter().collect(),
        passive_vlan_sniff: true,
        vlan_allowlist: Vec::new(),
        console_hint: None,
    };
    let (size_bytes, sha256) = repack_minimal_live_iso_with_slot(
        &base_iso_path,
        &out_path,
        apkovl_gz,
        &extra_apks,
        &payload_paths,
        "LINUX_INIT_LIVE",
        req.slim_image,
        Some(&initial_slot),
    )?;

    let total_apks_count = if !extra_apks.is_empty() {
        extra_apks.len()
    } else {
        base_apk_count
    };
    let summary = format!(
        "引导镜像已生成：{}（{:.1} MB，{}，离线包 {} 个，内嵌系统 ISO {} 个，已预置 64KB 秒级补丁槽位 /linit-cfg.bin）",
        out_path.display(),
        size_bytes as f64 / (1024.0 * 1024.0),
        if req.slim_image {
            "无损瘦身 Dropbear+parted+GRUB"
        } else {
            "完整标准包"
        },
        total_apks_count,
        payload_paths.len()
    );
    emit_build_progress(app, "done", 100, size_bytes, size_bytes, &summary);

    Ok(LiveIsoBuildResult {
        output_iso_path: out_path.to_string_lossy().to_string(),
        size_bytes,
        sha256,
        bundled_apks_count: total_apks_count,
        embedded_isos_count: payload_paths.len(),
        summary,
    })
}

// ==================== 1.5MB `ipxe-http.iso` Enterprise DHCP-Snooping Bypass Builder ====================

fn locate_cached_ipxe_binary(names: &[&str]) -> Option<(String, Vec<u8>)> {
    let mut dirs_to_check: Vec<PathBuf> = Vec::new();
    if let Ok(d) = crate::storage::app_data_dir() {
        dirs_to_check.push(d.join("iso_cache").join("netboot"));
        dirs_to_check.push(d.join("iso_cache"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent() {
            dirs_to_check.push(p.join("netboot"));
            dirs_to_check.push(p.join("data").join("iso_cache").join("netboot"));
            dirs_to_check.push(p.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs_to_check.push(cwd.join("release"));
        dirs_to_check.push(cwd.join("release").join("netboot"));
    }
    for dir in dirs_to_check {
        for &fname in names {
            let cand = dir.join(fname);
            if cand.is_file() {
                if let Ok(bytes) = fs::read(&cand) {
                    if bytes.len() >= 512 && bytes.len() <= 2_600_000 {
                        return Some((fname.to_string(), bytes));
                    }
                }
            }
        }
    }
    None
}

/// 生成合规的最小 UEFI x86_64 PE/COFF 引导骨架（当本地尚未下载 `snponly.efi`/`ipxe.efi` 时用于生成结构合法的可验证 ISO 骨架）
fn build_uefi_efi_stub_binary(boot_ipxe_script: &str) -> Vec<u8> {
    let mut stub = vec![0u8; 4096];
    // DOS MZ header
    stub[0] = b'M';
    stub[1] = b'Z';
    stub[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    // PE\0\0 signature + COFF File Header (Machine = 0x8664 AMD64)
    stub[0x80..0x84].copy_from_slice(b"PE\0\0");
    stub[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    stub[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    stub[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
    stub[0x96..0x98].copy_from_slice(&0x0206u16.to_le_bytes()); // Characteristics
    // PE32+ Optional Header magic = 0x020B, Subsystem = 10 (EFI_APPLICATION)
    stub[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    stub[0xDC..0xDE].copy_from_slice(&10u16.to_le_bytes());
    // Embed readable boot.ipxe payload inside stub tail for diagnostics
    let script_b = boot_ipxe_script.as_bytes();
    let copy_len = script_b.len().min(stub.len() - 0x400);
    stub[0x400..0x400 + copy_len].copy_from_slice(&script_b[..copy_len]);
    stub
}

fn locate_cached_bios_floppy_image() -> Option<(String, Vec<u8>)> {
    let (name, bytes) = locate_cached_ipxe_binary(&["ipxe.dsk", "ipxe-bios.img"])?;
    if bytes.len() == 1_474_560 && bytes[510] == 0x55 && bytes[511] == 0xAA {
        Some((name, bytes))
    } else {
        None
    }
}

fn fat12_set_entry(fat: &mut [u8], cluster: u16, val: u16) {
    let off = (cluster as usize * 3) / 2;
    if off + 1 >= fat.len() {
        return;
    }
    if cluster % 2 == 0 {
        fat[off] = (val & 0xFF) as u8;
        fat[off + 1] = (fat[off + 1] & 0xF0) | (((val >> 8) & 0x0F) as u8);
    } else {
        fat[off] = (fat[off] & 0x0F) | (((val << 4) & 0xF0) as u8);
        fat[off + 1] = ((val >> 4) & 0xFF) as u8;
    }
}

fn write_fat_dir_entry(
    slot: &mut [u8],
    name_8_3: &[u8; 11],
    attr: u8,
    start_cluster: u16,
    file_size: u32,
) {
    slot[0..11].copy_from_slice(name_8_3);
    slot[11] = attr;
    slot[26..28].copy_from_slice(&start_cluster.to_le_bytes());
    slot[28..32].copy_from_slice(&file_size.to_le_bytes());
}

/// 纯 Rust 构建标准 FAT12 EFI System Partition (`efiboot.img`, 1.44 MiB 或按需 2.88 MiB)
/// 内含 `/EFI/BOOT/BOOTX64.EFI`、`/STARTUP.NSH` 与 `/BOOT.IPX`
fn build_fat12_esp_image(
    efi_binary: &[u8],
    boot_ipxe: &[u8],
    startup_nsh: &[u8],
) -> Result<Vec<u8>, String> {
    let payload_total = efi_binary.len() + boot_ipxe.len() + startup_nsh.len();
    let (total_sectors, sectors_per_cluster, sectors_per_track): (u16, u8, u16) =
        if payload_total <= 1_380_000 {
            (2880, 1, 18) // Standard 1.44 MiB (80 cyl * 2 heads * 18 spt)
        } else if payload_total <= 2_800_000 {
            (5760, 2, 36) // Standard 2.88 MiB (80 cyl * 2 heads * 36 spt)
        } else {
            return Err(format!(
                "UEFI iPXE 二进制体积过大 ({} B)，超出 FAT12 ESP 上限",
                payload_total
            ));
        };

    let bytes_per_sector: usize = 512;
    let reserved_sectors: usize = 1;
    let num_fats: usize = 2;
    let sectors_per_fat: usize = 9;
    let root_entries: usize = 224;
    let root_dir_sectors: usize = (root_entries * 32) / bytes_per_sector; // 14
    let fat1_off = reserved_sectors * bytes_per_sector;
    let fat2_off = fat1_off + sectors_per_fat * bytes_per_sector;
    let root_off = fat2_off + sectors_per_fat * bytes_per_sector;
    let data_off = root_off + root_dir_sectors * bytes_per_sector;
    let cluster_bytes = sectors_per_cluster as usize * bytes_per_sector;

    let mut img = vec![0u8; total_sectors as usize * bytes_per_sector];

    // Boot sector + BIOS Parameter Block (FAT12)
    img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    img[3..11].copy_from_slice(b"MSDOS5.0");
    img[11..13].copy_from_slice(&(bytes_per_sector as u16).to_le_bytes());
    img[13] = sectors_per_cluster;
    img[14..16].copy_from_slice(&(reserved_sectors as u16).to_le_bytes());
    img[16] = num_fats as u8;
    img[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
    img[19..21].copy_from_slice(&total_sectors.to_le_bytes());
    img[21] = 0xF0; // Media descriptor
    img[22..24].copy_from_slice(&(sectors_per_fat as u16).to_le_bytes());
    img[24..26].copy_from_slice(&sectors_per_track.to_le_bytes());
    img[26..28].copy_from_slice(&2u16.to_le_bytes());
    img[38] = 0x29;
    img[39..43].copy_from_slice(&0x2026_0500u32.to_le_bytes());
    img[43..54].copy_from_slice(b"LINIT_IPXE ");
    img[54..62].copy_from_slice(b"FAT12   ");
    img[510] = 0x55;
    img[511] = 0xAA;

    let mut fat = vec![0u8; sectors_per_fat * bytes_per_sector];
    fat12_set_entry(&mut fat, 0, 0xFF0);
    fat12_set_entry(&mut fat, 1, 0xFFF);

    // Reserve Cluster 2 for /EFI and Cluster 3 for /EFI/BOOT
    let efi_dir_cluster: u16 = 2;
    let boot_dir_cluster: u16 = 3;
    fat12_set_entry(&mut fat, efi_dir_cluster, 0xFFF);
    fat12_set_entry(&mut fat, boot_dir_cluster, 0xFFF);
    let mut next_cluster: u16 = 4;

    let max_clusters: u16 =
        (((img.len() - data_off) / cluster_bytes) + 2).min(4080) as u16;

    let mut alloc_file = |data: &[u8]| -> Result<u16, String> {
        if data.is_empty() {
            return Ok(0);
        }
        let need = ((data.len() + cluster_bytes - 1) / cluster_bytes) as u16;
        if next_cluster.saturating_add(need) > max_clusters {
            return Err("FAT12 ESP 镜像空间不足".to_string());
        }
        let first = next_cluster;
        for i in 0..need {
            let cur = first + i;
            let next_val = if i + 1 == need { 0xFFF } else { cur + 1 };
            fat12_set_entry(&mut fat, cur, next_val);
            let src_start = i as usize * cluster_bytes;
            let src_end = (src_start + cluster_bytes).min(data.len());
            let dst_start = data_off + (cur as usize - 2) * cluster_bytes;
            img[dst_start..dst_start + (src_end - src_start)]
                .copy_from_slice(&data[src_start..src_end]);
        }
        next_cluster += need;
        Ok(first)
    };

    let bootx64_cluster = alloc_file(efi_binary)?;
    let startup_cluster = alloc_file(startup_nsh)?;
    let ipxe_script_cluster = alloc_file(boot_ipxe)?;

    // Root directory entries
    write_fat_dir_entry(&mut img[root_off..root_off + 32], b"LINIT_IPXE ", 0x08, 0, 0);
    write_fat_dir_entry(
        &mut img[root_off + 32..root_off + 64],
        b"EFI        ",
        0x10,
        efi_dir_cluster,
        0,
    );
    write_fat_dir_entry(
        &mut img[root_off + 64..root_off + 96],
        b"STARTUP NSH",
        0x20,
        startup_cluster,
        startup_nsh.len() as u32,
    );
    write_fat_dir_entry(
        &mut img[root_off + 96..root_off + 128],
        b"BOOT    IPX",
        0x20,
        ipxe_script_cluster,
        boot_ipxe.len() as u32,
    );

    // /EFI directory (Cluster 2)
    let efi_off = data_off + (efi_dir_cluster as usize - 2) * cluster_bytes;
    write_fat_dir_entry(&mut img[efi_off..efi_off + 32], b".          ", 0x10, efi_dir_cluster, 0);
    write_fat_dir_entry(&mut img[efi_off + 32..efi_off + 64], b"..         ", 0x10, 0, 0);
    write_fat_dir_entry(
        &mut img[efi_off + 64..efi_off + 96],
        b"BOOT       ",
        0x10,
        boot_dir_cluster,
        0,
    );

    // /EFI/BOOT directory (Cluster 3)
    let boot_off = data_off + (boot_dir_cluster as usize - 2) * cluster_bytes;
    write_fat_dir_entry(&mut img[boot_off..boot_off + 32], b".          ", 0x10, boot_dir_cluster, 0);
    write_fat_dir_entry(
        &mut img[boot_off + 32..boot_off + 64],
        b"..         ",
        0x10,
        efi_dir_cluster,
        0,
    );
    write_fat_dir_entry(
        &mut img[boot_off + 64..boot_off + 96],
        b"BOOTX64 EFI",
        0x20,
        bootx64_cluster,
        efi_binary.len() as u32,
    );

    // Mirror FAT1 & FAT2
    img[fat1_off..fat1_off + fat.len()].copy_from_slice(&fat);
    img[fat2_off..fat2_off + fat.len()].copy_from_slice(&fat);
    Ok(img)
}

/// 生成 `~1.5MB ipxe-http.iso`（穿透企业交换机 DHCP Snooping / 禁 ProxyDHCP 的 HTTP 直连启动盘）：
/// - 内嵌指向 `req.console_http_url` 的 `boot.ipxe` 自动引导脚本
/// - 若本地缓存存在 `snponly.efi`/`ipxe.efi`/`undionly.kpxe`，直接打包为标准 FAT12 ESP + El Torito UEFI/BIOS 双引导镜像
/// - 若本地暂无缓存二进制，仍生成结构完全合规的 ISO9660 + El Torito + FAT12 ESP 引导骨架并返回明确提示
pub fn build_ipxe_http_boot_iso(req: &IpxeHttpIsoBuildReq) -> Result<IpxeHttpIsoBuildRes, String> {
    let out_raw = req.output_iso_path.trim();
    if out_raw.is_empty() {
        return Err("请指定 ipxe-http.iso 输出路径".to_string());
    }
    let console_url = req.console_http_url.trim();
    if !console_url.starts_with("http://") && !console_url.starts_with("https://") {
        return Err(format!(
            "console_http_url 必须以 http:// 或 https:// 开头: {}",
            console_url
        ));
    }

    let boot_ipxe = if let Some(custom) = req
        .fallback_ipxe_script
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if custom.ends_with('\n') {
            custom.to_string()
        } else {
            format!("{}\n", custom)
        }
    } else {
        let sep = if console_url.contains('?') { "&" } else { "?" };
        format!(
            "#!ipxe\n\
echo [LinuxInit] Enterprise DHCP-Snooping Bypass HTTP Boot ISO\n\
echo [LinuxInit] Target Console: {url}\n\
:retry_dhcp\n\
dhcp || goto retry_dhcp\n\
echo [LinuxInit] IP=${{net0/ip}} MAC=${{net0/mac}} -> Chaining HTTP boot script...\n\
chain --autofree {url}{sep}mac=${{net0/mac:hexhyp}}&uuid=${{uuid}} || shell\n",
            url = console_url,
            sep = sep
        )
    };

    let startup_nsh = "@echo -off\r\necho [LinuxInit] Launching UEFI HTTP Boot Chainloader...\r\n\\EFI\\BOOT\\BOOTX64.EFI\r\n";

    let cached_efi = locate_cached_ipxe_binary(&["snponly.efi", "ipxe.efi"]);
    // NEVER treat undionly.kpxe / ipxe.lkrn as a 4-sector no-emulation BIOS CD boot image (crashes real BIOS)!
    // Only emit a BIOS El Torito entry when a genuine 1.44MB floppy disk image (ipxe.dsk) is cached (media type 0x02).
    let cached_bios_floppy = locate_cached_bios_floppy_image();
    let cached_aux_lkrn = locate_cached_ipxe_binary(&["ipxe.lkrn"]);

    let (efi_bin, has_real_efi, efi_label) = match cached_efi {
        Some((name, bytes)) => (bytes, true, name),
        None => (
            build_uefi_efi_stub_binary(&boot_ipxe),
            false,
            "skeleton-uefi-stub".to_string(),
        ),
    };

    let esp_img = build_fat12_esp_image(&efi_bin, boot_ipxe.as_bytes(), startup_nsh.as_bytes())?;

    let grub_cfg = format!(
        "set timeout=5\n\
set default=0\n\
\n\
menuentry \"LinuxInitTool UEFI HTTP Boot (iPXE Chainload)\" {{\n\
    echo \"[LinuxInit] Launching UEFI iPXE...\"\n\
    echo \"[LinuxInit] If generic ipxe.efi enters iPXE> prompt, run: dhcp && chain {url}\"\n\
    chainloader /efi/boot/bootx64.efi\n\
}}\n\
\n\
menuentry \"LinuxInitTool BIOS GRUB2 Chainload (ipxe.lkrn + boot.ipxe)\" {{\n\
    if [ -f /boot/ipxe.lkrn ]; then\n\
        linux16 /boot/ipxe.lkrn\n\
        initrd16 /boot.ipxe\n\
    else\n\
        echo \"[LinuxInit] /boot/ipxe.lkrn not present; boot via UEFI or Minimal Live ISO.\"\n\
        sleep 5\n\
    fi\n\
}}\n",
        url = console_url
    );

    let (bios_boot_rel_path, has_real_bios_floppy, bios_label): (Option<String>, bool, String) =
        match &cached_bios_floppy {
            Some((name, _)) => (Some(format!("/boot/{}", name)), true, format!("{} (1.44MB floppy 0x02)", name)),
            None => (None, false, "pure-uefi-only (no invalid 4-sector BIOS image)".to_string()),
        };

    let readme = format!(
        "LinuxInitTool Enterprise DHCP-Snooping Bypass HTTP Boot ISO\n\
Console HTTP URL : {url}\n\
UEFI Payload     : {efi} (real={has_efi})\n\
BIOS El Torito   : {bios} (real_floppy={has_bios})\n\
\n\
UEFI Usage:\n\
  Mount this ISO via BMC/iDRAC/iLO/IPMI Virtual Media or Ventoy.\n\
  NOTE: If {efi} is a generic official build without an embedded auto-run script,\n\
  press Ctrl+B (or wait for iPXE> prompt) and execute:\n\
      dhcp && chain {url}\n\
  A GRUB2 chainload config is also provided at /boot/grub/grub.cfg.\n",
        url = console_url,
        efi = efi_label,
        has_efi = has_real_efi,
        bios = bios_label,
        has_bios = has_real_bios_floppy
    );

    let mut root = DirNode::new("");
    root.insert_file("/boot.ipxe", FileSource::InMemory(boot_ipxe.into_bytes()));
    root.insert_file("/boot/grub/grub.cfg", FileSource::InMemory(grub_cfg.into_bytes()));
    root.insert_file("/efi/efiboot.img", FileSource::InMemory(esp_img));
    if let Some((_, floppy_bytes)) = cached_bios_floppy {
        if let Some(ref rel_p) = bios_boot_rel_path {
            root.insert_file(rel_p, FileSource::InMemory(floppy_bytes));
        }
    }
    if let Some((_, lkrn_bytes)) = cached_aux_lkrn {
        root.insert_file("/boot/ipxe.lkrn", FileSource::InMemory(lkrn_bytes));
    }
    root.insert_file("/readme.txt", FileSource::InMemory(readme.into_bytes()));

    let out_path = PathBuf::from(out_raw);
    let (size_bytes, sha256) = write_iso9660_tree_to_file(
        root,
        None,
        vec![0u8; 16 * SECTOR_SIZE],
        bios_boot_rel_path.as_deref(),
        Some("/efi/efiboot.img"),
        "LINIT_IPXE_HTTP",
        &out_path,
    )?;

    let message = if has_real_efi {
        format!(
            "已生成穿透 DHCP Snooping 的 iPXE HTTP 引导镜像 ({:.2} MB，UEFI={}，BIOS={}，SHA-256={})；提示：若采用的 {} 为未内嵌脚本的官方通用版，UEFI 启动进入 iPXE> 提示符后需执行 `dhcp && chain {}`（同时已附带 /boot/grub/grub.cfg 链式引导配置）",
            size_bytes as f64 / (1024.0 * 1024.0),
            efi_label,
            bios_label,
            &sha256[..12],
            efi_label,
            console_url
        )
    } else {
        format!(
            "已生成合规纯 UEFI El Torito (Platform ID 0xEF) + FAT12 ESP 引导骨架 ({:.2} MB，内嵌指向 {} 的 boot.ipxe 与 /boot/grub/grub.cfg，SHA-256={})；提示：本机缓存尚未检测到 snponly.efi/ipxe.efi，请先下载 iPXE 引导链后重新生成；若使用官方未内嵌脚本的通用 ipxe.efi，需在 iPXE> 提示符执行 `dhcp && chain {}`",
            size_bytes as f64 / (1024.0 * 1024.0),
            console_url,
            &sha256[..12],
            console_url
        )
    };

    Ok(IpxeHttpIsoBuildRes {
        output_path: out_path.to_string_lossy().to_string(),
        size_bytes,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;

    fn create_minimal_base_iso(path: &Path) {
        let mut img = vec![0u8; 32 * SECTOR_SIZE];
        // PVD at 16
        img[16 * SECTOR_SIZE] = 1;
        img[16 * SECTOR_SIZE + 1..16 * SECTOR_SIZE + 6].copy_from_slice(b"CD001");
        img[16 * SECTOR_SIZE + 6] = 1;
        img[16 * SECTOR_SIZE + 40..16 * SECTOR_SIZE + 51].copy_from_slice(b"ALPINE_TEST");
        img[16 * SECTOR_SIZE + 80..16 * SECTOR_SIZE + 84].copy_from_slice(&32u32.to_le_bytes());
        img[16 * SECTOR_SIZE + 128..16 * SECTOR_SIZE + 130]
            .copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        let rr = 16 * SECTOR_SIZE + 156;
        img[rr] = 34;
        img[rr + 2..rr + 6].copy_from_slice(&20u32.to_le_bytes());
        img[rr + 10..rr + 14].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        img[rr + 25] = 0x02;
        img[rr + 32] = 1;
        img[rr + 33] = 0;
        // VDST at 17
        img[17 * SECTOR_SIZE] = 255;
        img[17 * SECTOR_SIZE + 1..17 * SECTOR_SIZE + 6].copy_from_slice(b"CD001");
        img[17 * SECTOR_SIZE + 6] = 1;
        // Root dir at 20
        let d = 20 * SECTOR_SIZE;
        img[d] = 34;
        img[d + 2..d + 6].copy_from_slice(&20u32.to_le_bytes());
        img[d + 10..d + 14].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        img[d + 25] = 0x02;
        img[d + 32] = 1;
        img[d + 33] = 0;
        img[d + 34] = 34;
        img[d + 36..d + 40].copy_from_slice(&20u32.to_le_bytes());
        img[d + 44..d + 48].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        img[d + 59] = 0x02;
        img[d + 66] = 1;
        img[d + 67] = 1;
        let f_off = d + 68;
        let fname = b"README.TXT;1";
        img[f_off] = (33 + fname.len() + 1) as u8;
        img[f_off + 2..f_off + 6].copy_from_slice(&22u32.to_le_bytes());
        img[f_off + 10..f_off + 14].copy_from_slice(&5u32.to_le_bytes());
        img[f_off + 32] = fname.len() as u8;
        img[f_off + 33..f_off + 33 + fname.len()].copy_from_slice(fname);
        img[22 * SECTOR_SIZE..22 * SECTOR_SIZE + 5].copy_from_slice(b"hello");
        fs::write(path, &img).unwrap();
    }

    #[test]
    fn test_sha512_crypt_standard_drepper_vector() {
        // Official Ulrich Drepper SHA-512 crypt reference test vector #1
        let hash = sha512_crypt_with_salt("Hello world!", "saltstring").unwrap();
        assert_eq!(
            hash,
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        let rnd1 = hash_password_sha512_crypt("P@ssw0rd!").unwrap();
        let rnd2 = hash_password_sha512_crypt("P@ssw0rd!").unwrap();
        assert!(rnd1.starts_with("$6$"));
        assert_ne!(rnd1, rnd2, "random salt must yield distinct hashes");
    }

    #[test]
    fn test_patch_live_iso_config_slot_inplace_double_magic_and_tamper() {
        let tmp = std::env::temp_dir().join(format!("linit_slot_test_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let base_iso = tmp.join("base.iso");
        let master_iso = tmp.join("master.iso");
        let patched_iso = tmp.join("patched.iso");
        create_minimal_base_iso(&base_iso);

        let (_sz, _sha) = repack_minimal_live_iso_with_opts(
            &base_iso,
            &master_iso,
            b"fake-ovl".to_vec(),
            &[],
            &[],
            "LINUX_INIT_LIVE",
            true,
        )
        .unwrap();

        // 1. Master ISO must embed 2048B-aligned /linit-cfg.bin
        let parsed_before = parse_iso_structure(&master_iso).unwrap();
        let slot_entry = parsed_before
            .entries
            .iter()
            .find(|e| e.path == "/linit-cfg.bin")
            .expect("master ISO must contain /linit-cfg.bin");
        assert_eq!(slot_entry.size, LINIT_CFG_SLOT_SIZE as u64);

        // 2. Patch copy & verify slot offset, alignment, SHA-256, NO plaintext password, and untouched ISO metadata
        let res = patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: master_iso.to_string_lossy().to_string(),
            output_iso_path: patched_iso.to_string_lossy().to_string(),
            config: LiveIsoSlotConfig {
                root_password_sha512: None,
                root_password_plain: Some("SuperSecretPlain123!".into()),
                ssh_authorized_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest op@host".into()],
                passive_vlan_sniff: true,
                vlan_allowlist: vec![100, 200],
                console_hint: Some("10.0.0.5:18080".into()),
            },
        })
        .unwrap();

        assert_eq!(res.slot_offset % 2048, 0);
        assert_eq!(res.slot_offset, slot_entry.lba as u64 * SECTOR_SIZE as u64);
        assert_eq!(res.payload_sha256.len(), 64);

        let patched_bytes = fs::read(&patched_iso).unwrap();
        let master_bytes = fs::read(&master_iso).unwrap();
        assert_eq!(patched_bytes.len(), master_bytes.len());
        // Bytes outside the 64KB slot MUST be 100% identical (directory tables, El Torito, MBR/GPT untouched!)
        let s_off = res.slot_offset as usize;
        assert_eq!(&patched_bytes[..s_off], &master_bytes[..s_off]);
        assert_eq!(
            &patched_bytes[s_off + LINIT_CFG_SLOT_SIZE..],
            &master_bytes[s_off + LINIT_CFG_SLOT_SIZE..]
        );
        // Plaintext password MUST NEVER appear anywhere in patched ISO!
        assert!(
            !patched_bytes
                .windows(b"SuperSecretPlain123!".len())
                .any(|w| w == b"SuperSecretPlain123!"),
            "plaintext password must never be stored in /linit-cfg.bin"
        );

        // Decode & verify integrity
        let slot_slice = &patched_bytes[s_off..s_off + LINIT_CFG_SLOT_SIZE];
        let (decoded, sha_check) = decode_live_iso_config_slot(slot_slice).unwrap();
        assert_eq!(sha_check, res.payload_sha256);
        assert!(decoded
            .root_password_sha512
            .as_deref()
            .unwrap_or("")
            .starts_with("$6$"));
        assert_eq!(decoded.vlan_allowlist, vec![100, 200]);
        assert_eq!(decoded.console_hint.as_deref(), Some("10.0.0.5:18080"));

        // 3. Tamper detection: flipping 1 byte inside JSON payload MUST fail SHA-256 verification
        let mut tampered_slot = slot_slice.to_vec();
        tampered_slot[70] ^= 0x01;
        assert!(decode_live_iso_config_slot(&tampered_slot).is_err());

        // 4. Double-magic rejection: appending a second LINIT_CFG_SLOT_MAGIC to ISO MUST refuse patch
        let double_iso = tmp.join("double_magic.iso");
        let mut dup_bytes = master_bytes.clone();
        dup_bytes.extend_from_slice(LINIT_CFG_SLOT_MAGIC);
        dup_bytes.resize(dup_bytes.len() + SECTOR_SIZE, 0);
        fs::write(&double_iso, &dup_bytes).unwrap();
        let dup_err = patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: double_iso.to_string_lossy().to_string(),
            output_iso_path: double_iso.to_string_lossy().to_string(),
            config: LiveIsoSlotConfig::default(),
        })
        .unwrap_err();
        assert!(dup_err.contains("2 处") || dup_err.contains("唯一"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_make_unique_iso_id_dedup_long_names() {
        let mut used = HashSet::new();
        let a = make_unique_iso_id("very_long_package_name_prefix_alpha_001.apk", false, &mut used);
        let b = make_unique_iso_id("very_long_package_name_prefix_alpha_002.apk", false, &mut used);
        let c = make_unique_iso_id("very_long_package_name_prefix_alpha_003.apk", false, &mut used);
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
        assert!(a.ends_with(b";1") && b.ends_with(b";1") && c.ends_with(b";1"));
        assert!(b.len() <= 30 && c.len() <= 30);
    }

    #[test]
    fn test_parse_udf_file_entry_multi_allocation_descriptors() {
        let tmp = std::env::temp_dir().join(format!("linit_udf_multi_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let udf_path = tmp.join("udf_multi.bin");

        // Build synthetic 10-sector file: sector 2 = FE (Tag 261) with 2 non-contiguous short_ad extents:
        // Extent 1 at rel LBA 4 (len 2048), Extent 2 at rel LBA 7 (len 1024); part_start = 1
        let mut img = vec![0u8; 10 * SECTOR_SIZE];
        let fe_off = 2 * SECTOR_SIZE;
        img[fe_off..fe_off + 2].copy_from_slice(&261u16.to_le_bytes()); // Tag 261 (FE)
        img[fe_off + 27] = 5; // Regular file
        img[fe_off + 34..fe_off + 36].copy_from_slice(&0u16.to_le_bytes()); // flags alloc_type = 0 (short_ad)
        img[fe_off + 56..fe_off + 64].copy_from_slice(&3072u64.to_le_bytes()); // info_len = 3072
        img[fe_off + 168..fe_off + 172].copy_from_slice(&0u32.to_le_bytes()); // l_ea = 0
        img[fe_off + 172..fe_off + 176].copy_from_slice(&16u32.to_le_bytes()); // l_ad = 16 (2 short_ads)
        // AD 1: len=2048, rel_lba=4 -> abs_lba=5
        img[fe_off + 176..fe_off + 180].copy_from_slice(&2048u32.to_le_bytes());
        img[fe_off + 180..fe_off + 184].copy_from_slice(&4u32.to_le_bytes());
        // AD 2: len=1024, rel_lba=7 -> abs_lba=8
        img[fe_off + 184..fe_off + 188].copy_from_slice(&1024u32.to_le_bytes());
        img[fe_off + 188..fe_off + 192].copy_from_slice(&7u32.to_le_bytes());

        // Write distinct data into abs_lba=5 and abs_lba=8
        img[5 * SECTOR_SIZE..6 * SECTOR_SIZE].fill(0xAA);
        img[8 * SECTOR_SIZE..8 * SECTOR_SIZE + 1024].fill(0xBB);
        fs::write(&udf_path, &img).unwrap();

        let mut f = File::open(&udf_path).unwrap();
        let fe = parse_udf_file_entry(&mut f, img.len() as u64, 2, 1).unwrap();
        assert!(!fe.is_dir);
        assert_eq!(fe.info_len, 3072);
        assert_eq!(fe.extents, vec![(Some(5), 2048), (Some(8), 1024)]);

        // Cross-extent read spanning boundary [2040..2056] must return 8x 0xAA + 8x 0xBB!
        let cross = read_udf_extents_slice(&mut f, img.len() as u64, &fe.extents, 2040, 16).unwrap();
        assert_eq!(&cross[..8], &[0xAA; 8]);
        assert_eq!(&cross[8..], &[0xBB; 8]);

        // Also test read_iso_file_bytes with multi-extent + sparse (ext_type == 1 & 2) zero-fill extents!
        let sparse_path = tmp.join("udf_sparse.bin");
        let mut simg = vec![0u8; 10 * SECTOR_SIZE];
        let sfe_off = 2 * SECTOR_SIZE;
        simg[sfe_off..sfe_off + 2].copy_from_slice(&261u16.to_le_bytes());
        simg[sfe_off + 27] = 5;
        simg[sfe_off + 34..sfe_off + 36].copy_from_slice(&0u16.to_le_bytes()); // short_ad
        simg[sfe_off + 56..sfe_off + 64].copy_from_slice(&5120u64.to_le_bytes());
        simg[sfe_off + 168..sfe_off + 172].copy_from_slice(&0u32.to_le_bytes());
        simg[sfe_off + 172..sfe_off + 176].copy_from_slice(&24u32.to_le_bytes()); // 3 short_ads
        // AD 1: recorded (ext_type=0), len=2048, rel_lba=4 -> abs_lba=5
        simg[sfe_off + 176..sfe_off + 180].copy_from_slice(&2048u32.to_le_bytes());
        simg[sfe_off + 180..sfe_off + 184].copy_from_slice(&4u32.to_le_bytes());
        // AD 2: allocated-not-recorded zero-fill (ext_type=1 => bit 30 set), len=2048
        simg[sfe_off + 184..sfe_off + 188].copy_from_slice(&((1u32 << 30) | 2048u32).to_le_bytes());
        simg[sfe_off + 188..sfe_off + 192].copy_from_slice(&0u32.to_le_bytes());
        // AD 3: recorded (ext_type=0), len=1024, rel_lba=7 -> abs_lba=8
        simg[sfe_off + 192..sfe_off + 196].copy_from_slice(&1024u32.to_le_bytes());
        simg[sfe_off + 196..sfe_off + 200].copy_from_slice(&7u32.to_le_bytes());
        simg[5 * SECTOR_SIZE..6 * SECTOR_SIZE].fill(0xCC);
        simg[8 * SECTOR_SIZE..8 * SECTOR_SIZE + 1024].fill(0xDD);
        fs::write(&sparse_path, &simg).unwrap();

        let mut sf = File::open(&sparse_path).unwrap();
        let sfe = parse_udf_file_entry(&mut sf, simg.len() as u64, 2, 1).unwrap();
        assert_eq!(sfe.extents, vec![(Some(5), 2048), (None, 2048), (Some(8), 1024)]);

        // Reading across physical -> sparse zero -> physical MUST preserve exact logical offsets!
        let span = read_udf_extents_slice(&mut sf, simg.len() as u64, &sfe.extents, 2044, 2056).unwrap();
        assert_eq!(&span[0..4], &[0xCC; 4]);
        assert_eq!(&span[4..2052], &[0x00; 2048]);
        assert_eq!(&span[2052..2056], &[0xDD; 4]);

        // read_iso_file_bytes MUST read multi-extent + sparse UDF entries seamlessly
        let entry = IsoEntry {
            path: "/sources/install.wim".into(),
            is_dir: false,
            lba: 5,
            size: 5120,
            raw_id: b"install.wim".to_vec(),
            byte_offset_in_sector: 0,
            udf_extents: sfe.extents,
        };
        let full = read_iso_file_bytes(&mut sf, &entry, 5120).unwrap();
        assert_eq!(full.len(), 5120);
        assert_eq!(&full[0..2048], &[0xCC; 2048]);
        assert_eq!(&full[2048..4096], &[0x00; 2048]);
        assert_eq!(&full[4096..5120], &[0xDD; 1024]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_build_ipxe_http_boot_iso_valid_iso9660_and_eltorito() {
        let tmp = std::env::temp_dir().join(format!("linit_ipxe_iso_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let out_iso = tmp.join("ipxe-http.iso");

        let res = build_ipxe_http_boot_iso(&IpxeHttpIsoBuildReq {
            output_iso_path: out_iso.to_string_lossy().to_string(),
            console_http_url: "http://10.10.20.5:18080/boot/dynamic.ipxe".into(),
            fallback_ipxe_script: None,
        })
        .unwrap();

        assert!(res.size_bytes >= 1_400_000 && res.size_bytes <= 4_500_000);
        assert!(
            res.message.contains("chain http://10.10.20.5:18080/boot/dynamic.ipxe"),
            "must honestly disclose manual iPXE> chain command when generic ipxe.efi is used"
        );
        let parsed = parse_iso_structure(&out_iso).unwrap();
        assert_eq!(parsed.volume_id, "LINIT_IPXE_HTTP");
        assert!(parsed.boot_catalog_lba.is_some());
        assert!(parsed.efi_boot_lba.is_some());

        let mut f = File::open(&out_iso).unwrap();
        // When pure-UEFI (no 1.44MB ipxe.dsk cached), Validation Entry MUST have Platform ID = 0xEF and valid checksum!
        if parsed.bios_boot_lba.is_none() {
            let mut cat = [0u8; SECTOR_SIZE];
            read_sector(&mut f, parsed.boot_catalog_lba.unwrap(), &mut cat).unwrap();
            assert_eq!(cat[0], 0x01);
            assert_eq!(cat[1], 0xEF, "single-EFI El Torito Validation Entry must use Platform ID 0xEF");
            let sum: u16 = (0..32)
                .step_by(2)
                .fold(0u16, |acc, i| acc.wrapping_add(u16::from_le_bytes([cat[i], cat[i + 1]])));
            assert_eq!(sum, 0, "El Torito Validation Entry 16-bit checksum must sum to 0");
        }

        let ipxe_ent = parsed
            .entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case("/boot.ipxe"))
            .expect("missing /boot.ipxe");
        let ipxe_bytes = read_iso_file_bytes(&mut f, ipxe_ent, 8192).unwrap();
        let ipxe_txt = String::from_utf8_lossy(&ipxe_bytes);
        assert!(ipxe_txt.starts_with("#!ipxe"));
        assert!(ipxe_txt.contains("http://10.10.20.5:18080/boot/dynamic.ipxe"));

        let grub_ent = parsed
            .entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case("/boot/grub/grub.cfg"))
            .expect("missing /boot/grub/grub.cfg");
        let grub_bytes = read_iso_file_bytes(&mut f, grub_ent, 8192).unwrap();
        assert!(String::from_utf8_lossy(&grub_bytes).contains("http://10.10.20.5:18080/boot/dynamic.ipxe"));

        let esp_ent = parsed
            .entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case("/efi/efiboot.img"))
            .expect("missing /efi/efiboot.img");
        let esp_hdr = read_iso_file_bytes(&mut f, esp_ent, 512).unwrap();
        assert_eq!(&esp_hdr[54..62], b"FAT12   ");
        assert_eq!(&esp_hdr[510..512], &[0x55, 0xAA]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_el_torito_single_efi_0xef_floppy_0x02_and_fat12_288mb_spt() {
        // 1. Single-EFI El Torito catalog MUST set Platform ID = 0xEF and valid checksum
        let cat_efi = build_el_torito_catalog(None, 0, 0x00, Some(123), 2880);
        assert_eq!(cat_efi[0], 0x01);
        assert_eq!(cat_efi[1], 0xEF);
        let sum_efi: u16 = (0..32)
            .step_by(2)
            .fold(0u16, |acc, i| acc.wrapping_add(u16::from_le_bytes([cat_efi[i], cat_efi[i + 1]])));
        assert_eq!(sum_efi, 0);
        assert_eq!(cat_efi[32], 0x88);
        assert_eq!(cat_efi[33], 0x00);
        assert_eq!(u32::from_le_bytes([cat_efi[40], cat_efi[41], cat_efi[42], cat_efi[43]]), 123);

        // 2. Dual BIOS 1.44MB floppy emulation (media_type=0x02) + UEFI
        let cat_dual = build_el_torito_catalog(Some(50), 1, 0x02, Some(200), 2880);
        assert_eq!(cat_dual[1], 0x00);
        assert_eq!(cat_dual[32], 0x88);
        assert_eq!(cat_dual[33], 0x02, "1.44MB floppy emulation media type must be 0x02");
        assert_eq!(u16::from_le_bytes([cat_dual[38], cat_dual[39]]), 1);
        assert_eq!(cat_dual[64], 0x91);
        assert_eq!(cat_dual[65], 0xEF);

        // 3. FAT12 2.88MB ESP image MUST set BPB sectors_per_track = 36 (not 18!)
        let big_efi = vec![0x90u8; 1_500_000];
        let esp_288 = build_fat12_esp_image(&big_efi, b"#!ipxe\n", b"boot\r\n").unwrap();
        assert_eq!(esp_288.len(), 5760 * 512);
        assert_eq!(u16::from_le_bytes([esp_288[24], esp_288[25]]), 36);
        assert_eq!(esp_288[13], 2);
    }

    #[test]
    fn test_build_dir_record_with_su_200b_long_name_no_u8_overflow() {
        let long_name = "a".repeat(200);
        let id = make_iso_id(&long_name, false);
        let rec = build_dir_record(42, 1024, 0x00, &id, Some(&long_name));
        assert!(rec.len() <= 254, "directory record len {} must never exceed 254", rec.len());
        assert_eq!(rec[0] as usize, rec.len(), "rec[0] must match exact rec.len() with zero u8 overflow");
        let pad_after_id = if id.len() % 2 == 0 { 1 } else { 0 };
        let su_off = 33 + id.len() + pad_after_id;
        let decoded_nm = extract_rock_ridge_nm(&rec[su_off..]).expect("truncated NM must remain valid SUSP");
        assert!(!decoded_nm.is_empty() && decoded_nm.len() <= 200);

        // Direct call to build_dir_record_with_su with oversized raw NM entry must also clamp cleanly <= 254B
        let mut oversized_su = build_rr_px_field(false);
        oversized_su.push(b'N');
        oversized_su.push(b'M');
        oversized_su.push(205u8);
        oversized_su.push(1);
        oversized_su.push(0);
        oversized_su.extend_from_slice(long_name.as_bytes());
        let rec2 = build_dir_record_with_su(42, 1024, 0x00, &id, &oversized_su);
        assert!(rec2.len() <= 254);
        assert_eq!(rec2[0] as usize, rec2.len());
        assert!(extract_rock_ridge_nm(&rec2[su_off..]).is_some());
    }

    #[test]
    fn test_apkovl_zero_python3_mode_0700_and_no_plaintext_password() {
        let req = LiveIsoBuildReq {
            base_source: "local_file".into(),
            mirror_id: "tuna".into(),
            local_base_iso_path: None,
            output_iso_path: "unused.iso".into(),
            root_password: "MyUltraSecretRootPwd99!".into(),
            inject_ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest op@host".into()),
            private_key_path_for_pub: None,
            passphrase: None,
            hostname_prefix: "linux-init-live".into(),
            enable_vlan_scan: true,
            vlan_scan_max: 256,
            enable_mdns: true,
            bundle_offline_apks: true,
            embedded_payload_isos: vec![],
            slim_image: true,
            include_fallback_grub: false,
        };
        let gz_bytes = build_apkovl_tar_gz(&req, req.inject_ssh_public_key.as_deref()).unwrap();
        let mut dec = GzDecoder::new(&gz_bytes[..]);
        let mut tar_bytes = Vec::new();
        dec.read_to_end(&mut tar_bytes).unwrap();
        let tar_txt = String::from_utf8_lossy(&tar_bytes);

        // 1. ZERO python3 anywhere inside apkovl scripts!
        assert!(!tar_txt.contains("python3"), "apkovl scripts must not depend on python3");
        // 2. ZERO plaintext password anywhere inside apkovl!
        assert!(
            !tar_txt.contains("MyUltraSecretRootPwd99!"),
            "plaintext password must never appear in bootstrap script"
        );
        // 3. No PK_TOKEN symmetric public key anti-pattern!
        assert!(!tar_txt.contains("PK_TOKEN="));
        // 4. Priority config loading & chpasswd -e present
        assert!(tar_txt.contains("linit-config.json"));
        assert!(tar_txt.contains("linit-cfg.bin"));
        assert!(tar_txt.contains("chpasswd -e"));
        // 5. Bootstrap script header mode MUST be 0000700 (not 0000755)!
        let mut found_bootstrap_mode = None;
        let mut pos = 0usize;
        while pos + 512 <= tar_bytes.len() {
            let hdr = &tar_bytes[pos..pos + 512];
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            let name = String::from_utf8_lossy(&hdr[..100])
                .trim_end_matches('\0')
                .to_string();
            let mode_s = String::from_utf8_lossy(&hdr[100..108])
                .trim_matches(|c: char| c == '\0' || c == ' ')
                .to_string();
            let size_s = String::from_utf8_lossy(&hdr[124..136])
                .trim_matches(|c: char| c == '\0' || c == ' ')
                .to_string();
            let size = usize::from_str_radix(&size_s, 8).unwrap_or(0);
            if name == "etc/local.d/10-linux-init-bootstrap.start" {
                found_bootstrap_mode = Some(u32::from_str_radix(&mode_s, 8).unwrap_or(0));
            }
            pos += 512 + ((size + 511) & !511);
        }
        assert_eq!(found_bootstrap_mode, Some(0o700));

        // 6. Verify Round 2 Boot-P0-1, Boot-P0-7, Boot-P1-7 fixes inside generated apkovl scripts!
        // umask 077 MUST be isolated in subshell (never bare line in main shell that breaks avahi-daemon)
        assert!(tar_txt.contains("(umask 077; dd if=\"$SLOT_FILE\""));
        assert!(!tar_txt.contains("\n        umask 077\n"));
        assert!(tar_txt.contains("chmod 755 /var/run/avahi-daemon"));
        // POSIX awk char-by-char JSON parser (no fragile sed regexes or awk -F'"')
        assert!(tar_txt.contains("function parse_str("));
        assert!(tar_txt.contains("function skip_val("));
        assert!(!tar_txt.contains("awk -F'\"'"));
        // Overwrite (not append!) /root/.ssh/authorized_keys + sync/clean /etc/linux-init-l2.token
        assert!(tar_txt.contains("> /root/.ssh/authorized_keys)"));
        assert!(!tar_txt.contains(">> /root/.ssh/authorized_keys"));
        assert!(tar_txt.contains("rm -f /etc/linux-init-l2.token"));
        // od -v prevents '*' repeat-line collapsing
        assert!(tar_txt.contains("od -v -An -tx1"));
        assert!(!tar_txt.contains("od -An -tx1"));
        // USB linit-config.json restricted to /sys/block/*/removable == 1 or designated label
        assert!(tar_txt.contains("$_blk/removable"));
        // UDP reply preserves %iface scope in SOCAT_PEERADDR
        assert!(tar_txt.contains("_scope=\"${_peer#*%}\""));
        // Passive L2 sniff tightens tcpdump filter and isolates per-NIC l2_vlans_${NIC}.txt
        assert!(tar_txt.contains("'(vlan or ether proto 0x88cc)'"));
        assert!(!tar_txt.contains("'(vlan or ether proto 0x88cc or arp or icmp6)'"));
        assert!(tar_txt.contains("l2_vlans_${NIC}.txt"));

        // 7. Slot JSON encoding/decoding with OpenSSH pubkey containing quotes, backslashes, and [fe80::1] brackets
        let tricky_key = "from=\"[fe80::1]/64\",command=\"/bin/echo \\\"hi [fe80::1]\\\"\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest op@host";
        let (slot_bytes, _sha) = encode_live_iso_config_slot(&LiveIsoSlotConfig {
            root_password_sha512: None,
            root_password_plain: Some("SlotPwd#2026".into()),
            ssh_authorized_keys: vec![tricky_key.to_string()],
            passive_vlan_sniff: false,
            vlan_allowlist: vec![10, 4094],
            console_hint: Some("http://[fe80::1]:18080 \"main\"".into()),
        })
        .unwrap();
        let payload_len = read_u32_le(&slot_bytes, 32) as usize;
        let json_str = std::str::from_utf8(&slot_bytes[68..68 + payload_len]).unwrap();
        assert!(json_str.contains("\\\""));
        assert!(json_str.contains("[fe80::1]"));
        assert!(json_str.contains("\"l2_auth_token\""));
        assert!(!json_str.contains("SlotPwd#2026"));
        let (decoded, _) = decode_live_iso_config_slot(&slot_bytes).unwrap();
        assert_eq!(decoded.ssh_authorized_keys, vec![tricky_key.to_string()]);
        assert_eq!(decoded.console_hint.as_deref(), Some("http://[fe80::1]:18080 \"main\""));
        assert!(!decoded.passive_vlan_sniff);
        assert_eq!(decoded.vlan_allowlist, vec![10, 4094]);
    }
}
