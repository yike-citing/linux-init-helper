use crate::models::{
    BundledLiveIsoEntry, BundledLiveIsosStatus, IsoInspectResult, LiveIsoBuildProgressEvent,
    LiveIsoBuildReq, LiveIsoBuildResult, OsEditionEntry,
};
use crate::ops::vlan_scan::build_boot_vlan_scanner_scripts;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tauri::Emitter;

const SECTOR_SIZE: usize = 2048;

// ==================== Pure-Rust ISO9660 Reader & Inspector ====================

#[derive(Debug, Clone)]
pub struct IsoEntry {
    pub path: String, // normalized lowercase-free path starting with "/"
    pub is_dir: bool,
    pub lba: u32,
    pub size: u64,
    pub raw_id: Vec<u8>,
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
    f.seek(SeekFrom::Start(entry.lba as u64 * SECTOR_SIZE as u64))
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
                    });
                }
                let _ = is_multi_cont;
            }

            pos += rec_len;
        }
    }

    Ok(ParsedIso {
        volume_id,
        size_bytes,
        boot_catalog_lba,
        bios_boot_lba,
        bios_boot_sectors_512,
        efi_boot_lba,
        efi_boot_sectors_512,
        entries: {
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
            if needs_udf {
                if let Some(udf_entries) = parse_udf_bridge_entries(&mut f, size_bytes) {
                    if udf_entries.len() > entries.len() {
                        udf_entries
                    } else {
                        entries
                    }
                } else {
                    entries
                }
            } else {
                entries
            }
        },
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

/// 解析 UDF File Entry (Tag 261) 或 Extended File Entry (Tag 266) 的第一个 Extent 位置与长度
fn parse_udf_file_entry(
    f: &mut File,
    size_bytes: u64,
    abs_lba: u32,
    part_start: u32,
) -> Option<(bool, u32, u64, bool)> {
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
    let alloc_type = flags & 0x03; // 0 = short_ad, 1 = long_ad, 2 = ext_ad, 3 = embedded inline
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
        // Inline data inside FE itself; caller reads at FE offset if needed
        return Some((is_dir, abs_lba, info_len, true));
    }
    if l_ad >= 8 && alloc_type == 0 && start + 8 <= SECTOR_SIZE {
        let _ext_len = read_u32_le(&sec, start) & 0x3FFF_FFFF;
        let rel_lba = read_u32_le(&sec, start + 4);
        return Some((is_dir, part_start.saturating_add(rel_lba), info_len, false));
    }
    if l_ad >= 16 && alloc_type == 1 && start + 16 <= SECTOR_SIZE {
        let _ext_len = read_u32_le(&sec, start) & 0x3FFF_FFFF;
        let rel_lba = read_u32_le(&sec, start + 4);
        return Some((is_dir, part_start.saturating_add(rel_lba), info_len, false));
    }
    None
}

/// 纯 Rust 只读 UDF 1.02/1.50 Bridge 目录树解析（用于识别 Windows 10/11/Server >4GB ISO）
pub fn parse_udf_bridge_entries(f: &mut File, size_bytes: u64) -> Option<Vec<IsoEntry>> {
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
    let mut queue: VecDeque<(String, u32)> = VecDeque::new();
    let mut visited: HashSet<u32> = HashSet::new();
    queue.push_back(("/".to_string(), root_fe_lba));
    visited.insert(root_fe_lba);

    while let Some((dir_path, dir_fe_lba)) = queue.pop_front() {
        let Some((true, data_lba, info_len, is_inline)) =
            parse_udf_file_entry(f, size_bytes, dir_fe_lba, part_start)
        else {
            continue;
        };
        let clamped_len = (info_len as usize).min(4 * 1024 * 1024);
        let dir_bytes = if is_inline {
            let mut fe_sec = [0u8; SECTOR_SIZE];
            if read_sector(f, data_lba, &mut fe_sec).is_err() {
                continue;
            }
            let tag_id = read_u16_le(&fe_sec, 0);
            let (l_ea, ad_off) = if tag_id == 261 {
                (read_u32_le(&fe_sec, 168) as usize, 176usize)
            } else {
                (read_u32_le(&fe_sec, 208) as usize, 216usize)
            };
            let st = ad_off.saturating_add(l_ea);
            if st >= SECTOR_SIZE {
                continue;
            }
            let take = clamped_len.min(SECTOR_SIZE - st);
            fe_sec[st..st + take].to_vec()
        } else {
            if data_lba as u64 * SECTOR_SIZE as u64 + clamped_len as u64 > size_bytes {
                continue;
            }
            let mut buf = vec![0u8; clamped_len];
            if f.seek(SeekFrom::Start(data_lba as u64 * SECTOR_SIZE as u64)).is_err() {
                continue;
            }
            if f.read_exact(&mut buf).is_err() {
                continue;
            }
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
                            });
                            queue.push_back((full_path, child_fe_lba));
                        }
                    } else if let Some((_, f_lba, f_sz, _)) =
                        parse_udf_file_entry(f, size_bytes, child_fe_lba, part_start)
                    {
                        entries.push(IsoEntry {
                            path: full_path,
                            is_dir: false,
                            lba: f_lba,
                            size: f_sz,
                            raw_id: name.into_bytes(),
                        });
                    }
                }
            }
            pos += rec_len;
        }
    }

    if entries.is_empty() {
        None
    } else {
        Some(entries)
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
        let editions =
            parse_wim_editions_from_file(&mut f, wim_e.lba as u64 * SECTOR_SIZE as u64, wim_e.size);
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

/// 生成包含 OpenSSH、mDNS (Avahi + UDP 53535 广播)、`VLAN 1..4094` 扫描器与预置凭据的 `headless.apkovl.tar.gz`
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
            "mode=live_installer\nversion=0.3.1\nhostname_prefix={}\nvlan_scan={}\nmdns={}\n",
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

    // Layer-2 auth token store (SHA-256 salted tokens ONLY, never plaintext passwords!)
    let mut l2_tok_lines = Vec::new();
    if !req.root_password.is_empty() {
        l2_tok_lines.push(format!(
            "PW_TOKEN={}",
            crate::ops::l2_discover::compute_l2_auth_token_from_password(&req.root_password)
        ));
    }
    if let Some(pk) = resolved_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        l2_tok_lines.push(format!(
            "PK_TOKEN={}",
            crate::ops::l2_discover::compute_l2_auth_token_from_pubkey(pk)
        ));
    }
    if !l2_tok_lines.is_empty() {
        tar.add_file(
            "etc/linux-init-l2.token",
            0o600,
            format!("{}\n", l2_tok_lines.join("\n")).as_bytes(),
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
  </service>
  <service>
    <type>_ssh._tcp</type>
    <port>22</port>
  </service>
</service-group>
"#;
        tar.add_file("etc/avahi/services/linux-init-live.service", 0o644, avahi_svc.as_bytes());

        let update_mdns_sh = r#"#!/bin/sh
# Updates Avahi service TXT metadata with SMBIOS SN/UUID/model, discovered VLANs, MAC, and disk summary
set -u
read_dmi() {
  VAL=$(cat "/sys/class/dmi/id/$1" 2>/dev/null | tr -d '\r\n' || true)
  case "$VAL" in
    ""|"To be filled by O.E.M."|"Default string"|"None"|"System Serial Number"|"Not Specified"|"N/A") echo "" ;;
    *) echo "$VAL" ;;
  esac
}
HN=$(hostname 2>/dev/null || echo linux-init-live)
MAC=$(cat /sys/class/net/$(ls /sys/class/net | grep -Ev '^(lo|docker|veth|br-)' | head -n1)/address 2>/dev/null || echo "")
SN=$(read_dmi product_serial)
UUID=$(read_dmi product_uuid)
VENDOR=$(read_dmi sys_vendor)
PROD=$(read_dmi product_name)
MODEL=$(printf '%s %s' "$VENDOR" "$PROD" | sed 's/^ *//;s/ *$//' | cut -c1-64)
VLANS=""
if [ -s /run/linux-init/vlan_report.tsv ]; then
  VLANS=$(awk -F'|' '{v=($3==""?"untag":$3); printf "%s%s:%s", (NR>1?",":""), v, $6}' /run/linux-init/vlan_report.tsv 2>/dev/null | cut -c1-120)
else
  _NIC=$(ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-|\.)' | head -n1)
  [ -n "$_NIC" ] && VLANS=$(ip -4 -o addr show dev "$_NIC" 2>/dev/null | awk '{printf "untag:%s", $4; exit}' || true)
fi
MEM_MB=$(awk '/MemTotal/ {printf "%dM", $2/1024}' /proc/meminfo 2>/dev/null || echo "")
DISKS=$(lsblk -dno NAME,SIZE 2>/dev/null | grep -Ev '^(loop|ram|zram|sr)' | tr '\n' ',' | sed 's/,$//' | cut -c1-80 || true)
HW="RAM:${MEM_MB} ${DISKS}"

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
        let update_mdns_sh = update_mdns_sh.replace(
            "HW=\"RAM:${MEM_MB} ${DISKS}\"",
            "HW=\"RAM:${MEM_MB} ${DISKS}\"\nSW_HINT=\"\"\n[ -f /run/linux-init/lldp_switch.txt ] && SW_HINT=$(head -n1 /run/linux-init/lldp_switch.txt 2>/dev/null | cut -c1-64)",
        );
        tar.add_file("usr/local/bin/linux-init-update-mdns", 0o755, update_mdns_sh.as_bytes());

        // Lightweight UDP4/UDP6 53535 responder with signed LINIT2|SETIP support
        let udp_reply_sh = r#"#!/bin/sh
# Reads one UDP datagram on stdin (dd returns immediately without waiting for EOF!);
# handles discovery probes and signed LINIT2|SETIP requests
set -u
REQ=$(dd bs=512 count=1 2>/dev/null | tr -d '\0\r\n' || true)
[ -z "$REQ" ] && exit 0

primary_nic() {
  ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-|\.)' | head -n1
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
  _nic=$(primary_nic)
  [ -z "$_nic" ] && exit 0
  _my_mac=$(cat "/sys/class/net/${_nic}/address" 2>/dev/null | tr -d ':-' | tr 'A-Z' 'a-z')
  [ "$_tmac" != "$_my_mac" ] && exit 0
  echo "$_cidr" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[12][0-9]|3[0-2])$' || exit 0
  [ ! -f /etc/linux-init-l2.token ] && exit 0
  _ok=0
  while IFS='=' read -r _k _tok; do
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
NIC=$(primary_nic)
MAC=$(cat "/sys/class/net/${NIC}/address" 2>/dev/null || echo "")
SN=$(read_dmi product_serial)
UUID=$(read_dmi product_uuid)
VENDOR=$(read_dmi sys_vendor)
PROD=$(read_dmi product_name)
MODEL=$(printf '%s %s' "$VENDOR" "$PROD" | sed 's/^ *//;s/ *$//' | cut -c1-64)
SW_HINT=""
[ -f /run/linux-init/lldp_switch.txt ] && SW_HINT=$(head -n1 /run/linux-init/lldp_switch.txt 2>/dev/null | cut -c1-64)
FE80=$(ip -6 -o addr show dev "$NIC" scope link 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || echo "")
VLANS=""
if [ -s /run/linux-init/vlan_report.tsv ]; then
  VLANS=$(awk -F'|' '{v=($3==""?"untag":$3); printf "%s%s:%s", (NR>1?",":""), v, $6}' /run/linux-init/vlan_report.tsv 2>/dev/null | cut -c1-120)
else
  VLANS=$(ip -4 -o addr show dev "$NIC" 2>/dev/null | awk '{printf "untag:%s", $4; exit}' || true)
fi
MEM_MB=$(awk '/MemTotal/ {printf "%dM", $2/1024}' /proc/meminfo 2>/dev/null || echo "")
printf 'LINUX_INIT_ALIVE|%s|22|%s|%s|RAM:%s|LinuxInitLive|%s|%s|%s|%s|%s' "$HN" "$MAC" "$VLANS" "$MEM_MB" "$SN" "$UUID" "$MODEL" "$SW_HINT" "$FE80"
"#;
        tar.add_file("usr/local/libexec/linux-init-udp-reply.sh", 0o755, udp_reply_sh.as_bytes());

        let udp_resp_sh = r#"#!/bin/sh
# Dual-stack UDP4 (broadcast) + UDP6 (ff02::1 link-local) 53535 responder
set -u
if command -v socat >/dev/null 2>&1; then
  socat -T 2 UDP6-RECVFROM:53535,reuseaddr,ipv6only=1,fork EXEC:/usr/local/libexec/linux-init-udp-reply.sh >/dev/null 2>&1 &
  exec socat -T 2 UDP4-RECVFROM:53535,broadcast,reuseaddr,fork EXEC:/usr/local/libexec/linux-init-udp-reply.sh
elif command -v python3 >/dev/null 2>&1; then
  exec python3 - << 'PYEOF'
import socket, subprocess, os
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
sock.bind(("0.0.0.0", 53535))
while True:
    data, addr = sock.recvfrom(512)
    if b"LINUX_INIT_DISCOVER" not in data:
        continue
    hn = socket.gethostname()
    mac = ""
    try:
        for n in sorted(os.listdir("/sys/class/net")):
            if n == "lo" or "." in n or n.startswith(("docker", "veth", "br-")):
                continue
            mac = open(f"/sys/class/net/{n}/address").read().strip()
            break
    except Exception:
        pass
    msg = f"LINUX_INIT_ALIVE|{hn}|22|{mac}||RAM:|LinuxInitLive"
    try:
        sock.sendto(msg.encode(), addr)
    except Exception:
        sock.sendto(msg.encode(), ("255.255.255.255", addr[1]))
PYEOF
fi
exit 0
"#;
        tar.add_file("usr/local/bin/linux-init-udp-responder", 0o755, udp_resp_sh.as_bytes());

        // Pure Layer-2 passive sniffer (802.1Q VLAN tags + LLDP 0x88CC switch/port hint) via Linux AF_PACKET/socat or python3
        let l2_sniff_sh = r#"#!/bin/sh
# Passively sniffs 1.5s of raw L2 frames to learn active 802.1Q VLANs and LLDP switch port hint
set -u
mkdir -p /run/linux-init
NIC="${1:-$(ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-|\.)' | head -n1)}"
[ -z "$NIC" ] && exit 0
if command -v python3 >/dev/null 2>&1; then
  timeout 2 python3 - "$NIC" << 'PYEOF' 2>/dev/null || true
import socket, struct, sys, time
nic = sys.argv[1]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind((nic, 0))
s.settimeout(0.2)
vlans = set()
sw_name, port_id = "", ""
end = time.time() + 1.5
while time.time() < end:
    try:
        pkt = s.recv(2048)
    except Exception:
        continue
    if len(pkt) < 14:
        continue
    off = 12
    et = struct.unpack("!H", pkt[off:off+2])[0]
    off += 2
    if et in (0x8100, 0x88a8) and len(pkt) >= off + 4:
        vid = struct.unpack("!H", pkt[off:off+2])[0] & 0x0fff
        if 1 <= vid <= 4094:
            vlans.add(vid)
        et = struct.unpack("!H", pkt[off+2:off+4])[0]
        off += 4
    if et == 0x88cc:
        p = off
        while p + 2 <= len(pkt):
            hdr = struct.unpack("!H", pkt[p:p+2])[0]
            t, l = hdr >> 9, hdr & 0x1ff
            p += 2
            if t == 0 or p + l > len(pkt):
                break
            v = pkt[p:p+l]
            p += l
            if t == 2 and len(v) > 1:
                port_id = v[1:].decode("utf-8", "ignore").strip()
            elif t == 5:
                sw_name = v.decode("utf-8", "ignore").strip()
if vlans:
    open("/run/linux-init/l2_vlans.txt", "w").write(" ".join(str(x) for x in sorted(vlans)) + "\n")
if sw_name or port_id:
    open("/run/linux-init/lldp_switch.txt", "w").write(f"{sw_name}:{port_id}".strip(":") + "\n")
PYEOF
fi
exit 0
"#;
        tar.add_file("usr/local/bin/linux-init-l2-sniff", 0o755, l2_sniff_sh.as_bytes());

        // Pure Layer-2 EtherType 0x88B5 responder (when python3 is present on Live media)
        let l2_resp_sh = r#"#!/bin/sh
set -u
command -v python3 >/dev/null 2>&1 || exit 0
NIC=$(ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-|\.)' | head -n1)
[ -z "$NIC" ] && exit 0
exec python3 - "$NIC" << 'PYEOF'
import hashlib, os, re, socket, struct, subprocess, sys
nic = sys.argv[1]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5))
s.bind((nic, 0))
def read_dmi(k):
    try:
        v = open(f"/sys/class/dmi/id/{k}").read().strip()
        if v in ("", "To be filled by O.E.M.", "Default string", "None", "System Serial Number", "Not Specified", "N/A"):
            return ""
        return v
    except Exception:
        return ""
def my_mac():
    txt = open(f"/sys/class/net/{nic}/address").read().strip().lower()
    return txt, bytes.fromhex(txt.replace(":", ""))
def load_tokens():
    toks = []
    try:
        for line in open("/etc/linux-init-l2.token"):
            if "=" in line:
                toks.append(line.strip().split("=", 1)[1].strip())
    except Exception:
        pass
    return toks
def send_l2(dst_mac, payload):
    _, src_b = my_mac()
    frame = dst_mac + src_b + b"\x88\xb5" + payload.encode("utf-8", "ignore")
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    s.send(frame)
while True:
    try:
        pkt = s.recv(2048)
    except Exception:
        continue
    if len(pkt) < 14:
        continue
    src_mac = pkt[6:12]
    data = pkt[14:].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
    if data.startswith("LINIT2|DISCOVER"):
        hn = socket.gethostname()
        mac_s, _ = my_mac()
        sn = read_dmi("product_serial")
        uid = read_dmi("product_uuid")
        mdl = (read_dmi("sys_vendor") + " " + read_dmi("product_name")).strip()[:64]
        sw = open("/run/linux-init/lldp_switch.txt").read().strip()[:64] if os.path.exists("/run/linux-init/lldp_switch.txt") else ""
        vlans = ""
        if os.path.exists("/run/linux-init/vlan_report.tsv"):
            rows = []
            for ln in open("/run/linux-init/vlan_report.tsv"):
                c = ln.strip().split("|")
                if len(c) >= 6:
                    rows.append(f"{c[2] or 'untag'}:{c[5]}")
            vlans = ",".join(rows)[:100]
        v4, v6 = "", ""
        try:
            o4 = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", nic]).decode()
            m4 = re.search(r"inet ([0-9.]+)/", o4)
            if m4: v4 = m4.group(1)
            o6 = subprocess.check_output(["ip", "-6", "-o", "addr", "show", "dev", nic, "scope", "link"]).decode()
            m6 = re.search(r"inet6 ([0-9a-fA-F:]+)/", o6)
            if m6: v6 = m6.group(1)
        except Exception:
            pass
        send_l2(src_mac, f"LINIT2|ALIVE|{hn}|22|{mac_s}|{vlans}||LinuxInitLive|{sn}|{uid}|{mdl}|{sw}|{v4}|{v6}")
    elif data.startswith("LINIT2|SETIP|"):
        cols = data.split("|")
        if len(cols) != 6:
            continue
        tmac, cidr, nonce, sig = cols[2].lower().replace(":", "").replace("-", ""), cols[3].strip(), cols[4].strip(), cols[5].strip().lower()
        mac_s, _ = my_mac()
        if tmac != mac_s.replace(":", ""):
            continue
        if not re.match(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[12][0-9]|3[0-2])$", cidr):
            continue
        ok = False
        for tok in load_tokens():
            exp = hashlib.sha256(f"LINIT2-SETIP|{tmac}|{cidr}|{nonce}|{tok}".encode()).hexdigest()
            if exp == sig:
                ok = True
                break
        if ok:
            subprocess.call(["ip", "addr", "replace", cidr, "dev", nic])
            send_l2(src_mac, f"LINIT2|SETIP_OK|{mac_s}|{cidr}")
PYEOF
"#;
        tar.add_file("usr/local/bin/linux-init-l2-responder", 0o755, l2_resp_sh.as_bytes());
    }

    let (dhcp_hook, vlan_scanner) = build_boot_vlan_scanner_scripts(req.vlan_scan_max);
    tar.add_file("usr/local/libexec/linux-init-dhcp-probe.sh", 0o755, dhcp_hook.as_bytes());
    tar.add_file("usr/local/bin/linux-init-vlan-scan", 0o755, vlan_scanner.as_bytes());

    let root_pwd_escaped = req.root_password.replace('\'', "'\"'\"'");
    let set_pwd_line = if req.root_password.is_empty() {
        "echo '[INFO] 未设置 root 密码，请使用预置 SSH 私钥免密登录。'".to_string()
    } else {
        format!(
            "printf 'root:%s\\n' '{}' | chpasswd -c sha512 2>/dev/null || printf 'root:%s\\n' '{}' | chpasswd 2>/dev/null || true\npasswd -u root >/dev/null 2>&1 || true",
            root_pwd_escaped, root_pwd_escaped
        )
    };

    let bootstrap_sh = format!(
        r#"#!/bin/sh
# LinuxInitLive automatic boot bootstrap script
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# 1. Assign unique hostname <prefix>-<last6_mac> and bring up loopback
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true
MAC_HEX=$(cat /sys/class/net/$(ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-)' | head -n1)/address 2>/dev/null | tr -d ':' | tail -c 7 | head -c 6 || echo "000000")
[ -z "$MAC_HEX" ] && MAC_HEX="000000"
HOST_NAME="{hn_prefix}-${{MAC_HEX}}"
echo "$HOST_NAME" > /etc/hostname
hostname "$HOST_NAME" 2>/dev/null || echo "$HOST_NAME" > /proc/sys/kernel/hostname

# 2. Ensure /etc/shells lists /bin/sh & /bin/ash (Dropbear checks valid login shell) and set root password
touch /etc/shells
grep -qx '/bin/sh' /etc/shells 2>/dev/null || echo '/bin/sh' >> /etc/shells
grep -qx '/bin/ash' /etc/shells 2>/dev/null || echo '/bin/ash' >> /etc/shells
{set_pwd_line}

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
      if [ -f /mnt/linux-init-media/linux-init-live.marker ] || [ -d /mnt/linux-init-media/linux-init-apks ] || [ -d /mnt/linux-init-media/LINUX_INIT_APKS ]; then
        MEDIA_ROOT="/mnt/linux-init-media"
        [ -d "$MEDIA_ROOT/linux-init-apks" ] && APK_DIR_NAME="linux-init-apks"
        [ -z "$APK_DIR_NAME" ] && [ -d "$MEDIA_ROOT/LINUX_INIT_APKS" ] && APK_DIR_NAME="LINUX_INIT_APKS"
        break
      fi
      umount /mnt/linux-init-media 2>/dev/null || true
    fi
  done
fi

if [ -n "$MEDIA_ROOT" ]; then
  if [ -n "$APK_DIR_NAME" ] && ls "$MEDIA_ROOT/$APK_DIR_NAME"/*.apk >/dev/null 2>&1; then
    REPO_ARG=""
    [ -d "$MEDIA_ROOT/apks" ] && REPO_ARG="--repository $MEDIA_ROOT/apks"
    if ! apk add --no-network --allow-untrusted --force-non-repository $REPO_ARG "$MEDIA_ROOT/$APK_DIR_NAME"/*.apk >/tmp/linux-init-apk.log 2>&1; then
      apk add --no-network --allow-untrusted --force-non-repository "$MEDIA_ROOT/$APK_DIR_NAME"/*.apk >>/tmp/linux-init-apk.log 2>&1 || true
    fi
    if ! command -v dropbear >/dev/null 2>&1 || ! command -v wimlib-imagex >/dev/null 2>&1; then
      for pkg_pat in 'skalibs-libs-*.apk' 'utmps-libs-*.apk' 'dropbear-*.apk' 'socat-*.apk' 'nbd-client-*.apk' 'sfdisk-*.apk' 'dosfstools-*.apk' 'ntfs-3g-*.apk' 'wimlib-*.apk' 'efivar-libs-*.apk' 'efibootmgr-*.apk' 'squashfs-tools-*.apk'; do
        if ls "$MEDIA_ROOT/$APK_DIR_NAME"/$pkg_pat >/dev/null 2>&1; then
          apk add --no-network --allow-untrusted --force-non-repository "$MEDIA_ROOT/$APK_DIR_NAME"/$pkg_pat >>/tmp/linux-init-apk.log 2>&1 || true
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

# 3b. Enable IPv6 link-local (fe80::), bring up NICs, fast DHCP with background -b retry
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 || true
FOUND_NIC=0
for p in /sys/class/net/*; do
  [ -d "$p" ] || continue
  dev=$(basename "$p")
  case "$dev" in
    lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
  esac
  [ -d "$p/wireless" ] && continue
  if [ -e "$p/device" ]; then
    FOUND_NIC=1
    ip link set "$dev" up 2>/dev/null || true
  fi
done

if [ "$FOUND_NIC" = "0" ]; then
  {{
    echo "=================================================================="
    echo "  [警告] 当前内核未识别到任何物理/虚拟以太网卡！"
    echo "  若为物理机/ESXi/e1000e，请改用 linux-init-live-x86_64-standard.iso"
    echo "=================================================================="
  }} > /dev/tty1 2>/dev/null || true
else
  for _w in 1 2 3; do
    _up=0
    for p in /sys/class/net/*; do
      [ -e "$p/device" ] || continue
      [ "$(cat "$p/carrier" 2>/dev/null || echo 0)" = "1" ] && _up=1
    done
    [ "$_up" = "1" ] && break
    sleep 1
  done
  if [ -x /usr/local/libexec/linux-init-dhcp-probe.sh ]; then
    for p in /sys/class/net/*; do
      [ -d "$p" ] || continue
      dev=$(basename "$p")
      case "$dev" in
        lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
      esac
      [ -d "$p/wireless" ] && continue
      if [ -e "$p/device" ]; then
        if ! ip -4 addr show dev "$dev" 2>/dev/null | grep -q 'inet '; then
          if ! udhcpc -i "$dev" -n -q -t 4 -T 1 -s /usr/local/libexec/linux-init-dhcp-probe.sh >/dev/null 2>&1; then
            udhcpc -i "$dev" -t 4 -T 1 -A 3 -b -s /usr/local/libexec/linux-init-dhcp-probe.sh >/dev/null 2>&1 || true
          fi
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
  echo "LinuxInitLive v0.3.1 ($HOST_NAME) — $SSH_STATUS (user: root)"
  ip -4 -o addr show 2>/dev/null | awk '$2!="lo"{{printf "  IPv4: %s %s\n", $2, $4}}'
  ip -6 -o addr show scope link 2>/dev/null | awk '$2!="lo"{{printf "  IPv6 L2: %s %s\n", $2, $4}}'
  [ "$FOUND_NIC" = "0" ] && echo "  [警告] 未检测到网卡驱动，物理机请改用 standard 全驱版 ISO"
  echo ""
}} > /etc/issue 2>/dev/null || true

# 5. Start VLAN 1..{vlan_max} DHCP + connectivity scanner
if [ "{enable_vlan}" = "1" ] && [ -x /usr/local/bin/linux-init-vlan-scan ]; then
  /usr/local/bin/linux-init-vlan-scan &
fi

# 6. Start mDNS (avahi-daemon) & UDP 53535 broadcast responder for Console batch discovery
if [ "{enable_mdns}" = "1" ]; then
  if command -v avahi-daemon >/dev/null 2>&1; then
    grep -q '^avahi:' /etc/group 2>/dev/null || addgroup -S avahi 2>/dev/null || true
    grep -q '^avahi:' /etc/passwd 2>/dev/null || adduser -S -D -H -G avahi avahi 2>/dev/null || true
    mkdir -p /var/run/avahi-daemon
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
        set_pwd_line = set_pwd_line,
        vlan_max = req.vlan_scan_max.clamp(1, 4094),
        enable_vlan = if req.enable_vlan_scan { 1 } else { 0 },
        enable_mdns = if req.enable_mdns { 1 } else { 0 },
    );

    tar.add_file("etc/local.d/10-linux-init-bootstrap.start", 0o755, bootstrap_sh.as_bytes());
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
    if out.len() > 28 {
        out.truncate(28);
    }
    if !is_dir {
        out.push_str(";1");
    }
    out.into_bytes()
}

fn build_rr_nm_field(name: &str) -> Vec<u8> {
    let nb = name.as_bytes();
    let max_chunk = nb.len().min(200);
    let mut su = Vec::with_capacity(5 + max_chunk);
    su.push(b'N');
    su.push(b'M');
    su.push((5 + max_chunk) as u8);
    su.push(1);
    su.push(0);
    su.extend_from_slice(&nb[..max_chunk]);
    su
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
    let mut rec_len = 33 + id.len() + pad_after_id + su.len();
    if rec_len % 2 != 0 {
        rec_len += 1;
    }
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
    let su_off = 33 + id.len() + pad_after_id;
    rec[su_off..su_off + su.len()].copy_from_slice(su);
    rec
}

fn build_dir_record(
    lba: u32,
    size: u32,
    flags: u8,
    id: &[u8],
    rr_name: Option<&str>,
) -> Vec<u8> {
    let mut su = build_rr_px_field((flags & 0x02) != 0);
    if let Some(name) = rr_name {
        su.extend_from_slice(&build_rr_nm_field(name));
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
    efi_lba: Option<u32>,
    efi_sectors_512: u16,
) -> Vec<u8> {
    let mut cat = vec![0u8; SECTOR_SIZE];
    // Validation Entry (offset 0..32)
    cat[0] = 0x01; // Header ID
    cat[1] = 0x00; // Platform ID: 80x86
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
        cat[33] = 0x00; // No emulation
        cat[38..40].copy_from_slice(&bios_sectors_512.max(4).to_le_bytes());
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

/// 纯 Rust 流式重打包 Minimal Bootable Live ISO（保留 BIOS/UEFI El Torito 与 Syslinux Hybrid MBR，可选无损瘦身）
pub fn repack_minimal_live_iso_with_opts(
    base_iso_path: &Path,
    output_iso_path: &Path,
    apkovl_gz: Vec<u8>,
    extra_apks: &[(String, Vec<u8>)],
    payload_isos: &[PathBuf],
    volume_label: &str,
    slim_image: bool,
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
        {
            continue;
        }
        if slim_image && should_prune_in_slim_mode(&e.path, has_bundled_dropbear) {
            continue;
        }
        if parsed.bios_boot_lba == Some(e.lba) || lc.ends_with("/isolinux.bin") {
            bios_boot_rel_path = Some(e.path.clone());
        }
        if parsed.efi_boot_lba == Some(e.lba) || lc.ends_with("/efi.img") || lc.ends_with("/efiboot.img") {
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
    let mut bfs_queue: VecDeque<(usize, String, DirNode)> = VecDeque::new();
    bfs_queue.push_back((0, "/".to_string(), root));

    while let Some((parent_idx, full_path, node)) = bfs_queue.pop_front() {
        let my_idx = dirs.len();
        let base_name = if my_idx == 0 {
            ""
        } else {
            full_path.rsplit('/').next().unwrap_or("")
        };
        let DirNode {
            iso_id,
            children_dirs,
            children_files,
        } = node;
        dirs.push(FlatDir {
            path: full_path.clone(),
            iso_id: if my_idx == 0 { vec![0x00] } else { iso_id },
            joliet_id: if my_idx == 0 {
                vec![0x00]
            } else {
                encode_joliet_id(base_name, true)
            },
            parent_idx,
            child_dir_indices: Vec::new(),
            files: children_files
                .into_iter()
                .map(|(n, s)| {
                    let iso_id = make_iso_id(&n, false);
                    let joliet_id = encode_joliet_id(&n, false);
                    (n, iso_id, joliet_id, s)
                })
                .collect(),
            lba: 0,
            dir_size: 0,
            j_lba: 0,
            j_dir_size: 0,
        });
        if my_idx != 0 {
            dirs[parent_idx].child_dir_indices.push(my_idx);
        }
        // BTreeMap keeps children sorted alphabetically by name
        for (cname, cnode) in children_dirs {
            let child_path = if full_path == "/" {
                format!("/{}", cname)
            } else {
                format!("{}/{}", full_path, cname)
            };
            bfs_queue.push_back((my_idx, child_path, cnode));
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

    // Reserve sectors:
    // 0..16       : System area (Hybrid MBR)
    // 16          : PVD (ISO9660 + Rock Ridge)
    // 17          : El Torito Boot Record
    // 18          : Joliet Level 3 SVD (UTF-16BE exact case-preserved names!)
    // 19          : VDST
    // 20..        : ISO L-Path, ISO M-Path, Joliet L-Path, Joliet M-Path
    // boot_cat_lba: El Torito Boot Catalog
    // ..          : ISO9660+RR directory sectors
    // ..          : Joliet UCS-2BE directory sectors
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

            if bios_boot_rel_path.as_deref() == Some(full_p.as_str()) {
                new_bios_lba = Some(flba);
                new_bios_sz = sz;
            }
            if efi_boot_rel_path.as_deref() == Some(full_p.as_str()) {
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
    if let (Some(bpath), Some(blba)) = (&bios_boot_rel_path, new_bios_lba) {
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
    let effective_volume_label = if volume_label == "LINUX_INIT_LIVE"
        && payload_isos.is_empty()
        && !parsed.volume_id.trim().is_empty()
    {
        parsed.volume_id.trim()
    } else {
        volume_label
    };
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
    let bios_sec_512 = if new_bios_sz > 0 { 4u16 } else { 0u16 };
    let efi_sec_512 = ((new_efi_sz + 511) / 512).min(u16::MAX as u64) as u16;
    let boot_cat = build_el_torito_catalog(new_bios_lba, bios_sec_512, new_efi_lba, efi_sec_512);

    // Patch Syslinux Hybrid MBR (sector 0) if present
    if sys_area[510] == 0x55 && sys_area[511] == 0xAA {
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
                stream_copy_slice(&mut base_file, offset, size, &mut writer, &mut hasher)?;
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

    let mut wanted_roots: Vec<&str> = if slim_image {
        vec![
            "dropbear",
            "sfdisk",
            "avahi",
            "e2fsprogs",
            "dosfstools",
            "xfsprogs",
            "ntfs-3g-progs",
            "wimlib",
            "efibootmgr",
            "squashfs-tools",
            "kexec-tools",
            "lsblk",
            "nbd-client",
            "socat",
            "cpio",
        ]
    } else {
        vec![
            "openssh",
            "avahi",
            "parted",
            "sfdisk",
            "e2fsprogs",
            "dosfstools",
            "xfsprogs",
            "ntfs-3g-progs",
            "wimlib",
            "efibootmgr",
            "squashfs-tools",
            "kexec-tools",
            "lsblk",
            "nbd-client",
            "socat",
            "cpio",
        ]
    };
    if include_fallback_grub || !slim_image {
        wanted_roots.extend(["grub", "grub-bios", "grub-efi"]);
    }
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
    let (size_bytes, sha256) = repack_minimal_live_iso_with_opts(
        &base_iso_path,
        &out_path,
        apkovl_gz,
        &extra_apks,
        &payload_paths,
        "LINUX_INIT_LIVE",
        req.slim_image,
    )?;

    let total_apks_count = if !extra_apks.is_empty() {
        extra_apks.len()
    } else {
        base_apk_count
    };
    let summary = format!(
        "引导镜像已生成：{}（{:.1} MB，{}，离线包 {} 个，内嵌系统 ISO {} 个）",
        out_path.display(),
        size_bytes as f64 / (1024.0 * 1024.0),
        if req.slim_image {
            "无损瘦身 Dropbear+sfdisk"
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
