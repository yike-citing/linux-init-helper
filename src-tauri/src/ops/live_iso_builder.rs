use crate::models::{
    IsoInspectResult, LiveIsoBuildProgressEvent, LiveIsoBuildReq, LiveIsoBuildResult,
};
use crate::ops::vlan_scan::build_boot_vlan_scanner_scripts;
use flate2::read::GzDecoder;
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
        entries,
    })
}

/// 识别并分类任意本地 OS 安装 ISO（Ubuntu/Debian/Rocky/RHEL/openEuler/Arch/Alpine/Fedora 等）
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
                (lp.starts_with("/casper/") && lp.ends_with(".squashfs"))
                    || lp == "/live/filesystem.squashfs"
                    || lp == "/liveos/squashfs.img"
                    || (lp.starts_with("/arch/") && lp.ends_with("/airootfs.sfs"))
                    || (lp.starts_with("/manjaro/") && lp.ends_with("/rootfs.sfs"))
            }
        })
        .map(|e| e.path.clone())
        .collect();
    squashfs_paths.sort();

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
        "etc/ssh",
        "root",
        "root/.ssh",
        "usr",
        "usr/local",
        "usr/local/bin",
        "usr/local/libexec",
    ] {
        tar.add_dir(dir, if dir == "root/.ssh" { 0o700 } else { 0o755 });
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
            "mode=live_installer\nversion=0.2.0\nhostname_prefix={}\nvlan_scan={}\nmdns={}\n",
            hn_prefix,
            if req.enable_vlan_scan { 1 } else { 0 },
            if req.enable_mdns { 1 } else { 0 }
        )
        .as_bytes(),
    );
    tar.add_file("etc/hostname", 0o644, format!("{}\n", hn_prefix).as_bytes());
    tar.add_file("etc/apk/world", 0o644, b"alpine-base\nopenssh\n");

    // OpenRC runlevel symlinks (minimal headless boot + sshd + local.d bootstrap)
    for (rl, svcs) in [
        ("sysinit", &["devfs", "dmesg", "mdev", "hwdrivers"][..]),
        ("boot", &["modules", "sysctl", "hostname", "bootmisc", "syslog"][..]),
        ("default", &["sshd", "local"][..]),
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

    if req.enable_mdns {
        let avahi_conf = "\
[server]
use-ipv4=yes
use-ipv6=no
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
# Updates Avahi service TXT metadata with discovered VLANs, MAC, and disk summary
set -u
HN=$(hostname 2>/dev/null || echo linux-init-live)
MAC=$(cat /sys/class/net/$(ls /sys/class/net | grep -Ev '^(lo|docker|veth|br-)' | head -n1)/address 2>/dev/null || echo "")
VLANS=""
if [ -f /run/linux-init/vlan_report.tsv ]; then
  VLANS=$(awk -F'|' '{v=($3==""?"untag":$3); printf "%s%s:%s", (NR>1?",":""), v, $6}' /run/linux-init/vlan_report.tsv 2>/dev/null | cut -c1-120)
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
    <txt-record>vlans=${VLANS}</txt-record>
    <txt-record>hw=${HW}</txt-record>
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

        // Lightweight UDP 53535 responder (works even when switch IGMP snooping blocks 224.0.0.251!)
        let udp_reply_sh = r#"#!/bin/sh
# Reads one UDP datagram on stdin; if discovery probe, replies on stdout
set -u
REQ=$(cat 2>/dev/null || true)
case "$REQ" in
  *LINUX_INIT_DISCOVER*) ;;
  *) exit 0 ;;
esac
HN=$(hostname 2>/dev/null || echo linux-init-live)
MAC=$(cat /sys/class/net/$(ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-|\.)' | head -n1)/address 2>/dev/null || echo "")
VLANS=""
if [ -f /run/linux-init/vlan_report.tsv ]; then
  VLANS=$(awk -F'|' '{v=($3==""?"untag":$3); printf "%s%s:%s", (NR>1?",":""), v, $6}' /run/linux-init/vlan_report.tsv 2>/dev/null | cut -c1-120)
fi
MEM_MB=$(awk '/MemTotal/ {printf "%dM", $2/1024}' /proc/meminfo 2>/dev/null || echo "")
printf 'LINUX_INIT_ALIVE|%s|22|%s|%s|RAM:%s|LinuxInitLive' "$HN" "$MAC" "$VLANS" "$MEM_MB"
"#;
        tar.add_file("usr/local/libexec/linux-init-udp-reply.sh", 0o755, udp_reply_sh.as_bytes());

        let udp_resp_sh = r#"#!/bin/sh
# Lightweight UDP 53535 responder using python3 or socat fallback (~120 KB)
set -u
if command -v python3 >/dev/null 2>&1; then
  exec python3 - << 'PYEOF'
import socket, subprocess, os
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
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
    vlans = ""
    try:
        rows = []
        for line in open("/run/linux-init/vlan_report.tsv"):
            c = line.strip().split("|")
            if len(c) >= 6:
                rows.append(f"{c[2] or 'untag'}:{c[5]}")
        vlans = ",".join(rows)[:120]
    except Exception:
        pass
    hw = ""
    try:
        out = subprocess.check_output(["sh", "-c", "awk '/MemTotal/ {printf \"%dM\", $2/1024}' /proc/meminfo"]).decode().strip()
        hw = f"RAM:{out}"
    except Exception:
        pass
    msg = f"LINUX_INIT_ALIVE|{hn}|22|{mac}|{vlans}|{hw}|LinuxInitLive"
    sock.sendto(msg.encode(), addr)
PYEOF
elif command -v socat >/dev/null 2>&1; then
  exec socat -T 1 UDP4-RECVFROM:53535,broadcast,reuseaddr,fork EXEC:/usr/local/libexec/linux-init-udp-reply.sh
fi
exit 0
"#;
        tar.add_file("usr/local/bin/linux-init-udp-responder", 0o755, udp_resp_sh.as_bytes());
    }

    let (dhcp_hook, vlan_scanner) = build_boot_vlan_scanner_scripts(req.vlan_scan_max);
    tar.add_file("usr/local/libexec/linux-init-dhcp-probe.sh", 0o755, dhcp_hook.as_bytes());
    tar.add_file("usr/local/bin/linux-init-vlan-scan", 0o755, vlan_scanner.as_bytes());

    let root_pwd_escaped = req.root_password.replace('\'', "'\"'\"'");
    let set_pwd_line = if req.root_password.is_empty() {
        "echo '[INFO] 未设置 root 密码，请使用预置 SSH 私钥免密登录。'".to_string()
    } else {
        format!("printf 'root:%s\\n' '{}' | chpasswd 2>/dev/null || true", root_pwd_escaped)
    };

    let bootstrap_sh = format!(
        r#"#!/bin/sh
# LinuxInitLive automatic boot bootstrap script
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# 1. Assign unique hostname <prefix>-<last6_mac>
MAC_HEX=$(cat /sys/class/net/$(ls /sys/class/net 2>/dev/null | grep -Ev '^(lo|docker|veth|br-)' | head -n1)/address 2>/dev/null | tr -d ':' | tail -c 7 | head -c 6 || echo "000000")
[ -z "$MAC_HEX" ] && MAC_HEX="000000"
HOST_NAME="{hn_prefix}-${{MAC_HEX}}"
echo "$HOST_NAME" > /etc/hostname
hostname "$HOST_NAME" 2>/dev/null || echo "$HOST_NAME" > /proc/sys/kernel/hostname

# 2. Set root password (if configured during ISO build)
{set_pwd_line}

# 3. Install offline APKs from boot medium (openssh, avahi, parted, e2fsprogs, grub, kexec, etc.)
MEDIA_ROOT=""
for m in /media/*; do
  if [ -d "$m/apks" ] || [ -d "$m/linux-init-apks" ]; then
    MEDIA_ROOT="$m"
    break
  fi
done
if [ -n "$MEDIA_ROOT" ]; then
  if [ -d "$MEDIA_ROOT/linux-init-apks" ] && ls "$MEDIA_ROOT/linux-init-apks"/*.apk >/dev/null 2>&1; then
    apk add --no-network --allow-untrusted "$MEDIA_ROOT/linux-init-apks"/*.apk >/dev/null 2>&1 || true
  fi
  if [ -d "$MEDIA_ROOT/apks" ]; then
    apk add --no-network --repository "$MEDIA_ROOT/apks" openssh-server openssh-sftp-server iproute2 nbd-client >/dev/null 2>&1 || true
  fi
fi

# 4. Ensure SSH host keys & start sshd immediately
ssh-keygen -A >/dev/null 2>&1 || true
chmod 700 /root/.ssh 2>/dev/null || true
chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true
/etc/init.d/sshd start >/dev/null 2>&1 || /usr/sbin/sshd >/dev/null 2>&1 || true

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

fn build_dir_record(
    lba: u32,
    size: u32,
    flags: u8,
    id: &[u8],
    rr_name: Option<&str>,
) -> Vec<u8> {
    let su = rr_name.map(build_rr_nm_field).unwrap_or_default();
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
    rec[su_off..su_off + su.len()].copy_from_slice(&su);
    rec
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
        if line.trim_start().to_ascii_uppercase().starts_with("TIMEOUT ") {
            lines.push("TIMEOUT 20".to_string());
            has_timeout = true;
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
    for line in text.lines() {
        if line.trim_start().starts_with("set timeout=") {
            lines.push("set timeout=2".to_string());
            has_timeout = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !has_timeout {
        lines.insert(0, "set timeout=2".to_string());
    }
    lines.join("\n").into_bytes()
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

/// 纯 Rust 流式重打包 Minimal Bootable Live ISO（保留 BIOS/UEFI El Torito 与 Syslinux Hybrid MBR）
pub fn repack_minimal_live_iso(
    base_iso_path: &Path,
    output_iso_path: &Path,
    apkovl_gz: Vec<u8>,
    extra_apks: &[(String, Vec<u8>)],
    payload_isos: &[PathBuf],
    volume_label: &str,
) -> Result<(u64, String), String> {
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

    let mut root = DirNode::new("");
    let mut bios_boot_rel_path: Option<String> = None;
    let mut efi_boot_rel_path: Option<String> = None;

    for e in &parsed.entries {
        if e.is_dir {
            continue;
        }
        let lc = e.path.to_lowercase();
        if parsed.bios_boot_lba == Some(e.lba) || lc.ends_with("/isolinux.bin") {
            bios_boot_rel_path = Some(e.path.clone());
        }
        if parsed.efi_boot_lba == Some(e.lba) || lc.ends_with("/efi.img") || lc.ends_with("/efiboot.img") {
            efi_boot_rel_path = Some(e.path.clone());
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

    // Inject headless.apkovl.tar.gz, offline apks, marker, and optional payload ISOs
    root.insert_file("/headless.apkovl.tar.gz", FileSource::InMemory(apkovl_gz));
    root.insert_file(
        "/linux-init-live.marker",
        FileSource::InMemory(b"LinuxInitLive\n".to_vec()),
    );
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

    // Flatten directory list in BFS order for path tables & layout
    struct FlatDir {
        path: String,
        iso_id: Vec<u8>,
        parent_idx: usize,
        child_dir_indices: Vec<usize>,
        files: Vec<(String, Vec<u8>, FileSource)>,
        lba: u32,
        dir_size: u32,
    }

    fn collect_dirs(
        node: DirNode,
        parent_idx: usize,
        full_path: String,
        out: &mut Vec<FlatDir>,
    ) -> usize {
        let my_idx = out.len();
        out.push(FlatDir {
            path: full_path.clone(),
            iso_id: if my_idx == 0 { vec![0x00] } else { node.iso_id },
            parent_idx,
            child_dir_indices: Vec::new(),
            files: node
                .children_files
                .into_iter()
                .map(|(n, s)| {
                    let iso_id = make_iso_id(&n, false);
                    (n, iso_id, s)
                })
                .collect(),
            lba: 0,
            dir_size: 0,
        });
        let mut children_idx = Vec::new();
        for (cname, cnode) in node.children_dirs {
            let child_path = if full_path == "/" {
                format!("/{}", cname)
            } else {
                format!("{}/{}", full_path, cname)
            };
            let ci = collect_dirs(cnode, my_idx, child_path, out);
            children_idx.push(ci);
        }
        out[my_idx].child_dir_indices = children_idx;
        my_idx
    }

    let mut dirs: Vec<FlatDir> = Vec::new();
    collect_dirs(root, 0, "/".to_string(), &mut dirs);

    // Reserve sectors:
    // 0..16  : System area (Hybrid MBR)
    // 16     : PVD
    // 17     : El Torito Boot Record
    // 18     : VDST
    // 19     : L-Path Table
    // 20     : M-Path Table
    // 21     : El Torito Boot Catalog
    // 22..   : Directory sectors
    let pvd_lba = 16u32;
    let boot_rec_lba = 17u32;
    let vdst_lba = 18u32;
    let l_path_lba = 19u32;
    let m_path_lba = 20u32;
    let boot_cat_lba = 21u32;

    // Pass 1: estimate directory sizes (exact since record lengths don't depend on LBA!)
    let mut cur_lba = 22u32;
    for i in 0..dirs.len() {
        let mut recs = Vec::new();
        recs.push(build_dir_record(0, 0, 0x02, &[0x00], None));
        recs.push(build_dir_record(0, 0, 0x02, &[0x01], None));
        for &ci in &dirs[i].child_dir_indices {
            let cname = dirs[ci].path.rsplit('/').next().unwrap_or("");
            recs.push(build_dir_record(0, 0, 0x02, &dirs[ci].iso_id, Some(cname)));
        }
        for (fname, f_iso_id, f_src) in &dirs[i].files {
            let fsz = f_src.size();
            if fsz <= 0xFFFF_FFFF {
                recs.push(build_dir_record(0, fsz as u32, 0x00, f_iso_id, Some(fname)));
            } else {
                // ISO9660 Level 3 multi-extent (> 4 GiB payload ISO support)
                let max_ext: u64 = 0xFFFF_F800; // sector-aligned ~4 GiB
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

    // Pass 2: assign exact LBAs to all file extents (and locate BIOS / EFI boot files)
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
            let src = dirs[di].files[fi].2.clone();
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

    // Build L-Path & M-Path tables (up to 1 sector each, sufficient for standard Alpine Live)
    let mut l_pt = Vec::new();
    let mut m_pt = Vec::new();
    for (idx, d) in dirs.iter().enumerate() {
        let id = &d.iso_id;
        let p_num = (d.parent_idx + 1) as u16;
        let mut entry_l = Vec::new();
        entry_l.push(id.len() as u8);
        entry_l.push(0);
        entry_l.extend_from_slice(&d.lba.to_le_bytes());
        entry_l.extend_from_slice(&p_num.to_le_bytes());
        entry_l.extend_from_slice(id);
        if id.len() % 2 != 0 {
            entry_l.push(0);
        }
        l_pt.extend_from_slice(&entry_l);

        let mut entry_m = Vec::new();
        entry_m.push(id.len() as u8);
        entry_m.push(0);
        entry_m.extend_from_slice(&d.lba.to_be_bytes());
        entry_m.extend_from_slice(&p_num.to_be_bytes());
        entry_m.extend_from_slice(id);
        if id.len() % 2 != 0 {
            entry_m.push(0);
        }
        m_pt.extend_from_slice(&entry_m);
        let _ = idx;
    }
    let pt_size = l_pt.len() as u32;
    l_pt.resize(SECTOR_SIZE, 0);
    m_pt.resize(SECTOR_SIZE, 0);

    // Build Primary Volume Descriptor (sector 16)
    let mut pvd = vec![0u8; SECTOR_SIZE];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[8..40].fill(b' ');
    pvd[8..13].copy_from_slice(b"LINUX");
    pvd[40..72].fill(b' ');
    let vl_bytes = volume_label.as_bytes();
    let vl_len = vl_bytes.len().min(32);
    pvd[40..40 + vl_len].copy_from_slice(&vl_bytes[..vl_len]);
    write_both_endian_u32(&mut pvd, 80, total_sectors);
    write_both_endian_u16(&mut pvd, 120, 1);
    write_both_endian_u16(&mut pvd, 124, 1);
    write_both_endian_u16(&mut pvd, 128, SECTOR_SIZE as u16);
    write_both_endian_u32(&mut pvd, 132, pt_size);
    pvd[140..144].copy_from_slice(&l_path_lba.to_le_bytes());
    pvd[148..152].copy_from_slice(&m_path_lba.to_be_bytes());
    let root_rec = build_dir_record(dirs[0].lba, dirs[0].dir_size, 0x02, &[0x00], None);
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

    // Build VDST (sector 18)
    let mut vdst = vec![0u8; SECTOR_SIZE];
    vdst[0] = 255;
    vdst[1..6].copy_from_slice(b"CD001");
    vdst[6] = 1;

    // Build El Torito Boot Catalog (sector 21)
    let bios_sec_512 = if new_bios_sz > 0 { 4u16 } else { 0u16 };
    let efi_sec_512 = ((new_efi_sz + 511) / 512).min(u16::MAX as u64) as u16;
    let boot_cat = build_el_torito_catalog(new_bios_lba, bios_sec_512, new_efi_lba, efi_sec_512);

    // Patch Syslinux Hybrid MBR (sector 0) if present
    if sys_area[510] == 0x55 && sys_area[511] == 0xAA {
        if let Some(blba) = new_bios_lba {
            // Syslinux isohdpfx stores isolinux.bin LBA in 512-byte sectors at offset 432
            let lba_512 = blba.saturating_mul(4);
            sys_area[432..436].copy_from_slice(&lba_512.to_le_bytes());
        }
        // Partition 1: full ISO9660 span (512-byte sectors)
        let total_512 = total_sectors.saturating_mul(4);
        sys_area[446] = 0x80; // bootable
        sys_area[446 + 4] = 0x00; // hybrid CD type
        sys_area[446 + 8..446 + 12].copy_from_slice(&0u32.to_le_bytes());
        sys_area[446 + 12..446 + 16].copy_from_slice(&total_512.to_le_bytes());
        // Partition 2: EFI system partition pointing to efi.img (if present)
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

    let _ = (pvd_lba, boot_rec_lba, vdst_lba, l_path_lba, m_path_lba);
    write_block(&sys_area)?;
    write_block(&pvd)?;
    write_block(&boot_rec)?;
    write_block(&vdst)?;
    write_block(&l_pt)?;
    write_block(&m_pt)?;
    write_block(&boot_cat)?;

    // Write exact directory sectors
    for di in 0..dirs.len() {
        let mut recs = Vec::new();
        let self_lba = dirs[di].lba;
        let self_sz = dirs[di].dir_size;
        let par_idx = dirs[di].parent_idx;
        let par_lba = dirs[par_idx].lba;
        let par_sz = dirs[par_idx].dir_size;
        recs.push(build_dir_record(self_lba, self_sz, 0x02, &[0x00], None));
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
            let (ref fname, ref f_iso_id, ref f_src) = dirs[di].files[fi];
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

// ==================== Mirror Download & Offline APK Resolution ====================

fn mirror_base_url(mirror_id: &str) -> &'static str {
    match mirror_id {
        "aliyun" => "https://mirrors.aliyun.com/alpine",
        "ustc" => "https://mirrors.ustc.edu.cn/alpine",
        "huawei" => "https://repo.huaweicloud.com/alpine",
        _ => "https://mirrors.tuna.tsinghua.edu.cn/alpine",
    }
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
        .args(["-fL", "--connect-timeout", "10", "--max-time", "30", "-sS", url])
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
    let base_url = mirror_base_url(mirror_id);
    let flavor = if base_source == "mirror_standard" {
        "alpine-standard"
    } else {
        "alpine-virt"
    };
    let cache_dir = crate::storage::app_data_dir()
        .map_err(|e| e.to_string())?
        .join("iso_cache");
    fs::create_dir_all(&cache_dir).map_err(|e| format!("创建 iso_cache 目录失败: {}", e))?;

    emit_build_progress(
        app,
        "fetch_meta",
        5,
        0,
        0,
        format!("正在从镜像站 {} 查询最新 Alpine {} 版本...", base_url, flavor),
    );
    let yaml_url = format!("{}/latest-stable/releases/x86_64/latest-releases.yaml", base_url);
    let yaml = curl_fetch_text(&yaml_url)?;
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

    let iso_url = format!("{}/latest-stable/releases/x86_64/{}", base_url, iso_filename);
    emit_build_progress(
        app,
        "downloading",
        15,
        0,
        0,
        format!("正在高速下载基础镜像 {} ...", iso_filename),
    );
    curl_download_file(&iso_url, &cached_path)?;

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
    let mut gz = GzDecoder::new(tar_gz);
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

    // Detect Alpine branch (e.g., 3.21.0 -> v3.21)
    let branch = parsed
        .entries
        .iter()
        .find(|e| !e.is_dir && e.path.to_lowercase() == "/.alpine-release")
        .and_then(|e| read_iso_file_bytes(&mut f, e, 256).ok())
        .and_then(|b| {
            let s = String::from_utf8_lossy(&b);
            let mut parts = s.trim().split('.');
            let maj = parts.next()?;
            let min = parts.next()?;
            Some(format!("v{}.{}", maj, min))
        })
        .unwrap_or_else(|| "latest-stable".to_string());

    let existing_apks: HashSet<String> = parsed
        .entries
        .iter()
        .filter(|e| !e.is_dir && e.path.to_lowercase().ends_with(".apk"))
        .filter_map(|e| e.path.rsplit('/').next().map(|s| s.to_lowercase()))
        .collect();

    let cache_dir = match crate::storage::app_data_dir() {
        Ok(d) => d.join("iso_cache").join(format!("apks_{}", branch)),
        Err(_) => return collected,
    };
    let _ = fs::create_dir_all(&cache_dir);

    let base_url = mirror_base_url(mirror_id);
    let mut pkgs: HashMap<String, ApkEntry> = HashMap::new();
    let mut provides: HashMap<String, String> = HashMap::new();

    for repo in ["main", "community"] {
        let idx_path = cache_dir.join(format!("APKINDEX_{}.tar.gz", repo));
        if !idx_path.exists() {
            let url = format!("{}/{}/{}/x86_64/APKINDEX.tar.gz", base_url, branch, repo);
            let _ = curl_download_file(&url, &idx_path);
        }
        if let Ok(bytes) = fs::read(&idx_path) {
            if let Ok(text) = extract_apkindex_text(&bytes) {
                parse_apkindex(&text, repo, &mut pkgs, &mut provides);
            }
        }
    }
    if pkgs.is_empty() {
        return collected;
    }

    let wanted_roots = [
        "avahi",
        "parted",
        "e2fsprogs",
        "dosfstools",
        "xfsprogs",
        "grub",
        "grub-bios",
        "grub-efi",
        "efibootmgr",
        "squashfs-tools",
        "kexec-tools",
        "lsblk",
        "nbd-client",
        "socat",
        "cpio",
    ];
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
        if dep.is_empty() {
            continue;
        }
        let pkg_name = if pkgs.contains_key(dep) {
            dep.to_string()
        } else if let Some(prov) = provides.get(dep) {
            prov.clone()
        } else {
            continue;
        };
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
            let _ = curl_download_file(&url, &dest);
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

fn build_minimal_live_iso_blocking(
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

    // 2. Obtain base Alpine ISO
    let base_iso_path = if req.base_source == "local_file" {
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
    } else {
        download_or_get_cached_alpine_iso(&req.base_source, &req.mirror_id, app)?
    };

    // 3. Optionally download & bundle offline APKs (avahi, parted, grub, e2fsprogs, kexec, etc.)
    let extra_apks = if req.bundle_offline_apks {
        try_bundle_offline_apks(&base_iso_path, &req.mirror_id, app)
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
    let (size_bytes, sha256) = repack_minimal_live_iso(
        &base_iso_path,
        &out_path,
        apkovl_gz,
        &extra_apks,
        &payload_paths,
        "LINUX_INIT_LIVE",
    )?;

    let summary = format!(
        "引导镜像已生成：{}（{:.1} MB，离线包 {} 个，内嵌系统 ISO {} 个）",
        out_path.display(),
        size_bytes as f64 / (1024.0 * 1024.0),
        extra_apks.len(),
        payload_paths.len()
    );
    emit_build_progress(app, "done", 100, size_bytes, size_bytes, &summary);

    Ok(LiveIsoBuildResult {
        output_iso_path: out_path.to_string_lossy().to_string(),
        size_bytes,
        sha256,
        bundled_apks_count: extra_apks.len(),
        embedded_isos_count: payload_paths.len(),
        summary,
    })
}
