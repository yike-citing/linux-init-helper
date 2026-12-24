use crate::models::{
    BlockDeviceEntry, DistroFamily, FstabEntryInfo, HostProbeInfo, StorageConfigReq,
    StorageProbeInfo,
};
use crate::ops::shell_util::sh_quote;
use crate::ssh::ActiveSshSession;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};

/// 跨发行版块设备、挂载状态与 /etc/fstab 只读探测脚本片段（兼容 lsblk 与 BusyBox/OpenWrt /sys/block 兜底）
pub const STORAGE_PROBE_SNIPPET: &str = r#"
echo "===SECTION:STORAGE==="
HAS_PARTED=0; command -v parted >/dev/null 2>&1 && HAS_PARTED=1
HAS_SFDISK=0; command -v sfdisk >/dev/null 2>&1 && HAS_SFDISK=1
MKFS_LIST=""
for fs in ext4 xfs btrfs f2fs exfat vfat ntfs; do
  command -v "mkfs.$fs" >/dev/null 2>&1 && MKFS_LIST="${MKFS_LIST}${MKFS_LIST:+,}$fs"
done
command -v mkswap >/dev/null 2>&1 && MKFS_LIST="${MKFS_LIST}${MKFS_LIST:+,}swap"
echo "ST_TOOLS|parted=$HAS_PARTED|sfdisk=$HAS_SFDISK|mkfs=$MKFS_LIST"

if command -v lsblk >/dev/null 2>&1 && LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,PATH,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE >/dev/null 2>&1; then
  LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,PATH,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE 2>/dev/null | grep -Ev 'NAME="(loop|ram|zram|sr|mtdblock)' | while IFS= read -r line; do
    [ -n "$line" ] && echo "LSBLK_P|$line"
  done
else
  for d in /sys/block/*; do
    [ -d "$d" ] || continue
    dn=$(basename "$d")
    case "$dn" in loop*|ram*|zram*|sr*|mtdblock*|dm-*) continue ;; esac
    sz_sec=$(cat "$d/size" 2>/dev/null || echo 0)
    sz_b=$((sz_sec * 512))
    ro=$(cat "$d/ro" 2>/dev/null || echo 0)
    rmv=$(cat "$d/removable" 2>/dev/null || echo 0)
    mdl=$(cat "$d/device/model" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)
    echo "SYSBLK|$dn||disk|$sz_b|$ro|$rmv|$mdl"
    for p in "$d/${dn}"*; do
      [ -d "$p" ] && [ -f "$p/partition" ] || continue
      pn=$(basename "$p")
      psz_sec=$(cat "$p/size" 2>/dev/null || echo 0)
      psz_b=$((psz_sec * 512))
      pro=$(cat "$p/ro" 2>/dev/null || echo 0)
      echo "SYSBLK|$pn|$dn|part|$psz_b|$pro|$rmv|"
    done
  done
  if command -v blkid >/dev/null 2>&1; then
    blkid 2>/dev/null | while IFS= read -r line; do
      [ -n "$line" ] && echo "BLKID|$line"
    done
  fi
fi

awk '{print "PROC_MNT|"$1"|"$2"|"$3"|"$4}' /proc/mounts 2>/dev/null | grep '^PROC_MNT|/dev/' || true
awk 'NR>1 {print "PROC_SWAP|"$1}' /proc/swaps 2>/dev/null || true
LC_ALL=C df -kP 2>/dev/null | awk 'NR>1 && $1 ~ /^\/dev\// {print "DF_K|"$1"|"$2"|"$3"|"$5"|"$6}' || true
if [ -f /etc/fstab ]; then
  awk '!/^[[:space:]]*#/ && NF>=4 {print "FSTAB|"$1"|"$2"|"$3"|"$4}' /etc/fstab 2>/dev/null || true
fi
if [ -f /etc/config/fstab ] && command -v uci >/dev/null 2>&1; then
  uci -q show fstab 2>/dev/null | head -n 120 | while IFS= read -r line; do
    echo "UCI_FSTAB|$line"
  done
fi
"#;

const PROTECTED_MOUNTPOINTS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/boot/firmware",
    "/rom",
    "/overlay",
    "/usr",
    "/var",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/root",
];

const FORBIDDEN_DATA_MOUNTPOINTS: &[&str] = &[
    "/",
    "/bin",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/etc",
    "/lib",
    "/lib64",
    "/boot",
    "/boot/efi",
    "/boot/firmware",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var",
    "/var/run",
    "/tmp",
    "/rom",
    "/overlay",
];

// ==================== Pure Helpers & Validation ====================

/// 根据磁盘路径与分区编号推导 Linux 分区设备路径（自动处理 nvme/mmcblk 的 `p` 分隔符）
pub fn derive_partition_path(disk_path: &str, part_num: usize) -> String {
    let trimmed = disk_path.trim().trim_end_matches('/');
    let last_is_digit = trimmed
        .chars()
        .last()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false);
    if last_is_digit {
        format!("{}p{}", trimmed, part_num)
    } else {
        format!("{}{}", trimmed, part_num)
    }
}

pub fn validate_device_path(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if !s.starts_with("/dev/") || s.contains("..") || s.len() < 7 || s.len() > 64 {
        return Err(format!("无效的块设备路径: {}", raw));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-'))
    {
        return Err(format!("块设备路径包含非法字符: {}", raw));
    }
    Ok(s.to_string())
}

pub fn validate_safe_mountpoint(raw: &str) -> Result<String, String> {
    let mut s = raw.trim().to_string();
    if s.len() > 1 {
        s = s.trim_end_matches('/').to_string();
    }
    if !s.starts_with('/') || s.len() < 2 || s.len() > 128 {
        return Err(format!("挂载目录必须是有效的绝对路径（例如 /data）: {}", raw));
    }
    if s.contains("..") || s.contains("//") {
        return Err(format!("挂载目录不能包含 '..' 或重复斜杠: {}", raw));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
    {
        return Err(format!("挂载目录包含非法字符: {}", raw));
    }
    if FORBIDDEN_DATA_MOUNTPOINTS.iter().any(|p| *p == s) {
        return Err(format!(
            "安全拦截：严禁将数据分区直接挂载到系统核心目录 '{}'，否则会遮蔽系统文件导致无法启动或 SSH 断连！请改为 /data、/mnt/data 或 /opt/data 等独立目录。",
            s
        ));
    }
    Ok(s)
}

fn validate_fstype(raw: &str, allow_auto: bool) -> Result<String, String> {
    let f = raw.trim().to_ascii_lowercase();
    if allow_auto && (f.is_empty() || f == "auto") {
        return Ok("auto".to_string());
    }
    match f.as_str() {
        "ext4" | "xfs" | "btrfs" | "f2fs" | "exfat" | "vfat" | "ntfs" | "swap" => Ok(f),
        _ => Err(format!("不支持的文件系统类型: {}", raw)),
    }
}

fn validate_mount_options(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok("defaults,nofail".to_string());
    }
    if s.len() > 128
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '=' | '.' | ',' | '-'))
    {
        return Err(format!("挂载参数包含非法字符: {}", raw));
    }
    Ok(s.to_string())
}

fn validate_label(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 16
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("卷标仅支持 1~16 位英文字母、数字、下划线或连字符: {}", raw));
    }
    Ok(s.to_string())
}

fn is_protected_mountpoint(mp: &str) -> bool {
    let clean = mp.trim();
    PROTECTED_MOUNTPOINTS.iter().any(|p| *p == clean)
}

// ==================== Probe Output Parsing ====================

/// 解析 `lsblk -P` 的 `KEY="VALUE"` 字段对（正确处理值内包含空格与转义引号的情况）
fn parse_lsblk_pairs(line: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &line[k_start..i];
        i += 1; // skip '='
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                buf.push(bytes[i] as char);
                i += 1;
            }
            buf
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            line[v_start..i].to_string()
        };
        if !key.is_empty() {
            map.insert(key.to_string(), val);
        }
    }
    map
}

fn parse_blkid_line(line: &str) -> Option<(String, String, String, String)> {
    let (dev_part, rest) = line.split_once(':')?;
    let dev = dev_part.trim().to_string();
    let kv = parse_lsblk_pairs(rest.trim());
    let fstype = kv.get("TYPE").cloned().unwrap_or_default();
    let uuid = kv.get("UUID").cloned().unwrap_or_default();
    let label = kv.get("LABEL").cloned().unwrap_or_default();
    Some((dev, fstype, uuid, label))
}

pub fn parse_storage_section(lines: &[&str]) -> StorageProbeInfo {
    let mut info = StorageProbeInfo::default();
    let mut devices: Vec<BlockDeviceEntry> = Vec::new();
    let mut blkid_map: HashMap<String, (String, String, String)> = HashMap::new();
    let mut proc_mounts: HashMap<String, (String, String)> = HashMap::new();
    let mut swap_devs: HashSet<String> = HashSet::new();
    let mut df_usage: HashMap<String, (u64, u8)> = HashMap::new();
    let mut fstab_entries: Vec<FstabEntryInfo> = Vec::new();

    for raw in lines {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("ST_TOOLS|") {
            for part in rest.split('|') {
                if let Some(v) = part.strip_prefix("parted=") {
                    info.has_parted = v == "1";
                } else if let Some(v) = part.strip_prefix("sfdisk=") {
                    info.has_sfdisk = v == "1";
                } else if let Some(v) = part.strip_prefix("mkfs=") {
                    info.available_mkfs = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
        } else if let Some(rest) = line.strip_prefix("LSBLK_P|") {
            let kv = parse_lsblk_pairs(rest);
            let name = kv.get("NAME").cloned().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let dev_type = kv.get("TYPE").cloned().unwrap_or_else(|| "disk".into());
            if !matches!(dev_type.as_str(), "disk" | "part" | "lvm" | "crypt") {
                continue;
            }
            let path = kv
                .get("PATH")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("/dev/{}", name));
            let size_bytes = kv
                .get("SIZE")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let ro = kv.get("RO").map(|s| s == "1").unwrap_or(false);
            let rm = kv.get("RM").map(|s| s == "1").unwrap_or(false);
            devices.push(BlockDeviceEntry {
                name,
                path,
                parent_name: kv.get("PKNAME").cloned().unwrap_or_default(),
                dev_type,
                size_bytes,
                used_bytes: None,
                use_percent: None,
                fstype: kv.get("FSTYPE").cloned().unwrap_or_default(),
                uuid: kv.get("UUID").cloned().unwrap_or_default(),
                label: kv.get("LABEL").cloned().unwrap_or_default(),
                mountpoint: kv.get("MOUNTPOINT").cloned().unwrap_or_default(),
                fstab_mountpoint: String::new(),
                fstab_options: String::new(),
                model: kv.get("MODEL").cloned().unwrap_or_default().trim().to_string(),
                transport: kv.get("TRAN").cloned().unwrap_or_default(),
                pttype: kv.get("PTTYPE").cloned().unwrap_or_default(),
                read_only: ro,
                removable: rm,
                is_system_protected: false,
                protection_reason: String::new(),
            });
        } else if let Some(rest) = line.strip_prefix("SYSBLK|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 7 {
                let name = p[0].to_string();
                devices.push(BlockDeviceEntry {
                    path: format!("/dev/{}", name),
                    name,
                    parent_name: p[1].to_string(),
                    dev_type: p[2].to_string(),
                    size_bytes: p[3].parse::<u64>().unwrap_or(0),
                    used_bytes: None,
                    use_percent: None,
                    fstype: String::new(),
                    uuid: String::new(),
                    label: String::new(),
                    mountpoint: String::new(),
                    fstab_mountpoint: String::new(),
                    fstab_options: String::new(),
                    model: p[6].trim().to_string(),
                    transport: String::new(),
                    pttype: String::new(),
                    read_only: p[4] == "1",
                    removable: p[5] == "1",
                    is_system_protected: false,
                    protection_reason: String::new(),
                });
            }
        } else if let Some(rest) = line.strip_prefix("BLKID|") {
            if let Some((dev, fs, uuid, lbl)) = parse_blkid_line(rest) {
                blkid_map.insert(dev, (fs, uuid, lbl));
            }
        } else if let Some(rest) = line.strip_prefix("PROC_MNT|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 4 {
                proc_mounts.insert(p[0].to_string(), (p[1].to_string(), p[2].to_string()));
            }
        } else if let Some(rest) = line.strip_prefix("PROC_SWAP|") {
            let s = rest.trim();
            if !s.is_empty() {
                swap_devs.insert(s.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("DF_K|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 5 {
                let used_kb = p[2].parse::<u64>().unwrap_or(0);
                let pct = p[3].trim_end_matches('%').parse::<u8>().unwrap_or(0);
                df_usage.insert(p[0].to_string(), (used_kb.saturating_mul(1024), pct));
            }
        } else if let Some(rest) = line.strip_prefix("FSTAB|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 4 {
                let mp = p[1].to_string();
                let is_sys = is_protected_mountpoint(&mp) || p[2] == "swap";
                fstab_entries.push(FstabEntryInfo {
                    spec: p[0].to_string(),
                    mountpoint: mp,
                    fstype: p[2].to_string(),
                    options: p[3].to_string(),
                    is_system_protected: is_sys,
                });
            }
        }
    }

    // 合并 blkid、/proc/mounts、df 与 /etc/fstab 信息
    for dev in &mut devices {
        if let Some((fs, uuid, lbl)) = blkid_map.get(&dev.path) {
            if dev.fstype.is_empty() {
                dev.fstype = fs.clone();
            }
            if dev.uuid.is_empty() {
                dev.uuid = uuid.clone();
            }
            if dev.label.is_empty() {
                dev.label = lbl.clone();
            }
        }
        if let Some((mp, fs)) = proc_mounts.get(&dev.path) {
            dev.mountpoint = mp.clone();
            if dev.fstype.is_empty() {
                dev.fstype = fs.clone();
            }
        }
        if let Some((used_b, pct)) = df_usage.get(&dev.path) {
            dev.used_bytes = Some(*used_b);
            dev.use_percent = Some(*pct);
        }
        if swap_devs.contains(&dev.path) && dev.mountpoint.is_empty() {
            dev.mountpoint = "[SWAP]".to_string();
        }
        for fe in &fstab_entries {
            let matched = fe.spec == dev.path
                || (!dev.uuid.is_empty() && fe.spec == format!("UUID={}", dev.uuid))
                || (!dev.label.is_empty() && fe.spec == format!("LABEL={}", dev.label));
            if matched {
                dev.fstab_mountpoint = fe.mountpoint.clone();
                dev.fstab_options = fe.options.clone();
                break;
            }
        }
    }

    // 第一轮：标记系统关键分区、Live 引导介质、Swap 与只读设备
    let mut protected_parents: HashMap<String, String> = HashMap::new();
    for dev in &mut devices {
        let mut reason = String::new();
        let is_live_media = |mp: &str| {
            mp.starts_with("/media/")
                || mp == "/cdrom"
                || mp.starts_with("/cdrom/")
                || mp == "/.modloop"
                || mp.starts_with("/.modloop/")
                || mp.starts_with("/run/archiso/")
                || mp.starts_with("/run/live/")
                || mp.starts_with("/lib/live/mount/")
        };
        if is_live_media(&dev.mountpoint) {
            reason = "当前 Live 装机引导介质，禁止擦除".to_string();
        } else if is_protected_mountpoint(&dev.mountpoint) {
            reason = format!("承载系统目录 {}", dev.mountpoint);
        } else if is_protected_mountpoint(&dev.fstab_mountpoint) {
            reason = format!("fstab 系统目录 {}", dev.fstab_mountpoint);
        } else if swap_devs.contains(&dev.path) || dev.mountpoint == "[SWAP]" {
            reason = "正在使用的系统 Swap".to_string();
        } else if dev.read_only {
            reason = "只读设备".to_string();
        }
        if !reason.is_empty() {
            dev.is_system_protected = true;
            dev.protection_reason = reason.clone();
            if !dev.parent_name.is_empty() {
                protected_parents
                    .entry(dev.parent_name.clone())
                    .or_insert(reason);
            }
        }
    }

    // 第二轮：向上溯源锁定拥有受保护子分区的父级物理磁盘
    let protected_child_paths: Vec<(String, String)> = devices
        .iter()
        .filter(|d| d.is_system_protected && d.dev_type != "disk")
        .map(|d| (d.path.clone(), d.protection_reason.clone()))
        .collect();

    for dev in &mut devices {
        if dev.dev_type == "disk" && !dev.is_system_protected {
            if let Some(reason) = protected_parents.get(&dev.name) {
                dev.is_system_protected = true;
                dev.protection_reason = format!("系统所在物理磁盘 (含 {})", reason);
            } else if let Some((_, reason)) = protected_child_paths
                .iter()
                .find(|(cp, _)| cp.starts_with(&dev.path))
            {
                dev.is_system_protected = true;
                dev.protection_reason = format!("系统所在物理磁盘 (含 {})", reason);
            }
        }
    }

    info.devices = devices;
    info.fstab_entries = fstab_entries;
    info
}

// ==================== Script Generation ====================

fn mkfs_command_for(fstype: &str, dev_expr: &str, label: &str) -> String {
    let lbl_flag = if label.is_empty() {
        String::new()
    } else {
        let lq = sh_quote(label);
        match fstype {
            "ext4" | "xfs" | "btrfs" => format!(" -L {}", lq),
            "f2fs" => format!(" -l {}", lq),
            "vfat" => format!(" -n {}", lq),
            "exfat" => format!(" -L {}", lq),
            "ntfs" => format!(" -L {}", lq),
            "swap" => format!(" -L {}", lq),
            _ => String::new(),
        }
    };
    match fstype {
        "ext4" => format!("mkfs.ext4 -F{} {}", lbl_flag, dev_expr),
        "xfs" => format!("mkfs.xfs -f{} {}", lbl_flag, dev_expr),
        "btrfs" => format!("mkfs.btrfs -f{} {}", lbl_flag, dev_expr),
        "f2fs" => format!("mkfs.f2fs -f{} {}", lbl_flag, dev_expr),
        "exfat" => format!("mkfs.exfat{} {}", lbl_flag, dev_expr),
        "vfat" => format!("mkfs.vfat -F 32{} {}", lbl_flag, dev_expr),
        "ntfs" => format!("mkfs.ntfs -f -Q{} {}", lbl_flag, dev_expr),
        "swap" => format!("mkswap{} {}", lbl_flag, dev_expr),
        _ => format!("mkfs.ext4 -F{} {}", lbl_flag, dev_expr),
    }
}

fn pkg_for_fs(fstype: &str, family: &DistroFamily) -> Option<&'static str> {
    match fstype {
        "ext4" => Some("e2fsprogs"),
        "xfs" => Some("xfsprogs"),
        "btrfs" => Some("btrfs-progs"),
        "f2fs" => Some("f2fs-tools"),
        "vfat" => Some("dosfstools"),
        "exfat" => Some(match family {
            DistroFamily::Rhel => "exfatprogs",
            _ => "exfatprogs",
        }),
        "ntfs" => Some(match family {
            DistroFamily::Alpine => "ntfs-3g-progs",
            _ => "ntfs-3g",
        }),
        _ => None,
    }
}

fn push_runtime_sys_guard(lines: &mut Vec<String>, dev_path: &str) {
    let dq = sh_quote(dev_path);
    lines.push(format!(
        "DEV_CHECK={d}\n\
if awk -v d=\"$DEV_CHECK\" '($2==\"/\" || $2==\"/boot\" || $2==\"/boot/efi\" || $2==\"/usr\" || $2==\"/var\" || $2==\"/etc\" || $2==\"/home\") && index($1, d)==1 {{found=1}} END {{exit !found}}' /proc/mounts; then\n\
  echo \"ERROR: 远端实时安全复核拦截！设备 $DEV_CHECK 承载系统核心挂载点，拒绝执行危险操作！\" >&2\n\
  exit 1\n\
fi",
        d = dq
    ));
}

fn push_fstab_upsert_and_mount(
    lines: &mut Vec<String>,
    dev_expr: &str,
    fstype_expr: &str,
    mountpoint: &str,
    mount_options: &str,
    persist_fstab: bool,
    is_openwrt: bool,
) {
    if fstype_expr == "swap" {
        lines.push(format!("swapon {} || true", dev_expr));
        if persist_fstab {
            lines.push(format!(
                "PART_UUID=$(blkid {dev} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^UUID=/{{print $2; exit}}')\n\
SPEC=\"${{PART_UUID:+UUID=$PART_UUID}}\"\n\
[ -z \"$SPEC\" ] && SPEC={dev}\n\
if [ -f /etc/fstab ]; then\n\
  [ ! -f /etc/fstab.initbackup.orig ] && cp -a /etc/fstab /etc/fstab.initbackup.orig || true\n\
  grep -Fq \"$SPEC\" /etc/fstab || printf '%s\\tnone\\tswap\\tsw\\t0\\t0\\n' \"$SPEC\" >> /etc/fstab\n\
fi",
                dev = dev_expr
            ));
        }
        return;
    }

    let mp_q = sh_quote(mountpoint);
    let opts_q = sh_quote(mount_options);
    lines.push(format!(
        "mkdir -p {mp}\n\
PART_UUID=$(blkid {dev} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^UUID=/{{print $2; exit}}')\n\
FS_REAL={fs}\n\
[ -z \"$FS_REAL\" ] || [ \"$FS_REAL\" = \"auto\" ] && FS_REAL=$(blkid {dev} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^TYPE=/{{print $2; exit}}')\n\
[ -z \"$FS_REAL\" ] && FS_REAL=auto\n\
SPEC=\"${{PART_UUID:+UUID=$PART_UUID}}\"\n\
[ -z \"$SPEC\" ] && SPEC={dev}",
        mp = mp_q,
        dev = dev_expr,
        fs = fstype_expr
    ));

    if persist_fstab {
        if is_openwrt {
            lines.push(format!(
                "if [ -f /etc/config/fstab ] && command -v uci >/dev/null 2>&1; then\n\
  uci add fstab mount >/dev/null\n\
  if [ -n \"$PART_UUID\" ]; then uci set fstab.@mount[-1].uuid=\"$PART_UUID\"; else uci set fstab.@mount[-1].device={dev}; fi\n\
  uci set fstab.@mount[-1].target={mp}\n\
  uci set fstab.@mount[-1].options={opts}\n\
  uci set fstab.@mount[-1].enabled='1'\n\
  uci commit fstab\n\
fi",
                dev = dev_expr,
                mp = mp_q,
                opts = opts_q
            ));
        } else {
            lines.push(format!(
                "if [ -f /etc/fstab ]; then\n\
  [ ! -f /etc/fstab.initbackup.orig ] && cp -a /etc/fstab /etc/fstab.initbackup.orig || true\n\
  cp -a /etc/fstab /etc/fstab.initbackup.tx\n\
  awk -v spec=\"$SPEC\" -v dev={dev} -v mp={mp} '($1!=spec && $1!=dev && $2!=mp) {{print}}' /etc/fstab.initbackup.tx > /etc/fstab\n\
  printf '%s\\t%s\\t%s\\t%s\\t0\\t2\\n' \"$SPEC\" {mp} \"$FS_REAL\" {opts} >> /etc/fstab\n\
  if ! mount -a; then\n\
    echo 'ERROR: mount -a 校验失败，已自动回滚 /etc/fstab！' >&2\n\
    cp -a /etc/fstab.initbackup.tx /etc/fstab\n\
    rm -f /etc/fstab.initbackup.tx\n\
    exit 1\n\
  fi\n\
  rm -f /etc/fstab.initbackup.tx\n\
fi",
                dev = dev_expr,
                mp = mp_q,
                opts = opts_q
            ));
        }
    }

    lines.push(format!(
        "if ! grep -Eq \"[[:space:]]{mp}[[:space:]]\" /proc/mounts; then\n\
  mount -o {opts} {dev} {mp}\n\
fi\n\
echo \"挂载成功: {dev} -> {mp} ($FS_REAL, UUID=${{PART_UUID:-none}})\"",
        mp = mp_q,
        opts = opts_q,
        dev = dev_expr
    ));
}

pub fn build_storage_mgmt_script(
    probe: &HostProbeInfo,
    req: &StorageConfigReq,
) -> Result<String, String> {
    if req.tasks.is_empty() {
        return Err("请至少添加一条磁盘分区/格式化/挂载任务".to_string());
    }

    let mut need_parted = false;
    let mut need_fs_pkgs: Vec<&'static str> = Vec::new();

    // 全量前置静态校验与系统盘防误格硬锁
    for task in &req.tasks {
        let dev = validate_device_path(&task.device_path)?;
        if let Some(entry) = probe.storage_info.devices.iter().find(|d| d.path == dev) {
            if entry.is_system_protected {
                return Err(format!(
                    "系统盘保护硬锁：设备 {} 已被锁定（{}），禁止执行分区、格式化或卸载操作！",
                    dev, entry.protection_reason
                ));
            }
        }
        // 二次防线：防止直接传入系统分区所属根磁盘
        for d in &probe.storage_info.devices {
            if d.is_system_protected
                && d.dev_type != "disk"
                && d.path.starts_with(&dev)
                && task.op_type == "init_disk"
            {
                return Err(format!(
                    "系统盘保护硬锁：物理磁盘 {} 包含受保护的系统分区 {}（{}），禁止整盘初始化！",
                    dev, d.path, d.protection_reason
                ));
            }
        }

        match task.op_type.as_str() {
            "init_disk" => {
                if task.partitions.is_empty() || task.partitions.len() > 8 {
                    return Err(format!("整盘初始化 {} 的分区数量需在 1~8 之间", dev));
                }
                let lbl = task.label_type.trim().to_ascii_lowercase();
                if lbl != "gpt" && lbl != "msdos" {
                    return Err(format!("不支持的分区表类型: {}", task.label_type));
                }
                let total_pct: u32 = task.partitions.iter().map(|p| p.size_percent as u32).sum();
                if total_pct == 0 || total_pct > 100 {
                    return Err(format!(
                        "磁盘 {} 的分区容量百分比总和需在 1%~100% 之间（当前 {}%）",
                        dev, total_pct
                    ));
                }
                if !probe.storage_info.has_parted {
                    need_parted = true;
                }
                for p in &task.partitions {
                    let fs = validate_fstype(&p.fstype, false)?;
                    let _ = validate_label(&p.label)?;
                    let _ = validate_mount_options(&p.mount_options)?;
                    // 纯分区+格式化模式（不写 fstab 且挂载点留空）允许跳过挂载目录校验，适配 Live 装机前预处理硬件盘
                    if fs != "swap" && (p.persist_fstab || !p.mountpoint.trim().is_empty()) {
                        let _ = validate_safe_mountpoint(&p.mountpoint)?;
                    }
                    if !probe.storage_info.available_mkfs.iter().any(|m| m == &fs) {
                        if let Some(pkg) = pkg_for_fs(&fs, &probe.distro_family) {
                            if !need_fs_pkgs.contains(&pkg) {
                                need_fs_pkgs.push(pkg);
                            }
                        }
                    }
                }
            }
            "mount_or_format_part" => {
                let fs = validate_fstype(&task.fstype, !task.format_before_mount)?;
                let _ = validate_label(&task.label)?;
                let _ = validate_mount_options(&task.mount_options)?;
                if fs != "swap" && (task.persist_fstab || !task.mountpoint.trim().is_empty()) {
                    let _ = validate_safe_mountpoint(&task.mountpoint)?;
                }
                if task.format_before_mount
                    && !probe.storage_info.available_mkfs.iter().any(|m| m == &fs)
                {
                    if let Some(pkg) = pkg_for_fs(&fs, &probe.distro_family) {
                        if !need_fs_pkgs.contains(&pkg) {
                            need_fs_pkgs.push(pkg);
                        }
                    }
                }
            }
            "unmount_part" => {}
            "wipe_disk" => {}
            _ => return Err(format!("未知的磁盘操作类型: {}", task.op_type)),
        }
    }

    let mut lines = vec![
        "set -e".to_string(),
        "export DEBIAN_FRONTEND=noninteractive".to_string(),
    ];

    // 按需补装 parted 或缺失的 mkfs.* 工具包
    if req.auto_install_tools && (need_parted || !need_fs_pkgs.is_empty()) {
        let mut pkgs: Vec<&str> = Vec::new();
        if need_parted {
            pkgs.push("parted");
        }
        for p in need_fs_pkgs {
            pkgs.push(p);
        }
        let pkg_str = pkgs.join(" ");
        lines.push(format!(
            "echo '正在检查并按需安装缺失的磁盘工具: {ps}'\n\
if command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y {ps} || true\n\
elif command -v dnf >/dev/null 2>&1; then dnf install -y {ps} || true\n\
elif command -v yum >/dev/null 2>&1; then yum install -y {ps} || true\n\
elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install {ps} || true\n\
elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm --needed {ps} || true\n\
elif command -v apk >/dev/null 2>&1; then apk add {ps} || true\n\
elif command -v xbps-install >/dev/null 2>&1; then xbps-install -Sy {ps} || true\n\
elif command -v opkg >/dev/null 2>&1; then opkg update && opkg install {ps} || true\n\
fi",
            ps = pkg_str
        ));
    }

    for task in &req.tasks {
        let dev = validate_device_path(&task.device_path)?;
        let dev_q = sh_quote(&dev);
        push_runtime_sys_guard(&mut lines, &dev);

        match task.op_type.as_str() {
            "init_disk" => {
                lines.push(format!(
                    "# 整盘初始化 {dev}\n\
for mp in $(awk -v d={dq} 'index($1, d)==1 {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do\n\
  umount \"$mp\" 2>/dev/null || umount -l \"$mp\" 2>/dev/null || true\n\
done\n\
for sw in $(awk -v d={dq} 'NR>1 && index($1, d)==1 {{print $1}}' /proc/swaps 2>/dev/null); do\n\
  swapoff \"$sw\" 2>/dev/null || true\n\
done",
                    dev = dev,
                    dq = dev_q
                ));

                // 分区创建：优先 parted，若仅单个 100% 分区且缺失 parted 则回退 sfdisk
                let lbl = task.label_type.trim().to_ascii_lowercase();
                if task.partitions.len() == 1 && task.partitions[0].size_percent == 100 {
                    lines.push(format!(
                        "if command -v parted >/dev/null 2>&1; then\n\
  parted -s {dq} mklabel {lbl}\n\
  parted -s -a optimal {dq} mkpart primary 0% 100%\n\
elif command -v sfdisk >/dev/null 2>&1; then\n\
  printf 'label: {sfd_lbl}\\n,\\n' | sfdisk {dq}\n\
else\n\
  echo 'ERROR: 缺少 parted 或 sfdisk 分区工具' >&2; exit 1\n\
fi",
                        dq = dev_q,
                        lbl = lbl,
                        sfd_lbl = if lbl == "msdos" { "dos" } else { "gpt" }
                    ));
                } else {
                    lines.push(format!(
                        "if ! command -v parted >/dev/null 2>&1; then echo 'ERROR: 多分区切分需要安装 parted 工具' >&2; exit 1; fi\n\
parted -s {dq} mklabel {lbl}",
                        dq = dev_q,
                        lbl = lbl
                    ));
                    let mut start_pct: u32 = 0;
                    for (idx, p) in task.partitions.iter().enumerate() {
                        let end_pct = (start_pct + p.size_percent as u32).min(100);
                        let start_s = if idx == 0 {
                            "0%".to_string()
                        } else {
                            format!("{}%", start_pct)
                        };
                        let end_s = format!("{}%", end_pct);
                        lines.push(format!(
                            "parted -s -a optimal {dq} mkpart primary {s} {e}",
                            dq = dev_q,
                            s = start_s,
                            e = end_s
                        ));
                        start_pct = end_pct;
                    }
                }

                lines.push(format!(
                    "partprobe {dq} 2>/dev/null || blockdev --rereadpt {dq} 2>/dev/null || mdev -s 2>/dev/null || true\n\
udevadm settle 2>/dev/null || sleep 1",
                    dq = dev_q
                ));

                for (idx, p) in task.partitions.iter().enumerate() {
                    let part_path = derive_partition_path(&dev, idx + 1);
                    let part_q = sh_quote(&part_path);
                    let fs = validate_fstype(&p.fstype, false)?;
                    let label = validate_label(&p.label)?;
                    let opts = validate_mount_options(&p.mount_options)?;
                    lines.push(format!(
                        "for _i in 1 2 3 4 5; do [ -b {pq} ] && break; sleep 1; done\n\
[ -b {pq} ] || (echo 'ERROR: 未检测到新建分区设备 {pp}' >&2 && exit 1)\n\
{mkfs}",
                        pq = part_q,
                        pp = part_path,
                        mkfs = mkfs_command_for(&fs, &part_q, &label)
                    ));
                    let mp = if fs == "swap" || (!p.persist_fstab && p.mountpoint.trim().is_empty()) {
                        String::new()
                    } else {
                        validate_safe_mountpoint(&p.mountpoint)?
                    };
                    if fs != "swap" && mp.is_empty() {
                        lines.push(format!(
                            "echo \"已完成纯分区与格式化: {pp} ({fs})\"",
                            pp = part_path,
                            fs = fs
                        ));
                    } else {
                        push_fstab_upsert_and_mount(
                            &mut lines,
                            &part_q,
                            &fs,
                            &mp,
                            &opts,
                            p.persist_fstab,
                            probe.is_openwrt,
                        );
                    }
                }
            }

            "mount_or_format_part" => {
                let fs = validate_fstype(&task.fstype, !task.format_before_mount)?;
                let label = validate_label(&task.label)?;
                let opts = validate_mount_options(&task.mount_options)?;
                if task.format_before_mount {
                    lines.push(format!(
                        "if grep -Eq '^{d}[[:space:]]' /proc/mounts; then umount {dq} 2>/dev/null || umount -l {dq} 2>/dev/null || true; fi\n\
swapoff {dq} 2>/dev/null || true\n\
{mkfs}",
                        d = dev,
                        dq = dev_q,
                        mkfs = mkfs_command_for(&fs, &dev_q, &label)
                    ));
                } else {
                    lines.push(format!(
                        "if [ -z \"$(blkid {dq} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^TYPE=/{{print $2; exit}}')\" ]; then\n\
  echo 'ERROR: 分区 {d} 尚未格式化（无文件系统签名）！为保护数据不会自动格盘，请先勾选“格式化后再挂载”。' >&2\n\
  exit 1\n\
fi",
                        dq = dev_q,
                        d = dev
                    ));
                }
                let mp = if fs == "swap" || (!task.persist_fstab && task.mountpoint.trim().is_empty()) {
                    String::new()
                } else {
                    validate_safe_mountpoint(&task.mountpoint)?
                };
                if fs != "swap" && mp.is_empty() {
                    lines.push(format!("echo \"已完成分区纯格式化: {} ({})\"", dev, fs));
                } else {
                    push_fstab_upsert_and_mount(
                        &mut lines,
                        &dev_q,
                        &fs,
                        &mp,
                        &opts,
                        task.persist_fstab,
                        probe.is_openwrt,
                    );
                }
            }

            "wipe_disk" => {
                lines.push(format!(
                    "# 擦除磁盘签名与旧分区表/RAID/VMFS 元数据: {dev}\n\
for mp in $(awk -v d={dq} 'index($1, d)==1 {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do\n\
  umount \"$mp\" 2>/dev/null || umount -l \"$mp\" 2>/dev/null || true\n\
done\n\
for sw in $(awk -v d={dq} 'NR>1 && index($1, d)==1 {{print $1}}' /proc/swaps 2>/dev/null); do\n\
  swapoff \"$sw\" 2>/dev/null || true\n\
done\n\
command -v wipefs >/dev/null 2>&1 && wipefs -a {dq} || true\n\
dd if=/dev/zero of={dq} bs=1M count=2 conv=fsync 2>/dev/null || true\n\
TOTAL_BYTES=$(blockdev --getsize64 {dq} 2>/dev/null || echo 0)\n\
if [ \"$TOTAL_BYTES\" -gt 4194304 ]; then\n\
  SEEK_MIB=$(( TOTAL_BYTES / 1048576 - 2 ))\n\
  dd if=/dev/zero of={dq} bs=1M seek=\"$SEEK_MIB\" count=2 conv=fsync 2>/dev/null || true\n\
fi\n\
partprobe {dq} 2>/dev/null || blockdev --rereadpt {dq} 2>/dev/null || mdev -s 2>/dev/null || true\n\
echo '已彻底擦除磁盘分区表与旧文件系统/RAID/VMFS 签名: {dev}'",
                    dev = dev,
                    dq = dev_q
                ));
            }

            "unmount_part" => {
                lines.push(format!(
                    "PART_UUID=$(blkid {dq} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^UUID=/{{print $2; exit}}')\n\
CURR_MP=$(awk -v d={dq} '$1==d {{print $2; exit}}' /proc/mounts 2>/dev/null || true)\n\
swapoff {dq} 2>/dev/null || true\n\
if [ -n \"$CURR_MP\" ]; then umount {dq} 2>/dev/null || umount \"$CURR_MP\" || true; fi",
                    dq = dev_q
                ));
                if task.remove_from_fstab {
                    lines.push(format!(
                        "if [ -f /etc/fstab ]; then\n\
  [ ! -f /etc/fstab.initbackup.orig ] && cp -a /etc/fstab /etc/fstab.initbackup.orig || true\n\
  cp -a /etc/fstab /etc/fstab.initbackup.tx\n\
  SPEC=\"${{PART_UUID:+UUID=$PART_UUID}}\"\n\
  awk -v spec=\"$SPEC\" -v dev={dq} '($1!=dev && (spec==\"\" || $1!=spec)) {{print}}' /etc/fstab.initbackup.tx > /etc/fstab\n\
  rm -f /etc/fstab.initbackup.tx\n\
fi",
                        dq = dev_q
                    ));
                }
                lines.push(format!("echo '已完成分区卸载: {}'", dev));
            }
            _ => {}
        }
    }

    Ok(lines.join("\n"))
}

pub async fn exec_storage_mgmt(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &StorageConfigReq,
    app: Option<&tauri::AppHandle>,
) -> Result<()> {
    let script = build_storage_mgmt_script(probe, req).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged(&script, app, "磁盘分区与挂载")
        .await
        .context("执行磁盘分区/格式化/挂载脚本失败")?;
    if out.exit_code != 0 {
        anyhow::bail!("磁盘操作失败: {}", out.combined_error());
    }
    Ok(())
}

pub async fn refresh_storage_probe(
    session: &ActiveSshSession,
    prev_probe: &HostProbeInfo,
) -> Result<HostProbeInfo> {
    let out = session
        .exec_privileged(STORAGE_PROBE_SNIPPET, None, "读取磁盘与挂载配置")
        .await
        .context("读取远端磁盘拓扑与挂载配置失败")?;
    let mut lines: Vec<&str> = Vec::new();
    let mut in_sec = false;
    for line in out.stdout.lines() {
        if line == "===SECTION:STORAGE===" {
            in_sec = true;
            continue;
        }
        if line.starts_with("===SECTION:") {
            in_sec = false;
            continue;
        }
        if in_sec {
            lines.push(line);
        }
    }
    let mut updated = prev_probe.clone();
    updated.storage_info = parse_storage_section(&lines);
    Ok(updated)
}
