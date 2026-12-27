use crate::models::{
    BlockDeviceEntry, DistroFamily, FstabEntryInfo, HostProbeInfo, StorageConfigReq,
    StorageProbeInfo,
};
use crate::ops::shell_util::sh_quote;
use crate::ssh::ActiveSshSession;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};

/// 跨发行版块设备、多跳 LVM/LUKS/MDADM 血缘、挂载状态与 /etc/fstab 只读探测脚本片段
/// （兼容 lsblk 与 BusyBox/OpenWrt /sys/block + /sys/class/block/*/slaves 兜底）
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

if [ -f /etc/linux-init-live.marker ] || [ -d /run/initramfs/medium ] || [ -d /mnt/linux-init-media ] || [ -d /run/live ] || grep -Eq '[[:space:]]/\.modloop([[:space:]]|/)' /proc/mounts 2>/dev/null; then
  echo "SYS_LIVE_ENV=1"
else
  echo "SYS_LIVE_ENV=0"
fi

if command -v lsblk >/dev/null 2>&1 && LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,PATH,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE >/dev/null 2>&1; then
  LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,PATH,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE 2>/dev/null | grep -Ev 'NAME="(loop|ram|zram|sr|mtdblock)' | while IFS= read -r line; do
    [ -n "$line" ] && echo "LSBLK_P|$line"
  done
elif command -v lsblk >/dev/null 2>&1 && LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE >/dev/null 2>&1; then
  LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE 2>/dev/null | grep -Ev 'NAME="(loop|ram|zram|sr|mtdblock)' | while IFS= read -r line; do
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
    dtype="disk"
    case "$dn" in md*) dtype="raid" ;; esac
    echo "SYSBLK|$dn||$dtype|$sz_b|$ro|$rmv|$mdl"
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

# 采集内核全量多跳块血缘图（穿透 LVM dm-*、LUKS crypt、MDADM md* RAID 直到最底层物理盘）
for bdir in /sys/class/block/*; do
  [ -d "$bdir/slaves" ] || continue
  bn=$(basename "$bdir")
  for sl in "$bdir"/slaves/*; do
    [ -e "$sl" ] || continue
    sn=$(basename "$sl")
    echo "BLK_SLAVE|${bn}|${sn}"
  done
done

# 解析 /proc/mounts、/proc/swaps 与 /dev/mapper/* 符号链接到真实内核块设备名
for mp_src in $(awk '$1 ~ /^\/dev\// {print $1}' /proc/mounts 2>/dev/null; awk 'NR>1 && $1 ~ /^\/dev\// {print $1}' /proc/swaps 2>/dev/null); do
  real_dev=$(readlink -f "$mp_src" 2>/dev/null || echo "$mp_src")
  if [ -n "$real_dev" ] && [ "$real_dev" != "$mp_src" ]; then
    echo "DEV_ALIAS|${mp_src}|${real_dev}"
  fi
done
for dm_link in /dev/mapper/*; do
  [ -L "$dm_link" ] || continue
  real_dm=$(readlink -f "$dm_link" 2>/dev/null || true)
  [ -n "$real_dm" ] && echo "DEV_ALIAS|${dm_link}|${real_dm}"
done
for dm_dir in /sys/class/block/dm-*; do
  [ -r "$dm_dir/dm/name" ] || continue
  dmbn=$(basename "$dm_dir")
  dmname=$(cat "$dm_dir/dm/name" 2>/dev/null | tr -d '\r\n' || true)
  [ -n "$dmname" ] && echo "DEV_ALIAS|/dev/mapper/${dmname}|/dev/${dmbn}"
done
for ldir in /sys/block/loop*; do
  [ -r "$ldir/loop/backing_file" ] || continue
  lbn=$(basename "$ldir")
  lbf=$(cat "$ldir/loop/backing_file" 2>/dev/null | tr -d '\r\n' || true)
  [ -n "$lbf" ] && echo "LOOP_BACK|${lbn}|${lbf}"
done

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

// ==================== Pure Helpers & Strict Boundary Validation ====================

/// 严格块设备边界匹配（彻底根除 `/dev/sda` 误伤 `/dev/sdaa1`、`/dev/nvme0n1` 误伤 `/dev/nvme0n10`）：
/// 仅当 `candidate == disk`，或剩余后缀为合法分区号（纯数字或 `p`+数字）时返回 `true`。
pub fn is_same_or_child_block_dev(candidate: &str, disk: &str) -> bool {
    let cand = candidate.trim().trim_end_matches('/');
    let base = disk.trim().trim_end_matches('/');
    if cand.is_empty() || base.is_empty() {
        return false;
    }
    if cand == base {
        return true;
    }
    let Some(suffix) = cand.strip_prefix(base) else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    let base_ends_digit = base
        .as_bytes()
        .last()
        .map(|b| b.is_ascii_digit())
        .unwrap_or(false);
    if base_ends_digit {
        // nvme0n1 / mmcblk0 / md0 / loop0 的分区在 Linux 内核中恒定带 `p` 分隔符，防止 nvme0n1 匹配 nvme0n10
        match suffix.strip_prefix('p') {
            Some(digits) => !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
            None => false,
        }
    } else if is_classic_letter_disk(base) {
        // /dev/sdX / /dev/vdX / /dev/hdX / /dev/xvdX 分区仅允许纯数字后缀，防止 /dev/sda 误伤 /dev/sdap1 或 /dev/sdaa1
        suffix.bytes().all(|b| b.is_ascii_digit())
    } else {
        let digits = suffix.strip_prefix('p').unwrap_or(suffix);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_classic_letter_disk(path: &str) -> bool {
    let name = path.strip_prefix("/dev/").unwrap_or(path);
    if name.contains('/') {
        return false;
    }
    for pfx in ["sd", "vd", "hd", "xvd", "ubd"] {
        if let Some(rest) = name.strip_prefix(pfx) {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase()) {
                return true;
            }
        }
    }
    false
}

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

/// 从分区内核名推导父盘名（当 `lsblk PKNAME` 缺失时兜底，例如 `nvme0n1p2` -> `nvme0n1`、`sda2` -> `sda`）
fn infer_parent_disk_name(dev_name: &str) -> Option<String> {
    let n = dev_name.trim().trim_start_matches("/dev/");
    if n.is_empty() || n.contains('/') {
        return None;
    }
    if let Some(pos) = n.rfind('p') {
        let head = &n[..pos];
        let tail = &n[pos + 1..];
        if !head.is_empty()
            && !tail.is_empty()
            && tail.bytes().all(|b| b.is_ascii_digit())
            && head
                .as_bytes()
                .last()
                .map(|b| b.is_ascii_digit())
                .unwrap_or(false)
        {
            return Some(head.to_string());
        }
    }
    let trimmed = n.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() < n.len() && is_classic_letter_disk(trimmed) {
        return Some(trimmed.to_string());
    }
    None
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
        return Err(format!(
            "挂载目录必须是有效的绝对路径（例如 /data）: {}",
            raw
        ));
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

/// 严格白名单目标装机磁盘校验：
/// 目标盘必须真实存在于 `probe.storage_info.devices`，类型为 `disk`，且自身与所有子块设备均未命中系统盘/引导介质硬锁（不再在探针缺失时默认放行！）
pub fn validate_install_target_disk(
    probe: &HostProbeInfo,
    target_disk: &str,
) -> Result<String, String> {
    let clean = validate_device_path(target_disk)?;
    let Some(dev) = probe
        .storage_info
        .devices
        .iter()
        .find(|d| d.path == clean)
    else {
        return Err(format!(
            "安全拦截：目标磁盘 '{}' 未出现在当前主机探针磁盘白名单中（可能设备不存在或尚未刷新磁盘列表），禁止盲目执行擦除/装机操作！",
            clean
        ));
    };
    if dev.is_system_protected {
        return Err(format!(
            "安全拦截：磁盘 '{}' 已触发系统盘/引导介质保护硬锁，不可擦除（原因: {}）！",
            clean, dev.protection_reason
        ));
    }
    if dev.dev_type != "disk" {
        return Err(format!(
            "裸机装机目标必须为整块物理磁盘（当前 '{}' 类型为 {}）",
            clean, dev.dev_type
        ));
    }
    if let Some(child) = probe
        .storage_info
        .devices
        .iter()
        .find(|d| d.is_system_protected && is_same_or_child_block_dev(&d.path, &clean))
    {
        return Err(format!(
            "安全拦截：物理磁盘 '{}' 包含受保护的子设备 '{}'（{}），禁止擦除！",
            clean, child.path, child.protection_reason
        ));
    }
    Ok(clean)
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
        return Err(format!(
            "卷标仅支持 1~16 位英文字母、数字、下划线或连字符: {}",
            raw
        ));
    }
    Ok(s.to_string())
}

fn is_protected_mountpoint(mp: &str) -> bool {
    let clean = mp.trim();
    PROTECTED_MOUNTPOINTS.iter().any(|p| *p == clean)
}

fn is_live_media_mountpoint(mp: &str) -> bool {
    let clean = mp.trim();
    clean == "/mnt/linux-init-media"
        || clean.starts_with("/mnt/linux-init-media/")
        || clean == "/media"
        || clean.starts_with("/media/")
        || clean == "/cdrom"
        || clean.starts_with("/cdrom/")
        || clean == "/.modloop"
        || clean.starts_with("/.modloop/")
        || clean == "/run/initramfs/medium"
        || clean.starts_with("/run/initramfs/medium/")
        || clean.starts_with("/run/archiso/")
        || clean.starts_with("/run/live/")
        || clean.starts_with("/lib/live/mount/")
}

fn dev_basename(dev_or_name: &str) -> String {
    let t = dev_or_name.trim().trim_end_matches('/');
    t.rsplit('/').next().unwrap_or(t).to_string()
}

// ==================== Probe Output Parsing (Multi-Hop Lineage Graph) ====================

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

fn is_supported_lsblk_type(dev_type: &str) -> bool {
    matches!(
        dev_type,
        "disk" | "part" | "lvm" | "crypt" | "md" | "linear" | "mpath"
    ) || dev_type.starts_with("raid")
}

pub fn parse_storage_section(lines: &[&str]) -> StorageProbeInfo {
    let mut info = StorageProbeInfo::default();
    let mut devices: Vec<BlockDeviceEntry> = Vec::new();
    let mut dev_knames: Vec<String> = Vec::new();
    let mut blkid_map: HashMap<String, (String, String, String)> = HashMap::new();
    let mut proc_mounts: Vec<(String, String, String)> = Vec::new();
    let mut swap_devs: HashSet<String> = HashSet::new();
    let mut df_usage: HashMap<String, (u64, u8)> = HashMap::new();
    let mut fstab_entries: Vec<FstabEntryInfo> = Vec::new();
    let mut slave_edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut dev_aliases: HashMap<String, String> = HashMap::new();
    let mut loop_backings: HashMap<String, String> = HashMap::new();
    let mut is_live_env = false;

    let add_edge = |graph: &mut HashMap<String, Vec<String>>, from: &str, to: &str| {
        let f = from.trim();
        let t = to.trim();
        if !f.is_empty() && !t.is_empty() && f != t {
            let entry = graph.entry(f.to_string()).or_default();
            if !entry.iter().any(|x| x == t) {
                entry.push(t.to_string());
            }
        }
    };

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
        } else if let Some(v) = line.strip_prefix("SYS_LIVE_ENV=") {
            if v.trim() == "1" {
                is_live_env = true;
            }
        } else if let Some(rest) = line.strip_prefix("LSBLK_P|") {
            let kv = parse_lsblk_pairs(rest);
            let name = kv.get("NAME").cloned().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let dev_type = kv.get("TYPE").cloned().unwrap_or_else(|| "disk".into());
            if !is_supported_lsblk_type(&dev_type) {
                continue;
            }
            let kname = kv
                .get("KNAME")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| name.clone());
            let pkname = kv.get("PKNAME").cloned().unwrap_or_default();
            let path = kv
                .get("PATH")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if matches!(dev_type.as_str(), "lvm" | "crypt" | "mpath") {
                        format!("/dev/mapper/{}", name)
                    } else {
                        format!("/dev/{}", name)
                    }
                });
            let size_bytes = kv
                .get("SIZE")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let ro = kv.get("RO").map(|s| s == "1").unwrap_or(false);
            let rm = kv.get("RM").map(|s| s == "1").unwrap_or(false);

            // Multi-hop edges: link name <-> kname -> pkname
            if !pkname.is_empty() {
                add_edge(&mut slave_edges, &kname, &pkname);
                add_edge(&mut slave_edges, &name, &pkname);
            }
            if kname != name {
                add_edge(&mut slave_edges, &name, &kname);
                add_edge(&mut slave_edges, &kname, &name);
            }
            let path_bn = dev_basename(&path);
            if path_bn != kname {
                add_edge(&mut slave_edges, &path_bn, &kname);
            }

            // Dedup devices that lsblk prints multiple times when a RAID/LVM has multiple parents
            if let Some(existing_idx) = devices.iter().position(|d| d.path == path) {
                if !pkname.is_empty() && devices[existing_idx].parent_name.is_empty() {
                    devices[existing_idx].parent_name = pkname;
                }
                continue;
            }

            devices.push(BlockDeviceEntry {
                name,
                path,
                parent_name: pkname,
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
                model: kv
                    .get("MODEL")
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
                transport: kv.get("TRAN").cloned().unwrap_or_default(),
                pttype: kv.get("PTTYPE").cloned().unwrap_or_default(),
                read_only: ro,
                removable: rm,
                is_system_protected: false,
                protection_reason: String::new(),
            });
            dev_knames.push(kname);
        } else if let Some(rest) = line.strip_prefix("SYSBLK|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 7 {
                let name = p[0].to_string();
                let parent = p[1].to_string();
                if !parent.is_empty() {
                    add_edge(&mut slave_edges, &name, &parent);
                }
                devices.push(BlockDeviceEntry {
                    path: format!("/dev/{}", name),
                    name: name.clone(),
                    parent_name: parent,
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
                dev_knames.push(name);
            }
        } else if let Some(rest) = line.strip_prefix("BLK_SLAVE|") {
            if let Some((upper, lower)) = rest.split_once('|') {
                add_edge(&mut slave_edges, upper.trim(), lower.trim());
            }
        } else if let Some(rest) = line.strip_prefix("DEV_ALIAS|") {
            if let Some((alias, real)) = rest.split_once('|') {
                let a = alias.trim().to_string();
                let r = real.trim().to_string();
                if !a.is_empty() && !r.is_empty() {
                    let abn = dev_basename(&a);
                    let rbn = dev_basename(&r);
                    add_edge(&mut slave_edges, &abn, &rbn);
                    dev_aliases.insert(a, r);
                }
            }
        } else if let Some(rest) = line.strip_prefix("LOOP_BACK|") {
            if let Some((lbn, lbf)) = rest.split_once('|') {
                loop_backings.insert(lbn.trim().to_string(), lbf.trim().to_string());
            }
        } else if let Some(rest) = line.strip_prefix("BLKID|") {
            if let Some((dev, fs, uuid, lbl)) = parse_blkid_line(rest) {
                blkid_map.insert(dev, (fs, uuid, lbl));
            }
        } else if let Some(rest) = line.strip_prefix("PROC_MNT|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 4 {
                let src = p[0].to_string();
                let mp = p[1].to_string();
                let fs = p[2].to_string();
                if is_live_media_mountpoint(&mp) {
                    is_live_env = true;
                }
                proc_mounts.push((src, mp, fs));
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

    // 合并 blkid、/proc/mounts（含符号链接解析，多挂载点优先保留 Live/受保护系统挂载点）、df 与 /etc/fstab 信息
    let mount_priority = |mp: &str| -> u8 {
        if is_live_media_mountpoint(mp) {
            3
        } else if is_protected_mountpoint(mp) {
            2
        } else if !mp.trim().is_empty() {
            1
        } else {
            0
        }
    };
    let mut resolved_proc_mounts: HashMap<String, (String, String)> = HashMap::new();
    let upsert_proc_mount =
        |map: &mut HashMap<String, (String, String)>, key: String, mp: &str, fs: &str| {
            let new_prio = mount_priority(mp);
            let replace = match map.get(&key) {
                None => true,
                Some((existing_mp, _)) => new_prio > mount_priority(existing_mp),
            };
            if replace {
                map.insert(key, (mp.to_string(), fs.to_string()));
            }
        };
    for (src, mp, fs) in &proc_mounts {
        upsert_proc_mount(&mut resolved_proc_mounts, src.clone(), mp, fs);
        if let Some(real) = dev_aliases.get(src) {
            upsert_proc_mount(&mut resolved_proc_mounts, real.clone(), mp, fs);
        }
    }
    let mut resolved_swaps: HashSet<String> = HashSet::new();
    for sw in &swap_devs {
        resolved_swaps.insert(sw.clone());
        if let Some(real) = dev_aliases.get(sw) {
            resolved_swaps.insert(real.clone());
        }
    }

    // 预收集父盘 removable / transport 属性，供分区缺失 RM/TRAN 时回溯继承
    let disk_rm_tran: HashMap<String, (bool, String)> = devices
        .iter()
        .filter(|d| d.dev_type == "disk")
        .map(|d| (d.name.clone(), (d.removable, d.transport.clone())))
        .collect();

    for (idx, dev) in devices.iter_mut().enumerate() {
        let kname = dev_knames.get(idx).cloned().unwrap_or_else(|| dev.name.clone());
        let kpath = format!("/dev/{}", kname);
        if let Some((fs, uuid, lbl)) = blkid_map.get(&dev.path).or_else(|| blkid_map.get(&kpath)) {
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
        let best_proc_mnt = match (
            resolved_proc_mounts.get(&dev.path),
            resolved_proc_mounts.get(&kpath),
        ) {
            (Some(a), Some(b)) => {
                if mount_priority(&b.0) > mount_priority(&a.0) {
                    Some(b)
                } else {
                    Some(a)
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some((mp, fs)) = best_proc_mnt {
            if mount_priority(mp) >= mount_priority(&dev.mountpoint) {
                dev.mountpoint = mp.clone();
            }
            if dev.fstype.is_empty() {
                dev.fstype = fs.clone();
            }
        }
        if is_live_media_mountpoint(&dev.mountpoint) {
            is_live_env = true;
        }
        if let Some((used_b, pct)) = df_usage.get(&dev.path).or_else(|| df_usage.get(&kpath)) {
            dev.used_bytes = Some(*used_b);
            dev.use_percent = Some(*pct);
        }
        if (resolved_swaps.contains(&dev.path) || resolved_swaps.contains(&kpath))
            && dev.mountpoint.is_empty()
        {
            dev.mountpoint = "[SWAP]".to_string();
        }
        for fe in &fstab_entries {
            let matched = fe.spec == dev.path
                || fe.spec == kpath
                || (!dev.uuid.is_empty() && fe.spec == format!("UUID={}", dev.uuid))
                || (!dev.label.is_empty() && fe.spec == format!("LABEL={}", dev.label));
            if matched {
                dev.fstab_mountpoint = fe.mountpoint.clone();
                dev.fstab_options = fe.options.clone();
                break;
            }
        }
        // 补齐分区到父盘的推断边与 removable/transport 继承（防 lsblk 省略 PKNAME 或分区 RM/TRAN）
        if dev.dev_type == "part" {
            let parent_key = if !dev.parent_name.is_empty() {
                add_edge(&mut slave_edges, &kname, &dev.parent_name);
                add_edge(&mut slave_edges, &dev.name, &dev.parent_name);
                Some(dev.parent_name.clone())
            } else if let Some(inferred) = infer_parent_disk_name(&kname) {
                add_edge(&mut slave_edges, &kname, &inferred);
                Some(inferred)
            } else {
                None
            };
            if let Some(pk) = parent_key {
                if let Some((p_rm, p_tran)) = disk_rm_tran.get(&pk) {
                    if *p_rm {
                        dev.removable = true;
                    }
                    if dev.transport.is_empty() && !p_tran.is_empty() {
                        dev.transport = p_tran.clone();
                    }
                }
            }
        }
    }

    // 第一轮：收集所有直接受保护的种子节点（系统挂载点、Live 引导介质、Swap、只读设备、Live 下挂载中的可移动 USB 盘）
    let mut seed_queue: VecDeque<(String, String)> = VecDeque::new();
    let mut protected_reasons: HashMap<String, String> = HashMap::new();

    for (idx, dev) in devices.iter_mut().enumerate() {
        let kname = dev_knames.get(idx).cloned().unwrap_or_else(|| dev.name.clone());
        let kpath = format!("/dev/{}", kname);
        let mut reason = String::new();
        if is_live_media_mountpoint(&dev.mountpoint) {
            reason = format!("当前 Live 装机引导介质 ({})，禁止擦除", dev.mountpoint);
        } else if is_protected_mountpoint(&dev.mountpoint) {
            reason = format!("承载系统目录 {}", dev.mountpoint);
        } else if is_protected_mountpoint(&dev.fstab_mountpoint) {
            reason = format!("fstab 系统目录 {}", dev.fstab_mountpoint);
        } else if resolved_swaps.contains(&dev.path)
            || resolved_swaps.contains(&kpath)
            || dev.mountpoint == "[SWAP]"
        {
            reason = "正在使用的系统 Swap".to_string();
        } else if is_live_env
            && (dev.removable || dev.transport.eq_ignore_ascii_case("usb"))
            && !dev.mountpoint.is_empty()
        {
            reason = format!("Live 环境挂载中的可移动引导介质 ({})", dev.mountpoint);
        } else if dev.read_only {
            reason = "只读设备".to_string();
        }
        if !reason.is_empty() {
            dev.is_system_protected = true;
            dev.protection_reason = reason.clone();
            seed_queue.push_back((kname, reason.clone()));
            seed_queue.push_back((dev.name.clone(), reason.clone()));
            seed_queue.push_back((dev_basename(&dev.path), reason));
        }
    }

    // 直接从 /proc/mounts 与 /proc/swaps 注入种子（穿透未在 lsblk 展示的 /dev/mapper/*、dm-*、md*、loop* 挂载！）
    for (src, mp, _) in &proc_mounts {
        let reason = if is_live_media_mountpoint(mp) {
            Some(format!("当前 Live 装机引导介质 ({})，禁止擦除", mp))
        } else if is_protected_mountpoint(mp) {
            Some(format!("承载系统目录 {}", mp))
        } else {
            None
        };
        if let Some(r) = reason {
            let bn = dev_basename(src);
            seed_queue.push_back((bn.clone(), r.clone()));
            if let Some(real) = dev_aliases.get(src) {
                seed_queue.push_back((dev_basename(real), r.clone()));
            }
            // 若由 loop 设备挂载（如 /.modloop），反查 backing_file 所在挂载点并锁定其底层物理盘
            if let Some(backing_file) = loop_backings.get(&bn) {
                let mut best_mp_len = 0usize;
                let mut best_dev: Option<String> = None;
                for (m_src, m_mp, _) in &proc_mounts {
                    if m_mp == "/" || m_src.starts_with("/dev/loop") {
                        continue;
                    }
                    let prefix_match = backing_file == m_mp
                        || backing_file.starts_with(&format!("{}/", m_mp.trim_end_matches('/')));
                    if prefix_match && m_mp.len() > best_mp_len {
                        best_mp_len = m_mp.len();
                        best_dev = Some(m_src.clone());
                    }
                }
                if let Some(bd) = best_dev {
                    seed_queue.push_back((dev_basename(&bd), r.clone()));
                    if let Some(real_bd) = dev_aliases.get(&bd) {
                        seed_queue.push_back((dev_basename(real_bd), r));
                    }
                }
            }
        }
    }
    for sw in &swap_devs {
        let r = "正在使用的系统 Swap".to_string();
        seed_queue.push_back((dev_basename(sw), r.clone()));
        if let Some(real) = dev_aliases.get(sw) {
            seed_queue.push_back((dev_basename(real), r));
        }
    }

    // 预先收集物理盘列表供精确边界匹配使用
    let disk_entries: Vec<(String, String)> = devices
        .iter()
        .filter(|d| d.dev_type == "disk")
        .map(|d| (d.name.clone(), d.path.clone()))
        .collect();

    // 第二轮：多跳 BFS 向上溯源穿透 LVM(dm-*) / LUKS(crypt) / MDADM(md*) 直到全部最底层物理 TYPE=disk
    let mut visited: HashSet<String> = HashSet::new();
    while let Some((node, reason)) = seed_queue.pop_front() {
        let clean_node = node.trim().to_string();
        if clean_node.is_empty() || !visited.insert(clean_node.clone()) {
            continue;
        }
        protected_reasons
            .entry(clean_node.clone())
            .or_insert_with(|| reason.clone());

        if let Some(parents) = slave_edges.get(&clean_node) {
            for p in parents {
                if !visited.contains(p) {
                    seed_queue.push_back((p.clone(), reason.clone()));
                }
            }
        }
        if let Some(inferred) = infer_parent_disk_name(&clean_node) {
            if !visited.contains(&inferred) {
                seed_queue.push_back((inferred, reason.clone()));
            }
        }
        let cand_path = format!("/dev/{}", clean_node);
        for (dname, dpath) in &disk_entries {
            if is_same_or_child_block_dev(&cand_path, dpath) && !visited.contains(dname) {
                seed_queue.push_back((dname.clone(), reason.clone()));
            }
        }
    }

    // 将多跳溯源锁定结果回填至所有受影响设备（含最底层全部物理磁盘）
    for (idx, dev) in devices.iter_mut().enumerate() {
        if dev.is_system_protected {
            continue;
        }
        let kname = dev_knames.get(idx).cloned().unwrap_or_else(|| dev.name.clone());
        let pbn = dev_basename(&dev.path);
        let reason_opt = protected_reasons
            .get(&kname)
            .or_else(|| protected_reasons.get(&dev.name))
            .or_else(|| protected_reasons.get(&pbn));
        if let Some(reason) = reason_opt {
            dev.is_system_protected = true;
            dev.protection_reason = if dev.dev_type == "disk" {
                format!("系统所在物理磁盘 (含 {})", reason)
            } else {
                format!("系统块血缘受保护设备 ({})", reason)
            };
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

/// 生成供 `disks.rs` 与 `os_install.rs` 复用的远端多跳块血缘系统盘保护守卫 Shell 片段：
/// 1. 精确边界 `awk` 正则（数字尾盘 `^${DEV}(p[0-9]+)?$`，字母盘 `^${DEV}[0-9]*$`，与 Rust `is_same_or_child_block_dev` 100% 对齐）；
/// 2. 采用显式 BFS 迭代队列（杜绝 POSIX 无 `local` 递归覆写导致 RAID1/多 PV LVM 第 2 盘穿透），
///    整合 `/sys/class/block/dm-*/dm/name`、`loop*` `backing_file` 反查、`/sys/class/block/*/slaves/*`、`lsblk -no PKNAME` 与分区父盘溯源；
/// 3. Live 环境下对分区先追溯父盘再读 `removable`，拦截挂载中的可移动 USB 引导介质。
pub fn build_runtime_sys_guard_shell(dev_path: &str) -> String {
    let dq = sh_quote(dev_path);
    format!(
        r#"DEV_CHECK={d}
DEV_REAL=$(readlink -f "$DEV_CHECK" 2>/dev/null || echo "$DEV_CHECK")
DEV_BASE=$(basename "$DEV_REAL")
if awk -v d="$DEV_CHECK" -v dr="$DEV_REAL" '
  BEGIN {{
    re1 = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$")
    re2 = (dr ~ /[0-9]$/ ? "^" dr "(p[0-9]+)?$" : "^" dr "[0-9]*$")
  }}
  ($2=="/" || $2=="/boot" || $2=="/boot/efi" || $2=="/boot/firmware" || $2=="/usr" || $2=="/var" || $2=="/etc" || $2=="/home" || $2=="/rom" || $2=="/overlay" || $2=="/.modloop" || $2=="/cdrom" || $2 ~ /^\/mnt\/linux-init-media(\/|$)/ || $2 ~ /^\/media(\/|$)/ || $2 ~ /^\/run\/initramfs\/medium(\/|$)/ || $2 ~ /^\/run\/live(\/|$)/ || $2 ~ /^\/run\/archiso(\/|$)/) && ($1 ~ re1 || $1 ~ re2) {{ found=1 }}
  END {{ exit !found }}
' /proc/mounts 2>/dev/null; then
  echo "ERROR: 远端实时安全复核拦截！设备 $DEV_CHECK 承载系统核心或 Live 引导挂载点，拒绝执行危险操作！" >&2
  exit 1
fi
if awk -v d="$DEV_CHECK" -v dr="$DEV_REAL" '
  BEGIN {{
    re1 = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$")
    re2 = (dr ~ /[0-9]$/ ? "^" dr "(p[0-9]+)?$" : "^" dr "[0-9]*$")
  }}
  NR>1 && ($1 ~ re1 || $1 ~ re2) {{ found=1 }}
  END {{ exit !found }}
' /proc/swaps 2>/dev/null; then
  echo "ERROR: 远端实时安全复核拦截！设备 $DEV_CHECK 正在承载活跃 Swap，拒绝执行危险操作！" >&2
  exit 1
fi
_LINIT_SEEN=" "
_LINIT_QUEUE=""
_linit_enqueue_node() {{
  _eq_raw="$1"
  [ -z "$_eq_raw" ] && return 0
  _eq_real=$(readlink -f "$_eq_raw" 2>/dev/null || echo "$_eq_raw")
  _eq_bn=$(basename "$_eq_real")
  if [ ! -e "/sys/class/block/${{_eq_bn}}" ]; then
    for _dm in /sys/class/block/dm-*; do
      [ -r "$_dm/dm/name" ] || continue
      _dmn=$(cat "$_dm/dm/name" 2>/dev/null | tr -d '\r\n' || true)
      if [ "$_dmn" = "$_eq_bn" ]; then
        _eq_bn=$(basename "$_dm")
        break
      fi
    done
  fi
  [ -z "$_eq_bn" ] && return 0
  case "$_LINIT_SEEN" in *" $_eq_bn "*) return 0 ;; esac
  _LINIT_SEEN="${{_LINIT_SEEN}}${{_eq_bn}} "
  _LINIT_QUEUE="${{_LINIT_QUEUE}}${{_LINIT_QUEUE:+ }}${{_eq_bn}}"
}}
_linit_trace_protected() {{
  _linit_enqueue_node "$1"
  while [ -n "$_LINIT_QUEUE" ]; do
    _cur="${{_LINIT_QUEUE%% *}}"
    if [ "$_cur" = "$_LINIT_QUEUE" ]; then
      _LINIT_QUEUE=""
    else
      _LINIT_QUEUE="${{_LINIT_QUEUE#* }}"
    fi
    [ -z "$_cur" ] && continue
    if awk -v c="/dev/${{_cur}}" -v d="$DEV_REAL" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} END{{ exit !(c ~ re) }}' /dev/null 2>/dev/null; then
      echo "ERROR: 远端多跳块血缘硬锁拦截！设备 $DEV_CHECK 属于受保护系统/引导设备 (${{_cur}}) 底层物理盘（含 LVM/LUKS/MDADM/Loop 链路），严禁擦除！" >&2
      exit 1
    fi
    case "$_cur" in
      loop*)
        if [ -r "/sys/block/${{_cur}}/loop/backing_file" ]; then
          _lbf=$(cat "/sys/block/${{_cur}}/loop/backing_file" 2>/dev/null | tr -d '\r\n' || true)
          if [ -n "$_lbf" ]; then
            _lbd=$(awk -v bf="$_lbf" '$1 ~ /^\/dev\// && $1 !~ /^\/dev\/loop/ && $2 != "/" {{
              mp=$2; sub(/\/+$/, "", mp);
              if (bf == mp || index(bf, mp "/") == 1) {{
                if (length(mp) > best_len) {{ best_len=length(mp); best_dev=$1 }}
              }}
            }} END {{ if (best_dev != "") print best_dev }}' /proc/mounts 2>/dev/null || true)
            [ -n "$_lbd" ] && _linit_enqueue_node "$_lbd"
          fi
        fi
        ;;
    esac
    if [ -d "/sys/class/block/${{_cur}}/slaves" ]; then
      for _sl in "/sys/class/block/${{_cur}}/slaves"/*; do
        [ -e "$_sl" ] || continue
        _linit_enqueue_node "$(basename "$_sl")"
      done
    fi
    if command -v lsblk >/dev/null 2>&1; then
      for _pk in $(lsblk -no PKNAME "/dev/${{_cur}}" 2>/dev/null | tr ' ' '\n'); do
        [ -n "$_pk" ] && _linit_enqueue_node "$_pk"
      done
    fi
    if [ -f "/sys/class/block/${{_cur}}/partition" ]; then
      _pdir=$(readlink -f "/sys/class/block/${{_cur}}/.." 2>/dev/null || true)
      _pbn=$(basename "$_pdir" 2>/dev/null || true)
      [ -n "$_pbn" ] && [ "$_pbn" != "block" ] && _linit_enqueue_node "$_pbn"
    fi
  done
}}
for _src in $(awk '($2=="/" || $2=="/boot" || $2=="/boot/efi" || $2=="/boot/firmware" || $2=="/.modloop" || $2=="/cdrom" || $2 ~ /^\/mnt\/linux-init-media(\/|$)/ || $2 ~ /^\/media(\/|$)/ || $2 ~ /^\/run\/initramfs\/medium(\/|$)/ || $2 ~ /^\/run\/live(\/|$)/ || $2 ~ /^\/run\/archiso(\/|$)/) && $1 ~ /^\/dev\// {{print $1}}' /proc/mounts 2>/dev/null; awk 'NR>1 && $1 ~ /^\/dev\// {{print $1}}' /proc/swaps 2>/dev/null); do
  _linit_trace_protected "$_src"
done
if [ -f /etc/linux-init-live.marker ] || [ -d /run/initramfs/medium ] || [ -d /mnt/linux-init-media ] || grep -Eq '[[:space:]]/\.modloop([[:space:]]|/)' /proc/mounts 2>/dev/null; then
  _rm_dev="$DEV_BASE"
  if [ -f "/sys/class/block/${{_rm_dev}}/partition" ]; then
    _rm_pdir=$(readlink -f "/sys/class/block/${{_rm_dev}}/.." 2>/dev/null || true)
    _rm_pbn=$(basename "$_rm_pdir" 2>/dev/null || true)
    [ -n "$_rm_pbn" ] && [ "$_rm_pbn" != "block" ] && _rm_dev="$_rm_pbn"
  fi
  _rm_flag=$(cat "/sys/class/block/${{_rm_dev}}/removable" 2>/dev/null || echo 0)
  if [ "$_rm_flag" = "1" ] && awk -v d="$DEV_REAL" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} $1 ~ re {{found=1}} END{{exit !found}}' /proc/mounts 2>/dev/null; then
    echo "ERROR: Live 环境安全拦截！可移动设备 $DEV_CHECK 当前处于挂载状态，疑似 Live 引导 U 盘，禁止擦除！" >&2
    exit 1
  fi
fi"#,
        d = dq
    )
}

fn push_runtime_sys_guard(lines: &mut Vec<String>, dev_path: &str) {
    lines.push(build_runtime_sys_guard_shell(dev_path));
}

/// 顺序刷新内核分区表（取消 `||` 短路！）并轮询最多 10 秒等待所有目标分区块设备节点就绪
pub fn build_partition_refresh_and_wait_shell(
    disk_path: &str,
    expected_parts: &[String],
) -> String {
    let dq = sh_quote(disk_path);
    let mut out = vec![format!(
        "blockdev --rereadpt {dq} 2>/dev/null || true\n\
partprobe {dq} 2>/dev/null || true\n\
partx -u {dq} 2>/dev/null || true\n\
mdev -s 2>/dev/null || true\n\
udevadm settle 2>/dev/null || true",
        dq = dq
    )];
    for part in expected_parts {
        let pq = sh_quote(part);
        out.push(format!(
            "for _w in 1 2 3 4 5 6 7 8 9 10; do\n\
  [ -b {pq} ] && break\n\
  mdev -s 2>/dev/null || true\n\
  sleep 1\n\
done\n\
[ -b {pq} ] || {{ echo 'ERROR: 等待 10 秒后仍未检测到新建分区设备 {pp}' >&2; exit 1; }}",
            pq = pq,
            pp = part
        ));
    }
    out.join("\n")
}

/// 生成使用精确边界正则的卸载+关闭 Swap Shell 片段（杜绝 `index($1, d)==1` 误卸载 `/dev/sdaa1` 或 `/dev/sdap1`）
fn build_exact_unmount_and_swapoff_shell(dev: &str) -> String {
    let dq = sh_quote(dev);
    format!(
        "for mp in $(awk -v d={dq} 'BEGIN{{ re = (d ~ /[0-9]$/ ? \"^\" d \"(p[0-9]+)?$\" : \"^\" d \"[0-9]*$\") }} $1 ~ re {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do\n\
  umount \"$mp\" 2>/dev/null || umount -l \"$mp\" 2>/dev/null || true\n\
done\n\
for sw in $(awk -v d={dq} 'BEGIN{{ re = (d ~ /[0-9]$/ ? \"^\" d \"(p[0-9]+)?$\" : \"^\" d \"[0-9]*$\") }} NR>1 && $1 ~ re {{print $1}}' /proc/swaps 2>/dev/null); do\n\
  swapoff \"$sw\" 2>/dev/null || true\n\
done",
        dq = dq
    )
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

    // 全量前置静态校验、白名单存在校验与多跳系统盘防误格硬锁
    for task in &req.tasks {
        let dev = validate_device_path(&task.device_path)?;
        let Some(entry) = probe.storage_info.devices.iter().find(|d| d.path == dev) else {
            return Err(format!(
                "安全拦截：设备 '{}' 不在当前主机探针存储白名单中，禁止执行磁盘操作（请先刷新磁盘拓扑）！",
                dev
            ));
        };
        if entry.is_system_protected {
            return Err(format!(
                "系统盘保护硬锁：设备 {} 已被锁定（{}），禁止执行分区、格式化或卸载操作！",
                dev, entry.protection_reason
            ));
        }
        // 二次防线：使用严格边界匹配防止直接传入含受保护子分区的物理磁盘（绝不误伤 /dev/sdaa1！）
        for d in &probe.storage_info.devices {
            if d.is_system_protected
                && d.dev_type != "disk"
                && is_same_or_child_block_dev(&d.path, &dev)
                && matches!(task.op_type.as_str(), "init_disk" | "wipe_disk")
            {
                return Err(format!(
                    "系统盘保护硬锁：物理磁盘 {} 包含受保护的系统分区 {}（{}），禁止整盘初始化或擦除！",
                    dev, d.path, d.protection_reason
                ));
            }
        }

        match task.op_type.as_str() {
            "init_disk" => {
                if entry.dev_type != "disk" {
                    return Err(format!(
                        "整盘初始化目标必须为物理磁盘（当前 '{}' 类型为 {}）",
                        dev, entry.dev_type
                    ));
                }
                let lbl = task.label_type.trim().to_ascii_lowercase();
                if lbl != "gpt" && lbl != "msdos" {
                    return Err(format!("不支持的分区表类型: {}", task.label_type));
                }
                if task.partitions.is_empty() || task.partitions.len() > 8 {
                    return Err(format!("整盘初始化 {} 的分区数量需在 1~8 之间", dev));
                }
                if lbl == "msdos" && task.partitions.len() > 4 {
                    return Err(format!(
                        "MBR (msdos) 分区表最多仅支持 4 个主分区，磁盘 {} 当前请求创建 {} 个分区；请改用 GPT 分区表或缩减至 4 个以内！",
                        dev,
                        task.partitions.len()
                    ));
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
            "wipe_disk" => {
                if entry.dev_type != "disk" {
                    return Err(format!(
                        "擦除签名目标必须为整块物理磁盘（当前 '{}' 类型为 {}）",
                        dev, entry.dev_type
                    ));
                }
            }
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
                    "# 整盘初始化 {dev}\n{unmount}\ncommand -v wipefs >/dev/null 2>&1 && wipefs -a {dq} || true",
                    dev = dev,
                    unmount = build_exact_unmount_and_swapoff_shell(&dev),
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

                let expected_parts: Vec<String> = (1..=task.partitions.len())
                    .map(|idx| derive_partition_path(&dev, idx))
                    .collect();
                lines.push(build_partition_refresh_and_wait_shell(&dev, &expected_parts));

                for (idx, p) in task.partitions.iter().enumerate() {
                    let part_path = derive_partition_path(&dev, idx + 1);
                    let part_q = sh_quote(&part_path);
                    let fs = validate_fstype(&p.fstype, false)?;
                    let label = validate_label(&p.label)?;
                    let opts = validate_mount_options(&p.mount_options)?;
                    lines.push(mkfs_command_for(&fs, &part_q, &label));
                    let mp =
                        if fs == "swap" || (!p.persist_fstab && p.mountpoint.trim().is_empty()) {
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
                        "if awk -v d={dq} '$1==d {{found=1}} END {{exit !found}}' /proc/mounts 2>/dev/null; then umount {dq} 2>/dev/null || umount -l {dq} 2>/dev/null || true; fi\n\
swapoff {dq} 2>/dev/null || true\n\
{mkfs}",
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
                let mp = if fs == "swap"
                    || (!task.persist_fstab && task.mountpoint.trim().is_empty())
                {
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
{unmount}\n\
command -v wipefs >/dev/null 2>&1 && wipefs -a {dq} || true\n\
dd if=/dev/zero of={dq} bs=1M count=2 conv=fsync 2>/dev/null || true\n\
TOTAL_BYTES=$(blockdev --getsize64 {dq} 2>/dev/null || echo 0)\n\
if [ \"$TOTAL_BYTES\" -gt 4194304 ]; then\n\
  SEEK_MIB=$(( TOTAL_BYTES / 1048576 - 2 ))\n\
  dd if=/dev/zero of={dq} bs=1M seek=\"$SEEK_MIB\" count=2 conv=fsync 2>/dev/null || true\n\
fi\n\
{refresh}\n\
echo '已彻底擦除磁盘分区表与旧文件系统/RAID/VMFS 签名: {dev}'",
                    dev = dev,
                    unmount = build_exact_unmount_and_swapoff_shell(&dev),
                    dq = dev_q,
                    refresh = build_partition_refresh_and_wait_shell(&dev, &[])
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        BootOrchestrationProbe, DiskPartitionSpec, FirewallProbeInfo, NetworkManagerKind,
        StorageTaskSpec,
    };

    fn dummy_probe_with_storage(st: StorageProbeInfo) -> HostProbeInfo {
        HostProbeInfo {
            connected_host: "192.168.1.10".into(),
            connected_port: 22,
            connected_user: "root".into(),
            is_root: true,
            can_sudo: true,
            os_id: "ubuntu".into(),
            os_pretty_name: "Ubuntu 24.04".into(),
            version_id: "24.04".into(),
            version_codename: "noble".into(),
            is_armbian: false,
            is_raspbian: false,
            distro_family: DistroFamily::Debian,
            arch: "x86_64".into(),
            kernel: "6.8".into(),
            hostname: "node1".into(),
            machine_id: String::new(),
            timezone: "UTC".into(),
            system_time: String::new(),
            uptime: String::new(),
            memory_summary: String::new(),
            swap_total_mb: 0,
            network_manager: NetworkManagerKind::Netplan,
            nics: vec![],
            ssh_port: 22,
            ssh_password_auth: true,
            ssh_pubkey_auth: true,
            ssh_permit_root: "yes".into(),
            mdns_installed: false,
            mdns_active: false,
            firewall_type: "none".into(),
            firewall_active: false,
            firewall_info: FirewallProbeInfo::default(),
            selinux_mode: "N/A".into(),
            current_mirror_summary: String::new(),
            users: vec![],
            soc_vendor: String::new(),
            board_model: String::new(),
            soc_temp_c: None,
            pkg_manager: "apt".into(),
            init_system: "systemd".into(),
            ssh_server: "openssh".into(),
            is_busybox: false,
            is_jetson: false,
            is_openwrt: false,
            rootfs_readonly: false,
            root_disk_type: String::new(),
            time_sync_svc: String::new(),
            privilege_tool: "root".into(),
            sshd_has_include_dir: true,
            netplan_renderer: String::new(),
            apt_deb822: false,
            resolved_active: false,
            boot_info: BootOrchestrationProbe::default(),
            storage_info: st,
            ubuntu_codename: "noble".into(),
            installed_packages: vec![],
            installed_pkg_count: 0,
            is_live_installer: false,
            discovered_vlans: vec![],
            embedded_isos: vec![],
            mounted_iso: None,
            product_serial: String::new(),
            system_uuid: String::new(),
            hardware_model: String::new(),
            boot_firmware: "UEFI".into(),
            primary_nic_speed_mbps: None,
            os_family: crate::models::OsFamily::Linux,
            windows_info: None,
            esxi_info: None,
        }
    }

    #[test]
    fn test_exact_block_device_boundary_matching_sda_vs_sdaa1_and_nvme() {
        assert!(is_same_or_child_block_dev("/dev/sda", "/dev/sda"));
        assert!(is_same_or_child_block_dev("/dev/sda1", "/dev/sda"));
        assert!(is_same_or_child_block_dev("/dev/sda15", "/dev/sda"));
        // 严禁前缀碰撞误伤 /dev/sdaa、/dev/sdaa1、/dev/sdap1
        assert!(!is_same_or_child_block_dev("/dev/sdaa", "/dev/sda"));
        assert!(!is_same_or_child_block_dev("/dev/sdaa1", "/dev/sda"));
        assert!(!is_same_or_child_block_dev("/dev/sdap1", "/dev/sda"));
        assert!(!is_same_or_child_block_dev("/dev/sdb1", "/dev/sda"));

        // NVMe / MMC / MD 必须带 p+数字，防止 nvme0n1 误伤 nvme0n10
        assert!(is_same_or_child_block_dev("/dev/nvme0n1", "/dev/nvme0n1"));
        assert!(is_same_or_child_block_dev("/dev/nvme0n1p1", "/dev/nvme0n1"));
        assert!(is_same_or_child_block_dev("/dev/nvme0n1p12", "/dev/nvme0n1"));
        assert!(!is_same_or_child_block_dev("/dev/nvme0n10", "/dev/nvme0n1"));
        assert!(!is_same_or_child_block_dev("/dev/nvme0n10p1", "/dev/nvme0n1"));
        assert!(is_same_or_child_block_dev("/dev/mmcblk0p2", "/dev/mmcblk0"));
        assert!(!is_same_or_child_block_dev("/dev/mmcblk01", "/dev/mmcblk0"));
    }

    #[test]
    fn test_multihop_luks_over_lvm_over_mdadm_raid_locks_all_underlying_physical_disks() {
        // 拓扑：/ 挂在 /dev/mapper/cryptroot (dm-2) -> LVM LV (dm-1) -> MDADM RAID1 (md0) -> sda2 + sdb2 -> 物理盘 sda & sdb
        // 另有一块独立数据盘 sdaa（与 sda 共享前缀）以及 sdc，必须全部保持未锁定！
        let lines = vec![
            "ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,xfs,vfat,swap",
            "SYS_LIVE_ENV=0",
            "LSBLK_P|NAME=\"sda\" KNAME=\"sda\" PKNAME=\"\" PATH=\"/dev/sda\" TYPE=\"disk\" SIZE=\"500000000000\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sda2\" KNAME=\"sda2\" PKNAME=\"sda\" PATH=\"/dev/sda2\" TYPE=\"part\" SIZE=\"499000000000\" FSTYPE=\"linux_raid_member\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdb\" KNAME=\"sdb\" PKNAME=\"\" PATH=\"/dev/sdb\" TYPE=\"disk\" SIZE=\"500000000000\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdb2\" KNAME=\"sdb2\" PKNAME=\"sdb\" PATH=\"/dev/sdb2\" TYPE=\"part\" SIZE=\"499000000000\" FSTYPE=\"linux_raid_member\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"md0\" KNAME=\"md0\" PKNAME=\"sda2\" PATH=\"/dev/md0\" TYPE=\"raid1\" SIZE=\"498000000000\" FSTYPE=\"LVM2_member\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"vg0-root\" KNAME=\"dm-1\" PKNAME=\"md0\" PATH=\"/dev/mapper/vg0-root\" TYPE=\"lvm\" SIZE=\"400000000000\" FSTYPE=\"crypto_LUKS\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"cryptroot\" KNAME=\"dm-2\" PKNAME=\"dm-1\" PATH=\"/dev/mapper/cryptroot\" TYPE=\"crypt\" SIZE=\"400000000000\" FSTYPE=\"ext4\" MOUNTPOINT=\"/\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdaa\" KNAME=\"sdaa\" PKNAME=\"\" PATH=\"/dev/sdaa\" TYPE=\"disk\" SIZE=\"1000000000000\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdaa1\" KNAME=\"sdaa1\" PKNAME=\"sdaa\" PATH=\"/dev/sdaa1\" TYPE=\"part\" SIZE=\"1000000000000\" FSTYPE=\"ext4\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdc\" KNAME=\"sdc\" PKNAME=\"\" PATH=\"/dev/sdc\" TYPE=\"disk\" SIZE=\"2000000000000\" RO=\"0\" RM=\"0\"",
            "BLK_SLAVE|dm-2|dm-1",
            "BLK_SLAVE|dm-1|md0",
            "BLK_SLAVE|md0|sda2",
            "BLK_SLAVE|md0|sdb2",
            "DEV_ALIAS|/dev/mapper/cryptroot|/dev/dm-2",
            "PROC_MNT|/dev/mapper/cryptroot|/|ext4|rw,relatime",
        ];
        let info = parse_storage_section(&lines);
        let is_locked = |p: &str| {
            info.devices
                .iter()
                .find(|d| d.path == p)
                .map(|d| d.is_system_protected)
                .unwrap()
        };
        assert!(is_locked("/dev/mapper/cryptroot"));
        assert!(is_locked("/dev/mapper/vg0-root"));
        assert!(is_locked("/dev/md0"));
        assert!(is_locked("/dev/sda2"));
        assert!(is_locked("/dev/sdb2"));
        assert!(is_locked("/dev/sda"), "RAID member disk sda MUST be locked");
        assert!(is_locked("/dev/sdb"), "RAID member disk sdb MUST be locked");
        assert!(
            !is_locked("/dev/sdaa"),
            "prefix-adjacent /dev/sdaa MUST NOT be falsely locked by /dev/sda"
        );
        assert!(!is_locked("/dev/sdaa1"));
        assert!(!is_locked("/dev/sdc"));

        let probe = dummy_probe_with_storage(info);
        assert!(validate_install_target_disk(&probe, "/dev/sda").is_err());
        assert!(validate_install_target_disk(&probe, "/dev/sdb").is_err());
        assert!(validate_install_target_disk(&probe, "/dev/sdaa").is_ok());
        assert!(validate_install_target_disk(&probe, "/dev/sdc").is_ok());
        // 白名单存在校验：不存在的盘必须报错，不再静默放行
        assert!(validate_install_target_disk(&probe, "/dev/nvme9n9").is_err());
    }

    #[test]
    fn test_live_usb_media_and_modloop_loopback_protection() {
        let lines = vec![
            "ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,vfat",
            "SYS_LIVE_ENV=1",
            "LSBLK_P|NAME=\"sda\" KNAME=\"sda\" PKNAME=\"\" PATH=\"/dev/sda\" TYPE=\"disk\" SIZE=\"32000000000\" RO=\"0\" RM=\"1\" TRAN=\"usb\"",
            "LSBLK_P|NAME=\"sda1\" KNAME=\"sda1\" PKNAME=\"sda\" PATH=\"/dev/sda1\" TYPE=\"part\" SIZE=\"32000000000\" FSTYPE=\"vfat\" MOUNTPOINT=\"/mnt/linux-init-media\" RO=\"0\" RM=\"1\"",
            "LSBLK_P|NAME=\"sdb\" KNAME=\"sdb\" PKNAME=\"\" PATH=\"/dev/sdb\" TYPE=\"disk\" SIZE=\"16000000000\" RO=\"0\" RM=\"1\" TRAN=\"usb\"",
            "LSBLK_P|NAME=\"sdb1\" KNAME=\"sdb1\" PKNAME=\"sdb\" PATH=\"/dev/sdb1\" TYPE=\"part\" SIZE=\"16000000000\" FSTYPE=\"vfat\" MOUNTPOINT=\"/run/initramfs/medium\" RO=\"0\" RM=\"1\"",
            "LSBLK_P|NAME=\"sdc\" KNAME=\"sdc\" PKNAME=\"\" PATH=\"/dev/sdc\" TYPE=\"disk\" SIZE=\"64000000000\" RO=\"0\" RM=\"1\" TRAN=\"usb\"",
            "LSBLK_P|NAME=\"sdc1\" KNAME=\"sdc1\" PKNAME=\"sdc\" PATH=\"/dev/sdc1\" TYPE=\"part\" SIZE=\"64000000000\" FSTYPE=\"ext4\" MOUNTPOINT=\"/mnt/usb_boot\" RO=\"0\" RM=\"1\"",
            "LSBLK_P|NAME=\"nvme0n1\" KNAME=\"nvme0n1\" PKNAME=\"\" PATH=\"/dev/nvme0n1\" TYPE=\"disk\" SIZE=\"512000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
            "LOOP_BACK|loop0|/mnt/linux-init-media/boot/modloop-virt",
            "PROC_MNT|/dev/loop0|/.modloop|squashfs|ro",
            "PROC_MNT|/dev/sda1|/mnt/linux-init-media|vfat|ro",
            "PROC_MNT|/dev/sdb1|/run/initramfs/medium|vfat|ro",
            "PROC_MNT|/dev/sdc1|/mnt/usb_boot|ext4|rw",
        ];
        let info = parse_storage_section(&lines);
        assert!(info.devices.iter().find(|d| d.path == "/dev/sda").unwrap().is_system_protected);
        assert!(info.devices.iter().find(|d| d.path == "/dev/sdb").unwrap().is_system_protected);
        assert!(
            info.devices.iter().find(|d| d.path == "/dev/sdc").unwrap().is_system_protected,
            "mounted removable USB in Live environment must be locked"
        );
        assert!(
            !info
                .devices
                .iter()
                .find(|d| d.path == "/dev/nvme0n1")
                .unwrap()
                .is_system_protected
        );
    }

    #[test]
    fn test_init_disk_mbr_4_part_limit_wipefs_sequential_refresh_and_exact_awk() {
        let lines = vec![
            "ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,xfs,vfat,swap",
            "LSBLK_P|NAME=\"sda\" KNAME=\"sda\" PKNAME=\"\" PATH=\"/dev/sda\" TYPE=\"disk\" SIZE=\"100000000000\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sda1\" KNAME=\"sda1\" PKNAME=\"sda\" PATH=\"/dev/sda1\" TYPE=\"part\" SIZE=\"100000000000\" MOUNTPOINT=\"/\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdaa\" KNAME=\"sdaa\" PKNAME=\"\" PATH=\"/dev/sdaa\" TYPE=\"disk\" SIZE=\"500000000000\" RO=\"0\" RM=\"0\"",
        ];
        let probe = dummy_probe_with_storage(parse_storage_section(&lines));

        // 1. MBR (msdos) 超 4 分区必须明确报错
        let mk_part = |i: usize| DiskPartitionSpec {
            size_percent: 20,
            fstype: "ext4".into(),
            label: format!("p{}", i),
            mountpoint: format!("/data{}", i),
            mount_options: "defaults,nofail".into(),
            persist_fstab: false,
        };
        let bad_mbr = StorageConfigReq {
            auto_install_tools: false,
            tasks: vec![StorageTaskSpec {
                op_type: "init_disk".into(),
                device_path: "/dev/sdaa".into(),
                label_type: "msdos".into(),
                partitions: (1..=5).map(mk_part).collect(),
                format_before_mount: false,
                fstype: String::new(),
                label: String::new(),
                mountpoint: String::new(),
                mount_options: "defaults,nofail".into(),
                persist_fstab: false,
                remove_from_fstab: false,
            }],
        };
        let err = build_storage_mgmt_script(&probe, &bad_mbr).unwrap_err();
        assert!(err.contains("4"));

        // 2. 合法 4 分区 MBR 必须生成 wipefs -a、顺序分区刷新、10秒轮询与精确 awk 正则（无 index($1, d)==1）
        let ok_mbr = StorageConfigReq {
            auto_install_tools: false,
            tasks: vec![StorageTaskSpec {
                op_type: "init_disk".into(),
                device_path: "/dev/sdaa".into(),
                label_type: "msdos".into(),
                partitions: (1..=4).map(mk_part).collect(),
                format_before_mount: false,
                fstype: String::new(),
                label: String::new(),
                mountpoint: String::new(),
                mount_options: "defaults,nofail".into(),
                persist_fstab: false,
                remove_from_fstab: false,
            }],
        };
        let script = build_storage_mgmt_script(&probe, &ok_mbr).unwrap();
        assert!(script.contains("wipefs -a '/dev/sdaa'"));
        assert!(!script.contains("index($1, d)==1"));
        assert!(!script.contains("(p?[0-9]+)?$"));
        assert!(script.contains("[0-9]*$"));
        assert!(script.contains("blockdev --rereadpt '/dev/sdaa' 2>/dev/null || true"));
        assert!(script.contains("partprobe '/dev/sdaa' 2>/dev/null || true"));
        assert!(script.contains("partx -u '/dev/sdaa' 2>/dev/null || true"));
        assert!(script.contains("mdev -s 2>/dev/null || true"));
        assert!(script.contains("udevadm settle 2>/dev/null || true"));
        assert!(script.contains("for _w in 1 2 3 4 5 6 7 8 9 10; do"));
        assert!(script.contains("_linit_trace_protected"));
        assert!(script.contains("_LINIT_QUEUE"));
        assert!(script.contains("/sys/class/block/"));
    }

    #[test]
    fn test_runtime_guard_bfs_queue_dm_name_loop_backing_and_parent_removable() {
        let guard = build_runtime_sys_guard_shell("/dev/sdb");
        // 1. 显式 BFS 迭代队列，绝不递归调用 _linit_trace_protected 导致 RAID1 第 2 盘穿透
        assert!(guard.contains("_LINIT_QUEUE"));
        assert!(guard.contains("while [ -n \"$_LINIT_QUEUE\" ]; do"));
        assert!(guard.contains("_linit_enqueue_node"));
        let fn_body = guard
            .split("_linit_trace_protected() {")
            .nth(1)
            .unwrap()
            .split("for _src in")
            .next()
            .unwrap();
        assert!(
            !fn_body.contains("_linit_trace_protected"),
            "_linit_trace_protected must use iterative BFS queue with zero self-recursion"
        );
        // 2. 补齐 dm-*/dm/name 与 loop* backing_file 反查
        assert!(guard.contains("/sys/class/block/dm-*"));
        assert!(guard.contains("dm/name"));
        assert!(guard.contains("/loop/backing_file"));
        // 3. 分区先追溯父盘再读 removable，字母盘 awk 正则严格对齐 ^d[0-9]*$
        assert!(guard.contains("/sys/class/block/${_rm_dev}/partition"));
        assert!(guard.contains("\"[0-9]*$\""));
        assert!(!guard.contains("(p?[0-9]+)?$"));
        // 4. 老旧 lsblk 无 PATH 列时降级不带 PATH 仍保留 FSTYPE/UUID/TRAN/PTTYPE
        assert!(STORAGE_PROBE_SNIPPET.contains(
            "elif command -v lsblk >/dev/null 2>&1 && LC_ALL=C lsblk -P -b -o NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,UUID,LABEL,MOUNTPOINT,RO,RM,MODEL,TRAN,PTTYPE"
        ));
        assert!(STORAGE_PROBE_SNIPPET.contains("/sys/class/block/dm-*"));
    }

    #[test]
    fn test_parse_storage_prioritizes_protected_mountpoint_and_legacy_lsblk_without_path() {
        // 模拟老旧 lsblk 无 PATH 列 + /dev/sda1 同时被 bind-mount 到 /var/lib/docker 与 /，必须优先保留 / 锁定 sda！
        let lines = vec![
            "ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,xfs",
            "SYS_LIVE_ENV=1",
            "LSBLK_P|NAME=\"sda\" KNAME=\"sda\" PKNAME=\"\" TYPE=\"disk\" SIZE=\"100000000000\" RO=\"0\" RM=\"0\" TRAN=\"sata\" PTTYPE=\"gpt\"",
            "LSBLK_P|NAME=\"sda1\" KNAME=\"sda1\" PKNAME=\"sda\" TYPE=\"part\" SIZE=\"100000000000\" FSTYPE=\"ext4\" UUID=\"u-root\" RO=\"0\" RM=\"0\"",
            "LSBLK_P|NAME=\"sdb\" KNAME=\"sdb\" PKNAME=\"\" TYPE=\"disk\" SIZE=\"32000000000\" RO=\"0\" RM=\"1\" TRAN=\"usb\"",
            "LSBLK_P|NAME=\"sdb1\" KNAME=\"sdb1\" PKNAME=\"sdb\" TYPE=\"part\" SIZE=\"32000000000\" FSTYPE=\"vfat\" RO=\"0\" RM=\"0\"",
            "PROC_MNT|/dev/sda1|/|ext4|rw",
            "PROC_MNT|/dev/sda1|/var/lib/docker/overlay2|ext4|rw",
            "PROC_MNT|/dev/sdb1|/mnt/usb_live|vfat|ro",
        ];
        let info = parse_storage_section(&lines);
        let sda1 = info.devices.iter().find(|d| d.path == "/dev/sda1").unwrap();
        assert_eq!(sda1.mountpoint, "/");
        assert!(sda1.is_system_protected);
        assert!(info.devices.iter().find(|d| d.path == "/dev/sda").unwrap().is_system_protected);
        // sdb1 虽 lsblk 上 RM="0" 且 TRAN 为空，但应从父盘 sdb 继承 removable+usb 并在 Live 下锁定整盘 sdb
        let sdb1 = info.devices.iter().find(|d| d.path == "/dev/sdb1").unwrap();
        assert!(sdb1.removable);
        assert!(sdb1.is_system_protected);
        assert!(info.devices.iter().find(|d| d.path == "/dev/sdb").unwrap().is_system_protected);
    }
}
