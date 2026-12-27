use crate::models::{
    BareMetalInstallReq, BareMetalInstallResult, BatchInitPlan, BootOrchestrationProbe,
    DistroFamily, FirewallProbeInfo, HostProbeInfo, IpConfigReq, IsoInspectResult,
    NetworkManagerKind, NicInfo, StorageProbeInfo,
};
use crate::ops::{disks, mirrors, network, shell_util::sh_quote, users};
use crate::ssh::tunnel_iso::{
    find_reverse_http_port_in_forwards, DirectTokenHttpGuard, TunnelPortHandler, TunnelTaskTracker,
    MAX_CONCURRENT_TUNNEL_STREAMS,
};
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::RwLock;

/// 用于跨 `kexec`（Kickstart / Preseed）生命周期按 token 独立托管多路局域网直连 Token HTTP 仓库（并发批量装机互不杀死，45 分钟独立过期回收）
static ACTIVE_KEXEC_HTTP_GUARD: OnceLock<StdMutex<HashMap<String, DirectTokenHttpGuard>>> =
    OnceLock::new();

/// 应用退出时释放可能遗留的全部 `kexec` 临时直连 Token HTTP 服务端，确保 Windows 本地 `.iso` 句柄立即解锁
pub fn stop_active_kexec_http_guard() {
    if let Some(slot) = ACTIVE_KEXEC_HTTP_GUARD.get() {
        if let Ok(mut map) = slot.lock() {
            for (_, guard) in map.drain() {
                guard.stop();
            }
        }
    }
}

// ==================== Pure-Rust POSIX SHA-512 Crypt (`$6$`) ====================

const CRYPT_B64_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// 纯 Rust 实现 Ulrich Drepper SHA-512 crypt (`$6$<salt>$<hash>`, 5000 轮)，
/// 与 glibc / BusyBox / Anaconda Kickstart / VMware ESXi / cloud-init `rootpw --iscrypted` 100% 字节兼容
pub fn sha512_crypt_hash_with_salt(password: &str, raw_salt: &str) -> String {
    let key = password.as_bytes();
    let salt_filtered: String = raw_salt
        .chars()
        .filter(|c| c.is_ascii() && CRYPT_B64_ALPHABET.contains(&(*c as u8)))
        .take(16)
        .collect();
    let salt_str = if salt_filtered.is_empty() {
        "linit0salt123456".to_string()
    } else {
        salt_filtered
    };
    let salt = salt_str.as_bytes();

    // Step 1-8: Digest B = SHA512(key || salt || key)
    let mut hb = Sha512::new();
    hb.update(key);
    hb.update(salt);
    hb.update(key);
    let digest_b = hb.finalize();

    // Step 1-12: Digest A
    let mut ha = Sha512::new();
    ha.update(key);
    ha.update(salt);
    let mut rem = key.len();
    while rem > 64 {
        ha.update(&digest_b[..]);
        rem -= 64;
    }
    ha.update(&digest_b[..rem]);

    let mut n = key.len();
    while n > 0 {
        if (n & 1) != 0 {
            ha.update(&digest_b[..]);
        } else {
            ha.update(key);
        }
        n >>= 1;
    }
    let mut digest_a = ha.finalize();

    // Step 13-16: Digest DP -> byte sequence P of length key.len()
    let mut hdp = Sha512::new();
    for _ in 0..key.len() {
        hdp.update(key);
    }
    let digest_dp = hdp.finalize();
    let mut seq_p = Vec::with_capacity(key.len());
    let mut prem = key.len();
    while prem > 64 {
        seq_p.extend_from_slice(&digest_dp[..]);
        prem -= 64;
    }
    seq_p.extend_from_slice(&digest_dp[..prem]);

    // Step 17-20: Digest DS -> byte sequence S of length salt.len()
    let mut hds = Sha512::new();
    let ds_loops = 16usize + digest_a[0] as usize;
    for _ in 0..ds_loops {
        hds.update(salt);
    }
    let digest_ds = hds.finalize();
    let seq_s = &digest_ds[..salt.len()];

    // Step 21: 5000 rounds
    for i in 0..5000usize {
        let mut hc = Sha512::new();
        if (i & 1) != 0 {
            hc.update(&seq_p);
        } else {
            hc.update(&digest_a[..]);
        }
        if (i % 3) != 0 {
            hc.update(seq_s);
        }
        if (i % 7) != 0 {
            hc.update(&seq_p);
        }
        if (i & 1) != 0 {
            hc.update(&digest_a[..]);
        } else {
            hc.update(&seq_p);
        }
        digest_a = hc.finalize();
    }

    // Step 22: Custom transposed base64 encoding (86 chars)
    let mut encoded = String::with_capacity(86);
    let mut b64_24 = |b2: u8, b1: u8, b0: u8, count: usize| {
        let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
        for _ in 0..count {
            encoded.push(CRYPT_B64_ALPHABET[(w & 0x3f) as usize] as char);
            w >>= 6;
        }
    };
    const TRIPLETS: [(usize, usize, usize); 21] = [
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
    for (i2, i1, i0) in TRIPLETS {
        b64_24(digest_a[i2], digest_a[i1], digest_a[i0], 4);
    }
    b64_24(0, 0, digest_a[63], 2);

    format!("$6${}${}", salt_str, encoded)
}

/// 生成带随机 16 字节盐值的 SHA-512 crypt (`$6$`) 哈希（若输入本身已是 `$6$`/`$y$`/`$5$` 哈希则原样返回）
pub fn sha512_crypt_hash(password: &str) -> String {
    if password.starts_with("$6$") || password.starts_with("$y$") || password.starts_with("$5$") {
        return password.to_string();
    }
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let salt: String = rnd
        .iter()
        .map(|&b| CRYPT_B64_ALPHABET[(b as usize) & 63] as char)
        .collect();
    sha512_crypt_hash_with_salt(password, &salt)
}

// ==================== Dual-Mode Deadlock-Free Transport Helper ====================

/// 统一双模无死锁传输配置：优先局域网 256-bit Token 直连 HTTP，防火墙拦入站自动退回 SSH 反向 HTTP Range
#[derive(Debug, Clone, Default)]
pub struct DualModeTransportUrls {
    pub direct_http_base: Option<String>,
    pub reverse_http_base: Option<String>,
    pub iso_mountpoint: String,
    pub prefer_token_http: bool,
}

/// 生成统一的双模传输选择与严格拉取 Shell 函数片段（彻底根除 `cp || true` 静默吞 I/O 错误）
pub fn build_dual_mode_fetch_helper(transport: &DualModeTransportUrls) -> String {
    let direct_url = if transport.prefer_token_http {
        transport.direct_http_base.as_deref().unwrap_or("")
    } else {
        ""
    };
    let reverse_url = transport.reverse_http_base.as_deref().unwrap_or("");
    let mnt = if transport.iso_mountpoint.trim().is_empty() {
        "/mnt/linux-init-iso"
    } else {
        transport.iso_mountpoint.trim()
    };

    format!(
        r#"DIRECT_HTTP_URL={direct_q}
REVERSE_HTTP_URL={rev_q}
ISO_MNT={mnt_q}
ACTIVE_HTTP_BASE=""
ACTIVE_ISO_MODE="local"

if [ -n "$DIRECT_HTTP_URL" ] && command -v curl >/dev/null 2>&1; then
  if curl -sfI --max-time 3 "$DIRECT_HTTP_URL/__ping" >/dev/null 2>&1 || curl -sfI --max-time 3 "$DIRECT_HTTP_URL/raw" >/dev/null 2>&1; then
    ACTIVE_HTTP_BASE="$DIRECT_HTTP_URL"
    ACTIVE_ISO_MODE="direct_token_http"
    echo "[TRANSPORT] 局域网直连 Token HTTP 探测畅通，启用满速直连通道"
  else
    echo "[TRANSPORT] 局域网直连 Token HTTP 不可达（可能被本机防火墙拦截或跨 NAT），自动切回 SSH 反向 HTTP Range 通道..."
  fi
fi

if [ -z "$ACTIVE_HTTP_BASE" ] && [ -n "$REVERSE_HTTP_URL" ] && command -v curl >/dev/null 2>&1; then
  if curl -sfI --max-time 3 "$REVERSE_HTTP_URL/__ping" >/dev/null 2>&1 || curl -sfI --max-time 3 "$REVERSE_HTTP_URL/boot.iso" >/dev/null 2>&1; then
    ACTIVE_HTTP_BASE="$REVERSE_HTTP_URL"
    ACTIVE_ISO_MODE="reverse_ssh_http"
    echo "[TRANSPORT] 已切换至 SSH 反向转发 HTTP Range 断点续传通道 ($REVERSE_HTTP_URL)"
  fi
fi

linit_active_raw_url() {{
  if [ "$ACTIVE_ISO_MODE" = "direct_token_http" ]; then
    printf '%s/raw' "$ACTIVE_HTTP_BASE"
  elif [ "$ACTIVE_ISO_MODE" = "reverse_ssh_http" ]; then
    printf '%s/boot.iso' "$ACTIVE_HTTP_BASE"
  fi
}}

linit_iso_file_size() {{
  _rel="${{1#/}}"
  if [ -n "$ACTIVE_HTTP_BASE" ]; then
    curl -sfI --max-time 10 "${{ACTIVE_HTTP_BASE}}/iso/${{_rel}}" 2>/dev/null | awk 'tolower($1)=="content-length:" {{gsub(/\r/,"",$2); print $2; exit}}'
    return 0
  fi
  _src=""
  if [ -f "${{ISO_MNT}}/${{_rel}}" ]; then
    _src="${{ISO_MNT}}/${{_rel}}"
  else
    _src=$(find "$ISO_MNT" -ipath "${{ISO_MNT}}/${{_rel}}" -type f 2>/dev/null | head -n1 || true)
  fi
  [ -n "$_src" ] && [ -f "$_src" ] && wc -c < "$_src" 2>/dev/null || echo 0
}}

linit_iso_file_exists() {{
  _rel="${{1#/}}"
  if [ -n "$ACTIVE_HTTP_BASE" ]; then
    curl -sfI --max-time 5 "${{ACTIVE_HTTP_BASE}}/iso/${{_rel}}" >/dev/null 2>&1
    return $?
  fi
  [ -f "${{ISO_MNT}}/${{_rel}}" ] && return 0
  _found=$(find "$ISO_MNT" -ipath "${{ISO_MNT}}/${{_rel}}" -type f 2>/dev/null | head -n1 || true)
  [ -n "$_found" ]
}}

linit_list_iso_files() {{
  _pfx="${{1#/}}"
  if [ -n "$ACTIVE_HTTP_BASE" ]; then
    curl -fsSL --retry 5 --retry-delay 1 --max-time 30 "${{ACTIVE_HTTP_BASE}}/iso/__list?prefix=${{_pfx}}"
    return $?
  fi
  if [ -z "$_pfx" ]; then
    (cd "$ISO_MNT" && find . -type f | sed 's|^\./||')
  else
    (cd "$ISO_MNT" && find . -type f | sed 's|^\./||' | grep -i "^${{_pfx}}" || true)
  fi
}}

# 严格单文件拉取：严禁吞掉 curl 或 cp 的任何 I/O 错误！
linit_fetch_iso_file() {{
  _rel="${{1#/}}"
  _dst="$2"
  mkdir -p "$(dirname "$_dst")"
  if [ -n "$ACTIVE_HTTP_BASE" ]; then
    curl -fSL --retry 5 --retry-delay 2 --connect-timeout 15 -C - "${{ACTIVE_HTTP_BASE}}/iso/${{_rel}}" -o "$_dst"
    return $?
  fi
  _src=""
  if [ -f "${{ISO_MNT}}/${{_rel}}" ]; then
    _src="${{ISO_MNT}}/${{_rel}}"
  else
    _src=$(find "$ISO_MNT" -ipath "${{ISO_MNT}}/${{_rel}}" -type f 2>/dev/null | head -n1 || true)
  fi
  if [ -z "$_src" ] || [ ! -f "$_src" ]; then
    echo "ERROR: 在镜像源中未找到文件: /${{_rel}}" >&2
    return 1
  fi
  cp -fL "$_src" "$_dst"
}}"#,
        direct_q = sh_quote(direct_url),
        rev_q = sh_quote(reverse_url),
        mnt_q = sh_quote(mnt),
    )
}

// ==================== Distro Inference & Synthesized Target Probe ====================

fn infer_version_and_codename(inspected: &IsoInspectResult) -> (String, String) {
    let text = format!(
        "{} {} {}",
        inspected.distro_pretty_name, inspected.volume_id, inspected.file_name
    )
    .to_lowercase();
    let did = inspected.distro_id.to_lowercase();

    if did == "ubuntu" {
        if text.contains("26.04") || text.contains("resolute") {
            return ("26.04".into(), "resolute".into());
        } else if text.contains("24.10") || text.contains("oracular") {
            return ("24.10".into(), "oracular".into());
        } else if text.contains("24.04") || text.contains("noble") {
            return ("24.04".into(), "noble".into());
        } else if text.contains("22.04") || text.contains("jammy") {
            return ("22.04".into(), "jammy".into());
        } else if text.contains("20.04") || text.contains("focal") {
            return ("20.04".into(), "focal".into());
        } else if text.contains("18.04") || text.contains("bionic") {
            return ("18.04".into(), "bionic".into());
        }
        return (String::new(), String::new());
    }
    if did == "debian" {
        if text.contains("13") || text.contains("trixie") {
            return ("13".into(), "trixie".into());
        } else if text.contains("12") || text.contains("bookworm") {
            return ("12".into(), "bookworm".into());
        } else if text.contains("11") || text.contains("bullseye") {
            return ("11".into(), "bullseye".into());
        } else if text.contains("10") || text.contains("buster") {
            return ("10".into(), "buster".into());
        }
        return (String::new(), String::new());
    }
    (String::new(), String::new())
}

/// 构造目标新安装系统的合成探针画像（不再写死 `24.04`/`noble`，按镜像真实版本推导并由 chroot 内 `/etc/os-release` 兜底覆盖）
pub fn synthesize_target_probe(
    inspected: &IsoInspectResult,
    live_probe: &HostProbeInfo,
    persist_vlan_id: Option<u16>,
) -> HostProbeInfo {
    let did = inspected.distro_id.to_lowercase();
    let (inferred_ver, inferred_code) = infer_version_and_codename(inspected);
    let (family, net_mgr, pkg_mgr, init_sys, is_busybox) = match did.as_str() {
        "ubuntu" | "linuxmint" => (
            DistroFamily::Debian,
            NetworkManagerKind::Netplan,
            "apt",
            "systemd",
            false,
        ),
        "debian" | "kali" => (
            DistroFamily::Debian,
            NetworkManagerKind::Interfaces,
            "apt",
            "systemd",
            false,
        ),
        "rocky" | "almalinux" | "rhel" | "centos" | "openeuler" | "fedora" => (
            DistroFamily::Rhel,
            NetworkManagerKind::Nmcli,
            "dnf",
            "systemd",
            false,
        ),
        "arch" => (
            DistroFamily::Arch,
            NetworkManagerKind::SystemdNetworkd,
            "pacman",
            "systemd",
            false,
        ),
        "alpine" => (
            DistroFamily::Alpine,
            NetworkManagerKind::Interfaces,
            "apk",
            "openrc",
            true,
        ),
        _ => (
            DistroFamily::Debian,
            NetworkManagerKind::Netplan,
            "apt",
            "systemd",
            false,
        ),
    };

    let prim_nic_name = live_probe
        .nics
        .iter()
        .find(|n| n.is_primary)
        .or_else(|| live_probe.nics.first())
        .map(|n| n.name.clone())
        .unwrap_or_else(|| "eth0".to_string());
    let base_nic = if let Some(vid) = persist_vlan_id {
        let suf = format!(".{}", vid);
        prim_nic_name
            .strip_suffix(&suf)
            .filter(|s| !s.is_empty())
            .unwrap_or(&prim_nic_name)
            .to_string()
    } else {
        prim_nic_name.clone()
    };

    let ubuntu_major = inferred_ver
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let is_ubuntu_deb822 = did == "ubuntu" && ubuntu_major >= 24;

    HostProbeInfo {
        connected_host: live_probe.connected_host.clone(),
        connected_port: 22,
        connected_user: "root".into(),
        is_root: true,
        can_sudo: true,
        os_id: inspected.distro_id.clone(),
        os_pretty_name: inspected.distro_pretty_name.clone(),
        version_id: inferred_ver,
        version_codename: inferred_code.clone(),
        is_armbian: false,
        is_raspbian: false,
        distro_family: family,
        arch: inspected.arch.clone(),
        kernel: String::new(),
        hostname: live_probe.hostname.clone(),
        machine_id: String::new(),
        timezone: "Asia/Shanghai".into(),
        system_time: String::new(),
        uptime: String::new(),
        memory_summary: String::new(),
        swap_total_mb: 0,
        network_manager: net_mgr,
        nics: vec![NicInfo {
            name: base_nic,
            mac: String::new(),
            state: "up".into(),
            ipv4_cidr: String::new(),
            gateway: String::new(),
            dns: Vec::new(),
            connection_name: String::new(),
            is_primary: true,
            is_dhcp: true,
        }],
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
        users: Vec::new(),
        soc_vendor: String::new(),
        board_model: String::new(),
        soc_temp_c: None,
        pkg_manager: pkg_mgr.into(),
        init_system: init_sys.into(),
        ssh_server: "openssh".into(),
        is_busybox,
        is_jetson: false,
        is_openwrt: false,
        rootfs_readonly: false,
        root_disk_type: String::new(),
        time_sync_svc: "systemd-timesyncd".into(),
        privilege_tool: "sudo".into(),
        sshd_has_include_dir: true,
        netplan_renderer: if did == "ubuntu" {
            "networkd".into()
        } else {
            String::new()
        },
        apt_deb822: is_ubuntu_deb822,
        resolved_active: did == "ubuntu",
        boot_info: BootOrchestrationProbe::default(),
        storage_info: StorageProbeInfo::default(),
        ubuntu_codename: if did == "ubuntu" {
            inferred_code
        } else {
            String::new()
        },
        installed_packages: Vec::new(),
        installed_pkg_count: 0,
        is_live_installer: false,
        discovered_vlans: Vec::new(),
        embedded_isos: Vec::new(),
        mounted_iso: None,
        product_serial: live_probe.product_serial.clone(),
        system_uuid: live_probe.system_uuid.clone(),
        hardware_model: live_probe.hardware_model.clone(),
        boot_firmware: live_probe.boot_firmware.clone(),
        primary_nic_speed_mbps: live_probe.primary_nic_speed_mbps,
        os_family: crate::models::OsFamily::Linux,
        windows_info: None,
        esxi_info: None,
    }
}

/// 生成可在新装系统 `chroot /mnt/os_target`（或 Kickstart `%post` / Preseed `late_command`）内直接执行的初始化脚本
/// - 换源前实时读取目标根文件系统真实的 `/etc/os-release`（`VERSION_ID`/`VERSION_CODENAME`），杜绝写死 `24.04`/`noble` 毁源！
pub fn build_chroot_init_bundle(
    inspected: &IsoInspectResult,
    live_probe: &HostProbeInfo,
    plan: Option<&BatchInitPlan>,
    persist_vlan_id: Option<u16>,
    resolved_ssh_pubkey: Option<&str>,
) -> Result<String, String> {
    let target_probe = synthesize_target_probe(inspected, live_probe, persist_vlan_id);
    let mut parts = vec![
        "#!/bin/sh".to_string(),
        "set -u".to_string(),
        "export LANG=C LC_ALL=C".to_string(),
        // 读取目标根文件系统真实 /etc/os-release（确保后续换源精准匹配目标发行版真实代号）
        "REAL_OS_ID=\"\"\n\
REAL_VERSION_ID=\"\"\n\
REAL_CODENAME=\"\"\n\
if [ -f /etc/os-release ]; then\n\
  REAL_OS_ID=$(awk -F= '/^ID=/{gsub(/\"/,\"\",$2); print tolower($2); exit}' /etc/os-release)\n\
  REAL_VERSION_ID=$(awk -F= '/^VERSION_ID=/{gsub(/\"/,\"\",$2); print $2; exit}' /etc/os-release)\n\
  REAL_CODENAME=$(awk -F= '/^VERSION_CODENAME=/{gsub(/\"/,\"\",$2); print $2; exit}' /etc/os-release)\n\
  [ -z \"$REAL_CODENAME\" ] && REAL_CODENAME=$(awk -F= '/^UBUNTU_CODENAME=/{gsub(/\"/,\"\",$2); print $2; exit}' /etc/os-release)\n\
fi"
        .to_string(),
    ];

    if let Some(p) = plan {
        // 1. Hostname (offline-safe writes, no live DHCP bounce)
        if p.enable_hostname {
            if let Some(hn_req) = &p.hostname {
                let nh = hn_req.new_hostname.trim();
                if !nh.is_empty() {
                    crate::ops::shell_util::validate_hostname(nh)?;
                    parts.push(format!(
                        "echo {nhq} > /etc/hostname\n\
if [ -f /etc/hosts ]; then\n\
  if grep -Eq '^127\\.0\\.1\\.1\\s+' /etc/hosts; then sed -i -E 's|^127\\.0\\.1\\.1\\s+.*|127.0.1.1\\t{nh}|' /etc/hosts; else printf '127.0.1.1\\t%s\\n' {nhq} >> /etc/hosts; fi\n\
fi",
                        nhq = sh_quote(nh),
                        nh = nh
                    ));
                }
            }
        }

        // 2. Timezone
        if p.enable_baseline {
            if let Some(bl) = &p.baseline {
                if let Some(tz) = bl.timezone.as_deref().filter(|s| !s.trim().is_empty()) {
                    let tz_clean = tz.trim();
                    parts.push(format!(
                        "if [ -f /usr/share/zoneinfo/{tz} ]; then ln -sf /usr/share/zoneinfo/{tz} /etc/localtime && echo {tzq} > /etc/timezone; fi",
                        tz = tz_clean,
                        tzq = sh_quote(tz_clean)
                    ));
                }
            }
        }

        // 3. Mirror switch (uses REAL /etc/os-release codename at runtime so we NEVER corrupt Jammy/Bookworm with hardcoded noble!)
        if p.enable_mirror {
            if let Some(mr) = &p.mirror {
                let mut off_mr = mr.clone();
                off_mr.refresh_cache = false;
                let mut mirror_probe = target_probe.clone();
                if mirror_probe.version_codename.is_empty() {
                    mirror_probe.version_codename = "__LINIT_REAL_CODENAME__".into();
                }
                if mirror_probe.ubuntu_codename.is_empty() && mirror_probe.os_id == "ubuntu" {
                    mirror_probe.ubuntu_codename = "__LINIT_REAL_CODENAME__".into();
                }
                if let Ok(m_script) = mirrors::build_mirror_switch_script(&mirror_probe, &off_mr) {
                    let placeholder = mirror_probe.version_codename.clone();
                    parts.push(format!(
                        "(\n{ms}\n) || true\n\
if [ -n \"$REAL_CODENAME\" ]; then\n\
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do\n\
    [ -f \"$f\" ] || continue\n\
    sed -i -E \"s/__LINIT_REAL_CODENAME__/${{REAL_CODENAME}}/g\" \"$f\" 2>/dev/null || true\n\
    if [ -n {ph_q} ] && [ {ph_q} != \"$REAL_CODENAME\" ]; then\n\
      sed -i -E \"s/\\b{ph}\\b/${{REAL_CODENAME}}/g\" \"$f\" 2>/dev/null || true\n\
    fi\n\
  done\n\
fi",
                        ms = m_script,
                        ph_q = sh_quote(&placeholder),
                        ph = placeholder,
                    ));
                }
            }
        }

        // 4. Users creation / root password
        if p.enable_create_user {
            if let Some(cu) = &p.create_user {
                if let Ok(u_script) = users::build_create_user_script(cu, false) {
                    parts.push(format!("(\n{}\n) || true", u_script));
                }
            }
        }
        if p.enable_change_user_pwd {
            if let Some(cp) = &p.change_user_pwd {
                if let Ok(pw_script) = users::build_change_password_script(cp, false) {
                    parts.push(format!("(\n{}\n) || true", pw_script));
                }
            }
        }
        if p.enable_change_root_pwd {
            if let Some(rp) = p.root_new_password.as_deref().filter(|s| !s.is_empty()) {
                let req_rp = crate::models::UserPasswordReq {
                    username: "root".into(),
                    new_password: rp.to_string(),
                };
                if let Ok(pw_script) = users::build_change_password_script(&req_rp, false) {
                    parts.push(format!("(\n{}\n) || true", pw_script));
                }
            }
        }

        // 5. SSH authorized_keys & sshd hardening
        if let Some(pk) = resolved_ssh_pubkey
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let target_user = p
                .ssh_key
                .as_ref()
                .map(|sk| sk.target_username.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("root");
            let pk_b64 = B64.encode(format!("{}\n", pk).as_bytes());
            let home_expr = if target_user == "root" {
                "/root".to_string()
            } else {
                format!("/home/{}", target_user)
            };
            parts.push(format!(
                "mkdir -p {h}/.ssh\n\
printf '%s' '{b64}' | base64 -d >> {h}/.ssh/authorized_keys\n\
chmod 700 {h}/.ssh && chmod 600 {h}/.ssh/authorized_keys\n\
chown -R {u}:{u} {h}/.ssh 2>/dev/null || true",
                h = home_expr,
                b64 = pk_b64,
                u = target_user
            ));
        }
        if p.enable_ssh_key || p.enable_sshd_policy_only {
            let disable_pw = p
                .ssh_key
                .as_ref()
                .map(|s| s.disable_password_login)
                .unwrap_or(p.sshd_password_auth == "no");
            let permit_root_raw = p
                .ssh_key
                .as_ref()
                .map(|s| s.permit_root_login.as_str())
                .unwrap_or(&p.sshd_permit_root)
                .trim();
            let validated_permit_root = match permit_root_raw {
                "" | "keep" => None,
                "yes" | "no" | "prohibit-password" => Some(permit_root_raw),
                other => {
                    return Err(format!(
                        "安全拦截：非法的 sshd_permit_root 策略 '{}'（仅允许 keep / yes / no / prohibit-password）",
                        other
                    ));
                }
            };
            if disable_pw || validated_permit_root.is_some() {
                parts.push(format!(
                    "mkdir -p /etc/ssh/sshd_config.d\n\
{{\n  echo '# Generated by LinuxInitTool'\n  {pw_line}\n  {rt_line}\n}} > /etc/ssh/sshd_config.d/99-linux-init-hardening.conf",
                    pw_line = if disable_pw {
                        "echo 'PasswordAuthentication no'"
                    } else {
                        "echo 'PasswordAuthentication yes'"
                    },
                    rt_line = if let Some(pr) = validated_permit_root {
                        format!("echo 'PermitRootLogin {}'", pr)
                    } else {
                        "true".to_string()
                    }
                ));
            }
        }

        // 6. Persistent network config (including 802.1Q VLAN Tag!) with chroot_offline = true
        let ip_req = if p.enable_ip_change {
            if let Some(ip_cfg) = &p.ip_config {
                let mut cloned = ip_cfg.clone();
                if cloned.vlan_id.is_none() {
                    cloned.vlan_id = persist_vlan_id;
                }
                Some(cloned)
            } else {
                None
            }
        } else {
            persist_vlan_id.map(|vid| IpConfigReq {
                nic_name: "auto".into(),
                connection_name: None,
                mode: "dhcp".into(),
                ipv4_cidr: None,
                gateway: None,
                dns_servers: Vec::new(),
                vlan_id: Some(vid),
                ..Default::default()
            })
        };
        if let Some(req_net) = ip_req {
            let hn_opt = p
                .hostname
                .as_ref()
                .filter(|_| p.enable_hostname)
                .map(|h| h.new_hostname.as_str());
            let net_script =
                network::build_ip_config_script_full(&target_probe, &req_net, hn_opt, true)?;
            parts.push(format!("(\n{}\n) || true", net_script));
        } else if target_probe.network_manager == NetworkManagerKind::Netplan {
            parts.push(
                "if [ -d /etc/netplan ] && ! ls /etc/netplan/*.yaml >/dev/null 2>&1; then\n\
  cat > /etc/netplan/99-linux-init-dhcp.yaml << 'NPEOF'\n\
network:\n\
  version: 2\n\
  renderer: networkd\n\
  ethernets:\n\
    all-eth:\n\
      match:\n\
        name: \"e*\"\n\
      dhcp4: true\n\
      dhcp4-overrides:\n\
        send-hostname: true\n\
NPEOF\n\
  chmod 600 /etc/netplan/99-linux-init-dhcp.yaml\n\
fi"
                    .to_string(),
            );
        }

        // Ensure SSH service is enabled on first boot
        parts.push(
            "command -v systemctl >/dev/null 2>&1 && (systemctl enable ssh 2>/dev/null || systemctl enable sshd 2>/dev/null || true) || true".to_string(),
        );

        // 7. Reset machine-id & regenerate SSH host keys on first boot
        parts.push(
            "rm -f /etc/machine-id /var/lib/dbus/machine-id 2>/dev/null || true\n\
: > /etc/machine-id\n\
ln -sf /etc/machine-id /var/lib/dbus/machine-id 2>/dev/null || true\n\
rm -f /etc/ssh/ssh_host_* 2>/dev/null || true\n\
command -v ssh-keygen >/dev/null 2>&1 && ssh-keygen -A >/dev/null 2>&1 || true"
                .to_string(),
        );
    } else if let Some(vid) = persist_vlan_id {
        let req_net = IpConfigReq {
            nic_name: "auto".into(),
            connection_name: None,
            mode: "dhcp".into(),
            ipv4_cidr: None,
            gateway: None,
            dns_servers: Vec::new(),
            vlan_id: Some(vid),
            ..Default::default()
        };
        let net_script = network::build_ip_config_script_full(&target_probe, &req_net, None, true)?;
        parts.push(format!("(\n{}\n) || true", net_script));
    }

    Ok(parts.join("\n"))
}

/// 严格白名单目标装机磁盘校验（直接复用 `disks::validate_install_target_disk`）
pub fn validate_install_target_disk(
    probe: &HostProbeInfo,
    target_disk: &str,
) -> Result<String, String> {
    disks::validate_install_target_disk(probe, target_disk)
}

/// 判定给定 ISO 是否属于 RHEL/Rocky/Alma/CentOS/Fedora/openEuler 家族或包含 `LiveOS/squashfs.img`：
/// 该类 ISO 的 `LiveOS/squashfs.img` 是 Anaconda 安装器根环境而非目标 OS，严禁路由进 `squashfs_direct`！
pub fn is_rhel_family_squashfs_forbidden(inspected: &IsoInspectResult) -> bool {
    let did = inspected.distro_id.trim().to_lowercase();
    let is_rhel_distro = matches!(
        did.as_str(),
        "rhel"
            | "rocky"
            | "almalinux"
            | "centos"
            | "fedora"
            | "openeuler"
            | "ol"
            | "anolis"
            | "alinux"
            | "opencloudos"
    );
    let has_liveos_sfs = inspected
        .squashfs_paths
        .iter()
        .any(|p| p.trim().to_lowercase() == "/liveos/squashfs.img");
    is_rhel_distro || has_liveos_sfs
}

// ==================== Linux Cloud Image Direct-Flash + NoCloud CIDATA Engine ====================

#[derive(Debug, Clone)]
pub struct CloudInitSeed {
    pub meta_data: String,
    pub user_data: String,
    pub network_config: String,
}

fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn strip_vlan_iface_suffix(name: &str) -> String {
    let t = name.trim();
    if let Some((head, tail)) = t.rsplit_once('.') {
        if !head.is_empty() && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            return head.to_string();
        }
    }
    t.to_string()
}

/// 将 `BareMetalInstallReq` + `BatchInitPlan` 编译为标准 `cloud-init` NoCloud 种子（`meta-data` / `user-data` / `network-config` v2）
pub fn compile_cloud_init_nocloud(
    req: &BareMetalInstallReq,
    live_probe: &HostProbeInfo,
    plan: Option<&BatchInitPlan>,
    resolved_ssh_pubkey: Option<&str>,
) -> Result<CloudInitSeed, String> {
    let instance_id = format!("linit-{}", uuid::Uuid::new_v4().simple());
    let hostname = req
        .target_hostname
        .as_deref()
        .or_else(|| {
            plan.filter(|p| p.enable_hostname)
                .and_then(|p| p.hostname.as_ref())
                .map(|h| h.new_hostname.as_str())
        })
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("linux-node");
    crate::ops::shell_util::validate_hostname(hostname)?;

    let meta_data = format!(
        "instance-id: {}\nlocal-hostname: {}\n",
        instance_id, hostname
    );

    let raw_timezone = plan
        .filter(|p| p.enable_baseline)
        .and_then(|p| p.baseline.as_ref())
        .and_then(|b| b.timezone.as_deref())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("Asia/Shanghai");
    let timezone = crate::ops::clone_base::validate_timezone(raw_timezone)?;

    let disable_pw_auth = plan
        .map(|p| {
            p.ssh_key
                .as_ref()
                .map(|s| s.disable_password_login)
                .unwrap_or(p.sshd_password_auth == "no")
        })
        .unwrap_or(false);

    let root_pwd_plain = req
        .admin_password
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            plan.filter(|p| p.enable_change_root_pwd)
                .and_then(|p| p.root_new_password.as_deref())
                .filter(|s| !s.is_empty())
        });
    let root_pwd_hash = root_pwd_plain.map(sha512_crypt_hash);

    let mut ud = vec![
        "#cloud-config".to_string(),
        format!("hostname: {}", hostname),
        format!("fqdn: {}", hostname),
        "manage_etc_hosts: true".to_string(),
        format!("timezone: {}", yaml_quote(&timezone)),
        format!("ssh_pwauth: {}", !disable_pw_auth),
        "disable_root: false".to_string(),
        "growpart:".to_string(),
        "  mode: auto".to_string(),
        "  devices: ['/']".to_string(),
        "resize_rootfs: true".to_string(),
    ];

    let ssh_pubkeys: Vec<&str> = resolved_ssh_pubkey
        .map(|raw| {
            raw.lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .unwrap_or_default();

    // Users block
    ud.push("users:".to_string());
    ud.push("  - default".to_string());
    ud.push("  - name: root".to_string());
    ud.push("    lock_passwd: false".to_string());
    if let Some(ref rh) = root_pwd_hash {
        ud.push(format!("    passwd: {}", yaml_quote(rh)));
    }
    if !ssh_pubkeys.is_empty() {
        ud.push("    ssh_authorized_keys:".to_string());
        for pk in &ssh_pubkeys {
            ud.push(format!("      - {}", yaml_quote(pk)));
        }
    }

    if let Some(cu) = plan
        .filter(|p| p.enable_create_user)
        .and_then(|p| p.create_user.as_ref())
    {
        let uname = cu.username.trim();
        if !uname.is_empty() && uname != "root" {
            crate::ops::shell_util::validate_linux_username(uname)?;
            ud.push(format!("  - name: {}", uname));
            if cu.shell.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "安全拦截：create_user.shell 包含非法控制字符或换行: '{}'",
                    cu.shell
                ));
            }
            let shell = if cu.shell.trim().is_empty() {
                "/bin/bash"
            } else {
                let s = cu.shell.trim();
                if !s.starts_with('/')
                    || s.len() > 128
                    || s.contains("..")
                    || !s
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
                {
                    return Err(format!(
                        "安全拦截：非法的用户登录 Shell 路径（必须以 / 开头且仅含安全路径字符）: '{}'",
                        cu.shell
                    ));
                }
                s
            };
            ud.push(format!("    shell: {}", yaml_quote(shell)));
            if cu.grant_sudo {
                // 不再写跨发行版冲突的 groups: [sudo, wheel]（Debian 无 wheel、RHEL 无 sudo 会导致 useradd 报错），
                // 直接通过 cloud-init sudo 字段写入 /etc/sudoers.d/90-cloud-init-users 兼容全生态！
                if cu.nopasswd_sudo {
                    ud.push("    sudo: ALL=(ALL) NOPASSWD:ALL".to_string());
                } else {
                    ud.push("    sudo: ALL=(ALL) ALL".to_string());
                }
            }
            if !cu.password.is_empty() {
                ud.push("    lock_passwd: false".to_string());
                ud.push(format!("    passwd: {}", yaml_quote(&sha512_crypt_hash(&cu.password))));
            }
            if !ssh_pubkeys.is_empty() {
                ud.push("    ssh_authorized_keys:".to_string());
                for pk in &ssh_pubkeys {
                    ud.push(format!("      - {}", yaml_quote(pk)));
                }
            }
        }
    }

    // Packages from baseline
    let mut pkgs: Vec<String> = Vec::new();
    if let Some(bl) = plan
        .filter(|p| p.enable_baseline)
        .and_then(|p| p.baseline.as_ref())
    {
        for pkg in &bl.packages {
            let t = pkg.trim();
            if !t.is_empty() && !pkgs.iter().any(|x| x == t) {
                pkgs.push(t.to_string());
            }
        }
    }
    if !pkgs.is_empty() {
        ud.push("package_update: true".to_string());
        ud.push("packages:".to_string());
        for pkg in &pkgs {
            ud.push(format!("  - {}", yaml_quote(pkg)));
        }
    }

    // runcmd: mirror switch + sshd root/password hardening + custom post script
    let mut runcmds: Vec<String> = Vec::new();
    if let Some(mr) = plan
        .filter(|p| p.enable_mirror)
        .and_then(|p| p.mirror.as_ref())
    {
        let mirror_domain = match mr.mirror_id.as_str() {
            "tuna" => "mirrors.tuna.tsinghua.edu.cn",
            "aliyun" => "mirrors.aliyun.com",
            "ustc" => "mirrors.ustc.edu.cn",
            "huawei" => "repo.huaweicloud.com",
            "tencent" => "mirrors.cloud.tencent.com",
            _ => "",
        };
        if !mirror_domain.is_empty() {
            let proto = if mr.use_https { "https" } else { "http" };
            runcmds.push(format!(
                "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do [ -f \"$f\" ] && sed -i -E 's|https?://(archive\\.ubuntu\\.com|security\\.ubuntu\\.com|ports\\.ubuntu\\.com|deb\\.debian\\.org|security\\.debian\\.org)|{proto}://{dom}|g' \"$f\" || true; done",
                proto = proto,
                dom = mirror_domain
            ));
            runcmds.push(format!(
                "for f in /etc/yum.repos.d/*.repo; do [ -f \"$f\" ] && sed -i -E 's|^mirrorlist=|#mirrorlist=|g; s|^#?baseurl=https?://(dl\\.rockylinux\\.org|repo\\.almalinux\\.org|mirror\\.centos\\.org)|baseurl={proto}://{dom}|g' \"$f\" || true; done",
                proto = proto,
                dom = mirror_domain
            ));
        }
    }
    if let Some(p) = plan {
        let permit_root_raw = p
            .ssh_key
            .as_ref()
            .map(|s| s.permit_root_login.as_str())
            .unwrap_or(&p.sshd_permit_root)
            .trim();
        let validated_permit_root = match permit_root_raw {
            "" | "keep" => None,
            "yes" | "no" | "prohibit-password" => Some(permit_root_raw),
            other => {
                return Err(format!(
                    "安全拦截：非法的 sshd_permit_root 策略 '{}'（仅允许 keep / yes / no / prohibit-password）",
                    other
                ));
            }
        };
        if validated_permit_root.is_some() || disable_pw_auth {
            let pr_line = format!(
                "PermitRootLogin {}",
                validated_permit_root.unwrap_or("yes")
            );
            let pa_line = if disable_pw_auth {
                "PasswordAuthentication no"
            } else {
                "PasswordAuthentication yes"
            };
            runcmds.push(format!(
                "mkdir -p /etc/ssh/sshd_config.d && printf '%s\\n%s\\n' '{}' '{}' > /etc/ssh/sshd_config.d/99-linux-init.conf && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)",
                pr_line, pa_line
            ));
        }
        if let Some(custom) = p
            .baseline
            .as_ref()
            .filter(|_| p.enable_baseline)
            .and_then(|b| b.custom_post_script.as_deref())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let b64 = B64.encode(custom.as_bytes());
            runcmds.push(format!(
                "printf '%s' '{}' | base64 -d | /bin/sh || true",
                b64
            ));
        }
    }
    if !runcmds.is_empty() {
        ud.push("runcmd:".to_string());
        for cmd in runcmds {
            ud.push(format!("  - {}", yaml_quote(&cmd)));
        }
    }

    // network-config v2 (static IP / gateway / DNS / 802.1Q VLAN or DHCP)
    let effective_ip = req
        .static_ip_cidr
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|cidr| {
            (
                cidr.to_string(),
                req.static_gateway
                    .as_deref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                req.static_dns.clone(),
                req.persist_vlan_id,
                "auto".to_string(),
            )
        })
        .or_else(|| {
            plan.filter(|p| p.enable_ip_change)
                .and_then(|p| p.ip_config.as_ref())
                .filter(|ic| ic.mode == "static")
                .and_then(|ic| {
                    ic.ipv4_cidr.as_deref().map(|cidr| {
                        (
                            cidr.trim().to_string(),
                            ic.gateway
                                .as_deref()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                            ic.dns_servers.clone(),
                            ic.vlan_id.or(req.persist_vlan_id),
                            ic.nic_name.clone(),
                        )
                    })
                })
        });

    let vlan_only = req.persist_vlan_id.or_else(|| {
        plan.and_then(|p| p.ip_config.as_ref())
            .and_then(|ic| ic.vlan_id)
    });

    let prim_nic_info = live_probe
        .nics
        .iter()
        .find(|n| n.is_primary)
        .or_else(|| live_probe.nics.first());
    let prim_nic = prim_nic_info
        .map(|n| strip_vlan_iface_suffix(&n.name))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "eth0".to_string());
    let prim_mac = prim_nic_info
        .map(|n| n.mac.trim().to_ascii_lowercase())
        .filter(|m| m.len() == 17 && m.chars().filter(|&c| c == ':').count() == 5);

    let emit_eth_match = |nc: &mut Vec<String>, nic_pref: &str| {
        let stripped_pref = strip_vlan_iface_suffix(nic_pref);
        let use_primary_mac = (stripped_pref.is_empty()
            || stripped_pref == "auto"
            || stripped_pref == prim_nic)
            && prim_mac.is_some();
        nc.push("    match:".to_string());
        if use_primary_mac {
            nc.push(format!(
                "      macaddress: {}",
                yaml_quote(prim_mac.as_deref().unwrap())
            ));
        } else if !stripped_pref.is_empty() && stripped_pref != "auto" {
            nc.push(format!("      name: {}", yaml_quote(&stripped_pref)));
        } else {
            nc.push("      name: \"e*\"".to_string());
        }
    };

    let mut nc = vec!["version: 2".to_string(), "ethernets:".to_string()];
    if let Some((cidr, gw_opt, dns_list, vlan_opt, nic_pref)) = effective_ip {
        crate::ops::shell_util::validate_ipv4_cidr_and_gw(&cidr, gw_opt.as_deref())?;
        if let Some(vid) = vlan_opt {
            nc.push("  primary-nic:".to_string());
            emit_eth_match(&mut nc, &nic_pref);
            nc.push("    dhcp4: false".to_string());
            nc.push("vlans:".to_string());
            nc.push(format!("  vlan.{}:", vid));
            nc.push(format!("    id: {}", vid));
            nc.push("    link: primary-nic".to_string());
            nc.push("    dhcp4: false".to_string());
            nc.push(format!("    addresses: [{}]", cidr));
            if let Some(gw) = gw_opt {
                nc.push("    routes:".to_string());
                nc.push("      - to: default".to_string());
                nc.push(format!("        via: {}", gw));
            }
            let valid_dns: Vec<&str> = dns_list
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if !valid_dns.is_empty() {
                nc.push("    nameservers:".to_string());
                nc.push(format!("      addresses: [{}]", valid_dns.join(", ")));
            }
        } else {
            nc.push("  primary-nic:".to_string());
            emit_eth_match(&mut nc, &nic_pref);
            nc.push("    dhcp4: false".to_string());
            nc.push(format!("    addresses: [{}]", cidr));
            if let Some(gw) = gw_opt {
                nc.push("    routes:".to_string());
                nc.push("      - to: default".to_string());
                nc.push(format!("        via: {}", gw));
            }
            let valid_dns: Vec<&str> = dns_list
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if !valid_dns.is_empty() {
                nc.push("    nameservers:".to_string());
                nc.push(format!("      addresses: [{}]", valid_dns.join(", ")));
            }
        }
    } else if let Some(vid) = vlan_only {
        nc.push("  primary-nic:".to_string());
        emit_eth_match(&mut nc, "auto");
        nc.push("    dhcp4: false".to_string());
        nc.push("vlans:".to_string());
        nc.push(format!("  vlan.{}:", vid));
        nc.push(format!("    id: {}", vid));
        nc.push("    link: primary-nic".to_string());
        nc.push("    dhcp4: true".to_string());
    } else {
        nc.push("  primary-nic:".to_string());
        emit_eth_match(&mut nc, "auto");
        nc.push("    dhcp4: true".to_string());
    }

    Ok(CloudInitSeed {
        meta_data,
        user_data: ud.join("\n") + "\n",
        network_config: nc.join("\n") + "\n",
    })
}

/// 生成 Linux Cloud Image 流式直刷脚本：
/// 支持 `.qcow2` (`qemu-img convert -O raw`) / `.raw.xz` (`xz -dc`) / `.raw.gz` (`gzip -dc`) / `.raw`/`.img` 直刷目标盘
/// -> 修复 GPT 尾部备份头 + 扩容根分区（满盘或自定义比例）-> 尾部创建 16MB `vfat` 卷标 `CIDATA` 写入 NoCloud 种子 -> 一次重启交付！
pub fn build_cloud_image_install_script(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    transport: &DualModeTransportUrls,
    image_filename: &str,
    seed: &CloudInitSeed,
) -> Result<String, String> {
    let target_disk = validate_install_target_disk(probe, &req.target_disk)?;
    let sys_guard = disks::build_runtime_sys_guard_shell(&target_disk);
    let transport_helper = build_dual_mode_fetch_helper(transport);
    let root_pct = req.root_size_percent.clamp(20, 100);

    let lower_name = image_filename.trim().to_ascii_lowercase();
    let img_kind = if lower_name.ends_with(".qcow2") {
        "qcow2"
    } else if lower_name.ends_with(".xz") {
        "xz"
    } else if lower_name.ends_with(".gz") {
        "gz"
    } else {
        "raw"
    };

    let meta_b64 = B64.encode(seed.meta_data.as_bytes());
    let user_b64 = B64.encode(seed.user_data.as_bytes());
    let net_b64 = B64.encode(seed.network_config.as_bytes());

    let flash_block = match img_kind {
        "qcow2" => r#"if ! command -v qemu-img >/dev/null 2>&1; then
  echo "ERROR: 刷写 .qcow2 云镜像需要 qemu-img（请安装 qemu-img 或改用 .raw.xz / .raw 镜像）" >&2
  exit 1
fi
RAW_BYTES=$(curl -sfI --max-time 10 "$RAW_URL" 2>/dev/null | awk 'tolower($1)=="content-length:" {gsub(/\r/,"",$2); print $2; exit}')
[ -z "$RAW_BYTES" ] && RAW_BYTES=0
TMP_AVAIL_KB=$(df -Pk /tmp 2>/dev/null | awk 'NR==2{print $4}')
TMP_AVAIL_BYTES=$(( ${TMP_AVAIL_KB:-0} * 1024 ))
if [ "$RAW_BYTES" -gt 0 ] && [ "$TMP_AVAIL_BYTES" -lt $(( RAW_BYTES + 67108864 )) ]; then
  echo "ERROR: /tmp 剩余空间 (${TMP_AVAIL_BYTES} B) 不足以暂存 .qcow2 云镜像 (${RAW_BYTES} B + 64 MiB)，请改用零落盘流式 .raw.xz / .raw 镜像或增大内存！" >&2
  exit 1
fi
echo "[CLOUD-IMG] 正在拉取 .qcow2 镜像并调用 qemu-img convert -O raw 直刷目标盘 $TARGET_DISK ..."
rm -f /tmp/linit-cloud.qcow2
curl -fSL --retry 5 --retry-delay 2 --connect-timeout 15 -C - "$RAW_URL" -o /tmp/linit-cloud.qcow2
qemu-img convert -p -O raw /tmp/linit-cloud.qcow2 "$TARGET_DISK"
rm -f /tmp/linit-cloud.qcow2"#
            .to_string(),
        "xz" => r#"if ! command -v xz >/dev/null 2>&1; then
  echo "ERROR: 解压 .xz 云镜像需要 xz 工具" >&2
  exit 1
fi
echo "[CLOUD-IMG] 正在流式拉取并解压 .xz 云镜像直刷目标盘 $TARGET_DISK（零内存落盘）..."
_RC_F=/tmp/linit-curl-rc.$$
_DEC_F=/tmp/linit-dec-rc.$$
rm -f "$_RC_F" "$_DEC_F"
(curl -fSL --retry 5 --retry-delay 2 --connect-timeout 15 "$RAW_URL"; echo $? > "$_RC_F") | (xz -dc; echo $? > "$_DEC_F") | dd of="$TARGET_DISK" bs=4M conv=fsync
_CURL_RC=$(cat "$_RC_F" 2>/dev/null || echo 1)
_DEC_RC=$(cat "$_DEC_F" 2>/dev/null || echo 1)
rm -f "$_RC_F" "$_DEC_F"
[ "$_CURL_RC" = "0" ] || { echo "ERROR: 流式下载 .xz 云镜像中断 (curl exit=$_CURL_RC)" >&2; exit 1; }
[ "$_DEC_RC" = "0" ] || { echo "ERROR: 解压 .xz 云镜像失败或数据损坏 (xz exit=$_DEC_RC)" >&2; exit 1; }"#
            .to_string(),
        "gz" => r#"echo "[CLOUD-IMG] 正在流式拉取并解压 .gz 云镜像直刷目标盘 $TARGET_DISK（零内存落盘）..."
_RC_F=/tmp/linit-curl-rc.$$
_DEC_F=/tmp/linit-dec-rc.$$
rm -f "$_RC_F" "$_DEC_F"
(curl -fSL --retry 5 --retry-delay 2 --connect-timeout 15 "$RAW_URL"; echo $? > "$_RC_F") | (gzip -dc; echo $? > "$_DEC_F") | dd of="$TARGET_DISK" bs=4M conv=fsync
_CURL_RC=$(cat "$_RC_F" 2>/dev/null || echo 1)
_DEC_RC=$(cat "$_DEC_F" 2>/dev/null || echo 1)
rm -f "$_RC_F" "$_DEC_F"
[ "$_CURL_RC" = "0" ] || { echo "ERROR: 流式下载 .gz 云镜像中断 (curl exit=$_CURL_RC)" >&2; exit 1; }
[ "$_DEC_RC" = "0" ] || { echo "ERROR: 解压 .gz 云镜像失败或数据损坏 (gzip exit=$_DEC_RC)" >&2; exit 1; }"#
            .to_string(),
        _ => r#"echo "[CLOUD-IMG] 正在流式直刷原始 .raw/.img 云镜像至目标盘 $TARGET_DISK ..."
_RC_F=/tmp/linit-curl-rc.$$
rm -f "$_RC_F"
(curl -fSL --retry 5 --retry-delay 2 --connect-timeout 15 "$RAW_URL"; echo $? > "$_RC_F") | dd of="$TARGET_DISK" bs=4M conv=fsync
_CURL_RC=$(cat "$_RC_F" 2>/dev/null || echo 1)
rm -f "$_RC_F"
[ "$_CURL_RC" = "0" ] || { echo "ERROR: 流式下载原始云镜像中断 (curl exit=$_CURL_RC)" >&2; exit 1; }"#
            .to_string(),
    };

    let reboot_line = if req.auto_reboot {
        "echo '[CLOUD-IMG] Cloud Image 直刷与 CIDATA NoCloud 种子写入完成（官方 Secure Boot / SELinux 上下文完好），3 秒后自动重启进入新系统...'\nnohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[CLOUD-IMG] Cloud Image 直刷与 CIDATA NoCloud 种子写入完成！重启主机即可完成首启交付。'"
    };

    let refresh_after_flash = disks::build_partition_refresh_and_wait_shell(&target_disk, &[]);

    Ok(format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}
ROOT_PCT={root_pct}

{sys_guard}
{transport_helper}

RAW_URL=$(linit_active_raw_url)
if [ -z "$RAW_URL" ]; then
  echo "ERROR: 未建立直连 Token HTTP 或 SSH 反向 HTTP 传输通道，无法流式刷写 Cloud Image！" >&2
  exit 1
fi

echo "[CLOUD-IMG] 1/4 正在卸载目标盘旧挂载并准备直刷..."
for mp in $(awk -v d="$TARGET_DISK" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} $1 ~ re {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do
  umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null || true
done
for sw in $(awk -v d="$TARGET_DISK" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} NR>1 && $1 ~ re {{print $1}}' /proc/swaps 2>/dev/null); do
  swapoff "$sw" 2>/dev/null || true
done

{flash_block}
sync

echo "[CLOUD-IMG] 2/4 正在修复 GPT 尾部备份头并探测根分区..."
if command -v sgdisk >/dev/null 2>&1; then
  sgdisk -e "$TARGET_DISK" >/dev/null 2>&1 || true
elif command -v parted >/dev/null 2>&1; then
  printf 'Fix\nFix\n' | parted ---pretend-input-tty "$TARGET_DISK" print >/dev/null 2>&1 || true
fi
{refresh_after_flash}
sleep 1

TOTAL_MIB=$(( $(blockdev --getsize64 "$TARGET_DISK") / 1048576 ))
CIDATA_START_MIB=$(( TOTAL_MIB - 18 ))
CIDATA_END_MIB=$(( TOTAL_MIB - 2 ))
if [ "$TOTAL_MIB" -lt 4096 ]; then
  echo "ERROR: 目标磁盘容量 (${{TOTAL_MIB}} MiB) 过小，不足以容纳 Cloud Image 与 CIDATA 分区" >&2
  exit 1
fi

# 自动识别最大 Linux 根分区号（兼容 Ubuntu P1 / Rocky-RHEL P4-P5 / Debian P1-P3）
ROOT_PNUM=""
ROOT_MAX_SZ=0
for part_dev in $(lsblk -nrpo NAME,TYPE "$TARGET_DISK" 2>/dev/null | awk '$2=="part"{{print $1}}'); do
  FST=$(blkid "$part_dev" 2>/dev/null | tr ' ' '\n' | awk -F'"' '/^TYPE=/{{print $2; exit}}')
  case "$FST" in
    ext4|xfs|btrfs|ext3)
      PSZ=$(blockdev --getsize64 "$part_dev" 2>/dev/null || echo 0)
      if [ "$PSZ" -gt "$ROOT_MAX_SZ" ]; then
        ROOT_MAX_SZ="$PSZ"
        ROOT_PNUM=$(echo "$part_dev" | grep -oE '[0-9]+$')
      fi
      ;;
  esac
done

echo "[CLOUD-IMG] 3/4 正在创建尾部 16 MiB vfat CIDATA 分区并扩容根分区..."
# 创建前先快照全部已有分区号（杜绝 Ubuntu/Debian Cloud Image 中新增分区占 p2 时误取尾行 p15 格掉 EFI 分区！）
BEFORE_PNUMS=" "
if command -v parted >/dev/null 2>&1; then
  for _pn in $(parted -ms "$TARGET_DISK" unit MiB print 2>/dev/null | awk -F: '$1 ~ /^[0-9]+$/ {{print $1}}'); do
    BEFORE_PNUMS="${{BEFORE_PNUMS}}${{_pn}} "
  done
elif command -v sgdisk >/dev/null 2>&1; then
  for _pn in $(sgdisk -p "$TARGET_DISK" 2>/dev/null | awk '$1 ~ /^[0-9]+$/ {{print $1}}'); do
    BEFORE_PNUMS="${{BEFORE_PNUMS}}${{_pn}} "
  done
fi

CIDATA_PART=""
CIDATA_PNUM=""
if command -v parted >/dev/null 2>&1; then
  if parted -ms "$TARGET_DISK" print 2>/dev/null | grep -qi ':msdos:'; then
    parted -s -a optimal "$TARGET_DISK" mkpart primary fat32 "${{CIDATA_START_MIB}}MiB" "${{CIDATA_END_MIB}}MiB"
  else
    parted -s -a optimal "$TARGET_DISK" mkpart CIDATA fat32 "${{CIDATA_START_MIB}}MiB" "${{CIDATA_END_MIB}}MiB"
    CIDATA_PNUM=$(parted -ms "$TARGET_DISK" unit MiB print 2>/dev/null | awk -F: '$1 ~ /^[0-9]+$/ && $6=="CIDATA" {{print $1; exit}}')
  fi
  if [ -z "$CIDATA_PNUM" ]; then
    for _pn in $(parted -ms "$TARGET_DISK" unit MiB print 2>/dev/null | awk -F: '$1 ~ /^[0-9]+$/ {{print $1}}'); do
      case "$BEFORE_PNUMS" in *" ${{_pn}} "*) ;; *) CIDATA_PNUM="$_pn"; break ;; esac
    done
  fi
elif command -v sgdisk >/dev/null 2>&1; then
  sgdisk -n "0:${{CIDATA_START_MIB}}M:${{CIDATA_END_MIB}}M" -t 0:0700 -c 0:CIDATA "$TARGET_DISK"
  CIDATA_PNUM=$(sgdisk -p "$TARGET_DISK" 2>/dev/null | awk '$1 ~ /^[0-9]+$/ && $7=="CIDATA" {{print $1; exit}}')
  if [ -z "$CIDATA_PNUM" ]; then
    for _pn in $(sgdisk -p "$TARGET_DISK" 2>/dev/null | awk '$1 ~ /^[0-9]+$/ {{print $1}}'); do
      case "$BEFORE_PNUMS" in *" ${{_pn}} "*) ;; *) CIDATA_PNUM="$_pn"; break ;; esac
    done
  fi
else
  echo "ERROR: 需要 parted 或 sgdisk 以在尾部创建 16MB CIDATA 分区" >&2
  exit 1
fi

if [ -z "$CIDATA_PNUM" ]; then
  echo "ERROR: 未能通过 GPT 分区名或新增差集定位 CIDATA 分区号（严禁盲取尾行防误格 EFI 分区）！" >&2
  exit 1
fi
case "$BEFORE_PNUMS" in
  *" ${{CIDATA_PNUM}} "*)
    echo "ERROR: 安全拦截！检测到的 CIDATA 分区号 (${{CIDATA_PNUM}}) 属于既有分区，拒绝格式化！" >&2
    exit 1
    ;;
esac

if [ -n "$ROOT_PNUM" ]; then
  if [ "$ROOT_PCT" -eq 100 ] && command -v growpart >/dev/null 2>&1; then
    growpart "$TARGET_DISK" "$ROOT_PNUM" || true
  elif command -v parted >/dev/null 2>&1; then
    if [ "$ROOT_PCT" -lt 100 ]; then
      TARGET_END_MIB=$(( TOTAL_MIB * ROOT_PCT / 100 ))
      [ "$TARGET_END_MIB" -ge "$CIDATA_START_MIB" ] && TARGET_END_MIB=$(( CIDATA_START_MIB - 2 ))
    else
      TARGET_END_MIB=$(( CIDATA_START_MIB - 1 ))
    fi
    CURRENT_ROOT_END_MIB=$(parted -ms "$TARGET_DISK" unit MiB print 2>/dev/null | awk -F: -v p="$ROOT_PNUM" '$1==p {{gsub(/[^0-9.]/,"",$3); printf "%d\n", $3 + 0; exit}}')
    [ -z "$CURRENT_ROOT_END_MIB" ] && CURRENT_ROOT_END_MIB=0
    if [ "$TARGET_END_MIB" -gt "$CURRENT_ROOT_END_MIB" ]; then
      parted -s "$TARGET_DISK" resizepart "$ROOT_PNUM" "${{TARGET_END_MIB}}MiB" || true
    else
      echo "[CLOUD-IMG] 当前根分区结束位置 (${{CURRENT_ROOT_END_MIB}} MiB) 已不小于目标 (${{TARGET_END_MIB}} MiB)，跳过缩小操作保护文件系统"
    fi
  fi
fi

blockdev --rereadpt "$TARGET_DISK" 2>/dev/null || true
partprobe "$TARGET_DISK" 2>/dev/null || true
partx -u "$TARGET_DISK" 2>/dev/null || true
mdev -s 2>/dev/null || true
udevadm settle 2>/dev/null || true

# 推导 CIDATA 与 ROOT 分区块设备路径并轮询等待
case "$TARGET_DISK" in
  *[0-9])
    CIDATA_PART="${{TARGET_DISK}}p${{CIDATA_PNUM}}"
    [ -n "$ROOT_PNUM" ] && ROOT_PART="${{TARGET_DISK}}p${{ROOT_PNUM}}"
    ;;
  *)
    CIDATA_PART="${{TARGET_DISK}}${{CIDATA_PNUM}}"
    [ -n "$ROOT_PNUM" ] && ROOT_PART="${{TARGET_DISK}}${{ROOT_PNUM}}"
    ;;
esac
for _w in 1 2 3 4 5 6 7 8 9 10; do
  [ -b "$CIDATA_PART" ] && break
  mdev -s 2>/dev/null || true
  sleep 1
done
[ -b "$CIDATA_PART" ] || {{ echo "ERROR: 等待 10 秒后未检测到 CIDATA 分区 $CIDATA_PART" >&2; exit 1; }}

# 在线扩展根文件系统（若工具缺失，cloud-init 首启 resize_rootfs 亦会自动补齐）
if [ -n "${{ROOT_PART:-}}" ] && [ -b "$ROOT_PART" ]; then
  RFS=$(blkid "$ROOT_PART" 2>/dev/null | tr ' ' '\n' | awk -F'"' '/^TYPE=/{{print $2; exit}}')
  if [ "$RFS" = "ext4" ] && command -v resize2fs >/dev/null 2>&1; then
    e2fsck -fy "$ROOT_PART" >/dev/null 2>&1 || true
    resize2fs "$ROOT_PART" >/dev/null 2>&1 || true
  elif [ "$RFS" = "xfs" ] && command -v xfs_growfs >/dev/null 2>&1; then
    mkdir -p /mnt/linit_xfs_grow
    if mount -t xfs "$ROOT_PART" /mnt/linit_xfs_grow 2>/dev/null; then
      xfs_growfs /mnt/linit_xfs_grow >/dev/null 2>&1 || true
      umount /mnt/linit_xfs_grow || true
    fi
    rmdir /mnt/linit_xfs_grow 2>/dev/null || true
  fi
fi

echo "[CLOUD-IMG] 4/4 正在格式化 CIDATA (vfat) 并写入 cloud-init NoCloud 种子 (meta-data / user-data / network-config)..."
modprobe vfat nls_cp437 nls_iso8859-1 nls_utf8 2>/dev/null || true
mkfs.vfat -n CIDATA "$CIDATA_PART"
mkdir -p /mnt/linit_cidata
mount -t vfat "$CIDATA_PART" /mnt/linit_cidata
printf '%s' '{meta_b64}' | base64 -d > /mnt/linit_cidata/meta-data
printf '%s' '{user_b64}' | base64 -d > /mnt/linit_cidata/user-data
printf '%s' '{net_b64}' | base64 -d > /mnt/linit_cidata/network-config
sync
umount /mnt/linit_cidata
rmdir /mnt/linit_cidata 2>/dev/null || true
sync
blockdev --flushbufs "$TARGET_DISK" 2>/dev/null || true
{reboot_line}
"#,
        td_q = sh_quote(&target_disk),
        root_pct = root_pct,
        sys_guard = sys_guard,
        transport_helper = transport_helper,
        flash_block = flash_block,
        refresh_after_flash = refresh_after_flash,
        meta_b64 = meta_b64,
        user_b64 = user_b64,
        net_b64 = net_b64,
        reboot_line = reboot_line,
    ))
}

// ==================== Engine A: Ubuntu/Debian/Alpine SquashFS Direct (Hardened) ====================

/// 生成引擎 A (`squashfs_direct` / `alpine_sys`) 安装脚本：
/// - 严禁路由 RHEL/Rocky/Alma/CentOS/Fedora/openEuler `LiveOS/squashfs.img`；
/// - 绝不用 Live `/casper/initrd` 覆盖目标 `/boot/initrd.img-*`，强制 chroot 内重建 initramfs；
/// - 清理 Live 残留包并禁用 `cloud-init` 网络覆盖；SELinux 自动创建 `/.autorelabel`；ARM64 正确写入 `BOOTAA64.EFI`。
pub fn build_squashfs_install_script(
    probe: &HostProbeInfo,
    inspected: &IsoInspectResult,
    req: &BareMetalInstallReq,
    iso_mountpoint: &str,
    init_bundle_sh: &str,
) -> Result<String, String> {
    build_squashfs_install_script_with_transport(
        probe,
        inspected,
        req,
        &DualModeTransportUrls {
            direct_http_base: None,
            reverse_http_base: None,
            iso_mountpoint: iso_mountpoint.to_string(),
            prefer_token_http: req.prefer_token_http,
        },
        init_bundle_sh,
    )
}

pub fn build_squashfs_install_script_with_transport(
    probe: &HostProbeInfo,
    inspected: &IsoInspectResult,
    req: &BareMetalInstallReq,
    transport: &DualModeTransportUrls,
    init_bundle_sh: &str,
) -> Result<String, String> {
    if is_rhel_family_squashfs_forbidden(inspected) {
        return Err(
            "安全拦截：RHEL/Rocky/Alma/CentOS/Fedora/openEuler 的 LiveOS/squashfs.img 属于安装器根环境而非目标系统，严禁通过 squashfs_direct 直接释放！请使用 Kickstart + HTTP 仓库模式或官方 Cloud Image 极速装机。"
                .to_string(),
        );
    }

    let target_disk = validate_install_target_disk(probe, &req.target_disk)?;
    let root_fs = if req.root_fstype == "xfs" {
        "xfs"
    } else {
        "ext4"
    };
    let root_pct = req.root_size_percent.clamp(50, 100);
    let swap_mb = req.swap_size_mb;
    let data_fs = match req.data_fstype.as_str() {
        "xfs" | "btrfs" => req.data_fstype.as_str(),
        _ => "ext4",
    };
    let data_mp = if root_pct < 100 {
        disks::validate_safe_mountpoint(&req.data_mountpoint)?
    } else {
        String::new()
    };

    let mut next_p = 1usize;
    let _p_bios = disks::derive_partition_path(&target_disk, next_p);
    next_p += 1;
    let p_efi = disks::derive_partition_path(&target_disk, next_p);
    next_p += 1;
    let p_swap = if swap_mb > 0 {
        let p = disks::derive_partition_path(&target_disk, next_p);
        next_p += 1;
        Some(p)
    } else {
        None
    };
    let p_root = disks::derive_partition_path(&target_disk, next_p);
    next_p += 1;
    let p_data = if root_pct < 100 {
        Some(disks::derive_partition_path(&target_disk, next_p))
    } else {
        None
    };

    let mut expected_parts = vec![p_efi.clone(), p_root.clone()];
    if let Some(ref ps) = p_swap {
        expected_parts.push(ps.clone());
    }
    if let Some(ref pd) = p_data {
        expected_parts.push(pd.clone());
    }

    let mut parted_cmds = vec![
        format!("parted -s {} mklabel gpt", sh_quote(&target_disk)),
        format!(
            "parted -s {} mkpart bios_grub 1MiB 2MiB && parted -s {} set 1 bios_grub on",
            sh_quote(&target_disk),
            sh_quote(&target_disk)
        ),
        format!(
            "parted -s {} mkpart EFI fat32 2MiB 514MiB && parted -s {} set 2 esp on",
            sh_quote(&target_disk),
            sh_quote(&target_disk)
        ),
    ];

    let mut start_mib = 514u64;
    if swap_mb > 0 {
        let end_mib = start_mib + swap_mb as u64;
        parted_cmds.push(format!(
            "parted -s {} mkpart SWAP linux-swap {}MiB {}MiB",
            sh_quote(&target_disk),
            start_mib,
            end_mib
        ));
        start_mib = end_mib;
    }

    if root_pct < 100 {
        parted_cmds.push(format!(
            "parted -s {} mkpart ROOT {} {}MiB {}%",
            sh_quote(&target_disk),
            root_fs,
            start_mib,
            root_pct
        ));
        parted_cmds.push(format!(
            "parted -s {} mkpart DATA {} {}% 100%",
            sh_quote(&target_disk),
            data_fs,
            root_pct
        ));
    } else {
        parted_cmds.push(format!(
            "parted -s {} mkpart ROOT {} {}MiB 100%",
            sh_quote(&target_disk),
            root_fs,
            start_mib
        ));
    }

    let mkfs_root = if root_fs == "xfs" {
        format!("mkfs.xfs -f -L ROOT {}", sh_quote(&p_root))
    } else {
        format!("mkfs.ext4 -F -L ROOT {}", sh_quote(&p_root))
    };

    let swap_fmt_block = p_swap
        .as_ref()
        .map(|ps| format!("mkswap -L SWAP {}", sh_quote(ps)))
        .unwrap_or_default();

    let data_fmt_block = p_data
        .as_ref()
        .map(|pd| {
            let mk = if data_fs == "xfs" {
                format!("mkfs.xfs -f -L DATA {}", sh_quote(pd))
            } else if data_fs == "btrfs" {
                format!("mkfs.btrfs -f -L DATA {}", sh_quote(pd))
            } else {
                format!("mkfs.ext4 -F -L DATA {}", sh_quote(pd))
            };
            format!("{}\nmkdir -p /mnt/os_target{}", mk, data_mp)
        })
        .unwrap_or_default();

    let swap_fstab_block = p_swap
        .as_ref()
        .map(|ps| {
            format!(
                "SWAP_UUID=$(blkid {ps} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^UUID=/{{print $2; exit}}')\n\
[ -n \"$SWAP_UUID\" ] && echo \"UUID=${{SWAP_UUID}} none swap sw 0 0\" >> /mnt/os_target/etc/fstab",
                ps = sh_quote(ps)
            )
        })
        .unwrap_or_default();

    let data_fstab_block = p_data
        .as_ref()
        .map(|pd| {
            format!(
                "DATA_UUID=$(blkid {pd} 2>/dev/null | tr ' ' '\\n' | awk -F'\"' '/^UUID=/{{print $2; exit}}')\n\
[ -n \"$DATA_UUID\" ] && echo \"UUID=${{DATA_UUID}} {dmp} {dfs} defaults,nofail 0 2\" >> /mnt/os_target/etc/fstab",
                pd = sh_quote(pd),
                dmp = data_mp,
                dfs = data_fs
            )
        })
        .unwrap_or_default();

    let squash_rel_list = inspected
        .squashfs_paths
        .iter()
        .map(|s| sh_quote(s.trim_start_matches('/')))
        .collect::<Vec<_>>()
        .join(" ");

    let mut sfdisk_lines = vec![
        "label: gpt".to_string(),
        "start=2048, size=2048, type=21686148-6449-6E6F-744E-656564454649, name=\"bios_grub\""
            .to_string(),
        "size=512M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=\"EFI\"".to_string(),
    ];
    if swap_mb > 0 {
        sfdisk_lines.push(format!(
            "size={}M, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, name=\"SWAP\"",
            swap_mb
        ));
    }
    if root_pct < 100 {
        sfdisk_lines.push(format!(
            "size={root_mib}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"ROOT\"",
            root_mib = (root_pct as u64) * 1024
        ));
        sfdisk_lines.push("type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"DATA\"".to_string());
    } else {
        sfdisk_lines.push("type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"ROOT\"".to_string());
    }
    let sfdisk_script = if root_pct < 100 {
        format!(
            "TOTAL_MIB=$(( $(blockdev --getsize64 {td_q}) / 1048576 ))\n\
ROOT_MIB=$(( TOTAL_MIB * {pct} / 100 - {fixed_mib} ))\n\
[ \"$ROOT_MIB\" -lt 4096 ] && ROOT_MIB=4096\n\
sfdisk --wipe always {td_q} << SFEOF\n\
label: gpt\n\
start=2048, size=2048, type=21686148-6449-6E6F-744E-656564454649, name=\"bios_grub\"\n\
size=512M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=\"EFI\"\n\
{swap_sf}\
size=${{ROOT_MIB}}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"ROOT\"\n\
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"DATA\"\n\
SFEOF",
            td_q = sh_quote(&target_disk),
            pct = root_pct,
            fixed_mib = start_mib,
            swap_sf = if swap_mb > 0 {
                format!(
                    "size={}M, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, name=\"SWAP\"\n",
                    swap_mb
                )
            } else {
                String::new()
            }
        )
    } else {
        format!(
            "sfdisk --wipe always {} << 'SFEOF'\n{}\nSFEOF",
            sh_quote(&target_disk),
            sfdisk_lines.join("\n")
        )
    };
    let partition_block = format!(
        "if command -v parted >/dev/null 2>&1; then\n{}\nelif command -v sfdisk >/dev/null 2>&1; then\n{}\nelse\n  echo 'ERROR: 缺少 parted/sfdisk 分区工具' >&2\n  exit 1\nfi",
        parted_cmds.join("\n"),
        sfdisk_script
    );

    let is_arm64 = inspected.arch.eq_ignore_ascii_case("aarch64")
        || inspected.arch.eq_ignore_ascii_case("arm64")
        || probe.arch.eq_ignore_ascii_case("aarch64")
        || probe.arch.eq_ignore_ascii_case("arm64");
    let efi_boot_bin = if is_arm64 {
        r"\EFI\BOOT\BOOTAA64.EFI"
    } else {
        r"\EFI\BOOT\BOOTX64.EFI"
    };

    let init_b64 = B64.encode(init_bundle_sh.as_bytes());
    let reboot_line = if req.auto_reboot && req.use_kexec {
        "if command -v kexec >/dev/null 2>&1 && [ -f /tmp/kexec-next/vmlinuz ]; then\n\
  echo '[INSTALL] 正在使用 kexec 极速热切新安装内核（跳过 BIOS POST）...'\n\
  K_ARGS=\"\"\n\
  [ -f /tmp/kexec-next/initrd ] && K_ARGS=\"--initrd=/tmp/kexec-next/initrd\"\n\
  if kexec -l /tmp/kexec-next/vmlinuz $K_ARGS --command-line=\"root=UUID=${ROOT_UUID} rw quiet\"; then\n\
    nohup sh -c 'sleep 2 && kexec -e' >/dev/null 2>&1 &\n\
  else\n\
    nohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &\n\
  fi\n\
else\n\
  echo '[INSTALL] 裸机装机与全量初始化完成，将在 3 秒后自动重启进入新系统...'\n\
  nohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &\n\
fi"
    } else if req.auto_reboot {
        "echo '[INSTALL] 裸机装机与全量初始化完成，将在 3 秒后自动重启进入新系统...'\n\
nohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[INSTALL] 裸机装机与全量初始化完成！请手动弹出引导盘并重启主机。'"
    };

    let kexec_stage_block = if req.use_kexec && req.auto_reboot {
        "rm -rf /tmp/kexec-next && mkdir -p /tmp/kexec-next\n\
VML_NEXT=$(ls /mnt/os_target/boot/vmlinuz* 2>/dev/null | linit_sort_ver | tail -n1 || true)\n\
IRD_NEXT=$(ls /mnt/os_target/boot/initrd* /mnt/os_target/boot/initramfs* 2>/dev/null | linit_sort_ver | tail -n1 || true)\n\
[ -n \"$VML_NEXT\" ] && cp -f \"$VML_NEXT\" /tmp/kexec-next/vmlinuz 2>/dev/null || true\n\
[ -n \"$IRD_NEXT\" ] && cp -f \"$IRD_NEXT\" /tmp/kexec-next/initrd 2>/dev/null || true"
    } else {
        ""
    };

    let sys_guard = disks::build_runtime_sys_guard_shell(&target_disk);
    let transport_helper = build_dual_mode_fetch_helper(transport);
    let refresh_wait = disks::build_partition_refresh_and_wait_shell(&target_disk, &expected_parts);

    let script = format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}

linit_sort_ver() {{
  if printf '1\n2\n' | sort -V >/dev/null 2>&1; then
    sort -V
  else
    sort
  fi
}}

{sys_guard}
{transport_helper}

echo "[INSTALL] 1/6 正在分区与格式化目标磁盘 $TARGET_DISK ..."
umount -R /mnt/os_target 2>/dev/null || true
for part_mnt in $(awk -v d="$TARGET_DISK" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} $1 ~ re {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do
  umount "$part_mnt" 2>/dev/null || umount -l "$part_mnt" 2>/dev/null || true
done
for part_sw in $(awk -v d="$TARGET_DISK" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} NR>1 && $1 ~ re {{print $1}}' /proc/swaps 2>/dev/null); do
  swapoff "$part_sw" 2>/dev/null || true
done
command -v wipefs >/dev/null 2>&1 && wipefs -a "$TARGET_DISK" >/dev/null 2>&1 || true
{parted_block}
{refresh_wait}

mkfs.vfat -F 32 -n EFI {p_efi_q}
{swap_fmt}
{mkfs_root}

for m in ext4 vfat xfs btrfs nls_cp437 nls_iso8859-1 nls_utf8 squashfs efivarfs; do
  modprobe "$m" 2>/dev/null || true
done
mkdir -p /mnt/os_target
mount -t {root_fs} {p_root_q} /mnt/os_target
mkdir -p /mnt/os_target/boot/efi
mount -t vfat {p_efi_q} /mnt/os_target/boot/efi
{data_fmt}

echo "[INSTALL] 2/6 正在释放系统镜像层至目标根分区..."
if [ "{engine}" = "alpine_sys" ]; then
  if command -v setup-disk >/dev/null 2>&1; then
    echo "[INSTALL] 检测到 Alpine setup-disk，执行快速 sys 模式安装..."
    mkdir -p /mnt/os_target/etc
    cp -a /etc/apk /mnt/os_target/etc/ 2>/dev/null || true
  fi
  apk --root /mnt/os_target --initdb --no-network add alpine-base linux-lts openssh 2>/dev/null || true
else
  SFS_LOCAL_LIST=""
  SFS_COUNT=0
  if [ -n "$ACTIVE_HTTP_BASE" ]; then
    mkdir -p /mnt/os_target/.linit_sfs_tmp
    IDX=0
    for REL in {squash_rels}; do
      DST="/mnt/os_target/.linit_sfs_tmp/layer_${{IDX}}.squashfs"
      echo "[INSTALL] 正在通过双模 HTTP Range 拉取镜像层 /$REL ..."
      linit_fetch_iso_file "$REL" "$DST"
      SFS_LOCAL_LIST="${{SFS_LOCAL_LIST}} ${{DST}}"
      SFS_COUNT=$((SFS_COUNT + 1))
      IDX=$((IDX + 1))
    done
  else
    for REL in {squash_rels}; do
      SRC="${{ISO_MNT}}/${{REL}}"
      if [ ! -f "$SRC" ]; then
        echo "ERROR: 镜像层文件不存在: $SRC" >&2
        exit 1
      fi
      SFS_LOCAL_LIST="${{SFS_LOCAL_LIST}} ${{SRC}}"
      SFS_COUNT=$((SFS_COUNT + 1))
    done
  fi

  for m in loop overlay squashfs; do
    modprobe "$m" 2>/dev/null || true
  done
  if [ "$SFS_COUNT" -ge 2 ] && grep -qE '[[:space:]]overlay$' /proc/filesystems 2>/dev/null; then
    echo "[INSTALL] 检测到 $SFS_COUNT 个分层 SquashFS，使用内核 OverlayFS 无损合并..."
    LOWERDIRS=""
    IDX=0
    for SFS in $SFS_LOCAL_LIST; do
      MP="/mnt/sfs_layer_$IDX"
      mkdir -p "$MP"
      mount -t squashfs -o ro,loop "$SFS" "$MP"
      if [ -z "$LOWERDIRS" ]; then
        LOWERDIRS="$MP"
      else
        LOWERDIRS="${{MP}}:${{LOWERDIRS}}"
      fi
      IDX=$((IDX + 1))
    done
    mkdir -p /mnt/sfs_merged
    mount -t overlay overlay -o "ro,lowerdir=${{LOWERDIRS}}" /mnt/sfs_merged
    cp -a /mnt/sfs_merged/. /mnt/os_target/
    umount /mnt/sfs_merged
    rmdir /mnt/sfs_merged 2>/dev/null || true
    IDX=$((IDX - 1))
    while [ "$IDX" -ge 0 ]; do
      umount "/mnt/sfs_layer_$IDX" 2>/dev/null || true
      rmdir "/mnt/sfs_layer_$IDX" 2>/dev/null || true
      IDX=$((IDX - 1))
    done
  else
    for SFS in $SFS_LOCAL_LIST; do
      echo "[INSTALL] 正在解压 $SFS ..."
      if command -v unsquashfs >/dev/null 2>&1; then
        unsquashfs -f -d /mnt/os_target "$SFS" >/dev/null
      else
        mkdir -p /mnt/sfs_tmp
        mount -o ro,loop "$SFS" /mnt/sfs_tmp
        cp -a /mnt/sfs_tmp/. /mnt/os_target/
        umount /mnt/sfs_tmp
        rmdir /mnt/sfs_tmp 2>/dev/null || true
      fi
    done
  fi
  rm -rf /mnt/os_target/.linit_sfs_tmp

  # 仅在目标 /boot 完全缺失 vmlinuz 时按真实内核版本补齐 vmlinuz（绝不用 Live /casper/initrd 覆盖目标 initramfs！）
  KVER_HOST=$(ls /mnt/os_target/lib/modules 2>/dev/null | linit_sort_ver | tail -n1 || true)
  if [ -n {kern_q} ] && ! ls /mnt/os_target/boot/vmlinuz-* >/dev/null 2>&1; then
    mkdir -p /mnt/os_target/boot
    VML_DST="/mnt/os_target/boot/vmlinuz-${{KVER_HOST:-installed}}"
    linit_fetch_iso_file {kern_q} "$VML_DST"
  fi
fi

# 清理 Live 残留网络/安装器配置并禁用 cloud-init 覆盖用户网络配置
rm -f /mnt/os_target/etc/netplan/00-installer-config.yaml /mnt/os_target/etc/cloud/cloud.cfg.d/99-installer.cfg 2>/dev/null || true
mkdir -p /mnt/os_target/etc/cloud/cloud.cfg.d
printf 'network: {{config: disabled}}\n' > /mnt/os_target/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg

# 若目标系统启用 SELinux，强制写入 /.autorelabel 避免首启标签错乱拒绝登录
if [ -f /mnt/os_target/etc/selinux/config ]; then
  touch /mnt/os_target/.autorelabel
fi

echo "[INSTALL] 3/6 正在生成目标系统 /etc/fstab (UUID 持久化)..."
ROOT_UUID=$(blkid {p_root_q} 2>/dev/null | tr ' ' '\n' | awk -F'"' '/^UUID=/{{print $2; exit}}')
EFI_UUID=$(blkid {p_efi_q} 2>/dev/null | tr ' ' '\n' | awk -F'"' '/^UUID=/{{print $2; exit}}')
cat > /mnt/os_target/etc/fstab << EOF
UUID=${{ROOT_UUID}} / {root_fs} defaults 0 1
UUID=${{EFI_UUID}} /boot/efi vfat umask=0077 0 1
EOF
{swap_fstab}
{data_fstab}

echo "[INSTALL] 4/6 正在挂载伪文件系统并在 chroot 内重建 initramfs、清理 Live 残留包并安装 BIOS + UEFI GRUB 引导..."
mkdir -p /dev/disk/by-uuid
for bdev in /dev/sd* /dev/vd* /dev/nvme* /dev/mmcblk* /dev/xvd*; do
  [ -b "$bdev" ] || continue
  BU=$(blkid "$bdev" 2>/dev/null | tr ' ' '\n' | awk -F'"' '/^UUID=/{{print $2; exit}}')
  [ -n "$BU" ] && ln -sf "../../$(basename "$bdev")" "/dev/disk/by-uuid/$BU"
done
for d in dev proc sys run; do
  mkdir -p "/mnt/os_target/$d"
  mount --rbind "/$d" "/mnt/os_target/$d" 2>/dev/null || mount -o bind "/$d" "/mnt/os_target/$d"
done
mkdir -p /mnt/os_target/mnt/cdrom_repo
HTTP_APT_URL=""
HTTP_APT_CODE=""
HTTP_APT_COMPS=""
if [ -d "$ISO_MNT/pool" ]; then
  mount -o bind "$ISO_MNT" /mnt/os_target/mnt/cdrom_repo 2>/dev/null || true
elif [ -n "$ACTIVE_HTTP_BASE" ]; then
  HTTP_APT_CODE=$(linit_list_iso_files "dists/" 2>/dev/null | awk -F/ 'NF>=2 && $2!="" && $2!="stable" && $2!="unstable" {{print $2; exit}}' || true)
  if [ -n "$HTTP_APT_CODE" ]; then
    HTTP_APT_URL="${{ACTIVE_HTTP_BASE}}/iso"
    for _c in main restricted universe multiverse non-free-firmware; do
      if linit_list_iso_files "dists/${{HTTP_APT_CODE}}/${{_c}}/" 2>/dev/null | grep -q .; then
        HTTP_APT_COMPS="${{HTTP_APT_COMPS}}${{HTTP_APT_COMPS:+ }}${{_c}}"
      fi
    done
    [ -z "$HTTP_APT_COMPS" ] && HTTP_APT_COMPS="main"
  fi
fi
[ -f /etc/resolv.conf ] && cp -L /etc/resolv.conf /mnt/os_target/etc/resolv.conf 2>/dev/null || true

chroot /mnt/os_target /bin/sh -c '
  TD="$1"
  HTTP_REPO_URL="$2"
  HTTP_REPO_CODE="$3"
  HTTP_REPO_COMPS="$4"
  # 清理 Live ISO 残留包，避免重启后进入 live-boot/casper 钩子
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y casper lupin-casper live-boot live-config ubiquity subiquity calamares 2>/dev/null || true
  fi
  # Offline install openssh-server & grub-efi/pc binaries from mounted ISO pool OR dual-mode HTTP tunnel repo
  if command -v apt-get >/dev/null 2>&1; then
    APT_LINE=""
    if [ -d /mnt/cdrom_repo/dists ] && [ -d /mnt/cdrom_repo/pool ]; then
      CODENAME=$(find /mnt/cdrom_repo/dists -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1 | xargs -r basename || true)
      if [ -n "$CODENAME" ]; then
        COMPS=""
        for c in main restricted universe multiverse non-free-firmware; do
          [ -d "/mnt/cdrom_repo/dists/${{CODENAME}}/${{c}}" ] && COMPS="${{COMPS}}${{COMPS:+ }}${{c}}"
        done
        [ -z "$COMPS" ] && COMPS="main"
        APT_LINE="deb [trusted=yes] file:/mnt/cdrom_repo ${{CODENAME}} ${{COMPS}}"
      fi
    elif [ -n "$HTTP_REPO_URL" ] && [ -n "$HTTP_REPO_CODE" ]; then
      APT_LINE="deb [trusted=yes] ${{HTTP_REPO_URL}} ${{HTTP_REPO_CODE}} ${{HTTP_REPO_COMPS:-main}}"
    fi
    if [ -n "$APT_LINE" ]; then
      printf "%s\n" "$APT_LINE" > /etc/apt/sources.list.d/00-linux-init-cdrom.list
      ARCH_U=$(uname -m)
      GRUB_EFI_PKG="grub-efi-amd64-bin"
      [ "$ARCH_U" = "aarch64" ] && GRUB_EFI_PKG="grub-efi-arm64-bin"
      NEED_PKGS=""
      command -v sshd >/dev/null 2>&1 || NEED_PKGS="${{NEED_PKGS}} openssh-server"
      [ ! -d /usr/lib/grub/x86_64-efi ] && [ ! -d /usr/lib/grub/arm64-efi ] && NEED_PKGS="${{NEED_PKGS}} ${{GRUB_EFI_PKG}}"
      [ "$ARCH_U" = "x86_64" ] && [ ! -d /usr/lib/grub/i386-pc ] && NEED_PKGS="${{NEED_PKGS}} grub-pc-bin"
      if [ -n "$NEED_PKGS" ]; then
        DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/00-linux-init-cdrom.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update 2>/dev/null || true
        DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/00-linux-init-cdrom.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 install -y --no-install-recommends $NEED_PKGS 2>/dev/null || true
      fi
      rm -f /etc/apt/sources.list.d/00-linux-init-cdrom.list
    fi
  fi
  # 强制在目标系统 chroot 内重新生成真实 initramfs（彻底根除残留 Live casper initrd！）
  if command -v update-initramfs >/dev/null 2>&1; then
    update-initramfs -c -k all || update-initramfs -u -k all || true
  elif command -v dracut >/dev/null 2>&1; then
    dracut --no-hostonly --regenerate-all --force || true
  fi
  ARCH_U=$(uname -m)
  if command -v grub-install >/dev/null 2>&1; then
    if [ "$ARCH_U" = "aarch64" ]; then
      grub-install --target=arm64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    else
      grub-install --target=i386-pc --recheck "$TD" 2>/dev/null || true
      grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    fi
    command -v update-grub >/dev/null 2>&1 && update-grub || grub-mkconfig -o /boot/grub/grub.cfg 2>/dev/null || true
  elif command -v grub2-install >/dev/null 2>&1; then
    if [ "$ARCH_U" = "aarch64" ]; then
      grub2-install --target=arm64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    else
      grub2-install --target=i386-pc --recheck "$TD" 2>/dev/null || true
      grub2-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    fi
    grub2-mkconfig -o /boot/grub2/grub.cfg 2>/dev/null || true
  fi
' _ "$TARGET_DISK" "$HTTP_APT_URL" "$HTTP_APT_CODE" "$HTTP_APT_COMPS" || true

# Live-host GRUB fallback (handles minimal SquashFS layers without pre-installed grub-pc / grub-efi)
if [ ! -s /mnt/os_target/boot/grub/grub.cfg ] && [ ! -s /mnt/os_target/boot/grub2/grub.cfg ]; then
  if command -v grub-install >/dev/null 2>&1; then
    echo "[INSTALL] 目标 chroot 未生成 grub.cfg，使用 Live 宿主 GRUB 补全引导..."
    mkdir -p /mnt/os_target/boot/grub
    if [ "$(uname -m)" = "aarch64" ]; then
      grub-install --boot-directory=/mnt/os_target/boot --efi-directory=/mnt/os_target/boot/efi --target=arm64-efi --removable --no-nvram 2>/dev/null || true
    else
      grub-install --boot-directory=/mnt/os_target/boot --target=i386-pc --recheck "$TARGET_DISK" 2>/dev/null || true
      grub-install --boot-directory=/mnt/os_target/boot --efi-directory=/mnt/os_target/boot/efi --target=x86_64-efi --removable --no-nvram 2>/dev/null || true
    fi
    VML=$(ls /mnt/os_target/boot/vmlinuz* 2>/dev/null | linit_sort_ver | tail -n1 || true)
    IRD=$(ls /mnt/os_target/boot/initrd* /mnt/os_target/boot/initramfs* 2>/dev/null | linit_sort_ver | tail -n1 || true)
    if [ -n "$VML" ]; then
      VML_REL="/boot/$(basename "$VML")"
      IRD_LINE=""
      [ -n "$IRD" ] && IRD_LINE="  initrd /boot/$(basename "$IRD")"
      cat > /mnt/os_target/boot/grub/grub.cfg << GRUBEOF
set timeout=3
set default=0
menuentry "Installed Linux (LinuxInitTool)" {{
  linux ${{VML_REL}} root=UUID=${{ROOT_UUID}} rw
${{IRD_LINE}}
}}
GRUBEOF
    fi
  fi
fi

echo "[INSTALL] 5/6 正在 chroot 内执行全部预选初始化配置（用户/SSH免密/真实版本换源/主机名/VLAN/静态IP）..."
printf '%s' '{init_b64}' | base64 -d > /mnt/os_target/tmp/linux-init-chroot.sh
chmod 700 /mnt/os_target/tmp/linux-init-chroot.sh
chroot /mnt/os_target /bin/sh /tmp/linux-init-chroot.sh || true
rm -f /mnt/os_target/tmp/linux-init-chroot.sh

echo "[INSTALL] 6/6 正在注册 UEFI 引导项、同步落盘并安全卸载目标磁盘..."
[ -d /sys/firmware/efi/efivars ] && ! grep -q ' /sys/firmware/efi/efivars ' /proc/mounts 2>/dev/null && mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
if [ -d /sys/firmware/efi ] && command -v efibootmgr >/dev/null 2>&1; then
  efibootmgr -c -d "$TARGET_DISK" -p 2 -L "LinuxInit OS" -l '{efi_boot_bin}' >/dev/null 2>&1 || true
  BOOT_NUM=$(efibootmgr | awk '/LinuxInit OS/ {{gsub(/Boot|\*/,"",$1); print $1; exit}}')
  [ -n "$BOOT_NUM" ] && efibootmgr -n "$BOOT_NUM" >/dev/null 2>&1 || true
fi
{kexec_stage}
sync
umount /mnt/os_target/mnt/cdrom_repo 2>/dev/null || umount -l /mnt/os_target/mnt/cdrom_repo 2>/dev/null || true
for d in run sys proc dev; do
  umount "/mnt/os_target/$d" 2>/dev/null || umount -l "/mnt/os_target/$d" 2>/dev/null || true
done
umount /mnt/os_target/boot/efi 2>/dev/null || umount -l /mnt/os_target/boot/efi 2>/dev/null || true
sync
umount /mnt/os_target 2>/dev/null || umount -l /mnt/os_target 2>/dev/null || true
sync
blockdev --flushbufs "$TARGET_DISK" 2>/dev/null || true
{reboot_line}
"#,
        td_q = sh_quote(&target_disk),
        sys_guard = sys_guard,
        transport_helper = transport_helper,
        parted_block = partition_block,
        refresh_wait = refresh_wait,
        p_efi_q = sh_quote(&p_efi),
        swap_fmt = swap_fmt_block,
        mkfs_root = mkfs_root,
        p_root_q = sh_quote(&p_root),
        data_fmt = data_fmt_block,
        engine = inspected.installer_engine,
        squash_rels = squash_rel_list,
        kern_q = sh_quote(inspected.kernel_path.trim_start_matches('/')),
        root_fs = root_fs,
        swap_fstab = swap_fstab_block,
        data_fstab = data_fstab_block,
        init_b64 = init_b64,
        efi_boot_bin = efi_boot_bin,
        kexec_stage = kexec_stage_block,
        reboot_line = reboot_line,
    );

    Ok(script)
}

// ==================== Engine B: Kickstart (UEFI/BIOS + HTTP Repo + Safe rootpw) & Preseed ====================

/// 生成完整版 RHEL/Rocky/Alma/CentOS/Fedora/openEuler Kickstart 配置：
/// - 使用 `reqpart --add-boot` 同时兼容 UEFI 与 Legacy BIOS；
/// - 彻底移除锁死 `rootpw --lock`，改用 SHA-512 crypt `rootpw --iscrypted`；
/// - 支持 Token HTTP 仓库源 (`url --url=...`)。
pub fn build_kickstart_cfg_full(
    target_disk: &str,
    root_fs: &str,
    swap_mb: u32,
    init_bundle_sh: &str,
    root_password_opt: Option<&str>,
    is_uefi: Option<bool>,
    repo_url: Option<&str>,
) -> String {
    let disk_name = target_disk.trim_start_matches("/dev/");
    let swap_line = if swap_mb > 0 {
        format!("part swap --size={} --ondisk={}", swap_mb, disk_name)
    } else {
        String::new()
    };
    let boot_part_lines = match is_uefi {
        Some(true) => format!(
            "part /boot/efi --fstype=\"efi\" --size=512 --ondisk={disk}\npart /boot --fstype=\"xfs\" --size=1024 --ondisk={disk}",
            disk = disk_name
        ),
        Some(false) => format!(
            "part biosboot --fstype=\"biosboot\" --size=2 --ondisk={disk}\npart /boot --fstype=\"xfs\" --size=1024 --ondisk={disk}",
            disk = disk_name
        ),
        None => "reqpart --add-boot".to_string(),
    };
    let url_line = repo_url
        .map(|u| u.trim())
        .filter(|u| !u.is_empty())
        .map(|u| format!("url --url=\"{}\"\n", u))
        .unwrap_or_default();
    let root_pw_plain = root_password_opt
        .filter(|s| !s.is_empty())
        .unwrap_or("LinuxInit@2026!");
    let root_pw_hash = sha512_crypt_hash(root_pw_plain);
    let b64 = B64.encode(init_bundle_sh.as_bytes());
    format!(
        r#"# Generated by LinuxInitTool Bare-Metal Installer
text
reboot
{url_line}lang en_US.UTF-8
keyboard us
timezone Asia/Shanghai --utc
network --bootproto=dhcp --activate
ignoredisk --only-use={disk}
zerombr
clearpart --all --initlabel --drives={disk}
{boot_parts}
part / --fstype="{fs}" --size=10240 --grow --ondisk={disk}
{swap}
rootpw --iscrypted {pw_hash}

%packages
@core
openssh-server
%end

%post --log=/root/linux-init-post.log
printf '%s' '{b64}' | base64 -d > /tmp/linux-init-post.sh
chmod 700 /tmp/linux-init-post.sh
/bin/sh /tmp/linux-init-post.sh || true
rm -f /tmp/linux-init-post.sh
%end
"#,
        url_line = url_line,
        disk = disk_name,
        boot_parts = boot_part_lines,
        fs = root_fs,
        swap = swap_line,
        pw_hash = root_pw_hash,
        b64 = b64
    )
}

/// 向后兼容入口：生成引擎 B (`kickstart_kexec`) 无人值守配置文件
pub fn build_kickstart_cfg(
    target_disk: &str,
    root_fs: &str,
    swap_mb: u32,
    init_bundle_sh: &str,
) -> String {
    build_kickstart_cfg_full(target_disk, root_fs, swap_mb, init_bundle_sh, None, None, None)
}

/// 生成完整版引擎 B (`preseed_kexec`) Debian 无人值守配置文件（含 SHA-512 root 密码哈希，防交互挂起）
pub fn build_preseed_cfg_with_password(
    target_disk: &str,
    init_bundle_sh: &str,
    root_password_opt: Option<&str>,
) -> String {
    let root_pw_plain = root_password_opt
        .filter(|s| !s.is_empty())
        .unwrap_or("LinuxInit@2026!");
    let root_pw_hash = sha512_crypt_hash(root_pw_plain);
    let b64 = B64.encode(init_bundle_sh.as_bytes());
    format!(
        r#"# Generated by LinuxInitTool Bare-Metal Installer
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto
d-i clock-setup/utc boolean true
d-i time/zone string Asia/Shanghai
d-i passwd/root-login boolean true
d-i passwd/root-password-crypted password {pw_hash}
d-i passwd/make-user boolean false
d-i partman-auto/disk string {disk}
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
tasksel tasksel/first multiselect standard, ssh-server
d-i preseed/late_command string in-target /bin/sh -c "printf '%s' '{b64}' | base64 -d > /tmp/linux-init-post.sh && chmod 700 /tmp/linux-init-post.sh && /bin/sh /tmp/linux-init-post.sh || true; rm -f /tmp/linux-init-post.sh"
d-i finish-install/reboot_in_progress note
"#,
        pw_hash = root_pw_hash,
        disk = target_disk,
        b64 = b64
    )
}

/// 生成引擎 B (`preseed_kexec`) Debian 无人值守配置文件
pub fn build_preseed_cfg(target_disk: &str, init_bundle_sh: &str) -> String {
    build_preseed_cfg_with_password(target_disk, init_bundle_sh, None)
}

// ==================== Windows Zero-Hole Full-Compatibility Engine ====================

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// 返回 Microsoft Learn 官方公开的 KMS 客户端通用安装密钥（GVLK，精准区分 Server 2025 与 Server 2022）
pub fn microsoft_generic_setup_key_for_edition(edition_name: &str) -> Option<&'static str> {
    let lc = edition_name.to_lowercase();
    if lc.contains("server") {
        if lc.contains("2025") {
            if lc.contains("datacenter") && lc.contains("azure") {
                return Some("XGN3F-F394H-FD2MY-PP6FD-8MCRC");
            } else if lc.contains("datacenter") {
                return Some("D764K-2NDRG-47T6Q-P8T8W-YP6DF");
            } else {
                return Some("TVRH6-WHNXV-R9WG3-9XRFY-MY832");
            }
        } else if lc.contains("2022") {
            if lc.contains("datacenter") && lc.contains("azure") {
                return Some("NTBV8-9K7Q8-V27C6-M2BTV-KHMXV");
            } else if lc.contains("datacenter") {
                return Some("WX4NM-KYWYW-QJJR4-XV3QB-6VM33");
            } else {
                return Some("VDYBN-27WPP-V4HQT-9VMD4-VMK7H");
            }
        } else if lc.contains("2019") {
            if lc.contains("datacenter") {
                return Some("WMDGN-G9PQG-XVVXX-R3X43-63DFG");
            } else {
                return Some("N69G4-B89J2-4G8F4-WWYCC-J464C");
            }
        } else if lc.contains("2016") {
            if lc.contains("datacenter") {
                return Some("CB7KF-BWN84-R7R2Y-793K2-8XDDG");
            } else {
                return Some("WC2BQ-8NRM3-FDDYY-2BFGV-KHKQY");
            }
        } else if lc.contains("datacenter") {
            return Some("WX4NM-KYWYW-QJJR4-XV3QB-6VM33");
        } else {
            return Some("VDYBN-27WPP-V4HQT-9VMD4-VMK7H");
        }
    }

    if lc.contains("ltsc") || lc.contains("enterprises") || lc.contains("2021") || lc.contains("2019") || lc.contains("2024") {
        Some("M7XTQ-FN8P6-TTKYV-9D4CC-J462D")
    } else if lc.contains("ltsb") || lc.contains("2016") {
        Some("DCPHK-NFMTC-H88MJ-PFHPY-QJ4BJ")
    } else if lc.contains("workstation") || lc.contains("工作站") {
        Some("NRG8B-VKK3Q-CXVCJ-9G2XF-6Q84J")
    } else if (lc.contains("pro") && lc.contains("education")) || lc.contains("专业教育") {
        Some("6TP4R-GNPTD-KYYHQ-7B7DP-J447Y")
    } else if lc.contains("education") || lc.contains("教育") {
        Some("NW6C2-QMPVW-D7KKK-3GKT6-VCFB2")
    } else if lc.contains("enterprise") || lc.contains("企业") {
        Some("NPPR9-FWDCX-D2C8J-H872K-2YT43")
    } else if lc.contains("single language") || lc.contains("单语言") {
        Some("7HNRX-D7KGG-3K4RQ-4WPJ4-YTDFH")
    } else if lc.contains("home") || lc.contains("core") || lc.contains("家庭") {
        Some("TX9XD-98N7V-6WMQ6-BX7FG-H8Q99")
    } else if lc.contains("pro") || lc.contains("专业") {
        Some("W269N-WFGWX-YVC9B-4J6C9-T83GX")
    } else {
        None
    }
}

/// 纯 Rust 严格等长原地修补 Windows BCD Registry Hive (`regf`) 中的 RAMDISK WIM 路径（将 `\sources\boot.wim` 17 字符 34B 替换为 `\linit\boot.wim` 15 字符 30B + 4B NUL padding = 精确原长度 34B/含结尾 NUL 共 36B，`delta == 0`）：
/// - 零 `hbin` 追加、零 `vk` 偏移/长度改写、零 `BCDE_DEVICE` 4B 对齐破坏、零孤儿 cell；
/// - 仅原地覆写 UTF-16LE 字节并 NUL 补齐至原槽位长度 + 递增 `regf` seq + 重算 `0x1FC` XOR 校验和。
pub fn patch_bcd_ramdisk_wim_path(bcd_bytes: &[u8], new_wim_path: &str) -> Result<Vec<u8>, String> {
    if bcd_bytes.len() < 4096 || &bcd_bytes[0..4] != b"regf" {
        return Err("无效的 Windows BCD Registry Hive（缺少 regf 魔数）".to_string());
    }
    let clean_path = new_wim_path.trim();
    if !clean_path.starts_with('\\') || clean_path.contains('\0') {
        return Err(format!("无效的 BCD RAMDISK WIM 路径: '{}'", new_wim_path));
    }
    let needle_u16: Vec<u16> = "\\sources\\boot.wim\0".encode_utf16().collect();
    let max_chars = needle_u16.len() - 1; // 17 UTF-16LE code units (34 bytes)
    let replacement_no_nul: Vec<u16> = clean_path.encode_utf16().collect();
    if replacement_no_nul.is_empty() || replacement_no_nul.len() > max_chars {
        return Err(format!(
            "BCD 原地等长替换要求新路径长度不超过 {} 字符（原 \\sources\\boot.wim 长度），当前 '{}' 为 {} 字符",
            max_chars,
            clean_path,
            replacement_no_nul.len()
        ));
    }
    // 严格等长 36B 缓冲：前 replacement_no_nul*2 字节为 UTF-16LE 路径，剩余字节全部填 0x00（含 NUL 终止符与 4B NUL 填充），delta == 0
    let slot_bytes = needle_u16.len() * 2;
    let mut replacement_slot = vec![0u8; slot_bytes];
    for (idx, u) in replacement_no_nul.iter().enumerate() {
        let le = u.to_le_bytes();
        replacement_slot[idx * 2] = le[0];
        replacement_slot[idx * 2 + 1] = le[1];
    }

    let find_all_u16_ci = |hay: &[u8], pat: &[u16]| -> Vec<usize> {
        let mut hits = Vec::new();
        let pat_bytes = pat.len() * 2;
        if hay.len() < pat_bytes {
            return hits;
        }
        let mut start = 0usize;
        while start + pat_bytes <= hay.len() {
            let mut matched = true;
            for (j, &pw) in pat.iter().enumerate() {
                let w = u16::from_le_bytes([hay[start + j * 2], hay[start + j * 2 + 1]]);
                let wc = char::from_u32(w as u32)
                    .map(|c| c.to_ascii_lowercase() as u16)
                    .unwrap_or(w);
                let pc = char::from_u32(pw as u32)
                    .map(|c| c.to_ascii_lowercase() as u16)
                    .unwrap_or(pw);
                if wc != pc {
                    matched = false;
                    break;
                }
            }
            if matched {
                hits.push(start);
                start += pat_bytes;
            } else {
                start += 2;
            }
        }
        hits
    };

    let mut out = bcd_bytes.to_vec();
    let orig_len = out.len();
    let orig_hbins_size = u32::from_le_bytes([out[40], out[41], out[42], out[43]]) as usize;
    if orig_hbins_size == 0 || 4096 + orig_hbins_size > orig_len {
        return Err("BCD regf hbins_size 字段与文件长度不一致".to_string());
    }

    let mut patched_count = 0usize;
    let mut hbin_pos = 4096usize;
    let hbins_end = 4096 + orig_hbins_size;
    while hbin_pos + 32 <= hbins_end && &out[hbin_pos..hbin_pos + 4] == b"hbin" {
        let hbin_sz = u32::from_le_bytes([
            out[hbin_pos + 8],
            out[hbin_pos + 9],
            out[hbin_pos + 10],
            out[hbin_pos + 11],
        ]) as usize;
        if hbin_sz < 4096 || (hbin_sz % 4096) != 0 || hbin_pos + hbin_sz > hbins_end {
            break;
        }
        let mut cell_pos = hbin_pos + 32;
        let block_end = hbin_pos + hbin_sz;
        while cell_pos + 4 <= block_end {
            let raw_sz = i32::from_le_bytes([
                out[cell_pos],
                out[cell_pos + 1],
                out[cell_pos + 2],
                out[cell_pos + 3],
            ]);
            if raw_sz == 0 {
                break;
            }
            let abs_sz = raw_sz.unsigned_abs() as usize;
            if abs_sz < 8 || cell_pos + abs_sz > block_end {
                break;
            }
            // Allocated vk (Value Key) cell pointing to REG_BINARY BCDE_DEVICE
            if raw_sz < 0 && abs_sz >= 24 && &out[cell_pos + 4..cell_pos + 6] == b"vk" {
                let vk = cell_pos + 4;
                let data_len_raw =
                    u32::from_le_bytes([out[vk + 4], out[vk + 5], out[vk + 6], out[vk + 7]]);
                let data_off =
                    u32::from_le_bytes([out[vk + 8], out[vk + 9], out[vk + 10], out[vk + 11]])
                        as usize;
                let data_type =
                    u32::from_le_bytes([out[vk + 12], out[vk + 13], out[vk + 14], out[vk + 15]]);
                if (data_len_raw & 0x8000_0000) == 0 && data_type == 3 {
                    let data_len = data_len_raw as usize;
                    let abs_data = 4096usize.saturating_add(data_off);
                    if data_len >= slot_bytes && abs_data + 4 + data_len <= orig_len {
                        let hits = find_all_u16_ci(
                            &out[abs_data + 4..abs_data + 4 + data_len],
                            &needle_u16,
                        );
                        for m_off in hits {
                            let dst_start = abs_data + 4 + m_off;
                            out[dst_start..dst_start + slot_bytes]
                                .copy_from_slice(&replacement_slot);
                            patched_count += 1;
                        }
                    }
                }
            }
            cell_pos += abs_sz;
        }
        hbin_pos += hbin_sz;
    }

    if patched_count == 0 {
        return Err("未在 BCD Hive 中找到 \\sources\\boot.wim 项".to_string());
    }

    // Increment regf sequence numbers (primary & secondary) and recompute 0x1FC XOR checksum (hbins_size unchanged!)
    let seq = u32::from_le_bytes([out[4], out[5], out[6], out[7]]).wrapping_add(1);
    out[4..8].copy_from_slice(&seq.to_le_bytes());
    out[8..12].copy_from_slice(&seq.to_le_bytes());

    let mut chk: u32 = 0;
    for i in 0..127usize {
        let off = i * 4;
        chk ^= u32::from_le_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
    }
    if chk == 0xFFFF_FFFF {
        chk = 0xFFFF_FFFE;
    } else if chk == 0 {
        chk = 1;
    }
    out[0x1FC..0x200].copy_from_slice(&chk.to_le_bytes());

    Ok(out)
}

/// 生成符合 Microsoft Windows Setup 规范的 `Autounattend.xml` 与首启 PowerShell 初始化脚本：
/// - 首启 `linux-init-provision.ps1` **仅保留 `SetupComplete.cmd` 单入口**（已移除 `specialize` 重复触发，杜绝双跑竞态）；
/// - 修正 Server 2025 vs Server 2022 GVLK 精确匹配；
/// - 零空洞模式不再依赖删除 `WIN_STAGE` 与脆弱的 `Resize-Partition`（已在 Alpine Live 阶段一次切出最终大小的 `C:` 与可选 `D:`）。
pub fn build_windows_autounattend_xml(
    req: &BareMetalInstallReq,
    inspected: &IsoInspectResult,
    disk_index: u32,
    resolved_pubkey: Option<&str>,
    complete_callback_url: Option<&str>,
) -> Result<(String, String), String> {
    let edition_index = req.windows_edition_index.unwrap_or(1).max(1);
    let ui_lang = inspected
        .editions
        .iter()
        .find(|e| e.index == edition_index)
        .map(|e| e.default_lang.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("zh-CN");
    let computer_name = req
        .target_hostname
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let clean: String = s
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .take(15)
                .collect();
            if clean.is_empty() {
                "WIN-INIT".to_string()
            } else {
                clean
            }
        })
        .unwrap_or_else(|| "*".to_string());
    let admin_pwd = req
        .admin_password
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Admin@123456!");

    let lab_config_block = if req.bypass_win11_checks {
        r#"      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>3</Order>
          <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>4</Order>
          <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
"#
    } else {
        ""
    };

    // Build FirstBoot PowerShell script (invoked ONCE exclusively by SetupComplete.cmd!)
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Continue'".to_string(),
        "Start-Transcript -Path 'C:\\Windows\\Setup\\Scripts\\linux-init-provision.log' -Append | Out-Null".to_string(),
        "Write-Host '[LinuxInit] Running single-entry SetupComplete Windows provisioning...'".to_string(),
    ];

    // 1. Optional 802.1Q VLAN + Static IPv4
    if let Some(vid) = req.persist_vlan_id {
        ps_lines.push(format!(
            "$nic = Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.Virtual -eq $false }} | Select-Object -First 1\nif (-not $nic) {{ $nic = Get-NetAdapter | Select-Object -First 1 }}\nif ($nic) {{ Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword 'VlanID' -RegistryValue '{}' -ErrorAction SilentlyContinue; Set-NetAdapter -Name $nic.Name -VlanID {} -ErrorAction SilentlyContinue }}",
            vid, vid
        ));
    }
    if let Some(cidr) = req
        .static_ip_cidr
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if let Some((ip_s, pfx_s)) = cidr.split_once('/') {
            let pfx: u8 = pfx_s.trim().parse().unwrap_or(24);
            let gw = req.static_gateway.as_deref().unwrap_or("").trim();
            let dns_arr = req
                .static_dns
                .iter()
                .filter(|d| !d.trim().is_empty())
                .map(|d| format!("'{}'", d.trim().replace('\'', "''")))
                .collect::<Vec<_>>()
                .join(",");
            ps_lines.push(format!(
                "$nic = Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.Virtual -eq $false }} | Select-Object -First 1\nif ($nic) {{\n  Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue\n  Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue\n  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress '{}' -PrefixLength {} {} -ErrorAction SilentlyContinue\n  {}\n}}",
                ip_s.trim().replace('\'', "''"),
                pfx,
                if !gw.is_empty() {
                    format!("-DefaultGateway '{}'", gw.replace('\'', "''"))
                } else {
                    String::new()
                },
                if !dns_arr.is_empty() {
                    format!(
                        "Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                        dns_arr
                    )
                } else {
                    String::new()
                }
            ));
        }
    }

    // 2. Always ensure built-in Administrator (SID *-500) is enabled & password set on Client/LTSC SKUs
    let admin_pwd_ps = admin_pwd.replace('\'', "''");
    ps_lines.push(format!(
        "$admSec = ConvertTo-SecureString '{}' -AsPlainText -Force\n\
Get-LocalUser -ErrorAction SilentlyContinue | Where-Object {{ $_.SID.Value -like '*-500' }} | ForEach-Object {{ Enable-LocalUser -Name $_.Name -ErrorAction SilentlyContinue; Set-LocalUser -Name $_.Name -Password $admSec -ErrorAction SilentlyContinue }}\n\
net.exe user Administrator /active:yes 2>&1 | Out-Null",
        admin_pwd_ps
    ));

    // 3. Remote Desktop (RDP 3389)
    if req.enable_rdp {
        ps_lines.push(
            "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -ErrorAction SilentlyContinue\n\
Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -ErrorAction SilentlyContinue\n\
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue\n\
New-NetFirewallRule -Name 'LinuxInit-RDP' -DisplayName 'LinuxInit RDP 3389' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 3389 -ErrorAction SilentlyContinue | Out-Null\n\
Set-Service -Name 'TermService' -StartupType Automatic -ErrorAction SilentlyContinue\n\
Start-Service -Name 'TermService' -ErrorAction SilentlyContinue"
                .to_string(),
        );
    }

    let win_plan = if req.apply_init_plan {
        req.init_plan.as_ref().and_then(|p| p.windows_plan.as_ref())
    } else {
        None
    };

    // 4. Zero-hole C:/D: letter verification (C: and optional D: DATA are already created at final sizes in Alpine Live; no fragile Resize-Partition!)
    let c_gb_opt = req
        .c_drive_size_gb
        .or_else(|| win_plan.and_then(|w| w.install_c_drive_gb))
        .filter(|g| *g >= 20);
    if c_gb_opt.is_some() {
        ps_lines.push(
            "try {\n\
  $dataVol = Get-Volume -FileSystemLabel 'DATA' -ErrorAction SilentlyContinue | Select-Object -First 1\n\
  if ($dataVol -and -not $dataVol.DriveLetter) {\n\
    Get-Partition -Volume $dataVol -ErrorAction SilentlyContinue | Set-Partition -NewDriveLetter D -ErrorAction SilentlyContinue\n\
  }\n\
} catch { Write-Host $_ }"
                .to_string(),
        );
    }

    // 5. Windows OpenSSH Server (deferred ONSTART capability install to prevent SetupComplete hang)
    if req.enable_ssh_on_target {
        ps_lines.push(
            "New-NetFirewallRule -Name 'LinuxInit-SSH' -DisplayName 'LinuxInit OpenSSH 22' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction SilentlyContinue | Out-Null".to_string(),
        );
        if let Some(pk) = resolved_pubkey
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let pk_b64 = B64.encode(format!("{}\n", pk).as_bytes());
            ps_lines.push(format!(
                "New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\ssh' | Out-Null\n\
$pkBytes = [System.Convert]::FromBase64String('{}')\n\
[System.IO.File]::WriteAllBytes('C:\\ProgramData\\ssh\\administrators_authorized_keys', $pkBytes)\n\
icacls 'C:\\ProgramData\\ssh\\administrators_authorized_keys' /inheritance:r /grant '*S-1-5-32-544:(F)' /grant '*S-1-5-18:(F)' | Out-Null",
                pk_b64
            ));
        }
        ps_lines.push(
            "if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {\n\
  Set-Service -Name sshd -StartupType Automatic -ErrorAction SilentlyContinue\n\
  Start-Service -Name sshd -ErrorAction SilentlyContinue\n\
  Restart-Service -Name sshd -ErrorAction SilentlyContinue\n\
} else {\n\
  $sshCmd = 'try { schtasks /Delete /TN LinuxInit-OpenSSH /F | Out-Null } catch {}; Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction SilentlyContinue | Out-Null; if (Get-Service sshd -ErrorAction SilentlyContinue) { Set-Service sshd -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service sshd -ErrorAction SilentlyContinue }'\n\
  $sshTr = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"' + $sshCmd + '\"'\n\
  & schtasks.exe /Create /TN 'LinuxInit-OpenSSH' /TR $sshTr /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null\n\
  $oobe = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\Setup' -ErrorAction SilentlyContinue).OOBEInProgress\n\
  $ssip = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\Setup' -ErrorAction SilentlyContinue).SystemSetupInProgress\n\
  if ($oobe -eq 0 -and $ssip -eq 0) {\n\
    Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command',$sshCmd | Out-Null\n\
  }\n\
}".to_string(),
        );
    }

    // 6. Append full WindowsInitPlan compiled from Windows Workspace
    if let Some(wp) = win_plan {
        for blk in crate::ops::win_init::compile_windows_firstboot_ps1(wp, resolved_pubkey) {
            ps_lines.push(blk);
        }
    }

    if let Some(cb) = complete_callback_url
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        ps_lines.push(format!(
            "try {{ Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Uri '{}' | Out-Null }} catch {{}}",
            cb.replace('\'', "''")
        ));
    }
    ps_lines.push("Stop-Transcript | Out-Null".to_string());
    // 前置 UTF-8 BOM (\u{FEFF}) 确保 Windows PowerShell 5.1 在中文/多语言系统下以 UTF-8 正确解析脚本
    let provision_ps1 = format!("\u{FEFF}{}", ps_lines.join("\r\n"));

    let has_virtio_dir = req
        .virtio_driver_dir
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let pnp_drivers_block = if has_virtio_dir {
        r#"    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DriverPaths>
        <PathAndCredentials wcm:action="add" wcm:keyValue="1">
          <Path>$WinPE$Driver$</Path>
        </PathAndCredentials>
      </DriverPaths>
    </component>
"#
    } else {
        ""
    };

    let selected_edition_label = inspected
        .editions
        .iter()
        .find(|e| e.index == edition_index)
        .or_else(|| inspected.editions.first())
        .map(|e| format!("{} {}", e.name, e.display_name))
        .unwrap_or_else(|| inspected.distro_pretty_name.clone());
    let gvlk_opt = microsoft_generic_setup_key_for_edition(&selected_edition_label);
    let user_data_block = match gvlk_opt {
        Some(gvlk) => format!(
            "      <UserData>\n        <ProductKey>\n          <Key>{}</Key>\n          <WillShowUI>OnError</WillShowUI>\n        </ProductKey>\n        <AcceptEula>true</AcceptEula>\n      </UserData>",
            gvlk
        ),
        None => {
            "      <UserData>\n        <AcceptEula>true</AcceptEula>\n      </UserData>".to_string()
        }
    };
    // specialize 阶段同步写入 <ProductKey>：wimlib-imagex 直写跳过了 windowsPE 阶段，同步写入 KMS 通用密钥可防止 OEM 镜像跳过 SetupComplete.cmd！
    let specialize_product_key = match gvlk_opt {
        Some(gvlk) => format!("      <ProductKey>{}</ProductKey>\n", gvlk),
        None => String::new(),
    };

    let win_tz = win_plan
        .filter(|w| w.enable_timezone_ntp && !w.timezone.trim().is_empty())
        .map(|w| w.timezone.trim().to_string())
        .unwrap_or_else(|| "China Standard Time".to_string());

    // 注意：specialize 阶段不再挂载 RunSynchronous 调用 linux-init-provision.ps1，严格保持 SetupComplete.cmd 单入口！
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <SetupUILanguage>
        <UILanguage>{lang}</UILanguage>
      </SetupUILanguage>
      <InputLocale>{lang}</InputLocale>
      <SystemLocale>{lang}</SystemLocale>
      <UILanguage>{lang}</UILanguage>
      <UserLocale>{lang}</UserLocale>
    </component>
{pnp_drivers}    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
{lab_cfg}      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>{idx}</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>{disk_idx}</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
          <WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>
{user_data}
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <ComputerName>{cn}</ComputerName>
      <TimeZone>{tz}</TimeZone>
{spec_pk}    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <InputLocale>{lang}</InputLocale>
      <SystemLocale>{lang}</SystemLocale>
      <UILanguage>{lang}</UILanguage>
      <UserLocale>{lang}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>{pwd}</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"#,
        lang = xml_escape(ui_lang),
        pnp_drivers = pnp_drivers_block,
        lab_cfg = lab_config_block,
        idx = edition_index,
        disk_idx = disk_index,
        user_data = user_data_block,
        cn = xml_escape(&computer_name),
        tz = xml_escape(&win_tz),
        spec_pk = specialize_product_key,
        pwd = xml_escape(admin_pwd),
    );
    Ok((xml, provision_ps1))
}

/// 生成 WinPE 10 秒安全收尾批处理脚本：
/// - 扫描所有盘符 `C..Z` 查找唯一目标标记 `.linit-target-<uuid>` 与 `\linit\boot.wim`；
/// - 未找齐时通过单次 `diskpart list volume` 仅列出**无盘符卷**，绝不对已有盘符卷执行 `assign/remove letter=Q`，找到双方标记后立即 `goto :VERIFY_FOUND`；
/// - **找不到即立即中止并打印醒目报错，严禁默认 `DISK_IDX=0`！**
/// - 驱动过滤暂存目录迁移至目标硬盘 `!WIN_DRV!\_linit_drv_stage`（不撑爆 32MB `X:` RAM 盘）且按目录去重，离线注入 (`dism /Add-Driver /ForceUnsigned`)；
/// - 调用官方 `bcdboot %WIN_DRV%\Windows /s %SYS_DRV% /f UEFI`（或 `BIOS`，随后追加 `bootsect.exe /nt60 !SYS_DRV! /mbr` 写回正宗 Windows MBR/PBR），清理 `%SYS_DRV%\linit` 与 `%SYS_DRV%\grub` 后重启！
fn build_winpe_safe_finish_cmd(target_uuid: &str, target_arch: &str) -> String {
    let is_arm64 = target_arch.eq_ignore_ascii_case("aarch64") || target_arch.eq_ignore_ascii_case("arm64");
    let skip_arch_check = if is_arm64 {
        "echo \"!DPATH!\" | findstr /i \"\\\\x86\\\\ \\\\i386\\\\ \\\\amd64\\\\ \\\\x64\\\\ \\\\ia64\\\\\" >nul && set \"SKIP=1\""
    } else {
        "echo \"!DPATH!\" | findstr /i \"\\\\x86\\\\ \\\\i386\\\\ \\\\arm64\\\\ \\\\arm\\\\ \\\\ia64\\\\\" >nul && set \"SKIP=1\""
    };

    [
        "@echo off".to_string(),
        "setlocal EnableDelayedExpansion".to_string(),
        format!("set \"TARGET_TAG=.linit-target-{}\"", target_uuid),
        "set \"LOG=X:\\winpe-finish.log\"".to_string(),
        "echo ============================================================ > \"!LOG!\"".to_string(),
        "echo [LinuxInit-WinPE] 10s Safe Finish Start %DATE% %TIME% >> \"!LOG!\"".to_string(),
        "echo [LinuxInit-WinPE] 10s Safe Finish Start %DATE% %TIME%".to_string(),
        "if exist \"X:\\$WinPE$Driver$\" (".to_string(),
        "  echo [LinuxInit-WinPE] Pre-loading arch-matched storage drivers... >> \"!LOG!\"".to_string(),
        "  for /r \"X:\\$WinPE$Driver$\" %%F in (*.inf) do (".to_string(),
        "    set \"DPATH=%%~dpF\"".to_string(),
        "    set \"SKIP=0\"".to_string(),
        format!("    {}", skip_arch_check),
        "    if \"!SKIP!\"==\"0\" drvload.exe \"%%F\" >> \"!LOG!\" 2>&1".to_string(),
        "  )".to_string(),
        ")".to_string(),
        "if exist \"%SYSTEMROOT%\\System32\\wpeinit.exe\" \"%SYSTEMROOT%\\System32\\wpeinit.exe\" >> \"!LOG!\" 2>&1".to_string(),
        "set \"WIN_DRV=\"".to_string(),
        "set \"SYS_DRV=\"".to_string(),
        "echo [LinuxInit-WinPE] Scanning C..Z for !TARGET_TAG! and \\linit\\boot.wim... >> \"!LOG!\"".to_string(),
        "for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (".to_string(),
        "  if \"!WIN_DRV!\"==\"\" if exist \"%%D:\\Windows\\Panther\\!TARGET_TAG!\" set \"WIN_DRV=%%D:\"".to_string(),
        "  if \"!SYS_DRV!\"==\"\" if exist \"%%D:\\linit\\boot.wim\" set \"SYS_DRV=%%D:\"".to_string(),
        ")".to_string(),
        "if not \"!WIN_DRV!\"==\"\" if not \"!SYS_DRV!\"==\"\" goto :VERIFY_FOUND".to_string(),
        ":PROBE_DISKS".to_string(),
        "echo [LinuxInit-WinPE] Running single diskpart list volume to probe ONLY unassigned volumes... >> \"!LOG!\"".to_string(),
        "(".to_string(),
        "  echo automount enable".to_string(),
        "  echo rescan".to_string(),
        "  echo list volume".to_string(),
        "  echo exit".to_string(),
        ") > X:\\dp_list.txt".to_string(),
        "diskpart.exe /s X:\\dp_list.txt > X:\\dp_vols.txt 2>&1".to_string(),
        "type X:\\dp_vols.txt >> \"!LOG!\"".to_string(),
        "for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (".to_string(),
        "  if \"!WIN_DRV!\"==\"\" if exist \"%%D:\\Windows\\Panther\\!TARGET_TAG!\" set \"WIN_DRV=%%D:\"".to_string(),
        "  if \"!SYS_DRV!\"==\"\" if exist \"%%D:\\linit\\boot.wim\" set \"SYS_DRV=%%D:\"".to_string(),
        ")".to_string(),
        "if not \"!WIN_DRV!\"==\"\" if not \"!SYS_DRV!\"==\"\" goto :VERIFY_FOUND".to_string(),
        "for /f \"tokens=1,2,3\" %%A in (X:\\dp_vols.txt) do (".to_string(),
        "  set \"IS_VNUM=0\"".to_string(),
        "  echo %%B| findstr /r \"^[0-9][0-9]*$\" >nul && set \"IS_VNUM=1\"".to_string(),
        "  if \"!IS_VNUM!\"==\"1\" (".to_string(),
        "    set \"HAS_LTR=0\"".to_string(),
        "    for %%L in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (".to_string(),
        "      if /i \"%%C\"==\"%%L\" set \"HAS_LTR=1\"".to_string(),
        "    )".to_string(),
        "    if \"!HAS_LTR!\"==\"0\" (".to_string(),
        "      (".to_string(),
        "        echo select volume %%B".to_string(),
        "        echo assign letter=Q noerr".to_string(),
        "        echo exit".to_string(),
        "      ) > X:\\dp_probe.txt".to_string(),
        "      diskpart.exe /s X:\\dp_probe.txt >> \"!LOG!\" 2>&1".to_string(),
        "      set \"MATCHED_VOL=0\"".to_string(),
        "      if \"!WIN_DRV!\"==\"\" if exist \"Q:\\Windows\\Panther\\!TARGET_TAG!\" (".to_string(),
        "        (".to_string(),
        "          echo select volume %%B".to_string(),
        "          echo remove letter=Q noerr".to_string(),
        "          echo assign letter=W noerr".to_string(),
        "          echo exit".to_string(),
        "        ) > X:\\dp_win.txt".to_string(),
        "        diskpart.exe /s X:\\dp_win.txt >> \"!LOG!\" 2>&1".to_string(),
        "        if exist \"W:\\Windows\\Panther\\!TARGET_TAG!\" (".to_string(),
        "          set \"WIN_DRV=W:\"".to_string(),
        "          set \"MATCHED_VOL=1\"".to_string(),
        "        )".to_string(),
        "      )".to_string(),
        "      if \"!MATCHED_VOL!\"==\"0\" if \"!SYS_DRV!\"==\"\" if exist \"Q:\\linit\\boot.wim\" (".to_string(),
        "        (".to_string(),
        "          echo select volume %%B".to_string(),
        "          echo remove letter=Q noerr".to_string(),
        "          echo assign letter=S noerr".to_string(),
        "          echo exit".to_string(),
        "        ) > X:\\dp_sys.txt".to_string(),
        "        diskpart.exe /s X:\\dp_sys.txt >> \"!LOG!\" 2>&1".to_string(),
        "        if exist \"S:\\linit\\boot.wim\" (".to_string(),
        "          set \"SYS_DRV=S:\"".to_string(),
        "          set \"MATCHED_VOL=1\"".to_string(),
        "        )".to_string(),
        "      )".to_string(),
        "      if \"!MATCHED_VOL!\"==\"0\" (".to_string(),
        "        (".to_string(),
        "          echo select volume %%B".to_string(),
        "          echo remove letter=Q noerr".to_string(),
        "          echo exit".to_string(),
        "        ) > X:\\dp_unq.txt".to_string(),
        "        diskpart.exe /s X:\\dp_unq.txt >nul 2>&1".to_string(),
        "      )".to_string(),
        "      if not \"!WIN_DRV!\"==\"\" if not \"!SYS_DRV!\"==\"\" goto :VERIFY_FOUND".to_string(),
        "    )".to_string(),
        "  )".to_string(),
        ")".to_string(),
        ":VERIFY_FOUND".to_string(),
        "if \"!WIN_DRV!\"==\"\" (".to_string(),
        "  echo ************************************************************".to_string(),
        "  echo [FATAL] Target marker \\Windows\\Panther\\!TARGET_TAG! NOT FOUND!".to_string(),
        "  echo [FATAL] Refusing to guess Disk 0! Aborting safely to prevent data loss.".to_string(),
        "  echo ************************************************************".to_string(),
        "  echo list disk > X:\\dp_diag.txt".to_string(),
        "  echo list volume >> X:\\dp_diag.txt".to_string(),
        "  diskpart.exe /s X:\\dp_diag.txt".to_string(),
        "  type \"!LOG!\"".to_string(),
        "  ping -n 120 127.0.0.1 >nul".to_string(),
        "  exit /b 10".to_string(),
        ")".to_string(),
        "if \"!SYS_DRV!\"==\"\" (".to_string(),
        "  echo ************************************************************".to_string(),
        "  echo [FATAL] Boot partition marker \\linit\\boot.wim NOT FOUND!".to_string(),
        "  echo [FATAL] Refusing to guess Disk 0! Aborting safely to prevent data loss.".to_string(),
        "  echo ************************************************************".to_string(),
        "  type \"!LOG!\"".to_string(),
        "  ping -n 120 127.0.0.1 >nul".to_string(),
        "  exit /b 11".to_string(),
        ")".to_string(),
        "echo [LinuxInit-WinPE] Verified WIN_DRV=!WIN_DRV! SYS_DRV=!SYS_DRV! >> \"!LOG!\"".to_string(),
        "echo [LinuxInit-WinPE] Verified WIN_DRV=!WIN_DRV! SYS_DRV=!SYS_DRV!".to_string(),
        // Offline arch-filtered driver injection staged on target disk (!WIN_DRV!\_linit_drv_stage, NOT 32MB X: RAM disk) with directory dedup
        "if exist \"!WIN_DRV!\\_linit_drivers\" (".to_string(),
        "  echo [LinuxInit-WinPE] Injecting arch-filtered drivers via !WIN_DRV!\\_linit_drv_stage... >> \"!LOG!\"".to_string(),
        "  rmdir /s /q \"!WIN_DRV!\\_linit_drv_stage\" 2>nul".to_string(),
        "  mkdir \"!WIN_DRV!\\_linit_drv_stage\" 2>nul".to_string(),
        "  type nul > \"X:\\_drv_seen.txt\"".to_string(),
        "  set \"DRV_CNT=0\"".to_string(),
        "  for /r \"!WIN_DRV!\\_linit_drivers\" %%F in (*.inf) do (".to_string(),
        "    set \"DPATH=%%~dpF\"".to_string(),
        "    set \"SKIP=0\"".to_string(),
        format!("    {}", skip_arch_check),
        "    if \"!SKIP!\"==\"0\" (".to_string(),
        "      findstr /i /x /c:\"!DPATH!\" \"X:\\_drv_seen.txt\" >nul 2>&1 && set \"SKIP=1\"".to_string(),
        "    )".to_string(),
        "    if \"!SKIP!\"==\"0\" (".to_string(),
        "      echo !DPATH!>> \"X:\\_drv_seen.txt\"".to_string(),
        "      set /a DRV_CNT+=1".to_string(),
        "      mkdir \"!WIN_DRV!\\_linit_drv_stage\\d!DRV_CNT!\" 2>nul".to_string(),
        "      xcopy /y /q \"%%~dpF*\" \"!WIN_DRV!\\_linit_drv_stage\\d!DRV_CNT!\\\" >nul 2>&1".to_string(),
        "    )".to_string(),
        "  )".to_string(),
        "  if !DRV_CNT! GTR 0 (".to_string(),
        "    dism.exe /Image:!WIN_DRV!\\ /Add-Driver /Driver:\"!WIN_DRV!\\_linit_drv_stage\" /Recurse /ForceUnsigned >> \"!LOG!\" 2>&1".to_string(),
        "  )".to_string(),
        "  rmdir /s /q \"!WIN_DRV!\\_linit_drv_stage\" 2>nul".to_string(),
        "  rmdir /s /q \"!WIN_DRV!\\_linit_drivers\" 2>nul".to_string(),
        "  del /f /q \"X:\\_drv_seen.txt\" 2>nul".to_string(),
        ")".to_string(),
        // Detect UEFI vs BIOS in WinPE via PEFirmwareType (2 = UEFI, 1 = BIOS)
        "set \"FW_MODE=UEFI\"".to_string(),
        "reg query \"HKLM\\System\\CurrentControlSet\\Control\" /v PEFirmwareType 2>nul | findstr /i \"0x1\" >nul && set \"FW_MODE=BIOS\"".to_string(),
        "echo [LinuxInit-WinPE] Running bcdboot !WIN_DRV!\\Windows /s !SYS_DRV! /f !FW_MODE!... >> \"!LOG!\"".to_string(),
        "echo [LinuxInit-WinPE] Running bcdboot !WIN_DRV!\\Windows /s !SYS_DRV! /f !FW_MODE!...".to_string(),
        "bcdboot.exe !WIN_DRV!\\Windows /s !SYS_DRV! /f !FW_MODE! >> \"!LOG!\" 2>&1".to_string(),
        "if errorlevel 1 (".to_string(),
        "  echo [FATAL] bcdboot failed with exit !ERRORLEVEL! >> \"!LOG!\"".to_string(),
        "  type \"!LOG!\"".to_string(),
        "  ping -n 120 127.0.0.1 >nul".to_string(),
        "  exit /b 12".to_string(),
        ")".to_string(),
        // Legacy BIOS: 紧接 bcdboot 写入正宗 Windows MBR/PBR（覆盖可能用于过渡的 grub-bios）
        "if /i \"!FW_MODE!\"==\"BIOS\" (".to_string(),
        "  echo [LinuxInit-WinPE] Writing native Windows MBR/PBR via bootsect.exe /nt60 !SYS_DRV! /mbr... >> \"!LOG!\"".to_string(),
        "  if exist \"!SYS_DRV!\\linit\\bootsect.exe\" (".to_string(),
        "    \"!SYS_DRV!\\linit\\bootsect.exe\" /nt60 !SYS_DRV! /mbr >> \"!LOG!\" 2>&1".to_string(),
        "  ) else (".to_string(),
        "    bootsect.exe /nt60 !SYS_DRV! /mbr >> \"!LOG!\" 2>&1".to_string(),
        "  )".to_string(),
        "  rmdir /s /q \"!SYS_DRV!\\grub\" 2>nul".to_string(),
        ")".to_string(),
        "copy /y \"!LOG!\" \"!WIN_DRV!\\Windows\\Panther\\winpe-finish.log\" >nul 2>&1".to_string(),
        "del /f /q \"!WIN_DRV!\\Windows\\Panther\\!TARGET_TAG!\" 2>nul".to_string(),
        "echo [LinuxInit-WinPE] Cleaning up !SYS_DRV!\\linit to boot Windows directly... >> \"!LOG!\"".to_string(),
        "rmdir /s /q \"!SYS_DRV!\\linit\" 2>nul".to_string(),
        "echo [LinuxInit-WinPE] SUCCESS! Rebooting into Windows...".to_string(),
        "wpeutil.exe reboot".to_string(),
        String::new(),
    ]
    .join("\r\n")
}

/// Windows 零空洞全兼容裸机装机脚本生成器：
/// - 在 Alpine Live 直接用 `wimlib-imagex apply` 对**未挂载 NTFS 块设备 `$P_OS`** 原生块写展开 `install.wim` / **固实 >4GB `install.esd`** / `install.swm`，100% 保留 Windows TrustedInstaller/SYSTEM ACL、8.3 短名、ADS 与重解析点；
/// - 镜像源按优先级暂存：① `SPLIT_D=1` 落盘 `$P_DATA` (`/mnt/win_data/_linit_tmp`) -> ② 本地 `ISO_MNT` 直读或 `/tmp` 剩余 >= 1.2×镜像 -> ③ 临时尾部暂存区展开后删除并 `ntfsresize -f "$P_OS"`；块写全部完成后再挂载 `$P_OS` 写 `unattend.xml` / `SetupComplete.cmd` / `.linit-target-<uuid>` 与驱动；
/// - 自动识别 UEFI (GPT 1GB FAT32 ESP + MSR + C: + 可选 D:，`\EFI\BOOT\BOOTX64.EFI` 回退路径 + 辅助 `efibootmgr -c`) 与 Legacy BIOS (MBR 1GB Active SYSTEM + C: + 可选 D:，`ms-sys -7` 或 `grub-bios` `ntldr /bootmgr` 引导进 WinPE 后执行原生 `bootsect.exe /nt60 !SYS_DRV! /mbr`)；
/// - 临时 WinPE 路径缩短为 `\linit\boot.wim`（15 字符 30B <= `\sources\boot.wim` 17 字符 34B），绝不回退未修补原版 BCD。
#[allow(clippy::too_many_arguments)]
pub fn build_windows_zero_hole_install_script(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    inspected: &IsoInspectResult,
    transport: &DualModeTransportUrls,
    autounattend_xml: &str,
    provision_ps1: &str,
    virtio_tar_gz_remote: Option<&str>,
    patched_uefi_bcd: Option<&[u8]>,
    patched_bios_bcd: Option<&[u8]>,
) -> Result<String, String> {
    let target_disk = validate_install_target_disk(probe, &req.target_disk)?;
    let edition_index = req.windows_edition_index.unwrap_or(1).max(1);
    let target_uuid = uuid::Uuid::new_v4().to_string();

    let win_plan = if req.apply_init_plan {
        req.init_plan.as_ref().and_then(|p| p.windows_plan.as_ref())
    } else {
        None
    };
    let c_drive_gb = req
        .c_drive_size_gb
        .or_else(|| win_plan.and_then(|w| w.install_c_drive_gb))
        .filter(|g| *g >= 20)
        .unwrap_or(0);

    let p1 = disks::derive_partition_path(&target_disk, 1);
    let p2 = disks::derive_partition_path(&target_disk, 2);
    let p3 = disks::derive_partition_path(&target_disk, 3);
    let p4 = disks::derive_partition_path(&target_disk, 4);

    let is_arm64 = inspected.arch.eq_ignore_ascii_case("aarch64")
        || inspected.arch.eq_ignore_ascii_case("arm64");
    let efi_fallback_name = if is_arm64 { "BOOTAA64.EFI" } else { "BOOTX64.EFI" };

    let xml_b64 = B64.encode(autounattend_xml.as_bytes());
    let ps1_with_bom = if provision_ps1.starts_with('\u{FEFF}') {
        provision_ps1.to_string()
    } else {
        format!("\u{FEFF}{}", provision_ps1)
    };
    let ps1_b64 = B64.encode(ps1_with_bom.as_bytes());
    let setup_complete = "@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\Setup\\Scripts\\linux-init-provision.ps1\r\n";
    let sc_b64 = B64.encode(setup_complete.as_bytes());
    let winpeshl_ini = "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c X:\\linux-init-winpe.cmd\r\n";
    let winpeshl_b64 = B64.encode(winpeshl_ini.as_bytes());
    let winpe_cmd = build_winpe_safe_finish_cmd(&target_uuid, &inspected.arch);
    let winpe_cmd_b64 = B64.encode(winpe_cmd.as_bytes());

    let uefi_bcd_b64 = patched_uefi_bcd.map(|b| B64.encode(b)).unwrap_or_default();
    let bios_bcd_b64 = patched_bios_bcd.map(|b| B64.encode(b)).unwrap_or_default();

    let drv_prune_find = if is_arm64 {
        "find /mnt/win_os/_linit_drivers -type d \\( -iname x86 -o -iname i386 -o -iname win32 -o -iname amd64 -o -iname x64 -o -iname ia64 \\) -exec rm -rf {} + 2>/dev/null || true"
    } else {
        "find /mnt/win_os/_linit_drivers -type d \\( -iname x86 -o -iname i386 -o -iname win32 -o -iname arm64 -o -iname arm -o -iname ia64 \\) -exec rm -rf {} + 2>/dev/null || true"
    };
    let drv_extract = virtio_tar_gz_remote
        .map(|p| {
            format!(
                "mkdir -p /mnt/win_os/_linit_drivers /tmp/winpe_drv_stage\n\
tar -xzf {pq} -C /mnt/win_os/_linit_drivers\n\
{prune}\n\
cp -a /mnt/win_os/_linit_drivers/. /tmp/winpe_drv_stage/",
                pq = sh_quote(p),
                prune = drv_prune_find
            )
        })
        .unwrap_or_default();

    let sys_guard = disks::build_runtime_sys_guard_shell(&target_disk);
    let transport_helper = build_dual_mode_fetch_helper(transport);

    let reboot_cmd = if req.auto_reboot {
        "echo '[WIN-INSTALL] 零空洞部署已完成（系统已原生块写展开至最终 C:，引导已就绪），3 秒后自动重启进入 10 秒 WinPE 收尾...'\nnohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[WIN-INSTALL] 零空洞部署已完成！重启主机后 WinPE 将自动完成驱动与 bcdboot 收尾。'"
    };

    Ok(format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}
EDITION_IDX={ed_idx}
C_DRIVE_GB={c_gb}
TARGET_UUID={uuid_q}
P1={p1_q}
P2={p2_q}
P3={p3_q}
P4={p4_q}

{sys_guard}
{transport_helper}

if ! command -v wimlib-imagex >/dev/null 2>&1; then
  echo "ERROR: 零空洞 Windows 裸机部署需要 wimlib-imagex（支持 install.wim / >4GB 固实 install.esd / install.swm），请在 Live 镜像中预装 wimlib！" >&2
  exit 1
fi
if ! command -v mkfs.ntfs >/dev/null 2>&1; then
  echo "ERROR: 缺少 mkfs.ntfs (ntfs-3g-progs)，无法格式化目标 NTFS 分区！" >&2
  exit 1
fi

TOTAL_MIB=$(( $(blockdev --getsize64 "$TARGET_DISK") / 1048576 ))
if [ "$TOTAL_MIB" -lt 24576 ]; then
  echo "ERROR: 目标磁盘容量 (${{TOTAL_MIB}} MiB) 过小，建议至少 24 GiB" >&2
  exit 1
fi

IS_UEFI=0
[ -d /sys/firmware/efi ] && IS_UEFI=1

# 前置探测 Windows 安装镜像格式与大小，按优先级规划暂存位置，确保 wimlib-imagex apply 始终直写未挂载块设备 "$P_OS"
IMG_KIND=""
IMG_REL=""
if linit_iso_file_exists "sources/install.wim"; then
  IMG_KIND="wim"; IMG_REL="sources/install.wim"
elif linit_iso_file_exists "sources/install.esd"; then
  IMG_KIND="esd"; IMG_REL="sources/install.esd"
elif linit_iso_file_exists "sources/install.swm"; then
  IMG_KIND="swm"; IMG_REL="sources/install.swm"
else
  echo "ERROR: 未在 Windows ISO 中找到 sources/install.wim、install.esd 或 install.swm！" >&2
  exit 1
fi

SPLIT_D=0
C_MIB=0
OS_START_MIB=1025
[ "$IS_UEFI" = "1" ] && OS_START_MIB=1041
if [ "$C_DRIVE_GB" -ge 20 ]; then
  C_MIB=$(( C_DRIVE_GB * 1024 ))
  if [ $(( OS_START_MIB + C_MIB + 1024 )) -lt "$TOTAL_MIB" ]; then
    SPLIT_D=1
  fi
fi

NEED_BYTES=0
if [ -n "$ACTIVE_HTTP_BASE" ]; then
  if [ "$IMG_KIND" = "swm" ]; then
    for _swm in $(linit_list_iso_files "sources/install" | grep -iE '\.swm$'); do
      _sz=$(linit_iso_file_size "$_swm")
      NEED_BYTES=$(( NEED_BYTES + ${{_sz:-0}} ))
    done
  else
    NEED_BYTES=$(linit_iso_file_size "$IMG_REL")
    [ -z "$NEED_BYTES" ] && NEED_BYTES=0
  fi
fi
if [ "$NEED_BYTES" -gt 0 ]; then
  STAGE_REQ_MIB=$(( (NEED_BYTES * 12 / 10) / 1048576 + 256 ))
else
  STAGE_REQ_MIB=8192
fi
[ "$STAGE_REQ_MIB" -lt 1024 ] && STAGE_REQ_MIB=1024

TMP_AVAIL_KB=$(df -Pk /tmp 2>/dev/null | awk 'NR==2{{print $4}}')
TMP_AVAIL_MIB=$(( ${{TMP_AVAIL_KB:-0}} / 1024 ))
DATA_MIB=0
[ "$SPLIT_D" = "1" ] && DATA_MIB=$(( TOTAL_MIB - OS_START_MIB - C_MIB ))

STAGE_MODE="local"
OS_INIT_MIB=0
if [ -n "$ACTIVE_HTTP_BASE" ]; then
  if [ "$SPLIT_D" = "1" ] && [ "$DATA_MIB" -ge "$STAGE_REQ_MIB" ]; then
    STAGE_MODE="data"
    echo "[WIN-INSTALL] 镜像暂存策略 ①：挂载 D: ($DATA_MIB MiB) 暂存镜像，确保对未挂载 C: 块设备原生展开"
  elif [ "$TMP_AVAIL_MIB" -ge "$STAGE_REQ_MIB" ]; then
    STAGE_MODE="tmp"
    echo "[WIN-INSTALL] 镜像暂存策略 ②：/tmp 内存盘可用 ${{TMP_AVAIL_MIB}} MiB >= ${{STAGE_REQ_MIB}} MiB，暂存 /tmp/_linit_tmp"
  else
    if [ "$SPLIT_D" = "1" ]; then
      echo "ERROR: D: 分区可用容量 (${{DATA_MIB}} MiB) 与 /tmp 可用空间 (${{TMP_AVAIL_MIB}} MiB) 均不足 1.2×镜像 (${{STAGE_REQ_MIB}} MiB)，请调小 C: 容量或增大内存！" >&2
      exit 1
    fi
    if ! command -v ntfsresize >/dev/null 2>&1; then
      echo "ERROR: /tmp 剩余空间不足且未开启 D: 分区，尾部临时暂存模式需要 ntfsresize (ntfs-3g-progs)，请补充工具或开启 D: 分区！" >&2
      exit 1
    fi
    OS_INIT_MIB=$(( TOTAL_MIB - OS_START_MIB - STAGE_REQ_MIB - 4 ))
    if [ "$OS_INIT_MIB" -lt 16384 ]; then
      echo "ERROR: 目标磁盘容量 (${{TOTAL_MIB}} MiB) 不足以同时容纳 C: 系统区与 ${{STAGE_REQ_MIB}} MiB 临时尾部暂存区！" >&2
      exit 1
    fi
    STAGE_MODE="tail_part"
    echo "[WIN-INSTALL] 镜像暂存策略 ③：创建临时尾部暂存区 (${{STAGE_REQ_MIB}} MiB) 展开至未挂载 C: 后自动删除并 ntfsresize -f 满盘扩容"
  fi
fi

echo "[WIN-INSTALL] 1/6 正在创建零空洞最终分区布局 (固件模式: $([ "$IS_UEFI" = "1" ] && echo UEFI-GPT || echo LegacyBIOS-MBR), 暂存模式: $STAGE_MODE)..."
umount -R /mnt/win_os 2>/dev/null || true
umount -R /mnt/win_sys 2>/dev/null || true
umount -R /mnt/win_data 2>/dev/null || true
umount -R /mnt/win_stage 2>/dev/null || true
for mp in $(awk -v d="$TARGET_DISK" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} $1 ~ re {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do
  umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null || true
done
command -v wipefs >/dev/null 2>&1 && wipefs -a "$TARGET_DISK" >/dev/null 2>&1 || true

P_TAIL=""
OS_PNUM=3
TAIL_PNUM=4
if [ "$IS_UEFI" = "1" ]; then
  P_SYS="$P1"
  P_OS="$P3"
  P_DATA="$P4"
  OS_PNUM=3
  if [ "$STAGE_MODE" = "tail_part" ]; then
    P_TAIL="$P4"
    TAIL_PNUM=4
  fi
  if command -v sfdisk >/dev/null 2>&1; then
    if [ "$SPLIT_D" = "1" ]; then
      sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: gpt
start=2048, size=1024M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
size=16M, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE, name="MSR"
size=${{C_MIB}}M, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="WINDOWS_OS"
type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="DATA"
SFEOF
    elif [ "$STAGE_MODE" = "tail_part" ]; then
      sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: gpt
start=2048, size=1024M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
size=16M, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE, name="MSR"
size=${{OS_INIT_MIB}}M, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="WINDOWS_OS"
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="LINIT_STAGE"
SFEOF
    else
      sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: gpt
start=2048, size=1024M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
size=16M, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE, name="MSR"
type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="WINDOWS_OS"
SFEOF
    fi
  else
    parted -s "$TARGET_DISK" mklabel gpt
    parted -s "$TARGET_DISK" mkpart EFI fat32 1MiB 1025MiB && parted -s "$TARGET_DISK" set 1 esp on
    parted -s "$TARGET_DISK" mkpart MSR 1025MiB 1041MiB && parted -s "$TARGET_DISK" set 2 msftres on
    if [ "$SPLIT_D" = "1" ]; then
      C_END=$(( 1041 + C_MIB ))
      parted -s "$TARGET_DISK" mkpart WINDOWS_OS ntfs 1041MiB "${{C_END}}MiB"
      parted -s "$TARGET_DISK" mkpart DATA ntfs "${{C_END}}MiB" 100%
    elif [ "$STAGE_MODE" = "tail_part" ]; then
      OS_END=$(( 1041 + OS_INIT_MIB ))
      parted -s "$TARGET_DISK" mkpart WINDOWS_OS ntfs 1041MiB "${{OS_END}}MiB"
      parted -s "$TARGET_DISK" mkpart LINIT_STAGE ext4 "${{OS_END}}MiB" 100%
    else
      parted -s "$TARGET_DISK" mkpart WINDOWS_OS ntfs 1041MiB 100%
    fi
  fi
else
  # Legacy BIOS (MBR): P1 = 1GB Active SYSTEM NTFS + P2 = NTFS C: (+ optional P3 = NTFS D: or LINIT_STAGE)
  P_SYS="$P1"
  P_OS="$P2"
  P_DATA="$P3"
  OS_PNUM=2
  if [ "$STAGE_MODE" = "tail_part" ]; then
    P_TAIL="$P3"
    TAIL_PNUM=3
  fi
  if command -v sfdisk >/dev/null 2>&1; then
    if [ "$SPLIT_D" = "1" ]; then
      sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: dos
start=2048, size=1024M, type=7, bootable
size=${{C_MIB}}M, type=7
type=7
SFEOF
    elif [ "$STAGE_MODE" = "tail_part" ]; then
      sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: dos
start=2048, size=1024M, type=7, bootable
size=${{OS_INIT_MIB}}M, type=7
type=83
SFEOF
    else
      sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: dos
start=2048, size=1024M, type=7, bootable
type=7
SFEOF
    fi
  else
    parted -s "$TARGET_DISK" mklabel msdos
    parted -s "$TARGET_DISK" mkpart primary ntfs 1MiB 1025MiB && parted -s "$TARGET_DISK" set 1 boot on
    if [ "$SPLIT_D" = "1" ]; then
      C_END=$(( 1025 + C_MIB ))
      parted -s "$TARGET_DISK" mkpart primary ntfs 1025MiB "${{C_END}}MiB"
      parted -s "$TARGET_DISK" mkpart primary ntfs "${{C_END}}MiB" 100%
    elif [ "$STAGE_MODE" = "tail_part" ]; then
      OS_END=$(( 1025 + OS_INIT_MIB ))
      parted -s "$TARGET_DISK" mkpart primary ntfs 1025MiB "${{OS_END}}MiB"
      parted -s "$TARGET_DISK" mkpart primary ext4 "${{OS_END}}MiB" 100%
    else
      parted -s "$TARGET_DISK" mkpart primary ntfs 1025MiB 100%
    fi
  fi
fi

blockdev --rereadpt "$TARGET_DISK" 2>/dev/null || true
partprobe "$TARGET_DISK" 2>/dev/null || true
partx -u "$TARGET_DISK" 2>/dev/null || true
mdev -s 2>/dev/null || true
udevadm settle 2>/dev/null || true

WAIT_PARTS="$P_SYS $P_OS"
[ "$SPLIT_D" = "1" ] && WAIT_PARTS="$WAIT_PARTS $P_DATA"
[ "$STAGE_MODE" = "tail_part" ] && WAIT_PARTS="$WAIT_PARTS $P_TAIL"
for _pt in $WAIT_PARTS; do
  for _w in 1 2 3 4 5 6 7 8 9 10; do
    [ -b "$_pt" ] && break
    mdev -s 2>/dev/null || true
    sleep 1
  done
  [ -b "$_pt" ] || {{ echo "ERROR: 等待 10 秒后仍未检测到分区设备 $_pt" >&2; exit 1; }}
done

echo "[WIN-INSTALL] 2/6 正在格式化 1GB 引导区与 NTFS 分区（保持 C: 块设备未挂载以原生块写保留完整 ACL/8.3/ADS/重解析点）..."
if [ "$IS_UEFI" = "1" ]; then
  mkfs.vfat -F 32 -n SYSTEM "$P_SYS"
else
  mkfs.ntfs -f -Q -L SYSTEM "$P_SYS"
fi
mkfs.ntfs -f -Q -L WINDOWS_OS "$P_OS"
if [ "$SPLIT_D" = "1" ]; then
  mkfs.ntfs -f -Q -L DATA "$P_DATA"
fi
if [ "$STAGE_MODE" = "tail_part" ]; then
  if command -v mkfs.ext4 >/dev/null 2>&1; then
    mkfs.ext4 -F -q -L LINIT_STAGE "$P_TAIL"
  else
    mkfs.ntfs -f -Q -L LINIT_STAGE "$P_TAIL"
  fi
fi

# 优先使用内核 ntfs3 驱动以获得原生高吞吐，不可用时无缝回退 ntfs-3g
for m in ntfs3 ext4 fuse vfat nls_cp437 nls_iso8859-1 nls_utf8 efivarfs; do
  modprobe "$m" 2>/dev/null || true
done
linit_mount_ntfs() {{
  _dev="$1"
  _mp="$2"
  mkdir -p "$_mp"
  if mount -t ntfs3 -o rw "$_dev" "$_mp" 2>/dev/null; then
    return 0
  fi
  if command -v ntfs-3g >/dev/null 2>&1; then
    ntfs-3g "$_dev" "$_mp"
    return $?
  fi
  mount -t ntfs-3g "$_dev" "$_mp"
}}

echo "[WIN-INSTALL] 3/6 正在准备镜像源并对未挂载 NTFS 块设备 $P_OS 执行 wimlib-imagex apply (Index=$EDITION_IDX)..."
APPLY_SRC=""
APPLY_REF=""
STAGE_DIR=""
if [ "$STAGE_MODE" = "data" ]; then
  linit_mount_ntfs "$P_DATA" /mnt/win_data
  STAGE_DIR="/mnt/win_data/_linit_tmp"
elif [ "$STAGE_MODE" = "tmp" ]; then
  STAGE_DIR="/tmp/_linit_tmp"
elif [ "$STAGE_MODE" = "tail_part" ]; then
  mkdir -p /mnt/win_stage
  mount "$P_TAIL" /mnt/win_stage 2>/dev/null || linit_mount_ntfs "$P_TAIL" /mnt/win_stage
  STAGE_DIR="/mnt/win_stage/_linit_tmp"
fi

if [ -n "$STAGE_DIR" ]; then
  rm -rf "$STAGE_DIR" && mkdir -p "$STAGE_DIR"
  if [ "$IMG_KIND" = "swm" ]; then
    for SWM_REL in $(linit_list_iso_files "sources/install" | grep -iE '\.swm$'); do
      SWM_BN=$(basename "$SWM_REL" | tr 'A-Z' 'a-z')
      echo "[WIN-INSTALL] 正在拉取分片镜像 $SWM_REL -> ${{STAGE_DIR}}/${{SWM_BN}} ..."
      linit_fetch_iso_file "$SWM_REL" "${{STAGE_DIR}}/${{SWM_BN}}"
    done
    APPLY_SRC="${{STAGE_DIR}}/install.swm"
    APPLY_REF="${{STAGE_DIR}}/install*.swm"
  else
    APPLY_SRC="${{STAGE_DIR}}/install.${{IMG_KIND}}"
    echo "[WIN-INSTALL] 正在通过双模 HTTP Range 拉取 /${{IMG_REL}} -> $APPLY_SRC ..."
    linit_fetch_iso_file "$IMG_REL" "$APPLY_SRC"
  fi
else
  APPLY_SRC=$(find "$ISO_MNT" -ipath "${{ISO_MNT}}/${{IMG_REL}}" -type f 2>/dev/null | head -n1 || true)
  if [ -z "$APPLY_SRC" ] || [ ! -f "$APPLY_SRC" ]; then
    echo "ERROR: 本地挂载点中找不到 $IMG_REL" >&2
    exit 1
  fi
  if [ "$IMG_KIND" = "swm" ]; then
    APPLY_REF="$(dirname "$APPLY_SRC")/[iI][nN][sS][tT][aA][lL][lL]*.[sS][wW][mM]"
  fi
fi

# 严格确认目标 C: 块设备处于未挂载状态（Fail-Closed /proc/mounts 卸载与二次检查），再执行原生 NTFS 块写展开（100% 保留 TrustedInstaller/SYSTEM ACL、8.3 短名、ADS 与重解析点）
P_OS_REAL=$(readlink -f "$P_OS" 2>/dev/null || echo "$P_OS")
for _MP in $(awk -v d1="$P_OS" -v d2="$P_OS_REAL" '$1==d1 || $1==d2 {{print $2}}' /proc/mounts 2>/dev/null); do
  umount "$_MP" 2>/dev/null || true
done
umount "$P_OS" 2>/dev/null || true
if awk -v d1="$P_OS" -v d2="$P_OS_REAL" '$1==d1 || $1==d2 {{found=1}} END {{exit !found}}' /proc/mounts 2>/dev/null; then
  echo "ERROR: 目标 Windows 系统分区 $P_OS ($P_OS_REAL) 仍处于 /proc/mounts 挂载状态且卸载失败，已拒绝执行 wimlib-imagex 原生块写以防止 NTFS 文件系统损坏！" >&2
  exit 1
fi
if [ "$IMG_KIND" = "swm" ]; then
  wimlib-imagex apply "$APPLY_SRC" "$EDITION_IDX" "$P_OS" --ref="$APPLY_REF"
else
  wimlib-imagex apply "$APPLY_SRC" "$EDITION_IDX" "$P_OS"
fi

# 立即清理镜像暂存区（若采用尾部临时暂存区则同步删除暂存分区并 ntfsresize -f 满盘扩容 "$P_OS"）
if [ "$STAGE_MODE" = "data" ]; then
  rm -rf /mnt/win_data/_linit_tmp
  sync
  umount /mnt/win_data
  rmdir /mnt/win_data 2>/dev/null || true
elif [ "$STAGE_MODE" = "tmp" ]; then
  rm -rf /tmp/_linit_tmp
elif [ "$STAGE_MODE" = "tail_part" ]; then
  rm -rf /mnt/win_stage/_linit_tmp
  sync
  umount /mnt/win_stage
  rmdir /mnt/win_stage 2>/dev/null || true
  if command -v parted >/dev/null 2>&1; then
    parted -s "$TARGET_DISK" rm "$TAIL_PNUM"
    parted -s "$TARGET_DISK" resizepart "$OS_PNUM" 100%
  elif command -v sfdisk >/dev/null 2>&1; then
    sfdisk --delete "$TARGET_DISK" "$TAIL_PNUM"
    echo ', +' | sfdisk -N "$OS_PNUM" --no-reread "$TARGET_DISK"
  fi
  blockdev --rereadpt "$TARGET_DISK" 2>/dev/null || true
  partprobe "$TARGET_DISK" 2>/dev/null || true
  partx -u "$TARGET_DISK" 2>/dev/null || true
  mdev -s 2>/dev/null || true
  udevadm settle 2>/dev/null || true
  printf 'y\n' | ntfsresize -f "$P_OS"
fi

# 块写展开与扩容全部完成后，再挂载 "$P_OS" 与 "$P_SYS" 写入无人值守配置与引导文件
linit_mount_ntfs "$P_OS" /mnt/win_os
mkdir -p /mnt/win_sys
if [ "$IS_UEFI" = "1" ]; then
  mount -t vfat "$P_SYS" /mnt/win_sys
else
  linit_mount_ntfs "$P_SYS" /mnt/win_sys
fi

if [ ! -f /mnt/win_os/Windows/System32/cmd.exe ]; then
  echo "ERROR: wimlib-imagex apply 完成后未检测到 C:\Windows\System32\cmd.exe，镜像展开异常！" >&2
  exit 1
fi

echo "[WIN-INSTALL] 4/6 正在写入目标唯一校验标记 (.linit-target-${{TARGET_UUID}})、unattend.xml 与 SetupComplete 单入口首启脚本..."
mkdir -p /mnt/win_os/Windows/Panther /mnt/win_os/Windows/Setup/Scripts
echo "$TARGET_UUID" > "/mnt/win_os/Windows/Panther/.linit-target-${{TARGET_UUID}}"
rm -f /mnt/win_os/Windows/Panther/unattend.xml /mnt/win_os/Windows/Panther/Autounattend.xml /mnt/win_os/Windows/System32/Sysprep/unattend.xml 2>/dev/null || true
printf '%s' '{xml_b64}' | base64 -d > /mnt/win_os/Windows/Panther/unattend.xml
printf '%s' '{ps1_b64}' | base64 -d > /mnt/win_os/Windows/Setup/Scripts/linux-init-provision.ps1
printf '%s' '{sc_b64}' | base64 -d > /mnt/win_os/Windows/Setup/Scripts/SetupComplete.cmd
{drv_extract}

echo "[WIN-INSTALL] 5/6 正在准备 1GB 引导区 (\linit\boot.wim + 原生引导器) 并全量修补 boot.wim 全部 Index..."
mkdir -p /mnt/win_sys/linit /mnt/win_sys/Boot
linit_fetch_iso_file "sources/boot.wim" /mnt/win_sys/linit/boot.wim
linit_fetch_iso_file "boot/boot.sdi" /mnt/win_sys/Boot/boot.sdi
if [ "$IS_UEFI" = "0" ]; then
  linit_fetch_iso_file "boot/bootsect.exe" /mnt/win_sys/linit/bootsect.exe 2>/dev/null || true
fi

# Hyper-V Gen2 完整性预检：防止第三方精简 boot.wim 缺少 storvsc.sys 导致 WinPE 找不到虚拟硬盘
if [ "$IS_UEFI" = "1" ] && grep -qi "Microsoft" /sys/class/dmi/id/sys_vendor 2>/dev/null && grep -qi "Virtual Machine" /sys/class/dmi/id/product_name 2>/dev/null; then
  if ! (wimlib-imagex dir /mnt/win_sys/linit/boot.wim 2 2>/dev/null || wimlib-imagex dir /mnt/win_sys/linit/boot.wim 1 2>/dev/null) | grep -qi "storvsc.sys"; then
    echo "ERROR: 检测到 Hyper-V Gen2 虚拟机，但所选 ISO 的 sources/boot.wim 缺少 storvsc.sys 存储驱动，请改用微软原版 ISO！" >&2
    exit 1
  fi
fi

rm -rf /tmp/winpe_inject && mkdir -p /tmp/winpe_inject
printf '%s' '{winpeshl_b64}' | base64 -d > /tmp/winpe_inject/winpeshl.ini
printf '%s' '{winpe_cmd_b64}' | base64 -d > /tmp/winpe_inject/linux-init-winpe.cmd
cat > /tmp/winpe_inject/wim_cmds.txt << 'WIMEOF'
delete --force /Autounattend.xml
delete --force /autounattend.xml
delete --force /Windows/System32/winpeshl.ini
add /tmp/winpe_inject/linux-init-winpe.cmd /linux-init-winpe.cmd
add /tmp/winpe_inject/winpeshl.ini /Windows/System32/winpeshl.ini
WIMEOF
if [ -d /tmp/winpe_drv_stage ]; then
  echo 'add /tmp/winpe_drv_stage /$WinPE$Driver$' >> /tmp/winpe_inject/wim_cmds.txt
fi

BOOT_WIM_INDICES=$(wimlib-imagex info /mnt/win_sys/linit/boot.wim | awk '/^Index:/{{print $2}}')
if [ -z "$BOOT_WIM_INDICES" ]; then
  echo "ERROR: 无法读取 boot.wim 的镜像 Index 列表，请检查 ISO 完整性！" >&2
  exit 1
fi
for WIDX in $BOOT_WIM_INDICES; do
  echo "[WIN-INSTALL] 正在向 boot.wim Index=$WIDX 注入 WinPE 安全收尾脚本..."
  wimlib-imagex update /mnt/win_sys/linit/boot.wim "$WIDX" < /tmp/winpe_inject/wim_cmds.txt
done
rm -rf /tmp/winpe_inject /tmp/winpe_drv_stage

echo "[WIN-INSTALL] 6/6 正在部署标准无 NVRAM 依赖引导文件并落盘..."
if [ "$IS_UEFI" = "1" ]; then
  mkdir -p /mnt/win_sys/EFI/BOOT /mnt/win_sys/EFI/Microsoft/Boot /mnt/win_sys/EFI/Microsoft/Boot/Fonts
  # 将 Windows 原生 bootmgfw.efi 放入标准回退路径 \EFI\BOOT\BOOTX64.EFI（100% 兼容只读 NVRAM 与忽略 BootNext 的主板！）
  if [ -f /mnt/win_os/Windows/Boot/EFI/bootmgfw.efi ]; then
    cp -f /mnt/win_os/Windows/Boot/EFI/bootmgfw.efi "/mnt/win_sys/EFI/BOOT/{efi_fallback}"
    cp -f /mnt/win_os/Windows/Boot/EFI/bootmgfw.efi /mnt/win_sys/EFI/Microsoft/Boot/bootmgfw.efi
  else
    linit_fetch_iso_file "efi/boot/{efi_fallback_lc}" "/mnt/win_sys/EFI/BOOT/{efi_fallback}"
    cp -f "/mnt/win_sys/EFI/BOOT/{efi_fallback}" /mnt/win_sys/EFI/Microsoft/Boot/bootmgfw.efi
  fi
  [ -d /mnt/win_os/Windows/Boot/Fonts ] && cp -f /mnt/win_os/Windows/Boot/Fonts/* /mnt/win_sys/EFI/Microsoft/Boot/Fonts/ 2>/dev/null || true
  if [ -n '{uefi_bcd_b64}' ]; then
    printf '%s' '{uefi_bcd_b64}' | base64 -d > /mnt/win_sys/EFI/Microsoft/Boot/BCD
  else
    echo "ERROR: 缺少已修补指向 \linit\boot.wim 的 UEFI BCD Hive，严禁回退原版 BCD，已中止部署！" >&2
    exit 1
  fi
else
  # Legacy BIOS (MBR): 部署 bootmgr + 已修补 BIOS RAMDISK BCD + ms-sys 或 grub-bios (ntldr /bootmgr) 过渡引导
  if [ -f /mnt/win_os/Windows/Boot/PCAT/bootmgr ]; then
    cp -f /mnt/win_os/Windows/Boot/PCAT/bootmgr /mnt/win_sys/bootmgr
  else
    linit_fetch_iso_file "bootmgr" /mnt/win_sys/bootmgr
  fi
  [ -d /mnt/win_os/Windows/Boot/Fonts ] && mkdir -p /mnt/win_sys/Boot/Fonts && cp -f /mnt/win_os/Windows/Boot/Fonts/* /mnt/win_sys/Boot/Fonts/ 2>/dev/null || true
  if [ -n '{bios_bcd_b64}' ]; then
    printf '%s' '{bios_bcd_b64}' | base64 -d > /mnt/win_sys/Boot/BCD
  else
    echo "ERROR: 缺少已修补指向 \linit\boot.wim 的 BIOS BCD Hive，严禁回退原版 BCD，已中止部署！" >&2
    exit 1
  fi
  if ! command -v ms-sys >/dev/null 2>&1; then
    if ! command -v grub-install >/dev/null 2>&1; then
      echo "ERROR: Legacy BIOS 模式缺少 ms-sys 与 grub-install (grub-bios)，无法写入可启动引导扇区！" >&2
      exit 1
    fi
    echo "[WIN-INSTALL] 未检测到 ms-sys，使用 grub-bios 写入过渡 MBR 并通过 ntldr /bootmgr 链式引导 WinPE（进入 WinPE 后由 bootsect.exe 写回原生 Windows MBR/PBR）..."
    mkdir -p /mnt/win_sys/grub/grub
    grub-install --target=i386-pc --boot-directory=/mnt/win_sys/grub --recheck --force "$TARGET_DISK"
    cat > /mnt/win_sys/grub/grub/grub.cfg << 'GRUBWINEOF'
set timeout=0
set default=0
menuentry "Windows PE Finish (LinuxInitTool)" {{
  insmod part_msdos
  insmod ntfs
  insmod ntldr
  search --no-floppy --set=root --file /bootmgr
  ntldr /bootmgr
}}
GRUBWINEOF
    cp -f /mnt/win_sys/grub/grub/grub.cfg /mnt/win_sys/grub/grub.cfg
  fi
fi

sync
umount /mnt/win_sys
umount /mnt/win_os
sync

if [ "$IS_UEFI" = "0" ] && command -v ms-sys >/dev/null 2>&1; then
  echo "[WIN-INSTALL] 正在使用 ms-sys -7 写入标准 Windows MBR 与 NTFS PBR..."
  ms-sys -7 "$TARGET_DISK"
  ms-sys -n "$P_SYS" || true
elif [ "$IS_UEFI" = "1" ] && [ -d /sys/firmware/efi ] && command -v efibootmgr >/dev/null 2>&1; then
  [ -d /sys/firmware/efi/efivars ] && ! grep -q ' /sys/firmware/efi/efivars ' /proc/mounts 2>/dev/null && mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
  efibootmgr -c -d "$TARGET_DISK" -p 1 -L "Windows Boot Manager" -l '\EFI\Microsoft\Boot\bootmgfw.efi' >/dev/null 2>&1 || true
fi

sync
blockdev --flushbufs "$TARGET_DISK" 2>/dev/null || true
{reboot_cmd}
"#,
        td_q = sh_quote(&target_disk),
        ed_idx = edition_index,
        c_gb = c_drive_gb,
        uuid_q = sh_quote(&target_uuid),
        p1_q = sh_quote(&p1),
        p2_q = sh_quote(&p2),
        p3_q = sh_quote(&p3),
        p4_q = sh_quote(&p4),
        sys_guard = sys_guard,
        transport_helper = transport_helper,
        xml_b64 = xml_b64,
        ps1_b64 = ps1_b64,
        sc_b64 = sc_b64,
        drv_extract = drv_extract,
        winpeshl_b64 = winpeshl_b64,
        winpe_cmd_b64 = winpe_cmd_b64,
        efi_fallback = efi_fallback_name,
        efi_fallback_lc = efi_fallback_name.to_ascii_lowercase(),
        uefi_bcd_b64 = uefi_bcd_b64,
        bios_bcd_b64 = bios_bcd_b64,
        reboot_cmd = reboot_cmd,
    ))
}

/// 向后兼容入口：生成 Windows 零空洞部署脚本
pub fn build_windows_install_script(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    iso_mountpoint: &str,
    autounattend_xml: &str,
    provision_ps1: &str,
    virtio_tar_gz_remote: Option<&str>,
) -> Result<String, String> {
    let dummy_inspected = IsoInspectResult {
        file_path: req.local_iso_path.clone().unwrap_or_default(),
        file_name: "windows.iso".into(),
        size_bytes: 0,
        volume_id: "WINDOWS".into(),
        distro_id: "windows".into(),
        distro_pretty_name: "Windows".into(),
        arch: probe.arch.clone(),
        installer_engine: "windows_unattend".into(),
        squashfs_paths: vec![],
        kernel_path: "/sources/boot.wim".into(),
        initrd_path: "/sources/install.wim".into(),
        boot_bios: true,
        boot_uefi: true,
        detail: String::new(),
        os_family: "windows".into(),
        editions: vec![],
    };
    build_windows_zero_hole_install_script(
        probe,
        req,
        &dummy_inspected,
        &DualModeTransportUrls {
            direct_http_base: None,
            reverse_http_base: None,
            iso_mountpoint: iso_mountpoint.to_string(),
            prefer_token_http: req.prefer_token_http,
        },
        autounattend_xml,
        provision_ps1,
        virtio_tar_gz_remote,
        None,
        None,
    )
}

// ==================== VMware ESXi Bare-Metal Engine (Fatal Bugs Fixed) ====================

/// 规范化重写 VMware ESXi `boot.cfg`（支持保留 OEM 原始 `kernelopt` 并按需注入 `allowLegacyCPU=true`）：
/// - 剥离 `kernel=` 与 `modules=` 的前导 `/`；
/// - 保留 OEM 原始 `kernelopt` 中的非冲突参数（如 `systemMediaSize=...`、`ignoreHeadless=...`），仅替换 `cdromBoot` 与旧 `ks=`；
/// - 按 `allow_legacy_cpu` 决定是否追加 `allowLegacyCPU=true`（ESXi 8 老 CPU 兼容）。
pub fn build_esxi_boot_cfg_with_options(
    raw_boot_cfg: &str,
    prefix_opt: Option<&str>,
    ks_arg: &str,
    append_ks_module: bool,
    allow_legacy_cpu: bool,
) -> String {
    let mut lines = Vec::new();
    let mut saw_prefix = false;
    let mut saw_kernelopt = false;
    let mut saw_modules = false;

    let build_kopt = |orig_opt: &str| -> String {
        let mut tokens: Vec<String> = Vec::new();
        let mut has_runweasel = false;
        let mut has_legacy_cpu = false;
        for tok in orig_opt.split_whitespace() {
            let tlc = tok.to_ascii_lowercase();
            if tlc == "cdromboot" || tlc.starts_with("ks=") {
                continue;
            }
            if tlc == "runweasel" {
                has_runweasel = true;
            }
            if tlc.starts_with("allowlegacycpu=") {
                has_legacy_cpu = true;
            }
            tokens.push(tok.to_string());
        }
        if !has_runweasel {
            tokens.insert(0, "runweasel".to_string());
        }
        if !ks_arg.trim().is_empty() {
            tokens.push(ks_arg.trim().to_string());
        }
        if allow_legacy_cpu && !has_legacy_cpu {
            tokens.push("allowLegacyCPU=true".to_string());
        }
        format!("kernelopt={}", tokens.join(" "))
    };

    for line in raw_boot_cfg.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("prefix=") {
            saw_prefix = true;
            if let Some(pfx) = prefix_opt {
                lines.push(format!("prefix={}", pfx.trim_end_matches('/')));
            } else {
                lines.push(format!("prefix={}", rest.trim()));
            }
        } else if let Some(rest) = trimmed.strip_prefix("kernel=") {
            let cleaned = rest.trim().trim_start_matches('/');
            lines.push(format!("kernel={}", cleaned));
        } else if let Some(rest) = trimmed.strip_prefix("modules=") {
            saw_modules = true;
            let stripped: Vec<String> = rest
                .split("---")
                .map(|m| m.trim().trim_start_matches('/').to_string())
                .filter(|m| !m.is_empty())
                .collect();
            let mut joined = stripped.join(" --- ");
            if append_ks_module
                && !stripped
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case("ks_init.tgz"))
            {
                if !joined.is_empty() {
                    joined.push_str(" --- ");
                }
                joined.push_str("ks_init.tgz");
            }
            lines.push(format!("modules={}", joined));
        } else if let Some(rest) = trimmed.strip_prefix("kernelopt=") {
            saw_kernelopt = true;
            lines.push(build_kopt(rest));
        } else {
            lines.push(line.to_string());
        }
    }
    if !saw_prefix {
        if let Some(pfx) = prefix_opt {
            lines.push(format!("prefix={}", pfx.trim_end_matches('/')));
        }
    }
    if !saw_kernelopt {
        lines.push(build_kopt(""));
    }
    if !saw_modules && append_ks_module {
        lines.push("modules=ks_init.tgz".to_string());
    }
    lines.join("\n") + "\n"
}

/// 向后兼容入口：规范化重写 VMware ESXi `boot.cfg`
pub fn build_esxi_boot_cfg(
    raw_boot_cfg: &str,
    prefix_opt: Option<&str>,
    ks_arg: &str,
    append_ks_module: bool,
) -> String {
    build_esxi_boot_cfg_with_options(raw_boot_cfg, prefix_opt, ks_arg, append_ks_module, false)
}

fn prefix_to_netmask(prefix: u8) -> String {
    let mask: u32 = if prefix == 0 {
        0
    } else {
        (!0u32) << (32 - prefix.min(32))
    };
    let oct = mask.to_be_bytes();
    format!("{}.{}.{}.{}", oct[0], oct[1], oct[2], oct[3])
}

/// Linux 阶段采集到的 ESXi 目标盘唯一硬件指纹（供 `%pre` 精准定位，杜绝误抹无关生产盘！）
#[derive(Debug, Clone, Default)]
pub struct EsxiTargetDiskFingerprint {
    pub linux_dev: String,
    pub size_bytes: u64,
    pub wwn: String,
    pub serial: String,
}

fn is_valid_esxi_ks_hostname(raw: &str) -> bool {
    if raw.contains(['\r', '\n', '\0']) || raw.chars().any(|c| c.is_control()) {
        return false;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > 253 || s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn is_valid_esxi_callback_url(raw: &str) -> bool {
    if raw.contains(['\r', '\n', '\0']) || raw.chars().any(|c| c.is_control()) {
        return false;
    }
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') {
        return false;
    }
    s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '-' | '_' | '~' | ':' | '/' | '?' | '#' | '[' | ']' | '@' | '&' | '+' | ','
                    | '=' | '%'
            )
    })
}

/// 生成修正版 VMware ESXi 7/8 `KS.CFG`：
/// - 修正致命非法语法为 **`install --disk=${BN} --overwritevmfs`**；
/// - 彻底重写 `%pre` 暂存盘定位逻辑：移除致命全局 `|| esxcli storage filesystem list | grep -q "ESXI_STAGE"`，改用 WWN/Serial/精确字节大小唯一硬件指纹精准匹配目标盘，先卸载 `ESXI_STAGE` VFAT 再安全清表；
/// - 未指定 `esxi_mgmt_vmnic` 时在 `%pre` 动态探测实际链路 UP 的 `vmnic`；
/// - `rootpw --iscrypted` SHA-512 哈希写入；
/// - `%firstboot` 末尾强制调用 `/sbin/auto-backup.sh` 持久化 SSH 公钥与全部配置！
pub fn build_esxi_ks_cfg_with_target(
    req: &BareMetalInstallReq,
    resolved_pubkey: Option<&str>,
    self_clean_stage_disk: bool,
    complete_callback_url: Option<&str>,
    target_fp: Option<&EsxiTargetDiskFingerprint>,
) -> String {
    let root_pw = req
        .admin_password
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Esxi@123456!");
    let root_pw_hash = sha512_crypt_hash(root_pw);
    let hostname = req
        .target_hostname
        .as_deref()
        .filter(|raw| is_valid_esxi_ks_hostname(raw))
        .map(|s| s.trim())
        .unwrap_or("esxi-host");

    let esxi_plan = if req.apply_init_plan {
        req.init_plan.as_ref().and_then(|p| p.esxi_plan.as_ref())
    } else {
        None
    };
    let explicit_vmnic = req
        .esxi_mgmt_vmnic
        .as_deref()
        .or_else(|| esxi_plan.map(|e| e.mgmt_vmnic.as_str()))
        .filter(|raw| !raw.contains(['\r', '\n', '\0']) && !raw.chars().any(|c| c.is_control()))
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && !s.eq_ignore_ascii_case("auto")
                && !s.starts_with('-')
                && !s.contains("..")
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        });

    let build_net_parts = || -> (String, String) {
        let mut boot_prefix = "network --bootproto=dhcp --device=".to_string();
        let mut tail = format!(" --hostname={}", hostname);
        if let Some(cidr) = req
            .static_ip_cidr
            .as_deref()
            .filter(|raw| !raw.contains(['\r', '\n', '\0']))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if let Some((ip_s, pfx_s)) = cidr.split_once('/') {
                if let (Ok(ip_addr), Ok(pfx)) = (
                    ip_s.trim().parse::<std::net::Ipv4Addr>(),
                    pfx_s.trim().parse::<u8>(),
                ) {
                    if (1..=32).contains(&pfx) {
                        let nm = prefix_to_netmask(pfx);
                        let gw = req
                            .static_gateway
                            .as_deref()
                            .map(|s| s.trim())
                            .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
                            .unwrap_or("");
                        let dns = req
                            .static_dns
                            .iter()
                            .map(|d| d.trim())
                            .filter(|d| d.parse::<std::net::IpAddr>().is_ok())
                            .collect::<Vec<_>>()
                            .join(",");
                        boot_prefix = "network --bootproto=static --device=".to_string();
                        tail = format!(" --ip={} --netmask={} --hostname={}", ip_addr, nm, hostname);
                        if !gw.is_empty() {
                            tail.push_str(&format!(" --gateway={}", gw));
                        }
                        if !dns.is_empty() {
                            tail.push_str(&format!(" --nameserver={}", dns));
                        }
                    }
                }
            }
        }
        if let Some(vid) = req.persist_vlan_id.filter(|&v| v <= 4095) {
            tail.push_str(&format!(" --vlanid={}", vid));
        }
        (boot_prefix, tail)
    };

    let (net_prefix, net_tail) = build_net_parts();
    let (top_net_section, pre_net_snippet) = if let Some(vnic) = explicit_vmnic {
        (format!("{}{}{}\n", net_prefix, vnic, net_tail), String::new())
    } else {
        (
            "include /tmp/ks-net.cfg\n".to_string(),
            format!(
                "MGMT_VMNIC=$(esxcli network nic list 2>/dev/null | awk 'NR>2 && ($5==\"Up\" || ($4==\"Up\" && $5 ~ /^[0-9]+$/)) {{print $1; exit}}')\n\
[ -z \"$MGMT_VMNIC\" ] && MGMT_VMNIC=\"vmnic0\"\n\
printf '%s%s%s\\n' {pfx_q} \"$MGMT_VMNIC\" {tail_q} > /tmp/ks-net.cfg\n",
                pfx_q = sh_quote(&net_prefix),
                tail_q = sh_quote(&net_tail)
            ),
        )
    };

    let sanitize_hw_id = |raw: &str| -> String {
        raw.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .collect()
    };
    let fp_wwn = target_fp
        .map(|f| sanitize_hw_id(&f.wwn))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "@LINIT_TARGET_WWN@".to_string());
    let fp_serial = target_fp
        .map(|f| sanitize_hw_id(&f.serial))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "@LINIT_TARGET_SERIAL@".to_string());
    let fp_bytes = target_fp
        .filter(|f| f.size_bytes > 0)
        .map(|f| f.size_bytes.to_string())
        .unwrap_or_else(|| "@LINIT_TARGET_BYTES@".to_string());

    let (main_disk_section, pre_section) = if self_clean_stage_disk {
        (
            "include /tmp/ks-disk.cfg\n".to_string(),
            format!(
                r#"%pre --interpreter=busybox
{pre_net}TARGET_WWN="{fp_wwn}"
TARGET_SERIAL="{fp_serial}"
TARGET_BYTES="{fp_bytes}"
case "$TARGET_WWN" in @LINIT_*@) TARGET_WWN="" ;; esac
case "$TARGET_SERIAL" in @LINIT_*@) TARGET_SERIAL="" ;; esac
case "$TARGET_BYTES" in @LINIT_*@) TARGET_BYTES="0" ;; esac

STAGE_DISK=""
for d in /vmfs/devices/disks/*; do
  [ -e "$d" ] || continue
  BN=$(basename "$d")
  case "$BN" in
    *:[0-9]|*:[0-9][0-9]|*:[0-9][0-9][0-9]|vml.*) continue ;;
  esac
  DEV_INFO=$(esxcli storage core device list -d "$BN" 2>/dev/null || true)
  # 1. 优先精确匹配 WWN / NAA 硬件标识
  if [ -n "$TARGET_WWN" ]; then
    CLEAN_WWN=$(echo "$TARGET_WWN" | tr 'A-Z' 'a-z' | sed 's/^0x//; s/^naa\.//; s/^eui\.//; s/[^0-9a-f]//g')
    if [ -n "$CLEAN_WWN" ] && echo "$BN $DEV_INFO" | tr 'A-Z' 'a-z' | grep -Fq "$CLEAN_WWN"; then
      STAGE_DISK="$d"
      break
    fi
  fi
  # 2. 次选精确匹配硬件序列号
  if [ -n "$TARGET_SERIAL" ] && echo "$DEV_INFO" | grep -Fq "$TARGET_SERIAL"; then
    STAGE_DISK="$d"
    break
  fi
  # 3. 兜底匹配精确磁盘字节容量 + GPT 首个 1536MiB ESXI_STAGE 分区特征（绝不使用全局 || 与 awk 科学计数法）
  if [ "$TARGET_BYTES" != "0" ]; then
    TARGET_SECTORS=$(( TARGET_BYTES / 512 ))
    DISK_SECTORS=$(partedUtil getptbl "$d" 2>/dev/null | awk 'NR==2 {{printf "%.0f\n", $4}}')
    HAS_STAGE_P1=$(partedUtil getptbl "$d" 2>/dev/null | awk 'NR==3 && $1==1 && $2==2048 && $3>=3100000 && $3<=3200000 {{print 1; exit}}')
    if [ -n "$DISK_SECTORS" ] && [ "$HAS_STAGE_P1" = "1" ]; then
      DIFF=$(( DISK_SECTORS - TARGET_SECTORS ))
      [ "$DIFF" -lt 0 ] && DIFF=$(( -DIFF ))
      if [ "$DIFF" -le 65536 ]; then
        STAGE_DISK="$d"
        break
      fi
    fi
  fi
done

if [ -z "$STAGE_DISK" ]; then
  echo "FATAL: 无法按硬件指纹 (WWN=$TARGET_WWN SERIAL=$TARGET_SERIAL BYTES=$TARGET_BYTES) 定位目标盘，已拒绝执行盲目抹盘！" >&2
  exit 1
fi

# 卸载 ESXI_STAGE VFAT 卷后再安全清除临时 GPT（mboot.efi 已将全部模块加载入内存）
esxcli storage filesystem unmount -l ESXI_STAGE 2>/dev/null || true
umount /vmfs/volumes/ESXI_STAGE 2>/dev/null || true
partedUtil mklabel "$STAGE_DISK" gpt 2>/dev/null || true
BN=$(basename "$STAGE_DISK")
cat > /tmp/ks-disk.cfg << EOF
clearpart --drives=${{BN}} --overwritevmfs
install --disk=${{BN}} --overwritevmfs
EOF
"#,
                pre_net = pre_net_snippet,
                fp_wwn = fp_wwn,
                fp_serial = fp_serial,
                fp_bytes = fp_bytes,
            ),
        )
    } else if !pre_net_snippet.is_empty() {
        (
            "clearpart --firstdisk --overwritevmfs\ninstall --firstdisk --overwritevmfs\n"
                .to_string(),
            format!("%pre --interpreter=busybox\n{}", pre_net_snippet),
        )
    } else {
        (
            "clearpart --firstdisk --overwritevmfs\ninstall --firstdisk --overwritevmfs\n"
                .to_string(),
            String::new(),
        )
    };

    let mut fb = vec![
        "%firstboot --interpreter=busybox".to_string(),
        "esxcli system settings advanced set -o /UserVars/SuppressShellWarning -i 1".to_string(),
    ];
    if req.enable_ssh_on_target {
        fb.push("vim-cmd hostsvc/enable_ssh".to_string());
        fb.push("vim-cmd hostsvc/start_ssh".to_string());
        fb.push("chkconfig TSM-SSH on".to_string());
        fb.push("vim-cmd hostsvc/enable_esx_shell".to_string());
        fb.push("vim-cmd hostsvc/start_esx_shell".to_string());
        if let Some(raw_pk) = resolved_pubkey {
            let safe_keys: Vec<String> = raw_pk
                .lines()
                .map(|l| l.trim().replace('\r', ""))
                .filter(|l| {
                    !l.is_empty()
                        && !l.starts_with('#')
                        && !l.contains("KEYEOF")
                        && !l.chars().any(|c| c.is_control())
                })
                .collect();
            if !safe_keys.is_empty() {
                fb.push("mkdir -p /etc/ssh/keys-root".to_string());
                fb.push(format!(
                    "cat << 'KEYEOF' > /etc/ssh/keys-root/authorized_keys\n{}\nKEYEOF",
                    safe_keys.join("\n")
                ));
                fb.push("chmod 600 /etc/ssh/keys-root/authorized_keys".to_string());
            }
        }
    }
    if let Some(vid) = req.persist_vlan_id {
        fb.push(format!(
            "esxcli network vswitch standard portgroup set -p \"Management Network\" -v {}",
            vid
        ));
    }
    if let Some(ep) = esxi_plan {
        for blk in crate::ops::esxi_init::compile_esxi_firstboot_lines(ep, resolved_pubkey) {
            fb.push(blk);
        }
    }
    if let Some(cb) = complete_callback_url
        .filter(|raw| is_valid_esxi_callback_url(raw))
        .map(|s| s.trim())
    {
        fb.push(format!("wget -q -O /dev/null {} || true", sh_quote(cb)));
    }
    // 强制持久化 SSH 公钥与全部 ESXi 配置到 bootbank state.tgz！
    fb.push("/sbin/auto-backup.sh".to_string());

    // 关键：`reboot` 必须置于 `%pre` 之前的主段指令区，严禁落入 `%pre` 尾部导致无限重启死循环！
    let pre_block = if pre_section.is_empty() {
        String::new()
    } else {
        format!("\n{}\n", pre_section.trim_end())
    };
    format!(
        "vmaccepteula\nrootpw --iscrypted {}\n{}{}reboot\n{}\n{}\n",
        root_pw_hash,
        top_net_section,
        main_disk_section,
        pre_block,
        fb.join("\n")
    )
}

/// 向后兼容入口：生成 VMware ESXi 7/8 `KS.CFG`
pub fn build_esxi_ks_cfg(
    req: &BareMetalInstallReq,
    resolved_pubkey: Option<&str>,
    self_clean_stage_disk: bool,
    complete_callback_url: Option<&str>,
) -> String {
    build_esxi_ks_cfg_with_target(
        req,
        resolved_pubkey,
        self_clean_stage_disk,
        complete_callback_url,
        None,
    )
}

/// 生成修正版 VMware ESXi 单盘 RAM 全预加载 + `%pre` 唯一硬件指纹定位引导脚本：
/// - 前置拦截 Legacy BIOS 并给出清晰提示；
/// - 复用 `build_esxi_boot_cfg_with_options` 保留 OEM 原始 `kernelopt` 并按 `req.esxi_allow_legacy_cpu` 注入 `allowLegacyCPU=true`；
/// - Linux 阶段实时提取目标盘 WWN / Serial / 精确字节大小并写入 `ks_init.cfg`；
/// - 支持双模 Token HTTP / SSH 反向 HTTP 拉取全部 ESXi 模块且绝不吞 I/O 错误！
pub fn build_esxi_install_script_with_transport(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    transport: &DualModeTransportUrls,
    ks_cfg: &str,
    rewritten_boot_cfg: Option<&str>,
) -> Result<String, String> {
    if probe.boot_firmware.eq_ignore_ascii_case("BIOS") {
        return Err(
            "安全拦截：检测到当前主机为 Legacy BIOS 引导模式，VMware ESXi 7/8 单盘无盘化装机要求 UEFI 固件引导！请在主板 BIOS 中切换为 UEFI 模式并重新进入 Live 后重试。"
                .to_string(),
        );
    }

    let target_disk = validate_install_target_disk(probe, &req.target_disk)?;
    let p_stage = disks::derive_partition_path(&target_disk, 1);
    let ks_b64 = B64.encode(ks_cfg.as_bytes());
    let prebuilt_bc_b64 = rewritten_boot_cfg
        .map(|s| B64.encode(s.as_bytes()))
        .unwrap_or_default();
    let legacy_cpu_flag = if req.esxi_allow_legacy_cpu { "1" } else { "0" };

    let sys_guard = disks::build_runtime_sys_guard_shell(&target_disk);
    let transport_helper = build_dual_mode_fetch_helper(transport);
    let refresh_wait =
        disks::build_partition_refresh_and_wait_shell(&target_disk, std::slice::from_ref(&p_stage));

    let reboot_cmd = if req.auto_reboot {
        "echo '[ESXI-INSTALL] RAM 预加载暂存完成，3 秒后重启进入无人值守 ESXi 安装...'\nnohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[ESXI-INSTALL] ESXi 引导暂存已完成，重启即可开始安装。'"
    };

    Ok(format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}
ALLOW_LEGACY_CPU={legacy_cpu}

if [ ! -d /sys/firmware/efi ]; then
  echo "ERROR: 当前主机处于 Legacy BIOS 引导模式！VMware ESXi 7/8 单盘无人值守安装要求 UEFI 引导模式，请在 BIOS 中开启 UEFI 后重试。" >&2
  exit 1
fi

{sys_guard}
{transport_helper}

# 在格式化前提取目标磁盘唯一硬件指纹 (WWN / Serial / 精确字节大小)，并清洗非 [A-Za-z0-9._-] 字符防 sed/shell 注入
DEV_BN=$(basename "$(readlink -f "$TARGET_DISK" 2>/dev/null || echo "$TARGET_DISK")")
TARGET_BYTES=$(blockdev --getsize64 "$TARGET_DISK" 2>/dev/null | tr -cd '0-9' || echo 0)
[ -z "$TARGET_BYTES" ] && TARGET_BYTES=0
TARGET_WWN=$(lsblk -ndo WWN "$TARGET_DISK" 2>/dev/null | head -n1 || true)
[ -z "$TARGET_WWN" ] && [ -r "/sys/block/${{DEV_BN}}/device/wwid" ] && TARGET_WWN=$(cat "/sys/block/${{DEV_BN}}/device/wwid" 2>/dev/null || true)
TARGET_WWN=$(printf '%s' "$TARGET_WWN" | tr -cd 'A-Za-z0-9._-')
TARGET_SERIAL=$(lsblk -ndo SERIAL "$TARGET_DISK" 2>/dev/null | head -n1 || true)
[ -z "$TARGET_SERIAL" ] && [ -r "/sys/block/${{DEV_BN}}/device/serial" ] && TARGET_SERIAL=$(cat "/sys/block/${{DEV_BN}}/device/serial" 2>/dev/null || true)
TARGET_SERIAL=$(printf '%s' "$TARGET_SERIAL" | tr -cd 'A-Za-z0-9._-')
echo "[ESXI-INSTALL] 已锁定目标盘硬件指纹: DEV=$TARGET_DISK BYTES=$TARGET_BYTES WWN=${{TARGET_WWN:-none}} SERIAL=${{TARGET_SERIAL:-none}}"

echo "[ESXI-INSTALL] 1/4 正在创建临时 FAT32 引导分区 ESXI_STAGE (1536 MiB)..."
umount -R /mnt/esxi_stage 2>/dev/null || true
for mp in $(awk -v d="$TARGET_DISK" 'BEGIN{{ re = (d ~ /[0-9]$/ ? "^" d "(p[0-9]+)?$" : "^" d "[0-9]*$") }} $1 ~ re {{print $2}}' /proc/mounts 2>/dev/null | sort -r); do
  umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null || true
done
command -v wipefs >/dev/null 2>&1 && wipefs -a "$TARGET_DISK" >/dev/null 2>&1 || true
if command -v sfdisk >/dev/null 2>&1; then
  sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: gpt
start=2048, size=1536M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="ESXI_STAGE"
SFEOF
else
  parted -s "$TARGET_DISK" mklabel gpt
  parted -s "$TARGET_DISK" mkpart ESXI_STAGE fat32 1MiB 1537MiB && parted -s "$TARGET_DISK" set 1 esp on
fi
{refresh_wait}
mkfs.vfat -F 32 -n ESXI_STAGE {p_stage_q}

for m in vfat nls_cp437 nls_iso8859-1 nls_utf8 efivarfs; do
  modprobe "$m" 2>/dev/null || true
done
mkdir -p /mnt/esxi_stage
mount -t vfat {p_stage_q} /mnt/esxi_stage

echo "[ESXI-INSTALL] 2/4 正在传输 ESXi 全部安装模块并注入 ks_init.tgz..."
if [ -n "$ACTIVE_HTTP_BASE" ]; then
  linit_list_iso_files "" > /tmp/linit-esxi-files.txt
  while IFS= read -r REL; do
    [ -z "$REL" ] && continue
    linit_fetch_iso_file "$REL" "/mnt/esxi_stage/${{REL}}"
  done < /tmp/linit-esxi-files.txt
  rm -f /tmp/linit-esxi-files.txt
else
  cp -rL "$ISO_MNT"/. /mnt/esxi_stage/
fi

rm -rf /tmp/esxi-ks && mkdir -p /tmp/esxi-ks
printf '%s' '{ks_b64}' | base64 -d > /tmp/esxi-ks/ks_init.cfg
# 将真实采集的硬件指纹注入 %pre 占位符
sed -i "s|@LINIT_TARGET_WWN@|${{TARGET_WWN}}|g; s|@LINIT_TARGET_SERIAL@|${{TARGET_SERIAL}}|g; s|@LINIT_TARGET_BYTES@|${{TARGET_BYTES}}|g" /tmp/esxi-ks/ks_init.cfg
tar -czf /mnt/esxi_stage/ks_init.tgz -C /tmp/esxi-ks ks_init.cfg

echo "[ESXI-INSTALL] 3/4 正在重写 BOOT.CFG（保留 OEM 原始 kernelopt、按需注入 allowLegacyCPU=true 与 ks_init.tgz）..."
for BC in /mnt/esxi_stage/boot.cfg /mnt/esxi_stage/BOOT.CFG /mnt/esxi_stage/efi/boot/boot.cfg /mnt/esxi_stage/EFI/BOOT/BOOT.CFG; do
  if [ -f "$BC" ]; then
    if [ -n '{prebuilt_bc_b64}' ]; then
      printf '%s' '{prebuilt_bc_b64}' | base64 -d > "$BC"
    else
      awk -v legacy="$ALLOW_LEGACY_CPU" '
        BEGIN {{ saw_ko=0 }}
        /^kernel=/ {{ sub(/^kernel=\//, "kernel="); print; next }}
        /^modules=/ {{
          sub(/^modules=\//, "modules=")
          gsub(/ --- \//, " --- ")
          if (index($0, "ks_init.tgz") == 0) $0 = $0 " --- ks_init.tgz"
          print; next
        }}
        /^kernelopt=/ {{
          saw_ko=1
          sub(/^kernelopt=/, "")
          gsub(/(^|[[:space:]])cdromBoot([[:space:]]|$)/, " ")
          gsub(/(^|[[:space:]])ks=[^[:space:]]+/, "")
          gsub(/^[[:space:]]+|[[:space:]]+$/, "")
          line = ($0 ~ /(^|[[:space:]])runweasel([[:space:]]|$)/) ? $0 : ("runweasel " $0)
          line = line " ks=file:///ks_init.cfg"
          if (legacy == "1" && index(line, "allowLegacyCPU=") == 0) line = line " allowLegacyCPU=true"
          gsub(/[[:space:]]+/, " ", line)
          print "kernelopt=" line
          next
        }}
        {{ print }}
        END {{
          if (!saw_ko) {{
            extra = (legacy == "1") ? " allowLegacyCPU=true" : ""
            print "kernelopt=runweasel ks=file:///ks_init.cfg" extra
          }}
        }}
      ' "$BC" > "${{BC}}.new" && mv -f "${{BC}}.new" "$BC"
    fi
  fi
done

echo "[ESXI-INSTALL] 4/4 正在落盘并注册 UEFI 引导项（标准 \EFI\BOOT\BOOTX64.EFI 回退路径亦已就绪）..."
sync
umount /mnt/esxi_stage
sync
blockdev --flushbufs "$TARGET_DISK" 2>/dev/null || true
[ -d /sys/firmware/efi/efivars ] && ! grep -q ' /sys/firmware/efi/efivars ' /proc/mounts 2>/dev/null && mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
if [ -d /sys/firmware/efi ] && command -v efibootmgr >/dev/null 2>&1; then
  efibootmgr -c -d "$TARGET_DISK" -p 1 -L "LinuxInit-ESXi" -l '\EFI\BOOT\BOOTX64.EFI' >/dev/null 2>&1 || true
  BOOT_NUM=$(efibootmgr | awk '/LinuxInit-ESXi/ {{gsub(/Boot|\*/,"",$1); print $1; exit}}')
  [ -n "$BOOT_NUM" ] && efibootmgr -n "$BOOT_NUM" >/dev/null 2>&1 || true
fi
{reboot_cmd}
"#,
        td_q = sh_quote(&target_disk),
        legacy_cpu = legacy_cpu_flag,
        sys_guard = sys_guard,
        transport_helper = transport_helper,
        refresh_wait = refresh_wait,
        p_stage_q = sh_quote(&p_stage),
        ks_b64 = ks_b64,
        prebuilt_bc_b64 = prebuilt_bc_b64,
        reboot_cmd = reboot_cmd,
    ))
}

/// 向后兼容入口：生成 VMware ESXi 单盘引导脚本
pub fn build_esxi_install_script(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    iso_mountpoint: &str,
    ks_cfg: &str,
) -> Result<String, String> {
    build_esxi_install_script_with_transport(
        probe,
        req,
        &DualModeTransportUrls {
            direct_http_base: None,
            reverse_http_base: None,
            iso_mountpoint: iso_mountpoint.to_string(),
            prefer_token_http: req.prefer_token_http,
        },
        ks_cfg,
        None,
    )
}

// ==================== Top-Level Orchestrator (`execute_bare_metal_install`) ====================

fn read_local_iso_file_ci(iso_path: &Path, rel_candidates: &[&str], max_bytes: u64) -> Option<Vec<u8>> {
    let parsed = crate::ops::live_iso_builder::parse_iso_structure(iso_path).ok()?;
    let mut f = std::fs::File::open(iso_path).ok()?;
    for cand in rel_candidates {
        let norm = format!("/{}", cand.trim_start_matches('/').to_lowercase());
        if let Some(ent) = parsed
            .entries
            .iter()
            .find(|e| !e.is_dir && e.path.to_lowercase() == norm)
        {
            if let Ok(bytes) = crate::ops::live_iso_builder::read_iso_file_bytes(&mut f, ent, max_bytes)
            {
                return Some(bytes);
            }
        }
    }
    None
}

async fn setup_temp_reverse_http_for_file(
    session: &ActiveSshSession,
    file_path: PathBuf,
    file_size: u64,
    virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    tracker: Arc<TunnelTaskTracker>,
) -> Option<u16> {
    let mut port = 0u16;
    {
        let mut guard = session.handle.lock().await;
        for cand in [18850u32, 18851, 18852, 0] {
            if let Ok(actual) = guard.tcpip_forward("127.0.0.1", cand).await {
                let p = if actual == 0 { cand } else { actual };
                if p > 0 {
                    port = p as u16;
                    break;
                }
            }
        }
    }
    if port == 0 {
        return None;
    }
    let handler = Arc::new(TunnelPortHandler::Http {
        iso_path: file_path,
        iso_size: file_size,
        parsed_iso: None,
        virtual_files,
        tracker,
    });
    if let Ok(mut fw) = session.forwards.write() {
        fw.insert(port as u32, handler);
    }
    Some(port)
}

async fn teardown_temp_reverse_http(
    session: &ActiveSshSession,
    port: u16,
    tracker: &TunnelTaskTracker,
) {
    tracker.abort_all();
    if let Ok(mut fw) = session.forwards.write() {
        fw.remove(&(port as u32));
    }
    let guard = session.handle.lock().await;
    let _ = guard.cancel_tcpip_forward("127.0.0.1", port as u32).await;
}

/// 顶层入口（向后兼容）：在已连接的 Minimal Live 主机上执行跨生态裸机 OS 安装与全量初始化
pub async fn execute_bare_metal_install(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    inspected: &IsoInspectResult,
    iso_mountpoint: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<BareMetalInstallResult> {
    execute_bare_metal_install_with_transport(
        session,
        probe,
        req,
        inspected,
        iso_mountpoint,
        None,
        None,
        app,
    )
    .await
}

/// 按目标生态 (`plan.target_os_family` 与镜像生态) 及对应生态的 `enable_ssh_key` 精准分派读取 `ssh_key`：
/// 严禁让 Linux 顶层默认 `plan.ssh_key` 劫持 Windows / ESXi 装机的 SSH 公钥！
pub fn select_install_ssh_key_spec<'a>(
    plan: &'a BatchInitPlan,
    inspected: &IsoInspectResult,
    is_linux_cloud_image: bool,
) -> Option<&'a crate::models::SshKeySetupReq> {
    let effective_family = if is_linux_cloud_image {
        crate::models::OsFamily::Linux
    } else if plan.target_os_family != crate::models::OsFamily::Linux {
        plan.target_os_family
    } else if inspected.installer_engine == "windows_unattend"
        || inspected.os_family.eq_ignore_ascii_case("windows")
    {
        crate::models::OsFamily::Windows
    } else if inspected.installer_engine == "esxi_kickstart"
        || inspected.os_family.eq_ignore_ascii_case("esxi")
    {
        crate::models::OsFamily::Esxi
    } else {
        crate::models::OsFamily::Linux
    };

    match effective_family {
        crate::models::OsFamily::Windows => plan
            .windows_plan
            .as_ref()
            .filter(|w| w.enable_ssh_key)
            .and_then(|w| w.ssh_key.as_ref()),
        crate::models::OsFamily::Esxi => plan
            .esxi_plan
            .as_ref()
            .filter(|e| e.enable_ssh_key)
            .and_then(|e| e.ssh_key.as_ref()),
        crate::models::OsFamily::Linux => {
            if plan.enable_ssh_key {
                plan.ssh_key.as_ref()
            } else {
                None
            }
        }
    }
}

/// 从 `SshKeySetupReq` 解析 SSH 公钥（完整兼容便携模式 `[vault:*]`/`[memory:*]` 内存哨兵零留痕读取）
fn resolve_pubkey_from_ssh_key_spec(sk: &crate::models::SshKeySetupReq) -> Option<String> {
    if sk.auto_generate_key {
        return crate::ops::win_init::resolve_or_generate_keypair(sk)
            .ok()
            .map(|(_, pk)| pk);
    }
    let kp = sk
        .private_key_path
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?;
    if crate::ssh::keys::is_portable_key_sentinel(kp) {
        let (pem, pubk) = crate::ssh::keys::try_load_portable_private_key_pem()?;
        if let Ok(info) =
            crate::ssh::keys::inspect_private_key_pem(&pem, sk.passphrase.as_deref(), kp)
        {
            return Some(info.public_key_openssh);
        }
        return (!pubk.trim().is_empty()).then_some(pubk);
    }
    crate::ssh::keys::inspect_local_private_key(kp, sk.passphrase.as_deref())
        .ok()
        .map(|info| info.public_key_openssh)
}

/// 支持直接复用 `ActiveTunnelMount` 双模传输 URL（`direct_http_url` + `remote_http_url`）与 `virtual_files` 的裸机装机总入口
#[allow(clippy::too_many_arguments)]
pub async fn execute_bare_metal_install_with_transport(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    inspected: &IsoInspectResult,
    iso_mountpoint: &str,
    existing_transport: Option<DualModeTransportUrls>,
    existing_vfiles: Option<Arc<RwLock<HashMap<String, Vec<u8>>>>>,
    app: Option<&tauri::AppHandle>,
) -> Result<BareMetalInstallResult> {
    let target_disk =
        validate_install_target_disk(probe, &req.target_disk).map_err(|e| anyhow::anyhow!(e))?;

    let is_linux_cloud_image = req
        .linux_cloud_image_path
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    // Resolve SSH public key from explicit req field OR ecosystem-matched init_plan (with portable sentinel support)
    let mut resolved_pubkey: Option<String> = req
        .inject_ssh_pubkey
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if resolved_pubkey.is_none() {
        if let Some(plan) = &req.init_plan {
            if let Some(sk) = select_install_ssh_key_spec(plan, inspected, is_linux_cloud_image) {
                resolved_pubkey = resolve_pubkey_from_ssh_key_spec(sk);
            }
        }
    }

    // ==================== 0. Linux Cloud Image Fast Direct-Flash Engine ====================
    if let Some(cloud_img_raw) = req
        .linux_cloud_image_path
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let img_path = PathBuf::from(cloud_img_raw);
        let meta = tokio::fs::metadata(&img_path)
            .await
            .with_context(|| format!("找不到本地 Linux Cloud Image 文件: {}", cloud_img_raw))?;
        let img_fname = img_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "cloud.raw".to_string());

        let seed = compile_cloud_init_nocloud(
            req,
            probe,
            if req.apply_init_plan {
                req.init_plan.as_ref()
            } else {
                None
            },
            resolved_pubkey.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        let vfiles = Arc::new(RwLock::new(HashMap::new()));
        let direct_guard = if req.prefer_token_http {
            DirectTokenHttpGuard::start(
                img_path.clone(),
                None,
                vfiles.clone(),
                Some(&session.config.host),
            )
            .await
            .ok()
        } else {
            None
        };
        let rev_tracker = Arc::new(TunnelTaskTracker::new(MAX_CONCURRENT_TUNNEL_STREAMS));
        let rev_port = setup_temp_reverse_http_for_file(
            session,
            img_path.clone(),
            meta.len(),
            vfiles,
            rev_tracker.clone(),
        )
        .await;

        let transport = DualModeTransportUrls {
            direct_http_base: direct_guard.as_ref().and_then(|g| g.base_url.clone()),
            reverse_http_base: rev_port.map(|p| format!("http://127.0.0.1:{}", p)),
            iso_mountpoint: iso_mountpoint.to_string(),
            prefer_token_http: req.prefer_token_http,
        };

        let script = build_cloud_image_install_script(probe, req, &transport, &img_fname, &seed)
            .map_err(|e| anyhow::anyhow!(e))?;

        emit_log(
            app,
            "info",
            "CloudImage极速装机",
            format!(
                "正在通过双模 HTTP Range 将 {} ({:.1} MB) 流式直刷至 {} 并注入 CIDATA NoCloud 种子...",
                img_fname,
                meta.len() as f64 / (1024.0 * 1024.0),
                target_disk
            ),
        );

        let exec_res = session
            .exec_privileged(&script, app, "CloudImage极速装机")
            .await;

        // 无论成败立即回收临时直连与反向 HTTP 隧道，释放本地镜像句柄
        drop(direct_guard);
        if let Some(rp) = rev_port {
            teardown_temp_reverse_http(session, rp, &rev_tracker).await;
        }

        let out = exec_res.context("执行 Linux Cloud Image 直刷脚本失败")?;
        if out.exit_code != 0 {
            anyhow::bail!("Linux Cloud Image 装机失败: {}", out.combined_error());
        }
        return Ok(BareMetalInstallResult {
            engine_used: "cloud_image_direct".to_string(),
            target_disk: target_disk.clone(),
            reboot_triggered: req.auto_reboot,
            summary: format!(
                "已完成 Linux Cloud Image ({}) 流式直刷、根分区扩容与 CIDATA cloud-init 种子注入（保留官方 Secure Boot/SELinux）{}",
                img_fname,
                if req.auto_reboot {
                    "，主机正在自动重启交付"
                } else {
                    ""
                }
            ),
        });
    }

    // Prepare dual-mode transport for ISO-based installs (Direct 256-bit Token HTTP + existing SSH reverse HTTP)
    let local_iso_path_opt: Option<PathBuf> = req
        .local_iso_path
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let p = PathBuf::from(inspected.file_path.trim());
            if req.iso_source != "embedded" && p.is_file() {
                Some(p)
            } else {
                None
            }
        });

    let iso_vfiles = existing_vfiles.unwrap_or_else(|| Arc::new(RwLock::new(HashMap::new())));
    let mut iso_direct_guard: Option<DirectTokenHttpGuard> = None;
    let reused_direct_base = existing_transport
        .as_ref()
        .and_then(|t| t.direct_http_base.clone())
        .filter(|s| !s.trim().is_empty());
    let reused_reverse_base = existing_transport
        .as_ref()
        .and_then(|t| t.reverse_http_base.clone())
        .filter(|s| !s.trim().is_empty());

    if req.iso_source != "embedded" && req.prefer_token_http && reused_direct_base.is_none() {
        if let Some(ref lp) = local_iso_path_opt {
            let parsed_opt = crate::ops::live_iso_builder::parse_iso_structure(lp)
                .ok()
                .map(Arc::new);
            if let Ok(g) = DirectTokenHttpGuard::start(
                lp.clone(),
                parsed_opt,
                iso_vfiles.clone(),
                Some(&session.config.host),
            )
            .await
            {
                iso_direct_guard = Some(g);
            }
        }
    }
    let reverse_http_base = reused_reverse_base.or_else(|| {
        find_reverse_http_port_in_forwards(&session.forwards)
            .map(|p| format!("http://127.0.0.1:{}", p))
    });
    let mut iso_transport = DualModeTransportUrls {
        direct_http_base: reused_direct_base
            .or_else(|| iso_direct_guard.as_ref().and_then(|g| g.base_url.clone())),
        reverse_http_base,
        iso_mountpoint: iso_mountpoint.to_string(),
        prefer_token_http: req.prefer_token_http,
    };

    // ==================== 1. Windows Zero-Hole Full-Compatibility Engine ====================
    if inspected.installer_engine == "windows_unattend" {
        let mut virtio_remote: Option<String> = None;
        if let Some(drv_dir) = req
            .virtio_driver_dir
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let dir_path = Path::new(drv_dir);
            if !dir_path.is_dir() {
                anyhow::bail!("指定的 VirtIO/RAID 驱动目录不存在: {}", drv_dir);
            }
            emit_log(
                app,
                "info",
                "Windows装机",
                format!("正在全量打包并通过流式通道上传本地 VirtIO/RAID 驱动目录: {}", drv_dir),
            );
            let mut tar = crate::ops::live_iso_builder::TarBuilder::new();
            const MAX_SINGLE_DRV_BYTES: usize = 64 * 1024 * 1024;
            const MAX_TOTAL_DRV_BYTES: usize = 512 * 1024 * 1024;
            let drv_target_is_arm64 = inspected.arch.eq_ignore_ascii_case("aarch64")
                || inspected.arch.eq_ignore_ascii_case("arm64");
            fn walk_drv(
                base: &Path,
                cur: &Path,
                is_arm64: bool,
                tar: &mut crate::ops::live_iso_builder::TarBuilder,
                count: &mut usize,
                total_bytes: &mut usize,
            ) -> Result<(), String> {
                let rd = std::fs::read_dir(cur)
                    .map_err(|e| format!("读取驱动目录 {} 失败: {}", cur.display(), e))?;
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        if let Some(dn) = p.file_name().and_then(|s| s.to_str()) {
                            let lc = dn.to_ascii_lowercase();
                            let skip = if is_arm64 {
                                matches!(lc.as_str(), "x86" | "i386" | "win32" | "amd64" | "x64" | "ia64")
                            } else {
                                matches!(lc.as_str(), "x86" | "i386" | "win32" | "arm64" | "arm" | "ia64")
                            };
                            if skip {
                                continue;
                            }
                        }
                        walk_drv(base, &p, is_arm64, tar, count, total_bytes)?;
                    } else if p.is_file() {
                        if let Ok(rel) = p.strip_prefix(base) {
                            let data = std::fs::read(&p)
                                .map_err(|e| format!("读取驱动文件 {} 失败: {}", p.display(), e))?;
                            if data.len() <= MAX_SINGLE_DRV_BYTES
                                && total_bytes.saturating_add(data.len()) <= MAX_TOTAL_DRV_BYTES
                            {
                                let rp = rel.to_string_lossy().replace('\\', "/");
                                tar.add_file(&rp, 0o644, &data);
                                *count += 1;
                                *total_bytes += data.len();
                            }
                        }
                    }
                }
                Ok(())
            }
            let mut cnt = 0usize;
            let mut total_b = 0usize;
            walk_drv(
                dir_path,
                dir_path,
                drv_target_is_arm64,
                &mut tar,
                &mut cnt,
                &mut total_b,
            )
            .map_err(|e| anyhow::anyhow!(e))?;
            if cnt == 0 {
                anyhow::bail!("指定的驱动目录 {} 中未找到任何匹配目标架构的有效驱动文件", drv_dir);
            }
            let gz = tar
                .finish_gzip()
                .map_err(|e| anyhow::anyhow!("压缩驱动包失败: {}", e))?;
            let remote_tgz = "/tmp/winpe-drivers.tar.gz";
            session
                .upload_bytes_to_remote(remote_tgz, &gz)
                .await
                .with_context(|| {
                    format!(
                        "流式上传 VirtIO/RAID 驱动包 ({} 个文件, {:.2} MB) 至远端失败",
                        cnt,
                        gz.len() as f64 / (1024.0 * 1024.0)
                    )
                })?;
            emit_log(
                app,
                "success",
                "Windows装机",
                format!(
                    "驱动包上传成功（已按目标架构裁剪无关目录）：{} 个文件 ({:.2} MB) -> {}",
                    cnt,
                    gz.len() as f64 / (1024.0 * 1024.0),
                    remote_tgz
                ),
            );
            virtio_remote = Some(remote_tgz.to_string());
        }

        // Pre-patch UEFI & BIOS BCD Registry Hives in-place to \linit\boot.wim (strict equal-length, NEVER swallow errors or fall back to unpatched BCD!)
        let is_bios_target = probe.boot_firmware.eq_ignore_ascii_case("BIOS");
        let mut patched_uefi_bcd: Option<Vec<u8>> = None;
        let mut patched_bios_bcd: Option<Vec<u8>> = None;
        if let Some(ref lp) = local_iso_path_opt {
            if let Some(raw_ubcd) =
                read_local_iso_file_ci(lp, &["/efi/microsoft/boot/bcd"], 4 * 1024 * 1024)
            {
                let p = patch_bcd_ramdisk_wim_path(&raw_ubcd, "\\linit\\boot.wim")
                    .map_err(|e| anyhow::anyhow!("修补 Windows UEFI BCD Hive 失败，已中止装机: {}", e))?;
                patched_uefi_bcd = Some(p);
            }
            if let Some(raw_bbcd) = read_local_iso_file_ci(lp, &["/boot/bcd"], 4 * 1024 * 1024) {
                let p = patch_bcd_ramdisk_wim_path(&raw_bbcd, "\\linit\\boot.wim")
                    .map_err(|e| anyhow::anyhow!("修补 Windows BIOS BCD Hive 失败，已中止装机: {}", e))?;
                patched_bios_bcd = Some(p);
            }
        } else {
            // Embedded ISO: read tiny BCD via remote base64 and patch in Rust
            let bcd_probe = format!(
                "for kind in uefi bios; do\n\
  if [ \"$kind\" = \"uefi\" ]; then f=$(find {m} -ipath '{m}/efi/microsoft/boot/bcd' -type f 2>/dev/null | head -n1); else f=$(find {m} -ipath '{m}/boot/bcd' -type f 2>/dev/null | head -n1); fi\n\
  if [ -n \"$f\" ] && [ -f \"$f\" ]; then printf '%s:' \"$kind\"; base64 \"$f\" | tr -d '\\r\\n'; echo ''; fi\n\
done",
                m = sh_quote(iso_mountpoint)
            );
            let bo = session
                .exec_privileged(&bcd_probe, None, "读取BCD")
                .await
                .context("从远端内置 Windows ISO 读取 BCD Registry Hive 失败，已中止装机")?;
            for line in bo.stdout.lines() {
                if let Some(b64) = line.strip_prefix("uefi:") {
                    let raw = B64
                        .decode(b64.trim())
                        .context("解码远端 Windows UEFI BCD Base64 失败")?;
                    let p = patch_bcd_ramdisk_wim_path(&raw, "\\linit\\boot.wim")
                        .map_err(|e| anyhow::anyhow!("修补远端 Windows UEFI BCD Hive 失败，已中止装机: {}", e))?;
                    patched_uefi_bcd = Some(p);
                } else if let Some(b64) = line.strip_prefix("bios:") {
                    let raw = B64
                        .decode(b64.trim())
                        .context("解码远端 Windows BIOS BCD Base64 失败")?;
                    let p = patch_bcd_ramdisk_wim_path(&raw, "\\linit\\boot.wim")
                        .map_err(|e| anyhow::anyhow!("修补远端 Windows BIOS BCD Hive 失败，已中止装机: {}", e))?;
                    patched_bios_bcd = Some(p);
                }
            }
        }
        if is_bios_target && patched_bios_bcd.is_none() {
            anyhow::bail!(
                "无法从 Windows ISO 读取并修补 Legacy BIOS BCD (/boot/bcd -> \\linit\\boot.wim)，严禁回退原版 BCD，已中止装机！"
            );
        }
        if !is_bios_target && patched_uefi_bcd.is_none() {
            anyhow::bail!(
                "无法从 Windows ISO 读取并修补 UEFI BCD (/efi/microsoft/boot/bcd -> \\linit\\boot.wim)，严禁回退原版 BCD，已中止装机！"
            );
        }

        let (xml, ps1) = build_windows_autounattend_xml(
            req,
            inspected,
            0,
            resolved_pubkey.as_deref(),
            None,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        let script = build_windows_zero_hole_install_script(
            probe,
            req,
            inspected,
            &iso_transport,
            &xml,
            &ps1,
            virtio_remote.as_deref(),
            patched_uefi_bcd.as_deref(),
            patched_bios_bcd.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        let selected_edition_idx = req.windows_edition_index.unwrap_or(1).max(1);
        let selected_edition_name = inspected
            .editions
            .iter()
            .find(|e| e.index == selected_edition_idx)
            .map(|e| e.display_name.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&inspected.distro_pretty_name);
        emit_log(
            app,
            "info",
            "Windows装机",
            format!(
                "正在以零空洞引擎将 {} 直接展开至 {} 最终 C: 并配置 UEFI/BIOS 1GB 引导区（无 10GB 空洞、支持 >4GB .esd）...",
                selected_edition_name, target_disk
            ),
        );
        let out = session
            .exec_privileged(&script, app, "Windows装机")
            .await
            .context("执行 Windows 零空洞部署脚本失败")?;
        drop(iso_direct_guard);
        if out.exit_code != 0 {
            anyhow::bail!("Windows 零空洞部署失败: {}", out.combined_error());
        }
        return Ok(BareMetalInstallResult {
            engine_used: "windows_unattend".to_string(),
            target_disk,
            reboot_triggered: req.auto_reboot,
            summary: format!(
                "已完成 {} 零空洞系统展开与安全引导部署{}",
                selected_edition_name,
                if req.auto_reboot {
                    "，主机正在重启进入 10 秒 WinPE 驱动与 bcdboot 收尾"
                } else {
                    ""
                }
            ),
        });
    }

    // ==================== 2. VMware ESXi Unattended Engine ====================
    if inspected.installer_engine == "esxi_kickstart" {
        let ks = build_esxi_ks_cfg_with_target(req, resolved_pubkey.as_deref(), true, None, None);
        // Reuse build_esxi_boot_cfg_with_options when original boot.cfg is readable from local ISO
        let rewritten_bc = local_iso_path_opt.as_ref().and_then(|lp| {
            let raw = read_local_iso_file_ci(
                lp,
                &["/efi/boot/boot.cfg", "/boot.cfg"],
                256 * 1024,
            )?;
            let raw_str = String::from_utf8_lossy(&raw);
            Some(build_esxi_boot_cfg_with_options(
                &raw_str,
                None,
                "ks=file:///ks_init.cfg",
                true,
                req.esxi_allow_legacy_cpu,
            ))
        });

        let script = build_esxi_install_script_with_transport(
            probe,
            req,
            &iso_transport,
            &ks,
            rewritten_bc.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        emit_log(
            app,
            "info",
            "ESXi装机",
            format!(
                "正在将 {} 暂存至 {}（唯一硬件指纹 %pre 定位 + --disk= 修正 + allowLegacyCPU={} + auto-backup 持久化）...",
                inspected.distro_pretty_name, target_disk, req.esxi_allow_legacy_cpu
            ),
        );
        let out = session
            .exec_privileged(&script, app, "ESXi装机")
            .await
            .context("执行 VMware ESXi 裸机暂存脚本失败")?;
        drop(iso_direct_guard);
        if out.exit_code != 0 {
            anyhow::bail!("VMware ESXi 装机暂存失败: {}", out.combined_error());
        }
        return Ok(BareMetalInstallResult {
            engine_used: "esxi_kickstart".to_string(),
            target_disk,
            reboot_triggered: req.auto_reboot,
            summary: format!(
                "已完成 {} 无人值守安装暂存并注入修正版 KS.CFG{}",
                inspected.distro_pretty_name,
                if req.auto_reboot {
                    "，主机正在重启进入 ESXi 安装"
                } else {
                    ""
                }
            ),
        });
    }

    // ==================== 3. Linux ISO Installation (Kickstart / Preseed / SquashFS Direct) ====================
    let init_bundle = build_chroot_init_bundle(
        inspected,
        probe,
        if req.apply_init_plan {
            req.init_plan.as_ref()
        } else {
            None
        },
        req.persist_vlan_id,
        resolved_pubkey.as_deref(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    // 强制拦截 RHEL/Rocky/Alma/CentOS/Fedora/openEuler LiveOS/squashfs.img，严禁误入 squashfs_direct！
    let effective_engine =
        if inspected.installer_engine == "squashfs_direct" && is_rhel_family_squashfs_forbidden(inspected) {
            emit_log(
                app,
                "warn",
                "裸机装机",
                format!(
                    "已拦截 {} 的 LiveOS/squashfs.img 直写路由，自动切换为官方 Kickstart + HTTP 仓库模式 (kickstart_kexec)！",
                    inspected.distro_pretty_name
                ),
            );
            "kickstart_kexec".to_string()
        } else {
            inspected.installer_engine.clone()
        };

    if matches!(
        effective_engine.as_str(),
        "kickstart_kexec" | "preseed_kexec"
    ) {
        let is_preseed = effective_engine == "preseed_kexec";
        let is_uefi_opt = if probe.boot_firmware.eq_ignore_ascii_case("UEFI") {
            Some(true)
        } else if probe.boot_firmware.eq_ignore_ascii_case("BIOS") {
            Some(false)
        } else {
            None
        };
        // kexec 切换后可能立即关闭标签页；若此前复用的是标签页隧道守卫，则为 kexec 单独托管一份长生命周期直连 Token HTTP 仓库
        if iso_direct_guard.is_none() && req.iso_source != "embedded" && req.prefer_token_http {
            if let Some(ref lp) = local_iso_path_opt {
                let parsed_opt = crate::ops::live_iso_builder::parse_iso_structure(lp)
                    .ok()
                    .map(Arc::new);
                if let Ok(g) = DirectTokenHttpGuard::start(
                    lp.clone(),
                    parsed_opt,
                    iso_vfiles.clone(),
                    Some(&session.config.host),
                )
                .await
                {
                    iso_transport.direct_http_base = g.base_url.clone();
                    iso_direct_guard = Some(g);
                }
            }
        }
        let direct_repo_url = iso_transport
            .direct_http_base
            .as_ref()
            .map(|b| format!("{}/iso", b.trim_end_matches('/')));
        let direct_ks_url = iso_transport
            .direct_http_base
            .as_ref()
            .map(|b| format!("{}/vf/ks.cfg", b.trim_end_matches('/')));

        let root_pw_opt = req.admin_password.as_deref().or_else(|| {
            req.init_plan
                .as_ref()
                .filter(|p| p.enable_change_root_pwd)
                .and_then(|p| p.root_new_password.as_deref())
        });

        let (cfg_name, cfg_content, cmdline_direct, cmdline_local, require_direct_http_for_kexec) =
            if is_preseed {
                let ps = build_preseed_cfg_with_password(&target_disk, &init_bundle, root_pw_opt);
                (
                    "preseed.cfg",
                    ps,
                    "auto=true priority=critical file=/preseed.cfg".to_string(),
                    "auto=true priority=critical file=/preseed.cfg".to_string(),
                    false,
                )
            } else {
                let ks = build_kickstart_cfg_full(
                    &target_disk,
                    &req.root_fstype,
                    req.swap_size_mb,
                    &init_bundle,
                    root_pw_opt,
                    is_uefi_opt,
                    direct_repo_url.as_deref(),
                );
                let direct_cmd = match (&direct_repo_url, &direct_ks_url) {
                    (Some(ru), Some(ku)) => {
                        format!("inst.text inst.repo={} inst.ks={}", ru, ku)
                    }
                    (Some(ru), None) => format!("inst.text inst.repo={} inst.ks=file:///ks.cfg", ru),
                    _ => "inst.text inst.ks=file:///ks.cfg".to_string(),
                };
                if req.iso_source == "embedded" {
                    let iso_bn = req
                        .embedded_iso_path
                        .as_deref()
                        .and_then(|p| p.rsplit('/').next())
                        .unwrap_or("payload.iso");
                    (
                        "ks.cfg",
                        ks,
                        direct_cmd,
                        format!(
                            "inst.text inst.ks=file:///ks.cfg inst.repo=hd:LABEL=LINUX_INIT_LIVE:/payload/{}",
                            iso_bn
                        ),
                        false,
                    )
                } else {
                    (
                        "ks.cfg",
                        ks,
                        direct_cmd,
                        String::new(),
                        true,
                    )
                }
            };

        // Publish ks.cfg / preseed.cfg on DirectTokenHttpGuard virtual_files so Anaconda can fetch across kexec
        {
            let mut vf = iso_vfiles.write().await;
            vf.insert(cfg_name.to_string(), cfg_content.as_bytes().to_vec());
            vf.insert(
                format!("/{}", cfg_name),
                cfg_content.as_bytes().to_vec(),
            );
        }

        let cfg_b64 = B64.encode(cfg_content.as_bytes());
        let kern_rel = if inspected.kernel_path.trim().is_empty() {
            "images/pxeboot/vmlinuz"
        } else {
            inspected.kernel_path.trim().trim_start_matches('/')
        };
        let initrd_rel = if inspected.initrd_path.trim().is_empty() {
            "images/pxeboot/initrd.img"
        } else {
            inspected.initrd_path.trim().trim_start_matches('/')
        };
        let transport_helper = build_dual_mode_fetch_helper(&iso_transport);
        let ks_direct_guard = if require_direct_http_for_kexec {
            r#"if [ "$ACTIVE_ISO_MODE" != "direct_token_http" ]; then
  echo "ERROR: Kickstart kexec 切换后 SSH 隧道会断开，必须依赖局域网直连 Token HTTP 仓库 (ACTIVE_ISO_MODE=direct_token_http)，当前为 '${ACTIVE_ISO_MODE}'！严禁 kexec 进不存在的本地卷，请放行本机入站防火墙、改用内置 ISO 或官方 Cloud Image 极速装机！" >&2
  exit 1
fi"#
        } else {
            ""
        };

        emit_log(
            app,
            "info",
            "裸机装机",
            format!(
                "正在使用引擎 B ({}) 准备 {}（4 字节对齐 CPIO 注入 + 优先 Token HTTP 仓库直连）并触发 kexec 热引导...",
                effective_engine, cfg_name
            ),
        );

        let script = format!(
            r#"set -e
export LANG=C LC_ALL=C
{transport_helper}

if ! command -v kexec >/dev/null 2>&1; then
  echo "ERROR: 远端 Live 环境未安装 kexec-tools，无法执行热引导" >&2
  exit 1
fi
if ! command -v cpio >/dev/null 2>&1; then
  echo "ERROR: 远端 Live 环境缺少 cpio 工具，无法将 {cfg_name} 注入 initrd，已中止 kexec 避免进入交互安装卡死！" >&2
  exit 1
fi
{ks_direct_guard}

rm -rf /tmp/kexec-boot /tmp/kexec-cpio
mkdir -p /tmp/kexec-boot /tmp/kexec-cpio
printf '%s' '{cfg_b64}' | base64 -d > /tmp/kexec-cpio/{cfg_name}

echo "[INSTALL] 正在拉取官方安装器内核与 initrd..."
linit_fetch_iso_file {kern_q} /tmp/kexec-boot/vmlinuz
linit_fetch_iso_file {initrd_q} /tmp/kexec-boot/initrd

# 严格 4 字节对齐填充后追加无压缩 newc CPIO（防止内核静默忽略追加的 ks.cfg / preseed.cfg！）
IRD_SZ=$(wc -c < /tmp/kexec-boot/initrd)
PAD=$(( (4 - (IRD_SZ % 4)) % 4 ))
if [ "$PAD" -gt 0 ]; then
  dd if=/dev/zero bs=1 count="$PAD" >> /tmp/kexec-boot/initrd 2>/dev/null
fi
(cd /tmp/kexec-cpio && printf '%s\n' {cfg_name_q} | cpio -o -H newc 2>/dev/null) >> /tmp/kexec-boot/initrd

if [ "$ACTIVE_ISO_MODE" = "direct_token_http" ]; then
  KEXEC_CMDLINE={cmd_direct_q}
else
  KEXEC_CMDLINE={cmd_local_q}
fi

echo "[INSTALL] 正在加载 kexec 内核 (cmdline: $KEXEC_CMDLINE)..."
kexec -l /tmp/kexec-boot/vmlinuz --initrd=/tmp/kexec-boot/initrd --command-line="$KEXEC_CMDLINE"
echo "[INSTALL] kexec 内核与 {cfg_name} 已加载，将在 2 秒后热切换至官方安装器..."
nohup sh -c 'sleep 2 && kexec -e' >/dev/null 2>&1 &
"#,
            transport_helper = transport_helper,
            ks_direct_guard = ks_direct_guard,
            cfg_b64 = cfg_b64,
            cfg_name = cfg_name,
            cfg_name_q = sh_quote(cfg_name),
            kern_q = sh_quote(kern_rel),
            initrd_q = sh_quote(initrd_rel),
            cmd_direct_q = sh_quote(&cmdline_direct),
            cmd_local_q = sh_quote(&cmdline_local),
        );

        let out = session
            .exec_privileged(&script, app, "裸机装机")
            .await
            .context("执行引擎 B kexec 引导失败")?;
        if out.exit_code != 0 {
            drop(iso_direct_guard);
            anyhow::bail!("引擎 B 装机引导失败: {}", out.combined_error());
        }

        // kexec 切换后会断开当前 SSH，按 token 独立托管直连 Token HTTP 仓库（多机并发互不杀死，45 分钟独立过期回收）
        if let Some(guard) = iso_direct_guard.take() {
            let slot = ACTIVE_KEXEC_HTTP_GUARD.get_or_init(|| StdMutex::new(HashMap::new()));
            let tok_for_expiry = guard.token.clone();
            if let Ok(mut map) = slot.lock() {
                map.insert(tok_for_expiry.clone(), guard);
            }
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(45 * 60)).await;
                if let Some(s) = ACTIVE_KEXEC_HTTP_GUARD.get() {
                    if let Ok(mut map) = s.lock() {
                        if let Some(expired) = map.remove(&tok_for_expiry) {
                            expired.stop();
                        }
                    }
                }
            });
        }

        return Ok(BareMetalInstallResult {
            engine_used: effective_engine,
            target_disk,
            reboot_triggered: true,
            summary: format!(
                "已通过 Kickstart/Preseed 引擎将 {} 的安装器内核加载进 kexec（4 字节对齐 CPIO + Token HTTP 仓库）并触发热切换无人值守安装",
                inspected.distro_pretty_name
            ),
        });
    }

    // Engine A: SquashFS Direct Extract / Alpine Sys + chroot initramfs/GRUB & full initialization
    let script = build_squashfs_install_script_with_transport(
        probe,
        inspected,
        req,
        &iso_transport,
        &init_bundle,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    emit_log(
        app,
        "info",
        "裸机装机",
        format!(
            "开始使用引擎 A ({}) 将 {} 安装至 {}（全程保持 SSH 连接与实时日志）...",
            effective_engine, inspected.distro_pretty_name, target_disk
        ),
    );
    let out = session
        .exec_privileged(&script, app, "裸机装机")
        .await
        .context("执行引擎 A 裸机装机脚本失败")?;
    drop(iso_direct_guard);
    if out.exit_code != 0 {
        anyhow::bail!("裸机装机执行失败: {}", out.combined_error());
    }

    Ok(BareMetalInstallResult {
        engine_used: effective_engine,
        target_disk: target_disk.clone(),
        reboot_triggered: req.auto_reboot,
        summary: format!(
            "已将 {} 安装至 {} 并完成 initramfs 重建、GRUB 引导与 chroot 初始化{}",
            inspected.distro_pretty_name,
            target_disk,
            if req.auto_reboot {
                "，主机正在自动重启"
            } else {
                ""
            }
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        BaselineConfigReq, BlockDeviceEntry, MirrorSwitchReq, OsEditionEntry, UserCreateReq,
    };

    fn probe_with_disk(disk_path: &str, arch: &str, boot_fw: &str) -> HostProbeInfo {
        let mut p = synthesize_target_probe(
            &IsoInspectResult {
                file_path: "live.iso".into(),
                file_name: "live.iso".into(),
                size_bytes: 0,
                volume_id: "LIVE".into(),
                distro_id: "alpine".into(),
                distro_pretty_name: "Alpine Live".into(),
                arch: arch.into(),
                installer_engine: "alpine_sys".into(),
                squashfs_paths: vec![],
                kernel_path: String::new(),
                initrd_path: String::new(),
                boot_bios: true,
                boot_uefi: true,
                detail: String::new(),
                os_family: "linux".into(),
                editions: vec![],
            },
            &HostProbeInfo {
                connected_host: "192.168.1.50".into(),
                connected_port: 22,
                connected_user: "root".into(),
                is_root: true,
                can_sudo: true,
                os_id: "alpine".into(),
                os_pretty_name: "Alpine Live".into(),
                version_id: "3.21".into(),
                version_codename: String::new(),
                is_armbian: false,
                is_raspbian: false,
                distro_family: DistroFamily::Alpine,
                arch: arch.into(),
                kernel: "6.12".into(),
                hostname: "live-host".into(),
                machine_id: String::new(),
                timezone: "UTC".into(),
                system_time: String::new(),
                uptime: String::new(),
                memory_summary: String::new(),
                swap_total_mb: 0,
                network_manager: NetworkManagerKind::Interfaces,
                nics: vec![NicInfo {
                    name: "eth0".into(),
                    mac: "aa:bb:cc:dd:ee:01".into(),
                    state: "up".into(),
                    ipv4_cidr: "192.168.1.50/24".into(),
                    gateway: "192.168.1.1".into(),
                    dns: vec!["223.5.5.5".into()],
                    connection_name: String::new(),
                    is_primary: true,
                    is_dhcp: true,
                }],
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
                pkg_manager: "apk".into(),
                init_system: "openrc".into(),
                ssh_server: "dropbear".into(),
                is_busybox: true,
                is_jetson: false,
                is_openwrt: false,
                rootfs_readonly: false,
                root_disk_type: String::new(),
                time_sync_svc: String::new(),
                privilege_tool: "root".into(),
                sshd_has_include_dir: false,
                netplan_renderer: String::new(),
                apt_deb822: false,
                resolved_active: false,
                boot_info: BootOrchestrationProbe::default(),
                storage_info: StorageProbeInfo::default(),
                ubuntu_codename: String::new(),
                installed_packages: vec![],
                installed_pkg_count: 0,
                is_live_installer: true,
                discovered_vlans: vec![],
                embedded_isos: vec![],
                mounted_iso: None,
                product_serial: String::new(),
                system_uuid: String::new(),
                hardware_model: String::new(),
                boot_firmware: boot_fw.into(),
                primary_nic_speed_mbps: Some(1000),
                os_family: crate::models::OsFamily::Linux,
                windows_info: None,
                esxi_info: None,
            },
            None,
        );
        p.boot_firmware = boot_fw.into();
        p.storage_info.devices.push(BlockDeviceEntry {
            name: disk_path.trim_start_matches("/dev/").into(),
            path: disk_path.into(),
            parent_name: String::new(),
            dev_type: "disk".into(),
            size_bytes: 512_000_000_000,
            used_bytes: None,
            use_percent: None,
            fstype: String::new(),
            uuid: String::new(),
            label: String::new(),
            mountpoint: String::new(),
            fstab_mountpoint: String::new(),
            fstab_options: String::new(),
            model: "NVMe SSD".into(),
            transport: "nvme".into(),
            pttype: "gpt".into(),
            read_only: false,
            removable: false,
            is_system_protected: false,
            protection_reason: String::new(),
        });
        p
    }

    #[test]
    fn test_sha512_crypt_matches_drepper_official_vector() {
        let got = sha512_crypt_hash_with_salt("Hello world!", "saltstring");
        assert_eq!(
            got,
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
    }

    #[test]
    fn test_patch_bcd_ramdisk_wim_path_updates_regf_hive_and_checksum() {
        // Construct a minimal valid regf + 1 hbin containing 1 vk pointing to a REG_BINARY BCDE_DEVICE with \sources\boot.wim
        let mut hive = vec![0u8; 8192];
        hive[0..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&1u32.to_le_bytes());
        hive[8..12].copy_from_slice(&1u32.to_le_bytes());
        hive[40..44].copy_from_slice(&4096u32.to_le_bytes()); // hbins_size = 4096

        let hbin = 4096usize;
        hive[hbin..hbin + 4].copy_from_slice(b"hbin");
        hive[hbin + 4..hbin + 8].copy_from_slice(&0u32.to_le_bytes());
        hive[hbin + 8..hbin + 12].copy_from_slice(&4096u32.to_le_bytes());

        // Data cell at relative offset 0x80 (abs 4096 + 0x80)
        let mut blob = vec![0u8; 32];
        let wim_u16: Vec<u8> = "\\sources\\boot.wim\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        blob.extend_from_slice(&wim_u16);
        let outer_len = (blob.len() - 16) as u32;
        blob[24..28].copy_from_slice(&outer_len.to_le_bytes());

        let data_rel = 0x80usize;
        let data_cell_sz = ((4 + blob.len() + 7) & !7) as i32;
        hive[hbin + data_rel..hbin + data_rel + 4].copy_from_slice(&(-data_cell_sz).to_le_bytes());
        hive[hbin + data_rel + 4..hbin + data_rel + 4 + blob.len()].copy_from_slice(&blob);

        // vk cell at relative offset 0x20 (size 0x60)
        let vk_cell = hbin + 0x20;
        hive[vk_cell..vk_cell + 4].copy_from_slice(&(-0x60i32).to_le_bytes());
        let vk = vk_cell + 4;
        hive[vk..vk + 2].copy_from_slice(b"vk");
        hive[vk + 4..vk + 8].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        hive[vk + 8..vk + 12].copy_from_slice(&(data_rel as u32).to_le_bytes());
        hive[vk + 12..vk + 16].copy_from_slice(&3u32.to_le_bytes()); // REG_BINARY

        // 1. 严格等长原地替换 \linit\boot.wim（15 字符 30B + 4B NUL padding + 2B NUL = 原 36B，delta == 0，零 hbin 追加！）
        let patched = patch_bcd_ramdisk_wim_path(&hive, "\\linit\\boot.wim").unwrap();
        assert_eq!(patched.len(), hive.len(), "in-place patch MUST NOT append hbin");
        assert_eq!(
            u32::from_le_bytes([patched[40], patched[41], patched[42], patched[43]]),
            4096,
            "hbins_size MUST stay unchanged"
        );
        // vk DataLength & DataOffset 与外层长度字段保持零改写
        assert_eq!(&patched[vk + 4..vk + 12], &hive[vk + 4..vk + 12]);
        let abs_slot = hbin + data_rel + 4 + 32;
        let mut expected_slot = vec![0u8; 36];
        let linit_u16: Vec<u8> = "\\linit\\boot.wim"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(linit_u16.len(), 30);
        expected_slot[..30].copy_from_slice(&linit_u16);
        assert_eq!(&patched[abs_slot..abs_slot + 36], expected_slot.as_slice());
        // regf sequence 递增 + 0x1FC XOR 校验和正确
        assert_eq!(u32::from_le_bytes([patched[4], patched[5], patched[6], patched[7]]), 2);
        assert_eq!(u32::from_le_bytes([patched[8], patched[9], patched[10], patched[11]]), 2);
        let mut xor_chk = 0u32;
        for i in 0..127 {
            let o = i * 4;
            xor_chk ^= u32::from_le_bytes([patched[o], patched[o + 1], patched[o + 2], patched[o + 3]]);
        }
        assert_eq!(
            u32::from_le_bytes([patched[0x1FC], patched[0x1FD], patched[0x1FE], patched[0x1FF]]),
            xor_chk
        );

        // 2. 越界路径 \linit_pe\boot.wim（18 字符 > 17）必须明确返回 Err，严禁膨胀破坏 BCDE_DEVICE
        assert!(patch_bcd_ramdisk_wim_path(&hive, "\\linit_pe\\boot.wim").is_err());
        // 3. 无效或不含 \sources\boot.wim 的 BCD 必须返回 Err，严禁静默吞错
        assert!(patch_bcd_ramdisk_wim_path(&patched, "\\linit\\boot.wim").is_err());
        assert!(patch_bcd_ramdisk_wim_path(b"not-a-hive", "\\linit\\boot.wim").is_err());
    }

    #[test]
    fn test_windows_zero_hole_script_gvlk_single_entry_and_no_disk0_default() {
        // 1. Server 2025 vs Server 2022 GVLK 精确区分
        assert_eq!(
            microsoft_generic_setup_key_for_edition("Windows Server 2025 Standard"),
            Some("TVRH6-WHNXV-R9WG3-9XRFY-MY832")
        );
        assert_eq!(
            microsoft_generic_setup_key_for_edition("Windows Server 2025 Datacenter"),
            Some("D764K-2NDRG-47T6Q-P8T8W-YP6DF")
        );
        assert_eq!(
            microsoft_generic_setup_key_for_edition("Windows Server 2022 Standard"),
            Some("VDYBN-27WPP-V4HQT-9VMD4-VMK7H")
        );
        assert_eq!(
            microsoft_generic_setup_key_for_edition("Windows Server 2022 Datacenter"),
            Some("WX4NM-KYWYW-QJJR4-XV3QB-6VM33")
        );

        let probe = probe_with_disk("/dev/nvme0n1", "x86_64", "UEFI");
        let inspected = IsoInspectResult {
            file_path: "win2025.iso".into(),
            file_name: "win2025.iso".into(),
            size_bytes: 5_500_000_000,
            volume_id: "WIN2025".into(),
            distro_id: "windows".into(),
            distro_pretty_name: "Windows Server 2025".into(),
            arch: "x86_64".into(),
            installer_engine: "windows_unattend".into(),
            squashfs_paths: vec![],
            kernel_path: "/sources/boot.wim".into(),
            initrd_path: "/sources/install.esd".into(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
            os_family: "windows".into(),
            editions: vec![OsEditionEntry {
                index: 2,
                name: "SERVERSTANDARD".into(),
                display_name: "Windows Server 2025 Standard".into(),
                default_lang: "zh-CN".into(),
            }],
        };
        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            target_disk: "/dev/nvme0n1".into(),
            windows_edition_index: Some(2),
            admin_password: Some("Win2025@Strong!".into()),
            target_hostname: Some("WIN25-NODE01".into()),
            enable_rdp: true,
            enable_ssh_on_target: true,
            c_drive_size_gb: Some(120),
            prefer_token_http: true,
            auto_reboot: true,
            ..Default::default()
        };

        let (xml, ps1) = build_windows_autounattend_xml(&req, &inspected, 0, None, None).unwrap();
        // 确认 Server 2025 密钥同步写入 windowsPE 与 specialize（防 OEM 跳过 SetupComplete.cmd），且仅保留 SetupComplete.cmd 单入口
        assert!(xml.contains("TVRH6-WHNXV-R9WG3-9XRFY-MY832"));
        let spec_section = xml
            .split("<settings pass=\"specialize\">")
            .nth(1)
            .unwrap()
            .split("</settings>")
            .next()
            .unwrap();
        assert!(spec_section.contains("<ProductKey>TVRH6-WHNXV-R9WG3-9XRFY-MY832</ProductKey>"));
        assert!(!xml.contains("linux-init-provision.ps1"));
        assert!(ps1.starts_with('\u{FEFF}'), "linux-init-provision.ps1 must include UTF-8 BOM");
        assert!(!ps1.contains("Resize-Partition"));
        assert!(!ps1.contains("WIN_STAGE"));

        let transport = DualModeTransportUrls {
            direct_http_base: Some("http://192.168.1.2:55555/token/abc".into()),
            reverse_http_base: Some("http://127.0.0.1:18810".into()),
            iso_mountpoint: "/mnt/linux-init-iso".into(),
            prefer_token_http: true,
        };
        let dummy_patched_bcd = b"regf_patched_bcd_stub";
        let script = build_windows_zero_hole_install_script(
            &probe,
            &req,
            &inspected,
            &transport,
            &xml,
            &ps1,
            Some("/tmp/winpe-drivers.tar.gz"),
            Some(dummy_patched_bcd),
            Some(dummy_patched_bcd),
        )
        .unwrap();

        // 1. 核心原生块写断言：wimlib-imagex apply 直接对未挂载块设备 "$P_OS" 展开，且先于 linit_mount_ntfs "$P_OS" /mnt/win_os！
        let apply_pos = script
            .find("wimlib-imagex apply \"$APPLY_SRC\" \"$EDITION_IDX\" \"$P_OS\"")
            .expect("must apply directly to unmounted block device $P_OS");
        let mount_os_pos = script
            .find("linit_mount_ntfs \"$P_OS\" /mnt/win_os")
            .expect("must mount $P_OS after raw block apply");
        assert!(
            apply_pos < mount_os_pos,
            "wimlib-imagex apply MUST run on unmounted $P_OS BEFORE mounting /mnt/win_os"
        );
        assert!(!script.contains("wimlib-imagex apply \"$APPLY_SRC\" \"$EDITION_IDX\" /mnt/win_os"));
        assert!(script.contains("/mnt/win_data/_linit_tmp"));
        assert!(script.contains("/tmp/_linit_tmp"));
        assert!(script.contains("ntfsresize -f \"$P_OS\""));
        assert!(script.contains("[ \"$SPLIT_D\" = \"1\" ] && WAIT_PARTS=\"$WAIT_PARTS $P_DATA\""));

        // 2. 路径全部缩短为 /linit/boot.wim，绝不回退原版未修补 BCD，驱动解压按架构裁剪
        assert!(script.contains("/linit/boot.wim"));
        assert!(!script.contains("linit_pe"));
        assert!(!script.contains("linit_fetch_iso_file \"efi/microsoft/boot/bcd\""));
        assert!(!script.contains("linit_fetch_iso_file \"boot/bcd\""));
        assert!(script.contains("find /mnt/win_os/_linit_drivers -type d"));

        // 3. Legacy BIOS grub-bios 回退 + UEFI efibootmgr -c（无 efibootmgr -n）
        assert!(script.contains("sources/install.esd"));
        assert!(!script.contains("WIN_STAGE"));
        assert!(script.contains("size=1024M"));
        assert!(script.contains("/EFI/BOOT/BOOTX64.EFI"));
        assert!(script.contains("ms-sys -7"));
        assert!(script.contains("grub-install --target=i386-pc --boot-directory=/mnt/win_sys/grub"));
        assert!(script.contains("insmod ntldr"));
        assert!(script.contains("ntldr /bootmgr"));
        assert!(script.contains("efibootmgr -c -d \"$TARGET_DISK\" -p 1 -L \"Windows Boot Manager\""));
        assert!(!script.contains("efibootmgr -n"));
        assert!(script.contains("mount -t ntfs3"));
        assert!(script.contains("ntfs-3g"));
        assert!(script.contains("for WIDX in $BOOT_WIM_INDICES; do"));

        // 4. 解码 WinPE 收尾脚本：单次 list volume 仅给无盘符卷挂 Q（不扫已有盘符卷）、驱动迁 !WIN_DRV!\_linit_drv_stage 并去重、BIOS 调 bootsect.exe /nt60 !SYS_DRV! /mbr
        let winpe_b64 = script
            .split("base64 -d > /tmp/winpe_inject/linux-init-winpe.cmd")
            .next()
            .unwrap()
            .rsplit("printf '%s' '")
            .next()
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let winpe_cmd = String::from_utf8(B64.decode(winpe_b64).unwrap()).unwrap();
        assert!(!winpe_cmd.contains("DISK_IDX=0"));
        assert!(!winpe_cmd.contains("for /L %%K in (0,1,31)"));
        assert!(winpe_cmd.contains("echo list volume"));
        assert!(winpe_cmd.contains("HAS_LTR"));
        assert!(winpe_cmd.contains("if not \"!WIN_DRV!\"==\"\" if not \"!SYS_DRV!\"==\"\" goto :VERIFY_FOUND"));
        assert!(winpe_cmd.contains(".linit-target-"));
        assert!(winpe_cmd.contains("\\linit\\boot.wim"));
        assert!(!winpe_cmd.contains("linit_pe"));
        assert!(winpe_cmd.contains("!WIN_DRV!\\_linit_drv_stage"));
        assert!(!winpe_cmd.contains("X:\\_drv_stage"));
        assert!(winpe_cmd.contains("_drv_seen.txt"));
        assert!(winpe_cmd.contains("/Add-Driver"));
        assert!(winpe_cmd.contains("/ForceUnsigned"));
        assert!(winpe_cmd.contains("bcdboot.exe !WIN_DRV!\\Windows /s !SYS_DRV! /f !FW_MODE!"));
        assert!(winpe_cmd.contains("/nt60 !SYS_DRV! /mbr"));
        assert!(winpe_cmd.contains("rmdir /s /q \"!SYS_DRV!\\linit\""));
    }

    #[test]
    fn test_linux_cloud_image_cidata_compiler_and_streaming_flash_script() {
        let mut probe = probe_with_disk("/dev/nvme0n1", "x86_64", "UEFI");
        // 模拟 Live 环境主网卡带 .108 VLAN 后缀，验证 network-config 自动剥离 .108 且按真实 MAC 匹配
        probe.nics[0].name = "eth0.108".into();
        probe.nics[0].mac = "AA:BB:CC:DD:EE:01".into();

        let plan = BatchInitPlan {
            enable_clone_dedup: false,
            clone_dedup: None,
            enable_mirror: true,
            mirror: Some(MirrorSwitchReq {
                mirror_id: "tuna".into(),
                custom_base_url: None,
                use_https: true,
                configure_epel: false,
                refresh_cache: false,
            }),
            enable_baseline: true,
            baseline: Some(BaselineConfigReq {
                timezone: Some("Asia/Shanghai".into()),
                enable_ntp: true,
                ntp_server: None,
                packages: vec!["qemu-guest-agent".into(), "htop".into()],
                remove_packages: vec![],
                purge_package_configs: false,
                disable_firewall: false,
                firewall_allow_ports: vec![],
                selinux_target: "keep".into(),
                swap_action: "keep".into(),
                swap_size_mb: 0,
                optimize_limits_nofile: false,
                enable_bbr: false,
                enable_ipv4_forward: false,
                disable_sleep_suspend: false,
                limit_journal_size: false,
                cpu_governor: "keep".into(),
                custom_post_script: None,
            }),
            enable_create_user: true,
            create_user: Some(UserCreateReq {
                username: "ops".into(),
                password: "OpsPassword!99".into(),
                shell: "/bin/bash".into(),
                create_home: true,
                grant_sudo: true,
                nopasswd_sudo: true,
            }),
            enable_change_root_pwd: false,
            root_new_password: None,
            enable_change_user_pwd: false,
            change_user_pwd: None,
            enable_modify_user: false,
            modify_user: None,
            enable_delete_user: false,
            delete_user: None,
            enable_ssh_key: false,
            ssh_key: None,
            enable_sshd_policy_only: false,
            sshd_password_auth: "keep".into(),
            sshd_permit_root: "keep".into(),
            enable_hostname: false,
            hostname: None,
            enable_mdns: false,
            mdns: None,
            enable_ip_change: false,
            ip_config: None,
            enable_boot_script: false,
            boot_script: None,
            enable_firewall_mgmt: false,
            firewall_mgmt: None,
            enable_storage_mgmt: false,
            storage_mgmt: None,
            target_os_family: crate::models::OsFamily::Linux,
            windows_plan: None,
            esxi_plan: None,
        };
        let req = BareMetalInstallReq {
            target_disk: "/dev/nvme0n1".into(),
            root_size_percent: 100,
            target_hostname: Some("rocky9-cloud".into()),
            admin_password: Some("RootCloud@2026!".into()),
            static_ip_cidr: Some("10.20.30.40/24".into()),
            static_gateway: Some("10.20.30.1".into()),
            static_dns: vec!["223.5.5.5".into()],
            persist_vlan_id: Some(108),
            linux_cloud_image_path: Some("C:\\images\\Rocky-9-GenericCloud.raw.xz".into()),
            prefer_token_http: true,
            auto_reboot: true,
            ..Default::default()
        };

        // 验证 yaml_quote 严格转义 \r / \n / \t
        assert_eq!(yaml_quote("a\rb\nc\td"), "\"a\\rb\\nc\\td\"");

        // 多行公钥拆分为独立 YAML 列表项，去除冲突 groups: [sudo, wheel]
        let multi_keys = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICloud1 cloud1@ops\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICloud2 cloud2@ops\n";
        let seed = compile_cloud_init_nocloud(&req, &probe, Some(&plan), Some(multi_keys)).unwrap();
        assert!(seed.meta_data.contains("local-hostname: rocky9-cloud"));
        assert!(seed.user_data.starts_with("#cloud-config\n"));
        assert!(seed.user_data.contains("name: ops"));
        assert!(!seed.user_data.contains("groups: [sudo, wheel]"));
        assert!(seed.user_data.contains("sudo: ALL=(ALL) NOPASSWD:ALL"));
        assert!(seed.user_data.contains("$6$"));
        assert!(seed.user_data.contains("- \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICloud1 cloud1@ops\""));
        assert!(seed.user_data.contains("- \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICloud2 cloud2@ops\""));
        assert!(seed.user_data.contains("qemu-guest-agent"));
        assert!(seed.user_data.contains("mirrors.tuna.tsinghua.edu.cn"));
        assert!(seed.network_config.contains("version: 2"));
        assert!(seed.network_config.contains("macaddress: \"aa:bb:cc:dd:ee:01\""));
        assert!(!seed.network_config.contains("eth0.108.108"));
        assert!(seed.network_config.contains("vlans:"));
        assert!(seed.network_config.contains("id: 108"));
        assert!(seed.network_config.contains("10.20.30.40/24"));
        assert!(seed.network_config.contains("via: 10.20.30.1"));

        let transport = DualModeTransportUrls {
            direct_http_base: Some("http://192.168.1.2:55555/token/xyz".into()),
            reverse_http_base: Some("http://127.0.0.1:18850".into()),
            iso_mountpoint: "/mnt/linux-init-iso".into(),
            prefer_token_http: true,
        };
        let xz_script = build_cloud_image_install_script(
            &probe,
            &req,
            &transport,
            "Rocky-9-GenericCloud.raw.xz",
            &seed,
        )
        .unwrap();
        // 校验 xz 退出码、双 Fix 修 GPT、差集/CIDATA 名称匹配绝不盲取尾行（不误格 Ubuntu/Debian p15 EFI！）、仅扩容不缩小
        assert!(xz_script.contains("(xz -dc; echo $? > \"$_DEC_F\") | dd of=\"$TARGET_DISK\""));
        assert!(xz_script.contains("_DEC_RC"));
        assert!(xz_script.contains("printf 'Fix\\nFix\\n' | parted"));
        assert!(xz_script.contains("BEFORE_PNUMS"));
        assert!(xz_script.contains("$6==\"CIDATA\""));
        assert!(!xz_script.contains("last=$1"));
        assert!(xz_script.contains("TARGET_END_MIB\" -gt \"$CURRENT_ROOT_END_MIB"));
        assert!(xz_script.contains("mkfs.vfat -n CIDATA"));
        assert!(xz_script.contains("/mnt/linit_cidata/meta-data"));
        assert!(xz_script.contains("/mnt/linit_cidata/user-data"));
        assert!(xz_script.contains("/mnt/linit_cidata/network-config"));
        assert!(xz_script.contains("growpart"));

        let qcow_script = build_cloud_image_install_script(
            &probe,
            &req,
            &transport,
            "Rocky-9-GenericCloud.qcow2",
            &seed,
        )
        .unwrap();
        assert!(qcow_script.contains("TMP_AVAIL_BYTES"));
        assert!(qcow_script.contains("qemu-img convert -p -O raw"));
    }

    #[test]
    fn test_linux_rhel_squashfs_block_kickstart_and_ubuntu_arm64_fixes() {
        let probe_x64 = probe_with_disk("/dev/nvme0n1", "x86_64", "UEFI");
        let rocky_iso = IsoInspectResult {
            file_path: "Rocky-9.4.iso".into(),
            file_name: "Rocky-9.4.iso".into(),
            size_bytes: 2_000_000_000,
            volume_id: "Rocky-9-4".into(),
            distro_id: "rocky".into(),
            distro_pretty_name: "Rocky Linux 9.4".into(),
            arch: "x86_64".into(),
            installer_engine: "squashfs_direct".into(),
            squashfs_paths: vec!["/LiveOS/squashfs.img".into()],
            kernel_path: "/images/pxeboot/vmlinuz".into(),
            initrd_path: "/images/pxeboot/initrd.img".into(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
            os_family: "linux".into(),
            editions: vec![],
        };
        let req = BareMetalInstallReq {
            target_disk: "/dev/nvme0n1".into(),
            root_size_percent: 100,
            root_fstype: "ext4".into(),
            ..Default::default()
        };
        assert!(is_rhel_family_squashfs_forbidden(&rocky_iso));
        // 严禁将 Rocky LiveOS/squashfs.img 路由进 squashfs_direct！
        assert!(build_squashfs_install_script(&probe_x64, &rocky_iso, &req, "/mnt/iso", "").is_err());

        // Kickstart 不得包含 rootpw --lock，且兼容 UEFI/BIOS (reqpart --add-boot)
        let ks = build_kickstart_cfg_full(
            "/dev/nvme0n1",
            "xfs",
            2048,
            "#!/bin/sh\necho ok",
            Some("Rocky@2026!"),
            None,
            Some("http://192.168.1.2:55555/token/tok/iso"),
        );
        assert!(!ks.contains("rootpw --lock"));
        assert!(ks.contains("rootpw --iscrypted $6$"));
        assert!(ks.contains("reqpart --add-boot"));
        assert!(ks.contains("url --url=\"http://192.168.1.2:55555/token/tok/iso\""));

        // Preseed 必须包含 root-password-crypted，防止交互挂起
        let preseed = build_preseed_cfg_with_password("/dev/nvme0n1", "#!/bin/sh\necho ok", Some("Deb@2026!"));
        assert!(preseed.contains("d-i passwd/root-password-crypted password $6$"));

        // Ubuntu 26.04 主版本 >= 24 必须正确识别 DEB822
        let resolute_iso = IsoInspectResult {
            file_path: "ubuntu-26.04-live-server-amd64.iso".into(),
            file_name: "ubuntu-26.04-live-server-amd64.iso".into(),
            size_bytes: 2_000_000_000,
            volume_id: "Ubuntu-Server 26.04 LTS".into(),
            distro_id: "ubuntu".into(),
            distro_pretty_name: "Ubuntu 26.04 LTS".into(),
            arch: "x86_64".into(),
            installer_engine: "squashfs_direct".into(),
            squashfs_paths: vec!["/casper/ubuntu-server-minimal.squashfs".into()],
            kernel_path: "/casper/vmlinuz".into(),
            initrd_path: "/casper/initrd".into(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
            os_family: "linux".into(),
            editions: vec![],
        };
        let synth26 = synthesize_target_probe(&resolute_iso, &probe_x64, None);
        assert_eq!(synth26.version_id, "26.04");
        assert!(synth26.apt_deb822, "Ubuntu >= 24 (including 26.04) MUST enable apt_deb822");

        // Ubuntu 22.04 ARM64 squashfs_direct：不写死 noble、不覆盖 /casper/initrd、重建 initramfs、清理 Live 包、.autorelabel、BOOTAA64.EFI、BusyBox 兼容 linit_sort_ver、无全局 swapoff -a、支持 HTTP apt 源
        let probe_arm = probe_with_disk("/dev/nvme0n1", "aarch64", "UEFI");
        let jammy_iso = IsoInspectResult {
            file_path: "ubuntu-22.04.5-live-server-arm64.iso".into(),
            file_name: "ubuntu-22.04.5-live-server-arm64.iso".into(),
            size_bytes: 2_000_000_000,
            volume_id: "Ubuntu-Server 22.04.5 LTS arm64".into(),
            distro_id: "ubuntu".into(),
            distro_pretty_name: "Ubuntu 22.04.5 LTS".into(),
            arch: "aarch64".into(),
            installer_engine: "squashfs_direct".into(),
            squashfs_paths: vec!["/casper/ubuntu-server-minimal.squashfs".into()],
            kernel_path: "/casper/vmlinuz".into(),
            initrd_path: "/casper/initrd".into(),
            boot_bios: false,
            boot_uefi: true,
            detail: String::new(),
            os_family: "linux".into(),
            editions: vec![],
        };
        let synth = synthesize_target_probe(&jammy_iso, &probe_arm, None);
        assert_eq!(synth.version_id, "22.04");
        assert_eq!(synth.ubuntu_codename, "jammy");
        assert!(!synth.apt_deb822);

        let bundle = build_chroot_init_bundle(&jammy_iso, &probe_arm, None, None, None).unwrap();
        assert!(bundle.contains("REAL_CODENAME"));

        let sfs_script =
            build_squashfs_install_script(&probe_arm, &jammy_iso, &req, "/mnt/linux-init-iso", &bundle)
                .unwrap();
        assert!(!sfs_script.contains("initrd.img-installed"));
        assert!(!sfs_script.contains("swapoff -a"));
        assert!(!sfs_script.contains("| sort -V |"));
        assert!(sfs_script.contains("linit_sort_ver"));
        assert!(sfs_script.contains("HTTP_APT_URL=\"${ACTIVE_HTTP_BASE}/iso\""));
        assert!(sfs_script.contains("update-initramfs -c -k all"));
        assert!(sfs_script.contains("touch /mnt/os_target/.autorelabel"));
        assert!(sfs_script.contains("99-disable-network-config.cfg"));
        assert!(sfs_script.contains("apt-get purge -y casper"));
        assert!(sfs_script.contains("BOOTAA64.EFI"));
    }

    #[test]
    fn test_esxi_fixed_disk_flag_pre_fingerprint_legacy_cpu_and_bios_guard() {
        let req = BareMetalInstallReq {
            target_disk: "/dev/nvme0n1".into(),
            admin_password: Some("Esxi@2026Strong!".into()),
            target_hostname: Some("esxi8-prod.lab".into()),
            enable_ssh_on_target: true,
            inject_ssh_pubkey: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsxiKey esxi@ops".into()),
            persist_vlan_id: Some(210),
            esxi_allow_legacy_cpu: true,
            auto_reboot: true,
            ..Default::default()
        };

        let fp = EsxiTargetDiskFingerprint {
            linux_dev: "/dev/nvme0n1".into(),
            size_bytes: 512_110_190_592,
            wwn: "eui.0025385c11501234".into(),
            serial: "S64GNS0R123456;rm -rf /".into(),
        };
        let ks = build_esxi_ks_cfg_with_target(&req, req.inject_ssh_pubkey.as_deref(), true, None, Some(&fp));
        // 1. reboot 必须位于 %pre --interpreter=busybox 之前的主段指令区（根除无限重启死循环！）
        let reboot_pos = ks.find("\nreboot\n").expect("KS.CFG must contain main-section reboot");
        let pre_pos = ks
            .find("%pre --interpreter=busybox")
            .expect("KS.CFG must contain %pre section");
        assert!(
            reboot_pos < pre_pos,
            "ESXi KS.CFG `reboot` directive MUST precede `%pre --interpreter=busybox`!"
        );
        // 2. 分区跳过过滤保留 mpx.vmhba0:C0:T0:L0 整盘、扇区数无 awk 科学计数法、无不存在的 base64、$5=="Up"
        assert!(ks.contains("*:[0-9]|*:[0-9][0-9]|*:[0-9][0-9][0-9]|vml.*) continue ;;"));
        assert!(!ks.contains("*:*|vml.*) continue ;;"));
        assert!(ks.contains("awk 'NR==2 {printf \"%.0f\\n\", $4}'"));
        assert!(!ks.contains("$1 * $2 * $3"));
        assert!(ks.contains("cat << 'KEYEOF' > /etc/ssh/keys-root/authorized_keys"));
        assert!(ks.contains("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsxiKey esxi@ops"));
        assert!(!ks.contains("base64 -d"));
        assert!(ks.contains("$5==\"Up\""));
        // 3. 序列号已清洗危险字符，修正 --disk= 且移除全局 ||
        assert!(ks.contains("install --disk=${BN} --overwritevmfs"));
        assert!(!ks.contains("install --drive="));
        assert!(!ks.contains("|| esxcli storage filesystem list"));
        assert!(ks.contains("eui.0025385c11501234"));
        assert!(!ks.contains(";rm -rf /"));
        assert!(ks.contains("512110190592"));
        assert!(ks.contains("esxcli storage filesystem unmount -l ESXI_STAGE"));
        assert!(ks.contains("esxcli network nic list"));
        assert!(ks.contains("rootpw --iscrypted $6$"));
        assert!(ks.trim_end().ends_with("/sbin/auto-backup.sh"));

        // 4. boot.cfg 保留 OEM kernelopt 并注入 allowLegacyCPU=true
        let oem_bc = "bootstate=0\ntitle=Dell Customized ESXi 8.0\nkernel=/b.b00\nkernelopt=runweasel cdromBoot systemMediaSize=small ignoreHeadless=TRUE\nmodules=/jumpstrt.gz --- /s.vgz\n";
        let out_bc = build_esxi_boot_cfg_with_options(
            oem_bc,
            None,
            "ks=file:///ks_init.cfg",
            true,
            true,
        );
        assert!(out_bc.contains("systemMediaSize=small"));
        assert!(out_bc.contains("ignoreHeadless=TRUE"));
        assert!(out_bc.contains("ks=file:///ks_init.cfg"));
        assert!(out_bc.contains("allowLegacyCPU=true"));
        assert!(!out_bc.contains("cdromBoot"));
        assert!(out_bc.contains("ks_init.tgz"));

        // 5. Legacy BIOS 前置明确拦截
        let bios_probe = probe_with_disk("/dev/sda", "x86_64", "BIOS");
        let bios_req = BareMetalInstallReq {
            target_disk: "/dev/sda".into(),
            ..req.clone()
        };
        let err = build_esxi_install_script(&bios_probe, &bios_req, "/mnt/iso", &ks).unwrap_err();
        assert!(err.contains("Legacy BIOS") && err.contains("UEFI"));

        // 6. UEFI 正常生成脚本，且包含硬件指纹清洗、while IFS= read -r 遍历与 allowLegacyCPU
        let uefi_probe = probe_with_disk("/dev/nvme0n1", "x86_64", "UEFI");
        let ok_script = build_esxi_install_script(&uefi_probe, &req, "/mnt/iso", &ks).unwrap();
        assert!(ok_script.contains("TARGET_WWN="));
        assert!(ok_script.contains("TARGET_SERIAL="));
        assert!(ok_script.contains("tr -cd 'A-Za-z0-9._-'"));
        assert!(ok_script.contains("while IFS= read -r REL; do"));
        assert!(ok_script.contains("ALLOW_LEGACY_CPU=1"));
        assert!(ok_script.contains("allowLegacyCPU=true"));
    }

    #[test]
    fn test_select_install_ssh_key_spec_ecosystem_isolation_and_portable_sentinel() {
        use crate::models::{EsxiInitPlan, OsFamily, SshKeySetupReq, WindowsInitPlan};

        let mk_key = |path: &str| SshKeySetupReq {
            target_username: "root".into(),
            auto_generate_key: false,
            private_key_path: Some(path.into()),
            passphrase: None,
            generate_algorithm: "ed25519".into(),
            generate_key_name: None,
            overwrite_authorized_keys: false,
            upload_private_key_to_remote: false,
            write_local_ssh_config: false,
            local_ssh_alias: None,
            disable_password_login: false,
            permit_root_login: "keep".into(),
        };
        let base_iso = |os_fam: &str, eng: &str| IsoInspectResult {
            file_path: "test.iso".into(),
            file_name: "test.iso".into(),
            size_bytes: 0,
            volume_id: "TEST".into(),
            distro_id: os_fam.into(),
            distro_pretty_name: os_fam.into(),
            arch: "x86_64".into(),
            installer_engine: eng.into(),
            squashfs_paths: vec![],
            kernel_path: String::new(),
            initrd_path: String::new(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
            os_family: os_fam.into(),
            editions: vec![],
        };

        let mut plan = BatchInitPlan {
            enable_clone_dedup: false,
            clone_dedup: None,
            enable_mirror: false,
            mirror: None,
            enable_baseline: false,
            baseline: None,
            enable_create_user: false,
            create_user: None,
            enable_change_root_pwd: false,
            root_new_password: None,
            enable_change_user_pwd: false,
            change_user_pwd: None,
            enable_modify_user: false,
            modify_user: None,
            enable_delete_user: false,
            delete_user: None,
            enable_ssh_key: true,
            ssh_key: Some(mk_key("C:\\keys\\linux_default")),
            enable_sshd_policy_only: false,
            sshd_password_auth: "keep".into(),
            sshd_permit_root: "keep".into(),
            enable_hostname: false,
            hostname: None,
            enable_mdns: false,
            mdns: None,
            enable_ip_change: false,
            ip_config: None,
            enable_boot_script: false,
            boot_script: None,
            enable_firewall_mgmt: false,
            firewall_mgmt: None,
            enable_storage_mgmt: false,
            storage_mgmt: None,
            target_os_family: OsFamily::Windows,
            windows_plan: Some(WindowsInitPlan {
                enable_ssh_key: false,
                ssh_key: Some(mk_key("[vault:portable_ed25519]")),
                ..Default::default()
            }),
            esxi_plan: Some(EsxiInitPlan {
                enable_ssh_key: true,
                ssh_key: Some(mk_key("[memory:portable_ed25519]")),
                ..Default::default()
            }),
        };

        let win_iso = base_iso("windows", "windows_unattend");
        let esxi_iso = base_iso("esxi", "esxi_kickstart");
        let linux_iso = base_iso("ubuntu", "squashfs_direct");

        // 1. Windows 生态未勾选 enable_ssh_key 时必须返回 None，绝不被 Linux 顶层 plan.ssh_key 劫持！
        assert!(select_install_ssh_key_spec(&plan, &win_iso, false).is_none());

        // 2. Windows 生态勾选 enable_ssh_key 后返回 windows_plan.ssh_key（且支持便携哨兵识别）
        plan.windows_plan.as_mut().unwrap().enable_ssh_key = true;
        let win_sk = select_install_ssh_key_spec(&plan, &win_iso, false).unwrap();
        assert_eq!(win_sk.private_key_path.as_deref(), Some("[vault:portable_ed25519]"));
        assert!(crate::ssh::keys::is_portable_key_sentinel(
            win_sk.private_key_path.as_deref().unwrap()
        ));

        // 3. ESXi 生态精确返回 esxi_plan.ssh_key（绝不被 Linux plan.ssh_key 劫持）
        plan.target_os_family = OsFamily::Esxi;
        let esxi_sk = select_install_ssh_key_spec(&plan, &esxi_iso, false).unwrap();
        assert_eq!(esxi_sk.private_key_path.as_deref(), Some("[memory:portable_ed25519]"));
        assert!(crate::ssh::keys::is_portable_key_sentinel(
            esxi_sk.private_key_path.as_deref().unwrap()
        ));

        // 4. Linux 生态仅在 enable_ssh_key == true 时返回 plan.ssh_key
        plan.target_os_family = OsFamily::Linux;
        assert_eq!(
            select_install_ssh_key_spec(&plan, &linux_iso, false)
                .and_then(|k| k.private_key_path.as_deref()),
            Some("C:\\keys\\linux_default")
        );
        plan.enable_ssh_key = false;
        assert!(select_install_ssh_key_spec(&plan, &linux_iso, false).is_none());
    }

    #[test]
    fn test_gate_p1_2_windows_wimlib_apply_fail_closed_proc_mounts_guard() {
        let probe = probe_with_disk("/dev/nvme0n1", "x86_64", "UEFI");
        let inspected = IsoInspectResult {
            file_path: "Win11.iso".into(),
            file_name: "Win11.iso".into(),
            size_bytes: 5_000_000_000,
            volume_id: "WIN11".into(),
            distro_id: "windows".into(),
            distro_pretty_name: "Windows 11 Pro".into(),
            arch: "x86_64".into(),
            installer_engine: "windows_unattend".into(),
            squashfs_paths: vec![],
            kernel_path: String::new(),
            initrd_path: String::new(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
            os_family: "windows".into(),
            editions: vec![OsEditionEntry {
                index: 1,
                name: "Windows 11 Pro".into(),
                display_name: "Windows 11 Pro".into(),
                default_lang: "zh-CN".into(),
            }],
        };
        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            target_disk: "/dev/nvme0n1".into(),
            windows_edition_index: Some(1),
            admin_password: Some("Win11@Strong!".into()),
            target_hostname: Some("WIN11-GATE".into()),
            ..Default::default()
        };
        let (xml, ps1) = build_windows_autounattend_xml(&req, &inspected, 0, None, None).unwrap();
        let transport = DualModeTransportUrls {
            direct_http_base: Some("http://192.168.1.2:55555/token/abc".into()),
            reverse_http_base: Some("http://127.0.0.1:18810".into()),
            iso_mountpoint: "/mnt/linux-init-iso".into(),
            prefer_token_http: true,
        };
        let script = build_windows_zero_hole_install_script(
            &probe,
            &req,
            &inspected,
            &transport,
            &xml,
            &ps1,
            None,
            Some(b"regf_stub"),
            Some(b"regf_stub"),
        )
        .unwrap();

        let guard_pos = script
            .find("P_OS_REAL=$(readlink -f \"$P_OS\"")
            .expect("must resolve canonical $P_OS before raw block apply");
        let check_pos = script
            .find("if awk -v d1=\"$P_OS\" -v d2=\"$P_OS_REAL\" '$1==d1 || $1==d2 {found=1} END {exit !found}' /proc/mounts")
            .expect("must perform fail-closed /proc/mounts recheck");
        let apply_pos = script
            .find("wimlib-imagex apply \"$APPLY_SRC\" \"$EDITION_IDX\" \"$P_OS\"")
            .expect("must contain wimlib-imagex apply");
        assert!(guard_pos < check_pos && check_pos < apply_pos);
        let guard_slice = &script[check_pos..apply_pos];
        assert!(guard_slice.contains("exit 1"));
    }
}
