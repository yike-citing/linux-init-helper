use crate::models::{BaselineConfigReq, CloneDedupReq, HostProbeInfo};
use crate::ops::shell_util::sh_quote;
use crate::ssh::ActiveSshSession;
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};

/// 严格校验 IANA 时区名称（正则语义 `^[A-Za-z0-9_+.-]+(/[A-Za-z0-9_+.-]+){0,2}$`，严禁路径穿越与 Shell 元字符）
pub fn validate_timezone(raw: &str) -> Result<String, String> {
    let tz = raw.trim();
    if tz.is_empty() || tz.len() > 64 {
        return Err(format!("时区名称长度需在 1~64 之间: '{}'", raw));
    }
    if tz.starts_with('/') || tz.ends_with('/') || tz.contains("..") {
        return Err(format!("无效的时区路径（禁止前导/尾部斜杠或 ..）: '{}'", raw));
    }
    let segs: Vec<&str> = tz.split('/').collect();
    if segs.is_empty() || segs.len() > 3 {
        return Err(format!("时区层级不合法（最多 3 段，如 Asia/Shanghai）: '{}'", raw));
    }
    for seg in segs {
        if seg.is_empty() || seg.starts_with('.') || seg.starts_with('-') {
            return Err(format!("时区段非法: '{}'", raw));
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-' | '.'))
        {
            return Err(format!("时区包含非法字符: '{}'", raw));
        }
    }
    Ok(tz.to_string())
}

fn validate_ntp_server(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return Err(format!("NTP 服务器地址长度不合法: '{}'", raw));
    }
    if s.starts_with('-') {
        return Err(format!(
            "安全拦截：NTP 服务器地址禁止以 '-' 开头（防参数选项注入）: '{}'",
            raw
        ));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(format!("NTP 服务器地址包含非法字符: '{}'", raw));
    }
    Ok(s.to_string())
}

/// 严格校验基线放行端口列表：仅允许 `tcp`/`udp` 协议白名单与 `1..=65535` 数值端口（或合法端口段）
pub fn validate_firewall_allow_ports(ports: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for raw in ports {
        let ps = raw.trim();
        if ps.is_empty() {
            continue;
        }
        let (port_part, proto_part) = if let Some((p, pr)) = ps.split_once('/') {
            (p.trim(), pr.trim().to_ascii_lowercase())
        } else {
            (ps, "tcp".to_string())
        };
        if !matches!(proto_part.as_str(), "tcp" | "udp") {
            return Err(format!(
                "防火墙放行端口协议仅允许 tcp 或 udp（拒绝 '{}'）",
                ps
            ));
        }
        if let Some((a_s, b_s)) = port_part.split_once('-').or_else(|| port_part.split_once(':')) {
            let a: u16 = a_s
                .trim()
                .parse()
                .map_err(|_| format!("无效的起始端口号: '{}'", ps))?;
            let b: u16 = b_s
                .trim()
                .parse()
                .map_err(|_| format!("无效的结束端口号: '{}'", ps))?;
            if a == 0 || b == 0 || a >= b {
                return Err(format!("端口范围需满足 1 <= start < end <= 65535: '{}'", ps));
            }
            out.push((format!("{}-{}", a, b), proto_part));
        } else {
            let p: u16 = port_part
                .parse()
                .map_err(|_| format!("无效的端口号（需为 1~65535 整数）: '{}'", ps))?;
            if p == 0 {
                return Err(format!("端口号不能为 0: '{}'", ps));
            }
            out.push((p.to_string(), proto_part));
        }
    }
    Ok(out)
}

/// 生成克隆主机去重脚本（重置 machine-id 防 DHCP 撞 IP、重新生成 SSH Host Keys、清理克隆残留历史）
pub fn build_clone_dedup_script(req: &CloneDedupReq) -> String {
    let mut lines = vec!["set -e".to_string()];

    if req.reset_machine_id {
        lines.push(
            "OLD_MID=$(cat /etc/machine-id 2>/dev/null || echo none)\n\
rm -f /etc/machine-id /var/lib/dbus/machine-id\n\
if command -v systemd-machine-id-setup >/dev/null 2>&1; then\n\
  systemd-machine-id-setup\n\
elif command -v dbus-uuidgen >/dev/null 2>&1; then\n\
  dbus-uuidgen --ensure=/etc/machine-id\n\
else\n\
  cat /proc/sys/kernel/random/uuid | tr -d '-' > /etc/machine-id\n\
fi\n\
chmod 444 /etc/machine-id\n\
if [ -d /var/lib/dbus ]; then\n\
  ln -sf /etc/machine-id /var/lib/dbus/machine-id 2>/dev/null || cp -f /etc/machine-id /var/lib/dbus/machine-id || true\n\
fi\n\
NEW_MID=$(cat /etc/machine-id 2>/dev/null || echo unknown)\n\
echo \"machine-id 已重置: $OLD_MID -> $NEW_MID\""
                .to_string(),
        );
    }

    if req.regenerate_ssh_host_keys {
        lines.push(
            "if [ -f /etc/ssh/sshd_config ] && command -v ssh-keygen >/dev/null 2>&1; then\n\
  mkdir -p /etc/ssh/initbackup_hostkeys\n\
  cp -a /etc/ssh/ssh_host_* /etc/ssh/initbackup_hostkeys/ 2>/dev/null || true\n\
  rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub\n\
  ssh-keygen -A\n\
  if sshd -t 2>/dev/null; then\n\
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service sshd reload 2>/dev/null || rc-service sshd reload 2>/dev/null || true\n\
  fi\n\
  echo 'OpenSSH 服务端主机密钥 (Host Keys) 已重新生成并平滑重载'\n\
elif [ -d /etc/dropbear ] && command -v dropbearkey >/dev/null 2>&1; then\n\
  rm -f /etc/dropbear/dropbear_*_host_key\n\
  dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key >/dev/null 2>&1 || true\n\
  dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key >/dev/null 2>&1 || true\n\
  dropbearkey -t ecdsa -f /etc/dropbear/dropbear_ecdsa_host_key >/dev/null 2>&1 || true\n\
  /etc/init.d/dropbear restart >/dev/null 2>&1 || /etc/init.d/S50dropbear restart >/dev/null 2>&1 || true\n\
  echo 'Dropbear 服务端主机密钥已重新生成'\n\
fi"
                .to_string(),
        );
    }

    if req.expand_rootfs {
        lines.push(
            "if command -v raspi-config >/dev/null 2>&1; then\n\
  raspi-config --expand-rootfs >/dev/null 2>&1 || true\n\
  echo '已调用 raspi-config 自动扩容根分区'\n\
else\n\
  ROOT_DEV=$(awk '$2==\"/\" {print $1; exit}' /proc/mounts)\n\
  if echo \"$ROOT_DEV\" | grep -qE '^/dev/(mmcblk[0-9]+p[0-9]+|nvme[0-9]+n[0-9]+p[0-9]+|sd[a-z]+[0-9]+|vd[a-z]+[0-9]+)$'; then\n\
    if echo \"$ROOT_DEV\" | grep -qE 'p[0-9]+$'; then\n\
      DISK=$(echo \"$ROOT_DEV\" | sed -E 's/p[0-9]+$//')\n\
      PART=$(echo \"$ROOT_DEV\" | sed -E 's/^.*p([0-9]+)$/\\1/')\n\
    else\n\
      DISK=$(echo \"$ROOT_DEV\" | sed -E 's/[0-9]+$//')\n\
      PART=$(echo \"$ROOT_DEV\" | sed -E 's/^.*([0-9]+)$/\\1/')\n\
    fi\n\
    if command -v growpart >/dev/null 2>&1; then\n\
      growpart \"$DISK\" \"$PART\" >/dev/null 2>&1 || true\n\
    elif command -v parted >/dev/null 2>&1; then\n\
      parted -s \"$DISK\" resizepart \"$PART\" 100% >/dev/null 2>&1 || true\n\
    fi\n\
    resize2fs \"$ROOT_DEV\" >/dev/null 2>&1 || xfs_growfs / >/dev/null 2>&1 || true\n\
    echo \"已对 $ROOT_DEV 执行 SD/eMMC/磁盘根分区自动扩容\"\n\
  else\n\
    echo \"提示: 当前根设备 ($ROOT_DEV) 非标准块分区或为 OverlayFS，跳过扩容\"\n\
  fi\n\
fi"
                .to_string(),
        );
    }

    if req.clean_history_and_logs {
        lines.push(
            "rm -f /etc/udev/rules.d/70-persistent-net.rules 2>/dev/null || true\n\
: > /root/.bash_history 2>/dev/null || true\n\
for h in /home/*/.bash_history; do [ -f \"$h\" ] && : > \"$h\" || true; done\n\
if command -v journalctl >/dev/null 2>&1; then\n\
  journalctl --rotate >/dev/null 2>&1 || true\n\
  journalctl --vacuum-time=1s >/dev/null 2>&1 || true\n\
fi\n\
echo '已清理克隆模板残留网卡 udev 规则、历史记录与旧日志归档'"
                .to_string(),
        );
    }

    if lines.len() == 1 {
        lines.push("echo '未勾选克隆去重子项'".to_string());
    }
    lines.join("\n")
}

/// 仅执行时区与时间立即校准（供编排器在换 HTTPS 源前优先调用，防止无电池开发板/快照机因时间滞后报证书错误）
pub fn build_timezone_ntp_script(req: &BaselineConfigReq) -> Result<String, String> {
    let mut lines = vec!["set -e".to_string()];

    if let Some(tz) = &req.timezone {
        if !tz.trim().is_empty() {
            let tz_clean = validate_timezone(tz)?;
            let tz_q = sh_quote(&tz_clean);
            lines.push(format!(
                "TZ_VAL={tz}\n\
if command -v timedatectl >/dev/null 2>&1; then\n\
  timedatectl set-timezone \"$TZ_VAL\" || ln -sf \"/usr/share/zoneinfo/$TZ_VAL\" /etc/localtime\n\
elif command -v uci >/dev/null 2>&1 && [ -f /etc/config/system ]; then\n\
  uci set system.@system[0].zonename=\"$TZ_VAL\"\n\
  [ \"$TZ_VAL\" = 'Asia/Shanghai' ] && uci set system.@system[0].timezone='CST-8' || true\n\
  uci commit system\n\
  /etc/init.d/system reload 2>/dev/null || true\n\
elif [ -f \"/usr/share/zoneinfo/$TZ_VAL\" ]; then\n\
  ln -sf \"/usr/share/zoneinfo/$TZ_VAL\" /etc/localtime\n\
  printf '%s\\n' \"$TZ_VAL\" > /etc/timezone\n\
fi\n\
echo \"系统时区已设置为: $(date '+%Z (%z)')\"",
                tz = tz_q
            ));
        }
    }

    if req.enable_ntp {
        let ntp_raw = req
            .ntp_server
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("ntp.aliyun.com");
        let ntp_clean = validate_ntp_server(ntp_raw)?;
        let ntp_q = sh_quote(&ntp_clean);

        lines.push(format!(
            "NTP_SRV={ntp}\n\
# 若系统时间严重滞后（小于 2025 年），先尝试用 HTTP Date 头快速拉齐，防止 HTTPS 源 SSL 证书校验失败\n\
CUR_YEAR=$(date +%Y 2>/dev/null || echo 2026)\n\
if [ \"$CUR_YEAR\" -lt 2025 ] && command -v curl >/dev/null 2>&1; then\n\
  HTTP_DATE=$(curl -sI --connect-timeout 3 http://mirrors.aliyun.com 2>/dev/null | grep -i '^Date:' | cut -d' ' -f2- | tr -d '\\r')\n\
  [ -n \"$HTTP_DATE\" ] && date -s \"$HTTP_DATE\" >/dev/null 2>&1 || true\n\
fi\n\
if [ -f /etc/chrony.conf ] || [ -f /etc/chrony/chrony.conf ]; then\n\
  CHRONY_F=$([ -f /etc/chrony.conf ] && echo /etc/chrony.conf || echo /etc/chrony/chrony.conf)\n\
  if ! grep -Fq \"$NTP_SRV\" \"$CHRONY_F\"; then\n\
    sed -i \"1i server $NTP_SRV iburst\" \"$CHRONY_F\"\n\
  fi\n\
  if [ -d /run/systemd/system ]; then\n\
    systemctl enable --now chronyd >/dev/null 2>&1 || systemctl enable --now chrony >/dev/null 2>&1 || true\n\
  elif command -v rc-service >/dev/null 2>&1; then\n\
    rc-update add chronyd default >/dev/null 2>&1 || true\n\
    rc-service chronyd restart >/dev/null 2>&1 || true\n\
  else\n\
    service chronyd restart >/dev/null 2>&1 || /etc/init.d/chrony restart >/dev/null 2>&1 || true\n\
  fi\n\
  chronyc -a makestep >/dev/null 2>&1 || true\n\
elif [ -x /etc/init.d/sysntpd ] && command -v uci >/dev/null 2>&1; then\n\
  uci set system.ntp.enabled='1'\n\
  uci delete system.ntp.server 2>/dev/null || true\n\
  uci add_list system.ntp.server=\"$NTP_SRV\"\n\
  uci add_list system.ntp.server='ntp.tencent.com'\n\
  uci commit system\n\
  /etc/init.d/sysntpd enable >/dev/null 2>&1 || true\n\
  /etc/init.d/sysntpd restart >/dev/null 2>&1 || true\n\
elif [ -d /run/systemd/system ]; then\n\
  mkdir -p /etc/systemd/timesyncd.conf.d\n\
  printf '[Time]\\nNTP=%s ntp.tencent.com\\n' \"$NTP_SRV\" > /etc/systemd/timesyncd.conf.d/99-linux-init.conf\n\
  timedatectl set-ntp true >/dev/null 2>&1 || true\n\
  systemctl restart systemd-timesyncd >/dev/null 2>&1 || true\n\
elif command -v ntpd >/dev/null 2>&1 || command -v openntpd >/dev/null 2>&1; then\n\
  if [ -f /etc/ntp.conf ] && ! grep -Fq \"$NTP_SRV\" /etc/ntp.conf; then sed -i \"1i server $NTP_SRV iburst\" /etc/ntp.conf; fi\n\
  if [ -x /etc/rc.d/rc.ntpd ]; then\n\
    /etc/rc.d/rc.ntpd restart >/dev/null 2>&1 || true\n\
  else\n\
    service ntpd restart >/dev/null 2>&1 || ntpd -q -n -p \"$NTP_SRV\" >/dev/null 2>&1 || true\n\
  fi\n\
fi\n\
echo \"NTP 时间同步已启用 ($NTP_SRV)，当前时间: $(date '+%Y-%m-%d %H:%M:%S %Z')\"",
            ntp = ntp_q
        ));
    }

    Ok(lines.join("\n"))
}

/// 生成其余系统基线配置脚本（SELinux、Swap、文件句柄/BBR/IP转发、禁休眠、ARM 日志限额与 CPU 调频、自定义脚本）
/// 注：已彻底清除 Stage 5 中与独立模块 `firewall.rs` 冲突的旧防火墙覆写（防火墙全部统一由 `firewall.rs` 事务与 60s 死人开关管理）；
/// 仍严格校验 `firewall_allow_ports` 以阻断非法输入注入。
pub fn build_baseline_main_script(
    probe: &HostProbeInfo,
    req: &BaselineConfigReq,
    include_tz_ntp: bool,
) -> Result<String, String> {
    build_baseline_main_script_with_opts(probe, req, include_tz_ntp, true)
}

pub fn build_baseline_main_script_with_opts(
    probe: &HostProbeInfo,
    req: &BaselineConfigReq,
    include_tz_ntp: bool,
    skip_legacy_firewall: bool,
) -> Result<String, String> {
    // 无论是否跳过旧防火墙覆写，均强制校验 firewall_allow_ports 杜绝任何协议/端口命令注入
    let validated_ports = validate_firewall_allow_ports(&req.firewall_allow_ports)?;

    let mut lines = vec![
        "set -e".to_string(),
        "export DEBIAN_FRONTEND=noninteractive".to_string(),
    ];

    if probe.rootfs_readonly {
        lines.push("mount -o remount,rw / 2>/dev/null || true".to_string());
    }

    if include_tz_ntp && (req.timezone.is_some() || req.enable_ntp) {
        lines.push(build_timezone_ntp_script(req)?);
    }

    // Stage 5 中默认已由 firewall.rs 接管防火墙（skip_legacy_firewall = true），避免覆盖/破坏 Stage 4b 策略！
    if !skip_legacy_firewall && !req.disable_firewall && !validated_ports.is_empty() {
        for (port_num, proto) in &validated_ports {
            let norm = format!("{}/{}", port_num, proto);
            let norm_q = sh_quote(&norm);
            let num_q = sh_quote(port_num);
            let proto_q = sh_quote(proto);
            lines.push(format!(
                "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then ufw allow {p} || true; fi\n\
if systemctl is-active firewalld >/dev/null 2>&1; then firewall-cmd --permanent --add-port={p} || true; fi\n\
if command -v nft >/dev/null 2>&1 && nft list table inet linux_init_fw >/dev/null 2>&1; then\n\
  nft add rule inet linux_init_fw input {proto} dport {num} accept 2>/dev/null || true\n\
fi\n\
if [ -f /etc/config/firewall ] && command -v uci >/dev/null 2>&1; then\n\
  uci add firewall rule >/dev/null 2>&1 || true\n\
  uci set firewall.@rule[-1].name=\"Allow-{num}-{proto}\"\n\
  uci set firewall.@rule[-1].src='wan'\n\
  uci set firewall.@rule[-1].proto={proto_q}\n\
  uci set firewall.@rule[-1].dest_port={num_q}\n\
  uci set firewall.@rule[-1].target='ACCEPT'\n\
fi",
                p = norm_q,
                proto = proto,
                num = port_num,
                proto_q = proto_q,
                num_q = num_q
            ));
        }
        lines.push(
            "if systemctl is-active firewalld >/dev/null 2>&1; then firewall-cmd --reload || true; fi\n\
if [ -f /etc/config/firewall ] && command -v uci >/dev/null 2>&1; then uci commit firewall && /etc/init.d/firewall reload >/dev/null 2>&1 || true; fi"
                .to_string(),
        );
    }

    // 3. SELinux 状态配置
    match req.selinux_target.trim() {
        "permissive" => {
            lines.push(
                "if command -v setenforce >/dev/null 2>&1; then setenforce 0 >/dev/null 2>&1 || true; fi\n\
if [ -f /etc/selinux/config ]; then sed -i -E 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config; fi\n\
echo 'SELinux 已设置为 Permissive 模式'"
                    .to_string(),
            );
        }
        "disabled" => {
            lines.push(
                "if command -v setenforce >/dev/null 2>&1; then setenforce 0 >/dev/null 2>&1 || true; fi\n\
if [ -f /etc/selinux/config ]; then sed -i -E 's/^SELINUX=.*/SELINUX=disabled/' /etc/selinux/config; fi\n\
echo 'SELinux 已临时切换为 Permissive 并写入永久 Disabled（下次重启彻底关闭）'"
                    .to_string(),
            );
        }
        _ => {}
    }

    // 4. Swap 虚拟内存配置（采用 dd 创建，兼容 ext4 与 RHEL 默认 XFS 文件系统！）
    match req.swap_action.trim() {
        "disable" => {
            lines.push(
                "swapoff -a || true\n\
[ -f /etc/fstab ] && sed -i -E 's|^([^#].*\\sswap\\s+.*)|# [disabled-by-init-tool] \\1|' /etc/fstab\n\
rm -f /swapfile.init_tool 2>/dev/null || true\n\
echo '已关闭所有 Swap 分区并注释 /etc/fstab 挂载项'"
                    .to_string(),
            );
        }
        "create" => {
            let mb = req.swap_size_mb.clamp(256, 65536);
            lines.push(format!(
                "swapoff /swapfile >/dev/null 2>&1 || true\n\
rm -f /swapfile\n\
dd if=/dev/zero of=/swapfile bs=1M count={mb} status=none\n\
chmod 600 /swapfile\n\
mkswap /swapfile\n\
swapon /swapfile\n\
if [ -f /etc/fstab ] && ! grep -Eq '^/swapfile\\s+' /etc/fstab; then\n\
  echo '/swapfile none swap sw 0 0' >> /etc/fstab\n\
fi\n\
echo 'Swap 虚拟内存创建并启用完成 ({mb} MB)'",
                mb = mb
            ));
        }
        _ => {}
    }

    // 5. 文件描述符句柄限制 (ulimit / limits.d)
    if req.optimize_limits_nofile {
        let lim_content = "# Managed by LinuxInitTool\n* soft nofile 65535\n* hard nofile 65535\nroot soft nofile 65535\nroot hard nofile 65535\n* soft nproc 65535\n* hard nproc 65535\n";
        let b64 = B64.encode(lim_content.as_bytes());
        lines.push(format!(
            "mkdir -p /etc/security/limits.d\n\
printf '%s' '{}' | base64 -d > /etc/security/limits.d/99-linux-init.conf\n\
echo '已调优系统最大文件句柄限制 (nofile=65535)'",
            b64
        ));
    }

    // 6. 内核网络参数 (TCP BBR & IPv4 转发)
    if req.enable_bbr || req.enable_ipv4_forward {
        let mut sysctl_lines = vec!["# Managed by LinuxInitTool".to_string()];
        if req.enable_bbr {
            sysctl_lines.push("net.core.default_qdisc = fq".to_string());
            sysctl_lines.push("net.ipv4.tcp_congestion_control = bbr".to_string());
        }
        if req.enable_ipv4_forward {
            sysctl_lines.push("net.ipv4.ip_forward = 1".to_string());
        }
        let content = format!("{}\n", sysctl_lines.join("\n"));
        let b64 = B64.encode(content.as_bytes());
        lines.push(format!(
            "mkdir -p /etc/sysctl.d\n\
printf '%s' '{}' | base64 -d > /etc/sysctl.d/99-linux-init.conf\n\
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-linux-init.conf || true\n\
echo '内核 sysctl 网络参数已生效'",
            b64
        ));
    }

    // 7. 禁止自动休眠与合盖挂起
    if req.disable_sleep_suspend {
        lines.push(
            "systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null 2>&1 || true\n\
if [ -d /etc/systemd ]; then\n\
  mkdir -p /etc/systemd/logind.conf.d\n\
  printf '[Login]\\nHandleLidSwitch=ignore\\nHandleLidSwitchExternalPower=ignore\\nIdleAction=ignore\\n' > /etc/systemd/logind.conf.d/99-no-sleep.conf\n\
fi\n\
echo '已禁用系统自动休眠与待机挂起'"
                .to_string(),
        );
    }

    // 7.1 ARM SD/eMMC 闪存保护：限制 journald 日志占用上限
    if req.limit_journal_size {
        let jconf = "[Journal]\nSystemMaxUse=64M\nSystemMaxFileSize=16M\nRuntimeMaxUse=32M\n";
        let b64 = B64.encode(jconf.as_bytes());
        lines.push(format!(
            "if [ -d /etc/systemd ]; then\n\
  mkdir -p /etc/systemd/journald.conf.d\n\
  printf '%s' '{}' | base64 -d > /etc/systemd/journald.conf.d/99-arm-flash.conf\n\
  systemctl restart systemd-journald >/dev/null 2>&1 || true\n\
  echo '已限制 systemd-journald 最大日志体积 (64MB)，保护 SD/eMMC 闪存寿命'\n\
fi",
            b64
        ));
    }

    // 7.2 ARM SoC CPU 调频策略配置
    let gov = req.cpu_governor.trim();
    if matches!(gov, "performance" | "schedutil" | "ondemand") {
        let gov_q = sh_quote(gov);
        let udev_rule = format!(
            "SUBSYSTEM==\"cpu\", ACTION==\"add|change\", ATTR{{cpufreq/scaling_governor}}==\"*\", ATTR{{cpufreq/scaling_governor}}={}\n",
            gov
        );
        let udev_b64 = B64.encode(udev_rule.as_bytes());
        lines.push(format!(
            "if ls /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null 2>&1; then\n\
  for f in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo {gq} > \"$f\" 2>/dev/null || true; done\n\
  mkdir -p /etc/udev/rules.d\n\
  printf '%s' '{ub64}' | base64 -d > /etc/udev/rules.d/99-cpu-governor.rules\n\
  echo 'ARM CPU 调频策略已设置为: {gov}'\n\
fi",
            gq = gov_q,
            ub64 = udev_b64,
            gov = gov
        ));
    }

    // 8. 自定义后置 Shell 脚本钩子
    if let Some(custom) = &req.custom_post_script {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let b64 = B64.encode(trimmed.replace("\r\n", "\n").as_bytes());
            lines.push(format!(
                "echo '>>> 开始执行自定义后置初始化脚本...'\n\
CUSTOM_TMP=\"/tmp/.linux_init_custom_$$.sh\"\n\
printf '%s' '{b64}' | base64 -d > \"$CUSTOM_TMP\"\n\
chmod 700 \"$CUSTOM_TMP\"\n\
if command -v bash >/dev/null 2>&1; then\n\
  bash \"$CUSTOM_TMP\"\n\
else\n\
  sh \"$CUSTOM_TMP\"\n\
fi\n\
rm -f \"$CUSTOM_TMP\"\n\
echo '<<< 自定义后置脚本执行完毕'",
                b64 = b64
            ));
        }
    }

    Ok(lines.join("\n"))
}

pub async fn exec_clone_dedup(
    session: &ActiveSshSession,
    req: &CloneDedupReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    if req.regenerate_ssh_host_keys {
        crate::ssh::register_expected_host_key_rotation(
            &session.config.host,
            session.config.port,
            600,
        );
    }
    let script = build_clone_dedup_script(req);
    let out = session.exec_privileged(&script, app, "克隆主机去重").await?;
    if out.exit_code != 0 {
        anyhow::bail!("克隆去重执行失败: {}", out.combined_error());
    }
    Ok("克隆主机唯一标识与密钥去重完成".to_string())
}

pub async fn exec_baseline_config(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &BaselineConfigReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_baseline_main_script(probe, req, true).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged(&script, app, "常用基线初始化")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("基线配置执行失败: {}", out.combined_error());
    }
    Ok("常用系统基线配置执行完成".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timezone_and_firewall_ports_injection_rejected() {
        assert!(validate_timezone("Asia/Shanghai").is_ok());
        assert!(validate_timezone("Etc/GMT+8").is_ok());
        assert!(validate_timezone("UTC").is_ok());
        assert!(validate_timezone("Asia/Shanghai; rm -rf /").is_err());
        assert!(validate_timezone("../../etc/passwd").is_err());
        assert!(validate_timezone("Asia/$(id)").is_err());

        assert!(validate_firewall_allow_ports(&["80/tcp".into(), "53/udp".into(), "8000-8010/tcp".into()]).is_ok());
        assert!(validate_firewall_allow_ports(&["80/tcp;id".into()]).is_err());
        assert!(validate_firewall_allow_ports(&["0/tcp".into()]).is_err());
        assert!(validate_firewall_allow_ports(&["99999/tcp".into()]).is_err());
        assert!(validate_firewall_allow_ports(&["80/icmp".into()]).is_err());
    }

    #[test]
    fn test_custom_post_script_no_double_exec_on_bash_failure() {
        let probe = crate::ops::probe::parse_probe_output(
            "",
            "10.0.0.1",
            22,
            "root",
            true,
            true,
        )
        .unwrap();
        let req = BaselineConfigReq {
            timezone: None,
            enable_ntp: false,
            ntp_server: None,
            packages: vec![],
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
            custom_post_script: Some("echo hi && exit 1".into()),
        };
        let sh = build_baseline_main_script(&probe, &req, false).unwrap();
        assert!(sh.contains("if command -v bash >/dev/null 2>&1; then"));
        assert!(!sh.contains("bash \"$CUSTOM_TMP\" || sh \"$CUSTOM_TMP\""));
    }
}
