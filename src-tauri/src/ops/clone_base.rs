use crate::models::{BaselineConfigReq, CloneDedupReq, HostProbeInfo};
use crate::ops::shell_util::sh_quote;
use crate::ssh::ActiveSshSession;
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};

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
pub fn build_timezone_ntp_script(req: &BaselineConfigReq) -> String {
    let mut lines = vec!["set -e".to_string()];

    if let Some(tz) = &req.timezone {
        let tz_trim = tz.trim();
        if !tz_trim.is_empty() {
            let tz_q = sh_quote(tz_trim);
            lines.push(format!(
                "if command -v timedatectl >/dev/null 2>&1; then\n\
  timedatectl set-timezone {tz} || ln -sf /usr/share/zoneinfo/{tz_raw} /etc/localtime\n\
elif command -v uci >/dev/null 2>&1 && [ -f /etc/config/system ]; then\n\
  uci set system.@system[0].zonename={tz}\n\
  [ {tz} = 'Asia/Shanghai' ] && uci set system.@system[0].timezone='CST-8' || true\n\
  uci commit system\n\
  /etc/init.d/system reload 2>/dev/null || true\n\
elif [ -f /usr/share/zoneinfo/{tz_raw} ]; then\n\
  ln -sf /usr/share/zoneinfo/{tz_raw} /etc/localtime\n\
  echo {tz} > /etc/timezone\n\
fi\n\
echo \"系统时区已设置为: $({tz_cmd})\"",
                tz = tz_q,
                tz_raw = tz_trim,
                tz_cmd = "date '+%Z (%z)'"
            ));
        }
    }

    if req.enable_ntp {
        let ntp_srv = req
            .ntp_server
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("ntp.aliyun.com");
        let ntp_q = sh_quote(ntp_srv);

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

    lines.join("\n")
}

/// 生成其余系统基线配置脚本（防火墙/SELinux、Swap、文件句柄/BBR/IP转发、禁休眠、ARM 日志限额与 CPU 调频、自定义脚本；装包/卸载已拆分为独立 Stage 4）
pub fn build_baseline_main_script(
    probe: &HostProbeInfo,
    req: &BaselineConfigReq,
    include_tz_ntp: bool,
) -> String {
    let mut lines = vec![
        "set -e".to_string(),
        "export DEBIAN_FRONTEND=noninteractive".to_string(),
    ];

    if probe.rootfs_readonly {
        lines.push("mount -o remount,rw / 2>/dev/null || true".to_string());
    }

    if include_tz_ntp && (req.timezone.is_some() || req.enable_ntp) {
        lines.push(build_timezone_ntp_script(req));
    }

    // 2. 防火墙与端口放行
    if req.disable_firewall {
        lines.push(
            "if command -v ufw >/dev/null 2>&1; then ufw disable >/dev/null 2>&1 || true; fi\n\
if systemctl is-active firewalld >/dev/null 2>&1 || systemctl is-enabled firewalld >/dev/null 2>&1; then\n\
  systemctl disable --now firewalld >/dev/null 2>&1 || true\n\
fi\n\
if systemctl is-active nftables >/dev/null 2>&1 || systemctl is-enabled nftables >/dev/null 2>&1; then\n\
  systemctl disable --now nftables >/dev/null 2>&1 || true\n\
elif command -v rc-service >/dev/null 2>&1 && rc-service nftables status >/dev/null 2>&1; then\n\
  rc-service nftables stop >/dev/null 2>&1 || true\n\
  rc-update del nftables default >/dev/null 2>&1 || true\n\
fi\n\
if systemctl is-active iptables >/dev/null 2>&1 || service iptables status >/dev/null 2>&1; then\n\
  systemctl disable --now iptables >/dev/null 2>&1 || (service iptables stop && chkconfig iptables off) >/dev/null 2>&1 || true\n\
fi\n\
if [ -x /etc/init.d/firewall ] && [ -f /etc/config/firewall ]; then\n\
  /etc/init.d/firewall stop >/dev/null 2>&1 || true\n\
  /etc/init.d/firewall disable >/dev/null 2>&1 || true\n\
fi\n\
if systemctl is-active SuSEfirewall2 >/dev/null 2>&1 || command -v rcSuSEfirewall2 >/dev/null 2>&1; then\n\
  systemctl disable --now SuSEfirewall2 >/dev/null 2>&1 || rcSuSEfirewall2 stop >/dev/null 2>&1 || true\n\
fi\n\
echo '系统防火墙已关闭并禁用开机自启'"
                .to_string(),
        );
    } else if !req.firewall_allow_ports.is_empty() {
        lines.push(format!(
            "# 优先确保当前 SSH 端口 {} 放行\n\
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then\n\
  ufw allow {ssh_p}/tcp >/dev/null 2>&1 || true\n\
fi\n\
if systemctl is-active firewalld >/dev/null 2>&1; then\n\
  firewall-cmd --permanent --add-port={ssh_p}/tcp >/dev/null 2>&1 || true\n\
fi",
            probe.ssh_port,
            ssh_p = probe.ssh_port
        ));
        for port_spec in &req.firewall_allow_ports {
            let ps = port_spec.trim();
            if ps.is_empty() {
                continue;
            }
            let normalized = if ps.contains('/') {
                ps.to_string()
            } else {
                format!("{}/tcp", ps)
            };
            let p_num = normalized.split('/').next().unwrap_or("");
            let p_proto = normalized.split('/').nth(1).unwrap_or("tcp");
            let norm_q = sh_quote(&normalized);
            let p_num_q = sh_quote(p_num);
            let p_proto_q = sh_quote(p_proto);
            lines.push(format!(
                "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then ufw allow {p} || true; fi\n\
if systemctl is-active firewalld >/dev/null 2>&1; then firewall-cmd --permanent --add-port={p} || true; fi\n\
if command -v nft >/dev/null 2>&1 && (systemctl is-active nftables >/dev/null 2>&1 || (command -v rc-service >/dev/null 2>&1 && rc-service nftables status >/dev/null 2>&1)); then\n\
  nft add rule inet filter input {proto} dport {num} accept 2>/dev/null || true\n\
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
                proto = p_proto,
                num = p_num,
                proto_q = p_proto_q,
                num_q = p_num_q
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
bash \"$CUSTOM_TMP\" || sh \"$CUSTOM_TMP\"\n\
rm -f \"$CUSTOM_TMP\"\n\
echo '<<< 自定义后置脚本执行完毕'",
                b64 = b64
            ));
        }
    }

    lines.join("\n")
}

pub async fn exec_clone_dedup(
    session: &ActiveSshSession,
    req: &CloneDedupReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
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
    let script = build_baseline_main_script(probe, req, true);
    let out = session
        .exec_privileged(&script, app, "常用基线初始化")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("基线配置执行失败: {}", out.combined_error());
    }
    Ok("常用系统基线配置执行完成".to_string())
}
