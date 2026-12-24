use crate::models::{
    BareMetalInstallReq, BareMetalInstallResult, BatchInitPlan, BootOrchestrationProbe,
    DistroFamily, FirewallProbeInfo, HostProbeInfo, IpConfigReq, IsoInspectResult,
    NetworkManagerKind, NicInfo, StorageProbeInfo,
};
use crate::ops::{disks, mirrors, network, shell_util::sh_quote, users};
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};

/// 构造目标新安装系统的合成探针画像，用于复用现有跨发行版脚本生成器在 `chroot` 内执行初始化
pub fn synthesize_target_probe(
    inspected: &IsoInspectResult,
    live_probe: &HostProbeInfo,
    persist_vlan_id: Option<u16>,
) -> HostProbeInfo {
    let did = inspected.distro_id.to_lowercase();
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

    HostProbeInfo {
        connected_host: live_probe.connected_host.clone(),
        connected_port: 22,
        connected_user: "root".into(),
        is_root: true,
        can_sudo: true,
        os_id: inspected.distro_id.clone(),
        os_pretty_name: inspected.distro_pretty_name.clone(),
        version_id: "24.04".into(),
        version_codename: String::new(),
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
        apt_deb822: did == "ubuntu",
        resolved_active: did == "ubuntu",
        boot_info: BootOrchestrationProbe::default(),
        storage_info: StorageProbeInfo::default(),
        ubuntu_codename: "noble".into(),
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

        // 3. Mirror switch (offline config write only; skip apt/dnf refresh in offline chroot)
        if p.enable_mirror {
            if let Some(mr) = &p.mirror {
                let mut off_mr = mr.clone();
                off_mr.refresh_cache = false;
                if let Ok(m_script) = mirrors::build_mirror_switch_script(&target_probe, &off_mr) {
                    parts.push(format!("(\n{}\n) || true", m_script));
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

        // 5. SSH authorized_keys & sshd hardening
        if let Some(pk) = resolved_ssh_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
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
            let permit_root = p
                .ssh_key
                .as_ref()
                .map(|s| s.permit_root_login.as_str())
                .unwrap_or(&p.sshd_permit_root);
            if disable_pw || permit_root != "keep" {
                parts.push(format!(
                    "mkdir -p /etc/ssh/sshd_config.d\n\
{{\n  echo '# Generated by LinuxInitTool'\n  {pw_line}\n  {rt_line}\n}} > /etc/ssh/sshd_config.d/99-linux-init-hardening.conf",
                    pw_line = if disable_pw {
                        "echo 'PasswordAuthentication no'"
                    } else {
                        "echo 'PasswordAuthentication yes'"
                    },
                    rt_line = if permit_root != "keep" {
                        format!("echo 'PermitRootLogin {}'", permit_root)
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
        };
        let net_script = network::build_ip_config_script_full(&target_probe, &req_net, None, true)?;
        parts.push(format!("(\n{}\n) || true", net_script));
    }

    Ok(parts.join("\n"))
}

/// 校验目标装机磁盘（严禁覆盖当前 Live 引导盘或已挂载系统核心目录的受保护磁盘）
pub fn validate_install_target_disk(
    probe: &HostProbeInfo,
    target_disk: &str,
) -> Result<String, String> {
    let clean = disks::validate_device_path(target_disk)?;
    if let Some(dev) = probe.storage_info.devices.iter().find(|d| d.path == clean) {
        if dev.is_system_protected {
            return Err(format!(
                "安全拦截：磁盘 '{}' 已锁定，不可作为装机目标擦除（原因: {}）！",
                clean, dev.protection_reason
            ));
        }
        if dev.dev_type != "disk" {
            return Err(format!(
                "裸机装机目标必须为整块物理磁盘（当前 '{}' 类型为 {}）",
                clean, dev.dev_type
            ));
        }
    }
    Ok(clean)
}

/// 生成引擎 A (`squashfs_direct` / `alpine_sys`) 安装脚本：
/// 分区 GPT (BIOS+UEFI+可选Swap+Root+可选Data) -> 解压 SquashFS / 复制 Kernel -> 写 fstab -> chroot 安装 GRUB 与全量初始化
pub fn build_squashfs_install_script(
    probe: &HostProbeInfo,
    inspected: &IsoInspectResult,
    req: &BareMetalInstallReq,
    iso_mountpoint: &str,
    init_bundle_sh: &str,
) -> Result<String, String> {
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

    // Determine exact partition numbers using nvme/mmcblk `p` naming helper
    let mut next_p = 1usize;
    let p_bios = disks::derive_partition_path(&target_disk, next_p);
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
    let mut p_idx = 3usize;
    if swap_mb > 0 {
        let end_mib = start_mib + swap_mb as u64;
        parted_cmds.push(format!(
            "parted -s {} mkpart SWAP linux-swap {}MiB {}MiB",
            sh_quote(&target_disk),
            start_mib,
            end_mib
        ));
        start_mib = end_mib;
        p_idx += 1;
    }

    if root_pct < 100 {
        parted_cmds.push(format!(
            "parted -s {} mkpart ROOT {} {}MiB {}%",
            sh_quote(&target_disk),
            root_fs,
            start_mib,
            root_pct
        ));
        let _ = p_idx;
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

    let squash_layers_joined = inspected
        .squashfs_paths
        .iter()
        .map(|s| format!("{}/{}", iso_mountpoint.trim_end_matches('/'), s.trim_start_matches('/')))
        .map(|s| sh_quote(&s))
        .collect::<Vec<_>>()
        .join(" ");

    let mut sfdisk_lines = vec![
        "label: gpt".to_string(),
        "start=2048, size=2048, type=21686148-6449-6E6F-744E-656564454649, name=\"bios_grub\"".to_string(),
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
VML_NEXT=$(ls /mnt/os_target/boot/vmlinuz* 2>/dev/null | sort -V | tail -n1 || true)\n\
IRD_NEXT=$(ls /mnt/os_target/boot/initrd* /mnt/os_target/boot/initramfs* 2>/dev/null | sort -V | tail -n1 || true)\n\
[ -n \"$VML_NEXT\" ] && cp -f \"$VML_NEXT\" /tmp/kexec-next/vmlinuz 2>/dev/null || true\n\
[ -n \"$IRD_NEXT\" ] && cp -f \"$IRD_NEXT\" /tmp/kexec-next/initrd 2>/dev/null || true"
    } else {
        ""
    };

    let _ = p_bios;

    let script = format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}
ISO_MNT={mnt_q}

# Extra safety check: verify target disk is NOT currently backing Live boot medium
for mpath in /media /cdrom /.modloop /run/archiso /run/live; do
  SRC_DEV=$(awk -v mp="$mpath" '$2 ~ ("^" mp) && $1 ~ /^\/dev\// {{print $1; exit}}' /proc/mounts 2>/dev/null || true)
  if [ -n "$SRC_DEV" ] && echo "$SRC_DEV" | grep -q "^${{TARGET_DISK}}"; then
    echo "ERROR: 目标磁盘 $TARGET_DISK 正作为当前 Live 引导介质挂载，已紧急中止擦除！" >&2
    exit 1
  fi
done

echo "[INSTALL] 1/6 正在分区与格式化目标磁盘 $TARGET_DISK ..."
swapoff -a 2>/dev/null || true
umount -R /mnt/os_target 2>/dev/null || true
for part_mnt in $(awk -v d="$TARGET_DISK" '$1 ~ ("^" d) {{print $2}}' /proc/mounts 2>/dev/null); do
  umount "$part_mnt" 2>/dev/null || true
done
command -v wipefs >/dev/null 2>&1 && wipefs -a "$TARGET_DISK" >/dev/null 2>&1 || true
{parted_block}
partprobe "$TARGET_DISK" 2>/dev/null || blockdev --rereadpt "$TARGET_DISK" 2>/dev/null || true
command -v partx >/dev/null 2>&1 && partx -u "$TARGET_DISK" 2>/dev/null || true
command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
sleep 2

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
  SFS_COUNT=0
  for SFS in {squash_layers}; do
    SFS_COUNT=$((SFS_COUNT + 1))
  done
  for m in loop overlay squashfs; do
    modprobe "$m" 2>/dev/null || true
  done
  if [ "$SFS_COUNT" -ge 2 ] && grep -qE '[[:space:]]overlay$' /proc/filesystems 2>/dev/null; then
    echo "[INSTALL] 检测到 $SFS_COUNT 个分层 SquashFS，使用内核 OverlayFS 无损合并..."
    LOWERDIRS=""
    IDX=0
    for SFS in {squash_layers}; do
      if [ ! -f "$SFS" ]; then
        echo "ERROR: 镜像层文件不存在: $SFS" >&2
        exit 1
      fi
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
    for SFS in {squash_layers}; do
      if [ ! -f "$SFS" ]; then
        echo "ERROR: 镜像层文件不存在: $SFS" >&2
        exit 1
      fi
      echo "[INSTALL] 正在解压 $SFS ..."
      if command -v unsquashfs >/dev/null 2>&1; then
        unsquashfs -f -d /mnt/os_target "$SFS" >/dev/null
      else
        mkdir -p /mnt/sfs_tmp
        mount -o ro,loop "$SFS" /mnt/sfs_tmp
        if [ -f /mnt/sfs_tmp/LiveOS/rootfs.img ]; then
          mkdir -p /mnt/sfs_root
          mount -o ro,loop /mnt/sfs_tmp/LiveOS/rootfs.img /mnt/sfs_root
          cp -a /mnt/sfs_root/. /mnt/os_target/
          umount /mnt/sfs_root
        else
          cp -a /mnt/sfs_tmp/. /mnt/os_target/
        fi
        umount /mnt/sfs_tmp
      fi
    done
  fi
  # Ensure kernel & initramfs are placed in /boot when Live ISO keeps them in /casper or /live
  if [ -n {kern_q} ] && [ -f "${{ISO_MNT}}{kern}" ] && ! ls /mnt/os_target/boot/vmlinuz-* >/dev/null 2>&1; then
    mkdir -p /mnt/os_target/boot
    cp -a "${{ISO_MNT}}{kern}" /mnt/os_target/boot/vmlinuz-installed
  fi
  if [ -n {initrd_q} ] && [ -f "${{ISO_MNT}}{initrd}" ] && ! ls /mnt/os_target/boot/initrd* /mnt/os_target/boot/initramfs* >/dev/null 2>&1; then
    mkdir -p /mnt/os_target/boot
    cp -a "${{ISO_MNT}}{initrd}" /mnt/os_target/boot/initrd.img-installed
  fi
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

echo "[INSTALL] 4/6 正在挂载伪文件系统并在 chroot 内补装离线包与 BIOS + UEFI GRUB 引导..."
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
mount -o bind "$ISO_MNT" /mnt/os_target/mnt/cdrom_repo 2>/dev/null || true
[ -f /etc/resolv.conf ] && cp -L /etc/resolv.conf /mnt/os_target/etc/resolv.conf 2>/dev/null || true

chroot /mnt/os_target /bin/sh -c '
  TD="$1"
  # Offline install openssh-server & grub-efi/pc binaries from mounted Ubuntu/Debian ISO pool
  if [ -d /mnt/cdrom_repo/dists ] && [ -d /mnt/cdrom_repo/pool ] && command -v apt-get >/dev/null 2>&1; then
    CODENAME=$(find /mnt/cdrom_repo/dists -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n1 | xargs -r basename || true)
    if [ -n "$CODENAME" ]; then
      COMPS=""
      for c in main restricted universe multiverse non-free-firmware; do
        [ -d "/mnt/cdrom_repo/dists/${{CODENAME}}/${{c}}" ] && COMPS="${{COMPS}}${{COMPS:+ }}${{c}}"
      done
      [ -z "$COMPS" ] && COMPS="main"
      printf "deb [trusted=yes] file:/mnt/cdrom_repo %s %s\n" "$CODENAME" "$COMPS" > /etc/apt/sources.list.d/00-linux-init-cdrom.list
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
  # Ensure initramfs exists before generating grub.cfg
  KVER=$(ls /lib/modules 2>/dev/null | sort -V | tail -n1 || true)
  if ! ls /boot/initrd.img-* /boot/initramfs-* >/dev/null 2>&1; then
    if command -v update-initramfs >/dev/null 2>&1; then
      if command -v dracut >/dev/null 2>&1 && [ -n "$KVER" ]; then
        dracut --no-hostonly --force "/boot/initrd.img-${{KVER}}" "$KVER" || update-initramfs -c -k "$KVER" || true
      else
        update-initramfs -c -k "${{KVER:-all}}" || true
      fi
    elif command -v dracut >/dev/null 2>&1 && [ -n "$KVER" ]; then
      dracut --no-hostonly --force "/boot/initramfs-${{KVER}}.img" "$KVER" || true
    fi
  fi
  if command -v grub-install >/dev/null 2>&1; then
    grub-install --target=i386-pc --recheck "$TD" 2>/dev/null || true
    grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    grub-install --target=arm64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    command -v update-grub >/dev/null 2>&1 && update-grub || grub-mkconfig -o /boot/grub/grub.cfg 2>/dev/null || true
  elif command -v grub2-install >/dev/null 2>&1; then
    grub2-install --target=i386-pc --recheck "$TD" 2>/dev/null || true
    grub2-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
    grub2-mkconfig -o /boot/grub2/grub.cfg 2>/dev/null || true
  fi
' _ "$TARGET_DISK" || true

# Live-host GRUB fallback (handles minimal SquashFS layers without pre-installed grub-pc / grub-efi)
if [ ! -s /mnt/os_target/boot/grub/grub.cfg ] && [ ! -s /mnt/os_target/boot/grub2/grub.cfg ]; then
  if command -v grub-install >/dev/null 2>&1; then
    echo "[INSTALL] 目标 chroot 未生成 grub.cfg，使用 Live 宿主 GRUB 补全引导..."
    mkdir -p /mnt/os_target/boot/grub
    grub-install --boot-directory=/mnt/os_target/boot --target=i386-pc --recheck "$TARGET_DISK" 2>/dev/null || true
    grub-install --boot-directory=/mnt/os_target/boot --efi-directory=/mnt/os_target/boot/efi --target=x86_64-efi --removable --no-nvram 2>/dev/null || true
    VML=$(ls /mnt/os_target/boot/vmlinuz* 2>/dev/null | sort -V | tail -n1 || true)
    IRD=$(ls /mnt/os_target/boot/initrd* /mnt/os_target/boot/initramfs* 2>/dev/null | sort -V | tail -n1 || true)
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

echo "[INSTALL] 5/6 正在 chroot 内执行全部预选初始化配置（用户/SSH免密/源/主机名/VLAN/静态IP）..."
printf '%s' '{init_b64}' | base64 -d > /mnt/os_target/tmp/linux-init-chroot.sh
chmod 700 /mnt/os_target/tmp/linux-init-chroot.sh
chroot /mnt/os_target /bin/sh /tmp/linux-init-chroot.sh || true
rm -f /mnt/os_target/tmp/linux-init-chroot.sh

echo "[INSTALL] 6/6 正在注册 UEFI 引导项、同步落盘并安全卸载目标磁盘..."
[ -d /sys/firmware/efi/efivars ] && ! grep -q ' /sys/firmware/efi/efivars ' /proc/mounts 2>/dev/null && mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
if [ -d /sys/firmware/efi ] && command -v efibootmgr >/dev/null 2>&1; then
  efibootmgr -c -d "$TARGET_DISK" -p 2 -L "LinuxInit OS" -l '\EFI\BOOT\BOOTX64.EFI' >/dev/null 2>&1 || true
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
        mnt_q = sh_quote(iso_mountpoint),
        parted_block = partition_block,
        p_efi_q = sh_quote(&p_efi),
        swap_fmt = swap_fmt_block,
        mkfs_root = mkfs_root,
        p_root_q = sh_quote(&p_root),
        data_fmt = data_fmt_block,
        engine = inspected.installer_engine,
        squash_layers = squash_layers_joined,
        kern_q = sh_quote(&inspected.kernel_path),
        kern = inspected.kernel_path,
        initrd_q = sh_quote(&inspected.initrd_path),
        initrd = inspected.initrd_path,
        root_fs = root_fs,
        swap_fstab = swap_fstab_block,
        data_fstab = data_fstab_block,
        init_b64 = init_b64,
        kexec_stage = kexec_stage_block,
        reboot_line = reboot_line,
    );

    Ok(script)
}

/// 生成引擎 B (`kickstart_kexec` / `preseed_kexec`) 无人值守配置文件
pub fn build_kickstart_cfg(
    target_disk: &str,
    root_fs: &str,
    swap_mb: u32,
    init_bundle_sh: &str,
) -> String {
    let disk_name = target_disk.trim_start_matches("/dev/");
    let swap_line = if swap_mb > 0 {
        format!("part swap --size={} --ondisk={}", swap_mb, disk_name)
    } else {
        String::new()
    };
    let b64 = B64.encode(init_bundle_sh.as_bytes());
    format!(
        r#"# Generated by LinuxInitTool Bare-Metal Installer
text
reboot
lang en_US.UTF-8
keyboard us
timezone Asia/Shanghai --utc
network --bootproto=dhcp --activate
ignoredisk --only-use={disk}
zerombr
clearpart --all --initlabel --drives={disk}
part /boot/efi --fstype="efi" --size=512 --ondisk={disk}
part / --fstype="{fs}" --size=10240 --grow --ondisk={disk}
{swap}
rootpw --lock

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
        disk = disk_name,
        fs = root_fs,
        swap = swap_line,
        b64 = b64
    )
}

/// 生成引擎 B (`preseed_kexec`) Debian 无人值守配置文件
pub fn build_preseed_cfg(target_disk: &str, init_bundle_sh: &str) -> String {
    let b64 = B64.encode(init_bundle_sh.as_bytes());
    format!(
        r#"# Generated by LinuxInitTool Bare-Metal Installer
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto
d-i clock-setup/utc boolean true
d-i time/zone string Asia/Shanghai
d-i passwd/root-login boolean true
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
        disk = target_disk,
        b64 = b64
    )
}

/// 顶层入口：在已连接的 Minimal Live 主机上执行裸机 OS 安装（Linux / Windows / VMware ESXi）与全量初始化
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// 返回 Microsoft Learn 官方公开的 KMS 客户端/通用安装密钥（GVLK，仅用于无人值守选定版本跳过向导，不会自行激活系统）
fn microsoft_generic_setup_key_for_edition(edition_name: &str) -> Option<&'static str> {
    let lc = edition_name.to_lowercase();
    if lc.contains("ltsc") || lc.contains("enterprises") || lc.contains("2021") || lc.contains("2019") {
        if lc.contains("server") && lc.contains("datacenter") {
            Some("WMDGN-G9PQG-XVVXX-R3X43-63DFG")
        } else if lc.contains("server") {
            Some("N69G4-B89J2-4G8F4-WWYCC-J464C")
        } else {
            Some("M7XTQ-FN8P6-TTKYV-9D4CC-J462D")
        }
    } else if lc.contains("ltsb") || lc.contains("2016") {
        if lc.contains("server") && lc.contains("datacenter") {
            Some("CB7KF-BWN84-R7R2Y-793K2-8XDDG")
        } else if lc.contains("server") {
            Some("WC2BQ-8NRM3-FDDYY-2BFGV-KHKQY")
        } else {
            Some("DCPHK-NFMTC-H88MJ-PFHPY-QJ4BJ")
        }
    } else if lc.contains("server") {
        if lc.contains("datacenter") {
            Some("WX4NM-KYWYW-QJJR4-XV3QB-6VM33")
        } else {
            Some("VDYBN-27WPP-V4HQT-9VMD4-VMK7H")
        }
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

/// 生成符合 Microsoft Windows Setup 规范的 `Autounattend.xml` 与首启 PowerShell 初始化脚本（RDP / OpenSSH / 静态IP+VLAN / 尾部清理扩容）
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

    // Build FirstBoot PowerShell script: static IP + VLAN, RDP, OpenSSH + authorized_keys ACL, delete WIN_STAGE + Resize-Partition C:
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Continue'".to_string(),
        "Start-Transcript -Path 'C:\\Windows\\Setup\\Scripts\\linux-init-provision.log' -Append | Out-Null".to_string(),
        "Write-Host '[LinuxInit] Running post-install Windows provisioning...'".to_string(),
    ];

    // 1. Optional 802.1Q VLAN + Static IPv4
    if let Some(vid) = req.persist_vlan_id {
        ps_lines.push(format!(
            "$nic = Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.Virtual -eq $false }} | Select-Object -First 1\nif (-not $nic) {{ $nic = Get-NetAdapter | Select-Object -First 1 }}\nif ($nic) {{ Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword 'VlanID' -RegistryValue '{}' -ErrorAction SilentlyContinue; Set-NetAdapter -Name $nic.Name -VlanID {} -ErrorAction SilentlyContinue }}",
            vid, vid
        ));
    }
    if let Some(cidr) = req.static_ip_cidr.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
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
                    format!("Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @({}) -ErrorAction SilentlyContinue", dns_arr)
                } else {
                    String::new()
                }
            ));
        }
    }

    // 0. Always ensure built-in Administrator (SID *-500) is enabled & password set on Client/LTSC SKUs
    let admin_pwd_ps = admin_pwd.replace('\'', "''");
    ps_lines.push(format!(
        "$admSec = ConvertTo-SecureString '{}' -AsPlainText -Force\n\
Get-LocalUser -ErrorAction SilentlyContinue | Where-Object {{ $_.SID.Value -like '*-500' }} | ForEach-Object {{ Enable-LocalUser -Name $_.Name -ErrorAction SilentlyContinue; Set-LocalUser -Name $_.Name -Password $admSec -ErrorAction SilentlyContinue }}\n\
net.exe user Administrator /active:yes 2>&1 | Out-Null",
        admin_pwd_ps
    ));

    // 2. Remote Desktop (RDP 3389)
    if req.enable_rdp {
        ps_lines.push(
            "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -ErrorAction SilentlyContinue\n\
Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -ErrorAction SilentlyContinue\n\
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue\n\
New-NetFirewallRule -Name 'LinuxInit-RDP' -DisplayName 'LinuxInit RDP 3389' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 3389 -ErrorAction SilentlyContinue | Out-Null\n\
Set-Service -Name 'TermService' -StartupType Automatic -ErrorAction SilentlyContinue\n\
Start-Service -Name 'TermService' -ErrorAction SilentlyContinue".to_string(),
        );
    }

    let win_plan = if req.apply_init_plan {
        req.init_plan.as_ref().and_then(|p| p.windows_plan.as_ref())
    } else {
        None
    };

    // 3. Delete temporary tail WIN_STAGE partition & either split C:/D: or expand C: to 100% online BEFORE optional SSH setup!
    let c_gb_opt = req
        .c_drive_size_gb
        .or_else(|| win_plan.and_then(|w| w.install_c_drive_gb))
        .filter(|g| *g >= 20);
    if let Some(c_gb) = c_gb_opt {
        ps_lines.push(format!(
            "try {{\n\
  $stageVol = Get-Volume -FileSystemLabel 'WIN_STAGE' -ErrorAction SilentlyContinue\n\
  if ($stageVol) {{\n\
    $stagePart = Get-Partition -Volume $stageVol -ErrorAction SilentlyContinue\n\
    if ($stagePart) {{ Remove-Partition -InputObject $stagePart -Confirm:$false -ErrorAction SilentlyContinue }}\n\
  }}\n\
  $cPart = Get-Partition -DriveLetter C -ErrorAction SilentlyContinue\n\
  $szRange = Get-PartitionSupportedSize -DriveLetter C -ErrorAction SilentlyContinue\n\
  $targetBytes = [int64]({c_gb} * 1GB)\n\
  if ($cPart -and $szRange -and $targetBytes -ge $szRange.SizeMin -and $targetBytes -lt ($szRange.SizeMax - 2GB)) {{\n\
    Resize-Partition -DriveLetter C -Size $targetBytes -ErrorAction SilentlyContinue\n\
    New-Partition -DiskNumber $cPart.DiskNumber -UseMaximumSize -DriveLetter D -ErrorAction SilentlyContinue | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'DATA' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null\n\
  }} elseif ($szRange) {{\n\
    Resize-Partition -DriveLetter C -Size $szRange.SizeMax -ErrorAction SilentlyContinue\n\
  }}\n\
}} catch {{ Write-Host $_ }}"
        ));
    } else {
        ps_lines.push(
            "try {\n\
  $stageVol = Get-Volume -FileSystemLabel 'WIN_STAGE' -ErrorAction SilentlyContinue\n\
  if ($stageVol) {\n\
    $stagePart = Get-Partition -Volume $stageVol -ErrorAction SilentlyContinue\n\
    if ($stagePart) { Remove-Partition -InputObject $stagePart -Confirm:$false -ErrorAction SilentlyContinue }\n\
  }\n\
  $maxSz = (Get-PartitionSupportedSize -DriveLetter C -ErrorAction SilentlyContinue).SizeMax\n\
  if ($maxSz) { Resize-Partition -DriveLetter C -Size $maxSz -ErrorAction SilentlyContinue }\n\
} catch { Write-Host $_ }".to_string(),
        );
    }

    // 4. Windows OpenSSH Server (never call Add-WindowsCapability synchronously in specialize/SetupComplete!)
    if req.enable_ssh_on_target {
        ps_lines.push(
            "New-NetFirewallRule -Name 'LinuxInit-SSH' -DisplayName 'LinuxInit OpenSSH 22' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction SilentlyContinue | Out-Null".to_string(),
        );
        if let Some(pk) = resolved_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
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

    // 5. Append full WindowsInitPlan compiled from Windows Workspace (no hardcoded opsadmin!)
    if let Some(wp) = win_plan {
        for blk in crate::ops::win_init::compile_windows_firstboot_ps1(wp, resolved_pubkey) {
            ps_lines.push(blk);
        }
    }

    if let Some(cb) = complete_callback_url.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        ps_lines.push(format!(
            "try {{ Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Uri '{}' | Out-Null }} catch {{}}",
            cb.replace('\'', "''")
        ));
    }
    ps_lines.push("Stop-Transcript | Out-Null".to_string());
    let provision_ps1 = ps_lines.join("\r\n");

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
        .unwrap_or_default();
    let user_data_block = match microsoft_generic_setup_key_for_edition(&selected_edition_label) {
        Some(gvlk) => format!(
            "      <UserData>\n        <ProductKey>\n          <Key>{}</Key>\n          <WillShowUI>OnError</WillShowUI>\n        </ProductKey>\n        <AcceptEula>true</AcceptEula>\n      </UserData>",
            gvlk
        ),
        None => "      <UserData>\n        <AcceptEula>true</AcceptEula>\n      </UserData>".to_string(),
    };

    let win_tz = win_plan
        .filter(|w| w.enable_timezone_ntp && !w.timezone.trim().is_empty())
        .map(|w| w.timezone.trim().to_string())
        .unwrap_or_else(|| "China Standard Time".to_string());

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
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>cmd.exe /c &quot;if exist C:\Windows\Setup\Scripts\linux-init-provision.ps1 powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Setup\Scripts\linux-init-provision.ps1&quot;</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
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
        pwd = xml_escape(admin_pwd),
    );
    Ok((xml, provision_ps1))
}

/// 生成 Windows 裸机部署脚本（单尾 FAT32 `WIN_STAGE` 分区 + `wimlib-imagex split` >3.8GB 自动分片 + `efibootmgr --bootnext` 单次引导防循环）
pub fn build_windows_install_script(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    iso_mountpoint: &str,
    autounattend_xml: &str,
    provision_ps1: &str,
    virtio_tar_gz_remote: Option<&str>,
) -> Result<String, String> {
    let target_disk = validate_install_target_disk(probe, &req.target_disk)?;
    let p_efi = disks::derive_partition_path(&target_disk, 1);
    let p_os = disks::derive_partition_path(&target_disk, 3);
    let p_stage = disks::derive_partition_path(&target_disk, 4);
    let edition_index = req.windows_edition_index.unwrap_or(1).max(1);
    let xml_b64 = B64.encode(autounattend_xml.as_bytes());
    let winpeshl_ini = "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c X:\\linux-init-winpe.cmd\r\n";
    let winpeshl_b64 = B64.encode(winpeshl_ini.as_bytes());
    let dism_swm_line = format!(
        "  dism.exe /Apply-Image /ImageFile:\"!STAGE!\\sources\\install.swm\" /SWMFile:\"!STAGE!\\sources\\install*.swm\" /Index:{} /ApplyDir:W:\\ /ScratchDir:W:\\Scratch >> \"!LOG!\" 2>&1",
        edition_index
    );
    let dism_esd_line = format!(
        "  dism.exe /Apply-Image /ImageFile:\"!STAGE!\\sources\\install.esd\" /Index:{} /ApplyDir:W:\\ /ScratchDir:W:\\Scratch >> \"!LOG!\" 2>&1",
        edition_index
    );
    let dism_wim_line = format!(
        "  dism.exe /Apply-Image /ImageFile:\"!STAGE!\\sources\\install.wim\" /Index:{} /ApplyDir:W:\\ /ScratchDir:W:\\Scratch >> \"!LOG!\" 2>&1",
        edition_index
    );
    let winpe_cmd = [
        "@echo off",
        "setlocal EnableDelayedExpansion",
        "set \"EARLY=X:\\winpe-early.log\"",
        "echo [LinuxInit-WinPE] Start %DATE% %TIME%",
        "echo [LinuxInit-WinPE] Start %DATE% %TIME% > \"!EARLY!\"",
        "if exist \"X:\\$WinPE$Driver$\" (",
        "  echo [LinuxInit-WinPE] Pre-loading drivers from X:\\$WinPE$Driver$... >> \"!EARLY!\"",
        "  for /r \"X:\\$WinPE$Driver$\" %%F in (*vmbus*.inf *pci*.inf *vmd*.inf) do drvload.exe \"%%F\" >> \"!EARLY!\" 2>&1",
        "  for /r \"X:\\$WinPE$Driver$\" %%F in (*.inf) do drvload.exe \"%%F\" >> \"!EARLY!\" 2>&1",
        ")",
        "if exist \"%SYSTEMROOT%\\System32\\wpeinit.exe\" (",
        "  echo [LinuxInit-WinPE] Running wpeinit.exe...",
        "  echo [LinuxInit-WinPE] Running wpeinit.exe... >> \"!EARLY!\"",
        "  \"%SYSTEMROOT%\\System32\\wpeinit.exe\" >> \"!EARLY!\" 2>&1",
        ")",
        "echo [LinuxInit-WinPE] Scanning volumes for WIN_STAGE tag...",
        "echo [LinuxInit-WinPE] Scanning volumes for WIN_STAGE tag... >> \"!EARLY!\"",
        "set \"STAGE=\"",
        "set \"DISK_IDX=0\"",
        "for %%D in (T C D E F G H I J K L M N O P Q R U V Y Z) do (",
        "  if \"!STAGE!\"==\"\" if exist \"%%D:\\linux-init-stage.tag\" set \"STAGE=%%D:\"",
        ")",
        "if \"!STAGE!\"==\"\" (",
        "  echo [LinuxInit-WinPE] WIN_STAGE not mounted yet, enabling automount and probing disk partition 4...",
        "  echo [LinuxInit-WinPE] WIN_STAGE not mounted yet, probing disk partition 4... >> \"!EARLY!\"",
        "  for %%K in (0 1 2 3 4 5) do (",
        "    if \"!STAGE!\"==\"\" (",
        "      (",
        "        echo automount enable",
        "        echo rescan",
        "        echo select disk %%K",
        "        echo select partition 4",
        "        echo assign letter=T noerr",
        "        echo exit",
        "      ) > X:\\dp_mount.txt",
        "      diskpart.exe /s X:\\dp_mount.txt >> \"!EARLY!\" 2>&1",
        "      if exist \"T:\\linux-init-stage.tag\" (",
        "        set \"STAGE=T:\"",
        "        set \"DISK_IDX=%%K\"",
        "      )",
        "    )",
        "  )",
        ")",
        "if \"!STAGE!\"==\"\" (",
        "  echo [LinuxInit-WinPE] Fallback scan for sources install image...",
        "  echo [LinuxInit-WinPE] Fallback scan for sources install image... >> \"!EARLY!\"",
        "  for %%D in (T C D E F G H I J K L M N O P Q R U V Y Z) do (",
        "    if \"!STAGE!\"==\"\" if exist \"%%D:\\sources\\install.swm\" set \"STAGE=%%D:\"",
        "    if \"!STAGE!\"==\"\" if exist \"%%D:\\sources\\install.esd\" set \"STAGE=%%D:\"",
        "    if \"!STAGE!\"==\"\" if exist \"%%D:\\sources\\install.wim\" set \"STAGE=%%D:\"",
        "  )",
        ")",
        "if \"!STAGE!\"==\"\" (",
        "  echo [LinuxInit-WinPE] ERROR: WIN_STAGE partition not found.",
        "  type \"!EARLY!\"",
        "  ping -n 60 127.0.0.1 >nul",
        "  exit /b 2",
        ")",
        "set \"LOG=!STAGE!\\winpe-deploy.log\"",
        "copy /y \"!EARLY!\" \"!LOG!\" >nul 2>&1",
        "echo [LinuxInit-WinPE] Found STAGE=!STAGE! >> \"!LOG!\"",
        "echo [LinuxInit-WinPE] Found STAGE=!STAGE!",
        "if exist \"!STAGE!\\$WinPE$Driver$\" (",
        "  echo [LinuxInit-WinPE] Loading WinPE drivers... >> \"!LOG!\"",
        "  for /r \"!STAGE!\\$WinPE$Driver$\" %%F in (*.inf) do drvload \"%%F\" >> \"!LOG!\" 2>&1",
        ")",
        "if not \"!STAGE!\"==\"T:\" (",
        "  (",
        "    echo select volume !STAGE:~0,1!",
        "    echo list disk",
        "  ) > X:\\find_disk.txt",
        "  for /f \"tokens=1,2,3\" %%A in ('diskpart.exe /s X:\\find_disk.txt 2^>nul') do (",
        "    if \"%%A\"==\"*\" for /f \"delims=0123456789\" %%X in (\"%%C\") do set \"_NONNUM=1\"",
        "    if \"%%A\"==\"*\" if not defined _NONNUM if not \"%%C\"==\"\" set \"DISK_IDX=%%C\"",
        "    set \"_NONNUM=\"",
        "  )",
        ")",
        "echo [LinuxInit-WinPE] Target disk index: !DISK_IDX! >> \"!LOG!\"",
        "echo [LinuxInit-WinPE] Formatting EFI partition 1 and WINDOWS_OS partition 3 via diskpart... >> \"!LOG!\"",
        "echo [LinuxInit-WinPE] Formatting EFI partition 1 and WINDOWS_OS partition 3...",
        "(",
        "  echo select disk !DISK_IDX!",
        "  echo select partition 1",
        "  echo format quick fs=fat32 label=\"SYSTEM\"",
        "  echo assign letter=S noerr",
        "  echo select partition 3",
        "  echo format quick fs=ntfs label=\"WINDOWS_OS\"",
        "  echo assign letter=W noerr",
        "  echo exit",
        ") > X:\\dp_prep.txt",
        "diskpart.exe /s X:\\dp_prep.txt >> \"!LOG!\" 2>&1",
        "if errorlevel 1 (",
        "  echo [LinuxInit-WinPE] ERROR: diskpart failed with exit !ERRORLEVEL! >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] ERROR: diskpart failed.",
        "  type \"!LOG!\"",
        "  ping -n 60 127.0.0.1 >nul",
        "  exit /b 3",
        ")",
        "mkdir W:\\Scratch 2>nul",
        "set \"APPLIED=0\"",
        "set \"DISM_RC=1\"",
        "if exist \"!STAGE!\\sources\\install.swm\" (",
        "  echo [LinuxInit-WinPE] Applying install.swm via DISM... >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] Applying install.swm via DISM...",
        &dism_swm_line,
        "  set \"DISM_RC=!ERRORLEVEL!\"",
        "  set \"APPLIED=1\"",
        ") else if exist \"!STAGE!\\sources\\install.esd\" (",
        "  echo [LinuxInit-WinPE] Applying install.esd via DISM... >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] Applying install.esd via DISM...",
        &dism_esd_line,
        "  set \"DISM_RC=!ERRORLEVEL!\"",
        "  set \"APPLIED=1\"",
        ") else if exist \"!STAGE!\\sources\\install.wim\" (",
        "  echo [LinuxInit-WinPE] Applying install.wim via DISM... >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] Applying install.wim via DISM...",
        &dism_wim_line,
        "  set \"DISM_RC=!ERRORLEVEL!\"",
        "  set \"APPLIED=1\"",
        ")",
        "if \"!APPLIED!\"==\"0\" (",
        "  echo [LinuxInit-WinPE] ERROR: No install.swm/esd/wim found under !STAGE!\\sources >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] ERROR: No install image found.",
        "  type \"!LOG!\"",
        "  ping -n 60 127.0.0.1 >nul",
        "  exit /b 4",
        ")",
        "if not \"!DISM_RC!\"==\"0\" (",
        "  echo [LinuxInit-WinPE] ERROR: DISM /Apply-Image failed with exit !DISM_RC! >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] ERROR: DISM failed with exit !DISM_RC!.",
        "  type \"!LOG!\"",
        "  ping -n 60 127.0.0.1 >nul",
        "  exit /b 5",
        ")",
        "rmdir /s /q W:\\Scratch 2>nul",
        "if not exist \"W:\\Windows\\System32\\cmd.exe\" (",
        "  echo [LinuxInit-WinPE] ERROR: W:\\Windows\\System32\\cmd.exe missing after DISM >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] ERROR: Windows cmd.exe missing after DISM.",
        "  type \"!LOG!\"",
        "  ping -n 60 127.0.0.1 >nul",
        "  exit /b 6",
        ")",
        "if exist \"!STAGE!\\$WinPE$Driver$\" (",
        "  echo [LinuxInit-WinPE] Injecting offline drivers into W:\\... >> \"!LOG!\"",
        "  dism.exe /Image:W:\\ /Add-Driver /Driver:\"!STAGE!\\$WinPE$Driver$\" /Recurse >> \"!LOG!\" 2>&1",
        ")",
        "echo [LinuxInit-WinPE] Installing Panther unattend.xml and Setup scripts... >> \"!LOG!\"",
        "echo [LinuxInit-WinPE] Installing Panther unattend.xml and Setup scripts...",
        "mkdir \"W:\\Windows\\Panther\" 2>nul",
        "if exist \"W:\\Windows\\Panther\\unattend.xml\" del /f /q \"W:\\Windows\\Panther\\unattend.xml\" >> \"!LOG!\" 2>&1",
        "if exist \"W:\\Windows\\Panther\\Autounattend.xml\" del /f /q \"W:\\Windows\\Panther\\Autounattend.xml\" >> \"!LOG!\" 2>&1",
        "if exist \"W:\\Windows\\System32\\Sysprep\\unattend.xml\" del /f /q \"W:\\Windows\\System32\\Sysprep\\unattend.xml\" >> \"!LOG!\" 2>&1",
        "if exist \"!STAGE!\\Autounattend.xml\" (",
        "  copy /y \"!STAGE!\\Autounattend.xml\" \"W:\\Windows\\Panther\\unattend.xml\" >> \"!LOG!\" 2>&1",
        ") else if exist \"X:\\unattend_fallback.xml\" (",
        "  copy /y \"X:\\unattend_fallback.xml\" \"W:\\Windows\\Panther\\unattend.xml\" >> \"!LOG!\" 2>&1",
        ")",
        "mkdir \"W:\\Windows\\Setup\\Scripts\" 2>nul",
        "if exist \"!STAGE!\\sources\\$OEM$\\$$\\Setup\\Scripts\" (",
        "  xcopy /e /i /y \"!STAGE!\\sources\\$OEM$\\$$\\Setup\\Scripts\\*\" \"W:\\Windows\\Setup\\Scripts\" >> \"!LOG!\" 2>&1",
        ") else if exist \"X:\\sources\\$OEM$\\$$\\Setup\\Scripts\" (",
        "  xcopy /e /i /y \"X:\\sources\\$OEM$\\$$\\Setup\\Scripts\\*\" \"W:\\Windows\\Setup\\Scripts\" >> \"!LOG!\" 2>&1",
        ")",
        "echo [LinuxInit-WinPE] Running bcdboot W:\\Windows /s S: /f UEFI... >> \"!LOG!\"",
        "echo [LinuxInit-WinPE] Running bcdboot W:\\Windows /s S: /f UEFI...",
        "bcdboot.exe W:\\Windows /s S: /f UEFI >> \"!LOG!\" 2>&1",
        "if errorlevel 1 (",
        "  echo [LinuxInit-WinPE] ERROR: bcdboot failed with exit !ERRORLEVEL! >> \"!LOG!\"",
        "  echo [LinuxInit-WinPE] ERROR: bcdboot failed.",
        "  type \"!LOG!\"",
        "  ping -n 60 127.0.0.1 >nul",
        "  exit /b 7",
        ")",
        "echo [LinuxInit-WinPE] Removing stage EFI bootloader to prevent reboot loop... >> \"!LOG!\"",
        "if exist \"!STAGE!\\EFI\" rmdir /s /q \"!STAGE!\\EFI\" 2>nul",
        "if exist \"!STAGE!\\bootmgr.efi\" del /f /q \"!STAGE!\\bootmgr.efi\" 2>nul",
        "echo [LinuxInit-WinPE] SUCCESS %DATE% %TIME% Rebooting into Windows... >> \"!LOG!\"",
        "echo [LinuxInit-WinPE] SUCCESS! Rebooting into Windows...",
        "wpeutil.exe reboot",
        "",
    ]
    .join("\r\n");
    let winpe_cmd_b64 = B64.encode(winpe_cmd.as_bytes());
    let ps1_b64 = B64.encode(provision_ps1.as_bytes());
    let setup_complete = "@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\Setup\\Scripts\\linux-init-provision.ps1\r\n";
    let sc_b64 = B64.encode(setup_complete.as_bytes());
    let drv_extract = virtio_tar_gz_remote
        .map(|p| {
            format!(
                "mkdir -p '/mnt/win_stage/$WinPE$Driver$'\ntar -xzf {} -C '/mnt/win_stage/$WinPE$Driver$' 2>/dev/null || true",
                sh_quote(p)
            )
        })
        .unwrap_or_default();
    let reboot_cmd = if req.auto_reboot {
        "echo '[WIN-INSTALL] 暂存完成，3 秒后通过 UEFI BootNext 一次性重启进入 Windows 无人值守安装...'\nnohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[WIN-INSTALL] Windows 安装暂存已完成，重启主机即可进入无人值守安装。'"
    };

    Ok(format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}
ISO_MNT={mnt_q}

TOTAL_MIB=$(( $(blockdev --getsize64 "$TARGET_DISK") / 1048576 ))
STAGE_MIB=10240
if [ "$TOTAL_MIB" -lt 24576 ]; then
  echo "ERROR: 目标磁盘容量 (${{TOTAL_MIB}} MiB) 过小，建议至少 32 GiB" >&2
  exit 1
fi
OS_MIB=$(( TOTAL_MIB - 260 - 16 - STAGE_MIB - 64 ))

BOOT_WIM_PRE=$(ls "$ISO_MNT"/[sS][oO][uU][rR][cC][eE][sS]/[bB][oO][oO][tT].[wW][iI][mM] 2>/dev/null | head -n1 || true)
if [ -d /sys/firmware/efi ] && grep -qi "Microsoft" /sys/class/dmi/id/sys_vendor 2>/dev/null && grep -qi "Virtual Machine" /sys/class/dmi/id/product_name 2>/dev/null; then
  if [ -n "$BOOT_WIM_PRE" ] && command -v wimlib-imagex >/dev/null 2>&1; then
    if ! (wimlib-imagex dir "$BOOT_WIM_PRE" 2 2>/dev/null || wimlib-imagex dir "$BOOT_WIM_PRE" 1 2>/dev/null) | grep -qi "storvsc.sys"; then
      echo "ERROR: 检测到目标主机为 Hyper-V Gen2 虚拟机 (纯 VMBus SCSI)，但所选第三方精简 ISO 的 sources/boot.wim 已阉割移除 Hyper-V 核心存储驱动 (winhv.sys/vmbus.sys/storvsc.sys)，WinPE 启动后无法识别虚拟硬盘。请改用微软原版 ISO/完整版 boot.wim，或在物理机 (NVMe/SATA) 上部署。" >&2
      exit 1
    fi
  fi
fi

echo "[WIN-INSTALL] 1/5 正在创建 GPT 分区布局 (EFI + MSR + WINDOWS_OS + 尾部 WIN_STAGE)..."
umount -R /mnt/win_stage 2>/dev/null || true
command -v wipefs >/dev/null 2>&1 && wipefs -a "$TARGET_DISK" >/dev/null 2>&1 || true
if command -v sfdisk >/dev/null 2>&1; then
  sfdisk --wipe always "$TARGET_DISK" << SFEOF
label: gpt
start=2048, size=260M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
size=16M, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE, name="MSR"
size=${{OS_MIB}}M, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="WINDOWS_OS"
type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="WIN_STAGE"
SFEOF
else
  parted -s "$TARGET_DISK" mklabel gpt
  parted -s "$TARGET_DISK" mkpart EFI fat32 1MiB 261MiB && parted -s "$TARGET_DISK" set 1 esp on
  parted -s "$TARGET_DISK" mkpart MSR 261MiB 277MiB && parted -s "$TARGET_DISK" set 2 msftres on
  parted -s "$TARGET_DISK" mkpart WINDOWS_OS ntfs 277MiB $(( 277 + OS_MIB ))MiB
  parted -s "$TARGET_DISK" mkpart WIN_STAGE fat32 $(( 277 + OS_MIB ))MiB 100%
fi
partprobe "$TARGET_DISK" 2>/dev/null || blockdev --rereadpt "$TARGET_DISK" 2>/dev/null || true
command -v partx >/dev/null 2>&1 && partx -u "$TARGET_DISK" 2>/dev/null || true
command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
sleep 2

echo "[WIN-INSTALL] 2/5 正在格式化 EFI、NTFS 系统分区与尾部 FAT32 WIN_STAGE..."
mkfs.vfat -F 32 -n SYSTEM {p_efi_q}
if command -v mkfs.ntfs >/dev/null 2>&1; then
  mkfs.ntfs -f -Q -L WINDOWS_OS {p_os_q}
fi
mkfs.vfat -F 32 -n WIN_STAGE {p_stage_q}

for m in vfat nls_cp437 nls_iso8859-1 nls_utf8 efivarfs; do
  modprobe "$m" 2>/dev/null || true
done
mkdir -p /mnt/win_stage
mount -t vfat {p_stage_q} /mnt/win_stage

echo "[WIN-INSTALL] 3/5 正在拷贝 Windows 引导与安装元数据（install.wim >3.8GB 自动调用 wimlib-imagex split 无损分片）..."
set --
for entry in "$ISO_MNT"/*; do
  [ -e "$entry" ] || continue
  bn="${{entry##*/}}"
  case "$bn" in
    [sS][oO][uU][rR][cC][eE][sS]) continue ;;
  esac
  set -- "$@" "$entry"
done
[ "$#" -gt 0 ] && cp -rL "$@" /mnt/win_stage/ 2>/dev/null || true
mkdir -p /mnt/win_stage/sources
SRC_DIR=$(ls -d "$ISO_MNT"/[sS][oO][uU][rR][cC][eE][sS] 2>/dev/null | head -n1 || true)
if [ -n "$SRC_DIR" ]; then
  set --
  for s_entry in "$SRC_DIR"/*; do
    [ -e "$s_entry" ] || continue
    s_bn="${{s_entry##*/}}"
    case "$s_bn" in
      [iI][nN][sS][tT][aA][lL][lL].[wW][iI][mM]|[iI][nN][sS][tT][aA][lL][lL].[eE][sS][dD]|[iI][nN][sS][tT][aA][lL][lL].[sS][wW][mM]) continue ;;
    esac
    set -- "$@" "$s_entry"
  done
  [ "$#" -gt 0 ] && cp -rL "$@" /mnt/win_stage/sources/ 2>/dev/null || true
fi
rm -f /mnt/win_stage/sources/[eE][iI].[cC][fF][gG] /mnt/win_stage/sources/[pP][iI][dD].[tT][xX][tT] 2>/dev/null || true
printf '[Channel]\r\n_Default\r\n[VL]\r\n0\r\n' > /mnt/win_stage/sources/ei.cfg
WIM_SRC=$(ls "$ISO_MNT"/[sS][oO][uU][rR][cC][eE][sS]/[iI][nN][sS][tT][aA][lL][lL].[wW][iI][mM] "$ISO_MNT"/[sS][oO][uU][rR][cC][eE][sS]/[iI][nN][sS][tT][aA][lL][lL].[eE][sS][dD] 2>/dev/null | head -n1 || true)
if [ -n "$WIM_SRC" ]; then
  WIM_BYTES=$(wc -c < "$WIM_SRC")
  WIM_BASE=$(basename "$WIM_SRC" | tr 'A-Z' 'a-z')
  if [ "$WIM_BYTES" -gt 3984588800 ] && [ "$WIM_BASE" = "install.wim" ] && command -v wimlib-imagex >/dev/null 2>&1; then
    echo "[WIN-INSTALL] 检测到 install.wim 大于 3.8GB，正在调用 wimlib-imagex split 分片至 FAT32..."
    wimlib-imagex split "$WIM_SRC" /mnt/win_stage/sources/install.swm 3800
  else
    cp -f "$WIM_SRC" "/mnt/win_stage/sources/$WIM_BASE"
  fi
fi

echo "[WIN-INSTALL] 4/5 正在写入 Autounattend.xml、$OEM$ 首启脚本（RDP/OpenSSH/VLAN/扩容）与驱动..."
echo "LINUX_INIT_STAGE" > /mnt/win_stage/linux-init-stage.tag
printf '%s' '{xml_b64}' | base64 -d > /mnt/win_stage/Autounattend.xml
mkdir -p '/mnt/win_stage/sources/$OEM$/$$/Setup/Scripts'
printf '%s' '{ps1_b64}' | base64 -d > '/mnt/win_stage/sources/$OEM$/$$/Setup/Scripts/linux-init-provision.ps1'
printf '%s' '{sc_b64}' | base64 -d > '/mnt/win_stage/sources/$OEM$/$$/Setup/Scripts/SetupComplete.cmd'
{drv_extract}
rm -rf /tmp/winpe_inject && mkdir -p /tmp/winpe_inject
printf '%s' '{winpeshl_b64}' | base64 -d > /tmp/winpe_inject/winpeshl.ini
printf '%s' '{winpe_cmd_b64}' | base64 -d > /tmp/winpe_inject/linux-init-winpe.cmd
cat > /tmp/winpe_inject/wim_cmds.txt << 'WIMEOF'
delete --force /Autounattend.xml
delete --force /autounattend.xml
delete --force /Windows/System32/winpeshl.ini
add /mnt/win_stage/Autounattend.xml /unattend_fallback.xml
add /tmp/winpe_inject/linux-init-winpe.cmd /linux-init-winpe.cmd
add /tmp/winpe_inject/winpeshl.ini /Windows/System32/winpeshl.ini
add /mnt/win_stage/sources/$OEM$ /sources/$OEM$
WIMEOF
if [ -d '/mnt/win_stage/$WinPE$Driver$' ]; then
  echo 'add /mnt/win_stage/$WinPE$Driver$ /$WinPE$Driver$' >> /tmp/winpe_inject/wim_cmds.txt
fi
BOOT_WIM=$(ls /mnt/win_stage/sources/[bB][oO][oO][tT].[wW][iI][mM] 2>/dev/null | head -n1 || true)
if [ -n "$BOOT_WIM" ] && command -v wimlib-imagex >/dev/null 2>&1; then
  echo "[WIN-INSTALL] 正在将 DISM+BCDBOOT 无人值守部署脚本注入 boot.wim..."
  wimlib-imagex update "$BOOT_WIM" 2 < /tmp/winpe_inject/wim_cmds.txt >/dev/null 2>&1 \
    || wimlib-imagex update "$BOOT_WIM" 1 < /tmp/winpe_inject/wim_cmds.txt >/dev/null 2>&1 \
    || true
fi
rm -rf /tmp/winpe_inject

echo "[WIN-INSTALL] 5/5 正在注册 UEFI BootNext 单次引导项（严防装机死循环）..."
sync
umount /mnt/win_stage
sync
blockdev --flushbufs "$TARGET_DISK" 2>/dev/null || true
[ -d /sys/firmware/efi/efivars ] && ! grep -q ' /sys/firmware/efi/efivars ' /proc/mounts 2>/dev/null && mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
if [ -d /sys/firmware/efi ] && command -v efibootmgr >/dev/null 2>&1; then
  EFI_LOADER='\EFI\BOOT\BOOTX64.EFI'
  efibootmgr -c -d "$TARGET_DISK" -p 4 -L "LinuxInit-WinPE" -l "$EFI_LOADER" >/dev/null 2>&1 || true
  BOOT_NUM=$(efibootmgr | awk '/LinuxInit-WinPE/ {{gsub(/Boot|\*/,"",$1); print $1; exit}}')
  [ -n "$BOOT_NUM" ] && efibootmgr -n "$BOOT_NUM" >/dev/null 2>&1 || true
fi
{reboot_cmd}
"#,
        td_q = sh_quote(&target_disk),
        mnt_q = sh_quote(iso_mountpoint),
        p_efi_q = sh_quote(&p_efi),
        p_os_q = sh_quote(&p_os),
        p_stage_q = sh_quote(&p_stage),
        xml_b64 = xml_b64,
        winpeshl_b64 = winpeshl_b64,
        winpe_cmd_b64 = winpe_cmd_b64,
        ps1_b64 = ps1_b64,
        sc_b64 = sc_b64,
        drv_extract = drv_extract,
        reboot_cmd = reboot_cmd,
    ))
}

/// 规范化重写 VMware ESXi `boot.cfg`（剥离前导 `/`、`prefix=` 可选注入、`ks=` 引导参数与 `ks_init.tgz` 模块附加）
pub fn build_esxi_boot_cfg(
    raw_boot_cfg: &str,
    prefix_opt: Option<&str>,
    ks_arg: &str,
    append_ks_module: bool,
) -> String {
    let mut lines = Vec::new();
    let mut saw_prefix = false;
    let mut saw_kernelopt = false;
    let mut saw_modules = false;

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
            if append_ks_module && !stripped.iter().any(|m| m.eq_ignore_ascii_case("ks_init.tgz")) {
                if !joined.is_empty() {
                    joined.push_str(" --- ");
                }
                joined.push_str("ks_init.tgz");
            }
            lines.push(format!("modules={}", joined));
        } else if trimmed.starts_with("kernelopt=") {
            saw_kernelopt = true;
            lines.push(format!("kernelopt=runweasel {}", ks_arg));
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
        lines.push(format!("kernelopt=runweasel {}", ks_arg));
    }
    if !saw_modules && append_ks_module {
        lines.push("modules=ks_init.tgz".to_string());
    }
    lines.join("\n") + "\n"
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

/// 生成 VMware ESXi 7/8 `KS.CFG`（支持单盘 `%pre` 自清理临时分区 + `%firstboot` 开启 SSH/公钥/管理 VLAN）
pub fn build_esxi_ks_cfg(
    req: &BareMetalInstallReq,
    resolved_pubkey: Option<&str>,
    self_clean_stage_disk: bool,
    complete_callback_url: Option<&str>,
) -> String {
    let root_pw = req
        .admin_password
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Esxi@123456!");
    let hostname = req
        .target_hostname
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("esxi-host");

    let esxi_plan = if req.apply_init_plan {
        req.init_plan.as_ref().and_then(|p| p.esxi_plan.as_ref())
    } else {
        None
    };
    let mgmt_vmnic = req
        .esxi_mgmt_vmnic
        .as_deref()
        .or_else(|| esxi_plan.map(|e| e.mgmt_vmnic.as_str()))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("vmnic0");

    let mut net_line = if let Some(cidr) = req.static_ip_cidr.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Some((ip_s, pfx_s)) = cidr.split_once('/') {
            let pfx: u8 = pfx_s.trim().parse().unwrap_or(24);
            let nm = prefix_to_netmask(pfx);
            let gw = req.static_gateway.as_deref().unwrap_or("").trim();
            let dns = req
                .static_dns
                .iter()
                .filter(|d| !d.trim().is_empty())
                .map(|d| d.trim())
                .collect::<Vec<_>>()
                .join(",");
            let mut s = format!(
                "network --bootproto=static --device={} --ip={} --netmask={} --hostname={}",
                mgmt_vmnic,
                ip_s.trim(),
                nm,
                hostname
            );
            if !gw.is_empty() {
                s.push_str(&format!(" --gateway={}", gw));
            }
            if !dns.is_empty() {
                s.push_str(&format!(" --nameserver={}", dns));
            }
            s
        } else {
            format!("network --bootproto=dhcp --device={} --hostname={}", mgmt_vmnic, hostname)
        }
    } else {
        format!("network --bootproto=dhcp --device={} --hostname={}", mgmt_vmnic, hostname)
    };
    if let Some(vid) = req.persist_vlan_id {
        net_line.push_str(&format!(" --vlanid={}", vid));
    }

    let disk_section = if self_clean_stage_disk {
        r#"include /tmp/ks-disk.cfg

%pre --interpreter=busybox
STAGE_DISK=""
for d in /vmfs/devices/disks/*; do
  case "$d" in
    *:*) continue ;;
  esac
  if partedUtil getptbl "$d" 2>/dev/null | grep -qi "ESXI_STAGE" || esxcli storage filesystem list 2>/dev/null | grep -q "ESXI_STAGE"; then
    STAGE_DISK="$d"
    break
  fi
done
if [ -z "$STAGE_DISK" ]; then
  FIRST=$(esxcli storage core device list | awk '/^   Display Name:/{print $0}' | head -n1)
  cat > /tmp/ks-disk.cfg << 'EOF'
clearpart --firstdisk --overwritevmfs
install --firstdisk --overwritevmfs
EOF
else
  # mboot.efi has already preloaded 100% of ESXi modules into RAM; safely wipe temp stage GPT
  partedUtil mklabel "$STAGE_DISK" gpt 2>/dev/null || true
  BN=$(basename "$STAGE_DISK")
  cat > /tmp/ks-disk.cfg << EOF
clearpart --drives=${BN} --overwritevmfs
install --drive=${BN} --overwritevmfs
EOF
fi
"#
        .to_string()
    } else {
        "clearpart --firstdisk --overwritevmfs\ninstall --firstdisk --overwritevmfs\n".to_string()
    };

    let mut fb = vec![
        "%firstboot --interpreter=busybox".to_string(),
        "esxcli system settings advanced set -o /UserVars/SuppressShellWarning -i 1".to_string(),
    ];
    if req.enable_ssh_on_target {
        fb.push("vim-cmd hostsvc/enable_ssh".to_string());
        fb.push("vim-cmd hostsvc/start_ssh".to_string());
        fb.push("vim-cmd hostsvc/enable_esx_shell".to_string());
        fb.push("vim-cmd hostsvc/start_esx_shell".to_string());
        if let Some(pk) = resolved_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let pk_b64 = B64.encode(format!("{}\n", pk).as_bytes());
            fb.push(format!(
                "mkdir -p /etc/ssh/keys-root && echo '{}' | base64 -d > /etc/ssh/keys-root/authorized_keys && chmod 600 /etc/ssh/keys-root/authorized_keys",
                pk_b64
            ));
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
    if let Some(cb) = complete_callback_url.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        fb.push(format!("wget -q -O /dev/null '{}' || true", cb.replace('\'', "")));
    }

    format!(
        "vmaccepteula\nrootpw {}\n{}\n{}reboot\n{}\n",
        root_pw,
        net_line,
        disk_section,
        fb.join("\n")
    )
}

/// 生成 VMware ESXi 单盘 RAM 全预加载 + `%pre` 自清理临时分区引导脚本
pub fn build_esxi_install_script(
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    iso_mountpoint: &str,
    ks_cfg: &str,
) -> Result<String, String> {
    let target_disk = validate_install_target_disk(probe, &req.target_disk)?;
    let p_stage = disks::derive_partition_path(&target_disk, 1);
    let ks_b64 = B64.encode(ks_cfg.as_bytes());
    let reboot_cmd = if req.auto_reboot {
        "echo '[ESXI-INSTALL] RAM 预加载暂存完成，3 秒后通过 BootNext 重启进入无人值守 ESXi 安装...'\nnohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[ESXI-INSTALL] ESXi 引导暂存已完成，重启即可开始安装。'"
    };

    Ok(format!(
        r#"set -e
export LANG=C LC_ALL=C
TARGET_DISK={td_q}
ISO_MNT={mnt_q}

echo "[ESXI-INSTALL] 1/4 正在创建临时 FAT32 引导分区 ESXI_STAGE (1536 MiB)..."
umount -R /mnt/esxi_stage 2>/dev/null || true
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
partprobe "$TARGET_DISK" 2>/dev/null || blockdev --rereadpt "$TARGET_DISK" 2>/dev/null || true
command -v partx >/dev/null 2>&1 && partx -u "$TARGET_DISK" 2>/dev/null || true
command -v mdev >/dev/null 2>&1 && mdev -s 2>/dev/null || true
sleep 2
mkfs.vfat -F 32 -n ESXI_STAGE {p_stage_q}

for m in vfat nls_cp437 nls_iso8859-1 nls_utf8 efivarfs; do
  modprobe "$m" 2>/dev/null || true
done
mkdir -p /mnt/esxi_stage
mount -t vfat {p_stage_q} /mnt/esxi_stage

echo "[ESXI-INSTALL] 2/4 正在拷贝 ESXi 安装模块并注入 ks_init.tgz..."
cp -rL "$ISO_MNT"/. /mnt/esxi_stage/
rm -rf /tmp/esxi-ks && mkdir -p /tmp/esxi-ks
printf '%s' '{ks_b64}' | base64 -d > /tmp/esxi-ks/ks_init.cfg
tar -czf /mnt/esxi_stage/ks_init.tgz -C /tmp/esxi-ks ks_init.cfg

echo "[ESXI-INSTALL] 3/4 正在重写 BOOT.CFG（剥离前导 / 并注入 runweasel ks=file:///ks_init.cfg）..."
for BC in /mnt/esxi_stage/boot.cfg /mnt/esxi_stage/BOOT.CFG /mnt/esxi_stage/efi/boot/boot.cfg /mnt/esxi_stage/EFI/BOOT/BOOT.CFG; do
  if [ -f "$BC" ]; then
    sed -i -E 's|^kernel=/|kernel=|; s|^modules=/|modules=|; s| --- /| --- |g; s|^kernelopt=.*|kernelopt=runweasel ks=file:///ks_init.cfg|' "$BC"
    grep -q 'ks_init.tgz' "$BC" || sed -i -E 's|^(modules=.*)|\1 --- ks_init.tgz|' "$BC"
  fi
done

echo "[ESXI-INSTALL] 4/4 正在注册 UEFI BootNext 单次引导项..."
sync
umount /mnt/esxi_stage
if [ -d /sys/firmware/efi ] && command -v efibootmgr >/dev/null 2>&1; then
  efibootmgr -c -d "$TARGET_DISK" -p 1 -L "LinuxInit-ESXi" -l '\EFI\BOOT\BOOTX64.EFI' >/dev/null 2>&1 || true
  BOOT_NUM=$(efibootmgr | awk '/LinuxInit-ESXi/ {{gsub(/Boot|\*/,"",$1); print $1; exit}}')
  [ -n "$BOOT_NUM" ] && efibootmgr -n "$BOOT_NUM" >/dev/null 2>&1 || true
fi
{reboot_cmd}
"#,
        td_q = sh_quote(&target_disk),
        mnt_q = sh_quote(iso_mountpoint),
        p_stage_q = sh_quote(&p_stage),
        ks_b64 = ks_b64,
        reboot_cmd = reboot_cmd,
    ))
}

/// 顶层入口：在已连接的 Minimal Live 主机上执行裸机 OS 安装与全量初始化
pub async fn execute_bare_metal_install(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &BareMetalInstallReq,
    inspected: &IsoInspectResult,
    iso_mountpoint: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<BareMetalInstallResult> {
    let target_disk = validate_install_target_disk(probe, &req.target_disk)
        .map_err(|e| anyhow::anyhow!(e))?;

    // Resolve SSH public key from explicit req field OR init_plan
    let mut resolved_pubkey: Option<String> = req
        .inject_ssh_pubkey
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if resolved_pubkey.is_none() {
        if let Some(plan) = &req.init_plan {
            let sk_opt = plan
                .ssh_key
                .as_ref()
                .or_else(|| plan.windows_plan.as_ref().and_then(|w| w.ssh_key.as_ref()))
                .or_else(|| plan.esxi_plan.as_ref().and_then(|e| e.ssh_key.as_ref()));
            if let Some(sk) = sk_opt {
                if sk.auto_generate_key {
                    if let Ok((_, pk)) = crate::ops::win_init::resolve_or_generate_keypair(sk) {
                        resolved_pubkey = Some(pk);
                    }
                } else if let Some(kp) = sk.private_key_path.as_deref().filter(|s| !s.trim().is_empty()) {
                    if let Ok(info) =
                        crate::ssh::keys::inspect_local_private_key(kp, sk.passphrase.as_deref())
                    {
                        resolved_pubkey = Some(info.public_key_openssh);
                    }
                }
            }
        }
    }

    // Handle Windows unattended installation engine
    if inspected.installer_engine == "windows_unattend" {
        let mut virtio_remote: Option<String> = None;
        if let Some(drv_dir) = req
            .virtio_driver_dir
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let dir_path = std::path::Path::new(drv_dir);
            if dir_path.is_dir() {
                emit_log(
                    app,
                    "info",
                    "Windows装机",
                    format!("正在打包上传本地 VirtIO/RAID 驱动目录: {}", drv_dir),
                );
                let mut tar = crate::ops::live_iso_builder::TarBuilder::new();
                fn walk_drv(
                    base: &std::path::Path,
                    cur: &std::path::Path,
                    tar: &mut crate::ops::live_iso_builder::TarBuilder,
                    count: &mut usize,
                ) {
                    let Ok(rd) = std::fs::read_dir(cur) else {
                        return;
                    };
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.is_dir() {
                            walk_drv(base, &p, tar, count);
                        } else if p.is_file() && *count < 200 {
                            if let Ok(rel) = p.strip_prefix(base) {
                                if let Ok(data) = std::fs::read(&p) {
                                    if data.len() <= 16 * 1024 * 1024 {
                                        let rp = rel.to_string_lossy().replace('\\', "/");
                                        tar.add_file(&rp, 0o644, &data);
                                        *count += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                let mut cnt = 0usize;
                walk_drv(dir_path, dir_path, &mut tar, &mut cnt);
                if cnt > 0 {
                    if let Ok(gz) = tar.finish_gzip() {
                        let b64 = B64.encode(&gz);
                        let remote_tgz = "/tmp/winpe-drivers.tar.gz";
                        let upload_cmd = format!(
                            "printf '%s' '{}' | base64 -d > {}",
                            b64, remote_tgz
                        );
                        if session
                            .exec_privileged(&upload_cmd, None, "Windows装机")
                            .await
                            .map(|o| o.exit_code == 0)
                            .unwrap_or(false)
                        {
                            virtio_remote = Some(remote_tgz.to_string());
                        }
                    }
                }
            }
        }
        let (xml, ps1) = build_windows_autounattend_xml(
            req,
            inspected,
            0,
            resolved_pubkey.as_deref(),
            None,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        let script = build_windows_install_script(
            probe,
            req,
            iso_mountpoint,
            &xml,
            &ps1,
            virtio_remote.as_deref(),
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
                "正在将 {} 暂存至 {} 并注入 Autounattend.xml（RDP/OpenSSH/VLAN/尾部自动扩容）...",
                selected_edition_name, target_disk
            ),
        );
        let out = session
            .exec_privileged(&script, app, "Windows装机")
            .await
            .context("执行 Windows 裸机暂存脚本失败")?;
        if out.exit_code != 0 {
            anyhow::bail!("Windows 装机暂存失败: {}", out.combined_error());
        }
        return Ok(BareMetalInstallResult {
            engine_used: "windows_unattend".to_string(),
            target_disk,
            reboot_triggered: req.auto_reboot,
            summary: format!(
                "已完成 {} 无人值守安装暂存并设置 UEFI BootNext 单次引导{}",
                selected_edition_name,
                if req.auto_reboot {
                    "，主机正在重启进入 WinPE 全自动安装"
                } else {
                    ""
                }
            ),
        });
    }

    // Handle VMware ESXi unattended installation engine
    if inspected.installer_engine == "esxi_kickstart" {
        let ks = build_esxi_ks_cfg(req, resolved_pubkey.as_deref(), true, None);
        let script = build_esxi_install_script(probe, req, iso_mountpoint, &ks)
            .map_err(|e| anyhow::anyhow!(e))?;
        emit_log(
            app,
            "info",
            "ESXi装机",
            format!(
                "正在将 {} 暂存至 {}（RAM 全模块预加载 + KS.CFG %pre 自清理 + %firstboot SSH/VLAN）...",
                inspected.distro_pretty_name, target_disk
            ),
        );
        let out = session
            .exec_privileged(&script, app, "ESXi装机")
            .await
            .context("执行 VMware ESXi 裸机暂存脚本失败")?;
        if out.exit_code != 0 {
            anyhow::bail!("VMware ESXi 装机暂存失败: {}", out.combined_error());
        }
        return Ok(BareMetalInstallResult {
            engine_used: "esxi_kickstart".to_string(),
            target_disk,
            reboot_triggered: req.auto_reboot,
            summary: format!(
                "已完成 {} 无人值守安装暂存并注入 KS.CFG{}",
                inspected.distro_pretty_name,
                if req.auto_reboot {
                    "，主机正在重启进入 ESXi 安装"
                } else {
                    ""
                }
            ),
        });
    }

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

    if matches!(
        inspected.installer_engine.as_str(),
        "kickstart_kexec" | "preseed_kexec"
    ) {
        let is_preseed = inspected.installer_engine == "preseed_kexec";
        let (cfg_name, cfg_content, cmdline) = if is_preseed {
            (
                "preseed.cfg",
                build_preseed_cfg(&target_disk, &init_bundle),
                "auto=true priority=critical file=/preseed.cfg".to_string(),
            )
        } else {
            let repo_arg = if req.iso_source == "embedded" {
                let iso_bn = req
                    .embedded_iso_path
                    .as_deref()
                    .and_then(|p| p.rsplit('/').next())
                    .unwrap_or("payload.iso");
                format!(" inst.repo=hd:LABEL=LINUX_INIT_LIVE:/payload/{}", iso_bn)
            } else {
                String::new()
            };
            (
                "ks.cfg",
                build_kickstart_cfg(
                    &target_disk,
                    &req.root_fstype,
                    req.swap_size_mb,
                    &init_bundle,
                ),
                format!("inst.text inst.ks=file:///ks.cfg{}", repo_arg),
            )
        };
        let cfg_b64 = B64.encode(cfg_content.as_bytes());
        emit_log(
            app,
            "info",
            "裸机装机",
            format!(
                "正在使用引擎 B ({}) 将 {} 注入 initrd cpio 并加载内核...",
                inspected.installer_engine, cfg_name
            ),
        );
        let script = format!(
            r#"set -e
ISO_MNT={mnt_q}
rm -rf /tmp/kexec-boot /tmp/kexec-cpio
mkdir -p /tmp/kexec-boot /tmp/kexec-cpio
printf '%s' '{cfg_b64}' | base64 -d > /tmp/kexec-cpio/{cfg_name}
KERN="${{ISO_MNT}}{kern}"
INITRD="${{ISO_MNT}}{initrd}"
if [ ! -f "$KERN" ] || [ ! -f "$INITRD" ]; then
  echo "ERROR: 在挂载镜像 $ISO_MNT 中未找到引导内核或 initrd ($KERN)" >&2
  exit 1
fi
if ! command -v kexec >/dev/null 2>&1; then
  echo "ERROR: 远端 Live 环境未安装 kexec-tools，无法执行热引导" >&2
  exit 1
fi
cp -f "$KERN" /tmp/kexec-boot/vmlinuz
cp -f "$INITRD" /tmp/kexec-boot/initrd
# Append uncompressed newc cpio containing ks.cfg / preseed.cfg so it persists across kexec
if command -v cpio >/dev/null 2>&1; then
  (cd /tmp/kexec-cpio && find . -maxdepth 1 -type f | cpio -o -H newc 2>/dev/null) >> /tmp/kexec-boot/initrd
else
  cp -f /tmp/kexec-cpio/{cfg_name} /tmp/kexec-boot/{cfg_name}
fi
kexec -l /tmp/kexec-boot/vmlinuz --initrd=/tmp/kexec-boot/initrd --command-line={cmdline_q}
echo "[INSTALL] kexec 内核与 {cfg_name} 已加载，将在 2 秒后热切换至官方安装器..."
nohup sh -c 'sleep 2 && kexec -e' >/dev/null 2>&1 &
"#,
            mnt_q = sh_quote(iso_mountpoint),
            cfg_b64 = cfg_b64,
            cfg_name = cfg_name,
            kern = inspected.kernel_path,
            initrd = inspected.initrd_path,
            cmdline_q = sh_quote(&cmdline),
        );
        let out = session
            .exec_privileged(&script, app, "裸机装机")
            .await
            .context("执行引擎 B kexec 引导失败")?;
        if out.exit_code != 0 {
            anyhow::bail!("引擎 B 装机引导失败: {}", out.combined_error());
        }
        return Ok(BareMetalInstallResult {
            engine_used: inspected.installer_engine.clone(),
            target_disk,
            reboot_triggered: true,
            summary: format!(
                "已通过 {} 将 {} 的内核加载进 kexec 并触发热切换无人值守安装",
                inspected.installer_engine, inspected.distro_pretty_name
            ),
        });
    }

    // Engine A: SquashFS Direct Extract / Alpine Sys + chroot GRUB & full initialization
    let script = build_squashfs_install_script(probe, inspected, req, iso_mountpoint, &init_bundle)
        .map_err(|e| anyhow::anyhow!(e))?;
    emit_log(
        app,
        "info",
        "裸机装机",
        format!(
            "开始使用引擎 A ({}) 将 {} 安装至 {}（全程保持 SSH 连接与实时日志）...",
            inspected.installer_engine, inspected.distro_pretty_name, target_disk
        ),
    );
    let out = session
        .exec_privileged(&script, app, "裸机装机")
        .await
        .context("执行引擎 A 裸机装机脚本失败")?;
    if out.exit_code != 0 {
        anyhow::bail!("裸机装机执行失败: {}", out.combined_error());
    }

    Ok(BareMetalInstallResult {
        engine_used: inspected.installer_engine.clone(),
        target_disk: target_disk.clone(),
        reboot_triggered: req.auto_reboot,
        summary: format!(
            "已将 {} 安装至 {} 并完成 GRUB 引导与 chroot 初始化{}",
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
