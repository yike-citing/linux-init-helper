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
        }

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
                "SWAP_UUID=$(blkid -s UUID -o value {ps} 2>/dev/null || true)\n\
[ -n \"$SWAP_UUID\" ] && echo \"UUID=${{SWAP_UUID}} none swap sw 0 0\" >> /mnt/os_target/etc/fstab",
                ps = sh_quote(ps)
            )
        })
        .unwrap_or_default();

    let data_fstab_block = p_data
        .as_ref()
        .map(|pd| {
            format!(
                "DATA_UUID=$(blkid -s UUID -o value {pd} 2>/dev/null || true)\n\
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

    let init_b64 = B64.encode(init_bundle_sh.as_bytes());
    let reboot_line = if req.auto_reboot {
        "echo '[INSTALL] 裸机装机与全量初始化完成，将在 3 秒后自动重启进入新系统...'\n\
nohup sh -c 'sleep 3 && reboot' >/dev/null 2>&1 &"
    } else {
        "echo '[INSTALL] 裸机装机与全量初始化完成！请手动弹出引导盘并重启主机。'"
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
sleep 2

mkfs.vfat -F 32 -n EFI {p_efi_q}
{swap_fmt}
{mkfs_root}

mkdir -p /mnt/os_target
mount {p_root_q} /mnt/os_target
mkdir -p /mnt/os_target/boot/efi
mount {p_efi_q} /mnt/os_target/boot/efi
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
  for SFS in {squash_layers}; do
    if [ ! -f "$SFS" ]; then
      echo "ERROR: 镜像层文件不存在: $SFS" >&2
      exit 1
    fi
    echo "[INSTALL] 正在解压 $SFS ..."
    if command -v unsquashfs >/dev/null 2>&1; then
      unsquashfs -f -d /mnt/os_target "$SFS"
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
ROOT_UUID=$(blkid -s UUID -o value {p_root_q})
EFI_UUID=$(blkid -s UUID -o value {p_efi_q})
cat > /mnt/os_target/etc/fstab << EOF
UUID=${{ROOT_UUID}} / {root_fs} defaults 0 1
UUID=${{EFI_UUID}} /boot/efi vfat umask=0077 0 1
EOF
{swap_fstab}
{data_fstab}

echo "[INSTALL] 4/6 正在挂载伪文件系统并在 chroot 内安装 BIOS + UEFI GRUB 引导..."
for d in dev proc sys run; do
  mkdir -p "/mnt/os_target/$d"
  mount --rbind "/$d" "/mnt/os_target/$d" 2>/dev/null || mount -o bind "/$d" "/mnt/os_target/$d"
done
[ -f /etc/resolv.conf ] && cp -L /etc/resolv.conf /mnt/os_target/etc/resolv.conf 2>/dev/null || true

chroot /mnt/os_target /bin/sh -c '
  TD="$1"
  if command -v grub-install >/dev/null 2>&1; then
    grub-install --target=i386-pc --recheck "$TD" 2>/dev/null || true
    grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram 2>/dev/null || true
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

echo "[INSTALL] 6/6 正在同步落盘并安全卸载目标磁盘..."
sync
for d in run sys proc dev; do
  umount -l "/mnt/os_target/$d" 2>/dev/null || true
done
umount -l /mnt/os_target/boot/efi 2>/dev/null || true
umount -l /mnt/os_target 2>/dev/null || true
sync
{reboot_line}
"#,
        td_q = sh_quote(&target_disk),
        mnt_q = sh_quote(iso_mountpoint),
        parted_block = parted_cmds.join("\n"),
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

    // Resolve SSH public key from init_plan if present
    let mut resolved_pubkey: Option<String> = None;
    if let Some(plan) = &req.init_plan {
        if let Some(sk) = &plan.ssh_key {
            if let Some(kp) = sk.private_key_path.as_deref().filter(|s| !s.trim().is_empty()) {
                if let Ok(info) =
                    crate::ssh::keys::inspect_local_private_key(kp, sk.passphrase.as_deref())
                {
                    resolved_pubkey = Some(info.public_key_openssh);
                }
            }
        }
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
