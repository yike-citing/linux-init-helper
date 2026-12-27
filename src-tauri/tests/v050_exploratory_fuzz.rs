//! Round 3 Exploratory Boundary Fuzz & Stress Test Suite (v0.5.0)
//!
//! 覆盖 16 组高强度属性/模糊/边界压测，通过 `linux_init_tool_lib::*` 公开 API 验证：
//! 1. 全栈恶意注入载荷矩阵（36 种载荷 × 9 个模块）
//! 2. 64KB `/linit-cfg.bin` 槽位对齐、截断、超限、全位翻转与复杂密码零明文往返
//! 3. Windows BCD `patch_bcd_ramdisk_wim_path` 字节级模糊压测、零尺寸增长与连续修补校验和
//! 4. `vault.enc` V2 40B 头部 AAD 逐段翻转与 PBKDF2 DoS 轮数瞬时拒绝
//! 5. RFC 7233 HTTP Range（55+ 边界）与多区段物理/稀疏零填充 UDF 随机切片精确度
//! 6. 4 层嵌套存储拓扑（LUKS -> LVM -> MDADM RAID10 -> 4×NVMe + Live USB loop0）防误格与前缀邻盘边界
//! 7. ESXi CSV/JSON 恶劣样本与 Kickstart/Storage 边界压测
//! 8. 32 并发 `CancelHandle` 竞态压测 + 三生态模板脱敏往返与幂等性
//! 9. mDNS DNS 压缩指针死循环与畸形截断包零 panic 压测
//! 10. L2 原始以太网帧（QinQ/ARP/LLDP/LINIT2）与 SETIP 签名篡改压测
//! 11. `Utf8StreamDecoder` 多字节切分穷举 + Windows 流式上传分块与哨兵校验
//! 12. ESXi SOAP XML 转义/Cookie 解析 + 跨生态防火墙防锁死矩阵
//! 13. IPv4 `/31` 点对点校验、VLAN 报表/按需扫描注入、批量撞 IP 与 `sudo -S` 注入拦截
//! 14. SSH 密钥部署外发私钥文件名与多行公钥注入探索压测
//! 15. Linux `compile_cloud_init_nocloud` YAML/Shell 注入探索压测
//! 16. ESXi 多行字符串 DNS 切分与 RFC 7233 >u64::MAX 后缀范围溢出探索压测

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use linux_init_tool_lib::models::*;
use linux_init_tool_lib::ops::{
    batch_pool, boot_scripts, bootstrap_conn, clone_base, disks, esxi_init, esxi_probe, firewall,
    l2_discover, live_iso_builder, mdns_discover, mirrors, netboot, network, os_install, packages,
    shell_util, ssh_hardening, users, vault, vlan_scan, win_init,
};
use linux_init_tool_lib::ssh::{self, tunnel_iso, CancelHandle, Utf8StreamDecoder};
use linux_init_tool_lib::storage;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// 确定性 xorshift64* 伪随机数生成器（零外部依赖、100% 可复现）
struct Rng64(u64);

impl Rng64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "linit_r3_fuzz_{}_{}",
        tag,
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn dummy_linux_probe() -> HostProbeInfo {
    HostProbeInfo {
        connected_host: "10.0.0.10".into(),
        connected_port: 22,
        connected_user: "root".into(),
        is_root: true,
        can_sudo: true,
        os_id: "ubuntu".into(),
        os_pretty_name: "Ubuntu 24.04 LTS".into(),
        version_id: "24.04".into(),
        version_codename: "noble".into(),
        is_armbian: false,
        is_raspbian: false,
        distro_family: DistroFamily::Debian,
        arch: "x86_64".into(),
        kernel: "6.8.0".into(),
        hostname: "fuzz-node".into(),
        machine_id: "mid-001".into(),
        timezone: "UTC".into(),
        system_time: String::new(),
        uptime: String::new(),
        memory_summary: "8 GiB".into(),
        swap_total_mb: 0,
        network_manager: NetworkManagerKind::Nmcli,
        nics: vec![NicInfo {
            name: "eth0".into(),
            mac: "aa:bb:cc:dd:ee:01".into(),
            state: "UP".into(),
            ipv4_cidr: "10.0.0.10/24".into(),
            gateway: "10.0.0.1".into(),
            dns: vec!["223.5.5.5".into()],
            connection_name: "Wired connection 1".into(),
            is_primary: true,
            is_dhcp: false,
        }],
        ssh_port: 22,
        ssh_password_auth: true,
        ssh_pubkey_auth: true,
        ssh_permit_root: "yes".into(),
        mdns_installed: false,
        mdns_active: false,
        firewall_type: "ufw".into(),
        firewall_active: true,
        firewall_info: FirewallProbeInfo::default(),
        selinux_mode: "disabled".into(),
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
        root_disk_type: "ext4".into(),
        time_sync_svc: "systemd-timesyncd".into(),
        privilege_tool: "root".into(),
        sshd_has_include_dir: true,
        netplan_renderer: String::new(),
        apt_deb822: true,
        resolved_active: true,
        boot_info: BootOrchestrationProbe::default(),
        storage_info: StorageProbeInfo::default(),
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
        primary_nic_speed_mbps: Some(1000),
        os_family: OsFamily::Linux,
        windows_info: None,
        esxi_info: None,
    }
}

fn make_baseline_req() -> BaselineConfigReq {
    BaselineConfigReq {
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
        swap_size_mb: 2048,
        optimize_limits_nofile: false,
        enable_bbr: false,
        enable_ipv4_forward: false,
        disable_sleep_suspend: false,
        limit_journal_size: false,
        cpu_governor: "keep".into(),
        custom_post_script: None,
    }
}

fn make_boot_script_req() -> BootScriptConfigReq {
    BootScriptConfigReq {
        name: "fuzz-boot".into(),
        description: "fuzz".into(),
        local_script_path: None,
        script_content: "#!/bin/sh\necho ok\n".into(),
        remote_script_path: "/usr/local/bin/fuzz-boot.sh".into(),
        script_args: String::new(),
        run_user: "root".into(),
        working_dir: None,
        run_type: "oneshot".into(),
        timing_mode: "immediate".into(),
        delay_sec: 0,
        install_target: String::new(),
        sysv_priority: 90,
        after_units: vec![],
        before_units: vec![],
        timeout_sec: 60,
        run_immediately: false,
    }
}

fn make_ssh_key_req() -> SshKeySetupReq {
    SshKeySetupReq {
        target_username: "root".into(),
        auto_generate_key: false,
        private_key_path: None,
        passphrase: None,
        generate_algorithm: "ed25519".into(),
        generate_key_name: None,
        overwrite_authorized_keys: false,
        upload_private_key_to_remote: false,
        write_local_ssh_config: false,
        local_ssh_alias: None,
        disable_password_login: false,
        permit_root_login: "keep".into(),
    }
}

/// 构造最小合法 BCD Registry Hive (`regf` + 1 `hbin` + `vk` + `REG_BINARY` 含目标 WIM 路径)
fn build_synthetic_bcd_hive(wim_path_in_hive: &str) -> (Vec<u8>, usize, usize) {
    let mut hive = vec![0u8; 8192];
    hive[0..4].copy_from_slice(b"regf");
    hive[4..8].copy_from_slice(&1u32.to_le_bytes());
    hive[8..12].copy_from_slice(&1u32.to_le_bytes());
    hive[40..44].copy_from_slice(&4096u32.to_le_bytes());

    let hbin = 4096usize;
    hive[hbin..hbin + 4].copy_from_slice(b"hbin");
    hive[hbin + 4..hbin + 8].copy_from_slice(&0u32.to_le_bytes());
    hive[hbin + 8..hbin + 12].copy_from_slice(&4096u32.to_le_bytes());

    let mut blob = vec![0u8; 32];
    let wim_with_nul = format!("{}\0", wim_path_in_hive);
    let wim_u16: Vec<u8> = wim_with_nul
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

    let vk_cell = hbin + 0x20;
    hive[vk_cell..vk_cell + 4].copy_from_slice(&(-0x60i32).to_le_bytes());
    let vk = vk_cell + 4;
    hive[vk..vk + 2].copy_from_slice(b"vk");
    hive[vk + 4..vk + 8].copy_from_slice(&(blob.len() as u32).to_le_bytes());
    hive[vk + 8..vk + 12].copy_from_slice(&(data_rel as u32).to_le_bytes());
    hive[vk + 12..vk + 16].copy_from_slice(&3u32.to_le_bytes()); // REG_BINARY

    let abs_slot = hbin + data_rel + 4 + 32;
    (hive, vk, abs_slot)
}

fn compute_bcd_regf_checksum(hive: &[u8]) -> u32 {
    let mut chk = 0u32;
    for i in 0..127usize {
        let o = i * 4;
        chk ^= u32::from_le_bytes([hive[o], hive[o + 1], hive[o + 2], hive[o + 3]]);
    }
    if chk == 0xFFFF_FFFF {
        0xFFFF_FFFE
    } else if chk == 0 {
        1
    } else {
        chk
    }
}

// ============================================================================
// 1. 全栈恶意注入载荷矩阵（36 种载荷 × 9 个模块）
// ============================================================================
#[test]
fn fuzz_injection_payload_matrix_across_all_builders() {
    let payloads: &[&str] = &[
        "'; id; #",
        "$(touch /tmp/pwn)",
        "`id`",
        "a\nroot:pwned",
        "a\r\nExecStart=/bin/sh",
        "\0",
        "-oProxyCommand=id",
        r"\\evil.com\share\a.json",
        r"C:\tmp\evil.exe:a.json",
        r"C:\tmp\CON.foo.json",
        "a|b",
        "100;reboot",
        // 额外 24 种高危变体，总计 36 种载荷
        "a&b",
        "a&&id",
        "a||id",
        "$(id)",
        "${IFS}id",
        "a>b",
        "a<b",
        "a\\nb",
        "a'b",
        "a\"b",
        r"..\..\etc\passwd",
        "/etc/../shadow",
        r"\\.\PhysicalDrive0",
        r"\??\C:\boot.ini",
        "C:CON.vib",
        "C:NUL.zip",
        "--allow-unauthenticated",
        "-f",
        "a\tb",
        "a\x07b",
        "a\x1b[31mb",
        "@rule[0]; id",
        "80/tcp; reboot",
        "Asia/Shanghai\nExecStart=/bin/sh",
    ];
    assert!(payloads.len() >= 30);

    let probe = dummy_linux_probe();
    let mut violations: Vec<String> = Vec::new();

    for &p in payloads {
        // 1.1 ops::mirrors (custom_base_url) — 原始载荷及 https:// 前缀拼接载荷必须全部被拒
        if mirrors::validate_custom_mirror_url(p).is_ok() {
            violations.push(format!("mirrors::validate_custom_mirror_url accepted raw {:?}", p));
        }
        let prefixed_url = format!("https://mirror.internal/{}", p);
        let url_contains_illegal = p.chars().any(|c| {
            !(c.is_ascii_alphanumeric()
                || matches!(c, '.' | '-' | '_' | '~' | ':' | '/' | '@' | '+' | '[' | ']'))
        });
        if url_contains_illegal {
            let mreq = MirrorSwitchReq {
                mirror_id: "custom".into(),
                custom_base_url: Some(prefixed_url.clone()),
                use_https: true,
                configure_epel: false,
                refresh_cache: false,
            };
            if mirrors::build_mirror_switch_script(&probe, &mreq).is_ok() {
                violations.push(format!(
                    "mirrors::build_mirror_switch_script accepted illegal URL {:?}",
                    prefixed_url
                ));
            }
        }

        // 1.2 ops::clone_base (timezone, ntp_server, firewall_allow_ports)
        if clone_base::validate_timezone(p).is_ok() {
            violations.push(format!("clone_base::validate_timezone accepted {:?}", p));
        }
        let mut bl_ntp = make_baseline_req();
        bl_ntp.enable_ntp = true;
        bl_ntp.ntp_server = Some(p.to_string());
        // 含非 [A-Za-z0-9.-:] 或前导 '-' 均不得放行（防参数注入）；跳过无害的 C:CON.vib（含 IPv6 合法字符 ':' 与 '.'）
        let ntp_is_hostile = p.starts_with('-')
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
        if ntp_is_hostile && clone_base::build_timezone_ntp_script(&bl_ntp).is_ok() {
            violations.push(format!(
                "BUG[ops/clone_base.rs:36]: validate_ntp_server accepted leading-dash/hostile ntp_server {:?}",
                p
            ));
        }
        if clone_base::validate_firewall_allow_ports(&[p.to_string()]).is_ok() {
            violations.push(format!(
                "clone_base::validate_firewall_allow_ports accepted {:?}",
                p
            ));
        }
        let mut bl_fw = make_baseline_req();
        bl_fw.firewall_allow_ports = vec![p.to_string()];
        if clone_base::build_baseline_main_script(&probe, &bl_fw, false).is_ok() {
            violations.push(format!(
                "clone_base::build_baseline_main_script accepted firewall_allow_ports {:?}",
                p
            ));
        }

        // 1.3 ops::boot_scripts (working_dir, remote_script_path, script_args)
        if p != "/etc/../shadow" && boot_scripts::validate_working_dir(p).is_ok() {
            violations.push(format!(
                "boot_scripts::validate_working_dir accepted raw {:?}",
                p
            ));
        }
        let wd_abs = format!("/opt/{}", p);
        let wd_has_danger = p.chars().any(|c| {
            c.is_control()
                || matches!(c, '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>')
        });
        if wd_has_danger && boot_scripts::validate_working_dir(&wd_abs).is_ok() {
            violations.push(format!(
                "boot_scripts::validate_working_dir accepted {:?}",
                wd_abs
            ));
        }
        if boot_scripts::validate_remote_script_path(p).is_ok() {
            violations.push(format!(
                "boot_scripts::validate_remote_script_path accepted {:?}",
                p
            ));
        }
        let arg_has_danger = p.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\\'
                )
        });
        if arg_has_danger && boot_scripts::validate_and_split_script_args(p).is_ok() {
            violations.push(format!(
                "boot_scripts::validate_and_split_script_args accepted {:?}",
                p
            ));
        }

        // 1.4 ops::packages (leading '-', shell/control metachars, leading '/' or '..' local-path injection)
        // 注：Linux 合法包名允许 Gentoo `cat/pkg`、Debian `pkg:arch`、版本号 `.`，故 C:CON.vib 属无害字面量，仅断言真正非法的载荷
        let pkg_is_hostile = p.starts_with('-')
            || p.starts_with('/')
            || p.contains("..")
            || !p.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.' | '/' | ':')
            });
        if pkg_is_hostile {
            if packages::build_package_ops_script(&probe, &[p.to_string()], &[], false).is_ok() {
                violations.push(format!(
                    "BUG[ops/packages.rs:45]: is_valid_pkg_name accepted hostile install package {:?}",
                    p
                ));
            }
            if packages::build_package_ops_script(&probe, &[], &[p.to_string()], false).is_ok() {
                violations.push(format!(
                    "BUG[ops/packages.rs:45]: is_valid_pkg_name accepted hostile remove package {:?}",
                    p
                ));
            }
            if packages::validate_safe_uninstall_packages(&[p.to_string()]).is_ok() {
                violations.push(format!(
                    "BUG[ops/packages.rs:45]: validate_safe_uninstall_packages accepted hostile package {:?}",
                    p
                ));
            }
        }

        // 1.5 ops::users (username rejection + password \n/\r/\0 injection + safe sh_quote)
        if shell_util::validate_linux_username(p).is_ok() {
            violations.push(format!("shell_util::validate_linux_username accepted {:?}", p));
        }
        let has_pwd_ctl = p.contains(['\n', '\r', '\0']);
        let cu_req = UserCreateReq {
            username: "opsuser".into(),
            password: p.to_string(),
            shell: "/bin/bash".into(),
            create_home: true,
            grant_sudo: false,
            nopasswd_sudo: false,
        };
        let cp_req = UserPasswordReq {
            username: "opsuser".into(),
            new_password: p.to_string(),
        };
        if has_pwd_ctl {
            if users::build_create_user_script(&cu_req, false).is_ok() {
                violations.push(format!(
                    "users::build_create_user_script accepted control-char password {:?}",
                    p
                ));
            }
            if users::build_change_password_script(&cp_req, false).is_ok() {
                violations.push(format!(
                    "users::build_change_password_script accepted control-char password {:?}",
                    p
                ));
            }
        } else if let Ok(sh) = users::build_change_password_script(&cp_req, false) {
            // 非控制字符密码允许，但必须经 sh_quote 严格包裹在单引号中，绝不裸露可执行
            let expected_quoted = shell_util::sh_quote(p);
            if !sh.contains(&expected_quoted) {
                violations.push(format!(
                    "users::build_change_password_script did not sh_quote password {:?}",
                    p
                ));
            }
        }

        // 1.6 ops::network (connection_name injection — 包含前导 '-' 如 -oProxyCommand=id)
        let conn_res = network::validate_connection_name(p);
        if conn_res.is_ok() {
            // 对合法非危险测试项再检查是否在 nmcli 脚本中产生选项注入
            if p.starts_with('-')
                || p.chars().any(|c| {
                    c.is_control()
                        || matches!(
                            c,
                            '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\\'
                        )
                })
            {
                violations.push(format!(
                    "BUG[ops/network.rs:167]: validate_connection_name accepted dangerous/leading-dash payload {:?}",
                    p
                ));
            }
        }

        // 1.7 ops::firewall (OpenWrt uci delete raw_spec injection)
        let mut ow_probe = probe.clone();
        ow_probe.distro_family = DistroFamily::OpenWrt;
        ow_probe.is_openwrt = true;
        ow_probe.firewall_info = FirewallProbeInfo {
            backend: "fw4/uci".into(),
            active: true,
            enabled_on_boot: true,
            default_incoming: "deny".into(),
            default_outgoing: "allow".into(),
            default_zone: "wan".into(),
            available_zones: vec!["wan".into()],
            rules: vec![FirewallRuleEntry {
                id: "r1".into(),
                backend: "fw4/uci".into(),
                action: "ALLOW".into(),
                protocol: "tcp".into(),
                port_or_service: "8080".into(),
                source: "any".into(),
                direction: "IN".into(),
                zone_or_chain: "wan".into(),
                comment: String::new(),
                raw_spec: p.to_string(),
                is_ssh_protected: false,
            }],
            listening_ports: vec![],
        };
        let ow_req = FirewallConfigReq {
            service_action: "keep".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "keep".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: "wan".into(),
            add_rules: vec![],
            remove_rule_ids: vec!["r1".into()],
            rollback_timeout_secs: 0,
        };
        if firewall::build_firewall_mgmt_script(&ow_probe, &ow_req).is_ok() {
            violations.push(format!(
                "firewall::build_firewall_mgmt_script(OpenWrt) accepted malicious raw_spec {:?}",
                p
            ));
        }

        // 1.8 ops::esxi_init (username injection & local VIB path traversal/UNC/ADS/reserved)
        let mut ep = EsxiInitPlan::default();
        ep.enable_create_account = true;
        ep.create_account = Some(EsxiAccountCreateReq {
            username: p.to_string(),
            password: "ValidPass@123!".into(),
            description: "fuzz".into(),
            role: "Admin".into(),
        });
        if esxi_init::build_esxi_accounts_sh(&ep, false).is_ok() {
            violations.push(format!(
                "esxi_init::build_esxi_accounts_sh accepted username {:?}",
                p
            ));
        }
        if esxi_init::build_esxi_ssh_key_sh(
            p,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host",
            false,
        )
        .is_ok()
        {
            violations.push(format!(
                "esxi_init::build_esxi_ssh_key_sh accepted username {:?}",
                p
            ));
        }
        if esxi_init::validate_local_vib_path_syntax(p).is_ok() {
            violations.push(format!(
                "BUG[ops/esxi_init.rs:73]: validate_local_vib_path_syntax accepted malicious path {:?}",
                p
            ));
        }
        // 同时将 .json 替换为 .vib 验证 UNC / ADS / 保留设备名在合法扩展名下依然被拦
        let vib_variant = p.replace(".json", ".vib");
        if esxi_init::validate_local_vib_path_syntax(&vib_variant).is_ok() {
            violations.push(format!(
                "BUG[ops/esxi_init.rs:73]: validate_local_vib_path_syntax accepted malicious .vib path {:?}",
                vib_variant
            ));
        }

        // 1.9 ops::win_init (Winget $(...) package ID injection & pagefile_drive invalid char)
        if win_init::validate_winget_package_id(p).is_ok() {
            violations.push(format!(
                "win_init::validate_winget_package_id accepted {:?}",
                p
            ));
        }
        let mut wp = WindowsInitPlan::default();
        wp.enable_winget_mgmt = true;
        wp.install_packages = vec![p.to_string()];
        if win_init::build_win_features_and_winget_ps1(&wp).is_ok() {
            violations.push(format!(
                "win_init::build_win_features_and_winget_ps1 accepted {:?}",
                p
            ));
        }
        if win_init::validate_pagefile_drive(p).is_ok() {
            violations.push(format!("win_init::validate_pagefile_drive accepted {:?}", p));
        }
        let mut wp_pf = WindowsInitPlan::default();
        wp_pf.enable_pagefile = true;
        wp_pf.pagefile_mode = "fixed".into();
        wp_pf.pagefile_drive = p.to_string();
        wp_pf.pagefile_size_mb = 4096;
        if win_init::build_win_pagefile_ps1(&wp_pf).is_ok() {
            violations.push(format!("win_init::build_win_pagefile_ps1 accepted {:?}", p));
        }
    }

    // 确认 boot_scripts 部署完整脚本遇到非法 working_dir/script_args 时返回 Err
    let mut bad_bs = make_boot_script_req();
    bad_bs.working_dir = Some("/tmp\nExecStart=/bin/sh".into());
    assert!(boot_scripts::build_boot_script_deploy_script(&probe, &bad_bs).is_err());

    assert!(
        violations.is_empty(),
        "Injection payload matrix uncovered {} real security boundary defects:\n{}",
        violations.len(),
        violations.join("\n")
    );
}

// ============================================================================
// 2. 64KB `/linit-cfg.bin` 槽位破坏性模糊压测
// ============================================================================
#[test]
fn fuzz_live_iso_64kb_config_slot_mutations_and_alignment() {
    let tmp = make_temp_dir("slot64k");

    // 2.1 复杂密码（含引号、反斜杠、中文、方括号、Shell 元字符）+ 多条 OpenSSH 公钥往返编码 + 零明文泄露
    let complex_pwd = "P@ss'\"\\中文[123]{$}(id);|&`!";
    let keys = vec![
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFuzzKeyOne ops1@lab".to_string(),
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDFuzzKeyTwo ops2@lab".to_string(),
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIFuzzKeyThree ops3@lab".to_string(),
    ];
    let cfg = LiveIsoSlotConfig {
        root_password_sha512: None,
        root_password_plain: Some(complex_pwd.to_string()),
        ssh_authorized_keys: keys.clone(),
        passive_vlan_sniff: true,
        vlan_allowlist: vec![0, 200, 10, 200, 4094, 4095, 1],
        console_hint: Some("http://10.0.0.1:18080".into()),
    };

    let (slot, sha_hex) = live_iso_builder::encode_live_iso_config_slot(&cfg).unwrap();
    assert_eq!(slot.len(), live_iso_builder::LINIT_CFG_SLOT_SIZE);
    assert_eq!(&slot[0..32], live_iso_builder::LINIT_CFG_SLOT_MAGIC);
    let payload_len = u32::from_le_bytes([slot[32], slot[33], slot[34], slot[35]]) as usize;
    assert!(payload_len > 0 && payload_len <= 65468);

    // 严禁任何明文密码子串出现在 64KiB 槽位任意字节中
    let slot_lossy = String::from_utf8_lossy(&slot);
    assert!(!slot_lossy.contains(complex_pwd));
    assert!(!slot_lossy.contains("中文[123]"));
    assert!(!slot_lossy.contains("root_password_plain"));

    let (decoded, decoded_sha) = live_iso_builder::decode_live_iso_config_slot(&slot).unwrap();
    assert_eq!(decoded_sha, sha_hex);
    assert!(decoded.root_password_plain.is_none());
    let hash_str = decoded
        .root_password_sha512
        .as_deref()
        .expect("sha512 hash present");
    assert!(hash_str.starts_with("$6$"));
    // 使用同一盐值确定性复现 SHA-512 crypt，验证复杂 UTF-8/符号密码哈希精确一致
    let salt_part = hash_str.split('$').nth(2).unwrap();
    assert_eq!(
        live_iso_builder::sha512_crypt_with_salt(complex_pwd, salt_part).unwrap(),
        hash_str
    );
    assert_eq!(decoded.ssh_authorized_keys, keys);
    assert_eq!(decoded.vlan_allowlist, vec![1, 10, 200, 4094]);
    assert_eq!(
        decoded.console_hint.as_deref(),
        Some("http://10.0.0.1:18080")
    );

    // 2.2 穷举翻转 header [0..68] 全部 544 bit 以及 payload [68..68+payload_len] 全部 bit，必须 100% 被拒绝！
    for byte_idx in 0..(68 + payload_len) {
        for bit in 0..8u8 {
            let mut mutated = slot.clone();
            mutated[byte_idx] ^= 1u8 << bit;
            assert!(
                live_iso_builder::decode_live_iso_config_slot(&mutated).is_err(),
                "bitflip at byte {} bit {} MUST be rejected by Magic/Len/SHA-256 check",
                byte_idx,
                bit
            );
        }
    }

    // 2.3 长度越界（>65468）与截断槽位全部拒绝
    for bad_len in [0u32, 65469u32, 65536u32, u32::MAX] {
        let mut bad_slot = slot.clone();
        bad_slot[32..36].copy_from_slice(&bad_len.to_le_bytes());
        assert!(live_iso_builder::decode_live_iso_config_slot(&bad_slot).is_err());
    }
    for trunc_len in [0usize, 31, 32, 68, 2048, 65535] {
        assert!(live_iso_builder::decode_live_iso_config_slot(&slot[..trunc_len]).is_err());
    }
    // 编码侧 JSON 超出 65468B 上限必拒
    let huge_cfg = LiveIsoSlotConfig {
        ssh_authorized_keys: (0..260)
            .map(|i| format!("ssh-ed25519 {} user{}@lab", "A".repeat(250), i))
            .collect(),
        ..Default::default()
    };
    assert!(live_iso_builder::encode_live_iso_config_slot(&huge_cfg).is_err());

    // 2.4 2048B 未对齐 Magic（含跨越 4MiB 流式扫描块边界）、双 Magic、截断文件均必拒
    for bad_off in [1usize, 512, 1024, 2047, 2049, 4095] {
        let iso_p = tmp.join(format!("unaligned_{}.iso", bad_off));
        let out_p = tmp.join(format!("unaligned_{}_out.iso", bad_off));
        let mut img = vec![0xA5u8; 128 * 1024];
        img[bad_off..bad_off + 32].copy_from_slice(live_iso_builder::LINIT_CFG_SLOT_MAGIC);
        std::fs::write(&iso_p, &img).unwrap();
        let err = live_iso_builder::patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: iso_p.to_string_lossy().into(),
            output_iso_path: out_p.to_string_lossy().into(),
            config: cfg.clone(),
        })
        .unwrap_err();
        assert!(
            err.contains("2048B"),
            "offset {} should fail alignment check, got: {}",
            bad_off,
            err
        );
    }

    // 跨 4MiB 扫描窗口边界（4*1024*1024 - 16）未对齐 Magic 必须被精确检出并拒绝
    {
        let iso_p = tmp.join("boundary_4mib.iso");
        let out_p = tmp.join("boundary_4mib_out.iso");
        let mut img = vec![0u8; 4 * 1024 * 1024 + 128 * 1024];
        let off = 4 * 1024 * 1024 - 16;
        img[off..off + 32].copy_from_slice(live_iso_builder::LINIT_CFG_SLOT_MAGIC);
        std::fs::write(&iso_p, &img).unwrap();
        let err = live_iso_builder::patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: iso_p.to_string_lossy().into(),
            output_iso_path: out_p.to_string_lossy().into(),
            config: cfg.clone(),
        })
        .unwrap_err();
        assert!(err.contains("2048B"));
    }

    // 双 Magic 必拒
    {
        let iso_p = tmp.join("double_magic.iso");
        let out_p = tmp.join("double_magic_out.iso");
        let mut img = vec![0u8; 256 * 1024];
        img[2048..2048 + 32].copy_from_slice(live_iso_builder::LINIT_CFG_SLOT_MAGIC);
        img[131072..131072 + 32].copy_from_slice(live_iso_builder::LINIT_CFG_SLOT_MAGIC);
        std::fs::write(&iso_p, &img).unwrap();
        let err = live_iso_builder::patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: iso_p.to_string_lossy().into(),
            output_iso_path: out_p.to_string_lossy().into(),
            config: cfg.clone(),
        })
        .unwrap_err();
        assert!(err.contains("唯一 1 处"));
    }

    // 截断文件（<64KiB 及尾部不足 64KiB）必拒
    {
        let small_p = tmp.join("trunc_small.iso");
        std::fs::write(&small_p, vec![0u8; 32768]).unwrap();
        assert!(live_iso_builder::patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: small_p.to_string_lossy().into(),
            output_iso_path: tmp.join("trunc_small_out.iso").to_string_lossy().into(),
            config: cfg.clone(),
        })
        .is_err());

        let tail_p = tmp.join("trunc_tail.iso");
        let mut tail_img = vec![0u8; 65536 + 2048];
        tail_img[4096..4096 + 32].copy_from_slice(live_iso_builder::LINIT_CFG_SLOT_MAGIC);
        std::fs::write(&tail_p, &tail_img).unwrap();
        assert!(live_iso_builder::patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: tail_p.to_string_lossy().into(),
            output_iso_path: tmp.join("trunc_tail_out.iso").to_string_lossy().into(),
            config: cfg.clone(),
        })
        .is_err());
    }

    // 合法 2048B 对齐槽位无损补丁：前后字节纹丝不动，且可无损解码
    {
        let base_p = tmp.join("valid_base.iso");
        let out_p = tmp.join("valid_patched.iso");
        let mut img = vec![0x5Au8; 192 * 1024];
        let slot_off = 32 * 1024; // 16 * 2048
        img[slot_off..slot_off + 32].copy_from_slice(live_iso_builder::LINIT_CFG_SLOT_MAGIC);
        std::fs::write(&base_p, &img).unwrap();

        let res = live_iso_builder::patch_live_iso_config_slot(&LiveIsoSlotPatchReq {
            base_iso_path: base_p.to_string_lossy().into(),
            output_iso_path: out_p.to_string_lossy().into(),
            config: cfg,
        })
        .unwrap();
        assert_eq!(res.slot_offset, slot_off as u64);
        let patched_bytes = std::fs::read(&out_p).unwrap();
        assert_eq!(patched_bytes.len(), img.len());
        assert_eq!(&patched_bytes[..slot_off], &img[..slot_off]);
        assert_eq!(
            &patched_bytes[slot_off + 65536..],
            &img[slot_off + 65536..]
        );
        let (dec2, sha2) =
            live_iso_builder::decode_live_iso_config_slot(&patched_bytes[slot_off..slot_off + 65536])
                .unwrap();
        assert_eq!(sha2, res.payload_sha256);
        assert_eq!(dec2.ssh_authorized_keys, keys);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 3. Windows BCD `patch_bcd_ramdisk_wim_path` 字节级模糊压测
// ============================================================================
#[test]
fn fuzz_bcd_hive_patch_bounds_and_idempotency() {
    // 3.1 空/截断/畸形 regf 头与异常 hbin/cell 偏移全部安全返回 Err，0 panic
    assert!(os_install::patch_bcd_ramdisk_wim_path(b"", "\\linit\\boot.wim").is_err());
    assert!(os_install::patch_bcd_ramdisk_wim_path(b"regf", "\\linit\\boot.wim").is_err());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&vec![0u8; 4095], "\\linit\\boot.wim").is_err());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&vec![0u8; 8192], "\\linit\\boot.wim").is_err());

    let (base_hive, vk_off, abs_slot) = build_synthetic_bcd_hive("\\sources\\boot.wim");

    // 破坏性结构突变集
    let mut bad_magic = base_hive.clone();
    bad_magic[3] = b'X';
    assert!(os_install::patch_bcd_ramdisk_wim_path(&bad_magic, "\\linit\\boot.wim").is_err());

    let mut bad_hbins_zero = base_hive.clone();
    bad_hbins_zero[40..44].copy_from_slice(&0u32.to_le_bytes());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&bad_hbins_zero, "\\linit\\boot.wim").is_err());

    let mut bad_hbins_oob = base_hive.clone();
    bad_hbins_oob[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&bad_hbins_oob, "\\linit\\boot.wim").is_err());

    let mut bad_hbin_sz = base_hive.clone();
    bad_hbin_sz[4096 + 8..4096 + 12].copy_from_slice(&4097u32.to_le_bytes()); // 非 4096 对齐
    assert!(os_install::patch_bcd_ramdisk_wim_path(&bad_hbin_sz, "\\linit\\boot.wim").is_err());

    let mut bad_cell_imin = base_hive.clone();
    bad_cell_imin[4096 + 0x20..4096 + 0x24].copy_from_slice(&i32::MIN.to_le_bytes());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&bad_cell_imin, "\\linit\\boot.wim").is_err());

    let mut bad_data_off = base_hive.clone();
    bad_data_off[vk_off + 8..vk_off + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&bad_data_off, "\\linit\\boot.wim").is_err());

    let mut inline_flag = base_hive.clone();
    inline_flag[vk_off + 4..vk_off + 8].copy_from_slice(&0x8000_0040u32.to_le_bytes());
    assert!(os_install::patch_bcd_ramdisk_wim_path(&inline_flag, "\\linit\\boot.wim").is_err());

    // 随机字节突变模糊压测（64 轮）：绝对不允许 panic
    let mut rng = Rng64::new(0xBCD0_2026);
    for _ in 0..64 {
        let mut fuzzed = base_hive.clone();
        let flips = 1 + rng.next_usize(16);
        for _ in 0..flips {
            let idx = rng.next_usize(fuzzed.len());
            fuzzed[idx] ^= rng.next_u8();
        }
        let _ = os_install::patch_bcd_ramdisk_wim_path(&fuzzed, "\\linit\\boot.wim");
    }

    // 3.2 超长路径（>17 字符如 \linit_pe\boot.wim）与非法路径必拒
    for bad_path in [
        "\\linit_pe\\boot.wim",        // 18 chars > 17
        "\\sources\\boot1.wim",        // 18 chars > 17
        "\\very\\long\\ramdisk\\boot.wim",
        "linit\\boot.wim",             // 缺少前导反斜杠
        "",                            // 空
        "\\linit\0\\boot.wim",         // NUL 字节
    ] {
        assert!(
            os_install::patch_bcd_ramdisk_wim_path(&base_hive, bad_path).is_err(),
            "invalid/oversized BCD path {:?} must be rejected",
            bad_path
        );
    }

    // 3.3 合法短路径 \linit\boot.wim：严格零尺寸增长 + 4B 对齐 + 0x1FC XOR 校验和正确
    let patched = os_install::patch_bcd_ramdisk_wim_path(&base_hive, "\\linit\\boot.wim").unwrap();
    assert_eq!(patched.len(), base_hive.len(), "delta MUST be strictly 0");
    assert_eq!(abs_slot % 4, 0, "BCDE_DEVICE WIM path slot MUST remain 4B aligned");
    assert_eq!(
        u32::from_le_bytes([patched[40], patched[41], patched[42], patched[43]]),
        4096
    );
    assert_eq!(&patched[vk_off + 4..vk_off + 12], &base_hive[vk_off + 4..vk_off + 12]);
    let stored_chk = u32::from_le_bytes([
        patched[0x1FC],
        patched[0x1FD],
        patched[0x1FE],
        patched[0x1FF],
    ]);
    assert_eq!(stored_chk, compute_bcd_regf_checksum(&patched));
    // 已替换后再次调用（原 \sources\boot.wim 不再存在）必须报错，防止静默误操作
    assert!(os_install::patch_bcd_ramdisk_wim_path(&patched, "\\linit\\boot.wim").is_err());

    // 3.4 连续两次修补（大小写无关匹配 -> 二次修补为 \linit\boot.wim）：保持零尺寸增长、4B 对齐、seq 递增、0x1FC 100% 合法
    let pass1 = os_install::patch_bcd_ramdisk_wim_path(&base_hive, "\\SOURCES\\BOOT.WIM").unwrap();
    assert_eq!(pass1.len(), base_hive.len());
    assert_eq!(u32::from_le_bytes([pass1[4], pass1[5], pass1[6], pass1[7]]), 2);
    assert_eq!(u32::from_le_bytes([pass1[8], pass1[9], pass1[10], pass1[11]]), 2);
    assert_eq!(
        u32::from_le_bytes([pass1[0x1FC], pass1[0x1FD], pass1[0x1FE], pass1[0x1FF]]),
        compute_bcd_regf_checksum(&pass1)
    );

    let pass2 = os_install::patch_bcd_ramdisk_wim_path(&pass1, "\\linit\\boot.wim").unwrap();
    assert_eq!(pass2.len(), base_hive.len());
    assert_eq!(abs_slot % 4, 0);
    assert_eq!(u32::from_le_bytes([pass2[4], pass2[5], pass2[6], pass2[7]]), 3);
    assert_eq!(u32::from_le_bytes([pass2[8], pass2[9], pass2[10], pass2[11]]), 3);
    assert_eq!(
        u32::from_le_bytes([pass2[0x1FC], pass2[0x1FD], pass2[0x1FE], pass2[0x1FF]]),
        compute_bcd_regf_checksum(&pass2)
    );

    // 3.5 特殊校验和边界：前 127 DWORD 异或为 0 -> 存 1；异或为 0xFFFF_FFFF -> 存 0xFFFF_FFFE
    for (target_raw_xor, expected_stored) in [(0u32, 1u32), (0xFFFF_FFFFu32, 0xFFFF_FFFEu32)] {
        let mut edge_hive = base_hive.clone();
        // 预测修补后 seq 会变为 2，将 header 保留区 [0x1F8..0x1FC] 调整使前 127 dword 异或等于 target_raw_xor
        let mut pred = edge_hive.clone();
        pred[4..8].copy_from_slice(&2u32.to_le_bytes());
        pred[8..12].copy_from_slice(&2u32.to_le_bytes());
        let mut cur_xor = 0u32;
        for i in 0..126usize {
            let o = i * 4;
            cur_xor ^= u32::from_le_bytes([pred[o], pred[o + 1], pred[o + 2], pred[o + 3]]);
        }
        let tweak = cur_xor ^ target_raw_xor;
        edge_hive[126 * 4..127 * 4].copy_from_slice(&tweak.to_le_bytes());
        let out = os_install::patch_bcd_ramdisk_wim_path(&edge_hive, "\\linit\\boot.wim").unwrap();
        let chk = u32::from_le_bytes([out[0x1FC], out[0x1FD], out[0x1FE], out[0x1FF]]);
        assert_eq!(chk, expected_stored);
    }
}

// ============================================================================
// 4. `vault.enc` 密码学与防篡改压测（V2 40B 头逐段翻转 + DoS 轮数瞬时拒绝）
// ============================================================================
#[test]
fn fuzz_vault_header_aad_bitflip_and_dos_iterations() {
    let mut payload = vault::VaultPayload::default();
    payload.host_secrets.insert(
        "root:10.0.1.50:22".into(),
        vault::SavedHostSecrets {
            password: Some("UltraSecret#2026!".into()),
            sudo_password: Some("Sudo@Pass!99".into()),
            passphrase: Some("KeyPhrase$77".into()),
        },
    );
    payload.portable_ed25519_pem = Some("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----\n".into());
    payload.portable_ed25519_pub = Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFuzzVault ops@usb".into());

    let master_pwd = "VaultMaster@2026#Fuzz!";
    let salt = [0x3Cu8; 16];
    let key = vault::derive_key_pbkdf2(master_pwd, &salt, vault::MIN_PBKDF2_ITERATIONS);
    let enc = vault::encrypt_vault_bytes(&payload, &key, &salt, vault::MIN_PBKDF2_ITERATIONS)
        .expect("encrypt v2 vault");

    assert!(enc.len() > 40 + 16);
    assert_eq!(&enc[0..8], vault::VAULT_MAGIC_V2);
    let enc_lossy = String::from_utf8_lossy(&enc);
    assert!(!enc_lossy.contains("UltraSecret#2026!"));
    assert!(!enc_lossy.contains("SECRET_KEY_BODY"));

    // 正常解密验证
    let (dec, _, _, iters) = vault::decrypt_vault_bytes(&enc, master_pwd).unwrap();
    assert_eq!(iters, vault::MIN_PBKDF2_ITERATIONS);
    assert_eq!(
        dec.host_secrets["root:10.0.1.50:22"].password.as_deref(),
        Some("UltraSecret#2026!")
    );

    // 4.1 迭代轮数越界（99_999, 2_000_001, u32::MAX, 0, 1）必须瞬时拒绝（<50ms，零 DoS 阻塞）
    for bad_iters in [
        0u32,
        1u32,
        vault::MIN_PBKDF2_ITERATIONS - 1, // 99_999
        vault::MAX_PBKDF2_ITERATIONS + 1, // 2_000_001
        10_000_000u32,
        u32::MAX,
    ] {
        let mut dos = enc.clone();
        dos[8..12].copy_from_slice(&bad_iters.to_be_bytes());
        let t0 = Instant::now();
        let res = vault::decrypt_vault_bytes(&dos, master_pwd);
        let elapsed = t0.elapsed();
        assert!(res.is_err(), "iterations={} MUST be rejected", bad_iters);
        assert!(
            elapsed < Duration::from_millis(50),
            "iterations={} must fail fast without PBKDF2 DoS, took {:?}",
            bad_iters,
            elapsed
        );
        assert!(vault::encrypt_vault_bytes(&payload, &key, &salt, bad_iters).is_err());
    }

    // 4.2 翻转 Magic 全部 8 字节（0..8）-> 瞬时拒绝
    for idx in 0..8usize {
        let mut tampered = enc.clone();
        tampered[idx] ^= 0x01;
        assert!(
            vault::decrypt_vault_bytes(&tampered, master_pwd).is_err(),
            "magic flip at byte {} MUST fail",
            idx
        );
    }

    // 4.3 翻转 Iterations 区间（8..12）保持在合法范围内的细微篡改（触发 AAD + 派生密钥双拒绝）
    for xor_mask in [1u32, 2u32, 0x10u32, 0x1000u32] {
        let tweaked_iters = vault::MIN_PBKDF2_ITERATIONS ^ xor_mask;
        if (vault::MIN_PBKDF2_ITERATIONS..=vault::MAX_PBKDF2_ITERATIONS).contains(&tweaked_iters) {
            let mut tampered = enc.clone();
            tampered[8..12].copy_from_slice(&tweaked_iters.to_be_bytes());
            assert!(
                vault::decrypt_vault_bytes(&tampered, master_pwd).is_err(),
                "in-range iterations tweak {} MUST fail AES-GCM AAD",
                tweaked_iters
            );
        }
    }

    // 4.4 翻转 Salt（12..28）、Nonce（28..40）、密文与 GCM Tag（40..len）关键位置 -> 全部触发 AES-GCM 认证拒绝
    let mut flip_positions: Vec<usize> = vec![
        // Salt 首/中/尾多字节
        12, 13, 19, 27,
        // Nonce 首/中/尾多字节
        28, 29, 34, 39,
        // 密文首/中/尾
        40, 41, 40 + (enc.len() - 56) / 2, enc.len() - 17,
        // 16B GCM Tag 全部边界与抽样
        enc.len() - 16,
        enc.len() - 12,
        enc.len() - 8,
        enc.len() - 4,
        enc.len() - 1,
    ];
    flip_positions.sort_unstable();
    flip_positions.dedup();
    for pos in flip_positions {
        let mut tampered = enc.clone();
        tampered[pos] ^= 0x80;
        assert!(
            vault::decrypt_vault_bytes(&tampered, master_pwd).is_err(),
            "vault byte flip at offset {} MUST fail AES-GCM authentication",
            pos
        );
    }

    // 4.5 截断文件（0..56B）全部拒绝
    for trunc in [0usize, 8, 39, 40, 55] {
        assert!(vault::decrypt_vault_bytes(&enc[..trunc], master_pwd).is_err());
    }
}

// ============================================================================
// 5. RFC 7233 HTTP Range（55+ 边界）与多区段物理/稀疏零填充 UDF 随机切片压测
// ============================================================================
#[tokio::test]
async fn fuzz_http_range_and_udf_sparse_extent_slicing() {
    let range_cases: &[&str] = &[
        "bytes=0-0",
        "bytes=-0",
        "bytes=-1",
        "bytes=-5",
        "bytes=-99",
        "bytes=-100",
        "bytes=-101",
        "bytes=-99999999999999999999",
        "Bytes=10-",
        "BYTES=0-",
        "bytes=99-",
        "bytes=100-",
        "bytes=5-2",
        "bytes=0-10, 20-30",
        "bytes=0-0, 1-1, 2-2",
        "bytes=18446744073709551615-18446744073709551615",
        "bytes=0-18446744073709551615",
        "bytes=18446744073709551614-",
        "bytes=18446744073709551616-18446744073709551617",
        "bytes=-18446744073709551615",
        "bytes=",
        "bytes=-",
        "bytes=--5",
        "bytes=+5-10",
        "bytes=5-+10",
        "bytes=abc-def",
        "bytes=0-abc",
        "bytes=abc-10",
        "bytes=0-10-20",
        "bytes= 0 - 10 ",
        "bytes= 10 - ",
        "bytes= - 10 ",
        "  bytes=0-0  ",
        "bytes=99-99",
        "bytes=99-500",
        "bytes=100-100",
        "bytes=100-500",
        "bytes=1-1",
        "bytes=0-1",
        "bytes=0-99",
        "bytes=0-100",
        "items=0-10",
        "kilobytes=0-10",
        "",
        "   ",
        "bytes",
        "bytes=,",
        "bytes=0-10,",
        "bytes=,0-10",
        "bytes=0-10\r\n",
        "bytes=0\0-10",
        "bytes=999999999999999999999999-",
        "bytes=0-999999999999999999999999",
        "bYtEs=1-2",
        "bytes=50-50",
    ];
    assert!(range_cases.len() >= 50);

    // 5.1 全量无 panic 压测（55+ Range × 6 total_size = 330+ 组合）
    for &sz in &[0u64, 1, 2, 100, 1000, u64::MAX] {
        for &hdr in range_cases {
            let r1 = tunnel_iso::parse_http_byte_range(hdr, sz);
            let r2 = netboot::parse_http_byte_range(hdr, sz);
            if let tunnel_iso::HttpRangeResult::Partial { start, end } = r1 {
                assert!(sz > 0 && start <= end && end < sz, "tunnel_iso invalid bounds for {:?} sz={}", hdr, sz);
            }
            if let Some(Ok((start, end))) = r2 {
                assert!(sz > 0 && start <= end && end < sz, "netboot invalid bounds for {:?} sz={}", hdr, sz);
            }
        }
    }

    // 5.2 关键 RFC 7233 语义精确核验
    // tunnel_iso:
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=0-0", 100),
        tunnel_iso::HttpRangeResult::Partial { start: 0, end: 0 }
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=-0", 100),
        tunnel_iso::HttpRangeResult::Unsatisfiable
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=-1", 100),
        tunnel_iso::HttpRangeResult::Partial { start: 99, end: 99 }
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=-101", 100),
        tunnel_iso::HttpRangeResult::Partial { start: 0, end: 99 }
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("Bytes=10-", 100),
        tunnel_iso::HttpRangeResult::Partial { start: 10, end: 99 }
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=5-2", 100),
        tunnel_iso::HttpRangeResult::Unsatisfiable
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=0-0", 0),
        tunnel_iso::HttpRangeResult::Unsatisfiable
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=18446744073709551615-18446744073709551615", 100),
        tunnel_iso::HttpRangeResult::Unsatisfiable
    );
    assert_eq!(
        tunnel_iso::parse_http_byte_range("bytes=0-10, 20-30", 100),
        tunnel_iso::HttpRangeResult::Full
    );

    // netboot 单区间语义核验
    assert_eq!(netboot::parse_http_byte_range("bytes=0-0", 100), Some(Ok((0, 0))));
    assert_eq!(netboot::parse_http_byte_range("bytes=-0", 100), Some(Err(())));
    assert_eq!(netboot::parse_http_byte_range("bytes=-1", 100), Some(Ok((99, 99))));
    assert_eq!(netboot::parse_http_byte_range("Bytes=10-", 100), Some(Ok((10, 99))));
    assert_eq!(netboot::parse_http_byte_range("bytes=5-2", 100), Some(Err(())));
    assert_eq!(netboot::parse_http_byte_range("bytes=0-0", 0), Some(Err(())));

    // 5.3 多区段物理 + 稀疏零填充 UDF 文件跨区段随机偏移切片 100% 字节级精确
    let tmp = make_temp_dir("udf_sparse");
    let udf_path = tmp.join("sparse_udf.img");
    let mut rng = Rng64::new(0x5A17_F00D);

    // 构造 12 个物理扇区（24576B），各扇区填充可区分的确定性伪随机字节
    let mut backing = vec![0u8; 12 * 2048];
    for b in &mut backing {
        *b = (rng.next_u8()).max(1); // 非零字节，便于严格区分稀疏零区段！
    }
    std::fs::write(&udf_path, &backing).unwrap();

    // 7 段交错分布：物理 + 稀疏零 + 物理 + 稀疏零 + 物理 + 稀疏零 + 物理（非 2048 整倍尾段）
    let extents: Vec<(Option<u32>, u32)> = vec![
        (Some(1), 2048),
        (None, 4096),
        (Some(5), 1536),
        (None, 512),
        (Some(8), 3072),
        (None, 2048),
        (Some(2), 777),
    ];
    let total_size: u64 = extents.iter().map(|&(_, l)| l as u64).sum();
    assert_eq!(total_size, 14089);

    // 构建内存真值镜像
    let mut expected_full = Vec::with_capacity(total_size as usize);
    for &(opt_lba, len) in &extents {
        match opt_lba {
            Some(lba) => {
                let start = (lba as usize) * 2048;
                expected_full.extend_from_slice(&backing[start..start + (len as usize)]);
            }
            None => expected_full.extend(std::iter::repeat(0u8).take(len as usize)),
        }
    }
    assert_eq!(expected_full.len() as u64, total_size);

    // 固定边界 + 60 组随机偏移/跨区段切片
    let mut slice_ranges: Vec<(Option<String>, usize, usize, bool)> = vec![
        (None, 0, total_size as usize - 1, false),
        (Some("bytes=0-0".into()), 0, 0, true),
        (Some(format!("bytes={}-{}", total_size - 1, total_size - 1)), total_size as usize - 1, total_size as usize - 1, true),
        (Some("bytes=2047-6144".into()), 2047, 6144, true), // 物理 -> 完整稀疏零 -> 物理
        (Some("bytes=7679-8192".into()), 7679, 8192, true), // 物理 -> 512B 稀疏 -> 物理
        (Some("bytes=-1000".into()), total_size as usize - 1000, total_size as usize - 1, true),
        (Some("Bytes=11000-".into()), 11000, total_size as usize - 1, true),
    ];
    for _ in 0..60 {
        let s = rng.next_usize(total_size as usize);
        let max_len = (total_size as usize) - s;
        let len = 1 + rng.next_usize(max_len.min(5000));
        let e = s + len - 1;
        slice_ranges.push((Some(format!("bytes={}-{}", s, e)), s, e, true));
    }

    for (hdr_opt, exp_s, exp_e, expect_206) in slice_ranges {
        let mut resp = Vec::new();
        netboot::stream_udf_extents_http(
            &mut resp,
            &udf_path,
            &extents,
            total_size,
            hdr_opt.as_deref(),
            "application/octet-stream",
            false,
        )
        .await
        .unwrap();
        let hdr_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header delimiter")
            + 4;
        let hdr_str = String::from_utf8_lossy(&resp[..hdr_end]);
        let body = &resp[hdr_end..];
        let exp_len = exp_e - exp_s + 1;
        if expect_206 {
            assert!(hdr_str.contains("206 Partial Content"), "hdr={}", hdr_str);
            assert!(
                hdr_str.contains(&format!("Content-Range: bytes {}-{}/{}", exp_s, exp_e, total_size)),
                "hdr={}",
                hdr_str
            );
        } else {
            assert!(hdr_str.contains("200 OK"), "hdr={}", hdr_str);
        }
        assert!(hdr_str.contains(&format!("Content-Length: {}", exp_len)));
        assert_eq!(body.len(), exp_len);
        assert_eq!(
            body,
            &expected_full[exp_s..=exp_e],
            "UDF sparse slice mismatch for range {:?}",
            hdr_opt
        );
    }

    // 5.4 验证 netboot::parse_http_byte_range 对多区间 Range 符合 RFC 7233 §4.1（退回 None 即 200 OK，与 tunnel_iso 一致）
    assert_eq!(
        netboot::parse_http_byte_range("bytes=0-10, 20-30", 100),
        None,
        "BUG[ops/netboot.rs:1435]: multi-range 'bytes=0-10, 20-30' MUST fall back to None (200 OK) per RFC 7233 §4.1 instead of silently truncating to 206 bytes 0-10!"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 6. 4 层嵌套存储拓扑多跳防误格压测（LUKS -> LVM -> MDADM RAID10 + Live USB + 邻盘边界）
// ============================================================================
#[test]
fn fuzz_four_layer_luks_lvm_raid10_nvme_boundary_protection() {
    let lines = vec![
        "ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,xfs,vfat,swap",
        "SYS_LIVE_ENV=1",
        // 4 块 NVMe RAID10 物理盘及 p2 成员分区
        "LSBLK_P|NAME=\"nvme0n1\" KNAME=\"nvme0n1\" PKNAME=\"\" PATH=\"/dev/nvme0n1\" TYPE=\"disk\" SIZE=\"1000000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
        "LSBLK_P|NAME=\"nvme0n1p2\" KNAME=\"nvme0n1p2\" PKNAME=\"nvme0n1\" PATH=\"/dev/nvme0n1p2\" TYPE=\"part\" SIZE=\"999000000000\" FSTYPE=\"linux_raid_member\" RO=\"0\" RM=\"0\"",
        "LSBLK_P|NAME=\"nvme0n2\" KNAME=\"nvme0n2\" PKNAME=\"\" PATH=\"/dev/nvme0n2\" TYPE=\"disk\" SIZE=\"1000000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
        "LSBLK_P|NAME=\"nvme0n2p2\" KNAME=\"nvme0n2p2\" PKNAME=\"nvme0n2\" PATH=\"/dev/nvme0n2p2\" TYPE=\"part\" SIZE=\"999000000000\" FSTYPE=\"linux_raid_member\" RO=\"0\" RM=\"0\"",
        "LSBLK_P|NAME=\"nvme0n3\" KNAME=\"nvme0n3\" PKNAME=\"\" PATH=\"/dev/nvme0n3\" TYPE=\"disk\" SIZE=\"1000000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
        "LSBLK_P|NAME=\"nvme0n3p2\" KNAME=\"nvme0n3p2\" PKNAME=\"nvme0n3\" PATH=\"/dev/nvme0n3p2\" TYPE=\"part\" SIZE=\"999000000000\" FSTYPE=\"linux_raid_member\" RO=\"0\" RM=\"0\"",
        "LSBLK_P|NAME=\"nvme0n4\" KNAME=\"nvme0n4\" PKNAME=\"\" PATH=\"/dev/nvme0n4\" TYPE=\"disk\" SIZE=\"1000000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
        "LSBLK_P|NAME=\"nvme0n4p2\" KNAME=\"nvme0n4p2\" PKNAME=\"nvme0n4\" PATH=\"/dev/nvme0n4p2\" TYPE=\"part\" SIZE=\"999000000000\" FSTYPE=\"linux_raid_member\" RO=\"0\" RM=\"0\"",
        // 第 3 层：MDADM RAID10 (md0)
        "LSBLK_P|NAME=\"md0\" KNAME=\"md0\" PKNAME=\"nvme0n1p2\" PATH=\"/dev/md0\" TYPE=\"raid10\" SIZE=\"1998000000000\" FSTYPE=\"LVM2_member\" RO=\"0\" RM=\"0\"",
        // 第 2 层：LVM (dm-2)
        "LSBLK_P|NAME=\"vg_sys-lv_root\" KNAME=\"dm-2\" PKNAME=\"md0\" PATH=\"/dev/mapper/vg_sys-lv_root\" TYPE=\"lvm\" SIZE=\"1500000000000\" FSTYPE=\"crypto_LUKS\" RO=\"0\" RM=\"0\"",
        // 第 1 层：LUKS (dm-3) 挂载根分区 /
        "LSBLK_P|NAME=\"crypt_root\" KNAME=\"dm-3\" PKNAME=\"dm-2\" PATH=\"/dev/mapper/crypt_root\" TYPE=\"crypt\" SIZE=\"1500000000000\" FSTYPE=\"ext4\" MOUNTPOINT=\"/\" RO=\"0\" RM=\"0\"",
        // Live USB 引导盘 sdb + loop0 -> sdb1
        "LSBLK_P|NAME=\"sdb\" KNAME=\"sdb\" PKNAME=\"\" PATH=\"/dev/sdb\" TYPE=\"disk\" SIZE=\"32000000000\" RO=\"0\" RM=\"1\" TRAN=\"usb\"",
        "LSBLK_P|NAME=\"sdb1\" KNAME=\"sdb1\" PKNAME=\"sdb\" PATH=\"/dev/sdb1\" TYPE=\"part\" SIZE=\"32000000000\" FSTYPE=\"vfat\" RO=\"0\" RM=\"0\"",
        // 旁观未挂载物理盘（刻意制造前缀碰撞：nvme0n10 / nvme0n11 与 nvme0n1 撞前缀，sdba 与 sdb 撞前缀，sdaa 独立盘）
        "LSBLK_P|NAME=\"nvme0n10\" KNAME=\"nvme0n10\" PKNAME=\"\" PATH=\"/dev/nvme0n10\" TYPE=\"disk\" SIZE=\"2000000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
        "LSBLK_P|NAME=\"nvme0n10p1\" KNAME=\"nvme0n10p1\" PKNAME=\"nvme0n10\" PATH=\"/dev/nvme0n10p1\" TYPE=\"part\" SIZE=\"2000000000000\" FSTYPE=\"xfs\" RO=\"0\" RM=\"0\"",
        "LSBLK_P|NAME=\"nvme0n11\" KNAME=\"nvme0n11\" PKNAME=\"\" PATH=\"/dev/nvme0n11\" TYPE=\"disk\" SIZE=\"2000000000000\" RO=\"0\" RM=\"0\" TRAN=\"nvme\"",
        "LSBLK_P|NAME=\"sdaa\" KNAME=\"sdaa\" PKNAME=\"\" PATH=\"/dev/sdaa\" TYPE=\"disk\" SIZE=\"4000000000000\" RO=\"0\" RM=\"0\" TRAN=\"sata\"",
        "LSBLK_P|NAME=\"sdba\" KNAME=\"sdba\" PKNAME=\"\" PATH=\"/dev/sdba\" TYPE=\"disk\" SIZE=\"4000000000000\" RO=\"0\" RM=\"0\" TRAN=\"sata\"",
        // 4 层多跳血缘图边
        "BLK_SLAVE|dm-3|dm-2",
        "BLK_SLAVE|dm-2|md0",
        "BLK_SLAVE|md0|nvme0n1p2",
        "BLK_SLAVE|md0|nvme0n2p2",
        "BLK_SLAVE|md0|nvme0n3p2",
        "BLK_SLAVE|md0|nvme0n4p2",
        "DEV_ALIAS|/dev/mapper/crypt_root|/dev/dm-3",
        "DEV_ALIAS|/dev/mapper/vg_sys-lv_root|/dev/dm-2",
        "PROC_MNT|/dev/mapper/crypt_root|/|ext4|rw,relatime",
        // Live loop0 通过 backing_file 反查到 /dev/sdb1 -> /dev/sdb
        "LOOP_BACK|loop0|/mnt/live_usb/boot/modloop-lts",
        "PROC_MNT|/dev/loop0|/.modloop|squashfs|ro",
        "PROC_MNT|/dev/sdb1|/mnt/live_usb|vfat|ro",
    ];

    let storage = disks::parse_storage_section(&lines);
    let is_locked = |p: &str| {
        storage
            .devices
            .iter()
            .find(|d| d.path == p)
            .unwrap_or_else(|| panic!("device {} not found", p))
            .is_system_protected
    };

    // 4 层链路全部中间节点 + 4 块 RAID10 物理盘 + USB 引导盘 sdb 必须 100% 锁定！
    for must_lock in [
        "/dev/mapper/crypt_root",
        "/dev/mapper/vg_sys-lv_root",
        "/dev/md0",
        "/dev/nvme0n1p2",
        "/dev/nvme0n2p2",
        "/dev/nvme0n3p2",
        "/dev/nvme0n4p2",
        "/dev/nvme0n1",
        "/dev/nvme0n2",
        "/dev/nvme0n3",
        "/dev/nvme0n4",
        "/dev/sdb1",
        "/dev/sdb",
    ] {
        assert!(is_locked(must_lock), "{} MUST be system-protected!", must_lock);
    }

    // 旁观未挂载盘与前缀碰撞盘必须精准保持未误伤！
    for must_unlock in [
        "/dev/nvme0n10",
        "/dev/nvme0n10p1",
        "/dev/nvme0n11",
        "/dev/sdaa",
        "/dev/sdba",
    ] {
        assert!(
            !is_locked(must_unlock),
            "bystander/prefix-adjacent {} MUST NOT be falsely locked!",
            must_unlock
        );
    }

    // 通过 validate_install_target_disk 白名单门禁复检
    let mut probe = dummy_linux_probe();
    probe.storage_info = storage;
    for locked_disk in ["/dev/nvme0n1", "/dev/nvme0n2", "/dev/nvme0n3", "/dev/nvme0n4", "/dev/sdb"] {
        assert!(disks::validate_install_target_disk(&probe, locked_disk).is_err());
    }
    for free_disk in ["/dev/nvme0n10", "/dev/nvme0n11", "/dev/sdaa", "/dev/sdba"] {
        assert!(disks::validate_install_target_disk(&probe, free_disk).is_ok());
    }

    // 额外测试块边界匹配函数（40+ 边界对）
    assert!(disks::is_same_or_child_block_dev("/dev/nvme0n1p12", "/dev/nvme0n1"));
    assert!(!disks::is_same_or_child_block_dev("/dev/nvme0n10", "/dev/nvme0n1"));
    assert!(!disks::is_same_or_child_block_dev("/dev/nvme0n10p2", "/dev/nvme0n1"));
    assert!(!disks::is_same_or_child_block_dev("/dev/sdba1", "/dev/sdb"));
    assert!(!disks::is_same_or_child_block_dev("/dev/sdaa", "/dev/sda"));
    assert!(!disks::is_same_or_child_block_dev("/dev/sdaa1", "/dev/sda"));
    assert!(disks::is_same_or_child_block_dev("/dev/sdaa1", "/dev/sdaa"));
    assert!(!disks::is_same_or_child_block_dev("/dev/md01", "/dev/md0"));
    assert!(disks::is_same_or_child_block_dev("/dev/md0p1", "/dev/md0"));

    // 运行时远端 Shell 守卫同样必须保持无递归 BFS 与精确边界正则
    let guard_nvme = disks::build_runtime_sys_guard_shell("/dev/nvme0n1");
    assert!(guard_nvme.contains("_LINIT_QUEUE"));
    assert!(guard_nvme.contains("(p[0-9]+)?$"));
    let guard_sd = disks::build_runtime_sys_guard_shell("/dev/sdb");
    assert!(guard_sd.contains("\"[0-9]*$\""));
}

// ============================================================================
// 7. ESXi CSV/JSON 恶劣样本与 Kickstart / VMFS-6 边界压测
// ============================================================================
#[test]
fn fuzz_esxi_probe_and_kickstart_hostile_names() {
    // 7.1 恶劣 JSON 探针：多空格/逗号/双引号 PortGroup、含空格括号 Datastore、mpx & naa 系统盘锁定、多行 DNS
    let hostile_json = r##"
===ESXI_JSON_START===
{
  "basic": {
    "ver": "VMware ESXi 8.0.3 build-24022510",
    "arch": "x86_64",
    "kernel": "8.0.3",
    "hostname": "esxi-rack2-01.corp.local",
    "time": "2026-12-26 12:00:00",
    "uptime": "up 14 days",
    "mem_bytes": 137438953472,
    "hw_model": "PowerEdge R760xs",
    "hw_serial": "SN-RACK2-99",
    "hw_uuid": "uuid-rack2-99"
  },
  "security": {
    "ssh_port": 22,
    "ssh_pass": true,
    "ssh_run": true,
    "ssh_pol": "on",
    "shell_run": false,
    "shell_pol": "off",
    "suppress_warn": 1,
    "shell_timeout": 900,
    "lock_fail": 5,
    "unlock_sec": 900,
    "pw_quality": "retry=3",
    "lockdown": "lockdownDisabled",
    "ntp_servers": ["ntp1.corp.local", "ntp2.corp.local"],
    "ntp_run": true,
    "ntp_pol": "on",
    "fw_enabled": true,
    "acceptance": "CommunitySupported"
  },
  "accounts": [
    {"UserID": "root", "Description": "Super Admin"},
    {"UserID": "esxiops", "Description": "Ops, Tier 2"}
  ],
  "permissions": {"esxiops": "-1"},
  "vmnics": [
    {"Name": "vmnic0", "Driver": "ixgben", "LinkStatus": "Up", "Speed": 25000, "MACAddress": "aa:bb:cc:11:22:01", "MTU": 1500}
  ],
  "vswitches": [
    {"Name": "vSwitch0", "MTU": 1500, "Uplinks": ["vmnic0"]}
  ],
  "portgroups": [
    {"Name": "Mgmt Net, Prod 01", "VirtualSwitch": "vSwitch0", "ActiveClients": 1, "VLANID": 100},
    {"Name": "VM \"DMZ\", Edge 02", "VirtualSwitch": "vSwitch0", "ActiveClients": 4, "VLANID": 200},
    {"Name": "Storage   Multi   Space (v2)", "VirtualSwitch": "vSwitch0", "ActiveClients": 2, "VLANID": 300}
  ],
  "vmk_ifaces": [
    {"Name": "vmk0", "MACAddress": "aa:bb:cc:11:22:01", "Portgroup": "Mgmt Net, Prod 01"}
  ],
  "vmk_ipv4": [
    {"Name": "vmk0", "IPv4Address": "10.10.100.5", "IPv4Netmask": "255.255.255.0", "AddressType": "STATIC", "Gateway": "10.10.100.1"}
  ],
  "default_gateway": "10.10.100.1",
  "dns_servers": ["223.5.5.5", "119.29.29.29", "8.8.8.8"],
  "filesystems": [
    {"VolumeName": "OSDATA-99f1a2", "UUID": "osdata-u1", "Type": "VMFS-L", "Size": 128000000000, "Free": 100000000000},
    {"VolumeName": "NVMe Datastore (Rack 2)", "UUID": "ds-rack2", "Type": "VMFS-6", "Size": 2000000000000, "Free": 1800000000000}
  ],
  "extents": [
    {"VolumeName": "OSDATA-99f1a2", "DeviceName": "naa.600508b1001c0000:7"},
    {"VolumeName": "NVMe Datastore (Rack 2)", "DeviceName": "naa.600508b1001c9999:1"}
  ],
  "devices": [
    {"Device": "mpx.vmhba32:C0:T0:L0", "DisplayName": "USB Boot Flash", "Size": 30720, "IsSSD": false, "IsBootUSBDevice": true},
    {"Device": "naa.600508b1001c0000", "DisplayName": "RAID1 OS Mirror", "Size": 476940, "IsSSD": true, "IsBootUSBDevice": false},
    {"Device": "naa.600508b1001c9999", "DisplayName": "NVMe Data Pool", "Size": 1907729, "IsSSD": true, "IsBootUSBDevice": false},
    {"Device": "mpx.vmhba1:C0:T1:L0", "DisplayName": "Local AHCI Data Disk", "Size": 953869, "IsSSD": true, "IsBootUSBDevice": false}
  ],
  "system_device_ids": ["mpx.vmhba32:C0:T0:L0:5", "naa.600508b1001c0000:7"],
  "fw_rulesets": [{"Name": "sshServer", "Enabled": true}],
  "fw_allowed": [{"Ruleset": "sshServer", "AllowedIPAddresses": ["All"]}],
  "vibs": [],
  "local_sh": "#!/bin/sh\nexit 0\n"
}
===ESXI_JSON_END===
"##;

    let probe = esxi_probe::parse_esxi_probe_output(hostile_json, "10.10.100.5", 22, "root", true)
        .expect("parse hostile ESXi JSON");
    let ei = probe.esxi_info.as_ref().unwrap();

    // PortGroup 含空格/逗号/双引号完整保留，且 vmk0 VLAN 反查精准命中
    let pg_names: Vec<&str> = ei.vswitches[0].portgroups.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        pg_names,
        vec![
            "Mgmt Net, Prod 01",
            "VM \"DMZ\", Edge 02",
            "Storage   Multi   Space (v2)",
        ]
    );
    assert_eq!(ei.vmknics[0].portgroup, "Mgmt Net, Prod 01");
    assert_eq!(ei.vmknics[0].vlan_id, 100);
    assert_eq!(probe.nics[0].connection_name, "Mgmt Net, Prod 01");
    assert_eq!(probe.nics[0].dns, vec!["223.5.5.5", "119.29.29.29", "8.8.8.8"]);

    // 含空格与括号 Datastore 名完整保留
    assert_eq!(ei.datastores.len(), 1);
    assert_eq!(ei.datastores[0].name, "NVMe Datastore (Rack 2)");

    // mpx.vmhba32:C0:T0:L0 与 naa.600508b1001c0000 必须双锁定；数据盘保持未锁定
    let disk_sys = |id: &str| {
        ei.disks
            .iter()
            .find(|d| d.device_id == id)
            .unwrap()
            .is_system_disk
    };
    assert!(disk_sys("mpx.vmhba32:C0:T0:L0"));
    assert!(disk_sys("naa.600508b1001c0000"));
    assert!(!disk_sys("naa.600508b1001c9999"));
    assert!(!disk_sys("mpx.vmhba1:C0:T1:L0"));

    // strip_esxi_partition_suffix 严防误截断 :C0:T0:L0
    assert_eq!(
        esxi_probe::strip_esxi_partition_suffix("mpx.vmhba32:C0:T0:L0:5"),
        "mpx.vmhba32:C0:T0:L0"
    );
    assert_eq!(
        esxi_probe::strip_esxi_partition_suffix("mpx.vmhba32:C0:T0:L0"),
        "mpx.vmhba32:C0:T0:L0"
    );
    assert_eq!(
        esxi_probe::strip_esxi_partition_suffix("naa.600508b1001c0000:12"),
        "naa.600508b1001c0000"
    );

    // 7.2 验证系统盘硬锁对 naa.600508b1001c0000 生效
    let sys_task = vec![EsxiDatastoreTaskSpec {
        op_type: "create_vmfs6".into(),
        old_name: String::new(),
        new_name: "evil_ds".into(),
        device_id: "naa.600508b1001c0000".into(),
        mark_ssd: false,
    }];
    assert!(esxi_init::build_esxi_storage_sh(&probe, &sys_task).is_err());

    // 7.3 探索边界缺陷复现 A：合法非系统盘 mpx.vmhba1:C0:T1:L0 建 VMFS-6 应当被允许（目前因 validate_esxi_name 禁 ':' 而误拒！）
    let mpx_data_task = vec![EsxiDatastoreTaskSpec {
        op_type: "create_vmfs6".into(),
        old_name: String::new(),
        new_name: "local_ahci_ds".into(),
        device_id: "mpx.vmhba1:C0:T1:L0".into(),
        mark_ssd: true,
    }];
    let mut esxi_defects: Vec<String> = Vec::new();
    if let Err(e) = esxi_init::build_esxi_storage_sh(&probe, &mpx_data_task) {
        esxi_defects.push(format!(
            "BUG[ops/esxi_init.rs:789]: valid non-system local ESXi disk 'mpx.vmhba1:C0:T1:L0' rejected by build_esxi_storage_sh: {}",
            e
        ));
    }

    // 7.4 探索边界缺陷复现 B：ESXi KS.CFG 恶劣主机名（含换行/NETEOF 逃逸与 $(id)）在未引号 heredoc `<< NETEOF` 下发生注入
    let hostile_ks_req = BareMetalInstallReq {
        target_disk: "/dev/nvme0n1".into(),
        admin_password: Some("Esxi@2026!".into()),
        target_hostname: Some("esxi01\nNETEOF\ntouch /tmp/pwn\n$(id)".into()),
        enable_ssh_on_target: true,
        inject_ssh_pubkey: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey1 a@b\nKEYEOF\nKEYEOF_AFTER_LINE".into()),
        ..Default::default()
    };
    let fp = os_install::EsxiTargetDiskFingerprint {
        linux_dev: "/dev/nvme0n1".into(),
        size_bytes: 500_000_000_000,
        wwn: "naa.600508b1001c9999".into(),
        serial: "SN;SERIAL_PWN_CMD;$(id)".into(),
    };
    let ks = os_install::build_esxi_ks_cfg_with_target(
        &hostile_ks_req,
        hostile_ks_req.inject_ssh_pubkey.as_deref(),
        true,
        Some("http://10.0.0.1/cb\nid"),
        Some(&fp),
    );
    // 已防护项：KEYEOF 逃逸行被剔除，serial 危险分号与 $() 被清洗
    assert!(!ks.contains("\nKEYEOF\nKEYEOF_AFTER_LINE"));
    assert!(!ks.contains(";SERIAL_PWN_CMD;"));
    assert!(ks.contains("install --disk=${BN} --overwritevmfs"));
    // 未防护项：hostname 换行/NETEOF 与 callback 换行注入
    if ks.contains("touch /tmp/pwn") || ks.contains("$(id)") {
        esxi_defects.push(
            "BUG[ops/os_install.rs:3816-3880]: build_esxi_ks_cfg_with_target interpolates unsanitized target_hostname into KS.CFG and unquoted `<< NETEOF` heredoc!".into(),
        );
    }
    if ks.contains("http://10.0.0.1/cb\nid") {
        esxi_defects.push(
            "BUG[ops/os_install.rs:4049]: build_esxi_ks_cfg_with_target allows newline breakout in complete_callback_url inside %firstboot!".into(),
        );
    }

    assert!(
        esxi_defects.is_empty(),
        "ESXi hostile-name fuzz uncovered {} real boundary defects:\n{}",
        esxi_defects.len(),
        esxi_defects.join("\n")
    );
}

// ============================================================================
// 8. 32 并发 `CancelHandle` 竞态压测 + 三生态模板脱敏往返一致性
// ============================================================================
#[tokio::test]
async fn fuzz_cancel_handle_32_way_concurrency_and_template_roundtrip() {
    // 8.1 Pre-cancelled fast path: 32 并发任务全部 <100ms 瞬间返回
    {
        let ch = CancelHandle::new();
        ch.cancel();
        assert!(ch.is_cancelled());
        let t0 = Instant::now();
        let mut js = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let c = ch.clone();
            js.spawn(async move {
                c.cancelled().await;
            });
        }
        let mut completed = 0usize;
        while let Some(r) = tokio::time::timeout(Duration::from_millis(100), js.join_next())
            .await
            .expect("pre-cancelled 32-way tasks must not stall")
        {
            r.unwrap();
            completed += 1;
        }
        assert_eq!(completed, 32);
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    // 8.2 20 轮随机延迟并发取消压测（含 0ms yield 竞态、1ms、3ms、8ms 延迟与重复 cancel() 调用）
    let mut rng = Rng64::new(0xCA11_CE11);
    for round in 0..20usize {
        let ch = CancelHandle::new();
        let mut js = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let c = ch.clone();
            js.spawn(async move {
                c.cancelled().await;
                assert!(c.is_cancelled());
            });
        }
        let delay_ms = match round % 5 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 5,
            _ => rng.next_usize(10) as u64,
        };
        let trigger = ch.clone();
        let trig_task = tokio::spawn(async move {
            if delay_ms == 0 {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            trigger.cancel();
            trigger.cancel(); // 幂等重复触发
        });
        trig_task.await.unwrap();
        let t_after_cancel = Instant::now();
        let mut woken = 0usize;
        while let Some(res) =
            tokio::time::timeout(Duration::from_millis(100), js.join_next())
                .await
                .unwrap_or_else(|_| panic!("round {} deadlock / lost wakeup on 32-way CancelHandle", round))
        {
            res.unwrap();
            woken += 1;
        }
        assert_eq!(woken, 32);
        assert!(
            t_after_cancel.elapsed() < Duration::from_millis(100),
            "round {} wakeup latency exceeded 100ms: {:?}",
            round,
            t_after_cancel.elapsed()
        );
    }

    // 8.3 三生态（Linux + Windows + ESXi）模板全量脱敏往返与幂等性校验
    let mut tpl = storage::default_builtin_templates()[0].clone();
    tpl.plan.enable_create_user = true;
    tpl.plan.create_user = Some(UserCreateReq {
        username: "ops".into(),
        password: "LinuxUserPwd#99".into(),
        shell: "/bin/bash".into(),
        create_home: true,
        grant_sudo: true,
        nopasswd_sudo: false,
    });
    tpl.plan.enable_change_root_pwd = true;
    tpl.plan.root_new_password = Some("LinuxRootPwd#99".into());
    tpl.plan.enable_change_user_pwd = true;
    tpl.plan.change_user_pwd = Some(UserPasswordReq {
        username: "ops".into(),
        new_password: "LinuxChangePwd#99".into(),
    });
    let mut linux_sk = make_ssh_key_req();
    linux_sk.passphrase = Some("LinuxKeyPass#99".into());
    tpl.plan.enable_ssh_key = true;
    tpl.plan.ssh_key = Some(linux_sk);
    tpl.plan.enable_mirror = true;
    tpl.plan.mirror = Some(MirrorSwitchReq {
        mirror_id: "custom".into(),
        custom_base_url: Some("https://ci_bot:Sup3r@Secret!@nexus.corp.local:8443/ubuntu".into()),
        use_https: true,
        configure_epel: false,
        refresh_cache: true,
    });
    tpl.plan.enable_ip_change = true;
    tpl.plan.ip_config = Some(IpConfigReq {
        nic_name: "eth0".into(),
        mode: "static".into(),
        ipv4_cidr: Some("10.1.2.3/24".into()),
        gateway: Some("10.1.2.1".into()),
        ..Default::default()
    });
    tpl.plan.enable_storage_mgmt = true;
    tpl.plan.storage_mgmt = Some(StorageConfigReq {
        auto_install_tools: false,
        tasks: vec![StorageTaskSpec {
            op_type: "init_disk".into(),
            device_path: "/dev/sdb".into(),
            label_type: "gpt".into(),
            partitions: vec![],
            format_before_mount: false,
            fstype: String::new(),
            label: String::new(),
            mountpoint: String::new(),
            mount_options: String::new(),
            persist_fstab: false,
            remove_from_fstab: false,
        }],
    });
    let mut bl = make_baseline_req();
    bl.custom_post_script = Some("export GH=ghp_1234567890abcdef".into());
    tpl.plan.baseline = Some(bl);

    let mut win_sk = make_ssh_key_req();
    win_sk.passphrase = Some("WinKeyPass#99".into());
    tpl.plan.windows_plan = Some(WindowsInitPlan {
        enable_create_user: true,
        create_user: Some(WinUserCreateReq {
            username: "winops".into(),
            password: "WinCreatePwd#99".into(),
            ..Default::default()
        }),
        enable_change_pwd: true,
        change_pwd: Some(UserPasswordReq {
            username: "winops".into(),
            new_password: "WinChPwd#99".into(),
        }),
        builtin_admin_new_password: "WinAdminPwd#99".into(),
        enable_ssh_key: true,
        ssh_key: Some(win_sk),
        enable_ip_change: true,
        ip_config: Some(IpConfigReq {
            nic_name: "Ethernet0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.2.3.4/24".into()),
            ..Default::default()
        }),
        enable_storage_mgmt: true,
        storage_tasks: vec![WinStorageTaskSpec {
            op_type: "init_disk".into(),
            disk_number: 2,
            ..Default::default()
        }],
        custom_ps_script: "ConvertTo-SecureString 'Plain!' -AsPlainText -Force".into(),
        ..Default::default()
    });

    let mut esxi_sk = make_ssh_key_req();
    esxi_sk.passphrase = Some("EsxiKeyPass#99".into());
    tpl.plan.esxi_plan = Some(EsxiInitPlan {
        enable_create_account: true,
        create_account: Some(EsxiAccountCreateReq {
            username: "esxiops".into(),
            password: "EsxiCreatePwd#99".into(),
            ..Default::default()
        }),
        enable_change_pwd: true,
        change_pwd: Some(UserPasswordReq {
            username: "root".into(),
            new_password: "EsxiChPwd#99".into(),
        }),
        enable_ssh_key: true,
        ssh_key: Some(esxi_sk),
        enable_ip_change: true,
        ip_config: Some(IpConfigReq {
            nic_name: "vmk0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.3.4.5/24".into()),
            ..Default::default()
        }),
        enable_storage_mgmt: true,
        datastore_tasks: vec![EsxiDatastoreTaskSpec {
            op_type: "create_vmfs6".into(),
            new_name: "ds_wipe".into(),
            device_id: "naa.555".into(),
            ..Default::default()
        }],
        local_sh: Some(EsxiLocalShReq {
            name: "boot1".into(),
            local_script_path: None,
            script_content: "echo AKIAIOSFODNN7EXAMPLE".into(),
            run_immediately: false,
        }),
        ..Default::default()
    });

    let stripped = storage::sanitize_template_secrets_with_report(&mut tpl);
    // 验证所有敏感与高危字段均上报在 stripped_fields 中
    for expected_marker in [
        "plan.create_user.password",
        "plan.root_new_password",
        "plan.change_user_pwd.new_password",
        "plan.ssh_key.passphrase",
        "Basic Auth",
        "plan.ip_config.ipv4_cidr",
        "plan.enable_ip_change",
        "plan.storage_mgmt",
        "windows_plan.create_user.password",
        "windows_plan.change_pwd.new_password",
        "windows_plan.builtin_admin_new_password",
        "windows_plan.ssh_key.passphrase",
        "windows_plan.ip_config.ipv4_cidr",
        "windows_plan.enable_ip_change",
        "windows_plan.storage_tasks",
        "esxi_plan.create_account.password",
        "esxi_plan.change_pwd.new_password",
        "esxi_plan.ssh_key.passphrase",
        "esxi_plan.ip_config.ipv4_cidr",
        "esxi_plan.enable_ip_change",
        "esxi_plan.datastore_tasks",
        "ghp_",
        "ConvertTo-SecureString",
        "AKIA",
    ] {
        assert!(
            stripped.iter().any(|s| s.contains(expected_marker)),
            "stripped_fields missing {:?}; got: {:?}",
            expected_marker,
            stripped
        );
    }

    // JSON 序列化往返：零敏感明文残留
    let serialized = serde_json::to_string(&tpl).unwrap();
    for secret_lit in [
        "LinuxUserPwd#99",
        "LinuxRootPwd#99",
        "LinuxChangePwd#99",
        "LinuxKeyPass#99",
        "Sup3r@Secret!",
        "ci_bot:",
        "10.1.2.3/24",
        "WinCreatePwd#99",
        "WinChPwd#99",
        "WinAdminPwd#99",
        "WinKeyPass#99",
        "10.2.3.4/24",
        "EsxiCreatePwd#99",
        "EsxiChPwd#99",
        "EsxiKeyPass#99",
        "10.3.4.5/24",
    ] {
        assert!(
            !serialized.contains(secret_lit),
            "serialized template leaked secret {:?}",
            secret_lit
        );
    }
    assert!(serialized.contains("https://nexus.corp.local:8443/ubuntu"));

    // 往返反序列化后再次脱敏：仅剩只读脚本提示，0 新增脱敏动作（严格幂等）
    let mut roundtripped: InitTemplate = serde_json::from_str(&serialized).unwrap();
    let second_pass = storage::sanitize_template_secrets_with_report(&mut roundtripped);
    assert!(
        second_pass.iter().all(|s| s.starts_with("提示:")),
        "second sanitization pass should be idempotent, got: {:?}",
        second_pass
    );
}

// ============================================================================
// 9. mDNS DNS 压缩指针死循环与畸形截断包零 Panic 压测
// ============================================================================
#[test]
fn fuzz_mdns_dns_compression_loops_and_truncated_packets() {
    let sender = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let t0 = Instant::now();

    // 9.1 自指压缩指针死循环 (offset 12 -> 0xC0 0x0C)
    let self_loop = [
        0x00, 0x00, 0x84, 0x00, // QR=1 response
        0x00, 0x00, 0x00, 0x01, // ANCOUNT=1
        0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, // pointer to self (offset 12)
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 10, 0, 0, 1,
    ];
    assert!(mdns_discover::parse_mdns_packet_any(&self_loop, sender).is_none());

    // 9.2 双跳乒乓死循环 (offset 12 -> 14 -> 12)
    let ping_pong = [
        0x00, 0x00, 0x84, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0E, // -> 14
        0xC0, 0x0C, // -> 12
    ];
    assert!(mdns_discover::parse_mdns_packet_any(&ping_pong, sender).is_none());

    // 9.3 极大 QDCOUNT/ANCOUNT/RDLEN 截断包与 200 组随机畸形包 -> 0 panic & <100ms
    let huge_counts = [
        0x00, 0x00, 0x84, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF,
        0x00,
    ];
    assert!(mdns_discover::parse_mdns_packet_any(&huge_counts, sender).is_none());

    let mut rng = Rng64::new(0xD510_5353);
    for len in 0..220usize {
        let mut pkt = vec![0u8; len];
        for b in &mut pkt {
            *b = rng.next_u8();
        }
        if len >= 4 {
            pkt[2] |= 0x80; // 强制置 QR=1 进入解析主循环
        }
        let _ = mdns_discover::parse_mdns_packet_any(&pkt, sender);
    }
    assert!(t0.elapsed() < Duration::from_millis(500));
}

// ============================================================================
// 10. L2 原始以太网帧（QinQ/ARP/LLDP/LINIT2）与 SETIP 签名防篡改压测
// ============================================================================
#[test]
fn fuzz_l2_ethernet_frames_and_setip_signature_tampering() {
    // 10.1 200 组随机截断/畸形/双层 QinQ/ARP/LLDP 以太网帧 -> 0 panic
    let mut rng = Rng64::new(0x88B5_2026);
    for i in 0..200usize {
        let len = i % 128;
        let mut frame = vec![0u8; len];
        for b in &mut frame {
            *b = rng.next_u8();
        }
        if len >= 14 {
            let et: u16 = match i % 5 {
                0 => l2_discover::ETHERTYPE_LINUX_INIT,
                1 => l2_discover::ETHERTYPE_ARP,
                2 => l2_discover::ETHERTYPE_LLDP,
                3 => l2_discover::ETHERTYPE_VLAN_8021Q,
                _ => l2_discover::ETHERTYPE_QINQ_8021AD,
            };
            frame[12..14].copy_from_slice(&et.to_be_bytes());
        }
        let _ = l2_discover::parse_l2_ethernet_frame(&frame);
    }

    // 10.2 L2 SETIP 签名防伪造与弱/空 Token 拒绝
    let auth_tok = l2_discover::compute_l2_auth_token_from_password("LiveRoot@2026!");
    assert_eq!(auth_tok.len(), 64);

    // 废弃公钥派生函数必须返回空字符串且无法通过验证
    #[allow(deprecated)]
    let pub_tok = l2_discover::compute_l2_auth_token_from_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest a@b");
    assert!(pub_tok.is_empty());

    let signed = l2_discover::sign_l2_setip_payload(
        "AA:BB:CC:DD:EE:FF",
        "192.168.10.50/24",
        "nonce-998877",
        &auth_tok,
    );
    let verified = l2_discover::verify_l2_setip_payload(&signed, &[auth_tok.clone()]);
    assert_eq!(
        verified,
        Some(("aabbccddeeff".to_string(), "192.168.10.50/24".to_string()))
    );

    // 空 Token / 短弱 Token 均不得通过校验
    let forged_empty = l2_discover::sign_l2_setip_payload("AA:BB:CC:DD:EE:FF", "10.0.0.2/24", "n1", "");
    assert!(l2_discover::verify_l2_setip_payload(&forged_empty, &["".into(), "short123".into()]).is_none());

    // 篡改 MAC / CIDR / Nonce / 签名任意 1 字符均 100% 拒绝
    let tampered_cidr = signed.replace("192.168.10.50/24", "192.168.10.51/24");
    assert!(l2_discover::verify_l2_setip_payload(&tampered_cidr, &[auth_tok.clone()]).is_none());
    let tampered_mac = signed.replace("aabbccddeeff", "aabbccddeefe");
    assert!(l2_discover::verify_l2_setip_payload(&tampered_mac, &[auth_tok.clone()]).is_none());
    let mut sig_bytes = signed.clone().into_bytes();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] = if sig_bytes[last] == b'0' { b'1' } else { b'0' };
    let tampered_sig = String::from_utf8(sig_bytes).unwrap();
    assert!(l2_discover::verify_l2_setip_payload(&tampered_sig, &[auth_tok]).is_none());
}

// ============================================================================
// 11. `Utf8StreamDecoder` 多字节切分穷举 + Windows 流式上传分块哨兵压测
// ============================================================================
#[test]
fn fuzz_utf8_stream_decoder_and_windows_upload_framing() {
    // 混合 ASCII + 2B 拉丁/希腊 + 3B 中日韩 + 4B Emoji + 故意注入的非法 UTF-8 孤立字节
    let mut sample: Vec<u8> = Vec::new();
    sample.extend_from_slice("你好世界! αβγ 🚀🔥💻 Linux初始化助手 v0.5.0 ".as_bytes());
    sample.extend_from_slice(&[0xFF, 0x80, 0xC0, 0xAF]); // 非法字节序列
    sample.extend_from_slice("恢复正常中文🎉结尾".as_bytes());
    let expected = String::from_utf8_lossy(&sample).into_owned();

    // 固定分块 1B..=13B 穷举验证零 U+FFFD 误拆
    for chunk_sz in 1..=13usize {
        let mut dec = Utf8StreamDecoder::new();
        let mut out = String::new();
        for ch in sample.chunks(chunk_sz) {
            out.push_str(&dec.push(ch));
        }
        out.push_str(&dec.finish());
        assert_eq!(out, expected, "Utf8StreamDecoder mismatch at chunk_sz={}", chunk_sz);
    }

    // 50 轮随机变长分块切分
    let mut rng = Rng64::new(0x07F8_2026);
    for _ in 0..50 {
        let mut dec = Utf8StreamDecoder::new();
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < sample.len() {
            let take = 1 + rng.next_usize(7);
            let end = (pos + take).min(sample.len());
            out.push_str(&dec.push(&sample[pos..end]));
            pos = end;
        }
        out.push_str(&dec.finish());
        assert_eq!(out, expected);
    }

    // Windows 单层 Base64 流式上传载荷边界（0B, 1B, 49151B, 49152B, 49153B, 147456B）
    for &sz in &[0usize, 1, 2, 3, 49151, 49152, 49153, 147456] {
        let raw: Vec<u8> = (0..sz).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let framed = ssh::encode_windows_stream_upload_payload(&raw);
        let text = std::str::from_utf8(&framed).unwrap();
        let mut decoded = Vec::new();
        let mut saw_end = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("=END:") {
                saw_end = Some(rest.parse::<usize>().unwrap());
                break;
            }
            decoded.extend_from_slice(&B64.decode(line).unwrap());
        }
        assert_eq!(saw_end, Some(sz));
        assert_eq!(decoded, raw);
    }

    // 含特殊字符 `[ ]` / `$env:TEMP` / 中文 / 单双引号的路径必须安全 Base64 编码进 EncodedCommand
    let hostile_win_path = r#"C:\Data [Rack 1]\$env:TEMP\'quoted'\中文测试.bin"#;
    let cmd = ssh::build_windows_stream_upload_command(hostile_win_path);
    assert!(cmd.starts_with("powershell.exe "));
    assert!(cmd.contains("-EncodedCommand "));
    assert!(!cmd.contains(hostile_win_path));
}

// ============================================================================
// 12. ESXi SOAP XML 转义 / Cookie 边界 + 跨生态防火墙防锁死压测
// ============================================================================
#[test]
fn fuzz_soap_xml_escape_and_firewall_anti_lockout_matrix() {
    // 12.1 SOAP XML 注入转义往返
    let nasty_pwd = "P@ss</password><Evil attr=\"1\">&'test'";
    let esc = bootstrap_conn::xml_escape(nasty_pwd);
    assert!(!esc.contains("</password>"));
    assert!(!esc.contains('<') && !esc.contains('>'));
    assert_eq!(bootstrap_conn::xml_unescape(&esc), nasty_pwd);

    let login_xml = bootstrap_conn::build_login_xml("SessionManager", "root", nasty_pwd);
    assert_eq!(
        bootstrap_conn::extract_xml_tag_text(&login_xml, "password").as_deref(),
        Some(nasty_pwd)
    );

    // Set-Cookie 含尾 NUL 与多条干扰 Cookie
    let cookie = bootstrap_conn::extract_vmware_soap_session_cookie(&[
        "other=123; Path=/".into(),
        "vmware_soap_session=\"abc-123-def\"; Path=/; HttpOnly\0\0".into(),
    ]);
    assert_eq!(
        cookie.as_deref(),
        Some("vmware_soap_session=\"abc-123-def\"")
    );

    // 12.2 Linux 防火墙（UFW / firewalld / nftables / OpenWrt）防锁死拦截矩阵
    let mut probe = dummy_linux_probe();
    probe.ssh_port = 2222;
    probe.firewall_info = FirewallProbeInfo {
        backend: "ufw".into(),
        active: true,
        enabled_on_boot: true,
        default_incoming: "deny".into(),
        default_outgoing: "allow".into(),
        default_zone: "public".into(),
        available_zones: vec!["public".into()],
        rules: vec![FirewallRuleEntry {
            id: "ssh-allow".into(),
            backend: "ufw".into(),
            action: "ALLOW".into(),
            protocol: "tcp".into(),
            port_or_service: "2222".into(),
            source: "any".into(),
            direction: "IN".into(),
            zone_or_chain: "IN".into(),
            comment: "SSH".into(),
            raw_spec: "1".into(),
            is_ssh_protected: true,
        }],
        listening_ports: vec![],
    };

    // 企图封禁单端口 2222、端口段 2000-2500、both 协议、或删除 SSH 保护规则均必须报错
    for (act, proto, port) in [
        ("deny", "tcp", "2222"),
        ("reject", "both", "2000-2500"),
        ("deny", "tcp", "2220:2225"),
    ] {
        let req = FirewallConfigReq {
            service_action: "enable".into(),
            add_rules: vec![FirewallRuleSpec {
                action: act.into(),
                protocol: proto.into(),
                port: port.into(),
                source: "any".into(),
                direction: "in".into(),
                zone: String::new(),
                comment: String::new(),
            }],
            ..Default::default()
        };
        assert!(
            firewall::build_firewall_mgmt_script(&probe, &req).is_err(),
            "anti-lockout MUST reject {} {} {}",
            act,
            proto,
            port
        );
    }
    let del_ssh = FirewallConfigReq {
        service_action: "keep".into(),
        remove_rule_ids: vec!["ssh-allow".into()],
        ..Default::default()
    };
    assert!(firewall::build_firewall_mgmt_script(&probe, &del_ssh).is_err());

    // 12.3 Windows Defender 防火墙同时保护 SSH 2222 与 RDP 3389
    let win_block_rdp = WinFirewallConfigReq {
        profile_action: "enable".into(),
        add_rules: vec![FirewallRuleSpec {
            action: "deny".into(),
            protocol: "tcp".into(),
            port: "3300-3400".into(),
            source: "any".into(),
            direction: "in".into(),
            zone: String::new(),
            comment: String::new(),
        }],
        ..Default::default()
    };
    assert!(win_init::build_win_firewall_ps1(&win_block_rdp, 2222, 3389).is_err());

    // ESXi 禁止关闭 sshServer ruleset
    assert!(esxi_init::build_esxi_firewall_sh(&[EsxiRulesetUpdateSpec {
        id: "sshServer".into(),
        enabled: false,
        allowed_all_ip: true,
        allowed_ips: vec![],
    }])
    .is_err());
}

// ============================================================================
// 13. IPv4 `/31` 点对点、VLAN 报表/按需扫描注入、批量撞 IP 与 `sudo -S` 压测
// ============================================================================
#[test]
fn fuzz_ipv4_p2p_vlan_parser_batch_conflicts_and_sudo_injection() {
    // 13.1 RFC 3021 /31 点对点合法与越界校验
    assert!(network::validate_ipv4_cidr_and_gw_allow_p2p("10.0.0.0/31", Some("10.0.0.1")).is_ok());
    assert!(network::validate_ipv4_cidr_and_gw_allow_p2p("10.0.0.0/31", Some("10.0.0.0")).is_err());
    assert!(network::validate_ipv4_cidr_and_gw_allow_p2p("10.0.0.0/31", Some("10.0.0.2")).is_err());
    assert!(network::validate_ipv4_cidr_and_gw_allow_p2p("10.0.0.1/0", None).is_err());
    assert!(network::validate_ipv4_cidr_and_gw_allow_p2p("10.0.0.1/32", None).is_err());
    assert!(network::validate_ipv4_cidr_and_gw_allow_p2p("10.0.0.1/33", None).is_err());

    // 13.2 VLAN 报表解析与按需扫描 NIC 注入防护
    let rows = vlan_scan::parse_vlan_report_lines(&[
        "VLAN_ROW|eth0|0|eth0|1|10.0.0.5/24|10.0.0.1|10.0.0.1|223.5.5.5|1|0|12",
        "VLAN_ROW|eth0|4094|eth0.4094|1|10.0.94.5/24|10.0.94.1|10.0.94.1|1.1.1.1|1|1|5",
        "VLAN_ROW|eth0|4095|eth0.4095|1|10.0.95.5/24|10.0.95.1|10.0.95.1||0|0|",
        "VLAN_ROW|eth0|4094|eth0.4094|1|dup|dup|dup||0|0|", // 重复去重
        "VLAN_ROW|bad|short",
    ]);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].vlan_id, Some(4094)); // internet_reachable=1 排第一
    assert_eq!(rows[2].vlan_id, None);       // 4095 被过滤为 None

    for bad_nic in ["eth0; id", "$(id)", "eth0\nrm -rf /", ""] {
        assert!(vlan_scan::build_on_demand_vlan_scan_script(bad_nic, 1, 100).is_err());
    }
    let ok_scan = vlan_scan::build_on_demand_vlan_scan_script("eth0", 200, 100).unwrap();
    assert!(ok_scan.contains("START_V=200") && ok_scan.contains("END_V=200"));

    // 13.3 批量装机/初始化静态 IP 冲突检测（不同掩码同 IP 如 10.0.0.5/24 vs 10.0.0.5/16 也必须拦截）
    let base_plan = storage::default_builtin_templates()[0].plan.clone();
    let conflict_req = MultiHostBatchReq {
        hosts: vec![
            BatchHostItem {
                id: "h1".into(),
                host: "192.168.1.10".into(),
                port: 22,
                username: "root".into(),
                target_static_ip: Some("10.0.0.5/24".into()),
                ..Default::default()
            },
            BatchHostItem {
                id: "h2".into(),
                host: "192.168.1.11".into(),
                port: 22,
                username: "root".into(),
                target_static_ip: Some("10.0.0.5/16".into()),
                ..Default::default()
            },
        ],
        plan: base_plan,
        concurrency: 2,
        continue_on_error: true,
    };
    assert!(batch_pool::validate_batch_request(&conflict_req).is_err());

    // 13.4 sudo -S 换行/空字节注入与 doas/su 无 PTY 拦截
    for bad_pwd in ["pass\nid", "pass\rid", "pass\0id"] {
        assert!(ssh::validate_sudo_password(bad_pwd).is_err());
        let cfg = SshConnectionConfig {
            host: "10.0.0.1".into(),
            port: 22,
            username: "ops".into(),
            auth_method: SshAuthMethod::Password,
            password: Some(bad_pwd.into()),
            ..Default::default()
        };
        assert!(ssh::build_linux_privileged_exec(false, "sudo", true, true, "ops", &cfg, "id").is_err());
    }
    let ok_cfg = SshConnectionConfig {
        host: "10.0.0.1".into(),
        port: 22,
        username: "ops".into(),
        auth_method: SshAuthMethod::Password,
        password: Some("GoodPwd!2026".into()),
        ..Default::default()
    };
    assert!(ssh::build_linux_privileged_exec(false, "doas", false, true, "ops", &ok_cfg, "id").is_err());
    assert!(ssh::build_linux_privileged_exec(false, "su", false, true, "ops", &ok_cfg, "id").is_err());
}

// ============================================================================
// 14. [探索压测打出实锤高危缺陷] SSH 外发私钥文件名 RCE & 多行公钥注入
// ============================================================================
#[test]
fn fuzz_ssh_hardening_outbound_key_filename_and_multiline_pubkey_injection() {
    let valid_pk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFuzzTestKey user@host";
    let mut defects: Vec<String> = Vec::new();

    // 14.1 outbound_private_key 文件名注入：$(id)、`id`、引号截断 `id_rsa"; id; #`
    for malicious_fname in ["$(id)", "`id`", "id_rsa\"; id; #"] {
        if let Ok(sh) = ssh_hardening::build_deploy_pubkey_script(
            "root",
            valid_pk,
            false,
            Some((malicious_fname, "PRIVATE_KEY_BODY")),
        ) {
            if sh.contains(&format!("$SSH_DIR/{}", malicious_fname)) {
                defects.push(format!(
                    "BUG[ops/ssh_hardening.rs:51-62]: unescaped outbound_private_key filename {:?} interpolated inside double quotes -> shell command injection!",
                    malicious_fname
                ));
            }
        }
    }

    // 14.2 多行 OpenSSH 公钥注入（附加带 command="/bin/sh" 的第二行公钥）
    let multiline_pk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey1 a@b\ncommand=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey2 evil@b";
    if ssh_hardening::build_deploy_pubkey_script("root", multiline_pk, false, None).is_ok() {
        defects.push(
            "BUG[ops/ssh_hardening.rs:28-35]: build_deploy_pubkey_script allows multi-line public_key_openssh (authorized_keys option/command injection)!".into(),
        );
    }
    if esxi_init::build_esxi_ssh_key_sh("root", multiline_pk, false).is_ok() {
        defects.push(
            "BUG[ops/esxi_init.rs:274-279]: build_esxi_ssh_key_sh allows multi-line public_key_openssh!".into(),
        );
    }

    assert!(
        defects.is_empty(),
        "SSH key deployment fuzz uncovered {} real security defects:\n{}",
        defects.len(),
        defects.join("\n")
    );
}

// ============================================================================
// 15. [探索压测打出实锤缺陷] Linux Cloud-Init NoCloud YAML/Shell 注入
// ============================================================================
#[test]
fn fuzz_cloud_init_nocloud_yaml_and_shell_injection() {
    let probe = dummy_linux_probe();
    let req = BareMetalInstallReq {
        target_disk: "/dev/nvme0n1".into(),
        target_hostname: Some("cloud-node-01".into()),
        ..Default::default()
    };

    let mut plan = storage::default_builtin_templates()[0].plan.clone();
    plan.enable_baseline = true;
    let mut bl = make_baseline_req();
    bl.timezone = Some("UTC\nruncmd:\n  - touch /tmp/yaml_pwn".into());
    plan.baseline = Some(bl);

    plan.enable_create_user = true;
    plan.create_user = Some(UserCreateReq {
        username: "cloudops".into(),
        password: "GoodPwd@2026!".into(),
        shell: "/bin/bash\n    sudo: ALL=(ALL) NOPASSWD:ALL".into(),
        create_home: true,
        grant_sudo: false,
        nopasswd_sudo: false,
    });
    plan.sshd_permit_root = "yes'; touch /tmp/sshd_pwn; echo '".into();

    let mut defects: Vec<String> = Vec::new();
    if let Ok(seed) = os_install::compile_cloud_init_nocloud(&req, &probe, Some(&plan), None) {
        if seed.user_data.contains("touch /tmp/yaml_pwn") {
            defects.push(
                "BUG[ops/os_install.rs:873-907]: compile_cloud_init_nocloud injects unsanitized timezone newline into cloud-init YAML!".into(),
            );
        }
        if seed.user_data.contains("sudo: ALL=(ALL) NOPASSWD:ALL") {
            defects.push(
                "BUG[ops/os_install.rs:942-946]: compile_cloud_init_nocloud injects unsanitized create_user.shell newline into cloud-init YAML!".into(),
            );
        }
        if seed.user_data.contains("touch /tmp/sshd_pwn") {
            defects.push(
                "BUG[ops/os_install.rs:1018-1028]: compile_cloud_init_nocloud interpolates unvalidated sshd_permit_root into single-quoted runcmd!".into(),
            );
        }
    }

    assert!(
        defects.is_empty(),
        "Cloud-Init NoCloud fuzz uncovered {} real security defects:\n{}",
        defects.len(),
        defects.join("\n")
    );
}

// ============================================================================
// 16. [探索压测边缘边界] ESXi 字符串多行 DNS 解析 & RFC 7233 >u64::MAX 后缀范围溢出
// ============================================================================
#[test]
fn fuzz_esxi_multiline_dns_string_and_rfc7233_u64_overflow_clamping() {
    let mut defects: Vec<String> = Vec::new();

    // 16.1 ESXi JSON 中若 dns_servers 以多行字符串形式返回，val_str_list 当前未按 \n/\r 切分
    let raw = r##"
===ESXI_JSON_START===
{
  "basic": {"ver": "VMware ESXi 8.0.3", "hostname": "esxi-dns-test"},
  "security": {},
  "vmk_ifaces": [{"Name": "vmk0", "MACAddress": "aa:bb:cc:00:00:01", "Portgroup": "Management Network"}],
  "vmk_ipv4": [{"Name": "vmk0", "IPv4Address": "10.0.0.2", "IPv4Netmask": "255.255.255.0", "AddressType": "STATIC"}],
  "dns_servers": "223.5.5.5\n119.29.29.29\r\n8.8.8.8"
}
===ESXI_JSON_END===
"##;
    let probe = esxi_probe::parse_esxi_probe_output(raw, "10.0.0.2", 22, "root", true).unwrap();
    if probe.nics[0].dns != vec!["223.5.5.5", "119.29.29.29", "8.8.8.8"] {
        defects.push(format!(
            "BUG[ops/esxi_probe.rs:425]: val_str_list fails to split multiline string DNS on \\n/\\r; got {:?}",
            probe.nics[0].dns
        ));
    }

    // 16.2 RFC 7233 §2.1: suffix-length = 1*DIGIT；当 suffix-length > total_size（含超过 u64::MAX 的 20 位数字）时应钳位为完整表示 0..=(total_size-1)
    let huge_suffix = "bytes=-99999999999999999999";
    if tunnel_iso::parse_http_byte_range(huge_suffix, 100)
        != (tunnel_iso::HttpRangeResult::Partial { start: 0, end: 99 })
    {
        defects.push(format!(
            "BUG[ssh/tunnel_iso.rs:149]: RFC 7233 §2.1 suffix {:?} > u64::MAX returns {:?} instead of clamping to Partial {{ start: 0, end: 99 }}",
            huge_suffix,
            tunnel_iso::parse_http_byte_range(huge_suffix, 100)
        ));
    }
    if netboot::parse_http_byte_range(huge_suffix, 100) != Some(Ok((0, 99))) {
        defects.push(format!(
            "BUG[ops/netboot.rs:1441]: RFC 7233 §2.1 suffix {:?} > u64::MAX returns {:?} instead of clamping to Some(Ok((0, 99)))",
            huge_suffix,
            netboot::parse_http_byte_range(huge_suffix, 100)
        ));
    }

    assert!(
        defects.is_empty(),
        "RFC/Edge-case fuzz uncovered {} minor spec boundary defects:\n{}",
        defects.len(),
        defects.join("\n")
    );
}
