use crate::models::{
    BaselineConfigReq, BatchInitPlan, CloneDedupReq, InitTemplate, MdnsConfigReq, MirrorSwitchReq,
    SavedHostProfile, SshKeySetupReq,
};
use anyhow::{Context, Result};
use chrono::Local;
use std::fs;
use std::path::PathBuf;

const KEYRING_SERVICE: &str = "com.linuxinit.desktop";

/// 根据可执行文件路径与系统数据目录解析最终配置存储目录，返回 `(存储目录, 是否处于U盘便携模式)`
pub fn resolve_storage_dir(
    exe_path: Option<&std::path::Path>,
    system_data_base: Option<PathBuf>,
) -> Result<(PathBuf, bool)> {
    if let Some(exe) = exe_path {
        if let Some(exe_dir) = exe.parent() {
            let portable_dir = exe_dir.join("data");
            if portable_dir.is_dir() {
                return Ok((portable_dir, true));
            }
        }
    }
    let base = system_data_base.context("无法获取系统 AppData 目录")?;
    let dir = base.join("LinuxInitTool");
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
    }
    Ok((dir, false))
}

pub fn is_portable_mode() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("data").is_dir()))
        .unwrap_or(false)
}

pub fn app_data_dir() -> Result<PathBuf> {
    let exe = std::env::current_exe().ok();
    let sys_base = dirs::data_dir().or_else(dirs::config_dir);
    let (dir, _) = resolve_storage_dir(exe.as_deref(), sys_base)?;
    Ok(dir)
}

fn hosts_file_path() -> Result<PathBuf> {
    Ok(app_data_dir()?.join("saved_hosts.json"))
}

fn templates_file_path() -> Result<PathBuf> {
    Ok(app_data_dir()?.join("init_templates.json"))
}

// ==================== Saved Hosts & Credential Manager ====================

pub fn load_saved_hosts() -> Result<Vec<SavedHostProfile>> {
    let path = hosts_file_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&path)?;
    let list: Vec<SavedHostProfile> = serde_json::from_str(&content).unwrap_or_default();
    Ok(list)
}

pub fn save_host_profile(
    mut profile: SavedHostProfile,
    password: Option<&str>,
    sudo_password: Option<&str>,
) -> Result<Vec<SavedHostProfile>> {
    let portable = is_portable_mode();
    if portable {
        profile.remember_secret = false;
    }

    let mut list = load_saved_hosts().unwrap_or_default();
    if let Some(pos) = list.iter().position(|h| {
        h.id == profile.id
            || (h.host == profile.host && h.port == profile.port && h.username == profile.username)
    }) {
        list[pos] = profile.clone();
    } else {
        list.insert(0, profile.clone());
    }

    if !portable {
        if profile.remember_secret {
            if let Some(pwd) = password {
                if !pwd.is_empty() {
                    if let Ok(entry) =
                        keyring::Entry::new(KEYRING_SERVICE, &format!("pwd:{}", profile.id))
                    {
                        let _ = entry.set_password(pwd);
                    }
                }
            }
            if let Some(spwd) = sudo_password {
                if !spwd.is_empty() {
                    if let Ok(entry) =
                        keyring::Entry::new(KEYRING_SERVICE, &format!("sudo:{}", profile.id))
                    {
                        let _ = entry.set_password(spwd);
                    }
                }
            }
        } else {
            delete_host_secrets(&profile.id);
        }
    }

    let json = serde_json::to_string_pretty(&list)?;
    fs::write(hosts_file_path()?, json)?;
    Ok(list)
}

pub fn load_host_secrets(profile_id: &str) -> (Option<String>, Option<String>) {
    if is_portable_mode() {
        return (None, None);
    }
    let pwd = keyring::Entry::new(KEYRING_SERVICE, &format!("pwd:{}", profile_id))
        .ok()
        .and_then(|e| e.get_password().ok());
    let spwd = keyring::Entry::new(KEYRING_SERVICE, &format!("sudo:{}", profile_id))
        .ok()
        .and_then(|e| e.get_password().ok());
    (pwd, spwd)
}

pub fn delete_host_secrets(profile_id: &str) {
    if is_portable_mode() {
        return;
    }
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, &format!("pwd:{}", profile_id)) {
        let _ = entry.delete_credential();
    }
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, &format!("sudo:{}", profile_id)) {
        let _ = entry.delete_credential();
    }
}

pub fn delete_saved_host(profile_id: &str) -> Result<Vec<SavedHostProfile>> {
    let mut list = load_saved_hosts().unwrap_or_default();
    list.retain(|h| h.id != profile_id);
    delete_host_secrets(profile_id);
    let json = serde_json::to_string_pretty(&list)?;
    fs::write(hosts_file_path()?, json)?;
    Ok(list)
}

// ==================== Preset Templates ====================

pub fn default_builtin_templates() -> Vec<InitTemplate> {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    vec![
        InitTemplate {
            id: "tpl-clone-standard".to_string(),
            name: "克隆主机标准去重 + 清华源 + mDNS 模板".to_string(),
            description: "适用于 VMware/PVE 虚拟机克隆或开发板镜像烧录主机：重置 machine-id 防撞 IP、重生成 HostKey、切清华源、校时、装常用包并开启 .local mDNS".to_string(),
            updated_at: now.clone(),
            os_family: crate::models::OsFamily::Linux,
            plan: BatchInitPlan {
                enable_clone_dedup: true,
                clone_dedup: Some(CloneDedupReq {
                    reset_machine_id: true,
                    regenerate_ssh_host_keys: true,
                    clean_history_and_logs: true,
                    expand_rootfs: false,
                }),
                enable_mirror: true,
                mirror: Some(MirrorSwitchReq {
                    mirror_id: "tuna".to_string(),
                    custom_base_url: None,
                    use_https: true,
                    configure_epel: true,
                    refresh_cache: true,
                }),
                enable_baseline: true,
                baseline: Some(BaselineConfigReq {
                    timezone: Some("Asia/Shanghai".to_string()),
                    enable_ntp: true,
                    ntp_server: Some("ntp.aliyun.com".to_string()),
                    packages: vec![
                        "vim".into(),
                        "curl".into(),
                        "wget".into(),
                        "git".into(),
                        "htop".into(),
                        "net-tools".into(),
                        "lsof".into(),
                        "ca-certificates".into(),
                    ],
                    remove_packages: vec![],
                    purge_package_configs: false,
                    disable_firewall: false,
                    firewall_allow_ports: vec![],
                    selinux_target: "keep".to_string(),
                    swap_action: "keep".to_string(),
                    swap_size_mb: 2048,
                    optimize_limits_nofile: true,
                    enable_bbr: false,
                    enable_ipv4_forward: false,
                    disable_sleep_suspend: true,
                    limit_journal_size: false,
                    cpu_governor: "keep".to_string(),
                    custom_post_script: None,
                }),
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
                enable_ssh_key: false,
                ssh_key: None,
                enable_sshd_policy_only: false,
                sshd_password_auth: "keep".to_string(),
                sshd_permit_root: "keep".to_string(),
                enable_hostname: false,
                hostname: None,
                enable_mdns: true,
                mdns: Some(MdnsConfigReq {
                    enable: true,
                    publish_ssh_service: true,
                    open_firewall: true,
                    enable_ipv6: false,
                }),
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
            },
        },
        InitTemplate {
            id: "tpl-server-hardened".to_string(),
            name: "新装服务器安全加固基线模板（阿里云源 + 免密登录）".to_string(),
            description: "适用于新装 Ubuntu / Debian / Rocky 服务器：切阿里云源、上海时区、一键生成/部署 SSH 密钥并安全关闭密码登录、调优句柄数与 BBR".to_string(),
            updated_at: now.clone(),
            os_family: crate::models::OsFamily::Linux,
            plan: BatchInitPlan {
                enable_clone_dedup: false,
                clone_dedup: None,
                enable_mirror: true,
                mirror: Some(MirrorSwitchReq {
                    mirror_id: "aliyun".to_string(),
                    custom_base_url: None,
                    use_https: true,
                    configure_epel: true,
                    refresh_cache: true,
                }),
                enable_baseline: true,
                baseline: Some(BaselineConfigReq {
                    timezone: Some("Asia/Shanghai".to_string()),
                    enable_ntp: true,
                    ntp_server: Some("ntp.aliyun.com".to_string()),
                    packages: vec![
                        "vim".into(),
                        "curl".into(),
                        "wget".into(),
                        "git".into(),
                        "htop".into(),
                        "tmux".into(),
                        "jq".into(),
                        "unzip".into(),
                        "lsof".into(),
                    ],
                    remove_packages: vec![],
                    purge_package_configs: false,
                    disable_firewall: false,
                    firewall_allow_ports: vec![],
                    selinux_target: "permissive".to_string(),
                    swap_action: "keep".to_string(),
                    swap_size_mb: 2048,
                    optimize_limits_nofile: true,
                    enable_bbr: true,
                    enable_ipv4_forward: false,
                    disable_sleep_suspend: true,
                    limit_journal_size: false,
                    cpu_governor: "keep".to_string(),
                    custom_post_script: None,
                }),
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
                ssh_key: Some(SshKeySetupReq {
                    target_username: "".to_string(),
                    auto_generate_key: true,
                    private_key_path: None,
                    passphrase: None,
                    generate_algorithm: "ed25519".to_string(),
                    generate_key_name: Some("id_ed25519_linux_init".to_string()),
                    overwrite_authorized_keys: false,
                    upload_private_key_to_remote: false,
                    write_local_ssh_config: true,
                    local_ssh_alias: None,
                    disable_password_login: true,
                    permit_root_login: "prohibit-password".to_string(),
                }),
                enable_sshd_policy_only: false,
                sshd_password_auth: "keep".to_string(),
                sshd_permit_root: "keep".to_string(),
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
            },
        },
        InitTemplate {
            id: "tpl-arm-soc-batch".to_string(),
            name: "ARM SoC 开发板批量标准初始化模板（扩容分区 + 清华源 + 限日志防磨损 + mDNS）".to_string(),
            description: "专为树莓派 / 香橙派 / 瑞芯微 / Jetson / Armbian / Alpine / OpenWrt 批量烧录卡机设计：自动扩容 SD/eMMC 分区、重置 machine-id 防撞 IP、换清华 ARM 源、限制日志体积保护闪存、开启 .local mDNS".to_string(),
            updated_at: now,
            os_family: crate::models::OsFamily::Linux,
            plan: BatchInitPlan {
                enable_clone_dedup: true,
                clone_dedup: Some(CloneDedupReq {
                    reset_machine_id: true,
                    regenerate_ssh_host_keys: true,
                    clean_history_and_logs: true,
                    expand_rootfs: true,
                }),
                enable_mirror: true,
                mirror: Some(MirrorSwitchReq {
                    mirror_id: "tuna".to_string(),
                    custom_base_url: None,
                    use_https: true,
                    configure_epel: false,
                    refresh_cache: true,
                }),
                enable_baseline: true,
                baseline: Some(BaselineConfigReq {
                    timezone: Some("Asia/Shanghai".to_string()),
                    enable_ntp: true,
                    ntp_server: Some("ntp.aliyun.com".to_string()),
                    packages: vec![
                        "vim".into(),
                        "curl".into(),
                        "htop".into(),
                        "net-tools".into(),
                        "lsof".into(),
                    ],
                    remove_packages: vec![],
                    purge_package_configs: false,
                    disable_firewall: false,
                    firewall_allow_ports: vec![],
                    selinux_target: "keep".to_string(),
                    swap_action: "keep".to_string(),
                    swap_size_mb: 2048,
                    optimize_limits_nofile: true,
                    enable_bbr: false,
                    enable_ipv4_forward: false,
                    disable_sleep_suspend: true,
                    limit_journal_size: true,
                    cpu_governor: "keep".to_string(),
                    custom_post_script: None,
                }),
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
                ssh_key: Some(SshKeySetupReq {
                    target_username: "".to_string(),
                    auto_generate_key: true,
                    private_key_path: None,
                    passphrase: None,
                    generate_algorithm: "ed25519".to_string(),
                    generate_key_name: Some("id_ed25519_linux_init".to_string()),
                    overwrite_authorized_keys: false,
                    upload_private_key_to_remote: false,
                    write_local_ssh_config: true,
                    local_ssh_alias: None,
                    disable_password_login: false,
                    permit_root_login: "keep".to_string(),
                }),
                enable_sshd_policy_only: false,
                sshd_password_auth: "keep".to_string(),
                sshd_permit_root: "keep".to_string(),
                enable_hostname: false,
                hostname: None,
                enable_mdns: true,
                mdns: Some(MdnsConfigReq {
                    enable: true,
                    publish_ssh_service: true,
                    open_firewall: true,
                    enable_ipv6: false,
                }),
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
            },
        },
    ]
}

pub fn load_templates() -> Result<Vec<InitTemplate>> {
    let path = templates_file_path()?;
    if !path.exists() {
        let builtins = default_builtin_templates();
        let json = serde_json::to_string_pretty(&builtins)?;
        fs::write(&path, json)?;
        return Ok(builtins);
    }
    let content = fs::read_to_string(&path)?;
    let list: Vec<InitTemplate> = serde_json::from_str(&content).unwrap_or_default();
    Ok(list)
}

/// 保存或导出模板前剥离明文密码与私钥口令，避免凭据写入 JSON 文件导致泄露
pub fn sanitize_template_secrets(tpl: &mut InitTemplate) {
    if let Some(cu) = &mut tpl.plan.create_user {
        cu.password.clear();
    }
    tpl.plan.root_new_password = None;
    if let Some(cp) = &mut tpl.plan.change_user_pwd {
        cp.new_password.clear();
    }
    if let Some(sk) = &mut tpl.plan.ssh_key {
        sk.passphrase = None;
    }
    if let Some(wp) = &mut tpl.plan.windows_plan {
        if let Some(cu) = &mut wp.create_user {
            cu.password.clear();
        }
        if let Some(cp) = &mut wp.change_pwd {
            cp.new_password.clear();
        }
        wp.builtin_admin_new_password.clear();
        if let Some(sk) = &mut wp.ssh_key {
            sk.passphrase = None;
        }
    }
    if let Some(ep) = &mut tpl.plan.esxi_plan {
        if let Some(ca) = &mut ep.create_account {
            ca.password.clear();
        }
        if let Some(cp) = &mut ep.change_pwd {
            cp.new_password.clear();
        }
        if let Some(sk) = &mut ep.ssh_key {
            sk.passphrase = None;
        }
    }
}

pub fn upsert_template(mut tpl: InitTemplate) -> Result<Vec<InitTemplate>> {
    sanitize_template_secrets(&mut tpl);
    let mut list = load_templates().unwrap_or_default();
    tpl.updated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if tpl.id.trim().is_empty() {
        tpl.id = format!("tpl-{}", uuid::Uuid::new_v4());
    }
    if let Some(pos) = list.iter().position(|t| t.id == tpl.id) {
        list[pos] = tpl;
    } else {
        list.insert(0, tpl);
    }
    let json = serde_json::to_string_pretty(&list)?;
    fs::write(templates_file_path()?, json)?;
    Ok(list)
}

pub fn delete_template(template_id: &str) -> Result<Vec<InitTemplate>> {
    let mut list = load_templates().unwrap_or_default();
    list.retain(|t| t.id != template_id);
    let json = serde_json::to_string_pretty(&list)?;
    fs::write(templates_file_path()?, json)?;
    Ok(list)
}
