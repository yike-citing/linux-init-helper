use crate::models::{
    BaselineConfigReq, BatchInitPlan, CloneDedupReq, InitTemplate, MdnsConfigReq, MirrorSwitchReq,
    SavedHostProfile, SshKeySetupReq, TemplateSaveResult,
};
use crate::ops::vault;
use anyhow::{Context, Result};
use chrono::Local;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const KEYRING_SERVICE: &str = "com.linuxinit.desktop";

static HOSTS_FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TEMPLATES_FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn atomic_write_json(path: &Path, json: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)
            .with_context(|| format!("创建临时配置文件失败: {}", tmp.display()))?;
        f.write_all(json.as_bytes())
            .with_context(|| format!("写入临时配置文件失败: {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("刷盘临时配置文件失败: {}", tmp.display()))?;
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(25 * (attempt as u64 + 1)));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(anyhow::anyhow!(
        "原子替换配置文件失败 ({} -> {}): {}",
        tmp.display(),
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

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

fn load_saved_hosts_unlocked(path: &Path) -> Result<Vec<SavedHostProfile>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(path)?;
    let list: Vec<SavedHostProfile> = serde_json::from_str(&content).unwrap_or_default();
    Ok(list)
}

pub fn load_saved_hosts() -> Result<Vec<SavedHostProfile>> {
    let lock = HOSTS_FILE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 saved_hosts.json 读写锁失败"))?;
    let path = hosts_file_path()?;
    load_saved_hosts_unlocked(&path)
}

pub fn save_host_profile(
    mut profile: SavedHostProfile,
    password: Option<&str>,
    sudo_password: Option<&str>,
) -> Result<Vec<SavedHostProfile>> {
    let lock = HOSTS_FILE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 saved_hosts.json 读写锁失败"))?;

    let portable = is_portable_mode();
    let vault_unlocked = vault::is_vault_unlocked();

    if portable {
        if profile.remember_secret {
            if vault_unlocked {
                vault::set_host_secrets(&profile.id, password, sudo_password, None)
                    .context("便携模式下写入加密保险箱 vault.enc 失败")?;
            } else {
                // 便携模式且保险箱未解锁：严禁明文落盘或写入宿主 Windows 凭据管理器
                profile.remember_secret = false;
            }
        } else if vault_unlocked {
            vault::delete_host_secrets(&profile.id)
                .context("便携模式下清除加密保险箱凭据失败")?;
        }
    } else if profile.remember_secret {
        let mut stored_in_vault = false;
        if vault_unlocked {
            vault::set_host_secrets(&profile.id, password, sudo_password, None)
                .context("写入加密保险箱 vault.enc 失败")?;
            stored_in_vault = true;
        }
        let mut keyring_errors: Vec<String> = Vec::new();
        if let Some(pwd) = password.filter(|s| !s.is_empty()) {
            match keyring::Entry::new(KEYRING_SERVICE, &format!("pwd:{}", profile.id))
                .and_then(|e| e.set_password(pwd))
            {
                Ok(()) => {}
                Err(err) => keyring_errors.push(format!("登录密码写入系统凭据管理器失败: {}", err)),
            }
        }
        if let Some(spwd) = sudo_password.filter(|s| !s.is_empty()) {
            match keyring::Entry::new(KEYRING_SERVICE, &format!("sudo:{}", profile.id))
                .and_then(|e| e.set_password(spwd))
            {
                Ok(()) => {}
                Err(err) => keyring_errors.push(format!("sudo 密码写入系统凭据管理器失败: {}", err)),
            }
        }
        if !keyring_errors.is_empty() && !stored_in_vault {
            anyhow::bail!("{}", keyring_errors.join("; "));
        }
    } else {
        if vault_unlocked {
            vault::delete_host_secrets(&profile.id)
                .context("清除加密保险箱凭据失败")?;
        }
        delete_keyring_secrets_best_effort(&profile.id);
    }

    let path = hosts_file_path()?;
    let mut list = load_saved_hosts_unlocked(&path).unwrap_or_default();
    if let Some(pos) = list.iter().position(|h| {
        h.id == profile.id
            || (h.host == profile.host && h.port == profile.port && h.username == profile.username)
    }) {
        list[pos] = profile.clone();
    } else {
        list.insert(0, profile.clone());
    }

    let json = serde_json::to_string_pretty(&list)?;
    atomic_write_json(&path, &json)?;
    Ok(list)
}

fn delete_keyring_secrets_best_effort(profile_id: &str) {
    for prefix in ["pwd", "sudo"] {
        if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, &format!("{}:{}", prefix, profile_id))
        {
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(err) => {
                    eprintln!(
                        "[storage] 删除系统凭据管理器条目 {}:{} 警告: {}",
                        prefix, profile_id, err
                    );
                }
            }
        }
    }
}

pub fn load_host_secrets(profile_id: &str) -> (Option<String>, Option<String>) {
    // 1. 优先从已解锁的加密保险箱读取（同时覆盖便携模式与非便携模式）
    if vault::is_vault_unlocked() {
        if let Ok(Some(mut sec)) = vault::get_host_secrets(profile_id) {
            if sec.password.is_some() || sec.sudo_password.is_some() {
                return (sec.password.take(), sec.sudo_password.take());
            }
        }
    }
    // 2. 便携模式严禁触碰借用宿主机的 Windows 凭据管理器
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
    if vault::is_vault_unlocked() {
        if let Err(err) = vault::delete_host_secrets(profile_id) {
            eprintln!(
                "[storage] 删除加密保险箱主机凭据 {} 警告: {}",
                profile_id, err
            );
        }
    }
    if is_portable_mode() {
        return;
    }
    delete_keyring_secrets_best_effort(profile_id);
}

pub fn delete_saved_host(profile_id: &str) -> Result<Vec<SavedHostProfile>> {
    let lock = HOSTS_FILE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 saved_hosts.json 读写锁失败"))?;
    let path = hosts_file_path()?;
    let mut list = load_saved_hosts_unlocked(&path).unwrap_or_default();
    list.retain(|h| h.id != profile_id);
    delete_host_secrets(profile_id);
    let json = serde_json::to_string_pretty(&list)?;
    atomic_write_json(&path, &json)?;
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

fn load_templates_unlocked(path: &Path) -> Result<Vec<InitTemplate>> {
    if !path.exists() {
        let builtins = default_builtin_templates();
        let json = serde_json::to_string_pretty(&builtins)?;
        atomic_write_json(path, &json)?;
        return Ok(builtins);
    }
    let content = fs::read_to_string(path)?;
    let list: Vec<InitTemplate> = serde_json::from_str(&content).unwrap_or_default();
    Ok(list)
}

pub fn load_templates() -> Result<Vec<InitTemplate>> {
    let lock = TEMPLATES_FILE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 init_templates.json 读写锁失败"))?;
    let path = templates_file_path()?;
    load_templates_unlocked(&path)
}

/// 从 URL 中剥离 `scheme://user:pass@host/...` 形式的 Basic Auth 凭据，返回 `(清理后URL, 是否发生了剥离)`
pub fn strip_url_basic_auth(url: &str) -> (String, bool) {
    let trimmed = url.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return (trimmed.to_string(), false);
    };
    let after_scheme = scheme_pos + 3;
    let rest = &trimmed[after_scheme..];
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return (trimmed.to_string(), false);
    };
    let cleaned = format!(
        "{}{}{}",
        &trimmed[..after_scheme],
        &authority[at_pos + 1..],
        &rest[authority_end..]
    );
    (cleaned, true)
}

fn detect_script_secret_keywords(script: &str) -> Option<&'static str> {
    let lower = script.to_ascii_lowercase();
    const PATTERNS: [(&str, &str); 10] = [
        ("password=", "password="),
        ("passwd=", "passwd="),
        ("token=", "token="),
        ("api_key=", "api_key="),
        ("secret=", "secret="),
        ("ghp_", "GitHub Token (ghp_)"),
        ("akia", "AWS Access Key (AKIA)"),
        ("begin openssh private key", "OpenSSH 私钥正文"),
        ("begin rsa private key", "RSA 私钥正文"),
        ("convertto-securestring", "ConvertTo-SecureString 明文口令"),
    ];
    for (needle, label) in PATTERNS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    None
}

/// 保存或导出模板前深度剥离明文密码、私钥口令、私仓 Basic Auth 凭据与单机静态 IP，并返回详细脱敏/风险提示清单
pub fn sanitize_template_secrets_with_report(tpl: &mut InitTemplate) -> Vec<String> {
    let mut stripped = Vec::new();

    if let Some(cu) = &mut tpl.plan.create_user {
        if !cu.password.is_empty() {
            cu.password.clear();
            stripped.push("plan.create_user.password (明文用户密码)".to_string());
        }
    }
    if tpl
        .plan
        .root_new_password
        .as_deref()
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        stripped.push("plan.root_new_password (root 密码)".to_string());
    }
    tpl.plan.root_new_password = None;

    if let Some(cp) = &mut tpl.plan.change_user_pwd {
        if !cp.new_password.is_empty() {
            cp.new_password.clear();
            stripped.push("plan.change_user_pwd.new_password (改密密码)".to_string());
        }
    }
    if let Some(sk) = &mut tpl.plan.ssh_key {
        if sk
            .passphrase
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
        {
            stripped.push("plan.ssh_key.passphrase (SSH 私钥口令)".to_string());
        }
        sk.passphrase = None;
    }

    if let Some(mr) = &mut tpl.plan.mirror {
        if let Some(url) = &mut mr.custom_base_url {
            let (cleaned, changed) = strip_url_basic_auth(url);
            if changed {
                *url = cleaned;
                stripped.push("plan.mirror.custom_base_url (私仓 Basic Auth 凭据)".to_string());
            }
        }
    }

    if let Some(ip) = &mut tpl.plan.ip_config {
        if ip.mode.eq_ignore_ascii_case("static")
            && ip
                .ipv4_cidr
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        {
            ip.ipv4_cidr = None;
            stripped.push("plan.ip_config.ipv4_cidr (防批量撞IP已清空静态IP)".to_string());
        }
    }
    if tpl.plan.enable_ip_change {
        tpl.plan.enable_ip_change = false;
        stripped.push("plan.enable_ip_change (防模板复用误改IP已强制关闭)".to_string());
    }
    let had_linux_storage = tpl.plan.enable_storage_mgmt
        || tpl
            .plan
            .storage_mgmt
            .as_ref()
            .map(|s| !s.tasks.is_empty())
            .unwrap_or(false);
    if had_linux_storage {
        tpl.plan.enable_storage_mgmt = false;
        if let Some(sm) = &mut tpl.plan.storage_mgmt {
            sm.tasks.clear();
        }
        tpl.plan.storage_mgmt = None;
        stripped.push("plan.storage_mgmt (防模板复用误格式化/抹盘已清空 Linux 磁盘任务)".to_string());
    }

    if let Some(bl) = &tpl.plan.baseline {
        if let Some(ref script) = bl.custom_post_script {
            if let Some(hit) = detect_script_secret_keywords(script) {
                stripped.push(format!(
                    "提示: plan.baseline.custom_post_script 包含疑似敏感词 ({})，请核查是否含硬编码密钥",
                    hit
                ));
            }
        }
    }
    if let Some(bs) = &tpl.plan.boot_script {
        if let Some(hit) = detect_script_secret_keywords(&bs.script_content) {
            stripped.push(format!(
                "提示: plan.boot_script.script_content 包含疑似敏感词 ({})，请核查是否含硬编码密钥",
                hit
            ));
        }
    }

    if let Some(wp) = &mut tpl.plan.windows_plan {
        if let Some(cu) = &mut wp.create_user {
            if !cu.password.is_empty() {
                cu.password.clear();
                stripped.push("windows_plan.create_user.password (Windows 新建用户密码)".to_string());
            }
        }
        if let Some(cp) = &mut wp.change_pwd {
            if !cp.new_password.is_empty() {
                cp.new_password.clear();
                stripped.push("windows_plan.change_pwd.new_password (Windows 改密密码)".to_string());
            }
        }
        if !wp.builtin_admin_new_password.is_empty() {
            wp.builtin_admin_new_password.clear();
            stripped.push("windows_plan.builtin_admin_new_password (内置管理员密码)".to_string());
        }
        if let Some(sk) = &mut wp.ssh_key {
            if sk
                .passphrase
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                stripped.push("windows_plan.ssh_key.passphrase (SSH 私钥口令)".to_string());
            }
            sk.passphrase = None;
        }
        if let Some(ip) = &mut wp.ip_config {
            if ip.mode.eq_ignore_ascii_case("static")
                && ip
                    .ipv4_cidr
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
            {
                ip.ipv4_cidr = None;
                stripped.push(
                    "windows_plan.ip_config.ipv4_cidr (防模板误留单机静态IP已清空)".to_string(),
                );
            }
        }
        if wp.enable_ip_change {
            wp.enable_ip_change = false;
            stripped.push(
                "windows_plan.enable_ip_change (防模板复用误改IP已强制关闭)".to_string(),
            );
        }
        if wp.enable_storage_mgmt || !wp.storage_tasks.is_empty() {
            wp.enable_storage_mgmt = false;
            wp.storage_tasks.clear();
            stripped.push(
                "windows_plan.storage_tasks (防模板复用误格式化/初始化磁盘已清空 Windows 磁盘任务)"
                    .to_string(),
            );
        }
        if let Some(hit) = detect_script_secret_keywords(&wp.custom_ps_script) {
            stripped.push(format!(
                "提示: windows_plan.custom_ps_script 包含疑似敏感词 ({})，请核查",
                hit
            ));
        }
        if let Some(st) = &wp.scheduled_task {
            if let Some(hit) = detect_script_secret_keywords(&st.script_content) {
                stripped.push(format!(
                    "提示: windows_plan.scheduled_task.script_content 包含疑似敏感词 ({})，请核查",
                    hit
                ));
            }
        }
    }

    if let Some(ep) = &mut tpl.plan.esxi_plan {
        if let Some(ca) = &mut ep.create_account {
            if !ca.password.is_empty() {
                ca.password.clear();
                stripped.push("esxi_plan.create_account.password (ESXi 账户密码)".to_string());
            }
        }
        if let Some(cp) = &mut ep.change_pwd {
            if !cp.new_password.is_empty() {
                cp.new_password.clear();
                stripped.push("esxi_plan.change_pwd.new_password (ESXi 改密密码)".to_string());
            }
        }
        if let Some(sk) = &mut ep.ssh_key {
            if sk
                .passphrase
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                stripped.push("esxi_plan.ssh_key.passphrase (SSH 私钥口令)".to_string());
            }
            sk.passphrase = None;
        }
        if let Some(ip) = &mut ep.ip_config {
            if ip.mode.eq_ignore_ascii_case("static")
                && ip
                    .ipv4_cidr
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
            {
                ip.ipv4_cidr = None;
                stripped.push(
                    "esxi_plan.ip_config.ipv4_cidr (防模板误留单机静态IP已清空)".to_string(),
                );
            }
        }
        if ep.enable_ip_change {
            ep.enable_ip_change = false;
            stripped.push("esxi_plan.enable_ip_change (防模板复用误改IP已强制关闭)".to_string());
        }
        if ep.enable_storage_mgmt || !ep.datastore_tasks.is_empty() {
            ep.enable_storage_mgmt = false;
            ep.datastore_tasks.clear();
            stripped.push(
                "esxi_plan.datastore_tasks (防模板复用误建 VMFS-6 抹盘已清空 ESXi 数据存储任务)"
                    .to_string(),
            );
        }
        if let Some(ls) = &ep.local_sh {
            if let Some(hit) = detect_script_secret_keywords(&ls.script_content) {
                stripped.push(format!(
                    "提示: esxi_plan.local_sh.script_content 包含疑似敏感词 ({})，请核查",
                    hit
                ));
            }
        }
    }

    stripped
}

/// 保存或导出模板前剥离明文密码与私钥口令，避免凭据写入 JSON 文件导致泄露
pub fn sanitize_template_secrets(tpl: &mut InitTemplate) {
    let _ = sanitize_template_secrets_with_report(tpl);
}

pub fn upsert_template_with_report(
    mut tpl: InitTemplate,
) -> Result<(Vec<InitTemplate>, TemplateSaveResult)> {
    let lock = TEMPLATES_FILE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 init_templates.json 读写锁失败"))?;
    let stripped_fields = sanitize_template_secrets_with_report(&mut tpl);
    let path = templates_file_path()?;
    let mut list = load_templates_unlocked(&path).unwrap_or_default();
    tpl.updated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if tpl.id.trim().is_empty() {
        tpl.id = format!("tpl-{}", uuid::Uuid::new_v4());
    }
    let saved_tpl = tpl.clone();
    if let Some(pos) = list.iter().position(|t| t.id == tpl.id) {
        list[pos] = tpl;
    } else {
        list.insert(0, tpl);
    }
    let json = serde_json::to_string_pretty(&list)?;
    atomic_write_json(&path, &json)?;
    Ok((
        list,
        TemplateSaveResult {
            template: saved_tpl,
            stripped_fields,
        },
    ))
}

pub fn upsert_template(tpl: InitTemplate) -> Result<Vec<InitTemplate>> {
    let (list, _) = upsert_template_with_report(tpl)?;
    Ok(list)
}

pub fn delete_template(template_id: &str) -> Result<Vec<InitTemplate>> {
    let lock = TEMPLATES_FILE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 init_templates.json 读写锁失败"))?;
    let path = templates_file_path()?;
    let mut list = load_templates_unlocked(&path).unwrap_or_default();
    list.retain(|t| t.id != template_id);
    let json = serde_json::to_string_pretty(&list)?;
    atomic_write_json(&path, &json)?;
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        EsxiDatastoreTaskSpec, EsxiInitPlan, IpConfigReq, StorageConfigReq, StorageTaskSpec,
        WinStorageTaskSpec, WindowsInitPlan,
    };

    #[test]
    fn test_strip_url_basic_auth_and_preserve_clean_urls() {
        let (u1, c1) = strip_url_basic_auth("https://ops:S3cr@et!@repo.internal:8443/ubuntu");
        assert!(c1);
        assert_eq!(u1, "https://repo.internal:8443/ubuntu");

        let (u2, c2) = strip_url_basic_auth("http://admin:123456@10.0.0.5/debian/");
        assert!(c2);
        assert_eq!(u2, "http://10.0.0.5/debian/");

        let (u3, c3) = strip_url_basic_auth("https://mirrors.tuna.tsinghua.edu.cn/ubuntu");
        assert!(!c3);
        assert_eq!(u3, "https://mirrors.tuna.tsinghua.edu.cn/ubuntu");
    }

    #[test]
    fn test_sanitize_template_secrets_with_report_full_coverage() {
        let mut tpl = default_builtin_templates()[0].clone();
        tpl.plan.enable_ip_change = true;
        tpl.plan.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.0.10/24".into()),
            ..Default::default()
        });
        tpl.plan.enable_storage_mgmt = true;
        tpl.plan.storage_mgmt = Some(StorageConfigReq {
            auto_install_tools: false,
            tasks: vec![StorageTaskSpec {
                op_type: "wipe_disk".into(),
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
        tpl.plan.mirror = Some(MirrorSwitchReq {
            mirror_id: "custom".into(),
            custom_base_url: Some("https://ci:TopSecret@mirror.corp.local/apt".into()),
            use_https: true,
            configure_epel: false,
            refresh_cache: true,
        });
        tpl.plan.windows_plan = Some(WindowsInitPlan {
            builtin_admin_new_password: "WinAdminLeak!".into(),
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "Ethernet0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.10.0.55/24".into()),
                gateway: Some("10.10.0.1".into()),
                ..Default::default()
            }),
            enable_storage_mgmt: true,
            storage_tasks: vec![WinStorageTaskSpec {
                op_type: "init_disk".into(),
                disk_number: 1,
                ..Default::default()
            }],
            custom_ps_script: "Invoke-RestMethod -Headers @{Authorization='token=abc'}".into(),
            ..Default::default()
        });
        tpl.plan.esxi_plan = Some(EsxiInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "vmk0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.20.0.88/24".into()),
                ..Default::default()
            }),
            enable_storage_mgmt: true,
            datastore_tasks: vec![EsxiDatastoreTaskSpec {
                op_type: "create_vmfs6".into(),
                new_name: "ds2".into(),
                device_id: "naa.222".into(),
                ..Default::default()
            }],
            ..Default::default()
        });

        let report = sanitize_template_secrets_with_report(&mut tpl);
        assert_eq!(
            tpl.plan.mirror.as_ref().unwrap().custom_base_url.as_deref(),
            Some("https://mirror.corp.local/apt")
        );
        // 三生态 enable_ip_change 全部强制关闭，且静态 IP 已清空
        assert!(!tpl.plan.enable_ip_change);
        assert!(tpl.plan.ip_config.as_ref().unwrap().ipv4_cidr.is_none());
        assert!(!tpl.plan.windows_plan.as_ref().unwrap().enable_ip_change);
        assert!(!tpl.plan.esxi_plan.as_ref().unwrap().enable_ip_change);
        // 三生态磁盘任务全部强制关闭并清空
        assert!(!tpl.plan.enable_storage_mgmt);
        assert!(tpl.plan.storage_mgmt.is_none());
        assert!(!tpl.plan.windows_plan.as_ref().unwrap().enable_storage_mgmt);
        assert!(tpl
            .plan
            .windows_plan
            .as_ref()
            .unwrap()
            .storage_tasks
            .is_empty());
        assert!(!tpl.plan.esxi_plan.as_ref().unwrap().enable_storage_mgmt);
        assert!(tpl
            .plan
            .esxi_plan
            .as_ref()
            .unwrap()
            .datastore_tasks
            .is_empty());

        assert!(tpl
            .plan
            .windows_plan
            .as_ref()
            .unwrap()
            .builtin_admin_new_password
            .is_empty());
        assert!(tpl
            .plan
            .windows_plan
            .as_ref()
            .unwrap()
            .ip_config
            .as_ref()
            .unwrap()
            .ipv4_cidr
            .is_none());
        assert!(tpl
            .plan
            .esxi_plan
            .as_ref()
            .unwrap()
            .ip_config
            .as_ref()
            .unwrap()
            .ipv4_cidr
            .is_none());
        assert!(report.iter().any(|s| s.contains("Basic Auth")));
        assert!(report.iter().any(|s| s.contains("plan.storage_mgmt")));
        assert!(report.iter().any(|s| s.contains("windows_plan.storage_tasks")));
        assert!(report.iter().any(|s| s.contains("esxi_plan.datastore_tasks")));
        assert!(report.iter().any(|s| s.contains("windows_plan.ip_config.ipv4_cidr")));
        assert!(report.iter().any(|s| s.contains("esxi_plan.ip_config.ipv4_cidr")));
        assert!(report.iter().any(|s| s.contains("token=")));
    }
}
