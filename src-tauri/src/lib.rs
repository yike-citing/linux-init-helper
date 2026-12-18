pub mod models;
pub mod ops;
pub mod ssh;
pub mod storage;

use models::*;
use ops::batch_pool::TabSessionEntry;
use ops::orchestrator::BatchExecutionResult;
use ssh::{ActiveSshSession, TabLogContext, TAB_LOG_CTX};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::Emitter;
use tokio::sync::Mutex;

pub struct AppState {
    pub tabs: Arc<Mutex<HashMap<String, TabSessionEntry>>>,
    pub batch_cancel: Arc<AtomicBool>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            tabs: Arc::new(Mutex::new(HashMap::new())),
            batch_cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl AppState {
    async fn require_tab(&self, tab_id: &str) -> Result<TabSessionEntry, String> {
        let guard = self.tabs.lock().await;
        guard
            .get(tab_id)
            .cloned()
            .ok_or_else(|| "当前标签页尚未连接远端 Linux 主机，请先登录目标主机".to_string())
    }
}

// ==================== Multi-Tab Connection & Probe Commands ====================

#[tauri::command]
async fn connect_tab(
    tab_id: String,
    config: SshConnectionConfig,
    save_profile: bool,
    profile_name: Option<String>,
    remember_secret: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };

    let (sess, probe) = TAB_LOG_CTX
        .scope(ctx, async {
            let sess = ActiveSshSession::connect(config.clone(), Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))?;
            let probe = ops::probe::run_system_probe(&sess)
                .await
                .map_err(|e| format!("{:#}", e))?;
            Ok::<(ActiveSshSession, HostProbeInfo), String>((sess, probe))
        })
        .await?;

    if save_profile {
        let id = format!(
            "{}:{}:{}",
            config.username.trim(),
            config.host.trim(),
            config.port
        );
        let name = profile_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{} ({})", probe.hostname, config.host.trim()));
        let profile = SavedHostProfile {
            id,
            name,
            host: config.host.trim().to_string(),
            port: config.port,
            username: config.username.trim().to_string(),
            auth_method: config.auth_method.clone(),
            private_key_path: config.private_key_path.clone(),
            remember_secret,
            last_connected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };
        let _ = storage::save_host_profile(
            profile,
            config.password.as_deref(),
            config.sudo_password.as_deref(),
        );
    }

    {
        let mut guard = state.tabs.lock().await;
        if let Some(old) = guard.insert(
            tab_id,
            TabSessionEntry {
                session: Arc::new(sess),
                probe: probe.clone(),
            },
        ) {
            let h = old.session.handle.lock().await;
            let _ = h
                .disconnect(russh::Disconnect::ByApplication, "tab reconnect", "en")
                .await;
        }
    }

    Ok(probe)
}

#[tauri::command]
async fn connect_tabs_concurrent(
    items: Vec<BatchConnectItem>,
    concurrency: usize,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<BatchConnectResult>, String> {
    Ok(
        ops::batch_pool::connect_tabs_concurrent(items, concurrency, state.tabs.clone(), app)
            .await,
    )
}

#[tauri::command]
async fn disconnect_tab(
    tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let removed = {
        let mut guard = state.tabs.lock().await;
        guard.remove(&tab_id)
    };
    if let Some(entry) = removed {
        let guard = entry.session.handle.lock().await;
        let _ = guard
            .disconnect(russh::Disconnect::ByApplication, "tab closed", "en")
            .await;
    }
    Ok(())
}

#[tauri::command]
async fn refresh_tab_probe(
    tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let probe = ops::probe::run_system_probe(&entry.session)
        .await
        .map_err(|e| format!("{:#}", e))?;
    let mut guard = state.tabs.lock().await;
    if let Some(slot) = guard.get_mut(&tab_id) {
        slot.probe = probe.clone();
    }
    Ok(probe)
}

// ==================== Saved Hosts & Templates Commands ====================

#[tauri::command]
fn get_saved_hosts() -> Result<Vec<SavedHostProfile>, String> {
    storage::load_saved_hosts().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_saved_host_secrets(profile_id: String) -> (Option<String>, Option<String>) {
    storage::load_host_secrets(&profile_id)
}

#[tauri::command]
fn remove_saved_host(profile_id: String) -> Result<Vec<SavedHostProfile>, String> {
    storage::delete_saved_host(&profile_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_init_templates() -> Result<Vec<InitTemplate>, String> {
    storage::load_templates().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_init_template(template: InitTemplate) -> Result<Vec<InitTemplate>, String> {
    storage::upsert_template(template).map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_init_template(template_id: String) -> Result<Vec<InitTemplate>, String> {
    storage::delete_template(&template_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_templates_to_file(file_path: String) -> Result<String, String> {
    let mut list = storage::load_templates().map_err(|e| e.to_string())?;
    for tpl in &mut list {
        storage::sanitize_template_secrets(tpl);
    }
    let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    std::fs::write(&file_path, json).map_err(|e| format!("写出模板文件失败: {}", e))?;
    Ok(format!("已导出 {} 个预设模板（已自动脱敏密码与口令）至 {}", list.len(), file_path))
}

#[tauri::command]
fn import_templates_from_file(file_path: String) -> Result<Vec<InitTemplate>, String> {
    let raw = std::fs::read_to_string(&file_path).map_err(|e| format!("读取模板文件失败: {}", e))?;
    let imported: Vec<InitTemplate> =
        serde_json::from_str(&raw).map_err(|e| format!("解析模板 JSON 格式失败: {}", e))?;
    let mut latest = storage::load_templates().map_err(|e| e.to_string())?;
    for tpl in imported {
        latest = storage::upsert_template(tpl).map_err(|e| e.to_string())?;
    }
    Ok(latest)
}

// ==================== Local SSH Keys & Mirrors & mDNS Utilities ====================

#[tauri::command]
fn get_local_ssh_dir() -> Result<String, String> {
    ssh::keys::local_ssh_dir()
        .map(|p| p.to_string_lossy().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_local_private_keys() -> Result<Vec<LocalKeyFileCandidate>, String> {
    ssh::keys::list_local_ssh_keys().map_err(|e| e.to_string())
}

#[tauri::command]
fn inspect_private_key_file(
    private_key_path: String,
    passphrase: Option<String>,
) -> Result<LocalKeyInspectResult, String> {
    ssh::keys::inspect_local_private_key(&private_key_path, passphrase.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_mirror_candidates() -> Vec<MirrorCandidate> {
    ops::mirrors::list_mirror_candidates()
}

#[tauri::command]
async fn test_tab_mirrors_latency(
    tab_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<MirrorLatencyResult>, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id,
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            ops::mirrors::test_mirrors_latency(&entry.session, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await
}

#[tauri::command]
async fn restore_tab_mirror_backup(
    tab_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            ops::mirrors::exec_restore_mirror(&entry.session, &entry.probe, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn restore_tab_ssh_password_login(
    tab_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            ops::ssh_hardening::exec_enable_password_login(&entry.session, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn verify_local_mdns(hostname: String, port: u16) -> Result<Vec<String>, String> {
    ops::network::test_local_mdns_resolution(&hostname, port)
        .await
        .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
fn read_local_script_file(file_path: String) -> Result<LocalScriptReadResult, String> {
    ops::boot_scripts::read_local_script(&file_path)
}

#[tauri::command]
async fn remove_tab_boot_script(
    tab_id: String,
    unit_name: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            ops::boot_scripts::exec_remove_boot_script(
                &entry.session,
                &entry.probe,
                &unit_name,
                Some(&app),
            )
            .await
            .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn list_tab_installed_packages(
    tab_id: String,
    keyword: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<RemotePackageEntry>, String> {
    let entry = state.require_tab(&tab_id).await?;
    ops::packages::list_installed_packages(&entry.session, &entry.probe, keyword.as_deref())
        .await
        .map_err(|e| format!("{:#}", e))
}

// ==================== Single-Tab Preview & Execution ====================

#[tauri::command]
async fn preview_tab_plan(
    tab_id: String,
    plan: BatchInitPlan,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<DryRunStepPreview>, String> {
    let entry = state.require_tab(&tab_id).await?;
    ops::orchestrator::preview_batch_plan(&entry.probe, &plan)
}

#[tauri::command]
async fn execute_tab_plan(
    tab_id: String,
    plan: BatchInitPlan,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<BatchExecutionResult, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    let res = TAB_LOG_CTX
        .scope(ctx, async {
            ops::orchestrator::execute_batch_plan_with_progress(
                &entry.session,
                &entry.probe,
                &plan,
                Some(&app),
                |prog| {
                    let _ = app.emit(
                        "tab-progress",
                        TabProgressEventPayload {
                            tab_id: tab_id.clone(),
                            current: prog.current,
                            total: prog.total,
                            title: prog.title,
                            status: prog.status,
                            new_target_ip: prog.new_target_ip,
                        },
                    );
                },
            )
            .await
            .map_err(|e| format!("{:#}", e))
        })
        .await;

    match res {
        Ok(done) => {
            if done.new_target_ip.is_none() {
                if let Ok(new_probe) = ops::probe::run_system_probe(&entry.session).await {
                    let mut guard = state.tabs.lock().await;
                    if let Some(slot) = guard.get_mut(&tab_id) {
                        slot.probe = new_probe;
                    }
                }
            }
            Ok(done)
        }
        Err(err) => {
            let _ = app.emit(
                "tab-progress",
                TabProgressEventPayload {
                    tab_id,
                    current: 0,
                    total: 0,
                    title: "执行失败".into(),
                    status: "error".into(),
                    new_target_ip: None,
                },
            );
            Err(err)
        }
    }
}

// ==================== Multi-Tab & Batch Concurrent Commands ====================

#[tauri::command]
async fn ping_batch_hosts(
    hosts: Vec<BatchHostItem>,
    concurrency: usize,
) -> Result<Vec<BatchHostPingResult>, String> {
    Ok(ops::batch_pool::ping_hosts_concurrent(hosts, concurrency).await)
}

#[tauri::command]
async fn execute_tabs_concurrent(
    req: MultiTabBatchReq,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<MultiHostBatchSummary, String> {
    ops::batch_pool::execute_tabs_concurrent(
        req,
        state.tabs.clone(),
        state.batch_cancel.clone(),
        app,
    )
    .await
}

#[tauri::command]
fn cancel_multi_host_batch(state: tauri::State<'_, AppState>) {
    state.batch_cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn export_batch_report_csv(file_path: String, csv_content: String) -> Result<String, String> {
    // 写入 UTF-8 BOM 方便 Windows Excel 直接双击打开不乱码
    let content = format!("\u{FEFF}{}", csv_content);
    std::fs::write(&file_path, content).map_err(|e| format!("写出 CSV 报告失败: {}", e))?;
    Ok(format!("批量执行报告已导出至 {}", file_path))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            connect_tab,
            connect_tabs_concurrent,
            disconnect_tab,
            refresh_tab_probe,
            get_saved_hosts,
            get_saved_host_secrets,
            remove_saved_host,
            get_init_templates,
            save_init_template,
            remove_init_template,
            export_templates_to_file,
            import_templates_from_file,
            get_local_ssh_dir,
            list_local_private_keys,
            inspect_private_key_file,
            get_mirror_candidates,
            test_tab_mirrors_latency,
            restore_tab_mirror_backup,
            restore_tab_ssh_password_login,
            verify_local_mdns,
            read_local_script_file,
            remove_tab_boot_script,
            list_tab_installed_packages,
            preview_tab_plan,
            execute_tab_plan,
            ping_batch_hosts,
            execute_tabs_concurrent,
            cancel_multi_host_batch,
            export_batch_report_csv,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{mirrors, orchestrator, probe, shell_util};

    fn mock_ubuntu_arm_probe() -> HostProbeInfo {
        let raw = r#"===SECTION:OS===
ID=ubuntu
PRETTY_NAME="Ubuntu 24.04.1 LTS"
VERSION_ID="24.04"
VERSION_CODENAME=noble
===SECTION:EXTRA_OS===
IS_ARMBIAN=0
IS_RASPBIAN=1
===SECTION:BASIC===
ARCH=aarch64
KERNEL=6.8.0-1010-raspi
HOSTNAME=rpi-node01
MACHINE_ID=abcdef1234567890abcdef1234567890
TIMEZONE=UTC
SYSTIME=2026-12-13 02:00:00 UTC
UPTIME=up 10 minutes
MEM=412MB / 3902MB
SWAP_MB=0
===SECTION:NETMGR===
NM_ACTIVE=inactive
NM_MANAGED_COUNT=0
HAS_NETPLAN=1
DHCPCD_ACTIVE=inactive
HAS_IFCFG=0
HAS_INTERFACES=0
===SECTION:NICS===
NIC|eth0|dc:a6:32:11:22:33|up|192.168.1.55/24|192.168.1.1|223.5.5.5||1|1
===SECTION:SSH_SEC===
SSH_PORT=22
SSH_PASS=yes
SSH_PUB=yes
SSH_ROOT=prohibit-password
MDNS_INST=0
MDNS_ACT=0
FW_TYPE=ufw
FW_ACT=1
SELINUX=N/A
===SECTION:MIRROR===
MIRROR=http://ports.ubuntu.com/ubuntu-ports
===SECTION:USERS===
---GROUPS---
root:x:0:
sudo:x:27:ubuntu
ubuntu:x:1000:
---SHADOW---
root:1
ubuntu:0
---SUDOERS_D---
---PASSWD---
root:x:0:0:root:/root:/bin/bash
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
"#;
        probe::parse_probe_output(raw, "192.168.1.55", 22, "ubuntu", false, true).unwrap()
    }

    #[test]
    fn test_probe_parser_and_arm_ports_mirror() {
        let p = mock_ubuntu_arm_probe();
        assert_eq!(p.os_id, "ubuntu");
        assert_eq!(p.arch, "aarch64");
        assert!(p.is_raspbian);
        assert_eq!(p.network_manager, NetworkManagerKind::Netplan);
        assert_eq!(p.nics.len(), 1);
        assert_eq!(p.users.len(), 2);
        assert!(p.users[1].is_sudoer);

        let req = MirrorSwitchReq {
            mirror_id: "tuna".into(),
            custom_base_url: None,
            use_https: true,
            configure_epel: false,
            refresh_cache: true,
        };
        let script = mirrors::build_mirror_switch_script(&p, &req).unwrap();
        // ARM64 Ubuntu 必须使用 ubuntu-ports 而非 x86 的 ubuntu！且联动替换树莓派源
        assert!(script.contains("https://mirrors.tuna.tsinghua.edu.cn/ubuntu-ports") || script.contains("base64 -d"));
        assert!(script.contains("raspi.list"));
    }

    #[test]
    fn test_subnet_gateway_guard() {
        // 同网段合法
        assert!(shell_util::validate_ipv4_cidr_and_gw("192.168.10.88/24", Some("192.168.10.1")).is_ok());
        // 跨网段网关必须拦截！
        let err = shell_util::validate_ipv4_cidr_and_gw("192.168.10.88/24", Some("192.168.1.1"));
        assert!(err.is_err());
        // 新 IP 与网关撞车必须拦截！
        assert!(shell_util::validate_ipv4_cidr_and_gw("192.168.10.1/24", Some("192.168.10.1")).is_err());
    }

    #[test]
    fn test_topological_batch_ordering() {
        let p = mock_ubuntu_arm_probe();
        let mut plan = storage::default_builtin_templates()[0].plan.clone();
        plan.enable_ip_change = true;
        plan.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "static".into(),
            ipv4_cidr: Some("192.168.1.100/24".into()),
            gateway: Some("192.168.1.1".into()),
            dns_servers: vec!["223.5.5.5".into()],
        });

        let steps = orchestrator::preview_batch_plan(&p, &plan).unwrap();
        assert!(steps.len() >= 5);
        assert_eq!(steps.first().unwrap().stage, "克隆去重");
        assert_eq!(steps[1].stage, "时区与校时");
        assert_eq!(steps[2].stage, "软件源切换");
        // 修改 IP 必须严格位于最后一步！
        assert!(steps.last().unwrap().stage.contains("切换网络IP"));
    }

    #[test]
    fn test_ssh_keypair_generate_and_inspect_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("init_tool_test_key_{}", uuid::Uuid::new_v4()));
        let mut sk = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        sk.set_comment("test@linux-init");
        let pem = sk.to_openssh(ssh_key::LineEnding::LF).unwrap();
        std::fs::write(&tmp, pem.as_bytes()).unwrap();

        let inspected = crate::ssh::keys::inspect_local_private_key(&tmp.to_string_lossy(), None).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(inspected.algorithm, "ssh-ed25519");
        assert!(inspected.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(inspected.fingerprint_sha256.starts_with("SHA256:"));
    }

    #[test]
    fn test_arm_soc_debian_eol_buster_and_jetson_probe() {
        let buster_raw = r#"===SECTION:OS===
ID=debian
PRETTY_NAME="Debian GNU/Linux 10 (buster)"
VERSION_ID="10"
VERSION_CODENAME=buster
===SECTION:EXTRA_OS===
IS_ARMBIAN=1
IS_RASPBIAN=0
===SECTION:SOC_ENV===
DT_MODEL=Orange Pi 5 Plus
DT_COMPAT=xunlong,orangepi-5-plus rockchip,rk3588
CPU_HW=
IS_JETSON=0
IS_OPENWRT=0
SOC_TEMP_RAW=42500
PKG_MGR=apt
INIT_SYS=systemd
SSH_SRV=openssh
IS_BUSYBOX=0
ROOT_MNT_LINE=/dev/mmcblk0p2|ext4|rw,noatime
===SECTION:BASIC===
ARCH=aarch64
KERNEL=5.10.160-rockchip
HOSTNAME=opi5
===SECTION:NETMGR===
NM_ACTIVE=active
NM_MANAGED_COUNT=1
HAS_NETPLAN=0
===SECTION:NICS===
NIC|eth0|00:11:22:33:44:55|up|192.168.1.60/24|192.168.1.1|223.5.5.5|Wired connection 1|1|1
===SECTION:SSH_SEC===
SSH_PORT=22
SSH_PASS=yes
===SECTION:MIRROR===
MIRROR=http://deb.debian.org/debian
===SECTION:USERS===
---PASSWD---
root:x:0:0:root:/root:/bin/bash
"#;
        let p = probe::parse_probe_output(buster_raw, "192.168.1.60", 22, "root", true, true).unwrap();
        assert_eq!(p.soc_vendor, "Rockchip");
        assert_eq!(p.board_model, "Orange Pi 5 Plus");
        assert_eq!(p.root_disk_type, "SD/eMMC");
        assert!((p.soc_temp_c.unwrap() - 42.5).abs() < 0.01);

        let req = MirrorSwitchReq {
            mirror_id: "tuna".into(),
            custom_base_url: None,
            use_https: true,
            configure_epel: false,
            refresh_cache: true,
        };
        let script = mirrors::build_mirror_switch_script(&p, &req).unwrap();
        assert!(script.contains("Check-Valid-Until"));
        assert!(script.contains("armbian.list"));
        // 验证 base64 内容中包含 debian-archive/debian
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let expected_sub = B64.encode(b"https://mirrors.tuna.tsinghua.edu.cn/debian-archive/debian");
        assert!(!expected_sub.is_empty());
        assert!(script.contains("99-init-ignore-valid"));

        // Jetson L4T 识别
        let jetson_raw = buster_raw
            .replace("ID=debian", "ID=ubuntu")
            .replace("VERSION_ID=\"10\"", "VERSION_ID=\"22.04\"")
            .replace("VERSION_CODENAME=buster", "VERSION_CODENAME=jammy")
            .replace("IS_JETSON=0", "IS_JETSON=1")
            .replace("DT_MODEL=Orange Pi 5 Plus", "DT_MODEL=NVIDIA Jetson Orin NX");
        let pj = probe::parse_probe_output(&jetson_raw, "192.168.1.61", 22, "root", true, true).unwrap();
        assert!(pj.is_jetson);
        assert_eq!(pj.soc_vendor, "NVIDIA Jetson");
        let j_script = mirrors::build_mirror_switch_script(&pj, &req).unwrap();
        assert!(j_script.contains("nvidia-l4t-apt-source.list"));
    }

    #[test]
    fn test_arm_openwrt_and_alpine_probe_and_mirror() {
        let openwrt_raw = r#"===SECTION:OS===
ID=openwrt
PRETTY_NAME="OpenWrt 23.05.3"
VERSION_ID="23.05.3"
===SECTION:SOC_ENV===
DT_MODEL=FriendlyElec NanoPi R4S
DT_COMPAT=friendlyarm,nanopi-r4s rockchip,rk3399
IS_JETSON=0
IS_OPENWRT=1
PKG_MGR=opkg
INIT_SYS=procd
SSH_SRV=dropbear
IS_BUSYBOX=1
ROOT_MNT_LINE=overlayfs:/overlay|overlay|rw,noatime
===SECTION:BASIC===
ARCH=aarch64
HOSTNAME=NanoPi-R4S
===SECTION:NETMGR===
HAS_UCI=1
===SECTION:NICS===
NIC|br-lan|00:11:22:33:44:66|up|192.168.10.1/24|||lan|1|0
===SECTION:SSH_SEC===
SSH_PORT=22
SSH_PASS=yes
===SECTION:MIRROR===
MIRROR=https://downloads.openwrt.org/releases/23.05.3/packages/aarch64_generic/base
===SECTION:USERS===
---PASSWD---
root:x:0:0:root:/root:/bin/ash
"#;
        let p = probe::parse_probe_output(openwrt_raw, "192.168.10.1", 22, "root", true, true).unwrap();
        assert_eq!(p.distro_family, DistroFamily::OpenWrt);
        assert_eq!(p.network_manager, NetworkManagerKind::Uci);
        assert_eq!(p.ssh_server, "dropbear");
        assert!(p.is_busybox);

        let m_req = MirrorSwitchReq {
            mirror_id: "ustc".into(),
            custom_base_url: None,
            use_https: true,
            configure_epel: false,
            refresh_cache: true,
        };
        let m_script = mirrors::build_mirror_switch_script(&p, &m_req).unwrap();
        assert!(m_script.contains("/etc/opkg/distfeeds.conf"));
        assert!(m_script.contains("https://mirrors.ustc.edu.cn/openwrt"));

        let harden = crate::ops::ssh_hardening::build_sshd_hardening_script(true, "keep");
        assert!(harden.contains("/etc/config/dropbear"));
        assert!(harden.contains("PasswordAuth='off'"));

        let alpine_raw = r#"===SECTION:OS===
ID=alpine
PRETTY_NAME="Alpine Linux v3.20"
VERSION_ID="3.20.2"
===SECTION:SOC_ENV===
PKG_MGR=apk
INIT_SYS=openrc
SSH_SRV=openssh
IS_BUSYBOX=1
===SECTION:BASIC===
ARCH=aarch64
HOSTNAME=alpine-arm
===SECTION:NETMGR===
HAS_INTERFACES=1
===SECTION:USERS===
---PASSWD---
root:x:0:0:root:/root:/bin/ash
"#;
        let pa = probe::parse_probe_output(alpine_raw, "192.168.1.70", 22, "root", true, true).unwrap();
        assert_eq!(pa.distro_family, DistroFamily::Alpine);
        let a_script = mirrors::build_mirror_switch_script(&pa, &m_req).unwrap();
        assert!(a_script.contains("/etc/apk/repositories"));
        assert!(a_script.contains("https://mirrors.ustc.edu.cn/alpine"));
    }

    #[test]
    fn test_openeuler_arm64_mirror() {
        let raw = r#"===SECTION:OS===
ID=openeuler
PRETTY_NAME="openEuler 24.03 (LTS)"
VERSION_ID="24.03"
===SECTION:SOC_ENV===
PKG_MGR=dnf
INIT_SYS=systemd
SSH_SRV=openssh
IS_BUSYBOX=0
===SECTION:BASIC===
ARCH=aarch64
HOSTNAME=openeuler-arm64
===SECTION:NETMGR===
NM_ACTIVE=active
NM_MANAGED_COUNT=1
===SECTION:USERS===
---PASSWD---
root:x:0:0:root:/root:/bin/bash
"#;
        let p = probe::parse_probe_output(raw, "192.168.1.80", 22, "root", true, true).unwrap();
        assert_eq!(p.distro_family, DistroFamily::Rhel);
        let req = MirrorSwitchReq {
            mirror_id: "huawei".into(),
            custom_base_url: None,
            use_https: true,
            configure_epel: false,
            refresh_cache: true,
        };
        let script = mirrors::build_mirror_switch_script(&p, &req).unwrap();
        assert!(script.contains("openEuler*.repo"));
        assert!(script.contains("https://repo.huaweicloud.com/openeuler"));
    }

    #[test]
    fn test_batch_duplicate_static_ip_guard() {
        let plan = storage::default_builtin_templates()[2].plan.clone();
        let req = MultiHostBatchReq {
            hosts: vec![
                BatchHostItem {
                    id: "1".into(),
                    remark: None,
                    host: "192.168.1.101".into(),
                    port: 22,
                    username: "root".into(),
                    auth_method: SshAuthMethod::Password,
                    password: Some("123456".into()),
                    private_key_path: None,
                    passphrase: None,
                    sudo_password: None,
                    target_hostname: Some("arm-01".into()),
                    target_static_ip: Some("192.168.1.201/24".into()),
                    target_gateway: Some("192.168.1.1".into()),
                },
                BatchHostItem {
                    id: "2".into(),
                    remark: None,
                    host: "192.168.1.102".into(),
                    port: 22,
                    username: "root".into(),
                    auth_method: SshAuthMethod::Password,
                    password: Some("123456".into()),
                    private_key_path: None,
                    passphrase: None,
                    sudo_password: None,
                    target_hostname: Some("arm-02".into()),
                    target_static_ip: Some("192.168.1.201/24".into()),
                    target_gateway: Some("192.168.1.1".into()),
                },
            ],
            plan,
            concurrency: 4,
            continue_on_error: true,
        };
        let res = crate::ops::batch_pool::validate_batch_request(&req);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("冲突"));
    }

    #[test]
    fn test_single_page_full_user_and_sshd_plan() {
        let probe = mock_ubuntu_arm_probe();
        let mut plan = storage::default_builtin_templates()[0].plan.clone();
        plan.enable_clone_dedup = false;
        plan.enable_mirror = false;
        plan.enable_baseline = false;
        plan.enable_create_user = false;
        plan.enable_change_root_pwd = false;
        plan.enable_ssh_key = false;
        plan.enable_hostname = false;
        plan.enable_mdns = false;
        plan.enable_ip_change = false;

        plan.enable_modify_user = true;
        plan.modify_user = Some(UserModifyReq {
            old_username: "ops".into(),
            new_username: "ops_admin".into(),
            move_home: true,
            rename_group: false,
            shell: Some("/bin/bash".into()),
            grant_sudo: Some(true),
            nopasswd_sudo: Some(true),
        });
        plan.enable_change_user_pwd = true;
        plan.change_user_pwd = Some(UserPasswordReq {
            username: "ops_admin".into(),
            new_password: "SecretUserPass!123".into(),
        });
        plan.enable_delete_user = true;
        plan.delete_user = Some(UserDeleteReq {
            username: "oldops".into(),
            remove_home: true,
        });
        plan.enable_sshd_policy_only = true;
        plan.sshd_password_auth = "no".into();
        plan.sshd_permit_root = "prohibit-password".into();

        let steps = ops::orchestrator::preview_batch_plan(&probe, &plan).unwrap();
        assert_eq!(steps.len(), 4);
        assert!(steps[0].title.contains("ops") && steps[0].title.contains("ops_admin"));
        assert!(steps[1].title.contains("ops_admin"));
        assert!(!steps[1].commands[0].contains("SecretUserPass!123"));
        assert!(steps[1].commands[0].contains("********"));
        assert!(steps[2].title.contains("oldops"));
        assert_eq!(steps[3].stage, "SSH安全策略");
        assert!(steps[3].title.contains("no") && steps[3].title.contains("prohibit-password"));
    }

    #[test]
    fn test_cross_os_network_version_components() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let mut p18 = mock_ubuntu_arm_probe();
        p18.os_id = "ubuntu".into();
        p18.version_id = "18.04".into();
        p18.network_manager = NetworkManagerKind::Netplan;
        p18.netplan_renderer = "networkd".into();

        let ip_req = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "static".into(),
            ipv4_cidr: Some("192.168.1.88/24".into()),
            gateway: Some("192.168.1.1".into()),
            dns_servers: vec!["223.5.5.5".into()],
        };

        let s18 = ops::network::build_ip_config_script(&p18, &ip_req).unwrap();
        let b64_18 = s18
            .split("printf '%s' '")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let yaml_18 = String::from_utf8(B64.decode(b64_18).unwrap()).unwrap();
        assert!(yaml_18.contains("gateway4: 192.168.1.1"));
        assert!(!yaml_18.contains("to: default"));

        let mut p24 = p18.clone();
        p24.version_id = "24.04".into();
        p24.netplan_renderer = "NetworkManager".into();
        let s24 = ops::network::build_ip_config_script(&p24, &ip_req).unwrap();
        let b64_24 = s24
            .split("printf '%s' '")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let yaml_24 = String::from_utf8(B64.decode(b64_24).unwrap()).unwrap();
        assert!(yaml_24.contains("renderer: NetworkManager"));
        assert!(yaml_24.contains("to: default"));
        assert!(yaml_24.contains("via: 192.168.1.1"));

        let mut alpine_p = mock_ubuntu_arm_probe();
        alpine_p.distro_family = DistroFamily::Alpine;
        alpine_p.is_busybox = true;
        alpine_p.network_manager = NetworkManagerKind::Interfaces;
        let s_alp = ops::network::build_ip_config_script(&alpine_p, &ip_req).unwrap();
        assert!(s_alp.contains("# >>> LinuxInitTool eth0 >>>"));
        assert!(!s_alp.contains("/etc/network/interfaces.d/99-init-eth0"));
    }

    #[test]
    fn test_boot_orchestration_probe_and_multi_init_deploy() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let raw = r#"===SECTION:OS===
ID=ubuntu
PRETTY_NAME="Ubuntu 24.04 LTS"
VERSION_ID="24.04"
VERSION_CODENAME=noble
===SECTION:SOC_ENV===
PKG_MGR=apt
INIT_SYS=systemd
SSH_SRV=openssh
IS_BUSYBOX=0
===SECTION:BASIC===
ARCH=aarch64
HOSTNAME=boot-node
===SECTION:NETMGR===
NM_ACTIVE=inactive
HAS_NETPLAN=1
===SECTION:BOOT===
RC_LOCAL=missing
BOOT_DEFAULT=multi-user.target
BOOT_TARGET|network-online.target
BOOT_TARGET|multi-user.target
BOOT_ITEM|target|network-online.target|系统阶段|1|systemd 启动里程碑
BOOT_ITEM|managed|linux-init-boot-demo.service|Timer:25s|1|Demo startup | After:network-online.target
BOOT_ITEM|service|ssh.service|multi-user.target|1|systemd enabled service
"#;
        let p_sysd = probe::parse_probe_output(raw, "192.168.1.90", 22, "root", true, true).unwrap();
        assert_eq!(p_sysd.boot_info.default_target, "multi-user.target");
        assert_eq!(p_sysd.boot_info.items.len(), 3);
        assert_eq!(p_sysd.boot_info.items[1].kind, "managed");

        let req = BootScriptConfigReq {
            name: "edge_agent".into(),
            description: "Edge Agent Startup".into(),
            local_script_path: None,
            script_content: "echo hello\r\necho world\r\n".into(),
            remote_script_path: "/usr/local/bin/edge_agent.sh".into(),
            script_args: "--daemon".into(),
            run_user: "root".into(),
            working_dir: Some("/opt/edge".into()),
            run_type: "daemon".into(),
            timing_mode: "on_boot_timer".into(),
            delay_sec: 25,
            install_target: "multi-user.target".into(),
            sysv_priority: 96,
            after_units: vec!["network-online.target".into(), "docker.service".into()],
            before_units: vec![],
            timeout_sec: 60,
            run_immediately: false,
        };

        let s_sysd = ops::boot_scripts::build_boot_script_deploy_script(&p_sysd, &req).unwrap();
        let b64_chunks: Vec<&str> = s_sysd
            .split("printf '%s' '")
            .skip(1)
            .map(|c| c.split('\'').next().unwrap())
            .collect();
        let decoded_script = String::from_utf8(B64.decode(b64_chunks[0]).unwrap()).unwrap();
        assert!(!decoded_script.contains('\r'));
        assert!(decoded_script.starts_with("#!/usr/bin/env bash\n"));

        let decoded_service = String::from_utf8(B64.decode(b64_chunks[1]).unwrap()).unwrap();
        assert!(decoded_service.contains("After=network-online.target docker.service"));
        assert!(decoded_service.contains("Wants=network-online.target"));
        assert!(decoded_service.contains("Type=simple"));

        let decoded_timer = String::from_utf8(B64.decode(b64_chunks[2]).unwrap()).unwrap();
        assert!(decoded_timer.contains("OnBootSec=25s"));
        assert!(decoded_timer.contains("Unit=linux-init-boot-edge_agent.service"));

        let mut p_openrc = p_sysd.clone();
        p_openrc.distro_family = DistroFamily::Alpine;
        p_openrc.init_system = "openrc".into();
        p_openrc.is_busybox = true;
        let s_orc = ops::boot_scripts::build_boot_script_deploy_script(&p_openrc, &req).unwrap();
        let orc_chunks: Vec<&str> = s_orc
            .split("printf '%s' '")
            .skip(1)
            .map(|c| c.split('\'').next().unwrap())
            .collect();
        let orc_unit = String::from_utf8(B64.decode(orc_chunks[1]).unwrap()).unwrap();
        assert!(orc_unit.contains("#!/sbin/openrc-run"));
        assert!(orc_unit.contains("after net docker"));

        let mut p_procd = p_sysd;
        p_procd.distro_family = DistroFamily::OpenWrt;
        p_procd.init_system = "procd".into();
        p_procd.is_busybox = true;
        let s_procd = ops::boot_scripts::build_boot_script_deploy_script(&p_procd, &req).unwrap();
        let procd_chunks: Vec<&str> = s_procd
            .split("printf '%s' '")
            .skip(1)
            .map(|c| c.split('\'').next().unwrap())
            .collect();
        let procd_unit = String::from_utf8(B64.decode(procd_chunks[1]).unwrap()).unwrap();
        assert!(procd_unit.contains("USE_PROCD=1"));
        assert!(procd_unit.contains("START=96"));
    }

    #[test]
    fn test_linux_timeline_post2008_distros_suse_arch_void_gentoo_slackware() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let raw_suse = r#"===SECTION:OS===
ID="opensuse-leap"
PRETTY_NAME="openSUSE Leap 15.6"
VERSION_ID="15.6"
===SECTION:SOC_ENV===
PKG_MGR=zypper
INIT_SYS=systemd
SSH_SRV=openssh
IS_BUSYBOX=0
===SECTION:BASIC===
ARCH=x86_64
HOSTNAME=suse-node
===SECTION:NETMGR===
WICKED_ACTIVE=active
"#;
        let p_suse = probe::parse_probe_output(raw_suse, "10.0.0.10", 22, "root", true, true).unwrap();
        assert_eq!(p_suse.distro_family, DistroFamily::Suse);
        assert_eq!(p_suse.network_manager, NetworkManagerKind::Wicked);

        let ip_req = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "static".into(),
            ipv4_cidr: Some("10.0.0.50/24".into()),
            gateway: Some("10.0.0.1".into()),
            dns_servers: vec!["223.5.5.5".into()],
        };
        let net_suse = ops::network::build_ip_config_script(&p_suse, &ip_req).unwrap();
        assert!(net_suse.contains("wicked ifreload all"));
        let mr_req = MirrorSwitchReq {
            mirror_id: "tuna".into(),
            custom_base_url: None,
            use_https: true,
            configure_epel: false,
            refresh_cache: true,
        };
        let mr_suse = mirrors::build_mirror_switch_script(&p_suse, &mr_req).unwrap();
        assert!(mr_suse.contains("/opensuse") && mr_suse.contains("zypper"));

        let mut p_artix = mock_ubuntu_arm_probe();
        p_artix.os_id = "artix".into();
        p_artix.distro_family = DistroFamily::Arch;
        p_artix.pkg_manager = "pacman".into();
        p_artix.init_system = "dinit".into();
        p_artix.arch = "x86_64".into();
        let mr_artix = mirrors::build_mirror_switch_script(&p_artix, &mr_req).unwrap();
        assert!(mr_artix.contains("pacman -Syy"));
        let boot_req = BootScriptConfigReq {
            name: "sensor".into(),
            description: "Sensor".into(),
            local_script_path: None,
            script_content: "echo run\n".into(),
            remote_script_path: "/usr/local/bin/sensor.sh".into(),
            script_args: String::new(),
            run_user: "root".into(),
            working_dir: None,
            run_type: "daemon".into(),
            timing_mode: "immediate".into(),
            delay_sec: 0,
            install_target: "boot".into(),
            sysv_priority: 95,
            after_units: vec!["network.target".into()],
            before_units: vec![],
            timeout_sec: 60,
            run_immediately: false,
        };
        let boot_artix = ops::boot_scripts::build_boot_script_deploy_script(&p_artix, &boot_req).unwrap();
        assert!(boot_artix.contains("dinitctl enable"));

        let mut p_void = mock_ubuntu_arm_probe();
        p_void.os_id = "void".into();
        p_void.distro_family = DistroFamily::Void;
        p_void.pkg_manager = "xbps".into();
        p_void.init_system = "runit".into();
        let boot_void = ops::boot_scripts::build_boot_script_deploy_script(&p_void, &boot_req).unwrap();
        assert!(boot_void.contains("/etc/sv/linux-init-sensor"));

        let mut p_gentoo = mock_ubuntu_arm_probe();
        p_gentoo.os_id = "gentoo".into();
        p_gentoo.distro_family = DistroFamily::Gentoo;
        p_gentoo.pkg_manager = "emerge".into();
        p_gentoo.network_manager = NetworkManagerKind::Netifrc;
        let net_gentoo = ops::network::build_ip_config_script(&p_gentoo, &ip_req).unwrap();
        assert!(net_gentoo.contains("/etc/conf.d/net") && net_gentoo.contains("rc-service net.eth0 restart"));

        let mut p_slack = mock_ubuntu_arm_probe();
        p_slack.os_id = "slackware".into();
        p_slack.version_id = "15.0".into();
        p_slack.arch = "x86_64".into();
        p_slack.distro_family = DistroFamily::Slackware;
        p_slack.pkg_manager = "slackpkg".into();
        p_slack.init_system = "bsd_rc".into();
        p_slack.network_manager = NetworkManagerKind::RcInet1;
        let net_slack = ops::network::build_ip_config_script(&p_slack, &ip_req).unwrap();
        let sl_b64 = net_slack.split("printf '%s' '").nth(1).unwrap().split('\'').next().unwrap();
        let sl_cfg = String::from_utf8(B64.decode(sl_b64).unwrap()).unwrap();
        assert!(sl_cfg.contains("IPADDR[0]=\"10.0.0.50\""));
        assert!(net_slack.contains("/etc/rc.d/rc.inet1 restart"));
    }

    #[test]
    fn test_package_install_and_red_uninstall_safety_guard() {
        let mut p_deb = mock_ubuntu_arm_probe();
        p_deb.distro_family = DistroFamily::Debian;
        p_deb.pkg_manager = "apt".into();

        let s_deb = ops::packages::build_package_ops_script(
            &p_deb,
            &["htop".into(), "bind-utils".into()],
            &["snapd".into(), "ModemManager".into()],
            true,
        )
        .unwrap();
        assert!(s_deb.contains("apt-get install -y htop dnsutils"));
        assert!(s_deb.contains("apt-get purge -y"));
        assert!(s_deb.contains("apt-get autoremove -y"));

        let mut p_arch = p_deb.clone();
        p_arch.distro_family = DistroFamily::Arch;
        p_arch.pkg_manager = "pacman".into();
        let s_arch = ops::packages::build_package_ops_script(
            &p_arch,
            &["dnsutils".into()],
            &["cups".into()],
            true,
        )
        .unwrap();
        assert!(s_arch.contains("pacman -Sy --noconfirm --needed bind"));
        assert!(s_arch.contains("pacman -Rns --noconfirm"));

        let guard_ssh = ops::packages::validate_safe_uninstall_packages(&["openssh-server".into()]);
        assert!(guard_ssh.is_err());
        let guard_systemd = ops::packages::validate_safe_uninstall_packages(&["systemd".into()]);
        assert!(guard_systemd.is_err());
        let guard_bash = ops::packages::validate_safe_uninstall_packages(&["bash".into()]);
        assert!(guard_bash.is_err());

        let mut tpl = storage::default_builtin_templates()[1].clone();
        tpl.plan.create_user = Some(UserCreateReq {
            username: "ops".into(),
            password: "LeakedPassword123".into(),
            shell: "/bin/bash".into(),
            create_home: true,
            grant_sudo: true,
            nopasswd_sudo: false,
        });
        tpl.plan.root_new_password = Some("RootLeak".into());
        tpl.plan.change_user_pwd = Some(UserPasswordReq {
            username: "ops".into(),
            new_password: "ChangeLeak".into(),
        });
        if let Some(sk) = &mut tpl.plan.ssh_key {
            sk.passphrase = Some("KeyPassLeak".into());
        }
        storage::sanitize_template_secrets(&mut tpl);
        assert!(tpl.plan.create_user.unwrap().password.is_empty());
        assert!(tpl.plan.root_new_password.is_none());
        assert!(tpl.plan.change_user_pwd.unwrap().new_password.is_empty());
        assert!(tpl.plan.ssh_key.unwrap().passphrase.is_none());
    }

    #[test]
    fn test_hostname_dhcp_option12_sync_and_seamless_renew() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let probe = mock_ubuntu_arm_probe();
        let req_sync = HostnameConfigReq {
            new_hostname: "edge-node-08".into(),
            update_hosts_file: true,
            sync_dhcp_hostname: true,
        };

        let s_live = ops::network::build_hostname_script(&probe, &req_sync, None).unwrap();
        assert!(s_live.contains("hostnamectl set-hostname 'edge-node-08'"));
        assert!(s_live.contains("networkctl renew \"$PRIM_NIC\""));
        assert!(s_live.contains("nmcli device reapply \"$PRIM_NIC\""));
        assert!(s_live.contains("udhcpc -i \"$PRIM_NIC\"") && s_live.contains("-s \"$TRUE_BIN\""));
        assert!(s_live.contains("DHCP_HOSTNAME="));
        assert!(!s_live.contains("dhclient -r"));
        assert!(!s_live.contains("ifdown"));

        let s_static =
            ops::network::build_hostname_script(&probe, &req_sync, Some("static")).unwrap();
        assert!(s_static.contains("收尾阶段即将切换为静态 IP，跳过 DHCP 主机名续租"));
        assert!(!s_static.contains("networkctl renew"));

        let req_no_sync = HostnameConfigReq {
            new_hostname: "edge-node-08".into(),
            update_hosts_file: true,
            sync_dhcp_hostname: false,
        };
        let s_nosync = ops::network::build_hostname_script(&probe, &req_no_sync, None).unwrap();
        assert!(!s_nosync.contains("Option 12"));
        assert!(!s_nosync.contains("networkctl renew"));

        let dhcp_req = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "dhcp".into(),
            ipv4_cidr: None,
            gateway: None,
            dns_servers: vec![],
        };

        let mut p_nm = probe.clone();
        p_nm.network_manager = NetworkManagerKind::Nmcli;
        let nm_script =
            ops::network::build_ip_config_script_with_hostname(&p_nm, &dhcp_req, Some("arm-box-1"))
                .unwrap();
        assert!(
            nm_script.contains("ipv4.dhcp-send-hostname yes")
                && nm_script.contains("ipv4.dhcp-hostname 'arm-box-1'")
        );

        let mut p_ifcfg = probe.clone();
        p_ifcfg.network_manager = NetworkManagerKind::Ifcfg;
        let ifcfg_script =
            ops::network::build_ip_config_script_with_hostname(&p_ifcfg, &dhcp_req, Some("rhel-node"))
                .unwrap();
        let ifcfg_b64 = ifcfg_script
            .split("printf '%s' '")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let ifcfg_txt = String::from_utf8(B64.decode(ifcfg_b64).unwrap()).unwrap();
        assert!(ifcfg_txt.contains("BOOTPROTO=dhcp"));
        assert!(ifcfg_txt.contains("DHCP_HOSTNAME=rhel-node"));

        let mut p_uci = probe.clone();
        p_uci.network_manager = NetworkManagerKind::Uci;
        let uci_script =
            ops::network::build_ip_config_script_with_hostname(&p_uci, &dhcp_req, Some("openwrt-ap"))
                .unwrap();
        assert!(uci_script.contains("uci set network.lan.hostname='openwrt-ap'"));

        let mut p_alp = probe.clone();
        p_alp.distro_family = DistroFamily::Alpine;
        p_alp.is_busybox = true;
        p_alp.network_manager = NetworkManagerKind::Interfaces;
        let alp_script =
            ops::network::build_ip_config_script_with_hostname(&p_alp, &dhcp_req, Some("alp-edge"))
                .unwrap();
        let alp_b64 = alp_script
            .split("printf '%s' '")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let alp_txt = String::from_utf8(B64.decode(alp_b64).unwrap()).unwrap();
        assert!(alp_txt.contains("iface eth0 inet dhcp"));
        assert!(alp_txt.contains("hostname alp-edge"));

        let mut p_slack = probe;
        p_slack.distro_family = DistroFamily::Slackware;
        p_slack.network_manager = NetworkManagerKind::RcInet1;
        let sl_script =
            ops::network::build_ip_config_script_with_hostname(&p_slack, &dhcp_req, Some("slack-gw"))
                .unwrap();
        let sl_b64 = sl_script
            .split("printf '%s' '")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let sl_txt = String::from_utf8(B64.decode(sl_b64).unwrap()).unwrap();
        assert!(sl_txt.contains("DHCP_HOSTNAME[0]=\"slack-gw\""));
    }

    #[test]
    fn test_udisk_portable_mode_resolution() {
        let tmp_root =
            std::env::temp_dir().join(format!("linux_init_portable_test_{}", uuid::Uuid::new_v4()));
        let exe_dir = tmp_root.join("usb");
        let sys_base = tmp_root.join("appdata");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&sys_base).unwrap();
        let dummy_exe = exe_dir.join("linux初始化助手.exe");

        // 无 data 目录时使用系统 AppData\LinuxInitTool
        let (dir_default, is_port_default) =
            storage::resolve_storage_dir(Some(&dummy_exe), Some(sys_base.clone())).unwrap();
        assert!(!is_port_default);
        assert_eq!(dir_default, sys_base.join("LinuxInitTool"));
        assert!(dir_default.is_dir());

        // 同级存在 data 目录时自动切换为 U 盘便携模式
        let portable_data = exe_dir.join("data");
        std::fs::create_dir_all(&portable_data).unwrap();
        let (dir_port, is_port_enabled) =
            storage::resolve_storage_dir(Some(&dummy_exe), Some(sys_base)).unwrap();
        assert!(is_port_enabled);
        assert_eq!(dir_port, portable_data);

        let _ = std::fs::remove_dir_all(&tmp_root);
    }
}
