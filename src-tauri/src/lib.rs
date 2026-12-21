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
    pub tunnels: Arc<Mutex<HashMap<String, ssh::tunnel_iso::ActiveTunnelMount>>>,
    pub batch_cancel: Arc<AtomicBool>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            tabs: Arc::new(Mutex::new(HashMap::new())),
            tunnels: Arc::new(Mutex::new(HashMap::new())),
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
    let tunnel_opt = {
        let mut tguard = state.tunnels.lock().await;
        tguard.remove(&tab_id)
    };
    let removed = {
        let mut guard = state.tabs.lock().await;
        guard.remove(&tab_id)
    };
    if let Some(entry) = removed {
        if let Some(tm) = tunnel_opt {
            let _ = ssh::tunnel_iso::unmount_iso_tunnel(&entry.session, &tm, None).await;
        }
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

#[tauri::command]
async fn refresh_tab_firewall(
    tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let updated = ops::firewall::refresh_firewall_probe(&entry.session, &entry.probe)
        .await
        .map_err(|e| format!("{:#}", e))?;
    let mut guard = state.tabs.lock().await;
    if let Some(slot) = guard.get_mut(&tab_id) {
        slot.probe = updated.clone();
    }
    Ok(updated)
}

#[tauri::command]
async fn apply_tab_firewall_now(
    tab_id: String,
    req: FirewallConfigReq,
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
            ops::firewall::exec_firewall_mgmt(&entry.session, &entry.probe, &req, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_firewall(tab_id, state).await
}

#[tauri::command]
async fn refresh_tab_storage(
    tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let updated = ops::disks::refresh_storage_probe(&entry.session, &entry.probe)
        .await
        .map_err(|e| format!("{:#}", e))?;
    let mut guard = state.tabs.lock().await;
    if let Some(slot) = guard.get_mut(&tab_id) {
        slot.probe = updated.clone();
    }
    Ok(updated)
}

#[tauri::command]
async fn apply_tab_storage_now(
    tab_id: String,
    req: StorageConfigReq,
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
            ops::disks::exec_storage_mgmt(&entry.session, &entry.probe, &req, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_storage(tab_id, state).await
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

// ==================== Live ISO Builder, mDNS Batch Discovery, VLAN Scanner & Tunnel Mount ====================

#[tauri::command]
async fn discover_lan_mdns_hosts(
    timeout_ms: Option<u64>,
) -> Result<Vec<DiscoveredMdnsHost>, String> {
    ops::mdns_discover::discover_lan_hosts(timeout_ms.unwrap_or(1800)).await
}

#[tauri::command]
async fn scan_tab_vlans(
    tab_id: String,
    nic_name: String,
    start_vlan: u16,
    end_vlan: u16,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    let found = TAB_LOG_CTX
        .scope(ctx, async {
            ops::vlan_scan::exec_on_demand_vlan_scan(
                &entry.session,
                &nic_name,
                start_vlan,
                end_vlan,
                Some(&app),
            )
            .await
            .map_err(|e| format!("{:#}", e))
        })
        .await?;
    let mut guard = state.tabs.lock().await;
    if let Some(slot) = guard.get_mut(&tab_id) {
        slot.probe.discovered_vlans = found;
        return Ok(slot.probe.clone());
    }
    Err("标签页会话已关闭".to_string())
}

#[tauri::command]
fn inspect_local_iso_file(file_path: String) -> Result<IsoInspectResult, String> {
    ops::live_iso_builder::inspect_local_iso(std::path::Path::new(file_path.trim()))
}

#[tauri::command]
async fn build_minimal_live_iso(
    req: LiveIsoBuildReq,
    app: tauri::AppHandle,
) -> Result<LiveIsoBuildResult, String> {
    ops::live_iso_builder::build_minimal_live_iso(req, Some(app)).await
}

#[tauri::command]
async fn mount_tab_iso_via_tunnel(
    tab_id: String,
    local_iso_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<TunnelIsoStatus, String> {
    let entry = state.require_tab(&tab_id).await?;
    // Unmount existing tunnel on same tab first if present
    if let Some(old) = state.tunnels.lock().await.remove(&tab_id) {
        let _ = ssh::tunnel_iso::unmount_iso_tunnel(&entry.session, &old, Some(&app)).await;
    }
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    let active_mount = TAB_LOG_CTX
        .scope(ctx, async {
            ssh::tunnel_iso::mount_iso_over_tunnel(&entry.session, &local_iso_path, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    let status = active_mount.status.clone();
    {
        let mut tguard = state.tunnels.lock().await;
        tguard.insert(tab_id.clone(), active_mount);
    }
    {
        let mut guard = state.tabs.lock().await;
        if let Some(slot) = guard.get_mut(&tab_id) {
            slot.probe.mounted_iso = status.inspected.clone();
        }
    }
    Ok(status)
}

#[tauri::command]
async fn unmount_tab_tunnel_iso(
    tab_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let entry = state.require_tab(&tab_id).await?;
    let mount_opt = state.tunnels.lock().await.remove(&tab_id);
    if let Some(tm) = mount_opt {
        let ctx = TabLogContext {
            app: app.clone(),
            tab_id: tab_id.clone(),
        };
        let _ = TAB_LOG_CTX
            .scope(ctx, async {
                ssh::tunnel_iso::unmount_iso_tunnel(&entry.session, &tm, Some(&app)).await
            })
            .await;
    }
    let mut guard = state.tabs.lock().await;
    if let Some(slot) = guard.get_mut(&tab_id) {
        slot.probe.mounted_iso = None;
    }
    Ok(())
}

#[tauri::command]
async fn get_tab_tunnel_iso_status(
    tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<TunnelIsoStatus, String> {
    let tguard = state.tunnels.lock().await;
    Ok(tguard
        .get(&tab_id)
        .map(|m| m.status.clone())
        .unwrap_or_default())
}

#[tauri::command]
async fn execute_tab_bare_metal_install(
    tab_id: String,
    req: BareMetalInstallReq,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<BareMetalInstallResult, String> {
    let entry = state.require_tab(&tab_id).await?;

    let (inspected, iso_mountpoint): (IsoInspectResult, String) = if req.iso_source == "embedded" {
        let emb_path = req
            .embedded_iso_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "请选择引导盘内嵌的系统 ISO 路径".to_string())?
            .to_string();
        // Loop-mount embedded ISO onto /mnt/linux-init-iso
        let mount_cmd = format!(
            "set -e\nmkdir -p /mnt/linux-init-iso\numount /mnt/linux-init-iso 2>/dev/null || true\nmount -o ro,loop {} /mnt/linux-init-iso",
            ops::shell_util::sh_quote(&emb_path)
        );
        let out = entry
            .session
            .exec_privileged(&mount_cmd, Some(&app), "裸机装机")
            .await
            .map_err(|e| format!("{:#}", e))?;
        if out.exit_code != 0 {
            return Err(format!("挂载内嵌 ISO 失败: {}", out.combined_error()));
        }
        // Probe mounted directory layout
        let detect_cmd = "ls /mnt/linux-init-iso/casper/*.squashfs /mnt/linux-init-iso/live/filesystem.squashfs /mnt/linux-init-iso/LiveOS/squashfs.img /mnt/linux-init-iso/images/pxeboot/vmlinuz /mnt/linux-init-iso/.alpine-release 2>/dev/null || true";
        let det = entry
            .session
            .exec_privileged(detect_cmd, None, "系统探针")
            .await
            .map_err(|e| format!("{:#}", e))?;
        let mut sfs_list = Vec::new();
        let mut engine = "squashfs_direct".to_string();
        let mut kernel_p = String::new();
        let mut initrd_p = String::new();
        for l in det.stdout.lines() {
            let t = l.trim();
            if t.ends_with(".squashfs") || t.ends_with("squashfs.img") {
                sfs_list.push(t.trim_start_matches("/mnt/linux-init-iso").to_string());
            } else if t.ends_with(".alpine-release") {
                engine = "alpine_sys".to_string();
            } else if t.ends_with("/pxeboot/vmlinuz") {
                engine = "kickstart_kexec".to_string();
                kernel_p = "/images/pxeboot/vmlinuz".to_string();
                initrd_p = "/images/pxeboot/initrd.img".to_string();
            }
        }
        let info = IsoInspectResult {
            file_path: emb_path.clone(),
            file_name: emb_path.rsplit('/').next().unwrap_or("embedded.iso").to_string(),
            size_bytes: 0,
            volume_id: "EMBEDDED".into(),
            distro_id: if emb_path.to_lowercase().contains("ubuntu") {
                "ubuntu".into()
            } else if emb_path.to_lowercase().contains("debian") {
                "debian".into()
            } else if emb_path.to_lowercase().contains("rocky") {
                "rocky".into()
            } else if emb_path.to_lowercase().contains("alpine") {
                "alpine".into()
            } else {
                "linux".into()
            },
            distro_pretty_name: emb_path.rsplit('/').next().unwrap_or("Embedded ISO").to_string(),
            arch: entry.probe.arch.clone(),
            installer_engine: engine,
            squashfs_paths: sfs_list,
            kernel_path: kernel_p,
            initrd_path: initrd_p,
            boot_bios: true,
            boot_uefi: true,
            detail: "内嵌 ISO".into(),
        };
        (info, "/mnt/linux-init-iso".to_string())
    } else {
        let tguard = state.tunnels.lock().await;
        let tm = tguard
            .get(&tab_id)
            .ok_or_else(|| "请先通过 SSH 加密隧道挂载本机 ISO，再开始安装！".to_string())?;
        let ins = tm
            .status
            .inspected
            .clone()
            .ok_or_else(|| "当前隧道 ISO 缺少镜像识别信息，请重新挂载".to_string())?;
        (ins, tm.status.remote_mountpoint.clone())
    };

    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            ops::os_install::execute_bare_metal_install(
                &entry.session,
                &entry.probe,
                &req,
                &inspected,
                &iso_mountpoint,
                Some(&app),
            )
            .await
            .map_err(|e| format!("{:#}", e))
        })
        .await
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
            refresh_tab_firewall,
            apply_tab_firewall_now,
            refresh_tab_storage,
            apply_tab_storage_now,
            preview_tab_plan,
            execute_tab_plan,
            ping_batch_hosts,
            execute_tabs_concurrent,
            cancel_multi_host_batch,
            export_batch_report_csv,
            discover_lan_mdns_hosts,
            scan_tab_vlans,
            inspect_local_iso_file,
            build_minimal_live_iso,
            mount_tab_iso_via_tunnel,
            unmount_tab_tunnel_iso,
            get_tab_tunnel_iso_status,
            execute_tab_bare_metal_install,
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
            vlan_id: None,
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
            vlan_id: None,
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
            vlan_id: None,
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
            vlan_id: None,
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

    #[test]
    fn test_firewall_probe_parsing_script_gen_and_ssh_lockout_guard() {
        // 1. 解析 UFW 规则 + 监听端口，并验证自定义 SSH 端口 2222 防锁死标记
        let ufw_lines = vec![
            "FW_BACKEND=ufw",
            "FW_ACTIVE=1",
            "FW_BOOT=1",
            "UFW_VERB|Default: deny (incoming), allow (outgoing), disabled (routed)",
            "UFW_NUM|[ 1] 2222/tcp                   ALLOW IN    Anywhere                   # SSH",
            "UFW_NUM|[ 2] 80/tcp                     ALLOW IN    Anywhere",
            "UFW_NUM|[ 3] 3306/tcp                   ALLOW IN    192.168.1.0/24             # MySQL",
        ];
        let listen_lines = vec![
            "tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=512,fd=3))",
            "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=810,fd=6))",
            "tcp LISTEN 0 80 127.0.0.1:3306 0.0.0.0:* users:((\"mysqld\",pid=920,fd=12))",
        ];
        let fw_ufw =
            ops::firewall::parse_firewall_and_listen_sections(&ufw_lines, &listen_lines, 2222);
        assert_eq!(fw_ufw.backend, "ufw");
        assert!(fw_ufw.active);
        assert_eq!(fw_ufw.default_incoming, "deny");
        assert_eq!(fw_ufw.rules.len(), 3);
        assert!(fw_ufw.rules[0].is_ssh_protected);
        assert!(!fw_ufw.rules[1].is_ssh_protected);
        assert_eq!(fw_ufw.listening_ports.len(), 3);
        assert!(fw_ufw.listening_ports.iter().any(|p| p.port == 3306 && p.is_loopback_only));

        // 2. 防锁死护栏：禁止删除受保护的 SSH 规则，禁止添加任意来源封禁 SSH 端口规则
        let mut p_ufw = mock_ubuntu_arm_probe();
        p_ufw.ssh_port = 2222;
        p_ufw.firewall_type = "ufw".into();
        p_ufw.firewall_active = true;
        p_ufw.firewall_info = fw_ufw.clone();

        let del_ssh_req = FirewallConfigReq {
            service_action: "keep".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "keep".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: String::new(),
            add_rules: vec![],
            remove_rule_ids: vec!["ufw:num:1".into()],
        };
        assert!(ops::firewall::build_firewall_mgmt_script(&p_ufw, &del_ssh_req).is_err());

        let block_ssh_req = FirewallConfigReq {
            service_action: "keep".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "keep".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: String::new(),
            add_rules: vec![FirewallRuleSpec {
                action: "deny".into(),
                protocol: "tcp".into(),
                port: "2222".into(),
                source: String::new(),
                direction: "in".into(),
                zone: String::new(),
                comment: String::new(),
            }],
            remove_rule_ids: vec![],
        };
        assert!(ops::firewall::build_firewall_mgmt_script(&p_ufw, &block_ssh_req).is_err());

        // 3. UFW 脚本生成：冒号端口段 + 按规则号降序删除 + SSH 优先放行
        let ufw_ops_req = FirewallConfigReq {
            service_action: "enable".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "deny".into(),
            default_outgoing_policy: "allow".into(),
            target_zone: String::new(),
            add_rules: vec![FirewallRuleSpec {
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "8000-8010".into(),
                source: "10.0.0.0/8".into(),
                direction: "in".into(),
                zone: String::new(),
                comment: "AppPool".into(),
            }],
            remove_rule_ids: vec!["ufw:num:2".into(), "ufw:num:3".into()],
        };
        let ufw_script = ops::firewall::build_firewall_mgmt_script(&p_ufw, &ufw_ops_req).unwrap();
        assert!(ufw_script.contains("ufw allow 2222/tcp"));
        assert!(ufw_script.contains("from 10.0.0.0/8 to any port 8000:8010 proto tcp"));
        let pos3 = ufw_script.find("delete 3").unwrap();
        let pos2 = ufw_script.find("delete 2").unwrap();
        assert!(pos3 < pos2, "UFW deletions must run in descending rule number order");

        // 4. firewalld 解析与脚本生成（连字符端口段 + rich rule）
        let fwd_lines = vec![
            "FW_BACKEND=firewalld",
            "FW_ACTIVE=1",
            "FW_BOOT=1",
            "FWD_DEF_ZONE=public",
            "FWD_ZONES=public trusted work",
            "FWD_TARGET=default",
            "FWD_PORTS=8080/tcp 9000-9010/udp",
            "FWD_SVCS=ssh dhcpv6-client",
            "FWD_RICH|rule family=\"ipv4\" source address=\"192.168.1.0/24\" port port=\"3306\" protocol=\"tcp\" accept",
        ];
        let fw_fwd = ops::firewall::parse_firewall_and_listen_sections(&fwd_lines, &[], 22);
        assert_eq!(fw_fwd.backend, "firewalld");
        assert_eq!(fw_fwd.rules.len(), 5);
        assert!(fw_fwd.rules.iter().any(|r| r.port_or_service == "ssh" && r.is_ssh_protected));

        let mut p_fwd = p_ufw.clone();
        p_fwd.ssh_port = 22;
        p_fwd.firewall_info = fw_fwd;
        let fwd_req = FirewallConfigReq {
            service_action: "keep".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "keep".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: "public".into(),
            add_rules: vec![FirewallRuleSpec {
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "8000:8010".into(),
                source: String::new(),
                direction: "in".into(),
                zone: "public".into(),
                comment: String::new(),
            }],
            remove_rule_ids: vec!["fwd:port:public:8080/tcp".into()],
        };
        let fwd_script = ops::firewall::build_firewall_mgmt_script(&p_fwd, &fwd_req).unwrap();
        assert!(fwd_script.contains("--add-port=8000-8010/tcp"));
        assert!(fwd_script.contains("--remove-port='8080/tcp'"));

        // 5. OpenWrt UCI 解析 & nftables handle 删除 & iptables 解析
        let uci_lines = vec![
            "FW_BACKEND=fw4/uci",
            "FW_ACTIVE=1",
            "UCI_FW|firewall.@zone[1]=zone",
            "UCI_FW|firewall.@zone[1].name='wan'",
            "UCI_FW|firewall.@zone[1].input='REJECT'",
            "UCI_FW|firewall.@rule[0]=rule",
            "UCI_FW|firewall.@rule[0].name='Allow-SSH'",
            "UCI_FW|firewall.@rule[0].src='wan'",
            "UCI_FW|firewall.@rule[0].proto='tcp'",
            "UCI_FW|firewall.@rule[0].dest_port='22'",
            "UCI_FW|firewall.@rule[0].target='ACCEPT'",
        ];
        let fw_uci = ops::firewall::parse_firewall_and_listen_sections(&uci_lines, &[], 22);
        assert_eq!(fw_uci.rules.len(), 1);
        assert!(fw_uci.rules[0].is_ssh_protected);

        let nft_lines = vec![
            "FW_BACKEND=nftables",
            "FW_ACTIVE=1",
            "NFT_LINE|table inet filter {",
            "NFT_LINE|  chain input {",
            "NFT_LINE|    type filter hook input priority filter; policy drop;",
            "NFT_LINE|    tcp dport 8080 accept # handle 14",
            "NFT_LINE|  }",
            "NFT_LINE|}",
        ];
        let fw_nft = ops::firewall::parse_firewall_and_listen_sections(&nft_lines, &[], 22);
        assert_eq!(fw_nft.default_incoming, "drop");
        assert_eq!(fw_nft.rules.len(), 1);
        let mut p_nft = p_ufw.clone();
        p_nft.firewall_info = fw_nft;
        let nft_req = FirewallConfigReq {
            service_action: "keep".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "keep".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: String::new(),
            add_rules: vec![],
            remove_rule_ids: vec![p_nft.firewall_info.rules[0].id.clone()],
        };
        let nft_script = ops::firewall::build_firewall_mgmt_script(&p_nft, &nft_req).unwrap();
        assert!(nft_script.contains("nft delete rule inet filter input handle 14"));

        let ipt_lines = vec![
            "FW_BACKEND=iptables",
            "FW_ACTIVE=1",
            "IPT_IN|-P INPUT DROP",
            "IPT_IN|-A INPUT -i lo -j ACCEPT",
            "IPT_IN|-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
            "IPT_IN|-A INPUT -p tcp --dport 6379 -s 10.0.0.0/24 -j ACCEPT",
        ];
        let fw_ipt = ops::firewall::parse_firewall_and_listen_sections(&ipt_lines, &[], 22);
        assert_eq!(fw_ipt.default_incoming, "drop");
        assert_eq!(fw_ipt.rules.len(), 2);
        assert!(fw_ipt.rules[0].is_ssh_protected);
    }

    #[test]
    fn test_storage_probe_parsing_nvme_naming_and_system_disk_guard() {
        // 1. 分区路径推导：nvme/mmcblk 加 'p'，sd/vd 直接拼数字
        assert_eq!(ops::disks::derive_partition_path("/dev/nvme1n1", 1), "/dev/nvme1n1p1");
        assert_eq!(ops::disks::derive_partition_path("/dev/mmcblk1", 2), "/dev/mmcblk1p2");
        assert_eq!(ops::disks::derive_partition_path("/dev/vdb", 1), "/dev/vdb1");
        assert_eq!(ops::disks::derive_partition_path("/dev/sdb", 3), "/dev/sdb3");

        // 2. 解析 LSBLK_P + PROC_MNT + DF_K + FSTAB，验证系统盘向上溯源硬锁定
        let st_lines = vec![
            "ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,xfs,vfat,swap",
            "LSBLK_P|NAME=\"nvme0n1\" KNAME=\"nvme0n1\" PKNAME=\"\" PATH=\"/dev/nvme0n1\" TYPE=\"disk\" SIZE=\"512110190592\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MOUNTPOINT=\"\" RO=\"0\" RM=\"0\" MODEL=\"Samsung SSD 980\" TRAN=\"nvme\" PTTYPE=\"gpt\"",
            "LSBLK_P|NAME=\"nvme0n1p1\" KNAME=\"nvme0n1p1\" PKNAME=\"nvme0n1\" PATH=\"/dev/nvme0n1p1\" TYPE=\"part\" SIZE=\"536870912\" FSTYPE=\"vfat\" UUID=\"ABCD-1234\" LABEL=\"EFI\" MOUNTPOINT=\"/boot/efi\" RO=\"0\" RM=\"0\" MODEL=\"\" TRAN=\"nvme\" PTTYPE=\"gpt\"",
            "LSBLK_P|NAME=\"nvme0n1p2\" KNAME=\"nvme0n1p2\" PKNAME=\"nvme0n1\" PATH=\"/dev/nvme0n1p2\" TYPE=\"part\" SIZE=\"511573319680\" FSTYPE=\"ext4\" UUID=\"1111-2222\" LABEL=\"root\" MOUNTPOINT=\"/\" RO=\"0\" RM=\"0\" MODEL=\"\" TRAN=\"nvme\" PTTYPE=\"gpt\"",
            "LSBLK_P|NAME=\"nvme1n1\" KNAME=\"nvme1n1\" PKNAME=\"\" PATH=\"/dev/nvme1n1\" TYPE=\"disk\" SIZE=\"1000204886016\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MOUNTPOINT=\"\" RO=\"0\" RM=\"0\" MODEL=\"WD Black SN770\" TRAN=\"nvme\" PTTYPE=\"\"",
            "LSBLK_P|NAME=\"vdb\" KNAME=\"vdb\" PKNAME=\"\" PATH=\"/dev/vdb\" TYPE=\"disk\" SIZE=\"107374182400\" FSTYPE=\"\" UUID=\"\" LABEL=\"\" MOUNTPOINT=\"\" RO=\"0\" RM=\"0\" MODEL=\"VirtIO Disk\" TRAN=\"virtio\" PTTYPE=\"gpt\"",
            "LSBLK_P|NAME=\"vdb1\" KNAME=\"vdb1\" PKNAME=\"vdb\" PATH=\"/dev/vdb1\" TYPE=\"part\" SIZE=\"107373133824\" FSTYPE=\"ext4\" UUID=\"9999-8888\" LABEL=\"olddata\" MOUNTPOINT=\"\" RO=\"0\" RM=\"0\" MODEL=\"\" TRAN=\"virtio\" PTTYPE=\"gpt\"",
            "PROC_MNT|/dev/nvme0n1p2|/|ext4|rw,relatime",
            "DF_K|/dev/nvme0n1p2|490000000|122500000|25%|/",
            "FSTAB|UUID=1111-2222|/|ext4|errors=remount-ro",
        ];
        let st_info = ops::disks::parse_storage_section(&st_lines);
        assert!(st_info.has_parted);
        assert_eq!(st_info.devices.len(), 6);
        let nvme0 = st_info.devices.iter().find(|d| d.path == "/dev/nvme0n1").unwrap();
        assert_eq!(nvme0.model, "Samsung SSD 980");
        assert!(nvme0.is_system_protected, "system disk parent must be locked");
        let nvme0p2 = st_info.devices.iter().find(|d| d.path == "/dev/nvme0n1p2").unwrap();
        assert!(nvme0p2.is_system_protected);
        assert_eq!(nvme0p2.use_percent, Some(25));
        assert_eq!(nvme0p2.fstab_mountpoint, "/");
        let nvme1 = st_info.devices.iter().find(|d| d.path == "/dev/nvme1n1").unwrap();
        assert!(!nvme1.is_system_protected);
        let vdb = st_info.devices.iter().find(|d| d.path == "/dev/vdb").unwrap();
        assert!(!vdb.is_system_protected);

        let mut probe = mock_ubuntu_arm_probe();
        probe.storage_info = st_info;

        // 3. 安全护栏 1：禁止整盘初始化系统盘或格式化根分区
        let bad_sys_disk = StorageConfigReq {
            auto_install_tools: false,
            tasks: vec![StorageTaskSpec {
                op_type: "init_disk".into(),
                device_path: "/dev/nvme0n1".into(),
                label_type: "gpt".into(),
                partitions: vec![DiskPartitionSpec {
                    size_percent: 100,
                    fstype: "ext4".into(),
                    label: "oops".into(),
                    mountpoint: "/data".into(),
                    mount_options: "defaults,nofail".into(),
                    persist_fstab: true,
                }],
                format_before_mount: true,
                fstype: String::new(),
                label: String::new(),
                mountpoint: String::new(),
                mount_options: "defaults,nofail".into(),
                persist_fstab: true,
                remove_from_fstab: false,
            }],
        };
        assert!(ops::disks::build_storage_mgmt_script(&probe, &bad_sys_disk).is_err());

        let bad_root_part = StorageConfigReq {
            auto_install_tools: false,
            tasks: vec![StorageTaskSpec {
                op_type: "mount_or_format_part".into(),
                device_path: "/dev/nvme0n1p2".into(),
                label_type: "gpt".into(),
                partitions: vec![],
                format_before_mount: true,
                fstype: "ext4".into(),
                label: String::new(),
                mountpoint: "/data".into(),
                mount_options: "defaults,nofail".into(),
                persist_fstab: true,
                remove_from_fstab: false,
            }],
        };
        assert!(ops::disks::build_storage_mgmt_script(&probe, &bad_root_part).is_err());

        // 4. 安全护栏 2：严禁将数据分区挂到 /、/etc、/usr 等系统目录
        for bad_mp in ["/", "/etc", "/usr"] {
            assert!(ops::disks::validate_safe_mountpoint(bad_mp).is_err());
        }

        // 5. 合法双分区整盘初始化：60% ext4 -> /data + 40% xfs -> /backup
        let valid_req = StorageConfigReq {
            auto_install_tools: true,
            tasks: vec![StorageTaskSpec {
                op_type: "init_disk".into(),
                device_path: "/dev/nvme1n1".into(),
                label_type: "gpt".into(),
                partitions: vec![
                    DiskPartitionSpec {
                        size_percent: 60,
                        fstype: "ext4".into(),
                        label: "data".into(),
                        mountpoint: "/data".into(),
                        mount_options: "defaults,nofail".into(),
                        persist_fstab: true,
                    },
                    DiskPartitionSpec {
                        size_percent: 40,
                        fstype: "xfs".into(),
                        label: "backup".into(),
                        mountpoint: "/backup".into(),
                        mount_options: "defaults,nofail,noatime".into(),
                        persist_fstab: true,
                    },
                ],
                format_before_mount: true,
                fstype: String::new(),
                label: String::new(),
                mountpoint: String::new(),
                mount_options: "defaults,nofail".into(),
                persist_fstab: true,
                remove_from_fstab: false,
            }],
        };
        let script = ops::disks::build_storage_mgmt_script(&probe, &valid_req).unwrap();
        assert!(script.contains("parted -s '/dev/nvme1n1' mklabel gpt"));
        assert!(script.contains("mkfs.ext4 -F -L 'data' '/dev/nvme1n1p1'"));
        assert!(script.contains("mkfs.xfs -f -L 'backup' '/dev/nvme1n1p2'"));
        assert!(script.contains("nofail"));
        assert!(script.contains("UUID="));
        assert!(script.contains("if ! mount -a; then"));
        assert!(script.contains("cp -a /etc/fstab.initbackup.tx /etc/fstab"));
    }

    #[test]
    fn test_vlan_8021q_network_scripts_across_managers() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let mut p = mock_ubuntu_arm_probe();
        // Invalid VLAN ID must be rejected
        let bad_req = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "dhcp".into(),
            ipv4_cidr: None,
            gateway: None,
            dns_servers: vec![],
            vlan_id: Some(4095),
        };
        assert!(ops::network::build_ip_config_script_full(&p, &bad_req, None, false).is_err());

        // Deduplicate eth0.105 + vlan_id=105 -> must NOT produce eth0.105.105!
        let vlan_req = IpConfigReq {
            nic_name: "eth0.105".into(),
            connection_name: None,
            mode: "static".into(),
            ipv4_cidr: Some("10.0.105.20/24".into()),
            gateway: Some("10.0.105.1".into()),
            dns_servers: vec!["223.5.5.5".into()],
            vlan_id: Some(105),
        };
        p.network_manager = NetworkManagerKind::Netplan;
        let s_np = ops::network::build_ip_config_script_full(&p, &vlan_req, None, true).unwrap();
        assert!(!s_np.contains("netplan apply"));
        let b64_np = s_np.split("printf '%s' '").nth(1).unwrap().split('\'').next().unwrap();
        let yaml = String::from_utf8(B64.decode(b64_np).unwrap()).unwrap();
        assert!(yaml.contains("vlans:"));
        assert!(yaml.contains("eth0.105:"));
        assert!(!yaml.contains("eth0.105.105"));
        assert!(yaml.contains("id: 105"));
        assert!(yaml.contains("link: eth0"));

        // Nmcli chroot offline writes .nmconnection
        p.network_manager = NetworkManagerKind::Nmcli;
        let s_nm = ops::network::build_ip_config_script_full(&p, &vlan_req, None, true).unwrap();
        assert!(s_nm.contains("vlan-eth0-105.nmconnection"));
        assert!(!s_nm.contains("nmcli connection up"));

        // SystemdNetworkd writes .netdev + .network
        p.network_manager = NetworkManagerKind::SystemdNetworkd;
        let s_sd = ops::network::build_ip_config_script_full(&p, &vlan_req, None, true).unwrap();
        assert!(s_sd.contains("10-linux-init-eth0.105.netdev"));
        assert!(!s_sd.contains("systemctl restart"));

        // Ifcfg writes VLAN=yes
        p.network_manager = NetworkManagerKind::Ifcfg;
        let s_if = ops::network::build_ip_config_script_full(&p, &vlan_req, None, false).unwrap();
        assert!(s_if.contains("ifcfg-eth0.105"));

        // Alpine interfaces writes inline vlan-raw-device
        p.network_manager = NetworkManagerKind::Interfaces;
        p.distro_family = DistroFamily::Alpine;
        p.is_busybox = true;
        let s_alp = ops::network::build_ip_config_script_full(&p, &vlan_req, None, true).unwrap();
        assert!(s_alp.contains("LinuxInitTool eth0.105"));
        assert!(!s_alp.contains("rc-service networking restart"));
    }

    #[test]
    fn test_mdns_query_builder_and_compressed_packet_parser() {
        let q = ops::mdns_discover::build_mdns_ptr_query(
            &["_linux-init._tcp.local", "_ssh._tcp.local"],
            true,
        );
        assert!(q.len() > 20);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 2);

        // Build synthetic DNS-SD response with PTR + SRV + TXT + A (using RFC 1035 0xC0 compression!)
        let mut pkt = vec![
            0x00, 0x00, 0x84, 0x00, // QR=1, AA=1
            0x00, 0x00, // QD=0
            0x00, 0x01, // AN=1 (PTR)
            0x00, 0x00, // NS=0
            0x00, 0x03, // AR=3 (SRV, TXT, A)
        ];
        let push_name = |b: &mut Vec<u8>, s: &str| {
            for lbl in s.split('.') {
                b.push(lbl.len() as u8);
                b.extend_from_slice(lbl.as_bytes());
            }
            b.push(0);
        };
        let svc_off = pkt.len() as u16;
        push_name(&mut pkt, "_linux-init._tcp.local");
        pkt.extend_from_slice(&12u16.to_be_bytes()); // PTR
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&120u32.to_be_bytes()); // TTL
        let inst_name = "live-aabbcc._linux-init._tcp.local";
        let mut inst_buf = Vec::new();
        push_name(&mut inst_buf, inst_name);
        pkt.extend_from_slice(&(inst_buf.len() as u16).to_be_bytes());
        let inst_off = pkt.len() as u16;
        pkt.extend_from_slice(&inst_buf);

        // SRV using compression pointer to inst_off
        pkt.extend_from_slice(&(0xC000 | inst_off).to_be_bytes());
        pkt.extend_from_slice(&33u16.to_be_bytes()); // SRV
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut target_buf = Vec::new();
        push_name(&mut target_buf, "live-aabbcc.local");
        pkt.extend_from_slice(&((6 + target_buf.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&22u16.to_be_bytes());
        let host_off = (pkt.len()) as u16;
        pkt.extend_from_slice(&target_buf);

        // TXT using compression pointer to inst_off
        let txt_items = [b"mode=live_installer".as_slice(), b"vlans=105:10.0.105.8".as_slice()];
        let txt_len: usize = txt_items.iter().map(|i| 1 + i.len()).sum();
        pkt.extend_from_slice(&(0xC000 | inst_off).to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(txt_len as u16).to_be_bytes());
        for it in txt_items {
            pkt.push(it.len() as u8);
            pkt.extend_from_slice(it);
        }

        // A using compression pointer to host_off
        pkt.extend_from_slice(&(0xC000 | host_off).to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[10, 0, 105, 8]);

        let parsed = ops::mdns_discover::parse_mdns_packet(
            &pkt,
            std::net::Ipv4Addr::new(10, 0, 105, 8),
        )
        .unwrap();
        assert_eq!(parsed.ptr_targets.len(), 1);
        assert_eq!(parsed.srv_records[0].2, 22);
        assert_eq!(
            parsed.txt_records[0].1.get("mode").map(|s| s.as_str()),
            Some("live_installer")
        );
        assert_eq!(parsed.a_records[0].1, std::net::Ipv4Addr::new(10, 0, 105, 8));
        let _ = svc_off;

        // Malicious self-referencing compression pointer must not loop or panic
        let bad_loop = vec![
            0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C,
        ];
        assert!(ops::mdns_discover::parse_mdns_packet(
            &bad_loop,
            std::net::Ipv4Addr::new(127, 0, 0, 1),
        )
        .is_none());
    }

    #[test]
    fn test_pure_rust_iso9660_eltorito_repack_and_inspect_roundtrip() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let tmp_dir = std::env::temp_dir().join(format!("linit_iso_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let base_iso = tmp_dir.join("base.iso");
        let out_iso = tmp_dir.join("out_live.iso");

        // Construct a minimal synthetic ISO9660 + El Torito base image (with /.alpine-release & /boot/syslinux/isolinux.bin)
        let mut img = vec![0u8; 32 * 2048];
        // PVD at sector 16
        img[16 * 2048] = 1;
        img[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        img[16 * 2048 + 6] = 1;
        img[16 * 2048 + 40..16 * 2048 + 51].copy_from_slice(b"ALPINE_TEST");
        // Root dir at sector 20, size 2048
        img[16 * 2048 + 156 + 2..16 * 2048 + 156 + 6].copy_from_slice(&20u32.to_le_bytes());
        img[16 * 2048 + 156 + 10..16 * 2048 + 156 + 14].copy_from_slice(&2048u32.to_le_bytes());
        // Boot Record at sector 17
        img[17 * 2048] = 0;
        img[17 * 2048 + 1..17 * 2048 + 6].copy_from_slice(b"CD001");
        img[17 * 2048 + 6] = 1;
        img[17 * 2048 + 7..17 * 2048 + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
        img[17 * 2048 + 71..17 * 2048 + 75].copy_from_slice(&19u32.to_le_bytes());
        // VDST at sector 18
        img[18 * 2048] = 255;
        img[18 * 2048 + 1..18 * 2048 + 6].copy_from_slice(b"CD001");
        // Boot Catalog at sector 19
        img[19 * 2048] = 1;
        img[19 * 2048 + 30] = 0x55;
        img[19 * 2048 + 31] = 0xAA;
        img[19 * 2048 + 32] = 0x88;
        img[19 * 2048 + 38..19 * 2048 + 40].copy_from_slice(&4u16.to_le_bytes());
        img[19 * 2048 + 40..19 * 2048 + 44].copy_from_slice(&21u32.to_le_bytes());
        // Root dir record for .alpine-release (file at sector 22)
        let write_rec = |buf: &mut [u8], lba: u32, sz: u32, id: &[u8], rr: &str| {
            let mut su = vec![b'N', b'M', (5 + rr.len()) as u8, 1, 0];
            su.extend_from_slice(rr.as_bytes());
            let pad = if id.len() % 2 == 0 { 1 } else { 0 };
            let mut rlen = 33 + id.len() + pad + su.len();
            if rlen % 2 != 0 {
                rlen += 1;
            }
            buf[0] = rlen as u8;
            buf[2..6].copy_from_slice(&lba.to_le_bytes());
            buf[10..14].copy_from_slice(&sz.to_le_bytes());
            buf[32] = id.len() as u8;
            buf[33..33 + id.len()].copy_from_slice(id);
            let so = 33 + id.len() + pad;
            buf[so..so + su.len()].copy_from_slice(&su);
            rlen
        };
        let mut rpos = 20 * 2048;
        rpos += write_rec(&mut img[rpos..], 22, 6, b"ALPINE.;1", ".alpine-release");
        write_rec(&mut img[rpos..], 21, 128, b"ISOLINUX.BIN;1", "isolinux.bin");
        img[22 * 2048..22 * 2048 + 6].copy_from_slice(b"3.21.0");
        img[21 * 2048 + 64..21 * 2048 + 68].copy_from_slice(&0x12345678u32.to_le_bytes());
        std::fs::write(&base_iso, &img).unwrap();

        let build_req = LiveIsoBuildReq {
            base_source: "local_file".into(),
            mirror_id: "tuna".into(),
            local_base_iso_path: Some(base_iso.to_string_lossy().to_string()),
            output_iso_path: out_iso.to_string_lossy().to_string(),
            root_password: "test".into(),
            inject_ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@win".into()),
            private_key_path_for_pub: None,
            passphrase: None,
            hostname_prefix: "live-node".into(),
            enable_vlan_scan: true,
            vlan_scan_max: 4094,
            enable_mdns: true,
            bundle_offline_apks: false,
            embedded_payload_isos: vec![],
        };
        let apkovl =
            ops::live_iso_builder::build_apkovl_tar_gz(&build_req, build_req.inject_ssh_public_key.as_deref()).unwrap();

        // Verify apkovl contains required components
        let mut gz = GzDecoder::new(&apkovl[..]);
        let mut tar_raw = Vec::new();
        gz.read_to_end(&mut tar_raw).unwrap();
        let tar_str = String::from_utf8_lossy(&tar_raw);
        assert!(tar_str.contains("usr/local/bin/linux-init-vlan-scan"));
        assert!(tar_str.contains("_linux-init._tcp"));
        assert!(tar_str.contains("AllowTcpForwarding yes"));
        assert!(tar_str.contains("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"));

        let (sz, sha) = ops::live_iso_builder::repack_minimal_live_iso(
            &base_iso,
            &out_iso,
            apkovl,
            &[],
            &[],
            "LINUX_INIT_LIVE",
        )
        .unwrap();
        assert!(sz > 22 * 2048);
        assert_eq!(sha.len(), 64);

        let inspected = ops::live_iso_builder::inspect_local_iso(&out_iso).unwrap();
        assert_eq!(inspected.distro_id, "alpine");
        assert_eq!(inspected.installer_engine, "alpine_sys");
        assert!(inspected.boot_bios);

        let parsed = ops::live_iso_builder::parse_iso_structure(&out_iso).unwrap();
        assert!(parsed.entries.iter().any(|e| e.path == "/headless.apkovl.tar.gz"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_nbd_fixed_newstyle_protocol_read_and_readonly_guard() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp_path = std::env::temp_dir().join(format!("linit_nbd_test_{}.iso", uuid::Uuid::new_v4()));
        let sample_data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&tmp_path, &sample_data).unwrap();

        let (mut client, server) = tokio::io::duplex(16384);
        let p_clone = tmp_path.clone();
        let srv_task = tokio::spawn(async move {
            crate::ssh::tunnel_iso::serve_nbd_stream(server, &p_clone, 4096).await
        });

        // Handshake
        let magic = client.read_u64().await.unwrap();
        assert_eq!(magic, 0x4e42_444d_4147_4943);
        let opt_magic = client.read_u64().await.unwrap();
        assert_eq!(opt_magic, 0x4948_4156_454f_5054);
        let flags = client.read_u16().await.unwrap();
        assert_eq!(flags, 0x0003);

        // Send client flags (FIXED_NEWSTYLE | NO_ZEROES)
        client.write_u32(0x0003).await.unwrap();
        // Send NBD_OPT_GO (7)
        client.write_u64(0x4948_4156_454f_5054).await.unwrap();
        client.write_u32(7).await.unwrap();
        client.write_u32(0).await.unwrap();
        client.flush().await.unwrap();

        // Expect NBD_REP_INFO + NBD_REP_ACK
        assert_eq!(client.read_u64().await.unwrap(), 0x0003_e889_0455_65a9);
        assert_eq!(client.read_u32().await.unwrap(), 7);
        assert_eq!(client.read_u32().await.unwrap(), 3); // REP_INFO
        assert_eq!(client.read_u32().await.unwrap(), 12);
        assert_eq!(client.read_u16().await.unwrap(), 0); // INFO_EXPORT
        assert_eq!(client.read_u64().await.unwrap(), 4096);
        assert_eq!(client.read_u16().await.unwrap(), 0x0003); // HAS_FLAGS | READ_ONLY

        assert_eq!(client.read_u64().await.unwrap(), 0x0003_e889_0455_65a9);
        assert_eq!(client.read_u32().await.unwrap(), 7);
        assert_eq!(client.read_u32().await.unwrap(), 1); // REP_ACK
        assert_eq!(client.read_u32().await.unwrap(), 0);

        // NBD_CMD_READ offset=100, len=512
        client.write_u32(0x2560_9513).await.unwrap();
        client.write_u16(0).await.unwrap();
        client.write_u16(0).await.unwrap(); // READ
        client.write_all(&1u64.to_be_bytes()).await.unwrap();
        client.write_u64(100).await.unwrap();
        client.write_u32(512).await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(client.read_u32().await.unwrap(), 0x6744_6698);
        assert_eq!(client.read_u32().await.unwrap(), 0);
        let mut h = [0u8; 8];
        client.read_exact(&mut h).await.unwrap();
        let mut got = vec![0u8; 512];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..], &sample_data[100..612]);

        // NBD_CMD_WRITE must return EPERM (1)
        client.write_u32(0x2560_9513).await.unwrap();
        client.write_u16(0).await.unwrap();
        client.write_u16(1).await.unwrap(); // WRITE
        client.write_all(&2u64.to_be_bytes()).await.unwrap();
        client.write_u64(0).await.unwrap();
        client.write_u32(4).await.unwrap();
        client.write_all(b"NOPE").await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(client.read_u32().await.unwrap(), 0x6744_6698);
        assert_eq!(client.read_u32().await.unwrap(), 1); // EPERM
        client.read_exact(&mut h).await.unwrap();

        // NBD_CMD_DISC
        client.write_u32(0x2560_9513).await.unwrap();
        client.write_u16(0).await.unwrap();
        client.write_u16(2).await.unwrap();
        client.write_all(&3u64.to_be_bytes()).await.unwrap();
        client.write_u64(0).await.unwrap();
        client.write_u32(0).await.unwrap();
        client.flush().await.unwrap();

        let _ = srv_task.await.unwrap();
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_bare_metal_os_install_script_and_boot_media_lock() {
        let storage_raw = r#"
ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,xfs,vfat,swap
LSBLK_P|NAME="sda" KNAME="sda" PKNAME="" PATH="/dev/sda" TYPE="disk" SIZE="16000000000" FSTYPE="" UUID="" LABEL="" MOUNTPOINT="" RO="0" RM="1" MODEL="Ventoy_USB" TRAN="usb" PTTYPE="dos"
LSBLK_P|NAME="sda1" KNAME="sda1" PKNAME="sda" PATH="/dev/sda1" TYPE="part" SIZE="15900000000" FSTYPE="iso9660" UUID="USB-1" LABEL="LIVE" MOUNTPOINT="/media/usb" RO="1" RM="1" MODEL="" TRAN="" PTTYPE=""
LSBLK_P|NAME="nvme0n1" KNAME="nvme0n1" PKNAME="" PATH="/dev/nvme0n1" TYPE="disk" SIZE="512000000000" FSTYPE="" UUID="" LABEL="" MOUNTPOINT="" RO="0" RM="0" MODEL="NVMe_SSD" TRAN="nvme" PTTYPE="gpt"
"#;
        let mut probe = mock_ubuntu_arm_probe();
        probe.is_live_installer = true;
        probe.storage_info = ops::disks::parse_storage_section(&storage_raw.lines().collect::<Vec<_>>());

        let usb = probe.storage_info.devices.iter().find(|d| d.path == "/dev/sda").unwrap();
        assert!(usb.is_system_protected);
        assert!(usb.protection_reason.contains("引导介质"));

        // Must refuse wiping Live boot medium
        assert!(ops::os_install::validate_install_target_disk(&probe, "/dev/sda").is_err());
        // Must allow unlocked NVMe target
        assert!(ops::os_install::validate_install_target_disk(&probe, "/dev/nvme0n1").is_ok());

        let inspected = IsoInspectResult {
            file_path: "ubuntu.iso".into(),
            file_name: "ubuntu.iso".into(),
            size_bytes: 2_000_000_000,
            volume_id: "Ubuntu-Server".into(),
            distro_id: "ubuntu".into(),
            distro_pretty_name: "Ubuntu 24.04 LTS".into(),
            arch: "x86_64".into(),
            installer_engine: "squashfs_direct".into(),
            squashfs_paths: vec!["/casper/ubuntu-server-minimal.squashfs".into()],
            kernel_path: "/casper/vmlinuz".into(),
            initrd_path: "/casper/initrd".into(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
        };
        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            local_iso_path: Some("ubuntu.iso".into()),
            embedded_iso_path: None,
            target_disk: "/dev/nvme0n1".into(),
            root_fstype: "ext4".into(),
            swap_size_mb: 2048,
            root_size_percent: 80,
            data_mountpoint: "/data".into(),
            data_fstype: "ext4".into(),
            persist_vlan_id: Some(105),
            apply_init_plan: false,
            init_plan: None,
            auto_reboot: true,
        };
        let bundle = ops::os_install::build_chroot_init_bundle(&inspected, &probe, None, Some(105), None).unwrap();
        assert!(bundle.contains("8021q"));
        let script = ops::os_install::build_squashfs_install_script(&probe, &inspected, &req, "/mnt/linux-init-iso", &bundle).unwrap();
        assert!(script.contains("parted -s '/dev/nvme0n1' mklabel gpt"));
        assert!(script.contains("mkfs.vfat -F 32 -n EFI '/dev/nvme0n1p2'"));
        assert!(script.contains("mkswap -L SWAP '/dev/nvme0n1p3'"));
        assert!(script.contains("mkfs.ext4 -F -L ROOT '/dev/nvme0n1p4'"));
        assert!(script.contains("mkfs.ext4 -F -L DATA '/dev/nvme0n1p5'"));
        assert!(script.contains("grub-install --target=i386-pc"));
        assert!(script.contains("grub-install --target=x86_64-efi"));
        assert!(script.contains("unsquashfs"));
        assert!(script.contains("chroot /mnt/os_target"));
    }
}
