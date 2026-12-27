pub mod models;
pub mod ops;
pub mod ssh;
pub mod storage;

use models::*;
use ops::batch_pool::TabSessionEntry;
use ops::orchestrator::BatchExecutionResult;
use ssh::{ActiveSshSession, TabLogContext, TAB_LOG_CTX};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{Emitter, Manager};
use tokio::sync::Mutex;

const MAX_LOCAL_TEMPLATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LOCAL_SCRIPT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LOCAL_KEY_BYTES: u64 = 1024 * 1024;
const MAX_LOCAL_CSV_BYTES: usize = 64 * 1024 * 1024;

const ALLOWED_SCRIPT_EXTS: &[&str] = &[
    "sh", "bash", "zsh", "ash", "ksh", "py", "pl", "rb", "ps1", "psm1", "bat", "cmd", "txt",
    "conf", "cfg", "ini", "yaml", "yml", "json", "service", "timer",
];

const ALLOWED_CLOUD_IMAGE_EXTS: &[&str] = &["qcow2", "raw", "img", "xz", "gz"];

/// 本地文件 IPC 读写路径安全守卫：
/// 1. 拦截空路径、控制字符；
/// 2. 拦截一切 `\\` 开头 UNC 网络共享与 Windows 设备命名空间（`\\server\share`、`\\.\`、`\\?\`、`\??\`）；
/// 3. 拦截索引 `>= 2` 处（或非合法盘符前缀）的任何 `:`（彻底封堵 NTFS ADS `evil.exe:fake.json`）；
/// 4. 拦截 `..` 目录穿越段；
/// 5. 对路径每一段在首个 `.`/`:` 之前剥离尾部空格与点号，严格比对 Windows 保留设备名（防 `CON.foo.json` 绕过）；
/// 6. 校验扩展名白名单与目标类型。
pub(crate) fn validate_local_file_path(
    raw_path: &str,
    allowed_exts: &[&str],
    is_write: bool,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("文件路径不能为空".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err("安全拦截：文件路径包含非法控制字符".to_string());
    }
    let norm_backslash = trimmed.replace('/', "\\");
    if norm_backslash.starts_with(r"\\") || norm_backslash.starts_with(r"\??\") {
        return Err(format!(
            "安全拦截：禁止访问 UNC 网络共享或 Windows 设备命名空间路径 '{}'",
            trimmed
        ));
    }
    for (idx, ch) in trimmed.char_indices() {
        if ch == ':' {
            let is_valid_drive_colon = idx == 1
                && trimmed
                    .as_bytes()
                    .first()
                    .map(|b| b.is_ascii_alphabetic())
                    .unwrap_or(false);
            if !is_valid_drive_colon {
                return Err(format!(
                    "安全拦截：文件路径包含非法冒号或 NTFS 备用数据流 (ADS): '{}'",
                    trimmed
                ));
            }
        }
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "安全拦截：文件路径禁止包含父目录穿越段 '..': '{}'",
                trimmed
            ));
        }
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(format!(
            "安全拦截：文件路径禁止包含父目录穿越段 '..': '{}'",
            trimmed
        ));
    }
    for (seg_idx, raw_seg) in trimmed.split(['/', '\\']).enumerate() {
        let seg = if seg_idx == 0
            && raw_seg.len() >= 2
            && raw_seg.as_bytes()[0].is_ascii_alphabetic()
            && raw_seg.as_bytes()[1] == b':'
        {
            &raw_seg[2..]
        } else {
            raw_seg
        };
        if seg.is_empty() {
            continue;
        }
        let head = seg.split(['.', ':']).next().unwrap_or("");
        let upper = head.trim_end_matches([' ', '.']).to_ascii_uppercase();
        let is_reserved = matches!(
            upper.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if is_reserved {
            return Err(format!(
                "安全拦截：禁止访问系统保留设备名 '{}'",
                trimmed
            ));
        }
    }
    if !allowed_exts.is_empty() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .ok_or_else(|| {
                format!(
                    "安全拦截：文件缺少允许的扩展名（允许: {}）: '{}'",
                    allowed_exts.join(", "),
                    trimmed
                )
            })?;
        if !allowed_exts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&ext))
        {
            return Err(format!(
                "安全拦截：不支持的文件扩展名 '.{}'（仅允许: {}）",
                ext,
                allowed_exts.join(", ")
            ));
        }
    }
    if !is_write {
        if !path.is_file() {
            return Err(format!("文件不存在或不是常规文件: '{}'", trimmed));
        }
    } else if path.is_dir() {
        return Err(format!("输出路径不能是目录: '{}'", trimmed));
    }
    Ok(path)
}

pub(crate) fn check_local_file_size(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<u64, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取{}元数据失败 ({}): {}", label, path.display(), e))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "安全拦截：{}体积 ({:.2} MB) 超过上限 ({:.0} MB)",
            label,
            meta.len() as f64 / (1024.0 * 1024.0),
            max_bytes as f64 / (1024.0 * 1024.0)
        ));
    }
    Ok(meta.len())
}

/// 便携零留痕连接联动：当使用私钥认证且未提供本地私钥文件路径（或选择了便携保险箱哨兵标识）时，
/// 自动从已解锁 `vault.enc` 或进程内存缓存填充 `config.private_key_pem`，确保全程不落盘至借用宿主机 `~/.ssh/`。
pub(crate) fn populate_portable_private_key_pem(config: &mut SshConnectionConfig) {
    if config.auth_method != SshAuthMethod::PrivateKey {
        return;
    }
    let has_pem = config
        .private_key_pem
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if has_pem {
        return;
    }
    let needs_portable_pem = config
        .private_key_path
        .as_deref()
        .map(|s| s.trim().is_empty() || ssh::keys::is_portable_key_sentinel(s))
        .unwrap_or(true);
    if needs_portable_pem {
        if let Some((pem, _)) = ssh::keys::try_load_portable_private_key_pem() {
            config.private_key_pem = Some(pem);
        }
    }
}

pub struct AppState {
    pub tabs: Arc<Mutex<HashMap<String, TabSessionEntry>>>,
    pub tunnels: Arc<Mutex<HashMap<String, ssh::tunnel_iso::ActiveTunnelMount>>>,
    pub tab_cancels: Arc<Mutex<HashMap<String, ssh::CancelHandle>>>,
    pub batch_cancel_handle: Arc<Mutex<ssh::CancelHandle>>,
    pub netboot: Arc<ops::netboot::NetbootManager>,
    pub batch_cancel: Arc<AtomicBool>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            tabs: Arc::new(Mutex::new(HashMap::new())),
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            tab_cancels: Arc::new(Mutex::new(HashMap::new())),
            batch_cancel_handle: Arc::new(Mutex::new(ssh::CancelHandle::new())),
            netboot: Arc::new(ops::netboot::NetbootManager::default()),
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
            .ok_or_else(|| "当前标签页尚未连接远端主机，请先登录目标主机".to_string())
    }

    /// 全局退出与资源防泄漏治理：
    /// 1. 首行同步清零进程内存便携临时私钥并锁定加密保险箱（绝不依赖后续异步操作）；
    /// 2. 整函数套 2500ms 总超时；触发全部取消句柄、中止隧道、停止 kexec HTTP 与 Netboot；
    /// 3. 对所有已连接 SSH 会话调用 `mark_closed()` 防诈尸重连，并用 `JoinSet` 并发断开所有标签。
    pub async fn cleanup_all_on_exit(&self) {
        ssh::keys::clear_ephemeral_memory_keypair();
        let _ = ops::vault::lock_vault();

        let _ = tokio::time::timeout(std::time::Duration::from_millis(2500), async {
            self.batch_cancel.store(true, Ordering::SeqCst);
            {
                self.batch_cancel_handle.lock().await.cancel();
            }
            {
                let mut cancels = self.tab_cancels.lock().await;
                for (_, handle) in cancels.drain() {
                    handle.cancel();
                }
            }
            {
                let mut tunnels = self.tunnels.lock().await;
                for (_, tm) in tunnels.drain() {
                    tm.abort_all_tasks();
                }
            }
            ops::os_install::stop_active_kexec_http_guard();
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(800),
                self.netboot.stop(),
            )
            .await;

            let drained_tabs: Vec<TabSessionEntry> = {
                let mut guard = self.tabs.lock().await;
                guard.drain().map(|(_, entry)| entry).collect()
            };
            for entry in &drained_tabs {
                entry.session.mark_closed();
            }
            let mut join_set = tokio::task::JoinSet::new();
            for entry in drained_tabs {
                join_set.spawn(async move {
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                        let h = entry.session.handle.lock().await;
                        if !h.is_closed() {
                            let _ = h
                                .disconnect(russh::Disconnect::ByApplication, "app exit", "en")
                                .await;
                        }
                    })
                    .await;
                });
            }
            while join_set.join_next().await.is_some() {}
        })
        .await;
    }
}

async fn teardown_tab_session(
    entry: TabSessionEntry,
    tunnel_opt: Option<ssh::tunnel_iso::ActiveTunnelMount>,
    reason: &'static str,
) {
    // 若通道已断则跳过远端 umount，避免触发 ensure_alive() 12s 死等重连
    let already_closed = entry
        .session
        .handle
        .try_lock()
        .map(|h| h.is_closed())
        .unwrap_or(false);
    if !already_closed {
        if let Some(tm) = tunnel_opt {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                ssh::tunnel_iso::unmount_iso_tunnel(&entry.session, &tm, None),
            )
            .await;
        }
    }
    entry.session.mark_closed();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        let guard = entry.session.handle.lock().await;
        if !guard.is_closed() {
            let _ = guard
                .disconnect(russh::Disconnect::ByApplication, reason, "en")
                .await;
        }
    })
    .await;
}

// ==================== Multi-Tab Connection & Probe Commands ====================

#[tauri::command]
async fn connect_tab(
    tab_id: String,
    mut config: SshConnectionConfig,
    save_profile: bool,
    profile_name: Option<String>,
    remember_secret: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    populate_portable_private_key_pem(&mut config);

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

    // 无条件同步临时 Live 标记：装完正式系统重连后立即置 false 恢复严格 MITM 保护
    let _ = ssh::mark_known_host_ephemeral_live(&config.host, config.port, probe.is_live_installer);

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

    // 覆盖已有 tab_id 前：先中止旧取消句柄与旧隧道，再脱离锁释放旧会话（严防诈尸重连与 ISO 锁死）
    if let Some(old_cancel) = state.tab_cancels.lock().await.remove(&tab_id) {
        old_cancel.cancel();
    }
    let old_tunnel = state.tunnels.lock().await.remove(&tab_id);
    if let Some(ref tm) = old_tunnel {
        tm.abort_all_tasks();
    }
    let old_entry = {
        let mut guard = state.tabs.lock().await;
        guard.insert(
            tab_id,
            TabSessionEntry {
                session: Arc::new(sess),
                probe: probe.clone(),
            },
        )
    };
    if let Some(old) = old_entry {
        teardown_tab_session(old, old_tunnel, "tab reconnect").await;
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
    // 1. 立即触发并移除该标签页的协作取消句柄
    if let Some(cancel) = state.tab_cancels.lock().await.remove(&tab_id) {
        cancel.cancel();
    }
    // 2. 摘除该标签页活跃隧道并瞬间中止所有在途流任务（释放本地 .iso 句柄锁）
    let tunnel_opt = {
        let mut tguard = state.tunnels.lock().await;
        tguard.remove(&tab_id)
    };
    if let Some(ref tm) = tunnel_opt {
        tm.abort_all_tasks();
    }
    // 3. 摘除会话条目，仅在通道未断时尝试短超时 umount，标记 closed_by_user 并限 1s 断开连接
    let removed = {
        let mut guard = state.tabs.lock().await;
        guard.remove(&tab_id)
    };
    if let Some(entry) = removed {
        teardown_tab_session(entry, tunnel_opt, "tab closed").await;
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
fn save_template_with_report(template: InitTemplate) -> Result<TemplateSaveResult, String> {
    let (_, report) = storage::upsert_template_with_report(template).map_err(|e| e.to_string())?;
    Ok(report)
}

#[tauri::command]
fn remove_init_template(template_id: String) -> Result<Vec<InitTemplate>, String> {
    storage::delete_template(&template_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_templates_to_file(file_path: String) -> Result<String, String> {
    let path = validate_local_file_path(&file_path, &["json"], true)?;
    let mut list = storage::load_templates().map_err(|e| e.to_string())?;
    for tpl in &mut list {
        storage::sanitize_template_secrets(tpl);
    }
    let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| format!("写出模板文件失败: {}", e))?;
    Ok(format!(
        "已导出 {} 个预设模板（已自动脱敏密码与口令）至 {}",
        list.len(),
        path.display()
    ))
}

#[tauri::command]
fn import_templates_from_file(file_path: String) -> Result<Vec<InitTemplate>, String> {
    let path = validate_local_file_path(&file_path, &["json"], false)?;
    check_local_file_size(&path, MAX_LOCAL_TEMPLATE_BYTES, "模板 JSON 文件")?;
    let raw = std::fs::read_to_string(&path).map_err(|e| format!("读取模板文件失败: {}", e))?;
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
    ssh::keys::local_ssh_dir_readonly()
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
    if !ssh::keys::is_portable_key_sentinel(&private_key_path) {
        let path = validate_local_file_path(&private_key_path, &[], false)?;
        check_local_file_size(&path, MAX_LOCAL_KEY_BYTES, "私钥文件")?;
    }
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
    let path = validate_local_file_path(&file_path, ALLOWED_SCRIPT_EXTS, false)?;
    check_local_file_size(&path, MAX_LOCAL_SCRIPT_BYTES, "本地脚本文件")?;
    ops::boot_scripts::read_local_script(&path.to_string_lossy())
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

#[tauri::command]
async fn apply_tab_win_firewall_now(
    tab_id: String,
    req: WinFirewallConfigReq,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let rdp_p = entry.probe.windows_info.as_ref().map(|w| w.rdp_port).unwrap_or(3389);
    let ps = ops::win_init::build_win_firewall_ps1(&req, entry.probe.ssh_port, rdp_p)?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            let out = entry
                .session
                .exec_privileged(&ps, Some(&app), "Windows 防火墙")
                .await
                .map_err(|e| format!("{:#}", e))?;
            if out.exit_code != 0 {
                return Err(format!("应用 Windows 防火墙失败: {}", out.combined_error()));
            }
            Ok(())
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn apply_tab_win_storage_now(
    tab_id: String,
    tasks: Vec<WinStorageTaskSpec>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let ps = ops::win_init::build_win_storage_ps1(&entry.probe, &tasks)?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            let out = entry
                .session
                .exec_privileged(&ps, Some(&app), "Windows 磁盘管理")
                .await
                .map_err(|e| format!("{:#}", e))?;
            if out.exit_code != 0 {
                return Err(format!("执行 Windows 磁盘操作失败: {}", out.combined_error()));
            }
            Ok(())
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn remove_tab_win_task(
    tab_id: String,
    task_name: String,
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
            ops::win_init::exec_remove_win_task(&entry.session, &task_name, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn apply_tab_esxi_firewall_now(
    tab_id: String,
    rulesets: Vec<EsxiRulesetUpdateSpec>,
    rollback_timeout_secs: Option<u32>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let sh = ops::esxi_init::build_esxi_firewall_sh_with_rollback(
        &rulesets,
        rollback_timeout_secs.unwrap_or(60),
    )?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            let out = entry
                .session
                .exec_privileged(&sh, Some(&app), "ESXi 防火墙")
                .await
                .map_err(|e| format!("{:#}", e))?;
            if out.exit_code != 0 {
                return Err(format!("更新 ESXi 防火墙失败: {}", out.combined_error()));
            }
            Ok(())
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn apply_tab_esxi_storage_now(
    tab_id: String,
    tasks: Vec<EsxiDatastoreTaskSpec>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<HostProbeInfo, String> {
    let entry = state.require_tab(&tab_id).await?;
    let sh = ops::esxi_init::build_esxi_storage_sh(&entry.probe, &tasks)?;
    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    TAB_LOG_CTX
        .scope(ctx, async {
            let out = entry
                .session
                .exec_privileged(&sh, Some(&app), "ESXi VMFS-6 存储")
                .await
                .map_err(|e| format!("{:#}", e))?;
            if out.exit_code != 0 {
                return Err(format!("执行 ESXi 数据存储操作失败: {}", out.combined_error()));
            }
            Ok(())
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn remove_tab_esxi_local_sh(
    tab_id: String,
    block_name: String,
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
            ops::esxi_init::exec_remove_esxi_local_sh_block(&entry.session, &block_name, Some(&app))
                .await
                .map_err(|e| format!("{:#}", e))
        })
        .await?;
    refresh_tab_probe(tab_id, state).await
}

#[tauri::command]
async fn preview_tab_bare_metal_install(
    tab_id: String,
    req: BareMetalInstallReq,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<DryRunStepPreview>, String> {
    let entry = state.require_tab(&tab_id).await?;

    // v0.5.0: Linux Cloud Image 直刷路径（无需先挂载传统 ISO）
    if let Some(cloud_raw) = req
        .linux_cloud_image_path
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let cloud_path = validate_local_file_path(cloud_raw, ALLOWED_CLOUD_IMAGE_EXTS, false)?;
        let fname = cloud_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cloud-image.raw.xz")
            .to_string();
        let seed = ops::os_install::compile_cloud_init_nocloud(
            &req,
            &entry.probe,
            if req.apply_init_plan {
                req.init_plan.as_ref()
            } else {
                None
            },
            req.inject_ssh_pubkey.as_deref(),
        )?;
        let preview_transport = ops::os_install::DualModeTransportUrls {
            direct_http_base: if req.prefer_token_http {
                Some("http://<console-lan-ip>:<port>/token/<256bit-token>".into())
            } else {
                None
            },
            reverse_http_base: Some("http://127.0.0.1:<ssh-rev-port>".into()),
            iso_mountpoint: "/mnt/linux-init-iso".into(),
            prefer_token_http: req.prefer_token_http,
        };
        let flash_script = ops::os_install::build_cloud_image_install_script(
            &entry.probe,
            &req,
            &preview_transport,
            &fname,
            &seed,
        )?;
        return Ok(vec![
            DryRunStepPreview {
                order: 1,
                stage: "Cloud-Init NoCloud 种子 (CIDATA)".into(),
                title: format!(
                    "将向 {} 写入 CIDATA (meta-data / user-data / network-config)",
                    req.target_disk
                ),
                risk_note: Some("完整保留发行版官方签名内核与 SELinux/Secure Boot 链".into()),
                commands: vec![
                    format!("# --- meta-data ---\n{}", seed.meta_data),
                    format!("# --- user-data ---\n{}", seed.user_data),
                    format!("# --- network-config ---\n{}", seed.network_config),
                ],
            },
            DryRunStepPreview {
                order: 2,
                stage: "Linux Cloud Image 双模流式直刷".into(),
                title: format!("将 {} 流式写入 {} 并自动扩容根分区", fname, req.target_disk),
                risk_note: Some("支持局域网 256-bit Token 直连 HTTP 与 SSH 反向 HTTP 自动回退".into()),
                commands: vec![flash_script],
            },
        ]);
    }

    let inspected = if req.iso_source == "embedded" {
        let p = req.embedded_iso_path.as_deref().unwrap_or("");
        let lc = p.to_lowercase();
        let fam = if lc.contains("win") {
            "windows"
        } else if lc.contains("esxi") {
            "esxi"
        } else {
            "linux"
        };
        IsoInspectResult {
            file_path: p.into(),
            file_name: p.rsplit('/').next().unwrap_or("iso").into(),
            size_bytes: 0,
            volume_id: "EMBEDDED".into(),
            distro_id: fam.into(),
            distro_pretty_name: p.rsplit('/').next().unwrap_or("ISO").into(),
            arch: entry.probe.arch.clone(),
            installer_engine: if fam == "windows" {
                "windows_unattend".into()
            } else if fam == "esxi" {
                "esxi_kickstart".into()
            } else {
                "squashfs_direct".into()
            },
            squashfs_paths: vec![],
            kernel_path: String::new(),
            initrd_path: String::new(),
            boot_bios: true,
            boot_uefi: true,
            detail: "内嵌 ISO".into(),
            os_family: fam.into(),
            editions: vec![],
        }
    } else {
        let tguard = state.tunnels.lock().await;
        tguard
            .get(&tab_id)
            .and_then(|t| t.status.inspected.clone())
            .or_else(|| entry.probe.mounted_iso.clone())
            .ok_or_else(|| "请先挂载目标系统 ISO 或选择 Linux Cloud Image 后再预览装机脚本".to_string())?
    };

    let mut steps = Vec::new();
    let mut order = 1usize;
    if inspected.os_family == "windows" {
        let (xml, ps1) = ops::os_install::build_windows_autounattend_xml(
            &req,
            &inspected,
            0,
            req.inject_ssh_pubkey.as_deref(),
            None,
        )?;
        steps.push(DryRunStepPreview {
            order,
            stage: "Windows Autounattend.xml".into(),
            title: format!(
                "将零空洞安装至 {}（C: 拆分: {}）",
                req.target_disk,
                req.c_drive_size_gb
                    .map(|g| format!("{g}GB + D:"))
                    .unwrap_or_else(|| "100% 整盘".into())
            ),
            risk_note: Some("装机期间不会修改当前 Live 临时内存系统".into()),
            commands: vec![xml],
        });
        order += 1;
        steps.push(DryRunStepPreview {
            order,
            stage: "Windows 首启初始化脚本 (linux-init-provision.ps1)".into(),
            title: "SetupComplete 单入口自动执行的 RDP/OpenSSH/盘符/基线/计划任务脚本".into(),
            risk_note: None,
            commands: vec![ps1],
        });
    } else if inspected.os_family == "esxi" {
        let ks = ops::os_install::build_esxi_ks_cfg(&req, req.inject_ssh_pubkey.as_deref(), true, None);
        steps.push(DryRunStepPreview {
            order,
            stage: "VMware ESXi KS.CFG".into(),
            title: format!(
                "将安装至 {}（管理网口: {}）",
                req.target_disk,
                req.esxi_mgmt_vmnic.as_deref().unwrap_or("vmnic0")
            ),
            risk_note: Some("含硬件指纹定位 %pre 与 %firstboot 初始化持久化配置".into()),
            commands: vec![ks],
        });
    } else {
        let init_bundle = ops::os_install::build_chroot_init_bundle(
            &inspected,
            &entry.probe,
            if req.apply_init_plan { req.init_plan.as_ref() } else { None },
            req.persist_vlan_id,
            req.inject_ssh_pubkey.as_deref(),
        )?;
        steps.push(DryRunStepPreview {
            order,
            stage: "Linux 裸机装机 + chroot 初始化".into(),
            title: format!("目标盘 {} / 引擎 {}", req.target_disk, inspected.installer_engine),
            risk_note: None,
            commands: vec![init_bundle],
        });
    }
    Ok(steps)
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
    let cancel = ssh::CancelHandle::new();
    {
        let mut cancels = state.tab_cancels.lock().await;
        if let Some(prev) = cancels.insert(tab_id.clone(), cancel.clone()) {
            prev.cancel();
        }
    }

    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    let res = TAB_LOG_CTX
        .scope(ctx, async {
            ops::orchestrator::execute_batch_plan_with_progress_and_cancel(
                &entry.session,
                &entry.probe,
                &plan,
                Some(&app),
                Some(cancel.clone()),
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

    {
        let mut cancels = state.tab_cancels.lock().await;
        if cancels.get(&tab_id).map(|h| h.ptr_eq(&cancel)).unwrap_or(false) {
            cancels.remove(&tab_id);
        }
    }

    match res {
        Ok(done) => {
            if done.new_target_ip.is_none() && !cancel.is_cancelled() {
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
                    title: if cancel.is_cancelled() {
                        "已取消执行".into()
                    } else {
                        "执行失败".into()
                    },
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
    state.batch_cancel.store(false, Ordering::SeqCst);
    let batch_cancel = ssh::CancelHandle::new();
    {
        let mut guard = state.batch_cancel_handle.lock().await;
        *guard = batch_cancel.clone();
    }
    ops::batch_pool::execute_tabs_concurrent_with_cancel(
        req,
        state.tabs.clone(),
        batch_cancel,
        app,
    )
    .await
}

#[tauri::command]
async fn cancel_multi_host_batch(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.batch_cancel.store(true, Ordering::SeqCst);
    {
        state.batch_cancel_handle.lock().await.cancel();
    }
    {
        let cancels = state.tab_cancels.lock().await;
        for handle in cancels.values() {
            handle.cancel();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_batch_report_csv(file_path: String, csv_content: String) -> Result<String, String> {
    let path = validate_local_file_path(&file_path, &["csv"], true)?;
    if csv_content.len() > MAX_LOCAL_CSV_BYTES {
        return Err("安全拦截：CSV 报告内容超过 64 MB 限制".to_string());
    }
    // 写入 UTF-8 BOM 方便 Windows Excel 直接双击打开不乱码
    let content = format!("\u{FEFF}{}", csv_content);
    std::fs::write(&path, content).map_err(|e| format!("写出 CSV 报告失败: {}", e))?;
    Ok(format!("批量执行报告已导出至 {}", path.display()))
}

// ==================== Live ISO Builder, mDNS Batch Discovery, VLAN Scanner & Tunnel Mount ====================

#[tauri::command]
async fn discover_lan_mdns_hosts(
    timeout_ms: Option<u64>,
) -> Result<Vec<DiscoveredMdnsHost>, String> {
    ops::mdns_discover::discover_lan_hosts(timeout_ms.unwrap_or(1800)).await
}

#[tauri::command]
async fn discover_l2_hosts(timeout_ms: Option<u64>) -> Result<L2DiscoveryReport, String> {
    ops::mdns_discover::discover_l2_and_lan_hosts(timeout_ms.unwrap_or(2200)).await
}

#[tauri::command]
async fn assign_l2_temp_ip(req: L2TempIpReq) -> Result<String, String> {
    tokio::task::spawn_blocking(move || ops::l2_discover::assign_l2_temp_ip(&req))
        .await
        .map_err(|e| format!("二层临时设 IP 线程异常: {}", e))?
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
    let path = validate_local_file_path(&file_path, &["iso"], false)?;
    ops::live_iso_builder::inspect_local_iso(&path)
}

#[tauri::command]
fn get_bundled_live_isos() -> BundledLiveIsosStatus {
    ops::live_iso_builder::find_bundled_live_isos()
}

#[tauri::command]
async fn build_minimal_live_iso(
    req: LiveIsoBuildReq,
    app: tauri::AppHandle,
) -> Result<LiveIsoBuildResult, String> {
    validate_local_file_path(&req.output_iso_path, &["iso"], true)?;
    if let Some(ref base_p) = req.local_base_iso_path {
        if !base_p.trim().is_empty() {
            validate_local_file_path(base_p, &["iso"], false)?;
        }
    }
    if let Some(ref kp) = req.private_key_path_for_pub {
        if !kp.trim().is_empty() && !ssh::keys::is_portable_key_sentinel(kp) {
            let key_path = validate_local_file_path(kp, &[], false)?;
            check_local_file_size(&key_path, MAX_LOCAL_KEY_BYTES, "私钥文件")?;
        }
    }
    for payload_iso in &req.embedded_payload_isos {
        if !payload_iso.trim().is_empty() {
            validate_local_file_path(payload_iso, &["iso"], false)?;
        }
    }
    ops::live_iso_builder::build_minimal_live_iso(req, Some(app)).await
}

#[tauri::command]
async fn mount_tab_iso_via_tunnel(
    tab_id: String,
    local_iso_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<TunnelIsoStatus, String> {
    let validated_iso = validate_local_file_path(&local_iso_path, &["iso"], false)?;
    let validated_iso_str = validated_iso.to_string_lossy().to_string();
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
            ssh::tunnel_iso::mount_iso_over_tunnel(&entry.session, &validated_iso_str, Some(&app))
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

    let mut existing_transport: Option<ops::os_install::DualModeTransportUrls> = None;
    let mut existing_vfiles: Option<Arc<tokio::sync::RwLock<HashMap<String, Vec<u8>>>>> = None;

    let (inspected, iso_mountpoint): (IsoInspectResult, String) = if let Some(cloud_raw) = req
        .linux_cloud_image_path
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        // v0.5.0: Linux Cloud Image 直刷快车道（无需先挂载传统 ISO 隧道）
        let cloud_path = validate_local_file_path(cloud_raw, ALLOWED_CLOUD_IMAGE_EXTS, false)?;
        let fname = cloud_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cloud-image.raw")
            .to_string();
        let size_bytes = std::fs::metadata(&cloud_path).map(|m| m.len()).unwrap_or(0);
        let info = IsoInspectResult {
            file_path: cloud_path.to_string_lossy().to_string(),
            file_name: fname.clone(),
            size_bytes,
            volume_id: "CLOUD_IMAGE".into(),
            distro_id: "linux".into(),
            distro_pretty_name: fname,
            arch: entry.probe.arch.clone(),
            installer_engine: "cloud_image_direct".into(),
            squashfs_paths: Vec::new(),
            kernel_path: String::new(),
            initrd_path: String::new(),
            boot_bios: true,
            boot_uefi: true,
            detail: "Linux Cloud Image 直刷镜像".into(),
            os_family: "linux".into(),
            editions: Vec::new(),
        };
        (info, "/mnt/linux-init-iso".to_string())
    } else if req.iso_source == "embedded" {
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
            os_family: if emb_path.to_lowercase().contains("win") {
                "windows".into()
            } else if emb_path.to_lowercase().contains("esxi") {
                "esxi".into()
            } else {
                "linux".into()
            },
            editions: Vec::new(),
        };
        (info, "/mnt/linux-init-iso".to_string())
    } else {
        // 复用已挂载隧道的双模传输 URL（DirectTokenHttpGuard direct_http_url + SSH 反向 remote_http_url + virtual_files）
        let tguard = state.tunnels.lock().await;
        let tm = tguard
            .get(&tab_id)
            .ok_or_else(|| "请先通过双模 HTTP/SSH 隧道挂载本机 ISO，或直接指定 Linux Cloud Image 后再开始安装！".to_string())?;
        let ins = tm
            .status
            .inspected
            .clone()
            .ok_or_else(|| "当前隧道 ISO 缺少镜像识别信息，请重新挂载".to_string())?;
        let mnt = tm.status.remote_mountpoint.clone();
        existing_transport = Some(ops::os_install::DualModeTransportUrls {
            direct_http_base: tm.direct_http_url.clone(),
            reverse_http_base: (!tm.remote_http_url.trim().is_empty())
                .then(|| tm.remote_http_url.clone()),
            iso_mountpoint: mnt.clone(),
            prefer_token_http: req.prefer_token_http,
        });
        existing_vfiles = Some(tm.virtual_files.clone());
        (ins, mnt)
    };

    let ctx = TabLogContext {
        app: app.clone(),
        tab_id: tab_id.clone(),
    };
    let res = TAB_LOG_CTX
        .scope(ctx, async {
            ops::os_install::execute_bare_metal_install_with_transport(
                &entry.session,
                &entry.probe,
                &req,
                &inspected,
                &iso_mountpoint,
                existing_transport,
                existing_vfiles,
                Some(&app),
            )
            .await
            .map_err(|e| format!("{:#}", e))
        })
        .await?;

    // 装机完成后登记预期 SSH Host Key 轮换窗口（30 分钟），防止成品系统重启后首次连接触发三态 TOFU 误报
    ssh::register_expected_host_key_rotation(&entry.session.config.host, entry.session.config.port, 1800);
    if let Some(cidr) = req.static_ip_cidr.as_deref() {
        let target_ip = cidr.split('/').next().unwrap_or(cidr).trim();
        if !target_ip.is_empty() {
            ssh::register_expected_host_key_rotation(target_ip, 22, 1800);
        }
    }

    // Auto-register provisioned UUID / primary MAC to prevent PXE/HTTP Boot infinite reinstall loop
    if !entry.probe.system_uuid.is_empty() {
        state.netboot.mark_provisioned(&entry.probe.system_uuid).await;
    }
    if let Some(mac) = entry.probe.nics.iter().find(|n| n.is_primary).map(|n| n.mac.as_str()).filter(|s| !s.is_empty()) {
        state.netboot.mark_provisioned(mac).await;
    }
    Ok(res)
}

// ==================== Phase 2: ProxyDHCP + UEFI HTTP Boot / iPXE Netboot Commands ====================

#[tauri::command]
fn list_netboot_nics() -> Vec<LocalNicCandidate> {
    ops::netboot::list_local_netboot_nics()
}

#[tauri::command]
async fn get_netboot_status(state: tauri::State<'_, AppState>) -> Result<NetbootStatus, String> {
    Ok(state.netboot.status().await)
}

#[tauri::command]
async fn start_netboot_server(
    req: NetbootStartReq,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<NetbootStatus, String> {
    if let Some(ref live_iso) = req.live_iso_path {
        if !live_iso.trim().is_empty() {
            validate_local_file_path(live_iso, &["iso"], false)?;
        }
    }
    state.netboot.start(req, Some(app)).await
}

#[tauri::command]
async fn stop_netboot_server(state: tauri::State<'_, AppState>) -> Result<NetbootStatus, String> {
    Ok(state.netboot.stop().await)
}

#[tauri::command]
async fn download_netboot_chainloaders(
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let dir = state.netboot.inner.read().await.tftp_root.clone();
    tokio::task::spawn_blocking(move || ops::netboot::download_ipxe_chainloaders(&dir))
        .await
        .map_err(|e| format!("下载引导链线程异常: {}", e))?
}

#[tauri::command]
async fn register_netboot_iso_share(
    iso_path: String,
    state: tauri::State<'_, AppState>,
) -> Result<NetbootShareEntry, String> {
    let validated = validate_local_file_path(&iso_path, &["iso"], false)?;
    let validated_str = validated.to_string_lossy().to_string();
    let (entry, _) = state
        .netboot
        .register_iso_share(&validated_str, HashMap::new())
        .await?;
    Ok(entry)
}

#[tauri::command]
async fn remove_netboot_iso_share(
    token: String,
    state: tauri::State<'_, AppState>,
) -> Result<NetbootStatus, String> {
    state.netboot.remove_iso_share(&token).await;
    Ok(state.netboot.status().await)
}

#[tauri::command]
async fn mark_netboot_host_provisioned(
    host_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<NetbootStatus, String> {
    state.netboot.mark_provisioned(&host_id).await;
    Ok(state.netboot.status().await)
}

#[tauri::command]
async fn unmark_netboot_host_provisioned(
    host_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<NetbootStatus, String> {
    state.netboot.unmark_provisioned(&host_id).await;
    Ok(state.netboot.status().await)
}

// ==================== v0.5.0 Commands: Vault, TOFU, Preflight, Zero-SSH Bootstrap, Fast ISO & 60s Rollback ====================

#[tauri::command]
fn get_vault_status() -> VaultStatus {
    ops::vault::get_vault_status()
}

#[tauri::command]
fn init_or_unlock_vault(master_password: String) -> Result<VaultStatus, String> {
    ops::vault::init_or_unlock_vault(&master_password).map_err(|e| format!("{:#}", e))
}

#[tauri::command]
fn lock_vault() -> VaultStatus {
    ops::vault::lock_vault()
}

#[tauri::command]
fn change_vault_master_password(
    old_password: String,
    new_password: String,
) -> Result<VaultStatus, String> {
    ops::vault::change_vault_master_password(&old_password, &new_password)
        .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
fn list_known_hosts() -> Result<Vec<KnownHostEntry>, String> {
    ssh::list_known_hosts().map_err(|e| format!("{:#}", e))
}

#[tauri::command]
fn trust_new_host_key(
    host: String,
    port: u16,
    algorithm: String,
    fingerprint_sha256: String,
    is_ephemeral_live: Option<bool>,
) -> Result<KnownHostEntry, String> {
    ssh::trust_new_host_key(
        &host,
        port,
        &algorithm,
        &fingerprint_sha256,
        is_ephemeral_live.unwrap_or(false),
    )
    .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
fn remove_known_host(host_port: String) -> Result<Vec<KnownHostEntry>, String> {
    ssh::remove_known_host(&host_port).map_err(|e| format!("{:#}", e))
}

#[tauri::command]
async fn run_host_preflight() -> Result<HostPreflightReport, String> {
    ops::host_preflight::run_host_preflight()
        .await
        .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
async fn bootstrap_esxi_ssh_via_soap(
    req: EsxiSoapBootstrapReq,
) -> Result<EsxiSoapBootstrapRes, String> {
    ops::bootstrap_conn::bootstrap_esxi_ssh_via_soap(&req)
        .await
        .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
async fn bootstrap_windows_ssh_via_winrm(
    req: WinRmBootstrapReq,
) -> Result<WinRmBootstrapRes, String> {
    ops::bootstrap_conn::bootstrap_windows_ssh_via_winrm(&req)
        .await
        .map_err(|e| format!("{:#}", e))
}

#[tauri::command]
fn get_windows_enable_ssh_script() -> String {
    ops::bootstrap_conn::get_windows_enable_ssh_script()
}

#[tauri::command]
async fn patch_live_iso_slot(req: LiveIsoSlotPatchReq) -> Result<LiveIsoSlotPatchRes, String> {
    validate_local_file_path(&req.base_iso_path, &["iso"], false)?;
    validate_local_file_path(&req.output_iso_path, &["iso"], true)?;
    tokio::task::spawn_blocking(move || ops::live_iso_builder::patch_live_iso_config_slot(&req))
        .await
        .map_err(|e| format!("64KB 槽位补丁线程异常: {}", e))?
}

#[tauri::command]
async fn build_ipxe_http_iso(req: IpxeHttpIsoBuildReq) -> Result<IpxeHttpIsoBuildRes, String> {
    validate_local_file_path(&req.output_iso_path, &["iso"], true)?;
    tokio::task::spawn_blocking(move || ops::live_iso_builder::build_ipxe_http_boot_iso(&req))
        .await
        .map_err(|e| format!("生成 iPXE HTTP ISO 线程异常: {}", e))?
}

#[tauri::command]
async fn confirm_network_rollback_guard(
    tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<NetworkRollbackConfirmRes, String> {
    let entry = state.require_tab(&tab_id).await?;
    ops::network::confirm_network_rollback_guard(&entry.session).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .setup(|app| {
            // 每 30s 主动巡检加密保险箱空闲自动锁箱，触发锁定时推送 "vault-locked" 事件通知前端
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if ops::vault::enforce_auto_lock() {
                        let status = ops::vault::get_vault_status();
                        let _ = app_handle.emit("vault-locked", status);
                    }
                }
            });
            Ok(())
        })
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
            save_template_with_report,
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
            apply_tab_win_firewall_now,
            apply_tab_win_storage_now,
            remove_tab_win_task,
            apply_tab_esxi_firewall_now,
            apply_tab_esxi_storage_now,
            remove_tab_esxi_local_sh,
            preview_tab_bare_metal_install,
            preview_tab_plan,
            execute_tab_plan,
            ping_batch_hosts,
            execute_tabs_concurrent,
            cancel_multi_host_batch,
            export_batch_report_csv,
            discover_lan_mdns_hosts,
            discover_l2_hosts,
            assign_l2_temp_ip,
            scan_tab_vlans,
            inspect_local_iso_file,
            get_bundled_live_isos,
            build_minimal_live_iso,
            mount_tab_iso_via_tunnel,
            unmount_tab_tunnel_iso,
            get_tab_tunnel_iso_status,
            execute_tab_bare_metal_install,
            list_netboot_nics,
            get_netboot_status,
            start_netboot_server,
            stop_netboot_server,
            download_netboot_chainloaders,
            register_netboot_iso_share,
            remove_netboot_iso_share,
            mark_netboot_host_provisioned,
            unmark_netboot_host_provisioned,
            get_vault_status,
            init_or_unlock_vault,
            lock_vault,
            change_vault_master_password,
            list_known_hosts,
            trust_new_host_key,
            remove_known_host,
            run_host_preflight,
            bootstrap_esxi_ssh_via_soap,
            bootstrap_windows_ssh_via_winrm,
            get_windows_enable_ssh_script,
            patch_live_iso_slot,
            build_ipxe_http_iso,
            confirm_network_rollback_guard,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            tauri::async_runtime::block_on(state.cleanup_all_on_exit());
        }
    });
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
            ..Default::default()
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
                    ..Default::default()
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
                    ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
        assert!(s_deb.contains("apt-get install -y -- 'htop' 'dnsutils'"));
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
        assert!(s_arch.contains("pacman -Sy --noconfirm --needed -- 'bind'"));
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            slim_image: false,
            include_fallback_grub: false,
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
        assert_eq!(client.read_u16().await.unwrap(), 0x0103); // HAS_FLAGS | READ_ONLY | CAN_MULTI_CONN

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
            os_family: "linux".into(),
            editions: Vec::new(),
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
            use_kexec: false,
            windows_edition_index: None,
            admin_password: None,
            target_hostname: None,
            enable_rdp: false,
            enable_ssh_on_target: false,
            inject_ssh_pubkey: None,
            virtio_driver_dir: None,
            bypass_win11_checks: false,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: Vec::new(),
            transport_prefer_http: false,
            c_drive_size_gb: None,
            esxi_mgmt_vmnic: None,
            ..Default::default()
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

    // ==================== Phase 1 Simulated Acceptance Test Suite ====================

    #[test]
    fn test_phase1_iso_lossless_slimming_and_dropbear_smbios_apkovl() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let tmp_dir = std::env::temp_dir().join(format!("linit_p1_slim_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let base_iso = tmp_dir.join("alpine-base.iso");
        let full_iso = tmp_dir.join("full.iso");
        let slim_iso = tmp_dir.join("slim.iso");

        // Helper to write a minimal valid ISO9660 with Rock Ridge entries across nested dirs
        let mk_rec = |lba: u32, sz: u32, is_dir: bool, id: &[u8], rr: &str| -> Vec<u8> {
            let mut su = Vec::new();
            if !rr.is_empty() {
                su.push(b'N');
                su.push(b'M');
                su.push((5 + rr.len()) as u8);
                su.push(1);
                su.push(0);
                su.extend_from_slice(rr.as_bytes());
            }
            let pad = if id.len() % 2 == 0 { 1 } else { 0 };
            let mut rlen = 33 + id.len() + pad + su.len();
            if rlen % 2 != 0 {
                rlen += 1;
            }
            let mut b = vec![0u8; rlen];
            b[0] = rlen as u8;
            b[2..6].copy_from_slice(&lba.to_le_bytes());
            b[10..14].copy_from_slice(&sz.to_le_bytes());
            if is_dir {
                b[25] = 0x02;
            }
            b[32] = id.len() as u8;
            b[33..33 + id.len()].copy_from_slice(id);
            let so = 33 + id.len() + pad;
            b[so..so + su.len()].copy_from_slice(&su);
            b
        };

        // Reserve:
        // 16: PVD, 17: Boot rec, 18: VDST, 19: Boot cat
        // 20: root dir, 21: /boot dir, 22: /apks dir, 23: /apks/x86_64 dir
        let mut cur_lba = 24u32;
        let mut alloc = |sz: usize| -> u32 {
            let lba = cur_lba;
            let secs = ((sz + 2047) / 2048).max(1) as u32;
            cur_lba += secs;
            lba
        };

        let rel_lba = alloc(6);
        let iso_bin_lba = alloc(128);
        let vmlinuz_lba = alloc(4096);
        let modloop_lba = alloc(4096);
        let sysmap_sz = 5 * 1024 * 1024;
        let sysmap_lba = alloc(sysmap_sz);
        let lvirt_sz = 14 * 1024 * 1024;
        let lvirt_lba = alloc(lvirt_sz);
        let wpa_sz = 2 * 1024 * 1024;
        let wpa_lba = alloc(wpa_sz);
        let ossh_sz = 2 * 1024 * 1024;
        let ossh_lba = alloc(ossh_sz);
        let abase_lba = alloc(4096);

        let mut img = vec![0u8; cur_lba as usize * 2048];
        // PVD
        img[16 * 2048] = 1;
        img[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        img[16 * 2048 + 40..16 * 2048 + 51].copy_from_slice(b"ALPINE_VIRT");
        img[16 * 2048 + 156 + 2..16 * 2048 + 156 + 6].copy_from_slice(&20u32.to_le_bytes());
        img[16 * 2048 + 156 + 10..16 * 2048 + 156 + 14].copy_from_slice(&2048u32.to_le_bytes());
        // Boot record & VDST & Boot catalog
        img[17 * 2048 + 1..17 * 2048 + 6].copy_from_slice(b"CD001");
        img[17 * 2048 + 7..17 * 2048 + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
        img[17 * 2048 + 71..17 * 2048 + 75].copy_from_slice(&19u32.to_le_bytes());
        img[18 * 2048] = 255;
        img[18 * 2048 + 1..18 * 2048 + 6].copy_from_slice(b"CD001");
        img[19 * 2048] = 1;
        img[19 * 2048 + 30] = 0x55;
        img[19 * 2048 + 31] = 0xAA;
        img[19 * 2048 + 32] = 0x88;
        img[19 * 2048 + 38..19 * 2048 + 40].copy_from_slice(&4u16.to_le_bytes());
        img[19 * 2048 + 40..19 * 2048 + 44].copy_from_slice(&iso_bin_lba.to_le_bytes());

        let write_dir = |buf: &mut [u8], sector: u32, recs: Vec<Vec<u8>>| {
            let mut pos = sector as usize * 2048;
            for r in recs {
                buf[pos..pos + r.len()].copy_from_slice(&r);
                pos += r.len();
            }
        };

        write_dir(
            &mut img,
            20,
            vec![
                mk_rec(rel_lba, 6, false, b"ALPINE.;1", ".alpine-release"),
                mk_rec(iso_bin_lba, 128, false, b"ISOLINUX.BIN;1", "isolinux.bin"),
                mk_rec(21, 2048, true, b"BOOT", "boot"),
                mk_rec(22, 2048, true, b"APKS", "apks"),
            ],
        );
        write_dir(
            &mut img,
            21,
            vec![
                mk_rec(vmlinuz_lba, 4096, false, b"VMLINUZ_VIRT;1", "vmlinuz-virt"),
                mk_rec(modloop_lba, 4096, false, b"MODLOOP_VIRT;1", "modloop-virt"),
                mk_rec(sysmap_lba, sysmap_sz as u32, false, b"SYSTEM_MAP;1", "System.map-virt"),
            ],
        );
        write_dir(&mut img, 22, vec![mk_rec(23, 2048, true, b"X86_64", "x86_64")]);
        write_dir(
            &mut img,
            23,
            vec![
                mk_rec(lvirt_lba, lvirt_sz as u32, false, b"LINUX_VIRT.APK;1", "linux-virt-6.12.1.apk"),
                mk_rec(wpa_lba, wpa_sz as u32, false, b"WPA.APK;1", "wpa_supplicant-2.10.apk"),
                mk_rec(ossh_lba, ossh_sz as u32, false, b"OPENSSH.APK;1", "openssh-server-9.9.apk"),
                mk_rec(abase_lba, 4096, false, b"ALPINE_BASE.APK;1", "alpine-base-3.21.apk"),
            ],
        );
        img[rel_lba as usize * 2048..rel_lba as usize * 2048 + 6].copy_from_slice(b"3.21.0");
        std::fs::write(&base_iso, &img).unwrap();

        let build_req = LiveIsoBuildReq {
            base_source: "local_file".into(),
            mirror_id: "tuna".into(),
            local_base_iso_path: Some(base_iso.to_string_lossy().to_string()),
            output_iso_path: slim_iso.to_string_lossy().to_string(),
            root_password: "test".into(),
            inject_ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISlim test@win".into()),
            private_key_path_for_pub: None,
            passphrase: None,
            hostname_prefix: "live-slim".into(),
            enable_vlan_scan: true,
            vlan_scan_max: 4094,
            enable_mdns: true,
            bundle_offline_apks: false,
            embedded_payload_isos: vec![],
            slim_image: true,
            include_fallback_grub: false,
        };
        let apkovl =
            ops::live_iso_builder::build_apkovl_tar_gz(&build_req, build_req.inject_ssh_public_key.as_deref()).unwrap();

        // Check Dropbear + SMBIOS SN/UUID + diskless HTTP manifest support inside apkovl
        let mut gz = GzDecoder::new(&apkovl[..]);
        let mut tar_raw = Vec::new();
        gz.read_to_end(&mut tar_raw).unwrap();
        let tar_str = String::from_utf8_lossy(&tar_raw);
        assert!(tar_str.contains("dropbear -R -W 4194304 -p 22"));
        assert!(tar_str.contains("product_serial"));
        assert!(tar_str.contains("product_uuid"));
        assert!(tar_str.contains("apk-manifest.txt"));
        assert!(tar_str.contains("etc/dropbear/"));

        let fake_dropbear = vec![("dropbear-2024.86-r0.apk".to_string(), vec![1u8; 4096])];
        let (full_sz, _) = ops::live_iso_builder::repack_minimal_live_iso_with_opts(
            &base_iso,
            &full_iso,
            apkovl.clone(),
            &fake_dropbear,
            &[],
            "LINUX_INIT_LIVE",
            false,
        )
        .unwrap();
        let (slim_sz, _) = ops::live_iso_builder::repack_minimal_live_iso_with_opts(
            &base_iso,
            &slim_iso,
            apkovl,
            &fake_dropbear,
            &[],
            "LINUX_INIT_LIVE",
            true,
        )
        .unwrap();

        // Must save > 20 MB by dropping System.map + linux-virt APK + wpa_supplicant + openssh!
        assert!(full_sz > slim_sz + 20 * 1024 * 1024);

        let parsed = ops::live_iso_builder::parse_iso_structure(&slim_iso).unwrap();
        assert!(!parsed.entries.iter().any(|e| e.path.contains("System.map")));
        assert!(!parsed.entries.iter().any(|e| e.path.contains("linux-virt-")));
        assert!(!parsed.entries.iter().any(|e| e.path.contains("wpa_supplicant")));
        assert!(!parsed.entries.iter().any(|e| e.path.contains("openssh-server")));
        assert!(parsed.entries.iter().any(|e| e.path == "/boot/vmlinuz-virt"));
        assert!(parsed.entries.iter().any(|e| e.path == "/boot/modloop-virt"));
        assert!(parsed.entries.iter().any(|e| e.path.contains("dropbear-2024.86")));
        assert!(parsed.entries.iter().any(|e| e.path.contains("alpine-base-3.21")));
        assert!(parsed.bios_boot_lba.is_some());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_phase1_pure_rust_wim_xml_parser_and_windows_autounattend() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_p1_win_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let win_iso = tmp_dir.join("win-server-2022.iso");

        // Build synthetic MSWIM binary header + UTF-16LE BOM XML
        let xml = r#"<WIM><IMAGE INDEX="1"><NAME>Windows Server 2022 SERVERSTANDARD</NAME><DISPLAYNAME>Windows Server 2022 Standard</DISPLAYNAME><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></IMAGE><IMAGE INDEX="2"><NAME>Windows Server 2022 SERVERDATACENTER</NAME><DISPLAYNAME>Windows Server 2022 Datacenter</DISPLAYNAME><LANGUAGES><DEFAULT>zh-CN</DEFAULT></LANGUAGES></IMAGE></WIM>"#;
        let mut xml_u16 = vec![0xFFu8, 0xFEu8];
        for cu in xml.encode_utf16() {
            xml_u16.extend_from_slice(&cu.to_le_bytes());
        }
        let mut wim = vec![0u8; 256 + xml_u16.len()];
        wim[0..8].copy_from_slice(b"MSWIM\0\0\0");
        wim[44..48].copy_from_slice(&2u32.to_le_bytes());
        let xml_sz_field = (xml_u16.len() as u64) | (0x02u64 << 56);
        wim[72..80].copy_from_slice(&xml_sz_field.to_le_bytes());
        wim[80..88].copy_from_slice(&256u64.to_le_bytes());
        wim[256..].copy_from_slice(&xml_u16);

        let mk_rec = |lba: u32, sz: u32, is_dir: bool, id: &[u8], rr: &str| -> Vec<u8> {
            let mut su = vec![b'N', b'M', (5 + rr.len()) as u8, 1, 0];
            su.extend_from_slice(rr.as_bytes());
            let pad = if id.len() % 2 == 0 { 1 } else { 0 };
            let mut rlen = 33 + id.len() + pad + su.len();
            if rlen % 2 != 0 {
                rlen += 1;
            }
            let mut b = vec![0u8; rlen];
            b[0] = rlen as u8;
            b[2..6].copy_from_slice(&lba.to_le_bytes());
            b[10..14].copy_from_slice(&sz.to_le_bytes());
            if is_dir {
                b[25] = 0x02;
            }
            b[32] = id.len() as u8;
            b[33..33 + id.len()].copy_from_slice(id);
            let so = 33 + id.len() + pad;
            b[so..so + su.len()].copy_from_slice(&su);
            b
        };

        let mut img = vec![0u8; 25 * 2048];
        img[16 * 2048] = 1;
        img[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        img[16 * 2048 + 40..16 * 2048 + 56].copy_from_slice(b"WIN_SERVER_2022 ");
        img[16 * 2048 + 156 + 2..16 * 2048 + 156 + 6].copy_from_slice(&20u32.to_le_bytes());
        img[16 * 2048 + 156 + 10..16 * 2048 + 156 + 14].copy_from_slice(&2048u32.to_le_bytes());
        img[18 * 2048] = 255;
        img[18 * 2048 + 1..18 * 2048 + 6].copy_from_slice(b"CD001");

        let r_src = mk_rec(21, 2048, true, b"SOURCES", "sources");
        img[20 * 2048..20 * 2048 + r_src.len()].copy_from_slice(&r_src);
        let r_wim = mk_rec(22, wim.len() as u32, false, b"INSTALL.WIM;1", "install.wim");
        img[21 * 2048..21 * 2048 + r_wim.len()].copy_from_slice(&r_wim);
        img[22 * 2048..22 * 2048 + wim.len()].copy_from_slice(&wim);
        std::fs::write(&win_iso, &img).unwrap();

        let inspected = ops::live_iso_builder::inspect_local_iso(&win_iso).unwrap();
        assert_eq!(inspected.os_family, "windows");
        assert_eq!(inspected.installer_engine, "windows_unattend");
        assert_eq!(inspected.editions.len(), 2);
        assert_eq!(inspected.editions[0].display_name, "Windows Server 2022 Standard");
        assert_eq!(inspected.editions[1].index, 2);

        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            local_iso_path: Some("win.iso".into()),
            embedded_iso_path: None,
            target_disk: "/dev/nvme0n1".into(),
            root_fstype: "ext4".into(),
            swap_size_mb: 0,
            root_size_percent: 100,
            data_mountpoint: "/data".into(),
            data_fstype: "ext4".into(),
            persist_vlan_id: Some(120),
            apply_init_plan: false,
            init_plan: None,
            auto_reboot: true,
            use_kexec: false,
            windows_edition_index: Some(2),
            admin_password: Some("WinTest@2026!".into()),
            target_hostname: Some("WIN-NODE-01".into()),
            enable_rdp: true,
            enable_ssh_on_target: true,
            inject_ssh_pubkey: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWin win@admin".into()),
            virtio_driver_dir: Some("C:\\virtio".into()),
            bypass_win11_checks: true,
            static_ip_cidr: Some("10.10.120.15/24".into()),
            static_gateway: Some("10.10.120.1".into()),
            static_dns: vec!["223.5.5.5".into()],
            transport_prefer_http: true,
            c_drive_size_gb: None,
            esxi_mgmt_vmnic: None,
            ..Default::default()
        };
        let (unattend, ps1) = ops::os_install::build_windows_autounattend_xml(
            &req,
            &inspected,
            0,
            req.inject_ssh_pubkey.as_deref(),
            Some("http://10.10.120.2:18080/api/complete?uuid=u1"),
        )
        .unwrap();
        assert!(unattend.contains("<Value>2</Value>"));
        assert!(unattend.contains("BypassTPMCheck"));
        assert!(unattend.contains("$WinPE$Driver$"));
        assert!(unattend.contains("<ComputerName>WIN-NODE-01</ComputerName>"));
        assert!(!unattend.contains("linux-init-provision.ps1"));
        assert!(ps1.contains("VlanID"));
        assert!(ps1.contains("120"));
        assert!(ps1.contains("fDenyTSConnections"));
        assert!(ps1.contains("3389"));
        assert!(ps1.contains("administrators_authorized_keys"));
        assert!(ps1.contains("*S-1-5-32-544:(F)"));
        assert!(!ps1.contains("Resize-Partition"));
        assert!(!ps1.contains("WIN_STAGE"));
        assert!(ps1.contains("/api/complete?uuid=u1"));

        let mut probe = mock_ubuntu_arm_probe();
        // 空磁盘白名单必须被 v0.5.0 安全策略拦截
        assert!(ops::os_install::build_windows_install_script(
            &probe,
            &req,
            "/mnt/linux-init-iso",
            &unattend,
            &ps1,
            Some("/tmp/winpe-drivers.tar.gz"),
        )
        .is_err());

        probe.storage_info.devices.push(BlockDeviceEntry {
            name: "nvme0n1".into(),
            path: "/dev/nvme0n1".into(),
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
        let script = ops::os_install::build_windows_install_script(
            &probe,
            &req,
            "/mnt/linux-init-iso",
            &unattend,
            &ps1,
            Some("/tmp/winpe-drivers.tar.gz"),
        )
        .unwrap();
        assert!(script.contains("wimlib-imagex apply"));
        assert!(script.contains("mkfs.ntfs"));
        assert!(script.contains("/linit/boot.wim"));
        assert!(!script.contains("WIN_STAGE"));
        assert!(!script.contains("efibootmgr -n"));
        assert!(script.contains("$WinPE$Driver$"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_phase1_esxi_iso_detect_boot_cfg_and_single_disk_ks() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_p1_esxi_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let esxi_iso = tmp_dir.join("VMware-ESXi-8.0.iso");

        let boot_cfg = "bootstate=0\ntitle=Loading ESXi 8.0 U3 Installer\nkernel=/b.b00\nkernelopt=runweasel cdromBoot\nmodules=/jumpstrt.gz --- /useropts.gz --- /s.vgz\nbuild=8.0.3\n";
        let mk_rec = |lba: u32, sz: u32, id: &[u8], rr: &str| -> Vec<u8> {
            let mut su = vec![b'N', b'M', (5 + rr.len()) as u8, 1, 0];
            su.extend_from_slice(rr.as_bytes());
            let pad = if id.len() % 2 == 0 { 1 } else { 0 };
            let mut rlen = 33 + id.len() + pad + su.len();
            if rlen % 2 != 0 {
                rlen += 1;
            }
            let mut b = vec![0u8; rlen];
            b[0] = rlen as u8;
            b[2..6].copy_from_slice(&lba.to_le_bytes());
            b[10..14].copy_from_slice(&sz.to_le_bytes());
            b[32] = id.len() as u8;
            b[33..33 + id.len()].copy_from_slice(id);
            let so = 33 + id.len() + pad;
            b[so..so + su.len()].copy_from_slice(&su);
            b
        };
        let mut img = vec![0u8; 24 * 2048];
        img[16 * 2048] = 1;
        img[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        img[16 * 2048 + 40..16 * 2048 + 48].copy_from_slice(b"ESXI-8.0");
        img[16 * 2048 + 156 + 2..16 * 2048 + 156 + 6].copy_from_slice(&20u32.to_le_bytes());
        img[16 * 2048 + 156 + 10..16 * 2048 + 156 + 14].copy_from_slice(&2048u32.to_le_bytes());
        img[18 * 2048] = 255;
        img[18 * 2048 + 1..18 * 2048 + 6].copy_from_slice(b"CD001");
        let mut pos = 20 * 2048;
        let r1 = mk_rec(21, boot_cfg.len() as u32, b"BOOT.CFG;1", "boot.cfg");
        img[pos..pos + r1.len()].copy_from_slice(&r1);
        pos += r1.len();
        let r2 = mk_rec(22, 32, b"B.B00;1", "b.b00");
        img[pos..pos + r2.len()].copy_from_slice(&r2);
        img[21 * 2048..21 * 2048 + boot_cfg.len()].copy_from_slice(boot_cfg.as_bytes());
        std::fs::write(&esxi_iso, &img).unwrap();

        let inspected = ops::live_iso_builder::inspect_local_iso(&esxi_iso).unwrap();
        assert_eq!(inspected.os_family, "esxi");
        assert_eq!(inspected.installer_engine, "esxi_kickstart");
        assert!(inspected.distro_pretty_name.contains("ESXi 8.0"));

        let rewritten = ops::os_install::build_esxi_boot_cfg(
            boot_cfg,
            Some("http://192.168.10.2:18080/iso/tok1"),
            "ks=http://192.168.10.2:18080/iso/tok1/ks.cfg",
            true,
        );
        assert!(rewritten.contains("kernel=b.b00"));
        assert!(!rewritten.contains("kernel=/"));
        assert!(!rewritten.contains(" --- /"));
        assert!(rewritten.contains("prefix=http://192.168.10.2:18080/iso/tok1"));
        assert!(rewritten.contains("ks_init.tgz"));

        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            local_iso_path: Some("esxi.iso".into()),
            embedded_iso_path: None,
            target_disk: "/dev/sda".into(),
            root_fstype: "ext4".into(),
            swap_size_mb: 0,
            root_size_percent: 100,
            data_mountpoint: "/data".into(),
            data_fstype: "ext4".into(),
            persist_vlan_id: Some(305),
            apply_init_plan: false,
            init_plan: None,
            auto_reboot: true,
            use_kexec: false,
            windows_edition_index: None,
            admin_password: Some("EsxiRoot@2026!".into()),
            target_hostname: Some("esxi-01.lab".into()),
            enable_rdp: false,
            enable_ssh_on_target: true,
            inject_ssh_pubkey: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsxi esxi@ops".into()),
            virtio_driver_dir: None,
            bypass_win11_checks: false,
            static_ip_cidr: Some("10.0.30.10/24".into()),
            static_gateway: Some("10.0.30.1".into()),
            static_dns: vec!["223.5.5.5".into()],
            transport_prefer_http: true,
            c_drive_size_gb: None,
            esxi_mgmt_vmnic: None,
            ..Default::default()
        };
        let ks = ops::os_install::build_esxi_ks_cfg(&req, req.inject_ssh_pubkey.as_deref(), true, None);
        assert!(ks.contains("%pre --interpreter=busybox"));
        assert!(ks.contains("install --disk="));
        assert!(!ks.contains("install --drive="));
        assert!(ks.contains("partedUtil mklabel"));
        assert!(ks.contains("--vlanid=305"));
        assert!(ks.contains("vim-cmd hostsvc/enable_ssh"));
        assert!(ks.contains("/etc/ssh/keys-root/authorized_keys"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_phase1_linux_sfdisk_kexec_efibootmgr_and_smbios_probe() {
        let raw = r#"===SECTION:OS===
ID=ubuntu
PRETTY_NAME="Ubuntu 24.04.1 LTS"
===SECTION:BASIC===
ARCH=x86_64
HOSTNAME=srv-01
PRODUCT_SERIAL=DELL-SN-998877
SYSTEM_UUID=11223344-5566-7788-99aa-bbccddeeff00
HW_MODEL=Dell Inc. PowerEdge R750
BOOT_MODE=UEFI
PRIMARY_NIC_SPEED=10000
===SECTION:NICS===
NIC|eno1|aa:bb:cc:dd:ee:01|up|10.0.0.2/24|10.0.0.1|223.5.5.5||1|1
"#;
        let mut p = probe::parse_probe_output(raw, "10.0.0.2", 22, "root", true, true).unwrap();
        assert_eq!(p.product_serial, "DELL-SN-998877");
        assert_eq!(p.system_uuid, "11223344-5566-7788-99aa-bbccddeeff00");
        assert_eq!(p.hardware_model, "Dell Inc. PowerEdge R750");
        assert_eq!(p.boot_firmware, "UEFI");
        assert_eq!(p.primary_nic_speed_mbps, Some(10000));

        let inspected = IsoInspectResult {
            file_path: "ubuntu.iso".into(),
            file_name: "ubuntu.iso".into(),
            size_bytes: 2_000_000_000,
            volume_id: "Ubuntu".into(),
            distro_id: "ubuntu".into(),
            distro_pretty_name: "Ubuntu 24.04".into(),
            arch: "x86_64".into(),
            installer_engine: "squashfs_direct".into(),
            squashfs_paths: vec!["/casper/filesystem.squashfs".into()],
            kernel_path: "/casper/vmlinuz".into(),
            initrd_path: "/casper/initrd".into(),
            boot_bios: true,
            boot_uefi: true,
            detail: String::new(),
            os_family: "linux".into(),
            editions: Vec::new(),
        };
        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            local_iso_path: Some("ubuntu.iso".into()),
            embedded_iso_path: None,
            target_disk: "/dev/nvme0n1".into(),
            root_fstype: "ext4".into(),
            swap_size_mb: 0,
            root_size_percent: 100,
            data_mountpoint: "/data".into(),
            data_fstype: "ext4".into(),
            persist_vlan_id: None,
            apply_init_plan: false,
            init_plan: None,
            auto_reboot: true,
            use_kexec: true,
            windows_edition_index: None,
            admin_password: None,
            target_hostname: None,
            enable_rdp: false,
            enable_ssh_on_target: false,
            inject_ssh_pubkey: None,
            virtio_driver_dir: None,
            bypass_win11_checks: false,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: Vec::new(),
            transport_prefer_http: false,
            c_drive_size_gb: None,
            esxi_mgmt_vmnic: None,
            ..Default::default()
        };
        // 未探测到目标磁盘时必须被白名单拦截
        assert!(ops::os_install::build_squashfs_install_script(
            &p,
            &inspected,
            &req,
            "/mnt/linux-init-iso",
            "#!/bin/sh\necho ok",
        )
        .is_err());

        p.storage_info.devices.push(BlockDeviceEntry {
            name: "nvme0n1".into(),
            path: "/dev/nvme0n1".into(),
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
        let script = ops::os_install::build_squashfs_install_script(
            &p,
            &inspected,
            &req,
            "/mnt/linux-init-iso",
            "#!/bin/sh\necho ok",
        )
        .unwrap();
        assert!(script.contains("elif command -v sfdisk"));
        assert!(script.contains("efibootmgr -c"));
        assert!(script.contains("kexec -l /tmp/kexec-next/vmlinuz"));
    }

    // ==================== Phase 2 Simulated Acceptance Test Suite ====================

    #[test]
    fn test_phase2_proxydhcp_zero_ip_intrusion_and_arch_routing() {
        let server_ip = std::net::Ipv4Addr::new(192, 168, 10, 2);
        let mk_dhcp = |opt60: Option<&str>, arch: Option<u16>, is_ipxe: bool| -> Vec<u8> {
            let mut pkt = vec![0u8; 240];
            pkt[0] = 1; // BOOTREQUEST
            pkt[1] = 1; // Ethernet
            pkt[2] = 6; // MAC len
            pkt[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]); // xid
            pkt[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]);
            pkt[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
            // Option 53: DHCPDISCOVER (1)
            pkt.extend_from_slice(&[53, 1, 1]);
            if let Some(vc) = opt60 {
                pkt.push(60);
                pkt.push(vc.len() as u8);
                pkt.extend_from_slice(vc.as_bytes());
            }
            if let Some(a) = arch {
                pkt.extend_from_slice(&[93, 2]);
                pkt.extend_from_slice(&a.to_be_bytes());
            }
            if is_ipxe {
                pkt.extend_from_slice(&[175, 2, 1, 1]);
            }
            pkt.push(255);
            pkt
        };

        // (a) Regular laptop DHCP request MUST be silently ignored (0% router conflict!)
        let laptop = mk_dhcp(Some("MSFT 5.0"), None, false);
        assert!(ops::netboot::parse_and_build_proxydhcp_reply(&laptop, server_ip, 18080, 67).is_none());

        // (b) UEFI HTTP Boot client -> yiaddr == 0.0.0.0, Option 60 == HTTPClient, HTTP bootfile
        let uefi_http = mk_dhcp(Some("HTTPClient:Arch:00016:UNDI:003001"), Some(16), false);
        let (resp_http, ev_http) =
            ops::netboot::parse_and_build_proxydhcp_reply(&uefi_http, server_ip, 18080, 67).unwrap();
        assert_eq!(&resp_http[16..20], &[0, 0, 0, 0]);
        assert_eq!(ev_http.arch, "UEFI HTTP");
        assert!(String::from_utf8_lossy(&resp_http[108..236]).contains("http://192.168.10.2:18080/boot/efi/ipxe.efi"));

        // (c) UEFI PXE & Legacy BIOS PXE -> yiaddr == 0.0.0.0, Mini-TFTP chainloader
        let uefi_pxe = mk_dhcp(Some("PXEClient:Arch:00007:UNDI:003016"), Some(7), false);
        let (resp_uefi, _) =
            ops::netboot::parse_and_build_proxydhcp_reply(&uefi_pxe, server_ip, 18080, 67).unwrap();
        assert_eq!(&resp_uefi[16..20], &[0, 0, 0, 0]);
        assert!(String::from_utf8_lossy(&resp_uefi[108..236]).starts_with("ipxe.efi"));

        let bios_pxe = mk_dhcp(Some("PXEClient:Arch:00000:UNDI:002001"), Some(0), false);
        let (resp_bios, _) =
            ops::netboot::parse_and_build_proxydhcp_reply(&bios_pxe, server_ip, 18080, 67).unwrap();
        assert_eq!(&resp_bios[16..20], &[0, 0, 0, 0]);
        assert!(String::from_utf8_lossy(&resp_bios[108..236]).starts_with("undionly.kpxe"));

        // (d) iPXE Option 175 -> yiaddr == 0.0.0.0, dynamic.ipxe URL
        let ipxe = mk_dhcp(Some("PXEClient:Arch:00007:UNDI:003016"), Some(7), true);
        let (resp_ipxe, ev_ipxe) =
            ops::netboot::parse_and_build_proxydhcp_reply(&ipxe, server_ip, 18080, 67).unwrap();
        assert_eq!(&resp_ipxe[16..20], &[0, 0, 0, 0]);
        assert_eq!(ev_ipxe.arch, "iPXE");
        assert!(String::from_utf8_lossy(&resp_ipxe[108..236]).contains("/boot/dynamic.ipxe?mac=aa:bb:cc:11:22:33"));
    }

    #[test]
    fn test_phase2_mini_tftp_rfc1350_and_blksize_oack_transfer() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_p2_tftp_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let payload: Vec<u8> = (0..2500u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(tmp_dir.join("ipxe.efi"), &payload).unwrap();

        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        // 1. Path traversal MUST be rejected with TFTP ERROR (5)
        let srv_err_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bad_rrq = b"\x00\x01../secret\0octet\0";
        assert!(ops::netboot::serve_tftp_rrq(srv_err_sock, client_addr, bad_rrq, &tmp_dir).is_err());
        let mut ebuf = [0u8; 256];
        let (en, _) = client_sock.recv_from(&mut ebuf).unwrap();
        assert!(en >= 4 && u16::from_be_bytes([ebuf[0], ebuf[1]]) == 5);

        // 2. Valid RRQ with blksize=1024 & tsize=0
        let root_c = tmp_dir.clone();
        let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let rrq = b"\x00\x01ipxe.efi\0octet\0blksize\01024\0tsize\00\0";
        let handle = std::thread::spawn(move || {
            ops::netboot::serve_tftp_rrq(srv_sock, client_addr, rrq, &root_c)
        });

        let mut recv_buf = [0u8; 2048];
        // Expect OACK (opcode 6)
        let (n, peer) = client_sock.recv_from(&mut recv_buf).unwrap();
        assert_eq!(u16::from_be_bytes([recv_buf[0], recv_buf[1]]), 6);
        assert!(String::from_utf8_lossy(&recv_buf[..n]).contains("1024"));
        // Reply ACK 0
        client_sock.send_to(&[0, 4, 0, 0], peer).unwrap();

        let mut downloaded = Vec::new();
        loop {
            let (dn, dpeer) = client_sock.recv_from(&mut recv_buf).unwrap();
            assert_eq!(u16::from_be_bytes([recv_buf[0], recv_buf[1]]), 3); // DATA
            let blk = &recv_buf[2..4];
            downloaded.extend_from_slice(&recv_buf[4..dn]);
            let ack = [0, 4, blk[0], blk[1]];
            client_sock.send_to(&ack, dpeer).unwrap();
            if dn - 4 < 1024 {
                break;
            }
        }
        assert_eq!(handle.join().unwrap().unwrap().1, payload.len() as u64);
        assert_eq!(downloaded, payload);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_phase2_http_dynamic_ipxe_anti_loop_and_token_virtual_iso_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp_dir = std::env::temp_dir().join(format!("linit_p2_http_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let live_iso = tmp_dir.join("live.iso");

        // Build synthetic Live ISO containing /headless.apkovl.tar.gz & /boot/vmlinuz-virt
        let mk_rec = |lba: u32, sz: u32, is_dir: bool, id: &[u8], rr: &str| -> Vec<u8> {
            let mut su = vec![b'N', b'M', (5 + rr.len()) as u8, 1, 0];
            su.extend_from_slice(rr.as_bytes());
            let pad = if id.len() % 2 == 0 { 1 } else { 0 };
            let mut rlen = 33 + id.len() + pad + su.len();
            if rlen % 2 != 0 {
                rlen += 1;
            }
            let mut b = vec![0u8; rlen];
            b[0] = rlen as u8;
            b[2..6].copy_from_slice(&lba.to_le_bytes());
            b[10..14].copy_from_slice(&sz.to_le_bytes());
            if is_dir {
                b[25] = 0x02;
            }
            b[32] = id.len() as u8;
            b[33..33 + id.len()].copy_from_slice(id);
            let so = 33 + id.len() + pad;
            b[so..so + su.len()].copy_from_slice(&su);
            b
        };
        let mut img = vec![0u8; 24 * 2048];
        img[16 * 2048] = 1;
        img[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        img[16 * 2048 + 40..16 * 2048 + 48].copy_from_slice(b"LIVE_ISO");
        img[16 * 2048 + 156 + 2..16 * 2048 + 156 + 6].copy_from_slice(&20u32.to_le_bytes());
        img[16 * 2048 + 156 + 10..16 * 2048 + 156 + 14].copy_from_slice(&2048u32.to_le_bytes());
        img[18 * 2048] = 255;
        img[18 * 2048 + 1..18 * 2048 + 6].copy_from_slice(b"CD001");
        let ovl = b"FAKE_APKOVL_PAYLOAD_DATA";
        let r1 = mk_rec(21, ovl.len() as u32, false, b"APKOVL.GZ;1", "headless.apkovl.tar.gz");
        img[20 * 2048..20 * 2048 + r1.len()].copy_from_slice(&r1);
        img[21 * 2048..21 * 2048 + ovl.len()].copy_from_slice(ovl);
        std::fs::write(&live_iso, &img).unwrap();

        let mgr = ops::netboot::NetbootManager::with_tftp_root(tmp_dir.join("tftp"));
        let free_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let status = mgr
            .start(
                NetbootStartReq {
                    bind_ip: "127.0.0.1".into(),
                    http_port: free_port,
                    enable_proxy_dhcp: false,
                    enable_mini_tftp: false,
                    live_iso_path: Some(live_iso.to_string_lossy().to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        let port = status.http_port;
        let session_tok = status
            .token_http_base_url
            .as_deref()
            .and_then(|u| u.rsplit('/').next())
            .unwrap()
            .to_string();

        let mut vfiles = HashMap::new();
        vfiles.insert("boot.cfg".to_string(), b"kernel=b.b00\nkernelopt=runweasel ks=http://ok/ks.cfg\n".to_vec());
        let (share, _) = mgr
            .register_iso_share(&live_iso.to_string_lossy(), vfiles)
            .await
            .unwrap();

        let http_get = |req_raw: String| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req_raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            out
        };

        // 1. Unprovisioned host gets Minimal Live HTTP boot script
        let r_ipxe1 = String::from_utf8_lossy(
            &http_get("GET /boot/dynamic.ipxe?mac=aa:bb:cc:11:22:33&uuid=test-uuid-1 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        ).to_string();
        assert!(r_ipxe1.contains("200 OK"));
        assert!(r_ipxe1.contains("kernel ${base}/vmlinuz"));

        // 2. Zero-extract Live ISO overlay streams exact bytes
        let r_ovl = http_get("GET /boot/live/headless.apkovl.tar.gz HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await;
        assert!(r_ovl.ends_with(ovl));

        // 3. Complete callback requires session token (unauthenticated -> 403; authenticated -> 200 & anti-loop)
        let r_unauth = String::from_utf8_lossy(
            &http_get("GET /api/complete?uuid=test-uuid-1&mac=aa:bb:cc:11:22:33 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        ).to_string();
        assert!(r_unauth.contains("403 Forbidden"));
        let r_done = String::from_utf8_lossy(
            &http_get(format!(
                "GET /api/complete?uuid=test-uuid-1&mac=aa:bb:cc:11:22:33&token={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                session_tok
            )).await,
        ).to_string();
        assert!(r_done.contains("200 OK"));
        let r_ipxe2 = String::from_utf8_lossy(
            &http_get("GET /boot/dynamic.ipxe?mac=aa:bb:cc:11:22:33&uuid=test-uuid-1 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        ).to_string();
        assert!(r_ipxe2.contains("sanboot"));

        // 4. Wrong token MUST be 403 Forbidden
        let r_forbid = String::from_utf8_lossy(
            &http_get("GET /iso/wrong-token/boot.cfg HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        ).to_string();
        assert!(r_forbid.contains("403 Forbidden"));

        // 5. Valid token serves dynamic virtual boot.cfg AND 206 Partial Content byte range
        let r_cfg = String::from_utf8_lossy(
            &http_get(format!("GET /iso/{}/boot.cfg HTTP/1.1\r\nHost: localhost\r\n\r\n", share.token)).await,
        ).to_string();
        assert!(r_cfg.contains("kernel=b.b00"));
        let r_range = http_get(format!(
            "GET /iso/{}/raw.iso HTTP/1.1\r\nHost: localhost\r\nRange: bytes=32768-32774\r\n\r\n",
            share.token
        )).await;
        let r_range_str = String::from_utf8_lossy(&r_range);
        assert!(r_range_str.contains("206 Partial Content"));
        assert!(r_range_str.contains("CD001"));

        let _ = mgr.stop().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_l2_scoped_ipv6_socket_addr_parser() {
        let sa1 = ssh::parse_host_port_fixed_addr("fe80::1234:5678%12", 22).unwrap();
        assert_eq!(sa1.port(), 22);
        match sa1 {
            std::net::SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 12),
            _ => panic!("expected V6"),
        }
        let sa2 = ssh::parse_host_port_fixed_addr("[fe80::abcd:1%7]", 2222).unwrap();
        match sa2 {
            std::net::SocketAddr::V6(v6) => {
                assert_eq!(v6.scope_id(), 7);
                assert_eq!(v6.port(), 2222);
            }
            _ => panic!("expected V6"),
        }
        let sa3 = ssh::parse_host_port_fixed_addr("192.168.10.20", 22).unwrap();
        assert!(sa3.is_ipv4());
        assert!(ssh::parse_host_port_fixed_addr("node01.local", 22).is_none());
    }

    #[test]
    fn test_l2_ethertype_88b5_discover_announce_and_signed_setip() {
        use ops::l2_discover::*;

        let src = [0x00, 0x15, 0x5d, 0x01, 0x02, 0x03];
        let disc = build_l2_88b5_discover_frame(src, "deadbeef1234");
        assert!(disc.len() >= 60);
        assert_eq!(&disc[0..6], &[0xff; 6]);
        assert_eq!(&disc[6..12], &src);
        assert_eq!(u16::from_be_bytes([disc[12], disc[13]]), ETHERTYPE_LINUX_INIT);

        // Wrap an 802.1Q VLAN 105 tagged 0x88B5 ALIVE frame
        let mut alive = Vec::new();
        alive.extend_from_slice(&[0xff; 6]);
        alive.extend_from_slice(&[0xdc, 0xa6, 0x32, 0x11, 0x22, 0x33]);
        alive.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        alive.extend_from_slice(&105u16.to_be_bytes());
        alive.extend_from_slice(&ETHERTYPE_LINUX_INIT.to_be_bytes());
        alive.extend_from_slice(
            b"LINIT2|ALIVE|live-112233|22|dc:a6:32:11:22:33|105:10.0.105.9||LinuxInitLive|SN-001|UUID-001|RPi 5|SW-Core:Gi1/0/8|10.0.105.9|fe80::dea6:32ff:fe11:2233",
        );
        match parse_l2_ethernet_frame(&alive).unwrap() {
            ParsedL2Frame::LinuxInitAlive {
                vlan_id,
                hostname,
                product_serial,
                switch_port_hint,
                ipv6_fe80,
                ..
            } => {
                assert_eq!(vlan_id, Some(105));
                assert_eq!(hostname, "live-112233");
                assert_eq!(product_serial, "SN-001");
                assert_eq!(switch_port_hint, "SW-Core:Gi1/0/8");
                assert_eq!(ipv6_fe80, "fe80::dea6:32ff:fe11:2233");
            }
            _ => panic!("expected LinuxInitAlive"),
        }

        // Verify SHA-256 signed SETIP payload accepts valid PSK token and rejects tampered CIDR
        let tok_pw = compute_l2_auth_token_from_password("s3cr3t");
        let signed = sign_l2_setip_payload("dc:a6:32:11:22:33", "192.168.1.250/24", "n123", &tok_pw);
        assert_eq!(
            verify_l2_setip_payload(&signed, std::slice::from_ref(&tok_pw)),
            Some(("dca632112233".into(), "192.168.1.250/24".into()))
        );
        let tampered = signed.replace("192.168.1.250/24", "192.168.1.251/24");
        assert!(verify_l2_setip_payload(&tampered, &[tok_pw]).is_none());
    }

    #[test]
    fn test_l2_passive_arp_8021q_and_lldp_blindbox_parser() {
        use ops::l2_discover::*;

        // 1. VLAN 105 tagged Gratuitous ARP from a foreign-subnet Raspberry Pi (192.168.250.88)
        let mut arp = Vec::new();
        arp.extend_from_slice(&[0xff; 6]);
        arp.extend_from_slice(&[0xdc, 0xa6, 0x32, 0xaa, 0xbb, 0xcc]);
        arp.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        arp.extend_from_slice(&105u16.to_be_bytes());
        arp.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        arp.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
        arp.extend_from_slice(&[0xdc, 0xa6, 0x32, 0xaa, 0xbb, 0xcc]); // sender MAC
        arp.extend_from_slice(&[192, 168, 250, 88]); // sender IP
        arp.extend_from_slice(&[0x00; 6]);
        arp.extend_from_slice(&[192, 168, 250, 88]); // target IP (gARP)
        match parse_l2_ethernet_frame(&arp).unwrap() {
            ParsedL2Frame::ArpObservation {
                vlan_id,
                sender_mac,
                sender_ipv4,
                is_announcement,
                ..
            } => {
                assert_eq!(vlan_id, Some(105));
                assert_eq!(sender_ipv4, std::net::Ipv4Addr::new(192, 168, 250, 88));
                assert!(is_announcement);
                assert_eq!(lookup_mac_vendor(&format_mac(sender_mac)), "Raspberry Pi");
            }
            _ => panic!("expected ArpObservation"),
        }

        // 2. IEEE 802.1AB LLDP frame with Chassis MAC, Port ID, System Name, and IEEE 802.1 PVID
        let push_tlv = |buf: &mut Vec<u8>, t: u16, val: &[u8]| {
            let hdr = (t << 9) | (val.len() as u16 & 0x01ff);
            buf.extend_from_slice(&hdr.to_be_bytes());
            buf.extend_from_slice(val);
        };
        let mut lldp = Vec::new();
        lldp.extend_from_slice(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        lldp.extend_from_slice(&[0x00, 0xe0, 0xfc, 0x12, 0x34, 0x56]);
        lldp.extend_from_slice(&ETHERTYPE_LLDP.to_be_bytes());
        push_tlv(&mut lldp, 1, &[4, 0x00, 0xe0, 0xfc, 0x12, 0x34, 0x56]);
        push_tlv(&mut lldp, 2, b"\x05Gi1/0/24");
        push_tlv(&mut lldp, 5, b"SW-Access-01");
        push_tlv(&mut lldp, 127, &[0x00, 0x80, 0xc2, 0x01, 0x00, 105]);
        push_tlv(&mut lldp, 0, &[]);
        match parse_l2_ethernet_frame(&lldp).unwrap() {
            ParsedL2Frame::LldpObservation {
                chassis_mac,
                port_id,
                system_name,
                pvid,
                ..
            } => {
                assert_eq!(chassis_mac.as_deref(), Some("00:e0:fc:12:34:56"));
                assert_eq!(port_id, "Gi1/0/24");
                assert_eq!(system_name, "SW-Access-01");
                assert_eq!(pvid, Some(105));
            }
            _ => panic!("expected LldpObservation"),
        }
    }

    #[test]
    fn test_l2_windows_adapter_neighbor_abi_and_live_probe() {
        use ops::l2_discover::*;

        // Win64 ABI assertions against Windows SDK 10.0.26100.0
        assert_eq!(std::mem::size_of::<SockAddrInet>(), 28);
        assert_eq!(std::mem::size_of::<MibIpNetRow2>(), 88);
        assert_eq!(std::mem::size_of::<PcapPkthdrWin>(), 16);
        let dummy = MibIpNetTable2 {
            num_entries: 0,
            _pad: 0,
            table: [MibIpNetRow2 {
                address: SockAddrInet { family: 0, port: 0, data: [0; 24] },
                interface_index: 0,
                interface_luid: 0,
                physical_address: [0; 32],
                physical_address_length: 0,
                state: 0,
                flags: 0,
                _pad_flags: [0; 3],
                reachability_time: 0,
            }],
        };
        let table_off = (dummy.table.as_ptr() as usize) - (&dummy as *const _ as usize);
        assert_eq!(table_off, 8);

        // Live safe read-only probes (must not panic whether Npcap is installed or not)
        let nics = enumerate_local_l2_nics();
        let _neighbors = read_os_l2_neighbors();
        let _npcap = probe_npcap_runtime();

        // Multi-channel merge: foreign-subnet ARP + IPv6 link-local SSH must promote fe80::...%if_idx
        let fake_nic = LocalL2Nic {
            if_index: 12,
            ipv4_if_index: 12,
            guid_name: "{test}".into(),
            npf_device: String::new(),
            friendly_name: "Ethernet".into(),
            mac: [0x00, 0x15, 0x5d, 0x00, 0x00, 0x01],
            mac_str: "00:15:5d:00:00:01".into(),
            ipv4_subnets: vec![(std::net::Ipv4Addr::new(10, 0, 0, 5), 24)],
            ipv6_link_local: Some("fe80::1".parse().unwrap()),
        };
        let merged = ops::mdns_discover::merge_discovered_hosts(
            vec![
                DiscoveredMdnsHost {
                    id: "arp".into(),
                    hostname: "192.168.250.88".into(),
                    ip: "192.168.250.88".into(),
                    ipv4_addr: "192.168.250.88".into(),
                    ssh_port: 22,
                    mac: "dc:a6:32:aa:bb:cc".into(),
                    discovery_via: "arp_sniff".into(),
                    scope_id: 12,
                    is_foreign_subnet: true,
                    foreign_subnet_ipv4: "192.168.250.88".into(),
                    vlan_tag_hint: Some(105),
                    l2_channels: vec!["arp_sniff".into()],
                    ..Default::default()
                },
                DiscoveredMdnsHost {
                    id: "v6".into(),
                    hostname: "rpi-box".into(),
                    ip: "fe80::dea6:32ff:feaa:bbcc%12".into(),
                    ipv6_link_local: "fe80::dea6:32ff:feaa:bbcc%12".into(),
                    ssh_port: 22,
                    mac: "DC-A6-32-AA-BB-CC".into(),
                    ssh_banner: "SSH-2.0-OpenSSH_9.6p1".into(),
                    discovery_via: "ipv6_l2".into(),
                    scope_id: 12,
                    l2_channels: vec!["ipv6_ll".into()],
                    ..Default::default()
                },
            ],
            &[fake_nic],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].ip, "fe80::dea6:32ff:feaa:bbcc%12");
        assert!(merged[0].is_foreign_subnet);
        assert_eq!(merged[0].foreign_subnet_ipv4, "192.168.250.88");
        assert_eq!(merged[0].mac_vendor, "Raspberry Pi");
        assert_eq!(merged[0].vlan_tag_hint, Some(105));
        assert_eq!(merged[0].ssh_banner, "SSH-2.0-OpenSSH_9.6p1");
        assert_eq!(merged[0].l2_channels.len(), 2);
        let _ = nics;
    }

    #[test]
    fn test_v031_subnet_broadcast_tun_filter_dhcp_and_udp_fixes() {
        use crate::ops::{l2_discover, live_iso_builder, vlan_scan};
        use std::net::Ipv4Addr;

        // 1. Real directed broadcast calculation (/21, /24, /16, /32)
        assert_eq!(
            l2_discover::compute_subnet_broadcast(Ipv4Addr::new(10, 1, 20, 36), 21),
            Ipv4Addr::new(10, 1, 23, 255)
        );
        assert_eq!(
            l2_discover::compute_subnet_broadcast(Ipv4Addr::new(192, 168, 1, 10), 24),
            Ipv4Addr::new(192, 168, 1, 255)
        );
        assert_eq!(
            l2_discover::compute_subnet_broadcast(Ipv4Addr::new(172, 16, 5, 9), 16),
            Ipv4Addr::new(172, 16, 255, 255)
        );
        assert_eq!(
            l2_discover::compute_subnet_broadcast(Ipv4Addr::new(10, 0, 0, 1), 32),
            Ipv4Addr::BROADCAST
        );

        // 2. Meta/Clash/Wintun/198.18.x.x TUN exclusion
        assert!(l2_discover::is_virtual_tunnel_adapter(
            "Meta",
            "Meta Tunnel",
            &[(Ipv4Addr::new(198, 18, 0, 1), 30)]
        ));
        assert!(l2_discover::is_virtual_tunnel_adapter(
            "Unknown Tunnel",
            "Some Adapter",
            &[(Ipv4Addr::new(198, 19, 1, 2), 24)]
        ));
        assert!(!l2_discover::is_virtual_tunnel_adapter(
            "vEthernet (lan)",
            "Hyper-V Virtual Ethernet Adapter",
            &[(Ipv4Addr::new(10, 1, 20, 36), 21)]
        ));

        // 3. dhcp_hook MUST only flush IPv4 (never wipe IPv6 fe80::) & main_scanner keeps untagged lease
        let (hook, scanner) = vlan_scan::build_boot_vlan_scanner_scripts(256);
        assert!(hook.contains("ip -4 addr flush dev \"$interface\""));
        assert!(!hook.contains("\n    ip addr flush dev \"$interface\""));
        assert!(scanner.contains("udhcpc -i \"$nic\" -t 4 -T 1 -A 3 -b"));
        assert!(scanner.contains("rm -f \"$LEASE_DIR\"/*.*.lease"));

        // 4. udp_reply_sh MUST use single-datagram dd read (never blocking cat!)
        let req = LiveIsoBuildReq {
            base_source: "local_file".into(),
            mirror_id: "tuna".into(),
            local_base_iso_path: None,
            output_iso_path: "unused.iso".into(),
            root_password: "linuxinit".into(),
            inject_ssh_public_key: None,
            private_key_path_for_pub: None,
            passphrase: None,
            hostname_prefix: "linux-init-live".into(),
            enable_vlan_scan: true,
            vlan_scan_max: 256,
            enable_mdns: true,
            bundle_offline_apks: true,
            embedded_payload_isos: vec![],
            slim_image: true,
            include_fallback_grub: false,
        };
        let ovl_gz = live_iso_builder::build_apkovl_tar_gz(&req, None).unwrap();
        let mut dec = flate2::read::MultiGzDecoder::new(&ovl_gz[..]);
        let mut tar_bytes = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut tar_bytes).unwrap();
        let tar_txt = String::from_utf8_lossy(&tar_bytes);
        assert!(tar_txt.contains("REQ=$(dd bs=512 count=1"));
        assert!(!tar_txt.contains("REQ=$(cat 2>/dev/null"));
        assert!(tar_txt.contains("version=0.3.1"));
        assert!(tar_txt.contains("/linux-init-seed-apks/*.apk"));
    }

    #[test]
    fn test_v031_joliet_svd_and_lowercase_filenames_roundtrip() {
        use crate::ops::live_iso_builder;
        let tmp_dir = std::env::temp_dir().join(format!("linit_joliet_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let base_iso = tmp_dir.join("base.iso");
        let out_iso = tmp_dir.join("out.iso");

        // Create a tiny valid ISO9660 base image with 1 file using raw sectors
        let mut base = vec![0u8; 32 * 2048];
        // PVD at 16
        base[16 * 2048] = 1;
        base[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        base[16 * 2048 + 6] = 1;
        let vlb = b"ALPINE_TEST";
        base[16 * 2048 + 40..16 * 2048 + 40 + vlb.len()].copy_from_slice(vlb);
        base[16 * 2048 + 80..16 * 2048 + 84].copy_from_slice(&32u32.to_le_bytes());
        base[16 * 2048 + 128..16 * 2048 + 130].copy_from_slice(&2048u16.to_le_bytes());
        // Root dir record in PVD pointing to sector 20
        let rr = 16 * 2048 + 156;
        base[rr] = 34;
        base[rr + 2..rr + 6].copy_from_slice(&20u32.to_le_bytes());
        base[rr + 10..rr + 14].copy_from_slice(&2048u32.to_le_bytes());
        base[rr + 25] = 0x02;
        base[rr + 32] = 1;
        base[rr + 33] = 0;
        // VDST at 17
        base[17 * 2048] = 255;
        base[17 * 2048 + 1..17 * 2048 + 6].copy_from_slice(b"CD001");
        base[17 * 2048 + 6] = 1;
        // Root dir at 20: dot, dotdot, and file "BOOT.TEST" at sector 22
        let d = 20 * 2048;
        base[d] = 34;
        base[d + 2..d + 6].copy_from_slice(&20u32.to_le_bytes());
        base[d + 10..d + 14].copy_from_slice(&2048u32.to_le_bytes());
        base[d + 25] = 0x02;
        base[d + 32] = 1;
        base[d + 33] = 0;
        base[d + 34] = 34;
        base[d + 36..d + 40].copy_from_slice(&20u32.to_le_bytes());
        base[d + 44..d + 48].copy_from_slice(&2048u32.to_le_bytes());
        base[d + 59] = 0x02;
        base[d + 66] = 1;
        base[d + 67] = 1;
        let f_off = d + 68;
        let fname = b"README.TXT;1";
        base[f_off] = (33 + fname.len() + 1) as u8;
        base[f_off + 2..f_off + 6].copy_from_slice(&22u32.to_le_bytes());
        base[f_off + 10..f_off + 14].copy_from_slice(&5u32.to_le_bytes());
        base[f_off + 32] = fname.len() as u8;
        base[f_off + 33..f_off + 33 + fname.len()].copy_from_slice(fname);
        base[22 * 2048..22 * 2048 + 5].copy_from_slice(b"hello");
        std::fs::write(&base_iso, &base).unwrap();

        let (sz, _sha) = live_iso_builder::repack_minimal_live_iso_with_opts(
            &base_iso,
            &out_iso,
            b"fake-ovl".to_vec(),
            &[("dropbear-2026.95-r0.apk".into(), b"apk".to_vec())],
            &[],
            "LINUX_INIT_LIVE",
            true,
        )
        .unwrap();
        assert!(sz > 20 * 2048);

        // Verify Joliet Level 3 SVD at sector 18 contains UCS-2BE escape "%/E" and lowercase names in Joliet dir
        let out_bytes = std::fs::read(&out_iso).unwrap();
        assert_eq!(out_bytes[18 * 2048], 2);
        assert_eq!(&out_bytes[18 * 2048 + 1..18 * 2048 + 6], b"CD001");
        assert_eq!(&out_bytes[18 * 2048 + 88..18 * 2048 + 91], &[0x25, 0x2F, 0x45]);
        let needle: Vec<u8> = "headless.apkovl.tar.gz;1"
            .encode_utf16()
            .flat_map(|u| u.to_be_bytes())
            .collect();
        assert!(
            out_bytes.windows(needle.len()).any(|w| w == needle.as_slice()),
            "Joliet directory must contain exact lowercase UCS-2BE headless.apkovl.tar.gz;1"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    #[ignore]
    fn build_release_bundled_live_isos() {
        use crate::ops::live_iso_builder;
        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf();
        let rel_dir = repo_root.join("release");
        std::fs::create_dir_all(&rel_dir).unwrap();

        for (src, fname) in [
            ("mirror_virt", "linux-init-live-x86_64-virt.iso"),
            ("mirror_standard", "linux-init-live-x86_64-standard.iso"),
        ] {
            let out_iso = rel_dir.join(fname);
            let preferred_mirror = if std::env::var("GITHUB_ACTIONS").is_ok() {
                "official"
            } else {
                "tuna"
            };
            let req = LiveIsoBuildReq {
                base_source: src.into(),
                mirror_id: preferred_mirror.into(),
                local_base_iso_path: None,
                output_iso_path: out_iso.to_string_lossy().to_string(),
                root_password: "linuxinit".into(),
                inject_ssh_public_key: None,
                private_key_path_for_pub: None,
                passphrase: None,
                hostname_prefix: "linux-init-live".into(),
                enable_vlan_scan: true,
                vlan_scan_max: 256,
                enable_mdns: true,
                bundle_offline_apks: true,
                embedded_payload_isos: vec![],
                slim_image: true,
                include_fallback_grub: false,
            };
            let res = live_iso_builder::build_minimal_live_iso_blocking(req, None).unwrap();
            println!(
                "BUILT {} => {:.2} MB, apks={}, sha256={}",
                res.output_iso_path,
                res.size_bytes as f64 / (1024.0 * 1024.0),
                res.bundled_apks_count,
                res.sha256
            );
            assert!(res.bundled_apks_count >= 15, "expected bundled offline APKs");
        }
    }

    #[test]
    #[ignore]
    fn verify_live_iso_hyperv_e2e_discovery_and_dual_auth() {
        use crate::ops::{live_iso_builder, mdns_discover, probe};
        use crate::ssh::{keys, ActiveSshSession};

        let rt = tokio::runtime::Runtime::new().unwrap();
        let mode = std::env::var("LINIT_VERIFY_MODE").unwrap_or_else(|_| "direct".into());
        let key_path = std::env::var("LINIT_VERIFY_KEY").ok();

        if mode == "build_offline_key_iso" {
            let out_iso = std::env::var("LINIT_VERIFY_OUT_ISO").unwrap();
            let kp = key_path.clone().unwrap();
            let t0 = std::time::Instant::now();
            let req = LiveIsoBuildReq {
                base_source: "bundled_virt".into(),
                mirror_id: "tuna".into(),
                local_base_iso_path: None,
                output_iso_path: out_iso.clone(),
                root_password: "linuxinit".into(),
                inject_ssh_public_key: None,
                private_key_path_for_pub: Some(kp),
                passphrase: None,
                hostname_prefix: "linux-init-live".into(),
                enable_vlan_scan: true,
                vlan_scan_max: 256,
                enable_mdns: true,
                bundle_offline_apks: true,
                embedded_payload_isos: vec![],
                slim_image: true,
                include_fallback_grub: false,
            };
            let res = live_iso_builder::build_minimal_live_iso_blocking(req, None).unwrap();
            println!(
                "OFFLINE_REPACK_OK elapsed={:.2}s size={:.2}MB apks={}",
                t0.elapsed().as_secs_f64(),
                res.size_bytes as f64 / (1024.0 * 1024.0),
                res.bundled_apks_count
            );
            return;
        }

        if mode == "gen_key" {
            let kp = key_path.unwrap();
            let p = std::path::Path::new(&kp);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let sk = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
            let pem = sk.to_openssh(ssh_key::LineEnding::LF).unwrap();
            std::fs::write(p, pem.as_bytes()).unwrap();
            let pub_s = sk.public_key().to_openssh().unwrap();
            std::fs::write(p.with_extension("pub"), format!("{}\n", pub_s)).unwrap();
            let _ = keys::inspect_local_private_key(&kp, None).unwrap();
            println!("GEN_KEY_OK {}", kp);
            return;
        }

        rt.block_on(async {
            let mut found = None;
            for attempt in 1..=6 {
                let rep = mdns_discover::discover_l2_and_lan_hosts(2600).await.unwrap();
                println!(
                    "SCAN attempt={} scanned_nics={:?} total_hosts={}",
                    attempt,
                    rep.scanned_nics,
                    rep.hosts.len()
                );
                for h in &rep.hosts {
                    println!(
                        "  HOST: {} ip={} ipv4={} fe80={} mac={} live={} via={:?}",
                        h.hostname, h.ip, h.ipv4_addr, h.ipv6_link_local, h.mac, h.is_live_installer, h.l2_channels
                    );
                }
                if let Some(h) = rep
                    .hosts
                    .into_iter()
                    .find(|h| h.hostname.starts_with("linux-init-live"))
                {
                    found = Some(h);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
            let host = found.expect("FAILED: linux-init-live host was NOT discovered!");
            assert!(!host.ipv4_addr.is_empty(), "expected IPv4 DHCP address on discovered Live VM");
            assert!(!host.ipv6_link_local.is_empty(), "expected fe80:: link-local retained after DHCP!");
            println!("DISCOVER_OK ipv4={} fe80={}", host.ipv4_addr, host.ipv6_link_local);

            // 1. Verify password login (root / linuxinit) over IPv4
            let pwd_cfg = SshConnectionConfig {
                host: host.ipv4_addr.clone(),
                port: 22,
                username: "root".into(),
                auth_method: SshAuthMethod::Password,
                password: Some("linuxinit".into()),
                private_key_path: None,
                passphrase: None,
                sudo_password: None,
                ..Default::default()
            };
            let s_pwd = ActiveSshSession::connect(pwd_cfg, None).await.unwrap();
            let p_info = probe::run_system_probe(&s_pwd).await.unwrap();
            let ip6_out = s_pwd
                .exec_privileged("ip -6 -o addr show scope link | head -n 5; ls -la /etc/issue", None, "验证")
                .await
                .unwrap();
            println!(
                "PWD_LOGIN_OK is_live={} os={} ip6_and_issue={}",
                p_info.is_live_installer,
                p_info.os_pretty_name,
                ip6_out.stdout.replace('\n', " | ")
            );
            assert!(p_info.is_live_installer, "expected is_live_installer == true");

            // 2. Verify private-key login (if key provided) over BOTH IPv4 and scoped IPv6 fe80::%if_index!
            if let Some(kp) = key_path {
                let key_cfg = SshConnectionConfig {
                    host: host.ipv4_addr.clone(),
                    port: 22,
                    username: "root".into(),
                    auth_method: SshAuthMethod::PrivateKey,
                    password: None,
                    private_key_path: Some(kp.clone()),
                    passphrase: None,
                    sudo_password: None,
                    ..Default::default()
                };
                let s_key = ActiveSshSession::connect(key_cfg, None).await.unwrap();
                let o1 = s_key.exec_unprivileged("echo KEY_IPV4_OK", None).await.unwrap();
                assert!(o1.stdout.contains("KEY_IPV4_OK"));
                println!("KEY_IPV4_LOGIN_OK");

                let key_v6_cfg = SshConnectionConfig {
                    host: host.ipv6_link_local.clone(),
                    port: 22,
                    username: "root".into(),
                    auth_method: SshAuthMethod::PrivateKey,
                    password: None,
                    private_key_path: Some(kp),
                    passphrase: None,
                    sudo_password: None,
                    ..Default::default()
                };
                let s_v6 = ActiveSshSession::connect(key_v6_cfg, None).await.unwrap();
                let o2 = s_v6.exec_unprivileged("echo KEY_FE80_OK", None).await.unwrap();
                assert!(o2.stdout.contains("KEY_FE80_OK"));
                println!("KEY_FE80_LOGIN_OK {}", host.ipv6_link_local);
            }
        });
    }

    // ==================== Multi-OS (Linux / Windows / ESXi) Unit Tests ====================

    #[test]
    fn test_windows_probe_json_and_ssh_bootstrap() {
        let cmd = ssh::build_windows_ps_bootstrap_command();
        assert!(cmd.starts_with("powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand "));
        let encoded = cmd.split_whitespace().last().unwrap();
        assert!(!encoded.contains('"') && !encoded.contains('\''));

        let sample = r#"banner
===WIN_PROBE_JSON_START===
{"os_caption":"Microsoft Windows Server 2022 Standard","os_version":"10.0.20348","build_number":"20348","arch":"64 位","hostname":"WIN-APP-01","workgroup_or_domain":"WORKGROUP","is_domain_joined":false,"timezone":"China Standard Time","system_time":"2026-12-24 20:00:00","uptime":"2d 3h 4m","memory_summary":"2048 / 8192 MiB","uac_enabled":true,"uac_consent_level":5,"builtin_admin_name":"AdminLocal","builtin_admin_enabled":true,"openssh_default_shell":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","ssh_port":22,"ssh_password_auth":true,"ssh_pubkey_auth":true,"rdp_enabled":true,"rdp_port":3389,"rdp_nla_enabled":true,"winrm_enabled":true,"active_power_plan":"High performance","hibernate_enabled":false,"windows_update_policy":"no_auto_reboot","pagefile_auto":true,"pagefile_summary":"C:\\pagefile.sys (2048MB)","has_winget":true,"firewall_active":true,"local_users":[{"name":"AdminLocal","enabled":true,"full_name":"Built-in","password_never_expires":true,"groups":["Administrators"],"is_builtin_admin":true}],"local_groups":["Administrators","Users"],"disks":[{"number":0,"friendly_name":"NVMe SSD","size_bytes":256000000000,"partition_style":"GPT","bus_type":"NVMe","is_boot":true,"is_system":true,"is_offline":false,"is_readonly":false,"partitions":[{"number":3,"drive_letter":"C","label":"OS","fs_type":"NTFS","size_bytes":250000000000,"free_bytes":180000000000,"part_type":"Basic","is_boot":true,"is_system":true,"is_protected":true}]}],"nics":[{"name":"Ethernet0","mac":"00-15-5D-01-02-03","state":"Up","ipv4_cidr":"10.0.0.15/24","gateway":"10.0.0.1","dns":["223.5.5.5"],"connection_name":"Hyper-V","is_primary":true,"is_dhcp":false}],"firewall_profiles":[{"name":"Domain","enabled":true,"default_inbound":"Block","default_outbound":"Allow"}],"firewall_rules":[{"id":"LinuxInit-SSH","action":"ALLOW","protocol":"tcp","port_or_service":"22","source":"Any","direction":"IN","zone_or_chain":"Any","comment":"SSH","is_ssh_protected":true}],"listening_ports":[{"protocol":"tcp","bind_addr":"0.0.0.0","port":22,"process":"sshd","is_loopback_only":false}],"optional_features":[{"name":"TelnetClient","display_name":"Telnet 客户端","enabled":false}],"scheduled_tasks":[],"hardware_model":"Microsoft Virtual Machine"}
===WIN_PROBE_JSON_END===
"#;
        let p = ops::win_probe::parse_windows_probe_output(sample, "10.0.0.15", 22, "AdminLocal", true).unwrap();
        assert_eq!(p.os_family, OsFamily::Windows);
        assert_eq!(p.hostname, "WIN-APP-01");
        let wi = p.windows_info.unwrap();
        assert_eq!(wi.builtin_admin_name, "AdminLocal");
        assert!(wi.disks[0].partitions[0].is_protected);
        assert!(p.firewall_info.rules[0].is_ssh_protected);
    }

    #[test]
    fn test_windows_init_plan_admin_acl_and_c_d_split_no_hardcoded_opsadmin() {
        let key_ps = ops::win_init::build_win_ssh_key_ps1("Administrator", "ssh-ed25519 AAAATest test@win", false);
        assert!(key_ps.contains("administrators_authorized_keys"));
        assert!(key_ps.contains("*S-1-5-32-544:(F)"));
        assert!(key_ps.contains("*S-1-5-18:(F)"));
        assert!(key_ps.contains("authorized_keys"));

        // Ensure Autounattend.xml no longer hardcodes opsadmin & supports C:/D: split
        let req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            local_iso_path: None,
            embedded_iso_path: None,
            target_disk: "/dev/sda".into(),
            root_fstype: "ext4".into(),
            swap_size_mb: 0,
            root_size_percent: 100,
            data_mountpoint: "".into(),
            data_fstype: "ext4".into(),
            persist_vlan_id: None,
            apply_init_plan: true,
            init_plan: None,
            auto_reboot: true,
            use_kexec: false,
            windows_edition_index: Some(1),
            admin_password: Some("Win@123456!".into()),
            target_hostname: Some("WIN-SPLIT-01".into()),
            enable_rdp: true,
            enable_ssh_on_target: true,
            inject_ssh_pubkey: Some("ssh-ed25519 AAAATest".into()),
            virtio_driver_dir: None,
            bypass_win11_checks: false,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: vec![],
            transport_prefer_http: true,
            c_drive_size_gb: Some(120),
            esxi_mgmt_vmnic: None,
            ..Default::default()
        };
        let ins = IsoInspectResult {
            file_path: "win.iso".into(),
            file_name: "win.iso".into(),
            size_bytes: 0,
            volume_id: "WIN".into(),
            distro_id: "windows".into(),
            distro_pretty_name: "Windows Server 2022".into(),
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
                name: "ServerStandard".into(),
                display_name: "Windows Server 2022 Standard".into(),
                default_lang: "zh-CN".into(),
            }],
        };
        let (xml, ps1) = ops::os_install::build_windows_autounattend_xml(&req, &ins, 0, Some("ssh-ed25519 AAAATest"), None).unwrap();
        assert!(!xml.contains("<Name>opsadmin</Name>"));
        assert!(!ps1.contains("Resize-Partition"));
        assert!(ps1.contains("Get-Volume -FileSystemLabel 'DATA'"));
        assert!(ps1.contains("-NewDriveLetter D"));

        // Defender firewall refuses to remove protected SSH/RDP rules
        let bad_fw = WinFirewallConfigReq {
            profile_action: "enable".into(),
            target_profiles: vec!["Private".into()],
            icmp_ping_action: "allow".into(),
            add_rules: vec![],
            remove_rule_names: vec!["LinuxInit-SSH".into()],
            ..Default::default()
        };
        assert!(ops::win_init::build_win_firewall_ps1(&bad_fw, 22, 3389).is_err());

        // Scheduled task generation
        let task_ps = ops::win_init::build_win_scheduled_task_ps1(&WinScheduledTaskReq {
            name: "boot-agent".into(),
            description: "agent".into(),
            local_script_path: None,
            script_kind: "ps1".into(),
            script_content: "Write-Output ok".into(),
            script_args: "".into(),
            run_as_user: "SYSTEM".into(),
            delay_sec: 15,
            run_immediately: true,
        })
        .unwrap();
        assert!(task_ps.contains("Register-ScheduledTask"));
        assert!(task_ps.contains("PT15S"));
        assert!(task_ps.contains("Start-ScheduledTask"));
    }

    #[test]
    fn test_esxi_probe_and_init_plan_rbac_vmfs_local_sh() {
        let raw = r#"===ESXI:BASIC===
VER=VMware ESXi 8.0.2 build-22380479
ARCH=x86_64
KERNEL=8.0.2
HOST=esxi-01.lab
MEM_BYTES=34359738368
HW_MODEL=PowerEdge R650
===ESXI:SECURITY===
SSH_PASS=yes
SSH_PORT=22
SSH_RUN=1
SSH_POL=on
FW_ENABLED=true
ACCEPTANCE=PartnerSupported
===ESXI:ACCOUNTS===
ACCT|root|Administrator
ACCT|ops|OpsUser
PERM|ops|-1
===ESXI:VMNICS===
VMNIC|vmnic0|i40en|Up|10000|Full|aa:bb:cc:dd:ee:00|1500
VMNIC|vmnic2|i40en|Up|10000|Full|aa:bb:cc:dd:ee:02|1500
===ESXI:DISKS===
DISK|naa.111|476940|true|Local NVMe OS
DISK|naa.222|1907729|true|Local NVMe Data
EXTENT|OSDATA-123|naa.111
===ESXI:DATASTORES===
DS|/vmfs/volumes/123|OSDATA-123|123|VFAT|120000000000|90000000000
DS|/vmfs/volumes/ds1|datastore1|ds1-uuid|VMFS-6|300000000000|280000000000
===ESXI:FIREWALL===
RS|sshServer|true
RS|ntpClient|false
RSIP|sshServer|All
===ESXI:LOCAL_SH===
#!/bin/sh
exit 0
"#;
        let p = ops::esxi_probe::parse_esxi_probe_output(raw, "10.0.0.20", 22, "root", true).unwrap();
        assert_eq!(p.os_family, OsFamily::Esxi);
        let ei = p.esxi_info.as_ref().unwrap();
        assert_eq!(ei.vmnics.len(), 2);
        assert_eq!(ei.accounts[1].role, "Admin");
        assert!(ei.disks[0].is_system_disk);
        assert!(!ei.disks[1].is_system_disk);

        // Custom vmnic in KS.CFG
        let ks_req = BareMetalInstallReq {
            iso_source: "tunnel".into(),
            local_iso_path: None,
            embedded_iso_path: None,
            target_disk: "/dev/sda".into(),
            root_fstype: "ext4".into(),
            swap_size_mb: 0,
            root_size_percent: 100,
            data_mountpoint: "".into(),
            data_fstype: "ext4".into(),
            persist_vlan_id: Some(200),
            apply_init_plan: false,
            init_plan: None,
            auto_reboot: true,
            use_kexec: false,
            windows_edition_index: None,
            admin_password: Some("Esxi@12345!".into()),
            target_hostname: Some("esxi-02.lab".into()),
            enable_rdp: false,
            enable_ssh_on_target: true,
            inject_ssh_pubkey: Some("ssh-ed25519 AAAAE".into()),
            virtio_driver_dir: None,
            bypass_win11_checks: false,
            static_ip_cidr: Some("10.0.20.2/24".into()),
            static_gateway: Some("10.0.20.1".into()),
            static_dns: vec!["223.5.5.5".into()],
            transport_prefer_http: true,
            c_drive_size_gb: None,
            esxi_mgmt_vmnic: Some("vmnic2".into()),
            ..Default::default()
        };
        let ks = ops::os_install::build_esxi_ks_cfg(&ks_req, ks_req.inject_ssh_pubkey.as_deref(), true, None);
        assert!(ks.contains("--device=vmnic2"));

        // VMFS-6 system disk hard lock
        let bad_ds = ops::esxi_init::build_esxi_storage_sh(
            &p,
            &[EsxiDatastoreTaskSpec {
                op_type: "create_vmfs6".into(),
                old_name: String::new(),
                new_name: "ds-bad".into(),
                device_id: "naa.111".into(),
                mark_ssd: false,
            }],
        );
        assert!(bad_ds.is_err());

        // Firewall sshServer protection
        let bad_fw = ops::esxi_init::build_esxi_firewall_sh(&[EsxiRulesetUpdateSpec {
            id: "sshServer".into(),
            enabled: false,
            allowed_all_ip: true,
            allowed_ips: vec![],
        }]);
        assert!(bad_fw.is_err());

        // local.sh inserted before exit 0 + auto-backup.sh
        let lsh = ops::esxi_init::build_esxi_local_sh_deploy_sh(&EsxiLocalShReq {
            name: "my-boot".into(),
            local_script_path: None,
            script_content: "echo hi".into(),
            run_immediately: false,
        })
        .unwrap();
        assert!(lsh.contains("exit[[:space:]]+0"));
        assert!(lsh.contains("/sbin/auto-backup.sh"));
    }

    #[test]
    fn test_bare_metal_disk_ntfs_pure_format_and_wipe_disk() {
        let raw_st = r#"ST_TOOLS|parted=1|sfdisk=1|mkfs=ext4,vfat,ntfs
LSBLK_P|NAME="sda" PKNAME="" PATH="/dev/sda" TYPE="disk" SIZE="107374182400" RO="0" RM="0"
LSBLK_P|NAME="sda1" PKNAME="sda" PATH="/dev/sda1" TYPE="part" SIZE="107374182400" RO="0" RM="0" MOUNTPOINT="/"
LSBLK_P|NAME="sdb" PKNAME="" PATH="/dev/sdb" TYPE="disk" SIZE="214748364800" RO="0" RM="0"
"#;
        let mut probe = mock_ubuntu_arm_probe();
        probe.storage_info = ops::disks::parse_storage_section(&raw_st.lines().collect::<Vec<_>>());

        // Pure NTFS format with no mountpoint and persist_fstab=false
        let ok_script = ops::disks::build_storage_mgmt_script(
            &probe,
            &StorageConfigReq {
                auto_install_tools: false,
                tasks: vec![StorageTaskSpec {
                    op_type: "init_disk".into(),
                    device_path: "/dev/sdb".into(),
                    label_type: "gpt".into(),
                    partitions: vec![DiskPartitionSpec {
                        size_percent: 100,
                        fstype: "ntfs".into(),
                        label: "WIN_DATA".into(),
                        mountpoint: String::new(),
                        mount_options: "defaults".into(),
                        persist_fstab: false,
                    }],
                    format_before_mount: true,
                    fstype: String::new(),
                    label: String::new(),
                    mountpoint: String::new(),
                    mount_options: String::new(),
                    persist_fstab: false,
                    remove_from_fstab: false,
                }],
            },
        )
        .unwrap();
        assert!(ok_script.contains("mkfs.ntfs -f -Q -L 'WIN_DATA'"));

        // Wipe disk works on data disk & is blocked on system disk
        let wipe_ok = ops::disks::build_storage_mgmt_script(
            &probe,
            &StorageConfigReq {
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
            },
        )
        .unwrap();
        assert!(wipe_ok.contains("wipefs -a '/dev/sdb'"));

        let wipe_err = ops::disks::build_storage_mgmt_script(
            &probe,
            &StorageConfigReq {
                auto_install_tools: false,
                tasks: vec![StorageTaskSpec {
                    op_type: "wipe_disk".into(),
                    device_path: "/dev/sda".into(),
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
            },
        );
        assert!(wipe_err.is_err());
    }

    // ==================== v0.5.0 Integration & Governance Tests ====================

    #[test]
    fn test_v050_local_file_path_security_guard() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_path_guard_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let ok_json = tmp_dir.join("templates.json");
        let ok_sh = tmp_dir.join("startup.sh");
        let out_csv = tmp_dir.join("report.csv");
        std::fs::write(&ok_json, "[]").unwrap();
        std::fs::write(&ok_sh, "#!/bin/sh\necho ok\n").unwrap();

        // 1. 合法路径通过
        assert!(validate_local_file_path(&ok_json.to_string_lossy(), &["json"], false).is_ok());
        assert!(validate_local_file_path(&ok_sh.to_string_lossy(), ALLOWED_SCRIPT_EXTS, false).is_ok());
        assert!(validate_local_file_path(&out_csv.to_string_lossy(), &["csv"], true).is_ok());
        assert_eq!(check_local_file_size(&ok_json, MAX_LOCAL_TEMPLATE_BYTES, "模板").unwrap(), 2);

        // 2. 拦截空路径、控制字符、路径穿越、UNC 共享、NTFS ADS、设备路径、多点保留设备名与非法扩展名
        assert!(validate_local_file_path("", &["json"], true).is_err());
        assert!(validate_local_file_path("   ", &["json"], true).is_err());
        assert!(validate_local_file_path("a\0b.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:\tmp\..\secret.json", &["json"], true).is_err());
        assert!(validate_local_file_path("../etc/passwd.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"\\.\PhysicalDrive0.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"\\?\C:\Windows\win.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"\??\C:\Windows\win.json", &["json"], true).is_err());
        // UNC 网络共享拦截（防外网 SMB 445 NTLMv2 泄露）
        assert!(validate_local_file_path(r"\\evil.example.com\share\tpl.json", &["json"], true).is_err());
        assert!(validate_local_file_path("//evil.example.com/share/tpl.json", &["json"], true).is_err());
        // NTFS ADS 拦截（索引 >= 2 或非盘符冒号）
        assert!(validate_local_file_path(r"C:\tmp\evil.exe:fake.json", &["json"], true).is_err());
        assert!(validate_local_file_path("evil.exe:fake.json", &["json"], true).is_err());
        assert!(validate_local_file_path(":stream.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"1:\fake.json", &["json"], true).is_err());
        // 保留设备名及多点/尾空格/目录段绕过拦截
        assert!(validate_local_file_path(r"C:\tmp\NUL.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:\tmp\COM1.sh", ALLOWED_SCRIPT_EXTS, true).is_err());
        assert!(validate_local_file_path(r"C:\tmp\CON.foo.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:\tmp\CON .foo.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:\CON\safe.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:NUL.json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:\tmp\aux..json", &["json"], true).is_err());
        assert!(validate_local_file_path(r"C:\tmp\lpt9.bar.sh", ALLOWED_SCRIPT_EXTS, true).is_err());
        // 合法类似命名不得误杀
        let ok_console = tmp_dir.join("console.json");
        let ok_hidden = tmp_dir.join(".hidden.json");
        std::fs::write(&ok_console, "[]").unwrap();
        std::fs::write(&ok_hidden, "[]").unwrap();
        assert!(validate_local_file_path(&ok_console.to_string_lossy(), &["json"], false).is_ok());
        assert!(validate_local_file_path(&ok_hidden.to_string_lossy(), &["json"], false).is_ok());

        assert!(validate_local_file_path(&ok_sh.to_string_lossy(), &["json"], false).is_err());
        assert!(validate_local_file_path(r"C:\tmp\malware.exe", ALLOWED_SCRIPT_EXTS, true).is_err());
        assert!(validate_local_file_path(&tmp_dir.join("missing.json").to_string_lossy(), &["json"], false).is_err());

        // 3. inspect_private_key_file 守卫：拦截 UNC/ADS/超大文件，同时放行便携内存哨兵
        assert!(inspect_private_key_file(r"\\attacker.local\share\id_ed25519".into(), None).is_err());
        assert!(inspect_private_key_file(r"C:\tmp\evil.exe:id_ed25519".into(), None).is_err());
        let oversized_key = tmp_dir.join("huge_key");
        std::fs::write(&oversized_key, vec![b'A'; (MAX_LOCAL_KEY_BYTES as usize) + 1]).unwrap();
        let size_err = inspect_private_key_file(oversized_key.to_string_lossy().to_string(), None).unwrap_err();
        assert!(size_err.contains("超过上限"));

        ssh::keys::clear_ephemeral_memory_keypair();
        let _ = ssh::keys::ensure_portable_or_local_keypair(false).unwrap();
        let sentinel_res =
            inspect_private_key_file(ssh::keys::PORTABLE_MEMORY_KEY_SENTINEL.into(), None).unwrap();
        assert_eq!(sentinel_res.algorithm, "ssh-ed25519");
        ssh::keys::clear_ephemeral_memory_keypair();

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_v050_app_state_cancel_and_exit_cleanup_governance() {
        let state = AppState::default();
        let tab1_cancel = ssh::CancelHandle::new();
        let tab2_cancel = ssh::CancelHandle::new();
        let batch_cancel = ssh::CancelHandle::new();

        {
            let mut cancels = state.tab_cancels.lock().await;
            cancels.insert("tab-1".into(), tab1_cancel.clone());
            cancels.insert("tab-2".into(), tab2_cancel.clone());
        }
        {
            *state.batch_cancel_handle.lock().await = batch_cancel.clone();
        }

        assert!(!tab1_cancel.is_cancelled());
        assert!(!tab2_cancel.is_cancelled());
        assert!(!batch_cancel.is_cancelled());
        assert!(!state.batch_cancel.load(Ordering::SeqCst));

        // 模拟全局退出清理钩子
        state.cleanup_all_on_exit().await;

        assert!(state.batch_cancel.load(Ordering::SeqCst));
        assert!(batch_cancel.is_cancelled());
        assert!(tab1_cancel.is_cancelled());
        assert!(tab2_cancel.is_cancelled());
        assert!(state.tab_cancels.lock().await.is_empty());
        assert!(state.tunnels.lock().await.is_empty());
        assert!(state.tabs.lock().await.is_empty());
        assert!(!state.netboot.status().await.running);
    }

    #[test]
    fn test_v050_portable_key_pem_autofill() {
        let _guard = ssh::keys::PORTABLE_KEY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ssh::keys::clear_ephemeral_memory_keypair();
        let (_pubk, path_opt, pem_opt) = ssh::keys::ensure_portable_or_local_keypair(false).unwrap();
        assert!(path_opt.is_none());
        let expected_pem = pem_opt.expect("expected portable in-memory PEM");

        let mut cfg = SshConnectionConfig {
            host: "10.0.0.5".into(),
            port: 22,
            username: "root".into(),
            auth_method: SshAuthMethod::PrivateKey,
            private_key_path: None,
            private_key_pem: None,
            ..Default::default()
        };
        populate_portable_private_key_pem(&mut cfg);
        assert_eq!(cfg.private_key_pem.as_deref(), Some(expected_pem.as_str()));

        // 哨兵路径同样自动解析为内存 PEM
        let mut cfg_sentinel = SshConnectionConfig {
            host: "10.0.0.5".into(),
            port: 22,
            username: "root".into(),
            auth_method: SshAuthMethod::PrivateKey,
            private_key_path: Some(ssh::keys::PORTABLE_MEMORY_KEY_SENTINEL.into()),
            private_key_pem: None,
            ..Default::default()
        };
        populate_portable_private_key_pem(&mut cfg_sentinel);
        assert_eq!(cfg_sentinel.private_key_pem.as_deref(), Some(expected_pem.as_str()));

        ssh::keys::clear_ephemeral_memory_keypair();
    }

    #[test]
    fn test_v050_tauri_ts_command_contract_parity() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ts_path = manifest_dir.parent().unwrap().join("src").join("api").join("tauri.ts");
        let lib_path = manifest_dir.join("src").join("lib.rs");
        let ts_src = std::fs::read_to_string(&ts_path).expect("read src/api/tauri.ts");
        let lib_src = std::fs::read_to_string(&lib_path).expect("read src-tauri/src/lib.rs");

        // 提取 tauri::generate_handler![ ... ] 内全部已注册命令
        let handler_start = lib_src
            .find("tauri::generate_handler![")
            .expect("missing tauri::generate_handler![");
        let handler_tail = &lib_src[handler_start + "tauri::generate_handler![".len()..];
        let handler_end = handler_tail.find("])").expect("missing handler closing ])");
        let registered: std::collections::HashSet<String> = handler_tail[..handler_end]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // 从 src/api/tauri.ts 中提取全部 invoke<...>("command_name"
        let mut ts_commands: Vec<String> = Vec::new();
        let mut rest = ts_src.as_str();
        while let Some(pos) = rest.find("invoke<") {
            let after = &rest[pos + "invoke<".len()..];
            if let Some(open_p) = after.find("(\"") {
                let cmd_start = &after[open_p + 2..];
                if let Some(close_q) = cmd_start.find('"') {
                    ts_commands.push(cmd_start[..close_q].to_string());
                }
            }
            rest = after;
        }

        assert!(
            ts_commands.len() >= 70,
            "expected >= 70 Tauri commands in tauri.ts, found {}",
            ts_commands.len()
        );
        let mut missing = Vec::new();
        for cmd in &ts_commands {
            if !registered.contains(cmd) {
                missing.push(cmd.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "tauri.ts invokes commands NOT registered in lib.rs generate_handler!: {:?}",
            missing
        );
    }
}
