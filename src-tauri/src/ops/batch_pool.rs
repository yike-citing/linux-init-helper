use crate::models::{
    default_rollback_secs, BatchConnectItem, BatchConnectResult, BatchHostItem, BatchHostLogEvent,
    BatchHostPingResult, BatchHostStatusEvent, BatchInitPlan, EsxiInitPlan, HostProbeInfo,
    HostnameConfigReq, IpConfigReq, MultiHostBatchReq, MultiHostBatchSummary, MultiTabBatchReq,
    MultiTabHostOverride, OsFamily, SshConnectionConfig, TabProgressEventPayload, WindowsInitPlan,
};
use crate::ops::{orchestrator, probe};
use crate::ssh::{
    emit_log, keys::generate_local_ssh_keypair, ActiveSshSession, BatchLogContext, CancelHandle,
    TabLogContext, BATCH_LOG_CTX, TAB_LOG_CTX,
};
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::Emitter;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, Semaphore};

#[derive(Clone)]
pub struct TabSessionEntry {
    pub session: Arc<ActiveSshSession>,
    pub probe: HostProbeInfo,
}

/// 多线程/异步并发探测批量主机队列的 TCP/SSH 连通性与协议 Banner (OpenSSH / Dropbear)
pub async fn ping_hosts_concurrent(
    hosts: Vec<BatchHostItem>,
    concurrency: usize,
) -> Vec<BatchHostPingResult> {
    let limit = concurrency.clamp(1, 32);
    let sem = Arc::new(Semaphore::new(limit));
    let mut handles = Vec::with_capacity(hosts.len());

    for (idx, item) in hosts.into_iter().enumerate() {
        let permit_sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            let started = Instant::now();
            match tokio::time::timeout(
                Duration::from_millis(2500),
                crate::ssh::connect_tcp_host_port(&item.host, item.port),
            )
            .await
            {
                Ok(Ok(mut stream)) => {
                    let ms = started.elapsed().as_millis() as u64;
                    let mut buf = [0u8; 256];
                    let banner = match tokio::time::timeout(
                        Duration::from_millis(1500),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            String::from_utf8_lossy(&buf[..n]).trim().to_string()
                        }
                        _ => "TCP 可达 (未读取到 SSH Banner)".to_string(),
                    };
                    (
                        idx,
                        BatchHostPingResult {
                            id: item.id,
                            host: item.host,
                            port: item.port,
                            reachable: true,
                            latency_ms: Some(ms),
                            ssh_banner: banner,
                        },
                    )
                }
                Ok(Err(e)) => (
                    idx,
                    BatchHostPingResult {
                        id: item.id,
                        host: item.host,
                        port: item.port,
                        reachable: false,
                        latency_ms: None,
                        ssh_banner: format!("连接失败: {}", e),
                    },
                ),
                Err(_) => (
                    idx,
                    BatchHostPingResult {
                        id: item.id,
                        host: item.host,
                        port: item.port,
                        reachable: false,
                        latency_ms: None,
                        ssh_banner: "TCP 连接超时 (2.5s)".to_string(),
                    },
                ),
            }
        }));
    }

    let mut ordered = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            ordered.push(res);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, r)| r).collect()
}

fn extract_static_ip_from_cfg(enabled: bool, cfg_opt: Option<&IpConfigReq>) -> Option<String> {
    if !enabled {
        return None;
    }
    let ip_cfg = cfg_opt?;
    if !ip_cfg.mode.trim().eq_ignore_ascii_case("static") {
        return None;
    }
    let raw_cidr = ip_cfg.ipv4_cidr.as_deref()?.trim();
    if raw_cidr.is_empty() {
        return None;
    }
    let ip_only = raw_cidr.split('/').next().unwrap_or(raw_cidr).trim();
    if ip_only.is_empty() {
        None
    } else {
        Some(ip_only.to_string())
    }
}

/// 按目标主机真实 `os_family` 精准抽取对应生态已启用的静态 IP（避免未激活生态残留配置触发误报）
pub fn extract_plan_static_ip_for_os_family(
    plan: &BatchInitPlan,
    os_family: OsFamily,
) -> Option<(&'static str, String)> {
    match os_family {
        OsFamily::Linux => extract_static_ip_from_cfg(plan.enable_ip_change, plan.ip_config.as_ref())
            .map(|ip| ("Linux", ip)),
        OsFamily::Windows => plan
            .windows_plan
            .as_ref()
            .and_then(|wp| extract_static_ip_from_cfg(wp.enable_ip_change, wp.ip_config.as_ref()))
            .map(|ip| ("Windows", ip)),
        OsFamily::Esxi => plan
            .esxi_plan
            .as_ref()
            .and_then(|ep| extract_static_ip_from_cfg(ep.enable_ip_change, ep.ip_config.as_ref()))
            .map(|ip| ("ESXi", ip)),
    }
}

/// 从单个初始化计划中提取所有已启用的静态 IP（完整覆盖 Linux / Windows / ESXi 三生态）
pub fn extract_plan_static_ips(plan: &BatchInitPlan) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for fam in [OsFamily::Linux, OsFamily::Windows, OsFamily::Esxi] {
        if let Some(pair) = extract_plan_static_ip_for_os_family(plan, fam) {
            out.push(pair);
        }
    }
    out
}

/// 按目标主机真实 `os_family`（Linux / Windows / ESXi）将单机差异化覆写完整合并入执行计划：
/// - 覆盖主机名、静态 IP、网关、DNS、VLAN、网卡/VMkernel 名、共享 SSH 公钥与目标用户名；
/// - 致命撞 IP 硬保护：若该主机未显式指定目标静态 IP，强制关闭三生态的 `enable_ip_change`，严防多台主机被刷成同一个静态 IP！
pub fn apply_host_overrides_to_plan(
    base_plan: &BatchInitPlan,
    host_probe: &HostProbeInfo,
    item: &BatchHostItem,
) -> BatchInitPlan {
    let ov = MultiTabHostOverride {
        tab_id: item.id.clone(),
        hostname: item.target_hostname.clone(),
        static_ip_cidr: item.target_static_ip.clone(),
        gateway: item.target_gateway.clone(),
        dns_servers: item.target_dns_servers.clone(),
        vlan_id: item.target_vlan_id,
        nic_name: item.target_nic_name.clone(),
    };
    apply_multi_tab_override_to_plan(
        base_plan,
        host_probe,
        &ov,
        item.username.trim(),
        item.host.trim(),
    )
}

/// 将 `MultiTabHostOverride` 按目标主机 `os_family` 安全合并进三生态执行计划（纯函数，便于多标签与批量队列复用及单元测试）
pub fn apply_multi_tab_override_to_plan(
    base_plan: &BatchInitPlan,
    host_probe: &HostProbeInfo,
    ov: &MultiTabHostOverride,
    login_username: &str,
    host_label: &str,
) -> BatchInitPlan {
    let mut host_plan = base_plan.clone();
    let th_clean = ov
        .hostname
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let tip_clean = ov
        .static_ip_cidr
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let nic_override = ov
        .nic_name
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let primary_nic = host_probe
        .nics
        .iter()
        .find(|n| n.is_primary)
        .or_else(|| host_probe.nics.first());

    let resolved_gw = ov
        .gateway
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            primary_nic
                .map(|n| n.gateway.clone())
                .filter(|s| !s.is_empty())
        });

    let ov_dns_clean: Option<Vec<String>> = ov
        .dns_servers
        .as_ref()
        .map(|list| {
            list.iter()
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());

    let resolved_dns = ov_dns_clean
        .clone()
        .or_else(|| {
            primary_nic
                .map(|n| n.dns.clone())
                .filter(|d| !d.is_empty())
        })
        .unwrap_or_else(|| vec!["223.5.5.5".into(), "119.29.29.29".into()]);

    let shared_alias = |prefix: &str| -> String {
        th_clean
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{}-{}", prefix, host_label.replace(['.', ':'], "-")))
    };

    match host_probe.os_family {
        OsFamily::Windows => {
            host_plan.enable_ip_change = false;
            let wp = host_plan
                .windows_plan
                .get_or_insert_with(WindowsInitPlan::default);

            if let Some(th) = th_clean {
                wp.enable_computer_name = true;
                wp.computer_name = th.to_string();
            }

            if let Some(tip) = tip_clean {
                let prev_ip = wp.ip_config.as_ref().or(base_plan.ip_config.as_ref());
                let nic_name = nic_override
                    .map(|s| s.to_string())
                    .or_else(|| {
                        prev_ip
                            .map(|c| c.nic_name.trim().to_string())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| "auto".to_string());
                let vlan_id = ov.vlan_id.or_else(|| prev_ip.and_then(|c| c.vlan_id));
                let rb_secs = prev_ip
                    .map(|c| c.rollback_timeout_secs)
                    .unwrap_or_else(default_rollback_secs);
                wp.enable_ip_change = true;
                wp.ip_config = Some(IpConfigReq {
                    nic_name,
                    connection_name: None,
                    mode: "static".to_string(),
                    ipv4_cidr: Some(tip.to_string()),
                    gateway: resolved_gw,
                    dns_servers: resolved_dns,
                    vlan_id,
                    rollback_timeout_secs: rb_secs,
                });
            } else {
                let is_dhcp = wp
                    .ip_config
                    .as_ref()
                    .map(|c| c.mode.trim().eq_ignore_ascii_case("dhcp"))
                    .unwrap_or(false);
                if is_dhcp {
                    if let Some(cfg) = wp.ip_config.as_mut() {
                        if let Some(vid) = ov.vlan_id {
                            cfg.vlan_id = Some(vid);
                        }
                        if let Some(ref dns) = ov_dns_clean {
                            cfg.dns_servers = dns.clone();
                        }
                        if let Some(nic) = nic_override {
                            cfg.nic_name = nic.to_string();
                        }
                    }
                } else {
                    // 严防多台 Windows 主机共用模板静态 IP 导致撞 IP 断网！
                    wp.enable_ip_change = false;
                }
            }

            // 若顶层配置了共享 SSH 公钥但 Windows 子计划未单独配置，则自动透传共享公钥
            if !wp.enable_ssh_key && base_plan.enable_ssh_key && base_plan.ssh_key.is_some() {
                wp.enable_ssh_key = true;
                wp.ssh_key = base_plan.ssh_key.clone();
            }
            if wp.enable_ssh_key {
                if let Some(sk) = &mut wp.ssh_key {
                    if sk.target_username.trim().is_empty() && !login_username.is_empty() {
                        sk.target_username = login_username.to_string();
                    }
                    if sk.write_local_ssh_config {
                        sk.local_ssh_alias = Some(shared_alias("win"));
                    }
                }
            }
        }

        OsFamily::Esxi => {
            host_plan.enable_ip_change = false;
            let ep = host_plan
                .esxi_plan
                .get_or_insert_with(EsxiInitPlan::default);

            if let Some(th) = th_clean {
                ep.enable_hostname = true;
                ep.fqdn_hostname = th.to_string();
            }

            if let Some(tip) = tip_clean {
                let prev_ip = ep.ip_config.as_ref().or(base_plan.ip_config.as_ref());
                let nic_name = nic_override
                    .map(|s| s.to_string())
                    .or_else(|| {
                        prev_ip
                            .map(|c| c.nic_name.trim().to_string())
                            .filter(|s| !s.is_empty() && s != "auto")
                    })
                    .unwrap_or_else(|| "vmk0".to_string());
                let vlan_id = ov.vlan_id.or_else(|| prev_ip.and_then(|c| c.vlan_id));
                let rb_secs = prev_ip
                    .map(|c| c.rollback_timeout_secs)
                    .unwrap_or_else(default_rollback_secs);
                ep.enable_ip_change = true;
                ep.ip_config = Some(IpConfigReq {
                    nic_name,
                    connection_name: None,
                    mode: "static".to_string(),
                    ipv4_cidr: Some(tip.to_string()),
                    gateway: resolved_gw,
                    dns_servers: resolved_dns,
                    vlan_id,
                    rollback_timeout_secs: rb_secs,
                });
            } else {
                let is_dhcp = ep
                    .ip_config
                    .as_ref()
                    .map(|c| c.mode.trim().eq_ignore_ascii_case("dhcp"))
                    .unwrap_or(false);
                if is_dhcp {
                    if let Some(cfg) = ep.ip_config.as_mut() {
                        if let Some(vid) = ov.vlan_id {
                            cfg.vlan_id = Some(vid);
                        }
                        if let Some(ref dns) = ov_dns_clean {
                            cfg.dns_servers = dns.clone();
                        }
                        if let Some(nic) = nic_override {
                            cfg.nic_name = nic.to_string();
                        }
                    }
                } else {
                    // 严防多台 ESXi 主机共用模板静态 IP 导致撞 IP 断网！
                    ep.enable_ip_change = false;
                }
            }

            // 透传共享 SSH 公钥到 ESXi 子计划
            if !ep.enable_ssh_key && base_plan.enable_ssh_key && base_plan.ssh_key.is_some() {
                ep.enable_ssh_key = true;
                ep.ssh_key = base_plan.ssh_key.clone();
            }
            if ep.enable_ssh_key {
                if let Some(sk) = &mut ep.ssh_key {
                    if sk.target_username.trim().is_empty() {
                        sk.target_username = if login_username.is_empty() {
                            "root".to_string()
                        } else {
                            login_username.to_string()
                        };
                    }
                    if sk.write_local_ssh_config {
                        sk.local_ssh_alias = Some(shared_alias("esxi"));
                    }
                }
            }
        }

        OsFamily::Linux => {
            if let Some(wp) = &mut host_plan.windows_plan {
                wp.enable_ip_change = false;
            }
            if let Some(ep) = &mut host_plan.esxi_plan {
                ep.enable_ip_change = false;
            }

            if let Some(th) = th_clean {
                host_plan.enable_hostname = true;
                host_plan.hostname = Some(HostnameConfigReq {
                    new_hostname: th.to_string(),
                    update_hosts_file: true,
                    sync_dhcp_hostname: true,
                });
            }

            if let Some(tip) = tip_clean {
                let prev_ip = base_plan.ip_config.as_ref();
                let nic_name = nic_override
                    .map(|s| s.to_string())
                    .or_else(|| {
                        prev_ip
                            .map(|c| c.nic_name.trim().to_string())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| "auto".to_string());
                let vlan_id = ov.vlan_id.or_else(|| prev_ip.and_then(|c| c.vlan_id));
                let rb_secs = prev_ip
                    .map(|c| c.rollback_timeout_secs)
                    .unwrap_or_else(default_rollback_secs);
                host_plan.enable_ip_change = true;
                host_plan.ip_config = Some(IpConfigReq {
                    nic_name,
                    connection_name: prev_ip.and_then(|c| c.connection_name.clone()),
                    mode: "static".to_string(),
                    ipv4_cidr: Some(tip.to_string()),
                    gateway: resolved_gw,
                    dns_servers: resolved_dns,
                    vlan_id,
                    rollback_timeout_secs: rb_secs,
                });
            } else {
                let is_dhcp = host_plan
                    .ip_config
                    .as_ref()
                    .map(|c| c.mode.trim().eq_ignore_ascii_case("dhcp"))
                    .unwrap_or(false);
                if is_dhcp {
                    if let Some(cfg) = host_plan.ip_config.as_mut() {
                        if let Some(vid) = ov.vlan_id {
                            cfg.vlan_id = Some(vid);
                        }
                        if let Some(ref dns) = ov_dns_clean {
                            cfg.dns_servers = dns.clone();
                        }
                        if let Some(nic) = nic_override {
                            cfg.nic_name = nic.to_string();
                        }
                    }
                } else {
                    // 批量安全策略：若该行未显式指定目标静态 IP 且非 DHCP 模式，强制关闭 IP 变更，严防多台主机被刷成同一个静态 IP！
                    host_plan.enable_ip_change = false;
                }
            }

            if host_plan.enable_ssh_key {
                if let Some(sk) = &mut host_plan.ssh_key {
                    if sk.target_username.trim().is_empty() && !login_username.is_empty() {
                        sk.target_username = login_username.to_string();
                    }
                    if sk.write_local_ssh_config {
                        sk.local_ssh_alias = Some(shared_alias("linux"));
                    }
                }
            }
        }
    }

    host_plan
}

/// 批量前置预检：校验队列非空与各台主机目标静态 IP 是否存在冲突（纯逻辑函数，便于单元测试）
pub fn validate_batch_request(req: &MultiHostBatchReq) -> Result<(), String> {
    if req.hosts.is_empty() {
        return Err("批量任务主机队列为空，请先添加至少一台目标主机".to_string());
    }

    let mut seen_ips: HashMap<String, String> = HashMap::new();
    for item in &req.hosts {
        let host_clean = item.host.trim();
        if host_clean.is_empty() {
            return Err(format!("主机条目 '{}' 的目标 IP/域名不能为空", item.id));
        }
        if item.username.trim().is_empty() {
            return Err(format!("主机 '{}' 的登录账号不能为空", host_clean));
        }
        if let Some(raw_cidr) = &item.target_static_ip {
            let trimmed = raw_cidr.trim();
            if !trimmed.is_empty() {
                let ip_only = trimmed.split('/').next().unwrap_or(trimmed).trim().to_string();
                if let Some(prev_host) = seen_ips.insert(ip_only.clone(), host_clean.to_string()) {
                    return Err(format!(
                        "目标静态 IP 冲突：主机 '{}' 与 '{}' 都分配了相同的静态 IP '{}'！请修改后再执行。",
                        prev_host, host_clean, ip_only
                    ));
                }
            }
        }
    }

    Ok(())
}

/// 将旧式 `Arc<AtomicBool>` 取消标记桥接为可立即唤醒 `tokio::select!` 的 `CancelHandle`
fn spawn_atomic_cancel_bridge(
    cancel_flag: Arc<AtomicBool>,
    cancel_handle: CancelHandle,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if cancel_flag.load(Ordering::SeqCst) {
                cancel_handle.cancel();
                break;
            }
            if cancel_handle.is_cancelled() {
                cancel_flag.store(true, Ordering::SeqCst);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
}

fn emit_batch_status(app: &tauri::AppHandle, ev: &BatchHostStatusEvent) {
    let _ = app.emit("batch-host-status", ev.clone());
}

fn emit_batch_log(app: &tauri::AppHandle, id: &str, host: &str, level: &str, step: &str, msg: &str) {
    let _ = app.emit(
        "batch-host-log",
        BatchHostLogEvent {
            id: id.to_string(),
            host: host.to_string(),
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            step: step.to_string(),
            message: msg.to_string(),
        },
    );
}

/// 启动多线程并发批量初始化引擎（兼容旧 `Arc<AtomicBool>` 取消标记签名，内部桥接至 `CancelHandle` 实现毫秒级真取消）
pub async fn execute_multi_host_batch(
    req: MultiHostBatchReq,
    cancel_flag: Arc<AtomicBool>,
    app: tauri::AppHandle,
) -> Result<MultiHostBatchSummary, String> {
    cancel_flag.store(false, Ordering::SeqCst);
    let cancel_handle = CancelHandle::new();
    let bridge = spawn_atomic_cancel_bridge(cancel_flag, cancel_handle.clone());
    let res = execute_multi_host_batch_with_cancel(req, cancel_handle, app).await;
    bridge.abort();
    res
}

/// 启动多线程并发批量初始化引擎（基于 Tokio 多线程工作窃取池 + Semaphore 并发限流 + 全链路 `CancelHandle` 毫秒级取消）
pub async fn execute_multi_host_batch_with_cancel(
    req: MultiHostBatchReq,
    cancel: CancelHandle,
    app: tauri::AppHandle,
) -> Result<MultiHostBatchSummary, String> {
    validate_batch_request(&req)?;

    let batch_started = Instant::now();

    // 共享 SSH 密钥预生成：若任意生态勾选了“一键生成全新密钥对”，提前在主协程生成一次，避免并发写入文件竞争
    let mut base_plan = req.plan.clone();
    let mut shared_generated_key: Option<String> = None;
    let mut pregen_key = |sk: &mut crate::models::SshKeySetupReq, prefix: &str| -> Result<(), String> {
        if sk.auto_generate_key {
            let key_path = if let Some(existing) = &shared_generated_key {
                existing.clone()
            } else if crate::storage::is_portable_mode() {
                let (_pubk, _path_opt, _pem_opt) =
                    crate::ssh::keys::ensure_portable_or_local_keypair(false)
                        .map_err(|e| format!("便携模式预生成共享 SSH 密钥对失败: {}", e))?;
                let label = crate::ssh::keys::portable_key_sentinel_label().to_string();
                shared_generated_key = Some(label.clone());
                label
            } else {
                let generated = generate_local_ssh_keypair(
                    &sk.generate_algorithm,
                    sk.generate_key_name.as_deref(),
                    prefix,
                )
                .map_err(|e| format!("预生成共享 SSH 密钥对失败: {}", e))?;
                shared_generated_key = Some(generated.private_key_path.clone());
                generated.private_key_path
            };
            sk.auto_generate_key = false;
            sk.private_key_path = Some(key_path);
        }
        Ok(())
    };
    if base_plan.enable_ssh_key {
        if let Some(sk) = &mut base_plan.ssh_key {
            pregen_key(sk, "batch-linux-init")?;
        }
    }
    if let Some(wp) = &mut base_plan.windows_plan {
        if wp.enable_ssh_key {
            if let Some(sk) = &mut wp.ssh_key {
                pregen_key(sk, "batch-win-init")?;
            }
        }
    }
    if let Some(ep) = &mut base_plan.esxi_plan {
        if ep.enable_ssh_key {
            if let Some(sk) = &mut ep.ssh_key {
                pregen_key(sk, "batch-esxi-init")?;
            }
        }
    }

    let shared_plan = Arc::new(base_plan);
    let concurrency = req.concurrency.clamp(1, 32);
    let sem = Arc::new(Semaphore::new(concurrency));
    let continue_on_error = req.continue_on_error;

    // 预先给所有主机下发 queued 状态
    for item in &req.hosts {
        emit_batch_status(
            &app,
            &BatchHostStatusEvent {
                id: item.id.clone(),
                host: item.host.clone(),
                status: "queued".to_string(),
                current_step: 0,
                total_steps: 0,
                step_title: "排队等待并发工作槽位...".to_string(),
                detected_os: None,
                detected_soc: None,
                final_ip: None,
                final_hostname: None,
                duration_ms: 0,
                error: None,
            },
        );
    }

    let mut handles = Vec::with_capacity(req.hosts.len());
    for (idx, item) in req.hosts.into_iter().enumerate() {
        let permit_sem = sem.clone();
        let plan_arc = shared_plan.clone();
        let cancel_h = cancel.clone();
        let app_handle = app.clone();

        handles.push(tokio::spawn(async move {
            let _permit = tokio::select! {
                biased;
                _ = cancel_h.cancelled() => {
                    let ev = BatchHostStatusEvent {
                        id: item.id.clone(),
                        host: item.host.clone(),
                        status: "cancelled".into(),
                        current_step: 0,
                        total_steps: 0,
                        step_title: "已取消执行".into(),
                        detected_os: None,
                        detected_soc: None,
                        final_ip: None,
                        final_hostname: None,
                        duration_ms: 0,
                        error: Some("任务被用户或失败策略中止".into()),
                    };
                    emit_batch_status(&app_handle, &ev);
                    return (idx, ev);
                }
                p_res = permit_sem.acquire_owned() => match p_res {
                    Ok(p) => p,
                    Err(_) => {
                        return (
                            idx,
                            BatchHostStatusEvent {
                                id: item.id,
                                host: item.host,
                                status: "cancelled".into(),
                                current_step: 0,
                                total_steps: 0,
                                step_title: "任务调度器关闭".into(),
                                detected_os: None,
                                detected_soc: None,
                                final_ip: None,
                                final_hostname: None,
                                duration_ms: 0,
                                error: Some("工作槽位不可用".into()),
                            },
                        );
                    }
                }
            };

            if cancel_h.is_cancelled() {
                let ev = BatchHostStatusEvent {
                    id: item.id.clone(),
                    host: item.host.clone(),
                    status: "cancelled".into(),
                    current_step: 0,
                    total_steps: 0,
                    step_title: "已取消执行".into(),
                    detected_os: None,
                    detected_soc: None,
                    final_ip: None,
                    final_hostname: None,
                    duration_ms: 0,
                    error: Some("任务被用户或失败策略中止".into()),
                };
                emit_batch_status(&app_handle, &ev);
                return (idx, ev);
            }

            let host_started = Instant::now();
            let log_ctx = BatchLogContext {
                app: app_handle.clone(),
                host_id: item.id.clone(),
                host: item.host.clone(),
            };

            let ev = BATCH_LOG_CTX
                .scope(log_ctx, async {
                    run_single_batch_worker(
                        &item,
                        &plan_arc,
                        &cancel_h,
                        &app_handle,
                        host_started,
                    )
                    .await
                })
                .await;

            if ev.status == "failed" && !continue_on_error {
                cancel_h.cancel();
            }
            emit_batch_status(&app_handle, &ev);
            (idx, ev)
        }));
    }

    let mut ordered = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            ordered.push(r);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);

    let results: Vec<BatchHostStatusEvent> = ordered.into_iter().map(|(_, r)| r).collect();
    let total = results.len();
    let succeeded = results.iter().filter(|r| r.status == "success").count();
    let failed = results.iter().filter(|r| r.status == "failed").count();
    let cancelled = results.iter().filter(|r| r.status == "cancelled").count();

    Ok(MultiHostBatchSummary {
        total,
        succeeded,
        failed,
        cancelled,
        duration_ms: batch_started.elapsed().as_millis() as u64,
        results,
    })
}

async fn run_single_batch_worker(
    item: &BatchHostItem,
    base_plan: &BatchInitPlan,
    cancel: &CancelHandle,
    app: &tauri::AppHandle,
    started: Instant,
) -> BatchHostStatusEvent {
    let host_clean = item.host.trim().to_string();

    if cancel.is_cancelled() {
        return BatchHostStatusEvent {
            id: item.id.clone(),
            host: host_clean,
            status: "cancelled".into(),
            current_step: 0,
            total_steps: 0,
            step_title: "已取消执行".into(),
            detected_os: None,
            detected_soc: None,
            final_ip: None,
            final_hostname: None,
            duration_ms: started.elapsed().as_millis() as u64,
            error: Some("任务被用户或失败策略中止".into()),
        };
    }

    emit_batch_status(
        app,
        &BatchHostStatusEvent {
            id: item.id.clone(),
            host: host_clean.clone(),
            status: "probing".into(),
            current_step: 0,
            total_steps: 0,
            step_title: "正在建立 SSH 连接并探测 SoC / 发行版环境...".into(),
            detected_os: None,
            detected_soc: None,
            final_ip: None,
            final_hostname: None,
            duration_ms: started.elapsed().as_millis() as u64,
            error: None,
        },
    );

    let cfg = SshConnectionConfig {
        host: host_clean.clone(),
        port: item.port,
        username: item.username.trim().to_string(),
        auth_method: item.auth_method.clone(),
        password: item.password.clone(),
        private_key_path: item.private_key_path.clone(),
        private_key_pem: None,
        passphrase: item.passphrase.clone(),
        sudo_password: item.sudo_password.clone(),
    };

    let sess = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return BatchHostStatusEvent {
                id: item.id.clone(),
                host: host_clean,
                status: "cancelled".into(),
                current_step: 0,
                total_steps: 0,
                step_title: "已取消执行".into(),
                detected_os: None,
                detected_soc: None,
                final_ip: None,
                final_hostname: None,
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some("任务在连接阶段被取消".into()),
            };
        }
        r = ActiveSshSession::connect(cfg, Some(app)) => match r {
            Ok(s) => s,
            Err(e) => {
                let err_msg = format!("SSH 连接失败: {:#}", e);
                emit_batch_log(app, &item.id, &host_clean, "error", "连接主机", &err_msg);
                return BatchHostStatusEvent {
                    id: item.id.clone(),
                    host: host_clean,
                    status: "failed".into(),
                    current_step: 0,
                    total_steps: 0,
                    step_title: "SSH 连接失败".into(),
                    detected_os: None,
                    detected_soc: None,
                    final_ip: None,
                    final_hostname: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error: Some(err_msg),
                };
            }
        }
    };

    let host_probe = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            sess.mark_closed();
            let guard = sess.handle.lock().await;
            let _ = guard
                .disconnect(russh::Disconnect::ByApplication, "cancelled during probe", "en")
                .await;
            return BatchHostStatusEvent {
                id: item.id.clone(),
                host: host_clean,
                status: "cancelled".into(),
                current_step: 0,
                total_steps: 0,
                step_title: "已取消执行".into(),
                detected_os: None,
                detected_soc: None,
                final_ip: None,
                final_hostname: None,
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some("任务在探测阶段被取消".into()),
            };
        }
        r = probe::run_system_probe(&sess) => match r {
            Ok(p) => p,
            Err(e) => {
                let err_msg = format!("系统环境探测失败: {:#}", e);
                emit_batch_log(app, &item.id, &host_clean, "error", "系统探针", &err_msg);
                sess.mark_closed();
                let guard = sess.handle.lock().await;
                let _ = guard
                    .disconnect(russh::Disconnect::ByApplication, "probe failed", "en")
                    .await;
                return BatchHostStatusEvent {
                    id: item.id.clone(),
                    host: host_clean,
                    status: "failed".into(),
                    current_step: 0,
                    total_steps: 0,
                    step_title: "系统探针失败".into(),
                    detected_os: None,
                    detected_soc: None,
                    final_ip: None,
                    final_hostname: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error: Some(err_msg),
                };
            }
        }
    };

    let detected_os = Some(format!("{} ({})", host_probe.os_pretty_name, host_probe.arch));
    let detected_soc = if !host_probe.soc_vendor.is_empty() || !host_probe.board_model.is_empty() {
        Some(
            format!("{} {}", host_probe.soc_vendor, host_probe.board_model)
                .trim()
                .to_string(),
        )
    } else {
        None
    };

    emit_batch_log(
        app,
        &item.id,
        &host_clean,
        "info",
        "系统探针",
        &format!(
            "探测完成: {} ({:?}) | 架构: {} | 网络栈: {:?} | SSH: {}{}",
            host_probe.os_pretty_name,
            host_probe.os_family,
            host_probe.arch,
            host_probe.network_manager,
            host_probe.ssh_server,
            detected_soc
                .as_ref()
                .map(|s| format!(" | SoC: {}", s))
                .unwrap_or_default()
        ),
    );

    // 按真实 os_family 将单机差异化参数完整合并入 Linux / Windows / ESXi 执行计划，杜绝跨生态撞 IP
    let host_plan = apply_host_overrides_to_plan(base_plan, &host_probe, item);

    let exec_res = orchestrator::execute_batch_plan_with_progress_and_cancel(
        &sess,
        &host_probe,
        &host_plan,
        Some(app),
        Some(cancel.clone()),
        |prog| {
            emit_batch_status(
                app,
                &BatchHostStatusEvent {
                    id: item.id.clone(),
                    host: host_clean.clone(),
                    status: "running".into(),
                    current_step: prog.current,
                    total_steps: prog.total,
                    step_title: prog.title,
                    detected_os: detected_os.clone(),
                    detected_soc: detected_soc.clone(),
                    final_ip: prog.new_target_ip,
                    final_hostname: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error: None,
                },
            );
        },
    )
    .await;

    sess.mark_closed();
    {
        let guard = sess.handle.lock().await;
        let _ = guard
            .disconnect(russh::Disconnect::ByApplication, "batch done", "en")
            .await;
    }

    match exec_res {
        Ok(done) => BatchHostStatusEvent {
            id: item.id.clone(),
            host: host_clean.clone(),
            status: "success".into(),
            current_step: done.total_steps,
            total_steps: done.total_steps,
            step_title: "全部初始化步骤执行完毕".into(),
            detected_os,
            detected_soc,
            final_ip: done.new_target_ip.or(Some(host_clean)),
            final_hostname: done.new_hostname.or(Some(host_probe.hostname)),
            duration_ms: started.elapsed().as_millis() as u64,
            error: None,
        },
        Err(e) => {
            let err_msg = format!("{:#}", e);
            if cancel.is_cancelled() || err_msg.contains("已被用户主动取消") {
                emit_batch_log(app, &item.id, &host_clean, "warn", "初始化执行", "任务已取消");
                return BatchHostStatusEvent {
                    id: item.id.clone(),
                    host: host_clean,
                    status: "cancelled".into(),
                    current_step: 0,
                    total_steps: 0,
                    step_title: "已取消执行".into(),
                    detected_os,
                    detected_soc,
                    final_ip: None,
                    final_hostname: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error: Some(err_msg),
                };
            }
            emit_batch_log(app, &item.id, &host_clean, "error", "初始化执行", &err_msg);
            BatchHostStatusEvent {
                id: item.id.clone(),
                host: host_clean,
                status: "failed".into(),
                current_step: 0,
                total_steps: 0,
                step_title: "执行失败".into(),
                detected_os,
                detected_soc,
                final_ip: None,
                final_hostname: None,
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some(err_msg),
            }
        }
    }
}

// ==================== Browser Multi-Tab Concurrent Connect & Execute ====================

pub async fn connect_tabs_concurrent(
    items: Vec<BatchConnectItem>,
    concurrency: usize,
    tabs: Arc<Mutex<HashMap<String, TabSessionEntry>>>,
    app: tauri::AppHandle,
) -> Vec<BatchConnectResult> {
    let limit = concurrency.clamp(1, 32);
    let sem = Arc::new(Semaphore::new(limit));
    let mut handles = Vec::with_capacity(items.len());

    for (idx, item) in items.into_iter().enumerate() {
        let permit_sem = sem.clone();
        let tabs_arc = tabs.clone();
        let app_handle = app.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            let host_clean = item.config.host.trim().to_string();
            let ctx = TabLogContext {
                app: app_handle.clone(),
                tab_id: item.tab_id.clone(),
            };
            let res = TAB_LOG_CTX
                .scope(ctx, async {
                    let mut cfg = item.config.clone();
                    if cfg.auth_method == crate::models::SshAuthMethod::PrivateKey
                        && cfg
                            .private_key_pem
                            .as_deref()
                            .map(|s| s.trim().is_empty())
                            .unwrap_or(true)
                        && cfg
                            .private_key_path
                            .as_deref()
                            .map(|s| {
                                s.trim().is_empty()
                                    || crate::ssh::keys::is_portable_key_sentinel(s)
                            })
                            .unwrap_or(true)
                    {
                        if let Some((pem, _)) = crate::ssh::keys::try_load_portable_private_key_pem()
                        {
                            cfg.private_key_pem = Some(pem);
                        }
                    }
                    let sess = ActiveSshSession::connect(cfg, Some(&app_handle))
                        .await
                        .map_err(|e| format!("{:#}", e))?;
                    let host_probe = probe::run_system_probe(&sess)
                        .await
                        .map_err(|e| format!("{:#}", e))?;
                    // [Core-P1-3] 无条件同步 is_ephemeral_live 标志：裸机装完正式系统后立刻清除临时放行，恢复 MITM 保护！
                    let _ = crate::ssh::mark_known_host_ephemeral_live(
                        &item.config.host,
                        item.config.port,
                        host_probe.is_live_installer,
                    );
                    Ok::<(Arc<ActiveSshSession>, HostProbeInfo), String>((
                        Arc::new(sess),
                        host_probe,
                    ))
                })
                .await;

            match res {
                Ok((sess, host_probe)) => {
                    let prev_entry = {
                        let mut guard = tabs_arc.lock().await;
                        guard.insert(
                            item.tab_id.clone(),
                            TabSessionEntry {
                                session: sess,
                                probe: host_probe.clone(),
                            },
                        )
                    };
                    // 重连覆盖既有 tab_id 时，先释放 map 锁，再主动标记旧会话关闭并带 1s 超时断开连接防止句柄/后台保活泄漏
                    if let Some(old) = prev_entry {
                        old.session.mark_closed();
                        let hguard = old.session.handle.lock().await;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            hguard.disconnect(
                                russh::Disconnect::ByApplication,
                                "tab replaced",
                                "en",
                            ),
                        )
                        .await;
                    }
                    (
                        idx,
                        BatchConnectResult {
                            tab_id: item.tab_id,
                            host: host_clean,
                            ok: true,
                            probe: Some(host_probe),
                            error: None,
                        },
                    )
                }
                Err(e) => (
                    idx,
                    BatchConnectResult {
                        tab_id: item.tab_id,
                        host: host_clean,
                        ok: false,
                        probe: None,
                        error: Some(e),
                    },
                ),
            }
        }));
    }

    let mut ordered = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            ordered.push(r);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, r)| r).collect()
}

fn os_family_label(os_family: OsFamily) -> &'static str {
    match os_family {
        OsFamily::Linux => "Linux",
        OsFamily::Windows => "Windows",
        OsFamily::Esxi => "ESXi",
    }
}

/// 跨三生态（Linux / Windows / ESXi）多标签静态 IP 冲突前置预检
pub fn validate_multi_tab_batch_request(req: &MultiTabBatchReq) -> Result<(), String> {
    validate_multi_tab_batch_request_with_families(req, None)
}

/// 按每个标签页真实 `entry.probe.os_family` 与可选 `host_override` 精准抽取对应生态静态 IP 做冲突预检
/// （彻底消除未激活生态残留 IP 引起的误报，并准确捕获 `host_override` 中的撞 IP！）
pub fn validate_multi_tab_batch_request_with_families(
    req: &MultiTabBatchReq,
    tab_os_families: Option<&HashMap<String, OsFamily>>,
) -> Result<(), String> {
    if req.items.is_empty() {
        return Err("请至少勾选一台已连接的主机标签执行并发配置".to_string());
    }
    let mut seen_ips: HashMap<String, (String, &'static str)> = HashMap::new();
    for item in &req.items {
        let mut tab_seen: HashSet<String> = HashSet::new();
        let resolved_family = tab_os_families
            .and_then(|m| m.get(&item.tab_id))
            .copied();

        let candidate_ips: Vec<(&'static str, String)> = if let Some(ref ov) = item.host_override {
            let eco = os_family_label(resolved_family.unwrap_or(item.plan.target_os_family));
            if let Some(raw_cidr) = ov
                .static_ip_cidr
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                let ip_only = raw_cidr.split('/').next().unwrap_or(raw_cidr).trim();
                if ip_only.is_empty() {
                    Vec::new()
                } else {
                    vec![(eco, ip_only.to_string())]
                }
            } else {
                // 带 host_override 但未填独立静态 IP 时，权威合并阶段会强制关闭 enable_ip_change 防撞 IP
                Vec::new()
            }
        } else if let Some(os_fam) = resolved_family {
            extract_plan_static_ip_for_os_family(&item.plan, os_fam)
                .into_iter()
                .collect()
        } else {
            extract_plan_static_ips(&item.plan)
        };

        for (eco, ip_only) in candidate_ips {
            if !tab_seen.insert(ip_only.clone()) {
                continue;
            }
            if let Some((prev_tab, prev_eco)) =
                seen_ips.insert(ip_only.clone(), (item.tab_id.clone(), eco))
            {
                return Err(format!(
                    "目标静态 IP 冲突：标签 '{}' ({}) 与 '{}' ({}) 配置了相同的静态 IP '{}'，请修正后再启动！",
                    prev_tab, prev_eco, item.tab_id, eco, ip_only
                ));
            }
        }
    }
    Ok(())
}

/// 多标签页并发执行（兼容旧 `Arc<AtomicBool>` 签名，内部桥接至 `CancelHandle` 实现毫秒级穿透取消）
pub async fn execute_tabs_concurrent(
    req: MultiTabBatchReq,
    tabs: Arc<Mutex<HashMap<String, TabSessionEntry>>>,
    cancel_flag: Arc<AtomicBool>,
    app: tauri::AppHandle,
) -> Result<MultiHostBatchSummary, String> {
    cancel_flag.store(false, Ordering::SeqCst);
    let cancel_handle = CancelHandle::new();
    let bridge = spawn_atomic_cancel_bridge(cancel_flag, cancel_handle.clone());
    let res = execute_tabs_concurrent_with_cancel(req, tabs, cancel_handle, app).await;
    bridge.abort();
    res
}

/// 多标签页并发执行（全链路透传 `CancelHandle`，覆盖三生态共享密钥预生成，权威合并 `host_override` 并按真实 `os_family` 精准冲突校验）
pub async fn execute_tabs_concurrent_with_cancel(
    mut req: MultiTabBatchReq,
    tabs: Arc<Mutex<HashMap<String, TabSessionEntry>>>,
    cancel: CancelHandle,
    app: tauri::AppHandle,
) -> Result<MultiHostBatchSummary, String> {
    let tab_os_families: HashMap<String, OsFamily> = {
        let guard = tabs.lock().await;
        req.items
            .iter()
            .filter_map(|it| {
                guard
                    .get(&it.tab_id)
                    .map(|e| (it.tab_id.clone(), e.probe.os_family))
            })
            .collect()
    };
    validate_multi_tab_batch_request_with_families(&req, Some(&tab_os_families))?;
    let batch_started = Instant::now();

    // 若任意标签（Linux / Windows / ESXi）勾选了自动生成 SSH 密钥对，提前一次性在主协程生成共享密钥对，避免并发写文件竞争
    let mut shared_generated_key: Option<String> = None;
    let mut pregen_tab_key =
        |sk: &mut crate::models::SshKeySetupReq, prefix: &str| -> Result<(), String> {
            if sk.auto_generate_key {
                let key_path = if let Some(existing) = &shared_generated_key {
                    existing.clone()
                } else if crate::storage::is_portable_mode() {
                    let (_pubk, _path_opt, _pem_opt) =
                        crate::ssh::keys::ensure_portable_or_local_keypair(false)
                            .map_err(|e| format!("便携模式预生成共享 SSH 密钥对失败: {}", e))?;
                    let label = crate::ssh::keys::portable_key_sentinel_label().to_string();
                    shared_generated_key = Some(label.clone());
                    label
                } else {
                    let generated = generate_local_ssh_keypair(
                        &sk.generate_algorithm,
                        sk.generate_key_name.as_deref(),
                        prefix,
                    )
                    .map_err(|e| format!("预生成共享 SSH 密钥对失败: {}", e))?;
                    shared_generated_key = Some(generated.private_key_path.clone());
                    generated.private_key_path
                };
                sk.auto_generate_key = false;
                sk.private_key_path = Some(key_path);
            }
            Ok(())
        };
    for item in &mut req.items {
        if item.plan.enable_ssh_key {
            if let Some(sk) = &mut item.plan.ssh_key {
                pregen_tab_key(sk, "batch-linux-init")?;
            }
        }
        if let Some(wp) = &mut item.plan.windows_plan {
            if wp.enable_ssh_key {
                if let Some(sk) = &mut wp.ssh_key {
                    pregen_tab_key(sk, "batch-win-init")?;
                }
            }
        }
        if let Some(ep) = &mut item.plan.esxi_plan {
            if ep.enable_ssh_key {
                if let Some(sk) = &mut ep.ssh_key {
                    pregen_tab_key(sk, "batch-esxi-init")?;
                }
            }
        }
    }

    let concurrency = req.concurrency.clamp(1, 32);
    let sem = Arc::new(Semaphore::new(concurrency));
    let continue_on_error = req.continue_on_error;

    // 预先推送所有选中标签页的 queued 状态
    for item in &req.items {
        let host_label = {
            let guard = tabs.lock().await;
            guard
                .get(&item.tab_id)
                .map(|e| e.probe.connected_host.clone())
                .unwrap_or_else(|| item.tab_id.clone())
        };
        emit_batch_status(
            &app,
            &BatchHostStatusEvent {
                id: item.tab_id.clone(),
                host: host_label,
                status: "queued".into(),
                current_step: 0,
                total_steps: 0,
                step_title: "排队等待并发执行槽位...".into(),
                detected_os: None,
                detected_soc: None,
                final_ip: None,
                final_hostname: None,
                duration_ms: 0,
                error: None,
            },
        );
    }

    let mut handles = Vec::with_capacity(req.items.len());
    for (idx, item) in req.items.into_iter().enumerate() {
        let permit_sem = sem.clone();
        let tabs_arc = tabs.clone();
        let cancel_h = cancel.clone();
        let app_handle = app.clone();

        handles.push(tokio::spawn(async move {
            let _permit = tokio::select! {
                biased;
                _ = cancel_h.cancelled() => {
                    let host_label = {
                        let guard = tabs_arc.lock().await;
                        guard
                            .get(&item.tab_id)
                            .map(|e| e.probe.connected_host.clone())
                            .unwrap_or_else(|| item.tab_id.clone())
                    };
                    let _ = app_handle.emit(
                        "tab-progress",
                        TabProgressEventPayload {
                            tab_id: item.tab_id.clone(),
                            current: 0,
                            total: 0,
                            title: "已取消执行".into(),
                            status: "error".into(),
                            new_target_ip: None,
                        },
                    );
                    let ev = BatchHostStatusEvent {
                        id: item.tab_id.clone(),
                        host: host_label,
                        status: "cancelled".into(),
                        current_step: 0,
                        total_steps: 0,
                        step_title: "已取消执行".into(),
                        detected_os: None,
                        detected_soc: None,
                        final_ip: None,
                        final_hostname: None,
                        duration_ms: 0,
                        error: Some("任务被用户或失败策略中止".into()),
                    };
                    emit_batch_status(&app_handle, &ev);
                    return (idx, ev);
                }
                p_res = permit_sem.acquire_owned() => match p_res {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = app_handle.emit(
                            "tab-progress",
                            TabProgressEventPayload {
                                tab_id: item.tab_id.clone(),
                                current: 0,
                                total: 0,
                                title: "调度器已关闭".into(),
                                status: "error".into(),
                                new_target_ip: None,
                            },
                        );
                        return (
                            idx,
                            BatchHostStatusEvent {
                                id: item.tab_id,
                                host: String::new(),
                                status: "cancelled".into(),
                                current_step: 0,
                                total_steps: 0,
                                step_title: "调度器已关闭".into(),
                                detected_os: None,
                                detected_soc: None,
                                final_ip: None,
                                final_hostname: None,
                                duration_ms: 0,
                                error: Some("工作槽位不可用".into()),
                            },
                        );
                    }
                }
            };

            let entry_opt = {
                let guard = tabs_arc.lock().await;
                guard.get(&item.tab_id).cloned()
            };

            let host_label = entry_opt
                .as_ref()
                .map(|e| e.probe.connected_host.clone())
                .unwrap_or_else(|| item.tab_id.clone());

            if cancel_h.is_cancelled() {
                let _ = app_handle.emit(
                    "tab-progress",
                    TabProgressEventPayload {
                        tab_id: item.tab_id.clone(),
                        current: 0,
                        total: 0,
                        title: "已取消执行".into(),
                        status: "error".into(),
                        new_target_ip: None,
                    },
                );
                let ev = BatchHostStatusEvent {
                    id: item.tab_id.clone(),
                    host: host_label,
                    status: "cancelled".into(),
                    current_step: 0,
                    total_steps: 0,
                    step_title: "已取消执行".into(),
                    detected_os: None,
                    detected_soc: None,
                    final_ip: None,
                    final_hostname: None,
                    duration_ms: 0,
                    error: Some("任务被用户或失败策略中止".into()),
                };
                emit_batch_status(&app_handle, &ev);
                return (idx, ev);
            }

            let Some(entry) = entry_opt else {
                let _ = app_handle.emit(
                    "tab-progress",
                    TabProgressEventPayload {
                        tab_id: item.tab_id.clone(),
                        current: 0,
                        total: 0,
                        title: "标签页未连接".into(),
                        status: "error".into(),
                        new_target_ip: None,
                    },
                );
                let ev = BatchHostStatusEvent {
                    id: item.tab_id.clone(),
                    host: host_label,
                    status: "failed".into(),
                    current_step: 0,
                    total_steps: 0,
                    step_title: "标签页未连接".into(),
                    detected_os: None,
                    detected_soc: None,
                    final_ip: None,
                    final_hostname: None,
                    duration_ms: 0,
                    error: Some("该标签页尚未建立 SSH 连接或已断开".into()),
                };
                emit_batch_status(&app_handle, &ev);
                return (idx, ev);
            };

            // [Run-P0-7] 若传入单机差异化覆写 host_override，权威调用 apply_multi_tab_override_to_plan 完成三生态合并与防撞 IP 兜底
            let effective_plan = if let Some(ref ov) = item.host_override {
                apply_multi_tab_override_to_plan(
                    &item.plan,
                    &entry.probe,
                    ov,
                    &entry.probe.connected_user,
                    &host_label,
                )
            } else {
                item.plan.clone()
            };

            let started = Instant::now();
            let detected_os = Some(format!(
                "{} ({})",
                entry.probe.os_pretty_name, entry.probe.arch
            ));
            let detected_soc =
                if !entry.probe.soc_vendor.is_empty() || !entry.probe.board_model.is_empty() {
                    Some(
                        format!("{} {}", entry.probe.soc_vendor, entry.probe.board_model)
                            .trim()
                            .to_string(),
                    )
                } else {
                    None
                };

            let log_ctx = TabLogContext {
                app: app_handle.clone(),
                tab_id: item.tab_id.clone(),
            };

            let exec_res = TAB_LOG_CTX
                .scope(log_ctx, async {
                    emit_log(
                        Some(&app_handle),
                        "info",
                        "多线程并发执行",
                        format!(
                            "开始执行主机 {} ({}) 的初始化任务...",
                            host_label, entry.probe.os_pretty_name
                        ),
                    );
                    orchestrator::execute_batch_plan_with_progress_and_cancel(
                        &entry.session,
                        &entry.probe,
                        &effective_plan,
                        Some(&app_handle),
                        Some(cancel_h.clone()),
                        |prog| {
                            let _ = app_handle.emit(
                                "tab-progress",
                                TabProgressEventPayload {
                                    tab_id: item.tab_id.clone(),
                                    current: prog.current,
                                    total: prog.total,
                                    title: prog.title.clone(),
                                    status: prog.status.clone(),
                                    new_target_ip: prog.new_target_ip.clone(),
                                },
                            );
                            emit_batch_status(
                                &app_handle,
                                &BatchHostStatusEvent {
                                    id: item.tab_id.clone(),
                                    host: host_label.clone(),
                                    status: "running".into(),
                                    current_step: prog.current,
                                    total_steps: prog.total,
                                    step_title: prog.title,
                                    detected_os: detected_os.clone(),
                                    detected_soc: detected_soc.clone(),
                                    final_ip: prog.new_target_ip,
                                    final_hostname: None,
                                    duration_ms: started.elapsed().as_millis() as u64,
                                    error: None,
                                },
                            );
                        },
                    )
                    .await
                })
                .await;

            let ev = match exec_res {
                Ok(done) => {
                    // 轻量同步内存中已知的新主机名，彻底移除收尾耗时 40s 的重复全量探针！
                    if let Some(ref nh) = done.new_hostname {
                        let mut guard = tabs_arc.lock().await;
                        if let Some(slot) = guard.get_mut(&item.tab_id) {
                            slot.probe.hostname = nh.clone();
                        }
                    }
                    BatchHostStatusEvent {
                        id: item.tab_id.clone(),
                        host: host_label.clone(),
                        status: "success".into(),
                        current_step: done.total_steps,
                        total_steps: done.total_steps,
                        step_title: "全部初始化步骤执行完毕".into(),
                        detected_os,
                        detected_soc,
                        final_ip: done.new_target_ip.or(Some(host_label)),
                        final_hostname: done.new_hostname.or(Some(entry.probe.hostname)),
                        duration_ms: started.elapsed().as_millis() as u64,
                        error: None,
                    }
                }
                Err(e) => {
                    let err_msg = format!("{:#}", e);
                    if cancel_h.is_cancelled() || err_msg.contains("已被用户主动取消") {
                        let _ = app_handle.emit(
                            "tab-progress",
                            TabProgressEventPayload {
                                tab_id: item.tab_id.clone(),
                                current: 0,
                                total: 0,
                                title: "已取消执行".into(),
                                status: "error".into(),
                                new_target_ip: None,
                            },
                        );
                        BatchHostStatusEvent {
                            id: item.tab_id.clone(),
                            host: host_label,
                            status: "cancelled".into(),
                            current_step: 0,
                            total_steps: 0,
                            step_title: "已取消执行".into(),
                            detected_os,
                            detected_soc,
                            final_ip: None,
                            final_hostname: None,
                            duration_ms: started.elapsed().as_millis() as u64,
                            error: Some(err_msg),
                        }
                    } else {
                        let _ = app_handle.emit(
                            "tab-progress",
                            TabProgressEventPayload {
                                tab_id: item.tab_id.clone(),
                                current: 0,
                                total: 0,
                                title: "执行失败".into(),
                                status: "error".into(),
                                new_target_ip: None,
                            },
                        );
                        if !continue_on_error {
                            cancel_h.cancel();
                        }
                        BatchHostStatusEvent {
                            id: item.tab_id.clone(),
                            host: host_label,
                            status: "failed".into(),
                            current_step: 0,
                            total_steps: 0,
                            step_title: "执行失败".into(),
                            detected_os,
                            detected_soc,
                            final_ip: None,
                            final_hostname: None,
                            duration_ms: started.elapsed().as_millis() as u64,
                            error: Some(err_msg),
                        }
                    }
                }
            };

            emit_batch_status(&app_handle, &ev);
            (idx, ev)
        }));
    }

    let mut ordered = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            ordered.push(r);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);

    let results: Vec<BatchHostStatusEvent> = ordered.into_iter().map(|(_, r)| r).collect();
    let total = results.len();
    let succeeded = results.iter().filter(|r| r.status == "success").count();
    let failed = results.iter().filter(|r| r.status == "failed").count();
    let cancelled = results.iter().filter(|r| r.status == "cancelled").count();

    Ok(MultiHostBatchSummary {
        total,
        succeeded,
        failed,
        cancelled,
        duration_ms: batch_started.elapsed().as_millis() as u64,
        results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{MultiTabExecItem, SshAuthMethod, SshKeySetupReq};

    fn empty_plan() -> BatchInitPlan {
        serde_json::from_str::<BatchInitPlan>("{}").unwrap()
    }

    fn make_probe(os_family: OsFamily) -> HostProbeInfo {
        let mut p = crate::ops::probe::parse_probe_output(
            "",
            "10.0.0.10",
            22,
            "root",
            true,
            true,
        )
        .unwrap();
        p.os_family = os_family;
        p
    }

    fn make_item(id: &str, host: &str, user: &str, ip: Option<&str>) -> BatchHostItem {
        BatchHostItem {
            id: id.into(),
            remark: None,
            host: host.into(),
            port: 22,
            username: user.into(),
            auth_method: SshAuthMethod::Password,
            password: Some("pass".into()),
            private_key_path: None,
            passphrase: None,
            sudo_password: None,
            target_hostname: Some(format!("node-{}", id)),
            target_static_ip: ip.map(|s| s.to_string()),
            target_gateway: Some("10.0.10.1".into()),
            target_dns_servers: Some(vec!["10.0.10.53".into()]),
            target_vlan_id: Some(100),
            target_nic_name: Some("eth1".into()),
        }
    }

    #[test]
    fn test_apply_host_overrides_windows_and_esxi_prevent_ip_collision() {
        // 模板里若误带有默认静态 IP，单机未填 target_static_ip 时必须强制关闭三生态的 enable_ip_change！
        let mut base = empty_plan();
        base.enable_ip_change = true;
        base.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.0.99/24".into()),
            rollback_timeout_secs: 60,
            ..Default::default()
        });
        base.enable_ssh_key = true;
        base.ssh_key = Some(SshKeySetupReq {
            target_username: String::new(),
            auto_generate_key: false,
            private_key_path: Some("/tmp/shared_id_ed25519".into()),
            passphrase: None,
            generate_algorithm: "ed25519".into(),
            generate_key_name: None,
            overwrite_authorized_keys: false,
            upload_private_key_to_remote: false,
            write_local_ssh_config: true,
            local_ssh_alias: None,
            disable_password_login: false,
            permit_root_login: "keep".into(),
        });
        base.windows_plan = Some(WindowsInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "Ethernet0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.0.0.99/24".into()),
                rollback_timeout_secs: 60,
                ..Default::default()
            }),
            ..Default::default()
        });
        base.esxi_plan = Some(EsxiInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "vmk0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.0.0.99/24".into()),
                rollback_timeout_secs: 60,
                ..Default::default()
            }),
            ..Default::default()
        });

        // 1. Windows 带独立静态 IP + 共享密钥透传
        let win_item = make_item("w1", "10.0.0.21", "Administrator", Some("10.0.10.21/24"));
        let win_out = apply_host_overrides_to_plan(&base, &make_probe(OsFamily::Windows), &win_item);
        let wp = win_out.windows_plan.as_ref().unwrap();
        assert!(wp.enable_computer_name);
        assert_eq!(wp.computer_name, "node-w1");
        assert!(wp.enable_ip_change);
        let wip = wp.ip_config.as_ref().unwrap();
        assert_eq!(wip.ipv4_cidr.as_deref(), Some("10.0.10.21/24"));
        assert_eq!(wip.gateway.as_deref(), Some("10.0.10.1"));
        assert_eq!(wip.dns_servers, vec!["10.0.10.53"]);
        assert_eq!(wip.vlan_id, Some(100));
        assert_eq!(wip.nic_name, "eth1");
        assert_eq!(wip.rollback_timeout_secs, 60);
        assert!(wp.enable_ssh_key);
        assert_eq!(wp.ssh_key.as_ref().unwrap().target_username, "Administrator");

        // 2. Windows 未指定独立静态 IP -> 强制关闭 enable_ip_change 防撞 IP
        let win_no_ip = make_item("w2", "10.0.0.22", "Administrator", None);
        let win_safe = apply_host_overrides_to_plan(&base, &make_probe(OsFamily::Windows), &win_no_ip);
        assert!(!win_safe.enable_ip_change);
        assert!(!win_safe.windows_plan.as_ref().unwrap().enable_ip_change);

        // 3. ESXi 带独立静态 IP（未覆盖 nic_name 时默认 vmk0）+ 共享密钥透传
        let mut esxi_item = make_item("e1", "10.0.0.31", "root", Some("10.0.10.31/24"));
        esxi_item.target_nic_name = None;
        let esxi_out = apply_host_overrides_to_plan(&base, &make_probe(OsFamily::Esxi), &esxi_item);
        let ep = esxi_out.esxi_plan.as_ref().unwrap();
        assert!(ep.enable_hostname);
        assert_eq!(ep.fqdn_hostname, "node-e1");
        assert!(ep.enable_ip_change);
        let eip = ep.ip_config.as_ref().unwrap();
        assert_eq!(eip.nic_name, "vmk0");
        assert_eq!(eip.ipv4_cidr.as_deref(), Some("10.0.10.31/24"));
        assert_eq!(eip.vlan_id, Some(100));
        assert!(ep.enable_ssh_key);
        assert_eq!(ep.ssh_key.as_ref().unwrap().target_username, "root");

        // 4. ESXi 未指定独立静态 IP -> 强制关闭 enable_ip_change 防撞 IP
        let esxi_no_ip = make_item("e2", "10.0.0.32", "root", None);
        let esxi_safe = apply_host_overrides_to_plan(&base, &make_probe(OsFamily::Esxi), &esxi_no_ip);
        assert!(!esxi_safe.enable_ip_change);
        assert!(!esxi_safe.esxi_plan.as_ref().unwrap().enable_ip_change);
    }

    #[test]
    fn test_validate_multi_tab_three_ecosystem_ip_conflict_detection() {
        let mut p_linux = empty_plan();
        p_linux.enable_ip_change = true;
        p_linux.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.20.0.50/24".into()),
            ..Default::default()
        });

        let mut p_win = empty_plan();
        p_win.windows_plan = Some(WindowsInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "Ethernet0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.20.0.50/16".into()),
                ..Default::default()
            }),
            ..Default::default()
        });

        let mut p_esxi = empty_plan();
        p_esxi.esxi_plan = Some(EsxiInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "vmk0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.20.0.51/24".into()),
                ..Default::default()
            }),
            ..Default::default()
        });

        // Linux 与 Windows 撞 IP -> 必须拦截
        let conflict_lw = MultiTabBatchReq {
            items: vec![
                MultiTabExecItem { tab_id: "tab-linux".into(), plan: p_linux.clone(), host_override: None },
                MultiTabExecItem { tab_id: "tab-win".into(), plan: p_win.clone(), host_override: None },
            ],
            concurrency: 4,
            continue_on_error: true,
        };
        let err_lw = validate_multi_tab_batch_request(&conflict_lw).unwrap_err();
        assert!(err_lw.contains("冲突") && err_lw.contains("10.20.0.50"));

        // Windows 与 ESXi 撞 IP -> 必须拦截
        let mut p_esxi_dup = p_esxi.clone();
        p_esxi_dup.esxi_plan.as_mut().unwrap().ip_config.as_mut().unwrap().ipv4_cidr =
            Some("10.20.0.50/24".into());
        let conflict_we = MultiTabBatchReq {
            items: vec![
                MultiTabExecItem { tab_id: "tab-win".into(), plan: p_win.clone(), host_override: None },
                MultiTabExecItem { tab_id: "tab-esxi".into(), plan: p_esxi_dup, host_override: None },
            ],
            concurrency: 4,
            continue_on_error: true,
        };
        let err_we = validate_multi_tab_batch_request(&conflict_we).unwrap_err();
        assert!(err_we.contains("Windows") && err_we.contains("ESXi"));

        // 三生态各不相同 IP -> 放行
        p_win.windows_plan.as_mut().unwrap().ip_config.as_mut().unwrap().ipv4_cidr =
            Some("10.20.0.52/24".into());
        let ok_req = MultiTabBatchReq {
            items: vec![
                MultiTabExecItem { tab_id: "tab-linux".into(), plan: p_linux, host_override: None },
                MultiTabExecItem { tab_id: "tab-win".into(), plan: p_win, host_override: None },
                MultiTabExecItem { tab_id: "tab-esxi".into(), plan: p_esxi, host_override: None },
            ],
            concurrency: 4,
            continue_on_error: true,
        };
        assert!(validate_multi_tab_batch_request(&ok_req).is_ok());
    }

    #[test]
    fn test_validate_multi_tab_by_os_family_ignores_inactive_residuals_and_checks_host_override() {
        // 模拟前端模板残留：tab-linux 真实生态为 Linux (10.30.0.10)，但计划中残留了 windows_plan(10.30.0.20)；
        // tab-win 真实生态为 Windows (10.30.0.20)，但计划中残留了 Linux ip_config(10.30.0.10)。
        let mut p_tab_linux = empty_plan();
        p_tab_linux.enable_ip_change = true;
        p_tab_linux.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.30.0.10/24".into()),
            ..Default::default()
        });
        p_tab_linux.windows_plan = Some(WindowsInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "Ethernet0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.30.0.20/24".into()),
                ..Default::default()
            }),
            ..Default::default()
        });

        let mut p_tab_win = p_tab_linux.clone();
        p_tab_win.esxi_plan = Some(EsxiInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "vmk0".into(),
                mode: "static".into(),
                ipv4_cidr: Some("10.30.0.10/24".into()),
                ..Default::default()
            }),
            ..Default::default()
        });

        let mut families = HashMap::new();
        families.insert("tab-linux".to_string(), OsFamily::Linux);
        families.insert("tab-win".to_string(), OsFamily::Windows);

        let req_no_false_positive = MultiTabBatchReq {
            items: vec![
                MultiTabExecItem {
                    tab_id: "tab-linux".into(),
                    plan: p_tab_linux.clone(),
                    host_override: None,
                },
                MultiTabExecItem {
                    tab_id: "tab-win".into(),
                    plan: p_tab_win.clone(),
                    host_override: None,
                },
            ],
            concurrency: 4,
            continue_on_error: true,
        };
        // 按真实 os_family 精准抽取：Linux=10.30.0.10, Windows=10.30.0.20 -> 无冲突！
        assert!(
            validate_multi_tab_batch_request_with_families(&req_no_false_positive, Some(&families))
                .is_ok()
        );

        // host_override 未填静态 IP 时强制防撞关闭 enable_ip_change -> 无冲突
        let req_override_suppressed = MultiTabBatchReq {
            items: vec![
                MultiTabExecItem {
                    tab_id: "tab-linux".into(),
                    plan: p_tab_linux.clone(),
                    host_override: Some(MultiTabHostOverride {
                        tab_id: "tab-linux".into(),
                        static_ip_cidr: Some("10.30.0.101/24".into()),
                        ..Default::default()
                    }),
                },
                MultiTabExecItem {
                    tab_id: "tab-win".into(),
                    plan: p_tab_linux.clone(),
                    host_override: Some(MultiTabHostOverride {
                        tab_id: "tab-win".into(),
                        static_ip_cidr: None,
                        ..Default::default()
                    }),
                },
            ],
            concurrency: 4,
            continue_on_error: true,
        };
        assert!(
            validate_multi_tab_batch_request_with_families(
                &req_override_suppressed,
                Some(&families)
            )
            .is_ok()
        );

        // 两个 tab 通过 host_override 分配了相同静态 IP -> 必须拦截
        let req_override_conflict = MultiTabBatchReq {
            items: vec![
                MultiTabExecItem {
                    tab_id: "tab-linux".into(),
                    plan: p_tab_linux.clone(),
                    host_override: Some(MultiTabHostOverride {
                        tab_id: "tab-linux".into(),
                        static_ip_cidr: Some("10.30.0.101/24".into()),
                        ..Default::default()
                    }),
                },
                MultiTabExecItem {
                    tab_id: "tab-win".into(),
                    plan: p_tab_linux,
                    host_override: Some(MultiTabHostOverride {
                        tab_id: "tab-win".into(),
                        static_ip_cidr: Some("10.30.0.101/16".into()),
                        ..Default::default()
                    }),
                },
            ],
            concurrency: 4,
            continue_on_error: true,
        };
        let err = validate_multi_tab_batch_request_with_families(
            &req_override_conflict,
            Some(&families),
        )
        .unwrap_err();
        assert!(err.contains("冲突") && err.contains("10.30.0.101"));
    }

    #[test]
    fn test_ux_gate_1_dhcp_override_preserves_enable_ip_change_across_ecosystems() {
        let mut base = empty_plan();
        base.enable_ip_change = true;
        base.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            mode: "dhcp".into(),
            ipv4_cidr: None,
            gateway: None,
            dns_servers: vec![],
            vlan_id: None,
            rollback_timeout_secs: 60,
            ..Default::default()
        });
        base.windows_plan = Some(WindowsInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "Ethernet0".into(),
                mode: "dhcp".into(),
                ipv4_cidr: None,
                gateway: None,
                dns_servers: vec![],
                vlan_id: None,
                rollback_timeout_secs: 60,
                ..Default::default()
            }),
            ..Default::default()
        });
        base.esxi_plan = Some(EsxiInitPlan {
            enable_ip_change: true,
            ip_config: Some(IpConfigReq {
                nic_name: "vmk0".into(),
                mode: "dhcp".into(),
                ipv4_cidr: None,
                gateway: None,
                dns_servers: vec![],
                vlan_id: None,
                rollback_timeout_secs: 60,
                ..Default::default()
            }),
            ..Default::default()
        });

        let ov = MultiTabHostOverride {
            tab_id: "tab-dhcp".into(),
            hostname: Some("dhcp-node-01".into()),
            static_ip_cidr: None,
            gateway: None,
            dns_servers: Some(vec!["1.1.1.1".into(), "8.8.8.8".into()]),
            vlan_id: Some(205),
            nic_name: Some("eth2".into()),
        };

        // Linux DHCP preserved + vlan/dns/nic merged
        let lin = apply_multi_tab_override_to_plan(&base, &make_probe(OsFamily::Linux), &ov, "root", "10.0.0.11");
        assert!(lin.enable_ip_change, "Linux DHCP enable_ip_change must be preserved");
        let lip = lin.ip_config.as_ref().unwrap();
        assert_eq!(lip.mode, "dhcp");
        assert_eq!(lip.vlan_id, Some(205));
        assert_eq!(lip.dns_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(lip.nic_name, "eth2");

        // Windows DHCP preserved + vlan/dns/nic merged
        let win = apply_multi_tab_override_to_plan(&base, &make_probe(OsFamily::Windows), &ov, "Administrator", "10.0.0.12");
        let wp = win.windows_plan.as_ref().unwrap();
        assert!(wp.enable_ip_change, "Windows DHCP enable_ip_change must be preserved");
        let wip = wp.ip_config.as_ref().unwrap();
        assert_eq!(wip.mode, "dhcp");
        assert_eq!(wip.vlan_id, Some(205));
        assert_eq!(wip.dns_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(wip.nic_name, "eth2");

        // ESXi DHCP preserved + vlan/dns/nic merged
        let esxi = apply_multi_tab_override_to_plan(&base, &make_probe(OsFamily::Esxi), &ov, "root", "10.0.0.13");
        let ep = esxi.esxi_plan.as_ref().unwrap();
        assert!(ep.enable_ip_change, "ESXi DHCP enable_ip_change must be preserved");
        let eip = ep.ip_config.as_ref().unwrap();
        assert_eq!(eip.mode, "dhcp");
        assert_eq!(eip.vlan_id, Some(205));
        assert_eq!(eip.dns_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(eip.nic_name, "eth2");
    }
}
