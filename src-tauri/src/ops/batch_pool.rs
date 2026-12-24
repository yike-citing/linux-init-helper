use crate::models::{
    BatchConnectItem, BatchConnectResult, BatchHostItem, BatchHostLogEvent, BatchHostPingResult,
    BatchHostStatusEvent, BatchInitPlan, HostProbeInfo, HostnameConfigReq, IpConfigReq,
    MultiHostBatchReq, MultiHostBatchSummary, MultiTabBatchReq, SshConnectionConfig,
    TabProgressEventPayload,
};
use crate::ops::{orchestrator, probe};
use crate::ssh::{
    emit_log, keys::generate_local_ssh_keypair, ActiveSshSession, BatchLogContext, TabLogContext,
    BATCH_LOG_CTX, TAB_LOG_CTX,
};
use chrono::Local;
use std::collections::HashMap;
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

/// 启动多线程并发批量初始化引擎（基于 Tokio 多线程工作窃取池 + Semaphore 并发限流）
pub async fn execute_multi_host_batch(
    req: MultiHostBatchReq,
    cancel_flag: Arc<AtomicBool>,
    app: tauri::AppHandle,
) -> Result<MultiHostBatchSummary, String> {
    validate_batch_request(&req)?;
    cancel_flag.store(false, Ordering::SeqCst);

    let batch_started = Instant::now();

    // 共享 SSH 密钥预生成：若勾选了“一键生成全新密钥对”，提前在主协程生成一次，避免并发写入文件竞争
    let mut base_plan = req.plan.clone();
    if base_plan.enable_ssh_key {
        if let Some(sk) = &mut base_plan.ssh_key {
            if sk.auto_generate_key {
                let generated = generate_local_ssh_keypair(
                    &sk.generate_algorithm,
                    sk.generate_key_name.as_deref(),
                    "batch-linux-init",
                )
                .map_err(|e| format!("预生成共享 SSH 密钥对失败: {}", e))?;
                sk.auto_generate_key = false;
                sk.private_key_path = Some(generated.private_key_path);
            }
        }
    }
    if let Some(wp) = &mut base_plan.windows_plan {
        if wp.enable_ssh_key {
            if let Some(sk) = &mut wp.ssh_key {
                if sk.auto_generate_key {
                    let generated = generate_local_ssh_keypair(
                        &sk.generate_algorithm,
                        sk.generate_key_name.as_deref(),
                        "batch-win-init",
                    )
                    .map_err(|e| format!("预生成共享 Windows SSH 密钥对失败: {}", e))?;
                    sk.auto_generate_key = false;
                    sk.private_key_path = Some(generated.private_key_path);
                }
            }
        }
    }
    if let Some(ep) = &mut base_plan.esxi_plan {
        if ep.enable_ssh_key {
            if let Some(sk) = &mut ep.ssh_key {
                if sk.auto_generate_key {
                    let generated = generate_local_ssh_keypair(
                        &sk.generate_algorithm,
                        sk.generate_key_name.as_deref(),
                        "batch-esxi-init",
                    )
                    .map_err(|e| format!("预生成共享 ESXi SSH 密钥对失败: {}", e))?;
                    sk.auto_generate_key = false;
                    sk.private_key_path = Some(generated.private_key_path);
                }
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
        let cancel_arc = cancel_flag.clone();
        let app_handle = app.clone();

        handles.push(tokio::spawn(async move {
            let _permit = match permit_sem.acquire_owned().await {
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
                    )
                }
            };

            if cancel_arc.load(Ordering::SeqCst) {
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
                        &app_handle,
                        host_started,
                    )
                    .await
                })
                .await;

            if ev.status == "failed" && !continue_on_error {
                cancel_arc.store(true, Ordering::SeqCst);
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
    app: &tauri::AppHandle,
    started: Instant,
) -> BatchHostStatusEvent {
    let host_clean = item.host.trim().to_string();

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
        passphrase: item.passphrase.clone(),
        sudo_password: item.sudo_password.clone(),
    };

    let sess = match ActiveSshSession::connect(cfg, Some(app)).await {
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
    };

    let host_probe = match probe::run_system_probe(&sess).await {
        Ok(p) => p,
        Err(e) => {
            let err_msg = format!("系统环境探测失败: {:#}", e);
            emit_batch_log(app, &item.id, &host_clean, "error", "系统探针", &err_msg);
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
            "探测完成: {} | 架构: {} | 网络栈: {:?} | SSH: {}{}",
            host_probe.os_pretty_name,
            host_probe.arch,
            host_probe.network_manager,
            host_probe.ssh_server,
            detected_soc
                .as_ref()
                .map(|s| format!(" | SoC: {}", s))
                .unwrap_or_default()
        ),
    );

    // 合并单机差异化参数到执行计划中
    let mut host_plan = base_plan.clone();

    if let Some(th) = &item.target_hostname {
        let th_clean = th.trim();
        if !th_clean.is_empty() {
            host_plan.enable_hostname = true;
            host_plan.hostname = Some(HostnameConfigReq {
                new_hostname: th_clean.to_string(),
                update_hosts_file: true,
                sync_dhcp_hostname: true,
            });
        }
    }

    // 批量安全策略：若该行未显式指定目标静态 IP，强制关闭 IP 变更，严防多台主机被刷成同一个静态 IP！
    if let Some(tip) = &item.target_static_ip {
        let tip_clean = tip.trim();
        if !tip_clean.is_empty() {
            let primary_nic = host_probe
                .nics
                .iter()
                .find(|n| n.is_primary)
                .or_else(|| host_probe.nics.first());
            let gw = item
                .target_gateway
                .as_deref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    primary_nic
                        .map(|n| n.gateway.clone())
                        .filter(|s| !s.is_empty())
                });
            let dns = primary_nic
                .map(|n| n.dns.clone())
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| vec!["223.5.5.5".into(), "119.29.29.29".into()]);

            host_plan.enable_ip_change = true;
            host_plan.ip_config = Some(IpConfigReq {
                nic_name: "auto".to_string(),
                connection_name: None,
                mode: "static".to_string(),
                ipv4_cidr: Some(tip_clean.to_string()),
                gateway: gw,
                dns_servers: dns,
                vlan_id: None,
            });
        } else {
            host_plan.enable_ip_change = false;
        }
    } else {
        host_plan.enable_ip_change = false;
    }

    if host_plan.enable_ssh_key {
        if let Some(sk) = &mut host_plan.ssh_key {
            if sk.target_username.trim().is_empty() {
                sk.target_username = item.username.trim().to_string();
            }
            if sk.write_local_ssh_config {
                let alias = item
                    .target_hostname
                    .as_deref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("linux-{}", host_clean.replace('.', "-")));
                sk.local_ssh_alias = Some(alias);
            }
        }
    }

    let exec_res = orchestrator::execute_batch_plan_with_progress(
        &sess,
        &host_probe,
        &host_plan,
        Some(app),
        |prog| {
            emit_batch_status(
                app,
                &BatchHostStatusEvent {
                    id: item.id.clone(),
                    host: host_clean.clone(),
                    status: if prog.status == "done" {
                        "running".into()
                    } else {
                        "running".into()
                    },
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
                    let sess = ActiveSshSession::connect(item.config.clone(), Some(&app_handle))
                        .await
                        .map_err(|e| format!("{:#}", e))?;
                    let host_probe = probe::run_system_probe(&sess)
                        .await
                        .map_err(|e| format!("{:#}", e))?;
                    Ok::<(Arc<ActiveSshSession>, HostProbeInfo), String>((
                        Arc::new(sess),
                        host_probe,
                    ))
                })
                .await;

            match res {
                Ok((sess, host_probe)) => {
                    {
                        let mut guard = tabs_arc.lock().await;
                        guard.insert(
                            item.tab_id.clone(),
                            TabSessionEntry {
                                session: sess,
                                probe: host_probe.clone(),
                            },
                        );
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

pub fn validate_multi_tab_batch_request(req: &MultiTabBatchReq) -> Result<(), String> {
    if req.items.is_empty() {
        return Err("请至少勾选一台已连接的主机标签执行并发配置".to_string());
    }
    let mut seen_ips: HashMap<String, String> = HashMap::new();
    for item in &req.items {
        if item.plan.enable_ip_change {
            if let Some(ip_cfg) = &item.plan.ip_config {
                if ip_cfg.mode.trim() == "static" {
                    if let Some(raw_cidr) = &ip_cfg.ipv4_cidr {
                        let trimmed = raw_cidr.trim();
                        if !trimmed.is_empty() {
                            let ip_only =
                                trimmed.split('/').next().unwrap_or(trimmed).trim().to_string();
                            if let Some(prev_tab) =
                                seen_ips.insert(ip_only.clone(), item.tab_id.clone())
                            {
                                return Err(format!(
                                    "目标静态 IP 冲突：标签 '{}' 与 '{}' 配置了相同的静态 IP '{}'，请修正后再启动！",
                                    prev_tab, item.tab_id, ip_only
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn execute_tabs_concurrent(
    mut req: MultiTabBatchReq,
    tabs: Arc<Mutex<HashMap<String, TabSessionEntry>>>,
    cancel_flag: Arc<AtomicBool>,
    app: tauri::AppHandle,
) -> Result<MultiHostBatchSummary, String> {
    validate_multi_tab_batch_request(&req)?;
    cancel_flag.store(false, Ordering::SeqCst);
    let batch_started = Instant::now();

    // 若任意勾选了自动生成 SSH 密钥对，提前一次性在主协程生成共享密钥对，避免并发写文件竞争
    let mut shared_generated_key: Option<String> = None;
    for item in &mut req.items {
        if item.plan.enable_ssh_key {
            if let Some(sk) = &mut item.plan.ssh_key {
                if sk.auto_generate_key {
                    let key_path = if let Some(existing) = &shared_generated_key {
                        existing.clone()
                    } else {
                        let generated = generate_local_ssh_keypair(
                            &sk.generate_algorithm,
                            sk.generate_key_name.as_deref(),
                            "batch-linux-init",
                        )
                        .map_err(|e| format!("预生成共享 SSH 密钥对失败: {}", e))?;
                        shared_generated_key = Some(generated.private_key_path.clone());
                        generated.private_key_path
                    };
                    sk.auto_generate_key = false;
                    sk.private_key_path = Some(key_path);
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
        let cancel_arc = cancel_flag.clone();
        let app_handle = app.clone();

        handles.push(tokio::spawn(async move {
            let _permit = match permit_sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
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
                    )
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

            if cancel_arc.load(Ordering::SeqCst) {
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
                    orchestrator::execute_batch_plan_with_progress(
                        &entry.session,
                        &entry.probe,
                        &item.plan,
                        Some(&app_handle),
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
                    if done.new_target_ip.is_none() {
                        if let Ok(fresh_probe) = probe::run_system_probe(&entry.session).await {
                            let mut guard = tabs_arc.lock().await;
                            if let Some(slot) = guard.get_mut(&item.tab_id) {
                                slot.probe = fresh_probe;
                            }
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
                        cancel_arc.store(true, Ordering::SeqCst);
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
