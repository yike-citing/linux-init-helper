use crate::models::{
    BatchInitPlan, DryRunStepPreview, HostProbeInfo, StepProgressPayload, UserPasswordReq,
};
use crate::ops::{boot_scripts, clone_base, disks, firewall, mirrors, network, packages, ssh_hardening, users};
use crate::ssh::{
    emit_log, emit_progress, register_expected_host_key_rotation, ActiveSshSession, CancelHandle,
    ExecOutput, DEFAULT_EXEC_TIMEOUT_SECS,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};

fn check_cancelled(cancel: Option<&CancelHandle>) -> Result<()> {
    if let Some(c) = cancel {
        if c.is_cancelled() {
            anyhow::bail!("初始化任务已被用户主动取消");
        }
    }
    Ok(())
}

async fn run_cancellable_script(
    session: &ActiveSshSession,
    script: &str,
    app: Option<&tauri::AppHandle>,
    step_label: &str,
    err_prefix: &str,
    cancel: Option<&CancelHandle>,
) -> Result<ExecOutput> {
    check_cancelled(cancel)?;
    let out = session
        .exec_privileged_with_cancel_timeout(
            script,
            app,
            step_label,
            cancel,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("{}: {}", err_prefix, out.combined_error());
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchExecutionResult {
    pub completed_steps: usize,
    pub total_steps: usize,
    pub new_target_ip: Option<String>,
    pub new_hostname: Option<String>,
    pub generated_key_path: Option<String>,
    pub summary: String,
}

/// 生成一键初始化计划的安全拓扑顺序预览（Dry-Run 命令预览，敏感密码自动脱敏为 `********`）
pub fn preview_batch_plan(
    probe: &HostProbeInfo,
    plan: &BatchInitPlan,
) -> Result<Vec<DryRunStepPreview>, String> {
    let target_os = if probe.is_live_installer {
        plan.target_os_family
    } else {
        probe.os_family
    };
    if target_os == crate::models::OsFamily::Windows {
        let wp = plan
            .windows_plan
            .as_ref()
            .ok_or_else(|| "请先配置至少一项 Windows 初始化选项".to_string())?;
        return crate::ops::win_init::preview_windows_plan(probe, wp);
    }
    if target_os == crate::models::OsFamily::Esxi {
        let ep = plan
            .esxi_plan
            .as_ref()
            .ok_or_else(|| "请先配置至少一项 ESXi 初始化选项".to_string())?;
        return crate::ops::esxi_init::preview_esxi_plan(probe, ep);
    }
    let mut steps = Vec::new();
    let mut order = 1usize;

    // 1. 克隆去重
    if plan.enable_clone_dedup {
        if let Some(cd) = &plan.clone_dedup {
            if cd.reset_machine_id
                || cd.regenerate_ssh_host_keys
                || cd.clean_history_and_logs
                || cd.expand_rootfs
            {
                let script = clone_base::build_clone_dedup_script(cd);
                steps.push(DryRunStepPreview {
                    order,
                    stage: "克隆去重".to_string(),
                    title: "重置 machine-id / 重新生成 SSH Host Keys / 根分区扩容 / 清理残留".to_string(),
                    risk_note: Some("不中断当前连接；重置后下次通过 SSH 客户端首次连接可能提示更新 known_hosts 指纹".to_string()),
                    commands: vec![script],
                });
                order += 1;
            }
        }
    }

    // 2. 时区与时间预校准（排在 HTTPS 换源前！）
    if plan.enable_baseline {
        if let Some(bl) = &plan.baseline {
            if bl.timezone.is_some() || bl.enable_ntp {
                let script = clone_base::build_timezone_ntp_script(bl)?;
                steps.push(DryRunStepPreview {
                    order,
                    stage: "时区与校时".to_string(),
                    title: "设置系统时区并校准系统时间（预防 HTTPS 软件源证书时间报错）".to_string(),
                    risk_note: None,
                    commands: vec![script],
                });
                order += 1;
            }
        }
    }

    // 3. 一键换源
    if plan.enable_mirror {
        if let Some(mr) = &plan.mirror {
            let script = mirrors::build_mirror_switch_script(probe, mr)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "软件源切换".to_string(),
                title: format!("备份原源并切换至镜像源 [{}]，刷新软件包索引", mr.mirror_id),
                risk_note: Some("原软件源将自动备份至 initbackup_orig 目录，支持随时一键还原".to_string()),
                commands: vec![script],
            });
            order += 1;
        }
    }

    // 4. 软件包安装与卸载（跨 16 种包管理器）
    if plan.enable_baseline {
        if let Some(bl) = &plan.baseline {
            if !bl.packages.is_empty() || !bl.remove_packages.is_empty() {
                let pkg_script = packages::build_package_ops_script(
                    probe,
                    &bl.packages,
                    &bl.remove_packages,
                    bl.purge_package_configs,
                )?;
                if !pkg_script.is_empty() {
                    steps.push(DryRunStepPreview {
                        order,
                        stage: "软件包管理".to_string(),
                        title: format!(
                            "包管理 ({})：安装 {} 项 / 卸载 {} 项{}",
                            probe.pkg_manager,
                            bl.packages.len(),
                            bl.remove_packages.len(),
                            if !bl.remove_packages.is_empty() && bl.purge_package_configs {
                                "（含清理配置）"
                            } else {
                                ""
                            }
                        ),
                        risk_note: if !bl.remove_packages.is_empty() {
                            Some("内置防误删保护：禁止卸载 SSH、systemd/init、bash、包管理器与网络底层核心包".to_string())
                        } else {
                            None
                        },
                        commands: vec![pkg_script],
                    });
                    order += 1;
                }
            }
        }
    }

    // 4b. 磁盘分区、格式化与挂载点管理（排在软件包管理之后、开机业务脚本之前）
    if plan.enable_storage_mgmt {
        if let Some(st_req) = &plan.storage_mgmt {
            if !st_req.tasks.is_empty() {
                let script = disks::build_storage_mgmt_script(probe, st_req)?;
                let has_destructive = st_req
                    .tasks
                    .iter()
                    .any(|t| t.op_type == "init_disk" || (t.op_type == "mount_or_format_part" && t.format_before_mount));
                steps.push(DryRunStepPreview {
                    order,
                    stage: "磁盘分区与挂载".to_string(),
                    title: format!("执行 {} 项磁盘分区 / 格式化 / 挂载任务", st_req.tasks.len()),
                    risk_note: Some(if has_destructive {
                        "高危不可逆操作：包含重分区或格式化任务！已启用系统盘硬锁定与 /etc/fstab mount -a 自动回滚保护".to_string()
                    } else {
                        "已启用系统盘硬锁定、UUID 持久化绑定与 /etc/fstab mount -a 自动回滚保护".to_string()
                    }),
                    commands: vec![script],
                });
                order += 1;
            }
        }
    }

    // 5. 其余系统基线配置（SELinux、Swap、内核参数、防休眠、自定义脚本；防火墙已统一由独立 firewall.rs 管理）
    if plan.enable_baseline {
        if let Some(bl) = &plan.baseline {
            let script = clone_base::build_baseline_main_script(probe, bl, false)?;
            // 只要除了 header 以外还有实质命令才展示步骤
            if script.lines().count() > 2 {
                steps.push(DryRunStepPreview {
                    order,
                    stage: "系统基线".to_string(),
                    title: "SELinux / Swap / 内核调优与防休眠".to_string(),
                    risk_note: None,
                    commands: vec![script],
                });
                order += 1;
            }
        }
    }

    // 5. 用户创建 / 修改 / 改密 / 删除
    if plan.enable_create_user {
        if let Some(cu) = &plan.create_user {
            let script = users::build_create_user_script(cu, true)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "用户管理".to_string(),
                title: format!("创建用户 '{}' 并配置权限", cu.username.trim()),
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    if plan.enable_modify_user {
        if let Some(mu) = &plan.modify_user {
            let script = users::build_modify_user_script(mu, &probe.connected_user)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "用户管理".to_string(),
                title: format!(
                    "修改/重命名用户 '{}' -> '{}'",
                    mu.old_username.trim(),
                    mu.new_username.trim()
                ),
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    if plan.enable_change_user_pwd {
        if let Some(cp) = &plan.change_user_pwd {
            let script = users::build_change_password_script(cp, true)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "用户管理".to_string(),
                title: format!("修改用户 '{}' 的登录密码", cp.username.trim()),
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    if plan.enable_change_root_pwd {
        if let Some(rpwd) = &plan.root_new_password {
            let req = UserPasswordReq {
                username: "root".to_string(),
                new_password: rpwd.clone(),
            };
            let script = users::build_change_password_script(&req, true)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "用户管理".to_string(),
                title: "更新 root 超级管理员密码".to_string(),
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    if plan.enable_delete_user {
        if let Some(du) = &plan.delete_user {
            let script = users::build_delete_user_script(du, &probe.connected_user)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "用户管理".to_string(),
                title: format!("删除用户 '{}'", du.username.trim()),
                risk_note: Some("将清理该用户进程并按选项移除主目录，请确认账号不再使用".to_string()),
                commands: vec![script],
            });
            order += 1;
        }
    }

    // 6. SSH 密钥免密与安全加固
    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            let cmds = ssh_hardening::preview_ssh_key_commands(sk, &probe.connected_user)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "SSH免密与加固".to_string(),
                title: if sk.disable_password_login {
                    "部署公钥免密登录 -> 独立新连接自检通过 -> 安全关闭密码登录".to_string()
                } else {
                    "部署公钥配置免密登录并验证连接".to_string()
                },
                risk_note: if sk.disable_password_login {
                    Some("内置防锁死保护：若新连接私钥认证自检未通过，将自动终止关闭密码登录操作".to_string())
                } else {
                    None
                },
                commands: cmds,
            });
            order += 1;
        }
    } else if plan.enable_sshd_policy_only
        && (plan.sshd_password_auth != "keep" || plan.sshd_permit_root != "keep")
    {
        let script = if plan.sshd_password_auth == "yes" && plan.sshd_permit_root == "keep" {
            ssh_hardening::build_enable_password_login_script()
        } else {
            ssh_hardening::build_sshd_hardening_script(
                plan.sshd_password_auth == "no",
                &plan.sshd_permit_root,
            )
        };
        steps.push(DryRunStepPreview {
            order,
            stage: "SSH安全策略".to_string(),
            title: format!(
                "调整 SSH 登录策略 (密码登录: {}, PermitRootLogin: {})",
                plan.sshd_password_auth, plan.sshd_permit_root
            ),
            risk_note: if plan.sshd_password_auth == "no" {
                Some("关闭密码登录前会校验证当前会话是否已采用私钥登录，防止误锁死".to_string())
            } else {
                None
            },
            commands: vec![script],
        });
        order += 1;
    }

    let upcoming_ip_mode = if plan.enable_ip_change {
        plan.ip_config.as_ref().map(|ip| ip.mode.trim())
    } else {
        None
    };
    let effective_hostname = if plan.enable_hostname {
        plan.hostname
            .as_ref()
            .map(|h| h.new_hostname.trim())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    // 7. 主机名与 mDNS
    if plan.enable_hostname {
        if let Some(hn) = &plan.hostname {
            let script = network::build_hostname_script(probe, hn, upcoming_ip_mode)?;
            let title = if hn.sync_dhcp_hostname {
                format!(
                    "修改主机名为 '{}'、更新 /etc/hosts 并同步刷新路由器 DHCP Option 12",
                    hn.new_hostname.trim()
                )
            } else {
                format!("修改主机名为 '{}' 并同步更新 /etc/hosts", hn.new_hostname.trim())
            };
            steps.push(DryRunStepPreview {
                order,
                stage: "主机名".to_string(),
                title,
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    if plan.enable_mdns {
        if let Some(md) = &plan.mdns {
            let script = network::build_mdns_script(probe, md)?;
            let target_h = if plan.enable_hostname {
                plan.hostname
                    .as_ref()
                    .map(|h| h.new_hostname.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&probe.hostname)
            } else {
                &probe.hostname
            };
            steps.push(DryRunStepPreview {
                order,
                stage: "mDNS零配置网络".to_string(),
                title: format!("配置 avahi-daemon 并广播 {}.local 域名", target_h),
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    // 8. 开机启动脚本部署与编排
    if plan.enable_boot_script {
        if let Some(bs) = &plan.boot_script {
            let script = boot_scripts::build_boot_script_deploy_script(probe, bs)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "开机脚本与编排".to_string(),
                title: format!(
                    "部署开机脚本 [{}] 至 {} 并注册 {} 启动编排",
                    bs.name.trim(),
                    if bs.remote_script_path.trim().is_empty() {
                        "/usr/local/bin/<name>.sh"
                    } else {
                        bs.remote_script_path.trim()
                    },
                    probe.init_system
                ),
                risk_note: None,
                commands: vec![script],
            });
            order += 1;
        }
    }

    // 8b. 独立防火墙管理（[Run-P0-4] 严格移至全部耗时非网络步骤如磁盘/Swap/包安装/开机脚本完成之后、紧挨切 IP 之前，杜绝后续耗时步骤 >60s 拖爆防火墙看门狗回滚！）
    if plan.enable_firewall_mgmt {
        if let Some(fw_req) = &plan.firewall_mgmt {
            let script = firewall::build_firewall_mgmt_script(probe, fw_req)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "防火墙管理".to_string(),
                title: format!(
                    "防火墙 ({})：服务动作 [{}] / 新增 {} 条 / 删除 {} 条",
                    probe.firewall_info.backend,
                    fw_req.service_action,
                    fw_req.add_rules.len(),
                    fw_req.remove_rule_ids.len()
                ),
                risk_note: Some(format!(
                    "内置防锁死保护：自动优先放行并保护当前 SSH 端口 ({}/tcp)",
                    probe.ssh_port
                )),
                commands: vec![script],
            });
            order += 1;
        }
    }

    // 9. 最后一步：切换网卡静态 IP
    if plan.enable_ip_change {
        if let Some(ip_req) = &plan.ip_config {
            let script =
                network::build_ip_config_script_with_hostname(probe, ip_req, effective_hostname)?;
            steps.push(DryRunStepPreview {
                order,
                stage: "切换网络IP (收尾阶段)".to_string(),
                title: format!(
                    "通过 {:?} 将网卡 {} 切换为 {} ({})",
                    probe.network_manager,
                    ip_req.nic_name,
                    ip_req.mode,
                    ip_req.ipv4_cidr.as_deref().unwrap_or("DHCP")
                ),
                risk_note: Some("此步骤固定排在最后执行！切换 IP 后原 SSH 连接会断开，客户端将自动尝试向新 IP 发起重连".to_string()),
                commands: vec![script],
            });
        }
    }

    if steps.is_empty() {
        return Err("请至少勾选一项要执行的初始化操作".to_string());
    }

    Ok(steps)
}

/// 按照安全拓扑顺序依次执行一键初始化计划，并实时向前端推送步骤进度与终端流日志
pub async fn execute_batch_plan(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &BatchInitPlan,
    app: &tauri::AppHandle,
) -> Result<BatchExecutionResult> {
    execute_batch_plan_with_progress(session, probe, plan, Some(app), |p| {
        emit_progress(Some(app), p);
    })
    .await
}

/// 可复用的拓扑顺序核心执行器（兼容旧签名，内部委托至支持毫秒级真取消的 `execute_batch_plan_with_progress_and_cancel`）
pub async fn execute_batch_plan_with_progress<F>(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &BatchInitPlan,
    app: Option<&tauri::AppHandle>,
    on_progress: F,
) -> Result<BatchExecutionResult>
where
    F: FnMut(StepProgressPayload) + Send,
{
    execute_batch_plan_with_progress_and_cancel(session, probe, plan, app, None, on_progress).await
}

/// 可复用的拓扑顺序核心执行器（全链路接入 `CancelHandle`，每个阶段前与远端命令执行中均可毫秒级中止）
pub async fn execute_batch_plan_with_progress_and_cancel<F>(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &BatchInitPlan,
    app: Option<&tauri::AppHandle>,
    cancel: Option<CancelHandle>,
    mut on_progress: F,
) -> Result<BatchExecutionResult>
where
    F: FnMut(StepProgressPayload) + Send,
{
    check_cancelled(cancel.as_ref())?;

    if probe.os_family == crate::models::OsFamily::Windows {
        let wp = plan
            .windows_plan
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("缺少 Windows 初始化计划参数"))?;
        return crate::ops::win_init::execute_windows_plan_with_progress_and_cancel(
            session,
            probe,
            wp,
            app,
            cancel,
            on_progress,
        )
        .await;
    }
    if probe.os_family == crate::models::OsFamily::Esxi {
        let ep = plan
            .esxi_plan
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("缺少 ESXi 初始化计划参数"))?;
        return crate::ops::esxi_init::execute_esxi_plan_with_progress_and_cancel(
            session,
            probe,
            ep,
            app,
            cancel,
            on_progress,
        )
        .await;
    }
    // 先调用 preview 做一遍全量静态参数与子网合法性校验，避免执行到一半才发现 IP 格式填错！
    let preview_steps = preview_batch_plan(probe, plan).map_err(anyhow::Error::msg)?;
    let total = preview_steps.len();
    let mut current = 0usize;
    let mut new_target_ip: Option<String> = None;
    let mut new_hostname: Option<String> = None;
    let mut generated_key_path: Option<String> = None;

    emit_log(
        app,
        "info",
        "一键初始化编排",
        format!("参数预检全部通过，共规划 {} 个拓扑阶段，开始按安全顺序执行...", total),
    );

    // 阶段 1: 克隆去重
    if plan.enable_clone_dedup {
        if let Some(cd) = &plan.clone_dedup {
            if cd.reset_machine_id
                || cd.regenerate_ssh_host_keys
                || cd.clean_history_and_logs
                || cd.expand_rootfs
            {
                check_cancelled(cancel.as_ref())?;
                current += 1;
                on_progress(StepProgressPayload {
                    current,
                    total,
                    title: "克隆主机去重 / 分区扩容".into(),
                    status: "running".into(),
                    new_target_ip: None,
                });
                if cd.regenerate_ssh_host_keys {
                    // 与三态 TOFU 引擎联动：登记预期 SSH Host Key 轮换窗口（600s），避免后续重连被误判为 MITM
                    register_expected_host_key_rotation(
                        &session.config.host,
                        session.config.port,
                        600,
                    );
                    if plan.enable_ip_change {
                        if let Some(ip_cfg) = &plan.ip_config {
                            if ip_cfg.mode.trim() == "static" {
                                if let Some(raw_cidr) = ip_cfg.ipv4_cidr.as_deref() {
                                    let target_ip =
                                        raw_cidr.split('/').next().unwrap_or(raw_cidr).trim();
                                    if !target_ip.is_empty() {
                                        register_expected_host_key_rotation(
                                            target_ip,
                                            session.config.port,
                                            600,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                let script = clone_base::build_clone_dedup_script(cd);
                run_cancellable_script(
                    session,
                    &script,
                    app,
                    "克隆主机去重",
                    "克隆去重执行失败",
                    cancel.as_ref(),
                )
                .await?;
            }
        }
    }

    // 阶段 2: 时区与校时
    if plan.enable_baseline {
        if let Some(bl) = &plan.baseline {
            if bl.timezone.is_some() || bl.enable_ntp {
                check_cancelled(cancel.as_ref())?;
                current += 1;
                on_progress(StepProgressPayload {
                    current,
                    total,
                    title: "设置系统时区与校准时间".into(),
                    status: "running".into(),
                    new_target_ip: None,
                });
                let tz_script =
                    clone_base::build_timezone_ntp_script(bl).map_err(anyhow::Error::msg)?;
                run_cancellable_script(
                    session,
                    &tz_script,
                    app,
                    "时区与校时",
                    "时区与校时失败",
                    cancel.as_ref(),
                )
                .await?;
            }
        }
    }

    // 阶段 3: 一键换源
    if plan.enable_mirror {
        if let Some(mr) = &plan.mirror {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("切换软件源 ({})", mr.mirror_id),
                status: "running".into(),
                new_target_ip: None,
            });
            let script =
                mirrors::build_mirror_switch_script(probe, mr).map_err(anyhow::Error::msg)?;
            run_cancellable_script(
                session,
                &script,
                app,
                "一键换源",
                "切换软件源失败",
                cancel.as_ref(),
            )
            .await?;
        }
    }

    // 阶段 4: 软件包管理（安装与卸载）
    if plan.enable_baseline {
        if let Some(bl) = &plan.baseline {
            if !bl.packages.is_empty() || !bl.remove_packages.is_empty() {
                check_cancelled(cancel.as_ref())?;
                current += 1;
                on_progress(StepProgressPayload {
                    current,
                    total,
                    title: format!(
                        "软件包管理 (安装{}项 / 卸载{}项)",
                        bl.packages.len(),
                        bl.remove_packages.len()
                    ),
                    status: "running".into(),
                    new_target_ip: None,
                });
                let pkg_script = packages::build_package_ops_script(
                    probe,
                    &bl.packages,
                    &bl.remove_packages,
                    bl.purge_package_configs,
                )
                .map_err(anyhow::Error::msg)?;
                if !pkg_script.trim().is_empty() {
                    run_cancellable_script(
                        session,
                        &pkg_script,
                        app,
                        "软件包管理",
                        "软件包安装/卸载执行失败",
                        cancel.as_ref(),
                    )
                    .await?;
                    emit_log(app, "success", "软件包管理", "所选软件包安装/卸载全部执行完成");
                }
            }
        }
    }

    // 阶段 4b: 磁盘分区、格式化与挂载点管理
    if plan.enable_storage_mgmt {
        if let Some(st_req) = &plan.storage_mgmt {
            if !st_req.tasks.is_empty() {
                check_cancelled(cancel.as_ref())?;
                current += 1;
                on_progress(StepProgressPayload {
                    current,
                    total,
                    title: format!("执行 {} 项磁盘分区/格式化/挂载任务", st_req.tasks.len()),
                    status: "running".into(),
                    new_target_ip: None,
                });
                let st_script =
                    disks::build_storage_mgmt_script(probe, st_req).map_err(anyhow::Error::msg)?;
                run_cancellable_script(
                    session,
                    &st_script,
                    app,
                    "磁盘分区与挂载",
                    "磁盘操作失败",
                    cancel.as_ref(),
                )
                .await?;
            }
        }
    }

    // 阶段 5: 其余系统基线配置（不含旧版防火墙覆写）
    if plan.enable_baseline {
        if let Some(bl) = &plan.baseline {
            let main_script =
                clone_base::build_baseline_main_script(probe, bl, false).map_err(anyhow::Error::msg)?;
            if main_script.lines().count() > 2 {
                check_cancelled(cancel.as_ref())?;
                current += 1;
                on_progress(StepProgressPayload {
                    current,
                    total,
                    title: "系统基线调优（SELinux/Swap/内核）".into(),
                    status: "running".into(),
                    new_target_ip: None,
                });
                run_cancellable_script(
                    session,
                    &main_script,
                    app,
                    "系统基线配置",
                    "系统基线配置执行失败",
                    cancel.as_ref(),
                )
                .await?;
            }
        }
    }

    // 阶段 5b: 创建 / 修改 / 改密 / 删除用户
    if plan.enable_create_user {
        if let Some(cu) = &plan.create_user {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("创建/更新用户 {}", cu.username.trim()),
                status: "running".into(),
                new_target_ip: None,
            });
            let script = users::build_create_user_script(cu, false).map_err(anyhow::Error::msg)?;
            run_cancellable_script(
                session,
                &script,
                app,
                "创建用户",
                "创建用户失败",
                cancel.as_ref(),
            )
            .await?;
        }
    }

    if plan.enable_modify_user {
        if let Some(mu) = &plan.modify_user {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("修改用户 {} -> {}", mu.old_username.trim(), mu.new_username.trim()),
                status: "running".into(),
                new_target_ip: None,
            });
            let script = users::build_modify_user_script(mu, &session.config.username)
                .map_err(anyhow::Error::msg)?;
            run_cancellable_script(
                session,
                &script,
                app,
                "修改用户属性",
                "修改用户失败",
                cancel.as_ref(),
            )
            .await?;
        }
    }

    if plan.enable_change_user_pwd {
        if let Some(cp) = &plan.change_user_pwd {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("修改用户 {} 密码", cp.username.trim()),
                status: "running".into(),
                new_target_ip: None,
            });
            let script =
                users::build_change_password_script(cp, false).map_err(anyhow::Error::msg)?;
            run_cancellable_script(
                session,
                &script,
                app,
                "修改用户密码",
                "修改密码失败",
                cancel.as_ref(),
            )
            .await?;
        }
    }

    if plan.enable_change_root_pwd {
        if let Some(rpwd) = &plan.root_new_password {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: "更新 root 管理员密码".into(),
                status: "running".into(),
                new_target_ip: None,
            });
            let req = UserPasswordReq {
                username: "root".into(),
                new_password: rpwd.clone(),
            };
            let script =
                users::build_change_password_script(&req, false).map_err(anyhow::Error::msg)?;
            run_cancellable_script(
                session,
                &script,
                app,
                "修改用户密码",
                "更新 root 密码失败",
                cancel.as_ref(),
            )
            .await?;
        }
    }

    if plan.enable_delete_user {
        if let Some(du) = &plan.delete_user {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("删除用户 {}", du.username.trim()),
                status: "running".into(),
                new_target_ip: None,
            });
            let script = users::build_delete_user_script(du, &session.config.username)
                .map_err(anyhow::Error::msg)?;
            run_cancellable_script(
                session,
                &script,
                app,
                "删除用户",
                "删除用户失败",
                cancel.as_ref(),
            )
            .await?;
        }
    }

    // 阶段 6: SSH 密钥免密与防锁死加固
    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: "部署 SSH 免密密钥并执行防锁死验证加固".into(),
                status: "running".into(),
                new_target_ip: None,
            });
            let res = ssh_hardening::exec_ssh_key_setup_with_cancel(
                session,
                sk,
                app,
                cancel.as_ref(),
            )
            .await?;
            generated_key_path = Some(res.private_key_path);
        }
    } else if plan.enable_sshd_policy_only
        && (plan.sshd_password_auth != "keep" || plan.sshd_permit_root != "keep")
    {
        check_cancelled(cancel.as_ref())?;
        current += 1;
        on_progress(StepProgressPayload {
            current,
            total,
            title: "更新 SSH 服务安全策略".into(),
            status: "running".into(),
            new_target_ip: None,
        });
        if plan.sshd_password_auth == "no"
            && session.config.auth_method != crate::models::SshAuthMethod::PrivateKey
        {
            anyhow::bail!("当前使用密码登录且未同时勾选配置免密密钥，为防止锁死，禁止直接关闭密码登录！请同时勾选「部署 SSH 私钥免密登录」或改用私钥连接后再试。");
        }
        let script = if plan.sshd_password_auth == "yes" && plan.sshd_permit_root == "keep" {
            ssh_hardening::build_enable_password_login_script()
        } else {
            ssh_hardening::build_sshd_hardening_script(
                plan.sshd_password_auth == "no",
                &plan.sshd_permit_root,
            )
        };
        run_cancellable_script(
            session,
            &script,
            app,
            "SSH安全策略",
            "更新 SSH 安全策略失败",
            cancel.as_ref(),
        )
        .await?;
    }

    let upcoming_ip_mode = if plan.enable_ip_change {
        plan.ip_config.as_ref().map(|ip| ip.mode.trim())
    } else {
        None
    };

    // 阶段 7: 主机名与 mDNS
    if plan.enable_hostname {
        if let Some(hn) = &plan.hostname {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("配置主机名为 {}", hn.new_hostname.trim()),
                status: "running".into(),
                new_target_ip: None,
            });
            network::exec_hostname_config_with_cancel(
                session,
                probe,
                hn,
                upcoming_ip_mode,
                app,
                cancel.as_ref(),
            )
            .await?;
            new_hostname = Some(hn.new_hostname.trim().to_string());
        }
    }

    if plan.enable_mdns {
        if let Some(md) = &plan.mdns {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: "配置 mDNS (.local 零配置域名广播)".into(),
                status: "running".into(),
                new_target_ip: None,
            });
            network::exec_mdns_config_with_cancel(session, probe, md, app, cancel.as_ref()).await?;
        }
    }

    // 阶段 8: 开机脚本部署与启动编排
    if plan.enable_boot_script {
        if let Some(bs) = &plan.boot_script {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("部署开机启动脚本 ({})", bs.name.trim()),
                status: "running".into(),
                new_target_ip: None,
            });
            let script = boot_scripts::build_boot_script_deploy_script(probe, bs)
                .map_err(anyhow::Error::msg)?;
            let out = run_cancellable_script(
                session,
                &script,
                app,
                "部署开机启动脚本",
                "部署开机脚本失败",
                cancel.as_ref(),
            )
            .await?;
            emit_log(
                app,
                "success",
                "部署开机启动脚本",
                out.stdout.lines().last().unwrap_or("开机脚本部署成功"),
            );
        }
    }

    // 阶段 8b: 独立防火墙管理（[Run-P0-4] 紧挨切换静态 IP 之前执行，彻底避免磁盘/Swap/软件包/开机脚本耗时 >60s 拖爆防火墙 60s 回滚看门狗！）
    if plan.enable_firewall_mgmt {
        if let Some(fw_req) = &plan.firewall_mgmt {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!(
                    "应用防火墙策略 (新增{}条 / 删除{}条)",
                    fw_req.add_rules.len(),
                    fw_req.remove_rule_ids.len()
                ),
                status: "running".into(),
                new_target_ip: None,
            });
            firewall::exec_firewall_mgmt_with_cancel(session, probe, fw_req, app, cancel.as_ref())
                .await?;
        }
    }

    // 阶段 9: 收尾切换 IP
    if plan.enable_ip_change {
        if let Some(ip_req) = &plan.ip_config {
            check_cancelled(cancel.as_ref())?;
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: format!("切换网卡 {} 网络配置", ip_req.nic_name),
                status: "running".into(),
                new_target_ip: None,
            });
            new_target_ip = network::exec_ip_config_with_cancel(
                session,
                probe,
                ip_req,
                new_hostname.as_deref(),
                app,
                cancel.as_ref(),
            )
            .await?;
        }
    }

    on_progress(StepProgressPayload {
        current: total,
        total,
        title: "全部初始化步骤执行完毕".into(),
        status: "done".into(),
        new_target_ip: new_target_ip.clone(),
    });

    let summary = if let Some(ip) = &new_target_ip {
        format!(
            "全部 {} 个初始化阶段已执行完成！远端主机正在切换至新 IP: {}",
            total, ip
        )
    } else {
        format!("全部 {} 个初始化阶段已成功执行完毕！", total)
    };

    emit_log(app, "success", "一键初始化编排", &summary);

    Ok(BatchExecutionResult {
        completed_steps: current,
        total_steps: total,
        new_target_ip,
        new_hostname,
        generated_key_path,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        BaselineConfigReq, BootScriptConfigReq, FirewallConfigReq, FirewallProbeInfo, IpConfigReq,
        NetworkManagerKind, NicInfo,
    };

    #[test]
    fn test_linux_orchestrator_places_firewall_after_slow_steps_and_before_ip_change() {
        let mut probe = crate::ops::probe::parse_probe_output(
            "===SECTION:OS===\nID=ubuntu\nVERSION_ID=\"24.04\"\n===SECTION:SOC_ENV===\nPKG_MGR=apt\nINIT_SYS=systemd\n",
            "10.0.0.10",
            22,
            "root",
            true,
            true,
        )
        .unwrap();
        probe.network_manager = NetworkManagerKind::Netplan;
        probe.nics = vec![NicInfo {
            name: "eth0".into(),
            mac: "00:11:22:33:44:55".into(),
            state: "UP".into(),
            ipv4_cidr: "10.0.0.10/24".into(),
            gateway: "10.0.0.1".into(),
            dns: vec!["223.5.5.5".into()],
            connection_name: String::new(),
            is_primary: true,
            is_dhcp: false,
        }];
        probe.firewall_type = "ufw".into();
        probe.firewall_info = FirewallProbeInfo {
            backend: "ufw".into(),
            active: false,
            enabled_on_boot: false,
            default_incoming: "deny".into(),
            default_outgoing: "allow".into(),
            default_zone: String::new(),
            available_zones: vec![],
            rules: vec![],
            listening_ports: vec![],
        };

        let mut plan: BatchInitPlan = serde_json::from_str("{}").unwrap();
        plan.enable_baseline = true;
        plan.baseline = Some(BaselineConfigReq {
            timezone: Some("Asia/Shanghai".into()),
            enable_ntp: false,
            ntp_server: None,
            packages: vec!["htop".into()],
            remove_packages: vec![],
            purge_package_configs: false,
            disable_firewall: false,
            firewall_allow_ports: vec![],
            selinux_target: "keep".into(),
            swap_action: "create".into(),
            swap_size_mb: 1024,
            optimize_limits_nofile: false,
            enable_bbr: false,
            enable_ipv4_forward: false,
            disable_sleep_suspend: false,
            limit_journal_size: false,
            cpu_governor: "keep".into(),
            custom_post_script: None,
        });
        plan.enable_boot_script = true;
        plan.boot_script = Some(BootScriptConfigReq {
            name: "my_agent".into(),
            description: "Agent".into(),
            local_script_path: None,
            script_content: "echo hi\n".into(),
            remote_script_path: "/usr/local/bin/my_agent.sh".into(),
            script_args: String::new(),
            run_user: "root".into(),
            working_dir: None,
            run_type: "oneshot".into(),
            timing_mode: "immediate".into(),
            delay_sec: 0,
            install_target: "multi-user.target".into(),
            sysv_priority: 95,
            after_units: vec![],
            before_units: vec![],
            timeout_sec: 60,
            run_immediately: false,
        });
        plan.enable_firewall_mgmt = true;
        plan.firewall_mgmt = Some(FirewallConfigReq {
            service_action: "enable".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "deny".into(),
            default_outgoing_policy: "allow".into(),
            target_zone: String::new(),
            add_rules: vec![],
            remove_rule_ids: vec![],
            rollback_timeout_secs: 60,
        });
        plan.enable_ip_change = true;
        plan.ip_config = Some(IpConfigReq {
            nic_name: "eth0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.10/24".into()),
            gateway: Some("10.0.10.1".into()),
            rollback_timeout_secs: 60,
            ..Default::default()
        });

        let steps = preview_batch_plan(&probe, &plan).unwrap();
        let stages: Vec<&str> = steps.iter().map(|s| s.stage.as_str()).collect();
        let pos_pkg = stages.iter().position(|s| *s == "软件包管理").unwrap();
        let pos_base = stages.iter().position(|s| *s == "系统基线").unwrap();
        let pos_boot = stages.iter().position(|s| *s == "开机脚本与编排").unwrap();
        let pos_fw = stages.iter().position(|s| *s == "防火墙管理").unwrap();
        let pos_ip = stages.iter().position(|s| s.contains("切换网络IP")).unwrap();
        assert!(pos_pkg < pos_fw && pos_base < pos_fw && pos_boot < pos_fw);
        assert_eq!(pos_fw + 1, pos_ip);
    }
}
