use crate::models::{
    DryRunStepPreview, EsxiDatastoreTaskSpec, EsxiInitPlan, EsxiLocalShReq, EsxiRulesetUpdateSpec,
    HostProbeInfo, IpConfigReq, StepProgressPayload,
};
use crate::ops::orchestrator::BatchExecutionResult;
use crate::ops::shell_util::sh_quote;
use crate::ops::win_init::resolve_or_generate_keypair;
use crate::ssh::{emit_log, emit_progress, verify_independent_private_key_login, ActiveSshSession};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};

fn secret_or_mask(s: &str, mask: bool) -> String {
    if mask && !s.is_empty() {
        "********".to_string()
    } else {
        s.to_string()
    }
}

fn validate_esxi_name(raw: &str, label: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(format!("{} 长度需在 1~64 之间", label));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("{} 仅支持英文字母、数字、点、下划线或连字符: '{}'", label, raw));
    }
    Ok(s.to_string())
}

fn prefix_to_mask(prefix: u8) -> String {
    let m: u32 = if prefix == 0 {
        0
    } else {
        (!0u32) << (32 - prefix.min(32))
    };
    let b = m.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

// ==================== 1. Host Accounts, RBAC Roles & Security Policies ====================

pub fn build_esxi_accounts_sh(plan: &EsxiInitPlan, mask_secrets: bool) -> Result<String, String> {
    let mut lines = vec!["set -e".to_string()];

    if plan.relax_password_policy {
        lines.push(
            "esxcli system settings advanced set -o /Security/PasswordQualityControl -s \"retry=3 min=disabled,disabled,disabled,7,7\""
                .to_string(),
        );
    }

    if plan.enable_lockout_policy {
        lines.push(format!(
            "esxcli system settings advanced set -o /Security/AccountLockFailures -i {}\n\
esxcli system settings advanced set -o /Security/AccountUnlockTime -i {}",
            plan.account_lock_failures,
            plan.account_unlock_time_sec.max(60)
        ));
    }

    if plan.enable_create_account {
        if let Some(ca) = &plan.create_account {
            let u = validate_esxi_name(&ca.username, "ESXi 账号名")?;
            if !mask_secrets && ca.password.is_empty() {
                return Err(format!("新建 ESXi 账号 '{}' 时密码不能为空", u));
            }
            let pwd = secret_or_mask(&ca.password, mask_secrets);
            let desc = if ca.description.trim().is_empty() {
                u.as_str()
            } else {
                ca.description.trim()
            };
            let role = match ca.role.as_str() {
                "ReadOnly" | "NoAccess" => ca.role.as_str(),
                _ => "Admin",
            };
            lines.push(format!(
                "esxcli system account add -d {d} -i {u} -p {p} -c {p} || esxcli system account set -i {u} -p {p} -c {p}\n\
vim-cmd vimsvc/auth/entity_permission_add vim.Folder:ha-folder-root {u} false {role} true",
                d = sh_quote(desc),
                u = sh_quote(&u),
                p = sh_quote(&pwd),
                role = role
            ));
        }
    }

    if plan.enable_change_pwd {
        if let Some(cp) = &plan.change_pwd {
            let u = validate_esxi_name(&cp.username, "ESXi 账号名")?;
            if !mask_secrets && cp.new_password.is_empty() {
                return Err("新密码不能为空".to_string());
            }
            let pwd = secret_or_mask(&cp.new_password, mask_secrets);
            lines.push(format!(
                "esxcli system account set -i {u} -p {p} -c {p}",
                u = sh_quote(&u),
                p = sh_quote(&pwd)
            ));
        }
    }

    if plan.enable_change_role {
        if let Some(cr) = &plan.change_role {
            let u = validate_esxi_name(&cr.username, "ESXi 账号名")?;
            let role = match cr.role.as_str() {
                "ReadOnly" | "NoAccess" => cr.role.as_str(),
                _ => "Admin",
            };
            lines.push(format!(
                "vim-cmd vimsvc/auth/entity_permission_add vim.Folder:ha-folder-root {} false {} true",
                sh_quote(&u),
                role
            ));
        }
    }

    if plan.enable_delete_account && !plan.delete_username.trim().is_empty() {
        let u = validate_esxi_name(&plan.delete_username, "待删除 ESXi 账号名")?;
        if u == "root" {
            return Err("安全拦截：禁止删除 ESXi root 超级管理员账户".to_string());
        }
        lines.push(format!(
            "vim-cmd vimsvc/auth/entity_permission_remove vim.Folder:ha-folder-root {u} false || true\n\
esxcli system account remove -i {u}",
            u = sh_quote(&u)
        ));
    }

    Ok(lines.join("\n"))
}

// ==================== 2. SSH Persistent Keys (/etc/ssh/keys-<user>), Shell & Warning ====================

pub fn build_esxi_ssh_key_sh(
    username: &str,
    pubkey_openssh: &str,
    overwrite: bool,
) -> String {
    let pk_b64 = B64.encode(format!("{}\n", pubkey_openssh.trim()).as_bytes());
    let key_dir = format!("/etc/ssh/keys-{}", username.trim());
    let write_op = if overwrite {
        format!("printf '%s' '{}' | base64 -d > {}/authorized_keys", pk_b64, key_dir)
    } else {
        format!(
            "PUB=$(printf '%s' '{}' | base64 -d)\ntouch {d}/authorized_keys\ngrep -Fq \"$PUB\" {d}/authorized_keys || printf '%s\\n' \"$PUB\" >> {d}/authorized_keys",
            pk_b64,
            d = key_dir
        )
    };
    format!(
        "mkdir -p {d}\n{write_op}\nchmod 700 {d}\nchmod 600 {d}/authorized_keys\n/sbin/auto-backup.sh >/dev/null 2>&1 || true",
        d = key_dir,
        write_op = write_op
    )
}

pub fn build_esxi_ssh_and_services_sh(plan: &EsxiInitPlan, effective_pw_auth: &str) -> String {
    let mut lines = vec!["set -e".to_string()];

    if effective_pw_auth == "no" || effective_pw_auth == "yes" {
        lines.push(format!(
            "if grep -qE '^[#[:space:]]*PasswordAuthentication' /etc/ssh/sshd_config; then\n\
  sed -i -E 's|^[#[:space:]]*PasswordAuthentication.*|PasswordAuthentication {v}|' /etc/ssh/sshd_config\n\
else\n\
  echo 'PasswordAuthentication {v}' >> /etc/ssh/sshd_config\n\
fi\n\
if grep -qE '^[#[:space:]]*ChallengeResponseAuthentication' /etc/ssh/sshd_config; then\n\
  sed -i -E 's|^[#[:space:]]*ChallengeResponseAuthentication.*|ChallengeResponseAuthentication {v}|' /etc/ssh/sshd_config\n\
fi\n\
/etc/init.d/SSH restart >/dev/null 2>&1 || true",
            v = effective_pw_auth
        ));
    }

    if plan.enable_services_policy {
        match plan.ssh_service_action.as_str() {
            "enable_on" => lines.push(
                "vim-cmd hostsvc/enable_ssh\nvim-cmd hostsvc/start_ssh\nchkconfig TSM-SSH on"
                    .to_string(),
            ),
            "disable_off" => lines.push(
                "chkconfig TSM-SSH off\nvim-cmd hostsvc/disable_ssh\nvim-cmd hostsvc/stop_ssh"
                    .to_string(),
            ),
            _ => {}
        }
        match plan.shell_service_action.as_str() {
            "enable_on" => lines.push(
                "vim-cmd hostsvc/enable_esx_shell\nvim-cmd hostsvc/start_esx_shell\nchkconfig TSM on"
                    .to_string(),
            ),
            "disable_off" => lines.push(
                "chkconfig TSM off\nvim-cmd hostsvc/disable_esx_shell\nvim-cmd hostsvc/stop_esx_shell"
                    .to_string(),
            ),
            _ => {}
        }
    }

    if plan.suppress_shell_warning {
        lines.push(
            "esxcli system settings advanced set -o /UserVars/SuppressShellWarning -i 1".to_string(),
        );
    }

    if plan.enable_shell_timeout {
        lines.push(format!(
            "esxcli system settings advanced set -o /UserVars/ESXiShellInteractiveTimeOut -i {}",
            plan.shell_timeout_sec
        ));
    }

    if plan.enable_lockdown_policy {
        match plan.lockdown_mode.as_str() {
            "disabled" => lines.push("vim-cmd -U dcui hostsvc/advopt/update Config.HostAgent.vmacore.soap.maxSessionCount 100 >/dev/null 2>&1 || true; esxcli system account list >/dev/null".to_string()),
            "normal" => lines.push("echo '提示：请通过 vCenter/DCUI 切换严格 Lockdown 模式以避免断开独立主机 SSH 管理'".to_string()),
            _ => {}
        }
    }

    if lines.len() > 1 {
        lines.push("/sbin/auto-backup.sh >/dev/null 2>&1 || true".to_string());
    }
    lines.join("\n")
}

// ==================== 3. Networking, PortGroups, Hostname & NTP ====================

pub fn build_esxi_network_meta_sh(plan: &EsxiInitPlan) -> Result<String, String> {
    let mut lines = vec!["set -e".to_string()];

    if plan.enable_hostname && !plan.fqdn_hostname.trim().is_empty() {
        let fqdn = validate_esxi_name(plan.fqdn_hostname.trim(), "ESXi 主机名/FQDN")?;
        lines.push(format!("esxcli system hostname set --fqdn={}", sh_quote(&fqdn)));
    }

    if plan.enable_ntp {
        let srvs: Vec<String> = plan
            .ntp_servers
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !srvs.is_empty() {
            let flags = srvs
                .iter()
                .map(|s| format!("-s {}", sh_quote(s)))
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!(
                "esxcli system ntp set {flags} -e true\nchkconfig ntpd on\n/etc/init.d/ntpd restart >/dev/null 2>&1 || true"
            ));
        }
    }

    if plan.enable_portgroups {
        for pg in &plan.add_portgroups {
            let name = pg.name.trim();
            if name.is_empty() {
                continue;
            }
            let vs = if pg.vswitch.trim().is_empty() {
                "vSwitch0"
            } else {
                pg.vswitch.trim()
            };
            lines.push(format!(
                "esxcli network vswitch standard portgroup add -p {p} -v {vs} 2>/dev/null || true\n\
esxcli network vswitch standard portgroup set -p {p} -v {vid}",
                p = sh_quote(name),
                vs = sh_quote(vs),
                vid = pg.vlan_id.min(4095)
            ));
        }
        for name in &plan.remove_portgroups {
            let clean = name.trim();
            if clean.is_empty() || clean == "Management Network" {
                continue;
            }
            lines.push(format!(
                "esxcli network vswitch standard portgroup remove -p {} -v vSwitch0 2>/dev/null || true",
                sh_quote(clean)
            ));
        }
    }

    Ok(lines.join("\n"))
}

pub fn build_esxi_vmk_ip_sh(ip_req: &IpConfigReq) -> Result<String, String> {
    let iface = if ip_req.nic_name.trim().is_empty() || ip_req.nic_name.trim() == "auto" {
        "vmk0"
    } else {
        ip_req.nic_name.trim()
    };
    let mut inner = vec!["sleep 2".to_string()];
    if let Some(vid) = ip_req.vlan_id {
        inner.push(format!(
            "esxcli network vswitch standard portgroup set -p \"Management Network\" -v {}",
            vid.min(4095)
        ));
    }
    if ip_req.mode == "dhcp" {
        inner.push(format!(
            "esxcli network ip interface ipv4 set -i {} -t dhcp",
            sh_quote(iface)
        ));
    } else {
        let cidr = ip_req
            .ipv4_cidr
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "ESXi 静态 IP 模式下必须填写 IP/掩码（例如 192.168.1.50/24）".to_string())?;
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .ok_or_else(|| format!("无效的 CIDR 格式: {}", cidr))?;
        let pfx: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|_| format!("无效的子网前缀长度: {}", pfx_s))?;
        let nm = prefix_to_mask(pfx);
        let gw_arg = ip_req
            .gateway
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|g| format!(" -g {}", sh_quote(g)))
            .unwrap_or_default();
        inner.push(format!(
            "esxcli network ip interface ipv4 set -i {} -I {} -N {} -t static{}",
            sh_quote(iface),
            sh_quote(ip_s.trim()),
            sh_quote(&nm),
            gw_arg
        ));
        if !ip_req.dns_servers.is_empty() {
            inner.push("esxcli network ip dns server remove --all || true".to_string());
            for d in &ip_req.dns_servers {
                let dc = d.trim();
                if !dc.is_empty() {
                    inner.push(format!("esxcli network ip dns server add --server={}", sh_quote(dc)));
                }
            }
        }
    }
    inner.push("/sbin/auto-backup.sh >/dev/null 2>&1 || true".to_string());
    let b64 = B64.encode(inner.join("\n").as_bytes());
    Ok(format!(
        "nohup sh -c \"printf '%s' '{}' | base64 -d | sh\" >/tmp/esxi-ip-switch.log 2>&1 &\necho '已异步调度 {} IP 切换（2 秒后生效）'",
        b64, iface
    ))
}

// ==================== 4. VMFS-6 Datastores ====================

pub fn build_esxi_storage_sh(
    probe: &HostProbeInfo,
    tasks: &[EsxiDatastoreTaskSpec],
) -> Result<String, String> {
    let mut lines = vec!["set -e".to_string()];
    for t in tasks {
        match t.op_type.as_str() {
            "rename_datastore" => {
                let old_n = t.old_name.trim();
                let new_n = validate_esxi_name(&t.new_name, "新 Datastore 名称")?;
                if old_n.is_empty() {
                    return Err("请选择要重命名的数据存储".to_string());
                }
                lines.push(format!(
                    "vim-cmd hostsvc/datastore/rename {} {}",
                    sh_quote(old_n),
                    sh_quote(&new_n)
                ));
            }
            "create_vmfs6" => {
                let dev_id = validate_esxi_name(&t.device_id, "ESXi 磁盘设备 ID")?;
                let ds_name = validate_esxi_name(&t.new_name, "VMFS-6 数据存储名称")?;
                if let Some(ei) = &probe.esxi_info {
                    if let Some(dk) = ei.disks.iter().find(|d| d.device_id == dev_id) {
                        if dk.is_system_disk {
                            return Err(format!(
                                "系统盘保护硬锁：设备 {} 承载 ESXi 系统或 datastore1，禁止初始化！",
                                dev_id
                            ));
                        }
                    }
                }
                let dev_path = format!("/vmfs/devices/disks/{}", dev_id);
                lines.push(format!(
                    "DEV={dev_q}\n\
partedUtil mklabel \"$DEV\" gpt\n\
END_SECTOR=$(partedUtil getptbl \"$DEV\" | awk 'NR==2 {{print ($1*$2*$3)-1}}')\n\
if [ -z \"$END_SECTOR\" ] || [ \"$END_SECTOR\" -le 2048 ]; then echo 'ERROR: 无法计算磁盘终止扇区' >&2; exit 1; fi\n\
partedUtil setptbl \"$DEV\" gpt \"1 2048 $END_SECTOR AA31E02A400F11DB9590000C2911D1B8 0\"\n\
vmkfstools -C vmfs6 -S {ds_q} \"${{DEV}}:1\"",
                    dev_q = sh_quote(&dev_path),
                    ds_q = sh_quote(&ds_name)
                ));
                if t.mark_ssd {
                    lines.push(format!(
                        "esxcli storage nmp satp rule add -s VMW_SATP_LOCAL --device {} --option=enable_ssd 2>/dev/null || true\n\
esxcli storage core claiming reclaim -d {} 2>/dev/null || true",
                        sh_quote(&dev_id),
                        sh_quote(&dev_id)
                    ));
                }
            }
            other => return Err(format!("未知的 ESXi 存储操作类型: {}", other)),
        }
    }
    lines.push("/sbin/auto-backup.sh >/dev/null 2>&1 || true".to_string());
    Ok(lines.join("\n"))
}

// ==================== 5. ESXi Firewall Rulesets ====================

pub fn build_esxi_firewall_sh(updates: &[EsxiRulesetUpdateSpec]) -> Result<String, String> {
    let mut lines = vec!["set -e".to_string()];
    for u in updates {
        let id = validate_esxi_name(&u.id, "Firewall Ruleset ID")?;
        if id == "sshServer" && !u.enabled {
            return Err("防锁死保护：禁止关闭 sshServer 防火墙规则集！".to_string());
        }
        lines.push(format!(
            "esxcli network firewall ruleset set --ruleset-id={} --enabled={}",
            sh_quote(&id),
            if u.enabled { "true" } else { "false" }
        ));
        if u.allowed_all_ip {
            lines.push(format!(
                "esxcli network firewall ruleset set --ruleset-id={} --allowed-all=true",
                sh_quote(&id)
            ));
        } else {
            let ips: Vec<String> = u
                .allowed_ips
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if ips.is_empty() {
                return Err(format!("规则集 '{}' 取消“允许所有 IP”后必须至少填写一个允许网段/IP", id));
            }
            lines.push(format!(
                "esxcli network firewall ruleset set --ruleset-id={} --allowed-all=false",
                sh_quote(&id)
            ));
            for ip in ips {
                lines.push(format!(
                    "esxcli network firewall ruleset allowedip add --ruleset-id={} --ip-address={} || true",
                    sh_quote(&id),
                    sh_quote(&ip)
                ));
            }
        }
    }
    lines.push("/sbin/auto-backup.sh >/dev/null 2>&1 || true".to_string());
    Ok(lines.join("\n"))
}

// ==================== 6. VIBs & /etc/rc.local.d/local.sh Persistent Startup ====================

pub fn build_esxi_vibs_sh(plan: &EsxiInitPlan, uploaded_vib_path: Option<&str>) -> String {
    let mut lines = vec!["set -e".to_string()];
    if plan.enable_acceptance_level && !plan.acceptance_level.trim().is_empty() {
        lines.push(format!(
            "esxcli software acceptance set --level={}",
            sh_quote(plan.acceptance_level.trim())
        ));
    }
    if plan.enable_vib_ops {
        if let Some(p) = uploaded_vib_path.or_else(|| {
            let raw = plan.install_vib_path_or_url.trim();
            if raw.is_empty() || plan.install_vib_is_local_file {
                None
            } else {
                Some(raw)
            }
        }) {
            let flag = if p.to_ascii_lowercase().ends_with(".zip") {
                "-d"
            } else {
                "-v"
            };
            lines.push(format!("esxcli software vib install {} {}", flag, sh_quote(p)));
        }
        for v in &plan.remove_vib_names {
            let clean = v.trim();
            if !clean.is_empty() {
                lines.push(format!("esxcli software vib remove -n {}", sh_quote(clean)));
            }
        }
    }
    lines.join("\n")
}

/// 生成幂等插入 `/etc/rc.local.d/local.sh`（严格位于 `exit 0` 之前！）并调用 `/sbin/auto-backup.sh` 持久化的脚本
pub fn build_esxi_local_sh_deploy_sh(req: &EsxiLocalShReq) -> Result<String, String> {
    let name = validate_esxi_name(&req.name, "ESXi 自启块名称")?;
    if req.script_content.trim().is_empty() {
        return Err("开机脚本内容不能为空".to_string());
    }
    let start_mark = format!("# >>> LINUX-INIT-HELPER:{} START", name);
    let end_mark = format!("# <<< LINUX-INIT-HELPER:{} END", name);
    let normalized = req.script_content.replace("\r\n", "\n");
    let block = format!("{}\n{}\n{}\n", start_mark, normalized.trim_end(), end_mark);
    let b64 = B64.encode(block.as_bytes());
    let run_now = if req.run_immediately {
        format!("printf '%s' '{}' | base64 -d | sh", B64.encode(normalized.as_bytes()))
    } else {
        String::new()
    };

    Ok(format!(
        r#"set -e
FILE=/etc/rc.local.d/local.sh
mkdir -p /etc/rc.local.d
if [ ! -f "$FILE" ]; then
  printf '#!/bin/sh\nexit 0\n' > "$FILE"
fi
BLOCK=$(printf '%s' '{b64}' | base64 -d)
awk -v sm="{start_mark}" -v em="{end_mark}" '
  $0 == sm {{ skip=1; next }}
  $0 == em {{ skip=0; next }}
  !skip {{ print }}
' "$FILE" > /tmp/local.sh.clean
if grep -qE '^[[:space:]]*exit[[:space:]]+0[[:space:]]*$' /tmp/local.sh.clean; then
  awk -v blk="$BLOCK" '
    !done && $0 ~ /^[[:space:]]*exit[[:space:]]+0[[:space:]]*$/ {{
      print blk
      done=1
    }}
    {{ print }}
  ' /tmp/local.sh.clean > "$FILE"
else
  cat /tmp/local.sh.clean > "$FILE"
  printf '\n%s\nexit 0\n' "$BLOCK" >> "$FILE"
fi
rm -f /tmp/local.sh.clean
chmod +x "$FILE"
/sbin/auto-backup.sh >/dev/null 2>&1 || true
{run_now}"#
    ))
}

// ==================== FirstBoot Compiler (KS.CFG %firstboot Integration) ====================

/// 将 ESXi 工作台勾选的 `EsxiInitPlan` 编译进 `KS.CFG` 的 `%firstboot` 段落
pub fn compile_esxi_firstboot_lines(
    plan: &EsxiInitPlan,
    resolved_pubkey: Option<&str>,
) -> Vec<String> {
    let mut blocks = Vec::new();
    if let Ok(s) = build_esxi_accounts_sh(plan, false) {
        if s.lines().count() > 1 {
            blocks.push(s.replace("set -e\n", ""));
        }
    }
    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            if let Some(pk) = resolved_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let target_u = if sk.target_username.trim().is_empty() {
                    "root"
                } else {
                    sk.target_username.trim()
                };
                blocks.push(build_esxi_ssh_key_sh(target_u, pk, sk.overwrite_authorized_keys));
            }
        }
    }
    let pw_pol = if plan.enable_ssh_password_policy {
        plan.ssh_password_auth.as_str()
    } else {
        "keep"
    };
    let svc = build_esxi_ssh_and_services_sh(plan, pw_pol);
    if svc.lines().count() > 1 {
        blocks.push(svc.replace("set -e\n", ""));
    }
    if let Ok(net) = build_esxi_network_meta_sh(plan) {
        if net.lines().count() > 1 {
            blocks.push(net.replace("set -e\n", ""));
        }
    }
    if plan.enable_storage_mgmt && !plan.datastore_tasks.is_empty() {
        let dummy = serde_json::from_str::<HostProbeInfo>(
            r#"{"connected_host":"","connected_port":22,"connected_user":"root","is_root":true,"can_sudo":true,"os_id":"esxi","os_pretty_name":"ESXi","version_id":"","version_codename":"","is_armbian":false,"is_raspbian":false,"distro_family":"other","arch":"x86_64","kernel":"VMkernel","hostname":"","machine_id":"","timezone":"UTC","system_time":"","uptime":"","memory_summary":"","swap_total_mb":0,"network_manager":"unknown","nics":[],"ssh_port":22,"ssh_password_auth":true,"ssh_pubkey_auth":true,"ssh_permit_root":"yes","mdns_installed":false,"mdns_active":false,"firewall_type":"esxi_ruleset","firewall_active":true,"selinux_mode":"N/A","current_mirror_summary":"","users":[],"os_family":"esxi"}"#,
        )
        .unwrap();
        if let Ok(st) = build_esxi_storage_sh(&dummy, &plan.datastore_tasks) {
            blocks.push(st.replace("set -e\n", ""));
        }
    }
    if plan.enable_firewall_mgmt && !plan.firewall_rulesets.is_empty() {
        if let Ok(fw) = build_esxi_firewall_sh(&plan.firewall_rulesets) {
            blocks.push(fw.replace("set -e\n", ""));
        }
    }
    let vib = build_esxi_vibs_sh(plan, None);
    if vib.lines().count() > 1 {
        blocks.push(vib.replace("set -e\n", ""));
    }
    if plan.enable_local_sh {
        if let Some(ls) = &plan.local_sh {
            if let Ok(sh) = build_esxi_local_sh_deploy_sh(ls) {
                blocks.push(sh.replace("set -e\n", ""));
            }
        }
    }
    blocks
}

// ==================== Runtime Dry-Run Preview & Executor ====================

pub fn preview_esxi_plan(
    probe: &HostProbeInfo,
    plan: &EsxiInitPlan,
) -> Result<Vec<DryRunStepPreview>, String> {
    let mut steps = Vec::new();
    let mut order = 1usize;

    let acct = build_esxi_accounts_sh(plan, true)?;
    if acct.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "ESXi 账户与 RBAC".into(),
            title: "主机账号管理、ha-folder-root 角色授权与 PAM/锁定策略".into(),
            risk_note: None,
            commands: vec![acct],
        });
        order += 1;
    }

    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            let u = if sk.target_username.trim().is_empty() {
                &probe.connected_user
            } else {
                sk.target_username.trim()
            };
            steps.push(DryRunStepPreview {
                order,
                stage: "ESXi SSH 持久化密钥".into(),
                title: format!("部署公钥至 /etc/ssh/keys-{}/authorized_keys 并 auto-backup", u),
                risk_note: Some("ESXi 根文件系统为内存盘，已自动调用 /sbin/auto-backup.sh 落盘".into()),
                commands: vec![format!("# 目标账号: {} | 自动生成: {}", u, sk.auto_generate_key)],
            });
            order += 1;
        }
    }

    let pw_pol = if plan.enable_ssh_password_policy {
        plan.ssh_password_auth.as_str()
    } else {
        "keep"
    };
    let svc = build_esxi_ssh_and_services_sh(plan, pw_pol);
    if svc.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "SSH / Shell / 安全告警".into(),
            title: "TSM-SSH / TSM 服务策略、黄条告警抑制与密码策略".into(),
            risk_note: None,
            commands: vec![svc],
        });
        order += 1;
    }

    let net = build_esxi_network_meta_sh(plan)?;
    if net.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "主机名 / NTP / 端口组".into(),
            title: "配置 FQDN、NTP 校时与 vSwitch 业务 VLAN 端口组".into(),
            risk_note: None,
            commands: vec![net],
        });
        order += 1;
    }

    if plan.enable_storage_mgmt && !plan.datastore_tasks.is_empty() {
        let st = build_esxi_storage_sh(probe, &plan.datastore_tasks)?;
        steps.push(DryRunStepPreview {
            order,
            stage: "VMFS-6 数据存储".into(),
            title: format!("执行 {} 项 Datastore 重命名/新建任务", plan.datastore_tasks.len()),
            risk_note: Some("包含 OSDATA/BOOTBANK/datastore1 的系统盘已硬锁定保护".into()),
            commands: vec![st],
        });
        order += 1;
    }

    if plan.enable_firewall_mgmt && !plan.firewall_rulesets.is_empty() {
        let fw = build_esxi_firewall_sh(&plan.firewall_rulesets)?;
        steps.push(DryRunStepPreview {
            order,
            stage: "ESXi 防火墙 Ruleset".into(),
            title: format!("更新 {} 项防火墙规则集与白名单", plan.firewall_rulesets.len()),
            risk_note: Some("已保护 sshServer 禁止误关".into()),
            commands: vec![fw],
        });
        order += 1;
    }

    let vib = build_esxi_vibs_sh(plan, None);
    if vib.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "VIB 驱动与验收级别".into(),
            title: "软件验收级别调整与 VIB 驱动安装/卸载".into(),
            risk_note: None,
            commands: vec![vib],
        });
        order += 1;
    }

    if plan.enable_local_sh {
        if let Some(ls) = &plan.local_sh {
            steps.push(DryRunStepPreview {
                order,
                stage: "local.sh 持久化自启".into(),
                title: format!("写入 /etc/rc.local.d/local.sh [{}] 并执行 auto-backup", ls.name.trim()),
                risk_note: None,
                commands: vec![build_esxi_local_sh_deploy_sh(ls)?],
            });
            order += 1;
        }
    }

    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            steps.push(DryRunStepPreview {
                order,
                stage: "切换 vmk0 管理 IP (收尾)".into(),
                title: format!("异步切换 {} 为 {}", ip.nic_name, ip.ipv4_cidr.as_deref().unwrap_or("DHCP")),
                risk_note: Some("切换后原 SSH 将断开，控制台自动尝试重连新 IP".into()),
                commands: vec![build_esxi_vmk_ip_sh(ip)?],
            });
        }
    }

    if steps.is_empty() {
        return Err("请至少勾选一项要执行的 ESXi 初始化配置".to_string());
    }
    Ok(steps)
}

pub async fn execute_esxi_plan_with_progress<F>(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &EsxiInitPlan,
    app: Option<&tauri::AppHandle>,
    mut on_progress: F,
) -> Result<BatchExecutionResult>
where
    F: FnMut(StepProgressPayload) + Send,
{
    let preview = preview_esxi_plan(probe, plan).map_err(anyhow::Error::msg)?;
    let total = preview.len();
    let mut current = 0usize;
    let mut generated_key_path: Option<String> = None;
    let mut new_target_ip: Option<String> = None;
    let mut verified_key_cfg: Option<(String, String, Option<String>)> = None;

    macro_rules! run_step {
        ($title:expr, $script:expr) => {{
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: $title.to_string(),
                status: "running".into(),
                new_target_ip: None,
            });
            let out = session.exec_privileged(&$script, app, $title).await?;
            if out.exit_code != 0 {
                anyhow::bail!("{} 失败: {}", $title, out.combined_error());
            }
        }};
    }

    let acct = build_esxi_accounts_sh(plan, false).map_err(anyhow::Error::msg)?;
    if acct.lines().count() > 1 {
        run_step!("ESXi 账户与 RBAC", acct);
    }

    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: "部署 ESXi 持久化 SSH 公钥".into(),
                status: "running".into(),
                new_target_ip: None,
            });
            let (priv_path, pub_openssh) = resolve_or_generate_keypair(sk)?;
            if sk.auto_generate_key {
                generated_key_path = Some(priv_path.clone());
            }
            let target_u = if sk.target_username.trim().is_empty() {
                session.config.username.trim().to_string()
            } else {
                sk.target_username.trim().to_string()
            };
            let sh = build_esxi_ssh_key_sh(&target_u, &pub_openssh, sk.overwrite_authorized_keys);
            let out = session.exec_privileged(&sh, app, "ESXi SSH 公钥").await?;
            if out.exit_code != 0 {
                anyhow::bail!("部署 ESXi SSH 公钥失败: {}", out.combined_error());
            }
            verified_key_cfg = Some((target_u, priv_path, sk.passphrase.clone()));
        }
    }

    let mut pw_pol = if plan.enable_ssh_password_policy {
        plan.ssh_password_auth.as_str()
    } else {
        "keep"
    };
    if pw_pol == "no" {
        if let Some((u, kp, pp)) = &verified_key_cfg {
            verify_independent_private_key_login(
                &session.config.host,
                session.config.port,
                u,
                kp,
                pp.as_deref(),
            )
            .await
            .context("ESXi 独立私钥回连校验失败，已中止关闭密码登录！")?;
        } else if session.config.auth_method != crate::models::SshAuthMethod::PrivateKey {
            pw_pol = "keep";
            emit_log(app, "warn", "SSH 防锁死保护", "当前为密码登录且未部署私钥，已跳过关闭密码登录");
        }
    }
    let svc = build_esxi_ssh_and_services_sh(plan, pw_pol);
    if svc.lines().count() > 1 {
        run_step!("SSH / Shell / 安全告警", svc);
    }

    let net = build_esxi_network_meta_sh(plan).map_err(anyhow::Error::msg)?;
    if net.lines().count() > 1 {
        run_step!("主机名 / NTP / 端口组", net);
    }

    if plan.enable_storage_mgmt && !plan.datastore_tasks.is_empty() {
        let st = build_esxi_storage_sh(probe, &plan.datastore_tasks).map_err(anyhow::Error::msg)?;
        run_step!("VMFS-6 数据存储", st);
    }

    if plan.enable_firewall_mgmt && !plan.firewall_rulesets.is_empty() {
        let fw = build_esxi_firewall_sh(&plan.firewall_rulesets).map_err(anyhow::Error::msg)?;
        run_step!("ESXi 防火墙 Ruleset", fw);
    }

    let mut uploaded_vib: Option<String> = None;
    if plan.enable_vib_ops
        && plan.install_vib_is_local_file
        && !plan.install_vib_path_or_url.trim().is_empty()
    {
        let local_p = std::path::Path::new(plan.install_vib_path_or_url.trim());
        let data = std::fs::read(local_p)
            .with_context(|| format!("读取本地 VIB/Bundle 文件失败: {}", local_p.display()))?;
        let fname = local_p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("driver.vib");
        let remote_p = format!("/tmp/linuxinit_{}", fname);
        emit_log(app, "info", "上传 VIB", format!("正在上传 {} ({} 字节) 至 ESXi...", fname, data.len()));
        session.upload_bytes_to_remote(&remote_p, &data).await?;
        uploaded_vib = Some(remote_p);
    }
    let vib = build_esxi_vibs_sh(plan, uploaded_vib.as_deref());
    if vib.lines().count() > 1 {
        run_step!("VIB 驱动与验收级别", vib);
    }

    if plan.enable_local_sh {
        if let Some(ls) = &plan.local_sh {
            let sh = build_esxi_local_sh_deploy_sh(ls).map_err(anyhow::Error::msg)?;
            run_step!("local.sh 持久化自启", sh);
        }
    }

    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            let sh = build_esxi_vmk_ip_sh(ip).map_err(anyhow::Error::msg)?;
            run_step!("切换 vmk0 管理 IP", sh);
            if ip.mode == "static" {
                new_target_ip = ip
                    .ipv4_cidr
                    .as_deref()
                    .and_then(|c| c.split('/').next())
                    .map(|s| s.trim().to_string());
            }
        }
    }

    on_progress(StepProgressPayload {
        current: total,
        total,
        title: "ESXi 初始化全部完成".into(),
        status: "done".into(),
        new_target_ip: new_target_ip.clone(),
    });
    emit_progress(app, StepProgressPayload {
        current: total,
        total,
        title: "ESXi 初始化全部完成".into(),
        status: "done".into(),
        new_target_ip: new_target_ip.clone(),
    });

    let summary = format!("已完成全部 {} 个 ESXi 初始化阶段", total);
    emit_log(app, "success", "ESXi 初始化", &summary);

    Ok(BatchExecutionResult {
        completed_steps: current,
        total_steps: total,
        new_target_ip,
        new_hostname: if plan.enable_hostname && !plan.fqdn_hostname.trim().is_empty() {
            Some(plan.fqdn_hostname.trim().to_string())
        } else {
            None
        },
        generated_key_path,
        summary,
    })
}

pub async fn exec_remove_esxi_local_sh_block(
    session: &ActiveSshSession,
    block_name: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<()> {
    let clean = validate_esxi_name(block_name, "ESXi 自启块名称").map_err(anyhow::Error::msg)?;
    let sm = format!("# >>> LINUX-INIT-HELPER:{} START", clean);
    let em = format!("# <<< LINUX-INIT-HELPER:{} END", clean);
    let sh = format!(
        "set -e\nFILE=/etc/rc.local.d/local.sh\nif [ -f \"$FILE\" ]; then\n  awk -v sm=\"{sm}\" -v em=\"{em}\" '$0==sm{{s=1;next}} $0==em{{s=0;next}} !s{{print}}' \"$FILE\" > /tmp/local.sh.rm\n  mv /tmp/local.sh.rm \"$FILE\"\n  chmod +x \"$FILE\"\n  /sbin/auto-backup.sh >/dev/null 2>&1 || true\nfi"
    );
    let out = session.exec_privileged(&sh, app, "移除 local.sh 自启块").await?;
    if out.exit_code != 0 {
        anyhow::bail!("移除 local.sh 自启块 '{}' 失败: {}", clean, out.combined_error());
    }
    Ok(())
}
