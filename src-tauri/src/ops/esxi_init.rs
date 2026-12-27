use crate::models::{
    DryRunStepPreview, EsxiDatastoreTaskSpec, EsxiInitPlan, EsxiLocalShReq, EsxiRulesetUpdateSpec,
    HostProbeInfo, IpConfigReq, StepProgressPayload,
};
use crate::ops::firewall::validate_source_cidr;
use crate::ops::network::validate_ipv4_cidr_and_gw_allow_p2p;
use crate::ops::orchestrator::BatchExecutionResult;
use crate::ops::shell_util::sh_quote;
use crate::ops::win_init::resolve_or_generate_keypair;
use crate::ssh::{
    emit_log, verify_independent_private_key_login, ActiveSshSession, CancelHandle,
    DEFAULT_EXEC_TIMEOUT_SECS,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::path::{Component, PathBuf};

/// 校验本地 ESXi VIB/Offline Bundle 路径合法性（[Core-P0-4]）：
/// 拒绝空路径、控制字符、UNC (`\\...`) / 设备命名空间 (`\\.\`/`\\?\`/`\??\`)、NTFS ADS (`:` 非盘符冒号)、
/// `..` 目录穿越、Windows 保留设备名（逐段首点/冒号前去尾空格/点比对），且仅允许 `.vib` / `.zip`。
pub fn validate_local_vib_path_syntax(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("本地 VIB/Bundle 路径不能为空".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err("安全拦截：本地 VIB 路径包含非法控制字符".to_string());
    }
    let norm = trimmed.replace('/', "\\");
    if norm.starts_with(r"\\") || norm.starts_with(r"\??\") {
        return Err(format!(
            "安全拦截：禁止使用 UNC 网络路径或 Windows 设备命名空间路径: '{}'",
            trimmed
        ));
    }
    for (idx, ch) in trimmed.char_indices() {
        if ch == ':' {
            let is_drive = idx == 1
                && trimmed
                    .as_bytes()
                    .first()
                    .map(|b| b.is_ascii_alphabetic())
                    .unwrap_or(false);
            if !is_drive {
                return Err(format!(
                    "安全拦截：本地 VIB 路径禁止包含 NTFS ADS 或非法冒号: '{}'",
                    trimmed
                ));
            }
        }
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "安全拦截：本地 VIB 路径禁止包含父目录穿越段 '..': '{}'",
                trimmed
            ));
        }
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(format!(
            "安全拦截：本地 VIB 路径禁止包含父目录穿越段 '..': '{}'",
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
        if seg == ".." {
            return Err(format!(
                "安全拦截：本地 VIB 路径禁止包含父目录穿越段 '..': '{}'",
                trimmed
            ));
        }
        let head = seg.split(['.', ':']).next().unwrap_or(seg);
        let upper = head.trim_end_matches([' ', '.']).to_ascii_uppercase();
        if matches!(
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
        ) {
            return Err(format!(
                "安全拦截：本地 VIB 路径包含系统保留设备名: '{}'",
                trimmed
            ));
        }
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .ok_or_else(|| format!("安全拦截：本地 VIB 文件仅允许 .vib 或 .zip 扩展名: '{}'", trimmed))?;
    if !matches!(ext.as_str(), "vib" | "zip") {
        return Err(format!(
            "安全拦截：不支持的本地 VIB 文件扩展名 '.{}'（仅允许 .vib / .zip）",
            ext
        ));
    }
    Ok(path)
}

pub fn validate_local_vib_path(raw_path: &str) -> Result<PathBuf, String> {
    let p = validate_local_vib_path_syntax(raw_path)?;
    if !p.is_file() {
        return Err(format!("本地 VIB/Bundle 文件不存在或不是常规文件: '{}'", raw_path.trim()));
    }
    Ok(p)
}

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
    if s.contains("..") || s.starts_with('.') {
        return Err(format!("{} 包含非法路径段: '{}'", label, raw));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "{} 仅支持英文字母、数字、点、下划线或连字符: '{}'",
            label, raw
        ));
    }
    Ok(s.to_string())
}

fn validate_esxi_username(raw: &str, label: &str) -> Result<String, String> {
    let s = validate_esxi_name(raw, label)?;
    if s.contains('/') || s.contains('\\') || s.starts_with('-') {
        return Err(format!("{} 包含非法字符或前导连字符: '{}'", label, raw));
    }
    Ok(s)
}

/// 校验 ESXi 块设备 ID（放行 `naa.*`、`eui.*`、`t10.*` 以及含冒号的本地盘 `mpx.vmhba1:C0:T1:L0`，禁前导 `-`/`.` 及 `..`/`/`/`\`）
fn validate_esxi_device_id(raw: &str, label: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return Err(format!("{} 长度需在 1~128 之间", label));
    }
    if s.starts_with('-')
        || s.starts_with('.')
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
    {
        return Err(format!("{} 包含非法路径段或前导字符: '{}'", label, raw));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return Err(format!(
            "{} 仅支持英文字母、数字、点、下划线、冒号或连字符: '{}'",
            label, raw
        ));
    }
    Ok(s.to_string())
}

const ESXI_PY3_B64_DECODE: &str =
    "python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'";

fn derive_remote_vib_upload_path(local_p: &std::path::Path) -> String {
    let raw_fname = local_p
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|s| s.rsplit(['/', '\\']).next())
        .filter(|s| !s.is_empty())
        .unwrap_or("driver.vib");
    let safe_fname: String = raw_fname
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("/tmp/linuxinit_{}", safe_fname)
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
            let u = validate_esxi_username(&ca.username, "ESXi 账号名")?;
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
            let u = validate_esxi_username(&cp.username, "ESXi 账号名")?;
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
            let u = validate_esxi_username(&cr.username, "ESXi 账号名")?;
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
        let u = validate_esxi_username(&plan.delete_username, "待删除 ESXi 账号名")?;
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

// ==================== 2. SSH Persistent Keys (/etc/ssh/keys-<user>), Shell & Lockdown ====================

/// 校验并安全转义 username，彻底封堵 ESXi SSH 密钥路径穿越与命令注入
pub fn build_esxi_ssh_key_sh(
    username: &str,
    pubkey_openssh: &str,
    overwrite: bool,
) -> Result<String, String> {
    let clean_u = validate_esxi_username(username, "ESXi SSH 用户名")?;
    let (trimmed_pk, _) = crate::ops::ssh_hardening::validate_openssh_pubkey_line(pubkey_openssh)?;
    let pk_b64 = B64.encode(format!("{}\n", trimmed_pk).as_bytes());
    let key_dir = format!("/etc/ssh/keys-{}", clean_u);
    let auth_file = format!("{}/authorized_keys", key_dir);
    let key_dir_q = sh_quote(&key_dir);
    let auth_file_q = sh_quote(&auth_file);

    let write_op = if overwrite {
        format!(
            "printf '%s' '{pk_b64}' | {b64dec} > {af}",
            pk_b64 = pk_b64,
            b64dec = ESXI_PY3_B64_DECODE,
            af = auth_file_q
        )
    } else {
        format!(
            "PUB=$(printf '%s' '{pk_b64}' | {b64dec})\n\
touch {af}\n\
grep -Fq \"$PUB\" {af} || printf '%s\\n' \"$PUB\" >> {af}",
            pk_b64 = pk_b64,
            b64dec = ESXI_PY3_B64_DECODE,
            af = auth_file_q
        )
    };
    Ok(format!(
        "set -e\n\
mkdir -p {d}\n\
{write_op}\n\
chmod 700 {d}\n\
chmod 600 {af}\n\
/sbin/auto-backup.sh >/dev/null 2>&1 || true",
        d = key_dir_q,
        af = auth_file_q,
        write_op = write_op
    ))
}

pub fn build_esxi_ssh_and_services_sh(plan: &EsxiInitPlan, effective_pw_auth: &str) -> String {
    let mut lines = vec!["set -e".to_string()];

    if effective_pw_auth == "no" || effective_pw_auth == "yes" {
        // 优先调用 ESXi 8 官方 ConfigStore SSH CLI (`esxcli system ssh server config set`) 实现原生持久化，
        // 同时兼容 ESXi 7/旧版 `/etc/ssh/sshd_config` 三指令同步 + `sshd -t` 语法校验 + 失败自动回滚 + configstorecli 兜底
        lines.push(format!(
            r#"if esxcli system ssh server config list >/dev/null 2>&1; then
  esxcli system ssh server config set -k passwordauthentication -v {v} >/dev/null 2>&1 || true
  esxcli system ssh server config set -k kbdinteractiveauthentication -v {v} >/dev/null 2>&1 || true
  esxcli system ssh server config set -k challengeresponseauthentication -v {v} >/dev/null 2>&1 || true
fi
CFG=/etc/ssh/sshd_config
if [ -f "$CFG" ]; then
  [ ! -f "${{CFG}}.initbackup.orig" ] && cp -a "$CFG" "${{CFG}}.initbackup.orig" || true
  cp -a "$CFG" "${{CFG}}.initbackup.tx"
  for KEY in PasswordAuthentication KbdInteractiveAuthentication ChallengeResponseAuthentication; do
    if grep -qE "^[#[:space:]]*${{KEY}}([[:space:]]|=)+" "$CFG"; then
      sed -i -E "s|^[#[:space:]]*${{KEY}}([[:space:]]|=)+.*|${{KEY}} {v}|" "$CFG"
    else
      if grep -qE '^[[:space:]]*Match([[:space:]]|=)+' "$CFG"; then
        awk -v line="${{KEY}} {v}" '
          !ins && $0 ~ /^[[:space:]]*Match([[:space:]]|=)+/ {{ print line; ins=1 }}
          {{ print }}
        ' "$CFG" > /tmp/sshd_config.new && mv -f /tmp/sshd_config.new "$CFG"
      else
        printf '%s {v}\n' "$KEY" >> "$CFG"
      fi
    fi
  done
  SSHD_BIN=$(command -v sshd 2>/dev/null || echo /usr/lib/vmware/openssh/bin/sshd)
  if [ -x "$SSHD_BIN" ]; then
    if ! "$SSHD_BIN" -t; then
      echo 'ERROR: ESXi sshd -t 语法校验未通过，正在自动回滚原 sshd_config！' >&2
      cp -af "${{CFG}}.initbackup.tx" "$CFG"
      exit 1
    fi
  fi
  if command -v configstorecli >/dev/null 2>&1; then
    if command -v python3 >/dev/null 2>&1; then
      python3 - "{v}" << 'CS_PYEOF' || true
import json, subprocess, sys
val = (sys.argv[1] == "yes")
try:
    p = subprocess.run(
        ["configstorecli", "config", "current", "get", "-c", "esx", "-g", "services", "-k", "ssh"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=10
    )
    if p.returncode == 0 and p.stdout.strip():
        data = json.loads(p.stdout)
        if isinstance(data, dict):
            for k in ("password_authentication", "kbd_interactive_authentication", "challenge_response_authentication"):
                if k in data:
                    data[k] = val
            tmp_f = "/tmp/linux_init_esxi_cs_ssh.json"
            with open(tmp_f, "w") as f:
                json.dump(data, f)
            subprocess.run(
                ["configstorecli", "config", "current", "set", "-c", "esx", "-g", "services", "-k", "ssh", "-i", tmp_f],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10
            )
except Exception:
    pass
CS_PYEOF
    fi
  fi
  /etc/init.d/SSH restart >/dev/null 2>&1 || true
fi"#,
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
            "esxcli system settings advanced set -o /UserVars/SuppressShellWarning -i 1"
                .to_string(),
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
            "disabled" => lines.push(
                "vim-cmd -U dcui vimsvc/auth/lockdown_mode_exit || vim-cmd vimsvc/auth/lockdown_mode_exit"
                    .to_string(),
            ),
            "normal" => lines.push(
                "vim-cmd -U dcui vimsvc/auth/lockdown_mode_enter || vim-cmd vimsvc/auth/lockdown_mode_enter"
                    .to_string(),
            ),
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
        lines.push(format!(
            "esxcli system hostname set --fqdn={}",
            sh_quote(&fqdn)
        ));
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
            // 通过 ESXi 官方 --formatter=csv 动态查出该端口组真实所属的 vSwitch（不再硬编码 vSwitch0）
            lines.push(format!(
                r#"PG_NAME={pg_q}
PG_VS=$(python3 - "$PG_NAME" << 'PG_VS_PYEOF' 2>/dev/null || echo vSwitch0
import csv, io, subprocess, sys
target = sys.argv[1]
out = subprocess.check_output(["esxcli", "--formatter=csv", "network", "vswitch", "standard", "portgroup", "list"], universal_newlines=True)
vs = "vSwitch0"
for row in csv.DictReader(io.StringIO(out.strip())):
    r = {{(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}}
    if (r.get("Name") or r.get("Portgroup") or "") == target:
        cand = r.get("VirtualSwitch") or r.get("Virtual Switch") or ""
        if cand:
            vs = cand
        break
print(vs)
PG_VS_PYEOF
)
esxcli network vswitch standard portgroup remove -p "$PG_NAME" -v "${{PG_VS:-vSwitch0}}" 2>/dev/null || true"#,
                pg_q = sh_quote(clean)
            ));
        }
    }

    Ok(lines.join("\n"))
}

/// 生成 ESXi 管理口 IP/VLAN 切换脚本：
/// - 强校验 IPv4 CIDR / 网关 / DNS；
/// - 动态查询 `vmkX` 真实绑定的 PortGroup（不再写死 `"Management Network"` / `vSwitch0`）；
/// - 当 `rollback_timeout_secs > 0` 时挂载 60s 死人开关看门狗（等待 `/tmp/linux-init-confirm.ok`，超时自动回滚原 IP/网关/VLAN/DNS）。
pub fn build_esxi_vmk_ip_sh(ip_req: &IpConfigReq) -> Result<String, String> {
    let iface = if ip_req.nic_name.trim().is_empty() || ip_req.nic_name.trim() == "auto" {
        "vmk0".to_string()
    } else {
        validate_esxi_name(ip_req.nic_name.trim(), "ESXi VMkernel 接口名")?
    };

    if let Some(vid) = ip_req.vlan_id {
        if vid > 4095 {
            return Err(format!("ESXi 端口组 VLAN ID 必须在 0~4095 之间（当前: {}）", vid));
        }
    }

    let is_dhcp = ip_req.mode.trim() == "dhcp";
    let (ip_str, nm_str, gw_opt) = if is_dhcp {
        (String::new(), String::new(), None)
    } else {
        let cidr = ip_req
            .ipv4_cidr
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "ESXi 静态 IP 模式下必须填写 IP/掩码（例如 192.168.1.50/24）".to_string())?;
        let gw_clean = ip_req
            .gateway
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let (ip_addr, pfx) = validate_ipv4_cidr_and_gw_allow_p2p(cidr, gw_clean)?;
        (
            ip_addr.to_string(),
            prefix_to_mask(pfx),
            gw_clean.map(|s| s.to_string()),
        )
    };

    let dns_clean: Vec<String> = ip_req
        .dns_servers
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    for d in &dns_clean {
        d.parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("无效的 ESXi DNS IPv4 地址: {}", d))?;
    }

    let mut inner = vec![
        format!("IFACE={}", sh_quote(&iface)),
        // 通过 esxcli --formatter=csv 动态查询该 vmk 接口真实绑定的 PortGroup
        r#"MGMT_PG=$(python3 - "$IFACE" << 'PG_PYEOF' 2>/dev/null || true
import csv, io, subprocess, sys
target = sys.argv[1]
out = subprocess.check_output(["esxcli", "--formatter=csv", "network", "ip", "interface", "list"], universal_newlines=True)
for row in csv.DictReader(io.StringIO(out.strip())):
    r = {(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}
    if (r.get("Name") or "") == target:
        print(r.get("Portgroup") or r.get("Portgroup Name") or "")
        break
PG_PYEOF
)"#
        .to_string(),
        r#"if [ -z "$MGMT_PG" ]; then
  MGMT_PG=$(esxcli network ip interface list 2>/dev/null | awk -v i="$IFACE" '$1==i{f=1;next} f && /^[[:space:]]*Portgroup:/{sub(/^[[:space:]]*Portgroup:[[:space:]]*/,""); print; exit}')
fi"#
        .to_string(),
    ];

    let rb_secs = ip_req.rollback_timeout_secs;
    if rb_secs > 0 {
        inner.push(
            r#"rm -f /tmp/linux-init-confirm.ok /tmp/linux-init-esxi-net-bak.json
echo $$ > /tmp/linux-init-esxi-watchdog.pid
python3 - "$IFACE" "$MGMT_PG" << 'SNAP_PYEOF' >/tmp/linux-init-esxi-net-bak.json 2>/dev/null || true
import csv, io, json, re, subprocess, sys

def esxcli_csv(subcmd):
    p = subprocess.run(["esxcli", "--formatter=csv"] + subcmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
    if p.returncode != 0 or not (p.stdout or "").strip():
        return []
    rows = []
    for row in csv.DictReader(io.StringIO(p.stdout.strip())):
        clean = {(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}
        if clean:
            rows.append(clean)
    return rows

iface, pg = sys.argv[1], sys.argv[2]
snap = {"captured": False, "iface": iface, "portgroup": pg, "vlan_id": None, "mode": "STATIC", "ip": "", "mask": "", "gateway": "", "dns": []}
try:
    for r in esxcli_csv(["network", "ip", "interface", "ipv4", "get"]):
        if (r.get("Name") or r.get("Interface") or "") == iface:
            snap["captured"] = True
            snap["mode"] = str(r.get("AddressType") or r.get("Address Type") or "STATIC").upper()
            snap["ip"] = str(r.get("IPv4Address") or r.get("IPv4 Address") or "")
            snap["mask"] = str(r.get("IPv4Netmask") or r.get("IPv4 Netmask") or "")
            snap["gateway"] = str(r.get("Gateway") or "")
            break
except Exception:
    pass
try:
    if not snap["gateway"] or snap["gateway"] == "0.0.0.0":
        for r in esxcli_csv(["network", "ip", "route", "ipv4", "list"]):
            if str(r.get("Network") or "").lower() == "default":
                snap["gateway"] = str(r.get("Gateway") or "")
                break
except Exception:
    pass
try:
    if pg:
        for r in esxcli_csv(["network", "vswitch", "standard", "portgroup", "list"]):
            if (r.get("Name") or r.get("Portgroup") or "") == pg:
                vid_raw = r.get("VLANID") or r.get("VLAN ID") or "0"
                snap["vlan_id"] = int(vid_raw) if str(vid_raw).isdigit() else 0
                break
except Exception:
    pass
try:
    dns_out = []
    seen = set()
    for r in esxcli_csv(["network", "ip", "dns", "server", "list"]):
        raw_v = r.get("DNSServers") or r.get("DNS Servers") or r.get("Server") or ""
        for tok in re.split(r"[,;\s]+", str(raw_v).strip()):
            tok = tok.strip()
            if tok and tok not in seen:
                seen.add(tok)
                dns_out.append(tok)
    snap["dns"] = dns_out
except Exception:
    pass
print(json.dumps(snap))
SNAP_PYEOF"#
                .to_string(),
        );
    }

    inner.push("sleep 2".to_string());

    if let Some(vid) = ip_req.vlan_id {
        inner.push(format!(
            "if [ -n \"$MGMT_PG\" ]; then\n  esxcli network vswitch standard portgroup set -p \"$MGMT_PG\" -v {}\nfi",
            vid.min(4095)
        ));
    }

    if is_dhcp {
        inner.push("esxcli network ip interface ipv4 set -i \"$IFACE\" -t dhcp".to_string());
    } else {
        let gw_arg = gw_opt
            .as_deref()
            .map(|g| format!(" -g {}", sh_quote(g)))
            .unwrap_or_default();
        inner.push(format!(
            "esxcli network ip interface ipv4 set -i \"$IFACE\" -I {} -N {} -t static{}",
            sh_quote(&ip_str),
            sh_quote(&nm_str),
            gw_arg
        ));
        if !dns_clean.is_empty() {
            inner.push("esxcli network ip dns server remove --all || true".to_string());
            for d in &dns_clean {
                inner.push(format!(
                    "esxcli network ip dns server add --server={}",
                    sh_quote(d)
                ));
            }
        }
    }

    if rb_secs > 0 {
        inner.push(format!(
            r#"CONFIRMED=0
ELAPSED=0
while [ "$ELAPSED" -lt {secs} ]; do
  if [ -f /tmp/linux-init-confirm.ok ]; then
    CONFIRMED=1
    break
  fi
  sleep 1
  ELAPSED=$((ELAPSED + 1))
done
if [ "$CONFIRMED" = "1" ]; then
  /sbin/auto-backup.sh >/dev/null 2>&1 || true
  rm -f /tmp/linux-init-esxi-net-bak.json /tmp/linux-init-esxi-watchdog.pid /tmp/linux-init-esxi-net-watchdog.sh
  echo "[DEADMAN] 收到 /tmp/linux-init-confirm.ok，已持久化确认新 ESXi 管理网络配置"
else
  echo "[DEADMAN] 超过 {secs}s 未收到确认信号，正在自动回滚原 ESXi 管理口 IP/网关/VLAN..."
  python3 - /tmp/linux-init-esxi-net-bak.json << 'RB_PYEOF' || true
import json, subprocess, sys
with open(sys.argv[1], "r") as f:
    snap = json.load(f)
iface = snap.get("iface") or "vmk0"
pg = snap.get("portgroup") or ""
vlan_id = snap.get("vlan_id")
if pg and vlan_id is not None:
    subprocess.run(["esxcli", "network", "vswitch", "standard", "portgroup", "set", "-p", pg, "-v", str(vlan_id)])
if not snap.get("captured"):
    sys.exit(0)
if str(snap.get("mode", "")).upper() == "DHCP":
    subprocess.run(["esxcli", "network", "ip", "interface", "ipv4", "set", "-i", iface, "-t", "dhcp"])
elif snap.get("ip") and snap.get("mask"):
    cmd = ["esxcli", "network", "ip", "interface", "ipv4", "set", "-i", iface, "-I", snap["ip"], "-N", snap["mask"], "-t", "static"]
    gw = snap.get("gateway") or ""
    if gw and gw != "0.0.0.0":
        cmd.extend(["-g", gw])
    subprocess.run(cmd)
dns = snap.get("dns") or []
if dns:
    subprocess.run(["esxcli", "network", "ip", "dns", "server", "remove", "--all"])
    for d in dns:
        subprocess.run(["esxcli", "network", "ip", "dns", "server", "add", "--server=" + str(d)])
RB_PYEOF
  rm -f /tmp/linux-init-esxi-net-bak.json /tmp/linux-init-esxi-watchdog.pid /tmp/linux-init-esxi-net-watchdog.sh
fi"#,
            secs = rb_secs
        ));
    } else {
        inner.push(
            "/sbin/auto-backup.sh >/dev/null 2>&1 || true\nrm -f /tmp/linux-init-esxi-net-watchdog.sh"
                .to_string(),
        );
    }

    let inner_body = inner.join("\n");
    let guard_hint = if rb_secs > 0 {
        format!(
            "（已启用 {}s 死人开关回滚守卫，未确认 /tmp/linux-init-confirm.ok 将自动恢复原 IP/VLAN）",
            rb_secs
        )
    } else {
        String::new()
    };
    Ok(format!(
        "cat << 'LINIT_ESXI_NET_WD_EOF' > /tmp/linux-init-esxi-net-watchdog.sh\n#!/bin/sh\n{body}\nLINIT_ESXI_NET_WD_EOF\nchmod 700 /tmp/linux-init-esxi-net-watchdog.sh\nif command -v setsid >/dev/null 2>&1; then\n  setsid sh /tmp/linux-init-esxi-net-watchdog.sh </dev/null >/tmp/esxi-ip-switch.log 2>&1 &\nelse\n  (trap '' HUP; sh /tmp/linux-init-esxi-net-watchdog.sh) </dev/null >/tmp/esxi-ip-switch.log 2>&1 &\nfi\necho '已异步调度 {iface} IP 切换（2 秒后生效）{guard_hint}'",
        body = inner_body,
        iface = iface,
        guard_hint = guard_hint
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
                let dev_id = validate_esxi_device_id(&t.device_id, "ESXi 磁盘设备 ID")?;
                let ds_name = validate_esxi_name(&t.new_name, "VMFS-6 数据存储名称")?;
                if let Some(ei) = &probe.esxi_info {
                    if let Some(dk) = ei.disks.iter().find(|d| d.device_id == dev_id) {
                        if dk.is_system_disk {
                            return Err(format!(
                                "系统盘保护硬锁：设备 {} 承载 ESXi 系统引导盘 (bootbank/OSDATA)，禁止初始化！",
                                dev_id
                            ));
                        }
                    }
                }
                let dev_path = format!("/vmfs/devices/disks/{}", dev_id);
                lines.push(format!(
                    "DEV={dev_q}\n\
partedUtil mklabel \"$DEV\" gpt\n\
END_SECTOR=$(partedUtil getUsableSectors \"$DEV\" 2>/dev/null | awk '{{print $2}}')\n\
if [ -z \"$END_SECTOR\" ] || [ \"$END_SECTOR\" -le 2048 ]; then\n\
  END_SECTOR=$(partedUtil getptbl \"$DEV\" | awk 'NR==2 {{printf \"%.0f\\n\", ($1*$2*$3)-34}}')\n\
fi\n\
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
    build_esxi_firewall_sh_with_rollback(updates, 0)
}

/// 生成 ESXi 防火墙规则集配置脚本：
/// - 清空旧 `allowedip` 条目后再应用新白名单；
/// - 对 `sshServer` 强制提取并放行当前 `$SSH_CONNECTION` 客户端源 IP 防止锁死；
/// - 支持 `rollback_timeout_secs > 0` 死人开关自动回滚。
pub fn build_esxi_firewall_sh_with_rollback(
    updates: &[EsxiRulesetUpdateSpec],
    rollback_timeout_secs: u32,
) -> Result<String, String> {
    let mut lines = vec!["set -e".to_string()];

    // 前置静态校验
    for u in updates {
        let id = validate_esxi_name(&u.id, "Firewall Ruleset ID")?;
        if id == "sshServer" && !u.enabled {
            return Err("防锁死保护：禁止关闭 sshServer 防火墙规则集！".to_string());
        }
        if !u.allowed_all_ip {
            let ips: Vec<String> = u
                .allowed_ips
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if ips.is_empty() {
                return Err(format!(
                    "规则集 '{}' 取消“允许所有 IP”后必须至少填写一个允许网段/IP",
                    id
                ));
            }
            for ip in &ips {
                let _ = validate_source_cidr(ip)?;
            }
        }
    }

    if rollback_timeout_secs > 0 {
        lines.push(
            r#"rm -f /tmp/linux-init-confirm.ok /tmp/linux-init-esxi-fw-bak.json
python3 - << 'FW_SNAP_PYEOF' >/tmp/linux-init-esxi-fw-bak.json 2>/dev/null || true
import csv, io, json, re, subprocess

def esxcli_csv(subcmd):
    p = subprocess.run(["esxcli", "--formatter=csv"] + subcmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=15)
    if p.returncode != 0 or not (p.stdout or "").strip():
        return []
    rows = []
    for row in csv.DictReader(io.StringIO(p.stdout.strip())):
        clean = {(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}
        if clean:
            rows.append(clean)
    return rows

snap = {"rulesets": [], "allowed": {}}
try:
    for r in esxcli_csv(["network", "firewall", "ruleset", "list"]):
        rid = r.get("Name") or r.get("Ruleset") or ""
        if rid:
            snap["rulesets"].append({
                "Name": rid,
                "Enabled": str(r.get("Enabled", "")).strip().lower() == "true",
            })
    for row in esxcli_csv(["network", "firewall", "ruleset", "allowedip", "list"]):
        rid = row.get("Ruleset") or row.get("Name") or ""
        if not rid:
            continue
        raw_ips = row.get("AllowedIPAddresses") or row.get("Allowed IP Addresses") or ""
        tokens = [x.strip() for x in re.split(r"[,;\s]+", str(raw_ips).strip()) if x.strip()]
        entry = snap["allowed"].setdefault(rid, {"all": False, "ips": []})
        if any(t.lower() == "all" for t in tokens):
            entry["all"] = True
            entry["ips"] = []
        elif not entry["all"]:
            for t in tokens:
                if t not in entry["ips"]:
                    entry["ips"].append(t)
except Exception:
    pass
print(json.dumps(snap))
FW_SNAP_PYEOF"#
                .to_string(),
        );
    }

    lines.push(
        "CLIENT_IP=$(printf '%s' \"${SSH_CONNECTION:-}\" | awk '{print $1}')\nCLIENT_IP=\"${CLIENT_IP%%\\%*}\"".to_string(),
    );

    for u in updates {
        let id = validate_esxi_name(&u.id, "Firewall Ruleset ID")?;
        let id_q = sh_quote(&id);
        lines.push(format!(
            "esxcli network firewall ruleset set --ruleset-id={} --enabled={}",
            id_q,
            if u.enabled { "true" } else { "false" }
        ));
        if u.allowed_all_ip {
            lines.push(format!(
                "esxcli network firewall ruleset set --ruleset-id={} --allowed-all=true",
                id_q
            ));
        } else {
            let ips: Vec<String> = u
                .allowed_ips
                .iter()
                .map(|s| validate_source_cidr(s))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
            let target_csv = ips.join(",");

            lines.push(format!(
                "esxcli network firewall ruleset set --ruleset-id={id_q} --allowed-all=false",
                id_q = id_q
            ));

            if id == "sshServer" {
                // sshServer 先放行当前 $SSH_CONNECTION 客户端源 IP 及目标白名单，再清空旧冗余条目，杜绝瞬间失联
                lines.push(
                    "if [ -n \"$CLIENT_IP\" ]; then\n  esxcli network firewall ruleset allowedip add --ruleset-id='sshServer' --ip-address=\"$CLIENT_IP\" 2>/dev/null || true\nfi"
                        .to_string(),
                );
                for ip in &ips {
                    lines.push(format!(
                        "esxcli network firewall ruleset allowedip add --ruleset-id='sshServer' --ip-address={} 2>/dev/null || true",
                        sh_quote(ip)
                    ));
                }
                lines.push(format!(
                    r#"python3 - 'sshServer' {keep_q} "$CLIENT_IP" << 'FW_CLR_PYEOF' || true
import csv, io, re, subprocess, sys
rs_id = sys.argv[1]
keep = set(x.strip() for x in sys.argv[2].split(",") if x.strip())
if sys.argv[3].strip():
    keep.add(sys.argv[3].strip())
out = subprocess.check_output(["esxcli", "--formatter=csv", "network", "firewall", "ruleset", "allowedip", "list", "-r", rs_id], universal_newlines=True)
for row in csv.DictReader(io.StringIO(out.strip())):
    r = {{(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}}
    raw_ips = r.get("AllowedIPAddresses") or r.get("Allowed IP Addresses") or ""
    for old_ip in [x.strip() for x in re.split(r"[,;\s]+", raw_ips) if x.strip()]:
        if old_ip.lower() != "all" and old_ip not in keep:
            subprocess.run(["esxcli", "network", "firewall", "ruleset", "allowedip", "remove", "--ruleset-id=" + rs_id, "--ip-address=" + old_ip])
FW_CLR_PYEOF"#,
                    keep_q = sh_quote(&target_csv)
                ));
            } else {
                // 非 sshServer 先清空旧 allowedip 再添加新条目
                lines.push(format!(
                    r#"python3 - {id_q} << 'FW_CLR2_PYEOF' || true
import csv, io, re, subprocess, sys
rs_id = sys.argv[1]
out = subprocess.check_output(["esxcli", "--formatter=csv", "network", "firewall", "ruleset", "allowedip", "list", "-r", rs_id], universal_newlines=True)
for row in csv.DictReader(io.StringIO(out.strip())):
    r = {{(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}}
    raw_ips = r.get("AllowedIPAddresses") or r.get("Allowed IP Addresses") or ""
    for old_ip in [x.strip() for x in re.split(r"[,;\s]+", raw_ips) if x.strip()]:
        if old_ip.lower() != "all":
            subprocess.run(["esxcli", "network", "firewall", "ruleset", "allowedip", "remove", "--ruleset-id=" + rs_id, "--ip-address=" + old_ip])
FW_CLR2_PYEOF"#,
                    id_q = id_q
                ));
                for ip in &ips {
                    lines.push(format!(
                        "esxcli network firewall ruleset allowedip add --ruleset-id={} --ip-address={} || true",
                        id_q,
                        sh_quote(ip)
                    ));
                }
            }
        }
    }

    if rollback_timeout_secs > 0 {
        let wd = format!(
            r#"echo $$ > /tmp/linux-init-esxi-fw-watchdog.pid
CONFIRMED=0
ELAPSED=0
while [ "$ELAPSED" -lt {secs} ]; do
  if [ -f /tmp/linux-init-confirm.ok ]; then CONFIRMED=1; break; fi
  sleep 1
  ELAPSED=$((ELAPSED + 1))
done
if [ "$CONFIRMED" = "1" ]; then
  /sbin/auto-backup.sh >/dev/null 2>&1 || true
else
  python3 - /tmp/linux-init-esxi-fw-bak.json << 'FWRB_PYEOF' || true
import csv, io, json, re, subprocess, sys
with open(sys.argv[1], "r") as f:
    snap = json.load(f)
for r in snap.get("rulesets", []):
    rid = r.get("Name")
    if rid:
        subprocess.run(["esxcli", "network", "firewall", "ruleset", "set", "--ruleset-id=" + rid, "--enabled=" + ("true" if r.get("Enabled") else "false")])
allowed_map = snap.get("allowed") or {{}}
if isinstance(allowed_map, dict):
    for rid, info in allowed_map.items():
        if not rid or not isinstance(info, dict):
            continue
        if info.get("all"):
            subprocess.run(["esxcli", "network", "firewall", "ruleset", "set", "--ruleset-id=" + rid, "--allowed-all=true"])
        else:
            orig_ips = [str(x).strip() for x in (info.get("ips") or []) if str(x).strip()]
            subprocess.run(["esxcli", "network", "firewall", "ruleset", "set", "--ruleset-id=" + rid, "--allowed-all=false"])
            for ip in orig_ips:
                subprocess.run(["esxcli", "network", "firewall", "ruleset", "allowedip", "add", "--ruleset-id=" + rid, "--ip-address=" + ip])
            keep_set = set(orig_ips)
            try:
                out = subprocess.check_output(["esxcli", "--formatter=csv", "network", "firewall", "ruleset", "allowedip", "list", "-r", rid], universal_newlines=True)
                for row in csv.DictReader(io.StringIO(out.strip())):
                    rr = {{(k or "").strip(): (v or "").strip() for k, v in row.items() if k and k.strip()}}
                    raw_ips = rr.get("AllowedIPAddresses") or rr.get("Allowed IP Addresses") or ""
                    for cur_ip in [x.strip() for x in re.split(r"[,;\s]+", raw_ips) if x.strip()]:
                        if cur_ip.lower() != "all" and cur_ip not in keep_set:
                            subprocess.run(["esxcli", "network", "firewall", "ruleset", "allowedip", "remove", "--ruleset-id=" + rid, "--ip-address=" + cur_ip])
            except Exception:
                pass
FWRB_PYEOF
fi
rm -f /tmp/linux-init-esxi-fw-bak.json /tmp/linux-init-esxi-fw-watchdog.pid /tmp/linux-init-esxi-fw-watchdog.sh"#,
            secs = rollback_timeout_secs
        );
        lines.push(format!(
            "cat << 'LINIT_ESXI_FW_WD_EOF' > /tmp/linux-init-esxi-fw-watchdog.sh\n#!/bin/sh\n{wd}\nLINIT_ESXI_FW_WD_EOF\nchmod 700 /tmp/linux-init-esxi-fw-watchdog.sh\nif command -v setsid >/dev/null 2>&1; then\n  setsid sh /tmp/linux-init-esxi-fw-watchdog.sh </dev/null >/tmp/esxi-fw-watchdog.log 2>&1 &\nelse\n  (trap '' HUP; sh /tmp/linux-init-esxi-fw-watchdog.sh) </dev/null >/tmp/esxi-fw-watchdog.log 2>&1 &\nfi",
            wd = wd
        ));
    } else {
        lines.push("/sbin/auto-backup.sh >/dev/null 2>&1 || true".to_string());
    }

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
                lines.push(format!(
                    "esxcli software vib remove -n {}",
                    sh_quote(clean)
                ));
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
    let b64dec = ESXI_PY3_B64_DECODE;
    let run_now = if req.run_immediately {
        format!(
            "printf '%s' '{}' | {} | sh",
            B64.encode(normalized.as_bytes()),
            ESXI_PY3_B64_DECODE
        )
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
BLOCK=$(printf '%s' '{b64}' | {b64dec})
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
                if let Ok(sh) = build_esxi_ssh_key_sh(target_u, pk, sk.overwrite_authorized_keys) {
                    blocks.push(sh.replace("set -e\n", ""));
                }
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
                probe.connected_user.as_str()
            } else {
                sk.target_username.trim()
            };
            let clean_u = validate_esxi_username(u, "ESXi SSH 用户名")?;
            steps.push(DryRunStepPreview {
                order,
                stage: "ESXi SSH 持久化密钥".into(),
                title: format!(
                    "部署公钥至 /etc/ssh/keys-{}/authorized_keys 并 auto-backup",
                    clean_u
                ),
                risk_note: Some(
                    "ESXi 根文件系统为内存盘，已自动调用 /sbin/auto-backup.sh 落盘".into(),
                ),
                commands: vec![format!(
                    "# 目标账号: {} | 自动生成: {}",
                    clean_u, sk.auto_generate_key
                )],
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
            title: "TSM-SSH / TSM 服务策略、Lockdown 模式与 sshd -t 校验加固".into(),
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
            title: format!(
                "执行 {} 项 Datastore 重命名/新建任务",
                plan.datastore_tasks.len()
            ),
            risk_note: Some("包含 bootbank/OSDATA 的系统引导盘已硬件级硬锁定保护".into()),
            commands: vec![st],
        });
        order += 1;
    }

    let mut preview_vib_path: Option<String> = None;
    if plan.enable_vib_ops
        && plan.install_vib_is_local_file
        && !plan.install_vib_path_or_url.trim().is_empty()
    {
        let local_p = validate_local_vib_path_syntax(&plan.install_vib_path_or_url)?;
        preview_vib_path = Some(derive_remote_vib_upload_path(&local_p));
    }
    let vib = build_esxi_vibs_sh(plan, preview_vib_path.as_deref());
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
                title: format!(
                    "写入 /etc/rc.local.d/local.sh [{}] 并执行 auto-backup",
                    ls.name.trim()
                ),
                risk_note: None,
                commands: vec![build_esxi_local_sh_deploy_sh(ls)?],
            });
            order += 1;
        }
    }

    // [Run-P0-4] 防火墙阶段严格排在全部耗时非网络步骤（VMFS-6 / VIB / local.sh）之后、紧挨切换静态 IP 之前，避免耗时步骤 >60s 拖爆看门狗回滚！
    if plan.enable_firewall_mgmt && !plan.firewall_rulesets.is_empty() {
        let fw = build_esxi_firewall_sh_with_rollback(
            &plan.firewall_rulesets,
            plan.rollback_timeout_secs,
        )?;
        steps.push(DryRunStepPreview {
            order,
            stage: "ESXi 防火墙 Ruleset".into(),
            title: format!(
                "更新 {} 项防火墙规则集与白名单",
                plan.firewall_rulesets.len()
            ),
            risk_note: Some("已保护 sshServer 并自动放行当前管理客户端源 IP".into()),
            commands: vec![fw],
        });
        order += 1;
    }

    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            steps.push(DryRunStepPreview {
                order,
                stage: "切换 vmk0 管理 IP (收尾)".into(),
                title: format!(
                    "异步切换 {} 为 {}",
                    ip.nic_name,
                    ip.ipv4_cidr.as_deref().unwrap_or("DHCP")
                ),
                risk_note: Some(if ip.rollback_timeout_secs > 0 {
                    format!(
                        "切换后启用 {}s 死人开关回滚守卫，未在时限内确认将自动恢复原 IP/VLAN",
                        ip.rollback_timeout_secs
                    )
                } else {
                    "切换后原 SSH 将断开，控制台自动尝试重连新 IP".into()
                }),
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
    on_progress: F,
) -> Result<BatchExecutionResult>
where
    F: FnMut(StepProgressPayload) + Send,
{
    execute_esxi_plan_with_progress_and_cancel(session, probe, plan, app, None, on_progress).await
}

pub async fn execute_esxi_plan_with_progress_and_cancel<F>(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &EsxiInitPlan,
    app: Option<&tauri::AppHandle>,
    cancel: Option<CancelHandle>,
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

    macro_rules! check_cancel {
        () => {
            if let Some(ref c) = cancel {
                if c.is_cancelled() {
                    anyhow::bail!("ESXi 初始化任务已被用户主动取消");
                }
            }
        };
    }

    macro_rules! run_step {
        ($title:expr, $script:expr) => {{
            check_cancel!();
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: $title.to_string(),
                status: "running".into(),
                new_target_ip: None,
            });
            let out = session
                .exec_privileged_with_cancel_timeout(
                    &$script,
                    app,
                    $title,
                    cancel.as_ref(),
                    DEFAULT_EXEC_TIMEOUT_SECS,
                )
                .await?;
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
            check_cancel!();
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
            let sh = build_esxi_ssh_key_sh(&target_u, &pub_openssh, sk.overwrite_authorized_keys)
                .map_err(anyhow::Error::msg)?;
            let out = session
                .exec_privileged_with_cancel_timeout(
                    &sh,
                    app,
                    "ESXi SSH 公钥",
                    cancel.as_ref(),
                    DEFAULT_EXEC_TIMEOUT_SECS,
                )
                .await?;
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
        check_cancel!();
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
            emit_log(
                app,
                "warn",
                "SSH 防锁死保护",
                "当前为密码登录且未部署私钥，已跳过关闭密码登录",
            );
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

    let mut uploaded_vib: Option<String> = None;
    if plan.enable_vib_ops
        && plan.install_vib_is_local_file
        && !plan.install_vib_path_or_url.trim().is_empty()
    {
        check_cancel!();
        let local_p = validate_local_vib_path(&plan.install_vib_path_or_url)
            .map_err(anyhow::Error::msg)?;
        let data = std::fs::read(&local_p)
            .with_context(|| format!("读取本地 VIB/Bundle 文件失败: {}", local_p.display()))?;
        let remote_p = derive_remote_vib_upload_path(&local_p);
        let safe_fname = remote_p.trim_start_matches("/tmp/linuxinit_");
        emit_log(
            app,
            "info",
            "上传 VIB",
            format!("正在上传 {} ({} 字节) 至 ESXi...", safe_fname, data.len()),
        );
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

    // [Run-P0-4] 防火墙阶段紧挨切换静态 IP 之前执行，彻底杜绝 VIB/VMFS-6 耗时 >60s 拖爆防火墙看门狗中途回滚
    if plan.enable_firewall_mgmt && !plan.firewall_rulesets.is_empty() {
        let fw = build_esxi_firewall_sh_with_rollback(
            &plan.firewall_rulesets,
            plan.rollback_timeout_secs,
        )
        .map_err(anyhow::Error::msg)?;
        run_step!("ESXi 防火墙 Ruleset", fw);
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

    // 仅通过作用域回调 on_progress 推送进度，避免污染全局 init-progress 事件导致多标签页串台
    on_progress(StepProgressPayload {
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
    let out = session
        .exec_privileged(&sh, app, "移除 local.sh 自启块")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!(
            "移除 local.sh 自启块 '{}' 失败: {}",
            clean,
            out.combined_error()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_esxi_ssh_key_username_injection_blocked() {
        assert!(build_esxi_ssh_key_sh("../root;id", "ssh-ed25519 AAAA test", false).is_err());
        assert!(build_esxi_ssh_key_sh("root/../../tmp", "ssh-ed25519 AAAA test", false).is_err());
        assert!(build_esxi_ssh_key_sh("root $(whoami)", "ssh-ed25519 AAAA test", false).is_err());
        let ok = build_esxi_ssh_key_sh("root", "ssh-ed25519 AAAATEST ops@lab", false).unwrap();
        assert!(ok.contains("'/etc/ssh/keys-root'"));
        assert!(ok.contains("'/etc/ssh/keys-root/authorized_keys'"));
    }

    #[test]
    fn test_esxi_ssh_hardening_all_three_auth_directives_lockdown_and_configstore() {
        let mut plan = EsxiInitPlan::default();
        plan.enable_lockdown_policy = true;
        plan.lockdown_mode = "normal".into();
        let sh = build_esxi_ssh_and_services_sh(&plan, "no");
        assert!(sh.contains("esxcli system ssh server config set -k passwordauthentication -v no"));
        assert!(sh.contains("esxcli system ssh server config set -k kbdinteractiveauthentication -v no"));
        assert!(sh.contains("PasswordAuthentication"));
        assert!(sh.contains("KbdInteractiveAuthentication"));
        assert!(sh.contains("ChallengeResponseAuthentication"));
        assert!(sh.contains("\"$SSHD_BIN\" -t"));
        assert!(sh.contains("configstorecli"));
        assert!(sh.contains("/sbin/auto-backup.sh"));
        assert!(sh.contains("vim-cmd -U dcui vimsvc/auth/lockdown_mode_enter"));
        assert!(!sh.contains("hostsvc/lockdown_mode_"));

        plan.lockdown_mode = "disabled".into();
        let sh2 = build_esxi_ssh_and_services_sh(&plan, "keep");
        assert!(sh2.contains("vim-cmd -U dcui vimsvc/auth/lockdown_mode_exit"));
        assert!(!sh2.contains("hostsvc/lockdown_mode_"));
    }

    #[test]
    fn test_esxi_firewall_clears_old_ips_and_protects_ssh_connection_client() {
        let sh = build_esxi_firewall_sh_with_rollback(
            &[EsxiRulesetUpdateSpec {
                id: "sshServer".into(),
                enabled: true,
                allowed_all_ip: false,
                allowed_ips: vec!["10.0.10.0/24".into()],
            }],
            60,
        )
        .unwrap();
        assert!(!sh.contains("--formatter=json"));
        assert!(!sh.contains("nohup"));
        assert!(!sh.contains("base64 -d"));
        assert!(sh.contains("--formatter=csv"));
        assert!(sh.contains("cat << 'LINIT_ESXI_FW_WD_EOF' > /tmp/linux-init-esxi-fw-watchdog.sh"));
        assert!(sh.contains("setsid sh /tmp/linux-init-esxi-fw-watchdog.sh </dev/null >/tmp/esxi-fw-watchdog.log 2>&1 &"));
        assert!(sh.contains("SSH_CONNECTION"));
        assert!(sh.contains(r#"CLIENT_IP="${CLIENT_IP%%\%*}""#));
        assert!(sh.contains("--ip-address=\"$CLIENT_IP\""));
        assert!(sh.contains("allowedip\", \"remove\""));
        assert!(sh.contains("--allowed-all=false"));
        assert!(sh.contains("allowedip\", \"add\""));
    }

    #[test]
    fn test_esxi_vmk_ip_dynamic_portgroup_and_60s_deadman_switch() {
        let bad_gw = IpConfigReq {
            nic_name: "vmk0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("192.168.1.1".into()),
            ..Default::default()
        };
        assert!(build_esxi_vmk_ip_sh(&bad_gw).is_err());

        let ok_req = IpConfigReq {
            nic_name: "vmk0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("10.0.10.1".into()),
            dns_servers: vec!["223.5.5.5".into()],
            vlan_id: Some(105),
            rollback_timeout_secs: 60,
            ..Default::default()
        };
        let sh = build_esxi_vmk_ip_sh(&ok_req).unwrap();
        assert!(!sh.contains("nohup"));
        assert!(!sh.contains("base64 -d"));
        assert!(sh.contains("cat << 'LINIT_ESXI_NET_WD_EOF' > /tmp/linux-init-esxi-net-watchdog.sh"));
        assert!(sh.contains("setsid sh /tmp/linux-init-esxi-net-watchdog.sh </dev/null >/tmp/esxi-ip-switch.log 2>&1 &"));
        assert!(!sh.contains("--formatter=json"));
        assert!(sh.contains("--formatter=csv"));
        assert!(!sh.contains("\"Management Network\""));
        assert!(sh.contains("portgroup set -p \"$MGMT_PG\" -v 105"));
        assert!(sh.contains("/tmp/linux-init-confirm.ok"));
        assert!(sh.contains("/tmp/linux-init-esxi-net-bak.json"));
        assert!(sh.contains("if not snap.get(\"captured\")"));
    }

    #[test]
    fn test_esxi_storage_get_usable_sectors_vib_path_guard_and_stage_order() {
        // 1. partedUtil getUsableSectors
        let dummy = serde_json::from_str::<HostProbeInfo>(
            r#"{"connected_host":"","connected_port":22,"connected_user":"root","is_root":true,"can_sudo":true,"os_id":"esxi","os_pretty_name":"ESXi","version_id":"","version_codename":"","is_armbian":false,"is_raspbian":false,"distro_family":"other","arch":"x86_64","kernel":"VMkernel","hostname":"","machine_id":"","timezone":"UTC","system_time":"","uptime":"","memory_summary":"","swap_total_mb":0,"network_manager":"unknown","nics":[],"ssh_port":22,"ssh_password_auth":true,"ssh_pubkey_auth":true,"ssh_permit_root":"yes","mdns_installed":false,"mdns_active":false,"firewall_type":"esxi_ruleset","firewall_active":true,"selinux_mode":"N/A","current_mirror_summary":"","users":[],"os_family":"esxi"}"#,
        )
        .unwrap();
        let st_sh = build_esxi_storage_sh(
            &dummy,
            &[EsxiDatastoreTaskSpec {
                op_type: "create_vmfs6".into(),
                old_name: String::new(),
                new_name: "ds_nvme01".into(),
                device_id: "naa.600508b1001c0001".into(),
                mark_ssd: false,
            }],
        )
        .unwrap();
        assert!(st_sh.contains("partedUtil getUsableSectors"));

        // 2. [Core-P0-4] 本地 VIB 路径守卫
        assert!(validate_local_vib_path_syntax(r"C:\drivers\r8168.vib").is_ok());
        assert!(validate_local_vib_path_syntax(r"D:\bundles\esxi-nic.zip").is_ok());
        assert!(validate_local_vib_path_syntax(r"\\attacker\share\evil.vib").is_err());
        assert!(validate_local_vib_path_syntax(r"C:\drivers\evil.exe:fake.vib").is_err());
        assert!(validate_local_vib_path_syntax(r"C:\drivers\..\secret.vib").is_err());
        assert!(validate_local_vib_path_syntax(r"C:\drivers\CON.tar.vib").is_err());
        assert!(validate_local_vib_path_syntax(r"C:\drivers\NUL .zip").is_err());
        assert!(validate_local_vib_path_syntax(r"C:\drivers\script.exe").is_err());

        // 3. [Run-P0-4] ESXi 编排中防火墙必须位于 VMFS-6 / VIB / local.sh 之后、切 IP 之前
        let mut plan = EsxiInitPlan::default();
        plan.enable_storage_mgmt = true;
        plan.datastore_tasks.push(EsxiDatastoreTaskSpec {
            op_type: "rename_datastore".into(),
            old_name: "datastore1".into(),
            new_name: "ds_sys".into(),
            device_id: String::new(),
            mark_ssd: false,
        });
        plan.enable_acceptance_level = true;
        plan.acceptance_level = "CommunitySupported".into();
        plan.enable_local_sh = true;
        plan.local_sh = Some(EsxiLocalShReq {
            name: "boot1".into(),
            local_script_path: None,
            script_content: "echo boot".into(),
            run_immediately: false,
        });
        plan.enable_firewall_mgmt = true;
        plan.firewall_rulesets.push(EsxiRulesetUpdateSpec {
            id: "ntpClient".into(),
            enabled: true,
            allowed_all_ip: true,
            allowed_ips: vec![],
        });
        plan.enable_ip_change = true;
        plan.ip_config = Some(IpConfigReq {
            nic_name: "vmk0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("10.0.10.1".into()),
            rollback_timeout_secs: 60,
            ..Default::default()
        });
        let steps = preview_esxi_plan(&dummy, &plan).unwrap();
        let stages: Vec<&str> = steps.iter().map(|s| s.stage.as_str()).collect();
        let pos_ds = stages.iter().position(|s| s.contains("VMFS-6")).unwrap();
        let pos_vib = stages.iter().position(|s| s.contains("VIB")).unwrap();
        let pos_local = stages.iter().position(|s| s.contains("local.sh")).unwrap();
        let pos_fw = stages.iter().position(|s| s.contains("防火墙")).unwrap();
        let pos_ip = stages.iter().position(|s| s.contains("管理 IP")).unwrap();
        assert!(pos_ds < pos_fw && pos_vib < pos_fw && pos_local < pos_fw);
        assert_eq!(pos_fw + 1, pos_ip);

        // 4. 端口组删除不再使用 --formatter=json
        let mut pg_plan = EsxiInitPlan::default();
        pg_plan.enable_portgroups = true;
        pg_plan.remove_portgroups = vec!["Old VLAN 200".into()];
        let pg_sh = build_esxi_network_meta_sh(&pg_plan).unwrap();
        assert!(!pg_sh.contains("--formatter=json"));
        assert!(pg_sh.contains("--formatter=csv"));
    }

    #[test]
    fn test_gate_p0_1_esxi_scripts_zero_base64_d_and_posix_upload_fallback() {
        let pk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGateP0TestKey root@esxi";
        let ssh_ow = build_esxi_ssh_key_sh("root", pk, true).unwrap();
        let ssh_ap = build_esxi_ssh_key_sh("root", pk, false).unwrap();
        let ip_sh = build_esxi_vmk_ip_sh(&IpConfigReq {
            nic_name: "vmk0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("10.0.10.1".into()),
            rollback_timeout_secs: 60,
            ..Default::default()
        })
        .unwrap();
        let fw_sh = build_esxi_firewall_sh_with_rollback(
            &[EsxiRulesetUpdateSpec {
                id: "sshServer".into(),
                enabled: true,
                allowed_all_ip: false,
                allowed_ips: vec!["10.0.10.0/24".into()],
            }],
            60,
        )
        .unwrap();
        let local_sh = build_esxi_local_sh_deploy_sh(&EsxiLocalShReq {
            name: "boot-test".into(),
            local_script_path: None,
            script_content: "echo ready".into(),
            run_immediately: true,
        })
        .unwrap();

        for (label, sh) in [
            ("ssh_key_overwrite", &ssh_ow),
            ("ssh_key_append", &ssh_ap),
            ("vmk_ip", &ip_sh),
            ("firewall_rb", &fw_sh),
            ("local_sh", &local_sh),
        ] {
            assert!(
                !sh.contains("base64 -d"),
                "[Gate-P0-1] ESXi script '{}' MUST NOT invoke missing `base64 -d`",
                label
            );
        }
        assert!(ssh_ow.contains("python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'"));
        assert!(ssh_ap.contains("python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'"));
        assert!(local_sh.contains("python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'"));
        assert!(ip_sh.contains("/tmp/linux-init-esxi-net-watchdog.sh"));
        assert!(fw_sh.contains("/tmp/linux-init-esxi-fw-watchdog.sh"));

        let up_sh = crate::ssh::build_posix_upload_bytes_script("/tmp/linuxinit_nic.vib", b"VIBDATA");
        assert!(up_sh.contains("if command -v base64 >/dev/null 2>&1; then base64 -d; else python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'; fi"));
    }

    #[test]
    fn test_gate_p1_1_esxi_preview_local_vib_only_non_empty() {
        let dummy = serde_json::from_str::<HostProbeInfo>(
            r#"{"connected_host":"","connected_port":22,"connected_user":"root","is_root":true,"can_sudo":true,"os_id":"esxi","os_pretty_name":"ESXi","version_id":"","version_codename":"","is_armbian":false,"is_raspbian":false,"distro_family":"other","arch":"x86_64","kernel":"VMkernel","hostname":"","machine_id":"","timezone":"UTC","system_time":"","uptime":"","memory_summary":"","swap_total_mb":0,"network_manager":"unknown","nics":[],"ssh_port":22,"ssh_password_auth":true,"ssh_pubkey_auth":true,"ssh_permit_root":"yes","mdns_installed":false,"mdns_active":false,"firewall_type":"esxi_ruleset","firewall_active":true,"selinux_mode":"N/A","current_mirror_summary":"","users":[],"os_family":"esxi"}"#,
        )
        .unwrap();

        let mut plan_vib = EsxiInitPlan::default();
        plan_vib.enable_vib_ops = true;
        plan_vib.install_vib_is_local_file = true;
        plan_vib.install_vib_path_or_url = r"C:\drivers\r8168 (v2).vib".into();

        let steps = preview_esxi_plan(&dummy, &plan_vib).expect("local VIB-only preview must succeed");
        assert_eq!(steps.len(), 1);
        assert!(steps[0].stage.contains("VIB"));
        assert!(steps[0]
            .commands[0]
            .contains("esxcli software vib install -v '/tmp/linuxinit_r8168__v2_.vib'"));

        let mut plan_zip = EsxiInitPlan::default();
        plan_zip.enable_vib_ops = true;
        plan_zip.install_vib_is_local_file = true;
        plan_zip.install_vib_path_or_url = r"D:\bundles\nic-bundle.zip".into();
        let steps_zip = preview_esxi_plan(&dummy, &plan_zip).expect("local ZIP bundle preview must succeed");
        assert_eq!(steps_zip.len(), 1);
        assert!(steps_zip[0]
            .commands[0]
            .contains("esxcli software vib install -d '/tmp/linuxinit_nic-bundle.zip'"));
    }
}
