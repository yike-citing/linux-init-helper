use crate::models::{
    DistroFamily, HostProbeInfo, HostnameConfigReq, IpConfigReq, MdnsConfigReq, NetworkManagerKind,
    NetworkRollbackConfirmRes,
};
use crate::ops::shell_util::{sh_quote, validate_hostname, validate_ipv4_cidr_and_gw};
use crate::ssh::{
    emit_log, ActiveSshSession, CancelHandle, RemoteOsFlavor, DEFAULT_EXEC_TIMEOUT_SECS,
};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};

/// 校验 IPv4/CIDR 及可选网关合法性，在标准 `/1../30` 基础上额外支持 RFC 3021 `/31` 点对点链路
pub fn validate_ipv4_cidr_and_gw_allow_p2p(
    cidr: &str,
    gateway: Option<&str>,
) -> Result<(std::net::Ipv4Addr, u8), String> {
    let parts: Vec<&str> = cidr.trim().split('/').collect();
    if parts.len() != 2 {
        return Err("静态 IP 必须包含掩码前缀长度，例如 192.168.1.88/24".to_string());
    }
    let ip: std::net::Ipv4Addr = parts[0]
        .trim()
        .parse()
        .map_err(|_| format!("无效的 IPv4 地址: {}", parts[0]))?;
    let prefix: u8 = parts[1]
        .trim()
        .parse()
        .map_err(|_| format!("无效的子网前缀长度: {}", parts[1]))?;
    if prefix == 31 {
        if let Some(gw_str) = gateway {
            let gw_trim = gw_str.trim();
            if !gw_trim.is_empty() {
                let gw: std::net::Ipv4Addr = gw_trim
                    .parse()
                    .map_err(|_| format!("无效的网关 IPv4 地址: {}", gw_trim))?;
                let mask: u32 = 0xFFFF_FFFE;
                if (u32::from(ip) & mask) != (u32::from(gw) & mask) {
                    return Err(format!(
                        "网关 {} 与新 IP {} 不在同一 /31 点对点链路内，强行应用会导致断网！请核对网关或掩码。",
                        gw, ip
                    ));
                }
                if ip == gw {
                    return Err("主机新 IP 不能与网关地址相同！".to_string());
                }
            }
        }
        return Ok((ip, prefix));
    }
    if !(1..=30).contains(&prefix) {
        return Err("子网前缀长度需在 1~31 之间（常见局域网为 24，点对点链路支持 /31）".to_string());
    }
    validate_ipv4_cidr_and_gw(cidr, gateway)
}

/// 生成多网卡 Netplan 下从既有 `/etc/netplan/*.yaml` 精确剔除目标网卡（及 VLAN 父接口）配置段的脚本
/// 彻底防止与新生成的 `/etc/netplan/99-linux-init-{nic}.yaml` 叠写产生双 IP 或默认网关冲突，同时保留其他网卡配置
fn build_netplan_strip_nic_snippet(nic: &str, parent_nic: Option<&str>) -> String {
    let mut targets = vec![nic.to_string()];
    if let Some(p) = parent_nic {
        if p != nic {
            targets.push(p.to_string());
        }
    }
    let target_csv = targets.join(",");
    let own_file = format!("99-linux-init-{}.yaml", nic);
    format!(
        r##"rm -f /etc/netplan/{own_file}
if ls /etc/netplan/*.yaml >/dev/null 2>&1; then
  if command -v python3 >/dev/null 2>&1; then
    python3 - {targets_q} {own_q} << 'LINIT_NP_STRIP_PY' || true
import glob, os, re, sys

targets = set(t.strip() for t in sys.argv[1].split(",") if t.strip())
own_base = sys.argv[2]
section_keys = ("ethernets", "vlans", "bonds", "bridges", "wifis", "tunnels")

for path in sorted(glob.glob("/etc/netplan/*.yaml")):
    if os.path.basename(path) == own_base:
        continue
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception:
        continue
    out = []
    skip_indent = None
    for line in lines:
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if skip_indent is not None:
            if stripped == "" or stripped.startswith("#") or indent > skip_indent:
                continue
            skip_indent = None
        m = re.match(r'^([A-Za-z0-9_.-]+)\s*:(?:\s*(?:#.*)?)$', stripped.rstrip("\r\n"))
        if m and m.group(1) in targets and indent >= 2:
            skip_indent = indent
            continue
        out.append(line)
    # 清理移除后变成空块的 section（如 ethernets: 下已无任何接口）
    cleaned = []
    i = 0
    while i < len(out):
        s = out[i].lstrip(" ")
        ind = len(out[i]) - len(s)
        m = re.match(r'^([A-Za-z0-9_.-]+)\s*:(?:\s*(?:#.*)?)$', s.rstrip("\r\n"))
        if m and m.group(1) in section_keys:
            j = i + 1
            has_child = False
            while j < len(out):
                sj = out[j].lstrip(" ")
                indj = len(out[j]) - len(sj)
                if sj == "" or sj.startswith("#"):
                    j += 1
                    continue
                if indj > ind:
                    has_child = True
                break
            if not has_child:
                i += 1
                continue
        cleaned.append(out[i])
        i += 1
    # 若仅剩 network:/version:/renderer: 而无任何有效 section，则删除该空 YAML
    has_any_section = any(
        re.match(r'^\s*(ethernets|vlans|bonds|bridges|wifis|tunnels)\s*:', ln)
        for ln in cleaned
    )
    if not has_any_section:
        try:
            os.remove(path)
        except Exception:
            pass
    elif cleaned != lines:
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(cleaned)
LINIT_NP_STRIP_PY
  else
    for NPF in /etc/netplan/*.yaml; do
      [ -f "$NPF" ] || continue
      [ "$(basename "$NPF")" = {own_q} ] && continue
      awk -v tlist={targets_q} '
        BEGIN {{ n = split(tlist, arr, ","); for (i=1; i<=n; i++) tgt[arr[i]] = 1; skipping = 0; skip_ind = 0 }}
        {{
          match($0, /^[ ]*/); ind = RLENGTH; s = substr($0, ind + 1)
          if (skipping) {{
            if (s == "" || substr(s, 1, 1) == "#" || ind > skip_ind) next
            skipping = 0
          }}
          key = s; sub(/:.*/, "", key); gsub(/[ \t]+$/, "", key)
          if (ind >= 2 && (s ~ /^[A-Za-z0-9_.-]+[ ]*:[ ]*(#.*)?$/) && (key in tgt)) {{
            skipping = 1; skip_ind = ind; next
          }}
          print
        }}
      ' "$NPF" > "${{NPF}}.strip.tmp" && mv -f "${{NPF}}.strip.tmp" "$NPF" || rm -f "${{NPF}}.strip.tmp"
    done
  fi
fi"##,
        own_file = own_file,
        targets_q = sh_quote(&target_csv),
        own_q = sh_quote(&own_file)
    )
}

/// 校验 NetworkManager 连接名合法性（[Run-P0-6]）：拒绝前导 `-`、控制字符与 Shell 元字符，放行空格/连字符/点/下划线等常见连接名
pub fn validate_connection_name(raw: &str) -> Result<String, String> {
    if raw.contains(['\n', '\r', '\0']) {
        return Err(format!(
            "安全拦截：NetworkManager 连接名称禁止包含换行或空字节: '{}'",
            raw
        ));
    }
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 128 {
        return Err("NetworkManager 连接名称长度不能超过 128 个字符".to_string());
    }
    if s.starts_with('-') {
        return Err(format!(
            "安全拦截：NetworkManager 连接名称禁止以 '-' 开头（防参数选项注入）: '{}'",
            raw
        ));
    }
    if s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\'' | '"'
                    | '`'
                    | '$'
                    | ';'
                    | '|'
                    | '&'
                    | '<'
                    | '>'
                    | '\\'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '\n'
                    | '\r'
                    | '\0'
            )
    }) {
        return Err(format!(
            "安全拦截：NetworkManager 连接名称包含非法控制字符或 Shell 元字符: '{}'",
            raw
        ));
    }
    Ok(s.to_string())
}

/// 生成跨发行版（含 `sudo Defaults use_pty` 与无 `nohup` 的 BusyBox/OpenWrt）脱离控制终端的后台启动片段：
/// 优先 `setsid` → 回退 `nohup` → 回退 `(trap '' HUP; ...)`，并强制重定向 `</dev/null >/dev/null 2>&1 &`
fn emit_detached_bg_cmd(cmd_expr: &str, pid_file: Option<&str>) -> String {
    let mut out = format!(
        "if command -v setsid >/dev/null 2>&1; then\n  setsid {cmd} </dev/null >/dev/null 2>&1 &\nelif command -v nohup >/dev/null 2>&1; then\n  nohup {cmd} </dev/null >/dev/null 2>&1 &\nelse\n  (trap '' HUP; {cmd}) </dev/null >/dev/null 2>&1 &\nfi",
        cmd = cmd_expr
    );
    if let Some(pf) = pid_file {
        out.push_str(&format!("\necho $! > {}", pf));
    }
    out
}

/// POSIX 单引号安全写入 runtime.env 辅助函数片段，杜绝 `. runtime.env` 时的变量/命令注入
const POSIX_ENV_KV_HELPER: &str = "_linit_env_kv() {\n  _v=$(printf '%s' \"$2\" | sed \"s/'/'\\\\\\\\''/g\")\n  printf \"%s='%s'\\n\" \"$1\" \"$_v\"\n}";

/// 生成 60s 死人开关（Two-Phase Commit）前置环境清理与目录初始化片段
fn emit_net_rollback_pre_init(lines: &mut Vec<String>, snapshot_cmds: &str) {
    lines.push(format!(
        r#"if [ -f /run/linux-init-net-watchdog.pid ]; then
  OLD_WD=$(cat /run/linux-init-net-watchdog.pid 2>/dev/null || true)
  [ -n "$OLD_WD" ] && kill "$OLD_WD" 2>/dev/null || true
  rm -f /run/linux-init-net-watchdog.pid
fi
rm -f /run/linux-init-confirm.ok
rm -rf /run/linux-init-net-bak
mkdir -p /run/linux-init-net-bak
{snapshot_cmds}"#,
        snapshot_cmds = snapshot_cmds
    ));
}

/// 生成应用新网络配置并可选挂载 60s 死人开关回滚看门狗的尾部片段（使用 heredoc 避免干扰既有 base64 断言）
fn emit_net_apply_or_watchdog(
    lines: &mut Vec<String>,
    rollback_timeout_secs: u32,
    apply_cmd: &str,
    restore_cmd: &str,
    runtime_env_write: Option<&str>,
    banner_msg: &str,
) {
    if rollback_timeout_secs > 0 {
        if let Some(env_cmd) = runtime_env_write {
            lines.push(POSIX_ENV_KV_HELPER.to_string());
            lines.push(env_cmd.to_string());
        }
        let bg_launch = emit_detached_bg_cmd(
            "sh /tmp/linux-init-net-watchdog.sh",
            Some("/run/linux-init-net-watchdog.pid"),
        );
        lines.push(format!(
            r#"cat << 'LINIT_NET_WD_EOF' > /tmp/linux-init-net-watchdog.sh
#!/bin/sh
echo $$ > /run/linux-init-net-watchdog.pid
[ -f /run/linux-init-net-bak/runtime.env ] && . /run/linux-init-net-bak/runtime.env
sleep 1
{apply_cmd}
CONFIRMED=0
ELAPSED=0
while [ "$ELAPSED" -lt {secs} ]; do
  if [ -f /run/linux-init-confirm.ok ]; then
    CONFIRMED=1
    break
  fi
  sleep 1
  ELAPSED=$((ELAPSED + 1))
done
if [ "$CONFIRMED" = "1" ]; then
  rm -rf /run/linux-init-net-bak /run/linux-init-net-watchdog.pid /tmp/linux-init-net-watchdog.sh
else
  {restore_cmd}
  logger -t linux-init-net-watchdog "Unconfirmed after {secs}s, rolled back network config" 2>/dev/null || true
  rm -rf /run/linux-init-net-bak /run/linux-init-net-watchdog.pid /tmp/linux-init-net-watchdog.sh
fi
LINIT_NET_WD_EOF
chmod 700 /tmp/linux-init-net-watchdog.sh
{bg_launch}
echo {msg_q}"#,
            apply_cmd = apply_cmd,
            secs = rollback_timeout_secs,
            restore_cmd = restore_cmd,
            bg_launch = bg_launch,
            msg_q = sh_quote(&format!(
                "{}（已启动 {}s 死人开关回滚看门狗：等待 /run/linux-init-confirm.ok，超时未确认将自动回滚原网络配置）",
                banner_msg, rollback_timeout_secs
            ))
        ));
    } else {
        let apply_cmd_q = sh_quote(&format!("sleep 1 && ({})", apply_cmd));
        let bg_launch = emit_detached_bg_cmd(&format!("sh -c {}", apply_cmd_q), None);
        lines.push(format!(
            "echo {msg_q}\n{bg_launch}",
            msg_q = sh_quote(banner_msg),
            bg_launch = bg_launch
        ));
    }
}

/// 生成修改网卡静态 IP / DHCP 的脚本（含前置语法校验与后台平滑延迟应用，确保当前 SSH 请求先正常返回回执）
pub fn build_ip_config_script(
    probe: &HostProbeInfo,
    req: &IpConfigReq,
) -> Result<String, String> {
    build_ip_config_script_with_hostname(probe, req, None)
}

/// 生成修改网卡静态 IP / DHCP 的脚本，并在 DHCP 模式下同时写入 Option 12 主机名上报配置
pub fn build_ip_config_script_with_hostname(
    probe: &HostProbeInfo,
    req: &IpConfigReq,
    target_hostname: Option<&str>,
) -> Result<String, String> {
    build_ip_config_script_full(probe, req, target_hostname, false)
}

/// 生成修改网卡静态 IP / DHCP 及可选 802.1Q VLAN Tag 的跨发行版脚本
/// 当 `chroot_offline = true` 时仅写入持久化配置文件，不触发实时 `apply/restart` 或 `modprobe`，避免在 chroot 装机阶段误触 Live 宿主机网络
pub fn build_ip_config_script_full(
    probe: &HostProbeInfo,
    req: &IpConfigReq,
    target_hostname: Option<&str>,
    chroot_offline: bool,
) -> Result<String, String> {
    if let Some(vid) = req.vlan_id {
        if vid == 0 || vid > 4094 {
            return Err(format!("802.1Q VLAN ID 必须在 1 ~ 4094 之间（当前值: {}）", vid));
        }
    }

    let validated_conn_name = match req.connection_name.as_deref() {
        Some(cn) => validate_connection_name(cn)?,
        None => String::new(),
    };

    let raw_nic = req.nic_name.trim();
    let base_nic_raw = if raw_nic.is_empty() || raw_nic == "auto" {
        probe
            .nics
            .iter()
            .find(|n| n.is_primary)
            .or_else(|| probe.nics.first())
            .map(|n| n.name.as_str())
            .ok_or_else(|| "未检测到可配置的物理网卡".to_string())?
    } else {
        raw_nic
    };
    if base_nic_raw.is_empty()
        || !base_nic_raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err("无效的网卡名称".to_string());
    }

    let vlan_id = req.vlan_id;
    let parent_nic = if let Some(vid) = vlan_id {
        let suffix = format!(".{}", vid);
        if let Some(stripped) = base_nic_raw.strip_suffix(&suffix) {
            if !stripped.is_empty() {
                stripped
            } else {
                base_nic_raw
            }
        } else {
            base_nic_raw
        }
    } else {
        base_nic_raw
    };
    let vlan_ifname_owned = vlan_id.map(|vid| format!("{}.{}", parent_nic, vid));
    let nic = vlan_ifname_owned.as_deref().unwrap_or(parent_nic);

    let is_static = req.mode.trim() == "static";
    let (ip_addr_str, prefix_len, cidr_str, gw_opt) = if is_static {
        let cidr = req
            .ipv4_cidr
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "静态 IP 模式下必须填写 IPv4/掩码前缀（如 192.168.1.88/24）".to_string())?;
        let gw_clean = req
            .gateway
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let (ip, prefix) = validate_ipv4_cidr_and_gw_allow_p2p(cidr, gw_clean)?;
        (ip.to_string(), prefix, format!("{}/{}", ip, prefix), gw_clean.map(|s| s.to_string()))
    } else {
        (String::new(), 24, String::new(), None)
    };

    let rb_secs = if chroot_offline {
        0
    } else {
        req.rollback_timeout_secs
    };

    let dns_clean: Vec<String> = req
        .dns_servers
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    for d in &dns_clean {
        d.parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("无效的 DNS IPv4 地址: {}", d))?;
    }

    let eff_dhcp_host: Option<&str> = target_hostname
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let cur = probe.hostname.trim();
            if cur.is_empty() { None } else { Some(cur) }
        })
        .filter(|s| *s != "localhost" && validate_hostname(s).is_ok());

    let mut lines = vec!["set -e".to_string()];

    if vlan_id.is_some() {
        lines.push(
            "mkdir -p /etc/modules-load.d\n\
echo '8021q' > /etc/modules-load.d/8021q.conf\n\
if [ -f /etc/modules ] && ! grep -Eq '^\\s*8021q\\b' /etc/modules; then echo '8021q' >> /etc/modules; fi"
                .to_string(),
        );
        if !chroot_offline {
            lines.push("modprobe 8021q 2>/dev/null || true".to_string());
        }
    }

    match probe.network_manager {
        NetworkManagerKind::Nmcli => {
            if let Some(vid) = vlan_id {
                let conn_name = format!("vlan-{}-{}", parent_nic, vid);
                if chroot_offline {
                    let uuid_seed = format!("{}:{}", parent_nic, vid);
                    let mut hash: u64 = 0xcbf29ce484222325;
                    for b in uuid_seed.bytes() {
                        hash ^= b as u64;
                        hash = hash.wrapping_mul(0x100000001b3);
                    }
                    let nm_uuid = format!(
                        "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
                        (hash >> 32) as u32,
                        (hash >> 16) as u16,
                        (hash & 0x0fff) as u16,
                        ((hash >> 4) & 0x0fff) as u16,
                        hash & 0xffff_ffff_ffff
                    );
                    let mut nm_ini = format!(
                        "[connection]\nid={cn}\nuuid={uuid}\ntype=vlan\ninterface-name={ifn}\nautoconnect=true\n\n[vlan]\nflags=1\nid={vid}\nparent={parent}\n\n[ipv4]\n",
                        cn = conn_name,
                        uuid = nm_uuid,
                        ifn = nic,
                        vid = vid,
                        parent = parent_nic
                    );
                    if is_static {
                        let gw = gw_opt.as_deref().unwrap_or("");
                        if gw.is_empty() {
                            nm_ini.push_str(&format!("address1={}\nmethod=manual\n", cidr_str));
                        } else {
                            nm_ini.push_str(&format!("address1={},{}\nmethod=manual\n", cidr_str, gw));
                        }
                        if !dns_clean.is_empty() {
                            nm_ini.push_str(&format!(
                                "dns={};\nignore-auto-dns=true\n",
                                dns_clean.join(";")
                            ));
                        }
                    } else {
                        nm_ini.push_str("method=auto\ndhcp-send-hostname=true\n");
                        if let Some(eh) = eff_dhcp_host {
                            nm_ini.push_str(&format!("dhcp-hostname={}\n", eh));
                        }
                    }
                    nm_ini.push_str("\n[ipv6]\nmethod=auto\n");
                    let b64 = B64.encode(nm_ini.as_bytes());
                    lines.push(format!(
                        "mkdir -p /etc/NetworkManager/system-connections\n\
printf '%s' '{b64}' | base64 -d > /etc/NetworkManager/system-connections/{cn}.nmconnection\n\
chmod 600 /etc/NetworkManager/system-connections/{cn}.nmconnection",
                        b64 = b64,
                        cn = conn_name
                    ));
                } else {
                    if rb_secs > 0 {
                        emit_net_rollback_pre_init(&mut lines, "true");
                    }
                    lines.push(format!(
                        "CONN_NAME={cn_q}\n\
NM_PREEXIST=1\n\
if ! nmcli connection show id \"$CONN_NAME\" >/dev/null 2>&1; then\n\
  NM_PREEXIST=0\n\
  nmcli connection add type vlan con-name \"$CONN_NAME\" ifname {ifn_q} dev {parent_q} id {vid}\n\
fi",
                        cn_q = sh_quote(&conn_name),
                        ifn_q = sh_quote(nic),
                        parent_q = sh_quote(parent_nic),
                        vid = vid
                    ));
                    if rb_secs > 0 {
                        lines.push(
                            "NM_OLD_METHOD=$(nmcli -g ipv4.method connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || echo auto)\n\
NM_OLD_ADDRS=$(nmcli -g ipv4.addresses connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || true)\n\
NM_OLD_GW=$(nmcli -g ipv4.gateway connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || true)\n\
NM_OLD_DNS=$(nmcli -g ipv4.dns connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 | tr ',' ' ' || true)\n\
NM_OLD_IGN_DNS=$(nmcli -g ipv4.ignore-auto-dns connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || echo no)"
                                .to_string(),
                        );
                    }
                    if is_static {
                        let gw_arg = gw_opt.as_deref().unwrap_or("");
                        let dns_joined = dns_clean.join(" ");
                        lines.push(format!(
                            "nmcli connection modify id \"$CONN_NAME\" ipv4.addresses {cidr} ipv4.method manual connection.autoconnect yes",
                            cidr = sh_quote(&cidr_str)
                        ));
                        if !gw_arg.is_empty() {
                            lines.push(format!(
                                "nmcli connection modify id \"$CONN_NAME\" ipv4.gateway {gw}",
                                gw = sh_quote(gw_arg)
                            ));
                        } else {
                            lines.push("nmcli connection modify id \"$CONN_NAME\" ipv4.gateway \"\"".to_string());
                        }
                        if !dns_joined.is_empty() {
                            lines.push(format!(
                                "nmcli connection modify id \"$CONN_NAME\" ipv4.dns {dns} ipv4.ignore-auto-dns yes",
                                dns = sh_quote(&dns_joined)
                            ));
                        }
                    } else {
                        let mut nm_cmd = "nmcli connection modify id \"$CONN_NAME\" ipv4.method auto ipv4.addresses \"\" ipv4.gateway \"\" ipv4.dns \"\" ipv4.ignore-auto-dns no ipv4.dhcp-send-hostname yes connection.autoconnect yes".to_string();
                        if let Some(eh) = eff_dhcp_host {
                            nm_cmd.push_str(&format!(" ipv4.dhcp-hostname {}", sh_quote(eh)));
                        }
                        lines.push(nm_cmd);
                    }
                    if rb_secs > 0 {
                        let env_write = "{\n  _linit_env_kv CONN_NAME \"$CONN_NAME\"\n  _linit_env_kv NM_PREEXIST \"$NM_PREEXIST\"\n  _linit_env_kv NM_OLD_METHOD \"$NM_OLD_METHOD\"\n  _linit_env_kv NM_OLD_ADDRS \"$NM_OLD_ADDRS\"\n  _linit_env_kv NM_OLD_GW \"$NM_OLD_GW\"\n  _linit_env_kv NM_OLD_DNS \"$NM_OLD_DNS\"\n  _linit_env_kv NM_OLD_IGN_DNS \"$NM_OLD_IGN_DNS\"\n} > /run/linux-init-net-bak/runtime.env";
                        // [Run-P1-4] 仅删除新建的 VLAN 连接或还原当前连接属性，绝不清空 /etc/NetworkManager/system-connections/*！
                        let restore_nm_vlan = "if [ \"$NM_PREEXIST\" = \"0\" ]; then\n  nmcli connection delete id \"$CONN_NAME\" >/dev/null 2>&1 || true\nelse\n  if [ \"$NM_OLD_METHOD\" = \"manual\" ] && [ -n \"$NM_OLD_ADDRS\" ]; then\n    nmcli connection modify id \"$CONN_NAME\" ipv4.method manual ipv4.addresses \"$NM_OLD_ADDRS\" ipv4.gateway \"$NM_OLD_GW\" ipv4.dns \"$NM_OLD_DNS\" ipv4.ignore-auto-dns \"${NM_OLD_IGN_DNS:-no}\" >/dev/null 2>&1 || true\n  else\n    nmcli connection modify id \"$CONN_NAME\" ipv4.method auto ipv4.addresses \"\" ipv4.gateway \"\" ipv4.dns \"\" ipv4.ignore-auto-dns no >/dev/null 2>&1 || true\n  fi\n  nmcli connection up id \"$CONN_NAME\" >/dev/null 2>&1 || true\nfi";
                        emit_net_apply_or_watchdog(
                            &mut lines,
                            rb_secs,
                            "nmcli connection up id \"$CONN_NAME\" >/dev/null 2>&1 || true",
                            restore_nm_vlan,
                            Some(env_write),
                            &format!("NetworkManager VLAN 连接 [{}] 已配置，将在 1 秒后异步启用...", conn_name),
                        );
                    } else {
                        let bg_nm = emit_detached_bg_cmd(
                            "sh -c 'sleep 1 && nmcli connection up id \"$1\"' _ \"$CONN_NAME\"",
                            None,
                        );
                        lines.push(format!(
                            "echo \"NetworkManager VLAN 连接 [$CONN_NAME] 已配置，将在 1 秒后异步启用...\"\n{}",
                            bg_nm
                        ));
                    }
                }
            } else if chroot_offline {
                let conn_name = format!("ethernet-{}", nic);
                let mut nm_ini = format!(
                    "[connection]\nid={cn}\ntype=ethernet\ninterface-name={nic}\nautoconnect=true\n\n[ipv4]\n",
                    cn = conn_name,
                    nic = nic
                );
                if is_static {
                    let gw = gw_opt.as_deref().unwrap_or("");
                    if gw.is_empty() {
                        nm_ini.push_str(&format!("address1={}\nmethod=manual\n", cidr_str));
                    } else {
                        nm_ini.push_str(&format!("address1={},{}\nmethod=manual\n", cidr_str, gw));
                    }
                    if !dns_clean.is_empty() {
                        nm_ini.push_str(&format!("dns={};\nignore-auto-dns=true\n", dns_clean.join(";")));
                    }
                } else {
                    nm_ini.push_str("method=auto\ndhcp-send-hostname=true\n");
                    if let Some(eh) = eff_dhcp_host {
                        nm_ini.push_str(&format!("dhcp-hostname={}\n", eh));
                    }
                }
                nm_ini.push_str("\n[ipv6]\nmethod=auto\n");
                let b64 = B64.encode(nm_ini.as_bytes());
                lines.push(format!(
                    "mkdir -p /etc/NetworkManager/system-connections\n\
printf '%s' '{b64}' | base64 -d > /etc/NetworkManager/system-connections/{cn}.nmconnection\n\
chmod 600 /etc/NetworkManager/system-connections/{cn}.nmconnection",
                    b64 = b64,
                    cn = conn_name
                ));
            } else {
                let nic_q = sh_quote(nic);
                let hint_conn = validated_conn_name.as_str();
                if rb_secs > 0 {
                    emit_net_rollback_pre_init(&mut lines, "true");
                }
                lines.push(format!(
                    "CONN_NAME={hc}\n\
NM_PREEXIST=1\n\
if [ -z \"$CONN_NAME\" ]; then\n\
  CONN_NAME=$(nmcli -g GENERAL.CONNECTION device show {nic} 2>/dev/null | head -n1)\n\
fi\n\
if [ -z \"$CONN_NAME\" ]; then\n\
  CONN_NAME=$(nmcli -t -f NAME,DEVICE connection show 2>/dev/null | awk -F: -v d={nic} '$2==d {{print $1; exit}}')\n\
fi\n\
if [ -z \"$CONN_NAME\" ]; then\n\
  NM_PREEXIST=0\n\
  CONN_NAME=\"ethernet-{nic_raw}\"\n\
  nmcli connection add type ethernet ifname {nic} con-name \"$CONN_NAME\"\n\
fi",
                    hc = sh_quote(hint_conn),
                    nic = nic_q,
                    nic_raw = nic
                ));

                if rb_secs > 0 {
                    lines.push(
                        "NM_OLD_METHOD=$(nmcli -g ipv4.method connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || echo auto)\n\
NM_OLD_ADDRS=$(nmcli -g ipv4.addresses connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || true)\n\
NM_OLD_GW=$(nmcli -g ipv4.gateway connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || true)\n\
NM_OLD_DNS=$(nmcli -g ipv4.dns connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 | tr ',' ' ' || true)\n\
NM_OLD_IGN_DNS=$(nmcli -g ipv4.ignore-auto-dns connection show id \"$CONN_NAME\" 2>/dev/null | head -n1 || echo no)"
                            .to_string(),
                    );
                }

                if is_static {
                    let gw_arg = gw_opt.as_deref().unwrap_or("");
                    let dns_joined = dns_clean.join(" ");
                    lines.push(format!(
                        "nmcli connection modify id \"$CONN_NAME\" ipv4.addresses {cidr} ipv4.method manual connection.autoconnect yes",
                        cidr = sh_quote(&cidr_str)
                    ));
                    if !gw_arg.is_empty() {
                        lines.push(format!(
                            "nmcli connection modify id \"$CONN_NAME\" ipv4.gateway {gw}",
                            gw = sh_quote(gw_arg)
                        ));
                    } else {
                        lines.push("nmcli connection modify id \"$CONN_NAME\" ipv4.gateway \"\"".to_string());
                    }
                    if !dns_joined.is_empty() {
                        lines.push(format!(
                            "nmcli connection modify id \"$CONN_NAME\" ipv4.dns {dns} ipv4.ignore-auto-dns yes",
                            dns = sh_quote(&dns_joined)
                        ));
                    }
                } else {
                    let mut nm_cmd = "nmcli connection modify id \"$CONN_NAME\" ipv4.method auto ipv4.addresses \"\" ipv4.gateway \"\" ipv4.dns \"\" ipv4.ignore-auto-dns no ipv4.dhcp-send-hostname yes connection.autoconnect yes".to_string();
                    if let Some(eh) = eff_dhcp_host {
                        nm_cmd.push_str(&format!(" ipv4.dhcp-hostname {}", sh_quote(eh)));
                    }
                    lines.push(nm_cmd);
                }

                if rb_secs > 0 {
                    let env_write = "{\n  _linit_env_kv CONN_NAME \"$CONN_NAME\"\n  _linit_env_kv NM_PREEXIST \"$NM_PREEXIST\"\n  _linit_env_kv NM_OLD_METHOD \"$NM_OLD_METHOD\"\n  _linit_env_kv NM_OLD_ADDRS \"$NM_OLD_ADDRS\"\n  _linit_env_kv NM_OLD_GW \"$NM_OLD_GW\"\n  _linit_env_kv NM_OLD_DNS \"$NM_OLD_DNS\"\n  _linit_env_kv NM_OLD_IGN_DNS \"$NM_OLD_IGN_DNS\"\n} > /run/linux-init-net-bak/runtime.env";
                    let restore_nm = "if [ \"$NM_PREEXIST\" = \"0\" ]; then\n  nmcli connection delete id \"$CONN_NAME\" >/dev/null 2>&1 || true\nelse\n  if [ \"$NM_OLD_METHOD\" = \"manual\" ] && [ -n \"$NM_OLD_ADDRS\" ]; then\n    nmcli connection modify id \"$CONN_NAME\" ipv4.method manual ipv4.addresses \"$NM_OLD_ADDRS\" ipv4.gateway \"$NM_OLD_GW\" ipv4.dns \"$NM_OLD_DNS\" ipv4.ignore-auto-dns \"${NM_OLD_IGN_DNS:-no}\" >/dev/null 2>&1 || true\n  else\n    nmcli connection modify id \"$CONN_NAME\" ipv4.method auto ipv4.addresses \"\" ipv4.gateway \"\" ipv4.dns \"\" ipv4.ignore-auto-dns no >/dev/null 2>&1 || true\n  fi\n  nmcli connection up id \"$CONN_NAME\" >/dev/null 2>&1 || true\nfi";
                    emit_net_apply_or_watchdog(
                        &mut lines,
                        rb_secs,
                        "nmcli connection up id \"$CONN_NAME\" >/dev/null 2>&1 || true",
                        restore_nm,
                        Some(env_write),
                        "NetworkManager 配置已写入，将在 1 秒后异步切换网络...",
                    );
                } else {
                    let bg_nm = emit_detached_bg_cmd(
                        "sh -c 'sleep 1 && nmcli connection up id \"$1\"' _ \"$CONN_NAME\"",
                        None,
                    );
                    lines.push(format!(
                        "echo \"NetworkManager 配置已写入连接 [$CONN_NAME]，将在 1 秒后异步切换网络...\"\n{}",
                        bg_nm
                    ));
                }
            }
        }

        NetworkManagerKind::Netplan => {
            lines.push(
                "mkdir -p /etc/netplan\n\
if [ ! -d /etc/netplan/initbackup_orig ] && ls /etc/netplan/*.yaml >/dev/null 2>&1; then\n\
  mkdir -p /etc/netplan/initbackup_orig\n\
  cp -a /etc/netplan/*.yaml /etc/netplan/initbackup_orig/ 2>/dev/null || true\n\
fi\n\
mkdir -p /etc/netplan/initbackup_last\n\
rm -f /etc/netplan/initbackup_last/*.yaml\n\
cp -a /etc/netplan/*.yaml /etc/netplan/initbackup_last/ 2>/dev/null || true"
                    .to_string(),
            );

            // 区分老版 Ubuntu (17.10/18.04 使用 gateway4) 与新版 Ubuntu 20.04+/Debian (使用 routes: default)，并保留原 renderer
            let ubuntu_major: u32 = probe
                .version_id
                .split('.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(22);
            let use_legacy_gw4 = probe.os_id == "ubuntu" && ubuntu_major < 20;
            let renderer_line = if probe.netplan_renderer.eq_ignore_ascii_case("NetworkManager") {
                "  renderer: NetworkManager\n"
            } else if probe.init_system == "systemd" {
                "  renderer: networkd\n"
            } else {
                ""
            };

            let yaml = if let Some(vid) = vlan_id {
                let mut y = format!(
                    "# Generated by LinuxInitTool\nnetwork:\n  version: 2\n{ren}  ethernets:\n    {parent}:\n      dhcp4: false\n  vlans:\n    {ifn}:\n      id: {vid}\n      link: {parent}\n",
                    ren = renderer_line,
                    parent = parent_nic,
                    ifn = nic,
                    vid = vid
                );
                if is_static {
                    y.push_str(&format!(
                        "      dhcp4: false\n      addresses:\n        - {cidr}\n",
                        cidr = cidr_str
                    ));
                    if let Some(gw) = &gw_opt {
                        if use_legacy_gw4 {
                            y.push_str(&format!("      gateway4: {gw}\n", gw = gw));
                        } else {
                            y.push_str(&format!(
                                "      routes:\n        - to: default\n          via: {gw}\n",
                                gw = gw
                            ));
                        }
                    }
                    if !dns_clean.is_empty() {
                        y.push_str(&format!(
                            "      nameservers:\n        addresses: [{}]\n",
                            dns_clean.join(", ")
                        ));
                    }
                } else {
                    y.push_str("      dhcp4: true\n");
                }
                y
            } else if is_static {
                let mut y = format!(
                    "# Generated by LinuxInitTool\nnetwork:\n  version: 2\n{ren}  ethernets:\n    {nic}:\n      dhcp4: false\n      addresses:\n        - {cidr}\n",
                    ren = renderer_line,
                    nic = nic,
                    cidr = cidr_str
                );
                if let Some(gw) = &gw_opt {
                    if use_legacy_gw4 {
                        y.push_str(&format!("      gateway4: {gw}\n", gw = gw));
                    } else {
                        y.push_str(&format!(
                            "      routes:\n        - to: default\n          via: {gw}\n",
                            gw = gw
                        ));
                    }
                }
                if !dns_clean.is_empty() {
                    y.push_str(&format!(
                        "      nameservers:\n        addresses: [{}]\n",
                        dns_clean.join(", ")
                    ));
                }
                y
            } else {
                format!(
                    "# Generated by LinuxInitTool\nnetwork:\n  version: 2\n{ren}  ethernets:\n    {nic}:\n      dhcp4: true\n",
                    ren = renderer_line,
                    nic = nic
                )
            };

            let b64 = B64.encode(yaml.as_bytes());
            // 注意：Netplan 会合并 /etc/netplan/*.yaml！
            // - 单网卡机器直接替换原 yaml（已备份至 initbackup_orig）；
            // - 多网卡机器精确从既有 *.yaml 剔除目标网卡（及 VLAN 父接口）配置段，彻底杜绝叠写双 IP 与路由冲突！
            let single_nic = probe.nics.len() <= 1 || chroot_offline;
            let clean_old = if single_nic {
                "rm -f /etc/netplan/*.yaml\n".to_string()
            } else {
                format!(
                    "{}\n",
                    build_netplan_strip_nic_snippet(
                        nic,
                        if vlan_id.is_some() { Some(parent_nic) } else { None }
                    )
                )
            };

            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "mkdir -p /run/linux-init-net-bak/netplan\ncp -a /etc/netplan/*.yaml /run/linux-init-net-bak/netplan/ 2>/dev/null || true",
                );
            }

            if chroot_offline {
                lines.push(format!(
                    "{clean}printf '%s' '{b64}' | base64 -d > /etc/netplan/99-linux-init-{nic}.yaml\n\
chmod 600 /etc/netplan/*.yaml\n\
if command -v netplan >/dev/null 2>&1; then netplan generate || true; fi",
                    clean = clean_old,
                    b64 = b64,
                    nic = nic
                ));
            } else {
                lines.push(format!(
                    "{clean}printf '%s' '{b64}' | base64 -d > /etc/netplan/99-linux-init-{nic}.yaml\n\
chmod 600 /etc/netplan/*.yaml\n\
if ! netplan generate; then\n\
  echo 'ERROR: netplan generate 语法校验未通过，自动回滚配置！' >&2\n\
  rm -f /etc/netplan/*.yaml\n\
  cp -a /etc/netplan/initbackup_last/*.yaml /etc/netplan/\n\
  exit 1\n\
fi",
                    clean = clean_old,
                    b64 = b64,
                    nic = nic
                ));
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    "netplan apply",
                    "rm -f /etc/netplan/*.yaml && cp -a /run/linux-init-net-bak/netplan/*.yaml /etc/netplan/ 2>/dev/null && chmod 600 /etc/netplan/*.yaml 2>/dev/null; netplan apply >/dev/null 2>&1 || true",
                    None,
                    "Netplan 配置语法预检通过，将在 1 秒后异步应用新网络配置...",
                );
            }
        }

        NetworkManagerKind::Dhcpcd => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "[ -f /etc/dhcpcd.conf ] && cp -a /etc/dhcpcd.conf /run/linux-init-net-bak/dhcpcd.conf || true",
                );
            }
            lines.push(
                "[ ! -f /etc/dhcpcd.conf.initbackup.orig ] && cp -a /etc/dhcpcd.conf /etc/dhcpcd.conf.initbackup.orig || true\n\
sed -i '/# >>> LinuxInitTool >>>/,/# <<< LinuxInitTool <<</d' /etc/dhcpcd.conf"
                    .to_string(),
            );
            if is_static {
                let mut block = format!(
                    "# >>> LinuxInitTool >>>\ninterface {}\nstatic ip_address={}\n",
                    nic, cidr_str
                );
                if let Some(gw) = &gw_opt {
                    block.push_str(&format!("static routers={}\n", gw));
                }
                if !dns_clean.is_empty() {
                    block.push_str(&format!(
                        "static domain_name_servers={}\n",
                        dns_clean.join(" ")
                    ));
                }
                block.push_str("# <<< LinuxInitTool <<<\n");
                let b64 = B64.encode(block.as_bytes());
                lines.push(format!(
                    "printf '\\n%s\\n' \"$(printf '%s' '{}' | base64 -d)\" >> /etc/dhcpcd.conf",
                    b64
                ));
            } else {
                lines.push(
                    "if [ -f /etc/dhcpcd.conf ]; then\n\
  sed -i -E 's|^\\s*nohostname\\b|# nohostname|g' /etc/dhcpcd.conf\n\
  grep -Eq '^\\s*hostname\\b' /etc/dhcpcd.conf || printf '\\nhostname\\n' >> /etc/dhcpcd.conf\n\
fi"
                        .to_string(),
                );
            }
            if !chroot_offline {
                let reload = "systemctl restart dhcpcd || rc-service dhcpcd restart || service dhcpcd restart || /etc/init.d/dhcpcd restart";
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    reload,
                    &format!(
                        "[ -f /run/linux-init-net-bak/dhcpcd.conf ] && cp -a /run/linux-init-net-bak/dhcpcd.conf /etc/dhcpcd.conf; ({}) >/dev/null 2>&1 || true",
                        reload
                    ),
                    None,
                    "dhcpcd 配置已更新，1 秒后异步重启网络服务...",
                );
            }
        }

        NetworkManagerKind::Ifcfg => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "mkdir -p /run/linux-init-net-bak/ifcfg\ncp -a /etc/sysconfig/network-scripts/ifcfg-* /run/linux-init-net-bak/ifcfg/ 2>/dev/null || true",
                );
            }
            if let Some(vid) = vlan_id {
                let parent_cfg = format!("/etc/sysconfig/network-scripts/ifcfg-{}", parent_nic);
                let p_body = format!(
                    "TYPE=Ethernet\nDEVICE={p}\nNAME={p}\nONBOOT=yes\nBOOTPROTO=none\n",
                    p = parent_nic
                );
                let p_b64 = B64.encode(p_body.as_bytes());
                lines.push(format!(
                    "mkdir -p /etc/sysconfig/network-scripts\n\
if [ ! -f {pf} ]; then printf '%s' '{pb64}' | base64 -d > {pf}; fi",
                    pf = sh_quote(&parent_cfg),
                    pb64 = p_b64
                ));
                let cfg_file = format!("/etc/sysconfig/network-scripts/ifcfg-{}", nic);
                let mut body = format!(
                    "VLAN=yes\nPHYSDEV={parent}\nDEVICE={nic}\nNAME={nic}\nONBOOT=yes\nVLAN_ID={vid}\n",
                    parent = parent_nic,
                    nic = nic,
                    vid = vid
                );
                if is_static {
                    body.push_str(&format!(
                        "BOOTPROTO=static\nIPADDR={ip}\nPREFIX={pf}\n",
                        ip = ip_addr_str,
                        pf = prefix_len
                    ));
                    if let Some(gw) = &gw_opt {
                        body.push_str(&format!("GATEWAY={}\n", gw));
                    }
                    for (i, d) in dns_clean.iter().take(2).enumerate() {
                        body.push_str(&format!("DNS{}={}\n", i + 1, d));
                    }
                } else {
                    body.push_str("BOOTPROTO=dhcp\n");
                    if let Some(eh) = eff_dhcp_host {
                        body.push_str(&format!("DHCP_HOSTNAME={}\n", eh));
                    }
                }
                let b64 = B64.encode(body.as_bytes());
                lines.push(format!(
                    "printf '%s' '{b64}' | base64 -d > {f}",
                    f = sh_quote(&cfg_file),
                    b64 = b64
                ));
            } else {
                let cfg_file = format!("/etc/sysconfig/network-scripts/ifcfg-{}", nic);
                let mut body = format!(
                    "TYPE=Ethernet\nDEVICE={nic}\nNAME={nic}\nONBOOT=yes\n",
                    nic = nic
                );
                if is_static {
                    body.push_str(&format!(
                        "BOOTPROTO=static\nIPADDR={ip}\nPREFIX={pf}\n",
                        ip = ip_addr_str,
                        pf = prefix_len
                    ));
                    if let Some(gw) = &gw_opt {
                        body.push_str(&format!("GATEWAY={}\n", gw));
                    }
                    for (i, d) in dns_clean.iter().take(2).enumerate() {
                        body.push_str(&format!("DNS{}={}\n", i + 1, d));
                    }
                } else {
                    body.push_str("BOOTPROTO=dhcp\n");
                    if let Some(eh) = eff_dhcp_host {
                        body.push_str(&format!("DHCP_HOSTNAME={}\n", eh));
                    }
                }
                let b64 = B64.encode(body.as_bytes());
                lines.push(format!(
                    "mkdir -p /etc/sysconfig/network-scripts\n\
[ -f {f} ] && [ ! -f {f}.initbackup.orig ] && cp -a {f} {f}.initbackup.orig || true\n\
printf '%s' '{b64}' | base64 -d > {f}",
                    f = sh_quote(&cfg_file),
                    b64 = b64
                ));
            }
            if !chroot_offline {
                let reload = "systemctl restart network || service network restart || /etc/init.d/network restart || nmcli connection reload";
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    reload,
                    &format!(
                        "rm -f /etc/sysconfig/network-scripts/ifcfg-* && cp -a /run/linux-init-net-bak/ifcfg/ifcfg-* /etc/sysconfig/network-scripts/ 2>/dev/null || true; ({}) >/dev/null 2>&1 || true",
                        reload
                    ),
                    None,
                    "ifcfg 网络脚本已写入，1 秒后异步重启 network 服务...",
                );
            }
        }

        NetworkManagerKind::SystemdNetworkd => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "mkdir -p /run/linux-init-net-bak/networkd\ncp -a /etc/systemd/network/* /run/linux-init-net-bak/networkd/ 2>/dev/null || true\n[ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ] && cp -a /etc/resolv.conf /run/linux-init-net-bak/resolv.conf || true",
                );
            }
            lines.push(
                "mkdir -p /etc/systemd/network\n\
if [ ! -d /etc/systemd/network/initbackup_orig ] && ls /etc/systemd/network/*.network >/dev/null 2>&1; then\n\
  mkdir -p /etc/systemd/network/initbackup_orig\n\
  cp -a /etc/systemd/network/*.network /etc/systemd/network/initbackup_orig/ 2>/dev/null || true\n\
fi"
                .to_string(),
            );
            if let Some(vid) = vlan_id {
                let netdev = format!(
                    "# Managed by LinuxInitTool\n[NetDev]\nName={ifn}\nKind=vlan\n\n[VLAN]\nId={vid}\n",
                    ifn = nic,
                    vid = vid
                );
                let parent_net = format!(
                    "# Managed by LinuxInitTool\n[Match]\nName={parent}\n\n[Network]\nVLAN={ifn}\n",
                    parent = parent_nic,
                    ifn = nic
                );
                lines.push(format!(
                    "rm -f /etc/systemd/network/10-linux-init-*.network /etc/systemd/network/10-linux-init-*.netdev\n\
printf '%s' '{nd_b64}' | base64 -d > /etc/systemd/network/10-linux-init-{ifn}.netdev\n\
printf '%s' '{pn_b64}' | base64 -d > /etc/systemd/network/10-linux-init-{parent}.network\n\
chmod 644 /etc/systemd/network/10-linux-init-*.netdev /etc/systemd/network/10-linux-init-*.network",
                    nd_b64 = B64.encode(netdev.as_bytes()),
                    pn_b64 = B64.encode(parent_net.as_bytes()),
                    ifn = nic,
                    parent = parent_nic
                ));
            } else {
                lines.push("rm -f /etc/systemd/network/10-linux-init-*.network".to_string());
            }
            let mut body = format!("# Managed by LinuxInitTool\n[Match]\nName={}\n\n[Network]\n", nic);
            if is_static {
                body.push_str(&format!("Address={}\n", cidr_str));
                if let Some(gw) = &gw_opt {
                    body.push_str(&format!("Gateway={}\n", gw));
                }
                for d in &dns_clean {
                    body.push_str(&format!("DNS={}\n", d));
                }
            } else {
                body.push_str("DHCP=ipv4\n");
            }
            let b64 = B64.encode(body.as_bytes());
            lines.push(format!(
                "printf '%s' '{b64}' | base64 -d > /etc/systemd/network/10-linux-init-{nic}.network\n\
chmod 644 /etc/systemd/network/10-linux-init-{nic}.network",
                b64 = b64,
                nic = nic
            ));
            if is_static && !dns_clean.is_empty() && !probe.resolved_active {
                let resolv_body: String = dns_clean
                    .iter()
                    .map(|d| format!("nameserver {}\n", d))
                    .collect();
                let res_b64 = B64.encode(resolv_body.as_bytes());
                lines.push(format!(
                    "if [ ! -L /etc/resolv.conf ]; then\n\
  [ -f /etc/resolv.conf ] && [ ! -f /etc/resolv.conf.initbackup.orig ] && cp -a /etc/resolv.conf /etc/resolv.conf.initbackup.orig || true\n\
  printf '%s' '{rb64}' | base64 -d > /etc/resolv.conf\n\
fi",
                    rb64 = res_b64
                ));
            }
            if !chroot_offline {
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    "systemctl restart systemd-networkd",
                    "rm -f /etc/systemd/network/10-linux-init-*.network /etc/systemd/network/10-linux-init-*.netdev && cp -a /run/linux-init-net-bak/networkd/* /etc/systemd/network/ 2>/dev/null || true; [ -f /run/linux-init-net-bak/resolv.conf ] && cp -a /run/linux-init-net-bak/resolv.conf /etc/resolv.conf || true; systemctl restart systemd-networkd >/dev/null 2>&1 || true",
                    None,
                    "systemd-networkd 配置已写入，1 秒后异步重启网络服务...",
                );
            }
        }

        NetworkManagerKind::Uci => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "[ -f /etc/config/network ] && cp -a /etc/config/network /run/linux-init-net-bak/uci_network || true",
                );
            }
            lines.push(
                "[ -f /etc/config/network ] && [ ! -f /etc/config/network.initbackup.orig ] && cp -a /etc/config/network /etc/config/network.initbackup.orig || true"
                    .to_string(),
            );
            let prefix_to_netmask = |p: u8| -> String {
                let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
                std::net::Ipv4Addr::from(m).to_string()
            };
            if is_static {
                lines.push(format!(
                    "uci set network.lan.proto='static'\n\
uci set network.lan.ipaddr={ip}\n\
uci set network.lan.netmask={nm}",
                    ip = sh_quote(&ip_addr_str),
                    nm = sh_quote(&prefix_to_netmask(prefix_len))
                ));
                if let Some(gw) = &gw_opt {
                    lines.push(format!("uci set network.lan.gateway={}", sh_quote(gw)));
                }
                if !dns_clean.is_empty() {
                    lines.push(format!(
                        "uci set network.lan.dns={}",
                        sh_quote(&dns_clean.join(" "))
                    ));
                }
            } else {
                lines.push(
                    "uci set network.lan.proto='dhcp'\n\
uci delete network.lan.ipaddr 2>/dev/null || true\n\
uci delete network.lan.netmask 2>/dev/null || true\n\
uci delete network.lan.gateway 2>/dev/null || true"
                        .to_string(),
                );
                if let Some(eh) = eff_dhcp_host {
                    lines.push(format!("uci set network.lan.hostname={}", sh_quote(eh)));
                }
            }
            if let Some(vid) = vlan_id {
                lines.push(format!(
                    "uci set network.lan.device={}",
                    sh_quote(&format!("{}.{}", parent_nic, vid))
                ));
            }
            lines.push("uci commit network".to_string());
            if !chroot_offline {
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    "/etc/init.d/network reload",
                    "[ -f /run/linux-init-net-bak/uci_network ] && cp -a /run/linux-init-net-bak/uci_network /etc/config/network && /etc/init.d/network reload >/dev/null 2>&1 || true",
                    None,
                    "OpenWrt UCI 网络配置已提交，1 秒后异步重载网络...",
                );
            }
        }

        NetworkManagerKind::Wicked => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "mkdir -p /run/linux-init-net-bak/wicked\ncp -a /etc/sysconfig/network/ifcfg-* /etc/sysconfig/network/ifroute-* /etc/sysconfig/network/config /run/linux-init-net-bak/wicked/ 2>/dev/null || true",
                );
            }
            let mut ifcfg = if let Some(vid) = vlan_id {
                format!(
                    "# Generated by LinuxInitTool\nSTARTMODE='auto'\nNAME='{nic}'\nETHERDEVICE='{parent}'\nVLAN_ID='{vid}'\n",
                    nic = nic,
                    parent = parent_nic,
                    vid = vid
                )
            } else {
                format!(
                    "# Generated by LinuxInitTool\nSTARTMODE='auto'\nNAME='{nic}'\n",
                    nic = nic
                )
            };
            if is_static {
                ifcfg.push_str(&format!("BOOTPROTO='static'\nIPADDR='{}'\n", cidr_str));
            } else {
                ifcfg.push_str("BOOTPROTO='dhcp'\nDHCLIENT_SET_HOSTNAME='no'\nDHCLIENT_HOSTNAME_OPTION='AUTO'\n");
            }
            let ifcfg_b64 = B64.encode(ifcfg.as_bytes());
            let ifcfg_path = format!("/etc/sysconfig/network/ifcfg-{}", nic);
            let route_path = format!("/etc/sysconfig/network/ifroute-{}", nic);
            let route_cmd = if is_static {
                if let Some(gw) = &gw_opt {
                    let r_body = format!("default {} - {}\n", gw, nic);
                    let r_b64 = B64.encode(r_body.as_bytes());
                    format!(
                        "printf '%s' '{rb64}' | base64 -d > {rp}",
                        rb64 = r_b64,
                        rp = sh_quote(&route_path)
                    )
                } else {
                    format!("rm -f {}", sh_quote(&route_path))
                }
            } else {
                format!("rm -f {}", sh_quote(&route_path))
            };
            let dns_cmd = if is_static && !dns_clean.is_empty() {
                format!(
                    "if [ -f /etc/sysconfig/network/config ]; then\n\
  sed -i -E 's|^NETCONFIG_DNS_STATIC_SERVERS=.*|NETCONFIG_DNS_STATIC_SERVERS=\"{dns}\"|' /etc/sysconfig/network/config\n\
  netconfig update -f >/dev/null 2>&1 || true\n\
fi",
                    dns = dns_clean.join(" ")
                )
            } else {
                "true".to_string()
            };
            lines.push(format!(
                "[ -f {f} ] && [ ! -f {f}.initbackup.orig ] && cp -a {f} {f}.initbackup.orig || true\n\
printf '%s' '{b64}' | base64 -d > {f}\n\
{rcmd}\n\
{dcmd}",
                f = sh_quote(&ifcfg_path),
                b64 = ifcfg_b64,
                rcmd = route_cmd,
                dcmd = dns_cmd
            ));
            if !chroot_offline {
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    "wicked ifreload all",
                    "cp -a /run/linux-init-net-bak/wicked/* /etc/sysconfig/network/ 2>/dev/null || true; netconfig update -f >/dev/null 2>&1 || true; wicked ifreload all >/dev/null 2>&1 || true",
                    None,
                    "SUSE wicked 网络配置已写入，1 秒后异步执行 wicked ifreload...",
                );
            }
        }

        NetworkManagerKind::Netifrc => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "[ -f /etc/conf.d/net ] && cp -a /etc/conf.d/net /run/linux-init-net-bak/netifrc_net || true",
                );
            }
            let mut body = format!("# Managed by LinuxInitTool ({nic})\n", nic = nic);
            if is_static {
                body.push_str(&format!("config_{nic}=\"{cidr}\"\n", nic = nic, cidr = cidr_str));
                if let Some(gw) = &gw_opt {
                    body.push_str(&format!("routes_{nic}=\"default via {gw}\"\n", nic = nic, gw = gw));
                }
                if !dns_clean.is_empty() {
                    body.push_str(&format!("dns_servers_{nic}=\"{dns}\"\n", nic = nic, dns = dns_clean.join(" ")));
                }
            } else {
                body.push_str(&format!("config_{nic}=\"dhcp\"\n", nic = nic));
                if let Some(eh) = eff_dhcp_host {
                    body.push_str(&format!(
                        "dhcpcd_{nic}=\"-h {eh}\"\nudhcpc_opts_{nic}=\"-x hostname:{eh}\"\n",
                        nic = nic,
                        eh = eh
                    ));
                }
            }
            let b64 = B64.encode(body.as_bytes());
            lines.push(format!(
                "[ -f /etc/conf.d/net ] && [ ! -f /etc/conf.d/net.initbackup.orig ] && cp -a /etc/conf.d/net /etc/conf.d/net.initbackup.orig || true\n\
sed -i -E '/^(config|routes|dns_servers|dhcpcd|udhcpc_opts)_{nic}=/d' /etc/conf.d/net 2>/dev/null || true\n\
printf '\\n%s\\n' \"$(printf '%s' '{b64}' | base64 -d)\" >> /etc/conf.d/net\n\
ln -sf /etc/init.d/net.lo /etc/init.d/net.{nic} 2>/dev/null || true\n\
rc-update add net.{nic} default >/dev/null 2>&1 || true",
                nic = nic,
                b64 = b64
            ));
            if !chroot_offline {
                let apply = format!("rc-service net.{} restart", nic);
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    &apply,
                    &format!(
                        "[ -f /run/linux-init-net-bak/netifrc_net ] && cp -a /run/linux-init-net-bak/netifrc_net /etc/conf.d/net; {} >/dev/null 2>&1 || true",
                        apply
                    ),
                    None,
                    "Gentoo netifrc 配置已更新，1 秒后异步重启网卡服务...",
                );
            }
        }

        NetworkManagerKind::Netctl => {
            let prof_name = format!("linux-init-{}", nic);
            let prof_path = format!("/etc/netctl/{}", prof_name);
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    &format!(
                        "mkdir -p /run/linux-init-net-bak/netctl\n\
cp -a /etc/netctl/* /run/linux-init-net-bak/netctl/ 2>/dev/null || true\n\
NETCTL_PREEXIST=0\n\
[ -f {pp} ] && NETCTL_PREEXIST=1 || true\n\
NETCTL_OLD_PROFILES=$(netctl list 2>/dev/null | sed -n 's/^\\* //p' | tr '\\n' ' ' || true)",
                        pp = sh_quote(&prof_path)
                    ),
                );
            }
            let mut body = format!(
                "Description='Generated by LinuxInitTool'\nInterface={nic}\nConnection=ethernet\n",
                nic = nic
            );
            if is_static {
                body.push_str(&format!("IP=static\nAddress=('{}')\n", cidr_str));
                if let Some(gw) = &gw_opt {
                    body.push_str(&format!("Gateway='{}'\n", gw));
                }
                if !dns_clean.is_empty() {
                    let quoted_dns: Vec<String> = dns_clean.iter().map(|d| format!("'{}'", d)).collect();
                    body.push_str(&format!("DNS=({})\n", quoted_dns.join(" ")));
                }
            } else {
                body.push_str("IP=dhcp\n");
            }
            let b64 = B64.encode(body.as_bytes());
            lines.push(format!(
                "printf '%s' '{b64}' | base64 -d > {pp}\n\
chmod 600 {pp}\n\
netctl enable {pn} >/dev/null 2>&1 || netctl reenable {pn} >/dev/null 2>&1 || true",
                b64 = b64,
                pp = sh_quote(&prof_path),
                pn = sh_quote(&prof_name)
            ));
            if !chroot_offline {
                let apply = format!("netctl restart {}", sh_quote(&prof_name));
                let env_write = "{\n  _linit_env_kv NETCTL_PREEXIST \"$NETCTL_PREEXIST\"\n  _linit_env_kv NETCTL_OLD_PROFILES \"$NETCTL_OLD_PROFILES\"\n} > /run/linux-init-net-bak/runtime.env";
                // [Run-P1-4] 回滚时删除新创建的故障 profile 并恢复启动原有旧 profile
                let restore_netctl = format!(
                    "netctl stop {pn} >/dev/null 2>&1 || true\n\
if [ \"$NETCTL_PREEXIST\" = \"0\" ]; then\n\
  netctl disable {pn} >/dev/null 2>&1 || true\n\
  rm -f {pp}\n\
fi\n\
cp -a /run/linux-init-net-bak/netctl/* /etc/netctl/ 2>/dev/null || true\n\
if [ -n \"$NETCTL_OLD_PROFILES\" ]; then\n\
  for _op in $NETCTL_OLD_PROFILES; do\n\
    netctl start \"$_op\" >/dev/null 2>&1 || netctl restart \"$_op\" >/dev/null 2>&1 || true\n\
  done\n\
elif [ \"$NETCTL_PREEXIST\" = \"1\" ]; then\n\
  netctl restart {pn} >/dev/null 2>&1 || true\n\
fi",
                    pn = sh_quote(&prof_name),
                    pp = sh_quote(&prof_path)
                );
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    &apply,
                    &restore_netctl,
                    Some(env_write),
                    "Arch netctl 配置已更新，1 秒后异步重启...",
                );
            }
        }

        NetworkManagerKind::RcInet1 => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "[ -f /etc/rc.d/rc.inet1.conf ] && cp -a /etc/rc.d/rc.inet1.conf /run/linux-init-net-bak/rc.inet1.conf || true",
                );
            }
            let prefix_to_netmask = |p: u8| -> String {
                let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
                std::net::Ipv4Addr::from(m).to_string()
            };
            let snippet = if is_static {
                format!(
                    "# >>> LinuxInitTool >>>\nIFNAME[0]=\"{nic}\"\nIPADDR[0]=\"{ip}\"\nNETMASK[0]=\"{nm}\"\nUSE_DHCP[0]=\"\"\nGATEWAY=\"{gw}\"\n# <<< LinuxInitTool <<<\n",
                    nic = nic,
                    ip = ip_addr_str,
                    nm = prefix_to_netmask(prefix_len),
                    gw = gw_opt.as_deref().unwrap_or("")
                )
            } else {
                let hn_line = eff_dhcp_host
                    .map(|eh| format!("DHCP_HOSTNAME[0]=\"{}\"\n", eh))
                    .unwrap_or_default();
                format!(
                    "# >>> LinuxInitTool >>>\nIFNAME[0]=\"{nic}\"\nIPADDR[0]=\"\"\nNETMASK[0]=\"\"\nUSE_DHCP[0]=\"yes\"\n{hn}GATEWAY=\"\"\n# <<< LinuxInitTool <<<\n",
                    nic = nic,
                    hn = hn_line
                )
            };
            let b64 = B64.encode(snippet.as_bytes());
            lines.push(format!(
                "[ -f /etc/rc.d/rc.inet1.conf ] && [ ! -f /etc/rc.d/rc.inet1.conf.initbackup.orig ] && cp -a /etc/rc.d/rc.inet1.conf /etc/rc.d/rc.inet1.conf.initbackup.orig || true\n\
sed -i '/# >>> LinuxInitTool >>>/,/# <<< LinuxInitTool <<</d' /etc/rc.d/rc.inet1.conf\n\
printf '\\n%s\\n' \"$(printf '%s' '{b64}' | base64 -d)\" >> /etc/rc.d/rc.inet1.conf",
                b64 = b64
            ));
            if !chroot_offline {
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    "/etc/rc.d/rc.inet1 restart",
                    "[ -f /run/linux-init-net-bak/rc.inet1.conf ] && cp -a /run/linux-init-net-bak/rc.inet1.conf /etc/rc.d/rc.inet1.conf && /etc/rc.d/rc.inet1 restart >/dev/null 2>&1 || true",
                    None,
                    "Slackware rc.inet1.conf 已更新，1 秒后异步重启网络...",
                );
            }
        }

        NetworkManagerKind::Connman => {
            let nic_q = sh_quote(nic);
            let _ = nic_q;
            if rb_secs > 0 {
                emit_net_rollback_pre_init(&mut lines, "true");
            }
            lines.push(
                "SVC_ID=$(connmanctl services | awk '/ethernet_/ {print $NF; exit}')\n\
[ -n \"$SVC_ID\" ] || (echo 'ERROR: 未找到 ConnMan 以太网服务' >&2 && exit 1)"
                    .to_string(),
            );
            let apply_cm = if is_static {
                let prefix_to_netmask = |p: u8| -> String {
                    let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
                    std::net::Ipv4Addr::from(m).to_string()
                };
                let nm = prefix_to_netmask(prefix_len);
                let gw = gw_opt.as_deref().unwrap_or("");
                let dns_args = dns_clean.join(" ");
                format!(
                    "connmanctl config \"$SVC_ID\" --ipv4 manual {ip} {nm} {gw} {dns_cmd}",
                    ip = ip_addr_str,
                    nm = nm,
                    gw = gw,
                    dns_cmd = if dns_args.is_empty() {
                        String::new()
                    } else {
                        format!("--nameservers {}", dns_args)
                    }
                )
            } else {
                "connmanctl config \"$SVC_ID\" --ipv4 dhcp".to_string()
            };
            if rb_secs > 0 {
                let env_write = "CM_OLD_INFO=$(connmanctl services \"$SVC_ID\" 2>/dev/null | grep -E 'IPv4\\.Configuration' | head -n1 || true)\n\
CM_OLD_METHOD=$(printf '%s' \"$CM_OLD_INFO\" | sed -n 's/.*Method=\\([^,}]*\\).*/\\1/p')\n\
CM_OLD_ADDR=$(printf '%s' \"$CM_OLD_INFO\" | sed -n 's/.*Address=\\([^,}]*\\).*/\\1/p')\n\
CM_OLD_MASK=$(printf '%s' \"$CM_OLD_INFO\" | sed -n 's/.*Netmask=\\([^,}]*\\).*/\\1/p')\n\
CM_OLD_GW=$(printf '%s' \"$CM_OLD_INFO\" | sed -n 's/.*Gateway=\\([^,}]*\\).*/\\1/p')\n\
{\n\
  _linit_env_kv SVC_ID \"$SVC_ID\"\n\
  _linit_env_kv CM_OLD_METHOD \"${CM_OLD_METHOD:-dhcp}\"\n\
  _linit_env_kv CM_OLD_ADDR \"$CM_OLD_ADDR\"\n\
  _linit_env_kv CM_OLD_MASK \"$CM_OLD_MASK\"\n\
  _linit_env_kv CM_OLD_GW \"$CM_OLD_GW\"\n\
} > /run/linux-init-net-bak/runtime.env";
                let restore_cm = "if [ \"$CM_OLD_METHOD\" = \"manual\" ] && [ -n \"$CM_OLD_ADDR\" ] && [ -n \"$CM_OLD_MASK\" ]; then connmanctl config \"$SVC_ID\" --ipv4 manual \"$CM_OLD_ADDR\" \"$CM_OLD_MASK\" \"$CM_OLD_GW\" >/dev/null 2>&1 || true; else connmanctl config \"$SVC_ID\" --ipv4 dhcp >/dev/null 2>&1 || true; fi";
                emit_net_apply_or_watchdog(
                    &mut lines,
                    rb_secs,
                    &apply_cm,
                    restore_cm,
                    Some(env_write),
                    "ConnMan 网络配置准备完成，1 秒后异步切换...",
                );
            } else {
                let cm_pos_cmd = apply_cm.replace("\"$SVC_ID\"", "\"$1\"");
                let bg_cm = emit_detached_bg_cmd(
                    &format!("sh -c {} _ \"$SVC_ID\"", sh_quote(&format!("sleep 1 && {}", cm_pos_cmd))),
                    None,
                );
                lines.push(bg_cm);
            }
        }

        NetworkManagerKind::Interfaces | NetworkManagerKind::Unknown => {
            if rb_secs > 0 {
                emit_net_rollback_pre_init(
                    &mut lines,
                    "mkdir -p /run/linux-init-net-bak/interfaces.d\n[ -f /etc/network/interfaces ] && cp -a /etc/network/interfaces /run/linux-init-net-bak/interfaces || true\ncp -a /etc/network/interfaces.d/* /run/linux-init-net-bak/interfaces.d/ 2>/dev/null || true",
                );
            }
            let prefix_to_netmask = |p: u8| -> String {
                let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
                std::net::Ipv4Addr::from(m).to_string()
            };
            let mut snippet = if vlan_id.is_some() {
                format!(
                    "# Managed by LinuxInitTool\nauto {parent}\niface {parent} inet manual\n\nauto {nic}\n",
                    parent = parent_nic,
                    nic = nic
                )
            } else {
                format!("# Managed by LinuxInitTool\nauto {nic}\n", nic = nic)
            };
            if is_static {
                snippet.push_str(&format!(
                    "iface {nic} inet static\n    address {ip}\n    netmask {nm}\n",
                    nic = nic,
                    ip = ip_addr_str,
                    nm = prefix_to_netmask(prefix_len)
                ));
                if let Some(gw) = &gw_opt {
                    snippet.push_str(&format!("    gateway {}\n", gw));
                }
                if !dns_clean.is_empty() {
                    snippet.push_str(&format!("    dns-nameservers {}\n", dns_clean.join(" ")));
                }
            } else {
                snippet.push_str(&format!("iface {nic} inet dhcp\n", nic = nic));
                if let Some(eh) = eff_dhcp_host {
                    snippet.push_str(&format!("    hostname {}\n", eh));
                }
            }
            if let Some(vid) = vlan_id {
                snippet.push_str(&format!(
                    "    vlan-raw-device {parent}\n    pre-up ip link add link {parent} name {nic} type vlan id {vid} 2>/dev/null || true\n",
                    parent = parent_nic,
                    nic = nic,
                    vid = vid
                ));
            }
            let snippet_marked = format!(
                "# >>> LinuxInitTool {nic} >>>\n{snip}# <<< LinuxInitTool {nic} <<<\n",
                nic = nic,
                snip = snippet
            );
            let b64 = B64.encode(snippet.as_bytes());
            let b64_marked = B64.encode(snippet_marked.as_bytes());
            if probe.is_busybox || probe.distro_family == DistroFamily::Alpine {
                // Alpine / BusyBox ifupdown 不支持 source /etc/network/interfaces.d/*，直接内联写入 /etc/network/interfaces
                lines.push(format!(
                    "[ -f /etc/network/interfaces ] && [ ! -f /etc/network/interfaces.initbackup.orig ] && cp -a /etc/network/interfaces /etc/network/interfaces.initbackup.orig || true\n\
mkdir -p /etc/network\n\
touch /etc/network/interfaces\n\
sed -i '/# >>> LinuxInitTool {nic} >>>/,/# <<< LinuxInitTool {nic} <<</d' /etc/network/interfaces\n\
sed -i -E 's/^(\\s*(auto|allow-hotplug|iface)\\s+{nic}\\b)/# [replaced-by-init-tool] \\1/' /etc/network/interfaces\n\
printf '\\n%s\\n' \"$(printf '%s' '{b64m}' | base64 -d)\" >> /etc/network/interfaces",
                    nic = nic,
                    b64m = b64_marked
                ));
                if !chroot_offline {
                    let apply = format!(
                        "rc-service networking restart || /etc/init.d/networking restart || (ifdown {nic} && ifup {nic})",
                        nic = nic
                    );
                    emit_net_apply_or_watchdog(
                        &mut lines,
                        rb_secs,
                        &apply,
                        &format!(
                            "[ -f /run/linux-init-net-bak/interfaces ] && cp -a /run/linux-init-net-bak/interfaces /etc/network/interfaces; ({}) >/dev/null 2>&1 || true",
                            apply
                        ),
                        None,
                        "Alpine/BusyBox interfaces 配置已直接写入 /etc/network/interfaces，1 秒后异步重启 networking...",
                    );
                }
            } else {
                lines.push(format!(
                    "[ -f /etc/network/interfaces ] && [ ! -f /etc/network/interfaces.initbackup.orig ] && cp -a /etc/network/interfaces /etc/network/interfaces.initbackup.orig || true\n\
mkdir -p /etc/network/interfaces.d\n\
if [ -f /etc/network/interfaces ]; then\n\
  sed -i -E 's/^(\\s*(auto|allow-hotplug|iface)\\s+{nic}\\b)/# [moved-to-interfaces.d] \\1/' /etc/network/interfaces\n\
  grep -Eq '^\\s*source(-directory)?\\s+/etc/network/interfaces\\.d' /etc/network/interfaces || echo 'source /etc/network/interfaces.d/*' >> /etc/network/interfaces\n\
fi\n\
printf '%s' '{b64}' | base64 -d > /etc/network/interfaces.d/99-init-{nic}",
                    nic = nic,
                    b64 = b64
                ));
                if !chroot_offline {
                    let apply = format!(
                        "systemctl restart networking || rc-service networking restart || /etc/init.d/networking restart || (ifdown {nic} && ifup {nic})",
                        nic = nic
                    );
                    emit_net_apply_or_watchdog(
                        &mut lines,
                        rb_secs,
                        &apply,
                        &format!(
                            "[ -f /run/linux-init-net-bak/interfaces ] && cp -a /run/linux-init-net-bak/interfaces /etc/network/interfaces; rm -rf /etc/network/interfaces.d/* && cp -a /run/linux-init-net-bak/interfaces.d/* /etc/network/interfaces.d/ 2>/dev/null || true; ({}) >/dev/null 2>&1 || true",
                            apply
                        ),
                        None,
                        "interfaces 网络配置已更新，1 秒后异步重启 networking...",
                    );
                }
            }
        }
    }

    Ok(lines.join("\n"))
}

/// 生成修改主机名、同步更新 `/etc/hosts`、更新 DHCP Option 12 并平滑续租以刷新路由器列表的脚本
pub fn build_hostname_script(
    probe: &HostProbeInfo,
    req: &HostnameConfigReq,
    upcoming_ip_mode: Option<&str>,
) -> Result<String, String> {
    validate_hostname(&req.new_hostname)?;
    let new_h = req.new_hostname.trim();
    let new_q = sh_quote(new_h);
    let old_h = probe.hostname.trim();
    let hint_nic = probe
        .nics
        .iter()
        .find(|n| n.is_primary)
        .or_else(|| probe.nics.first())
        .map(|n| n.name.as_str())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .unwrap_or("");

    let mut lines = vec![
        "set -e".to_string(),
        format!(
            "if command -v hostnamectl >/dev/null 2>&1; then\n  hostnamectl set-hostname {nh}\nelif command -v uci >/dev/null 2>&1 && [ -f /etc/config/system ]; then\n  uci set system.@system[0].hostname={nh}\n  uci commit system\n  echo {nh} > /proc/sys/kernel/hostname\n  /etc/init.d/system reload 2>/dev/null || true\nelif command -v rc-service >/dev/null 2>&1; then\n  echo {nh} > /etc/hostname\n  hostname -F /etc/hostname 2>/dev/null || hostname {nh}\n  rc-service hostname restart 2>/dev/null || true\nelse\n  echo {nh} > /etc/hostname\n  [ -f /etc/HOSTNAME ] && echo {nh} > /etc/HOSTNAME || true\n  if [ -f /etc/sysconfig/network ]; then\n    if grep -q '^HOSTNAME=' /etc/sysconfig/network; then sed -i -E 's|^HOSTNAME=.*|HOSTNAME={nh_raw}|' /etc/sysconfig/network; else echo 'HOSTNAME={nh_raw}' >> /etc/sysconfig/network; fi\n  fi\n  hostname {nh} 2>/dev/null || echo {nh} > /proc/sys/kernel/hostname\nfi",
            nh = new_q,
            nh_raw = new_h
        ),
    ];

    if req.update_hosts_file {
        lines.push(
            "[ ! -f /etc/hosts.initbackup.orig ] && cp -a /etc/hosts /etc/hosts.initbackup.orig || true"
                .to_string(),
        );
        lines.push(format!(
            "if grep -Eq '^127\\.0\\.1\\.1\\s+' /etc/hosts; then\n\
  sed -i -E 's|^127\\.0\\.1\\.1\\s+.*|127.0.1.1\\t{nh_raw}|' /etc/hosts\n\
else\n\
  printf '127.0.1.1\\t%s\\n' {nh} >> /etc/hosts\n\
fi",
            nh_raw = new_h,
            nh = new_q
        ));
        if !old_h.is_empty() && old_h != "localhost" && old_h != new_h {
            lines.push(format!(
                "sed -i -E 's/\\b{old}\\b/{new}/g' /etc/hosts 2>/dev/null || true",
                old = old_h,
                new = new_h
            ));
        }
    }

    lines.push(
        "if systemctl is-active avahi-daemon >/dev/null 2>&1; then systemctl restart avahi-daemon || true\nelif command -v rc-service >/dev/null 2>&1 && rc-service avahi-daemon status >/dev/null 2>&1; then rc-service avahi-daemon restart || true\nelif [ -x /etc/init.d/umdns ]; then /etc/init.d/umdns restart || true; fi"
            .to_string(),
    );

    if req.sync_dhcp_hostname {
        lines.push(format!(
            "PRIM_NIC={hint}\n\
if [ -z \"$PRIM_NIC\" ]; then\n\
  PRIM_NIC=$(ip -4 route show default 2>/dev/null | awk '{{for(i=1;i<=NF;i++) if($i==\"dev\") {{print $(i+1); exit}}}}' || true)\n\
fi\n\
TRUE_BIN=$(command -v true 2>/dev/null || echo /bin/true)\n\
[ -x \"$TRUE_BIN\" ] || TRUE_BIN=true\n\
# 1. 更新常见 DHCP 客户端配置中的 Option 12 (Host Name) 上报设置\n\
for DHC in /etc/dhcp/dhclient.conf /etc/dhcp3/dhclient.conf; do\n\
  if [ -f \"$DHC\" ] && ! grep -Eq '^[[:space:]]*send[[:space:]]+host-name[[:space:]]*=[[:space:]]*gethostname\\(\\)' \"$DHC\"; then\n\
    if grep -Eq '^[[:space:]]*send[[:space:]]+host-name\\b' \"$DHC\"; then\n\
      sed -i -E 's|^[[:space:]]*send[[:space:]]+host-name.*|send host-name \"{nh_raw}\";|' \"$DHC\" 2>/dev/null || true\n\
    else\n\
      printf '\\nsend host-name \"{nh_raw}\";\\n' >> \"$DHC\" 2>/dev/null || true\n\
    fi\n\
  fi\n\
done\n\
if [ -f /etc/dhcpcd.conf ]; then\n\
  sed -i -E 's|^[[:space:]]*nohostname\\b|# nohostname|' /etc/dhcpcd.conf 2>/dev/null || true\n\
  grep -Eq '^[[:space:]]*hostname\\b' /etc/dhcpcd.conf 2>/dev/null || printf '\\nhostname\\n' >> /etc/dhcpcd.conf 2>/dev/null || true\n\
fi\n\
if [ -n \"$PRIM_NIC\" ] && [ -f \"/etc/sysconfig/network-scripts/ifcfg-$PRIM_NIC\" ] && grep -Eqi '^BOOTPROTO=.*dhcp' \"/etc/sysconfig/network-scripts/ifcfg-$PRIM_NIC\" 2>/dev/null; then\n\
  IFCFG_F=\"/etc/sysconfig/network-scripts/ifcfg-$PRIM_NIC\"\n\
  if grep -Eq '^[[:space:]]*DHCP_HOSTNAME=' \"$IFCFG_F\"; then\n\
    sed -i -E 's|^[[:space:]]*DHCP_HOSTNAME=.*|DHCP_HOSTNAME=\"{nh_raw}\"|' \"$IFCFG_F\" 2>/dev/null || true\n\
  else\n\
    printf 'DHCP_HOSTNAME=\"{nh_raw}\"\\n' >> \"$IFCFG_F\" 2>/dev/null || true\n\
  fi\n\
fi\n\
if [ -f /etc/sysconfig/network/dhcp ]; then\n\
  if grep -Eq '^[[:space:]]*DHCLIENT_HOSTNAME_OPTION=' /etc/sysconfig/network/dhcp; then\n\
    sed -i -E 's|^[[:space:]]*DHCLIENT_HOSTNAME_OPTION=.*|DHCLIENT_HOSTNAME_OPTION=\"AUTO\"|' /etc/sysconfig/network/dhcp 2>/dev/null || true\n\
  else\n\
    printf 'DHCLIENT_HOSTNAME_OPTION=\"AUTO\"\\n' >> /etc/sysconfig/network/dhcp 2>/dev/null || true\n\
  fi\n\
  if grep -Eq '^[[:space:]]*DHCLIENT_SET_HOSTNAME=' /etc/sysconfig/network/dhcp; then\n\
    sed -i -E 's|^[[:space:]]*DHCLIENT_SET_HOSTNAME=.*|DHCLIENT_SET_HOSTNAME=\"no\"|' /etc/sysconfig/network/dhcp 2>/dev/null || true\n\
  fi\n\
fi\n\
if [ -n \"$PRIM_NIC\" ]; then\n\
  for IFACE_F in /etc/network/interfaces /etc/network/interfaces.d/*; do\n\
    [ -f \"$IFACE_F\" ] || continue\n\
    if grep -Eq \"^[[:space:]]*iface[[:space:]]+$PRIM_NIC[[:space:]]+inet[[:space:]]+dhcp\" \"$IFACE_F\" 2>/dev/null; then\n\
      TMP_IFACE=\"${{IFACE_F}}.inittmp.$$\"\n\
      if awk -v nic=\"$PRIM_NIC\" -v hn=\"{nh_raw}\" '\n\
        BEGIN {{ in_stanza=0; has_hn=0 }}\n\
        /^[[:space:]]*(iface|auto|allow-|mapping|source)/ {{\n\
          if (in_stanza && !has_hn) {{ print \"    hostname \" hn }}\n\
          in_stanza=0; has_hn=0\n\
        }}\n\
        $1 == \"iface\" && $2 == nic && $3 == \"inet\" && $4 == \"dhcp\" {{ in_stanza=1 }}\n\
        in_stanza && /^[[:space:]]*hostname[[:space:]]+/ {{\n\
          sub(/hostname[[:space:]]+.*/, \"hostname \" hn); has_hn=1\n\
        }}\n\
        {{ print }}\n\
        END {{ if (in_stanza && !has_hn) {{ print \"    hostname \" hn }} }}\n\
      ' \"$IFACE_F\" > \"$TMP_IFACE\" 2>/dev/null; then\n\
        cat \"$TMP_IFACE\" > \"$IFACE_F\" 2>/dev/null || true\n\
      fi\n\
      rm -f \"$TMP_IFACE\" 2>/dev/null || true\n\
    fi\n\
  done\n\
fi\n\
if [ -f /etc/rc.d/rc.inet1.conf ]; then\n\
  if grep -Eq '^[[:space:]]*DHCP_HOSTNAME\\[0\\]=' /etc/rc.d/rc.inet1.conf; then\n\
    sed -i -E 's|^[[:space:]]*DHCP_HOSTNAME\\[0\\]=.*|DHCP_HOSTNAME[0]=\"{nh_raw}\"|' /etc/rc.d/rc.inet1.conf 2>/dev/null || true\n\
  else\n\
    printf '\\nDHCP_HOSTNAME[0]=\"{nh_raw}\"\\n' >> /etc/rc.d/rc.inet1.conf 2>/dev/null || true\n\
  fi\n\
fi\n\
if [ -n \"$PRIM_NIC\" ] && [ -f /etc/conf.d/net ] && grep -Eq \"^[[:space:]]*config_$PRIM_NIC=\\\"dhcp\\\"\" /etc/conf.d/net 2>/dev/null; then\n\
  sed -i -E \"/^(dhcpcd|udhcpc_opts)_$PRIM_NIC=/d\" /etc/conf.d/net 2>/dev/null || true\n\
  printf 'dhcpcd_%s=\"-h {nh_raw}\"\\nudhcpc_opts_%s=\"-x hostname:{nh_raw}\"\\n' \"$PRIM_NIC\" \"$PRIM_NIC\" >> /etc/conf.d/net 2>/dev/null || true\n\
fi\n\
if command -v uci >/dev/null 2>&1 && [ -f /etc/config/network ]; then\n\
  UCI_CHANGED=0\n\
  for UIF in lan wan wan6; do\n\
    if [ \"$(uci -q get network.$UIF.proto 2>/dev/null || true)\" = \"dhcp\" ]; then\n\
      uci set \"network.$UIF.hostname\"={nh} 2>/dev/null && UCI_CHANGED=1 || true\n\
    fi\n\
  done\n\
  [ \"$UCI_CHANGED\" = \"1\" ] && uci commit network 2>/dev/null || true\n\
fi\n\
NM_DHCP_CONN=\"\"\n\
if [ -n \"$PRIM_NIC\" ] && command -v nmcli >/dev/null 2>&1 && ( (command -v systemctl >/dev/null 2>&1 && systemctl is-active NetworkManager >/dev/null 2>&1) || pgrep -x NetworkManager >/dev/null 2>&1 ); then\n\
  NM_CAND=$(nmcli -g GENERAL.CONNECTION device show \"$PRIM_NIC\" 2>/dev/null | head -n1 || true)\n\
  if [ -n \"$NM_CAND\" ] && [ \"$(nmcli -g ipv4.method connection show id \"$NM_CAND\" 2>/dev/null | head -n1 || true)\" = \"auto\" ]; then\n\
    NM_DHCP_CONN=\"$NM_CAND\"\n\
    nmcli connection modify id \"$NM_DHCP_CONN\" ipv4.dhcp-send-hostname yes ipv4.dhcp-hostname {nh} >/dev/null 2>&1 || true\n\
  fi\n\
fi",
            hint = sh_quote(hint_nic),
            nh_raw = new_h,
            nh = new_q,
        ));

        match upcoming_ip_mode {
            Some("static") => {
                lines.push("echo '提示: 收尾阶段即将切换为静态 IP，跳过 DHCP 主机名续租（路由器 DHCP 租约表仅展示动态分配主机）'".to_string());
            }
            Some("dhcp") => {
                lines.push("echo '已写入 DHCP Option 12 主机名配置，将在收尾阶段切换 DHCP 时向路由器上报新主机名'".to_string());
            }
            _ => {
                lines.push(format!(
                    "# 2. 无中断触发主网卡 DHCP 平滑续租（绝不释放/清空当前 IP，保证 SSH 不断连）\n\
DHCP_RENEWED=\"\"\n\
sleep 0.3 2>/dev/null || sleep 1\n\
if [ -n \"$PRIM_NIC\" ]; then\n\
  if [ -n \"$NM_DHCP_CONN\" ]; then\n\
    if nmcli device reapply \"$PRIM_NIC\" >/dev/null 2>&1; then\n\
      DHCP_RENEWED=\"NetworkManager (nmcli device reapply $PRIM_NIC)\"\n\
    fi\n\
  fi\n\
  if [ -z \"$DHCP_RENEWED\" ] && command -v networkctl >/dev/null 2>&1 && ( (command -v systemctl >/dev/null 2>&1 && systemctl is-active systemd-networkd >/dev/null 2>&1) || pgrep -x systemd-networkd >/dev/null 2>&1 ); then\n\
    if ip -4 -o addr show dev \"$PRIM_NIC\" 2>/dev/null | grep -q \"dynamic\" || networkctl status \"$PRIM_NIC\" 2>/dev/null | grep -Eqi \"DHCP4|DHCPv4\"; then\n\
      if networkctl renew \"$PRIM_NIC\" >/dev/null 2>&1 || networkctl reconfigure \"$PRIM_NIC\" >/dev/null 2>&1; then\n\
        DHCP_RENEWED=\"systemd-networkd (networkctl renew $PRIM_NIC)\"\n\
      fi\n\
    fi\n\
  fi\n\
  if [ -z \"$DHCP_RENEWED\" ] && command -v uci >/dev/null 2>&1 && [ -f /etc/config/network ]; then\n\
    for UIF in lan wan; do\n\
      if [ \"$(uci -q get network.$UIF.proto 2>/dev/null || true)\" = \"dhcp\" ]; then\n\
        if command -v ubus >/dev/null 2>&1 && ubus call \"network.interface.$UIF\" renew >/dev/null 2>&1; then\n\
          DHCP_RENEWED=\"OpenWrt netifd (ubus renew $UIF)\"\n\
        elif [ -x /etc/init.d/network ] && /etc/init.d/network reload >/dev/null 2>&1; then\n\
          DHCP_RENEWED=\"OpenWrt network reload\"\n\
        fi\n\
      fi\n\
    done\n\
  fi\n\
  if [ -z \"$DHCP_RENEWED\" ] && command -v wicked >/dev/null 2>&1 && [ -f \"/etc/sysconfig/network/ifcfg-$PRIM_NIC\" ] && grep -Eqi '^BOOTPROTO=.*dhcp' \"/etc/sysconfig/network/ifcfg-$PRIM_NIC\" 2>/dev/null; then\n\
    if wicked ifreload \"$PRIM_NIC\" >/dev/null 2>&1; then\n\
      DHCP_RENEWED=\"wicked (ifreload $PRIM_NIC)\"\n\
    fi\n\
  fi\n\
  if [ -z \"$DHCP_RENEWED\" ] && command -v dhcpcd >/dev/null 2>&1 && pgrep -x dhcpcd >/dev/null 2>&1; then\n\
    if dhcpcd -n \"$PRIM_NIC\" >/dev/null 2>&1; then\n\
      DHCP_RENEWED=\"dhcpcd (dhcpcd -n $PRIM_NIC)\"\n\
    fi\n\
  fi\n\
  if [ -z \"$DHCP_RENEWED\" ] && command -v udhcpc >/dev/null 2>&1 && (ps w 2>/dev/null | grep -q \"[u]dhcpc\" || pgrep -x udhcpc >/dev/null 2>&1 || grep -Eq \"^[[:space:]]*iface[[:space:]]+$PRIM_NIC[[:space:]]+inet[[:space:]]+dhcp\" /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null); then\n\
    CURR_IP=$(ip -4 -o addr show dev \"$PRIM_NIC\" 2>/dev/null | awk '{{split($4,a,\"/\"); print a[1]; exit}}' || true)\n\
    if udhcpc -i \"$PRIM_NIC\" ${{CURR_IP:+-r \"$CURR_IP\"}} -x \"hostname:{nh_raw}\" -n -q -t 2 -T 2 -s \"$TRUE_BIN\" >/dev/null 2>&1 || udhcpc -i \"$PRIM_NIC\" ${{CURR_IP:+-r \"$CURR_IP\"}} -H {nh} -n -q -t 2 -T 2 -s \"$TRUE_BIN\" >/dev/null 2>&1; then\n\
      DHCP_RENEWED=\"BusyBox udhcpc ($PRIM_NIC)\"\n\
    fi\n\
  fi\n\
  if [ -z \"$DHCP_RENEWED\" ] && command -v dhclient >/dev/null 2>&1 && (ps w 2>/dev/null | grep -q \"[d]hclient\" || pgrep -x dhclient >/dev/null 2>&1); then\n\
    (timeout 4 dhclient -4 -d -1 -sf \"$TRUE_BIN\" -lf /tmp/dhclient_init_hn.leases -pf /tmp/dhclient_init_hn.pid \"$PRIM_NIC\" </dev/null >/dev/null 2>&1 || dhclient -4 -1 -sf \"$TRUE_BIN\" -lf /tmp/dhclient_init_hn.leases -pf /tmp/dhclient_init_hn.pid \"$PRIM_NIC\" </dev/null >/dev/null 2>&1) && DHCP_RENEWED=\"ISC dhclient ($PRIM_NIC)\" || true\n\
    rm -f /tmp/dhclient_init_hn.leases /tmp/dhclient_init_hn.pid 2>/dev/null || true\n\
  fi\n\
fi\n\
if [ -n \"$DHCP_RENEWED\" ]; then\n\
  echo \"已通过 $DHCP_RENEWED 向路由器平滑续租并上报 DHCP 主机名 (Option 12): {nh_raw}\"\n\
else\n\
  echo \"提示: 主网卡 ${{PRIM_NIC:-unknown}} 当前未运行活跃的 DHCP 客户端（可能为静态 IP 模式），路由器仅对 DHCP 租约展示主机名，请改用 mDNS (.local) 或路由器静态名称识别\"\n\
fi",
                    nh_raw = new_h,
                    nh = new_q,
                ));
            }
        }
    }

    lines.push("echo '主机名已更新为:' $(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)".to_string());
    Ok(lines.join("\n"))
}

/// 生成安装并配置 mDNS (`avahi-daemon` / `umdns` + `nss-mdns` + 防火墙 UDP 5353 放行) 的脚本
pub fn build_mdns_script(probe: &HostProbeInfo, req: &MdnsConfigReq) -> Result<String, String> {
    let mut lines = vec![
        "set -e".to_string(),
        "export DEBIAN_FRONTEND=noninteractive".to_string(),
    ];

    if !req.enable {
        lines.push(
            "systemctl disable --now avahi-daemon >/dev/null 2>&1 || (command -v rc-service >/dev/null 2>&1 && rc-service avahi-daemon stop && rc-update del avahi-daemon default) >/dev/null 2>&1 || /etc/init.d/umdns disable >/dev/null 2>&1 || true\necho 'mDNS 服务已停用'"
                .to_string(),
        );
        return Ok(lines.join("\n"));
    }

    // 1. 安装 avahi-daemon (或 OpenWrt umdns)
    match probe.distro_family {
        DistroFamily::Debian => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  apt-get update && apt-get install -y avahi-daemon avahi-utils libnss-mdns\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Rhel => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  if command -v dnf >/dev/null 2>&1; then\n\
    dnf install -y epel-release >/dev/null 2>&1 || true\n\
    dnf install -y avahi avahi-tools nss-mdns || dnf install -y avahi\n\
  else\n\
    yum install -y epel-release >/dev/null 2>&1 || true\n\
    yum install -y avahi avahi-tools nss-mdns || yum install -y avahi\n\
  fi\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Alpine => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  apk add --no-cache avahi dbus avahi-tools || apk add --no-cache avahi dbus\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::OpenWrt => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1 && ! command -v umdns >/dev/null 2>&1; then\n\
  opkg update >/dev/null 2>&1 || true\n\
  opkg install avahi-dbus-daemon || opkg install umdns || true\n\
fi\n\
if command -v umdns >/dev/null 2>&1 && ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  /etc/init.d/umdns enable && /etc/init.d/umdns restart\n\
  echo \"OpenWrt umdns 服务已启用，局域网可通过 $(cat /proc/sys/kernel/hostname).local 访问本机\"\n\
  exit 0\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Suse => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  zypper --non-interactive install -y avahi nss-mdns || zypper --non-interactive install -y avahi\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Arch => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  pacman -Sy --noconfirm --needed avahi nss-mdns\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Gentoo => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  emerge --ask=n net-dns/avahi || true\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Void => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  xbps-install -Sy avahi nss-mdns dbus || xbps-install -Sy avahi dbus\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Solus => {
            lines.push(
                "if ! command -v avahi-daemon >/dev/null 2>&1; then\n\
  eopkg install -y avahi nss-mdns || eopkg install -y avahi\n\
fi"
                .to_string(),
            );
        }
        DistroFamily::Slackware | DistroFamily::ClearLinux | DistroFamily::NixOs | DistroFamily::Embedded | DistroFamily::Other => {
            lines.push(
                "command -v avahi-daemon >/dev/null 2>&1 || (echo 'ERROR: 当前固件未预装 avahi-daemon，跳过 mDNS 配置' >&2 && exit 1)"
                    .to_string(),
            );
        }
    }

    // 2. 配置 /etc/avahi/avahi-daemon.conf
    let ipv6_val = if req.enable_ipv6 { "yes" } else { "no" };
    let avahi_conf = format!(
        "[server]\nuse-ipv4=yes\nuse-ipv6={v6}\nratelimit-interval-usec=1000000\nratelimit-burst=1000\n\n[wide-area]\nenable-wide-area=yes\n\n[publish]\npublish-addresses=yes\npublish-hinfo=yes\npublish-workstation=yes\npublish-domain=yes\n",
        v6 = ipv6_val
    );
    let conf_b64 = B64.encode(avahi_conf.as_bytes());
    lines.push(format!(
        "mkdir -p /etc/avahi/services\n\
[ -f /etc/avahi/avahi-daemon.conf ] && [ ! -f /etc/avahi/avahi-daemon.conf.initbackup.orig ] && cp -a /etc/avahi/avahi-daemon.conf /etc/avahi/avahi-daemon.conf.initbackup.orig || true\n\
printf '%s' '{b64}' | base64 -d > /etc/avahi/avahi-daemon.conf",
        b64 = conf_b64
    ));

    // 3. 可选宣告 _ssh._tcp 服务
    if req.publish_ssh_service {
        let ssh_svc = format!(
            "<?xml version=\"1.0\" standalone='no'?>\n<!DOCTYPE service-group SYSTEM \"avahi-service.dtd\">\n<service-group>\n  <name replace-wildcards=\"yes\">%h SSH</name>\n  <service>\n    <type>_ssh._tcp</type>\n    <port>{}</port>\n  </service>\n</service-group>\n",
            probe.ssh_port
        );
        let svc_b64 = B64.encode(ssh_svc.as_bytes());
        lines.push(format!(
            "printf '%s' '{}' | base64 -d > /etc/avahi/services/ssh.service",
            svc_b64
        ));
    } else {
        lines.push("rm -f /etc/avahi/services/ssh.service".to_string());
    }

    // 4. 配置 /etc/nsswitch.conf 确保本机也能解析局域网 .local 域名
    lines.push(
        "if [ -f /etc/nsswitch.conf ] && ! grep -Eq 'mdns4_minimal' /etc/nsswitch.conf; then\n\
  [ ! -f /etc/nsswitch.conf.initbackup.orig ] && cp -a /etc/nsswitch.conf /etc/nsswitch.conf.initbackup.orig || true\n\
  sed -i -E 's/^(hosts:\\s+files)(\\s+.*)/\\1 mdns4_minimal [NOTFOUND=return]\\2/' /etc/nsswitch.conf\n\
fi"
        .to_string(),
    );

    // 4.5 避免 Ubuntu systemd-resolved 占用 UDP 5353 与 avahi-daemon 冲突
    if probe.resolved_active {
        lines.push(
            "mkdir -p /etc/systemd/resolved.conf.d\n\
printf '[Resolve]\\nMulticastDNS=no\\n' > /etc/systemd/resolved.conf.d/99-avahi-no-mdns.conf\n\
systemctl restart systemd-resolved >/dev/null 2>&1 || true"
                .to_string(),
        );
    }

    // 5. 自动联动防火墙放行 UDP 5353 (mDNS 多播端口)
    if req.open_firewall {
        lines.push(
            "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then\n\
  ufw allow 5353/udp >/dev/null 2>&1 || true\n\
fi\n\
if systemctl is-active firewalld >/dev/null 2>&1; then\n\
  firewall-cmd --permanent --add-service=mdns >/dev/null 2>&1 || firewall-cmd --permanent --add-port=5353/udp >/dev/null 2>&1 || true\n\
  firewall-cmd --reload >/dev/null 2>&1 || true\n\
fi\n\
if command -v nft >/dev/null 2>&1 && (systemctl is-active nftables >/dev/null 2>&1 || (command -v rc-service >/dev/null 2>&1 && rc-service nftables status >/dev/null 2>&1)); then\n\
  nft add rule inet filter input udp dport 5353 accept 2>/dev/null || true\n\
fi\n\
if [ -f /etc/config/firewall ] && command -v uci >/dev/null 2>&1; then\n\
  if ! uci show firewall | grep -q \"dest_port='5353'\"; then\n\
    uci add firewall rule >/dev/null 2>&1 || true\n\
    uci set firewall.@rule[-1].name='Allow-mDNS'\n\
    uci set firewall.@rule[-1].src='lan'\n\
    uci set firewall.@rule[-1].proto='udp'\n\
    uci set firewall.@rule[-1].dest_port='5353'\n\
    uci set firewall.@rule[-1].target='ACCEPT'\n\
    uci commit firewall\n\
    /etc/init.d/firewall reload >/dev/null 2>&1 || true\n\
  fi\n\
fi"
            .to_string(),
        );
    }

    // 6. 确保 dbus 运行并启用 avahi-daemon（跨 systemd / OpenRC / SysVinit）
    lines.push(
        "if [ -d /run/systemd/system ]; then\n\
  systemctl enable --now dbus >/dev/null 2>&1 || true\n\
  systemctl enable --now avahi-daemon\n\
  systemctl restart avahi-daemon\nelif command -v dinitctl >/dev/null 2>&1; then\n\
  dinitctl enable dbus >/dev/null 2>&1 || true\n\
  dinitctl enable avahi-daemon >/dev/null 2>&1 || true\n\
  dinitctl restart avahi-daemon >/dev/null 2>&1 || true\nelif [ -d /etc/sv ] && ( [ -d /var/service ] || [ -d /run/runit/service ] ); then\n\
  SV_BASE=$([ -d /run/runit/service ] && echo /run/runit/service || echo /var/service)\n\
  [ -d /etc/sv/dbus ] && ln -sf /etc/sv/dbus \"$SV_BASE/\" || true\n\
  [ -d /etc/sv/avahi-daemon ] && ln -sf /etc/sv/avahi-daemon \"$SV_BASE/\" || true\n\
  sv restart avahi-daemon >/dev/null 2>&1 || true\nelif command -v rc-service >/dev/null 2>&1; then\n\
  rc-update add dbus default >/dev/null 2>&1 || true\n\
  rc-service dbus start >/dev/null 2>&1 || true\n\
  rc-update add avahi-daemon default >/dev/null 2>&1 || true\n\
  rc-service avahi-daemon restart\nelse\n\
  /etc/init.d/dbus start >/dev/null 2>&1 || true\n\
  /etc/init.d/avahi-daemon enable >/dev/null 2>&1 || true\n\
  /etc/init.d/avahi-daemon restart\nfi\n\
echo \"mDNS 服务已启动，局域网可通过 $(hostname 2>/dev/null || cat /proc/sys/kernel/hostname).local 访问本机\""
            .to_string(),
    );

    Ok(lines.join("\n"))
}

pub async fn exec_ip_config(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &IpConfigReq,
    target_hostname: Option<&str>,
    app: Option<&tauri::AppHandle>,
) -> Result<Option<String>> {
    exec_ip_config_with_cancel(session, probe, req, target_hostname, app, None).await
}

pub async fn exec_ip_config_with_cancel(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &IpConfigReq,
    target_hostname: Option<&str>,
    app: Option<&tauri::AppHandle>,
    cancel: Option<&CancelHandle>,
) -> Result<Option<String>> {
    let script = build_ip_config_script_with_hostname(probe, req, target_hostname)
        .map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged_with_cancel_timeout(
            &script,
            app,
            "修改IP网络配置",
            cancel,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("修改网络配置失败: {}", out.combined_error());
    }

    let new_ip = if req.mode.trim() == "static" {
        req.ipv4_cidr
            .as_deref()
            .and_then(|c| c.split('/').next())
            .map(|s| s.trim().to_string())
    } else {
        None
    };

    if let Some(ip) = &new_ip {
        emit_log(
            app,
            "warn",
            "修改IP网络配置",
            format!(
                "已下发网络切换指令，远端 IP 正在切换至 {}（旧连接将断开，可使用新 IP 自动重连；若启用了 60s 死人开关请在重连后点击确认）",
                ip
            ),
        );
    }
    Ok(new_ip)
}

/// 生成跨三生态（Linux / Windows / ESXi）解除 60s 死人开关回滚守卫并清理看门狗的确认脚本
pub fn build_confirm_rollback_script(flavor: RemoteOsFlavor) -> String {
    match flavor {
        RemoteOsFlavor::Linux => r#"set -e
mkdir -p /run
date +%s > /run/linux-init-confirm.ok
for PF in /run/linux-init-net-watchdog.pid /run/linux-init-fw-watchdog.pid; do
  if [ -f "$PF" ]; then
    WPID=$(cat "$PF" 2>/dev/null || true)
    [ -n "$WPID" ] && kill "$WPID" 2>/dev/null || true
    rm -f "$PF"
  fi
done
rm -rf /run/linux-init-net-bak /run/linux-init-fw-bak /tmp/linux-init-net-watchdog.sh /tmp/linux-init-fw-watchdog.sh
echo "LINIT_ROLLBACK_CONFIRMED""#
            .to_string(),
        RemoteOsFlavor::Windows => r#"$ErrorActionPreference = 'Continue'
$confirmFile = 'C:\ProgramData\linux-init-confirm.ok'
[IO.File]::WriteAllText($confirmFile, (Get-Date -Format 'o'), (New-Object Text.UTF8Encoding($false)))
Unregister-ScheduledTask -TaskPath '\LinuxInit\' -TaskName 'NetRollbackGuard' -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskPath '\LinuxInit\' -TaskName 'FwRollbackGuard' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Path 'C:\ProgramData\LinuxInit\net-rollback-state.json', 'C:\ProgramData\LinuxInit\net-rollback.ps1', 'C:\ProgramData\LinuxInit\fw-rollback.ps1', 'C:\ProgramData\LinuxInit\fw-rollback.wfw' -Force -ErrorAction SilentlyContinue
Write-Output 'LINIT_ROLLBACK_CONFIRMED'"#
            .to_string(),
        RemoteOsFlavor::Esxi => r#"set -e
date +%s > /tmp/linux-init-confirm.ok
for PF in /tmp/linux-init-esxi-watchdog.pid /tmp/linux-init-esxi-fw-watchdog.pid; do
  if [ -f "$PF" ]; then
    WPID=$(cat "$PF" 2>/dev/null || true)
    [ -n "$WPID" ] && kill "$WPID" 2>/dev/null || true
    rm -f "$PF"
  fi
done
rm -f /tmp/linux-init-esxi-net-bak.json /tmp/linux-init-esxi-fw-bak.json /tmp/linux-init-esxi-net-watchdog.sh /tmp/linux-init-esxi-fw-watchdog.sh
/sbin/auto-backup.sh >/dev/null 2>&1 || true
echo "LINIT_ROLLBACK_CONFIRMED""#
            .to_string(),
    }
}

/// 二阶段提交（2PC）确认接口：按远端 OS 自动写入确认标记、终止回滚看门狗并持久化配置
/// - Linux: `/run/linux-init-confirm.ok`
/// - Windows: `C:\ProgramData\linux-init-confirm.ok` + 注销 `\LinuxInit\NetRollbackGuard` / `FwRollbackGuard`
/// - ESXi: `/tmp/linux-init-confirm.ok` + 执行 `/sbin/auto-backup.sh`
pub async fn confirm_network_rollback_guard(
    session: &ActiveSshSession,
) -> Result<NetworkRollbackConfirmRes, String> {
    let script = build_confirm_rollback_script(session.remote_flavor);
    let out = session
        .exec_privileged_with_cancel_timeout(
            &script,
            None,
            "确认网络/防火墙变更(解除60s回滚守卫)",
            None,
            30,
        )
        .await
        .map_err(|e| format!("向远端写入回滚确认标记失败: {:#}", e))?;
    if out.exit_code != 0 && !out.stdout.contains("LINIT_ROLLBACK_CONFIRMED") {
        return Err(format!(
            "确认网络变更失败 (exit {}): {}",
            out.exit_code,
            out.combined_error()
        ));
    }
    let flavor_name = match session.remote_flavor {
        RemoteOsFlavor::Linux => "Linux (/run/linux-init-confirm.ok)",
        RemoteOsFlavor::Windows => "Windows (C:\\ProgramData\\linux-init-confirm.ok)",
        RemoteOsFlavor::Esxi => "ESXi (/tmp/linux-init-confirm.ok + auto-backup.sh)",
    };
    Ok(NetworkRollbackConfirmRes {
        confirmed: true,
        message: format!("已确认变更并解除 60s 自动回滚看门狗 [{}]", flavor_name),
    })
}

pub async fn exec_hostname_config(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &HostnameConfigReq,
    upcoming_ip_mode: Option<&str>,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    exec_hostname_config_with_cancel(session, probe, req, upcoming_ip_mode, app, None).await
}

pub async fn exec_hostname_config_with_cancel(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &HostnameConfigReq,
    upcoming_ip_mode: Option<&str>,
    app: Option<&tauri::AppHandle>,
    cancel: Option<&CancelHandle>,
) -> Result<String> {
    let script = build_hostname_script(probe, req, upcoming_ip_mode).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged_with_cancel_timeout(
            &script,
            app,
            "配置主机名",
            cancel,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("配置主机名失败: {}", out.combined_error());
    }
    Ok(format!("主机名已更新为 {}", req.new_hostname.trim()))
}

pub async fn exec_mdns_config(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &MdnsConfigReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    exec_mdns_config_with_cancel(session, probe, req, app, None).await
}

pub async fn exec_mdns_config_with_cancel(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &MdnsConfigReq,
    app: Option<&tauri::AppHandle>,
    cancel: Option<&CancelHandle>,
) -> Result<String> {
    let script = build_mdns_script(probe, req).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged_with_cancel_timeout(
            &script,
            app,
            "配置mDNS",
            cancel,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("配置 mDNS 失败: {}", out.combined_error());
    }
    Ok(out.stdout.lines().last().unwrap_or("mDNS 配置已完成").to_string())
}

/// 从 Windows 本机即时测试 `<hostname>.local` 局域网解析是否可达
pub async fn test_local_mdns_resolution(hostname: &str, port: u16) -> Result<Vec<String>> {
    let clean = hostname.trim().trim_end_matches(".local");
    if clean.is_empty() {
        anyhow::bail!("主机名不能为空");
    }
    let target = format!("{}.local:{}", clean, port);
    let addrs = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::lookup_host(&target),
    )
    .await
    .map_err(|_| anyhow::anyhow!("本机解析 {}.local 超时（请确认 Windows 与目标 Linux 处于同一二层局域网网段）", clean))?
    .map_err(|e| anyhow::anyhow!("本机未能解析 {}.local: {}", clean, e))?;

    let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
    if ips.is_empty() {
        anyhow::bail!("解析 {}.local 未返回任何地址", clean);
    }
    Ok(ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{NicInfo, OsFamily};

    fn make_netplan_probe(nic_count: usize) -> HostProbeInfo {
        let mut nics = Vec::new();
        for i in 0..nic_count {
            nics.push(NicInfo {
                name: format!("eth{}", i),
                mac: format!("00:11:22:33:44:0{}", i),
                state: "UP".into(),
                ipv4_cidr: format!("192.168.1.{}/24", 10 + i),
                gateway: "192.168.1.1".into(),
                dns: vec!["223.5.5.5".into()],
                connection_name: String::new(),
                is_primary: i == 0,
                is_dhcp: false,
            });
        }
        let mut p = crate::ops::probe::parse_probe_output(
            "",
            "192.168.1.10",
            22,
            "root",
            true,
            true,
        )
        .unwrap();
        p.os_family = OsFamily::Linux;
        p.distro_family = DistroFamily::Debian;
        p.os_id = "ubuntu".into();
        p.version_id = "24.04".into();
        p.init_system = "systemd".into();
        p.network_manager = NetworkManagerKind::Netplan;
        p.netplan_renderer = "networkd".into();
        p.nics = nics;
        p
    }

    #[test]
    fn test_p2p_slash31_cidr_validation() {
        let (ip, pfx) = validate_ipv4_cidr_and_gw_allow_p2p("10.255.0.0/31", Some("10.255.0.1")).unwrap();
        assert_eq!(ip.to_string(), "10.255.0.0");
        assert_eq!(pfx, 31);
        assert!(validate_ipv4_cidr_and_gw_allow_p2p("10.255.0.0/31", Some("10.255.0.2")).is_err());
        assert!(validate_ipv4_cidr_and_gw_allow_p2p("10.255.0.0/31", Some("10.255.0.0")).is_err());
        assert!(validate_ipv4_cidr_and_gw_allow_p2p("10.255.0.1/32", None).is_err());
    }

    #[test]
    fn test_netplan_multi_nic_strip_and_60s_deadman_switch() {
        let probe = make_netplan_probe(2);
        let req = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "static".into(),
            ipv4_cidr: Some("10.0.0.2/31".into()),
            gateway: Some("10.0.0.3".into()),
            dns_servers: vec!["223.5.5.5".into()],
            vlan_id: None,
            rollback_timeout_secs: 60,
        };
        let script = build_ip_config_script_full(&probe, &req, None, false).unwrap();
        assert!(script.contains("LINIT_NP_STRIP_PY"));
        assert!(!script.contains("rm -f /etc/netplan/*.yaml\nprintf"));
        assert!(script.contains("/run/linux-init-confirm.ok"));
        assert!(script.contains("/run/linux-init-net-watchdog.pid"));
        assert!(script.contains("-lt 60"));
        // Verify base64 YAML extraction compatibility with lib.rs tests
        let b64 = script.split("printf '%s' '").nth(1).unwrap().split('\'').next().unwrap();
        let yaml = String::from_utf8(B64.decode(b64).unwrap()).unwrap();
        assert!(yaml.contains("10.0.0.2/31"));
        assert!(yaml.contains("via: 10.0.0.3"));
    }

    #[test]
    fn test_confirm_rollback_scripts_across_three_ecosystems() {
        let lin = build_confirm_rollback_script(RemoteOsFlavor::Linux);
        assert!(lin.contains("/run/linux-init-confirm.ok"));
        assert!(lin.contains("/run/linux-init-net-watchdog.pid"));
        assert!(lin.contains("/run/linux-init-fw-watchdog.pid"));

        let win = build_confirm_rollback_script(RemoteOsFlavor::Windows);
        assert!(win.contains("C:\\ProgramData\\linux-init-confirm.ok"));
        assert!(win.contains("NetRollbackGuard"));
        assert!(win.contains("FwRollbackGuard"));
        assert!(win.contains("fw-rollback.wfw"));
        assert!(!win.contains("fw-backup.wfw"));

        let esxi = build_confirm_rollback_script(RemoteOsFlavor::Esxi);
        assert!(esxi.contains("/tmp/linux-init-confirm.ok"));
        assert!(esxi.contains("/sbin/auto-backup.sh"));
    }

    #[test]
    fn test_network_connection_name_injection_setsid_stdin_and_nmcli_netctl_rollback_safety() {
        let mut nm_probe = make_netplan_probe(1);
        nm_probe.network_manager = NetworkManagerKind::Nmcli;

        // 1. [Run-P0-6] connection_name 拒绝控制字符/元字符
        let bad_cn = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: Some("Wired$(id)".into()),
            mode: "dhcp".into(),
            rollback_timeout_secs: 60,
            ..Default::default()
        };
        assert!(build_ip_config_script(&nm_probe, &bad_cn).is_err());

        let bad_cn2 = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: Some("Wired\nrm -rf /".into()),
            mode: "dhcp".into(),
            rollback_timeout_secs: 0,
            ..Default::default()
        };
        assert!(build_ip_config_script(&nm_probe, &bad_cn2).is_err());

        // 2. [Run-P0-2] & [Run-P0-6] 非回滚后台使用 setsid 优先 + 位置参数 $1 + </dev/null
        let ok_no_rb = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: Some("Wired connection 1".into()),
            mode: "dhcp".into(),
            rollback_timeout_secs: 0,
            ..Default::default()
        };
        let sh_no_rb = build_ip_config_script(&nm_probe, &ok_no_rb).unwrap();
        assert!(sh_no_rb.contains("setsid sh -c 'sleep 1 && nmcli connection up id \"$1\"' _ \"$CONN_NAME\" </dev/null >/dev/null 2>&1 &"));
        assert!(sh_no_rb.contains("(trap '' HUP;"));

        // 3. [Run-P1-4] Nmcli VLAN 回滚绝不清空 /etc/NetworkManager/system-connections/* 且使用 _linit_env_kv
        let ok_vlan_rb = IpConfigReq {
            nic_name: "eth0".into(),
            connection_name: None,
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("10.0.10.1".into()),
            vlan_id: Some(100),
            rollback_timeout_secs: 60,
            ..Default::default()
        };
        let sh_vlan = build_ip_config_script(&nm_probe, &ok_vlan_rb).unwrap();
        assert!(!sh_vlan.contains("rm -rf /etc/NetworkManager/system-connections/*"));
        assert!(sh_vlan.contains("_linit_env_kv CONN_NAME"));
        assert!(sh_vlan.contains("setsid sh /tmp/linux-init-net-watchdog.sh </dev/null >/dev/null 2>&1 &"));

        // 4. [Run-P1-4] Netctl 回滚删除新建 profile 并恢复原活跃 profile
        let mut netctl_probe = make_netplan_probe(1);
        netctl_probe.network_manager = NetworkManagerKind::Netctl;
        let ok_netctl = IpConfigReq {
            nic_name: "eth0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.20.10/24".into()),
            gateway: Some("10.0.20.1".into()),
            rollback_timeout_secs: 60,
            ..Default::default()
        };
        let sh_nc = build_ip_config_script(&netctl_probe, &ok_netctl).unwrap();
        assert!(sh_nc.contains("NETCTL_PREEXIST"));
        assert!(sh_nc.contains("NETCTL_OLD_PROFILES"));
        assert!(sh_nc.contains("rm -f '/etc/netctl/linux-init-eth0'"));
        assert!(sh_nc.contains("netctl start \"$_op\""));
    }
}
