use crate::models::{
    DistroFamily, FirewallConfigReq, FirewallProbeInfo, FirewallRuleEntry, FirewallRuleSpec,
    HostProbeInfo, ListeningPortEntry,
};
use crate::ops::shell_util::sh_quote;
use crate::ssh::{ActiveSshSession, CancelHandle, DEFAULT_EXEC_TIMEOUT_SECS};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

/// 跨发行版防火墙与监听端口只读探测脚本片段（强制 LC_ALL=C 保证英文解析稳定，兼容 POSIX sh / BusyBox ash）
pub const FIREWALL_PROBE_SNIPPET: &str = r#"
echo "===SECTION:FIREWALL==="
FW_BACKEND="none"
FW_ACTIVE=0
FW_BOOT=0
if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qi "Status: active"; then
  FW_BACKEND="ufw"; FW_ACTIVE=1
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled ufw >/dev/null 2>&1; then FW_BOOT=1; else FW_BOOT=1; fi
elif (command -v systemctl >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1) || pgrep -x firewalld >/dev/null 2>&1; then
  FW_BACKEND="firewalld"; FW_ACTIVE=1
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled firewalld >/dev/null 2>&1; then FW_BOOT=1; fi
elif [ -f /etc/config/firewall ] && command -v uci >/dev/null 2>&1; then
  FW_BACKEND="fw4/uci"
  if [ -x /etc/init.d/firewall ]; then
    ([ -e /etc/rc.d/S*firewall ] || /etc/init.d/firewall enabled >/dev/null 2>&1) && FW_BOOT=1 || FW_BOOT=0
  fi
  if (command -v fw4 >/dev/null 2>&1 && fw4 check >/dev/null 2>&1) || (command -v nft >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1) || (command -v iptables >/dev/null 2>&1 && iptables -S INPUT 2>/dev/null | grep -q 'zone_'); then
    FW_ACTIVE=1
  fi
elif (command -v systemctl >/dev/null 2>&1 && systemctl is-active nftables >/dev/null 2>&1) || (command -v rc-service >/dev/null 2>&1 && rc-service nftables status >/dev/null 2>&1); then
  FW_BACKEND="nftables"; FW_ACTIVE=1
  if (command -v systemctl >/dev/null 2>&1 && systemctl is-enabled nftables >/dev/null 2>&1) || (command -v rc-update >/dev/null 2>&1 && rc-update show default 2>/dev/null | grep -qw nftables); then FW_BOOT=1; fi
elif (command -v systemctl >/dev/null 2>&1 && systemctl is-active iptables >/dev/null 2>&1) || (command -v service >/dev/null 2>&1 && service iptables status >/dev/null 2>&1) || (command -v rc-service >/dev/null 2>&1 && rc-service iptables status >/dev/null 2>&1); then
  FW_BACKEND="iptables"; FW_ACTIVE=1
  if (command -v systemctl >/dev/null 2>&1 && systemctl is-enabled iptables >/dev/null 2>&1) || (command -v rc-update >/dev/null 2>&1 && rc-update show default 2>/dev/null | grep -qw iptables); then FW_BOOT=1; fi
elif (command -v systemctl >/dev/null 2>&1 && systemctl is-active SuSEfirewall2 >/dev/null 2>&1) || (command -v rcSuSEfirewall2 >/dev/null 2>&1 && rcSuSEfirewall2 status >/dev/null 2>&1); then
  FW_BACKEND="SuSEfirewall2"; FW_ACTIVE=1
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled SuSEfirewall2 >/dev/null 2>&1; then FW_BOOT=1; fi
elif command -v ufw >/dev/null 2>&1; then
  FW_BACKEND="ufw"; FW_ACTIVE=0
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled ufw >/dev/null 2>&1; then FW_BOOT=1; fi
elif command -v firewall-cmd >/dev/null 2>&1; then
  FW_BACKEND="firewalld"; FW_ACTIVE=0
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled firewalld >/dev/null 2>&1; then FW_BOOT=1; fi
elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q 'chain '; then
  FW_BACKEND="nftables"; FW_ACTIVE=1
  if (command -v systemctl >/dev/null 2>&1 && systemctl is-enabled nftables >/dev/null 2>&1) || (command -v rc-update >/dev/null 2>&1 && rc-update show default 2>/dev/null | grep -qw nftables); then FW_BOOT=1; fi
elif command -v iptables >/dev/null 2>&1 && LC_ALL=C iptables -S INPUT 2>/dev/null | grep -Eq '^-A INPUT|^-P INPUT (DROP|REJECT)'; then
  FW_BACKEND="iptables"; FW_ACTIVE=1
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled iptables >/dev/null 2>&1; then FW_BOOT=1; fi
elif command -v nft >/dev/null 2>&1; then
  FW_BACKEND="nftables"; FW_ACTIVE=0
elif command -v iptables >/dev/null 2>&1; then
  FW_BACKEND="iptables"; FW_ACTIVE=0
elif [ -f /etc/sysconfig/SuSEfirewall2 ]; then
  FW_BACKEND="SuSEfirewall2"; FW_ACTIVE=0
fi
echo "FW_BACKEND=$FW_BACKEND"
echo "FW_ACTIVE=$FW_ACTIVE"
echo "FW_BOOT=$FW_BOOT"

case "$FW_BACKEND" in
  ufw)
    LC_ALL=C ufw status verbose 2>/dev/null | while IFS= read -r line; do
      echo "UFW_VERB|$line"
    done
    if [ "$FW_ACTIVE" = "1" ]; then
      LC_ALL=C ufw status numbered 2>/dev/null | while IFS= read -r line; do
        echo "UFW_NUM|$line"
      done
    else
      LC_ALL=C ufw show added 2>/dev/null | while IFS= read -r line; do
        echo "UFW_ADD|$line"
      done
    fi
    ;;
  firewalld)
    if [ "$FW_ACTIVE" = "1" ] && command -v firewall-cmd >/dev/null 2>&1; then
      DEF_Z=$(LC_ALL=C firewall-cmd --get-default-zone 2>/dev/null | head -n1 || echo public)
      ALL_Z=$(LC_ALL=C firewall-cmd --get-zones 2>/dev/null | tr '\n' ' ' || true)
      Z_TGT=$(LC_ALL=C firewall-cmd --zone="$DEF_Z" --get-target 2>/dev/null | head -n1 || echo default)
      Z_PORTS=$(LC_ALL=C firewall-cmd --zone="$DEF_Z" --list-ports 2>/dev/null | tr '\n' ' ' || true)
      Z_SVCS=$(LC_ALL=C firewall-cmd --zone="$DEF_Z" --list-services 2>/dev/null | tr '\n' ' ' || true)
      echo "FWD_DEF_ZONE=${DEF_Z:-public}"
      echo "FWD_ZONES=$ALL_Z"
      echo "FWD_TARGET=${Z_TGT:-default}"
      echo "FWD_PORTS=$Z_PORTS"
      echo "FWD_SVCS=$Z_SVCS"
      LC_ALL=C firewall-cmd --zone="$DEF_Z" --list-rich-rules 2>/dev/null | while IFS= read -r line; do
        [ -n "$line" ] && echo "FWD_RICH|$line"
      done
    elif command -v firewall-offline-cmd >/dev/null 2>&1; then
      DEF_Z=$(LC_ALL=C firewall-offline-cmd --get-default-zone 2>/dev/null | head -n1 || echo public)
      ALL_Z=$(LC_ALL=C firewall-offline-cmd --get-zones 2>/dev/null | tr '\n' ' ' || true)
      Z_TGT=$(LC_ALL=C firewall-offline-cmd --zone="$DEF_Z" --get-target 2>/dev/null | head -n1 || echo default)
      Z_PORTS=$(LC_ALL=C firewall-offline-cmd --zone="$DEF_Z" --list-ports 2>/dev/null | tr '\n' ' ' || true)
      Z_SVCS=$(LC_ALL=C firewall-offline-cmd --zone="$DEF_Z" --list-services 2>/dev/null | tr '\n' ' ' || true)
      echo "FWD_DEF_ZONE=${DEF_Z:-public}"
      echo "FWD_ZONES=$ALL_Z"
      echo "FWD_TARGET=${Z_TGT:-default}"
      echo "FWD_PORTS=$Z_PORTS"
      echo "FWD_SVCS=$Z_SVCS"
      LC_ALL=C firewall-offline-cmd --zone="$DEF_Z" --list-rich-rules 2>/dev/null | while IFS= read -r line; do
        [ -n "$line" ] && echo "FWD_RICH|$line"
      done
    fi
    ;;
  fw4/uci)
    uci -q show firewall 2>/dev/null | head -n 250 | while IFS= read -r line; do
      echo "UCI_FW|$line"
    done
    ;;
  nftables)
    nft -a list ruleset 2>/dev/null | head -n 260 | while IFS= read -r line; do
      echo "NFT_LINE|$line"
    done
    ;;
  iptables)
    LC_ALL=C iptables -S INPUT 2>/dev/null | head -n 200 | while IFS= read -r line; do
      echo "IPT_IN|$line"
    done
    LC_ALL=C iptables -S OUTPUT 2>/dev/null | head -n 40 | while IFS= read -r line; do
      echo "IPT_OUT|$line"
    done
    ;;
  SuSEfirewall2)
    grep -E '^FW_SERVICES_' /etc/sysconfig/SuSEfirewall2 2>/dev/null | while IFS= read -r line; do
      echo "SUSE_FW|$line"
    done
    ;;
esac

echo "===SECTION:LISTEN_PORTS==="
if command -v ss >/dev/null 2>&1; then
  LC_ALL=C ss -tulnpH 2>/dev/null | head -n 120 || true
elif command -v netstat >/dev/null 2>&1; then
  LC_ALL=C netstat -tulnp 2>/dev/null | head -n 120 || true
fi
"#;

// ==================== Validation & SSH Anti-Lockout Helpers ====================

fn is_any_source(src: &str) -> bool {
    let s = src.trim().to_ascii_lowercase();
    s.is_empty()
        || s == "any"
        || s == "anywhere"
        || s == "anywhere (v6)"
        || s == "0.0.0.0/0"
        || s == "::/0"
        || s == "*"
}

pub fn validate_source_cidr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if is_any_source(s) {
        return Ok(String::new());
    }
    if let Some((ip_part, mask_part)) = s.split_once('/') {
        let mask: u8 = mask_part
            .parse()
            .map_err(|_| format!("无效的 CIDR 掩码长度: {}", s))?;
        if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
            if mask > 32 {
                return Err(format!("IPv4 CIDR 掩码超出范围 (0~32): {}", s));
            }
            return Ok(format!("{}/{}", v4, mask));
        }
        if let Ok(v6) = ip_part.parse::<Ipv6Addr>() {
            if mask > 128 {
                return Err(format!("IPv6 CIDR 掩码超出范围 (0~128): {}", s));
            }
            return Ok(format!("{}/{}", v6, mask));
        }
        return Err(format!("无效的来源 IP/CIDR 地址: {}", s));
    }
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Ok(v4.to_string());
    }
    if let Ok(v6) = s.parse::<Ipv6Addr>() {
        return Ok(v6.to_string());
    }
    Err(format!("无效的来源 IP/CIDR 地址: {}", s))
}

/// 校验端口或端口段（支持 `80`、`8000-8010`、`8000:8010`），返回 `(连字符格式, 冒号格式, 是否为端口段)`
pub fn validate_port_spec(raw: &str) -> Result<(String, String, bool), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("端口不能为空（ICMP 协议无需填端口）".to_string());
    }
    if let Some((a_str, b_str)) = s.split_once('-').or_else(|| s.split_once(':')) {
        let a: u16 = a_str
            .trim()
            .parse()
            .map_err(|_| format!("无效的起始端口: {}", s))?;
        let b: u16 = b_str
            .trim()
            .parse()
            .map_err(|_| format!("无效的结束端口: {}", s))?;
        if a == 0 || b == 0 || a >= b {
            return Err(format!("端口范围不合法（需满足 1 <= 起始 < 结束 <= 65535）: {}", s));
        }
        return Ok((format!("{}-{}", a, b), format!("{}:{}", a, b), true));
    }
    let p: u16 = s.parse().map_err(|_| format!("无效的端口号 (1~65535): {}", s))?;
    if p == 0 {
        return Err("端口号不能为 0".to_string());
    }
    Ok((p.to_string(), p.to_string(), false))
}

fn validate_zone(raw: &str) -> Result<String, String> {
    let z = raw.trim();
    if z.is_empty() {
        return Ok(String::new());
    }
    if z.len() > 32
        || !z
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("无效的防火墙 Zone 名称: {}", z));
    }
    Ok(z.to_string())
}

fn port_spec_covers(spec: &str, target_port: u16) -> bool {
    let low = spec.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if low == "any" || low == "anywhere" || low == "all" {
        return true;
    }
    let target_s = target_port.to_string();
    for part in low.split(',') {
        let token = part.trim();
        let token = token.split('/').next().unwrap_or(token).trim();
        if (token == "ssh" || token == "openssh") && target_port == 22 {
            return true;
        }
        if token == target_s {
            return true;
        }
        if let Some((a_s, b_s)) = token.split_once(':').or_else(|| token.split_once('-')) {
            if let (Ok(a), Ok(b)) = (a_s.trim().parse::<u16>(), b_s.trim().parse::<u16>()) {
                if a <= target_port && target_port <= b {
                    return true;
                }
            }
        }
    }
    false
}

fn proto_covers_tcp(proto: &str) -> bool {
    let p = proto.trim().to_ascii_lowercase();
    p == "tcp" || p == "tcp+udp" || p == "both" || p == "all" || p == "any"
}

fn mark_ssh_protection(rules: &mut [FirewallRuleEntry], ssh_port: u16) {
    for r in rules.iter_mut() {
        if r.direction == "IN"
            && (r.action == "ALLOW" || r.action == "LIMIT")
            && proto_covers_tcp(&r.protocol)
            && port_spec_covers(&r.port_or_service, ssh_port)
        {
            r.is_ssh_protected = true;
        }
    }
}

fn is_valid_rule_spec_for_anti_lockout(spec: &FirewallRuleSpec, ssh_port: u16) -> Result<(), String> {
    let act = spec.action.trim().to_ascii_lowercase();
    let dir = spec.direction.trim().to_ascii_lowercase();
    let proto = spec.protocol.trim().to_ascii_lowercase();
    if (act == "deny" || act == "reject")
        && dir != "out"
        && proto_covers_tcp(&proto)
        && is_any_source(&spec.source)
        && port_spec_covers(&spec.port, ssh_port)
    {
        return Err(format!(
            "防锁死拦截：禁止添加面向任意来源封禁当前 SSH 端口 ({}/tcp) 的入站规则！如需限制访问，请填写允许的来源 IP/CIDR 网段。",
            ssh_port
        ));
    }
    Ok(())
}

fn clean_rule_comment(comment: &str) -> String {
    comment
        .trim()
        .replace('\r', " ")
        .replace('\n', " ")
        .chars()
        .take(64)
        .collect()
}

// ==================== Probe Output Parsing ====================

fn parse_ufw_target(target: &str) -> (String, String) {
    let t = target.trim();
    let clean = t.trim_end_matches("(v6)").trim();
    if let Some((p, proto)) = clean.split_once('/') {
        let pr = match proto.trim().to_ascii_lowercase().as_str() {
            "tcp" => "tcp",
            "udp" => "udp",
            _ => "tcp+udp",
        };
        (p.trim().to_string(), pr.to_string())
    } else if clean.eq_ignore_ascii_case("anywhere") {
        ("all".to_string(), "all".to_string())
    } else if clean.eq_ignore_ascii_case("ssh") {
        ("22".to_string(), "tcp".to_string())
    } else {
        (clean.to_string(), "tcp+udp".to_string())
    }
}

fn parse_ufw_numbered_line(line: &str) -> Option<FirewallRuleEntry> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('[')?;
    let (num_str, after_bracket) = rest.split_once(']')?;
    let num: u32 = num_str.trim().parse().ok()?;
    let (main_part, comment_part) = match after_bracket.split_once('#') {
        Some((m, c)) => (m.trim(), c.trim().to_string()),
        None => (after_bracket.trim(), String::new()),
    };

    let (act_kw, dir_kw) = if main_part.contains("ALLOW OUT") {
        ("ALLOW", "OUT")
    } else if main_part.contains("DENY OUT") {
        ("DENY", "OUT")
    } else if main_part.contains("REJECT OUT") {
        ("REJECT", "OUT")
    } else if main_part.contains("LIMIT OUT") {
        ("LIMIT", "OUT")
    } else if main_part.contains("ALLOW FWD") {
        ("ALLOW", "FWD")
    } else if main_part.contains("DENY FWD") {
        ("DENY", "FWD")
    } else if main_part.contains("ALLOW IN") {
        ("ALLOW", "IN")
    } else if main_part.contains("DENY IN") {
        ("DENY", "IN")
    } else if main_part.contains("REJECT IN") {
        ("REJECT", "IN")
    } else if main_part.contains("LIMIT IN") {
        ("LIMIT", "IN")
    } else if main_part.contains("ALLOW") {
        ("ALLOW", "IN")
    } else if main_part.contains("DENY") {
        ("DENY", "IN")
    } else if main_part.contains("REJECT") {
        ("REJECT", "IN")
    } else if main_part.contains("LIMIT") {
        ("LIMIT", "IN")
    } else {
        return None;
    };

    let marker_long = format!("{} {}", act_kw, dir_kw);
    let (left, right) = if let Some(pair) = main_part.split_once(&marker_long) {
        pair
    } else {
        main_part.split_once(act_kw)?
    };
    let (port_or_service, protocol) = parse_ufw_target(left);
    let source = right.trim();
    let src_display = if source.is_empty() {
        "Anywhere".to_string()
    } else {
        source.to_string()
    };

    Some(FirewallRuleEntry {
        id: format!("ufw:num:{}", num),
        backend: "ufw".into(),
        action: act_kw.into(),
        protocol,
        port_or_service,
        source: src_display,
        direction: dir_kw.into(),
        zone_or_chain: "ufw".into(),
        comment: comment_part,
        raw_spec: num.to_string(),
        is_ssh_protected: false,
    })
}

fn parse_ufw_added_line(line: &str) -> Option<FirewallRuleEntry> {
    let trimmed = line.trim();
    let spec = trimmed.strip_prefix("ufw ")?;
    let tokens: Vec<&str> = spec.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let action = match tokens[0].to_ascii_lowercase().as_str() {
        "allow" => "ALLOW",
        "deny" => "DENY",
        "reject" => "REJECT",
        "limit" => "LIMIT",
        _ => return None,
    };
    let direction = if tokens.contains(&"out") { "OUT" } else { "IN" };
    let mut source = "Anywhere".to_string();
    let mut port_raw = "";
    let mut i = 1;
    while i < tokens.len() {
        if tokens[i] == "from" && i + 1 < tokens.len() {
            source = tokens[i + 1].to_string();
            i += 2;
            continue;
        }
        if tokens[i] == "port" && i + 1 < tokens.len() {
            port_raw = tokens[i + 1];
            i += 2;
            continue;
        }
        if matches!(tokens[i], "in" | "out" | "to" | "any" | "proto") {
            if tokens[i] == "proto" && i + 1 < tokens.len() {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if tokens[i] == "comment" {
            break;
        }
        if port_raw.is_empty() {
            port_raw = tokens[i];
        }
        i += 1;
    }
    let (port_or_service, mut protocol) = parse_ufw_target(port_raw);
    if let Some(pos) = tokens.iter().position(|t| *t == "proto") {
        if let Some(pr) = tokens.get(pos + 1) {
            protocol = pr.to_ascii_lowercase();
        }
    }
    Some(FirewallRuleEntry {
        id: format!("ufw:add:{}", spec),
        backend: "ufw".into(),
        action: action.into(),
        protocol,
        port_or_service: if port_or_service.is_empty() {
            "all".into()
        } else {
            port_or_service
        },
        source,
        direction: direction.into(),
        zone_or_chain: "ufw".into(),
        comment: String::new(),
        raw_spec: spec.to_string(),
        is_ssh_protected: false,
    })
}

fn extract_quoted_attr(line: &str, key: &str) -> Option<String> {
    let needle = format!("{}=\"", key);
    let idx = line.find(&needle)?;
    let rest = &line[idx + needle.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn parse_firewalld_rich_rule(line: &str, zone: &str, idx: usize) -> FirewallRuleEntry {
    let action = if line.contains(" accept") {
        "ALLOW"
    } else if line.contains(" drop") {
        "DENY"
    } else if line.contains(" reject") {
        "REJECT"
    } else {
        "ALLOW"
    };
    let source = extract_quoted_attr(line, "source address").unwrap_or_else(|| "Anywhere".into());
    let port = extract_quoted_attr(line, "port port")
        .or_else(|| extract_quoted_attr(line, "service name"))
        .unwrap_or_else(|| {
            if line.contains("icmp") {
                "icmp".into()
            } else {
                "all".into()
            }
        });
    let protocol = extract_quoted_attr(line, "protocol").unwrap_or_else(|| {
        if line.contains("icmp") {
            "icmp".into()
        } else if extract_quoted_attr(line, "service name").is_some() {
            "tcp".into()
        } else {
            "all".into()
        }
    });
    FirewallRuleEntry {
        id: format!("fwd:rich:{}:{}", zone, idx),
        backend: "firewalld".into(),
        action: action.into(),
        protocol,
        port_or_service: port,
        source,
        direction: "IN".into(),
        zone_or_chain: zone.to_string(),
        comment: "Rich Rule".into(),
        raw_spec: line.to_string(),
        is_ssh_protected: false,
    }
}

fn parse_uci_firewall_rules(lines: &[&str]) -> (String, String, String, Vec<String>, Vec<FirewallRuleEntry>) {
    let mut zones: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut rules_map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut order_rules: Vec<String> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();

    for raw in lines {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("firewall.") else {
            continue;
        };
        let Some((lhs, rhs)) = rest.split_once('=') else {
            continue;
        };
        let val = rhs.trim().trim_matches('\'').trim_matches('"').to_string();
        if let Some((sec, key)) = lhs.split_once('.') {
            if sec.starts_with("@zone[") || zones.contains_key(sec) {
                zones.entry(sec.to_string()).or_default().insert(key.to_string(), val);
            } else if sec.starts_with("@rule[") || rules_map.contains_key(sec) {
                rules_map.entry(sec.to_string()).or_default().insert(key.to_string(), val);
                if seen_rules.insert(sec.to_string()) {
                    order_rules.push(sec.to_string());
                }
            }
        } else if val == "zone" {
            zones.entry(lhs.to_string()).or_default();
        } else if val == "rule" {
            rules_map.entry(lhs.to_string()).or_default();
            if seen_rules.insert(lhs.to_string()) {
                order_rules.push(lhs.to_string());
            }
        }
    }

    let mut avail_zones = Vec::new();
    let mut default_zone = "wan".to_string();
    let mut def_in = String::new();
    let mut def_out = String::new();

    for (_, kv) in &zones {
        if let Some(name) = kv.get("name") {
            avail_zones.push(name.clone());
            if name == "wan" {
                default_zone = "wan".into();
                def_in = kv.get("input").cloned().unwrap_or_default().to_ascii_lowercase();
                def_out = kv.get("output").cloned().unwrap_or_default().to_ascii_lowercase();
            }
        }
    }

    let mut entries = Vec::new();
    for sec in order_rules {
        let Some(kv) = rules_map.get(&sec) else {
            continue;
        };
        let enabled = kv.get("enabled").map(|v| v != "0").unwrap_or(true);
        if !enabled {
            continue;
        }
        let target = kv.get("target").map(|v| v.to_ascii_uppercase()).unwrap_or_else(|| "ACCEPT".into());
        let action = match target.as_str() {
            "ACCEPT" => "ALLOW",
            "DROP" => "DENY",
            "REJECT" => "REJECT",
            _ => "ALLOW",
        };
        let proto = kv.get("proto").cloned().unwrap_or_else(|| "all".into()).replace(' ', "+");
        let port_or_service = kv
            .get("dest_port")
            .cloned()
            .unwrap_or_else(|| if proto.contains("icmp") { "icmp".into() } else { "all".into() });
        let src_zone = kv.get("src").cloned().unwrap_or_default();
        let src_ip = kv.get("src_ip").cloned().unwrap_or_else(|| "Anywhere".into());
        let name = kv.get("name").cloned().unwrap_or_default();
        let direction = if kv.contains_key("dest") && !src_zone.is_empty() {
            "FWD"
        } else if !src_zone.is_empty() {
            "IN"
        } else {
            "OUT"
        };
        entries.push(FirewallRuleEntry {
            id: format!("uci:{}", sec),
            backend: "fw4/uci".into(),
            action: action.into(),
            protocol: proto,
            port_or_service,
            source: src_ip,
            direction: direction.into(),
            zone_or_chain: if src_zone.is_empty() { "any".into() } else { src_zone },
            comment: name,
            raw_spec: sec,
            is_ssh_protected: false,
        });
    }

    (def_in, def_out, default_zone, avail_zones, entries)
}

fn parse_nft_rules(lines: &[&str]) -> (String, String, Vec<FirewallRuleEntry>) {
    let mut cur_table = String::new();
    let mut cur_chain = String::new();
    let mut def_in = String::new();
    let mut def_out = String::new();
    let mut entries = Vec::new();

    for raw in lines {
        let t = raw.trim();
        if let Some(rest) = t.strip_prefix("table ") {
            cur_table = rest.trim_end_matches('{').trim().to_string();
            cur_chain.clear();
            continue;
        }
        if let Some(rest) = t.strip_prefix("chain ") {
            cur_chain = rest.trim_end_matches('{').trim().to_string();
            continue;
        }
        if t.contains("hook input") && t.contains("policy ") {
            if t.contains("policy drop") {
                def_in = "drop".into();
            } else if t.contains("policy accept") {
                def_in = "accept".into();
            }
        }
        if t.contains("hook output") && t.contains("policy ") {
            if t.contains("policy drop") {
                def_out = "drop".into();
            } else if t.contains("policy accept") {
                def_out = "accept".into();
            }
        }
        let Some((rule_part, handle_part)) = t.split_once("# handle ") else {
            continue;
        };
        let handle = handle_part.trim();
        if handle.is_empty() || !handle.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let rl = rule_part.trim();
        // 跳过纯回环或 conntrack 状态维持规则
        if rl.contains("iif \"lo\"") || rl.contains("iifname \"lo\"") || rl.contains("ct state established") {
            continue;
        }
        if cur_table.is_empty() || cur_chain.is_empty() {
            continue;
        }
        let action = if rl.ends_with("accept") {
            "ALLOW"
        } else if rl.ends_with("drop") {
            "DENY"
        } else if rl.ends_with("reject") || rl.contains(" reject ") {
            "REJECT"
        } else {
            continue;
        };
        let tokens: Vec<&str> = rl.split_whitespace().collect();
        let protocol = if tokens.contains(&"tcp") {
            "tcp"
        } else if tokens.contains(&"udp") {
            "udp"
        } else if tokens.contains(&"icmp") || tokens.contains(&"icmpv6") {
            "icmp"
        } else {
            "all"
        };
        let port = if let Some(pos) = tokens.iter().position(|x| *x == "dport") {
            tokens
                .get(pos + 1)
                .map(|s| s.trim_matches(|c| c == '{' || c == '}' || c == ',').to_string())
                .unwrap_or_else(|| "all".into())
        } else if protocol == "icmp" {
            "icmp".into()
        } else {
            "all".into()
        };
        let source = if let Some(pos) = tokens.iter().position(|x| *x == "saddr") {
            tokens.get(pos + 1).map(|s| s.to_string()).unwrap_or_else(|| "Anywhere".into())
        } else {
            "Anywhere".into()
        };
        let direction = if cur_chain.to_ascii_lowercase().contains("out") {
            "OUT"
        } else if cur_chain.to_ascii_lowercase().contains("fwd")
            || cur_chain.to_ascii_lowercase().contains("forward")
        {
            "FWD"
        } else {
            "IN"
        };
        entries.push(FirewallRuleEntry {
            id: format!("nft:{}:{}:{}", cur_table.replace(' ', ":"), cur_chain, handle),
            backend: "nftables".into(),
            action: action.into(),
            protocol: protocol.into(),
            port_or_service: port,
            source,
            direction: direction.into(),
            zone_or_chain: format!("{} {}", cur_table, cur_chain),
            comment: extract_quoted_attr(rl, "comment").unwrap_or_default(),
            raw_spec: format!("{} {} {}", cur_table, cur_chain, handle),
            is_ssh_protected: false,
        });
    }
    (def_in, def_out, entries)
}

fn parse_iptables_rules(in_lines: &[&str], out_lines: &[&str]) -> (String, String, Vec<FirewallRuleEntry>) {
    let mut def_in = String::new();
    let mut def_out = String::new();
    let mut entries = Vec::new();

    for (dir, lines) in [("IN", in_lines), ("OUT", out_lines)] {
        for (idx, raw) in lines.iter().enumerate() {
            let line = raw.trim();
            if line.starts_with("-P INPUT ") {
                def_in = line.trim_start_matches("-P INPUT ").trim().to_ascii_lowercase();
                continue;
            }
            if line.starts_with("-P OUTPUT ") {
                def_out = line.trim_start_matches("-P OUTPUT ").trim().to_ascii_lowercase();
                continue;
            }
            let prefix = if dir == "IN" { "-A INPUT " } else { "-A OUTPUT " };
            let Some(spec) = line.strip_prefix(prefix) else {
                continue;
            };
            // 跳过回环与状态连接规则
            if spec.contains("-i lo ")
                || spec.contains("-o lo ")
                || spec.contains("RELATED,ESTABLISHED")
                || spec.contains("ESTABLISHED,RELATED")
            {
                continue;
            }
            let tokens: Vec<&str> = spec.split_whitespace().collect();
            let action = if let Some(p) = tokens.iter().position(|t| *t == "-j") {
                match tokens.get(p + 1).copied().unwrap_or("") {
                    "ACCEPT" => "ALLOW",
                    "DROP" => "DENY",
                    "REJECT" => "REJECT",
                    _ => continue,
                }
            } else {
                continue;
            };
            let protocol = tokens
                .iter()
                .position(|t| *t == "-p")
                .and_then(|p| tokens.get(p + 1))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "all".into());
            let port = tokens
                .iter()
                .position(|t| *t == "--dport" || *t == "--dports")
                .and_then(|p| tokens.get(p + 1))
                .map(|s| s.to_string())
                .unwrap_or_else(|| if protocol == "icmp" { "icmp".into() } else { "all".into() });
            let source = tokens
                .iter()
                .position(|t| *t == "-s")
                .and_then(|p| tokens.get(p + 1))
                .map(|s| s.to_string())
                .unwrap_or_else(|| "Anywhere".into());
            let comment = if let Some(pos) = spec.find("--comment ") {
                let c_rest = &spec[pos + "--comment ".len()..];
                if let Some(stripped) = c_rest.strip_prefix('"') {
                    stripped.split('"').next().unwrap_or("").to_string()
                } else {
                    c_rest.split_whitespace().next().unwrap_or("").to_string()
                }
            } else {
                String::new()
            };

            entries.push(FirewallRuleEntry {
                id: format!("ipt:{}:{}", dir, idx),
                backend: "iptables".into(),
                action: action.into(),
                protocol,
                port_or_service: port,
                source,
                direction: dir.into(),
                zone_or_chain: if dir == "IN" { "INPUT".into() } else { "OUTPUT".into() },
                comment,
                raw_spec: spec.to_string(),
                is_ssh_protected: false,
            });
        }
    }

    (def_in, def_out, entries)
}

fn parse_suse_fw_lines(lines: &[&str]) -> Vec<FirewallRuleEntry> {
    let mut entries = Vec::new();
    for raw in lines {
        let Some((k, v)) = raw.split_once('=') else {
            continue;
        };
        let proto = if k.ends_with("_TCP") {
            "tcp"
        } else if k.ends_with("_UDP") {
            "udp"
        } else {
            continue;
        };
        let val = v.trim().trim_matches('"').trim_matches('\'');
        for tok in val.split_whitespace() {
            entries.push(FirewallRuleEntry {
                id: format!("suse:{}:{}", proto, tok),
                backend: "SuSEfirewall2".into(),
                action: "ALLOW".into(),
                protocol: proto.into(),
                port_or_service: tok.to_string(),
                source: "Anywhere".into(),
                direction: "IN".into(),
                zone_or_chain: "EXT".into(),
                comment: String::new(),
                raw_spec: format!("{}:{}", proto, tok),
                is_ssh_protected: false,
            });
        }
    }
    entries
}

fn split_addr_port(endpoint: &str) -> (String, Option<u16>) {
    let ep = endpoint.trim();
    if let Some((addr, port_s)) = ep.rsplit_once(':') {
        let clean_addr = addr.trim_matches(|c| c == '[' || c == ']').to_string();
        if let Ok(p) = port_s.parse::<u16>() {
            return (clean_addr, Some(p));
        }
    }
    (ep.to_string(), None)
}

fn extract_proc_name(tail: &str) -> String {
    // ss format: users:(("sshd",pid=712,fd=3))
    if let Some(idx) = tail.find("((\"") {
        let rest = &tail[idx + 3..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    // netstat format: 712/sshd
    for tok in tail.split_whitespace().rev() {
        if let Some((_, pname)) = tok.split_once('/') {
            let p = pname.trim_end_matches(':').trim();
            if !p.is_empty() && p != "-" {
                return p.to_string();
            }
        }
    }
    String::new()
}

pub fn parse_listening_ports(lines: &[&str]) -> Vec<ListeningPortEntry> {
    let mut seen: HashSet<(String, u16, String)> = HashSet::new();
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with("Active ")
            || line.starts_with("Proto ")
            || line.starts_with("Netid ")
        {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let netid = cols[0].to_ascii_lowercase();
        let proto = if netid.starts_with("tcp") {
            "tcp"
        } else if netid.starts_with("udp") {
            "udp"
        } else {
            continue;
        };
        // ss -tulnpH: cols[0]=proto, cols[1]=state, cols[4]=local addr:port
        // netstat -tulnp: cols[0]=proto, cols[3]=local addr:port
        let local_ep = if cols.len() >= 5 && (cols[1] == "LISTEN" || cols[1] == "UNCONN") {
            cols[4]
        } else {
            cols[3]
        };
        let (bind_addr, Some(port)) = split_addr_port(local_ep) else {
            continue;
        };
        let is_loopback_only = bind_addr.starts_with("127.") || bind_addr == "::1";
        let process = extract_proc_name(line);
        let key = (proto.to_string(), port, if is_loopback_only { "lo" } else { "any" }.to_string());
        if seen.insert(key) {
            out.push(ListeningPortEntry {
                protocol: proto.to_string(),
                bind_addr,
                port,
                process,
                is_loopback_only,
            });
        }
    }
    out.sort_by_key(|p| (p.is_loopback_only, p.port, p.protocol.clone()));
    out
}

pub fn parse_firewall_and_listen_sections(
    fw_lines: &[&str],
    listen_lines: &[&str],
    ssh_port: u16,
) -> FirewallProbeInfo {
    let mut info = FirewallProbeInfo {
        backend: "none".into(),
        ..Default::default()
    };

    let mut ufw_num_lines = Vec::new();
    let mut ufw_add_lines = Vec::new();
    let mut fwd_rich_lines = Vec::new();
    let mut fwd_ports = String::new();
    let mut fwd_svcs = String::new();
    let mut uci_lines = Vec::new();
    let mut nft_lines = Vec::new();
    let mut ipt_in_lines = Vec::new();
    let mut ipt_out_lines = Vec::new();
    let mut suse_lines = Vec::new();

    for raw in fw_lines {
        let line = raw.trim();
        if let Some(v) = line.strip_prefix("FW_BACKEND=") {
            info.backend = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("FW_ACTIVE=") {
            info.active = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("FW_BOOT=") {
            info.enabled_on_boot = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("UFW_VERB|") {
            if let Some(rest) = v.trim().strip_prefix("Default:") {
                for part in rest.split(',') {
                    let pl = part.trim().to_ascii_lowercase();
                    if pl.contains("(incoming)") {
                        info.default_incoming = pl.split_whitespace().next().unwrap_or("").into();
                    } else if pl.contains("(outgoing)") {
                        info.default_outgoing = pl.split_whitespace().next().unwrap_or("").into();
                    }
                }
            }
        } else if let Some(v) = line.strip_prefix("UFW_NUM|") {
            ufw_num_lines.push(v);
        } else if let Some(v) = line.strip_prefix("UFW_ADD|") {
            ufw_add_lines.push(v);
        } else if let Some(v) = line.strip_prefix("FWD_DEF_ZONE=") {
            info.default_zone = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("FWD_ZONES=") {
            info.available_zones = v.split_whitespace().map(|s| s.to_string()).collect();
        } else if let Some(v) = line.strip_prefix("FWD_TARGET=") {
            let t = v.trim().to_ascii_lowercase();
            info.default_incoming = match t.as_str() {
                "accept" => "allow".into(),
                "drop" => "deny".into(),
                "reject" => "reject".into(),
                _ => "deny".into(),
            };
        } else if let Some(v) = line.strip_prefix("FWD_PORTS=") {
            fwd_ports = v.to_string();
        } else if let Some(v) = line.strip_prefix("FWD_SVCS=") {
            fwd_svcs = v.to_string();
        } else if let Some(v) = line.strip_prefix("FWD_RICH|") {
            fwd_rich_lines.push(v);
        } else if let Some(v) = line.strip_prefix("UCI_FW|") {
            uci_lines.push(v);
        } else if let Some(v) = line.strip_prefix("NFT_LINE|") {
            nft_lines.push(v);
        } else if let Some(v) = line.strip_prefix("IPT_IN|") {
            ipt_in_lines.push(v);
        } else if let Some(v) = line.strip_prefix("IPT_OUT|") {
            ipt_out_lines.push(v);
        } else if let Some(v) = line.strip_prefix("SUSE_FW|") {
            suse_lines.push(v);
        }
    }

    match info.backend.as_str() {
        "ufw" => {
            if !ufw_num_lines.is_empty() {
                for l in ufw_num_lines {
                    if let Some(entry) = parse_ufw_numbered_line(l) {
                        info.rules.push(entry);
                    }
                }
            } else {
                for l in ufw_add_lines {
                    if let Some(entry) = parse_ufw_added_line(l) {
                        info.rules.push(entry);
                    }
                }
            }
            if info.default_incoming.is_empty() {
                info.default_incoming = "deny".into();
            }
            if info.default_outgoing.is_empty() {
                info.default_outgoing = "allow".into();
            }
        }
        "firewalld" => {
            let zone = if info.default_zone.is_empty() {
                "public".to_string()
            } else {
                info.default_zone.clone()
            };
            for svc in fwd_svcs.split_whitespace() {
                info.rules.push(FirewallRuleEntry {
                    id: format!("fwd:svc:{}:{}", zone, svc),
                    backend: "firewalld".into(),
                    action: "ALLOW".into(),
                    protocol: if svc == "ssh" || svc == "http" || svc == "https" {
                        "tcp".into()
                    } else {
                        "tcp+udp".into()
                    },
                    port_or_service: svc.to_string(),
                    source: "Anywhere".into(),
                    direction: "IN".into(),
                    zone_or_chain: zone.clone(),
                    comment: "firewalld service".into(),
                    raw_spec: format!("svc:{}", svc),
                    is_ssh_protected: false,
                });
            }
            for port_tok in fwd_ports.split_whitespace() {
                let (p, pr) = port_tok.split_once('/').unwrap_or((port_tok, "tcp"));
                info.rules.push(FirewallRuleEntry {
                    id: format!("fwd:port:{}:{}", zone, port_tok),
                    backend: "firewalld".into(),
                    action: "ALLOW".into(),
                    protocol: pr.to_ascii_lowercase(),
                    port_or_service: p.to_string(),
                    source: "Anywhere".into(),
                    direction: "IN".into(),
                    zone_or_chain: zone.clone(),
                    comment: String::new(),
                    raw_spec: format!("port:{}", port_tok),
                    is_ssh_protected: false,
                });
            }
            for (idx, rl) in fwd_rich_lines.iter().enumerate() {
                info.rules.push(parse_firewalld_rich_rule(rl, &zone, idx));
            }
            if info.default_outgoing.is_empty() {
                info.default_outgoing = "allow".into();
            }
        }
        "fw4/uci" => {
            let (di, dout, dz, zones, entries) = parse_uci_firewall_rules(&uci_lines);
            info.default_incoming = di;
            info.default_outgoing = dout;
            info.default_zone = dz;
            info.available_zones = zones;
            info.rules = entries;
        }
        "nftables" => {
            let (di, dout, entries) = parse_nft_rules(&nft_lines);
            info.default_incoming = di;
            info.default_outgoing = dout;
            info.rules = entries;
        }
        "iptables" => {
            let (di, dout, entries) = parse_iptables_rules(&ipt_in_lines, &ipt_out_lines);
            info.default_incoming = di;
            info.default_outgoing = dout;
            info.rules = entries;
        }
        "SuSEfirewall2" => {
            info.rules = parse_suse_fw_lines(&suse_lines);
        }
        _ => {}
    }

    mark_ssh_protection(&mut info.rules, ssh_port);
    info.listening_ports = parse_listening_ports(listen_lines);
    info
}

// ==================== Script Generation ====================

fn resolve_target_backend(probe: &HostProbeInfo, req: &FirewallConfigReq) -> String {
    let cur = if !probe.firewall_info.backend.is_empty() && probe.firewall_info.backend != "none" {
        probe.firewall_info.backend.as_str()
    } else if !probe.firewall_type.is_empty() && probe.firewall_type != "none" {
        probe.firewall_type.as_str()
    } else {
        "none"
    };
    if cur != "none" {
        return cur.to_string();
    }
    if req.service_action == "disable" {
        return "none".to_string();
    }
    if req.auto_install_if_missing {
        return match probe.distro_family {
            DistroFamily::Debian | DistroFamily::Arch => "ufw".to_string(),
            DistroFamily::Rhel | DistroFamily::Suse => "firewalld".to_string(),
            DistroFamily::OpenWrt => "fw4/uci".to_string(),
            _ => "nftables".to_string(),
        };
    }
    "none".to_string()
}

fn emit_fw_rollback_pre_snapshot(lines: &mut Vec<String>, backend: &str) {
    let snap = match backend {
        "ufw" => {
            "mkdir -p /run/linux-init-fw-bak/ufw\n\
cp -a /etc/ufw/* /run/linux-init-fw-bak/ufw/ 2>/dev/null || true\n\
if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qi 'Status: active'; then echo 1 > /run/linux-init-fw-bak/ufw_active; else echo 0 > /run/linux-init-fw-bak/ufw_active; fi"
        }
        "firewalld" => {
            "mkdir -p /run/linux-init-fw-bak/firewalld\n\
cp -a /etc/firewalld/* /run/linux-init-fw-bak/firewalld/ 2>/dev/null || true\n\
if (command -v systemctl >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1) || pgrep -x firewalld >/dev/null 2>&1; then echo 1 > /run/linux-init-fw-bak/fwd_active; else echo 0 > /run/linux-init-fw-bak/fwd_active; fi"
        }
        "fw4/uci" => "[ -f /etc/config/firewall ] && cp -a /etc/config/firewall /run/linux-init-fw-bak/uci_firewall || true",
        "nftables" => {
            "if nft list table inet linux_init_fw >/dev/null 2>&1; then\n\
  echo 1 > /run/linux-init-fw-bak/nft_had_table\n\
  nft list table inet linux_init_fw > /run/linux-init-fw-bak/linux_init_fw.nft 2>/dev/null || true\n\
else\n\
  echo 0 > /run/linux-init-fw-bak/nft_had_table\n\
fi\n\
[ -f /etc/nftables.d/99-linux-init-fw.nft ] && cp -a /etc/nftables.d/99-linux-init-fw.nft /run/linux-init-fw-bak/99-linux-init-fw.nft || true\n\
[ -f /etc/nftables.conf ] && cp -a /etc/nftables.conf /run/linux-init-fw-bak/nftables.conf || true"
        }
        "iptables" => {
            "command -v iptables-save >/dev/null 2>&1 && iptables-save > /run/linux-init-fw-bak/iptables.v4 2>/dev/null || true\n\
command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /run/linux-init-fw-bak/ip6tables.v6 2>/dev/null || true\n\
for _pf in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/sysconfig/iptables /etc/sysconfig/ip6tables; do\n\
  if [ -f \"$_pf\" ]; then\n\
    mkdir -p \"/run/linux-init-fw-bak/persist$(dirname \"$_pf\")\"\n\
    cp -a \"$_pf\" \"/run/linux-init-fw-bak/persist$_pf\" 2>/dev/null || true\n\
  fi\n\
done"
        }
        "SuSEfirewall2" => "[ -f /etc/sysconfig/SuSEfirewall2 ] && cp -a /etc/sysconfig/SuSEfirewall2 /run/linux-init-fw-bak/SuSEfirewall2 || true",
        _ => "true",
    };
    lines.push(format!(
        r#"if [ -f /run/linux-init-fw-watchdog.pid ]; then
  OLD_FWD=$(cat /run/linux-init-fw-watchdog.pid 2>/dev/null || true)
  [ -n "$OLD_FWD" ] && kill "$OLD_FWD" 2>/dev/null || true
  rm -f /run/linux-init-fw-watchdog.pid
fi
rm -f /run/linux-init-confirm.ok
rm -rf /run/linux-init-fw-bak
mkdir -p /run/linux-init-fw-bak
{snap}"#,
        snap = snap
    ));
}

fn emit_fw_rollback_watchdog(lines: &mut Vec<String>, backend: &str, timeout_secs: u32) {
    if timeout_secs == 0 {
        return;
    }
    let restore = match backend {
        "ufw" => {
            "cp -a /run/linux-init-fw-bak/ufw/* /etc/ufw/ 2>/dev/null || true\n\
if [ \"$(cat /run/linux-init-fw-bak/ufw_active 2>/dev/null || echo 0)\" = \"1\" ]; then\n\
  ufw --force enable >/dev/null 2>&1 || true\n\
  ufw reload >/dev/null 2>&1 || true\n\
else\n\
  ufw disable >/dev/null 2>&1 || true\n\
fi"
        }
        "firewalld" => {
            "cp -a /run/linux-init-fw-bak/firewalld/* /etc/firewalld/ 2>/dev/null || true\n\
if [ \"$(cat /run/linux-init-fw-bak/fwd_active 2>/dev/null || echo 0)\" = \"1\" ]; then\n\
  firewall-cmd --reload >/dev/null 2>&1 || systemctl restart firewalld >/dev/null 2>&1 || true\n\
else\n\
  systemctl stop firewalld >/dev/null 2>&1 || true\n\
fi"
        }
        "fw4/uci" => {
            "[ -f /run/linux-init-fw-bak/uci_firewall ] && cp -a /run/linux-init-fw-bak/uci_firewall /etc/config/firewall\n\
/etc/init.d/firewall reload >/dev/null 2>&1 || /etc/init.d/firewall restart >/dev/null 2>&1 || true"
        }
        "nftables" => {
            "nft delete table inet linux_init_fw 2>/dev/null || true\n\
if [ \"$(cat /run/linux-init-fw-bak/nft_had_table 2>/dev/null || echo 0)\" = \"1\" ] && [ -f /run/linux-init-fw-bak/linux_init_fw.nft ]; then\n\
  nft -f /run/linux-init-fw-bak/linux_init_fw.nft 2>/dev/null || true\n\
fi\n\
if [ -f /run/linux-init-fw-bak/99-linux-init-fw.nft ]; then cp -a /run/linux-init-fw-bak/99-linux-init-fw.nft /etc/nftables.d/99-linux-init-fw.nft; else rm -f /etc/nftables.d/99-linux-init-fw.nft; fi\n\
[ -f /run/linux-init-fw-bak/nftables.conf ] && cp -a /run/linux-init-fw-bak/nftables.conf /etc/nftables.conf || true"
        }
        "iptables" => {
            "if [ -s /run/linux-init-fw-bak/iptables.v4 ] && command -v iptables-restore >/dev/null 2>&1; then\n\
  iptables-restore < /run/linux-init-fw-bak/iptables.v4 2>/dev/null || true\n\
elif command -v iptables >/dev/null 2>&1; then\n\
  iptables -P INPUT ACCEPT 2>/dev/null || true\n\
  iptables -P FORWARD ACCEPT 2>/dev/null || true\n\
  iptables -P OUTPUT ACCEPT 2>/dev/null || true\n\
  iptables -F INPUT 2>/dev/null || true\n\
  iptables -F OUTPUT 2>/dev/null || true\n\
fi\n\
if [ -s /run/linux-init-fw-bak/ip6tables.v6 ] && command -v ip6tables-restore >/dev/null 2>&1; then\n\
  ip6tables-restore < /run/linux-init-fw-bak/ip6tables.v6 2>/dev/null || true\n\
elif command -v ip6tables >/dev/null 2>&1; then\n\
  ip6tables -P INPUT ACCEPT 2>/dev/null || true\n\
  ip6tables -P FORWARD ACCEPT 2>/dev/null || true\n\
  ip6tables -P OUTPUT ACCEPT 2>/dev/null || true\n\
  ip6tables -F INPUT 2>/dev/null || true\n\
  ip6tables -F OUTPUT 2>/dev/null || true\n\
fi\n\
for _pf in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/sysconfig/iptables /etc/sysconfig/ip6tables; do\n\
  if [ -f \"/run/linux-init-fw-bak/persist$_pf\" ]; then\n\
    cp -a \"/run/linux-init-fw-bak/persist$_pf\" \"$_pf\" 2>/dev/null || true\n\
  fi\n\
done\n\
if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save >/dev/null 2>&1 || true; fi"
        }
        "SuSEfirewall2" => {
            "[ -f /run/linux-init-fw-bak/SuSEfirewall2 ] && cp -a /run/linux-init-fw-bak/SuSEfirewall2 /etc/sysconfig/SuSEfirewall2\n\
(rcSuSEfirewall2 restart || systemctl restart SuSEfirewall2) >/dev/null 2>&1 || true"
        }
        _ => "true",
    };

    lines.push(format!(
        r#"cat << 'LINIT_FW_WD_EOF' > /tmp/linux-init-fw-watchdog.sh
#!/bin/sh
echo $$ > /run/linux-init-fw-watchdog.pid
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
  rm -rf /run/linux-init-fw-bak /run/linux-init-fw-watchdog.pid /tmp/linux-init-fw-watchdog.sh
else
  {restore}
  logger -t linux-init-fw-watchdog "Unconfirmed after {secs}s, rolled back firewall ({backend})" 2>/dev/null || true
  rm -rf /run/linux-init-fw-bak /run/linux-init-fw-watchdog.pid /tmp/linux-init-fw-watchdog.sh
fi
LINIT_FW_WD_EOF
chmod 700 /tmp/linux-init-fw-watchdog.sh
if command -v setsid >/dev/null 2>&1; then
  setsid sh /tmp/linux-init-fw-watchdog.sh </dev/null >/dev/null 2>&1 &
elif command -v nohup >/dev/null 2>&1; then
  nohup sh /tmp/linux-init-fw-watchdog.sh </dev/null >/dev/null 2>&1 &
else
  (trap '' HUP; sh /tmp/linux-init-fw-watchdog.sh) </dev/null >/dev/null 2>&1 &
fi
echo $! > /run/linux-init-fw-watchdog.pid
echo '已启动 {secs}s 防火墙死人开关回滚看门狗：等待 /run/linux-init-confirm.ok，超时未确认将自动回滚原防火墙策略'"#,
        secs = timeout_secs,
        restore = restore,
        backend = backend
    ));
}

fn is_safe_uci_section(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if let Some(rest) = s.strip_prefix("@rule[") {
        if let Some(num) = rest.strip_suffix(']') {
            return !num.is_empty() && num.chars().all(|c| c.is_ascii_digit());
        }
        return false;
    }
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_safe_ufw_raw_spec(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.chars().any(|c| {
            matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '\n' | '\r' | '<' | '>' | '(' | ')' | '\\'
            )
        })
}

fn is_safe_nft_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_safe_iptables_raw_spec(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.chars().any(|c| {
            matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '\n' | '\r' | '<' | '>' | '(' | ')' | '\\'
            )
        })
}

pub fn build_firewall_mgmt_script(
    probe: &HostProbeInfo,
    req: &FirewallConfigReq,
) -> Result<String, String> {
    let ssh_port = if probe.ssh_port == 0 { 22 } else { probe.ssh_port };
    let backend = resolve_target_backend(probe, req);

    // 1. 校验待添加规则合法性与防锁死护栏
    for spec in &req.add_rules {
        let proto = spec.protocol.trim().to_ascii_lowercase();
        if !matches!(proto.as_str(), "tcp" | "udp" | "both" | "icmp") {
            return Err(format!("不支持的协议类型: {}", spec.protocol));
        }
        let act = spec.action.trim().to_ascii_lowercase();
        if !matches!(act.as_str(), "allow" | "deny" | "reject" | "limit") {
            return Err(format!("不支持的动作类型: {}", spec.action));
        }
        if proto != "icmp" {
            let _ = validate_port_spec(&spec.port)?;
        }
        let _ = validate_source_cidr(&spec.source)?;
        let _ = validate_zone(&spec.zone)?;
        if req.service_action != "disable" {
            is_valid_rule_spec_for_anti_lockout(spec, ssh_port)?;
        }
    }

    // 2. 校验待删除规则（禁止在防火墙保持开启时误删当前 SSH 放行规则）
    let mut rules_to_remove: Vec<&FirewallRuleEntry> = Vec::new();
    for rid in &req.remove_rule_ids {
        if let Some(entry) = probe.firewall_info.rules.iter().find(|r| &r.id == rid) {
            if entry.is_ssh_protected && req.service_action != "disable" {
                return Err(format!(
                    "防锁死拦截：规则 [{} {} {}] 保护着当前 SSH 会话端口 ({}/tcp)，防火墙启用期间禁止删除！",
                    entry.action, entry.port_or_service, entry.protocol, ssh_port
                ));
            }
            rules_to_remove.push(entry);
        }
    }

    if backend == "none" {
        if req.service_action == "disable" {
            return Ok("echo '提示: 目标系统当前未安装防火墙组件，无需关闭'".to_string());
        }
        return Err(
            "目标系统未检测到防火墙组件，请勾选“若未安装自动安装原生组件”或先在软件包管理中安装 ufw/firewalld/nftables"
                .to_string(),
        );
    }

    let mut lines = vec![
        "set -e".to_string(),
        "export DEBIAN_FRONTEND=noninteractive".to_string(),
    ];

    // 3. 若当前未安装且勾选自动安装
    if probe.firewall_info.backend == "none" && req.auto_install_if_missing && req.service_action != "disable" {
        match backend.as_str() {
            "ufw" => lines.push(
                "if ! command -v ufw >/dev/null 2>&1; then\n\
  if command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y ufw\n\
  elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm ufw\n\
  fi\n\
fi"
                .to_string(),
            ),
            "firewalld" => lines.push(
                "if ! command -v firewall-cmd >/dev/null 2>&1; then\n\
  if command -v dnf >/dev/null 2>&1; then dnf install -y firewalld\n\
  elif command -v yum >/dev/null 2>&1; then yum install -y firewalld\n\
  elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install firewalld\n\
  fi\n\
fi"
                .to_string(),
            ),
            "nftables" => lines.push(
                "if ! command -v nft >/dev/null 2>&1; then\n\
  if command -v apk >/dev/null 2>&1; then apk add nftables\n\
  elif command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y nftables\n\
  elif command -v xbps-install >/dev/null 2>&1; then xbps-install -Sy nftables\n\
  fi\n\
fi"
                .to_string(),
            ),
            _ => {}
        }
    }

    // 4. 关闭并禁用防火墙
    if req.service_action == "disable" {
        match backend.as_str() {
            "ufw" => lines.push(
                "ufw disable >/dev/null 2>&1 || true\n\
if command -v systemctl >/dev/null 2>&1; then systemctl disable ufw >/dev/null 2>&1 || true; fi\n\
echo 'UFW 防火墙已关闭并取消开机自启'"
                    .to_string(),
            ),
            "firewalld" => lines.push(
                "if command -v systemctl >/dev/null 2>&1; then systemctl disable --now firewalld >/dev/null 2>&1 || true; fi\n\
echo 'firewalld 防火墙已关闭并取消开机自启'"
                    .to_string(),
            ),
            "fw4/uci" => lines.push(
                "/etc/init.d/firewall stop >/dev/null 2>&1 || true\n\
/etc/init.d/firewall disable >/dev/null 2>&1 || true\n\
echo 'OpenWrt 防火墙已停止并禁用开机自启'"
                    .to_string(),
            ),
            "nftables" => lines.push(
                "if command -v systemctl >/dev/null 2>&1; then systemctl disable --now nftables >/dev/null 2>&1 || true\n\
elif command -v rc-service >/dev/null 2>&1; then rc-service nftables stop >/dev/null 2>&1 || true; rc-update del nftables default >/dev/null 2>&1 || true; fi\n\
echo 'nftables 防火墙已停止并取消开机自启'"
                    .to_string(),
            ),
            "iptables" => lines.push(
                "if command -v systemctl >/dev/null 2>&1; then systemctl disable --now iptables >/dev/null 2>&1 || true\n\
else service iptables stop >/dev/null 2>&1 || rc-service iptables stop >/dev/null 2>&1 || true; fi\n\
echo 'iptables 服务已停止'"
                    .to_string(),
            ),
            "SuSEfirewall2" => lines.push(
                "systemctl disable --now SuSEfirewall2 >/dev/null 2>&1 || rcSuSEfirewall2 stop >/dev/null 2>&1 || true\n\
echo 'SuSEfirewall2 已关闭'"
                    .to_string(),
            ),
            _ => {}
        }
        return Ok(lines.join("\n"));
    }

    let need_ssh_guard = req.service_action == "enable"
        || probe.firewall_info.active
        || matches!(req.default_incoming_policy.as_str(), "deny" | "reject");

    if req.rollback_timeout_secs > 0 {
        emit_fw_rollback_pre_snapshot(&mut lines, &backend);
    }

    match backend.as_str() {
        "ufw" => {
            // 先按编号降序/规则 spec 执行删除，再补 SSH 防锁死护栏！
            // 彻底杜绝先执行 `ufw allow` 导致既有规则编号整体偏移 +1 而误删相邻规则的致命 Bug！
            // （受保护的 SSH 规则已在前置校验阶段拦截，绝不会被删）
            let mut num_dels: Vec<u32> = Vec::new();
            let mut add_dels: Vec<String> = Vec::new();
            for entry in &rules_to_remove {
                if entry.id.starts_with("ufw:num:") {
                    if let Ok(n) = entry.raw_spec.parse::<u32>() {
                        num_dels.push(n);
                    }
                } else if entry.id.starts_with("ufw:add:") {
                    if !is_safe_ufw_raw_spec(&entry.raw_spec) {
                        return Err(format!("待删除 UFW 规则包含非法字符: {}", entry.raw_spec));
                    }
                    add_dels.push(entry.raw_spec.clone());
                }
            }
            num_dels.sort_unstable_by(|a, b| b.cmp(a));
            num_dels.dedup();
            for n in num_dels {
                lines.push(format!("yes | ufw delete {} >/dev/null 2>&1 || ufw --force delete {} || true", n, n));
            }
            for raw in add_dels {
                lines.push(format!("ufw --force delete {} || true", raw));
            }

            if need_ssh_guard {
                lines.push(format!(
                    "# 防锁死护栏：删除旧规则后再补齐当前 SSH 端口 {p}/tcp 放行，避免规则序号偏移\nufw allow {p}/tcp comment 'SSH-Protected' >/dev/null 2>&1 || ufw allow {p}/tcp",
                    p = ssh_port
                ));
            }

            if matches!(req.default_incoming_policy.as_str(), "allow" | "deny" | "reject") {
                lines.push(format!("ufw default {} incoming", req.default_incoming_policy));
            }
            if matches!(req.default_outgoing_policy.as_str(), "allow" | "deny") {
                lines.push(format!("ufw default {} outgoing", req.default_outgoing_policy));
            }

            for spec in &req.add_rules {
                let act = spec.action.trim().to_ascii_lowercase();
                let dir = if spec.direction == "out" { "out" } else { "in" };
                let src = validate_source_cidr(&spec.source)?;
                let proto = spec.protocol.trim().to_ascii_lowercase();
                let comment = clean_rule_comment(&spec.comment);
                let c_arg = if comment.is_empty() {
                    String::new()
                } else {
                    format!(" comment {}", sh_quote(&comment))
                };

                if proto == "icmp" {
                    let icmp_act = if act == "allow" { "ACCEPT" } else { "DROP" };
                    lines.push(format!(
                        "if [ -f /etc/ufw/before.rules ]; then\n  sed -i -E 's|^(-A ufw-before-input -p icmp --icmp-type echo-request -j )(ACCEPT|DROP)|\\1{act}|' /etc/ufw/before.rules || true\nfi",
                        act = icmp_act
                    ));
                    continue;
                }

                let (_, port_colon, _) = validate_port_spec(&spec.port)?;
                let protos = if proto == "both" {
                    vec!["tcp", "udp"]
                } else {
                    vec![proto.as_str()]
                };
                for pr in protos {
                    if src.is_empty() {
                        lines.push(format!(
                            "ufw {} {} {}/{}{}",
                            act, dir, port_colon, pr, c_arg
                        ));
                    } else {
                        lines.push(format!(
                            "ufw {} {} from {} to any port {} proto {}{}",
                            act, dir, src, port_colon, pr, c_arg
                        ));
                    }
                }
            }

            if req.service_action == "enable" {
                lines.push(
                    "ufw --force enable\nif command -v systemctl >/dev/null 2>&1; then systemctl enable ufw >/dev/null 2>&1 || true; fi\necho 'UFW 防火墙已启用并应用全部规则'"
                        .to_string(),
                );
            } else {
                lines.push(
                    "if LC_ALL=C ufw status 2>/dev/null | grep -qi 'Status: active'; then ufw reload >/dev/null 2>&1 || true; fi\necho 'UFW 防火墙规则已更新'"
                        .to_string(),
                );
            }
        }

        "firewalld" => {
            let zone_clean = {
                let z = validate_zone(&req.target_zone)?;
                if !z.is_empty() {
                    z
                } else if !probe.firewall_info.default_zone.is_empty() {
                    probe.firewall_info.default_zone.clone()
                } else {
                    "public".to_string()
                }
            };
            let zone_q = sh_quote(&zone_clean);
            lines.push(
                "if (command -v systemctl >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1) || pgrep -x firewalld >/dev/null 2>&1; then\n  FWD_LIVE=1\n  FWD_CMD=\"firewall-cmd --permanent\"\nelse\n  FWD_LIVE=0\n  FWD_CMD=\"firewall-offline-cmd\"\nfi"
                    .to_string(),
            );
            if need_ssh_guard {
                lines.push(format!(
                    "# 防锁死护栏：先持久化放行当前 SSH 端口 {p}/tcp\n$FWD_CMD --zone={z} --add-port={p}/tcp >/dev/null 2>&1 || true",
                    z = zone_q,
                    p = ssh_port
                ));
            }
            for entry in &rules_to_remove {
                let ez = if entry.zone_or_chain.is_empty() {
                    zone_clean.clone()
                } else {
                    entry.zone_or_chain.clone()
                };
                if let Some(p) = entry.raw_spec.strip_prefix("port:") {
                    lines.push(format!(
                        "$FWD_CMD --zone={} --remove-port={} || true",
                        sh_quote(&ez),
                        sh_quote(p)
                    ));
                } else if let Some(s) = entry.raw_spec.strip_prefix("svc:") {
                    lines.push(format!(
                        "$FWD_CMD --zone={} --remove-service={} || true",
                        sh_quote(&ez),
                        sh_quote(s)
                    ));
                } else if entry.id.starts_with("fwd:rich:") {
                    lines.push(format!(
                        "$FWD_CMD --zone={} --remove-rich-rule={} || true",
                        sh_quote(&ez),
                        sh_quote(&entry.raw_spec)
                    ));
                }
            }
            if matches!(req.default_incoming_policy.as_str(), "allow" | "deny" | "reject") {
                let target = match req.default_incoming_policy.as_str() {
                    "allow" => "ACCEPT",
                    "deny" => "DROP",
                    "reject" => "%%REJECT%%",
                    _ => "default",
                };
                lines.push(format!("$FWD_CMD --zone={} --set-target={}", zone_q, sh_quote(target)));
            }
            for spec in &req.add_rules {
                let act = spec.action.trim().to_ascii_lowercase();
                let proto = spec.protocol.trim().to_ascii_lowercase();
                let src = validate_source_cidr(&spec.source)?;
                let z = {
                    let tz = validate_zone(&spec.zone)?;
                    if tz.is_empty() { zone_clean.clone() } else { tz }
                };
                let zq = sh_quote(&z);
                if proto == "icmp" {
                    if act == "allow" {
                        lines.push(format!("$FWD_CMD --zone={} --remove-icmp-block=echo-request || true", zq));
                    } else {
                        lines.push(format!("$FWD_CMD --zone={} --add-icmp-block=echo-request || true", zq));
                    }
                    continue;
                }
                let (port_dash, _, _) = validate_port_spec(&spec.port)?;
                let protos = if proto == "both" {
                    vec!["tcp", "udp"]
                } else {
                    vec![proto.as_str()]
                };
                for pr in protos {
                    if act == "allow" && src.is_empty() && spec.direction != "out" {
                        lines.push(format!(
                            "$FWD_CMD --zone={} --add-port={}/{}",
                            zq, port_dash, pr
                        ));
                    } else {
                        let fam = if src.contains(':') { "ipv6" } else { "ipv4" };
                        let src_clause = if src.is_empty() {
                            String::new()
                        } else {
                            format!("source address=\"{}\" ", src)
                        };
                        let fw_act = match act.as_str() {
                            "allow" | "limit" => "accept",
                            "reject" => "reject",
                            _ => "drop",
                        };
                        let rich = format!(
                            "rule family=\"{}\" {}port port=\"{}\" protocol=\"{}\" {}",
                            fam, src_clause, port_dash, pr, fw_act
                        );
                        lines.push(format!(
                            "$FWD_CMD --zone={} --add-rich-rule={}",
                            zq,
                            sh_quote(&rich)
                        ));
                    }
                }
            }

            if req.service_action == "enable" {
                lines.push(
                    "if [ \"$FWD_LIVE\" = \"1\" ]; then firewall-cmd --reload; else systemctl enable --now firewalld; fi\necho 'firewalld 防火墙已启用并重载持久化规则'"
                        .to_string(),
                );
            } else {
                lines.push(
                    "if [ \"$FWD_LIVE\" = \"1\" ]; then firewall-cmd --reload; fi\necho 'firewalld 防火墙规则已更新'"
                        .to_string(),
                );
            }
        }

        "fw4/uci" => {
            if need_ssh_guard {
                lines.push(format!(
                    "if ! uci -q show firewall | grep -q \"dest_port='{p}'\"; then\n\
  uci add firewall rule >/dev/null\n\
  uci set firewall.@rule[-1].name='Allow-SSH-Protected'\n\
  uci set firewall.@rule[-1].src='wan'\n\
  uci set firewall.@rule[-1].proto='tcp'\n\
  uci set firewall.@rule[-1].dest_port='{p}'\n\
  uci set firewall.@rule[-1].target='ACCEPT'\n\
fi",
                    p = ssh_port
                ));
            }
            // [Run-P1-8] OpenWrt uci delete 严格白名单校验 + sh_quote（按 @rule[N] 降序删除防下标偏移）
            let mut uci_idx_dels: Vec<(u32, String)> = Vec::new();
            let mut uci_named_dels: Vec<String> = Vec::new();
            for entry in &rules_to_remove {
                let raw = entry.raw_spec.trim();
                if raw.is_empty() {
                    continue;
                }
                if !is_safe_uci_section(raw) {
                    return Err(format!("安全拦截：待删除 OpenWrt UCI 防火墙节名称非法: '{}'", raw));
                }
                if let Some(num_s) = raw.strip_prefix("@rule[").and_then(|s| s.strip_suffix(']')) {
                    if let Ok(idx) = num_s.parse::<u32>() {
                        uci_idx_dels.push((idx, raw.to_string()));
                        continue;
                    }
                }
                uci_named_dels.push(raw.to_string());
            }
            uci_idx_dels.sort_unstable_by(|a, b| b.0.cmp(&a.0));
            uci_idx_dels.dedup();
            for (_, sec) in uci_idx_dels {
                lines.push(format!(
                    "uci delete {} 2>/dev/null || true",
                    sh_quote(&format!("firewall.{}", sec))
                ));
            }
            for sec in uci_named_dels {
                lines.push(format!(
                    "uci delete {} 2>/dev/null || true",
                    sh_quote(&format!("firewall.{}", sec))
                ));
            }
            if matches!(req.default_incoming_policy.as_str(), "allow" | "deny" | "reject") {
                let uci_pol = match req.default_incoming_policy.as_str() {
                    "allow" => "ACCEPT",
                    "deny" => "DROP",
                    _ => "REJECT",
                };
                lines.push(format!(
                    "for i in 0 1 2 3; do\n  if [ \"$(uci -q get firewall.@zone[$i].name)\" = \"wan\" ]; then uci set firewall.@zone[$i].input='{}'; fi\ndone",
                    uci_pol
                ));
            }
            for spec in &req.add_rules {
                let act = spec.action.trim().to_ascii_lowercase();
                let target = match act.as_str() {
                    "allow" | "limit" => "ACCEPT",
                    "reject" => "REJECT",
                    _ => "DROP",
                };
                let proto = spec.protocol.trim().to_ascii_lowercase();
                let src = validate_source_cidr(&spec.source)?;
                let name = {
                    let c = clean_rule_comment(&spec.comment);
                    if c.is_empty() {
                        format!("{}-{}-{}", target, proto, spec.port.trim())
                    } else {
                        c
                    }
                };
                let src_zone = if req.target_zone.is_empty() {
                    "wan".to_string()
                } else {
                    validate_zone(&req.target_zone)?
                };
                lines.push("uci add firewall rule >/dev/null".to_string());
                lines.push(format!("uci set firewall.@rule[-1].name={}", sh_quote(&name)));
                lines.push(format!("uci set firewall.@rule[-1].src={}", sh_quote(&src_zone)));
                lines.push(format!(
                    "uci set firewall.@rule[-1].proto={}",
                    sh_quote(if proto == "both" { "tcp udp" } else { &proto })
                ));
                if proto != "icmp" {
                    let (port_dash, _, _) = validate_port_spec(&spec.port)?;
                    lines.push(format!(
                        "uci set firewall.@rule[-1].dest_port={}",
                        sh_quote(&port_dash)
                    ));
                }
                if !src.is_empty() {
                    lines.push(format!("uci set firewall.@rule[-1].src_ip={}", sh_quote(&src)));
                }
                lines.push(format!("uci set firewall.@rule[-1].target={}", sh_quote(target)));
            }
            lines.push(
                "uci commit firewall\n\
if [ -x /etc/init.d/firewall ]; then /etc/init.d/firewall enable >/dev/null 2>&1 || true; /etc/init.d/firewall reload >/dev/null 2>&1 || /etc/init.d/firewall restart; fi\n\
echo 'OpenWrt 防火墙 (UCI/fw4) 已提交并重载'"
                    .to_string(),
            );
        }

        "nftables" => {
            // 仅管理专属命名表 `table inet linux_init_fw`，绝不执行 `flush ruleset` 以免破坏 Docker / Kubernetes / CNI 表链！
            lines.push(
                "nft add table inet linux_init_fw\n\
nft 'add chain inet linux_init_fw input { type filter hook input priority 0; policy accept; }'\n\
nft 'add chain inet linux_init_fw output { type filter hook output priority 0; policy accept; }'\n\
nft list chain inet linux_init_fw input 2>/dev/null | grep -q 'iif \"lo\" accept' || nft insert rule inet linux_init_fw input iif \"lo\" accept\n\
nft list chain inet linux_init_fw input 2>/dev/null | grep -q 'ct state established,related accept' || nft insert rule inet linux_init_fw input ct state established,related accept"
                    .to_string(),
            );
            if need_ssh_guard {
                lines.push(format!(
                    "nft list chain inet linux_init_fw input 2>/dev/null | grep -q 'tcp dport {p} accept' || nft insert rule inet linux_init_fw input tcp dport {p} accept",
                    p = ssh_port
                ));
            }
            for entry in &rules_to_remove {
                let parts: Vec<&str> = entry.raw_spec.split_whitespace().collect();
                if parts.len() == 4
                    && is_safe_nft_token(parts[0])
                    && is_safe_nft_token(parts[1])
                    && is_safe_nft_token(parts[2])
                    && parts[3].chars().all(|c| c.is_ascii_digit())
                {
                    lines.push(format!(
                        "nft delete rule {} {} {} handle {} 2>/dev/null || true",
                        parts[0], parts[1], parts[2], parts[3]
                    ));
                }
            }
            for spec in &req.add_rules {
                let act = spec.action.trim().to_ascii_lowercase();
                let verdict = match act.as_str() {
                    "allow" | "limit" => "accept",
                    "reject" => "reject",
                    _ => "drop",
                };
                let chain = if spec.direction == "out" { "output" } else { "input" };
                let src = validate_source_cidr(&spec.source)?;
                let proto = spec.protocol.trim().to_ascii_lowercase();
                let src_clause = if src.is_empty() {
                    String::new()
                } else if src.contains(':') {
                    format!("ip6 saddr {} ", src)
                } else {
                    format!("ip saddr {} ", src)
                };
                if proto == "icmp" {
                    let icmp_expr = if src.contains(':') {
                        "icmpv6 type echo-request"
                    } else {
                        "icmp type echo-request"
                    };
                    lines.push(format!(
                        "nft add rule inet linux_init_fw {} {}{} {}",
                        chain, src_clause, icmp_expr, verdict
                    ));
                    continue;
                }
                let (port_dash, _, _) = validate_port_spec(&spec.port)?;
                let protos = if proto == "both" {
                    vec!["tcp", "udp"]
                } else {
                    vec![proto.as_str()]
                };
                for pr in protos {
                    lines.push(format!(
                        "nft add rule inet linux_init_fw {} {}{} dport {} {}",
                        chain, src_clause, pr, port_dash, verdict
                    ));
                }
            }
            if matches!(req.default_incoming_policy.as_str(), "allow" | "deny" | "reject") {
                let np = if req.default_incoming_policy == "allow" {
                    "accept"
                } else {
                    "drop"
                };
                lines.push(format!(
                    "nft 'chain inet linux_init_fw input {{ type filter hook input priority 0; policy {}; }}'",
                    np
                ));
            }
            if matches!(req.default_outgoing_policy.as_str(), "allow" | "deny") {
                let np = if req.default_outgoing_policy == "allow" {
                    "accept"
                } else {
                    "drop"
                };
                lines.push(format!(
                    "nft 'chain inet linux_init_fw output {{ type filter hook output priority 0; policy {}; }}'",
                    np
                ));
            }
            // 仅持久化专属表 `table inet linux_init_fw` 至 `/etc/nftables.d/99-linux-init-fw.nft`，绝不写 `flush ruleset`！
            lines.push(
                "mkdir -p /etc/nftables.d\n\
{\n\
  printf 'table inet linux_init_fw\\ndelete table inet linux_init_fw\\n'\n\
  nft list table inet linux_init_fw 2>/dev/null || true\n\
} > /etc/nftables.d/99-linux-init-fw.nft\n\
if [ -f /etc/nftables.conf ]; then\n\
  [ ! -f /etc/nftables.conf.initbackup.orig ] && cp -a /etc/nftables.conf /etc/nftables.conf.initbackup.orig || true\n\
  grep -Fq 'include \"/etc/nftables.d/*.nft\"' /etc/nftables.conf || printf '\\ninclude \"/etc/nftables.d/*.nft\"\\n' >> /etc/nftables.conf\n\
elif [ -d /etc ]; then\n\
  printf '#!/usr/sbin/nft -f\\ninclude \"/etc/nftables.d/*.nft\"\\n' > /etc/nftables.conf\n\
fi"
                .to_string(),
            );
            if req.service_action == "enable" {
                lines.push(
                    "if command -v systemctl >/dev/null 2>&1; then systemctl enable --now nftables >/dev/null 2>&1 || true\n\
elif command -v rc-update >/dev/null 2>&1; then rc-update add nftables default >/dev/null 2>&1 || true; fi\n\
echo 'nftables 专属表 (table inet linux_init_fw) 已启用并安全持久化'"
                        .to_string(),
                );
            } else {
                lines.push(
                    "echo 'nftables 专属表 (table inet linux_init_fw) 规则已应用并持久化至 /etc/nftables.d/99-linux-init-fw.nft'"
                        .to_string(),
                );
            }
        }

        "iptables" => {
            lines.push(
                "IS_IPV6_SSH=0\n\
case \"${SSH_CONNECTION:-}\" in\n\
  *:*) IS_IPV6_SSH=1 ;;\n\
esac\n\
iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i lo -j ACCEPT\n\
iptables -C INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I INPUT 2 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I INPUT 2 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true"
                    .to_string(),
            );
            if need_ssh_guard {
                lines.push(format!(
                    "iptables -C INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport {p} -j ACCEPT\n\
# 若当前 SSH 通过 IPv6 接入（$SSH_CONNECTION 含 ':'）或 ip6tables 处于收紧态，同步对 ip6tables 注入防锁死护栏\n\
if command -v ip6tables >/dev/null 2>&1; then\n\
  if [ \"$IS_IPV6_SSH\" = \"1\" ] || ip6tables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)'; then\n\
    ip6tables -C INPUT -i lo -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -i lo -j ACCEPT 2>/dev/null || true\n\
    ip6tables -C INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || ip6tables -I INPUT 2 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true\n\
    ip6tables -C INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || ip6tables -I INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || true\n\
  fi\n\
fi",
                    p = ssh_port
                ));
            } else {
                lines.push(format!(
                    "if [ \"$IS_IPV6_SSH\" = \"1\" ] && command -v ip6tables >/dev/null 2>&1; then\n\
  ip6tables -C INPUT -i lo -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -i lo -j ACCEPT 2>/dev/null || true\n\
  ip6tables -C INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || ip6tables -I INPUT 2 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true\n\
  ip6tables -C INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || ip6tables -I INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || true\n\
fi",
                    p = ssh_port
                ));
            }
            for entry in &rules_to_remove {
                if !entry.raw_spec.is_empty() && is_safe_iptables_raw_spec(&entry.raw_spec) {
                    let chain = if entry.direction == "OUT" { "OUTPUT" } else { "INPUT" };
                    lines.push(format!("iptables -D {} {} 2>/dev/null || true", chain, entry.raw_spec));
                }
            }
            for spec in &req.add_rules {
                let chain = if spec.direction == "out" { "OUTPUT" } else { "INPUT" };
                let target = match spec.action.trim().to_ascii_lowercase().as_str() {
                    "allow" | "limit" => "ACCEPT",
                    "reject" => "REJECT",
                    _ => "DROP",
                };
                let src = validate_source_cidr(&spec.source)?;
                let is_v6 = src.contains(':');
                let ipt_bin = if is_v6 { "ip6tables" } else { "iptables" };
                let src_arg = if src.is_empty() {
                    String::new()
                } else {
                    format!(" -s {}", src)
                };
                let proto = spec.protocol.trim().to_ascii_lowercase();
                if proto == "icmp" {
                    let icmp_flag = if is_v6 {
                        "-p ipv6-icmp --icmpv6-type echo-request"
                    } else {
                        "-p icmp --icmp-type echo-request"
                    };
                    lines.push(format!(
                        "{} -A {} {}{} -j {}",
                        ipt_bin, chain, icmp_flag, src_arg, target
                    ));
                    continue;
                }
                let (_, port_colon, _) = validate_port_spec(&spec.port)?;
                let protos = if proto == "both" {
                    vec!["tcp", "udp"]
                } else {
                    vec![proto.as_str()]
                };
                for pr in protos {
                    lines.push(format!(
                        "{} -A {} -p {} --dport {}{} -j {}",
                        ipt_bin, chain, pr, port_colon, src_arg, target
                    ));
                }
            }
            if matches!(req.default_incoming_policy.as_str(), "allow" | "deny" | "reject") {
                let ip_pol = if req.default_incoming_policy == "allow" {
                    "ACCEPT"
                } else {
                    "DROP"
                };
                lines.push(format!("iptables -P INPUT {}", ip_pol));
            }
            if matches!(req.default_outgoing_policy.as_str(), "allow" | "deny") {
                let ip_pol = if req.default_outgoing_policy == "allow" {
                    "ACCEPT"
                } else {
                    "DROP"
                };
                lines.push(format!("iptables -P OUTPUT {}", ip_pol));
            }
            lines.push(
                "if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save >/dev/null 2>&1 || true\n\
elif command -v service >/dev/null 2>&1 && service iptables save >/dev/null 2>&1; then true\n\
elif [ -d /etc/iptables ] && command -v iptables-save >/dev/null 2>&1; then\n\
  iptables-save > /etc/iptables/rules.v4 2>/dev/null || true\n\
  command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true\n\
elif [ -d /etc/sysconfig ] && command -v iptables-save >/dev/null 2>&1; then\n\
  iptables-save > /etc/sysconfig/iptables 2>/dev/null || true\n\
  command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save > /etc/sysconfig/ip6tables 2>/dev/null || true\n\
fi\n\
echo 'iptables / ip6tables 规则已应用并尝试持久化'"
                    .to_string(),
            );
        }

        "SuSEfirewall2" => {
            for spec in &req.add_rules {
                let (port_dash, _, _) = validate_port_spec(&spec.port)?;
                let key = if spec.protocol == "udp" {
                    "FW_SERVICES_EXT_UDP"
                } else {
                    "FW_SERVICES_EXT_TCP"
                };
                lines.push(format!(
                    "if [ -f /etc/sysconfig/SuSEfirewall2 ]; then sed -i -E 's|^({k}=\"[^\"]*)\"|\\1 {p}\"|' /etc/sysconfig/SuSEfirewall2; fi",
                    k = key,
                    p = port_dash
                ));
            }
            lines.push(
                "if command -v rcSuSEfirewall2 >/dev/null 2>&1; then rcSuSEfirewall2 restart || true; else systemctl restart SuSEfirewall2 || true; fi\n\
echo 'SuSEfirewall2 配置已重载'"
                    .to_string(),
            );
        }
        _ => {}
    }

    if req.rollback_timeout_secs > 0 {
        emit_fw_rollback_watchdog(&mut lines, &backend, req.rollback_timeout_secs);
    }

    Ok(lines.join("\n"))
}

pub async fn exec_firewall_mgmt(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &FirewallConfigReq,
    app: Option<&tauri::AppHandle>,
) -> Result<()> {
    exec_firewall_mgmt_with_cancel(session, probe, req, app, None).await
}

pub async fn exec_firewall_mgmt_with_cancel(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &FirewallConfigReq,
    app: Option<&tauri::AppHandle>,
    cancel: Option<&CancelHandle>,
) -> Result<()> {
    let script = build_firewall_mgmt_script(probe, req).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged_with_cancel_timeout(
            &script,
            app,
            "防火墙管理",
            cancel,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await
        .context("执行防火墙管理脚本失败")?;
    if out.exit_code != 0 {
        anyhow::bail!("防火墙配置应用失败: {}", out.combined_error());
    }
    Ok(())
}

pub async fn refresh_firewall_probe(
    session: &ActiveSshSession,
    prev_probe: &HostProbeInfo,
) -> Result<HostProbeInfo> {
    let out = session
        .exec_privileged(FIREWALL_PROBE_SNIPPET, None, "读取防火墙配置")
        .await
        .context("读取远端防火墙配置失败")?;

    let mut fw_lines: Vec<&str> = Vec::new();
    let mut listen_lines: Vec<&str> = Vec::new();
    let mut sec = "";
    for line in out.stdout.lines() {
        if line == "===SECTION:FIREWALL===" {
            sec = "fw";
            continue;
        }
        if line == "===SECTION:LISTEN_PORTS===" {
            sec = "listen";
            continue;
        }
        match sec {
            "fw" => fw_lines.push(line),
            "listen" => listen_lines.push(line),
            _ => {}
        }
    }

    let fw_info = parse_firewall_and_listen_sections(&fw_lines, &listen_lines, prev_probe.ssh_port);
    let mut updated = prev_probe.clone();
    updated.firewall_type = fw_info.backend.clone();
    updated.firewall_active = fw_info.active;
    updated.firewall_info = fw_info;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fw_probe(backend: &str, ssh_port: u16, rules: Vec<FirewallRuleEntry>) -> HostProbeInfo {
        let mut p = crate::ops::probe::parse_probe_output(
            "",
            "10.0.0.10",
            ssh_port,
            "root",
            true,
            true,
        )
        .unwrap();
        p.ssh_port = ssh_port;
        p.firewall_type = backend.into();
        p.firewall_active = true;
        p.firewall_info = FirewallProbeInfo {
            backend: backend.into(),
            active: true,
            enabled_on_boot: true,
            default_incoming: "deny".into(),
            default_outgoing: "allow".into(),
            default_zone: String::new(),
            available_zones: vec![],
            rules,
            listening_ports: vec![],
        };
        p
    }

    #[test]
    fn test_ufw_delete_runs_before_ssh_guard_and_rollback_watchdog() {
        let probe = make_fw_probe(
            "ufw",
            2222,
            vec![
                FirewallRuleEntry {
                    id: "ufw:num:2".into(),
                    backend: "ufw".into(),
                    action: "ALLOW".into(),
                    protocol: "tcp".into(),
                    port_or_service: "80".into(),
                    source: "Anywhere".into(),
                    direction: "IN".into(),
                    zone_or_chain: "ufw".into(),
                    comment: String::new(),
                    raw_spec: "2".into(),
                    is_ssh_protected: false,
                },
                FirewallRuleEntry {
                    id: "ufw:num:3".into(),
                    backend: "ufw".into(),
                    action: "ALLOW".into(),
                    protocol: "tcp".into(),
                    port_or_service: "443".into(),
                    source: "Anywhere".into(),
                    direction: "IN".into(),
                    zone_or_chain: "ufw".into(),
                    comment: String::new(),
                    raw_spec: "3".into(),
                    is_ssh_protected: false,
                },
            ],
        );
        let req = FirewallConfigReq {
            service_action: "enable".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "deny".into(),
            default_outgoing_policy: "allow".into(),
            target_zone: String::new(),
            add_rules: vec![],
            remove_rule_ids: vec!["ufw:num:2".into(), "ufw:num:3".into()],
            rollback_timeout_secs: 60,
        };
        let script = build_firewall_mgmt_script(&probe, &req).unwrap();
        let pos3 = script.find("delete 3").unwrap();
        let pos2 = script.find("delete 2").unwrap();
        let pos_guard = script.find("ufw allow 2222/tcp").unwrap();
        assert!(pos3 < pos2 && pos2 < pos_guard, "deletions must precede ssh guard to prevent index shift");
        assert!(script.contains("/run/linux-init-fw-watchdog.pid"));
        assert!(script.contains("/run/linux-init-confirm.ok"));
    }

    #[test]
    fn test_nftables_uses_dedicated_table_without_flush_ruleset() {
        let probe = make_fw_probe("nftables", 22, vec![]);
        let req = FirewallConfigReq {
            service_action: "enable".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "deny".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: String::new(),
            add_rules: vec![FirewallRuleSpec {
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "8443".into(),
                source: "10.0.0.0/8".into(),
                direction: "in".into(),
                zone: String::new(),
                comment: String::new(),
            }],
            remove_rule_ids: vec![],
            rollback_timeout_secs: 60,
        };
        let script = build_firewall_mgmt_script(&probe, &req).unwrap();
        assert!(script.contains("table inet linux_init_fw"));
        assert!(script.contains("nft add rule inet linux_init_fw input ip saddr 10.0.0.0/8 tcp dport 8443 accept"));
        assert!(script.contains("/etc/nftables.d/99-linux-init-fw.nft"));
        assert!(!script.contains("flush ruleset"), "must never flush ruleset and destroy Docker/K8s tables");
    }

    #[test]
    fn test_iptables_protects_ipv6_ssh_and_routes_v6_source_to_ip6tables() {
        let probe = make_fw_probe("iptables", 2222, vec![]);
        let req = FirewallConfigReq {
            service_action: "enable".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "deny".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: String::new(),
            add_rules: vec![FirewallRuleSpec {
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "443".into(),
                source: "2001:db8::/32".into(),
                direction: "in".into(),
                zone: String::new(),
                comment: String::new(),
            }],
            remove_rule_ids: vec![],
            rollback_timeout_secs: 60,
        };
        let script = build_firewall_mgmt_script(&probe, &req).unwrap();
        assert!(script.contains("IS_IPV6_SSH=1"));
        assert!(script.contains("ip6tables -I INPUT -p tcp --dport 2222 -j ACCEPT"));
        assert!(script.contains("ip6tables -A INPUT -p tcp --dport 443 -s 2001:db8::/32 -j ACCEPT"));
        assert!(script.contains("ip6tables-restore < /run/linux-init-fw-bak/ip6tables.v6"));
        // [Run-P0-2] & [Run-P1-4] setsid 优先 + </dev/null + iptables 空表复位 ACCEPT + 还原持久化文件
        assert!(script.contains("setsid sh /tmp/linux-init-fw-watchdog.sh </dev/null >/dev/null 2>&1 &"));
        assert!(script.contains("iptables -P INPUT ACCEPT"));
        assert!(script.contains("ip6tables -P INPUT ACCEPT"));
        assert!(script.contains("/run/linux-init-fw-bak/persist"));
    }

    #[test]
    fn test_openwrt_uci_delete_whitelist_and_quoting() {
        let bad_probe = make_fw_probe(
            "fw4/uci",
            22,
            vec![FirewallRuleEntry {
                id: "uci:evil".into(),
                backend: "fw4/uci".into(),
                action: "ALLOW".into(),
                protocol: "tcp".into(),
                port_or_service: "8080".into(),
                source: "Anywhere".into(),
                direction: "IN".into(),
                zone_or_chain: "wan".into(),
                comment: String::new(),
                raw_spec: "@rule[0]; rm -rf /".into(),
                is_ssh_protected: false,
            }],
        );
        let bad_req = FirewallConfigReq {
            service_action: "keep".into(),
            auto_install_if_missing: false,
            default_incoming_policy: "keep".into(),
            default_outgoing_policy: "keep".into(),
            target_zone: String::new(),
            add_rules: vec![],
            remove_rule_ids: vec!["uci:evil".into()],
            rollback_timeout_secs: 0,
        };
        assert!(build_firewall_mgmt_script(&bad_probe, &bad_req).is_err());

        let ok_probe = make_fw_probe(
            "fw4/uci",
            22,
            vec![
                FirewallRuleEntry {
                    id: "uci:@rule[1]".into(),
                    backend: "fw4/uci".into(),
                    action: "ALLOW".into(),
                    protocol: "tcp".into(),
                    port_or_service: "8080".into(),
                    source: "Anywhere".into(),
                    direction: "IN".into(),
                    zone_or_chain: "wan".into(),
                    comment: String::new(),
                    raw_spec: "@rule[1]".into(),
                    is_ssh_protected: false,
                },
                FirewallRuleEntry {
                    id: "uci:@rule[3]".into(),
                    backend: "fw4/uci".into(),
                    action: "ALLOW".into(),
                    protocol: "tcp".into(),
                    port_or_service: "8443".into(),
                    source: "Anywhere".into(),
                    direction: "IN".into(),
                    zone_or_chain: "wan".into(),
                    comment: String::new(),
                    raw_spec: "@rule[3]".into(),
                    is_ssh_protected: false,
                },
            ],
        );
        let ok_req = FirewallConfigReq {
            remove_rule_ids: vec!["uci:@rule[1]".into(), "uci:@rule[3]".into()],
            ..bad_req
        };
        let sh = build_firewall_mgmt_script(&ok_probe, &ok_req).unwrap();
        let pos3 = sh.find("uci delete 'firewall.@rule[3]'").unwrap();
        let pos1 = sh.find("uci delete 'firewall.@rule[1]'").unwrap();
        assert!(pos3 < pos1, "UCI @rule[N] deletions must be descending");
    }
}
