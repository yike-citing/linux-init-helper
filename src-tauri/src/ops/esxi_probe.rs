use crate::models::{
    DistroFamily, EsxiAccountEntry, EsxiDatastoreEntry, EsxiDiskEntry, EsxiFirewallRulesetEntry,
    EsxiPortGroupEntry, EsxiProbeInfo, EsxiVibEntry, EsxiVmknicEntry, EsxiVmnicEntry,
    EsxiVswitchEntry, FirewallProbeInfo, FirewallRuleEntry, HostProbeInfo, NetworkManagerKind,
    NicInfo, OsFamily, SystemUserInfo,
};
use crate::ssh::ActiveSshSession;
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const ESXI_JSON_START: &str = "===ESXI_JSON_START===";
pub const ESXI_JSON_END: &str = "===ESXI_JSON_END===";

/// VMware ESXi 7/8 只读系统全维度画像采集脚本：
/// 彻底废除脆弱的 awk 空格分词与 ESXi 不存在的非标准输出格式，改用 ESXi 内置 Python 3
/// 统一封装 `esxcli_csv(subcmd)`（`esxcli --formatter=csv` + `csv.DictReader`，单值命令采用普通文本）
/// 输出严格结构化 JSON，精准保留含空格端口组/Datastore 名，汇总全部 DNS 服务器行，
/// 并通过 `vmkfstools -P /bootbank`、`/altbootbank`、`/vmfs/volumes/OSDATA-*` 反查底层物理磁盘设备 ID 实现系统盘硬件硬锁。
pub const ESXI_PROBE_SH: &str = r##"
PY_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="python"
fi
if [ -z "$PY_BIN" ]; then
  echo "ERROR: ESXi 缺少 python3/python 运行时" >&2
  exit 1
fi
"$PY_BIN" - << 'ESXI_PROBE_PYEOF'
import csv
import glob
import io
import json
import os
import re
import subprocess

def run_cmd(args, timeout=15):
    try:
        p = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=timeout,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except Exception:
        return -1, "", ""

def esxcli_csv(subcmd, timeout=20):
    rc, out, _ = run_cmd(["esxcli", "--formatter=csv"] + subcmd, timeout=timeout)
    if rc != 0 or not out.strip():
        return []
    try:
        rows = []
        for r in csv.DictReader(io.StringIO(out.strip())):
            clean = {}
            for k, v in r.items():
                if k is None:
                    continue
                ks = k.strip()
                if not ks:
                    continue
                clean[ks] = v.strip() if isinstance(v, str) else v
            if clean:
                rows.append(clean)
        return rows
    except Exception:
        return []

def as_dict(rows):
    if isinstance(rows, dict):
        return rows
    if isinstance(rows, list) and rows and isinstance(rows[0], dict):
        return rows[0]
    return {}

def collect_field(rows, keys):
    out = []
    seen = set()
    for r in rows:
        if not isinstance(r, dict):
            continue
        for k in keys:
            v = r.get(k)
            if v is None:
                continue
            for tok in re.split(r"[,;\s]+", str(v).strip()):
                tok = tok.strip()
                if tok and tok not in seen:
                    seen.add(tok)
                    out.append(tok)
            break
    return out

def strip_part_suffix(dev):
    d = (dev or "").strip()
    return re.sub(r":[0-9]+$", "", d)

def parse_sshd_config():
    port = 22
    pw_auth = None
    kbd_auth = None
    cr_auth = None
    path = "/etc/ssh/sshd_config"
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if re.match(r"^Match(\s|=)", line, re.IGNORECASE):
                        break
                    m = re.match(r"^([A-Za-z0-9_]+)[\s=]+(.+)$", line)
                    if not m:
                        continue
                    k = m.group(1).lower()
                    v = m.group(2).strip().split()[0].strip('"\'').lower()
                    if k == "port" and port == 22:
                        try:
                            port = int(v)
                        except Exception:
                            pass
                    elif k == "passwordauthentication" and pw_auth is None:
                        pw_auth = v
                    elif k == "kbdinteractiveauthentication" and kbd_auth is None:
                        kbd_auth = v
                    elif k == "challengeresponseauthentication" and cr_auth is None:
                        cr_auth = v
        except Exception:
            pass
    eff_pass = True
    if pw_auth == "no" and (kbd_auth is None or kbd_auth == "no") and (cr_auth is None or cr_auth == "no"):
        eff_pass = False
    elif pw_auth == "no" and kbd_auth is None and cr_auth is None:
        eff_pass = False
    return port, eff_pass

def adv_opt(path_opt):
    return as_dict(esxcli_csv(["system", "settings", "advanced", "list", "-o", path_opt]))

def chk_service(init_script, chk_name):
    rc, _, _ = run_cmd([init_script, "status"])
    running = (rc == 0)
    rc_p, out_p, _ = run_cmd(["chkconfig", "--list", chk_name])
    policy = "on" if (rc_p == 0 and "on" in out_p.lower()) else "off"
    return running, policy

_, ver_out, _ = run_cmd(["vmware", "-vl"])
ver_line = (ver_out.splitlines()[0].strip() if ver_out.strip() else "VMware ESXi")
_, arch_out, _ = run_cmd(["uname", "-m"])
_, kern_out, _ = run_cmd(["uname", "-r"])
_, host_out, _ = run_cmd(["hostname"])
_, time_out, _ = run_cmd(["date", "+%Y-%m-%d %H:%M:%S"])
_, uptime_out, _ = run_cmd(["uptime"])

mem_d = as_dict(esxcli_csv(["hardware", "memory", "get"]))
plat_d = as_dict(esxcli_csv(["hardware", "platform", "get"]))

ssh_port, ssh_pass = parse_sshd_config()
ssh_run, ssh_pol = chk_service("/etc/init.d/SSH", "TSM-SSH")
shell_run, shell_pol = chk_service("/etc/init.d/ESXShell", "TSM")
ntp_run, ntp_pol = chk_service("/etc/init.d/ntpd", "ntpd")

sup_d = adv_opt("/UserVars/SuppressShellWarning")
to_d = adv_opt("/UserVars/ESXiShellInteractiveTimeOut")
lf_d = adv_opt("/Security/AccountLockFailures")
ul_d = adv_opt("/Security/AccountUnlockTime")
pq_d = adv_opt("/Security/PasswordQualityControl")

lockdown = "lockdownDisabled"
for vcmd in (["vim-cmd", "-U", "dcui", "hostsvc/hostsummary"], ["vim-cmd", "hostsvc/hostsummary"]):
    rc_l, out_l, _ = run_cmd(vcmd)
    if rc_l == 0 and out_l:
        m = re.search(r"lockdownMode\s*=\s*\"?([A-Za-z0-9_]+)\"?", out_l)
        if m:
            lockdown = m.group(1)
            break

ntp_rows = esxcli_csv(["system", "ntp", "get"])
ntp_servers = collect_field(ntp_rows, ("Servers", "NTPServers", "NTP Servers"))
fw_d = as_dict(esxcli_csv(["network", "firewall", "get"]))

# 单值标量命令直接读取标准文本（避免 --formatter=csv 在无列头单值命令上解析异常）
acceptance = ""
rc_a, acc_txt, _ = run_cmd(["esxcli", "software", "acceptance", "get"])
if rc_a == 0 and acc_txt.strip():
    first_ln = acc_txt.strip().splitlines()[0].strip()
    acceptance = re.sub(r"^[A-Za-z ]+:\s*", "", first_ln).strip()

# Accounts & RBAC permissions
acct_list = esxcli_csv(["system", "account", "list"])
perms = {}
_, perm_out, _ = run_cmd(["vim-cmd", "vimsvc/auth/permissions"])
if perm_out:
    cur_p = ""
    cur_r = ""
    for line in perm_out.splitlines():
        mp = re.search(r"principal\s*=\s*\"([^\"]+)\"", line)
        if mp:
            cur_p = mp.group(1)
        mr = re.search(r"roleId\s*=\s*(-?\d+)", line)
        if mr:
            cur_r = mr.group(1)
        if "propagated" in line and cur_p:
            perms[cur_p] = cur_r
            cur_p = ""
            cur_r = ""

vmnics = esxcli_csv(["network", "nic", "list"])
vswitches = esxcli_csv(["network", "vswitch", "standard", "list"])
portgroups = esxcli_csv(["network", "vswitch", "standard", "portgroup", "list"])
vmk_ifaces = esxcli_csv(["network", "ip", "interface", "list"])
vmk_ipv4 = esxcli_csv(["network", "ip", "interface", "ipv4", "get"])
routes = esxcli_csv(["network", "ip", "route", "ipv4", "list"])
dns_servers = collect_field(
    esxcli_csv(["network", "ip", "dns", "server", "list"]),
    ("DNSServers", "DNS Servers", "Server"),
)

def_gw = ""
for r in routes:
    if str(r.get("Network", "")).strip().lower() == "default":
        def_gw = str(r.get("Gateway", "")).strip()
        break

filesystems = esxcli_csv(["storage", "filesystem", "list"])
devices = esxcli_csv(["storage", "core", "device", "list"])
extents = esxcli_csv(["storage", "vmfs", "extent", "list"])
boot_d = as_dict(esxcli_csv(["system", "boot", "device", "get"]))

# Hardware hard-lock for system boot disk:
# Trace /bootbank, /altbootbank, /vmfs/volumes/OSDATA-*, /vmfs/volumes/BOOTBANK* via vmkfstools -P
sys_dev_ids = set()
dev_token_re = re.compile(r"\b((?:naa|mpx|t10|eui|nvme)\.[A-Za-z0-9_.:-]+)")
probe_paths = ["/bootbank", "/altbootbank"]
probe_paths.extend(glob.glob("/vmfs/volumes/OSDATA-*"))
probe_paths.extend(glob.glob("/vmfs/volumes/BOOTBANK*"))
for p in probe_paths:
    if os.path.exists(p):
        rc_v, out_v, _ = run_cmd(["vmkfstools", "-P", p])
        if rc_v == 0 and out_v:
            for tok in dev_token_re.findall(out_v):
                base_dev = strip_part_suffix(tok)
                if base_dev:
                    sys_dev_ids.add(base_dev)

boot_fs_uuid = str(boot_d.get("BootFilesystemUUID") or boot_d.get("Boot Filesystem UUID") or "").strip()
for fs_row in filesystems:
    vname = str(fs_row.get("VolumeName") or fs_row.get("Volume Name") or "").strip()
    fstype = str(fs_row.get("Type") or "").strip().upper()
    fuuid = str(fs_row.get("UUID") or "").strip()
    mp = str(fs_row.get("MountPoint") or fs_row.get("Mount Point") or "").strip()
    if (
        vname.upper().startswith("OSDATA")
        or vname.upper().startswith("BOOTBANK")
        or fstype == "VFAT"
        or (boot_fs_uuid and fuuid == boot_fs_uuid)
    ):
        for ext in extents:
            if str(ext.get("VolumeName") or ext.get("Volume Name") or "").strip() == vname:
                d = strip_part_suffix(str(ext.get("DeviceName") or ext.get("Device Name") or ""))
                if d:
                    sys_dev_ids.add(d)
        if mp and os.path.exists(mp):
            rc_v, out_v, _ = run_cmd(["vmkfstools", "-P", mp])
            if rc_v == 0 and out_v:
                for tok in dev_token_re.findall(out_v):
                    base_dev = strip_part_suffix(tok)
                    if base_dev:
                        sys_dev_ids.add(base_dev)

for dev in devices:
    dev_id = str(dev.get("Device") or "").strip()
    if not dev_id:
        continue
    is_boot_usb = dev.get("IsBootUSBDevice") if "IsBootUSBDevice" in dev else dev.get("Is Boot USB Device", "")
    if str(is_boot_usb).strip().lower() == "true" or is_boot_usb is True:
        sys_dev_ids.add(dev_id)

fw_rulesets = esxcli_csv(["network", "firewall", "ruleset", "list"])
fw_allowed = esxcli_csv(["network", "firewall", "ruleset", "allowedip", "list"])
vibs = esxcli_csv(["software", "vib", "list"])[:150]

local_sh = ""
if os.path.isfile("/etc/rc.local.d/local.sh"):
    try:
        with open("/etc/rc.local.d/local.sh", "r", encoding="utf-8", errors="ignore") as f:
            local_sh = f.read()
    except Exception:
        pass

payload = {
    "basic": {
        "ver": ver_line,
        "arch": arch_out.strip(),
        "kernel": kern_out.strip(),
        "hostname": host_out.strip(),
        "time": time_out.strip(),
        "uptime": uptime_out.strip(),
        "mem_bytes": mem_d.get("PhysicalMemory") or mem_d.get("Physical Memory") or 0,
        "hw_model": plat_d.get("ProductName") or plat_d.get("Product Name") or "",
        "hw_serial": plat_d.get("SerialNumber") or plat_d.get("Serial Number") or "",
        "hw_uuid": plat_d.get("UUID") or "",
    },
    "security": {
        "ssh_port": ssh_port,
        "ssh_pass": ssh_pass,
        "ssh_run": ssh_run,
        "ssh_pol": ssh_pol,
        "shell_run": shell_run,
        "shell_pol": shell_pol,
        "suppress_warn": sup_d.get("IntValue") if "IntValue" in sup_d else sup_d.get("Int Value", 0),
        "shell_timeout": to_d.get("IntValue") if "IntValue" in to_d else to_d.get("Int Value", 0),
        "lock_fail": lf_d.get("IntValue") if "IntValue" in lf_d else lf_d.get("Int Value", 5),
        "unlock_sec": ul_d.get("IntValue") if "IntValue" in ul_d else ul_d.get("Int Value", 900),
        "pw_quality": pq_d.get("StringValue") if "StringValue" in pq_d else pq_d.get("String Value", ""),
        "lockdown": lockdown,
        "ntp_servers": ntp_servers,
        "ntp_run": ntp_run,
        "ntp_pol": ntp_pol,
        "fw_enabled": fw_d.get("Enabled", True),
        "acceptance": acceptance,
    },
    "accounts": acct_list,
    "permissions": perms,
    "vmnics": vmnics,
    "vswitches": vswitches,
    "portgroups": portgroups,
    "vmk_ifaces": vmk_ifaces,
    "vmk_ipv4": vmk_ipv4,
    "default_gateway": def_gw,
    "dns_servers": dns_servers,
    "filesystems": filesystems,
    "devices": devices,
    "extents": extents,
    "system_device_ids": sorted(sys_dev_ids),
    "fw_rulesets": fw_rulesets,
    "fw_allowed": fw_allowed,
    "vibs": vibs,
    "local_sh": local_sh,
}

print("===ESXI_JSON_START===")
print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
print("===ESXI_JSON_END===")
ESXI_PROBE_PYEOF
"##;

/// 剥离 ESXi 分区尾缀（如 `naa.600508b1:7` -> `naa.600508b1`、`mpx.vmhba32:C0:T0:L0:5` -> `mpx.vmhba32:C0:T0:L0`），
/// 严防将 `:C0:T0:L0` 误截断！
pub fn strip_esxi_partition_suffix(dev: &str) -> String {
    let trimmed = dev.trim();
    if let Some((head, tail)) = trimmed.rsplit_once(':') {
        if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            return head.to_string();
        }
    }
    trimmed.to_string()
}

fn mask_to_prefix(mask: &str) -> u8 {
    let mut bits = 0u8;
    for oct in mask.trim().split('.') {
        if let Ok(v) = oct.parse::<u8>() {
            bits += v.count_ones() as u8;
        }
    }
    if bits == 0 {
        24
    } else {
        bits
    }
}

fn val_str(obj: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            match v {
                Value::String(s) => {
                    let t = s.trim();
                    if !t.is_empty() {
                        return t.to_string();
                    }
                }
                Value::Number(n) => return n.to_string(),
                Value::Bool(b) => return b.to_string(),
                _ => {}
            }
        }
    }
    String::new()
}

fn val_bool(obj: &Value, keys: &[&str], default: bool) -> bool {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            match v {
                Value::Bool(b) => return *b,
                Value::Number(n) => return n.as_i64().unwrap_or(0) != 0,
                Value::String(s) => {
                    let l = s.trim().to_ascii_lowercase();
                    if matches!(l.as_str(), "true" | "1" | "yes" | "up" | "on") {
                        return true;
                    }
                    if matches!(l.as_str(), "false" | "0" | "no" | "down" | "off") {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    default
}

fn val_u64(obj: &Value, keys: &[&str], default: u64) -> u64 {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            match v {
                Value::Number(n) => {
                    if let Some(u) = n.as_u64() {
                        return u;
                    }
                    if let Some(i) = n.as_i64() {
                        return i.max(0) as u64;
                    }
                    if let Some(f) = n.as_f64() {
                        return f.max(0.0) as u64;
                    }
                }
                Value::String(s) => {
                    if let Ok(u) = s.trim().parse::<u64>() {
                        return u;
                    }
                    if let Ok(f) = s.trim().parse::<f64>() {
                        return f.max(0.0) as u64;
                    }
                }
                _ => {}
            }
        }
    }
    default
}

fn val_str_list(v_opt: Option<&Value>) -> Vec<String> {
    let Some(v) = v_opt else {
        return Vec::new();
    };
    match v {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Value::String(s) => s
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_esxi_probe_json(
    json_str: &str,
    host: &str,
    port: u16,
    connected_user: &str,
    is_root: bool,
) -> Result<HostProbeInfo> {
    let root: Value = serde_json::from_str(json_str).context("解析 ESXi 结构化 JSON 探针输出失败")?;
    let basic = root.get("basic").unwrap_or(&Value::Null);
    let sec = root.get("security").unwrap_or(&Value::Null);

    let ver_line = {
        let s = val_str(basic, &["ver"]);
        if s.is_empty() {
            "VMware ESXi".to_string()
        } else {
            s
        }
    };
    let mem_bytes = val_u64(basic, &["mem_bytes"], 0);
    let mem_summary = if mem_bytes > 0 {
        format!("{:.1} GiB", (mem_bytes as f64) / 1073741824.0)
    } else {
        String::new()
    };

    // 1. 账号与 RBAC 角色
    let mut role_map: HashMap<String, String> = HashMap::new();
    if let Some(perms_obj) = root.get("permissions").and_then(|v| v.as_object()) {
        for (principal, rv) in perms_obj {
            let raw_r = match rv {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            let role = match raw_r.as_str() {
                "-1" => "Admin",
                "-2" => "ReadOnly",
                "-3" => "NoAccess",
                other if !other.is_empty() => other,
                _ => "NoAccess",
            };
            role_map.insert(principal.trim().to_string(), role.to_string());
        }
    }

    let mut accounts = Vec::new();
    if let Some(arr) = root.get("accounts").and_then(|v| v.as_array()) {
        for a in arr {
            let username = val_str(a, &["UserID", "User ID", "Name", "username"]);
            if username.is_empty() {
                continue;
            }
            let description = val_str(a, &["Description", "description"]);
            let role = if username == "root" {
                "Admin".to_string()
            } else {
                role_map
                    .get(&username)
                    .cloned()
                    .unwrap_or_else(|| "NoAccess".to_string())
            };
            accounts.push(EsxiAccountEntry {
                is_current_login: username == connected_user,
                username,
                description,
                role,
            });
        }
    }

    let sys_users: Vec<SystemUserInfo> = accounts
        .iter()
        .enumerate()
        .map(|(i, a)| SystemUserInfo {
            username: a.username.clone(),
            uid: if a.username == "root" { 0 } else { 1000 + i as u32 },
            gid: 0,
            primary_group: a.role.clone(),
            groups: vec![a.role.clone()],
            home: format!("/etc/ssh/keys-{}", a.username),
            shell: "/bin/sh".into(),
            is_sudoer: a.role == "Admin",
            locked: false,
            is_current_login: a.is_current_login,
        })
        .collect();

    // 2. 物理网口 vmnics（精准解析 AdminStatus/LinkStatus/Speed/Duplex/MAC/MTU）
    let mut vmnics = Vec::new();
    if let Some(arr) = root.get("vmnics").and_then(|v| v.as_array()) {
        for n in arr {
            let name = val_str(n, &["Name", "name"]);
            if name.is_empty() {
                continue;
            }
            let link_raw = val_str(n, &["LinkStatus", "Link Status", "Link"]);
            let admin_raw = val_str(n, &["AdminStatus", "Admin Status"]);
            let link_up = if !link_raw.is_empty() {
                link_raw.eq_ignore_ascii_case("Up")
            } else {
                admin_raw.eq_ignore_ascii_case("Up")
            };
            let speed_mbps = val_u64(n, &["Speed", "speed"], 0) as u32;
            let mtu = val_u64(n, &["MTU", "mtu"], 1500) as u32;
            vmnics.push(EsxiVmnicEntry {
                name,
                driver: val_str(n, &["Driver", "driver"]),
                mac: val_str(n, &["MACAddress", "MAC Address", "MAC"]),
                link_up,
                speed_mbps,
                mtu: if mtu == 0 { 1500 } else { mtu },
            });
        }
    }

    // 3. 虚拟交换机与含空格端口组（100% 保留 "Management Network"、"VM Network" 等）
    let mut portgroups_by_vs: HashMap<String, Vec<EsxiPortGroupEntry>> = HashMap::new();
    let mut pg_vlan_map: HashMap<String, u16> = HashMap::new();
    if let Some(arr) = root.get("portgroups").and_then(|v| v.as_array()) {
        for p in arr {
            let name = val_str(p, &["Name", "Portgroup", "name"]);
            if name.is_empty() {
                continue;
            }
            let vswitch = val_str(p, &["VirtualSwitch", "Virtual Switch", "vswitch"]);
            let vlan_id = val_u64(p, &["VLANID", "VLAN ID", "vlan_id"], 0) as u16;
            let active_clients = val_u64(p, &["ActiveClients", "Active Clients", "active_clients"], 0) as u32;
            pg_vlan_map.insert(name.clone(), vlan_id);
            portgroups_by_vs
                .entry(vswitch.clone())
                .or_default()
                .push(EsxiPortGroupEntry {
                    name,
                    vswitch,
                    vlan_id,
                    active_clients,
                });
        }
    }

    let mut vswitches = Vec::new();
    if let Some(arr) = root.get("vswitches").and_then(|v| v.as_array()) {
        for vs in arr {
            let name = val_str(vs, &["Name", "name"]);
            if name.is_empty() {
                continue;
            }
            let mtu = val_u64(vs, &["MTU", "mtu"], 1500) as u32;
            let uplinks = val_str_list(vs.get("Uplinks").or_else(|| vs.get("uplinks")));
            let portgroups = portgroups_by_vs.remove(&name).unwrap_or_default();
            vswitches.push(EsxiVswitchEntry {
                name,
                uplinks,
                mtu: if mtu == 0 { 1500 } else { mtu },
                portgroups,
            });
        }
    }

    // 4. VMkernel 接口 vmk0..（精准识别 DHCP vs STATIC，绝不误取 Gateway 列）
    let def_gw = val_str(&root, &["default_gateway"]);
    let dns_list = val_str_list(root.get("dns_servers"));
    let mut vmk_macs: HashMap<String, String> = HashMap::new();
    let mut vmk_pgs: HashMap<String, String> = HashMap::new();
    if let Some(arr) = root.get("vmk_ifaces").and_then(|v| v.as_array()) {
        for iface in arr {
            let name = val_str(iface, &["Name", "name"]);
            if name.is_empty() {
                continue;
            }
            let mac = val_str(iface, &["MACAddress", "MAC Address", "MAC"]);
            let pg = val_str(iface, &["Portgroup", "Portgroup Name", "portgroup"]);
            if !mac.is_empty() {
                vmk_macs.insert(name.clone(), mac);
            }
            if !pg.is_empty() {
                vmk_pgs.insert(name, pg);
            }
        }
    }

    let mut vmknics = Vec::new();
    if let Some(arr) = root.get("vmk_ipv4").and_then(|v| v.as_array()) {
        for v4 in arr {
            let name = val_str(v4, &["Name", "Interface", "name"]);
            if name.is_empty() {
                continue;
            }
            let ip = val_str(v4, &["IPv4Address", "IPv4 Address", "IP"]);
            let mask = val_str(v4, &["IPv4Netmask", "IPv4 Netmask", "Netmask"]);
            let addr_type = val_str(v4, &["AddressType", "Address Type", "Type"]);
            let row_gw = val_str(v4, &["Gateway", "gateway"]);
            let is_dhcp = addr_type.eq_ignore_ascii_case("DHCP");
            let pg = vmk_pgs.get(&name).cloned().unwrap_or_default();
            let vlan = pg_vlan_map.get(&pg).copied().unwrap_or(0);
            let mac = vmk_macs.get(&name).cloned().unwrap_or_default();
            let eff_gw = if !row_gw.is_empty() && row_gw != "0.0.0.0" {
                row_gw
            } else if name == "vmk0" {
                def_gw.clone()
            } else {
                String::new()
            };
            vmknics.push(EsxiVmknicEntry {
                name: name.clone(),
                portgroup: pg,
                ipv4_cidr: if ip.is_empty() || ip == "0.0.0.0" {
                    String::new()
                } else {
                    format!("{}/{}", ip, mask_to_prefix(&mask))
                },
                gateway: eff_gw,
                is_dhcp,
                vlan_id: vlan,
                mac,
            });
        }
    }

    let nics: Vec<NicInfo> = vmknics
        .iter()
        .map(|v| NicInfo {
            name: v.name.clone(),
            mac: v.mac.clone(),
            state: "UP".to_string(),
            ipv4_cidr: v.ipv4_cidr.clone(),
            gateway: v.gateway.clone(),
            dns: dns_list.clone(),
            connection_name: v.portgroup.clone(),
            is_primary: v.name == "vmk0",
            is_dhcp: v.is_dhcp,
        })
        .collect();

    // 5. Datastore（支持含空格名称）与系统引导盘真实硬件硬锁
    let mut extent_dev_by_ds: HashMap<String, String> = HashMap::new();
    let mut ds_by_dev: HashMap<String, String> = HashMap::new();
    if let Some(arr) = root.get("extents").and_then(|v| v.as_array()) {
        for ext in arr {
            let vol = val_str(ext, &["VolumeName", "Volume Name"]);
            let dev_raw = val_str(ext, &["DeviceName", "Device Name"]);
            if !vol.is_empty() && !dev_raw.is_empty() {
                let base_dev = strip_esxi_partition_suffix(&dev_raw);
                extent_dev_by_ds.insert(vol.clone(), base_dev.clone());
                ds_by_dev.insert(base_dev, vol);
            }
        }
    }

    let mut sys_devs: HashSet<String> = val_str_list(root.get("system_device_ids"))
        .into_iter()
        .map(|d| strip_esxi_partition_suffix(&d))
        .filter(|d| !d.is_empty())
        .collect();

    let mut datastores = Vec::new();
    if let Some(arr) = root.get("filesystems").and_then(|v| v.as_array()) {
        for fs_row in arr {
            let vol_name = val_str(fs_row, &["VolumeName", "Volume Name"]);
            let fs_type = val_str(fs_row, &["Type", "type"]);
            let uuid = val_str(fs_row, &["UUID", "uuid"]);
            let cap = val_u64(fs_row, &["Size", "size"], 0);
            let free = val_u64(fs_row, &["Free", "free"], 0);
            if vol_name.is_empty() {
                continue;
            }
            let vol_up = vol_name.to_ascii_uppercase();
            if vol_up.starts_with("OSDATA")
                || vol_up.starts_with("BOOTBANK")
                || fs_type.eq_ignore_ascii_case("vfat")
            {
                if let Some(d) = extent_dev_by_ds.get(&vol_name) {
                    sys_devs.insert(d.clone());
                }
                continue;
            }
            if fs_type.to_ascii_uppercase().starts_with("VMFS") {
                let dev = extent_dev_by_ds.get(&vol_name).cloned().unwrap_or_default();
                datastores.push(EsxiDatastoreEntry {
                    is_default_datastore1: vol_name == "datastore1",
                    name: vol_name,
                    uuid,
                    fs_type,
                    capacity_bytes: cap,
                    free_bytes: free,
                    device_id: dev,
                });
            }
        }
    }

    let mut disks = Vec::new();
    if let Some(arr) = root.get("devices").and_then(|v| v.as_array()) {
        for dk in arr {
            let dev_id = val_str(dk, &["Device", "device"]);
            if dev_id.is_empty() {
                continue;
            }
            let sz_mb = val_u64(dk, &["Size", "size"], 0);
            let is_ssd = val_bool(dk, &["IsSSD", "Is SSD"], false);
            let is_boot_usb = val_bool(dk, &["IsBootUSBDevice", "Is Boot USB Device"], false);
            let display_name = val_str(dk, &["DisplayName", "Display Name"]);
            let ds_name = ds_by_dev.get(&dev_id).cloned().unwrap_or_default();
            let has_vmfs = !ds_name.is_empty();
            // 优先基于硬件底层设备 ID（/bootbank, /altbootbank, OSDATA-*, IsBootUSBDevice）锁定系统盘
            let is_sys = sys_devs.contains(&dev_id) || is_boot_usb;
            disks.push(EsxiDiskEntry {
                device_id: dev_id,
                display_name,
                size_bytes: sz_mb.saturating_mul(1024 * 1024),
                is_ssd,
                is_system_disk: is_sys,
                has_vmfs,
                datastore_name: ds_name,
            });
        }
    }

    // 6. 防火墙 Rulesets 与白名单
    let mut allowed_map: HashMap<String, (bool, Vec<String>)> = HashMap::new();
    if let Some(arr) = root.get("fw_allowed").and_then(|v| v.as_array()) {
        for row in arr {
            let id = val_str(row, &["Ruleset", "Name"]);
            if id.is_empty() {
                continue;
            }
            let ips = val_str_list(
                row.get("AllowedIPAddresses")
                    .or_else(|| row.get("Allowed IP Addresses")),
            );
            let all_ip = ips.iter().any(|x| x.eq_ignore_ascii_case("All"));
            let entry = allowed_map.entry(id).or_insert((false, Vec::new()));
            if all_ip {
                entry.0 = true;
                entry.1.clear();
            } else if !entry.0 {
                for ip in ips {
                    if !entry.1.contains(&ip) {
                        entry.1.push(ip);
                    }
                }
            }
        }
    }

    let mut rulesets = Vec::new();
    if let Some(arr) = root.get("fw_rulesets").and_then(|v| v.as_array()) {
        for row in arr {
            let id = val_str(row, &["Name", "Ruleset"]);
            if id.is_empty() {
                continue;
            }
            let enabled = val_bool(row, &["Enabled"], false);
            let (allowed_all_ip, allowed_ips) = allowed_map
                .remove(&id)
                .unwrap_or((true, Vec::new()));
            let is_ssh = id == "sshServer";
            rulesets.push(EsxiFirewallRulesetEntry {
                id,
                enabled,
                allowed_all_ip,
                allowed_ips,
                is_ssh_protected: is_ssh,
            });
        }
    }

    let fw_enabled = val_bool(sec, &["fw_enabled"], true);
    let fw_rules: Vec<FirewallRuleEntry> = rulesets
        .iter()
        .filter(|r| r.enabled)
        .map(|r| FirewallRuleEntry {
            id: r.id.clone(),
            backend: "esxi_ruleset".into(),
            action: "ALLOW".into(),
            protocol: "ruleset".into(),
            port_or_service: r.id.clone(),
            source: if r.allowed_all_ip {
                "All".into()
            } else {
                r.allowed_ips.join(", ")
            },
            direction: "IN".into(),
            zone_or_chain: "ESXi".into(),
            comment: if r.is_ssh_protected {
                "SSH 管理保护".into()
            } else {
                String::new()
            },
            raw_spec: r.id.clone(),
            is_ssh_protected: r.is_ssh_protected,
        })
        .collect();

    // 7. VIBs
    let mut vibs = Vec::new();
    if let Some(arr) = root.get("vibs").and_then(|v| v.as_array()) {
        for row in arr {
            let name = val_str(row, &["Name", "name"]);
            if name.is_empty() {
                continue;
            }
            vibs.push(EsxiVibEntry {
                name,
                version: val_str(row, &["Version", "version"]),
                vendor: val_str(row, &["Vendor", "vendor"]),
                acceptance_level: val_str(row, &["AcceptanceLevel", "Acceptance Level"]),
                install_date: val_str(row, &["InstallDate", "Install Date"]),
            });
        }
    }

    let local_sh_content = val_str(&root, &["local_sh"]);
    let ntp_servers = val_str_list(sec.get("ntp_servers"));
    let kernel_ver = val_str(basic, &["kernel"]);
    let hw_model = val_str(basic, &["hw_model"]);
    let hw_serial = val_str(basic, &["hw_serial"]);
    let hw_uuid = val_str(basic, &["hw_uuid"]);
    let arch = {
        let a = val_str(basic, &["arch"]);
        if a.is_empty() { "x86_64".to_string() } else { a }
    };
    let hostname = val_str(basic, &["hostname"]);
    let sys_time = val_str(basic, &["time"]);
    let uptime = val_str(basic, &["uptime"]);

    let esxi_info = EsxiProbeInfo {
        version: ver_line.clone(),
        build: kernel_ver.clone(),
        lockdown_mode: {
            let l = val_str(sec, &["lockdown"]);
            if l.is_empty() { "lockdownDisabled".into() } else { l }
        },
        ssh_service_running: val_bool(sec, &["ssh_run"], true),
        ssh_service_policy: {
            let p = val_str(sec, &["ssh_pol"]);
            if p.is_empty() { "on".into() } else { p }
        },
        shell_service_running: val_bool(sec, &["shell_run"], false),
        shell_service_policy: {
            let p = val_str(sec, &["shell_pol"]);
            if p.is_empty() { "off".into() } else { p }
        },
        suppress_shell_warning: val_bool(sec, &["suppress_warn"], false),
        shell_timeout_sec: val_u64(sec, &["shell_timeout"], 0) as u32,
        account_lock_failures: val_u64(sec, &["lock_fail"], 5) as u32,
        account_unlock_time_sec: val_u64(sec, &["unlock_sec"], 900) as u32,
        password_quality_control: val_str(sec, &["pw_quality"]),
        ntp_servers,
        ntp_service_running: val_bool(sec, &["ntp_run"], false),
        ntp_service_policy: {
            let p = val_str(sec, &["ntp_pol"]);
            if p.is_empty() { "off".into() } else { p }
        },
        firewall_enabled: fw_enabled,
        acceptance_level: val_str(sec, &["acceptance"]),
        local_sh_content,
        accounts,
        vmnics,
        vswitches,
        vmknics,
        disks,
        datastores,
        rulesets,
        vibs,
    };

    let ssh_port = val_u64(sec, &["ssh_port"], port as u64) as u16;
    let ssh_password_auth = val_bool(sec, &["ssh_pass"], true);

    Ok(HostProbeInfo {
        connected_host: host.to_string(),
        connected_port: port,
        connected_user: connected_user.to_string(),
        is_root,
        can_sudo: is_root,
        os_id: "esxi".to_string(),
        os_pretty_name: ver_line,
        version_id: kernel_ver,
        version_codename: String::new(),
        is_armbian: false,
        is_raspbian: false,
        distro_family: DistroFamily::Other,
        arch,
        kernel: "VMkernel".to_string(),
        hostname,
        machine_id: hw_uuid.clone(),
        timezone: "UTC".to_string(),
        system_time: sys_time,
        uptime,
        memory_summary: mem_summary,
        swap_total_mb: 0,
        network_manager: NetworkManagerKind::Unknown,
        nics,
        ssh_port: if ssh_port == 0 { port } else { ssh_port },
        ssh_password_auth,
        ssh_pubkey_auth: true,
        ssh_permit_root: "yes".into(),
        mdns_installed: false,
        mdns_active: false,
        firewall_type: "esxi_ruleset".to_string(),
        firewall_active: fw_enabled,
        firewall_info: FirewallProbeInfo {
            backend: "esxi_ruleset".to_string(),
            active: fw_enabled,
            enabled_on_boot: fw_enabled,
            default_incoming: "drop".into(),
            default_outgoing: "allow".into(),
            default_zone: "ESXi".into(),
            available_zones: vec!["ESXi".into()],
            rules: fw_rules,
            listening_ports: vec![],
        },
        selinux_mode: "N/A".into(),
        current_mirror_summary: "ESXi VIB".into(),
        users: sys_users,
        soc_vendor: String::new(),
        board_model: hw_model.clone(),
        soc_temp_c: None,
        pkg_manager: "esxcli_vib".into(),
        init_system: "esxi_local_sh".into(),
        ssh_server: "openssh".into(),
        is_busybox: true,
        is_jetson: false,
        is_openwrt: false,
        rootfs_readonly: true,
        root_disk_type: "VMFS-6".into(),
        time_sync_svc: "ntpd".into(),
        privilege_tool: "esxi_rbac".into(),
        sshd_has_include_dir: false,
        netplan_renderer: String::new(),
        apt_deb822: false,
        resolved_active: false,
        boot_info: Default::default(),
        storage_info: Default::default(),
        ubuntu_codename: String::new(),
        installed_packages: vec![],
        installed_pkg_count: esxi_info.vibs.len(),
        is_live_installer: false,
        discovered_vlans: vec![],
        embedded_isos: vec![],
        mounted_iso: None,
        product_serial: hw_serial,
        system_uuid: hw_uuid,
        hardware_model: hw_model,
        boot_firmware: "UEFI".into(),
        primary_nic_speed_mbps: esxi_info.vmnics.iter().find(|v| v.link_up).map(|v| v.speed_mbps),
        os_family: OsFamily::Esxi,
        windows_info: None,
        esxi_info: Some(esxi_info),
    })
}

/// 兼容历史分段文本格式兜底解析（供旧版快照及遗留测试无缝兼容）
fn parse_esxi_probe_legacy(
    raw: &str,
    host: &str,
    port: u16,
    connected_user: &str,
    is_root: bool,
) -> Result<HostProbeInfo> {
    let mut sections: HashMap<String, Vec<&str>> = HashMap::new();
    let mut cur = String::new();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("===ESXI:") {
            if let Some(name) = rest.strip_suffix("===") {
                cur = name.to_string();
                sections.entry(cur.clone()).or_default();
                continue;
            }
        }
        if !cur.is_empty() {
            sections.entry(cur.clone()).or_default().push(line);
        }
    }

    let parse_kv = |sec: &str| -> HashMap<String, String> {
        let mut m = HashMap::new();
        if let Some(lines) = sections.get(sec) {
            for l in lines {
                if let Some((k, v)) = l.split_once('=') {
                    m.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }
        m
    };

    let basic = parse_kv("BASIC");
    let sec = parse_kv("SECURITY");
    let vmk_kv = parse_kv("VMKNICS");

    let ver_line = basic.get("VER").cloned().unwrap_or_else(|| "VMware ESXi".into());
    let mem_bytes: u64 = basic.get("MEM_BYTES").and_then(|s| s.parse().ok()).unwrap_or(0);
    let mem_summary = if mem_bytes > 0 {
        format!("{:.1} GiB", (mem_bytes as f64) / 1073741824.0)
    } else {
        String::new()
    };

    let mut role_map: HashMap<String, String> = HashMap::new();
    let mut raw_accounts: Vec<(String, String)> = Vec::new();
    if let Some(lines) = sections.get("ACCOUNTS") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("ACCT|") {
                let p: Vec<&str> = rest.split('|').collect();
                if !p.is_empty() && !p[0].trim().is_empty() {
                    raw_accounts.push((
                        p[0].trim().to_string(),
                        p.get(1).copied().unwrap_or("").trim().to_string(),
                    ));
                }
            } else if let Some(rest) = l.strip_prefix("PERM|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 2 {
                    let role = match p[1].trim() {
                        "-1" => "Admin",
                        "-2" => "ReadOnly",
                        "-3" => "NoAccess",
                        other => other,
                    };
                    role_map.insert(p[0].trim().to_string(), role.to_string());
                }
            }
        }
    }
    let accounts: Vec<EsxiAccountEntry> = raw_accounts
        .into_iter()
        .map(|(username, description)| {
            let role = if username == "root" {
                "Admin".to_string()
            } else {
                role_map
                    .get(&username)
                    .cloned()
                    .unwrap_or_else(|| "NoAccess".to_string())
            };
            EsxiAccountEntry {
                is_current_login: username == connected_user,
                username,
                description,
                role,
            }
        })
        .collect();

    let sys_users: Vec<SystemUserInfo> = accounts
        .iter()
        .enumerate()
        .map(|(i, a)| SystemUserInfo {
            username: a.username.clone(),
            uid: if a.username == "root" { 0 } else { 1000 + i as u32 },
            gid: 0,
            primary_group: a.role.clone(),
            groups: vec![a.role.clone()],
            home: format!("/etc/ssh/keys-{}", a.username),
            shell: "/bin/sh".into(),
            is_sudoer: a.role == "Admin",
            locked: false,
            is_current_login: a.is_current_login,
        })
        .collect();

    let mut vmnics = Vec::new();
    if let Some(lines) = sections.get("VMNICS") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("VMNIC|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 6 {
                    vmnics.push(EsxiVmnicEntry {
                        name: p[0].trim().to_string(),
                        driver: p[1].trim().to_string(),
                        link_up: p[2].trim().eq_ignore_ascii_case("Up"),
                        speed_mbps: p[3].trim().parse().unwrap_or(0),
                        mac: p[5].trim().to_string(),
                        mtu: p.get(6).and_then(|s| s.trim().parse().ok()).unwrap_or(1500),
                    });
                }
            }
        }
    }

    let mut portgroups_by_vs: HashMap<String, Vec<EsxiPortGroupEntry>> = HashMap::new();
    let mut pg_vlan_map: HashMap<String, u16> = HashMap::new();
    let mut vswitches_raw: Vec<(String, u32, Vec<String>)> = Vec::new();
    if let Some(lines) = sections.get("VSWITCHES") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("VS|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 3 {
                    let uplinks = p[2]
                        .split([',', ' '])
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    vswitches_raw.push((
                        p[0].trim().to_string(),
                        p[1].trim().parse().unwrap_or(1500),
                        uplinks,
                    ));
                }
            } else if let Some(rest) = l.strip_prefix("PG|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 4 {
                    let pg = EsxiPortGroupEntry {
                        name: p[0].trim().to_string(),
                        vswitch: p[1].trim().to_string(),
                        active_clients: p[2].trim().parse().unwrap_or(0),
                        vlan_id: p[3].trim().parse().unwrap_or(0),
                    };
                    pg_vlan_map.insert(pg.name.clone(), pg.vlan_id);
                    portgroups_by_vs
                        .entry(pg.vswitch.clone())
                        .or_default()
                        .push(pg);
                }
            }
        }
    }
    let vswitches: Vec<EsxiVswitchEntry> = vswitches_raw
        .into_iter()
        .map(|(name, mtu, uplinks)| {
            let portgroups = portgroups_by_vs.remove(&name).unwrap_or_default();
            EsxiVswitchEntry {
                name,
                uplinks,
                mtu,
                portgroups,
            }
        })
        .collect();

    let def_gw = vmk_kv.get("DEF_GW").cloned().unwrap_or_default();
    let dns_list: Vec<String> = vmk_kv
        .get("DNS")
        .map(|s| {
            s.split([',', ' '])
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut vmk_macs: HashMap<String, String> = HashMap::new();
    let mut vmk_pgs: HashMap<String, String> = HashMap::new();
    let mut vmknics = Vec::new();
    if let Some(lines) = sections.get("VMKNICS") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("VMKMAC|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 2 {
                    vmk_macs.insert(p[0].trim().to_string(), p[1].trim().to_string());
                }
            } else if let Some(rest) = l.strip_prefix("VMKPG|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 2 {
                    vmk_pgs.insert(p[0].trim().to_string(), p[1].trim().to_string());
                }
            }
        }
        for l in lines {
            if let Some(rest) = l.strip_prefix("VMK4|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 4 {
                    let name = p[0].trim().to_string();
                    let ip = p[1].trim().to_string();
                    let mask = p[2].trim().to_string();
                    let is_dhcp = p[3].trim().eq_ignore_ascii_case("DHCP");
                    let pg = vmk_pgs.get(&name).cloned().unwrap_or_default();
                    let vlan = pg_vlan_map.get(&pg).copied().unwrap_or(0);
                    let mac = vmk_macs.get(&name).cloned().unwrap_or_default();
                    vmknics.push(EsxiVmknicEntry {
                        name: name.clone(),
                        portgroup: pg,
                        ipv4_cidr: if ip.is_empty() || ip == "0.0.0.0" {
                            String::new()
                        } else {
                            format!("{}/{}", ip, mask_to_prefix(&mask))
                        },
                        gateway: if name == "vmk0" {
                            def_gw.clone()
                        } else {
                            String::new()
                        },
                        is_dhcp,
                        vlan_id: vlan,
                        mac,
                    });
                }
            }
        }
    }

    let nics: Vec<NicInfo> = vmknics
        .iter()
        .map(|v| NicInfo {
            name: v.name.clone(),
            mac: v.mac.clone(),
            state: "UP".to_string(),
            ipv4_cidr: v.ipv4_cidr.clone(),
            gateway: v.gateway.clone(),
            dns: dns_list.clone(),
            connection_name: v.portgroup.clone(),
            is_primary: v.name == "vmk0",
            is_dhcp: v.is_dhcp,
        })
        .collect();

    let mut datastores = Vec::new();
    let mut extent_dev_by_ds: HashMap<String, String> = HashMap::new();
    let mut ds_by_dev: HashMap<String, String> = HashMap::new();
    let mut sys_devs: HashSet<String> = HashSet::new();
    if let Some(lines) = sections.get("DISKS") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("EXTENT|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 2 {
                    let ds_name = p[0].trim().to_string();
                    let dev = strip_esxi_partition_suffix(p[1].trim());
                    extent_dev_by_ds.insert(ds_name.clone(), dev.clone());
                    ds_by_dev.insert(dev, ds_name);
                }
            }
        }
    }
    if let Some(lines) = sections.get("DATASTORES") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("DS|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 6 {
                    let vol_name = p[1].trim().to_string();
                    let fs_type = p[3].trim().to_string();
                    let cap: u64 = p[4].trim().parse().unwrap_or(0);
                    let free: u64 = p[5].trim().parse().unwrap_or(0);
                    if vol_name.starts_with("OSDATA")
                        || vol_name.starts_with("BOOTBANK")
                        || fs_type.eq_ignore_ascii_case("vfat")
                    {
                        if let Some(d) = extent_dev_by_ds.get(&vol_name) {
                            sys_devs.insert(d.clone());
                        }
                        continue;
                    }
                    if fs_type.to_ascii_uppercase().starts_with("VMFS") {
                        let dev = extent_dev_by_ds.get(&vol_name).cloned().unwrap_or_default();
                        datastores.push(EsxiDatastoreEntry {
                            is_default_datastore1: vol_name == "datastore1",
                            name: vol_name,
                            uuid: p[2].trim().to_string(),
                            fs_type,
                            capacity_bytes: cap,
                            free_bytes: free,
                            device_id: dev,
                        });
                    }
                }
            }
        }
    }
    let mut disks = Vec::new();
    if let Some(lines) = sections.get("DISKS") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("DISK|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 4 {
                    let dev_id = p[0].trim().to_string();
                    let sz_mb: u64 = p[1].trim().parse().unwrap_or(0);
                    let ds_name = ds_by_dev.get(&dev_id).cloned().unwrap_or_default();
                    let has_vmfs = !ds_name.is_empty();
                    let is_sys = sys_devs.contains(&dev_id) || ds_name == "datastore1";
                    disks.push(EsxiDiskEntry {
                        device_id: dev_id,
                        display_name: p[3].trim().to_string(),
                        size_bytes: sz_mb.saturating_mul(1024 * 1024),
                        is_ssd: p[2].trim().eq_ignore_ascii_case("true"),
                        is_system_disk: is_sys,
                        has_vmfs,
                        datastore_name: ds_name,
                    });
                }
            }
        }
    }

    let mut allowed_map: HashMap<String, (bool, Vec<String>)> = HashMap::new();
    let mut rulesets = Vec::new();
    if let Some(lines) = sections.get("FIREWALL") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("RSIP|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 2 {
                    let id = p[0].trim().to_string();
                    let ips_raw = p[1].trim();
                    let all_ip = ips_raw.eq_ignore_ascii_case("All");
                    let list = if all_ip {
                        vec![]
                    } else {
                        ips_raw
                            .split([',', ' '])
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    };
                    allowed_map.insert(id, (all_ip, list));
                }
            }
        }
        for l in lines {
            if let Some(rest) = l.strip_prefix("RS|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 2 {
                    let id = p[0].trim().to_string();
                    let enabled = p[1].trim().eq_ignore_ascii_case("true");
                    let (allowed_all_ip, allowed_ips) = allowed_map
                        .remove(&id)
                        .unwrap_or((true, Vec::new()));
                    let is_ssh = id == "sshServer";
                    rulesets.push(EsxiFirewallRulesetEntry {
                        id,
                        enabled,
                        allowed_all_ip,
                        allowed_ips,
                        is_ssh_protected: is_ssh,
                    });
                }
            }
        }
    }

    let fw_enabled = sec
        .get("FW_ENABLED")
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    let fw_rules: Vec<FirewallRuleEntry> = rulesets
        .iter()
        .filter(|r| r.enabled)
        .map(|r| FirewallRuleEntry {
            id: r.id.clone(),
            backend: "esxi_ruleset".into(),
            action: "ALLOW".into(),
            protocol: "ruleset".into(),
            port_or_service: r.id.clone(),
            source: if r.allowed_all_ip {
                "All".into()
            } else {
                r.allowed_ips.join(", ")
            },
            direction: "IN".into(),
            zone_or_chain: "ESXi".into(),
            comment: if r.is_ssh_protected {
                "SSH 管理保护".into()
            } else {
                String::new()
            },
            raw_spec: r.id.clone(),
            is_ssh_protected: r.is_ssh_protected,
        })
        .collect();

    let mut vibs = Vec::new();
    if let Some(lines) = sections.get("VIBS") {
        for l in lines {
            if let Some(rest) = l.strip_prefix("VIB|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 5 {
                    vibs.push(EsxiVibEntry {
                        name: p[0].trim().to_string(),
                        version: p[1].trim().to_string(),
                        vendor: p[2].trim().to_string(),
                        acceptance_level: p[3].trim().to_string(),
                        install_date: p[4].trim().to_string(),
                    });
                }
            }
        }
    }

    let local_sh_content = sections
        .get("LOCAL_SH")
        .map(|v| v.join("\n"))
        .unwrap_or_default();

    let ntp_servers: Vec<String> = sec
        .get("NTP_SERVERS")
        .map(|s| {
            s.split([',', ' '])
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let esxi_info = EsxiProbeInfo {
        version: ver_line.clone(),
        build: basic.get("KERNEL").cloned().unwrap_or_default(),
        lockdown_mode: sec.get("LOCKDOWN").cloned().unwrap_or_else(|| "lockdownDisabled".into()),
        ssh_service_running: sec.get("SSH_RUN").map(|s| s == "1").unwrap_or(true),
        ssh_service_policy: sec.get("SSH_POL").cloned().unwrap_or_else(|| "on".into()),
        shell_service_running: sec.get("SHELL_RUN").map(|s| s == "1").unwrap_or(false),
        shell_service_policy: sec.get("SHELL_POL").cloned().unwrap_or_else(|| "off".into()),
        suppress_shell_warning: sec.get("SUPPRESS_WARN").map(|s| s == "1").unwrap_or(false),
        shell_timeout_sec: sec.get("SHELL_TIMEOUT").and_then(|s| s.parse().ok()).unwrap_or(0),
        account_lock_failures: sec.get("LOCK_FAIL").and_then(|s| s.parse().ok()).unwrap_or(5),
        account_unlock_time_sec: sec.get("UNLOCK_SEC").and_then(|s| s.parse().ok()).unwrap_or(900),
        password_quality_control: sec.get("PW_QUALITY").cloned().unwrap_or_default(),
        ntp_servers,
        ntp_service_running: sec.get("NTP_RUN").map(|s| s == "1").unwrap_or(false),
        ntp_service_policy: sec.get("NTP_POL").cloned().unwrap_or_else(|| "off".into()),
        firewall_enabled: fw_enabled,
        acceptance_level: sec.get("ACCEPTANCE").cloned().unwrap_or_default(),
        local_sh_content,
        accounts,
        vmnics,
        vswitches,
        vmknics,
        disks,
        datastores,
        rulesets,
        vibs,
    };

    Ok(HostProbeInfo {
        connected_host: host.to_string(),
        connected_port: port,
        connected_user: connected_user.to_string(),
        is_root,
        can_sudo: is_root,
        os_id: "esxi".to_string(),
        os_pretty_name: ver_line,
        version_id: basic.get("KERNEL").cloned().unwrap_or_default(),
        version_codename: String::new(),
        is_armbian: false,
        is_raspbian: false,
        distro_family: DistroFamily::Other,
        arch: basic.get("ARCH").cloned().unwrap_or_else(|| "x86_64".into()),
        kernel: "VMkernel".to_string(),
        hostname: basic.get("HOST").cloned().unwrap_or_default(),
        machine_id: basic.get("HW_UUID").cloned().unwrap_or_default(),
        timezone: "UTC".to_string(),
        system_time: basic.get("TIME").cloned().unwrap_or_default(),
        uptime: basic.get("UPTIME").cloned().unwrap_or_default(),
        memory_summary: mem_summary,
        swap_total_mb: 0,
        network_manager: NetworkManagerKind::Unknown,
        nics,
        ssh_port: sec.get("SSH_PORT").and_then(|s| s.parse().ok()).unwrap_or(port),
        ssh_password_auth: sec.get("SSH_PASS").map(|s| s != "no").unwrap_or(true),
        ssh_pubkey_auth: true,
        ssh_permit_root: "yes".into(),
        mdns_installed: false,
        mdns_active: false,
        firewall_type: "esxi_ruleset".to_string(),
        firewall_active: fw_enabled,
        firewall_info: FirewallProbeInfo {
            backend: "esxi_ruleset".to_string(),
            active: fw_enabled,
            enabled_on_boot: fw_enabled,
            default_incoming: "drop".into(),
            default_outgoing: "allow".into(),
            default_zone: "ESXi".into(),
            available_zones: vec!["ESXi".into()],
            rules: fw_rules,
            listening_ports: vec![],
        },
        selinux_mode: "N/A".into(),
        current_mirror_summary: "ESXi VIB".into(),
        users: sys_users,
        soc_vendor: String::new(),
        board_model: basic.get("HW_MODEL").cloned().unwrap_or_default(),
        soc_temp_c: None,
        pkg_manager: "esxcli_vib".into(),
        init_system: "esxi_local_sh".into(),
        ssh_server: "openssh".into(),
        is_busybox: true,
        is_jetson: false,
        is_openwrt: false,
        rootfs_readonly: true,
        root_disk_type: "VMFS-6".into(),
        time_sync_svc: "ntpd".into(),
        privilege_tool: "esxi_rbac".into(),
        sshd_has_include_dir: false,
        netplan_renderer: String::new(),
        apt_deb822: false,
        resolved_active: false,
        boot_info: Default::default(),
        storage_info: Default::default(),
        ubuntu_codename: String::new(),
        installed_packages: vec![],
        installed_pkg_count: esxi_info.vibs.len(),
        is_live_installer: false,
        discovered_vlans: vec![],
        embedded_isos: vec![],
        mounted_iso: None,
        product_serial: basic.get("HW_SERIAL").cloned().unwrap_or_default(),
        system_uuid: basic.get("HW_UUID").cloned().unwrap_or_default(),
        hardware_model: basic.get("HW_MODEL").cloned().unwrap_or_default(),
        boot_firmware: "UEFI".into(),
        primary_nic_speed_mbps: esxi_info.vmnics.iter().find(|v| v.link_up).map(|v| v.speed_mbps),
        os_family: OsFamily::Esxi,
        windows_info: None,
        esxi_info: Some(esxi_info),
    })
}

pub fn parse_esxi_probe_output(
    raw: &str,
    host: &str,
    port: u16,
    connected_user: &str,
    is_root: bool,
) -> Result<HostProbeInfo> {
    if let Some(start_idx) = raw.find(ESXI_JSON_START) {
        let after = &raw[start_idx + ESXI_JSON_START.len()..];
        if let Some(end_idx) = after.find(ESXI_JSON_END) {
            let json_str = after[..end_idx].trim();
            return parse_esxi_probe_json(json_str, host, port, connected_user, is_root);
        }
    }
    parse_esxi_probe_legacy(raw, host, port, connected_user, is_root)
}

pub async fn run_esxi_probe(session: &ActiveSshSession) -> Result<HostProbeInfo> {
    let out = session
        .exec_privileged(ESXI_PROBE_SH, None, "系统探针")
        .await
        .context("执行 VMware ESXi 系统画像探针失败")?;
    if !out.stdout.contains(ESXI_JSON_START) && !out.stdout.contains("===ESXI:BASIC===") {
        anyhow::bail!("ESXi 系统探针未返回有效数据: {}", out.combined_error());
    }
    parse_esxi_probe_output(
        &out.stdout,
        &session.config.host,
        session.config.port,
        &session.config.username,
        session.is_root,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_esxi_partition_suffix_preserves_mpx_path() {
        assert_eq!(strip_esxi_partition_suffix("naa.600508b1001c:7"), "naa.600508b1001c");
        assert_eq!(
            strip_esxi_partition_suffix("mpx.vmhba32:C0:T0:L0:5"),
            "mpx.vmhba32:C0:T0:L0"
        );
        assert_eq!(
            strip_esxi_partition_suffix("mpx.vmhba32:C0:T0:L0"),
            "mpx.vmhba32:C0:T0:L0"
        );
        assert_eq!(
            strip_esxi_partition_suffix("t10.NVMe____Samsung_SSD_980:8"),
            "t10.NVMe____Samsung_SSD_980"
        );
    }

    #[test]
    fn test_esxi_json_probe_spaces_in_pg_datastore_and_osdata_hardware_lock() {
        let json_raw = r##"
===ESXI_JSON_START===
{
  "basic": {
    "ver": "VMware ESXi 8.0.3 build-24022510",
    "arch": "x86_64",
    "kernel": "8.0.3",
    "hostname": "esxi-prod-01.lab",
    "time": "2026-12-26 08:00:00",
    "uptime": "up 3 days",
    "mem_bytes": 68719476736,
    "hw_model": "PowerEdge R760",
    "hw_serial": "SN-ESXI-88",
    "hw_uuid": "uuid-esxi-88"
  },
  "security": {
    "ssh_port": 22,
    "ssh_pass": false,
    "ssh_run": true,
    "ssh_pol": "on",
    "shell_run": false,
    "shell_pol": "off",
    "suppress_warn": 1,
    "shell_timeout": 900,
    "lock_fail": 5,
    "unlock_sec": 900,
    "pw_quality": "retry=3",
    "lockdown": "lockdownDisabled",
    "ntp_servers": ["ntp.aliyun.com"],
    "ntp_run": true,
    "ntp_pol": "on",
    "fw_enabled": true,
    "acceptance": "PartnerSupported"
  },
  "accounts": [
    {"UserID": "root", "Description": "Administrator"},
    {"UserID": "ops", "Description": "Ops Admin"}
  ],
  "permissions": {"ops": "-1"},
  "vmnics": [
    {"Name": "vmnic0", "Driver": "ixgben", "AdminStatus": "Up", "LinkStatus": "Up", "Speed": 10000, "Duplex": "Full", "MACAddress": "aa:bb:cc:dd:ee:01", "MTU": 1500},
    {"Name": "vmnic1", "Driver": "ixgben", "AdminStatus": "Up", "LinkStatus": "Down", "Speed": 0, "Duplex": "Half", "MACAddress": "aa:bb:cc:dd:ee:02", "MTU": 9000}
  ],
  "vswitches": [
    {"Name": "vSwitch0", "MTU": 1500, "Uplinks": ["vmnic0", "vmnic1"]}
  ],
  "portgroups": [
    {"Name": "Management Network", "VirtualSwitch": "vSwitch0", "ActiveClients": 1, "VLANID": 105},
    {"Name": "VM Network", "VirtualSwitch": "vSwitch0", "ActiveClients": 8, "VLANID": 0},
    {"Name": "Prod Storage VLAN 200", "VirtualSwitch": "vSwitch0", "ActiveClients": 2, "VLANID": 200}
  ],
  "vmk_ifaces": [
    {"Name": "vmk0", "MACAddress": "aa:bb:cc:dd:ee:01", "Portgroup": "Management Network", "MTU": 1500},
    {"Name": "vmk1", "MACAddress": "aa:bb:cc:dd:ee:99", "Portgroup": "Prod Storage VLAN 200", "MTU": 9000}
  ],
  "vmk_ipv4": [
    {"Name": "vmk0", "IPv4Address": "10.0.105.20", "IPv4Netmask": "255.255.255.0", "AddressType": "STATIC", "Gateway": "10.0.105.1"},
    {"Name": "vmk1", "IPv4Address": "10.0.200.20", "IPv4Netmask": "255.255.255.0", "AddressType": "DHCP", "Gateway": "0.0.0.0"}
  ],
  "default_gateway": "10.0.105.1",
  "dns_servers": ["223.5.5.5", "119.29.29.29"],
  "filesystems": [
    {"MountPoint": "/vmfs/volumes/osdata-uuid", "VolumeName": "OSDATA-66f1", "UUID": "osdata-uuid", "Type": "VMFS-L", "Size": 128849018880, "Free": 110000000000},
    {"MountPoint": "/vmfs/volumes/ds-a", "VolumeName": "Local NVMe Pool 01", "UUID": "ds-a", "Type": "VMFS-6", "Size": 400000000000, "Free": 350000000000},
    {"MountPoint": "/vmfs/volumes/ds-b", "VolumeName": "Data Array 02", "UUID": "ds-b", "Type": "VMFS-6", "Size": 2000000000000, "Free": 1900000000000}
  ],
  "extents": [
    {"VolumeName": "Local NVMe Pool 01", "DeviceName": "t10.NVMe____SAMSUNG_BOOT:8"},
    {"VolumeName": "Data Array 02", "DeviceName": "naa.600508b1001cDATA:1"}
  ],
  "devices": [
    {"Device": "t10.NVMe____SAMSUNG_BOOT", "DisplayName": "Local NVMe Boot Disk", "Size": 476940, "IsSSD": true, "IsBootUSBDevice": false},
    {"Device": "naa.600508b1001cDATA", "DisplayName": "Local NVMe Data Disk", "Size": 1907729, "IsSSD": true, "IsBootUSBDevice": false}
  ],
  "system_device_ids": ["t10.NVMe____SAMSUNG_BOOT:7"],
  "fw_rulesets": [
    {"Name": "sshServer", "Enabled": true},
    {"Name": "ntpClient", "Enabled": true}
  ],
  "fw_allowed": [
    {"Ruleset": "sshServer", "AllowedIPAddresses": ["10.0.105.0/24", "192.168.1.10"]},
    {"Ruleset": "ntpClient", "AllowedIPAddresses": ["All"]}
  ],
  "vibs": [
    {"Name": "esx-base", "Version": "8.0.3", "Vendor": "VMware", "AcceptanceLevel": "VMwareCertified", "InstallDate": "2026-01-01"}
  ],
  "local_sh": "#!/bin/sh\nexit 0\n"
}
===ESXI_JSON_END===
"##;
        let probe = parse_esxi_probe_output(json_raw, "10.0.105.20", 22, "root", true).unwrap();
        assert_eq!(probe.os_family, OsFamily::Esxi);
        assert!(!probe.ssh_password_auth);
        let ei = probe.esxi_info.as_ref().unwrap();

        // 含空格端口组 100% 保留
        assert_eq!(ei.vswitches[0].portgroups.len(), 3);
        assert_eq!(ei.vswitches[0].portgroups[0].name, "Management Network");
        assert_eq!(ei.vswitches[0].portgroups[0].vlan_id, 105);
        assert_eq!(ei.vswitches[0].portgroups[1].name, "VM Network");
        assert_eq!(ei.vswitches[0].portgroups[2].name, "Prod Storage VLAN 200");

        // vmnic LinkStatus / Speed / MTU 准确
        assert!(ei.vmnics[0].link_up);
        assert_eq!(ei.vmnics[0].speed_mbps, 10000);
        assert!(!ei.vmnics[1].link_up);
        assert_eq!(ei.vmnics[1].mtu, 9000);

        // vmknic DHCP vs STATIC 与 Gateway 准确，不串列
        assert_eq!(ei.vmknics[0].portgroup, "Management Network");
        assert!(!ei.vmknics[0].is_dhcp);
        assert_eq!(ei.vmknics[0].gateway, "10.0.105.1");
        assert_eq!(ei.vmknics[0].vlan_id, 105);
        assert!(ei.vmknics[1].is_dhcp);

        // 含空格 Datastore 名 + OSDATA/bootbank 硬件系统盘硬锁（即使 datastore1 已改名！）
        assert_eq!(ei.datastores[0].name, "Local NVMe Pool 01");
        assert!(ei.disks[0].is_system_disk);
        assert!(!ei.disks[1].is_system_disk);

        // 防火墙白名单
        assert!(!ei.rulesets[0].allowed_all_ip);
        assert_eq!(ei.rulesets[0].allowed_ips, vec!["10.0.105.0/24", "192.168.1.10"]);
        assert!(ei.rulesets[1].allowed_all_ip);
    }

    #[test]
    fn test_esxi_probe_uses_pure_csv_formatter_never_json_and_collects_all_dns() {
        assert!(
            !ESXI_PROBE_SH.contains("--formatter=json"),
            "ESXi esxcli 根本不存在 --formatter=json，禁止出现在探针脚本中"
        );
        assert!(ESXI_PROBE_SH.contains("--formatter=csv"));
        assert!(ESXI_PROBE_SH.contains("def esxcli_csv("));
        assert!(ESXI_PROBE_SH.contains("csv.DictReader"));
        assert!(ESXI_PROBE_SH.contains("collect_field"));
        assert!(ESXI_PROBE_SH.contains("\"software\", \"acceptance\", \"get\""));
    }
}
