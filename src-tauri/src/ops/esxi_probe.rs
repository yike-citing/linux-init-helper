use crate::models::{
    DistroFamily, EsxiAccountEntry, EsxiDatastoreEntry, EsxiDiskEntry, EsxiFirewallRulesetEntry,
    EsxiPortGroupEntry, EsxiProbeInfo, EsxiVibEntry, EsxiVmknicEntry, EsxiVmnicEntry,
    EsxiVswitchEntry, FirewallProbeInfo, FirewallRuleEntry, HostProbeInfo, NetworkManagerKind,
    NicInfo, OsFamily, SystemUserInfo,
};
use crate::ssh::ActiveSshSession;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};

/// VMware ESXi 7/8 只读系统全维度画像采集脚本（纯 BusyBox sh + esxcli + vim-cmd）
pub const ESXI_PROBE_SH: &str = r#"
echo "===ESXI:BASIC==="
echo "VER=$(vmware -vl 2>/dev/null | head -n1)"
echo "ARCH=$(uname -m 2>/dev/null)"
echo "KERNEL=$(uname -r 2>/dev/null)"
echo "HOST=$(hostname 2>/dev/null)"
echo "TIME=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
echo "UPTIME=$(uptime 2>/dev/null)"
MEM_B=$(esxcli hardware memory get 2>/dev/null | awk '/Physical Memory:/ {print $3; exit}')
echo "MEM_BYTES=${MEM_B:-0}"
HW_PROD=$(esxcli hardware platform get 2>/dev/null | awk -F': ' '/Product Name:/ {print $2; exit}')
HW_SER=$(esxcli hardware platform get 2>/dev/null | awk -F': ' '/Serial Number:/ {print $2; exit}')
HW_UUID=$(esxcli hardware platform get 2>/dev/null | awk -F': ' '/UUID:/ {print $2; exit}')
echo "HW_MODEL=${HW_PROD}"
echo "HW_SERIAL=${HW_SER}"
echo "HW_UUID=${HW_UUID}"

echo "===ESXI:SECURITY==="
SSH_CFG_PASS=$(grep -E '^[[:space:]]*PasswordAuthentication[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null | awk '{print tolower($2)}' | tail -n1)
SSH_CFG_PORT=$(grep -E '^[[:space:]]*Port[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | tail -n1)
echo "SSH_PASS=${SSH_CFG_PASS:-yes}"
echo "SSH_PORT=${SSH_CFG_PORT:-22}"
/etc/init.d/SSH status >/dev/null 2>&1 && echo "SSH_RUN=1" || echo "SSH_RUN=0"
chkconfig --list TSM-SSH 2>/dev/null | grep -q 'on' && echo "SSH_POL=on" || echo "SSH_POL=off"
/etc/init.d/ESXShell status >/dev/null 2>&1 && echo "SHELL_RUN=1" || echo "SHELL_RUN=0"
chkconfig --list TSM 2>/dev/null | grep -q 'on' && echo "SHELL_POL=on" || echo "SHELL_POL=off"
echo "SUPPRESS_WARN=$(esxcli system settings advanced list -o /UserVars/SuppressShellWarning 2>/dev/null | awk '/Int Value:/ {print $3; exit}')"
echo "SHELL_TIMEOUT=$(esxcli system settings advanced list -o /UserVars/ESXiShellInteractiveTimeOut 2>/dev/null | awk '/Int Value:/ {print $3; exit}')"
echo "LOCK_FAIL=$(esxcli system settings advanced list -o /Security/AccountLockFailures 2>/dev/null | awk '/Int Value:/ {print $3; exit}')"
echo "UNLOCK_SEC=$(esxcli system settings advanced list -o /Security/AccountUnlockTime 2>/dev/null | awk '/Int Value:/ {print $3; exit}')"
echo "PW_QUALITY=$(esxcli system settings advanced list -o /Security/PasswordQualityControl 2>/dev/null | awk -F': ' '/String Value:/ {print $2; exit}')"
echo "LOCKDOWN=$(vim-cmd -U dcui hostsvc/hostsummary 2>/dev/null | awk -F'= ' '/lockdownMode/ {gsub(/,|\"/,"",$2); print $2; exit}')"
echo "NTP_SERVERS=$(esxcli system ntp get 2>/dev/null | awk -F': ' '/Servers:/ {print $2; exit}')"
/etc/init.d/ntpd status >/dev/null 2>&1 && echo "NTP_RUN=1" || echo "NTP_RUN=0"
chkconfig --list ntpd 2>/dev/null | grep -q 'on' && echo "NTP_POL=on" || echo "NTP_POL=off"
echo "FW_ENABLED=$(esxcli network firewall get 2>/dev/null | awk '/Enabled:/ {print $2; exit}')"
echo "ACCEPTANCE=$(esxcli software acceptance get 2>/dev/null | head -n1)"

echo "===ESXI:ACCOUNTS==="
esxcli system account list 2>/dev/null | awk 'NR>2 && NF>=1 {print "ACCT|"$1"|"$2}'
vim-cmd vimsvc/auth/permissions 2>/dev/null | awk '/principal = / {p=$3} /roleId = / {r=$3} /propagated = / {gsub(/,|"/,"",p); gsub(/,|"/,"",r); print "PERM|"p"|"r}'

echo "===ESXI:VMNICS==="
esxcli network nic list 2>/dev/null | awk 'NR>2 && NF>=7 {print "VMNIC|"$1"|"$3"|"$4"|"$5"|"$6"|"$7"|"$8}'

echo "===ESXI:VSWITCHES==="
esxcli network vswitch standard list 2>/dev/null | awk '
  /^[^[:space:]]/ {if (cur!="") print "VS|"cur"|"mtu"|"up; cur=$1; mtu=""; up=""}
  /MTU:/ {mtu=$2}
  /Uplinks:/ {sub(/^.*Uplinks:[[:space:]]*/,""); up=$0}
  END {if (cur!="") print "VS|"cur"|"mtu"|"up}
'
esxcli network vswitch standard portgroup list 2>/dev/null | awk 'NR>2 && NF>=4 {print "PG|"$1"|"$2"|"$3"|"$4}'

echo "===ESXI:VMKNICS==="
DEF_GW=$(esxcli network ip route ipv4 list 2>/dev/null | awk '$1=="default" {print $3; exit}')
echo "DEF_GW=${DEF_GW}"
esxcli network ip interface ipv4 get 2>/dev/null | awk 'NR>2 && NF>=6 {print "VMK4|"$1"|"$2"|"$3"|"$6}'
esxcli network ip interface list 2>/dev/null | awk '
  /^vmk/ {cur=$1}
  /MAC Address:/ {print "VMKMAC|"cur"|"$3}
  /Portgroup:/ {print "VMKPG|"cur"|"$2}
'
echo "DNS=$(esxcli network ip dns server list 2>/dev/null | awk -F': ' '/DNSServers:/ {print $2; exit}')"

echo "===ESXI:DATASTORES==="
esxcli storage filesystem list 2>/dev/null | awk 'NR>2 && NF>=6 {print "DS|"$1"|"$2"|"$3"|"$5"|"$6"|"$7}'

echo "===ESXI:DISKS==="
esxcli storage core device list 2>/dev/null | awk '
  /^[^[:space:]]/ {if (cur!="") print "DISK|"cur"|"sz"|"ssd"|"name; cur=$1; sz=0; ssd="false"; name=""}
  /Display Name:/ {sub(/^.*Display Name:[[:space:]]*/,""); name=$0}
  /Size:/ && !/Block/ {sz=$2}
  /Is SSD:/ {ssd=$3}
  END {if (cur!="") print "DISK|"cur"|"sz"|"ssd"|"name}
'
esxcli storage vmfs extent list 2>/dev/null | awk 'NR>2 && NF>=4 {print "EXTENT|"$1"|"$4}'

echo "===ESXI:FIREWALL==="
esxcli network firewall ruleset list 2>/dev/null | awk 'NR>2 && NF>=2 {print "RS|"$1"|"$2}'
esxcli network firewall ruleset allowedip list 2>/dev/null | awk 'NR>2 && NF>=2 {id=$1; $1=""; sub(/^ +/,""); print "RSIP|"id"|"$0}'

echo "===ESXI:VIBS==="
esxcli software vib list 2>/dev/null | awk 'NR>2 && NF>=5 {print "VIB|"$1"|"$2"|"$3"|"$4"|"$5}' | head -n 100

echo "===ESXI:LOCAL_SH==="
[ -f /etc/rc.local.d/local.sh ] && cat /etc/rc.local.d/local.sh 2>/dev/null || true
"#;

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

pub fn parse_esxi_probe_output(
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

    // 账号与 RBAC 角色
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

    // 物理网口 vmnics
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

    // 虚拟交换机与端口组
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

    // VMkernel 接口 vmk0..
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

    // 数据存储与物理盘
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
                    let dev = p[1].trim().to_string();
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

    // 防火墙 Rulesets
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

    // VIBs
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

pub async fn run_esxi_probe(session: &ActiveSshSession) -> Result<HostProbeInfo> {
    let out = session
        .exec_privileged(ESXI_PROBE_SH, None, "系统探针")
        .await
        .context("执行 VMware ESXi 系统画像探针失败")?;
    if !out.stdout.contains("===ESXI:BASIC===") {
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
