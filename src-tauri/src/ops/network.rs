use crate::models::{
    DistroFamily, HostProbeInfo, HostnameConfigReq, IpConfigReq, MdnsConfigReq, NetworkManagerKind,
};
use crate::ops::shell_util::{sh_quote, validate_hostname, validate_ipv4_cidr_and_gw};
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};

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
        let (ip, prefix) = validate_ipv4_cidr_and_gw(cidr, gw_clean)?;
        (ip.to_string(), prefix, format!("{}/{}", ip, prefix), gw_clean.map(|s| s.to_string()))
    } else {
        (String::new(), 24, String::new(), None)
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
                    lines.push(format!(
                        "CONN_NAME={cn_q}\n\
if ! nmcli connection show \"$CONN_NAME\" >/dev/null 2>&1; then\n\
  nmcli connection add type vlan con-name \"$CONN_NAME\" ifname {ifn_q} dev {parent_q} id {vid}\n\
fi",
                        cn_q = sh_quote(&conn_name),
                        ifn_q = sh_quote(nic),
                        parent_q = sh_quote(parent_nic),
                        vid = vid
                    ));
                    if is_static {
                        let gw_arg = gw_opt.as_deref().unwrap_or("");
                        let dns_joined = dns_clean.join(" ");
                        lines.push(format!(
                            "nmcli connection modify \"$CONN_NAME\" ipv4.addresses {cidr} ipv4.method manual connection.autoconnect yes",
                            cidr = sh_quote(&cidr_str)
                        ));
                        if !gw_arg.is_empty() {
                            lines.push(format!(
                                "nmcli connection modify \"$CONN_NAME\" ipv4.gateway {gw}",
                                gw = sh_quote(gw_arg)
                            ));
                        } else {
                            lines.push("nmcli connection modify \"$CONN_NAME\" ipv4.gateway \"\"".to_string());
                        }
                        if !dns_joined.is_empty() {
                            lines.push(format!(
                                "nmcli connection modify \"$CONN_NAME\" ipv4.dns {dns} ipv4.ignore-auto-dns yes",
                                dns = sh_quote(&dns_joined)
                            ));
                        }
                    } else {
                        let mut nm_cmd = "nmcli connection modify \"$CONN_NAME\" ipv4.method auto ipv4.addresses \"\" ipv4.gateway \"\" ipv4.dns \"\" ipv4.ignore-auto-dns no ipv4.dhcp-send-hostname yes connection.autoconnect yes".to_string();
                        if let Some(eh) = eff_dhcp_host {
                            nm_cmd.push_str(&format!(" ipv4.dhcp-hostname {}", sh_quote(eh)));
                        }
                        lines.push(nm_cmd);
                    }
                    lines.push(
                        "echo \"NetworkManager VLAN 连接 [$CONN_NAME] 已配置，将在 1 秒后异步启用...\"\n\
nohup sh -c \"sleep 1 && nmcli connection up \\\"$CONN_NAME\\\"\" >/dev/null 2>&1 &"
                            .to_string(),
                    );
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
                let hint_conn = req
                    .connection_name
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("");
                lines.push(format!(
                    "CONN_NAME={hc}\n\
if [ -z \"$CONN_NAME\" ]; then\n\
  CONN_NAME=$(nmcli -g GENERAL.CONNECTION device show {nic} 2>/dev/null | head -n1)\n\
fi\n\
if [ -z \"$CONN_NAME\" ]; then\n\
  CONN_NAME=$(nmcli -t -f NAME,DEVICE connection show 2>/dev/null | awk -F: -v d={nic} '$2==d {{print $1; exit}}')\n\
fi\n\
if [ -z \"$CONN_NAME\" ]; then\n\
  CONN_NAME=\"ethernet-{nic_raw}\"\n\
  nmcli connection add type ethernet ifname {nic} con-name \"$CONN_NAME\"\n\
fi",
                    hc = sh_quote(hint_conn),
                    nic = nic_q,
                    nic_raw = nic
                ));

                if is_static {
                    let gw_arg = gw_opt.as_deref().unwrap_or("");
                    let dns_joined = dns_clean.join(" ");
                    lines.push(format!(
                        "nmcli connection modify \"$CONN_NAME\" ipv4.addresses {cidr} ipv4.method manual connection.autoconnect yes",
                        cidr = sh_quote(&cidr_str)
                    ));
                    if !gw_arg.is_empty() {
                        lines.push(format!(
                            "nmcli connection modify \"$CONN_NAME\" ipv4.gateway {gw}",
                            gw = sh_quote(gw_arg)
                        ));
                    } else {
                        lines.push("nmcli connection modify \"$CONN_NAME\" ipv4.gateway \"\"".to_string());
                    }
                    if !dns_joined.is_empty() {
                        lines.push(format!(
                            "nmcli connection modify \"$CONN_NAME\" ipv4.dns {dns} ipv4.ignore-auto-dns yes",
                            dns = sh_quote(&dns_joined)
                        ));
                    }
                } else {
                    let mut nm_cmd = "nmcli connection modify \"$CONN_NAME\" ipv4.method auto ipv4.addresses \"\" ipv4.gateway \"\" ipv4.dns \"\" ipv4.ignore-auto-dns no ipv4.dhcp-send-hostname yes connection.autoconnect yes".to_string();
                    if let Some(eh) = eff_dhcp_host {
                        nm_cmd.push_str(&format!(" ipv4.dhcp-hostname {}", sh_quote(eh)));
                    }
                    lines.push(nm_cmd);
                }

                lines.push(
                    "echo \"NetworkManager 配置已写入连接 [$CONN_NAME]，将在 1 秒后异步切换网络...\"\n\
nohup sh -c \"sleep 1 && nmcli connection up \\\"$CONN_NAME\\\"\" >/dev/null 2>&1 &"
                        .to_string(),
                );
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
            // 注意：Netplan 会合并 /etc/netplan/*.yaml！若单网卡机器直接替换原 yaml（已备份至 initbackup_orig），可彻底杜绝旧静态 IP 与新 IP 叠加变成双 IP！
            let single_nic = probe.nics.len() <= 1 || chroot_offline;
            let clean_old = if single_nic {
                "rm -f /etc/netplan/*.yaml\n"
            } else {
                "rm -f /etc/netplan/99-linux-init-*.yaml\n"
            };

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
fi\n\
echo 'Netplan 配置语法预检通过，将在 1 秒后异步应用新网络配置...'\n\
nohup sh -c 'sleep 1 && netplan apply' >/dev/null 2>&1 &",
                    clean = clean_old,
                    b64 = b64,
                    nic = nic
                ));
            }
        }

        NetworkManagerKind::Dhcpcd => {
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
            lines.push(
                "echo 'dhcpcd 配置已更新，1 秒后异步重启网络服务...'\nnohup sh -c 'sleep 1 && (systemctl restart dhcpcd || rc-service dhcpcd restart || service dhcpcd restart || /etc/init.d/dhcpcd restart)' >/dev/null 2>&1 &"
                    .to_string(),
            );
        }

        NetworkManagerKind::Ifcfg => {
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
                lines.push(
                    "echo 'ifcfg 网络脚本已写入，1 秒后异步重启 network 服务...'\n\
nohup sh -c 'sleep 1 && (systemctl restart network || service network restart || /etc/init.d/network restart || nmcli connection reload)' >/dev/null 2>&1 &"
                        .to_string(),
                );
            }
        }

        NetworkManagerKind::SystemdNetworkd => {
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
                lines.push(
                    "echo 'systemd-networkd 配置已写入，1 秒后异步重启网络服务...'\n\
nohup sh -c 'sleep 1 && systemctl restart systemd-networkd' >/dev/null 2>&1 &"
                        .to_string(),
                );
            }
        }

        NetworkManagerKind::Uci => {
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
            if !chroot_offline {
                lines.push(
                    "uci commit network\n\
echo 'OpenWrt UCI 网络配置已提交，1 秒后异步重载网络...'\n\
nohup sh -c 'sleep 1 && /etc/init.d/network reload' >/dev/null 2>&1 &"
                        .to_string(),
                );
            } else {
                lines.push("uci commit network".to_string());
            }
        }

        NetworkManagerKind::Wicked => {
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
{dcmd}\n\
echo 'SUSE wicked 网络配置已写入，1 秒后异步执行 wicked ifreload...'\n\
nohup sh -c 'sleep 1 && wicked ifreload all' >/dev/null 2>&1 &",
                f = sh_quote(&ifcfg_path),
                b64 = ifcfg_b64,
                rcmd = route_cmd,
                dcmd = dns_cmd
            ));
        }

        NetworkManagerKind::Netifrc => {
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
rc-update add net.{nic} default >/dev/null 2>&1 || true\n\
echo 'Gentoo netifrc 配置已更新，1 秒后异步重启网卡服务...'\n\
nohup sh -c 'sleep 1 && rc-service net.{nic} restart' >/dev/null 2>&1 &",
                nic = nic,
                b64 = b64
            ));
        }

        NetworkManagerKind::Netctl => {
            let prof_name = format!("linux-init-{}", nic);
            let prof_path = format!("/etc/netctl/{}", prof_name);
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
netctl enable {pn} >/dev/null 2>&1 || netctl reenable {pn} >/dev/null 2>&1 || true\n\
echo 'Arch netctl 配置已更新，1 秒后异步重启...'\n\
nohup sh -c 'sleep 1 && netctl restart {pn}' >/dev/null 2>&1 &",
                b64 = b64,
                pp = sh_quote(&prof_path),
                pn = sh_quote(&prof_name)
            ));
        }

        NetworkManagerKind::RcInet1 => {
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
printf '\\n%s\\n' \"$(printf '%s' '{b64}' | base64 -d)\" >> /etc/rc.d/rc.inet1.conf\n\
echo 'Slackware rc.inet1.conf 已更新，1 秒后异步重启网络...'\n\
nohup sh -c 'sleep 1 && /etc/rc.d/rc.inet1 restart' >/dev/null 2>&1 &",
                b64 = b64
            ));
        }

        NetworkManagerKind::Connman => {
            let nic_q = sh_quote(nic);
            if is_static {
                let prefix_to_netmask = |p: u8| -> String {
                    let m: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
                    std::net::Ipv4Addr::from(m).to_string()
                };
                let nm = prefix_to_netmask(prefix_len);
                let gw = gw_opt.as_deref().unwrap_or("");
                let dns_args = dns_clean.join(" ");
                lines.push(format!(
                    "SVC_ID=$(connmanctl services | awk '/ethernet_/ {{print $NF; exit}}')\n\
[ -n \"$SVC_ID\" ] || (echo 'ERROR: 未找到 ConnMan 以太网服务' >&2 && exit 1)\n\
nohup sh -c \"sleep 1 && connmanctl config $SVC_ID --ipv4 manual {ip} {nm} {gw} {dns_cmd}\" >/dev/null 2>&1 &",
                    ip = ip_addr_str,
                    nm = nm,
                    gw = gw,
                    dns_cmd = if dns_args.is_empty() {
                        String::new()
                    } else {
                        format!("--nameservers {}", dns_args)
                    }
                ));
                let _ = nic_q;
            } else {
                lines.push(
                    "SVC_ID=$(connmanctl services | awk '/ethernet_/ {print $NF; exit}')\n\
[ -n \"$SVC_ID\" ] && nohup sh -c \"sleep 1 && connmanctl config $SVC_ID --ipv4 dhcp\" >/dev/null 2>&1 &"
                        .to_string(),
                );
            }
        }

        NetworkManagerKind::Interfaces | NetworkManagerKind::Unknown => {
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
                    lines.push(format!(
                        "echo 'Alpine/BusyBox interfaces 配置已直接写入 /etc/network/interfaces，1 秒后异步重启 networking...'\n\
nohup sh -c 'sleep 1 && (rc-service networking restart || /etc/init.d/networking restart || (ifdown {nic} && ifup {nic}))' >/dev/null 2>&1 &",
                        nic = nic
                    ));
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
                    lines.push(format!(
                        "echo 'interfaces 网络配置已更新，1 秒后异步重启 networking...'\n\
nohup sh -c 'sleep 1 && (systemctl restart networking || rc-service networking restart || /etc/init.d/networking restart || (ifdown {nic} && ifup {nic}))' >/dev/null 2>&1 &",
                        nic = nic
                    ));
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
  if [ -n \"$NM_CAND\" ] && [ \"$(nmcli -g ipv4.method connection show \"$NM_CAND\" 2>/dev/null | head -n1 || true)\" = \"auto\" ]; then\n\
    NM_DHCP_CONN=\"$NM_CAND\"\n\
    nmcli connection modify \"$NM_DHCP_CONN\" ipv4.dhcp-send-hostname yes ipv4.dhcp-hostname {nh} >/dev/null 2>&1 || true\n\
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
    let script = build_ip_config_script_with_hostname(probe, req, target_hostname)
        .map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged(&script, app, "修改IP网络配置")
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
                "已下发网络切换指令，远端 IP 正在切换至 {}（旧连接将断开，可使用新 IP 自动重连）",
                ip
            ),
        );
    }
    Ok(new_ip)
}

pub async fn exec_hostname_config(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &HostnameConfigReq,
    upcoming_ip_mode: Option<&str>,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_hostname_script(probe, req, upcoming_ip_mode).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged(&script, app, "配置主机名")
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
    let script = build_mdns_script(probe, req).map_err(anyhow::Error::msg)?;
    let out = session.exec_privileged(&script, app, "配置mDNS").await?;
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
