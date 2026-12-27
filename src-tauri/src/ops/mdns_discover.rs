use crate::models::{DiscoveredMdnsHost, L2DiscoveryReport};
use crate::ops::l2_discover;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_MULTICAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);
const ALL_NODES_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const MDNS_PORT: u16 = 5353;
const UDP_DISCOVER_PORT: u16 = 53535;
const UDP_DISCOVER_MAGIC: &[u8] = b"LINUX_INIT_DISCOVER_V1";
const UDP_DISCOVER_MAGIC_V2: &[u8] = b"LINUX_INIT_DISCOVER_V2";

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

/// 构建 RFC 6762 / DNS-SD mDNS PTR 查询包（支持 QU 位请求单播回包）
pub fn build_mdns_ptr_query(services: &[&str], unicast_response: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    // Header: ID=0, Flags=0, QDCOUNT=services.len(), AN=0, NS=0, AR=0
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&(services.len() as u16).to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());

    let qclass: u16 = if unicast_response { 0x8001 } else { 0x0001 };
    for svc in services {
        for label in svc.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                continue;
            }
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&TYPE_PTR.to_be_bytes());
        buf.extend_from_slice(&qclass.to_be_bytes());
    }
    buf
}

/// 安全解码带 RFC 1035 `0xC0` 指针压缩的 DNS 域名（严格防死循环跳转）
fn read_dns_name(buf: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut offset = start_offset;
    let mut next_after = start_offset;
    let mut jumped = false;
    let mut jumps = 0u8;

    loop {
        if offset >= buf.len() {
            return None;
        }
        let len = buf[offset];
        if len == 0 {
            if !jumped {
                next_after = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= buf.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                // Malicious compression pointer loop guard
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[offset + 1] as usize);
            if ptr >= buf.len() {
                return None;
            }
            if !jumped {
                next_after = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = len as usize;
        offset += 1;
        if offset + l > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[offset..offset + l]).to_string());
        offset += l;
        if !jumped {
            next_after = offset;
        }
    }

    Some((labels.join("."), next_after))
}

#[derive(Debug, Clone, Default)]
pub struct PartialMdnsRecord {
    pub ptr_targets: Vec<(String, String)>, // (service_name, instance_name)
    pub srv_records: Vec<(String, String, u16)>, // (instance_name, target_host, port)
    pub txt_records: Vec<(String, HashMap<String, String>)>, // (instance_name, kv)
    pub a_records: Vec<(String, Ipv4Addr)>, // (host, ipv4)
    pub aaaa_records: Vec<(String, Ipv6Addr)>, // (host, ipv6)
    pub sender_ip: Option<Ipv4Addr>,
    pub sender_ip_any: Option<IpAddr>,
}

/// 解析 DNS-SD / mDNS 响应数据包（兼容 IPv4 sender）
pub fn parse_mdns_packet(buf: &[u8], sender_ip: Ipv4Addr) -> Option<PartialMdnsRecord> {
    parse_mdns_packet_any(buf, IpAddr::V4(sender_ip))
}

/// 解析 DNS-SD / mDNS 响应数据包（Answer + Additional，支持 A / AAAA / PTR / SRV / TXT）
pub fn parse_mdns_packet_any(buf: &[u8], sender_ip: IpAddr) -> Option<PartialMdnsRecord> {
    if buf.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let nscount = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let arcount = u16::from_be_bytes([buf[10], buf[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(buf, pos)?;
        pos = next + 4;
        if pos > buf.len() {
            return None;
        }
    }

    let mut out = PartialMdnsRecord {
        sender_ip: match sender_ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        },
        sender_ip_any: Some(sender_ip),
        ..Default::default()
    };

    let total_rr = ancount.saturating_add(nscount).saturating_add(arcount);
    for _ in 0..total_rr.min(128) {
        let (rr_name, after_name) = read_dns_name(buf, pos)?;
        if after_name + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
        let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > buf.len() {
            break;
        }

        match rtype {
            TYPE_PTR => {
                if let Some((target, _)) = read_dns_name(buf, rdata_start) {
                    out.ptr_targets.push((rr_name, target));
                }
            }
            TYPE_SRV => {
                if rdlen >= 6 {
                    let port = u16::from_be_bytes([buf[rdata_start + 4], buf[rdata_start + 5]]);
                    if let Some((target, _)) = read_dns_name(buf, rdata_start + 6) {
                        out.srv_records.push((rr_name, target, port));
                    }
                }
            }
            TYPE_TXT => {
                let mut kv = HashMap::new();
                let mut p = rdata_start;
                while p < rdata_end {
                    let slen = buf[p] as usize;
                    p += 1;
                    if p + slen > rdata_end {
                        break;
                    }
                    let item = String::from_utf8_lossy(&buf[p..p + slen]).to_string();
                    p += slen;
                    if let Some((k, v)) = item.split_once('=') {
                        kv.insert(k.trim().to_lowercase(), v.trim().to_string());
                    }
                }
                if !kv.is_empty() {
                    out.txt_records.push((rr_name, kv));
                }
            }
            TYPE_A => {
                if rdlen == 4 {
                    let ip = Ipv4Addr::new(
                        buf[rdata_start],
                        buf[rdata_start + 1],
                        buf[rdata_start + 2],
                        buf[rdata_start + 3],
                    );
                    out.a_records.push((rr_name, ip));
                }
            }
            TYPE_AAAA => {
                if rdlen == 16 {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&buf[rdata_start..rdata_start + 16]);
                    out.aaaa_records.push((rr_name, Ipv6Addr::from(o)));
                }
            }
            _ => {}
        }

        pos = rdata_end;
    }

    if out.ptr_targets.is_empty()
        && out.srv_records.is_empty()
        && out.txt_records.is_empty()
        && out.a_records.is_empty()
        && out.aaaa_records.is_empty()
    {
        return None;
    }
    Some(out)
}

/// 规范化 IPv6 链路本地地址：严格要求 `fe80::/10` 地址带有非零 `%scope_id`；若 `scope_id == 0` 则返回 `None`，防止拼出不可连接的裸 `fe80::` 地址
pub fn format_scoped_ipv6_link_local(raw: &str, scope_id: u32) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed.is_empty() {
        return None;
    }
    let (addr_part, embedded_scope) = match trimmed.split_once('%') {
        Some((a, s)) => (a.trim(), s.trim().parse::<u32>().ok().filter(|&v| v != 0)),
        None => (trimmed, None),
    };
    let v6 = addr_part.parse::<Ipv6Addr>().ok()?;
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return None;
    }
    if l2_discover::is_ipv6_link_local(v6) {
        // 优先使用本机入站网卡传入的非零 scope_id（远端通告的 %scope 可能是对端 Linux 的 ifindex）
        let effective_scope = (scope_id != 0).then_some(scope_id).or(embedded_scope)?;
        Some(format!("{}%{}", v6, effective_scope))
    } else {
        Some(v6.to_string())
    }
}

/// 规范化 Live 镜像凭据通告标识（"default" | "custom" | ""）
fn normalize_live_auth_mode(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("custom") {
        "custom".to_string()
    } else if trimmed.eq_ignore_ascii_case("default") {
        "default".to_string()
    } else {
        String::new()
    }
}

/// 解析 Minimal Live ISO UDP 53535 广播 / IPv6 链路本地多播响应（JSON 或 `LINUX_INIT_ALIVE|...` 文本）
fn parse_udp_discover_reply_any(
    buf: &[u8],
    sender_ip: IpAddr,
    scope_id: u32,
    nic_name: &str,
    via: &str,
) -> Option<DiscoveredMdnsHost> {
    let text = std::str::from_utf8(buf).ok()?.trim();
    let (ipv4_addr, ipv6_ll) = match sender_ip {
        IpAddr::V4(v4) => (v4.to_string(), String::new()),
        IpAddr::V6(v6) => (
            String::new(),
            format_scoped_ipv6_link_local(&v6.to_string(), scope_id).unwrap_or_default(),
        ),
    };
    if let Some(rest) = text.strip_prefix("LINUX_INIT_ALIVE|") {
        let cols: Vec<&str> = rest.split('|').collect();
        let hostname = cols.first().copied().unwrap_or("linux-init-live").trim();
        let ssh_port = cols
            .get(1)
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(22);
        let mac = cols.get(2).copied().unwrap_or("").trim().to_ascii_lowercase();
        let vlans_summary = cols.get(3).copied().unwrap_or("").trim().to_string();
        let hardware_summary = cols.get(4).copied().unwrap_or("").trim().to_string();
        let os_hint = cols
            .get(5)
            .copied()
            .unwrap_or("LinuxInitLive")
            .trim()
            .to_string();
        let product_serial = cols.get(6).copied().unwrap_or("").trim().to_string();
        let system_uuid = cols.get(7).copied().unwrap_or("").trim().to_string();
        let hardware_model = cols.get(8).copied().unwrap_or("").trim().to_string();
        let switch_port_hint = cols.get(9).copied().unwrap_or("").trim().to_string();
        let advertised_fe80 = cols.get(10).copied().unwrap_or("").trim();
        let live_auth_mode = normalize_live_auth_mode(cols.get(11).copied().unwrap_or(""));
        let final_fe80 = if !ipv6_ll.is_empty() {
            ipv6_ll
        } else {
            format_scoped_ipv6_link_local(advertised_fe80, scope_id).unwrap_or_default()
        };
        let ip_s = if !ipv4_addr.is_empty() {
            ipv4_addr.clone()
        } else {
            final_fe80.clone()
        };
        if ip_s.is_empty() {
            return None;
        }
        return Some(DiscoveredMdnsHost {
            id: format!("{}:{}", if !mac.is_empty() { &mac } else { &ip_s }, ssh_port),
            instance_name: format!("{}._linux-init._tcp.local", hostname),
            hostname: hostname.to_string(),
            ip: ip_s,
            ssh_port,
            mac_vendor: l2_discover::lookup_mac_vendor(&mac),
            mac,
            is_live_installer: true,
            os_hint,
            vlans_summary,
            hardware_summary,
            discovery_via: via.to_string(),
            product_serial,
            system_uuid,
            hardware_model,
            ipv6_link_local: final_fe80,
            ipv4_addr,
            scope_id,
            local_nic_name: nic_name.to_string(),
            switch_port_hint,
            l2_channels: vec![via.to_string()],
            live_auth_mode,
            ..Default::default()
        });
    }
    if text.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            let hostname = v
                .get("hostname")
                .and_then(|x| x.as_str())
                .unwrap_or("linux-init-live")
                .to_string();
            let ssh_port = v
                .get("ssh_port")
                .and_then(|x| x.as_u64())
                .map(|n| n as u16)
                .unwrap_or(22);
            let mac = v
                .get("mac")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let ip_s = if !ipv4_addr.is_empty() {
                ipv4_addr.clone()
            } else {
                ipv6_ll.clone()
            };
            if ip_s.is_empty() {
                return None;
            }
            return Some(DiscoveredMdnsHost {
                id: format!("{}:{}", if !mac.is_empty() { &mac } else { &ip_s }, ssh_port),
                instance_name: format!("{}._linux-init._tcp.local", hostname),
                hostname,
                ip: ip_s,
                ssh_port,
                mac_vendor: l2_discover::lookup_mac_vendor(&mac),
                mac,
                is_live_installer: v
                    .get("mode")
                    .and_then(|x| x.as_str())
                    .map(|m| m == "live_installer")
                    .unwrap_or(true),
                os_hint: v
                    .get("os")
                    .and_then(|x| x.as_str())
                    .unwrap_or("LinuxInitLive")
                    .to_string(),
                vlans_summary: v
                    .get("vlans")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                hardware_summary: v
                    .get("hw")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                discovery_via: via.to_string(),
                product_serial: v
                    .get("sn")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                system_uuid: v
                    .get("uuid")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                hardware_model: v
                    .get("model")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                ipv6_link_local: ipv6_ll,
                ipv4_addr,
                scope_id,
                local_nic_name: nic_name.to_string(),
                l2_channels: vec![via.to_string()],
                live_auth_mode: v
                    .get("auth")
                    .and_then(|x| x.as_str())
                    .map(normalize_live_auth_mode)
                    .unwrap_or_default(),
                ..Default::default()
            });
        }
    }
    None
}

fn enumerate_local_ipv4_addrs(
    nics: &[l2_discover::LocalL2Nic],
) -> Vec<(Ipv4Addr, u8, u32, u32, String)> {
    let mut map: HashMap<Ipv4Addr, (u8, u32, u32, String)> = HashMap::new();
    for nic in nics {
        for (ip, pfx) in &nic.ipv4_subnets {
            let o = ip.octets();
            if ip.is_loopback() || ip.is_unspecified() || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                continue;
            }
            map.entry(*ip).or_insert_with(|| {
                (
                    if *pfx > 0 && *pfx <= 32 { *pfx } else { 24 },
                    nic.if_index,
                    nic.ipv4_if_index,
                    nic.friendly_name.clone(),
                )
            });
        }
    }
    // Keep 169.254.x.x APIPA link-local adapters so zero-DHCP direct-cable hosts participate!
    if map.is_empty() {
        let probes = ["192.168.1.1:80", "10.0.0.1:80", "223.5.5.5:53"];
        for target in probes {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(target).is_ok() {
                    if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                        let ip = *local.ip();
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            map.entry(ip).or_insert_with(|| (24, 0, 0, String::new()));
                        }
                    }
                }
            }
        }
    }
    let mut list: Vec<(Ipv4Addr, u8, u32, u32, String)> = map
        .into_iter()
        .map(|(ip, (pfx, idx6, idx4, name))| (ip, pfx, idx6, idx4, name))
        .collect();
    list.sort_by_key(|(ip, _, _, _, _)| *ip);
    list
}

#[cfg(target_os = "windows")]
fn force_ipv4_unicast_if(sock: &Socket, ipv4_if_index: u32) {
    if ipv4_if_index == 0 {
        return;
    }
    use std::os::windows::io::AsRawSocket;
    extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }
    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    // Winsock expects IP_UNICAST_IF in network byte order (big-endian)
    let val = ipv4_if_index.to_be_bytes();
    unsafe {
        let _ = setsockopt(
            sock.as_raw_socket() as usize,
            IPPROTO_IP,
            IP_UNICAST_IF,
            val.as_ptr(),
            val.len() as i32,
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn force_ipv4_unicast_if(_sock: &Socket, _ipv4_if_index: u32) {}

fn push_channel(host: &mut DiscoveredMdnsHost, ch: &str) {
    if !ch.is_empty() && !host.l2_channels.iter().any(|c| c == ch) {
        host.l2_channels.push(ch.to_string());
    }
}

/// 按归一化 MAC（无 MAC 时按 IP）合并多通道发现结果，并智能优选直连地址（异网段/无 IPv4 时自动提升 `fe80::...%scope_id`）
pub fn merge_discovered_hosts(
    mut candidates: Vec<DiscoveredMdnsHost>,
    nics: &[l2_discover::LocalL2Nic],
) -> Vec<DiscoveredMdnsHost> {
    // 合并前先将带有效 MAC 的候选排序置前，确保无 MAC 的 mDNS 候选能命中 ip_to_key 并合并元数据，不被误删或重复
    candidates.sort_by_key(|c| l2_discover::normalize_mac_key(&c.mac).len() != 12);

    let mut merged: HashMap<String, DiscoveredMdnsHost> = HashMap::new();
    let mut ip_to_key: HashMap<String, String> = HashMap::new();

    for mut c in candidates {
        let mac_key = l2_discover::normalize_mac_key(&c.mac);
        let key = if mac_key.len() == 12 {
            let k = format!("mac:{}", mac_key);
            if !c.ipv4_addr.is_empty() {
                ip_to_key.insert(c.ipv4_addr.clone(), k.clone());
            }
            if !c.ipv6_link_local.is_empty() {
                ip_to_key.insert(c.ipv6_link_local.clone(), k.clone());
            }
            if !c.ip.is_empty() {
                ip_to_key.insert(c.ip.clone(), k.clone());
            }
            k
        } else if let Some(existing_k) = ip_to_key.get(&c.ip) {
            existing_k.clone()
        } else if let Some(existing_k) = ip_to_key.get(&c.ipv4_addr) {
            existing_k.clone()
        } else if let Some(existing_k) = ip_to_key.get(&c.ipv6_link_local) {
            existing_k.clone()
        } else {
            format!(
                "ip:{}",
                if !c.ip.is_empty() {
                    &c.ip
                } else if !c.ipv4_addr.is_empty() {
                    &c.ipv4_addr
                } else {
                    &c.ipv6_link_local
                }
            )
        };

        if c.mac_vendor.is_empty() && !c.mac.is_empty() {
            c.mac_vendor = l2_discover::lookup_mac_vendor(&c.mac);
        }
        if c.l2_channels.is_empty() && !c.discovery_via.is_empty() {
            c.l2_channels.push(c.discovery_via.clone());
        }

        if let Some(ex) = merged.get_mut(&key) {
            for ch in &c.l2_channels {
                push_channel(ex, ch);
            }
            if c.is_live_installer && !ex.is_live_installer {
                ex.is_live_installer = true;
                if !c.os_hint.is_empty() {
                    ex.os_hint = c.os_hint.clone();
                }
            }
            if (ex.hostname.is_empty() || ex.hostname == ex.ip || ex.hostname.starts_with("fe80::"))
                && !c.hostname.is_empty()
                && !c.hostname.starts_with("fe80::")
            {
                ex.hostname = c.hostname;
            }
            if ex.mac.is_empty() && !c.mac.is_empty() {
                ex.mac = c.mac;
            }
            if ex.mac_vendor.is_empty() && !c.mac_vendor.is_empty() {
                ex.mac_vendor = c.mac_vendor;
            }
            if ex.ipv6_link_local.is_empty() && !c.ipv6_link_local.is_empty() {
                ex.ipv6_link_local = c.ipv6_link_local;
            }
            if ex.ipv4_addr.is_empty() && !c.ipv4_addr.is_empty() {
                ex.ipv4_addr = c.ipv4_addr;
            }
            if ex.scope_id == 0 && c.scope_id != 0 {
                ex.scope_id = c.scope_id;
            }
            if ex.local_nic_name.is_empty() && !c.local_nic_name.is_empty() {
                ex.local_nic_name = c.local_nic_name;
            }
            if ex.vlans_summary.is_empty() && !c.vlans_summary.is_empty() {
                ex.vlans_summary = c.vlans_summary;
            }
            if ex.hardware_summary.is_empty() && !c.hardware_summary.is_empty() {
                ex.hardware_summary = c.hardware_summary;
            }
            if ex.product_serial.is_empty() && !c.product_serial.is_empty() {
                ex.product_serial = c.product_serial;
            }
            if ex.system_uuid.is_empty() && !c.system_uuid.is_empty() {
                ex.system_uuid = c.system_uuid;
            }
            if ex.hardware_model.is_empty() && !c.hardware_model.is_empty() {
                ex.hardware_model = c.hardware_model;
            }
            if ex.ssh_banner.is_empty() && !c.ssh_banner.is_empty() {
                ex.ssh_banner = c.ssh_banner;
            }
            if ex.switch_port_hint.is_empty() && !c.switch_port_hint.is_empty() {
                ex.switch_port_hint = c.switch_port_hint;
            }
            if ex.foreign_subnet_ipv4.is_empty() && !c.foreign_subnet_ipv4.is_empty() {
                ex.foreign_subnet_ipv4 = c.foreign_subnet_ipv4;
            }
            if ex.vlan_tag_hint.is_none() && c.vlan_tag_hint.is_some() {
                ex.vlan_tag_hint = c.vlan_tag_hint;
            }
            if ex.os_hint.is_empty() && !c.os_hint.is_empty() {
                ex.os_hint = c.os_hint;
            }
            if ex.ssh_port == 0 && c.ssh_port != 0 {
                ex.ssh_port = c.ssh_port;
            }
            if ex.discovery_via == "arp_sniff" || ex.discovery_via == "lldp_sniff" {
                ex.discovery_via = c.discovery_via;
            }
            if c.live_auth_mode == "custom"
                || (ex.live_auth_mode.is_empty() && !c.live_auth_mode.is_empty())
            {
                ex.live_auth_mode = c.live_auth_mode;
            }
        } else {
            merged.insert(key, c);
        }
    }

    // Also drop redundant ip: entries if a mac: entry now owns that IPv4 or IPv6
    let owned_ips: HashSet<String> = merged
        .iter()
        .filter(|(k, _)| k.starts_with("mac:"))
        .flat_map(|(_, h)| {
            [h.ip.clone(), h.ipv4_addr.clone(), h.ipv6_link_local.clone()]
                .into_iter()
                .filter(|s| !s.is_empty())
        })
        .collect();
    merged.retain(|k, h| {
        if k.starts_with("ip:") && owned_ips.contains(&h.ip) {
            return false;
        }
        true
    });

    // Smart direct-connect address promotion (fixes scope_id == 0 unscoped fe80:: and multi-NIC nics.first() bug)
    let has_any_local_v4_subnet = nics.iter().any(|n| !n.ipv4_subnets.is_empty());
    let mut list: Vec<DiscoveredMdnsHost> = merged
        .into_values()
        .filter_map(|mut h| {
            // 1. Validate IPv4 locality without blindly falling back to nics.first()
            let v4_parsed = h.ipv4_addr.parse::<Ipv4Addr>().ok();
            let v4_is_local = match v4_parsed {
                Some(v4) => {
                    if h.scope_id != 0 {
                        if let Some(nic) = nics.iter().find(|n| n.if_index == h.scope_id) {
                            l2_discover::ipv4_matches_any_local(v4, &nic.ipv4_subnets)
                        } else if has_any_local_v4_subnet {
                            nics.iter()
                                .any(|n| l2_discover::ipv4_matches_any_local(v4, &n.ipv4_subnets))
                        } else {
                            true
                        }
                    } else if let Some(matched_nic) = nics
                        .iter()
                        .find(|n| l2_discover::ipv4_matches_any_local(v4, &n.ipv4_subnets))
                    {
                        // Matched a real local NIC subnet -> backfill its exact scope_id and friendly name
                        h.scope_id = matched_nic.if_index;
                        if h.local_nic_name.is_empty() {
                            h.local_nic_name = matched_nic.friendly_name.clone();
                        }
                        true
                    } else {
                        !has_any_local_v4_subnet
                    }
                }
                None => false,
            };

            // 2. Sanitize ipv6_link_local: NEVER leave an unscoped fe80:: address when scope_id == 0!
            if !h.ipv6_link_local.is_empty() {
                match format_scoped_ipv6_link_local(&h.ipv6_link_local, h.scope_id) {
                    Some(valid_v6) => {
                        if h.scope_id == 0 {
                            if let Some((_, sc)) = valid_v6.split_once('%') {
                                if let Ok(parsed_sc) = sc.parse::<u32>() {
                                    h.scope_id = parsed_sc;
                                }
                            }
                        }
                        h.ipv6_link_local = valid_v6;
                    }
                    None => {
                        h.ipv6_link_local.clear();
                    }
                }
            }

            if let Some(v4) = v4_parsed {
                if !v4_is_local {
                    h.is_foreign_subnet = true;
                    if h.foreign_subnet_ipv4.is_empty() {
                        h.foreign_subnet_ipv4 = v4.to_string();
                    }
                    if !h.ipv6_link_local.is_empty() {
                        h.ip = h.ipv6_link_local.clone();
                    } else {
                        h.ip = v4.to_string();
                    }
                } else {
                    h.is_foreign_subnet = false;
                    h.ip = v4.to_string();
                }
            } else if !h.ipv6_link_local.is_empty() {
                h.is_foreign_subnet = true;
                h.ip = h.ipv6_link_local.clone();
            } else {
                // Drop invalid entries whose only address was an unscoped fe80:: (scope_id == 0)
                if h.ip.to_ascii_lowercase().starts_with("fe80:") && !h.ip.contains('%') {
                    return None;
                }
                if h.ip.is_empty() {
                    return None;
                }
            }

            if h.hostname.is_empty() {
                h.hostname = if !h.mac.is_empty() {
                    h.mac.clone()
                } else {
                    h.ip.clone()
                };
            }
            if h.ssh_port == 0 {
                h.ssh_port = 22;
            }
            h.id = format!(
                "{}:{}",
                if !h.mac.is_empty() {
                    l2_discover::normalize_mac_key(&h.mac)
                } else {
                    h.ip.clone()
                },
                h.ssh_port
            );
            Some(h)
        })
        .collect();

    list.sort_by(|a, b| {
        b.is_live_installer
            .cmp(&a.is_live_installer)
            .then((!a.ssh_banner.is_empty()).cmp(&(!b.ssh_banner.is_empty())).reverse())
            .then(a.hostname.cmp(&b.hostname))
            .then(a.ip.cmp(&b.ip))
    });
    list
}

/// 兼容旧调用：返回合并后的局域网 + 二层发现主机列表
pub async fn discover_lan_hosts(timeout_ms: u64) -> Result<Vec<DiscoveredMdnsHost>, String> {
    let report = discover_l2_and_lan_hosts(timeout_ms).await?;
    Ok(report.hosts)
}

/// 全栈零驱动双栈发现（IPv4/IPv6 mDNS `_linux-init._tcp`/`_ssh._tcp` + `fe80::%scope_id` 定向校验 + 可选显式 Npcap `0x88B5`/ARP/802.1Q/LLDP）
/// 注意：严禁对操作系统 ND 邻居表中的所有无关主机盲扫 TCP :22，避免触发企业网 EDR 横向扫描告警！
pub async fn discover_l2_and_lan_hosts(timeout_ms: u64) -> Result<L2DiscoveryReport, String> {
    let clamped_ms = timeout_ms.clamp(600, 8000);
    let nics = l2_discover::enumerate_local_l2_nics();
    let scanned_nics: Vec<String> = nics
        .iter()
        .map(|n| format!("{} [if{}]", n.friendly_name, n.if_index))
        .collect();
    let npcap_info = l2_discover::probe_npcap_runtime();
    let raw_enabled = npcap_info.available && l2_discover::is_raw_l2_npcap_explicitly_enabled();

    let mut active_engines = vec![
        "IPv4/IPv6 双栈 mDNS (_linux-init._tcp / _ssh._tcp) + 受限广播".to_string(),
        "零驱动 IPv6 链路本地直连 (ff02::1 / ff02::fb + fe80::%scope_id 定向校验)".to_string(),
    ];
    if raw_enabled {
        active_engines.push("Npcap 显式二层 BPF 抓包 (0x88B5 + ARP/802.1Q/LLDP)".to_string());
    }

    let nics_udp = nics.clone();
    let nics_raw = nics.clone();

    let udp_task =
        tokio::task::spawn_blocking(move || discover_udp_and_v6_blocking(&nics_udp, clamped_ms));
    let raw_task = tokio::task::spawn_blocking(move || {
        l2_discover::run_raw_l2_scan_if_enabled(&nics_raw, clamped_ms, raw_enabled)
    });

    let (udp_res, raw_res) = tokio::join!(udp_task, raw_task);

    let mut candidates: Vec<DiscoveredMdnsHost> = Vec::new();
    if let Ok(Ok(mut list)) = udp_res {
        candidates.append(&mut list);
    }

    // Add Layer-2 Npcap raw Ethernet observations (only when explicitly enabled)
    let raw_out = raw_res.unwrap_or_default();
    let nic_subnets: HashMap<u32, Vec<(Ipv4Addr, u8)>> = nics
        .iter()
        .map(|n| (n.if_index, n.ipv4_subnets.clone()))
        .collect();
    for (if_index, nic_name, frame) in raw_out.frames {
        match frame {
            l2_discover::ParsedL2Frame::LinuxInitAlive {
                vlan_id,
                hostname,
                ssh_port,
                mac,
                vlans_summary,
                hardware_summary,
                os_hint,
                product_serial,
                system_uuid,
                hardware_model,
                switch_port_hint,
                ipv4_addr,
                ipv6_fe80,
                live_auth_mode,
                ..
            } => {
                let scoped_fe80 =
                    format_scoped_ipv6_link_local(&ipv6_fe80, if_index).unwrap_or_default();
                let ip_s = if !ipv4_addr.is_empty() {
                    ipv4_addr.clone()
                } else {
                    scoped_fe80.clone()
                };
                if ip_s.is_empty() {
                    continue;
                }
                candidates.push(DiscoveredMdnsHost {
                    id: format!("{}:{}", l2_discover::normalize_mac_key(&mac), ssh_port),
                    instance_name: format!("{}._linux-init._tcp.local", hostname),
                    hostname,
                    ip: ip_s,
                    ssh_port,
                    mac_vendor: l2_discover::lookup_mac_vendor(&mac),
                    mac,
                    is_live_installer: true,
                    os_hint,
                    vlans_summary,
                    hardware_summary,
                    discovery_via: "l2_raw_88b5".to_string(),
                    product_serial,
                    system_uuid,
                    hardware_model,
                    ipv6_link_local: scoped_fe80,
                    ipv4_addr,
                    scope_id: if_index,
                    local_nic_name: nic_name,
                    switch_port_hint,
                    vlan_tag_hint: vlan_id,
                    l2_channels: vec!["l2_raw_88b5".to_string()],
                    live_auth_mode: normalize_live_auth_mode(&live_auth_mode),
                    ..Default::default()
                });
            }
            l2_discover::ParsedL2Frame::ArpObservation {
                vlan_id,
                sender_mac,
                sender_ipv4,
                ..
            } => {
                let mac = l2_discover::format_mac(sender_mac);
                let is_foreign = nic_subnets
                    .get(&if_index)
                    .map(|subs| !l2_discover::ipv4_matches_any_local(sender_ipv4, subs))
                    .unwrap_or(false);
                // Only emit ARP blind-box entries for foreign-subnet hosts, tagged VLANs, or known Linux/SBC/VM vendors
                let vendor = l2_discover::lookup_mac_vendor(&mac);
                if is_foreign || vlan_id.is_some() || !vendor.is_empty() {
                    candidates.push(DiscoveredMdnsHost {
                        id: format!("{}:22", l2_discover::normalize_mac_key(&mac)),
                        hostname: if !vendor.is_empty() {
                            format!("{} ({})", vendor, sender_ipv4)
                        } else {
                            sender_ipv4.to_string()
                        },
                        ip: sender_ipv4.to_string(),
                        ssh_port: 22,
                        mac,
                        is_live_installer: false,
                        os_hint: if is_foreign {
                            "异网段静态IP设备 (ARP嗅探)".into()
                        } else {
                            "二层活跃设备 (ARP)".into()
                        },
                        discovery_via: "arp_sniff".to_string(),
                        ipv4_addr: sender_ipv4.to_string(),
                        scope_id: if_index,
                        local_nic_name: nic_name,
                        mac_vendor: vendor,
                        is_foreign_subnet: is_foreign,
                        foreign_subnet_ipv4: if is_foreign {
                            sender_ipv4.to_string()
                        } else {
                            String::new()
                        },
                        vlan_tag_hint: vlan_id,
                        l2_channels: vec!["arp_sniff".to_string()],
                        ..Default::default()
                    });
                }
            }
            l2_discover::ParsedL2Frame::LldpObservation {
                src_mac,
                vlan_id,
                chassis_mac,
                port_id,
                system_name,
                system_desc,
                mgmt_ips,
                pvid,
            } => {
                let mac = chassis_mac.unwrap_or_else(|| l2_discover::format_mac(src_mac));
                let mgmt_v4 = mgmt_ips.iter().find_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    _ => None,
                });
                let switch_hint = if !system_name.is_empty() && !port_id.is_empty() {
                    format!("{}:{}", system_name, port_id)
                } else {
                    format!("{}{}", system_name, port_id)
                };
                candidates.push(DiscoveredMdnsHost {
                    id: format!("{}:22", l2_discover::normalize_mac_key(&mac)),
                    hostname: if !system_name.is_empty() {
                        system_name
                    } else {
                        mac.clone()
                    },
                    ip: mgmt_v4.map(|v| v.to_string()).unwrap_or_default(),
                    ssh_port: 22,
                    mac_vendor: l2_discover::lookup_mac_vendor(&mac),
                    mac,
                    is_live_installer: false,
                    os_hint: if !system_desc.is_empty() {
                        system_desc
                    } else {
                        "LLDP 邻居".into()
                    },
                    discovery_via: "lldp_sniff".to_string(),
                    ipv4_addr: mgmt_v4.map(|v| v.to_string()).unwrap_or_default(),
                    scope_id: if_index,
                    local_nic_name: nic_name,
                    switch_port_hint: switch_hint,
                    vlan_tag_hint: pvid.or(vlan_id),
                    l2_channels: vec!["lldp_sniff".to_string()],
                    ..Default::default()
                });
            }
            l2_discover::ParsedL2Frame::LinuxInitSetIpOk { .. } => {}
        }
    }

    // Passive read-only OS ND table enrichment ONLY for already-discovered target candidates (never add or scan unrelated hosts!)
    // Strictly keyed by (scope_id, mac) / (scope_id, ipv4) to prevent cross-NIC scope contamination.
    let neighbors = l2_discover::read_os_l2_neighbors();
    let mut scoped_mac_to_v6: HashMap<(u32, String), Ipv6Addr> = HashMap::new();
    let mut fallback_mac_to_v6: HashMap<String, (u32, Ipv6Addr)> = HashMap::new();
    let mut scoped_v6_to_mac: HashMap<String, (u32, String)> = HashMap::new();
    let mut scoped_v4_to_mac: HashMap<(u32, String), String> = HashMap::new();
    let mut fallback_v4_to_mac: HashMap<String, (u32, String)> = HashMap::new();
    for nb in &neighbors {
        let mk = l2_discover::normalize_mac_key(&nb.mac_str);
        match nb.ip {
            IpAddr::V6(v6) if l2_discover::is_ipv6_link_local(v6) && nb.if_index != 0 => {
                scoped_mac_to_v6.entry((nb.if_index, mk.clone())).or_insert(v6);
                fallback_mac_to_v6.entry(mk).or_insert((nb.if_index, v6));
                scoped_v6_to_mac
                    .entry(format!("{}%{}", v6, nb.if_index))
                    .or_insert((nb.if_index, nb.mac_str.clone()));
            }
            IpAddr::V4(v4) => {
                let v4s = v4.to_string();
                if nb.if_index != 0 {
                    scoped_v4_to_mac
                        .entry((nb.if_index, v4s.clone()))
                        .or_insert_with(|| nb.mac_str.clone());
                }
                fallback_v4_to_mac
                    .entry(v4s)
                    .or_insert((nb.if_index, nb.mac_str.clone()));
            }
            _ => {}
        }
    }
    for cand in &mut candidates {
        if cand.mac.is_empty() {
            if let Some((idx, m)) = scoped_v6_to_mac.get(&cand.ipv6_link_local) {
                cand.mac = m.clone();
                if cand.scope_id == 0 && *idx != 0 {
                    cand.scope_id = *idx;
                }
            } else if !cand.ipv4_addr.is_empty() {
                if cand.scope_id != 0 {
                    if let Some(m) = scoped_v4_to_mac.get(&(cand.scope_id, cand.ipv4_addr.clone())) {
                        cand.mac = m.clone();
                    }
                } else if let Some((idx, m)) = fallback_v4_to_mac.get(&cand.ipv4_addr) {
                    cand.mac = m.clone();
                    if *idx != 0 {
                        cand.scope_id = *idx;
                    }
                }
            }
        }
        if cand.ipv6_link_local.is_empty() && !cand.mac.is_empty() {
            let mk = l2_discover::normalize_mac_key(&cand.mac);
            if cand.scope_id != 0 {
                if let Some(v6) = scoped_mac_to_v6.get(&(cand.scope_id, mk)) {
                    cand.ipv6_link_local = format!("{}%{}", v6, cand.scope_id);
                }
            } else if let Some((idx, v6)) = fallback_mac_to_v6.get(&mk) {
                cand.ipv6_link_local = format!("{}%{}", v6, idx);
                cand.scope_id = *idx;
            }
        }
    }

    let mut hosts = merge_discovered_hosts(candidates, &nics);

    // Targeted TCP :22 reachability & SSH banner verification ONLY for discovered _linux-init._tcp / target candidates
    let probe_targets: Vec<(u32, String, Ipv6Addr, u16, String)> = hosts
        .iter()
        .filter_map(|h| {
            let (addr_s, sc_s) = h.ipv6_link_local.split_once('%')?;
            let sc = sc_s.parse::<u32>().ok().filter(|&v| v != 0)?;
            let v6 = addr_s.parse::<Ipv6Addr>().ok()?;
            Some((
                sc,
                h.mac.clone(),
                v6,
                if h.ssh_port == 0 { 22 } else { h.ssh_port },
                h.foreign_subnet_ipv4.clone(),
            ))
        })
        .collect();
    if !probe_targets.is_empty() {
        let hits = l2_discover::probe_candidate_ipv6_ssh_hosts(&nics, &probe_targets).await;
        let hit_map: HashMap<String, String> = hits
            .into_iter()
            .map(|hit| (hit.scoped_addr, hit.ssh_banner))
            .collect();
        for h in &mut hosts {
            if h.ssh_banner.is_empty() {
                if let Some(banner) = hit_map.get(&h.ipv6_link_local) {
                    h.ssh_banner = banner.clone();
                    push_channel(h, "ipv6_ll");
                }
            }
        }
    }

    Ok(L2DiscoveryReport {
        hosts,
        npcap_available: npcap_info.available,
        npcap_version: npcap_info.version,
        scanned_nics,
        active_engines,
    })
}

fn discover_udp_and_v6_blocking(
    nics: &[l2_discover::LocalL2Nic],
    timeout_ms: u64,
) -> Result<Vec<DiscoveredMdnsHost>, String> {
    let services = ["_linux-init._tcp.local", "_ssh._tcp.local"];
    let query_qu = build_mdns_ptr_query(&services, true);
    let query_qm = build_mdns_ptr_query(&services, false);

    let local_v4s = enumerate_local_ipv4_addrs(nics);
    let mut v4_sockets: Vec<(Ipv4Addr, u8, u32, String, UdpSocket)> = Vec::new();
    for (lip, pfx, if_idx6, if_idx4, nic_name) in &local_v4s {
        let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
            continue;
        };
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_broadcast(true);
        let _ = sock.set_nonblocking(true);
        if sock.bind(&SocketAddrV4::new(*lip, 0).into()).is_err() {
            continue;
        }
        force_ipv4_unicast_if(&sock, *if_idx4);
        let _ = sock.set_multicast_if_v4(lip);
        let _ = sock.join_multicast_v4(&MDNS_MULTICAST_V4, lip);
        let _ = sock.set_multicast_ttl_v4(255);
        v4_sockets.push((*lip, *pfx, *if_idx6, nic_name.clone(), sock.into()));
    }
    // Only use an unbound 0.0.0.0 socket when no per-NIC sockets could be created
    // (avoids Meta/Clash TUN hijacking limited broadcast probes).
    if v4_sockets.is_empty() {
        if let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = sock.set_reuse_address(true);
            let _ = sock.set_broadcast(true);
            let _ = sock.set_nonblocking(true);
            if sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into()).is_ok() {
                v4_sockets.push((Ipv4Addr::UNSPECIFIED, 24, 0, String::new(), sock.into()));
            }
        }
    }

    // Optional shared SO_REUSEADDR :5353 multicast listeners to capture QM mDNS responses
    let mut rx_only_v4_5353: Option<UdpSocket> = None;
    if let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_nonblocking(true);
        if sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT).into()).is_ok() {
            for (lip, _, _, _, _) in &local_v4s {
                let _ = sock.join_multicast_v4(&MDNS_MULTICAST_V4, lip);
            }
            rx_only_v4_5353 = Some(sock.into());
        }
    }

    // Per-NIC IPv6 multicast sockets bound explicitly via IPV6_MULTICAST_IF + joined to ff02::fb
    let mut v6_sockets: Vec<(u32, String, UdpSocket)> = Vec::new();
    for nic in nics {
        let Some(ll6) = nic.ipv6_link_local else {
            continue;
        };
        if nic.if_index == 0 {
            continue;
        }
        let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
            continue;
        };
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_nonblocking(true);
        let _ = sock.set_only_v6(true);
        if sock.bind(&SocketAddrV6::new(ll6, 0, 0, nic.if_index).into()).is_err() {
            continue;
        }
        let _ = sock.set_multicast_if_v6(nic.if_index);
        let _ = sock.join_multicast_v6(&MDNS_MULTICAST_V6, nic.if_index);
        let _ = sock.set_multicast_hops_v6(255);
        v6_sockets.push((nic.if_index, nic.friendly_name.clone(), sock.into()));
    }

    // Direct [::]:5353 IPv6 multicast listener joined on every physical NIC (never bind unicast ll6:5353,
    // which drops incoming ff02::fb multicast packets on Windows/Linux!).
    let mut rx_only_v6_5353: Option<UdpSocket> = None;
    if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_nonblocking(true);
        let _ = sock.set_only_v6(true);
        if sock
            .bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0).into())
            .is_ok()
        {
            for nic in nics {
                if nic.if_index != 0 {
                    let _ = sock.join_multicast_v6(&MDNS_MULTICAST_V6, nic.if_index);
                }
            }
            rx_only_v6_5353 = Some(sock.into());
        }
    }

    if v4_sockets.is_empty() && v6_sockets.is_empty() {
        return Err("无法创建局域网/二层 UDP 发现套接字".to_string());
    }

    let send_probes = |v4s: &[(Ipv4Addr, u8, u32, String, UdpSocket)], v6s: &[(u32, String, UdpSocket)]| {
        let mdns_dest = SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT);
        let bcast_dest = SocketAddrV4::new(Ipv4Addr::BROADCAST, UDP_DISCOVER_PORT);
        for (lip, pfx, _, _, s) in v4s {
            let _ = s.send_to(&query_qu, mdns_dest);
            let _ = s.send_to(&query_qm, mdns_dest);
            let _ = s.send_to(UDP_DISCOVER_MAGIC, bcast_dest);
            let _ = s.send_to(UDP_DISCOVER_MAGIC_V2, bcast_dest);
            if !lip.is_unspecified() {
                // Compute TRUE directed broadcast address using real subnet prefix (e.g. /21 -> 10.1.23.255!)
                let dir_bcast_ip = l2_discover::compute_subnet_broadcast(*lip, *pfx);
                let subnet_bcast = SocketAddrV4::new(dir_bcast_ip, UDP_DISCOVER_PORT);
                let _ = s.send_to(UDP_DISCOVER_MAGIC, subnet_bcast);
                let _ = s.send_to(UDP_DISCOVER_MAGIC_V2, subnet_bcast);
            }
        }
        for (if_idx, _, s) in v6s {
            let mdns6 = SocketAddrV6::new(MDNS_MULTICAST_V6, MDNS_PORT, 0, *if_idx);
            let all6 = SocketAddrV6::new(ALL_NODES_V6, UDP_DISCOVER_PORT, 0, *if_idx);
            let _ = s.send_to(&query_qu, mdns6);
            let _ = s.send_to(&query_qm, mdns6);
            let _ = s.send_to(UDP_DISCOVER_MAGIC_V2, all6);
        }
    };

    send_probes(&v4_sockets, &v6_sockets);

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    let mut second_probe_sent = false;

    let mut inst_to_svc: HashMap<String, String> = HashMap::new();
    let mut inst_to_srv: HashMap<String, (String, u16)> = HashMap::new();
    let mut inst_to_txt: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut host_to_ip: HashMap<String, Ipv4Addr> = HashMap::new();
    let mut host_to_ip6: HashMap<String, (Ipv6Addr, u32, String)> = HashMap::new();
    let mut inst_fallback_ip: HashMap<String, (IpAddr, u32, String)> = HashMap::new();
    let mut direct_hosts: Vec<DiscoveredMdnsHost> = Vec::new();

    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        if !second_probe_sent && start.elapsed() >= Duration::from_millis(320) {
            send_probes(&v4_sockets, &v6_sockets);
            second_probe_sent = true;
        }
        let mut any_data = false;
        for (_, _, if_idx, nic_name, sock) in &v4_sockets {
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        any_data = true;
                        let SocketAddr::V4(v4) = src else { continue };
                        let pkt = &buf[..n];
                        if let Some(udp_h) = parse_udp_discover_reply_any(
                            pkt,
                            IpAddr::V4(*v4.ip()),
                            *if_idx,
                            nic_name,
                            "udp_broadcast",
                        ) {
                            direct_hosts.push(udp_h);
                            continue;
                        }
                        if let Some(parsed) = parse_mdns_packet_any(pkt, IpAddr::V4(*v4.ip())) {
                            for (svc, inst) in parsed.ptr_targets {
                                let k = inst.to_lowercase();
                                inst_to_svc.insert(k.clone(), svc.to_lowercase());
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V4(*v4.ip()), *if_idx, nic_name.clone()));
                            }
                            for (inst, target, port) in parsed.srv_records {
                                let k = inst.to_lowercase();
                                inst_to_srv.insert(k.clone(), (target, port));
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V4(*v4.ip()), *if_idx, nic_name.clone()));
                            }
                            for (inst, kv) in parsed.txt_records {
                                inst_to_txt.entry(inst.to_lowercase()).or_default().extend(kv);
                            }
                            for (host, ip) in parsed.a_records {
                                host_to_ip.insert(host.to_lowercase(), ip);
                            }
                            for (host, ip6) in parsed.aaaa_records {
                                if l2_discover::is_ipv6_link_local(ip6) && *if_idx != 0 {
                                    host_to_ip6
                                        .insert(host.to_lowercase(), (ip6, *if_idx, nic_name.clone()));
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        for (if_idx, nic_name, sock) in &v6_sockets {
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        any_data = true;
                        let SocketAddr::V6(v6) = src else { continue };
                        let pkt = &buf[..n];
                        if let Some(udp_h) = parse_udp_discover_reply_any(
                            pkt,
                            IpAddr::V6(*v6.ip()),
                            *if_idx,
                            nic_name,
                            "ipv6_l2",
                        ) {
                            direct_hosts.push(udp_h);
                            continue;
                        }
                        if let Some(parsed) = parse_mdns_packet_any(pkt, IpAddr::V6(*v6.ip())) {
                            for (svc, inst) in parsed.ptr_targets {
                                let k = inst.to_lowercase();
                                inst_to_svc.insert(k.clone(), svc.to_lowercase());
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V6(*v6.ip()), *if_idx, nic_name.clone()));
                            }
                            for (inst, target, port) in parsed.srv_records {
                                let k = inst.to_lowercase();
                                inst_to_srv.insert(k.clone(), (target, port));
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V6(*v6.ip()), *if_idx, nic_name.clone()));
                            }
                            for (inst, kv) in parsed.txt_records {
                                inst_to_txt.entry(inst.to_lowercase()).or_default().extend(kv);
                            }
                            for (host, ip) in parsed.a_records {
                                host_to_ip.insert(host.to_lowercase(), ip);
                            }
                            for (host, ip6) in parsed.aaaa_records {
                                if l2_discover::is_ipv6_link_local(ip6) && *if_idx != 0 {
                                    host_to_ip6
                                        .insert(host.to_lowercase(), (ip6, *if_idx, nic_name.clone()));
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        if let Some(ref sock) = rx_only_v4_5353 {
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        any_data = true;
                        let SocketAddr::V4(v4) = src else { continue };
                        let pkt = &buf[..n];
                        let (if_idx, nic_name) = nics
                            .iter()
                            .find(|nic| l2_discover::ipv4_matches_any_local(*v4.ip(), &nic.ipv4_subnets))
                            .map(|nic| (nic.if_index, nic.friendly_name.as_str()))
                            .unwrap_or((0, ""));
                        if let Some(parsed) = parse_mdns_packet_any(pkt, IpAddr::V4(*v4.ip())) {
                            for (svc, inst) in parsed.ptr_targets {
                                let k = inst.to_lowercase();
                                inst_to_svc.insert(k.clone(), svc.to_lowercase());
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V4(*v4.ip()), if_idx, nic_name.to_string()));
                            }
                            for (inst, target, port) in parsed.srv_records {
                                let k = inst.to_lowercase();
                                inst_to_srv.insert(k.clone(), (target, port));
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V4(*v4.ip()), if_idx, nic_name.to_string()));
                            }
                            for (inst, kv) in parsed.txt_records {
                                inst_to_txt.entry(inst.to_lowercase()).or_default().extend(kv);
                            }
                            for (host, ip) in parsed.a_records {
                                host_to_ip.insert(host.to_lowercase(), ip);
                            }
                            for (host, ip6) in parsed.aaaa_records {
                                if l2_discover::is_ipv6_link_local(ip6) && if_idx != 0 {
                                    host_to_ip6
                                        .insert(host.to_lowercase(), (ip6, if_idx, nic_name.to_string()));
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        if let Some(ref sock) = rx_only_v6_5353 {
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        any_data = true;
                        let SocketAddr::V6(v6) = src else { continue };
                        let pkt = &buf[..n];
                        let if_idx = v6.scope_id();
                        let nic_name = nics
                            .iter()
                            .find(|nic| if_idx != 0 && nic.if_index == if_idx)
                            .map(|nic| nic.friendly_name.as_str())
                            .unwrap_or("");
                        if let Some(parsed) = parse_mdns_packet_any(pkt, IpAddr::V6(*v6.ip())) {
                            for (svc, inst) in parsed.ptr_targets {
                                let k = inst.to_lowercase();
                                inst_to_svc.insert(k.clone(), svc.to_lowercase());
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V6(*v6.ip()), if_idx, nic_name.to_string()));
                            }
                            for (inst, target, port) in parsed.srv_records {
                                let k = inst.to_lowercase();
                                inst_to_srv.insert(k.clone(), (target, port));
                                inst_fallback_ip
                                    .entry(k)
                                    .or_insert((IpAddr::V6(*v6.ip()), if_idx, nic_name.to_string()));
                            }
                            for (inst, kv) in parsed.txt_records {
                                inst_to_txt.entry(inst.to_lowercase()).or_default().extend(kv);
                            }
                            for (host, ip) in parsed.a_records {
                                host_to_ip.insert(host.to_lowercase(), ip);
                            }
                            for (host, ip6) in parsed.aaaa_records {
                                if l2_discover::is_ipv6_link_local(ip6) && if_idx != 0 {
                                    host_to_ip6
                                        .insert(host.to_lowercase(), (ip6, if_idx, nic_name.to_string()));
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        if !any_data {
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let all_instances: HashSet<String> = inst_to_svc
        .keys()
        .chain(inst_to_srv.keys())
        .cloned()
        .collect();

    for inst_key in all_instances {
        let svc = inst_to_svc.get(&inst_key).map(|s| s.as_str()).unwrap_or("");
        let (target_host, port) = inst_to_srv
            .get(&inst_key)
            .cloned()
            .unwrap_or_else(|| (String::new(), 22));
        let txt = inst_to_txt.get(&inst_key);
        let fb = inst_fallback_ip.get(&inst_key);

        let v4_opt = host_to_ip.get(&target_host.to_lowercase()).copied().or_else(|| {
            fb.and_then(|(ip, _, _)| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
        });
        let v6_opt = host_to_ip6.get(&target_host.to_lowercase()).cloned().or_else(|| {
            fb.and_then(|(ip, idx, name)| match ip {
                IpAddr::V6(v6) if l2_discover::is_ipv6_link_local(*v6) => {
                    Some((*v6, *idx, name.clone()))
                }
                _ => None,
            })
        });

        if v4_opt.is_none() && v6_opt.is_none() {
            continue;
        }
        let ipv4_addr = v4_opt
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let (ipv6_link_local, scope_id, local_nic_name) = match v6_opt {
            Some((v6, idx, name)) => (
                format_scoped_ipv6_link_local(&v6.to_string(), idx).unwrap_or_default(),
                idx,
                name,
            ),
            None => (
                String::new(),
                fb.map(|x| x.1).unwrap_or(0),
                fb.map(|x| x.2.clone()).unwrap_or_default(),
            ),
        };
        let ip_str = if !ipv4_addr.is_empty() {
            ipv4_addr.clone()
        } else {
            ipv6_link_local.clone()
        };
        if ip_str.is_empty() {
            continue;
        }

        let is_live = svc.contains("_linux-init.")
            || txt
                .and_then(|m| m.get("mode"))
                .map(|m| m == "live_installer")
                .unwrap_or(false);
        let hostname = if !target_host.is_empty() {
            target_host
                .trim_end_matches('.')
                .trim_end_matches(".local")
                .to_string()
        } else {
            inst_key.split("._").next().unwrap_or(&ip_str).to_string()
        };
        let mac = txt
            .and_then(|m| m.get("mac"))
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let os_hint = txt.and_then(|m| m.get("os")).cloned().unwrap_or_else(|| {
            if is_live {
                "LinuxInitLive".into()
            } else {
                "Linux (mDNS SSH)".into()
            }
        });
        let vlans_summary = txt.and_then(|m| m.get("vlans")).cloned().unwrap_or_default();
        let hardware_summary = txt.and_then(|m| m.get("hw")).cloned().unwrap_or_default();
        let product_serial = txt.and_then(|m| m.get("sn")).cloned().unwrap_or_default();
        let system_uuid = txt.and_then(|m| m.get("uuid")).cloned().unwrap_or_default();
        let hardware_model = txt.and_then(|m| m.get("model")).cloned().unwrap_or_default();
        let switch_port_hint = txt.and_then(|m| m.get("sw")).cloned().unwrap_or_default();
        let live_auth_mode = txt
            .and_then(|m| m.get("auth"))
            .map(|s| normalize_live_auth_mode(s))
            .unwrap_or_default();

        let mut chs = vec!["mdns".to_string()];
        if !ipv6_link_local.is_empty() {
            chs.push("ipv6_ll".to_string());
        }

        direct_hosts.push(DiscoveredMdnsHost {
            id: format!("{}:{}", if !mac.is_empty() { &mac } else { &ip_str }, port),
            instance_name: inst_key,
            hostname,
            ip: ip_str,
            ssh_port: port,
            mac_vendor: l2_discover::lookup_mac_vendor(&mac),
            mac,
            is_live_installer: is_live,
            os_hint,
            vlans_summary,
            hardware_summary,
            discovery_via: "mdns".to_string(),
            product_serial,
            system_uuid,
            hardware_model,
            ipv6_link_local,
            ipv4_addr,
            scope_id,
            local_nic_name,
            switch_port_hint,
            l2_channels: chs,
            live_auth_mode,
            ..Default::default()
        });
    }

    Ok(direct_hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_scoped_ipv6_link_local_rejects_zero_scope() {
        assert_eq!(format_scoped_ipv6_link_local("fe80::1", 0), None);
        assert_eq!(format_scoped_ipv6_link_local("fe80::1%0", 0), None);
        assert_eq!(
            format_scoped_ipv6_link_local("fe80::1", 12),
            Some("fe80::1%12".to_string())
        );
        assert_eq!(
            format_scoped_ipv6_link_local("fe80::1%7", 0),
            Some("fe80::1%7".to_string())
        );
        // Local non-zero scope_id MUST override remote embedded %scope (e.g. remote Linux ifindex %2)
        assert_eq!(
            format_scoped_ipv6_link_local("fe80::1%2", 12),
            Some("fe80::1%12".to_string())
        );
    }

    #[test]
    fn test_merge_multi_nic_no_first_nic_misclassification_and_drops_unscoped_fe80() {
        let nic1 = l2_discover::LocalL2Nic {
            if_index: 5,
            ipv4_if_index: 5,
            guid_name: "{nic1}".into(),
            npf_device: String::new(),
            friendly_name: "Wi-Fi".into(),
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            mac_str: "00:11:22:33:44:55".into(),
            ipv4_subnets: vec![(Ipv4Addr::new(192, 168, 1, 10), 24)],
            ipv6_link_local: Some("fe80::1".parse().unwrap()),
        };
        let nic2 = l2_discover::LocalL2Nic {
            if_index: 9,
            ipv4_if_index: 9,
            guid_name: "{nic2}".into(),
            npf_device: String::new(),
            friendly_name: "Ethernet".into(),
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x66],
            mac_str: "00:11:22:33:44:66".into(),
            ipv4_subnets: vec![(Ipv4Addr::new(10, 20, 30, 5), 24)],
            ipv6_link_local: Some("fe80::2".parse().unwrap()),
        };

        // Host on nic2 subnet with scope_id == 0 MUST NOT be misclassified as foreign by falling back to nics.first() (nic1)
        let host_nic2 = DiscoveredMdnsHost {
            id: "h2".into(),
            hostname: "node-eth".into(),
            ip: "10.20.30.88".into(),
            ipv4_addr: "10.20.30.88".into(),
            ssh_port: 22,
            mac: "aa:bb:cc:dd:ee:01".into(),
            scope_id: 0,
            discovery_via: "mdns".into(),
            ..Default::default()
        };
        // Host with only an invalid unscoped fe80:: (scope_id == 0) MUST be dropped
        let bad_fe80_only = DiscoveredMdnsHost {
            id: "bad".into(),
            hostname: "bad-node".into(),
            ip: "fe80::dead:beef".into(),
            ipv6_link_local: "fe80::dead:beef".into(),
            ssh_port: 22,
            mac: "aa:bb:cc:dd:ee:02".into(),
            scope_id: 0,
            discovery_via: "mdns".into(),
            ..Default::default()
        };

        let merged = merge_discovered_hosts(vec![host_nic2, bad_fe80_only], &[nic1, nic2]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].hostname, "node-eth");
        assert!(!merged[0].is_foreign_subnet);
        assert_eq!(merged[0].scope_id, 9);
        assert_eq!(merged[0].local_nic_name, "Ethernet");
    }

    #[test]
    fn test_merge_discovered_hosts_mac_sorted_first_preserves_macless_mdns_metadata() {
        let nic = l2_discover::LocalL2Nic {
            if_index: 9,
            ipv4_if_index: 9,
            guid_name: "{nic}".into(),
            npf_device: String::new(),
            friendly_name: "Ethernet".into(),
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x66],
            mac_str: "00:11:22:33:44:66".into(),
            ipv4_subnets: vec![(Ipv4Addr::new(10, 20, 30, 5), 24)],
            ipv6_link_local: Some("fe80::2".parse().unwrap()),
        };

        // MAC-less mDNS candidate arrives BEFORE MAC-bearing ARP/UDP candidate for the same IP
        let mdns_no_mac = DiscoveredMdnsHost {
            id: "10.20.30.99:22".into(),
            hostname: "prod-k8s-01".into(),
            ip: "10.20.30.99".into(),
            ipv4_addr: "10.20.30.99".into(),
            ssh_port: 22,
            mac: String::new(),
            os_hint: "Linux (mDNS SSH)".into(),
            discovery_via: "mdns".into(),
            l2_channels: vec!["mdns".into()],
            ..Default::default()
        };
        let arp_with_mac = DiscoveredMdnsHost {
            id: "aabbccddee99:22".into(),
            hostname: "10.20.30.99".into(),
            ip: "10.20.30.99".into(),
            ipv4_addr: "10.20.30.99".into(),
            ssh_port: 22,
            mac: "aa:bb:cc:dd:ee:99".into(),
            scope_id: 9,
            discovery_via: "arp_sniff".into(),
            l2_channels: vec!["arp_sniff".into()],
            ..Default::default()
        };

        let merged = merge_discovered_hosts(vec![mdns_no_mac, arp_with_mac], &[nic]);
        assert_eq!(merged.len(), 1, "must deduplicate into a single MAC-keyed entry");
        assert_eq!(merged[0].mac, "aa:bb:cc:dd:ee:99");
        assert_eq!(merged[0].hostname, "prod-k8s-01", "must retain mDNS hostname");
        assert!(merged[0].l2_channels.contains(&"mdns".to_string()));
        assert!(merged[0].l2_channels.contains(&"arp_sniff".to_string()));
    }

    #[test]
    fn test_parse_live_auth_mode_default_and_custom() {
        let sender = IpAddr::V4(Ipv4Addr::new(10, 1, 20, 114));
        let default_reply = b"LINUX_INIT_ALIVE|linux-init-live-a1b2c3|22|00:15:5d:01:02:03|untag:10.1.20.114/24|RAM:4096M|LinuxInitLive|SN123|UUID456|Hyper-V||fe80::1|default";
        let h_def = parse_udp_discover_reply_any(default_reply, sender, 7, "Eth0", "udp_broadcast")
            .expect("default live reply must parse");
        assert!(h_def.is_live_installer);
        assert_eq!(h_def.live_auth_mode, "default");

        let custom_reply = b"LINUX_INIT_ALIVE|linux-init-live-a1b2c3|22|00:15:5d:01:02:03|untag:10.1.20.114/24|RAM:4096M|LinuxInitLive|SN123|UUID456|Hyper-V||fe80::1|custom";
        let h_cust = parse_udp_discover_reply_any(custom_reply, sender, 7, "Eth0", "udp_broadcast")
            .expect("custom live reply must parse");
        assert_eq!(h_cust.live_auth_mode, "custom");

        // Legacy 11-column reply (without trailing auth mode) remains backward-compatible with empty auth mode
        let legacy_reply = b"LINUX_INIT_ALIVE|linux-init-live-legacy|22|00:15:5d:01:02:04|untag:10.1.20.115/24|RAM:4096M|LinuxInitLive|SN124|UUID457|Hyper-V||fe80::2";
        let h_leg = parse_udp_discover_reply_any(legacy_reply, sender, 7, "Eth0", "udp_broadcast")
            .expect("legacy live reply must parse");
        assert_eq!(h_leg.live_auth_mode, "");

        // When merging channels for the same MAC, "custom" must win over "default"
        let nic = l2_discover::LocalL2Nic {
            if_index: 7,
            ipv4_if_index: 7,
            guid_name: "{nic}".into(),
            npf_device: String::new(),
            friendly_name: "Eth0".into(),
            mac: [0x00, 0x15, 0x5d, 0xaa, 0xbb, 0xcc],
            mac_str: "00:15:5d:aa:bb:cc".into(),
            ipv4_subnets: vec![(Ipv4Addr::new(10, 1, 20, 5), 24)],
            ipv6_link_local: Some("fe80::99".parse().unwrap()),
        };
        let merged = merge_discovered_hosts(vec![h_def, h_cust], &[nic]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].live_auth_mode, "custom");
    }
}
