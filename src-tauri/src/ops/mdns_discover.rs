use crate::models::DiscoveredMdnsHost;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;
const UDP_DISCOVER_PORT: u16 = 53535;
const UDP_DISCOVER_MAGIC: &[u8] = b"LINUX_INIT_DISCOVER_V1";

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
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
    pub sender_ip: Option<Ipv4Addr>,
}

/// 解析 DNS-SD / mDNS 响应数据包（Answer + Additional 记录）
pub fn parse_mdns_packet(buf: &[u8], sender_ip: Ipv4Addr) -> Option<PartialMdnsRecord> {
    if buf.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    // Only parse DNS responses (QR bit set)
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
        pos = next + 4; // QTYPE + QCLASS
        if pos > buf.len() {
            return None;
        }
    }

    let mut out = PartialMdnsRecord {
        sender_ip: Some(sender_ip),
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
            _ => {}
        }

        pos = rdata_end;
    }

    if out.ptr_targets.is_empty()
        && out.srv_records.is_empty()
        && out.txt_records.is_empty()
        && out.a_records.is_empty()
    {
        return None;
    }
    Some(out)
}

/// 解析 Minimal Live ISO UDP 53535 广播响应（JSON 或 `LINUX_INIT_ALIVE|...` 文本）
fn parse_udp_discover_reply(buf: &[u8], sender_ip: Ipv4Addr) -> Option<DiscoveredMdnsHost> {
    let text = std::str::from_utf8(buf).ok()?.trim();
    if let Some(rest) = text.strip_prefix("LINUX_INIT_ALIVE|") {
        let cols: Vec<&str> = rest.split('|').collect();
        let hostname = cols.first().copied().unwrap_or("linux-init-live").trim();
        let ssh_port = cols
            .get(1)
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(22);
        let mac = cols.get(2).copied().unwrap_or("").trim().to_string();
        let vlans_summary = cols.get(3).copied().unwrap_or("").trim().to_string();
        let hardware_summary = cols.get(4).copied().unwrap_or("").trim().to_string();
        let os_hint = cols
            .get(5)
            .copied()
            .unwrap_or("LinuxInitLive")
            .trim()
            .to_string();
        let ip_s = sender_ip.to_string();
        return Some(DiscoveredMdnsHost {
            id: format!("{}:{}", ip_s, ssh_port),
            instance_name: format!("{}._linux-init._tcp.local", hostname),
            hostname: hostname.to_string(),
            ip: ip_s,
            ssh_port,
            mac,
            is_live_installer: true,
            os_hint,
            vlans_summary,
            hardware_summary,
            discovery_via: "udp_broadcast".to_string(),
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
            let ip_s = sender_ip.to_string();
            return Some(DiscoveredMdnsHost {
                id: format!("{}:{}", ip_s, ssh_port),
                instance_name: format!("{}._linux-init._tcp.local", hostname),
                hostname,
                ip: ip_s,
                ssh_port,
                mac: v
                    .get("mac")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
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
                discovery_via: "udp_broadcast".to_string(),
            });
        }
    }
    None
}

fn enumerate_local_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut set: HashSet<Ipv4Addr> = HashSet::new();
    let probes = [
        "192.168.1.1:80",
        "192.168.0.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "223.5.5.5:53",
    ];
    for target in probes {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                    let ip = *local.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        set.insert(ip);
                    }
                }
            }
        }
    }
    // Also parse Windows `ipconfig` / Unix `hostname -I` for multi-NIC / VLAN-attached host adapters
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = std::process::Command::new("ipconfig").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if line.contains("IPv4") {
                    if let Some((_, rhs)) = line.split_once(':') {
                        let cand = rhs
                            .trim()
                            .trim_end_matches("(Preferred)")
                            .trim_end_matches("(首选)")
                            .trim();
                        if let Ok(ip) = cand.parse::<Ipv4Addr>() {
                            if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                                set.insert(ip);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut list: Vec<Ipv4Addr> = set.into_iter().collect();
    list.sort();
    list
}

/// 并发扫描局域网内所有 mDNS (`_linux-init._tcp.local`, `_ssh._tcp.local`) 及 UDP 广播待装机主机
pub async fn discover_lan_hosts(timeout_ms: u64) -> Result<Vec<DiscoveredMdnsHost>, String> {
    let clamped_ms = timeout_ms.clamp(400, 8000);
    tokio::task::spawn_blocking(move || discover_lan_hosts_blocking(clamped_ms))
        .await
        .map_err(|e| format!("局域网发现任务异常: {}", e))?
}

fn discover_lan_hosts_blocking(timeout_ms: u64) -> Result<Vec<DiscoveredMdnsHost>, String> {
    let services = ["_linux-init._tcp.local", "_ssh._tcp.local"];
    let query_qu = build_mdns_ptr_query(&services, true);
    let query_qm = build_mdns_ptr_query(&services, false);

    let local_ips = enumerate_local_ipv4_addrs();
    let bind_targets: Vec<Ipv4Addr> = if local_ips.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        let mut v = local_ips.clone();
        if !v.contains(&Ipv4Addr::UNSPECIFIED) {
            v.push(Ipv4Addr::UNSPECIFIED);
        }
        v
    };

    let mut sockets: Vec<(Ipv4Addr, UdpSocket)> = Vec::new();
    for lip in bind_targets {
        let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
            continue;
        };
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_broadcast(true);
        let _ = sock.set_nonblocking(true);
        let addr = SocketAddrV4::new(lip, 0);
        if sock.bind(&addr.into()).is_err() {
            continue;
        }
        if !lip.is_unspecified() {
            let _ = sock.set_multicast_if_v4(&lip);
            let _ = sock.join_multicast_v4(&MDNS_MULTICAST_V4, &lip);
            let _ = sock.set_multicast_ttl_v4(255);
        }
        sockets.push((lip, sock.into()));
    }

    if sockets.is_empty() {
        return Err("无法创建局域网 UDP mDNS 发现套接字".to_string());
    }

    let send_probes = |socks: &[(Ipv4Addr, UdpSocket)]| {
        let mdns_dest = SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT);
        let bcast_dest = SocketAddrV4::new(Ipv4Addr::BROADCAST, UDP_DISCOVER_PORT);
        for (lip, s) in socks {
            let _ = s.send_to(&query_qu, mdns_dest);
            let _ = s.send_to(&query_qm, mdns_dest);
            let _ = s.send_to(UDP_DISCOVER_MAGIC, bcast_dest);
            if !lip.is_unspecified() {
                let oct = lip.octets();
                let subnet_bcast = SocketAddrV4::new(
                    Ipv4Addr::new(oct[0], oct[1], oct[2], 255),
                    UDP_DISCOVER_PORT,
                );
                let _ = s.send_to(UDP_DISCOVER_MAGIC, subnet_bcast);
            }
        }
    };

    send_probes(&sockets);

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    let mut second_probe_sent = false;

    let mut inst_to_svc: HashMap<String, String> = HashMap::new();
    let mut inst_to_srv: HashMap<String, (String, u16)> = HashMap::new();
    let mut inst_to_txt: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut host_to_ip: HashMap<String, Ipv4Addr> = HashMap::new();
    let mut inst_fallback_ip: HashMap<String, Ipv4Addr> = HashMap::new();
    let mut by_ip_udp: HashMap<String, DiscoveredMdnsHost> = HashMap::new();

    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        if !second_probe_sent && start.elapsed() >= Duration::from_millis(350) {
            send_probes(&sockets);
            second_probe_sent = true;
        }
        let mut any_data = false;
        for (_, sock) in &sockets {
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        any_data = true;
                        let sender_ip = match src {
                            SocketAddr::V4(v4) => *v4.ip(),
                            _ => continue,
                        };
                        let pkt = &buf[..n];
                        if let Some(udp_host) = parse_udp_discover_reply(pkt, sender_ip) {
                            by_ip_udp.insert(udp_host.ip.clone(), udp_host);
                            continue;
                        }
                        if let Some(parsed) = parse_mdns_packet(pkt, sender_ip) {
                            for (svc, inst) in parsed.ptr_targets {
                                let k = inst.to_lowercase();
                                inst_to_svc.insert(k.clone(), svc.to_lowercase());
                                inst_fallback_ip.entry(k).or_insert(sender_ip);
                            }
                            for (inst, target, port) in parsed.srv_records {
                                let k = inst.to_lowercase();
                                inst_to_srv.insert(k.clone(), (target, port));
                                inst_fallback_ip.entry(k).or_insert(sender_ip);
                            }
                            for (inst, kv) in parsed.txt_records {
                                let k = inst.to_lowercase();
                                inst_to_txt.entry(k).or_default().extend(kv);
                            }
                            for (host, ip) in parsed.a_records {
                                host_to_ip.insert(host.to_lowercase(), ip);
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

    // Merge mDNS records + UDP broadcast records by IP
    let mut merged: HashMap<String, DiscoveredMdnsHost> = by_ip_udp;

    let all_instances: HashSet<String> = inst_to_svc
        .keys()
        .chain(inst_to_srv.keys())
        .cloned()
        .collect();

    for inst_key in all_instances {
        let svc = inst_to_svc
            .get(&inst_key)
            .map(|s| s.as_str())
            .unwrap_or("");
        let (target_host, port) = inst_to_srv
            .get(&inst_key)
            .cloned()
            .unwrap_or_else(|| (String::new(), 22));
        let txt = inst_to_txt.get(&inst_key);

        let ip = host_to_ip
            .get(&target_host.to_lowercase())
            .copied()
            .or_else(|| inst_fallback_ip.get(&inst_key).copied())
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        if ip.is_unspecified() || ip.is_loopback() {
            continue;
        }
        let ip_str = ip.to_string();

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
            inst_key
                .split("._")
                .next()
                .unwrap_or(&ip_str)
                .to_string()
        };

        let mac = txt
            .and_then(|m| m.get("mac"))
            .cloned()
            .unwrap_or_default();
        let os_hint = txt
            .and_then(|m| m.get("os"))
            .cloned()
            .unwrap_or_else(|| {
                if is_live {
                    "LinuxInitLive".into()
                } else {
                    "Linux (mDNS SSH)".into()
                }
            });
        let vlans_summary = txt
            .and_then(|m| m.get("vlans"))
            .cloned()
            .unwrap_or_default();
        let hardware_summary = txt
            .and_then(|m| m.get("hw"))
            .cloned()
            .unwrap_or_default();

        // Prefer richer live_installer metadata if same IP already present
        if let Some(existing) = merged.get_mut(&ip_str) {
            if is_live && !existing.is_live_installer {
                existing.is_live_installer = true;
                existing.os_hint = os_hint;
            }
            if existing.mac.is_empty() && !mac.is_empty() {
                existing.mac = mac;
            }
            if existing.vlans_summary.is_empty() && !vlans_summary.is_empty() {
                existing.vlans_summary = vlans_summary;
            }
            if existing.hardware_summary.is_empty() && !hardware_summary.is_empty() {
                existing.hardware_summary = hardware_summary;
            }
            existing.discovery_via = "mdns".to_string();
        } else {
            merged.insert(
                ip_str.clone(),
                DiscoveredMdnsHost {
                    id: format!("{}:{}", ip_str, port),
                    instance_name: inst_key,
                    hostname,
                    ip: ip_str,
                    ssh_port: port,
                    mac,
                    is_live_installer: is_live,
                    os_hint,
                    vlans_summary,
                    hardware_summary,
                    discovery_via: "mdns".to_string(),
                },
            );
        }
    }

    let mut list: Vec<DiscoveredMdnsHost> = merged.into_values().collect();
    list.sort_by(|a, b| {
        b.is_live_installer
            .cmp(&a.is_live_installer)
            .then(a.hostname.cmp(&b.hostname))
            .then(a.ip.cmp(&b.ip))
    });
    Ok(list)
}
