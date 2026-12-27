use crate::models::L2TempIpReq;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

pub const ETHERTYPE_LINUX_INIT: u16 = 0x88B5;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
pub const ETHERTYPE_QINQ_8021AD: u16 = 0x88A8;
pub const ETHERTYPE_LLDP: u16 = 0x88CC;
pub const UDP_DISCOVER_PORT: u16 = 53535;
pub const MDNS_PORT: u16 = 5353;

/// 内核态 BPF 过滤表达式：仅捕获 0x88B5 / LLDP(0x88CC) / ARP（含 802.1Q VLAN），丢弃业务千兆流量
pub const NPCAP_L2_BPF_FILTER: &str =
    "ether proto 0x88b5 or ether proto 0x88cc or arp or (vlan and (ether proto 0x88b5 or ether proto 0x88cc or arp))";
pub const NPCAP_SETIP_BPF_FILTER: &str =
    "ether proto 0x88b5 or (vlan and ether proto 0x88b5)";
const NPCAP_MAX_PACKETS_PER_NIC: usize = 256;
const NPCAP_MAX_TOTAL_FRAMES: usize = 512;
const NPCAP_SNAPLEN_BYTES: i32 = 512;

/// 仅当显式开启 `LINIT_ENABLE_NPCAP_L2=1` 时才允许启动 Npcap 原始二层抓包（默认走零驱动双栈 mDNS + fe80::）
pub fn is_raw_l2_npcap_explicitly_enabled() -> bool {
    std::env::var("LINIT_ENABLE_NPCAP_L2")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

#[derive(Debug, Clone)]
pub struct LocalL2Nic {
    pub if_index: u32,
    pub ipv4_if_index: u32,
    pub guid_name: String,
    pub npf_device: String,
    pub friendly_name: String,
    pub mac: [u8; 6],
    pub mac_str: String,
    pub ipv4_subnets: Vec<(Ipv4Addr, u8)>,
    pub ipv6_link_local: Option<Ipv6Addr>,
}

#[derive(Debug, Clone)]
pub struct OsL2Neighbor {
    pub if_index: u32,
    pub mac: [u8; 6],
    pub mac_str: String,
    pub ip: IpAddr,
    pub state: i32,
}

#[derive(Debug, Clone)]
pub struct Ipv6SshProbeHit {
    pub if_index: u32,
    pub nic_name: String,
    pub mac_str: String,
    pub mac_vendor: String,
    pub ipv6_ll: Ipv6Addr,
    pub scoped_addr: String,
    pub ssh_banner: String,
    pub foreign_ipv4: String,
}

#[derive(Debug, Clone, Default)]
pub struct NpcapRuntimeInfo {
    pub available: bool,
    pub version: String,
    pub dll_path: String,
}

#[derive(Debug, Clone)]
pub enum ParsedL2Frame {
    LinuxInitAlive {
        src_mac: [u8; 6],
        vlan_id: Option<u16>,
        hostname: String,
        ssh_port: u16,
        mac: String,
        vlans_summary: String,
        hardware_summary: String,
        os_hint: String,
        product_serial: String,
        system_uuid: String,
        hardware_model: String,
        switch_port_hint: String,
        ipv4_addr: String,
        ipv6_fe80: String,
        live_auth_mode: String,
    },
    LinuxInitSetIpOk {
        src_mac: [u8; 6],
        vlan_id: Option<u16>,
        mac: String,
        applied_cidr: String,
    },
    ArpObservation {
        src_mac: [u8; 6],
        vlan_id: Option<u16>,
        sender_mac: [u8; 6],
        sender_ipv4: Ipv4Addr,
        is_announcement: bool,
    },
    LldpObservation {
        src_mac: [u8; 6],
        vlan_id: Option<u16>,
        chassis_mac: Option<String>,
        port_id: String,
        system_name: String,
        system_desc: String,
        mgmt_ips: Vec<IpAddr>,
        pvid: Option<u16>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct RawL2ScanResult {
    pub npcap_available: bool,
    pub npcap_version: String,
    pub frames: Vec<(u32, String, ParsedL2Frame)>,
}

// ==================== MAC Normalization & OUI Lookup ====================

pub fn format_mac(bytes: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub fn normalize_mac_key(mac: &str) -> String {
    mac.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let hex_only = normalize_mac_key(mac);
    if hex_only.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(&hex_only[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn is_unicast_valid_mac(bytes: [u8; 6]) -> bool {
    if bytes == [0, 0, 0, 0, 0, 0] || bytes == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] {
        return false;
    }
    (bytes[0] & 0x01) == 0
}

pub fn lookup_mac_vendor(mac: &str) -> String {
    let Some(b) = parse_mac_bytes(mac) else {
        return String::new();
    };
    let oui = format!("{:02x}:{:02x}:{:02x}", b[0], b[1], b[2]);
    let vendor = match oui.as_str() {
        "00:15:5d" => "Microsoft Hyper-V",
        "00:0c:29" | "00:50:56" | "00:05:69" => "VMware",
        "52:54:00" => "QEMU/KVM VirtIO",
        "00:16:3e" => "Proxmox/Xen",
        "08:00:27" => "VirtualBox",
        "00:1c:42" => "Parallels",
        "b8:27:eb" | "dc:a6:32" | "e4:5f:01" | "28:cd:c1" | "d8:3a:dd" | "2c:cf:67" => "Raspberry Pi",
        "24:0a:c4" | "30:ae:a4" | "dc:da:0c" => "Espressif",
        "00:04:4b" | "48:b0:2d" => "NVIDIA/Jetson",
        "00:1b:21" | "3c:fd:fe" | "a0:36:9f" | "b4:96:91" => "Intel",
        "00:e0:4c" | "52:54:ab" => "Realtek",
        "0c:c4:7a" | "ac:1f:6b" | "3c:ec:ef" => "Supermicro",
        "18:66:da" | "f8:bc:12" | "b0:83:fe" => "Dell",
        "3c:a8:2a" | "94:57:a5" => "HPE",
        "00:e0:fc" | "48:8e:ef" => "Huawei",
        "38:22:d6" | "70:ba:ef" => "H3C",
        _ => "",
    };
    vendor.to_string()
}

pub fn ipv4_in_subnet(ip: Ipv4Addr, net_ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net_ip) & mask)
}

pub fn is_valid_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}

pub fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    let o = ip.octets();
    o[0] == 0xfe && (o[1] & 0xc0) == 0x80
}

pub fn ipv4_matches_any_local(ip: Ipv4Addr, subnets: &[(Ipv4Addr, u8)]) -> bool {
    subnets.iter().any(|(net, pfx)| ipv4_in_subnet(ip, *net, *pfx))
}

/// 根据 IPv4 地址与掩码前缀长度计算真实子网定向广播地址（如 `10.1.20.36/21` -> `10.1.23.255`）
pub fn compute_subnet_broadcast(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 0 || prefix >= 31 {
        return Ipv4Addr::BROADCAST;
    }
    let host_mask = u32::MAX >> prefix;
    Ipv4Addr::from(u32::from(ip) | host_mask)
}

/// 判断是否为不应参与局域网/二层发现或 ProxyDHCP 的虚拟代理/TUN 网卡（Meta/Clash/Wintun/198.18.0.0/15）
pub fn is_virtual_tunnel_adapter(
    friendly_name: &str,
    description: &str,
    ipv4s: &[(Ipv4Addr, u8)],
) -> bool {
    let fname = friendly_name.to_lowercase();
    let desc = description.to_lowercase();
    let blocked_tokens = [
        "meta",
        "mihomo",
        "clash",
        "wintun",
        "wireguard",
        "sing-box",
        "tailscale",
        "zerotier",
        "tap-windows",
    ];
    if blocked_tokens
        .iter()
        .any(|tok| fname.contains(tok) || desc.contains(tok))
    {
        return true;
    }
    if !ipv4s.is_empty()
        && ipv4s.iter().all(|(ip, _)| {
            let o = ip.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        })
    {
        return true;
    }
    false
}

// ==================== Win32 ABI Layouts (verified against Windows SDK 10.0.26100.0) ====================

#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct SockAddrInet {
    pub family: u16,
    pub port: u16,
    pub data: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MibIpNetRow2 {
    pub address: SockAddrInet,
    pub interface_index: u32,
    pub interface_luid: u64,
    pub physical_address: [u8; 32],
    pub physical_address_length: u32,
    pub state: i32,
    pub flags: u8,
    pub _pad_flags: [u8; 3],
    pub reachability_time: u32,
}

#[repr(C)]
pub struct MibIpNetTable2 {
    pub num_entries: u32,
    pub _pad: u32,
    pub table: [MibIpNetRow2; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SocketAddress {
    pub lp_sockaddr: *const u8,
    pub i_sockaddr_length: i32,
}

#[repr(C)]
pub struct IpAdapterUnicastAddressLh {
    pub length: u32,
    pub flags: u32,
    pub next: *mut IpAdapterUnicastAddressLh,
    pub address: SocketAddress,
    pub prefix_origin: i32,
    pub suffix_origin: i32,
    pub dad_state: i32,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub lease_lifetime: u32,
    pub on_link_prefix_length: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PcapPkthdrWin {
    pub tv_sec: i32,
    pub tv_usec: i32,
    pub caplen: u32,
    pub len: u32,
}

// ==================== Win32 iphlpapi.dll FFI ====================

#[cfg(target_os = "windows")]
mod win_net {
    use super::*;
    use std::ffi::{c_char, c_void, CStr};

    const AF_UNSPEC: u32 = 0;
    const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0010;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_OPER_STATUS_UP: i32 = 1;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_TUNNEL: u32 = 131;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;

    #[repr(C)]
    struct IpAdapterAddressesPrefix {
        length: u32,
        if_index: u32,
        next: *mut IpAdapterAddressesPrefix,
        adapter_name: *const c_char,
        first_unicast_address: *const IpAdapterUnicastAddressLh,
        first_anycast: *const c_void,
        first_multicast: *const c_void,
        first_dns: *const c_void,
        dns_suffix: *const u16,
        description: *const u16,
        friendly_name: *const u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: i32,
        ipv6_if_index: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            adapter_addresses: *mut c_void,
            size_pointer: *mut u32,
        ) -> u32;
        fn GetIpNetTable2(family: u16, table: *mut *mut MibIpNetTable2) -> u32;
        fn FreeMibTable(memory: *mut c_void);
    }

    unsafe fn utf16_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }

    pub fn enumerate_local_l2_nics() -> Vec<LocalL2Nic> {
        let mut result = Vec::new();
        let flags = GAA_FLAG_INCLUDE_PREFIX
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16384;
        let mut buf: Vec<u64> = vec![0u64; (size as usize + 7) / 8];

        let mut ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
            )
        };
        if ret == ERROR_BUFFER_OVERFLOW && size > 0 && size <= 4 * 1024 * 1024 {
            buf.resize((size as usize + 7) / 8, 0);
            ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                )
            };
        }
        if ret != 0 {
            return result;
        }

        let mut cur = buf.as_ptr() as *const IpAdapterAddressesPrefix;
        let mut guard = 0usize;
        while !cur.is_null() && guard < 128 {
            guard += 1;
            let a = unsafe { &*cur };
            if a.oper_status == IF_OPER_STATUS_UP
                && a.if_type != IF_TYPE_SOFTWARE_LOOPBACK
                && a.if_type != IF_TYPE_PROP_VIRTUAL
                && a.if_type != IF_TYPE_TUNNEL
                && a.physical_address_length == 6
            {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&a.physical_address[..6]);
                if is_unicast_valid_mac(mac) {
                    let guid_name = if !a.adapter_name.is_null() {
                        unsafe { CStr::from_ptr(a.adapter_name).to_string_lossy().into_owned() }
                    } else {
                        String::new()
                    };
                    let description = unsafe { utf16_ptr_to_string(a.description) };
                    let friendly_name = unsafe { utf16_ptr_to_string(a.friendly_name) };
                    let mut ipv4_subnets = Vec::new();
                    let mut ipv6_ll = None;

                    let mut uptr = a.first_unicast_address;
                    let mut uguard = 0usize;
                    while !uptr.is_null() && uguard < 64 {
                        uguard += 1;
                        let u = unsafe { &*uptr };
                        if !u.address.lp_sockaddr.is_null() && u.address.i_sockaddr_length >= 16 {
                            let sa_bytes = unsafe {
                                std::slice::from_raw_parts(
                                    u.address.lp_sockaddr,
                                    (u.address.i_sockaddr_length as usize).min(28),
                                )
                            };
                            let fam = u16::from_ne_bytes([sa_bytes[0], sa_bytes[1]]);
                            if fam == AF_INET && sa_bytes.len() >= 8 {
                                let ip = Ipv4Addr::new(
                                    sa_bytes[4],
                                    sa_bytes[5],
                                    sa_bytes[6],
                                    sa_bytes[7],
                                );
                                if !ip.is_loopback() && !ip.is_unspecified() {
                                    let pfx = if u.on_link_prefix_length > 0 && u.on_link_prefix_length <= 32 {
                                        u.on_link_prefix_length
                                    } else if ip.is_link_local() {
                                        16
                                    } else {
                                        24
                                    };
                                    ipv4_subnets.push((ip, pfx));
                                }
                            } else if fam == AF_INET6 && sa_bytes.len() >= 24 {
                                let mut o = [0u8; 16];
                                o.copy_from_slice(&sa_bytes[8..24]);
                                let ip6 = Ipv6Addr::from(o);
                                if is_ipv6_link_local(ip6) && ipv6_ll.is_none() {
                                    ipv6_ll = Some(ip6);
                                }
                            }
                        }
                        uptr = u.next;
                    }

                    let if_index = if a.ipv6_if_index != 0 {
                        a.ipv6_if_index
                    } else {
                        a.if_index
                    };
                    let npf_device = if !guid_name.is_empty() {
                        format!(r"\Device\NPF_{}", guid_name)
                    } else {
                        String::new()
                    };
                    if is_virtual_tunnel_adapter(&friendly_name, &description, &ipv4_subnets) {
                        cur = a.next;
                        continue;
                    }
                    result.push(LocalL2Nic {
                        if_index,
                        ipv4_if_index: a.if_index,
                        guid_name,
                        npf_device,
                        friendly_name,
                        mac,
                        mac_str: format_mac(mac),
                        ipv4_subnets,
                        ipv6_link_local: ipv6_ll,
                    });
                }
            }
            cur = a.next;
        }
        result
    }

    struct MibTableGuard(*mut MibIpNetTable2);
    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeMibTable(self.0 as *mut c_void);
                }
            }
        }
    }

    pub fn read_os_l2_neighbors() -> Vec<OsL2Neighbor> {
        let mut out = Vec::new();
        let mut table_ptr: *mut MibIpNetTable2 = std::ptr::null_mut();
        let ret = unsafe { GetIpNetTable2(AF_UNSPEC as u16, &mut table_ptr) };
        if ret != 0 || table_ptr.is_null() {
            return out;
        }
        let _guard = MibTableGuard(table_ptr);
        let count = unsafe { (*table_ptr).num_entries as usize }.min(4096);
        let base_ptr = unsafe { (*table_ptr).table.as_ptr() };
        for i in 0..count {
            let row = unsafe { &*base_ptr.add(i) };
            // NL_NEIGHBOR_STATE: 0=Unreachable, 1=Incomplete, 2=Probe, 3=Delay, 4=Stale, 5=Reachable, 6=Permanent
            if row.state < 2 || row.physical_address_length != 6 {
                continue;
            }
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&row.physical_address[..6]);
            if !is_unicast_valid_mac(mac) {
                continue;
            }
            let ip = match row.address.family {
                AF_INET => {
                    let d = &row.address.data;
                    let v4 = Ipv4Addr::new(d[0], d[1], d[2], d[3]);
                    if !is_valid_unicast_ipv4(v4) {
                        continue;
                    }
                    IpAddr::V4(v4)
                }
                AF_INET6 => {
                    let d = &row.address.data;
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&d[4..20]);
                    let v6 = Ipv6Addr::from(o);
                    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                        continue;
                    }
                    IpAddr::V6(v6)
                }
                _ => continue,
            };
            out.push(OsL2Neighbor {
                if_index: row.interface_index,
                mac,
                mac_str: format_mac(mac),
                ip,
                state: row.state,
            });
        }
        out
    }
}

#[cfg(not(target_os = "windows"))]
mod win_net {
    use super::*;
    pub fn enumerate_local_l2_nics() -> Vec<LocalL2Nic> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            for (idx, ent) in rd.flatten().enumerate() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name == "lo" {
                    continue;
                }
                let p = ent.path();
                let oper = std::fs::read_to_string(p.join("operstate")).unwrap_or_default();
                if oper.trim() != "up" {
                    continue;
                }
                let mac_s = std::fs::read_to_string(p.join("address")).unwrap_or_default();
                let Some(mac) = parse_mac_bytes(mac_s.trim()) else {
                    continue;
                };
                if !is_unicast_valid_mac(mac) {
                    continue;
                }
                let if_index = std::fs::read_to_string(p.join("ifindex"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or((idx + 1) as u32);
                out.push(LocalL2Nic {
                    if_index,
                    ipv4_if_index: if_index,
                    guid_name: name.clone(),
                    npf_device: name.clone(),
                    friendly_name: name,
                    mac,
                    mac_str: format_mac(mac),
                    ipv4_subnets: Vec::new(),
                    ipv6_link_local: None,
                });
            }
        }
        out
    }

    pub fn read_os_l2_neighbors() -> Vec<OsL2Neighbor> {
        let mut out = Vec::new();
        if let Ok(txt) = std::fs::read_to_string("/proc/net/arp") {
            for line in txt.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 6 {
                    let Ok(ip) = cols[0].parse::<Ipv4Addr>() else { continue };
                    let Some(mac) = parse_mac_bytes(cols[3]) else { continue };
                    if is_unicast_valid_mac(mac) && is_valid_unicast_ipv4(ip) {
                        out.push(OsL2Neighbor {
                            if_index: 0,
                            mac,
                            mac_str: format_mac(mac),
                            ip: IpAddr::V4(ip),
                            state: 4,
                        });
                    }
                }
            }
        }
        out
    }
}

pub fn enumerate_local_l2_nics() -> Vec<LocalL2Nic> {
    win_net::enumerate_local_l2_nics()
}

pub fn read_os_l2_neighbors() -> Vec<OsL2Neighbor> {
    win_net::read_os_l2_neighbors()
}

pub fn resolve_scope_id_by_name(name: &str) -> Option<u32> {
    let target = name.trim().to_lowercase();
    if target.is_empty() {
        return None;
    }
    enumerate_local_l2_nics()
        .into_iter()
        .find(|n| {
            n.friendly_name.to_lowercase() == target
                || n.guid_name.to_lowercase() == target
                || n.if_index.to_string() == target
        })
        .map(|n| n.if_index)
}

// ==================== Layer-2 Wire Protocol Builders & Parsers (Pure Rust, Cross-Platform) ====================

pub fn build_l2_88b5_discover_frame(src_mac: [u8; 6], nonce_hex: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(64);
    frame.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_LINUX_INIT.to_be_bytes());
    let payload = format!("LINIT2|DISCOVER|{}", nonce_hex.trim());
    frame.extend_from_slice(payload.as_bytes());
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

pub fn build_l2_88b5_setip_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    signed_payload: &str,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(200);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_LINUX_INIT.to_be_bytes());
    frame.extend_from_slice(signed_payload.as_bytes());
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

pub fn compute_l2_auth_token_from_password(pwd: &str) -> String {
    let mut h = Sha256::new();
    h.update(format!("linit-l2-pw|{}", pwd).as_bytes());
    hex::encode(h.finalize())
}

#[deprecated(
    since = "0.5.0",
    note = "安全废弃：公开 SSH 公钥绝不可作为对称密钥计算二层认证签名，请改用零驱动 fe80::%scope_id SSH 直连配置 IP"
)]
pub fn compute_l2_auth_token_from_pubkey(_openssh_pub: &str) -> String {
    // 明确拒绝使用公开 SSH 公钥派生对称密钥
    String::new()
}

pub fn sign_l2_setip_payload(
    target_mac: &str,
    ipv4_cidr: &str,
    nonce: &str,
    auth_token: &str,
) -> String {
    let mac_norm = normalize_mac_key(target_mac);
    let mut h = Sha256::new();
    h.update(
        format!(
            "LINIT2-SETIP|{}|{}|{}|{}",
            mac_norm,
            ipv4_cidr.trim(),
            nonce.trim(),
            auth_token.trim()
        )
        .as_bytes(),
    );
    let sig = hex::encode(h.finalize());
    format!(
        "LINIT2|SETIP|{}|{}|{}|{}",
        mac_norm,
        ipv4_cidr.trim(),
        nonce.trim(),
        sig
    )
}

pub fn verify_l2_setip_payload(payload: &str, auth_tokens: &[String]) -> Option<(String, String)> {
    let cols: Vec<&str> = payload.trim_matches('\0').trim().split('|').collect();
    if cols.len() != 6 || cols[0] != "LINIT2" || cols[1] != "SETIP" {
        return None;
    }
    let target_mac = normalize_mac_key(cols[2]);
    let cidr = cols[3].trim();
    let nonce = cols[4].trim();
    let sig = cols[5].trim().to_ascii_lowercase();
    if target_mac.len() != 12 || nonce.is_empty() || sig.len() != 64 {
        return None;
    }
    for tok in auth_tokens {
        let clean_tok = tok.trim();
        // 拒绝空 Token 或过短的弱 Token（防止已废弃公钥函数返回的空字符串被误接受）
        if clean_tok.len() < 16 {
            continue;
        }
        let expected = sign_l2_setip_payload(&target_mac, cidr, nonce, clean_tok);
        let exp_sig = expected.rsplit('|').next().unwrap_or("");
        if exp_sig.eq_ignore_ascii_case(&sig) {
            return Some((target_mac, cidr.to_string()));
        }
    }
    None
}

pub fn parse_l2_ethernet_frame(frame: &[u8]) -> Option<ParsedL2Frame> {
    if frame.len() < 14 {
        return None;
    }
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);
    let mut offset = 12usize;
    let mut ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
    offset += 2;

    // Unwrap up to two 802.1Q / 802.1ad VLAN tags
    let mut vlan_id: Option<u16> = None;
    for _ in 0..2 {
        if (ethertype == ETHERTYPE_VLAN_8021Q || ethertype == ETHERTYPE_QINQ_8021AD)
            && offset + 4 <= frame.len()
        {
            let tci = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
            let vid = tci & 0x0FFF;
            if vid >= 1 && vid <= 4094 {
                vlan_id = Some(vid);
            }
            ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
            offset += 4;
        } else {
            break;
        }
    }

    let payload = &frame[offset..];
    match ethertype {
        ETHERTYPE_LINUX_INIT => parse_linux_init_l2_payload(src_mac, vlan_id, payload),
        ETHERTYPE_ARP => parse_arp_payload(src_mac, vlan_id, payload),
        ETHERTYPE_LLDP => parse_lldp_payload(src_mac, vlan_id, payload),
        _ => None,
    }
}

fn parse_linux_init_l2_payload(
    src_mac: [u8; 6],
    vlan_id: Option<u16>,
    payload: &[u8],
) -> Option<ParsedL2Frame> {
    let trimmed = match payload.iter().position(|b| *b == 0) {
        Some(pos) => &payload[..pos],
        None => payload,
    };
    let text = std::str::from_utf8(trimmed).ok()?.trim();
    if let Some(rest) = text.strip_prefix("LINIT2|ALIVE|") {
        let cols: Vec<&str> = rest.split('|').collect();
        let hostname = cols.first().copied().unwrap_or("linux-init-live").trim().to_string();
        let ssh_port = cols.get(1).and_then(|s| s.trim().parse::<u16>().ok()).unwrap_or(22);
        let mac_raw = cols.get(2).copied().unwrap_or("").trim();
        let mac = if mac_raw.is_empty() {
            format_mac(src_mac)
        } else {
            mac_raw.to_ascii_lowercase()
        };
        let vlans_summary = cols.get(3).copied().unwrap_or("").trim().to_string();
        let hardware_summary = cols.get(4).copied().unwrap_or("").trim().to_string();
        let os_hint = cols.get(5).copied().unwrap_or("LinuxInitLive").trim().to_string();
        let product_serial = cols.get(6).copied().unwrap_or("").trim().to_string();
        let system_uuid = cols.get(7).copied().unwrap_or("").trim().to_string();
        let hardware_model = cols.get(8).copied().unwrap_or("").trim().to_string();
        let switch_port_hint = cols.get(9).copied().unwrap_or("").trim().to_string();
        let ipv4_addr = cols.get(10).copied().unwrap_or("").trim().to_string();
        let ipv6_fe80 = cols.get(11).copied().unwrap_or("").trim().to_string();
        let live_auth_mode = cols
            .get(12)
            .copied()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        return Some(ParsedL2Frame::LinuxInitAlive {
            src_mac,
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
        });
    }
    if let Some(rest) = text.strip_prefix("LINIT2|SETIP_OK|") {
        let cols: Vec<&str> = rest.split('|').collect();
        if cols.len() >= 2 {
            return Some(ParsedL2Frame::LinuxInitSetIpOk {
                src_mac,
                vlan_id,
                mac: cols[0].trim().to_ascii_lowercase(),
                applied_cidr: cols[1].trim().to_string(),
            });
        }
    }
    None
}

fn parse_arp_payload(
    src_mac: [u8; 6],
    vlan_id: Option<u16>,
    payload: &[u8],
) -> Option<ParsedL2Frame> {
    if payload.len() < 28 {
        return None;
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    let hlen = payload[4];
    let plen = payload[5];
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&payload[8..14]);
    let spa = Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]);
    let tpa = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);
    if !is_unicast_valid_mac(sha) || !is_valid_unicast_ipv4(spa) {
        return None;
    }
    Some(ParsedL2Frame::ArpObservation {
        src_mac,
        vlan_id,
        sender_mac: sha,
        sender_ipv4: spa,
        is_announcement: spa == tpa,
    })
}

fn parse_lldp_payload(
    src_mac: [u8; 6],
    vlan_id: Option<u16>,
    payload: &[u8],
) -> Option<ParsedL2Frame> {
    let mut pos = 0usize;
    let mut chassis_mac = None;
    let mut port_id = String::new();
    let mut system_name = String::new();
    let mut system_desc = String::new();
    let mut mgmt_ips = Vec::new();
    let mut pvid = None;
    let mut saw_tlv = false;

    while pos + 2 <= payload.len() {
        let hdr = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let tlv_type = hdr >> 9;
        let tlv_len = (hdr & 0x01ff) as usize;
        pos += 2;
        if tlv_type == 0 {
            break; // End of LLDPDU
        }
        if pos + tlv_len > payload.len() {
            break;
        }
        let val = &payload[pos..pos + tlv_len];
        pos += tlv_len;
        saw_tlv = true;

        match tlv_type {
            1 => {
                // Chassis ID: subtype 4 = MAC address
                if val.len() == 7 && val[0] == 4 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&val[1..7]);
                    if is_unicast_valid_mac(m) {
                        chassis_mac = Some(format_mac(m));
                    }
                }
            }
            2 => {
                // Port ID
                if val.len() > 1 {
                    let subtype = val[0];
                    let body = &val[1..];
                    if subtype == 3 && body.len() == 6 {
                        let mut m = [0u8; 6];
                        m.copy_from_slice(body);
                        port_id = format_mac(m);
                    } else {
                        let s = String::from_utf8_lossy(body).trim().to_string();
                        if !s.is_empty() {
                            port_id = s;
                        }
                    }
                }
            }
            5 => {
                system_name = String::from_utf8_lossy(val).trim().to_string();
            }
            6 => {
                system_desc = String::from_utf8_lossy(val)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(80)
                    .collect();
            }
            8 => {
                // Management Address: addr_len(1), subtype(1), addr(...)
                if val.len() >= 6 {
                    let alen = val[0] as usize;
                    if alen >= 5 && 1 + alen <= val.len() {
                        let af = val[1];
                        let addr = &val[2..1 + alen];
                        if af == 1 && addr.len() == 4 {
                            let ip4 = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
                            if is_valid_unicast_ipv4(ip4) {
                                mgmt_ips.push(IpAddr::V4(ip4));
                            }
                        } else if af == 2 && addr.len() == 16 {
                            let mut o = [0u8; 16];
                            o.copy_from_slice(addr);
                            mgmt_ips.push(IpAddr::V6(Ipv6Addr::from(o)));
                        }
                    }
                }
            }
            127 => {
                // Organizationally Specific: IEEE 802.1 PVID = 00-80-C2, subtype 1
                if val.len() >= 6 && val[0] == 0x00 && val[1] == 0x80 && val[2] == 0xC2 && val[3] == 0x01 {
                    let v = u16::from_be_bytes([val[4], val[5]]);
                    if v >= 1 && v <= 4094 {
                        pvid = Some(v);
                    }
                }
            }
            _ => {}
        }
    }

    if !saw_tlv {
        return None;
    }
    Some(ParsedL2Frame::LldpObservation {
        src_mac,
        vlan_id,
        chassis_mac,
        port_id,
        system_name,
        system_desc,
        mgmt_ips,
        pvid,
    })
}

// ==================== Dynamic Optional Npcap (`wpcap.dll`) Loader ====================

#[cfg(target_os = "windows")]
mod npcap_dyn {
    use super::*;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const DLT_EN10MB: c_int = 1;
    const PCAP_NETMASK_UNKNOWN: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    struct BpfProgram {
        bf_len: u32,
        bf_insns: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: *mut c_void, dw_flags: u32) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> c_int;
    }

    type FnPcapLibVersion = unsafe extern "C" fn() -> *const c_char;
    type FnPcapOpenLive = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
    type FnPcapClose = unsafe extern "C" fn(*mut c_void);
    type FnPcapSendPacket = unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int;
    type FnPcapNextEx = unsafe extern "C" fn(*mut c_void, *mut *const PcapPkthdrWin, *mut *const u8) -> c_int;
    type FnPcapSetNonblock = unsafe extern "C" fn(*mut c_void, c_int, *mut c_char) -> c_int;
    type FnPcapDatalink = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnPcapCompile =
        unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
    type FnPcapSetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
    type FnPcapFreeCode = unsafe extern "C" fn(*mut BpfProgram);

    struct NpcapLib {
        module: *mut c_void,
        dll_path: String,
        version: String,
        open_live: FnPcapOpenLive,
        close: FnPcapClose,
        sendpacket: FnPcapSendPacket,
        next_ex: FnPcapNextEx,
        setnonblock: FnPcapSetNonblock,
        datalink: FnPcapDatalink,
        compile: FnPcapCompile,
        setfilter: FnPcapSetFilter,
        freecode: FnPcapFreeCode,
    }

    impl Drop for NpcapLib {
        fn drop(&mut self) {
            if !self.module.is_null() {
                unsafe {
                    FreeLibrary(self.module);
                }
            }
        }
    }

    impl NpcapLib {
        unsafe fn sym<T: Copy>(module: *mut c_void, name: &[u8]) -> Option<T> {
            let p = GetProcAddress(module, name.as_ptr() as *const c_char);
            if p.is_null() {
                None
            } else {
                Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
            }
        }

        fn apply_bpf_filter(&self, handle: *mut c_void, expr: &str) -> bool {
            let Ok(c_expr) = CString::new(expr) else {
                return false;
            };
            let mut prog = BpfProgram {
                bf_len: 0,
                bf_insns: std::ptr::null_mut(),
            };
            let rc_compile = unsafe {
                (self.compile)(handle, &mut prog, c_expr.as_ptr(), 1, PCAP_NETMASK_UNKNOWN)
            };
            if rc_compile != 0 {
                return false;
            }
            let rc_set = unsafe { (self.setfilter)(handle, &mut prog) };
            unsafe {
                (self.freecode)(&mut prog);
            }
            rc_set == 0
        }

        fn load() -> Option<Self> {
            let candidates: &[(&str, u32)] = &[
                (
                    r"C:\Windows\System32\Npcap\wpcap.dll",
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                ),
                (r"C:\Windows\System32\wpcap.dll", LOAD_LIBRARY_SEARCH_SYSTEM32),
            ];
            for (path, flags) in candidates {
                if !std::path::Path::new(path).exists() {
                    continue;
                }
                let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
                let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), *flags) };
                if module.is_null() {
                    continue;
                }
                let loaded = unsafe {
                    let lib_ver: Option<FnPcapLibVersion> = Self::sym(module, b"pcap_lib_version\0");
                    let open_live: Option<FnPcapOpenLive> = Self::sym(module, b"pcap_open_live\0");
                    let close: Option<FnPcapClose> = Self::sym(module, b"pcap_close\0");
                    let sendpacket: Option<FnPcapSendPacket> = Self::sym(module, b"pcap_sendpacket\0");
                    let next_ex: Option<FnPcapNextEx> = Self::sym(module, b"pcap_next_ex\0");
                    let setnonblock: Option<FnPcapSetNonblock> = Self::sym(module, b"pcap_setnonblock\0");
                    let datalink: Option<FnPcapDatalink> = Self::sym(module, b"pcap_datalink\0");
                    let compile: Option<FnPcapCompile> = Self::sym(module, b"pcap_compile\0");
                    let setfilter: Option<FnPcapSetFilter> = Self::sym(module, b"pcap_setfilter\0");
                    let freecode: Option<FnPcapFreeCode> = Self::sym(module, b"pcap_freecode\0");
                    match (
                        open_live,
                        close,
                        sendpacket,
                        next_ex,
                        setnonblock,
                        datalink,
                        compile,
                        setfilter,
                        freecode,
                    ) {
                        (
                            Some(ol),
                            Some(cl),
                            Some(sp),
                            Some(ne),
                            Some(sn),
                            Some(dl),
                            Some(cp),
                            Some(sf),
                            Some(fc),
                        ) => {
                            let version = lib_ver
                                .and_then(|f| {
                                    let p = f();
                                    if p.is_null() {
                                        None
                                    } else {
                                        Some(CStr::from_ptr(p).to_string_lossy().into_owned())
                                    }
                                })
                                .unwrap_or_else(|| "Npcap".into());
                            Some(Self {
                                module,
                                dll_path: (*path).to_string(),
                                version,
                                open_live: ol,
                                close: cl,
                                sendpacket: sp,
                                next_ex: ne,
                                setnonblock: sn,
                                datalink: dl,
                                compile: cp,
                                setfilter: sf,
                                freecode: fc,
                            })
                        }
                        _ => None,
                    }
                };
                if let Some(lib) = loaded {
                    return Some(lib);
                }
                unsafe {
                    FreeLibrary(module);
                }
            }
            None
        }
    }

    struct PcapHandleGuard<'a> {
        lib: &'a NpcapLib,
        handle: *mut c_void,
    }
    impl<'a> Drop for PcapHandleGuard<'a> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    (self.lib.close)(self.handle);
                }
            }
        }
    }

    pub fn probe_npcap_runtime() -> NpcapRuntimeInfo {
        match NpcapLib::load() {
            Some(lib) => NpcapRuntimeInfo {
                available: true,
                version: lib.version.clone(),
                dll_path: lib.dll_path.clone(),
            },
            None => NpcapRuntimeInfo::default(),
        }
    }

    pub fn run_raw_l2_scan(nics: &[LocalL2Nic], timeout_ms: u64) -> RawL2ScanResult {
        let Some(lib) = NpcapLib::load() else {
            return RawL2ScanResult::default();
        };
        let mut out = RawL2ScanResult {
            npcap_available: true,
            npcap_version: lib.version.clone(),
            frames: Vec::new(),
        };

        let mut open_handles: Vec<(u32, String, [u8; 6], usize, PcapHandleGuard<'_>)> = Vec::new();
        for nic in nics {
            if nic.npf_device.is_empty() {
                continue;
            }
            let Ok(c_dev) = CString::new(nic.npf_device.as_str()) else {
                continue;
            };
            let mut errbuf = [0i8; 256];
            // 截断 snaplen 为 512 字节且强制安装内核态 BPF 过滤器，彻底防止千兆业务流量打满用户态缓冲
            let h = unsafe {
                (lib.open_live)(
                    c_dev.as_ptr(),
                    NPCAP_SNAPLEN_BYTES as c_int,
                    1,
                    50,
                    errbuf.as_mut_ptr(),
                )
            };
            if h.is_null() {
                continue;
            }
            let dl = unsafe { (lib.datalink)(h) };
            if dl != DLT_EN10MB {
                unsafe { (lib.close)(h) };
                continue;
            }
            if !lib.apply_bpf_filter(h, NPCAP_L2_BPF_FILTER) {
                // 拒绝在无 BPF 过滤器的情况下裸抓全网流量
                unsafe { (lib.close)(h) };
                continue;
            }
            let _ = unsafe { (lib.setnonblock)(h, 1, errbuf.as_mut_ptr()) };
            open_handles.push((
                nic.if_index,
                nic.friendly_name.clone(),
                nic.mac,
                0usize,
                PcapHandleGuard { lib: &lib, handle: h },
            ));
        }

        if open_handles.is_empty() {
            return out;
        }

        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let send_all = |handles: &[(u32, String, [u8; 6], usize, PcapHandleGuard<'_>)]| {
            for (_, _, src_mac, _, guard) in handles {
                let frame = build_l2_88b5_discover_frame(*src_mac, &nonce[..12]);
                unsafe {
                    let _ = (lib.sendpacket)(guard.handle, frame.as_ptr(), frame.len() as c_int);
                }
            }
        };
        send_all(&open_handles);

        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms.clamp(400, 4000));
        let mut second_sent = false;
        let mut seen_cap = 0usize;

        while Instant::now() < deadline
            && seen_cap < NPCAP_MAX_TOTAL_FRAMES
            && out.frames.len() < NPCAP_MAX_TOTAL_FRAMES
        {
            if !second_sent && start.elapsed() >= Duration::from_millis(320) {
                send_all(&open_handles);
                second_sent = true;
            }
            let mut any_pkt = false;
            for (if_index, nic_name, src_mac, nic_pkt_cnt, guard) in &mut open_handles {
                if *nic_pkt_cnt >= NPCAP_MAX_PACKETS_PER_NIC {
                    continue;
                }
                for _ in 0..16 {
                    if *nic_pkt_cnt >= NPCAP_MAX_PACKETS_PER_NIC
                        || seen_cap >= NPCAP_MAX_TOTAL_FRAMES
                    {
                        break;
                    }
                    let mut hdr_ptr: *const PcapPkthdrWin = std::ptr::null();
                    let mut data_ptr: *const u8 = std::ptr::null();
                    let rc = unsafe { (lib.next_ex)(guard.handle, &mut hdr_ptr, &mut data_ptr) };
                    if rc != 1 || hdr_ptr.is_null() || data_ptr.is_null() {
                        break;
                    }
                    any_pkt = true;
                    seen_cap += 1;
                    *nic_pkt_cnt += 1;
                    let caplen = unsafe {
                        ((*hdr_ptr).caplen as usize).min(NPCAP_SNAPLEN_BYTES as usize)
                    };
                    let bytes = unsafe { std::slice::from_raw_parts(data_ptr, caplen) };
                    if let Some(parsed) = parse_l2_ethernet_frame(bytes) {
                        // Ignore our own echoed frames
                        let from_self = match &parsed {
                            ParsedL2Frame::LinuxInitAlive { src_mac: sm, .. }
                            | ParsedL2Frame::LinuxInitSetIpOk { src_mac: sm, .. }
                            | ParsedL2Frame::ArpObservation { src_mac: sm, .. }
                            | ParsedL2Frame::LldpObservation { src_mac: sm, .. } => *sm == *src_mac,
                        };
                        if !from_self {
                            out.frames.push((*if_index, nic_name.clone(), parsed));
                        }
                    }
                }
            }
            if !any_pkt {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        out
    }

    pub fn send_l2_signed_setip(
        nics: &[LocalL2Nic],
        target_mac: [u8; 6],
        scope_id: Option<u32>,
        signed_payload: &str,
    ) -> Result<String, String> {
        let lib = NpcapLib::load()
            .ok_or_else(|| "本机未检测到 Npcap (wpcap.dll)，无法发送纯二层 0x88B5 设 IP 帧".to_string())?;
        let selected: Vec<&LocalL2Nic> = nics
            .iter()
            .filter(|n| !n.npf_device.is_empty() && scope_id.map(|s| s == n.if_index).unwrap_or(true))
            .collect();
        if selected.is_empty() {
            return Err("未找到可用的物理以太网卡用于发送纯二层指令".to_string());
        }

        let mut sent_any = false;
        let mut handles = Vec::new();
        for nic in selected {
            let Ok(c_dev) = CString::new(nic.npf_device.as_str()) else { continue };
            let mut errbuf = [0i8; 256];
            let h = unsafe {
                (lib.open_live)(
                    c_dev.as_ptr(),
                    NPCAP_SNAPLEN_BYTES as c_int,
                    1,
                    50,
                    errbuf.as_mut_ptr(),
                )
            };
            if h.is_null() {
                continue;
            }
            if unsafe { (lib.datalink)(h) } != DLT_EN10MB {
                unsafe { (lib.close)(h) };
                continue;
            }
            if !lib.apply_bpf_filter(h, NPCAP_SETIP_BPF_FILTER) {
                unsafe { (lib.close)(h) };
                continue;
            }
            let _ = unsafe { (lib.setnonblock)(h, 1, errbuf.as_mut_ptr()) };
            let frame = build_l2_88b5_setip_frame(nic.mac, target_mac, signed_payload);
            let rc = unsafe { (lib.sendpacket)(h, frame.as_ptr(), frame.len() as c_int) };
            if rc == 0 {
                sent_any = true;
            }
            handles.push((nic.friendly_name.clone(), PcapHandleGuard { lib: &lib, handle: h }));
        }
        if !sent_any {
            return Err("Npcap 打开网卡或发送 0x88B5 帧失败（请确认已允许非管理员访问 Npcap 或以管理员运行）".to_string());
        }

        let want_mac = format_mac(target_mac);
        let deadline = Instant::now() + Duration::from_millis(1600);
        let mut seen = 0usize;
        while Instant::now() < deadline && seen < 128 {
            for (nic_name, guard) in &handles {
                let mut hdr_ptr: *const PcapPkthdrWin = std::ptr::null();
                let mut data_ptr: *const u8 = std::ptr::null();
                let rc = unsafe { (lib.next_ex)(guard.handle, &mut hdr_ptr, &mut data_ptr) };
                if rc != 1 || hdr_ptr.is_null() || data_ptr.is_null() {
                    continue;
                }
                seen += 1;
                let caplen = unsafe {
                    ((*hdr_ptr).caplen as usize).min(NPCAP_SNAPLEN_BYTES as usize)
                };
                let bytes = unsafe { std::slice::from_raw_parts(data_ptr, caplen) };
                if let Some(ParsedL2Frame::LinuxInitSetIpOk { mac, applied_cidr, .. }) =
                    parse_l2_ethernet_frame(bytes)
                {
                    if normalize_mac_key(&mac) == normalize_mac_key(&want_mac) {
                        return Ok(format!(
                            "已通过网卡 [{}] 纯二层 0x88B5 帧确认设备 {} 临时挂载 IPv4: {}",
                            nic_name, want_mac, applied_cidr
                        ));
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(format!(
            "已向 {} 发送经独立预共享密钥签名的纯二层临时设 IP 帧（未在 1.6s 内收到回执，请重新扫描确认）",
            want_mac
        ))
    }
}

#[cfg(not(target_os = "windows"))]
mod npcap_dyn {
    use super::*;
    pub fn probe_npcap_runtime() -> NpcapRuntimeInfo {
        NpcapRuntimeInfo::default()
    }
    pub fn run_raw_l2_scan(_nics: &[LocalL2Nic], _timeout_ms: u64) -> RawL2ScanResult {
        RawL2ScanResult::default()
    }
    pub fn send_l2_signed_setip(
        _nics: &[LocalL2Nic],
        _target_mac: [u8; 6],
        _scope_id: Option<u32>,
        _signed_payload: &str,
    ) -> Result<String, String> {
        Err("当前平台不支持 Windows Npcap (wpcap.dll) 纯二层发帧".to_string())
    }
}

pub fn probe_npcap_runtime() -> NpcapRuntimeInfo {
    npcap_dyn::probe_npcap_runtime()
}

/// 仅在显式启用 Npcap (`LINIT_ENABLE_NPCAP_L2=1`) 时执行带内核态 BPF 过滤与防流量打满上限的原始二层扫描
pub fn run_raw_l2_scan(nics: &[LocalL2Nic], timeout_ms: u64) -> RawL2ScanResult {
    run_raw_l2_scan_if_enabled(nics, timeout_ms, is_raw_l2_npcap_explicitly_enabled())
}

/// 带显式开关的 Npcap 原始二层扫描入口
pub fn run_raw_l2_scan_if_enabled(
    nics: &[LocalL2Nic],
    timeout_ms: u64,
    explicit_enable: bool,
) -> RawL2ScanResult {
    if !explicit_enable {
        return RawL2ScanResult::default();
    }
    npcap_dyn::run_raw_l2_scan(nics, timeout_ms)
}

#[cfg(target_os = "windows")]
fn force_ipv4_unicast_if(sock: &socket2::Socket, ipv4_if_index: u32) {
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
fn force_ipv4_unicast_if(_sock: &socket2::Socket, _ipv4_if_index: u32) {}

/// 使用独立预共享密钥发送二层临时设 IP 指令（严禁将公开 SSH 公钥作为对称密钥；无独立密钥时明确拒绝并指引改用零驱动 `fe80::` SSH 直连）
pub fn assign_l2_temp_ip(req: &L2TempIpReq) -> Result<String, String> {
    let target_mac_bytes =
        parse_mac_bytes(&req.target_mac).ok_or_else(|| format!("无效的目标 MAC 地址: {}", req.target_mac))?;
    let cidr = req.target_ipv4_cidr.trim();
    crate::ops::shell_util::validate_ipv4_cidr_and_gw(cidr, None)?;

    // 安全强制策略：彻底废除将公开 SSH 公钥当对称密钥的反模式；无独立预共享密钥时明确禁止 SETIP！
    let psk = req
        .auth_password
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let Some(pw) = psk else {
        return Err(
            "安全策略拒绝执行 L2 SETIP：禁止将公开 SSH 公钥作为对称签名密钥，且未提供独立预共享密钥。\
             推荐直接使用零驱动 IPv6 链路本地地址 (fe80::...%scope_id) 通过 SSH 免密直连目标主机后在加密会话内配置 IP；\
             如确需使用二层临时设 IP，必须显式填写独立预共享密钥 (auth_password)。"
                .to_string(),
        );
    };
    let auth_token = compute_l2_auth_token_from_password(pw);

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let payload = sign_l2_setip_payload(&req.target_mac, cidr, &nonce[..12], &auth_token);
    let nics = enumerate_local_l2_nics();

    // 1. Only use pure L2 0x88B5 via Npcap when explicitly enabled
    if is_raw_l2_npcap_explicitly_enabled() && probe_npcap_runtime().available {
        if let Ok(msg) = npcap_dyn::send_l2_signed_setip(&nics, target_mac_bytes, req.scope_id, &payload) {
            return Ok(msg);
        }
    }

    // 2. Zero-driver fallback: send signed SETIP over IPv6 ff02::1:53535 AND IPv4 255.255.255.255:53535
    let mut sent = false;
    for nic in &nics {
        if req.scope_id.map(|s| s != nic.if_index).unwrap_or(false) {
            continue;
        }
        if let Some(ll6) = nic.ipv6_link_local {
            if let Ok(sock) = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            ) {
                let _ = sock.set_multicast_if_v6(nic.if_index);
                let _ = sock.set_multicast_hops_v6(255);
                if sock
                    .bind(&SocketAddrV6::new(ll6, 0, 0, nic.if_index).into())
                    .is_ok()
                {
                    let dst = SocketAddrV6::new(
                        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
                        UDP_DISCOVER_PORT,
                        0,
                        nic.if_index,
                    );
                    if sock.send_to(payload.as_bytes(), &dst.into()).is_ok() {
                        sent = true;
                    }
                }
            }
        }
        for (v4, pfx) in &nic.ipv4_subnets {
            if let Ok(sock) = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            ) {
                let _ = sock.set_broadcast(true);
                if sock
                    .bind(&std::net::SocketAddrV4::new(*v4, 0).into())
                    .is_ok()
                {
                    force_ipv4_unicast_if(&sock, nic.ipv4_if_index);
                    let bcast = std::net::SocketAddrV4::new(Ipv4Addr::BROADCAST, UDP_DISCOVER_PORT);
                    if sock.send_to(payload.as_bytes(), &bcast.into()).is_ok() {
                        sent = true;
                    }
                    let dir_bcast_ip = compute_subnet_broadcast(*v4, *pfx);
                    if dir_bcast_ip != Ipv4Addr::BROADCAST {
                        let dir_bcast = std::net::SocketAddrV4::new(dir_bcast_ip, UDP_DISCOVER_PORT);
                        if sock.send_to(payload.as_bytes(), &dir_bcast.into()).is_ok() {
                            sent = true;
                        }
                    }
                }
            }
        }
    }

    if sent {
        Ok(format!(
            "已通过零驱动链路本地多播 (ff02::1) 与受限广播 (255.255.255.255) 向 {} 下发独立预共享密钥签名临时 IP 指令 ({})，请重新扫描确认",
            format_mac(target_mac_bytes),
            cidr
        ))
    } else {
        Err("未能发送二层临时设 IP 指令：无可用活动网卡".to_string())
    }
}

// ==================== Layer 1: Targeted `:22` SSH Verification (Zero Blind ND Port Scan) ====================

/// 已废弃的全量 OS ND 表盲扫入口：为防止触发企业网 EDR 横向端口扫描告警，不再扫描任意无关邻居。
/// 请改用 `probe_candidate_ipv6_ssh_hosts` 仅对已发现的 `_linux-init._tcp` / 目标候选主机做 `:22` 连通校验。
pub async fn probe_ipv6_link_local_ssh_neighbors(
    _nics: &[LocalL2Nic],
    _neighbors: &[OsL2Neighbor],
) -> Vec<Ipv6SshProbeHit> {
    Vec::new()
}

/// 仅对已通过 `_linux-init._tcp` / `_ssh._tcp` / UDP 53535 / 0x88B5 发现的候选主机进行 `:22` 连通校验与 SSH Banner 读取
pub async fn probe_candidate_ipv6_ssh_hosts(
    nics: &[LocalL2Nic],
    candidates: &[(u32, String, Ipv6Addr, u16, String)],
) -> Vec<Ipv6SshProbeHit> {
    let nic_map: HashMap<u32, &LocalL2Nic> = nics.iter().map(|n| (n.if_index, n)).collect();
    let mut targets: Vec<(u32, String, Ipv6Addr, u16, String)> = Vec::new();
    let mut seen_t: HashSet<(u32, Ipv6Addr, u16)> = HashSet::new();

    for (if_index, mac_str, v6, port, foreign_v4) in candidates {
        if *if_index == 0 || !is_ipv6_link_local(*v6) {
            continue;
        }
        let target_port = if *port == 0 { 22 } else { *port };
        if seen_t.insert((*if_index, *v6, target_port)) {
            targets.push((
                *if_index,
                mac_str.clone(),
                *v6,
                target_port,
                foreign_v4.clone(),
            ));
        }
    }

    let sem = Arc::new(Semaphore::new(8));
    let mut handles = Vec::with_capacity(targets.len());
    for (if_index, mac_str, v6, port, foreign_v4) in targets {
        let nic_name = nic_map
            .get(&if_index)
            .map(|n| n.friendly_name.clone())
            .unwrap_or_default();
        let permit_sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            let sa = SocketAddrV6::new(v6, port, 0, if_index);
            let Ok(Ok(mut stream)) =
                tokio::time::timeout(Duration::from_millis(280), tokio::net::TcpStream::connect(sa))
                    .await
            else {
                return None;
            };
            let mut buf = [0u8; 160];
            let banner = match tokio::time::timeout(Duration::from_millis(220), stream.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    let s = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if s.is_empty() {
                        format!("SSH (TCP {} 可达)", port)
                    } else {
                        s
                    }
                }
                _ => format!("SSH (TCP {} 可达)", port),
            };
            Some(Ipv6SshProbeHit {
                if_index,
                nic_name,
                mac_vendor: lookup_mac_vendor(&mac_str),
                mac_str,
                ipv6_ll: v6,
                scoped_addr: format!("{}%{}", v6, if_index),
                ssh_banner: banner,
                foreign_ipv4: foreign_v4,
            })
        }));
    }

    let mut hits = Vec::new();
    for h in handles {
        if let Ok(Some(hit)) = h.await {
            hits.push(hit);
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)]
    fn test_pubkey_symmetric_token_rejected_and_setip_requires_psk() {
        let pk_tok = compute_l2_auth_token_from_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host");
        assert!(pk_tok.is_empty(), "public SSH key must NEVER produce a symmetric auth token");

        let forged = sign_l2_setip_payload("dc:a6:32:11:22:33", "192.168.1.50/24", "n1", &pk_tok);
        assert!(verify_l2_setip_payload(&forged, &[pk_tok]).is_none());

        // SETIP without independent PSK (even when private_key_path is passed) MUST be rejected with fe80:: SSH guidance
        let req = L2TempIpReq {
            target_mac: "dc:a6:32:11:22:33".into(),
            target_ipv4_cidr: "192.168.1.50/24".into(),
            scope_id: Some(12),
            auth_password: None,
            private_key_path: Some("C:\\Users\\demo\\.ssh\\id_ed25519".into()),
            passphrase: None,
        };
        let err = assign_l2_temp_ip(&req).unwrap_err();
        assert!(err.contains("fe80::"));
        assert!(err.contains("公开 SSH 公钥"));
    }

    #[test]
    fn test_raw_l2_scan_disabled_without_explicit_flag_and_bpf_filter_present() {
        assert!(NPCAP_L2_BPF_FILTER.contains("0x88b5"));
        assert!(NPCAP_L2_BPF_FILTER.contains("0x88cc"));
        assert!(NPCAP_L2_BPF_FILTER.contains("arp"));
        let res = run_raw_l2_scan_if_enabled(&[], 500, false);
        assert!(!res.npcap_available);
        assert!(res.frames.is_empty());
    }

    #[test]
    fn test_win32_ip_adapter_unicast_address_lh_abi_offset_56() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<SocketAddress>(), 16);
            assert_eq!(std::mem::align_of::<SocketAddress>(), 8);
            assert_eq!(std::mem::offset_of!(IpAdapterUnicastAddressLh, address), 16);
            assert_eq!(std::mem::offset_of!(IpAdapterUnicastAddressLh, prefix_origin), 32);
            assert_eq!(
                std::mem::offset_of!(IpAdapterUnicastAddressLh, on_link_prefix_length),
                56
            );
        }
    }
}
