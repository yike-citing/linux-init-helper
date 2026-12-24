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
    struct IpAdapterUnicastAddressLh {
        length: u32,
        flags: u32,
        next: *mut IpAdapterUnicastAddressLh,
        lp_sockaddr: *const u8,
        i_sockaddr_length: i32,
        prefix_origin: i32,
        suffix_origin: i32,
        dad_state: i32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        on_link_prefix_length: u8,
    }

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
        let mut buf: Vec<u8> = vec![0u8; size as usize];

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
            buf.resize(size as usize, 0);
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
                        if !u.lp_sockaddr.is_null() && u.i_sockaddr_length >= 16 {
                            let sa_bytes = unsafe {
                                std::slice::from_raw_parts(
                                    u.lp_sockaddr,
                                    (u.i_sockaddr_length as usize).min(28),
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

pub fn compute_l2_auth_token_from_pubkey(openssh_pub: &str) -> String {
    let norm = openssh_pub
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let mut h = Sha256::new();
    h.update(format!("linit-l2-pk|{}", norm).as_bytes());
    hex::encode(h.finalize())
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
        let expected = sign_l2_setip_payload(&target_mac, cidr, nonce, tok);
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
                    match (open_live, close, sendpacket, next_ex, setnonblock, datalink) {
                        (Some(ol), Some(cl), Some(sp), Some(ne), Some(sn), Some(dl)) => {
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

        let mut open_handles: Vec<(u32, String, [u8; 6], PcapHandleGuard<'_>)> = Vec::new();
        for nic in nics {
            if nic.npf_device.is_empty() {
                continue;
            }
            let Ok(c_dev) = CString::new(nic.npf_device.as_str()) else {
                continue;
            };
            let mut errbuf = [0i8; 256];
            let h = unsafe { (lib.open_live)(c_dev.as_ptr(), 1600, 1, 50, errbuf.as_mut_ptr()) };
            if h.is_null() {
                continue;
            }
            let dl = unsafe { (lib.datalink)(h) };
            if dl != DLT_EN10MB {
                unsafe { (lib.close)(h) };
                continue;
            }
            let _ = unsafe { (lib.setnonblock)(h, 1, errbuf.as_mut_ptr()) };
            open_handles.push((
                nic.if_index,
                nic.friendly_name.clone(),
                nic.mac,
                PcapHandleGuard { lib: &lib, handle: h },
            ));
        }

        if open_handles.is_empty() {
            return out;
        }

        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let send_all = |handles: &[(u32, String, [u8; 6], PcapHandleGuard<'_>)]| {
            for (_, _, src_mac, guard) in handles {
                let frame = build_l2_88b5_discover_frame(*src_mac, &nonce[..12]);
                unsafe {
                    let _ = (lib.sendpacket)(guard.handle, frame.as_ptr(), frame.len() as c_int);
                }
            }
        };
        send_all(&open_handles);

        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms.clamp(400, 5000));
        let mut second_sent = false;
        let mut seen_cap = 0usize;

        while Instant::now() < deadline && seen_cap < 2048 {
            if !second_sent && start.elapsed() >= Duration::from_millis(320) {
                send_all(&open_handles);
                second_sent = true;
            }
            let mut any_pkt = false;
            for (if_index, nic_name, src_mac, guard) in &open_handles {
                for _ in 0..32 {
                    let mut hdr_ptr: *const PcapPkthdrWin = std::ptr::null();
                    let mut data_ptr: *const u8 = std::ptr::null();
                    let rc = unsafe { (lib.next_ex)(guard.handle, &mut hdr_ptr, &mut data_ptr) };
                    if rc != 1 || hdr_ptr.is_null() || data_ptr.is_null() {
                        break;
                    }
                    any_pkt = true;
                    seen_cap += 1;
                    let caplen = unsafe { ((*hdr_ptr).caplen as usize).min(2048) };
                    let bytes = unsafe { std::slice::from_raw_parts(data_ptr, caplen) };
                    if let Some(parsed) = parse_l2_ethernet_frame(bytes) {
                        // Ignore our own echoed frames
                        let from_self = match &parsed {
                            ParsedL2Frame::LinuxInitAlive { src_mac: sm, .. }
                            | ParsedL2Frame::LinuxInitSetIpOk { src_mac: sm, .. }
                            | ParsedL2Frame::ArpObservation { src_mac: sm, .. }
                            | ParsedL2Frame::LldpObservation { src_mac: sm, .. } => sm == src_mac,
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
            let h = unsafe { (lib.open_live)(c_dev.as_ptr(), 1600, 1, 50, errbuf.as_mut_ptr()) };
            if h.is_null() {
                continue;
            }
            if unsafe { (lib.datalink)(h) } != DLT_EN10MB {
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
        while Instant::now() < deadline {
            for (nic_name, guard) in &handles {
                let mut hdr_ptr: *const PcapPkthdrWin = std::ptr::null();
                let mut data_ptr: *const u8 = std::ptr::null();
                let rc = unsafe { (lib.next_ex)(guard.handle, &mut hdr_ptr, &mut data_ptr) };
                if rc != 1 || hdr_ptr.is_null() || data_ptr.is_null() {
                    continue;
                }
                let caplen = unsafe { ((*hdr_ptr).caplen as usize).min(2048) };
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
            "已向 {} 发送经 SHA-256 签名的纯二层临时设 IP 帧（未在 1.6s 内收到回执，请重新扫描确认）",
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

pub fn run_raw_l2_scan(nics: &[LocalL2Nic], timeout_ms: u64) -> RawL2ScanResult {
    npcap_dyn::run_raw_l2_scan(nics, timeout_ms)
}

/// 生成鉴权 Token（优先使用私钥公钥指纹，否则使用密码）并尝试通过 Npcap `0x88B5` 或 IPv6/受限广播发送签名临时设 IP 指令
pub fn assign_l2_temp_ip(req: &L2TempIpReq) -> Result<String, String> {
    let target_mac_bytes =
        parse_mac_bytes(&req.target_mac).ok_or_else(|| format!("无效的目标 MAC 地址: {}", req.target_mac))?;
    let cidr = req.target_ipv4_cidr.trim();
    crate::ops::shell_util::validate_ipv4_cidr_and_gw(cidr, None)?;

    let auth_token = if let Some(kp) = req
        .private_key_path
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let info = crate::ssh::keys::inspect_local_private_key(kp, req.passphrase.as_deref())
            .map_err(|e| format!("读取私钥计算二层签名失败: {}", e))?;
        compute_l2_auth_token_from_pubkey(&info.public_key_openssh)
    } else if let Some(pw) = req.auth_password.as_deref().filter(|s| !s.is_empty()) {
        compute_l2_auth_token_from_password(pw)
    } else {
        return Err("请先选择预置进 Live 镜像的 SSH 私钥或填写 Root 密码用于二层指令签名".to_string());
    };

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let payload = sign_l2_setip_payload(&req.target_mac, cidr, &nonce[..12], &auth_token);
    let nics = enumerate_local_l2_nics();

    // 1. Prefer pure L2 0x88B5 via Npcap when available
    if probe_npcap_runtime().available {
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
        for (v4, _) in &nic.ipv4_subnets {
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
                    let bcast = std::net::SocketAddrV4::new(Ipv4Addr::BROADCAST, UDP_DISCOVER_PORT);
                    if sock.send_to(payload.as_bytes(), &bcast.into()).is_ok() {
                        sent = true;
                    }
                }
            }
        }
    }

    if sent {
        Ok(format!(
            "已通过零驱动链路本地多播 (ff02::1) 与受限广播 (255.255.255.255) 向 {} 下发签名临时 IP 指令 ({})，请重新扫描确认",
            format_mac(target_mac_bytes),
            cidr
        ))
    } else {
        Err("未能发送二层临时设 IP 指令：无可用活动网卡".to_string())
    }
}

// ==================== Layer 1: Concurrent `:22` SSH Banner Probe on Link-Local Neighbors ====================

pub async fn probe_ipv6_link_local_ssh_neighbors(
    nics: &[LocalL2Nic],
    neighbors: &[OsL2Neighbor],
) -> Vec<Ipv6SshProbeHit> {
    let nic_map: HashMap<u32, &LocalL2Nic> = nics.iter().map(|n| (n.if_index, n)).collect();
    let mut mac_foreign_v4: HashMap<String, String> = HashMap::new();
    let mut targets: Vec<(u32, [u8; 6], Ipv6Addr)> = Vec::new();
    let mut seen_t: HashSet<(u32, Ipv6Addr)> = HashSet::new();

    for nb in neighbors {
        let Some(nic) = nic_map.get(&nb.if_index) else {
            continue;
        };
        let mk = normalize_mac_key(&nb.mac_str);
        match nb.ip {
            IpAddr::V4(v4) => {
                if !ipv4_matches_any_local(v4, &nic.ipv4_subnets) {
                    mac_foreign_v4.entry(mk).or_insert_with(|| v4.to_string());
                }
            }
            IpAddr::V6(v6) => {
                if is_ipv6_link_local(v6) && seen_t.insert((nb.if_index, v6)) {
                    targets.push((nb.if_index, nb.mac, v6));
                }
            }
        }
    }

    let sem = Arc::new(Semaphore::new(32));
    let mut handles = Vec::with_capacity(targets.len());
    for (if_index, mac, v6) in targets {
        let nic_name = nic_map
            .get(&if_index)
            .map(|n| n.friendly_name.clone())
            .unwrap_or_default();
        let mac_str = format_mac(mac);
        let foreign_v4 = mac_foreign_v4
            .get(&normalize_mac_key(&mac_str))
            .cloned()
            .unwrap_or_default();
        let permit_sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            let sa = SocketAddrV6::new(v6, 22, 0, if_index);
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
                        "SSH (TCP 22 可达)".to_string()
                    } else {
                        s
                    }
                }
                _ => "SSH (TCP 22 可达)".to_string(),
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
