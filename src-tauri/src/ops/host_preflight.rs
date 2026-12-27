use crate::models::{HostNicPreflight, HostPreflightReport};
use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

/// 生成一键放行本工具所需入站端口（UDP 67/69/4011/5353/53535 + TCP 18080）的 Windows 管理员 PowerShell 命令
/// 显式指定 `-Name` 防止多次运行重复创建同名规则
pub fn build_firewall_fix_cmd() -> String {
    concat!(
        "New-NetFirewallRule -Name 'LinuxInitTool-Netboot-L2-UDP' -DisplayName 'LinuxInitTool-Netboot-L2-UDP' -Direction Inbound -Protocol UDP -LocalPort 67,69,4011,5353,53535 -Action Allow -Profile Any -ErrorAction SilentlyContinue; ",
        "New-NetFirewallRule -Name 'LinuxInitTool-HTTP-Boot-TCP' -DisplayName 'LinuxInitTool-HTTP-Boot-TCP' -Direction Inbound -Protocol TCP -LocalPort 18080 -Action Allow -Profile Any -ErrorAction SilentlyContinue"
    )
    .to_string()
}

/// 检测当前进程是否拥有管理员 UAC 提权令牌（Windows 原生 `OpenProcessToken` + `GetTokenInformation(TokenElevation)` FFI）
pub fn is_process_elevated_admin() -> bool {
    #[cfg(target_os = "windows")]
    {
        win_preflight::check_token_elevation()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// 检测本地离线 `webview2/` 或系统注册表 WebView2 Runtime 版本
pub fn detect_webview2_version() -> String {
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    {
        if exe_dir.join("webview2").join("msedgewebview2.exe").is_file() {
            return "offline-bundled".to_string();
        }
    }
    #[cfg(target_os = "windows")]
    {
        win_preflight::query_webview2_registry_version().unwrap_or_else(|| "not_installed".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        "non-windows".to_string()
    }
}

/// 枚举本机网卡（Windows 下直接调用 `iphlpapi.dll` `GetAdaptersAddresses`，避免 `ipconfig` 中文 CP936 乱码）
pub fn enumerate_preflight_nics() -> Vec<HostNicPreflight> {
    #[cfg(target_os = "windows")]
    {
        win_preflight::enumerate_adapters()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
mod win_preflight {
    use super::*;
    use std::ffi::{c_char, c_void};
    use std::net::Ipv6Addr;

    type HANDLE = *mut c_void;
    type HKEY = *mut c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    const HKEY_CURRENT_USER: HKEY = (0x8000_0001u32 as i32) as isize as HKEY;
    const HKEY_LOCAL_MACHINE: HKEY = (0x8000_0002u32 as i32) as isize as HKEY;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;

    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
    const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0010;
    const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0080;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_OPER_STATUS_UP: i32 = 1;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    pub(super) struct SocketAddress {
        pub(super) lp_sockaddr: *const u8,
        pub(super) i_sockaddr_length: i32,
    }

    #[repr(C)]
    pub(super) struct IpAdapterUnicastAddressLh {
        length: u32,
        flags: u32,
        next: *const IpAdapterUnicastAddressLh,
        address: SocketAddress,
        prefix_origin: i32,
        suffix_origin: i32,
        dad_state: i32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        pub(super) on_link_prefix_length: u8,
    }

    #[repr(C)]
    pub(super) struct IpAdapterGatewayAddressLh {
        length: u32,
        reserved: u32,
        next: *const IpAdapterGatewayAddressLh,
        address: SocketAddress,
    }

    #[repr(C)]
    pub(super) struct IpAdapterAddressesLh {
        length: u32,
        if_index: u32,
        next: *const IpAdapterAddressesLh,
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
        zone_indices: [u32; 16],
        first_prefix: *const c_void,
        transmit_link_speed: u64,
        receive_link_speed: u64,
        first_wins_server: *const c_void,
        pub(super) first_gateway_address: *const IpAdapterGatewayAddressLh,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> HANDLE;
        fn CloseHandle(h: HANDLE) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: u32,
            token_handle: *mut HANDLE,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_info_class: u32,
            token_info: *mut c_void,
            token_info_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: HKEY,
            sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKEY,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: HKEY) -> i32;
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
    }

    pub fn check_token_elevation() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return false;
        }
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let qok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                &mut elev as *mut TokenElevation as *mut c_void,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        qok != 0 && elev.token_is_elevated != 0
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_reg_pv(root: HKEY, subkey: &str) -> Option<String> {
        let sub_w = to_wide_nul(subkey);
        let val_w = to_wide_nul("pv");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            return None;
        }
        let mut val_type: u32 = 0;
        let mut buf = [0u16; 128];
        let mut cb: u32 = (buf.len() * 2) as u32;
        let qrc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr() as *mut u8,
                &mut cb,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if qrc != 0 || val_type != REG_SZ || cb < 2 {
            return None;
        }
        let words = (cb as usize / 2).min(buf.len());
        let trimmed_len = buf[..words].iter().position(|&c| c == 0).unwrap_or(words);
        let s = String::from_utf16_lossy(&buf[..trimmed_len])
            .trim()
            .to_string();
        if s.is_empty() || s == "0.0.0.0" {
            None
        } else {
            Some(s)
        }
    }

    pub fn query_webview2_registry_version() -> Option<String> {
        const KEYS: [(HKEY, &str); 4] = [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
        ];
        for (root, key) in KEYS {
            if let Some(ver) = query_reg_pv(root, key) {
                return Some(ver);
            }
        }
        None
    }

    unsafe fn utf16_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    pub fn enumerate_adapters() -> Vec<HostNicPreflight> {
        let mut out = Vec::new();
        let flags = GAA_FLAG_INCLUDE_PREFIX
            | GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 32768;
        // 使用 Vec<u64> 严格保证 8 字节对齐，消除强转为 IpAdapterAddressesLh 的未对齐 UB
        let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(8)];
        let mut ret = ERROR_BUFFER_OVERFLOW;

        // 初始调用 + 最多 3 次 ERROR_BUFFER_OVERFLOW 重试循环
        for _ in 0..=3 {
            let needed_words = (size as usize).div_ceil(8);
            if buf.len() < needed_words {
                buf.resize(needed_words, 0);
            }
            size = (buf.len() * 8) as u32;
            ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                )
            };
            if ret != ERROR_BUFFER_OVERFLOW {
                break;
            }
            if size == 0 || size > 8 * 1024 * 1024 {
                break;
            }
        }
        if ret != 0 {
            return out;
        }

        let mut cur = buf.as_ptr() as *const IpAdapterAddressesLh;
        let mut guard = 0usize;
        while !cur.is_null() && guard < 128 {
            guard += 1;
            let a = unsafe { &*cur };
            if a.if_type != IF_TYPE_SOFTWARE_LOOPBACK {
                let name = unsafe { utf16_ptr_to_string(a.friendly_name) };
                let description = unsafe { utf16_ptr_to_string(a.description) };
                let mac = if a.physical_address_length == 6 {
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        a.physical_address[0],
                        a.physical_address[1],
                        a.physical_address[2],
                        a.physical_address[3],
                        a.physical_address[4],
                        a.physical_address[5]
                    )
                } else {
                    String::new()
                };

                let mut ipv4 = String::new();
                let mut ipv6_ll = String::new();
                let mut uptr = a.first_unicast_address;
                let mut uguard = 0usize;
                while !uptr.is_null() && uguard < 64 {
                    uguard += 1;
                    let u = unsafe { &*uptr };
                    if !u.address.lp_sockaddr.is_null() && u.address.i_sockaddr_length >= 16 {
                        let sa = unsafe {
                            std::slice::from_raw_parts(
                                u.address.lp_sockaddr,
                                (u.address.i_sockaddr_length as usize).min(28),
                            )
                        };
                        let fam = u16::from_ne_bytes([sa[0], sa[1]]);
                        if fam == AF_INET && sa.len() >= 8 && ipv4.is_empty() {
                            let ip = Ipv4Addr::new(sa[4], sa[5], sa[6], sa[7]);
                            if !ip.is_loopback() && !ip.is_unspecified() {
                                let pfx = if u.on_link_prefix_length > 0
                                    && u.on_link_prefix_length <= 32
                                {
                                    u.on_link_prefix_length
                                } else {
                                    24
                                };
                                ipv4 = format!("{}/{}", ip, pfx);
                            }
                        } else if fam == AF_INET6 && sa.len() >= 24 && ipv6_ll.is_empty() {
                            let mut oct = [0u8; 16];
                            oct.copy_from_slice(&sa[8..24]);
                            let v6 = Ipv6Addr::from(oct);
                            if oct[0] == 0xfe && (oct[1] & 0xc0) == 0x80 {
                                ipv6_ll = if a.ipv6_if_index > 0 {
                                    format!("{}%{}", v6, a.ipv6_if_index)
                                } else {
                                    v6.to_string()
                                };
                            }
                        }
                    }
                    uptr = u.next;
                }

                let mut gateway = String::new();
                if (a.length as usize) >= std::mem::size_of::<IpAdapterAddressesLh>() {
                    let mut gptr = a.first_gateway_address;
                    let mut gguard = 0usize;
                    while !gptr.is_null() && gguard < 16 {
                        gguard += 1;
                        let g = unsafe { &*gptr };
                        if !g.address.lp_sockaddr.is_null() && g.address.i_sockaddr_length >= 16 {
                            let sa = unsafe {
                                std::slice::from_raw_parts(
                                    g.address.lp_sockaddr,
                                    (g.address.i_sockaddr_length as usize).min(28),
                                )
                            };
                            let fam = u16::from_ne_bytes([sa[0], sa[1]]);
                            if fam == AF_INET && sa.len() >= 8 {
                                let gw = Ipv4Addr::new(sa[4], sa[5], sa[6], sa[7]);
                                if !gw.is_unspecified() {
                                    gateway = gw.to_string();
                                    break;
                                }
                            }
                        }
                        gptr = g.next;
                    }
                }

                out.push(HostNicPreflight {
                    name,
                    description,
                    ipv4,
                    ipv6_link_local: ipv6_ll,
                    mac,
                    gateway,
                    network_category: "Unknown".to_string(),
                    is_up: a.oper_status == IF_OPER_STATUS_UP,
                });
            }
            cur = a.next;
        }

        // 在线的物理网卡优先展示
        out.sort_by(|a, b| b.is_up.cmp(&a.is_up).then(a.name.cmp(&b.name)));
        out
    }

    pub struct PsNetworkAudit {
        pub nic_categories: HashMap<String, String>,
        pub firewall_public_active: bool,
        pub active_profile_firewall_enabled: bool,
        pub firewall_inbound_rule_present: bool,
        pub port_conflicts: Vec<String>,
    }

    /// 通过单次语言无关 PowerShell 查询 Defender 防火墙档位、网卡网络类别与 UDP 67/69/4011 + TCP 18080 占用进程
    pub async fn run_ps_network_and_firewall_audit() -> PsNetworkAudit {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let mut audit = PsNetworkAudit {
            nic_categories: HashMap::new(),
            firewall_public_active: false,
            active_profile_firewall_enabled: false,
            firewall_inbound_rule_present: false,
            port_conflicts: Vec::new(),
        };

        let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$u = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = $u
try { [Console]::OutputEncoding = $u } catch {}
$profiles = @(Get-NetConnectionProfile | ForEach-Object { @{ alias = $_.InterfaceAlias; cat = [string]$_.NetworkCategory } })
$fwProfiles = @{}
foreach ($fp in @(Get-NetFirewallProfile)) {
    $fwProfiles[[string]$fp.Name] = [bool]$fp.Enabled
}
$pubFw = [bool]$fwProfiles['Public']
$activeCats = @($profiles | ForEach-Object {
    $c = [string]$_.cat
    if ($c -eq 'DomainAuthenticated') { 'Domain' } else { $c }
} | Where-Object { $_ -in @('Public','Private','Domain') } | Select-Object -Unique)
if ($activeCats.Count -eq 0) { $activeCats = @('Public') }
$activeFwEnabled = $false
foreach ($c in $activeCats) {
    if ($fwProfiles[$c]) { $activeFwEnabled = $true }
}
$rules = @(Get-NetFirewallRule -DisplayName 'LinuxInitTool*' -Direction Inbound -Enabled True | Where-Object { $_.Action -eq 'Allow' })
$hasUdp = $false
$hasTcp = $false
foreach ($r in $rules) {
    $rp = [string]$r.Profile
    $coversActive = $true
    if ($rp -ne 'Any') {
        foreach ($c in $activeCats) {
            if ($fwProfiles[$c] -and ($rp -notmatch $c)) { $coversActive = $false }
        }
    }
    if (-not $coversActive) { continue }
    $pf = $r | Get-NetFirewallPortFilter
    if ($pf) {
        if ($pf.Protocol -eq 'UDP') { $hasUdp = $true }
        if ($pf.Protocol -eq 'TCP') { $hasTcp = $true }
        if ($pf.Protocol -eq 'Any') { $hasUdp = $true; $hasTcp = $true }
    }
}
$hasRule = ($hasUdp -and $hasTcp)
$conflicts = @()
foreach ($p in @(67, 69, 4011)) {
    $eps = @(Get-NetUDPEndpoint -LocalPort $p)
    foreach ($ep in $eps) {
        $proc = Get-Process -Id $ep.OwningProcess
        $pname = if ($proc) { $proc.ProcessName } else { 'PID:' + $ep.OwningProcess }
        $svc = ''
        if ($pname -eq 'svchost') {
            $svcs = @(Get-CimInstance Win32_Service -Filter ("ProcessId=" + $ep.OwningProcess) | Select-Object -ExpandProperty Name)
            if ($svcs.Count -gt 0) { $svc = ' (' + ($svcs -join ',') + ')' }
        }
        $conflicts += ('UDP/' + $p + ' 被进程 ' + $pname + $svc + ' [PID=' + $ep.OwningProcess + '] 占用 (' + $ep.LocalAddress + ')')
    }
}
$tcpEps = @(Get-NetTCPConnection -LocalPort 18080 -State Listen)
foreach ($ep in $tcpEps) {
    $proc = Get-Process -Id $ep.OwningProcess
    $pname = if ($proc) { $proc.ProcessName } else { 'PID:' + $ep.OwningProcess }
    $conflicts += ('TCP/18080 被进程 ' + $pname + ' [PID=' + $ep.OwningProcess + '] 占用 (' + $ep.LocalAddress + ')')
}
$out = @{
    profiles = $profiles
    firewall_public_active = $pubFw
    active_profile_firewall_enabled = $activeFwEnabled
    firewall_inbound_rule_present = $hasRule
    port_conflicts = $conflicts
}
Write-Output ($out | ConvertTo-Json -Depth 4 -Compress)
"#;
        let utf16_le: Vec<u8> = ps.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let encoded = B64.encode(&utf16_le);

        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-OutputFormat",
            "Text",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true);

        let Ok(Ok(output)) =
            tokio::time::timeout(std::time::Duration::from_secs(8), cmd.output()).await
        else {
            return audit;
        };
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) {
            audit.firewall_public_active = val
                .get("firewall_public_active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            audit.active_profile_firewall_enabled = val
                .get("active_profile_firewall_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(audit.firewall_public_active);
            audit.firewall_inbound_rule_present = val
                .get("firewall_inbound_rule_present")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if let Some(arr) = val.get("profiles").and_then(|v| v.as_array()) {
                for item in arr {
                    if let (Some(alias), Some(cat)) = (
                        item.get("alias").and_then(|v| v.as_str()),
                        item.get("cat").and_then(|v| v.as_str()),
                    ) {
                        audit
                            .nic_categories
                            .insert(alias.to_string(), cat.to_string());
                    }
                }
            }
            if let Some(arr) = val.get("port_conflicts").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if !s.trim().is_empty() {
                            audit.port_conflicts.push(s.to_string());
                        }
                    }
                }
            }
        }
        audit
    }
}

#[cfg(target_os = "windows")]
fn set_socket_exclusive_addr_use(sock: &Socket) {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_EXCLUSIVEADDRUSE: i32 = -5;
    let on: i32 = 1;
    unsafe {
        let _ = setsockopt(
            sock.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            &on as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn set_socket_exclusive_addr_use(_sock: &Socket) {}

/// 补充回退检测：通过 `socket2` + `SO_EXCLUSIVEADDRUSE` 独占探测 UDP 67/69/4011 与 TCP 18080 本地端口占用
/// （避免 Windows 未设 `SO_EXCLUSIVEADDRUSE` 时漏报被 `SharedAccess`/`vmnetdhcp` 占用的端口）
fn probe_port_bind_conflicts(existing: &mut Vec<String>, is_elevated_admin: bool) {
    let bind_ip = Ipv4Addr::UNSPECIFIED;
    for (port, label) in [
        (67u16, "ProxyDHCP/DHCP"),
        (69u16, "Mini-TFTP"),
        (4011u16, "ProxyDHCP-PXE"),
    ] {
        let tag = format!("UDP/{}", port);
        if existing.iter().any(|s| s.contains(&tag)) {
            continue;
        }
        if let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            set_socket_exclusive_addr_use(&sock);
            let addr = SocketAddrV4::new(bind_ip, port);
            if let Err(err) = sock.bind(&addr.into()) {
                if err.kind() == std::io::ErrorKind::AddrInUse
                    || (is_elevated_admin && err.kind() == std::io::ErrorKind::PermissionDenied)
                {
                    existing.push(format!(
                        "UDP/{} ({}) 已被本机其他服务占用（常见原因：Hyper-V 默认交换机 ICS SharedAccess 或 VMware vmnetdhcp）",
                        port, label
                    ));
                }
            }
        }
    }

    if !existing.iter().any(|s| s.contains("TCP/18080")) {
        if let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
            set_socket_exclusive_addr_use(&sock);
            let addr = SocketAddrV4::new(bind_ip, 18080);
            if let Err(err) = sock.bind(&addr.into()) {
                if err.kind() == std::io::ErrorKind::AddrInUse
                    || (is_elevated_admin && err.kind() == std::io::ErrorKind::PermissionDenied)
                {
                    existing.push(
                        "TCP/18080 (HTTP Boot / 镜像分发端口) 已被本机其他进程占用，启动网启服务前请释放或更换端口"
                            .to_string(),
                    );
                }
            }
        }
    }
}

/// 运行完整宿主机环境预检（UAC 管理员权限、WebView2、便携模式、网卡、防火墙档位/规则、UDP 67/69/4011 + TCP 18080 端口冲突）
pub async fn run_host_preflight() -> Result<HostPreflightReport> {
    let is_elevated_admin = is_process_elevated_admin();
    let webview2_version = detect_webview2_version();
    let portable_mode = crate::storage::is_portable_mode();
    let mut nics = enumerate_preflight_nics();
    let firewall_fix_cmd = build_firewall_fix_cmd();

    #[cfg(target_os = "windows")]
    let (
        firewall_public_active,
        active_profile_firewall_enabled,
        firewall_inbound_rule_present,
        mut port_conflicts,
    ) = {
        let audit = win_preflight::run_ps_network_and_firewall_audit().await;
        for nic in &mut nics {
            if let Some(cat) = audit.nic_categories.get(&nic.name) {
                nic.network_category = cat.clone();
            }
        }
        (
            audit.firewall_public_active,
            audit.active_profile_firewall_enabled,
            audit.firewall_inbound_rule_present,
            audit.port_conflicts,
        )
    };

    #[cfg(not(target_os = "windows"))]
    let (
        firewall_public_active,
        active_profile_firewall_enabled,
        firewall_inbound_rule_present,
        mut port_conflicts,
    ) = (false, false, false, Vec::new());

    probe_port_bind_conflicts(&mut port_conflicts, is_elevated_admin);

    let mut warnings = Vec::new();
    if !is_elevated_admin {
        warnings.push(
            "当前未以管理员身份运行：启用 ProxyDHCP (UDP 67/69/4011)、Npcap 二层裸帧发现及配置本机防火墙需要管理员权限".to_string(),
        );
    }
    let has_public_up_nic = nics
        .iter()
        .any(|n| n.is_up && n.network_category.eq_ignore_ascii_case("Public"));
    if (firewall_public_active || active_profile_firewall_enabled) && !firewall_inbound_rule_present {
        if has_public_up_nic {
            warnings.push(
                "检测到当前活动网卡处于【公用网络 (Public)】且 Windows Defender 防火墙已开启但未完整放行本工具 UDP+TCP 入站规则，可能拦截 PXE/TFTP/HTTP 装机与 mDNS 发现；请执行推荐的防火墙一键放行命令".to_string(),
            );
        } else {
            warnings.push(
                "检测到当前活动网卡对应配置文件的 Windows Defender 防火墙已开启，但未完整放行本工具 UDP+TCP 入站规则；如遇到跨网段网启或发现受阻，可执行一键放行命令".to_string(),
            );
        }
    }
    if !port_conflicts.is_empty() {
        warnings.push(format!(
            "检测到 {} 项网启关键端口占用冲突（如 Hyper-V SharedAccess / 本地 DHCP 服务），启用 ProxyDHCP/TFTP 前建议先排查或关闭冲突服务",
            port_conflicts.len()
        ));
    }
    if webview2_version == "not_installed" {
        warnings.push("未检测到 WebView2 Runtime，请安装运行库或将离线包部署至程序同级 webview2/ 目录".to_string());
    }
    if portable_mode && !crate::ops::vault::is_vault_unlocked() {
        warnings.push(
            "当前处于 U 盘便携模式，加密保险箱尚未解锁：解锁后即可安全加密保存主机密码与便携 SSH 私钥（宿主 C 盘零残留）".to_string(),
        );
    }

    Ok(HostPreflightReport {
        is_elevated_admin,
        webview2_version,
        portable_mode,
        nics,
        firewall_public_active,
        firewall_inbound_rule_present,
        firewall_fix_cmd,
        port_conflicts,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_firewall_fix_cmd_covers_all_required_ports() {
        let cmd = build_firewall_fix_cmd();
        for port in ["67", "69", "4011", "5353", "53535", "18080"] {
            assert!(
                cmd.contains(port),
                "firewall_fix_cmd missing port {}: {}",
                port,
                cmd
            );
        }
        assert!(cmd.contains("New-NetFirewallRule"));
        assert!(cmd.contains("-Name 'LinuxInitTool-Netboot-L2-UDP'"));
        assert!(cmd.contains("-Name 'LinuxInitTool-HTTP-Boot-TCP'"));
    }

    #[test]
    fn test_enumerate_nics_and_webview2_no_panic() {
        let ver = detect_webview2_version();
        assert!(!ver.is_empty());
        let _elev = is_process_elevated_admin();
        let nics = enumerate_preflight_nics();
        // 至少不应崩溃；在正常 Windows 开发机上可枚举到至少 1 张网卡
        for n in &nics {
            assert!(!n.name.is_empty() || !n.description.is_empty());
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_ip_adapter_addresses_lh_gateway_offset_matches_win_sdk() {
        // 验证 x86_64 Windows SDK IP_ADAPTER_ADDRESSES_LH 中 FirstGatewayAddress 的精确偏移量 = 208 字节
        // 以及 IP_ADAPTER_UNICAST_ADDRESS_LH 中 OnLinkPrefixLength 的精确偏移量 = 56 字节（含 SOCKET_ADDRESS 4B 尾填充）
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<win_preflight::SocketAddress>(), 16);
            assert_eq!(
                std::mem::offset_of!(win_preflight::IpAdapterUnicastAddressLh, on_link_prefix_length),
                56
            );
            assert_eq!(
                std::mem::offset_of!(win_preflight::IpAdapterAddressesLh, first_gateway_address),
                208
            );
        }
    }
}
