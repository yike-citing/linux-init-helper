use crate::models::{
    IsoInspectResult, LocalNicCandidate, NetbootClientEvent, NetbootShareEntry, NetbootStartReq,
    NetbootStatus,
};
use crate::ops::live_iso_builder::{inspect_local_iso, parse_iso_structure, IsoEntry, ParsedIso};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::SeekFrom;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;
use tokio::fs::File as AsyncFile;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, RwLock};
use tokio::task::AbortHandle;

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const TFTP_OP_RRQ: u16 = 1;
const TFTP_OP_DATA: u16 = 3;
const TFTP_OP_ACK: u16 = 4;
const TFTP_OP_ERROR: u16 = 5;
const TFTP_OP_OACK: u16 = 6;
const HTTP_STREAM_CHUNK: usize = 64 * 1024;
const MAX_RECENT_EVENTS: usize = 120;

#[derive(Clone)]
pub struct SharedIsoContext {
    pub entry: NetbootShareEntry,
    pub parsed: Arc<ParsedIso>,
    pub virtual_files: HashMap<String, Vec<u8>>,
}

pub struct NetbootInner {
    pub running: bool,
    pub bind_ip: String,
    pub http_port: u16,
    pub proxy_dhcp_port67: bool,
    pub proxy_dhcp_port4011: bool,
    pub tftp_active: bool,
    pub live_iso_path: Option<PathBuf>,
    pub live_iso_parsed: Option<Arc<ParsedIso>>,
    pub shares: HashMap<String, SharedIsoContext>,
    pub provisioned_hosts: HashSet<String>,
    pub recent_events: VecDeque<NetbootClientEvent>,
    pub warning: Option<String>,
    pub tftp_root: PathBuf,
    pub app_handle: Option<tauri::AppHandle>,
    pub shutdown_tx: Option<watch::Sender<bool>>,
    pub task_aborts: Vec<AbortHandle>,
}

impl NetbootInner {
    fn new(tftp_root: PathBuf) -> Self {
        Self {
            running: false,
            bind_ip: String::new(),
            http_port: 18080,
            proxy_dhcp_port67: false,
            proxy_dhcp_port4011: false,
            tftp_active: false,
            live_iso_path: None,
            live_iso_parsed: None,
            shares: HashMap::new(),
            provisioned_hosts: HashSet::new(),
            recent_events: VecDeque::new(),
            warning: None,
            tftp_root,
            app_handle: None,
            shutdown_tx: None,
            task_aborts: Vec::new(),
        }
    }

    fn record_event(&mut self, ev: NetbootClientEvent) {
        if self.recent_events.len() >= MAX_RECENT_EVENTS {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(ev.clone());
        if let Some(app) = &self.app_handle {
            let _ = app.emit("netboot-event", ev);
        }
    }

    fn snapshot_status(&self) -> NetbootStatus {
        let ipxe_efi = self.tftp_root.join("ipxe.efi").exists();
        let undionly = self.tftp_root.join("undionly.kpxe").exists();
        let boot_url = if self.running && !self.bind_ip.is_empty() {
            format!(
                "http://{}:{}/boot/dynamic.ipxe",
                self.bind_ip, self.http_port
            )
        } else {
            String::new()
        };
        let mut active_shares: Vec<NetbootShareEntry> =
            self.shares.values().map(|s| s.entry.clone()).collect();
        active_shares.sort_by(|a, b| a.file_name.cmp(&b.file_name));
        let mut provisioned: Vec<String> = self.provisioned_hosts.iter().cloned().collect();
        provisioned.sort();
        let mut events: Vec<NetbootClientEvent> = self.recent_events.iter().cloned().collect();
        events.reverse();

        NetbootStatus {
            running: self.running,
            bind_ip: self.bind_ip.clone(),
            http_port: self.http_port,
            proxy_dhcp_active: self.proxy_dhcp_port67 || self.proxy_dhcp_port4011,
            proxy_dhcp_port67: self.proxy_dhcp_port67,
            proxy_dhcp_port4011: self.proxy_dhcp_port4011,
            tftp_active: self.tftp_active,
            has_ipxe_efi: ipxe_efi,
            has_undionly_kpxe: undionly,
            live_iso_path: self
                .live_iso_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            boot_script_url: boot_url,
            active_shares,
            provisioned_hosts: provisioned,
            recent_events: events,
            warning: self.warning.clone(),
        }
    }
}

pub struct NetbootManager {
    pub inner: Arc<RwLock<NetbootInner>>,
}

impl Default for NetbootManager {
    fn default() -> Self {
        let dir = crate::storage::app_data_dir()
            .unwrap_or_else(|_| std::env::temp_dir().join("linux-init-tool"))
            .join("iso_cache")
            .join("netboot");
        Self {
            inner: Arc::new(RwLock::new(NetbootInner::new(dir))),
        }
    }
}

impl NetbootManager {
    pub fn with_tftp_root(root: PathBuf) -> Self {
        Self {
            inner: Arc::new(RwLock::new(NetbootInner::new(root))),
        }
    }

    pub async fn status(&self) -> NetbootStatus {
        self.inner.read().await.snapshot_status()
    }

    pub async fn stop(&self) -> NetbootStatus {
        let mut g = self.inner.write().await;
        if let Some(tx) = g.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for ah in g.task_aborts.drain(..) {
            ah.abort();
        }
        g.running = false;
        g.proxy_dhcp_port67 = false;
        g.proxy_dhcp_port4011 = false;
        g.tftp_active = false;
        g.warning = None;
        g.snapshot_status()
    }

    pub async fn mark_provisioned(&self, id: &str) {
        let clean = normalize_host_key(id);
        if !clean.is_empty() {
            let mut g = self.inner.write().await;
            g.provisioned_hosts.insert(clean.clone());
            g.record_event(NetbootClientEvent {
                timestamp: now_hms(),
                client_ip: "system".into(),
                mac: clean.clone(),
                uuid: clean,
                arch: "-".into(),
                stage: "装机完成".into(),
                action_taken: "已加入放行列表，下次 PXE/HTTP 重启自动跳回本地硬盘".into(),
            });
        }
    }

    pub async fn unmark_provisioned(&self, id: &str) {
        let clean = normalize_host_key(id);
        self.inner.write().await.provisioned_hosts.remove(&clean);
    }

    pub async fn register_iso_share(
        &self,
        iso_path: &str,
        virtual_files: HashMap<String, Vec<u8>>,
    ) -> Result<(NetbootShareEntry, IsoInspectResult), String> {
        let path = PathBuf::from(iso_path.trim());
        let inspected = inspect_local_iso(&path)?;
        let parsed = Arc::new(parse_iso_structure(&path)?);
        let token = uuid::Uuid::new_v4().simple().to_string();

        let mut g = self.inner.write().await;
        let bind_ip = if g.bind_ip.is_empty() {
            "127.0.0.1".to_string()
        } else {
            g.bind_ip.clone()
        };
        let base_url = format!("http://{}:{}/iso/{}", bind_ip, g.http_port, token);
        let entry = NetbootShareEntry {
            token: token.clone(),
            iso_path: path.to_string_lossy().to_string(),
            file_name: inspected.file_name.clone(),
            os_family: inspected.os_family.clone(),
            distro_pretty_name: inspected.distro_pretty_name.clone(),
            size_bytes: inspected.size_bytes,
            base_url,
            requests_served: 0,
        };
        g.shares.insert(
            token,
            SharedIsoContext {
                entry: entry.clone(),
                parsed,
                virtual_files,
            },
        );
        Ok((entry, inspected))
    }

    pub async fn remove_iso_share(&self, token: &str) {
        self.inner.write().await.shares.remove(token);
    }

    pub async fn start(
        &self,
        req: NetbootStartReq,
        app: Option<tauri::AppHandle>,
    ) -> Result<NetbootStatus, String> {
        self.stop().await;

        let bind_ipv4: Ipv4Addr = req
            .bind_ip
            .trim()
            .parse()
            .map_err(|_| format!("无效的本机监听网卡 IP: {}", req.bind_ip))?;
        let http_port = if req.http_port == 0 {
            18080
        } else {
            req.http_port
        };

        let mut live_path: Option<PathBuf> = None;
        let mut live_parsed: Option<Arc<ParsedIso>> = None;
        if let Some(lp) = req
            .live_iso_path
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let p = PathBuf::from(lp);
            if !p.exists() {
                return Err(format!("找不到指定的 Minimal Live ISO: {}", lp));
            }
            live_parsed = Some(Arc::new(parse_iso_structure(&p)?));
            live_path = Some(p);
        }

        // Bind HTTP/1.1 server first
        let listener = TcpListener::bind(SocketAddrV4::new(bind_ipv4, http_port))
            .await
            .or_else(|_| Err(format!("绑定 HTTP 引导端口 {}:{} 失败（可能被占用）", bind_ipv4, http_port)))?;

        let actual_http_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(http_port);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut warnings = Vec::new();
        let mut aborts = Vec::new();

        let inner_ref = self.inner.clone();
        let tftp_root = {
            let g = self.inner.read().await;
            g.tftp_root.clone()
        };
        let _ = std::fs::create_dir_all(&tftp_root);

        // Spawn HTTP/1.1 accept loop
        let http_inner = inner_ref.clone();
        let mut http_rx = shutdown_rx.clone();
        let http_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = http_rx.changed() => {
                        if changed.is_ok() && *http_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        if let Ok((stream, peer)) = accept_res {
                            let st = http_inner.clone();
                            tokio::spawn(async move {
                                let _ = handle_http_connection(stream, peer, st).await;
                            });
                        }
                    }
                }
            }
        });
        aborts.push(http_task.abort_handle());

        // Optional Zero-Intrusion ProxyDHCP listeners (UDP 67 & UDP 4011)
        let mut got_p67 = false;
        let mut got_p4011 = false;
        if req.enable_proxy_dhcp {
            match bind_reuse_udp(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67)) {
                Ok(sock67) => {
                    got_p67 = true;
                    let tx_inner = inner_ref.clone();
                    let stop_rx = shutdown_rx.clone();
                    let t = tokio::task::spawn_blocking(move || {
                        run_proxydhcp_loop(sock67, bind_ipv4, actual_http_port, 67, tx_inner, stop_rx);
                    });
                    aborts.push(t.abort_handle());
                }
                Err(e) => warnings.push(format!("ProxyDHCP UDP 67 未绑定（{}）", e)),
            }
            match bind_reuse_udp(SocketAddrV4::new(bind_ipv4, 4011)) {
                Ok(sock4011) => {
                    got_p4011 = true;
                    let tx_inner = inner_ref.clone();
                    let stop_rx = shutdown_rx.clone();
                    let t = tokio::task::spawn_blocking(move || {
                        run_proxydhcp_loop(
                            sock4011,
                            bind_ipv4,
                            actual_http_port,
                            4011,
                            tx_inner,
                            stop_rx,
                        );
                    });
                    aborts.push(t.abort_handle());
                }
                Err(e) => warnings.push(format!("ProxyDHCP UDP 4011 未绑定（{}）", e)),
            }
        }

        // Optional Read-Only Mini-TFTP server (UDP 69) for Legacy/UEFI PXE -> iPXE chainload
        let mut got_tftp = false;
        if req.enable_mini_tftp {
            match bind_reuse_udp(SocketAddrV4::new(bind_ipv4, 69)) {
                Ok(sock69) => {
                    got_tftp = true;
                    let t_root = tftp_root.clone();
                    let tx_inner = inner_ref.clone();
                    let stop_rx = shutdown_rx.clone();
                    let t = tokio::task::spawn_blocking(move || {
                        run_tftp_loop(sock69, t_root, tx_inner, stop_rx);
                    });
                    aborts.push(t.abort_handle());
                }
                Err(e) => warnings.push(format!("Mini-TFTP UDP 69 未绑定（{}）", e)),
            }
        }

        let mut g = self.inner.write().await;
        g.running = true;
        g.bind_ip = bind_ipv4.to_string();
        g.http_port = actual_http_port;
        g.proxy_dhcp_port67 = got_p67;
        g.proxy_dhcp_port4011 = got_p4011;
        g.tftp_active = got_tftp;
        g.live_iso_path = live_path;
        g.live_iso_parsed = live_parsed;
        g.app_handle = app;
        g.shutdown_tx = Some(shutdown_tx);
        g.task_aborts = aborts;
        g.warning = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("；"))
        };
        Ok(g.snapshot_status())
    }
}

fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

fn normalize_host_key(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .replace('-', "")
        .replace(':', "")
}

/// 枚举本机可用的 IPv4 局域网网卡地址（供 ProxyDHCP + HTTP Boot 绑定）
pub fn list_local_netboot_nics() -> Vec<LocalNicCandidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(res) = std::process::Command::new("ipconfig").output() {
            let txt = String::from_utf8_lossy(&res.stdout);
            let mut cur_adapter = String::new();
            for line in txt.lines() {
                let trimmed = line.trim();
                if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
                    cur_adapter = trimmed.trim_end_matches(':').to_string();
                } else if trimmed.contains("IPv4") {
                    if let Some((_, rhs)) = trimmed.split_once(':') {
                        let cand = rhs
                            .trim()
                            .trim_end_matches("(Preferred)")
                            .trim_end_matches("(首选)")
                            .trim();
                        if let Ok(ip) = cand.parse::<Ipv4Addr>() {
                            let oct = ip.octets();
                            let is_benchmark_tun = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
                            let adapter_lc = cur_adapter.to_lowercase();
                            let is_tun_name = ["meta", "mihomo", "clash", "wintun", "wireguard", "sing-box", "tailscale"]
                                .iter()
                                .any(|tok| adapter_lc.contains(tok));
                            if !ip.is_loopback()
                                && !ip.is_unspecified()
                                && !ip.is_link_local()
                                && !is_benchmark_tun
                                && !is_tun_name
                            {
                                let s = ip.to_string();
                                if seen.insert(s.clone()) {
                                    out.push(LocalNicCandidate {
                                        label: if cur_adapter.is_empty() {
                                            s.clone()
                                        } else {
                                            format!("{} ({})", s, cur_adapter)
                                        },
                                        ip: s,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if out.is_empty() {
        for probe in ["192.168.1.1:80", "10.0.0.1:80", "172.16.0.1:80"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(probe).is_ok() {
                    if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                        let ip = *v4.ip();
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            let s = ip.to_string();
                            if seen.insert(s.clone()) {
                                out.push(LocalNicCandidate {
                                    label: s.clone(),
                                    ip: s,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// 从 iPXE 官方站一键缓存 `ipxe.efi` 与 `undionly.kpxe` (~1.1 MB)
pub fn download_ipxe_chainloaders(dest_dir: &Path) -> Result<String, String> {
    std::fs::create_dir_all(dest_dir).map_err(|e| format!("创建 netboot 目录失败: {}", e))?;
    #[cfg(target_os = "windows")]
    let curl_bin = "C:\\Windows\\System32\\curl.exe";
    #[cfg(not(target_os = "windows"))]
    let curl_bin = "curl";

    let mut ok_list = Vec::new();
    for (fname, url) in [
        ("ipxe.efi", "https://boot.ipxe.org/ipxe.efi"),
        ("undionly.kpxe", "https://boot.ipxe.org/undionly.kpxe"),
    ] {
        let dest = dest_dir.join(fname);
        let out = std::process::Command::new(curl_bin)
            .args([
                "-fL",
                "--connect-timeout",
                "12",
                "--max-time",
                "90",
                "-sS",
                "-o",
                &dest.to_string_lossy(),
                url,
            ])
            .output()
            .map_err(|e| format!("调用 curl 下载 {} 失败: {}", fname, e))?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&dest);
            return Err(format!(
                "下载 {} 失败: {}",
                fname,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let sz = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        ok_list.push(format!("{} ({} KB)", fname, sz / 1024));
    }
    Ok(format!("已下载 iPXE 引导链：{}", ok_list.join(", ")))
}

fn bind_reuse_udp(addr: SocketAddrV4) -> Result<UdpSocket, String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| e.to_string())?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_broadcast(true);
    sock.bind(&addr.into()).map_err(|e| e.to_string())?;
    let std_sock: UdpSocket = sock.into();
    let _ = std_sock.set_read_timeout(Some(Duration::from_millis(350)));
    Ok(std_sock)
}

// ==================== Zero-Intrusion ProxyDHCP Protocol (RFC 2131 + PXE + UEFI HTTP Boot) ====================

/// 解析客户端 DHCP 请求并构建 **零侵入 ProxyDHCP 响应包**（严格 `yiaddr = 0.0.0.0`，不分配任何 IP！）
pub fn parse_and_build_proxydhcp_reply(
    pkt: &[u8],
    server_ip: Ipv4Addr,
    http_port: u16,
) -> Option<(Vec<u8>, NetbootClientEvent)> {
    if pkt.len() < 244 || pkt[0] != 1 {
        return None; // BOOTREQUEST only
    }
    if pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let xid = &pkt[4..8];
    let flags = &pkt[10..12];
    let hlen = (pkt[2] as usize).min(16);
    let mac = pkt[28..28 + hlen]
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":");

    let mut msg_type: u8 = 0;
    let mut vendor_class = String::new();
    let mut arch_code: Option<u16> = None;
    let mut is_ipxe = false;
    let mut client_uuid = String::new();

    let mut i = 240usize;
    while i < pkt.len() {
        let opt = pkt[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= pkt.len() {
            break;
        }
        let len = pkt[i + 1] as usize;
        if i + 2 + len > pkt.len() {
            break;
        }
        let val = &pkt[i + 2..i + 2 + len];
        match opt {
            53 if len == 1 => msg_type = val[0],
            60 => vendor_class = String::from_utf8_lossy(val).to_string(),
            93 if len >= 2 => arch_code = Some(u16::from_be_bytes([val[0], val[1]])),
            97 if len == 17 && val[0] == 0 => {
                // RFC 4578 Client Machine Identifier GUID (mixed-endian SMBIOS UUID)
                let u = &val[1..17];
                client_uuid = format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                );
            }
            175 => is_ipxe = true,
            _ => {}
        }
        i += 2 + len;
    }

    // Respond only to DHCPDISCOVER (1) or DHCPREQUEST (3)
    if msg_type != 1 && msg_type != 3 {
        return None;
    }
    let is_http_client = vendor_class.starts_with("HTTPClient");
    let is_pxe_client = vendor_class.starts_with("PXEClient");
    // ZERO intrusion: silently ignore all non-PXE/non-HTTPClient/non-iPXE packets!
    if !is_http_client && !is_pxe_client && !is_ipxe {
        return None;
    }

    let reply_type: u8 = if msg_type == 1 { 2 } else { 5 }; // DHCPOFFER or DHCPACK
    let mut resp = vec![0u8; 240];
    resp[0] = 2; // BOOTREPLY
    resp[1] = pkt[1]; // htype
    resp[2] = pkt[2]; // hlen
    resp[4..8].copy_from_slice(xid);
    resp[10..12].copy_from_slice(flags);
    // CRITICAL ZERO-INTRUSION INVARIANT: yiaddr (16..20) MUST remain 0.0.0.0!
    resp[16..20].copy_from_slice(&[0, 0, 0, 0]);
    resp[20..24].copy_from_slice(&server_ip.octets()); // siaddr
    resp[28..44].copy_from_slice(&pkt[28..44]); // chaddr
    resp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let put_opt = |buf: &mut Vec<u8>, code: u8, data: &[u8]| {
        buf.push(code);
        buf.push(data.len().min(255) as u8);
        buf.extend_from_slice(&data[..data.len().min(255)]);
    };

    put_opt(&mut resp, 53, &[reply_type]);
    put_opt(&mut resp, 54, &server_ip.octets()); // Server identifier

    let (arch_label, stage, action_taken, bootfile) = if is_ipxe {
        let url = format!(
            "http://{}:{}/boot/dynamic.ipxe?mac={}&uuid={}",
            server_ip, http_port, mac, client_uuid
        );
        put_opt(&mut resp, 60, b"PXEClient");
        (
            "iPXE".to_string(),
            "iPXE 二阶段脚本".to_string(),
            format!("下发动态 HTTP 引导脚本 {}", url),
            url,
        )
    } else if is_http_client {
        let url = format!("http://{}:{}/boot/efi/ipxe.efi", server_ip, http_port);
        put_opt(&mut resp, 60, b"HTTPClient");
        (
            "UEFI HTTP".to_string(),
            "UEFI HTTP Boot".to_string(),
            format!("直接通过 HTTP 下发 {}", url),
            url,
        )
    } else {
        // Legacy BIOS PXE (arch 0) vs UEFI PXE (arch 7/9/11)
        let is_uefi = matches!(arch_code, Some(7) | Some(9) | Some(11));
        let fname = if is_uefi {
            "ipxe.efi"
        } else {
            "undionly.kpxe"
        };
        let sip_str = server_ip.to_string();
        put_opt(&mut resp, 60, b"PXEClient");
        put_opt(&mut resp, 66, sip_str.as_bytes());
        // Option 43: PXE_DISCOVERY_CONTROL = 8 (bypass multicast/boot-server menu, use bootfile directly)
        put_opt(&mut resp, 43, &[6, 1, 8, 255]);
        (
            if is_uefi { "UEFI PXE" } else { "BIOS PXE" }.to_string(),
            "ProxyDHCP 引导".to_string(),
            format!("指路 Mini-TFTP -> {} (转 HTTP)", fname),
            fname.to_string(),
        )
    };

    let bf_bytes = bootfile.as_bytes();
    let bf_len = bf_bytes.len().min(127);
    resp[108..108 + bf_len].copy_from_slice(&bf_bytes[..bf_len]);
    put_opt(&mut resp, 67, bf_bytes);
    resp.push(255); // END option

    let ev = NetbootClientEvent {
        timestamp: now_hms(),
        client_ip: String::new(),
        mac,
        uuid: client_uuid,
        arch: arch_label,
        stage,
        action_taken,
    };
    Some((resp, ev))
}

fn run_proxydhcp_loop(
    sock: UdpSocket,
    bind_ip: Ipv4Addr,
    http_port: u16,
    listen_port: u16,
    inner: Arc<RwLock<NetbootInner>>,
    stop_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 2048];
    while !*stop_rx.borrow() {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some((reply, mut ev)) =
                    parse_and_build_proxydhcp_reply(&buf[..n], bind_ip, http_port)
                {
                    ev.client_ip = src.ip().to_string();
                    let dest = if listen_port == 67 && src.ip().is_unspecified() {
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                    } else if listen_port == 67 {
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, src.port().max(68)))
                    } else {
                        src
                    };
                    let _ = sock.send_to(&reply, dest);
                    let rt_inner = inner.clone();
                    tokio::spawn(async move {
                        rt_inner.write().await.record_event(ev);
                    });
                }
            }
            Err(_) => continue,
        }
    }
}

// ==================== Pure-Rust Read-Only Mini-TFTP Server (RFC 1350 + RFC 2348 blksize) ====================

/// 执行一次安全的只读 TFTP RRQ 文件传输（支持 RFC 2348 `blksize` 与 RFC 2349 `tsize` OACK）
pub fn serve_tftp_rrq(
    data_sock: UdpSocket,
    client_addr: SocketAddr,
    req_pkt: &[u8],
    root_dir: &Path,
) -> Result<(String, u64), String> {
    if req_pkt.len() < 4 || u16::from_be_bytes([req_pkt[0], req_pkt[1]]) != TFTP_OP_RRQ {
        return Err("不是有效的 TFTP RRQ 请求".to_string());
    }
    let fields: Vec<&[u8]> = req_pkt[2..].split(|&b| b == 0).collect();
    let raw_name = String::from_utf8_lossy(fields.first().copied().unwrap_or(&[])).to_string();
    let clean_name = raw_name.trim_start_matches('/').trim_start_matches('\\');

    // Strict path-traversal guard: single filename segment only
    if clean_name.is_empty()
        || clean_name.contains("..")
        || clean_name.contains('/')
        || clean_name.contains('\\')
        || clean_name.contains(':')
    {
        send_tftp_error(&data_sock, client_addr, 2, "Access violation");
        return Err(format!("拦截非法 TFTP 路径: {}", raw_name));
    }

    let file_path = root_dir.join(clean_name);
    if !file_path.is_file() {
        send_tftp_error(&data_sock, client_addr, 1, "File not found");
        return Err(format!("TFTP 文件不存在: {}", clean_name));
    }
    let file_data = std::fs::read(&file_path).map_err(|e| format!("读取 TFTP 文件失败: {}", e))?;
    let total_size = file_data.len() as u64;

    // Parse optional RFC 2348/2349 options (after filename\0mode\0)
    let mut blksize: usize = 512;
    let mut want_blksize = false;
    let mut want_tsize = false;
    let mut idx = 2usize;
    while idx + 1 < fields.len() {
        let k = String::from_utf8_lossy(fields[idx]).to_ascii_lowercase();
        let v = String::from_utf8_lossy(fields[idx + 1]).to_string();
        if k == "blksize" {
            if let Ok(parsed) = v.parse::<usize>() {
                blksize = parsed.clamp(512, 1468);
                want_blksize = true;
            }
        } else if k == "tsize" {
            want_tsize = true;
        }
        idx += 2;
    }

    let _ = data_sock.set_read_timeout(Some(Duration::from_millis(1200)));
    let mut ack_buf = [0u8; 64];

    // Send OACK if any option was negotiated
    if want_blksize || want_tsize {
        let mut oack = Vec::new();
        oack.extend_from_slice(&TFTP_OP_OACK.to_be_bytes());
        if want_blksize {
            oack.extend_from_slice(b"blksize\0");
            oack.extend_from_slice(blksize.to_string().as_bytes());
            oack.push(0);
        }
        if want_tsize {
            oack.extend_from_slice(b"tsize\0");
            oack.extend_from_slice(total_size.to_string().as_bytes());
            oack.push(0);
        }
        let mut acked = false;
        for _ in 0..4 {
            let _ = data_sock.send_to(&oack, client_addr);
            if let Ok((n, _)) = data_sock.recv_from(&mut ack_buf) {
                if n >= 4
                    && u16::from_be_bytes([ack_buf[0], ack_buf[1]]) == TFTP_OP_ACK
                    && u16::from_be_bytes([ack_buf[2], ack_buf[3]]) == 0
                {
                    acked = true;
                    break;
                }
            }
        }
        if !acked {
            return Err("TFTP OACK 等待 ACK 0 超时".to_string());
        }
    }

    // Stream DATA blocks (1-indexed; final block strictly < blksize signals EOF)
    let mut block_num: u16 = 1;
    let mut offset: usize = 0;
    loop {
        let end = (offset + blksize).min(file_data.len());
        let mut pkt = Vec::with_capacity(4 + (end - offset));
        pkt.extend_from_slice(&TFTP_OP_DATA.to_be_bytes());
        pkt.extend_from_slice(&block_num.to_be_bytes());
        pkt.extend_from_slice(&file_data[offset..end]);

        let mut acked = false;
        for _ in 0..5 {
            let _ = data_sock.send_to(&pkt, client_addr);
            if let Ok((n, _)) = data_sock.recv_from(&mut ack_buf) {
                if n >= 4
                    && u16::from_be_bytes([ack_buf[0], ack_buf[1]]) == TFTP_OP_ACK
                    && u16::from_be_bytes([ack_buf[2], ack_buf[3]]) == block_num
                {
                    acked = true;
                    break;
                }
            }
        }
        if !acked {
            return Err(format!("TFTP DATA block {} 超时", block_num));
        }
        if end - offset < blksize {
            break;
        }
        offset = end;
        block_num = block_num.wrapping_add(1);
    }

    Ok((clean_name.to_string(), total_size))
}

fn send_tftp_error(sock: &UdpSocket, dest: SocketAddr, code: u16, msg: &str) {
    let mut pkt = Vec::with_capacity(5 + msg.len());
    pkt.extend_from_slice(&TFTP_OP_ERROR.to_be_bytes());
    pkt.extend_from_slice(&code.to_be_bytes());
    pkt.extend_from_slice(msg.as_bytes());
    pkt.push(0);
    let _ = sock.send_to(&pkt, dest);
}

fn run_tftp_loop(
    sock: UdpSocket,
    root_dir: PathBuf,
    inner: Arc<RwLock<NetbootInner>>,
    stop_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 1024];
    while !*stop_rx.borrow() {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) if n >= 4 && u16::from_be_bytes([buf[0], buf[1]]) == TFTP_OP_RRQ => {
                let req = buf[..n].to_vec();
                let root = root_dir.clone();
                let ev_inner = inner.clone();
                std::thread::spawn(move || {
                    let Ok(data_sock) = UdpSocket::bind("0.0.0.0:0") else {
                        return;
                    };
                    let res = serve_tftp_rrq(data_sock, src, &req, &root);
                    let (stage, action) = match res {
                        Ok((fname, sz)) => (
                            "Mini-TFTP".to_string(),
                            format!("已发送 {} ({} KB)", fname, sz / 1024),
                        ),
                        Err(e) => ("Mini-TFTP 异常".to_string(), e),
                    };
                    let ev = NetbootClientEvent {
                        timestamp: now_hms(),
                        client_ip: src.ip().to_string(),
                        mac: String::new(),
                        uuid: String::new(),
                        arch: "PXE".into(),
                        stage,
                        action_taken: action,
                    };
                    tokio::spawn(async move {
                        ev_inner.write().await.record_event(ev);
                    });
                });
            }
            _ => continue,
        }
    }
}

// ==================== High-Throughput HTTP/1.1 Boot & Token-Guarded Virtual-ISO Server ====================

fn parse_query_params(qs: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_ascii_lowercase(), v.to_string());
        }
    }
    map
}

fn find_iso_entry_ci<'a>(parsed: &'a ParsedIso, target_path: &str) -> Option<&'a IsoEntry> {
    let norm = format!("/{}", target_path.trim_start_matches('/').to_lowercase());
    parsed
        .entries
        .iter()
        .find(|e| !e.is_dir && e.path.to_lowercase() == norm)
}

async fn write_http_bytes<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
) -> std::io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if !is_head {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

async fn stream_file_slice_http<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    file_path: &Path,
    base_offset: u64,
    total_size: u64,
    range_hdr: Option<&str>,
    content_type: &str,
    is_head: bool,
) -> std::io::Result<()> {
    let (status, start, end, is_partial) = if let Some(rh) = range_hdr {
        if let Some(spec) = rh.strip_prefix("bytes=") {
            let (s_part, e_part) = spec.split_once('-').unwrap_or((spec, ""));
            let s = s_part.trim().parse::<u64>().unwrap_or(0);
            let e = e_part
                .trim()
                .parse::<u64>()
                .ok()
                .map(|v| v.min(total_size.saturating_sub(1)))
                .unwrap_or_else(|| total_size.saturating_sub(1));
            if total_size > 0 && s <= e && s < total_size {
                ("206 Partial Content", s, e, true)
            } else {
                let err_hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nConnection: close\r\n\r\n",
                    total_size
                );
                stream.write_all(err_hdr.as_bytes()).await?;
                return stream.flush().await;
            }
        } else {
            ("200 OK", 0, total_size.saturating_sub(1), false)
        }
    } else {
        ("200 OK", 0, total_size.saturating_sub(1), false)
    };

    let content_len = if total_size == 0 {
        0
    } else {
        end.saturating_sub(start) + 1
    };
    let mut hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n",
        status, content_type, content_len
    );
    if is_partial {
        hdr.push_str(&format!(
            "Content-Range: bytes {}-{}/{}\r\n",
            start, end, total_size
        ));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;

    if !is_head && content_len > 0 {
        let mut f = AsyncFile::open(file_path).await?;
        f.seek(SeekFrom::Start(base_offset.saturating_add(start)))
            .await?;
        let mut rem = content_len;
        let mut buf = vec![0u8; HTTP_STREAM_CHUNK];
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            let n = f.read(&mut buf[..want]).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
            rem -= n as u64;
        }
    }
    stream.flush().await
}

pub async fn handle_http_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    inner: Arc<RwLock<NetbootInner>>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut header_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if header_buf.windows(4).any(|w| w == b"\r\n\r\n") || header_buf.len() >= 16384 {
            break;
        }
    }

    let req_text = String::from_utf8_lossy(&header_buf);
    let mut lines = req_text.lines();
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let is_head = parts[0].eq_ignore_ascii_case("HEAD");
    let full_target = parts[1];
    let (path, qs) = full_target.split_once('?').unwrap_or((full_target, ""));
    let query = parse_query_params(qs);

    let mut range_hdr: Option<String> = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("range") {
                range_hdr = Some(v.trim().to_string());
            }
        }
    }

    // 1. Completion callback API (anti-infinite-reinstall state transition!)
    if path == "/api/complete" {
        let mut marked = Vec::new();
        let mut g = inner.write().await;
        if let Some(u) = query.get("uuid").map(|s| normalize_host_key(s)).filter(|s| !s.is_empty()) {
            g.provisioned_hosts.insert(u.clone());
            marked.push(u);
        }
        if let Some(m) = query.get("mac").map(|s| normalize_host_key(s)).filter(|s| !s.is_empty()) {
            g.provisioned_hosts.insert(m.clone());
            marked.push(m);
        }
        g.record_event(NetbootClientEvent {
            timestamp: now_hms(),
            client_ip: peer.ip().to_string(),
            mac: query.get("mac").cloned().unwrap_or_default(),
            uuid: query.get("uuid").cloned().unwrap_or_default(),
            arch: "-".into(),
            stage: "装机完成回调".into(),
            action_taken: format!("已登记 {} 放行本地硬盘启动", marked.join(" / ")),
        });
        return write_http_bytes(&mut stream, "200 OK", "text/plain", b"OK", is_head).await;
    }

    // 2. Dynamic iPXE boot script (checks anti-loop provisioned registry!)
    if path == "/boot/dynamic.ipxe" {
        let mac_raw = query.get("mac").cloned().unwrap_or_default();
        let uuid_raw = query.get("uuid").cloned().unwrap_or_default();
        let mac_k = normalize_host_key(&mac_raw);
        let uuid_k = normalize_host_key(&uuid_raw);

        let mut g = inner.write().await;
        let is_done = (!mac_k.is_empty() && g.provisioned_hosts.contains(&mac_k))
            || (!uuid_k.is_empty() && g.provisioned_hosts.contains(&uuid_k));
        let bind_ip = g.bind_ip.clone();
        let http_port = g.http_port;

        let script = if is_done {
            g.record_event(NetbootClientEvent {
                timestamp: now_hms(),
                client_ip: peer.ip().to_string(),
                mac: mac_raw,
                uuid: uuid_raw,
                arch: "iPXE".into(),
                stage: "防死循环拦截".into(),
                action_taken: "该主机已完成装机，返回 exit/sanboot 引导本地硬盘".into(),
            });
            "#!ipxe\necho [LinuxInit] Host already provisioned, booting local disk...\nsanboot --no-describe --drive 0x80 || exit 0\n".to_string()
        } else {
            g.record_event(NetbootClientEvent {
                timestamp: now_hms(),
                client_ip: peer.ip().to_string(),
                mac: mac_raw,
                uuid: uuid_raw,
                arch: "iPXE".into(),
                stage: "下发 Live RAMOS".into(),
                action_taken: "通过 HTTP 流式引导 Minimal Live 装机环境".into(),
            });
            format!(
                "#!ipxe\n\
echo [LinuxInit] Loading Minimal Live RAMOS over HTTP...\n\
set base http://{ip}:{port}/boot/live\n\
kernel ${{base}}/vmlinuz ip=dhcp console=tty0 modloop=${{base}}/modloop apkovl=${{base}}/headless.apkovl.tar.gz alpine_repo=http://{ip}:{port}/boot/live/apks\n\
initrd ${{base}}/initramfs\n\
boot\n",
                ip = bind_ip,
                port = http_port
            )
        };
        drop(g);
        return write_http_bytes(
            &mut stream,
            "200 OK",
            "text/plain; charset=utf-8",
            script.as_bytes(),
            is_head,
        )
        .await;
    }

    // 3. Chainloader binaries (ipxe.efi / undionly.kpxe)
    if path == "/boot/efi/ipxe.efi" || path == "/boot/undionly.kpxe" {
        let fname = if path.ends_with("ipxe.efi") {
            "ipxe.efi"
        } else {
            "undionly.kpxe"
        };
        let fp = inner.read().await.tftp_root.join(fname);
        if fp.is_file() {
            let sz = std::fs::metadata(&fp).map(|m| m.len()).unwrap_or(0);
            return stream_file_slice_http(
                &mut stream,
                &fp,
                0,
                sz,
                range_hdr.as_deref(),
                "application/octet-stream",
                is_head,
            )
            .await;
        }
        return write_http_bytes(&mut stream, "404 Not Found", "text/plain", b"Chainloader missing", is_head).await;
    }

    // 4. Zero-extract Minimal Live ISO streaming (/boot/live/*)
    if let Some(sub) = path.strip_prefix("/boot/live/") {
        let (iso_path_opt, parsed_opt) = {
            let g = inner.read().await;
            (g.live_iso_path.clone(), g.live_iso_parsed.clone())
        };
        let (Some(iso_path), Some(parsed)) = (iso_path_opt, parsed_opt) else {
            return write_http_bytes(&mut stream, "404 Not Found", "text/plain", b"No Live ISO configured", is_head).await;
        };
        if sub == "apk-manifest.txt" {
            let mut lines = Vec::new();
            for e in &parsed.entries {
                let lc = e.path.to_lowercase();
                if !e.is_dir && lc.starts_with("/linux-init-apks/") && lc.ends_with(".apk") {
                    lines.push(e.path.trim_start_matches('/').to_string());
                }
            }
            let body = lines.join("\n");
            return write_http_bytes(&mut stream, "200 OK", "text/plain", body.as_bytes(), is_head).await;
        }

        let target_entry = match sub {
            "vmlinuz" => find_iso_entry_ci(&parsed, "/boot/vmlinuz-virt")
                .or_else(|| find_iso_entry_ci(&parsed, "/boot/vmlinuz-lts")),
            "initramfs" => find_iso_entry_ci(&parsed, "/boot/initramfs-virt")
                .or_else(|| find_iso_entry_ci(&parsed, "/boot/initramfs-lts")),
            "modloop" => find_iso_entry_ci(&parsed, "/boot/modloop-virt")
                .or_else(|| find_iso_entry_ci(&parsed, "/boot/modloop-lts")),
            "headless.apkovl.tar.gz" => find_iso_entry_ci(&parsed, "/headless.apkovl.tar.gz"),
            other => find_iso_entry_ci(&parsed, other),
        };
        if let Some(ent) = target_entry {
            return stream_file_slice_http(
                &mut stream,
                &iso_path,
                ent.lba as u64 * 2048,
                ent.size,
                range_hdr.as_deref(),
                "application/octet-stream",
                is_head,
            )
            .await;
        }
        return write_http_bytes(&mut stream, "404 Not Found", "text/plain", b"Live asset not found", is_head).await;
    }

    // 5. Token-guarded Virtual-ISO Directory & Byte-Range Streamer (/iso/<token>/*)
    if let Some(rest) = path.strip_prefix("/iso/") {
        let (token, sub) = rest.split_once('/').unwrap_or((rest, ""));
        let share_opt = {
            let mut g = inner.write().await;
            if let Some(ctx) = g.shares.get_mut(token) {
                ctx.entry.requests_served = ctx.entry.requests_served.saturating_add(1);
                Some((
                    PathBuf::from(&ctx.entry.iso_path),
                    ctx.entry.size_bytes,
                    ctx.parsed.clone(),
                    ctx.virtual_files.get(&sub.to_lowercase()).cloned(),
                ))
            } else {
                None
            }
        };
        let Some((iso_path, iso_size, parsed, virt_bytes)) = share_opt else {
            return write_http_bytes(
                &mut stream,
                "403 Forbidden",
                "text/plain",
                b"Invalid or expired ISO share token",
                is_head,
            )
            .await;
        };

        if sub == "__ping" {
            return write_http_bytes(&mut stream, "200 OK", "text/plain", b"PONG", is_head).await;
        }
        if let Some(vdata) = virt_bytes {
            return write_http_bytes(&mut stream, "200 OK", "text/plain; charset=utf-8", &vdata, is_head).await;
        }
        if sub == "raw.iso" {
            return stream_file_slice_http(
                &mut stream,
                &iso_path,
                0,
                iso_size,
                range_hdr.as_deref(),
                "application/octet-stream",
                is_head,
            )
            .await;
        }
        if let Some(ent) = find_iso_entry_ci(&parsed, sub) {
            return stream_file_slice_http(
                &mut stream,
                &iso_path,
                ent.lba as u64 * 2048,
                ent.size,
                range_hdr.as_deref(),
                "application/octet-stream",
                is_head,
            )
            .await;
        }
        return write_http_bytes(&mut stream, "404 Not Found", "text/plain", b"ISO inner file not found", is_head).await;
    }

    write_http_bytes(&mut stream, "404 Not Found", "text/plain", b"Not Found", is_head).await
}
