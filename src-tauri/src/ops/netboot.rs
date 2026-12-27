use crate::models::{
    IsoInspectResult, LocalNicCandidate, NetbootClientEvent, NetbootShareEntry, NetbootStartReq,
    NetbootStatus,
};
use crate::ops::live_iso_builder::{inspect_local_iso, parse_iso_structure, IsoEntry, ParsedIso};
use rand_core::{OsRng, RngCore};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::SeekFrom;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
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
const TFTP_MAX_WINDOWSIZE: usize = 16;
const MAX_CONCURRENT_TFTP: usize = 32;
const TFTP_MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PROVISIONED_HOSTS: usize = 10_000;
const HTTP_STREAM_CHUNK: usize = 64 * 1024;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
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
    pub provisioned_store_path: Option<PathBuf>,
    pub mac_whitelist: HashSet<String>,
    pub session_token: String,
    pub rx_dhcp_packets: Arc<AtomicU64>,
    pub tx_dhcp_offers: Arc<AtomicU64>,
    pub active_tftp_transfers: Arc<AtomicUsize>,
    pub recent_events: VecDeque<NetbootClientEvent>,
    pub warning: Option<String>,
    pub tftp_root: PathBuf,
    pub app_handle: Option<tauri::AppHandle>,
    pub shutdown_tx: Option<watch::Sender<bool>>,
    pub task_aborts: Vec<AbortHandle>,
}

fn load_provisioned_hosts_from_disk(path: &Path) -> HashSet<String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashSet::new();
    };
    let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) else {
        return HashSet::new();
    };
    list.into_iter()
        .map(|s| normalize_host_key(&s))
        .filter(|s| !s.is_empty())
        .take(MAX_PROVISIONED_HOSTS)
        .collect()
}

fn save_provisioned_hosts_to_disk(path: &Path, hosts: &HashSet<String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {}", parent.display(), e))?;
    }
    let mut sorted: Vec<String> = hosts.iter().cloned().collect();
    sorted.sort();
    let json = serde_json::to_string_pretty(&sorted)
        .map_err(|e| format!("序列化 netboot_provisioned.json 失败: {}", e))?;
    let tmp_path = path.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("打开临时文件 {} 失败: {}", tmp_path.display(), e))?;
        f.write_all(json.as_bytes())
            .map_err(|e| format!("写入临时文件 {} 失败: {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("sync_all 刷盘 {} 失败: {}", tmp_path.display(), e))?;
    }
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..3u64 {
        match std::fs::rename(&tmp_path, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(20 * (attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp_path);
    Err(format!(
        "原子替换 {} -> {} 失败: {}",
        tmp_path.display(),
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// 生成 256-bit 真随机一次性安全令牌（64 字符小写 Hex）
pub fn generate_random_token_256bit() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 校验客户端 MAC 是否被 `mac_whitelist` 允许（白名单为空时放行全部，非空时仅放行白名单成员）
pub fn is_mac_allowed_by_whitelist(mac: &str, whitelist: &HashSet<String>) -> bool {
    if whitelist.is_empty() {
        return true;
    }
    let key = normalize_host_key(mac);
    !key.is_empty() && whitelist.contains(&key)
}

impl NetbootInner {
    fn new(tftp_root: PathBuf, provisioned_store_path: Option<PathBuf>) -> Self {
        let loaded_provisioned = provisioned_store_path
            .as_deref()
            .map(load_provisioned_hosts_from_disk)
            .unwrap_or_default();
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
            provisioned_hosts: loaded_provisioned,
            provisioned_store_path,
            mac_whitelist: HashSet::new(),
            session_token: String::new(),
            rx_dhcp_packets: Arc::new(AtomicU64::new(0)),
            tx_dhcp_offers: Arc::new(AtomicU64::new(0)),
            active_tftp_transfers: Arc::new(AtomicUsize::new(0)),
            recent_events: VecDeque::new(),
            warning: None,
            tftp_root,
            app_handle: None,
            shutdown_tx: None,
            task_aborts: Vec::new(),
        }
    }

    fn insert_provisioned_host(&mut self, key: String) -> bool {
        if key.is_empty() {
            return false;
        }
        if self.provisioned_hosts.contains(&key) {
            return true;
        }
        if self.provisioned_hosts.len() >= MAX_PROVISIONED_HOSTS {
            return false;
        }
        self.provisioned_hosts.insert(key);
        true
    }

    fn persist_provisioned_hosts(&mut self) {
        if let Some(ref p) = self.provisioned_store_path {
            if let Err(e) = save_provisioned_hosts_to_disk(p, &self.provisioned_hosts) {
                let msg = format!("持久化 netboot_provisioned.json 失败: {}", e);
                eprintln!("[WARN] {}", msg);
                self.warning = Some(msg.clone());
                self.record_event(NetbootClientEvent {
                    timestamp: now_hms(),
                    client_ip: "system".into(),
                    mac: String::new(),
                    uuid: String::new(),
                    arch: "-".into(),
                    stage: "持久化告警".into(),
                    action_taken: msg,
                });
            }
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
        let token_http_base_url =
            if self.running && !self.bind_ip.is_empty() && !self.session_token.is_empty() {
                Some(format!(
                    "http://{}:{}/token/{}",
                    self.bind_ip, self.http_port, self.session_token
                ))
            } else {
                None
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
            rx_dhcp_packets: self.rx_dhcp_packets.load(Ordering::Relaxed),
            tx_dhcp_offers: self.tx_dhcp_offers.load(Ordering::Relaxed),
            active_tftp_transfers: self.active_tftp_transfers.load(Ordering::Relaxed),
            token_http_base_url,
        }
    }
}

pub struct NetbootManager {
    pub inner: Arc<RwLock<NetbootInner>>,
}

impl Default for NetbootManager {
    fn default() -> Self {
        let base_dir = crate::storage::app_data_dir()
            .unwrap_or_else(|_| std::env::temp_dir().join("linux-init-tool"));
        let dir = base_dir.join("iso_cache").join("netboot");
        let store_path = base_dir.join("netboot_provisioned.json");
        Self {
            inner: Arc::new(RwLock::new(NetbootInner::new(dir, Some(store_path)))),
        }
    }
}

impl NetbootManager {
    pub fn with_tftp_root(root: PathBuf) -> Self {
        let store_path = root.join("netboot_provisioned.json");
        Self {
            inner: Arc::new(RwLock::new(NetbootInner::new(root, Some(store_path)))),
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
        g.session_token.clear();
        g.warning = None;
        g.snapshot_status()
    }

    pub async fn mark_provisioned(&self, id: &str) {
        let clean = normalize_host_key(id);
        if !clean.is_empty() {
            let mut g = self.inner.write().await;
            if !g.insert_provisioned_host(clean.clone()) {
                g.record_event(NetbootClientEvent {
                    timestamp: now_hms(),
                    client_ip: "system".into(),
                    mac: clean.clone(),
                    uuid: clean,
                    arch: "-".into(),
                    stage: "容量上限告警".into(),
                    action_taken: format!(
                        "provisioned_hosts 已达上限 ({})，拒绝写入新记录",
                        MAX_PROVISIONED_HOSTS
                    ),
                });
                return;
            }
            g.persist_provisioned_hosts();
            g.record_event(NetbootClientEvent {
                timestamp: now_hms(),
                client_ip: "system".into(),
                mac: clean.clone(),
                uuid: clean,
                arch: "-".into(),
                stage: "装机完成".into(),
                action_taken: "已持久化加入放行列表，下次 PXE/HTTP 重启自动跳回本地硬盘".into(),
            });
        }
    }

    pub async fn unmark_provisioned(&self, id: &str) {
        let clean = normalize_host_key(id);
        let mut g = self.inner.write().await;
        if g.provisioned_hosts.remove(&clean) {
            g.persist_provisioned_hosts();
        }
    }

    pub async fn register_iso_share(
        &self,
        iso_path: &str,
        virtual_files: HashMap<String, Vec<u8>>,
    ) -> Result<(NetbootShareEntry, IsoInspectResult), String> {
        let path = PathBuf::from(iso_path.trim());
        let inspected = inspect_local_iso(&path)?;
        let parsed = Arc::new(parse_iso_structure(&path)?);
        let token = generate_random_token_256bit();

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

        // Resolve exact physical NIC ipv4_if_index for bind_ipv4 so ProxyDHCP offers never leak out Wi-Fi
        let bind_ipv4_if_index = resolve_ipv4_if_index(bind_ipv4);

        // Normalize MAC whitelist
        let mac_whitelist: HashSet<String> = req
            .mac_whitelist
            .iter()
            .map(|s| normalize_host_key(s))
            .filter(|s| !s.is_empty())
            .collect();
        let whitelist_arc = Arc::new(mac_whitelist.clone());

        // Bind HTTP/1.1 server first
        let listener = TcpListener::bind(SocketAddrV4::new(bind_ipv4, http_port))
            .await
            .map_err(|e| format!("绑定 HTTP 引导端口 {}:{} 失败（{}）", bind_ipv4, http_port, e))?;

        let actual_http_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(http_port);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut warnings = Vec::new();
        let mut aborts = Vec::new();

        let inner_ref = self.inner.clone();
        let (tftp_root, rx_dhcp_ctr, tx_dhcp_ctr, active_tftp_ctr) = {
            let g = self.inner.read().await;
            (
                g.tftp_root.clone(),
                g.rx_dhcp_packets.clone(),
                g.tx_dhcp_offers.clone(),
                g.active_tftp_transfers.clone(),
            )
        };
        rx_dhcp_ctr.store(0, Ordering::Relaxed);
        tx_dhcp_ctr.store(0, Ordering::Relaxed);
        let _ = std::fs::create_dir_all(&tftp_root);

        let session_token = generate_random_token_256bit();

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

        // Optional Zero-Intrusion ProxyDHCP listeners (UDP 67 & UDP 4011) — EXCLUSIVE bind (NO SO_REUSEADDR!)
        let mut got_p67 = false;
        let mut got_p4011 = false;
        if req.enable_proxy_dhcp {
            match bind_exclusive_udp(
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67),
                bind_ipv4,
                bind_ipv4_if_index,
                true,
            ) {
                Ok(sock67) => {
                    got_p67 = true;
                    let tx_inner = inner_ref.clone();
                    let stop_rx = shutdown_rx.clone();
                    let wl = whitelist_arc.clone();
                    let rx_c = rx_dhcp_ctr.clone();
                    let tx_c = tx_dhcp_ctr.clone();
                    let t = tokio::task::spawn_blocking(move || {
                        run_proxydhcp_loop(
                            sock67,
                            bind_ipv4,
                            actual_http_port,
                            67,
                            wl,
                            rx_c,
                            tx_c,
                            tx_inner,
                            stop_rx,
                        );
                    });
                    aborts.push(t.abort_handle());
                }
                Err(e) => warnings.push(format!("ProxyDHCP UDP 67 未绑定（{}）", e)),
            }
            match bind_exclusive_udp(
                SocketAddrV4::new(bind_ipv4, 4011),
                bind_ipv4,
                bind_ipv4_if_index,
                false,
            ) {
                Ok(sock4011) => {
                    got_p4011 = true;
                    let tx_inner = inner_ref.clone();
                    let stop_rx = shutdown_rx.clone();
                    let wl = whitelist_arc.clone();
                    let rx_c = rx_dhcp_ctr.clone();
                    let tx_c = tx_dhcp_ctr.clone();
                    let t = tokio::task::spawn_blocking(move || {
                        run_proxydhcp_loop(
                            sock4011,
                            bind_ipv4,
                            actual_http_port,
                            4011,
                            wl,
                            rx_c,
                            tx_c,
                            tx_inner,
                            stop_rx,
                        );
                    });
                    aborts.push(t.abort_handle());
                }
                Err(e) => warnings.push(format!("ProxyDHCP UDP 4011 未绑定（{}）", e)),
            }
        }

        // Optional Read-Only Mini-TFTP server (UDP 69) — EXCLUSIVE bind (NO SO_REUSEADDR!)
        let mut got_tftp = false;
        if req.enable_mini_tftp {
            match bind_exclusive_udp(
                SocketAddrV4::new(bind_ipv4, 69),
                bind_ipv4,
                bind_ipv4_if_index,
                false,
            ) {
                Ok(sock69) => {
                    got_tftp = true;
                    let t_root = tftp_root.clone();
                    let tx_inner = inner_ref.clone();
                    let stop_rx = shutdown_rx.clone();
                    let tftp_c = active_tftp_ctr.clone();
                    let t = tokio::task::spawn_blocking(move || {
                        run_tftp_loop(sock69, bind_ipv4, t_root, tftp_c, tx_inner, stop_rx);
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
        g.mac_whitelist = mac_whitelist;
        g.session_token = session_token;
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

fn resolve_ipv4_if_index(bind_ip: Ipv4Addr) -> Option<u32> {
    crate::ops::l2_discover::enumerate_local_l2_nics()
        .into_iter()
        .find(|n| n.ipv4_subnets.iter().any(|(ip, _)| *ip == bind_ip))
        .map(|n| n.ipv4_if_index)
        .filter(|&idx| idx != 0)
}

/// 枚举本机可用的 IPv4 局域网网卡地址（基于 `ops::host_preflight::enumerate_preflight_nics()` Win32 `GetAdaptersAddresses`，彻底摆脱 CP936 `ipconfig` 乱码）
pub fn list_local_netboot_nics() -> Vec<LocalNicCandidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for nic in crate::ops::host_preflight::enumerate_preflight_nics() {
        if !nic.is_up || nic.ipv4.trim().is_empty() {
            continue;
        }
        let (ip_str, pfx) = match nic.ipv4.trim().split_once('/') {
            Some((a, p)) => (a.trim(), p.trim().parse::<u8>().unwrap_or(24)),
            None => (nic.ipv4.trim(), 24),
        };
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
            continue;
        }
        if crate::ops::l2_discover::is_virtual_tunnel_adapter(
            &nic.name,
            &nic.description,
            &[(ip, pfx)],
        ) {
            continue;
        }
        let s = ip.to_string();
        if seen.insert(s.clone()) {
            let label = if !nic.name.trim().is_empty() {
                format!("{} ({})", s, nic.name.trim())
            } else if !nic.description.trim().is_empty() {
                format!("{} ({})", s, nic.description.trim())
            } else {
                s.clone()
            };
            out.push(LocalNicCandidate { ip: s, label });
        }
    }

    if out.is_empty() {
        for probe in ["192.168.1.1:80", "10.0.0.1:80", "172.16.0.1:80"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(probe).is_ok() {
                    if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                        let ip = *v4.ip();
                        if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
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

#[cfg(target_os = "windows")]
fn apply_windows_socket_opts(sock: &Socket, ipv4_if_index: Option<u32>, exclusive: bool) {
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
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_EXCLUSIVEADDRUSE: i32 = -5;
    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;

    if exclusive {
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
    if let Some(if_idx) = ipv4_if_index.filter(|&v| v != 0) {
        // Winsock IP_UNICAST_IF expects network byte order (big-endian)
        let val = if_idx.to_be_bytes();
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
}

#[cfg(not(target_os = "windows"))]
fn apply_windows_socket_opts(_sock: &Socket, _ipv4_if_index: Option<u32>, _exclusive: bool) {}

/// 独占绑定 UDP 端口（严格禁止 `SO_REUSEADDR`，避免与 Hyper-V `SharedAccess`/`vmnetdhcp` 静默抢包；并通过 `IP_UNICAST_IF` 锁定所选物理网卡）
fn bind_exclusive_udp(
    addr: SocketAddrV4,
    out_bind_ip: Ipv4Addr,
    unicast_if_index: Option<u32>,
    allow_broadcast: bool,
) -> Result<UdpSocket, String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| e.to_string())?;
    apply_windows_socket_opts(&sock, unicast_if_index, true);
    if allow_broadcast {
        let _ = sock.set_broadcast(true);
    }
    let _ = sock.set_multicast_if_v4(&out_bind_ip);
    sock.bind(&addr.into()).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!(
                "UDP/{} 端口已被其他服务占用（常见原因：Hyper-V ICS SharedAccess 或 VMware vmnetdhcp，已拒绝 SO_REUSEADDR 静默抢包）",
                addr.port()
            )
        } else {
            e.to_string()
        }
    })?;
    let std_sock: UdpSocket = sock.into();
    let _ = std_sock.set_read_timeout(Some(Duration::from_millis(350)));
    Ok(std_sock)
}

// ==================== Zero-Intrusion ProxyDHCP Protocol (RFC 2131 + PXE + UEFI HTTP Boot) ====================

/// 解析客户端 DHCP 请求并构建 **零侵入 ProxyDHCP 响应包**（严格 `yiaddr = 0.0.0.0`，保留 `ciaddr`/`giaddr`，支持 IA32 UEFI arch=6，UDP 67 绝不抢答主 DHCP 的 `DHCPREQUEST`）
pub fn parse_and_build_proxydhcp_reply(
    pkt: &[u8],
    server_ip: Ipv4Addr,
    http_port: u16,
    listen_port: u16,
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
    let mut opt54_server_id: Option<Ipv4Addr> = None;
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
            54 if len == 4 => {
                opt54_server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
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
    // CRITICAL ZERO-INTRUSION INVARIANT:
    // On UDP 67, NEVER answer a DHCPREQUEST (msg_type == 3) whose Option 54 != our server_ip
    // (those belong to the primary LAN DHCP server's IP lease negotiation!).
    if listen_port == 67 && msg_type == 3 && opt54_server_id != Some(server_ip) {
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
    // Preserve client ciaddr (12..16) and relay giaddr (24..28) per RFC 2131 / PXE spec
    resp[12..16].copy_from_slice(&pkt[12..16]);
    // CRITICAL ZERO-INTRUSION INVARIANT: yiaddr (16..20) MUST remain 0.0.0.0!
    resp[16..20].copy_from_slice(&[0, 0, 0, 0]);
    resp[20..24].copy_from_slice(&server_ip.octets()); // siaddr
    resp[24..28].copy_from_slice(&pkt[24..28]);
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
        // Legacy BIOS PXE (arch 0) vs UEFI PXE: IA32 UEFI (6), x64 UEFI (7/9), ARM64 UEFI (11)
        let is_uefi_ia32 = matches!(arch_code, Some(6));
        let is_uefi = matches!(arch_code, Some(6) | Some(7) | Some(9) | Some(11));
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
        let label = if is_uefi_ia32 {
            "UEFI IA32 PXE"
        } else if is_uefi {
            "UEFI PXE"
        } else {
            "BIOS PXE"
        };
        (
            label.to_string(),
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

#[allow(clippy::too_many_arguments)]
fn run_proxydhcp_loop(
    sock: UdpSocket,
    bind_ip: Ipv4Addr,
    http_port: u16,
    listen_port: u16,
    mac_whitelist: Arc<HashSet<String>>,
    rx_dhcp_packets: Arc<AtomicU64>,
    tx_dhcp_offers: Arc<AtomicU64>,
    inner: Arc<RwLock<NetbootInner>>,
    stop_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 2048];
    while !*stop_rx.borrow() {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                rx_dhcp_packets.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                if let Some((reply, mut ev)) =
                    parse_and_build_proxydhcp_reply(pkt, bind_ip, http_port, listen_port)
                {
                    ev.client_ip = src.ip().to_string();
                    // Enforce MAC whitelist when configured (prevents accidental reprovisioning on office LAN)
                    if !is_mac_allowed_by_whitelist(&ev.mac, &mac_whitelist) {
                        ev.stage = "白名单拦截".to_string();
                        ev.action_taken = format!(
                            "MAC {} 不在允许白名单内，已静默忽略该 PXE/HTTP 请求",
                            ev.mac
                        );
                        let rt_inner = inner.clone();
                        tokio::spawn(async move {
                            rt_inner.write().await.record_event(ev);
                        });
                        continue;
                    }

                    let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                    let giaddr = Ipv4Addr::new(pkt[24], pkt[25], pkt[26], pkt[27]);
                    let broadcast_flag = (pkt[10] & 0x80) != 0;

                    let dest = if !giaddr.is_unspecified() {
                        SocketAddr::V4(SocketAddrV4::new(giaddr, 67))
                    } else if listen_port == 4011 {
                        src
                    } else if !ciaddr.is_unspecified() && !broadcast_flag {
                        SocketAddr::V4(SocketAddrV4::new(ciaddr, 68))
                    } else if listen_port == 67 {
                        // Per RFC 2131, broadcast DHCP replies MUST always target UDP port 68
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                    } else {
                        src
                    };
                    if sock.send_to(&reply, dest).is_ok() {
                        tx_dhcp_offers.fetch_add(1, Ordering::Relaxed);
                    }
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

// ==================== Pure-Rust Read-Only Mini-TFTP Server (RFC 1350 + 2348 blksize + 7440 windowsize) ====================

struct TftpTransferGuard(Arc<AtomicUsize>);
impl Drop for TftpTransferGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 执行一次安全的只读 TFTP RRQ 文件传输（支持 RFC 2348 `blksize`、RFC 2349 `tsize`、RFC 7440 `windowsize` 上限 16 与严格对端 TID 校验）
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
    let meta = std::fs::metadata(&file_path)
        .map_err(|e| format!("读取 TFTP 文件元数据失败: {}", e))?;
    let total_size = meta.len();
    if total_size > TFTP_MAX_FILE_BYTES {
        send_tftp_error(&data_sock, client_addr, 3, "File exceeds 128MB TFTP limit");
        return Err(format!(
            "TFTP 文件 {} 超出 128MB 安全上限 ({} bytes)",
            clean_name, total_size
        ));
    }
    let mut file =
        std::fs::File::open(&file_path).map_err(|e| format!("打开 TFTP 文件失败: {}", e))?;

    // Parse optional RFC 2348/2349/7440 options (after filename\0mode\0)
    let mut blksize: usize = 512;
    let mut windowsize: usize = 1;
    let mut want_blksize = false;
    let mut want_tsize = false;
    let mut want_windowsize = false;
    let mut idx = 2usize;
    while idx + 1 < fields.len() {
        let k = String::from_utf8_lossy(fields[idx]).to_ascii_lowercase();
        let v = String::from_utf8_lossy(fields[idx + 1]).to_string();
        if k == "blksize" {
            if let Ok(parsed) = v.parse::<usize>() {
                // RFC 2348: accept blksize in [8, 1468] without inflating client-requested <512
                blksize = parsed.clamp(8, 1468);
                want_blksize = true;
            }
        } else if k == "tsize" {
            want_tsize = true;
        } else if k == "windowsize" {
            if let Ok(parsed) = v.parse::<usize>() {
                windowsize = parsed.clamp(1, TFTP_MAX_WINDOWSIZE);
                want_windowsize = true;
            }
        }
        idx += 2;
    }

    let _ = data_sock.set_read_timeout(Some(Duration::from_millis(1200)));
    let mut ack_buf = [0u8; 128];

    // Send OACK if any option was negotiated (strictly verify peer TID == client_addr)
    if want_blksize || want_tsize || want_windowsize {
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
        if want_windowsize {
            oack.extend_from_slice(b"windowsize\0");
            oack.extend_from_slice(windowsize.to_string().as_bytes());
            oack.push(0);
        }
        let mut acked = false;
        for _ in 0..4 {
            let _ = data_sock.send_to(&oack, client_addr);
            let deadline = Instant::now() + Duration::from_millis(1200);
            while Instant::now() < deadline {
                match data_sock.recv_from(&mut ack_buf) {
                    Ok((n, peer)) => {
                        if peer != client_addr {
                            send_tftp_error(&data_sock, peer, 5, "Unknown transfer ID");
                            continue;
                        }
                        if n >= 4 {
                            let op = u16::from_be_bytes([ack_buf[0], ack_buf[1]]);
                            if op == TFTP_OP_ERROR {
                                let err_code = u16::from_be_bytes([ack_buf[2], ack_buf[3]]);
                                let err_msg = String::from_utf8_lossy(
                                    ack_buf[4..n].split(|&c| c == 0).next().unwrap_or(&[]),
                                )
                                .to_string();
                                return Err(format!(
                                    "客户端在 OACK 阶段中止 TFTP 传输 (ERROR {}: {})",
                                    err_code, err_msg
                                ));
                            }
                            if op == TFTP_OP_ACK
                                && u16::from_be_bytes([ack_buf[2], ack_buf[3]]) == 0
                            {
                                acked = true;
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            if acked {
                break;
            }
        }
        if !acked {
            return Err("TFTP OACK 等待 ACK 0 超时".to_string());
        }
    }

    // Stream DATA blocks directly from disk (1-indexed; supports RFC 7440 windowsize, early-ACK draining,
    // immediate abort on TFTP_OP_ERROR, and exact-multiple 0-byte EOF block with O(blksize) memory footprint)
    let total_blocks: u64 = (total_size / blksize as u64) + 1;
    let mut base_blk: u64 = 1;
    let mut block_buf = vec![0u8; blksize];
    while base_blk <= total_blocks {
        let win_end = (base_blk + windowsize as u64 - 1).min(total_blocks);
        let mut advanced = false;

        for _retry in 0..5 {
            for b in base_blk..=win_end {
                let start = (b - 1) * blksize as u64;
                let end = (start + blksize as u64).min(total_size);
                let chunk_len = (end - start) as usize;
                if chunk_len > 0 {
                    use std::io::{Read, Seek};
                    file.seek(SeekFrom::Start(start))
                        .map_err(|e| format!("TFTP seek 失败: {}", e))?;
                    file.read_exact(&mut block_buf[..chunk_len])
                        .map_err(|e| format!("TFTP 读取块失败: {}", e))?;
                }
                let wire_blk = b as u16;
                let mut pkt = Vec::with_capacity(4 + chunk_len);
                pkt.extend_from_slice(&TFTP_OP_DATA.to_be_bytes());
                pkt.extend_from_slice(&wire_blk.to_be_bytes());
                if chunk_len > 0 {
                    pkt.extend_from_slice(&block_buf[..chunk_len]);
                }
                let _ = data_sock.send_to(&pkt, client_addr);
            }

            let _ = data_sock.set_read_timeout(Some(Duration::from_millis(1200)));
            let mut deadline = Instant::now() + Duration::from_millis(1200);
            let mut best_acked: Option<u64> = None;
            while Instant::now() < deadline {
                match data_sock.recv_from(&mut ack_buf) {
                    Ok((n, peer)) => {
                        // Strict TID validation per RFC 1350: reject foreign peers with ERROR code 5
                        if peer != client_addr {
                            send_tftp_error(&data_sock, peer, 5, "Unknown transfer ID");
                            continue;
                        }
                        if n >= 4 {
                            let op = u16::from_be_bytes([ack_buf[0], ack_buf[1]]);
                            if op == TFTP_OP_ERROR {
                                let err_code = u16::from_be_bytes([ack_buf[2], ack_buf[3]]);
                                let err_msg = String::from_utf8_lossy(
                                    ack_buf[4..n].split(|&c| c == 0).next().unwrap_or(&[]),
                                )
                                .to_string();
                                return Err(format!(
                                    "客户端中止 TFTP 传输 (ERROR {}: {})",
                                    err_code, err_msg
                                ));
                            }
                            if op == TFTP_OP_ACK {
                                let ack_wire = u16::from_be_bytes([ack_buf[2], ack_buf[3]]);
                                if let Some(matched) = (base_blk..=win_end)
                                    .rev()
                                    .find(|&b| (b as u16) == ack_wire)
                                {
                                    if matched == win_end {
                                        base_blk = win_end + 1;
                                        advanced = true;
                                        break;
                                    }
                                    // Early/partial ACK within window: record max ACK and drain in-flight ACKs
                                    // for 60ms to avoid O(W^2) retransmission amplification!
                                    best_acked =
                                        Some(best_acked.map_or(matched, |prev| prev.max(matched)));
                                    let _ = data_sock
                                        .set_read_timeout(Some(Duration::from_millis(60)));
                                    let short_dl = Instant::now() + Duration::from_millis(60);
                                    if short_dl < deadline {
                                        deadline = short_dl;
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            if !advanced {
                if let Some(m) = best_acked {
                    base_blk = m + 1;
                    advanced = true;
                }
            }
            if advanced {
                break;
            }
        }
        if !advanced {
            return Err(format!("TFTP DATA block {} 超时", base_blk));
        }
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
    bind_ip: Ipv4Addr,
    root_dir: PathBuf,
    active_tftp_transfers: Arc<AtomicUsize>,
    inner: Arc<RwLock<NetbootInner>>,
    stop_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 1024];
    while !*stop_rx.borrow() {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) if n >= 4 && u16::from_be_bytes([buf[0], buf[1]]) == TFTP_OP_RRQ => {
                // Enforce hard concurrency limit (MAX_CONCURRENT_TFTP = 32) via lock-free CAS
                let acquired = active_tftp_transfers
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        if cur < MAX_CONCURRENT_TFTP {
                            Some(cur + 1)
                        } else {
                            None
                        }
                    })
                    .is_ok();
                if !acquired {
                    send_tftp_error(&sock, src, 0, "Server busy: max concurrent TFTP limit");
                    let ev_inner = inner.clone();
                    tokio::spawn(async move {
                        ev_inner.write().await.record_event(NetbootClientEvent {
                            timestamp: now_hms(),
                            client_ip: src.ip().to_string(),
                            mac: String::new(),
                            uuid: String::new(),
                            arch: "PXE".into(),
                            stage: "Mini-TFTP 限流".into(),
                            action_taken: format!(
                                "已达最大并发上限 ({})，拒绝额外 RRQ 请求",
                                MAX_CONCURRENT_TFTP
                            ),
                        });
                    });
                    continue;
                }

                let req = buf[..n].to_vec();
                let root = root_dir.clone();
                let ev_inner = inner.clone();
                let counter_ref = active_tftp_transfers.clone();
                std::thread::spawn(move || {
                    let _guard = TftpTransferGuard(counter_ref);
                    let Ok(data_sock) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0))
                        .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
                    else {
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

/// 严格按 RFC 7233 解析 HTTP `Range: bytes=...` 请求头（完整修复 `bytes=-500` 后缀范围、`bytes=500-` 开放范围及 416 越界校验）
/// - `None`: 非 `bytes=` Range 头，按 200 OK 返回全文
/// - `Some(Ok((start, end)))`: 合法 206 字节闭区间 `[start, end]`
/// - `Some(Err(()))`: 416 Range Not Satisfiable
pub fn parse_http_byte_range(range_hdr: &str, total_size: u64) -> Option<Result<(u64, u64), ()>> {
    let lower = range_hdr.trim().to_ascii_lowercase();
    let spec = lower.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    if total_size == 0 {
        return Some(Err(()));
    }
    let Some((s_raw, e_raw)) = spec.trim().split_once('-') else {
        return Some(Err(()));
    };
    let s_str = s_raw.trim();
    let e_str = e_raw.trim();

    if s_str.is_empty() {
        // Suffix byte range: bytes=-500 (RFC 7233 §2.1: suffix-length = 1*DIGIT)
        if e_str.is_empty() || !e_str.bytes().all(|b| b.is_ascii_digit()) {
            return Some(Err(()));
        }
        let start = match e_str.parse::<u64>() {
            Ok(0) => return Some(Err(())),
            Ok(suffix_len) => total_size.saturating_sub(suffix_len),
            Err(err) if *err.kind() == std::num::IntErrorKind::PosOverflow => 0,
            Err(_) => return Some(Err(())),
        };
        let end = total_size - 1;
        return Some(Ok((start, end)));
    }

    let Ok(start) = s_str.parse::<u64>() else {
        return Some(Err(()));
    };
    if start >= total_size {
        return Some(Err(()));
    }
    if e_str.is_empty() {
        // Open-ended range: bytes=500-
        return Some(Ok((start, total_size - 1)));
    }
    let Ok(raw_end) = e_str.parse::<u64>() else {
        return Some(Err(()));
    };
    if raw_end < start {
        return Some(Err(()));
    }
    let end = raw_end.min(total_size - 1);
    Some(Ok((start, end)))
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
        match parse_http_byte_range(rh, total_size) {
            Some(Ok((s, e))) => ("206 Partial Content", s, e, true),
            Some(Err(())) => {
                let err_hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nConnection: close\r\n\r\n",
                    total_size
                );
                stream.write_all(err_hdr.as_bytes()).await?;
                return stream.flush().await;
            }
            None => ("200 OK", 0, total_size.saturating_sub(1), false),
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

fn resolve_iso_entry_udf_extents(
    parsed: &ParsedIso,
    ent: &IsoEntry,
) -> Option<Vec<(Option<u32>, u32)>> {
    if let Some(exts) = parsed.udf_extents_v2.get(&ent.path.to_lowercase()) {
        if !exts.is_empty() {
            return Some(exts.clone());
        }
    }
    if !ent.udf_extents.is_empty() {
        return Some(ent.udf_extents.clone());
    }
    None
}

fn entry_contiguous_byte_offset(ent: &IsoEntry) -> u64 {
    (ent.lba as u64)
        .saturating_mul(2048)
        .saturating_add(ent.byte_offset_in_sector as u64)
}

/// 按多区段 UDF Allocation Descriptors（支持 `None` 稀疏零填充区段）流式响应 HTTP/1.1 Byte-Range（修复 >1GB 碎片 `install.wim` 损坏）
pub async fn stream_udf_extents_http<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    file_path: &Path,
    extents: &[(Option<u32>, u32)],
    total_size: u64,
    range_hdr: Option<&str>,
    content_type: &str,
    is_head: bool,
) -> std::io::Result<()> {
    let (status, start, end, is_partial) = if let Some(rh) = range_hdr {
        match parse_http_byte_range(rh, total_size) {
            Some(Ok((s, e))) => ("206 Partial Content", s, e, true),
            Some(Err(())) => {
                let err_hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nConnection: close\r\n\r\n",
                    total_size
                );
                stream.write_all(err_hdr.as_bytes()).await?;
                return stream.flush().await;
            }
            None => ("200 OK", 0, total_size.saturating_sub(1), false),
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
        let mut file_opt: Option<AsyncFile> = None;
        let mut buf = vec![0u8; HTTP_STREAM_CHUNK];
        let zeros = vec![0u8; HTTP_STREAM_CHUNK];
        let mut cur_logical: u64 = 0;
        let mut rem = content_len;
        let mut want_logical = start;

        for &(opt_lba, ext_len_u32) in extents {
            if rem == 0 {
                break;
            }
            let ext_len = ext_len_u32 as u64;
            let ext_end = cur_logical.saturating_add(ext_len);
            if ext_end <= want_logical {
                cur_logical = ext_end;
                continue;
            }
            let in_ext_off = want_logical.saturating_sub(cur_logical);
            let avail_in_ext = ext_len.saturating_sub(in_ext_off);
            let mut take = rem.min(avail_in_ext);
            match opt_lba {
                Some(lba) => {
                    if file_opt.is_none() {
                        file_opt = Some(AsyncFile::open(file_path).await?);
                    }
                    let f = file_opt.as_mut().unwrap();
                    let phys_off = (lba as u64).saturating_mul(2048).saturating_add(in_ext_off);
                    f.seek(SeekFrom::Start(phys_off)).await?;
                    while take > 0 {
                        let want = (take as usize).min(buf.len());
                        let n = f.read(&mut buf[..want]).await?;
                        if n == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "unexpected EOF while streaming UDF extent",
                            ));
                        }
                        stream.write_all(&buf[..n]).await?;
                        take -= n as u64;
                        rem -= n as u64;
                        want_logical += n as u64;
                    }
                }
                None => {
                    // Sparse / unrecorded extent -> stream zero bytes per ECMA-167
                    while take > 0 {
                        let want = (take as usize).min(zeros.len());
                        stream.write_all(&zeros[..want]).await?;
                        take -= want as u64;
                        rem -= want as u64;
                        want_logical += want as u64;
                    }
                }
            }
            cur_logical = ext_end;
        }
        // Per ECMA-167, any trailing logical bytes beyond the last AD up to total_size are zero-filled
        while rem > 0 {
            let want = (rem as usize).min(zeros.len());
            stream.write_all(&zeros[..want]).await?;
            rem -= want as u64;
        }
    }
    stream.flush().await
}

async fn handle_complete_callback<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    inner: &Arc<RwLock<NetbootInner>>,
    provided_token: Option<&str>,
    query: &HashMap<String, String>,
    is_head: bool,
) -> std::io::Result<()> {
    let mut g = inner.write().await;
    let tok_ok = match provided_token {
        Some(t) if !g.session_token.is_empty() => {
            constant_time_eq(t.as_bytes(), g.session_token.as_bytes())
        }
        _ => false,
    };
    if !tok_ok {
        drop(g);
        return write_http_bytes(
            stream,
            "403 Forbidden",
            "text/plain",
            b"Invalid or missing session token",
            is_head,
        )
        .await;
    }

    let mut marked = Vec::new();
    let mut overflowed = false;
    if let Some(u) = query
        .get("uuid")
        .map(|s| normalize_host_key(s))
        .filter(|s| !s.is_empty())
    {
        if g.insert_provisioned_host(u.clone()) {
            marked.push(u);
        } else {
            overflowed = true;
        }
    }
    if let Some(m) = query
        .get("mac")
        .map(|s| normalize_host_key(s))
        .filter(|s| !s.is_empty())
    {
        if g.insert_provisioned_host(m.clone()) {
            marked.push(m);
        } else {
            overflowed = true;
        }
    }
    if overflowed {
        g.record_event(NetbootClientEvent {
            timestamp: now_hms(),
            client_ip: peer.ip().to_string(),
            mac: query.get("mac").cloned().unwrap_or_default(),
            uuid: query.get("uuid").cloned().unwrap_or_default(),
            arch: "-".into(),
            stage: "容量上限拦截".into(),
            action_taken: format!(
                "provisioned_hosts 已达上限 ({})，拒绝登记新主机",
                MAX_PROVISIONED_HOSTS
            ),
        });
        drop(g);
        return write_http_bytes(
            stream,
            "429 Too Many Requests",
            "text/plain",
            b"Provisioned host limit reached",
            is_head,
        )
        .await;
    }
    if !marked.is_empty() {
        g.persist_provisioned_hosts();
    }
    g.record_event(NetbootClientEvent {
        timestamp: now_hms(),
        client_ip: peer.ip().to_string(),
        mac: query.get("mac").cloned().unwrap_or_default(),
        uuid: query.get("uuid").cloned().unwrap_or_default(),
        arch: "-".into(),
        stage: "装机完成回调".into(),
        action_taken: format!("已持久化登记 {} 放行本地硬盘启动", marked.join(" / ")),
    });
    drop(g);
    write_http_bytes(stream, "200 OK", "text/plain", b"OK", is_head).await
}

pub async fn handle_http_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    inner: Arc<RwLock<NetbootInner>>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Read HTTP request header with strict timeout to prevent slowloris / idle socket hangs
    let mut header_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let read_res = tokio::time::timeout(HTTP_HEADER_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<bool, std::io::Error>(false);
            }
            header_buf.extend_from_slice(&tmp[..n]);
            if header_buf.windows(4).any(|w| w == b"\r\n\r\n") || header_buf.len() >= 16384 {
                return Ok::<bool, std::io::Error>(true);
            }
        }
    })
    .await;

    match read_res {
        Ok(Ok(true)) => {}
        _ => return Ok(()),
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

    // 1. Completion callback API (strict session_token constant-time auth + 10000 cap + atomic disk save!)
    if path == "/api/complete" {
        return handle_complete_callback(
            &mut stream,
            peer,
            &inner,
            query.get("token").map(|s| s.as_str()),
            &query,
            is_head,
        )
        .await;
    }

    // 2. Dynamic iPXE boot script (UEFI anti-loop + live_iso_parsed.is_some() guard!)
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
        let has_live_iso = g.live_iso_parsed.is_some();

        let script = if is_done {
            g.record_event(NetbootClientEvent {
                timestamp: now_hms(),
                client_ip: peer.ip().to_string(),
                mac: mac_raw,
                uuid: uuid_raw,
                arch: "iPXE".into(),
                stage: "防死循环拦截".into(),
                action_taken: "该主机已完成装机，UEFI 执行 exit 1 / BIOS 执行 sanboot 引导本地硬盘".into(),
            });
            "#!ipxe\necho [LinuxInit] Host already provisioned, booting local disk...\niseq ${platform} efi && exit 1 || sanboot --no-describe --drive 0x80 || exit 0\n".to_string()
        } else if !has_live_iso {
            g.record_event(NetbootClientEvent {
                timestamp: now_hms(),
                client_ip: peer.ip().to_string(),
                mac: mac_raw,
                uuid: uuid_raw,
                arch: "iPXE".into(),
                stage: "缺少 Live 镜像".into(),
                action_taken: "未配置 Minimal Live ISO，拒绝下发无效 /boot/live/vmlinuz 引导脚本".into(),
            });
            "#!ipxe\necho [LinuxInit] ERROR: No Minimal Live ISO configured on server!\necho [LinuxInit] Please select a Minimal Live ISO in Netboot Console and restart.\nsleep 5\niseq ${platform} efi && exit 1 || exit 0\n".to_string()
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
initrd --name initramfs ${{base}}/initramfs\n\
kernel ${{base}}/vmlinuz initrd=initramfs ip=dhcp console=tty0 modloop=${{base}}/modloop apkovl=${{base}}/headless.apkovl.tar.gz alpine_repo=http://{ip}:{port}/boot/live/apks\n\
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
        return write_http_bytes(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"Chainloader missing",
            is_head,
        )
        .await;
    }

    // 4. Zero-extract Minimal Live ISO streaming (/boot/live/*)
    if let Some(sub) = path.strip_prefix("/boot/live/") {
        let (iso_path_opt, parsed_opt) = {
            let g = inner.read().await;
            (g.live_iso_path.clone(), g.live_iso_parsed.clone())
        };
        let (Some(iso_path), Some(parsed)) = (iso_path_opt, parsed_opt) else {
            return write_http_bytes(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"No Live ISO configured",
                is_head,
            )
            .await;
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
            return write_http_bytes(&mut stream, "200 OK", "text/plain", body.as_bytes(), is_head)
                .await;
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
            if let Some(exts) = resolve_iso_entry_udf_extents(&parsed, ent) {
                return stream_udf_extents_http(
                    &mut stream,
                    &iso_path,
                    &exts,
                    ent.size,
                    range_hdr.as_deref(),
                    "application/octet-stream",
                    is_head,
                )
                .await;
            }
            return stream_file_slice_http(
                &mut stream,
                &iso_path,
                entry_contiguous_byte_offset(ent),
                ent.size,
                range_hdr.as_deref(),
                "application/octet-stream",
                is_head,
            )
            .await;
        }
        return write_http_bytes(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"Live asset not found",
            is_head,
        )
        .await;
    }

    // 5. 256-bit Random One-Time Token Paths: `/token/<tok>/complete`, `/token/<tok>/raw` & `/token/<tok>/iso/<path>`
    if let Some(rest) = path.strip_prefix("/token/") {
        let (tok, after_tok) = rest.split_once('/').unwrap_or((rest, ""));
        if after_tok == "complete" {
            return handle_complete_callback(&mut stream, peer, &inner, Some(tok), &query, is_head)
                .await;
        }
        enum TokenTarget {
            Ping,
            RawFile {
                iso_path: PathBuf,
                iso_size: u64,
            },
            VirtualBytes(Vec<u8>),
            IsoInnerFile {
                iso_path: PathBuf,
                offset: u64,
                size: u64,
                udf_extents: Option<Vec<(Option<u32>, u32)>>,
            },
            NotFound,
            Forbidden,
        }

        let target = {
            let mut g = inner.write().await;
            let is_session_tok = !g.session_token.is_empty()
                && constant_time_eq(tok.as_bytes(), g.session_token.as_bytes());
            let direct_share_key = if !is_session_tok {
                g.shares
                    .keys()
                    .find(|k| constant_time_eq(tok.as_bytes(), k.as_bytes()))
                    .cloned()
            } else {
                None
            };

            if !is_session_tok && direct_share_key.is_none() {
                TokenTarget::Forbidden
            } else if after_tok == "__ping" {
                TokenTarget::Ping
            } else if after_tok == "raw" || after_tok.starts_with("raw/") {
                let explicit_share = after_tok.strip_prefix("raw/").filter(|s| !s.is_empty());
                let chosen_key = direct_share_key
                    .or_else(|| explicit_share.map(|s| s.to_string()))
                    .or_else(|| g.shares.keys().next().cloned());
                if let Some(sk) = chosen_key {
                    if let Some(ctx) = g.shares.get_mut(&sk) {
                        ctx.entry.requests_served = ctx.entry.requests_served.saturating_add(1);
                        TokenTarget::RawFile {
                            iso_path: PathBuf::from(&ctx.entry.iso_path),
                            iso_size: ctx.entry.size_bytes,
                        }
                    } else {
                        TokenTarget::NotFound
                    }
                } else if let (Some(lp), Some(parsed)) = (&g.live_iso_path, &g.live_iso_parsed) {
                    TokenTarget::RawFile {
                        iso_path: lp.clone(),
                        iso_size: parsed.size_bytes,
                    }
                } else {
                    TokenTarget::NotFound
                }
            } else if let Some(iso_rel) = after_tok.strip_prefix("iso/") {
                let mut resolved = TokenTarget::NotFound;
                if let Some(sk) = direct_share_key {
                    if let Some(ctx) = g.shares.get_mut(&sk) {
                        ctx.entry.requests_served = ctx.entry.requests_served.saturating_add(1);
                        if let Some(vdata) = ctx.virtual_files.get(&iso_rel.to_lowercase()) {
                            resolved = TokenTarget::VirtualBytes(vdata.clone());
                        } else if let Some(ent) = find_iso_entry_ci(&ctx.parsed, iso_rel) {
                            resolved = TokenTarget::IsoInnerFile {
                                iso_path: PathBuf::from(&ctx.entry.iso_path),
                                offset: entry_contiguous_byte_offset(ent),
                                size: ent.size,
                                udf_extents: resolve_iso_entry_udf_extents(&ctx.parsed, ent),
                            };
                        }
                    }
                } else {
                    // Session token: support `/token/<session_tok>/iso/<share_tok>/<path>`, first share, or Live ISO
                    let mut matched_share = false;
                    if let Some((maybe_share, sub_p)) = iso_rel.split_once('/') {
                        if let Some(ctx) = g.shares.get_mut(maybe_share) {
                            matched_share = true;
                            ctx.entry.requests_served = ctx.entry.requests_served.saturating_add(1);
                            if let Some(vdata) = ctx.virtual_files.get(&sub_p.to_lowercase()) {
                                resolved = TokenTarget::VirtualBytes(vdata.clone());
                            } else if let Some(ent) = find_iso_entry_ci(&ctx.parsed, sub_p) {
                                resolved = TokenTarget::IsoInnerFile {
                                    iso_path: PathBuf::from(&ctx.entry.iso_path),
                                    offset: entry_contiguous_byte_offset(ent),
                                    size: ent.size,
                                    udf_extents: resolve_iso_entry_udf_extents(&ctx.parsed, ent),
                                };
                            }
                        }
                    }
                    if !matched_share {
                        if let Some(first_key) = g.shares.keys().next().cloned() {
                            if let Some(ctx) = g.shares.get_mut(&first_key) {
                                ctx.entry.requests_served =
                                    ctx.entry.requests_served.saturating_add(1);
                                if let Some(vdata) = ctx.virtual_files.get(&iso_rel.to_lowercase())
                                {
                                    resolved = TokenTarget::VirtualBytes(vdata.clone());
                                } else if let Some(ent) = find_iso_entry_ci(&ctx.parsed, iso_rel) {
                                    resolved = TokenTarget::IsoInnerFile {
                                        iso_path: PathBuf::from(&ctx.entry.iso_path),
                                        offset: entry_contiguous_byte_offset(ent),
                                        size: ent.size,
                                        udf_extents: resolve_iso_entry_udf_extents(&ctx.parsed, ent),
                                    };
                                }
                            }
                        } else if let (Some(lp), Some(parsed)) =
                            (&g.live_iso_path, &g.live_iso_parsed)
                        {
                            if let Some(ent) = find_iso_entry_ci(parsed, iso_rel) {
                                resolved = TokenTarget::IsoInnerFile {
                                    iso_path: lp.clone(),
                                    offset: entry_contiguous_byte_offset(ent),
                                    size: ent.size,
                                    udf_extents: resolve_iso_entry_udf_extents(parsed, ent),
                                };
                            }
                        }
                    }
                }
                resolved
            } else {
                TokenTarget::NotFound
            }
        };

        return match target {
            TokenTarget::Forbidden => {
                write_http_bytes(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Invalid or expired one-time token",
                    is_head,
                )
                .await
            }
            TokenTarget::Ping => {
                write_http_bytes(&mut stream, "200 OK", "text/plain", b"PONG", is_head).await
            }
            TokenTarget::VirtualBytes(vdata) => {
                write_http_bytes(
                    &mut stream,
                    "200 OK",
                    "text/plain; charset=utf-8",
                    &vdata,
                    is_head,
                )
                .await
            }
            TokenTarget::RawFile { iso_path, iso_size } => {
                stream_file_slice_http(
                    &mut stream,
                    &iso_path,
                    0,
                    iso_size,
                    range_hdr.as_deref(),
                    "application/octet-stream",
                    is_head,
                )
                .await
            }
            TokenTarget::IsoInnerFile {
                iso_path,
                offset,
                size,
                udf_extents,
            } => {
                if let Some(exts) = udf_extents {
                    stream_udf_extents_http(
                        &mut stream,
                        &iso_path,
                        &exts,
                        size,
                        range_hdr.as_deref(),
                        "application/octet-stream",
                        is_head,
                    )
                    .await
                } else {
                    stream_file_slice_http(
                        &mut stream,
                        &iso_path,
                        offset,
                        size,
                        range_hdr.as_deref(),
                        "application/octet-stream",
                        is_head,
                    )
                    .await
                }
            }
            TokenTarget::NotFound => {
                write_http_bytes(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"Token target not found",
                    is_head,
                )
                .await
            }
        };
    }

    // 6. Legacy Token-guarded Virtual-ISO Directory & Byte-Range Streamer (/iso/<token>/*)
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
            return write_http_bytes(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                &vdata,
                is_head,
            )
            .await;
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
            if let Some(exts) = resolve_iso_entry_udf_extents(&parsed, ent) {
                return stream_udf_extents_http(
                    &mut stream,
                    &iso_path,
                    &exts,
                    ent.size,
                    range_hdr.as_deref(),
                    "application/octet-stream",
                    is_head,
                )
                .await;
            }
            return stream_file_slice_http(
                &mut stream,
                &iso_path,
                entry_contiguous_byte_offset(ent),
                ent.size,
                range_hdr.as_deref(),
                "application/octet-stream",
                is_head,
            )
            .await;
        }
        return write_http_bytes(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"ISO inner file not found",
            is_head,
        )
        .await;
    }

    write_http_bytes(&mut stream, "404 Not Found", "text/plain", b"Not Found", is_head).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_http_byte_range_suffix_open_closed_and_416() {
        // Suffix range: bytes=-500 on 1000-byte file => [500, 999]
        assert_eq!(parse_http_byte_range("bytes=-500", 1000), Some(Ok((500, 999))));
        // Suffix larger than file => full file [0, 999]
        assert_eq!(parse_http_byte_range("bytes=-5000", 1000), Some(Ok((0, 999))));
        // Suffix 0 => 416
        assert_eq!(parse_http_byte_range("bytes=-0", 1000), Some(Err(())));
        // Open-ended range => [200, 999]
        assert_eq!(parse_http_byte_range("bytes=200-", 1000), Some(Ok((200, 999))));
        // Closed range clamped to EOF
        assert_eq!(parse_http_byte_range("bytes=900-2000", 1000), Some(Ok((900, 999))));
        // Out of bounds / inverted => 416
        assert_eq!(parse_http_byte_range("bytes=1000-1005", 1000), Some(Err(())));
        assert_eq!(parse_http_byte_range("bytes=500-400", 1000), Some(Err(())));
        assert_eq!(parse_http_byte_range("bytes=-10", 0), Some(Err(())));
        // Mixed-case Bytes= / bYtEs= compatibility
        assert_eq!(parse_http_byte_range("Bytes=10-20", 1000), Some(Ok((10, 20))));
        assert_eq!(parse_http_byte_range("bYtEs=-100", 1000), Some(Ok((900, 999))));
    }

    #[test]
    fn test_proxydhcp_preserves_ciaddr_giaddr_and_ia32_uefi_arch6() {
        let server_ip = Ipv4Addr::new(192, 168, 50, 2);
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        pkt[12..16].copy_from_slice(&[192, 168, 50, 88]); // ciaddr
        pkt[24..28].copy_from_slice(&[192, 168, 50, 1]); // giaddr
        pkt[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        pkt.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
        let vc = b"PXEClient:Arch:00006:UNDI:003000";
        pkt.push(60);
        pkt.push(vc.len() as u8);
        pkt.extend_from_slice(vc);
        pkt.extend_from_slice(&[93, 2, 0, 6]); // IA32 UEFI (arch 6)
        pkt.push(255);

        let (reply, ev) = parse_and_build_proxydhcp_reply(&pkt, server_ip, 18080, 67).unwrap();
        assert_eq!(&reply[12..16], &[192, 168, 50, 88], "ciaddr must be preserved");
        assert_eq!(&reply[16..20], &[0, 0, 0, 0], "yiaddr must remain 0.0.0.0");
        assert_eq!(&reply[24..28], &[192, 168, 50, 1], "giaddr must be preserved");
        assert_eq!(ev.arch, "UEFI IA32 PXE");
        assert!(String::from_utf8_lossy(&reply[108..236]).starts_with("ipxe.efi"));

        // UDP 67 MUST NOT answer DHCPREQUEST addressed to primary DHCP server (opt54 != server_ip or missing)
        let mut req_primary = vec![0u8; 240];
        req_primary[0] = 1;
        req_primary[1] = 1;
        req_primary[2] = 6;
        req_primary[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        req_primary.extend_from_slice(&[53, 1, 3]); // DHCPREQUEST
        req_primary.extend_from_slice(&[54, 4, 192, 168, 50, 1]); // Primary DHCP server IP
        req_primary.push(60);
        req_primary.push(vc.len() as u8);
        req_primary.extend_from_slice(vc);
        req_primary.push(255);
        assert!(
            parse_and_build_proxydhcp_reply(&req_primary, server_ip, 18080, 67).is_none(),
            "ProxyDHCP on UDP 67 must never answer primary DHCP DHCPREQUEST"
        );
        // Same DHCPREQUEST sent directly to UDP 4011 ProxyDHCP port MUST still be answered!
        assert!(parse_and_build_proxydhcp_reply(&req_primary, server_ip, 18080, 4011).is_some());

        // DHCPREQUEST on UDP 67 explicitly carrying opt54 == our server_ip is allowed
        let mut req_ours = vec![0u8; 240];
        req_ours[0] = 1;
        req_ours[1] = 1;
        req_ours[2] = 6;
        req_ours[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        req_ours.extend_from_slice(&[53, 1, 3]); // DHCPREQUEST
        req_ours.extend_from_slice(&[54, 4, 192, 168, 50, 2]); // Our server_ip
        req_ours.push(60);
        req_ours.push(vc.len() as u8);
        req_ours.extend_from_slice(vc);
        req_ours.push(255);
        assert!(parse_and_build_proxydhcp_reply(&req_ours, server_ip, 18080, 67).is_some());
    }

    #[test]
    fn test_mac_whitelist_and_tftp_windowsize_and_tid_check() {
        let mut wl = HashSet::new();
        assert!(is_mac_allowed_by_whitelist("aa:bb:cc:11:22:33", &wl));
        wl.insert(normalize_host_key("AA-BB-CC-11-22-33"));
        assert!(is_mac_allowed_by_whitelist("aa:bb:cc:11:22:33", &wl));
        assert!(!is_mac_allowed_by_whitelist("aa:bb:cc:11:22:44", &wl));

        // TFTP RFC 7440 windowsize=4 + rogue TID rejection
        let tmp_dir = std::env::temp_dir().join(format!("linit_tftp_win_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        // Exact multiple of 512 (2048 bytes = 4 full blocks + 1 empty EOF block = 5 blocks total)
        let payload: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(tmp_dir.join("boot.efi"), &payload).unwrap();

        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let rogue_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        rogue_sock
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        let srv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let root_c = tmp_dir.clone();
        let rrq = b"\x00\x01boot.efi\0octet\0blksize\0512\0windowsize\04\0";
        let handle = std::thread::spawn(move || serve_tftp_rrq(srv_sock, client_addr, rrq, &root_c));

        let mut buf = [0u8; 2048];
        let (n, srv_tid) = client_sock.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), TFTP_OP_OACK);
        assert!(String::from_utf8_lossy(&buf[..n]).contains("windowsize\04"));

        // Rogue peer sends bogus ACK -> server MUST reply ERROR 5 (Unknown transfer ID) to rogue and NOT abort real client
        rogue_sock.send_to(&[0, 4, 0, 0], srv_tid).unwrap();
        let (rn, _) = rogue_sock.recv_from(&mut buf).unwrap();
        assert!(rn >= 4 && u16::from_be_bytes([buf[0], buf[1]]) == TFTP_OP_ERROR);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 5);

        // Real client ACKs OACK (block 0)
        client_sock.send_to(&[0, 4, 0, 0], srv_tid).unwrap();

        let mut downloaded = Vec::new();
        // Window 1: blocks 1..=4
        for expected_blk in 1..=4u16 {
            let (dn, _) = client_sock.recv_from(&mut buf).unwrap();
            assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), TFTP_OP_DATA);
            assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), expected_blk);
            downloaded.extend_from_slice(&buf[4..dn]);
        }
        client_sock.send_to(&[0, 4, 0, 4], srv_tid).unwrap();

        // Final 0-byte EOF block 5
        let (dn, _) = client_sock.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), TFTP_OP_DATA);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 5);
        assert_eq!(dn, 4);
        client_sock.send_to(&[0, 4, 0, 5], srv_tid).unwrap();

        assert_eq!(handle.join().unwrap().unwrap().1, payload.len() as u64);
        assert_eq!(downloaded, payload);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_netboot_token_paths_suffix_range_uefi_antiloop_and_persistence() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_nb_v05_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let tftp_dir = tmp_dir.join("tftp");

        // 1. Start WITHOUT live_iso_path -> dynamic.ipxe MUST NOT emit /boot/live/vmlinuz
        let mgr = NetbootManager::with_tftp_root(tftp_dir.clone());
        let free_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let st = mgr
            .start(
                NetbootStartReq {
                    bind_ip: "127.0.0.1".into(),
                    http_port: free_port,
                    enable_proxy_dhcp: false,
                    enable_mini_tftp: false,
                    live_iso_path: None,
                    mac_whitelist: vec![],
                },
                None,
            )
            .await
            .unwrap();
        let port = st.http_port;
        let tok_base = st.token_http_base_url.clone().unwrap();
        assert!(tok_base.contains("/token/"));
        let tok = tok_base.rsplit('/').next().unwrap().to_string();
        assert_eq!(tok.len(), 64);

        let http_get = |req_raw: String| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req_raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            out
        };

        let no_live = String::from_utf8_lossy(
            &http_get("GET /boot/dynamic.ipxe?mac=aa:bb:cc:00:00:01 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        )
        .to_string();
        assert!(!no_live.contains("kernel ${base}/vmlinuz"));
        assert!(no_live.contains("No Minimal Live ISO configured"));

        // 2. Mark provisioned -> UEFI anti-loop script + persisted on disk across restart
        mgr.mark_provisioned("aa:bb:cc:00:00:01").await;
        let anti_loop = String::from_utf8_lossy(
            &http_get("GET /boot/dynamic.ipxe?mac=aa:bb:cc:00:00:01 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        )
        .to_string();
        assert!(anti_loop.contains("iseq ${platform} efi && exit 1 || sanboot --no-describe --drive 0x80 || exit 0"));

        // 3. Token paths reject bad token (403) and accept 256-bit session token
        let bad_tok = String::from_utf8_lossy(
            &http_get("GET /token/wrong/raw HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        )
        .to_string();
        assert!(bad_tok.contains("403 Forbidden"));
        let good_ping = String::from_utf8_lossy(
            &http_get(format!("GET /token/{}/__ping HTTP/1.1\r\nHost: localhost\r\n\r\n", tok)).await,
        )
        .to_string();
        assert!(good_ping.contains("200 OK") && good_ping.ends_with("PONG"));

        let _ = mgr.stop().await;

        // 4. Reload a brand-new NetbootManager pointing to same tftp_dir -> provisioned_hosts persisted!
        let mgr2 = NetbootManager::with_tftp_root(tftp_dir);
        let st2 = mgr2.status().await;
        assert!(st2.provisioned_hosts.contains(&"aabbcc000001".to_string()));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_api_complete_requires_token_uefi_initrd_name_and_udf_sparse_streaming() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_nb_r2_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let tftp_dir = tmp_dir.join("tftp");
        let mgr = NetbootManager::with_tftp_root(tftp_dir);
        let free_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let st = mgr
            .start(
                NetbootStartReq {
                    bind_ip: "127.0.0.1".into(),
                    http_port: free_port,
                    enable_proxy_dhcp: false,
                    enable_mini_tftp: false,
                    live_iso_path: None,
                    mac_whitelist: vec![],
                },
                None,
            )
            .await
            .unwrap();
        let port = st.http_port;
        let tok = st
            .token_http_base_url
            .clone()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        // Inject synthetic live_iso_parsed so /boot/dynamic.ipxe emits the live boot script
        {
            let mut g = mgr.inner.write().await;
            g.live_iso_parsed = Some(Arc::new(ParsedIso {
                volume_id: "LIVE".into(),
                size_bytes: 4096,
                boot_catalog_lba: None,
                bios_boot_lba: None,
                bios_boot_sectors_512: 0,
                efi_boot_lba: None,
                efi_boot_sectors_512: 0,
                entries: vec![],
                udf_extents: HashMap::new(),
                udf_extents_v2: HashMap::new(),
            }));
        }

        let http_get = |req_raw: String| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req_raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            out
        };

        // 1. UEFI HTTP Netboot dynamic.ipxe MUST pass initrd --name initramfs + initrd=initramfs!
        let dyn_resp = String::from_utf8_lossy(
            &http_get("GET /boot/dynamic.ipxe?mac=de:ad:be:ef:00:01 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        )
        .to_string();
        assert!(dyn_resp.contains("initrd --name initramfs ${base}/initramfs"));
        assert!(dyn_resp.contains("kernel ${base}/vmlinuz initrd=initramfs ip=dhcp"));

        // 2. /api/complete WITHOUT token or with wrong token -> 403 Forbidden!
        let no_tok = String::from_utf8_lossy(
            &http_get("GET /api/complete?mac=11:22:33:44:55:66 HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        )
        .to_string();
        assert!(no_tok.contains("403 Forbidden"));
        let bad_tok = String::from_utf8_lossy(
            &http_get("GET /api/complete?mac=11:22:33:44:55:66&token=wrong HTTP/1.1\r\nHost: localhost\r\n\r\n".into()).await,
        )
        .to_string();
        assert!(bad_tok.contains("403 Forbidden"));
        assert!(!mgr.status().await.provisioned_hosts.contains(&"112233445566".to_string()));

        // 3. /api/complete?token=<tok> AND /token/<tok>/complete -> 200 OK & persisted!
        let ok_q = String::from_utf8_lossy(
            &http_get(format!(
                "GET /api/complete?mac=11:22:33:44:55:66&token={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                tok
            ))
            .await,
        )
        .to_string();
        assert!(ok_q.contains("200 OK"));
        let ok_path = String::from_utf8_lossy(
            &http_get(format!(
                "GET /token/{}/complete?mac=aa:bb:cc:dd:ee:ff HTTP/1.1\r\nHost: localhost\r\n\r\n",
                tok
            ))
            .await,
        )
        .to_string();
        assert!(ok_path.contains("200 OK"));
        let st_after = mgr.status().await;
        assert!(st_after.provisioned_hosts.contains(&"112233445566".to_string()));
        assert!(st_after.provisioned_hosts.contains(&"aabbccddeeff".to_string()));

        // 4. stream_udf_extents_http with physical + None sparse zero-fill + physical extents & 206 Range!
        let udf_img = tmp_dir.join("udf_stream.bin");
        let mut raw = vec![0u8; 6 * 2048];
        raw[1 * 2048..2 * 2048].fill(0x11);
        raw[4 * 2048..4 * 2048 + 1024].fill(0x22);
        std::fs::write(&udf_img, &raw).unwrap();
        let exts = vec![(Some(1u32), 2048u32), (None, 2048u32), (Some(4u32), 1024u32)];

        // Range crossing physical(1) -> sparse zero -> physical(4): bytes 2044..=4099 (length 2056)
        let mut resp_buf: Vec<u8> = Vec::new();
        stream_udf_extents_http(
            &mut resp_buf,
            &udf_img,
            &exts,
            5120,
            Some("Bytes=2044-4099"),
            "application/octet-stream",
            false,
        )
        .await
        .unwrap();
        let hdr_end = resp_buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
            + 4;
        let hdr_str = String::from_utf8_lossy(&resp_buf[..hdr_end]);
        assert!(hdr_str.contains("206 Partial Content"));
        assert!(hdr_str.contains("Content-Range: bytes 2044-4099/5120"));
        let body = &resp_buf[hdr_end..];
        assert_eq!(body.len(), 2056);
        assert_eq!(&body[0..4], &[0x11; 4]);
        assert_eq!(&body[4..2052], &[0x00; 2048]);
        assert_eq!(&body[2052..2056], &[0x22; 4]);

        let _ = mgr.stop().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_tftp_rfc2348_small_blksize_and_immediate_error_abort() {
        let tmp_dir = std::env::temp_dir().join(format!("linit_tftp_r2_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(tmp_dir.join("tiny.bin"), vec![0xABu8; 300]).unwrap();

        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let srv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let root_c = tmp_dir.clone();

        // Client requests blksize=128 (<512); server MUST negotiate blksize=128 (RFC 2348), NOT 512!
        let rrq = b"\x00\x01tiny.bin\0octet\0blksize\0128\0";
        let t0 = Instant::now();
        let handle = std::thread::spawn(move || serve_tftp_rrq(srv_sock, client_addr, rrq, &root_c));

        let mut buf = [0u8; 512];
        let (n, srv_tid) = client_sock.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), TFTP_OP_OACK);
        assert!(
            String::from_utf8_lossy(&buf[..n]).contains("blksize\0128"),
            "server must honor blksize < 512 per RFC 2348"
        );

        // Client immediately sends TFTP_OP_ERROR (5) -> server MUST abort immediately (<1s, not 4x1.2s!)
        client_sock
            .send_to(b"\x00\x05\x00\x00user abort\0", srv_tid)
            .unwrap();
        let err = handle.join().unwrap().unwrap_err();
        assert!(err.contains("ERROR"));
        assert!(t0.elapsed() < Duration::from_millis(1000));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

