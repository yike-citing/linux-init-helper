use crate::models::{IsoInspectResult, TunnelIsoStatus};
use crate::ops::live_iso_builder::{inspect_local_iso, parse_iso_structure, IsoEntry, ParsedIso};
use crate::ssh::{emit_log, ActiveSshSession, CancelHandle};
use anyhow::{Context, Result};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore};
use tokio::task::AbortHandle;

const NBD_MAGIC: u64 = 0x4e42_444d_4147_4943; // "NBDMAGIC"
const IHAVEOPT: u64 = 0x4948_4156_454f_5054; // "IHAVEOPT"
const NBD_REPLY_MAGIC: u64 = 0x0003_e889_0455_65a9;

const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_NO_ZEROES: u16 = 1 << 1;

const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
const NBD_FLAG_READ_ONLY: u16 = 1 << 1;
const NBD_FLAG_CAN_MULTI_CONN: u16 = 1 << 8;

const NBD_OPT_EXPORT_NAME: u32 = 1;
const NBD_OPT_ABORT: u32 = 2;
const NBD_OPT_INFO: u32 = 6;
const NBD_OPT_GO: u32 = 7;

const NBD_REP_ACK: u32 = 1;
const NBD_REP_INFO: u32 = 3;
const NBD_REP_ERR_UNSUP: u32 = (1 << 31) | 1;

const NBD_INFO_EXPORT: u16 = 0;

const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;

const NBD_CMD_READ: u16 = 0;
const NBD_CMD_WRITE: u16 = 1;
const NBD_CMD_DISC: u16 = 2;
const NBD_CMD_FLUSH: u16 = 3;
const NBD_CMD_TRIM: u16 = 4;

const NBD_EPERM: u32 = 1;
const NBD_EINVAL: u32 = 22;
const NBD_EIO: u32 = 5;

const MAX_NBD_CHUNK_LEN: usize = 32 * 1024 * 1024;
const STREAM_BUF_LEN: usize = 512 * 1024;
pub const HTTP_STREAM_IDLE_TIMEOUT_SECS: u64 = 60;
pub const MAX_CONCURRENT_TUNNEL_STREAMS: usize = 32;

// ==================== Task Tracker & Handle Leak Prevention ====================

/// 追踪所有在途隧道/HTTP 流任务并提供并发上限与即时 `abort()` 回收能力（根除 Windows `.iso` 句柄锁死泄漏）
pub struct TunnelTaskTracker {
    pub cancel: CancelHandle,
    pub active_tasks: StdMutex<Vec<AbortHandle>>,
    pub limiter: Arc<Semaphore>,
}

impl TunnelTaskTracker {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            cancel: CancelHandle::new(),
            active_tasks: StdMutex::new(Vec::new()),
            limiter: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn register(&self, ah: AbortHandle) {
        if self.cancel.is_cancelled() {
            ah.abort();
            return;
        }
        if let Ok(mut g) = self.active_tasks.lock() {
            g.retain(|h| !h.is_finished());
            g.push(ah);
        }
    }

    /// 立即取消并强杀所有在途流任务，瞬间释放本地 `.iso` 文件句柄锁
    pub fn abort_all(&self) {
        self.cancel.cancel();
        if let Ok(mut g) = self.active_tasks.lock() {
            for ah in g.drain(..) {
                ah.abort();
            }
        }
    }

    pub fn active_count(&self) -> usize {
        if let Ok(mut g) = self.active_tasks.lock() {
            g.retain(|h| !h.is_finished());
            g.len()
        } else {
            0
        }
    }
}

impl Default for TunnelTaskTracker {
    fn default() -> Self {
        Self::new(MAX_CONCURRENT_TUNNEL_STREAMS)
    }
}

// ==================== RFC 7233 Byte-Range Parser ====================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpRangeResult {
    Full,
    Partial { start: u64, end: u64 },
    Unsatisfiable,
}

/// 严格按 RFC 7233 §2.1 解析 HTTP `Range` 请求头：
/// - `bytes=-500` 精准映射为末尾 500 字节 `(size.saturating_sub(500))..=(size - 1)`；
/// - `bytes=100-` 映射为 `100..=(size - 1)`；
/// - `bytes=100-199` 映射为 `100..=199.min(size - 1)`；
/// - 遇 `,` 多区间请求（服务端不生成 `multipart/byteranges`）按规范退回 `Full` (200 OK)；
/// - 越界/零长度后缀/非法语法返回 `Unsatisfiable` (416)。
pub fn parse_http_byte_range(range_hdr: &str, total_size: u64) -> HttpRangeResult {
    let trimmed = range_hdr.trim();
    let lower_prefix_ok = trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bytes=");
    if !lower_prefix_ok {
        return HttpRangeResult::Full;
    }
    let spec_list = trimmed[6..].trim();
    if spec_list.contains(',') {
        return HttpRangeResult::Full;
    }
    if total_size == 0 {
        return HttpRangeResult::Unsatisfiable;
    }
    let Some((s_raw, e_raw)) = spec_list.split_once('-') else {
        return HttpRangeResult::Unsatisfiable;
    };
    let s_part = s_raw.trim();
    let e_part = e_raw.trim();

    if s_part.is_empty() && e_part.is_empty() {
        return HttpRangeResult::Unsatisfiable;
    }

    if s_part.is_empty() {
        // Suffix byte-range: bytes=-N -> last N bytes (RFC 7233 §2.1: suffix-length = 1*DIGIT)
        if e_part.is_empty() || !e_part.bytes().all(|b| b.is_ascii_digit()) {
            return HttpRangeResult::Unsatisfiable;
        }
        let start = match e_part.parse::<u64>() {
            Ok(0) => return HttpRangeResult::Unsatisfiable,
            Ok(suffix_len) => total_size.saturating_sub(suffix_len),
            Err(err) if *err.kind() == std::num::IntErrorKind::PosOverflow => 0,
            Err(_) => return HttpRangeResult::Unsatisfiable,
        };
        let end = total_size - 1;
        return HttpRangeResult::Partial { start, end };
    }

    let Ok(start) = s_part.parse::<u64>() else {
        return HttpRangeResult::Unsatisfiable;
    };
    if start >= total_size {
        return HttpRangeResult::Unsatisfiable;
    }

    if e_part.is_empty() {
        return HttpRangeResult::Partial {
            start,
            end: total_size - 1,
        };
    }

    let Ok(end_raw) = e_part.parse::<u64>() else {
        return HttpRangeResult::Unsatisfiable;
    };
    if end_raw < start {
        return HttpRangeResult::Unsatisfiable;
    }
    HttpRangeResult::Partial {
        start,
        end: end_raw.min(total_size - 1),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 生成 256-bit 密码学随机一次性 hex 令牌（64 位十六进制字符）
pub fn generate_token_256bit_hex() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// 根据目标裸机地址自动选择最优本机局域网网卡 IPv4（通过系统路由表出接口匹配，零外部进程开销）
pub fn select_best_lan_ip_for_target(target_host: &str) -> Option<String> {
    let clean = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('%')
        .next()
        .unwrap_or("")
        .trim();

    if !clean.is_empty() && !clean.contains(':') {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect((clean, 22)).is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    let ip = *v4.ip();
                    if !ip.is_unspecified() && (!ip.is_loopback() || clean == "127.0.0.1") {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }

    crate::ops::netboot::list_local_netboot_nics()
        .into_iter()
        .next()
        .map(|c| c.ip)
}

fn url_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn find_iso_entry_ci<'a>(parsed: &'a ParsedIso, relpath: &str) -> Option<&'a IsoEntry> {
    let decoded = url_decode_path(relpath);
    if decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let mut segs: Vec<String> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg.to_lowercase());
    }
    if segs.is_empty() {
        return None;
    }
    let norm = format!("/{}", segs.join("/"));
    parsed
        .entries
        .iter()
        .find(|e| !e.is_dir && e.path.to_lowercase() == norm)
}

/// 兼容 `(u32, u32)` 与稀疏零区段 `(Option<u32>, u32)` 两种 UDF extent 表达
trait UdfExtentSpec {
    fn lba_opt(&self) -> Option<u32>;
    fn byte_len(&self) -> u32;
}

impl UdfExtentSpec for (u32, u32) {
    fn lba_opt(&self) -> Option<u32> {
        Some(self.0)
    }
    fn byte_len(&self) -> u32 {
        self.1
    }
}

impl UdfExtentSpec for (Option<u32>, u32) {
    fn lba_opt(&self) -> Option<u32> {
        self.0
    }
    fn byte_len(&self) -> u32 {
        self.1
    }
}

// ==================== Tunnel Handler & Direct Token HTTP Server ====================

#[derive(Clone)]
pub enum TunnelPortHandler {
    Nbd {
        iso_path: PathBuf,
        iso_size: u64,
        tracker: Arc<TunnelTaskTracker>,
    },
    Http {
        iso_path: PathBuf,
        iso_size: u64,
        parsed_iso: Option<Arc<ParsedIso>>,
        virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
        tracker: Arc<TunnelTaskTracker>,
    },
}

pub type TunnelForwardRegistry = Arc<std::sync::RwLock<HashMap<u32, Arc<TunnelPortHandler>>>>;

/// 查询已注册的 SSH 反向 HTTP 转发端口（供裸机装机自动衔接 SSH 反向 HTTP Range 兜底）
pub fn find_reverse_http_port_in_forwards(forwards: &TunnelForwardRegistry) -> Option<u16> {
    let guard = forwards.read().ok()?;
    for (&port, handler) in guard.iter() {
        if matches!(handler.as_ref(), TunnelPortHandler::Http { .. }) && port > 0 && port <= 65535 {
            return Some(port as u16);
        }
    }
    None
}

/// 独立轻量的局域网 256-bit 一次性令牌 HTTP Range 服务端：
/// - 绑定 `0.0.0.0:0` 随机端口，无需管理员权限；
/// - 暴露 `/token/<tok>/raw` 整文件 RFC 7233 Range 与 `/token/<tok>/iso/<relpath>` ISO9660/RockRidge/UDF 虚拟单文件提取；
/// - `Drop` 或 `stop()` 立即 `abort()` 监听循环与全部在途连接任务，瞬间释放本机文件句柄。
pub struct DirectTokenHttpGuard {
    pub port: u16,
    pub token: String,
    pub lan_ip: Option<String>,
    pub base_url: Option<String>,
    pub raw_url: Option<String>,
    pub iso_base_url: Option<String>,
    pub virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    tracker: Arc<TunnelTaskTracker>,
}

impl DirectTokenHttpGuard {
    pub async fn start(
        file_path: PathBuf,
        parsed_iso: Option<Arc<ParsedIso>>,
        virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
        target_host_hint: Option<&str>,
    ) -> Result<Self> {
        let meta = tokio::fs::metadata(&file_path)
            .await
            .with_context(|| format!("读取本地镜像文件元数据失败: {}", file_path.display()))?;
        let file_size = meta.len();

        let listener = TcpListener::bind(("0.0.0.0", 0))
            .await
            .context("绑定本机临时随机 HTTP Range 端口失败")?;
        let port = listener
            .local_addr()
            .context("获取监听端口失败")?
            .port();
        let token = generate_token_256bit_hex();
        let lan_ip = target_host_hint
            .and_then(select_best_lan_ip_for_target)
            .or_else(|| select_best_lan_ip_for_target(""));

        let base_url = lan_ip
            .as_ref()
            .map(|ip| format!("http://{}:{}/token/{}", ip, port, token));
        let raw_url = base_url.as_ref().map(|b| format!("{}/raw", b));
        let iso_base_url = base_url.as_ref().map(|b| format!("{}/iso", b));

        let tracker = Arc::new(TunnelTaskTracker::new(MAX_CONCURRENT_TUNNEL_STREAMS));
        let accept_tracker = tracker.clone();
        let accept_token = token.clone();
        let accept_vfiles = virtual_files.clone();
        let accept_path = file_path.clone();
        let accept_parsed = parsed_iso.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = accept_tracker.cancel.cancelled() => {
                        break;
                    }
                    res = listener.accept() => {
                        let Ok((stream, _peer)) = res else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        let permit = tokio::select! {
                            biased;
                            _ = accept_tracker.cancel.cancelled() => break,
                            p = accept_tracker.limiter.clone().acquire_owned() => {
                                match p {
                                    Ok(p) => p,
                                    Err(_) => break,
                                }
                            }
                        };
                        let conn_path = accept_path.clone();
                        let conn_parsed = accept_parsed.clone();
                        let conn_vfiles = accept_vfiles.clone();
                        let conn_tok = accept_token.clone();
                        let conn_cancel = accept_tracker.cancel.clone();
                        let conn_handle = tokio::spawn(async move {
                            let _permit = permit;
                            tokio::select! {
                                biased;
                                _ = conn_cancel.cancelled() => {}
                                _ = serve_http_range_stream_internal(
                                    stream,
                                    &conn_path,
                                    file_size,
                                    conn_parsed,
                                    conn_vfiles,
                                    Some(&conn_tok),
                                ) => {}
                            }
                        });
                        accept_tracker.register(conn_handle.abort_handle());
                    }
                }
            }
        });
        tracker.register(accept_task.abort_handle());

        Ok(Self {
            port,
            token,
            lan_ip,
            base_url,
            raw_url,
            iso_base_url,
            virtual_files,
            tracker,
        })
    }

    pub fn local_loopback_base_url(&self) -> String {
        format!("http://127.0.0.1:{}/token/{}", self.port, self.token)
    }

    pub fn stop(&self) {
        self.tracker.abort_all();
    }
}

impl Drop for DirectTokenHttpGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct ActiveTunnelMount {
    pub status: TunnelIsoStatus,
    pub virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    /// 局域网 256-bit 一次性 Token 直连 HTTP 根 URL（例如 `http://192.168.1.10:54321/token/<64hex>`）
    pub direct_http_url: Option<String>,
    /// SSH 反向转发回环 HTTP 根 URL（例如 `http://127.0.0.1:18810`）
    pub remote_http_url: String,
    /// 局域网直连 HTTP 生命周期守卫（随卸载或 Drop 立即停服）
    pub direct_http_guard: Option<DirectTokenHttpGuard>,
    /// 所有 SSH 隧道内 `tokio::spawn` 流任务追踪器（卸载/Drop 即时 abort 释放 `.iso` 文件锁）
    pub tracker: Arc<TunnelTaskTracker>,
}

impl ActiveTunnelMount {
    /// 立即终止所有在途 SSH 隧道与直连 HTTP 流任务，释放 Windows 本地 `.iso` 句柄锁
    pub fn abort_all_tasks(&self) {
        self.tracker.abort_all();
        if let Some(ref guard) = self.direct_http_guard {
            guard.stop();
        }
    }
}

impl Drop for ActiveTunnelMount {
    fn drop(&mut self) {
        self.abort_all_tasks();
    }
}

impl TunnelPortHandler {
    pub async fn handle_stream<S>(self: Arc<Self>, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let tracker = match self.as_ref() {
            TunnelPortHandler::Nbd { tracker, .. } | TunnelPortHandler::Http { tracker, .. } => {
                tracker.clone()
            }
        };
        if tracker.cancel.is_cancelled() {
            return;
        }
        let permit = tokio::select! {
            biased;
            _ = tracker.cancel.cancelled() => return,
            p = tracker.limiter.clone().acquire_owned() => {
                match p {
                    Ok(p) => p,
                    Err(_) => return,
                }
            }
        };

        let handler = self.clone();
        let inner_task = tokio::spawn(async move {
            let _permit = permit;
            match handler.as_ref() {
                TunnelPortHandler::Nbd {
                    iso_path, iso_size, ..
                } => {
                    let _ = serve_nbd_stream(stream, iso_path, *iso_size).await;
                }
                TunnelPortHandler::Http {
                    iso_path,
                    iso_size,
                    parsed_iso,
                    virtual_files,
                    ..
                } => {
                    let _ = serve_http_range_stream_internal(
                        stream,
                        iso_path,
                        *iso_size,
                        parsed_iso.clone(),
                        virtual_files.clone(),
                        None,
                    )
                    .await;
                }
            }
        });

        let ah = inner_task.abort_handle();
        tracker.register(ah.clone());
        tokio::select! {
            biased;
            _ = tracker.cancel.cancelled() => {
                ah.abort();
            }
            _ = inner_task => {}
        }
    }
}

// ==================== NBD Server (Compatibility Only, Safe Error Framing) ====================

async fn send_nbd_opt_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    opt: u32,
    rep_type: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    stream.write_u64(NBD_REPLY_MAGIC).await?;
    stream.write_u32(opt).await?;
    stream.write_u32(rep_type).await?;
    stream.write_u32(payload.len() as u32).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}

/// 纯 Rust 只读 NBD (Fixed Newstyle) 服务端（兼容保留，已修复错误帧顺序：先 `read_exact` 成功后再写 `error=0` 头）
pub async fn serve_nbd_stream<S>(
    mut stream: S,
    iso_path: &Path,
    iso_size: u64,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tx_flags: u16 = NBD_FLAG_HAS_FLAGS | NBD_FLAG_READ_ONLY | NBD_FLAG_CAN_MULTI_CONN;

    // 1. Handshake phase
    stream.write_u64(NBD_MAGIC).await?;
    stream.write_u64(IHAVEOPT).await?;
    stream
        .write_u16(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES)
        .await?;
    stream.flush().await?;

    let client_flags = stream.read_u32().await?;
    let no_zeroes = (client_flags & (NBD_FLAG_NO_ZEROES as u32)) != 0;

    // 2. Option haggling loop
    loop {
        let opt_magic = match stream.read_u64().await {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        if opt_magic != IHAVEOPT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid NBD option magic",
            ));
        }
        let opt = stream.read_u32().await?;
        let opt_len = stream.read_u32().await? as usize;
        if opt_len > 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "NBD option payload too large",
            ));
        }
        let mut opt_data = vec![0u8; opt_len];
        if opt_len > 0 {
            stream.read_exact(&mut opt_data).await?;
        }

        match opt {
            NBD_OPT_EXPORT_NAME => {
                stream.write_u64(iso_size).await?;
                stream.write_u16(tx_flags).await?;
                if !no_zeroes {
                    stream.write_all(&[0u8; 124]).await?;
                }
                stream.flush().await?;
                break;
            }
            NBD_OPT_GO | NBD_OPT_INFO => {
                let mut info = Vec::with_capacity(12);
                info.extend_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
                info.extend_from_slice(&iso_size.to_be_bytes());
                info.extend_from_slice(&tx_flags.to_be_bytes());
                send_nbd_opt_reply(&mut stream, opt, NBD_REP_INFO, &info).await?;
                send_nbd_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
                if opt == NBD_OPT_GO {
                    break;
                }
            }
            NBD_OPT_ABORT => {
                let _ = send_nbd_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await;
                return Ok(());
            }
            _ => {
                send_nbd_opt_reply(&mut stream, opt, NBD_REP_ERR_UNSUP, &[]).await?;
            }
        }
    }

    // 3. Transmission phase (atomic read-before-reply-header to preserve strict NBD framing on I/O errors)
    let mut file = File::open(iso_path).await?;
    let mut req_buf = [0u8; 28];
    let mut drain_buf = vec![0u8; 64 * 1024];

    loop {
        if let Err(e) = stream.read_exact(&mut req_buf).await {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                break;
            }
            return Err(e);
        }
        let magic = u32::from_be_bytes([req_buf[0], req_buf[1], req_buf[2], req_buf[3]]);
        if magic != NBD_REQUEST_MAGIC {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid NBD request magic",
            ));
        }
        let cmd_type = u16::from_be_bytes([req_buf[6], req_buf[7]]);
        let handle = &req_buf[8..16];
        let offset = u64::from_be_bytes([
            req_buf[16],
            req_buf[17],
            req_buf[18],
            req_buf[19],
            req_buf[20],
            req_buf[21],
            req_buf[22],
            req_buf[23],
        ]);
        let length =
            u32::from_be_bytes([req_buf[24], req_buf[25], req_buf[26], req_buf[27]]) as usize;

        match cmd_type {
            NBD_CMD_READ => {
                let end_ok = offset
                    .checked_add(length as u64)
                    .map(|end| end <= iso_size)
                    .unwrap_or(false);
                if length > MAX_NBD_CHUNK_LEN || !end_ok {
                    stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                    stream.write_u32(NBD_EINVAL).await?;
                    stream.write_all(handle).await?;
                    stream.flush().await?;
                    continue;
                }
                // 先 seek + read_exact 读全数据，确认无本地 I/O 错误后再写 error=0 响应头！
                let mut payload = vec![0u8; length];
                let read_ok = if file.seek(std::io::SeekFrom::Start(offset)).await.is_ok() {
                    if length == 0 {
                        true
                    } else {
                        file.read_exact(&mut payload).await.is_ok()
                    }
                } else {
                    false
                };
                if !read_ok {
                    stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                    stream.write_u32(NBD_EIO).await?;
                    stream.write_all(handle).await?;
                    stream.flush().await?;
                    continue;
                }

                let mut hdr = [0u8; 16];
                hdr[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
                hdr[8..16].copy_from_slice(handle);
                stream.write_all(&hdr).await?;
                for chunk in payload.chunks(STREAM_BUF_LEN) {
                    stream.write_all(chunk).await?;
                }
                stream.flush().await?;
            }
            NBD_CMD_WRITE => {
                if length > MAX_NBD_CHUNK_LEN {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "NBD write chunk length exceeds MAX_NBD_CHUNK_LEN",
                    ));
                }
                // Drain incoming payload so framing stays aligned, then return EPERM (read-only)
                let mut rem = length;
                while rem > 0 {
                    let want = rem.min(drain_buf.len());
                    stream.read_exact(&mut drain_buf[..want]).await?;
                    rem -= want;
                }
                stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                stream.write_u32(NBD_EPERM).await?;
                stream.write_all(handle).await?;
                stream.flush().await?;
            }
            NBD_CMD_FLUSH => {
                let mut hdr = [0u8; 16];
                hdr[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
                hdr[8..16].copy_from_slice(handle);
                stream.write_all(&hdr).await?;
                stream.flush().await?;
            }
            NBD_CMD_TRIM => {
                stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                stream.write_u32(NBD_EPERM).await?;
                stream.write_all(handle).await?;
                stream.flush().await?;
            }
            NBD_CMD_DISC => {
                break;
            }
            _ => {
                stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                stream.write_u32(NBD_EINVAL).await?;
                stream.write_all(handle).await?;
                stream.flush().await?;
            }
        }
    }

    Ok(())
}

// ==================== HTTP/1.1 Keep-Alive Byte-Range & Virtual ISO Server ====================

async fn write_all_with_timeout<S: AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &[u8],
) -> std::io::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(HTTP_STREAM_IDLE_TIMEOUT_SECS),
        stream.write_all(buf),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP write timeout"))?
}

async fn flush_with_timeout<S: AsyncWrite + Unpin>(stream: &mut S) -> std::io::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(HTTP_STREAM_IDLE_TIMEOUT_SECS),
        stream.flush(),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP flush timeout"))?
}

async fn write_http_simple<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n"
    } else {
        "Connection: close\r\n"
    };
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}\r\n",
        status,
        content_type,
        body.len(),
        conn_hdr
    );
    write_all_with_timeout(stream, hdr.as_bytes()).await?;
    if !is_head && !body.is_empty() {
        write_all_with_timeout(stream, body).await?;
    }
    flush_with_timeout(stream).await
}

async fn stream_file_region_http<S: AsyncWrite + Unpin>(
    stream: &mut S,
    file_path: &Path,
    base_offset: u64,
    total_size: u64,
    range_hdr: Option<&str>,
    is_head: bool,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n"
    } else {
        "Connection: close\r\n"
    };

    let (status_line, start, end, partial) = match range_hdr {
        Some(rh) => match parse_http_byte_range(rh, total_size) {
            HttpRangeResult::Full => ("HTTP/1.1 200 OK", 0, total_size.saturating_sub(1), false),
            HttpRangeResult::Partial { start, end } => {
                ("HTTP/1.1 206 Partial Content", start, end, true)
            }
            HttpRangeResult::Unsatisfiable => {
                let err_resp = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\n{}\r\n",
                    total_size, conn_hdr
                );
                write_all_with_timeout(stream, err_resp.as_bytes()).await?;
                return flush_with_timeout(stream).await;
            }
        },
        None => ("HTTP/1.1 200 OK", 0, total_size.saturating_sub(1), false),
    };

    let content_len = if total_size == 0 {
        0
    } else {
        end.saturating_sub(start) + 1
    };
    let mut hdr = format!(
        "{}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n{}",
        status_line, content_len, conn_hdr
    );
    if partial {
        hdr.push_str(&format!(
            "Content-Range: bytes {}-{}/{}\r\n",
            start, end, total_size
        ));
    }
    hdr.push_str("\r\n");
    write_all_with_timeout(stream, hdr.as_bytes()).await?;

    if !is_head && content_len > 0 {
        // 仅在主动传输期间打开文件句柄，传输结束立即释放，确保 keep-alive 空闲时不锁死 Windows `.iso`
        let seek_off = base_offset.checked_add(start).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTP file region offset overflow",
            )
        })?;
        let mut f = File::open(file_path).await?;
        f.seek(std::io::SeekFrom::Start(seek_off)).await?;
        let mut rem = content_len;
        let mut buf = vec![0u8; STREAM_BUF_LEN];
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            let n = f.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short read while streaming HTTP file region; breaking keep-alive",
                ));
            }
            write_all_with_timeout(stream, &buf[..n]).await?;
            rem -= n as u64;
        }
    }
    flush_with_timeout(stream).await
}

async fn stream_udf_extents_http<S: AsyncWrite + Unpin, E: UdfExtentSpec>(
    stream: &mut S,
    file_path: &Path,
    extents: &[E],
    total_size: u64,
    range_hdr: Option<&str>,
    is_head: bool,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n"
    } else {
        "Connection: close\r\n"
    };

    let (status_line, start, end, partial) = match range_hdr {
        Some(rh) => match parse_http_byte_range(rh, total_size) {
            HttpRangeResult::Full => ("HTTP/1.1 200 OK", 0, total_size.saturating_sub(1), false),
            HttpRangeResult::Partial { start, end } => {
                ("HTTP/1.1 206 Partial Content", start, end, true)
            }
            HttpRangeResult::Unsatisfiable => {
                let err_resp = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\n{}\r\n",
                    total_size, conn_hdr
                );
                write_all_with_timeout(stream, err_resp.as_bytes()).await?;
                return flush_with_timeout(stream).await;
            }
        },
        None => ("HTTP/1.1 200 OK", 0, total_size.saturating_sub(1), false),
    };

    let content_len = if total_size == 0 {
        0
    } else {
        end.saturating_sub(start) + 1
    };
    let mut hdr = format!(
        "{}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n{}",
        status_line, content_len, conn_hdr
    );
    if partial {
        hdr.push_str(&format!(
            "Content-Range: bytes {}-{}/{}\r\n",
            start, end, total_size
        ));
    }
    hdr.push_str("\r\n");
    write_all_with_timeout(stream, hdr.as_bytes()).await?;

    if !is_head && content_len > 0 {
        let mut f = File::open(file_path).await?;
        let mut buf = vec![0u8; STREAM_BUF_LEN];
        let mut cur_logical: u64 = 0;
        let mut rem = content_len;
        let mut want_logical = start;

        for ext in extents {
            if rem == 0 {
                break;
            }
            let ext_len = ext.byte_len() as u64;
            let ext_end = cur_logical.checked_add(ext_len).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "UDF logical extent offset overflow",
                )
            })?;
            if ext_end <= want_logical {
                cur_logical = ext_end;
                continue;
            }
            let in_ext_off = want_logical.saturating_sub(cur_logical);
            let avail_in_ext = ext_len.saturating_sub(in_ext_off);
            let mut take = rem.min(avail_in_ext);
            if let Some(lba) = ext.lba_opt() {
                let phys_off = (lba as u64)
                    .checked_mul(2048)
                    .and_then(|v| v.checked_add(in_ext_off))
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "UDF physical extent offset overflow",
                        )
                    })?;
                f.seek(std::io::SeekFrom::Start(phys_off)).await?;
                while take > 0 {
                    let want = (take as usize).min(buf.len());
                    let n = f.read(&mut buf[..want]).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "short read while streaming UDF extent; breaking keep-alive",
                        ));
                    }
                    write_all_with_timeout(stream, &buf[..n]).await?;
                    take -= n as u64;
                    rem -= n as u64;
                    want_logical += n as u64;
                }
            } else {
                // Sparse unallocated zero extent
                buf.fill(0);
                while take > 0 {
                    let want = (take as usize).min(buf.len());
                    write_all_with_timeout(stream, &buf[..want]).await?;
                    take -= want as u64;
                    rem -= want as u64;
                    want_logical += want as u64;
                }
            }
            cur_logical = ext_end;
        }
        if rem > 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "UDF extents shorter than declared HTTP Content-Length; breaking keep-alive",
            ));
        }
    }
    flush_with_timeout(stream).await
}

/// 纯 Rust HTTP/1.1 Byte-Range 服务端（完整支持 RFC 7233 后缀范围 `bytes=-N`、`Connection: keep-alive` 多请求复用与 60s 空闲超时）
pub async fn serve_http_range_stream<S>(
    stream: S,
    iso_path: &Path,
    iso_size: u64,
    virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_http_range_stream_internal(stream, iso_path, iso_size, None, virtual_files, None).await
}

async fn serve_http_range_stream_internal<S>(
    mut stream: S,
    iso_path: &Path,
    iso_size: u64,
    parsed_iso: Option<Arc<ParsedIso>>,
    virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    required_token: Option<&str>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pending_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let idle_dur = Duration::from_secs(HTTP_STREAM_IDLE_TIMEOUT_SECS);

    loop {
        // 1. Read until complete HTTP header ("\r\n\r\n") with 60s idle timeout
        let header_end = loop {
            if let Some(pos) = pending_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if pending_buf.len() >= 16384 {
                return Ok(());
            }
            let read_res = tokio::time::timeout(idle_dur, stream.read(&mut tmp)).await;
            let n = match read_res {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()), // 60s idle timeout: cleanly close zombie connection
            };
            pending_buf.extend_from_slice(&tmp[..n]);
        };

        let header_bytes: Vec<u8> = pending_buf.drain(..header_end).collect();
        let req_text = String::from_utf8_lossy(&header_bytes);
        let mut lines = req_text.lines();
        let first = lines.next().unwrap_or("");
        let parts: Vec<&str> = first.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0];
        let raw_target = parts[1];
        let http_ver = parts.get(2).copied().unwrap_or("HTTP/1.1");
        let is_head = method.eq_ignore_ascii_case("HEAD");
        let is_get = method.eq_ignore_ascii_case("GET");

        let mut range_hdr: Option<String> = None;
        let mut conn_hdr: Option<String> = None;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                let kt = k.trim();
                let vt = v.trim();
                if kt.eq_ignore_ascii_case("range") {
                    range_hdr = Some(vt.to_string());
                } else if kt.eq_ignore_ascii_case("connection") {
                    conn_hdr = Some(vt.to_ascii_lowercase());
                }
            }
        }

        let keep_alive = match conn_hdr.as_deref() {
            Some(c) if c.contains("close") => false,
            Some(c) if c.contains("keep-alive") => true,
            _ => http_ver.eq_ignore_ascii_case("HTTP/1.1"),
        };

        if !is_get && !is_head {
            write_http_simple(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain",
                b"Method Not Allowed",
                is_head,
                false,
            )
            .await?;
            break;
        }

        let (raw_path, query_str) = raw_target.split_once('?').unwrap_or((raw_target, ""));

        // 2. Enforce 256-bit one-time token guard when serving on LAN direct listener
        let effective_path: &str = if let Some(expected_tok) = required_token {
            let Some(after_prefix) = raw_path.strip_prefix("/token/") else {
                write_http_simple(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Forbidden",
                    is_head,
                    false,
                )
                .await?;
                break;
            };
            let (tok_part, rest_part) = after_prefix
                .split_once('/')
                .map(|(t, r)| (t, format!("/{}", r)))
                .unwrap_or((after_prefix, "/".to_string()));
            if !constant_time_eq(tok_part.as_bytes(), expected_tok.as_bytes()) {
                write_http_simple(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Invalid Token",
                    is_head,
                    false,
                )
                .await?;
                break;
            }
            // Route stripped path cleanly (owned string bridged below)
            let handled = dispatch_http_route(
                &mut stream,
                &rest_part,
                query_str,
                iso_path,
                iso_size,
                parsed_iso.as_ref(),
                &virtual_files,
                range_hdr.as_deref(),
                is_head,
                keep_alive,
            )
            .await?;
            if !handled || !keep_alive {
                break;
            }
            continue;
        } else {
            raw_path
        };

        let ok = dispatch_http_route(
            &mut stream,
            effective_path,
            query_str,
            iso_path,
            iso_size,
            parsed_iso.as_ref(),
            &virtual_files,
            range_hdr.as_deref(),
            is_head,
            keep_alive,
        )
        .await?;
        if !ok || !keep_alive {
            break;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_http_route<S: AsyncWrite + Unpin>(
    stream: &mut S,
    path: &str,
    query_str: &str,
    iso_path: &Path,
    iso_size: u64,
    parsed_iso: Option<&Arc<ParsedIso>>,
    virtual_files: &Arc<RwLock<HashMap<String, Vec<u8>>>>,
    range_hdr: Option<&str>,
    is_head: bool,
    keep_alive: bool,
) -> std::io::Result<bool> {
    if path == "/__ping" || path == "/ping" {
        write_http_simple(stream, "200 OK", "text/plain", b"OK", is_head, keep_alive).await?;
        return Ok(true);
    }

    // Whole file streaming: /raw or /boot.iso
    if path == "/raw" || path == "/boot.iso" {
        stream_file_region_http(stream, iso_path, 0, iso_size, range_hdr, is_head, keep_alive)
            .await?;
        return Ok(true);
    }

    // ISO9660 / RockRidge / UDF single-file virtual extraction: /iso/<relpath>
    if let Some(iso_sub) = path.strip_prefix("/iso/") {
        if iso_sub == "__list" || iso_sub.is_empty() {
            let prefix_filter = query_str
                .split('&')
                .find_map(|kv| kv.strip_prefix("prefix="))
                .map(|p| url_decode_path(p).trim_start_matches('/').to_lowercase())
                .unwrap_or_default();
            if let Some(parsed) = parsed_iso {
                let mut listing = String::new();
                for ent in &parsed.entries {
                    if ent.is_dir {
                        continue;
                    }
                    let rel = ent.path.trim_start_matches('/');
                    if prefix_filter.is_empty()
                        || rel.to_lowercase().starts_with(&prefix_filter)
                    {
                        listing.push_str(rel);
                        listing.push('\n');
                    }
                }
                write_http_simple(
                    stream,
                    "200 OK",
                    "text/plain; charset=utf-8",
                    listing.as_bytes(),
                    is_head,
                    keep_alive,
                )
                .await?;
                return Ok(true);
            }
            write_http_simple(
                stream,
                "404 Not Found",
                "text/plain",
                b"Not an ISO archive",
                is_head,
                keep_alive,
            )
            .await?;
            return Ok(true);
        }

        if let Some(parsed) = parsed_iso {
            if let Some(ent) = find_iso_entry_ci(parsed, iso_sub) {
                let key_lc = ent.path.to_lowercase();
                if let Some(exts_v2) = parsed.udf_extents_v2.get(&key_lc) {
                    if !exts_v2.is_empty() {
                        stream_udf_extents_http(
                            stream,
                            iso_path,
                            exts_v2,
                            ent.size,
                            range_hdr,
                            is_head,
                            keep_alive,
                        )
                        .await?;
                        return Ok(true);
                    }
                }
                if let Some(exts) = parsed.udf_extents.get(&key_lc) {
                    if !exts.is_empty() {
                        stream_udf_extents_http(
                            stream,
                            iso_path,
                            exts,
                            ent.size,
                            range_hdr,
                            is_head,
                            keep_alive,
                        )
                        .await?;
                        return Ok(true);
                    }
                }
                let base_off = (ent.lba as u64)
                    .checked_mul(2048)
                    .and_then(|v| v.checked_add(ent.byte_offset_in_sector as u64))
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "ISO entry physical offset overflow",
                        )
                    })?;
                stream_file_region_http(
                    stream,
                    iso_path,
                    base_off,
                    ent.size,
                    range_hdr,
                    is_head,
                    keep_alive,
                )
                .await?;
                return Ok(true);
            }
        }
        write_http_simple(
            stream,
            "404 Not Found",
            "text/plain",
            b"ISO entry not found",
            is_head,
            keep_alive,
        )
        .await?;
        return Ok(true);
    }

    // Virtual files: /vf/<name> or /<name> (e.g. /ks.cfg, /preseed.cfg, /boot.cfg)
    let vf_key_stripped = path.strip_prefix("/vf").unwrap_or(path);
    let vf_key_noslash = vf_key_stripped.trim_start_matches('/');
    let vf_opt = {
        let g = virtual_files.read().await;
        g.get(path)
            .or_else(|| g.get(vf_key_stripped))
            .or_else(|| g.get(vf_key_noslash))
            .cloned()
    };
    if let Some(data) = vf_opt {
        write_http_simple(
            stream,
            "200 OK",
            "text/plain; charset=utf-8",
            &data,
            is_head,
            keep_alive,
        )
        .await?;
        return Ok(true);
    }

    write_http_simple(
        stream,
        "404 Not Found",
        "text/plain",
        b"Not Found",
        is_head,
        keep_alive,
    )
    .await?;
    Ok(true)
}

// ==================== Dual-Mode Tunnel Mount / Unmount ====================

/// 建立双模无死锁传输通道：
/// 1. 优先启动本机 256-bit 一次性令牌直连 HTTP Range 服务（`direct_http_url`，支持满速传输与跨 `kexec`/重启不掉线）；
/// 2. 同步建立 SSH 反向转发回环 HTTP Range 服务（`remote_http_url = http://127.0.0.1:<http_port>`，防火墙阻断入站或跨 NAT 时无缝兜底）；
/// 3. 彻底废除 `/dev/nbd0` 强主依赖（仅当远端显式具备 `nbd-client` 且启用时以 `-t 15` 超时作为兼容挂载，绝不因 NBD 挂死导致 D 状态死锁）。
pub async fn mount_iso_over_tunnel(
    session: &ActiveSshSession,
    local_iso_path: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<ActiveTunnelMount> {
    let path = PathBuf::from(local_iso_path.trim());
    let inspected: IsoInspectResult = inspect_local_iso(&path)
        .map_err(|e| anyhow::anyhow!("解析本地 ISO 镜像失败: {}", e))?;
    let parsed_iso = parse_iso_structure(&path).ok().map(Arc::new);
    let iso_size = inspected.size_bytes;

    emit_log(
        app,
        "info",
        "隧道挂载ISO",
        format!(
            "已识别本地镜像 {} ({:.2} GB, 引擎: {})，正在建立双模 Token HTTP + SSH 反向 HTTP Range 通道...",
            inspected.distro_pretty_name,
            iso_size as f64 / (1024.0 * 1024.0 * 1024.0),
            inspected.installer_engine
        ),
    );

    let virtual_files = Arc::new(RwLock::new(HashMap::new()));
    let tracker = Arc::new(TunnelTaskTracker::new(MAX_CONCURRENT_TUNNEL_STREAMS));

    // 1. 启动局域网 256-bit 一次性令牌直连 HTTP Range 服务
    let direct_guard = match DirectTokenHttpGuard::start(
        path.clone(),
        parsed_iso.clone(),
        virtual_files.clone(),
        Some(&session.config.host),
    )
    .await
    {
        Ok(g) => Some(g),
        Err(e) => {
            emit_log(
                app,
                "warn",
                "隧道挂载ISO",
                format!("启动局域网直连 Token HTTP 失败（将使用 SSH 反向 HTTP 隧道）: {}", e),
            );
            None
        }
    };
    let direct_http_url = direct_guard.as_ref().and_then(|g| g.base_url.clone());

    // 2. 分配 SSH 反向转发回环 HTTP Range 端口（主兜底通道，必选）+ 可选 NBD 兼容端口
    let mut http_port = 0u16;
    let mut nbd_port = 0u16;
    {
        let mut guard = session.handle.lock().await;
        for cand in [18810u32, 18820, 18830, 18840, 0] {
            if let Ok(actual) = guard.tcpip_forward("127.0.0.1", cand).await {
                let p = if actual == 0 { cand } else { actual };
                if p > 0 {
                    http_port = p as u16;
                    break;
                }
            }
        }
        if http_port == 0 && direct_http_url.is_none() {
            anyhow::bail!(
                "SSH 反向 HTTP 端口转发请求被拒绝且未能建立局域网直连 HTTP！请确认远端 sshd_config 中已开启 `AllowTcpForwarding yes`。"
            );
        }
        for cand in [18809u32, 18819, 18829, 18839] {
            if let Ok(actual) = guard.tcpip_forward("127.0.0.1", cand).await {
                let p = if actual == 0 { cand } else { actual };
                if p > 0 {
                    nbd_port = p as u16;
                    break;
                }
            }
        }
    }

    let http_handler = Arc::new(TunnelPortHandler::Http {
        iso_path: path.clone(),
        iso_size,
        parsed_iso,
        virtual_files: virtual_files.clone(),
        tracker: tracker.clone(),
    });
    let nbd_handler = Arc::new(TunnelPortHandler::Nbd {
        iso_path: path.clone(),
        iso_size,
        tracker: tracker.clone(),
    });

    {
        let mut fw = session.forwards.write().unwrap_or_else(|e| e.into_inner());
        if http_port > 0 {
            fw.insert(http_port as u32, http_handler);
        }
        if nbd_port > 0 {
            fw.insert(nbd_port as u32, nbd_handler);
        }
    }

    let remote_http_url = if http_port > 0 {
        format!("http://127.0.0.1:{}", http_port)
    } else {
        String::new()
    };

    let mountpoint = "/mnt/linux-init-iso";
    let direct_probe_url = direct_http_url.as_deref().unwrap_or("");
    let probe_and_compat_script = format!(
        r#"set -u
export LANG=C LC_ALL=C
MNT="{mnt}"
DIRECT_URL="{direct_url}"
REV_URL="{rev_url}"
mkdir -p "$MNT"

DIRECT_OK=0
if [ -n "$DIRECT_URL" ] && command -v curl >/dev/null 2>&1; then
  if curl -sfI --max-time 3 "${{DIRECT_URL}}/__ping" >/dev/null 2>&1; then
    DIRECT_OK=1
    echo "DIRECT_TOKEN_HTTP_OK"
  fi
fi

REV_OK=0
if [ -n "$REV_URL" ] && command -v curl >/dev/null 2>&1; then
  if curl -sfI --max-time 3 "${{REV_URL}}/__ping" >/dev/null 2>&1; then
    REV_OK=1
    echo "REVERSE_SSH_HTTP_OK"
  fi
fi

# 兼容保留：若远端具备 nbd-client 且处于空闲状态，强制携带 -t 15 超时防内核 D 状态死锁；失败绝不阻断 HTTP 主通道
if [ "{nbd_port}" -gt 0 ] && [ "$DIRECT_OK" = "0" ] && [ "$REV_OK" = "0" ]; then
  umount "$MNT" 2>/dev/null || true
  modprobe nbd nbds_max=4 2>/dev/null || true
  modprobe udf 2>/dev/null || true
  if [ -e /dev/nbd0 ] && command -v nbd-client >/dev/null 2>&1; then
    nbd-client -d /dev/nbd0 >/dev/null 2>&1 || true
    sleep 1
    if nbd-client 127.0.0.1 {nbd_port} /dev/nbd0 -N default -b 2048 -t 15 -c 4 >/dev/null 2>&1 \
       || nbd-client 127.0.0.1 {nbd_port} /dev/nbd0 -N default -b 2048 -t 15 >/dev/null 2>&1 \
       || nbd-client 127.0.0.1 {nbd_port} /dev/nbd0 -t 15 >/dev/null 2>&1; then
      blockdev --setra 8192 /dev/nbd0 2>/dev/null || true
      sleep 1
      if mount -o ro -t udf /dev/nbd0 "$MNT" 2>/dev/null && {{ [ -d "$MNT/sources" ] || [ -d "$MNT/SOURCES" ] || [ -d "$MNT/Sources" ]; }}; then
        echo "MOUNT_NBD_OK"
        exit 0
      fi
      umount "$MNT" 2>/dev/null || true
      if mount -o ro -t iso9660 /dev/nbd0 "$MNT" 2>/dev/null || mount -o ro /dev/nbd0 "$MNT" 2>/dev/null; then
        echo "MOUNT_NBD_OK"
        exit 0
      fi
    fi
  fi
fi
exit 0
"#,
        mnt = mountpoint,
        direct_url = direct_probe_url,
        rev_url = remote_http_url,
        nbd_port = nbd_port,
    );

    let out = session
        .exec_privileged(&probe_and_compat_script, app, "隧道挂载ISO")
        .await
        .context("探测双模 HTTP Range 通道失败")?;

    let transport_mode = if out.stdout.contains("DIRECT_TOKEN_HTTP_OK") {
        emit_log(
            app,
            "success",
            "隧道挂载ISO",
            format!(
                "已激活局域网 256-bit 令牌直连 HTTP Range（满速通道，同时保留 SSH 反向回环 {} 兜底，已彻底摆脱 /dev/nbd0 挂死风险）",
                remote_http_url
            ),
        );
        "token_http".to_string()
    } else if out.stdout.contains("REVERSE_SSH_HTTP_OK") {
        emit_log(
            app,
            "success",
            "隧道挂载ISO",
            format!(
                "局域网直连被防火墙拦截，已无缝切换为 SSH 反向加密 HTTP Range 通道 ({})，零 NBD 挂死风险",
                remote_http_url
            ),
        );
        "http_only".to_string()
    } else if out.stdout.contains("MOUNT_NBD_OK") {
        emit_log(
            app,
            "warn",
            "隧道挂载ISO",
            format!(
                "远端缺少 curl，已降级使用带 15s 超时保护的兼容 NBD 块设备 (/dev/nbd0 -> {})",
                mountpoint
            ),
        );
        "nbd".to_string()
    } else {
        emit_log(
            app,
            "info",
            "隧道挂载ISO",
            format!(
                "已就绪双模 HTTP Range 通道（直连: {} / SSH 反向: {}）",
                direct_http_url.as_deref().unwrap_or("无"),
                remote_http_url
            ),
        );
        "http_only".to_string()
    };

    Ok(ActiveTunnelMount {
        status: TunnelIsoStatus {
            active: true,
            local_iso_path: path.to_string_lossy().to_string(),
            iso_size_bytes: iso_size,
            remote_nbd_port: nbd_port,
            remote_http_port: http_port,
            remote_mountpoint: mountpoint.to_string(),
            transport_mode,
            inspected: Some(inspected),
        },
        virtual_files,
        direct_http_url,
        remote_http_url,
        direct_http_guard: direct_guard,
        tracker,
    })
}

/// 卸载远端 ISO、瞬间中止所有在途流任务释放 Windows 本地 `.iso` 句柄锁，并关闭直连与 SSH 反向端口
pub async fn unmount_iso_tunnel(
    session: &ActiveSshSession,
    mount: &ActiveTunnelMount,
    app: Option<&tauri::AppHandle>,
) -> Result<()> {
    // 1. 先立即 abort 所有在途流任务并停止直连 Token HTTP，瞬间释放本地 `.iso` 文件锁！
    mount.abort_all_tasks();

    // 2. 移除 SSH 转发路由表
    {
        let mut fw = session.forwards.write().unwrap_or_else(|e| e.into_inner());
        if mount.status.remote_nbd_port > 0 {
            fw.remove(&(mount.status.remote_nbd_port as u32));
        }
        if mount.status.remote_http_port > 0 {
            fw.remove(&(mount.status.remote_http_port as u32));
        }
    }

    // 3. 清理远端挂载与兼容 NBD（忽略断开错误）
    let cleanup = format!(
        "umount {mnt} 2>/dev/null || true\n\
command -v nbd-client >/dev/null 2>&1 && nbd-client -d /dev/nbd0 >/dev/null 2>&1 || true\n\
echo 'UNMOUNT_DONE'",
        mnt = mount.status.remote_mountpoint
    );
    let _ = session.exec_privileged(&cleanup, app, "卸载隧道ISO").await;

    // 4. 取消远端 SSH 反向端口监听
    let guard = session.handle.lock().await;
    if mount.status.remote_nbd_port > 0 {
        let _ = guard
            .cancel_tcpip_forward("127.0.0.1", mount.status.remote_nbd_port as u32)
            .await;
    }
    if mount.status.remote_http_port > 0 {
        let _ = guard
            .cancel_tcpip_forward("127.0.0.1", mount.status.remote_http_port as u32)
            .await;
    }
    emit_log(
        app,
        "info",
        "卸载隧道ISO",
        "已卸载远端 ISO、强停所有在途传输流并释放本地镜像句柄锁",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc7233_byte_range_parsing_including_suffix_ranges() {
        // RFC 7233 后缀范围 bytes=-500 必须精准映射到最后 500 字节！
        assert_eq!(
            parse_http_byte_range("bytes=-500", 1000),
            HttpRangeResult::Partial {
                start: 500,
                end: 999
            }
        );
        // 后缀大于文件总长 -> 截断至整个文件
        assert_eq!(
            parse_http_byte_range("bytes=-500", 200),
            HttpRangeResult::Partial { start: 0, end: 199 }
        );
        // 零长度后缀 -> 416 Unsatisfiable
        assert_eq!(
            parse_http_byte_range("bytes=-0", 1000),
            HttpRangeResult::Unsatisfiable
        );
        // 标准区间与开放结尾
        assert_eq!(
            parse_http_byte_range("bytes=0-99", 1000),
            HttpRangeResult::Partial { start: 0, end: 99 }
        );
        assert_eq!(
            parse_http_byte_range("bytes=900-", 1000),
            HttpRangeResult::Partial {
                start: 900,
                end: 999
            }
        );
        assert_eq!(
            parse_http_byte_range("bytes=900-5000", 1000),
            HttpRangeResult::Partial {
                start: 900,
                end: 999
            }
        );
        // 越界与倒挂区间 -> 416
        assert_eq!(
            parse_http_byte_range("bytes=1000-1050", 1000),
            HttpRangeResult::Unsatisfiable
        );
        assert_eq!(
            parse_http_byte_range("bytes=500-400", 1000),
            HttpRangeResult::Unsatisfiable
        );
    }

    #[tokio::test]
    async fn test_http_range_keepalive_and_suffix_range_multi_request() {
        let tmp = std::env::temp_dir().join(format!(
            "linit_http_range_test_{}.bin",
            uuid::Uuid::new_v4()
        ));
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&tmp, &payload).unwrap();

        let (mut client, server) = tokio::io::duplex(65536);
        let vfiles = Arc::new(RwLock::new(HashMap::new()));
        let p_clone = tmp.clone();
        let srv = tokio::spawn(async move {
            serve_http_range_stream(server, &p_clone, 1000, vfiles).await
        });

        // 同一连接连续发送 2 个 keep-alive 请求：第 1 个测试 RFC 7233 后缀范围 bytes=-500，第 2 个测试关闭连接
        let req1 = "GET /boot.iso HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=-500\r\nConnection: keep-alive\r\n\r\n";
        client.write_all(req1.as_bytes()).await.unwrap();
        client.flush().await.unwrap();

        // 读取第 1 个响应
        let mut resp1 = Vec::new();
        let mut buf = [0u8; 2048];
        let hdr1_end = loop {
            let n = client.read(&mut buf).await.unwrap();
            resp1.extend_from_slice(&buf[..n]);
            if let Some(pos) = resp1.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let hdr1_str = String::from_utf8_lossy(&resp1[..hdr1_end]).to_string();
        assert!(hdr1_str.contains("206 Partial Content"));
        assert!(hdr1_str.contains("Content-Range: bytes 500-999/1000"));
        assert!(hdr1_str.contains("Content-Length: 500"));
        assert!(hdr1_str.contains("Connection: keep-alive"));
        while resp1.len() < hdr1_end + 500 {
            let n = client.read(&mut buf).await.unwrap();
            resp1.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&resp1[hdr1_end..hdr1_end + 500], &payload[500..1000]);

        // 在同一条连接上发送第 2 个请求 (bytes=10-19, Connection: close)
        let req2 = "GET /boot.iso HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=10-19\r\nConnection: close\r\n\r\n";
        client.write_all(req2.as_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let mut resp2 = Vec::new();
        client.read_to_end(&mut resp2).await.unwrap();
        let hdr2_end = resp2.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let hdr2_str = String::from_utf8_lossy(&resp2[..hdr2_end]);
        assert!(hdr2_str.contains("206 Partial Content"));
        assert!(hdr2_str.contains("Content-Range: bytes 10-19/1000"));
        assert_eq!(&resp2[hdr2_end..], &payload[10..20]);

        let _ = srv.await.unwrap();
        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn test_direct_token_http_guard_auth_and_drop_releases_file_lock() {
        let tmp = std::env::temp_dir().join(format!(
            "linit_tok_http_test_{}.bin",
            uuid::Uuid::new_v4()
        ));
        let payload = b"HELLO_DIRECT_TOKEN_HTTP_RANGE_PAYLOAD_0123456789".to_vec();
        std::fs::write(&tmp, &payload).unwrap();

        let vfiles = Arc::new(RwLock::new(HashMap::new()));
        let guard = DirectTokenHttpGuard::start(tmp.clone(), None, vfiles, Some("127.0.0.1"))
            .await
            .unwrap();
        assert_eq!(guard.token.len(), 64);

        // 1. 错误 Token 必须返回 403 Forbidden
        let mut s_bad = tokio::net::TcpStream::connect(("127.0.0.1", guard.port))
            .await
            .unwrap();
        s_bad
            .write_all(b"GET /token/deadbeef/raw HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut bad_resp = Vec::new();
        s_bad.read_to_end(&mut bad_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&bad_resp).contains("403 Forbidden"));

        // 2. 正确 256-bit Token + 后缀 Range bytes=-10 返回最后 10 字节
        let mut s_ok = tokio::net::TcpStream::connect(("127.0.0.1", guard.port))
            .await
            .unwrap();
        let req = format!(
            "GET /token/{}/raw HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=-10\r\nConnection: close\r\n\r\n",
            guard.token
        );
        s_ok.write_all(req.as_bytes()).await.unwrap();
        let mut ok_resp = Vec::new();
        s_ok.read_to_end(&mut ok_resp).await.unwrap();
        assert!(ok_resp.ends_with(b"0123456789"));

        // 3. Drop guard 瞬间停服并释放文件锁（Windows 上可立即删除）
        drop(guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::fs::remove_file(&tmp).expect("ISO file handle must be released immediately on Drop");
    }

    #[tokio::test]
    async fn test_nbd_read_io_error_framing_writes_eio_before_payload() {
        // 创建一个只有 64 字节的文件，但对外宣称 iso_size = 4096，验证读取越过真实 EOF 时正确返回 NBD_EIO(5) 而非先写 error=0 后崩断流
        let tmp = std::env::temp_dir().join(format!(
            "linit_nbd_eio_test_{}.iso",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&tmp, vec![0xAAu8; 64]).unwrap();

        let (mut client, server) = tokio::io::duplex(16384);
        let p_clone = tmp.clone();
        let srv = tokio::spawn(async move { serve_nbd_stream(server, &p_clone, 4096).await });

        // Handshake + NBD_OPT_GO
        let _ = client.read_u64().await.unwrap();
        let _ = client.read_u64().await.unwrap();
        let _ = client.read_u16().await.unwrap();
        client.write_u32(0x0003).await.unwrap();
        client.write_u64(IHAVEOPT).await.unwrap();
        client.write_u32(NBD_OPT_GO).await.unwrap();
        client.write_u32(0).await.unwrap();
        client.flush().await.unwrap();

        // Drain REP_INFO + REP_ACK
        let _ = client.read_u64().await.unwrap();
        let _ = client.read_u32().await.unwrap();
        let _ = client.read_u32().await.unwrap();
        let info_len = client.read_u32().await.unwrap() as usize;
        let mut skip = vec![0u8; info_len];
        client.read_exact(&mut skip).await.unwrap();
        let _ = client.read_u64().await.unwrap();
        let _ = client.read_u32().await.unwrap();
        let _ = client.read_u32().await.unwrap();
        let _ = client.read_u32().await.unwrap();

        // Send NBD_CMD_READ at offset=512, len=128 -> real file is only 64 bytes -> MUST receive NBD_EIO(5)
        client.write_u32(NBD_REQUEST_MAGIC).await.unwrap();
        client.write_u16(0).await.unwrap();
        client.write_u16(NBD_CMD_READ).await.unwrap();
        client.write_all(&42u64.to_be_bytes()).await.unwrap();
        client.write_u64(512).await.unwrap();
        client.write_u32(128).await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(client.read_u32().await.unwrap(), NBD_SIMPLE_REPLY_MAGIC);
        assert_eq!(client.read_u32().await.unwrap(), NBD_EIO);
        let mut handle_out = [0u8; 8];
        client.read_exact(&mut handle_out).await.unwrap();
        assert_eq!(u64::from_be_bytes(handle_out), 42);

        // Connection MUST remain intact and respond cleanly to valid offset=0, len=16 read!
        client.write_u32(NBD_REQUEST_MAGIC).await.unwrap();
        client.write_u16(0).await.unwrap();
        client.write_u16(NBD_CMD_READ).await.unwrap();
        client.write_all(&43u64.to_be_bytes()).await.unwrap();
        client.write_u64(0).await.unwrap();
        client.write_u32(16).await.unwrap();
        client.flush().await.unwrap();

        assert_eq!(client.read_u32().await.unwrap(), NBD_SIMPLE_REPLY_MAGIC);
        assert_eq!(client.read_u32().await.unwrap(), 0);
        client.read_exact(&mut handle_out).await.unwrap();
        assert_eq!(u64::from_be_bytes(handle_out), 43);
        let mut ok_data = [0u8; 16];
        client.read_exact(&mut ok_data).await.unwrap();
        assert_eq!(ok_data, [0xAAu8; 16]);

        // Disconnect
        client.write_u32(NBD_REQUEST_MAGIC).await.unwrap();
        client.write_u16(0).await.unwrap();
        client.write_u16(NBD_CMD_DISC).await.unwrap();
        client.write_all(&44u64.to_be_bytes()).await.unwrap();
        client.write_u64(0).await.unwrap();
        client.write_u32(0).await.unwrap();
        client.flush().await.unwrap();

        let _ = srv.await.unwrap();
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_multi_range_fallback_and_find_iso_entry_collapses_double_slashes_and_dot() {
        // 多区间 Range（含 ','）退回 200 Full
        assert_eq!(
            parse_http_byte_range("bytes=0-10, 20-30", 1000),
            HttpRangeResult::Full
        );
        assert_eq!(
            parse_http_byte_range("bytes=0-0,999-999", 1000),
            HttpRangeResult::Full
        );

        let parsed = ParsedIso {
            volume_id: "TEST".into(),
            size_bytes: 4096,
            boot_catalog_lba: None,
            bios_boot_lba: None,
            bios_boot_sectors_512: 0,
            efi_boot_lba: None,
            efi_boot_sectors_512: 0,
            entries: vec![IsoEntry {
                path: "/images/pxeboot/vmlinuz".into(),
                is_dir: false,
                lba: 20,
                size: 1024,
                raw_id: b"VMLINUZ;1".to_vec(),
                byte_offset_in_sector: 0,
                udf_extents: Vec::new(),
            }],
            udf_extents: HashMap::new(),
            udf_extents_v2: HashMap::new(),
        };
        assert!(find_iso_entry_ci(&parsed, "images//pxeboot/./vmlinuz").is_some());
        assert!(find_iso_entry_ci(&parsed, "//IMAGES///./PXEBOOT/VMLINUZ").is_some());
        assert!(find_iso_entry_ci(&parsed, "images/../etc/passwd").is_none());
        assert!(find_iso_entry_ci(&parsed, "images\\pxeboot\\vmlinuz").is_none());
    }

    #[tokio::test]
    async fn test_http_short_read_breaks_keepalive_and_nbd_trim_eperm_and_overflow() {
        // 1. 文件真实长度仅 16B，但宣称 iso_size=100 -> Keep-Alive 传输遇短读必须返回 UnexpectedEof 终止连接
        let tmp = std::env::temp_dir().join(format!(
            "linit_short_read_test_{}.bin",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&tmp, vec![0x55u8; 16]).unwrap();

        let (mut client, server) = tokio::io::duplex(4096);
        let vfiles = Arc::new(RwLock::new(HashMap::new()));
        let p_clone = tmp.clone();
        let srv = tokio::spawn(async move {
            serve_http_range_stream(server, &p_clone, 100, vfiles).await
        });
        client
            .write_all(b"GET /boot.iso HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let srv_res = srv.await.unwrap();
        assert!(srv_res.is_err());
        assert_eq!(srv_res.unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);

        // 2. NBD_CMD_TRIM 返回 NBD_EPERM；NBD_CMD_READ offset 溢出 u64 返回 NBD_EINVAL；NBD_CMD_WRITE 超限断开
        let (mut nbd_cli, nbd_srv_io) = tokio::io::duplex(16384);
        let p_clone2 = tmp.clone();
        let nbd_srv = tokio::spawn(async move { serve_nbd_stream(nbd_srv_io, &p_clone2, u64::MAX).await });

        let _ = nbd_cli.read_u64().await.unwrap();
        let _ = nbd_cli.read_u64().await.unwrap();
        let _ = nbd_cli.read_u16().await.unwrap();
        nbd_cli.write_u32(0x0003).await.unwrap();
        nbd_cli.write_u64(IHAVEOPT).await.unwrap();
        nbd_cli.write_u32(NBD_OPT_GO).await.unwrap();
        nbd_cli.write_u32(0).await.unwrap();
        nbd_cli.flush().await.unwrap();
        let _ = nbd_cli.read_u64().await.unwrap();
        let _ = nbd_cli.read_u32().await.unwrap();
        let _ = nbd_cli.read_u32().await.unwrap();
        let ilen = nbd_cli.read_u32().await.unwrap() as usize;
        let mut skip = vec![0u8; ilen];
        nbd_cli.read_exact(&mut skip).await.unwrap();
        let _ = nbd_cli.read_u64().await.unwrap();
        let _ = nbd_cli.read_u32().await.unwrap();
        let _ = nbd_cli.read_u32().await.unwrap();
        let _ = nbd_cli.read_u32().await.unwrap();

        // NBD_CMD_TRIM -> MUST return NBD_EPERM
        nbd_cli.write_u32(NBD_REQUEST_MAGIC).await.unwrap();
        nbd_cli.write_u16(0).await.unwrap();
        nbd_cli.write_u16(NBD_CMD_TRIM).await.unwrap();
        nbd_cli.write_all(&101u64.to_be_bytes()).await.unwrap();
        nbd_cli.write_u64(0).await.unwrap();
        nbd_cli.write_u32(512).await.unwrap();
        nbd_cli.flush().await.unwrap();
        assert_eq!(nbd_cli.read_u32().await.unwrap(), NBD_SIMPLE_REPLY_MAGIC);
        assert_eq!(nbd_cli.read_u32().await.unwrap(), NBD_EPERM);
        let mut h = [0u8; 8];
        nbd_cli.read_exact(&mut h).await.unwrap();
        assert_eq!(u64::from_be_bytes(h), 101);

        // NBD_CMD_READ with offset = u64::MAX - 8, len = 64 -> checked_add overflow -> MUST return NBD_EINVAL
        nbd_cli.write_u32(NBD_REQUEST_MAGIC).await.unwrap();
        nbd_cli.write_u16(0).await.unwrap();
        nbd_cli.write_u16(NBD_CMD_READ).await.unwrap();
        nbd_cli.write_all(&102u64.to_be_bytes()).await.unwrap();
        nbd_cli.write_u64(u64::MAX - 8).await.unwrap();
        nbd_cli.write_u32(64).await.unwrap();
        nbd_cli.flush().await.unwrap();
        assert_eq!(nbd_cli.read_u32().await.unwrap(), NBD_SIMPLE_REPLY_MAGIC);
        assert_eq!(nbd_cli.read_u32().await.unwrap(), NBD_EINVAL);
        nbd_cli.read_exact(&mut h).await.unwrap();
        assert_eq!(u64::from_be_bytes(h), 102);

        // NBD_CMD_WRITE > MAX_NBD_CHUNK_LEN -> server rejects with InvalidData
        nbd_cli.write_u32(NBD_REQUEST_MAGIC).await.unwrap();
        nbd_cli.write_u16(0).await.unwrap();
        nbd_cli.write_u16(NBD_CMD_WRITE).await.unwrap();
        nbd_cli.write_all(&103u64.to_be_bytes()).await.unwrap();
        nbd_cli.write_u64(0).await.unwrap();
        nbd_cli.write_u32((MAX_NBD_CHUNK_LEN as u32) + 1).await.unwrap();
        nbd_cli.flush().await.unwrap();

        let nbd_res = nbd_srv.await.unwrap();
        assert!(nbd_res.is_err());
        assert_eq!(nbd_res.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        let _ = std::fs::remove_file(&tmp);
    }
}
