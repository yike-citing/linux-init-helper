use crate::models::{IsoInspectResult, TunnelIsoStatus};
use crate::ops::live_iso_builder::inspect_local_iso;
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;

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

#[derive(Clone)]
pub enum TunnelPortHandler {
    Nbd {
        iso_path: PathBuf,
        iso_size: u64,
    },
    Http {
        iso_path: PathBuf,
        iso_size: u64,
        virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    },
}

pub type TunnelForwardRegistry = Arc<std::sync::RwLock<HashMap<u32, Arc<TunnelPortHandler>>>>;

pub struct ActiveTunnelMount {
    pub status: TunnelIsoStatus,
    pub virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
}

impl TunnelPortHandler {
    pub async fn handle_stream<S>(self: Arc<Self>, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match self.as_ref() {
            TunnelPortHandler::Nbd { iso_path, iso_size } => {
                let _ = serve_nbd_stream(stream, iso_path, *iso_size).await;
            }
            TunnelPortHandler::Http {
                iso_path,
                iso_size,
                virtual_files,
            } => {
                let _ = serve_http_range_stream(stream, iso_path, *iso_size, virtual_files.clone())
                    .await;
            }
        }
    }
}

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

/// 纯 Rust 只读 NBD (Fixed Newstyle) 服务端，将本地 Windows `.iso` 按块随机读取通过 SSH 反向隧道流式导出至远端 `/dev/nbd0`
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

    // 3. Transmission phase (zero-RAM streaming random-access sector reads)
    let mut file = File::open(iso_path).await?;
    let mut req_buf = [0u8; 28];
    let mut copy_buf = vec![0u8; STREAM_BUF_LEN];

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
                if length > MAX_NBD_CHUNK_LEN
                    || offset.saturating_add(length as u64) > iso_size
                {
                    stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                    stream.write_u32(NBD_EINVAL).await?;
                    stream.write_all(handle).await?;
                    stream.flush().await?;
                    continue;
                }
                if file.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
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

                let mut rem = length;
                while rem > 0 {
                    let want = rem.min(copy_buf.len());
                    file.read_exact(&mut copy_buf[..want]).await?;
                    stream.write_all(&copy_buf[..want]).await?;
                    rem -= want;
                }
                stream.flush().await?;
            }
            NBD_CMD_WRITE => {
                // Drain incoming payload so framing stays aligned, then return EPERM (read-only)
                let mut rem = length;
                while rem > 0 {
                    let want = rem.min(copy_buf.len());
                    stream.read_exact(&mut copy_buf[..want]).await?;
                    rem -= want;
                }
                stream.write_u32(NBD_SIMPLE_REPLY_MAGIC).await?;
                stream.write_u32(NBD_EPERM).await?;
                stream.write_all(handle).await?;
                stream.flush().await?;
            }
            NBD_CMD_FLUSH | NBD_CMD_TRIM => {
                let mut hdr = [0u8; 16];
                hdr[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
                hdr[8..16].copy_from_slice(handle);
                stream.write_all(&hdr).await?;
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

/// 纯 Rust HTTP/1.1 Byte-Range 服务端（通过同一 SSH 隧道导出 `/boot.iso` 以及内存虚拟文件 `/ks.cfg`、`/preseed.cfg` 等）
pub async fn serve_http_range_stream<S>(
    mut stream: S,
    iso_path: &Path,
    iso_size: u64,
    virtual_files: Arc<RwLock<HashMap<String, Vec<u8>>>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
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
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or("/");
    let is_head = method.eq_ignore_ascii_case("HEAD");

    let mut range_hdr = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("range") {
                range_hdr = Some(v.trim().to_string());
            }
        }
    }

    // Serve virtual files (/ks.cfg, /preseed.cfg, /post-init.sh)
    if path != "/boot.iso" {
        let vf_opt = {
            let g = virtual_files.read().await;
            g.get(path).cloned()
        };
        if let Some(data) = vf_opt {
            let resp_hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            );
            stream.write_all(resp_hdr.as_bytes()).await?;
            if !is_head {
                stream.write_all(&data).await?;
            }
            return stream.flush().await;
        }
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
            .await?;
        return stream.flush().await;
    }

    // Serve /boot.iso with RFC 7233 Byte-Range support
    let (status_line, start, end, partial) = if let Some(rh) = range_hdr {
        if let Some(spec) = rh.strip_prefix("bytes=") {
            let (s_part, e_part) = spec.split_once('-').unwrap_or((spec, ""));
            let start = s_part.trim().parse::<u64>().unwrap_or(0);
            let end = e_part
                .trim()
                .parse::<u64>()
                .ok()
                .map(|v| v.min(iso_size.saturating_sub(1)))
                .unwrap_or_else(|| iso_size.saturating_sub(1));
            if start <= end && start < iso_size {
                ("HTTP/1.1 206 Partial Content", start, end, true)
            } else {
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nConnection: close\r\n\r\n",
                            iso_size
                        )
                        .as_bytes(),
                    )
                    .await?;
                return stream.flush().await;
            }
        } else {
            ("HTTP/1.1 200 OK", 0, iso_size.saturating_sub(1), false)
        }
    } else {
        ("HTTP/1.1 200 OK", 0, iso_size.saturating_sub(1), false)
    };

    let content_len = if iso_size == 0 {
        0
    } else {
        end.saturating_sub(start) + 1
    };
    let mut hdr = format!(
        "{}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n",
        status_line, content_len
    );
    if partial {
        hdr.push_str(&format!(
            "Content-Range: bytes {}-{}/{}\r\n",
            start, end, iso_size
        ));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;

    if !is_head && content_len > 0 {
        let mut f = File::open(iso_path).await?;
        f.seek(std::io::SeekFrom::Start(start)).await?;
        let mut rem = content_len;
        let mut buf = vec![0u8; STREAM_BUF_LEN];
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

/// 建立加密 SSH 反向隧道，将本机 Windows `.iso` 直接挂载到远端 `/dev/nbd0` (`/mnt/linux-init-iso`)
pub async fn mount_iso_over_tunnel(
    session: &ActiveSshSession,
    local_iso_path: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<ActiveTunnelMount> {
    let path = PathBuf::from(local_iso_path.trim());
    let inspected: IsoInspectResult = inspect_local_iso(&path)
        .map_err(|e| anyhow::anyhow!("解析本地 ISO 镜像失败: {}", e))?;
    let iso_size = inspected.size_bytes;

    emit_log(
        app,
        "info",
        "隧道挂载ISO",
        format!(
            "已识别本地镜像 {} ({:.2} GB, 引擎: {})，正在 SSH 会话内建立加密反向隧道...",
            inspected.distro_pretty_name,
            iso_size as f64 / (1024.0 * 1024.0 * 1024.0),
            inspected.installer_engine
        ),
    );

    let virtual_files = Arc::new(RwLock::new(HashMap::new()));
    let nbd_handler = Arc::new(TunnelPortHandler::Nbd {
        iso_path: path.clone(),
        iso_size,
    });
    let http_handler = Arc::new(TunnelPortHandler::Http {
        iso_path: path.clone(),
        iso_size,
        virtual_files: virtual_files.clone(),
    });

    // Allocate two loopback ports on remote host via SSH tcpip_forward
    let mut nbd_port = 0u16;
    let mut http_port = 0u16;
    {
        let mut guard = session.handle.lock().await;
        for cand in [18809u32, 18819, 18829, 18839] {
            if let Ok(actual) = guard.tcpip_forward("127.0.0.1", cand).await {
                let p = if actual == 0 { cand } else { actual };
                nbd_port = p as u16;
                break;
            }
        }
        if nbd_port == 0 {
            anyhow::bail!(
                "SSH 反向隧道端口转发请求被拒绝！请确认远端 sshd_config 中已开启 `AllowTcpForwarding yes`（默认本工具生成的 Live 引导盘已内置开启）。"
            );
        }
        for cand in [18810u32, 18820, 18830, 18840] {
            if let Ok(actual) = guard.tcpip_forward("127.0.0.1", cand).await {
                let p = if actual == 0 { cand } else { actual };
                http_port = p as u16;
                break;
            }
        }
    }

    {
        let mut fw = session.forwards.write().unwrap_or_else(|e| e.into_inner());
        fw.insert(nbd_port as u32, nbd_handler);
        if http_port > 0 {
            fw.insert(http_port as u32, http_handler);
        }
    }

    let mountpoint = "/mnt/linux-init-iso";
    let mount_script = format!(
        r#"set -u
export LANG=C LC_ALL=C
MNT="{mnt}"
mkdir -p "$MNT"
umount "$MNT" 2>/dev/null || true
modprobe nbd nbds_max=4 2>/dev/null || true
modprobe udf 2>/dev/null || true
if [ ! -e /dev/nbd0 ]; then
  echo "NO_NBD_DEVICE"
  exit 0
fi
if ! command -v nbd-client >/dev/null 2>&1; then
  echo "NO_NBD_CLIENT"
  exit 0
fi
nbd-client -d /dev/nbd0 >/dev/null 2>&1 || true
sleep 1
if nbd-client 127.0.0.1 {nbd_port} /dev/nbd0 -N default -b 2048 -c 4 >/dev/null 2>&1 || nbd-client 127.0.0.1 {nbd_port} /dev/nbd0 -N default -b 2048 >/dev/null 2>&1 || nbd-client 127.0.0.1 {nbd_port} /dev/nbd0 >/dev/null 2>&1; then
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
echo "MOUNT_NBD_FALLBACK_HTTP"
exit 0
"#,
        mnt = mountpoint,
        nbd_port = nbd_port
    );

    let out = session
        .exec_privileged(&mount_script, app, "隧道挂载ISO")
        .await
        .context("执行远端 NBD 块设备挂载命令失败")?;

    let transport_mode = if out.stdout.contains("MOUNT_NBD_OK") {
        emit_log(
            app,
            "success",
            "隧道挂载ISO",
            format!(
                "已通过 SSH 加密隧道将本机 ISO 直挂为远端 /dev/nbd0 -> {}（零内存上传）",
                mountpoint
            ),
        );
        "nbd".to_string()
    } else {
        emit_log(
            app,
            "warn",
            "隧道挂载ISO",
            format!(
                "远端未启用 nbd-client/nbd 内核模块（状态: {}），已自动保持 HTTP Range 隧道通道 (127.0.0.1:{}) 可供 Kickstart/Preseed 拉取",
                out.stdout.trim(),
                http_port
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
    })
}

/// 卸载远端 NBD/ISO 并关闭对应 SSH 反向隧道端口
pub async fn unmount_iso_tunnel(
    session: &ActiveSshSession,
    mount: &ActiveTunnelMount,
    app: Option<&tauri::AppHandle>,
) -> Result<()> {
    let cleanup = format!(
        "umount {mnt} 2>/dev/null || true\n\
command -v nbd-client >/dev/null 2>&1 && nbd-client -d /dev/nbd0 >/dev/null 2>&1 || true\n\
echo 'UNMOUNT_DONE'",
        mnt = mount.status.remote_mountpoint
    );
    let _ = session.exec_privileged(&cleanup, app, "卸载隧道ISO").await;

    {
        let mut fw = session.forwards.write().unwrap_or_else(|e| e.into_inner());
        if mount.status.remote_nbd_port > 0 {
            fw.remove(&(mount.status.remote_nbd_port as u32));
        }
        if mount.status.remote_http_port > 0 {
            fw.remove(&(mount.status.remote_http_port as u32));
        }
    }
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
    emit_log(app, "info", "卸载隧道ISO", "已卸载远端 ISO 并回收加密隧道端口");
    Ok(())
}
