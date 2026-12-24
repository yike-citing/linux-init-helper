pub mod keys;
pub mod tunnel_iso;

use crate::models::{
    BatchHostLogEvent, LogEventPayload, SshAuthMethod, SshConnectionConfig, StepProgressPayload,
    TabLogEventPayload,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Local;
use russh::client::{self, KeyboardInteractiveAuthResponse};
use russh::keys::key::{KeyPair, PublicKey, SignatureHash};
use russh::ChannelMsg;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;
use tokio::sync::Mutex;

pub struct SshClientHandler {
    pub forwards: tunnel_iso::TunnelForwardRegistry,
}

#[async_trait]
impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        // 新装或克隆部署主机的 Host Key 往往首次连接或刚重置，此处允许接受连接
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let handler_opt = self
            .forwards
            .read()
            .ok()
            .and_then(|g| g.get(&connected_port).cloned());
        if let Some(handler) = handler_opt {
            let stream = channel.into_stream();
            tokio::spawn(async move {
                handler.handle_stream(stream).await;
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ExecOutput {
    pub fn combined_error(&self) -> String {
        let err = self.stderr.trim();
        let out = self.stdout.trim();
        if !err.is_empty() && !out.is_empty() {
            format!("{} | {}", err, out)
        } else if !err.is_empty() {
            err.to_string()
        } else if !out.is_empty() {
            out.to_string()
        } else {
            format!("远端返回退出码 {}", self.exit_code)
        }
    }
}

#[derive(Clone)]
pub struct BatchLogContext {
    pub app: tauri::AppHandle,
    pub host_id: String,
    pub host: String,
}

#[derive(Clone)]
pub struct TabLogContext {
    pub app: tauri::AppHandle,
    pub tab_id: String,
}

tokio::task_local! {
    pub static BATCH_LOG_CTX: BatchLogContext;
}

tokio::task_local! {
    pub static TAB_LOG_CTX: TabLogContext;
}

pub fn emit_log(
    app: Option<&tauri::AppHandle>,
    level: &str,
    step: &str,
    message: impl Into<String>,
) {
    let ts = Local::now().format("%H:%M:%S").to_string();
    let msg = message.into();
    if let Ok(ctx) = TAB_LOG_CTX.try_with(|c| c.clone()) {
        let payload = TabLogEventPayload {
            tab_id: ctx.tab_id,
            timestamp: ts,
            level: level.to_string(),
            step: step.to_string(),
            message: msg,
        };
        let _ = ctx.app.emit("tab-log", payload);
        return;
    }
    if let Ok(ctx) = BATCH_LOG_CTX.try_with(|c| c.clone()) {
        let payload = BatchHostLogEvent {
            id: ctx.host_id,
            host: ctx.host,
            timestamp: ts,
            level: level.to_string(),
            step: step.to_string(),
            message: msg,
        };
        let _ = ctx.app.emit("batch-host-log", payload);
        return;
    }
    if let Some(h) = app {
        let payload = LogEventPayload {
            timestamp: ts,
            level: level.to_string(),
            step: step.to_string(),
            message: msg,
        };
        let _ = h.emit("init-log", payload);
    }
}

pub fn emit_progress(app: Option<&tauri::AppHandle>, payload: StepProgressPayload) {
    if let Some(h) = app {
        let _ = h.emit("init-progress", payload);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteOsFlavor {
    Linux,
    Esxi,
    Windows,
}

/// 生成供 Windows OpenSSH 安全执行的 UTF-16LE Base64 PowerShell Bootstrap 命令（纯字母数字无引号，兼容 cmd.exe/powershell.exe/pwsh.exe 默认 Shell 且无 32KB 参数限制）
pub fn build_windows_ps_bootstrap_command() -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let bootstrap = concat!(
        "$ErrorActionPreference='Continue';",
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;",
        "$b=([Console]::In.ReadToEnd()).Trim();",
        "if(-not $b){exit 0};",
        "$p=Join-Path $env:TEMP ('li_'+[Guid]::NewGuid().ToString('N')+'.ps1');",
        "try{",
        "$bytes=[Convert]::FromBase64String($b);",
        "[IO.File]::WriteAllBytes($p,$bytes);",
        "$global:LASTEXITCODE=0;",
        "& $p;",
        "if($LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0){exit $LASTEXITCODE}",
        "if(-not $?){exit 1}",
        "}catch{",
        "[Console]::Error.WriteLine($_.Exception.Message);",
        "exit 1",
        "}finally{",
        "if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue}",
        "}"
    );
    let mut utf16_le = Vec::with_capacity(bootstrap.len() * 2);
    for u in bootstrap.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
    }
    let encoded = B64.encode(&utf16_le);
    format!(
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
        encoded
    )
}

pub fn encode_windows_ps_payload(script: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    // 写入 UTF-8 BOM 以确保 Windows PowerShell 5.1 正确解析中文字符
    let mut utf8_bom = Vec::with_capacity(3 + script.len() + 2);
    utf8_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    let normalized = script.replace("\r\n", "\n").replace('\n', "\r\n");
    utf8_bom.extend_from_slice(normalized.as_bytes());
    utf8_bom.extend_from_slice(b"\r\n");
    B64.encode(&utf8_bom).into_bytes()
}

pub struct ActiveSshSession {
    pub config: SshConnectionConfig,
    pub handle: Arc<Mutex<client::Handle<SshClientHandler>>>,
    pub forwards: tunnel_iso::TunnelForwardRegistry,
    pub remote_flavor: RemoteOsFlavor,
    pub is_root: bool,
    pub can_sudo: bool,
    pub sudo_needs_password: bool,
}

impl ActiveSshSession {
    /// 建立 SSH 连接并自动识别远端操作系统类型 (Linux / VMware ESXi / Windows) 与提权能力
    pub async fn connect(
        config: SshConnectionConfig,
        app: Option<&tauri::AppHandle>,
    ) -> Result<Self> {
        emit_log(
            app,
            "info",
            "连接主机",
            format!(
                "正在连接 {}:{} (用户: {})...",
                config.host.trim(),
                config.port,
                config.username.trim()
            ),
        );

        let forwards: tunnel_iso::TunnelForwardRegistry =
            Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
        let handle = establish_raw_handle(&config, forwards.clone()).await?;
        let handle_arc = Arc::new(Mutex::new(handle));

        let mut session = ActiveSshSession {
            config,
            handle: handle_arc,
            forwards,
            remote_flavor: RemoteOsFlavor::Linux,
            is_root: false,
            can_sudo: false,
            sudo_needs_password: false,
        };

        // 1. 轻量跨平台环境指纹探测（uname -s 区分 Linux / VMkernel (ESXi) / Windows）
        let uname_out = session
            .exec_unprivileged("uname -s", None)
            .await
            .unwrap_or(ExecOutput {
                exit_code: -1,
                stdout: String::new(),
                stderr: String::new(),
            });
        let uname_first = uname_out
            .stdout
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if uname_out.exit_code == 0 && uname_first == "vmkernel" {
            session.remote_flavor = RemoteOsFlavor::Esxi;
            let id_out = session.exec_unprivileged("id -u", None).await?;
            let uid: u32 = id_out
                .stdout
                .lines()
                .next()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(1000);
            session.is_root = uid == 0;
            session.can_sudo = uid == 0;
            session.sudo_needs_password = false;
            emit_log(
                app,
                "success",
                "连接主机",
                if uid == 0 {
                    "识别为 VMware ESXi (VMkernel)，已以 root 管理员身份建立连接"
                } else {
                    "识别为 VMware ESXi (VMkernel)，当前为非 root 主机账号（部分 esxcli 操作受限）"
                },
            );
            return Ok(session);
        }

        let looks_windows_uname = uname_first.contains("mingw")
            || uname_first.contains("msys")
            || uname_first.contains("cygwin")
            || uname_first.contains("windows");

        if uname_out.exit_code != 0 || uname_first != "linux" || looks_windows_uname {
            let win_probe_ps = "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); Write-Output 'OS=WINDOWS'; Write-Output ('ADMIN=' + $isAdmin)";
            let boot_cmd = build_windows_ps_bootstrap_command();
            let payload = encode_windows_ps_payload(win_probe_ps);
            if let Ok(wout) = session.exec_unprivileged(&boot_cmd, Some(&payload)).await {
                if wout.stdout.contains("OS=WINDOWS") {
                    session.remote_flavor = RemoteOsFlavor::Windows;
                    let is_admin = wout
                        .stdout
                        .lines()
                        .any(|l| l.trim().eq_ignore_ascii_case("ADMIN=True"));
                    session.is_root = is_admin;
                    session.can_sudo = is_admin;
                    session.sudo_needs_password = false;
                    emit_log(
                        app,
                        "success",
                        "连接主机",
                        if is_admin {
                            "识别为 Windows OpenSSH 主机，已具备 Administrators 管理员权限令牌"
                        } else {
                            "识别为 Windows OpenSSH 主机，当前为标准用户（非 Administrators 提权令牌，系统级修改将受限）"
                        },
                    );
                    return Ok(session);
                }
            }
        }

        // 2. Linux 环境：探测 UID 与 sudo 提权能力
        session.remote_flavor = RemoteOsFlavor::Linux;
        let id_out = session
            .exec_unprivileged("id -u && (sudo -n true >/dev/null 2>&1 && echo SUDO_NOPASS || echo SUDO_NEEDPASS)", None)
            .await?;

        let lines: Vec<&str> = id_out.stdout.lines().map(|l| l.trim()).collect();
        let uid: u32 = lines
            .first()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1000);

        if uid == 0 {
            session.is_root = true;
            session.can_sudo = true;
            session.sudo_needs_password = false;
            emit_log(app, "success", "连接主机", "已以 root 超级管理员身份建立连接");
        } else {
            session.is_root = false;
            let nopass = lines.iter().any(|l| *l == "SUDO_NOPASS");
            if nopass {
                session.can_sudo = true;
                session.sudo_needs_password = false;
                emit_log(
                    app,
                    "success",
                    "连接主机",
                    "连接成功，检测到当前账号支持免密 sudo 提权",
                );
            } else {
                // 测试通过 stdin 传递 sudo 密码能否成功提权
                let spwd = session.effective_sudo_password();
                if let Some(pwd) = spwd {
                    let test_in = format!("{}\necho SUDO_VERIFY_OK\n", pwd);
                    let test_out = session
                        .exec_unprivileged("sudo -S -k -p '' sh -s", Some(test_in.as_bytes()))
                        .await?;
                    if test_out.exit_code == 0 && test_out.stdout.contains("SUDO_VERIFY_OK") {
                        session.can_sudo = true;
                        session.sudo_needs_password = true;
                        emit_log(
                            app,
                            "success",
                            "连接主机",
                            "连接成功，sudo 提权密码校验通过",
                        );
                    } else {
                        session.can_sudo = false;
                        emit_log(
                            app,
                            "warn",
                            "连接主机",
                            "连接成功，但当前账号 sudo 提权校验未通过（部分需要 root 权限的初始化操作将受限，请检查 sudo 权限或填写正确的 sudo 密码）",
                        );
                    }
                } else {
                    session.can_sudo = false;
                    emit_log(
                        app,
                        "warn",
                        "连接主机",
                        "当前为非 root 账号且未提供 sudo 密码，执行系统级配置前请补充 sudo 密码",
                    );
                }
            }
        }

        Ok(session)
    }

    pub fn effective_sudo_password(&self) -> Option<String> {
        if let Some(sp) = &self.config.sudo_password {
            if !sp.is_empty() {
                return Some(sp.clone());
            }
        }
        if let Some(lp) = &self.config.password {
            if !lp.is_empty() {
                return Some(lp.clone());
            }
        }
        None
    }

    async fn ensure_alive(&self) -> Result<()> {
        let mut guard = self.handle.lock().await;
        if guard.is_closed() {
            let new_handle = establish_raw_handle(&self.config, self.forwards.clone()).await?;
            *guard = new_handle;
        }
        Ok(())
    }

    /// 以普通登录用户身份执行单条命令
    pub async fn exec_unprivileged(
        &self,
        command: &str,
        stdin_bytes: Option<&[u8]>,
    ) -> Result<ExecOutput> {
        self.ensure_alive().await?;
        let channel = {
            let guard = self.handle.lock().await;
            match guard.channel_open_session().await {
                Ok(ch) => ch,
                Err(_) => {
                    drop(guard);
                    let new_h = establish_raw_handle(&self.config, self.forwards.clone()).await?;
                    let mut g2 = self.handle.lock().await;
                    *g2 = new_h;
                    g2.channel_open_session()
                        .await
                        .context("重新打开 SSH 会话通道失败")?
                }
            }
        };
        run_channel_exec(channel, command, stdin_bytes, None, "").await
    }

    /// 以 root / sudo 提权方式安全执行多行 Shell / PowerShell 脚本（自动适配 Linux / ESXi / Windows）
    pub async fn exec_privileged(
        &self,
        script: &str,
        app: Option<&tauri::AppHandle>,
        step_label: &str,
    ) -> Result<ExecOutput> {
        self.ensure_alive().await?;
        let channel = {
            let guard = self.handle.lock().await;
            match guard.channel_open_session().await {
                Ok(ch) => ch,
                Err(_) => {
                    drop(guard);
                    let new_h = establish_raw_handle(&self.config, self.forwards.clone()).await?;
                    let mut g2 = self.handle.lock().await;
                    *g2 = new_h;
                    g2.channel_open_session()
                        .await
                        .context("打开 SSH 提权会话通道失败")?
                }
            }
        };

        if self.remote_flavor == RemoteOsFlavor::Windows {
            let cmd = build_windows_ps_bootstrap_command();
            let payload = encode_windows_ps_payload(script);
            return run_channel_exec(channel, &cmd, Some(&payload), app, step_label).await;
        }

        if self.remote_flavor == RemoteOsFlavor::Esxi {
            let payload = format!("{}\n", script);
            return run_channel_exec(channel, "sh -s", Some(payload.as_bytes()), app, step_label)
                .await;
        }

        let (cmd, payload) = if self.is_root {
            ("LANG=C LC_ALL=C sh -s", format!("{}\n", script))
        } else if !self.sudo_needs_password && self.can_sudo {
            ("sudo -n LANG=C LC_ALL=C sh -s", format!("{}\n", script))
        } else {
            let pwd = self.effective_sudo_password().ok_or_else(|| {
                anyhow::anyhow!(
                    "当前登录账号 '{}' 非 root 且需要 sudo 密码，请在连接栏填写 sudo 密码",
                    self.config.username
                )
            })?;
            (
                "sudo -S -k -p '' LANG=C LC_ALL=C sh -s",
                format!("{}\n{}\n", pwd, script),
            )
        };

        run_channel_exec(channel, cmd, Some(payload.as_bytes()), app, step_label).await
    }

    /// 跨平台二进制文件上传（用于上传本地 .vib/.zip 驱动包、脚本等）
    pub async fn upload_bytes_to_remote(
        &self,
        remote_path: &str,
        bytes: &[u8],
    ) -> Result<()> {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        self.ensure_alive().await?;
        let b64 = B64.encode(bytes);
        let out = if self.remote_flavor == RemoteOsFlavor::Windows {
            let escaped = remote_path.replace('\'', "''");
            let ps = format!(
                "$p='{}'; $d=Split-Path -Parent $p; if($d){{New-Item -ItemType Directory -Force -Path $d | Out-Null}}; [IO.File]::WriteAllBytes($p,[Convert]::FromBase64String('{}'))",
                escaped, b64
            );
            self.exec_privileged(&ps, None, "上传文件").await?
        } else {
            let quoted = crate::ops::shell_util::sh_quote(remote_path);
            let script = format!(
                "set -e\nDIR=$(dirname {q})\nmkdir -p \"$DIR\"\nbase64 -d > {q} << 'LINUXINIT_UPLOAD_EOF'\n{b64}\nLINUXINIT_UPLOAD_EOF",
                q = quoted,
                b64 = b64
            );
            self.exec_privileged(&script, None, "上传文件").await?
        };
        if out.exit_code != 0 {
            anyhow::bail!("上传文件至远端 {} 失败: {}", remote_path, out.combined_error());
        }
        Ok(())
    }
}

/// 解析 IPv4、IPv6 或带作用域的链路本地地址（如 `fe80::1%12` / `[fe80::1%12]`）为 `SocketAddr`
pub fn parse_host_port_fixed_addr(host: &str, port: u16) -> Option<std::net::SocketAddr> {
    let mut clean = host.trim();
    if let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        clean = inner.trim();
    }
    if clean.is_empty() {
        return None;
    }
    if let Some((v6_part, scope_part)) = clean.split_once('%') {
        let v6: std::net::Ipv6Addr = v6_part.trim().parse().ok()?;
        let scope_id = scope_part
            .trim()
            .parse::<u32>()
            .ok()
            .or_else(|| crate::ops::l2_discover::resolve_scope_id_by_name(scope_part.trim()))
            .unwrap_or(0);
        return Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            v6, port, 0, scope_id,
        )));
    }
    if let Ok(v6) = clean.parse::<std::net::Ipv6Addr>() {
        return Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            v6, port, 0, 0,
        )));
    }
    if let Ok(v4) = clean.parse::<std::net::Ipv4Addr>() {
        return Some(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            v4, port,
        )));
    }
    None
}

/// 连接目标主机端口（原生支持 `fe80::xxxx%if_index` 链路本地直连及 `.local`/DNS 域名）
pub async fn connect_tcp_host_port(
    host: &str,
    port: u16,
) -> std::io::Result<tokio::net::TcpStream> {
    if let Some(sa) = parse_host_port_fixed_addr(host, port) {
        tokio::net::TcpStream::connect(sa).await
    } else {
        tokio::net::TcpStream::connect((host.trim(), port)).await
    }
}

async fn establish_raw_handle(
    config: &SshConnectionConfig,
    forwards: tunnel_iso::TunnelForwardRegistry,
) -> Result<client::Handle<SshClientHandler>> {
    let client_cfg = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(1800)),
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 5,
        window_size: 8 * 1024 * 1024,
        maximum_packet_size: 65536,
        ..Default::default()
    });

    let addr = if config.host.trim().contains(':') && !config.host.trim().starts_with('[') {
        format!("[{}]:{}", config.host.trim(), config.port)
    } else {
        format!("{}:{}", config.host.trim(), config.port)
    };
    let mut session = tokio::time::timeout(Duration::from_secs(12), async {
        let tcp = connect_tcp_host_port(&config.host, config.port).await?;
        let _ = tcp.set_nodelay(true);
        client::connect_stream(client_cfg, tcp, SshClientHandler { forwards }).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("连接 {} 超时（12秒），请检查 IP、端口及网络连通性", addr))?
    .with_context(|| format!("无法建立到 {} 的 TCP/SSH 握手", addr))?;

    let user = config.username.trim();
    match config.auth_method {
        SshAuthMethod::Password => {
            let pwd = config
                .password
                .as_deref()
                .unwrap_or_default();
            let mut authed = session
                .authenticate_password(user, pwd)
                .await
                .context("SSH 密码认证请求失败")?;

            // 若标准 password 被拒，自动尝试 PAM keyboard-interactive 认证兼容
            if !authed {
                if let Ok(mut resp) = session
                    .authenticate_keyboard_interactive_start(user, None::<String>)
                    .await
                {
                    for _ in 0..3 {
                        match resp {
                            KeyboardInteractiveAuthResponse::Success => {
                                authed = true;
                                break;
                            }
                            KeyboardInteractiveAuthResponse::Failure => break,
                            KeyboardInteractiveAuthResponse::InfoRequest { ref prompts, .. } => {
                                let answers = if prompts.is_empty() {
                                    vec![]
                                } else {
                                    prompts.iter().map(|_| pwd.to_string()).collect()
                                };
                                match session
                                    .authenticate_keyboard_interactive_respond(answers)
                                    .await
                                {
                                    Ok(next) => resp = next,
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    if matches!(resp, KeyboardInteractiveAuthResponse::Success) {
                        authed = true;
                    }
                }
            }

            if !authed {
                anyhow::bail!(
                    "SSH 密码认证被拒绝：请检查用户名 '{}' 或密码是否正确，或远端是否已禁用密码登录",
                    user
                );
            }
        }
        SshAuthMethod::PrivateKey => {
            let key_path = config
                .private_key_path
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("请选择本地 SSH 私钥文件"))?;
            let kp = keys::load_keypair_from_file(
                Path::new(key_path),
                config.passphrase.as_deref(),
            )?;
            let authed = authenticate_with_keypair(&mut session, user, kp).await?;
            if !authed {
                anyhow::bail!(
                    "SSH 私钥认证被服务器拒绝：请确认该私钥对应的公钥已部署至远端用户 '{}' 的 ~/.ssh/authorized_keys",
                    user
                );
            }
        }
    }

    Ok(session)
}

async fn authenticate_with_keypair(
    session: &mut client::Handle<SshClientHandler>,
    user: &str,
    kp: KeyPair,
) -> Result<bool> {
    // 对于 RSA 私钥，优先尝试现代 OpenSSH 9+ 要求的 rsa-sha2-256 / rsa-sha2-512，再降级兼容老旧 ssh-rsa
    if matches!(kp, KeyPair::RSA { .. }) {
        for hash in [
            SignatureHash::SHA2_256,
            SignatureHash::SHA2_512,
            SignatureHash::SHA1,
        ] {
            if let Some(upgraded) = kp.with_signature_hash(hash) {
                if let Ok(true) = session
                    .authenticate_publickey(user, Arc::new(upgraded))
                    .await
                {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }

    let ok = session
        .authenticate_publickey(user, Arc::new(kp))
        .await
        .context("SSH 公钥签名认证交互失败")?;
    Ok(ok)
}

/// 【核心防锁死自检】发起一条全新的独立 SSH 连接，严格仅使用指定的本地私钥验证免密登录是否真正畅通
pub async fn verify_independent_private_key_login(
    host: &str,
    port: u16,
    username: &str,
    private_key_path: &str,
    passphrase: Option<&str>,
) -> Result<()> {
    let test_cfg = SshConnectionConfig {
        host: host.to_string(),
        port,
        username: username.to_string(),
        auth_method: SshAuthMethod::PrivateKey,
        password: None,
        private_key_path: Some(private_key_path.to_string()),
        passphrase: passphrase.map(|s| s.to_string()),
        sudo_password: None,
    };

    let empty_forwards: tunnel_iso::TunnelForwardRegistry =
        Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let handle = establish_raw_handle(&test_cfg, empty_forwards)
        .await
        .context("独立新连接私钥免密握手失败")?;
    let channel = handle
        .channel_open_session()
        .await
        .context("独立验证连接打开通道失败")?;
    let out = run_channel_exec(channel, "echo KEY_LOGIN_VERIFIED_OK", None, None, "").await?;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "verify done", "en")
        .await;

    if out.exit_code == 0 && out.stdout.contains("KEY_LOGIN_VERIFIED_OK") {
        Ok(())
    } else {
        anyhow::bail!(
            "独立免密连接测试命令执行异常: {}",
            out.combined_error()
        )
    }
}

async fn run_channel_exec(
    mut channel: russh::Channel<client::Msg>,
    command: &str,
    stdin_bytes: Option<&[u8]>,
    app: Option<&tauri::AppHandle>,
    step_label: &str,
) -> Result<ExecOutput> {
    channel
        .exec(true, command)
        .await
        .context("发送远端执行指令失败")?;

    if let Some(data) = stdin_bytes {
        for chunk in data.chunks(16384) {
            channel
                .data(chunk)
                .await
                .context("写入远端标准输入流失败")?;
        }
        channel.eof().await.context("关闭远端标准输入流失败")?;
    }

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut out_line_buf = String::new();
    let mut err_line_buf = String::new();
    let mut exit_code: i32 = 0;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { ref data } => {
                stdout_bytes.extend_from_slice(data);
                if app.is_some() && step_label != "系统探针" {
                    out_line_buf.push_str(&String::from_utf8_lossy(data));
                    while let Some(pos) = out_line_buf.find('\n') {
                        let line = out_line_buf[..pos].trim_end_matches('\r').to_string();
                        out_line_buf.drain(..=pos);
                        if !line.trim().is_empty() {
                            emit_log(app, "stdout", step_label, line);
                        }
                    }
                }
            }
            ChannelMsg::ExtendedData { ref data, ext: 1 } => {
                stderr_bytes.extend_from_slice(data);
                if app.is_some() && step_label != "系统探针" {
                    err_line_buf.push_str(&String::from_utf8_lossy(data));
                    while let Some(pos) = err_line_buf.find('\n') {
                        let line = err_line_buf[..pos].trim_end_matches('\r').to_string();
                        err_line_buf.drain(..=pos);
                        if !line.trim().is_empty() {
                            emit_log(app, "stderr", step_label, line);
                        }
                    }
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = exit_status as i32;
            }
            _ => {}
        }
    }

    if app.is_some() && step_label != "系统探针" {
        if !out_line_buf.trim().is_empty() {
            emit_log(app, "stdout", step_label, out_line_buf.trim().to_string());
        }
        if !err_line_buf.trim().is_empty() {
            emit_log(app, "stderr", step_label, err_line_buf.trim().to_string());
        }
    }

    Ok(ExecOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
    })
}
