pub mod keys;
pub mod tunnel_iso;

use crate::models::{
    BatchHostLogEvent, KnownHostEntry, LogEventPayload, SshAuthMethod, SshConnectionConfig,
    StepProgressPayload, TabLogEventPayload, HOSTKEY_MISMATCH_PREFIX,
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Local;
use russh::client::{self, KeyboardInteractiveAuthResponse};
use russh::keys::key::{KeyPair, PublicKey, SignatureHash};
use russh::ChannelMsg;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tauri::Emitter;
use tokio::sync::{Mutex, Notify};

/// 默认单条远端命令超时（秒）：防止 russh keepalive_interval 导致 inactivity_timeout 永不触发的死挂
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 300;
/// 单条远端命令 stdout + stderr 内存缓冲上限（32 MB），防止失控输出引发 OOM
pub const MAX_EXEC_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

// ==================== Cooperative CancelHandle ====================

/// 可克隆的异步协作取消句柄：可在任务进行中即时唤醒 `tokio::select!` 并中断远端 SSH 通道
#[derive(Clone, Default)]
pub struct CancelHandle {
    inner: Arc<(AtomicBool, Notify)>,
}

impl CancelHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.inner.0.swap(true, Ordering::SeqCst) {
            self.inner.1.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.0.load(Ordering::SeqCst)
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// 异步等待取消信号；先注册 Notify 再检查原子标志，杜绝丢唤醒竞态
    pub async fn cancelled(&self) {
        loop {
            let notified = self.inner.1.notified();
            if self.inner.0.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
            if self.inner.0.load(Ordering::SeqCst) {
                return;
            }
        }
    }
}

// ==================== Incremental UTF-8 Stream Decoder ====================

/// 增量 UTF-8 字节流解码器：缓冲跨 SSH 数据包边界被截断的多字节中文/Emoji 尾部字节，避免输出 U+FFFD 乱码
#[derive(Default)]
pub struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    pub fn new() -> Self {
        Self {
            pending: Vec::with_capacity(16),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.pending.extend_from_slice(chunk);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Ok(prefix) = std::str::from_utf8(&self.pending[..valid_up_to]) {
                            out.push_str(prefix);
                        }
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..valid_up_to + invalid_len);
                        }
                        None => {
                            // 尾部为不完整的多字节 UTF-8 序列，保留至下一包拼接
                            self.pending.drain(..valid_up_to);
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    pub fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let tail = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        tail
    }
}

// ==================== Three-State TOFU & Expected Host Key Rotation ====================

static EXPECTED_HOSTKEY_ROTATIONS: OnceLock<StdMutex<HashMap<String, Instant>>> = OnceLock::new();
static KNOWN_HOSTS_FILE_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

pub fn canonical_host_port(host: &str, port: u16) -> String {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if clean.contains(':') {
        format!("[{}]:{}", clean, port)
    } else {
        format!("{}:{}", clean, port)
    }
}

fn normalize_sha256_fp(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with("SHA256:") {
        t.to_string()
    } else {
        format!("SHA256:{}", t)
    }
}

fn public_key_algorithm_name(pk: &PublicKey) -> String {
    match pk {
        PublicKey::Ed25519(_) => "ssh-ed25519".to_string(),
        PublicKey::RSA { .. } => "ssh-rsa".to_string(),
        PublicKey::EC { key } => key.algorithm().to_string(),
    }
}

/// 登记某个目标主机在接下来 `ttl_secs` 秒内将发生预期的 Host Key 轮换（如克隆去重重置、裸机重装后首启）
pub fn register_expected_host_key_rotation(host: &str, port: u16, ttl_secs: u64) {
    let key = canonical_host_port(host, port);
    let map = EXPECTED_HOSTKEY_ROTATIONS.get_or_init(|| StdMutex::new(HashMap::new()));
    if let Ok(mut guard) = map.lock() {
        let now = Instant::now();
        guard.retain(|_, exp| *exp > now);
        guard.insert(key, now + Duration::from_secs(ttl_secs.max(1)));
    }
}

/// 查询目标主机当前是否处于预期 Host Key 轮换窗口内
pub fn is_expected_host_key_rotation(host: &str, port: u16) -> bool {
    let key = canonical_host_port(host, port);
    let Some(map) = EXPECTED_HOSTKEY_ROTATIONS.get() else {
        return false;
    };
    let Ok(mut guard) = map.lock() else {
        return false;
    };
    let now = Instant::now();
    guard.retain(|_, exp| *exp > now);
    guard.get(&key).map(|exp| *exp > now).unwrap_or(false)
}

fn known_hosts_file_path() -> Result<PathBuf> {
    Ok(crate::storage::app_data_dir()?.join("known_hosts.json"))
}

fn load_known_hosts_at(path: &Path) -> Result<Vec<KnownHostEntry>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("读取 known_hosts 文件失败: {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let list: Vec<KnownHostEntry> = serde_json::from_str(&raw).with_context(|| {
        format!(
            "known_hosts 文件 JSON 已损坏 ({})，为防止主机指纹被静默清空已拒绝加载，请检查或手动修复该文件",
            path.display()
        )
    })?;
    Ok(list)
}

fn save_known_hosts_at(path: &Path, list: &[KnownHostEntry]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(list)?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)
            .with_context(|| format!("创建临时 known_hosts 文件失败: {}", tmp.display()))?;
        f.write_all(json.as_bytes())
            .with_context(|| format!("写入临时 known_hosts 文件失败: {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("刷盘临时 known_hosts 文件失败: {}", tmp.display()))?;
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(25 * (attempt as u64 + 1)));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(anyhow::anyhow!(
        "原子替换 known_hosts 文件失败 ({} -> {}): {}",
        tmp.display(),
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TofuCheckOutcome {
    FirstSeen,
    Matched,
    ExpectedRotation,
    Mismatch(String),
}

/// 三态 TOFU 主机指纹校验引擎（首次记录放行 / 指纹匹配放行 / 预期轮换或临时 Live 自动刷新 / 异常突变阻断并输出结构化错误）
pub fn verify_or_record_host_key_at(
    path: &Path,
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint_sha256: &str,
    expected_rotation: bool,
) -> Result<TofuCheckOutcome> {
    let lock = KNOWN_HOSTS_FILE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 known_hosts.json 读写锁失败"))?;

    let host_port = canonical_host_port(host, port);
    let new_fp = normalize_sha256_fp(fingerprint_sha256);
    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let mut list = load_known_hosts_at(path)?;
    if let Some(entry) = list.iter_mut().find(|e| e.host_port == host_port) {
        if entry.fingerprint_sha256 == new_fp {
            entry.last_seen = now;
            if !algorithm.trim().is_empty() {
                entry.algorithm = algorithm.to_string();
            }
            save_known_hosts_at(path, &list)?;
            return Ok(TofuCheckOutcome::Matched);
        }

        if expected_rotation || entry.is_ephemeral_live {
            entry.fingerprint_sha256 = new_fp;
            entry.algorithm = algorithm.to_string();
            entry.last_seen = now;
            save_known_hosts_at(path, &list)?;
            return Ok(TofuCheckOutcome::ExpectedRotation);
        }

        let structured = format!(
            "{}|{}|{}|{}|{}",
            HOSTKEY_MISMATCH_PREFIX, host_port, entry.fingerprint_sha256, new_fp, algorithm
        );
        return Ok(TofuCheckOutcome::Mismatch(structured));
    }

    list.push(KnownHostEntry {
        host_port,
        algorithm: algorithm.to_string(),
        fingerprint_sha256: new_fp,
        first_seen: now.clone(),
        last_seen: now,
        is_ephemeral_live: false,
    });
    save_known_hosts_at(path, &list)?;
    Ok(TofuCheckOutcome::FirstSeen)
}

pub fn list_known_hosts() -> Result<Vec<KnownHostEntry>> {
    let lock = KNOWN_HOSTS_FILE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 known_hosts.json 读写锁失败"))?;
    let path = known_hosts_file_path()?;
    load_known_hosts_at(&path)
}

/// 用户显式确认信任变更后的新主机指纹（或登记临时 Live 主机指纹）
pub fn trust_new_host_key(
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint_sha256: &str,
    is_ephemeral_live: bool,
) -> Result<KnownHostEntry> {
    let lock = KNOWN_HOSTS_FILE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 known_hosts.json 读写锁失败"))?;
    let path = known_hosts_file_path()?;
    let host_port = if host.contains(':') && port == 0 {
        host.trim().to_ascii_lowercase()
    } else {
        canonical_host_port(host, port)
    };
    let fp = normalize_sha256_fp(fingerprint_sha256);
    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let mut list = load_known_hosts_at(&path)?;
    let result_entry = if let Some(entry) = list.iter_mut().find(|e| e.host_port == host_port) {
        entry.algorithm = algorithm.to_string();
        entry.fingerprint_sha256 = fp;
        entry.last_seen = now;
        entry.is_ephemeral_live = is_ephemeral_live;
        entry.clone()
    } else {
        let e = KnownHostEntry {
            host_port,
            algorithm: algorithm.to_string(),
            fingerprint_sha256: fp,
            first_seen: now.clone(),
            last_seen: now,
            is_ephemeral_live,
        };
        list.push(e.clone());
        e
    };
    save_known_hosts_at(&path, &list)?;
    Ok(result_entry)
}

pub fn remove_known_host(host_port: &str) -> Result<Vec<KnownHostEntry>> {
    let lock = KNOWN_HOSTS_FILE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 known_hosts.json 读写锁失败"))?;
    let path = known_hosts_file_path()?;
    let target = host_port.trim().to_ascii_lowercase();
    let mut list = load_known_hosts_at(&path)?;
    list.retain(|e| e.host_port.to_ascii_lowercase() != target);
    save_known_hosts_at(&path, &list)?;
    Ok(list)
}

pub fn mark_known_host_ephemeral_live(host: &str, port: u16, is_live: bool) -> Result<()> {
    let lock = KNOWN_HOSTS_FILE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 known_hosts.json 读写锁失败"))?;
    let path = known_hosts_file_path()?;
    let host_port = canonical_host_port(host, port);
    let mut list = load_known_hosts_at(&path)?;
    if let Some(entry) = list.iter_mut().find(|e| e.host_port == host_port) {
        entry.is_ephemeral_live = is_live;
        save_known_hosts_at(&path, &list)?;
    }
    Ok(())
}

// ==================== SSH Client Handler ====================

pub struct SshClientHandler {
    pub forwards: tunnel_iso::TunnelForwardRegistry,
    pub host: String,
    pub port: u16,
    pub mismatch_error: Arc<StdMutex<Option<String>>>,
}

#[async_trait]
impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let algo = public_key_algorithm_name(server_public_key);
        let fp = normalize_sha256_fp(&server_public_key.fingerprint());
        let expected_rot = is_expected_host_key_rotation(&self.host, self.port);

        let path = match known_hosts_file_path() {
            Ok(p) => p,
            Err(err) => {
                if let Ok(mut g) = self.mismatch_error.lock() {
                    *g = Some(format!(
                        "TOFU 安全拦截：无法定位 known_hosts.json（Fail-Closed 已拒绝连接）: {}",
                        err
                    ));
                }
                return Ok(false);
            }
        };
        match verify_or_record_host_key_at(&path, &self.host, self.port, &algo, &fp, expected_rot) {
            Ok(TofuCheckOutcome::FirstSeen)
            | Ok(TofuCheckOutcome::Matched)
            | Ok(TofuCheckOutcome::ExpectedRotation) => Ok(true),
            Ok(TofuCheckOutcome::Mismatch(structured_err)) => {
                if let Ok(mut g) = self.mismatch_error.lock() {
                    *g = Some(structured_err);
                }
                Ok(false)
            }
            Err(err) => {
                if let Ok(mut g) = self.mismatch_error.lock() {
                    *g = Some(format!(
                        "TOFU 安全拦截：校验/持久化主机指纹失败（Fail-Closed 已拒绝连接）: {}",
                        err
                    ));
                }
                Ok(false)
            }
        }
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

/// 生成供 Windows OpenSSH 安全执行的 UTF-16LE Base64 PowerShell Bootstrap 命令：
/// 1. 命令行指定 `-OutputFormat Text` 且脚本开头置 `$ProgressPreference='SilentlyContinue'`，消除 CLIXML 噪音；
/// 2. 首行强制 `chcp 65001 >$null` 与无 BOM UTF-8 编码，根治中文 Windows CP936 乱码；
/// 3. `< 256KB` 脚本纯内存 `& ([scriptblock]::Create($code))` 执行，零 `%TEMP%\li_*.ps1` 含密落盘残留；
///    `>= 256KB` 超大脚本走临时文件并在 `finally` 中强制清理，借助哨兵区分显式 `exit N` 与正常完成；
/// 4. 不再在外层用粘滞 `$LASTEXITCODE` 或 `$?` 误杀容错命令（如 winget/powercfg/w32tm）后正常完成的脚本，
///    仅当脚本显式 `throw` 或 `exit N` 时准确透传失败状态与退出码。
pub fn build_windows_ps_bootstrap_command() -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let bootstrap = concat!(
        "$ErrorActionPreference='Continue';",
        "$ProgressPreference='SilentlyContinue';",
        "try{chcp 65001 >$null 2>$null}catch{};",
        "$u=[System.Text.UTF8Encoding]::new($false);",
        "$OutputEncoding=$u;",
        "try{[Console]::OutputEncoding=$u;[Console]::InputEncoding=$u}catch{};",
        "$b=([Console]::In.ReadToEnd()).Trim();",
        "if(-not $b){exit 0};",
        "$bytes=[Convert]::FromBase64String($b);",
        "$global:LASTEXITCODE=0;",
        "if($bytes.Length -lt 262144){",
        "$code=[System.Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF);",
        "try{",
        "& ([scriptblock]::Create($code))",
        "}catch{",
        "[Console]::Error.WriteLine($_.Exception.Message);",
        "exit 1",
        "}",
        "}else{",
        "$p=Join-Path $env:TEMP ('li_'+[Guid]::NewGuid().ToString('N')+'.ps1');",
        "$global:__linit_done=$false;",
        "try{",
        "[IO.File]::WriteAllBytes($p,$bytes);",
        "[IO.File]::AppendAllText($p,\"`r`n`$global:__linit_done=`$true`r`n\",$u);",
        "& $p;",
        "if(-not $global:__linit_done -and $LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0){exit $LASTEXITCODE}",
        "}catch{",
        "[Console]::Error.WriteLine($_.Exception.Message);",
        "exit 1",
        "}finally{",
        "if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue}",
        "}",
        "}"
    );
    let mut utf16_le = Vec::with_capacity(bootstrap.len() * 2);
    for u in bootstrap.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
    }
    let encoded = B64.encode(&utf16_le);
    format!(
        "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand {}",
        encoded
    )
}

pub fn encode_windows_ps_payload(script: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    // 写入 UTF-8 BOM 以确保大脚本落盘时 Windows PowerShell 5.1 正确解析中文字符（内存分支会自动 TrimStart BOM）
    let mut utf8_bom = Vec::with_capacity(3 + script.len() + 2);
    utf8_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    let normalized = script.replace("\r\n", "\n").replace('\n', "\r\n");
    utf8_bom.extend_from_slice(normalized.as_bytes());
    utf8_bom.extend_from_slice(b"\r\n");
    B64.encode(&utf8_bom).into_bytes()
}

/// 构造 Windows 单层分块流式二进制上传接收器命令：
/// - 改用 `[void][IO.Directory]::CreateDirectory($d)` 支持 `C:\file` 根目录与含 `[ ]` 目录名；
/// - 识别流末尾 `=END:<expected_bytes>` 哨兵并严格核验已写字节数，断连截断或缺失哨兵时删除残缺文件并 `exit 1`。
pub fn build_windows_stream_upload_command(remote_path: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let path_b64 = B64.encode(remote_path.as_bytes());
    let ps = format!(
        "$ErrorActionPreference='Stop';\
         $ProgressPreference='SilentlyContinue';\
         $u=[System.Text.UTF8Encoding]::new($false);$OutputEncoding=$u;try{{[Console]::OutputEncoding=$u}}catch{{}};\
         $p=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'));\
         $d=[IO.Path]::GetDirectoryName($p);\
         if($d){{[void][IO.Directory]::CreateDirectory($d)}};\
         $written=[int64]0;$expected=[int64]-1;$ok=$false;\
         $fs=[IO.File]::Create($p);\
         try{{\
           while(($line=[Console]::In.ReadLine()) -ne $null){{\
             $t=$line.Trim();\
             if($t.Length -eq 0){{continue}};\
             if($t.StartsWith('=END:')){{$expected=[int64]$t.Substring(5);break}};\
             $buf=[Convert]::FromBase64String($t);\
             $fs.Write($buf,0,$buf.Length);\
             $written+=$buf.Length\
           }};\
           $fs.Flush();\
           if($expected -ge 0 -and $written -eq $expected){{$ok=$true}}\
         }}finally{{\
           $fs.Dispose();\
           if(-not $ok){{try{{if([IO.File]::Exists($p)){{[IO.File]::Delete($p)}}}}catch{{}}}}\
         }};\
         if(-not $ok){{[Console]::Error.WriteLine(('UPLOAD_TRUNCATED: written=' + $written + ' expected=' + $expected));exit 1}}",
        path_b64
    );
    let utf16_le: Vec<u8> = ps.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    format!(
        "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand {}",
        B64.encode(&utf16_le)
    )
}

/// 将二进制文件编码为按行分块的单层 Base64 流（每块 49152B -> 65536B Base64 行），末尾追加 `=END:<expected_bytes>` 完整性哨兵
pub fn encode_windows_stream_upload_payload(bytes: &[u8]) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    const RAW_CHUNK: usize = 49152; // 3 的倍数，避免行间 padding 浪费
    let mut out = Vec::with_capacity((bytes.len() * 4) / 3 + bytes.len() / RAW_CHUNK + 32);
    for chunk in bytes.chunks(RAW_CHUNK) {
        let line = B64.encode(chunk);
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(format!("=END:{}\n", bytes.len()).as_bytes());
    out
}

/// 校验提权密码不含 `\r`/`\n`/`\0`（彻底封堵 `sudo -S` 换行注入）
pub fn validate_sudo_password(pwd: &str) -> Result<&str> {
    if pwd.contains('\n') || pwd.contains('\r') || pwd.contains('\0') {
        anyhow::bail!("安全拦截：sudo 提权密码禁止包含换行符 (\\r/\\n) 或空字符 (\\0)");
    }
    Ok(pwd)
}

/// 解析连接配置中的有效 sudo 密码并强拒 `\r`/`\n`/`\0`
pub fn resolve_effective_sudo_password(config: &SshConnectionConfig) -> Result<Option<String>> {
    if let Some(sp) = &config.sudo_password {
        if !sp.is_empty() {
            validate_sudo_password(sp)?;
            return Ok(Some(sp.clone()));
        }
    }
    if let Some(lp) = &config.password {
        if !lp.is_empty() {
            validate_sudo_password(lp)?;
            return Ok(Some(lp.clone()));
        }
    }
    Ok(None)
}

/// 构造 Linux 提权执行命令与 stdin 载荷：
/// - `LANG=C LC_ALL=C` 置于 stdin 首行 `export LANG=C LC_ALL=C`，彻底兼容 `Defaults !setenv`；
/// - 仅放行免密 `doas -n`，需密 `doas` 与无 PTY `su` 一律显式报错；
/// - `sudo -S` 密码强拒 `\r`/`\n`/`\0`。
pub fn build_linux_privileged_exec(
    is_root: bool,
    tool: &str,
    can_sudo: bool,
    sudo_needs_password: bool,
    username: &str,
    config: &SshConnectionConfig,
    script: &str,
) -> Result<(&'static str, String)> {
    if is_root || tool == "root" {
        return Ok(("sh -s", format!("export LANG=C LC_ALL=C\n{}\n", script)));
    }
    if tool == "doas" {
        if !sudo_needs_password && can_sudo {
            return Ok(("doas -n sh -s", format!("export LANG=C LC_ALL=C\n{}\n", script)));
        }
        anyhow::bail!(
            "当前目标主机仅检测到需密码的 doas，无 PTY 通道不支持交互输入 doas 密码；请在远端 /etc/doas.conf 配置 'permit nopass {} as root' 或直接使用 root 账号登录",
            username
        );
    }
    if tool == "su" {
        anyhow::bail!(
            "当前目标主机未安装 sudo/免密 doas，无 PTY 通道不支持通过 su 交互输入 root 密码；请直接使用 root 账号登录，或在目标主机安装 sudo / 配置免密 doas (permit nopass)"
        );
    }
    if !sudo_needs_password && can_sudo {
        return Ok(("sudo -n sh -s", format!("export LANG=C LC_ALL=C\n{}\n", script)));
    }
    let pwd = resolve_effective_sudo_password(config)?.ok_or_else(|| {
        anyhow::anyhow!(
            "当前登录账号 '{}' 非 root 且需要 sudo 密码，请在连接栏填写 sudo 密码",
            username
        )
    })?;
    Ok((
        "sudo -S -k -p '' sh -s",
        format!("{}\nexport LANG=C LC_ALL=C\n{}\n", pwd, script),
    ))
}

pub struct ActiveSshSession {
    pub config: SshConnectionConfig,
    pub handle: Arc<Mutex<client::Handle<SshClientHandler>>>,
    pub forwards: tunnel_iso::TunnelForwardRegistry,
    pub remote_flavor: RemoteOsFlavor,
    pub is_root: bool,
    pub can_sudo: bool,
    pub sudo_needs_password: bool,
    /// 用户显式关闭会话标记：`true` 时彻底禁止 `ensure_alive` 诈尸重连
    pub closed_by_user: Arc<AtomicBool>,
    reconnect_lock: Arc<Mutex<()>>,
    privilege_tool: Arc<StdRwLock<String>>,
}

impl ActiveSshSession {
    /// 标记当前会话已由用户关闭，禁止任何后台任务触发自动重连
    pub fn mark_closed(&self) {
        self.closed_by_user.store(true, Ordering::SeqCst);
    }

    pub fn is_closed_by_user(&self) -> bool {
        self.closed_by_user.load(Ordering::SeqCst)
    }

    /// 设置远端提权工具（`"root"` | `"sudo"` | `"doas"` | `"su"`）
    pub fn set_privilege_tool(&self, tool: &str) {
        if let Ok(mut g) = self.privilege_tool.write() {
            *g = tool.trim().to_ascii_lowercase();
        }
    }

    pub fn get_privilege_tool(&self) -> String {
        self.privilege_tool
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// 建立 SSH 连接并自动识别远端操作系统类型 (Linux / VMware ESXi / Windows) 与提权能力（root/sudo/doas/su）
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
            closed_by_user: Arc::new(AtomicBool::new(false)),
            reconnect_lock: Arc::new(Mutex::new(())),
            privilege_tool: Arc::new(StdRwLock::new(String::new())),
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
            if uid == 0 {
                session.set_privilege_tool("root");
            }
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
                    if is_admin {
                        session.set_privilege_tool("root");
                    }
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

        // 2. Linux 环境：探测 UID 及 sudo / doas / su 提权能力
        session.remote_flavor = RemoteOsFlavor::Linux;
        let id_out = session
            .exec_unprivileged(
                "id -u; \
                 if command -v sudo >/dev/null 2>&1; then \
                   (sudo -n true >/dev/null 2>&1 && echo SUDO_NOPASS || echo SUDO_NEEDPASS); \
                 else echo NO_SUDO; fi; \
                 if command -v doas >/dev/null 2>&1; then \
                   (doas -n true >/dev/null 2>&1 && echo DOAS_NOPASS || echo DOAS_PRESENT); \
                 fi; \
                 if command -v su >/dev/null 2>&1; then echo SU_PRESENT; fi",
                None,
            )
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
            session.set_privilege_tool("root");
            emit_log(app, "success", "连接主机", "已以 root 超级管理员身份建立连接");
        } else {
            session.is_root = false;
            let has_sudo_nopass = lines.iter().any(|l| *l == "SUDO_NOPASS");
            let has_sudo = has_sudo_nopass || lines.iter().any(|l| *l == "SUDO_NEEDPASS");
            let has_doas_nopass = lines.iter().any(|l| *l == "DOAS_NOPASS");
            let has_doas = has_doas_nopass || lines.iter().any(|l| *l == "DOAS_PRESENT");
            let has_su = lines.iter().any(|l| *l == "SU_PRESENT");

            if has_sudo_nopass {
                session.can_sudo = true;
                session.sudo_needs_password = false;
                session.set_privilege_tool("sudo");
                emit_log(
                    app,
                    "success",
                    "连接主机",
                    "连接成功，检测到当前账号支持免密 sudo 提权",
                );
            } else if has_doas_nopass {
                session.can_sudo = true;
                session.sudo_needs_password = false;
                session.set_privilege_tool("doas");
                emit_log(
                    app,
                    "success",
                    "连接主机",
                    "连接成功，检测到当前账号支持免密 doas 提权（Alpine/OpenBSD 风格）",
                );
            } else if has_sudo {
                session.set_privilege_tool("sudo");
                let spwd = session.effective_sudo_password()?;
                if let Some(pwd) = spwd {
                    let test_in = format!("{}\nexport LANG=C LC_ALL=C\necho SUDO_VERIFY_OK\n", pwd);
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
            } else if has_doas {
                session.can_sudo = false;
                session.sudo_needs_password = true;
                session.set_privilege_tool("doas");
                emit_log(
                    app,
                    "warn",
                    "连接主机",
                    "检测到系统仅安装 doas 且未配置免密规则 (permit nopass)，无 PTY 场景无法交互输入 doas 密码；请配置 permit nopass 或直接使用 root 连接",
                );
            } else if has_su {
                session.can_sudo = false;
                session.sudo_needs_password = true;
                session.set_privilege_tool("su");
                emit_log(
                    app,
                    "warn",
                    "连接主机",
                    "目标主机未安装 sudo/免密 doas，无 PTY 通道不支持通过 su 交互提权；请直接使用 root 登录或配置 sudo / 免密 doas (permit nopass)",
                );
            } else {
                session.can_sudo = false;
                emit_log(
                    app,
                    "warn",
                    "连接主机",
                    "目标主机未检测到 sudo/doas/su 提权工具，非 root 账号系统级操作将受限",
                );
            }
        }

        Ok(session)
    }

    pub fn effective_sudo_password(&self) -> Result<Option<String>> {
        resolve_effective_sudo_password(&self.config)
    }

    async fn ensure_alive(&self) -> Result<()> {
        if self.closed_by_user.load(Ordering::SeqCst) {
            anyhow::bail!("会话已被用户关闭");
        }
        {
            let guard = self.handle.lock().await;
            if !guard.is_closed() {
                return Ok(());
            }
        }
        // 持单一重连互斥锁做 double-check，彻底修复并发 TOCTOU 双重重连导致的旧连接泄漏
        let _reconn = self.reconnect_lock.lock().await;
        if self.closed_by_user.load(Ordering::SeqCst) {
            anyhow::bail!("会话已被用户关闭");
        }
        let mut guard = self.handle.lock().await;
        if guard.is_closed() {
            let new_handle = establish_raw_handle(&self.config, self.forwards.clone()).await?;
            *guard = new_handle;
        }
        Ok(())
    }

    async fn open_session_channel(&self, err_ctx: &'static str) -> Result<russh::Channel<client::Msg>> {
        self.ensure_alive().await?;
        let first_try = {
            let guard = self.handle.lock().await;
            guard.channel_open_session().await
        };
        match first_try {
            Ok(ch) => Ok(ch),
            Err(_) => {
                let _reconn = self.reconnect_lock.lock().await;
                if self.closed_by_user.load(Ordering::SeqCst) {
                    anyhow::bail!("会话已被用户关闭");
                }
                let mut guard = self.handle.lock().await;
                if let Ok(ch) = guard.channel_open_session().await {
                    return Ok(ch);
                }
                let new_h = establish_raw_handle(&self.config, self.forwards.clone()).await?;
                *guard = new_h;
                guard.channel_open_session().await.context(err_ctx)
            }
        }
    }

    async fn open_session_channel_with_cancel_timeout(
        &self,
        err_ctx: &'static str,
        cancel: Option<&CancelHandle>,
        deadline: Option<tokio::time::Instant>,
        timeout_secs: u64,
    ) -> Result<russh::Channel<client::Msg>> {
        let cancel_fut = async {
            if let Some(c) = cancel {
                c.cancelled().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let sleep_fut = async {
            if let Some(dl) = deadline {
                tokio::time::sleep_until(dl).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            _ = cancel_fut => {
                anyhow::bail!("命令已被用户主动取消");
            }
            _ = sleep_fut => {
                anyhow::bail!("打开 SSH 会话通道超时 ({} 秒)", timeout_secs);
            }
            res = self.open_session_channel(err_ctx) => res,
        }
    }

    /// 带取消句柄与超时控制的原始命令执行（供长耗时操作或严格超时控制调用）
    pub async fn exec_with_cancel_timeout(
        &self,
        command: &str,
        stdin_bytes: Option<&[u8]>,
        cancel: Option<&CancelHandle>,
        timeout_secs: u64,
    ) -> Result<ExecOutput> {
        if let Some(c) = cancel {
            if c.is_cancelled() {
                anyhow::bail!("命令已被用户主动取消");
            }
        }
        let deadline = if timeout_secs > 0 {
            Some(tokio::time::Instant::now() + Duration::from_secs(timeout_secs))
        } else {
            None
        };
        let channel = self
            .open_session_channel_with_cancel_timeout(
                "重新打开 SSH 会话通道失败",
                cancel,
                deadline,
                timeout_secs,
            )
            .await?;
        run_channel_exec_with_cancel_timeout(
            channel,
            command,
            stdin_bytes,
            None,
            "",
            cancel,
            deadline,
            timeout_secs,
        )
        .await
    }

    /// 以普通登录用户身份执行单条命令（内置默认 300s 超时防止永久卡死）
    pub async fn exec_unprivileged(
        &self,
        command: &str,
        stdin_bytes: Option<&[u8]>,
    ) -> Result<ExecOutput> {
        self.exec_with_cancel_timeout(command, stdin_bytes, None, DEFAULT_EXEC_TIMEOUT_SECS)
            .await
    }

    /// 带取消句柄与超时控制的提权脚本执行（自动适配 Linux root/sudo/doas、ESXi、Windows PowerShell）
    pub async fn exec_privileged_with_cancel_timeout(
        &self,
        script: &str,
        app: Option<&tauri::AppHandle>,
        step_label: &str,
        cancel: Option<&CancelHandle>,
        timeout_secs: u64,
    ) -> Result<ExecOutput> {
        if let Some(c) = cancel {
            if c.is_cancelled() {
                anyhow::bail!("命令已被用户主动取消");
            }
        }
        let deadline = if timeout_secs > 0 {
            Some(tokio::time::Instant::now() + Duration::from_secs(timeout_secs))
        } else {
            None
        };

        if self.remote_flavor == RemoteOsFlavor::Windows {
            let channel = self
                .open_session_channel_with_cancel_timeout(
                    "打开 SSH 提权会话通道失败",
                    cancel,
                    deadline,
                    timeout_secs,
                )
                .await?;
            let cmd = build_windows_ps_bootstrap_command();
            let payload = encode_windows_ps_payload(script);
            return run_channel_exec_with_cancel_timeout(
                channel,
                &cmd,
                Some(&payload),
                app,
                step_label,
                cancel,
                deadline,
                timeout_secs,
            )
            .await;
        }

        if self.remote_flavor == RemoteOsFlavor::Esxi {
            let channel = self
                .open_session_channel_with_cancel_timeout(
                    "打开 SSH 提权会话通道失败",
                    cancel,
                    deadline,
                    timeout_secs,
                )
                .await?;
            let payload = format!("{}\n", script);
            return run_channel_exec_with_cancel_timeout(
                channel,
                "sh -s",
                Some(payload.as_bytes()),
                app,
                step_label,
                cancel,
                deadline,
                timeout_secs,
            )
            .await;
        }

        // 先校验提权策略与密码合法性，避免无谓打开远端通道
        let tool = self.get_privilege_tool();
        let (cmd, payload) = build_linux_privileged_exec(
            self.is_root,
            &tool,
            self.can_sudo,
            self.sudo_needs_password,
            &self.config.username,
            &self.config,
            script,
        )?;

        let channel = self
            .open_session_channel_with_cancel_timeout(
                "打开 SSH 提权会话通道失败",
                cancel,
                deadline,
                timeout_secs,
            )
            .await?;

        run_channel_exec_with_cancel_timeout(
            channel,
            cmd,
            Some(payload.as_bytes()),
            app,
            step_label,
            cancel,
            deadline,
            timeout_secs,
        )
        .await
    }

    /// 以 root / sudo / doas / su 提权方式安全执行多行 Shell / PowerShell 脚本（自动适配 Linux / ESXi / Windows）
    pub async fn exec_privileged(
        &self,
        script: &str,
        app: Option<&tauri::AppHandle>,
        step_label: &str,
    ) -> Result<ExecOutput> {
        self.exec_privileged_with_cancel_timeout(
            script,
            app,
            step_label,
            None,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await
    }

    /// 跨平台二进制文件上传（Windows 改用单层分块流式写入目标文件，彻底消除 1.78× 二次 Base64 膨胀）
    pub async fn upload_bytes_to_remote(&self, remote_path: &str, bytes: &[u8]) -> Result<()> {
        self.ensure_alive().await?;
        let out = if self.remote_flavor == RemoteOsFlavor::Windows {
            let cmd = build_windows_stream_upload_command(remote_path);
            let stream_payload = encode_windows_stream_upload_payload(bytes);
            self.exec_with_cancel_timeout(
                &cmd,
                Some(&stream_payload),
                None,
                DEFAULT_EXEC_TIMEOUT_SECS,
            )
            .await?
        } else {
            let script = build_posix_upload_bytes_script(remote_path, bytes);
            self.exec_privileged(&script, None, "上传文件").await?
        };
        if out.exit_code != 0 {
            anyhow::bail!(
                "上传文件至远端 {} 失败: {}",
                remote_path,
                out.combined_error()
            );
        }
        Ok(())
    }
}

/// 构造非 Windows（Linux / ESXi / BSD）二进制文件上传脚本：优先使用 `base64 -d`，在无 `base64` 的 ESXi 宿主机自动回退原生 `python3` 解码
pub fn build_posix_upload_bytes_script(remote_path: &str, bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let b64 = B64.encode(bytes);
    let quoted = crate::ops::shell_util::sh_quote(remote_path);
    format!(
        "set -e\nDIR=$(dirname {q})\nmkdir -p \"$DIR\"\n(if command -v base64 >/dev/null 2>&1; then base64 -d; else python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))'; fi) > {q} << 'LINUXINIT_UPLOAD_EOF'\n{b64}\nLINUXINIT_UPLOAD_EOF",
        q = quoted,
        b64 = b64
    )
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

    let mismatch_slot: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
    let handler = SshClientHandler {
        forwards,
        host: config.host.trim().to_string(),
        port: config.port,
        mismatch_error: mismatch_slot.clone(),
    };

    let connect_res = tokio::time::timeout(Duration::from_secs(12), async {
        let tcp = connect_tcp_host_port(&config.host, config.port).await?;
        let _ = tcp.set_nodelay(true);
        client::connect_stream(client_cfg, tcp, handler).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("连接 {} 超时（12秒），请检查 IP、端口及网络连通性", addr))?;

    let mut session = match connect_res {
        Ok(s) => s,
        Err(e) => {
            if let Some(structured) = mismatch_slot.lock().ok().and_then(|g| g.clone()) {
                anyhow::bail!("{}", structured);
            }
            return Err(anyhow::Error::new(e))
                .with_context(|| format!("无法建立到 {} 的 TCP/SSH 握手", addr));
        }
    };

    let user = config.username.trim();
    match config.auth_method {
        SshAuthMethod::Password => {
            let pwd = config.password.as_deref().unwrap_or_default();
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
            let kp = if let Some(pem) = config
                .private_key_pem
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                keys::load_keypair_from_pem(pem, config.passphrase.as_deref())?
            } else if config
                .private_key_path
                .as_deref()
                .map(|s| s.trim().is_empty() || keys::is_portable_key_sentinel(s))
                .unwrap_or(true)
            {
                let (pem, _) = keys::try_load_portable_private_key_pem().ok_or_else(|| {
                    anyhow::anyhow!("请选择本地 SSH 私钥文件或解锁便携保险箱私钥")
                })?;
                keys::load_keypair_from_pem(&pem, config.passphrase.as_deref())?
            } else {
                let key_path = config
                    .private_key_path
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("请选择本地 SSH 私钥文件或解锁便携保险箱私钥"))?;
                keys::load_keypair_from_file(Path::new(key_path), config.passphrase.as_deref())?
            };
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

/// 【核心防锁死自检】发起一条全新的独立 SSH 连接，严格仅使用指定的本地私钥（或便携内存私钥）验证免密登录是否真正畅通
pub async fn verify_independent_private_key_login(
    host: &str,
    port: u16,
    username: &str,
    private_key_path: &str,
    passphrase: Option<&str>,
) -> Result<()> {
    if keys::is_portable_key_sentinel(private_key_path) {
        let (pem, _) = keys::try_load_portable_private_key_pem()
            .ok_or_else(|| anyhow::anyhow!("无法读取便携内存 SSH 私钥以执行独立连接验证"))?;
        return verify_independent_private_key_pem_login(host, port, username, &pem, passphrase)
            .await;
    }
    let test_cfg = SshConnectionConfig {
        host: host.to_string(),
        port,
        username: username.to_string(),
        auth_method: SshAuthMethod::PrivateKey,
        password: None,
        private_key_path: Some(private_key_path.to_string()),
        private_key_pem: None,
        passphrase: passphrase.map(|s| s.to_string()),
        sudo_password: None,
    };
    verify_independent_private_key_cfg(&test_cfg).await
}

/// 【便携模式防锁死自检】使用纯内存 PEM 私钥发起独立新连接验证免密登录
pub async fn verify_independent_private_key_pem_login(
    host: &str,
    port: u16,
    username: &str,
    private_key_pem: &str,
    passphrase: Option<&str>,
) -> Result<()> {
    let test_cfg = SshConnectionConfig {
        host: host.to_string(),
        port,
        username: username.to_string(),
        auth_method: SshAuthMethod::PrivateKey,
        password: None,
        private_key_path: None,
        private_key_pem: Some(private_key_pem.to_string()),
        passphrase: passphrase.map(|s| s.to_string()),
        sudo_password: None,
    };
    verify_independent_private_key_cfg(&test_cfg).await
}

async fn verify_independent_private_key_cfg(test_cfg: &SshConnectionConfig) -> Result<()> {
    let empty_forwards: tunnel_iso::TunnelForwardRegistry =
        Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let handle = establish_raw_handle(test_cfg, empty_forwards)
        .await
        .context("独立新连接私钥免密握手失败")?;
    let channel = handle
        .channel_open_session()
        .await
        .context("独立验证连接打开通道失败")?;
    let deadline = Some(tokio::time::Instant::now() + Duration::from_secs(30));
    let out = run_channel_exec_with_cancel_timeout(
        channel,
        "echo KEY_LOGIN_VERIFIED_OK",
        None,
        None,
        "",
        None,
        deadline,
        30,
    )
    .await?;
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "verify done", "en")
        .await;

    if out.exit_code == 0 && out.stdout.contains("KEY_LOGIN_VERIFIED_OK") {
        Ok(())
    } else {
        anyhow::bail!("独立免密连接测试命令执行异常: {}", out.combined_error())
    }
}

fn append_capped_output(
    buf: &mut Vec<u8>,
    total_used: &mut usize,
    truncated: &mut bool,
    data: &[u8],
) {
    let remaining = MAX_EXEC_OUTPUT_BYTES.saturating_sub(*total_used);
    if remaining > 0 {
        let take = remaining.min(data.len());
        buf.extend_from_slice(&data[..take]);
        *total_used += take;
        if take < data.len() && !*truncated {
            *truncated = true;
            buf.extend_from_slice(b"\n... [output truncated: exceeded 32MB buffer limit]\n");
        }
    } else if !*truncated {
        *truncated = true;
        buf.extend_from_slice(b"\n... [output truncated: exceeded 32MB buffer limit]\n");
    }
}

async fn abort_channel_gracefully(channel: &russh::Channel<client::Msg>) {
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        let _ = channel.signal(russh::Sig::TERM).await;
        let _ = channel.eof().await;
        let _ = channel.close().await;
    })
    .await;
}

async fn run_channel_exec_with_cancel_timeout(
    mut channel: russh::Channel<client::Msg>,
    command: &str,
    stdin_bytes: Option<&[u8]>,
    app: Option<&tauri::AppHandle>,
    step_label: &str,
    cancel: Option<&CancelHandle>,
    deadline: Option<tokio::time::Instant>,
    timeout_secs: u64,
) -> Result<ExecOutput> {
    if let Some(c) = cancel {
        if c.is_cancelled() {
            abort_channel_gracefully(&channel).await;
            anyhow::bail!("命令已被用户主动取消");
        }
    }

    let sleep_fut = async {
        if let Some(dl) = deadline {
            tokio::time::sleep_until(dl).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(sleep_fut);

    let cancel_fut = async {
        if let Some(c) = cancel {
            c.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(cancel_fut);

    // 1. channel.exec 纳入取消与超时保护
    tokio::select! {
        biased;
        _ = &mut cancel_fut => {
            abort_channel_gracefully(&channel).await;
            anyhow::bail!("命令已被用户主动取消");
        }
        _ = &mut sleep_fut => {
            abort_channel_gracefully(&channel).await;
            anyhow::bail!("发送远端执行指令超时 ({} 秒)，已主动中断通道", timeout_secs);
        }
        exec_res = channel.exec(true, command) => {
            exec_res.context("发送远端执行指令失败")?;
        }
    }

    // 2. 使用独立的 ChannelTx (make_writer) 与 channel.wait() 并发推进分块 stdin 写入和 stdout/stderr 排空，
    //    彻底消除大脚本/文件流写入期的 SSH 窗口流控死锁，同时全程受 cancel_fut + sleep_fut 保护
    let stdin_writer = channel.make_writer();
    let stdin_fut = async move {
        use tokio::io::AsyncWriteExt;
        if let Some(data) = stdin_bytes {
            tokio::pin!(stdin_writer);
            for chunk in data.chunks(16384) {
                stdin_writer.write_all(chunk).await?;
            }
            stdin_writer.shutdown().await?;
        }
        Ok::<(), std::io::Error>(())
    };
    tokio::pin!(stdin_fut);
    let mut stdin_done = stdin_bytes.is_none();
    let mut stdin_write_err: Option<std::io::Error> = None;

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut total_buffered_bytes: usize = 0;
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut out_decoder = Utf8StreamDecoder::new();
    let mut err_decoder = Utf8StreamDecoder::new();
    let mut out_line_buf = String::new();
    let mut err_line_buf = String::new();
    let mut exit_code: i32 = 0;
    let mut got_exit_status = false;

    loop {
        tokio::select! {
            biased;
            _ = &mut cancel_fut => {
                abort_channel_gracefully(&channel).await;
                anyhow::bail!("命令已被用户主动取消");
            }
            _ = &mut sleep_fut => {
                abort_channel_gracefully(&channel).await;
                anyhow::bail!("远端命令执行超时 ({} 秒)，已主动中断通道", timeout_secs);
            }
            msg_opt = channel.wait() => {
                let Some(msg) = msg_opt else {
                    break;
                };
                match msg {
                    ChannelMsg::Data { ref data } => {
                        let was_trunc = stdout_truncated;
                        append_capped_output(
                            &mut stdout_bytes,
                            &mut total_buffered_bytes,
                            &mut stdout_truncated,
                            data,
                        );
                        if !was_trunc && app.is_some() && step_label != "系统探针" {
                            let piece = out_decoder.push(data);
                            out_line_buf.push_str(&piece);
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
                        let was_trunc = stderr_truncated;
                        append_capped_output(
                            &mut stderr_bytes,
                            &mut total_buffered_bytes,
                            &mut stderr_truncated,
                            data,
                        );
                        if !was_trunc && app.is_some() && step_label != "系统探针" {
                            let piece = err_decoder.push(data);
                            err_line_buf.push_str(&piece);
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
                        got_exit_status = true;
                    }
                    _ => {}
                }
            }
            write_res = &mut stdin_fut, if !stdin_done => {
                stdin_done = true;
                if let Err(err) = write_res {
                    stdin_write_err = Some(err);
                }
            }
        }
    }

    if app.is_some() && step_label != "系统探针" {
        out_line_buf.push_str(&out_decoder.finish());
        err_line_buf.push_str(&err_decoder.finish());
        if !out_line_buf.trim().is_empty() {
            emit_log(app, "stdout", step_label, out_line_buf.trim().to_string());
        }
        if !err_line_buf.trim().is_empty() {
            emit_log(app, "stderr", step_label, err_line_buf.trim().to_string());
        }
    }

    if !got_exit_status {
        if let Some(err) = stdin_write_err {
            return Err(anyhow::Error::new(err)).context("写入远端标准输入流失败");
        }
    }

    Ok(ExecOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tofu_four_states_first_seen_matched_rotation_and_mismatch() {
        let dir = std::env::temp_dir().join(format!("linit_tofu_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts.json");

        // 1. 首次未知 -> 自动记录并放行
        let r1 = verify_or_record_host_key_at(
            &kh_path,
            "192.168.10.20",
            22,
            "ssh-ed25519",
            "AAA_FP_1",
            false,
        )
        .unwrap();
        assert_eq!(r1, TofuCheckOutcome::FirstSeen);

        // 2. 指纹一致 -> 静默放行
        let r2 = verify_or_record_host_key_at(
            &kh_path,
            "192.168.10.20",
            22,
            "ssh-ed25519",
            "SHA256:AAA_FP_1",
            false,
        )
        .unwrap();
        assert_eq!(r2, TofuCheckOutcome::Matched);

        // 3. 意外突变 -> 阻断并返回标准结构化错误 [HOSTKEY_MISMATCH]|{host}:{port}|{old_fp}|{new_fp}|{algo}
        let r3 = verify_or_record_host_key_at(
            &kh_path,
            "192.168.10.20",
            22,
            "ssh-ed25519",
            "SHA256:EVIL_FP_2",
            false,
        )
        .unwrap();
        match r3 {
            TofuCheckOutcome::Mismatch(msg) => {
                assert_eq!(
                    msg,
                    "[HOSTKEY_MISMATCH]|192.168.10.20:22|SHA256:AAA_FP_1|SHA256:EVIL_FP_2|ssh-ed25519"
                );
            }
            other => panic!("expected Mismatch, got {:?}", other),
        }

        // 4. 预期轮换窗口内 -> 自动刷新指纹并放行
        let r4 = verify_or_record_host_key_at(
            &kh_path,
            "192.168.10.20",
            22,
            "ssh-ed25519",
            "SHA256:ROTATED_FP_3",
            true,
        )
        .unwrap();
        assert_eq!(r4, TofuCheckOutcome::ExpectedRotation);

        // 轮换后再次用新指纹连接 -> Matched
        let r5 = verify_or_record_host_key_at(
            &kh_path,
            "192.168.10.20",
            22,
            "ssh-ed25519",
            "SHA256:ROTATED_FP_3",
            false,
        )
        .unwrap();
        assert_eq!(r5, TofuCheckOutcome::Matched);

        // 5. 标记为临时 Live 系统 -> 即使非预期轮换窗口也自动刷新放行
        let mut entries = load_known_hosts_at(&kh_path).unwrap();
        entries[0].is_ephemeral_live = true;
        save_known_hosts_at(&kh_path, &entries).unwrap();
        let r6 = verify_or_record_host_key_at(
            &kh_path,
            "192.168.10.20",
            22,
            "ssh-ed25519",
            "SHA256:LIVE_REBOOT_FP_4",
            false,
        )
        .unwrap();
        assert_eq!(r6, TofuCheckOutcome::ExpectedRotation);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_expected_host_key_rotation_window() {
        register_expected_host_key_rotation("10.99.88.77", 2222, 60);
        assert!(is_expected_host_key_rotation("10.99.88.77", 2222));
        assert!(!is_expected_host_key_rotation("10.99.88.77", 22));
    }

    #[test]
    fn test_utf8_stream_decoder_handles_arbitrary_byte_splits() {
        let original = "正在初始化节点：中文输出测试🚀🎉完成！\n第二行状态=正常";
        let raw = original.as_bytes();
        // 逐字节切分（最极端的跨包边界场景），必须零 U+FFFD 还原原文
        let mut dec = Utf8StreamDecoder::new();
        let mut rebuilt = String::new();
        for b in raw {
            rebuilt.push_str(&dec.push(std::slice::from_ref(b)));
        }
        rebuilt.push_str(&dec.finish());
        assert_eq!(rebuilt, original);
        assert!(!rebuilt.contains('\u{FFFD}'));
    }

    #[test]
    fn test_cancel_handle_wakes_immediately() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // 1. 预先取消的句柄立即返回
            let c1 = CancelHandle::new();
            c1.cancel();
            assert!(c1.is_cancelled());
            tokio::time::timeout(Duration::from_millis(50), c1.cancelled())
                .await
                .expect("pre-cancelled handle should resolve immediately");

            // 2. 异步等待期间触发取消，select 立即中断
            let c2 = CancelHandle::new();
            let c2_trigger = c2.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                c2_trigger.cancel();
            });
            let started = Instant::now();
            tokio::select! {
                _ = c2.cancelled() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    panic!("CancelHandle did not interrupt select in time");
                }
            }
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn test_windows_ps_bootstrap_utf8_memory_first_and_single_layer_upload() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};

        let cmd = build_windows_ps_bootstrap_command();
        assert!(cmd.contains("-OutputFormat Text"));
        let b64 = cmd
            .split("-EncodedCommand ")
            .nth(1)
            .expect("encoded command missing");
        let utf16_bytes = B64.decode(b64).unwrap();
        let u16s: Vec<u16> = utf16_bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let decoded_ps = String::from_utf16(&u16s).unwrap();
        assert!(decoded_ps.contains("$ProgressPreference='SilentlyContinue'"));
        assert!(decoded_ps.contains("chcp 65001"));
        assert!(decoded_ps.contains("UTF8Encoding"));
        assert!(decoded_ps.contains("scriptblock]::Create"));
        assert!(decoded_ps.contains("262144"));
        // 绝不能再包含无条件用 $? 误杀容错命令的语句
        assert!(!decoded_ps.contains("if(-not $?){exit 1}"));

        // 验证单层流式上传膨胀率约为 1.33x 且末尾追加 =END:<bytes> 完整性校验哨兵
        let sample = vec![0x5Au8; 100_000];
        let payload = encode_windows_stream_upload_payload(&sample);
        assert!(payload.len() < 135_000, "unexpected bloat: {}", payload.len());
        let payload_str = String::from_utf8(payload).unwrap();
        assert!(payload_str.ends_with("=END:100000\n"));

        // 空文件同样生成 =END:0 哨兵
        assert_eq!(encode_windows_stream_upload_payload(&[]), b"=END:0\n");

        let up_cmd = build_windows_stream_upload_command(r"C:\Temp [v1]\driver.zip");
        assert!(up_cmd.contains("-OutputFormat Text"));
        let up_b64 = up_cmd.split("-EncodedCommand ").nth(1).unwrap();
        let up_u16: Vec<u16> = B64
            .decode(up_b64)
            .unwrap()
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let up_ps = String::from_utf16(&up_u16).unwrap();
        assert!(up_ps.contains("[void][IO.Directory]::CreateDirectory($d)"));
        assert!(!up_ps.contains("New-Item"));
        assert!(up_ps.contains("=END:"));
        assert!(up_ps.contains("[IO.File]::Delete($p)"));
        assert!(up_ps.contains("UPLOAD_TRUNCATED"));
    }

    #[test]
    fn test_sudo_newline_injection_rejection_and_privileged_exec_rules() {
        let mut cfg = SshConnectionConfig {
            host: "10.0.0.10".into(),
            port: 22,
            username: "ops".into(),
            auth_method: SshAuthMethod::Password,
            password: Some("cleanPass123".into()),
            sudo_password: Some("bad\nid > /tmp/pwned".into()),
            ..Default::default()
        };
        assert!(resolve_effective_sudo_password(&cfg).is_err());

        cfg.sudo_password = Some("bad\rpwd".into());
        assert!(resolve_effective_sudo_password(&cfg).is_err());

        cfg.sudo_password = Some("bad\0pwd".into());
        assert!(resolve_effective_sudo_password(&cfg).is_err());

        // 回退到登录 password 时同样强拒换行符
        cfg.sudo_password = None;
        cfg.password = Some("login\ninjected".into());
        assert!(resolve_effective_sudo_password(&cfg).is_err());

        // 合法密码放行，且 LANG=C LC_ALL=C 置于 stdin 首行而非 sudo 命令行
        cfg.password = Some("SafePass!2026".into());
        assert_eq!(
            resolve_effective_sudo_password(&cfg).unwrap().as_deref(),
            Some("SafePass!2026")
        );
        let (sudo_cmd, sudo_in) =
            build_linux_privileged_exec(false, "sudo", true, true, "ops", &cfg, "whoami").unwrap();
        assert_eq!(sudo_cmd, "sudo -S -k -p '' sh -s");
        assert!(!sudo_cmd.contains("LANG=C"));
        assert!(sudo_in.starts_with("SafePass!2026\nexport LANG=C LC_ALL=C\nwhoami\n"));

        // 免密 doas -n 放行；需密 doas 与无 PTY su 一律显式报错
        let (doas_cmd, doas_in) =
            build_linux_privileged_exec(false, "doas", true, false, "ops", &cfg, "id").unwrap();
        assert_eq!(doas_cmd, "doas -n sh -s");
        assert!(doas_in.starts_with("export LANG=C LC_ALL=C\nid\n"));

        let doas_pw_err =
            build_linux_privileged_exec(false, "doas", false, true, "ops", &cfg, "id").unwrap_err();
        assert!(doas_pw_err.to_string().contains("permit nopass"));

        let su_err =
            build_linux_privileged_exec(false, "su", false, true, "ops", &cfg, "id").unwrap_err();
        assert!(su_err.to_string().contains("su"));
    }

    #[test]
    fn test_tofu_corrupted_json_refuses_silent_wipe_and_output_cap() {
        let dir = std::env::temp_dir().join(format!("linit_tofu_corrupt_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts.json");
        fs::write(&kh_path, "{corrupted json without closing brace").unwrap();

        // 非空损坏 JSON 必须返回 Err，绝不静默清空放行
        assert!(load_known_hosts_at(&kh_path).is_err());
        assert!(
            verify_or_record_host_key_at(&kh_path, "10.0.0.2", 22, "ssh-ed25519", "AAA", false)
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);

        // 验证 32MB 输出上限防 OOM
        let mut buf = Vec::new();
        let mut total_used = 0usize;
        let mut truncated = false;
        let chunk = vec![b'A'; 1024 * 1024]; // 1MB
        for _ in 0..40 {
            append_capped_output(&mut buf, &mut total_used, &mut truncated, &chunk);
        }
        assert!(truncated);
        assert_eq!(total_used, MAX_EXEC_OUTPUT_BYTES);
        assert!(buf.len() <= MAX_EXEC_OUTPUT_BYTES + 128);
        assert!(String::from_utf8_lossy(&buf).contains("32MB buffer limit"));
    }
}
