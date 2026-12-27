use crate::models::{LocalKeyFileCandidate, LocalKeyInspectResult};
use crate::ops::vault;
use anyhow::{Context, Result};
use rand_core::OsRng;
use russh::keys::{decode_secret_key, key::KeyPair, PublicKeyBase64};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

/// 便携模式且保险箱未解锁时的纯内存临时 Ed25519 密钥缓存（绝不向借用宿主机 `~/.ssh/` 落盘明文私钥）
static EPHEMERAL_PORTABLE_KEYPAIR: OnceLock<Mutex<Option<(Zeroizing<String>, String)>>> =
    OnceLock::new();

/// 串行化并行 `cargo test` 中对全局 `EPHEMERAL_PORTABLE_KEYPAIR` 的读写，消除多线程测试偶发竞态
#[cfg(test)]
pub(crate) static PORTABLE_KEY_TEST_LOCK: Mutex<()> = Mutex::new(());

pub const PORTABLE_VAULT_KEY_SENTINEL: &str = "[vault:portable_ed25519]";
pub const PORTABLE_MEMORY_KEY_SENTINEL: &str = "[memory:portable_ed25519]";

pub fn is_portable_key_sentinel(path: &str) -> bool {
    let t = path.trim();
    t.starts_with("[vault:") || t.starts_with("[memory:") || t == "[portable]"
}

pub fn portable_key_sentinel_label() -> &'static str {
    if vault::is_vault_unlocked() {
        PORTABLE_VAULT_KEY_SENTINEL
    } else {
        PORTABLE_MEMORY_KEY_SENTINEL
    }
}

/// 查询当前可用的便携纯内存私钥 `(pem, public_openssh)`（优先已解锁的 `vault.enc`，其次进程内存缓存，绝不写入磁盘）
pub fn try_load_portable_private_key_pem() -> Option<(String, String)> {
    if vault::is_vault_unlocked() {
        if let Ok(Some(pair)) = vault::get_portable_ed25519_keypair() {
            return Some(pair);
        }
    }
    if let Some(lock) = EPHEMERAL_PORTABLE_KEYPAIR.get() {
        if let Ok(guard) = lock.lock() {
            if let Some((ref pem, ref pubk)) = *guard {
                return Some(((**pem).clone(), pubk.clone()));
            }
        }
    }
    None
}

pub fn clear_ephemeral_memory_keypair() {
    if let Some(lock) = EPHEMERAL_PORTABLE_KEYPAIR.get() {
        if let Ok(mut guard) = lock.lock() {
            *guard = None;
        }
    }
}

/// 获取本机用户的 `~/.ssh` 目录路径（只读，绝不自动创建目录，保障便携模式宿主零留痕）
pub fn local_ssh_dir_readonly() -> Result<PathBuf> {
    let home = dirs::home_dir().context("无法定位当前 Windows 用户主目录")?;
    Ok(home.join(".ssh"))
}

/// 获取本机用户的 `~/.ssh` 目录路径（仅在需要落盘生成密钥或写 `~/.ssh/config` 时自动创建）
pub fn local_ssh_dir() -> Result<PathBuf> {
    let ssh_dir = local_ssh_dir_readonly()?;
    if !ssh_dir.exists() {
        fs::create_dir_all(&ssh_dir)?;
    }
    Ok(ssh_dir)
}

/// 扫描指定 `.ssh` 目录下的可用私钥文件（只读，绝不创建目录；`include_portable = true` 时优先置顶便携密钥哨兵条目）
pub fn list_local_ssh_keys_in_dir(
    dir: &Path,
    include_portable: bool,
) -> Vec<LocalKeyFileCandidate> {
    let mut results = Vec::new();
    let mut portable_entries = Vec::new();

    if include_portable && try_load_portable_private_key_pem().is_some() {
        let sentinel = portable_key_sentinel_label();
        let is_vault = sentinel == PORTABLE_VAULT_KEY_SENTINEL;
        portable_entries.push(LocalKeyFileCandidate {
            name: if is_vault {
                "便携加密保险箱 Ed25519 私钥 (零落盘)".to_string()
            } else {
                "便携纯内存临时 Ed25519 私钥 (零落盘)".to_string()
            },
            path: sentinel.to_string(),
            key_type: if is_vault {
                "Vault 托管 Ed25519".to_string()
            } else {
                "内存临时 Ed25519".to_string()
            },
            has_matching_pub: true,
        });
    }

    if dir.is_dir() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let fname = match path.file_name().and_then(|s| s.to_str()) {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                let lower = fname.to_lowercase();
                if lower.ends_with(".pub")
                    || lower.ends_with(".bak")
                    || lower == "known_hosts"
                    || lower == "known_hosts.old"
                    || lower == "config"
                    || lower == "authorized_keys"
                {
                    continue;
                }

                // 读取文件头部判断是否为私钥文件
                let head = match fs::read(&path) {
                    Ok(bytes) => {
                        let take = bytes.len().min(256);
                        String::from_utf8_lossy(&bytes[..take]).to_string()
                    }
                    Err(_) => continue,
                };

                let key_type = if head.contains("BEGIN OPENSSH PRIVATE KEY") {
                    if lower.contains("ed25519") {
                        "OpenSSH (Ed25519)"
                    } else if lower.contains("rsa") {
                        "OpenSSH (RSA)"
                    } else {
                        "OpenSSH 私钥"
                    }
                } else if head.contains("BEGIN RSA PRIVATE KEY") {
                    "PEM RSA 私钥"
                } else if head.contains("BEGIN EC PRIVATE KEY") {
                    "PEM ECDSA 私钥"
                } else if head.contains("BEGIN PRIVATE KEY")
                    || head.contains("BEGIN ENCRYPTED PRIVATE KEY")
                {
                    "PKCS#8 私钥"
                } else {
                    continue;
                };

                let pub_path = PathBuf::from(format!("{}.pub", path.to_string_lossy()));
                results.push(LocalKeyFileCandidate {
                    name: fname,
                    path: path.to_string_lossy().to_string(),
                    key_type: key_type.to_string(),
                    has_matching_pub: pub_path.exists(),
                });
            }
        }
    }

    // 常见标准私钥排在本地私钥列表最前面
    results.sort_by(|a, b| {
        let rank = |name: &str| -> u8 {
            if name == "id_ed25519" {
                0
            } else if name == "id_rsa" {
                1
            } else if name.starts_with("id_") {
                2
            } else {
                3
            }
        };
        rank(&a.name).cmp(&rank(&b.name)).then(a.name.cmp(&b.name))
    });

    // 便携密钥哨兵条目置顶展示
    portable_entries.extend(results);
    portable_entries
}

/// 扫描本机 `~/.ssh` 目录下的可用私钥文件（只读绝不创建宿主 `~/.ssh/`，且优先置顶便携密钥哨兵条目）
pub fn list_local_ssh_keys() -> Result<Vec<LocalKeyFileCandidate>> {
    let dir = local_ssh_dir_readonly()?;
    Ok(list_local_ssh_keys_in_dir(&dir, true))
}

/// 从内存中的 OpenSSH/PEM 私钥原文直接解析 `KeyPair`（支持便携模式零落盘认证）
pub fn load_keypair_from_pem(pem_content: &str, passphrase: Option<&str>) -> Result<KeyPair> {
    let normalized = pem_content.replace("\r\n", "\n");
    let pass_opt = passphrase.and_then(|p| if p.is_empty() { None } else { Some(p) });
    decode_secret_key(&normalized, pass_opt).map_err(|e| match e {
        russh::keys::Error::KeyIsEncrypted => {
            anyhow::anyhow!("该私钥受口令保护（已加密），请输入对应的私钥口令 (Passphrase)")
        }
        other => anyhow::anyhow!("解析内存私钥失败: {}", other),
    })
}

/// 从内存中的 OpenSSH/PEM 私钥推导公钥与指纹
pub fn inspect_private_key_pem(
    pem_content: &str,
    passphrase: Option<&str>,
    label: &str,
) -> Result<LocalKeyInspectResult> {
    let normalized = pem_content.replace("\r\n", "\n");
    let pass_opt = passphrase.and_then(|p| if p.is_empty() { None } else { Some(p) });

    if let Ok(mut sk) = ssh_key::PrivateKey::from_openssh(&normalized) {
        let was_encrypted = sk.is_encrypted();
        if was_encrypted {
            let pwd = pass_opt.ok_or_else(|| {
                anyhow::anyhow!("该私钥受口令加密保护，请输入私钥口令 (Passphrase)")
            })?;
            sk = sk
                .decrypt(pwd)
                .map_err(|_| anyhow::anyhow!("私钥口令错误，无法解密该私钥"))?;
        }
        let pubkey = sk.public_key();
        let openssh_pub = pubkey
            .to_openssh()
            .context("序列化 OpenSSH 公钥格式失败")?;
        let fp = pubkey.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        return Ok(LocalKeyInspectResult {
            private_key_path: label.to_string(),
            public_key_openssh: openssh_pub,
            algorithm: sk.algorithm().as_str().to_string(),
            fingerprint_sha256: fp,
            is_encrypted: was_encrypted,
        });
    }

    let is_enc_hint = normalized.contains("ENCRYPTED");
    let kp = load_keypair_from_pem(&normalized, pass_opt)?;
    let pub_key = kp.clone_public_key()?;
    let algo_str = match &pub_key {
        russh::keys::key::PublicKey::Ed25519(_) => "ssh-ed25519",
        russh::keys::key::PublicKey::RSA { .. } => "ssh-rsa",
        russh::keys::key::PublicKey::EC { key } => key.algorithm(),
    };
    let openssh_line = format!("{} {} {}", algo_str, pub_key.public_key_base64(), label);
    let fp = format!("SHA256:{}", pub_key.fingerprint());
    Ok(LocalKeyInspectResult {
        private_key_path: label.to_string(),
        public_key_openssh: openssh_line,
        algorithm: algo_str.to_string(),
        fingerprint_sha256: fp,
        is_encrypted: is_enc_hint,
    })
}

/// 在纯内存中生成一对新的 OpenSSH Ed25519 密钥对，返回 `(private_pem, public_openssh)`
pub fn generate_in_memory_ed25519_keypair(comment: &str) -> Result<(String, String)> {
    let mut private_key = ssh_key::PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519)
        .context("生成 Ed25519 随机数失败")?;
    private_key.set_comment(comment);
    let pem = private_key
        .to_openssh(ssh_key::LineEnding::LF)
        .context("编码 OpenSSH Ed25519 私钥失败")?
        .to_string();
    let mut pub_openssh = private_key
        .public_key()
        .to_openssh()
        .context("编码 OpenSSH Ed25519 公钥失败")?;
    if !comment.trim().is_empty() && !pub_openssh.ends_with(comment.trim()) {
        pub_openssh = format!("{} {}", pub_openssh.trim(), comment.trim());
    }
    Ok((pem, pub_openssh.trim().to_string()))
}

/// 便携零留痕或本机密钥对就绪器：
/// - 在便携模式下（或 `write_to_host_ssh == false`）：**绝不写入借用跳板机的 `~/.ssh/` 与 `~/.ssh/config`**！
///   优先将生成的 Ed25519 私钥加密托管至 `vault.enc`；若保险箱尚未解锁，则仅在进程内存中暂存临时私钥（退出自动清零）。
/// - 返回 `(public_key_openssh, optional_local_key_path, optional_in_memory_pem)`。
pub fn ensure_portable_or_local_keypair(
    write_to_host_ssh: bool,
) -> Result<(String, Option<PathBuf>, Option<String>)> {
    let portable = crate::storage::is_portable_mode();
    if portable || !write_to_host_ssh {
        if vault::is_vault_unlocked() {
            if let Some((pem, pubk)) = vault::get_portable_ed25519_keypair()? {
                return Ok((pubk, None, Some(pem)));
            }
            let (pem, pubk) = generate_in_memory_ed25519_keypair("linux-init-portable")?;
            vault::set_portable_ed25519_keypair(&pem, &pubk)?;
            return Ok((pubk, None, Some(pem)));
        }

        // 保险箱未解锁时：严禁明文落盘至宿主机 `~/.ssh/`，先驻留进程内存并在上层提示解锁保险箱持久化
        let cache = EPHEMERAL_PORTABLE_KEYPAIR.get_or_init(|| Mutex::new(None));
        let mut guard = cache
            .lock()
            .map_err(|_| anyhow::anyhow!("获取便携内存密钥锁失败"))?;
        if let Some((ref pem, ref pubk)) = *guard {
            return Ok((pubk.clone(), None, Some((**pem).clone())));
        }
        let (pem, pubk) = generate_in_memory_ed25519_keypair("linux-init-ephemeral")?;
        *guard = Some((Zeroizing::new(pem.clone()), pubk.clone()));
        return Ok((pubk, None, Some(pem)));
    }

    let info = generate_local_ssh_keypair(
        "ed25519",
        Some("id_ed25519_linux_init"),
        "linux-init-tool",
    )?;
    Ok((
        info.public_key_openssh,
        Some(PathBuf::from(info.private_key_path)),
        None,
    ))
}

/// 加载本地私钥（兼容 CRLF 换行及加密口令）
pub fn load_keypair_from_file(path: &Path, passphrase: Option<&str>) -> Result<KeyPair> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("读取私钥文件失败: {}", path.display()))?;
    let normalized = raw.replace("\r\n", "\n");
    let pass_opt = passphrase.and_then(|p| if p.is_empty() { None } else { Some(p) });

    decode_secret_key(&normalized, pass_opt).map_err(|e| match e {
        russh::keys::Error::KeyIsEncrypted => {
            anyhow::anyhow!("该私钥受口令保护（已加密），请输入对应的私钥口令 (Passphrase)")
        }
        other => anyhow::anyhow!("解析私钥失败 ({}): {}", path.display(), other),
    })
}

/// 从本地私钥或便携哨兵 (`[vault:portable_ed25519]` / `[memory:portable_ed25519]`) 离线解析并推导出标准 OpenSSH 公钥行及指纹
pub fn inspect_local_private_key(
    private_key_path: &str,
    passphrase: Option<&str>,
) -> Result<LocalKeyInspectResult> {
    let trimmed = private_key_path.trim();
    if is_portable_key_sentinel(trimmed) {
        let (pem, _) = try_load_portable_private_key_pem().ok_or_else(|| {
            if trimmed == PORTABLE_VAULT_KEY_SENTINEL {
                anyhow::anyhow!("便携加密保险箱已锁定或尚未生成便携 Ed25519 私钥，请先解锁保险箱")
            } else {
                anyhow::anyhow!("当前进程内存中尚无临时便携 SSH 私钥，请先生成便携密钥或解锁保险箱")
            }
        })?;
        return inspect_private_key_pem(&pem, passphrase, trimmed);
    }

    let path = PathBuf::from(trimmed);
    if !path.exists() {
        anyhow::bail!("私钥文件不存在: {}", path.display());
    }

    let raw = fs::read_to_string(&path)
        .with_context(|| format!("无法读取文件: {}", path.display()))?;
    let normalized = raw.replace("\r\n", "\n");

    // 如果用户误选了 .pub 公钥文件，给出友好引导或自动定位同名私钥
    if normalized.starts_with("ssh-ed25519 ")
        || normalized.starts_with("ssh-rsa ")
        || normalized.starts_with("ecdsa-sha2-")
    {
        if let Some(stripped) = private_key_path.strip_suffix(".pub") {
            let candidate_priv = PathBuf::from(stripped);
            if candidate_priv.exists() {
                return inspect_local_private_key(stripped, passphrase);
            }
        }
        anyhow::bail!("您选择的是 .pub 公钥文件，请选择对应的【私钥文件】（无 .pub 后缀），工具将自动推导公钥并用于本地免密登录验证");
    }

    let pass_opt = passphrase.and_then(|p| if p.is_empty() { None } else { Some(p) });

    // 先尝试通过 ssh_key 解析（可保留原始 comment 并统一格式化 OpenSSH 公钥）
    if let Ok(mut sk) = ssh_key::PrivateKey::from_openssh(&normalized) {
        let was_encrypted = sk.is_encrypted();
        if was_encrypted {
            let pwd = pass_opt.ok_or_else(|| {
                anyhow::anyhow!("该私钥受口令加密保护，请在下方输入私钥口令 (Passphrase)")
            })?;
            sk = sk
                .decrypt(pwd)
                .map_err(|_| anyhow::anyhow!("私钥口令错误，无法解密该私钥"))?;
        }
        let pubkey = sk.public_key();
        let openssh_pub = pubkey
            .to_openssh()
            .context("序列化 OpenSSH 公钥格式失败")?;
        let fp = pubkey.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        return Ok(LocalKeyInspectResult {
            private_key_path: path.to_string_lossy().to_string(),
            public_key_openssh: openssh_pub,
            algorithm: sk.algorithm().as_str().to_string(),
            fingerprint_sha256: fp,
            is_encrypted: was_encrypted,
        });
    }

    // 兼容传统 PEM / PKCS#8 格式私钥
    let is_enc_hint = normalized.contains("ENCRYPTED");
    let kp = match decode_secret_key(&normalized, pass_opt) {
        Ok(k) => k,
        Err(russh::keys::Error::KeyIsEncrypted) => {
            anyhow::bail!("该私钥受口令加密保护，请输入私钥口令 (Passphrase)")
        }
        Err(e) => anyhow::bail!("无法解析该私钥文件: {}", e),
    };

    let pub_key = kp.clone_public_key()?;
    let algo_str = match &pub_key {
        russh::keys::key::PublicKey::Ed25519(_) => "ssh-ed25519",
        russh::keys::key::PublicKey::RSA { .. } => "ssh-rsa",
        russh::keys::key::PublicKey::EC { key } => key.algorithm(),
    };
    let b64 = pub_key.public_key_base64();
    let comment = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("linux-init");
    let openssh_line = format!("{} {} {}", algo_str, b64, comment);
    let fp = format!("SHA256:{}", pub_key.fingerprint());

    Ok(LocalKeyInspectResult {
        private_key_path: path.to_string_lossy().to_string(),
        public_key_openssh: openssh_line,
        algorithm: algo_str.to_string(),
        fingerprint_sha256: fp,
        is_encrypted: is_enc_hint,
    })
}

/// 在本机 `~/.ssh` 目录下一键生成全新密钥对（标准 OpenSSH 格式，兼容 Windows ssh.exe / VS Code / russh）
pub fn generate_local_ssh_keypair(
    algorithm: &str,
    custom_name: Option<&str>,
    comment: &str,
) -> Result<LocalKeyInspectResult> {
    let dir = local_ssh_dir()?;
    let algo_clean = algorithm.trim().to_lowercase();
    let ssh_algo = if algo_clean.contains("rsa") {
        ssh_key::Algorithm::Rsa {
            hash: Some(ssh_key::HashAlg::Sha256),
        }
    } else {
        ssh_key::Algorithm::Ed25519
    };

    let default_base = if algo_clean.contains("rsa") {
        "id_rsa_linux_init"
    } else {
        "id_ed25519_linux_init"
    };

    let raw_name = custom_name
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_base);
    // 清理非法文件名字符
    let safe_name: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();

    let mut priv_path = dir.join(&safe_name);
    // 若已存在同名私钥且可以正常直接复用则复用；若不想覆盖已存在系统默认 id_ed25519，则加时间戳后缀
    if priv_path.exists() {
        // 如果文件名恰好是本工具专属命名的且可解析，直接复用以免每次重复生成垃圾密钥；若是通用名则自动避让
        if safe_name.contains("linux_init") {
            if let Ok(existing) = inspect_local_private_key(&priv_path.to_string_lossy(), None) {
                return Ok(existing);
            }
        }
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        priv_path = dir.join(format!("{}_{}", safe_name, ts));
    }
    let pub_path = PathBuf::from(format!("{}.pub", priv_path.to_string_lossy()));

    let mut private_key = ssh_key::PrivateKey::random(&mut OsRng, ssh_algo)
        .context("生成 SSH 私钥随机数失败")?;
    private_key.set_comment(comment);

    let openssh_priv = private_key
        .to_openssh(ssh_key::LineEnding::LF)
        .context("编码 OpenSSH 私钥失败")?;
    let mut openssh_pub = private_key
        .public_key()
        .to_openssh()
        .context("编码 OpenSSH 公钥失败")?;
    if !comment.trim().is_empty() && !openssh_pub.ends_with(comment.trim()) {
        openssh_pub = format!("{} {}", openssh_pub.trim(), comment.trim());
    }

    fs::write(&priv_path, openssh_priv.as_bytes())
        .with_context(|| format!("写入本地私钥失败: {}", priv_path.display()))?;
    fs::write(&pub_path, format!("{}\n", openssh_pub.trim()))
        .with_context(|| format!("写入本地公钥失败: {}", pub_path.display()))?;

    let fp = private_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();

    Ok(LocalKeyInspectResult {
        private_key_path: priv_path.to_string_lossy().to_string(),
        public_key_openssh: openssh_pub.trim().to_string(),
        algorithm: private_key.algorithm().as_str().to_string(),
        fingerprint_sha256: fp,
        is_encrypted: false,
    })
}

/// 将免密主机别名写入本机 Windows `~/.ssh/config`，方便终端 `ssh <alias>` 与 VS Code Remote-SSH 直接使用
/// 使用进程级互斥锁保护，确保多线程批量初始化并发写入时不会相互覆盖损坏
pub fn upsert_local_ssh_config_entry(
    alias: &str,
    host: &str,
    port: u16,
    user: &str,
    identity_file: &str,
) -> Result<PathBuf> {
    if crate::storage::is_portable_mode() {
        anyhow::bail!("当前处于 U 盘便携模式，禁止修改借用宿主机的 ~/.ssh/config 以确保零残留");
    }
    static SSH_CONFIG_MUTEX: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let lock = SSH_CONFIG_MUTEX.get_or_init(|| std::sync::Mutex::new(()));
    let _guard = lock
        .lock()
        .map_err(|_| anyhow::anyhow!("获取 ~/.ssh/config 写入锁失败"))?;

    let dir = local_ssh_dir()?;
    let cfg_path = dir.join("config");
    let existing = if cfg_path.exists() {
        fs::read_to_string(&cfg_path).unwrap_or_default()
    } else {
        String::new()
    };

    let clean_alias: String = alias
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if clean_alias.is_empty() {
        anyhow::bail!("SSH Config 主机别名不能为空");
    }

    let id_forward = identity_file.replace('\\', "/");
    let marker_begin = format!("# >>> LinuxInitTool: {} >>>", clean_alias);
    let marker_end = format!("# <<< LinuxInitTool: {} <<<", clean_alias);
    let block = format!(
        "{begin}\nHost {alias}\n    HostName {host}\n    Port {port}\n    User {user}\n    IdentityFile \"{id}\"\n    IdentitiesOnly yes\n{end}\n",
        begin = marker_begin,
        alias = clean_alias,
        host = host.trim(),
        port = port,
        user = user.trim(),
        id = id_forward,
        end = marker_end
    );

    let new_content = if let (Some(s_idx), Some(e_idx)) =
        (existing.find(&marker_begin), existing.find(&marker_end))
    {
        if e_idx >= s_idx {
            let after_end = e_idx + marker_end.len();
            let tail = existing[after_end..].trim_start_matches(['\r', '\n']);
            format!("{}{}{}", &existing[..s_idx], block, tail)
        } else {
            format!("{}\n\n{}", existing.trim_end(), block)
        }
    } else if existing.trim().is_empty() {
        block
    } else {
        format!("{}\n\n{}", existing.trim_end(), block)
    };

    fs::write(&cfg_path, new_content)?;
    Ok(cfg_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_memory_ed25519_keypair_and_portable_zero_host_write() {
        let _guard = PORTABLE_KEY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_ephemeral_memory_keypair();
        // write_to_host_ssh = false 绝不写入 ~/.ssh/，直接返回纯内存 PEM + OpenSSH 公钥
        let (pubk, path_opt, pem_opt) = ensure_portable_or_local_keypair(false).unwrap();
        assert!(pubk.starts_with("ssh-ed25519 "));
        assert!(path_opt.is_none());
        let pem = pem_opt.expect("expected in-memory PEM");
        assert!(pem.contains("BEGIN OPENSSH PRIVATE KEY"));

        // 二次调用复用同一密钥对
        let (pubk2, path_opt2, pem_opt2) = ensure_portable_or_local_keypair(false).unwrap();
        assert_eq!(pubk, pubk2);
        assert!(path_opt2.is_none());
        assert_eq!(pem, pem_opt2.unwrap());

        // 校验纯内存 PEM 可被 russh 与 ssh_key 正确解析
        let _kp = load_keypair_from_pem(&pem, None).unwrap();
        let info = inspect_private_key_pem(&pem, None, "[vault:portable_ed25519]").unwrap();
        assert_eq!(info.algorithm, "ssh-ed25519");
        assert!(info.fingerprint_sha256.starts_with("SHA256:"));
        assert!(!info.is_encrypted);

        clear_ephemeral_memory_keypair();
    }

    #[test]
    fn test_portable_readonly_ssh_dir_zero_creation_and_sentinel_inspect() {
        let _guard = PORTABLE_KEY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_ephemeral_memory_keypair();
        let nonexistent_ssh = std::env::temp_dir()
            .join(format!("linit_no_create_ssh_{}", uuid::Uuid::new_v4().simple()))
            .join(".ssh");
        assert!(!nonexistent_ssh.exists());

        // 1. 生成纯内存便携密钥后扫描不存在的 .ssh 目录：绝不创建该目录，且哨兵条目置顶
        let (pubk, _, _) = ensure_portable_or_local_keypair(false).unwrap();
        let list = list_local_ssh_keys_in_dir(&nonexistent_ssh, true);
        assert!(
            !nonexistent_ssh.exists(),
            "list_local_ssh_keys_in_dir must NEVER create ~/.ssh directory!"
        );
        assert!(!list.is_empty());
        assert!(is_portable_key_sentinel(&list[0].path));

        // 2. inspect_local_private_key 识别便携哨兵并成功推导公钥与指纹
        let inspected = inspect_local_private_key(PORTABLE_MEMORY_KEY_SENTINEL, None).unwrap();
        assert_eq!(inspected.private_key_path, PORTABLE_MEMORY_KEY_SENTINEL);
        assert_eq!(inspected.algorithm, "ssh-ed25519");
        assert!(inspected.fingerprint_sha256.starts_with("SHA256:"));
        let pub_body = pubk.split_whitespace().nth(1).unwrap();
        assert!(inspected.public_key_openssh.contains(pub_body));

        clear_ephemeral_memory_keypair();
    }
}
