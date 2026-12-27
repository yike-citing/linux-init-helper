use crate::models::VaultStatus;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{Context, Result};
use pbkdf2::pbkdf2_hmac;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const VAULT_MAGIC: &[u8; 8] = b"LINITV01";
pub const VAULT_MAGIC_V2: &[u8; 8] = b"LINITV02";
pub const VAULT_AAD: &[u8] = b"LINIT-VAULT-V1";
pub const PBKDF2_ITERATIONS: u32 = 210_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const DEFAULT_AUTO_LOCK_SECS: u64 = 900; // 15 分钟无访问自动锁箱

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 8 + 4 + SALT_LEN + NONCE_LEN; // 40 bytes

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SavedHostSecrets {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub sudo_password: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
}

impl SavedHostSecrets {
    pub fn zeroize_secrets(&mut self) {
        if let Some(s) = &mut self.password {
            s.zeroize();
        }
        if let Some(s) = &mut self.sudo_password {
            s.zeroize();
        }
        if let Some(s) = &mut self.passphrase {
            s.zeroize();
        }
        self.password = None;
        self.sudo_password = None;
        self.passphrase = None;
    }

    pub fn is_empty(&self) -> bool {
        self.password.as_deref().unwrap_or("").is_empty()
            && self.sudo_password.as_deref().unwrap_or("").is_empty()
            && self.passphrase.as_deref().unwrap_or("").is_empty()
    }
}

impl Drop for SavedHostSecrets {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultPayload {
    #[serde(default)]
    pub host_secrets: HashMap<String, SavedHostSecrets>,
    #[serde(default)]
    pub portable_ed25519_pem: Option<String>,
    #[serde(default)]
    pub portable_ed25519_pub: Option<String>,
}

impl VaultPayload {
    pub fn zeroize_all(&mut self) {
        for (_, sec) in self.host_secrets.iter_mut() {
            sec.zeroize_secrets();
        }
        self.host_secrets.clear();
        if let Some(pem) = &mut self.portable_ed25519_pem {
            pem.zeroize();
        }
        if let Some(pubk) = &mut self.portable_ed25519_pub {
            pubk.zeroize();
        }
        self.portable_ed25519_pem = None;
        self.portable_ed25519_pub = None;
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

pub fn derive_key_pbkdf2(
    master_password: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(master_password.as_bytes(), salt, iterations, &mut *key);
    key
}

pub fn encrypt_vault_bytes(
    payload: &VaultPayload,
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<Vec<u8>> {
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        anyhow::bail!(
            "保险箱 PBKDF2 迭代轮数异常 ({})，允许范围 {}..={}",
            iterations,
            MIN_PBKDF2_ITERATIONS,
            MAX_PBKDF2_ITERATIONS
        );
    }
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload).context("序列化加密保险箱数据结构失败")?,
    );
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    // V2 构造完整 40B 文件头并直接作为 AES-256-GCM AAD 绑定防篡改
    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(VAULT_MAGIC_V2);
    header[8..12].copy_from_slice(&iterations.to_be_bytes());
    header[12..28].copy_from_slice(salt);
    header[28..40].copy_from_slice(&nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("初始化 AES-256-GCM 密钥失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM 加密保险箱失败"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_vault_bytes(
    raw: &[u8],
    master_password: &str,
) -> Result<(VaultPayload, Zeroizing<[u8; 32]>, [u8; SALT_LEN], u32)> {
    if raw.len() < HEADER_LEN + 16 {
        anyhow::bail!("保险箱文件格式损坏或长度不足");
    }
    let magic = &raw[0..8];
    let aad: &[u8] = if magic == VAULT_MAGIC_V2 {
        &raw[0..HEADER_LEN]
    } else if magic == VAULT_MAGIC {
        // 向后兼容旧版 LINITV01 保险箱文件
        VAULT_AAD
    } else {
        anyhow::bail!("保险箱文件头校验失败（非 LINITV01/LINITV02 格式）");
    };
    let iterations = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS {
        anyhow::bail!(
            "保险箱 PBKDF2 迭代轮数异常 ({})，允许范围 {}..={}，拒绝加载",
            iterations,
            MIN_PBKDF2_ITERATIONS,
            MAX_PBKDF2_ITERATIONS
        );
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&raw[12..28]);
    let nonce = Nonce::from_slice(&raw[28..40]);
    let ciphertext = &raw[40..];

    let key = derive_key_pbkdf2(master_password, &salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|_| anyhow::anyhow!("初始化 AES-256-GCM 解密器失败"))?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("主密码错误或保险箱文件已被篡改"))?,
    );

    let payload: VaultPayload = serde_json::from_slice(plaintext.as_slice())
        .context("保险箱已解密但内容 JSON 结构损坏")?;
    Ok((payload, key, salt, iterations))
}

fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("enc.tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)
            .with_context(|| format!("创建临时保险箱文件失败: {}", tmp.display()))?;
        f.write_all(data)
            .with_context(|| format!("写入临时保险箱文件失败: {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("刷盘临时保险箱文件失败: {}", tmp.display()))?;
    }
    // 严禁先 remove_file(path) 造成崩溃丢数据窗口；遇到杀软短暂占用时退避重试 rename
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
        "原子替换保险箱文件失败 ({} -> {}): {}",
        tmp.display(),
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// 可独立实例化的运行时保险箱状态（全局单例与单元测试共用）
pub struct VaultRuntimeState {
    unlocked: bool,
    key: Option<Zeroizing<[u8; 32]>>,
    salt: Option<[u8; SALT_LEN]>,
    iterations: u32,
    payload: VaultPayload,
    last_access: Option<Instant>,
    auto_lock_secs: u64,
}

impl Default for VaultRuntimeState {
    fn default() -> Self {
        Self {
            unlocked: false,
            key: None,
            salt: None,
            iterations: PBKDF2_ITERATIONS,
            payload: VaultPayload::default(),
            last_access: None,
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
        }
    }
}

impl VaultRuntimeState {
    pub fn lock(&mut self) {
        self.unlocked = false;
        self.key = None; // Zeroizing<[u8; 32]> 在 drop 时自动清零
        self.salt = None;
        self.payload.zeroize_all();
        self.last_access = None;
    }

    pub fn enforce_auto_lock(&mut self) -> bool {
        if !self.unlocked || self.auto_lock_secs == 0 {
            return false;
        }
        if let Some(ts) = self.last_access {
            if ts.elapsed() >= Duration::from_secs(self.auto_lock_secs) {
                self.lock();
                return true;
            }
        }
        false
    }

    fn touch(&mut self) {
        self.last_access = Some(Instant::now());
    }

    pub fn status(&mut self, path: &Path, is_portable: bool) -> VaultStatus {
        self.enforce_auto_lock();
        let portable_key_ready = self.unlocked
            && self
                .payload
                .portable_ed25519_pem
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
        VaultStatus {
            is_portable,
            vault_exists: path.is_file(),
            unlocked: self.unlocked,
            portable_key_ready,
            auto_lock_secs: self.auto_lock_secs,
        }
    }

    pub fn init_or_unlock(
        &mut self,
        path: &Path,
        is_portable: bool,
        master_password: &str,
    ) -> Result<VaultStatus> {
        if master_password.is_empty() {
            anyhow::bail!("保险箱主密码不能为空");
        }
        if path.is_file() {
            let raw = fs::read(path)
                .with_context(|| format!("读取加密保险箱失败: {}", path.display()))?;
            let (payload, key, salt, iterations) = decrypt_vault_bytes(&raw, master_password)?;
            self.payload.zeroize_all();
            self.payload = payload;
            self.key = Some(key);
            self.salt = Some(salt);
            self.iterations = iterations;
            self.unlocked = true;
            self.touch();
            Ok(self.status(path, is_portable))
        } else {
            let mut salt = [0u8; SALT_LEN];
            OsRng.fill_bytes(&mut salt);
            let iterations = self.iterations.max(MIN_PBKDF2_ITERATIONS);
            let key = derive_key_pbkdf2(master_password, &salt, iterations);
            let empty_payload = VaultPayload::default();
            let encrypted = encrypt_vault_bytes(&empty_payload, &key, &salt, iterations)?;
            atomic_write_file(path, &encrypted)?;

            self.payload.zeroize_all();
            self.payload = empty_payload;
            self.key = Some(key);
            self.salt = Some(salt);
            self.iterations = iterations;
            self.unlocked = true;
            self.touch();
            Ok(self.status(path, is_portable))
        }
    }

    pub fn persist(&mut self, path: &Path) -> Result<()> {
        self.enforce_auto_lock();
        if !self.unlocked {
            anyhow::bail!("加密保险箱处于锁定状态，请先输入主密码解锁");
        }
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("保险箱内存密钥缺失"))?;
        let salt = self
            .salt
            .ok_or_else(|| anyhow::anyhow!("保险箱盐值缺失"))?;
        let encrypted = encrypt_vault_bytes(&self.payload, key, &salt, self.iterations)?;
        atomic_write_file(path, &encrypted)?;
        self.touch();
        Ok(())
    }

    pub fn change_master_password(
        &mut self,
        path: &Path,
        is_portable: bool,
        old_password: &str,
        new_password: &str,
    ) -> Result<VaultStatus> {
        if new_password.is_empty() {
            anyhow::bail!("新主密码不能为空");
        }
        if !path.is_file() {
            anyhow::bail!("保险箱尚未初始化，请先创建并解锁保险箱");
        }
        // 强制校验旧密码（重新解密磁盘文件验证，防绕过）
        let raw = fs::read(path)
            .with_context(|| format!("读取加密保险箱失败: {}", path.display()))?;
        let (disk_payload, _, _, _) = decrypt_vault_bytes(&raw, old_password)?;

        // 若当前已解锁，以内存最新态为准，否则使用磁盘刚解密的状态
        let payload_to_save = if self.unlocked && !self.enforce_auto_lock() {
            self.payload.clone()
        } else {
            disk_payload
        };

        let mut new_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut new_salt);
        let iterations = PBKDF2_ITERATIONS;
        let new_key = derive_key_pbkdf2(new_password, &new_salt, iterations);
        let encrypted = encrypt_vault_bytes(&payload_to_save, &new_key, &new_salt, iterations)?;
        atomic_write_file(path, &encrypted)?;

        self.payload.zeroize_all();
        self.payload = payload_to_save;
        self.key = Some(new_key);
        self.salt = Some(new_salt);
        self.iterations = iterations;
        self.unlocked = true;
        self.touch();
        Ok(self.status(path, is_portable))
    }

    pub fn set_host_secrets(
        &mut self,
        path: &Path,
        profile_id: &str,
        password: Option<&str>,
        sudo_password: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<()> {
        self.enforce_auto_lock();
        if !self.unlocked {
            anyhow::bail!("加密保险箱未解锁，无法保存加密凭据");
        }
        let sec = SavedHostSecrets {
            password: password.filter(|s| !s.is_empty()).map(|s| s.to_string()),
            sudo_password: sudo_password
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            passphrase: passphrase.filter(|s| !s.is_empty()).map(|s| s.to_string()),
        };
        if sec.is_empty() {
            if let Some(mut old) = self.payload.host_secrets.remove(profile_id) {
                old.zeroize_secrets();
            }
        } else if let Some(mut old) = self
            .payload
            .host_secrets
            .insert(profile_id.to_string(), sec)
        {
            old.zeroize_secrets();
        }
        self.persist(path)
    }

    pub fn get_host_secrets(&mut self, profile_id: &str) -> Result<Option<SavedHostSecrets>> {
        self.enforce_auto_lock();
        if !self.unlocked {
            anyhow::bail!("加密保险箱未解锁");
        }
        self.touch();
        Ok(self.payload.host_secrets.get(profile_id).cloned())
    }

    pub fn delete_host_secrets(&mut self, path: &Path, profile_id: &str) -> Result<()> {
        self.enforce_auto_lock();
        if !self.unlocked {
            anyhow::bail!("加密保险箱未解锁");
        }
        if let Some(mut old) = self.payload.host_secrets.remove(profile_id) {
            old.zeroize_secrets();
            self.persist(path)?;
        } else {
            self.touch();
        }
        Ok(())
    }

    pub fn get_portable_ed25519_keypair(&mut self) -> Result<Option<(String, String)>> {
        self.enforce_auto_lock();
        if !self.unlocked {
            anyhow::bail!("加密保险箱未解锁");
        }
        self.touch();
        match (
            &self.payload.portable_ed25519_pem,
            &self.payload.portable_ed25519_pub,
        ) {
            (Some(pem), Some(pubk)) if !pem.trim().is_empty() && !pubk.trim().is_empty() => {
                Ok(Some((pem.clone(), pubk.clone())))
            }
            _ => Ok(None),
        }
    }

    pub fn set_portable_ed25519_keypair(
        &mut self,
        path: &Path,
        pem: &str,
        pub_openssh: &str,
    ) -> Result<()> {
        self.enforce_auto_lock();
        if !self.unlocked {
            anyhow::bail!("加密保险箱未解锁，无法写入便携私钥");
        }
        if let Some(old_pem) = &mut self.payload.portable_ed25519_pem {
            old_pem.zeroize();
        }
        self.payload.portable_ed25519_pem = Some(pem.to_string());
        self.payload.portable_ed25519_pub = Some(pub_openssh.trim().to_string());
        self.persist(path)
    }
}

static GLOBAL_VAULT: OnceLock<Mutex<VaultRuntimeState>> = OnceLock::new();

fn global_vault() -> &'static Mutex<VaultRuntimeState> {
    GLOBAL_VAULT.get_or_init(|| Mutex::new(VaultRuntimeState::default()))
}

pub fn vault_file_path() -> Result<PathBuf> {
    Ok(crate::storage::app_data_dir()?.join("vault.enc"))
}

pub fn get_vault_status() -> VaultStatus {
    let is_portable = crate::storage::is_portable_mode();
    let path = vault_file_path().unwrap_or_else(|_| PathBuf::from("vault.enc"));
    let Ok(mut guard) = global_vault().lock() else {
        return VaultStatus {
            is_portable,
            vault_exists: path.is_file(),
            unlocked: false,
            portable_key_ready: false,
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
        };
    };
    guard.status(&path, is_portable)
}

pub fn is_vault_unlocked() -> bool {
    let Ok(mut guard) = global_vault().lock() else {
        return false;
    };
    guard.enforce_auto_lock();
    guard.unlocked
}

/// 供后台定时任务主动触发空闲自动锁箱；若本次触发了从“已解锁”转为“已锁定”返回 `true`
pub fn enforce_auto_lock() -> bool {
    let Ok(mut guard) = global_vault().lock() else {
        return false;
    };
    guard.enforce_auto_lock()
}

pub fn init_or_unlock_vault(master_password: &str) -> Result<VaultStatus> {
    let is_portable = crate::storage::is_portable_mode();
    let path = vault_file_path()?;
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.init_or_unlock(&path, is_portable, master_password)
}

pub fn lock_vault() -> VaultStatus {
    let is_portable = crate::storage::is_portable_mode();
    let path = vault_file_path().unwrap_or_else(|_| PathBuf::from("vault.enc"));
    let Ok(mut guard) = global_vault().lock() else {
        return VaultStatus {
            is_portable,
            vault_exists: path.is_file(),
            unlocked: false,
            portable_key_ready: false,
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
        };
    };
    guard.lock();
    guard.status(&path, is_portable)
}

pub fn change_vault_master_password(old_password: &str, new_password: &str) -> Result<VaultStatus> {
    let is_portable = crate::storage::is_portable_mode();
    let path = vault_file_path()?;
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.change_master_password(&path, is_portable, old_password, new_password)
}

pub fn set_host_secrets(
    profile_id: &str,
    password: Option<&str>,
    sudo_password: Option<&str>,
    passphrase: Option<&str>,
) -> Result<()> {
    let path = vault_file_path()?;
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.set_host_secrets(&path, profile_id, password, sudo_password, passphrase)
}

pub fn get_host_secrets(profile_id: &str) -> Result<Option<SavedHostSecrets>> {
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.get_host_secrets(profile_id)
}

pub fn delete_host_secrets(profile_id: &str) -> Result<()> {
    let path = vault_file_path()?;
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.delete_host_secrets(&path, profile_id)
}

pub fn get_portable_ed25519_keypair() -> Result<Option<(String, String)>> {
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.get_portable_ed25519_keypair()
}

pub fn set_portable_ed25519_keypair(pem: &str, pub_openssh: &str) -> Result<()> {
    let path = vault_file_path()?;
    let mut guard = global_vault()
        .lock()
        .map_err(|_| anyhow::anyhow!("获取保险箱状态锁失败"))?;
    guard.set_portable_ed25519_keypair(&path, pem, pub_openssh)
}

pub fn set_auto_lock_secs(secs: u64) {
    if let Ok(mut guard) = global_vault().lock() {
        guard.auto_lock_secs = secs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "linit_vault_test_{}_{}",
            tag,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("vault.enc")
    }

    #[test]
    fn test_vault_roundtrip_wrong_password_and_tamper_detection() {
        let path = temp_vault_path("roundtrip");
        let mut st = VaultRuntimeState::default();
        assert_eq!(st.iterations, 210_000);

        // 1. 初始化并写入凭据与便携私钥
        let s1 = st.init_or_unlock(&path, true, "Master@2026!").unwrap();
        assert!(s1.vault_exists);
        assert!(s1.unlocked);
        assert!(!s1.portable_key_ready);

        st.set_host_secrets(&path, "root:10.0.0.5:22", Some("SuperSecret!"), Some("SudoSec!"), None)
            .unwrap();
        st.set_portable_ed25519_keypair(
            &path,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTPEM\n-----END OPENSSH PRIVATE KEY-----\n",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest portable@usb",
        )
        .unwrap();

        let s2 = st.status(&path, true);
        assert!(s2.portable_key_ready);

        // 确认磁盘文件不含任何明文秘密
        let raw_bytes = fs::read(&path).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_lossy.contains("SuperSecret!"));
        assert!(!raw_lossy.contains("SudoSec!"));
        assert!(!raw_lossy.contains("TESTPEM"));

        // 2. 锁定后内存彻底清空
        st.lock();
        assert!(!st.unlocked);
        assert!(st.get_host_secrets("root:10.0.0.5:22").is_err());

        // 3. 错密拒绝
        let bad = st.init_or_unlock(&path, true, "WrongPassword");
        assert!(bad.is_err());
        assert!(!st.unlocked);

        // 4. 正确密码重新解锁并还原全部数据
        let s3 = st.init_or_unlock(&path, true, "Master@2026!").unwrap();
        assert!(s3.unlocked);
        assert!(s3.portable_key_ready);
        let sec = st.get_host_secrets("root:10.0.0.5:22").unwrap().unwrap();
        assert_eq!(sec.password.as_deref(), Some("SuperSecret!"));
        assert_eq!(sec.sudo_password.as_deref(), Some("SudoSec!"));
        let (pem, pubk) = st.get_portable_ed25519_keypair().unwrap().unwrap();
        assert!(pem.contains("TESTPEM"));
        assert!(pubk.contains("portable@usb"));

        // 5. 篡改密文任意 1 bit 必须被 AES-GCM AAD/Tag 拒绝
        let mut tampered = fs::read(&path).unwrap();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert!(decrypt_vault_bytes(&tampered, "Master@2026!").is_err());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_vault_change_master_password_and_auto_lock() {
        let path = temp_vault_path("chpwd_autolock");
        let mut st = VaultRuntimeState {
            iterations: MIN_PBKDF2_ITERATIONS,
            auto_lock_secs: 2,
            ..Default::default()
        };

        st.init_or_unlock(&path, true, "OldPass#1").unwrap();
        st.set_host_secrets(&path, "admin:192.168.1.9:22", Some("HostPwd"), None, None)
            .unwrap();

        // 修改主密码：旧密码错误被拒
        assert!(st
            .change_master_password(&path, true, "WrongOld", "NewPass#2")
            .is_err());

        // 正确修改主密码
        let s = st
            .change_master_password(&path, true, "OldPass#1", "NewPass#2")
            .unwrap();
        assert!(s.unlocked);

        // 旧密码无法再解密，新密码可正常解密
        st.lock();
        assert!(st.init_or_unlock(&path, true, "OldPass#1").is_err());
        st.init_or_unlock(&path, true, "NewPass#2").unwrap();
        let sec = st.get_host_secrets("admin:192.168.1.9:22").unwrap().unwrap();
        assert_eq!(sec.password.as_deref(), Some("HostPwd"));

        // 模拟超过 auto_lock_secs 无访问 -> 自动锁箱并清零内存
        st.last_access = Some(Instant::now() - Duration::from_secs(5));
        let locked_status = st.status(&path, true);
        assert!(!locked_status.unlocked);
        assert!(!locked_status.portable_key_ready);
        assert!(st.get_host_secrets("admin:192.168.1.9:22").is_err());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_vault_pbkdf2_iteration_bounds_header_aad_and_v1_compat() {
        let mut payload = VaultPayload::default();
        payload.host_secrets.insert(
            "root:10.0.0.1:22".to_string(),
            SavedHostSecrets {
                password: Some("P@ss123".to_string()),
                sudo_password: None,
                passphrase: None,
            },
        );
        let salt = [0x42u8; SALT_LEN];
        let key = derive_key_pbkdf2("MasterPwd!", &salt, MIN_PBKDF2_ITERATIONS);

        // 1. V2 加密与头部 AAD 篡改拦截（修改 iterations / salt / magic 均被拒绝）
        let enc_v2 = encrypt_vault_bytes(&payload, &key, &salt, MIN_PBKDF2_ITERATIONS).unwrap();
        assert_eq!(&enc_v2[0..8], VAULT_MAGIC_V2);
        let (dec_v2, _, _, iters) = decrypt_vault_bytes(&enc_v2, "MasterPwd!").unwrap();
        assert_eq!(iters, MIN_PBKDF2_ITERATIONS);
        assert_eq!(
            dec_v2.host_secrets["root:10.0.0.1:22"].password.as_deref(),
            Some("P@ss123")
        );

        let mut hdr_tampered = enc_v2.clone();
        hdr_tampered[12] ^= 0x01; // 篡改 salt 首字节
        assert!(decrypt_vault_bytes(&hdr_tampered, "MasterPwd!").is_err());

        // 2. PBKDF2 迭代轮数超上限（防 DoS）与低于下限均立即拒绝
        let mut dos_blob = enc_v2.clone();
        dos_blob[8..12].copy_from_slice(&(MAX_PBKDF2_ITERATIONS + 1).to_be_bytes());
        let dos_err = decrypt_vault_bytes(&dos_blob, "MasterPwd!").unwrap_err();
        assert!(dos_err.to_string().contains("迭代轮数异常"));

        let mut huge_dos = enc_v2.clone();
        huge_dos[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decrypt_vault_bytes(&huge_dos, "MasterPwd!").is_err());

        let mut weak_blob = enc_v2.clone();
        weak_blob[8..12].copy_from_slice(&(MIN_PBKDF2_ITERATIONS - 1).to_be_bytes());
        assert!(decrypt_vault_bytes(&weak_blob, "MasterPwd!").is_err());

        assert!(encrypt_vault_bytes(&payload, &key, &salt, MAX_PBKDF2_ITERATIONS + 1).is_err());

        // 3. 向后兼容读取旧版 LINITV01 文件格式
        let plaintext = serde_json::to_vec(&payload).unwrap();
        let nonce_bytes = [0x11u8; NONCE_LEN];
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: VAULT_AAD,
                },
            )
            .unwrap();
        let mut legacy_v1 = Vec::new();
        legacy_v1.extend_from_slice(VAULT_MAGIC);
        legacy_v1.extend_from_slice(&MIN_PBKDF2_ITERATIONS.to_be_bytes());
        legacy_v1.extend_from_slice(&salt);
        legacy_v1.extend_from_slice(&nonce_bytes);
        legacy_v1.extend_from_slice(&ct);
        let (dec_v1, _, _, _) = decrypt_vault_bytes(&legacy_v1, "MasterPwd!").unwrap();
        assert_eq!(
            dec_v1.host_secrets["root:10.0.0.1:22"].password.as_deref(),
            Some("P@ss123")
        );
    }
}
