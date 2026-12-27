use crate::models::{LocalKeyInspectResult, SshKeySetupReq, SshKeySetupResult};
use crate::ops::shell_util::{sh_quote, validate_linux_username};
use crate::ssh::{
    emit_log,
    keys::{
        ensure_portable_or_local_keypair, generate_local_ssh_keypair, inspect_local_private_key,
        inspect_private_key_pem, is_portable_key_sentinel, portable_key_sentinel_label,
        try_load_portable_private_key_pem, upsert_local_ssh_config_entry,
    },
    verify_independent_private_key_login, verify_independent_private_key_pem_login,
    ActiveSshSession, CancelHandle, DEFAULT_EXEC_TIMEOUT_SECS,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::fs;

/// 严格校验单行 OpenSSH 公钥：拒绝 `\n`/`\r`/`\0` 及控制字符，校验首段为合法 SSH 公钥类型前缀（封堵多行 `command=` 注入）
pub fn validate_openssh_pubkey_line(raw: &str) -> Result<(&str, &str), String> {
    if raw.contains(['\n', '\r', '\0']) {
        return Err("安全拦截：OpenSSH 公钥仅允许单行内容，禁止包含换行符或空字节".to_string());
    }
    let pub_line = raw.trim();
    if pub_line.chars().any(|c| c.is_control()) {
        return Err("安全拦截：OpenSSH 公钥包含非法控制字符".to_string());
    }
    let key_parts: Vec<&str> = pub_line.split_whitespace().collect();
    if key_parts.len() < 2 {
        return Err("无效的 OpenSSH 公钥内容".to_string());
    }
    let key_type = key_parts[0];
    let valid_type = matches!(key_type, "ssh-ed25519" | "ssh-rsa")
        || key_type.starts_with("ecdsa-sha2-")
        || key_type.starts_with("sk-");
    if !valid_type {
        return Err(format!(
            "安全拦截：非法的 OpenSSH 公钥类型前缀 '{}'（仅允许 ssh-ed25519/ssh-rsa/ecdsa-sha2-*/sk-*）",
            key_type
        ));
    }
    Ok((pub_line, key_parts[1]))
}

/// 严格白名单校验外发私钥文件名：`^[A-Za-z0-9._-]+$`，禁空、禁 `..`、禁前导 `-`
fn validate_outbound_private_key_filename(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return Err("外发私钥文件名不能为空且长度不得超过 128 个字符".to_string());
    }
    if s.starts_with('-') || s == "." || s == ".." || s.contains("..") {
        return Err(format!(
            "安全拦截：外发私钥文件名禁止前导 '-' 或包含 '..': '{}'",
            raw
        ));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "安全拦截：外发私钥文件名仅允许 [A-Za-z0-9._-] 字符: '{}'",
            raw
        ));
    }
    Ok(s.to_string())
}

/// 生成将公钥部署到远端目标用户 `~/.ssh/authorized_keys`（及可选上传私钥、开启 PubkeyAuthentication）的脚本
pub fn build_deploy_pubkey_script(
    target_user: &str,
    public_key_openssh: &str,
    overwrite_authorized_keys: bool,
    outbound_private_key: Option<(&str, &str)>, // (filename, content)
) -> Result<String, String> {
    if target_user != "root" {
        validate_linux_username(target_user)?;
    }
    let u_q = sh_quote(target_user);
    let (pub_line, key_blob) = validate_openssh_pubkey_line(public_key_openssh)?;
    let key_blob_q = sh_quote(key_blob);
    let pub_b64 = B64.encode(format!("{}\n", pub_line).as_bytes());

    let write_auth_block = if overwrite_authorized_keys {
        format!(
            "printf '%s' '{b64}' | base64 -d > \"$SSH_DIR/authorized_keys\"",
            b64 = pub_b64
        )
    } else {
        format!(
            "touch \"$SSH_DIR/authorized_keys\"\n\
if ! grep -Fq {blob} \"$SSH_DIR/authorized_keys\" 2>/dev/null; then\n\
  [ -s \"$SSH_DIR/authorized_keys\" ] && [ \"$(tail -c1 \"$SSH_DIR/authorized_keys\" | wc -l)\" -eq 0 ] && echo '' >> \"$SSH_DIR/authorized_keys\" || true\n\
  printf '%s' '{b64}' | base64 -d >> \"$SSH_DIR/authorized_keys\"\n\
fi",
            blob = key_blob_q,
            b64 = pub_b64
        )
    };

    let outbound_block = if let Some((fname, priv_content)) = outbound_private_key {
        let fname_safe = validate_outbound_private_key_filename(fname)?;
        let priv_b64 = B64.encode(priv_content.as_bytes());
        let fn_q = sh_quote(&fname_safe);
        let fn_pub_q = sh_quote(&format!("{}.pub", fname_safe));
        format!(
            "\nOUT_PRIV=\"$SSH_DIR/\"{fn_q}\n\
OUT_PUB=\"$SSH_DIR/\"{fn_pub_q}\n\
printf '%s' '{priv_b64}' | base64 -d > \"$OUT_PRIV\"\n\
printf '%s' '{pub_b64}' | base64 -d > \"$OUT_PUB\"\n\
chmod 600 \"$OUT_PRIV\"\n\
chmod 644 \"$OUT_PUB\"",
            priv_b64 = priv_b64,
            pub_b64 = pub_b64,
            fn_q = fn_q,
            fn_pub_q = fn_pub_q
        )
    } else {
        String::new()
    };

    let dropbear_block = if target_user == "root" {
        if overwrite_authorized_keys {
            format!(
                "\nif [ -d /etc/dropbear ]; then\n  printf '%s' '{b64}' | base64 -d > /etc/dropbear/authorized_keys\n  chmod 600 /etc/dropbear/authorized_keys\n  chown root:root /etc/dropbear/authorized_keys 2>/dev/null || true\nfi",
                b64 = pub_b64
            )
        } else {
            format!(
                "\nif [ -d /etc/dropbear ]; then\n  touch /etc/dropbear/authorized_keys\n  if ! grep -Fq {blob} /etc/dropbear/authorized_keys 2>/dev/null; then\n    printf '%s' '{b64}' | base64 -d >> /etc/dropbear/authorized_keys\n  fi\n  chmod 600 /etc/dropbear/authorized_keys\n  chown root:root /etc/dropbear/authorized_keys 2>/dev/null || true\nfi",
                blob = key_blob_q,
                b64 = pub_b64
            )
        }
    } else {
        String::new()
    };

    let script = format!(
        "set -e\n\
TARGET_USER={u}\n\
HOME_DIR=$(awk -F: -v u=\"$TARGET_USER\" '$1==u {{print $6; exit}}' /etc/passwd)\n\
if [ -z \"$HOME_DIR\" ]; then echo \"ERROR: 无法找到目标用户 $TARGET_USER 的主目录\" >&2; exit 1; fi\n\
PRIM_GRP=$(id -gn \"$TARGET_USER\")\n\
SSH_DIR=\"$HOME_DIR/.ssh\"\n\
mkdir -p \"$SSH_DIR\"\n\
{write_auth}\n\
chmod 700 \"$SSH_DIR\"\n\
chmod 600 \"$SSH_DIR/authorized_keys\"{outbound}\n\
chown -R \"$TARGET_USER:$PRIM_GRP\" \"$SSH_DIR\"{dropbear}\n\
if command -v restorecon >/dev/null 2>&1; then restorecon -Rv \"$SSH_DIR\" >/dev/null 2>&1 || true; fi\n\
# 确保 OpenSSH 开启了 PubkeyAuthentication（支持 = 与空白分隔，完整备份并校验）\n\
if [ -f /etc/ssh/sshd_config ] && grep -Eqi '^[[:space:]]*PubkeyAuthentication([[:space:]]|=)+no\\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then\n\
  [ ! -f /etc/ssh/sshd_config.initbackup.orig ] && cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.initbackup.orig || true\n\
  sed -i -E 's/^[[:space:]]*PubkeyAuthentication([[:space:]]|=)+no\\b/PubkeyAuthentication yes/gi' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n\
  if sshd -t 2>/dev/null; then\n\
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || rc-service sshd reload 2>/dev/null || /etc/init.d/sshd reload 2>/dev/null || /etc/init.d/S50sshd reload 2>/dev/null || true\n\
  fi\n\
fi\n\
echo \"公钥已成功部署至 $SSH_DIR/authorized_keys\"",
        u = u_q,
        write_auth = write_auth_block,
        outbound = outbound_block,
        dropbear = dropbear_block
    );

    Ok(script)
}

/// 生成关闭 SSH 密码登录与设置 PermitRootLogin 的安全加固脚本：
/// - 完整备份 `/etc/ssh/sshd_config` 与 `/etc/ssh/sshd_config.d/` 目录快照，`sshd -t` 失败原子还原；
/// - 正则同时兼容 `=` 与空白分隔符；
/// - 遵循 OpenSSH 首匹配原则：有 `Include` 目录时写 `00-linux-init-hardening.conf`，无 `Include` 时**插入文件顶部（任何 Match 块之前）**而非追加末尾；
/// - 统一覆盖 `PasswordAuthentication`、`KbdInteractiveAuthentication`、`ChallengeResponseAuthentication`。
pub fn build_sshd_hardening_script(
    disable_password_login: bool,
    permit_root_login: &str,
) -> String {
    let mut base_rules = vec!["PubkeyAuthentication yes".to_string()];
    if disable_password_login {
        base_rules.push("PasswordAuthentication no".to_string());
    }
    let root_policy = permit_root_login.trim();
    if matches!(root_policy, "yes" | "no" | "prohibit-password") {
        base_rules.push(format!("PermitRootLogin {}", root_policy));
    }

    let mut sed_cleanup = String::new();
    if disable_password_login {
        sed_cleanup.push_str(
            "  sed -i -E 's/^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)([[:space:]]|=)+.*/# [init-tool overridden] &/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n",
        );
    }
    if matches!(root_policy, "yes" | "no" | "prohibit-password") {
        sed_cleanup.push_str(
            "  sed -i -E 's/^[[:space:]]*PermitRootLogin([[:space:]]|=)+.*/# [init-tool overridden] &/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n",
        );
    }

    let conf_body = base_rules.join("\n");
    let conf_b64 = B64.encode(conf_body.as_bytes());
    let extra_kbd_lines = if disable_password_login {
        "  if sshd -T 2>/dev/null | grep -qi '^kbdinteractiveauthentication '; then\n\
    printf 'KbdInteractiveAuthentication no\\n' >> \"$MANAGED_TMP\"\n\
  fi\n\
  if sshd -T 2>/dev/null | grep -qi '^challengeresponseauthentication '; then\n\
    printf 'ChallengeResponseAuthentication no\\n' >> \"$MANAGED_TMP\"\n\
  fi"
    } else {
        "  true"
    };

    let dropbear_harden = if disable_password_login {
        "if [ -f /etc/config/dropbear ] && command -v uci >/dev/null 2>&1; then\n\
  uci set dropbear.@dropbear[0].PasswordAuth='off'\n\
  uci set dropbear.@dropbear[0].RootPasswordAuth='off'\n\
  uci commit dropbear\n\
  /etc/init.d/dropbear reload 2>/dev/null || /etc/init.d/dropbear restart\n\
  echo 'Dropbear (OpenWrt) 已关闭密码登录'\n\
elif command -v dropbear >/dev/null 2>&1; then\n\
  mkdir -p /etc/default\n\
  touch /etc/default/dropbear\n\
  sed -i '/DROPBEAR_EXTRA_ARGS/d' /etc/default/dropbear\n\
  echo 'DROPBEAR_EXTRA_ARGS=\"-s\"' >> /etc/default/dropbear\n\
  /etc/init.d/dropbear restart 2>/dev/null || /etc/init.d/S50dropbear restart 2>/dev/null || true\n\
  echo 'Dropbear 已写入禁用密码登录参数 (-s) 并尝试重载'\n\
fi"
    } else {
        "echo 'Dropbear 无需变更密码登录状态'"
    };

    format!(
        "set -e\n\
if [ -f /etc/ssh/sshd_config ] && command -v sshd >/dev/null 2>&1; then\n\
  # 完整快照备份 /etc/ssh/sshd_config 与 /etc/ssh/sshd_config.d/ 目录\n\
  [ ! -f /etc/ssh/sshd_config.initbackup.orig ] && cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.initbackup.orig || true\n\
  if [ ! -d /etc/ssh/sshd_config.d.initbackup.orig ] && [ -d /etc/ssh/sshd_config.d ]; then\n\
    cp -a /etc/ssh/sshd_config.d /etc/ssh/sshd_config.d.initbackup.orig 2>/dev/null || true\n\
  fi\n\
  SNAP_DIR=\"/etc/ssh/.initbackup_tx\"\n\
  rm -rf \"$SNAP_DIR\" && mkdir -p \"$SNAP_DIR\"\n\
  cp -a /etc/ssh/sshd_config \"$SNAP_DIR/sshd_config\"\n\
  if [ -d /etc/ssh/sshd_config.d ]; then\n\
    cp -a /etc/ssh/sshd_config.d \"$SNAP_DIR/sshd_config.d\"\n\
  fi\n\
  MANAGED_TMP=\"/tmp/.linux_init_sshd_block_$$\"\n\
  printf '# >>> LinuxInitTool SSH Hardening >>>\\n' > \"$MANAGED_TMP\"\n\
  printf '%s' '{b64}' | base64 -d >> \"$MANAGED_TMP\"\n\
  printf '\\n' >> \"$MANAGED_TMP\"\n\
{kbd_blk}\n\
  printf '# <<< LinuxInitTool SSH Hardening <<<\\n' >> \"$MANAGED_TMP\"\n\
  # 先剥离历史由本工具插入的顶部块与旧 drop-in\n\
  rm -f /etc/ssh/sshd_config.d/00-linux-init-hardening.conf 2>/dev/null || true\n\
  sed -i '/^# >>> LinuxInitTool SSH Hardening >>>$/,/^# <<< LinuxInitTool SSH Hardening <<<$/d' /etc/ssh/sshd_config\n\
{sed_clean}\
  if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config 2>/dev/null; then\n\
    cp -f \"$MANAGED_TMP\" /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
    chmod 600 /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
  else\n\
    # OpenSSH 首匹配原则：插在主配置文件最顶部（任何 Match 块之前）！\n\
    cat \"$MANAGED_TMP\" /etc/ssh/sshd_config > /etc/ssh/sshd_config.inittmp.$$\n\
    chmod --reference=/etc/ssh/sshd_config /etc/ssh/sshd_config.inittmp.$$ 2>/dev/null || chmod 600 /etc/ssh/sshd_config.inittmp.$$\n\
    mv -f /etc/ssh/sshd_config.inittmp.$$ /etc/ssh/sshd_config\n\
  fi\n\
  rm -f \"$MANAGED_TMP\"\n\
  if ! sshd -t; then\n\
    echo 'ERROR: sshd -t 语法校验未通过，正在完整还原 sshd_config 与 sshd_config.d 快照！' >&2\n\
    cp -af \"$SNAP_DIR/sshd_config\" /etc/ssh/sshd_config\n\
    if [ -d \"$SNAP_DIR/sshd_config.d\" ]; then\n\
      rm -rf /etc/ssh/sshd_config.d\n\
      cp -a \"$SNAP_DIR/sshd_config.d\" /etc/ssh/sshd_config.d\n\
    else\n\
      rm -f /etc/ssh/sshd_config.d/00-linux-init-hardening.conf 2>/dev/null || true\n\
    fi\n\
    rm -rf \"$SNAP_DIR\"\n\
    exit 1\n\
  fi\n\
  rm -rf \"$SNAP_DIR\"\n\
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || rc-service sshd reload 2>/dev/null || /etc/init.d/sshd reload 2>/dev/null || /etc/init.d/S50sshd reload 2>/dev/null\n\
  echo 'SSH 安全策略已更新并平滑重载生效'\n\
else\n\
  {db_harden}\n\
fi",
        sed_clean = sed_cleanup,
        b64 = conf_b64,
        kbd_blk = extra_kbd_lines,
        db_harden = dropbear_harden
    )
}

/// 生成一键重新开启密码登录的脚本：
/// 统一恢复 `PasswordAuthentication`、`KbdInteractiveAuthentication`、`ChallengeResponseAuthentication`，
/// 遵循首匹配原则插于顶部/00-drop-in，完整快照备份并在 `sshd -t` 失败时原子回滚。
pub fn build_enable_password_login_script() -> String {
    let conf_body = "PubkeyAuthentication yes\nPasswordAuthentication yes";
    let conf_b64 = B64.encode(conf_body.as_bytes());
    format!(
        "set -e\n\
if [ -f /etc/ssh/sshd_config ] && command -v sshd >/dev/null 2>&1; then\n\
  SNAP_DIR=\"/etc/ssh/.initbackup_tx\"\n\
  rm -rf \"$SNAP_DIR\" && mkdir -p \"$SNAP_DIR\"\n\
  cp -a /etc/ssh/sshd_config \"$SNAP_DIR/sshd_config\"\n\
  if [ -d /etc/ssh/sshd_config.d ]; then\n\
    cp -a /etc/ssh/sshd_config.d \"$SNAP_DIR/sshd_config.d\"\n\
  fi\n\
  MANAGED_TMP=\"/tmp/.linux_init_sshd_en_$$\"\n\
  printf '# >>> LinuxInitTool SSH Hardening >>>\\n' > \"$MANAGED_TMP\"\n\
  printf '%s' '{b64}' | base64 -d >> \"$MANAGED_TMP\"\n\
  printf '\\n' >> \"$MANAGED_TMP\"\n\
  if sshd -T 2>/dev/null | grep -qi '^kbdinteractiveauthentication '; then\n\
    printf 'KbdInteractiveAuthentication yes\\n' >> \"$MANAGED_TMP\"\n\
  fi\n\
  if sshd -T 2>/dev/null | grep -qi '^challengeresponseauthentication '; then\n\
    printf 'ChallengeResponseAuthentication yes\\n' >> \"$MANAGED_TMP\"\n\
  fi\n\
  printf '# <<< LinuxInitTool SSH Hardening <<<\\n' >> \"$MANAGED_TMP\"\n\
  rm -f /etc/ssh/sshd_config.d/00-linux-init-hardening.conf 2>/dev/null || true\n\
  sed -i '/^# >>> LinuxInitTool SSH Hardening >>>$/,/^# <<< LinuxInitTool SSH Hardening <<<$/d' /etc/ssh/sshd_config\n\
  sed -i -E 's/^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)([[:space:]]|=)+no\\b/# [init-tool re-enabled] &/gi' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n\
  if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config 2>/dev/null; then\n\
    cp -f \"$MANAGED_TMP\" /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
    chmod 600 /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
  else\n\
    cat \"$MANAGED_TMP\" /etc/ssh/sshd_config > /etc/ssh/sshd_config.inittmp.$$\n\
    chmod --reference=/etc/ssh/sshd_config /etc/ssh/sshd_config.inittmp.$$ 2>/dev/null || chmod 600 /etc/ssh/sshd_config.inittmp.$$\n\
    mv -f /etc/ssh/sshd_config.inittmp.$$ /etc/ssh/sshd_config\n\
  fi\n\
  rm -f \"$MANAGED_TMP\"\n\
  if ! sshd -t; then\n\
    echo 'ERROR: sshd -t 语法校验未通过，正在还原快照！' >&2\n\
    cp -af \"$SNAP_DIR/sshd_config\" /etc/ssh/sshd_config\n\
    if [ -d \"$SNAP_DIR/sshd_config.d\" ]; then\n\
      rm -rf /etc/ssh/sshd_config.d\n\
      cp -a \"$SNAP_DIR/sshd_config.d\" /etc/ssh/sshd_config.d\n\
    fi\n\
    rm -rf \"$SNAP_DIR\"\n\
    exit 1\n\
  fi\n\
  rm -rf \"$SNAP_DIR\"\n\
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || rc-service sshd reload 2>/dev/null || /etc/init.d/sshd reload 2>/dev/null || /etc/init.d/S50sshd reload 2>/dev/null\n\
  echo '已重新开启 SSH 密码登录'\n\
elif [ -f /etc/config/dropbear ] && command -v uci >/dev/null 2>&1; then\n\
  uci set dropbear.@dropbear[0].PasswordAuth='on'\n\
  uci set dropbear.@dropbear[0].RootPasswordAuth='on'\n\
  uci commit dropbear\n\
  /etc/init.d/dropbear reload 2>/dev/null || /etc/init.d/dropbear restart\n\
  echo 'Dropbear (OpenWrt) 已恢复允许密码登录'\n\
elif command -v dropbear >/dev/null 2>&1; then\n\
  sed -i '/DROPBEAR_EXTRA_ARGS/d' /etc/default/dropbear 2>/dev/null || true\n\
  /etc/init.d/dropbear restart 2>/dev/null || /etc/init.d/S50dropbear restart 2>/dev/null || true\n\
  echo 'Dropbear 已恢复允许密码登录'\n\
fi",
        b64 = conf_b64
    )
}

/// Dry-Run 预览命令生成
pub fn preview_ssh_key_commands(
    req: &SshKeySetupReq,
    default_user: &str,
) -> Result<Vec<String>, String> {
    let target_user = if req.target_username.trim().is_empty() {
        default_user
    } else {
        req.target_username.trim()
    };

    let mut cmds = Vec::new();
    if req.auto_generate_key {
        let kname = req
            .generate_key_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("id_ed25519_linux_init");
        cmds.push(format!(
            "# [Windows 本机] 自动生成 {} 密钥对保存至 ~/.ssh/{}",
            req.generate_algorithm, kname
        ));
    } else {
        let kpath = req
            .private_key_path
            .as_deref()
            .unwrap_or("<待选择的本地私钥>");
        cmds.push(format!(
            "# [Windows 本机] 从所选私钥 {} 离线推导对应 OpenSSH 公钥",
            kpath
        ));
    }

    cmds.push(format!(
        "# [远端 Linux] 部署公钥至用户 '{}' 的 ~/.ssh/authorized_keys (chmod 700/600 + SELinux restorecon)",
        target_user
    ));
    cmds.push(format!(
        "mkdir -p ~{u}/.ssh && chmod 700 ~{u}/.ssh && echo '<DERIVED_PUBLIC_KEY>' {op} ~{u}/.ssh/authorized_keys && chmod 600 ~{u}/.ssh/authorized_keys && chown -R {u} ~{u}/.ssh",
        u = target_user,
        op = if req.overwrite_authorized_keys { ">" } else { ">>" }
    ));

    if req.upload_private_key_to_remote {
        cmds.push(format!(
            "# [可选开启] 同步上传私钥至远端 ~{}/.ssh/ (chmod 600)",
            target_user
        ));
    }

    if req.disable_password_login {
        cmds.push(format!(
            "# [防锁死强校验] 发起独立新 SSH 连接，仅使用本地私钥测试登录 {}@<host>",
            target_user
        ));
        cmds.push(
            "# 验证 100% 成功后，备份 sshd_config + sshd_config.d/ 并在顶部/00-drop-in 关闭 Password/KbdInteractive/ChallengeResponse 并执行 sshd -t 校验 + 平滑重载"
                .to_string(),
        );
    }

    Ok(cmds)
}

/// 完整执行 SSH 密钥免密配置 + 独立连接防锁死验证 + 可选一键关闭密码登录
pub async fn exec_ssh_key_setup(
    session: &ActiveSshSession,
    req: &SshKeySetupReq,
    app: Option<&tauri::AppHandle>,
) -> Result<SshKeySetupResult> {
    exec_ssh_key_setup_with_cancel(session, req, app, None).await
}

/// 支持全链路透传 `CancelHandle` 的 SSH 密钥免密与防锁死加固执行器
pub async fn exec_ssh_key_setup_with_cancel(
    session: &ActiveSshSession,
    req: &SshKeySetupReq,
    app: Option<&tauri::AppHandle>,
    cancel: Option<&CancelHandle>,
) -> Result<SshKeySetupResult> {
    if let Some(c) = cancel {
        if c.is_cancelled() {
            anyhow::bail!("初始化任务已被用户主动取消");
        }
    }
    let target_user = if req.target_username.trim().is_empty() {
        session.config.username.trim().to_string()
    } else {
        req.target_username.trim().to_string()
    };

    let portable_mode = crate::storage::is_portable_mode();
    let mut in_memory_pem: Option<String> = None;

    let key_info: LocalKeyInspectResult = if req.auto_generate_key {
        if portable_mode {
            emit_log(
                app,
                "info",
                "SSH免密配置",
                "便携模式已启用：正在纯内存/加密保险箱就绪 Ed25519 密钥对（绝不写入借用宿主机 ~/.ssh/）...",
            );
            let (_pubk, _path_opt, pem_opt) = ensure_portable_or_local_keypair(false)?;
            let pem = pem_opt.ok_or_else(|| anyhow::anyhow!("生成便携内存私钥失败"))?;
            let label = portable_key_sentinel_label();
            let inspected = inspect_private_key_pem(&pem, None, label)?;
            in_memory_pem = Some(pem);
            emit_log(
                app,
                "success",
                "SSH免密配置",
                format!(
                    "便携零留痕私钥已就绪: {} (指纹: {})",
                    inspected.private_key_path, inspected.fingerprint_sha256
                ),
            );
            inspected
        } else {
            let comment = format!("{}@{}", target_user, session.config.host.trim());
            emit_log(
                app,
                "info",
                "SSH免密配置",
                format!(
                    "正在本机 ~/.ssh/ 自动生成 {} 密钥对...",
                    req.generate_algorithm
                ),
            );
            let generated = generate_local_ssh_keypair(
                &req.generate_algorithm,
                req.generate_key_name.as_deref(),
                &comment,
            )?;
            emit_log(
                app,
                "success",
                "SSH免密配置",
                format!(
                    "本地密钥已就绪: {} (指纹: {})",
                    generated.private_key_path, generated.fingerprint_sha256
                ),
            );
            generated
        }
    } else {
        let priv_path_opt = req
            .private_key_path
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        if priv_path_opt.map(is_portable_key_sentinel).unwrap_or(false)
            || (priv_path_opt.is_none() && portable_mode)
        {
            let (pem, _) = try_load_portable_private_key_pem().ok_or_else(|| {
                anyhow::anyhow!(
                    "便携模式下未找到已解锁的保险箱私钥或本地私钥，请先解锁保险箱或勾选“一键生成全新密钥对”"
                )
            })?;
            let label = portable_key_sentinel_label();
            let inspected = inspect_private_key_pem(&pem, req.passphrase.as_deref(), label)?;
            in_memory_pem = Some(pem);
            emit_log(
                app,
                "info",
                "SSH免密配置",
                format!(
                    "已从便携加密保险箱/内存解析私钥并推导出公钥 ({}, 指纹: {})",
                    inspected.algorithm, inspected.fingerprint_sha256
                ),
            );
            inspected
        } else {
            let priv_path = priv_path_opt.ok_or_else(|| {
                anyhow::anyhow!(
                    "请选择一个本地 SSH 私钥文件，或勾选“一键生成全新密钥对并配置免密登录”"
                )
            })?;
            let inspected = inspect_local_private_key(priv_path, req.passphrase.as_deref())?;
            emit_log(
                app,
                "info",
                "SSH免密配置",
                format!(
                    "已解析所选私钥并推导出公钥 ({}, 指纹: {})",
                    inspected.algorithm, inspected.fingerprint_sha256
                ),
            );
            inspected
        }
    };

    let outbound_pair = if req.upload_private_key_to_remote {
        let raw_priv = if let Some(ref pem) = in_memory_pem {
            pem.clone()
        } else {
            fs::read_to_string(&key_info.private_key_path)
                .context("读取本地私钥以供上传时失败")?
        };
        let fname = if key_info.algorithm.contains("rsa") {
            "id_rsa".to_string()
        } else {
            "id_ed25519".to_string()
        };
        Some((fname, raw_priv))
    } else {
        None
    };

    let outbound_ref = outbound_pair
        .as_ref()
        .map(|(n, c)| (n.as_str(), c.as_str()));

    let deploy_script = build_deploy_pubkey_script(
        &target_user,
        &key_info.public_key_openssh,
        req.overwrite_authorized_keys,
        outbound_ref,
    )
    .map_err(anyhow::Error::msg)?;

    let deploy_out = session
        .exec_privileged_with_cancel_timeout(
            &deploy_script,
            app,
            "SSH免密配置",
            cancel,
            DEFAULT_EXEC_TIMEOUT_SECS,
        )
        .await?;
    if deploy_out.exit_code != 0 {
        anyhow::bail!("部署公钥到远端失败: {}", deploy_out.combined_error());
    }

    if req.write_local_ssh_config {
        if portable_mode || in_memory_pem.is_some() {
            emit_log(
                app,
                "info",
                "SSH免密配置",
                "当前处于 U 盘便携零留痕模式，已跳过修改借用宿主机的 ~/.ssh/config",
            );
        } else {
            let default_alias = format!("linux-{}", session.config.host.trim().replace('.', "-"));
            let alias = req
                .local_ssh_alias
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&default_alias);
            if let Ok(cfg_file) = upsert_local_ssh_config_entry(
                alias,
                &session.config.host,
                session.config.port,
                &target_user,
                &key_info.private_key_path,
            ) {
                emit_log(
                    app,
                    "success",
                    "SSH免密配置",
                    format!(
                        "已写入本机 SSH 快捷配置 ({})，可在终端直接执行: ssh {}",
                        cfg_file.display(),
                        alias
                    ),
                );
            }
        }
    }

    emit_log(
        app,
        "info",
        "防锁死验证",
        format!(
            "正在使用本地私钥向 {}:{} (用户: {}) 发起独立新连接自检...",
            session.config.host, session.config.port, target_user
        ),
    );
    if let Some(c) = cancel {
        if c.is_cancelled() {
            anyhow::bail!("初始化任务已被用户主动取消");
        }
    }
    let verify_fut = async {
        if let Some(ref pem) = in_memory_pem {
            verify_independent_private_key_pem_login(
                &session.config.host,
                session.config.port,
                &target_user,
                pem,
                req.passphrase.as_deref(),
            )
            .await
        } else {
            verify_independent_private_key_login(
                &session.config.host,
                session.config.port,
                &target_user,
                &key_info.private_key_path,
                req.passphrase.as_deref(),
            )
            .await
        }
    };
    let verify_res = if let Some(c) = cancel {
        tokio::select! {
            biased;
            _ = c.cancelled() => {
                anyhow::bail!("初始化任务已被用户主动取消");
            }
            r = verify_fut => r,
        }
    } else {
        verify_fut.await
    };

    let verified = match verify_res {
        Ok(()) => {
            emit_log(
                app,
                "success",
                "防锁死验证",
                "独立新连接免密登录验证 100% 成功！",
            );
            true
        }
        Err(e) => {
            if req.disable_password_login {
                emit_log(
                    app,
                    "error",
                    "防锁死拦截",
                    format!(
                        "独立私钥连接验证未通过 ({})！为防止将您锁在服务器外，已自动取消“关闭密码登录”操作，原有密码登录保持开启。",
                        e
                    ),
                );
                anyhow::bail!(
                    "公钥已写入，但独立私钥免密连接自检失败 ({})。防锁死机制已拦截关闭密码登录，请检查目标用户是否被 AllowUsers/PermitRootLogin 限制！",
                    e
                );
            } else {
                emit_log(
                    app,
                    "warn",
                    "防锁死验证",
                    format!("公钥已写入，但免密自检出现提示: {}", e),
                );
                false
            }
        }
    };

    let mut pwd_disabled = false;
    let need_hardening = req.disable_password_login
        || matches!(
            req.permit_root_login.as_str(),
            "yes" | "no" | "prohibit-password"
        );

    if need_hardening {
        if let Some(c) = cancel {
            if c.is_cancelled() {
                anyhow::bail!("初始化任务已被用户主动取消");
            }
        }
        let harden_script =
            build_sshd_hardening_script(req.disable_password_login, &req.permit_root_login);
        let h_out = session
            .exec_privileged_with_cancel_timeout(
                &harden_script,
                app,
                "SSH安全加固",
                cancel,
                DEFAULT_EXEC_TIMEOUT_SECS,
            )
            .await?;
        if h_out.exit_code != 0 {
            anyhow::bail!("更新 sshd_config 安全策略失败: {}", h_out.combined_error());
        }
        pwd_disabled = req.disable_password_login;
    }

    let summary = if pwd_disabled {
        format!(
            "已为用户 '{}' 配置私钥免密登录并通过独立连接验证，已安全关闭密码登录（私钥路径: {}）",
            target_user, key_info.private_key_path
        )
    } else {
        format!(
            "已为用户 '{}' 成功配置私钥免密登录（私钥路径: {}）",
            target_user, key_info.private_key_path
        )
    };

    Ok(SshKeySetupResult {
        private_key_path: key_info.private_key_path,
        public_key_openssh: key_info.public_key_openssh,
        verified_key_login: verified,
        password_login_disabled: pwd_disabled,
        message: summary,
    })
}

pub async fn exec_enable_password_login(
    session: &ActiveSshSession,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_enable_password_login_script();
    let out = session
        .exec_privileged(&script, app, "开启SSH密码登录")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("开启 SSH 密码登录失败: {}", out.combined_error());
    }
    Ok("已恢复允许 SSH 密码登录并平滑重载 sshd".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sshd_hardening_top_insert_snapshot_rollback_and_equals_delim() {
        let s = build_sshd_hardening_script(true, "prohibit-password");
        assert!(s.contains("SNAP_DIR=\"/etc/ssh/.initbackup_tx\""));
        assert!(s.contains("cp -a /etc/ssh/sshd_config.d \"$SNAP_DIR/sshd_config.d\""));
        assert!(s.contains("([[:space:]]|=)+"));
        assert!(s.contains("cat \"$MANAGED_TMP\" /etc/ssh/sshd_config"));
        assert!(s.contains("KbdInteractiveAuthentication no"));
        assert!(s.contains("ChallengeResponseAuthentication no"));

        let en = build_enable_password_login_script();
        assert!(en.contains("SNAP_DIR=\"/etc/ssh/.initbackup_tx\""));
        assert!(en.contains("KbdInteractiveAuthentication yes"));
        assert!(en.contains("ChallengeResponseAuthentication yes"));
        assert!(en.contains("cat \"$MANAGED_TMP\" /etc/ssh/sshd_config"));
    }
}
