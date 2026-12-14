use crate::models::{LocalKeyInspectResult, SshKeySetupReq, SshKeySetupResult};
use crate::ops::shell_util::{sh_quote, validate_linux_username};
use crate::ssh::{
    emit_log,
    keys::{generate_local_ssh_keypair, inspect_local_private_key, upsert_local_ssh_config_entry},
    verify_independent_private_key_login, ActiveSshSession,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::fs;
use std::path::Path;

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
    let pub_line = public_key_openssh.trim();
    let key_parts: Vec<&str> = pub_line.split_whitespace().collect();
    if key_parts.len() < 2 {
        return Err("无效的 OpenSSH 公钥内容".to_string());
    }
    let key_blob_q = sh_quote(key_parts[1]);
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
        let priv_b64 = B64.encode(priv_content.as_bytes());
        let fname_safe = Path::new(fname)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("id_ed25519");
        format!(
            "\nprintf '%s' '{priv_b64}' | base64 -d > \"$SSH_DIR/{fn_s}\"\n\
printf '%s' '{pub_b64}' | base64 -d > \"$SSH_DIR/{fn_s}.pub\"\n\
chmod 600 \"$SSH_DIR/{fn_s}\"\n\
chmod 644 \"$SSH_DIR/{fn_s}.pub\"",
            priv_b64 = priv_b64,
            pub_b64 = pub_b64,
            fn_s = fname_safe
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
# 确保 OpenSSH 开启了 PubkeyAuthentication\n\
if [ -f /etc/ssh/sshd_config ] && grep -Eq '^\\s*PubkeyAuthentication\\s+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then\n\
  [ ! -f /etc/ssh/sshd_config.initbackup.orig ] && cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.initbackup.orig || true\n\
  sed -i 's/^\\s*PubkeyAuthentication\\s\\+no/PubkeyAuthentication yes/g' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n\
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

/// 生成关闭 SSH 密码登录与设置 PermitRootLogin 的安全加固脚本（含备份、sshd_config.d 清理、sshd -t 预检与失败自动回滚）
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
            "sed -i -E 's/^\\s*(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)\\s+.*/# [init-tool overridden] &/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n",
        );
    }
    if matches!(root_policy, "yes" | "no" | "prohibit-password") {
        sed_cleanup.push_str(
            "sed -i -E 's/^\\s*PermitRootLogin\\s+.*/# [init-tool overridden] &/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n",
        );
    }

    let conf_body = format!(
        "# Managed by LinuxInitTool\n{}\n",
        base_rules.join("\n")
    );
    let conf_b64 = B64.encode(conf_body.as_bytes());
    let extra_kbd_block = if disable_password_login {
        // 新版 OpenSSH (>=8.7) 使用 KbdInteractiveAuthentication，老版 CentOS 7/Ubuntu 18.04 使用 ChallengeResponseAuthentication
        "TARGET_SSH_F=\"/etc/ssh/sshd_config\"\n\
if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^\\s*Include\\s+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config 2>/dev/null; then\n\
  TARGET_SSH_F=\"/etc/ssh/sshd_config.d/00-linux-init-hardening.conf\"\n\
fi\n\
if sshd -T 2>/dev/null | grep -qi '^kbdinteractiveauthentication '; then\n\
  echo 'KbdInteractiveAuthentication no' >> \"$TARGET_SSH_F\"\n\
fi\n\
if sshd -T 2>/dev/null | grep -qi '^challengeresponseauthentication '; then\n\
  echo 'ChallengeResponseAuthentication no' >> \"$TARGET_SSH_F\"\n\
fi"
    } else {
        "true"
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
  [ ! -f /etc/ssh/sshd_config.initbackup.orig ] && cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.initbackup.orig || true\n\
  cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.initbackup.last\n\
  if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^\\s*Include\\s+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config 2>/dev/null; then\n\
    rm -f /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
    {sed_clean}\
    printf '%s' '{b64}' | base64 -d > /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
    chmod 600 /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
  else\n\
    {sed_clean}\
    printf '\\n%s\\n' \"$(printf '%s' '{b64}' | base64 -d)\" >> /etc/ssh/sshd_config\n\
  fi\n\
  {kbd_blk}\n\
  if ! sshd -t; then\n\
    echo 'ERROR: sshd -t 语法校验未通过，正在自动回滚原配置！' >&2\n\
    cp -af /etc/ssh/sshd_config.initbackup.last /etc/ssh/sshd_config\n\
    rm -f /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
    exit 1\n\
  fi\n\
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || rc-service sshd reload 2>/dev/null || /etc/init.d/sshd reload 2>/dev/null || /etc/init.d/S50sshd reload 2>/dev/null\n\
  echo 'SSH 安全策略已更新并平滑重载生效'\n\
else\n\
  {db_harden}\n\
fi",
        sed_clean = sed_cleanup,
        b64 = conf_b64,
        kbd_blk = extra_kbd_block,
        db_harden = dropbear_harden
    )
}

/// 生成一键重新开启密码登录的脚本（便于后续需要时随时重新打开）
pub fn build_enable_password_login_script() -> String {
    let conf_body = "# Managed by LinuxInitTool\nPubkeyAuthentication yes\nPasswordAuthentication yes\n";
    let conf_b64 = B64.encode(conf_body.as_bytes());
    format!(
        "set -e\n\
if [ -f /etc/ssh/sshd_config ] && command -v sshd >/dev/null 2>&1; then\n\
  cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.initbackup.last\n\
  rm -f /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
  sed -i -E 's/^\\s*(PasswordAuthentication)\\s+no/PasswordAuthentication yes/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true\n\
  if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^\\s*Include\\s+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config 2>/dev/null; then\n\
    printf '%s' '{b64}' | base64 -d > /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
    chmod 600 /etc/ssh/sshd_config.d/00-linux-init-hardening.conf\n\
  else\n\
    printf '\\nPasswordAuthentication yes\\n' >> /etc/ssh/sshd_config\n\
  fi\n\
  sshd -t\n\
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
            "# 验证 100% 成功后，修改 sshd_config / sshd_config.d 关闭 PasswordAuthentication 并执行 sshd -t 语法校验 + systemctl reload sshd"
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
    let target_user = if req.target_username.trim().is_empty() {
        session.config.username.trim().to_string()
    } else {
        req.target_username.trim().to_string()
    };

    // 1. 准备本地密钥对（勾选一键生成 vs 优先选择已有本地私钥）
    let key_info: LocalKeyInspectResult = if req.auto_generate_key {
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
    } else {
        let priv_path = req
            .private_key_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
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
    };

    // 2. 如勾选了同步上传出站私钥至远端，读取私钥内容
    let outbound_pair = if req.upload_private_key_to_remote {
        let raw_priv = fs::read_to_string(&key_info.private_key_path)
            .context("读取本地私钥以供上传时失败")?;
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

    // 3. 部署公钥到远端 authorized_keys
    let deploy_script = build_deploy_pubkey_script(
        &target_user,
        &key_info.public_key_openssh,
        req.overwrite_authorized_keys,
        outbound_ref,
    )
    .map_err(anyhow::Error::msg)?;

    let deploy_out = session
        .exec_privileged(&deploy_script, app, "SSH免密配置")
        .await?;
    if deploy_out.exit_code != 0 {
        anyhow::bail!("部署公钥到远端失败: {}", deploy_out.combined_error());
    }

    // 4. 可选写入本地 Windows ~/.ssh/config
    if req.write_local_ssh_config {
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

    // 5. 发起独立新 SSH 连接，实测私钥免密登录是否可用！
    emit_log(
        app,
        "info",
        "防锁死验证",
        format!(
            "正在使用本地私钥向 {}:{} (用户: {}) 发起独立新连接自检...",
            session.config.host, session.config.port, target_user
        ),
    );
    let verify_res = verify_independent_private_key_login(
        &session.config.host,
        session.config.port,
        &target_user,
        &key_info.private_key_path,
        req.passphrase.as_deref(),
    )
    .await;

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

    // 6. 验证通过后，按需执行关闭密码登录 / PermitRootLogin 加固
    let mut pwd_disabled = false;
    let need_hardening =
        req.disable_password_login || matches!(req.permit_root_login.as_str(), "yes" | "no" | "prohibit-password");

    if need_hardening {
        let harden_script =
            build_sshd_hardening_script(req.disable_password_login, &req.permit_root_login);
        let h_out = session
            .exec_privileged(&harden_script, app, "SSH安全加固")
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
