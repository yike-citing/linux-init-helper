use crate::models::{UserCreateReq, UserDeleteReq, UserModifyReq, UserPasswordReq};
use crate::ops::shell_util::{sh_quote, validate_linux_username};
use crate::ssh::ActiveSshSession;
use anyhow::Result;

pub fn build_create_user_script(req: &UserCreateReq, mask_secret: bool) -> Result<String, String> {
    validate_linux_username(&req.username)?;
    if req.password.is_empty() {
        return Err("请为新用户设置初始密码".to_string());
    }
    if req.password.contains(['\n', '\r', '\0']) {
        return Err("安全拦截：密码严禁包含换行符 (\\n/\\r) 或空字节 (\\0)，防止 chpasswd 注入！".to_string());
    }
    let u_q = sh_quote(req.username.trim());
    let pwd_display = if mask_secret {
        sh_quote("********")
    } else {
        sh_quote(&req.password)
    };
    let shell = if req.shell.trim().is_empty() {
        "/bin/bash"
    } else {
        req.shell.trim()
    };
    let shell_q = sh_quote(shell);
    let home_flag = if req.create_home { "-m" } else { "-M" };

    let mut lines = Vec::new();
    lines.push("set -e".to_string());
    // 幂等 Upsert：若用户已存在则就地更新 Shell/Home/密码/sudo 权限，不再 exit 1 中断重跑！
    let home_dir_ensure = if req.create_home {
        format!(
            "  USER_HOME=$(awk -F: -v u={u} '$1==u {{print $6; exit}}' /etc/passwd)\n\
  if [ -n \"$USER_HOME\" ] && [ ! -d \"$USER_HOME\" ]; then\n\
    mkdir -p \"$USER_HOME\" && chown {u}:\"$(id -gn {u})\" \"$USER_HOME\"\n\
  fi\n",
            u = u_q
        )
    } else {
        String::new()
    };
    lines.push(format!(
        "if id {u} >/dev/null 2>&1; then\n\
  echo '提示: 用户已存在，执行幂等更新 (Shell / 密码 / 提权权限)...'\n\
  if command -v usermod >/dev/null 2>&1; then usermod -s {sh} {u} >/dev/null 2>&1 || true; fi\n\
{home_ensure}\
else\n\
  if command -v useradd >/dev/null 2>&1; then\n\
    useradd {hf} -s {sh} {u}\n\
  elif command -v adduser >/dev/null 2>&1; then\n\
    adduser -D {ahf} -s {sh} {u} 2>/dev/null || adduser --disabled-password --gecos '' -s {sh} {u}\n\
  else\n\
    echo 'ERROR: 未找到 useradd 或 adduser 命令' >&2; exit 1\n\
  fi\n\
fi",
        u = u_q,
        sh = shell_q,
        home_ensure = home_dir_ensure,
        hf = home_flag,
        ahf = if req.create_home { "" } else { "-H" },
    ));
    lines.push(format!(
        "if command -v chpasswd >/dev/null 2>&1; then\n  printf '%s:%s\\n' {u} {p} | chpasswd\nelse\n  printf '%s\\n%s\\n' {p} {p} | passwd {u}\nfi\nusermod -U {u} >/dev/null 2>&1 || passwd -u {u} >/dev/null 2>&1 || true",
        u = u_q,
        p = pwd_display
    ));

    if req.grant_sudo {
        lines.push(format!(
            "if grep -q '^sudo:' /etc/group 2>/dev/null; then\n  (command -v usermod >/dev/null 2>&1 && usermod -aG sudo {u}) || (command -v addgroup >/dev/null 2>&1 && addgroup {u} sudo) || true\nelif grep -q '^wheel:' /etc/group 2>/dev/null; then\n  (command -v usermod >/dev/null 2>&1 && usermod -aG wheel {u}) || (command -v addgroup >/dev/null 2>&1 && addgroup {u} wheel) || true\nfi",
            u = u_q
        ));
        let sudo_file = format!("/etc/sudoers.d/90-init-{}", req.username.trim());
        let sudo_file_q = sh_quote(&sudo_file);
        if req.nopasswd_sudo {
            lines.push(format!(
                "if command -v doas >/dev/null 2>&1 || [ -d /etc/doas.d ]; then\n\
  mkdir -p /etc/doas.d && printf 'permit nopass %s\\n' {u} > /etc/doas.d/90-init-{u_raw}.conf && chmod 0440 /etc/doas.d/90-init-{u_raw}.conf\n\
fi\n\
if [ -d /etc/sudoers.d ] || command -v sudo >/dev/null 2>&1; then\n\
  mkdir -p /etc/sudoers.d && printf 'Defaults:%s !targetpw\\n%s ALL=(ALL:ALL) NOPASSWD: ALL\\n' {u} {u} > {sf} && chmod 0440 {sf} && (visudo -cf {sf} >/dev/null 2>&1 || printf '%s ALL=(ALL) NOPASSWD: ALL\\n' {u} > {sf})\n\
fi",
                u = u_q,
                u_raw = req.username.trim(),
                sf = sudo_file_q
            ));
        } else {
            lines.push(format!(
                "if command -v doas >/dev/null 2>&1 || [ -d /etc/doas.d ]; then\n\
  mkdir -p /etc/doas.d && printf 'permit persist %s\\n' {u} > /etc/doas.d/90-init-{u_raw}.conf && chmod 0440 /etc/doas.d/90-init-{u_raw}.conf\n\
fi\n\
if [ -d /etc/sudoers.d ] || command -v sudo >/dev/null 2>&1; then\n\
  mkdir -p /etc/sudoers.d && printf 'Defaults:%s !targetpw\\n%s ALL=(ALL) ALL\\n' {u} {u} > {sf} && chmod 0440 {sf}\n\
fi",
                u = u_q,
                u_raw = req.username.trim(),
                sf = sudo_file_q
            ));
        }
    }
    lines.push(format!("echo '用户创建成功:' $(id {u})", u = u_q));
    Ok(lines.join("\n"))
}

pub fn build_change_password_script(
    req: &UserPasswordReq,
    mask_secret: bool,
) -> Result<String, String> {
    if req.username.trim() != "root" {
        validate_linux_username(&req.username)?;
    }
    if req.new_password.is_empty() {
        return Err("新密码不能为空".to_string());
    }
    if req.new_password.contains(['\n', '\r', '\0']) {
        return Err("安全拦截：密码严禁包含换行符 (\\n/\\r) 或空字节 (\\0)，防止 chpasswd 注入！".to_string());
    }
    let u_q = sh_quote(req.username.trim());
    let pwd_q = if mask_secret {
        sh_quote("********")
    } else {
        sh_quote(&req.new_password)
    };
    Ok(format!(
        "set -e\nid {u} >/dev/null 2>&1 || (echo 'ERROR: 用户不存在' >&2 && exit 1)\nif command -v chpasswd >/dev/null 2>&1; then\n  printf '%s:%s\\n' {u} {p} | chpasswd\nelse\n  printf '%s\\n%s\\n' {p} {p} | passwd {u}\nfi\nusermod -U {u} >/dev/null 2>&1 || passwd -u {u} >/dev/null 2>&1 || true\necho '密码更新成功: ' {u}",
        u = u_q,
        p = pwd_q
    ))
}

pub fn build_modify_user_script(
    req: &UserModifyReq,
    current_login_user: &str,
) -> Result<String, String> {
    let old_u = req.old_username.trim();
    let new_u = req.new_username.trim();
    if old_u == "root" && new_u != "root" {
        return Err("系统禁止重命名 root 超级管理员账号".to_string());
    }
    if old_u != "root" {
        validate_linux_username(old_u)?;
    }
    if new_u != "root" {
        validate_linux_username(new_u)?;
    }
    if old_u != new_u && old_u == current_login_user {
        return Err(format!(
            "当前正使用账号 '{}' 保持 SSH 连接，无法直接重命名活跃登录账号。请先新建管理员账号并使用新账号重新连接后再修改旧账号。",
            old_u
        ));
    }

    let old_q = sh_quote(old_u);
    let new_q = sh_quote(new_u);
    let mut lines = vec![
        "set -e".to_string(),
        "if ! command -v usermod >/dev/null 2>&1; then\n\
  if command -v apk >/dev/null 2>&1; then\n\
    apk add --no-cache shadow >/dev/null 2>&1 || true\n\
  fi\n\
fi\n\
command -v usermod >/dev/null 2>&1 || (echo 'ERROR: 当前系统为纯 BusyBox 环境且未安装 shadow (usermod)，暂不支持重命名/修改属性' >&2 && exit 1)"
            .to_string(),
    ];

    if old_u != new_u {
        lines.push(format!(
            "if id {nu} >/dev/null 2>&1; then echo 'ERROR: 目标新用户名已存在' >&2; exit 1; fi",
            nu = new_q
        ));
        lines.push(format!("pkill -u {ou} >/dev/null 2>&1 || true", ou = old_q));
        if req.move_home {
            lines.push(format!(
                "usermod -l {nu} -d {nh} -m {ou}",
                nu = new_q,
                nh = sh_quote(&format!("/home/{}", new_u)),
                ou = old_q
            ));
        } else {
            lines.push(format!("usermod -l {nu} {ou}", nu = new_q, ou = old_q));
        }
        if req.rename_group {
            lines.push(format!(
                "if getent group {ou} >/dev/null 2>&1 && ! getent group {nu} >/dev/null 2>&1; then groupmod -n {nu} {ou} || true; fi",
                ou = old_q,
                nu = new_q
            ));
        }
        lines.push(format!(
            "rm -f {old_sf}",
            old_sf = sh_quote(&format!("/etc/sudoers.d/90-init-{}", old_u))
        ));
    }

    if let Some(sh) = &req.shell {
        if !sh.trim().is_empty() {
            lines.push(format!(
                "usermod -s {sh} {nu}",
                sh = sh_quote(sh.trim()),
                nu = new_q
            ));
        }
    }

    if let Some(grant) = req.grant_sudo {
        let sudo_file_q = sh_quote(&format!("/etc/sudoers.d/90-init-{}", new_u));
        if grant {
            lines.push(format!(
                "if grep -q '^sudo:' /etc/group 2>/dev/null; then\n  (command -v usermod >/dev/null 2>&1 && usermod -aG sudo {nu}) || (command -v addgroup >/dev/null 2>&1 && addgroup {nu} sudo) || true\nelif grep -q '^wheel:' /etc/group 2>/dev/null; then\n  (command -v usermod >/dev/null 2>&1 && usermod -aG wheel {nu}) || (command -v addgroup >/dev/null 2>&1 && addgroup {nu} wheel) || true\nfi",
                nu = new_q
            ));
            if req.nopasswd_sudo.unwrap_or(false) {
                lines.push(format!(
                    "mkdir -p /etc/sudoers.d && printf '%s ALL=(ALL) NOPASSWD: ALL\\n' {nu} > {sf} && chmod 0440 {sf}\n\
if command -v doas >/dev/null 2>&1 || [ -d /etc/doas.d ]; then mkdir -p /etc/doas.d && printf 'permit nopass %s\\n' {nu} > /etc/doas.d/90-init-{nu_raw}.conf && chmod 0440 /etc/doas.d/90-init-{nu_raw}.conf; fi",
                    nu = new_q,
                    nu_raw = new_u,
                    sf = sudo_file_q
                ));
            } else {
                lines.push(format!(
                    "rm -f {sf} /etc/doas.d/90-init-{nu_raw}.conf",
                    sf = sudo_file_q,
                    nu_raw = new_u
                ));
            }
        } else if new_u != "root" {
            lines.push(format!(
                "gpasswd -d {nu} sudo >/dev/null 2>&1 || true; gpasswd -d {nu} wheel >/dev/null 2>&1 || true; rm -f {sf} /etc/doas.d/90-init-{nu_raw}.conf",
                nu = new_q,
                nu_raw = new_u,
                sf = sudo_file_q
            ));
        }
    }

    lines.push(format!("echo '用户信息已更新:' $(id {nu})", nu = new_q));
    Ok(lines.join("\n"))
}

pub fn build_delete_user_script(
    req: &UserDeleteReq,
    current_login_user: &str,
) -> Result<String, String> {
    let u = req.username.trim();
    if u == "root" {
        return Err("禁止删除 root 超级管理员账号！".to_string());
    }
    if u == current_login_user {
        return Err(format!(
            "禁止删除当前正在维持 SSH 会话的账号 '{}'！请先创建并切换至新管理员账号登录后再删除旧账号。",
            u
        ));
    }
    validate_linux_username(u)?;
    let u_q = sh_quote(u);
    let flag = if req.remove_home { "-r" } else { "" };
    let busybox_home_rm = if req.remove_home {
        format!("rm -rf /home/{}", u)
    } else {
        "true".to_string()
    };
    let sudo_file_q = sh_quote(&format!("/etc/sudoers.d/90-init-{}", u));

    Ok(format!(
        "set -e\nif [ \"$(id -u {u})\" = \"0\" ]; then echo 'ERROR: 禁止删除 UID=0 账号' >&2; exit 1; fi\npkill -9 -u {u} >/dev/null 2>&1 || true\nrm -f {sf} /etc/doas.d/90-init-{u_raw}.conf\nif command -v userdel >/dev/null 2>&1; then\n  userdel {flag} {u}\nelif command -v deluser >/dev/null 2>&1; then\n  deluser {u}\n  {bb_rm}\nfi\necho '已删除用户: ' {u}",
        u = u_q,
        u_raw = u,
        sf = sudo_file_q,
        flag = flag,
        bb_rm = busybox_home_rm
    ))
}

pub async fn exec_create_user(
    session: &ActiveSshSession,
    req: &UserCreateReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_create_user_script(req, false).map_err(anyhow::Error::msg)?;
    let out = session.exec_privileged(&script, app, "创建用户").await?;
    if out.exit_code != 0 {
        anyhow::bail!("创建用户失败: {}", out.combined_error());
    }
    Ok(out.stdout.trim().to_string())
}

pub async fn exec_change_password(
    session: &ActiveSshSession,
    req: &UserPasswordReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_change_password_script(req, false).map_err(anyhow::Error::msg)?;
    let out = session.exec_privileged(&script, app, "修改用户密码").await?;
    if out.exit_code != 0 {
        anyhow::bail!("修改密码失败: {}", out.combined_error());
    }
    Ok(out.stdout.trim().to_string())
}

pub async fn exec_modify_user(
    session: &ActiveSshSession,
    req: &UserModifyReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script =
        build_modify_user_script(req, &session.config.username).map_err(anyhow::Error::msg)?;
    let out = session.exec_privileged(&script, app, "修改用户属性").await?;
    if out.exit_code != 0 {
        anyhow::bail!("修改用户失败: {}", out.combined_error());
    }
    Ok(out.stdout.trim().to_string())
}

pub async fn exec_delete_user(
    session: &ActiveSshSession,
    req: &UserDeleteReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script =
        build_delete_user_script(req, &session.config.username).map_err(anyhow::Error::msg)?;
    let out = session.exec_privileged(&script, app, "删除用户").await?;
    if out.exit_code != 0 {
        anyhow::bail!("删除用户失败: {}", out.combined_error());
    }
    Ok(out.stdout.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_users_password_newline_and_nul_injection_blocked() {
        for bad_pwd in ["pass\nroot:pwned", "pass\rroot:pwned", "pass\0root:pwned"] {
            let create_req = UserCreateReq {
                username: "ops".into(),
                password: bad_pwd.into(),
                shell: "/bin/bash".into(),
                create_home: true,
                grant_sudo: true,
                nopasswd_sudo: false,
            };
            assert!(build_create_user_script(&create_req, false).is_err());
            assert!(build_create_user_script(&create_req, true).is_err());

            let chpwd_req = UserPasswordReq {
                username: "ops".into(),
                new_password: bad_pwd.into(),
            };
            assert!(build_change_password_script(&chpwd_req, false).is_err());
            assert!(build_change_password_script(&chpwd_req, true).is_err());
        }

        let ok_req = UserPasswordReq {
            username: "ops".into(),
            new_password: "Strong!@#2026:Pass".into(),
        };
        assert!(build_change_password_script(&ok_req, false).is_ok());
    }
}
