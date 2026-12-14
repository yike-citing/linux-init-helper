use base64::{engine::general_purpose::STANDARD as B64, Engine};

/// 安全转义 POSIX Shell 单引号参数，防止任何特殊字符注入或解析错误
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// 生成带备份的原子文件写入 Shell 脚本（通过 Base64 解码写入临时文件后原子覆盖）
/// - 若存在首次原始文件且无 `.initbackup.orig`，自动保留一份 `.initbackup.orig` 供一键还原
/// - 同时保留最近一次 `.initbackup.last`
pub fn atomic_write_file_script(
    target_path: &str,
    content: &str,
    mode: &str,
    owner: Option<&str>,
) -> String {
    let encoded = B64.encode(content.as_bytes());
    let quoted_target = sh_quote(target_path);
    let orig_bak = sh_quote(&format!("{}.initbackup.orig", target_path));
    let last_bak = sh_quote(&format!("{}.initbackup.last", target_path));
    let tmp_path = sh_quote(&format!("{}.inittmp.$$", target_path));

    let chown_line = if let Some(own) = owner {
        format!("chown {} {} && ", sh_quote(own), tmp_path)
    } else {
        String::new()
    };

    format!(
        "mkdir -p \"$(dirname {target})\" && \
if [ -f {target} ]; then \
  [ ! -f {orig} ] && cp -a {target} {orig} || true; \
  cp -a {target} {last} || true; \
fi && \
printf '%s' '{b64}' | base64 -d > {tmp} && \
chmod {mode} {tmp} && \
{chown}mv -f {tmp} {target}",
        target = quoted_target,
        orig = orig_bak,
        last = last_bak,
        b64 = encoded,
        tmp = tmp_path,
        mode = mode,
        chown = chown_line
    )
}

/// 校验 Linux 用户名合法性（POSIX 标准：`^[a-z_][a-z0-9_-]{0,31}$`）
pub fn validate_linux_username(username: &str) -> Result<(), String> {
    let u = username.trim();
    if u.is_empty() || u.len() > 32 {
        return Err("用户名长度需在 1~32 个字符之间".to_string());
    }
    let mut chars = u.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_lowercase() || first == '_') {
        return Err("用户名必须以小写英文字母或下划线开头".to_string());
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err("用户名仅允许包含小写字母、数字、下划线(_)和连字符(-)".to_string());
    }
    Ok(())
}

/// 校验 Linux 主机名合法性（RFC 1123）
pub fn validate_hostname(hostname: &str) -> Result<(), String> {
    let h = hostname.trim();
    if h.is_empty() || h.len() > 63 {
        return Err("主机名长度需在 1~63 个字符之间".to_string());
    }
    let first = h.chars().next().unwrap();
    let last = h.chars().last().unwrap();
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return Err("主机名必须以字母或数字开头和结尾".to_string());
    }
    if !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("主机名仅允许包含英文字母、数字和连字符(-)，不可包含下划线或点号".to_string());
    }
    Ok(())
}

/// 校验 IPv4/CIDR 格式（例如 192.168.1.88/24）与可选网关合法性
pub fn validate_ipv4_cidr_and_gw(cidr: &str, gateway: Option<&str>) -> Result<(std::net::Ipv4Addr, u8), String> {
    let parts: Vec<&str> = cidr.trim().split('/').collect();
    if parts.len() != 2 {
        return Err("静态 IP 必须包含掩码前缀长度，例如 192.168.1.88/24".to_string());
    }
    let ip: std::net::Ipv4Addr = parts[0]
        .parse()
        .map_err(|_| format!("无效的 IPv4 地址: {}", parts[0]))?;
    let prefix: u8 = parts[1]
        .parse()
        .map_err(|_| format!("无效的子网前缀长度: {}", parts[1]))?;
    if !(1..=30).contains(&prefix) {
        return Err("子网前缀长度需在 1~30 之间（常见局域网为 24）".to_string());
    }
    if let Some(gw_str) = gateway {
        let gw_trim = gw_str.trim();
        if !gw_trim.is_empty() {
            let gw: std::net::Ipv4Addr = gw_trim
                .parse()
                .map_err(|_| format!("无效的网关 IPv4 地址: {}", gw_trim))?;
            let mask: u32 = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
            let ip_u32 = u32::from(ip);
            let gw_u32 = u32::from(gw);
            if (ip_u32 & mask) != (gw_u32 & mask) {
                return Err(format!(
                    "网关 {} 与新 IP {} 不在同一子网 (/{}) 内，强行应用会导致断网！请核对网关或掩码。",
                    gw, ip, prefix
                ));
            }
            if ip == gw {
                return Err("主机新 IP 不能与网关地址相同！".to_string());
            }
        }
    }
    Ok((ip, prefix))
}
