use crate::models::{DistroFamily, HostProbeInfo, RemotePackageEntry};
use crate::ops::shell_util::sh_quote;
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::Result;

const CRITICAL_PROTECTED_PACKAGES: &[&str] = &[
    "openssh-server",
    "openssh",
    "ssh",
    "dropbear",
    "systemd",
    "systemd-sysv",
    "init",
    "openrc",
    "runit",
    "dinit",
    "procd",
    "bash",
    "busybox",
    "sudo",
    "doas",
    "glibc",
    "libc6",
    "musl",
    "apt",
    "dpkg",
    "rpm",
    "dnf",
    "tdnf",
    "yum",
    "zypper",
    "pacman",
    "apk-tools",
    "xbps",
    "iproute2",
    "iproute",
    "networkmanager",
    "netplan.io",
    "wicked",
    "linux",
    "kernel",
];

fn is_valid_pkg_name(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && !p.starts_with('-')
        && !p.starts_with('/')
        && !p.ends_with('/')
        && !p.contains("..")
        && p.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.' | '/' | ':')
        })
}

/// 将通用软件包名映射到目标发行版/包管理器的真实包名
pub fn map_package_for_host<'a>(pkg: &'a str, probe: &HostProbeInfo) -> &'a str {
    let family = &probe.distro_family;
    match family {
        DistroFamily::Debian => match pkg {
            "bind-utils" | "dnsutils" => "dnsutils",
            "iputils" | "iputils-ping" => "iputils-ping",
            "xz" | "xz-utils" => "xz-utils",
            "telnet-server" => "telnet",
            "cups-daemon" => "cups",
            "modemmanager" => "modemmanager",
            _ => pkg,
        },
        DistroFamily::Rhel => match pkg {
            "dnsutils" | "bind-utils" => "bind-utils",
            "iputils-ping" | "iputils" => "iputils",
            "xz-utils" | "xz" => "xz",
            "modemmanager" => "ModemManager",
            _ => pkg,
        },
        DistroFamily::Suse => match pkg {
            "dnsutils" | "bind-utils" => "bind-utils",
            "iputils-ping" | "iputils" => "iputils",
            "net-tools" => "net-tools-deprecated",
            "xz-utils" | "xz" => "xz",
            "modemmanager" => "ModemManager",
            _ => pkg,
        },
        DistroFamily::Arch => match pkg {
            "dnsutils" | "bind-utils" => "bind",
            "iputils-ping" | "iputils" => "iputils",
            "xz-utils" | "xz" => "xz",
            "telnet" | "telnet-server" => "inetutils",
            "modemmanager" => "modemmanager",
            _ => pkg,
        },
        DistroFamily::Alpine => match pkg {
            "dnsutils" | "bind-utils" => "bind-tools",
            "iputils-ping" | "iputils" => "iputils",
            "net-tools" => "net-tools",
            _ => pkg,
        },
        DistroFamily::Gentoo => match pkg {
            "dnsutils" | "bind-utils" => "net-dns/bind-tools",
            "vim" => "app-editors/vim",
            "curl" => "net-misc/curl",
            "wget" => "net-misc/wget",
            "git" => "dev-vcs/git",
            "htop" => "sys-process/htop",
            "tmux" => "app-misc/tmux",
            "lsof" => "sys-process/lsof",
            "jq" => "app-misc/jq",
            _ => pkg,
        },
        DistroFamily::Void => match pkg {
            "dnsutils" | "bind-utils" => "bind-utils",
            "iputils-ping" => "iputils",
            _ => pkg,
        },
        DistroFamily::OpenWrt => match pkg {
            "dnsutils" | "bind-utils" => "bind-dig",
            _ => pkg,
        },
        _ => pkg,
    }
}

/// 防止误卸载维持 SSH、包管理器和系统启动所必需的关键组件
pub fn validate_safe_uninstall_packages(remove_pkgs: &[String]) -> Result<(), String> {
    for raw in remove_pkgs {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if !is_valid_pkg_name(p) {
            return Err(format!("无效的卸载包名（禁止以 - 开头或含特殊字符）: {}", p));
        }
        let lower = p.to_lowercase();
        let short_name = lower.rsplit('/').next().unwrap_or(&lower);
        if CRITICAL_PROTECTED_PACKAGES
            .iter()
            .any(|crit| {
                *crit == lower || *crit == short_name || short_name.starts_with("linux-image-")
            })
        {
            return Err(format!(
                "安全拦截：禁止卸载核心依赖包 '{}'（否则将导致 SSH 断连或系统无法启动！）",
                p
            ));
        }
    }
    Ok(())
}

/// 生成跨 16 种包管理器的安装 + 卸载合并执行脚本（禁止 `-` 开头包名 + `--` 隔断选项注入 + `autoremove` 避开关键基础包）
pub fn build_package_ops_script(
    probe: &HostProbeInfo,
    install_pkgs: &[String],
    remove_pkgs: &[String],
    purge_configs: bool,
) -> Result<String, String> {
    validate_safe_uninstall_packages(remove_pkgs)?;

    let mut clean_install = Vec::new();
    for raw in install_pkgs {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if !is_valid_pkg_name(p) {
            return Err(format!("无效的安装包名（禁止以 - 开头或含特殊字符）: {}", p));
        }
        let mapped = map_package_for_host(p, probe).to_string();
        if !clean_install.contains(&mapped) {
            clean_install.push(mapped);
        }
    }

    let mut clean_remove = Vec::new();
    for raw in remove_pkgs {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        let mapped = map_package_for_host(p, probe).to_string();
        if !clean_remove.contains(&mapped) {
            clean_remove.push(mapped);
        }
    }

    if clean_install.is_empty() && clean_remove.is_empty() {
        return Ok(String::new());
    }

    let mut lines = vec![
        "set -e".to_string(),
        "export DEBIAN_FRONTEND=noninteractive".to_string(),
    ];

    let mgr = probe.pkg_manager.trim();
    let inst_joined = clean_install
        .iter()
        .map(|s| sh_quote(s))
        .collect::<Vec<_>>()
        .join(" ");
    let rem_quoted = clean_remove
        .iter()
        .map(|s| sh_quote(s))
        .collect::<Vec<_>>()
        .join(" ");

    match mgr {
        "apt" => {
            if !clean_install.is_empty() {
                lines.push(format!(
                    "apt-get update\napt-get install -y -- {}",
                    inst_joined
                ));
            }
            if !clean_remove.is_empty() {
                let op = if purge_configs { "purge" } else { "remove" };
                let safe_autoremove = if purge_configs {
                    "  if apt-get -s autoremove 2>/dev/null | grep -Eq '^Remv (openssh-server|openssh-client|ssh|dropbear|systemd|systemd-sysv|init|sudo|bash|libc6|apt|dpkg|iproute2|netplan\\.io|network-manager|ifupdown|isc-dhcp-client|dhcpcd5|ufw|ca-certificates|linux-image-)'; then\n\
    echo '警告: 检测到 apt-get autoremove 将波及核心基础包，已安全跳过自动清理'\n\
  else\n\
    apt-get autoremove -y\n\
  fi"
                } else {
                    "  true"
                };
                lines.push(format!(
                    "TO_REM=\"\"\nfor p in {ql}; do\n  if dpkg-query -W -f='${{Status}}' \"$p\" 2>/dev/null | grep -q 'install ok installed'; then TO_REM=\"$TO_REM $p\"; fi\ndone\nif [ -n \"$TO_REM\" ]; then\n  apt-get {op} -y -- $TO_REM\n{auto_rm}\nelse\n  echo '所选待卸载软件包均未安装，已跳过'\nfi",
                    ql = rem_quoted,
                    op = op,
                    auto_rm = safe_autoremove
                ));
            }
        }
        "dnf" | "tdnf" | "yum" => {
            let cmd = if mgr == "tdnf" {
                "tdnf"
            } else if mgr == "dnf" {
                "dnf"
            } else {
                "yum"
            };
            if !clean_install.is_empty() {
                lines.push(format!("{cmd} install -y -- {inst}", cmd = cmd, inst = inst_joined));
            }
            if !clean_remove.is_empty() {
                let sub = if mgr == "tdnf" { "erase" } else { "remove" };
                lines.push(format!(
                    "for p in {rem}; do\n  if rpm -q -- \"$p\" >/dev/null 2>&1; then {cmd} {sub} -y -- \"$p\"; fi\ndone",
                    rem = rem_quoted,
                    cmd = cmd,
                    sub = sub
                ));
            }
        }
        "zypper" => {
            if !clean_install.is_empty() {
                lines.push(format!(
                    "zypper --non-interactive install -y -- {}",
                    inst_joined
                ));
            }
            if !clean_remove.is_empty() {
                let clean_deps = if purge_configs { "-u " } else { "" };
                lines.push(format!(
                    "for p in {rem}; do\n  if rpm -q -- \"$p\" >/dev/null 2>&1; then zypper --non-interactive remove {cd}-y -- \"$p\"; fi\ndone",
                    rem = rem_quoted,
                    cd = clean_deps
                ));
            }
        }
        "pacman" => {
            if !clean_install.is_empty() {
                lines.push(format!(
                    "pacman -Sy --noconfirm --needed -- {}",
                    inst_joined
                ));
            }
            if !clean_remove.is_empty() {
                let flags = if purge_configs { "-Rns" } else { "-R" };
                lines.push(format!(
                    "for p in {rem}; do\n  if pacman -Qi -- \"$p\" >/dev/null 2>&1; then pacman {fl} --noconfirm -- \"$p\"; fi\ndone",
                    rem = rem_quoted,
                    fl = flags
                ));
            }
        }
        "apk" => {
            if !clean_install.is_empty() {
                lines.push(format!("apk add --no-cache -- {}", inst_joined));
            }
            if !clean_remove.is_empty() {
                let purge_f = if purge_configs { "--purge " } else { "" };
                lines.push(format!(
                    "for p in {rem}; do\n  if apk info -e -- \"$p\" >/dev/null 2>&1; then apk del {pf}-- \"$p\"; fi\ndone",
                    rem = rem_quoted,
                    pf = purge_f
                ));
            }
        }
        "xbps" => {
            if !clean_install.is_empty() {
                lines.push(format!("xbps-install -Sy -- {}", inst_joined));
            }
            if !clean_remove.is_empty() {
                let rec = if purge_configs { "-Ry" } else { "-y" };
                lines.push(format!(
                    "for p in {rem}; do\n  if xbps-query -- \"$p\" >/dev/null 2>&1; then xbps-remove {rec} -- \"$p\"; fi\ndone",
                    rem = rem_quoted,
                    rec = rec
                ));
            }
        }
        "emerge" => {
            if !clean_install.is_empty() {
                lines.push(format!("emerge --ask=n --noreplace -- {}", inst_joined));
            }
            if !clean_remove.is_empty() {
                lines.push(format!(
                    "emerge --ask=n --depclean -- {} || true",
                    rem_quoted
                ));
            }
        }
        "opkg" => {
            if !clean_install.is_empty() {
                lines.push(format!("opkg update && opkg install {} || true", inst_joined));
            }
            if !clean_remove.is_empty() {
                let auto = if purge_configs { "--autoremove " } else { "" };
                lines.push(format!(
                    "for p in {rem}; do opkg remove {ar}\"$p\" >/dev/null 2>&1 || true; done",
                    rem = rem_quoted,
                    ar = auto
                ));
            }
        }
        "urpmi" => {
            if !clean_install.is_empty() {
                lines.push(format!("urpmi --auto -- {}", inst_joined));
            }
            if !clean_remove.is_empty() {
                lines.push(format!("urpme --auto -- {} || true", rem_quoted));
            }
        }
        "eopkg" => {
            if !clean_install.is_empty() {
                lines.push(format!("eopkg install -y -- {}", inst_joined));
            }
            if !clean_remove.is_empty() {
                lines.push(format!("eopkg remove -y -- {} || true", rem_quoted));
            }
        }
        "swupd" => {
            if !clean_install.is_empty() {
                lines.push(format!("swupd bundle-add -- {}", inst_joined));
            }
            if !clean_remove.is_empty() {
                lines.push(format!("swupd bundle-remove -- {} || true", rem_quoted));
            }
        }
        "slapt-get" | "slackpkg" => {
            if !clean_install.is_empty() {
                if mgr == "slapt-get" {
                    lines.push(format!("slapt-get --update && slapt-get --install -y -- {}", inst_joined));
                } else {
                    lines.push(format!("slackpkg -batch=on -default_answer=y install {} || true", inst_joined));
                }
            }
            if !clean_remove.is_empty() {
                if mgr == "slapt-get" {
                    lines.push(format!("slapt-get --remove -y -- {} || true", rem_quoted));
                } else {
                    lines.push(format!("slackpkg -batch=on -default_answer=y remove {} || true", rem_quoted));
                }
            }
        }
        "nix" => {
            if !clean_install.is_empty() {
                let attrs: Vec<String> = clean_install
                    .iter()
                    .map(|p| sh_quote(&format!("nixpkgs.{}", p)))
                    .collect();
                lines.push(format!("nix-env -iA -- {}", attrs.join(" ")));
            }
            if !clean_remove.is_empty() {
                lines.push(format!("nix-env -e -- {} || true", rem_quoted));
            }
        }
        _ => {
            lines.push(format!(
                "echo '跳过软件包管理 (当前系统 {} 无标准在线包管理器)'",
                probe.os_pretty_name
            ));
        }
    }

    lines.push("echo '软件包管理操作执行完毕'".to_string());
    Ok(lines.join("\n"))
}

pub async fn exec_package_ops(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    install_pkgs: &[String],
    remove_pkgs: &[String],
    purge_configs: bool,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_package_ops_script(probe, install_pkgs, remove_pkgs, purge_configs)
        .map_err(anyhow::Error::msg)?;
    if script.trim().is_empty() {
        return Ok("未选择需要安装或卸载的软件包".to_string());
    }
    let out = session
        .exec_privileged(&script, app, "软件包管理")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("软件包安装/卸载执行失败: {}", out.combined_error());
    }
    emit_log(app, "success", "软件包管理", "所选软件包安装/卸载全部执行完成");
    Ok("软件包管理执行完成".to_string())
}

/// 分页读取远端主机已安装软件包列表（支持关键字过滤，最多返回 500 条）
pub async fn list_installed_packages(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    keyword: Option<&str>,
) -> Result<Vec<RemotePackageEntry>> {
    let kw = keyword.unwrap_or("").trim().to_lowercase();
    let filter_pipe = if kw.is_empty() {
        "head -n 500".to_string()
    } else {
        let kw_q = sh_quote(&kw);
        format!("grep -Fi -- {kw} | head -n 500", kw = kw_q)
    };

    let cmd = match probe.pkg_manager.as_str() {
        "apt" => format!(
            "dpkg-query -W -f='${{Package}}|${{Version}}\\n' 2>/dev/null | sort | {}",
            filter_pipe
        ),
        "dnf" | "yum" | "tdnf" | "zypper" | "urpmi" => format!(
            "rpm -qa --qf '%{{NAME}}|%{{VERSION}}-%{{RELEASE}}\\n' 2>/dev/null | sort | {}",
            filter_pipe
        ),
        "pacman" => format!(
            "pacman -Q 2>/dev/null | awk '{{print $1 \"|\" $2}}' | {}",
            filter_pipe
        ),
        "apk" => format!(
            "apk info -v 2>/dev/null | sed -E 's/-([0-9][^-]*-r[0-9]+)$/\\|\\1/' | sort | {}",
            filter_pipe
        ),
        "xbps" => format!(
            "xbps-query -l 2>/dev/null | awk '{{print $2}}' | sed -E 's/-([^-]+)$/\\|\\1/' | {}",
            filter_pipe
        ),
        "emerge" => format!(
            "ls -d /var/db/pkg/*/* 2>/dev/null | awk -F/ '{{print $(NF-1)\"/\"$NF}}' | sed -E 's/-([0-9].*)$/\\|\\1/' | {}",
            filter_pipe
        ),
        "opkg" => format!(
            "opkg list-installed 2>/dev/null | awk -F' - ' '{{print $1 \"|\" $2}}' | {}",
            filter_pipe
        ),
        "eopkg" => format!(
            "eopkg list-installed 2>/dev/null | awk '{{print $1 \"|\" $3}}' | {}",
            filter_pipe
        ),
        "swupd" => format!(
            "swupd bundle-list 2>/dev/null | tail -n +2 | awk '{{print $1 \"|bundle\"}}' | {}",
            filter_pipe
        ),
        "slapt-get" | "slackpkg" => format!(
            "ls /var/log/packages/ 2>/dev/null | sed -E 's/^(.+)-([^-]+-[^-]+-[^-]+)$/\\1|\\2/' | {}",
            filter_pipe
        ),
        "nix" => format!(
            "nix-env -q 2>/dev/null | sed -E 's/-([0-9].*)$/\\|\\1/' | {}",
            filter_pipe
        ),
        _ => "true".to_string(),
    };

    let out = session.exec_unprivileged(&cmd, None).await?;
    let mut entries = Vec::new();
    for line in out.stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let (name, version) = if let Some((n, v)) = t.split_once('|') {
            (n.trim().to_string(), v.trim().to_string())
        } else {
            (t.to_string(), String::new())
        };
        entries.push(RemotePackageEntry {
            name,
            version,
            installed: true,
            description: String::new(),
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packages_reject_leading_dash_option_injection_and_protect_autoremove() {
        let probe = crate::ops::probe::parse_probe_output(
            "===SECTION:OS===\nID=ubuntu\n===SECTION:SOC_ENV===\nPKG_MGR=apt\n",
            "10.0.0.1",
            22,
            "root",
            true,
            true,
        )
        .unwrap();

        assert!(build_package_ops_script(&probe, &["-oAPT::Update::Pre-Invoke::=id".into()], &[], false).is_err());
        assert!(build_package_ops_script(&probe, &["--allow-unauthenticated".into()], &[], false).is_err());
        assert!(validate_safe_uninstall_packages(&["-y".into()]).is_err());

        let s = build_package_ops_script(&probe, &["htop".into()], &["snapd".into()], true).unwrap();
        assert!(s.contains("apt-get install -y -- 'htop'"));
        assert!(s.contains("apt-get purge -y -- $TO_REM"));
        assert!(s.contains("apt-get -s autoremove"));
        assert!(s.contains("openssh-server"));

        // [Run-P1-8] opkg 与 slackpkg 不支持 -- 选项终止符（但仍强拒 '-' 开头包名）
        let mut p_opkg = probe.clone();
        p_opkg.pkg_manager = "opkg".into();
        let s_opkg = build_package_ops_script(&p_opkg, &["htop".into()], &["nano".into()], false).unwrap();
        assert!(s_opkg.contains("opkg install 'htop'"));
        assert!(!s_opkg.contains("opkg install --"));
        assert!(!s_opkg.contains("opkg remove --"));

        let mut p_slack = probe;
        p_slack.pkg_manager = "slackpkg".into();
        let s_slack = build_package_ops_script(&p_slack, &["htop".into()], &["nano".into()], false).unwrap();
        assert!(s_slack.contains("install 'htop'"));
        assert!(!s_slack.contains("install --"));
        assert!(!s_slack.contains("remove --"));
    }
}
