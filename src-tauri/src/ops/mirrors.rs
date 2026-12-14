use crate::models::{
    DistroFamily, HostProbeInfo, MirrorCandidate, MirrorLatencyResult, MirrorSwitchReq,
};
use crate::ops::shell_util::sh_quote;
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};

pub fn list_mirror_candidates() -> Vec<MirrorCandidate> {
    vec![
        MirrorCandidate {
            id: "tuna".to_string(),
            name: "清华大学开源软件镜像站 (TUNA)".to_string(),
            base_domain: "mirrors.tuna.tsinghua.edu.cn".to_string(),
            description: "教育网与全国三大运营商高速骨干节点，支持全架构 (x86/ARM/树莓派/Armbian/Alpine/OpenWrt)".to_string(),
        },
        MirrorCandidate {
            id: "aliyun".to_string(),
            name: "阿里云开源镜像站 (Aliyun)".to_string(),
            base_domain: "mirrors.aliyun.com".to_string(),
            description: "全国多线 BGP CDN 加速，公网及云服务器极低延迟，全面支持 Ubuntu-Ports/Debian/Anolis/OpenWrt".to_string(),
        },
        MirrorCandidate {
            id: "ustc".to_string(),
            name: "中国科学技术大学镜像站 (USTC)".to_string(),
            base_domain: "mirrors.ustc.edu.cn".to_string(),
            description: "老牌稳定开源镜像站，同步频率高，全面支持 Debian-Archive/Ubuntu-Ports/Alpine/OpenWrt".to_string(),
        },
        MirrorCandidate {
            id: "huawei".to_string(),
            name: "华为云开源镜像站 (HuaweiCloud)".to_string(),
            base_domain: "repo.huaweicloud.com".to_string(),
            description: "企业级多线带宽，ARM64 (鲲鹏/openEuler/开发板) 与 x86 生态完备".to_string(),
        },
        MirrorCandidate {
            id: "tencent".to_string(),
            name: "腾讯云软件源 (Tencent)".to_string(),
            base_domain: "mirrors.cloud.tencent.com".to_string(),
            description: "全国多地域节点覆盖，公网下载吞吐稳定".to_string(),
        },
        MirrorCandidate {
            id: "iscas".to_string(),
            name: "中科院软件所镜像站 (ISCAS)".to_string(),
            base_domain: "mirror.iscas.ac.cn".to_string(),
            description: "对 RISC-V / ARM64 / RaspberryPi / Armbian / openEuler 支持极佳".to_string(),
        },
        MirrorCandidate {
            id: "official".to_string(),
            name: "官方默认上游源".to_string(),
            base_domain: "official".to_string(),
            description: "切换回发行版海外/官方默认源地址".to_string(),
        },
        MirrorCandidate {
            id: "custom".to_string(),
            name: "自定义私有源 URL".to_string(),
            base_domain: "".to_string(),
            description: "填写企业内网 Nexus / Harbor / Aptly / 本地镜像站根地址".to_string(),
        },
    ]
}

fn resolve_base_url(req: &MirrorSwitchReq) -> Result<Option<String>, String> {
    if req.mirror_id == "official" {
        return Ok(None);
    }
    if req.mirror_id == "custom" {
        let u = req
            .custom_base_url
            .as_deref()
            .map(|s| s.trim().trim_end_matches('/'))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "选择了自定义源，但未填写自定义镜像根 URL".to_string())?;
        if !u.starts_with("http://") && !u.starts_with("https://") {
            return Err("自定义镜像 URL 需以 http:// 或 https:// 开头".to_string());
        }
        return Ok(Some(u.to_string()));
    }
    let scheme = if req.use_https { "https" } else { "http" };
    let candidates = list_mirror_candidates();
    let found = candidates
        .iter()
        .find(|c| c.id == req.mirror_id && !c.base_domain.is_empty())
        .ok_or_else(|| format!("未知的镜像源标识: {}", req.mirror_id))?;
    Ok(Some(format!("{}://{}", scheme, found.base_domain)))
}

/// 从远端 Linux 主机实测各备选镜像站延迟（完全兼容 glibc 与 BusyBox/OpenWrt/Alpine）
pub async fn test_mirrors_latency(
    session: &ActiveSshSession,
    app: Option<&tauri::AppHandle>,
) -> Result<Vec<MirrorLatencyResult>> {
    emit_log(app, "info", "镜像源测速", "正在从远端主机实测各备选镜像站延迟...");
    let targets = list_mirror_candidates();
    let mut script = String::from("export LANG=C LC_ALL=C\n");
    for c in &targets {
        if c.base_domain.is_empty() || c.base_domain == "official" {
            continue;
        }
        script.push_str(&format!(
            "DOM={dom_q}\n\
if command -v curl >/dev/null 2>&1; then\n\
  RES=$(curl -k -L -o /dev/null -s -w '%{{http_code}}|%{{time_total}}' --connect-timeout 3 -m 4 \"https://$DOM/\" 2>/dev/null || echo '000|0')\n\
  CODE=$(echo \"$RES\" | cut -d'|' -f1)\n\
  SEC=$(echo \"$RES\" | cut -d'|' -f2)\n\
  if [ \"$CODE\" != \"000\" ] && [ -n \"$CODE\" ]; then\n\
    MS=$(awk -v s=\"$SEC\" 'BEGIN {{printf \"%d\", s * 1000}}')\n\
    echo \"LAT|{id}|1|$MS|HTTP $CODE\"\n\
  else\n\
    echo \"LAT|{id}|0|0|连接超时\"\n\
  fi\n\
elif command -v ping >/dev/null 2>&1; then\n\
  P_OUT=$(ping -c 1 -W 2 \"$DOM\" 2>/dev/null || true)\n\
  P_MS=$(echo \"$P_OUT\" | grep -oE 'time=[0-9.]+' | head -n1 | cut -d= -f2 | awk '{{printf \"%d\", $1}}' || true)\n\
  if [ -n \"$P_MS\" ]; then\n\
    echo \"LAT|{id}|1|$P_MS|ICMP Ping\"\n\
  else\n\
    echo \"LAT|{id}|0|0|不可达\"\n\
  fi\n\
else\n\
  echo \"LAT|{id}|0|0|缺少 curl/ping 工具\"\n\
fi\n",
            dom_q = sh_quote(&c.base_domain),
            id = c.id
        ));
    }

    let out = session.exec_unprivileged(&script, None).await?;
    let mut results = Vec::new();
    for line in out.stdout.lines() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.len() >= 5 && parts[0] == "LAT" {
            let id = parts[1];
            let ok = parts[2] == "1";
            let ms: Option<u64> = if ok { parts[3].parse().ok() } else { None };
            let detail = parts[4].to_string();
            let name = targets
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.name.clone())
                .unwrap_or_else(|| id.to_string());
            results.push(MirrorLatencyResult {
                id: id.to_string(),
                name,
                reachable: ok,
                latency_ms: ms,
                detail,
            });
        }
    }

    results.sort_by(|a, b| match (a.latency_ms, b.latency_ms) {
        (Some(la), Some(lb)) => la.cmp(&lb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.id.cmp(&b.id),
    });

    emit_log(app, "success", "镜像源测速", "各备选镜像站延迟探测完成");
    Ok(results)
}

fn is_x86_arch(arch: &str) -> bool {
    matches!(arch.trim(), "x86_64" | "amd64" | "i686" | "i386")
}

fn is_ubuntu_interim_eol(version_id: &str, codename: &str) -> bool {
    matches!(
        version_id.trim(),
        "14.04" | "19.04" | "19.10" | "20.10" | "21.04" | "21.10" | "22.10" | "23.04" | "23.10"
    ) || matches!(
        codename.trim().to_lowercase().as_str(),
        "trusty" | "disco" | "eoan" | "groovy" | "hirsute" | "impish" | "kinetic" | "lunar" | "mantic"
    )
}

/// 根据远端系统画像与所选镜像源，构建精准换源脚本（覆盖 x86/ARM64/ARMv7、Debian 老版本归档、Ubuntu 过渡版、Jetson、RPi、Armbian、openEuler、Anolis、Alpine、OpenWrt、Embedded）
pub fn build_mirror_switch_script(
    probe: &HostProbeInfo,
    req: &MirrorSwitchReq,
) -> Result<String, String> {
    let base_opt = resolve_base_url(req)?;
    let mut lines = vec!["set -e".to_string()];

    match probe.distro_family {
        DistroFamily::Debian => {
            lines.push("export DEBIAN_FRONTEND=noninteractive".to_string());
            lines.push(
                "if [ ! -d /etc/apt/initbackup_orig ]; then\n\
  mkdir -p /etc/apt/initbackup_orig/sources.list.d\n\
  [ -f /etc/apt/sources.list ] && cp -a /etc/apt/sources.list /etc/apt/initbackup_orig/ || true\n\
  cp -a /etc/apt/sources.list.d/* /etc/apt/initbackup_orig/sources.list.d/ 2>/dev/null || true\n\
fi"
                .to_string(),
            );

            let is_ubuntu = probe.os_id == "ubuntu"
                || matches!(
                    probe.os_id.as_str(),
                    "linuxmint" | "pop" | "zorin" | "elementary" | "neon" | "ubuntukylin"
                )
                || !probe.ubuntu_codename.trim().is_empty();
            let x86 = is_x86_arch(&probe.arch);

            if is_ubuntu {
                let codename = if !probe.ubuntu_codename.trim().is_empty() {
                    probe.ubuntu_codename.trim().to_string()
                } else if !probe.version_codename.trim().is_empty() {
                    probe.version_codename.trim().to_string()
                } else {
                    "jammy".to_string()
                };
                let is_eol = is_ubuntu_interim_eol(&probe.version_id, &codename);

                let (base, sec_base) = if is_eol {
                    let u = match &base_opt {
                        Some(b) => format!("{}/ubuntu-old-releases/ubuntu", b),
                        None => "http://old-releases.ubuntu.com/ubuntu".to_string(),
                    };
                    (u.clone(), u)
                } else {
                    let b = match &base_opt {
                        Some(b) => {
                            let repo_dir = if x86 { "ubuntu" } else { "ubuntu-ports" };
                            format!("{}/{}", b, repo_dir)
                        }
                        None => {
                            if x86 {
                                "http://archive.ubuntu.com/ubuntu".to_string()
                            } else {
                                "http://ports.ubuntu.com/ubuntu-ports".to_string()
                            }
                        }
                    };
                    let s = match &base_opt {
                        Some(b) => {
                            let repo_dir = if x86 { "ubuntu" } else { "ubuntu-ports" };
                            format!("{}/{}", b, repo_dir)
                        }
                        None => {
                            if x86 {
                                "http://security.ubuntu.com/ubuntu".to_string()
                            } else {
                                "http://ports.ubuntu.com/ubuntu-ports".to_string()
                            }
                        }
                    };
                    (b, s)
                };

                if is_eol {
                    lines.push(
                        "mkdir -p /etc/apt/apt.conf.d\nprintf 'Acquire::Check-Valid-Until \"false\";\\n' > /etc/apt/apt.conf.d/99-init-ignore-valid"
                            .to_string(),
                    );
                }

                let deb822 = format!(
                    "Types: deb\nURIs: {base}\nSuites: {cn} {cn}-updates {cn}-backports\nComponents: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\nTypes: deb\nURIs: {sec}\nSuites: {cn}-security\nComponents: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n",
                    base = base,
                    sec = sec_base,
                    cn = codename
                );
                let classic = format!(
                    "# Generated by LinuxInitTool ({arch})\ndeb {base} {cn} main restricted universe multiverse\ndeb {base} {cn}-updates main restricted universe multiverse\ndeb {base} {cn}-backports main restricted universe multiverse\ndeb {sec} {cn}-security main restricted universe multiverse\n",
                    arch = probe.arch,
                    base = base,
                    sec = sec_base,
                    cn = codename
                );
                let deb822_b64 = B64.encode(deb822.as_bytes());
                let classic_b64 = B64.encode(classic.as_bytes());

                lines.push(format!(
                    "if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then\n\
  printf '%s' '{d822}' | base64 -d > /etc/apt/sources.list.d/ubuntu.sources\n\
  [ -f /etc/apt/sources.list ] && sed -i -E 's/^\\s*deb/# [moved-to-ubuntu.sources] deb/' /etc/apt/sources.list || true\n\
else\n\
  printf '%s' '{cls}' | base64 -d > /etc/apt/sources.list\n\
fi",
                    d822 = deb822_b64,
                    cls = classic_b64
                ));

                if probe.is_jetson {
                    lines.push(
                        "echo '提示: 已保留 NVIDIA Jetson 专属硬件源 (nvidia-l4t-apt-source.list 等)，仅加速 Ubuntu 系统基础源'"
                            .to_string(),
                    );
                }
            } else {
                // Debian / Raspberry Pi OS / Armbian(Debian base) / Bianbu / Kylin Desktop
                let codename = if !probe.version_codename.trim().is_empty() {
                    probe.version_codename.trim().to_string()
                } else {
                    "bookworm".to_string()
                };
                let ver_major: u32 = probe
                    .version_id
                    .split('.')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| match codename.as_str() {
                        "jessie" => 8,
                        "stretch" => 9,
                        "buster" => 10,
                        "bullseye" => 11,
                        "bookworm" => 12,
                        "trixie" => 13,
                        _ => 12,
                    });

                let components = if ver_major >= 12 {
                    "main contrib non-free non-free-firmware"
                } else {
                    "main contrib non-free"
                };

                let is_kali = probe.os_id == "kali";
                let is_deepin = probe.os_id == "deepin";
                let is_archived_debian = !is_kali
                    && !is_deepin
                    && (ver_major <= 10
                        || matches!(codename.as_str(), "wheezy" | "jessie" | "stretch" | "buster"));

                let (deb_base, sec_base) = if is_kali {
                    match &base_opt {
                        Some(b) => (format!("{}/kali", b), format!("{}/kali", b)),
                        None => (
                            "http://http.kali.org/kali".to_string(),
                            "http://http.kali.org/kali".to_string(),
                        ),
                    }
                } else if is_deepin {
                    match &base_opt {
                        Some(b) => (format!("{}/deepin", b), format!("{}/deepin", b)),
                        None => (
                            "https://community-packages.deepin.com/deepin".to_string(),
                            "https://community-packages.deepin.com/deepin".to_string(),
                        ),
                    }
                } else if is_archived_debian {
                    match &base_opt {
                        Some(b) => (
                            format!("{}/debian-archive/debian", b),
                            format!("{}/debian-archive/debian-security", b),
                        ),
                        None => (
                            "http://archive.debian.org/debian".to_string(),
                            "http://archive.debian.org/debian-security".to_string(),
                        ),
                    }
                } else {
                    match &base_opt {
                        Some(b) => (format!("{}/debian", b), format!("{}/debian-security", b)),
                        None => (
                            "http://deb.debian.org/debian".to_string(),
                            "http://security.debian.org/debian-security".to_string(),
                        ),
                    }
                };

                let sec_suite = if ver_major <= 10 {
                    format!("{}/updates", codename)
                } else {
                    format!("{}-security", codename)
                };

                if is_archived_debian {
                    lines.push(
                        "mkdir -p /etc/apt/apt.conf.d\nprintf 'Acquire::Check-Valid-Until \"false\";\\n' > /etc/apt/apt.conf.d/99-init-ignore-valid"
                            .to_string(),
                    );
                }

                let backports_line = if is_archived_debian {
                    String::new()
                } else {
                    format!("deb {base} {cn}-backports {comp}\n", base = deb_base, cn = codename, comp = components)
                };
                let suites_deb822 = if is_archived_debian {
                    format!("{cn} {cn}-updates", cn = codename)
                } else {
                    format!("{cn} {cn}-updates {cn}-backports", cn = codename)
                };

                let deb822 = format!(
                    "Types: deb\nURIs: {base}\nSuites: {suites}\nComponents: {comp}\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\nTypes: deb\nURIs: {sec}\nSuites: {sec_s}\nComponents: {comp}\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n",
                    base = deb_base,
                    sec = sec_base,
                    suites = suites_deb822,
                    sec_s = sec_suite,
                    comp = components
                );
                let classic = format!(
                    "# Generated by LinuxInitTool (Debian {cn})\ndeb {base} {cn} {comp}\ndeb {base} {cn}-updates {comp}\n{bp}deb {sec} {sec_s} {comp}\n",
                    base = deb_base,
                    sec = sec_base,
                    cn = codename,
                    bp = backports_line,
                    sec_s = sec_suite,
                    comp = components
                );

                let deb822_b64 = B64.encode(deb822.as_bytes());
                let classic_b64 = B64.encode(classic.as_bytes());

                lines.push(format!(
                    "if [ -f /etc/apt/sources.list.d/debian.sources ]; then\n\
  printf '%s' '{d822}' | base64 -d > /etc/apt/sources.list.d/debian.sources\n\
  [ -f /etc/apt/sources.list ] && sed -i -E 's/^\\s*deb/# [moved-to-debian.sources] deb/' /etc/apt/sources.list || true\n\
else\n\
  printf '%s' '{cls}' | base64 -d > /etc/apt/sources.list\n\
fi",
                    d822 = deb822_b64,
                    cls = classic_b64
                ));
            }

            // 树莓派专属源联动替换
            if probe.is_raspbian {
                let rpi_url = match &base_opt {
                    Some(b) => format!("{}/raspberrypi", b),
                    None => "http://archive.raspberrypi.com/debian".to_string(),
                };
                lines.push(format!(
                    "if [ -f /etc/apt/sources.list.d/raspi.list ]; then\n\
  sed -i -E 's|https?://[^/]+/(debian|raspberrypi)|{u}|g' /etc/apt/sources.list.d/raspi.list\n\
fi\n\
if [ -f /etc/apt/sources.list.d/raspi.sources ]; then\n\
  sed -i -E 's|URIs:\\s*https?://[^/]+/(debian|raspberrypi)|URIs: {u}|g' /etc/apt/sources.list.d/raspi.sources\n\
fi",
                    u = rpi_url
                ));
            }

            // Armbian 专属硬件层源联动替换
            if probe.is_armbian {
                let armbian_url = match &base_opt {
                    Some(b) => format!("{}/armbian", b),
                    None => "http://apt.armbian.com".to_string(),
                };
                lines.push(format!(
                    "if [ -f /etc/apt/sources.list.d/armbian.list ]; then\n\
  sed -i -E 's|https?://[^ ]+|{u}|g' /etc/apt/sources.list.d/armbian.list\n\
fi\n\
if [ -f /etc/apt/sources.list.d/armbian.sources ]; then\n\
  sed -i -E 's|URIs:\\s*https?://[^ ]+|URIs: {u}|g' /etc/apt/sources.list.d/armbian.sources\n\
fi",
                    u = armbian_url
                ));
            }

            if req.refresh_cache {
                lines.push("apt-get update".to_string());
            }
        }

        DistroFamily::Rhel => {
            lines.push(
                "if [ ! -d /etc/yum.repos.d/initbackup_orig ]; then\n\
  mkdir -p /etc/yum.repos.d/initbackup_orig\n\
  cp -a /etc/yum.repos.d/*.repo /etc/yum.repos.d/initbackup_orig/ 2>/dev/null || true\n\
fi"
                .to_string(),
            );

            let ver_major: u32 = probe
                .version_id
                .split('.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(9);

            if let Some(base) = &base_opt {
                if probe.os_id == "centos" && ver_major == 6 {
                    let repo_6 = format!(
                        "[base]\nname=CentOS-6.10 - Base ({base})\nbaseurl={base}/centos-vault/6.10/os/$basearch/\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-6\n\n[updates]\nname=CentOS-6.10 - Updates ({base})\nbaseurl={base}/centos-vault/6.10/updates/$basearch/\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-6\n",
                        base = base
                    );
                    let b64 = B64.encode(repo_6.as_bytes());
                    lines.push(format!(
                        "rm -f /etc/yum.repos.d/CentOS-*.repo\nprintf '%s' '{}' | base64 -d > /etc/yum.repos.d/CentOS-Base.repo",
                        b64
                    ));
                } else if probe.os_id == "centos" && ver_major == 7 {
                    let repo_7 = format!(
                        "[base]\nname=CentOS-7.9.2009 - Base ({base})\nbaseurl={base}/centos-vault/7.9.2009/os/$basearch/\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7\n\n[updates]\nname=CentOS-7.9.2009 - Updates ({base})\nbaseurl={base}/centos-vault/7.9.2009/updates/$basearch/\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7\n\n[extras]\nname=CentOS-7.9.2009 - Extras ({base})\nbaseurl={base}/centos-vault/7.9.2009/extras/$basearch/\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7\n",
                        base = base
                    );
                    let b64 = B64.encode(repo_7.as_bytes());
                    lines.push(format!(
                        "rm -f /etc/yum.repos.d/CentOS-*.repo\nprintf '%s' '{}' | base64 -d > /etc/yum.repos.d/CentOS-Base.repo",
                        b64
                    ));
                } else if probe.os_id == "centos" && ver_major == 8 {
                    let repo_8 = format!(
                        "[baseos]\nname=CentOS-8.5.2111 - BaseOS ({base})\nbaseurl={base}/centos-vault/8.5.2111/BaseOS/$basearch/os/\ngpgcheck=0\nenabled=1\n\n[appstream]\nname=CentOS-8.5.2111 - AppStream ({base})\nbaseurl={base}/centos-vault/8.5.2111/AppStream/$basearch/os/\ngpgcheck=0\nenabled=1\n\n[extras]\nname=CentOS-8.5.2111 - Extras ({base})\nbaseurl={base}/centos-vault/8.5.2111/extras/$basearch/os/\ngpgcheck=0\nenabled=1\n",
                        base = base
                    );
                    let b64 = B64.encode(repo_8.as_bytes());
                    lines.push(format!(
                        "rm -f /etc/yum.repos.d/CentOS-*.repo\nprintf '%s' '{}' | base64 -d > /etc/yum.repos.d/CentOS-Vault.repo",
                        b64
                    ));
                } else if probe.os_id == "centos" && ver_major >= 9 {
                    lines.push(format!(
                        "sed -i -E 's|^mirrorlist=|#mirrorlist=|g; s|^#?baseurl=https?://mirror\\.stream\\.centos\\.org|baseurl={base}/centos-stream|g' /etc/yum.repos.d/centos*.repo",
                        base = base
                    ));
                } else if probe.os_id == "rocky" {
                    lines.push(format!(
                        "sed -i -E 's|^mirrorlist=|#mirrorlist=|g; s|^#?baseurl=https?://dl\\.rockylinux\\.org/\\$contentdir|baseurl={base}/rocky|g; s|^baseurl=https?://[^/]+/rocky|baseurl={base}/rocky|g' /etc/yum.repos.d/[Rr]ocky*.repo",
                        base = base
                    ));
                } else if probe.os_id == "almalinux" {
                    lines.push(format!(
                        "sed -i -E 's|^mirrorlist=|#mirrorlist=|g; s|^#?baseurl=https?://repo\\.almalinux\\.org/almalinux|baseurl={base}/almalinux|g; s|^baseurl=https?://[^/]+/almalinux|baseurl={base}/almalinux|g' /etc/yum.repos.d/almalinux*.repo",
                        base = base
                    ));
                } else if probe.os_id == "openeuler" {
                    lines.push(format!(
                        "sed -i -E 's|^metalink=|#metalink=|g; s|https?://repo\\.openeuler\\.org|{base}/openeuler|g; s|https?://[^/]+/openeuler|{base}/openeuler|g' /etc/yum.repos.d/openEuler*.repo",
                        base = base
                    ));
                } else if probe.os_id == "anolis" {
                    lines.push(format!(
                        "sed -i -E 's|^metalink=|#metalink=|g; s|https?://mirrors\\.openanolis\\.cn/anolis|{base}/anolis|g; s|https?://[^/]+/anolis|{base}/anolis|g' /etc/yum.repos.d/AnolisOS*.repo",
                        base = base
                    ));
                } else if probe.os_id == "fedora" {
                    lines.push(format!(
                        "sed -i -E 's|^metalink=|#metalink=|g; s|^#?baseurl=https?://download\\.example/pub/fedora/linux|baseurl={base}/fedora|g; s|^#?baseurl=https?://download\\.fedoraproject\\.org/pub/fedora/linux|baseurl={base}/fedora|g; s|^baseurl=https?://[^/]+/fedora|baseurl={base}/fedora|g' /etc/yum.repos.d/fedora*.repo",
                        base = base
                    ));
                } else if probe.os_id == "ol" {
                    lines.push(format!(
                        "sed -i -E 's|https?://yum\\.oracle\\.com/repo|{base}/oracle|g' /etc/yum.repos.d/*.repo 2>/dev/null || true",
                        base = base
                    ));
                } else if probe.os_id == "alinux" {
                    lines.push(format!(
                        "sed -i -E 's|https?://mirrors\\.aliyun\\.com/alinux|{base}/alinux|g; s|https?://mirrors\\.cloud\\.aliyuncs\\.com/alinux|{base}/alinux|g' /etc/yum.repos.d/*.repo 2>/dev/null || true",
                        base = base
                    ));
                } else if probe.os_id == "opencloudos" {
                    lines.push(format!(
                        "sed -i -E 's|https?://mirrors\\.opencloudos\\.tech/opencloudos|{base}/opencloudos|g' /etc/yum.repos.d/*.repo 2>/dev/null || true",
                        base = base
                    ));
                } else if probe.os_id == "mageia" {
                    lines.push(format!(
                        "if command -v urpmi.removemedia >/dev/null 2>&1; then\n  urpmi.removemedia -a || true\n  urpmi.addmedia --distrib '{base}/mageia/distrib/$RELEASE/$ARCH'\nfi",
                        base = base
                    ));
                } else if probe.os_id == "kylin" {
                    lines.push(
                        "echo '提示: 检测到银河麒麟 RPM 源，已保留厂商 kylin*.repo 配置防止破坏授权源'".to_string(),
                    );
                } else {
                    lines.push(format!(
                        "echo '提示: 当前发行版 ({}) 已执行备份，保留现有 repo 结构'",
                        probe.os_id
                    ));
                }

                if req.configure_epel {
                    lines.push(format!(
                        "(command -v dnf >/dev/null 2>&1 && dnf install -y epel-release || yum install -y epel-release) >/dev/null 2>&1 || true\n\
if ls /etc/yum.repos.d/epel*.repo >/dev/null 2>&1; then\n\
  sed -i -E 's|^metalink=|#metalink=|g; s|^#?baseurl=https?://download\\.example/pub/epel|baseurl={base}/epel|g; s|^#?baseurl=https?://download\\.fedoraproject\\.org/pub/epel|baseurl={base}/epel|g; s|^baseurl=https?://[^/]+/epel|baseurl={base}/epel|g' /etc/yum.repos.d/epel*.repo\n\
fi",
                        base = base
                    ));
                }
            } else {
                lines.push(
                    "if [ -d /etc/yum.repos.d/initbackup_orig ]; then\n\
  rm -f /etc/yum.repos.d/*.repo\n\
  cp -a /etc/yum.repos.d/initbackup_orig/*.repo /etc/yum.repos.d/\n\
fi"
                    .to_string(),
                );
            }

            if req.refresh_cache {
                lines.push(
                    "if command -v dnf >/dev/null 2>&1; then dnf clean all && dnf makecache; elif command -v tdnf >/dev/null 2>&1; then tdnf clean all && tdnf makecache; elif command -v urpmi.update >/dev/null 2>&1; then urpmi.update -a; else yum clean all && yum makecache; fi"
                        .to_string(),
                );
            }
        }

        DistroFamily::Suse => {
            lines.push(
                "if [ ! -d /etc/zypp/initbackup_orig ]; then\n\
  mkdir -p /etc/zypp/initbackup_orig\n\
  cp -a /etc/zypp/repos.d/*.repo /etc/zypp/initbackup_orig/ 2>/dev/null || true\n\
fi"
                .to_string(),
            );
            let target = match &base_opt {
                Some(b) => format!("{}/opensuse", b),
                None => "https://download.opensuse.org".to_string(),
            };
            if probe.os_id.starts_with("sles") || probe.os_id == "sled" {
                lines.push(
                    "echo '提示: 检测到企业版 SLES，已备份 zypp 仓库并保留 SCC 订阅源'"
                        .to_string(),
                );
            } else {
                lines.push(format!(
                    "for rf in /etc/zypp/repos.d/*.repo; do\n\
  [ -f \"$rf\" ] || continue\n\
  sed -i -E 's|https?://download\\.opensuse\\.org|{u}|g; s|https?://[^/]+/opensuse|{u}|g' \"$rf\"\n\
done",
                    u = target
                ));
            }
            if req.refresh_cache {
                lines.push("zypper --non-interactive --gpg-auto-import-keys refresh".to_string());
            }
        }

        DistroFamily::Arch => {
            if probe.os_id == "manjaro" {
                let target = match &base_opt {
                    Some(b) => format!("{}/manjaro", b),
                    None => "https://repo.manjaro.org/repo".to_string(),
                };
                lines.push(format!(
                    "[ ! -f /etc/pacman.d/mirrorlist.initbackup.orig ] && cp -a /etc/pacman.d/mirrorlist /etc/pacman.d/mirrorlist.initbackup.orig || true\n\
printf '## Generated by LinuxInitTool\\nServer = {u}/stable/$repo/$arch\\n' > /etc/pacman.d/mirrorlist",
                    u = target
                ));
            } else {
                let is_arm = !is_x86_arch(&probe.arch);
                let server_line = match &base_opt {
                    Some(b) => {
                        if is_arm {
                            format!("Server = {}/archlinuxarm/$arch/$repo", b)
                        } else {
                            format!("Server = {}/archlinux/$repo/os/$arch", b)
                        }
                    }
                    None => {
                        if is_arm {
                            "Server = http://mirror.archlinuxarm.org/$arch/$repo".to_string()
                        } else {
                            "Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch".to_string()
                        }
                    }
                };
                lines.push(format!(
                    "[ -f /etc/pacman.d/mirrorlist ] && [ ! -f /etc/pacman.d/mirrorlist.initbackup.orig ] && cp -a /etc/pacman.d/mirrorlist /etc/pacman.d/mirrorlist.initbackup.orig || true\n\
printf '## Generated by LinuxInitTool\\n{sl}\\n' > /etc/pacman.d/mirrorlist",
                    sl = server_line
                ));
            }
            if req.refresh_cache {
                lines.push("pacman -Syy --noconfirm".to_string());
            }
        }

        DistroFamily::Gentoo => {
            let target = match &base_opt {
                Some(b) => format!("{}/gentoo", b),
                None => "https://distfiles.gentoo.org".to_string(),
            };
            lines.push(format!(
                "[ -f /etc/portage/make.conf ] && [ ! -f /etc/portage/make.conf.initbackup.orig ] && cp -a /etc/portage/make.conf /etc/portage/make.conf.initbackup.orig || true\n\
mkdir -p /etc/portage\n\
touch /etc/portage/make.conf\n\
sed -i '/^GENTOO_MIRRORS=/d' /etc/portage/make.conf\n\
echo 'GENTOO_MIRRORS=\"{u}\"' >> /etc/portage/make.conf",
                u = target
            ));
            if req.refresh_cache {
                lines.push("emerge --sync || emerge-webrsync || true".to_string());
            }
        }

        DistroFamily::Void => {
            let target = match &base_opt {
                Some(b) => format!("{}/voidlinux", b),
                None => "https://repo-default.voidlinux.org".to_string(),
            };
            lines.push(format!(
                "mkdir -p /etc/xbps.d\n\
cp -f /usr/share/xbps.d/*-repository-*.conf /etc/xbps.d/ 2>/dev/null || true\n\
for xf in /etc/xbps.d/*-repository-*.conf; do\n\
  [ -f \"$xf\" ] && sed -i -E 's|https?://repo[^/]*\\.voidlinux\\.org|{u}|g; s|https?://[^/]+/voidlinux|{u}|g' \"$xf\" || true\n\
done",
                u = target
            ));
            if req.refresh_cache {
                lines.push("xbps-install -S".to_string());
            }
        }

        DistroFamily::Slackware => {
            let ver = if probe.version_id.trim().is_empty() {
                "15.0"
            } else {
                probe.version_id.trim()
            };
            let arch_dir = if probe.arch == "x86_64" {
                "slackware64"
            } else {
                "slackware"
            };
            let target = match &base_opt {
                Some(b) => format!("{}/slackware/{}-{}/", b, arch_dir, ver),
                None => format!("https://mirrors.slackware.com/slackware/{}-{}/", arch_dir, ver),
            };
            lines.push(format!(
                "if [ -f /etc/slackpkg/mirrors ]; then\n\
  [ ! -f /etc/slackpkg/mirrors.initbackup.orig ] && cp -a /etc/slackpkg/mirrors /etc/slackpkg/mirrors.initbackup.orig || true\n\
  printf '# Generated by LinuxInitTool\\n{u}\\n' > /etc/slackpkg/mirrors\n\
fi",
                u = target
            ));
            if req.refresh_cache {
                lines.push("command -v slackpkg >/dev/null 2>&1 && slackpkg -batch=on update || true".to_string());
            }
        }

        DistroFamily::ClearLinux => {
            if let Some(b) = &base_opt {
                lines.push(format!("swupd mirror -s {}/clear/update || true", b));
            } else {
                lines.push("swupd mirror -u || true".to_string());
            }
        }

        DistroFamily::Solus | DistroFamily::NixOs => {
            lines.push(format!(
                "echo '提示: 当前发行版 ({}) 采用专属/声明式仓库通道，已保留系统默认通道'",
                probe.os_pretty_name
            ));
        }

        DistroFamily::Alpine => {
            lines.push(
                "[ ! -f /etc/apk/repositories.initbackup.orig ] && cp -a /etc/apk/repositories /etc/apk/repositories.initbackup.orig || true"
                    .to_string(),
            );
            let target = match &base_opt {
                Some(b) => format!("{}/alpine", b),
                None => "https://dl-cdn.alpinelinux.org/alpine".to_string(),
            };
            lines.push(format!(
                "sed -i -E 's|https?://[^/]+/alpine|{u}|g' /etc/apk/repositories",
                u = target
            ));
            if req.refresh_cache {
                lines.push("apk update".to_string());
            }
        }

        DistroFamily::OpenWrt => {
            lines.push(
                "if [ -f /etc/opkg/distfeeds.conf ]; then\n\
  [ ! -f /etc/opkg/distfeeds.conf.initbackup.orig ] && cp -a /etc/opkg/distfeeds.conf /etc/opkg/distfeeds.conf.initbackup.orig || true\n\
fi"
                .to_string(),
            );
            let sub = if probe.os_id == "immortalwrt" {
                "immortalwrt"
            } else {
                "openwrt"
            };
            let target = match &base_opt {
                Some(b) => format!("{}/{}", b, sub),
                None => format!("https://downloads.{}.org", sub),
            };
            lines.push(format!(
                "if [ -f /etc/opkg/distfeeds.conf ]; then\n\
  sed -i -E 's|https?://downloads\\.(openwrt|immortalwrt)\\.org|{u}|g; s|https?://[^/]+/(openwrt|immortalwrt)|{u}|g' /etc/opkg/distfeeds.conf\n\
fi",
                u = target
            ));
            if req.refresh_cache {
                lines.push("opkg update || true".to_string());
            }
        }

        DistroFamily::Embedded => {
            return Ok(
                "echo '当前系统为无包管理器的定制嵌入式固件 (Buildroot/Yocto)，安全跳过软件源切换'"
                    .to_string(),
            );
        }

        DistroFamily::Other => {
            return Err(format!(
                "暂未内置发行版 '{}' ({}) 的自动换源模板，请在常用基线的自定义脚本中手动配置",
                probe.os_pretty_name, probe.os_id
            ));
        }
    }

    lines.push("echo '软件源配置已更新完成！'".to_string());
    Ok(lines.join("\n"))
}

pub fn build_restore_mirror_backup_script(probe: &HostProbeInfo) -> String {
    match probe.distro_family {
        DistroFamily::Debian => "set -e\n\
if [ ! -d /etc/apt/initbackup_orig ]; then echo 'ERROR: 未找到初始软件源备份目录 /etc/apt/initbackup_orig' >&2; exit 1; fi\n\
[ -f /etc/apt/initbackup_orig/sources.list ] && cp -af /etc/apt/initbackup_orig/sources.list /etc/apt/sources.list || true\n\
cp -af /etc/apt/initbackup_orig/sources.list.d/* /etc/apt/sources.list.d/ 2>/dev/null || true\n\
rm -f /etc/apt/apt.conf.d/99-init-ignore-valid\n\
apt-get update\n\
echo '已成功还原初始 APT 软件源备份'"
            .to_string(),
        DistroFamily::Rhel => "set -e\n\
if [ ! -d /etc/yum.repos.d/initbackup_orig ]; then echo 'ERROR: 未找到初始软件源备份目录 /etc/yum.repos.d/initbackup_orig' >&2; exit 1; fi\n\
rm -f /etc/yum.repos.d/*.repo\n\
cp -af /etc/yum.repos.d/initbackup_orig/*.repo /etc/yum.repos.d/\n\
if command -v dnf >/dev/null 2>&1; then dnf clean all && dnf makecache; else yum clean all && yum makecache; fi\n\
echo '已成功还原初始 YUM/DNF 软件源备份'"
            .to_string(),
        DistroFamily::Alpine => "set -e\n\
if [ ! -f /etc/apk/repositories.initbackup.orig ]; then echo 'ERROR: 未找到 /etc/apk/repositories.initbackup.orig 备份' >&2; exit 1; fi\n\
cp -af /etc/apk/repositories.initbackup.orig /etc/apk/repositories\n\
apk update\n\
echo '已成功还原初始 Alpine APK 软件源备份'"
            .to_string(),
        DistroFamily::OpenWrt => "set -e\n\
if [ ! -f /etc/opkg/distfeeds.conf.initbackup.orig ]; then echo 'ERROR: 未找到 /etc/opkg/distfeeds.conf.initbackup.orig 备份' >&2; exit 1; fi\n\
cp -af /etc/opkg/distfeeds.conf.initbackup.orig /etc/opkg/distfeeds.conf\n\
opkg update || true\n\
echo '已成功还原初始 OpenWrt OPKG 软件源备份'"
            .to_string(),
        DistroFamily::Suse => "set -e\n\
if [ ! -d /etc/zypp/initbackup_orig ]; then echo 'ERROR: 未找到 /etc/zypp/initbackup_orig 备份' >&2; exit 1; fi\n\
rm -f /etc/zypp/repos.d/*.repo\n\
cp -af /etc/zypp/initbackup_orig/*.repo /etc/zypp/repos.d/\n\
zypper --non-interactive --gpg-auto-import-keys refresh\n\
echo '已成功还原初始 Zypper 软件源备份'"
            .to_string(),
        DistroFamily::Arch => "set -e\n\
if [ ! -f /etc/pacman.d/mirrorlist.initbackup.orig ]; then echo 'ERROR: 未找到 /etc/pacman.d/mirrorlist.initbackup.orig 备份' >&2; exit 1; fi\n\
cp -af /etc/pacman.d/mirrorlist.initbackup.orig /etc/pacman.d/mirrorlist\n\
pacman -Syy --noconfirm\n\
echo '已成功还原初始 Arch mirrorlist 备份'"
            .to_string(),
        DistroFamily::Gentoo => "set -e\n\
if [ ! -f /etc/portage/make.conf.initbackup.orig ]; then echo 'ERROR: 未找到 make.conf.initbackup.orig 备份' >&2; exit 1; fi\n\
cp -af /etc/portage/make.conf.initbackup.orig /etc/portage/make.conf\n\
echo '已成功还原 Gentoo Portage make.conf 备份'"
            .to_string(),
        DistroFamily::Void => "set -e\n\
rm -f /etc/xbps.d/*-repository-*.conf\n\
xbps-install -S\n\
echo '已还原 Void Linux 默认 XBPS 仓库配置'"
            .to_string(),
        DistroFamily::Slackware => "set -e\n\
if [ ! -f /etc/slackpkg/mirrors.initbackup.orig ]; then echo 'ERROR: 未找到 /etc/slackpkg/mirrors.initbackup.orig 备份' >&2; exit 1; fi\n\
cp -af /etc/slackpkg/mirrors.initbackup.orig /etc/slackpkg/mirrors\n\
echo '已成功还原 Slackware slackpkg mirrors 备份'"
            .to_string(),
        DistroFamily::Solus | DistroFamily::NixOs | DistroFamily::ClearLinux | DistroFamily::Embedded | DistroFamily::Other => {
            "echo '当前发行版无自动备份记录'".to_string()
        }
    }
}

pub async fn exec_switch_mirror(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &MirrorSwitchReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_mirror_switch_script(probe, req).map_err(anyhow::Error::msg)?;
    let out = session.exec_privileged(&script, app, "一键换源").await?;
    if out.exit_code != 0 {
        anyhow::bail!("切换软件源失败: {}", out.combined_error());
    }
    Ok("软件源切换并刷新缓存成功".to_string())
}

pub async fn exec_restore_mirror(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_restore_mirror_backup_script(probe);
    let out = session
        .exec_privileged(&script, app, "恢复原软件源")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("恢复原软件源失败: {}", out.combined_error());
    }
    Ok("已恢复至工具修改前的原始软件源并刷新缓存".to_string())
}
