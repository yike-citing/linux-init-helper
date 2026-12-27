use crate::models::{BootScriptConfigReq, HostProbeInfo, LocalScriptReadResult};
use crate::ops::shell_util::{sh_quote, validate_linux_username};
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::fs;
use std::path::Path;

fn sanitize_boot_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err("开机脚本服务名称长度需在 1~48 个字符之间".to_string());
    }
    let first = trimmed.chars().next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err("开机脚本服务名称需以英文字母或数字开头".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("开机脚本服务名称仅允许包含英文字母、数字、连字符(-)和下划线(_)".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_unit_list(units: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for u in units {
        let t = u.trim();
        if t.is_empty() {
            continue;
        }
        if !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
        {
            return Err(format!("无效的开机依赖单元名称: {}", t));
        }
        out.push(t.to_string());
    }
    Ok(out)
}

fn validate_install_target(target: &str, init_system: &str) -> Result<String, String> {
    let t = target.trim();
    if t.is_empty() {
        return Ok(match init_system {
            "systemd" => "multi-user.target".to_string(),
            "openrc" => "default".to_string(),
            _ => "multi-user".to_string(),
        });
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    {
        return Err(format!("无效的目标阶段/运行级名称: {}", t));
    }
    Ok(t.to_string())
}

/// 严格校验 systemd/Init 工作目录：严禁 `\n`/`\r`/控制字符防 unit 指令注入
pub fn validate_working_dir(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control() || c == '\n' || c == '\r' || c == '\0') {
        return Err("工作目录严禁包含换行符或控制字符（防 systemd unit 注入）".to_string());
    }
    let t = raw.trim();
    if t.is_empty() {
        return Ok(String::new());
    }
    if !t.starts_with('/') {
        return Err(format!("工作目录必须为绝对路径（以 / 开头）: '{}'", t));
    }
    if t.contains(['\'', '"', '`', '$', ';', '|', '&', '<', '>']) {
        return Err(format!("工作目录包含非法 Shell/Unit 元字符: '{}'", t));
    }
    Ok(t.to_string())
}

/// 严格校验远端脚本绝对路径：防止换行/空白/Shell 元字符注入
pub fn validate_remote_script_path(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("远端脚本部署路径严禁包含空白或控制字符".to_string());
    }
    let p = raw.trim();
    if !p.starts_with('/') || p.len() > 256 || p.contains("..") {
        return Err(format!("远端脚本部署路径必须为合法绝对路径: '{}'", p));
    }
    if !p
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
    {
        return Err(format!(
            "远端脚本部署路径仅允许字母、数字、/、_、-、.: '{}'",
            p
        ));
    }
    Ok(p.to_string())
}

/// 严格校验启动参数列表：严禁换行/控制字符及 Shell 命令拼接符，返回安全切分后的参数 token 列表
pub fn validate_and_split_script_args(raw: &str) -> Result<Vec<String>, String> {
    if raw.chars().any(|c| c.is_control() || c == '\n' || c == '\r' || c == '\0') {
        return Err("脚本启动参数严禁包含换行符或控制字符".to_string());
    }
    let t = raw.trim();
    if t.is_empty() {
        return Ok(Vec::new());
    }
    if t.contains(['`', ';', '|', '&', '<', '>', '\\']) || t.contains("$(") {
        return Err(format!(
            "脚本启动参数包含高危 Shell 注入元字符（`;` `|` `&` `` ` `` `$(` `<` `>` `\\`）: '{}'",
            t
        ));
    }
    let tokens: Vec<String> = t.split_whitespace().map(|s| s.to_string()).collect();
    for tok in &tokens {
        if tok.contains(['\'', '"', '$']) {
            return Err(format!("脚本启动参数不允许未转义引号或变量展开: '{}'", tok));
        }
    }
    Ok(tokens)
}

fn format_sh_exec(remote_path: &str, args: &[String]) -> String {
    let mut parts = vec![sh_quote(remote_path)];
    for a in args {
        parts.push(sh_quote(a));
    }
    parts.join(" ")
}

fn format_systemd_exec(remote_path: &str, args: &[String]) -> String {
    if args.is_empty() {
        remote_path.to_string()
    } else {
        format!("{} {}", remote_path, args.join(" "))
    }
}

fn map_unit_to_openrc_dep(unit: &str) -> String {
    let clean = unit
        .trim()
        .trim_end_matches(".target")
        .trim_end_matches(".service");
    match clean {
        "network" | "network-online" | "NetworkManager" | "systemd-networkd" => "net".to_string(),
        "local-fs" => "localmount".to_string(),
        "remote-fs" => "netmount".to_string(),
        "time-sync" => "chronyd".to_string(),
        "sshd" | "ssh" => "sshd".to_string(),
        "docker" => "docker".to_string(),
        "multi-user" | "graphical" => String::new(),
        other => other.to_string(),
    }
}

/// 读取 Windows 本地脚本文件，剥离 UTF-8 BOM 并自动将 CRLF 转换为 Linux LF 换行符
pub fn read_local_script(file_path: &str) -> Result<LocalScriptReadResult, String> {
    let p = Path::new(file_path.trim());
    if !p.exists() || !p.is_file() {
        return Err(format!("未找到本地脚本文件: {}", file_path));
    }
    let bytes = fs::read(p).map_err(|e| format!("读取本地脚本文件失败: {}", e))?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("本地脚本文件体积超过 2MB 限制".to_string());
    }
    let raw = String::from_utf8(bytes)
        .map_err(|_| "脚本文件不是有效的 UTF-8 文本格式（请先另存为 UTF-8 编码）".to_string())?;
    let stripped = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let had_crlf = stripped.contains("\r\n") || stripped.contains('\r');
    let content_lf = stripped.replace("\r\n", "\n").replace('\r', "\n");
    let line_count = content_lf.lines().count().max(1);

    let file_name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("custom-boot.sh")
        .to_string();
    let stem = p
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("custom-boot");
    let mut suggested: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while suggested.contains("--") {
        suggested = suggested.replace("--", "-");
    }
    suggested = suggested.trim_matches(|c| c == '-' || c == '_').to_string();
    if suggested.is_empty() || !suggested.chars().next().unwrap().is_ascii_alphanumeric() {
        suggested = "custom-boot".to_string();
    }
    if suggested.len() > 40 {
        suggested.truncate(40);
    }

    Ok(LocalScriptReadResult {
        file_path: p.to_string_lossy().to_string(),
        file_name,
        suggested_service_name: suggested,
        content_lf,
        had_crlf,
        line_count,
    })
}

/// 根据目标系统 Init 类型（systemd / openrc / procd / runit / dinit / upstart / bsd_rc / sysvinit）生成开机脚本部署与启动编排脚本
pub fn build_boot_script_deploy_script(
    probe: &HostProbeInfo,
    req: &BootScriptConfigReq,
) -> Result<String, String> {
    let clean_name = sanitize_boot_name(&req.name)?;

    let run_user = if req.run_user.trim().is_empty() {
        "root".to_string()
    } else {
        let u = req.run_user.trim().to_string();
        if u != "root" {
            validate_linux_username(&u)?;
        }
        u
    };

    let raw_script = if !req.script_content.trim().is_empty() {
        req.script_content.clone()
    } else if let Some(lp) = &req.local_script_path {
        if !lp.trim().is_empty() {
            read_local_script(lp)?.content_lf
        } else {
            return Err("请填写开机脚本内容或选择一个本地脚本文件".to_string());
        }
    } else {
        return Err("请填写开机脚本内容或选择一个本地脚本文件".to_string());
    };

    let mut normalized_body = raw_script
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&raw_script)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let default_shebang = if probe.is_busybox
        || matches!(
            probe.distro_family,
            crate::models::DistroFamily::Alpine | crate::models::DistroFamily::OpenWrt
        ) {
        "#!/bin/sh"
    } else {
        "#!/usr/bin/env bash"
    };
    if !normalized_body.trim_start().starts_with("#!") {
        normalized_body = format!("{}\n{}", default_shebang, normalized_body);
    }
    if !normalized_body.ends_with('\n') {
        normalized_body.push('\n');
    }

    let remote_path = if req.remote_script_path.trim().is_empty() {
        if probe.init_system == "procd" {
            format!("/etc/init-scripts/{}.sh", clean_name)
        } else {
            format!("/usr/local/bin/{}.sh", clean_name)
        }
    } else {
        validate_remote_script_path(&req.remote_script_path)?
    };

    let working_dir_clean = match &req.working_dir {
        Some(wd) => {
            let clean = validate_working_dir(wd)?;
            if clean.is_empty() { None } else { Some(clean) }
        }
        None => None,
    };

    let arg_tokens = validate_and_split_script_args(&req.script_args)?;
    let args_joined_plain = arg_tokens.join(" ");
    let exec_cmd_sh = format_sh_exec(&remote_path, &arg_tokens);
    let exec_cmd_systemd = format_systemd_exec(&remote_path, &arg_tokens);

    let after_units = validate_unit_list(&req.after_units)?;
    let before_units = validate_unit_list(&req.before_units)?;
    let install_target = validate_install_target(&req.install_target, &probe.init_system)?;
    let prio = req.sysv_priority.clamp(10, 99);
    let delay_sec = req.delay_sec.min(86400);
    let timeout_sec = req.timeout_sec.clamp(5, 86400);
    let is_daemon = req.run_type.trim() == "daemon";
    let timing_mode = req.timing_mode.trim();

    let desc: String = if req.description.trim().is_empty() {
        format!("LinuxInitTool Custom Boot Script ({})", clean_name)
    } else {
        req.description
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
    };

    let script_b64 = B64.encode(normalized_body.as_bytes());
    let remote_q = sh_quote(&remote_path);
    let user_q = sh_quote(&run_user);

    let mut lines = vec![
        "set -e".to_string(),
        format!(
            "id {u} >/dev/null 2>&1 || (echo 'ERROR: 运行用户不存在' >&2 && exit 1)",
            u = user_q
        ),
        format!(
            "mkdir -p \"$(dirname {rp})\"\n\
printf '%s' '{b64}' | base64 -d > {rp}\n\
chmod 0755 {rp}\n\
chown {u} {rp} 2>/dev/null || true\n\
if command -v restorecon >/dev/null 2>&1; then restorecon {rp} >/dev/null 2>&1 || true; fi",
            rp = remote_q,
            b64 = script_b64,
            u = user_q
        ),
    ];

    match probe.init_system.as_str() {
        "systemd" => {
            let svc_name = format!("linux-init-boot-{}.service", clean_name);
            let timer_name = format!("linux-init-boot-{}.timer", clean_name);
            let svc_path = format!("/etc/systemd/system/{}", svc_name);
            let timer_path = format!("/etc/systemd/system/{}", timer_name);

            let mut unit_lines = vec![
                "# ManagedBy=LinuxInitTool".to_string(),
                "[Unit]".to_string(),
                format!("Description={}", desc),
            ];
            if !after_units.is_empty() {
                unit_lines.push(format!("After={}", after_units.join(" ")));
                if after_units.iter().any(|u| u == "network-online.target") {
                    unit_lines.push("Wants=network-online.target".to_string());
                }
            }
            if !before_units.is_empty() {
                unit_lines.push(format!("Before={}", before_units.join(" ")));
            }

            unit_lines.push(String::new());
            unit_lines.push("[Service]".to_string());
            if is_daemon {
                unit_lines.push("Type=simple".to_string());
                unit_lines.push("Restart=on-failure".to_string());
                unit_lines.push("RestartSec=5s".to_string());
            } else {
                unit_lines.push("Type=oneshot".to_string());
                unit_lines.push("RemainAfterExit=yes".to_string());
            }
            unit_lines.push(format!("User={}", run_user));
            if let Some(ref wd_t) = working_dir_clean {
                unit_lines.push(format!("WorkingDirectory={}", wd_t));
            }
            if timing_mode == "after_dep_delay" && delay_sec > 0 {
                unit_lines.push(format!("ExecStartPre=/bin/sleep {}", delay_sec));
            }
            unit_lines.push(format!("ExecStart={}", exec_cmd_systemd));
            unit_lines.push(format!("TimeoutStartSec={}", timeout_sec));
            unit_lines.push("StandardOutput=journal".to_string());
            unit_lines.push("StandardError=journal".to_string());

            if timing_mode != "on_boot_timer" || delay_sec == 0 {
                unit_lines.push(String::new());
                unit_lines.push("[Install]".to_string());
                unit_lines.push(format!("WantedBy={}", install_target));
            }
            let unit_body = format!("{}\n", unit_lines.join("\n"));
            let unit_b64 = B64.encode(unit_body.as_bytes());
            lines.push(format!(
                "printf '%s' '{ub64}' | base64 -d > {sp}\nchmod 0644 {sp}",
                ub64 = unit_b64,
                sp = sh_quote(&svc_path)
            ));

            if timing_mode == "on_boot_timer" && delay_sec > 0 {
                let timer_body = format!(
                    "# ManagedBy=LinuxInitTool\n[Unit]\nDescription=Boot Delay Timer for {n} (+{d}s)\n\n[Timer]\nOnBootSec={d}s\nAccuracySec=1s\nUnit={svc}\n\n[Install]\nWantedBy=timers.target\n",
                    n = clean_name,
                    d = delay_sec,
                    svc = svc_name
                );
                let timer_b64 = B64.encode(timer_body.as_bytes());
                lines.push(format!(
                    "printf '%s' '{tb64}' | base64 -d > {tp}\nchmod 0644 {tp}\n\
systemctl daemon-reload\n\
systemctl disable {sn} >/dev/null 2>&1 || true\n\
systemctl enable --now {tn}",
                    tb64 = timer_b64,
                    tp = sh_quote(&timer_path),
                    sn = sh_quote(&svc_name),
                    tn = sh_quote(&timer_name)
                ));
            } else {
                lines.push(format!(
                    "if [ -f {tp} ]; then systemctl disable --now {tn} >/dev/null 2>&1 || true; rm -f {tp}; fi\n\
systemctl daemon-reload\n\
systemctl enable {sn}",
                    tp = sh_quote(&timer_path),
                    tn = sh_quote(&timer_name),
                    sn = sh_quote(&svc_name)
                ));
            }

            if req.run_immediately {
                let noblock = if is_daemon { " --no-block" } else { "" };
                lines.push(format!(
                    "systemctl restart{} {}",
                    noblock,
                    sh_quote(&svc_name)
                ));
            }
        }

        "openrc" => {
            let init_name = format!("linux-init-{}", clean_name);
            let init_path = format!("/etc/init.d/{}", init_name);
            let mapped_after: Vec<String> = after_units
                .iter()
                .map(|u| map_unit_to_openrc_dep(u))
                .filter(|s| !s.is_empty())
                .collect();
            let mapped_before: Vec<String> = before_units
                .iter()
                .map(|u| map_unit_to_openrc_dep(u))
                .filter(|s| !s.is_empty())
                .collect();

            let mut dep_lines = Vec::new();
            if !mapped_after.is_empty() {
                dep_lines.push(format!("    after {}", mapped_after.join(" ")));
            }
            if !mapped_before.is_empty() {
                dep_lines.push(format!("    before {}", mapped_before.join(" ")));
            }
            if dep_lines.is_empty() {
                dep_lines.push("    after net".to_string());
            }

            let delay_prefix = if delay_sec > 0 && timing_mode != "immediate" {
                format!("sleep {} && ", delay_sec)
            } else {
                String::new()
            };
            let bg_flag =
                if is_daemon || (!delay_prefix.is_empty() && timing_mode == "on_boot_timer") {
                    "command_background=\"yes\"\npidfile=\"/run/${RC_SVCNAME}.pid\"\n"
                } else {
                    ""
                };
            let cmd_body = if delay_prefix.is_empty() {
                format!(
                    "command=\"{}\"\ncommand_args=\"{}\"",
                    remote_path, args_joined_plain
                )
            } else {
                format!(
                    "command=\"/bin/sh\"\ncommand_args=\"-c {}\"",
                    format!("{}exec {}", delay_prefix, exec_cmd_sh).replace('"', "\\\"")
                )
            };

            let openrc_body = format!(
                "#!/sbin/openrc-run\n# ManagedBy=LinuxInitTool\ndescription=\"{desc}\"\ncommand_user=\"{u}\"\n{cmd}\n{bg}\ndepend() {{\n{deps}\n}}\n",
                desc = desc.replace('"', "\\\""),
                u = run_user,
                cmd = cmd_body,
                bg = bg_flag,
                deps = dep_lines.join("\n")
            );
            let b64 = B64.encode(openrc_body.as_bytes());
            lines.push(format!(
                "printf '%s' '{b64}' | base64 -d > {ip}\n\
chmod 0755 {ip}\n\
rc-update add {iname} {rl}",
                b64 = b64,
                ip = sh_quote(&init_path),
                iname = sh_quote(&init_name),
                rl = sh_quote(&install_target)
            ));
            if req.run_immediately {
                lines.push(format!("rc-service {} restart", sh_quote(&init_name)));
            }
        }

        "procd" => {
            let init_name = format!("linux-init-{}", clean_name);
            let init_path = format!("/etc/init.d/{}", init_name);
            let respawn_line = if is_daemon {
                "    procd_set_param respawn\n"
            } else {
                ""
            };
            let cmd_exec = if delay_sec > 0 && timing_mode != "immediate" {
                format!(
                    "    procd_set_param command /bin/sh -c {}",
                    sh_quote(&format!("sleep {} && exec {}", delay_sec, exec_cmd_sh))
                )
            } else {
                format!("    procd_set_param command {}", exec_cmd_sh)
            };

            let procd_body = format!(
                "#!/bin/sh /etc/rc.common\n# ManagedBy=LinuxInitTool\n# {desc}\nUSE_PROCD=1\nSTART={prio}\nSTOP=15\n\nstart_service() {{\n    procd_open_instance\n{cmd}\n{resp}    procd_set_param stdout 1\n    procd_set_param stderr 1\n    procd_close_instance\n}}\n",
                desc = desc,
                prio = prio,
                cmd = cmd_exec,
                resp = respawn_line
            );
            let b64 = B64.encode(procd_body.as_bytes());
            lines.push(format!(
                "printf '%s' '{b64}' | base64 -d > {ip}\n\
chmod 0755 {ip}\n\
{ip} enable",
                b64 = b64,
                ip = sh_quote(&init_path)
            ));
            if req.run_immediately {
                lines.push(format!("{} restart", sh_quote(&init_path)));
            }
        }

        "runit" => {
            let sv_name = format!("linux-init-{}", clean_name);
            let sv_dir = format!("/etc/sv/{}", sv_name);
            let run_path = format!("{}/run", sv_dir);
            let sleep_line = if delay_sec > 0 && timing_mode != "immediate" {
                format!("sleep {}\n", delay_sec)
            } else {
                String::new()
            };
            let run_body = if is_daemon {
                format!(
                    "#!/bin/sh\n# ManagedBy=LinuxInitTool\n# {desc}\nexec 2>&1\n{sl}exec {cmd}\n",
                    desc = desc,
                    sl = sleep_line,
                    cmd = exec_cmd_sh
                )
            } else {
                format!(
                    "#!/bin/sh\n# ManagedBy=LinuxInitTool\n# {desc}\nexec 2>&1\n{sl}{cmd}\npause 2>/dev/null || sleep 864000\n",
                    desc = desc,
                    sl = sleep_line,
                    cmd = exec_cmd_sh
                )
            };
            let b64 = B64.encode(run_body.as_bytes());
            lines.push(format!(
                "mkdir -p {sd}\n\
printf '%s' '{b64}' | base64 -d > {rp}\n\
chmod 0755 {rp}\n\
SV_BASE=$([ -d /run/runit/service ] && echo /run/runit/service || echo /var/service)\n\
ln -sf {sd} \"$SV_BASE/{sn}\"\n\
{run_now}",
                sd = sh_quote(&sv_dir),
                b64 = b64,
                rp = sh_quote(&run_path),
                sn = sv_name,
                run_now = if req.run_immediately {
                    format!("sleep 1 && sv restart {} || true", sh_quote(&sv_name))
                } else {
                    "true".to_string()
                }
            ));
        }

        "dinit" => {
            let unit_name = format!("linux-init-{}", clean_name);
            let unit_path = format!("/etc/dinit.d/{}", unit_name);
            let dinit_type = if is_daemon { "process" } else { "scripted" };
            let cmd_val = if delay_sec > 0 && timing_mode != "immediate" {
                format!("/bin/sh -c \"sleep {} && exec {}\"", delay_sec, exec_cmd_systemd)
            } else {
                exec_cmd_systemd.clone()
            };
            let mut dlines = vec![
                "# ManagedBy=LinuxInitTool".to_string(),
                format!("type = {}", dinit_type),
                format!("command = {}", cmd_val),
                "logfile = /var/log/dinit-linux-init.log".to_string(),
            ];
            for au in &after_units {
                let clean_u = au.trim_end_matches(".service").trim_end_matches(".target");
                if !clean_u.is_empty() {
                    dlines.push(format!("depends-on = {}", clean_u));
                }
            }
            let dbody = format!("{}\n", dlines.join("\n"));
            let b64 = B64.encode(dbody.as_bytes());
            lines.push(format!(
                "mkdir -p /etc/dinit.d\n\
printf '%s' '{b64}' | base64 -d > {up}\n\
dinitctl enable {un}",
                b64 = b64,
                up = sh_quote(&unit_path),
                un = sh_quote(&unit_name)
            ));
            if req.run_immediately {
                lines.push(format!("dinitctl restart {}", sh_quote(&unit_name)));
            }
        }

        "upstart" => {
            let job_name = format!("linux-init-{}", clean_name);
            let job_path = format!("/etc/init/{}.conf", job_name);
            let respawn_line = if is_daemon { "respawn\n" } else { "" };
            let sleep_line = if delay_sec > 0 && timing_mode != "immediate" {
                format!("  sleep {}\n", delay_sec)
            } else {
                String::new()
            };
            let upstart_body = format!(
                "# ManagedBy=LinuxInitTool\ndescription \"{desc}\"\nstart on runlevel [2345] and started networking\nstop on runlevel [!2345]\n{resp}script\n{sl}  exec {cmd}\nend script\n",
                desc = desc.replace('"', "\\\""),
                resp = respawn_line,
                sl = sleep_line,
                cmd = exec_cmd_sh
            );
            let b64 = B64.encode(upstart_body.as_bytes());
            lines.push(format!(
                "printf '%s' '{b64}' | base64 -d > {jp}\n{run_now}",
                b64 = b64,
                jp = sh_quote(&job_path),
                run_now = if req.run_immediately {
                    format!(
                        "initctl restart {} || initctl start {}",
                        sh_quote(&job_name),
                        sh_quote(&job_name)
                    )
                } else {
                    "true".to_string()
                }
            ));
        }

        "bsd_rc" => {
            let rc_name = format!("rc.linux-init-{}", clean_name);
            let rc_path = format!("/etc/rc.d/{}", rc_name);
            let exec_line = if is_daemon || (delay_sec > 0 && timing_mode != "immediate") {
                format!(
                    "(sleep {}; exec {}) </dev/null >/var/log/{}.log 2>&1 &",
                    if timing_mode == "immediate" { 0 } else { delay_sec },
                    exec_cmd_sh,
                    rc_name
                )
            } else {
                exec_cmd_sh.clone()
            };
            let rc_body = format!(
                "#!/bin/sh\n# ManagedBy=LinuxInitTool\ncase \"$1\" in\n  start)\n    {run}\n    ;;\n  stop)\n    pkill -f {rp} >/dev/null 2>&1 || true\n    ;;\n  restart)\n    $0 stop\n    $0 start\n    ;;\nesac\n",
                run = exec_line,
                rp = sh_quote(&remote_path)
            );
            let b64 = B64.encode(rc_body.as_bytes());
            lines.push(format!(
                "printf '%s' '{b64}' | base64 -d > {rcp}\n\
chmod 0755 {rcp}\n\
touch /etc/rc.d/rc.local\n\
chmod 0755 /etc/rc.d/rc.local\n\
if ! grep -Fq {rcp} /etc/rc.d/rc.local; then\n\
  echo '[ -x {rcp_raw} ] && {rcp_raw} start' >> /etc/rc.d/rc.local\n\
fi\n{run_now}",
                b64 = b64,
                rcp = sh_quote(&rc_path),
                rcp_raw = rc_path,
                run_now = if req.run_immediately {
                    format!("{} start", sh_quote(&rc_path))
                } else {
                    "true".to_string()
                }
            ));
        }

        _ => {
            let init_name = format!("linux-init-{}", clean_name);
            let init_path = format!("/etc/init.d/{}", init_name);
            let rc_s_path = format!("/etc/init.d/S{:02}{}", prio, init_name);
            let sleep_prefix = if delay_sec > 0 && timing_mode != "immediate" {
                format!("sleep {}; ", delay_sec)
            } else {
                String::new()
            };
            let exec_wrapped = if is_daemon || !sleep_prefix.is_empty() {
                format!(
                    "({sl}exec {cmd}) </dev/null >/var/log/{inm}.log 2>&1 &",
                    sl = sleep_prefix,
                    cmd = exec_cmd_sh,
                    inm = init_name
                )
            } else {
                exec_cmd_sh.clone()
            };

            let lsb_body = format!(
                "#!/bin/sh\n# ManagedBy=LinuxInitTool\n### BEGIN INIT INFO\n# Provides:          {inm}\n# Required-Start:    $local_fs $network $remote_fs\n# Required-Stop:     $local_fs $network $remote_fs\n# Default-Start:     2 3 4 5\n# Default-Stop:      0 1 6\n# Short-Description: {desc}\n### END INIT INFO\n# chkconfig: 2345 {prio} 20\n\ncase \"$1\" in\n  start)\n    {run}\n    ;;\n  stop)\n    pkill -f {rp} >/dev/null 2>&1 || true\n    ;;\n  restart)\n    $0 stop\n    $0 start\n    ;;\n  *)\n    echo \"Usage: $0 {{start|stop|restart}}\"\n    exit 1\n    ;;\nesac\nexit 0\n",
                inm = init_name,
                desc = desc,
                prio = prio,
                run = exec_wrapped,
                rp = sh_quote(&remote_path)
            );
            let b64 = B64.encode(lsb_body.as_bytes());
            lines.push(format!(
                "rm -f /etc/init.d/S[0-9][0-9]{inm}\n\
if command -v update-rc.d >/dev/null 2>&1 || command -v chkconfig >/dev/null 2>&1; then\n\
  printf '%s' '{b64}' | base64 -d > {ip}\n\
  chmod 0755 {ip}\n\
  if command -v update-rc.d >/dev/null 2>&1; then\n\
    update-rc.d {inm_q} defaults {prio}\n\
  else\n\
    chkconfig --add {inm_q} && chkconfig {inm_q} on\n\
  fi\n\
  {run_now}\n\
else\n\
  printf '%s' '{b64}' | base64 -d > {rcp}\n\
  chmod 0755 {rcp}\n\
  {run_now_rcs}\n\
fi",
                inm = init_name,
                b64 = b64,
                ip = sh_quote(&init_path),
                inm_q = sh_quote(&init_name),
                prio = prio,
                rcp = sh_quote(&rc_s_path),
                run_now = if req.run_immediately {
                    format!("{} start", sh_quote(&init_path))
                } else {
                    "true".to_string()
                },
                run_now_rcs = if req.run_immediately {
                    format!("{} start", sh_quote(&rc_s_path))
                } else {
                    "true".to_string()
                }
            ));
        }
    }

    lines.push(format!(
        "echo '开机脚本 [{}] 已部署至 {} 并完成开机编排注册 ({})'",
        clean_name, remote_path, probe.init_system
    ));
    Ok(lines.join("\n"))
}

/// 生成卸载由本工具部署的开机自启项脚本
pub fn build_remove_boot_script(probe: &HostProbeInfo, unit_name: &str) -> Result<String, String> {
    let trimmed = unit_name.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("无效的开机单元名称".to_string());
    }

    let base_name = trimmed
        .trim_end_matches(".service")
        .trim_end_matches(".timer")
        .trim_start_matches("rc.linux-init-")
        .trim_start_matches("linux-init-boot-")
        .trim_start_matches("linux-init-");
    let clean = sanitize_boot_name(base_name)?;

    let script = match probe.init_system.as_str() {
        "systemd" => {
            let svc = format!("linux-init-boot-{}.service", clean);
            let tmr = format!("linux-init-boot-{}.timer", clean);
            format!(
                "set -e\n\
systemctl disable --now {tmr} >/dev/null 2>&1 || true\n\
systemctl disable --now {svc} >/dev/null 2>&1 || true\n\
rm -f /etc/systemd/system/{tmr} /etc/systemd/system/{svc}\n\
systemctl daemon-reload\n\
echo '已卸载 systemd 开机项: {svc}'",
                tmr = tmr,
                svc = svc
            )
        }
        "openrc" => {
            let inm = format!("linux-init-{}", clean);
            format!(
                "set -e\n\
rc-service {inm} stop >/dev/null 2>&1 || true\n\
rc-update del {inm} default >/dev/null 2>&1 || true\n\
rc-update del {inm} boot >/dev/null 2>&1 || true\n\
rm -f /etc/init.d/{inm}\n\
echo '已卸载 OpenRC 开机项: {inm}'",
                inm = inm
            )
        }
        "procd" => {
            let inm = format!("linux-init-{}", clean);
            format!(
                "set -e\n\
[ -x /etc/init.d/{inm} ] && /etc/init.d/{inm} stop >/dev/null 2>&1 || true\n\
[ -x /etc/init.d/{inm} ] && /etc/init.d/{inm} disable >/dev/null 2>&1 || true\n\
rm -f /etc/init.d/{inm}\n\
echo '已卸载 OpenWrt Procd 开机项: {inm}'",
                inm = inm
            )
        }
        "runit" => {
            let inm = format!("linux-init-{}", clean);
            format!(
                "set -e\n\
sv down {inm} >/dev/null 2>&1 || true\n\
rm -f /var/service/{inm} /run/runit/service/{inm}\n\
rm -rf /etc/sv/{inm}\n\
echo '已卸载 Runit 开机项: {inm}'",
                inm = inm
            )
        }
        "dinit" => {
            let inm = format!("linux-init-{}", clean);
            format!(
                "set -e\n\
dinitctl stop {inm} >/dev/null 2>&1 || true\n\
dinitctl disable {inm} >/dev/null 2>&1 || true\n\
rm -f /etc/dinit.d/{inm}\n\
echo '已卸载 Dinit 开机项: {inm}'",
                inm = inm
            )
        }
        "upstart" => {
            let inm = format!("linux-init-{}", clean);
            format!(
                "set -e\n\
initctl stop {inm} >/dev/null 2>&1 || true\n\
rm -f /etc/init/{inm}.conf\n\
echo '已卸载 Upstart 开机项: {inm}'",
                inm = inm
            )
        }
        "bsd_rc" => {
            let rcn = format!("rc.linux-init-{}", clean);
            format!(
                "set -e\n\
[ -x /etc/rc.d/{rcn} ] && /etc/rc.d/{rcn} stop >/dev/null 2>&1 || true\n\
[ -f /etc/rc.d/rc.local ] && sed -i '\\|{rcn}|d' /etc/rc.d/rc.local || true\n\
rm -f /etc/rc.d/{rcn}\n\
echo '已卸载 Slackware BSD rc 开机项: {rcn}'",
                rcn = rcn
            )
        }
        _ => {
            let inm = format!("linux-init-{}", clean);
            format!(
                "set -e\n\
[ -x /etc/init.d/{inm} ] && /etc/init.d/{inm} stop >/dev/null 2>&1 || true\n\
if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f {inm} remove >/dev/null 2>&1 || true; fi\n\
if command -v chkconfig >/dev/null 2>&1; then chkconfig --del {inm} >/dev/null 2>&1 || true; fi\n\
rm -f /etc/init.d/{inm} /etc/init.d/S[0-9][0-9]{inm}\n\
echo '已卸载 SysV/BusyBox 开机项: {inm}'",
                inm = inm
            )
        }
    };

    Ok(script)
}

pub async fn exec_deploy_boot_script(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    req: &BootScriptConfigReq,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_boot_script_deploy_script(probe, req).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged(&script, app, "部署开机启动脚本")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("部署开机脚本失败: {}", out.combined_error());
    }
    emit_log(
        app,
        "success",
        "部署开机启动脚本",
        out.stdout.lines().last().unwrap_or("开机脚本部署成功"),
    );
    Ok(out
        .stdout
        .lines()
        .last()
        .unwrap_or("开机脚本已部署并完成编排")
        .to_string())
}

pub async fn exec_remove_boot_script(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    unit_name: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<String> {
    let script = build_remove_boot_script(probe, unit_name).map_err(anyhow::Error::msg)?;
    let out = session
        .exec_privileged(&script, app, "卸载开机启动项")
        .await?;
    if out.exit_code != 0 {
        anyhow::bail!("卸载开机启动项失败: {}", out.combined_error());
    }
    Ok(out
        .stdout
        .lines()
        .last()
        .unwrap_or("已卸载开机启动项")
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_boot_script_rejects_unit_and_shell_injection() {
        // systemd unit injection via newline in working_dir
        assert!(validate_working_dir("/opt/app\nExecStartPre=/bin/sh -c evil").is_err());
        assert!(validate_working_dir("/opt/app\r\nUser=root").is_err());
        assert!(validate_working_dir("relative/dir").is_err());
        assert!(validate_working_dir("/opt/app").is_ok());

        // remote_script_path injection
        assert!(validate_remote_script_path("/usr/local/bin/a.sh;id").is_err());
        assert!(validate_remote_script_path("/usr/local/bin/a b.sh").is_err());
        assert!(validate_remote_script_path("/usr/local/bin/agent.sh").is_ok());

        // script_args injection
        assert!(validate_and_split_script_args("--port 8080; rm -rf /").is_err());
        assert!(validate_and_split_script_args("$(whoami)").is_err());
        assert!(validate_and_split_script_args("--flag\nExecStart=/bin/sh").is_err());
        assert_eq!(
            validate_and_split_script_args("--daemon --port=8080").unwrap(),
            vec!["--daemon", "--port=8080"]
        );
    }

    #[test]
    fn test_boot_script_slackware_stdin_detach_and_rc_uninstall() {
        let mut p = crate::ops::probe::parse_probe_output(
            "",
            "10.0.0.1",
            22,
            "root",
            true,
            true,
        )
        .unwrap();
        p.init_system = "bsd_rc".into();
        let req = BootScriptConfigReq {
            name: "edge_agent".into(),
            description: "Edge".into(),
            local_script_path: None,
            script_content: "echo hi\n".into(),
            remote_script_path: "/usr/local/bin/edge_agent.sh".into(),
            script_args: String::new(),
            run_user: "root".into(),
            working_dir: None,
            run_type: "daemon".into(),
            timing_mode: "immediate".into(),
            delay_sec: 0,
            install_target: String::new(),
            sysv_priority: 95,
            after_units: vec![],
            before_units: vec![],
            timeout_sec: 60,
            run_immediately: false,
        };
        let deploy = build_boot_script_deploy_script(&p, &req).unwrap();
        let b64_rc = deploy
            .split("printf '%s' '")
            .nth(2)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let rc_body = String::from_utf8(B64.decode(b64_rc).unwrap()).unwrap();
        assert!(rc_body.contains("</dev/null >/var/log/rc.linux-init-edge_agent.log 2>&1 &"));

        let rm_sh = build_remove_boot_script(&p, "rc.linux-init-edge_agent").unwrap();
        assert!(rm_sh.contains("/etc/rc.d/rc.linux-init-edge_agent"));
    }
}
