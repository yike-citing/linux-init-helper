use crate::models::{
    DryRunStepPreview, HostProbeInfo, IpConfigReq, SshKeySetupReq, StepProgressPayload,
    WinFirewallConfigReq, WinScheduledTaskReq, WinStorageTaskSpec, WindowsInitPlan,
};
use crate::ops::network::validate_ipv4_cidr_and_gw_allow_p2p;
use crate::ops::orchestrator::BatchExecutionResult;
use crate::ssh::{
    emit_log, keys, register_expected_host_key_rotation, verify_independent_private_key_login,
    ActiveSshSession, CancelHandle, DEFAULT_EXEC_TIMEOUT_SECS,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// 将多行 PowerShell 脚本编码为 UTF-16LE Base64，供 `powershell.exe -EncodedCommand` 零转义执行
fn encode_ps_utf16le_b64(script: &str) -> String {
    let utf16_bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    B64.encode(&utf16_bytes)
}

/// 严格白名单校验 Winget Package ID（`^[A-Za-z0-9._+-]+$` 且禁止前导 `-`），杜绝 PowerShell `$(...)` 注入
pub fn validate_winget_package_id(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return Err(format!("Winget 软件包 ID 长度需在 1~128 之间: '{}'", raw));
    }
    if s.starts_with('-')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return Err(format!(
            "安全拦截：Winget 软件包 ID 仅允许 [A-Za-z0-9._+-] 且不能以 '-' 开头: '{}'",
            raw
        ));
    }
    Ok(s.to_string())
}

fn win_port_spec_covers(spec: &str, target: u16) -> bool {
    if target == 0 {
        return false;
    }
    let low = spec.trim().to_ascii_lowercase();
    if low.is_empty() || low == "any" || low == "all" {
        return true;
    }
    let target_s = target.to_string();
    for tok in low.split(',') {
        let t = tok.trim();
        if t == target_s {
            return true;
        }
        if let Some((a_s, b_s)) = t.split_once('-').or_else(|| t.split_once(':')) {
            if let (Ok(a), Ok(b)) = (a_s.trim().parse::<u16>(), b_s.trim().parse::<u16>()) {
                if a <= target && target <= b {
                    return true;
                }
            }
        }
    }
    false
}

fn secret_or_mask(s: &str, mask: bool) -> String {
    if mask && !s.is_empty() {
        "********".to_string()
    } else {
        s.to_string()
    }
}

fn validate_win_username(raw: &str) -> Result<String, String> {
    let u = raw.trim();
    if u.is_empty() || u.len() > 20 {
        return Err(format!("Windows 本地用户名长度需在 1~20 个字符之间: '{}'", raw));
    }
    if u.contains([
        '\\', '/', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"', '@',
    ]) {
        return Err(format!("Windows 用户名包含非法字符: '{}'", raw));
    }
    Ok(u.to_string())
}

fn validate_drive_letter(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches(':').to_ascii_uppercase();
    if s.len() != 1 || !s.chars().next().map(|c| ('D'..='Z').contains(&c)).unwrap_or(false) {
        return Err(format!(
            "数据分区盘符必须在 D~Z 之间（严禁覆盖系统盘 C:）: '{}'",
            raw
        ));
    }
    Ok(s)
}

/// 校验 Pagefile 所在盘符：留空默认 C，否则必须为单个 ASCII 盘符字母 A~Z（可带末尾冒号）
pub fn validate_pagefile_drive(raw: &str) -> Result<char, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok('C');
    }
    let clean = t.strip_suffix(':').unwrap_or(t);
    let mut chars = clean.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) if ch.is_ascii_alphabetic() => Ok(ch.to_ascii_uppercase()),
        _ => Err(format!(
            "虚拟内存 Pagefile 盘符必须为单个英文字母（例如 C 或 D），当前值非法: '{}'",
            raw
        )),
    }
}

fn validate_win_fs(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "NTFS" => Ok("NTFS".to_string()),
        "REFS" => Ok("ReFS".to_string()),
        "EXFAT" => Ok("exFAT".to_string()),
        "FAT32" => Ok("FAT32".to_string()),
        _ => Err(format!("不支持的 Windows 文件系统: '{}'", raw)),
    }
}

/// CanonicalKey -> Well-Known SID 映射表（运行时通过 `Get-LocalGroup -SID` 反查当前语言真实组名，100% 免疫中英文 Windows）
pub fn resolve_well_known_group_sid(group_spec: &str) -> Option<&'static str> {
    let g = group_spec.trim();
    if g.eq_ignore_ascii_case("S-1-5-32-544")
        || g.eq_ignore_ascii_case("Administrators")
        || g == "管理员"
    {
        return Some("S-1-5-32-544");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-545") || g.eq_ignore_ascii_case("Users") {
        return Some("S-1-5-32-545");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-546") || g.eq_ignore_ascii_case("Guests") {
        return Some("S-1-5-32-546");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-547") || g.eq_ignore_ascii_case("Power Users") {
        return Some("S-1-5-32-547");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-551") || g.eq_ignore_ascii_case("Backup Operators") {
        return Some("S-1-5-32-551");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-555")
        || g.eq_ignore_ascii_case("Remote Desktop Users")
        || g.eq_ignore_ascii_case("RDP")
        || g == "远程桌面用户"
    {
        return Some("S-1-5-32-555");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-556")
        || g.eq_ignore_ascii_case("Network Configuration Operators")
    {
        return Some("S-1-5-32-556");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-558")
        || g.eq_ignore_ascii_case("Performance Monitor Users")
    {
        return Some("S-1-5-32-558");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-559") || g.eq_ignore_ascii_case("Performance Log Users") {
        return Some("S-1-5-32-559");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-573") || g.eq_ignore_ascii_case("Event Log Readers") {
        return Some("S-1-5-32-573");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-578") || g.eq_ignore_ascii_case("Hyper-V Administrators") {
        return Some("S-1-5-32-578");
    }
    if g.eq_ignore_ascii_case("S-1-5-32-580") || g.eq_ignore_ascii_case("Remote Management Users") {
        return Some("S-1-5-32-580");
    }
    None
}

fn emit_group_member_op(op: &str, group_spec: &str, member_name: &str) -> String {
    let g_clean = group_spec.trim();
    let sid_expr = match resolve_well_known_group_sid(g_clean) {
        Some(sid) => ps_quote(sid),
        None if g_clean.starts_with("S-1-5-") => ps_quote(g_clean),
        None => "''".to_string(),
    };
    if op == "add" {
        format!(
            "$gName = if ({sid}) {{ (Get-LocalGroup -SID {sid} -ErrorAction Stop).Name }} else {{ {gq} }}\n\
try {{ Add-LocalGroupMember -Group $gName -Member {mq} -ErrorAction Stop }} catch {{\n\
  if ($_.FullyQualifiedErrorId -notlike '*MemberExists*' -and $_.Exception.Message -notmatch 'already a member|已是.*成员') {{ throw }}\n\
}}",
            sid = sid_expr,
            gq = ps_quote(g_clean),
            mq = ps_quote(member_name)
        )
    } else {
        format!(
            "$gName = if ({sid}) {{ (Get-LocalGroup -SID {sid} -ErrorAction Stop).Name }} else {{ {gq} }}\n\
try {{ Remove-LocalGroupMember -Group $gName -Member {mq} -ErrorAction Stop }} catch {{\n\
  if ($_.FullyQualifiedErrorId -notlike '*MemberNotFound*' -and $_.Exception.Message -notmatch 'not a member|不是.*成员') {{ throw }}\n\
}}",
            sid = sid_expr,
            gq = ps_quote(g_clean),
            mq = ps_quote(member_name)
        )
    }
}

// ==================== 1. Accounts, Local Groups, Built-in Admin & UAC ====================

pub fn build_win_accounts_ps1(plan: &WindowsInitPlan, mask_secrets: bool) -> Result<String, String> {
    build_win_accounts_ps1_with_login(plan, mask_secrets, None)
}

pub fn build_win_accounts_ps1_with_login(
    plan: &WindowsInitPlan,
    mask_secrets: bool,
    current_login_user: Option<&str>,
) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];

    if plan.enable_create_user {
        if let Some(cu) = &plan.create_user {
            let u = validate_win_username(&cu.username)?;
            if !mask_secrets && cu.password.is_empty() {
                return Err(format!("新建 Windows 用户 '{}' 时密码不能为空", u));
            }
            let pwd = secret_or_mask(&cu.password, mask_secrets);
            lines.push(format!(
                "$sec = ConvertTo-SecureString {} -AsPlainText -Force\n\
if (Get-LocalUser -Name {} -ErrorAction SilentlyContinue) {{\n\
  Set-LocalUser -Name {} -Password $sec -PasswordNeverExpires ${} -UserMayNotChangePassword ${}\n\
}} else {{\n\
  New-LocalUser -Name {} -Password $sec -FullName {} -PasswordNeverExpires:${} -UserMayNotChangePassword:${} | Out-Null\n\
}}",
                ps_quote(&pwd),
                ps_quote(&u),
                ps_quote(&u),
                cu.password_never_expires,
                cu.user_cannot_change_password,
                ps_quote(&u),
                ps_quote(if cu.full_name.trim().is_empty() {
                    &u
                } else {
                    cu.full_name.trim()
                }),
                cu.password_never_expires,
                cu.user_cannot_change_password
            ));
            for grp in &cu.groups {
                if !grp.trim().is_empty() {
                    lines.push(emit_group_member_op("add", grp, &u));
                }
            }
        }
    }

    if plan.enable_modify_user {
        if let Some(mu) = &plan.modify_user {
            let old_u = validate_win_username(&mu.old_username)?;
            let mut cur_u = old_u.clone();
            if !mu.new_username.trim().is_empty() && mu.new_username.trim() != old_u {
                let new_u = validate_win_username(&mu.new_username)?;
                lines.push(format!(
                    "Rename-LocalUser -Name {} -NewName {}",
                    ps_quote(&old_u),
                    ps_quote(&new_u)
                ));
                cur_u = new_u;
            }
            if let Some(en) = mu.set_enabled {
                lines.push(if en {
                    format!("Enable-LocalUser -Name {}", ps_quote(&cur_u))
                } else {
                    format!("Disable-LocalUser -Name {}", ps_quote(&cur_u))
                });
            }
            if let Some(pne) = mu.password_never_expires {
                lines.push(format!(
                    "Set-LocalUser -Name {} -PasswordNeverExpires ${}",
                    ps_quote(&cur_u),
                    pne
                ));
            }
            for g in &mu.add_groups {
                if !g.trim().is_empty() {
                    lines.push(emit_group_member_op("add", g, &cur_u));
                }
            }
            for g in &mu.remove_groups {
                if !g.trim().is_empty() {
                    lines.push(emit_group_member_op("remove", g, &cur_u));
                }
            }
        }
    }

    if plan.enable_change_pwd {
        if let Some(cp) = &plan.change_pwd {
            let u = validate_win_username(&cp.username)?;
            if !mask_secrets && cp.new_password.is_empty() {
                return Err("新密码不能为空".to_string());
            }
            let pwd = secret_or_mask(&cp.new_password, mask_secrets);
            lines.push(format!(
                "$sec = ConvertTo-SecureString {} -AsPlainText -Force; Set-LocalUser -Name {} -Password $sec",
                ps_quote(&pwd),
                ps_quote(&u)
            ));
        }
    }

    if plan.enable_delete_user && !plan.delete_username.trim().is_empty() {
        let u = validate_win_username(&plan.delete_username)?;
        if let Some(cur_login) = current_login_user {
            let short = cur_login.rsplit(['\\', '/']).next().unwrap_or(cur_login).trim();
            if !short.is_empty() && u.eq_ignore_ascii_case(short) {
                return Err(format!(
                    "安全拦截：禁止删除当前正在维持 SSH 会话的登录用户 '{}'！",
                    u
                ));
            }
        }
        lines.push(format!(
            "$delName = {uq}\n\
if ($delName.Equals($env:USERNAME, [StringComparison]::OrdinalIgnoreCase)) {{ throw \"安全拦截：禁止删除当前登录用户 '$delName'!\" }}\n\
$target = Get-LocalUser -Name $delName -ErrorAction SilentlyContinue\n\
if ($target) {{\n\
  if ($target.SID.Value -like '*-500') {{ throw \"安全拦截：禁止删除内置管理员账户 (SID *-500)!\" }}\n\
  Remove-LocalUser -Name $delName -ErrorAction Stop\n\
}}",
            uq = ps_quote(&u)
        ));
    }

    if plan.enable_builtin_admin_policy {
        lines.push(
            "$adm = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1"
                .to_string(),
        );
        if !plan.builtin_admin_new_password.is_empty() {
            let pwd = secret_or_mask(&plan.builtin_admin_new_password, mask_secrets);
            lines.push(format!(
                "if ($adm) {{ $sec = ConvertTo-SecureString {} -AsPlainText -Force; Set-LocalUser -Name $adm.Name -Password $sec }}",
                ps_quote(&pwd)
            ));
        }
        match plan.builtin_admin_action.as_str() {
            "enable" => lines.push("if ($adm) { Enable-LocalUser -Name $adm.Name }".to_string()),
            "disable" => lines.push("if ($adm) { Disable-LocalUser -Name $adm.Name }".to_string()),
            _ => {}
        }
        let rename = plan.builtin_admin_rename_to.trim();
        if !rename.is_empty() {
            let rn = validate_win_username(rename)?;
            lines.push(format!(
                "if ($adm -and $adm.Name -ne {}) {{ Rename-LocalUser -Name $adm.Name -NewName {} }}",
                ps_quote(&rn),
                ps_quote(&rn)
            ));
        }
    }

    if plan.enable_uac_policy {
        let reg = "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'";
        match plan.uac_mode.as_str() {
            "default" => lines.push(format!(
                "Set-ItemProperty -Path {reg} -Name EnableLUA -Value 1 -Type DWord\nSet-ItemProperty -Path {reg} -Name ConsentPromptBehaviorAdmin -Value 5 -Type DWord"
            )),
            "low" => lines.push(format!(
                "Set-ItemProperty -Path {reg} -Name EnableLUA -Value 1 -Type DWord\nSet-ItemProperty -Path {reg} -Name ConsentPromptBehaviorAdmin -Value 0 -Type DWord"
            )),
            "off" => lines.push(format!(
                "Set-ItemProperty -Path {reg} -Name EnableLUA -Value 0 -Type DWord"
            )),
            _ => {}
        }
    }

    Ok(lines.join("\n"))
}

// ==================== 2. OpenSSH ACL Key Routing, DefaultShell, RDP & WinRM ====================

/// 生成 Windows OpenSSH 公钥智能分流部署脚本（使用通用 SID *S-1-5-32-544 与 *S-1-5-18 兼容中英文 Windows）
pub fn build_win_ssh_key_ps1(
    target_user: &str,
    pubkey_openssh: &str,
    overwrite: bool,
) -> String {
    let pk_b64 = B64.encode(format!("{}\n", pubkey_openssh.trim()).as_bytes());
    let u_q = ps_quote(target_user.trim());
    let ow = if overwrite { "$true" } else { "$false" };
    format!(
        r#"$ErrorActionPreference = 'Stop'
$targetUser = {u_q}
$pubKey = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{pk_b64}')).Trim()
$overwrite = {ow}

# 判定目标用户是否属于内置 Administrators (SID *-500 或组 S-1-5-32-544)
# [Run-P1-2] Get-LocalGroupMember 遇孤立 SID 会崩溃，增加 ADSI WinNT + WindowsPrincipal 双路回退
$isAdminUser = $false
$lu = Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue
if ($lu -and $lu.SID.Value -like '*-500') {{
  $isAdminUser = $true
}} else {{
  $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue
  if ($adminGroup) {{
    try {{
      $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
      if ($members | Where-Object {{ (($_.Name -split '\\')[-1]).Equals($targetUser, [StringComparison]::OrdinalIgnoreCase) }}) {{
        $isAdminUser = $true
      }}
    }} catch {{
      try {{
        $groupName = [string]$adminGroup.Name
        $adsiGrp = [ADSI]("WinNT://./$groupName,group")
        foreach ($mObj in @($adsiGrp.psbase.Invoke('Members'))) {{
          try {{
            $adsiPath = [string]$mObj.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $mObj, $null)
            if ((($adsiPath -split '/')[-1]).Equals($targetUser, [StringComparison]::OrdinalIgnoreCase)) {{
              $isAdminUser = $true
              break
            }}
          }} catch {{}}
        }}
      }} catch {{}}
    }}
  }}
  if (-not $isAdminUser -and $targetUser.Equals([string]$env:USERNAME, [StringComparison]::OrdinalIgnoreCase)) {{
    try {{
      $wp = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
      if ($wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
        $isAdminUser = $true
      }}
    }} catch {{}}
  }}
}}

if ($isAdminUser) {{
  $dir = 'C:\ProgramData\ssh'
  $authFile = Join-Path $dir 'administrators_authorized_keys'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  if ($overwrite -or -not (Test-Path $authFile)) {{
    [IO.File]::WriteAllText($authFile, $pubKey + "`r`n", (New-Object Text.UTF8Encoding($false)))
  }} else {{
    $existing = [IO.File]::ReadAllText($authFile)
    if (-not $existing.Contains($pubKey)) {{
      [IO.File]::AppendAllText($authFile, "`r`n" + $pubKey + "`r`n", (New-Object Text.UTF8Encoding($false)))
    }}
  }}
  # 严格使用通用 SID 授权，规避中文/英文系统 Administrators 组名差异
  & icacls.exe $authFile /inheritance:r /grant '*S-1-5-32-544:(F)' /grant '*S-1-5-18:(F)' | Out-Null
  Write-Output "[OpenSSH] 已写入管理员专用公钥文件: $authFile (ACL: SYSTEM + *S-1-5-32-544)"
}} else {{
  $profileDir = (Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object {{ $_.LocalPath -like "*\$targetUser" }} | Select-Object -First 1).LocalPath
  if (-not $profileDir) {{ $profileDir = Join-Path 'C:\Users' $targetUser }}
  $dir = Join-Path $profileDir '.ssh'
  $authFile = Join-Path $dir 'authorized_keys'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  if ($overwrite -or -not (Test-Path $authFile)) {{
    [IO.File]::WriteAllText($authFile, $pubKey + "`r`n", (New-Object Text.UTF8Encoding($false)))
  }} else {{
    $existing = [IO.File]::ReadAllText($authFile)
    if (-not $existing.Contains($pubKey)) {{
      [IO.File]::AppendAllText($authFile, "`r`n" + $pubKey + "`r`n", (New-Object Text.UTF8Encoding($false)))
    }}
  }}
  & icacls.exe $authFile /inheritance:r /grant ($targetUser + ':(F)') /grant '*S-1-5-18:(F)' /grant '*S-1-5-32-544:(F)' | Out-Null
  Write-Output "[OpenSSH] 已写入标准用户公钥文件: $authFile"
}}
"#,
        u_q = u_q,
        pk_b64 = pk_b64,
        ow = ow
    )
}

/// 生成 OpenSSH `sshd_config` 加固脚本：
/// - 备份 `.initbackup.orig` + `.initbackup.tx`；
/// - 严格将 `PasswordAuthentication` / `PubkeyAuthentication` 插入首个 `Match` 块之前（修复末尾追加被 `Match Group administrators` 吞没的致命缺陷）；
/// - 使用 `sshd.exe -t` 校验语法，失败自动还原；
/// - 当 `restart_now = false` 时延迟至所有非网络步骤末尾再异步重启 `sshd`，杜绝中途杀断自身 SSH 会话！
pub fn build_win_ssh_policy_ps1_with_restart(
    password_auth: &str,
    default_shell: Option<&str>,
    restart_now: bool,
) -> String {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];
    if password_auth == "no" || password_auth == "yes" {
        let restart_snippet = if restart_now {
            let enc = encode_ps_utf16le_b64("Start-Sleep -Seconds 2\nRestart-Service -Name sshd -Force -ErrorAction SilentlyContinue");
            format!(
                "  if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {{\n\
    Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{enc}' | Out-Null\n\
    Write-Output '[OpenSSH] 已调度 2 秒后异步平滑重启 sshd 服务'\n\
  }}",
                enc = enc
            )
        } else {
            "  Write-Output '[OpenSSH] sshd_config 已通过 sshd.exe -t 校验，将在非网络步骤收尾时异步重启 sshd'".to_string()
        };
        lines.push(format!(
            r#"$cfg = 'C:\ProgramData\ssh\sshd_config'
if (Test-Path $cfg) {{
  $origBak = $cfg + '.initbackup.orig'
  $txBak = $cfg + '.initbackup.tx'
  if (-not (Test-Path $origBak)) {{ Copy-Item -Path $cfg -Destination $origBak -Force }}
  Copy-Item -Path $cfg -Destination $txBak -Force
  $rawLines = @(Get-Content -Path $cfg)
  $outLines = New-Object System.Collections.Generic.List[string]
  $inserted = $false
  $inMatch = $false
  $block = @('PubkeyAuthentication yes', 'PasswordAuthentication {val}')
  foreach ($ln in $rawLines) {{
    $tr = $ln.Trim()
    if (-not $inMatch -and $tr -match '^(?i)Match(\s|=)') {{
      if (-not $inserted) {{
        foreach ($b in $block) {{ $outLines.Add($b) }}
        $inserted = $true
      }}
      $inMatch = $true
      $outLines.Add($ln)
      continue
    }}
    if (-not $inMatch -and $tr -match '^(?i)(PasswordAuthentication|PubkeyAuthentication)[\s=]+') {{
      $outLines.Add('# [linux-init overridden] ' + $ln)
      continue
    }}
    $outLines.Add($ln)
  }}
  if (-not $inserted) {{
    $finalLines = New-Object System.Collections.Generic.List[string]
    foreach ($b in $block) {{ $finalLines.Add($b) }}
    foreach ($x in $outLines) {{ $finalLines.Add($x) }}
    $outLines = $finalLines
  }}
  [IO.File]::WriteAllText($cfg, ($outLines -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding($false)))
  $sshdExe = (Get-Command sshd.exe -ErrorAction SilentlyContinue).Source
  if (-not $sshdExe -and (Test-Path 'C:\Windows\System32\OpenSSH\sshd.exe')) {{ $sshdExe = 'C:\Windows\System32\OpenSSH\sshd.exe' }}
  if ($sshdExe) {{
    & $sshdExe -t -f $cfg
    if ($LASTEXITCODE -ne 0) {{
      Copy-Item -Path $txBak -Destination $cfg -Force
      throw "sshd.exe -t 语法校验未通过 (exit $LASTEXITCODE)，已自动回滚原 sshd_config！"
    }}
  }}
{restart}
}}"#,
            val = password_auth,
            restart = restart_snippet
        ));
    }
    if let Some(sh) = default_shell {
        let target_exe = if sh == "cmd" {
            "C:\\Windows\\System32\\cmd.exe"
        } else {
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        };
        lines.push(format!(
            "New-Item -Path 'HKLM:\\SOFTWARE\\OpenSSH' -Force | Out-Null\n\
New-ItemProperty -Path 'HKLM:\\SOFTWARE\\OpenSSH' -Name 'DefaultShell' -Value {} -PropertyType String -Force | Out-Null",
            ps_quote(target_exe)
        ));
    }
    lines.join("\n")
}

pub fn build_win_ssh_policy_ps1(password_auth: &str, default_shell: Option<&str>) -> String {
    build_win_ssh_policy_ps1_with_restart(password_auth, default_shell, true)
}

/// 语言无关防火墙内置规则组启停辅助（优先使用 `@FirewallAPI.dll,-<ID>` 资源 ID，兼容全语言 Windows）
fn emit_win_fw_group_toggle(res_id: &str, en_name: &str, zh_name: &str, enable: bool) -> String {
    let verb = if enable { "Enable-NetFirewallRule" } else { "Disable-NetFirewallRule" };
    format!(
        "try {{ {verb} -Group {rid} -ErrorAction Stop }} catch {{\n\
  Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Group -eq {rid} -or $_.DisplayGroup -in @({en}, {zh}) }} | {verb} -ErrorAction SilentlyContinue\n\
}}",
        verb = verb,
        rid = ps_quote(res_id),
        en = ps_quote(en_name),
        zh = ps_quote(zh_name)
    )
}

pub fn build_win_remote_protocols_ps1(plan: &WindowsInitPlan) -> String {
    let mut lines = vec!["$ErrorActionPreference = 'Continue'".to_string()];
    if plan.enable_rdp_config {
        let port = if plan.rdp_port == 0 { 3389 } else { plan.rdp_port };
        if plan.rdp_enabled {
            lines.push(format!(
                "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -Type DWord\n\
Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value {} -Type DWord\n\
Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'PortNumber' -Value {} -Type DWord\n\
Remove-NetFirewallRule -Name 'LinuxInit-RDP' -ErrorAction SilentlyContinue\n\
New-NetFirewallRule -Name 'LinuxInit-RDP' -DisplayName 'LinuxInit RDP {}' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort {} | Out-Null\n\
{}\n\
Set-Service -Name 'TermService' -StartupType Automatic -ErrorAction SilentlyContinue\n\
Restart-Service -Name 'TermService' -Force -ErrorAction SilentlyContinue",
                if plan.rdp_nla_enabled { 1 } else { 0 },
                port,
                port,
                port,
                emit_win_fw_group_toggle("@FirewallAPI.dll,-28752", "Remote Desktop", "远程桌面", true)
            ));
        } else {
            lines.push(format!(
                "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1 -Type DWord\n{}",
                emit_win_fw_group_toggle("@FirewallAPI.dll,-28752", "Remote Desktop", "远程桌面", false)
            ));
        }
    }
    if plan.enable_winrm_config {
        if plan.winrm_enabled {
            lines.push(
                "Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue | Out-Null"
                    .to_string(),
            );
        } else {
            lines.push(
                "Disable-PSRemoting -Force -ErrorAction SilentlyContinue | Out-Null\n\
Stop-Service -Name WinRM -Force -ErrorAction SilentlyContinue\n\
Set-Service -Name WinRM -StartupType Manual -ErrorAction SilentlyContinue"
                    .to_string(),
            );
        }
    }
    lines.join("\n")
}

// ==================== 3. Network, ComputerName, Workgroup & Discovery ====================

pub fn build_win_identity_ps1(plan: &WindowsInitPlan, is_firstboot: bool) -> String {
    let mut lines = vec!["$ErrorActionPreference = 'Continue'".to_string()];
    if plan.enable_computer_name && !plan.computer_name.trim().is_empty() && !is_firstboot {
        let cn: String = plan
            .computer_name
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(15)
            .collect();
        if !cn.is_empty() {
            lines.push(format!(
                "if ($env:COMPUTERNAME -ne {}) {{ Rename-Computer -NewName {} -Force }}",
                ps_quote(&cn),
                ps_quote(&cn)
            ));
        }
    }
    if plan.enable_workgroup && !plan.workgroup.trim().is_empty() {
        let wg: String = plan
            .workgroup
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(15)
            .collect();
        if !wg.is_empty() {
            lines.push(format!(
                "try {{ Add-Computer -WorkgroupName {} -Force -ErrorAction Stop }} catch {{ Write-Host $_ }}",
                ps_quote(&wg)
            ));
        }
    }
    if plan.renew_dhcp_hostname {
        lines.push("ipconfig /renew | Out-Null\n$global:LASTEXITCODE = 0".to_string());
    }
    if plan.enable_network_discovery {
        lines.push(format!(
            "{}\n{}\nSet-Service -Name 'FDResPub' -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name 'FDResPub' -ErrorAction SilentlyContinue",
            emit_win_fw_group_toggle("@FirewallAPI.dll,-32752", "Network Discovery", "网络发现", true),
            emit_win_fw_group_toggle("@FirewallAPI.dll,-28502", "File and Printer Sharing", "文件和打印机共享", true)
        ));
    }
    lines.join("\n")
}

/// 生成 Windows 网卡 IP/VLAN 切换脚本：
/// - 静态 IP 前强校验 `validate_ipv4_cidr_and_gw_allow_p2p` 及 DNS 合法性；
/// - 当 `async_delay && rollback_timeout_secs > 0` 时，切 IP 前先快照原 DHCP/IP/网关/DNS/VLAN 并注册一次性计划任务
///   `\LinuxInit\NetRollbackGuard`，若 60s 内未写入 `C:\ProgramData\linux-init-confirm.ok` 则自动回滚（含 VLAN 还原 `VlanID 0` + 2s 稳定等待）；
/// - 异步切 IP 统一通过 UTF-16LE Base64 `-EncodedCommand` 传给 `Start-Process`，彻底消灭 `-Command $s` 压平多行脚本失败 Bug！
pub fn build_win_ip_config_ps1(ip_req: &IpConfigReq, async_delay: bool) -> Result<String, String> {
    build_win_ip_config_ps1_with_opts(ip_req, async_delay, false)
}

pub fn build_win_ip_config_ps1_with_opts(
    ip_req: &IpConfigReq,
    async_delay: bool,
    restart_sshd_after: bool,
) -> Result<String, String> {
    if let Some(vid) = ip_req.vlan_id {
        if vid > 4094 {
            return Err(format!("VLAN ID 必须在 0~4094 之间（当前: {}）", vid));
        }
    }

    let is_dhcp = ip_req.mode.trim() == "dhcp";
    let (ip_str, prefix_len, gw_opt) = if is_dhcp {
        (String::new(), 24u8, None)
    } else {
        let cidr = ip_req
            .ipv4_cidr
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "静态 IP 模式下必须填写 IP/掩码（例如 192.168.1.100/24）".to_string())?;
        let gw_clean = ip_req
            .gateway
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let (ip_addr, pfx) = validate_ipv4_cidr_and_gw_allow_p2p(cidr, gw_clean)?;
        (ip_addr.to_string(), pfx, gw_clean.map(|s| s.to_string()))
    };

    let dns_clean: Vec<String> = ip_req
        .dns_servers
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    for d in &dns_clean {
        d.parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("无效的 Windows DNS IPv4 地址: {}", d))?;
    }

    let nic_select = if ip_req.nic_name.trim().is_empty() || ip_req.nic_name.trim() == "auto" {
        "$nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false } | Select-Object -First 1\n\
if (-not $nic) { $nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1 }"
            .to_string()
    } else {
        format!(
            "$nic = Get-NetAdapter -Name {} -ErrorAction Stop",
            ps_quote(ip_req.nic_name.trim())
        )
    };

    let mut body = vec![nic_select.clone()];
    if let Some(vid) = ip_req.vlan_id {
        body.push(format!(
            "if ($nic) {{\n\
  Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword 'VlanID' -RegistryValue '{vid}' -ErrorAction SilentlyContinue\n\
  Set-NetAdapter -Name $nic.Name -VlanID {vid} -ErrorAction SilentlyContinue\n\
  Start-Sleep -Seconds 2\n\
}}"
        ));
    }
    if is_dhcp {
        body.push(
            "if ($nic) {\n\
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue\n\
  Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue\n\
  ipconfig /renew | Out-Null\n\
  $global:LASTEXITCODE = 0\n\
}"
            .to_string(),
        );
    } else {
        let gw_part = gw_opt
            .as_deref()
            .map(|g| format!(" -DefaultGateway {}", ps_quote(g)))
            .unwrap_or_default();
        let dns_arr = dns_clean
            .iter()
            .map(|d| ps_quote(d))
            .collect::<Vec<_>>()
            .join(", ");
        body.push(format!(
            "if ($nic) {{\n\
  Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue\n\
  Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue\n\
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress {} -PrefixLength {}{} -ErrorAction Stop | Out-Null\n\
  {}\n\
}}",
            ps_quote(&ip_str),
            prefix_len,
            gw_part,
            if !dns_arr.is_empty() {
                format!(
                    "Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                    dns_arr
                )
            } else {
                String::new()
            }
        ));
    }
    if restart_sshd_after {
        // [Run-P1-3] 合并延迟 sshd 重启至切 IP 异步脚本尾部，彻底消除 3s 竞态断连
        body.push(
            "if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {\n\
  Restart-Service -Name sshd -Force -ErrorAction SilentlyContinue\n\
}"
            .to_string(),
        );
    }
    let switch_script = body.join("\n");

    if async_delay {
        let delayed_script = format!("Start-Sleep -Seconds 2\n{}", switch_script);
        let encoded_cmd = encode_ps_utf16le_b64(&delayed_script);
        let rb_secs = ip_req.rollback_timeout_secs;
        let changed_vlan_ps = if ip_req.vlan_id.is_some() { "$true" } else { "$false" };
        let mut pre_guard = String::new();
        if rb_secs > 0 {
            pre_guard = format!(
                r#"$ErrorActionPreference = 'Stop'
{nic_sel}
if (-not $nic) {{ throw '未找到可用于切换 IP 的活跃网卡' }}
$guardDir = 'C:\ProgramData\LinuxInit'
New-Item -ItemType Directory -Force -Path $guardDir | Out-Null
Remove-Item -Path 'C:\ProgramData\linux-init-confirm.ok' -Force -ErrorAction SilentlyContinue
$ic = Get-NetIPConfiguration -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue
$v4If = Get-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
$v4Addr = if ($ic -and $ic.IPv4Address) {{ @($ic.IPv4Address)[0] }} else {{ $null }}
$gw = if ($ic -and $ic.IPv4DefaultGateway) {{ [string]$ic.IPv4DefaultGateway[0].NextHop }} else {{ '' }}
$dnsList = @()
if ($ic -and $ic.DNSServer) {{
  foreach ($d in $ic.DNSServer) {{ if ($d.AddressFamily -eq 2 -and $d.ServerAddresses) {{ $dnsList += @($d.ServerAddresses) }} }}
}}
$origVlan = ''
$vlanProp = Get-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword 'VlanID' -ErrorAction SilentlyContinue
if ($vlanProp -and $vlanProp.RegistryValue -ne $null) {{ $origVlan = [string]$vlanProp.RegistryValue }}
elseif ($nic.VlanID -ne $null) {{ $origVlan = [string]$nic.VlanID }}
$snap = [ordered]@{{
  nic_name = [string]$nic.Name
  if_index = [int]$nic.ifIndex
  is_dhcp = [bool]($v4If -and $v4If.Dhcp -eq 'Enabled')
  ip = if ($v4Addr) {{ [string]$v4Addr.IPAddress }} else {{ '' }}
  prefix = if ($v4Addr) {{ [int]$v4Addr.PrefixLength }} else {{ 24 }}
  gateway = $gw
  dns = @($dnsList | Select-Object -Unique)
  vlan_id = $origVlan
  changed_vlan = [bool]{changed_vlan_ps}
}}
$snapPath = Join-Path $guardDir 'net-rollback-state.json'
[IO.File]::WriteAllText($snapPath, ($snap | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))

$rbPs = @'
$ErrorActionPreference = 'Continue'
$confirmFile = 'C:\ProgramData\linux-init-confirm.ok'
$snapPath = 'C:\ProgramData\LinuxInit\net-rollback-state.json'
if (-not (Test-Path $confirmFile) -and (Test-Path $snapPath)) {{
  try {{
    $s = Get-Content -Path $snapPath -Raw | ConvertFrom-Json
    $n = Get-NetAdapter -Name $s.nic_name -ErrorAction SilentlyContinue
    if ($n) {{
      if ($s.changed_vlan) {{
        if ($s.vlan_id -ne '' -and $s.vlan_id -ne $null -and [string]$s.vlan_id -ne '0') {{
          Set-NetAdapterAdvancedProperty -Name $n.Name -RegistryKeyword 'VlanID' -RegistryValue ([string]$s.vlan_id) -ErrorAction SilentlyContinue
          Set-NetAdapter -Name $n.Name -VlanID ([int]$s.vlan_id) -ErrorAction SilentlyContinue
        }} else {{
          Set-NetAdapterAdvancedProperty -Name $n.Name -RegistryKeyword 'VlanID' -RegistryValue '0' -ErrorAction SilentlyContinue
          Set-NetAdapter -Name $n.Name -VlanID 0 -ErrorAction SilentlyContinue
        }}
        Start-Sleep -Seconds 2
      }}
      if ($s.is_dhcp) {{
        Remove-NetIPAddress -InterfaceIndex $n.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetRoute -InterfaceIndex $n.ifIndex -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
        Set-NetIPInterface -InterfaceIndex $n.ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue
        Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        ipconfig /renew | Out-Null
      }} elseif ($s.ip) {{
        Remove-NetIPAddress -InterfaceIndex $n.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetRoute -InterfaceIndex $n.ifIndex -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
        if ($s.gateway) {{
          New-NetIPAddress -InterfaceIndex $n.ifIndex -IPAddress $s.ip -PrefixLength ([int]$s.prefix) -DefaultGateway $s.gateway -ErrorAction SilentlyContinue | Out-Null
        }} else {{
          New-NetIPAddress -InterfaceIndex $n.ifIndex -IPAddress $s.ip -PrefixLength ([int]$s.prefix) -ErrorAction SilentlyContinue | Out-Null
        }}
        if ($s.dns -and $s.dns.Count -gt 0) {{
          Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -ServerAddresses @($s.dns) -ErrorAction SilentlyContinue
        }}
      }}
    }}
  }} catch {{}}
}}
Unregister-ScheduledTask -TaskPath '\LinuxInit\' -TaskName 'NetRollbackGuard' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Path $snapPath, 'C:\ProgramData\LinuxInit\net-rollback.ps1' -Force -ErrorAction SilentlyContinue
'@
$rbPath = Join-Path $guardDir 'net-rollback.ps1'
[IO.File]::WriteAllText($rbPath, $rbPs, (New-Object Text.UTF8Encoding($false)))
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $rbPath + '"')
$trig = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddSeconds({secs}))
$prin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$sets = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskPath '\LinuxInit\' -TaskName 'NetRollbackGuard' -Action $act -Trigger $trig -Principal $prin -Settings $sets -Force | Out-Null
"#,
                nic_sel = nic_select,
                changed_vlan_ps = changed_vlan_ps,
                secs = rb_secs
            );
        }
        let guard_msg = if rb_secs > 0 {
            format!(
                "（已注册 {}s 死人开关回滚计划任务 \\LinuxInit\\NetRollbackGuard，未确认 C:\\ProgramData\\linux-init-confirm.ok 将自动还原）",
                rb_secs
            )
        } else {
            String::new()
        };
        Ok(format!(
            "{pre_guard}Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded_cmd}' | Out-Null\n\
Write-Output '已异步调度网卡 IP 切换（2 秒后生效）{guard_msg}'"
        ))
    } else {
        Ok(switch_script)
    }
}

// ==================== 4. Baseline, Power, Windows Update, Tweaks & Clone Dedup ====================

pub fn build_win_baseline_ps1(plan: &WindowsInitPlan) -> String {
    let mut lines = vec!["$ErrorActionPreference = 'Continue'".to_string()];
    if plan.enable_timezone_ntp {
        if !plan.timezone.trim().is_empty() {
            lines.push(format!("Set-TimeZone -Id {}", ps_quote(plan.timezone.trim())));
        }
        if plan.enable_ntp {
            let ntp = if plan.ntp_server.trim().is_empty() {
                "ntp.aliyun.com"
            } else {
                plan.ntp_server.trim()
            };
            lines.push(format!(
                "Set-Service -Name 'w32time' -StartupType Automatic -ErrorAction SilentlyContinue\n\
Start-Service -Name 'w32time' -ErrorAction SilentlyContinue\n\
w32tm /config /manualpeerlist:{} /syncfromflags:manual /reliable:YES /update | Out-Null\n\
w32tm /resync /nowait | Out-Null\n\
$global:LASTEXITCODE = 0",
                ps_quote(&format!("{},0x9", ntp))
            ));
        }
    }
    if plan.enable_power_policy {
        if plan.set_high_performance_plan {
            lines.push(
                "powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c 2>$null\n$global:LASTEXITCODE = 0".to_string(),
            );
        }
        if plan.disable_hibernate {
            lines.push("powercfg -h off 2>$null\n$global:LASTEXITCODE = 0".to_string());
        }
        if plan.disable_sleep_standby {
            lines.push(
                "powercfg /change standby-timeout-ac 0\npowercfg /change standby-timeout-dc 0\npowercfg /change monitor-timeout-ac 0\npowercfg /change disk-timeout-ac 0\n$global:LASTEXITCODE = 0"
                    .to_string(),
            );
        }
        if plan.disable_nic_power_save {
            lines.push(
                "Get-NetAdapter -Physical | ForEach-Object { Disable-NetAdapterPowerManagement -Name $_.Name -ErrorAction SilentlyContinue }"
                    .to_string(),
            );
        }
    }
    if plan.enable_update_policy {
        match plan.windows_update_policy.as_str() {
            "no_auto_reboot" => lines.push(
                "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Force | Out-Null\n\
Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name 'NoAutoRebootWithLoggedOnUsers' -Value 1 -Type DWord"
                    .to_string(),
            ),
            "pause" => lines.push(
                "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Force | Out-Null\n\
Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name 'NoAutoUpdate' -Value 1 -Type DWord"
                    .to_string(),
            ),
            "disable_service" => lines.push(
                "Stop-Service -Name 'wuauserv' -Force -ErrorAction SilentlyContinue\nSet-Service -Name 'wuauserv' -StartupType Disabled -ErrorAction SilentlyContinue"
                    .to_string(),
            ),
            _ => {}
        }
    }
    if plan.enable_ui_tweaks {
        if plan.disable_server_manager_popup {
            lines.push(
                "New-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\ServerManager' -Force | Out-Null\n\
Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\ServerManager' -Name 'DoNotOpenServerManagerAtLogon' -Value 1 -Type DWord -ErrorAction SilentlyContinue"
                    .to_string(),
            );
        }
        if plan.show_file_extensions {
            lines.push(
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'HideFileExt' -Value 0 -Type DWord -ErrorAction SilentlyContinue\n\
Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'Hidden' -Value 1 -Type DWord -ErrorAction SilentlyContinue"
                    .to_string(),
            );
        }
    }
    if plan.regen_ssh_host_keys {
        // 推迟 sshd 重启避免中途中断会话，仅就地重生成 Host Key 并在步骤尾异步重载
        lines.push(
            "if (Test-Path 'C:\\ProgramData\\ssh') {\n\
  Remove-Item 'C:\\ProgramData\\ssh\\ssh_host_*_key*' -Force -ErrorAction SilentlyContinue\n\
  $kg = (Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue).Source\n\
  if (-not $kg -and (Test-Path 'C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe')) { $kg = 'C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe' }\n\
  if ($kg) { & $kg -A | Out-Null }\n\
}"
            .to_string(),
        );
    }
    if plan.clean_temp_and_logs {
        lines.push(
            "Remove-Item -Path \"$env:TEMP\\*\", 'C:\\Windows\\Temp\\*' -Recurse -Force -ErrorAction SilentlyContinue\n\
Write-Output '已清理临时目录缓存'"
                .to_string(),
        );
    }
    if plan.enable_custom_ps_script && !plan.custom_ps_script.trim().is_empty() {
        lines.push(plan.custom_ps_script.trim().to_string());
    }
    lines.join("\n")
}

// ==================== 5. Optional Features & Winget Packages ====================

pub fn build_win_features_and_winget_ps1(plan: &WindowsInitPlan) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];
    if plan.enable_features_mgmt {
        for f in &plan.enable_features {
            let clean = f.trim();
            if !clean.is_empty() {
                lines.push(format!(
                    "Enable-WindowsOptionalFeature -Online -FeatureName {} -All -NoRestart -ErrorAction Continue | Out-Null",
                    ps_quote(clean)
                ));
            }
        }
        for f in &plan.disable_features {
            let clean = f.trim();
            if !clean.is_empty() {
                lines.push(format!(
                    "Disable-WindowsOptionalFeature -Online -FeatureName {} -NoRestart -ErrorAction Continue | Out-Null",
                    ps_quote(clean)
                ));
            }
        }
    }
    if plan.enable_winget_mgmt {
        // 先校验所有 Winget Package ID 白名单，彻底封堵 $(...) PowerShell 代码注入
        let mut clean_install = Vec::new();
        for pkg in &plan.install_packages {
            let p = pkg.trim();
            if !p.is_empty() {
                clean_install.push(validate_winget_package_id(p)?);
            }
        }
        let mut clean_remove = Vec::new();
        for pkg in &plan.remove_packages {
            let p = pkg.trim();
            if !p.is_empty() {
                clean_remove.push(validate_winget_package_id(p)?);
            }
        }

        let has_winget_work = matches!(plan.winget_mirror.as_str(), "ustc" | "official")
            || !clean_install.is_empty()
            || !clean_remove.is_empty();
        if has_winget_work {
            // 自动探测 PATH 及 ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe；缺失时显式报错
            lines.push(
                r#"$wingetExe = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
if (-not $wingetExe) {
  $cand = Get-ChildItem -Path "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
  if ($cand) { $wingetExe = $cand.FullName }
}
if (-not $wingetExe) {
  $localCand = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
  if (Test-Path $localCand) { $wingetExe = $localCand }
}
if (-not $wingetExe) {
  throw '目标 Windows 未安装 winget (Microsoft.DesktopAppInstaller)。Windows Server 默认不包含 winget，请先安装 App Installer 后重试。'
}"#
                .to_string(),
            );
            match plan.winget_mirror.as_str() {
                "ustc" => lines.push(
                    r#"# 更换源前先探测目标镜像可达性，绝不把机器搞成无源态
$mirrorUrl = 'https://mirrors.ustc.edu.cn/winget-source'
try {
  $resp = Invoke-WebRequest -UseBasicParsing -Method Head -TimeoutSec 8 -Uri ($mirrorUrl + '/source.msix') -ErrorAction Stop
  if ($resp.StatusCode -lt 200 -or $resp.StatusCode -ge 400) { throw ('HTTP ' + $resp.StatusCode) }
} catch {
  throw ('Winget 目标镜像源 (' + $mirrorUrl + ') 不可达，已中止换源以保留原源: ' + $_.Exception.Message)
}
& $wingetExe source remove --name winget --disable-interactivity 2>$null | Out-Null
$global:LASTEXITCODE = 0
& $wingetExe source add --name winget $mirrorUrl --disable-interactivity --accept-source-agreements
if ($LASTEXITCODE -ne 0) {
  $ec = $LASTEXITCODE
  & $wingetExe source reset --force --disable-interactivity 2>$null | Out-Null
  throw ('Winget 添加镜像源失败 (exit ' + $ec + ')，已自动 reset 还原默认源！')
}
$global:LASTEXITCODE = 0"#
                    .to_string(),
                ),
                "official" => lines.push(
                    "& $wingetExe source reset --force --disable-interactivity\nif ($LASTEXITCODE -ne 0) { throw ('Winget 重置官方源失败 (exit ' + $LASTEXITCODE + ')') }\n$global:LASTEXITCODE = 0"
                        .to_string(),
                ),
                _ => {}
            }
            for p in &clean_install {
                let pq = ps_quote(p);
                lines.push(format!(
                    "& $wingetExe install --id {pq} --exact --silent --disable-interactivity --accept-package-agreements --accept-source-agreements\n\
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189 -and $LASTEXITCODE -ne -1978335135) {{ throw ('Winget 安装软件包 ' + {pq} + ' 失败 (exit ' + $LASTEXITCODE + ')') }}\n\
$global:LASTEXITCODE = 0",
                    pq = pq
                ));
            }
            for p in &clean_remove {
                let pq = ps_quote(p);
                lines.push(format!(
                    "& $wingetExe uninstall --id {pq} --exact --silent --disable-interactivity\n\
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335212) {{ throw ('Winget 卸载软件包 ' + {pq} + ' 失败 (exit ' + $LASTEXITCODE + ')') }}\n\
$global:LASTEXITCODE = 0",
                    pq = pq
                ));
            }
        }
    }
    Ok(lines.join("\n"))
}

// ==================== 6. Windows Defender Firewall ====================

pub fn build_win_firewall_ps1(
    req: &WinFirewallConfigReq,
    ssh_port: u16,
    rdp_port: u16,
) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];
    let profiles = if req.target_profiles.is_empty() {
        "Domain,Private,Public".to_string()
    } else {
        req.target_profiles
            .iter()
            .filter(|p| matches!(p.as_str(), "Domain" | "Private" | "Public"))
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
    };

    // 校验防锁死保护（在生成任何脚本前拦截删除 SSH/RDP 关键放行规则以及新增入站 Block SSH/RDP 规则）
    for rname in &req.remove_rule_names {
        let clean = rname.trim();
        if clean.is_empty() {
            continue;
        }
        if req.profile_action != "disable"
            && (clean.contains("OpenSSH")
                || clean.starts_with("LinuxInit-SSH")
                || clean.starts_with("LinuxInit-RDP"))
        {
            return Err(format!(
                "防锁死保护：禁止删除 SSH ({}) / RDP ({}) 关键放行规则 '{}'",
                ssh_port, rdp_port, clean
            ));
        }
    }
    if req.profile_action != "disable" {
        for r in &req.add_rules {
            let is_in = !r.direction.trim().eq_ignore_ascii_case("out");
            let is_block = !r.action.trim().eq_ignore_ascii_case("allow");
            let proto_l = r.protocol.trim().to_ascii_lowercase();
            let covers_tcp = matches!(proto_l.as_str(), "" | "tcp" | "both" | "any" | "all");
            if is_in && is_block && covers_tcp {
                if ssh_port > 0 && win_port_spec_covers(&r.port, ssh_port) {
                    return Err(format!(
                        "防锁死保护：禁止添加入站 Block 阻断当前 SSH 端口 ({}/TCP) 的规则 '{}'！",
                        ssh_port, r.port
                    ));
                }
                if rdp_port > 0 && win_port_spec_covers(&r.port, rdp_port) {
                    return Err(format!(
                        "防锁死保护：禁止添加入站 Block 阻断当前 RDP 端口 ({}/TCP) 的规则 '{}'！",
                        rdp_port, r.port
                    ));
                }
            }
        }
    }

    // 60s 死人开关备份与定时回滚守卫
    if req.rollback_timeout_secs > 0 {
        lines.push(format!(
            r#"$fwGuardDir = 'C:\ProgramData\LinuxInit'
New-Item -ItemType Directory -Force -Path $fwGuardDir | Out-Null
Remove-Item -Path 'C:\ProgramData\linux-init-confirm.ok' -Force -ErrorAction SilentlyContinue
$fwBak = Join-Path $fwGuardDir 'fw-rollback.wfw'
Remove-Item -Path $fwBak -Force -ErrorAction SilentlyContinue
netsh advfirewall export $fwBak | Out-Null
$fwRbPs = @'
$ErrorActionPreference = 'Continue'
if (-not (Test-Path 'C:\ProgramData\linux-init-confirm.ok') -and (Test-Path 'C:\ProgramData\LinuxInit\fw-rollback.wfw')) {{
  netsh advfirewall import 'C:\ProgramData\LinuxInit\fw-rollback.wfw' | Out-Null
}}
Unregister-ScheduledTask -TaskPath '\LinuxInit\' -TaskName 'FwRollbackGuard' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Path 'C:\ProgramData\LinuxInit\fw-rollback.wfw', 'C:\ProgramData\LinuxInit\fw-rollback.ps1' -Force -ErrorAction SilentlyContinue
'@
$fwRbPath = Join-Path $fwGuardDir 'fw-rollback.ps1'
[IO.File]::WriteAllText($fwRbPath, $fwRbPs, (New-Object Text.UTF8Encoding($false)))
$fwAct = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $fwRbPath + '"')
$fwTrig = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddSeconds({secs}))
$fwPrin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$fwSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskPath '\LinuxInit\' -TaskName 'FwRollbackGuard' -Action $fwAct -Trigger $fwTrig -Principal $fwPrin -Settings $fwSet -Force | Out-Null"#,
            secs = req.rollback_timeout_secs
        ));
    }

    // 开启防火墙前优先确保当前 SSH 端口放行
    if req.profile_action == "enable" && ssh_port > 0 {
        lines.push(format!(
            "if (-not (Get-NetFirewallRule -Name 'LinuxInit-SSH-Protect' -ErrorAction SilentlyContinue)) {{\n\
  New-NetFirewallRule -Name 'LinuxInit-SSH-Protect' -DisplayName 'LinuxInit SSH Protect {ssh_port}' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort {ssh_port} | Out-Null\n\
}}"
        ));
    }

    if req.profile_action == "enable" {
        lines.push(format!(
            "Set-NetFirewallProfile -Profile {profiles} -Enabled True"
        ));
    } else if req.profile_action == "disable" {
        lines.push(format!(
            "Set-NetFirewallProfile -Profile {profiles} -Enabled False"
        ));
    }

    match req.icmp_ping_action.as_str() {
        "allow" => lines.push(
            "Remove-NetFirewallRule -Name 'LinuxInit-ICMPv4-Ping' -ErrorAction SilentlyContinue\n\
New-NetFirewallRule -Name 'LinuxInit-ICMPv4-Ping' -DisplayName 'LinuxInit Allow ICMPv4 Ping' -Enabled True -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Allow | Out-Null"
                .to_string(),
        ),
        "deny" => lines.push(
            "Remove-NetFirewallRule -Name 'LinuxInit-ICMPv4-Ping' -ErrorAction SilentlyContinue\n\
Disable-NetFirewallRule -Name 'FPS-ICMP4-ERQ-In' -ErrorAction SilentlyContinue"
                .to_string(),
        ),
        _ => {}
    }

    for rname in &req.remove_rule_names {
        let clean = rname.trim();
        if !clean.is_empty() {
            lines.push(format!(
                "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue",
                ps_quote(clean)
            ));
        }
    }

    for (idx, r) in req.add_rules.iter().enumerate() {
        let dir = if r.direction == "out" {
            "Outbound"
        } else {
            "Inbound"
        };
        let act = if r.action == "allow" {
            "Allow"
        } else {
            "Block"
        };
        let proto = match r.protocol.to_ascii_lowercase().as_str() {
            "udp" => "UDP",
            "icmp" => "ICMPv4",
            "both" => "TCP",
            _ => "TCP",
        };
        let label = if r.comment.trim().is_empty() {
            format!("LinuxInit {act} {}/{}", r.port, proto)
        } else {
            r.comment.trim().to_string()
        };
        let rule_id = format!(
            "LinuxInit-Rule-{}-{}-{}",
            proto,
            r.port.replace(['-', ',', ' '], "_"),
            idx
        );
        let mut cmd = format!(
            "New-NetFirewallRule -Name {} -DisplayName {} -Enabled True -Direction {} -Protocol {} -Action {}",
            ps_quote(&rule_id),
            ps_quote(&label),
            dir,
            proto,
            act
        );
        if proto != "ICMPv4" && !r.port.trim().is_empty() {
            cmd.push_str(&format!(" -LocalPort {}", ps_quote(r.port.trim())));
        }
        if !r.source.trim().is_empty() {
            cmd.push_str(&format!(" -RemoteAddress {}", ps_quote(r.source.trim())));
        }
        lines.push(format!("{} | Out-Null", cmd));
        if r.protocol.eq_ignore_ascii_case("both") && !r.port.trim().is_empty() {
            let udp_id = format!("{}-UDP", rule_id);
            lines.push(format!(
                "New-NetFirewallRule -Name {} -DisplayName {} -Enabled True -Direction {} -Protocol UDP -Action {} -LocalPort {} | Out-Null",
                ps_quote(&udp_id),
                ps_quote(&format!("{} (UDP)", label)),
                dir,
                act,
                ps_quote(r.port.trim())
            ));
        }
    }

    Ok(lines.join("\n"))
}

// ==================== 7. Disks, Drive Letters, NTFS/ReFS & Pagefile ====================

pub fn build_win_storage_ps1(
    probe: &HostProbeInfo,
    tasks: &[WinStorageTaskSpec],
) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];
    for t in tasks {
        if let Some(wi) = &probe.windows_info {
            if let Some(dk) = wi.disks.iter().find(|d| d.number == t.disk_number) {
                if t.op_type == "init_disk" && (dk.is_boot || dk.is_system) {
                    return Err(format!(
                        "系统盘保护硬锁：Disk {} ({}) 是系统引导盘，禁止整盘初始化！",
                        dk.number, dk.friendly_name
                    ));
                }
                if let Some(pn) = t.partition_number {
                    if let Some(pt) = dk.partitions.iter().find(|p| p.number == pn) {
                        if pt.is_protected {
                            return Err(format!(
                                "系统盘保护硬锁：Disk {} 分区 {} ({}:) 是受保护系统分区！",
                                dk.number, pn, pt.drive_letter
                            ));
                        }
                    }
                }
            }
        }

        match t.op_type.as_str() {
            "init_disk" => {
                if t.partitions.is_empty() {
                    return Err(format!(
                        "Disk {} 整盘初始化至少需要 1 个分区",
                        t.disk_number
                    ));
                }
                let style = if t.partition_style.eq_ignore_ascii_case("MBR") {
                    "MBR"
                } else {
                    "GPT"
                };
                lines.push(format!(
                    "$dk = Get-Disk -Number {}\n\
if ($dk.IsBoot -or $dk.IsSystem) {{ throw '系统盘硬锁拦截：拒绝清空系统启动盘!' }}\n\
if ($dk.IsOffline) {{ Set-Disk -Number {} -IsOffline $false }}\n\
if ($dk.IsReadOnly) {{ Set-Disk -Number {} -IsReadOnly $false }}\n\
if ($dk.PartitionStyle -ne 'RAW') {{ Clear-Disk -Number {} -RemoveData -RemoveOEM -Confirm:$false }}\n\
Initialize-Disk -Number {} -PartitionStyle {}",
                    t.disk_number,
                    t.disk_number,
                    t.disk_number,
                    t.disk_number,
                    t.disk_number,
                    style
                ));
                let mut total_pct: u32 = 0;
                for (i, p) in t.partitions.iter().enumerate() {
                    total_pct += p.size_percent as u32;
                    let fs = validate_win_fs(&p.fs_type)?;
                    let dl_arg = if p.drive_letter.trim().is_empty() {
                        "-AssignDriveLetter".to_string()
                    } else {
                        let dl = validate_drive_letter(&p.drive_letter)?;
                        format!("-DriveLetter {}", dl)
                    };
                    let lbl_arg = if p.label.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" -NewFileSystemLabel {}", ps_quote(p.label.trim()))
                    };
                    let is_last = i == t.partitions.len() - 1;
                    if is_last && total_pct >= 99 {
                        lines.push(format!(
                            "New-Partition -DiskNumber {} -UseMaximumSize {} | Format-Volume -FileSystem {}{} -Confirm:$false | Out-Null",
                            t.disk_number, dl_arg, fs, lbl_arg
                        ));
                    } else {
                        let bytes_expr = format!(
                            "[int64]((Get-Disk -Number {}).Size * {} / 100)",
                            t.disk_number, p.size_percent
                        );
                        lines.push(format!(
                            "New-Partition -DiskNumber {} -Size ({}) {} | Format-Volume -FileSystem {}{} -Confirm:$false | Out-Null",
                            t.disk_number, bytes_expr, dl_arg, fs, lbl_arg
                        ));
                    }
                }
            }
            "format_volume" => {
                let pn = t
                    .partition_number
                    .ok_or_else(|| "格式化卷操作必须指定分区号".to_string())?;
                let fs = validate_win_fs(&t.fs_type)?;
                let lbl_arg = if t.label.trim().is_empty() {
                    String::new()
                } else {
                    format!(" -NewFileSystemLabel {}", ps_quote(t.label.trim()))
                };
                lines.push(format!(
                    "$pt = Get-Partition -DiskNumber {} -PartitionNumber {}\n\
if ($pt.IsBoot -or $pt.IsSystem -or $pt.DriveLetter -eq 'C') {{ throw '系统盘保护拦截：禁止格式化 C: 或引导分区!' }}\n\
Format-Volume -Partition $pt -FileSystem {}{} -Confirm:$false | Out-Null",
                    t.disk_number, pn, fs, lbl_arg
                ));
            }
            "change_letter" => {
                let pn = t
                    .partition_number
                    .ok_or_else(|| "修改盘符操作必须指定分区号".to_string())?;
                let dl = validate_drive_letter(&t.drive_letter)?;
                lines.push(format!(
                    "$pt = Get-Partition -DiskNumber {} -PartitionNumber {}\n\
if ($pt.DriveLetter -eq 'C') {{ throw '禁止更改系统盘 C: 的盘符!' }}\n\
Set-Partition -InputObject $pt -NewDriveLetter {}",
                    t.disk_number, pn, dl
                ));
            }
            other => return Err(format!("未知的 Windows 磁盘任务类型: {}", other)),
        }
    }
    Ok(lines.join("\n"))
}

pub fn build_win_pagefile_ps1(plan: &WindowsInitPlan) -> Result<String, String> {
    if !plan.enable_pagefile {
        return Ok(String::new());
    }
    match plan.pagefile_mode.as_str() {
        "auto" => Ok(
            "$cs = Get-CimInstance Win32_ComputerSystem\nSet-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $true }"
                .to_string(),
        ),
        "fixed" => {
            let dl = validate_pagefile_drive(&plan.pagefile_drive)?;
            let sz = plan.pagefile_size_mb.max(512);
            Ok(format!(
                "$cs = Get-CimInstance Win32_ComputerSystem\n\
Set-CimInstance -InputObject $cs -Property @{{ AutomaticManagedPagefile = $false }}\n\
Get-CimInstance Win32_PageFileSetting | Remove-CimInstance -ErrorAction SilentlyContinue\n\
New-CimInstance -ClassName Win32_PageFileSetting -Property @{{ Name = '{dl}:\\pagefile.sys'; InitialSize = {sz}; MaximumSize = {sz} }} | Out-Null"
            ))
        }
        _ => Ok(String::new()),
    }
}

// ==================== 8. Scheduled Tasks (Boot Scripts) ====================

pub fn build_win_scheduled_task_ps1(req: &WinScheduledTaskReq) -> Result<String, String> {
    let name: String = req
        .name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if name.is_empty() {
        return Err("开机计划任务名不能为空，且仅支持字母/数字/-/_".to_string());
    }
    if req.script_content.trim().is_empty() {
        return Err("开机脚本内容不能为空".to_string());
    }
    let ext = if req.script_kind.eq_ignore_ascii_case("bat") {
        "bat"
    } else {
        "ps1"
    };
    let normalized = req.script_content.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut bytes = Vec::with_capacity(3 + normalized.len());
    if ext == "ps1" {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(normalized.as_bytes());
    let b64 = B64.encode(&bytes);
    let remote_file = format!("C:\\ProgramData\\LinuxInit\\scripts\\{}.{}", name, ext);
    let (exec_bin, exec_args) = if ext == "ps1" {
        (
            "powershell.exe".to_string(),
            format!(
                "-NoProfile -ExecutionPolicy Bypass -File \"{}\" {}",
                remote_file,
                req.script_args.trim()
            )
            .trim()
            .to_string(),
        )
    } else {
        (
            "cmd.exe".to_string(),
            format!("/c \"{}\" {}", remote_file, req.script_args.trim())
                .trim()
                .to_string(),
        )
    };
    let run_as = if req.run_as_user.trim().is_empty() {
        "SYSTEM"
    } else {
        req.run_as_user.trim()
    };
    let is_service_acct = run_as.eq_ignore_ascii_case("SYSTEM")
        || run_as.eq_ignore_ascii_case("NT AUTHORITY\\SYSTEM")
        || run_as.eq_ignore_ascii_case("LOCAL SERVICE")
        || run_as.eq_ignore_ascii_case("NT AUTHORITY\\LOCAL SERVICE")
        || run_as.eq_ignore_ascii_case("NETWORK SERVICE")
        || run_as.eq_ignore_ascii_case("NT AUTHORITY\\NETWORK SERVICE");
    let logon_type = if is_service_acct {
        "ServiceAccount"
    } else {
        "S4U"
    };
    let delay_clause = if req.delay_sec > 0 {
        format!("$trigger.Delay = 'PT{}S'", req.delay_sec)
    } else {
        String::new()
    };
    let run_now = if req.run_immediately {
        format!(
            "Start-ScheduledTask -TaskPath '\\LinuxInit\\' -TaskName {}",
            ps_quote(&name)
        )
    } else {
        String::new()
    };

    Ok(format!(
        r#"$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\LinuxInit\scripts' | Out-Null
[IO.File]::WriteAllBytes({}, [Convert]::FromBase64String('{b64}'))
$action = New-ScheduledTaskAction -Execute {} -Argument {}
$trigger = New-ScheduledTaskTrigger -AtStartup
{delay_clause}
$principal = New-ScheduledTaskPrincipal -UserId {} -LogonType {logon_type} -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskPath '\LinuxInit\' -TaskName {} -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description {} -Force | Out-Null
{run_now}"#,
        ps_quote(&remote_file),
        ps_quote(&exec_bin),
        ps_quote(&exec_args),
        ps_quote(run_as),
        ps_quote(&name),
        ps_quote(req.description.trim()),
    ))
}

// ==================== FirstBoot Compiler (Bare-Metal Install Integration) ====================

/// 将 Windows 初始化工作台勾选的 `WindowsInitPlan` 直接编译进裸机装机首启 `linux-init-provision.ps1`
pub fn compile_windows_firstboot_ps1(
    plan: &WindowsInitPlan,
    resolved_pubkey: Option<&str>,
) -> Vec<String> {
    let mut blocks = Vec::new();
    if let Ok(s) = build_win_accounts_ps1(plan, false) {
        if s.lines().count() > 1 {
            blocks.push("# --- Windows 账号 / 安全组 / 内置 Administrator / UAC ---\n".to_string() + &s);
        }
    }
    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            if let Some(pk) = resolved_pubkey.map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let target_u = if sk.target_username.trim().is_empty() {
                    "Administrator"
                } else {
                    sk.target_username.trim()
                };
                blocks.push(build_win_ssh_key_ps1(target_u, pk, sk.overwrite_authorized_keys));
            }
        }
    }
    let sh_opt = if plan.enable_ssh_default_shell {
        Some(plan.ssh_default_shell.as_str())
    } else {
        None
    };
    let pw_pol = if plan.enable_ssh_password_policy {
        plan.ssh_password_auth.as_str()
    } else {
        "keep"
    };
    if pw_pol != "keep" || sh_opt.is_some() {
        blocks.push(build_win_ssh_policy_ps1(pw_pol, sh_opt));
    }
    let rp = build_win_remote_protocols_ps1(plan);
    if rp.lines().count() > 1 {
        blocks.push(rp);
    }
    let id_ps = build_win_identity_ps1(plan, true);
    if id_ps.lines().count() > 1 {
        blocks.push(id_ps);
    }
    let bl = build_win_baseline_ps1(plan);
    if bl.lines().count() > 1 {
        blocks.push(bl);
    }
    if let Ok(fw_feat) = build_win_features_and_winget_ps1(plan) {
        if fw_feat.lines().count() > 1 {
            blocks.push(fw_feat);
        }
    }
    if plan.enable_firewall_mgmt {
        if let Some(fw) = &plan.firewall_mgmt {
            let mut fb_fw = fw.clone();
            fb_fw.rollback_timeout_secs = 0;
            if let Ok(fw_ps) = build_win_firewall_ps1(&fb_fw, 22, plan.rdp_port) {
                if fw_ps.lines().count() > 1 {
                    blocks.push(fw_ps);
                }
            }
        }
    }
    if plan.enable_storage_mgmt && !plan.storage_tasks.is_empty() {
        let empty_probe = HostProbeInfo::default_empty_windows();
        if let Ok(st_ps) = build_win_storage_ps1(&empty_probe, &plan.storage_tasks) {
            blocks.push(st_ps);
        }
    }
    if let Ok(pf) = build_win_pagefile_ps1(plan) {
        if !pf.is_empty() {
            blocks.push(pf);
        }
    }
    if plan.enable_scheduled_task {
        if let Some(tk) = &plan.scheduled_task {
            if let Ok(tk_ps) = build_win_scheduled_task_ps1(tk) {
                blocks.push(tk_ps);
            }
        }
    }
    blocks
}

impl HostProbeInfo {
    pub fn default_empty_windows() -> Self {
        serde_json::from_str::<HostProbeInfo>(
            r#"{"connected_host":"","connected_port":22,"connected_user":"Administrator","is_root":true,"can_sudo":true,"os_id":"windows","os_pretty_name":"Windows","version_id":"","version_codename":"","is_armbian":false,"is_raspbian":false,"distro_family":"other","arch":"x86_64","kernel":"Windows NT","hostname":"","machine_id":"","timezone":"China Standard Time","system_time":"","uptime":"","memory_summary":"","swap_total_mb":0,"network_manager":"unknown","nics":[],"ssh_port":22,"ssh_password_auth":true,"ssh_pubkey_auth":true,"ssh_permit_root":"yes","mdns_installed":true,"mdns_active":true,"firewall_type":"windows_defender","firewall_active":true,"selinux_mode":"N/A","current_mirror_summary":"","users":[],"os_family":"windows"}"#,
        )
        .unwrap()
    }
}

// ==================== Runtime Dry-Run Preview & Executor ====================

pub fn preview_windows_plan(
    probe: &HostProbeInfo,
    plan: &WindowsInitPlan,
) -> Result<Vec<DryRunStepPreview>, String> {
    let mut steps = Vec::new();
    let mut order = 1usize;

    let acct_ps = build_win_accounts_ps1_with_login(plan, true, Some(&probe.connected_user))?;
    if acct_ps.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "Windows 账号与权限".into(),
            title: "本地用户、Well-Known SID 安全组、内置 Administrator 与 UAC 策略配置".into(),
            risk_note: Some("内置管理员通过 SID *-500 精确匹配，安全组基于 Well-Known SID 100% 兼容中英文系统".into()),
            commands: vec![acct_ps],
        });
        order += 1;
    }

    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            let target_u = if sk.target_username.trim().is_empty() {
                &probe.connected_user
            } else {
                sk.target_username.trim()
            };
            steps.push(DryRunStepPreview {
                order,
                stage: "OpenSSH 公钥免密".into(),
                title: format!(
                    "为用户 '{}' 部署公钥（管理员自动分流至 ProgramData\\ssh 并设 *S-1-5-32-544 ACL）",
                    target_u
                ),
                risk_note: if plan.enable_ssh_password_policy && plan.ssh_password_auth == "no" {
                    Some("防锁死：独立私钥回连自检通过后才关闭 PasswordAuthentication".into())
                } else {
                    None
                },
                commands: vec![format!(
                    "# 目标用户: {} | 自动生成: {} | 覆盖旧公钥: {}",
                    target_u, sk.auto_generate_key, sk.overwrite_authorized_keys
                )],
            });
            order += 1;
        }
    }

    let sh_opt = if plan.enable_ssh_default_shell {
        Some(plan.ssh_default_shell.as_str())
    } else {
        None
    };
    let pw_pol = if plan.enable_ssh_password_policy {
        plan.ssh_password_auth.as_str()
    } else {
        "keep"
    };
    if pw_pol != "keep" || sh_opt.is_some() {
        steps.push(DryRunStepPreview {
            order,
            stage: "OpenSSH 策略".into(),
            title: format!(
                "调整 SSH 密码登录 [{}] 与默认 Shell [{}]（插于 Match 块前 + sshd.exe -t 校验）",
                pw_pol,
                sh_opt.unwrap_or("keep")
            ),
            risk_note: Some("sshd 重启推迟至非网络步骤末尾异步执行，杜绝中途断开会话".into()),
            commands: vec![build_win_ssh_policy_ps1_with_restart(pw_pol, sh_opt, false)],
        });
        order += 1;
    }

    let rp = build_win_remote_protocols_ps1(plan);
    if rp.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "远程协议 (RDP/WinRM)".into(),
            title: "配置 RDP 远程桌面 (语言无关资源组/NLA/端口) 与 WinRM 远程管理".into(),
            risk_note: None,
            commands: vec![rp],
        });
        order += 1;
    }

    let bl = build_win_baseline_ps1(plan);
    if bl.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "系统基线与电源".into(),
            title: "时区/NTP、高性能电源/禁休眠、Windows Update 策略与清理调优".into(),
            risk_note: None,
            commands: vec![bl],
        });
        order += 1;
    }

    let ff = build_win_features_and_winget_ps1(plan)?;
    if ff.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "功能与 Winget 软件".into(),
            title: "启停 Windows 可选功能/角色及 Winget 源与软件装卸".into(),
            risk_note: None,
            commands: vec![ff],
        });
        order += 1;
    }

    if plan.enable_storage_mgmt && !plan.storage_tasks.is_empty() {
        let st_ps = build_win_storage_ps1(probe, &plan.storage_tasks)?;
        steps.push(DryRunStepPreview {
            order,
            stage: "磁盘与盘符 (NTFS/ReFS)".into(),
            title: format!(
                "执行 {} 项 Windows 磁盘分区/盘符/格式化任务",
                plan.storage_tasks.len()
            ),
            risk_note: Some("系统引导盘与 C: 盘已启用硬锁定保护".into()),
            commands: vec![st_ps],
        });
        order += 1;
    }

    let pf = build_win_pagefile_ps1(plan)?;
    if !pf.is_empty() {
        steps.push(DryRunStepPreview {
            order,
            stage: "虚拟内存 Pagefile".into(),
            title: format!("配置 Pagefile.sys 模式: {}", plan.pagefile_mode),
            risk_note: Some("变更虚拟内存需重启系统后完全生效".into()),
            commands: vec![pf],
        });
        order += 1;
    }

    if plan.enable_scheduled_task {
        if let Some(tk) = &plan.scheduled_task {
            steps.push(DryRunStepPreview {
                order,
                stage: "开机计划任务".into(),
                title: format!("部署开机自启脚本 '{}' (\\LinuxInit\\)", tk.name.trim()),
                risk_note: None,
                commands: vec![build_win_scheduled_task_ps1(tk)?],
            });
            order += 1;
        }
    }

    let id_ps = build_win_identity_ps1(plan, false);
    if id_ps.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "计算机名与工作组".into(),
            title: "修改 ComputerName / Workgroup / 网络发现".into(),
            risk_note: if plan.enable_computer_name {
                Some("修改计算机名需重启 Windows 后生效".into())
            } else {
                None
            },
            commands: vec![id_ps],
        });
        order += 1;
    }

    // [Run-P0-4] 防火墙阶段严格移至全部耗时非网络步骤（Winget/磁盘/Pagefile/计划任务/计算机名）之后、紧挨切换静态 IP 之前执行
    if plan.enable_firewall_mgmt {
        if let Some(fw) = &plan.firewall_mgmt {
            let rdp_p = probe.windows_info.as_ref().map(|w| w.rdp_port).unwrap_or(3389);
            let fw_ps = build_win_firewall_ps1(fw, probe.ssh_port, rdp_p)?;
            if fw_ps.lines().count() > 1 {
                steps.push(DryRunStepPreview {
                    order,
                    stage: "Defender 防火墙".into(),
                    title: format!(
                        "防火墙配置 (动作: {} / 新增 {} 条 / 删除 {} 条)",
                        fw.profile_action,
                        fw.add_rules.len(),
                        fw.remove_rule_names.len()
                    ),
                    risk_note: Some(format!(
                        "硬锁保护当前 SSH ({}) 与 RDP ({}) 规则",
                        probe.ssh_port, rdp_p
                    )),
                    commands: vec![fw_ps],
                });
                order += 1;
            }
        }
    }

    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            let merge_sshd = (pw_pol == "no" || pw_pol == "yes") || plan.regen_ssh_host_keys;
            steps.push(DryRunStepPreview {
                order,
                stage: "切换网络 IP (收尾)".into(),
                title: format!(
                    "异步切换网卡 {} 为 {} ({})",
                    ip.nic_name,
                    ip.mode,
                    ip.ipv4_cidr.as_deref().unwrap_or("DHCP")
                ),
                risk_note: Some(if ip.rollback_timeout_secs > 0 {
                    format!(
                        "切 IP 前自动注册 {}s 死人开关回滚计划任务，超时未确认自动还原原网络配置",
                        ip.rollback_timeout_secs
                    )
                } else {
                    "切静态 IP 后原 SSH 将断开，控制台会自动尝试重连新 IP".into()
                }),
                commands: vec![build_win_ip_config_ps1_with_opts(ip, true, merge_sshd)?],
            });
        }
    }

    if steps.is_empty() {
        return Err("请至少勾选一项要执行的 Windows 初始化配置".to_string());
    }
    Ok(steps)
}

pub async fn execute_windows_plan_with_progress<F>(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &WindowsInitPlan,
    app: Option<&tauri::AppHandle>,
    on_progress: F,
) -> Result<BatchExecutionResult>
where
    F: FnMut(StepProgressPayload) + Send,
{
    execute_windows_plan_with_progress_and_cancel(session, probe, plan, app, None, on_progress)
        .await
}

pub async fn execute_windows_plan_with_progress_and_cancel<F>(
    session: &ActiveSshSession,
    probe: &HostProbeInfo,
    plan: &WindowsInitPlan,
    app: Option<&tauri::AppHandle>,
    cancel: Option<CancelHandle>,
    mut on_progress: F,
) -> Result<BatchExecutionResult>
where
    F: FnMut(StepProgressPayload) + Send,
{
    let preview = preview_windows_plan(probe, plan).map_err(anyhow::Error::msg)?;
    let total = preview.len();
    let mut current = 0usize;
    let mut generated_key_path: Option<String> = None;
    let mut new_target_ip: Option<String> = None;
    let mut verified_key_cfg: Option<(String, String, Option<String>)> = None;
    let mut needs_deferred_sshd_restart = false;

    macro_rules! check_cancel {
        () => {
            if let Some(ref c) = cancel {
                if c.is_cancelled() {
                    anyhow::bail!("Windows 初始化任务已被用户主动取消");
                }
            }
        };
    }

    macro_rules! run_step {
        ($title:expr, $script:expr) => {{
            check_cancel!();
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: $title.to_string(),
                status: "running".into(),
                new_target_ip: None,
            });
            let out = session
                .exec_privileged_with_cancel_timeout(
                    &$script,
                    app,
                    $title,
                    cancel.as_ref(),
                    DEFAULT_EXEC_TIMEOUT_SECS,
                )
                .await?;
            if out.exit_code != 0 {
                anyhow::bail!("{} 失败: {}", $title, out.combined_error());
            }
        }};
    }

    let acct_ps = build_win_accounts_ps1_with_login(plan, false, Some(&probe.connected_user))
        .map_err(anyhow::Error::msg)?;
    if acct_ps.lines().count() > 1 {
        run_step!("Windows 账号与权限", acct_ps);
    }

    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
            check_cancel!();
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: "部署 Windows OpenSSH 免密公钥".into(),
                status: "running".into(),
                new_target_ip: None,
            });
            let (priv_path, pub_openssh) = resolve_or_generate_keypair(sk)?;
            if sk.auto_generate_key {
                generated_key_path = Some(priv_path.clone());
            }
            let target_u = if sk.target_username.trim().is_empty() {
                session.config.username.trim().to_string()
            } else {
                sk.target_username.trim().to_string()
            };
            let key_ps =
                build_win_ssh_key_ps1(&target_u, &pub_openssh, sk.overwrite_authorized_keys);
            let out = session
                .exec_privileged_with_cancel_timeout(
                    &key_ps,
                    app,
                    "OpenSSH 公钥免密",
                    cancel.as_ref(),
                    DEFAULT_EXEC_TIMEOUT_SECS,
                )
                .await?;
            if out.exit_code != 0 {
                anyhow::bail!("部署 Windows OpenSSH 公钥失败: {}", out.combined_error());
            }
            verified_key_cfg = Some((target_u, priv_path, sk.passphrase.clone()));
        }
    }

    let sh_opt = if plan.enable_ssh_default_shell {
        Some(plan.ssh_default_shell.as_str())
    } else {
        None
    };
    let mut pw_pol = if plan.enable_ssh_password_policy {
        plan.ssh_password_auth.as_str()
    } else {
        "keep"
    };
    if pw_pol == "no" {
        check_cancel!();
        if let Some((u, kp, pp)) = &verified_key_cfg {
            emit_log(
                app,
                "info",
                "OpenSSH 防锁死自检",
                "正在发起独立私钥 SSH 回连验证...",
            );
            verify_independent_private_key_login(
                &session.config.host,
                session.config.port,
                u,
                kp,
                pp.as_deref(),
            )
            .await
            .context("Windows 独立私钥免密回连校验失败，已中止关闭密码登录！")?;
            emit_log(
                app,
                "success",
                "OpenSSH 防锁死自检",
                "独立私钥连接验证通过，允许关闭密码登录",
            );
        } else if session.config.auth_method != crate::models::SshAuthMethod::PrivateKey {
            pw_pol = "keep";
            emit_log(
                app,
                "warn",
                "OpenSSH 防锁死保护",
                "当前为密码登录且未部署私钥，已跳过关闭密码登录",
            );
        }
    }
    if pw_pol != "keep" || sh_opt.is_some() {
        // 先写入并校验 sshd_config（restart_now = false），推迟 Restart-Service sshd 至非网络步骤末尾！
        let pol_ps = build_win_ssh_policy_ps1_with_restart(pw_pol, sh_opt, false);
        run_step!("OpenSSH 策略", pol_ps);
        if pw_pol == "no" || pw_pol == "yes" {
            needs_deferred_sshd_restart = true;
        }
    }

    let rp = build_win_remote_protocols_ps1(plan);
    if rp.lines().count() > 1 {
        run_step!("远程协议 (RDP/WinRM)", rp);
    }

    let bl = build_win_baseline_ps1(plan);
    if bl.lines().count() > 1 {
        if plan.regen_ssh_host_keys {
            register_expected_host_key_rotation(&session.config.host, session.config.port, 600);
            needs_deferred_sshd_restart = true;
        }
        run_step!("系统基线与电源", bl);
    }

    let ff = build_win_features_and_winget_ps1(plan).map_err(anyhow::Error::msg)?;
    if ff.lines().count() > 1 {
        run_step!("功能与 Winget 软件", ff);
    }

    if plan.enable_storage_mgmt && !plan.storage_tasks.is_empty() {
        let st_ps =
            build_win_storage_ps1(probe, &plan.storage_tasks).map_err(anyhow::Error::msg)?;
        run_step!("磁盘与盘符 (NTFS/ReFS)", st_ps);
    }

    let pf = build_win_pagefile_ps1(plan).map_err(anyhow::Error::msg)?;
    if !pf.is_empty() {
        run_step!("虚拟内存 Pagefile", pf);
    }

    if plan.enable_scheduled_task {
        if let Some(tk) = &plan.scheduled_task {
            let tk_ps = build_win_scheduled_task_ps1(tk).map_err(anyhow::Error::msg)?;
            run_step!("开机计划任务", tk_ps);
        }
    }

    let id_ps = build_win_identity_ps1(plan, false);
    if id_ps.lines().count() > 1 {
        run_step!("计算机名与工作组", id_ps);
    }

    // [Run-P0-4] 防火墙阶段紧挨切换静态 IP 之前执行，彻底避免 Winget/磁盘格式化等耗时步骤 >60s 拖爆防火墙看门狗回滚！
    if plan.enable_firewall_mgmt {
        if let Some(fw) = &plan.firewall_mgmt {
            let rdp_p = probe.windows_info.as_ref().map(|w| w.rdp_port).unwrap_or(3389);
            let fw_ps =
                build_win_firewall_ps1(fw, probe.ssh_port, rdp_p).map_err(anyhow::Error::msg)?;
            if fw_ps.lines().count() > 1 {
                run_step!("Defender 防火墙", fw_ps);
            }
        }
    }

    // [Run-P1-3] 若同时开启切 IP，将延迟重启 sshd 合并至切 IP 异步脚本尾部（彻底消除 3s 竞态断连）；
    // 仅在不切 IP 时独立触发延迟重启 sshd（同样走 UTF-16LE Base64 -EncodedCommand）
    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            let ip_ps = build_win_ip_config_ps1_with_opts(ip, true, needs_deferred_sshd_restart)
                .map_err(anyhow::Error::msg)?;
            run_step!("切换网络 IP", ip_ps);
            if ip.mode == "static" {
                new_target_ip = ip
                    .ipv4_cidr
                    .as_deref()
                    .and_then(|c| c.split('/').next())
                    .map(|s| s.trim().to_string());
                if let Some(ref nip) = new_target_ip {
                    if plan.regen_ssh_host_keys {
                        register_expected_host_key_rotation(nip, session.config.port, 600);
                    }
                }
            }
        }
    } else if needs_deferred_sshd_restart {
        check_cancel!();
        let sshd_enc = encode_ps_utf16le_b64(
            "Start-Sleep -Seconds 3\nif (Get-Service -Name sshd -ErrorAction SilentlyContinue) { Restart-Service -Name sshd -Force -ErrorAction SilentlyContinue }",
        );
        let async_sshd_restart = format!(
            "if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {{\n\
  Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{sshd_enc}' | Out-Null\n\
  Write-Output '[OpenSSH] 已调度异步平滑重启 sshd 服务（3 秒后生效）'\n\
}}"
        );
        let _ = session
            .exec_privileged_with_cancel_timeout(
                &async_sshd_restart,
                app,
                "异步重载 OpenSSH",
                cancel.as_ref(),
                30,
            )
            .await;
    }

    // 仅通过作用域回调 on_progress 推送进度，避免污染全局 init-progress 事件导致多标签页串台
    on_progress(StepProgressPayload {
        current: total,
        total,
        title: "Windows 初始化全部完成".into(),
        status: "done".into(),
        new_target_ip: new_target_ip.clone(),
    });

    let summary = format!("已完成全部 {} 个 Windows 初始化阶段", total);
    emit_log(app, "success", "Windows 初始化", &summary);

    Ok(BatchExecutionResult {
        completed_steps: current,
        total_steps: total,
        new_target_ip,
        new_hostname: if plan.enable_computer_name && !plan.computer_name.trim().is_empty() {
            Some(plan.computer_name.trim().to_string())
        } else {
            None
        },
        generated_key_path,
        summary,
    })
}

pub fn resolve_or_generate_keypair(sk: &SshKeySetupReq) -> Result<(String, String)> {
    let portable = crate::storage::is_portable_mode();
    if sk.auto_generate_key {
        if portable {
            let (pubk, _path_opt, _pem_opt) = keys::ensure_portable_or_local_keypair(false)?;
            return Ok((keys::portable_key_sentinel_label().to_string(), pubk));
        }
        let g = keys::generate_local_ssh_keypair(
            &sk.generate_algorithm,
            sk.generate_key_name.as_deref(),
            "linux-init-win",
        )?;
        Ok((g.private_key_path, g.public_key_openssh))
    } else {
        let kp_opt = sk
            .private_key_path
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        if kp_opt.map(keys::is_portable_key_sentinel).unwrap_or(false)
            || (kp_opt.is_none() && portable)
        {
            let (_pem, pubk) = keys::try_load_portable_private_key_pem()
                .ok_or_else(|| anyhow::anyhow!("便携模式下未找到已解锁的保险箱私钥，请先解锁保险箱或选择私钥文件"))?;
            return Ok((keys::portable_key_sentinel_label().to_string(), pubk));
        }
        let kp = kp_opt
            .ok_or_else(|| anyhow::anyhow!("请选择本地 SSH 私钥文件或勾选自动生成密钥对"))?;
        let info = keys::inspect_local_private_key(kp, sk.passphrase.as_deref())?;
        Ok((kp.to_string(), info.public_key_openssh))
    }
}

pub async fn exec_remove_win_task(
    session: &ActiveSshSession,
    task_name: &str,
    app: Option<&tauri::AppHandle>,
) -> Result<()> {
    let ps = format!(
        "Unregister-ScheduledTask -TaskPath '\\LinuxInit\\' -TaskName {} -Confirm:$false -ErrorAction Stop",
        ps_quote(task_name.trim())
    );
    let out = session.exec_privileged(&ps, app, "移除计划任务").await?;
    if out.exit_code != 0 {
        anyhow::bail!(
            "移除开机计划任务 '{}' 失败: {}",
            task_name,
            out.combined_error()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::WinUserCreateReq;

    #[test]
    fn test_win_well_known_sid_groups_and_no_silent_swallow() {
        assert_eq!(resolve_well_known_group_sid("Administrators"), Some("S-1-5-32-544"));
        assert_eq!(resolve_well_known_group_sid("管理员"), Some("S-1-5-32-544"));
        assert_eq!(
            resolve_well_known_group_sid("Remote Desktop Users"),
            Some("S-1-5-32-555")
        );
        assert_eq!(resolve_well_known_group_sid("Users"), Some("S-1-5-32-545"));

        let mut plan = WindowsInitPlan::default();
        plan.enable_create_user = true;
        plan.create_user = Some(WinUserCreateReq {
            username: "ops".into(),
            password: "Strong@2026!".into(),
            full_name: "Ops".into(),
            groups: vec!["Administrators".into(), "Remote Desktop Users".into()],
            password_never_expires: true,
            user_cannot_change_password: false,
        });
        let ps = build_win_accounts_ps1(&plan, false).unwrap();
        assert!(ps.contains("Get-LocalGroup -SID 'S-1-5-32-544'"));
        assert!(ps.contains("Get-LocalGroup -SID 'S-1-5-32-555'"));
        assert!(!ps.contains("catch {}"));
        assert!(ps.contains("MemberExists"));
    }

    #[test]
    fn test_win_delete_current_user_and_pagefile_drive_guards() {
        let mut plan = WindowsInitPlan::default();
        plan.enable_delete_user = true;
        plan.delete_username = "opsadmin".into();
        assert!(build_win_accounts_ps1_with_login(&plan, false, Some("opsadmin")).is_err());
        assert!(build_win_accounts_ps1_with_login(&plan, false, Some("HOST\\OPSADMIN")).is_err());

        assert_eq!(validate_pagefile_drive("d:").unwrap(), 'D');
        assert_eq!(validate_pagefile_drive("").unwrap(), 'C');
        assert!(validate_pagefile_drive("C:\\temp;calc").is_err());
        assert!(validate_pagefile_drive("12").is_err());
    }

    #[test]
    fn test_win_firewall_resource_ids_winget_hardening_and_sshd_pre_match() {
        let mut plan = WindowsInitPlan::default();
        plan.enable_rdp_config = true;
        plan.rdp_enabled = true;
        plan.enable_network_discovery = true;
        let rp = build_win_remote_protocols_ps1(&plan);
        assert!(rp.contains("@FirewallAPI.dll,-28752"));
        let id = build_win_identity_ps1(&plan, false);
        assert!(id.contains("@FirewallAPI.dll,-32752"));
        assert!(id.contains("@FirewallAPI.dll,-28502"));

        plan.enable_winget_mgmt = true;
        plan.winget_mirror = "ustc".into();
        plan.install_packages = vec!["Git.Git".into()];
        let wg = build_win_features_and_winget_ps1(&plan).unwrap();
        assert!(wg.contains("Microsoft.DesktopAppInstaller_*\\winget.exe"));
        assert!(wg.contains("--disable-interactivity"));
        assert!(wg.contains("Invoke-WebRequest"));
        assert!(wg.contains("LASTEXITCODE"));
        assert!(wg.contains("$global:LASTEXITCODE = 0"));

        // [Run-P0-6] Winget $(...) PowerShell 代码注入必须被硬拦截
        let mut bad_wg = WindowsInitPlan::default();
        bad_wg.enable_winget_mgmt = true;
        bad_wg.install_packages = vec!["Git.Git$(Start-Process calc)".into()];
        assert!(build_win_features_and_winget_ps1(&bad_wg).is_err());
        bad_wg.install_packages.clear();
        bad_wg.remove_packages = vec!["Foo;whoami".into()];
        assert!(build_win_features_and_winget_ps1(&bad_wg).is_err());

        let ssh_ps = build_win_ssh_policy_ps1_with_restart("no", None, false);
        assert!(ssh_ps.contains("Match(\\s|=)"));
        assert!(ssh_ps.contains("sshd.exe"));
        assert!(ssh_ps.contains("-t -f $cfg"));
        assert!(!ssh_ps.contains("Restart-Service -Name sshd"));
    }

    #[test]
    fn test_win_ip_validation_and_60s_deadman_scheduled_task() {
        let bad = IpConfigReq {
            nic_name: "Ethernet".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("192.168.1.1".into()),
            ..Default::default()
        };
        assert!(build_win_ip_config_ps1(&bad, true).is_err());

        let ok = IpConfigReq {
            nic_name: "Ethernet".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.20/24".into()),
            gateway: Some("10.0.10.1".into()),
            dns_servers: vec!["223.5.5.5".into()],
            vlan_id: Some(100),
            rollback_timeout_secs: 60,
            ..Default::default()
        };
        // [Run-P0-5] & [Run-P1-3] & [Run-P1-4] UTF-16LE -EncodedCommand + 合并 sshd 重启 + VLAN 回滚 VlanID 0 + 2s 等待
        let ps = build_win_ip_config_ps1_with_opts(&ok, true, true).unwrap();
        assert!(ps.contains("NetRollbackGuard"));
        assert!(ps.contains("linux-init-confirm.ok"));
        assert!(ps.contains("AddSeconds(60)"));
        assert!(ps.contains("-EncodedCommand"));
        assert!(!ps.contains("-Command',$s"));
        assert!(ps.contains("Set-NetAdapter -Name $n.Name -VlanID 0"));
        assert!(ps.contains("Start-Sleep -Seconds 2"));

        // 解码 UTF-16LE Base64 校验内部包含延迟、VLAN 2s 等待、IP 与合并后的 sshd 重启
        let enc_b64 = ps
            .split("'-EncodedCommand','")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let raw_bytes = B64.decode(enc_b64).unwrap();
        let u16s: Vec<u16> = raw_bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let decoded = String::from_utf16(&u16s).unwrap();
        assert!(decoded.contains("Start-Sleep -Seconds 2"));
        assert!(decoded.contains("New-NetIPAddress"));
        assert!(decoded.contains("Restart-Service -Name sshd -Force"));
    }

    #[test]
    fn test_win_firewall_block_ssh_rdp_rejected_s4u_task_adsi_fallback_and_stage_order() {
        use crate::models::FirewallRuleSpec;

        // 1. Defender 防火墙顶层 Stop + 拦截入站 Block SSH/RDP
        let bad_ssh = WinFirewallConfigReq {
            profile_action: "enable".into(),
            target_profiles: vec!["Private".into()],
            icmp_ping_action: "keep".into(),
            add_rules: vec![FirewallRuleSpec {
                action: "deny".into(),
                protocol: "tcp".into(),
                port: "20-25".into(),
                source: String::new(),
                direction: "in".into(),
                zone: String::new(),
                comment: String::new(),
            }],
            remove_rule_names: vec![],
            rollback_timeout_secs: 60,
        };
        assert!(build_win_firewall_ps1(&bad_ssh, 22, 3389).is_err());

        let bad_rdp = WinFirewallConfigReq {
            add_rules: vec![FirewallRuleSpec {
                action: "deny".into(),
                protocol: "both".into(),
                port: "80,3389".into(),
                source: String::new(),
                direction: "in".into(),
                zone: String::new(),
                comment: String::new(),
            }],
            ..bad_ssh.clone()
        };
        assert!(build_win_firewall_ps1(&bad_rdp, 22, 3389).is_err());

        let ok_fw = WinFirewallConfigReq {
            add_rules: vec![],
            ..bad_ssh
        };
        let fw_ps = build_win_firewall_ps1(&ok_fw, 22, 3389).unwrap();
        assert!(fw_ps.starts_with("$ErrorActionPreference = 'Stop'"));

        // 2. 非 SYSTEM 计划任务切 -LogonType S4U
        let s4u_ps = build_win_scheduled_task_ps1(&WinScheduledTaskReq {
            name: "ops-agent".into(),
            description: "ops".into(),
            local_script_path: None,
            script_kind: "ps1".into(),
            script_content: "Write-Output ok".into(),
            script_args: String::new(),
            run_as_user: "Administrator".into(),
            delay_sec: 10,
            run_immediately: false,
        })
        .unwrap();
        assert!(s4u_ps.contains("-LogonType S4U"));

        // 3. OpenSSH 公钥部署含孤立 SID 双路回退
        let key_ps = build_win_ssh_key_ps1("ops", "ssh-ed25519 AAAATEST ops@win", false);
        assert!(key_ps.contains("WinNT://./$groupName,group"));
        assert!(key_ps.contains("Security.Principal.WindowsPrincipal"));

        // 4. [Run-P0-4] Windows 编排中防火墙必须位于 Winget/磁盘/Pagefile/计划任务/计算机名之后、紧挨切 IP 之前
        let probe = HostProbeInfo::default_empty_windows();
        let mut plan = WindowsInitPlan::default();
        plan.enable_winget_mgmt = true;
        plan.install_packages = vec!["Git.Git".into()];
        plan.enable_pagefile = true;
        plan.pagefile_mode = "auto".into();
        plan.enable_computer_name = true;
        plan.computer_name = "WIN-TEST-01".into();
        plan.enable_firewall_mgmt = true;
        plan.firewall_mgmt = Some(ok_fw);
        plan.enable_ip_change = true;
        plan.ip_config = Some(IpConfigReq {
            nic_name: "Ethernet0".into(),
            mode: "static".into(),
            ipv4_cidr: Some("10.0.10.50/24".into()),
            gateway: Some("10.0.10.1".into()),
            rollback_timeout_secs: 60,
            ..Default::default()
        });
        let steps = preview_windows_plan(&probe, &plan).unwrap();
        let stages: Vec<&str> = steps.iter().map(|s| s.stage.as_str()).collect();
        let pos_wg = stages.iter().position(|s| s.contains("Winget")).unwrap();
        let pos_pf = stages.iter().position(|s| s.contains("Pagefile")).unwrap();
        let pos_id = stages.iter().position(|s| s.contains("计算机名")).unwrap();
        let pos_fw = stages.iter().position(|s| s.contains("防火墙")).unwrap();
        let pos_ip = stages.iter().position(|s| s.contains("切换网络 IP")).unwrap();
        assert!(pos_wg < pos_fw && pos_pf < pos_fw && pos_id < pos_fw);
        assert_eq!(pos_fw + 1, pos_ip);
    }
}
