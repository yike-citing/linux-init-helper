use crate::models::{
    DryRunStepPreview, HostProbeInfo, IpConfigReq, SshKeySetupReq, StepProgressPayload,
    WinFirewallConfigReq, WinScheduledTaskReq, WinStorageTaskSpec, WindowsInitPlan,
};
use crate::ops::orchestrator::BatchExecutionResult;
use crate::ssh::{emit_log, emit_progress, keys, verify_independent_private_key_login, ActiveSshSession};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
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
    if u.contains(['\\', '/', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"', '@']) {
        return Err(format!("Windows 用户名包含非法字符: '{}'", raw));
    }
    Ok(u.to_string())
}

fn validate_drive_letter(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches(':').to_ascii_uppercase();
    if s.len() != 1 || !s.chars().next().map(|c| ('D'..='Z').contains(&c)).unwrap_or(false) {
        return Err(format!("数据分区盘符必须在 D~Z 之间（严禁覆盖系统盘 C:）: '{}'", raw));
    }
    Ok(s)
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

// ==================== 1. Accounts, Local Groups, Built-in Admin & UAC ====================

pub fn build_win_accounts_ps1(plan: &WindowsInitPlan, mask_secrets: bool) -> Result<String, String> {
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
                ps_quote(if cu.full_name.trim().is_empty() { &u } else { cu.full_name.trim() }),
                cu.password_never_expires,
                cu.user_cannot_change_password
            ));
            for grp in &cu.groups {
                let g = grp.trim();
                if g.is_empty() {
                    continue;
                }
                lines.push(format!(
                    "try {{ Add-LocalGroupMember -Group {} -Member {} -ErrorAction Stop }} catch {{}}",
                    ps_quote(g),
                    ps_quote(&u)
                ));
            }
        }
    }

    if plan.enable_modify_user {
        if let Some(mu) = &plan.modify_user {
            let old_u = validate_win_username(&mu.old_username)?;
            let mut cur_u = old_u.clone();
            if !mu.new_username.trim().is_empty() && mu.new_username.trim() != old_u {
                let new_u = validate_win_username(&mu.new_username)?;
                lines.push(format!("Rename-LocalUser -Name {} -NewName {}", ps_quote(&old_u), ps_quote(&new_u)));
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
                lines.push(format!("Set-LocalUser -Name {} -PasswordNeverExpires ${}", ps_quote(&cur_u), pne));
            }
            for g in &mu.add_groups {
                if !g.trim().is_empty() {
                    lines.push(format!(
                        "try {{ Add-LocalGroupMember -Group {} -Member {} -ErrorAction Stop }} catch {{}}",
                        ps_quote(g.trim()),
                        ps_quote(&cur_u)
                    ));
                }
            }
            for g in &mu.remove_groups {
                if !g.trim().is_empty() {
                    lines.push(format!(
                        "try {{ Remove-LocalGroupMember -Group {} -Member {} -ErrorAction Stop }} catch {{}}",
                        ps_quote(g.trim()),
                        ps_quote(&cur_u)
                    ));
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
        lines.push(format!(
            "$target = Get-LocalUser -Name {} -ErrorAction SilentlyContinue\n\
if ($target -and $target.SID.Value -notlike '*-500') {{ Remove-LocalUser -Name {} }}",
            ps_quote(&u),
            ps_quote(&u)
        ));
    }

    if plan.enable_builtin_admin_policy {
        lines.push("$adm = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1".to_string());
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
$isAdminUser = $false
$lu = Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue
if ($lu -and $lu.SID.Value -like '*-500') {{
  $isAdminUser = $true
}} else {{
  $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue
  if ($adminGroup) {{
    $members = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction SilentlyContinue)
    if ($members | Where-Object {{ (($_.Name -split '\\')[-1]).Equals($targetUser, [StringComparison]::OrdinalIgnoreCase) }}) {{
      $isAdminUser = $true
    }}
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

pub fn build_win_ssh_policy_ps1(password_auth: &str, default_shell: Option<&str>) -> String {
    let mut lines = vec!["$ErrorActionPreference = 'Continue'".to_string()];
    if password_auth == "no" || password_auth == "yes" {
        lines.push(format!(
            "$cfg = 'C:\\ProgramData\\ssh\\sshd_config'\n\
if (Test-Path $cfg) {{\n\
  $txt = Get-Content $cfg -Raw\n\
  if ($txt -match '(?m)^#?\\s*PasswordAuthentication\\s+\\w+') {{\n\
    $txt = [Regex]::Replace($txt, '(?m)^#?\\s*PasswordAuthentication\\s+\\w+', 'PasswordAuthentication {val}')\n\
  }} else {{\n\
    $txt = $txt.TrimEnd() + \"`r`nPasswordAuthentication {val}`r`n\"\n\
  }}\n\
  [IO.File]::WriteAllText($cfg, $txt, (New-Object Text.UTF8Encoding($false)))\n\
  if (Get-Service -Name sshd -ErrorAction SilentlyContinue) {{ Restart-Service -Name sshd }}\n\
}}",
            val = password_auth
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
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue\n\
Set-Service -Name 'TermService' -StartupType Automatic -ErrorAction SilentlyContinue\n\
Restart-Service -Name 'TermService' -Force -ErrorAction SilentlyContinue",
                if plan.rdp_nla_enabled { 1 } else { 0 },
                port,
                port,
                port
            ));
        } else {
            lines.push(
                "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1 -Type DWord\n\
Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue"
                    .to_string(),
            );
        }
    }
    if plan.enable_winrm_config {
        if plan.winrm_enabled {
            lines.push("Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue | Out-Null".to_string());
        } else {
            lines.push(
                "Disable-PSRemoting -Force -ErrorAction SilentlyContinue | Out-Null\nStop-Service -Name WinRM -Force -ErrorAction SilentlyContinue\nSet-Service -Name WinRM -StartupType Manual -ErrorAction SilentlyContinue"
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
        lines.push("ipconfig /renew | Out-Null".to_string());
    }
    if plan.enable_network_discovery {
        lines.push(
            "Enable-NetFirewallRule -DisplayGroup 'Network Discovery' -ErrorAction SilentlyContinue\n\
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue\n\
Set-Service -Name 'FDResPub' -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name 'FDResPub' -ErrorAction SilentlyContinue"
                .to_string(),
        );
    }
    lines.join("\n")
}

pub fn build_win_ip_config_ps1(ip_req: &IpConfigReq, async_delay: bool) -> Result<String, String> {
    let nic_select = if ip_req.nic_name.trim().is_empty() || ip_req.nic_name.trim() == "auto" {
        "$nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false } | Select-Object -First 1\nif (-not $nic) { $nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1 }".to_string()
    } else {
        format!("$nic = Get-NetAdapter -Name {} -ErrorAction Stop", ps_quote(ip_req.nic_name.trim()))
    };
    let mut body = vec![nic_select];
    if let Some(vid) = ip_req.vlan_id {
        body.push(format!(
            "if ($nic) {{ Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword 'VlanID' -RegistryValue '{vid}' -ErrorAction SilentlyContinue; Set-NetAdapter -Name $nic.Name -VlanID {vid} -ErrorAction SilentlyContinue }}"
        ));
    }
    if ip_req.mode == "dhcp" {
        body.push(
            "if ($nic) {\n\
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Enabled -ErrorAction SilentlyContinue\n\
  Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue\n\
  ipconfig /renew | Out-Null\n\
}"
            .to_string(),
        );
    } else {
        let cidr = ip_req
            .ipv4_cidr
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "静态 IP 模式下必须填写 IP/掩码（例如 192.168.1.100/24）".to_string())?;
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .ok_or_else(|| format!("无效的 CIDR 格式（需如 192.168.1.100/24）: {}", cidr))?;
        let pfx: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|_| format!("无效的子网前缀长度: {}", pfx_s))?;
        let gw_part = ip_req
            .gateway
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|g| format!(" -DefaultGateway {}", ps_quote(g)))
            .unwrap_or_default();
        let dns_arr = ip_req
            .dns_servers
            .iter()
            .map(|d| d.trim())
            .filter(|d| !d.is_empty())
            .map(ps_quote)
            .collect::<Vec<_>>()
            .join(", ");
        body.push(format!(
            "if ($nic) {{\n\
  Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue\n\
  Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue\n\
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress {} -PrefixLength {}{} -ErrorAction Stop | Out-Null\n\
  {}\n\
}}",
            ps_quote(ip_s.trim()),
            pfx,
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
    let script = body.join("\n");
    if async_delay {
        let inner_b64 = B64.encode(script.as_bytes());
        Ok(format!(
            "$s = \"Start-Sleep -Seconds 2; \" + [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{inner_b64}'))\n\
Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command',$s | Out-Null\n\
Write-Output '已异步调度网卡 IP 切换（2 秒后生效）'"
        ))
    } else {
        Ok(script)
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
w32tm /resync /nowait | Out-Null",
                ps_quote(&format!("{},0x9", ntp))
            ));
        }
    }
    if plan.enable_power_policy {
        if plan.set_high_performance_plan {
            lines.push("powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c 2>$null".to_string());
        }
        if plan.disable_hibernate {
            lines.push("powercfg -h off 2>$null".to_string());
        }
        if plan.disable_sleep_standby {
            lines.push(
                "powercfg /change standby-timeout-ac 0\npowercfg /change standby-timeout-dc 0\npowercfg /change monitor-timeout-ac 0\npowercfg /change disk-timeout-ac 0"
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
        lines.push(
            "if (Test-Path 'C:\\ProgramData\\ssh') {\n\
  Remove-Item 'C:\\ProgramData\\ssh\\ssh_host_*_key*' -Force -ErrorAction SilentlyContinue\n\
  $kg = (Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue).Source\n\
  if ($kg) { & $kg -A | Out-Null }\n\
  if (Get-Service sshd -ErrorAction SilentlyContinue) { Restart-Service sshd -ErrorAction SilentlyContinue }\n\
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

pub fn build_win_features_and_winget_ps1(plan: &WindowsInitPlan) -> String {
    let mut lines = vec!["$ErrorActionPreference = 'Continue'".to_string()];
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
        match plan.winget_mirror.as_str() {
            "ustc" => lines.push(
                "if (Get-Command winget -ErrorAction SilentlyContinue) {\n\
  winget source remove winget 2>$null | Out-Null\n\
  winget source add --name winget https://mirrors.ustc.edu.cn/winget-source --accept-source-agreements 2>$null | Out-Null\n\
}"
                .to_string(),
            ),
            "official" => lines.push(
                "if (Get-Command winget -ErrorAction SilentlyContinue) { winget source reset --force 2>$null | Out-Null }"
                    .to_string(),
            ),
            _ => {}
        }
        for pkg in &plan.install_packages {
            let p = pkg.trim();
            if !p.is_empty() {
                lines.push(format!(
                    "if (Get-Command winget -ErrorAction SilentlyContinue) {{ winget install --id {} --exact --silent --accept-package-agreements --accept-source-agreements }}",
                    ps_quote(p)
                ));
            }
        }
        for pkg in &plan.remove_packages {
            let p = pkg.trim();
            if !p.is_empty() {
                lines.push(format!(
                    "if (Get-Command winget -ErrorAction SilentlyContinue) {{ winget uninstall --id {} --exact --silent }}",
                    ps_quote(p)
                ));
            }
        }
    }
    lines.join("\n")
}

// ==================== 6. Windows Defender Firewall ====================

pub fn build_win_firewall_ps1(
    req: &WinFirewallConfigReq,
    ssh_port: u16,
    rdp_port: u16,
) -> Result<String, String> {
    let mut lines = vec!["$ErrorActionPreference = 'Continue'".to_string()];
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

    if req.profile_action == "enable" {
        lines.push(format!("Set-NetFirewallProfile -Profile {profiles} -Enabled True"));
    } else if req.profile_action == "disable" {
        lines.push(format!("Set-NetFirewallProfile -Profile {profiles} -Enabled False"));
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

    // 硬锁保护：严禁删除当前 SSH 或 RDP 端口对应的放行规则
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
        lines.push(format!(
            "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue",
            ps_quote(clean)
        ));
    }

    // 开启防火墙前确保当前 SSH 端口放行
    if req.profile_action == "enable" && ssh_port > 0 {
        lines.push(format!(
            "if (-not (Get-NetFirewallRule -Name 'LinuxInit-SSH-Protect' -ErrorAction SilentlyContinue)) {{\n\
  New-NetFirewallRule -Name 'LinuxInit-SSH-Protect' -DisplayName 'LinuxInit SSH Protect {ssh_port}' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort {ssh_port} | Out-Null\n\
}}"
        ));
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
        let rule_id = format!("LinuxInit-Rule-{}-{}-{}", proto, r.port.replace(['-', ',', ' '], "_"), idx);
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
        // 系统盘硬锁定保护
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
                    return Err(format!("Disk {} 整盘初始化至少需要 1 个分区", t.disk_number));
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
                    t.disk_number, t.disk_number, t.disk_number, t.disk_number, t.disk_number, style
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
                        let bytes_expr = format!("[int64]((Get-Disk -Number {}).Size * {} / 100)", t.disk_number, p.size_percent);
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

pub fn build_win_pagefile_ps1(plan: &WindowsInitPlan) -> String {
    if !plan.enable_pagefile {
        return String::new();
    }
    match plan.pagefile_mode.as_str() {
        "auto" => {
            "$cs = Get-CimInstance Win32_ComputerSystem\nSet-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $true }".to_string()
        }
        "fixed" => {
            let dl = plan
                .pagefile_drive
                .trim()
                .trim_end_matches(':')
                .chars()
                .next()
                .unwrap_or('C')
                .to_ascii_uppercase();
            let sz = plan.pagefile_size_mb.max(512);
            format!(
                "$cs = Get-CimInstance Win32_ComputerSystem\n\
Set-CimInstance -InputObject $cs -Property @{{ AutomaticManagedPagefile = $false }}\n\
Get-CimInstance Win32_PageFileSetting | Remove-CimInstance -ErrorAction SilentlyContinue\n\
New-CimInstance -ClassName Win32_PageFileSetting -Property @{{ Name = '{dl}:\\pagefile.sys'; InitialSize = {sz}; MaximumSize = {sz} }} | Out-Null"
            )
        }
        _ => String::new(),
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
    let delay_clause = if req.delay_sec > 0 {
        format!("$trigger.Delay = 'PT{}S'", req.delay_sec)
    } else {
        String::new()
    };
    let run_now = if req.run_immediately {
        format!("Start-ScheduledTask -TaskPath '\\LinuxInit\\' -TaskName {}", ps_quote(&name))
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
$principal = New-ScheduledTaskPrincipal -UserId {} -LogonType ServiceAccount -RunLevel Highest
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
    let fw_feat = build_win_features_and_winget_ps1(plan);
    if fw_feat.lines().count() > 1 {
        blocks.push(fw_feat);
    }
    if plan.enable_firewall_mgmt {
        if let Some(fw) = &plan.firewall_mgmt {
            if let Ok(fw_ps) = build_win_firewall_ps1(fw, 22, plan.rdp_port) {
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
    let pf = build_win_pagefile_ps1(plan);
    if !pf.is_empty() {
        blocks.push(pf);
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

    let acct_ps = build_win_accounts_ps1(plan, true)?;
    if acct_ps.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "Windows 账号与权限".into(),
            title: "本地用户、安全组、内置 Administrator 与 UAC 策略配置".into(),
            risk_note: Some("内置管理员通过 SID *-500 精确匹配，兼容中英文及已重命名账户".into()),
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
                commands: vec![format!("# 目标用户: {} | 自动生成: {} | 覆盖旧公钥: {}", target_u, sk.auto_generate_key, sk.overwrite_authorized_keys)],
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
                "调整 SSH 密码登录 [{}] 与默认 Shell [{}]",
                pw_pol,
                sh_opt.unwrap_or("keep")
            ),
            risk_note: None,
            commands: vec![build_win_ssh_policy_ps1(pw_pol, sh_opt)],
        });
        order += 1;
    }

    let rp = build_win_remote_protocols_ps1(plan);
    if rp.lines().count() > 1 {
        steps.push(DryRunStepPreview {
            order,
            stage: "远程协议 (RDP/WinRM)".into(),
            title: "配置 RDP 远程桌面 (NLA/端口/防火墙) 与 WinRM 远程管理".into(),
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

    let ff = build_win_features_and_winget_ps1(plan);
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
                    risk_note: Some(format!("硬锁保护当前 SSH ({}) 与 RDP ({}) 规则", probe.ssh_port, rdp_p)),
                    commands: vec![fw_ps],
                });
                order += 1;
            }
        }
    }

    if plan.enable_storage_mgmt && !plan.storage_tasks.is_empty() {
        let st_ps = build_win_storage_ps1(probe, &plan.storage_tasks)?;
        steps.push(DryRunStepPreview {
            order,
            stage: "磁盘与盘符 (NTFS/ReFS)".into(),
            title: format!("执行 {} 项 Windows 磁盘分区/盘符/格式化任务", plan.storage_tasks.len()),
            risk_note: Some("系统引导盘与 C: 盘已启用硬锁定保护".into()),
            commands: vec![st_ps],
        });
        order += 1;
    }

    let pf = build_win_pagefile_ps1(plan);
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

    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            steps.push(DryRunStepPreview {
                order,
                stage: "切换网络 IP (收尾)".into(),
                title: format!("异步切换网卡 {} 为 {} ({})", ip.nic_name, ip.mode, ip.ipv4_cidr.as_deref().unwrap_or("DHCP")),
                risk_note: Some("切静态 IP 后原 SSH 将断开，控制台会自动尝试重连新 IP".into()),
                commands: vec![build_win_ip_config_ps1(ip, true)?],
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

    macro_rules! run_step {
        ($title:expr, $script:expr) => {{
            current += 1;
            on_progress(StepProgressPayload {
                current,
                total,
                title: $title.to_string(),
                status: "running".into(),
                new_target_ip: None,
            });
            let out = session.exec_privileged(&$script, app, $title).await?;
            if out.exit_code != 0 {
                anyhow::bail!("{} 失败: {}", $title, out.combined_error());
            }
        }};
    }

    let acct_ps = build_win_accounts_ps1(plan, false).map_err(anyhow::Error::msg)?;
    if acct_ps.lines().count() > 1 {
        run_step!("Windows 账号与权限", acct_ps);
    }

    if plan.enable_ssh_key {
        if let Some(sk) = &plan.ssh_key {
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
            let key_ps = build_win_ssh_key_ps1(&target_u, &pub_openssh, sk.overwrite_authorized_keys);
            let out = session.exec_privileged(&key_ps, app, "OpenSSH 公钥免密").await?;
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
        if let Some((u, kp, pp)) = &verified_key_cfg {
            emit_log(app, "info", "OpenSSH 防锁死自检", "正在发起独立私钥 SSH 回连验证...");
            verify_independent_private_key_login(
                &session.config.host,
                session.config.port,
                u,
                kp,
                pp.as_deref(),
            )
            .await
            .context("Windows 独立私钥免密回连校验失败，已中止关闭密码登录！")?;
            emit_log(app, "success", "OpenSSH 防锁死自检", "独立私钥连接验证通过，允许关闭密码登录");
        } else if session.config.auth_method != crate::models::SshAuthMethod::PrivateKey {
            pw_pol = "keep";
            emit_log(app, "warn", "OpenSSH 防锁死保护", "当前为密码登录且未部署私钥，已跳过关闭密码登录");
        }
    }
    if pw_pol != "keep" || sh_opt.is_some() {
        let pol_ps = build_win_ssh_policy_ps1(pw_pol, sh_opt);
        run_step!("OpenSSH 策略", pol_ps);
    }

    let rp = build_win_remote_protocols_ps1(plan);
    if rp.lines().count() > 1 {
        run_step!("远程协议 (RDP/WinRM)", rp);
    }

    let bl = build_win_baseline_ps1(plan);
    if bl.lines().count() > 1 {
        run_step!("系统基线与电源", bl);
    }

    let ff = build_win_features_and_winget_ps1(plan);
    if ff.lines().count() > 1 {
        run_step!("功能与 Winget 软件", ff);
    }

    if plan.enable_firewall_mgmt {
        if let Some(fw) = &plan.firewall_mgmt {
            let rdp_p = probe.windows_info.as_ref().map(|w| w.rdp_port).unwrap_or(3389);
            let fw_ps = build_win_firewall_ps1(fw, probe.ssh_port, rdp_p).map_err(anyhow::Error::msg)?;
            if fw_ps.lines().count() > 1 {
                run_step!("Defender 防火墙", fw_ps);
            }
        }
    }

    if plan.enable_storage_mgmt && !plan.storage_tasks.is_empty() {
        let st_ps = build_win_storage_ps1(probe, &plan.storage_tasks).map_err(anyhow::Error::msg)?;
        run_step!("磁盘与盘符 (NTFS/ReFS)", st_ps);
    }

    let pf = build_win_pagefile_ps1(plan);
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

    if plan.enable_ip_change {
        if let Some(ip) = &plan.ip_config {
            let ip_ps = build_win_ip_config_ps1(ip, true).map_err(anyhow::Error::msg)?;
            run_step!("切换网络 IP", ip_ps);
            if ip.mode == "static" {
                new_target_ip = ip
                    .ipv4_cidr
                    .as_deref()
                    .and_then(|c| c.split('/').next())
                    .map(|s| s.trim().to_string());
            }
        }
    }

    on_progress(StepProgressPayload {
        current: total,
        total,
        title: "Windows 初始化全部完成".into(),
        status: "done".into(),
        new_target_ip: new_target_ip.clone(),
    });
    emit_progress(app, StepProgressPayload {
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
    if sk.auto_generate_key {
        let g = keys::generate_local_ssh_keypair(
            &sk.generate_algorithm,
            sk.generate_key_name.as_deref(),
            "linux-init-win",
        )?;
        Ok((g.private_key_path, g.public_key_openssh))
    } else {
        let kp = sk
            .private_key_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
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
        anyhow::bail!("移除开机计划任务 '{}' 失败: {}", task_name, out.combined_error());
    }
    Ok(())
}
