use crate::models::{
    FirewallProbeInfo, FirewallRuleEntry, HostProbeInfo, ListeningPortEntry, NetworkManagerKind,
    NicInfo, OsFamily, SystemUserInfo, WinDiskEntry, WinFwProfileStatus, WinLocalUserEntry,
    WinOptionalFeatureEntry, WinScheduledTaskEntry, WindowsProbeInfo,
};
use crate::ssh::ActiveSshSession;
use anyhow::{Context, Result};
use serde::Deserialize;

const WIN_PROBE_START: &str = "===WIN_PROBE_JSON_START===";
const WIN_PROBE_END: &str = "===WIN_PROBE_JSON_END===";

/// 只读 Windows 系统全维度画像采集脚本（PowerShell 5.1 / 7+ 兼容，输出严格 JSON）
/// v0.5.0 性能优化：
/// 1. 单次 `Get-CimInstance Win32_OptionalFeature` 替代 9 次串行 DISM `Get-WindowsOptionalFeature -Online` (~150ms)；
/// 2. 一次性批量拉取 `MSFT_NetFirewallRule` / `MSFT_NetFirewallPortFilter` / `MSFT_NetFirewallAddressFilter` 并在内存中 O(1) 关联 (<300ms)；
/// 3. 单次 `Get-Process` 构建 PID 哈希表；
/// 4. 仅查关键 Well-Known SID（S-1-5-32-544/555/545 等）反查本地组成员并输出 SID 级别 `is_admin`，100% 免疫中英文系统差异。
pub const WINDOWS_PROBE_PS1: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$tz = Get-TimeZone
$memTotalMb = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory / 1MB) } else { 0 }
$memFreeMb = if ($os.FreePhysicalMemory) { [math]::Round($os.FreePhysicalMemory / 1KB) } else { 0 }
$memUsedMb = $memTotalMb - $memFreeMb
$uptimeSpan = if ($os.LastBootUpTime) { (Get-Date) - $os.LastBootUpTime } else { $null }
$uptimeStr = if ($uptimeSpan) { "{0}d {1}h {2}m" -f $uptimeSpan.Days, $uptimeSpan.Hours, $uptimeSpan.Minutes } else { "" }

# 本地组与用户：按关键 Well-Known SID 查询成员，避免全机 30 个内置组慢遍历，且基于 SID S-1-5-32-544 / *-500 精确判定管理员
# [Run-P1-2] 兼容孤立 SID 导致 Get-LocalGroupMember 崩溃：增加 ADSI WinNT + WindowsPrincipal 双路回退
$keyGroupSids = @('S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-545', 'S-1-5-32-547', 'S-1-5-32-551', 'S-1-5-32-580')
$localGroups = @()
$userGroupsMap = @{}
$adminUsersSet = @{}
foreach ($sid in $keyGroupSids) {
  $grpObj = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue
  if (-not $grpObj) { continue }
  $gn = [string]$grpObj.Name
  if ($localGroups -notcontains $gn) { $localGroups += $gn }
  $memberNames = @()
  try {
    $members = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop)
    foreach ($m in $members) {
      $sn = ([string]$m.Name -split '\\')[-1]
      if ($sn) { $memberNames += $sn }
    }
  } catch {
    # 回退 1：ADSI WinNT 枚举成员（不受孤立域 SID 影响）
    try {
      $adsiGrp = [ADSI]("WinNT://./$gn,group")
      foreach ($mObj in @($adsiGrp.psbase.Invoke('Members'))) {
        try {
          $adsiPath = [string]$mObj.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $mObj, $null)
          $sn = ($adsiPath -split '/')[-1]
          if ($sn) { $memberNames += $sn }
        } catch {}
      }
    } catch {}
    # 回退 2：若为管理员组 S-1-5-32-544，使用 WindowsPrincipal 兜底判定当前登录会话
    if ($sid -eq 'S-1-5-32-544') {
      try {
        $wp = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if ($wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and $env:USERNAME) {
          $memberNames += [string]$env:USERNAME
        }
      } catch {}
    }
  }
  foreach ($shortName in $memberNames) {
    if (-not $shortName) { continue }
    $keyLower = $shortName.ToLowerInvariant()
    if (-not $userGroupsMap.ContainsKey($keyLower)) { $userGroupsMap[$keyLower] = @() }
    if ($userGroupsMap[$keyLower] -notcontains $gn) { $userGroupsMap[$keyLower] += $gn }
    if ($sid -eq 'S-1-5-32-544') {
      $adminUsersSet[$keyLower] = $true
    }
  }
}

$builtinAdminName = 'Administrator'
$builtinAdminEnabled = $false
$usersOut = @()
foreach ($u in @(Get-LocalUser)) {
  $isBuiltinAdmin = ($u.SID -and $u.SID.Value -like '*-500')
  if ($isBuiltinAdmin) {
    $builtinAdminName = $u.Name
    $builtinAdminEnabled = [bool]$u.Enabled
  }
  $uLower = ([string]$u.Name).ToLowerInvariant()
  $grps = if ($userGroupsMap.ContainsKey($uLower)) { @($userGroupsMap[$uLower]) } else { @() }
  $isAdm = ($isBuiltinAdmin -or $adminUsersSet.ContainsKey($uLower))
  $usersOut += [ordered]@{
    name = [string]$u.Name
    enabled = [bool]$u.Enabled
    full_name = [string]$u.FullName
    password_never_expires = [bool]$u.PasswordNeverExpires
    groups = $grps
    is_builtin_admin = [bool]$isBuiltinAdmin
    is_admin = [bool]$isAdm
  }
}

# UAC / RDP / OpenSSH / WinRM
$uacReg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$uacEnabled = ($uacReg.EnableLUA -ne 0)
$uacLevel = if ($uacReg.ConsentPromptBehaviorAdmin -ne $null) { [int]$uacReg.ConsentPromptBehaviorAdmin } else { 5 }

$rdpReg = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$rdpTcp = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$rdpEnabled = ($rdpReg.fDenyTSConnections -eq 0)
$rdpPort = if ($rdpTcp.PortNumber) { [int]$rdpTcp.PortNumber } else { 3389 }
$rdpNla = ($rdpTcp.UserAuthentication -ne 0)

$winrmSvc = Get-Service -Name 'WinRM'
$winrmEnabled = ($winrmSvc -and $winrmSvc.Status -eq 'Running')

$sshCfgPath = 'C:\ProgramData\ssh\sshd_config'
$sshPort = 22
$sshPassAuth = $true
$sshPubAuth = $true
$sawPort = $false
$sawPass = $false
$sawPub = $false
if (Test-Path $sshCfgPath) {
  foreach ($line in Get-Content $sshCfgPath) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    if ($t -match '^(?i)Match(\s|=)') { break }
    if (-not $sawPort -and $t -match '^(?i)Port[\s=]+(\d+)') { $sshPort = [int]$matches[1]; $sawPort = $true }
    elseif (-not $sawPass -and $t -match '^(?i)PasswordAuthentication[\s=]+(yes|no)') { $sshPassAuth = ($matches[1].ToLower() -eq 'yes'); $sawPass = $true }
    elseif (-not $sawPub -and $t -match '^(?i)PubkeyAuthentication[\s=]+(yes|no)') { $sshPubAuth = ($matches[1].ToLower() -eq 'yes'); $sawPub = $true }
  }
}
$sshShellReg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH'
$sshDefaultShell = if ($sshShellReg.DefaultShell) { [string]$sshShellReg.DefaultShell } else { 'cmd.exe' }

# 电源计划 / 休眠 / Windows Update / Pagefile
$pwrRaw = (powercfg /GETACTIVESCHEME 2>$null) -join ' '
$activePowerPlan = if ($pwrRaw -match '\((.+)\)') { $matches[1].Trim() } else { 'Balanced' }
$hiberReg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
$hiberEnabled = ($hiberReg.HibernateEnabled -eq 1)

$wuSvc = Get-Service -Name 'wuauserv'
$wuAu = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$wuPolicy = if ($wuSvc -and $wuSvc.StartType -eq 'Disabled') { 'disable_service' }
  elseif ($wuAu -and $wuAu.NoAutoRebootWithLoggedOnUsers -eq 1) { 'no_auto_reboot' }
  else { 'default' }

$pagefileAuto = [bool]$cs.AutomaticManagedPagefile
$pfItems = @(Get-CimInstance Win32_PageFileUsage)
$pfSum = if ($pfItems.Count -gt 0) {
  ($pfItems | ForEach-Object { "{0} ({1}MB)" -f $_.Name, $_.AllocatedBaseSize }) -join ', '
} else { '未启用/自动' }

# 磁盘与分区盘符拓扑
$volByLetter = @{}
foreach ($v in @(Get-Volume)) {
  if ($v.DriveLetter) { $volByLetter[[string]$v.DriveLetter] = $v }
}
$disksOut = @()
foreach ($dk in @(Get-Disk | Sort-Object Number)) {
  $partsOut = @()
  foreach ($pt in @(Get-Partition -DiskNumber $dk.Number | Sort-Object PartitionNumber)) {
    $dl = if ($pt.DriveLetter) { [string]$pt.DriveLetter } else { '' }
    $vol = if ($dl -and $volByLetter.ContainsKey($dl)) { $volByLetter[$dl] } else { $null }
    $isProt = ([bool]$pt.IsBoot -or [bool]$pt.IsSystem -or $dl -eq 'C')
    $partsOut += [ordered]@{
      number = [int]$pt.PartitionNumber
      drive_letter = $dl
      label = if ($vol -and $vol.FileSystemLabel) { [string]$vol.FileSystemLabel } else { '' }
      fs_type = if ($vol -and $vol.FileSystem) { [string]$vol.FileSystem } else { '' }
      size_bytes = [int64]$pt.Size
      free_bytes = if ($vol -and $vol.SizeRemaining) { [int64]$vol.SizeRemaining } else { 0 }
      part_type = [string]$pt.Type
      is_boot = [bool]$pt.IsBoot
      is_system = [bool]$pt.IsSystem
      is_protected = [bool]$isProt
    }
  }
  $disksOut += [ordered]@{
    number = [int]$dk.Number
    friendly_name = [string]$dk.FriendlyName
    size_bytes = [int64]$dk.Size
    partition_style = [string]$dk.PartitionStyle
    bus_type = [string]$dk.BusType
    is_boot = [bool]$dk.IsBoot
    is_system = [bool]$dk.IsSystem
    is_offline = [bool]$dk.IsOffline
    is_readonly = [bool]$dk.IsReadOnly
    partitions = $partsOut
  }
}

# 网卡信息
$nicsOut = @()
$ipCfgs = @(Get-NetIPConfiguration)
$v4IfMap = @{}
foreach ($nif in @(Get-NetIPInterface -AddressFamily IPv4)) {
  $v4IfMap[[int]$nif.InterfaceIndex] = $nif
}
$firstPrimary = $true
foreach ($ic in $ipCfgs) {
  $ad = $ic.NetAdapter
  if (-not $ad) { continue }
  $v4 = @($ic.IPv4Address) | Select-Object -First 1
  $cidr = if ($v4) { "{0}/{1}" -f $v4.IPAddress, $v4.PrefixLength } else { '' }
  $gw = if ($ic.IPv4DefaultGateway) { [string]$ic.IPv4DefaultGateway[0].NextHop } else { '' }
  $dnsArr = @()
  if ($ic.DNSServer) {
    foreach ($d in $ic.DNSServer) {
      if ($d.AddressFamily -eq 2 -and $d.ServerAddresses) {
        $dnsArr += @($d.ServerAddresses)
      }
    }
  }
  $v4Iface = $v4IfMap[[int]$ic.InterfaceIndex]
  $isDhcp = ($v4Iface -and $v4Iface.Dhcp -eq 'Enabled')
  $isUp = ($ad.Status -eq 'Up')
  $isPrimary = ($isUp -and $gw -ne '' -and $firstPrimary)
  if ($isPrimary) { $firstPrimary = $false }
  $nicsOut += [ordered]@{
    name = [string]$ad.Name
    mac = [string]$ad.MacAddress
    state = [string]$ad.Status
    ipv4_cidr = $cidr
    gateway = $gw
    dns = @($dnsArr | Select-Object -Unique)
    connection_name = [string]$ad.InterfaceDescription
    is_primary = [bool]$isPrimary
    is_dhcp = [bool]$isDhcp
  }
}

# 防火墙三大 Profile + 一次性批量 CIM 拉取 Rule/PortFilter/AddressFilter 并内存 O(1) 哈希关联（消灭 160 次 N+1 查询！）
$fwProfilesOut = @()
$anyFwOn = $false
foreach ($fp in @(Get-NetFirewallProfile)) {
  if ($fp.Enabled) { $anyFwOn = $true }
  $fwProfilesOut += [ordered]@{
    name = [string]$fp.Name
    enabled = [bool]$fp.Enabled
    default_inbound = [string]$fp.DefaultInboundAction
    default_outbound = [string]$fp.DefaultOutboundAction
  }
}

$cimRules = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetFirewallRule -Filter "Enabled=1")
$portFilterMap = @{}
foreach ($pf in @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetFirewallPortFilter)) {
  if ($pf.InstanceID) { $portFilterMap[[string]$pf.InstanceID] = $pf }
}
$addrFilterMap = @{}
foreach ($af in @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetFirewallAddressFilter)) {
  if ($af.InstanceID) { $addrFilterMap[[string]$af.InstanceID] = $af }
}

# 优先输出用户自定义/LinuxInit/OpenSSH/RDP 规则，限制总条数 80
$priorityRules = @()
$otherRules = @()
foreach ($r in $cimRules) {
  $rn = [string]$r.InstanceID
  if ($rn -like 'LinuxInit-*' -or $rn -like '*OpenSSH*' -or $rn -like '*RemoteDesktop*') {
    $priorityRules += $r
  } else {
    $otherRules += $r
  }
}
$selectedRules = @($priorityRules + $otherRules | Select-Object -First 80)

# 多端口与端口范围匹配辅助（兼容 "22", "22,3389", "20-25", "3380:3395"）
function Test-PortMatch([string]$spec, [int]$target) {
  if (-not $spec -or $target -le 0) { return $false }
  foreach ($tok in ($spec -split ',')) {
    $t = $tok.Trim()
    if ($t -eq "$target") { return $true }
    if ($t -match '^(\d+)\s*[-:]\s*(\d+)$') {
      $a = [int]$matches[1]; $b = [int]$matches[2]
      if ($a -le $target -and $target -le $b) { return $true }
    }
  }
  return $false
}

$fwRulesOut = @()
foreach ($r in $selectedRules) {
  $rid = [string]$r.InstanceID
  $pf = $portFilterMap[$rid]
  $af = $addrFilterMap[$rid]
  $proto = if ($pf -and $pf.Protocol) { [string]$pf.Protocol } else { 'Any' }
  $lport = if ($pf -and $pf.LocalPort) { (@($pf.LocalPort) -join ',') } else { 'Any' }
  $raddr = if ($af -and $af.RemoteAddress) { (@($af.RemoteAddress) -join ',') } else { 'Any' }
  $isIn = ([int]$r.Direction -ne 2)
  $isAllow = ([int]$r.Action -eq 2)
  $profInt = [int]$r.Profiles
  $profStr = if ($profInt -eq 0 -or $profInt -eq 7) { 'Any' } else {
    $ps = @()
    if ($profInt -band 1) { $ps += 'Domain' }
    if ($profInt -band 2) { $ps += 'Private' }
    if ($profInt -band 4) { $ps += 'Public' }
    if ($ps.Count -gt 0) { $ps -join ',' } else { 'Any' }
  }
  $isProtected = ($isIn -and $isAllow -and ((Test-PortMatch $lport $sshPort) -or (Test-PortMatch $lport $rdpPort) -or $rid -like '*OpenSSH*' -or $rid -like 'LinuxInit-SSH*' -or $rid -like 'LinuxInit-RDP*'))
  $fwRulesOut += [ordered]@{
    id = $rid
    action = if ($isAllow) { 'ALLOW' } else { 'DENY' }
    protocol = $proto.ToLower()
    port_or_service = $lport
    source = $raddr
    direction = if ($isIn) { 'IN' } else { 'OUT' }
    zone_or_chain = $profStr
    comment = [string]$r.DisplayName
    is_ssh_protected = [bool]$isProtected
  }
}

# 单次 Get-Process 构建 PID 哈希表，O(1) 反查监听进程名
$procMap = @{}
foreach ($pr in @(Get-Process)) {
  $procMap[[int]$pr.Id] = [string]$pr.ProcessName
}
$listenOut = @()
foreach ($tc in @(Get-NetTCPConnection -State Listen | Select-Object -First 40)) {
  $pidKey = [int]$tc.OwningProcess
  $pname = if ($procMap.ContainsKey($pidKey)) { $procMap[$pidKey] } else { '' }
  $addr = [string]$tc.LocalAddress
  $isLo = ($addr -eq '127.0.0.1' -or $addr -eq '::1')
  $listenOut += [ordered]@{
    protocol = 'tcp'
    bind_addr = $addr
    port = [int]$tc.LocalPort
    process = $pname
    is_loopback_only = [bool]$isLo
  }
}

# 单次 Win32_OptionalFeature CIM 查询替代 9 次串行 DISM 冷启（~150ms！），同时兼容 Server 端 Microsoft-Hyper-V 与零成本 Get-Service sshd 检测
$featLabels = @{
  'Microsoft-Hyper-V-All' = 'Hyper-V 虚拟化平台'
  'Microsoft-Hyper-V' = 'Hyper-V 角色 (Server)'
  'TelnetClient' = 'Telnet 客户端'
  'NetFx3' = '.NET Framework 3.5'
  'Microsoft-Windows-Subsystem-Linux' = 'WSL 子系统'
  'VirtualMachinePlatform' = '虚拟机平台 (WSL2)'
  'Containers' = 'Windows 容器支持'
  'ServicesForNFS-ClientOnly' = 'NFS 客户端'
  'TFTP' = 'TFTP 客户端'
  'SNMP' = 'SNMP 代理服务'
}
$featFilter = ($featLabels.Keys | ForEach-Object { "Name='$_'" }) -join ' OR '
$featsOut = @()
foreach ($cf in @(Get-CimInstance -ClassName Win32_OptionalFeature -Filter $featFilter)) {
  $fn = [string]$cf.Name
  if ($featLabels.ContainsKey($fn)) {
    $featsOut += [ordered]@{
      name = $fn
      display_name = $featLabels[$fn]
      enabled = ([int]$cf.InstallState -eq 1)
    }
  }
}
$sshdSvc = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
$featsOut += [ordered]@{
  name = 'OpenSSH-Server'
  display_name = 'OpenSSH 服务端 (sshd)'
  enabled = [bool]($sshdSvc -and $sshdSvc.Status -eq 'Running')
}

# 同时探测 PATH 与 ProgramFiles\WindowsApps 下的 winget.exe
$hasWinget = [bool](Get-Command winget.exe -ErrorAction SilentlyContinue)
if (-not $hasWinget) {
  $waWinget = Get-ChildItem -Path "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($waWinget) { $hasWinget = $true }
}

# 开机触发计划任务
$tasksOut = @()
foreach ($tk in @(Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\LinuxInit\' -or ($_.TaskPath -eq '\' -and ($_.Triggers | Where-Object { $_.CimClass.CimClassName -like '*BootTrigger*' })) } | Select-Object -First 30)) {
  $act = @($tk.Actions) | Select-Object -First 1
  $cmdStr = if ($act) { ("{0} {1}" -f $act.Execute, $act.Arguments).Trim() } else { '' }
  $tasksOut += [ordered]@{
    name = [string]$tk.TaskName
    path = [string]$tk.TaskPath
    state = [string]$tk.State
    run_as = [string]$tk.Principal.UserId
    command = $cmdStr
    is_managed = ($tk.TaskPath -eq '\LinuxInit\')
  }
}

$result = [ordered]@{
  os_caption = [string]$os.Caption
  os_version = [string]$os.Version
  build_number = [string]$os.BuildNumber
  arch = [string]$os.OSArchitecture
  hostname = [string]$env:COMPUTERNAME
  workgroup_or_domain = if ($cs.PartOfDomain) { [string]$cs.Domain } else { [string]$cs.Workgroup }
  is_domain_joined = [bool]$cs.PartOfDomain
  timezone = if ($tz) { [string]$tz.Id } else { 'China Standard Time' }
  system_time = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
  uptime = $uptimeStr
  memory_summary = "{0} / {1} MiB" -f $memUsedMb, $memTotalMb
  uac_enabled = [bool]$uacEnabled
  uac_consent_level = [int]$uacLevel
  builtin_admin_name = $builtinAdminName
  builtin_admin_enabled = [bool]$builtinAdminEnabled
  openssh_default_shell = $sshDefaultShell
  ssh_port = [int]$sshPort
  ssh_password_auth = [bool]$sshPassAuth
  ssh_pubkey_auth = [bool]$sshPubAuth
  rdp_enabled = [bool]$rdpEnabled
  rdp_port = [int]$rdpPort
  rdp_nla_enabled = [bool]$rdpNla
  winrm_enabled = [bool]$winrmEnabled
  active_power_plan = $activePowerPlan
  hibernate_enabled = [bool]$hiberEnabled
  windows_update_policy = $wuPolicy
  pagefile_auto = [bool]$pagefileAuto
  pagefile_summary = $pfSum
  has_winget = [bool]$hasWinget
  firewall_active = [bool]$anyFwOn
  local_users = $usersOut
  local_groups = $localGroups
  disks = $disksOut
  nics = $nicsOut
  firewall_profiles = $fwProfilesOut
  firewall_rules = $fwRulesOut
  listening_ports = $listenOut
  optional_features = $featsOut
  scheduled_tasks = $tasksOut
  hardware_model = ("{0} {1}" -f $cs.Manufacturer, $cs.Model).Trim()
}

Write-Output '===WIN_PROBE_JSON_START==='
$result | ConvertTo-Json -Depth 6 -Compress
Write-Output '===WIN_PROBE_JSON_END==='
"#;

#[derive(Deserialize, Default)]
struct RawWinUser {
    #[serde(default)]
    name: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    full_name: String,
    #[serde(default)]
    password_never_expires: bool,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    is_builtin_admin: bool,
    /// 由 PowerShell 通过 Well-Known SID `S-1-5-32-544` / `*-500` 直接判定，彻底免疫系统语言差异
    #[serde(default)]
    is_admin: Option<bool>,
}

#[derive(Deserialize, Default)]
struct RawWinFwRule {
    #[serde(default)]
    id: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    port_or_service: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    direction: String,
    #[serde(default)]
    zone_or_chain: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    is_ssh_protected: bool,
}

#[derive(Deserialize, Default)]
struct RawWinProbe {
    #[serde(default)]
    os_caption: String,
    #[serde(default)]
    os_version: String,
    #[serde(default)]
    build_number: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    workgroup_or_domain: String,
    #[serde(default)]
    is_domain_joined: bool,
    #[serde(default)]
    timezone: String,
    #[serde(default)]
    system_time: String,
    #[serde(default)]
    uptime: String,
    #[serde(default)]
    memory_summary: String,
    #[serde(default)]
    uac_enabled: bool,
    #[serde(default)]
    uac_consent_level: u32,
    #[serde(default)]
    builtin_admin_name: String,
    #[serde(default)]
    builtin_admin_enabled: bool,
    #[serde(default)]
    openssh_default_shell: String,
    #[serde(default)]
    ssh_port: u16,
    #[serde(default)]
    ssh_password_auth: bool,
    #[serde(default)]
    ssh_pubkey_auth: bool,
    #[serde(default)]
    rdp_enabled: bool,
    #[serde(default)]
    rdp_port: u16,
    #[serde(default)]
    rdp_nla_enabled: bool,
    #[serde(default)]
    winrm_enabled: bool,
    #[serde(default)]
    active_power_plan: String,
    #[serde(default)]
    hibernate_enabled: bool,
    #[serde(default)]
    windows_update_policy: String,
    #[serde(default)]
    pagefile_auto: bool,
    #[serde(default)]
    pagefile_summary: String,
    #[serde(default)]
    has_winget: bool,
    #[serde(default)]
    firewall_active: bool,
    #[serde(default)]
    local_users: Vec<RawWinUser>,
    #[serde(default)]
    local_groups: Vec<String>,
    #[serde(default)]
    disks: Vec<WinDiskEntry>,
    #[serde(default)]
    nics: Vec<NicInfo>,
    #[serde(default)]
    firewall_profiles: Vec<WinFwProfileStatus>,
    #[serde(default)]
    firewall_rules: Vec<RawWinFwRule>,
    #[serde(default)]
    listening_ports: Vec<ListeningPortEntry>,
    #[serde(default)]
    optional_features: Vec<WinOptionalFeatureEntry>,
    #[serde(default)]
    scheduled_tasks: Vec<WinScheduledTaskEntry>,
    #[serde(default)]
    hardware_model: String,
}

/// 解析 Windows PowerShell 探针输出的 JSON 片段并构造 `HostProbeInfo`
pub fn parse_windows_probe_output(
    raw: &str,
    host: &str,
    port: u16,
    connected_user: &str,
    is_admin: bool,
) -> Result<HostProbeInfo> {
    let start_idx = raw
        .find(WIN_PROBE_START)
        .ok_or_else(|| anyhow::anyhow!("未找到 Windows 探针 JSON 起始标记"))?;
    let after_start = &raw[start_idx + WIN_PROBE_START.len()..];
    let end_idx = after_start
        .find(WIN_PROBE_END)
        .ok_or_else(|| anyhow::anyhow!("未找到 Windows 探针 JSON 结束标记"))?;
    let json_str = after_start[..end_idx].trim();

    let parsed: RawWinProbe =
        serde_json::from_str(json_str).context("解析 Windows 系统探针 JSON 失败")?;

    let login_short = connected_user
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(connected_user)
        .to_ascii_lowercase();

    let mut admin_flags: Vec<bool> = Vec::with_capacity(parsed.local_users.len());
    let local_users: Vec<WinLocalUserEntry> = parsed
        .local_users
        .into_iter()
        .map(|u| {
            let is_cur = u.name.to_ascii_lowercase() == login_short;
            // 优先使用 PowerShell 基于 Well-Known SID S-1-5-32-544 判定的 is_admin 字段（语言无关）
            let sid_admin = u.is_admin.unwrap_or_else(|| {
                u.is_builtin_admin
                    || u.groups
                        .iter()
                        .any(|g| g.eq_ignore_ascii_case("Administrators") || g.contains("管理员"))
            });
            admin_flags.push(sid_admin);
            WinLocalUserEntry {
                name: u.name,
                enabled: u.enabled,
                full_name: u.full_name,
                password_never_expires: u.password_never_expires,
                groups: u.groups,
                is_builtin_admin: u.is_builtin_admin,
                is_current_login: is_cur,
            }
        })
        .collect();

    let sys_users: Vec<SystemUserInfo> = local_users
        .iter()
        .enumerate()
        .map(|(i, u)| {
            let is_adm = admin_flags.get(i).copied().unwrap_or(u.is_builtin_admin);
            SystemUserInfo {
                username: u.name.clone(),
                uid: if u.is_builtin_admin { 500 } else { 1000 + i as u32 },
                gid: 0,
                primary_group: u.groups.first().cloned().unwrap_or_default(),
                groups: u.groups.clone(),
                home: format!("C:\\Users\\{}", u.name),
                shell: parsed.openssh_default_shell.clone(),
                is_sudoer: is_adm,
                locked: !u.enabled,
                is_current_login: u.is_current_login,
            }
        })
        .collect();

    let fw_rules: Vec<FirewallRuleEntry> = parsed
        .firewall_rules
        .into_iter()
        .map(|r| FirewallRuleEntry {
            id: r.id.clone(),
            backend: "windows_defender".to_string(),
            action: r.action,
            protocol: r.protocol,
            port_or_service: r.port_or_service,
            source: r.source,
            direction: r.direction,
            zone_or_chain: r.zone_or_chain,
            comment: r.comment,
            raw_spec: r.id,
            is_ssh_protected: r.is_ssh_protected,
        })
        .collect();

    let default_in = parsed
        .firewall_profiles
        .first()
        .map(|p| p.default_inbound.to_ascii_lowercase())
        .unwrap_or_else(|| "block".to_string());
    let default_out = parsed
        .firewall_profiles
        .first()
        .map(|p| p.default_outbound.to_ascii_lowercase())
        .unwrap_or_else(|| "allow".to_string());

    let firewall_info = FirewallProbeInfo {
        backend: "windows_defender".to_string(),
        active: parsed.firewall_active,
        enabled_on_boot: parsed.firewall_active,
        default_incoming: default_in,
        default_outgoing: default_out,
        default_zone: "Private".to_string(),
        available_zones: vec!["Domain".into(), "Private".into(), "Public".into()],
        rules: fw_rules,
        listening_ports: parsed.listening_ports,
    };

    let win_info = WindowsProbeInfo {
        edition: parsed.os_caption.clone(),
        build_number: parsed.build_number.clone(),
        workgroup_or_domain: parsed.workgroup_or_domain,
        is_domain_joined: parsed.is_domain_joined,
        uac_enabled: parsed.uac_enabled,
        uac_consent_level: parsed.uac_consent_level,
        builtin_admin_name: if parsed.builtin_admin_name.is_empty() {
            "Administrator".into()
        } else {
            parsed.builtin_admin_name
        },
        builtin_admin_enabled: parsed.builtin_admin_enabled,
        openssh_default_shell: parsed.openssh_default_shell,
        rdp_enabled: parsed.rdp_enabled,
        rdp_port: if parsed.rdp_port == 0 {
            3389
        } else {
            parsed.rdp_port
        },
        rdp_nla_enabled: parsed.rdp_nla_enabled,
        winrm_enabled: parsed.winrm_enabled,
        active_power_plan: parsed.active_power_plan,
        hibernate_enabled: parsed.hibernate_enabled,
        windows_update_policy: parsed.windows_update_policy,
        pagefile_auto: parsed.pagefile_auto,
        pagefile_summary: parsed.pagefile_summary,
        has_winget: parsed.has_winget,
        local_users,
        local_groups: parsed.local_groups,
        disks: parsed
            .disks
            .into_iter()
            .map(|mut d| {
                d.partitions = d
                    .partitions
                    .into_iter()
                    .map(|mut p| {
                        if p.drive_letter.eq_ignore_ascii_case("C") || p.is_boot || p.is_system {
                            p.is_protected = true;
                        }
                        p
                    })
                    .collect();
                d
            })
            .collect(),
        firewall_profiles: parsed.firewall_profiles,
        optional_features: parsed.optional_features,
        scheduled_tasks: parsed.scheduled_tasks,
    };

    Ok(HostProbeInfo {
        connected_host: host.to_string(),
        connected_port: port,
        connected_user: connected_user.to_string(),
        is_root: is_admin,
        can_sudo: is_admin,
        os_id: "windows".to_string(),
        os_pretty_name: if parsed.os_caption.is_empty() {
            "Microsoft Windows".to_string()
        } else {
            format!("{} (Build {})", parsed.os_caption, parsed.build_number)
        },
        version_id: parsed.os_version,
        version_codename: parsed.build_number,
        is_armbian: false,
        is_raspbian: false,
        distro_family: crate::models::DistroFamily::Other,
        arch: if parsed.arch.is_empty() {
            "x86_64".into()
        } else {
            parsed.arch
        },
        kernel: "Windows NT".to_string(),
        hostname: parsed.hostname,
        machine_id: String::new(),
        timezone: if parsed.timezone.is_empty() {
            "China Standard Time".into()
        } else {
            parsed.timezone
        },
        system_time: parsed.system_time,
        uptime: parsed.uptime,
        memory_summary: parsed.memory_summary,
        swap_total_mb: 0,
        network_manager: NetworkManagerKind::Unknown,
        nics: parsed.nics,
        ssh_port: if parsed.ssh_port == 0 {
            port
        } else {
            parsed.ssh_port
        },
        ssh_password_auth: parsed.ssh_password_auth,
        ssh_pubkey_auth: parsed.ssh_pubkey_auth,
        ssh_permit_root: "yes".to_string(),
        mdns_installed: true,
        mdns_active: true,
        firewall_type: "windows_defender".to_string(),
        firewall_active: parsed.firewall_active,
        firewall_info,
        selinux_mode: "N/A".to_string(),
        current_mirror_summary: if win_info.has_winget {
            "Winget".to_string()
        } else {
            "未安装 Winget".to_string()
        },
        users: sys_users,
        soc_vendor: String::new(),
        board_model: parsed.hardware_model.clone(),
        soc_temp_c: None,
        pkg_manager: "winget".to_string(),
        init_system: "win_task_scheduler".to_string(),
        ssh_server: "win32_openssh".to_string(),
        is_busybox: false,
        is_jetson: false,
        is_openwrt: false,
        rootfs_readonly: false,
        root_disk_type: "NTFS".to_string(),
        time_sync_svc: "w32time".to_string(),
        privilege_tool: "uac_admin".to_string(),
        sshd_has_include_dir: false,
        netplan_renderer: String::new(),
        apt_deb822: false,
        resolved_active: false,
        boot_info: Default::default(),
        storage_info: Default::default(),
        ubuntu_codename: String::new(),
        installed_packages: vec![],
        installed_pkg_count: 0,
        is_live_installer: false,
        discovered_vlans: vec![],
        embedded_isos: vec![],
        mounted_iso: None,
        product_serial: String::new(),
        system_uuid: String::new(),
        hardware_model: parsed.hardware_model,
        boot_firmware: "UEFI".to_string(),
        primary_nic_speed_mbps: None,
        os_family: OsFamily::Windows,
        windows_info: Some(win_info),
        esxi_info: None,
    })
}

pub async fn run_windows_probe(session: &ActiveSshSession) -> Result<HostProbeInfo> {
    let out = session
        .exec_privileged(WINDOWS_PROBE_PS1, None, "系统探针")
        .await
        .context("执行 Windows 系统画像探针失败")?;
    if !out.stdout.contains(WIN_PROBE_START) {
        anyhow::bail!("Windows 系统探针未返回有效数据: {}", out.combined_error());
    }
    parse_windows_probe_output(
        &out.stdout,
        &session.config.host,
        session.config.port,
        &session.config.username,
        session.is_root,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_probe_script_uses_bulk_cim_no_dism_no_n_plus_1() {
        // 禁止再使用 9 次慢速 DISM Get-WindowsOptionalFeature -Online
        assert!(!WINDOWS_PROBE_PS1.contains("Get-WindowsOptionalFeature"));
        assert!(WINDOWS_PROBE_PS1.contains("Win32_OptionalFeature"));

        // 禁止 N+1 防火墙 CIM 查询，必须使用批量 StandardCimv2 + InstanceID 哈希关联
        assert!(!WINDOWS_PROBE_PS1.contains("-AssociatedNetFirewallRule"));
        assert!(WINDOWS_PROBE_PS1.contains("MSFT_NetFirewallRule"));
        assert!(WINDOWS_PROBE_PS1.contains("MSFT_NetFirewallPortFilter"));
        assert!(WINDOWS_PROBE_PS1.contains("MSFT_NetFirewallAddressFilter"));
        assert!(WINDOWS_PROBE_PS1.contains("root/StandardCimv2"));

        // 单次 Get-Process 哈希表 + Well-Known SID S-1-5-32-544 管理员判定 + 孤立 SID 双路回退
        assert!(!WINDOWS_PROBE_PS1.contains("Get-Process -Id"));
        assert!(WINDOWS_PROBE_PS1.contains("S-1-5-32-544"));
        assert!(WINDOWS_PROBE_PS1.contains("S-1-5-32-555"));
        assert!(WINDOWS_PROBE_PS1.contains("S-1-5-32-545"));
        assert!(WINDOWS_PROBE_PS1.contains("[ADSI](\"WinNT://./$gn,group\")"));
        assert!(WINDOWS_PROBE_PS1.contains("Security.Principal.WindowsPrincipal"));
        assert!(WINDOWS_PROBE_PS1.contains("'Microsoft-Hyper-V'"));
        assert!(WINDOWS_PROBE_PS1.contains("Get-Service -Name 'sshd'"));
        assert!(WINDOWS_PROBE_PS1.contains("function Test-PortMatch"));
    }

    #[test]
    fn test_windows_probe_sid_based_admin_detection_for_localized_os() {
        // 德语/日语等任意本地化 Windows 下组名不是 "Administrators" 也不是 "管理员"，仍可通过 SID is_admin 精准判定
        let sample = r#"
===WIN_PROBE_JSON_START===
{"os_caption":"Microsoft Windows 11 Pro","os_version":"10.0.26100","build_number":"26100","arch":"64-bit","hostname":"WIN-DE-01","local_users":[{"name":"ops","enabled":true,"full_name":"Ops","password_never_expires":true,"groups":["Administratoren"],"is_builtin_admin":false,"is_admin":true},{"name":"guest1","enabled":true,"full_name":"Guest","password_never_expires":false,"groups":["Benutzer"],"is_builtin_admin":false,"is_admin":false}]}
===WIN_PROBE_JSON_END===
"#;
        let p = parse_windows_probe_output(sample, "10.0.0.50", 22, "ops", true).unwrap();
        assert_eq!(p.users.len(), 2);
        assert!(p.users[0].is_sudoer);
        assert!(p.users[0].is_current_login);
        assert!(!p.users[1].is_sudoer);
    }
}
