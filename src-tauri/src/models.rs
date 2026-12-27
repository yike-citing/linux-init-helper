use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthMethod {
    #[default]
    Password,
    PrivateKey,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SshConnectionConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SshAuthMethod,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    /// 便携模式下纯内存托管的 OpenSSH/PEM 私钥内容（优先级高于 private_key_path，零落盘残留）
    #[serde(default)]
    pub private_key_pem: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub sudo_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedHostProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SshAuthMethod,
    #[serde(default)]
    pub private_key_path: Option<String>,
    pub remember_secret: bool,
    pub last_connected_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    #[default]
    Linux,
    Windows,
    Esxi,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DistroFamily {
    Debian,
    Rhel,
    Suse,
    Arch,
    Alpine,
    Gentoo,
    Void,
    Slackware,
    Solus,
    NixOs,
    ClearLinux,
    OpenWrt,
    Embedded,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkManagerKind {
    Netplan,
    Nmcli,
    Wicked,
    SystemdNetworkd,
    Interfaces,
    Dhcpcd,
    Ifcfg,
    Netifrc,
    Netctl,
    RcInet1,
    Connman,
    Uci,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemotePackageEntry {
    pub name: String,
    pub version: String,
    pub installed: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NicInfo {
    pub name: String,
    pub mac: String,
    pub state: String,
    pub ipv4_cidr: String,
    pub gateway: String,
    pub dns: Vec<String>,
    pub connection_name: String,
    pub is_primary: bool,
    pub is_dhcp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemUserInfo {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub primary_group: String,
    pub groups: Vec<String>,
    pub home: String,
    pub shell: String,
    pub is_sudoer: bool,
    pub locked: bool,
    pub is_current_login: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbeInfo {
    pub connected_host: String,
    pub connected_port: u16,
    pub connected_user: String,
    pub is_root: bool,
    pub can_sudo: bool,
    pub os_id: String,
    pub os_pretty_name: String,
    pub version_id: String,
    pub version_codename: String,
    pub is_armbian: bool,
    pub is_raspbian: bool,
    pub distro_family: DistroFamily,
    pub arch: String,
    pub kernel: String,
    pub hostname: String,
    pub machine_id: String,
    pub timezone: String,
    pub system_time: String,
    pub uptime: String,
    pub memory_summary: String,
    pub swap_total_mb: u64,
    pub network_manager: NetworkManagerKind,
    pub nics: Vec<NicInfo>,
    pub ssh_port: u16,
    pub ssh_password_auth: bool,
    pub ssh_pubkey_auth: bool,
    pub ssh_permit_root: String,
    pub mdns_installed: bool,
    pub mdns_active: bool,
    pub firewall_type: String,
    pub firewall_active: bool,
    #[serde(default)]
    pub firewall_info: FirewallProbeInfo,
    pub selinux_mode: String,
    pub current_mirror_summary: String,
    pub users: Vec<SystemUserInfo>,
    #[serde(default)]
    pub soc_vendor: String,
    #[serde(default)]
    pub board_model: String,
    #[serde(default)]
    pub soc_temp_c: Option<f32>,
    #[serde(default)]
    pub pkg_manager: String,
    #[serde(default)]
    pub init_system: String,
    #[serde(default)]
    pub ssh_server: String,
    #[serde(default)]
    pub is_busybox: bool,
    #[serde(default)]
    pub is_jetson: bool,
    #[serde(default)]
    pub is_openwrt: bool,
    #[serde(default)]
    pub rootfs_readonly: bool,
    #[serde(default)]
    pub root_disk_type: String,
    #[serde(default)]
    pub time_sync_svc: String,
    #[serde(default)]
    pub privilege_tool: String,
    #[serde(default)]
    pub sshd_has_include_dir: bool,
    #[serde(default)]
    pub netplan_renderer: String,
    #[serde(default)]
    pub apt_deb822: bool,
    #[serde(default)]
    pub resolved_active: bool,
    #[serde(default)]
    pub boot_info: BootOrchestrationProbe,
    #[serde(default)]
    pub storage_info: StorageProbeInfo,
    #[serde(default)]
    pub ubuntu_codename: String,
    #[serde(default)]
    pub installed_packages: Vec<String>,
    #[serde(default)]
    pub installed_pkg_count: usize,
    #[serde(default)]
    pub is_live_installer: bool,
    #[serde(default)]
    pub discovered_vlans: Vec<VlanScanEntry>,
    #[serde(default)]
    pub embedded_isos: Vec<EmbeddedIsoEntry>,
    #[serde(default)]
    pub mounted_iso: Option<IsoInspectResult>,
    #[serde(default)]
    pub product_serial: String,
    #[serde(default)]
    pub system_uuid: String,
    #[serde(default)]
    pub hardware_model: String,
    #[serde(default)]
    pub boot_firmware: String,
    #[serde(default)]
    pub primary_nic_speed_mbps: Option<u32>,
    #[serde(default)]
    pub os_family: OsFamily,
    #[serde(default)]
    pub windows_info: Option<WindowsProbeInfo>,
    #[serde(default)]
    pub esxi_info: Option<EsxiProbeInfo>,
}

// ==================== Windows Probe Models ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinLocalUserEntry {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub password_never_expires: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub is_builtin_admin: bool,
    #[serde(default)]
    pub is_current_login: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinPartitionEntry {
    pub number: u32,
    #[serde(default)]
    pub drive_letter: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub fs_type: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub free_bytes: u64,
    #[serde(default)]
    pub part_type: String,
    #[serde(default)]
    pub is_boot: bool,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default)]
    pub is_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinDiskEntry {
    pub number: u32,
    #[serde(default)]
    pub friendly_name: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub partition_style: String,
    #[serde(default)]
    pub bus_type: String,
    #[serde(default)]
    pub is_boot: bool,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default)]
    pub is_offline: bool,
    #[serde(default)]
    pub is_readonly: bool,
    #[serde(default)]
    pub partitions: Vec<WinPartitionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinFwProfileStatus {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_inbound: String,
    #[serde(default)]
    pub default_outbound: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinOptionalFeatureEntry {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinScheduledTaskEntry {
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub run_as: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub is_managed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WindowsProbeInfo {
    #[serde(default)]
    pub edition: String,
    #[serde(default)]
    pub build_number: String,
    #[serde(default)]
    pub workgroup_or_domain: String,
    #[serde(default)]
    pub is_domain_joined: bool,
    #[serde(default)]
    pub uac_enabled: bool,
    #[serde(default)]
    pub uac_consent_level: u32,
    #[serde(default)]
    pub builtin_admin_name: String,
    #[serde(default)]
    pub builtin_admin_enabled: bool,
    #[serde(default)]
    pub openssh_default_shell: String,
    #[serde(default)]
    pub rdp_enabled: bool,
    #[serde(default)]
    pub rdp_port: u16,
    #[serde(default)]
    pub rdp_nla_enabled: bool,
    #[serde(default)]
    pub winrm_enabled: bool,
    #[serde(default)]
    pub active_power_plan: String,
    #[serde(default)]
    pub hibernate_enabled: bool,
    #[serde(default)]
    pub windows_update_policy: String,
    #[serde(default)]
    pub pagefile_auto: bool,
    #[serde(default)]
    pub pagefile_summary: String,
    #[serde(default)]
    pub has_winget: bool,
    #[serde(default)]
    pub local_users: Vec<WinLocalUserEntry>,
    #[serde(default)]
    pub local_groups: Vec<String>,
    #[serde(default)]
    pub disks: Vec<WinDiskEntry>,
    #[serde(default)]
    pub firewall_profiles: Vec<WinFwProfileStatus>,
    #[serde(default)]
    pub optional_features: Vec<WinOptionalFeatureEntry>,
    #[serde(default)]
    pub scheduled_tasks: Vec<WinScheduledTaskEntry>,
}

// ==================== ESXi Probe Models ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiAccountEntry {
    pub username: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub is_current_login: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiVmnicEntry {
    pub name: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub link_up: bool,
    #[serde(default)]
    pub speed_mbps: u32,
    #[serde(default)]
    pub mtu: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiPortGroupEntry {
    pub name: String,
    #[serde(default)]
    pub vswitch: String,
    #[serde(default)]
    pub vlan_id: u16,
    #[serde(default)]
    pub active_clients: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiVswitchEntry {
    pub name: String,
    #[serde(default)]
    pub uplinks: Vec<String>,
    #[serde(default)]
    pub mtu: u32,
    #[serde(default)]
    pub portgroups: Vec<EsxiPortGroupEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiVmknicEntry {
    pub name: String,
    #[serde(default)]
    pub portgroup: String,
    #[serde(default)]
    pub ipv4_cidr: String,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub is_dhcp: bool,
    #[serde(default)]
    pub vlan_id: u16,
    #[serde(default)]
    pub mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiDiskEntry {
    pub device_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub is_ssd: bool,
    #[serde(default)]
    pub is_system_disk: bool,
    #[serde(default)]
    pub has_vmfs: bool,
    #[serde(default)]
    pub datastore_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiDatastoreEntry {
    pub name: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub fs_type: String,
    #[serde(default)]
    pub capacity_bytes: u64,
    #[serde(default)]
    pub free_bytes: u64,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub is_default_datastore1: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiFirewallRulesetEntry {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_all_ip: bool,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub is_ssh_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiVibEntry {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub acceptance_level: String,
    #[serde(default)]
    pub install_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiProbeInfo {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub build: String,
    #[serde(default)]
    pub lockdown_mode: String,
    #[serde(default)]
    pub ssh_service_running: bool,
    #[serde(default)]
    pub ssh_service_policy: String,
    #[serde(default)]
    pub shell_service_running: bool,
    #[serde(default)]
    pub shell_service_policy: String,
    #[serde(default)]
    pub suppress_shell_warning: bool,
    #[serde(default)]
    pub shell_timeout_sec: u32,
    #[serde(default)]
    pub account_lock_failures: u32,
    #[serde(default)]
    pub account_unlock_time_sec: u32,
    #[serde(default)]
    pub password_quality_control: String,
    #[serde(default)]
    pub ntp_servers: Vec<String>,
    #[serde(default)]
    pub ntp_service_running: bool,
    #[serde(default)]
    pub ntp_service_policy: String,
    #[serde(default)]
    pub firewall_enabled: bool,
    #[serde(default)]
    pub acceptance_level: String,
    #[serde(default)]
    pub local_sh_content: String,
    #[serde(default)]
    pub accounts: Vec<EsxiAccountEntry>,
    #[serde(default)]
    pub vmnics: Vec<EsxiVmnicEntry>,
    #[serde(default)]
    pub vswitches: Vec<EsxiVswitchEntry>,
    #[serde(default)]
    pub vmknics: Vec<EsxiVmknicEntry>,
    #[serde(default)]
    pub disks: Vec<EsxiDiskEntry>,
    #[serde(default)]
    pub datastores: Vec<EsxiDatastoreEntry>,
    #[serde(default)]
    pub rulesets: Vec<EsxiFirewallRulesetEntry>,
    #[serde(default)]
    pub vibs: Vec<EsxiVibEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootUnitItem {
    pub kind: String, // "target" | "managed" | "custom_service" | "service" | "rc_local" | "local_d"
    pub name: String,
    pub stage_or_priority: String,
    pub enabled: bool,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BootOrchestrationProbe {
    #[serde(default)]
    pub init_system: String,
    #[serde(default)]
    pub default_target: String,
    #[serde(default)]
    pub rc_local_status: String,
    #[serde(default)]
    pub available_targets: Vec<String>,
    #[serde(default)]
    pub items: Vec<BootUnitItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalScriptReadResult {
    pub file_path: String,
    pub file_name: String,
    pub suggested_service_name: String,
    pub content_lf: String,
    pub had_crlf: bool,
    pub line_count: usize,
}

fn default_root_user() -> String {
    "root".to_string()
}

fn default_oneshot() -> String {
    "oneshot".to_string()
}

fn default_immediate() -> String {
    "immediate".to_string()
}

fn default_boot_priority() -> u8 {
    95
}

fn default_boot_timeout() -> u32 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootScriptConfigReq {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub local_script_path: Option<String>,
    pub script_content: String,
    #[serde(default)]
    pub remote_script_path: String,
    #[serde(default)]
    pub script_args: String,
    #[serde(default = "default_root_user")]
    pub run_user: String,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default = "default_oneshot")]
    pub run_type: String,
    #[serde(default = "default_immediate")]
    pub timing_mode: String,
    #[serde(default)]
    pub delay_sec: u32,
    #[serde(default)]
    pub install_target: String,
    #[serde(default = "default_boot_priority")]
    pub sysv_priority: u8,
    #[serde(default)]
    pub after_units: Vec<String>,
    #[serde(default)]
    pub before_units: Vec<String>,
    #[serde(default = "default_boot_timeout")]
    pub timeout_sec: u32,
    #[serde(default)]
    pub run_immediately: bool,
}

// ==================== Module 1: Users ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserCreateReq {
    pub username: String,
    pub password: String,
    pub shell: String,
    pub create_home: bool,
    pub grant_sudo: bool,
    pub nopasswd_sudo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPasswordReq {
    pub username: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserModifyReq {
    pub old_username: String,
    pub new_username: String,
    pub move_home: bool,
    pub rename_group: bool,
    pub shell: Option<String>,
    pub grant_sudo: Option<bool>,
    pub nopasswd_sudo: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDeleteReq {
    pub username: String,
    pub remove_home: bool,
}

// ==================== Module 2: SSH Keys & Hardening ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalKeyFileCandidate {
    pub name: String,
    pub path: String,
    pub key_type: String,
    pub has_matching_pub: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalKeyInspectResult {
    pub private_key_path: String,
    pub public_key_openssh: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKeySetupReq {
    /// 目标远端 Linux 用户名（为空时默认为当前登录用户）
    pub target_username: String,
    /// 勾选“一键生成全新密钥对并配置免密登录”
    pub auto_generate_key: bool,
    /// 选择已有本地私钥文件路径（私钥优先选择）
    #[serde(default)]
    pub private_key_path: Option<String>,
    /// 私钥口令（如果已有私钥带加密口令）
    #[serde(default)]
    pub passphrase: Option<String>,
    /// 自动生成时的算法: "ed25519" | "rsa"
    #[serde(default = "default_key_algo")]
    pub generate_algorithm: String,
    /// 自动生成时的本地密钥文件名（保存在 ~/.ssh/<name>）
    #[serde(default)]
    pub generate_key_name: Option<String>,
    /// 是否覆盖远端原有 authorized_keys（默认 false 为追加去重）
    #[serde(default)]
    pub overwrite_authorized_keys: bool,
    /// 可选：同步将该私钥上传至远端 ~/.ssh/（供远端主机对外访问 Git/其他节点）
    #[serde(default)]
    pub upload_private_key_to_remote: bool,
    /// 可选：自动写入本机 Windows ~/.ssh/config 方便终端与 VS Code 直连
    #[serde(default)]
    pub write_local_ssh_config: bool,
    #[serde(default)]
    pub local_ssh_alias: Option<String>,
    /// 一键关闭密码登录（将强制先用本地私钥建立独立新连接验证通过才执行！）
    #[serde(default)]
    pub disable_password_login: bool,
    /// PermitRootLogin 策略: "keep" | "yes" | "prohibit-password" | "no"
    #[serde(default = "default_keep")]
    pub permit_root_login: String,
}

fn default_key_algo() -> String {
    "ed25519".to_string()
}

fn default_keep() -> String {
    "keep".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKeySetupResult {
    pub private_key_path: String,
    pub public_key_openssh: String,
    pub verified_key_login: bool,
    pub password_login_disabled: bool,
    pub message: String,
}

// ==================== Module 3: Mirrors ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorCandidate {
    pub id: String,
    pub name: String,
    pub base_domain: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorLatencyResult {
    pub id: String,
    pub name: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorSwitchReq {
    /// "tuna" | "aliyun" | "ustc" | "huawei" | "tencent" | "iscas" | "official" | "custom"
    pub mirror_id: String,
    #[serde(default)]
    pub custom_base_url: Option<String>,
    #[serde(default = "default_true")]
    pub use_https: bool,
    #[serde(default = "default_true")]
    pub configure_epel: bool,
    #[serde(default = "default_true")]
    pub refresh_cache: bool,
}

fn default_true() -> bool {
    true
}

// ==================== Module 4: Network / Hostname / mDNS ====================

/// 死人开关默认回滚倒计时（秒）：60 秒内未收到前端确认自动回滚网络/防火墙改动；0 表示关闭回滚守卫
pub fn default_rollback_secs() -> u32 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IpConfigReq {
    pub nic_name: String,
    #[serde(default)]
    pub connection_name: Option<String>,
    /// "static" | "dhcp"
    pub mode: String,
    /// 例如 "192.168.1.88/24"
    #[serde(default)]
    pub ipv4_cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    /// 60s 死人开关自动回滚倒计时（秒，0 表示禁用自动回滚）
    #[serde(default = "default_rollback_secs")]
    pub rollback_timeout_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostnameConfigReq {
    pub new_hostname: String,
    #[serde(default = "default_true")]
    pub update_hosts_file: bool,
    #[serde(default = "default_true")]
    pub sync_dhcp_hostname: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdnsConfigReq {
    pub enable: bool,
    #[serde(default = "default_true")]
    pub publish_ssh_service: bool,
    #[serde(default = "default_true")]
    pub open_firewall: bool,
    #[serde(default)]
    pub enable_ipv6: bool,
}

// ==================== Module 5: Clone Dedup & Baseline ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloneDedupReq {
    pub reset_machine_id: bool,
    pub regenerate_ssh_host_keys: bool,
    pub clean_history_and_logs: bool,
    #[serde(default)]
    pub expand_rootfs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineConfigReq {
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub enable_ntp: bool,
    #[serde(default)]
    pub ntp_server: Option<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub remove_packages: Vec<String>,
    #[serde(default)]
    pub purge_package_configs: bool,
    #[serde(default)]
    pub disable_firewall: bool,
    #[serde(default)]
    pub firewall_allow_ports: Vec<String>,
    /// "keep" | "permissive" | "disabled"
    #[serde(default = "default_keep")]
    pub selinux_target: String,
    /// "keep" | "disable" | "create"
    #[serde(default = "default_keep")]
    pub swap_action: String,
    #[serde(default = "default_swap_mb")]
    pub swap_size_mb: u32,
    #[serde(default)]
    pub optimize_limits_nofile: bool,
    #[serde(default)]
    pub enable_bbr: bool,
    #[serde(default)]
    pub enable_ipv4_forward: bool,
    #[serde(default)]
    pub disable_sleep_suspend: bool,
    #[serde(default)]
    pub limit_journal_size: bool,
    #[serde(default = "default_keep")]
    pub cpu_governor: String,
    #[serde(default)]
    pub custom_post_script: Option<String>,
}

fn default_swap_mb() -> u32 {
    2048
}

// ==================== Module 6b: Cross-Distro Firewall Management ====================

fn default_fw_allow() -> String {
    "allow".to_string()
}

fn default_fw_tcp() -> String {
    "tcp".to_string()
}

fn default_fw_in() -> String {
    "in".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleEntry {
    pub id: String,
    pub backend: String,
    /// "ALLOW" | "DENY" | "REJECT" | "LIMIT"
    pub action: String,
    /// "tcp" | "udp" | "tcp+udp" | "icmp" | "all"
    pub protocol: String,
    pub port_or_service: String,
    pub source: String,
    /// "IN" | "OUT" | "FWD"
    pub direction: String,
    #[serde(default)]
    pub zone_or_chain: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub raw_spec: String,
    #[serde(default)]
    pub is_ssh_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPortEntry {
    pub protocol: String,
    pub bind_addr: String,
    pub port: u16,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub is_loopback_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirewallProbeInfo {
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub enabled_on_boot: bool,
    #[serde(default)]
    pub default_incoming: String,
    #[serde(default)]
    pub default_outgoing: String,
    #[serde(default)]
    pub default_zone: String,
    #[serde(default)]
    pub available_zones: Vec<String>,
    #[serde(default)]
    pub rules: Vec<FirewallRuleEntry>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningPortEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    /// "allow" | "deny" | "reject" | "limit"
    #[serde(default = "default_fw_allow")]
    pub action: String,
    /// "tcp" | "udp" | "both" | "icmp"
    #[serde(default = "default_fw_tcp")]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub source: String,
    /// "in" | "out"
    #[serde(default = "default_fw_in")]
    pub direction: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirewallConfigReq {
    /// "keep" | "enable" | "disable"
    #[serde(default = "default_keep")]
    pub service_action: String,
    #[serde(default = "default_true")]
    pub auto_install_if_missing: bool,
    /// "keep" | "deny" | "allow" | "reject"
    #[serde(default = "default_keep")]
    pub default_incoming_policy: String,
    /// "keep" | "allow" | "deny"
    #[serde(default = "default_keep")]
    pub default_outgoing_policy: String,
    #[serde(default)]
    pub target_zone: String,
    #[serde(default)]
    pub add_rules: Vec<FirewallRuleSpec>,
    #[serde(default)]
    pub remove_rule_ids: Vec<String>,
    /// 60s 死人开关自动回滚倒计时（秒，0 表示禁用自动回滚）
    #[serde(default = "default_rollback_secs")]
    pub rollback_timeout_secs: u32,
}

// ==================== Module 6c: Disk Partition, Format & Mount Management ====================

fn default_mount_opts() -> String {
    "defaults,nofail".to_string()
}

fn default_gpt() -> String {
    "gpt".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockDeviceEntry {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub parent_name: String,
    /// "disk" | "part" | "lvm" | "crypt"
    pub dev_type: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub used_bytes: Option<u64>,
    #[serde(default)]
    pub use_percent: Option<u8>,
    #[serde(default)]
    pub fstype: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub mountpoint: String,
    #[serde(default)]
    pub fstab_mountpoint: String,
    #[serde(default)]
    pub fstab_options: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub pttype: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub removable: bool,
    #[serde(default)]
    pub is_system_protected: bool,
    #[serde(default)]
    pub protection_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FstabEntryInfo {
    pub spec: String,
    pub mountpoint: String,
    pub fstype: String,
    pub options: String,
    #[serde(default)]
    pub is_system_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageProbeInfo {
    #[serde(default)]
    pub devices: Vec<BlockDeviceEntry>,
    #[serde(default)]
    pub fstab_entries: Vec<FstabEntryInfo>,
    #[serde(default)]
    pub available_mkfs: Vec<String>,
    #[serde(default)]
    pub has_parted: bool,
    #[serde(default)]
    pub has_sfdisk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskPartitionSpec {
    /// 1..=100
    pub size_percent: u8,
    /// "ext4" | "xfs" | "btrfs" | "f2fs" | "exfat" | "vfat" | "swap"
    pub fstype: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub mountpoint: String,
    #[serde(default = "default_mount_opts")]
    pub mount_options: String,
    #[serde(default = "default_true")]
    pub persist_fstab: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageTaskSpec {
    /// "init_disk" | "mount_or_format_part" | "unmount_part"
    pub op_type: String,
    pub device_path: String,
    #[serde(default = "default_gpt")]
    pub label_type: String,
    #[serde(default)]
    pub partitions: Vec<DiskPartitionSpec>,
    #[serde(default)]
    pub format_before_mount: bool,
    #[serde(default)]
    pub fstype: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub mountpoint: String,
    #[serde(default = "default_mount_opts")]
    pub mount_options: String,
    #[serde(default = "default_true")]
    pub persist_fstab: bool,
    #[serde(default = "default_true")]
    pub remove_from_fstab: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageConfigReq {
    #[serde(default = "default_true")]
    pub auto_install_tools: bool,
    #[serde(default)]
    pub tasks: Vec<StorageTaskSpec>,
}

// ==================== Batch Wizard & Preset Templates ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchInitPlan {
    #[serde(default)]
    pub enable_clone_dedup: bool,
    #[serde(default)]
    pub clone_dedup: Option<CloneDedupReq>,

    #[serde(default)]
    pub enable_mirror: bool,
    #[serde(default)]
    pub mirror: Option<MirrorSwitchReq>,

    #[serde(default)]
    pub enable_baseline: bool,
    #[serde(default)]
    pub baseline: Option<BaselineConfigReq>,

    #[serde(default)]
    pub enable_create_user: bool,
    #[serde(default)]
    pub create_user: Option<UserCreateReq>,

    #[serde(default)]
    pub enable_change_root_pwd: bool,
    #[serde(default)]
    pub root_new_password: Option<String>,

    #[serde(default)]
    pub enable_change_user_pwd: bool,
    #[serde(default)]
    pub change_user_pwd: Option<UserPasswordReq>,

    #[serde(default)]
    pub enable_modify_user: bool,
    #[serde(default)]
    pub modify_user: Option<UserModifyReq>,

    #[serde(default)]
    pub enable_delete_user: bool,
    #[serde(default)]
    pub delete_user: Option<UserDeleteReq>,

    #[serde(default)]
    pub enable_ssh_key: bool,
    #[serde(default)]
    pub ssh_key: Option<SshKeySetupReq>,

    #[serde(default)]
    pub enable_sshd_policy_only: bool,
    #[serde(default = "default_keep")]
    pub sshd_password_auth: String,
    #[serde(default = "default_keep")]
    pub sshd_permit_root: String,

    #[serde(default)]
    pub enable_hostname: bool,
    #[serde(default)]
    pub hostname: Option<HostnameConfigReq>,

    #[serde(default)]
    pub enable_mdns: bool,
    #[serde(default)]
    pub mdns: Option<MdnsConfigReq>,

    #[serde(default)]
    pub enable_ip_change: bool,
    #[serde(default)]
    pub ip_config: Option<IpConfigReq>,

    #[serde(default)]
    pub enable_boot_script: bool,
    #[serde(default)]
    pub boot_script: Option<BootScriptConfigReq>,

    #[serde(default)]
    pub enable_firewall_mgmt: bool,
    #[serde(default)]
    pub firewall_mgmt: Option<FirewallConfigReq>,

    #[serde(default)]
    pub enable_storage_mgmt: bool,
    #[serde(default)]
    pub storage_mgmt: Option<StorageConfigReq>,

    #[serde(default)]
    pub target_os_family: OsFamily,
    #[serde(default)]
    pub windows_plan: Option<WindowsInitPlan>,
    #[serde(default)]
    pub esxi_plan: Option<EsxiInitPlan>,
}

// ==================== Windows Init Plan Models ====================

fn default_win_tz() -> String {
    "China Standard Time".to_string()
}

fn default_win_workgroup() -> String {
    "WORKGROUP".to_string()
}

fn default_rdp_port() -> u16 {
    3389
}

fn default_win_ntfs() -> String {
    "NTFS".to_string()
}

fn default_win_system_user() -> String {
    "SYSTEM".to_string()
}

fn default_esxi_admin_role() -> String {
    "Admin".to_string()
}

fn default_esxi_vmnic0() -> String {
    "vmnic0".to_string()
}

fn default_esxi_vswitch0() -> String {
    "vSwitch0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinUserCreateReq {
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default = "default_true")]
    pub password_never_expires: bool,
    #[serde(default)]
    pub user_cannot_change_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinUserModifyReq {
    pub old_username: String,
    #[serde(default)]
    pub new_username: String,
    #[serde(default)]
    pub set_enabled: Option<bool>,
    #[serde(default)]
    pub password_never_expires: Option<bool>,
    #[serde(default)]
    pub add_groups: Vec<String>,
    #[serde(default)]
    pub remove_groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinPartitionSpec {
    #[serde(default = "default_100_u8")]
    pub size_percent: u8,
    #[serde(default = "default_win_ntfs")]
    pub fs_type: String,
    #[serde(default)]
    pub drive_letter: String,
    #[serde(default)]
    pub label: String,
}

fn default_100_u8() -> u8 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinStorageTaskSpec {
    /// "init_disk" | "format_volume" | "change_letter"
    pub op_type: String,
    pub disk_number: u32,
    #[serde(default)]
    pub partition_number: Option<u32>,
    #[serde(default = "default_gpt")]
    pub partition_style: String,
    #[serde(default)]
    pub partitions: Vec<WinPartitionSpec>,
    #[serde(default = "default_win_ntfs")]
    pub fs_type: String,
    #[serde(default)]
    pub drive_letter: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinScheduledTaskReq {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub local_script_path: Option<String>,
    /// "ps1" | "bat"
    #[serde(default = "default_ps1")]
    pub script_kind: String,
    #[serde(default)]
    pub script_content: String,
    #[serde(default)]
    pub script_args: String,
    #[serde(default = "default_win_system_user")]
    pub run_as_user: String,
    #[serde(default)]
    pub delay_sec: u32,
    #[serde(default)]
    pub run_immediately: bool,
}

fn default_ps1() -> String {
    "ps1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinFirewallConfigReq {
    /// "keep" | "enable" | "disable"
    #[serde(default = "default_keep")]
    pub profile_action: String,
    #[serde(default)]
    pub target_profiles: Vec<String>,
    /// "keep" | "allow" | "deny"
    #[serde(default = "default_keep")]
    pub icmp_ping_action: String,
    #[serde(default)]
    pub add_rules: Vec<FirewallRuleSpec>,
    #[serde(default)]
    pub remove_rule_names: Vec<String>,
    /// 60s 死人开关自动回滚倒计时（秒，0 表示禁用自动回滚）
    #[serde(default = "default_rollback_secs")]
    pub rollback_timeout_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WindowsInitPlan {
    // 1. 账号、安全组、内置管理员与 UAC
    #[serde(default)]
    pub enable_create_user: bool,
    #[serde(default)]
    pub create_user: Option<WinUserCreateReq>,
    #[serde(default)]
    pub enable_modify_user: bool,
    #[serde(default)]
    pub modify_user: Option<WinUserModifyReq>,
    #[serde(default)]
    pub enable_change_pwd: bool,
    #[serde(default)]
    pub change_pwd: Option<UserPasswordReq>,
    #[serde(default)]
    pub enable_delete_user: bool,
    #[serde(default)]
    pub delete_username: String,
    #[serde(default)]
    pub enable_builtin_admin_policy: bool,
    /// "keep" | "enable" | "disable"
    #[serde(default = "default_keep")]
    pub builtin_admin_action: String,
    #[serde(default)]
    pub builtin_admin_rename_to: String,
    #[serde(default)]
    pub builtin_admin_new_password: String,
    #[serde(default)]
    pub enable_uac_policy: bool,
    /// "keep" | "default" | "low" | "off"
    #[serde(default = "default_keep")]
    pub uac_mode: String,

    // 2. OpenSSH 加固、RDP 与 WinRM
    #[serde(default)]
    pub enable_ssh_key: bool,
    #[serde(default)]
    pub ssh_key: Option<SshKeySetupReq>,
    #[serde(default)]
    pub enable_ssh_password_policy: bool,
    /// "keep" | "no" | "yes"
    #[serde(default = "default_keep")]
    pub ssh_password_auth: String,
    #[serde(default)]
    pub enable_ssh_default_shell: bool,
    /// "powershell" | "cmd"
    #[serde(default)]
    pub ssh_default_shell: String,
    #[serde(default)]
    pub enable_rdp_config: bool,
    #[serde(default = "default_true")]
    pub rdp_enabled: bool,
    #[serde(default = "default_true")]
    pub rdp_nla_enabled: bool,
    #[serde(default = "default_rdp_port")]
    pub rdp_port: u16,
    #[serde(default)]
    pub enable_winrm_config: bool,
    #[serde(default)]
    pub winrm_enabled: bool,

    // 3. 计算机名、工作组、网络 IP 与发现（暂不含 AD 加域）
    #[serde(default)]
    pub enable_computer_name: bool,
    #[serde(default)]
    pub computer_name: String,
    #[serde(default)]
    pub enable_workgroup: bool,
    #[serde(default = "default_win_workgroup")]
    pub workgroup: String,
    #[serde(default)]
    pub auto_reboot_after_rename: bool,
    #[serde(default)]
    pub renew_dhcp_hostname: bool,
    #[serde(default)]
    pub enable_network_discovery: bool,
    #[serde(default)]
    pub enable_ip_change: bool,
    #[serde(default)]
    pub ip_config: Option<IpConfigReq>,

    // 4. 时区/NTP、电源防休眠、Windows Update、体验优化与克隆去重
    #[serde(default)]
    pub enable_timezone_ntp: bool,
    #[serde(default = "default_win_tz")]
    pub timezone: String,
    #[serde(default = "default_true")]
    pub enable_ntp: bool,
    #[serde(default)]
    pub ntp_server: String,
    #[serde(default)]
    pub enable_power_policy: bool,
    #[serde(default = "default_true")]
    pub set_high_performance_plan: bool,
    #[serde(default = "default_true")]
    pub disable_hibernate: bool,
    #[serde(default = "default_true")]
    pub disable_sleep_standby: bool,
    #[serde(default)]
    pub disable_nic_power_save: bool,
    #[serde(default)]
    pub enable_update_policy: bool,
    /// "keep" | "no_auto_reboot" | "pause" | "disable_service"
    #[serde(default = "default_keep")]
    pub windows_update_policy: String,
    #[serde(default)]
    pub enable_ui_tweaks: bool,
    #[serde(default = "default_true")]
    pub disable_server_manager_popup: bool,
    #[serde(default = "default_true")]
    pub show_file_extensions: bool,
    #[serde(default)]
    pub regen_ssh_host_keys: bool,
    #[serde(default)]
    pub clean_temp_and_logs: bool,
    #[serde(default)]
    pub enable_custom_ps_script: bool,
    #[serde(default)]
    pub custom_ps_script: String,

    // 5. 可选功能与 Winget 软件管理
    #[serde(default)]
    pub enable_features_mgmt: bool,
    #[serde(default)]
    pub enable_features: Vec<String>,
    #[serde(default)]
    pub disable_features: Vec<String>,
    #[serde(default)]
    pub enable_winget_mgmt: bool,
    /// "keep" | "ustc" | "official"
    #[serde(default = "default_keep")]
    pub winget_mirror: String,
    #[serde(default)]
    pub install_packages: Vec<String>,
    #[serde(default)]
    pub remove_packages: Vec<String>,

    // 6. Windows Defender 防火墙
    #[serde(default)]
    pub enable_firewall_mgmt: bool,
    #[serde(default)]
    pub firewall_mgmt: Option<WinFirewallConfigReq>,

    // 7. 磁盘盘符、NTFS/ReFS 格式化与虚拟内存 Pagefile
    #[serde(default)]
    pub install_c_drive_gb: Option<u32>,
    #[serde(default)]
    pub enable_storage_mgmt: bool,
    #[serde(default)]
    pub storage_tasks: Vec<WinStorageTaskSpec>,
    #[serde(default)]
    pub enable_pagefile: bool,
    /// "keep" | "auto" | "fixed"
    #[serde(default = "default_keep")]
    pub pagefile_mode: String,
    #[serde(default)]
    pub pagefile_drive: String,
    #[serde(default)]
    pub pagefile_size_mb: u32,

    // 8. 开机计划任务
    #[serde(default)]
    pub enable_scheduled_task: bool,
    #[serde(default)]
    pub scheduled_task: Option<WinScheduledTaskReq>,
}

// ==================== ESXi Init Plan Models ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiAccountCreateReq {
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_esxi_admin_role")]
    pub role: String, // "Admin" | "ReadOnly" | "NoAccess"
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiAccountRoleReq {
    pub username: String,
    #[serde(default = "default_esxi_admin_role")]
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiPortGroupSpec {
    pub name: String,
    #[serde(default = "default_esxi_vswitch0")]
    pub vswitch: String,
    #[serde(default)]
    pub vlan_id: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiDatastoreTaskSpec {
    /// "rename_datastore" | "create_vmfs6"
    pub op_type: String,
    #[serde(default)]
    pub old_name: String,
    #[serde(default)]
    pub new_name: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub mark_ssd: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiRulesetUpdateSpec {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub allowed_all_ip: bool,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiLocalShReq {
    pub name: String,
    #[serde(default)]
    pub local_script_path: Option<String>,
    #[serde(default)]
    pub script_content: String,
    #[serde(default)]
    pub run_immediately: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiInitPlan {
    // 1. 主机账户、RBAC 角色与密码/锁定策略
    #[serde(default)]
    pub enable_create_account: bool,
    #[serde(default)]
    pub create_account: Option<EsxiAccountCreateReq>,
    #[serde(default)]
    pub enable_change_pwd: bool,
    #[serde(default)]
    pub change_pwd: Option<UserPasswordReq>,
    #[serde(default)]
    pub enable_change_role: bool,
    #[serde(default)]
    pub change_role: Option<EsxiAccountRoleReq>,
    #[serde(default)]
    pub enable_delete_account: bool,
    #[serde(default)]
    pub delete_username: String,
    #[serde(default)]
    pub relax_password_policy: bool,
    #[serde(default)]
    pub enable_lockout_policy: bool,
    #[serde(default)]
    pub account_lock_failures: u32,
    #[serde(default)]
    pub account_unlock_time_sec: u32,

    // 2. SSH 持久化密钥、ESXi Shell、黄条告警与 Lockdown
    #[serde(default)]
    pub enable_ssh_key: bool,
    #[serde(default)]
    pub ssh_key: Option<SshKeySetupReq>,
    #[serde(default)]
    pub enable_ssh_password_policy: bool,
    /// "keep" | "no" | "yes"
    #[serde(default = "default_keep")]
    pub ssh_password_auth: String,
    #[serde(default)]
    pub enable_services_policy: bool,
    /// "keep" | "enable_on" | "disable_off"
    #[serde(default = "default_keep")]
    pub ssh_service_action: String,
    /// "keep" | "enable_on" | "disable_off"
    #[serde(default = "default_keep")]
    pub shell_service_action: String,
    #[serde(default)]
    pub suppress_shell_warning: bool,
    #[serde(default)]
    pub enable_shell_timeout: bool,
    #[serde(default)]
    pub shell_timeout_sec: u32,
    #[serde(default)]
    pub enable_lockdown_policy: bool,
    /// "keep" | "disabled" | "normal"
    #[serde(default = "default_keep")]
    pub lockdown_mode: String,

    // 3. vmnic 管理网口、vSwitch VLAN 端口组、主机名、NTP 与 vmk0 IP
    #[serde(default = "default_esxi_vmnic0")]
    pub mgmt_vmnic: String,
    #[serde(default)]
    pub enable_hostname: bool,
    #[serde(default)]
    pub fqdn_hostname: String,
    #[serde(default)]
    pub enable_ntp: bool,
    #[serde(default)]
    pub ntp_servers: Vec<String>,
    #[serde(default)]
    pub enable_portgroups: bool,
    #[serde(default)]
    pub add_portgroups: Vec<EsxiPortGroupSpec>,
    #[serde(default)]
    pub remove_portgroups: Vec<String>,
    #[serde(default)]
    pub enable_ip_change: bool,
    #[serde(default)]
    pub ip_config: Option<IpConfigReq>,

    // 4. VMFS-6 数据存储
    #[serde(default)]
    pub enable_storage_mgmt: bool,
    #[serde(default)]
    pub datastore_tasks: Vec<EsxiDatastoreTaskSpec>,

    // 5. ESXi 防火墙 Ruleset 与白名单
    #[serde(default)]
    pub enable_firewall_mgmt: bool,
    #[serde(default)]
    pub firewall_rulesets: Vec<EsxiRulesetUpdateSpec>,
    /// 60s 死人开关自动回滚倒计时（秒，0 表示禁用自动回滚）
    #[serde(default = "default_rollback_secs")]
    pub rollback_timeout_secs: u32,

    // 6. VIB 驱动/组件与 local.sh 持久化开机脚本
    #[serde(default)]
    pub enable_acceptance_level: bool,
    #[serde(default)]
    pub acceptance_level: String,
    #[serde(default)]
    pub enable_vib_ops: bool,
    #[serde(default)]
    pub install_vib_path_or_url: String,
    #[serde(default)]
    pub install_vib_is_local_file: bool,
    #[serde(default)]
    pub remove_vib_names: Vec<String>,
    #[serde(default)]
    pub enable_local_sh: bool,
    #[serde(default)]
    pub local_sh: Option<EsxiLocalShReq>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub updated_at: String,
    #[serde(default)]
    pub os_family: OsFamily,
    pub plan: BatchInitPlan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunStepPreview {
    pub order: usize,
    pub stage: String,
    pub title: String,
    pub risk_note: Option<String>,
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEventPayload {
    pub timestamp: String,
    pub level: String, // "info" | "cmd" | "stdout" | "stderr" | "success" | "warn" | "error"
    pub step: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepProgressPayload {
    pub current: usize,
    pub total: usize,
    pub title: String,
    pub status: String, // "running" | "done" | "error"
    pub new_target_ip: Option<String>,
}

// ==================== Multi-Host Concurrent Batch Models ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BatchHostItem {
    pub id: String,
    #[serde(default)]
    pub remark: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SshAuthMethod,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub sudo_password: Option<String>,
    #[serde(default)]
    pub target_hostname: Option<String>,
    #[serde(default)]
    pub target_static_ip: Option<String>,
    #[serde(default)]
    pub target_gateway: Option<String>,
    #[serde(default)]
    pub target_dns_servers: Option<Vec<String>>,
    #[serde(default)]
    pub target_vlan_id: Option<u16>,
    #[serde(default)]
    pub target_nic_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiHostBatchReq {
    pub hosts: Vec<BatchHostItem>,
    pub plan: BatchInitPlan,
    pub concurrency: usize,
    pub continue_on_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchHostPingResult {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub ssh_banner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchHostStatusEvent {
    pub id: String,
    pub host: String,
    pub status: String, // "queued" | "probing" | "running" | "success" | "failed" | "cancelled"
    pub current_step: usize,
    pub total_steps: usize,
    pub step_title: String,
    pub detected_os: Option<String>,
    pub detected_soc: Option<String>,
    pub final_ip: Option<String>,
    pub final_hostname: Option<String>,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchHostLogEvent {
    pub id: String,
    pub host: String,
    pub timestamp: String,
    pub level: String,
    pub step: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiHostBatchSummary {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub duration_ms: u64,
    pub results: Vec<BatchHostStatusEvent>,
}

// ==================== Browser-Style Multi-Tab Session Models ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabLogEventPayload {
    pub tab_id: String,
    pub timestamp: String,
    pub level: String,
    pub step: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabProgressEventPayload {
    pub tab_id: String,
    pub current: usize,
    pub total: usize,
    pub title: String,
    pub status: String,
    pub new_target_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BatchConnectItem {
    pub tab_id: String,
    pub config: SshConnectionConfig,
    #[serde(default)]
    pub target_hostname: Option<String>,
    #[serde(default)]
    pub target_static_ip: Option<String>,
    #[serde(default)]
    pub target_gateway: Option<String>,
    #[serde(default)]
    pub target_dns_servers: Option<Vec<String>>,
    #[serde(default)]
    pub target_vlan_id: Option<u16>,
    #[serde(default)]
    pub target_nic_name: Option<String>,
}

/// 批量多标签页/多生态单机差异化覆写（主机名、静态 IP、网关、DNS、VLAN、网卡/端口组）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MultiTabHostOverride {
    #[serde(default)]
    pub tab_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub static_ip_cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns_servers: Option<Vec<String>>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub nic_name: Option<String>,
}

/// 批量装机/初始化目标主机单机覆写结构体
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BatchHostTarget {
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub static_ip_cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns_servers: Option<Vec<String>>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub nic_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchConnectResult {
    pub tab_id: String,
    pub host: String,
    pub ok: bool,
    pub probe: Option<HostProbeInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiTabExecItem {
    pub tab_id: String,
    pub plan: BatchInitPlan,
    #[serde(default)]
    pub host_override: Option<MultiTabHostOverride>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiTabBatchReq {
    pub items: Vec<MultiTabExecItem>,
    pub concurrency: usize,
    pub continue_on_error: bool,
}

// ==================== Live Installer ISO, mDNS Discovery, VLAN 1..4094 & Tunnel Mount ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanScanEntry {
    pub nic: String,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    pub interface_name: String,
    pub has_dhcp: bool,
    #[serde(default)]
    pub assigned_cidr: String,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub dhcp_server: String,
    #[serde(default)]
    pub dns: Vec<String>,
    pub gateway_reachable: bool,
    pub internet_reachable: bool,
    #[serde(default)]
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiscoveredMdnsHost {
    pub id: String,
    pub instance_name: String,
    pub hostname: String,
    pub ip: String,
    pub ssh_port: u16,
    #[serde(default)]
    pub mac: String,
    pub is_live_installer: bool,
    #[serde(default)]
    pub os_hint: String,
    #[serde(default)]
    pub vlans_summary: String,
    #[serde(default)]
    pub hardware_summary: String,
    pub discovery_via: String, // "mdns" | "udp_broadcast" | "ipv6_l2" | "l2_raw_88b5" | "arp_sniff" | "lldp_sniff"
    #[serde(default)]
    pub product_serial: String,
    #[serde(default)]
    pub system_uuid: String,
    #[serde(default)]
    pub hardware_model: String,
    #[serde(default)]
    pub ipv6_link_local: String,
    #[serde(default)]
    pub ipv4_addr: String,
    #[serde(default)]
    pub scope_id: u32,
    #[serde(default)]
    pub local_nic_name: String,
    #[serde(default)]
    pub mac_vendor: String,
    #[serde(default)]
    pub ssh_banner: String,
    #[serde(default)]
    pub switch_port_hint: String,
    #[serde(default)]
    pub is_foreign_subnet: bool,
    #[serde(default)]
    pub foreign_subnet_ipv4: String,
    #[serde(default)]
    pub vlan_tag_hint: Option<u16>,
    #[serde(default)]
    pub l2_channels: Vec<String>,
    /// Live 引导镜像凭据状态："default" 表示未额外改密的开箱默认镜像 (root / linuxinit)，"custom" 表示已通过槽位/U盘/构建参数自定义凭据，"" 表示未知/旧版
    #[serde(default)]
    pub live_auth_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct L2DiscoveryReport {
    #[serde(default)]
    pub hosts: Vec<DiscoveredMdnsHost>,
    #[serde(default)]
    pub npcap_available: bool,
    #[serde(default)]
    pub npcap_version: String,
    #[serde(default)]
    pub scanned_nics: Vec<String>,
    #[serde(default)]
    pub active_engines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L2TempIpReq {
    pub target_mac: String,
    pub target_ipv4_cidr: String,
    #[serde(default)]
    pub scope_id: Option<u32>,
    #[serde(default)]
    pub auth_password: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedIsoEntry {
    pub name: String,
    pub remote_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsEditionEntry {
    pub index: u32,
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub default_lang: String,
}

fn default_linux_family() -> String {
    "linux".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsoInspectResult {
    pub file_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub volume_id: String,
    pub distro_id: String,
    pub distro_pretty_name: String,
    pub arch: String,
    pub installer_engine: String, // "squashfs_direct" | "alpine_sys" | "kickstart_kexec" | "preseed_kexec" | "windows_unattend" | "esxi_kickstart" | "unknown"
    #[serde(default)]
    pub squashfs_paths: Vec<String>,
    #[serde(default)]
    pub kernel_path: String,
    #[serde(default)]
    pub initrd_path: String,
    pub boot_bios: bool,
    pub boot_uefi: bool,
    #[serde(default)]
    pub detail: String,
    #[serde(default = "default_linux_family")]
    pub os_family: String, // "linux" | "windows" | "esxi" | "unknown"
    #[serde(default)]
    pub editions: Vec<OsEditionEntry>,
}

fn default_live_hostname_prefix() -> String {
    "linux-init-live".to_string()
}

fn default_vlan_max() -> u16 {
    256
}

fn default_data_mount() -> String {
    "/data".to_string()
}

fn default_ext4() -> String {
    "ext4".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveIsoBuildReq {
    /// "mirror_virt" | "mirror_standard" | "local_file"
    pub base_source: String,
    /// "tuna" | "aliyun" | "ustc" | "huawei"
    #[serde(default)]
    pub mirror_id: String,
    #[serde(default)]
    pub local_base_iso_path: Option<String>,
    pub output_iso_path: String,
    #[serde(default)]
    pub root_password: String,
    #[serde(default)]
    pub inject_ssh_public_key: Option<String>,
    #[serde(default)]
    pub private_key_path_for_pub: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default = "default_live_hostname_prefix")]
    pub hostname_prefix: String,
    #[serde(default = "default_true")]
    pub enable_vlan_scan: bool,
    #[serde(default = "default_vlan_max")]
    pub vlan_scan_max: u16,
    #[serde(default = "default_true")]
    pub enable_mdns: bool,
    #[serde(default = "default_true")]
    pub bundle_offline_apks: bool,
    #[serde(default)]
    pub embedded_payload_isos: Vec<String>,
    #[serde(default = "default_true")]
    pub slim_image: bool,
    #[serde(default)]
    pub include_fallback_grub: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveIsoBuildProgressEvent {
    pub stage: String,
    pub percent: u8,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundledLiveIsoEntry {
    pub flavor: String, // "virt" | "standard"
    pub file_name: String,
    pub file_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BundledLiveIsosStatus {
    #[serde(default)]
    pub virt: Option<BundledLiveIsoEntry>,
    #[serde(default)]
    pub standard: Option<BundledLiveIsoEntry>,
    #[serde(default)]
    pub search_dirs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveIsoBuildResult {
    pub output_iso_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub bundled_apks_count: usize,
    pub embedded_isos_count: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelIsoStatus {
    pub active: bool,
    #[serde(default)]
    pub local_iso_path: String,
    #[serde(default)]
    pub iso_size_bytes: u64,
    #[serde(default)]
    pub remote_nbd_port: u16,
    #[serde(default)]
    pub remote_http_port: u16,
    #[serde(default)]
    pub remote_mountpoint: String,
    #[serde(default)]
    pub transport_mode: String, // "nbd" | "http_only"
    #[serde(default)]
    pub inspected: Option<IsoInspectResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BareMetalInstallReq {
    /// "tunnel" | "embedded"
    pub iso_source: String,
    #[serde(default)]
    pub local_iso_path: Option<String>,
    #[serde(default)]
    pub embedded_iso_path: Option<String>,
    pub target_disk: String,
    #[serde(default = "default_ext4")]
    pub root_fstype: String,
    #[serde(default)]
    pub swap_size_mb: u32,
    pub root_size_percent: u8,
    #[serde(default = "default_data_mount")]
    pub data_mountpoint: String,
    #[serde(default = "default_ext4")]
    pub data_fstype: String,
    #[serde(default)]
    pub persist_vlan_id: Option<u16>,
    #[serde(default)]
    pub apply_init_plan: bool,
    #[serde(default)]
    pub init_plan: Option<BatchInitPlan>,
    #[serde(default)]
    pub auto_reboot: bool,
    #[serde(default)]
    pub use_kexec: bool,
    #[serde(default)]
    pub windows_edition_index: Option<u32>,
    #[serde(default)]
    pub admin_password: Option<String>,
    #[serde(default)]
    pub target_hostname: Option<String>,
    #[serde(default)]
    pub enable_rdp: bool,
    #[serde(default)]
    pub enable_ssh_on_target: bool,
    #[serde(default)]
    pub inject_ssh_pubkey: Option<String>,
    #[serde(default)]
    pub virtio_driver_dir: Option<String>,
    #[serde(default)]
    pub bypass_win11_checks: bool,
    #[serde(default)]
    pub static_ip_cidr: Option<String>,
    #[serde(default)]
    pub static_gateway: Option<String>,
    #[serde(default)]
    pub static_dns: Vec<String>,
    #[serde(default)]
    pub transport_prefer_http: bool,
    #[serde(default)]
    pub c_drive_size_gb: Option<u32>,
    #[serde(default)]
    pub esxi_mgmt_vmnic: Option<String>,
    /// 可选：Linux Cloud Image (.qcow2/.raw/.img) 直写路径（RHEL/Rocky/Debian/Ubuntu 云镜像秒装）
    #[serde(default)]
    pub linux_cloud_image_path: Option<String>,
    /// ESXi 安装是否注入 `allowLegacyCPU=true` 以兼容老旧至强/消费级 CPU（默认 true）
    #[serde(default = "default_true")]
    pub esxi_allow_legacy_cpu: bool,
    /// 优先使用带令牌校验的局域网 HTTP Range 传输通道（默认 true）
    #[serde(default = "default_true")]
    pub prefer_token_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BareMetalInstallResult {
    pub engine_used: String,
    pub target_disk: String,
    pub reboot_triggered: bool,
    pub summary: String,
}

// ==================== Phase 2: ProxyDHCP + UEFI HTTP Boot / iPXE Netboot Engine ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNicCandidate {
    pub ip: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetbootStartReq {
    pub bind_ip: String,
    pub http_port: u16,
    #[serde(default = "default_true")]
    pub enable_proxy_dhcp: bool,
    #[serde(default = "default_true")]
    pub enable_mini_tftp: bool,
    #[serde(default)]
    pub live_iso_path: Option<String>,
    /// ProxyDHCP MAC 白名单（非空时仅响应列表内目标裸机，防误刷机房无关主机）
    #[serde(default)]
    pub mac_whitelist: Vec<String>,
}

/// 兼容 v0.5.0 契约别名
pub type NetbootConfig = NetbootStartReq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetbootShareEntry {
    pub token: String,
    pub iso_path: String,
    pub file_name: String,
    pub os_family: String,
    pub distro_pretty_name: String,
    pub size_bytes: u64,
    pub base_url: String,
    pub requests_served: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetbootClientEvent {
    pub timestamp: String,
    pub client_ip: String,
    pub mac: String,
    pub uuid: String,
    pub arch: String,
    pub stage: String,
    pub action_taken: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetbootStatus {
    pub running: bool,
    #[serde(default)]
    pub bind_ip: String,
    #[serde(default)]
    pub http_port: u16,
    #[serde(default)]
    pub proxy_dhcp_active: bool,
    #[serde(default)]
    pub proxy_dhcp_port67: bool,
    #[serde(default)]
    pub proxy_dhcp_port4011: bool,
    #[serde(default)]
    pub tftp_active: bool,
    #[serde(default)]
    pub has_ipxe_efi: bool,
    #[serde(default)]
    pub has_undionly_kpxe: bool,
    #[serde(default)]
    pub live_iso_path: Option<String>,
    #[serde(default)]
    pub boot_script_url: String,
    #[serde(default)]
    pub active_shares: Vec<NetbootShareEntry>,
    #[serde(default)]
    pub provisioned_hosts: Vec<String>,
    #[serde(default)]
    pub recent_events: Vec<NetbootClientEvent>,
    #[serde(default)]
    pub warning: Option<String>,
    #[serde(default)]
    pub rx_dhcp_packets: u64,
    #[serde(default)]
    pub tx_dhcp_offers: u64,
    #[serde(default)]
    pub active_tftp_transfers: usize,
    #[serde(default)]
    pub token_http_base_url: Option<String>,
}

// ==================== v0.5.0: Encrypted Vault, Three-State TOFU, Preflight, Zero-SSH Bootstrap & Fast ISO ====================

/// 结构化主机密钥突变错误前缀：`[HOSTKEY_MISMATCH]|{host}:{port}|{old_fp}|{new_fp}|{algo}`
pub const HOSTKEY_MISMATCH_PREFIX: &str = "[HOSTKEY_MISMATCH]";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultStatus {
    pub is_portable: bool,
    pub vault_exists: bool,
    pub unlocked: bool,
    pub portable_key_ready: bool,
    pub auto_lock_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KnownHostEntry {
    pub host_port: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub first_seen: String,
    pub last_seen: String,
    #[serde(default)]
    pub is_ephemeral_live: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostNicPreflight {
    pub name: String,
    pub description: String,
    pub ipv4: String,
    pub ipv6_link_local: String,
    pub mac: String,
    pub gateway: String,
    pub network_category: String,
    pub is_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostPreflightReport {
    pub is_elevated_admin: bool,
    pub webview2_version: String,
    pub portable_mode: bool,
    pub nics: Vec<HostNicPreflight>,
    pub firewall_public_active: bool,
    pub firewall_inbound_rule_present: bool,
    pub firewall_fix_cmd: String,
    pub port_conflicts: Vec<String>,
    pub warnings: Vec<String>,
}

fn default_https_port() -> u16 {
    443
}

fn default_winrm_port() -> u16 {
    5985
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsxiSoapBootstrapReq {
    pub host: String,
    #[serde(default = "default_https_port")]
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub enable_ssh: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EsxiSoapBootstrapRes {
    pub ok: bool,
    pub ssh_running: bool,
    pub restricted_free_license: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinRmBootstrapReq {
    pub host: String,
    #[serde(default = "default_winrm_port")]
    pub port: u16,
    #[serde(default)]
    pub use_https: bool,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinRmBootstrapRes {
    pub ok: bool,
    pub ssh_ready: bool,
    pub message: String,
    pub manual_script: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveIsoSlotConfig {
    #[serde(default)]
    pub root_password_sha512: Option<String>,
    #[serde(default)]
    pub root_password_plain: Option<String>,
    #[serde(default)]
    pub ssh_authorized_keys: Vec<String>,
    #[serde(default = "default_true")]
    pub passive_vlan_sniff: bool,
    #[serde(default)]
    pub vlan_allowlist: Vec<u16>,
    #[serde(default)]
    pub console_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveIsoSlotPatchReq {
    pub base_iso_path: String,
    pub output_iso_path: String,
    pub config: LiveIsoSlotConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveIsoSlotPatchRes {
    pub output_path: String,
    pub slot_offset: u64,
    pub elapsed_ms: u64,
    pub payload_sha256: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpxeHttpIsoBuildReq {
    pub output_iso_path: String,
    pub console_http_url: String,
    #[serde(default)]
    pub fallback_ipxe_script: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IpxeHttpIsoBuildRes {
    pub output_path: String,
    pub size_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateSaveResult {
    pub template: InitTemplate,
    #[serde(default)]
    pub stripped_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkRollbackConfirmRes {
    pub confirmed: bool,
    pub message: String,
}
