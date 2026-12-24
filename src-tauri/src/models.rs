use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthMethod {
    Password,
    PrivateKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshConnectionConfig {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub updated_at: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchConnectItem {
    pub tab_id: String,
    pub config: SshConnectionConfig,
    #[serde(default)]
    pub target_hostname: Option<String>,
    #[serde(default)]
    pub target_static_ip: Option<String>,
    #[serde(default)]
    pub target_gateway: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetbootStartReq {
    pub bind_ip: String,
    pub http_port: u16,
    #[serde(default = "default_true")]
    pub enable_proxy_dhcp: bool,
    #[serde(default = "default_true")]
    pub enable_mini_tftp: bool,
    #[serde(default)]
    pub live_iso_path: Option<String>,
}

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
}
