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
    pub ubuntu_codename: String,
    #[serde(default)]
    pub installed_packages: Vec<String>,
    #[serde(default)]
    pub installed_pkg_count: usize,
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
