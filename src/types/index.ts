export type SshAuthMethod = "password" | "private_key";

export interface SshConnectionConfig {
  host: string;
  port: number;
  username: string;
  auth_method: SshAuthMethod;
  password?: string;
  private_key_path?: string;
  passphrase?: string;
  sudo_password?: string;
}

export interface SavedHostProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  auth_method: SshAuthMethod;
  private_key_path?: string;
  remember_secret: boolean;
  last_connected_at: string;
}

export type DistroFamily =
  | "debian"
  | "rhel"
  | "suse"
  | "arch"
  | "alpine"
  | "gentoo"
  | "void"
  | "slackware"
  | "solus"
  | "nix_os"
  | "clear_linux"
  | "open_wrt"
  | "embedded"
  | "other";
export type NetworkManagerKind =
  | "netplan"
  | "nmcli"
  | "wicked"
  | "systemd_networkd"
  | "interfaces"
  | "dhcpcd"
  | "ifcfg"
  | "netifrc"
  | "netctl"
  | "rc_inet1"
  | "connman"
  | "uci"
  | "unknown";

export interface RemotePackageEntry {
  name: string;
  version: string;
  installed: boolean;
  description?: string;
}

export interface NicInfo {
  name: string;
  mac: string;
  state: string;
  ipv4_cidr: string;
  gateway: string;
  dns: string[];
  connection_name: string;
  is_primary: boolean;
  is_dhcp: boolean;
}

export interface SystemUserInfo {
  username: string;
  uid: number;
  gid: number;
  primary_group: string;
  groups: string[];
  home: string;
  shell: string;
  is_sudoer: boolean;
  locked: boolean;
  is_current_login: boolean;
}

export interface HostProbeInfo {
  connected_host: string;
  connected_port: number;
  connected_user: string;
  is_root: boolean;
  can_sudo: boolean;
  os_id: string;
  os_pretty_name: string;
  version_id: string;
  version_codename: string;
  is_armbian: boolean;
  is_raspbian: boolean;
  distro_family: DistroFamily;
  arch: string;
  kernel: string;
  hostname: string;
  machine_id: string;
  timezone: string;
  system_time: string;
  uptime: string;
  memory_summary: string;
  swap_total_mb: number;
  network_manager: NetworkManagerKind;
  nics: NicInfo[];
  ssh_port: number;
  ssh_password_auth: boolean;
  ssh_pubkey_auth: boolean;
  ssh_permit_root: string;
  mdns_installed: boolean;
  mdns_active: boolean;
  firewall_type: string;
  firewall_active: boolean;
  selinux_mode: string;
  current_mirror_summary: string;
  users: SystemUserInfo[];
  soc_vendor?: string;
  board_model?: string;
  soc_temp_c?: number;
  pkg_manager?: string;
  init_system?: string;
  ssh_server?: string;
  is_busybox?: boolean;
  is_jetson?: boolean;
  is_openwrt?: boolean;
  rootfs_readonly?: boolean;
  root_disk_type?: string;
  time_sync_svc?: string;
  privilege_tool?: string;
  sshd_has_include_dir?: boolean;
  netplan_renderer?: string;
  apt_deb822?: boolean;
  resolved_active?: boolean;
  boot_info?: BootOrchestrationProbe;
  ubuntu_codename?: string;
  installed_packages?: string[];
  installed_pkg_count?: number;
}

export interface BootUnitItem {
  kind: "target" | "managed" | "custom_service" | "service" | "rc_local" | "local_d" | string;
  name: string;
  stage_or_priority: string;
  enabled: boolean;
  detail: string;
}

export interface BootOrchestrationProbe {
  init_system: string;
  default_target: string;
  rc_local_status: string;
  available_targets: string[];
  items: BootUnitItem[];
}

export interface LocalScriptReadResult {
  file_path: string;
  file_name: string;
  suggested_service_name: string;
  content_lf: string;
  had_crlf: boolean;
  line_count: number;
}

export interface BootScriptConfigReq {
  name: string;
  description: string;
  local_script_path?: string;
  script_content: string;
  remote_script_path: string;
  script_args: string;
  run_user: string;
  working_dir?: string;
  run_type: "oneshot" | "daemon";
  timing_mode: "immediate" | "after_dep_delay" | "on_boot_timer";
  delay_sec: number;
  install_target: string;
  sysv_priority: number;
  after_units: string[];
  before_units: string[];
  timeout_sec: number;
  run_immediately: boolean;
}

export interface UserCreateReq {
  username: string;
  password: string;
  shell: string;
  create_home: boolean;
  grant_sudo: boolean;
  nopasswd_sudo: boolean;
}

export interface UserPasswordReq {
  username: string;
  new_password: string;
}

export interface UserModifyReq {
  old_username: string;
  new_username: string;
  move_home: boolean;
  rename_group: boolean;
  shell?: string;
  grant_sudo?: boolean;
  nopasswd_sudo?: boolean;
}

export interface UserDeleteReq {
  username: string;
  remove_home: boolean;
}

export interface LocalKeyFileCandidate {
  name: string;
  path: string;
  key_type: string;
  has_matching_pub: boolean;
}

export interface LocalKeyInspectResult {
  private_key_path: string;
  public_key_openssh: string;
  algorithm: string;
  fingerprint_sha256: string;
  is_encrypted: boolean;
}

export interface SshKeySetupReq {
  target_username: string;
  auto_generate_key: boolean;
  private_key_path?: string;
  passphrase?: string;
  generate_algorithm: string;
  generate_key_name?: string;
  overwrite_authorized_keys: boolean;
  upload_private_key_to_remote: boolean;
  write_local_ssh_config: boolean;
  local_ssh_alias?: string;
  disable_password_login: boolean;
  permit_root_login: string;
}

export interface SshKeySetupResult {
  private_key_path: string;
  public_key_openssh: string;
  verified_key_login: boolean;
  password_login_disabled: boolean;
  message: string;
}

export interface MirrorCandidate {
  id: string;
  name: string;
  base_domain: string;
  description: string;
}

export interface MirrorLatencyResult {
  id: string;
  name: string;
  reachable: boolean;
  latency_ms?: number;
  detail: string;
}

export interface MirrorSwitchReq {
  mirror_id: string;
  custom_base_url?: string;
  use_https: boolean;
  configure_epel: boolean;
  refresh_cache: boolean;
}

export interface IpConfigReq {
  nic_name: string;
  connection_name?: string;
  mode: "static" | "dhcp";
  ipv4_cidr?: string;
  gateway?: string;
  dns_servers: string[];
}

export interface HostnameConfigReq {
  new_hostname: string;
  update_hosts_file: boolean;
  sync_dhcp_hostname?: boolean;
}

export interface MdnsConfigReq {
  enable: boolean;
  publish_ssh_service: boolean;
  open_firewall: boolean;
  enable_ipv6: boolean;
}

export interface CloneDedupReq {
  reset_machine_id: boolean;
  regenerate_ssh_host_keys: boolean;
  clean_history_and_logs: boolean;
  expand_rootfs?: boolean;
}

export interface BaselineConfigReq {
  timezone?: string;
  enable_ntp: boolean;
  ntp_server?: string;
  packages: string[];
  remove_packages?: string[];
  purge_package_configs?: boolean;
  disable_firewall: boolean;
  firewall_allow_ports: string[];
  selinux_target: string;
  swap_action: string;
  swap_size_mb: number;
  optimize_limits_nofile: boolean;
  enable_bbr: boolean;
  enable_ipv4_forward: boolean;
  disable_sleep_suspend: boolean;
  limit_journal_size?: boolean;
  cpu_governor?: string;
  custom_post_script?: string;
}

export interface BatchInitPlan {
  enable_clone_dedup: boolean;
  clone_dedup?: CloneDedupReq;
  enable_mirror: boolean;
  mirror?: MirrorSwitchReq;
  enable_baseline: boolean;
  baseline?: BaselineConfigReq;
  enable_create_user: boolean;
  create_user?: UserCreateReq;
  enable_change_root_pwd: boolean;
  root_new_password?: string;
  enable_change_user_pwd?: boolean;
  change_user_pwd?: UserPasswordReq;
  enable_modify_user?: boolean;
  modify_user?: UserModifyReq;
  enable_delete_user?: boolean;
  delete_user?: UserDeleteReq;
  enable_ssh_key: boolean;
  ssh_key?: SshKeySetupReq;
  enable_sshd_policy_only?: boolean;
  sshd_password_auth?: string;
  sshd_permit_root?: string;
  enable_hostname: boolean;
  hostname?: HostnameConfigReq;
  enable_mdns: boolean;
  mdns?: MdnsConfigReq;
  enable_ip_change: boolean;
  ip_config?: IpConfigReq;
  enable_boot_script?: boolean;
  boot_script?: BootScriptConfigReq;
}

export interface InitTemplate {
  id: string;
  name: string;
  description: string;
  updated_at: string;
  plan: BatchInitPlan;
}

export interface DryRunStepPreview {
  order: number;
  stage: string;
  title: string;
  risk_note?: string;
  commands: string[];
}

export interface BatchExecutionResult {
  completed_steps: number;
  total_steps: number;
  new_target_ip?: string;
  new_hostname?: string;
  generated_key_path?: string;
  summary: string;
}

export interface LogEventPayload {
  timestamp: string;
  level: string;
  step: string;
  message: string;
}

export interface StepProgressPayload {
  current: number;
  total: number;
  title: string;
  status: "running" | "done" | "error";
  new_target_ip?: string;
}

export interface BatchHostItem {
  id: string;
  remark?: string;
  host: string;
  port: number;
  username: string;
  auth_method: SshAuthMethod;
  password?: string;
  private_key_path?: string;
  passphrase?: string;
  sudo_password?: string;
  target_hostname?: string;
  target_static_ip?: string;
  target_gateway?: string;
}

export interface MultiHostBatchReq {
  hosts: BatchHostItem[];
  plan: BatchInitPlan;
  concurrency: number;
  continue_on_error: boolean;
}

export interface BatchHostPingResult {
  id: string;
  host: string;
  port: number;
  reachable: boolean;
  latency_ms?: number;
  ssh_banner: string;
}

export interface BatchHostStatusEvent {
  id: string;
  host: string;
  status: "queued" | "probing" | "running" | "success" | "failed" | "cancelled";
  current_step: number;
  total_steps: number;
  step_title: string;
  detected_os?: string;
  detected_soc?: string;
  final_ip?: string;
  final_hostname?: string;
  duration_ms: number;
  error?: string;
}

export interface BatchHostLogEvent {
  id: string;
  host: string;
  timestamp: string;
  level: string;
  step: string;
  message: string;
}

export interface MultiHostBatchSummary {
  total: number;
  succeeded: number;
  failed: number;
  cancelled: number;
  duration_ms: number;
  results: BatchHostStatusEvent[];
}

export interface TabLogEventPayload {
  tab_id: string;
  timestamp: string;
  level: string;
  step: string;
  message: string;
}

export interface TabProgressEventPayload {
  tab_id: string;
  current: number;
  total: number;
  title: string;
  status: string;
  new_target_ip?: string;
}

export interface BatchConnectItem {
  tab_id: string;
  config: SshConnectionConfig;
  target_hostname?: string;
  target_static_ip?: string;
  target_gateway?: string;
}

export interface BatchConnectResult {
  tab_id: string;
  host: string;
  ok: boolean;
  probe?: HostProbeInfo;
  error?: string;
}

export interface MultiTabExecItem {
  tab_id: string;
  plan: BatchInitPlan;
}

export interface MultiTabBatchReq {
  items: MultiTabExecItem[];
  concurrency: number;
  continue_on_error: boolean;
}
