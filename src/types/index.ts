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
  firewall_info?: FirewallProbeInfo;
  storage_info?: StorageProbeInfo;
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
  is_live_installer?: boolean;
  discovered_vlans?: VlanScanEntry[];
  embedded_isos?: EmbeddedIsoEntry[];
  mounted_iso?: IsoInspectResult;
  product_serial?: string;
  system_uuid?: string;
  hardware_model?: string;
  boot_firmware?: string;
  primary_nic_speed_mbps?: number;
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
  vlan_id?: number;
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

export interface FirewallRuleEntry {
  id: string;
  backend: string;
  action: "ALLOW" | "DENY" | "REJECT" | "LIMIT" | string;
  protocol: string;
  port_or_service: string;
  source: string;
  direction: "IN" | "OUT" | "FWD" | string;
  zone_or_chain: string;
  comment: string;
  raw_spec: string;
  is_ssh_protected: boolean;
}

export interface ListeningPortEntry {
  protocol: string;
  bind_addr: string;
  port: number;
  process: string;
  is_loopback_only: boolean;
}

export interface FirewallProbeInfo {
  backend: string;
  active: boolean;
  enabled_on_boot: boolean;
  default_incoming: string;
  default_outgoing: string;
  default_zone: string;
  available_zones: string[];
  rules: FirewallRuleEntry[];
  listening_ports: ListeningPortEntry[];
}

export interface FirewallRuleSpec {
  action: "allow" | "deny" | "reject" | "limit";
  protocol: "tcp" | "udp" | "both" | "icmp";
  port: string;
  source: string;
  direction: "in" | "out";
  zone: string;
  comment: string;
}

export interface FirewallConfigReq {
  service_action: "keep" | "enable" | "disable";
  auto_install_if_missing: boolean;
  default_incoming_policy: "keep" | "deny" | "allow" | "reject";
  default_outgoing_policy: "keep" | "allow" | "deny";
  target_zone: string;
  add_rules: FirewallRuleSpec[];
  remove_rule_ids: string[];
}

export interface BlockDeviceEntry {
  name: string;
  path: string;
  parent_name: string;
  dev_type: "disk" | "part" | "lvm" | "crypt" | string;
  size_bytes: number;
  used_bytes?: number;
  use_percent?: number;
  fstype: string;
  uuid: string;
  label: string;
  mountpoint: string;
  fstab_mountpoint: string;
  fstab_options: string;
  model: string;
  transport: string;
  pttype: string;
  read_only: boolean;
  removable: boolean;
  is_system_protected: boolean;
  protection_reason: string;
}

export interface FstabEntryInfo {
  spec: string;
  mountpoint: string;
  fstype: string;
  options: string;
  is_system_protected: boolean;
}

export interface StorageProbeInfo {
  devices: BlockDeviceEntry[];
  fstab_entries: FstabEntryInfo[];
  available_mkfs: string[];
  has_parted: boolean;
  has_sfdisk: boolean;
}

export interface DiskPartitionSpec {
  size_percent: number;
  fstype: "ext4" | "xfs" | "btrfs" | "f2fs" | "exfat" | "vfat" | "swap" | string;
  label: string;
  mountpoint: string;
  mount_options: string;
  persist_fstab: boolean;
}

export interface StorageTaskSpec {
  op_type: "init_disk" | "mount_or_format_part" | "unmount_part";
  device_path: string;
  label_type: "gpt" | "msdos";
  partitions: DiskPartitionSpec[];
  format_before_mount: boolean;
  fstype: string;
  label: string;
  mountpoint: string;
  mount_options: string;
  persist_fstab: boolean;
  remove_from_fstab: boolean;
}

export interface StorageConfigReq {
  auto_install_tools: boolean;
  tasks: StorageTaskSpec[];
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
  enable_firewall_mgmt?: boolean;
  firewall_mgmt?: FirewallConfigReq;
  enable_storage_mgmt?: boolean;
  storage_mgmt?: StorageConfigReq;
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

export interface VlanScanEntry {
  nic: string;
  vlan_id?: number;
  interface_name: string;
  has_dhcp: boolean;
  assigned_cidr: string;
  gateway: string;
  dhcp_server: string;
  dns: string[];
  gateway_reachable: boolean;
  internet_reachable: boolean;
  latency_ms?: number;
}

export interface DiscoveredMdnsHost {
  id: string;
  instance_name: string;
  hostname: string;
  ip: string;
  ssh_port: number;
  mac: string;
  is_live_installer: boolean;
  os_hint: string;
  vlans_summary: string;
  hardware_summary: string;
  discovery_via:
    | "mdns"
    | "udp_broadcast"
    | "ipv6_l2"
    | "l2_raw_88b5"
    | "arp_sniff"
    | "lldp_sniff"
    | string;
  product_serial?: string;
  system_uuid?: string;
  hardware_model?: string;
  ipv6_link_local?: string;
  ipv4_addr?: string;
  scope_id?: number;
  local_nic_name?: string;
  mac_vendor?: string;
  ssh_banner?: string;
  switch_port_hint?: string;
  is_foreign_subnet?: boolean;
  foreign_subnet_ipv4?: string;
  vlan_tag_hint?: number;
  l2_channels?: string[];
}

export interface L2DiscoveryReport {
  hosts: DiscoveredMdnsHost[];
  npcap_available: boolean;
  npcap_version: string;
  scanned_nics: string[];
  active_engines: string[];
}

export interface L2TempIpReq {
  target_mac: string;
  target_ipv4_cidr: string;
  scope_id?: number;
  auth_password?: string;
  private_key_path?: string;
  passphrase?: string;
}

export interface OsEditionEntry {
  index: number;
  name: string;
  display_name: string;
  default_lang?: string;
}

export interface EmbeddedIsoEntry {
  name: string;
  remote_path: string;
  size_bytes: number;
}

export interface IsoInspectResult {
  file_path: string;
  file_name: string;
  size_bytes: number;
  volume_id: string;
  distro_id: string;
  distro_pretty_name: string;
  arch: string;
  installer_engine:
    | "squashfs_direct"
    | "alpine_sys"
    | "kickstart_kexec"
    | "preseed_kexec"
    | "windows_unattend"
    | "esxi_kickstart"
    | "unknown"
    | string;
  squashfs_paths: string[];
  kernel_path: string;
  initrd_path: string;
  boot_bios: boolean;
  boot_uefi: boolean;
  detail: string;
  os_family?: "linux" | "windows" | "esxi" | "unknown" | string;
  editions?: OsEditionEntry[];
}

export interface BundledLiveIsoEntry {
  flavor: "virt" | "standard" | string;
  file_name: string;
  file_path: string;
  size_bytes: number;
}

export interface BundledLiveIsosStatus {
  virt?: BundledLiveIsoEntry | null;
  standard?: BundledLiveIsoEntry | null;
  search_dirs: string[];
}

export interface LiveIsoBuildReq {
  base_source:
    | "bundled_virt"
    | "bundled_standard"
    | "mirror_virt"
    | "mirror_standard"
    | "local_file";
  mirror_id: "tuna" | "aliyun" | "ustc" | "huawei" | string;
  local_base_iso_path?: string;
  output_iso_path: string;
  root_password: string;
  inject_ssh_public_key?: string;
  private_key_path_for_pub?: string;
  passphrase?: string;
  hostname_prefix: string;
  enable_vlan_scan: boolean;
  vlan_scan_max: number;
  enable_mdns: boolean;
  bundle_offline_apks: boolean;
  embedded_payload_isos: string[];
  slim_image?: boolean;
  include_fallback_grub?: boolean;
}

export interface LiveIsoBuildProgressEvent {
  stage: string;
  percent: number;
  downloaded_bytes: number;
  total_bytes: number;
  message: string;
}

export interface LiveIsoBuildResult {
  output_iso_path: string;
  size_bytes: number;
  sha256: string;
  bundled_apks_count: number;
  embedded_isos_count: number;
  summary: string;
}

export interface TunnelIsoStatus {
  active: boolean;
  local_iso_path: string;
  iso_size_bytes: number;
  remote_nbd_port: number;
  remote_http_port: number;
  remote_mountpoint: string;
  transport_mode: "nbd" | "http_only" | string;
  inspected?: IsoInspectResult;
}

export interface BareMetalInstallReq {
  iso_source: "tunnel" | "embedded";
  local_iso_path?: string;
  embedded_iso_path?: string;
  target_disk: string;
  root_fstype: "ext4" | "xfs";
  swap_size_mb: number;
  root_size_percent: number;
  data_mountpoint: string;
  data_fstype: string;
  persist_vlan_id?: number;
  apply_init_plan: boolean;
  init_plan?: BatchInitPlan;
  auto_reboot: boolean;
  use_kexec?: boolean;
  windows_edition_index?: number;
  admin_password?: string;
  target_hostname?: string;
  enable_rdp?: boolean;
  enable_ssh_on_target?: boolean;
  inject_ssh_pubkey?: string;
  virtio_driver_dir?: string;
  bypass_win11_checks?: boolean;
  static_ip_cidr?: string;
  static_gateway?: string;
  static_dns?: string[];
  transport_prefer_http?: boolean;
}

export interface BareMetalInstallResult {
  engine_used: string;
  target_disk: string;
  reboot_triggered: boolean;
  summary: string;
}

export interface LocalNicCandidate {
  ip: string;
  label: string;
}

export interface NetbootStartReq {
  bind_ip: string;
  http_port: number;
  enable_proxy_dhcp: boolean;
  enable_mini_tftp: boolean;
  live_iso_path?: string;
}

export interface NetbootShareEntry {
  token: string;
  iso_path: string;
  file_name: string;
  os_family: string;
  distro_pretty_name: string;
  size_bytes: number;
  base_url: string;
  requests_served: number;
}

export interface NetbootClientEvent {
  timestamp: string;
  client_ip: string;
  mac: string;
  uuid: string;
  arch: string;
  stage: string;
  action_taken: string;
}

export interface NetbootStatus {
  running: boolean;
  bind_ip: string;
  http_port: number;
  proxy_dhcp_active: boolean;
  proxy_dhcp_port67: boolean;
  proxy_dhcp_port4011: boolean;
  tftp_active: boolean;
  has_ipxe_efi: boolean;
  has_undionly_kpxe: boolean;
  live_iso_path?: string;
  boot_script_url: string;
  active_shares: NetbootShareEntry[];
  provisioned_hosts: string[];
  recent_events: NetbootClientEvent[];
  warning?: string;
}
