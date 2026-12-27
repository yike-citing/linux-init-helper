import type {
  EsxiInitPlan,
  HostProbeInfo,
  OsFamily,
  WindowsInitPlan,
} from "../types";

export function createDefaultWindowsPlan(
  probe?: HostProbeInfo | null,
  defaultKeyPath?: string
): WindowsInitPlan {
  const primaryNic = probe?.nics.find((n) => n.is_primary) || probe?.nics[0];
  return {
    enable_create_user: false,
    create_user: {
      username: "opsadmin",
      password: "",
      full_name: "Ops Administrator",
      groups: ["Administrators", "Remote Desktop Users"],
      password_never_expires: true,
      user_cannot_change_password: false,
    },
    enable_modify_user: false,
    modify_user: {
      old_username: "",
      new_username: "",
      set_enabled: true,
      password_never_expires: true,
      add_groups: [],
      remove_groups: [],
    },
    enable_change_pwd: false,
    change_pwd: {
      username: probe?.connected_user || "Administrator",
      new_password: "",
    },
    enable_delete_user: false,
    delete_username: "",
    enable_builtin_admin_policy: false,
    builtin_admin_action: "enable",
    builtin_admin_rename_to: "",
    builtin_admin_new_password: "",
    enable_uac_policy: false,
    uac_mode: "default",

    enable_ssh_key: false,
    ssh_key: {
      target_username: probe?.connected_user || "Administrator",
      auto_generate_key: false,
      private_key_path: defaultKeyPath,
      passphrase: "",
      generate_algorithm: "ed25519",
      generate_key_name: "id_ed25519_win_init",
      overwrite_authorized_keys: false,
      upload_private_key_to_remote: false,
      write_local_ssh_config: true,
      local_ssh_alias: probe?.hostname || "",
      disable_password_login: false,
      permit_root_login: "keep",
    },
    enable_ssh_password_policy: false,
    ssh_password_auth: "no",
    enable_ssh_default_shell: false,
    ssh_default_shell: "powershell",
    enable_rdp_config: false,
    rdp_enabled: probe?.windows_info?.rdp_enabled ?? true,
    rdp_nla_enabled: probe?.windows_info?.rdp_nla_enabled ?? true,
    rdp_port: probe?.windows_info?.rdp_port || 3389,
    enable_winrm_config: false,
    winrm_enabled: true,

    enable_computer_name: false,
    computer_name: probe?.os_family === "windows" ? probe.hostname : "",
    enable_workgroup: false,
    workgroup:
      probe?.windows_info && !probe.windows_info.is_domain_joined
        ? probe.windows_info.workgroup_or_domain || "WORKGROUP"
        : "WORKGROUP",
    auto_reboot_after_rename: false,
    renew_dhcp_hostname: false,
    enable_network_discovery: false,
    enable_ip_change: false,
    ip_config: {
      nic_name: primaryNic?.name || "auto",
      mode: primaryNic?.is_dhcp ? "dhcp" : "static",
      ipv4_cidr: primaryNic?.ipv4_cidr || "",
      gateway: primaryNic?.gateway || "",
      dns_servers:
        primaryNic?.dns?.length ? primaryNic.dns : ["223.5.5.5", "119.29.29.29"],
      rollback_timeout_secs: 60,
    },

    enable_timezone_ntp: false,
    timezone: probe?.windows_info ? probe.timezone || "China Standard Time" : "China Standard Time",
    enable_ntp: true,
    ntp_server: "ntp.aliyun.com",
    enable_power_policy: false,
    set_high_performance_plan: true,
    disable_hibernate: true,
    disable_sleep_standby: true,
    disable_nic_power_save: false,
    enable_update_policy: false,
    windows_update_policy: "no_auto_reboot",
    enable_ui_tweaks: false,
    disable_server_manager_popup: true,
    show_file_extensions: true,
    regen_ssh_host_keys: false,
    clean_temp_and_logs: false,
    enable_custom_ps_script: false,
    custom_ps_script: "",

    enable_features_mgmt: false,
    enable_features: [],
    disable_features: [],
    enable_winget_mgmt: false,
    winget_mirror: "ustc",
    install_packages: [],
    remove_packages: [],

    enable_firewall_mgmt: false,
    firewall_mgmt: {
      profile_action: "keep",
      target_profiles: ["Domain", "Private", "Public"],
      icmp_ping_action: "keep",
      add_rules: [],
      remove_rule_names: [],
      rollback_timeout_secs: 60,
    },

    install_c_drive_gb: undefined,
    enable_storage_mgmt: false,
    storage_tasks: [],
    enable_pagefile: false,
    pagefile_mode: "auto",
    pagefile_drive: "C",
    pagefile_size_mb: 4096,

    enable_scheduled_task: false,
    scheduled_task: {
      name: "win-startup-task",
      description: "Startup script deployed by LinuxInitTool",
      script_kind: "ps1",
      script_content:
        "Write-Output \"[Boot] $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')\" | Out-File -Append C:\\ProgramData\\LinuxInit\\boot.log\r\n",
      script_args: "",
      run_as_user: "SYSTEM",
      delay_sec: 0,
      run_immediately: false,
    },
  };
}

export function createDefaultEsxiPlan(
  probe?: HostProbeInfo | null,
  defaultKeyPath?: string
): EsxiInitPlan {
  const primaryNic = probe?.nics.find((n) => n.is_primary) || probe?.nics[0];
  return {
    enable_create_account: false,
    create_account: {
      username: "opsadmin",
      password: "",
      description: "ESXi Ops Admin",
      role: "Admin",
    },
    enable_change_pwd: false,
    change_pwd: {
      username: "root",
      new_password: "",
    },
    enable_change_role: false,
    change_role: {
      username: "",
      role: "ReadOnly",
    },
    enable_delete_account: false,
    delete_username: "",
    relax_password_policy: false,
    enable_lockout_policy: false,
    account_lock_failures: 5,
    account_unlock_time_sec: 900,

    enable_ssh_key: false,
    ssh_key: {
      target_username: "root",
      auto_generate_key: false,
      private_key_path: defaultKeyPath,
      passphrase: "",
      generate_algorithm: "ed25519",
      generate_key_name: "id_ed25519_esxi_init",
      overwrite_authorized_keys: false,
      upload_private_key_to_remote: false,
      write_local_ssh_config: true,
      local_ssh_alias: probe?.hostname || "",
      disable_password_login: false,
      permit_root_login: "keep",
    },
    enable_ssh_password_policy: false,
    ssh_password_auth: "no",
    enable_services_policy: false,
    ssh_service_action: "enable_on",
    shell_service_action: "keep",
    suppress_shell_warning: false,
    enable_shell_timeout: false,
    shell_timeout_sec: 900,
    enable_lockdown_policy: false,
    lockdown_mode: "keep",

    mgmt_vmnic: probe?.esxi_info?.vmnics?.[0]?.name || "vmnic0",
    enable_hostname: false,
    fqdn_hostname: probe?.os_family === "esxi" ? probe.hostname : "",
    enable_ntp: false,
    ntp_servers: probe?.esxi_info?.ntp_servers?.length
      ? probe.esxi_info.ntp_servers
      : ["ntp.aliyun.com", "pool.ntp.org"],
    enable_portgroups: false,
    add_portgroups: [],
    remove_portgroups: [],
    enable_ip_change: false,
    ip_config: {
      nic_name: primaryNic?.name || "vmk0",
      mode: primaryNic?.is_dhcp ? "dhcp" : "static",
      ipv4_cidr: primaryNic?.ipv4_cidr || "",
      gateway: primaryNic?.gateway || "",
      dns_servers: primaryNic?.dns?.length ? primaryNic.dns : ["223.5.5.5"],
      rollback_timeout_secs: 60,
    },

    enable_storage_mgmt: false,
    datastore_tasks: [],

    enable_firewall_mgmt: false,
    firewall_rulesets: [],
    rollback_timeout_secs: 60,

    enable_acceptance_level: false,
    acceptance_level: probe?.esxi_info?.acceptance_level || "PartnerSupported",
    enable_vib_ops: false,
    install_vib_path_or_url: "",
    install_vib_is_local_file: false,
    remove_vib_names: [],
    enable_local_sh: false,
    local_sh: {
      name: "esxi-boot-init",
      script_content: "echo \"[ESXi Boot] $(date)\" >> /tmp/esxi-boot.log\n",
      run_immediately: false,
    },
  };
}

export function countWindowsChecked(wp: WindowsInitPlan): number {
  return [
    wp.enable_create_user,
    wp.enable_modify_user,
    wp.enable_change_pwd,
    wp.enable_delete_user,
    wp.enable_builtin_admin_policy,
    wp.enable_uac_policy,
    wp.enable_ssh_key,
    wp.enable_ssh_password_policy,
    wp.enable_ssh_default_shell,
    wp.enable_rdp_config,
    wp.enable_winrm_config,
    wp.enable_computer_name,
    wp.enable_workgroup,
    wp.renew_dhcp_hostname,
    wp.enable_network_discovery,
    wp.enable_ip_change,
    wp.enable_timezone_ntp,
    wp.enable_power_policy,
    wp.enable_update_policy,
    wp.enable_ui_tweaks,
    wp.regen_ssh_host_keys,
    wp.clean_temp_and_logs,
    wp.enable_custom_ps_script,
    wp.enable_features_mgmt &&
      (wp.enable_features.length > 0 || wp.disable_features.length > 0),
    wp.enable_winget_mgmt &&
      (wp.winget_mirror !== "keep" ||
        wp.install_packages.length > 0 ||
        wp.remove_packages.length > 0),
    wp.enable_firewall_mgmt,
    wp.enable_storage_mgmt && wp.storage_tasks.length > 0,
    wp.enable_pagefile,
    wp.enable_scheduled_task,
    wp.install_c_drive_gb !== undefined && wp.install_c_drive_gb >= 20,
  ].filter(Boolean).length;
}

export function countEsxiChecked(ep: EsxiInitPlan): number {
  return [
    ep.enable_create_account,
    ep.enable_change_pwd,
    ep.enable_change_role,
    ep.enable_delete_account,
    ep.relax_password_policy,
    ep.enable_lockout_policy,
    ep.enable_ssh_key,
    ep.enable_ssh_password_policy,
    ep.enable_services_policy,
    ep.suppress_shell_warning,
    ep.enable_shell_timeout,
    ep.enable_lockdown_policy,
    ep.enable_hostname,
    ep.enable_ntp,
    ep.enable_portgroups &&
      (ep.add_portgroups.length > 0 || ep.remove_portgroups.length > 0),
    ep.enable_ip_change,
    ep.enable_storage_mgmt && ep.datastore_tasks.length > 0,
    ep.enable_firewall_mgmt && ep.firewall_rulesets.length > 0,
    ep.enable_acceptance_level,
    ep.enable_vib_ops,
    ep.enable_local_sh,
  ].filter(Boolean).length;
}

export function osFamilyLabel(f?: OsFamily | string): string {
  if (f === "windows") return "Windows";
  if (f === "esxi") return "VMware ESXi";
  return "Linux";
}
