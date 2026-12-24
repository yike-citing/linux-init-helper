import type {
  BatchInitPlan,
  EsxiInitPlan,
  FirewallRuleSpec,
  HostProbeInfo,
  LogEventPayload,
  OsFamily,
  SshConnectionConfig,
  StepProgressPayload,
  StorageTaskSpec,
  WindowsInitPlan,
} from "../types";
import {
  countEsxiChecked,
  countWindowsChecked,
  createDefaultEsxiPlan,
  createDefaultWindowsPlan,
} from "./multiOsForm";

export interface PackageCatalogItem {
  name: string;
  category: "ops" | "bloat";
  desc: string;
  recommendRemove?: boolean;
}

export const PACKAGE_CATALOG: PackageCatalogItem[] = [
  // 推荐运维工具
  { name: "vim", category: "ops", desc: "增强型终端文本编辑器" },
  { name: "curl", category: "ops", desc: "HTTP/HTTPS 命令行传输工具" },
  { name: "wget", category: "ops", desc: "常用断点续传下载工具" },
  { name: "git", category: "ops", desc: "分布式版本控制客户端" },
  { name: "htop", category: "ops", desc: "交互式 CPU/内存进程监控" },
  { name: "tmux", category: "ops", desc: "终端会话复用防 SSH 断线丢失" },
  { name: "net-tools", category: "ops", desc: "经典 ifconfig / netstat / route" },
  { name: "dnsutils", category: "ops", desc: "dig / nslookup 域名诊断工具" },
  { name: "lsof", category: "ops", desc: "端口与文件句柄占用排查" },
  { name: "unzip", category: "ops", desc: "ZIP 压缩包解压工具" },
  { name: "jq", category: "ops", desc: "JSON 命令行解析与过滤" },
  { name: "ca-certificates", category: "ops", desc: "系统 HTTPS/TLS 根证书库" },
  { name: "bash-completion", category: "ops", desc: "Shell 命令自动补全扩展" },
  { name: "rsync", category: "ops", desc: "增量文件同步与传输工具" },
  { name: "tree", category: "ops", desc: "目录树结构可视化查看" },
  { name: "tcpdump", category: "ops", desc: "网络抓包分析排障工具" },
  { name: "strace", category: "ops", desc: "进程系统调用调试追踪" },
  { name: "sysstat", category: "ops", desc: "iostat / sar / mpstat 性能监测" },
  { name: "iotop", category: "ops", desc: "实时磁盘 I/O 读写监控" },
  { name: "ncdu", category: "ops", desc: "交互式磁盘空间占用分析" },
  // 常见预装/多余/冲突组件（常用于一键卸载清理）
  { name: "ModemManager", category: "bloat", desc: "蜂窝调制解调器守护（串口开发板常冲突）", recommendRemove: true },
  { name: "snapd", category: "bloat", desc: "Ubuntu Snap 容器包守护进程", recommendRemove: true },
  { name: "unattended-upgrades", category: "bloat", desc: "自动后台静默升级（易抢占 apt 锁）", recommendRemove: true },
  { name: "cloud-init", category: "bloat", desc: "云主机初始化代理（固定环境可卸载）", recommendRemove: true },
  { name: "cups", category: "bloat", desc: "本地打印服务组件", recommendRemove: true },
  { name: "bluez", category: "bloat", desc: "蓝牙协议栈与服务", recommendRemove: true },
  { name: "postfix", category: "bloat", desc: "本地 SMTP 邮件传输代理", recommendRemove: true },
  { name: "apport", category: "bloat", desc: "Ubuntu 崩溃报告收集器", recommendRemove: true },
  { name: "cockpit", category: "bloat", desc: "Web 运维控制台（9090 端口）" },
  { name: "telnet", category: "bloat", desc: "明文 Telnet 客户端工具" },
  { name: "nano", category: "ops", desc: "轻量级简易文本编辑器" },
];

export const COMMON_PACKAGE_OPTIONS = PACKAGE_CATALOG.filter(
  (item) => item.category === "ops"
).map((item) => ({
  label: `${item.name} (${item.desc})`,
  value: item.name,
}));

export function resolveDisplayPkgName(
  canonical: string,
  probe?: HostProbeInfo | null
): string {
  const family = probe?.distro_family;
  if (!family) return canonical;
  switch (family) {
    case "debian":
      if (canonical === "ModemManager") return "modemmanager";
      return canonical;
    case "rhel":
      if (canonical === "dnsutils") return "bind-utils";
      return canonical;
    case "suse":
      if (canonical === "dnsutils") return "bind-utils";
      if (canonical === "net-tools") return "net-tools-deprecated";
      return canonical;
    case "arch":
      if (canonical === "dnsutils") return "bind";
      if (canonical === "ModemManager") return "modemmanager";
      return canonical;
    case "alpine":
      if (canonical === "dnsutils") return "bind-tools";
      return canonical;
    case "open_wrt":
      if (canonical === "dnsutils") return "bind-dig";
      return canonical;
    case "gentoo":
      if (canonical === "dnsutils") return "net-dns/bind-tools";
      return canonical;
    case "void":
      if (canonical === "dnsutils") return "bind-utils";
      return canonical;
    default:
      return canonical;
  }
}

export interface HostFormState {
  // ===== 容器 1: 用户、密码与权限 =====
  checkCreateUser: boolean;
  createUsername: string;
  createPassword: string;
  createShell: string;
  createHome: boolean;
  createGrantSudo: boolean;
  createNopasswdSudo: boolean;

  checkChangePwd: boolean;
  changePwdUsername: string;
  changePwdNew: string;

  checkModifyUser: boolean;
  modifyOldUsername: string;
  modifyNewUsername: string;
  modifyMoveHome: boolean;
  modifyRenameGroup: boolean;
  modifyShell: string;
  modifyGrantSudo: boolean;
  modifyNopasswdSudo: boolean;

  checkDeleteUser: boolean;
  deleteUsername: string;
  deleteRemoveHome: boolean;

  // ===== 容器 2: SSH 私钥免密与登录加固 =====
  checkSshKey: boolean;
  sshTargetUsername: string;
  sshAutoGenerateKey: boolean;
  sshPrivateKeyPath?: string;
  sshPassphrase: string;
  sshGenerateAlgorithm: string;
  sshGenerateKeyName: string;
  sshOverwriteAuthKeys: boolean;
  sshUploadPrivateKeyToRemote: boolean;
  sshWriteLocalConfig: boolean;
  sshLocalAlias: string;

  checkSshPasswordAuth: boolean;
  passwordAuthAction: "no" | "yes";

  checkPermitRoot: boolean;
  permitRootLogin: "prohibit-password" | "yes" | "no";

  // ===== 容器 3: 一键换源 =====
  checkMirror: boolean;
  mirrorId: string;
  mirrorCustomUrl: string;
  mirrorUseHttps: boolean;
  mirrorConfigureEpel: boolean;
  mirrorRefreshCache: boolean;

  // ===== 容器 4: 网络 IP / 主机名 / mDNS =====
  checkHostname: boolean;
  newHostname: string;
  updateHostsFile: boolean;
  syncDhcpHostname: boolean;

  checkMdns: boolean;
  mdnsEnable: boolean;
  mdnsPublishSsh: boolean;
  mdnsOpenFirewall: boolean;
  mdnsEnableIpv6: boolean;

  checkIpConfig: boolean;
  ipNicName: string;
  ipConnectionName?: string;
  ipMode: "static" | "dhcp";
  ipCidr: string;
  ipGateway: string;
  ipDnsText: string;
  ipVlanId?: number;

  // ===== 容器 5: 克隆去重与 ARM SoC 专项 =====
  checkResetMachineId: boolean;
  checkRegenSshHostKeys: boolean;
  checkCleanCloneLogs: boolean;
  checkExpandRootfs: boolean;
  checkLimitJournal: boolean;
  checkCpuGovernor: boolean;
  cpuGovernor: "performance" | "schedutil" | "ondemand";

  // ===== 容器 6: 系统基础环境、安全策略与后置脚本 =====
  checkTimezoneNtp: boolean;
  timezone: string;
  enableNtp: boolean;
  ntpServer: string;

  checkPackages: boolean;
  packages: string[];
  removePackages: string[];
  purgePackageConfigs: boolean;
  customPackageRows: string[];

  checkFirewall: boolean;
  disableFirewall: boolean;
  firewallAllowPortsText: string;

  // ===== 容器 8: 独立可视化防火墙管理工具 =====
  checkFirewallMgmt: boolean;
  fwServiceAction: "keep" | "enable" | "disable";
  fwAutoInstall: boolean;
  fwDefaultIncoming: "keep" | "deny" | "allow" | "reject";
  fwDefaultOutgoing: "keep" | "allow" | "deny";
  fwTargetZone: string;
  fwAddRules: FirewallRuleSpec[];
  fwRemoveRuleIds: string[];

  // ===== 容器 9: 硬盘分区、格式化与挂载点管理 =====
  checkStorageMgmt: boolean;
  storageAutoInstallTools: boolean;
  storageTasks: StorageTaskSpec[];

  checkSelinux: boolean;
  selinuxTarget: "permissive" | "disabled";

  checkSwap: boolean;
  swapAction: "create" | "disable";
  swapSizeMb: number;

  checkKernelSleep: boolean;
  optimizeLimitsNofile: boolean;
  disableSleepSuspend: boolean;
  enableBbr: boolean;
  enableIpv4Forward: boolean;

  checkCustomScript: boolean;
  customPostScript: string;

  // ===== 容器 7: 开机自启脚本部署与启动编排 =====
  checkBootScript: boolean;
  bootName: string;
  bootDescription: string;
  bootLocalScriptPath?: string;
  bootLocalHadCrlf?: boolean;
  bootScriptContent: string;
  bootRemotePath: string;
  bootArgs: string;
  bootRunUser: string;
  bootWorkingDir: string;
  bootRunType: "oneshot" | "daemon";
  bootTimingMode: "immediate" | "after_dep_delay" | "on_boot_timer";
  bootDelaySec: number;
  bootInstallTarget: string;
  bootSysvPriority: number;
  bootAfterUnits: string[];
  bootBeforeUnits: string[];
  bootTimeoutSec: number;
  bootRunImmediately: boolean;

  // ===== 多系统专属初始化表单 =====
  win: WindowsInitPlan;
  esxi: EsxiInitPlan;
}

export interface HostTabState {
  id: string;
  conn: SshConnectionConfig;
  probe: HostProbeInfo | null;
  connecting: boolean;
  connectError: string | null;
  execStatus: "idle" | "running" | "success" | "error";
  progress: StepProgressPayload | null;
  logs: LogEventPayload[];
  form: HostFormState;
}

export function createDefaultFormState(
  probe: HostProbeInfo | null,
  defaultKeyPath?: string
): HostFormState {
  const primaryNic = probe?.nics.find((n) => n.is_primary) || probe?.nics[0];
  const nonRootUser = probe?.users.find(
    (u) => u.uid >= 1000 && u.uid < 65534
  )?.username;

  return {
    // 容器 1
    checkCreateUser: false,
    createUsername: "ops",
    createPassword: "",
    createShell: "/bin/bash",
    createHome: true,
    createGrantSudo: true,
    createNopasswdSudo: false,

    checkChangePwd: false,
    changePwdUsername: probe?.connected_user || "root",
    changePwdNew: "",

    checkModifyUser: false,
    modifyOldUsername: nonRootUser || "",
    modifyNewUsername: "",
    modifyMoveHome: true,
    modifyRenameGroup: true,
    modifyShell: "/bin/bash",
    modifyGrantSudo: true,
    modifyNopasswdSudo: false,

    checkDeleteUser: false,
    deleteUsername: nonRootUser || "",
    deleteRemoveHome: true,

    // 容器 2
    checkSshKey: false,
    sshTargetUsername: probe?.connected_user || "root",
    sshAutoGenerateKey: false, // 私钥优先选择
    sshPrivateKeyPath: defaultKeyPath,
    sshPassphrase: "",
    sshGenerateAlgorithm: "ed25519",
    sshGenerateKeyName: "id_ed25519_linux_init",
    sshOverwriteAuthKeys: false,
    sshUploadPrivateKeyToRemote: false,
    sshWriteLocalConfig: true,
    sshLocalAlias: probe?.hostname || "",

    checkSshPasswordAuth: false,
    passwordAuthAction: "no",

    checkPermitRoot: false,
    permitRootLogin: "prohibit-password",

    // 容器 3
    checkMirror: false,
    mirrorId: "tuna",
    mirrorCustomUrl: "",
    mirrorUseHttps: true,
    mirrorConfigureEpel: true,
    mirrorRefreshCache: true,

    // 容器 4
    checkHostname: false,
    newHostname: probe?.hostname || "",
    updateHostsFile: true,
    syncDhcpHostname: true,

    checkMdns: false,
    mdnsEnable: true,
    mdnsPublishSsh: true,
    mdnsOpenFirewall: true,
    mdnsEnableIpv6: false,

    checkIpConfig: false,
    ipNicName: primaryNic?.name || "auto",
    ipConnectionName: primaryNic?.connection_name || undefined,
    ipMode: primaryNic?.is_dhcp ? "dhcp" : "static",
    ipCidr: primaryNic?.ipv4_cidr || "",
    ipGateway: primaryNic?.gateway || "",
    ipDnsText:
      primaryNic && primaryNic.dns.length > 0
        ? primaryNic.dns.join(", ")
        : "223.5.5.5, 119.29.29.29",
    ipVlanId: undefined,

    // 容器 5
    checkResetMachineId: false,
    checkRegenSshHostKeys: false,
    checkCleanCloneLogs: false,
    checkExpandRootfs: false,
    checkLimitJournal: false,
    checkCpuGovernor: false,
    cpuGovernor: "performance",

    // 容器 6
    checkTimezoneNtp: false,
    timezone: "Asia/Shanghai",
    enableNtp: true,
    ntpServer: "ntp.aliyun.com",

    checkPackages: false,
    packages: [
      "vim",
      "curl",
      "wget",
      "git",
      "htop",
      "net-tools",
      "lsof",
      "ca-certificates",
    ],
    removePackages: [],
    purgePackageConfigs: true,
    customPackageRows: [],

    checkFirewall: false,
    disableFirewall: false,
    firewallAllowPortsText: "",

    checkFirewallMgmt: false,
    fwServiceAction: "keep",
    fwAutoInstall: true,
    fwDefaultIncoming: "keep",
    fwDefaultOutgoing: "keep",
    fwTargetZone: probe?.firewall_info?.default_zone || "",
    fwAddRules: [],
    fwRemoveRuleIds: [],

    checkStorageMgmt: false,
    storageAutoInstallTools: true,
    storageTasks: [],

    checkSelinux: false,
    selinuxTarget: "permissive",

    checkSwap: false,
    swapAction: "create",
    swapSizeMb: 2048,

    checkKernelSleep: false,
    optimizeLimitsNofile: true,
    disableSleepSuspend: true,
    enableBbr: false,
    enableIpv4Forward: false,

    checkCustomScript: false,
    customPostScript: "",

    // 容器 7
    checkBootScript: false,
    bootName: "app-startup",
    bootDescription: "Custom startup script deployed by LinuxInitTool",
    bootLocalScriptPath: undefined,
    bootLocalHadCrlf: false,
    bootScriptContent:
      "#!/bin/sh\necho \"[boot] started at $(date '+%F %T')\" >> /var/log/app-startup.log\n",
    bootRemotePath:
      probe?.init_system === "procd"
        ? "/etc/init-scripts/app-startup.sh"
        : "/usr/local/bin/app-startup.sh",
    bootArgs: "",
    bootRunUser: "root",
    bootWorkingDir: "",
    bootRunType: "oneshot",
    bootTimingMode: "immediate",
    bootDelaySec: 15,
    bootInstallTarget:
      probe?.boot_info?.default_target ||
      (probe?.init_system === "openrc"
        ? "default"
        : probe?.init_system === "procd"
          ? "/etc/rc.d"
          : "multi-user.target"),
    bootSysvPriority: 95,
    bootAfterUnits:
      probe?.init_system === "openrc"
        ? ["net"]
        : ["network-online.target"],
    bootBeforeUnits: [],
    bootTimeoutSec: 60,
    bootRunImmediately: false,

    win: createDefaultWindowsPlan(probe, defaultKeyPath),
    esxi: createDefaultEsxiPlan(probe, defaultKeyPath),
  };
}

export function applyProbeDefaultsToForm(
  prev: HostFormState,
  probe: HostProbeInfo,
  defaultKeyPath?: string
): HostFormState {
  const primaryNic = probe.nics.find((n) => n.is_primary) || probe.nics[0];
  const nonRootUser = probe.users.find(
    (u) => u.uid >= 1000 && u.uid < 65534
  )?.username;
  return {
    ...prev,
    changePwdUsername: prev.changePwdUsername || probe.connected_user,
    modifyOldUsername: prev.modifyOldUsername || nonRootUser || "",
    deleteUsername: prev.deleteUsername || nonRootUser || "",
    sshTargetUsername: prev.sshTargetUsername || probe.connected_user,
    sshPrivateKeyPath: prev.sshPrivateKeyPath || defaultKeyPath,
    sshLocalAlias: prev.sshLocalAlias || probe.hostname,
    newHostname: prev.newHostname || probe.hostname,
    ipNicName:
      prev.ipNicName && prev.ipNicName !== "auto"
        ? prev.ipNicName
        : primaryNic?.name || "auto",
    ipConnectionName: prev.ipConnectionName || primaryNic?.connection_name,
    ipCidr: prev.ipCidr || primaryNic?.ipv4_cidr || "",
    ipGateway: prev.ipGateway || primaryNic?.gateway || "",
    ipDnsText:
      prev.ipDnsText ||
      (primaryNic && primaryNic.dns.length > 0
        ? primaryNic.dns.join(", ")
        : "223.5.5.5, 119.29.29.29"),
    bootInstallTarget:
      prev.bootInstallTarget ||
      probe.boot_info?.default_target ||
      (probe.init_system === "openrc" ? "default" : "multi-user.target"),
    bootRemotePath:
      prev.bootRemotePath ||
      (probe.init_system === "procd"
        ? "/etc/init-scripts/app-startup.sh"
        : "/usr/local/bin/app-startup.sh"),
    fwTargetZone: prev.fwTargetZone || probe.firewall_info?.default_zone || "",
    win:
      probe.os_family === "windows"
        ? {
            ...prev.win,
            computer_name: prev.win.computer_name || probe.hostname,
            workgroup:
              probe.windows_info && !probe.windows_info.is_domain_joined
                ? probe.windows_info.workgroup_or_domain || "WORKGROUP"
                : prev.win.workgroup,
            rdp_enabled: probe.windows_info?.rdp_enabled ?? prev.win.rdp_enabled,
            rdp_port: probe.windows_info?.rdp_port || prev.win.rdp_port,
            rdp_nla_enabled: probe.windows_info?.rdp_nla_enabled ?? prev.win.rdp_nla_enabled,
            timezone: probe.timezone || prev.win.timezone,
            change_pwd: {
              username: prev.win.change_pwd?.username || probe.connected_user,
              new_password: prev.win.change_pwd?.new_password || "",
            },
            ssh_key: prev.win.ssh_key
              ? {
                  ...prev.win.ssh_key,
                  target_username: prev.win.ssh_key.target_username || probe.connected_user,
                  private_key_path: prev.win.ssh_key.private_key_path || defaultKeyPath,
                }
              : prev.win.ssh_key,
          }
        : prev.win,
    esxi:
      probe.os_family === "esxi"
        ? {
            ...prev.esxi,
            fqdn_hostname: prev.esxi.fqdn_hostname || probe.hostname,
            mgmt_vmnic: probe.esxi_info?.vmnics?.[0]?.name || prev.esxi.mgmt_vmnic,
            acceptance_level: probe.esxi_info?.acceptance_level || prev.esxi.acceptance_level,
          }
        : prev.esxi,
  };
}

export function applyTemplateToFormState(
  plan: BatchInitPlan,
  current: HostFormState,
  probe: HostProbeInfo | null
): HostFormState {
  if (plan.target_os_family === "windows" && plan.windows_plan) {
    return {
      ...current,
      win: { ...current.win, ...structuredClone(plan.windows_plan) },
    };
  }
  if (plan.target_os_family === "esxi" && plan.esxi_plan) {
    return {
      ...current,
      esxi: { ...current.esxi, ...structuredClone(plan.esxi_plan) },
    };
  }
  const next: HostFormState = { ...current };

  // 容器 1
  next.checkCreateUser = !!plan.enable_create_user;
  if (plan.create_user) {
    next.createUsername = plan.create_user.username;
    next.createPassword = plan.create_user.password;
    next.createShell = plan.create_user.shell || "/bin/bash";
    next.createHome = plan.create_user.create_home;
    next.createGrantSudo = plan.create_user.grant_sudo;
    next.createNopasswdSudo = plan.create_user.nopasswd_sudo;
  }
  next.checkModifyUser = !!plan.enable_modify_user;
  if (plan.modify_user) {
    next.modifyOldUsername = plan.modify_user.old_username;
    next.modifyNewUsername = plan.modify_user.new_username;
    next.modifyMoveHome = plan.modify_user.move_home;
    next.modifyRenameGroup = plan.modify_user.rename_group;
  }
  next.checkChangePwd =
    !!plan.enable_change_user_pwd || !!plan.enable_change_root_pwd;
  if (plan.change_user_pwd) {
    next.changePwdUsername = plan.change_user_pwd.username;
    next.changePwdNew = plan.change_user_pwd.new_password;
  } else if (plan.enable_change_root_pwd) {
    next.changePwdUsername = "root";
    next.changePwdNew = plan.root_new_password || "";
  }
  next.checkDeleteUser = !!plan.enable_delete_user;
  if (plan.delete_user) {
    next.deleteUsername = plan.delete_user.username;
    next.deleteRemoveHome = plan.delete_user.remove_home;
  }

  // 容器 2
  next.checkSshKey = !!plan.enable_ssh_key;
  if (plan.ssh_key) {
    next.sshTargetUsername =
      plan.ssh_key.target_username || probe?.connected_user || current.sshTargetUsername;
    next.sshAutoGenerateKey = plan.ssh_key.auto_generate_key;
    if (plan.ssh_key.private_key_path) {
      next.sshPrivateKeyPath = plan.ssh_key.private_key_path;
    }
    next.sshGenerateAlgorithm = plan.ssh_key.generate_algorithm || "ed25519";
    next.sshGenerateKeyName =
      plan.ssh_key.generate_key_name || "id_ed25519_linux_init";
    next.sshOverwriteAuthKeys = plan.ssh_key.overwrite_authorized_keys;
    next.sshUploadPrivateKeyToRemote = plan.ssh_key.upload_private_key_to_remote;
    next.sshWriteLocalConfig = plan.ssh_key.write_local_ssh_config;
    if (plan.ssh_key.disable_password_login) {
      next.checkSshPasswordAuth = true;
      next.passwordAuthAction = "no";
    } else {
      next.checkSshPasswordAuth = false;
    }
    if (
      plan.ssh_key.permit_root_login === "prohibit-password" ||
      plan.ssh_key.permit_root_login === "yes" ||
      plan.ssh_key.permit_root_login === "no"
    ) {
      next.checkPermitRoot = true;
      next.permitRootLogin = plan.ssh_key.permit_root_login;
    } else {
      next.checkPermitRoot = false;
    }
  } else if (plan.enable_sshd_policy_only) {
    next.checkSshPasswordAuth =
      plan.sshd_password_auth === "no" || plan.sshd_password_auth === "yes";
    if (plan.sshd_password_auth === "no" || plan.sshd_password_auth === "yes") {
      next.passwordAuthAction = plan.sshd_password_auth;
    }
    next.checkPermitRoot =
      plan.sshd_permit_root === "prohibit-password" ||
      plan.sshd_permit_root === "yes" ||
      plan.sshd_permit_root === "no";
    if (next.checkPermitRoot && plan.sshd_permit_root) {
      next.permitRootLogin = plan.sshd_permit_root as "prohibit-password" | "yes" | "no";
    }
  } else {
    next.checkSshPasswordAuth = false;
    next.checkPermitRoot = false;
  }

  // 容器 3
  next.checkMirror = !!plan.enable_mirror;
  if (plan.mirror) {
    next.mirrorId = plan.mirror.mirror_id;
    next.mirrorCustomUrl = plan.mirror.custom_base_url || "";
    next.mirrorUseHttps = plan.mirror.use_https;
    next.mirrorConfigureEpel = plan.mirror.configure_epel;
    next.mirrorRefreshCache = plan.mirror.refresh_cache;
  }

  // 容器 4
  next.checkHostname = !!plan.enable_hostname;
  if (plan.hostname?.new_hostname) {
    next.newHostname = plan.hostname.new_hostname;
    next.updateHostsFile = plan.hostname.update_hosts_file;
    next.syncDhcpHostname = plan.hostname.sync_dhcp_hostname ?? true;
  }
  next.checkMdns = !!plan.enable_mdns;
  if (plan.mdns) {
    next.mdnsEnable = plan.mdns.enable;
    next.mdnsPublishSsh = plan.mdns.publish_ssh_service;
    next.mdnsOpenFirewall = plan.mdns.open_firewall;
    next.mdnsEnableIpv6 = plan.mdns.enable_ipv6;
  }
  next.checkIpConfig = !!plan.enable_ip_change;
  if (plan.ip_config) {
    next.ipMode = plan.ip_config.mode;
    if (plan.ip_config.ipv4_cidr) next.ipCidr = plan.ip_config.ipv4_cidr;
    if (plan.ip_config.gateway) next.ipGateway = plan.ip_config.gateway;
    if (plan.ip_config.dns_servers.length > 0) {
      next.ipDnsText = plan.ip_config.dns_servers.join(", ");
    }
    next.ipVlanId = plan.ip_config.vlan_id;
  }

  // 容器 5
  const cd = plan.clone_dedup;
  next.checkResetMachineId = !!(plan.enable_clone_dedup && cd?.reset_machine_id);
  next.checkRegenSshHostKeys = !!(
    plan.enable_clone_dedup && cd?.regenerate_ssh_host_keys
  );
  next.checkCleanCloneLogs = !!(
    plan.enable_clone_dedup && cd?.clean_history_and_logs
  );
  next.checkExpandRootfs = !!(plan.enable_clone_dedup && cd?.expand_rootfs);

  // 容器 6
  const bl = plan.baseline;
  const blOn = !!plan.enable_baseline && !!bl;
  next.checkTimezoneNtp = !!(blOn && (bl.timezone || bl.enable_ntp));
  if (bl?.timezone) next.timezone = bl.timezone;
  if (bl) next.enableNtp = bl.enable_ntp;
  if (bl?.ntp_server) next.ntpServer = bl.ntp_server;

  next.checkPackages = !!(
    blOn &&
    (bl.packages.length > 0 || (bl.remove_packages?.length ?? 0) > 0)
  );
  if (bl && bl.packages.length > 0) next.packages = bl.packages;
  if (bl) {
    next.removePackages = bl.remove_packages || [];
    next.purgePackageConfigs = bl.purge_package_configs ?? true;
  }

  // 容器 8: 防火墙管理（支持新版独立配置及兼容旧模板 baseline 防火墙字段自动迁移）
  if (plan.enable_firewall_mgmt && plan.firewall_mgmt) {
    next.checkFirewallMgmt = true;
    next.fwServiceAction = plan.firewall_mgmt.service_action || "keep";
    next.fwAutoInstall = plan.firewall_mgmt.auto_install_if_missing ?? true;
    next.fwDefaultIncoming = plan.firewall_mgmt.default_incoming_policy || "keep";
    next.fwDefaultOutgoing = plan.firewall_mgmt.default_outgoing_policy || "keep";
    next.fwTargetZone = plan.firewall_mgmt.target_zone || next.fwTargetZone;
    next.fwAddRules = plan.firewall_mgmt.add_rules || [];
    next.fwRemoveRuleIds = plan.firewall_mgmt.remove_rule_ids || [];
    next.checkFirewall = false;
  } else if (
    blOn &&
    (bl.disable_firewall || bl.firewall_allow_ports.length > 0)
  ) {
    next.checkFirewallMgmt = true;
    next.fwServiceAction = bl.disable_firewall ? "disable" : "keep";
    next.fwAddRules = bl.disable_firewall
      ? []
      : bl.firewall_allow_ports.map((raw) => {
          const [pPart, protoPart] = raw.trim().split("/");
          const protoClean = (protoPart || "tcp").toLowerCase();
          return {
            action: "allow" as const,
            protocol:
              protoClean === "udp" || protoClean === "both" || protoClean === "icmp"
                ? protoClean
                : "tcp",
            port: pPart || "",
            source: "",
            direction: "in" as const,
            zone: "",
            comment: "Migrated",
          };
        });
    next.fwRemoveRuleIds = [];
    next.checkFirewall = false;
  } else {
    next.checkFirewallMgmt = false;
    next.checkFirewall = false;
  }
  if (bl) {
    next.disableFirewall = bl.disable_firewall;
    next.firewallAllowPortsText = bl.firewall_allow_ports.join(", ");
  }

  next.checkSelinux = !!(
    blOn &&
    (bl.selinux_target === "permissive" || bl.selinux_target === "disabled")
  );
  if (
    bl &&
    (bl.selinux_target === "permissive" || bl.selinux_target === "disabled")
  ) {
    next.selinuxTarget = bl.selinux_target;
  }

  next.checkSwap = !!(
    blOn &&
    (bl.swap_action === "create" || bl.swap_action === "disable")
  );
  if (bl && (bl.swap_action === "create" || bl.swap_action === "disable")) {
    next.swapAction = bl.swap_action;
    next.swapSizeMb = bl.swap_size_mb || 2048;
  }

  next.checkKernelSleep = !!(
    blOn &&
    (bl.optimize_limits_nofile ||
      bl.disable_sleep_suspend ||
      bl.enable_bbr ||
      bl.enable_ipv4_forward)
  );
  if (bl) {
    next.optimizeLimitsNofile = bl.optimize_limits_nofile;
    next.disableSleepSuspend = bl.disable_sleep_suspend;
    next.enableBbr = bl.enable_bbr;
    next.enableIpv4Forward = bl.enable_ipv4_forward;
  }

  next.checkLimitJournal = !!(blOn && bl.limit_journal_size);
  next.checkCpuGovernor = !!(
    blOn &&
    bl.cpu_governor &&
    bl.cpu_governor !== "keep"
  );
  if (
    bl?.cpu_governor === "performance" ||
    bl?.cpu_governor === "schedutil" ||
    bl?.cpu_governor === "ondemand"
  ) {
    next.cpuGovernor = bl.cpu_governor;
  }

  next.checkCustomScript = !!(blOn && bl.custom_post_script?.trim());
  if (bl?.custom_post_script) next.customPostScript = bl.custom_post_script;

  // 容器 7
  next.checkBootScript = !!plan.enable_boot_script;
  if (plan.boot_script) {
    const bs = plan.boot_script;
    next.bootName = bs.name || current.bootName;
    next.bootDescription = bs.description || current.bootDescription;
    next.bootLocalScriptPath = bs.local_script_path;
    next.bootScriptContent = bs.script_content || current.bootScriptContent;
    next.bootRemotePath = bs.remote_script_path || current.bootRemotePath;
    next.bootArgs = bs.script_args || "";
    next.bootRunUser = bs.run_user || "root";
    next.bootWorkingDir = bs.working_dir || "";
    next.bootRunType = bs.run_type || "oneshot";
    next.bootTimingMode = bs.timing_mode || "immediate";
    next.bootDelaySec = bs.delay_sec ?? 15;
    next.bootInstallTarget = bs.install_target || current.bootInstallTarget;
    next.bootSysvPriority = bs.sysv_priority ?? 95;
    next.bootAfterUnits = bs.after_units || [];
    next.bootBeforeUnits = bs.before_units || [];
    next.bootTimeoutSec = bs.timeout_sec ?? 60;
    next.bootRunImmediately = !!bs.run_immediately;
  }

  // 容器 9: 磁盘存储（默认从模板安全加载，仅包含非空任务）
  if (plan.enable_storage_mgmt && plan.storage_mgmt) {
    next.checkStorageMgmt = (plan.storage_mgmt.tasks?.length || 0) > 0;
    next.storageAutoInstallTools = plan.storage_mgmt.auto_install_tools ?? true;
    next.storageTasks = plan.storage_mgmt.tasks || [];
  } else {
    next.checkStorageMgmt = false;
  }

  return next;
}

export function formStateToBatchPlan(
  form: HostFormState,
  targetOsFamily: OsFamily = "linux"
): BatchInitPlan {
  const enableClone =
    form.checkResetMachineId ||
    form.checkRegenSshHostKeys ||
    form.checkCleanCloneLogs ||
    form.checkExpandRootfs;

  const enableBaseline =
    form.checkTimezoneNtp ||
    form.checkPackages ||
    form.checkSelinux ||
    form.checkSwap ||
    form.checkKernelSleep ||
    form.checkLimitJournal ||
    form.checkCpuGovernor ||
    form.checkCustomScript;

  const dnsServers = form.ipDnsText
    .split(/[,;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    enable_clone_dedup: enableClone,
    clone_dedup: {
      reset_machine_id: form.checkResetMachineId,
      regenerate_ssh_host_keys: form.checkRegenSshHostKeys,
      clean_history_and_logs: form.checkCleanCloneLogs,
      expand_rootfs: form.checkExpandRootfs,
    },

    enable_mirror: form.checkMirror,
    mirror: {
      mirror_id: form.mirrorId,
      custom_base_url:
        form.mirrorId === "custom" ? form.mirrorCustomUrl : undefined,
      use_https: form.mirrorUseHttps,
      configure_epel: form.mirrorConfigureEpel,
      refresh_cache: form.mirrorRefreshCache,
    },

    enable_baseline: enableBaseline,
    baseline: {
      timezone: form.checkTimezoneNtp ? form.timezone : undefined,
      enable_ntp: form.checkTimezoneNtp ? form.enableNtp : false,
      ntp_server: form.checkTimezoneNtp ? form.ntpServer : undefined,
      packages: form.checkPackages ? form.packages : [],
      remove_packages: form.checkPackages ? form.removePackages : [],
      purge_package_configs: form.purgePackageConfigs,
      disable_firewall: false,
      firewall_allow_ports: [],
      selinux_target: form.checkSelinux ? form.selinuxTarget : "keep",
      swap_action: form.checkSwap ? form.swapAction : "keep",
      swap_size_mb: form.swapSizeMb || 2048,
      optimize_limits_nofile: form.checkKernelSleep
        ? form.optimizeLimitsNofile
        : false,
      disable_sleep_suspend: form.checkKernelSleep
        ? form.disableSleepSuspend
        : false,
      enable_bbr: form.checkKernelSleep ? form.enableBbr : false,
      enable_ipv4_forward: form.checkKernelSleep
        ? form.enableIpv4Forward
        : false,
      limit_journal_size: form.checkLimitJournal,
      cpu_governor: form.checkCpuGovernor ? form.cpuGovernor : "keep",
      custom_post_script: form.checkCustomScript
        ? form.customPostScript
        : undefined,
    },

    enable_create_user: form.checkCreateUser,
    create_user: {
      username: form.createUsername,
      password: form.createPassword,
      shell: form.createShell,
      create_home: form.createHome,
      grant_sudo: form.createGrantSudo,
      nopasswd_sudo: form.createNopasswdSudo,
    },

    enable_change_root_pwd: false,
    root_new_password: undefined,

    enable_change_user_pwd: form.checkChangePwd,
    change_user_pwd: {
      username: form.changePwdUsername,
      new_password: form.changePwdNew,
    },

    enable_modify_user: form.checkModifyUser,
    modify_user: {
      old_username: form.modifyOldUsername,
      new_username: form.modifyNewUsername,
      move_home: form.modifyMoveHome,
      rename_group: form.modifyRenameGroup,
      shell: form.modifyShell,
      grant_sudo: form.modifyGrantSudo,
      nopasswd_sudo: form.modifyNopasswdSudo,
    },

    enable_delete_user: form.checkDeleteUser,
    delete_user: {
      username: form.deleteUsername,
      remove_home: form.deleteRemoveHome,
    },

    enable_ssh_key: form.checkSshKey,
    ssh_key: {
      target_username: form.sshTargetUsername,
      auto_generate_key: form.sshAutoGenerateKey,
      private_key_path: form.sshPrivateKeyPath,
      passphrase: form.sshPassphrase || undefined,
      generate_algorithm: form.sshGenerateAlgorithm,
      generate_key_name: form.sshGenerateKeyName || undefined,
      overwrite_authorized_keys: form.sshOverwriteAuthKeys,
      upload_private_key_to_remote: form.sshUploadPrivateKeyToRemote,
      write_local_ssh_config: form.sshWriteLocalConfig,
      local_ssh_alias: form.sshLocalAlias || undefined,
      disable_password_login:
        form.checkSshPasswordAuth && form.passwordAuthAction === "no",
      permit_root_login: form.checkPermitRoot ? form.permitRootLogin : "keep",
    },

    enable_sshd_policy_only:
      !form.checkSshKey && (form.checkSshPasswordAuth || form.checkPermitRoot),
    sshd_password_auth: form.checkSshPasswordAuth
      ? form.passwordAuthAction
      : "keep",
    sshd_permit_root: form.checkPermitRoot ? form.permitRootLogin : "keep",

    enable_hostname: form.checkHostname,
    hostname: {
      new_hostname: form.newHostname,
      update_hosts_file: form.updateHostsFile,
      sync_dhcp_hostname: form.syncDhcpHostname,
    },

    enable_mdns: form.checkMdns,
    mdns: {
      enable: form.mdnsEnable,
      publish_ssh_service: form.mdnsPublishSsh,
      open_firewall: form.mdnsOpenFirewall,
      enable_ipv6: form.mdnsEnableIpv6,
    },

    enable_ip_change: form.checkIpConfig,
    ip_config: {
      nic_name: form.ipNicName || "auto",
      connection_name: form.ipConnectionName,
      mode: form.ipMode,
      ipv4_cidr: form.ipMode === "static" ? form.ipCidr : undefined,
      gateway: form.ipMode === "static" ? form.ipGateway : undefined,
      dns_servers: dnsServers,
      vlan_id: form.ipVlanId && form.ipVlanId >= 1 && form.ipVlanId <= 4094 ? form.ipVlanId : undefined,
    },

    enable_boot_script: form.checkBootScript,
    boot_script: {
      name: form.bootName,
      description: form.bootDescription,
      local_script_path: form.bootLocalScriptPath,
      script_content: form.bootScriptContent,
      remote_script_path: form.bootRemotePath,
      script_args: form.bootArgs,
      run_user: form.bootRunUser || "root",
      working_dir: form.bootWorkingDir.trim() || undefined,
      run_type: form.bootRunType,
      timing_mode: form.bootTimingMode,
      delay_sec: form.bootDelaySec ?? 15,
      install_target: form.bootInstallTarget,
      sysv_priority: form.bootSysvPriority ?? 95,
      after_units: form.bootAfterUnits,
      before_units: form.bootBeforeUnits,
      timeout_sec: form.bootTimeoutSec ?? 60,
      run_immediately: form.bootRunImmediately,
    },

    enable_firewall_mgmt: form.checkFirewallMgmt,
    firewall_mgmt: {
      service_action: form.fwServiceAction,
      auto_install_if_missing: form.fwAutoInstall,
      default_incoming_policy: form.fwDefaultIncoming,
      default_outgoing_policy: form.fwDefaultOutgoing,
      target_zone: form.fwTargetZone,
      add_rules: form.fwAddRules,
      remove_rule_ids: form.fwRemoveRuleIds,
    },

    enable_storage_mgmt: form.checkStorageMgmt && form.storageTasks.length > 0,
    storage_mgmt: {
      auto_install_tools: form.storageAutoInstallTools,
      tasks: form.storageTasks,
    },

    target_os_family: targetOsFamily,
    windows_plan: form.win,
    esxi_plan: form.esxi,
  };
}

export function countCheckedItems(
  form: HostFormState,
  osFamily: OsFamily = "linux"
): number {
  if (osFamily === "windows") return countWindowsChecked(form.win);
  if (osFamily === "esxi") return countEsxiChecked(form.esxi);
  const flags = [
    form.checkCreateUser,
    form.checkChangePwd,
    form.checkModifyUser,
    form.checkDeleteUser,
    form.checkSshKey,
    form.checkSshPasswordAuth,
    form.checkPermitRoot,
    form.checkMirror,
    form.checkHostname,
    form.checkMdns,
    form.checkIpConfig,
    form.checkResetMachineId,
    form.checkRegenSshHostKeys,
    form.checkCleanCloneLogs,
    form.checkExpandRootfs,
    form.checkLimitJournal,
    form.checkCpuGovernor,
    form.checkTimezoneNtp,
    form.checkPackages,
    form.checkFirewallMgmt,
    form.checkStorageMgmt,
    form.checkSelinux,
    form.checkSwap,
    form.checkKernelSleep,
    form.checkCustomScript,
    form.checkBootScript,
  ];
  return flags.filter(Boolean).length;
}
