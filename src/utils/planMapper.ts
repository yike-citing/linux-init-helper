import type {
  BatchInitPlan,
  EsxiInitPlan,
  FirewallRuleSpec,
  HostProbeInfo,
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
  ipRollbackTimeoutSecs: number;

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
  fwRollbackTimeoutSecs: number;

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
    ipRollbackTimeoutSecs: 60,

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
    fwRollbackTimeoutSecs: 60,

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
            enable_computer_name:
              prev.win.enable_computer_name || Boolean(prev.checkHostname && prev.newHostname.trim()),
            computer_name:
              prev.win.computer_name ||
              (prev.checkHostname && prev.newHostname.trim()) ||
              probe.hostname,
            workgroup:
              probe.windows_info && !probe.windows_info.is_domain_joined
                ? probe.windows_info.workgroup_or_domain || "WORKGROUP"
                : prev.win.workgroup,
            rdp_enabled: probe.windows_info?.rdp_enabled ?? prev.win.rdp_enabled,
            rdp_port: probe.windows_info?.rdp_port || prev.win.rdp_port,
            rdp_nla_enabled: probe.windows_info?.rdp_nla_enabled ?? prev.win.rdp_nla_enabled,
            timezone: probe.timezone || prev.win.timezone,
            enable_ip_change:
              prev.win.enable_ip_change || Boolean(prev.checkIpConfig && prev.ipCidr.trim()),
            ip_config: {
              nic_name:
                (prev.win.ip_config?.nic_name && prev.win.ip_config.nic_name !== "auto"
                  ? prev.win.ip_config.nic_name
                  : prev.ipNicName && prev.ipNicName !== "auto"
                    ? prev.ipNicName
                    : primaryNic?.name) || "auto",
              mode:
                prev.checkIpConfig && prev.ipCidr.trim()
                  ? "static"
                  : primaryNic?.is_dhcp
                    ? "dhcp"
                    : prev.win.ip_config?.mode || "static",
              ipv4_cidr:
                prev.win.ip_config?.ipv4_cidr ||
                prev.ipCidr ||
                primaryNic?.ipv4_cidr ||
                "",
              gateway:
                prev.win.ip_config?.gateway ||
                prev.ipGateway ||
                primaryNic?.gateway ||
                "",
              dns_servers:
                prev.win.ip_config?.dns_servers?.length
                  ? prev.win.ip_config.dns_servers
                  : primaryNic?.dns?.length
                    ? primaryNic.dns
                    : prev.ipDnsText
                        .split(/[,;\s]+/)
                        .map((s) => s.trim())
                        .filter(Boolean),
              vlan_id: prev.win.ip_config?.vlan_id ?? prev.ipVlanId,
              rollback_timeout_secs: prev.win.ip_config?.rollback_timeout_secs ?? 60,
            },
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
            enable_hostname:
              prev.esxi.enable_hostname || Boolean(prev.checkHostname && prev.newHostname.trim()),
            fqdn_hostname:
              prev.esxi.fqdn_hostname ||
              (prev.checkHostname && prev.newHostname.trim()) ||
              probe.hostname,
            mgmt_vmnic: probe.esxi_info?.vmnics?.[0]?.name || prev.esxi.mgmt_vmnic,
            acceptance_level: probe.esxi_info?.acceptance_level || prev.esxi.acceptance_level,
            enable_ip_change:
              prev.esxi.enable_ip_change || Boolean(prev.checkIpConfig && prev.ipCidr.trim()),
            ip_config: {
              nic_name: prev.esxi.ip_config?.nic_name || primaryNic?.name || "vmk0",
              mode:
                prev.checkIpConfig && prev.ipCidr.trim()
                  ? "static"
                  : primaryNic?.is_dhcp
                    ? "dhcp"
                    : prev.esxi.ip_config?.mode || "static",
              ipv4_cidr:
                prev.esxi.ip_config?.ipv4_cidr ||
                prev.ipCidr ||
                primaryNic?.ipv4_cidr ||
                "",
              gateway:
                prev.esxi.ip_config?.gateway ||
                prev.ipGateway ||
                primaryNic?.gateway ||
                "",
              dns_servers:
                prev.esxi.ip_config?.dns_servers?.length
                  ? prev.esxi.ip_config.dns_servers
                  : primaryNic?.dns?.length
                    ? primaryNic.dns
                    : prev.ipDnsText
                        .split(/[,;\s]+/)
                        .map((s) => s.trim())
                        .filter(Boolean),
              vlan_id: prev.esxi.ip_config?.vlan_id ?? prev.ipVlanId,
              rollback_timeout_secs: prev.esxi.ip_config?.rollback_timeout_secs ?? 60,
            },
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
    const clonedWin = structuredClone(plan.windows_plan);
    const curIp = current.win.ip_config;
    const tplIp = clonedWin.ip_config;
    if (tplIp) {
      const hasNicOnHost =
        tplIp.nic_name &&
        tplIp.nic_name !== "auto" &&
        probe?.nics.some((n) => n.name === tplIp.nic_name);
      clonedWin.ip_config = {
        ...curIp,
        ...tplIp,
        nic_name: hasNicOnHost ? tplIp.nic_name : curIp?.nic_name || tplIp.nic_name || "auto",
        ipv4_cidr:
          tplIp.mode === "static"
            ? tplIp.ipv4_cidr?.trim() || curIp?.ipv4_cidr || ""
            : undefined,
        gateway:
          tplIp.mode === "static"
            ? tplIp.gateway?.trim() || curIp?.gateway || ""
            : undefined,
        dns_servers:
          tplIp.dns_servers && tplIp.dns_servers.length > 0
            ? tplIp.dns_servers
            : curIp?.dns_servers || [],
        vlan_id: tplIp.vlan_id,
        rollback_timeout_secs:
          tplIp.rollback_timeout_secs ?? curIp?.rollback_timeout_secs ?? 60,
      };
    }
    if (clonedWin.firewall_mgmt) {
      clonedWin.firewall_mgmt = {
        ...clonedWin.firewall_mgmt,
        rollback_timeout_secs:
          clonedWin.firewall_mgmt.rollback_timeout_secs ??
          current.win.firewall_mgmt?.rollback_timeout_secs ??
          60,
      };
    }
    return {
      ...current,
      win: { ...current.win, ...clonedWin },
    };
  }
  if (plan.target_os_family === "esxi" && plan.esxi_plan) {
    const clonedEsxi = structuredClone(plan.esxi_plan);
    const curIp = current.esxi.ip_config;
    const tplIp = clonedEsxi.ip_config;
    if (tplIp) {
      clonedEsxi.ip_config = {
        ...curIp,
        ...tplIp,
        nic_name: tplIp.nic_name || curIp?.nic_name || "vmk0",
        ipv4_cidr:
          tplIp.mode === "static"
            ? tplIp.ipv4_cidr?.trim() || curIp?.ipv4_cidr || ""
            : undefined,
        gateway:
          tplIp.mode === "static"
            ? tplIp.gateway?.trim() || curIp?.gateway || ""
            : undefined,
        dns_servers:
          tplIp.dns_servers && tplIp.dns_servers.length > 0
            ? tplIp.dns_servers
            : curIp?.dns_servers || [],
        vlan_id: tplIp.vlan_id,
        rollback_timeout_secs:
          tplIp.rollback_timeout_secs ?? curIp?.rollback_timeout_secs ?? 60,
      };
    }
    clonedEsxi.rollback_timeout_secs =
      clonedEsxi.rollback_timeout_secs ?? current.esxi.rollback_timeout_secs ?? 60;
    return {
      ...current,
      esxi: { ...current.esxi, ...clonedEsxi },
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
    if (plan.modify_user.shell !== undefined) {
      next.modifyShell = plan.modify_user.shell || "/bin/bash";
    }
    if (plan.modify_user.grant_sudo !== undefined) {
      next.modifyGrantSudo = plan.modify_user.grant_sudo;
    }
    if (plan.modify_user.nopasswd_sudo !== undefined) {
      next.modifyNopasswdSudo = plan.modify_user.nopasswd_sudo;
    }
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

  // 容器 2（完整恢复 local_ssh_alias 与三态密码/Root登录策略语义）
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
    if (plan.ssh_key.local_ssh_alias !== undefined) {
      next.sshLocalAlias = plan.ssh_key.local_ssh_alias;
    }
  }

  // 三态 SSH 密码登录策略：优先读取显式三态字段 sshd_password_auth ("keep" | "no" | "yes")
  if (plan.sshd_password_auth === "no" || plan.sshd_password_auth === "yes") {
    next.checkSshPasswordAuth = true;
    next.passwordAuthAction = plan.sshd_password_auth;
  } else if (plan.enable_ssh_key && plan.ssh_key?.disable_password_login) {
    // 兼容旧版模板（未写 sshd_password_auth 但勾选了 disable_password_login）
    next.checkSshPasswordAuth = true;
    next.passwordAuthAction = "no";
  } else {
    next.checkSshPasswordAuth = false;
  }

  // 三态 PermitRootLogin 策略
  const rawPermitRoot =
    plan.sshd_permit_root === "prohibit-password" ||
    plan.sshd_permit_root === "yes" ||
    plan.sshd_permit_root === "no"
      ? plan.sshd_permit_root
      : plan.enable_ssh_key &&
          (plan.ssh_key?.permit_root_login === "prohibit-password" ||
            plan.ssh_key?.permit_root_login === "yes" ||
            plan.ssh_key?.permit_root_login === "no")
        ? plan.ssh_key.permit_root_login
        : undefined;
  if (rawPermitRoot) {
    next.checkPermitRoot = true;
    next.permitRootLogin = rawPermitRoot;
  } else {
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

  // 容器 4（完整恢复 DHCP / VLAN / DNS / 网卡 / 回滚策略，不因静态 IP 脱敏丢弃 DHCP/VLAN/DNS）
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
    next.ipMode = plan.ip_config.mode || current.ipMode;
    if (plan.ip_config.nic_name) {
      if (plan.ip_config.nic_name === "auto") {
        next.ipNicName = "auto";
        next.ipConnectionName = undefined;
      } else {
        const matchedNic = probe?.nics.find(
          (n) => n.name === plan.ip_config!.nic_name
        );
        if (matchedNic) {
          next.ipNicName = matchedNic.name;
          next.ipConnectionName = matchedNic.connection_name || undefined;
        }
      }
    }
    if (plan.ip_config.ipv4_cidr && plan.ip_config.ipv4_cidr.trim()) {
      next.ipCidr = plan.ip_config.ipv4_cidr;
    }
    if (plan.ip_config.gateway && plan.ip_config.gateway.trim()) {
      next.ipGateway = plan.ip_config.gateway;
    }
    if (plan.ip_config.dns_servers) {
      if (plan.ip_config.dns_servers.length > 0 || plan.enable_ip_change) {
        next.ipDnsText = plan.ip_config.dns_servers.join(", ");
      }
    }
    next.ipVlanId = plan.ip_config.vlan_id;
    if (plan.ip_config.rollback_timeout_secs !== undefined) {
      next.ipRollbackTimeoutSecs = plan.ip_config.rollback_timeout_secs;
    }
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

  const hasPkgOps = !!(
    blOn &&
    (bl.packages.length > 0 || (bl.remove_packages?.length ?? 0) > 0)
  );
  next.checkPackages = hasPkgOps;
  if (hasPkgOps && bl) {
    next.packages = [...bl.packages];
    next.removePackages = [...(bl.remove_packages || [])];
    next.purgePackageConfigs = bl.purge_package_configs ?? true;
  } else if (bl) {
    if (bl.packages.length > 0) next.packages = [...bl.packages];
    next.removePackages = [...(bl.remove_packages || [])];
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
    if (plan.firewall_mgmt.rollback_timeout_secs !== undefined) {
      next.fwRollbackTimeoutSecs = plan.firewall_mgmt.rollback_timeout_secs;
    }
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

export interface DestructiveDiskSummary {
  targetDevice: string;
  descriptions: string[];
}

export function findDestructiveDiskTasks(
  plan: BatchInitPlan,
  osFamily?: OsFamily
): DestructiveDiskSummary | null {
  const eco: OsFamily = osFamily || plan.target_os_family || "linux";

  if (eco === "windows") {
    const wp = plan.windows_plan;
    if (!wp || !wp.enable_storage_mgmt || !wp.storage_tasks?.length) {
      return null;
    }
    const destructive = wp.storage_tasks.filter(
      (t) => t.op_type === "init_disk" || t.op_type === "format_volume"
    );
    if (destructive.length === 0) return null;
    return {
      targetDevice: `Disk ${destructive[0].disk_number}`,
      descriptions: destructive.map(
        (t) =>
          `Disk ${t.disk_number} (${
            t.op_type === "init_disk"
              ? "GPT 整盘初始化"
              : `格式化分区 P${t.partition_number ?? 1}`
          } -> ${t.drive_letter || "?"}: ${t.fs_type})`
      ),
    };
  }

  if (eco === "esxi") {
    const ep = plan.esxi_plan;
    if (!ep || !ep.enable_storage_mgmt || !ep.datastore_tasks?.length) {
      return null;
    }
    const destructive = ep.datastore_tasks.filter(
      (t) => t.op_type === "create_vmfs6"
    );
    if (destructive.length === 0) return null;
    return {
      targetDevice: destructive[0].device_id || destructive[0].new_name,
      descriptions: destructive.map(
        (t) => `${t.device_id} -> 新建 VMFS-6 数据存储 ${t.new_name}`
      ),
    };
  }

  if (!plan.enable_storage_mgmt || !plan.storage_mgmt?.tasks?.length) {
    return null;
  }
  const destructive = plan.storage_mgmt.tasks.filter(
    (t) =>
      t.op_type === "init_disk" ||
      t.op_type === "wipe_disk" ||
      (t.op_type === "mount_or_format_part" && t.format_before_mount)
  );
  if (destructive.length === 0) return null;
  return {
    targetDevice: destructive[0].device_path,
    descriptions: destructive.map((t) =>
      t.op_type === "wipe_disk"
        ? `擦除磁盘签名 ${t.device_path}`
        : t.op_type === "init_disk"
          ? `整盘初始化分区并格式化 ${t.device_path}`
          : `格式化分区 ${t.device_path} (${t.fstype || "auto"})`
    ),
  };
}

export function formStateToBatchPlan(
  form: HostFormState,
  targetOsFamily: OsFamily = "linux"
): BatchInitPlan {
  if (targetOsFamily === "windows") {
    return {
      enable_clone_dedup: false,
      enable_mirror: false,
      enable_baseline: false,
      enable_create_user: false,
      enable_change_root_pwd: false,
      enable_change_user_pwd: false,
      enable_modify_user: false,
      enable_delete_user: false,
      enable_ssh_key: false,
      ssh_key: undefined,
      enable_sshd_policy_only: false,
      enable_hostname: false,
      enable_mdns: false,
      enable_ip_change: false,
      enable_boot_script: false,
      enable_firewall_mgmt: false,
      enable_storage_mgmt: false,
      target_os_family: "windows",
      windows_plan: form.win,
      esxi_plan: undefined,
    };
  }

  if (targetOsFamily === "esxi") {
    return {
      enable_clone_dedup: false,
      enable_mirror: false,
      enable_baseline: false,
      enable_create_user: false,
      enable_change_root_pwd: false,
      enable_change_user_pwd: false,
      enable_modify_user: false,
      enable_delete_user: false,
      enable_ssh_key: false,
      ssh_key: undefined,
      enable_sshd_policy_only: false,
      enable_hostname: false,
      enable_mdns: false,
      enable_ip_change: false,
      enable_boot_script: false,
      enable_firewall_mgmt: false,
      enable_storage_mgmt: false,
      target_os_family: "esxi",
      windows_plan: undefined,
      esxi_plan: form.esxi,
    };
  }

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
    ssh_key: form.checkSshKey
      ? {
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
        }
      : undefined,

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
      rollback_timeout_secs: form.ipRollbackTimeoutSecs,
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
      rollback_timeout_secs: form.fwRollbackTimeoutSecs,
    },

    enable_storage_mgmt: form.checkStorageMgmt && form.storageTasks.length > 0,
    storage_mgmt: {
      auto_install_tools: form.storageAutoInstallTools,
      tasks: form.storageTasks,
    },

    target_os_family: "linux",
    windows_plan: undefined,
    esxi_plan: undefined,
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

export function summarizeKeptTemplateItems(
  plan: BatchInitPlan,
  osFamily: OsFamily = "linux"
): string[] {
  const kept: string[] = [];
  if (osFamily === "windows" && plan.windows_plan) {
    const wp = plan.windows_plan;
    if (wp.enable_create_user && wp.create_user) {
      kept.push(`创建本地用户 ${wp.create_user.username}（安全组: ${wp.create_user.groups.join(", ")}）`);
    }
    if (wp.enable_builtin_admin_policy) kept.push(`内置 Administrator 策略 (${wp.builtin_admin_action})`);
    if (wp.enable_uac_policy) kept.push(`UAC 策略 (${wp.uac_mode})`);
    if (wp.enable_ssh_key) kept.push(`OpenSSH 公钥免密 (${wp.ssh_key?.target_username || "Administrator"})`);
    if (wp.enable_ssh_password_policy) kept.push(`SSH 密码策略 (${wp.ssh_password_auth})`);
    if (wp.enable_ssh_default_shell) kept.push(`OpenSSH 默认 Shell (${wp.ssh_default_shell})`);
    if (wp.enable_rdp_config) kept.push(`RDP 配置 (${wp.rdp_enabled ? `开启:${wp.rdp_port}` : "关闭"})`);
    if (wp.enable_winrm_config) kept.push(`WinRM 远程管理 (${wp.winrm_enabled ? "开启" : "关闭"})`);
    if (wp.enable_computer_name && wp.computer_name) kept.push(`计算机名 (${wp.computer_name})`);
    if (wp.enable_workgroup && wp.workgroup) kept.push(`工作组 (${wp.workgroup})`);
    if (wp.ip_config) {
      const parts: string[] = [`模式=${wp.ip_config.mode}`];
      if (wp.ip_config.vlan_id) parts.push(`VLAN=${wp.ip_config.vlan_id}`);
      if (wp.ip_config.dns_servers?.length) parts.push(`DNS=${wp.ip_config.dns_servers.join(",")}`);
      if (wp.enable_ip_change || wp.ip_config.vlan_id || wp.ip_config.dns_servers?.length) {
        kept.push(`网络策略 (${parts.join(" · ")}${wp.enable_ip_change ? " · 已启用" : ""})`);
      }
    }
    if (wp.enable_timezone_ntp) kept.push(`时区/NTP (${wp.timezone})`);
    if (wp.enable_power_policy) kept.push("高性能电源与防休眠策略");
    if (wp.enable_update_policy) kept.push(`Windows Update (${wp.windows_update_policy})`);
    if (wp.enable_ui_tweaks) kept.push("运维界面体验优化");
    if (wp.enable_features_mgmt) kept.push(`Windows 可选功能 (+${wp.enable_features.length} / -${wp.disable_features.length})`);
    if (wp.enable_winget_mgmt) kept.push(`Winget 软件管理 (+${wp.install_packages.length} / -${wp.remove_packages.length})`);
    if (wp.enable_firewall_mgmt) kept.push(`Defender 防火墙 (${wp.firewall_mgmt?.add_rules.length || 0} 条规则)`);
    if (wp.enable_pagefile) kept.push(`虚拟内存 Pagefile (${wp.pagefile_mode})`);
    if (wp.enable_scheduled_task && wp.scheduled_task) kept.push(`开机计划任务 (${wp.scheduled_task.name})`);
    if (wp.enable_custom_ps_script) kept.push("自定义 PowerShell 后置脚本");
    return kept;
  }

  if (osFamily === "esxi" && plan.esxi_plan) {
    const ep = plan.esxi_plan;
    if (ep.enable_create_account && ep.create_account) {
      kept.push(`创建 ESXi 账户 ${ep.create_account.username} (${ep.create_account.role})`);
    }
    if (ep.relax_password_policy) kept.push("放宽 PAM 密码复杂度限制");
    if (ep.enable_lockout_policy) kept.push(`锁定策略 (${ep.account_lock_failures}次/${ep.account_unlock_time_sec}s)`);
    if (ep.enable_ssh_key) kept.push(`ESXi 持久化 SSH 公钥 (${ep.ssh_key?.target_username || "root"})`);
    if (ep.enable_ssh_password_policy) kept.push(`SSH 密码策略 (${ep.ssh_password_auth})`);
    if (ep.enable_services_policy) kept.push(`TSM-SSH 服务策略 (${ep.ssh_service_action})`);
    if (ep.suppress_shell_warning) kept.push("抑制 Web UI SSH 黄色告警");
    if (ep.enable_hostname && ep.fqdn_hostname) kept.push(`FQDN 主机名 (${ep.fqdn_hostname})`);
    if (ep.enable_ntp) kept.push(`NTP 校时 (${ep.ntp_servers.join(", ")})`);
    if (ep.enable_portgroups) kept.push(`vSwitch 端口组 (+${ep.add_portgroups.length})`);
    if (ep.ip_config) {
      const parts: string[] = [`模式=${ep.ip_config.mode}`];
      if (ep.ip_config.vlan_id !== undefined) parts.push(`VLAN=${ep.ip_config.vlan_id}`);
      if (ep.ip_config.dns_servers?.length) parts.push(`DNS=${ep.ip_config.dns_servers.join(",")}`);
      if (ep.enable_ip_change || ep.ip_config.vlan_id !== undefined || ep.ip_config.dns_servers?.length) {
        kept.push(`vmk0 管理网络策略 (${parts.join(" · ")}${ep.enable_ip_change ? " · 已启用" : ""})`);
      }
    }
    if (ep.enable_firewall_mgmt) kept.push(`ESXi 防火墙 Rulesets (${ep.firewall_rulesets.length} 项)`);
    if (ep.enable_acceptance_level) kept.push(`软件验收级别 (${ep.acceptance_level})`);
    if (ep.enable_vib_ops) kept.push("VIB 驱动/组件管理");
    if (ep.enable_local_sh && ep.local_sh) kept.push(`local.sh 持久化脚本 (${ep.local_sh.name})`);
    return kept;
  }

  // Linux
  if (plan.enable_create_user && plan.create_user) {
    kept.push(`创建用户 ${plan.create_user.username} (shell=${plan.create_user.shell}, sudo=${plan.create_user.grant_sudo ? "是" : "否"})`);
  }
  if (plan.enable_modify_user && plan.modify_user) {
    kept.push(`修改用户 ${plan.modify_user.old_username || "*"} (shell=${plan.modify_user.shell || "保持"}, sudo=${plan.modify_user.grant_sudo ? "是" : "否"})`);
  }
  if (plan.enable_delete_user && plan.delete_user) {
    kept.push(`删除用户 ${plan.delete_user.username}`);
  }
  if (plan.enable_ssh_key && plan.ssh_key) {
    kept.push(`SSH 公钥免密 (${plan.ssh_key.target_username}${plan.ssh_key.local_ssh_alias ? ` · 别名:${plan.ssh_key.local_ssh_alias}` : ""})`);
  }
  if (plan.sshd_password_auth === "no" || plan.sshd_password_auth === "yes") {
    kept.push(`SSH 密码登录策略 (${plan.sshd_password_auth === "no" ? "关闭密码" : "允许密码"})`);
  }
  if (plan.sshd_permit_root && plan.sshd_permit_root !== "keep") {
    kept.push(`Root SSH 策略 (${plan.sshd_permit_root})`);
  }
  if (plan.enable_mirror && plan.mirror) kept.push(`一键换源 (${plan.mirror.mirror_id})`);
  if (plan.enable_hostname && plan.hostname) kept.push(`主机名配置 (${plan.hostname.new_hostname || "保留模板项"})`);
  if (plan.enable_mdns && plan.mdns) kept.push(`mDNS (.local ${plan.mdns.enable ? "开启" : "停用"})`);
  if (plan.ip_config) {
    const parts: string[] = [`模式=${plan.ip_config.mode}`];
    if (plan.ip_config.vlan_id) parts.push(`VLAN=${plan.ip_config.vlan_id}`);
    if (plan.ip_config.dns_servers?.length) parts.push(`DNS=${plan.ip_config.dns_servers.join(",")}`);
    if (plan.enable_ip_change || plan.ip_config.mode === "dhcp" || plan.ip_config.vlan_id) {
      kept.push(`网络策略 (${parts.join(" · ")}${plan.enable_ip_change ? " · 已启用" : ""})`);
    }
  }
  if (plan.enable_clone_dedup) kept.push("克隆部署去重 / 根分区扩容");
  if (plan.enable_baseline && plan.baseline) {
    const bl = plan.baseline;
    if (bl.timezone || bl.enable_ntp) kept.push(`时区/NTP (${bl.timezone || "默认"})`);
    if (bl.packages.length || bl.remove_packages?.length) {
      kept.push(`软件包变更 (+${bl.packages.length} / -${bl.remove_packages?.length || 0})`);
    }
    if (bl.selinux_target && bl.selinux_target !== "keep") kept.push(`SELinux (${bl.selinux_target})`);
    if (bl.swap_action && bl.swap_action !== "keep") kept.push(`Swap (${bl.swap_action})`);
    if (bl.optimize_limits_nofile || bl.disable_sleep_suspend || bl.enable_bbr || bl.enable_ipv4_forward) {
      kept.push("内核与防休眠调优");
    }
    if (bl.limit_journal_size) kept.push("限制 journal 日志 64MB");
    if (bl.cpu_governor && bl.cpu_governor !== "keep") kept.push(`CPU 调频 (${bl.cpu_governor})`);
    if (bl.custom_post_script?.trim()) kept.push("自定义后置 Shell 脚本");
  }
  if (plan.enable_firewall_mgmt && plan.firewall_mgmt) {
    kept.push(`防火墙策略 (+${plan.firewall_mgmt.add_rules.length} 条规则 / -${plan.firewall_mgmt.remove_rule_ids.length} 条)`);
  }
  if (plan.enable_boot_script && plan.boot_script) {
    kept.push(`开机自启脚本 (${plan.boot_script.name})`);
  }
  return kept;
}
