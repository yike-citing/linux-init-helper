import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  BareMetalInstallReq,
  BareMetalInstallResult,
  BatchConnectItem,
  BatchConnectResult,
  BatchExecutionResult,
  BatchHostItem,
  BatchHostLogEvent,
  BatchHostPingResult,
  BatchHostStatusEvent,
  BatchInitPlan,
  BundledLiveIsosStatus,
  DiscoveredMdnsHost,
  DryRunStepPreview,
  EsxiDatastoreTaskSpec,
  EsxiRulesetUpdateSpec,
  EsxiSoapBootstrapReq,
  EsxiSoapBootstrapRes,
  FirewallConfigReq,
  WinFirewallConfigReq,
  WinRmBootstrapReq,
  WinRmBootstrapRes,
  WinStorageTaskSpec,
  HostPreflightReport,
  HostProbeInfo,
  InitTemplate,
  IpxeHttpIsoBuildReq,
  IpxeHttpIsoBuildRes,
  IsoInspectResult,
  KnownHostEntry,
  L2DiscoveryReport,
  L2TempIpReq,
  LiveIsoBuildProgressEvent,
  LiveIsoBuildReq,
  LiveIsoBuildResult,
  LiveIsoSlotPatchReq,
  LiveIsoSlotPatchRes,
  LocalKeyFileCandidate,
  LocalKeyInspectResult,
  LocalNicCandidate,
  LocalScriptReadResult,
  LogEventPayload,
  MirrorCandidate,
  MirrorLatencyResult,
  MultiHostBatchSummary,
  MultiTabBatchReq,
  NetbootClientEvent,
  NetbootShareEntry,
  NetbootStartReq,
  NetbootStatus,
  NetworkRollbackConfirmRes,
  RemotePackageEntry,
  SavedHostProfile,
  SshConnectionConfig,
  StepProgressPayload,
  StorageConfigReq,
  TabLogEventPayload,
  TabProgressEventPayload,
  TemplateSaveResult,
  TunnelIsoStatus,
  VaultStatus,
} from "../types";

export const api = {
  // Multi-Tab Connection & Probe
  connectTab: (
    tabId: string,
    config: SshConnectionConfig,
    saveProfile: boolean,
    profileName: string | undefined,
    rememberSecret: boolean
  ) =>
    invoke<HostProbeInfo>("connect_tab", {
      tabId,
      config,
      saveProfile,
      profileName,
      rememberSecret,
    }),
  connectTabsConcurrent: (items: BatchConnectItem[], concurrency: number) =>
    invoke<BatchConnectResult[]>("connect_tabs_concurrent", {
      items,
      concurrency,
    }),
  disconnectTab: (tabId: string) => invoke<void>("disconnect_tab", { tabId }),
  refreshTabProbe: (tabId: string) =>
    invoke<HostProbeInfo>("refresh_tab_probe", { tabId }),

  // Saved Hosts & Templates
  getSavedHosts: () => invoke<SavedHostProfile[]>("get_saved_hosts"),
  getSavedHostSecrets: (profileId: string) =>
    invoke<[string | null, string | null]>("get_saved_host_secrets", {
      profileId,
    }),
  removeSavedHost: (profileId: string) =>
    invoke<SavedHostProfile[]>("remove_saved_host", { profileId }),
  getInitTemplates: () => invoke<InitTemplate[]>("get_init_templates"),
  saveInitTemplate: (template: InitTemplate) =>
    invoke<InitTemplate[]>("save_init_template", { template }),
  saveTemplateWithReport: (template: InitTemplate) =>
    invoke<TemplateSaveResult>("save_template_with_report", { template }),
  removeInitTemplate: (templateId: string) =>
    invoke<InitTemplate[]>("remove_init_template", { templateId }),
  exportTemplatesToFile: (filePath: string) =>
    invoke<string>("export_templates_to_file", { filePath }),
  importTemplatesFromFile: (filePath: string) =>
    invoke<InitTemplate[]>("import_templates_from_file", { filePath }),

  // Local SSH Keys & Mirrors & mDNS Utilities
  getLocalSshDir: () => invoke<string>("get_local_ssh_dir"),
  listLocalPrivateKeys: () =>
    invoke<LocalKeyFileCandidate[]>("list_local_private_keys"),
  inspectPrivateKeyFile: (privateKeyPath: string, passphrase?: string) =>
    invoke<LocalKeyInspectResult>("inspect_private_key_file", {
      privateKeyPath,
      passphrase: passphrase || null,
    }),
  getMirrorCandidates: () => invoke<MirrorCandidate[]>("get_mirror_candidates"),
  testTabMirrorsLatency: (tabId: string) =>
    invoke<MirrorLatencyResult[]>("test_tab_mirrors_latency", { tabId }),
  restoreTabMirrorBackup: (tabId: string) =>
    invoke<HostProbeInfo>("restore_tab_mirror_backup", { tabId }),
  restoreTabSshPasswordLogin: (tabId: string) =>
    invoke<HostProbeInfo>("restore_tab_ssh_password_login", { tabId }),
  verifyLocalMdns: (hostname: string, port: number) =>
    invoke<string[]>("verify_local_mdns", { hostname, port }),
  readLocalScriptFile: (filePath: string) =>
    invoke<LocalScriptReadResult>("read_local_script_file", { filePath }),
  removeTabBootScript: (tabId: string, unitName: string) =>
    invoke<HostProbeInfo>("remove_tab_boot_script", { tabId, unitName }),
  listTabInstalledPackages: (tabId: string, keyword?: string) =>
    invoke<RemotePackageEntry[]>("list_tab_installed_packages", {
      tabId,
      keyword: keyword || null,
    }),
  refreshTabFirewall: (tabId: string) =>
    invoke<HostProbeInfo>("refresh_tab_firewall", { tabId }),
  applyTabFirewallNow: (tabId: string, req: FirewallConfigReq) =>
    invoke<HostProbeInfo>("apply_tab_firewall_now", { tabId, req }),
  refreshTabStorage: (tabId: string) =>
    invoke<HostProbeInfo>("refresh_tab_storage", { tabId }),
  applyTabStorageNow: (tabId: string, req: StorageConfigReq) =>
    invoke<HostProbeInfo>("apply_tab_storage_now", { tabId, req }),
  applyTabWinFirewallNow: (tabId: string, req: WinFirewallConfigReq) =>
    invoke<HostProbeInfo>("apply_tab_win_firewall_now", { tabId, req }),
  applyTabWinStorageNow: (tabId: string, tasks: WinStorageTaskSpec[]) =>
    invoke<HostProbeInfo>("apply_tab_win_storage_now", { tabId, tasks }),
  removeTabWinTask: (tabId: string, taskName: string) =>
    invoke<HostProbeInfo>("remove_tab_win_task", { tabId, taskName }),
  applyTabEsxiFirewallNow: (
    tabId: string,
    rulesets: EsxiRulesetUpdateSpec[],
    rollbackTimeoutSecs?: number
  ) =>
    invoke<HostProbeInfo>("apply_tab_esxi_firewall_now", {
      tabId,
      rulesets,
      rollbackTimeoutSecs,
    }),
  applyTabEsxiStorageNow: (tabId: string, tasks: EsxiDatastoreTaskSpec[]) =>
    invoke<HostProbeInfo>("apply_tab_esxi_storage_now", { tabId, tasks }),
  removeTabEsxiLocalSh: (tabId: string, blockName: string) =>
    invoke<HostProbeInfo>("remove_tab_esxi_local_sh", { tabId, blockName }),
  previewTabBareMetalInstall: (tabId: string, req: BareMetalInstallReq) =>
    invoke<DryRunStepPreview[]>("preview_tab_bare_metal_install", { tabId, req }),

  // Single-Tab Preview & Execution
  previewTabPlan: (tabId: string, plan: BatchInitPlan) =>
    invoke<DryRunStepPreview[]>("preview_tab_plan", { tabId, plan }),
  executeTabPlan: (tabId: string, plan: BatchInitPlan) =>
    invoke<BatchExecutionResult>("execute_tab_plan", { tabId, plan }),

  // Multi-Tab Concurrent Execution & Diagnostics
  pingBatchHosts: (hosts: BatchHostItem[], concurrency: number) =>
    invoke<BatchHostPingResult[]>("ping_batch_hosts", { hosts, concurrency }),
  executeTabsConcurrent: (req: MultiTabBatchReq) =>
    invoke<MultiHostBatchSummary>("execute_tabs_concurrent", { req }),
  cancelMultiHostBatch: () => invoke<void>("cancel_multi_host_batch"),
  exportBatchReportCsv: (filePath: string, csvContent: string) =>
    invoke<string>("export_batch_report_csv", { filePath, csvContent }),

  // Live ISO Builder, mDNS Discovery, VLAN Scanner & SSH Tunnel ISO Mount
  discoverLanMdnsHosts: (timeoutMs?: number) =>
    invoke<DiscoveredMdnsHost[]>("discover_lan_mdns_hosts", {
      timeoutMs: timeoutMs ?? 1800,
    }),
  discoverL2Hosts: (timeoutMs?: number) =>
    invoke<L2DiscoveryReport>("discover_l2_hosts", {
      timeoutMs: timeoutMs ?? 2200,
    }),
  assignL2TempIp: (req: L2TempIpReq) =>
    invoke<string>("assign_l2_temp_ip", { req }),
  scanTabVlans: (
    tabId: string,
    nicName: string,
    startVlan: number,
    endVlan: number
  ) =>
    invoke<HostProbeInfo>("scan_tab_vlans", {
      tabId,
      nicName,
      startVlan,
      endVlan,
    }),
  inspectLocalIsoFile: (filePath: string) =>
    invoke<IsoInspectResult>("inspect_local_iso_file", { filePath }),
  buildMinimalLiveIso: (req: LiveIsoBuildReq) =>
    invoke<LiveIsoBuildResult>("build_minimal_live_iso", { req }),
  mountTabIsoViaTunnel: (tabId: string, localIsoPath: string) =>
    invoke<TunnelIsoStatus>("mount_tab_iso_via_tunnel", {
      tabId,
      localIsoPath,
    }),
  unmountTabTunnelIso: (tabId: string) =>
    invoke<void>("unmount_tab_tunnel_iso", { tabId }),
  getTabTunnelIsoStatus: (tabId: string) =>
    invoke<TunnelIsoStatus>("get_tab_tunnel_iso_status", { tabId }),
  getBundledLiveIsos: () =>
    invoke<BundledLiveIsosStatus>("get_bundled_live_isos"),
  executeTabBareMetalInstall: (tabId: string, req: BareMetalInstallReq) =>
    invoke<BareMetalInstallResult>("execute_tab_bare_metal_install", {
      tabId,
      req,
    }),

  // Phase 2: Built-In ProxyDHCP + UEFI HTTP Boot / iPXE Netboot Engine
  listNetbootNics: () => invoke<LocalNicCandidate[]>("list_netboot_nics"),
  getNetbootStatus: () => invoke<NetbootStatus>("get_netboot_status"),
  startNetbootServer: (req: NetbootStartReq) =>
    invoke<NetbootStatus>("start_netboot_server", { req }),
  stopNetbootServer: () => invoke<NetbootStatus>("stop_netboot_server"),
  downloadNetbootChainloaders: () =>
    invoke<string>("download_netboot_chainloaders"),
  registerNetbootIsoShare: (isoPath: string) =>
    invoke<NetbootShareEntry>("register_netboot_iso_share", { isoPath }),
  removeNetbootIsoShare: (token: string) =>
    invoke<NetbootStatus>("remove_netboot_iso_share", { token }),
  markNetbootHostProvisioned: (hostId: string) =>
    invoke<NetbootStatus>("mark_netboot_host_provisioned", { hostId }),
  unmarkNetbootHostProvisioned: (hostId: string) =>
    invoke<NetbootStatus>("unmark_netboot_host_provisioned", { hostId }),

  // v0.5.0: Encrypted Vault, Three-State TOFU, Host Preflight, Zero-SSH Bootstrap, Fast ISO & Rollback Guard
  getVaultStatus: () => invoke<VaultStatus>("get_vault_status"),
  initOrUnlockVault: (masterPassword: string) =>
    invoke<VaultStatus>("init_or_unlock_vault", { masterPassword }),
  lockVault: () => invoke<VaultStatus>("lock_vault"),
  changeVaultMasterPassword: (oldPassword: string, newPassword: string) =>
    invoke<VaultStatus>("change_vault_master_password", {
      oldPassword,
      newPassword,
    }),

  listKnownHosts: () => invoke<KnownHostEntry[]>("list_known_hosts"),
  trustNewHostKey: (
    host: string,
    port: number,
    algorithm: string,
    fingerprintSha256: string,
    isEphemeralLive = false
  ) =>
    invoke<KnownHostEntry>("trust_new_host_key", {
      host,
      port,
      algorithm,
      fingerprintSha256,
      isEphemeralLive,
    }),
  removeKnownHost: (hostPort: string) =>
    invoke<KnownHostEntry[]>("remove_known_host", { hostPort }),

  runHostPreflight: () => invoke<HostPreflightReport>("run_host_preflight"),

  bootstrapEsxiSshViaSoap: (req: EsxiSoapBootstrapReq) =>
    invoke<EsxiSoapBootstrapRes>("bootstrap_esxi_ssh_via_soap", { req }),
  bootstrapWindowsSshViaWinrm: (req: WinRmBootstrapReq) =>
    invoke<WinRmBootstrapRes>("bootstrap_windows_ssh_via_winrm", { req }),
  getWindowsEnableSshScript: () =>
    invoke<string>("get_windows_enable_ssh_script"),

  patchLiveIsoSlot: (req: LiveIsoSlotPatchReq) =>
    invoke<LiveIsoSlotPatchRes>("patch_live_iso_slot", { req }),
  buildIpxeHttpIso: (req: IpxeHttpIsoBuildReq) =>
    invoke<IpxeHttpIsoBuildRes>("build_ipxe_http_iso", { req }),

  confirmNetworkRollbackGuard: (tabId: string) =>
    invoke<NetworkRollbackConfirmRes>("confirm_network_rollback_guard", {
      tabId,
    }),

  // Native File Dialogs
  pickPrivateKeyFile: async (defaultDir?: string): Promise<string | null> => {
    const selected = await open({
      title: "选择本地 SSH 私钥文件",
      multiple: false,
      directory: false,
      defaultPath: defaultDir,
    });
    return typeof selected === "string" ? selected : null;
  },
  pickSaveTemplateJson: async (): Promise<string | null> => {
    return await save({
      title: "导出初始化预设模板",
      defaultPath: "linux_init_templates.json",
      filters: [{ name: "JSON 模板文件", extensions: ["json"] }],
    });
  },
  pickOpenTemplateJson: async (): Promise<string | null> => {
    const selected = await open({
      title: "导入初始化预设模板",
      multiple: false,
      filters: [{ name: "JSON 模板文件", extensions: ["json"] }],
    });
    return typeof selected === "string" ? selected : null;
  },
  pickSaveReportCsv: async (): Promise<string | null> => {
    return await save({
      title: "导出多线程批量初始化结果报告",
      defaultPath: "linux_batch_init_report.csv",
      filters: [{ name: "CSV 表格文件", extensions: ["csv"] }],
    });
  },
  pickLocalScriptFile: async (): Promise<string | null> => {
    const selected = await open({
      title: "选择要部署到远端 Linux 的本地启动脚本",
      multiple: false,
      directory: false,
      filters: [
        { name: "Shell / 脚本文件", extensions: ["sh", "bash", "py", "pl", "txt", "*"] },
      ],
    });
    return typeof selected === "string" ? selected : null;
  },
  pickOpenIsoFile: async (title?: string): Promise<string | null> => {
    const selected = await open({
      title: title || "选择 Linux 系统安装 ISO 镜像文件",
      multiple: false,
      directory: false,
      filters: [{ name: "ISO 光盘镜像", extensions: ["iso", "ISO"] }],
    });
    return typeof selected === "string" ? selected : null;
  },
  pickOpenMultipleIsoFiles: async (): Promise<string[]> => {
    const selected = await open({
      title: "选择要可选内嵌进引导盘的系统 ISO（可多选）",
      multiple: true,
      directory: false,
      filters: [{ name: "ISO 光盘镜像", extensions: ["iso", "ISO"] }],
    });
    if (Array.isArray(selected)) return selected;
    if (typeof selected === "string") return [selected];
    return [];
  },
  pickSaveLiveIsoFile: async (): Promise<string | null> => {
    return await save({
      title: "选择生成的 Minimal Live 装机引导 ISO 保存位置",
      defaultPath: "linux-init-live-x86_64.iso",
      filters: [{ name: "ISO 光盘镜像", extensions: ["iso"] }],
    });
  },
  pickDirectory: async (title?: string): Promise<string | null> => {
    const selected = await open({
      title: title || "选择本地驱动目录",
      multiple: false,
      directory: true,
    });
    return typeof selected === "string" ? selected : null;
  },
  pickVibFile: async (): Promise<string | null> => {
    const selected = await open({
      title: "选择 ESXi VIB 驱动或 Offline Bundle (.zip)",
      multiple: false,
      directory: false,
      filters: [{ name: "ESXi VIB / Bundle", extensions: ["vib", "zip"] }],
    });
    return typeof selected === "string" ? selected : null;
  },

  // Event Streams
  onTabLog: (cb: (payload: TabLogEventPayload) => void): Promise<UnlistenFn> =>
    listen<TabLogEventPayload>("tab-log", (e) => cb(e.payload)),
  onTabProgress: (
    cb: (payload: TabProgressEventPayload) => void
  ): Promise<UnlistenFn> =>
    listen<TabProgressEventPayload>("tab-progress", (e) => cb(e.payload)),
  onLog: (cb: (payload: LogEventPayload) => void): Promise<UnlistenFn> =>
    listen<LogEventPayload>("init-log", (e) => cb(e.payload)),
  onProgress: (
    cb: (payload: StepProgressPayload) => void
  ): Promise<UnlistenFn> =>
    listen<StepProgressPayload>("init-progress", (e) => cb(e.payload)),
  onBatchStatus: (
    cb: (payload: BatchHostStatusEvent) => void
  ): Promise<UnlistenFn> =>
    listen<BatchHostStatusEvent>("batch-host-status", (e) => cb(e.payload)),
  onBatchLog: (
    cb: (payload: BatchHostLogEvent) => void
  ): Promise<UnlistenFn> =>
    listen<BatchHostLogEvent>("batch-host-log", (e) => cb(e.payload)),
  onLiveIsoProgress: (
    cb: (payload: LiveIsoBuildProgressEvent) => void
  ): Promise<UnlistenFn> =>
    listen<LiveIsoBuildProgressEvent>("live-iso-progress", (e) =>
      cb(e.payload)
    ),
  onNetbootEvent: (
    cb: (payload: NetbootClientEvent) => void
  ): Promise<UnlistenFn> =>
    listen<NetbootClientEvent>("netboot-event", (e) => cb(e.payload)),
  onVaultLocked: (cb: (payload: VaultStatus) => void): Promise<UnlistenFn> =>
    listen<VaultStatus>("vault-locked", (e) => cb(e.payload)),
};
