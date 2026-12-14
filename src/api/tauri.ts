import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  BatchConnectItem,
  BatchConnectResult,
  BatchExecutionResult,
  BatchHostItem,
  BatchHostLogEvent,
  BatchHostPingResult,
  BatchHostStatusEvent,
  BatchInitPlan,
  DryRunStepPreview,
  HostProbeInfo,
  InitTemplate,
  LocalKeyFileCandidate,
  LocalKeyInspectResult,
  LocalScriptReadResult,
  LogEventPayload,
  MirrorCandidate,
  MirrorLatencyResult,
  MultiHostBatchSummary,
  MultiTabBatchReq,
  RemotePackageEntry,
  SavedHostProfile,
  SshConnectionConfig,
  StepProgressPayload,
  TabLogEventPayload,
  TabProgressEventPayload,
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
};
