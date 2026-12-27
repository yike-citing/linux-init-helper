import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Divider,
  Form,
  Input,
  Modal,
  Space,
  Tag,
  Typography,
  message,
} from "antd";
import {
  ExclamationCircleFilled,
  KeyOutlined,
  LockOutlined,
  SafetyOutlined,
  UnlockOutlined,
} from "@ant-design/icons";
import { api } from "./api/tauri";
import { BrowserTabBar } from "./components/BrowserTabBar";
import { NewTabConnectView } from "./components/NewTabConnectView";
import { HostConfigPage } from "./components/HostConfigPage";
import {
  BatchAddTabsModal,
  type BatchTabSeed,
} from "./components/BatchAddTabsModal";
import { MultiTabExecModal } from "./components/MultiTabExecModal";
import { CommandPreviewModal } from "./components/CommandPreviewModal";
import { LiveIsoBuilderModal } from "./components/LiveIsoBuilderModal";
import { NetbootServerModal } from "./components/NetbootServerModal";
import { LiveConsole } from "./components/LiveConsole";
import { logStore } from "./utils/logStore";
import {
  applyProbeDefaultsToForm,
  createDefaultFormState,
  formStateToBatchPlan,
  type HostFormState,
  type HostTabState,
} from "./utils/planMapper";
import {
  HOSTKEY_MISMATCH_PREFIX,
  type BatchHostStatusEvent,
  type DryRunStepPreview,
  type InitTemplate,
  type LocalKeyFileCandidate,
  type MirrorCandidate,
  type NetbootStatus,
  type SavedHostProfile,
  type SshConnectionConfig,
  type VaultStatus,
} from "./types";

function makeTabId(): string {
  return `tab-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

function createEmptyTab(defaultKeyPath?: string): HostTabState {
  return {
    id: makeTabId(),
    conn: {
      host: "",
      port: 22,
      username: "root",
      auth_method: "password",
      password: "",
      private_key_path: defaultKeyPath,
      passphrase: "",
      sudo_password: "",
    },
    probe: null,
    connecting: false,
    connectError: null,
    execStatus: "idle",
    progress: null,
    form: createDefaultFormState(null, defaultKeyPath),
  };
}

export interface RollbackGuardState {
  deadline: number;
  expectedIp?: string;
  nextConn?: SshConnectionConfig;
}

interface TofuMismatchContext {
  tabId: string;
  hostPort: string;
  host: string;
  port: number;
  oldFp: string;
  newFp: string;
  algo: string;
  saveProfile: boolean;
  rememberSecret: boolean;
  conn: SshConnectionConfig;
}

function parseHostKeyMismatch(
  errMsg: string,
  fallbackHost: string,
  fallbackPort: number
): Omit<TofuMismatchContext, "tabId" | "saveProfile" | "rememberSecret" | "conn"> | null {
  const idx = errMsg.indexOf(HOSTKEY_MISMATCH_PREFIX);
  if (idx < 0) return null;
  const line = errMsg.slice(idx).split(/\r?\n/)[0].trim();
  const parts = line.split("|");
  if (parts.length < 5) return null;
  const hostPort = parts[1].trim();
  const oldFp = parts[2].trim();
  const newFp = parts[3].trim();
  const algo = parts[4].trim();

  let host = fallbackHost;
  let port = fallbackPort;
  const bracketMatch = hostPort.match(/^\[([^\]]+)\]:(\d+)$/);
  if (bracketMatch) {
    host = bracketMatch[1];
    port = Number(bracketMatch[2]) || fallbackPort;
  } else {
    const lastColon = hostPort.lastIndexOf(":");
    if (
      lastColon > 0 &&
      hostPort.indexOf(":") === lastColon &&
      /^\d+$/.test(hostPort.slice(lastColon + 1))
    ) {
      host = hostPort.slice(0, lastColon);
      port = Number(hostPort.slice(lastColon + 1)) || fallbackPort;
    } else if (hostPort) {
      host = hostPort;
    }
  }
  return { hostPort, host, port, oldFp, newFp, algo };
}

export const App: React.FC = () => {
  const [tabs, setTabs] = useState<HostTabState[]>(() => [createEmptyTab()]);
  const [activeTabId, setActiveTabId] = useState<string>(() => "");

  const [localKeys, setLocalKeys] = useState<LocalKeyFileCandidate[]>([]);
  const [localSshDir, setLocalSshDir] = useState<string>("");
  const [savedHosts, setSavedHosts] = useState<SavedHostProfile[]>([]);
  const [templates, setTemplates] = useState<InitTemplate[]>([]);
  const [mirrors, setMirrors] = useState<MirrorCandidate[]>([]);

  // 默认折叠为 36px 紧凑状态摘要条；任务开始或出错自动展开
  const [consoleExpanded, setConsoleExpanded] = useState<boolean>(false);
  const [consoleTall, setConsoleTall] = useState<boolean>(false);

  const [batchAddOpen, setBatchAddOpen] = useState<boolean>(false);
  const [liveIsoOpen, setLiveIsoOpen] = useState<boolean>(false);
  const [netbootOpen, setNetbootOpen] = useState<boolean>(false);
  const [netbootStatus, setNetbootStatus] = useState<NetbootStatus | null>(null);
  const [multiExecOpen, setMultiExecOpen] = useState<boolean>(false);
  const [batchStatuses, setBatchStatuses] = useState<
    Record<string, BatchHostStatusEvent>
  >({});

  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewTitle, setPreviewTitle] = useState("");
  const [previewSteps, setPreviewSteps] = useState<DryRunStepPreview[]>([]);
  const [reconnectingNewIp, setReconnectingNewIp] = useState<string | null>(
    null
  );

  // 加密保险箱 (vault.enc) 状态与弹窗
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  const [vaultModalOpen, setVaultModalOpen] = useState<boolean>(false);
  const [vaultMasterPwd, setVaultMasterPwd] = useState<string>("");
  const [vaultConfirmPwd, setVaultConfirmPwd] = useState<string>("");
  const [vaultOldPwd, setVaultOldPwd] = useState<string>("");
  const [vaultNewPwd, setVaultNewPwd] = useState<string>("");
  const [vaultNewPwdConfirm, setVaultNewPwdConfirm] = useState<string>("");
  const [vaultBusy, setVaultBusy] = useState<boolean>(false);
  const [showChangeVaultPwd, setShowChangeVaultPwd] = useState<boolean>(false);

  // 三态 TOFU 指纹突变确认弹窗
  const [tofuMismatch, setTofuMismatch] = useState<TofuMismatchContext | null>(
    null
  );
  const [tofuEphemeral, setTofuEphemeral] = useState<boolean>(false);
  const [tofuBusy, setTofuBusy] = useState<boolean>(false);

  // 60s 死人开关回滚倒计时状态 (tabId -> RollbackGuardState)
  const [rollbackGuards, setRollbackGuards] = useState<
    Record<string, RollbackGuardState>
  >({});

  // 确保 activeTabId 始终有效
  const effectiveActiveId = useMemo(() => {
    if (tabs.some((t) => t.id === activeTabId)) return activeTabId;
    return tabs[0]?.id || "";
  }, [tabs, activeTabId]);

  const activeTabIdRef = useRef<string>(effectiveActiveId);
  activeTabIdRef.current = effectiveActiveId;

  const tabsRef = useRef<HostTabState[]>(tabs);
  tabsRef.current = tabs;

  const openTabIdsRef = useRef<Set<string>>(new Set(tabs.map((t) => t.id)));

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === effectiveActiveId) || tabs[0],
    [tabs, effectiveActiveId]
  );

  const loadLocalKeys = async () => {
    try {
      const [dir, keys] = await Promise.all([
        api.getLocalSshDir(),
        api.listLocalPrivateKeys(),
      ]);
      setLocalSshDir(dir);
      setLocalKeys(keys);
    } catch {
      // ignore outside tauri runtime
    }
  };

  const loadSavedHosts = async () => {
    try {
      const list = await api.getSavedHosts();
      setSavedHosts(list);
    } catch {
      // ignore
    }
  };

  const refreshVaultStatus = async () => {
    try {
      const st = await api.getVaultStatus();
      setVaultStatus(st);
    } catch {
      // ignore outside tauri runtime
    }
  };

  useEffect(() => {
    let disposed = false;
    loadLocalKeys();
    loadSavedHosts();
    refreshVaultStatus();
    api.getInitTemplates().then((v) => { if (!disposed) setTemplates(v); }).catch(() => {});
    api.getMirrorCandidates().then((v) => { if (!disposed) setMirrors(v); }).catch(() => {});
    api.getNetbootStatus().then((v) => { if (!disposed) setNetbootStatus(v); }).catch(() => {});

    let unLog: (() => void) | undefined;
    let unProg: (() => void) | undefined;
    let unBatchSt: (() => void) | undefined;
    let unVaultLocked: (() => void) | undefined;

    // 50 台并发日志解耦：直接写入模块级 logStore（80ms 批量 flush + useSyncExternalStore），零根级 setTabs 克隆！
    api
      .onTabLog((payload) => {
        if (disposed || !openTabIdsRef.current.has(payload.tab_id)) return;
        logStore.appendLog(payload.tab_id, {
          timestamp: payload.timestamp,
          level: payload.level,
          step: payload.step,
          message: payload.message,
        });
        if (
          payload.tab_id === activeTabIdRef.current &&
          payload.level === "error"
        ) {
          setConsoleExpanded(true);
        }
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unLog = fn;
        }
      })
      .catch(() => {});

    api
      .onTabProgress((payload) => {
        if (disposed || !openTabIdsRef.current.has(payload.tab_id)) return;
        if (
          payload.tab_id === activeTabIdRef.current &&
          (payload.status === "running" || payload.status === "error")
        ) {
          setConsoleExpanded(true);
        }
        setTabs((prev) =>
          prev.map((t) =>
            t.id === payload.tab_id
              ? {
                  ...t,
                  execStatus:
                    payload.status === "error"
                      ? "error"
                      : payload.status === "done"
                        ? "success"
                        : "running",
                  progress: {
                    current: payload.current,
                    total: payload.total,
                    title: payload.title,
                    status: payload.status as "running" | "done" | "error",
                    new_target_ip: payload.new_target_ip,
                  },
                }
              : t
          )
        );
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unProg = fn;
        }
      })
      .catch(() => {});

    api
      .onBatchStatus((ev) => {
        if (disposed || !openTabIdsRef.current.has(ev.id)) return;
        setBatchStatuses((prev) => ({ ...prev, [ev.id]: ev }));
        if (ev.status === "success" || ev.status === "failed") {
          setTabs((prev) =>
            prev.map((t) =>
              t.id === ev.id
                ? {
                    ...t,
                    execStatus: ev.status === "success" ? "success" : "error",
                  }
                : t
            )
          );
        }
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unBatchSt = fn;
        }
      })
      .catch(() => {});

    api
      .onVaultLocked((payload) => {
        if (disposed) return;
        setVaultStatus(payload);
        message.info("加密保险箱因闲置已自动锁定");
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unVaultLocked = fn;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (unLog) unLog();
      if (unProg) unProg();
      if (unBatchSt) unBatchSt();
      if (unVaultLocked) unVaultLocked();
    };
  }, []);

  const updateTab = (
    tabId: string,
    updater: (prev: HostTabState) => HostTabState
  ) => {
    setTabs((prev) => prev.map((t) => (t.id === tabId ? updater(t) : t)));
  };

  const handleAddNewTab = () => {
    const nt = createEmptyTab(localKeys[0]?.path);
    openTabIdsRef.current.add(nt.id);
    setTabs((prev) => [...prev, nt]);
    setActiveTabId(nt.id);
  };

  const handleCloseTab = async (tabId: string) => {
    const curTabs = tabsRef.current;
    const target = curTabs.find((t) => t.id === tabId);
    if (target?.probe || target?.connecting) {
      api.disconnectTab(tabId).catch(() => {});
    }
    logStore.removeTabLogs(tabId);
    openTabIdsRef.current.delete(tabId);
    setBatchStatuses((prev) => {
      if (!(tabId in prev)) return prev;
      const next = { ...prev };
      delete next[tabId];
      return next;
    });
    setRollbackGuards((prev) => {
      if (!(tabId in prev)) return prev;
      const next = { ...prev };
      delete next[tabId];
      return next;
    });

    const fallbackTab = createEmptyTab(localKeys[0]?.path);
    const remainingSnapshot = curTabs.filter((t) => t.id !== tabId);
    let nextActiveId: string | null = null;
    if (remainingSnapshot.length === 0) {
      openTabIdsRef.current.add(fallbackTab.id);
      nextActiveId = fallbackTab.id;
    } else if (tabId === activeTabIdRef.current) {
      const idx = curTabs.findIndex((t) => t.id === tabId);
      const nextPick =
        remainingSnapshot[Math.max(0, idx - 1)] || remainingSnapshot[0];
      nextActiveId = nextPick.id;
    }

    setTabs((prev) => {
      const filtered = prev.filter((t) => t.id !== tabId);
      if (filtered.length === 0) {
        openTabIdsRef.current.add(fallbackTab.id);
        return [fallbackTab];
      }
      openTabIdsRef.current.delete(fallbackTab.id);
      return filtered;
    });
    if (nextActiveId !== null) {
      setActiveTabId(nextActiveId);
    }
  };

  const handleConnectTab = async (
    tabId: string,
    saveProfile: boolean,
    rememberSecret: boolean,
    overrideConn?: SshConnectionConfig
  ): Promise<boolean> => {
    const tabObj = tabsRef.current.find((t) => t.id === tabId);
    if (!tabObj) return false;
    const targetCfg = overrideConn || tabObj.conn;
    if (!targetCfg.host.trim()) {
      message.warning("请输入远端主机 IP 或域名");
      return false;
    }
    if (!targetCfg.username.trim()) {
      message.warning("请输入登录账号");
      return false;
    }

    updateTab(tabId, (t) => ({
      ...t,
      conn: targetCfg,
      connecting: true,
      connectError: null,
    }));

    try {
      const probe = await api.connectTab(
        tabId,
        targetCfg,
        saveProfile,
        undefined,
        rememberSecret
      );
      if (!openTabIdsRef.current.has(tabId)) {
        api.disconnectTab(tabId).catch(() => {});
        return false;
      }
      updateTab(tabId, (t) => ({
        ...t,
        connecting: false,
        probe,
        connectError: null,
        form: applyProbeDefaultsToForm(t.form, probe, localKeys[0]?.path),
      }));
      loadSavedHosts();
      refreshVaultStatus();
      message.success(`已连接 ${probe.hostname} (${probe.os_pretty_name})`);
      return true;
    } catch (e) {
      const errMsg = String(e);
      if (!openTabIdsRef.current.has(tabId)) return false;
      updateTab(tabId, (t) => ({
        ...t,
        connecting: false,
        connectError: errMsg,
      }));
      const parsedTofu = parseHostKeyMismatch(
        errMsg,
        targetCfg.host.trim(),
        targetCfg.port || 22
      );
      if (parsedTofu) {
        setTofuEphemeral(false);
        setTofuMismatch({
          tabId,
          ...parsedTofu,
          saveProfile,
          rememberSecret,
          conn: targetCfg,
        });
      } else {
        message.error(errMsg);
      }
      return false;
    }
  };

  const handleConfirmTofuMismatch = async () => {
    if (!tofuMismatch) return;
    setTofuBusy(true);
    try {
      await api.trustNewHostKey(
        tofuMismatch.host,
        tofuMismatch.port,
        tofuMismatch.algo,
        tofuMismatch.newFp,
        tofuEphemeral
      );
      const retryCtx = tofuMismatch;
      setTofuMismatch(null);
      message.success(`已信任新指纹 (${retryCtx.hostPort})，正在自动重试连接...`);
      await handleConnectTab(
        retryCtx.tabId,
        retryCtx.saveProfile,
        retryCtx.rememberSecret,
        retryCtx.conn
      );
    } catch (e) {
      message.error(`更新信任指纹失败: ${String(e)}`);
    } finally {
      setTofuBusy(false);
    }
  };

  const handleDisconnectTab = async (tabId: string) => {
    try {
      await api.disconnectTab(tabId);
    } catch {
      // ignore
    }
    updateTab(tabId, (t) => ({
      ...t,
      probe: null,
      execStatus: "idle",
      progress: null,
    }));
    message.info("已断开该主机连接");
  };

  const handleRefreshTabProbe = async (tabId: string) => {
    updateTab(tabId, (t) => ({ ...t, connecting: true }));
    try {
      const probe = await api.refreshTabProbe(tabId);
      updateTab(tabId, (t) => ({
        ...t,
        connecting: false,
        probe,
      }));
      message.success("已刷新主机系统画像");
    } catch (e) {
      updateTab(tabId, (t) => ({ ...t, connecting: false }));
      message.error(String(e));
    }
  };

  const handlePreviewTabPlan = async (tabId: string) => {
    const tabObj = tabsRef.current.find((t) => t.id === tabId);
    if (!tabObj) return;
    try {
      const osFam = tabObj.probe?.os_family || "linux";
      const steps = await api.previewTabPlan(
        tabId,
        formStateToBatchPlan(tabObj.form, osFam)
      );
      setPreviewTitle(
        `${tabObj.probe?.hostname || tabObj.conn.host} — 拓扑执行命令预览`
      );
      setPreviewSteps(steps);
      setPreviewOpen(true);
    } catch (e) {
      message.error(String(e));
    }
  };

  const startRollbackGuard = (
    tabId: string,
    timeoutSecs: number,
    expectedIp?: string,
    nextConn?: SshConnectionConfig
  ) => {
    if (timeoutSecs > 0) {
      setRollbackGuards((prev) => ({
        ...prev,
        [tabId]: {
          deadline: Date.now() + timeoutSecs * 1000,
          expectedIp,
          nextConn,
        },
      }));
    }
  };

  const clearRollbackGuard = useCallback((tabId: string) => {
    setRollbackGuards((prev) => {
      if (!(tabId in prev)) return prev;
      const next = { ...prev };
      delete next[tabId];
      return next;
    });
  }, []);

  const handleClearActiveRollbackGuard = useCallback(() => {
    if (effectiveActiveId) {
      clearRollbackGuard(effectiveActiveId);
    }
  }, [effectiveActiveId, clearRollbackGuard]);

  const handleReconnectAndConfirmGuard = async (
    tabId: string,
    nextConn: SshConnectionConfig
  ) => {
    const connected = await handleConnectTab(tabId, false, false, nextConn);
    if (!connected) return;
    try {
      const res = await api.confirmNetworkRollbackGuard(tabId);
      clearRollbackGuard(tabId);
      message.success(
        res.message || "已成功重连新 IP 并取消远端自动回滚定时"
      );
    } catch (e) {
      message.error(`已重连新 IP，但取消回滚失败: ${String(e)}`);
    }
  };

  const handleExecuteTabPlan = async (tabId: string) => {
    const tabObj = tabsRef.current.find((t) => t.id === tabId);
    if (!tabObj) return;
    const osFam = tabObj.probe?.os_family || "linux";
    const plan = formStateToBatchPlan(tabObj.form, osFam);

    setConsoleExpanded(true);
    updateTab(tabId, (t) => ({
      ...t,
      execStatus: "running",
    }));

    const guardSecs = (() => {
      if (osFam === "windows" && plan.windows_plan) {
        const ipGuard = plan.windows_plan.enable_ip_change
          ? plan.windows_plan.ip_config?.rollback_timeout_secs ?? 0
          : 0;
        const fwGuard = plan.windows_plan.enable_firewall_mgmt
          ? plan.windows_plan.firewall_mgmt?.rollback_timeout_secs ?? 0
          : 0;
        return Math.max(ipGuard, fwGuard);
      }
      if (osFam === "esxi" && plan.esxi_plan) {
        const ipGuard = plan.esxi_plan.enable_ip_change
          ? plan.esxi_plan.ip_config?.rollback_timeout_secs ?? 0
          : 0;
        const fwGuard = plan.esxi_plan.enable_firewall_mgmt
          ? plan.esxi_plan.rollback_timeout_secs ?? 0
          : 0;
        return Math.max(ipGuard, fwGuard);
      }
      const ipGuard = plan.enable_ip_change
        ? plan.ip_config?.rollback_timeout_secs ?? 0
        : 0;
      const fwGuard = plan.enable_firewall_mgmt
        ? plan.firewall_mgmt?.rollback_timeout_secs ?? 0
        : 0;
      return Math.max(ipGuard, fwGuard);
    })();

    try {
      const res = await api.executeTabPlan(tabId, plan);
      loadLocalKeys();
      if (res.new_target_ip && res.new_target_ip !== tabObj.conn.host) {
        const sshTargetUser =
          osFam === "windows"
            ? plan.windows_plan?.enable_ssh_key
              ? plan.windows_plan.ssh_key?.target_username
              : undefined
            : osFam === "esxi"
              ? plan.esxi_plan?.enable_ssh_key
                ? plan.esxi_plan.ssh_key?.target_username
                : undefined
              : plan.enable_ssh_key
                ? plan.ssh_key?.target_username
                : undefined;
        const latestConn = tabsRef.current.find((t) => t.id === tabId)?.conn || tabObj.conn;
        const nextConn: SshConnectionConfig = {
          ...latestConn,
          host: res.new_target_ip,
          ...(res.generated_key_path
            ? {
                auth_method: "private_key",
                private_key_path: res.generated_key_path,
              }
            : {}),
          ...(sshTargetUser ? { username: sshTargetUser } : {}),
        };
        if (guardSecs > 0) {
          startRollbackGuard(tabId, guardSecs, res.new_target_ip, nextConn);
        }
        setReconnectingNewIp(res.new_target_ip);
        setTimeout(async () => {
          try {
            if (!openTabIdsRef.current.has(tabId)) return;
            await handleConnectTab(tabId, false, false, nextConn);
          } finally {
            setReconnectingNewIp(null);
          }
        }, 3800);
      } else {
        if (guardSecs > 0) {
          startRollbackGuard(tabId, guardSecs);
        }
        const freshProbe = await api.refreshTabProbe(tabId);
        updateTab(tabId, (t) => ({
          ...t,
          probe: freshProbe,
          execStatus: "success",
        }));
        message.success(res.summary);
      }
    } catch (e) {
      updateTab(tabId, (t) => ({ ...t, execStatus: "error" }));
      setConsoleExpanded(true);
      message.error(String(e));
    }
  };

  const handleBatchAddTabs = async (
    seeds: BatchTabSeed[],
    concurrency: number
  ) => {
    if (seeds.length === 0) return;

    const newTabs: HostTabState[] = seeds.map((seed) => {
      const base = createEmptyTab(localKeys[0]?.path);
      base.conn = seed.config;
      base.connecting = true;
      if (seed.targetHostname) {
        base.form.checkHostname = true;
        base.form.newHostname = seed.targetHostname;
      }
      if (
        seed.targetStaticIp ||
        seed.targetGateway ||
        (seed.targetDnsServers && seed.targetDnsServers.length > 0) ||
        seed.targetVlanId !== undefined ||
        seed.targetNicName
      ) {
        base.form.checkIpConfig = Boolean(seed.targetStaticIp || seed.targetVlanId !== undefined);
        if (seed.targetStaticIp) {
          base.form.ipMode = "static";
          base.form.ipCidr = seed.targetStaticIp;
        }
        if (seed.targetGateway) base.form.ipGateway = seed.targetGateway;
        if (seed.targetDnsServers && seed.targetDnsServers.length > 0) {
          base.form.ipDnsText = seed.targetDnsServers.join(", ");
        }
        if (seed.targetVlanId !== undefined) {
          base.form.ipVlanId = seed.targetVlanId;
        }
        if (seed.targetNicName) {
          base.form.ipNicName = seed.targetNicName;
        }
      }
      return base;
    });

    for (const nt of newTabs) {
      openTabIdsRef.current.add(nt.id);
    }
    setTabs((prev) => {
      if (prev.length === 1 && !prev[0].probe && !prev[0].conn.host.trim()) {
        openTabIdsRef.current.delete(prev[0].id);
        return newTabs;
      }
      return [...prev, ...newTabs];
    });
    setActiveTabId(newTabs[0].id);

    try {
      const results = await api.connectTabsConcurrent(
        newTabs.map((t, idx) => ({
          tab_id: t.id,
          config: t.conn,
          target_hostname: seeds[idx].targetHostname,
          target_static_ip: seeds[idx].targetStaticIp,
          target_gateway: seeds[idx].targetGateway,
          target_dns_servers: seeds[idx].targetDnsServers,
          target_vlan_id: seeds[idx].targetVlanId,
          target_nic_name: seeds[idx].targetNicName,
        })),
        concurrency
      );

      let okCount = 0;
      setTabs((prev) =>
        prev.map((t) => {
          const r = results.find((item) => item.tab_id === t.id);
          if (!r) return t;
          if (r.ok && r.probe) {
            okCount += 1;
            return {
              ...t,
              connecting: false,
              probe: r.probe,
              connectError: null,
              form: applyProbeDefaultsToForm(t.form, r.probe, localKeys[0]?.path),
            };
          }
          return {
            ...t,
            connecting: false,
            connectError: r.error || "连接失败",
          };
        })
      );
      message.success(
        `批量连接完成：${okCount}/${results.length} 台主机已就绪，可切换标签核对或点击「多线程并发执行」`
      );
    } catch (e) {
      message.error(String(e));
    }
  };

  // Vault Modal actions
  const handleInitOrUnlockVault = async () => {
    if (!vaultMasterPwd.trim()) {
      message.warning("请输入保险箱主密码");
      return;
    }
    if (!vaultStatus?.vault_exists && vaultMasterPwd !== vaultConfirmPwd) {
      message.warning("两次输入的主密码不一致");
      return;
    }
    setVaultBusy(true);
    try {
      const next = await api.initOrUnlockVault(vaultMasterPwd);
      setVaultStatus(next);
      setVaultMasterPwd("");
      setVaultConfirmPwd("");
      loadSavedHosts();
      message.success(
        vaultStatus?.vault_exists
          ? "加密保险箱已解锁"
          : "已创建并解锁本地加密保险箱 (vault.enc)"
      );
      setVaultModalOpen(false);
    } catch (e) {
      message.error(String(e));
    } finally {
      setVaultBusy(false);
    }
  };

  const handleLockVault = async () => {
    setVaultBusy(true);
    try {
      const next = await api.lockVault();
      setVaultStatus(next);
      setShowChangeVaultPwd(false);
      message.info("加密保险箱已锁定，内存密钥已立即擦除");
    } catch (e) {
      message.error(String(e));
    } finally {
      setVaultBusy(false);
    }
  };

  const handleChangeVaultPassword = async () => {
    if (!vaultOldPwd || !vaultNewPwd) {
      message.warning("请填写原主密码与新主密码");
      return;
    }
    if (vaultNewPwd !== vaultNewPwdConfirm) {
      message.warning("两次输入的新主密码不一致");
      return;
    }
    setVaultBusy(true);
    try {
      const next = await api.changeVaultMasterPassword(vaultOldPwd, vaultNewPwd);
      setVaultStatus(next);
      setVaultOldPwd("");
      setVaultNewPwd("");
      setVaultNewPwdConfirm("");
      setShowChangeVaultPwd(false);
      message.success("保险箱主密码已修改并重新加密保存");
    } catch (e) {
      message.error(String(e));
    } finally {
      setVaultBusy(false);
    }
  };

  const connectedTabCount = useMemo(
    () => tabs.filter((t) => t.probe !== null && !t.probe.is_live_installer).length,
    [tabs]
  );

  return (
    <div className="app-shell">
      <BrowserTabBar
        tabs={tabs}
        activeTabId={effectiveActiveId}
        netbootRunning={Boolean(netbootStatus?.running)}
        vaultStatus={vaultStatus}
        onSelectTab={setActiveTabId}
        onCloseTab={handleCloseTab}
        onAddNewTab={handleAddNewTab}
        onOpenBatchAddModal={() => setBatchAddOpen(true)}
        onOpenLiveIsoBuilder={() => setLiveIsoOpen(true)}
        onOpenNetbootServer={() => setNetbootOpen(true)}
        onOpenVaultModal={() => {
          refreshVaultStatus();
          setVaultModalOpen(true);
        }}
      />

      <div className="main-workspace-single">
        {activeTab && !activeTab.probe ? (
          <NewTabConnectView
            key={activeTab.id}
            tabId={activeTab.id}
            conn={activeTab.conn}
            connecting={activeTab.connecting}
            connectError={activeTab.connectError}
            savedHosts={savedHosts}
            localKeys={localKeys}
            localSshDir={localSshDir}
            vaultStatus={vaultStatus}
            onOpenVaultModal={() => {
              refreshVaultStatus();
              setVaultModalOpen(true);
            }}
            onChangeConn={(nextConn) =>
              updateTab(activeTab.id, (t) => ({ ...t, conn: nextConn }))
            }
            onConnect={(saveP, remS, ov) =>
              handleConnectTab(activeTab.id, saveP, remS, ov)
            }
            onRefreshLocalKeys={loadLocalKeys}
            onRefreshSavedHosts={loadSavedHosts}
            onOpenBatchAddModal={() => setBatchAddOpen(true)}
          />
        ) : activeTab ? (
          <HostConfigPage
            key={activeTab.id}
            tab={activeTab}
            connectedTabCount={connectedTabCount}
            localKeys={localKeys}
            localSshDir={localSshDir}
            templates={templates}
            mirrors={mirrors}
            rollbackGuard={rollbackGuards[activeTab.id]}
            onStartRollbackGuard={(secs) => startRollbackGuard(activeTab.id, secs)}
            onClearRollbackGuard={handleClearActiveRollbackGuard}
            onReconnectAndConfirmGuard={(nextConn) =>
              handleReconnectAndConfirmGuard(activeTab.id, nextConn)
            }
            onRefreshLocalKeys={loadLocalKeys}
            onRefreshTemplates={setTemplates}
            onUpdateForm={(patch: Partial<HostFormState>) =>
              updateTab(activeTab.id, (t) => ({
                ...t,
                form: { ...t.form, ...patch },
              }))
            }
            onReplaceForm={(nextForm: HostFormState) =>
              updateTab(activeTab.id, (t) => ({ ...t, form: nextForm }))
            }
            onRefreshProbe={() => handleRefreshTabProbe(activeTab.id)}
            onDisconnect={() => handleDisconnectTab(activeTab.id)}
            onPreviewPlan={() => handlePreviewTabPlan(activeTab.id)}
            onExecuteCurrentTab={() => handleExecuteTabPlan(activeTab.id)}
            onOpenMultiTabExec={() => setMultiExecOpen(true)}
            onProbeUpdated={(nextProbe) =>
              updateTab(activeTab.id, (t) => ({ ...t, probe: nextProbe }))
            }
          />
        ) : null}
      </div>

      <LiveConsole
        tabId={activeTab?.id}
        progress={activeTab?.progress || null}
        expanded={consoleExpanded}
        tall={consoleTall}
        onToggleExpand={() => setConsoleExpanded((v) => !v)}
        onToggleTall={() => setConsoleTall((v) => !v)}
        onClear={() => {
          if (activeTab) {
            logStore.clearTabLogs(activeTab.id);
            updateTab(activeTab.id, (t) => ({
              ...t,
              progress: null,
            }));
          }
        }}
      />

      <BatchAddTabsModal
        open={batchAddOpen}
        savedHosts={savedHosts}
        localKeys={localKeys}
        localSshDir={localSshDir}
        vaultStatus={vaultStatus}
        onOpenVaultModal={() => {
          refreshVaultStatus();
          setVaultModalOpen(true);
        }}
        onClose={() => setBatchAddOpen(false)}
        onRefreshLocalKeys={loadLocalKeys}
        onSubmitBatchTabs={handleBatchAddTabs}
      />

      {activeTab && (
        <MultiTabExecModal
          open={multiExecOpen}
          tabs={tabs}
          activeTab={activeTab}
          batchStatuses={batchStatuses}
          onClose={() => setMultiExecOpen(false)}
          onUpdateTabForm={(tabId, patch) =>
            updateTab(tabId, (t) => ({
              ...t,
              form: { ...t.form, ...patch },
            }))
          }
          onJumpToTab={setActiveTabId}
        />
      )}

      <CommandPreviewModal
        open={previewOpen}
        title={previewTitle}
        steps={previewSteps}
        onClose={() => setPreviewOpen(false)}
      />

      <LiveIsoBuilderModal
        open={liveIsoOpen}
        localKeys={localKeys}
        localSshDir={localSshDir}
        onClose={() => setLiveIsoOpen(false)}
      />

      <NetbootServerModal
        open={netbootOpen}
        status={netbootStatus}
        onStatusChange={setNetbootStatus}
        onClose={() => setNetbootOpen(false)}
      />

      {/* 加密保险箱 (vault.enc) 管理弹窗 */}
      <Modal
        open={vaultModalOpen}
        onCancel={() => {
          setVaultModalOpen(false);
          setVaultMasterPwd("");
          setVaultConfirmPwd("");
          setShowChangeVaultPwd(false);
        }}
        width={480}
        footer={null}
        title={
          <Space>
            {vaultStatus?.unlocked ? (
              <UnlockOutlined style={{ color: "#52c41a" }} />
            ) : (
              <LockOutlined style={{ color: "#d48806" }} />
            )}
            <span>
              加密凭据保险箱 (vault.enc · AES-256-GCM + Argon2id)
            </span>
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: "100%" }}>
          <Alert
            type={vaultStatus?.unlocked ? "success" : "info"}
            showIcon
            message={
              vaultStatus?.is_portable
                ? "当前处于 U 盘便携模式：凭据仅加密写入同目录 vault.enc，绝不留痕宿主机注册表或 Windows 凭据管理器"
                : "本地加密保险箱 (vault.enc)：用于安全存储已保存主机的 SSH 密码与私钥口令"
            }
            description={
              vaultStatus
                ? `状态: ${
                    vaultStatus.unlocked
                      ? "已解锁"
                      : vaultStatus.vault_exists
                        ? "已锁定"
                        : "未初始化"
                  }${
                    vaultStatus.auto_lock_secs > 0
                      ? ` · 闲置自动锁定: ${Math.round(vaultStatus.auto_lock_secs / 60)} 分钟`
                      : ""
                  }`
                : undefined
            }
          />

          {!vaultStatus?.unlocked ? (
            <Form layout="vertical" onFinish={handleInitOrUnlockVault}>
              <Form.Item
                label={
                  vaultStatus?.vault_exists
                    ? "输入保险箱主密码解锁"
                    : "设置全新保险箱主密码（建议 >= 8 位）"
                }
                required
              >
                <Input.Password
                  autoFocus
                  prefix={<KeyOutlined />}
                  placeholder="输入主密码..."
                  value={vaultMasterPwd}
                  onChange={(e) => setVaultMasterPwd(e.target.value)}
                  onPressEnter={handleInitOrUnlockVault}
                />
              </Form.Item>
              {!vaultStatus?.vault_exists && (
                <Form.Item label="确认主密码" required>
                  <Input.Password
                    prefix={<KeyOutlined />}
                    placeholder="再次输入主密码确认..."
                    value={vaultConfirmPwd}
                    onChange={(e) => setVaultConfirmPwd(e.target.value)}
                    onPressEnter={handleInitOrUnlockVault}
                  />
                </Form.Item>
              )}
              <Space style={{ width: "100%", justifyContent: "flex-end" }}>
                <Button onClick={() => setVaultModalOpen(false)}>取消</Button>
                <Button
                  type="primary"
                  icon={<UnlockOutlined />}
                  loading={vaultBusy}
                  onClick={handleInitOrUnlockVault}
                >
                  {vaultStatus?.vault_exists ? "解锁保险箱" : "初始化并解锁"}
                </Button>
              </Space>
            </Form>
          ) : (
            <>
              <Space wrap style={{ width: "100%", justifyContent: "space-between" }}>
                <Button
                  icon={<KeyOutlined />}
                  onClick={() => setShowChangeVaultPwd((v) => !v)}
                >
                  {showChangeVaultPwd ? "收起修改主密码" : "修改主密码"}
                </Button>
                <Button
                  danger
                  type="primary"
                  icon={<LockOutlined />}
                  loading={vaultBusy}
                  onClick={handleLockVault}
                >
                  一键锁定保险箱
                </Button>
              </Space>

              {showChangeVaultPwd && (
                <>
                  <Divider style={{ margin: "6px 0" }} />
                  <Form layout="vertical">
                    <Form.Item label="当前主密码" style={{ marginBottom: 8 }}>
                      <Input.Password
                        value={vaultOldPwd}
                        onChange={(e) => setVaultOldPwd(e.target.value)}
                      />
                    </Form.Item>
                    <Form.Item label="新主密码" style={{ marginBottom: 8 }}>
                      <Input.Password
                        value={vaultNewPwd}
                        onChange={(e) => setVaultNewPwd(e.target.value)}
                      />
                    </Form.Item>
                    <Form.Item label="确认新主密码" style={{ marginBottom: 12 }}>
                      <Input.Password
                        value={vaultNewPwdConfirm}
                        onChange={(e) => setVaultNewPwdConfirm(e.target.value)}
                      />
                    </Form.Item>
                    <Space style={{ width: "100%", justifyContent: "flex-end" }}>
                      <Button onClick={() => setShowChangeVaultPwd(false)}>取消</Button>
                      <Button
                        type="primary"
                        loading={vaultBusy}
                        onClick={handleChangeVaultPassword}
                      >
                        保存新主密码
                      </Button>
                    </Space>
                  </Form>
                </>
              )}
            </>
          )}
        </Space>
      </Modal>

      {/* 三态 TOFU 主机密钥指纹突变确认弹窗 */}
      <Modal
        open={Boolean(tofuMismatch)}
        onCancel={() => !tofuBusy && setTofuMismatch(null)}
        closable={!tofuBusy}
        maskClosable={false}
        width={620}
        title={
          <Space>
            <ExclamationCircleFilled style={{ color: "#ef4444", fontSize: 18 }} />
            <span style={{ color: "#cf1322", fontWeight: 700 }}>
              安全警告：SSH 主机指纹发生突变（TOFU 校验拦截）
            </span>
          </Space>
        }
        footer={[
          <Button
            key="abort"
            type="primary"
            disabled={tofuBusy}
            onClick={() => setTofuMismatch(null)}
          >
            中止连接（安全推荐）
          </Button>,
          <Button
            key="trust"
            danger
            icon={<SafetyOutlined />}
            loading={tofuBusy}
            onClick={handleConfirmTofuMismatch}
          >
            确认系重装/克隆，信任新指纹并重试连接
          </Button>,
        ]}
      >
        {tofuMismatch && (
          <Space direction="vertical" size={12} style={{ width: "100%" }}>
            <Alert
              type="error"
              showIcon
              message={`目标主机 ${tofuMismatch.hostPort} 返回了与历史记录不一致的 SSH 主机公钥指纹！`}
              description="如果该主机刚刚重装了系统、切换为 Live 装机盘、或由克隆模板重建了 Host Key，可确认后信任新指纹并继续。否则可能存在局域网 IP 冲突或中间人攻击（MITM），请立即中止连接核查！"
            />
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <Tag color="red">目标地址: {tofuMismatch.hostPort}</Tag>
              <Tag color="orange">密钥算法: {tofuMismatch.algo}</Tag>
            </div>
            <div>
              <Typography.Text strong style={{ fontSize: 12, color: "#15803d" }}>
                历史已信任旧指纹 (Known Host):
              </Typography.Text>
              <div
                className="tofu-fp-box"
                style={{
                  background: "#f0fdf4",
                  border: "1px solid #bbf7d0",
                  color: "#166534",
                  marginTop: 4,
                }}
              >
                {tofuMismatch.oldFp}
              </div>
            </div>
            <div>
              <Typography.Text strong style={{ fontSize: 12, color: "#cf1322" }}>
                本次收到的新指纹 (New / Changed):
              </Typography.Text>
              <div
                className="tofu-fp-box"
                style={{
                  background: "#fff1f0",
                  border: "1px solid #ffa39e",
                  color: "#a8071a",
                  marginTop: 4,
                }}
              >
                {tofuMismatch.newFp}
              </div>
            </div>
            <Checkbox
              checked={tofuEphemeral}
              onChange={(e) => setTofuEphemeral(e.target.checked)}
            >
              标记为临时 Live 引导盘指纹（仅本次临时会话，避免污染生产系统指纹记录）
            </Checkbox>
          </Space>
        )}
      </Modal>

      <Modal
        open={!!reconnectingNewIp}
        closable={false}
        footer={null}
        title="正在切换远端主机静态 IP 并自动重连..."
      >
        <Alert
          type="info"
          showIcon
          message={`目标主机正在切换至新 IP: ${reconnectingNewIp}`}
          description="请稍候约 3~4 秒，工具将自动把当前标签页的连接目标更新为新 IP 并重新探测（若启用了 60s 死人开关，重连成功后请点击顶部确认按钮取消回滚）..."
        />
      </Modal>
    </div>
  );
};

export default App;
