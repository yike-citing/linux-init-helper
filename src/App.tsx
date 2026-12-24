import React, { useEffect, useMemo, useState } from "react";
import { Alert, Modal, message } from "antd";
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
import {
  applyProbeDefaultsToForm,
  createDefaultFormState,
  formStateToBatchPlan,
  type HostFormState,
  type HostTabState,
} from "./utils/planMapper";
import type {
  BatchHostStatusEvent,
  DryRunStepPreview,
  InitTemplate,
  LocalKeyFileCandidate,
  MirrorCandidate,
  NetbootStatus,
  SavedHostProfile,
  SshConnectionConfig,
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
    logs: [],
    form: createDefaultFormState(null, defaultKeyPath),
  };
}

export const App: React.FC = () => {
  const [tabs, setTabs] = useState<HostTabState[]>(() => [createEmptyTab()]);
  const [activeTabId, setActiveTabId] = useState<string>(() => "");

  const [localKeys, setLocalKeys] = useState<LocalKeyFileCandidate[]>([]);
  const [localSshDir, setLocalSshDir] = useState<string>("");
  const [savedHosts, setSavedHosts] = useState<SavedHostProfile[]>([]);
  const [templates, setTemplates] = useState<InitTemplate[]>([]);
  const [mirrors, setMirrors] = useState<MirrorCandidate[]>([]);

  const [consoleExpanded, setConsoleExpanded] = useState<boolean>(true);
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

  // 确保 activeTabId 始终有效
  const effectiveActiveId = useMemo(() => {
    if (tabs.some((t) => t.id === activeTabId)) return activeTabId;
    return tabs[0]?.id || "";
  }, [tabs, activeTabId]);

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

  useEffect(() => {
    loadLocalKeys();
    loadSavedHosts();
    api.getInitTemplates().then(setTemplates).catch(() => {});
    api.getMirrorCandidates().then(setMirrors).catch(() => {});
    api.getNetbootStatus().then(setNetbootStatus).catch(() => {});

    let unLog: (() => void) | undefined;
    let unProg: (() => void) | undefined;
    let unBatchSt: (() => void) | undefined;

    api
      .onTabLog((payload) => {
        setTabs((prev) =>
          prev.map((t) =>
            t.id === payload.tab_id
              ? {
                  ...t,
                  logs: [
                    ...t.logs.slice(-800),
                    {
                      timestamp: payload.timestamp,
                      level: payload.level,
                      step: payload.step,
                      message: payload.message,
                    },
                  ],
                }
              : t
          )
        );
      })
      .then((fn) => {
        unLog = fn;
      })
      .catch(() => {});

    api
      .onTabProgress((payload) => {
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
        unProg = fn;
      })
      .catch(() => {});

    api
      .onBatchStatus((ev) => {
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
        unBatchSt = fn;
      })
      .catch(() => {});

    return () => {
      if (unLog) unLog();
      if (unProg) unProg();
      if (unBatchSt) unBatchSt();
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
    setTabs((prev) => [...prev, nt]);
    setActiveTabId(nt.id);
  };

  const handleCloseTab = async (tabId: string) => {
    const target = tabs.find((t) => t.id === tabId);
    if (target?.probe) {
      api.disconnectTab(tabId).catch(() => {});
    }
    setTabs((prev) => {
      const remaining = prev.filter((t) => t.id !== tabId);
      if (remaining.length === 0) {
        const fresh = createEmptyTab(localKeys[0]?.path);
        setActiveTabId(fresh.id);
        return [fresh];
      }
      if (tabId === effectiveActiveId) {
        const idx = prev.findIndex((t) => t.id === tabId);
        const nextPick = remaining[Math.max(0, idx - 1)] || remaining[0];
        setActiveTabId(nextPick.id);
      }
      return remaining;
    });
  };

  const handleConnectTab = async (
    tabId: string,
    saveProfile: boolean,
    rememberSecret: boolean,
    overrideConn?: SshConnectionConfig
  ) => {
    const tabObj = tabs.find((t) => t.id === tabId);
    if (!tabObj) return;
    const targetCfg = overrideConn || tabObj.conn;
    if (!targetCfg.host.trim()) {
      message.warning("请输入远端 Linux 主机 IP 或域名");
      return;
    }
    if (!targetCfg.username.trim()) {
      message.warning("请输入登录账号");
      return;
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
      updateTab(tabId, (t) => ({
        ...t,
        connecting: false,
        probe,
        connectError: null,
        form: applyProbeDefaultsToForm(t.form, probe, localKeys[0]?.path),
      }));
      loadSavedHosts();
      message.success(`已连接 ${probe.hostname} (${probe.os_pretty_name})`);
    } catch (e) {
      const errMsg = String(e);
      updateTab(tabId, (t) => ({
        ...t,
        connecting: false,
        connectError: errMsg,
      }));
      message.error(errMsg);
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
    const tabObj = tabs.find((t) => t.id === tabId);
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

  const handleExecuteTabPlan = async (tabId: string) => {
    const tabObj = tabs.find((t) => t.id === tabId);
    if (!tabObj) return;
    const osFam = tabObj.probe?.os_family || "linux";
    const plan = formStateToBatchPlan(tabObj.form, osFam);

    updateTab(tabId, (t) => ({
      ...t,
      execStatus: "running",
    }));

    try {
      const res = await api.executeTabPlan(tabId, plan);
      loadLocalKeys();
      if (res.new_target_ip && res.new_target_ip !== tabObj.conn.host) {
        setReconnectingNewIp(res.new_target_ip);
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
        const nextConn: SshConnectionConfig = {
          ...tabObj.conn,
          host: res.new_target_ip,
          ...(res.generated_key_path
            ? {
                auth_method: "private_key",
                private_key_path: res.generated_key_path,
              }
            : {}),
          ...(sshTargetUser ? { username: sshTargetUser } : {}),
        };
        setTimeout(async () => {
          try {
            await handleConnectTab(tabId, true, true, nextConn);
          } finally {
            setReconnectingNewIp(null);
          }
        }, 3800);
      } else {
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
      if (seed.targetStaticIp) {
        base.form.checkIpConfig = true;
        base.form.ipMode = "static";
        base.form.ipCidr = seed.targetStaticIp;
        if (seed.targetGateway) base.form.ipGateway = seed.targetGateway;
      }
      return base;
    });

    setTabs((prev) => {
      // 如果当前只有一个尚未连接的空白占位标签，则直接替换它，保持标签栏干净
      if (prev.length === 1 && !prev[0].probe && !prev[0].conn.host.trim()) {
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

  const connectedTabCount = useMemo(
    () => tabs.filter((t) => t.probe !== null).length,
    [tabs]
  );

  return (
    <div className="app-shell">
      <BrowserTabBar
        tabs={tabs}
        activeTabId={effectiveActiveId}
        netbootRunning={Boolean(netbootStatus?.running)}
        onSelectTab={setActiveTabId}
        onCloseTab={handleCloseTab}
        onAddNewTab={handleAddNewTab}
        onOpenBatchAddModal={() => setBatchAddOpen(true)}
        onOpenLiveIsoBuilder={() => setLiveIsoOpen(true)}
        onOpenNetbootServer={() => setNetbootOpen(true)}
      />

      <div className="main-workspace-single">
        {activeTab && !activeTab.probe ? (
          <NewTabConnectView
            tabId={activeTab.id}
            conn={activeTab.conn}
            connecting={activeTab.connecting}
            connectError={activeTab.connectError}
            savedHosts={savedHosts}
            localKeys={localKeys}
            localSshDir={localSshDir}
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
            tab={activeTab}
            connectedTabCount={connectedTabCount}
            localKeys={localKeys}
            localSshDir={localSshDir}
            templates={templates}
            mirrors={mirrors}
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
        logs={activeTab?.logs || []}
        progress={activeTab?.progress || null}
        expanded={consoleExpanded}
        tall={consoleTall}
        onToggleExpand={() => setConsoleExpanded((v) => !v)}
        onToggleTall={() => setConsoleTall((v) => !v)}
        onClear={() => {
          if (activeTab) {
            updateTab(activeTab.id, (t) => ({
              ...t,
              logs: [],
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
          description="请稍候约 3~4 秒，工具将自动把当前标签页的连接目标更新为新 IP 并重新探测..."
        />
      </Modal>
    </div>
  );
};

export default App;
