import React, { useMemo, useRef, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Input,
  InputNumber,
  Modal,
  Progress,
  Radio,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from "antd";
import {
  ApiOutlined,
  CheckCircleFilled,
  CloseCircleFilled,
  DownloadOutlined,
  ExclamationCircleFilled,
  EyeOutlined,
  LoadingOutlined,
  RocketOutlined,
  StopOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  BatchHostItem,
  BatchHostPingResult,
  BatchHostStatusEvent,
  IpConfigReq,
  MultiTabExecItem,
  MultiTabHostOverride,
  OsFamily,
} from "../types";
import { osFamilyLabel } from "../utils/multiOsForm";
import {
  countCheckedItems,
  findDestructiveDiskTasks,
  formStateToBatchPlan,
  type HostFormState,
  type HostTabState,
} from "../utils/planMapper";

interface Props {
  open: boolean;
  tabs: HostTabState[];
  activeTab: HostTabState;
  batchStatuses: Record<string, BatchHostStatusEvent>;
  onClose: () => void;
  onUpdateTabForm: (
    tabId: string,
    patch: Partial<HostFormState>
  ) => void;
  onJumpToTab: (tabId: string) => void;
}

interface HostOverrideView {
  osFam: OsFamily;
  hostnameChecked: boolean;
  hostnameValue: string;
  ipChecked: boolean;
  ipMode: "static" | "dhcp";
  ipCidr: string;
  gateway: string;
  dnsText: string;
  vlanId?: number;
  nicName: string;
}

function sanitizeSshAlias(raw: string): string {
  return raw
    .trim()
    .replace(/[.:%[\]\s/\\]+/g, "-")
    .replace(/[^a-zA-Z0-9_-]/g, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

function getHostOverride(row: HostTabState): HostOverrideView {
  const osFam: OsFamily = row.probe?.os_family || "linux";
  if (osFam === "windows") {
    const ip = row.form.win.ip_config;
    return {
      osFam,
      hostnameChecked: row.form.win.enable_computer_name,
      hostnameValue: row.form.win.computer_name || "",
      ipChecked: row.form.win.enable_ip_change,
      ipMode: ip?.mode || "static",
      ipCidr: ip?.ipv4_cidr || "",
      gateway: ip?.gateway || "",
      dnsText: (ip?.dns_servers || []).join(", "),
      vlanId: ip?.vlan_id,
      nicName: ip?.nic_name || row.probe?.nics.find((n) => n.is_primary)?.name || "auto",
    };
  }
  if (osFam === "esxi") {
    const ip = row.form.esxi.ip_config;
    return {
      osFam,
      hostnameChecked: row.form.esxi.enable_hostname,
      hostnameValue: row.form.esxi.fqdn_hostname || "",
      ipChecked: row.form.esxi.enable_ip_change,
      ipMode: ip?.mode || "static",
      ipCidr: ip?.ipv4_cidr || "",
      gateway: ip?.gateway || "",
      dnsText: (ip?.dns_servers || []).join(", "),
      vlanId: ip?.vlan_id,
      nicName: ip?.nic_name || "vmk0",
    };
  }
  return {
    osFam,
    hostnameChecked: row.form.checkHostname,
    hostnameValue: row.form.newHostname || "",
    ipChecked: row.form.checkIpConfig,
    ipMode: row.form.ipMode,
    ipCidr: row.form.ipCidr || "",
    gateway: row.form.ipGateway || "",
    dnsText: row.form.ipDnsText || "",
    vlanId: row.form.ipVlanId,
    nicName: row.form.ipNicName || row.probe?.nics.find((n) => n.is_primary)?.name || "auto",
  };
}

function parseDnsList(text: string): string[] {
  return text
    .split(/[,;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function tabToHostOverride(row: HostTabState): MultiTabHostOverride {
  const ov = getHostOverride(row);
  const dns = parseDnsList(ov.dnsText);
  return {
    tab_id: row.id,
    hostname:
      ov.hostnameChecked && ov.hostnameValue.trim()
        ? ov.hostnameValue.trim()
        : undefined,
    static_ip_cidr:
      ov.ipChecked && ov.ipMode === "static" && ov.ipCidr.trim()
        ? ov.ipCidr.trim()
        : undefined,
    gateway: ov.ipChecked && ov.gateway.trim() ? ov.gateway.trim() : undefined,
    dns_servers: ov.ipChecked && dns.length > 0 ? dns : undefined,
    vlan_id: ov.ipChecked && ov.vlanId !== undefined ? ov.vlanId : undefined,
    nic_name: ov.ipChecked && ov.nicName ? ov.nicName : undefined,
  };
}

function tabToBatchHostItem(row: HostTabState): BatchHostItem {
  const ov = getHostOverride(row);
  const dns = parseDnsList(ov.dnsText);
  return {
    id: row.id,
    remark: row.probe?.hostname,
    host: row.probe?.connected_host || row.conn.host,
    port: row.probe?.connected_port || row.conn.port,
    username: row.probe?.connected_user || row.conn.username,
    auth_method: row.conn.auth_method,
    password: row.conn.password,
    private_key_path: row.conn.private_key_path,
    passphrase: row.conn.passphrase,
    sudo_password: row.conn.sudo_password,
    target_hostname: ov.hostnameChecked && ov.hostnameValue.trim() ? ov.hostnameValue.trim() : undefined,
    target_static_ip:
      ov.ipChecked && ov.ipMode === "static" && ov.ipCidr.trim()
        ? ov.ipCidr.trim()
        : undefined,
    target_gateway: ov.ipChecked && ov.gateway.trim() ? ov.gateway.trim() : undefined,
    target_dns_servers: ov.ipChecked && dns.length > 0 ? dns : undefined,
    target_vlan_id: ov.ipChecked && ov.vlanId !== undefined ? ov.vlanId : undefined,
    target_nic_name: ov.ipChecked && ov.nicName ? ov.nicName : undefined,
  };
}

export const MultiTabExecModal: React.FC<Props> = ({
  open,
  tabs,
  activeTab,
  batchStatuses,
  onClose,
  onUpdateTabForm,
  onJumpToTab,
}) => {
  // 自动过滤排除 is_live_installer 内存临时装机节点，防止与生产运行机混跑
  const liveExcludedTabs = useMemo(
    () => tabs.filter((t) => t.probe?.is_live_installer),
    [tabs]
  );
  const eligibleTabs = useMemo(
    () => tabs.filter((t) => t.probe !== null && !t.probe.is_live_installer),
    [tabs]
  );

  const groupedByOs = useMemo(() => {
    const groups: { os: OsFamily; tabs: HostTabState[] }[] = [
      { os: "linux", tabs: [] },
      { os: "windows", tabs: [] },
      { os: "esxi", tabs: [] },
    ];
    for (const t of eligibleTabs) {
      const fam: OsFamily = t.probe?.os_family || "linux";
      const bucket = groups.find((g) => g.os === fam) || groups[0];
      bucket.tabs.push(t);
    }
    return groups.filter((g) => g.tabs.length > 0);
  }, [eligibleTabs]);

  const [selectedTabIds, setSelectedTabIds] = useState<string[]>(() =>
    eligibleTabs.map((t) => t.id)
  );
  const [planMode, setPlanMode] = useState<"sync_active" | "per_tab">(() =>
    activeTab.probe?.is_live_installer ? "per_tab" : "sync_active"
  );
  const [concurrency, setConcurrency] = useState<number>(6);
  const [continueOnError, setContinueOnError] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);
  const [pinging, setPinging] = useState<boolean>(false);
  const [pingResults, setPingResults] = useState<Record<string, BatchHostPingResult>>({});

  // 高危破坏性磁盘任务二次确认弹窗状态
  const [wipeConfirmCtx, setWipeConfirmCtx] = useState<{
    items: MultiTabExecItem[];
    targetDevice: string;
    details: string[];
  } | null>(null);
  const [wipeConfirmInput, setWipeConfirmInput] = useState<string>("");

  const wasOpenRef = useRef<boolean>(false);
  React.useEffect(() => {
    if (open && !wasOpenRef.current) {
      setSelectedTabIds(eligibleTabs.map((t) => t.id));
      if (activeTab.probe?.is_live_installer) {
        setPlanMode("per_tab");
      }
    } else if (open) {
      const validSet = new Set(eligibleTabs.map((t) => t.id));
      setSelectedTabIds((prev) => prev.filter((id) => validSet.has(id)));
    }
    wasOpenRef.current = open;
  }, [open, eligibleTabs, activeTab.probe?.is_live_installer]);

  const patchHostOverride = (
    row: HostTabState,
    changes: Partial<{
      hostnameChecked: boolean;
      hostnameValue: string;
      ipChecked: boolean;
      ipCidr: string;
      gateway: string;
      dnsText: string;
      vlanId: number | undefined;
      nicName: string;
    }>
  ) => {
    const osFam: OsFamily = row.probe?.os_family || "linux";
    if (osFam === "windows") {
      const curIp: IpConfigReq = row.form.win.ip_config || {
        nic_name: row.probe?.nics.find((n) => n.is_primary)?.name || "auto",
        mode: "static",
        ipv4_cidr: "",
        gateway: "",
        dns_servers: ["223.5.5.5", "119.29.29.29"],
        rollback_timeout_secs: 60,
      };
      const effectiveCidr =
        changes.ipCidr !== undefined ? changes.ipCidr : curIp.ipv4_cidr || "";
      const editedStaticCidr =
        changes.ipCidr !== undefined && Boolean(changes.ipCidr.trim());
      const toggledIpOnDirectly =
        changes.ipChecked === true &&
        !row.form.win.enable_ip_change &&
        changes.dnsText === undefined &&
        !("vlanId" in changes) &&
        changes.gateway === undefined;
      const switchToStatic =
        editedStaticCidr ||
        (toggledIpOnDirectly && Boolean(effectiveCidr.trim()));
      const nextIp: IpConfigReq = {
        ...curIp,
        ...(switchToStatic ? { mode: "static" } : {}),
        ...(changes.ipCidr !== undefined ? { ipv4_cidr: changes.ipCidr } : {}),
        ...(changes.gateway !== undefined ? { gateway: changes.gateway } : {}),
        ...(changes.dnsText !== undefined ? { dns_servers: parseDnsList(changes.dnsText) } : {}),
        ...("vlanId" in changes ? { vlan_id: changes.vlanId } : {}),
        ...(changes.nicName !== undefined ? { nic_name: changes.nicName } : {}),
      };
      onUpdateTabForm(row.id, {
        win: {
          ...row.form.win,
          ...(changes.hostnameChecked !== undefined
            ? { enable_computer_name: changes.hostnameChecked }
            : {}),
          ...(changes.hostnameValue !== undefined
            ? { computer_name: changes.hostnameValue }
            : {}),
          ...(changes.ipChecked !== undefined
            ? { enable_ip_change: changes.ipChecked }
            : {}),
          ip_config: nextIp,
        },
      });
      return;
    }

    if (osFam === "esxi") {
      const curIp: IpConfigReq = row.form.esxi.ip_config || {
        nic_name: "vmk0",
        mode: "static",
        ipv4_cidr: "",
        gateway: "",
        dns_servers: ["223.5.5.5"],
        rollback_timeout_secs: 60,
      };
      const effectiveCidr =
        changes.ipCidr !== undefined ? changes.ipCidr : curIp.ipv4_cidr || "";
      const editedStaticCidr =
        changes.ipCidr !== undefined && Boolean(changes.ipCidr.trim());
      const toggledIpOnDirectly =
        changes.ipChecked === true &&
        !row.form.esxi.enable_ip_change &&
        changes.dnsText === undefined &&
        !("vlanId" in changes) &&
        changes.gateway === undefined;
      const switchToStatic =
        editedStaticCidr ||
        (toggledIpOnDirectly && Boolean(effectiveCidr.trim()));
      const nextIp: IpConfigReq = {
        ...curIp,
        ...(switchToStatic ? { mode: "static" } : {}),
        ...(changes.ipCidr !== undefined ? { ipv4_cidr: changes.ipCidr } : {}),
        ...(changes.gateway !== undefined ? { gateway: changes.gateway } : {}),
        ...(changes.dnsText !== undefined ? { dns_servers: parseDnsList(changes.dnsText) } : {}),
        ...("vlanId" in changes ? { vlan_id: changes.vlanId } : {}),
        ...(changes.nicName !== undefined ? { nic_name: changes.nicName } : {}),
      };
      onUpdateTabForm(row.id, {
        esxi: {
          ...row.form.esxi,
          ...(changes.hostnameChecked !== undefined
            ? { enable_hostname: changes.hostnameChecked }
            : {}),
          ...(changes.hostnameValue !== undefined
            ? { fqdn_hostname: changes.hostnameValue }
            : {}),
          ...(changes.ipChecked !== undefined
            ? { enable_ip_change: changes.ipChecked }
            : {}),
          ip_config: nextIp,
        },
      });
      return;
    }

    // Linux
    const patch: Partial<HostFormState> = {};
    const effectiveCidr =
      changes.ipCidr !== undefined ? changes.ipCidr : row.form.ipCidr || "";
    const editedStaticCidr =
      changes.ipCidr !== undefined && Boolean(changes.ipCidr.trim());
    const toggledIpOnDirectly =
      changes.ipChecked === true &&
      !row.form.checkIpConfig &&
      changes.dnsText === undefined &&
      !("vlanId" in changes) &&
      changes.gateway === undefined;
    if (changes.hostnameChecked !== undefined) patch.checkHostname = changes.hostnameChecked;
    if (changes.hostnameValue !== undefined) patch.newHostname = changes.hostnameValue;
    if (changes.ipChecked !== undefined) {
      patch.checkIpConfig = changes.ipChecked;
      if (toggledIpOnDirectly && effectiveCidr.trim()) {
        patch.ipMode = "static";
      }
    }
    if (changes.ipCidr !== undefined) {
      patch.ipCidr = changes.ipCidr;
      if (editedStaticCidr) {
        patch.ipMode = "static";
      }
    }
    if (changes.gateway !== undefined) patch.ipGateway = changes.gateway;
    if (changes.dnsText !== undefined) patch.ipDnsText = changes.dnsText;
    if ("vlanId" in changes) patch.ipVlanId = changes.vlanId;
    if (changes.nicName !== undefined) {
      patch.ipNicName = changes.nicName;
      const found = row.probe?.nics.find((n) => n.name === changes.nicName);
      patch.ipConnectionName = found ? found.connection_name || undefined : undefined;
    }
    onUpdateTabForm(row.id, patch);
  };

  const handlePingSelected = async () => {
    const targets = eligibleTabs.filter((t) => selectedTabIds.includes(t.id));
    if (targets.length === 0) {
      message.warning("请至少勾选一台主机");
      return;
    }
    setPinging(true);
    try {
      const batchItems: BatchHostItem[] = targets.map(tabToBatchHostItem);
      const res = await api.pingBatchHosts(batchItems, concurrency);
      const map: Record<string, BatchHostPingResult> = {};
      let ok = 0;
      for (const r of res) {
        map[r.id] = r;
        if (r.reachable) ok += 1;
      }
      setPingResults((prev) => ({ ...prev, ...map }));
      message.success(`连通性检测完成：${ok}/${res.length} 台 SSH 端口可达`);
    } catch (e) {
      message.error(`批量测速失败: ${String(e)}`);
    } finally {
      setPinging(false);
    }
  };

  const executeItemsNow = async (items: MultiTabExecItem[]) => {
    setWipeConfirmCtx(null);
    setWipeConfirmInput("");
    setRunning(true);
    try {
      const summary = await api.executeTabsConcurrent({
        items,
        concurrency,
        continue_on_error: continueOnError,
      });
      if (summary.failed === 0 && summary.cancelled === 0) {
        message.success(
          `多线程并发执行全部成功！共 ${summary.succeeded}/${summary.total} 台，总耗时 ${(summary.duration_ms / 1000).toFixed(1)}s`
        );
      } else {
        message.warning(
          `并发执行结束：成功 ${summary.succeeded} 台，失败 ${summary.failed} 台，已取消 ${summary.cancelled} 台`
        );
      }
    } catch (e) {
      message.error(String(e));
    } finally {
      setRunning(false);
    }
  };

  const handleStart = async () => {
    const targets = eligibleTabs.filter((t) => selectedTabIds.includes(t.id));
    if (targets.length === 0) {
      message.warning("请至少勾选一台运行态主机标签");
      return;
    }

    const activeOs: OsFamily = activeTab.probe?.os_family || "linux";
    const activeIsLive = Boolean(activeTab.probe?.is_live_installer);
    const activePlan = formStateToBatchPlan(activeTab.form, activeOs);

    const items: MultiTabExecItem[] = targets.map((t) => {
      const tOs: OsFamily = t.probe?.os_family || "linux";
      const ov = getHostOverride(t);
      const batchHost = tabToBatchHostItem(t);
      const isDhcpOverride = ov.ipChecked && ov.ipMode === "dhcp";
      const hostOverride = isDhcpOverride ? undefined : tabToHostOverride(t);
      const tabOwnPlan = formStateToBatchPlan(t.form, tOs);

      if (planMode === "per_tab" || activeIsLive || tOs !== activeOs) {
        // per_tab 与异生态行：tabOwnPlan 已完整反映该标签页配置（含 DHCP / VLAN / DNS 与单机 local_ssh_alias），不传 host_override 避免覆写
        return {
          tab_id: t.id,
          plan: tabOwnPlan,
          host_override: undefined,
        };
      }

      const cloned = structuredClone(activePlan);

      // 安全硬防呆：sync_active 绝不向非当前标签页广播三生态破坏性磁盘任务！
      if (t.id !== activeTab.id) {
        cloned.enable_storage_mgmt = false;
        if (cloned.storage_mgmt) cloned.storage_mgmt.tasks = [];
        if (cloned.windows_plan) {
          cloned.windows_plan.enable_storage_mgmt = false;
          cloned.windows_plan.storage_tasks = [];
        }
        if (cloned.esxi_plan) {
          cloned.esxi_plan.enable_storage_mgmt = false;
          cloned.esxi_plan.datastore_tasks = [];
        }
      }

      // ===== Windows 同族策略同步 + 单机覆写保留 =====
      if (tOs === "windows" && cloned.windows_plan && tabOwnPlan.windows_plan) {
        const cw = cloned.windows_plan;
        const tw = tabOwnPlan.windows_plan;
        if (batchHost.target_hostname) {
          cw.enable_computer_name = true;
          cw.computer_name = batchHost.target_hostname;
        } else if (cw.enable_computer_name && targets.length > 1 && t.id !== activeTab.id) {
          cw.enable_computer_name = false;
        }
        if (tw.enable_ip_change && tw.ip_config) {
          cw.enable_ip_change = true;
          cw.ip_config = {
            ...tw.ip_config,
            // 严禁粗暴覆写为 "auto"：保留单机已选网卡
            nic_name: batchHost.target_nic_name || tw.ip_config.nic_name || "auto",
            ipv4_cidr: isDhcpOverride
              ? undefined
              : (batchHost.target_static_ip ?? tw.ip_config.ipv4_cidr),
            gateway: isDhcpOverride
              ? undefined
              : (batchHost.target_gateway ?? tw.ip_config.gateway),
            dns_servers: batchHost.target_dns_servers ?? tw.ip_config.dns_servers,
            vlan_id: batchHost.target_vlan_id ?? tw.ip_config.vlan_id,
          };
        } else if (t.id !== activeTab.id) {
          cw.enable_ip_change = false;
        }
        if (cw.enable_ssh_key && cw.ssh_key && t.probe) {
          if (!cw.ssh_key.target_username.trim()) {
            cw.ssh_key.target_username = t.probe.connected_user;
          }
          if (cw.ssh_key.write_local_ssh_config) {
            const alias = batchHost.target_hostname
              ? sanitizeSshAlias(batchHost.target_hostname)
              : `win-${sanitizeSshAlias(t.probe.connected_host)}`;
            cw.ssh_key.local_ssh_alias = alias;
          }
        }
        return { tab_id: t.id, plan: cloned, host_override: hostOverride };
      }

      // ===== ESXi 同族策略同步 + 单机覆写保留 =====
      if (tOs === "esxi" && cloned.esxi_plan && tabOwnPlan.esxi_plan) {
        const ce = cloned.esxi_plan;
        const te = tabOwnPlan.esxi_plan;
        if (batchHost.target_hostname) {
          ce.enable_hostname = true;
          ce.fqdn_hostname = batchHost.target_hostname;
        } else if (ce.enable_hostname && targets.length > 1 && t.id !== activeTab.id) {
          ce.enable_hostname = false;
        }
        if (te.enable_ip_change && te.ip_config) {
          ce.enable_ip_change = true;
          ce.ip_config = {
            ...te.ip_config,
            nic_name: batchHost.target_nic_name || te.ip_config.nic_name || "vmk0",
            ipv4_cidr: isDhcpOverride
              ? undefined
              : (batchHost.target_static_ip ?? te.ip_config.ipv4_cidr),
            gateway: isDhcpOverride
              ? undefined
              : (batchHost.target_gateway ?? te.ip_config.gateway),
            dns_servers: batchHost.target_dns_servers ?? te.ip_config.dns_servers,
            vlan_id: batchHost.target_vlan_id ?? te.ip_config.vlan_id,
          };
        } else if (t.id !== activeTab.id) {
          ce.enable_ip_change = false;
        }
        if (ce.enable_ssh_key && ce.ssh_key && t.probe) {
          if (!ce.ssh_key.target_username.trim()) {
            ce.ssh_key.target_username = t.probe.connected_user || "root";
          }
          if (ce.ssh_key.write_local_ssh_config) {
            const alias = batchHost.target_hostname
              ? sanitizeSshAlias(batchHost.target_hostname)
              : `esxi-${sanitizeSshAlias(t.probe.connected_host)}`;
            ce.ssh_key.local_ssh_alias = alias;
          }
        }
        return { tab_id: t.id, plan: cloned, host_override: hostOverride };
      }

      // ===== Linux 同族策略同步 + 单机覆写保留（保留各自网卡/网关/DNS/VLAN） =====
      if (batchHost.target_hostname) {
        cloned.enable_hostname = true;
        cloned.hostname = tabOwnPlan.hostname;
      } else if (activePlan.enable_hostname && targets.length > 1 && t.id !== activeTab.id) {
        cloned.enable_hostname = false;
      }

      if (t.form.checkIpConfig && tabOwnPlan.ip_config) {
        cloned.enable_ip_change = true;
        cloned.ip_config = {
          ...tabOwnPlan.ip_config,
          nic_name: batchHost.target_nic_name || tabOwnPlan.ip_config.nic_name || "auto",
          ipv4_cidr: isDhcpOverride
            ? undefined
            : (batchHost.target_static_ip ?? tabOwnPlan.ip_config.ipv4_cidr),
          gateway: isDhcpOverride
            ? undefined
            : (batchHost.target_gateway ?? tabOwnPlan.ip_config.gateway),
          dns_servers: batchHost.target_dns_servers ?? tabOwnPlan.ip_config.dns_servers,
          vlan_id: batchHost.target_vlan_id ?? tabOwnPlan.ip_config.vlan_id,
        };
      } else if (t.id !== activeTab.id) {
        cloned.enable_ip_change = false;
      }

      if (cloned.enable_ssh_key && cloned.ssh_key && t.probe) {
        if (!cloned.ssh_key.target_username.trim()) {
          cloned.ssh_key.target_username = t.probe.connected_user;
        }
        if (cloned.ssh_key.write_local_ssh_config) {
          const alias = batchHost.target_hostname
            ? sanitizeSshAlias(batchHost.target_hostname)
            : `linux-${sanitizeSshAlias(t.probe.connected_host)}`;
          cloned.ssh_key.local_ssh_alias = alias;
        }
      }

      return {
        tab_id: t.id,
        plan: cloned,
        host_override: hostOverride,
      };
    });

    // 提交执行前统一扫描全部待执行项中的高危破坏性磁盘任务，必须输入目标设备名二次确认！
    const destructiveDetails: string[] = [];
    let primaryTargetDevice = "";
    for (const item of items) {
      const row = targets.find((t) => t.id === item.tab_id);
      const tOs: OsFamily = row?.probe?.os_family || item.plan.target_os_family || "linux";
      const found = findDestructiveDiskTasks(item.plan, tOs);
      if (found) {
        if (!primaryTargetDevice) primaryTargetDevice = found.targetDevice;
        const hostLabel = row?.probe?.connected_host || row?.conn.host || item.tab_id;
        for (const desc of found.descriptions) {
          destructiveDetails.push(`[${hostLabel}] ${desc}`);
        }
      }
    }

    if (destructiveDetails.length > 0 && primaryTargetDevice) {
      setWipeConfirmInput("");
      setWipeConfirmCtx({
        items,
        targetDevice: primaryTargetDevice,
        details: destructiveDetails,
      });
      return;
    }

    await executeItemsNow(items);
  };

  const handleCancel = async () => {
    try {
      await api.cancelMultiHostBatch();
      message.info("已下发停止信号：排队中未开始的主机将取消执行");
    } catch (e) {
      message.error(String(e));
    }
  };

  const handleExportCsv = async () => {
    const path = await api.pickSaveReportCsv();
    if (!path) return;
    const header =
      "OS生态,原IP,端口,账号,待执行项,状态,探测系统,新主机名,最终IP,网关,DNS,VLAN,网卡,耗时(秒),错误信息";
    const rows = eligibleTabs.map((t) => {
      const st = batchStatuses[t.id];
      const b = tabToBatchHostItem(t);
      const osFam: OsFamily = t.probe?.os_family || "linux";
      const cols = [
        osFamilyLabel(osFam),
        b.host,
        String(b.port),
        b.username,
        String(countCheckedItems(t.form, osFam)),
        st?.status || t.execStatus,
        st?.detected_os || t.probe?.os_pretty_name || "",
        st?.final_hostname || b.target_hostname || t.probe?.hostname || "",
        st?.final_ip || b.target_static_ip || b.host,
        b.target_gateway || "",
        (b.target_dns_servers || []).join(";"),
        b.target_vlan_id !== undefined ? String(b.target_vlan_id) : "",
        b.target_nic_name || "",
        st ? (st.duration_ms / 1000).toFixed(1) : "0",
        (st?.error || "").replace(/[\r\n,]+/g, " "),
      ];
      return cols.map((c) => `"${c.replace(/"/g, '""')}"`).join(",");
    });
    try {
      const msg = await api.exportBatchReportCsv(path, [header, ...rows].join("\n"));
      message.success(msg);
    } catch (e) {
      message.error(String(e));
    }
  };

  const buildColumns = () => [
    {
      title: "主机标签 / 待执行",
      key: "host",
      width: 195,
      fixed: "left" as const,
      render: (_: unknown, row: HostTabState) => {
        const osFam: OsFamily = row.probe?.os_family || "linux";
        const ownCount = countCheckedItems(row.form, osFam);
        const effectiveCount =
          planMode === "sync_active" &&
          !activeTab.probe?.is_live_installer &&
          (activeTab.probe?.os_family || "linux") === osFam
            ? countCheckedItems(activeTab.form, osFam)
            : ownCount;
        const ping = pingResults[row.id];
        return (
          <div>
            <Space size={4} wrap>
              <Typography.Text strong style={{ fontSize: 12 }}>
                {row.probe?.connected_host}:{row.probe?.connected_port}
              </Typography.Text>
              <Tag color={effectiveCount > 0 ? "blue" : "default"} style={{ margin: 0, fontSize: 10 }}>
                {effectiveCount}项
              </Tag>
              {row.id === activeTab.id && (
                <Tag color="geekblue" style={{ margin: 0, fontSize: 10 }}>
                  当前
                </Tag>
              )}
              {ping && (
                <Tag color={ping.reachable ? "success" : "error"} style={{ margin: 0, fontSize: 10 }}>
                  {ping.reachable ? `${ping.latency_ms ?? 0}ms` : "不通"}
                </Tag>
              )}
            </Space>
            <div style={{ fontSize: 11, color: "#64748b" }}>
              {row.probe?.hostname} · {row.probe?.os_pretty_name}
            </div>
          </div>
        );
      },
    },
    {
      title: "主机名覆写",
      key: "hostname",
      width: 145,
      render: (_: unknown, row: HostTabState) => {
        const ov = getHostOverride(row);
        return (
          <Space.Compact size="small" style={{ width: "100%" }}>
            <Checkbox
              checked={ov.hostnameChecked}
              disabled={running}
              style={{ marginRight: 5, marginTop: 3 }}
              onChange={(e) =>
                patchHostOverride(row, { hostnameChecked: e.target.checked })
              }
            />
            <Input
              size="small"
              disabled={running}
              placeholder={row.probe?.hostname}
              value={ov.hostnameValue}
              onChange={(e) =>
                patchHostOverride(row, {
                  hostnameValue: e.target.value,
                  hostnameChecked: Boolean(e.target.value.trim()),
                })
              }
            />
          </Space.Compact>
        );
      },
    },
    {
      title: "静态 IP/掩码",
      key: "ip",
      width: 165,
      render: (_: unknown, row: HostTabState) => {
        const ov = getHostOverride(row);
        return (
          <Space.Compact size="small" style={{ width: "100%" }}>
            <Checkbox
              checked={ov.ipChecked}
              disabled={running}
              style={{ marginRight: 5, marginTop: 3 }}
              onChange={(e) =>
                patchHostOverride(row, { ipChecked: e.target.checked })
              }
            />
            <Input
              size="small"
              disabled={running}
              placeholder="192.168.1.201/24"
              value={ov.ipCidr}
              onChange={(e) =>
                patchHostOverride(row, {
                  ipCidr: e.target.value,
                  ipChecked: Boolean(e.target.value.trim()),
                })
              }
            />
          </Space.Compact>
        );
      },
    },
    {
      title: "网关",
      key: "gateway",
      width: 115,
      render: (_: unknown, row: HostTabState) => {
        const ov = getHostOverride(row);
        return (
          <Input
            size="small"
            disabled={running}
            placeholder="192.168.1.1"
            value={ov.gateway}
            onChange={(e) =>
              patchHostOverride(row, {
                gateway: e.target.value,
                ipChecked: ov.ipChecked || Boolean(e.target.value.trim()),
              })
            }
          />
        );
      },
    },
    {
      title: "DNS",
      key: "dns",
      width: 130,
      render: (_: unknown, row: HostTabState) => {
        const ov = getHostOverride(row);
        return (
          <Input
            size="small"
            disabled={running}
            placeholder="223.5.5.5"
            value={ov.dnsText}
            onChange={(e) =>
              patchHostOverride(row, {
                dnsText: e.target.value,
                ipChecked: ov.ipChecked || Boolean(e.target.value.trim()),
              })
            }
          />
        );
      },
    },
    {
      title: "VLAN",
      key: "vlan",
      width: 72,
      render: (_: unknown, row: HostTabState) => {
        const ov = getHostOverride(row);
        return (
          <InputNumber
            size="small"
            min={1}
            max={4094}
            disabled={running}
            placeholder="-"
            style={{ width: "100%" }}
            value={ov.vlanId}
            onChange={(v) =>
              patchHostOverride(row, {
                vlanId: v ? Number(v) : undefined,
                ipChecked: ov.ipChecked || Boolean(v),
              })
            }
          />
        );
      },
    },
    {
      title: "网卡策略",
      key: "nic",
      width: 118,
      render: (_: unknown, row: HostTabState) => {
        const ov = getHostOverride(row);
        const nicOpts = [
          ...(row.probe?.nics || []).map((n) => ({
            value: n.name,
            label: `${n.name}${n.is_primary ? " *" : ""}`,
          })),
          { value: "auto", label: "auto (自动)" },
        ];
        if (ov.nicName && !nicOpts.some((o) => o.value === ov.nicName)) {
          nicOpts.unshift({ value: ov.nicName, label: ov.nicName });
        }
        return (
          <Select
            size="small"
            disabled={running}
            style={{ width: "100%" }}
            value={ov.nicName}
            onChange={(val) => patchHostOverride(row, { nicName: val })}
            options={nicOpts}
          />
        );
      },
    },
    {
      title: "状态 / 进度",
      key: "status",
      width: 175,
      render: (_: unknown, row: HostTabState) => {
        const st = batchStatuses[row.id];
        if (!st) return <Tag style={{ margin: 0 }}>就绪待执行</Tag>;
        const pct =
          st.total_steps > 0
            ? Math.round((st.current_step / st.total_steps) * 100)
            : 0;
        return (
          <div>
            <Space size={4}>
              {st.status === "queued" && <Tag style={{ margin: 0 }}>排队</Tag>}
              {(st.status === "probing" || st.status === "running") && (
                <Tag icon={<LoadingOutlined />} color="processing" style={{ margin: 0 }}>
                  {st.current_step}/{st.total_steps}
                </Tag>
              )}
              {st.status === "success" && (
                <Tag icon={<CheckCircleFilled />} color="success" style={{ margin: 0 }}>
                  {(st.duration_ms / 1000).toFixed(1)}s
                </Tag>
              )}
              {st.status === "failed" && (
                <Tag icon={<CloseCircleFilled />} color="error" style={{ margin: 0 }}>
                  失败
                </Tag>
              )}
              {st.status === "cancelled" && <Tag color="warning" style={{ margin: 0 }}>已取消</Tag>}
              <Typography.Text
                ellipsis
                style={{ maxWidth: 96, fontSize: 11 }}
                type={st.status === "failed" ? "danger" : undefined}
                title={st.error || st.step_title}
              >
                {st.error || st.step_title}
              </Typography.Text>
            </Space>
            {st.status === "running" && st.total_steps > 0 && (
              <Progress percent={pct} size="small" style={{ marginBottom: 0 }} />
            )}
          </div>
        );
      },
    },
    {
      title: "操作",
      key: "jump",
      width: 66,
      fixed: "right" as const,
      render: (_: unknown, row: HostTabState) => (
        <Button
          size="small"
          icon={<EyeOutlined />}
          onClick={() => {
            onJumpToTab(row.id);
            onClose();
          }}
        >
          切页
        </Button>
      ),
    },
  ];

  const columns = useMemo(buildColumns, [
    running,
    batchStatuses,
    pingResults,
    planMode,
    activeTab,
  ]);

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={1180}
      title={
        <Space>
          <RocketOutlined style={{ color: "#1677ff" }} />
          <span>
            跨生态多线程并发编排 ({eligibleTabs.length} 台运行主机在线)
          </span>
        </Space>
      }
      footer={[
        <Button
          key="ping"
          icon={<ApiOutlined />}
          loading={pinging}
          disabled={selectedTabIds.length === 0 || running}
          onClick={handlePingSelected}
        >
          批量测速 / 预检连通性
        </Button>,
        <Button
          key="csv"
          icon={<DownloadOutlined />}
          disabled={eligibleTabs.length === 0}
          onClick={handleExportCsv}
        >
          导出报告 CSV
        </Button>,
        running ? (
          <Button
            key="stop"
            danger
            type="primary"
            icon={<StopOutlined />}
            onClick={handleCancel}
          >
            停止待执行队列
          </Button>
        ) : (
          <Button
            key="run"
            type="primary"
            icon={<RocketOutlined />}
            disabled={selectedTabIds.length === 0}
            onClick={handleStart}
          >
            启动多线程并发执行 ({selectedTabIds.length} 台)
          </Button>
        ),
        <Button key="close" onClick={onClose}>
          关闭窗口
        </Button>,
      ]}
    >
      <Space direction="vertical" size={10} style={{ width: "100%" }}>
        {liveExcludedTabs.length > 0 && (
          <Alert
            type="warning"
            showIcon
            message={`已自动过滤排除 ${liveExcludedTabs.length} 台 Live 裸机引导节点（${liveExcludedTabs
              .map((t) => t.probe?.hostname || t.conn.host)
              .join(", ")}）`}
            description="为防止将内存临时装机环境与生产运行主机混跑，Live 引导态节点不会出现在批量初始化队列中；如需裸机装机请在对应标签页的「三步装机工作台」单独操作。"
          />
        )}

        <Alert
          type="info"
          showIcon
          message="按 OS 生态自动分组隔离；每台主机独立保留各自网卡、静态 IP、网关、DNS 与 VLAN 覆写（绝不跨机撞 IP，绝不粗暴覆盖单机已选网卡）"
        />

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 10,
            padding: "8px 12px",
            background: "#f8fafc",
            borderRadius: 6,
            border: "1px solid #e2e8f0",
          }}
        >
          <Radio.Group
            value={planMode}
            disabled={running}
            onChange={(e) => setPlanMode(e.target.value)}
          >
            <Radio value="sync_active" disabled={Boolean(activeTab.probe?.is_live_installer)}>
              以【当前标签页 ({activeTab.probe?.hostname} · {osFamilyLabel(activeTab.probe?.os_family)})】同生态策略同步下发（保留各机独立网络覆写）
            </Radio>
            <Radio value="per_tab">各标签页按各自已勾选的配置项独立执行</Radio>
          </Radio.Group>

          <Space wrap size={12}>
            <Space size={6}>
              <Typography.Text strong>并发线程:</Typography.Text>
              <InputNumber
                min={1}
                max={32}
                size="small"
                disabled={running}
                value={concurrency}
                onChange={(v) => setConcurrency(Number(v || 6))}
                style={{ width: 64 }}
              />
              {[4, 8, 16].map((n) => (
                <Button
                  key={n}
                  size="small"
                  disabled={running}
                  type={concurrency === n ? "primary" : "default"}
                  onClick={() => setConcurrency(n)}
                >
                  {n}
                </Button>
              ))}
            </Space>

            <Checkbox
              checked={continueOnError}
              disabled={running}
              onChange={(e) => setContinueOnError(e.target.checked)}
            >
              单机失败继续其余主机
            </Checkbox>
          </Space>
        </div>

        {groupedByOs.length === 0 ? (
          <Alert
            type="warning"
            showIcon
            message="当前没有可批量执行的运行态主机"
            description="请先在标签页连接至少一台 Linux / Windows / ESXi 运行态主机。"
          />
        ) : (
          <Collapse
            size="small"
            defaultActiveKey={groupedByOs.map((g) => g.os)}
            items={groupedByOs.map((g) => {
              const groupIds = g.tabs.map((t) => t.id);
              const selectedInGroup = groupIds.filter((id) =>
                selectedTabIds.includes(id)
              );
              const allChecked = selectedInGroup.length === groupIds.length;
              const indeterminate =
                selectedInGroup.length > 0 && selectedInGroup.length < groupIds.length;
              const osTagColor =
                g.os === "windows" ? "cyan" : g.os === "esxi" ? "purple" : "green";
              return {
                key: g.os,
                label: (
                  <Space size={8} onClick={(e) => e.stopPropagation()}>
                    <Checkbox
                      checked={allChecked}
                      indeterminate={indeterminate}
                      disabled={running}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedTabIds((prev) =>
                            Array.from(new Set([...prev, ...groupIds]))
                          );
                        } else {
                          setSelectedTabIds((prev) =>
                            prev.filter((id) => !groupIds.includes(id))
                          );
                        }
                      }}
                    />
                    <Tag color={osTagColor} style={{ margin: 0, fontWeight: 600 }}>
                      {osFamilyLabel(g.os)}
                    </Tag>
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      共 {g.tabs.length} 台（已选 {selectedInGroup.length} 台）
                    </Typography.Text>
                  </Space>
                ),
                children: (
                  <Table
                    rowKey="id"
                    size="small"
                    columns={columns}
                    dataSource={g.tabs}
                    pagination={false}
                    scroll={{ x: 1120, y: 260 }}
                    rowSelection={{
                      selectedRowKeys: selectedInGroup,
                      onChange: (keys) => {
                        const keyList = keys as string[];
                        setSelectedTabIds((prev) => [
                          ...prev.filter((id) => !groupIds.includes(id)),
                          ...keyList,
                        ]);
                      },
                      getCheckboxProps: () => ({ disabled: running }),
                    }}
                  />
                ),
              };
            })}
          />
        )}
      </Space>

      {/* 多机批量执行高危抹盘/格式化二次确认弹窗 */}
      <Modal
        open={Boolean(wipeConfirmCtx)}
        onCancel={() => !running && setWipeConfirmCtx(null)}
        closable={!running}
        maskClosable={false}
        title={
          <Space>
            <ExclamationCircleFilled style={{ color: "#ef4444" }} />
            <span style={{ color: "#cf1322", fontWeight: 700 }}>
              高危抹盘/格式化任务二次确认（输入目标设备名解锁）
            </span>
          </Space>
        }
        footer={[
          <Button
            key="cancel"
            disabled={running}
            onClick={() => setWipeConfirmCtx(null)}
          >
            取消下发
          </Button>,
          <Button
            key="ok"
            type="primary"
            danger
            loading={running}
            disabled={
              !wipeConfirmCtx ||
              wipeConfirmInput.trim() !== wipeConfirmCtx.targetDevice
            }
            onClick={() => {
              if (wipeConfirmCtx) executeItemsNow(wipeConfirmCtx.items);
            }}
          >
            确认永久擦除并启动批量执行
          </Button>,
        ]}
      >
        {wipeConfirmCtx && (
          <Space direction="vertical" size={10} style={{ width: "100%" }}>
            <Alert
              type="error"
              showIcon
              message="本次批量执行队列包含不可逆的磁盘擦除 / 重分区 / 格式化任务（已自动对 sync_active 非当前标签页剥离高危磁盘任务）！"
              description={
                <div style={{ maxHeight: 160, overflowY: "auto", fontSize: 12 }}>
                  {wipeConfirmCtx.details.map((line, i) => (
                    <div key={i}>• {line}</div>
                  ))}
                </div>
              }
            />
            <div>
              <Typography.Text strong style={{ fontSize: 12.5 }}>
                请准确输入目标设备名{" "}
                <Typography.Text code>{wipeConfirmCtx.targetDevice}</Typography.Text>{" "}
                以解锁批量执行：
              </Typography.Text>
              <Input
                style={{ marginTop: 6 }}
                placeholder={`请输入 ${wipeConfirmCtx.targetDevice}`}
                value={wipeConfirmInput}
                onChange={(e) => setWipeConfirmInput(e.target.value)}
              />
            </div>
          </Space>
        )}
      </Modal>
    </Modal>
  );
};
