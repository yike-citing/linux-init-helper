import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Divider,
  Dropdown,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Radio,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from "antd";
import {
  ApartmentOutlined,
  AppstoreOutlined,
  CheckCircleFilled,
  ClearOutlined,
  ClockCircleOutlined,
  CloudSyncOutlined,
  CodeOutlined,
  CopyOutlined,
  DashboardOutlined,
  DeleteOutlined,
  DisconnectOutlined,
  DownOutlined,
  ExclamationCircleFilled,
  ExportOutlined,
  FileTextOutlined,
  FolderOpenOutlined,
  GlobalOutlined,
  HddOutlined,
  ImportOutlined,
  InfoCircleOutlined,
  KeyOutlined,
  LockOutlined,
  MedicineBoxOutlined,
  OrderedListOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  RadarChartOutlined,
  ReloadOutlined,
  RightOutlined,
  RocketOutlined,
  RollbackOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  SettingOutlined,
  ToolOutlined,
  UnlockOutlined,
  UserOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { api } from "../api/tauri";
import type {
  BlockDeviceEntry,
  DiskPartitionSpec,
  DryRunStepPreview,
  FirewallRuleSpec,
  HostPreflightReport,
  InitTemplate,
  IsoInspectResult,
  LocalKeyFileCandidate,
  LocalKeyInspectResult,
  MirrorCandidate,
  MirrorLatencyResult,
  OsFamily,
  RemotePackageEntry,
  SshConnectionConfig,
  TunnelIsoStatus,
} from "../types";
import type { RollbackGuardState } from "../App";
import { CommandPreviewModal } from "./CommandPreviewModal";
import { EsxiWorkspace } from "./EsxiWorkspace";
import { OsDiffMatrixModal } from "./OsDiffMatrixModal";
import { WindowsWorkspace } from "./WindowsWorkspace";
import { osFamilyLabel } from "../utils/multiOsForm";
import {
  PACKAGE_CATALOG,
  applyTemplateToFormState,
  countCheckedItems,
  createDefaultFormState,
  findDestructiveDiskTasks,
  formStateToBatchPlan,
  resolveDisplayPkgName,
  summarizeKeptTemplateItems,
  type HostFormState,
  type HostTabState,
} from "../utils/planMapper";

interface Props {
  tab: HostTabState;
  connectedTabCount: number;
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  templates: InitTemplate[];
  mirrors: MirrorCandidate[];
  rollbackGuard?: RollbackGuardState;
  onStartRollbackGuard?: (secs: number) => void;
  onClearRollbackGuard?: () => void;
  onReconnectAndConfirmGuard?: (nextConn: SshConnectionConfig) => Promise<void>;
  onRefreshLocalKeys: () => void;
  onRefreshTemplates: (next: InitTemplate[]) => void;
  onUpdateForm: (patch: Partial<HostFormState>) => void;
  onReplaceForm: (next: HostFormState) => void;
  onRefreshProbe: () => void;
  onDisconnect: () => void;
  onPreviewPlan: () => void;
  onExecuteCurrentTab: () => void;
  onOpenMultiTabExec: () => void;
  onProbeUpdated: (nextProbe: NonNullable<HostTabState["probe"]>) => void;
}

function randomStrongPassword(): string {
  const chars =
    "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
  let out = "";
  for (let i = 0; i < 16; i++) {
    out += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return out;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export const HostConfigPage: React.FC<Props> = ({
  tab,
  connectedTabCount,
  localKeys,
  localSshDir,
  templates,
  mirrors,
  rollbackGuard,
  onStartRollbackGuard,
  onClearRollbackGuard,
  onReconnectAndConfirmGuard,
  onRefreshLocalKeys,
  onRefreshTemplates,
  onUpdateForm,
  onReplaceForm,
  onRefreshProbe,
  onDisconnect,
  onPreviewPlan,
  onExecuteCurrentTab,
  onOpenMultiTabExec,
  onProbeUpdated,
}) => {
  const probe = tab.probe!;
  const f = tab.form;

  const [selectedTplId, setSelectedTplId] = useState<string | undefined>();
  const [saveTplOpen, setSaveTplOpen] = useState(false);
  const [tplName, setTplName] = useState("");
  const [tplDesc, setTplDesc] = useState("");
  const [tplReportModal, setTplReportModal] = useState<{
    name: string;
    kept: string[];
    stripped: string[];
  } | null>(null);

  // 重型 Day-2 容器默认折叠为单行摘要条，展开时按需懒加载
  const [openPkgCard, setOpenPkgCard] = useState(false);
  const [openFwCard, setOpenFwCard] = useState(false);
  const [openDiskCard, setOpenDiskCard] = useState(false);
  const [openBootCard, setOpenBootCard] = useState(false);
  const [openLiveDiskTool, setOpenLiveDiskTool] = useState(true);
  const [templateAppliedSeq, setTemplateAppliedSeq] = useState(0);

  // 60s 死人开关倒计时与确认按钮状态
  const [guardRemainingSecs, setGuardRemainingSecs] = useState<number>(0);
  const [confirmingGuard, setConfirmingGuard] = useState<boolean>(false);
  const [reconnectingGuard, setReconnectingGuard] = useState<boolean>(false);

  // 宿主机预检仪（Live 三步装机工作台 ①）
  const [livePreflight, setLivePreflight] = useState<HostPreflightReport | null>(null);
  const [livePreflightLoading, setLivePreflightLoading] = useState(false);

  // 高危抹盘/裸机装机二次确认（输入设备名解锁）
  const [deviceConfirmModal, setDeviceConfirmModal] = useState<{
    mode: "bare_metal" | "storage_wipe" | "execute_plan";
    targetDevice: string;
    title: string;
    summary: string;
  } | null>(null);
  const [deviceConfirmInput, setDeviceConfirmInput] = useState("");

  const [latencies, setLatencies] = useState<Record<string, MirrorLatencyResult>>({});
  const [testingSpeed, setTestingSpeed] = useState(false);
  const [testingMdns, setTestingMdns] = useState(false);
  const [helperBusy, setHelperBusy] = useState(false);

  const [inspectedKey, setInspectedKey] = useState<LocalKeyInspectResult | null>(null);
  const [inspectKeyErr, setInspectKeyErr] = useState<string | null>(null);

  const [osDiffOpen, setOsDiffOpen] = useState(false);
  const [bootSearch, setBootSearch] = useState("");
  const [removingBootUnit, setRemovingBootUnit] = useState<string | null>(null);

  const [pkgFilter, setPkgFilter] = useState<
    "all" | "ops" | "bloat" | "installed" | "selected"
  >("all");
  const [pkgSearch, setPkgSearch] = useState("");
  const [debouncedPkgSearch, setDebouncedPkgSearch] = useState("");
  const [customPkgInput, setCustomPkgInput] = useState("");
  const [remoteInstalledList, setRemoteInstalledList] = useState<
    RemotePackageEntry[]
  >([]);
  const [loadingRemotePkgs, setLoadingRemotePkgs] = useState(false);

  // 防火墙管理工具本地交互状态
  const [fwRefreshing, setFwRefreshing] = useState(false);
  const [fwApplying, setFwApplying] = useState(false);
  const [fwDeletingRuleId, setFwDeletingRuleId] = useState<string | null>(null);
  const [fwRuleSearch, setFwRuleSearch] = useState("");
  const [fwNewAction, setFwNewAction] = useState<"allow" | "deny" | "reject" | "limit">("allow");
  const [fwNewProto, setFwNewProto] = useState<"tcp" | "udp" | "both" | "icmp">("tcp");
  const [fwNewPort, setFwNewPort] = useState("");
  const [fwNewSource, setFwNewSource] = useState("");
  const [fwNewDir, setFwNewDir] = useState<"in" | "out">("in");
  const [fwNewComment, setFwNewComment] = useState("");

  // 硬盘分区、格式化与挂载点工具本地交互状态（Live 模式下默认纯分区+格式化不写 fstab）
  const [stRefreshing, setStRefreshing] = useState(false);
  const [stApplying, setStApplying] = useState(false);
  const [stUnmountingDev, setStUnmountingDev] = useState<string | null>(null);
  const [stOpType, setStOpType] = useState<"init_disk" | "mount_or_format_part" | "unmount_part" | "wipe_disk">("init_disk");
  const [stSelectedDev, setStSelectedDev] = useState<string>("");
  const [stLabelType, setStLabelType] = useState<"gpt" | "msdos">("gpt");
  const [stInitParts, setStInitParts] = useState<DiskPartitionSpec[]>(() => [
    {
      size_percent: 100,
      fstype: probe.is_live_installer ? "ntfs" : "ext4",
      label: "data",
      mountpoint: probe.is_live_installer ? "" : "/data",
      mount_options: "defaults,nofail",
      persist_fstab: !probe.is_live_installer,
    },
  ]);
  const [stFormatBeforeMount, setStFormatBeforeMount] = useState(false);
  const [stPartFstype, setStPartFstype] = useState(probe.is_live_installer ? "ntfs" : "ext4");
  const [stPartLabel, setStPartLabel] = useState("");
  const [stPartMountpoint, setStPartMountpoint] = useState(probe.is_live_installer ? "" : "/data");
  const [stPartOpts, setStPartOpts] = useState("defaults,nofail");
  const [stPartPersistFstab, setStPartPersistFstab] = useState(!probe.is_live_installer);
  const [stUnmountRemoveFstab, setStUnmountRemoveFstab] = useState(true);
  const [installPreviewOpen, setInstallPreviewOpen] = useState(false);
  const [installPreviewSteps, setInstallPreviewSteps] = useState<DryRunStepPreview[]>([]);

  // 裸机装机 / SSH 加密隧道挂载 ISO / VLAN 1..4094 探测中心状态
  const [showLivePanel, setShowLivePanel] = useState<boolean>(
    Boolean(probe.is_live_installer)
  );
  const [vlanScanNic, setVlanScanNic] = useState<string>(
    probe.nics.find((n) => n.is_primary)?.name || probe.nics[0]?.name || "eth0"
  );
  const [vlanScanStart, setVlanScanStart] = useState<number>(1);
  const [vlanScanEnd, setVlanScanEnd] = useState<number>(256);
  const [vlanScanning, setVlanScanning] = useState<boolean>(false);

  const [isoSourceMode, setIsoSourceMode] = useState<"tunnel" | "embedded" | "cloud_image">(
    "tunnel"
  );
  const [localIsoPath, setLocalIsoPath] = useState<string>("");
  const [linuxCloudImagePath, setLinuxCloudImagePath] = useState<string>("");
  const [embeddedIsoPath, setEmbeddedIsoPath] = useState<string>(
    probe.embedded_isos?.[0]?.remote_path || ""
  );
  const [tunnelStatus, setTunnelStatus] = useState<TunnelIsoStatus | null>(null);
  const [tunnelBusy, setTunnelBusy] = useState<boolean>(false);

  const [installDisk, setInstallDisk] = useState<string>("");
  const [installRootFs, setInstallRootFs] = useState<"ext4" | "xfs">("ext4");
  const [installSwapMb, setInstallSwapMb] = useState<number>(2048);
  const [installRootPct, setInstallRootPct] = useState<number>(100);
  const [installDataMp, setInstallDataMp] = useState<string>("/data");
  const [installVlanId, setInstallVlanId] = useState<number | undefined>(() => {
    const activeTagged = probe.discovered_vlans?.find((v) => v.vlan_id);
    return activeTagged?.vlan_id;
  });
  const [installApplyInit, setInstallApplyInit] = useState<boolean>(true);
  const [installAutoReboot, setInstallAutoReboot] = useState<boolean>(true);
  const [installUseKexec, setInstallUseKexec] = useState<boolean>(false);
  const [installWinEditionIdx, setInstallWinEditionIdx] = useState<number>(1);
  const [installEnableRdp, setInstallEnableRdp] = useState<boolean>(true);
  const [installEnableTargetSsh, setInstallEnableTargetSsh] = useState<boolean>(true);
  const [installBypassWin11, setInstallBypassWin11] = useState<boolean>(false);
  const [installVirtioDir, setInstallVirtioDir] = useState<string>("");
  const [installEsxiAllowLegacyCpu, setInstallEsxiAllowLegacyCpu] = useState<boolean>(true);
  const [installPreferTokenHttp, setInstallPreferTokenHttp] = useState<boolean>(true);
  const [installingOs, setInstallingOs] = useState<boolean>(false);

  // 软件包搜索 300ms 防抖
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedPkgSearch(pkgSearch);
    }, 300);
    return () => clearTimeout(timer);
  }, [pkgSearch]);

  // 60s 死人开关倒计时器（用 ref 持有回调，避免表单每次输入重建 setInterval）
  const onClearRollbackGuardRef = useRef(onClearRollbackGuard);
  onClearRollbackGuardRef.current = onClearRollbackGuard;

  const rollbackGuardUntil = rollbackGuard?.deadline;
  useEffect(() => {
    if (!rollbackGuardUntil) {
      setGuardRemainingSecs(0);
      return;
    }
    const updateTick = () => {
      const rem = Math.max(0, Math.ceil((rollbackGuardUntil - Date.now()) / 1000));
      setGuardRemainingSecs(rem);
      if (rem <= 0) {
        onClearRollbackGuardRef.current?.();
      }
    };
    updateTick();
    const timer = setInterval(updateTick, 1000);
    return () => clearInterval(timer);
  }, [rollbackGuardUntil]);

  const handleReconnectAndConfirmRollback = async () => {
    if (!rollbackGuard?.nextConn || !onReconnectAndConfirmGuard) return;
    setReconnectingGuard(true);
    try {
      await onReconnectAndConfirmGuard(rollbackGuard.nextConn);
    } finally {
      setReconnectingGuard(false);
    }
  };

  const handleConfirmRollbackGuard = async () => {
    setConfirmingGuard(true);
    try {
      const res = await api.confirmNetworkRollbackGuard(tab.id);
      if (onClearRollbackGuard) onClearRollbackGuard();
      setGuardRemainingSecs(0);
      message.success(res.message || "已确认新连接正常，远端自动回滚定时已取消");
    } catch (e) {
      message.error(`确认回滚保护失败: ${String(e)}`);
    } finally {
      setConfirmingGuard(false);
    }
  };

  const refreshLivePreflight = async () => {
    setLivePreflightLoading(true);
    try {
      const rep = await api.runHostPreflight();
      setLivePreflight(rep);
    } catch {
      // ignore outside tauri
    } finally {
      setLivePreflightLoading(false);
    }
  };

  // 修复 tunnelStatus 同步：无论 st.active 真假均刷新，切到未挂 ISO 的 Tab 立刻清零 tunnelStatus = null
  useEffect(() => {
    let cancelled = false;
    if (probe.is_live_installer) {
      setShowLivePanel(true);
      refreshLivePreflight();
    }
    api
      .getTabTunnelIsoStatus(tab.id)
      .then((st) => {
        if (cancelled) return;
        if (st.active) {
          setTunnelStatus(st);
          setLocalIsoPath(st.local_iso_path);
        } else {
          setTunnelStatus(null);
        }
      })
      .catch(() => {
        if (!cancelled) setTunnelStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [tab.id, probe.is_live_installer]);

  const handleOnDemandVlanScan = async () => {
    setVlanScanning(true);
    try {
      const next = await api.scanTabVlans(
        tab.id,
        vlanScanNic,
        vlanScanStart,
        vlanScanEnd
      );
      onProbeUpdated(next);
      message.success(
        `VLAN 扫描完成，共发现 ${next.discovered_vlans?.length ?? 0} 个活跃 DHCP 网段`
      );
    } catch (e) {
      message.error(`VLAN 扫描失败: ${String(e)}`);
    } finally {
      setVlanScanning(false);
    }
  };

  const handlePickAndMountTunnelIso = async () => {
    let target = localIsoPath.trim();
    if (!target) {
      const picked = await api.pickOpenIsoFile("选择要通过 SSH 加密隧道挂载的 OS ISO");
      if (!picked) return;
      target = picked;
      setLocalIsoPath(picked);
    }
    setTunnelBusy(true);
    try {
      const st = await api.mountTabIsoViaTunnel(tab.id, target);
      setTunnelStatus(st);
      if (st.inspected?.editions?.length) {
        setInstallWinEditionIdx(st.inspected.editions[0].index);
      }
      message.success(
        `隧道挂载成功（${st.transport_mode === "nbd" ? "/dev/nbd0 直挂" : "HTTP Range 隧道"}）：${st.inspected?.distro_pretty_name || target}`
      );
    } catch (e) {
      message.error(`SSH 隧道挂载 ISO 失败: ${String(e)}`);
    } finally {
      setTunnelBusy(false);
    }
  };

  const handleUnmountTunnelIso = async () => {
    setTunnelBusy(true);
    try {
      await api.unmountTabTunnelIso(tab.id);
      setTunnelStatus(null);
      message.info("已卸载远端 ISO 并回收加密隧道端口");
    } catch (e) {
      message.error(String(e));
    } finally {
      setTunnelBusy(false);
    }
  };

  const handlePickLinuxCloudImage = async () => {
    try {
      const selected = await openDialog({
        title: "选择 Linux Cloud Image 镜像文件 (.qcow2 / .raw / .xz)",
        multiple: false,
        directory: false,
        filters: [
          {
            name: "Linux Cloud Image",
            extensions: ["qcow2", "raw", "img", "xz", "gz"],
          },
        ],
      });
      if (typeof selected === "string" && selected) {
        setLinuxCloudImagePath(selected);
        setIsoSourceMode("cloud_image");
      }
    } catch (e) {
      message.error(`选择 Cloud Image 失败: ${String(e)}`);
    }
  };

  const isLiveBoot = Boolean(probe.is_live_installer);

  const effectiveIso: IsoInspectResult | null = useMemo(() => {
    if (isoSourceMode === "cloud_image" && linuxCloudImagePath.trim()) {
      const fileName = linuxCloudImagePath.split(/[\\/]/).pop() || "cloud-image";
      return {
        file_path: linuxCloudImagePath.trim(),
        file_name: fileName,
        size_bytes: 0,
        volume_id: "CLOUD_IMG",
        distro_id: "linux_cloud",
        distro_pretty_name: `Linux Cloud Image (${fileName})`,
        arch: probe.arch,
        installer_engine: "cloud_image_direct",
        squashfs_paths: [],
        kernel_path: "",
        initrd_path: "",
        boot_bios: true,
        boot_uefi: true,
        detail: "Linux Cloud Image 裸盘直刷 + cloud-init / 首启初始化注入",
        os_family: "linux",
        editions: [],
      };
    }
    if (isoSourceMode === "tunnel" && tunnelStatus?.active && tunnelStatus.inspected) {
      return tunnelStatus.inspected;
    }
    if (isoSourceMode === "embedded" && embeddedIsoPath) {
      const lc = embeddedIsoPath.toLowerCase();
      const fam = lc.includes("win") ? "windows" : lc.includes("esxi") ? "esxi" : "linux";
      const fileName = embeddedIsoPath.split("/").pop() || "embedded.iso";
      return {
        file_path: embeddedIsoPath,
        file_name: fileName,
        size_bytes: probe.embedded_isos?.find((x) => x.remote_path === embeddedIsoPath)?.size_bytes || 0,
        volume_id: "EMBEDDED",
        distro_id: fam,
        distro_pretty_name: fileName,
        arch: probe.arch,
        installer_engine:
          fam === "windows" ? "windows_unattend" : fam === "esxi" ? "esxi_kickstart" : "squashfs_direct",
        squashfs_paths: [],
        kernel_path: "",
        initrd_path: "",
        boot_bios: true,
        boot_uefi: true,
        detail: "引导盘内嵌 ISO",
        os_family: fam,
        editions: [],
      };
    }
    return null;
  }, [isoSourceMode, linuxCloudImagePath, tunnelStatus, embeddedIsoPath, probe.arch, probe.embedded_isos]);

  const workspaceLaunched = !isLiveBoot || Boolean(effectiveIso);
  const activeOsFamily: OsFamily = isLiveBoot
    ? effectiveIso?.os_family === "windows"
      ? "windows"
      : effectiveIso?.os_family === "esxi"
        ? "esxi"
        : "linux"
    : probe.os_family || "linux";

  const filteredTemplates = useMemo(
    () =>
      templates.filter(
        (t) => (t.os_family || t.plan.target_os_family || "linux") === activeOsFamily
      ),
    [templates, activeOsFamily]
  );

  // 合并后的唯一首启配置源：直接从工作台表单 f 推导密码、主机名、静态 IP/网关/DNS（零重复表单、零硬编码密码！）
  const deriveUnifiedFirstBootParams = () => {
    if (activeOsFamily === "windows") {
      const adminPwd =
        (f.win.enable_builtin_admin_policy && f.win.builtin_admin_new_password.trim()) ||
        (f.win.enable_change_pwd && f.win.change_pwd?.new_password.trim()) ||
        (f.win.enable_create_user && f.win.create_user?.password.trim()) ||
        "";
      const hn = f.win.enable_computer_name ? f.win.computer_name.trim() : "";
      const ip = f.win.enable_ip_change && f.win.ip_config?.mode === "static" ? f.win.ip_config : undefined;
      return {
        adminPassword: adminPwd || undefined,
        targetHostname: hn || undefined,
        staticIpCidr: ip?.ipv4_cidr?.trim() || undefined,
        staticGateway: ip?.gateway?.trim() || undefined,
        staticDns: ip?.dns_servers?.length ? ip.dns_servers : undefined,
        enableRdp: f.win.enable_rdp_config ? f.win.rdp_enabled : installEnableRdp,
        enableSsh: f.win.enable_ssh_key || installEnableTargetSsh,
      };
    }
    if (activeOsFamily === "esxi") {
      const rootPwd =
        (f.esxi.enable_change_pwd && f.esxi.change_pwd?.new_password.trim()) ||
        (f.esxi.enable_create_account && f.esxi.create_account?.password.trim()) ||
        "";
      const hn = f.esxi.enable_hostname ? f.esxi.fqdn_hostname.trim() : "";
      const ip = f.esxi.enable_ip_change && f.esxi.ip_config?.mode === "static" ? f.esxi.ip_config : undefined;
      return {
        adminPassword: rootPwd || undefined,
        targetHostname: hn || undefined,
        staticIpCidr: ip?.ipv4_cidr?.trim() || undefined,
        staticGateway: ip?.gateway?.trim() || undefined,
        staticDns: ip?.dns_servers?.length ? ip.dns_servers : undefined,
        enableRdp: false,
        enableSsh:
          f.esxi.enable_ssh_key ||
          f.esxi.ssh_service_action === "enable_on" ||
          installEnableTargetSsh,
      };
    }
    const linuxPwd =
      (f.checkChangePwd && f.changePwdNew.trim()) ||
      (f.checkCreateUser && f.createPassword.trim()) ||
      "";
    const hn = f.checkHostname ? f.newHostname.trim() : "";
    const staticOn = f.checkIpConfig && f.ipMode === "static";
    const dnsList = f.ipDnsText
      .split(/[,;\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      adminPassword: linuxPwd || undefined,
      targetHostname: hn || undefined,
      staticIpCidr: staticOn ? f.ipCidr.trim() || undefined : undefined,
      staticGateway: staticOn ? f.ipGateway.trim() || undefined : undefined,
      staticDns: staticOn && dnsList.length > 0 ? dnsList : undefined,
      enableRdp: false,
      enableSsh: f.checkSshKey || installEnableTargetSsh,
    };
  };

  const buildBareMetalReq = () => {
    const unified = deriveUnifiedFirstBootParams();
    return {
      iso_source: (isoSourceMode === "embedded" ? "embedded" : "tunnel") as "tunnel" | "embedded",
      local_iso_path: isoSourceMode === "tunnel" ? localIsoPath : undefined,
      embedded_iso_path: isoSourceMode === "embedded" ? embeddedIsoPath : undefined,
      linux_cloud_image_path:
        isoSourceMode === "cloud_image" ? linuxCloudImagePath.trim() || undefined : undefined,
      target_disk: installDisk,
      root_fstype: installRootFs,
      swap_size_mb: installSwapMb,
      root_size_percent: installRootPct,
      data_mountpoint: installDataMp,
      data_fstype: "ext4",
      persist_vlan_id: installVlanId,
      apply_init_plan: installApplyInit,
      init_plan: installApplyInit ? formStateToBatchPlan(f, activeOsFamily) : undefined,
      auto_reboot: installAutoReboot,
      use_kexec: installUseKexec,
      windows_edition_index: installWinEditionIdx,
      admin_password: unified.adminPassword,
      target_hostname: unified.targetHostname,
      enable_rdp: unified.enableRdp,
      enable_ssh_on_target: unified.enableSsh,
      virtio_driver_dir: installVirtioDir.trim() || undefined,
      bypass_win11_checks: installBypassWin11,
      static_ip_cidr: unified.staticIpCidr,
      static_gateway: unified.staticGateway,
      static_dns: unified.staticDns,
      transport_prefer_http: installPreferTokenHttp,
      prefer_token_http: installPreferTokenHttp,
      c_drive_size_gb: activeOsFamily === "windows" ? f.win.install_c_drive_gb : undefined,
      esxi_mgmt_vmnic: activeOsFamily === "esxi" ? f.esxi.mgmt_vmnic : undefined,
      esxi_allow_legacy_cpu: activeOsFamily === "esxi" ? installEsxiAllowLegacyCpu : undefined,
    };
  };

  const handlePreviewBareMetalInstall = async () => {
    if (!effectiveIso) {
      message.warning("请先挂载目标系统 ISO 或选择 Linux Cloud Image 后再预览");
      return;
    }
    if (!installDisk) {
      message.warning("请先选择要安装操作系统的目标物理磁盘");
      return;
    }
    try {
      const steps = await api.previewTabBareMetalInstall(tab.id, buildBareMetalReq());
      setInstallPreviewSteps(steps);
      setInstallPreviewOpen(true);
    } catch (e) {
      message.error(`预览装机脚本失败: ${String(e)}`);
    }
  };

  const requestStartBareMetalInstall = () => {
    if (!installDisk) {
      message.warning("请先选择要安装操作系统的目标物理磁盘");
      return;
    }
    const targetDiskObj = physicalDisks.find((d) => d.path === installDisk);
    if (targetDiskObj?.is_system_protected) {
      message.error(`系统/引导盘保护硬锁：禁止向 ${installDisk} 写入系统！`);
      return;
    }
    if (isoSourceMode === "tunnel" && !tunnelStatus?.active) {
      message.warning("请先建立 SSH 加密隧道并挂载本机 OS ISO 镜像");
      return;
    }
    if (isoSourceMode === "embedded" && !embeddedIsoPath) {
      message.warning("请选择引导盘内嵌的系统 ISO 镜像");
      return;
    }
    if (isoSourceMode === "cloud_image" && !linuxCloudImagePath.trim()) {
      message.warning("请选择本地 Linux Cloud Image (.qcow2 / .raw / .xz) 文件");
      return;
    }
    const unified = deriveUnifiedFirstBootParams();
    if (
      (activeOsFamily === "windows" || activeOsFamily === "esxi") &&
      !unified.adminPassword
    ) {
      message.warning(
        `请先在下方【步骤 ③ 首启配置工作台 · 容器 1】设置 ${
          activeOsFamily === "windows" ? "Administrator / 新用户" : "root / 管理员"
        } 初始密码（已禁用不安全的默认硬编码密码）`
      );
      return;
    }
    setDeviceConfirmInput("");
    setDeviceConfirmModal({
      mode: "bare_metal",
      targetDevice: installDisk,
      title: "高危裸机抹盘安装二次确认（输入设备名解锁）",
      summary: `即将清空物理磁盘 ${installDisk} 的全部现有分区与数据，并安装 ${
        effectiveIso?.distro_pretty_name || "目标操作系统"
      }。`,
    });
  };

  const executeBareMetalInstallConfirmed = async () => {
    setInstallingOs(true);
    try {
      const res = await api.executeTabBareMetalInstall(tab.id, {
        ...buildBareMetalReq(),
        target_disk: installDisk,
      });
      setDeviceConfirmModal(null);
      setDeviceConfirmInput("");
      message.success(res.summary);
    } catch (e) {
      message.error(`裸机装机失败: ${String(e)}`);
    } finally {
      setInstallingOs(false);
    }
  };

  useEffect(() => {
    if (!f.sshPrivateKeyPath && localKeys.length > 0) {
      onUpdateForm({ sshPrivateKeyPath: localKeys[0].path });
    }
  }, [localKeys]);

  useEffect(() => {
    const isTauri =
      typeof window !== "undefined" &&
      Boolean((window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__);
    if (!isTauri || f.sshAutoGenerateKey || !f.sshPrivateKeyPath) {
      setInspectedKey(null);
      setInspectKeyErr(null);
      return;
    }
    let cancelled = false;
    api
      .inspectPrivateKeyFile(f.sshPrivateKeyPath, f.sshPassphrase || undefined)
      .then((res) => {
        if (!cancelled) {
          setInspectedKey(res);
          setInspectKeyErr(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setInspectedKey(null);
          setInspectKeyErr(String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [f.sshPrivateKeyPath, f.sshPassphrase, f.sshAutoGenerateKey]);

  const realUsers = useMemo(
    () => probe.users.filter((u) => u.uid === 0 || (u.uid >= 1000 && u.uid < 65534)),
    [probe.users]
  );

  const checkedCount = useMemo(() => countCheckedItems(f, activeOsFamily), [f, activeOsFamily]);

  const handleLoadTemplate = (id: string) => {
    setSelectedTplId(id);
    const tpl = filteredTemplates.find((t) => t.id === id);
    if (!tpl) return;
    const nextForm = applyTemplateToFormState(tpl.plan, f, probe);
    onReplaceForm(nextForm);
    if (activeOsFamily === "linux") {
      if (nextForm.checkPackages) setOpenPkgCard(true);
      if (nextForm.checkFirewallMgmt) setOpenFwCard(true);
      if (nextForm.checkStorageMgmt && nextForm.storageTasks.length > 0) {
        setOpenDiskCard(true);
      }
      if (nextForm.checkBootScript) setOpenBootCard(true);
    } else {
      setTemplateAppliedSeq((n) => n + 1);
    }
    setTplName(tpl.name);
    setTplDesc(tpl.description);
    message.success(`已将预设模板「${tpl.name}」应用到当前页`);
  };

  const requestExecuteCurrentTab = () => {
    const plan = formStateToBatchPlan(f, activeOsFamily);
    const destructive = findDestructiveDiskTasks(plan, activeOsFamily);
    if (destructive) {
      setDeviceConfirmInput("");
      setDeviceConfirmModal({
        mode: "execute_plan",
        targetDevice: destructive.targetDevice,
        title: "高危抹盘/格式化计划二次确认（输入设备名解锁）",
        summary: `当前待执行初始化计划包含不可逆的破坏性磁盘操作（${destructive.descriptions.join("；")}），目标磁盘原有数据将被永久销毁！`,
      });
      return;
    }
    onExecuteCurrentTab();
  };

  const handleSaveTemplate = async () => {
    if (!tplName.trim()) {
      message.warning("请输入预设模板名称");
      return;
    }
    const plan = structuredClone(formStateToBatchPlan(f, activeOsFamily));
    const clientStripped: string[] = [];

    // 仅当静态 IP 模式时关闭自动切 IP 开关（保留 DHCP / VLAN / DNS 策略），并交由后端 saveTemplateWithReport 统一脱敏并报告
    if (plan.enable_ip_change && plan.ip_config?.mode === "static") {
      plan.enable_ip_change = false;
      clientStripped.push("Linux 静态 IP 变更总开关已取消勾选（已保留网关/DNS/VLAN 策略）");
    }
    if (plan.windows_plan) {
      if (plan.windows_plan.enable_ip_change && plan.windows_plan.ip_config?.mode === "static") {
        plan.windows_plan.enable_ip_change = false;
        clientStripped.push("Windows 静态 IP 变更总开关已取消勾选（防跨机撞 IP，已保留网关/DNS/VLAN）");
      }
      if (plan.windows_plan.enable_storage_mgmt || plan.windows_plan.storage_tasks.length > 0) {
        plan.windows_plan.enable_storage_mgmt = false;
        plan.windows_plan.storage_tasks = [];
        clientStripped.push("windows_plan.storage_tasks (防跨机误格盘已清空磁盘任务队列)");
      }
    }
    if (plan.esxi_plan) {
      if (plan.esxi_plan.enable_ip_change && plan.esxi_plan.ip_config?.mode === "static") {
        plan.esxi_plan.enable_ip_change = false;
        clientStripped.push("ESXi vmk0 静态 IP 变更总开关已取消勾选（防跨机撞 IP，已保留网关/DNS/VLAN）");
      }
      if (plan.esxi_plan.enable_storage_mgmt || plan.esxi_plan.datastore_tasks.length > 0) {
        plan.esxi_plan.enable_storage_mgmt = false;
        plan.esxi_plan.datastore_tasks = [];
        clientStripped.push("esxi_plan.datastore_tasks (防跨机误格式化 VMFS 已清空存储队列)");
      }
    }
    if (plan.enable_storage_mgmt || (plan.storage_mgmt?.tasks?.length ?? 0) > 0) {
      plan.enable_storage_mgmt = false;
      if (plan.storage_mgmt) plan.storage_mgmt.tasks = [];
      clientStripped.push("plan.storage_mgmt.tasks (防跨机误格盘已清空磁盘任务队列)");
    }

    try {
      const saveRes = await api.saveTemplateWithReport({
        id: "",
        name: tplName.trim(),
        description: tplDesc.trim(),
        updated_at: "",
        os_family: activeOsFamily,
        plan,
      });
      const next = await api.getInitTemplates();
      onRefreshTemplates(next);
      setSaveTplOpen(false);
      const kept = summarizeKeptTemplateItems(saveRes.template.plan, activeOsFamily);
      const stripped = Array.from(new Set([...saveRes.stripped_fields, ...clientStripped]));
      setTplReportModal({
        name: saveRes.template.name,
        kept,
        stripped,
      });
      message.success(`已保存预设模板「${saveRes.template.name}」`);
    } catch (e) {
      message.error(String(e));
    }
  };

  const handleImportTpl = async () => {
    const file = await api.pickOpenTemplateJson();
    if (!file) return;
    try {
      const next = await api.importTemplatesFromFile(file);
      onRefreshTemplates(next);
      message.success(`已导入模板，共 ${next.length} 套`);
    } catch (e) {
      message.error(String(e));
    }
  };

  const handleExportTpl = async () => {
    const file = await api.pickSaveTemplateJson();
    if (!file) return;
    try {
      const msg = await api.exportTemplatesToFile(file);
      message.success(msg);
    } catch (e) {
      message.error(String(e));
    }
  };

  const handleSpeedTest = async () => {
    setTestingSpeed(true);
    try {
      const list = await api.testTabMirrorsLatency(tab.id);
      const map: Record<string, MirrorLatencyResult> = {};
      for (const item of list) map[item.id] = item;
      setLatencies(map);
      const fastest = list.find((i) => i.reachable && i.latency_ms !== undefined);
      if (fastest) {
        onUpdateForm({ mirrorId: fastest.id, checkMirror: true });
        message.success(`测速完成，已自动选中最快镜像站：${fastest.name} (${fastest.latency_ms} ms)`);
      } else {
        message.info("测速完成");
      }
    } catch (e) {
      message.error(String(e));
    } finally {
      setTestingSpeed(false);
    }
  };

  const handleRestoreMirror = async () => {
    setHelperBusy(true);
    try {
      const next = await api.restoreTabMirrorBackup(tab.id);
      onProbeUpdated(next);
      message.success("已恢复至初始软件源备份");
    } catch (e) {
      message.error(String(e));
    } finally {
      setHelperBusy(false);
    }
  };

  const handleRestoreSshPwd = async () => {
    setHelperBusy(true);
    try {
      const next = await api.restoreTabSshPasswordLogin(tab.id);
      onProbeUpdated(next);
      message.success("已重新开启远端 SSH 密码登录");
    } catch (e) {
      message.error(String(e));
    } finally {
      setHelperBusy(false);
    }
  };

  const handleVerifyMdns = async () => {
    setTestingMdns(true);
    try {
      const targetName =
        f.checkHostname && f.newHostname.trim()
          ? f.newHostname.trim()
          : probe.hostname;
      const ips = await api.verifyLocalMdns(targetName, probe.connected_port);
      message.success(`本机解析 ${targetName}.local 成功: ${ips.join(", ")}`);
    } catch (e) {
      message.warning(String(e));
    } finally {
      setTestingMdns(false);
    }
  };

  const handleNicSelect = (nicName: string) => {
    const found = probe.nics.find((n) => n.name === nicName);
    if (found) {
      onUpdateForm({
        ipNicName: found.name,
        ipConnectionName: found.connection_name || undefined,
        ipMode: found.is_dhcp ? "dhcp" : "static",
        ipCidr: found.ipv4_cidr,
        ipGateway: found.gateway,
        ipDnsText:
          found.dns.length > 0 ? found.dns.join(", ") : "223.5.5.5, 119.29.29.29",
      });
    } else {
      onUpdateForm({ ipNicName: nicName, ipConnectionName: undefined });
    }
  };

  const handlePickLocalBootScript = async () => {
    const filePath = await api.pickLocalScriptFile();
    if (!filePath) return;
    try {
      const res = await api.readLocalScriptFile(filePath);
      const nextName = res.suggested_service_name || f.bootName;
      onUpdateForm({
        checkBootScript: true,
        bootLocalScriptPath: res.file_path,
        bootLocalHadCrlf: res.had_crlf,
        bootScriptContent: res.content_lf,
        bootName: nextName,
        bootRemotePath:
          probe.init_system === "procd"
            ? `/etc/init-scripts/${nextName}.sh`
            : `/usr/local/bin/${nextName}.sh`,
      });
      message.success(
        `已读取本地脚本 ${res.file_name} (${res.line_count} 行${res.had_crlf ? "，已自动将 CRLF 转为 LF" : ""})`
      );
    } catch (e) {
      message.error(String(e));
    }
  };

  const handleRemoveBootUnit = async (unitName: string) => {
    setRemovingBootUnit(unitName);
    try {
      const next = await api.removeTabBootScript(tab.id, unitName);
      onProbeUpdated(next);
      message.success(`已卸载开机启动项 ${unitName}`);
    } catch (e) {
      message.error(String(e));
    } finally {
      setRemovingBootUnit(null);
    }
  };

  const appendDepUnit = (field: "bootAfterUnits" | "bootBeforeUnits", unit: string) => {
    const list = f[field];
    if (!list.includes(unit)) {
      onUpdateForm({
        [field]: [...list, unit],
        checkBootScript: true,
      });
    }
  };

  const bootItems = probe.boot_info?.items || [];
  const filteredBootItems = useMemo(() => {
    const q = bootSearch.trim().toLowerCase();
    if (!q) return bootItems;
    return bootItems.filter(
      (it) =>
        it.name.toLowerCase().includes(q) ||
        it.kind.toLowerCase().includes(q) ||
        it.stage_or_priority.toLowerCase().includes(q) ||
        it.detail.toLowerCase().includes(q)
    );
  }, [bootItems, bootSearch]);

  const bootUnitSelectOptions = useMemo(() => {
    const seen = new Set<string>();
    const opts: { value: string; label: string }[] = [];
    for (const item of bootItems) {
      if (item.kind === "rc_local" || item.kind === "local_d") continue;
      if (!seen.has(item.name)) {
        seen.add(item.name);
        opts.push({
          value: item.name,
          label: `${item.name} (${item.stage_or_priority})`,
        });
      }
    }
    return opts;
  }, [bootItems]);

  const isArmUbuntu =
    probe.os_id === "ubuntu" &&
    !["x86_64", "amd64", "i686", "i386"].includes(probe.arch);

  const primaryNic = useMemo(
    () => probe.nics.find((n) => n.is_primary) || probe.nics[0],
    [probe.nics]
  );

  const isEffectiveStaticIp =
    (f.checkIpConfig && f.ipMode === "static") ||
    (!f.checkIpConfig && !!primaryNic && !primaryNic.is_dhcp);

  const fwInfo = probe.firewall_info;
  const fwBackend = fwInfo?.backend || probe.firewall_type || "none";
  const fwRules = fwInfo?.rules || [];
  const fwListeningPorts = fwInfo?.listening_ports || [];

  const filteredFwRules = useMemo(() => {
    const q = fwRuleSearch.trim().toLowerCase();
    if (!q) return fwRules;
    return fwRules.filter(
      (r) =>
        r.port_or_service.toLowerCase().includes(q) ||
        r.protocol.toLowerCase().includes(q) ||
        r.action.toLowerCase().includes(q) ||
        r.source.toLowerCase().includes(q) ||
        r.zone_or_chain.toLowerCase().includes(q) ||
        r.comment.toLowerCase().includes(q)
    );
  }, [fwRules, fwRuleSearch]);

  const isPortAllowedInFw = (port: number, proto: string): boolean => {
    const pStr = String(port);
    const inRemote = fwRules.some((r) => {
      if (r.direction !== "IN" || (r.action !== "ALLOW" && r.action !== "LIMIT")) return false;
      const pr = r.protocol.toLowerCase();
      if (pr !== "all" && pr !== "tcp+udp" && pr !== proto.toLowerCase()) return false;
      const ps = r.port_or_service.toLowerCase();
      if (ps === "all" || ps === "any" || ps === "anywhere") return true;
      if (ps === "ssh" && port === 22 && proto === "tcp") return true;
      if (ps === "http" && port === 80 && proto === "tcp") return true;
      if (ps === "https" && port === 443 && proto === "tcp") return true;
      return ps.split(",").some((tok) => {
        const clean = tok.trim();
        if (clean === pStr) return true;
        const rng = clean.split(/[-:]/);
        if (rng.length === 2) {
          const a = Number(rng[0]);
          const b = Number(rng[1]);
          if (Number.isFinite(a) && Number.isFinite(b) && a <= port && port <= b) return true;
        }
        return false;
      });
    });
    if (inRemote) return true;
    return f.fwAddRules.some(
      (sr) =>
        sr.action === "allow" &&
        sr.direction === "in" &&
        (sr.protocol === "both" || sr.protocol === proto) &&
        sr.port.trim() === pStr
    );
  };

  const handleRefreshFirewall = async () => {
    setFwRefreshing(true);
    try {
      const next = await api.refreshTabFirewall(tab.id);
      onProbeUpdated(next);
      message.success(
        `已重读防火墙配置 (${next.firewall_info?.backend || next.firewall_type})，规则 ${next.firewall_info?.rules.length ?? 0} 条，监听端口 ${next.firewall_info?.listening_ports.length ?? 0} 个`
      );
    } catch (e) {
      message.error(String(e));
    } finally {
      setFwRefreshing(false);
    }
  };

  const handleApplyFirewallNow = async () => {
    setFwApplying(true);
    try {
      const next = await api.applyTabFirewallNow(tab.id, {
        service_action: f.fwServiceAction,
        auto_install_if_missing: f.fwAutoInstall,
        default_incoming_policy: f.fwDefaultIncoming,
        default_outgoing_policy: f.fwDefaultOutgoing,
        target_zone: f.fwTargetZone,
        add_rules: f.fwAddRules,
        remove_rule_ids: f.fwRemoveRuleIds,
        rollback_timeout_secs: f.fwRollbackTimeoutSecs,
      });
      onProbeUpdated(next);
      if (f.fwRollbackTimeoutSecs > 0 && onStartRollbackGuard) {
        onStartRollbackGuard(f.fwRollbackTimeoutSecs);
      }
      onUpdateForm({
        fwServiceAction: "keep",
        fwDefaultIncoming: "keep",
        fwDefaultOutgoing: "keep",
        fwAddRules: [],
        fwRemoveRuleIds: [],
        checkFirewallMgmt: false,
      });
      message.success("防火墙策略已立即应用并刷新最新规则表");
    } catch (e) {
      message.error(String(e));
    } finally {
      setFwApplying(false);
    }
  };

  const handleDeleteSingleFwRule = async (ruleId: string) => {
    setFwDeletingRuleId(ruleId);
    try {
      const next = await api.applyTabFirewallNow(tab.id, {
        service_action: "keep",
        auto_install_if_missing: false,
        default_incoming_policy: "keep",
        default_outgoing_policy: "keep",
        target_zone: f.fwTargetZone,
        add_rules: [],
        remove_rule_ids: [ruleId],
        rollback_timeout_secs: f.fwRollbackTimeoutSecs,
      });
      onProbeUpdated(next);
      if (f.fwRollbackTimeoutSecs > 0 && onStartRollbackGuard) {
        onStartRollbackGuard(f.fwRollbackTimeoutSecs);
      }
      onUpdateForm({
        fwRemoveRuleIds: f.fwRemoveRuleIds.filter((id) => id !== ruleId),
      });
      message.success("已删除该条防火墙规则");
    } catch (e) {
      message.error(String(e));
    } finally {
      setFwDeletingRuleId(null);
    }
  };

  const appendFwRules = (specs: FirewallRuleSpec[]) => {
    const next = [...f.fwAddRules];
    let added = 0;
    for (const s of specs) {
      const dup = next.some(
        (x) =>
          x.action === s.action &&
          x.protocol === s.protocol &&
          x.port.trim() === s.port.trim() &&
          x.source.trim() === s.source.trim() &&
          x.direction === s.direction
      );
      if (!dup) {
        next.push(s);
        added += 1;
      }
    }
    if (added > 0) {
      onUpdateForm({ fwAddRules: next, checkFirewallMgmt: true });
    } else {
      message.info("相同规则已在待添加队列中");
    }
  };

  const handleAddCustomFwRule = () => {
    if (fwNewProto !== "icmp" && !fwNewPort.trim()) {
      message.warning("请输入端口或端口范围（如 80 或 8000-8010）");
      return;
    }
    appendFwRules([
      {
        action: fwNewAction,
        protocol: fwNewProto,
        port: fwNewProto === "icmp" ? "icmp" : fwNewPort.trim(),
        source: fwNewSource.trim(),
        direction: fwNewDir,
        zone: f.fwTargetZone,
        comment: fwNewComment.trim(),
      },
    ]);
    setFwNewPort("");
    setFwNewComment("");
  };

  const toggleFwRemoveRule = (ruleId: string, checked: boolean) => {
    const next = checked
      ? Array.from(new Set([...f.fwRemoveRuleIds, ruleId]))
      : f.fwRemoveRuleIds.filter((id) => id !== ruleId);
    onUpdateForm({
      fwRemoveRuleIds: next,
      checkFirewallMgmt:
        next.length > 0 ||
        f.fwAddRules.length > 0 ||
        f.fwServiceAction !== "keep" ||
        f.fwDefaultIncoming !== "keep" ||
        f.fwDefaultOutgoing !== "keep",
    });
  };

  const storageInfo = probe.storage_info;
  const allBlockDevs = storageInfo?.devices || [];
  const physicalDisks = useMemo(
    () => allBlockDevs.filter((d) => d.dev_type === "disk"),
    [allBlockDevs]
  );
  const nonDiskParts = useMemo(
    () => allBlockDevs.filter((d) => d.dev_type !== "disk"),
    [allBlockDevs]
  );
  const usableDataDiskCount = useMemo(
    () => physicalDisks.filter((d) => !d.is_system_protected).length,
    [physicalDisks]
  );
  const childPartsByDisk = useMemo(() => {
    const m: Record<string, BlockDeviceEntry[]> = {};
    for (const p of nonDiskParts) {
      const parent =
        p.parent_name ||
        physicalDisks.find((d) => p.path.startsWith(d.path) && p.path !== d.path)?.name ||
        "";
      if (!m[parent]) m[parent] = [];
      m[parent].push(p);
    }
    return m;
  }, [nonDiskParts, physicalDisks]);

  const destructiveStorageTasks = useMemo(
    () =>
      f.storageTasks.filter(
        (t) =>
          t.op_type === "init_disk" ||
          t.op_type === "wipe_disk" ||
          (t.op_type === "mount_or_format_part" && t.format_before_mount)
      ),
    [f.storageTasks]
  );

  const hasDestructiveStorageTask = destructiveStorageTasks.length > 0;

  const handleRefreshStorage = async () => {
    setStRefreshing(true);
    try {
      const next = await api.refreshTabStorage(tab.id);
      onProbeUpdated(next);
      message.success(
        `已重读磁盘拓扑：${next.storage_info?.devices.filter((d) => d.dev_type === "disk").length ?? 0} 块物理盘，${next.storage_info?.devices.filter((d) => d.dev_type !== "disk").length ?? 0} 个分区`
      );
    } catch (e) {
      message.error(String(e));
    } finally {
      setStRefreshing(false);
    }
  };

  const handleApplyStorageNow = async () => {
    setStApplying(true);
    try {
      const next = await api.applyTabStorageNow(tab.id, {
        auto_install_tools: f.storageAutoInstallTools,
        tasks: f.storageTasks,
      });
      onProbeUpdated(next);
      onUpdateForm({
        storageTasks: [],
        checkStorageMgmt: false,
      });
      setDeviceConfirmModal(null);
      setDeviceConfirmInput("");
      message.success("磁盘操作执行完毕，已刷新最新块设备与挂载信息");
    } catch (e) {
      message.error(String(e));
    } finally {
      setStApplying(false);
    }
  };

  const requestApplyStorageNow = () => {
    if (f.storageTasks.length === 0) return;
    if (hasDestructiveStorageTask) {
      const primaryTarget = destructiveStorageTasks[0].device_path;
      setDeviceConfirmInput("");
      setDeviceConfirmModal({
        mode: "storage_wipe",
        targetDevice: primaryTarget,
        title: "高危抹盘/格式化二次确认（输入设备名解锁）",
        summary: `任务队列包含 ${destructiveStorageTasks.length} 项高危擦除/重分区/格式化操作（目标设备：${destructiveStorageTasks
          .map((t) => t.device_path)
          .join(", ")}），目标数据将被永久销毁！`,
      });
    } else {
      handleApplyStorageNow();
    }
  };

  const handleQuickUnmountPart = async (devPath: string) => {
    setStUnmountingDev(devPath);
    try {
      const next = await api.applyTabStorageNow(tab.id, {
        auto_install_tools: false,
        tasks: [
          {
            op_type: "unmount_part",
            device_path: devPath,
            label_type: "gpt",
            partitions: [],
            format_before_mount: false,
            fstype: "",
            label: "",
            mountpoint: "",
            mount_options: "",
            persist_fstab: false,
            remove_from_fstab: true,
          },
        ],
      });
      onProbeUpdated(next);
      message.success(`已卸载分区 ${devPath} 并清理对应 fstab 记录`);
    } catch (e) {
      message.error(String(e));
    } finally {
      setStUnmountingDev(null);
    }
  };

  const handleAddStorageTask = () => {
    if (!stSelectedDev) {
      message.warning("请先选择目标数据磁盘或分区");
      return;
    }
    const targetObj = allBlockDevs.find((d) => d.path === stSelectedDev);
    if (targetObj?.is_system_protected) {
      message.error(`系统盘保护硬锁：${targetObj.protection_reason}`);
      return;
    }
    if (stOpType === "init_disk") {
      const sumPct = stInitParts.reduce((acc, p) => acc + (Number(p.size_percent) || 0), 0);
      if (sumPct <= 0 || sumPct > 100) {
        message.warning(`分区占比总和需在 1%~100% 之间（当前 ${sumPct}%）`);
        return;
      }
      if (
        stInitParts.some(
          (p) =>
            p.fstype !== "swap" &&
            (p.persist_fstab || p.mountpoint.trim() !== "") &&
            !p.mountpoint.trim().startsWith("/")
        )
      ) {
        message.warning("启用 fstab 或填写挂载点时必须以 / 开头（纯格式化模式请留空并取消勾选 fstab）");
        return;
      }
      onUpdateForm({
        checkStorageMgmt: true,
        storageTasks: [
          ...f.storageTasks.filter((t) => t.device_path !== stSelectedDev),
          {
            op_type: "init_disk",
            device_path: stSelectedDev,
            label_type: stLabelType,
            partitions: stInitParts.map((p) => ({
              ...p,
              mountpoint: p.fstype === "swap" ? "" : p.mountpoint.trim(),
            })),
            format_before_mount: true,
            fstype: "",
            label: "",
            mountpoint: "",
            mount_options: "defaults,nofail",
            persist_fstab: !isLiveBoot,
            remove_from_fstab: false,
          },
        ],
      });
      message.success(`已将整盘初始化任务 (${stSelectedDev}) 加入待执行队列`);
    } else if (stOpType === "wipe_disk") {
      onUpdateForm({
        checkStorageMgmt: true,
        storageTasks: [
          ...f.storageTasks.filter((t) => t.device_path !== stSelectedDev),
          {
            op_type: "wipe_disk",
            device_path: stSelectedDev,
            label_type: "gpt",
            partitions: [],
            format_before_mount: false,
            fstype: "",
            label: "",
            mountpoint: "",
            mount_options: "",
            persist_fstab: false,
            remove_from_fstab: false,
          },
        ],
      });
      message.success(`已将擦除磁盘签名任务 (${stSelectedDev}) 加入待执行队列`);
    } else if (stOpType === "mount_or_format_part") {
      if (
        stPartFstype !== "swap" &&
        (stPartPersistFstab || stPartMountpoint.trim() !== "") &&
        !stPartMountpoint.trim().startsWith("/")
      ) {
        message.warning("请填写以 / 开头的有效挂载目录（纯格式化请留空并取消勾选 fstab）");
        return;
      }
      onUpdateForm({
        checkStorageMgmt: true,
        storageTasks: [
          ...f.storageTasks.filter((t) => t.device_path !== stSelectedDev),
          {
            op_type: "mount_or_format_part",
            device_path: stSelectedDev,
            label_type: "gpt",
            partitions: [],
            format_before_mount: stFormatBeforeMount,
            fstype: stFormatBeforeMount ? stPartFstype : targetObj?.fstype || "auto",
            label: stPartLabel.trim(),
            mountpoint: stPartFstype === "swap" ? "" : stPartMountpoint.trim(),
            mount_options: stPartOpts.trim() || "defaults,nofail",
            persist_fstab: stPartPersistFstab,
            remove_from_fstab: false,
          },
        ],
      });
      message.success(`已将分区操作 (${stSelectedDev}) 加入待执行队列`);
    } else {
      onUpdateForm({
        checkStorageMgmt: true,
        storageTasks: [
          ...f.storageTasks.filter((t) => t.device_path !== stSelectedDev),
          {
            op_type: "unmount_part",
            device_path: stSelectedDev,
            label_type: "gpt",
            partitions: [],
            format_before_mount: false,
            fstype: "",
            label: "",
            mountpoint: "",
            mount_options: "",
            persist_fstab: false,
            remove_from_fstab: stUnmountRemoveFstab,
          },
        ],
      });
      message.success(`已将卸载任务 (${stSelectedDev}) 加入待执行队列`);
    }
  };

  const probeInstalledSet = useMemo(() => {
    const set = new Set<string>();
    for (const p of probe.installed_packages || []) {
      set.add(p.toLowerCase());
    }
    for (const rp of remoteInstalledList) {
      if (rp.installed) set.add(rp.name.toLowerCase());
    }
    return set;
  }, [probe.installed_packages, remoteInstalledList]);

  const remoteVersionMap = useMemo(() => {
    const m: Record<string, string> = {};
    for (const rp of remoteInstalledList) {
      m[rp.name.toLowerCase()] = rp.version;
    }
    return m;
  }, [remoteInstalledList]);

  const handleLoadRemotePkgs = async () => {
    setLoadingRemotePkgs(true);
    try {
      const list = await api.listTabInstalledPackages(
        tab.id,
        pkgSearch.trim() || undefined
      );
      setRemoteInstalledList(list);
      message.success(`已读取远端 ${list.length} 个已安装软件包`);
    } catch (e) {
      message.error(String(e));
    } finally {
      setLoadingRemotePkgs(false);
    }
  };

  const setPkgAction = (pkgName: string, action: "install" | "remove" | "none") => {
    let nextInst = f.packages.filter((p) => p !== pkgName);
    let nextRem = f.removePackages.filter((p) => p !== pkgName);
    if (action === "install") nextInst = [...nextInst, pkgName];
    if (action === "remove") nextRem = [...nextRem, pkgName];
    onUpdateForm({
      packages: nextInst,
      removePackages: nextRem,
      checkPackages: nextInst.length > 0 || nextRem.length > 0,
    });
  };

  const handleAddCustomPkg = () => {
    const name = customPkgInput.trim();
    if (!name) return;
    if (!/^[a-zA-Z0-9._+:/-]+$/.test(name)) {
      message.warning("包名格式不合法");
      return;
    }
    const existsInCatalog = PACKAGE_CATALOG.some(
      (c) =>
        c.name.toLowerCase() === name.toLowerCase() ||
        resolveDisplayPkgName(c.name, probe).toLowerCase() === name.toLowerCase()
    );
    const nextRows =
      existsInCatalog || f.customPackageRows.includes(name)
        ? f.customPackageRows
        : [...f.customPackageRows, name];
    onUpdateForm({ customPackageRows: nextRows });
    setCustomPkgInput("");
  };

  interface MergedPkgRow {
    key: string;
    canonical: string;
    displayName: string;
    category: "ops" | "bloat" | "custom" | "remote";
    desc: string;
    installed: boolean;
    version?: string;
  }

  const packageRows = useMemo(() => {
    const rows: MergedPkgRow[] = [];
    const seen = new Set<string>();
    const addRow = (r: MergedPkgRow) => {
      const lk = r.canonical.toLowerCase();
      if (seen.has(lk)) return;
      seen.add(lk);
      rows.push(r);
    };

    for (const item of PACKAGE_CATALOG) {
      const disp = resolveDisplayPkgName(item.name, probe);
      const isInst =
        probeInstalledSet.has(item.name.toLowerCase()) ||
        probeInstalledSet.has(disp.toLowerCase());
      const ver =
        remoteVersionMap[disp.toLowerCase()] ||
        remoteVersionMap[item.name.toLowerCase()];
      addRow({
        key: item.name,
        canonical: item.name,
        displayName: disp,
        category: item.category,
        desc: item.desc,
        installed: isInst,
        version: ver,
      });
    }

    for (const c of f.customPackageRows) {
      addRow({
        key: c,
        canonical: c,
        displayName: c,
        category: "custom",
        desc: "手动添加的软件包",
        installed: probeInstalledSet.has(c.toLowerCase()),
        version: remoteVersionMap[c.toLowerCase()],
      });
    }

    for (const p of [...f.packages, ...f.removePackages]) {
      addRow({
        key: p,
        canonical: p,
        displayName: resolveDisplayPkgName(p, probe),
        category: "custom",
        desc: "已选变更包",
        installed: probeInstalledSet.has(p.toLowerCase()),
        version: remoteVersionMap[p.toLowerCase()],
      });
    }

    if (pkgFilter === "installed" || debouncedPkgSearch.trim()) {
      for (const rp of remoteInstalledList) {
        addRow({
          key: rp.name,
          canonical: rp.name,
          displayName: rp.name,
          category: "remote",
          desc: "远端已安装软件包",
          installed: true,
          version: rp.version,
        });
      }
    }

    const q = debouncedPkgSearch.trim().toLowerCase();
    return rows.filter((r) => {
      const isInstall = f.packages.includes(r.canonical);
      const isRemove = f.removePackages.includes(r.canonical);
      if (pkgFilter === "ops" && r.category !== "ops") return false;
      if (pkgFilter === "bloat" && r.category !== "bloat") return false;
      if (pkgFilter === "installed" && !r.installed) return false;
      if (pkgFilter === "selected" && !isInstall && !isRemove) return false;
      if (q) {
        return (
          r.canonical.toLowerCase().includes(q) ||
          r.displayName.toLowerCase().includes(q) ||
          r.desc.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [
    probe,
    probeInstalledSet,
    remoteVersionMap,
    f.customPackageRows,
    f.packages,
    f.removePackages,
    remoteInstalledList,
    pkgFilter,
    debouncedPkgSearch,
  ]);

  const MAX_RENDERED_PKGS = 500;
  const visiblePackageRows = useMemo(
    () => packageRows.slice(0, MAX_RENDERED_PKGS),
    [packageRows]
  );
  const pkgListTruncated = packageRows.length >= MAX_RENDERED_PKGS;

  const renderDiskCard = (isPreMount: boolean) => {
    const isExpanded = isPreMount ? openLiveDiskTool : openDiskCard;
    const toggleExpand = () =>
      isPreMount
        ? setOpenLiveDiskTool((v) => !v)
        : setOpenDiskCard((v) => !v);
    return (
    <Col xs={24}>
      <Card
        size="small"
        className={`cluster-card day2-summary-card ${!isExpanded ? "day2-collapsed-body" : ""} ${
          hasDestructiveStorageTask
            ? "day2-card-danger"
            : !isPreMount && f.checkStorageMgmt && f.storageTasks.length > 0
              ? "day2-card-active"
              : ""
        }`}
        title={
          <div className="day2-card-title-trigger" onClick={toggleExpand}>
            {isExpanded ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
            <HddOutlined style={{ color: "#1677ff" }} />
            <span>
              {isPreMount
                ? "独立基础硬件工具：裸机物理磁盘分区、签名擦除与通用格式化 (NTFS / FAT32 / exFAT / ext4 / xfs)"
                : "9. 硬盘分区、格式化与挂载点管理（UUID 持久化 · 系统盘硬锁定）"}
            </span>
            {!isPreMount && (
              <Tag
                color={f.checkStorageMgmt && f.storageTasks.length > 0 ? "success" : "default"}
                style={{ margin: 0, fontSize: 11 }}
              >
                {f.checkStorageMgmt && f.storageTasks.length > 0 ? "已纳入执行" : "未启用"}
              </Tag>
            )}
            <Tag color="geekblue" style={{ margin: 0, fontSize: 11 }}>物理盘: {physicalDisks.length}</Tag>
            <Tag color={usableDataDiskCount > 0 ? "success" : "default"} style={{ margin: 0, fontSize: 11 }}>
              可用数据盘: {usableDataDiskCount}
            </Tag>
            {f.storageTasks.length > 0 && (
              <Tag color="warning" style={{ margin: 0, fontSize: 11 }}>
                待执行: {f.storageTasks.length}
              </Tag>
            )}
            {hasDestructiveStorageTask && (
              <Tag color="error" style={{ margin: 0, fontSize: 11, fontWeight: 600 }}>
                含高危抹盘任务
              </Tag>
            )}
          </div>
        }
        extra={
          <Space wrap size={6}>
            {isExpanded && (
              <>
                <Tag color={storageInfo?.has_parted ? "cyan" : "gold"} style={{ margin: 0 }}>
                  parted: {storageInfo?.has_parted ? "就绪" : "缺失(可自动装)"}
                </Tag>
                <Button
                  size="small"
                  icon={<ReloadOutlined />}
                  loading={stRefreshing}
                  onClick={handleRefreshStorage}
                >
                  重读磁盘配置
                </Button>
                <Button
                  size="small"
                  type="primary"
                  danger={hasDestructiveStorageTask}
                  icon={<PlayCircleOutlined />}
                  loading={stApplying}
                  disabled={f.storageTasks.length === 0}
                  onClick={requestApplyStorageNow}
                >
                  立即执行磁盘操作
                </Button>
              </>
            )}
            <Button size="small" type="link" onClick={toggleExpand}>
              {isExpanded ? "折叠" : "展开配置"}
            </Button>
          </Space>
        }
      >
        {isExpanded && (
        <Row gutter={16}>
          <Col xs={24} lg={11}>
            <Space direction="vertical" size={8} style={{ width: "100%" }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                {!isPreMount ? (
                  <Checkbox
                    checked={f.checkStorageMgmt}
                    onChange={(e) => onUpdateForm({ checkStorageMgmt: e.target.checked })}
                  >
                    <Typography.Text strong>纳入一键初始化计划执行</Typography.Text>
                  </Checkbox>
                ) : (
                  <Tag color="blue" style={{ margin: 0 }}>独立硬件工具 · 挂载 ISO 前可直接使用</Tag>
                )}
                <Checkbox
                  checked={f.storageAutoInstallTools}
                  onChange={(e) => onUpdateForm({ storageAutoInstallTools: e.target.checked })}
                >
                  缺失工具自动安装 (parted/mkfs.*)
                </Checkbox>
              </div>
              <Row gutter={[8, 8]}>
                <Col span={11}>
                  <div className="field-mini-label">操作模式</div>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={stOpType}
                    onChange={(v) => {
                      setStOpType(v);
                      setStSelectedDev("");
                    }}
                    options={[
                      { value: "init_disk", label: "整盘分区与格式化 (GPT/MBR)" },
                      { value: "wipe_disk", label: "擦除磁盘签名 (清旧分区/RAID/VMFS)" },
                      { value: "mount_or_format_part", label: "单分区格式化 / 挂载" },
                      { value: "unmount_part", label: "卸载分区与清理 fstab" },
                    ]}
                  />
                </Col>
                <Col span={13}>
                  <div className="field-mini-label">
                    {stOpType === "init_disk" || stOpType === "wipe_disk" ? "选择目标物理数据盘" : "选择目标分区"}
                  </div>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    placeholder="选择目标磁盘或分区..."
                    value={stSelectedDev || undefined}
                    onChange={(val) => {
                      setStSelectedDev(val);
                      const obj = allBlockDevs.find((d) => d.path === val);
                      if (obj && stOpType === "mount_or_format_part") {
                        setStFormatBeforeMount(!obj.fstype);
                        setStPartFstype(obj.fstype || (isLiveBoot ? "ntfs" : "ext4"));
                        if (obj.label) setStPartLabel(obj.label);
                        if (obj.mountpoint && obj.mountpoint !== "[SWAP]") setStPartMountpoint(obj.mountpoint);
                      }
                    }}
                    options={(stOpType === "init_disk" || stOpType === "wipe_disk" ? physicalDisks : nonDiskParts).map((d) => ({
                      value: d.path,
                      disabled: d.is_system_protected,
                      label: `${d.path} (${formatBytes(d.size_bytes)}${d.fstype ? ` · ${d.fstype}` : ""}${d.is_system_protected ? " [系统盘保护]" : ""})`,
                    }))}
                  />
                </Col>
              </Row>

              {stOpType === "wipe_disk" && (
                <Alert
                  type="error"
                  showIcon
                  style={{ padding: "4px 8px", fontSize: 11.5 }}
                  message="擦除模式将执行 wipefs -a 并清零磁盘首尾 2MiB，彻底移除旧 GPT/MBR、RAID、ZFS 或 VMFS 残留签名。"
                />
              )}

              {stOpType === "init_disk" && (
                <div style={{ border: "1px solid #e2e8f0", borderRadius: 6, padding: 8, background: "#f8fafc" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                    <Space size={6}>
                      <span style={{ fontSize: 11.5, fontWeight: 600 }}>分区表:</span>
                      <Select size="small" style={{ width: 108 }} value={stLabelType} onChange={setStLabelType} options={[{ value: "gpt", label: "GPT (推荐)" }, { value: "msdos", label: "MBR / DOS" }]} />
                    </Space>
                    <Button
                      size="small"
                      style={{ fontSize: 11, height: 22 }}
                      disabled={stInitParts.length >= 6}
                      onClick={() => {
                        const used = stInitParts.reduce((s, x) => s + Number(x.size_percent || 0), 0);
                        setStInitParts([
                          ...stInitParts,
                          {
                            size_percent: Math.max(10, 100 - used),
                            fstype: isLiveBoot ? "ntfs" : "ext4",
                            label: `data${stInitParts.length + 1}`,
                            mountpoint: isLiveBoot ? "" : `/data${stInitParts.length + 1}`,
                            mount_options: "defaults,nofail",
                            persist_fstab: !isLiveBoot,
                          },
                        ]);
                      }}
                    >
                      + 拆分新增分区
                    </Button>
                  </div>
                  <Space direction="vertical" size={6} style={{ width: "100%" }}>
                    {stInitParts.map((part, idx) => (
                      <Row key={idx} gutter={4} align="middle">
                        <Col span={4}>
                          <InputNumber
                            size="small"
                            min={1}
                            max={100}
                            style={{ width: "100%" }}
                            addonAfter="%"
                            value={part.size_percent}
                            onChange={(v) => {
                              const next = [...stInitParts];
                              next[idx] = { ...next[idx], size_percent: Number(v || 100) };
                              setStInitParts(next);
                            }}
                          />
                        </Col>
                        <Col span={5}>
                          <Select
                            size="small"
                            style={{ width: "100%" }}
                            value={part.fstype}
                            onChange={(v) => {
                              const next = [...stInitParts];
                              next[idx] = { ...next[idx], fstype: v };
                              setStInitParts(next);
                            }}
                            options={[
                              { value: "ntfs", label: "NTFS" },
                              { value: "vfat", label: "FAT32" },
                              { value: "exfat", label: "exFAT" },
                              { value: "ext4", label: "ext4" },
                              { value: "xfs", label: "xfs" },
                              { value: "btrfs", label: "btrfs" },
                              { value: "f2fs", label: "f2fs" },
                              { value: "swap", label: "swap" },
                            ]}
                          />
                        </Col>
                        <Col span={6}>
                          <Input
                            size="small"
                            disabled={part.fstype === "swap"}
                            placeholder={isLiveBoot ? "留空=纯格式化" : "如 /data"}
                            value={part.mountpoint}
                            onChange={(e) => {
                              const next = [...stInitParts];
                              next[idx] = { ...next[idx], mountpoint: e.target.value };
                              setStInitParts(next);
                            }}
                          />
                        </Col>
                        <Col span={4}>
                          <Input
                            size="small"
                            placeholder="卷标"
                            value={part.label}
                            onChange={(e) => {
                              const next = [...stInitParts];
                              next[idx] = { ...next[idx], label: e.target.value };
                              setStInitParts(next);
                            }}
                          />
                        </Col>
                        <Col span={3}>
                          <Tooltip title="写入 /etc/fstab 开机自动挂载">
                            <Checkbox
                              checked={part.persist_fstab}
                              onChange={(e) => {
                                const next = [...stInitParts];
                                next[idx] = { ...next[idx], persist_fstab: e.target.checked };
                                setStInitParts(next);
                              }}
                            >
                              <span style={{ fontSize: 10.5 }}>fstab</span>
                            </Checkbox>
                          </Tooltip>
                        </Col>
                        <Col span={2} style={{ textAlign: "center" }}>
                          {stInitParts.length > 1 && (
                            <Button size="small" type="link" danger icon={<DeleteOutlined />} onClick={() => setStInitParts(stInitParts.filter((_, i) => i !== idx))} />
                          )}
                        </Col>
                      </Row>
                    ))}
                  </Space>
                </div>
              )}

              {stOpType === "mount_or_format_part" && (
                <div style={{ border: "1px solid #e2e8f0", borderRadius: 6, padding: 8, background: "#f8fafc" }}>
                  <Space wrap size={10} style={{ marginBottom: 6 }}>
                    <Select
                      size="small"
                      style={{ width: 210 }}
                      value={stFormatBeforeMount ? "format" : "mount_only"}
                      onChange={(v) => setStFormatBeforeMount(v === "format")}
                      options={[
                        { value: "mount_only", label: "仅挂载（不格式化）" },
                        { value: "format", label: "格式化分区（可选挂载）" },
                      ]}
                    />
                    {stFormatBeforeMount && (
                      <Select
                        size="small"
                        style={{ width: 100 }}
                        value={stPartFstype}
                        onChange={setStPartFstype}
                        options={[
                          { value: "ntfs", label: "NTFS" },
                          { value: "vfat", label: "FAT32" },
                          { value: "exfat", label: "exFAT" },
                          { value: "ext4", label: "ext4" },
                          { value: "xfs", label: "xfs" },
                          { value: "btrfs", label: "btrfs" },
                          { value: "swap", label: "swap" },
                        ]}
                      />
                    )}
                  </Space>
                  <Row gutter={[6, 6]}>
                    <Col span={10}>
                      <Input size="small" disabled={stPartFstype === "swap"} addonBefore="挂载点" placeholder={isLiveBoot ? "留空=仅格式化" : "/data"} value={stPartMountpoint} onChange={(e) => setStPartMountpoint(e.target.value)} />
                    </Col>
                    <Col span={9}>
                      <Input size="small" addonBefore="参数" value={stPartOpts} onChange={(e) => setStPartOpts(e.target.value)} />
                    </Col>
                    <Col span={5}>
                      <Input size="small" placeholder="卷标" value={stPartLabel} onChange={(e) => setStPartLabel(e.target.value)} />
                    </Col>
                  </Row>
                  <Checkbox checked={stPartPersistFstab} onChange={(e) => setStPartPersistFstab(e.target.checked)} style={{ marginTop: 6, fontSize: 11.5 }}>
                    按 UUID 写入 fstab 开机挂载（纯格式化请取消勾选）
                  </Checkbox>
                </div>
              )}

              {stOpType === "unmount_part" && (
                <Checkbox checked={stUnmountRemoveFstab} onChange={(e) => setStUnmountRemoveFstab(e.target.checked)}>
                  同时从 /etc/fstab 清理该分区的挂载条目
                </Checkbox>
              )}

              <Button size="small" type="primary" ghost icon={<PlusOutlined />} onClick={handleAddStorageTask}>
                加入待执行磁盘任务队列
              </Button>

              {f.storageTasks.length > 0 && (
                <Space wrap size={[4, 4]}>
                  {f.storageTasks.map((t) => {
                    const isDestr = t.op_type === "init_disk" || t.op_type === "wipe_disk" || (t.op_type === "mount_or_format_part" && t.format_before_mount);
                    const desc =
                      t.op_type === "wipe_disk"
                        ? `擦除签名 ${t.device_path}`
                        : t.op_type === "init_disk"
                          ? `整盘初始化 ${t.device_path} (${t.partitions.map((p) => `${p.size_percent}% ${p.fstype}${p.mountpoint ? `->${p.mountpoint}` : ""}`).join(" / ")})`
                          : t.op_type === "mount_or_format_part"
                            ? `${t.format_before_mount ? `格式化(${t.fstype})` : "挂载"} ${t.device_path}${t.mountpoint ? ` -> ${t.mountpoint}` : ""}`
                            : `卸载 ${t.device_path}`;
                    return (
                      <Tag
                        key={t.device_path}
                        closable
                        color={isDestr ? "red" : "green"}
                        onClose={() => {
                          const next = f.storageTasks.filter((x) => x.device_path !== t.device_path);
                          onUpdateForm({ storageTasks: next, checkStorageMgmt: next.length > 0 });
                        }}
                      >
                        {desc}
                      </Tag>
                    );
                  })}
                </Space>
              )}
            </Space>
          </Col>

          <Col xs={24} lg={13}>
            <div style={{ border: "1px solid #e2e8f0", borderRadius: 6, overflow: "hidden", maxHeight: 300, overflowY: "auto", padding: 8 }}>
              {physicalDisks.length === 0 ? (
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  暂未读取到物理磁盘信息，请点击右上角“重读磁盘配置”。
                </Typography.Text>
              ) : (
                <Space direction="vertical" size={6} style={{ width: "100%" }}>
                  {physicalDisks.map((disk) => {
                    const parts = childPartsByDisk[disk.name] || [];
                    return (
                      <div key={disk.path} style={{ border: disk.is_system_protected ? "1px solid #bfdbfe" : "1px solid #bbf7d0", borderRadius: 6, padding: 6, background: disk.is_system_protected ? "#f8fafc" : "#f0fdf4" }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <Space wrap size={4}>
                            <Typography.Text strong style={{ fontSize: 12 }}>{disk.path}</Typography.Text>
                            <Tag style={{ margin: 0, fontSize: 10.5 }}>{formatBytes(disk.size_bytes)}</Tag>
                            {disk.pttype && <Tag style={{ margin: 0, fontSize: 10.5 }}>{disk.pttype.toUpperCase()}</Tag>}
                            {disk.is_system_protected ? <Tag color="blue" style={{ margin: 0, fontSize: 10.5 }}>系统/引导盘锁定</Tag> : <Tag color="success" style={{ margin: 0, fontSize: 10.5 }}>可操作</Tag>}
                          </Space>
                          {!disk.is_system_protected && (
                            <Space size={4}>
                              <Button size="small" type="link" style={{ padding: 0, fontSize: 11 }} onClick={() => { setStOpType("init_disk"); setStSelectedDev(disk.path); }}>
                                分区/格式化
                              </Button>
                              <Button size="small" type="link" danger style={{ padding: 0, fontSize: 11 }} onClick={() => { setStOpType("wipe_disk"); setStSelectedDev(disk.path); }}>
                                擦除签名
                              </Button>
                            </Space>
                          )}
                        </div>
                        {parts.map((p) => (
                          <div key={p.path} style={{ display: "flex", justifyContent: "space-between", fontSize: 11.5, paddingLeft: 12, marginTop: 3 }}>
                            <span>
                              <code>{p.path}</code> · {formatBytes(p.size_bytes)} {p.fstype && <Tag color="purple" style={{ margin: 0, fontSize: 10 }}>{p.fstype}</Tag>} {p.mountpoint && <Tag color="green" style={{ margin: 0, fontSize: 10 }}>{p.mountpoint}</Tag>}
                            </span>
                            {!p.is_system_protected && p.mountpoint && (
                              <Popconfirm title={`卸载 ${p.path}?`} onConfirm={() => handleQuickUnmountPart(p.path)}>
                                <Button size="small" type="link" danger loading={stUnmountingDev === p.path} style={{ padding: 0, fontSize: 11 }}>卸载</Button>
                              </Popconfirm>
                            )}
                          </div>
                        ))}
                      </div>
                    );
                  })}
                </Space>
              )}
            </div>
          </Col>
        </Row>
        )}
      </Card>
    </Col>
    );
  };

  return (
    <div className="host-config-page">
      {/* 顶部粘性工具栏：主机实时画像 + 模板与单机/并发执行 */}
      <div className="host-sticky-toolbar">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 8,
            marginBottom: 8,
          }}
        >
          <Space wrap size={5}>
            <Tag icon={<CheckCircleFilled />} color="success">
              {probe.connected_user}@{probe.connected_host}:{probe.connected_port}
            </Tag>
            <Tag color="geekblue">
              {probe.os_pretty_name} ({probe.arch})
            </Tag>
            {isLiveBoot ? (
              <Tag color="processing">Live 裸机引导环境</Tag>
            ) : probe.os_family === "windows" ? (
              <>
                <Tag color="cyan">Windows 工作台</Tag>
                <Tag color={probe.windows_info?.rdp_enabled ? "green" : "default"}>
                  RDP:{probe.windows_info?.rdp_port || 3389}
                </Tag>
                <Tag color="blue">UAC:{probe.windows_info?.uac_enabled ? "开" : "关"}</Tag>
                <Tag color="purple">Defender</Tag>
              </>
            ) : probe.os_family === "esxi" ? (
              <>
                <Tag color="purple">VMware ESXi 工作台</Tag>
                <Tag color="blue">VMkernel</Tag>
                <Tag color="cyan">VMFS-6</Tag>
                <Tag>RBAC</Tag>
              </>
            ) : (
              <>
                {(probe.soc_vendor || probe.board_model) && (
                  <Tag color="cyan">
                    SoC: {[probe.soc_vendor, probe.board_model].filter(Boolean).join(" · ")}
                  </Tag>
                )}
                {probe.soc_temp_c !== undefined && probe.soc_temp_c !== null && (
                  <Tag color={probe.soc_temp_c > 75 ? "red" : "green"}>
                    {probe.soc_temp_c.toFixed(1)}°C
                  </Tag>
                )}
                {probe.is_jetson && <Tag color="lime">NVIDIA Jetson</Tag>}
                {probe.is_openwrt && <Tag color="orange">OpenWrt</Tag>}
                {probe.is_raspbian && <Tag color="magenta">RPi OS</Tag>}
                {probe.is_armbian && <Tag color="volcano">Armbian</Tag>}
                <Tag color="purple">{probe.network_manager.toUpperCase()}</Tag>
                <Tag color="geekblue">{probe.init_system || "systemd"}</Tag>
                <Tag color={probe.ssh_server === "dropbear" ? "gold" : "blue"}>
                  {probe.ssh_server || "openssh"}
                </Tag>
                <Tag>{probe.time_sync_svc || "ntp"}</Tag>
                <Tag>{probe.root_disk_type || "Disk"}</Tag>
                <Tag color={probe.is_root ? "green" : probe.can_sudo ? "blue" : "warning"}>
                  {probe.is_root ? "root" : probe.can_sudo ? `${probe.privilege_tool || "sudo"}就绪` : "无sudo"}
                </Tag>
              </>
            )}
            {probe.product_serial && (
              <Tag color="geekblue">SN: {probe.product_serial}</Tag>
            )}
            {probe.boot_firmware && (
              <Tag color="cyan">{probe.boot_firmware}</Tag>
            )}
            {probe.primary_nic_speed_mbps !== undefined && probe.primary_nic_speed_mbps !== null && (
              <Tag color={probe.primary_nic_speed_mbps < 1000 ? "warning" : "green"}>
                {probe.primary_nic_speed_mbps >= 1000
                  ? `${(probe.primary_nic_speed_mbps / 1000).toFixed(0)}GbE`
                  : `${probe.primary_nic_speed_mbps}Mb/s`}
              </Tag>
            )}
          </Space>

          <Space size={6}>
            {isLiveBoot ? (
              <Button
                size="small"
                icon={<InfoCircleOutlined />}
                onClick={() => setOsDiffOpen(true)}
              >
                系统差异对照
              </Button>
            ) : (
              <Dropdown
                trigger={["click"]}
                menu={{
                  items: [
                    {
                      key: "toggle_live",
                      danger: !showLivePanel,
                      icon: <WarningOutlined />,
                      label: showLivePanel
                        ? "隐藏裸机重装 / VLAN 工具"
                        : "展开裸机重装 / VLAN 探测工具（高危）",
                      onClick: () => setShowLivePanel((v) => !v),
                    },
                    {
                      key: "os_diff",
                      icon: <InfoCircleOutlined />,
                      label: "各系统组件差异对照矩阵",
                      onClick: () => setOsDiffOpen(true),
                    },
                    {
                      key: "confirm_guard",
                      icon: <SafetyCertificateOutlined />,
                      label: "确认网络/防火墙回滚保护正常（取消回滚）",
                      onClick: handleConfirmRollbackGuard,
                    },
                  ],
                }}
              >
                <Button size="small" icon={<SettingOutlined />}>
                  高级 / 危险工具 <DownOutlined style={{ fontSize: 10 }} />
                </Button>
              </Dropdown>
            )}
            <Tooltip title="重新采集远端系统最新状态">
              <Button
                size="small"
                icon={<ReloadOutlined />}
                loading={tab.connecting}
                onClick={onRefreshProbe}
              >
                刷新状态
              </Button>
            </Tooltip>
            <Button
              size="small"
              danger
              icon={<DisconnectOutlined />}
              onClick={onDisconnect}
            >
              断开
            </Button>
          </Space>
        </div>

        {/* 60s 死人开关回滚保护倒计时条 */}
        {guardRemainingSecs > 0 && (() => {
          const waitingNewIp = Boolean(
            rollbackGuard?.expectedIp &&
              probe.connected_host !== rollbackGuard.expectedIp
          );
          return (
            <Alert
              type={waitingNewIp ? "error" : "warning"}
              showIcon
              style={{ marginBottom: 8, padding: "5px 12px" }}
              message={
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                  <span>
                    {waitingNewIp ? (
                      <>
                        <strong>
                          60s 死人开关回滚保护进行中（剩余 {guardRemainingSecs}s）· 当前仍连在旧 IP ({probe.connected_host})
                        </strong>
                        ：目标新 IP 为 <Typography.Text code>{rollbackGuard?.expectedIp}</Typography.Text>，请先重连至新 IP 验证连通性并取消回滚，否则倒计时结束将自动恢复旧配置。
                      </>
                    ) : (
                      <>
                        <strong>60s 死人开关回滚保护已激活（剩余 {guardRemainingSecs}s）</strong>：若新 IP 或防火墙导致失联，远端将在倒计时结束后自动恢复旧配置。
                      </>
                    )}
                  </span>
                  <Space size={6}>
                    {waitingNewIp && rollbackGuard?.nextConn && onReconnectAndConfirmGuard && (
                      <Button
                        size="small"
                        type="primary"
                        loading={reconnectingGuard}
                        onClick={handleReconnectAndConfirmRollback}
                      >
                        立即重连新 IP 并取消回滚
                      </Button>
                    )}
                    <Button
                      size="small"
                      type={waitingNewIp ? "default" : "primary"}
                      loading={confirmingGuard}
                      onClick={handleConfirmRollbackGuard}
                    >
                      {waitingNewIp ? "在当前连接取消回滚" : "确认新连接正常（取消回滚定时）"}
                    </Button>
                  </Space>
                </div>
              }
            />
          );
        })()}

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 8,
          }}
        >
          {isLiveBoot && !workspaceLaunched ? (
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
              当前处于 Live 裸机三步装机工作台：① 核对宿主机预检与 VLAN → ② 挂载 OS ISO 或选择 Linux Cloud Image (.qcow2/.raw/.xz) → ③ 在唯一首启配置源中完成密码/IP/主机名/SSH 配置并一键装机。
            </Typography.Text>
          ) : (
            <>
              <Space wrap size={6}>
                <Select
                  allowClear
                  size="small"
                  style={{ width: 280 }}
                  placeholder={`套用 [${osFamilyLabel(activeOsFamily)}] 预设模板...`}
                  value={selectedTplId}
                  onChange={(val) => {
                    if (val) handleLoadTemplate(val);
                    else setSelectedTplId(undefined);
                  }}
                  options={filteredTemplates.map((t) => ({
                    value: t.id,
                    label: t.name,
                  }))}
                />
                <Button
                  size="small"
                  icon={<SaveOutlined />}
                  onClick={() => {
                    setTplName("");
                    setTplDesc("");
                    setSaveTplOpen(true);
                  }}
                >
                  存为模板
                </Button>
                <Button size="small" icon={<ImportOutlined />} onClick={handleImportTpl}>
                  导入
                </Button>
                <Button size="small" icon={<ExportOutlined />} onClick={handleExportTpl}>
                  导出
                </Button>
                <Button
                  size="small"
                  icon={<ClearOutlined />}
                  onClick={() => {
                    setSelectedTplId(undefined);
                    onReplaceForm(
                      createDefaultFormState(probe, localKeys[0]?.path)
                    );
                  }}
                >
                  重置全不选
                </Button>
              </Space>

              <Space wrap size={8}>
                {isLiveBoot ? (
                  <>
                    <Button icon={<CodeOutlined />} onClick={handlePreviewBareMetalInstall}>
                      预览装机与初始化脚本
                    </Button>
                    <Button
                      type="primary"
                      danger
                      icon={<RocketOutlined />}
                      loading={installingOs}
                      onClick={requestStartBareMetalInstall}
                    >
                      开始裸机安装并执行初始化 ({checkedCount}项)
                    </Button>
                  </>
                ) : (
                  <>
                    <Button icon={<CodeOutlined />} onClick={onPreviewPlan}>
                      预览命令 ({checkedCount}项)
                    </Button>
                    <Button
                      type="primary"
                      icon={<PlayCircleOutlined />}
                      loading={tab.execStatus === "running"}
                      disabled={checkedCount === 0}
                      onClick={requestExecuteCurrentTab}
                    >
                      执行当前主机 ({checkedCount}项)
                    </Button>
                    <Button
                      type="primary"
                      ghost
                      icon={<ApartmentOutlined />}
                      disabled={connectedTabCount < 1}
                      onClick={onOpenMultiTabExec}
                    >
                      多线程并发执行 ({connectedTabCount}台运行机)
                    </Button>
                  </>
                )}
              </Space>
            </>
          )}
        </div>
      </div>

      {/* 单页聚类容器全量展示（2列紧凑网格） */}
      <Row gutter={[14, 14]} style={{ padding: "12px 16px 20px" }}>
        {/* Live 三步装机工作台（步骤 ① 与 步骤 ②）或运行态高危工具折叠区 */}
        {showLivePanel && (
          <Col span={24}>
            <Card
              size="small"
              className="cluster-card"
              style={{
                borderColor: isLiveBoot ? "#91caff" : "#ffa39e",
                background: isLiveBoot ? "#f8fbff" : "#fff7f6",
              }}
              title={
                <Space wrap>
                  <RocketOutlined style={{ color: isLiveBoot ? "#1677ff" : "#cf1322" }} />
                  <span>
                    {isLiveBoot
                      ? "Live 三步装机工作台 · ① 网络/VLAN 与宿主机预检 → ② 镜像源 (ISO / Linux Cloud Image) 与目标盘 → ③ 唯一首启配置"
                      : "高危工具：运行态主机裸机重装 / VLAN 探测（请谨慎操作）"}
                  </span>
                  {isLiveBoot && (
                    <Tag color="processing" style={{ margin: 0 }}>
                      Live 引导态独占模式
                    </Tag>
                  )}
                </Space>
              }
              extra={
                !isLiveBoot && (
                  <Button size="small" type="text" onClick={() => setShowLivePanel(false)}>
                    收起高危工具
                  </Button>
                )
              }
            >
              {!isLiveBoot && (
                <Alert
                  type="error"
                  showIcon
                  style={{ marginBottom: 10, padding: "5px 10px" }}
                  message="警告：当前连接的是正在运行的生产主机，而非 Live 内存引导盘！严禁误触裸机装机抹除系统盘。"
                />
              )}

              {/* 宿主机预检摘要条（Live 步骤 ①） */}
              {isLiveBoot && (
                <div
                  style={{
                    marginBottom: 10,
                    padding: "6px 10px",
                    borderRadius: 6,
                    background: "#ffffff",
                    border: "1px solid #dbeafe",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: 8,
                  }}
                >
                  <Space wrap size={6}>
                    <MedicineBoxOutlined style={{ color: "#1677ff" }} />
                    <Typography.Text strong style={{ fontSize: 12 }}>
                      ① 宿主机预检状态：
                    </Typography.Text>
                    {livePreflight ? (
                      <>
                        <Tag color={livePreflight.is_elevated_admin ? "success" : "warning"} style={{ margin: 0, fontSize: 11 }}>
                          UAC: {livePreflight.is_elevated_admin ? "管理员" : "普通权限"}
                        </Tag>
                        <Tag
                          color={
                            livePreflight.firewall_public_active &&
                            !livePreflight.firewall_inbound_rule_present
                              ? "error"
                              : "success"
                          }
                          style={{ margin: 0, fontSize: 11 }}
                        >
                          Defender 入站:{" "}
                          {livePreflight.firewall_public_active &&
                          !livePreflight.firewall_inbound_rule_present
                            ? "未放行(Token-HTTP可能受阻)"
                            : "正常"}
                        </Tag>
                        <Tag
                          color={livePreflight.port_conflicts.length > 0 ? "error" : "success"}
                          style={{ margin: 0, fontSize: 11 }}
                        >
                          端口冲突: {livePreflight.port_conflicts.length}
                        </Tag>
                        {livePreflight.firewall_public_active &&
                          !livePreflight.firewall_inbound_rule_present &&
                          livePreflight.firewall_fix_cmd && (
                            <Button
                              size="small"
                              type="link"
                              icon={<CopyOutlined />}
                              style={{ padding: 0, height: "auto", fontSize: 11 }}
                              onClick={() => {
                                navigator.clipboard?.writeText(livePreflight.firewall_fix_cmd);
                                message.success("已复制 Defender 防火墙放行命令");
                              }}
                            >
                              复制放行命令
                            </Button>
                          )}
                      </>
                    ) : (
                      <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                        {livePreflightLoading ? "检测中..." : "未体检"}
                      </Typography.Text>
                    )}
                  </Space>
                  <Button
                    size="small"
                    icon={<ReloadOutlined />}
                    loading={livePreflightLoading}
                    onClick={refreshLivePreflight}
                  >
                    重检宿主机
                  </Button>
                </div>
              )}

              <Row gutter={[14, 12]}>
                {/* ① 被动/按需 VLAN 扫描结果 */}
                <Col xs={24} lg={11}>
                  <div style={{ marginBottom: 6, display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                    <Typography.Text strong style={{ fontSize: 13 }}>
                      ① 网络 / 被动 VLAN 1~4094 探测与连通性
                    </Typography.Text>
                    <Space size={4}>
                      <Select
                        size="small"
                        style={{ width: 92 }}
                        value={vlanScanNic}
                        onChange={setVlanScanNic}
                        options={probe.nics
                          .filter((n) => !n.name.includes("."))
                          .map((n) => ({ value: n.name, label: n.name }))}
                      />
                      <InputNumber size="small" min={1} max={4094} value={vlanScanStart} onChange={(v) => setVlanScanStart(Number(v || 1))} style={{ width: 58 }} />
                      <span>-</span>
                      <InputNumber size="small" min={1} max={4094} value={vlanScanEnd} onChange={(v) => setVlanScanEnd(Number(v || 256))} style={{ width: 62 }} />
                      <Button
                        size="small"
                        icon={<RadarChartOutlined />}
                        loading={vlanScanning}
                        onClick={handleOnDemandVlanScan}
                      >
                        重扫
                      </Button>
                    </Space>
                  </div>
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="interface_name"
                    scroll={{ y: 155 }}
                    dataSource={probe.discovered_vlans || []}
                    locale={{ emptyText: "暂未发现 VLAN DHCP 记录；点击右上角「重扫」按需探测" }}
                    columns={[
                      {
                        title: "VLAN",
                        dataIndex: "vlan_id",
                        width: 72,
                        render: (v?: number) =>
                          v ? <Tag color="purple">VLAN {v}</Tag> : <Tag>Untag</Tag>,
                      },
                      {
                        title: "DHCP IP",
                        dataIndex: "assigned_cidr",
                        render: (t: string) => <Typography.Text code style={{ fontSize: 11 }}>{t || "-"}</Typography.Text>,
                      },
                      {
                        title: "连通性",
                        width: 115,
                        render: (_: unknown, r) => (
                          <Space size={2}>
                            <Tag color={r.gateway_reachable ? "green" : "default"} style={{ margin: 0, fontSize: 10 }}>网关</Tag>
                            <Tag color={r.internet_reachable ? "success" : "default"} style={{ margin: 0, fontSize: 10 }}>
                              外网{r.latency_ms ? ` ${r.latency_ms}ms` : ""}
                            </Tag>
                          </Space>
                        ),
                      },
                      {
                        title: "选用",
                        width: 58,
                        render: (_: unknown, r) => (
                          <Button
                            size="small"
                            type="link"
                            style={{ padding: 0 }}
                            onClick={() => {
                              setInstallVlanId(r.vlan_id);
                              onUpdateForm({
                                ipVlanId: r.vlan_id,
                                ipNicName: r.nic || vlanScanNic,
                                checkIpConfig: true,
                              });
                              message.success(`已将 ${r.vlan_id ? `VLAN ${r.vlan_id}` : "Untagged"} 填入装机与网卡配置`);
                            }}
                          >
                            套用
                          </Button>
                        ),
                      },
                    ]}
                  />
                </Col>

                {/* ② 镜像源 (ISO / Linux Cloud Image 直刷) + 目标物理盘与装机开关 */}
                <Col xs={24} lg={13}>
                  <Space direction="vertical" style={{ width: "100%" }} size={8}>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
                      <Typography.Text strong style={{ fontSize: 13 }}>
                        ② 装机镜像源（挂载 ISO 或 Linux Cloud Image 直刷）
                      </Typography.Text>
                      <Radio.Group
                        size="small"
                        value={isoSourceMode}
                        onChange={(e) => setIsoSourceMode(e.target.value)}
                      >
                        <Radio.Button value="tunnel">挂载本机 OS ISO</Radio.Button>
                        <Radio.Button value="cloud_image">Linux Cloud Image</Radio.Button>
                        <Radio.Button value="embedded" disabled={!probe.embedded_isos?.length}>
                          内嵌 ISO ({probe.embedded_isos?.length || 0})
                        </Radio.Button>
                      </Radio.Group>
                    </div>

                    {isoSourceMode === "tunnel" ? (
                      <Space.Compact style={{ width: "100%" }}>
                        <Input
                          size="small"
                          placeholder="选择本机 OS 安装 .iso（Linux / Windows 10/11/Server / VMware ESXi 7/8）"
                          value={localIsoPath}
                          onChange={(e) => setLocalIsoPath(e.target.value)}
                        />
                        <Button
                          size="small"
                          icon={<FolderOpenOutlined />}
                          onClick={async () => {
                            const p = await api.pickOpenIsoFile();
                            if (p) setLocalIsoPath(p);
                          }}
                        >
                          选择 ISO
                        </Button>
                        {!tunnelStatus?.active ? (
                          <Button
                            size="small"
                            type="primary"
                            loading={tunnelBusy}
                            onClick={handlePickAndMountTunnelIso}
                          >
                            建立隧道并挂载
                          </Button>
                        ) : (
                          <Button
                            size="small"
                            danger
                            loading={tunnelBusy}
                            onClick={handleUnmountTunnelIso}
                          >
                            卸载隧道
                          </Button>
                        )}
                      </Space.Compact>
                    ) : isoSourceMode === "cloud_image" ? (
                      <Space.Compact style={{ width: "100%" }}>
                        <Input
                          size="small"
                          placeholder="选择本地 Linux Cloud Image（.qcow2 / .raw / .img / .xz，秒级裸盘直刷 + cloud-init）"
                          value={linuxCloudImagePath}
                          onChange={(e) => setLinuxCloudImagePath(e.target.value)}
                        />
                        <Button
                          size="small"
                          type="primary"
                          icon={<FolderOpenOutlined />}
                          onClick={handlePickLinuxCloudImage}
                        >
                          选择 Cloud Image
                        </Button>
                      </Space.Compact>
                    ) : (
                      <Select
                        size="small"
                        style={{ width: "100%" }}
                        value={embeddedIsoPath || undefined}
                        onChange={setEmbeddedIsoPath}
                        options={(probe.embedded_isos || []).map((iso) => ({
                          value: iso.remote_path,
                          label: `${iso.name} (${formatBytes(iso.size_bytes)}) — ${iso.remote_path}`,
                        }))}
                      />
                    )}

                    {isoSourceMode === "tunnel" && tunnelStatus?.active && tunnelStatus.inspected && (
                      <Alert
                        type="success"
                        showIcon
                        style={{ padding: "4px 10px" }}
                        message={
                          <Space wrap size={6} style={{ fontSize: 12 }}>
                            <strong>{tunnelStatus.inspected.distro_pretty_name}</strong>
                            <Tag color="blue" style={{ margin: 0 }}>{tunnelStatus.inspected.installer_engine}</Tag>
                            <Tag color="green" style={{ margin: 0 }}>
                              {tunnelStatus.transport_mode === "nbd" ? "/dev/nbd0 已挂载" : `HTTP Range :${tunnelStatus.remote_http_port}`}
                            </Tag>
                          </Space>
                        }
                        description={<span style={{ fontSize: 11.5 }}>{tunnelStatus.inspected.detail}</span>}
                      />
                    )}

                    {isoSourceMode === "cloud_image" && linuxCloudImagePath.trim() && (
                      <Alert
                        type="success"
                        showIcon
                        style={{ padding: "4px 10px", fontSize: 12 }}
                        message={`已就绪 Linux Cloud Image 直刷：${linuxCloudImagePath.split(/[\\/]/).pop()}`}
                        description="将直接把 Cloud Image 写入目标物理磁盘并自动扩容分区，且联动下方「步骤 ③」中的密码/主机名/SSH 公钥/静态 IP 注入首启配置。"
                      />
                    )}

                    <Divider style={{ margin: "2px 0" }} />

                    <Typography.Text strong style={{ fontSize: 13 }}>
                      目标物理磁盘、分区布局与传输选项（密码/IP/主机名统一在下方「步骤 ③」配置，无重复表单）
                    </Typography.Text>
                    <Row gutter={[8, 6]}>
                      <Col span={12}>
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          placeholder="选择目标系统盘（已锁定引导盘）"
                          value={installDisk || undefined}
                          onChange={setInstallDisk}
                          options={physicalDisks.map((d) => ({
                            value: d.path,
                            disabled: d.is_system_protected,
                            label: (
                              <Space size={4}>
                                {d.is_system_protected && <LockOutlined style={{ color: "#cf1322" }} />}
                                <span>{d.path} ({formatBytes(d.size_bytes)})</span>
                                {d.is_system_protected && <Tag color="red" style={{ margin: 0, fontSize: 10 }}>引导盘锁定</Tag>}
                              </Space>
                            ),
                          }))}
                        />
                      </Col>

                      {effectiveIso?.os_family === "windows" ? (
                        <>
                          <Col span={12}>
                            <Select
                              size="small"
                              style={{ width: "100%" }}
                              placeholder="选择 Windows 版本 (WIM Index)"
                              value={installWinEditionIdx}
                              onChange={setInstallWinEditionIdx}
                              options={(effectiveIso.editions?.length
                                ? effectiveIso.editions
                                : [{ index: 1, name: "Default", display_name: "Index 1 (默认版本)" }]
                              ).map((ed) => ({
                                value: ed.index,
                                label: `Index ${ed.index}: ${ed.display_name}`,
                              }))}
                            />
                          </Col>
                          <Col span={10}>
                            <InputNumber
                              size="small"
                              addonBefore="C:容量(GB)"
                              min={20}
                              max={2000}
                              placeholder="留空=整盘100%"
                              style={{ width: "100%" }}
                              value={f.win.install_c_drive_gb}
                              onChange={(v) =>
                                onUpdateForm({
                                  win: { ...f.win, install_c_drive_gb: v ? Number(v) : undefined },
                                })
                              }
                            />
                          </Col>
                          <Col span={14}>
                            <Space.Compact style={{ width: "100%" }}>
                              <Input
                                size="small"
                                placeholder="可选 VirtIO/RAID 驱动目录 ($WinPE$Driver$)"
                                value={installVirtioDir}
                                onChange={(e) => setInstallVirtioDir(e.target.value)}
                              />
                              <Button
                                size="small"
                                icon={<FolderOpenOutlined />}
                                onClick={async () => {
                                  const d = await api.pickDirectory("选择 VirtIO / RAID 驱动目录");
                                  if (d) setInstallVirtioDir(d);
                                }}
                              />
                            </Space.Compact>
                          </Col>
                          <Col span={24}>
                            <Space wrap size={10}>
                              <Checkbox checked={installEnableRdp} onChange={(e) => setInstallEnableRdp(e.target.checked)}>
                                首启开启 RDP (3389)
                              </Checkbox>
                              <Checkbox checked={installEnableTargetSsh} onChange={(e) => setInstallEnableTargetSsh(e.target.checked)}>
                                首启安装 OpenSSH 并注入公钥
                              </Checkbox>
                              <Checkbox checked={installBypassWin11} onChange={(e) => setInstallBypassWin11(e.target.checked)}>
                                绕过 Win11 TPM/SecureBoot
                              </Checkbox>
                            </Space>
                          </Col>
                        </>
                      ) : effectiveIso?.os_family === "esxi" ? (
                        <>
                          <Col span={12}>
                            <Select
                              size="small"
                              style={{ width: "100%" }}
                              value={f.esxi.mgmt_vmnic}
                              onChange={(v) => onUpdateForm({ esxi: { ...f.esxi, mgmt_vmnic: v } })}
                              options={["vmnic0", "vmnic1", "vmnic2", "vmnic3"].map((v) => ({ value: v, label: `管理物理口: ${v}` }))}
                            />
                          </Col>
                          <Col span={24}>
                            <Space wrap size={10}>
                              <Checkbox
                                checked={installEsxiAllowLegacyCpu}
                                onChange={(e) => setInstallEsxiAllowLegacyCpu(e.target.checked)}
                              >
                                <Typography.Text strong>
                                  ESXi 8 允许旧型号 CPU (allowLegacyCPU=TRUE)
                                </Typography.Text>
                              </Checkbox>
                              <Checkbox
                                checked={installEnableTargetSsh}
                                onChange={(e) => setInstallEnableTargetSsh(e.target.checked)}
                              >
                                首启自动开启 ESXi TSM-SSH / Shell 并注入 root 公钥
                              </Checkbox>
                            </Space>
                          </Col>
                        </>
                      ) : (
                        <>
                          <Col span={4}>
                            <Select
                              size="small"
                              style={{ width: "100%" }}
                              value={installRootFs}
                              onChange={setInstallRootFs}
                              options={[
                                { value: "ext4", label: "ext4" },
                                { value: "xfs", label: "xfs" },
                              ]}
                            />
                          </Col>
                          <Col span={4}>
                            <InputNumber
                              size="small"
                              addonBefore="Swap"
                              min={0}
                              max={32768}
                              style={{ width: "100%" }}
                              value={installSwapMb}
                              onChange={(v) => setInstallSwapMb(Number(v ?? 2048))}
                            />
                          </Col>
                          <Col span={4}>
                            <InputNumber
                              size="small"
                              addonBefore="根%"
                              min={50}
                              max={100}
                              style={{ width: "100%" }}
                              value={installRootPct}
                              onChange={(v) => setInstallRootPct(Number(v ?? 100))}
                            />
                          </Col>
                          {installRootPct < 100 && (
                            <Col span={8}>
                              <Input
                                size="small"
                                addonBefore="数据盘挂载"
                                value={installDataMp}
                                onChange={(e) => setInstallDataMp(e.target.value)}
                              />
                            </Col>
                          )}
                        </>
                      )}

                      <Col span={24}>
                        <Space wrap size={10}>
                          <Space size={4}>
                            <span style={{ fontSize: 12 }}>持久化 VLAN:</span>
                            <InputNumber
                              size="small"
                              min={1}
                              max={4094}
                              placeholder="Untag"
                              style={{ width: 72 }}
                              value={installVlanId}
                              onChange={(v) => setInstallVlanId(v ? Number(v) : undefined)}
                            />
                          </Space>
                          {workspaceLaunched && (
                            <Checkbox
                              checked={installApplyInit}
                              onChange={(e) => setInstallApplyInit(e.target.checked)}
                            >
                              联动下方「步骤 ③」[{osFamilyLabel(activeOsFamily)}] 首启配置
                            </Checkbox>
                          )}
                          {(!effectiveIso?.os_family || effectiveIso.os_family === "linux") && (
                            <Checkbox
                              checked={installUseKexec}
                              onChange={(e) => setInstallUseKexec(e.target.checked)}
                            >
                              kexec 极速热切新内核
                            </Checkbox>
                          )}
                          <Checkbox
                            checked={installPreferTokenHttp}
                            onChange={(e) => setInstallPreferTokenHttp(e.target.checked)}
                          >
                            优先 Token-HTTP 传输（高速免瓶颈）
                          </Checkbox>
                          <Checkbox
                            checked={installAutoReboot}
                            onChange={(e) => setInstallAutoReboot(e.target.checked)}
                          >
                            完成后自动重启
                          </Checkbox>
                          <Button
                            size="small"
                            type="primary"
                            danger
                            icon={<RocketOutlined />}
                            loading={installingOs}
                            onClick={requestStartBareMetalInstall}
                          >
                            开始裸机安装系统
                          </Button>
                        </Space>
                      </Col>
                    </Row>
                  </Space>
                </Col>
              </Row>
            </Card>
          </Col>
        )}

        {/* 二元生命态工作台分发：Live 未选镜像 -> 待命提示 + 独立硬件磁盘工具；Live 已选镜像 -> 步骤 ③ 唯一首启配置源；运行态 -> 核心一页直达 + Day-2 懒加载折叠 */}
        {isLiveBoot && !workspaceLaunched ? (
          <>
            <Col span={24}>
              <Alert
                type="info"
                showIcon
                message="步骤 ③ 待命：请先在上方「步骤 ②」挂载目标系统 ISO 或选择 Linux Cloud Image (.qcow2/.raw/.xz)"
                description="程序会自动识别目标系统类型（Linux / Windows / VMware ESXi），并在此处展开合并后的唯一首启配置工作台（密码、主机名、静态 IP、SSH 公钥均在此单点配置）。挂载前，下方独立基础硬件磁盘分区、签名擦除与通用格式化工具可直接独立使用。"
              />
            </Col>
            {renderDiskCard(true)}
          </>
        ) : (
          <>
            {isLiveBoot && (
              <>
                <Col span={24}>
                  <Alert
                    type="success"
                    showIcon
                    style={{ padding: "5px 12px" }}
                    message={`步骤 ③ 唯一首启配置源已就绪（目标系统：${osFamilyLabel(activeOsFamily)} · ${effectiveIso?.distro_pretty_name || ""}）`}
                    description="请直接在下方表单配置新系统的初始管理员/root 密码（容器 1）、SSH 公钥（容器 2）、主机名与静态 IP/网关/DNS（容器 3/4），装机时将自动编译注入，无需重复填写！"
                  />
                </Col>
                {renderDiskCard(true)}
              </>
            )}
            {activeOsFamily === "windows" ? (
              <Col span={24}>
                <WindowsWorkspace
                  key={tab.id}
                  tabId={tab.id}
                  probe={probe}
                  isLiveInstallMode={isLiveBoot}
                  plan={f.win}
                  localKeys={localKeys}
                  localSshDir={localSshDir}
                  templateAppliedSeq={templateAppliedSeq}
                  onChange={(nextWin) => onUpdateForm({ win: nextWin })}
                  onRefreshProbe={onRefreshProbe}
                  onProbeUpdated={onProbeUpdated}
                  onStartRollbackGuard={onStartRollbackGuard}
                />
              </Col>
            ) : activeOsFamily === "esxi" ? (
              <Col span={24}>
                <EsxiWorkspace
                  key={tab.id}
                  tabId={tab.id}
                  probe={probe}
                  isLiveInstallMode={isLiveBoot}
                  plan={f.esxi}
                  localKeys={localKeys}
                  localSshDir={localSshDir}
                  templateAppliedSeq={templateAppliedSeq}
                  onChange={(nextEsxi) => onUpdateForm({ esxi: nextEsxi })}
                  onProbeUpdated={onProbeUpdated}
                  onStartRollbackGuard={onStartRollbackGuard}
                />
              </Col>
            ) : (
        <>
        {/* 容器 1：账号、密码与权限管理 */}
        <Col xs={24} xl={12}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <UserOutlined style={{ color: "#1677ff" }} />
                <span>1. 账号、密码与权限管理</span>
              </Space>
            }
            extra={
              <Space wrap size={4}>
                {realUsers.slice(0, 5).map((u) => (
                  <Tag
                    key={u.username}
                    color={u.is_current_login ? "processing" : u.is_sudoer ? "green" : "default"}
                    style={{ margin: 0, fontSize: 11 }}
                  >
                    {u.username}
                    {u.is_sudoer && u.uid !== 0 ? "(sudo)" : ""}
                  </Tag>
                ))}
              </Space>
            }
          >
            <div className="cluster-item-row">
              <Checkbox
                checked={f.checkCreateUser}
                onChange={(e) => onUpdateForm({ checkCreateUser: e.target.checked })}
              >
                <Typography.Text strong>创建新用户</Typography.Text>
              </Checkbox>
              <div className="cluster-sub-grid">
                <Row gutter={[8, 8]}>
                  <Col span={8}>
                    <Input
                      size="small"
                      placeholder="新用户名 (如 ops)"
                      value={f.createUsername}
                      onChange={(e) =>
                        onUpdateForm({
                          createUsername: e.target.value,
                          checkCreateUser: true,
                        })
                      }
                    />
                  </Col>
                  <Col span={10}>
                    <Space.Compact size="small" style={{ width: "100%" }}>
                      <Input.Password
                        placeholder="初始密码"
                        value={f.createPassword}
                        onChange={(e) =>
                          onUpdateForm({
                            createPassword: e.target.value,
                            checkCreateUser: true,
                          })
                        }
                      />
                      <Button
                        onClick={() => {
                          const p = randomStrongPassword();
                          onUpdateForm({ createPassword: p, checkCreateUser: true });
                          navigator.clipboard.writeText(p);
                          message.success("已生成强密码并复制");
                        }}
                      >
                        随机
                      </Button>
                    </Space.Compact>
                  </Col>
                  <Col span={6}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={f.createShell}
                      onChange={(v) => onUpdateForm({ createShell: v })}
                      options={[
                        { value: "/bin/bash", label: "/bin/bash" },
                        { value: "/bin/sh", label: "/bin/sh" },
                        { value: "/usr/sbin/nologin", label: "nologin" },
                      ]}
                    />
                  </Col>
                </Row>
                <Space wrap size={14} style={{ marginTop: 6 }}>
                  <Checkbox
                    checked={f.createHome}
                    onChange={(e) => onUpdateForm({ createHome: e.target.checked })}
                  >
                    建主目录
                  </Checkbox>
                  <Checkbox
                    checked={f.createGrantSudo}
                    onChange={(e) =>
                      onUpdateForm({ createGrantSudo: e.target.checked })
                    }
                  >
                    授予 sudo/wheel
                  </Checkbox>
                  {f.createGrantSudo && (
                    <Checkbox
                      checked={f.createNopasswdSudo}
                      onChange={(e) =>
                        onUpdateForm({ createNopasswdSudo: e.target.checked })
                      }
                    >
                      免密 sudo
                    </Checkbox>
                  )}
                </Space>
              </div>
            </div>

            <Divider style={{ margin: "10px 0" }} />

            <div className="cluster-item-row">
              <Checkbox
                checked={f.checkChangePwd}
                onChange={(e) => onUpdateForm({ checkChangePwd: e.target.checked })}
              >
                <Typography.Text strong>修改已有用户密码</Typography.Text>
              </Checkbox>
              <Row gutter={8} className="cluster-sub-grid">
                <Col span={9}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.changePwdUsername}
                    onChange={(v) =>
                      onUpdateForm({ changePwdUsername: v, checkChangePwd: true })
                    }
                    options={realUsers.map((u) => ({
                      value: u.username,
                      label: `${u.username} (UID ${u.uid})`,
                    }))}
                  />
                </Col>
                <Col span={15}>
                  <Space.Compact size="small" style={{ width: "100%" }}>
                    <Input.Password
                      placeholder="输入新密码"
                      value={f.changePwdNew}
                      onChange={(e) =>
                        onUpdateForm({
                          changePwdNew: e.target.value,
                          checkChangePwd: true,
                        })
                      }
                    />
                    <Button
                      onClick={() => {
                        const p = randomStrongPassword();
                        onUpdateForm({ changePwdNew: p, checkChangePwd: true });
                        navigator.clipboard.writeText(p);
                        message.success("已生成强密码并复制");
                      }}
                    >
                      随机
                    </Button>
                  </Space.Compact>
                </Col>
              </Row>
            </div>

            <Divider style={{ margin: "10px 0" }} />

            <div className="cluster-item-row">
              <Checkbox
                checked={f.checkModifyUser}
                onChange={(e) => onUpdateForm({ checkModifyUser: e.target.checked })}
              >
                <Typography.Text strong>修改 / 重命名已有用户</Typography.Text>
              </Checkbox>
              <div className="cluster-sub-grid">
                <Row gutter={8}>
                  <Col span={8}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      placeholder="选择原用户"
                      value={f.modifyOldUsername || undefined}
                      onChange={(v) =>
                        onUpdateForm({ modifyOldUsername: v, checkModifyUser: true })
                      }
                      options={realUsers
                        .filter((u) => u.uid !== 0 && !u.is_current_login)
                        .map((u) => ({
                          value: u.username,
                          label: u.username,
                        }))}
                    />
                  </Col>
                  <Col span={9}>
                    <Input
                      size="small"
                      placeholder="新用户名"
                      value={f.modifyNewUsername}
                      onChange={(e) =>
                        onUpdateForm({
                          modifyNewUsername: e.target.value,
                          checkModifyUser: true,
                        })
                      }
                    />
                  </Col>
                  <Col span={7}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={f.modifyShell}
                      onChange={(v) => onUpdateForm({ modifyShell: v })}
                      options={[
                        { value: "/bin/bash", label: "/bin/bash" },
                        { value: "/bin/sh", label: "/bin/sh" },
                        { value: "/usr/sbin/nologin", label: "nologin" },
                      ]}
                    />
                  </Col>
                </Row>
                <Space wrap size={12} style={{ marginTop: 6 }}>
                  <Checkbox
                    checked={f.modifyMoveHome}
                    onChange={(e) =>
                      onUpdateForm({ modifyMoveHome: e.target.checked })
                    }
                  >
                    迁移主目录
                  </Checkbox>
                  <Checkbox
                    checked={f.modifyRenameGroup}
                    onChange={(e) =>
                      onUpdateForm({ modifyRenameGroup: e.target.checked })
                    }
                  >
                    改同名组
                  </Checkbox>
                  <Checkbox
                    checked={f.modifyGrantSudo}
                    onChange={(e) =>
                      onUpdateForm({ modifyGrantSudo: e.target.checked })
                    }
                  >
                    sudo权限
                  </Checkbox>
                  {f.modifyGrantSudo && (
                    <Checkbox
                      checked={f.modifyNopasswdSudo}
                      onChange={(e) =>
                        onUpdateForm({ modifyNopasswdSudo: e.target.checked })
                      }
                    >
                      免密 sudo
                    </Checkbox>
                  )}
                </Space>
              </div>
            </div>

            <Divider style={{ margin: "10px 0" }} />

            <div className="cluster-item-row">
              <Checkbox
                checked={f.checkDeleteUser}
                onChange={(e) => onUpdateForm({ checkDeleteUser: e.target.checked })}
              >
                <Typography.Text strong type="danger">
                  删除指定用户
                </Typography.Text>
              </Checkbox>
              <Row gutter={8} align="middle" className="cluster-sub-grid">
                <Col span={12}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    placeholder="选择待删除账号 (已保护 root 与当前登录账号)"
                    value={f.deleteUsername || undefined}
                    onChange={(v) =>
                      onUpdateForm({ deleteUsername: v, checkDeleteUser: true })
                    }
                    options={realUsers
                      .filter((u) => u.uid !== 0 && !u.is_current_login)
                      .map((u) => ({
                        value: u.username,
                        label: `${u.username} (${u.home})`,
                      }))}
                  />
                </Col>
                <Col span={12}>
                  <Checkbox
                    checked={f.deleteRemoveHome}
                    onChange={(e) =>
                      onUpdateForm({ deleteRemoveHome: e.target.checked })
                    }
                  >
                    彻底清理主目录 (userdel -r)
                  </Checkbox>
                </Col>
              </Row>
            </div>
          </Card>
        </Col>

        {/* 容器 2：SSH 私钥免密与登录加固 */}
        <Col xs={24} xl={12}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <KeyOutlined style={{ color: "#1677ff" }} />
                <span>2. SSH 私钥免密与登录安全加固</span>
              </Space>
            }
            extra={
              <Space size={6}>
                <Tag color={probe.ssh_password_auth ? "orange" : "success"}>
                  密码登录: {probe.ssh_password_auth ? "允许" : "已关闭"}
                </Tag>
                {!probe.ssh_password_auth && (
                  <Popconfirm
                    title="确认立即恢复开启远端 SSH 密码登录吗？"
                    onConfirm={handleRestoreSshPwd}
                  >
                    <Button
                      size="small"
                      icon={<UnlockOutlined />}
                      loading={helperBusy}
                    >
                      立即恢复密码登录
                    </Button>
                  </Popconfirm>
                )}
              </Space>
            }
          >
            <div className="cluster-item-row">
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                }}
              >
                <Checkbox
                  checked={f.checkSshKey}
                  onChange={(e) => onUpdateForm({ checkSshKey: e.target.checked })}
                >
                  <Typography.Text strong>部署 SSH 私钥免密登录</Typography.Text>
                </Checkbox>
                <Checkbox
                  checked={f.sshAutoGenerateKey}
                  onChange={(e) =>
                    onUpdateForm({
                      sshAutoGenerateKey: e.target.checked,
                      checkSshKey: true,
                    })
                  }
                >
                  <Typography.Text strong style={{ color: "#1677ff" }}>
                    一键生成全新密钥对并配置免密登录
                  </Typography.Text>
                </Checkbox>
              </div>

              <div className="cluster-sub-grid">
                <Row gutter={[8, 8]}>
                  <Col span={8}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={f.sshTargetUsername}
                      onChange={(v) =>
                        onUpdateForm({ sshTargetUsername: v, checkSshKey: true })
                      }
                      options={realUsers.map((u) => ({
                        value: u.username,
                        label: `账号: ${u.username}`,
                      }))}
                    />
                  </Col>

                  {!f.sshAutoGenerateKey ? (
                    <>
                      <Col span={10}>
                        <Space.Compact size="small" style={{ width: "100%" }}>
                          <Select
                            style={{ width: "100%" }}
                            placeholder="优先选择本机私钥..."
                            value={f.sshPrivateKeyPath}
                            onChange={(v) =>
                              onUpdateForm({
                                sshPrivateKeyPath: v,
                                checkSshKey: true,
                              })
                            }
                            options={[
                              ...localKeys.map((k) => ({
                                value: k.path,
                                label: `${k.name} (${k.key_type})`,
                              })),
                              ...(f.sshPrivateKeyPath &&
                              !localKeys.some(
                                (k) => k.path === f.sshPrivateKeyPath
                              )
                                ? [
                                    {
                                      value: f.sshPrivateKeyPath,
                                      label: f.sshPrivateKeyPath,
                                    },
                                  ]
                                : []),
                            ]}
                          />
                          <Button
                            icon={<FolderOpenOutlined />}
                            onClick={async () => {
                              const p = await api.pickPrivateKeyFile(
                                localSshDir || undefined
                              );
                              if (p) {
                                onUpdateForm({
                                  sshPrivateKeyPath: p,
                                  sshAutoGenerateKey: false,
                                  checkSshKey: true,
                                });
                                onRefreshLocalKeys();
                              }
                            }}
                          />
                        </Space.Compact>
                      </Col>
                      <Col span={6}>
                        <Input.Password
                          size="small"
                          placeholder="私钥口令(可选)"
                          value={f.sshPassphrase}
                          onChange={(e) =>
                            onUpdateForm({ sshPassphrase: e.target.value })
                          }
                        />
                      </Col>
                    </>
                  ) : (
                    <>
                      <Col span={7}>
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          value={f.sshGenerateAlgorithm}
                          onChange={(v) =>
                            onUpdateForm({
                              sshGenerateAlgorithm: v,
                              sshGenerateKeyName:
                                v === "rsa"
                                  ? "id_rsa_linux_init"
                                  : "id_ed25519_linux_init",
                              checkSshKey: true,
                            })
                          }
                          options={[
                            { value: "ed25519", label: "Ed25519 (推荐)" },
                            { value: "rsa", label: "RSA 2048+" },
                          ]}
                        />
                      </Col>
                      <Col span={9}>
                        <Input
                          size="small"
                          placeholder="保存至 ~/.ssh/ 文件名"
                          value={f.sshGenerateKeyName}
                          onChange={(e) =>
                            onUpdateForm({ sshGenerateKeyName: e.target.value })
                          }
                        />
                      </Col>
                    </>
                  )}
                </Row>

                {!f.sshAutoGenerateKey && inspectKeyErr && (
                  <Alert
                    type="warning"
                    showIcon
                    message={inspectKeyErr}
                    style={{ marginTop: 6, padding: "2px 8px" }}
                  />
                )}
                {!f.sshAutoGenerateKey && inspectedKey && (
                  <div className="key-preview-strip">
                    <Tag color="success" style={{ margin: 0 }}>
                      {inspectedKey.algorithm}
                    </Tag>
                    <Typography.Text
                      type="secondary"
                      ellipsis
                      style={{ fontSize: 11.5, maxWidth: 290 }}
                    >
                      {inspectedKey.fingerprint_sha256}
                    </Typography.Text>
                    <Button
                      size="small"
                      type="link"
                      icon={<CopyOutlined />}
                      onClick={() => {
                        navigator.clipboard.writeText(
                          inspectedKey.public_key_openssh
                        );
                        message.success("推导公钥已复制");
                      }}
                    >
                      复制公钥
                    </Button>
                  </div>
                )}

                <Space wrap size={12} style={{ marginTop: 6 }}>
                  <Checkbox
                    checked={f.sshWriteLocalConfig}
                    onChange={(e) =>
                      onUpdateForm({ sshWriteLocalConfig: e.target.checked })
                    }
                  >
                    写入本机 ~/.ssh/config
                  </Checkbox>
                  <Checkbox
                    checked={f.sshOverwriteAuthKeys}
                    onChange={(e) =>
                      onUpdateForm({ sshOverwriteAuthKeys: e.target.checked })
                    }
                  >
                    覆盖远端旧 authorized_keys
                  </Checkbox>
                  <Checkbox
                    checked={f.sshUploadPrivateKeyToRemote}
                    onChange={(e) =>
                      onUpdateForm({
                        sshUploadPrivateKeyToRemote: e.target.checked,
                      })
                    }
                  >
                    同步上传私钥至远端 ~/.ssh/
                  </Checkbox>
                </Space>
              </div>
            </div>

            <Divider style={{ margin: "10px 0" }} />

            <Row gutter={12}>
              <Col span={13}>
                <Checkbox
                  checked={f.checkSshPasswordAuth}
                  onChange={(e) =>
                    onUpdateForm({ checkSshPasswordAuth: e.target.checked })
                  }
                >
                  <Typography.Text strong style={{ color: "#cf1322" }}>
                    变更 SSH 密码登录状态
                  </Typography.Text>
                </Checkbox>
                <div className="cluster-sub-grid">
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.passwordAuthAction}
                    onChange={(v) =>
                      onUpdateForm({
                        passwordAuthAction: v,
                        checkSshPasswordAuth: true,
                      })
                    }
                    options={[
                      {
                        value: "no",
                        label: "一键关闭密码登录 (仅私钥，独立连接自检通过后执行)",
                      },
                      {
                        value: "yes",
                        label: "重新开启允许 SSH 密码登录",
                      },
                    ]}
                  />
                </div>
              </Col>

              <Col span={11}>
                <Checkbox
                  checked={f.checkPermitRoot}
                  onChange={(e) =>
                    onUpdateForm({ checkPermitRoot: e.target.checked })
                  }
                >
                  <Typography.Text strong>Root 远程登录策略</Typography.Text>
                </Checkbox>
                <div className="cluster-sub-grid">
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.permitRootLogin}
                    onChange={(v) =>
                      onUpdateForm({
                        permitRootLogin: v,
                        checkPermitRoot: true,
                      })
                    }
                    options={[
                      {
                        value: "prohibit-password",
                        label: "仅允许 root 密钥登录 (推荐)",
                      },
                      { value: "yes", label: "允许 root 登录 (yes)" },
                      { value: "no", label: "完全禁止 root 登录 (no)" },
                    ]}
                  />
                </div>
              </Col>
            </Row>
          </Card>
        </Col>

        {/* 容器 3：软件源一键切换（多备选源） */}
        <Col xs={24} xl={12}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <CloudSyncOutlined style={{ color: "#1677ff" }} />
                <span>3. 一键换源（多备选源 + 远端测速 + 架构/EOL自适应）</span>
              </Space>
            }
            extra={
              <Space size={6}>
                <Button
                  size="small"
                  icon={<DashboardOutlined />}
                  loading={testingSpeed}
                  onClick={handleSpeedTest}
                >
                  远端测速
                </Button>
                <Popconfirm
                  title="确认恢复到修改前的初始软件源备份吗？"
                  onConfirm={handleRestoreMirror}
                >
                  <Button
                    size="small"
                    icon={<RollbackOutlined />}
                    loading={helperBusy}
                  >
                    还原备份
                  </Button>
                </Popconfirm>
              </Space>
            }
          >
            <div style={{ marginBottom: 8, fontSize: 12, color: "#475569" }}>
              当前源：<Typography.Text code>{probe.current_mirror_summary}</Typography.Text>
              {isArmUbuntu && <Tag color="purple" style={{ marginLeft: 6 }}>ubuntu-ports</Tag>}
              {probe.is_jetson && <Tag color="lime">保留 Jetson BSP 源</Tag>}
              {probe.distro_family === "debian" &&
                ["8", "9", "10"].some((v) => probe.version_id.startsWith(v)) && (
                  <Tag color="gold">自动切换 debian-archive</Tag>
                )}
            </div>

            <div className="cluster-item-row">
              <Checkbox
                checked={f.checkMirror}
                onChange={(e) => onUpdateForm({ checkMirror: e.target.checked })}
              >
                <Typography.Text strong>切换软件镜像源并刷新索引</Typography.Text>
              </Checkbox>
              <div className="cluster-sub-grid">
                <Select
                  style={{ width: "100%" }}
                  value={f.mirrorId}
                  onChange={(v) => onUpdateForm({ mirrorId: v, checkMirror: true })}
                  options={mirrors.map((m) => {
                    const lat = latencies[m.id];
                    const latTag = lat
                      ? lat.reachable
                        ? ` [${lat.latency_ms}ms]`
                        : ` [${lat.detail}]`
                      : "";
                    return {
                      value: m.id,
                      label: `${m.name}${latTag}`,
                    };
                  })}
                />

                {f.mirrorId === "custom" && (
                  <Input
                    size="small"
                    style={{ marginTop: 8 }}
                    addonBefore="自定义根 URL"
                    placeholder="http://192.168.1.10:8081/repository"
                    value={f.mirrorCustomUrl}
                    onChange={(e) =>
                      onUpdateForm({
                        mirrorCustomUrl: e.target.value,
                        checkMirror: true,
                      })
                    }
                  />
                )}

                <Space wrap size={14} style={{ marginTop: 8 }}>
                  <Checkbox
                    checked={f.mirrorUseHttps}
                    disabled={f.mirrorId === "custom" || f.mirrorId === "official"}
                    onChange={(e) =>
                      onUpdateForm({ mirrorUseHttps: e.target.checked })
                    }
                  >
                    HTTPS 协议
                  </Checkbox>
                  {probe.distro_family === "rhel" && (
                    <Checkbox
                      checked={f.mirrorConfigureEpel}
                      onChange={(e) =>
                        onUpdateForm({ mirrorConfigureEpel: e.target.checked })
                      }
                    >
                      加速 EPEL 源
                    </Checkbox>
                  )}
                  <Checkbox
                    checked={f.mirrorRefreshCache}
                    onChange={(e) =>
                      onUpdateForm({ mirrorRefreshCache: e.target.checked })
                    }
                  >
                    刷新缓存索引
                  </Checkbox>
                </Space>
              </div>
            </div>
          </Card>
        </Col>

        {/* 容器 4：网络 IP、主机名与 mDNS */}
        <Col xs={24} xl={12}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <GlobalOutlined style={{ color: "#1677ff" }} />
                <span>4. 修改 IP、配置主机名与 mDNS (.local)</span>
              </Space>
            }
            extra={
              <Space size={6}>
                <Tag color="purple">{probe.network_manager.toUpperCase()}</Tag>
                <Button
                  size="small"
                  icon={<RadarChartOutlined />}
                  loading={testingMdns}
                  onClick={handleVerifyMdns}
                >
                  测试 .local 解析
                </Button>
              </Space>
            }
          >
            <Row gutter={10}>
              <Col span={12}>
                <Checkbox
                  checked={f.checkHostname}
                  onChange={(e) => onUpdateForm({ checkHostname: e.target.checked })}
                >
                  <Typography.Text strong>配置主机名 (Hostname)</Typography.Text>
                </Checkbox>
                <div className="cluster-sub-grid">
                  <Input
                    size="small"
                    placeholder="例如 arm-node-01"
                    value={f.newHostname}
                    onChange={(e) =>
                      onUpdateForm({
                        newHostname: e.target.value,
                        checkHostname: true,
                      })
                    }
                  />
                  <Space direction="vertical" size={4} style={{ marginTop: 6, width: "100%" }}>
                    <Checkbox
                      checked={f.updateHostsFile}
                      onChange={(e) =>
                        onUpdateForm({ updateHostsFile: e.target.checked })
                      }
                    >
                      同步更新 /etc/hosts
                    </Checkbox>
                    <Tooltip title="写入网管组件的 DHCP Option 12 主机名配置，并在不断开当前 SSH 连接的前提下触发 DHCP 平滑续租，使路由器后台立即刷新设备名称">
                      <Checkbox
                        checked={f.syncDhcpHostname}
                        onChange={(e) =>
                          onUpdateForm({ syncDhcpHostname: e.target.checked })
                        }
                      >
                        同步刷新路由器 DHCP 主机名 (Option 12)
                      </Checkbox>
                    </Tooltip>
                    {f.checkHostname && f.syncDhcpHostname && isEffectiveStaticIp && (
                      <Typography.Text
                        type="warning"
                        style={{ fontSize: 11, lineHeight: 1.35 }}
                      >
                        提示：主网卡当前为静态 IP，不会向路由器发送 DHCP 续租请求；路由器 DHCP 列表仅展示动态 IP 主机。
                      </Typography.Text>
                    )}
                  </Space>
                </div>
              </Col>

              <Col span={12}>
                <Checkbox
                  checked={f.checkMdns}
                  onChange={(e) => onUpdateForm({ checkMdns: e.target.checked })}
                >
                  <Typography.Text strong>配置 mDNS 局域网广播</Typography.Text>
                </Checkbox>
                <div className="cluster-sub-grid">
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.mdnsEnable ? "enable" : "disable"}
                    onChange={(v) =>
                      onUpdateForm({
                        mdnsEnable: v === "enable",
                        checkMdns: true,
                      })
                    }
                    options={[
                      { value: "enable", label: "安装并启用 Avahi / umdns (.local)" },
                      { value: "disable", label: "停用 mDNS 服务" },
                    ]}
                  />
                  {f.mdnsEnable && (
                    <Space wrap size={10} style={{ marginTop: 6 }}>
                      <Checkbox
                        checked={f.mdnsPublishSsh}
                        onChange={(e) =>
                          onUpdateForm({ mdnsPublishSsh: e.target.checked })
                        }
                      >
                        广播 SSH
                      </Checkbox>
                      <Checkbox
                        checked={f.mdnsOpenFirewall}
                        onChange={(e) =>
                          onUpdateForm({ mdnsOpenFirewall: e.target.checked })
                        }
                      >
                        放行 5353/udp
                      </Checkbox>
                    </Space>
                  )}
                </div>
              </Col>
            </Row>

            <Divider style={{ margin: "10px 0" }} />

            <div className="cluster-item-row">
              <Checkbox
                checked={f.checkIpConfig}
                onChange={(e) => onUpdateForm({ checkIpConfig: e.target.checked })}
              >
                <Typography.Text strong>修改网卡 IP（最后异步执行，切静态 IP 后自动重连）</Typography.Text>
              </Checkbox>
              <div className="cluster-sub-grid">
                <Row gutter={[8, 8]}>
                  <Col span={7}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={f.ipNicName}
                      onChange={handleNicSelect}
                      options={[
                        { value: "auto", label: "自动选择主网卡" },
                        ...probe.nics.map((n) => ({
                          value: n.name,
                          label: `${n.name} (${n.ipv4_cidr || "无IP"})`,
                        })),
                      ]}
                    />
                  </Col>
                  <Col span={5}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={f.ipMode}
                      onChange={(v) =>
                        onUpdateForm({ ipMode: v, checkIpConfig: true })
                      }
                      options={[
                        { value: "static", label: "静态固定 IP" },
                        { value: "dhcp", label: "DHCP 自动获取" },
                      ]}
                    />
                  </Col>
                  <Col span={4}>
                    <Tooltip title="可选 802.1Q VLAN Tag (1~4094)，留空表示 Untagged 原生端口">
                      <InputNumber
                        size="small"
                        style={{ width: "100%" }}
                        min={1}
                        max={4094}
                        placeholder="VLAN"
                        value={f.ipVlanId}
                        onChange={(v) =>
                          onUpdateForm({
                            ipVlanId: v ? Number(v) : undefined,
                            checkIpConfig: true,
                          })
                        }
                      />
                    </Tooltip>
                  </Col>
                  {f.ipMode === "static" && (
                    <Col span={8}>
                      <Input
                        size="small"
                        placeholder="IP/掩码 如 192.168.1.88/24"
                        value={f.ipCidr}
                        onChange={(e) =>
                          onUpdateForm({ ipCidr: e.target.value, checkIpConfig: true })
                        }
                      />
                    </Col>
                  )}
                </Row>
                {probe.discovered_vlans && probe.discovered_vlans.some((v) => v.vlan_id) && (
                  <Space wrap size={4} style={{ marginTop: 6 }}>
                    <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                      已探测 VLAN:
                    </Typography.Text>
                    {probe.discovered_vlans
                      .filter((v) => v.vlan_id)
                      .map((v) => (
                        <Tag
                          key={v.interface_name}
                          color={f.ipVlanId === v.vlan_id ? "purple" : "default"}
                          style={{ cursor: "pointer", margin: 0, fontSize: 11 }}
                          onClick={() =>
                            onUpdateForm({
                              ipVlanId: v.vlan_id,
                              ipNicName: v.nic,
                              checkIpConfig: true,
                            })
                          }
                        >
                          VLAN {v.vlan_id} ({v.assigned_cidr || "DHCP"})
                        </Tag>
                      ))}
                  </Space>
                )}

                {f.ipMode === "static" && (
                  <Row gutter={8} style={{ marginTop: 8 }}>
                    <Col span={9}>
                      <Input
                        size="small"
                        addonBefore="网关"
                        placeholder="192.168.1.1"
                        value={f.ipGateway}
                        onChange={(e) =>
                          onUpdateForm({
                            ipGateway: e.target.value,
                            checkIpConfig: true,
                          })
                        }
                      />
                    </Col>
                    <Col span={15}>
                      <Input
                        size="small"
                        addonBefore="DNS"
                        placeholder="223.5.5.5, 119.29.29.29"
                        value={f.ipDnsText}
                        onChange={(e) =>
                          onUpdateForm({
                            ipDnsText: e.target.value,
                            checkIpConfig: true,
                          })
                        }
                        suffix={
                          <Button
                            type="link"
                            size="small"
                            style={{ padding: 0, height: "auto", fontSize: 11 }}
                            onClick={() =>
                              onUpdateForm({
                                ipDnsText: "223.5.5.5, 119.29.29.29",
                              })
                            }
                          >
                            国内DNS
                          </Button>
                        }
                      />
                    </Col>
                  </Row>
                )}

                {!isLiveBoot && (
                  <div style={{ marginTop: 8, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                      60s 死人开关自动回滚倒计时（防改 IP 失联，0=关闭）：
                    </Typography.Text>
                    <InputNumber
                      size="small"
                      min={0}
                      max={600}
                      addonAfter="s"
                      style={{ width: 92 }}
                      value={f.ipRollbackTimeoutSecs}
                      onChange={(v) =>
                        onUpdateForm({ ipRollbackTimeoutSecs: Number(v ?? 60) })
                      }
                    />
                  </div>
                )}
              </div>
            </div>
          </Card>
        </Col>

        {/* 容器 5：克隆部署去重与 ARM SoC 专项 */}
        <Col xs={24} xl={12}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <SafetyCertificateOutlined style={{ color: "#1677ff" }} />
                <span>5. 克隆部署去重与 ARM SoC 专项优化</span>
              </Space>
            }
            extra={
              <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                machine-id: {probe.machine_id.slice(0, 10)}...
              </Typography.Text>
            }
          >
            <Space direction="vertical" size={8} style={{ width: "100%" }}>
              <Checkbox
                checked={f.checkResetMachineId}
                onChange={(e) =>
                  onUpdateForm({ checkResetMachineId: e.target.checked })
                }
              >
                <Typography.Text strong>重置 /etc/machine-id & dbus 唯一标识</Typography.Text>{" "}
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  (防止克隆机/烧录卡机 DHCP 拿到相同 IP)
                </Typography.Text>
              </Checkbox>

              <Checkbox
                checked={f.checkRegenSshHostKeys}
                onChange={(e) =>
                  onUpdateForm({ checkRegenSshHostKeys: e.target.checked })
                }
              >
                <Typography.Text strong>重新生成 SSH 服务端主机密钥 (Host Keys)</Typography.Text>{" "}
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  (兼容 OpenSSH 与 Dropbear)
                </Typography.Text>
              </Checkbox>

              <Checkbox
                checked={f.checkCleanCloneLogs}
                onChange={(e) =>
                  onUpdateForm({ checkCleanCloneLogs: e.target.checked })
                }
              >
                <Typography.Text strong>清理模板残留网卡 udev 规则、历史命令与旧日志</Typography.Text>
              </Checkbox>

              <Checkbox
                checked={f.checkExpandRootfs}
                onChange={(e) =>
                  onUpdateForm({ checkExpandRootfs: e.target.checked })
                }
              >
                <Typography.Text strong>自动扩容根分区至 SD/eMMC 全盘剩余容量</Typography.Text>{" "}
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  (当前根介质: {probe.root_disk_type})
                </Typography.Text>
              </Checkbox>

              <Checkbox
                checked={f.checkLimitJournal}
                onChange={(e) =>
                  onUpdateForm({ checkLimitJournal: e.target.checked })
                }
              >
                <Typography.Text strong>限制系统日志上限 64MB (保护 SD/eMMC 闪存寿命)</Typography.Text>
              </Checkbox>

              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <Checkbox
                  checked={f.checkCpuGovernor}
                  onChange={(e) =>
                    onUpdateForm({ checkCpuGovernor: e.target.checked })
                  }
                >
                  <Typography.Text strong>ARM SoC CPU 调频策略</Typography.Text>
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: 230 }}
                  value={f.cpuGovernor}
                  onChange={(v) =>
                    onUpdateForm({ cpuGovernor: v, checkCpuGovernor: true })
                  }
                  options={[
                    { value: "performance", label: "Performance (高性能锁定最高主频)" },
                    { value: "schedutil", label: "Schedutil (内核调度动态均衡)" },
                    { value: "ondemand", label: "Ondemand (按需升降频)" },
                  ]}
                />
              </div>
            </Space>
          </Card>
        </Col>

        {/* 容器 6：系统常见基础环境、安全策略与后置脚本 */}
        <Col xs={24} xl={12}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <ToolOutlined style={{ color: "#1677ff" }} />
                <span>6. 系统常见基础环境、安全策略与自定义脚本</span>
              </Space>
            }
          >
            <Space direction="vertical" size={9} style={{ width: "100%" }}>
              <Row gutter={8} align="middle">
                <Col span={12}>
                  <Checkbox
                    checked={f.checkTimezoneNtp}
                    onChange={(e) =>
                      onUpdateForm({ checkTimezoneNtp: e.target.checked })
                    }
                  >
                    <Typography.Text strong>时区与 NTP 校时</Typography.Text>
                  </Checkbox>
                </Col>
              </Row>
              <Row gutter={8} align="middle" className="cluster-sub-grid">
                <Col span={8}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.timezone}
                    onChange={(v) =>
                      onUpdateForm({ timezone: v, checkTimezoneNtp: true })
                    }
                    options={[
                      { value: "Asia/Shanghai", label: "Asia/Shanghai" },
                      { value: "UTC", label: "UTC" },
                      { value: "Asia/Hong_Kong", label: "Asia/Hong_Kong" },
                      { value: "Asia/Tokyo", label: "Asia/Tokyo" },
                    ]}
                  />
                </Col>
                <Col span={5}>
                  <Checkbox
                    checked={f.enableNtp}
                    onChange={(e) =>
                      onUpdateForm({
                        enableNtp: e.target.checked,
                        checkTimezoneNtp: true,
                      })
                    }
                  >
                    NTP
                  </Checkbox>
                </Col>
                <Col span={11}>
                  <Input
                    size="small"
                    disabled={!f.enableNtp}
                    value={f.ntpServer}
                    onChange={(e) =>
                      onUpdateForm({
                        ntpServer: e.target.value,
                        checkTimezoneNtp: true,
                      })
                    }
                    placeholder="ntp.aliyun.com"
                  />
                </Col>
              </Row>

              <Row gutter={8} align="middle">
                <Col span={7}>
                  <Checkbox
                    checked={f.checkSelinux}
                    onChange={(e) =>
                      onUpdateForm({ checkSelinux: e.target.checked })
                    }
                  >
                    <Typography.Text strong>
                      SELinux ({probe.selinux_mode})
                    </Typography.Text>
                  </Checkbox>
                </Col>
                <Col span={5}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.selinuxTarget}
                    onChange={(v) =>
                      onUpdateForm({ selinuxTarget: v, checkSelinux: true })
                    }
                    options={[
                      { value: "permissive", label: "Permissive" },
                      { value: "disabled", label: "Disabled" },
                    ]}
                  />
                </Col>
                <Col span={5}>
                  <Checkbox
                    checked={f.checkSwap}
                    onChange={(e) => onUpdateForm({ checkSwap: e.target.checked })}
                  >
                    <Typography.Text strong>Swap ({probe.swap_total_mb}M)</Typography.Text>
                  </Checkbox>
                </Col>
                <Col span={7}>
                  <Space.Compact size="small" style={{ width: "100%" }}>
                    <Select
                      style={{ width: f.swapAction === "create" ? "58%" : "100%" }}
                      value={f.swapAction}
                      onChange={(v) =>
                        onUpdateForm({ swapAction: v, checkSwap: true })
                      }
                      options={[
                        { value: "create", label: "建swap" },
                        { value: "disable", label: "关swap" },
                      ]}
                    />
                    {f.swapAction === "create" && (
                      <InputNumber
                        style={{ width: "42%" }}
                        min={256}
                        max={65536}
                        step={512}
                        value={f.swapSizeMb}
                        onChange={(v) =>
                          onUpdateForm({
                            swapSizeMb: Number(v || 2048),
                            checkSwap: true,
                          })
                        }
                      />
                    )}
                  </Space.Compact>
                </Col>
              </Row>

              <div>
                <Checkbox
                  checked={f.checkKernelSleep}
                  onChange={(e) =>
                    onUpdateForm({ checkKernelSleep: e.target.checked })
                  }
                >
                  <Typography.Text strong>系统内核与电源防掉线调优</Typography.Text>
                </Checkbox>
                <div className="cluster-sub-grid">
                  <Space wrap size={12}>
                    <Checkbox
                      checked={f.optimizeLimitsNofile}
                      onChange={(e) =>
                        onUpdateForm({
                          optimizeLimitsNofile: e.target.checked,
                          checkKernelSleep: true,
                        })
                      }
                    >
                      句柄 65535
                    </Checkbox>
                    <Checkbox
                      checked={f.disableSleepSuspend}
                      onChange={(e) =>
                        onUpdateForm({
                          disableSleepSuspend: e.target.checked,
                          checkKernelSleep: true,
                        })
                      }
                    >
                      禁止休眠/合盖挂起
                    </Checkbox>
                    <Checkbox
                      checked={f.enableBbr}
                      onChange={(e) =>
                        onUpdateForm({
                          enableBbr: e.target.checked,
                          checkKernelSleep: true,
                        })
                      }
                    >
                      TCP BBR
                    </Checkbox>
                    <Checkbox
                      checked={f.enableIpv4Forward}
                      onChange={(e) =>
                        onUpdateForm({
                          enableIpv4Forward: e.target.checked,
                          checkKernelSleep: true,
                        })
                      }
                    >
                      IPv4 转发
                    </Checkbox>
                  </Space>
                </div>
              </div>

              <div>
                <Checkbox
                  checked={f.checkCustomScript}
                  onChange={(e) =>
                    onUpdateForm({ checkCustomScript: e.target.checked })
                  }
                >
                  <Typography.Text strong>自定义后置 Shell 脚本</Typography.Text>
                </Checkbox>
                <Input.TextArea
                  rows={2}
                  style={{
                    marginTop: 4,
                    fontFamily: "Cascadia Mono, Consolas, monospace",
                    fontSize: 12,
                  }}
                  placeholder="# 可选：在所有系统配置完成后执行的自定义 Bash 脚本"
                  value={f.customPostScript}
                  onChange={(e) =>
                    onUpdateForm({
                      customPostScript: e.target.value,
                      checkCustomScript: !!e.target.value.trim(),
                    })
                  }
                />
              </div>
            </Space>
          </Card>
        </Col>

        {/* 容器 7：软件包管理（重型 Day-2 默认折叠单行摘要条，展开按需懒加载 + 300ms 防抖 + >=500 截断） */}
        <Col xs={24}>
          <Card
            size="small"
            className={`cluster-card day2-summary-card ${!openPkgCard ? "day2-collapsed-body" : ""} ${
              f.checkPackages ? "day2-card-active" : ""
            }`}
            title={
              <div className="day2-card-title-trigger" onClick={() => setOpenPkgCard((v) => !v)}>
                {openPkgCard ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
                <AppstoreOutlined style={{ color: "#1677ff" }} />
                <span>7. 软件包管理（安装与卸载 · 最后一列红框勾选卸载）</span>
                <Tag color={f.checkPackages ? "success" : "default"} style={{ margin: 0, fontSize: 11 }}>
                  {f.checkPackages ? "已纳入执行" : "未启用"}
                </Tag>
                <Tag color="cyan" style={{ margin: 0, fontSize: 11 }}>包管理器: {probe.pkg_manager || "apt"}</Tag>
                {probe.installed_pkg_count ? (
                  <Tag style={{ margin: 0, fontSize: 11 }}>系统已装: {probe.installed_pkg_count}</Tag>
                ) : null}
                {f.checkPackages ? (
                  <>
                    <Tag color={f.packages.length > 0 ? "green" : "default"} style={{ margin: 0, fontSize: 11 }}>
                      待安装: {f.packages.length}
                    </Tag>
                    <Tag color={f.removePackages.length > 0 ? "error" : "default"} style={{ margin: 0, fontSize: 11 }}>
                      待卸载: {f.removePackages.length}
                    </Tag>
                  </>
                ) : (
                  <Tag style={{ margin: 0, fontSize: 11 }}>
                    默认推荐包: {f.packages.length}
                  </Tag>
                )}
              </div>
            }
            extra={
              <Space wrap size={6}>
                {openPkgCard && (
                  <Button
                    size="small"
                    icon={<ReloadOutlined />}
                    loading={loadingRemotePkgs}
                    onClick={handleLoadRemotePkgs}
                  >
                    读取远端已安装包列表
                  </Button>
                )}
                <Button size="small" type="link" onClick={() => setOpenPkgCard((v) => !v)}>
                  {openPkgCard ? "折叠" : "展开配置"}
                </Button>
              </Space>
            }
          >
            {openPkgCard && (
            <>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 8,
                marginBottom: 8,
              }}
            >
              <Space wrap size={8}>
                <Checkbox
                  checked={f.checkPackages}
                  onChange={(e) =>
                    onUpdateForm({ checkPackages: e.target.checked })
                  }
                >
                  <Typography.Text strong>启用本模块安装/卸载变更</Typography.Text>
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: 145 }}
                  value={pkgFilter}
                  onChange={(v) => setPkgFilter(v)}
                  options={[
                    { value: "all", label: "全部软件清单" },
                    { value: "ops", label: "推荐运维工具" },
                    { value: "bloat", label: "常见预装/冲突组件" },
                    { value: "installed", label: "远端已安装" },
                    { value: "selected", label: "仅看已勾选变更" },
                  ]}
                />
                <Input
                  size="small"
                  allowClear
                  style={{ width: 170 }}
                  placeholder="搜索包名或说明..."
                  value={pkgSearch}
                  onChange={(e) => setPkgSearch(e.target.value)}
                />
                <Space.Compact size="small">
                  <Input
                    style={{ width: 155 }}
                    placeholder="添加自定义包名..."
                    value={customPkgInput}
                    onChange={(e) => setCustomPkgInput(e.target.value)}
                    onPressEnter={handleAddCustomPkg}
                  />
                  <Button icon={<PlusOutlined />} onClick={handleAddCustomPkg}>
                    添加
                  </Button>
                </Space.Compact>
              </Space>

              <Space wrap size={8}>
                <Checkbox
                  checked={f.purgePackageConfigs}
                  onChange={(e) =>
                    onUpdateForm({ purgePackageConfigs: e.target.checked })
                  }
                >
                  卸载时清理残留配置 (purge / autoremove)
                </Checkbox>
                <Button
                  size="small"
                  onClick={() =>
                    onUpdateForm({
                      packages: [],
                      removePackages: [],
                      checkPackages: false,
                    })
                  }
                >
                  清空所选
                </Button>
              </Space>
            </div>

            <div
              style={{
                border: "1px solid #e2e8f0",
                borderRadius: 6,
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "180px 1fr 135px 86px 96px",
                  background: "#f8fafc",
                  borderBottom: "1px solid #e2e8f0",
                  padding: "6px 10px",
                  fontSize: 12,
                  fontWeight: 600,
                  color: "#475569",
                }}
              >
                <div>软件包名 (当前源)</div>
                <div>用途与说明</div>
                <div>远端安装状态</div>
                <div style={{ textAlign: "center" }}>安装</div>
                <div style={{ textAlign: "center", color: "#cf1322" }}>
                  卸载 (危险)
                </div>
              </div>
              <div style={{ maxHeight: 245, overflowY: "auto" }}>
                {pkgListTruncated && (
                  <Alert
                    type="info"
                    showIcon
                    style={{ margin: 6, padding: "4px 10px", fontSize: 11.5 }}
                    message={`共匹配 ${packageRows.length} 个软件包，已截断仅渲染前 ${MAX_RENDERED_PKGS} 项以保证界面流畅，请输入更精确的关键字搜索。`}
                  />
                )}
                {visiblePackageRows.length === 0 ? (
                  <div style={{ padding: 12, fontSize: 12, color: "#64748b" }}>
                    未匹配到软件包，可输入包名点击“添加”或“读取远端已安装包列表”。
                  </div>
                ) : (
                  visiblePackageRows.map((row) => {
                    const isInstChecked = f.packages.includes(row.canonical);
                    const isRemChecked = f.removePackages.includes(row.canonical);
                    return (
                      <div
                        key={row.key}
                        className={
                          isRemChecked
                            ? "pkg-row-removing"
                            : isInstChecked
                              ? "pkg-row-installing"
                              : undefined
                        }
                        style={{
                          display: "grid",
                          gridTemplateColumns: "180px 1fr 135px 86px 96px",
                          alignItems: "center",
                          padding: "5px 10px",
                          borderBottom: "1px dashed #e2e8f0",
                          fontSize: 12,
                        }}
                      >
                        <div style={{ minWidth: 0, paddingRight: 6 }}>
                          <Typography.Text strong ellipsis>
                            {row.displayName}
                          </Typography.Text>
                          {row.displayName !== row.canonical && (
                            <Typography.Text
                              type="secondary"
                              style={{ fontSize: 11, marginLeft: 4 }}
                            >
                              ({row.canonical})
                            </Typography.Text>
                          )}
                        </div>
                        <div style={{ color: "#475569", paddingRight: 8 }}>
                          {row.category === "bloat" && (
                            <Tag
                              color="warning"
                              style={{ marginRight: 6, fontSize: 10.5 }}
                            >
                              常卸载组件
                            </Tag>
                          )}
                          {row.desc}
                        </div>
                        <div>
                          {row.installed ? (
                            <Tag color="success" style={{ margin: 0, fontSize: 11 }}>
                              已安装{row.version ? ` ${row.version.slice(0, 12)}` : ""}
                            </Tag>
                          ) : (
                            <Tag style={{ margin: 0, fontSize: 11 }}>未安装</Tag>
                          )}
                        </div>
                        <div style={{ textAlign: "center" }}>
                          <Checkbox
                            checked={isInstChecked}
                            onChange={(e) =>
                              setPkgAction(
                                row.canonical,
                                e.target.checked ? "install" : "none"
                              )
                            }
                          >
                            安装
                          </Checkbox>
                        </div>
                        <div style={{ textAlign: "center" }}>
                          <Checkbox
                            className="pkg-uninstall-checkbox"
                            checked={isRemChecked}
                            onChange={(e) =>
                              setPkgAction(
                                row.canonical,
                                e.target.checked ? "remove" : "none"
                              )
                            }
                          >
                            <span
                              style={{
                                color: "#cf1322",
                                fontWeight: isRemChecked ? 700 : 500,
                              }}
                            >
                              卸载
                            </span>
                          </Checkbox>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
            </>
            )}
          </Card>
        </Col>

        {/* 容器 8：防火墙管理工具（重型 Day-2 默认折叠单行摘要条，展开懒加载 + 60s 死人开关） */}
        <Col xs={24}>
          <Card
            size="small"
            className={`cluster-card day2-summary-card ${!openFwCard ? "day2-collapsed-body" : ""} ${
              f.checkFirewallMgmt ? "day2-card-active" : ""
            }`}
            title={
              <div className="day2-card-title-trigger" onClick={() => setOpenFwCard((v) => !v)}>
                {openFwCard ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
                <SafetyCertificateOutlined style={{ color: "#1677ff" }} />
                <span>8. 防火墙管理工具（已预读远端规则 · 监听端口联动 · 60s 死人开关回滚）</span>
                <Tag color={f.checkFirewallMgmt ? "success" : "default"} style={{ margin: 0, fontSize: 11 }}>
                  {f.checkFirewallMgmt ? "已纳入执行" : "未启用"}
                </Tag>
                <Tag color={fwBackend === "none" ? "default" : "geekblue"} style={{ margin: 0, fontSize: 11 }}>
                  引擎: {fwBackend}
                </Tag>
                <Tag color={fwInfo?.active ?? probe.firewall_active ? "success" : "warning"} style={{ margin: 0, fontSize: 11 }}>
                  {fwInfo?.active ?? probe.firewall_active ? "运行中" : "未启用"}
                </Tag>
                <Tag style={{ margin: 0, fontSize: 11 }}>规则: {fwRules.length} 条</Tag>
                {(f.fwAddRules.length > 0 || f.fwRemoveRuleIds.length > 0) && (
                  <Tag color={f.checkFirewallMgmt ? "blue" : "default"} style={{ margin: 0, fontSize: 11 }}>
                    +{f.fwAddRules.length} / -{f.fwRemoveRuleIds.length}
                  </Tag>
                )}
              </div>
            }
            extra={
              <Space wrap size={6}>
                {openFwCard && (
                  <>
                    {fwInfo?.default_incoming ? (
                      <Tag color={fwInfo.default_incoming === "allow" ? "gold" : "blue"} style={{ margin: 0 }}>
                        默认入站: {fwInfo.default_incoming.toUpperCase()}
                      </Tag>
                    ) : null}
                    {fwInfo?.default_zone ? (
                      <Tag color="cyan" style={{ margin: 0 }}>Zone: {fwInfo.default_zone}</Tag>
                    ) : null}
                    <Button
                      size="small"
                      icon={<ReloadOutlined />}
                      loading={fwRefreshing}
                      onClick={handleRefreshFirewall}
                    >
                      重读防火墙配置
                    </Button>
                    <Popconfirm
                      title={`确认立即对当前主机 (${probe.connected_host}) 应用防火墙变更吗？`}
                      description={`内置 SSH 防锁死保护 (${probe.ssh_port}/tcp)${f.fwRollbackTimeoutSecs > 0 ? ` + ${f.fwRollbackTimeoutSecs}s 死人开关自动回滚` : ""}。`}
                      onConfirm={handleApplyFirewallNow}
                    >
                      <Button
                        size="small"
                        type="primary"
                        icon={<PlayCircleOutlined />}
                        loading={fwApplying}
                        disabled={
                          f.fwServiceAction === "keep" &&
                          f.fwDefaultIncoming === "keep" &&
                          f.fwDefaultOutgoing === "keep" &&
                          f.fwAddRules.length === 0 &&
                          f.fwRemoveRuleIds.length === 0
                        }
                      >
                        立即应用防火墙变更
                      </Button>
                    </Popconfirm>
                  </>
                )}
                <Button size="small" type="link" onClick={() => setOpenFwCard((v) => !v)}>
                  {openFwCard ? "折叠" : "展开配置"}
                </Button>
              </Space>
            }
          >
            {openFwCard && (
            <Row gutter={16}>
              {/* 左侧：状态策略 + 监听端口联动 + 快捷/自定义规则新增 */}
              <Col xs={24} lg={11}>
                <Space direction="vertical" size={8} style={{ width: "100%" }}>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      flexWrap: "wrap",
                      gap: 8,
                    }}
                  >
                    <Checkbox
                      checked={f.checkFirewallMgmt}
                      onChange={(e) =>
                        onUpdateForm({ checkFirewallMgmt: e.target.checked })
                      }
                    >
                      <Typography.Text strong>
                        纳入一键初始化计划执行
                      </Typography.Text>
                    </Checkbox>
                    <Space size={6} wrap>
                      <Tag color="processing" style={{ margin: 0, fontSize: 11 }}>
                        SSH 保护: {probe.ssh_port}/tcp
                      </Tag>
                      {!isLiveBoot && (
                        <Space size={4}>
                          <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                            死人开关:
                          </Typography.Text>
                          <InputNumber
                            size="small"
                            min={0}
                            max={600}
                            addonAfter="s"
                            style={{ width: 82 }}
                            value={f.fwRollbackTimeoutSecs}
                            onChange={(v) =>
                              onUpdateForm({ fwRollbackTimeoutSecs: Number(v ?? 60) })
                            }
                          />
                        </Space>
                      )}
                    </Space>
                  </div>

                  <Row gutter={[8, 8]}>
                    <Col span={8}>
                      <div className="field-mini-label">防火墙总开关</div>
                      <Select
                        size="small"
                        style={{ width: "100%" }}
                        value={f.fwServiceAction}
                        onChange={(v) =>
                          onUpdateForm({ fwServiceAction: v, checkFirewallMgmt: true })
                        }
                        options={[
                          { value: "keep", label: "保持当前状态" },
                          { value: "enable", label: "启用并开机自启" },
                          { value: "disable", label: "关闭并禁用防火墙" },
                        ]}
                      />
                    </Col>
                    <Col span={8}>
                      <div className="field-mini-label">默认入站策略</div>
                      <Select
                        size="small"
                        style={{ width: "100%" }}
                        disabled={f.fwServiceAction === "disable"}
                        value={f.fwDefaultIncoming}
                        onChange={(v) =>
                          onUpdateForm({ fwDefaultIncoming: v, checkFirewallMgmt: true })
                        }
                        options={[
                          { value: "keep", label: "保持不变" },
                          { value: "deny", label: "拒绝未放行 (DROP)" },
                          { value: "reject", label: "驳回未放行 (REJECT)" },
                          { value: "allow", label: "全部允许 (ACCEPT)" },
                        ]}
                      />
                    </Col>
                    <Col span={8}>
                      <div className="field-mini-label">
                        {fwInfo?.available_zones?.length ? "目标 Zone 区域" : "默认出站策略"}
                      </div>
                      {fwInfo?.available_zones?.length ? (
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          value={f.fwTargetZone || fwInfo.default_zone || undefined}
                          onChange={(v) =>
                            onUpdateForm({ fwTargetZone: v, checkFirewallMgmt: true })
                          }
                          options={fwInfo.available_zones.map((z) => ({
                            value: z,
                            label: z,
                          }))}
                        />
                      ) : (
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          disabled={f.fwServiceAction === "disable"}
                          value={f.fwDefaultOutgoing}
                          onChange={(v) =>
                            onUpdateForm({ fwDefaultOutgoing: v, checkFirewallMgmt: true })
                          }
                          options={[
                            { value: "keep", label: "保持不变" },
                            { value: "allow", label: "允许出站 (ACCEPT)" },
                            { value: "deny", label: "拒绝出站 (DROP)" },
                          ]}
                        />
                      )}
                    </Col>
                  </Row>

                  {fwBackend === "none" && (
                    <Checkbox
                      checked={f.fwAutoInstall}
                      onChange={(e) =>
                        onUpdateForm({ fwAutoInstall: e.target.checked })
                      }
                    >
                      当前系统未安装防火墙，启用时自动安装对应原生组件 (ufw / firewalld / nftables)
                    </Checkbox>
                  )}

                  {/* 监听端口联动 */}
                  <div
                    style={{
                      border: "1px solid #e2e8f0",
                      borderRadius: 6,
                      padding: "6px 8px",
                      background: "#f8fafc",
                    }}
                  >
                    <div
                      style={{
                        fontSize: 11.5,
                        fontWeight: 600,
                        color: "#334155",
                        marginBottom: 4,
                      }}
                    >
                      远端实时监听端口（点击可一键加入放行）：
                    </div>
                    {fwListeningPorts.filter((p) => !p.is_loopback_only).length === 0 ? (
                      <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                        未检测到对外监听端口（点击右上角“重读防火墙配置”刷新）
                      </Typography.Text>
                    ) : (
                      <Space wrap size={[4, 4]}>
                        {fwListeningPorts
                          .filter((p) => !p.is_loopback_only)
                          .slice(0, 18)
                          .map((lp) => {
                            const allowed = isPortAllowedInFw(lp.port, lp.protocol);
                            const isSsh = lp.port === probe.ssh_port && lp.protocol === "tcp";
                            return (
                              <Tooltip
                                key={`${lp.protocol}:${lp.port}:${lp.bind_addr}`}
                                title={`${lp.bind_addr}:${lp.port} (${lp.protocol}) ${lp.process || "未知进程"}${allowed ? " - 已放行" : " - 点击加入放行"}`}
                              >
                                <Tag
                                  color={isSsh ? "blue" : allowed ? "success" : "orange"}
                                  style={{
                                    margin: 0,
                                    fontSize: 11,
                                    cursor: allowed ? "default" : "pointer",
                                  }}
                                  onClick={() => {
                                    if (!allowed && f.fwServiceAction !== "disable") {
                                      appendFwRules([
                                        {
                                          action: "allow",
                                          protocol: lp.protocol === "udp" ? "udp" : "tcp",
                                          port: String(lp.port),
                                          source: "",
                                          direction: "in",
                                          zone: f.fwTargetZone,
                                          comment: lp.process || "service",
                                        },
                                      ]);
                                    }
                                  }}
                                >
                                  {lp.port}/{lp.protocol}
                                  {lp.process ? ` ${lp.process}` : ""}
                                  {isSsh ? " [SSH]" : allowed ? " ✓" : " +放行"}
                                </Tag>
                              </Tooltip>
                            );
                          })}
                      </Space>
                    )}
                  </div>

                  {/* 常用服务快捷添加 */}
                  <div>
                    <div className="field-mini-label">常用端口/服务快捷添加</div>
                    <Space wrap size={[4, 4]}>
                      {[
                        {
                          label: "+HTTP(80)",
                          rules: [{ action: "allow" as const, protocol: "tcp" as const, port: "80", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "HTTP" }],
                        },
                        {
                          label: "+HTTPS(443)",
                          rules: [{ action: "allow" as const, protocol: "tcp" as const, port: "443", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "HTTPS" }],
                        },
                        {
                          label: "+Web(80+443)",
                          rules: [
                            { action: "allow" as const, protocol: "tcp" as const, port: "80", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "HTTP" },
                            { action: "allow" as const, protocol: "tcp" as const, port: "443", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "HTTPS" },
                          ],
                        },
                        {
                          label: "+MySQL(3306)",
                          rules: [{ action: "allow" as const, protocol: "tcp" as const, port: "3306", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "MySQL" }],
                        },
                        {
                          label: "+PgSQL(5432)",
                          rules: [{ action: "allow" as const, protocol: "tcp" as const, port: "5432", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "PostgreSQL" }],
                        },
                        {
                          label: "+Redis(6379)",
                          rules: [{ action: "allow" as const, protocol: "tcp" as const, port: "6379", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "Redis" }],
                        },
                        {
                          label: "+允许Ping",
                          rules: [{ action: "allow" as const, protocol: "icmp" as const, port: "icmp", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "ICMP-Ping" }],
                        },
                        {
                          label: "+禁Ping",
                          rules: [{ action: "deny" as const, protocol: "icmp" as const, port: "icmp", source: "", direction: "in" as const, zone: f.fwTargetZone, comment: "Block-Ping" }],
                        },
                      ].map((preset) => (
                        <Button
                          key={preset.label}
                          size="small"
                          style={{ fontSize: 11, padding: "0 7px", height: 22 }}
                          disabled={f.fwServiceAction === "disable"}
                          onClick={() => appendFwRules(preset.rules)}
                        >
                          {preset.label}
                        </Button>
                      ))}
                    </Space>
                  </div>

                  {/* 自定义规则添加器 */}
                  <div
                    style={{
                      border: "1px solid #e2e8f0",
                      borderRadius: 6,
                      padding: 8,
                      background: "#ffffff",
                    }}
                  >
                    <div className="field-mini-label" style={{ marginBottom: 6 }}>
                      新增自定义规则（支持单端口 / 端口段 / 来源 CIDR / 备注）
                    </div>
                    <Row gutter={[6, 6]}>
                      <Col span={6}>
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          value={fwNewAction}
                          onChange={setFwNewAction}
                          options={[
                            { value: "allow", label: "允许 ALLOW" },
                            { value: "deny", label: "拒绝 DENY" },
                            { value: "reject", label: "驳回 REJECT" },
                            { value: "limit", label: "限速 LIMIT" },
                          ]}
                        />
                      </Col>
                      <Col span={5}>
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          value={fwNewProto}
                          onChange={setFwNewProto}
                          options={[
                            { value: "tcp", label: "TCP" },
                            { value: "udp", label: "UDP" },
                            { value: "both", label: "TCP+UDP" },
                            { value: "icmp", label: "ICMP" },
                          ]}
                        />
                      </Col>
                      <Col span={8}>
                        <Input
                          size="small"
                          disabled={fwNewProto === "icmp"}
                          placeholder="端口 如 8080 或 8000-8010"
                          value={fwNewPort}
                          onChange={(e) => setFwNewPort(e.target.value)}
                          onPressEnter={handleAddCustomFwRule}
                        />
                      </Col>
                      <Col span={5}>
                        <Select
                          size="small"
                          style={{ width: "100%" }}
                          value={fwNewDir}
                          onChange={setFwNewDir}
                          options={[
                            { value: "in", label: "入站 IN" },
                            { value: "out", label: "出站 OUT" },
                          ]}
                        />
                      </Col>
                      <Col span={11}>
                        <Input
                          size="small"
                          placeholder="来源 IP/CIDR (空=任意来源)"
                          value={fwNewSource}
                          onChange={(e) => setFwNewSource(e.target.value)}
                        />
                      </Col>
                      <Col span={8}>
                        <Input
                          size="small"
                          placeholder="备注 (可选)"
                          value={fwNewComment}
                          onChange={(e) => setFwNewComment(e.target.value)}
                          onPressEnter={handleAddCustomFwRule}
                        />
                      </Col>
                      <Col span={5}>
                        <Button
                          size="small"
                          type="primary"
                          ghost
                          block
                          icon={<PlusOutlined />}
                          disabled={f.fwServiceAction === "disable"}
                          onClick={handleAddCustomFwRule}
                        >
                          添加
                        </Button>
                      </Col>
                    </Row>

                    {f.fwAddRules.length > 0 && (
                      <div style={{ marginTop: 8 }}>
                        <div style={{ fontSize: 11, color: "#15803d", marginBottom: 4 }}>
                          待下发新增规则 ({f.fwAddRules.length} 条)：
                        </div>
                        <Space wrap size={[4, 4]}>
                          {f.fwAddRules.map((r, idx) => (
                            <Tag
                              key={`${r.action}-${r.protocol}-${r.port}-${r.source}-${idx}`}
                              closable
                              color={
                                r.action === "allow"
                                  ? "green"
                                  : r.action === "limit"
                                    ? "gold"
                                    : "red"
                              }
                              onClose={() => {
                                const next = f.fwAddRules.filter((_, i) => i !== idx);
                                onUpdateForm({
                                  fwAddRules: next,
                                  checkFirewallMgmt:
                                    next.length > 0 ||
                                    f.fwRemoveRuleIds.length > 0 ||
                                    f.fwServiceAction !== "keep" ||
                                    f.fwDefaultIncoming !== "keep" ||
                                    f.fwDefaultOutgoing !== "keep",
                                });
                              }}
                              style={{ margin: 0, fontSize: 11 }}
                            >
                              {r.action.toUpperCase()} {r.direction.toUpperCase()}{" "}
                              {r.port}/{r.protocol}
                              {r.source ? ` from ${r.source}` : ""}
                              {r.comment ? ` (${r.comment})` : ""}
                            </Tag>
                          ))}
                        </Space>
                      </div>
                    )}
                  </div>
                </Space>
              </Col>

              {/* 右侧：预读到的远端现有防火墙规则表 + 最右侧红色删除框 */}
              <Col xs={24} lg={13}>
                <div
                  style={{
                    border: "1px solid #e2e8f0",
                    borderRadius: 6,
                    overflow: "hidden",
                    height: "100%",
                    display: "flex",
                    flexDirection: "column",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "6px 10px",
                      background: "#f8fafc",
                      borderBottom: "1px solid #e2e8f0",
                      gap: 8,
                    }}
                  >
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      远端现有防火墙规则（已预读 {fwRules.length} 条）
                    </Typography.Text>
                    <Input
                      size="small"
                      allowClear
                      style={{ width: 190 }}
                      placeholder="筛选端口/协议/来源/备注..."
                      value={fwRuleSearch}
                      onChange={(e) => setFwRuleSearch(e.target.value)}
                    />
                  </div>
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "68px 66px 96px 1fr 118px 98px",
                      background: "#f1f5f9",
                      borderBottom: "1px solid #e2e8f0",
                      padding: "5px 8px",
                      fontSize: 11.5,
                      fontWeight: 600,
                      color: "#475569",
                    }}
                  >
                    <div>动作</div>
                    <div>方向</div>
                    <div>端口 / 协议</div>
                    <div>来源 / Zone / 备注</div>
                    <div style={{ textAlign: "center" }}>保护 / 操作</div>
                    <div style={{ textAlign: "center", color: "#cf1322" }}>
                      删除 (危险)
                    </div>
                  </div>
                  <div style={{ maxHeight: 330, overflowY: "auto", flex: 1 }}>
                    {filteredFwRules.length === 0 ? (
                      <div style={{ padding: 14, fontSize: 12, color: "#64748b" }}>
                        {fwBackend === "none"
                          ? "当前系统未检测到活跃防火墙组件。"
                          : "暂无匹配的规则记录（可点击右上角“重读防火墙配置”刷新）。"}
                      </div>
                    ) : (
                      filteredFwRules.map((rule) => {
                        const isRemoving = f.fwRemoveRuleIds.includes(rule.id);
                        const actColor =
                          rule.action === "ALLOW"
                            ? "green"
                            : rule.action === "LIMIT"
                              ? "gold"
                              : "red";
                        return (
                          <div
                            key={rule.id}
                            className={isRemoving ? "pkg-row-removing" : undefined}
                            style={{
                              display: "grid",
                              gridTemplateColumns: "68px 66px 96px 1fr 118px 98px",
                              alignItems: "center",
                              padding: "5px 8px",
                              borderBottom: "1px solid #f1f5f9",
                              fontSize: 12,
                            }}
                          >
                            <div>
                              <Tag color={actColor} style={{ margin: 0, fontSize: 10.5 }}>
                                {rule.action}
                              </Tag>
                            </div>
                            <div style={{ color: "#475569", fontSize: 11.5 }}>
                              {rule.direction}
                            </div>
                            <div style={{ fontFamily: "Cascadia Mono, Consolas, monospace", fontSize: 11.5 }}>
                              {rule.port_or_service}
                              <span style={{ color: "#64748b" }}>/{rule.protocol}</span>
                            </div>
                            <div style={{ minWidth: 0, fontSize: 11.5 }}>
                              <Typography.Text
                                ellipsis
                                style={{ maxWidth: "100%", display: "block" }}
                                title={`${rule.source} | ${rule.zone_or_chain}${rule.comment ? ` | ${rule.comment}` : ""}`}
                              >
                                {rule.source}
                                {rule.zone_or_chain && rule.zone_or_chain !== rule.backend ? (
                                  <span style={{ color: "#64748b" }}> · {rule.zone_or_chain}</span>
                                ) : null}
                                {rule.comment ? (
                                  <span style={{ color: "#475569" }}> ({rule.comment})</span>
                                ) : null}
                              </Typography.Text>
                            </div>
                            <div style={{ textAlign: "center" }}>
                              {rule.is_ssh_protected ? (
                                <Tooltip title={`该规则放行当前 SSH 端口 (${probe.ssh_port}/tcp)，已启用防锁死保护`}>
                                  <Tag color="blue" style={{ margin: 0, fontSize: 10.5 }}>
                                    SSH保护
                                  </Tag>
                                </Tooltip>
                              ) : (
                                <Popconfirm
                                  title={`立即删除规则 ${rule.port_or_service}/${rule.protocol}？`}
                                  onConfirm={() => handleDeleteSingleFwRule(rule.id)}
                                >
                                  <Button
                                    size="small"
                                    type="link"
                                    danger
                                    loading={fwDeletingRuleId === rule.id}
                                    style={{ padding: "0 4px", fontSize: 11 }}
                                  >
                                    即时删除
                                  </Button>
                                </Popconfirm>
                              )}
                            </div>
                            <div style={{ textAlign: "center" }}>
                              <Checkbox
                                className="pkg-uninstall-checkbox"
                                disabled={rule.is_ssh_protected && f.fwServiceAction !== "disable"}
                                checked={isRemoving}
                                onChange={(e) => toggleFwRemoveRule(rule.id, e.target.checked)}
                              >
                                <span
                                  style={{
                                    color:
                                      rule.is_ssh_protected && f.fwServiceAction !== "disable"
                                        ? "#94a3b8"
                                        : "#cf1322",
                                    fontSize: 11.5,
                                    fontWeight: isRemoving ? 700 : 500,
                                  }}
                                >
                                  删除
                                </span>
                              </Checkbox>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </Col>
            </Row>
            )}
          </Card>
        </Col>

        {!isLiveBoot && renderDiskCard(false)}

        {/* 容器 10：开机自启脚本部署与启动编排（重型 Day-2 默认折叠单行摘要条，展开按需懒加载） */}
        <Col xs={24}>
          <Card
            size="small"
            className={`cluster-card day2-summary-card ${!openBootCard ? "day2-collapsed-body" : ""} ${
              f.checkBootScript ? "day2-card-active" : ""
            }`}
            title={
              <div className="day2-card-title-trigger" onClick={() => setOpenBootCard((v) => !v)}>
                {openBootCard ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
                <OrderedListOutlined style={{ color: "#1677ff" }} />
                <span>10. 开机自启脚本部署与启动编排（已预读系统开机编排）</span>
                <Tag color={f.checkBootScript ? "success" : "default"} style={{ margin: 0, fontSize: 11 }}>
                  {f.checkBootScript ? "已纳入执行" : "未启用"}
                </Tag>
                <Tag color="geekblue" style={{ margin: 0, fontSize: 11 }}>Init: {probe.init_system || "systemd"}</Tag>
                <Tag color="cyan" style={{ margin: 0, fontSize: 11 }}>
                  阶段: {probe.boot_info?.default_target || "multi-user.target"}
                </Tag>
                <Tag style={{ margin: 0, fontSize: 11 }}>已预读: {bootItems.length} 项</Tag>
              </div>
            }
            extra={
              <Space size={6}>
                {openBootCard && (
                  <>
                    <Tag
                      color={
                        probe.boot_info?.rc_local_status === "enabled"
                          ? "green"
                          : "default"
                      }
                      style={{ margin: 0 }}
                    >
                      rc.local: {probe.boot_info?.rc_local_status || "missing"}
                    </Tag>
                    <Button size="small" icon={<ReloadOutlined />} onClick={onRefreshProbe}>
                      重读开机编排
                    </Button>
                  </>
                )}
                <Button size="small" type="link" onClick={() => setOpenBootCard((v) => !v)}>
                  {openBootCard ? "折叠" : "展开配置"}
                </Button>
              </Space>
            }
          >
            {openBootCard && (
            <Row gutter={16}>
              {/* 左侧：本地脚本选择 + 开机时间与编排配置 */}
              <Col xs={24} lg={13}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: 8,
                    marginBottom: 8,
                  }}
                >
                  <Checkbox
                    checked={f.checkBootScript}
                    onChange={(e) =>
                      onUpdateForm({ checkBootScript: e.target.checked })
                    }
                  >
                    <Typography.Text strong>
                      部署自定义开机脚本并纳入系统启动编排
                    </Typography.Text>
                  </Checkbox>
                  <Space size={6}>
                    <Button
                      size="small"
                      type="primary"
                      ghost
                      icon={<FolderOpenOutlined />}
                      onClick={handlePickLocalBootScript}
                    >
                      选择本地脚本文件...
                    </Button>
                    {f.bootLocalScriptPath && (
                      <Tag
                        icon={<FileTextOutlined />}
                        color={f.bootLocalHadCrlf ? "success" : "blue"}
                        style={{ margin: 0 }}
                      >
                        {f.bootLocalScriptPath.split(/[\\/]/).pop()}
                        {f.bootLocalHadCrlf ? " (CRLF->LF)" : ""}
                      </Tag>
                    )}
                  </Space>
                </div>

                <Row gutter={[8, 8]}>
                  <Col span={8}>
                    <div className="field-mini-label">服务 / 任务名 (英数/-/_)</div>
                    <Input
                      size="small"
                      placeholder="如 my-agent-boot"
                      value={f.bootName}
                      onChange={(e) => {
                        const v = e.target.value;
                        onUpdateForm({
                          bootName: v,
                          bootRemotePath:
                            probe.init_system === "procd"
                              ? `/etc/init-scripts/${v || "app"}.sh`
                              : `/usr/local/bin/${v || "app"}.sh`,
                          checkBootScript: true,
                        });
                      }}
                    />
                  </Col>
                  <Col span={9}>
                    <div className="field-mini-label">远端脚本部署路径</div>
                    <Input
                      size="small"
                      placeholder="/usr/local/bin/app-startup.sh"
                      value={f.bootRemotePath}
                      onChange={(e) =>
                        onUpdateForm({
                          bootRemotePath: e.target.value,
                          checkBootScript: true,
                        })
                      }
                    />
                  </Col>
                  <Col span={7}>
                    <div className="field-mini-label">运行用户与参数</div>
                    <Space.Compact size="small" style={{ width: "100%" }}>
                      <Select
                        style={{ width: "52%" }}
                        value={f.bootRunUser}
                        onChange={(v) =>
                          onUpdateForm({ bootRunUser: v, checkBootScript: true })
                        }
                        options={realUsers.map((u) => ({
                          value: u.username,
                          label: u.username,
                        }))}
                      />
                      <Input
                        style={{ width: "48%" }}
                        placeholder="参数"
                        value={f.bootArgs}
                        onChange={(e) =>
                          onUpdateForm({
                            bootArgs: e.target.value,
                            checkBootScript: true,
                          })
                        }
                      />
                    </Space.Compact>
                  </Col>
                </Row>

                <Input.TextArea
                  rows={4}
                  style={{
                    marginTop: 8,
                    fontFamily: "Cascadia Mono, Consolas, monospace",
                    fontSize: 12,
                  }}
                  placeholder="#!/bin/sh&#10;# 在此编辑开机脚本，或点击右上角“选择本地脚本文件...”自动导入"
                  value={f.bootScriptContent}
                  onChange={(e) =>
                    onUpdateForm({
                      bootScriptContent: e.target.value,
                      checkBootScript: true,
                    })
                  }
                />

                {/* 开机时机设置 */}
                <Row gutter={[8, 8]} style={{ marginTop: 10 }} align="middle">
                  <Col span={10}>
                    <div className="field-mini-label">
                      <ClockCircleOutlined /> 开机执行时机
                    </div>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={f.bootTimingMode}
                      onChange={(v) =>
                        onUpdateForm({ bootTimingMode: v, checkBootScript: true })
                      }
                      options={[
                        {
                          value: "immediate",
                          label: "随编排顺序立即执行 (不额外延迟)",
                        },
                        {
                          value: "after_dep_delay",
                          label: "依赖就绪后再延迟 N 秒执行 (ExecStartPre/sleep)",
                        },
                        {
                          value: "on_boot_timer",
                          label:
                            probe.init_system === "systemd"
                              ? "开机后延迟 N 秒触发 (.timer OnBootSec)"
                              : "开机后台延迟 N 秒异步执行",
                        },
                      ]}
                    />
                  </Col>
                  <Col span={5}>
                    <div className="field-mini-label">延迟秒数 (s)</div>
                    <InputNumber
                      size="small"
                      style={{ width: "100%" }}
                      min={0}
                      max={86400}
                      disabled={f.bootTimingMode === "immediate"}
                      value={f.bootDelaySec}
                      onChange={(v) =>
                        onUpdateForm({
                          bootDelaySec: Number(v || 0),
                          checkBootScript: true,
                        })
                      }
                    />
                  </Col>
                  <Col span={9}>
                    <div className="field-mini-label">运行模式与试跑</div>
                    <Space size={6} style={{ width: "100%" }}>
                      <Select
                        size="small"
                        style={{ width: 138 }}
                        value={f.bootRunType}
                        onChange={(v) =>
                          onUpdateForm({ bootRunType: v, checkBootScript: true })
                        }
                        options={[
                          { value: "oneshot", label: "Oneshot (一次性)" },
                          { value: "daemon", label: "Daemon (常驻守护)" },
                        ]}
                      />
                      <Checkbox
                        checked={f.bootRunImmediately}
                        onChange={(e) =>
                          onUpdateForm({
                            bootRunImmediately: e.target.checked,
                            checkBootScript: true,
                          })
                        }
                      >
                        部署后立即试跑
                      </Checkbox>
                    </Space>
                  </Col>
                </Row>

                {/* 启动编排设置 */}
                <Row gutter={[8, 8]} style={{ marginTop: 8 }}>
                  <Col span={8}>
                    <div className="field-mini-label">
                      {probe.init_system === "procd" ||
                      probe.init_system === "sysvinit" ||
                      probe.init_system === "unknown"
                        ? "启动序号 (START=10~99)"
                        : "目标阶段 / 运行级 (WantedBy)"}
                    </div>
                    {probe.init_system === "procd" ||
                    probe.init_system === "sysvinit" ||
                    probe.init_system === "unknown" ? (
                      <InputNumber
                        size="small"
                        style={{ width: "100%" }}
                        min={10}
                        max={99}
                        value={f.bootSysvPriority}
                        onChange={(v) =>
                          onUpdateForm({
                            bootSysvPriority: Number(v || 95),
                            checkBootScript: true,
                          })
                        }
                      />
                    ) : (
                      <Select
                        size="small"
                        style={{ width: "100%" }}
                        value={f.bootInstallTarget}
                        onChange={(v) =>
                          onUpdateForm({
                            bootInstallTarget: v,
                            checkBootScript: true,
                          })
                        }
                        options={(
                          probe.boot_info?.available_targets?.length
                            ? probe.boot_info.available_targets
                            : probe.init_system === "openrc"
                              ? ["default", "boot", "sysinit"]
                              : [
                                  "multi-user.target",
                                  "network-online.target",
                                  "graphical.target",
                                ]
                        ).map((t) => ({ value: t, label: t }))}
                      />
                    )}
                  </Col>
                  <Col span={8}>
                    <div className="field-mini-label">在哪些服务/阶段之后 (After=)</div>
                    <Select
                      size="small"
                      mode="tags"
                      maxTagCount="responsive"
                      style={{ width: "100%" }}
                      placeholder="从右侧点选或输入单元名..."
                      value={f.bootAfterUnits}
                      onChange={(vals) =>
                        onUpdateForm({ bootAfterUnits: vals, checkBootScript: true })
                      }
                      options={bootUnitSelectOptions}
                    />
                  </Col>
                  <Col span={8}>
                    <div className="field-mini-label">在哪些服务/阶段之前 (Before=)</div>
                    <Select
                      size="small"
                      mode="tags"
                      maxTagCount="responsive"
                      style={{ width: "100%" }}
                      placeholder="可选：先于某服务启动..."
                      value={f.bootBeforeUnits}
                      onChange={(vals) =>
                        onUpdateForm({ bootBeforeUnits: vals, checkBootScript: true })
                      }
                      options={bootUnitSelectOptions}
                    />
                  </Col>
                </Row>
              </Col>

              {/* 右侧：预读到的目标系统当前开机编排视图 */}
              <Col xs={24} lg={11}>
                <div
                  style={{
                    border: "1px solid #e2e8f0",
                    borderRadius: 6,
                    padding: 10,
                    background: "#f8fafc",
                    height: "100%",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      marginBottom: 8,
                      gap: 8,
                    }}
                  >
                    <Typography.Text strong style={{ fontSize: 12.5 }}>
                      系统现有开机编排（已预读 {bootItems.length} 项）
                    </Typography.Text>
                    <Input
                      size="small"
                      allowClear
                      style={{ width: 170 }}
                      placeholder="筛选服务/阶段..."
                      value={bootSearch}
                      onChange={(e) => setBootSearch(e.target.value)}
                    />
                  </div>

                  <div style={{ maxHeight: 270, overflowY: "auto" }}>
                    {filteredBootItems.length === 0 ? (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        未匹配到开机启动项，可点击右上角“重读开机编排”刷新。
                      </Typography.Text>
                    ) : (
                      filteredBootItems.map((it) => {
                        const kindColor =
                          it.kind === "managed"
                            ? "green"
                            : it.kind === "target"
                              ? "blue"
                              : it.kind === "custom_service"
                                ? "purple"
                                : "default";
                        const kindLabel =
                          it.kind === "managed"
                            ? "本工具部署"
                            : it.kind === "target"
                              ? "阶段"
                              : it.kind === "custom_service"
                                ? "自定义"
                                : it.kind === "rc_local" || it.kind === "local_d"
                                  ? "兼容"
                                  : "系统服务";
                        return (
                          <div
                            key={`${it.kind}:${it.name}`}
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 6,
                              padding: "4px 6px",
                              borderBottom: "1px dashed #e2e8f0",
                              fontSize: 12,
                            }}
                          >
                            <div style={{ minWidth: 0, flex: 1 }}>
                              <Space size={4} wrap>
                                <Tag color={kindColor} style={{ margin: 0, fontSize: 11 }}>
                                  {kindLabel}
                                </Tag>
                                <Typography.Text
                                  strong
                                  ellipsis
                                  style={{ maxWidth: 165 }}
                                  title={it.detail || it.name}
                                >
                                  {it.name}
                                </Typography.Text>
                                <Tag style={{ margin: 0, fontSize: 10.5 }}>
                                  {it.stage_or_priority}
                                </Tag>
                              </Space>
                            </div>
                            <Space size={2}>
                              {it.kind !== "rc_local" && it.kind !== "local_d" && (
                                <>
                                  <Tooltip title={`设为在 ${it.name} 之后启动 (After=)`}>
                                    <Button
                                      size="small"
                                      type="link"
                                      style={{ padding: "0 4px", fontSize: 11 }}
                                      onClick={() =>
                                        appendDepUnit("bootAfterUnits", it.name)
                                      }
                                    >
                                      +前置
                                    </Button>
                                  </Tooltip>
                                  <Tooltip title={`设为在 ${it.name} 之前启动 (Before=)`}>
                                    <Button
                                      size="small"
                                      type="link"
                                      style={{ padding: "0 4px", fontSize: 11 }}
                                      onClick={() =>
                                        appendDepUnit("bootBeforeUnits", it.name)
                                      }
                                    >
                                      +后置
                                    </Button>
                                  </Tooltip>
                                </>
                              )}
                              {it.kind === "managed" && (
                                <Popconfirm
                                  title={`确认卸载开机项 ${it.name} 吗？`}
                                  onConfirm={() => handleRemoveBootUnit(it.name)}
                                >
                                  <Button
                                    size="small"
                                    type="link"
                                    danger
                                    loading={removingBootUnit === it.name}
                                    icon={<DeleteOutlined />}
                                    style={{ padding: "0 4px" }}
                                  />
                                </Popconfirm>
                              )}
                            </Space>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </Col>
            </Row>
            )}
          </Card>
        </Col>
        </>
            )}
          </>
        )}
      </Row>

      {/* 高危抹盘/裸机装机二次确认弹窗（输入设备名解锁） */}
      <Modal
        open={Boolean(deviceConfirmModal)}
        onCancel={() => {
          if (!installingOs && !stApplying) setDeviceConfirmModal(null);
        }}
        closable={!installingOs && !stApplying}
        maskClosable={false}
        title={
          <Space>
            <ExclamationCircleFilled style={{ color: "#ef4444" }} />
            <span style={{ color: "#cf1322", fontWeight: 700 }}>
              {deviceConfirmModal?.title}
            </span>
          </Space>
        }
        footer={[
          <Button
            key="cancel"
            disabled={installingOs || stApplying}
            onClick={() => setDeviceConfirmModal(null)}
          >
            取消操作
          </Button>,
          <Button
            key="ok"
            type="primary"
            danger
            loading={installingOs || stApplying}
            disabled={
              !deviceConfirmModal ||
              deviceConfirmInput.trim() !== deviceConfirmModal.targetDevice
            }
            onClick={() => {
              if (deviceConfirmModal?.mode === "bare_metal") {
                executeBareMetalInstallConfirmed();
              } else if (deviceConfirmModal?.mode === "execute_plan") {
                setDeviceConfirmModal(null);
                setDeviceConfirmInput("");
                onExecuteCurrentTab();
              } else {
                handleApplyStorageNow();
              }
            }}
          >
            确认永久擦除并执行
          </Button>,
        ]}
      >
        {deviceConfirmModal && (
          <Space direction="vertical" size={10} style={{ width: "100%" }}>
            <Alert
              type="error"
              showIcon
              message="高危不可逆磁盘写入警告"
              description={deviceConfirmModal.summary}
            />
            <div>
              <Typography.Text strong style={{ fontSize: 12.5 }}>
                请准确输入目标设备名{" "}
                <Typography.Text code>{deviceConfirmModal.targetDevice}</Typography.Text>{" "}
                以启用确认按钮：
              </Typography.Text>
              <Input
                style={{ marginTop: 6 }}
                placeholder={`请输入 ${deviceConfirmModal.targetDevice}`}
                value={deviceConfirmInput}
                onChange={(e) => setDeviceConfirmInput(e.target.value)}
              />
            </div>
          </Space>
        )}
      </Modal>

      {/* 模板保存透明报告弹窗（已保留项 vs 已自动脱敏剥离项） */}
      <Modal
        open={Boolean(tplReportModal)}
        onCancel={() => setTplReportModal(null)}
        width={640}
        footer={[
          <Button key="ok" type="primary" onClick={() => setTplReportModal(null)}>
            我已了解
          </Button>,
        ]}
        title={
          <Space>
            <CheckCircleFilled style={{ color: "#52c41a" }} />
            <span>模板「{tplReportModal?.name}」保存完成 — 脱敏与保留项明细</span>
          </Space>
        }
      >
        {tplReportModal && (
          <Space direction="vertical" size={12} style={{ width: "100%" }}>
            <Alert
              type="success"
              showIcon
              message={`已成功保存为 [${osFamilyLabel(activeOsFamily)}] 通用预设模板`}
              description="所有密码、私钥口令、单机静态 IP 及高危磁盘任务均已按安全规范自动脱敏剥离，DHCP/VLAN/DNS/用户权限/SSH 策略已完整保留。"
            />
            <div>
              <Typography.Text strong style={{ color: "#15803d" }}>
                已保留配置项 ({tplReportModal.kept.length} 项)：
              </Typography.Text>
              <div style={{ marginTop: 6, maxHeight: 165, overflowY: "auto", background: "#f6ffed", border: "1px solid #b7eb8f", borderRadius: 6, padding: "6px 10px", fontSize: 12 }}>
                {tplReportModal.kept.length === 0 ? (
                  <Typography.Text type="secondary">当前未勾选任何生效项（空白模板）</Typography.Text>
                ) : (
                  tplReportModal.kept.map((item, idx) => (
                    <div key={idx}>• {item}</div>
                  ))
                )}
              </div>
            </div>
            <div>
              <Typography.Text strong style={{ color: "#d46b08" }}>
                已自动脱敏 / 防误操作剥离项 ({tplReportModal.stripped.length} 项)：
              </Typography.Text>
              <div style={{ marginTop: 6, maxHeight: 165, overflowY: "auto", background: "#fffbe6", border: "1px solid #ffe58f", borderRadius: 6, padding: "6px 10px", fontSize: 12 }}>
                {tplReportModal.stripped.length === 0 ? (
                  <Typography.Text type="secondary">本次保存未检测到需脱敏的明文密码、单机静态 IP 或高危磁盘任务</Typography.Text>
                ) : (
                  tplReportModal.stripped.map((item, idx) => (
                    <div key={idx}>• {item}</div>
                  ))
                )}
              </div>
            </div>
          </Space>
        )}
      </Modal>

      <CommandPreviewModal
        open={installPreviewOpen}
        title={`裸机装机与首启初始化脚本预览 (${effectiveIso?.distro_pretty_name || ""})`}
        steps={installPreviewSteps}
        onClose={() => setInstallPreviewOpen(false)}
      />

      <OsDiffMatrixModal
        open={osDiffOpen}
        probe={probe}
        onClose={() => setOsDiffOpen(false)}
      />

      {/* 保存模板弹窗 */}
      <Modal
        title="保存当前整页配置为预设模板"
        open={saveTplOpen}
        onCancel={() => setSaveTplOpen(false)}
        onOk={handleSaveTemplate}
        okText="保存模板"
      >
        <Form layout="vertical">
          <Form.Item label="模板名称" required>
            <Input
              placeholder="例如：RK3588 开发板批量初始化模板"
              value={tplName}
              onChange={(e) => setTplName(e.target.value)}
            />
          </Form.Item>
          <Form.Item label="模板描述">
            <Input.TextArea
              rows={2}
              value={tplDesc}
              onChange={(e) => setTplDesc(e.target.value)}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};
