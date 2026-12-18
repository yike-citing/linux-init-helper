import React, { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Divider,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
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
  ExportOutlined,
  FileTextOutlined,
  FolderOpenOutlined,
  GlobalOutlined,
  ImportOutlined,
  InfoCircleOutlined,
  KeyOutlined,
  OrderedListOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  RadarChartOutlined,
  ReloadOutlined,
  RollbackOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  ToolOutlined,
  UnlockOutlined,
  UserOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  InitTemplate,
  LocalKeyFileCandidate,
  LocalKeyInspectResult,
  MirrorCandidate,
  MirrorLatencyResult,
  RemotePackageEntry,
} from "../types";
import { OsDiffMatrixModal } from "./OsDiffMatrixModal";
import {
  PACKAGE_CATALOG,
  applyTemplateToFormState,
  countCheckedItems,
  createDefaultFormState,
  formStateToBatchPlan,
  resolveDisplayPkgName,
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

export const HostConfigPage: React.FC<Props> = ({
  tab,
  connectedTabCount,
  localKeys,
  localSshDir,
  templates,
  mirrors,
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
  const [customPkgInput, setCustomPkgInput] = useState("");
  const [remoteInstalledList, setRemoteInstalledList] = useState<
    RemotePackageEntry[]
  >([]);
  const [loadingRemotePkgs, setLoadingRemotePkgs] = useState(false);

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

  const checkedCount = useMemo(() => countCheckedItems(f), [f]);

  const handleLoadTemplate = (id: string) => {
    setSelectedTplId(id);
    const tpl = templates.find((t) => t.id === id);
    if (!tpl) return;
    onReplaceForm(applyTemplateToFormState(tpl.plan, f, probe));
    setTplName(tpl.name);
    setTplDesc(tpl.description);
    message.success(`已将预设模板「${tpl.name}」应用到当前页`);
  };

  const handleSaveTemplate = async () => {
    if (!tplName.trim()) {
      message.warning("请输入预设模板名称");
      return;
    }
    const plan = formStateToBatchPlan(f);
    plan.enable_ip_change = false;
    if (plan.create_user) plan.create_user.password = "";
    if (plan.change_user_pwd) plan.change_user_pwd.new_password = "";
    plan.root_new_password = undefined;
    if (plan.ssh_key) plan.ssh_key.passphrase = undefined;
    try {
      const next = await api.saveInitTemplate({
        id: "",
        name: tplName.trim(),
        description: tplDesc.trim(),
        updated_at: "",
        plan,
      });
      onRefreshTemplates(next);
      setSaveTplOpen(false);
      message.success("已保存为新预设模板");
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
      onUpdateForm({ ipNicName: nicName });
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

    if (pkgFilter === "installed" || pkgSearch.trim()) {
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

    const q = pkgSearch.trim().toLowerCase();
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
    pkgSearch,
  ]);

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
          </Space>

          <Space size={6}>
            <Button
              size="small"
              icon={<InfoCircleOutlined />}
              onClick={() => setOsDiffOpen(true)}
            >
              各系统组件差异对照
            </Button>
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

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 8,
          }}
        >
          <Space wrap size={6}>
            <Select
              allowClear
              size="small"
              style={{ width: 280 }}
              placeholder="套用初始化预设模板一键勾选..."
              value={selectedTplId}
              onChange={(val) => {
                if (val) handleLoadTemplate(val);
                else setSelectedTplId(undefined);
              }}
              options={templates.map((t) => ({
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
            <Button icon={<CodeOutlined />} onClick={onPreviewPlan}>
              预览命令 ({checkedCount}项)
            </Button>
            <Button
              type="primary"
              icon={<PlayCircleOutlined />}
              loading={tab.execStatus === "running"}
              disabled={checkedCount === 0}
              onClick={onExecuteCurrentTab}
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
              多线程并发执行 ({connectedTabCount}台已连)
            </Button>
          </Space>
        </div>
      </div>

      {/* 单页六大聚类容器全量展示（2列紧凑网格） */}
      <Row gutter={[14, 14]} style={{ padding: "12px 16px 20px" }}>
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
                  <Col span={8}>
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
                  <Col span={7}>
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
                  {f.ipMode === "static" && (
                    <Col span={9}>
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
                    checked={f.checkFirewall}
                    onChange={(e) =>
                      onUpdateForm({ checkFirewall: e.target.checked })
                    }
                  >
                    <Typography.Text strong>
                      防火墙 ({probe.firewall_type})
                    </Typography.Text>
                  </Checkbox>
                </Col>
                <Col span={8}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={f.disableFirewall ? "disable" : "allow"}
                    onChange={(v) =>
                      onUpdateForm({
                        disableFirewall: v === "disable",
                        checkFirewall: true,
                      })
                    }
                    options={[
                      { value: "allow", label: "放行指定端口" },
                      { value: "disable", label: "关闭并禁用防火墙" },
                    ]}
                  />
                </Col>
                <Col span={9}>
                  <Input
                    size="small"
                    disabled={f.disableFirewall}
                    placeholder="放行端口: 80/tcp, 443"
                    value={f.firewallAllowPortsText}
                    onChange={(e) =>
                      onUpdateForm({
                        firewallAllowPortsText: e.target.value,
                        checkFirewall: true,
                      })
                    }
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

        {/* 容器 7：软件包管理（跨 16 种包管理器安装与红色卸载选择列） */}
        <Col xs={24}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <AppstoreOutlined style={{ color: "#1677ff" }} />
                <span>7. 软件包管理（安装与卸载 · 最后一列红框勾选卸载）</span>
              </Space>
            }
            extra={
              <Space wrap size={6}>
                <Tag color="cyan">包管理器: {probe.pkg_manager || "apt"}</Tag>
                {probe.installed_pkg_count ? (
                  <Tag>系统已装: {probe.installed_pkg_count}</Tag>
                ) : null}
                <Tag color="green">待安装: {f.packages.length}</Tag>
                <Tag color={f.removePackages.length > 0 ? "error" : "default"}>
                  待卸载: {f.removePackages.length}
                </Tag>
                <Button
                  size="small"
                  icon={<ReloadOutlined />}
                  loading={loadingRemotePkgs}
                  onClick={handleLoadRemotePkgs}
                >
                  读取远端已安装包列表
                </Button>
              </Space>
            }
          >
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
                {packageRows.length === 0 ? (
                  <div style={{ padding: 12, fontSize: 12, color: "#64748b" }}>
                    未匹配到软件包，可输入包名点击“添加”或“读取远端已安装包列表”。
                  </div>
                ) : (
                  packageRows.map((row) => {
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
          </Card>
        </Col>

        {/* 容器 8：开机自启脚本部署与启动编排（全宽，左配右读） */}
        <Col xs={24}>
          <Card
            size="small"
            className="cluster-card"
            title={
              <Space>
                <OrderedListOutlined style={{ color: "#1677ff" }} />
                <span>8. 开机自启脚本部署与启动编排（已预读系统开机编排）</span>
              </Space>
            }
            extra={
              <Space size={6}>
                <Tag color="geekblue">Init: {probe.init_system || "systemd"}</Tag>
                <Tag color="cyan">
                  默认阶段: {probe.boot_info?.default_target || "multi-user.target"}
                </Tag>
                <Tag
                  color={
                    probe.boot_info?.rc_local_status === "enabled"
                      ? "green"
                      : "default"
                  }
                >
                  rc.local: {probe.boot_info?.rc_local_status || "missing"}
                </Tag>
                <Button size="small" icon={<ReloadOutlined />} onClick={onRefreshProbe}>
                  重读开机编排
                </Button>
              </Space>
            }
          >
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
          </Card>
        </Col>
      </Row>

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
