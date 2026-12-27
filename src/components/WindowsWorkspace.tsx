import React, { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Divider,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from "antd";
import {
  AppstoreOutlined,
  DeleteOutlined,
  DownOutlined,
  ExclamationCircleFilled,
  FolderOpenOutlined,
  GlobalOutlined,
  HddOutlined,
  KeyOutlined,
  LockOutlined,
  OrderedListOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  RightOutlined,
  SafetyCertificateOutlined,
  ToolOutlined,
  UserOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  FirewallRuleSpec,
  HostProbeInfo,
  LocalKeyFileCandidate,
  WinStorageTaskSpec,
  WindowsInitPlan,
} from "../types";

interface Props {
  tabId: string;
  probe: HostProbeInfo;
  isLiveInstallMode: boolean;
  plan: WindowsInitPlan;
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  templateAppliedSeq?: number;
  onChange: (next: WindowsInitPlan) => void;
  onRefreshProbe: () => void;
  onProbeUpdated: (p: HostProbeInfo) => void;
  onStartRollbackGuard?: (secs: number) => void;
}

const WIN_GROUPS = [
  "Administrators",
  "Remote Desktop Users",
  "Users",
  "Power Users",
  "Hyper-V Administrators",
  "Network Configuration Operators",
];

const WIN_TIMEZONES = [
  { value: "China Standard Time", label: "中国标准时间 (UTC+8)" },
  { value: "UTC", label: "UTC 协调世界时" },
  { value: "Tokyo Standard Time", label: "东京标准时间 (UTC+9)" },
  { value: "Singapore Standard Time", label: "新加坡标准时间 (UTC+8)" },
  { value: "Pacific Standard Time", label: "太平洋时间 (US)" },
  { value: "Eastern Standard Time", label: "东部时间 (US)" },
];

const WIN_FEATURES_CATALOG = [
  { name: "Microsoft-Hyper-V-All", desc: "Hyper-V 虚拟化平台" },
  { name: "TelnetClient", desc: "Telnet 客户端工具" },
  { name: "NetFx3", desc: ".NET Framework 3.5" },
  { name: "Microsoft-Windows-Subsystem-Linux", desc: "WSL 子系统" },
  { name: "VirtualMachinePlatform", desc: "虚拟机平台 (WSL2)" },
  { name: "Containers", desc: "Windows 容器支持" },
  { name: "ServicesForNFS-ClientOnly", desc: "NFS 客户端" },
  { name: "TFTP", desc: "TFTP 客户端" },
  { name: "SNMP", desc: "SNMP 代理服务" },
];

const WINGET_CATALOG = [
  { id: "7zip.7zip", desc: "7-Zip 压缩解压工具" },
  { id: "Git.Git", desc: "Git 版本控制" },
  { id: "Notepad++.Notepad++", desc: "Notepad++ 编辑器" },
  { id: "Microsoft.Sysinternals", desc: "Sysinternals 系统排障套装" },
  { id: "Python.Python.3.12", desc: "Python 3.12 运行环境" },
  { id: "PuTTY.PuTTY", desc: "PuTTY SSH/串口终端" },
  { id: "Microsoft.PowerShell", desc: "PowerShell 7" },
  { id: "cURL.cURL", desc: "cURL 命令行工具" },
  { id: "Microsoft.WindowsTerminal", desc: "Windows Terminal" },
];

function fmtBytes(b: number): string {
  if (!b) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = b;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i >= 3 ? 1 : 0)} ${units[i]}`;
}

export const WindowsWorkspace: React.FC<Props> = ({
  tabId,
  probe,
  isLiveInstallMode,
  plan,
  localKeys,
  localSshDir,
  templateAppliedSeq = 0,
  onChange,
  onRefreshProbe,
  onProbeUpdated,
  onStartRollbackGuard,
}) => {
  const wi = probe.windows_info;
  const patch = (p: Partial<WindowsInitPlan>) => onChange({ ...plan, ...p });

  // 重型 Day-2 容器默认折叠为单行摘要条，展开时按需懒加载
  const [openFeatures, setOpenFeatures] = useState(false);
  const [openFirewall, setOpenFirewall] = useState(false);
  const [openStorage, setOpenStorage] = useState(false);
  const [openTasks, setOpenTasks] = useState(false);

  useEffect(() => {
    if (templateAppliedSeq <= 0) return;
    if (plan.enable_features_mgmt || plan.enable_winget_mgmt) {
      setOpenFeatures(true);
    }
    if (plan.enable_firewall_mgmt) {
      setOpenFirewall(true);
    }
    if ((plan.enable_storage_mgmt && plan.storage_tasks.length > 0) || plan.enable_pagefile) {
      setOpenStorage(true);
    }
    if (plan.enable_scheduled_task) {
      setOpenTasks(true);
    }
  }, [templateAppliedSeq]);

  // Firewall rule builder state
  const [fwPort, setFwPort] = useState("");
  const [fwProto, setFwProto] = useState<"tcp" | "udp" | "both" | "icmp">("tcp");
  const [fwAction, setFwAction] = useState<"allow" | "deny">("allow");
  const [fwSource, setFwSource] = useState("");
  const [fwComment, setFwComment] = useState("");
  const [fwBusy, setFwBusy] = useState(false);

  // Storage task builder state
  const usableDataDisks = useMemo(
    () => (wi?.disks || []).filter((d) => !d.is_boot && !d.is_system),
    [wi?.disks]
  );
  const firstDataDiskNum = useMemo<number | undefined>(() => {
    return usableDataDisks.length > 0 ? usableDataDisks[0].number : undefined;
  }, [usableDataDisks]);
  const [stOp, setStOp] = useState<"init_disk" | "format_volume" | "change_letter">("init_disk");
  const [stDiskNum, setStDiskNum] = useState<number | undefined>(firstDataDiskNum);
  const [stPartNum, setStPartNum] = useState<number>(1);
  const [stFs, setStFs] = useState<"NTFS" | "ReFS" | "exFAT" | "FAT32">("NTFS");
  const [stLetter, setStLetter] = useState("D");
  const [stLabel, setStLabel] = useState("DATA");
  const [stBusy, setStBusy] = useState(false);
  const [wipeConfirmOpen, setWipeConfirmOpen] = useState(false);
  const [wipeConfirmInput, setWipeConfirmInput] = useState("");

  useEffect(() => {
    if (wi && wi.disks.length > 0) {
      if (
        stDiskNum === undefined ||
        !usableDataDisks.some((d) => d.number === stDiskNum)
      ) {
        setStDiskNum(firstDataDiskNum);
      }
    }
  }, [wi, usableDataDisks, firstDataDiskNum, stDiskNum]);

  // Winget custom package
  const [customPkg, setCustomPkg] = useState("");
  const [removingTask, setRemovingTask] = useState<string | null>(null);

  const fwCfg = plan.firewall_mgmt || {
    profile_action: "keep" as const,
    target_profiles: ["Domain", "Private", "Public"],
    icmp_ping_action: "keep" as const,
    add_rules: [],
    remove_rule_names: [],
    rollback_timeout_secs: 60,
  };

  const addFwRule = (r: FirewallRuleSpec) => {
    patch({
      enable_firewall_mgmt: true,
      firewall_mgmt: { ...fwCfg, add_rules: [...fwCfg.add_rules, r] },
    });
  };

  const handleApplyFwNow = async () => {
    setFwBusy(true);
    try {
      const updated = await api.applyTabWinFirewallNow(tabId, fwCfg);
      onProbeUpdated(updated);
      patch({
        enable_firewall_mgmt: false,
        firewall_mgmt: {
          ...fwCfg,
          profile_action: "keep",
          icmp_ping_action: "keep",
          add_rules: [],
          remove_rule_names: [],
        },
      });
      if ((fwCfg.rollback_timeout_secs ?? 60) > 0 && onStartRollbackGuard) {
        onStartRollbackGuard(fwCfg.rollback_timeout_secs ?? 60);
      }
      message.success("已立即应用 Windows Defender 防火墙策略并清空暂存队列");
    } catch (e) {
      message.error(String(e));
    } finally {
      setFwBusy(false);
    }
  };

  const destructiveWinTasks = useMemo(
    () =>
      plan.storage_tasks.filter(
        (t) => t.op_type === "init_disk" || t.op_type === "format_volume"
      ),
    [plan.storage_tasks]
  );

  const requiredWinConfirmTarget = useMemo(() => {
    if (destructiveWinTasks.length === 0) return "";
    return `Disk ${destructiveWinTasks[0].disk_number}`;
  }, [destructiveWinTasks]);

  const executeWinStorageNow = async () => {
    if (plan.storage_tasks.length === 0) return;
    setStBusy(true);
    try {
      const updated = await api.applyTabWinStorageNow(tabId, plan.storage_tasks);
      onProbeUpdated(updated);
      patch({ storage_tasks: [], enable_storage_mgmt: false });
      setWipeConfirmOpen(false);
      setWipeConfirmInput("");
      message.success("Windows 磁盘与盘符任务已执行完毕");
    } catch (e) {
      message.error(String(e));
    } finally {
      setStBusy(false);
    }
  };

  const handleApplyStorageClick = () => {
    if (plan.storage_tasks.length === 0) return;
    if (destructiveWinTasks.length > 0) {
      setWipeConfirmInput("");
      setWipeConfirmOpen(true);
    } else {
      executeWinStorageNow();
    }
  };

  const handleAddWinStorageTask = () => {
    if (stDiskNum === undefined || !Number.isInteger(stDiskNum)) {
      message.warning("当前主机没有可用的非系统数据盘，无法加入磁盘任务队列");
      return;
    }
    const matchedDisk = wi?.disks.find((d) => d.number === stDiskNum);
    if (wi && wi.disks.length > 0 && !matchedDisk) {
      message.error(`目标磁盘 Disk ${stDiskNum} 不存在`);
      return;
    }
    if (matchedDisk && (matchedDisk.is_boot || matchedDisk.is_system)) {
      message.error(`系统/引导盘硬锁：禁止对 Disk ${matchedDisk.number} (${matchedDisk.friendly_name}) 执行危险操作！`);
      return;
    }
    const task: WinStorageTaskSpec = {
      op_type: stOp,
      disk_number: stDiskNum,
      partition_number: stOp === "init_disk" ? undefined : stPartNum,
      partition_style: "GPT",
      partitions:
        stOp === "init_disk"
          ? [
              {
                size_percent: 100,
                fs_type: stFs,
                drive_letter: stLetter.trim().toUpperCase(),
                label: stLabel.trim(),
              },
            ]
          : [],
      fs_type: stFs,
      drive_letter: stLetter.trim().toUpperCase(),
      label: stLabel.trim(),
    };
    patch({
      enable_storage_mgmt: true,
      storage_tasks: [...plan.storage_tasks, task],
    });
    message.success(`已加入 Disk ${stDiskNum} 任务队列`);
  };

  const handleRemoveTask = async (name: string) => {
    setRemovingTask(name);
    try {
      const updated = await api.removeTabWinTask(tabId, name);
      onProbeUpdated(updated);
      message.success(`已移除计划任务 ${name}`);
    } catch (e) {
      message.error(String(e));
    } finally {
      setRemovingTask(null);
    }
  };

  const handlePickScript = async () => {
    const p = await api.pickLocalScriptFile();
    if (!p) return;
    try {
      const res = await api.readLocalScriptFile(p);
      const isBat = p.toLowerCase().endsWith(".bat") || p.toLowerCase().endsWith(".cmd");
      patch({
        enable_scheduled_task: true,
        scheduled_task: {
          ...(plan.scheduled_task || {
            name: "win-startup",
            description: "Startup script",
            script_kind: "ps1",
            script_content: "",
            script_args: "",
            run_as_user: "SYSTEM",
            delay_sec: 0,
            run_immediately: false,
          }),
          name: res.suggested_service_name || "win-startup",
          local_script_path: res.file_path,
          script_kind: isBat ? "bat" : "ps1",
          script_content: res.content_lf.replace(/\n/g, "\r\n"),
        },
      });
      message.success(`已导入本地脚本 ${res.file_name}`);
    } catch (e) {
      message.error(String(e));
    }
  };

  const ipCfg = plan.ip_config || {
    nic_name: "auto",
    mode: "static" as const,
    ipv4_cidr: "",
    gateway: "",
    dns_servers: ["223.5.5.5", "119.29.29.29"],
  };

  return (
    <Row gutter={[12, 12]}>
      {isLiveInstallMode && (
        <Col xs={24}>
          <Alert
            type="info"
            showIcon
            message="Windows 裸机装机联动态：以下 8 大容器均为 Windows 专属配置，将在首次启动时编译进 Autounattend.xml 与 linux-init-provision.ps1 自动执行（不改动当前 Live 引导盘内存系统）"
          />
        </Col>
      )}

      {/* 容器 1：Windows 本地账号、安全组、内置 Administrator 与 UAC */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <UserOutlined style={{ color: "#1677ff" }} />
              <span>1. Windows 本地账号、安全组、内置 Administrator 与 UAC</span>
            </Space>
          }
          extra={
            wi ? (
              <Tag color="blue">
                内置管理员: {wi.builtin_admin_name} ({wi.builtin_admin_enabled ? "启用" : "禁用"})
              </Tag>
            ) : (
              <Tag color="geekblue">SID / 本地组模型</Tag>
            )
          }
        >
          {wi && wi.local_users.length > 0 && (
            <div style={{ marginBottom: 8 }}>
              <Space wrap size={4}>
                {wi.local_users.map((u) => (
                  <Tag
                    key={u.name}
                    color={u.is_builtin_admin ? "purple" : u.enabled ? "success" : "default"}
                    style={{ margin: 0, fontSize: 11 }}
                  >
                    {u.name}
                    {u.is_builtin_admin ? " [*-500]" : ""}
                    {u.groups.length ? ` · ${u.groups[0]}` : ""}
                  </Tag>
                ))}
              </Space>
            </div>
          )}

          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            <div>
              <Checkbox
                checked={plan.enable_create_user}
                onChange={(e) => patch({ enable_create_user: e.target.checked })}
              >
                <Typography.Text strong>创建自定义 Windows 本地账户（不再硬编码 opsadmin）</Typography.Text>
              </Checkbox>
              <Row gutter={[6, 6]} style={{ marginTop: 4 }}>
                <Col span={7}>
                  <Input
                    size="small"
                    placeholder="用户名"
                    value={plan.create_user?.username || ""}
                    onChange={(e) =>
                      patch({
                        enable_create_user: true,
                        create_user: { ...plan.create_user!, username: e.target.value },
                      })
                    }
                  />
                </Col>
                <Col span={7}>
                  <Input.Password
                    size="small"
                    placeholder="密码"
                    value={plan.create_user?.password || ""}
                    onChange={(e) =>
                      patch({
                        enable_create_user: true,
                        create_user: { ...plan.create_user!, password: e.target.value },
                      })
                    }
                  />
                </Col>
                <Col span={10}>
                  <Select
                    size="small"
                    mode="multiple"
                    maxTagCount="responsive"
                    style={{ width: "100%" }}
                    placeholder="所属本地安全组"
                    value={plan.create_user?.groups || []}
                    onChange={(vals) =>
                      patch({
                        enable_create_user: true,
                        create_user: { ...plan.create_user!, groups: vals },
                      })
                    }
                    options={(wi?.local_groups?.length ? wi.local_groups : WIN_GROUPS).map((g) => ({
                      value: g,
                      label: g,
                    }))}
                  />
                </Col>
              </Row>
              <Space size={12} style={{ marginTop: 4 }}>
                <Checkbox
                  checked={plan.create_user?.password_never_expires ?? true}
                  onChange={(e) =>
                    patch({
                      create_user: {
                        ...plan.create_user!,
                        password_never_expires: e.target.checked,
                      },
                    })
                  }
                >
                  密码永不过期
                </Checkbox>
                <Checkbox
                  checked={plan.create_user?.user_cannot_change_password ?? false}
                  onChange={(e) =>
                    patch({
                      create_user: {
                        ...plan.create_user!,
                        user_cannot_change_password: e.target.checked,
                      },
                    })
                  }
                >
                  禁止用户自行改密
                </Checkbox>
              </Space>
            </div>

            <Divider style={{ margin: "4px 0" }} />

            <Row gutter={8}>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_builtin_admin_policy}
                  onChange={(e) => patch({ enable_builtin_admin_policy: e.target.checked })}
                >
                  <Typography.Text strong>内置 Administrator 策略</Typography.Text>
                </Checkbox>
                <Space direction="vertical" size={4} style={{ width: "100%", marginTop: 4 }}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={plan.builtin_admin_action}
                    onChange={(v) =>
                      patch({ builtin_admin_action: v, enable_builtin_admin_policy: true })
                    }
                    options={[
                      { value: "keep", label: "保持当前启用状态" },
                      { value: "enable", label: "启用内置 Administrator" },
                      { value: "disable", label: "禁用内置 Administrator (安全加固)" },
                    ]}
                  />
                  <Input
                    size="small"
                    placeholder="可选：重命名 Administrator 为..."
                    value={plan.builtin_admin_rename_to}
                    onChange={(e) =>
                      patch({
                        builtin_admin_rename_to: e.target.value,
                        enable_builtin_admin_policy: true,
                      })
                    }
                  />
                  <Input.Password
                    size="small"
                    placeholder="可选：重置内置管理员密码"
                    value={plan.builtin_admin_new_password}
                    onChange={(e) =>
                      patch({
                        builtin_admin_new_password: e.target.value,
                        enable_builtin_admin_policy: true,
                      })
                    }
                  />
                </Space>
              </Col>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_uac_policy}
                  onChange={(e) => patch({ enable_uac_policy: e.target.checked })}
                >
                  <Typography.Text strong>UAC 管理员审批策略</Typography.Text>
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: "100%", marginTop: 4 }}
                  value={plan.uac_mode}
                  onChange={(v) => patch({ uac_mode: v, enable_uac_policy: true })}
                  options={[
                    { value: "keep", label: "保持默认" },
                    { value: "default", label: "标准 UAC (EnableLUA=1, 提示审批)" },
                    { value: "low", label: "静默提权 (EnableLUA=1, 不弹窗)" },
                    { value: "off", label: "完全关闭 UAC (EnableLUA=0)" },
                  ]}
                />
                <div style={{ marginTop: 8 }}>
                  <Checkbox
                    checked={plan.enable_delete_user}
                    onChange={(e) => patch({ enable_delete_user: e.target.checked })}
                  >
                    <span style={{ color: "#cf1322" }}>删除本地用户</span>
                  </Checkbox>
                  <Input
                    size="small"
                    style={{ marginTop: 4 }}
                    placeholder="待删除账号 (禁止删 *-500)"
                    value={plan.delete_username}
                    onChange={(e) =>
                      patch({ delete_username: e.target.value, enable_delete_user: true })
                    }
                  />
                </div>
              </Col>
            </Row>
          </Space>
        </Card>
      </Col>

      {/* 容器 2：OpenSSH (管理员 ACL 自动分流)、RDP 远程桌面与 WinRM */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <KeyOutlined style={{ color: "#1677ff" }} />
              <span>2. OpenSSH 公钥分流加固、RDP 远程桌面与 WinRM</span>
            </Space>
          }
          extra={
            <Tag color="cyan">
              默认 Shell: {wi?.openssh_default_shell?.includes("powershell") ? "PowerShell" : "cmd.exe"}
            </Tag>
          }
        >
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            <Alert
              type="info"
              style={{ padding: "3px 8px", fontSize: 11.5 }}
              message="自动遵循 Windows OpenSSH ACL 规范：管理员写入 C:\ProgramData\ssh\administrators_authorized_keys (*S-1-5-32-544)，普通用户写入 ~/.ssh/authorized_keys"
            />
            <div>
              <Checkbox
                checked={plan.enable_ssh_key}
                onChange={(e) => patch({ enable_ssh_key: e.target.checked })}
              >
                <Typography.Text strong>部署 SSH 公钥实现免密登录</Typography.Text>
              </Checkbox>
              <Row gutter={[6, 6]} style={{ marginTop: 4 }}>
                <Col span={7}>
                  <Input
                    size="small"
                    placeholder="目标账号 (如 Administrator)"
                    value={plan.ssh_key?.target_username || ""}
                    onChange={(e) =>
                      patch({
                        enable_ssh_key: true,
                        ssh_key: { ...plan.ssh_key!, target_username: e.target.value },
                      })
                    }
                  />
                </Col>
                <Col span={17}>
                  <Space.Compact size="small" style={{ width: "100%" }}>
                    <Select
                      style={{ width: "100%" }}
                      disabled={plan.ssh_key?.auto_generate_key}
                      placeholder="选择本地私钥文件..."
                      value={plan.ssh_key?.private_key_path || undefined}
                      onChange={(v) =>
                        patch({
                          enable_ssh_key: true,
                          ssh_key: { ...plan.ssh_key!, private_key_path: v, auto_generate_key: false },
                        })
                      }
                      options={localKeys.map((k) => ({
                        value: k.path,
                        label: `${k.name} (${k.key_type})`,
                      }))}
                    />
                    <Button
                      icon={<FolderOpenOutlined />}
                      onClick={async () => {
                        const p = await api.pickPrivateKeyFile(localSshDir || undefined);
                        if (p) {
                          patch({
                            enable_ssh_key: true,
                            ssh_key: { ...plan.ssh_key!, private_key_path: p, auto_generate_key: false },
                          });
                        }
                      }}
                    />
                  </Space.Compact>
                </Col>
              </Row>
              <Space wrap size={12} style={{ marginTop: 4 }}>
                <Checkbox
                  checked={plan.ssh_key?.auto_generate_key ?? false}
                  onChange={(e) =>
                    patch({
                      enable_ssh_key: true,
                      ssh_key: { ...plan.ssh_key!, auto_generate_key: e.target.checked },
                    })
                  }
                >
                  自动生成全新 Ed25519 密钥对
                </Checkbox>
                <Checkbox
                  checked={plan.ssh_key?.overwrite_authorized_keys ?? false}
                  onChange={(e) =>
                    patch({
                      ssh_key: { ...plan.ssh_key!, overwrite_authorized_keys: e.target.checked },
                    })
                  }
                >
                  覆盖旧公钥
                </Checkbox>
              </Space>
            </div>

            <Row gutter={8}>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_ssh_password_policy}
                  onChange={(e) => patch({ enable_ssh_password_policy: e.target.checked })}
                >
                  <span style={{ color: "#cf1322", fontWeight: 600 }}>SSH 密码登录策略</span>
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: "100%", marginTop: 4 }}
                  value={plan.ssh_password_auth}
                  onChange={(v) => patch({ ssh_password_auth: v, enable_ssh_password_policy: true })}
                  options={[
                    { value: "no", label: "关闭密码登录 (仅私钥)" },
                    { value: "yes", label: "允许密码登录" },
                  ]}
                />
              </Col>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_ssh_default_shell}
                  onChange={(e) => patch({ enable_ssh_default_shell: e.target.checked })}
                >
                  <Typography.Text strong>OpenSSH 默认登录 Shell</Typography.Text>
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: "100%", marginTop: 4 }}
                  value={plan.ssh_default_shell}
                  onChange={(v) => patch({ ssh_default_shell: v, enable_ssh_default_shell: true })}
                  options={[
                    { value: "powershell", label: "Windows PowerShell (推荐)" },
                    { value: "cmd", label: "经典 cmd.exe" },
                  ]}
                />
              </Col>
            </Row>

            <Divider style={{ margin: "4px 0" }} />

            <Row gutter={8} align="middle">
              <Col span={15}>
                <Space wrap size={8}>
                  <Checkbox
                    checked={plan.enable_rdp_config}
                    onChange={(e) => patch({ enable_rdp_config: e.target.checked })}
                  >
                    <Typography.Text strong>RDP 远程桌面</Typography.Text>
                  </Checkbox>
                  <Checkbox
                    checked={plan.rdp_enabled}
                    onChange={(e) => patch({ rdp_enabled: e.target.checked, enable_rdp_config: true })}
                  >
                    启用
                  </Checkbox>
                  <Checkbox
                    checked={plan.rdp_nla_enabled}
                    onChange={(e) => patch({ rdp_nla_enabled: e.target.checked, enable_rdp_config: true })}
                  >
                    NLA 验证
                  </Checkbox>
                  <InputNumber
                    size="small"
                    min={1}
                    max={65535}
                    style={{ width: 92 }}
                    addonBefore="端口"
                    value={plan.rdp_port}
                    onChange={(v) =>
                      patch({ rdp_port: Number(v || 3389), enable_rdp_config: true })
                    }
                  />
                </Space>
              </Col>
              <Col span={9}>
                <Checkbox
                  checked={plan.enable_winrm_config}
                  onChange={(e) => patch({ enable_winrm_config: e.target.checked })}
                >
                  <Typography.Text strong>启用 WinRM 远程管理</Typography.Text>
                </Checkbox>
              </Col>
            </Row>
          </Space>
        </Card>
      </Col>

      {/* 容器 3：计算机名、工作组与网络 IP（暂不含 AD 加域） */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <GlobalOutlined style={{ color: "#1677ff" }} />
              <span>3. 计算机名 (ComputerName)、工作组与网卡 IP</span>
            </Space>
          }
          extra={
            <Tag>{wi?.workgroup_or_domain || "WORKGROUP"}</Tag>
          }
        >
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            <Row gutter={8}>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_computer_name}
                  onChange={(e) => patch({ enable_computer_name: e.target.checked })}
                >
                  <Typography.Text strong>计算机名 (最长15位)</Typography.Text>
                </Checkbox>
                <Input
                  size="small"
                  maxLength={15}
                  style={{ marginTop: 4 }}
                  placeholder="例如 WIN-SRV-01"
                  value={plan.computer_name}
                  onChange={(e) =>
                    patch({ computer_name: e.target.value, enable_computer_name: true })
                  }
                />
              </Col>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_workgroup}
                  onChange={(e) => patch({ enable_workgroup: e.target.checked })}
                >
                  <Typography.Text strong>工作组 (Workgroup)</Typography.Text>
                </Checkbox>
                <Input
                  size="small"
                  maxLength={15}
                  style={{ marginTop: 4 }}
                  placeholder="WORKGROUP"
                  value={plan.workgroup}
                  onChange={(e) => patch({ workgroup: e.target.value, enable_workgroup: true })}
                />
              </Col>
            </Row>
            <Space wrap size={12}>
              <Checkbox
                checked={plan.renew_dhcp_hostname}
                onChange={(e) => patch({ renew_dhcp_hostname: e.target.checked })}
              >
                刷新路由器 DHCP 主机名 (ipconfig /renew)
              </Checkbox>
              <Checkbox
                checked={plan.enable_network_discovery}
                onChange={(e) => patch({ enable_network_discovery: e.target.checked })}
              >
                开启网络发现与局域网共享发现
              </Checkbox>
            </Space>
            <Divider style={{ margin: "4px 0" }} />
            <Checkbox
              checked={plan.enable_ip_change}
              onChange={(e) => patch({ enable_ip_change: e.target.checked })}
            >
              <Typography.Text strong>修改网卡 IP（异步收尾执行，切静态 IP 自动重连）</Typography.Text>
            </Checkbox>
            <Row gutter={[6, 6]}>
              <Col span={8}>
                <Select
                  size="small"
                  style={{ width: "100%" }}
                  value={ipCfg.nic_name}
                  onChange={(v) => patch({ enable_ip_change: true, ip_config: { ...ipCfg, nic_name: v } })}
                  options={[
                    { value: "auto", label: "自动主物理网卡" },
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
                  value={ipCfg.mode}
                  onChange={(v) => patch({ enable_ip_change: true, ip_config: { ...ipCfg, mode: v } })}
                  options={[
                    { value: "static", label: "静态 IP" },
                    { value: "dhcp", label: "DHCP" },
                  ]}
                />
              </Col>
              <Col span={4}>
                <InputNumber
                  size="small"
                  min={1}
                  max={4094}
                  placeholder="VLAN"
                  style={{ width: "100%" }}
                  value={ipCfg.vlan_id}
                  onChange={(v) =>
                    patch({
                      enable_ip_change: true,
                      ip_config: { ...ipCfg, vlan_id: v ? Number(v) : undefined },
                    })
                  }
                />
              </Col>
              {ipCfg.mode === "static" && (
                <Col span={7}>
                  <Input
                    size="small"
                    placeholder="192.168.1.50/24"
                    value={ipCfg.ipv4_cidr || ""}
                    onChange={(e) =>
                      patch({ enable_ip_change: true, ip_config: { ...ipCfg, ipv4_cidr: e.target.value } })
                    }
                  />
                </Col>
              )}
              {ipCfg.mode === "static" && (
                <>
                  <Col span={10}>
                    <Input
                      size="small"
                      addonBefore="网关"
                      value={ipCfg.gateway || ""}
                      onChange={(e) =>
                        patch({ enable_ip_change: true, ip_config: { ...ipCfg, gateway: e.target.value } })
                      }
                    />
                  </Col>
                  <Col span={14}>
                    <Input
                      size="small"
                      addonBefore="DNS"
                      value={(ipCfg.dns_servers || []).join(", ")}
                      onChange={(e) =>
                        patch({
                          enable_ip_change: true,
                          ip_config: {
                            ...ipCfg,
                            dns_servers: e.target.value
                              .split(/[,;\s]+/)
                              .map((s) => s.trim())
                              .filter(Boolean),
                          },
                        })
                      }
                    />
                  </Col>
                </>
              )}
              {!isLiveInstallMode && (
                <Col span={24}>
                  <Space size={6}>
                    <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                      60s 死人开关自动回滚倒计时 (0=关闭):
                    </Typography.Text>
                    <InputNumber
                      size="small"
                      min={0}
                      max={600}
                      addonAfter="s"
                      style={{ width: 92 }}
                      value={ipCfg.rollback_timeout_secs ?? 60}
                      onChange={(v) =>
                        patch({
                          ip_config: {
                            ...ipCfg,
                            rollback_timeout_secs: Number(v ?? 60),
                          },
                        })
                      }
                    />
                  </Space>
                </Col>
              )}
            </Row>
          </Space>
        </Card>
      </Col>

      {/* 容器 4：系统基线、电源防休眠、Windows Update 与克隆清理 */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <ToolOutlined style={{ color: "#1677ff" }} />
              <span>4. 时区/NTP、高性能电源防休眠、Windows Update 与基线</span>
            </Space>
          }
          extra={wi ? <Tag>{wi.active_power_plan}</Tag> : null}
        >
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            <Row gutter={6} align="middle">
              <Col span={7}>
                <Checkbox
                  checked={plan.enable_timezone_ntp}
                  onChange={(e) => patch({ enable_timezone_ntp: e.target.checked })}
                >
                  时区与 NTP
                </Checkbox>
              </Col>
              <Col span={9}>
                <Select
                  size="small"
                  style={{ width: "100%" }}
                  value={plan.timezone}
                  onChange={(v) => patch({ timezone: v, enable_timezone_ntp: true })}
                  options={WIN_TIMEZONES}
                />
              </Col>
              <Col span={8}>
                <Input
                  size="small"
                  placeholder="ntp.aliyun.com"
                  value={plan.ntp_server}
                  onChange={(e) => patch({ ntp_server: e.target.value, enable_timezone_ntp: true })}
                />
              </Col>
            </Row>

            <div>
              <Checkbox
                checked={plan.enable_power_policy}
                onChange={(e) => patch({ enable_power_policy: e.target.checked })}
              >
                <Typography.Text strong>服务器电源防休眠策略</Typography.Text>
              </Checkbox>
              <Space wrap size={10} style={{ marginTop: 4, display: "flex" }}>
                <Checkbox
                  checked={plan.set_high_performance_plan}
                  onChange={(e) =>
                    patch({ set_high_performance_plan: e.target.checked, enable_power_policy: true })
                  }
                >
                  高性能电源计划
                </Checkbox>
                <Checkbox
                  checked={plan.disable_hibernate}
                  onChange={(e) =>
                    patch({ disable_hibernate: e.target.checked, enable_power_policy: true })
                  }
                >
                  关休眠 (powercfg -h off)
                </Checkbox>
                <Checkbox
                  checked={plan.disable_sleep_standby}
                  onChange={(e) =>
                    patch({ disable_sleep_standby: e.target.checked, enable_power_policy: true })
                  }
                >
                  禁待机睡眠
                </Checkbox>
                <Checkbox
                  checked={plan.disable_nic_power_save}
                  onChange={(e) =>
                    patch({ disable_nic_power_save: e.target.checked, enable_power_policy: true })
                  }
                >
                  关网卡节能
                </Checkbox>
              </Space>
            </div>

            <Row gutter={8} align="middle">
              <Col span={11}>
                <Checkbox
                  checked={plan.enable_update_policy}
                  onChange={(e) => patch({ enable_update_policy: e.target.checked })}
                >
                  Windows Update 策略
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: "100%", marginTop: 4 }}
                  value={plan.windows_update_policy}
                  onChange={(v) => patch({ windows_update_policy: v, enable_update_policy: true })}
                  options={[
                    { value: "no_auto_reboot", label: "禁止更新后自动重启" },
                    { value: "pause", label: "暂停自动更新" },
                    { value: "disable_service", label: "禁用 wuauserv 服务" },
                  ]}
                />
              </Col>
              <Col span={13}>
                <Checkbox
                  checked={plan.enable_ui_tweaks}
                  onChange={(e) => patch({ enable_ui_tweaks: e.target.checked })}
                >
                  运维体验优化
                </Checkbox>
                <Space direction="vertical" size={2} style={{ marginTop: 2, display: "flex" }}>
                  <Checkbox
                    checked={plan.disable_server_manager_popup}
                    onChange={(e) =>
                      patch({ disable_server_manager_popup: e.target.checked, enable_ui_tweaks: true })
                    }
                  >
                    关闭 Server Manager 自动弹窗
                  </Checkbox>
                  <Checkbox
                    checked={plan.show_file_extensions}
                    onChange={(e) =>
                      patch({ show_file_extensions: e.target.checked, enable_ui_tweaks: true })
                    }
                  >
                    显示文件扩展名与隐藏文件
                  </Checkbox>
                </Space>
              </Col>
            </Row>

            <Space wrap size={12}>
              <Checkbox
                checked={plan.regen_ssh_host_keys}
                onChange={(e) => patch({ regen_ssh_host_keys: e.target.checked })}
              >
                重建 OpenSSH Host Keys (克隆去重)
              </Checkbox>
              <Checkbox
                checked={plan.clean_temp_and_logs}
                onChange={(e) => patch({ clean_temp_and_logs: e.target.checked })}
              >
                清理临时目录缓存
              </Checkbox>
            </Space>

            <Input.TextArea
              rows={2}
              style={{ fontFamily: "Cascadia Mono, Consolas, monospace", fontSize: 11.5 }}
              placeholder="# 可选：自定义后置 PowerShell 脚本"
              value={plan.custom_ps_script}
              onChange={(e) =>
                patch({
                  custom_ps_script: e.target.value,
                  enable_custom_ps_script: !!e.target.value.trim(),
                })
              }
            />
          </Space>
        </Card>
      </Col>

      {/* 容器 5：Windows 可选功能与 Winget 软件管理（Day-2 默认折叠懒加载） */}
      <Col xs={24}>
        <Card
          size="small"
          className={`cluster-card day2-summary-card ${!openFeatures ? "day2-collapsed-body" : ""} ${
            plan.enable_features_mgmt || plan.enable_winget_mgmt ? "day2-card-active" : ""
          }`}
          title={
            <div
              className="day2-card-title-trigger"
              onClick={() => setOpenFeatures((v) => !v)}
            >
              {openFeatures ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
              <AppstoreOutlined style={{ color: "#1677ff" }} />
              <span>5. Windows 可选功能/角色与 Winget 软件管理</span>
              <Tag
                color={plan.enable_features_mgmt || plan.enable_winget_mgmt ? "success" : "default"}
                style={{ margin: 0, fontSize: 11 }}
              >
                {plan.enable_features_mgmt || plan.enable_winget_mgmt ? "已纳入执行" : "未启用"}
              </Tag>
              <Tag color={wi?.has_winget ? "success" : "gold"} style={{ margin: 0, fontSize: 11 }}>
                Winget: {wi?.has_winget ? "就绪" : "未预装"}
              </Tag>
              {(plan.enable_features.length > 0 || plan.disable_features.length > 0 || plan.install_packages.length > 0 || plan.remove_packages.length > 0) && (
                <Tag color={plan.enable_features_mgmt || plan.enable_winget_mgmt ? "blue" : "default"} style={{ margin: 0, fontSize: 11 }}>
                  功能+{plan.enable_features.length}/-{plan.disable_features.length} · 软件+{plan.install_packages.length}/-{plan.remove_packages.length}
                </Tag>
              )}
            </div>
          }
          extra={
            <Button size="small" type="link" onClick={() => setOpenFeatures((v) => !v)}>
              {openFeatures ? "折叠" : "展开配置"}
            </Button>
          }
        >
          {openFeatures && (
          <Row gutter={16}>
            <Col xs={24} lg={11}>
              <Checkbox
                checked={plan.enable_features_mgmt}
                onChange={(e) => patch({ enable_features_mgmt: e.target.checked })}
              >
                <Typography.Text strong>启用 / 禁用 Windows 可选功能与角色</Typography.Text>
              </Checkbox>
              <div style={{ marginTop: 6, maxHeight: 165, overflowY: "auto" }}>
                {WIN_FEATURES_CATALOG.map((fc) => {
                  const remote = wi?.optional_features.find((x) => x.name === fc.name);
                  const en = plan.enable_features.includes(fc.name);
                  const dis = plan.disable_features.includes(fc.name);
                  return (
                    <div
                      key={fc.name}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        padding: "3px 4px",
                        borderBottom: "1px dashed #e2e8f0",
                        fontSize: 12,
                      }}
                    >
                      <span>
                        <strong>{fc.desc}</strong>{" "}
                        <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                          ({fc.name})
                        </Typography.Text>
                      </span>
                      <Space size={8}>
                        {remote && (
                          <Tag color={remote.enabled ? "success" : "default"} style={{ margin: 0, fontSize: 10.5 }}>
                            {remote.enabled ? "已启用" : "未启用"}
                          </Tag>
                        )}
                        <Checkbox
                          checked={en}
                          onChange={(e) => {
                            const nextEn = e.target.checked
                              ? [...plan.enable_features.filter((x) => x !== fc.name), fc.name]
                              : plan.enable_features.filter((x) => x !== fc.name);
                            const nextDis = plan.disable_features.filter((x) => x !== fc.name);
                            patch({
                              enable_features_mgmt: nextEn.length > 0 || nextDis.length > 0,
                              enable_features: nextEn,
                              disable_features: nextDis,
                            });
                          }}
                        >
                          启用
                        </Checkbox>
                        <Checkbox
                          checked={dis}
                          onChange={(e) => {
                            const nextDis = e.target.checked
                              ? [...plan.disable_features.filter((x) => x !== fc.name), fc.name]
                              : plan.disable_features.filter((x) => x !== fc.name);
                            const nextEn = plan.enable_features.filter((x) => x !== fc.name);
                            patch({
                              enable_features_mgmt: nextEn.length > 0 || nextDis.length > 0,
                              enable_features: nextEn,
                              disable_features: nextDis,
                            });
                          }}
                        >
                          <span style={{ color: "#cf1322" }}>关闭</span>
                        </Checkbox>
                      </Space>
                    </div>
                  );
                })}
              </div>
            </Col>
            <Col xs={24} lg={13}>
              <Space wrap size={8} style={{ marginBottom: 6 }}>
                <Checkbox
                  checked={plan.enable_winget_mgmt}
                  onChange={(e) => patch({ enable_winget_mgmt: e.target.checked })}
                >
                  <Typography.Text strong>Winget 源加速与批量软件装卸</Typography.Text>
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: 170 }}
                  value={plan.winget_mirror}
                  onChange={(v) => patch({ winget_mirror: v, enable_winget_mgmt: true })}
                  options={[
                    { value: "keep", label: "保持当前 Winget 源" },
                    { value: "ustc", label: "中科大 Winget 镜像源" },
                    { value: "official", label: "重置微软官方源" },
                  ]}
                />
                <Space.Compact size="small">
                  <Input
                    style={{ width: 165 }}
                    placeholder="自定义 Winget ID..."
                    value={customPkg}
                    onChange={(e) => setCustomPkg(e.target.value)}
                  />
                  <Button
                    icon={<PlusOutlined />}
                    onClick={() => {
                      const v = customPkg.trim();
                      if (!v) return;
                      patch({
                        enable_winget_mgmt: true,
                        install_packages: Array.from(new Set([...plan.install_packages, v])),
                      });
                      setCustomPkg("");
                    }}
                  >
                    加入安装
                  </Button>
                </Space.Compact>
              </Space>
              <div style={{ maxHeight: 165, overflowY: "auto" }}>
                {WINGET_CATALOG.map((p) => {
                  const inst = plan.install_packages.includes(p.id);
                  const rem = plan.remove_packages.includes(p.id);
                  return (
                    <div
                      key={p.id}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        padding: "3px 4px",
                        borderBottom: "1px dashed #e2e8f0",
                        fontSize: 12,
                      }}
                    >
                      <span>
                        <strong>{p.id}</strong>{" "}
                        <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                          {p.desc}
                        </Typography.Text>
                      </span>
                      <Space size={10}>
                        <Checkbox
                          checked={inst}
                          onChange={(e) => {
                            const nextI = e.target.checked
                              ? [...plan.install_packages.filter((x) => x !== p.id), p.id]
                              : plan.install_packages.filter((x) => x !== p.id);
                            patch({
                              enable_winget_mgmt: nextI.length > 0 || plan.remove_packages.length > 0,
                              install_packages: nextI,
                              remove_packages: plan.remove_packages.filter((x) => x !== p.id),
                            });
                          }}
                        >
                          安装
                        </Checkbox>
                        <Checkbox
                          checked={rem}
                          onChange={(e) => {
                            const nextR = e.target.checked
                              ? [...plan.remove_packages.filter((x) => x !== p.id), p.id]
                              : plan.remove_packages.filter((x) => x !== p.id);
                            patch({
                              enable_winget_mgmt: plan.install_packages.length > 0 || nextR.length > 0,
                              remove_packages: nextR,
                              install_packages: plan.install_packages.filter((x) => x !== p.id),
                            });
                          }}
                        >
                          <span style={{ color: "#cf1322" }}>卸载</span>
                        </Checkbox>
                      </Space>
                    </div>
                  );
                })}
              </div>
            </Col>
          </Row>
          )}
        </Card>
      </Col>

      {/* 容器 6：Windows Defender 防火墙（Day-2 默认折叠懒加载） */}
      <Col xs={24}>
        <Card
          size="small"
          className={`cluster-card day2-summary-card ${!openFirewall ? "day2-collapsed-body" : ""} ${
            plan.enable_firewall_mgmt ? "day2-card-active" : ""
          }`}
          title={
            <div className="day2-card-title-trigger" onClick={() => setOpenFirewall((v) => !v)}>
              {openFirewall ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
              <SafetyCertificateOutlined style={{ color: "#1677ff" }} />
              <span>6. Windows Defender 防火墙（三大 Profile · 端口规则 · 60s 死人开关回滚）</span>
              <Tag
                color={plan.enable_firewall_mgmt ? "success" : "default"}
                style={{ margin: 0, fontSize: 11 }}
              >
                {plan.enable_firewall_mgmt ? "已纳入执行" : "未启用"}
              </Tag>
              {wi?.firewall_profiles.map((fp) => (
                <Tag key={fp.name} color={fp.enabled ? "success" : "warning"} style={{ margin: 0, fontSize: 11 }}>
                  {fp.name}: {fp.enabled ? "开" : "关"}
                </Tag>
              ))}
              {fwCfg.add_rules.length > 0 && (
                <Tag color={plan.enable_firewall_mgmt ? "green" : "default"} style={{ margin: 0, fontSize: 11 }}>
                  +{fwCfg.add_rules.length}
                </Tag>
              )}
            </div>
          }
          extra={
            <Space size={6}>
              {!isLiveInstallMode && openFirewall && (
                <>
                  <Button size="small" icon={<ReloadOutlined />} onClick={onRefreshProbe}>
                    重读
                  </Button>
                  <Button
                    size="small"
                    type="primary"
                    icon={<PlayCircleOutlined />}
                    loading={fwBusy}
                    onClick={handleApplyFwNow}
                  >
                    立即应用防火墙
                  </Button>
                </>
              )}
              <Button size="small" type="link" onClick={() => setOpenFirewall((v) => !v)}>
                {openFirewall ? "折叠" : "展开配置"}
              </Button>
            </Space>
          }
        >
          {openFirewall && (
          <Row gutter={14}>
            <Col xs={24} lg={11}>
              <Space direction="vertical" size={8} style={{ width: "100%" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                  <Checkbox
                    checked={plan.enable_firewall_mgmt}
                    onChange={(e) => patch({ enable_firewall_mgmt: e.target.checked })}
                  >
                    <Typography.Text strong>纳入初始化计划</Typography.Text>
                  </Checkbox>
                  {!isLiveInstallMode && (
                    <Space size={4}>
                      <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                        死人开关回滚:
                      </Typography.Text>
                      <InputNumber
                        size="small"
                        min={0}
                        max={600}
                        addonAfter="s"
                        style={{ width: 82 }}
                        value={fwCfg.rollback_timeout_secs ?? 60}
                        onChange={(v) =>
                          patch({
                            firewall_mgmt: {
                              ...fwCfg,
                              rollback_timeout_secs: Number(v ?? 60),
                            },
                          })
                        }
                      />
                    </Space>
                  )}
                </div>
                <Row gutter={6}>
                  <Col span={12}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={fwCfg.profile_action}
                      onChange={(v) =>
                        patch({ enable_firewall_mgmt: true, firewall_mgmt: { ...fwCfg, profile_action: v } })
                      }
                      options={[
                        { value: "keep", label: "配置文件开关：保持不变" },
                        { value: "enable", label: "启用所选 Profile 防火墙" },
                        { value: "disable", label: "关闭所选 Profile 防火墙" },
                      ]}
                    />
                  </Col>
                  <Col span={12}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={fwCfg.icmp_ping_action}
                      onChange={(v) =>
                        patch({ enable_firewall_mgmt: true, firewall_mgmt: { ...fwCfg, icmp_ping_action: v } })
                      }
                      options={[
                        { value: "keep", label: "ICMPv4 Ping：保持不变" },
                        { value: "allow", label: "允许被 Ping (ICMPv4)" },
                        { value: "deny", label: "禁止被 Ping" },
                      ]}
                    />
                  </Col>
                </Row>
                <Checkbox.Group
                  value={fwCfg.target_profiles}
                  options={["Domain", "Private", "Public"]}
                  onChange={(vals) =>
                    patch({ firewall_mgmt: { ...fwCfg, target_profiles: vals as string[] } })
                  }
                />
                <Space wrap size={4}>
                  {[
                    { label: "+放行 Ping", r: { action: "allow" as const, protocol: "icmp" as const, port: "", source: "", direction: "in" as const, zone: "", comment: "Allow ICMPv4 Ping" } },
                    { label: "+RDP(3389)", r: { action: "allow" as const, protocol: "tcp" as const, port: "3389", source: "", direction: "in" as const, zone: "", comment: "RDP" } },
                    { label: "+SMB(445)", r: { action: "allow" as const, protocol: "tcp" as const, port: "445", source: "", direction: "in" as const, zone: "", comment: "SMB" } },
                    { label: "+WinRM(5985)", r: { action: "allow" as const, protocol: "tcp" as const, port: "5985", source: "", direction: "in" as const, zone: "", comment: "WinRM HTTP" } },
                    { label: "+HTTP(80)", r: { action: "allow" as const, protocol: "tcp" as const, port: "80", source: "", direction: "in" as const, zone: "", comment: "HTTP" } },
                    { label: "+HTTPS(443)", r: { action: "allow" as const, protocol: "tcp" as const, port: "443", source: "", direction: "in" as const, zone: "", comment: "HTTPS" } },
                  ].map((x) => (
                    <Button key={x.label} size="small" style={{ fontSize: 11, height: 22 }} onClick={() => addFwRule(x.r)}>
                      {x.label}
                    </Button>
                  ))}
                </Space>
                <Row gutter={6}>
                  <Col span={6}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={fwAction}
                      onChange={setFwAction}
                      options={[
                        { value: "allow", label: "允许" },
                        { value: "deny", label: "阻止" },
                      ]}
                    />
                  </Col>
                  <Col span={5}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={fwProto}
                      onChange={setFwProto}
                      options={[
                        { value: "tcp", label: "TCP" },
                        { value: "udp", label: "UDP" },
                        { value: "both", label: "TCP+UDP" },
                      ]}
                    />
                  </Col>
                  <Col span={7}>
                    <Input size="small" placeholder="端口 如 8080" value={fwPort} onChange={(e) => setFwPort(e.target.value)} />
                  </Col>
                  <Col span={6}>
                    <Button
                      size="small"
                      block
                      type="primary"
                      ghost
                      icon={<PlusOutlined />}
                      onClick={() => {
                        if (!fwPort.trim()) return;
                        addFwRule({
                          action: fwAction,
                          protocol: fwProto,
                          port: fwPort.trim(),
                          source: fwSource.trim(),
                          direction: "in",
                          zone: "",
                          comment: fwComment.trim() || `Port ${fwPort.trim()}`,
                        });
                        setFwPort("");
                        setFwSource("");
                        setFwComment("");
                      }}
                    >
                      添加
                    </Button>
                  </Col>
                </Row>
                {fwCfg.add_rules.length > 0 && (
                  <Space wrap size={4}>
                    {fwCfg.add_rules.map((r, i) => (
                      <Tag
                        key={i}
                        closable
                        color={r.action === "allow" ? "green" : "red"}
                        onClose={() =>
                          patch({
                            firewall_mgmt: {
                              ...fwCfg,
                              add_rules: fwCfg.add_rules.filter((_, idx) => idx !== i),
                            },
                          })
                        }
                      >
                        {r.action.toUpperCase()} {r.port || "ICMP"}/{r.protocol} ({r.comment})
                      </Tag>
                    ))}
                  </Space>
                )}
              </Space>
            </Col>
            <Col xs={24} lg={13}>
              <div style={{ maxHeight: 195, overflowY: "auto", border: "1px solid #e2e8f0", borderRadius: 6, padding: 6 }}>
                {(probe.firewall_info?.rules || []).length === 0 ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {isLiveInstallMode ? "装机首启时将按左侧规则创建 Windows Defender 入站规则。" : "暂无预读规则，请点击右上角“重读”。"}
                  </Typography.Text>
                ) : (
                  probe.firewall_info!.rules.map((r) => (
                    <div
                      key={r.id}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        fontSize: 11.5,
                        padding: "3px 4px",
                        borderBottom: "1px solid #f1f5f9",
                      }}
                    >
                      <span>
                        <Tag color={r.action === "ALLOW" ? "success" : "error"} style={{ margin: 0, fontSize: 10 }}>
                          {r.action}
                        </Tag>{" "}
                        <strong>{r.port_or_service}/{r.protocol}</strong>{" "}
                        <Typography.Text type="secondary">{r.comment || r.id}</Typography.Text>
                      </span>
                      {r.is_ssh_protected ? (
                        <Tag color="blue" style={{ margin: 0, fontSize: 10 }}>SSH/RDP保护</Tag>
                      ) : (
                        <Checkbox
                          checked={fwCfg.remove_rule_names.includes(r.id)}
                          onChange={(e) => {
                            const nextRem = e.target.checked
                              ? [...fwCfg.remove_rule_names, r.id]
                              : fwCfg.remove_rule_names.filter((x) => x !== r.id);
                            patch({
                              enable_firewall_mgmt: true,
                              firewall_mgmt: { ...fwCfg, remove_rule_names: nextRem },
                            });
                          }}
                        >
                          <span style={{ color: "#cf1322", fontSize: 11 }}>删除</span>
                        </Checkbox>
                      )}
                    </div>
                  ))
                )}
              </div>
            </Col>
          </Row>
          )}
        </Card>
      </Col>

      {/* 容器 7：磁盘分区、盘符 C:/D:、NTFS/ReFS 与 Pagefile（Day-2 默认折叠懒加载 + 强防呆） */}
      <Col xs={24}>
        <Card
          size="small"
          className={`cluster-card day2-summary-card ${!openStorage ? "day2-collapsed-body" : ""} ${
            destructiveWinTasks.length > 0
              ? "day2-card-danger"
              : (plan.enable_storage_mgmt && plan.storage_tasks.length > 0) || plan.enable_pagefile
                ? "day2-card-active"
                : ""
          }`}
          title={
            <div className="day2-card-title-trigger" onClick={() => setOpenStorage((v) => !v)}>
              {openStorage ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
              <HddOutlined style={{ color: "#1677ff" }} />
              <span>7. 磁盘分区、盘符分配 (C:~Z:)、NTFS/ReFS 与虚拟内存 Pagefile</span>
              <Tag
                color={
                  (plan.enable_storage_mgmt && plan.storage_tasks.length > 0) || plan.enable_pagefile
                    ? "success"
                    : "default"
                }
                style={{ margin: 0, fontSize: 11 }}
              >
                {(plan.enable_storage_mgmt && plan.storage_tasks.length > 0) || plan.enable_pagefile
                  ? "已纳入执行"
                  : "未启用"}
              </Tag>
              {wi && <Tag style={{ margin: 0, fontSize: 11 }}>磁盘: {wi.disks.length}</Tag>}
              {plan.storage_tasks.length > 0 && (
                <Tag color="warning" style={{ margin: 0, fontSize: 11 }}>待执行: {plan.storage_tasks.length}</Tag>
              )}
              {destructiveWinTasks.length > 0 && (
                <Tag color="error" style={{ margin: 0, fontSize: 11, fontWeight: 600 }}>
                  含高危抹盘任务
                </Tag>
              )}
            </div>
          }
          extra={
            <Space size={6}>
              {!isLiveInstallMode && openStorage ? (
                <Button
                  size="small"
                  type="primary"
                  danger={destructiveWinTasks.length > 0}
                  loading={stBusy}
                  disabled={plan.storage_tasks.length === 0}
                  onClick={handleApplyStorageClick}
                >
                  立即执行磁盘任务 ({plan.storage_tasks.length})
                </Button>
              ) : isLiveInstallMode ? (
                <Tag color="purple" style={{ margin: 0 }}>支持装机期 C:/D: 拆分</Tag>
              ) : null}
              <Button size="small" type="link" onClick={() => setOpenStorage((v) => !v)}>
                {openStorage ? "折叠" : "展开配置"}
              </Button>
            </Space>
          }
        >
          {openStorage && (
          <Row gutter={14}>
            <Col xs={24} lg={11}>
              <Space direction="vertical" size={8} style={{ width: "100%" }}>
                {isLiveInstallMode && (
                  <Alert
                    type="success"
                    style={{ padding: "4px 8px" }}
                    message={
                      <Space wrap size={8}>
                        <span>装机期系统盘 C: 容量 (GB)：</span>
                        <InputNumber
                          size="small"
                          min={20}
                          max={2000}
                          placeholder="留空=100%整盘"
                          value={plan.install_c_drive_gb}
                          onChange={(v) => patch({ install_c_drive_gb: v ? Number(v) : undefined })}
                        />
                        <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                          填如 120 则剩余空间自动建 NTFS D: (DATA)
                        </Typography.Text>
                      </Space>
                    }
                  />
                )}
                <Row gutter={6}>
                  <Col span={9}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={stOp}
                      onChange={setStOp}
                      options={[
                        { value: "init_disk", label: "副盘 GPT 初始化 + 格式化" },
                        { value: "format_volume", label: "格式化现有分区卷" },
                        { value: "change_letter", label: "更改盘符 (D:~Z:)" },
                      ]}
                    />
                  </Col>
                  <Col span={7}>
                    {wi && wi.disks.length > 0 ? (
                      <Select
                        size="small"
                        style={{ width: "100%" }}
                        placeholder={
                          usableDataDisks.length === 0
                            ? "无可用非系统数据盘"
                            : "选择副数据盘"
                        }
                        value={stDiskNum}
                        onChange={(v) => setStDiskNum(Number(v))}
                        options={wi.disks.map((dk) => ({
                          value: dk.number,
                          disabled: dk.is_boot || dk.is_system,
                          label: (
                            <Space size={4}>
                              {(dk.is_boot || dk.is_system) && <LockOutlined style={{ color: "#cf1322" }} />}
                              <span>Disk {dk.number} ({fmtBytes(dk.size_bytes)})</span>
                              {(dk.is_boot || dk.is_system) && <Tag color="red" style={{ margin: 0, fontSize: 10 }}>系统盘禁用</Tag>}
                            </Space>
                          ),
                        }))}
                      />
                    ) : (
                      <InputNumber
                        size="small"
                        min={1}
                        max={64}
                        addonBefore="Disk"
                        placeholder="盘号"
                        style={{ width: "100%" }}
                        value={stDiskNum}
                        onChange={(v) =>
                          setStDiskNum(v !== null && v !== undefined ? Number(v) : undefined)
                        }
                      />
                    )}
                  </Col>
                  {stOp !== "init_disk" && (
                    <Col span={4}>
                      <InputNumber
                        size="small"
                        min={1}
                        max={32}
                        addonBefore="P"
                        style={{ width: "100%" }}
                        value={stPartNum}
                        onChange={(v) => setStPartNum(Number(v ?? 1))}
                      />
                    </Col>
                  )}
                  <Col span={4}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={stFs}
                      onChange={setStFs}
                      options={[
                        { value: "NTFS", label: "NTFS" },
                        { value: "ReFS", label: "ReFS" },
                        { value: "exFAT", label: "exFAT" },
                        { value: "FAT32", label: "FAT32" },
                      ]}
                    />
                  </Col>
                </Row>
                <Row gutter={6}>
                  <Col span={7}>
                    <Input
                      size="small"
                      addonBefore="盘符"
                      maxLength={2}
                      value={stLetter}
                      onChange={(e) => setStLetter(e.target.value)}
                    />
                  </Col>
                  <Col span={9}>
                    <Input
                      size="small"
                      addonBefore="卷标"
                      value={stLabel}
                      onChange={(e) => setStLabel(e.target.value)}
                    />
                  </Col>
                  <Col span={8}>
                    <Button
                      size="small"
                      block
                      type="primary"
                      ghost
                      icon={<PlusOutlined />}
                      disabled={
                        stDiskNum === undefined ||
                        (Boolean(wi && wi.disks.length > 0) && usableDataDisks.length === 0)
                      }
                      onClick={handleAddWinStorageTask}
                    >
                      加入任务队列
                    </Button>
                  </Col>
                </Row>
                {plan.storage_tasks.length > 0 && (
                  <Space wrap size={4}>
                    {plan.storage_tasks.map((t, i) => (
                      <Tag
                        key={i}
                        closable
                        color="red"
                        onClose={() => {
                          const next = plan.storage_tasks.filter((_, idx) => idx !== i);
                          patch({ storage_tasks: next, enable_storage_mgmt: next.length > 0 });
                        }}
                      >
                        Disk {t.disk_number} {t.op_type} {t.drive_letter}: {t.fs_type} ({t.label})
                      </Tag>
                    ))}
                  </Space>
                )}
                <Divider style={{ margin: "4px 0" }} />
                <Space wrap size={8}>
                  <Checkbox
                    checked={plan.enable_pagefile}
                    onChange={(e) => patch({ enable_pagefile: e.target.checked })}
                  >
                    <Typography.Text strong>虚拟内存 Pagefile.sys</Typography.Text>
                  </Checkbox>
                  <Select
                    size="small"
                    style={{ width: 130 }}
                    value={plan.pagefile_mode}
                    onChange={(v) => patch({ pagefile_mode: v, enable_pagefile: true })}
                    options={[
                      { value: "auto", label: "系统自动管理" },
                      { value: "fixed", label: "指定盘符固定大小" },
                    ]}
                  />
                  {plan.pagefile_mode === "fixed" && (
                    <>
                      <Input
                        size="small"
                        style={{ width: 68 }}
                        addonBefore="盘"
                        value={plan.pagefile_drive}
                        onChange={(e) => patch({ pagefile_drive: e.target.value, enable_pagefile: true })}
                      />
                      <InputNumber
                        size="small"
                        min={512}
                        max={262144}
                        addonAfter="MB"
                        style={{ width: 120 }}
                        value={plan.pagefile_size_mb}
                        onChange={(v) => patch({ pagefile_size_mb: Number(v || 4096), enable_pagefile: true })}
                      />
                    </>
                  )}
                </Space>
              </Space>
            </Col>
            <Col xs={24} lg={13}>
              <div style={{ maxHeight: 195, overflowY: "auto", border: "1px solid #e2e8f0", borderRadius: 6, padding: 6 }}>
                {(wi?.disks || []).length === 0 ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {isLiveInstallMode ? "装机期间系统引导盘由上方容器 0 指定，可在安装完成后直连查看全部盘符。" : "未读取到磁盘拓扑"}
                  </Typography.Text>
                ) : (
                  wi!.disks.map((dk) => (
                    <div key={dk.number} style={{ marginBottom: 6, padding: 6, background: "#f8fafc", borderRadius: 4, border: dk.is_boot || dk.is_system ? "1px solid #bfdbfe" : "1px solid #bbf7d0" }}>
                      <Space wrap size={5}>
                        <Typography.Text strong style={{ fontSize: 12 }}>Disk {dk.number}: {dk.friendly_name}</Typography.Text>
                        <Tag style={{ margin: 0, fontSize: 10.5 }}>{fmtBytes(dk.size_bytes)}</Tag>
                        <Tag style={{ margin: 0, fontSize: 10.5 }}>{dk.partition_style}</Tag>
                        {dk.is_boot || dk.is_system ? <Tag color="blue" style={{ margin: 0, fontSize: 10.5 }}>系统盘锁定</Tag> : <Tag color="success" style={{ margin: 0, fontSize: 10.5 }}>数据盘</Tag>}
                      </Space>
                      {dk.partitions.map((pt) => (
                        <div key={pt.number} style={{ paddingLeft: 14, fontSize: 11.5, marginTop: 2 }}>
                          分区 {pt.number}: <strong>{pt.drive_letter ? `${pt.drive_letter}:` : "(无盘符)"}</strong> · {fmtBytes(pt.size_bytes)} · {pt.fs_type || "RAW"} {pt.label && `[${pt.label}]`}
                        </div>
                      ))}
                    </div>
                  ))
                )}
              </div>
            </Col>
          </Row>
          )}
        </Card>
      </Col>

      {/* 容器 8：开机计划任务 (.ps1 / .bat)（Day-2 默认折叠懒加载） */}
      <Col xs={24}>
        <Card
          size="small"
          className={`cluster-card day2-summary-card ${!openTasks ? "day2-collapsed-body" : ""} ${
            plan.enable_scheduled_task ? "day2-card-active" : ""
          }`}
          title={
            <div className="day2-card-title-trigger" onClick={() => setOpenTasks((v) => !v)}>
              {openTasks ? <DownOutlined style={{ fontSize: 11 }} /> : <RightOutlined style={{ fontSize: 11 }} />}
              <OrderedListOutlined style={{ color: "#1677ff" }} />
              <span>8. 开机计划任务部署 (Scheduled Tasks · .ps1 / .bat · SYSTEM 无登录后台启动)</span>
              <Tag
                color={plan.enable_scheduled_task ? "success" : "default"}
                style={{ margin: 0, fontSize: 11 }}
              >
                {plan.enable_scheduled_task ? "已纳入执行" : "未启用"}
              </Tag>
              {wi && <Tag style={{ margin: 0, fontSize: 11 }}>已预读: {wi.scheduled_tasks.length}</Tag>}
            </div>
          }
          extra={
            <Space size={6}>
              {openTasks && (
                <Button size="small" icon={<FolderOpenOutlined />} onClick={handlePickScript}>
                  选择本地 .ps1 / .bat 脚本
                </Button>
              )}
              <Button size="small" type="link" onClick={() => setOpenTasks((v) => !v)}>
                {openTasks ? "折叠" : "展开配置"}
              </Button>
            </Space>
          }
        >
          {openTasks && (
          <Row gutter={14}>
            <Col xs={24} lg={13}>
              <Checkbox
                checked={plan.enable_scheduled_task}
                onChange={(e) => patch({ enable_scheduled_task: e.target.checked })}
              >
                <Typography.Text strong>注册开机自启计划任务 (\LinuxInit\)</Typography.Text>
              </Checkbox>
              <Row gutter={[6, 6]} style={{ marginTop: 6 }}>
                <Col span={7}>
                  <Input
                    size="small"
                    addonBefore="任务名"
                    value={plan.scheduled_task?.name || ""}
                    onChange={(e) =>
                      patch({
                        enable_scheduled_task: true,
                        scheduled_task: { ...plan.scheduled_task!, name: e.target.value },
                      })
                    }
                  />
                </Col>
                <Col span={5}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    value={plan.scheduled_task?.script_kind || "ps1"}
                    onChange={(v) =>
                      patch({
                        enable_scheduled_task: true,
                        scheduled_task: { ...plan.scheduled_task!, script_kind: v },
                      })
                    }
                    options={[
                      { value: "ps1", label: "PowerShell (.ps1)" },
                      { value: "bat", label: "批处理 (.bat)" },
                    ]}
                  />
                </Col>
                <Col span={6}>
                  <Input
                    size="small"
                    addonBefore="身份"
                    value={plan.scheduled_task?.run_as_user || "SYSTEM"}
                    onChange={(e) =>
                      patch({
                        scheduled_task: { ...plan.scheduled_task!, run_as_user: e.target.value },
                      })
                    }
                  />
                </Col>
                <Col span={6}>
                  <InputNumber
                    size="small"
                    min={0}
                    max={3600}
                    addonBefore="延迟"
                    addonAfter="s"
                    style={{ width: "100%" }}
                    value={plan.scheduled_task?.delay_sec ?? 0}
                    onChange={(v) =>
                      patch({
                        scheduled_task: { ...plan.scheduled_task!, delay_sec: Number(v || 0) },
                      })
                    }
                  />
                </Col>
              </Row>
              <Input.TextArea
                rows={4}
                style={{ marginTop: 6, fontFamily: "Cascadia Mono, Consolas, monospace", fontSize: 12 }}
                value={plan.scheduled_task?.script_content || ""}
                onChange={(e) =>
                  patch({
                    enable_scheduled_task: true,
                    scheduled_task: { ...plan.scheduled_task!, script_content: e.target.value },
                  })
                }
              />
              <Checkbox
                style={{ marginTop: 4 }}
                checked={plan.scheduled_task?.run_immediately ?? false}
                onChange={(e) =>
                  patch({
                    scheduled_task: { ...plan.scheduled_task!, run_immediately: e.target.checked },
                  })
                }
              >
                部署完成后立即试跑一次
              </Checkbox>
            </Col>
            <Col xs={24} lg={11}>
              <div style={{ maxHeight: 175, overflowY: "auto", border: "1px solid #e2e8f0", borderRadius: 6, padding: 6 }}>
                {(wi?.scheduled_tasks || []).length === 0 ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    暂无已预读的开机触发计划任务
                  </Typography.Text>
                ) : (
                  wi!.scheduled_tasks.map((tk) => (
                    <div
                      key={`${tk.path}${tk.name}`}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        padding: "3px 4px",
                        borderBottom: "1px dashed #e2e8f0",
                        fontSize: 11.5,
                      }}
                    >
                      <span>
                        <Tag color={tk.is_managed ? "green" : "default"} style={{ margin: 0, fontSize: 10 }}>
                          {tk.is_managed ? "本工具" : "系统"}
                        </Tag>{" "}
                        <strong>{tk.name}</strong> ({tk.run_as})
                      </span>
                      {tk.is_managed && (
                        <Popconfirm title={`删除计划任务 ${tk.name}?`} onConfirm={() => handleRemoveTask(tk.name)}>
                          <Button
                            size="small"
                            type="link"
                            danger
                            loading={removingTask === tk.name}
                            icon={<DeleteOutlined />}
                          />
                        </Popconfirm>
                      )}
                    </div>
                  ))
                )}
              </div>
            </Col>
          </Row>
          )}
        </Card>
      </Col>

      {/* 高危磁盘擦除/格式化：输入目标设备名二次强防呆弹窗 */}
      <Modal
        open={wipeConfirmOpen}
        onCancel={() => !stBusy && setWipeConfirmOpen(false)}
        closable={!stBusy}
        maskClosable={false}
        title={
          <Space>
            <ExclamationCircleFilled style={{ color: "#ef4444" }} />
            <span style={{ color: "#cf1322", fontWeight: 700 }}>
              高危抹盘/格式化二次确认（输入设备名解锁）
            </span>
          </Space>
        }
        footer={[
          <Button key="cancel" disabled={stBusy} onClick={() => setWipeConfirmOpen(false)}>
            取消操作
          </Button>,
          <Button
            key="confirm"
            type="primary"
            danger
            loading={stBusy}
            disabled={wipeConfirmInput.trim() !== requiredWinConfirmTarget}
            onClick={executeWinStorageNow}
          >
            确认永久擦除并执行 ({plan.storage_tasks.length} 项)
          </Button>,
        ]}
      >
        <Space direction="vertical" size={10} style={{ width: "100%" }}>
          <Alert
            type="error"
            showIcon
            message="即将对目标 Windows 磁盘执行不可逆的初始化 / 格式化操作，磁盘上的全部现有数据将被永久销毁！"
            description={
              <div style={{ fontSize: 12 }}>
                待执行高危任务：
                {destructiveWinTasks.map((t, i) => (
                  <div key={i}>
                    • <strong>Disk {t.disk_number}</strong> ({t.op_type === "init_disk" ? "GPT 整盘初始化" : `格式化分区 P${t.partition_number}`}) → {t.drive_letter}: ({t.fs_type})
                  </div>
                ))}
              </div>
            }
          />
          <div>
            <Typography.Text strong style={{ fontSize: 12.5 }}>
              请输入目标设备名 <Typography.Text code>{requiredWinConfirmTarget}</Typography.Text> 以确认继续：
            </Typography.Text>
            <Input
              style={{ marginTop: 6 }}
              placeholder={`请输入 ${requiredWinConfirmTarget}`}
              value={wipeConfirmInput}
              onChange={(e) => setWipeConfirmInput(e.target.value)}
            />
          </div>
        </Space>
      </Modal>
    </Row>
  );
};
