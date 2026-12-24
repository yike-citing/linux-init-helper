import React, { useState } from "react";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Divider,
  Input,
  InputNumber,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from "antd";
import {
  AppstoreOutlined,
  CloudServerOutlined,
  FolderOpenOutlined,
  GlobalOutlined,
  HddOutlined,
  KeyOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  SafetyCertificateOutlined,
  UserOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  EsxiDatastoreTaskSpec,
  EsxiInitPlan,
  EsxiRulesetUpdateSpec,
  HostProbeInfo,
  LocalKeyFileCandidate,
} from "../types";

interface Props {
  tabId: string;
  probe: HostProbeInfo;
  isLiveInstallMode: boolean;
  plan: EsxiInitPlan;
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  onChange: (next: EsxiInitPlan) => void;
  onProbeUpdated: (p: HostProbeInfo) => void;
}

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

export const EsxiWorkspace: React.FC<Props> = ({
  tabId,
  probe,
  isLiveInstallMode,
  plan,
  localKeys,
  localSshDir,
  onChange,
  onProbeUpdated,
}) => {
  const ei = probe.esxi_info;
  const patch = (p: Partial<EsxiInitPlan>) => onChange({ ...plan, ...p });

  const [pgName, setPgName] = useState("");
  const [pgVswitch, setPgVswitch] = useState("vSwitch0");
  const [pgVlan, setPgVlan] = useState<number>(10);

  const [dsOp, setDsOp] = useState<"rename_datastore" | "create_vmfs6">("rename_datastore");
  const [dsOldName, setDsOldName] = useState("datastore1");
  const [dsNewName, setDsNewName] = useState("");
  const [dsDevId, setDsDevId] = useState("");
  const [dsMarkSsd, setDsMarkSsd] = useState(false);
  const [stBusy, setStBusy] = useState(false);

  const [fwBusy, setFwBusy] = useState(false);
  const [rmVib, setRmVib] = useState("");

  const ipCfg = plan.ip_config || {
    nic_name: "vmk0",
    mode: "static" as const,
    ipv4_cidr: "",
    gateway: "",
    dns_servers: ["223.5.5.5"],
  };

  const handleApplyDsNow = async () => {
    if (plan.datastore_tasks.length === 0) return;
    setStBusy(true);
    try {
      const updated = await api.applyTabEsxiStorageNow(tabId, plan.datastore_tasks);
      onProbeUpdated(updated);
      patch({ datastore_tasks: [], enable_storage_mgmt: false });
      message.success("ESXi VMFS-6 数据存储任务已执行");
    } catch (e) {
      message.error(String(e));
    } finally {
      setStBusy(false);
    }
  };

  const handleApplyFwNow = async () => {
    if (plan.firewall_rulesets.length === 0) return;
    setFwBusy(true);
    try {
      const updated = await api.applyTabEsxiFirewallNow(tabId, plan.firewall_rulesets);
      onProbeUpdated(updated);
      patch({ firewall_rulesets: [], enable_firewall_mgmt: false });
      message.success("ESXi 防火墙 Rulesets 已更新");
    } catch (e) {
      message.error(String(e));
    } finally {
      setFwBusy(false);
    }
  };

  const upsertRuleset = (spec: EsxiRulesetUpdateSpec) => {
    const rest = plan.firewall_rulesets.filter((x) => x.id !== spec.id);
    patch({
      enable_firewall_mgmt: true,
      firewall_rulesets: [...rest, spec],
    });
  };

  return (
    <Row gutter={[12, 12]}>
      {isLiveInstallMode && (
        <Col xs={24}>
          <Alert
            type="info"
            showIcon
            message="VMware ESXi 裸机装机联动态：以下 6 大容器配置将直接编译进 KS.CFG 的 %firstboot 脚本，在 ESXi 首次启动时自动生效并调用 /sbin/auto-backup.sh 持久化"
          />
        </Col>
      )}

      {/* 容器 1：ESXi 主机账户、RBAC 角色与密码/锁定策略 */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <UserOutlined style={{ color: "#1677ff" }} />
              <span>1. ESXi 主机账户、RBAC 角色授权与 PAM/锁定策略</span>
            </Space>
          }
          extra={<Tag color="purple">esxcli + vim-cmd</Tag>}
        >
          {ei && ei.accounts.length > 0 && (
            <Space wrap size={4} style={{ marginBottom: 8 }}>
              {ei.accounts.map((a) => (
                <Tag key={a.username} color={a.role === "Admin" ? "blue" : "default"} style={{ margin: 0, fontSize: 11 }}>
                  {a.username} ({a.role})
                </Tag>
              ))}
            </Space>
          )}
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            <Checkbox
              checked={plan.enable_create_account}
              onChange={(e) => patch({ enable_create_account: e.target.checked })}
            >
              <Typography.Text strong>创建主机账号并授权 ha-folder-root RBAC 角色</Typography.Text>
            </Checkbox>
            <Row gutter={6}>
              <Col span={7}>
                <Input
                  size="small"
                  placeholder="账号名"
                  value={plan.create_account?.username || ""}
                  onChange={(e) =>
                    patch({
                      enable_create_account: true,
                      create_account: { ...plan.create_account!, username: e.target.value },
                    })
                  }
                />
              </Col>
              <Col span={9}>
                <Input.Password
                  size="small"
                  placeholder="密码"
                  value={plan.create_account?.password || ""}
                  onChange={(e) =>
                    patch({
                      enable_create_account: true,
                      create_account: { ...plan.create_account!, password: e.target.value },
                    })
                  }
                />
              </Col>
              <Col span={8}>
                <Select
                  size="small"
                  style={{ width: "100%" }}
                  value={plan.create_account?.role || "Admin"}
                  onChange={(v) =>
                    patch({
                      enable_create_account: true,
                      create_account: { ...plan.create_account!, role: v },
                    })
                  }
                  options={[
                    { value: "Admin", label: "Admin (完全管理)" },
                    { value: "ReadOnly", label: "ReadOnly (只读监控)" },
                    { value: "NoAccess", label: "NoAccess (无权限)" },
                  ]}
                />
              </Col>
            </Row>
            <Space wrap size={12}>
              <Checkbox
                checked={plan.relax_password_policy}
                onChange={(e) => patch({ relax_password_policy: e.target.checked })}
              >
                放宽 PAM 密码复杂度限制 (避免建号失败)
              </Checkbox>
            </Space>
            <Row gutter={8} align="middle">
              <Col span={9}>
                <Checkbox
                  checked={plan.enable_lockout_policy}
                  onChange={(e) => patch({ enable_lockout_policy: e.target.checked })}
                >
                  失败锁定策略
                </Checkbox>
              </Col>
              <Col span={7}>
                <InputNumber
                  size="small"
                  min={0}
                  max={20}
                  addonBefore="次"
                  style={{ width: "100%" }}
                  value={plan.account_lock_failures}
                  onChange={(v) =>
                    patch({ account_lock_failures: Number(v ?? 5), enable_lockout_policy: true })
                  }
                />
              </Col>
              <Col span={8}>
                <InputNumber
                  size="small"
                  min={60}
                  max={86400}
                  addonAfter="s 解锁"
                  style={{ width: "100%" }}
                  value={plan.account_unlock_time_sec}
                  onChange={(v) =>
                    patch({ account_unlock_time_sec: Number(v ?? 900), enable_lockout_policy: true })
                  }
                />
              </Col>
            </Row>
            <Row gutter={6}>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_delete_account}
                  onChange={(e) => patch({ enable_delete_account: e.target.checked })}
                >
                  <span style={{ color: "#cf1322" }}>删除非 root 账户</span>
                </Checkbox>
                <Input
                  size="small"
                  style={{ marginTop: 4 }}
                  placeholder="账号名"
                  value={plan.delete_username}
                  onChange={(e) =>
                    patch({ delete_username: e.target.value, enable_delete_account: true })
                  }
                />
              </Col>
            </Row>
          </Space>
        </Card>
      </Col>

      {/* 容器 2：SSH 持久化密钥、ESXi Shell 与告警抑制 */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <KeyOutlined style={{ color: "#1677ff" }} />
              <span>2. /etc/ssh/keys-&lt;user&gt; 免密、Shell 与黄条告警抑制</span>
            </Space>
          }
          extra={<Tag color="cyan">auto-backup.sh</Tag>}
        >
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            <Checkbox
              checked={plan.enable_ssh_key}
              onChange={(e) => patch({ enable_ssh_key: e.target.checked })}
            >
              <Typography.Text strong>部署持久化 SSH 公钥 (/etc/ssh/keys-&lt;user&gt;/authorized_keys)</Typography.Text>
            </Checkbox>
            <Row gutter={6}>
              <Col span={7}>
                <Input
                  size="small"
                  value={plan.ssh_key?.target_username || "root"}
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
                    value={plan.ssh_key?.private_key_path || undefined}
                    placeholder="选择本地私钥..."
                    onChange={(v) =>
                      patch({
                        enable_ssh_key: true,
                        ssh_key: { ...plan.ssh_key!, private_key_path: v, auto_generate_key: false },
                      })
                    }
                    options={localKeys.map((k) => ({ value: k.path, label: `${k.name} (${k.key_type})` }))}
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

            <Row gutter={8}>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_services_policy}
                  onChange={(e) => patch({ enable_services_policy: e.target.checked })}
                >
                  TSM-SSH 随主机策略
                </Checkbox>
                <Select
                  size="small"
                  style={{ width: "100%", marginTop: 4 }}
                  value={plan.ssh_service_action}
                  onChange={(v) => patch({ ssh_service_action: v, enable_services_policy: true })}
                  options={[
                    { value: "keep", label: "保持当前" },
                    { value: "enable_on", label: "启动并开机自启" },
                    { value: "disable_off", label: "停止并禁用" },
                  ]}
                />
              </Col>
              <Col span={12}>
                <Checkbox
                  checked={plan.enable_ssh_password_policy}
                  onChange={(e) => patch({ enable_ssh_password_policy: e.target.checked })}
                >
                  <span style={{ color: "#cf1322" }}>SSH 密码登录</span>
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
            </Row>
            <Space wrap size={10}>
              <Checkbox
                checked={plan.suppress_shell_warning}
                onChange={(e) => patch({ suppress_shell_warning: e.target.checked })}
              >
                抑制 Web UI 黄色 SSH 安全告警
              </Checkbox>
              <Checkbox
                checked={plan.enable_shell_timeout}
                onChange={(e) => patch({ enable_shell_timeout: e.target.checked })}
              >
                Shell 空闲超时(s)
              </Checkbox>
              <InputNumber
                size="small"
                min={0}
                max={86400}
                style={{ width: 90 }}
                value={plan.shell_timeout_sec}
                onChange={(v) => patch({ shell_timeout_sec: Number(v || 0), enable_shell_timeout: true })}
              />
            </Space>
          </Space>
        </Card>
      </Col>

      {/* 容器 3：vmnic 管理口、vSwitch VLAN 端口组、主机名、NTP 与 vmk0 */}
      <Col xs={24}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <GlobalOutlined style={{ color: "#1677ff" }} />
              <span>3. vmnic 管理网口、vSwitch VLAN 端口组、FQDN 主机名、NTP 与 vmk0</span>
            </Space>
          }
          extra={
            <Tag color="geekblue">
              物理网口: {ei?.vmnics.length || 0} 个
            </Tag>
          }
        >
          <Row gutter={14}>
            <Col xs={24} lg={11}>
              <Space direction="vertical" size={8} style={{ width: "100%" }}>
                <Row gutter={6} align="middle">
                  <Col span={10}>
                    <Typography.Text strong style={{ fontSize: 12 }}>管理物理上行网口:</Typography.Text>
                  </Col>
                  <Col span={14}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={plan.mgmt_vmnic}
                      onChange={(v) => patch({ mgmt_vmnic: v })}
                      options={
                        ei?.vmnics.length
                          ? ei.vmnics.map((n) => ({
                              value: n.name,
                              label: `${n.name} (${n.link_up ? `${n.speed_mbps}Mbps` : "Down"} · ${n.mac})`,
                            }))
                          : ["vmnic0", "vmnic1", "vmnic2", "vmnic3"].map((v) => ({ value: v, label: v }))
                      }
                    />
                  </Col>
                </Row>
                <Row gutter={6}>
                  <Col span={12}>
                    <Checkbox
                      checked={plan.enable_hostname}
                      onChange={(e) => patch({ enable_hostname: e.target.checked })}
                    >
                      FQDN 主机名
                    </Checkbox>
                    <Input
                      size="small"
                      style={{ marginTop: 4 }}
                      placeholder="esxi-01.lab.local"
                      value={plan.fqdn_hostname}
                      onChange={(e) => patch({ fqdn_hostname: e.target.value, enable_hostname: true })}
                    />
                  </Col>
                  <Col span={12}>
                    <Checkbox
                      checked={plan.enable_ntp}
                      onChange={(e) => patch({ enable_ntp: e.target.checked })}
                    >
                      NTP 校时服务器
                    </Checkbox>
                    <Input
                      size="small"
                      style={{ marginTop: 4 }}
                      placeholder="ntp.aliyun.com, pool.ntp.org"
                      value={plan.ntp_servers.join(", ")}
                      onChange={(e) =>
                        patch({
                          enable_ntp: true,
                          ntp_servers: e.target.value.split(/[,;\s]+/).filter(Boolean),
                        })
                      }
                    />
                  </Col>
                </Row>
                <Divider style={{ margin: "4px 0" }} />
                <Checkbox
                  checked={plan.enable_ip_change}
                  onChange={(e) => patch({ enable_ip_change: e.target.checked })}
                >
                  <Typography.Text strong>修改 vmk0 管理 IP / 管理 VLAN</Typography.Text>
                </Checkbox>
                <Row gutter={[6, 6]}>
                  <Col span={8}>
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
                  <Col span={6}>
                    <InputNumber
                      size="small"
                      min={0}
                      max={4094}
                      placeholder="管理VLAN"
                      style={{ width: "100%" }}
                      value={ipCfg.vlan_id}
                      onChange={(v) =>
                        patch({
                          enable_ip_change: true,
                          ip_config: { ...ipCfg, vlan_id: v !== null && v !== undefined ? Number(v) : undefined },
                        })
                      }
                    />
                  </Col>
                  <Col span={10}>
                    <Input
                      size="small"
                      placeholder="10.0.0.50/24"
                      disabled={ipCfg.mode === "dhcp"}
                      value={ipCfg.ipv4_cidr || ""}
                      onChange={(e) =>
                        patch({ enable_ip_change: true, ip_config: { ...ipCfg, ipv4_cidr: e.target.value } })
                      }
                    />
                  </Col>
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
                              ip_config: { ...ipCfg, dns_servers: e.target.value.split(/[,;\s]+/).filter(Boolean) },
                            })
                          }
                        />
                      </Col>
                    </>
                  )}
                </Row>
              </Space>
            </Col>
            <Col xs={24} lg={13}>
              <Checkbox
                checked={plan.enable_portgroups}
                onChange={(e) => patch({ enable_portgroups: e.target.checked })}
              >
                <Typography.Text strong>批量添加业务 VLAN 端口组 (Standard vSwitch)</Typography.Text>
              </Checkbox>
              <Row gutter={6} style={{ marginTop: 6 }}>
                <Col span={8}>
                  <Input size="small" placeholder="端口组名 如 VLAN-100-Prod" value={pgName} onChange={(e) => setPgName(e.target.value)} />
                </Col>
                <Col span={6}>
                  <Input size="small" placeholder="vSwitch0" value={pgVswitch} onChange={(e) => setPgVswitch(e.target.value)} />
                </Col>
                <Col span={5}>
                  <InputNumber size="small" min={0} max={4095} addonBefore="VLAN" style={{ width: "100%" }} value={pgVlan} onChange={(v) => setPgVlan(Number(v ?? 0))} />
                </Col>
                <Col span={5}>
                  <Button
                    size="small"
                    block
                    type="primary"
                    ghost
                    icon={<PlusOutlined />}
                    onClick={() => {
                      if (!pgName.trim()) return;
                      patch({
                        enable_portgroups: true,
                        add_portgroups: [
                          ...plan.add_portgroups,
                          { name: pgName.trim(), vswitch: pgVswitch.trim() || "vSwitch0", vlan_id: pgVlan },
                        ],
                      });
                      setPgName("");
                    }}
                  >
                    添加
                  </Button>
                </Col>
              </Row>
              {plan.add_portgroups.length > 0 && (
                <Space wrap size={4} style={{ marginTop: 6 }}>
                  {plan.add_portgroups.map((pg, i) => (
                    <Tag
                      key={i}
                      closable
                      color="green"
                      onClose={() => patch({ add_portgroups: plan.add_portgroups.filter((_, idx) => idx !== i) })}
                    >
                      {pg.vswitch} / {pg.name} (VLAN {pg.vlan_id})
                    </Tag>
                  ))}
                </Space>
              )}
              {ei && ei.vswitches.length > 0 && (
                <div style={{ marginTop: 8, maxHeight: 120, overflowY: "auto", fontSize: 11.5 }}>
                  {ei.vswitches.map((vs) => (
                    <div key={vs.name} style={{ marginBottom: 4 }}>
                      <strong>{vs.name}</strong> (上行: {vs.uplinks.join(", ") || "无"}):{" "}
                      {vs.portgroups.map((p) => (
                        <Tag key={p.name} style={{ margin: 2, fontSize: 10.5 }}>
                          {p.name} [V{p.vlan_id}]
                        </Tag>
                      ))}
                    </div>
                  ))}
                </div>
              )}
            </Col>
          </Row>
        </Card>
      </Col>

      {/* 容器 4：VMFS-6 数据存储 */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <HddOutlined style={{ color: "#1677ff" }} />
              <span>4. VMFS-6 数据存储 (Datastore) 管理</span>
            </Space>
          }
          extra={
            !isLiveInstallMode && (
              <Button
                size="small"
                type="primary"
                loading={stBusy}
                disabled={plan.datastore_tasks.length === 0}
                onClick={handleApplyDsNow}
              >
                立即执行 ({plan.datastore_tasks.length})
              </Button>
            )
          }
        >
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            {ei && ei.datastores.length > 0 && (
              <Space wrap size={4}>
                {ei.datastores.map((ds) => (
                  <Tag key={ds.name} color={ds.is_default_datastore1 ? "gold" : "blue"} style={{ margin: 0, fontSize: 11 }}>
                    {ds.name} ({fmtBytes(ds.free_bytes)} / {fmtBytes(ds.capacity_bytes)} · {ds.fs_type})
                  </Tag>
                ))}
              </Space>
            )}
            <Row gutter={6}>
              <Col span={10}>
                <Select
                  size="small"
                  style={{ width: "100%" }}
                  value={dsOp}
                  onChange={setDsOp}
                  options={[
                    { value: "rename_datastore", label: "重命名 Datastore (如 datastore1)" },
                    { value: "create_vmfs6", label: "空白副盘新建 VMFS-6 存储" },
                  ]}
                />
              </Col>
              {dsOp === "rename_datastore" ? (
                <Col span={7}>
                  <Input size="small" placeholder="原名 datastore1" value={dsOldName} onChange={(e) => setDsOldName(e.target.value)} />
                </Col>
              ) : (
                <Col span={7}>
                  <Select
                    size="small"
                    style={{ width: "100%" }}
                    placeholder="选择空闲磁盘"
                    value={dsDevId || undefined}
                    onChange={setDsDevId}
                    options={(ei?.disks || []).filter((d) => !d.is_system_disk).map((d) => ({
                      value: d.device_id,
                      label: `${d.device_id} (${fmtBytes(d.size_bytes)})`,
                    }))}
                  />
                </Col>
              )}
              <Col span={7}>
                <Input size="small" placeholder="新名称 如 ds-nvme01" value={dsNewName} onChange={(e) => setDsNewName(e.target.value)} />
              </Col>
            </Row>
            <Space wrap size={10}>
              {dsOp === "create_vmfs6" && (
                <Checkbox checked={dsMarkSsd} onChange={(e) => setDsMarkSsd(e.target.checked)}>
                  强制标记为 SSD 闪存属性
                </Checkbox>
              )}
              <Button
                size="small"
                type="primary"
                ghost
                icon={<PlusOutlined />}
                onClick={() => {
                  if (!dsNewName.trim()) return;
                  const task: EsxiDatastoreTaskSpec = {
                    op_type: dsOp,
                    old_name: dsOldName.trim(),
                    new_name: dsNewName.trim(),
                    device_id: dsDevId.trim(),
                    mark_ssd: dsMarkSsd,
                  };
                  patch({
                    enable_storage_mgmt: true,
                    datastore_tasks: [...plan.datastore_tasks, task],
                  });
                  setDsNewName("");
                }}
              >
                加入存储队列
              </Button>
            </Space>
            {plan.datastore_tasks.length > 0 && (
              <Space wrap size={4}>
                {plan.datastore_tasks.map((t, i) => (
                  <Tag
                    key={i}
                    closable
                    color="cyan"
                    onClose={() => patch({ datastore_tasks: plan.datastore_tasks.filter((_, idx) => idx !== i) })}
                  >
                    {t.op_type === "rename_datastore"
                      ? `重命名 ${t.old_name} -> ${t.new_name}`
                      : `新建 VMFS-6 ${t.new_name} (${t.device_id})`}
                  </Tag>
                ))}
              </Space>
            )}
          </Space>
        </Card>
      </Col>

      {/* 容器 5：ESXi 防火墙 Ruleset 与白名单 */}
      <Col xs={24} xl={12}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <SafetyCertificateOutlined style={{ color: "#1677ff" }} />
              <span>5. ESXi 防火墙服务规则集 (Rulesets) 与白名单</span>
            </Space>
          }
          extra={
            !isLiveInstallMode && (
              <Button
                size="small"
                type="primary"
                loading={fwBusy}
                disabled={plan.firewall_rulesets.length === 0}
                onClick={handleApplyFwNow}
              >
                立即应用 ({plan.firewall_rulesets.length})
              </Button>
            )
          }
        >
          <div style={{ maxHeight: 165, overflowY: "auto" }}>
            {(ei?.rulesets?.length
              ? ei.rulesets
              : [
                  { id: "sshServer", enabled: true, allowed_all_ip: true, allowed_ips: [], is_ssh_protected: true },
                  { id: "ntpClient", enabled: false, allowed_all_ip: true, allowed_ips: [], is_ssh_protected: false },
                  { id: "snmp", enabled: false, allowed_all_ip: true, allowed_ips: [], is_ssh_protected: false },
                  { id: "syslog", enabled: false, allowed_all_ip: true, allowed_ips: [], is_ssh_protected: false },
                ]
            ).slice(0, 24).map((rs) => {
              const staged = plan.firewall_rulesets.find((x) => x.id === rs.id);
              const en = staged ? staged.enabled : rs.enabled;
              return (
                <div
                  key={rs.id}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    padding: "3px 4px",
                    borderBottom: "1px dashed #e2e8f0",
                    fontSize: 11.5,
                  }}
                >
                  <span>
                    <Checkbox
                      checked={en}
                      disabled={rs.is_ssh_protected}
                      onChange={(e) =>
                        upsertRuleset({
                          id: rs.id,
                          enabled: e.target.checked,
                          allowed_all_ip: staged ? staged.allowed_all_ip : rs.allowed_all_ip,
                          allowed_ips: staged ? staged.allowed_ips : rs.allowed_ips,
                        })
                      }
                    >
                      <strong>{rs.id}</strong>
                    </Checkbox>
                    {rs.is_ssh_protected && <Tag color="blue" style={{ marginLeft: 4, fontSize: 10 }}>SSH保护</Tag>}
                  </span>
                  <Input
                    size="small"
                    style={{ width: 175 }}
                    placeholder="允许IP (空=All, 如 10.0.0.0/8)"
                    value={staged ? staged.allowed_ips.join(", ") : rs.allowed_all_ip ? "" : rs.allowed_ips.join(", ")}
                    onChange={(e) => {
                      const ips = e.target.value.split(/[,;\s]+/).filter(Boolean);
                      upsertRuleset({
                        id: rs.id,
                        enabled: en,
                        allowed_all_ip: ips.length === 0,
                        allowed_ips: ips,
                      });
                    }}
                  />
                </div>
              );
            })}
          </div>
        </Card>
      </Col>

      {/* 容器 6：VIB 驱动与 /etc/rc.local.d/local.sh 持久化开机脚本 */}
      <Col xs={24}>
        <Card
          size="small"
          className="cluster-card"
          title={
            <Space>
              <CloudServerOutlined style={{ color: "#1677ff" }} />
              <span>6. VIB 驱动/组件管理与 /etc/rc.local.d/local.sh 持久化自启脚本</span>
            </Space>
          }
          extra={<Tag color="cyan">当前验收级别: {ei?.acceptance_level || "未知"}</Tag>}
        >
          <Row gutter={14}>
            <Col xs={24} lg={11}>
              <Space direction="vertical" size={8} style={{ width: "100%" }}>
                <Row gutter={6} align="middle">
                  <Col span={10}>
                    <Checkbox
                      checked={plan.enable_acceptance_level}
                      onChange={(e) => patch({ enable_acceptance_level: e.target.checked })}
                    >
                      软件验收级别
                    </Checkbox>
                  </Col>
                  <Col span={14}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={plan.acceptance_level || "PartnerSupported"}
                      onChange={(v) => patch({ acceptance_level: v, enable_acceptance_level: true })}
                      options={[
                        { value: "VMwareCertified", label: "VMwareCertified" },
                        { value: "VMwareAccepted", label: "VMwareAccepted" },
                        { value: "PartnerSupported", label: "PartnerSupported" },
                        { value: "CommunitySupported", label: "CommunitySupported (社区驱动)" },
                      ]}
                    />
                  </Col>
                </Row>
                <Checkbox
                  checked={plan.enable_vib_ops}
                  onChange={(e) => patch({ enable_vib_ops: e.target.checked })}
                >
                  <Typography.Text strong><AppstoreOutlined /> 安装/卸载 VIB 驱动或 Offline Bundle (.zip)</Typography.Text>
                </Checkbox>
                <Space.Compact size="small" style={{ width: "100%" }}>
                  <Input
                    placeholder="远端路径、URL 或点击右侧选本地 .vib/.zip"
                    value={plan.install_vib_path_or_url}
                    onChange={(e) =>
                      patch({
                        enable_vib_ops: true,
                        install_vib_path_or_url: e.target.value,
                        install_vib_is_local_file: false,
                      })
                    }
                  />
                  <Button
                    icon={<FolderOpenOutlined />}
                    onClick={async () => {
                      const p = await api.pickVibFile();
                      if (p) {
                        patch({
                          enable_vib_ops: true,
                          install_vib_path_or_url: p,
                          install_vib_is_local_file: true,
                        });
                      }
                    }}
                  >
                    选本地文件
                  </Button>
                </Space.Compact>
                <Space.Compact size="small" style={{ width: "100%" }}>
                  <Input
                    placeholder="待卸载 VIB 名称..."
                    value={rmVib}
                    onChange={(e) => setRmVib(e.target.value)}
                  />
                  <Button
                    danger
                    onClick={() => {
                      if (!rmVib.trim()) return;
                      patch({
                        enable_vib_ops: true,
                        remove_vib_names: Array.from(new Set([...plan.remove_vib_names, rmVib.trim()])),
                      });
                      setRmVib("");
                    }}
                  >
                    加入卸载
                  </Button>
                </Space.Compact>
                {plan.remove_vib_names.length > 0 && (
                  <Space wrap size={4}>
                    {plan.remove_vib_names.map((v) => (
                      <Tag
                        key={v}
                        closable
                        color="red"
                        onClose={() => patch({ remove_vib_names: plan.remove_vib_names.filter((x) => x !== v) })}
                      >
                        卸载: {v}
                      </Tag>
                    ))}
                  </Space>
                )}
              </Space>
            </Col>
            <Col xs={24} lg={13}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                <Checkbox
                  checked={plan.enable_local_sh}
                  onChange={(e) => patch({ enable_local_sh: e.target.checked })}
                >
                  <Typography.Text strong>
                    <PlayCircleOutlined /> 写入 /etc/rc.local.d/local.sh（严格插入在 exit 0 之前并自动持久化）
                  </Typography.Text>
                </Checkbox>
              </div>
              <Row gutter={6} style={{ marginBottom: 6 }}>
                <Col span={12}>
                  <Input
                    size="small"
                    addonBefore="受控块名"
                    value={plan.local_sh?.name || ""}
                    onChange={(e) =>
                      patch({ enable_local_sh: true, local_sh: { ...plan.local_sh!, name: e.target.value } })
                    }
                  />
                </Col>
                <Col span={12}>
                  <Checkbox
                    checked={plan.local_sh?.run_immediately ?? false}
                    onChange={(e) =>
                      patch({ local_sh: { ...plan.local_sh!, run_immediately: e.target.checked } })
                    }
                  >
                    写入后立即执行一次
                  </Checkbox>
                </Col>
              </Row>
              <Input.TextArea
                rows={4}
                style={{ fontFamily: "Cascadia Mono, Consolas, monospace", fontSize: 12 }}
                value={plan.local_sh?.script_content || ""}
                onChange={(e) =>
                  patch({ enable_local_sh: true, local_sh: { ...plan.local_sh!, script_content: e.target.value } })
                }
              />
            </Col>
          </Row>
        </Card>
      </Col>
    </Row>
  );
};
