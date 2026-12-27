import React, { useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Tabs,
  Tag,
  Typography,
  message,
} from "antd";
import {
  ApartmentOutlined,
  CloudUploadOutlined,
  FolderOpenOutlined,
  HistoryOutlined,
  KeyOutlined,
  RadarChartOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import {
  LIVE_ISO_DEFAULT_PASSWORD,
  LIVE_ISO_DEFAULT_USERNAME,
  type DiscoveredMdnsHost,
  type L2DiscoveryReport,
  type LocalKeyFileCandidate,
  type SavedHostProfile,
  type SshAuthMethod,
  type SshConnectionConfig,
  type VaultStatus,
} from "../types";

export interface BatchTabSeed {
  config: SshConnectionConfig;
  targetHostname?: string;
  targetStaticIp?: string;
  targetGateway?: string;
  targetDnsServers?: string[];
  targetVlanId?: number;
  targetNicName?: string;
}

interface Props {
  open: boolean;
  savedHosts: SavedHostProfile[];
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  vaultStatus?: VaultStatus | null;
  onOpenVaultModal?: () => void;
  onClose: () => void;
  onRefreshLocalKeys: () => void;
  onSubmitBatchTabs: (seeds: BatchTabSeed[], concurrency: number) => void;
}

function parseIpv4(ip: string): number[] | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

export const BatchAddTabsModal: React.FC<Props> = ({
  open,
  savedHosts,
  localKeys,
  localSshDir,
  vaultStatus,
  onOpenVaultModal,
  onClose,
  onRefreshLocalKeys,
  onSubmitBatchTabs,
}) => {
  const [modeTab, setModeTab] = useState<string>("range");
  const [concurrency, setConcurrency] = useState<number>(8);

  // Range state
  const [startIp, setStartIp] = useState("192.168.1.101");
  const [endIp, setEndIp] = useState("192.168.1.108");
  const [port, setPort] = useState(22);
  const [username, setUsername] = useState("root");
  const [authMethod, setAuthMethod] = useState<SshAuthMethod>("password");
  const [password, setPassword] = useState("");
  const [keyPath, setKeyPath] = useState<string | undefined>(localKeys[0]?.path);
  const [sudoPwd, setSudoPwd] = useState("");
  const [hostnameTpl, setHostnameTpl] = useState("arm-node-{n}");
  const [assignStaticIp, setAssignStaticIp] = useState(false);
  const [staticStartIp, setStaticStartIp] = useState("192.168.1.201");
  const [staticPrefix, setStaticPrefix] = useState(24);
  const [staticGw, setStaticGw] = useState("192.168.1.1");
  const [staticDnsText, setStaticDnsText] = useState("223.5.5.5, 119.29.29.29");
  const [staticVlanId, setStaticVlanId] = useState<number | undefined>(undefined);
  const [staticNicName, setStaticNicName] = useState<string>("");

  // CSV state
  const [csvText, setCsvText] = useState(
    "# 每行一台主机：IP,端口,账号,密码,目标主机名(可选),目标静态IP/掩码(可选),网关(可选),DNS(分号分隔,可选),VLAN(可选),网卡名(可选)\n# 192.168.1.101,22,root,123456,arm-01,192.168.1.201/24,192.168.1.1,223.5.5.5;119.29.29.29,10,eth0\n"
  );

  // Saved multi-select
  const [selectedSavedIds, setSelectedSavedIds] = useState<string[]>([]);

  // L2 / mDNS LAN discovery state
  const [mdnsScanning, setMdnsScanning] = useState(false);
  const [mdnsHosts, setMdnsHosts] = useState<DiscoveredMdnsHost[]>([]);
  const [l2Report, setL2Report] = useState<L2DiscoveryReport | null>(null);
  const [selectedMdnsIds, setSelectedMdnsIds] = useState<string[]>([]);
  const [snBindCsv, setSnBindCsv] = useState<string>("");

  const handleScanMdns = async () => {
    setMdnsScanning(true);
    try {
      const report = await api.discoverL2Hosts(2200);
      setL2Report(report);
      setMdnsHosts(report.hosts);
      setSelectedMdnsIds(
        report.hosts
          .filter((h) => h.is_live_installer || !!h.ipv6_link_local)
          .map((h) => h.id)
      );
      if (report.hosts.length === 0) {
        message.info("二层链路域与局域网暂未发现活跃主机");
      } else {
        message.success(
          `扫描完成，发现 ${report.hosts.length} 台主机${
            report.npcap_available ? "（Npcap 0x88B5 已启用）" : "（零驱动二层模式）"
          }`
        );
      }
    } catch (e) {
      message.error(`二层/局域网扫描失败: ${String(e)}`);
    } finally {
      setMdnsScanning(false);
    }
  };

  const handleConfirm = async () => {
    if (modeTab === "range") {
      const s = parseIpv4(startIp);
      const e = parseIpv4(endIp);
      if (!s || !e) {
        message.error("请输入合法的起始和结束 IPv4 地址");
        return;
      }
      if (s[0] !== e[0] || s[1] !== e[1] || s[2] !== e[2]) {
        message.error("起止 IP 需处于同一 C 类网段 (前 3 段一致)");
        return;
      }
      if (e[3] < s[3]) {
        message.error("结束 IP 末段必须大于或等于起始 IP 末段");
        return;
      }
      let staticBase: number[] | null = null;
      if (assignStaticIp) {
        staticBase = parseIpv4(staticStartIp);
        if (!staticBase) {
          message.error("目标静态起始 IPv4 地址无效");
          return;
        }
      }

      const seeds: BatchTabSeed[] = [];
      for (let last = s[3], idx = 1; last <= e[3]; last++, idx++) {
        const ip = `${s[0]}.${s[1]}.${s[2]}.${last}`;
        const padded = String(idx).padStart(2, "0");
        const targetHostname = hostnameTpl
          .trim()
          .replace(/\{n\}/g, padded)
          .replace(/\{ip4\}/g, String(last));

        let targetStaticIp: string | undefined;
        if (staticBase) {
          const nextOctet = staticBase[3] + (idx - 1);
          if (nextOctet > 254) {
            message.error("目标静态 IP 递增超出 254 范围");
            return;
          }
          targetStaticIp = `${staticBase[0]}.${staticBase[1]}.${staticBase[2]}.${nextOctet}/${staticPrefix}`;
        }

        const dnsServers = assignStaticIp
          ? staticDnsText
              .split(/[,;\s]+/)
              .map((d) => d.trim())
              .filter(Boolean)
          : undefined;
        seeds.push({
          config: {
            host: ip,
            port,
            username: username.trim() || "root",
            auth_method: authMethod,
            password: authMethod === "password" ? password : "",
            private_key_path: authMethod === "private_key" ? keyPath : undefined,
            sudo_password: sudoPwd || undefined,
          },
          targetHostname: targetHostname || undefined,
          targetStaticIp,
          targetGateway: assignStaticIp ? staticGw : undefined,
          targetDnsServers: dnsServers && dnsServers.length > 0 ? dnsServers : undefined,
          targetVlanId: assignStaticIp && staticVlanId ? staticVlanId : undefined,
          targetNicName: assignStaticIp && staticNicName.trim() ? staticNicName.trim() : undefined,
        });
      }
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
      return;
    }

    if (modeTab === "csv") {
      const lines = csvText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#"));
      const seeds: BatchTabSeed[] = [];
      for (const line of lines) {
        const cols = line.split(/[,\t]+/).map((c) => c.trim());
        if (!cols[0]) continue;
        const ip = cols[0];
        const p = Number(cols[1]) || 22;
        const u = cols[2] || "root";
        const pwd = cols[3] || "";
        const dnsCols = cols[7]
          ? cols[7]
              .split(/[;\s]+/)
              .map((d) => d.trim())
              .filter(Boolean)
          : undefined;
        const vlanVal = cols[8] ? Number(cols[8]) : undefined;
        seeds.push({
          config: {
            host: ip,
            port: p,
            username: u,
            auth_method: pwd ? "password" : "private_key",
            password: pwd,
            private_key_path: pwd ? undefined : keyPath || localKeys[0]?.path,
          },
          targetHostname: cols[4] || undefined,
          targetStaticIp: cols[5] || undefined,
          targetGateway: cols[6] || undefined,
          targetDnsServers: dnsCols && dnsCols.length > 0 ? dnsCols : undefined,
          targetVlanId: vlanVal && Number.isInteger(vlanVal) && vlanVal >= 1 && vlanVal <= 4094 ? vlanVal : undefined,
          targetNicName: cols[9] || undefined,
        });
      }
      if (seeds.length === 0) {
        message.warning("未解析到有效主机行");
        return;
      }
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
      return;
    }

    if (modeTab === "mdns") {
      if (selectedMdnsIds.length === 0) {
        message.warning("请先扫描并勾选至少一台 mDNS 发现的主机");
        return;
      }
      const snMap: Record<string, { hn?: string; ip?: string; gw?: string }> = {};
      for (const line of snBindCsv.split(/\r?\n/)) {
        const t = line.trim();
        if (!t || t.startsWith("#")) continue;
        const cols = t.split(/[,\t]+/).map((c) => c.trim());
        if (!cols[0]) continue;
        const key = cols[0].toLowerCase().replace(/[:-]/g, "");
        snMap[key] = { hn: cols[1] || undefined, ip: cols[2] || undefined, gw: cols[3] || undefined };
      }
      const seeds: BatchTabSeed[] = mdnsHosts
        .filter((h) => selectedMdnsIds.includes(h.id))
        .map((h, idx) => {
          const norm = (s?: string) => (s || "").toLowerCase().replace(/[:-]/g, "");
          const matched =
            (norm(h.product_serial) && snMap[norm(h.product_serial)]) ||
            (norm(h.system_uuid) && snMap[norm(h.system_uuid)]) ||
            (norm(h.mac) && snMap[norm(h.mac)]) ||
            undefined;
          const padded = String(idx + 1).padStart(2, "0");
          const lastOct = h.ip.split(".").pop() || String(idx + 1);
          const targetHostname =
            matched?.hn ||
            hostnameTpl
              .trim()
              .replace(/\{n\}/g, padded)
              .replace(/\{ip4\}/g, lastOct);
          const targetHostAddr =
            h.is_foreign_subnet && h.ipv6_link_local ? h.ipv6_link_local : h.ip;
          const isDefaultLive = Boolean(
            h.is_live_installer && h.live_auth_mode !== "custom"
          );
          const effectiveUser = isDefaultLive
            ? LIVE_ISO_DEFAULT_USERNAME
            : username.trim() || "root";
          const effectivePwd =
            authMethod === "password"
              ? password.trim()
                ? password
                : isDefaultLive
                  ? LIVE_ISO_DEFAULT_PASSWORD
                  : ""
              : "";
          return {
            config: {
              host: targetHostAddr,
              port: h.ssh_port || 22,
              username: effectiveUser,
              auth_method: authMethod,
              password: effectivePwd,
              private_key_path: authMethod === "private_key" ? keyPath : undefined,
              sudo_password: sudoPwd || undefined,
            },
            targetHostname: targetHostname || undefined,
            targetStaticIp: matched?.ip,
            targetGateway: matched?.gw,
          };
        });
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
      return;
    }

    if (modeTab === "saved") {
      if (selectedSavedIds.length === 0) {
        message.warning("请至少勾选一台常用主机");
        return;
      }
      const chosenProfiles = selectedSavedIds
        .map((id) => savedHosts.find((h) => h.id === id))
        .filter((p): p is SavedHostProfile => Boolean(p));

      const needsVaultSecret = chosenProfiles.some((p) => p.remember_secret);
      if (needsVaultSecret) {
        try {
          const curVault = await api.getVaultStatus();
          if (curVault.vault_exists && !curVault.unlocked) {
            message.warning(
              "加密保险箱当前已锁定，无法读取已保存的主机密码，请先解锁保险箱后再批量添加！"
            );
            onOpenVaultModal?.();
            return;
          }
        } catch {
          if (vaultStatus?.vault_exists && !vaultStatus.unlocked) {
            message.warning(
              "加密保险箱当前已锁定，无法读取已保存的主机密码，请先解锁保险箱后再批量添加！"
            );
            onOpenVaultModal?.();
            return;
          }
        }
      }

      const seeds: BatchTabSeed[] = [];
      let secretErrCount = 0;
      for (const profile of chosenProfiles) {
        let pwd = "";
        let spwd = "";
        if (profile.remember_secret) {
          try {
            const [p, sp] = await api.getSavedHostSecrets(profile.id);
            pwd = p || "";
            spwd = sp || "";
            if (profile.auth_method === "password" && !pwd) {
              secretErrCount += 1;
            }
          } catch (err) {
            secretErrCount += 1;
            message.error(
              `读取常用主机 ${profile.name} (${profile.host}) 凭据失败: ${String(err)}`
            );
            return;
          }
        }
        seeds.push({
          config: {
            host: profile.host,
            port: profile.port,
            username: profile.username,
            auth_method: profile.auth_method,
            password: pwd,
            private_key_path: profile.private_key_path,
            sudo_password: spwd || undefined,
          },
        });
      }
      if (secretErrCount > 0) {
        message.warning(
          `有 ${secretErrCount} 台常用主机未能从保险箱读取到保存的密码（请检查保险箱是否已解锁），相关标签页将按空密码尝试或需手动输入密码`
        );
      }
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
    }
  };

  return (
    <Modal
      open={open}
      onCancel={onClose}
      onOk={handleConfirm}
      width={720}
      okText="批量创建主机标签并并发连接"
      title={
        <Space>
          <ApartmentOutlined style={{ color: "#1677ff" }} />
          <span>批量添加主机标签页（按网段 / CSV / 历史记录）</span>
        </Space>
      }
    >
      <Tabs
        activeKey={modeTab}
        onChange={setModeTab}
        items={[
          {
            key: "mdns",
            label: (
              <span>
                <RadarChartOutlined /> 二层 / mDNS 自动发现
              </span>
            ),
            children: (
              <Space direction="vertical" style={{ width: "100%" }} size={10}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <Space size={6} wrap>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      IPv6 链路本地直连 (ff02::1/fe80::) · 受限广播 · mDNS · 可选 Npcap 0x88B5 纯裸帧
                    </Typography.Text>
                    {l2Report && (
                      <Tag color={l2Report.npcap_available ? "geekblue" : "default"} style={{ margin: 0, fontSize: 10.5 }}>
                        {l2Report.npcap_available ? "Npcap 纯二层已启用" : "零驱动二层模式"}
                      </Tag>
                    )}
                  </Space>
                  <Button
                    type="primary"
                    size="small"
                    icon={<RadarChartOutlined />}
                    loading={mdnsScanning}
                    onClick={handleScanMdns}
                  >
                    {mdnsScanning ? "扫描中..." : "开始二层 / mDNS 扫描"}
                  </Button>
                </div>

                <Row gutter={10}>
                  <Col span={6}>
                    <Input
                      size="small"
                      addonBefore="账号"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </Col>
                  <Col span={6}>
                    <Select
                      size="small"
                      style={{ width: "100%" }}
                      value={authMethod}
                      onChange={setAuthMethod}
                      options={[
                        { value: "password", label: "统一密码" },
                        { value: "private_key", label: "统一私钥" },
                      ]}
                    />
                  </Col>
                  <Col span={12}>
                    {authMethod === "password" ? (
                      <Space.Compact style={{ width: "100%" }}>
                        <Input.Password
                          size="small"
                          placeholder="留空时，未改密的 Live 引导镜像将自动填充内置默认密码 (linuxinit)"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                        />
                        <Button
                          size="small"
                          icon={<KeyOutlined />}
                          onClick={() => {
                            setUsername(LIVE_ISO_DEFAULT_USERNAME);
                            setAuthMethod("password");
                            setPassword(LIVE_ISO_DEFAULT_PASSWORD);
                            message.success(
                              `已填入初始化镜像默认凭据 (${LIVE_ISO_DEFAULT_USERNAME} / ${LIVE_ISO_DEFAULT_PASSWORD})`
                            );
                          }}
                        >
                          默认镜像凭据
                        </Button>
                      </Space.Compact>
                    ) : (
                      <Select
                        size="small"
                        style={{ width: "100%" }}
                        value={keyPath}
                        onChange={setKeyPath}
                        placeholder="选择预置进镜像的私钥"
                        options={localKeys.map((k) => ({ value: k.path, label: k.name }))}
                      />
                    )}
                  </Col>
                </Row>

                <div style={{ maxHeight: 220, overflowY: "auto", border: "1px solid #e2e8f0", borderRadius: 6, padding: 8 }}>
                  {mdnsHosts.length === 0 ? (
                    <Alert type="info" message="点击右上角「开始 mDNS 扫描」发现局域网内所有在线 Live 装机主机与 mDNS Linux 主机" />
                  ) : (
                    <Checkbox.Group
                      style={{ width: "100%" }}
                      value={selectedMdnsIds}
                      onChange={(vals) => setSelectedMdnsIds(vals as string[])}
                    >
                      <Space direction="vertical" style={{ width: "100%" }}>
                        {mdnsHosts.map((h) => (
                          <Checkbox key={h.id} value={h.id}>
                            <Space wrap size={6}>
                              <Typography.Text strong>{h.hostname}</Typography.Text>
                              <Typography.Text code>{h.ip}:{h.ssh_port}</Typography.Text>
                              <Tag color={h.is_live_installer ? "processing" : h.discovery_via === "arp_sniff" ? "orange" : h.discovery_via === "ipv6_l2" ? "cyan" : "default"} style={{ margin: 0 }}>
                                {h.is_live_installer
                                  ? h.l2_channels?.includes("l2_raw_88b5")
                                    ? "0x88B5 Live"
                                    : "Live 装机盘"
                                  : h.os_hint}
                              </Tag>
                              {h.is_live_installer && (
                                <Tag
                                  color={h.live_auth_mode !== "custom" ? "success" : "gold"}
                                  style={{ margin: 0 }}
                                >
                                  {h.live_auth_mode !== "custom"
                                    ? "内置默认凭据自动填充"
                                    : "自定义凭据"}
                                </Tag>
                              )}
                              {h.mac_vendor && (
                                <Tag style={{ margin: 0 }}>{h.mac_vendor}</Tag>
                              )}
                              {h.is_foreign_subnet && h.foreign_subnet_ipv4 && (
                                <Tag color="orange" style={{ margin: 0 }}>
                                  异网段IP: {h.foreign_subnet_ipv4}
                                </Tag>
                              )}
                              {h.switch_port_hint && (
                                <Tag color="purple" style={{ margin: 0 }}>口: {h.switch_port_hint}</Tag>
                              )}
                              {h.vlan_tag_hint && (
                                <Tag color="purple" style={{ margin: 0 }}>VLAN {h.vlan_tag_hint}</Tag>
                              )}
                              {h.ssh_banner && (
                                <Typography.Text type="secondary" style={{ fontSize: 11 }}>{h.ssh_banner}</Typography.Text>
                              )}
                              {h.product_serial && (
                                <Tag color="cyan" style={{ margin: 0 }}>SN: {h.product_serial}</Tag>
                              )}
                              {h.hardware_model && (
                                <Typography.Text type="secondary" style={{ fontSize: 11 }}>{h.hardware_model}</Typography.Text>
                              )}
                              {h.vlans_summary && (
                                <Tag color="purple" style={{ margin: 0 }}>VLAN: {h.vlans_summary}</Tag>
                              )}
                              {h.hardware_summary && (
                                <Typography.Text type="secondary" style={{ fontSize: 11 }}>{h.hardware_summary}</Typography.Text>
                              )}
                            </Space>
                          </Checkbox>
                        ))}
                      </Space>
                    </Checkbox.Group>
                  )}
                </div>

                <div>
                  <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                    [可选] 按机器 SMBIOS SN / UUID / MAC 自动绑定目标主机名与静态 IP（每行：SN或MAC, 主机名, 静态IP/掩码, 网关）
                  </Typography.Text>
                  <Input.TextArea
                    rows={2}
                    style={{ marginTop: 4, fontFamily: "Cascadia Mono, Consolas, monospace", fontSize: 11.5 }}
                    placeholder="# 示例：DELL-SN-998877,srv-01,10.0.10.11/24,10.0.10.1"
                    value={snBindCsv}
                    onChange={(e) => setSnBindCsv(e.target.value)}
                  />
                </div>
              </Space>
            ),
          },
          {
            key: "range",
            label: (
              <span>
                <ApartmentOutlined /> 按 IP 网段生成
              </span>
            ),
            children: (
              <Form layout="vertical">
                <Row gutter={12}>
                  <Col span={10}>
                    <Form.Item label="起始 IP" required>
                      <Input
                        value={startIp}
                        onChange={(e) => setStartIp(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={10}>
                    <Form.Item label="结束 IP (同 C 段)" required>
                      <Input
                        value={endIp}
                        onChange={(e) => setEndIp(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={4}>
                    <Form.Item label="端口">
                      <InputNumber
                        style={{ width: "100%" }}
                        value={port}
                        onChange={(v) => setPort(Number(v || 22))}
                      />
                    </Form.Item>
                  </Col>
                </Row>

                <Row gutter={12}>
                  <Col span={7}>
                    <Form.Item label="统一账号">
                      <Input
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item label="认证方式">
                      <Select
                        value={authMethod}
                        onChange={setAuthMethod}
                        options={[
                          { value: "password", label: "统一密码" },
                          { value: "private_key", label: "统一私钥" },
                        ]}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={11}>
                    {authMethod === "password" ? (
                      <Form.Item
                        label={
                          <Space size={6}>
                            <span>统一 SSH 密码</span>
                            <Tag
                              color="processing"
                              icon={<KeyOutlined />}
                              style={{ margin: 0, cursor: "pointer", fontSize: 11 }}
                              onClick={() => {
                                setUsername(LIVE_ISO_DEFAULT_USERNAME);
                                setAuthMethod("password");
                                setPassword(LIVE_ISO_DEFAULT_PASSWORD);
                                message.success(
                                  `已填入初始化镜像默认凭据 (${LIVE_ISO_DEFAULT_USERNAME} / ${LIVE_ISO_DEFAULT_PASSWORD})`
                                );
                              }}
                            >
                              填充默认引导镜像凭据
                            </Tag>
                          </Space>
                        }
                      >
                        <Input.Password
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                        />
                      </Form.Item>
                    ) : (
                      <Form.Item label="统一私钥文件">
                        <Space.Compact style={{ width: "100%" }}>
                          <Select
                            style={{ width: "100%" }}
                            value={keyPath}
                            onChange={setKeyPath}
                            options={localKeys.map((k) => ({
                              value: k.path,
                              label: k.name,
                            }))}
                          />
                          <Button
                            icon={<FolderOpenOutlined />}
                            onClick={async () => {
                              const p = await api.pickPrivateKeyFile(
                                localSshDir || undefined
                              );
                              if (p) {
                                setKeyPath(p);
                                onRefreshLocalKeys();
                              }
                            }}
                          />
                        </Space.Compact>
                      </Form.Item>
                    )}
                  </Col>
                </Row>

                <Row gutter={12}>
                  <Col span={12}>
                    <Form.Item label="sudo 密码 (非 root 同登录可留空)">
                      <Input.Password
                        value={sudoPwd}
                        onChange={(e) => setSudoPwd(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item label="预填目标主机名模板 ({n} 序号 / {ip4} 末段)">
                      <Input
                        placeholder="arm-node-{n}"
                        value={hostnameTpl}
                        onChange={(e) => setHostnameTpl(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                </Row>

                <Checkbox
                  checked={assignStaticIp}
                  onChange={(e) => setAssignStaticIp(e.target.checked)}
                >
                  同时为每个标签页自动递增预填目标静态 IP（可在各标签页内单独微调）
                </Checkbox>
                {assignStaticIp && (
                  <Row gutter={[10, 8]} style={{ marginTop: 8 }}>
                    <Col span={10}>
                      <Input
                        addonBefore="起始新IP"
                        value={staticStartIp}
                        onChange={(e) => setStaticStartIp(e.target.value)}
                      />
                    </Col>
                    <Col span={5}>
                      <InputNumber
                        style={{ width: "100%" }}
                        addonBefore="/"
                        min={1}
                        max={30}
                        value={staticPrefix}
                        onChange={(v) => setStaticPrefix(Number(v || 24))}
                      />
                    </Col>
                    <Col span={9}>
                      <Input
                        addonBefore="网关"
                        value={staticGw}
                        onChange={(e) => setStaticGw(e.target.value)}
                      />
                    </Col>
                    <Col span={11}>
                      <Input
                        addonBefore="DNS"
                        placeholder="223.5.5.5, 119.29.29.29"
                        value={staticDnsText}
                        onChange={(e) => setStaticDnsText(e.target.value)}
                      />
                    </Col>
                    <Col span={6}>
                      <InputNumber
                        style={{ width: "100%" }}
                        addonBefore="VLAN"
                        min={1}
                        max={4094}
                        placeholder="可选"
                        value={staticVlanId}
                        onChange={(v) => setStaticVlanId(v ? Number(v) : undefined)}
                      />
                    </Col>
                    <Col span={7}>
                      <Input
                        addonBefore="网卡"
                        placeholder="留空=单机主网卡"
                        value={staticNicName}
                        onChange={(e) => setStaticNicName(e.target.value)}
                      />
                    </Col>
                  </Row>
                )}
              </Form>
            ),
          },
          {
            key: "csv",
            label: (
              <span>
                <CloudUploadOutlined /> CSV / 文本导入
              </span>
            ),
            children: (
              <Space direction="vertical" style={{ width: "100%" }} size={10}>
                <Alert
                  type="info"
                  message="每行一台主机，逗号或 Tab 分隔：IP, 端口, 账号, 密码(空则用私钥), 主机名(可选), 静态IP/掩码(可选), 网关(可选), DNS分号分隔(可选), VLAN(可选), 网卡名(可选)"
                />
                <input
                  type="file"
                  accept=".csv,.txt"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    const reader = new FileReader();
                    reader.onload = () => {
                      if (typeof reader.result === "string") {
                        setCsvText(reader.result);
                      }
                    };
                    reader.readAsText(file, "utf-8");
                  }}
                />
                <Input.TextArea
                  rows={8}
                  style={{
                    fontFamily: "Cascadia Mono, Consolas, monospace",
                    fontSize: 12.5,
                  }}
                  value={csvText}
                  onChange={(e) => setCsvText(e.target.value)}
                />
              </Space>
            ),
          },
          {
            key: "saved",
            label: (
              <span>
                <HistoryOutlined /> 从常用主机多选 ({savedHosts.length})
              </span>
            ),
            children: (
              <div style={{ maxHeight: 280, overflowY: "auto" }}>
                {vaultStatus?.vault_exists && !vaultStatus.unlocked && (
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginBottom: 8 }}
                    message="加密保险箱当前已锁定"
                    description={
                      <Space size={8} wrap>
                        <span>已勾选记住密码的主机需先解锁保险箱才能读取凭据。</span>
                        {onOpenVaultModal && (
                          <Button size="small" type="primary" onClick={onOpenVaultModal}>
                            立即解锁保险箱
                          </Button>
                        )}
                      </Space>
                    }
                  />
                )}
                {savedHosts.length === 0 ? (
                  <Alert type="info" message="暂无已保存的常用主机记录" />
                ) : (
                  <Checkbox.Group
                    style={{ width: "100%" }}
                    value={selectedSavedIds}
                    onChange={(vals) => setSelectedSavedIds(vals as string[])}
                  >
                    <Space direction="vertical" style={{ width: "100%" }}>
                      {savedHosts.map((h) => (
                        <Checkbox key={h.id} value={h.id}>
                          <Typography.Text strong>{h.name}</Typography.Text> —{" "}
                          <Typography.Text type="secondary">
                            {h.username}@{h.host}:{h.port} (
                            {h.auth_method === "private_key" ? "私钥" : "密码"})
                          </Typography.Text>
                        </Checkbox>
                      ))}
                    </Space>
                  </Checkbox.Group>
                )}
              </div>
            ),
          },
        ]}
      />

      <div
        style={{
          marginTop: 14,
          padding: "8px 12px",
          background: "#f8fafc",
          borderRadius: 6,
          border: "1px solid #e2e8f0",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
        }}
      >
        <Typography.Text strong style={{ fontSize: 13 }}>
          并发连接线程数 (1~32)：
        </Typography.Text>
        <Space>
          <InputNumber
            min={1}
            max={32}
            value={concurrency}
            onChange={(v) => setConcurrency(Number(v || 8))}
            style={{ width: 76 }}
          />
          {[4, 8, 16].map((n) => (
            <Button
              key={n}
              size="small"
              type={concurrency === n ? "primary" : "default"}
              onClick={() => setConcurrency(n)}
            >
              {n}线程
            </Button>
          ))}
        </Space>
      </div>
    </Modal>
  );
};
