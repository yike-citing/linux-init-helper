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
  ApiOutlined,
  DeleteOutlined,
  DesktopOutlined,
  FolderOpenOutlined,
  KeyOutlined,
  LockOutlined,
  RadarChartOutlined,
  SearchOutlined,
  UserOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  DiscoveredMdnsHost,
  L2DiscoveryReport,
  LocalKeyFileCandidate,
  SavedHostProfile,
  SshConnectionConfig,
} from "../types";

interface Props {
  tabId: string;
  conn: SshConnectionConfig;
  connecting: boolean;
  connectError: string | null;
  savedHosts: SavedHostProfile[];
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  onChangeConn: (next: SshConnectionConfig) => void;
  onConnect: (
    saveProfile: boolean,
    rememberSecret: boolean,
    overrideConn?: SshConnectionConfig
  ) => void;
  onRefreshLocalKeys: () => void;
  onRefreshSavedHosts: () => void;
  onOpenBatchAddModal: () => void;
}

export const NewTabConnectView: React.FC<Props> = ({
  conn,
  connecting,
  connectError,
  savedHosts,
  localKeys,
  localSshDir,
  onChangeConn,
  onConnect,
  onRefreshLocalKeys,
  onRefreshSavedHosts,
  onOpenBatchAddModal,
}) => {
  const [saveProfile, setSaveProfile] = useState(true);
  const [rememberSecret, setRememberSecret] = useState(true);
  const [mdnsScanning, setMdnsScanning] = useState(false);
  const [discoveredHosts, setDiscoveredHosts] = useState<DiscoveredMdnsHost[]>([]);
  const [l2Report, setL2Report] = useState<L2DiscoveryReport | null>(null);
  const [mdnsScannedOnce, setMdnsScannedOnce] = useState(false);
  const [tempIpHost, setTempIpHost] = useState<DiscoveredMdnsHost | null>(null);
  const [tempIpCidr, setTempIpCidr] = useState("192.168.1.250/24");
  const [tempIpBusy, setTempIpBusy] = useState(false);

  const handleScanMdns = async () => {
    setMdnsScanning(true);
    setMdnsScannedOnce(true);
    try {
      const report = await api.discoverL2Hosts(2200);
      setL2Report(report);
      setDiscoveredHosts(report.hosts);
      if (report.hosts.length === 0) {
        message.info("二层链路域与局域网内暂未发现活跃主机");
      } else {
        message.success(
          `扫描完成：发现 ${report.hosts.length} 台主机${
            report.npcap_available ? "（已启用 Npcap 纯二层 0x88B5 加速）" : "（零驱动二层模式）"
          }`
        );
      }
    } catch (e) {
      message.error(`二层/局域网扫描失败: ${String(e)}`);
    } finally {
      setMdnsScanning(false);
    }
  };

  const handleApplyL2TempIp = async () => {
    if (!tempIpHost) return;
    if (!tempIpHost.mac) {
      message.warning("该设备缺少 MAC 地址，无法下发二层临时 IP 指令");
      return;
    }
    setTempIpBusy(true);
    try {
      const msg = await api.assignL2TempIp({
        target_mac: tempIpHost.mac,
        target_ipv4_cidr: tempIpCidr.trim(),
        scope_id: tempIpHost.scope_id || undefined,
        auth_password: conn.auth_method === "password" ? conn.password || undefined : undefined,
        private_key_path:
          conn.auth_method === "private_key"
            ? conn.private_key_path || localKeys[0]?.path
            : undefined,
        passphrase: conn.passphrase || undefined,
      });
      message.success(msg);
      setTempIpHost(null);
    } catch (e) {
      message.error(`下发二层临时 IP 失败: ${String(e)}`);
    } finally {
      setTempIpBusy(false);
    }
  };

  const formatChannelTag = (h: DiscoveredMdnsHost) => {
    if (h.is_live_installer && h.l2_channels?.includes("l2_raw_88b5")) {
      return { label: "0x88B5 纯二层", color: "geekblue" };
    }
    if (h.is_live_installer) {
      return { label: "Live装机", color: "processing" };
    }
    if (h.discovery_via === "l2_raw_88b5") return { label: "0x88B5", color: "geekblue" };
    if (h.discovery_via === "ipv6_l2") return { label: "IPv6二层", color: "cyan" };
    if (h.discovery_via === "arp_sniff") return { label: "盲盒ARP", color: "orange" };
    if (h.discovery_via === "lldp_sniff") return { label: "LLDP", color: "purple" };
    if (h.discovery_via === "udp_broadcast") return { label: "广播", color: "blue" };
    return { label: "mDNS", color: "default" };
  };

  const handleSelectDiscoveredHost = (h: DiscoveredMdnsHost) => {
    const useKey = h.is_live_installer && localKeys.length > 0 && conn.auth_method === "private_key";
    const connectHost = h.is_foreign_subnet && h.ipv6_link_local ? h.ipv6_link_local : h.ip;
    const nextCfg: SshConnectionConfig = {
      ...conn,
      host: connectHost,
      port: h.ssh_port || 22,
      username: h.is_live_installer ? "root" : conn.username || "root",
      ...(useKey ? { private_key_path: conn.private_key_path || localKeys[0].path } : {}),
    };
    onChangeConn(nextCfg);
    if (h.is_live_installer && (conn.password || useKey)) {
      onConnect(false, false, nextCfg);
    } else {
      message.info(
        `已填入 ${h.hostname} (${connectHost}:${h.ssh_port})${
          h.is_foreign_subnet && h.ipv6_link_local ? " [已自动走 IPv6 链路本地免改网段]" : ""
        }，请确认认证凭据后点击连接`
      );
    }
  };

  const handleAddressInput = (raw: string) => {
    const val = raw.trim();
    // 支持智能粘贴：user@[fe80::1%12]:22 / user@fe80::1%12 / user@192.168.1.1:22 / [fe80::1%12]:22 / fe80::1%12
    const uBracket = val.match(/^([a-zA-Z0-9_.-]+)@\[([^\]]+)\](?::(\d+))?$/);
    if (uBracket) {
      onChangeConn({
        ...conn,
        username: uBracket[1],
        host: uBracket[2],
        port: uBracket[3] ? Number(uBracket[3]) : conn.port,
      });
      return;
    }
    const bracketOnly = val.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (bracketOnly) {
      onChangeConn({
        ...conn,
        host: bracketOnly[1],
        port: bracketOnly[2] ? Number(bracketOnly[2]) : conn.port,
      });
      return;
    }
    if (val.includes("@")) {
      const [u, rest] = val.split("@", 2);
      const colonCount = (rest.match(/:/g) || []).length;
      if (colonCount === 1) {
        const [hpHost, hpPort] = rest.split(":");
        if (/^\d+$/.test(hpPort)) {
          onChangeConn({ ...conn, username: u, host: hpHost, port: Number(hpPort) });
          return;
        }
      }
      onChangeConn({ ...conn, username: u, host: rest });
      return;
    }
    const colonCount = (val.match(/:/g) || []).length;
    if (colonCount === 1) {
      const [hpHost, hpPort] = val.split(":");
      if (/^\d+$/.test(hpPort)) {
        onChangeConn({ ...conn, host: hpHost, port: Number(hpPort) });
        return;
      }
    }
    onChangeConn({ ...conn, host: raw });
  };

  const handleSpeedDialClick = async (profile: SavedHostProfile) => {
    let password = "";
    let sudoPassword = "";
    if (profile.remember_secret) {
      try {
        const [p, sp] = await api.getSavedHostSecrets(profile.id);
        password = p || "";
        sudoPassword = sp || "";
      } catch {
        // ignore
      }
    }
    const nextCfg: SshConnectionConfig = {
      host: profile.host,
      port: profile.port,
      username: profile.username,
      auth_method: profile.auth_method,
      password,
      private_key_path: profile.private_key_path,
      passphrase: "",
      sudo_password: sudoPassword,
    };
    onChangeConn(nextCfg);
    if (
      profile.auth_method === "private_key" ||
      (profile.auth_method === "password" && password)
    ) {
      onConnect(true, profile.remember_secret, nextCfg);
    } else {
      message.info("已填入主机地址与账号，请输入 SSH 登录密码后点击连接");
    }
  };

  const handleDeleteProfile = async (
    e: React.MouseEvent,
    profileId: string
  ) => {
    e.stopPropagation();
    try {
      await api.removeSavedHost(profileId);
      onRefreshSavedHosts();
      message.success("已移除该常用主机");
    } catch (err) {
      message.error(String(err));
    }
  };

  const handleBrowseKey = async () => {
    const picked = await api.pickPrivateKeyFile(localSshDir || undefined);
    if (picked) {
      onChangeConn({ ...conn, private_key_path: picked });
      onRefreshLocalKeys();
    }
  };

  return (
    <div className="new-tab-canvas">
      <div className="new-tab-center-box">
        <div style={{ textAlign: "center", marginBottom: 22 }}>
          <Typography.Title level={3} style={{ margin: "0 0 6px 0", color: "#0f172a" }}>
            linux初始化助手
          </Typography.Title>
          <Typography.Text type="secondary">
            输入目标 Linux / ARM SoC 主机地址连接并探测环境，或通过顶部 <Typography.Text code>+</Typography.Text> 号与「批量添加」管理多台主机标签页
          </Typography.Text>
        </div>

        {/* 浏览器地址栏 / 搜索框样式主输入区 */}
        <div className="browser-search-shell">
          <Input
            size="large"
            bordered={false}
            prefix={<SearchOutlined style={{ color: "#64748b", fontSize: 18, marginRight: 6 }} />}
            placeholder="输入主机 IP / .local 域名，或直接粘贴 root@192.168.1.100:22，按回车连接..."
            value={conn.host}
            onChange={(e) => handleAddressInput(e.target.value)}
            onPressEnter={() => onConnect(saveProfile, rememberSecret)}
            style={{ fontSize: 15.5, padding: "6px 8px" }}
            suffix={
              <Button
                type="primary"
                shape="round"
                icon={<ApiOutlined />}
                loading={connecting}
                onClick={() => onConnect(saveProfile, rememberSecret)}
              >
                连接主机
              </Button>
            }
          />
        </div>

        {/* 搜索框下方的连接认证参数面板 */}
        <Card size="small" className="new-tab-conn-card">
          <Row gutter={[12, 12]} align="middle">
            <Col span={4}>
              <div className="field-mini-label">SSH 端口</div>
              <InputNumber
                style={{ width: "100%" }}
                min={1}
                max={65535}
                value={conn.port}
                onChange={(v) => onChangeConn({ ...conn, port: Number(v || 22) })}
              />
            </Col>

            <Col span={6}>
              <div className="field-mini-label">登录账号</div>
              <Input
                prefix={<UserOutlined style={{ color: "#94a3b8" }} />}
                placeholder="root / ubuntu / pi"
                value={conn.username}
                onChange={(e) =>
                  onChangeConn({ ...conn, username: e.target.value })
                }
              />
            </Col>

            <Col span={5}>
              <div className="field-mini-label">认证方式</div>
              <Select
                style={{ width: "100%" }}
                value={conn.auth_method}
                onChange={(val) => onChangeConn({ ...conn, auth_method: val })}
                options={[
                  { value: "password", label: "密码登录" },
                  { value: "private_key", label: "本地私钥" },
                ]}
              />
            </Col>

            <Col span={9}>
              {conn.auth_method === "password" ? (
                <>
                  <div className="field-mini-label">SSH 登录密码</div>
                  <Input.Password
                    prefix={<LockOutlined style={{ color: "#94a3b8" }} />}
                    placeholder="输入登录密码 (回车直接连接)"
                    value={conn.password || ""}
                    onChange={(e) =>
                      onChangeConn({ ...conn, password: e.target.value })
                    }
                    onPressEnter={() => onConnect(saveProfile, rememberSecret)}
                  />
                </>
              ) : (
                <>
                  <div className="field-mini-label">选择本地 SSH 私钥</div>
                  <Space.Compact style={{ width: "100%" }}>
                    <Select
                      style={{ width: "100%" }}
                      placeholder="从 ~/.ssh 选择私钥..."
                      value={conn.private_key_path || undefined}
                      onChange={(val) =>
                        onChangeConn({ ...conn, private_key_path: val })
                      }
                      options={[
                        ...localKeys.map((k) => ({
                          value: k.path,
                          label: `${k.name} (${k.key_type})`,
                        })),
                        ...(conn.private_key_path &&
                        !localKeys.some((k) => k.path === conn.private_key_path)
                          ? [
                              {
                                value: conn.private_key_path,
                                label: conn.private_key_path,
                              },
                            ]
                          : []),
                      ]}
                    />
                    <Tooltip title="浏览选择本地私钥文件">
                      <Button icon={<FolderOpenOutlined />} onClick={handleBrowseKey} />
                    </Tooltip>
                  </Space.Compact>
                </>
              )}
            </Col>

            {conn.auth_method === "private_key" && (
              <Col span={12}>
                <div className="field-mini-label">私钥口令 (Passphrase，无加密口令留空)</div>
                <Input.Password
                  placeholder="若私钥受口令保护请填写"
                  value={conn.passphrase || ""}
                  onChange={(e) =>
                    onChangeConn({ ...conn, passphrase: e.target.value })
                  }
                />
              </Col>
            )}

            {conn.username.trim() !== "root" && (
              <Col span={12}>
                <div className="field-mini-label">
                  sudo 提权密码 (非 root 账号使用；若与登录密码相同可留空自动复用)
                </div>
                <Input.Password
                  placeholder="留空则自动尝试复用登录密码"
                  value={conn.sudo_password || ""}
                  onChange={(e) =>
                    onChangeConn({ ...conn, sudo_password: e.target.value })
                  }
                />
              </Col>
            )}
          </Row>

          <Divider style={{ margin: "12px 0 10px" }} />

          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 10,
            }}
          >
            <Space size={16}>
              <Checkbox
                checked={saveProfile}
                onChange={(e) => setSaveProfile(e.target.checked)}
              >
                保存到常用主机快捷拨号
              </Checkbox>
              {saveProfile && (
                <Tooltip title="密码将加密写入 Windows 系统凭据管理器，绝不明文落盘">
                  <Checkbox
                    checked={rememberSecret}
                    onChange={(e) => setRememberSecret(e.target.checked)}
                  >
                    记住密码
                  </Checkbox>
                </Tooltip>
              )}
            </Space>

            <Space>
              <Button
                icon={<ApartmentOutlined />}
                onClick={onOpenBatchAddModal}
              >
                批量添加多台主机标签...
              </Button>
              <Button
                type="primary"
                icon={<ApiOutlined />}
                loading={connecting}
                onClick={() => onConnect(saveProfile, rememberSecret)}
              >
                连接主机进入配置
              </Button>
            </Space>
          </div>
        </Card>

        {connectError && (
          <Alert
            type="error"
            showIcon
            style={{ marginTop: 12 }}
            message="连接主机失败"
            description={connectError}
          />
        )}

        {/* 二层 / 局域网全栈自动发现面板 */}
        <div style={{ marginTop: 18 }}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: 8,
              flexWrap: "wrap",
              gap: 6,
            }}
          >
            <Space size={6} wrap>
              <Typography.Text strong style={{ color: "#475569" }}>
                二层 / 局域网全栈发现（无 DHCP / 跨网段 / IPv6 链路本地直连）
              </Typography.Text>
              {l2Report && (
                <Tag
                  color={l2Report.npcap_available ? "geekblue" : "default"}
                  style={{ margin: 0, fontSize: 11 }}
                >
                  {l2Report.npcap_available
                    ? "Npcap 0x88B5 纯裸帧已启用"
                    : "未检测到 Npcap · 零驱动二层模式"}
                </Tag>
              )}
              {discoveredHosts.length > 0 && (
                <Tag color="blue" style={{ margin: 0 }}>
                  发现 {discoveredHosts.length} 台
                </Tag>
              )}
            </Space>
            <Button
              size="small"
              icon={<RadarChartOutlined />}
              loading={mdnsScanning}
              onClick={handleScanMdns}
            >
              {mdnsScanning ? "正在二层/局域网扫描..." : "二层 / 局域网扫描"}
            </Button>
          </div>
          {discoveredHosts.length > 0 ? (
            <Row gutter={[10, 10]}>
              {discoveredHosts.map((h) => {
                const badge = formatChannelTag(h);
                return (
                  <Col span={8} key={h.id}>
                    <div
                      className="speed-dial-card"
                      style={{
                        borderColor: h.is_live_installer
                          ? "#91caff"
                          : h.is_foreign_subnet
                          ? "#ffd591"
                          : undefined,
                        background: h.is_live_installer
                          ? "#f0f9ff"
                          : h.is_foreign_subnet
                          ? "#fffbe6"
                          : undefined,
                      }}
                      onClick={() => handleSelectDiscoveredHost(h)}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          marginBottom: 4,
                        }}
                      >
                        <Typography.Text strong ellipsis style={{ maxWidth: 135, fontSize: 13 }}>
                          {h.hostname}
                        </Typography.Text>
                        <Tag color={badge.color} style={{ margin: 0, fontSize: 10 }}>
                          {badge.label}
                        </Tag>
                      </div>
                      <Typography.Text type="secondary" ellipsis style={{ fontSize: 11.5, display: "block" }}>
                        {h.ip}:{h.ssh_port}
                      </Typography.Text>
                      {(h.mac || h.mac_vendor) && (
                        <Typography.Text type="secondary" ellipsis style={{ fontSize: 11, display: "block" }}>
                          {h.mac_vendor ? `${h.mac_vendor} · ` : ""}
                          {h.mac}
                        </Typography.Text>
                      )}
                      {h.is_foreign_subnet && h.foreign_subnet_ipv4 && (
                        <Tag color="orange" style={{ margin: "4px 0 0", fontSize: 10 }}>
                          异网段IP: {h.foreign_subnet_ipv4}
                          {h.ipv6_link_local ? " → 已走 fe80:: 直连" : ""}
                        </Tag>
                      )}
                      {h.ssh_banner && (
                        <Typography.Text type="secondary" ellipsis style={{ fontSize: 10.5, display: "block", marginTop: 2 }}>
                          {h.ssh_banner}
                        </Typography.Text>
                      )}
                      {(h.switch_port_hint || h.vlan_tag_hint) && (
                        <Typography.Text type="secondary" ellipsis style={{ fontSize: 10.5, display: "block" }}>
                          {h.switch_port_hint ? `交换机口: ${h.switch_port_hint}` : ""}
                          {h.switch_port_hint && h.vlan_tag_hint ? " · " : ""}
                          {h.vlan_tag_hint ? `VLAN ${h.vlan_tag_hint}` : ""}
                        </Typography.Text>
                      )}
                      {h.vlans_summary && (
                        <Typography.Text type="secondary" ellipsis style={{ fontSize: 10.5, display: "block" }}>
                          VLAN: {h.vlans_summary}
                        </Typography.Text>
                      )}
                      {h.is_live_installer && h.mac && (
                        <div style={{ marginTop: 6 }}>
                          <Button
                            size="small"
                            style={{ fontSize: 11, padding: "0 6px", height: 22 }}
                            onClick={(e) => {
                              e.stopPropagation();
                              setTempIpHost(h);
                            }}
                          >
                            二层设临时IP
                          </Button>
                        </div>
                      )}
                    </div>
                  </Col>
                );
              })}
            </Row>
          ) : mdnsScannedOnce && !mdnsScanning ? (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              暂未发现活跃的二层/局域网主机；若目标机刚上电，请等待网卡 Link Up 及 VLAN 探测约 10~20 秒后重试。
            </Typography.Text>
          ) : null}
        </div>

        <Modal
          open={!!tempIpHost}
          title={`二层签名临时设 IP (${tempIpHost?.hostname || tempIpHost?.mac || ""})`}
          okText="下发签名二层指令"
          confirmLoading={tempIpBusy}
          onCancel={() => setTempIpHost(null)}
          onOk={handleApplyL2TempIp}
        >
          <Space direction="vertical" style={{ width: "100%" }} size={10}>
            <Alert
              type="info"
              showIcon
              message="指令通过 SHA-256 签名校验（复用上方所选预置私钥或 Root 密码），支持 Npcap 0x88B5 纯裸帧及零驱动 ff02::1/255.255.255.255 下发。"
            />
            <Input
              addonBefore="目标 MAC"
              value={tempIpHost?.mac || ""}
              disabled
            />
            <Input
              addonBefore="临时 IPv4/掩码"
              placeholder="例如 192.168.1.250/24"
              value={tempIpCidr}
              onChange={(e) => setTempIpCidr(e.target.value)}
            />
          </Space>
        </Modal>

        {/* 下方常用主机快捷拨号卡片区 (Speed Dial) */}
        {savedHosts.length > 0 && (
          <div style={{ marginTop: 22 }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                marginBottom: 10,
              }}
            >
              <Typography.Text strong style={{ color: "#475569" }}>
                常用主机快捷拨号（点击直接在当前标签页连接）
              </Typography.Text>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                支持 Ubuntu / Debian / 树莓派 / Armbian / Jetson / Alpine / OpenWrt / openEuler / Rocky
              </Typography.Text>
            </div>
            <Row gutter={[10, 10]}>
              {savedHosts.slice(0, 8).map((h) => (
                <Col span={6} key={h.id}>
                  <div
                    className="speed-dial-card"
                    onClick={() => handleSpeedDialClick(h)}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        marginBottom: 4,
                      }}
                    >
                      <Space size={6} style={{ overflow: "hidden" }}>
                        <DesktopOutlined style={{ color: "#1677ff" }} />
                        <Typography.Text
                          strong
                          ellipsis
                          style={{ maxWidth: 135, fontSize: 13 }}
                        >
                          {h.name}
                        </Typography.Text>
                      </Space>
                      <Popconfirm
                        title="移除该常用主机记录？"
                        onConfirm={(e) => {
                          if (e) e.stopPropagation();
                          handleDeleteProfile(
                            e as unknown as React.MouseEvent,
                            h.id
                          );
                        }}
                        onCancel={(e) => e?.stopPropagation()}
                      >
                        <Button
                          size="small"
                          type="text"
                          danger
                          icon={<DeleteOutlined />}
                          onClick={(e) => e.stopPropagation()}
                        />
                      </Popconfirm>
                    </div>
                    <Typography.Text
                      type="secondary"
                      ellipsis
                      style={{ fontSize: 12, display: "block" }}
                    >
                      {h.username}@{h.host}:{h.port}
                    </Typography.Text>
                    <div style={{ marginTop: 6 }}>
                      <Tag
                        color={h.auth_method === "private_key" ? "green" : "blue"}
                        style={{ fontSize: 11, margin: 0 }}
                      >
                        {h.auth_method === "private_key" ? (
                          <>
                            <KeyOutlined /> 私钥
                          </>
                        ) : h.remember_secret ? (
                          "已记密码"
                        ) : (
                          "需输密码"
                        )}
                      </Tag>
                    </div>
                  </div>
                </Col>
              ))}
            </Row>
          </div>
        )}
      </div>
    </div>
  );
};
