import React, { useState } from "react";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Collapse,
  Divider,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from "antd";
import {
  ApartmentOutlined,
  ApiOutlined,
  CloudServerOutlined,
  CopyOutlined,
  DeleteOutlined,
  DesktopOutlined,
  FolderOpenOutlined,
  KeyOutlined,
  LockOutlined,
  RadarChartOutlined,
  SearchOutlined,
  ToolOutlined,
  UserOutlined,
  WindowsOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import {
  LIVE_ISO_DEFAULT_PASSWORD,
  LIVE_ISO_DEFAULT_PORT,
  LIVE_ISO_DEFAULT_USERNAME,
  type DiscoveredMdnsHost,
  type EsxiSoapBootstrapRes,
  type L2DiscoveryReport,
  type LocalKeyFileCandidate,
  type SavedHostProfile,
  type SshConnectionConfig,
  type VaultStatus,
  type WinRmBootstrapRes,
} from "../types";

interface Props {
  tabId: string;
  conn: SshConnectionConfig;
  connecting: boolean;
  connectError: string | null;
  savedHosts: SavedHostProfile[];
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  vaultStatus?: VaultStatus | null;
  onOpenVaultModal?: () => void;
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
  vaultStatus,
  onOpenVaultModal,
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

  // 免 SSH 快速引导助手状态
  const [esxiHost, setEsxiHost] = useState("");
  const [esxiPort, setEsxiPort] = useState(443);
  const [esxiUser, setEsxiUser] = useState("root");
  const [esxiPwd, setEsxiPwd] = useState("");
  const [esxiBusy, setEsxiBusy] = useState(false);
  const [esxiResult, setEsxiResult] = useState<EsxiSoapBootstrapRes | null>(null);

  const [winrmHost, setWinrmHost] = useState("");
  const [winrmPort, setWinrmPort] = useState(5985);
  const [winrmHttps, setWinrmHttps] = useState(false);
  const [winrmUser, setWinrmUser] = useState("Administrator");
  const [winrmPwd, setWinrmPwd] = useState("");
  const [winrmBusy, setWinrmBusy] = useState(false);
  const [winrmResult, setWinrmResult] = useState<WinRmBootstrapRes | null>(null);

  const [winPsScript, setWinPsScript] = useState<string>("");
  const [loadingPsScript, setLoadingPsScript] = useState(false);

  const handleLoadWinPsScript = async () => {
    if (winPsScript) return;
    setLoadingPsScript(true);
    try {
      const s = await api.getWindowsEnableSshScript();
      setWinPsScript(s);
    } catch (e) {
      message.error(`获取 PowerShell 脚本失败: ${String(e)}`);
    } finally {
      setLoadingPsScript(false);
    }
  };

  const handleBootstrapEsxi = async () => {
    const targetHost = (esxiHost || conn.host).trim();
    if (!targetHost) {
      message.warning("请输入 ESXi 主机 IP 地址");
      return;
    }
    if (!esxiPwd) {
      message.warning("请输入 ESXi root 密码");
      return;
    }
    setEsxiBusy(true);
    setEsxiResult(null);
    try {
      const res = await api.bootstrapEsxiSshViaSoap({
        host: targetHost,
        port: esxiPort || 443,
        username: esxiUser.trim() || "root",
        password: esxiPwd,
        enable_ssh: true,
      });
      setEsxiResult(res);
      if (res.ok && res.ssh_running) {
        message.success("已通过 :443 SOAP 成功开启 ESXi TSM-SSH！");
      } else if (res.restricted_free_license) {
        message.warning("检测到 ESXi 免费版 API 限制，请按下方 Host Client 步骤开启 SSH");
      } else {
        message.info(res.message);
      }
    } catch (e) {
      message.error(`ESXi SOAP 开启 SSH 失败: ${String(e)}`);
    } finally {
      setEsxiBusy(false);
    }
  };

  const handleBootstrapWinrm = async () => {
    const targetHost = (winrmHost || conn.host).trim();
    if (!targetHost) {
      message.warning("请输入 Windows Server IP 地址");
      return;
    }
    if (!winrmPwd) {
      message.warning("请输入 Windows 管理员密码");
      return;
    }
    setWinrmBusy(true);
    setWinrmResult(null);
    try {
      const res = await api.bootstrapWindowsSshViaWinrm({
        host: targetHost,
        port: winrmPort || (winrmHttps ? 5986 : 5985),
        use_https: winrmHttps,
        username: winrmUser.trim() || "Administrator",
        password: winrmPwd,
      });
      setWinrmResult(res);
      if (res.ok && res.ssh_ready) {
        message.success("已通过 WinRM 远程开启 OpenSSH Server！");
      } else {
        message.warning(res.message || "WinRM 远程引导未完成，请查看下方反馈");
      }
    } catch (e) {
      message.error(`WinRM 开启 OpenSSH 失败: ${String(e)}`);
    } finally {
      setWinrmBusy(false);
    }
  };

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

  const isUnconfiguredDefaultLive = (h: DiscoveredMdnsHost) =>
    Boolean(h.is_live_installer && h.live_auth_mode !== "custom");

  const handleApplyDefaultLiveCreds = () => {
    onChangeConn({
      ...conn,
      port: conn.port || LIVE_ISO_DEFAULT_PORT,
      username: LIVE_ISO_DEFAULT_USERNAME,
      auth_method: "password",
      password: LIVE_ISO_DEFAULT_PASSWORD,
    });
    message.success(
      `已自动填充初始化镜像内置默认登录凭据 (${LIVE_ISO_DEFAULT_USERNAME} / ${LIVE_ISO_DEFAULT_PASSWORD})`
    );
  };

  const handleApplyL2TempIp = async () => {
    if (!tempIpHost) return;
    if (!tempIpHost.mac) {
      message.warning("该设备缺少 MAC 地址，无法下发二层临时 IP 指令");
      return;
    }
    setTempIpBusy(true);
    try {
      const effectiveL2Password =
        conn.auth_method === "password"
          ? conn.password?.trim() ||
            (isUnconfiguredDefaultLive(tempIpHost)
              ? LIVE_ISO_DEFAULT_PASSWORD
              : undefined)
          : undefined;
      const msg = await api.assignL2TempIp({
        target_mac: tempIpHost.mac,
        target_ipv4_cidr: tempIpCidr.trim(),
        scope_id: tempIpHost.scope_id || undefined,
        auth_password: effectiveL2Password,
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
    const v6Note =
      h.is_foreign_subnet && h.ipv6_link_local ? " [已自动走 IPv6 链路本地免改网段]" : "";

    if (h.is_live_installer) {
      if (useKey) {
        const nextCfg: SshConnectionConfig = {
          ...conn,
          host: connectHost,
          port: h.ssh_port || LIVE_ISO_DEFAULT_PORT,
          username: LIVE_ISO_DEFAULT_USERNAME,
          private_key_path: conn.private_key_path || localKeys[0].path,
        };
        onChangeConn(nextCfg);
        onConnect(false, false, nextCfg);
        return;
      }

      if (isUnconfiguredDefaultLive(h)) {
        const autoPassword =
          h.live_auth_mode === "default" || !conn.password?.trim()
            ? LIVE_ISO_DEFAULT_PASSWORD
            : conn.password;
        const nextCfg: SshConnectionConfig = {
          ...conn,
          host: connectHost,
          port: h.ssh_port || LIVE_ISO_DEFAULT_PORT,
          username: LIVE_ISO_DEFAULT_USERNAME,
          auth_method: "password",
          password: autoPassword,
        };
        onChangeConn(nextCfg);
        message.success(
          `已自动填充初始化镜像内置默认登录凭据 (${LIVE_ISO_DEFAULT_USERNAME} / ${LIVE_ISO_DEFAULT_PASSWORD}) 并连接 ${h.hostname}${v6Note}`
        );
        onConnect(false, false, nextCfg);
        return;
      }

      // live_auth_mode === "custom": 已自定义密码或密钥的引导镜像
      const nextCfg: SshConnectionConfig = {
        ...conn,
        host: connectHost,
        port: h.ssh_port || LIVE_ISO_DEFAULT_PORT,
        username: LIVE_ISO_DEFAULT_USERNAME,
      };
      onChangeConn(nextCfg);
      if (conn.password?.trim()) {
        onConnect(false, false, nextCfg);
      } else {
        message.info(
          `已填入 ${h.hostname} (${connectHost}:${h.ssh_port})${v6Note}；检测到该引导镜像已配置自定义凭据，请输入密码或切换本地私钥后连接`
        );
      }
      return;
    }

    const nextCfg: SshConnectionConfig = {
      ...conn,
      host: connectHost,
      port: h.ssh_port || 22,
      username: conn.username || "root",
    };
    onChangeConn(nextCfg);
    message.info(
      `已填入 ${h.hostname} (${connectHost}:${h.ssh_port})${v6Note}，请确认认证凭据后点击连接`
    );
  };

  const handleAddressInput = (raw: string) => {
    const val = raw.trim();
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
      message.info("已填入主机地址与账号，请输入 SSH 登录密码后点击连接（如保险箱已锁定可先解锁）");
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

  const rememberSecretTooltip = vaultStatus?.is_portable
    ? "便携模式：凭据仅经主密码加密存入同目录 vault.enc (AES-256-GCM + Argon2id)，绝不写入 Windows 系统凭据管理器或注册表"
    : "凭据受本地加密保险箱 (vault.enc) 保护加密存储，绝不明文落盘";

  return (
    <div className="new-tab-canvas">
      <div className="new-tab-center-box">
        <div style={{ textAlign: "center", marginBottom: 20 }}>
          <Typography.Title level={3} style={{ margin: "0 0 6px 0", color: "#0f172a" }}>
            linux初始化助手
          </Typography.Title>
          <Typography.Text type="secondary">
            输入目标 Linux / Windows / VMware ESXi 主机地址连接并探测环境，或通过顶部 <Typography.Text code>+</Typography.Text> 号与「批量添加」管理多台主机标签页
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
                placeholder="root / Administrator / ubuntu"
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
                  <div
                    className="field-mini-label"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                    }}
                  >
                    <span>SSH 登录密码</span>
                    <Tooltip title="针对未额外改密的默认装机初始化镜像，一键自动填入内置 root / linuxinit">
                      <Tag
                        color="processing"
                        icon={<KeyOutlined />}
                        style={{
                          margin: 0,
                          cursor: "pointer",
                          fontSize: 11,
                          lineHeight: "17px",
                        }}
                        onClick={handleApplyDefaultLiveCreds}
                      >
                        填充默认引导镜像凭据
                      </Tag>
                    </Tooltip>
                  </div>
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
                  <div
                    className="field-mini-label"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                    }}
                  >
                    <span>选择本地 SSH 私钥</span>
                    <Tooltip title="切换为密码认证并自动填入默认装机初始化镜像内置的 root / linuxinit">
                      <Tag
                        color="processing"
                        icon={<KeyOutlined />}
                        style={{
                          margin: 0,
                          cursor: "pointer",
                          fontSize: 11,
                          lineHeight: "17px",
                        }}
                        onClick={handleApplyDefaultLiveCreds}
                      >
                        填充默认引导镜像凭据
                      </Tag>
                    </Tooltip>
                  </div>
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
            <Space size={12} wrap>
              <Checkbox
                checked={saveProfile}
                onChange={(e) => setSaveProfile(e.target.checked)}
              >
                保存到常用主机快捷拨号
              </Checkbox>
              {saveProfile && (
                <Tooltip title={rememberSecretTooltip}>
                  <Checkbox
                    checked={rememberSecret}
                    onChange={(e) => setRememberSecret(e.target.checked)}
                  >
                    记住密码
                  </Checkbox>
                </Tooltip>
              )}
              {vaultStatus?.is_portable && (
                <Tag
                  color={vaultStatus.unlocked ? "success" : "warning"}
                  style={{ margin: 0, cursor: "pointer", fontSize: 11 }}
                  onClick={onOpenVaultModal}
                >
                  {vaultStatus.unlocked
                    ? "便携模式 · vault.enc 加密存储已解锁"
                    : "便携模式 · vault.enc 未解锁（点击解锁）"}
                </Tag>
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

        {/* 免 SSH 快速引导助手（折叠面板） */}
        <Collapse
          size="small"
          style={{ marginTop: 14, background: "#ffffff", borderRadius: 10 }}
          onChange={(keys) => {
            if (Array.isArray(keys) ? keys.includes("zero-ssh") : keys === "zero-ssh") {
              handleLoadWinPsScript();
            }
          }}
          items={[
            {
              key: "zero-ssh",
              label: (
                <Space size={8}>
                  <ToolOutlined style={{ color: "#1677ff" }} />
                  <Typography.Text strong>
                    新机未开 SSH？免 SSH 快速引导助手
                  </Typography.Text>
                  <Tag color="purple" style={{ margin: 0, fontSize: 11 }}>ESXi :443 SOAP</Tag>
                  <Tag color="cyan" style={{ margin: 0, fontSize: 11 }}>Windows Server WinRM</Tag>
                  <Tag color="blue" style={{ margin: 0, fontSize: 11 }}>Win10/11 一键脚本</Tag>
                </Space>
              ),
              children: (
                <Tabs
                  size="small"
                  onChange={(k) => {
                    if (k === "win-desktop") handleLoadWinPsScript();
                  }}
                  items={[
                    {
                      key: "esxi-soap",
                      label: (
                        <span>
                          <CloudServerOutlined /> ESXi 7/8（默认关 SSH）
                        </span>
                      ),
                      children: (
                        <Space direction="vertical" size={8} style={{ width: "100%" }}>
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                            新装 VMware ESXi 7/8 默认关闭 SSH。输入主机 IP 与 root 密码，通过 HTTPS :443 vSphere SOAP API 一键开启 <Typography.Text code>TSM-SSH</Typography.Text> 服务：
                          </Typography.Text>
                          <Row gutter={8}>
                            <Col span={7}>
                              <Input
                                size="small"
                                addonBefore="IP"
                                placeholder={conn.host || "192.168.1.50"}
                                value={esxiHost}
                                onChange={(e) => setEsxiHost(e.target.value)}
                              />
                            </Col>
                            <Col span={4}>
                              <InputNumber
                                size="small"
                                style={{ width: "100%" }}
                                min={1}
                                max={65535}
                                value={esxiPort}
                                onChange={(v) => setEsxiPort(Number(v || 443))}
                              />
                            </Col>
                            <Col span={4}>
                              <Input
                                size="small"
                                placeholder="root"
                                value={esxiUser}
                                onChange={(e) => setEsxiUser(e.target.value)}
                              />
                            </Col>
                            <Col span={5}>
                              <Input.Password
                                size="small"
                                placeholder="root 密码"
                                value={esxiPwd}
                                onChange={(e) => setEsxiPwd(e.target.value)}
                                onPressEnter={handleBootstrapEsxi}
                              />
                            </Col>
                            <Col span={4}>
                              <Button
                                size="small"
                                type="primary"
                                block
                                loading={esxiBusy}
                                onClick={handleBootstrapEsxi}
                              >
                                开启 SSH
                              </Button>
                            </Col>
                          </Row>

                          {esxiResult && (
                            <Alert
                              type={
                                esxiResult.ok && esxiResult.ssh_running
                                  ? "success"
                                  : esxiResult.restricted_free_license
                                    ? "warning"
                                    : "error"
                              }
                              showIcon
                              message={
                                esxiResult.ok && esxiResult.ssh_running
                                  ? "ESXi TSM-SSH 已成功开启！"
                                  : esxiResult.restricted_free_license
                                    ? "检测到 ESXi 免费版 (Free Hypervisor) 限制了只写 SOAP API"
                                    : "ESXi SSH 开启失败"
                              }
                              description={
                                <Space direction="vertical" size={6} style={{ width: "100%" }}>
                                  <div style={{ fontSize: 12 }}>{esxiResult.message}</div>
                                  {esxiResult.restricted_free_license && (
                                    <div style={{ fontSize: 12, background: "#fffbe6", padding: "6px 8px", borderRadius: 4, border: "1px solid #ffe58f" }}>
                                      <strong>Host Client 手动开启步骤：</strong>
                                      <br />
                                      1. 浏览器打开 <Typography.Text code copyable>{`https://${(esxiHost || conn.host).trim()}/ui`}</Typography.Text> 并以 <Typography.Text code>root</Typography.Text> 登录；
                                      <br />
                                      2. 左侧点击「主机 (Host)」→ 顶部「操作 (Actions)」→「服务 (Services)」→「启用安全 Shell (Enable Secure Shell / SSH)」；
                                      <br />
                                      3. 开启后返回本工具直接点击上方「连接主机」。
                                    </div>
                                  )}
                                  {esxiResult.ok && esxiResult.ssh_running && (
                                    <Button
                                      size="small"
                                      type="primary"
                                      onClick={() => {
                                        const nextCfg: SshConnectionConfig = {
                                          ...conn,
                                          host: (esxiHost || conn.host).trim(),
                                          port: 22,
                                          username: esxiUser.trim() || "root",
                                          auth_method: "password",
                                          password: esxiPwd,
                                        };
                                        onChangeConn(nextCfg);
                                        onConnect(saveProfile, rememberSecret, nextCfg);
                                      }}
                                    >
                                      立即填入上方并 SSH 连接
                                    </Button>
                                  )}
                                </Space>
                              }
                            />
                          )}
                        </Space>
                      ),
                    },
                    {
                      key: "winrm",
                      label: (
                        <span>
                          <WindowsOutlined /> Windows Server（默认开 WinRM）
                        </span>
                      ),
                      children: (
                        <Space direction="vertical" size={8} style={{ width: "100%" }}>
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                            Windows Server 2016/2019/2022/2025 默认开启 WinRM (:5985)。通过本机 SSPI 远程自动安装并启动 OpenSSH Server + 放行防火墙 22 端口：
                          </Typography.Text>
                          <Row gutter={8} align="middle">
                            <Col span={6}>
                              <Input
                                size="small"
                                addonBefore="IP"
                                placeholder={conn.host || "192.168.1.60"}
                                value={winrmHost}
                                onChange={(e) => setWinrmHost(e.target.value)}
                              />
                            </Col>
                            <Col span={4}>
                              <InputNumber
                                size="small"
                                style={{ width: "100%" }}
                                min={1}
                                max={65535}
                                value={winrmPort}
                                onChange={(v) => setWinrmPort(Number(v || 5985))}
                              />
                            </Col>
                            <Col span={3}>
                              <Checkbox
                                checked={winrmHttps}
                                onChange={(e) => {
                                  const checked = e.target.checked;
                                  setWinrmHttps(checked);
                                  setWinrmPort(checked ? 5986 : 5985);
                                }}
                              >
                                HTTPS
                              </Checkbox>
                            </Col>
                            <Col span={4}>
                              <Input
                                size="small"
                                placeholder="Administrator"
                                value={winrmUser}
                                onChange={(e) => setWinrmUser(e.target.value)}
                              />
                            </Col>
                            <Col span={4}>
                              <Input.Password
                                size="small"
                                placeholder="管理员密码"
                                value={winrmPwd}
                                onChange={(e) => setWinrmPwd(e.target.value)}
                                onPressEnter={handleBootstrapWinrm}
                              />
                            </Col>
                            <Col span={3}>
                              <Button
                                size="small"
                                type="primary"
                                block
                                loading={winrmBusy}
                                onClick={handleBootstrapWinrm}
                              >
                                开启 SSH
                              </Button>
                            </Col>
                          </Row>

                          {winrmResult && (
                            <Alert
                              type={winrmResult.ok && winrmResult.ssh_ready ? "success" : "warning"}
                              showIcon
                              message={
                                winrmResult.ok && winrmResult.ssh_ready
                                  ? "Windows OpenSSH Server 已就绪！"
                                  : "WinRM 远程引导反馈"
                              }
                              description={
                                <Space direction="vertical" size={6} style={{ width: "100%" }}>
                                  <div style={{ fontSize: 12 }}>{winrmResult.message}</div>
                                  {winrmResult.ok && winrmResult.ssh_ready ? (
                                    <Button
                                      size="small"
                                      type="primary"
                                      onClick={() => {
                                        const nextCfg: SshConnectionConfig = {
                                          ...conn,
                                          host: (winrmHost || conn.host).trim(),
                                          port: 22,
                                          username: winrmUser.trim() || "Administrator",
                                          auth_method: "password",
                                          password: winrmPwd,
                                        };
                                        onChangeConn(nextCfg);
                                        onConnect(saveProfile, rememberSecret, nextCfg);
                                      }}
                                    >
                                      立即填入上方并 SSH 连接
                                    </Button>
                                  ) : winrmResult.manual_script ? (
                                    <div>
                                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                                        <Typography.Text strong style={{ fontSize: 11.5 }}>
                                          兜底手动执行命令（管理员 PowerShell）：
                                        </Typography.Text>
                                        <Button
                                          size="small"
                                          icon={<CopyOutlined />}
                                          onClick={() => {
                                            navigator.clipboard?.writeText(winrmResult.manual_script);
                                            message.success("已复制管理员 PowerShell 开启命令");
                                          }}
                                        >
                                          一键复制
                                        </Button>
                                      </div>
                                      <pre className="code-preview-block" style={{ fontSize: 11, maxHeight: 110 }}>
                                        {winrmResult.manual_script}
                                      </pre>
                                    </div>
                                  ) : null}
                                </Space>
                              }
                            />
                          )}
                        </Space>
                      ),
                    },
                    {
                      key: "win-desktop",
                      label: (
                        <span>
                          <DesktopOutlined /> Win10 / 11 桌面版（单行命令）
                        </span>
                      ),
                      children: (
                        <Space direction="vertical" size={8} style={{ width: "100%" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                              在目标 Windows 10/11 桌面版以「管理员身份运行 PowerShell」，粘贴执行下方单行命令即可安装并自启 OpenSSH Server：
                            </Typography.Text>
                            <Button
                              size="small"
                              type="primary"
                              icon={<CopyOutlined />}
                              loading={loadingPsScript}
                              onClick={async () => {
                                let txt = winPsScript;
                                if (!txt) {
                                  try {
                                    txt = await api.getWindowsEnableSshScript();
                                    setWinPsScript(txt);
                                  } catch (e) {
                                    message.error(String(e));
                                    return;
                                  }
                                }
                                await navigator.clipboard?.writeText(txt);
                                message.success("已复制 Windows 管理员 PowerShell 单行开启命令");
                              }}
                            >
                              一键复制单行管理员命令
                            </Button>
                          </div>
                          <pre className="code-preview-block" style={{ fontSize: 11.5, maxHeight: 120 }}>
                            {winPsScript || (loadingPsScript ? "正在生成 PowerShell 命令..." : "点击上方按钮一键生成并复制单行命令")}
                          </pre>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
          ]}
        />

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
                      {h.is_live_installer && (
                        <Tag
                          color={isUnconfiguredDefaultLive(h) ? "success" : "gold"}
                          style={{ margin: "4px 0 0", fontSize: 10 }}
                        >
                          {isUnconfiguredDefaultLive(h)
                            ? "内置默认凭据 · 点击自动填充直连"
                            : "已设自定义凭据"}
                        </Tag>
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
              message="指令通过 SHA-256 签名校验（未额外改密的默认初始化镜像无需手填，自动复用内置默认口令；自定义镜像请先在上方填写对应 Root 密码），支持 Npcap 0x88B5 纯裸帧及零驱动 ff02::1/255.255.255.255 下发。"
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
                支持 Ubuntu / Debian / Rocky / Alpine / ARM / Windows Server / VMware ESXi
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
                          vaultStatus?.is_portable ? "保险箱已记" : "已记密码"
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
