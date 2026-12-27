import React, { useEffect, useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Checkbox,
  Col,
  Divider,
  Input,
  InputNumber,
  List,
  Modal,
  Row,
  Select,
  Space,
  Statistic,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from "antd";
import {
  CheckCircleOutlined,
  CloudDownloadOutlined,
  CopyOutlined,
  DeleteOutlined,
  ExclamationCircleOutlined,
  ExportOutlined,
  FolderOpenOutlined,
  GlobalOutlined,
  MedicineBoxOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  StopOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import { save as saveDialog } from "@tauri-apps/plugin-dialog";
import { api } from "../api/tauri";
import type {
  HostPreflightReport,
  IpxeHttpIsoBuildRes,
  LocalNicCandidate,
  NetbootClientEvent,
  NetbootStatus,
} from "../types";

interface Props {
  open: boolean;
  status: NetbootStatus | null;
  onStatusChange: (next: NetbootStatus) => void;
  onClose: () => void;
}

function fmtSize(bytes: number): string {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i >= 2 ? 1 : 0)} ${units[i]}`;
}

export const NetbootServerModal: React.FC<Props> = ({
  open,
  status,
  onStatusChange,
  onClose,
}) => {
  const [nics, setNics] = useState<LocalNicCandidate[]>([]);
  const [bindIp, setBindIp] = useState<string>("");
  const [httpPort, setHttpPort] = useState<number>(18080);
  const [enableProxyDhcp, setEnableProxyDhcp] = useState<boolean>(true);
  const [enableMiniTftp, setEnableMiniTftp] = useState<boolean>(true);
  const [liveIsoPath, setLiveIsoPath] = useState<string>("");
  const [macWhitelistText, setMacWhitelistText] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [downloading, setDownloading] = useState<boolean>(false);
  const [manualHostId, setManualHostId] = useState<string>("");

  // Host Preflight Doctor 状态
  const [preflight, setPreflight] = useState<HostPreflightReport | null>(null);
  const [preflightLoading, setPreflightLoading] = useState<boolean>(false);

  // 1.5MB ipxe-http.iso 导出状态
  const [ipxeIsoBusy, setIpxeIsoBusy] = useState<boolean>(false);
  const [ipxeIsoRes, setIpxeIsoRes] = useState<IpxeHttpIsoBuildRes | null>(null);

  const runPreflight = async () => {
    setPreflightLoading(true);
    try {
      const report = await api.runHostPreflight();
      setPreflight(report);
    } catch {
      // ignore outside tauri
    } finally {
      setPreflightLoading(false);
    }
  };

  const refreshAll = async () => {
    try {
      const [nicList, st, bundled] = await Promise.all([
        api.listNetbootNics(),
        api.getNetbootStatus(),
        api.getBundledLiveIsos().catch(() => null),
      ]);
      setNics(nicList);
      onStatusChange(st);
      if (st.bind_ip) setBindIp(st.bind_ip);
      else if (nicList.length > 0 && !bindIp) setBindIp(nicList[0].ip);
      if (st.http_port) setHttpPort(st.http_port);
      if (st.live_iso_path && !liveIsoPath) setLiveIsoPath(st.live_iso_path);
      else if (!liveIsoPath && (bundled?.virt?.file_path || bundled?.standard?.file_path)) {
        setLiveIsoPath(bundled.virt?.file_path || bundled.standard?.file_path || "");
      }
    } catch {
      // ignore outside Tauri
    }
  };

  useEffect(() => {
    if (!open) return;
    let disposed = false;
    refreshAll();
    runPreflight();
    let unlisten: (() => void) | undefined;
    api
      .onNetbootEvent((ev: NetbootClientEvent) => {
        if (disposed) return;
        api
          .getNetbootStatus()
          .then((st) => {
            if (!disposed) onStatusChange(st);
          })
          .catch(() => {});
        void ev;
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, [open]);

  const isDegraded = Boolean(
    status?.running &&
      (status.warning ||
        (enableProxyDhcp && !status.proxy_dhcp_active) ||
        (enableMiniTftp && !status.tftp_active))
  );

  const handleToggleServer = async () => {
    if (status?.running) {
      setBusy(true);
      try {
        const next = await api.stopNetbootServer();
        onStatusChange(next);
        message.info("已停止 ProxyDHCP / HTTP Boot 网络引导服务");
      } catch (e) {
        message.error(String(e));
      } finally {
        setBusy(false);
      }
      return;
    }
    if (!bindIp.trim()) {
      message.warning("请选择监听的本机局域网网卡 IP");
      return;
    }
    const macList = macWhitelistText
      .split(/[\r\n,;\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    setBusy(true);
    try {
      const next = await api.startNetbootServer({
        bind_ip: bindIp.trim(),
        http_port: httpPort || 18080,
        enable_proxy_dhcp: enableProxyDhcp,
        enable_mini_tftp: enableMiniTftp,
        live_iso_path: liveIsoPath.trim() || undefined,
        mac_whitelist: macList.length > 0 ? macList : undefined,
      });
      onStatusChange(next);
      const nextDegraded = Boolean(
        next.warning ||
          (enableProxyDhcp && !next.proxy_dhcp_active) ||
          (enableMiniTftp && !next.tftp_active)
      );
      if (nextDegraded) {
        message.warning(
          `网络引导服务已降级启动（HTTP :${next.http_port} 就绪，但核心 UDP 67/69 存在绑定异常，请查看上方告警或使用 ipxe-http.iso 穿透方案）`
        );
      } else {
        message.success(
          `网络引导服务已完整启动：HTTP :${next.http_port}${next.proxy_dhcp_active ? " · ProxyDHCP 零侵入监听中" : ""}`
        );
      }
    } catch (e) {
      message.error(`启动失败: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadIpxe = async () => {
    setDownloading(true);
    try {
      const msg = await api.downloadNetbootChainloaders();
      message.success(msg);
      await refreshAll();
    } catch (e) {
      message.error(String(e));
    } finally {
      setDownloading(false);
    }
  };

  const handleAddIsoShare = async () => {
    const p = await api.pickOpenIsoFile("选择要通过 Token-HTTP 虚拟目录直出的 OS ISO");
    if (!p) return;
    try {
      await api.registerNetbootIsoShare(p);
      await refreshAll();
      message.success("已添加免解压 Token-HTTP 虚拟镜像直出");
    } catch (e) {
      message.error(String(e));
    }
  };

  const handleExportIpxeHttpIso = async () => {
    const targetIp = status?.bind_ip || bindIp.trim();
    const targetPort = status?.http_port || httpPort || 18080;
    if (!targetIp) {
      message.warning("请先选择监听的局域网网卡 IP，以便将控制台 HTTP URL 写入 ipxe-http.iso");
      return;
    }
    const outPath = await saveDialog({
      title: "导出 1.5MB ipxe-http.iso（穿透企业交换机 DHCP Snooping）",
      defaultPath: "ipxe-http.iso",
      filters: [{ name: "ISO 光盘镜像", extensions: ["iso"] }],
    });
    if (!outPath) return;

    const consoleUrl =
      status?.boot_script_url ||
      `http://${targetIp}:${targetPort}/boot/dynamic.ipxe`;

    setIpxeIsoBusy(true);
    setIpxeIsoRes(null);
    try {
      const res = await api.buildIpxeHttpIso({
        output_iso_path: outPath,
        console_http_url: consoleUrl,
      });
      setIpxeIsoRes(res);
      message.success(res.message || `已导出 ipxe-http.iso (${fmtSize(res.size_bytes)})`);
    } catch (e) {
      message.error(`导出 ipxe-http.iso 失败: ${String(e)}`);
    } finally {
      setIpxeIsoBusy(false);
    }
  };

  const activeUpNics = (preflight?.nics || []).filter((n) => n.is_up);
  const hasPublicNic = activeUpNics.some((n) =>
    n.network_category.toLowerCase().includes("public") ||
    n.network_category.includes("公用")
  );
  const fwBlocked = Boolean(
    preflight &&
      preflight.firewall_public_active &&
      !preflight.firewall_inbound_rule_present
  );
  const hasPortConflicts = Boolean(preflight && preflight.port_conflicts.length > 0);

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={920}
      footer={
        <Space wrap>
          <Button icon={<ReloadOutlined />} onClick={() => { refreshAll(); runPreflight(); }}>
            刷新状态与预检
          </Button>
          <Button
            icon={<ExportOutlined />}
            loading={ipxeIsoBusy}
            onClick={handleExportIpxeHttpIso}
          >
            一键导出 1.5MB ipxe-http.iso（穿透 DHCP Snooping）
          </Button>
          <Button onClick={onClose}>关闭</Button>
          <Button
            type="primary"
            danger={Boolean(status?.running)}
            icon={status?.running ? <StopOutlined /> : <PlayCircleOutlined />}
            loading={busy}
            onClick={handleToggleServer}
          >
            {status?.running ? "停止网络引导服务" : "启动 HTTP 网络装机引导"}
          </Button>
        </Space>
      }
      title={
        <Space>
          <GlobalOutlined style={{ color: "#1677ff" }} />
          <span>内置零侵入 ProxyDHCP + UEFI HTTP Boot / iPXE 网络装机引擎</span>
          {status?.running && (
            <Badge
              status={isDegraded ? "warning" : "processing"}
              text={isDegraded ? "降级运行（部分 UDP 异常）" : "运行中"}
            />
          )}
        </Space>
      }
    >
      <Space direction="vertical" style={{ width: "100%" }} size={12}>
        {/* Host Preflight Doctor 宿主机预检仪红绿灯卡片 */}
        <div
          className="preflight-doctor-card"
          style={{
            borderColor:
              hasPortConflicts || (preflight && !preflight.is_elevated_admin)
                ? "#ffa39e"
                : fwBlocked || hasPublicNic
                  ? "#ffe58f"
                  : "#b7eb8f",
            background:
              hasPortConflicts || (preflight && !preflight.is_elevated_admin)
                ? "#fff2f0"
                : fwBlocked || hasPublicNic
                  ? "#fffbe6"
                  : "#f6ffed",
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 8,
              marginBottom: 6,
            }}
          >
            <Space size={6}>
              <MedicineBoxOutlined style={{ color: "#1677ff", fontSize: 15 }} />
              <Typography.Text strong style={{ fontSize: 13 }}>
                Host Preflight Doctor · 宿主机环境预检仪
              </Typography.Text>
            </Space>
            <Button
              size="small"
              icon={<ReloadOutlined />}
              loading={preflightLoading}
              onClick={runPreflight}
            >
              重新体检
            </Button>
          </div>

          {preflight ? (
            <Space direction="vertical" size={6} style={{ width: "100%" }}>
              <Space wrap size={6}>
                <Tag
                  color={preflight.is_elevated_admin ? "success" : "error"}
                  icon={
                    preflight.is_elevated_admin ? (
                      <CheckCircleOutlined />
                    ) : (
                      <ExclamationCircleOutlined />
                    )
                  }
                  style={{ margin: 0 }}
                >
                  UAC 管理员: {preflight.is_elevated_admin ? "已提权" : "未提权 (UDP 67/69 可能绑定失败)"}
                </Tag>
                <Tag
                  color={preflight.webview2_version ? "success" : "warning"}
                  style={{ margin: 0 }}
                >
                  WebView2: {preflight.webview2_version || "未检出"}
                </Tag>
                <Tag color="geekblue" style={{ margin: 0 }}>
                  {preflight.portable_mode ? "U盘便携模式" : "标准安装模式"}
                </Tag>
                <Tag
                  color={hasPublicNic ? "warning" : "success"}
                  icon={hasPublicNic ? <WarningOutlined /> : <CheckCircleOutlined />}
                  style={{ margin: 0 }}
                >
                  网络档位: {hasPublicNic ? "存在公用网络 (Public，可能拦截入站)" : "专用网络 (Private)"}
                </Tag>
                <Tag
                  color={fwBlocked ? "error" : "success"}
                  icon={fwBlocked ? <WarningOutlined /> : <SafetyCertificateOutlined />}
                  style={{ margin: 0 }}
                >
                  Defender 入站放行: {fwBlocked ? "未放行（建议放行）" : "正常"}
                </Tag>
                <Tag
                  color={hasPortConflicts ? "error" : "success"}
                  style={{ margin: 0 }}
                >
                  端口冲突: {hasPortConflicts ? `${preflight.port_conflicts.length} 处冲突` : "无冲突"}
                </Tag>
              </Space>

              {(fwBlocked || preflight.firewall_fix_cmd) && fwBlocked && (
                <Alert
                  type="warning"
                  showIcon
                  style={{ padding: "5px 10px" }}
                  message={
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <span style={{ fontSize: 12 }}>
                        检测到 Windows Defender 公用防火墙启用且缺少入站放行规则，裸机可能无法访问本机 HTTP/TFTP/ProxyDHCP 端口！
                      </span>
                      {preflight.firewall_fix_cmd && (
                        <Button
                          size="small"
                          type="primary"
                          icon={<CopyOutlined />}
                          onClick={() => {
                            navigator.clipboard?.writeText(preflight.firewall_fix_cmd);
                            message.success("已复制管理员 PowerShell 防火墙放行命令");
                          }}
                        >
                          一键复制放行命令
                        </Button>
                      )}
                    </div>
                  }
                  description={
                    preflight.firewall_fix_cmd ? (
                      <Typography.Text code style={{ fontSize: 11 }}>
                        {preflight.firewall_fix_cmd}
                      </Typography.Text>
                    ) : undefined
                  }
                />
              )}

              {hasPortConflicts && (
                <Alert
                  type="error"
                  showIcon
                  style={{ padding: "5px 10px" }}
                  message="检测到关键端口被其他进程占用（将导致 ProxyDHCP/TFTP 绑定失败）："
                  description={
                    <Space wrap size={4}>
                      {preflight.port_conflicts.map((c, idx) => (
                        <Tag key={idx} color="red" style={{ margin: 0 }}>
                          {c}
                        </Tag>
                      ))}
                    </Space>
                  }
                />
              )}

              {preflight.warnings.length > 0 && (
                <div style={{ fontSize: 11.5, color: "#92400e" }}>
                  {preflight.warnings.map((w, idx) => (
                    <div key={idx}>• {w}</div>
                  ))}
                </div>
              )}
            </Space>
          ) : (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {preflightLoading ? "正在体检 UAC 权限、Defender 防火墙与 UDP 端口占用..." : "点击右侧「重新体检」检测宿主机环境"}
            </Typography.Text>
          )}
        </div>

        {/* 降级告警态（绝不用绿色掩盖 UDP 67/69 失败） */}
        {isDegraded && (
          <Alert
            type="error"
            showIcon
            message="网络引导服务处于降级运行状态（核心 UDP 67/69 绑定失败或受限）"
            description={
              <Space direction="vertical" size={4} style={{ width: "100%" }}>
                <div>
                  {status?.warning ||
                    "ProxyDHCP (UDP 67/4011) 或 Mini-TFTP (UDP 69) 未能成功绑定。当前仅 HTTP 镜像直出服务可用。"}
                </div>
                <div style={{ fontSize: 12 }}>
                  建议：以管理员身份重启本工具排查端口冲突，或直接点击底部<strong>「一键导出 1.5MB ipxe-http.iso」</strong>挂载至 IPMI/虚拟光驱，完全绕过 DHCP Snooping 与 UDP 67/69！
                </div>
              </Space>
            }
          />
        )}

        {ipxeIsoRes && (
          <Alert
            type="success"
            showIcon
            closable
            onClose={() => setIpxeIsoRes(null)}
            message={`已生成 ipxe-http.iso (${fmtSize(ipxeIsoRes.size_bytes)}) — 可直接穿透 DHCP Snooping 引导裸机`}
            description={
              <div style={{ fontSize: 12 }}>
                输出路径：<Typography.Text code copyable>{ipxeIsoRes.output_path}</Typography.Text>
                <div>{ipxeIsoRes.message}</div>
              </div>
            }
          />
        )}

        <Row gutter={[12, 8]}>
          <Col span={10}>
            <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
              监听的 Windows 局域网网卡
            </div>
            <Select
              size="small"
              style={{ width: "100%" }}
              disabled={status?.running}
              value={bindIp || undefined}
              onChange={setBindIp}
              options={nics.map((n) => ({ value: n.ip, label: n.label }))}
              placeholder="选择局域网 IPv4 网卡"
            />
          </Col>
          <Col span={4}>
            <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
              HTTP 端口
            </div>
            <InputNumber
              size="small"
              style={{ width: "100%" }}
              disabled={status?.running}
              min={1024}
              max={65535}
              value={httpPort}
              onChange={(v) => setHttpPort(Number(v || 18080))}
            />
          </Col>
          <Col span={10}>
            <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
              默认引导的 Minimal Live ISO（约 62 MB）
            </div>
            <Space.Compact style={{ width: "100%" }}>
              <Input
                size="small"
                disabled={status?.running}
                placeholder="可选：选择已生成的 Minimal Live .iso"
                value={liveIsoPath}
                onChange={(e) => setLiveIsoPath(e.target.value)}
              />
              <Button
                size="small"
                disabled={status?.running}
                icon={<FolderOpenOutlined />}
                onClick={async () => {
                  const p = await api.pickOpenIsoFile("选择用于网络引导的 Minimal Live ISO");
                  if (p) setLiveIsoPath(p);
                }}
              />
            </Space.Compact>
          </Col>

          <Col span={24}>
            <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
              [可选] MAC 白名单（仅应答白名单内的裸机 PXE/HTTP 请求，逗号或换行分隔，留空允许全部）
            </div>
            <Input
              size="small"
              disabled={status?.running}
              placeholder="例如：AA:BB:CC:11:22:33, 52:54:00:12:34:56（生产机房强烈建议填入待装机 MAC 防误引导）"
              value={macWhitelistText}
              onChange={(e) => setMacWhitelistText(e.target.value)}
            />
          </Col>

          <Col span={24}>
            <Space wrap size={12}>
              <Checkbox
                checked={enableProxyDhcp}
                disabled={status?.running}
                onChange={(e) => setEnableProxyDhcp(e.target.checked)}
              >
                启用 ProxyDHCP (UDP 67/4011，yiaddr=0.0.0.0 零侵入)
              </Checkbox>
              <Checkbox
                checked={enableMiniTftp}
                disabled={status?.running}
                onChange={(e) => setEnableMiniTftp(e.target.checked)}
              >
                启用 Mini-TFTP (UDP 69，仅传 iPXE 引导链)
              </Checkbox>
              <Tag color={status?.has_ipxe_efi ? "success" : "warning"}>
                ipxe.efi {status?.has_ipxe_efi ? "已缓存" : "缺失"}
              </Tag>
              <Tag color={status?.has_undionly_kpxe ? "success" : "warning"}>
                undionly.kpxe {status?.has_undionly_kpxe ? "已缓存" : "缺失"}
              </Tag>
              <Button
                size="small"
                icon={<CloudDownloadOutlined />}
                loading={downloading}
                onClick={handleDownloadIpxe}
              >
                一键下载 iPXE 引导链 (~1.1 MB)
              </Button>
            </Space>
          </Col>
        </Row>

        {/* 运行态实时计数器与 Token-HTTP 基地址 */}
        {status?.running && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 6,
              background: isDegraded ? "#fffbe6" : "#f0f9ff",
              border: `1px solid ${isDegraded ? "#ffe58f" : "#bae6fd"}`,
            }}
          >
            <Row gutter={[12, 8]} align="middle">
              <Col span={12}>
                <Space wrap size={6}>
                  <Tag color="green">HTTP :{status.http_port}</Tag>
                  <Tag color={status.proxy_dhcp_port67 ? "green" : enableProxyDhcp ? "error" : "default"}>
                    UDP 67 {status.proxy_dhcp_port67 ? "✓" : "✗"}
                  </Tag>
                  <Tag color={status.proxy_dhcp_port4011 ? "green" : enableProxyDhcp ? "warning" : "default"}>
                    UDP 4011 {status.proxy_dhcp_port4011 ? "✓" : "✗"}
                  </Tag>
                  <Tag color={status.tftp_active ? "green" : enableMiniTftp ? "error" : "default"}>
                    TFTP :69 {status.tftp_active ? "✓" : "✗"}
                  </Tag>
                </Space>
                <div style={{ marginTop: 6 }}>
                  {status.boot_script_url && (
                    <div style={{ fontSize: 11.5 }}>
                      引导脚本：
                      <Typography.Text code copyable style={{ fontSize: 11 }}>
                        {status.boot_script_url}
                      </Typography.Text>
                    </div>
                  )}
                  {status.token_http_base_url && (
                    <div style={{ fontSize: 11.5, marginTop: 2 }}>
                      Token-HTTP 基址：
                      <Typography.Text code copyable style={{ fontSize: 11 }}>
                        {status.token_http_base_url}
                      </Typography.Text>
                    </div>
                  )}
                </div>
              </Col>
              <Col span={4}>
                <Statistic
                  title={<span style={{ fontSize: 11 }}>收 DHCP 包</span>}
                  value={status.rx_dhcp_packets ?? 0}
                  valueStyle={{ fontSize: 16, fontWeight: 600 }}
                />
              </Col>
              <Col span={4}>
                <Statistic
                  title={<span style={{ fontSize: 11 }}>发 Proxy Offer</span>}
                  value={status.tx_dhcp_offers ?? 0}
                  valueStyle={{ fontSize: 16, fontWeight: 600, color: "#1677ff" }}
                />
              </Col>
              <Col span={4}>
                <Statistic
                  title={<span style={{ fontSize: 11 }}>活跃 TFTP</span>}
                  value={status.active_tftp_transfers ?? 0}
                  valueStyle={{ fontSize: 16, fontWeight: 600, color: "#16a34a" }}
                />
              </Col>
            </Row>
          </div>
        )}

        <Divider style={{ margin: "2px 0" }} />

        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <Typography.Text strong>
              Token 鉴权免解压虚拟 ISO 直出目录（多机千兆/万兆并发安装无 SSH 瓶颈）
            </Typography.Text>
            <Button size="small" icon={<PlusOutlined />} onClick={handleAddIsoShare}>
              添加共享 ISO
            </Button>
          </div>
          <List
            size="small"
            bordered
            locale={{ emptyText: "暂未添加虚拟 HTTP 共享 ISO（点击右上角「添加共享 ISO」即可秒级映射，不占用 C 盘解压空间）" }}
            dataSource={status?.active_shares || []}
            renderItem={(sh) => (
              <List.Item
                actions={[
                  <Tooltip key="cp" title="复制单机/并发装机直出 ISO URL">
                    <Button
                      size="small"
                      type="link"
                      icon={<CopyOutlined />}
                      onClick={() => {
                        navigator.clipboard?.writeText(`${sh.base_url}/raw.iso`);
                        message.success("已复制 Token 镜像 URL");
                      }}
                    >
                      复制 URL
                    </Button>
                  </Tooltip>,
                  <Button
                    key="rm"
                    size="small"
                    type="text"
                    danger
                    icon={<DeleteOutlined />}
                    onClick={async () => {
                      const next = await api.removeNetbootIsoShare(sh.token);
                      onStatusChange(next);
                    }}
                  />,
                ]}
              >
                <Space wrap size={6}>
                  <Typography.Text strong>{sh.distro_pretty_name}</Typography.Text>
                  <Tag color={sh.os_family === "windows" ? "blue" : sh.os_family === "esxi" ? "purple" : "green"}>
                    {sh.os_family}
                  </Tag>
                  <Tag>{fmtSize(sh.size_bytes)}</Tag>
                  <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                    请求 {sh.requests_served} 次
                  </Typography.Text>
                </Space>
              </List.Item>
            )}
          />
        </div>

        <Row gutter={12}>
          <Col span={10}>
            <Typography.Text strong>防装机死循环 · 已放行本地硬盘启动列表</Typography.Text>
            <Space.Compact style={{ width: "100%", marginTop: 6, marginBottom: 6 }}>
              <Input
                size="small"
                placeholder="手动添加 MAC 或 SMBIOS UUID"
                value={manualHostId}
                onChange={(e) => setManualHostId(e.target.value)}
              />
              <Button
                size="small"
                icon={<CheckCircleOutlined />}
                onClick={async () => {
                  if (!manualHostId.trim()) return;
                  const next = await api.markNetbootHostProvisioned(manualHostId.trim());
                  onStatusChange(next);
                  setManualHostId("");
                }}
              >
                放行
              </Button>
            </Space.Compact>
            <div style={{ maxHeight: 130, overflowY: "auto", border: "1px solid #e2e8f0", borderRadius: 6, padding: 6 }}>
              {(status?.provisioned_hosts || []).length === 0 ? (
                <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>
                  装机完成后主机将自动加入此列表，下次仍从网卡启动时自动 sanboot 跳回本地系统盘
                </Typography.Text>
              ) : (
                <Space wrap size={4}>
                  {(status?.provisioned_hosts || []).map((id) => (
                    <Tag
                      key={id}
                      closable
                      color="green"
                      onClose={async () => {
                        const next = await api.unmarkNetbootHostProvisioned(id);
                        onStatusChange(next);
                      }}
                    >
                      {id}
                    </Tag>
                  ))}
                </Space>
              )}
            </div>
          </Col>
          <Col span={14}>
            <Typography.Text strong>实时引导请求日志</Typography.Text>
            <Table
              size="small"
              pagination={false}
              scroll={{ y: 155 }}
              style={{ marginTop: 6 }}
              rowKey={(r, i) => `${r.timestamp}-${r.client_ip}-${i}`}
              dataSource={status?.recent_events || []}
              locale={{ emptyText: "等待 PXE / UEFI HTTP Boot / iPXE 客户端请求..." }}
              columns={[
                { title: "时间", dataIndex: "timestamp", width: 70 },
                { title: "架构", dataIndex: "arch", width: 78 },
                { title: "客户端", dataIndex: "client_ip", width: 105 },
                { title: "动作", dataIndex: "action_taken", ellipsis: true },
              ]}
            />
          </Col>
        </Row>
      </Space>
    </Modal>
  );
};
