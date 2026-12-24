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
  Table,
  Tag,
  Typography,
  message,
} from "antd";
import {
  CheckCircleOutlined,
  CloudDownloadOutlined,
  CopyOutlined,
  DeleteOutlined,
  FolderOpenOutlined,
  GlobalOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  StopOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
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
  const [busy, setBusy] = useState<boolean>(false);
  const [downloading, setDownloading] = useState<boolean>(false);
  const [manualHostId, setManualHostId] = useState<string>("");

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
    refreshAll();
    let unlisten: (() => void) | undefined;
    api
      .onNetbootEvent((ev: NetbootClientEvent) => {
        api.getNetbootStatus().then(onStatusChange).catch(() => {});
        void ev;
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, [open]);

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
    setBusy(true);
    try {
      const next = await api.startNetbootServer({
        bind_ip: bindIp.trim(),
        http_port: httpPort || 18080,
        enable_proxy_dhcp: enableProxyDhcp,
        enable_mini_tftp: enableMiniTftp,
        live_iso_path: liveIsoPath.trim() || undefined,
      });
      onStatusChange(next);
      message.success(
        `网络引导服务已启动：HTTP :${next.http_port}${next.proxy_dhcp_active ? " · ProxyDHCP 零侵入监听中" : ""}`
      );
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

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={860}
      footer={
        <Space>
          <Button onClick={refreshAll}>刷新状态</Button>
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
          {status?.running && <Badge status="processing" text="运行中" />}
        </Space>
      }
    >
      <Space direction="vertical" style={{ width: "100%" }} size={12}>
        <Alert
          type="info"
          showIcon
          message="零侵入 ProxyDHCP（yiaddr 恒为 0.0.0.0）+ 全 HTTP 极速引导（灵感源自字节跳动 HTTPBOOT 方案）"
          description="绝不分配任何 IP 地址，与现有路由器/机房 DHCP 零冲突。仅应答带有 PXEClient / HTTPClient / iPXE 标识的裸机请求；支持 UEFI HTTP Boot 直出、Legacy/UEFI PXE 经 Mini-TFTP 秒切 iPXE HTTP，以及免解压 Token-HTTP 虚拟 ISO 并发直出（Linux / Windows / ESXi）。"
        />

        {status?.warning && (
          <Alert type="warning" showIcon message="部分 UDP 端口提示" description={status.warning} />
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
              默认引导的 Minimal Live ISO（约 42 MB）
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
            <Space wrap size={14}>
              <Checkbox
                checked={enableProxyDhcp}
                disabled={status?.running}
                onChange={(e) => setEnableProxyDhcp(e.target.checked)}
              >
                启用 ProxyDHCP (UDP 67/4011，不分配 IP)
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

        {status?.running && (
          <Space wrap size={8}>
            <Tag color="green">HTTP :{status.http_port} 运行中</Tag>
            <Tag color={status.proxy_dhcp_port67 ? "green" : "default"}>UDP 67</Tag>
            <Tag color={status.proxy_dhcp_port4011 ? "green" : "default"}>UDP 4011</Tag>
            <Tag color={status.tftp_active ? "green" : "default"}>TFTP :69</Tag>
            {status.boot_script_url && (
              <Typography.Text code copyable style={{ fontSize: 11.5 }}>
                {status.boot_script_url}
              </Typography.Text>
            )}
          </Space>
        )}

        <Divider style={{ margin: "4px 0" }} />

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
                  <Button
                    key="cp"
                    size="small"
                    type="link"
                    icon={<CopyOutlined />}
                    onClick={() => {
                      navigator.clipboard?.writeText(`${sh.base_url}/raw.iso`);
                      message.success("已复制 Token 镜像 URL");
                    }}
                  >
                    复制 URL
                  </Button>,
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
                  装机完成后主机将自动加入此列表，下次仍从网卡启动时自动 `sanboot` 跳回本地系统盘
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
