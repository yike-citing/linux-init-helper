import React, { useMemo, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Input,
  InputNumber,
  Modal,
  Progress,
  Radio,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from "antd";
import {
  CheckCircleFilled,
  CloseCircleFilled,
  DownloadOutlined,
  EyeOutlined,
  LoadingOutlined,
  RocketOutlined,
  StopOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type { BatchHostStatusEvent, MultiTabExecItem } from "../types";
import { formStateToBatchPlan, type HostTabState } from "../utils/planMapper";

interface Props {
  open: boolean;
  tabs: HostTabState[];
  activeTab: HostTabState;
  batchStatuses: Record<string, BatchHostStatusEvent>;
  onClose: () => void;
  onUpdateTabForm: (
    tabId: string,
    patch: Partial<HostTabState["form"]>
  ) => void;
  onJumpToTab: (tabId: string) => void;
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
  const connectedTabs = useMemo(
    () => tabs.filter((t) => t.probe !== null),
    [tabs]
  );

  const [selectedTabIds, setSelectedTabIds] = useState<string[]>(() =>
    connectedTabs.map((t) => t.id)
  );
  const [planMode, setPlanMode] = useState<"sync_active" | "per_tab">(
    "sync_active"
  );
  const [concurrency, setConcurrency] = useState<number>(6);
  const [continueOnError, setContinueOnError] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);

  // 确保打开弹窗时自动勾选所有已连接标签（保留已有选择子集）
  React.useEffect(() => {
    if (open) {
      setSelectedTabIds(connectedTabs.map((t) => t.id));
    }
  }, [open, connectedTabs.length]);

  const handleStart = async () => {
    const targets = connectedTabs.filter((t) => selectedTabIds.includes(t.id));
    if (targets.length === 0) {
      message.warning("请至少勾选一台已连接的主机标签");
      return;
    }

    const activeOs = activeTab.probe?.os_family || "linux";
    const activePlan = formStateToBatchPlan(activeTab.form, activeOs);
    const items: MultiTabExecItem[] = targets.map((t) => {
      const tOs = t.probe?.os_family || "linux";
      if (planMode === "per_tab") {
        return {
          tab_id: t.id,
          plan: formStateToBatchPlan(t.form, tOs),
        };
      }
      // 同步当前激活标签页的通用策略，严禁跨系统类型广播（仅同 os_family 允许同步）
      if (tOs !== activeOs) {
        return {
          tab_id: t.id,
          plan: formStateToBatchPlan(t.form, tOs),
        };
      }
      const cloned = structuredClone(activePlan);
      const tabOwnPlan = formStateToBatchPlan(t.form, tOs);

      // 主机名策略：若该标签页自身勾选并填写了不同主机名则优先用该标签自己的
      if (t.form.checkHostname && t.form.newHostname.trim()) {
        cloned.enable_hostname = true;
        cloned.hostname = tabOwnPlan.hostname;
      } else if (activePlan.enable_hostname && targets.length > 1) {
        // 多机同步时，若别的机器未单独配主机名，避免多机刷成同一主机名（除非只有1台）
        if (t.id !== activeTab.id) {
          cloned.enable_hostname = false;
        }
      }

      // 静态 IP 策略：绝不允许将同一静态 IP 广播覆盖到多台机器！只使用各自标签页独立设置的 IP
      if (t.form.checkIpConfig && tabOwnPlan.ip_config) {
        cloned.enable_ip_change = true;
        cloned.ip_config = {
          ...tabOwnPlan.ip_config,
          nic_name: "auto",
        };
      } else if (t.id !== activeTab.id) {
        cloned.enable_ip_change = false;
      }

      // SSH 目标账号对齐各自登录账号（若同步框里为空或匹配）
      if (cloned.enable_ssh_key && cloned.ssh_key && t.probe) {
        if (!cloned.ssh_key.target_username.trim()) {
          cloned.ssh_key.target_username = t.probe.connected_user;
        }
        if (cloned.ssh_key.write_local_ssh_config) {
          const alias =
            t.form.checkHostname && t.form.newHostname.trim()
              ? t.form.newHostname.trim()
              : `linux-${t.probe.connected_host.replace(/\./g, "-")}`;
          cloned.ssh_key.local_ssh_alias = alias;
        }
      }

      return {
        tab_id: t.id,
        plan: cloned,
      };
    });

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
    const header = "原IP,端口,账号,状态,探测系统,ARM SoC/型号,新主机名,最终IP,耗时(秒),错误信息";
    const rows = connectedTabs.map((t) => {
      const st = batchStatuses[t.id];
      const cols = [
        t.probe?.connected_host || t.conn.host,
        String(t.conn.port),
        t.conn.username,
        st?.status || t.execStatus,
        st?.detected_os || t.probe?.os_pretty_name || "",
        st?.detected_soc || [t.probe?.soc_vendor, t.probe?.board_model].filter(Boolean).join(" "),
        st?.final_hostname || (t.form.checkHostname ? t.form.newHostname : t.probe?.hostname || ""),
        st?.final_ip || (t.form.checkIpConfig ? t.form.ipCidr : t.conn.host),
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

  const columns = [
    {
      title: "主机标签",
      key: "host",
      width: 210,
      render: (_: unknown, row: HostTabState) => (
        <div>
          <Space size={4}>
            <Typography.Text strong>
              {row.probe?.connected_host}:{row.probe?.connected_port}
            </Typography.Text>
            <Tag color={row.probe?.os_family === "windows" ? "cyan" : row.probe?.os_family === "esxi" ? "purple" : "default"} style={{ margin: 0, fontSize: 10 }}>
              {row.probe?.os_family === "windows" ? "Win" : row.probe?.os_family === "esxi" ? "ESXi" : "Linux"}
            </Tag>
            {row.id === activeTab.id && <Tag color="blue">当前页</Tag>}
          </Space>
          <div style={{ fontSize: 11.5, color: "#64748b" }}>
            {row.probe?.os_pretty_name} ({row.probe?.arch})
            {row.probe?.soc_vendor ? ` · ${row.probe.soc_vendor}` : ""}
          </div>
        </div>
      ),
    },
    {
      title: "目标主机名 (勾选覆盖)",
      key: "hostname",
      width: 175,
      render: (_: unknown, row: HostTabState) => (
        <Space.Compact size="small" style={{ width: "100%" }}>
          <Checkbox
            checked={row.form.checkHostname}
            disabled={running}
            style={{ marginRight: 6, marginTop: 4 }}
            onChange={(e) =>
              onUpdateTabForm(row.id, { checkHostname: e.target.checked })
            }
          />
          <Input
            size="small"
            disabled={running}
            placeholder={row.probe?.hostname}
            value={row.form.newHostname}
            onChange={(e) =>
              onUpdateTabForm(row.id, {
                newHostname: e.target.value,
                checkHostname: !!e.target.value.trim(),
              })
            }
          />
        </Space.Compact>
      ),
    },
    {
      title: "目标静态 IP/掩码 (勾选修改)",
      key: "ip",
      width: 195,
      render: (_: unknown, row: HostTabState) => (
        <Space.Compact size="small" style={{ width: "100%" }}>
          <Checkbox
            checked={row.form.checkIpConfig}
            disabled={running}
            style={{ marginRight: 6, marginTop: 4 }}
            onChange={(e) =>
              onUpdateTabForm(row.id, { checkIpConfig: e.target.checked })
            }
          />
          <Input
            size="small"
            disabled={running}
            placeholder="例如 192.168.1.201/24"
            value={row.form.ipCidr}
            onChange={(e) =>
              onUpdateTabForm(row.id, {
                ipCidr: e.target.value,
                ipMode: "static",
                checkIpConfig: !!e.target.value.trim(),
              })
            }
          />
        </Space.Compact>
      ),
    },
    {
      title: "实时状态与进度",
      key: "status",
      render: (_: unknown, row: HostTabState) => {
        const st = batchStatuses[row.id];
        if (!st) return <Tag>就绪待执行</Tag>;
        const pct =
          st.total_steps > 0
            ? Math.round((st.current_step / st.total_steps) * 100)
            : 0;
        return (
          <div>
            <Space size={6}>
              {st.status === "queued" && <Tag>排队中</Tag>}
              {(st.status === "probing" || st.status === "running") && (
                <Tag icon={<LoadingOutlined />} color="processing">
                  {st.current_step}/{st.total_steps}
                </Tag>
              )}
              {st.status === "success" && (
                <Tag icon={<CheckCircleFilled />} color="success">
                  完成 ({(st.duration_ms / 1000).toFixed(1)}s)
                </Tag>
              )}
              {st.status === "failed" && (
                <Tag icon={<CloseCircleFilled />} color="error">
                  失败
                </Tag>
              )}
              {st.status === "cancelled" && <Tag color="warning">已取消</Tag>}
              <Typography.Text
                ellipsis
                style={{ maxWidth: 190, fontSize: 12 }}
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
      title: "查看",
      key: "jump",
      width: 80,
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

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={980}
      title={
        <Space>
          <RocketOutlined style={{ color: "#1677ff" }} />
          <span>多线程并发执行多台已连接主机 ({connectedTabs.length} 台在线)</span>
        </Space>
      }
      footer={[
        <Button
          key="csv"
          icon={<DownloadOutlined />}
          disabled={connectedTabs.length === 0}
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
      <Space direction="vertical" size={12} style={{ width: "100%" }}>
        <Alert
          type="info"
          showIcon
          message="选择并发配置模式与工作线程数（注：为防止多台机器被刷成同一静态 IP，静态 IP 仅使用每台主机表格中各自独立勾选配置的值）"
        />

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 12,
            padding: "10px 12px",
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
            <Radio value="sync_active">
              以【当前标签页 ({activeTab.probe?.hostname})】勾选的通用配置为准同步下发（保留各机独立主机名/静态IP）
            </Radio>
            <Radio value="per_tab">各标签页按各自已勾选的配置项独立执行</Radio>
          </Radio.Group>

          <Space wrap size={14}>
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

        <Table
          rowKey="id"
          size="small"
          columns={columns}
          dataSource={connectedTabs}
          pagination={false}
          scroll={{ y: 360 }}
          rowSelection={{
            selectedRowKeys: selectedTabIds,
            onChange: (keys) => setSelectedTabIds(keys as string[]),
            getCheckboxProps: () => ({ disabled: running }),
          }}
        />
      </Space>
    </Modal>
  );
};
