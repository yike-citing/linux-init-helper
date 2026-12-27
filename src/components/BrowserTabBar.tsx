import React, { useMemo, useState } from "react";
import { Badge, Button, Input, Popover, Space, Tag, Tooltip, Typography } from "antd";
import {
  ApartmentOutlined,
  CloseOutlined,
  GlobalOutlined,
  LockOutlined,
  PlusOutlined,
  RocketOutlined,
  SearchOutlined,
  UnlockOutlined,
} from "@ant-design/icons";
import type { VaultStatus } from "../types";
import type { HostTabState } from "../utils/planMapper";

interface Props {
  tabs: HostTabState[];
  activeTabId: string;
  netbootRunning?: boolean;
  vaultStatus?: VaultStatus | null;
  onSelectTab: (id: string) => void;
  onCloseTab: (id: string) => void;
  onAddNewTab: () => void;
  onOpenBatchAddModal: () => void;
  onOpenLiveIsoBuilder: () => void;
  onOpenNetbootServer: () => void;
  onOpenVaultModal: () => void;
}

type StatusFilter = "all" | "connected" | "running" | "error" | "live" | "idle";
type OsFilter = "all" | "linux" | "windows" | "esxi";

export const BrowserTabBar: React.FC<Props> = ({
  tabs,
  activeTabId,
  netbootRunning,
  vaultStatus,
  onSelectTab,
  onCloseTab,
  onAddNewTab,
  onOpenBatchAddModal,
  onOpenLiveIsoBuilder,
  onOpenNetbootServer,
  onOpenVaultModal,
}) => {
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchText, setSearchText] = useState("");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [osFilter, setOsFilter] = useState<OsFilter>("all");

  const renderDotClass = (tab: HostTabState) => {
    if (tab.connecting || tab.execStatus === "running") {
      return "tab-dot tab-dot-running";
    }
    if (tab.execStatus === "error" || tab.connectError) {
      return "tab-dot tab-dot-error";
    }
    if (tab.probe) {
      return "tab-dot tab-dot-connected";
    }
    return "tab-dot tab-dot-idle";
  };

  const renderTabTitle = (tab: HostTabState) => {
    if (tab.probe) {
      const osTag = tab.probe.is_live_installer
        ? "[Live] "
        : tab.probe.os_family === "windows"
          ? "[Win] "
          : tab.probe.os_family === "esxi"
            ? "[ESXi] "
            : "";
      return `${osTag}${tab.probe.hostname} (${tab.probe.connected_host})`;
    }
    if (tab.conn.host.trim()) {
      return tab.connecting
        ? `连接中 ${tab.conn.host}...`
        : tab.conn.host;
    }
    return "新建主机连接";
  };

  const errorCount = useMemo(
    () => tabs.filter((t) => t.execStatus === "error" || Boolean(t.connectError)).length,
    [tabs]
  );

  const filteredTabs = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return tabs.filter((t) => {
      if (statusFilter === "connected" && !t.probe) return false;
      if (statusFilter === "running" && !(t.connecting || t.execStatus === "running")) return false;
      if (statusFilter === "error" && !(t.execStatus === "error" || t.connectError)) return false;
      if (statusFilter === "live" && !t.probe?.is_live_installer) return false;
      if (statusFilter === "idle" && (t.probe || t.connecting || t.connectError)) return false;

      if (osFilter !== "all") {
        const fam = t.probe?.os_family || "linux";
        if (!t.probe || fam !== osFilter) return false;
      }

      if (q) {
        const hay = [
          t.probe?.hostname || "",
          t.probe?.connected_host || "",
          t.probe?.os_pretty_name || "",
          t.probe?.os_family || "",
          t.probe?.is_live_installer ? "live" : "",
          t.conn.host || "",
          t.conn.username || "",
          t.connectError || "",
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [tabs, searchText, statusFilter, osFilter]);

  const quickSearchContent = (
    <div style={{ width: 410 }}>
      <Input
        size="small"
        allowClear
        prefix={<SearchOutlined style={{ color: "#94a3b8" }} />}
        placeholder="按主机名 / IP / OS / 错误信息速搜标签..."
        value={searchText}
        onChange={(e) => setSearchText(e.target.value)}
        style={{ marginBottom: 8 }}
      />
      <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 4, marginBottom: 6 }}>
        <Space size={3} wrap>
          {(
            [
              { k: "all", label: `全部(${tabs.length})` },
              { k: "connected", label: "已连" },
              { k: "running", label: "运行中" },
              { k: "error", label: errorCount > 0 ? `失败(${errorCount})` : "失败" },
              { k: "live", label: "Live" },
              { k: "idle", label: "未连" },
            ] as { k: StatusFilter; label: string }[]
          ).map((item) => (
            <Tag
              key={item.k}
              color={
                statusFilter === item.k
                  ? item.k === "error"
                    ? "error"
                    : "blue"
                  : "default"
              }
              style={{ cursor: "pointer", margin: 0, fontSize: 11 }}
              onClick={() => setStatusFilter(item.k)}
            >
              {item.label}
            </Tag>
          ))}
        </Space>
        <Space size={3}>
          {(
            [
              { k: "all", label: "全OS" },
              { k: "linux", label: "Linux" },
              { k: "windows", label: "Win" },
              { k: "esxi", label: "ESXi" },
            ] as { k: OsFilter; label: string }[]
          ).map((item) => (
            <Tag
              key={item.k}
              color={osFilter === item.k ? "geekblue" : "default"}
              style={{ cursor: "pointer", margin: 0, fontSize: 10.5 }}
              onClick={() => setOsFilter(item.k)}
            >
              {item.label}
            </Tag>
          ))}
        </Space>
      </div>
      <div className="tab-quick-list">
        {filteredTabs.length === 0 ? (
          <div style={{ padding: 14, textAlign: "center", color: "#94a3b8", fontSize: 12 }}>
            无匹配的主机标签
          </div>
        ) : (
          filteredTabs.map((t) => {
            const isActive = t.id === activeTabId;
            return (
              <div
                key={t.id}
                className={`tab-quick-item ${isActive ? "tab-quick-item-active" : ""}`}
                onClick={() => {
                  onSelectTab(t.id);
                  setSearchOpen(false);
                }}
              >
                <span className={renderDotClass(t)} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <Typography.Text strong={isActive} ellipsis style={{ fontSize: 12.5 }}>
                      {renderTabTitle(t)}
                    </Typography.Text>
                    {t.probe?.is_live_installer && (
                      <Tag color="processing" style={{ margin: 0, fontSize: 10 }}>
                        Live
                      </Tag>
                    )}
                    {(t.execStatus === "error" || t.connectError) && (
                      <Tag color="error" style={{ margin: 0, fontSize: 10 }}>
                        异常
                      </Tag>
                    )}
                  </div>
                  <Typography.Text
                    type="secondary"
                    ellipsis
                    style={{ fontSize: 11, display: "block" }}
                  >
                    {t.connectError
                      ? t.connectError
                      : t.probe
                        ? `${t.probe.os_pretty_name} · ${t.probe.connected_user}@${t.probe.connected_host}:${t.probe.connected_port}`
                        : "未连接标签页"}
                  </Typography.Text>
                </div>
                <Button
                  size="small"
                  type="text"
                  icon={<CloseOutlined style={{ fontSize: 10 }} />}
                  onClick={(e) => {
                    e.stopPropagation();
                    onCloseTab(t.id);
                  }}
                />
              </div>
            );
          })
        )}
      </div>
    </div>
  );

  const renderVaultCapsule = () => {
    const unlocked = Boolean(vaultStatus?.unlocked);
    const exists = Boolean(vaultStatus?.vault_exists);
    const portable = Boolean(vaultStatus?.is_portable);

    const tooltip = !vaultStatus
      ? "正在读取加密保险箱 (vault.enc) 状态..."
      : unlocked
        ? `${portable ? "便携模式 " : ""}加密保险箱 (vault.enc) 已解锁 · ${
            vaultStatus.auto_lock_secs > 0
              ? `闲置 ${Math.round(vaultStatus.auto_lock_secs / 60)} 分钟自动锁定`
              : "手动锁定模式"
          }（点击管理/改密/一键锁定）`
        : exists
          ? `${portable ? "便携模式 " : ""}加密保险箱 (vault.enc) 已锁定，点击输入主密码解锁以存取已保存主机凭据`
          : `${portable ? "便携模式 " : ""}尚未初始化本地加密保险箱 (vault.enc)，点击设置主密码启用 AES-256-GCM 凭据加密`;

    return (
      <Tooltip title={tooltip}>
        <button
          type="button"
          className={`vault-capsule ${
            unlocked
              ? "vault-capsule-unlocked"
              : exists
                ? "vault-capsule-locked"
                : "vault-capsule-uninit"
          }`}
          onClick={onOpenVaultModal}
        >
          {unlocked ? (
            <UnlockOutlined style={{ fontSize: 12 }} />
          ) : (
            <LockOutlined style={{ fontSize: 12 }} />
          )}
          <span>
            {unlocked
              ? portable
                ? "便携保险箱已解锁"
                : "保险箱已解锁"
              : exists
                ? "保险箱已锁定"
                : "初始化保险箱"}
          </span>
        </button>
      </Tooltip>
    );
  };

  return (
    <div className="browser-tabbar">
      <div className="browser-tabs-scroll">
        {tabs.map((tab) => {
          const isActive = tab.id === activeTabId;
          const badgeText =
            tab.execStatus === "running" && tab.progress && tab.progress.total > 0
              ? `${tab.progress.current}/${tab.progress.total}`
              : null;

          return (
            <div
              key={tab.id}
              className={`browser-tab ${isActive ? "browser-tab-active" : ""}`}
              onClick={() => onSelectTab(tab.id)}
              title={
                tab.probe
                  ? `${tab.probe.connected_user}@${tab.probe.connected_host}:${tab.probe.connected_port} · ${tab.probe.os_pretty_name}`
                  : "空白连接标签页"
              }
            >
              <span className={renderDotClass(tab)} />
              <span className="browser-tab-title">{renderTabTitle(tab)}</span>
              {badgeText && <span className="browser-tab-badge">{badgeText}</span>}
              <span
                className="browser-tab-close"
                title="关闭标签页"
                onClick={(e) => {
                  e.stopPropagation();
                  onCloseTab(tab.id);
                }}
              >
                <CloseOutlined style={{ fontSize: 10 }} />
              </span>
            </div>
          );
        })}

        <Tooltip title="新建单个主机标签页 (+)">
          <Button
            type="text"
            size="small"
            icon={<PlusOutlined />}
            className="browser-add-btn"
            onClick={onAddNewTab}
          />
        </Tooltip>
      </div>

      <Space size={6} style={{ flexShrink: 0, paddingLeft: 8, paddingBottom: 4 }}>
        <Popover
          open={searchOpen}
          onOpenChange={setSearchOpen}
          trigger="click"
          placement="bottomRight"
          content={quickSearchContent}
        >
          <Tooltip title="快速搜索与状态筛选全部已打开主机标签（多机 50+ 标签一键直达）">
            <Badge
              count={errorCount > 0 ? errorCount : 0}
              size="small"
              offset={[-2, 2]}
            >
              <Button
                size="small"
                type={tabs.length > 5 ? "primary" : "default"}
                ghost={tabs.length > 5}
                icon={<SearchOutlined />}
              >
                {tabs.length > 5 ? `标签速搜 (${tabs.length})` : ""}
              </Button>
            </Badge>
          </Tooltip>
        </Popover>

        {renderVaultCapsule()}

        <Tooltip title="启动内置零侵入 ProxyDHCP + UEFI HTTP Boot / iPXE 网络装机与免解压 Token-HTTP 镜像直出引擎">
          <Button
            size="small"
            type={netbootRunning ? "primary" : "default"}
            ghost={netbootRunning}
            icon={<GlobalOutlined />}
            onClick={onOpenNetbootServer}
          >
            {netbootRunning ? "HTTP 网络引导 (运行中)" : "HTTP 网络引导"}
          </Button>
        </Tooltip>
        <Tooltip title="64KB 槽位秒级改密/注入公钥，或重打包内嵌 mDNS + VLAN 自动扫描的 Minimal Live 引导 ISO (~62 MB)">
          <Button
            size="small"
            icon={<RocketOutlined />}
            onClick={onOpenLiveIsoBuilder}
          >
            制作装机引导 ISO
          </Button>
        </Tooltip>
        <Tooltip title="通过二层/mDNS 局域网发现、IP 网段、CSV 或历史记录一次性添加多台主机标签并并发连接">
          <Button
            size="small"
            type="primary"
            ghost
            icon={<ApartmentOutlined />}
            onClick={onOpenBatchAddModal}
          >
            批量添加主机
          </Button>
        </Tooltip>
      </Space>
    </div>
  );
};
