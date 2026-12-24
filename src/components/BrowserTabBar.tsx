import React from "react";
import { Button, Space, Tooltip } from "antd";
import {
  ApartmentOutlined,
  CloseOutlined,
  GlobalOutlined,
  PlusOutlined,
  RocketOutlined,
} from "@ant-design/icons";
import type { HostTabState } from "../utils/planMapper";

interface Props {
  tabs: HostTabState[];
  activeTabId: string;
  netbootRunning?: boolean;
  onSelectTab: (id: string) => void;
  onCloseTab: (id: string) => void;
  onAddNewTab: () => void;
  onOpenBatchAddModal: () => void;
  onOpenLiveIsoBuilder: () => void;
  onOpenNetbootServer: () => void;
}

export const BrowserTabBar: React.FC<Props> = ({
  tabs,
  activeTabId,
  netbootRunning,
  onSelectTab,
  onCloseTab,
  onAddNewTab,
  onOpenBatchAddModal,
  onOpenLiveIsoBuilder,
  onOpenNetbootServer,
}) => {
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

      <Space size={6} style={{ flexShrink: 0, paddingLeft: 8 }}>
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
        <Tooltip title="生成内嵌 mDNS + VLAN 1~4094 自动扫描的无损瘦身 Minimal Live 引导 ISO (~42 MB)">
          <Button
            size="small"
            icon={<RocketOutlined />}
            onClick={onOpenLiveIsoBuilder}
          >
            制作装机引导 ISO
          </Button>
        </Tooltip>
        <Tooltip title="通过 mDNS 局域网发现、IP 网段、CSV 或历史记录一次性添加多台主机标签并并发连接">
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
