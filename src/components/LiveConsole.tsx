import React, { useEffect, useRef } from "react";
import { Badge, Button, Progress, Space, Tag, Typography, message } from "antd";
import {
  ClearOutlined,
  CodeOutlined,
  CopyOutlined,
  DownOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  UpOutlined,
} from "@ant-design/icons";
import type { StepProgressPayload } from "../types";
import { logStore, useTabLogs } from "../utils/logStore";

interface Props {
  tabId?: string;
  progress: StepProgressPayload | null;
  expanded: boolean;
  tall?: boolean;
  onToggleExpand: () => void;
  onToggleTall?: () => void;
  onClear: () => void;
}

export const LiveConsole: React.FC<Props> = ({
  tabId,
  progress,
  expanded,
  tall = false,
  onToggleExpand,
  onToggleTall,
  onClear,
}) => {
  const logs = useTabLogs(tabId);
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (expanded && bodyRef.current) {
      bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
    }
  }, [logs, expanded]);

  const copyLogs = async (e: React.MouseEvent) => {
    e.stopPropagation();
    logStore.flushNow();
    const latestLogs = logStore.getTabLogs(tabId);
    const text = latestLogs
      .map((l) => `[${l.timestamp}] [${l.level.toUpperCase()}] [${l.step}] ${l.message}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      message.success("执行日志已复制到剪贴板");
    } catch {
      message.warning("复制日志失败");
    }
  };

  const levelClass = (lvl: string) => {
    switch (lvl) {
      case "success":
        return "log-success";
      case "warn":
        return "log-warn";
      case "error":
        return "log-error";
      case "stderr":
        return "log-stderr";
      case "info":
        return "log-info";
      default:
        return "log-stdout";
    }
  };

  const latestLog = logs.length > 0 ? logs[logs.length - 1] : null;

  return (
    <div
      className="console-panel"
      style={{ height: expanded ? (tall ? 385 : 215) : 36 }}
    >
      <div className="console-header" onClick={onToggleExpand}>
        <div className="console-header-left">
          <Space size={8} style={{ flexShrink: 0 }}>
            <CodeOutlined style={{ color: "#38bdf8" }} />
            <Typography.Text style={{ color: "#f1f5f9", fontSize: 12.5, fontWeight: 500 }}>
              实时控制台
            </Typography.Text>
            <Badge
              count={logs.length}
              overflowCount={999}
              style={{ backgroundColor: "#334155", color: "#e2e8f0" }}
            />
            {progress && (
              <Space size={6}>
                <Tag
                  color={
                    progress.status === "done"
                      ? "success"
                      : progress.status === "error"
                        ? "error"
                        : "processing"
                  }
                  style={{ margin: 0, fontSize: 11 }}
                >
                  {progress.current}/{progress.total} {progress.title}
                </Tag>
                <div style={{ width: 96 }}>
                  <Progress
                    percent={Math.round((progress.current / Math.max(progress.total, 1)) * 100)}
                    size="small"
                    showInfo={false}
                    status={
                      progress.status === "error"
                        ? "exception"
                        : progress.status === "done"
                          ? "success"
                          : "active"
                    }
                  />
                </div>
              </Space>
            )}
          </Space>

          {!expanded && (
            <div className="console-latest-preview">
              {latestLog ? (
                <span className={levelClass(latestLog.level)} title={`[${latestLog.timestamp}] [${latestLog.step}] ${latestLog.message}`}>
                  <span style={{ color: "#64748b" }}>[{latestLog.timestamp}]</span>{" "}
                  <span style={{ color: "#38bdf8" }}>[{latestLog.step}]</span>{" "}
                  {latestLog.message}
                </span>
              ) : (
                <span style={{ color: "#64748b" }}>
                  空闲就绪 — 任务执行或发生错误时自动展开，点击此处随时展开实时日志
                </span>
              )}
            </div>
          )}
        </div>

        <Space size={4} style={{ flexShrink: 0 }}>
          {expanded && onToggleTall && (
            <Button
              size="small"
              type="text"
              icon={tall ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
              style={{ color: "#cbd5e1", fontSize: 12 }}
              onClick={(e) => {
                e.stopPropagation();
                onToggleTall();
              }}
            >
              {tall ? "还原" : "放大"}
            </Button>
          )}
          {logs.length > 0 && (
            <>
              <Button
                size="small"
                type="text"
                icon={<CopyOutlined />}
                style={{ color: "#cbd5e1", fontSize: 12 }}
                onClick={copyLogs}
              >
                复制
              </Button>
              <Button
                size="small"
                type="text"
                icon={<ClearOutlined />}
                style={{ color: "#cbd5e1", fontSize: 12 }}
                onClick={(e) => {
                  e.stopPropagation();
                  onClear();
                }}
              >
                清空
              </Button>
            </>
          )}
          <Button
            size="small"
            type="text"
            style={{ color: "#94a3b8", fontSize: 12, padding: "0 6px" }}
            icon={expanded ? <DownOutlined /> : <UpOutlined />}
            onClick={(e) => {
              e.stopPropagation();
              onToggleExpand();
            }}
          >
            {expanded ? "折叠" : "展开"}
          </Button>
        </Space>
      </div>

      {expanded && (
        <div className="console-body" ref={bodyRef}>
          {logs.length === 0 ? (
            <div style={{ color: "#64748b" }}>
              等待连接远端主机或下发初始化任务，所有远程指令输出将实时流式展示在此处（单标签环形缓冲 800 条）...
            </div>
          ) : (
            logs.map((item, idx) => (
              <div key={idx} className={`log-line ${levelClass(item.level)}`}>
                <span style={{ color: "#64748b" }}>[{item.timestamp}]</span>{" "}
                <span style={{ color: "#38bdf8" }}>[{item.step}]</span> {item.message}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};
