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
import type { LogEventPayload, StepProgressPayload } from "../types";

interface Props {
  logs: LogEventPayload[];
  progress: StepProgressPayload | null;
  expanded: boolean;
  tall?: boolean;
  onToggleExpand: () => void;
  onToggleTall?: () => void;
  onClear: () => void;
}

export const LiveConsole: React.FC<Props> = ({
  logs,
  progress,
  expanded,
  tall = false,
  onToggleExpand,
  onToggleTall,
  onClear,
}) => {
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (expanded && bodyRef.current) {
      bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
    }
  }, [logs, expanded]);

  const copyLogs = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const text = logs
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

  return (
    <div
      className="console-panel"
      style={{ height: expanded ? (tall ? 385 : 215) : 36 }}
    >
      <div className="console-header" onClick={onToggleExpand}>
        <Space size={10}>
          <CodeOutlined style={{ color: "#38bdf8" }} />
          <Typography.Text style={{ color: "#f1f5f9", fontSize: 13, fontWeight: 500 }}>
            实时执行控制台
          </Typography.Text>
          <Badge
            count={logs.length}
            overflowCount={999}
            style={{ backgroundColor: "#334155", color: "#e2e8f0" }}
          />
          {progress && (
            <Space size={8}>
              <Tag
                color={
                  progress.status === "done"
                    ? "success"
                    : progress.status === "error"
                    ? "error"
                    : "processing"
                }
                style={{ margin: 0 }}
              >
                {progress.current}/{progress.total} {progress.title}
              </Tag>
              <div style={{ width: 130 }}>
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
        <Space size={6}>
          {expanded && onToggleTall && (
            <Button
              size="small"
              type="text"
              icon={tall ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
              style={{ color: "#cbd5e1" }}
              onClick={(e) => {
                e.stopPropagation();
                onToggleTall();
              }}
            >
              {tall ? "还原高度" : "放大日志区"}
            </Button>
          )}
          <Button
            size="small"
            type="text"
            icon={<CopyOutlined />}
            style={{ color: "#cbd5e1" }}
            onClick={copyLogs}
          >
            复制日志
          </Button>
          <Button
            size="small"
            type="text"
            icon={<ClearOutlined />}
            style={{ color: "#cbd5e1" }}
            onClick={(e) => {
              e.stopPropagation();
              onClear();
            }}
          >
            清空
          </Button>
          {expanded ? (
            <DownOutlined style={{ color: "#94a3b8", fontSize: 12 }} />
          ) : (
            <UpOutlined style={{ color: "#94a3b8", fontSize: 12 }} />
          )}
        </Space>
      </div>

      {expanded && (
        <div className="console-body" ref={bodyRef}>
          {logs.length === 0 ? (
            <div style={{ color: "#64748b" }}>
              等待连接远端 Linux 主机或下发初始化任务，所有远程指令输出将实时流式展示在此处...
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
