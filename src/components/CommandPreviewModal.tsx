import React from "react";
import { Alert, Button, Modal, Space, Tag, Typography, message } from "antd";
import { CodeOutlined, CopyOutlined } from "@ant-design/icons";
import type { DryRunStepPreview } from "../types";

interface Props {
  open: boolean;
  title: string;
  singleScript?: string;
  steps?: DryRunStepPreview[];
  onClose: () => void;
}

export const CommandPreviewModal: React.FC<Props> = ({
  open,
  title,
  singleScript,
  steps,
  onClose,
}) => {
  const handleCopyAll = async () => {
    const text = steps
      ? steps
          .map(
            (s) =>
              `# === [阶段 ${s.order}: ${s.stage}] ${s.title} ===\n${s.commands.join("\n")}`
          )
          .join("\n\n")
      : singleScript || "";
    try {
      await navigator.clipboard.writeText(text);
      message.success("已复制完整命令脚本到剪贴板");
    } catch {
      message.warning("复制失败，请手动选中复制");
    }
  };

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={860}
      title={
        <Space>
          <CodeOutlined />
          <span>{title}</span>
          <Tag color="blue">Dry-Run 命令预览（敏感密码已自动脱敏）</Tag>
        </Space>
      }
      footer={[
        <Button key="copy" icon={<CopyOutlined />} onClick={handleCopyAll}>
          复制全部脚本
        </Button>,
        <Button key="close" type="primary" onClick={onClose}>
          关闭预览
        </Button>,
      ]}
    >
      <div style={{ maxHeight: "62vh", overflowY: "auto", paddingRight: 4 }}>
        {steps && steps.length > 0 ? (
          steps.map((s) => (
            <div key={s.order} style={{ marginBottom: 16 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  marginBottom: 6,
                }}
              >
                <Tag color="processing">拓扑阶段 {s.order}</Tag>
                <Tag color="cyan">{s.stage}</Tag>
                <Typography.Text strong>{s.title}</Typography.Text>
              </div>
              {s.risk_note && (
                <Alert
                  type="info"
                  showIcon
                  message={s.risk_note}
                  style={{ marginBottom: 8, padding: "4px 10px" }}
                />
              )}
              <pre className="code-preview-block">{s.commands.join("\n")}</pre>
            </div>
          ))
        ) : (
          <pre className="code-preview-block">{singleScript || "# 无预览内容"}</pre>
        )}
      </div>
    </Modal>
  );
};
