import React, { useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Tabs,
  Typography,
  message,
} from "antd";
import {
  ApartmentOutlined,
  CloudUploadOutlined,
  FolderOpenOutlined,
  HistoryOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  LocalKeyFileCandidate,
  SavedHostProfile,
  SshAuthMethod,
  SshConnectionConfig,
} from "../types";

export interface BatchTabSeed {
  config: SshConnectionConfig;
  targetHostname?: string;
  targetStaticIp?: string;
  targetGateway?: string;
}

interface Props {
  open: boolean;
  savedHosts: SavedHostProfile[];
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
  onClose: () => void;
  onRefreshLocalKeys: () => void;
  onSubmitBatchTabs: (seeds: BatchTabSeed[], concurrency: number) => void;
}

function parseIpv4(ip: string): number[] | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

export const BatchAddTabsModal: React.FC<Props> = ({
  open,
  savedHosts,
  localKeys,
  localSshDir,
  onClose,
  onRefreshLocalKeys,
  onSubmitBatchTabs,
}) => {
  const [modeTab, setModeTab] = useState<string>("range");
  const [concurrency, setConcurrency] = useState<number>(8);

  // Range state
  const [startIp, setStartIp] = useState("192.168.1.101");
  const [endIp, setEndIp] = useState("192.168.1.108");
  const [port, setPort] = useState(22);
  const [username, setUsername] = useState("root");
  const [authMethod, setAuthMethod] = useState<SshAuthMethod>("password");
  const [password, setPassword] = useState("");
  const [keyPath, setKeyPath] = useState<string | undefined>(localKeys[0]?.path);
  const [sudoPwd, setSudoPwd] = useState("");
  const [hostnameTpl, setHostnameTpl] = useState("arm-node-{n}");
  const [assignStaticIp, setAssignStaticIp] = useState(false);
  const [staticStartIp, setStaticStartIp] = useState("192.168.1.201");
  const [staticPrefix, setStaticPrefix] = useState(24);
  const [staticGw, setStaticGw] = useState("192.168.1.1");

  // CSV state
  const [csvText, setCsvText] = useState(
    "# 每行一台主机：IP,端口,账号,密码,目标主机名(可选),目标静态IP/掩码(可选),网关(可选)\n# 192.168.1.101,22,root,123456,arm-01,192.168.1.201/24,192.168.1.1\n"
  );

  // Saved multi-select
  const [selectedSavedIds, setSelectedSavedIds] = useState<string[]>([]);

  const handleConfirm = async () => {
    if (modeTab === "range") {
      const s = parseIpv4(startIp);
      const e = parseIpv4(endIp);
      if (!s || !e) {
        message.error("请输入合法的起始和结束 IPv4 地址");
        return;
      }
      if (s[0] !== e[0] || s[1] !== e[1] || s[2] !== e[2]) {
        message.error("起止 IP 需处于同一 C 类网段 (前 3 段一致)");
        return;
      }
      if (e[3] < s[3]) {
        message.error("结束 IP 末段必须大于或等于起始 IP 末段");
        return;
      }
      let staticBase: number[] | null = null;
      if (assignStaticIp) {
        staticBase = parseIpv4(staticStartIp);
        if (!staticBase) {
          message.error("目标静态起始 IPv4 地址无效");
          return;
        }
      }

      const seeds: BatchTabSeed[] = [];
      for (let last = s[3], idx = 1; last <= e[3]; last++, idx++) {
        const ip = `${s[0]}.${s[1]}.${s[2]}.${last}`;
        const padded = String(idx).padStart(2, "0");
        const targetHostname = hostnameTpl
          .trim()
          .replace(/\{n\}/g, padded)
          .replace(/\{ip4\}/g, String(last));

        let targetStaticIp: string | undefined;
        if (staticBase) {
          const nextOctet = staticBase[3] + (idx - 1);
          if (nextOctet > 254) {
            message.error("目标静态 IP 递增超出 254 范围");
            return;
          }
          targetStaticIp = `${staticBase[0]}.${staticBase[1]}.${staticBase[2]}.${nextOctet}/${staticPrefix}`;
        }

        seeds.push({
          config: {
            host: ip,
            port,
            username: username.trim() || "root",
            auth_method: authMethod,
            password: authMethod === "password" ? password : "",
            private_key_path: authMethod === "private_key" ? keyPath : undefined,
            sudo_password: sudoPwd || undefined,
          },
          targetHostname: targetHostname || undefined,
          targetStaticIp,
          targetGateway: assignStaticIp ? staticGw : undefined,
        });
      }
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
      return;
    }

    if (modeTab === "csv") {
      const lines = csvText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#"));
      const seeds: BatchTabSeed[] = [];
      for (const line of lines) {
        const cols = line.split(/[,\t]+/).map((c) => c.trim());
        if (!cols[0]) continue;
        const ip = cols[0];
        const p = Number(cols[1]) || 22;
        const u = cols[2] || "root";
        const pwd = cols[3] || "";
        seeds.push({
          config: {
            host: ip,
            port: p,
            username: u,
            auth_method: pwd ? "password" : "private_key",
            password: pwd,
            private_key_path: pwd ? undefined : keyPath || localKeys[0]?.path,
          },
          targetHostname: cols[4] || undefined,
          targetStaticIp: cols[5] || undefined,
          targetGateway: cols[6] || undefined,
        });
      }
      if (seeds.length === 0) {
        message.warning("未解析到有效主机行");
        return;
      }
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
      return;
    }

    if (modeTab === "saved") {
      if (selectedSavedIds.length === 0) {
        message.warning("请至少勾选一台常用主机");
        return;
      }
      const seeds: BatchTabSeed[] = [];
      for (const id of selectedSavedIds) {
        const profile = savedHosts.find((h) => h.id === id);
        if (!profile) continue;
        let pwd = "";
        let spwd = "";
        if (profile.remember_secret) {
          const [p, sp] = await api.getSavedHostSecrets(profile.id);
          pwd = p || "";
          spwd = sp || "";
        }
        seeds.push({
          config: {
            host: profile.host,
            port: profile.port,
            username: profile.username,
            auth_method: profile.auth_method,
            password: pwd,
            private_key_path: profile.private_key_path,
            sudo_password: spwd || undefined,
          },
        });
      }
      onSubmitBatchTabs(seeds, concurrency);
      onClose();
    }
  };

  return (
    <Modal
      open={open}
      onCancel={onClose}
      onOk={handleConfirm}
      width={720}
      okText="批量创建主机标签并并发连接"
      title={
        <Space>
          <ApartmentOutlined style={{ color: "#1677ff" }} />
          <span>批量添加主机标签页（按网段 / CSV / 历史记录）</span>
        </Space>
      }
    >
      <Tabs
        activeKey={modeTab}
        onChange={setModeTab}
        items={[
          {
            key: "range",
            label: (
              <span>
                <ApartmentOutlined /> 按 IP 网段生成
              </span>
            ),
            children: (
              <Form layout="vertical">
                <Row gutter={12}>
                  <Col span={10}>
                    <Form.Item label="起始 IP" required>
                      <Input
                        value={startIp}
                        onChange={(e) => setStartIp(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={10}>
                    <Form.Item label="结束 IP (同 C 段)" required>
                      <Input
                        value={endIp}
                        onChange={(e) => setEndIp(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={4}>
                    <Form.Item label="端口">
                      <InputNumber
                        style={{ width: "100%" }}
                        value={port}
                        onChange={(v) => setPort(Number(v || 22))}
                      />
                    </Form.Item>
                  </Col>
                </Row>

                <Row gutter={12}>
                  <Col span={7}>
                    <Form.Item label="统一账号">
                      <Input
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item label="认证方式">
                      <Select
                        value={authMethod}
                        onChange={setAuthMethod}
                        options={[
                          { value: "password", label: "统一密码" },
                          { value: "private_key", label: "统一私钥" },
                        ]}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={11}>
                    {authMethod === "password" ? (
                      <Form.Item label="统一 SSH 密码">
                        <Input.Password
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                        />
                      </Form.Item>
                    ) : (
                      <Form.Item label="统一私钥文件">
                        <Space.Compact style={{ width: "100%" }}>
                          <Select
                            style={{ width: "100%" }}
                            value={keyPath}
                            onChange={setKeyPath}
                            options={localKeys.map((k) => ({
                              value: k.path,
                              label: k.name,
                            }))}
                          />
                          <Button
                            icon={<FolderOpenOutlined />}
                            onClick={async () => {
                              const p = await api.pickPrivateKeyFile(
                                localSshDir || undefined
                              );
                              if (p) {
                                setKeyPath(p);
                                onRefreshLocalKeys();
                              }
                            }}
                          />
                        </Space.Compact>
                      </Form.Item>
                    )}
                  </Col>
                </Row>

                <Row gutter={12}>
                  <Col span={12}>
                    <Form.Item label="sudo 密码 (非 root 同登录可留空)">
                      <Input.Password
                        value={sudoPwd}
                        onChange={(e) => setSudoPwd(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item label="预填目标主机名模板 ({n} 序号 / {ip4} 末段)">
                      <Input
                        placeholder="arm-node-{n}"
                        value={hostnameTpl}
                        onChange={(e) => setHostnameTpl(e.target.value)}
                      />
                    </Form.Item>
                  </Col>
                </Row>

                <Checkbox
                  checked={assignStaticIp}
                  onChange={(e) => setAssignStaticIp(e.target.checked)}
                >
                  同时为每个标签页自动递增预填目标静态 IP（可在各标签页内单独微调）
                </Checkbox>
                {assignStaticIp && (
                  <Row gutter={12} style={{ marginTop: 8 }}>
                    <Col span={10}>
                      <Input
                        addonBefore="起始新IP"
                        value={staticStartIp}
                        onChange={(e) => setStaticStartIp(e.target.value)}
                      />
                    </Col>
                    <Col span={5}>
                      <InputNumber
                        style={{ width: "100%" }}
                        addonBefore="/"
                        min={1}
                        max={30}
                        value={staticPrefix}
                        onChange={(v) => setStaticPrefix(Number(v || 24))}
                      />
                    </Col>
                    <Col span={9}>
                      <Input
                        addonBefore="网关"
                        value={staticGw}
                        onChange={(e) => setStaticGw(e.target.value)}
                      />
                    </Col>
                  </Row>
                )}
              </Form>
            ),
          },
          {
            key: "csv",
            label: (
              <span>
                <CloudUploadOutlined /> CSV / 文本导入
              </span>
            ),
            children: (
              <Space direction="vertical" style={{ width: "100%" }} size={10}>
                <Alert
                  type="info"
                  message="每行一台主机，逗号或 Tab 分隔：IP, 端口, 账号, 密码(空则用私钥), 目标主机名(可选), 目标静态IP/掩码(可选), 网关(可选)"
                />
                <input
                  type="file"
                  accept=".csv,.txt"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    const reader = new FileReader();
                    reader.onload = () => {
                      if (typeof reader.result === "string") {
                        setCsvText(reader.result);
                      }
                    };
                    reader.readAsText(file, "utf-8");
                  }}
                />
                <Input.TextArea
                  rows={8}
                  style={{
                    fontFamily: "Cascadia Mono, Consolas, monospace",
                    fontSize: 12.5,
                  }}
                  value={csvText}
                  onChange={(e) => setCsvText(e.target.value)}
                />
              </Space>
            ),
          },
          {
            key: "saved",
            label: (
              <span>
                <HistoryOutlined /> 从常用主机多选 ({savedHosts.length})
              </span>
            ),
            children: (
              <div style={{ maxHeight: 280, overflowY: "auto" }}>
                {savedHosts.length === 0 ? (
                  <Alert type="info" message="暂无已保存的常用主机记录" />
                ) : (
                  <Checkbox.Group
                    style={{ width: "100%" }}
                    value={selectedSavedIds}
                    onChange={(vals) => setSelectedSavedIds(vals as string[])}
                  >
                    <Space direction="vertical" style={{ width: "100%" }}>
                      {savedHosts.map((h) => (
                        <Checkbox key={h.id} value={h.id}>
                          <Typography.Text strong>{h.name}</Typography.Text> —{" "}
                          <Typography.Text type="secondary">
                            {h.username}@{h.host}:{h.port} (
                            {h.auth_method === "private_key" ? "私钥" : "密码"})
                          </Typography.Text>
                        </Checkbox>
                      ))}
                    </Space>
                  </Checkbox.Group>
                )}
              </div>
            ),
          },
        ]}
      />

      <div
        style={{
          marginTop: 14,
          padding: "8px 12px",
          background: "#f8fafc",
          borderRadius: 6,
          border: "1px solid #e2e8f0",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
        }}
      >
        <Typography.Text strong style={{ fontSize: 13 }}>
          并发连接线程数 (1~32)：
        </Typography.Text>
        <Space>
          <InputNumber
            min={1}
            max={32}
            value={concurrency}
            onChange={(v) => setConcurrency(Number(v || 8))}
            style={{ width: 76 }}
          />
          {[4, 8, 16].map((n) => (
            <Button
              key={n}
              size="small"
              type={concurrency === n ? "primary" : "default"}
              onClick={() => setConcurrency(n)}
            >
              {n}线程
            </Button>
          ))}
        </Space>
      </div>
    </Modal>
  );
};
