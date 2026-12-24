import React, { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Col,
  Divider,
  Input,
  InputNumber,
  List,
  Modal,
  Progress,
  Radio,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from "antd";
import {
  BuildOutlined,
  CheckCircleFilled,
  DeleteOutlined,
  FolderOpenOutlined,
  PlusOutlined,
  RocketOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  BundledLiveIsosStatus,
  IsoInspectResult,
  LiveIsoBuildProgressEvent,
  LiveIsoBuildResult,
  LocalKeyFileCandidate,
} from "../types";

interface Props {
  open: boolean;
  localKeys: LocalKeyFileCandidate[];
  localSshDir: string;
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

export const LiveIsoBuilderModal: React.FC<Props> = ({
  open,
  localKeys,
  localSshDir,
  onClose,
}) => {
  const [baseSource, setBaseSource] = useState<
    | "bundled_virt"
    | "bundled_standard"
    | "mirror_virt"
    | "mirror_standard"
    | "local_file"
  >("mirror_virt");
  const [bundledIsos, setBundledIsos] = useState<BundledLiveIsosStatus | null>(
    null
  );
  const [mirrorId, setMirrorId] = useState<string>("tuna");
  const [localBaseIso, setLocalBaseIso] = useState<string>("");
  const [outputIsoPath, setOutputIsoPath] = useState<string>("");

  const [rootPassword, setRootPassword] = useState<string>("linuxinit");
  const [selectedKeyPath, setSelectedKeyPath] = useState<string | undefined>(
    localKeys[0]?.path
  );
  const [keyPassphrase, setKeyPassphrase] = useState<string>("");
  const [hostnamePrefix, setHostnamePrefix] = useState<string>("linux-init-live");

  const [enableVlanScan, setEnableVlanScan] = useState<boolean>(true);
  const [vlanScanMax, setVlanScanMax] = useState<number>(256);
  const [enableMdns, setEnableMdns] = useState<boolean>(true);
  const [bundleApks, setBundleApks] = useState<boolean>(true);
  const [slimImage, setSlimImage] = useState<boolean>(true);
  const [includeFallbackGrub, setIncludeFallbackGrub] = useState<boolean>(false);

  const [payloadIsos, setPayloadIsos] = useState<IsoInspectResult[]>([]);

  const [building, setBuilding] = useState<boolean>(false);
  const [progress, setProgress] = useState<LiveIsoBuildProgressEvent | null>(null);
  const [result, setResult] = useState<LiveIsoBuildResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    api
      .getBundledLiveIsos()
      .then((st) => {
        setBundledIsos(st);
        if (st.virt) {
          setBaseSource((prev) =>
            prev === "mirror_virt" ? "bundled_virt" : prev
          );
        } else if (st.standard) {
          setBaseSource((prev) =>
            prev === "mirror_virt" ? "bundled_standard" : prev
          );
        }
      })
      .catch(() => {});
    let unlisten: (() => void) | undefined;
    api
      .onLiveIsoProgress((ev) => {
        setProgress(ev);
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, [open]);

  useEffect(() => {
    if (!selectedKeyPath && localKeys.length > 0) {
      setSelectedKeyPath(localKeys[0].path);
    }
  }, [localKeys]);

  const handlePickBaseIso = async () => {
    const p = await api.pickOpenIsoFile("选择本地 Alpine Linux 基础 ISO 镜像");
    if (p) setLocalBaseIso(p);
  };

  const handlePickOutputIso = async () => {
    const p = await api.pickSaveLiveIsoFile();
    if (p) setOutputIsoPath(p);
  };

  const handleAddPayloadIsos = async () => {
    const paths = await api.pickOpenMultipleIsoFiles();
    if (paths.length === 0) return;
    const next = [...payloadIsos];
    for (const p of paths) {
      if (next.some((x) => x.file_path === p)) continue;
      try {
        const info = await api.inspectLocalIsoFile(p);
        next.push(info);
      } catch (e) {
        message.error(`识别镜像 ${p} 失败: ${String(e)}`);
      }
    }
    setPayloadIsos(next);
  };

  const handleBuild = async () => {
    let outPath = outputIsoPath.trim();
    if (!outPath) {
      const picked = await api.pickSaveLiveIsoFile();
      if (!picked) return;
      outPath = picked;
      setOutputIsoPath(picked);
    }
    if (baseSource === "local_file" && !localBaseIso.trim()) {
      message.warning("请选择本地基础 Alpine ISO 文件");
      return;
    }

    setBuilding(true);
    setErrorMsg(null);
    setResult(null);
    setProgress({
      stage: "init",
      percent: 2,
      downloaded_bytes: 0,
      total_bytes: 0,
      message: "正在初始化引导盘合成任务...",
    });

    try {
      const res = await api.buildMinimalLiveIso({
        base_source: baseSource,
        mirror_id: mirrorId,
        local_base_iso_path:
          baseSource === "local_file" ? localBaseIso.trim() : undefined,
        output_iso_path: outPath,
        root_password: rootPassword,
        private_key_path_for_pub: selectedKeyPath || undefined,
        passphrase: keyPassphrase || undefined,
        hostname_prefix: hostnamePrefix.trim() || "linux-init-live",
        enable_vlan_scan: enableVlanScan,
        vlan_scan_max: vlanScanMax || 4094,
        enable_mdns: enableMdns,
        bundle_offline_apks: bundleApks,
        embedded_payload_isos: payloadIsos.map((i) => i.file_path),
        slim_image: slimImage,
        include_fallback_grub: includeFallbackGrub,
      });
      setResult(res);
      message.success("Minimal Live 装机引导 ISO 生成成功！");
    } catch (e) {
      const s = String(e);
      setErrorMsg(s);
      message.error(s);
    } finally {
      setBuilding(false);
    }
  };

  return (
    <Modal
      open={open}
      onCancel={building ? undefined : onClose}
      closable={!building}
      maskClosable={!building}
      width={780}
      title={
        <Space>
          <RocketOutlined style={{ color: "#1677ff" }} />
          <span>制作 Minimal Live 装机引导 ISO（内嵌 mDNS 批量发现 + VLAN 1~4094 自动扫描）</span>
        </Space>
      }
      footer={[
        <Button key="close" disabled={building} onClick={onClose}>
          关闭
        </Button>,
        <Button
          key="build"
          type="primary"
          icon={<BuildOutlined />}
          loading={building}
          onClick={handleBuild}
        >
          {building ? "正在合成 BIOS/UEFI 双引导 ISO..." : "立即生成装机引导 ISO"}
        </Button>,
      ]}
    >
      <Space direction="vertical" style={{ width: "100%" }} size={12}>
        <Alert
          type={bundledIsos?.virt || bundledIsos?.standard ? "success" : "info"}
          showIcon
          message={
            bundledIsos?.virt || bundledIsos?.standard
              ? "已检测到随包预置引导镜像（免下载开箱即用，默认 root / linuxinit）"
              : "通用跨生态轻量装机引导盘（无损瘦身版实测约 62 MB，支持 Linux / Windows / VMware ESXi 裸机装机与二层零 IP 直连）"
          }
          description={
            bundledIsos?.virt || bundledIsos?.standard
              ? `可直接将 release/ 目录下的预置 ISO 挂载或写入 U 盘启动；如需注入本机 SSH 私钥或修改临时密码，在下方点选「立即生成」即可 100% 离线秒级重打包！${
                  bundledIsos?.virt ? ` | 虚拟机版: ${bundledIsos.virt.file_name}` : ""
                }${
                  bundledIsos?.standard ? ` | 物理机全驱版: ${bundledIsos.standard.file_name}` : ""
                }`
              : "启动后自动并发扫描 Untagged 与 VLAN 1~256 及常用企业 VLAN DHCP，为每个连通 VLAN 配置源策略路由防回包丢失，并支持 IPv6 Link-Local (fe80::) 与二层 0x88B5 零 DHCP 直连，通过内嵌 mDNS 与 UDP 广播暴露 SMBIOS SN/UUID 硬件身份。"
          }
        />

        <div>
          <Typography.Text strong>1. 选择基础引导内核镜像来源</Typography.Text>
          <div style={{ marginTop: 6 }}>
            <Radio.Group
              value={baseSource}
              onChange={(e) => setBaseSource(e.target.value)}
            >
              <Space direction="vertical" size={4}>
                {bundledIsos?.virt && (
                  <Radio value="bundled_virt">
                    随包预置：虚拟机极速版 ({bundledIsos.virt.file_name} ·{" "}
                    {fmtSize(bundledIsos.virt.size_bytes)}，离线秒级定制，推荐 Hyper-V / VMware / PVE / KVM)
                  </Radio>
                )}
                {bundledIsos?.standard && (
                  <Radio value="bundled_standard">
                    随包预置：物理机全驱版 ({bundledIsos.standard.file_name} ·{" "}
                    {fmtSize(bundledIsos.standard.size_bytes)}，含完整物理网卡/NVMe/RAID 驱动，离线秒级定制)
                  </Radio>
                )}
                <Radio value="mirror_virt">
                  {bundledIsos?.virt
                    ? "在线镜像源：重新拉取最新虚拟机极速版 (Alpine Virt)"
                    : "轻量虚拟机极速版 (Alpine Virt 基础盘，合成无损瘦身版约 62 MB，推荐 Hyper-V / VMware / PVE / KVM)"}
                </Radio>
                <Radio value="mirror_standard">
                  {bundledIsos?.standard
                    ? "在线镜像源：重新拉取最新物理机全驱版 (Alpine Standard)"
                    : "物理服务器全驱版 (Alpine Standard ~210 MB，含完整网卡/NVMe/RAID驱动)"}
                </Radio>
                <Radio value="local_file">使用本地已有 Alpine / Live ISO（完全离线合成）</Radio>
              </Space>
            </Radio.Group>
          </div>

          {baseSource === "mirror_virt" || baseSource === "mirror_standard" ? (
            <Row gutter={10} style={{ marginTop: 8 }}>
              <Col span={10}>
                <Select
                  style={{ width: "100%" }}
                  size="small"
                  value={mirrorId}
                  onChange={setMirrorId}
                  options={[
                    { value: "tuna", label: "清华大学 TUNA 镜像站（推荐）" },
                    { value: "aliyun", label: "阿里云镜像站" },
                    { value: "ustc", label: "中科大 USTC 镜像站" },
                    { value: "huawei", label: "华为云镜像站" },
                  ]}
                />
              </Col>
            </Row>
          ) : baseSource === "local_file" ? (
            <Space.Compact style={{ width: "100%", marginTop: 8 }}>
              <Input
                size="small"
                placeholder="选择本地 alpine-virt / alpine-standard .iso 文件"
                value={localBaseIso}
                onChange={(e) => setLocalBaseIso(e.target.value)}
              />
              <Button
                size="small"
                icon={<FolderOpenOutlined />}
                onClick={handlePickBaseIso}
              >
                浏览
              </Button>
            </Space.Compact>
          ) : null}
        </div>

        <Divider style={{ margin: "4px 0" }} />

        <div>
          <Typography.Text strong>2. 预注入 SSH 登录凭据与发现标识</Typography.Text>
          <Row gutter={[10, 8]} style={{ marginTop: 6 }}>
            <Col span={8}>
              <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
                临时 root 密码
              </div>
              <Input.Password
                size="small"
                value={rootPassword}
                onChange={(e) => setRootPassword(e.target.value)}
                placeholder="可留空（仅私钥登录）"
              />
            </Col>
            <Col span={8}>
              <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
                主机名前缀 (后缀自动取 MAC 后6位)
              </div>
              <Input
                size="small"
                value={hostnamePrefix}
                onChange={(e) => setHostnamePrefix(e.target.value)}
                placeholder="linux-init-live"
              />
            </Col>
            <Col span={8}>
              <div style={{ fontSize: 12, color: "#64748b", marginBottom: 2 }}>
                自动注入公钥的本地私钥 (免密直连)
              </div>
              <Space.Compact style={{ width: "100%" }}>
                <Select
                  size="small"
                  allowClear
                  style={{ width: "100%" }}
                  placeholder="可选：从 ~/.ssh 选择"
                  value={selectedKeyPath}
                  onChange={setSelectedKeyPath}
                  options={localKeys.map((k) => ({
                    value: k.path,
                    label: `${k.name} (${k.key_type})`,
                  }))}
                />
                <Button
                  size="small"
                  icon={<FolderOpenOutlined />}
                  onClick={async () => {
                    const p = await api.pickPrivateKeyFile(localSshDir || undefined);
                    if (p) setSelectedKeyPath(p);
                  }}
                />
              </Space.Compact>
            </Col>
            {selectedKeyPath && (
              <Col span={12}>
                <Input.Password
                  size="small"
                  addonBefore="私钥口令(若加密)"
                  value={keyPassphrase}
                  onChange={(e) => setKeyPassphrase(e.target.value)}
                  placeholder="无加密口令留空"
                />
              </Col>
            )}
          </Row>
        </div>

        <Divider style={{ margin: "4px 0" }} />

        <div>
          <Typography.Text strong>3. 内嵌引导增强能力</Typography.Text>
          <Space direction="vertical" size={6} style={{ marginTop: 6, width: "100%" }}>
            <Space wrap>
              <Checkbox
                checked={enableVlanScan}
                onChange={(e) => setEnableVlanScan(e.target.checked)}
              >
                开机自动扫描 VLAN 1 ~
              </Checkbox>
              <InputNumber
                size="small"
                min={2}
                max={4094}
                disabled={!enableVlanScan}
                value={vlanScanMax}
                onChange={(v) => setVlanScanMax(Number(v || 256))}
                style={{ width: 80 }}
              />
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                DHCP 与连通性（默认 256 + 常见企业 VLAN 极速扫完，可按需调至 4094）
              </Typography.Text>
            </Space>
            <Checkbox
              checked={enableMdns}
              onChange={(e) => setEnableMdns(e.target.checked)}
            >
              内嵌 mDNS (`_linux-init._tcp.local`) 与 UDP 53535 广播发现（方便控制台一键批量发现所有待装机主机）
            </Checkbox>
            <Checkbox
              checked={bundleApks}
              onChange={(e) => setBundleApks(e.target.checked)}
            >
              自动缓存并离线打包装机组件（`dropbear`/`avahi`/`sfdisk`/`e2fsprogs`/`xfsprogs`/`ntfs-3g`/`wimlib`/`efibootmgr`/`kexec`/`nbd-client`）
            </Checkbox>
            <Checkbox
              checked={slimImage}
              onChange={(e) => setSlimImage(e.target.checked)}
            >
              启用无损极致瘦身（实测 ~62 MB：剥离 `System.map` 调试表与重复内核包，启用轻量 Dropbear SSH + `sfdisk`，保留 100% 驱动、双引导与多系统装机工具链）
            </Checkbox>
            <Checkbox
              checked={includeFallbackGrub}
              onChange={(e) => setIncludeFallbackGrub(e.target.checked)}
            >
              额外打包宿主离线兜底 GRUB（+9 MB，仅极简无内置 GRUB 的自定义 Linux 镜像需要）
            </Checkbox>
          </Space>
        </div>

        <Divider style={{ margin: "4px 0" }} />

        <div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: 6,
            }}
          >
            <Typography.Text strong>
              4. [可选] 内嵌目标 OS 安装 ISO 到 `/payload/`（默认不嵌入，保持引导盘小巧）
            </Typography.Text>
            <Button
              size="small"
              icon={<PlusOutlined />}
              onClick={handleAddPayloadIsos}
            >
              添加系统 ISO
            </Button>
          </div>
          {payloadIsos.length > 0 && (
            <List
              size="small"
              bordered
              dataSource={payloadIsos}
              renderItem={(item) => (
                <List.Item
                  actions={[
                    <Button
                      key="del"
                      type="text"
                      danger
                      size="small"
                      icon={<DeleteOutlined />}
                      onClick={() =>
                        setPayloadIsos((prev) =>
                          prev.filter((x) => x.file_path !== item.file_path)
                        )
                      }
                    />,
                  ]}
                >
                  <Space wrap size={6}>
                    <Typography.Text strong>{item.distro_pretty_name}</Typography.Text>
                    <Tag>{fmtSize(item.size_bytes)}</Tag>
                    <Tag color="blue">{item.installer_engine}</Tag>
                  </Space>
                </List.Item>
              )}
            />
          )}
        </div>

        <div>
          <Typography.Text strong>5. 输出引导 ISO 保存路径</Typography.Text>
          <Space.Compact style={{ width: "100%", marginTop: 4 }}>
            <Input
              size="small"
              placeholder="点击右侧「选择保存位置」指定输出 .iso 文件路径"
              value={outputIsoPath}
              onChange={(e) => setOutputIsoPath(e.target.value)}
            />
            <Button
              size="small"
              icon={<FolderOpenOutlined />}
              onClick={handlePickOutputIso}
            >
              选择保存位置
            </Button>
          </Space.Compact>
        </div>

        {progress && (
          <div
            style={{
              padding: "10px 12px",
              background: "#f8fafc",
              borderRadius: 6,
              border: "1px solid #e2e8f0",
            }}
          >
            <Progress
              percent={progress.percent}
              status={errorMsg ? "exception" : building ? "active" : "success"}
              size="small"
            />
            <Typography.Text style={{ fontSize: 12 }} type="secondary">
              {progress.message}
            </Typography.Text>
          </div>
        )}

        {errorMsg && <Alert type="error" showIcon message="生成引导 ISO 失败" description={errorMsg} />}

        {result && (
          <Alert
            type="success"
            showIcon
            icon={<CheckCircleFilled />}
            message={result.summary}
            description={
              <div style={{ fontSize: 12 }}>
                <div>SHA-256: <Typography.Text code>{result.sha256}</Typography.Text></div>
                <div style={{ marginTop: 4 }}>
                  使用方法：将该 ISO 挂载至虚拟机光驱（VMware / PVE / KVM / IPMI）或写入 U 盘启动，等待约 15~30 秒后在主界面点击「mDNS 扫描局域网主机」即可批量发现并连接！
                </div>
              </div>
            }
          />
        )}
      </Space>
    </Modal>
  );
};
