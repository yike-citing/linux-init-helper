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
  Tabs,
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
  ThunderboltOutlined,
} from "@ant-design/icons";
import { api } from "../api/tauri";
import type {
  BundledLiveIsosStatus,
  IsoInspectResult,
  LiveIsoBuildProgressEvent,
  LiveIsoBuildResult,
  LiveIsoSlotPatchRes,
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
  const [activeTab, setActiveTab] = useState<"fast_slot" | "full_build">("fast_slot");
  const [bundledIsos, setBundledIsos] = useState<BundledLiveIsosStatus | null>(
    null
  );

  // ===== Tab 1: 64KB 槽位秒级改密/注入公钥 (<50ms) =====
  const [slotBaseIso, setSlotBaseIso] = useState<string>("");
  const [slotOutIso, setSlotOutIso] = useState<string>("");
  const [slotRootPwd, setSlotRootPwd] = useState<string>("");
  const [slotKeyPath, setSlotKeyPath] = useState<string | undefined>(localKeys[0]?.path);
  const [slotKeyPassphrase, setSlotKeyPassphrase] = useState<string>("");
  const [slotDerivedPub, setSlotDerivedPub] = useState<string>("");
  const [slotKeyErr, setSlotKeyErr] = useState<string | null>(null);
  const [slotExtraPubKeys, setSlotExtraPubKeys] = useState<string>("");
  const [slotPassiveVlan, setSlotPassiveVlan] = useState<boolean>(true);
  const [slotVlanAllowlistText, setSlotVlanAllowlistText] = useState<string>("");
  const [slotConsoleHint, setSlotConsoleHint] = useState<string>("");
  const [slotBusy, setSlotBusy] = useState<boolean>(false);
  const [slotResult, setSlotResult] = useState<LiveIsoSlotPatchRes | null>(null);
  const [slotError, setSlotError] = useState<string | null>(null);

  // ===== Tab 2: 高级完整重打包模式 =====
  const [baseSource, setBaseSource] = useState<
    | "bundled_virt"
    | "bundled_standard"
    | "mirror_virt"
    | "mirror_standard"
    | "local_file"
  >("mirror_virt");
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
    let disposed = false;
    api
      .getBundledLiveIsos()
      .then((st) => {
        if (disposed) return;
        setBundledIsos(st);
        if (st.virt) {
          setBaseSource((prev) =>
            prev === "mirror_virt" ? "bundled_virt" : prev
          );
          setSlotBaseIso((prev) => prev || st.virt!.file_path);
        } else if (st.standard) {
          setBaseSource((prev) =>
            prev === "mirror_virt" ? "bundled_standard" : prev
          );
          setSlotBaseIso((prev) => prev || st.standard!.file_path);
        }
      })
      .catch(() => {});
    let unlisten: (() => void) | undefined;
    api
      .onLiveIsoProgress((ev) => {
        if (!disposed) setProgress(ev);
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

  useEffect(() => {
    if (!selectedKeyPath && localKeys.length > 0) {
      setSelectedKeyPath(localKeys[0].path);
    }
    if (!slotKeyPath && localKeys.length > 0) {
      setSlotKeyPath(localKeys[0].path);
    }
  }, [localKeys]);

  // 自动推导 64KB 槽位所选私钥的 OpenSSH 公钥
  useEffect(() => {
    if (!open || !slotKeyPath) {
      setSlotDerivedPub("");
      setSlotKeyErr(null);
      return;
    }
    let cancelled = false;
    api
      .inspectPrivateKeyFile(slotKeyPath, slotKeyPassphrase || undefined)
      .then((res) => {
        if (!cancelled) {
          setSlotDerivedPub(res.public_key_openssh);
          setSlotKeyErr(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setSlotDerivedPub("");
          setSlotKeyErr(String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, slotKeyPath, slotKeyPassphrase]);

  const handlePatchSlot = async () => {
    const basePath = slotBaseIso.trim();
    if (!basePath) {
      message.warning("请先选择预置或本地 Minimal Live 基础 ISO");
      return;
    }
    let outPath = slotOutIso.trim();
    if (!outPath) {
      const picked = await api.pickSaveLiveIsoFile();
      if (!picked) return;
      outPath = picked;
      setSlotOutIso(picked);
    }

    const pubKeys: string[] = [];
    if (slotDerivedPub.trim()) pubKeys.push(slotDerivedPub.trim());
    for (const line of slotExtraPubKeys.split(/\r?\n/)) {
      const t = line.trim();
      if (t && !pubKeys.includes(t)) pubKeys.push(t);
    }

    if (!slotRootPwd.trim() && pubKeys.length === 0) {
      message.warning("请至少填写新的临时 root 密码或注入至少 1 条 SSH 公钥");
      return;
    }

    const vlanAllowlist = slotVlanAllowlistText
      .split(/[,;\s]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 4094);

    setSlotBusy(true);
    setSlotError(null);
    setSlotResult(null);
    try {
      const res = await api.patchLiveIsoSlot({
        base_iso_path: basePath,
        output_iso_path: outPath,
        config: {
          root_password_plain: slotRootPwd.trim() || undefined,
          ssh_authorized_keys: pubKeys,
          passive_vlan_sniff: slotPassiveVlan,
          vlan_allowlist: vlanAllowlist,
          console_hint: slotConsoleHint.trim() || undefined,
        },
      });
      setSlotResult(res);
      message.success(`64KB 槽位写入完成（仅耗时 ${res.elapsed_ms} ms）！`);
    } catch (e) {
      const s = String(e);
      setSlotError(s);
      message.error(`秒级槽位定制失败: ${s}`);
    } finally {
      setSlotBusy(false);
    }
  };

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

  const anyBusy = building || slotBusy;

  return (
    <Modal
      open={open}
      onCancel={anyBusy ? undefined : onClose}
      closable={!anyBusy}
      maskClosable={!anyBusy}
      width={800}
      title={
        <Space>
          <RocketOutlined style={{ color: "#1677ff" }} />
          <span>Minimal Live 装机引导 ISO 定制中心（无损瘦身版 ~62 MB）</span>
        </Space>
      }
      footer={[
        <Button key="close" disabled={anyBusy} onClick={onClose}>
          关闭
        </Button>,
        activeTab === "fast_slot" ? (
          <Button
            key="patch"
            type="primary"
            icon={<ThunderboltOutlined />}
            loading={slotBusy}
            onClick={handlePatchSlot}
          >
            {slotBusy ? "正在写入 64KB 槽位..." : "⚡ 毫秒级写入 64KB 槽位并导出 ISO"}
          </Button>
        ) : (
          <Button
            key="build"
            type="primary"
            icon={<BuildOutlined />}
            loading={building}
            onClick={handleBuild}
          >
            {building ? "正在合成 BIOS/UEFI 双引导 ISO..." : "立即完整重打包引导 ISO"}
          </Button>
        ),
      ]}
    >
      <Tabs
        activeKey={activeTab}
        onChange={(k) => setActiveTab(k as "fast_slot" | "full_build")}
        items={[
          {
            key: "fast_slot",
            label: (
              <Space size={4}>
                <ThunderboltOutlined style={{ color: "#faad14" }} />
                <span>64KB 槽位秒级改密/注入公钥（&lt;50ms，免重下/不破签名）</span>
                <Tag color="gold" style={{ margin: 0, fontSize: 10.5 }}>推荐</Tag>
              </Space>
            ),
            children: (
              <Space direction="vertical" style={{ width: "100%" }} size={12}>
                <Alert
                  type="success"
                  showIcon
                  message="零解压 · 原地定位 64KB 预留配置槽位（<50ms 瞬时定制）"
                  description="直接修改预置或已有 Minimal Live ISO (~62 MB / ~210 MB) 尾部保留的 64KB 配置槽位，注入定制 root 密码、SSH 公钥与被动 VLAN 策略，无需重新下载镜像、无需重打包 ISO9660 文件系统，且不破坏原引导区签名！"
                />

                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                    <Typography.Text strong>1. 选择基础 Live 引导 ISO</Typography.Text>
                    <Space size={4}>
                      {bundledIsos?.virt && (
                        <Tag
                          color={slotBaseIso === bundledIsos.virt.file_path ? "blue" : "default"}
                          style={{ cursor: "pointer", margin: 0 }}
                          onClick={() => setSlotBaseIso(bundledIsos.virt!.file_path)}
                        >
                          随包虚拟机版 ({fmtSize(bundledIsos.virt.size_bytes)})
                        </Tag>
                      )}
                      {bundledIsos?.standard && (
                        <Tag
                          color={slotBaseIso === bundledIsos.standard.file_path ? "blue" : "default"}
                          style={{ cursor: "pointer", margin: 0 }}
                          onClick={() => setSlotBaseIso(bundledIsos.standard!.file_path)}
                        >
                          随包物理机全驱版 ({fmtSize(bundledIsos.standard.size_bytes)})
                        </Tag>
                      )}
                    </Space>
                  </div>
                  <Space.Compact style={{ width: "100%" }}>
                    <Input
                      size="small"
                      placeholder="选择已有 Minimal Live 引导 .iso（默认自动填充随包预置镜像）"
                      value={slotBaseIso}
                      onChange={(e) => setSlotBaseIso(e.target.value)}
                    />
                    <Button
                      size="small"
                      icon={<FolderOpenOutlined />}
                      onClick={async () => {
                        const p = await api.pickOpenIsoFile("选择基础 Minimal Live ISO");
                        if (p) setSlotBaseIso(p);
                      }}
                    >
                      浏览
                    </Button>
                  </Space.Compact>
                </div>

                <div>
                  <Typography.Text strong>2. 注入临时 root 密码与 SSH 公钥</Typography.Text>
                  <Row gutter={[10, 8]} style={{ marginTop: 6 }}>
                    <Col span={10}>
                      <div className="field-mini-label">新临时 root 密码（可留空仅私钥登录）</div>
                      <Input.Password
                        size="small"
                        placeholder="留空保持仅公钥登录"
                        value={slotRootPwd}
                        onChange={(e) => setSlotRootPwd(e.target.value)}
                      />
                    </Col>
                    <Col span={14}>
                      <div className="field-mini-label">从本地私钥自动推导并注入 OpenSSH 公钥</div>
                      <Space.Compact size="small" style={{ width: "100%" }}>
                        <Select
                          allowClear
                          style={{ width: "100%" }}
                          placeholder="可选：从 ~/.ssh 选择私钥"
                          value={slotKeyPath}
                          onChange={setSlotKeyPath}
                          options={localKeys.map((k) => ({
                            value: k.path,
                            label: `${k.name} (${k.key_type})`,
                          }))}
                        />
                        <Button
                          icon={<FolderOpenOutlined />}
                          onClick={async () => {
                            const p = await api.pickPrivateKeyFile(localSshDir || undefined);
                            if (p) setSlotKeyPath(p);
                          }}
                        />
                      </Space.Compact>
                    </Col>
                    {slotKeyPath && !slotDerivedPub && (
                      <Col span={24}>
                        <Row gutter={[8, 6]} align="middle">
                          <Col span={12}>
                            <Input.Password
                              size="small"
                              addonBefore="私钥口令"
                              placeholder="如私钥加密，输入口令推导公钥"
                              value={slotKeyPassphrase}
                              onChange={(e) => setSlotKeyPassphrase(e.target.value)}
                            />
                          </Col>
                          {slotKeyErr && (
                            <Col span={12}>
                              <Typography.Text type="danger" style={{ fontSize: 11.5 }}>
                                私钥解析/口令校验失败：{slotKeyErr}
                              </Typography.Text>
                            </Col>
                          )}
                        </Row>
                      </Col>
                    )}
                    {slotDerivedPub && (
                      <Col span={24}>
                        <Tag color="success" style={{ margin: 0, maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis" }}>
                          已自动推导公钥：{slotDerivedPub.slice(0, 72)}...
                        </Tag>
                      </Col>
                    )}
                    <Col span={24}>
                      <div className="field-mini-label">额外 SSH 公钥（可选，每行一条 ssh-ed25519 / ssh-rsa）</div>
                      <Input.TextArea
                        rows={2}
                        style={{ fontFamily: "Cascadia Mono, Consolas, monospace", fontSize: 11.5 }}
                        placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... ops@jumpbox"
                        value={slotExtraPubKeys}
                        onChange={(e) => setSlotExtraPubKeys(e.target.value)}
                      />
                    </Col>
                  </Row>
                </div>

                <div>
                  <Typography.Text strong>3. 引导期被动 VLAN 与控制台提示</Typography.Text>
                  <Row gutter={[10, 8]} style={{ marginTop: 6 }} align="middle">
                    <Col span={8}>
                      <Checkbox
                        checked={slotPassiveVlan}
                        onChange={(e) => setSlotPassiveVlan(e.target.checked)}
                      >
                        启用被动 VLAN 嗅探（不产生扫描风暴）
                      </Checkbox>
                    </Col>
                    <Col span={8}>
                      <Input
                        size="small"
                        addonBefore="VLAN白名单"
                        placeholder="可选 如 10,20,100"
                        value={slotVlanAllowlistText}
                        onChange={(e) => setSlotVlanAllowlistText(e.target.value)}
                      />
                    </Col>
                    <Col span={8}>
                      <Input
                        size="small"
                        addonBefore="控制台提示"
                        placeholder="可选 IP/URL"
                        value={slotConsoleHint}
                        onChange={(e) => setSlotConsoleHint(e.target.value)}
                      />
                    </Col>
                  </Row>
                </div>

                <div>
                  <Typography.Text strong>4. 导出定制 ISO 路径</Typography.Text>
                  <Space.Compact style={{ width: "100%", marginTop: 4 }}>
                    <Input
                      size="small"
                      placeholder="点击右侧「选择保存位置」指定输出 .iso 路径"
                      value={slotOutIso}
                      onChange={(e) => setSlotOutIso(e.target.value)}
                    />
                    <Button
                      size="small"
                      icon={<FolderOpenOutlined />}
                      onClick={async () => {
                        const p = await api.pickSaveLiveIsoFile();
                        if (p) setSlotOutIso(p);
                      }}
                    >
                      选择保存位置
                    </Button>
                  </Space.Compact>
                </div>

                {slotError && (
                  <Alert type="error" showIcon message="64KB 槽位写入失败" description={slotError} />
                )}

                {slotResult && (
                  <Alert
                    type="success"
                    showIcon
                    icon={<CheckCircleFilled />}
                    message={`64KB 槽位定制成功（仅耗时 ${slotResult.elapsed_ms} ms，槽位偏移 0x${slotResult.slot_offset.toString(16)}）`}
                    description={
                      <div style={{ fontSize: 12 }}>
                        <div>输出路径：<Typography.Text code copyable>{slotResult.output_path}</Typography.Text></div>
                        <div>配置 SHA-256：<Typography.Text code>{slotResult.payload_sha256}</Typography.Text></div>
                        <div style={{ marginTop: 2 }}>{slotResult.message}</div>
                      </div>
                    }
                  />
                )}
              </Space>
            ),
          },
          {
            key: "full_build",
            label: (
              <Space size={4}>
                <BuildOutlined />
                <span>高级完整重打包模式（重新合成内核/离线组件/内嵌 OS ISO）</span>
              </Space>
            ),
            children: (
              <Space direction="vertical" style={{ width: "100%" }} size={12}>
                <Alert
                  type={bundledIsos?.virt || bundledIsos?.standard ? "success" : "info"}
                  showIcon
                  message={
                    bundledIsos?.virt || bundledIsos?.standard
                      ? "已检测到随包预置引导镜像（免下载开箱即用，默认 root / linuxinit）"
                      : "通用跨生态轻量装机引导盘（无损瘦身版约 62 MB，支持 Linux / Windows / VMware ESXi 裸机装机与二层零 IP 直连）"
                  }
                  description={
                    bundledIsos?.virt || bundledIsos?.standard
                      ? `如需仅改密或注入 SSH 公钥，强烈建议使用左侧「64KB 槽位秒级定制」(<50ms)；仅当需要离线打包装机工具链或内嵌大型目标 OS ISO 时使用此完整重打包模式。${
                          bundledIsos?.virt ? ` | 虚拟机版: ${bundledIsos.virt.file_name}` : ""
                        }${
                          bundledIsos?.standard ? ` | 物理机全驱版: ${bundledIsos.standard.file_name}` : ""
                        }`
                      : "启动后自动扫描 Untagged 与 VLAN 1~256 及常用企业 VLAN DHCP，配置源策略路由，并支持 IPv6 Link-Local (fe80::) 与二层 0x88B5 零 DHCP 直连。"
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
                            {fmtSize(bundledIsos.virt.size_bytes)}，推荐 Hyper-V / VMware / PVE / KVM)
                          </Radio>
                        )}
                        {bundledIsos?.standard && (
                          <Radio value="bundled_standard">
                            随包预置：物理机全驱版 ({bundledIsos.standard.file_name} ·{" "}
                            {fmtSize(bundledIsos.standard.size_bytes)}，含完整物理网卡/NVMe/RAID 驱动)
                          </Radio>
                        )}
                        <Radio value="mirror_virt">
                          {bundledIsos?.virt
                            ? "在线镜像源：重新拉取最新虚拟机极速版 (Alpine Virt，约 62 MB)"
                            : "轻量虚拟机极速版 (Alpine Virt 基础盘，无损瘦身版约 62 MB，推荐 Hyper-V / VMware / PVE / KVM)"}
                        </Radio>
                        <Radio value="mirror_standard">
                          {bundledIsos?.standard
                            ? "在线镜像源：重新拉取最新物理机全驱版 (Alpine Standard，约 210 MB)"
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
                        DHCP 与连通性（默认 256 + 常见企业 VLAN 极速扫完）
                      </Typography.Text>
                    </Space>
                    <Checkbox
                      checked={enableMdns}
                      onChange={(e) => setEnableMdns(e.target.checked)}
                    >
                      内嵌 mDNS (_linux-init._tcp.local) 与 UDP 53535 广播发现
                    </Checkbox>
                    <Checkbox
                      checked={bundleApks}
                      onChange={(e) => setBundleApks(e.target.checked)}
                    >
                      自动缓存并离线打包装机组件（dropbear/avahi/sfdisk/e2fsprogs/xfsprogs/ntfs-3g/wimlib/efibootmgr/kexec/nbd-client）
                    </Checkbox>
                    <Checkbox
                      checked={slimImage}
                      onChange={(e) => setSlimImage(e.target.checked)}
                    >
                      启用无损极致瘦身（约 62 MB：剥离 System.map 调试表与重复内核包，保留 100% 驱动、双引导与多系统装机工具链）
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
                      4. [可选] 内嵌目标 OS 安装 ISO 到 /payload/（默认不嵌入，保持引导盘约 62 MB）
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
                          使用方法：将该 ISO 挂载至虚拟机光驱（VMware / PVE / KVM / IPMI）或写入 U 盘启动，等待约 15~30 秒后在主界面点击「二层 / 局域网扫描」即可批量发现并连接！
                        </div>
                      </div>
                    }
                  />
                )}
              </Space>
            ),
          },
        ]}
      />
    </Modal>
  );
};
