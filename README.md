# linux初始化助手 (linux-init-helper)

[![Release](https://img.shields.io/badge/Release-v0.5.0-1677ff.svg)](https://github.com/yike-citing/linux-init-helper/releases/latest)
[![Platform](https://img.shields.io/badge/Windows-10%2F11%20x64%20单文件%20~7MB-0078d4.svg)](https://github.com/yike-citing/linux-init-helper/releases/latest)
[![Multi-OS](https://img.shields.io/badge/装机%20%26%20初始化-Linux%20%2F%20Windows%20%2F%20ESXi-ff6b00.svg)](#功能清单速查)
[![Footprint](https://img.shields.io/badge/目标机-零Agent驻留%20%2F%20零Python依赖-2da44e.svg)](#相比现有开源工程优势在哪)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)

**一个运行在 Windows 上的、零门槛且目标机零驻留的跨生态裸机装机（Linux / Windows / ESXi）与批量初始化桌面工具。**

> **v0.5.0 核心升级**：全三生态 **60 秒死人开关改 IP/防火墙自动回滚** · **三态 TOFU 防 MITM 指纹守卫** · **U 盘宿主零残留 (`WEBVIEW2_USER_DATA_FOLDER` + `vault.enc` AES-256-GCM 加密保险箱)** · **Windows 零空洞装机 + Linux Cloud Image 直刷 + 双模 Token HTTP/SSH Range** · **64KB 槽位 `<50ms` 补丁 & `~1.5MB ipxe-http.iso` 穿透企业 DHCP Snooping** · **ESXi SOAP / Windows WinRM 零 SSH 远程引导与宿主机环境预检**。

无论你手头是**刚开通的云服务器、几十台克隆出来的虚拟机、刚烧完固件的 ARM 开发板，还是无 DHCP 直连网线、陌生网段盲盒、隔离 Trunk VLAN 中的空盘裸机**，双击单个 `.exe` 即可一站式完成：

> **PXE/HTTP 零侵入网启或 ~62MB 引导盘 → 二层 L2 / mDNS 零 DHCP 发现与 `fe80::` 直连 → 挂载 ISO 自动切换工作台 (Linux / Windows / ESXi) → 裸机首启与运行态 SSH 直连先读后改全链路闭环**

👉 **[立即前往 GitHub Releases 下载单文件绿色版 `.exe`（约 6.5 MB，无需安装任何运行库，支持 U 盘宿主零残留便携模式）](https://github.com/yike-citing/linux-init-helper/releases/latest)**

---

## 它为你解决哪些真实痛点？

如果你经常装机、交付边缘盒子或维护多台测试机，下面这些折腾大概率反复遇到过：

### 1. 为了装机与初始化几台机器，被迫先搭一套比业务还重的运维环境
- **现实困扰**：在 Windows 办公本上跑 Ansible，得先折腾 WSL + Python + SSH 配置 + 写 YAML；用 Salt/Puppet 要装常驻 Agent；搭 PXE/Cobbler/MAAS 还要改动现网路由器 DHCP，极易造成机房 IP 冲突。
- **本工具解法**：**单个 ~6.5 MB `.exe` 双击即用**，目标机**不装任何常驻 Agent、不要求预装 Python**（哪怕只有 BusyBox + Dropbear 的极简固件也能连上即配）。内置**零侵入 ProxyDHCP (`UDP 67/4011`) + Mini-TFTP (`UDP 69`) + UEFI HTTP Boot / iPXE 高速流式网启引擎**——只下发引导文件、**绝不分配 IP、零改动现网 DHCP**，并按 **SMBIOS UUID/MAC** 自动放行已装机设备防死循环重装。

### 2. 无 DHCP、网线直连、陌生网段“盲盒”或隔离 Trunk VLAN 根本找不到机器
- **现实困扰**：外场交付时设备没有路由器分 IP；接手一台未知静态 IP 的旧 Linux 设备；或者 PVE/VMware/交换机端口开了 Trunk VLAN（例如 VLAN 105），默认 Untagged VLAN 1 根本拿不到 IP。
- **本工具解法**：提供**双层二层（L2）零三层发现 + `VLAN 1~4094` 全扫描**：
  - **第一层（零驱动开箱即用）**：多网卡 IPv6 Link-Local 多播（`ff02::1` / `ff02::fb`）、Win32 内核 ND/ARP 邻居表 `:22` 指纹探测、MAC OUI 硬件厂商识别、`169.254.x.x` APIPA，支持**直接通过 `fe80::xxxx%if_index` 免 DHCP、不改本机网卡网段直接 SSH 连接与 NBD 挂载装机**。
  - **第二层（可选按需加载 `Npcap`）**：纯原始以太网帧 **`EtherType 0x88B5`**（含双层 `802.1Q/802.1ad` 解包）、**SHA-256 签名二层临时配 IP**，以及**被动嗅探陌生网段存量盲盒的 `ARP / 802.1Q VLAN / LLDP` 交换机端口信息**。
  - **Trunk VLAN 自动探测**：引导盘开机自动并发扫描 **`VLAN 1~4094`** 的 DHCP 与内外网连通性（自动配置多 VLAN 源策略路由防回包黑洞）。

### 3. 装 Linux、Windows、ESXi 要准备一堆大 U 盘，传大 ISO 又慢又容易踩坑
- **现实困扰**：装 Windows 10/11 要折腾 >4GB `install.wim` 拆分和 PE 驱动；装精简版 Win10 常常缺 Hyper-V/VirtIO 驱动卡死重启；装 Linux 和 ESXi 又得各自烧盘、装完还得手动开 SSH/RDP/改 IP。
- **本工具解法**：**一套 ~62 MB 无损瘦身引导盘（内嵌 64KB `/linit-cfg.bin` `<50ms` 秒级补丁槽位）+ 局域网 256-bit Token 直连 HTTP / SSH 反向 HTTP Range 双模通道通装三大系统生态**：
  - **Linux**：支持 **Cloud Image (`.qcow2`/`.raw.xz`/`.raw.gz`/`.raw`) 流式直刷 + `CIDATA` NoCloud 种子**（完整保留官方 Secure Boot/SELinux）、SquashFS + OverlayFS + `chroot` 全量初始化，或 Kickstart/Preseed + `kexec` 热引导无人值守安装。
  - **Windows 10 / 11 & Server**：**零空洞部署引擎**直接在 Live 阶段将 `install.wim`/`install.esd` 展开至最终 `C:`（无 10GB 暂存空洞与 `Resize-Partition` 风险），纯 Rust 修补 BCD Hive、1GB ESP + Legacy BIOS `ms-sys`、全量 `VirtIO/RAID` 驱动注入、自动开启 RDP 与 OpenSSH + 公钥、`SetupComplete.cmd` 单入口交付。
  - **VMware ESXi 7 / 8**：单盘内存预载全部引导模块、自动规范化 `BOOT.CFG`（支持 `allowLegacyCPU=true`）并注入硬件指纹定位 `KS.CFG`（`--disk=` 精准覆盖、`%firstboot` SSH/公钥/管理 VLAN + `auto-backup.sh` 持久化）；未开 SSH 的新装 ESXi/Windows 还可通过 **ESXi `:443` SOAP / Windows WinRM 零 SSH 远程引导** 一键拉起 SSH。

### 4. 同样是改静态 IP、换源、开防火墙，换个系统或跨个版本命令全变了
- **现实困扰**：Ubuntu 18.04 Netplan 写 `gateway4`，22.04 改 `routes`，24.04 软件源变成 DEB822 `.sources`；CentOS 7 改 `ifcfg`，Rocky 9 强制 `nmcli`；openSUSE 用 `wicked`；Alpine BusyBox 不认 `interfaces.d`；OpenWrt 靠 `uci`……每次接手不同环境都要重新查语法。
- **本工具解法**：连接瞬间自动识别发行版版本与**当前实际接管的底层组件**（覆盖 2008 年以来 **14 大发行版家族、16 种包管理器、13 种网络栈、9 种 Init 编排、6 种防火墙**），同一套可视化勾选项自动输出对应系统的原生合规配置。

### 5. 远程改 IP、关密码登录、开防火墙、写 `/etc/fstab`，敲错一步直接失联变砖
- **现实困扰**：`authorized_keys` 权限不对就关了密码登录；开了 `ufw`/`firewalld` 忘了放行非标 SSH 端口；写错 `/etc/fstab` 没加 `nofail` 导致重启卡死在救援模式——设备不在身边时只能找人接显示器救火。
- **本工具解法**：**全链路防呆、三态 TOFU 防 MITM 与 60 秒死人开关自动回滚**——跨 Linux / Windows / ESXi 改静态 IP 或高危防火墙变更均内置 **60 秒超时未确认自动回滚看门狗**；关闭 SSH 密码登录前**强制发起独立私钥新连接自检通过**才生效；防火墙硬锁保护当前 SSH/RDP 端口；磁盘工具内置 **5 层（含 LUKS/LVM/mdadm 递归溯源）系统盘硬锁**与 `UUID + nofail + mount -a` 自动回滚；所有变更支持 Dry-Run 预览与模板脱敏报告。

### 6. 克隆机 IP 互顶、路由器不刷新主机名 & ARM 开发板烧录后调优繁琐
- **现实困扰**：模板克隆 VM 因 `/etc/machine-id` 相同反复抢同一个 IP，改了主机名路由器 DHCP 列表却不更新；几十台物理机/盒子难以按 SN/MAC 对应规划 IP；ARM 板卡烧录后根分区没扩满、串口被 `ModemManager` 抢占、日志写穿 TF 卡。
- **本工具解法**：一键克隆去重（重置 `machine-id`、重生成 SSH Host Keys）；修改主机名自动同步 **DHCP Option 12** 平滑续租；支持导入 **`SN/MAC` CSV 资产表**自动绑定每台设备的主机名、静态 IP 与网关；自动识别 ARM SoC 芯片，提供一键扩容、日志限额、CPU 调频与红色卸载列安全清理冗余包。

---

## 相比现有开源工程，优势在哪？

| 对比维度 | **linux初始化助手** | Ansible / SaltStack | 1Panel / 宝塔 / Cockpit | PXE / MAAS / Cobbler | SSH 多窗口群发脚本 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Windows 本机上手门槛** | **单 ~6.5MB `.exe` 双击即用，可视化点选** | 需 WSL / Python / 写 YAML 与 Playbook | 需逐台登录安装服务端后开网页 | 需独立搭引导服务器并改现网 DHCP | 需自己维护各发行版脚本 |
| **目标机驻留与依赖** | **零 Agent、零 Python 依赖（支持 BusyBox/Dropbear）** | Ansible 需 Python；Salt 需驻留 Minion | 需长期驻留面板进程，占用内存与端口 | 安装阶段依赖网络引导基础设施 | 无驻留，但高度依赖人工 |
| **无 DHCP / 跨网段二层发现** | **原生 `fe80::%if_index` 直连 + 可选 `Npcap 0x88B5` / ARP / LLDP** | 必须提前知道目标 IP 且三层可达 | 必须提前知道目标 IP 且三层可达 | 依赖二层广播 DHCP 分配 IP | 不支持 |
| **零侵入 PXE / HTTP 网启** | **内置 ProxyDHCP + TFTP + HTTP Range，防循环重装放行** | 不支持 | 不支持 | 强大但部署极重，易冲突现网 DHCP | 不支持 |
| **跨生态空盘裸机装机** | **~62MB 引导盘 + SSH 隧道通装 Linux / Windows / ESXi** | 不支持从空盘裸机装系统 | 不支持从空盘裸机装系统 | 多为 Linux 生态，Windows/ESXi 定制极繁琐 | 不支持 |
| **跨发行版与老旧/ARM 兼容** | **自动探测 2008+ 14 大家族与实际接管组件** | 需自行编写大量 `when` 条件分支 | 多仅支持主流新版 x86/ARM64 发行版 | 主要面向标准 x86/UEFI 服务器 | 换系统就报错 |
| **防失联 / 防变砖保护** | **独立验钥再关密码、SSH 端口锁定、5 层系统盘硬锁、`fstab` 回滚** | 默认按脚本执行，防呆需自己写 | 部分有基础校验 | 无运行态防锁死保护 | 敲错一行全军覆没 |
| **外场离线 / U 盘便携交付** | **自带 `data/` 宿主零残留便携模式 + 可选内嵌离线 ISO/APK** | 环境难以随 U 盘带走 | 依赖联网与逐机部署 | 无法单文件便携携带 | 脚本易散落且密码易明文泄露 |

> **如何理性选择？**
> - **长期业务监控、建站、Docker 日常管理**：继续使用 **1Panel / Grafana / Cockpit**。
> - **成百上千台标准同构云主机的持续配置漂移治理（GitOps）**：使用 **Ansible / Terraform**。
> - **新机开箱、外场交付、无 DHCP 直连、跨 VLAN 装机、Linux/Windows/ESXi 混装、几十台克隆机/开发板一次性批量初始化**：**`linux初始化助手` 能帮你把过去半天的查命令、搭 PXE、烧 U 盘、防失联折腾压缩成几分钟的点选操作。**

---

## 核心工作流与实拍界面

### 1. 多方式接入主机：直连 / 二层 L2 & mDNS 发现 / 网段与 CSV 批量导入
支持直接粘贴 `user@host:port`（含 IPv6 链路本地地址 `fe80::xxxx%if_index`）连接、优先选用本机 SSH 私钥、常用主机快捷卡片（加密存至 Windows 凭据管理器），也可通过 **二层零 DHCP / mDNS 扫描**、**IP 网段** 或 **SN/MAC CSV 资产表** 一键并发拉起多台主机标签：

![主机添加与多标签连接页](./docs/images/01-browser-connect.png)

### 2. 连接即画像：“先读取现状，再同页勾选配置”
连接后自动展示目标系统的发行版、SoC 芯片、网络栈、Init 系统、SSH 服务、防火墙与存储状态；同页集中配置账号权限、SSH 免密加固、国内多镜像源测速切换、IP / 802.1Q VLAN / 主机名 / mDNS、可视化防火墙规则与数据盘分区挂载：

![单机全量配置主界面](./docs/images/02-main-config.png)

### 3. 软件包安装/红框卸载 & 本地脚本开机自启编排
跨 16 种包管理器同步勾选安装或点击**红色卸载框**批量清理冗余预装组件（内置核心包防误删拦截）；预读目标机当前启动阶段与已启用服务，直接导入 Windows 本机脚本设置延迟时机与前置/后置依赖：

![软件包管理与开机自启编排](./docs/images/03-packages-and-boot.png)

### 4. Dry-Run 预览、实时流式日志与多机多线程差异化并发
执行前可预览将下发的全部命令（敏感密码自动脱敏），执行时实时追踪每一步远端输出；多台异构主机可同时并发下发，并支持在列表中为每台主机独立指定不同的主机名、静态 IP 与网关，结束后导出 CSV 交付报告：

![执行过程实时日志](./docs/images/04-execution-live-logs.png)

![多台异构主机多线程并发执行](./docs/images/05-multi-host-batch.png)

### 5. 空盘裸机 / 跨 VLAN / 无 DHCP 环境从 0 到 1 跨系统装机（三步闭环）
1. **引导目标机（预置 ISO 开箱即用，或一键网启）**：**`release/` 与 GitHub Releases 已直接提供预打包好的两款引导镜像**（`linux-init-live-x86_64-virt.iso` 虚拟机极速版 ~62 MB、`linux-init-live-x86_64-standard.iso` 物理机全驱版 ~371 MB，内置默认凭据 **`root`** / **`linuxinit`**），支持虚拟机光驱、Rufus（普通 FAT32 与 DD 模式）、UltraISO、Ventoy 直接启动，无需现场联网下载；**对于未额外改密的初始化镜像，控制台已内置默认登录信息，点击二层/局域网发现卡片或连接页快捷按钮即可自动填充凭据并一键直连**；如需预置个人 SSH 私钥或修改密码，打开「制作装机引导 ISO」支持 64KB `/linit-cfg.bin` 槽位 `<50ms` 秒级离线补丁。也可直接点击「网络引导 PXE/HTTP」开启内置 **ProxyDHCP + Mini-TFTP + HTTP Range** 零侵入网启（企业交换机禁用 ProxyDHCP 时可一键生成 `~1.5MB ipxe-http.iso`）。
2. **二层 L2 / mDNS 自动发现与资产绑定**：引导系统自动扫描 `Untagged` 与 `VLAN 1~4094`，无 DHCP 时自动回退 `IPv6 Link-Local` / `169.254.x.x` 并响应 `0x88B5` 二层探测；在控制台一键扫描即可批量发现并直连（支持 `fe80::%if_index` 免配网直连与 `SN/MAC` CSV 自动匹配目标 IP/主机名）。
3. **SSH 加密隧道直挂装机（~110 MB/s）**：选中 Windows 本机上的 **Linux（Ubuntu/Debian/Rocky/openEuler/Arch/Alpine）**、**Windows 10/11/Server** 或 **VMware ESXi 7/8** 的 `.iso`，通过 SSH 反向隧道直挂远端 `/dev/nbd0`（零多 GB 内存上传、零额外入站防火墙），一键完成驱动注入、分区、系统写入与初始化，重启即交付成品系统。

---

## 整体业务逻辑框图

```mermaid
flowchart TB
    Start(["Windows 控制台 (单 EXE ~6.5MB)"])

    subgraph LoopA ["闭环 A：空盘裸机引导、二层零 IP 发现与跨生态无人值守装机"]
        direction TB
        A1["引导入口：制作 ~62MB Minimal Live ISO / 启用内置 ProxyDHCP+TFTP+HTTP 网启"]
        A2["目标机引导：VLAN 1~4094 并发扫描 + 源策略路由 + mDNS/UDP53535 + L2 响应"]
        A3["双层发现引擎：L1 零驱动 fe80:: 多播/ND 表/MAC OUI + L2 可选 Npcap 0x88B5/ARP/LLDP"]
        A4["连接与绑定：fe80::%if_index 免 DHCP 直连 / 签名二层配 IP / SN-MAC CSV 资产匹配"]
        A5["SSH 反向隧道 (~110MB/s NBD + HTTP Range) 直挂本机 ISO 与纯 Rust 镜像解析"]
        A6["Linux: SquashFS+OverlayFS+chroot 或 Kickstart/kexec"]
        A7["Windows: wimlib-imagex 零空洞直展 C: + 纯 Rust BCD Hive 修补 + 驱动注入 + SetupComplete"]
        A8["ESXi 7/8: 单盘 RAM 预载 + BOOT.CFG 规范化 + KS.CFG (%pre/%firstboot)"]
        A9["防循环重装放行 (SMBIOS UUID/MAC) 并重启交付成品系统"]
        A1 --> A2 --> A3 --> A4 --> A5
        A5 --> A6
        A5 --> A7
        A5 --> A8
        A6 --> A9
        A7 --> A9
        A8 --> A9
    end

    subgraph LoopB ["闭环 B：运行态 SSH 直连先读后改（Linux / Windows / ESXi 三态同构工作台）"]
        direction TB
        B1["环境画像 probe：识别 Linux 14 大家族 / Windows OpenSSH / VMware ESXi (VMkernel)"]
        B2["自适应工作台：Linux 10 容器 / Windows 8 专属容器 / ESXi 6 专属容器"]
        B3["安全预检与 Dry-Run 命令预览 (敏感口令脱敏 + 关键配置自动备份)"]
        B4["并发执行：Linux 10 步拓扑 / Windows PowerShell EncodedCommand / ESXi esxcli+vim-cmd"]
        B5["防锁死验收：独立验钥再关密码 / SSH+RDP 保护 / 系统盘硬锁 / mount -a 回滚 + CSV 报告"]
        B1 --> B2 --> B3 --> B4 --> B5
    end

    Start --> LoopA
    Start --> LoopB
    A9 -. "成品系统自动接入批量初始化" .-> B1
```

---

## 功能清单速查

| 模块 | 能帮你做什么 |
| :--- | :--- |
| **多系统自适应工作台** | **Live 挂载前待命门控 + 独立保留基础硬件磁盘擦除(`wipefs`)/NTFS 格式化**；挂载 ISO 或 SSH 直连后自动切换 **Linux 10 大容器**、**Windows 8 大专属容器**（安全组/UAC/`*S-1-5-32-544` OpenSSH ACL/RDP/WinRM/电源禁休眠/Winget/Defender/`C:D:` 拆分与 Pagefile/计划任务 `.ps1`）、**ESXi 6 大专属容器**（RBAC/`keys-<user>`/`vmnic`+VLAN 端口组/`VMFS-6`/Rulesets/VIB+`local.sh` 持久化） |
| **零侵入 PXE / HTTP 网启** | 内置 **ProxyDHCP (`UDP 67/4011`)** + **Mini-TFTP (`UDP 69`)** + **HTTP Range 流式服务** + 动态 `iPXE`（`x86_64/arm64` BIOS & UEFI 自动分流 + **SMBIOS UUID/MAC 防循环放行**） |
| **二层 L2 / mDNS 发现** | **L1 零驱动**：IPv6 Link-Local 多播、ND/ARP 邻居表 `:22` 指纹、MAC OUI 厂商识别、`169.254.x.x` APIPA、**`fe80::xxxx%if_index` 直接 SSH**；**L2 可选 `Npcap`**：`0x88B5` 原始以太网帧、双层 VLAN 解包、SHA-256 签名临时配 IP、被动 `ARP / 802.1Q / LLDP` 盲盒嗅探 |
| **引导 ISO 与资产绑定** | ~62MB 无损瘦身版 / ~210MB 全驱版引导盘、`VLAN 1~4094` 自动扫描、SSH 隧道（~110 MB/s）直挂本机 ISO、**SMBIOS `SN/MAC` CSV 批量资产自动绑定** |
| **账号与权限** | 创建用户、改密（含强密码生成）、重命名与迁移主目录、安全删除（保护当前账号与 `root`）、授予/撤销 `sudo`/`wheel`/`doas` |
| **SSH 免密与加固** | 优先选用本机私钥或一键生成 Ed25519/RSA 密钥对、自动写 `~/.ssh/config`、独立新连接验钥通过后关闭密码登录、调整 `PermitRootLogin` |
| **多备选软件源** | 内置清华 / 阿里云 / 中科大 / 华为云 / 腾讯云 / ISCAS / 官方源 / 私有源，支持远端测速优选与备份一键还原 |
| **网络 / VLAN / mDNS** | 静态 IP 与 DHCP、**802.1Q VLAN Tag (1~4094)** 持久化、主机名修改并同步 `/etc/hosts` 与 **DHCP Option 12 平滑续租**、启用 `avahi`/`umdns` `.local` 广播并本机测试解析 |
| **克隆去重与 ARM 优化** | 重置 `machine-id`、重生成 SSH Host Keys、清理残留、SD/eMMC 根分区扩容、`journald` 体积限额、CPU 调频策略 |
| **软件包安装与卸载** | 清单勾选或自定义添加安装包、**红色卸载列**批量移除冗余/冲突预装包（内置核心系统包防误删）、可选清理配置 |
| **开机脚本与编排** | 预读系统现有开机编排、导入本地脚本（自动转 LF）、设置延迟时机与 `After`/`Before` 依赖、一键启用或卸载 |
| **可视化防火墙** | 连接后读取现有规则与实时监听端口、增删改规则、切换默认策略、**自动锁定保护当前 SSH 端口** |
| **硬盘分区与挂载** | 读取块设备拓扑与 `/etc/fstab`、GPT/MBR 分区、常见文件系统格式化、**`UUID + nofail` 持久化**、5 层系统盘硬锁、`mount -a` 异常自动回滚 |
| **预设模板与报告** | 初始化勾选项一键存为模板、JSON 导入导出（自动脱敏密码与口令）、多线程批量执行导出 CSV 交付报告 |

---

## 支持的操作系统与底层组件范围

裸机装机支持 **Linux / Windows 10/11 & Server / VMware ESXi 7 & 8**；运行态初始化全面兼容 **2008 年以来**主流与独立 Linux 发行版及其新老历史版本：

| 类别 | 覆盖范围 |
| :--- | :--- |
| **裸机装机生态** | Ubuntu / Debian / Rocky / AlmaLinux / CentOS / openEuler / Arch / Alpine 等主流 Linux；Windows 10 / 11 / Server 2016–2025（含原版与精简版 `.wim`/`.esd`）；VMware ESXi 7.0 / 8.0 |
| **Linux 发行版家族** | Ubuntu (8.04–26.04) / Debian (5–13) / Raspberry Pi OS / Armbian / Mint / Pop!_OS / Kali / Deepin / Devuan；RHEL / CentOS (6–Stream 9+) / Rocky / AlmaLinux / Fedora / Oracle Linux / openEuler / Anolis / Alibaba Cloud Linux / OpenCloudOS / Mageia / Photon OS；SUSE / openSUSE (Leap / Tumbleweed / MicroOS / SLES 11–15)；Arch / ArchARM / Manjaro / Artix / EndeavourOS；Alpine / postmarketOS；Gentoo / Funtoo；Void Linux；Slackware / Salix；Solus；NixOS；Clear Linux；OpenWrt / ImmortalWrt；Buildroot / Yocto |
| **软件包管理器 (16 种)** | `apt` (`sources.list` & DEB822 `.sources`), `dnf`, `yum`, `tdnf`, `zypper`, `pacman`, `apk`, `xbps`, `emerge`, `opkg`, `urpmi`, `eopkg`, `swupd`, `slackpkg`, `slapt-get`, `nix-env` |
| **网络 / VLAN 管理 (13 种)** | `Netplan` (兼容 `gateway4` 与 `routes`), `NetworkManager (nmcli)`, `wicked`, `systemd-networkd`, `ifupdown` (`interfaces` & BusyBox 内联), `dhcpcd`, `ifcfg`, `netifrc`, `netctl`, `rc.inet1.conf`, `ConnMan`, `OpenWrt UCI` |
| **Init / SSH / 防火墙 / 校时** | Init：`systemd` (`.service`/`.timer`)、`OpenRC`、`OpenWrt Procd`、`Runit`、`Dinit`、`Upstart`、`Slackware BSD rc`、`s6`、`SysVinit/BusyBox`；SSH：`OpenSSH`、`Dropbear`；防火墙：`ufw`、`firewalld`、`nftables`、`iptables`、`SuSEfirewall2`、`fw4/uci`；时间同步：`chrony`、`systemd-timesyncd`、`sysntpd`、`ntpd` |

---

## 项目结构

```text
linux-init-helper/
├── .github/workflows/          # CI 测试与 tag v* 自动打包发布 Release 工作流
├── docs/images/                # README 界面实拍与执行日志截图 (01~05)
├── src/                        # React 19 + TypeScript + Ant Design 5 前端界面
│   ├── api/tauri.ts            # Tauri IPC 调用封装
│   ├── components/             # 标签页、连接/二层发现、Linux/Windows/ESXi 三态工作台、引导盘、网启与并发弹窗
│   ├── types/index.ts          # 前后端共享数据模型类型定义
│   └── utils/                  # planMapper.ts & multiOsForm.ts (多系统状态与模板映射)
├── src-tauri/                  # Tauri v2 + 纯 Rust 后端核心
│   └── src/
│       ├── lib.rs / models.rs / storage.rs
│       ├── ssh/                # 纯 Rust russh (Linux/ESXi/Windows PowerShell 通道、fe80::%、NBD+HTTP 隧道)
│       └── ops/
│           ├── l2_discover.rs  # 双层二层发现 (Win32 iphlpapi + 动态 Npcap 0x88B5 / ARP / LLDP)
│           ├── mdns_discover.rs# mDNS / mDNSv6 / UDP 53535 多通道去重发现
│           ├── vlan_scan.rs    # VLAN 1~4094 并发探测与策略路由脚本生成
│           ├── netboot.rs      # ProxyDHCP + Mini-TFTP + HTTP Range + 动态 iPXE 服务
│           ├── live_iso_builder.rs # ~62MB 无损瘦身 Minimal Live ISO 合成器
│           ├── os_install.rs   # Linux / Windows / ESXi 纯 Rust 镜像解析与无人值守装机引擎
│           ├── win_probe.rs / win_init.rs   # Windows OpenSSH 实时探针与 8 大模块同源初始化引擎
│           ├── esxi_probe.rs / esxi_init.rs # ESXi VMkernel 实时探针与 6 大模块同源初始化引擎
│           ├── probe.rs / orchestrator.rs / batch_pool.rs
│           └── users.rs / ssh_hardening.rs / mirrors.rs / network.rs / packages.rs / boot_scripts.rs / firewall.rs / disks.rs / clone_base.rs
├── build-release.bat           # Windows 一键编译单文件绿色版 EXE 脚本
└── run-dev.bat                 # Windows 一键启动桌面端开发调试脚本
```

---

## 10 秒快速开始

### 方式一：直接下载单文件绿色版（推荐）

- Windows 10 / 11 (x64) 用户直接前往 [GitHub Releases](https://github.com/yike-citing/linux-init-helper/releases/latest) 下载：
  - `linux-init-helper-v0.5.0-windows-x64-portable.exe`：单文件绿色版（双击即用，配置保存在 `%APPDATA%\LinuxInitTool\`）
  - `linux-init-helper-v0.5.0-windows-x64-udisk-portable.zip`：**U 盘零残留便携版**（内置 `linux初始化助手.exe`、`data/` 与 `iso/linux-init-live-x86_64-virt.iso`；自动将 `WEBVIEW2_USER_DATA_FOLDER` 重定向至 `data/webview2_cache`，凭据与便携私钥加密托管于 `data/vault.enc`，在借用宿主机 C 盘、凭据管理器与 `~/.ssh/` 零残留，并支持同级 `webview2/` 离线运行库）
  - `linux-init-live-x86_64-virt.iso`：预打包虚拟机极速引导镜像（~62 MB，内嵌 64KB `/linit-cfg.bin` 秒级补丁槽位，默认 **`root` / `linuxinit`**）
  - `linux-init-live-x86_64-standard.iso`：预打包物理机全驱引导镜像（~371 MB，含完整物理网卡/NVMe/RAID 驱动与 64KB 槽位，默认 **`root` / `linuxinit`**）
  - `SHA256SUMS.txt`：全部产物校验和

> **关于可选依赖 `Npcap`**：第一层二层发现（`IPv6 Link-Local` 多播、`ND/ARP` 邻居表探测、`MAC OUI` 识别以及 `fe80::xxxx%if_index` 免 DHCP 直接 SSH 连接）**无需任何驱动，开箱即用**。仅当你需要在纯陌生网段被动嗅探盲盒设备（`ARP / 802.1Q / LLDP`）或使用自定义 `EtherType 0x88B5` 原始以太网帧二层配 IP 时，才需在 Windows 本机按需安装 `Npcap`。

### 方式二：从源码运行与打包

环境要求：Windows 10/11 (x64)、Node.js >= 20、pnpm >= 9、Rust stable (MSVC `x86_64-pc-windows-msvc`) 与 VS Build Tools。

```powershell
# 安装前端依赖
pnpm install

# 启动桌面端开发模式（自动探测本机 MSVC 环境）
.\run-dev.bat

# 一键打包纯净单文件绿色版 EXE（输出至 release\linux初始化助手.exe）
.\build-release.bat
# 或
pnpm run build:exe
```

---

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPL-3.0)](./LICENSE) 协议开源。欢迎提交 Issue 与 PR！
