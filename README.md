# linux初始化助手 (linux-init-helper)

[![Release](https://img.shields.io/badge/Release-v0.2.0-1677ff.svg)](https://github.com/yike-citing/linux-init-helper/releases/latest)
[![Platform](https://img.shields.io/badge/Windows-10%2F11%20x64%20单文件%20~6MB-0078d4.svg)](https://github.com/yike-citing/linux-init-helper/releases/latest)
[![Footprint](https://img.shields.io/badge/目标机-零Agent驻留%20%2F%20零Python依赖-2da44e.svg)](#相比现有开源工程优势在哪)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)

**一个运行在 Windows 上的、零门槛且目标机零驻留的 Linux 裸机装机与批量初始化桌面工具。**

无论你手头是**刚开通的云服务器、几十台克隆出来的虚拟机、刚烧完固件的 ARM 开发板，还是连系统都没装且处于复杂 Trunk VLAN 中的空盘裸机**，双击单个 `.exe` 即可一站式完成：

> **引导与 mDNS 批量发现 → SSH 加密隧道装机 → 跨发行版开箱初始化 → 防锁死安全加固 → 磁盘/防火墙/自启编排**

👉 **[立即前往 GitHub Releases 下载单文件绿色版 `.exe`（约 6 MB，无需安装任何运行库，支持 U 盘宿主零残留便携模式）](https://github.com/yike-citing/linux-init-helper/releases/latest)**

---

## 它为你解决哪些真实痛点？

如果你经常装机、交付边缘盒子或维护多台测试机，下面这些折腾大概率反复遇到过：

### 1. 为了初始化几台机器，被迫先搭一套比业务还重的运维环境
- **现实困扰**：在 Windows 办公本上跑 Ansible，得先折腾 WSL + Python + SSH 配置 + 写 YAML；用 Salt/Puppet 要装常驻 Agent；搭 PXE/Cobbler/MAAS 还要动现有网络 DHCP，极易造成机房冲突。
- **本工具解法**：**单个 ~6 MB `.exe` 双击即用**。目标机**不装任何常驻 Agent、不要求预装 Python**（哪怕只有 BusyBox + Dropbear 的极简固件也能连上即配），配完即走，零后台内存占用。

### 2. 同样是改静态 IP、换源、开防火墙，换个系统或跨个版本命令全变了
- **现实困扰**：Ubuntu 18.04 Netplan 写 `gateway4`，22.04 改 `routes`，24.04 软件源又变成 DEB822 `.sources`；CentOS 7 改 `ifcfg`，Rocky 9 强制 `nmcli`；openSUSE 用 `wicked`；Alpine BusyBox 不认 `interfaces.d`；OpenWrt 靠 `uci`……每次接手不同环境都要重新查语法。
- **本工具解法**：连接瞬间自动识别发行版版本与**当前实际接管的底层组件**（覆盖 2008 年以来 **14 大发行版家族、16 种包管理器、13 种网络栈、9 种 Init 编排、6 种防火墙**），同一套可视化勾选项自动输出对应系统的原生合规配置。

### 3. 远程改 IP、关密码登录、开防火墙、写 `/etc/fstab`，敲错一步直接失联变砖
- **现实困扰**：`authorized_keys` 权限不对就关了密码登录；开了 `ufw`/`firewalld` 忘了放行非标 SSH 端口；写错 `/etc/fstab` 没加 `nofail` 导致重启卡死在救援模式——设备不在身边时只能找人接显示器救火。
- **本工具解法**：**全链路防呆与防锁死保护**——关闭 SSH 密码登录前**强制发起一条全新的独立私钥连接自检通过**才允许生效；防火墙硬锁定保护当前 SSH 端口禁删禁封；磁盘工具内置 **5 层系统盘溯源硬锁**，写入 `fstab` 自动使用 `UUID + nofail` 并执行 `mount -a` 预检，异常自动回滚；所有变更执行前均支持 **Dry-Run 命令预览**，关键配置自动留存备份支持一键还原。

### 4. 空盘物理机 / 虚拟机划在隔离 VLAN 里，既拿不到 IP，传大 ISO 又慢又烦
- **现实困扰**：PVE / VMware / 机房交换机端口开了 Trunk VLAN（例如 VLAN 105），默认 Untagged VLAN 1 根本没有 DHCP；装系统前还得先把 4~10 GB 的 `.iso` 传进宿主机存储或烧大 U 盘，装完还得再登上去重配一遍环境。
- **本工具解法**：内置 **Minimal Live 装机引导盘生成器（轻量版仅 ~68 MB）**——开机自动并发扫描 **`VLAN 1~4094` 的 DHCP 与内外网连通性**（自动配好多 VLAN 源策略路由防回包黑洞），并**内嵌 mDNS（`_linux-init._tcp.local`）与局域网广播**供控制台一键批量发现；无需上传大文件，直接通过 **SSH 内置加密隧道（`NBD` + `HTTP Range`）将你 Windows 本机的 `.iso` 远端直挂为 `/dev/nbd0`**，装机同时在 `chroot` 内一次性写入 802.1Q VLAN、静态 IP、SSH 免密、软件源与账号，重启即交付成品系统。

### 5. 克隆虚拟机 / 批量烧录镜像后，IP 互相顶掉、路由器列表不刷新主机名
- **现实困扰**：模板克隆出的多台 VM 因 `/etc/machine-id` 相同导致 DHCP 反复分到同一个 IP；SSH Host Key 完全一致触发客户端告警；改了主机名，路由器 DHCP 列表里却依然显示旧名字。
- **本工具解法**：一键克隆去重（重置 `machine-id`、重生成 SSH Host Keys、清理历史与残留规则）；修改主机名时自动同步各网管组件的 **DHCP Option 12** 上报并在不断开 SSH 的前提下触发平滑续租，路由器后台立即更新设备名；支持几十台设备多线程并发下发，每台独立分配主机名与递增静态 IP。

### 6. ARM 开发板 / 边缘盒子烧完镜像还要手工扩分区、清冲突、防 TF 卡写穿
- **现实困扰**：树莓派、香橙派、瑞芯微、NVIDIA Jetson 烧录后根分区只有几 GB；预装的 `ModemManager` 抢占工业串口、`snapd` / `unattended-upgrades` 占用小内存并抢占 `apt` 锁；日志无限增长加速 TF/eMMC 寿命消耗。
- **本工具解法**：自动识别 SoC 芯片与板卡型号，提供一键在线扩容根分区、限制 `journald` 日志体积、调整 CPU 调频策略，并在软件包列表中通过**红色卸载列**一键清理冗余/冲突预装包（内置核心系统包防误删拦截）。

---

## 相比现有开源工程，优势在哪？

| 对比维度 | **linux初始化助手** | Ansible / SaltStack | 1Panel / 宝塔 / Cockpit | PXE / MAAS / Cobbler | SSH 多窗口群发脚本 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Windows 本机上手门槛** | **单 `.exe` 双击即用，可视化点选** | 需 WSL / Python / 写 YAML 与 Playbook | 需逐台登录安装服务端后开网页 | 需独立搭引导服务器并改 DHCP | 需自己维护各发行版脚本 |
| **目标机驻留与依赖** | **零 Agent、零 Python 依赖（支持 BusyBox/Dropbear）** | Ansible 需 Python；Salt 需驻留 Minion | 需长期驻留面板进程，占用内存与端口 | 安装阶段依赖网络引导基础设施 | 无驻留，但高度依赖人工 |
| **跨发行版与老旧/ARM 兼容** | **自动探测 2008+ 14 大家族与实际接管组件** | 需自行编写大量 `when` 条件分支 | 多仅支持主流新版 x86/ARM64 发行版 | 主要面向标准 x86/UEFI 服务器 | 换系统就报错 |
| **空盘裸机 & 跨 VLAN 装机** | **~68MB 引导 ISO + VLAN 1~4094 扫描 + mDNS 发现 + SSH 隧道直挂本机 ISO** | 不支持从空盘裸机装系统 | 不支持从空盘裸机装系统 | 强大但部署极重，易影响现网 DHCP | 不支持 |
| **防失联 / 防变砖保护** | **独立验钥再关密码、SSH 端口锁定、5 层系统盘硬锁、`fstab` 预检回滚** | 默认按脚本执行，防呆需自己写 | 部分有基础校验 | 无运行态防锁死保护 | 敲错一行全军覆没 |
| **存量机“先读后改”可视化** | **直读现有用户、包、开机编排、防火墙规则/监听端口、磁盘拓扑** | 偏向声明式覆盖，不适合临时排查 | 支持单机管理，不便多机批配 | 无 | 靠人工肉眼翻终端 |
| **外场离线 / U 盘便携交付** | **自带 `data/` 宿主零残留便携模式 + 可选内嵌离线 ISO/APK** | 环境难以随 U 盘带走 | 依赖联网与逐机部署 | 无法单文件便携携带 | 脚本易散落且密码易明文泄露 |

> **如何理性选择？**
> - **长期业务监控、建站、Docker 日常管理**：继续使用 **1Panel / Grafana / Cockpit**。
> - **成百上千台标准同构云主机的持续配置漂移治理（GitOps）**：使用 **Ansible / Terraform**。
> - **新机开箱、外场交付、空盘裸机与跨 VLAN 装机、多发行版混杂环境、几十台克隆机/开发板一次性批量初始化**：**`linux初始化助手` 能帮你把过去半天的查命令、传镜像、防失联折腾压缩成几分钟的点选操作。**

---

## 核心工作流与实拍界面

### 1. 多方式接入主机：直连 / mDNS 自动发现 / 网段与 CSV 批量导入
支持直接粘贴 `user@host:port` 连接、优先选用本机 SSH 私钥、常用主机快捷卡片（加密存至 Windows 凭据管理器），也可通过**局域网 mDNS 扫描**或 **IP 网段 / CSV** 一键并发拉起多台主机标签：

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

### 5. 空盘裸机 / 跨 VLAN 虚拟机从 0 到 1 装机（三步闭环）
1. **制作引导盘**：点击顶部「制作装机引导 ISO」，一键合成约 **68 MB**（虚拟机极速版）或 **210 MB**（物理机全驱版）BIOS + UEFI 双引导 ISO，自动预置你的本机 SSH 公钥与临时密码（也支持可选离线内嵌目标 OS `.iso`）。
2. **启动并自动发现**：将引导 ISO 挂入光驱或写入 U 盘启动目标机，系统自动扫描 `Untagged` 与 `VLAN 1~4094` 的 DHCP 与连通性（配好多 VLAN 源策略路由），并通过 mDNS 广播暴露自己；在控制台一键扫描即可批量发现并连接。
3. **加密隧道直挂装机**：选中你 Windows 本机上的 Ubuntu / Debian / Rocky / openEuler / Arch / Alpine `.iso`，通过 **SSH 内置加密隧道**直接挂载到远端 `/dev/nbd0`（零入站防火墙端口、零多 GB 内存上传），选定目标硬盘（已硬锁定引导介质）后一键完成分区、系统写入、GRUB 引导与 `chroot` 全量初始化（含 802.1Q VLAN 持久化），重启即可交付。

---

## 功能清单速查

| 模块 | 能帮你做什么 |
| :--- | :--- |
| **账号与权限** | 创建用户、改密（含强密码生成）、重命名与迁移主目录、安全删除（保护当前账号与 `root`）、授予/撤销 `sudo`/`wheel`/`doas` |
| **SSH 免密与加固** | 优先选用本机私钥或一键生成 Ed25519/RSA 密钥对、自动写 `~/.ssh/config`、独立新连接验钥通过后关闭密码登录、调整 `PermitRootLogin` |
| **多备选软件源** | 内置清华 / 阿里云 / 中科大 / 华为云 / 腾讯云 / ISCAS / 官方源 / 私有源，支持远端测速优选与备份一键还原 |
| **网络 / VLAN / mDNS** | 静态 IP 与 DHCP、**802.1Q VLAN Tag (1~4094)** 持久化、主机名修改并同步 `/etc/hosts` 与 **DHCP Option 12 平滑续租**、启用 `avahi`/`umdns` `.local` 广播并本机测试解析 |
| **克隆去重与 ARM 优化** | 重置 `machine-id`、重生成 SSH Host Keys、清理残留、SD/eMMC 根分区扩容、`journald` 体积限额、CPU 调频策略 |
| **软件包安装与卸载** | 清单勾选或自定义添加安装包、**红色卸载列**批量移除冗余/冲突预装包（内置核心系统包防误删）、可选清理配置 |
| **开机脚本与编排** | 预读系统现有开机编排、导入本地脚本（自动转 LF）、设置延迟时机与 `After`/`Before` 依赖、一键启用或卸载 |
| **可视化防火墙** | 连接后读取现有规则与实时监听端口、增删改规则、切换默认策略、**自动锁定保护当前 SSH 端口** |
| **硬盘分区与挂载** | 读取块设备拓扑与 `/etc/fstab`、GPT/MBR 分区、常见文件系统格式化、**`UUID + nofail` 持久化**、5 层系统盘硬锁、`mount -a` 异常自动回滚 |
| **裸机引导装机** | ~68MB Minimal Live ISO 生成、`VLAN 1~4094` 自动扫描、mDNS 批量发现、**SSH 加密隧道直挂本机 ISO**、SquashFS/`chroot` 与 Kickstart/Preseed/`kexec` 双引擎装机 |
| **预设模板与报告** | 初始化勾选项一键存为模板、JSON 导入导出（自动脱敏密码与口令）、多线程批量执行导出 CSV 交付报告 |

---

## 支持的操作系统与底层组件范围

全面兼容 **2008 年以来**主流与独立 Linux 发行版及其新老历史版本：

| 类别 | 覆盖范围 |
| :--- | :--- |
| **发行版家族** | Ubuntu (8.04–24.04) / Debian (5–13) / Raspberry Pi OS / Armbian / Mint / Pop!_OS / Kali / Deepin / Devuan；RHEL / CentOS (6–Stream 9+) / Rocky / AlmaLinux / Fedora / Oracle Linux / openEuler / Anolis / Alibaba Cloud Linux / OpenCloudOS / Mageia / Photon OS；SUSE / openSUSE (Leap / Tumbleweed / MicroOS / SLES 11–15)；Arch / ArchARM / Manjaro / Artix / EndeavourOS；Alpine / postmarketOS；Gentoo / Funtoo；Void Linux；Slackware / Salix；Solus；NixOS；Clear Linux；OpenWrt / ImmortalWrt；Buildroot / Yocto |
| **软件包管理器 (16 种)** | `apt` (`sources.list` & DEB822 `.sources`), `dnf`, `yum`, `tdnf`, `zypper`, `pacman`, `apk`, `xbps`, `emerge`, `opkg`, `urpmi`, `eopkg`, `swupd`, `slackpkg`, `slapt-get`, `nix-env` |
| **网络 / VLAN 管理 (13 种)** | `Netplan` (兼容 `gateway4` 与 `routes`), `NetworkManager (nmcli)`, `wicked`, `systemd-networkd`, `ifupdown` (`interfaces` & BusyBox 内联), `dhcpcd`, `ifcfg`, `netifrc`, `netctl`, `rc.inet1.conf`, `ConnMan`, `OpenWrt UCI` |
| **Init / SSH / 防火墙 / 校时** | Init：`systemd` (`.service`/`.timer`)、`OpenRC`、`OpenWrt Procd`、`Runit`、`Dinit`、`Upstart`、`Slackware BSD rc`、`s6`、`SysVinit/BusyBox`；SSH：`OpenSSH`、`Dropbear`；防火墙：`ufw`、`firewalld`、`nftables`、`iptables`、`SuSEfirewall2`、`fw4/uci`；时间同步：`chrony`、`systemd-timesyncd`、`sysntpd`、`ntpd` |

---

## 10 秒快速开始

### 方式一：直接下载单文件绿色版（推荐）

- Windows 10 / 11 (x64) 用户直接前往 [GitHub Releases](https://github.com/yike-citing/linux-init-helper/releases/latest) 下载：
  - `linux-init-helper-v0.2.0-windows-x64-portable.exe`：单文件绿色版（双击即用，配置保存在 `%APPDATA%\LinuxInitTool\`）
  - `linux-init-helper-v0.2.0-windows-x64-udisk-portable.zip`：**U 盘便携版**（内置 `data/` 目录；解压至 U 盘后所有主机列表、自定义模板与引导缓存均随盘携带，在他人电脑 C 盘和系统凭据管理器零残留）
  - `SHA256SUMS.txt`：产物校验和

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
