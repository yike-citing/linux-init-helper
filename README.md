# linux初始化助手 (linux-init-helper)

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)

面向**新装 Linux 服务器、克隆虚拟机及开发板烧录设备**的 Windows 桌面端批量初始化工具。通过 SSH 连接已知初始账号，无需手写适配脚本即可完成跨发行版系统环境初始化、网络改造、软件装卸与开机任务编排。

---

## 项目特色

- **跨发行版与新老版本自动适配**：连接后自动识别目标系统版本与当前实际接管的底层组件（如网络栈、包管理器、Init 系统、SSH 服务与防火墙），屏蔽不同发行版及新老版本之间的命令差异。
- **ARM SoC 与嵌入式板卡友好**：除通用 `x86_64` 服务器外，完整覆盖树莓派、香橙派、瑞芯微、NVIDIA Jetson、Armbian、OpenWrt 等设备，提供根分区扩容、闪存日志上限保护与 CPU 调频策略。
- **单机开箱与多机多线程并发并存**：既适合单台主机即连即配，也支持通过 IP 网段或 CSV 批量导入几十台设备并发初始化，并为每台设备独立指定不同的主机名与静态 IP。
- **防锁死与可回滚保障**：支持执行前命令预览（Dry-Run）；关闭 SSH 密码登录前会强制使用私钥建立独立新连接验证通过；软件源、SSH 及网络配置均自动保留初始备份以支持一键还原。

---

## 主界面与执行过程预览

### 1. 主机添加与多标签连接页
支持输入 `user@host:port` 快速连接、本机 SSH 私钥优先选择、常用主机快捷卡片以及一键批量添加多台主机标签：

![主机添加与多标签连接页](./docs/images/01-browser-connect.png)

### 2. 单机全量配置主界面
连接后自动识别系统、SoC 硬件、包管理器、Init 编排与网络栈，同页勾选用户权限、SSH 免密加固、多镜像源切换及网络 mDNS 配置：

![单机全量配置主界面](./docs/images/02-main-config.png)

### 3. 软件包安装/红框卸载 与 开机脚本编排
支持跨 16 种包管理器同步勾选安装与红色卸载（内置防误删保护），并可预读目标系统现有开机编排、导入本地脚本配置延迟与依赖顺序：

![软件包管理与开机自启编排](./docs/images/03-packages-and-boot.png)

### 4. 执行过程实时终端日志
实时流式输出克隆去重、分区扩容、换源测速、软件包装卸、SSH 独立连接防锁死验证、开机服务注册与网络切换全过程：

![执行过程实时日志](./docs/images/04-execution-live-logs.png)

### 5. 多台异构主机多线程并发执行
支持同时对 Ubuntu / Rocky / openSUSE / OpenWrt 等多台在线主机并发下发配置，独立分配主机名与静态 IP 并导出 CSV 报告：

![多台异构主机多线程并发执行](./docs/images/05-multi-host-batch.png)

---

## 使用方案

### 方案一：单台新装主机 / 开发板快速初始化

1. **连接主机**：输入 `IP`（或 `user@host:port`），使用密码或本地私钥登录目标主机，工具会自动探测当前发行版、网卡、用户与系统状态。
2. **勾选初始化项**：在同一配置页按需勾选需要执行的条目（或直接选择右上角预设模板一键套用）。
3. **预览与执行**：点击「预览命令」确认变更内容（敏感密码自动脱敏），点击「执行当前主机」按安全拓扑顺序下发；如修改了静态 IP，切换将在收尾阶段生效，客户端随后自动尝试重连新 IP。

### 方案二：多台克隆虚拟机 / 批量烧录设备并发配置

1. **批量导入并并发建连**：点击顶部「批量添加主机」，通过 IP 段展开（如 `192.168.1.101-192.168.1.120`）、CSV/文本导入或历史主机多选，一键并发连接所有目标设备。
2. **统一配置通用初始化项**：在任意主机页配置好通用规则（例如：重置 `machine-id` 防撞 IP、重生成 SSH Host Keys、切换国内加速源、安装/清理软件包、配置 mDNS 与时区校时）。
3. **按机差异化并发执行**：点击「多线程并发执行」，选择要同步下发的主机与并发线程数，在列表中可为每台主机分别指定独立的主机名、静态 IP 与网关，点击开始后实时追踪各主机进度并在结束后导出 CSV 结果报告。

### 方案三：本地业务脚本开机自启与编排部署

1. **查看系统现有开机编排**：连接后可在「开机自启脚本部署与启动编排」右侧直接查看预读到的目标系统启动阶段（Target / 运行级）、已启用服务及 `rc.local` 状态。
2. **导入本地脚本**：点击「选择本地脚本文件」，选中 Windows 本机脚本后自动转换 `LF` 换行并写入编辑区。
3. **设置启动时机与顺序**：
   - **开机时机**：选择随系统启动立即执行、依赖就绪后延迟 N 秒执行，或使用开机延迟定时器（如 `systemd .timer`）触发；支持 `Oneshot`（一次性）或 `Daemon`（常驻守护）模式。
   - **启动编排**：从右侧现有服务列表点击「+前置」或「+后置」即可将其加入 `After=` / `Before=` 依赖，或直接设定目标运行级与启动优先级序号（`10~99`）。
4. **部署或卸载**：执行后自动部署到目标端并激活自启（可选部署后立即试跑）；后续也可在右侧对本工具部署的启动项一键卸载。

### 方案四：标准化预设模板团队复用

- 将配置好的一整套初始化勾选方案点击「存为模板」保存，或「导出」为 JSON 文件分发给团队在其他环境「导入」复用（导出与保存时会自动清除密码和私钥口令，避免凭据泄露）。

### 方案五：零系统裸机 / 跨 VLAN 虚拟机引导装机与一体化初始化

1. **生成通用引导盘**：点击顶部「制作装机引导 ISO」，一键合成约 68 MB 轻量版（或约 210 MB 物理机全驱版）BIOS + UEFI 双引导镜像，自动预置本机 SSH 公钥与临时密码（可选离线内嵌目标系统 `.iso`）。
2. **开机自动探测 VLAN 与 mDNS 发现**：将引导 ISO 挂载至虚拟机光驱或写入 U 盘启动后，系统自动并发扫描 `Untagged` 与 `VLAN 1~4094` 的 DHCP 与内外网连通性并配置源策略路由，同时通过内嵌 mDNS（`_linux-init._tcp.local`）及 UDP 广播暴露自己；在主界面或「批量添加主机」点击扫描即可一键批量发现并连接。
3. **加密隧道直挂 ISO 并装机**：连接后顶部自动展开裸机装机面板，可从本机选择 Ubuntu / Debian / Rocky / openEuler / Arch / Alpine 等安装 `.iso`，经内置 SSH 加密隧道（`NBD` + `HTTP Range`）直接挂载至远端 `/dev/nbd0`（零内存上传、零入站端口），选定目标硬盘（已锁定当前引导介质）后一键完成分区、系统写入、GRUB 引导与下方已勾选的初始化项（含 802.1Q VLAN 持久化）。

---

## 支持的配置能力速览

- **账号与权限管理**：创建新用户、修改已有用户密码（含强密码生成）、修改/重命名用户与迁移主目录、安全删除用户（内置当前登录账号与 `root` 保护）、授予/撤销 `sudo`/`wheel`/`doas` 权限。
- **SSH 免密与登录加固**：优先选用本机已有私钥，或勾选一键生成 Ed25519 / RSA 密钥对并部署公钥、写本机 `~/.ssh/config`；独立验证私钥登录成功后可选关闭密码登录及调整 `PermitRootLogin`。
- **多备选软件源切换**：内置清华 (TUNA)、阿里云、中科大 (USTC)、华为云、腾讯云、中科院软件所 (ISCAS)、官方源及私有源 URL，支持远端测速优选与一键还原备份。
- **网络、主机名与 mDNS**：配置网卡静态 IP / DHCP，修改主机名并同步 `/etc/hosts` 与路由器 DHCP Option 12 平滑续租刷新，启用 `avahi-daemon` / `umdns` 广播 `<hostname>.local`（支持本机一键测试解析）。
- **克隆去重与 ARM 优化**：重置 `machine-id`、重生成 SSH Host Keys、清理克隆历史与规则、SD/eMMC 根分区扩容、`journald` 体积限制及 CPU 调频策略设置。
- **软件包安装与卸载**：同时支持按清单勾选或自定义添加安装包，在列表最后一列通过红色卸载框批量移除冗余/冲突预装包（内置核心系统包防误删拦截），可选是否同步清理配置与孤儿依赖。
- **系统基线设置**：时区与 NTP 校时、防火墙（放行端口或关闭）、SELinux 模式、Swap 创建或关闭、文件句柄优化、TCP BBR、IPv4 转发、禁用休眠挂起、自定义后置脚本。
- **开机脚本与启动编排**：预读目标系统编排、上传本地启动脚本、设置启动延迟时机与前后依赖顺序。
- **可视化防火墙管理**：连接后自动读取 `ufw`、`firewalld`、`nftables`、`iptables`、`SuSEfirewall2`、`OpenWrt fw4` 现有规则与实时监听端口，支持增删改规则、切换默认策略及 SSH 端口防锁死保护。
- **数据盘分区、格式化与挂载持久化**：可视化展示块设备拓扑与 `/etc/fstab`，支持 GPT/MBR 分区、常见文件系统格式化及 `UUID + nofail` 自动挂载（内置 5 层系统盘溯源硬锁与 `mount -a` 失败自动回滚）。
- **Minimal Live 引导盘与 SSH 加密隧道裸机装机**：支持一键合成 BIOS+UEFI 双引导精简 ISO，开机自动扫描 `VLAN 1~4094` DHCP 并内嵌 mDNS 批量发现；支持经 SSH 加密隧道直挂本机 `.iso` 执行 SquashFS 直写 + `chroot` 全量初始化（含 802.1Q VLAN 持久化）或 Kickstart/Preseed + `kexec` 热引导装机。

---

## 支持的操作系统与管理组件范围

全面兼容 **2008 年以来**主流与独立 Linux 发行版及其不同历史版本的管理组件：

| 类别 | 覆盖范围 |
| :--- | :--- |
| **发行版家族** | Ubuntu (8.04–24.04) / Debian (5–13) / Raspberry Pi OS / Armbian / Mint / Pop!_OS / Kali / Deepin / Devuan；RHEL / CentOS (6–Stream 9+) / Rocky / AlmaLinux / Fedora / Oracle Linux / openEuler / Anolis / Alibaba Cloud Linux / OpenCloudOS / Mageia / Photon OS；SUSE / openSUSE (Leap / Tumbleweed / MicroOS / SLES 11–15)；Arch / ArchARM / Manjaro / Artix / EndeavourOS；Alpine / postmarketOS；Gentoo / Funtoo；Void Linux；Slackware / Salix；Solus；NixOS；Clear Linux；OpenWrt / ImmortalWrt；Buildroot / Yocto |
| **软件包管理器 (16 种)** | `apt` (`sources.list` & DEB822 `.sources`), `dnf`, `yum`, `tdnf`, `zypper`, `pacman`, `apk`, `xbps`, `emerge`, `opkg`, `urpmi`, `eopkg`, `swupd`, `slackpkg`, `slapt-get`, `nix-env` |
| **网络/IP 管理组件 (13 种)** | `Netplan` (兼容 `gateway4` 与 `routes`), `NetworkManager (nmcli)`, `wicked`, `systemd-networkd`, `ifupdown` (`interfaces` & BusyBox 内联), `dhcpcd`, `ifcfg`, `netifrc`, `netctl`, `rc.inet1.conf`, `ConnMan`, `OpenWrt UCI` |
| **Init 与开机编排 (9 种)** | `systemd` (`.service` & `.timer`), `OpenRC`, `OpenWrt Procd`, `Runit`, `Dinit`, `Upstart`, `Slackware BSD rc`, `s6`, `SysVinit / BusyBox` |
| **其他核心组件** | SSH：`OpenSSH` (`sshd_config.d` / `ssh.socket` / 传统配置)、`Dropbear`；时间同步：`chrony`、`systemd-timesyncd`、`sysntpd`、`ntpd`/`openntpd`；防火墙：`ufw`、`firewalld`、`nftables`、`iptables`、`SuSEfirewall2`、`fw4/uci` |

---

## 快速开始

### 直接下载单文件版（推荐）

- Windows 10 / 11 (x64) 用户可直接前往 [GitHub Releases](https://github.com/yike-citing/linux-init-helper/releases) 下载独立单文件绿色版 `.exe`（或 U 盘便携压缩包），双击即可运行，无需安装 Node.js 或 Rust 环境，也不依赖外部 DLL。
- **U 盘便携模式**：在 `.exe` 同级目录下新建一个名为 `data` 的文件夹（或直接解压 Release 中的 `*-udisk-portable.zip`），保存的历史主机与自定义模板将自动存放在 `data/` 中随身携带，不在他人电脑 C 盘或系统凭据管理器留下任何记录。

### 源码环境要求

- Windows 10 / 11 (x64)
- Node.js >= 20 & pnpm >= 9
- Rust stable toolchain (MSVC `x86_64-pc-windows-msvc`) & Visual Studio Build Tools（勾选 C++ 桌面开发）

### 本地运行与单 EXE 打包

```powershell
# 安装前端依赖
pnpm install

# 启动桌面端开发模式（自动探测本机 MSVC 编译环境）
.\run-dev.bat

# 一键打包纯净单文件绿色版 EXE（输出至 release\linux初始化助手.exe）
.\build-release.bat
# 或使用 pnpm 脚本：
pnpm run build:exe
```

---

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPL-3.0)](./LICENSE) 协议开源。
