# linux初始化助手 (linux-init-helper)

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)

面向**新安装**或**克隆/镜像烧录部署**（VMware / PVE 虚拟机克隆、树莓派 / 香橙派 / 瑞芯微 / Jetson / Armbian / OpenWrt 开发板等）的远端 Linux 与 ARM SoC 主机可视化批量初始化配置桌面应用（第一阶段：Windows 桌面端）。

基于 **Tauri v2 + Rust (`russh`) + React 19 + TypeScript + Ant Design 5** 构建。

---

## 核心界面架构：浏览器式多标签 + 单页 8 大聚类配置

- **浏览器式多标签页连接管理**：
  - 顶部 Chrome/Edge 风格标签栏，支持通过 `+` 新增空白连接页，或一键 **「批量添加主机」**（IP 网段展开、CSV/文本批量导入、历史主机勾选），多线程并发探测与隔离日志流。
  - 空白新标签页顶部提供类浏览器搜索/地址栏（智能识别 `user@host:port`），下方直接展示连接认证参数及常用主机快捷卡片（支持 Windows Credential Manager 安全凭据存取）。
- **单页全量聚类配置**：
  - 连接成功即在同一页面双列平铺 8 大功能聚类容器，通过复选框、下拉选项和输入框灵活组合勾选，支持「预设模板保存/导入/导出」「Dry-Run 命令预览」「当前主机执行」及「多标签页多线程并发执行（独立保护每台主机的静态 IP 与主机名，防止批处理覆盖冲突）」。

---

## 8 大配置模块详解

1. **账号、密码与权限管理**
   - 创建用户、强密码随机生成与修改密码、用户重命名/迁移主目录/改 Shell、安全删除用户（内置防删 `root` 与当前活跃 SSH 账号保护）、授予/撤销 `sudo`/`wheel`/`doas` 权限（自动写入 `Defaults:<user> !targetpw` 兼容 openSUSE/SLES）。
2. **SSH 私钥免密与登录加固（防锁死）**
   - **本地私钥优先**：自动扫描 `~/.ssh/` 私钥并离线推导公钥部署，修复 `700/600` 权限及 SELinux `restorecon` 上下文；支持勾选**「一键生成全新 Ed25519 / RSA 密钥对并配置免密登录」**与自动写入本机 `~/.ssh/config`。
   - **强制防锁死机制**：开启关闭密码登录前强制使用私钥建立一条**独立新 SSH 连接**自检通过后，才修改 `sshd_config` / `sshd_config.d`（自动通过 `sshd -T` 探测区分新旧版 `KbdInteractiveAuthentication` 与 `ChallengeResponseAuthentication`，兼容 Ubuntu 22.10+/24.04 `ssh.socket` 与嵌入式 Dropbear）。
3. **软件源一键切换（多备选源 + 远端测速 + 备份还原）**
   - 内置 **清华 (TUNA)、阿里云、中科大 (USTC)、华为云、腾讯云、中科院软件所 (ISCAS)、官方上游源及自定义私有源 URL**。
   - 支持从远端主机实测各镜像站 HTTP/ICMP 延迟并自动选中最快节点；支持一键备份还原。
4. **网络 IP、主机名与 mDNS (`.local`)**
   - 支持 13 种网络/IP 管理栈；切换静态 IP 前强制校验掩码前缀与网段网关合法性，并固定排在编排收尾阶段异步切换，客户端自动尝试跳转新 IP 重连。
   - 修改主机名同步更新 `/etc/hosts` 与 CentOS 6 `/etc/sysconfig/network`；安装启用 `avahi-daemon` / OpenWrt `umdns`（检测到 `systemd-resolved` 自动关闭其 `MulticastDNS` 冲突），放行 `5353/udp` 并支持 Windows 本机一键测试 `<hostname>.local` 解析。
5. **克隆部署去重与 ARM SoC 专项优化**
   - 重置 `/etc/machine-id` & `dbus machine-id`（解决克隆机 DHCP 撞 IP）、重新生成 OpenSSH / Dropbear Host Keys、清理克隆残留规则与历史、**SD/eMMC/磁盘根分区自动扩容**（`raspi-config` / `growpart` / `parted` + `resize2fs`/`xfs_growfs`）、限制 `systemd-journald` 上限 64MB 保护闪存寿命、设置 ARM CPU 调频策略（`performance` / `schedutil` / `ondemand` + udev 持久化）。
6. **系统基础环境与安全策略**
   - 时区设置与多后端 NTP 校时（滞后时钟先用 HTTP Date 头校准年份再走 HTTPS 源）、防火墙（`ufw` / `firewalld` / `nftables` / `iptables` / `SuSEfirewall2` / OpenWrt `uci`）放行或关闭、SELinux 模式设置、Swap 文件创建/关闭、`ulimit nofile=65535`、TCP BBR、IPv4 转发、禁用休眠/合盖挂起、自定义后置 Shell 脚本。
7. **软件包管理（安装 + 最后一列红框勾选卸载）**
   - 支持跨 **16 种包管理器**自动包名映射（如 `dnsutils` 自动适配为 `bind-utils` / `bind` / `bind-tools` / `bind-dig`），列表最后一列提供独立的**红色卸载选中框**（与安装互斥）及 `purge / autoremove` 选项；内置核心依赖包防误删安全护栏（拦截误卸载 SSH、Init、Bash、包管理器与底层网络组件）。
8. **开机自启脚本部署与启动编排（预读系统开机编排）**
   - 连接探针自动预读目标系统当前的开机阶段（Targets/运行级）、已启用系统服务、`rc.local` / `local.d` 状态；支持挑选本地脚本（自动去 BOM 与 `CRLF -> LF` 转换并补全 Shebang）。
   - 支持配置**开机时机**（随编排立即执行、依赖就绪后延迟 `N` 秒、或生成 `systemd .timer OnBootSec` / 后台异步延迟）、**Oneshot / Daemon** 运行模式、**目标阶段 / S 序号（10~99）**与 **`After=` / `Before=`** 依赖关系，并支持一键卸载已部署启动项。

---

## 全发行版谱系适配（参考 `FabioLolix/LinuxTimeline` 2008 至今）

| 维度 | 覆盖范围 |
| :--- | :--- |
| **14 大发行版家族** | Debian / Ubuntu（含 8.04~24.04、Mint、Pop!_OS、Zorin、Kali、Deepin、RPi OS、Armbian、Devuan）、RHEL / Fedora（CentOS 6/7/8/Stream9+、Rocky、AlmaLinux、Oracle Linux、openEuler、Anolis、Alinux、OpenCloudOS、Mageia、Photon OS）、SUSE / openSUSE（Leap / Tumbleweed / MicroOS / SLES）、Arch（Arch / ArchARM / Manjaro / Artix / EndeavourOS）、Alpine / postmarketOS、Gentoo / Funtoo、Void Linux、Slackware / Salix、Solus、NixOS、Clear Linux、OpenWrt / ImmortalWrt、Embedded（Buildroot / Yocto / TinyCore） |
| **16 种包管理器** | `apt` (legacy + DEB822 `.sources`), `dnf`, `yum`, `tdnf`, `zypper`, `pacman`, `apk`, `xbps`, `emerge`, `opkg`, `urpmi`, `eopkg`, `swupd`, `slackpkg`, `slapt-get`, `nix-env` |
| **13 种网络管理栈** | `Netplan` (兼容 18.04 `gateway4` 与 20.04+ `routes`), `NetworkManager (nmcli)`, `wicked`, `systemd-networkd`, `ifupdown (interfaces / BusyBox inline)`, `dhcpcd`, `ifcfg`, `netifrc`, `netctl`, `rc.inet1.conf`, `ConnMan`, `OpenWrt UCI` |
| **9 种 Init 启动编排** | `systemd` (`.service`/`.timer`), `OpenRC`, `OpenWrt Procd`, `Runit`, `Dinit`, `Upstart`, `Slackware BSD rc`, `s6`, `SysVinit / BusyBox S<NN>` |

---

## 安全设计说明

- 本工具所有远端提权凭证通过 SSH stdin 隔离通道传入，不落盘远端临时明文文件，也不在命令回显/日志中暴露；Dry-Run 命令预览对密码自动脱敏为 `********`。
- 已保存主机密码与 `sudo` 密码仅在用户主动勾选「记住密码」时通过 Windows 系统凭据管理器（`keyring`）加密保存，不写入工程目录或配置文件。
- 关键配置修改（软件源、`sshd_config`、`Netplan`、`interfaces`、`/etc/hosts` 等）均自动生成 `.initbackup.orig` 初始备份与语法预检自动回滚。

---

## 开发与构建指南

### 环境要求

- Windows 10 / 11 (x64)
- Node.js >= 20 & pnpm >= 9
- Rust stable toolchain (MSVC `x86_64-pc-windows-msvc`) & Visual Studio Build Tools (C++ Desktop workload)

### 本地开发与打包

```powershell
# 1. 安装前端依赖
pnpm install

# 2. 启动桌面端开发模式（根目录 bat 会自动通过 vswhere 探测并加载 MSVC 环境）
.\run-dev.bat

# 3. 运行前端构建与 Rust 单元测试
pnpm run build
cargo test --manifest-path src-tauri\Cargo.toml

# 4. 打包 Windows 独立可执行文件 (输出至 src-tauri\target\release\linux-init-tool.exe)
.\build-release.bat
```

---

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPL-3.0)](./LICENSE) 协议开源。
