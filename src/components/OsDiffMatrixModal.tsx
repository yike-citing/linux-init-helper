import React from "react";
import { Alert, Descriptions, Modal, Table, Tag, Typography } from "antd";
import type { HostProbeInfo } from "../types";

interface Props {
  open: boolean;
  probe: HostProbeInfo;
  onClose: () => void;
}

interface DiffRow {
  domain: string;
  debUbuntu: string;
  rhelLineage: string;
  suseLineage: string;
  archLineage: string;
  alpineVoidGentoo: string;
  slackSolusNixEmbed: string;
}

const MATRIX_DATA: DiffRow[] = [
  {
    domain: "1. 代表发行版 (2008 至今全家族)",
    debUbuntu:
      "Ubuntu (8.04~24.04), Debian (5~13), RPi OS, Armbian, Mint, Pop!_OS, Kali, Deepin, Proxmox, Devuan",
    rhelLineage:
      "RHEL/CentOS (6/7/8/Stream9+), Rocky, Alma, Fedora, Oracle, openEuler, Anolis, Alibaba, Mageia, Photon",
    suseLineage:
      "openSUSE Leap 15.x / Tumbleweed / MicroOS, SLES / SLED (11/12/15)",
    archLineage:
      "Arch Linux, ArchARM, Manjaro, EndeavourOS, Artix (OpenRC/Runit/Dinit/s6), Garuda, SteamOS",
    alpineVoidGentoo:
      "Alpine Linux, postmarketOS, Void Linux (glibc/musl), Gentoo, Funtoo, Calculate",
    slackSolusNixEmbed:
      "Slackware (13~15), Salix, Solus, Clear Linux, NixOS, Chimera (dinit), OpenWrt, Buildroot/Yocto",
  },
  {
    domain: "2. 包管理器 (16 种)",
    debUbuntu: "apt / apt-get + dpkg (24.04/Deb12 引入 DEB822 .sources)",
    rhelLineage: "yum (CentOS6/7), dnf (8+/Fedora), tdnf (Photon), urpmi (Mageia)",
    suseLineage: "zypper + rpm (MicroOS 含 transactional-update)",
    archLineage: "pacman (-Sy --needed / -Rns)",
    alpineVoidGentoo: "Alpine: apk；Void: xbps-install/xbps-remove；Gentoo: emerge",
    slackSolusNixEmbed:
      "Slackware: slackpkg/slapt-get；Solus: eopkg；Clear: swupd；NixOS: nix-env；OpenWrt: opkg",
  },
  {
    domain: "3. IP 与网络组件 (13 种)",
    debUbuntu:
      "Ub14/16: interfaces；Ub18: Netplan(gateway4)；Ub20+: Netplan(routes)；RPi11: dhcpcd；Deb12+: nmcli；无Netplan/NM: systemd-networkd",
    rhelLineage: "CentOS6/7: ifcfg-* + network；CentOS7+/Rocky/openEuler: nmcli",
    suseLineage:
      "SLES11/12/15 Server & Leap: wicked (ifcfg-* + ifroute-*)；Micro/Desktop: nmcli",
    archLineage: "nmcli / systemd-networkd / netctl (/etc/netctl/*)",
    alpineVoidGentoo:
      "Alpine: /etc/network/interfaces 内联；Void: dhcpcd/NetworkManager；Gentoo: netifrc (/etc/conf.d/net)",
    slackSolusNixEmbed:
      "Slackware: /etc/rc.d/rc.inet1.conf；OpenWrt: uci；嵌入式: ConnMan / networkd / interfaces",
  },
  {
    domain: "4. Init 与开机编排 (9 种)",
    debUbuntu:
      "Ub14: Upstart；Ub16+/Deb8+: systemd (.service/.timer)；Devuan/antiX: SysVinit/OpenRC",
    rhelLineage: "CentOS 6: SysVinit (chkconfig)；CentOS 7+/Fedora/Euler: systemd",
    suseLineage: "SLES 11: SysVinit；SLES 12+/Leap: systemd",
    archLineage: "Arch/Manjaro: systemd；Artix: OpenRC / Runit / Dinit / s6",
    alpineVoidGentoo:
      "Alpine: OpenRC (rc-update)；Void: Runit (/etc/sv -> /var/service)；Gentoo: OpenRC/systemd",
    slackSolusNixEmbed:
      "Slackware: BSD rc (/etc/rc.d/rc.*)；Chimera: dinit；OpenWrt: Procd；Buildroot: /etc/init.d/S*",
  },
  {
    domain: "5. 软件源与老旧归档",
    debUbuntu:
      "ARM64 Ubuntu 自动切 ubuntu-ports；EOL 切 old-releases / debian-archive；Kali/Deepin/RPi/Armbian 独立适配",
    rhelLineage:
      "CentOS 6/7/8 EOL 自动切 centos-vault；Stream/Rocky/Alma/Euler/Anolis/Oracle/Alinux 精准匹配 repo",
    suseLineage: "openSUSE 改写 /etc/zypp/repos.d/*.repo；SLES 保留 SCC 订阅源",
    archLineage:
      "x86 切 archlinux；ARM 切 archlinuxarm；Manjaro 切 manjaro/stable",
    alpineVoidGentoo:
      "Alpine: /etc/apk/repositories；Void: /etc/xbps.d/*；Gentoo: /etc/portage/make.conf",
    slackSolusNixEmbed:
      "Slackware: /etc/slackpkg/mirrors；Clear: swupd mirror；OpenWrt: distfeeds.conf",
  },
  {
    domain: "6. SSH、提权与防火墙",
    debUbuntu: "OpenSSH (22.10+ ssh.socket + KbdInteractive), ufw/nftables, sudo",
    rhelLineage:
      "OpenSSH (CentOS7 ChallengeResponse), firewalld/iptables, SELinux, wheel",
    suseLineage:
      "OpenSSH, SuSEfirewall2 (SLES11/12) -> firewalld (15+), sudoers 注入 !targetpw",
    archLineage: "OpenSSH, nftables/iptables, wheel sudo",
    alpineVoidGentoo:
      "Alpine: doas (/etc/doas.d) + shadow 补齐 + nftables；Void/Gentoo: OpenSSH + sudo",
    slackSolusNixEmbed: "OpenWrt: Dropbear + uci fw4；嵌入式: Dropbear (-s) / OpenSSH",
  },
];

export const OsDiffMatrixModal: React.FC<Props> = ({ open, probe, onClose }) => {
  const columns = [
    {
      title: "配置域",
      dataIndex: "domain",
      width: 140,
      fixed: "left" as const,
      render: (t: string) => <Typography.Text strong>{t}</Typography.Text>,
    },
    {
      title: "Debian / Ubuntu 系",
      dataIndex: "debUbuntu",
      width: 215,
    },
    {
      title: "RHEL / Fedora / 国产系",
      dataIndex: "rhelLineage",
      width: 215,
    },
    {
      title: "SUSE / openSUSE",
      dataIndex: "suseLineage",
      width: 195,
    },
    {
      title: "Arch / Manjaro / Artix",
      dataIndex: "archLineage",
      width: 195,
    },
    {
      title: "Alpine / Void / Gentoo",
      dataIndex: "alpineVoidGentoo",
      width: 210,
    },
    {
      title: "Slackware / Solus / Nix / 嵌入式",
      dataIndex: "slackSolusNixEmbed",
      width: 215,
    },
  ];

  return (
    <Modal
      title="2008 至今全 LinuxTimeline 发行版分支与功能管理组件对照"
      open={open}
      onCancel={onClose}
      footer={null}
      width={1280}
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message="已参照 FabioLolix/LinuxTimeline（2008 至今演进树）扩展支持 14 个发行版家族、16 种包管理器、13 种网络管理后端及 9 种 Init 启动编排系统。"
      />

      <Descriptions
        bordered
        size="small"
        column={3}
        style={{ marginBottom: 14 }}
        title="当前主机实测接管组件链"
      >
        <Descriptions.Item label="系统与家族">
          {probe.os_pretty_name} ({probe.arch}) <Tag>{probe.distro_family}</Tag>
        </Descriptions.Item>
        <Descriptions.Item label="Init 与开机编排">
          <Tag color="blue">{probe.init_system || "systemd"}</Tag>
          <span style={{ fontSize: 12 }}>{probe.boot_info?.default_target}</span>
        </Descriptions.Item>
        <Descriptions.Item label="IP / 网络管理器">
          <Tag color="purple">{probe.network_manager.toUpperCase()}</Tag>
          {probe.netplan_renderer && <Tag>renderer: {probe.netplan_renderer}</Tag>}
          {probe.resolved_active && <Tag color="geekblue">systemd-resolved</Tag>}
        </Descriptions.Item>
        <Descriptions.Item label="包管理与已装数">
          <Tag color="cyan">{probe.pkg_manager || "apt"}</Tag>
          {probe.installed_pkg_count ? (
            <Tag>已装约 {probe.installed_pkg_count} 包</Tag>
          ) : null}
          {probe.distro_family === "debian" && (
            <Tag>{probe.apt_deb822 ? "DEB822 (.sources)" : "sources.list"}</Tag>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="SSH 服务端">
          <Tag color={probe.ssh_server === "dropbear" ? "gold" : "blue"}>
            {probe.ssh_server || "openssh"}
          </Tag>
          {probe.sshd_has_include_dir && <Tag>sshd_config.d</Tag>}
        </Descriptions.Item>
        <Descriptions.Item label="时间 / 防火墙 / 提权">
          <Tag>{probe.time_sync_svc || "auto"}</Tag>
          <Tag>{probe.firewall_type}</Tag>
          <Tag>{probe.privilege_tool || (probe.is_root ? "root" : "sudo")}</Tag>
        </Descriptions.Item>
      </Descriptions>

      <Table
        size="small"
        bordered
        pagination={false}
        scroll={{ x: 1380, y: 390 }}
        rowKey="domain"
        columns={columns}
        dataSource={MATRIX_DATA}
      />
    </Modal>
  );
};
