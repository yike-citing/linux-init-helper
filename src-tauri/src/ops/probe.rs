use crate::models::{
    BootOrchestrationProbe, BootUnitItem, DistroFamily, HostProbeInfo, NetworkManagerKind, NicInfo,
    SystemUserInfo,
};
use crate::ssh::ActiveSshSession;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};

const PROBE_SCRIPT: &str = r#"
export LANG=C LC_ALL=C
echo "===SECTION:OS==="
if [ -f /etc/os-release ]; then
  cat /etc/os-release
elif [ -f /etc/openwrt_release ]; then
  cat /etc/openwrt_release
elif [ -f /etc/lsb-release ]; then
  cat /etc/lsb-release
elif [ -f /etc/SuSE-release ]; then
  echo "ID=suse"
  echo "PRETTY_NAME=$(head -n1 /etc/SuSE-release)"
  echo "VERSION_ID=$(grep -m1 '^VERSION' /etc/SuSE-release | awk '{print $3}')"
elif [ -f /etc/redhat-release ] || [ -f /etc/centos-release ] || [ -f /etc/system-release ]; then
  RF=$(ls /etc/centos-release /etc/redhat-release /etc/system-release 2>/dev/null | head -n1)
  R_LINE=$(cat "$RF" 2>/dev/null)
  R_VER=$(echo "$R_LINE" | grep -oE '[0-9]+(\.[0-9]+)?' | head -n1)
  R_ID="rhel"
  echo "$R_LINE" | grep -qi centos && R_ID="centos"
  echo "$R_LINE" | grep -qi fedora && R_ID="fedora"
  echo "ID=$R_ID"
  echo "PRETTY_NAME=$R_LINE"
  echo "VERSION_ID=$R_VER"
elif [ -f /etc/slackware-version ]; then
  SL_LINE=$(cat /etc/slackware-version)
  echo "ID=slackware"
  echo "PRETTY_NAME=$SL_LINE"
  echo "VERSION_ID=$(echo "$SL_LINE" | grep -oE '[0-9]+(\.[0-9]+)?' | head -n1)"
elif [ -f /etc/gentoo-release ]; then
  echo "ID=gentoo"
  echo "PRETTY_NAME=$(cat /etc/gentoo-release)"
elif [ -f /etc/arch-release ]; then
  echo "ID=arch"
  echo "PRETTY_NAME=Arch Linux"
elif [ -f /etc/NIXOS ]; then
  echo "ID=nixos"
  echo "PRETTY_NAME=NixOS"
elif [ -f /etc/debian_version ]; then
  echo "ID=debian"
  echo "PRETTY_NAME=Debian GNU/Linux $(cat /etc/debian_version)"
  echo "VERSION_ID=$(cat /etc/debian_version)"
fi
echo "===SECTION:EXTRA_OS==="
[ -f /etc/armbian-release ] && echo "IS_ARMBIAN=1" || echo "IS_ARMBIAN=0"
if [ -f /etc/rpi-issue ] || [ -f /etc/apt/sources.list.d/raspi.list ] || [ -f /etc/apt/sources.list.d/raspi.sources ]; then
  echo "IS_RASPBIAN=1"
else
  echo "IS_RASPBIAN=0"
fi
echo "===SECTION:SOC_ENV==="
DT_MODEL=$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || tr -d '\0' < /sys/firmware/devicetree/base/model 2>/dev/null || true)
DT_COMPAT=$(tr '\0' ' ' < /proc/device-tree/compatible 2>/dev/null || tr '\0' ' ' < /sys/firmware/devicetree/base/compatible 2>/dev/null || true)
if [ -z "$DT_MODEL" ] && [ -f /etc/armbian-release ]; then
  DT_MODEL=$(grep -m1 '^BOARD_NAME=' /etc/armbian-release 2>/dev/null | cut -d= -f2- | tr -d '"' || true)
fi
CPU_HW=$(grep -m1 -E '^(Hardware|model name)\s*:' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^[ \t]*//' || true)
echo "DT_MODEL=$DT_MODEL"
echo "DT_COMPAT=$DT_COMPAT"
echo "CPU_HW=$CPU_HW"
if [ -f /etc/nv_tegra_release ] || echo "$DT_MODEL $DT_COMPAT" | grep -qiE 'jetson|nvidia,tegra'; then
  echo "IS_JETSON=1"
else
  echo "IS_JETSON=0"
fi
if [ -f /etc/openwrt_release ] || ( [ -f /etc/config/system ] && command -v uci >/dev/null 2>&1 ); then
  echo "IS_OPENWRT=1"
else
  echo "IS_OPENWRT=0"
fi
TEMP_RAW=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || true)
echo "SOC_TEMP_RAW=$TEMP_RAW"
if [ -f /etc/NIXOS ] && command -v nix-env >/dev/null 2>&1; then PKG_MGR=nix
elif command -v zypper >/dev/null 2>&1; then PKG_MGR=zypper
elif command -v pacman >/dev/null 2>&1; then PKG_MGR=pacman
elif command -v xbps-install >/dev/null 2>&1; then PKG_MGR=xbps
elif command -v emerge >/dev/null 2>&1; then PKG_MGR=emerge
elif command -v apk >/dev/null 2>&1; then PKG_MGR=apk
elif command -v eopkg >/dev/null 2>&1; then PKG_MGR=eopkg
elif command -v swupd >/dev/null 2>&1; then PKG_MGR=swupd
elif command -v apt-get >/dev/null 2>&1; then PKG_MGR=apt
elif command -v dnf >/dev/null 2>&1; then PKG_MGR=dnf
elif command -v tdnf >/dev/null 2>&1; then PKG_MGR=tdnf
elif command -v yum >/dev/null 2>&1; then PKG_MGR=yum
elif command -v urpmi >/dev/null 2>&1; then PKG_MGR=urpmi
elif command -v slapt-get >/dev/null 2>&1; then PKG_MGR=slapt-get
elif command -v slackpkg >/dev/null 2>&1; then PKG_MGR=slackpkg
elif command -v opkg >/dev/null 2>&1; then PKG_MGR=opkg
else PKG_MGR=none
fi
echo "PKG_MGR=$PKG_MGR"
if [ -d /run/systemd/system ]; then INIT_SYS=systemd
elif [ -f /sbin/procd ]; then INIT_SYS=procd
elif [ -S /run/dinit ] || (command -v dinitctl >/dev/null 2>&1 && [ -d /etc/dinit.d ]); then INIT_SYS=dinit
elif [ -d /run/runit ] || command -v runsvdir >/dev/null 2>&1 || [ -d /etc/runit/runsvdir ]; then INIT_SYS=runit
elif [ -d /run/openrc ] || command -v rc-service >/dev/null 2>&1; then INIT_SYS=openrc
elif [ -d /run/s6 ] || command -v s6-rc >/dev/null 2>&1; then INIT_SYS=s6
elif [ -f /etc/slackware-version ] && [ -d /etc/rc.d ]; then INIT_SYS=bsd_rc
elif /sbin/init --version 2>/dev/null | grep -qi upstart || ( [ -d /etc/init ] && command -v initctl >/dev/null 2>&1 ); then INIT_SYS=upstart
elif [ -d /etc/init.d ]; then INIT_SYS=sysvinit
else INIT_SYS=unknown
fi
echo "INIT_SYS=$INIT_SYS"
if command -v sshd >/dev/null 2>&1; then SSH_SRV=openssh
elif command -v dropbear >/dev/null 2>&1; then SSH_SRV=dropbear
else SSH_SRV=unknown
fi
echo "SSH_SRV=$SSH_SRV"
SH_TARGET=$(readlink -f /bin/sh 2>/dev/null || echo "")
if ! command -v useradd >/dev/null 2>&1 || echo "$SH_TARGET" | grep -qi busybox; then
  echo "IS_BUSYBOX=1"
else
  echo "IS_BUSYBOX=0"
fi
ROOT_MNT_LINE=$(awk '$2 == "/" {print $1 "|" $3 "|" $4; exit}' /proc/mounts 2>/dev/null || true)
echo "ROOT_MNT_LINE=$ROOT_MNT_LINE"
if command -v chronyc >/dev/null 2>&1 || [ -f /etc/chrony.conf ] || [ -f /etc/chrony/chrony.conf ]; then
  TIME_SYNC_SVC=chrony
elif [ "$INIT_SYS" = "systemd" ] && (systemctl is-active systemd-timesyncd >/dev/null 2>&1 || [ -f /lib/systemd/systemd-timesyncd ] || [ -f /usr/lib/systemd/systemd-timesyncd ]); then
  TIME_SYNC_SVC=systemd-timesyncd
elif [ -x /etc/init.d/sysntpd ]; then
  TIME_SYNC_SVC=sysntpd
elif command -v ntpd >/dev/null 2>&1; then
  TIME_SYNC_SVC=ntpd
else
  TIME_SYNC_SVC=none
fi
echo "TIME_SYNC_SVC=$TIME_SYNC_SVC"
if command -v sudo >/dev/null 2>&1; then
  PRIV_TOOL=sudo
elif command -v doas >/dev/null 2>&1; then
  PRIV_TOOL=doas
elif command -v su >/dev/null 2>&1; then
  PRIV_TOOL=su
else
  PRIV_TOOL=root
fi
echo "PRIV_TOOL=$PRIV_TOOL"

echo "===SECTION:BASIC==="
echo "ARCH=$(uname -m)"
echo "KERNEL=$(uname -r)"
echo "HOSTNAME=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || echo localhost)"
echo "MACHINE_ID=$(cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || echo unknown)"
TZ_VAL=$(timedatectl show -p Timezone --value 2>/dev/null || true)
if [ -z "$TZ_VAL" ] && [ -f /etc/timezone ]; then TZ_VAL=$(cat /etc/timezone 2>/dev/null || true); fi
if [ -z "$TZ_VAL" ] && [ -L /etc/localtime ]; then TZ_VAL=$(readlink /etc/localtime | sed 's|.*/zoneinfo/||'); fi
if [ -z "$TZ_VAL" ] && command -v uci >/dev/null 2>&1; then TZ_VAL=$(uci -q get system.@system[0].zonename 2>/dev/null || true); fi
echo "TIMEZONE=${TZ_VAL:-UTC}"
echo "SYSTIME=$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || date)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime)"
free -m 2>/dev/null | awk '/^Mem:/ {printf "MEM=%sMB / %sMB\n", $3, $2} /^Swap:/ {printf "SWAP_MB=%s\n", $2}'
echo "PRODUCT_SERIAL=$(cat /sys/class/dmi/id/product_serial 2>/dev/null | tr -d '\r\n' || true)"
echo "SYSTEM_UUID=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null | tr -d '\r\n' || true)"
DMI_VENDOR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null | tr -d '\r\n' || true)
DMI_PROD=$(cat /sys/class/dmi/id/product_name 2>/dev/null | tr -d '\r\n' || true)
echo "HW_MODEL=$(printf '%s %s' "$DMI_VENDOR" "$DMI_PROD" | sed 's/^ *//;s/ *$//')"
if [ -d /sys/firmware/efi ]; then echo "BOOT_MODE=UEFI"; else echo "BOOT_MODE=BIOS"; fi
DEF_IF_SPD=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true)
if [ -n "$DEF_IF_SPD" ] && [ -r "/sys/class/net/${DEF_IF_SPD}/speed" ]; then
  echo "PRIMARY_NIC_SPEED=$(cat "/sys/class/net/${DEF_IF_SPD}/speed" 2>/dev/null || true)"
fi

echo "===SECTION:NETMGR==="
NM_ACTIVE=inactive
if command -v systemctl >/dev/null 2>&1 && [ "$INIT_SYS" = "systemd" ]; then
  NM_ACTIVE=$(systemctl is-active NetworkManager 2>/dev/null || echo inactive)
elif command -v rc-service >/dev/null 2>&1; then
  rc-service NetworkManager status >/dev/null 2>&1 && NM_ACTIVE=active || NM_ACTIVE=inactive
elif pgrep -x NetworkManager >/dev/null 2>&1; then
  NM_ACTIVE=active
fi
SDN_ACTIVE=$(systemctl is-active systemd-networkd 2>/dev/null || echo inactive)
RESOLVED_ACTIVE=$(systemctl is-active systemd-resolved 2>/dev/null || echo inactive)
DHCPCD_ACTIVE=inactive
if command -v systemctl >/dev/null 2>&1 && [ "$INIT_SYS" = "systemd" ]; then
  DHCPCD_ACTIVE=$(systemctl is-active dhcpcd 2>/dev/null || echo inactive)
elif command -v rc-service >/dev/null 2>&1; then
  rc-service dhcpcd status >/dev/null 2>&1 && DHCPCD_ACTIVE=active || DHCPCD_ACTIVE=inactive
elif pgrep -x dhcpcd >/dev/null 2>&1; then
  DHCPCD_ACTIVE=active
fi
HAS_NETPLAN=0
NETPLAN_RENDERER=""
NETPLAN_HAS_IFACES=0
if command -v netplan >/dev/null 2>&1 && ls /etc/netplan/*.yaml >/dev/null 2>&1; then
  HAS_NETPLAN=1
  NETPLAN_RENDERER=$(grep -h -E '^\s*renderer:' /etc/netplan/*.yaml 2>/dev/null | head -n1 | awk -F: '{print $2}' | tr -d ' "' || true)
  if grep -Eq '^\s*(ethernets|vlans|bonds|bridges|wifis):' /etc/netplan/*.yaml 2>/dev/null; then
    NETPLAN_HAS_IFACES=1
  fi
fi
NM_MANAGED_COUNT=0
if [ "$NM_ACTIVE" = "active" ] && command -v nmcli >/dev/null 2>&1; then
  NM_MANAGED_COUNT=$(nmcli -t -f TYPE,STATE dev 2>/dev/null | grep -E '^(ethernet|wifi):connected' | wc -l)
fi
echo "NM_ACTIVE=$NM_ACTIVE"
echo "NM_MANAGED_COUNT=$NM_MANAGED_COUNT"
echo "SDN_ACTIVE=$SDN_ACTIVE"
echo "RESOLVED_ACTIVE=$RESOLVED_ACTIVE"
echo "HAS_NETPLAN=$HAS_NETPLAN"
echo "NETPLAN_RENDERER=$NETPLAN_RENDERER"
echo "NETPLAN_HAS_IFACES=$NETPLAN_HAS_IFACES"
echo "DHCPCD_ACTIVE=$DHCPCD_ACTIVE"
[ -f /etc/config/network ] && command -v uci >/dev/null 2>&1 && echo "HAS_UCI=1" || echo "HAS_UCI=0"
[ -d /etc/sysconfig/network-scripts ] && ls /etc/sysconfig/network-scripts/ifcfg-* >/dev/null 2>&1 && echo "HAS_IFCFG=1" || echo "HAS_IFCFG=0"
[ -f /etc/network/interfaces ] && echo "HAS_INTERFACES=1" || echo "HAS_INTERFACES=0"
WICKED_ACTIVE=inactive
if command -v systemctl >/dev/null 2>&1 && [ "$INIT_SYS" = "systemd" ]; then
  WICKED_ACTIVE=$(systemctl is-active wicked 2>/dev/null || echo inactive)
fi
if [ "$WICKED_ACTIVE" != "active" ] && (pgrep -x wickedd >/dev/null 2>&1 || ls /etc/sysconfig/network/ifcfg-* >/dev/null 2>&1); then
  command -v wicked >/dev/null 2>&1 && WICKED_ACTIVE=active
fi
echo "WICKED_ACTIVE=$WICKED_ACTIVE"
[ -f /etc/conf.d/net ] && [ -x /etc/init.d/net.lo ] && echo "HAS_NETIFRC=1" || echo "HAS_NETIFRC=0"
NETCTL_ACTIVE=inactive
if command -v netctl >/dev/null 2>&1 && netctl list 2>/dev/null | grep -q '^\*'; then NETCTL_ACTIVE=active; fi
echo "NETCTL_ACTIVE=$NETCTL_ACTIVE"
[ -f /etc/rc.d/rc.inet1.conf ] && echo "HAS_RC_INET1=1" || echo "HAS_RC_INET1=0"
CONNMAN_ACTIVE=inactive
if (command -v systemctl >/dev/null 2>&1 && systemctl is-active connman >/dev/null 2>&1) || pgrep -x connmand >/dev/null 2>&1; then CONNMAN_ACTIVE=active; fi
echo "CONNMAN_ACTIVE=$CONNMAN_ACTIVE"

echo "===SECTION:NICS==="
DEF_ROUTE=$(ip -4 route show default 2>/dev/null | head -n1 || true)
DEF_GW=$(echo "$DEF_ROUTE" | awk '{for(i=1;i<=NF;i++) if($i=="via") print $(i+1)}')
DEF_DEV=$(echo "$DEF_ROUTE" | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
GLOBAL_DNS=$(grep -E '^\s*nameserver\s+' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | grep -v '^127\.' | tr '\n' ',' | sed 's/,$//' || true)
if [ -z "$GLOBAL_DNS" ] && [ -f /run/systemd/resolve/resolv.conf ]; then
  GLOBAL_DNS=$(grep -E '^\s*nameserver\s+' /run/systemd/resolve/resolv.conf 2>/dev/null | awk '{print $2}' | grep -v '^127\.' | tr '\n' ',' | sed 's/,$//' || true)
fi
if [ -z "$GLOBAL_DNS" ] && command -v resolvectl >/dev/null 2>&1; then
  GLOBAL_DNS=$(resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -v '^127\.' | tr '\n' ',' | sed 's/,$//' || true)
fi
for devpath in /sys/class/net/*; do
  dev=$(basename "$devpath")
  case "$dev" in
    lo|docker*|veth*|br-*|virbr*|cni*|flannel*|cali*|tun*|tap*|wg*|ifb*) continue ;;
  esac
  mac=$(cat "$devpath/address" 2>/dev/null || echo "")
  state=$(cat "$devpath/operstate" 2>/dev/null || echo "unknown")
  addr_line=$(ip -4 -o addr show dev "$dev" 2>/dev/null | head -n1 || true)
  cidr=$(echo "$addr_line" | awk '{print $4}')
  is_dyn=0
  echo "$addr_line" | grep -q "dynamic" && is_dyn=1
  conn_name=""
  dev_dns=""
  if [ "$NM_ACTIVE" = "active" ] && command -v nmcli >/dev/null 2>&1; then
    conn_name=$(nmcli -g GENERAL.CONNECTION device show "$dev" 2>/dev/null | head -n1 || true)
    dev_dns=$(nmcli -g IP4.DNS device show "$dev" 2>/dev/null | tr '\n' ',' | sed 's/,$//' || true)
    if [ -n "$conn_name" ]; then
      method=$(nmcli -g ipv4.method connection show "$conn_name" 2>/dev/null | head -n1 || true)
      [ "$method" = "auto" ] && is_dyn=1
      [ "$method" = "manual" ] && is_dyn=0
    fi
  fi
  if [ "$is_dyn" = "0" ]; then
    if ps w 2>/dev/null | grep -Eq "[u]dhcpc.*${dev}|[d]hclient.*${dev}|[d]hcpcd.*${dev}"; then
      is_dyn=1
    elif grep -Eq "^[[:space:]]*iface[[:space:]]+${dev}[[:space:]]+inet[[:space:]]+dhcp" /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null; then
      is_dyn=1
    elif [ -f "/etc/sysconfig/network-scripts/ifcfg-${dev}" ] && grep -Eqi '^BOOTPROTO=.*dhcp' "/etc/sysconfig/network-scripts/ifcfg-${dev}" 2>/dev/null; then
      is_dyn=1
    elif [ -f "/etc/sysconfig/network/ifcfg-${dev}" ] && grep -Eqi '^BOOTPROTO=.*dhcp' "/etc/sysconfig/network/ifcfg-${dev}" 2>/dev/null; then
      is_dyn=1
    elif command -v uci >/dev/null 2>&1 && [ "$(uci -q get network.lan.proto 2>/dev/null)" = "dhcp" ]; then
      is_dyn=1
    fi
  fi
  [ -z "$dev_dns" ] && dev_dns="$GLOBAL_DNS"
  is_prim=0
  [ "$dev" = "$DEF_DEV" ] && is_prim=1
  gw_out=""
  [ "$is_prim" = "1" ] && gw_out="$DEF_GW"
  echo "NIC|${dev}|${mac}|${state}|${cidr}|${gw_out}|${dev_dns}|${conn_name}|${is_prim}|${is_dyn}"
done

echo "===SECTION:SSH_SEC==="
if [ "$SSH_SRV" = "dropbear" ]; then
  DB_PASS="yes"
  if command -v uci >/dev/null 2>&1; then
    UCI_PA=$(uci -q get dropbear.@dropbear[0].PasswordAuth 2>/dev/null || true)
    UCI_RPA=$(uci -q get dropbear.@dropbear[0].RootPasswordAuth 2>/dev/null || true)
    [ "$UCI_PA" = "off" ] || [ "$UCI_PA" = "0" ] && DB_PASS="no"
    [ "$UCI_RPA" = "off" ] || [ "$UCI_RPA" = "0" ] && [ "$UCI_PA" = "off" ] && DB_PASS="no"
    DB_PORT=$(uci -q get dropbear.@dropbear[0].Port 2>/dev/null || echo 22)
  else
    DB_PORT=22
    ps w 2>/dev/null | grep '[d]ropbear' | grep -qE ' -s( |$)' && DB_PASS="no"
  fi
  echo "SSH_PORT=${DB_PORT:-22}"
  echo "SSH_PASS=$DB_PASS"
  echo "SSH_PUB=yes"
  echo "SSH_ROOT=yes"
else
  SSHD_T=$(sshd -T 2>/dev/null || true)
  if [ -n "$SSHD_T" ]; then
    echo "SSH_PORT=$(echo "$SSHD_T" | awk '/^port / {print $2; exit}')"
    SSH_P_PW=$(echo "$SSHD_T" | awk '/^passwordauthentication / {print tolower($2); exit}')
    SSH_P_KBD=$(echo "$SSHD_T" | awk '/^kbdinteractiveauthentication / {print tolower($2); exit}')
    SSH_P_CR=$(echo "$SSHD_T" | awk '/^challengeresponseauthentication / {print tolower($2); exit}')
    if [ "${SSH_P_PW:-yes}" = "no" ] && [ "${SSH_P_KBD:-no}" = "no" ] && [ "${SSH_P_CR:-no}" = "no" ]; then
      echo "SSH_PASS=no"
    else
      echo "SSH_PASS=yes"
    fi
    echo "SSH_PUB=$(echo "$SSHD_T" | awk '/^pubkeyauthentication / {print $2; exit}')"
    echo "SSH_ROOT=$(echo "$SSHD_T" | awk '/^permitrootlogin / {print $2; exit}')"
  else
    _sshd_cfg_get() {
      _key="$1"
      for _f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
        [ -f "$_f" ] || continue
        _val=$(awk -v k="$_key" '
          {
            lo = tolower($0)
            if (lo ~ /^[[:space:]]*match([[:space:]]|=)/) exit
            if (lo ~ ("^[[:space:]]*" k "([[:space:]]|=)+")) {
              sub(/^[[:space:]]*[^[:space:]=]+([[:space:]]|=)+/, "", lo)
              sub(/[[:space:]].*$/, "", lo)
              print lo
              exit
            }
          }
        ' "$_f" 2>/dev/null || true)
        if [ -n "$_val" ]; then
          printf '%s\n' "$_val"
          return 0
        fi
      done
    }
    SSH_PASS_CFG=$(_sshd_cfg_get passwordauthentication)
    SSH_KBD_CFG=$(_sshd_cfg_get kbdinteractiveauthentication)
    SSH_CR_CFG=$(_sshd_cfg_get challengeresponseauthentication)
    SSH_ROOT_CFG=$(_sshd_cfg_get permitrootlogin)
    SSH_PORT_CFG=$(_sshd_cfg_get port)
    echo "SSH_PORT=${SSH_PORT_CFG:-22}"
    if [ "${SSH_PASS_CFG:-yes}" = "no" ] && [ "${SSH_KBD_CFG:-no}" = "no" ] && [ "${SSH_CR_CFG:-no}" = "no" ]; then
      echo "SSH_PASS=no"
    else
      echo "SSH_PASS=yes"
    fi
    echo "SSH_PUB=yes"
    echo "SSH_ROOT=${SSH_ROOT_CFG:-prohibit-password}"
  fi
fi
if [ -d /etc/ssh/sshd_config.d ] && grep -Eq '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null; then
  echo "SSHD_INC=1"
else
  echo "SSHD_INC=0"
fi

if command -v avahi-daemon >/dev/null 2>&1; then
  echo "MDNS_INST=1"
  if [ "$INIT_SYS" = "systemd" ]; then
    [ "$(systemctl is-active avahi-daemon 2>/dev/null)" = "active" ] && echo "MDNS_ACT=1" || echo "MDNS_ACT=0"
  elif [ "$INIT_SYS" = "openrc" ]; then
    rc-service avahi-daemon status >/dev/null 2>&1 && echo "MDNS_ACT=1" || echo "MDNS_ACT=0"
  else
    pgrep avahi-daemon >/dev/null 2>&1 && echo "MDNS_ACT=1" || echo "MDNS_ACT=0"
  fi
elif command -v umdns >/dev/null 2>&1; then
  echo "MDNS_INST=1"
  pgrep umdns >/dev/null 2>&1 && echo "MDNS_ACT=1" || echo "MDNS_ACT=0"
else
  echo "MDNS_INST=0"
  echo "MDNS_ACT=0"
fi

if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qi "Status: active"; then
  echo "FW_TYPE=ufw"
  echo "FW_ACT=1"
elif systemctl is-active firewalld >/dev/null 2>&1; then
  echo "FW_TYPE=firewalld"
  echo "FW_ACT=1"
elif [ "$IS_OPENWRT" = "1" ] && [ -f /etc/config/firewall ]; then
  echo "FW_TYPE=fw4/uci"
  echo "FW_ACT=1"
elif systemctl is-active nftables >/dev/null 2>&1 || (command -v rc-service >/dev/null 2>&1 && rc-service nftables status >/dev/null 2>&1); then
  echo "FW_TYPE=nftables"
  echo "FW_ACT=1"
elif systemctl is-active iptables >/dev/null 2>&1 || service iptables status >/dev/null 2>&1; then
  echo "FW_TYPE=iptables"
  echo "FW_ACT=1"
elif systemctl is-active SuSEfirewall2 >/dev/null 2>&1 || rcSuSEfirewall2 status >/dev/null 2>&1; then
  echo "FW_TYPE=SuSEfirewall2"
  echo "FW_ACT=1"
elif command -v ufw >/dev/null 2>&1; then
  echo "FW_TYPE=ufw"
  echo "FW_ACT=0"
elif command -v firewall-cmd >/dev/null 2>&1; then
  echo "FW_TYPE=firewalld"
  echo "FW_ACT=0"
elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q 'chain '; then
  echo "FW_TYPE=nftables"
  echo "FW_ACT=1"
elif command -v iptables >/dev/null 2>&1 && LC_ALL=C iptables -S INPUT 2>/dev/null | grep -Eq '^-A INPUT|^-P INPUT (DROP|REJECT)'; then
  echo "FW_TYPE=iptables"
  echo "FW_ACT=1"
elif command -v nft >/dev/null 2>&1; then
  echo "FW_TYPE=nftables"
  echo "FW_ACT=0"
elif command -v iptables >/dev/null 2>&1; then
  echo "FW_TYPE=iptables"
  echo "FW_ACT=0"
else
  echo "FW_TYPE=none"
  echo "FW_ACT=0"
fi

if command -v getenforce >/dev/null 2>&1; then
  echo "SELINUX=$(getenforce 2>/dev/null || echo N/A)"
elif command -v aa-enabled >/dev/null 2>&1 && aa-enabled >/dev/null 2>&1; then
  echo "SELINUX=AppArmor"
elif [ -d /sys/kernel/security/apparmor ] && [ -s /sys/kernel/security/apparmor/profiles ]; then
  echo "SELINUX=AppArmor"
else
  echo "SELINUX=N/A"
fi

echo "===SECTION:MIRROR==="
MIRROR_URL=""
APT_DEB822=0
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  APT_DEB822=1
  MIRROR_URL=$(grep -m1 -E '^URIs:\s+' /etc/apt/sources.list.d/ubuntu.sources | awk '{print $2}' || true)
elif [ -f /etc/apt/sources.list.d/debian.sources ]; then
  APT_DEB822=1
  MIRROR_URL=$(grep -m1 -E '^URIs:\s+' /etc/apt/sources.list.d/debian.sources | awk '{print $2}' || true)
fi
echo "APT_DEB822=$APT_DEB822"
if [ -z "$MIRROR_URL" ] && [ -f /etc/apt/sources.list ]; then
  MIRROR_URL=$(grep -vE '^\s*#|^\s*$' /etc/apt/sources.list | grep -m1 -E '^deb\s+' | awk '{for(i=2;i<=NF;i++) if($i ~ /^https?:\/\//) {print $i; exit}}' || true)
fi
if [ -z "$MIRROR_URL" ] && ls /etc/yum.repos.d/*.repo >/dev/null 2>&1; then
  MIRROR_URL=$(grep -h -vE '^\s*#' /etc/yum.repos.d/*.repo 2>/dev/null | grep -m1 -E '^(baseurl|mirrorlist)=' | cut -d= -f2- || true)
fi
if [ -z "$MIRROR_URL" ] && [ -f /etc/apk/repositories ]; then
  MIRROR_URL=$(grep -vE '^\s*#|^\s*$' /etc/apk/repositories | head -n1 || true)
fi
if [ -z "$MIRROR_URL" ] && [ -f /etc/opkg/distfeeds.conf ]; then
  MIRROR_URL=$(grep -vE '^\s*#|^\s*$' /etc/opkg/distfeeds.conf | head -n1 | awk '{print $3}' || true)
fi
if [ -z "$MIRROR_URL" ] && ls /etc/zypp/repos.d/*.repo >/dev/null 2>&1; then
  MIRROR_URL=$(grep -h -vE '^\s*#' /etc/zypp/repos.d/*.repo 2>/dev/null | grep -m1 -E '^baseurl=' | cut -d= -f2- || true)
fi
if [ -z "$MIRROR_URL" ] && [ -f /etc/pacman.d/mirrorlist ]; then
  MIRROR_URL=$(grep -vE '^\s*#|^\s*$' /etc/pacman.d/mirrorlist | grep -m1 -E '^\s*Server\s*=' | cut -d= -f2- | xargs || true)
fi
if [ -z "$MIRROR_URL" ] && [ -f /etc/portage/make.conf ]; then
  MIRROR_URL=$(grep -m1 -E '^GENTOO_MIRRORS=' /etc/portage/make.conf 2>/dev/null | cut -d= -f2- | tr -d '"' | awk '{print $1}' || true)
fi
if [ -z "$MIRROR_URL" ] && (ls /etc/xbps.d/*.conf >/dev/null 2>&1 || ls /usr/share/xbps.d/*-repository-*.conf >/dev/null 2>&1); then
  MIRROR_URL=$(grep -h -m1 -E '^\s*repository=' /etc/xbps.d/*.conf /usr/share/xbps.d/*-repository-*.conf 2>/dev/null | cut -d= -f2- || true)
fi
if [ -z "$MIRROR_URL" ] && [ -f /etc/slackpkg/mirrors ]; then
  MIRROR_URL=$(grep -vE '^\s*#|^\s*$' /etc/slackpkg/mirrors | head -n1 || true)
fi
echo "MIRROR=${MIRROR_URL:-未检测到或默认配置}"

echo "===SECTION:USERS==="
echo "---GROUPS---"
cat /etc/group 2>/dev/null || true
echo "---SHADOW---"
awk -F: '{
  lk="0";
  if ($2 ~ /^!/ || $2 ~ /^\*/) lk="1";
  print $1 ":" lk
}' /etc/shadow 2>/dev/null || true
echo "---SUDOERS_D---"
grep -h -vE '^\s*#|^\s*$' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | awk '/ALL=\(ALL/ {print $1}' || true
echo "---PASSWD---"
cat /etc/passwd 2>/dev/null || true

echo "===SECTION:BOOT==="
RC_STATUS="missing"
if [ -x /etc/rc.local ]; then
  RC_STATUS="enabled"
elif [ -f /etc/rc.local ] || [ -f /etc/rc.d/rc.local ]; then
  if [ -x /etc/rc.d/rc.local ]; then RC_STATUS="enabled"; else RC_STATUS="exists_disabled"; fi
fi
echo "RC_LOCAL=$RC_STATUS"
if [ "$INIT_SYS" = "systemd" ]; then
  DEF_TGT=$(systemctl get-default 2>/dev/null || echo "multi-user.target")
  echo "BOOT_DEFAULT=$DEF_TGT"
  for tgt in local-fs.target network.target network-online.target time-sync.target remote-fs.target multi-user.target; do
    echo "BOOT_TARGET|$tgt"
    echo "BOOT_ITEM|target|$tgt|系统阶段|1|systemd 启动里程碑"
  done
  if systemctl list-unit-files graphical.target 2>/dev/null | grep -q graphical.target; then
    echo "BOOT_TARGET|graphical.target"
    echo "BOOT_ITEM|target|graphical.target|系统阶段|1|图形桌面阶段"
  fi
  if [ "$RC_STATUS" != "missing" ]; then
    echo "BOOT_ITEM|rc_local|/etc/rc.local|rc-local|1|传统兼容启动脚本 ($RC_STATUS)"
  fi
  for uf in /etc/systemd/system/linux-init-boot-*.service; do
    [ -f "$uf" ] || continue
    un=$(basename "$uf")
    desc=$(grep -m1 '^Description=' "$uf" 2>/dev/null | cut -d= -f2- | tr '|' '/' || true)
    aft=$(grep -m1 '^After=' "$uf" 2>/dev/null | cut -d= -f2- | tr '|' '/' || true)
    bef=$(grep -m1 '^Before=' "$uf" 2>/dev/null | cut -d= -f2- | tr '|' '/' || true)
    tm="${uf%.service}.timer"
    en=0
    stg="immediate"
    if [ -f "$tm" ]; then
      tm_n=$(basename "$tm")
      systemctl is-enabled "$tm_n" >/dev/null 2>&1 && en=1 || en=0
      ob=$(grep -m1 '^OnBootSec=' "$tm" 2>/dev/null | cut -d= -f2- || true)
      stg="Timer:${ob}"
    else
      systemctl is-enabled "$un" >/dev/null 2>&1 && en=1 || en=0
      stg=$(grep -m1 '^WantedBy=' "$uf" 2>/dev/null | cut -d= -f2- || echo "multi-user.target")
    fi
    det="$desc"
    [ -n "$aft" ] && det="$det | After:$aft"
    [ -n "$bef" ] && det="$det | Before:$bef"
    echo "BOOT_ITEM|managed|$un|$stg|$en|$det"
  done
  systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager 2>/dev/null | head -n 60 | while read -r un state rest; do
    [ -z "$un" ] && continue
    case "$un" in
      linux-init-boot-*) continue ;;
    esac
    kind="service"
    stg="multi-user.target"
    if [ -f "/etc/systemd/system/$un" ] && [ ! -L "/etc/systemd/system/$un" ]; then
      kind="custom_service"
      stg=$(grep -m1 '^WantedBy=' "/etc/systemd/system/$un" 2>/dev/null | cut -d= -f2- || echo "multi-user.target")
    fi
    echo "BOOT_ITEM|$kind|$un|$stg|1|systemd enabled service"
  done
elif [ "$INIT_SYS" = "openrc" ]; then
  echo "BOOT_DEFAULT=default"
  for rl in default boot sysinit nonetwork; do
    echo "BOOT_TARGET|$rl"
    echo "BOOT_ITEM|target|$rl|OpenRC运行级|1|OpenRC runlevel"
  done
  rc-update show 2>/dev/null | while IFS='|' read -r svc rls; do
    svc=$(echo "$svc" | xargs)
    rls=$(echo "$rls" | xargs)
    [ -z "$svc" ] && continue
    kind="service"
    if grep -q 'ManagedBy=LinuxInitTool' "/etc/init.d/$svc" 2>/dev/null; then
      kind="managed"
    fi
    echo "BOOT_ITEM|$kind|$svc|${rls:-default}|1|OpenRC service"
  done
  for lf in /etc/local.d/*.start; do
    [ -f "$lf" ] || continue
    echo "BOOT_ITEM|local_d|$(basename "$lf")|local.d|1|/etc/local.d/*.start"
  done
elif [ "$INIT_SYS" = "procd" ]; then
  echo "BOOT_DEFAULT=/etc/rc.d"
  echo "BOOT_TARGET|/etc/rc.d"
  for link in /etc/rc.d/S*; do
    [ -e "$link" ] || continue
    bn=$(basename "$link")
    prio=$(echo "$bn" | sed -E 's/^(S[0-9]+).*/\1/')
    svc=$(echo "$bn" | sed -E 's/^S[0-9]+//')
    kind="service"
    if grep -q 'ManagedBy=LinuxInitTool' "/etc/init.d/$svc" 2>/dev/null; then
      kind="managed"
    fi
    echo "BOOT_ITEM|$kind|$svc|$prio|1|OpenWrt procd ($bn)"
  done
elif [ "$INIT_SYS" = "runit" ]; then
  SV_DIR="/var/service"
  [ -d /run/runit/service ] && SV_DIR="/run/runit/service"
  echo "BOOT_DEFAULT=$SV_DIR"
  echo "BOOT_TARGET|$SV_DIR"
  echo "BOOT_ITEM|target|$SV_DIR|runsvdir|1|Runit supervised service dir"
  for sl in "$SV_DIR"/*; do
    [ -e "$sl" ] || continue
    sn=$(basename "$sl")
    kind="service"
    if grep -q 'ManagedBy=LinuxInitTool' "$sl/run" 2>/dev/null || grep -q 'ManagedBy=LinuxInitTool' "/etc/sv/$sn/run" 2>/dev/null; then
      kind="managed"
    fi
    echo "BOOT_ITEM|$kind|$sn|runit|1|runit service"
  done
elif [ "$INIT_SYS" = "dinit" ]; then
  echo "BOOT_DEFAULT=boot"
  echo "BOOT_TARGET|boot"
  echo "BOOT_ITEM|target|boot|dinit|1|Dinit boot stage"
  if command -v dinitctl >/dev/null 2>&1; then
    dinitctl list 2>/dev/null | head -n 60 | while read -r st svc rest; do
      sn=$(echo "$svc" | tr -d '[]')
      [ -z "$sn" ] && continue
      kind="service"
      grep -q 'ManagedBy=LinuxInitTool' "/etc/dinit.d/$sn" 2>/dev/null && kind="managed"
      echo "BOOT_ITEM|$kind|$sn|boot|1|dinitctl ($st)"
    done
  fi
  for df in /etc/dinit.d/*; do
    [ -f "$df" ] || continue
    sn=$(basename "$df")
    if grep -q 'ManagedBy=LinuxInitTool' "$df" 2>/dev/null; then
      echo "BOOT_ITEM|managed|$sn|/etc/dinit.d|1|Dinit unit"
    fi
  done
elif [ "$INIT_SYS" = "upstart" ]; then
  echo "BOOT_DEFAULT=/etc/init"
  echo "BOOT_TARGET|/etc/init"
  for uf in /etc/init/*.conf; do
    [ -f "$uf" ] || continue
    sn=$(basename "$uf" .conf)
    kind="service"
    grep -q 'ManagedBy=LinuxInitTool' "$uf" 2>/dev/null && kind="managed"
    echo "BOOT_ITEM|$kind|$sn|upstart|1|Upstart job"
  done
elif [ "$INIT_SYS" = "bsd_rc" ]; then
  echo "BOOT_DEFAULT=/etc/rc.d"
  echo "BOOT_TARGET|/etc/rc.d"
  for rf in /etc/rc.d/rc.*; do
    [ -f "$rf" ] || continue
    sn=$(basename "$rf")
    kind="service"
    grep -q 'ManagedBy=LinuxInitTool' "$rf" 2>/dev/null && kind="managed"
    en=0
    [ -x "$rf" ] && en=1
    echo "BOOT_ITEM|$kind|$sn|/etc/rc.d|$en|Slackware rc script"
  done
else
  echo "BOOT_DEFAULT=/etc/init.d"
  echo "BOOT_TARGET|/etc/init.d"
  for sf in /etc/init.d/S[0-9][0-9]* /etc/rc3.d/S[0-9][0-9]* /etc/rc2.d/S[0-9][0-9]*; do
    [ -e "$sf" ] || continue
    bn=$(basename "$sf")
    prio=$(echo "$bn" | sed -E 's/^(S[0-9]+).*/\1/')
    svc=$(echo "$bn" | sed -E 's/^S[0-9]+//')
    kind="service"
    if grep -q 'ManagedBy=LinuxInitTool' "$sf" 2>/dev/null || grep -q 'ManagedBy=LinuxInitTool' "/etc/init.d/$svc" 2>/dev/null; then
      kind="managed"
    fi
    echo "BOOT_ITEM|$kind|$svc|$prio|1|SysV/BusyBox boot script ($bn)"
  done
  if [ "$RC_STATUS" != "missing" ]; then
    echo "BOOT_ITEM|rc_local|/etc/rc.local|S99|1|传统兼容启动脚本 ($RC_STATUS)"
  fi
fi

echo "===SECTION:PKGS==="
PKG_LIST_ALL=""
case "$PKG_MGR" in
  apt) PKG_LIST_ALL=$(dpkg-query -W -f='${Package}\n' 2>/dev/null || true) ;;
  dnf|yum|tdnf|zypper|urpmi) PKG_LIST_ALL=$(rpm -qa --qf '%{NAME}\n' 2>/dev/null || true) ;;
  pacman) PKG_LIST_ALL=$(pacman -Qq 2>/dev/null || true) ;;
  apk) PKG_LIST_ALL=$(apk info 2>/dev/null || true) ;;
  xbps) PKG_LIST_ALL=$(xbps-query -l 2>/dev/null | awk '{print $2}' | sed -E 's/-[^-]+$//' || true) ;;
  emerge) PKG_LIST_ALL=$(ls -d /var/db/pkg/*/* 2>/dev/null | awk -F/ '{print $(NF-1)"/"$NF}' | sed -E 's/-[0-9].*$//' || true) ;;
  opkg) PKG_LIST_ALL=$(opkg list-installed 2>/dev/null | awk '{print $1}' || true) ;;
  eopkg) PKG_LIST_ALL=$(eopkg list-installed 2>/dev/null | awk '{print $1}' || true) ;;
  slapt-get|slackpkg) PKG_LIST_ALL=$(ls /var/log/packages/ 2>/dev/null | sed -E 's/-[^-]+-[^-]+-[^-]+$//' || true) ;;
  swupd) PKG_LIST_ALL=$(swupd bundle-list 2>/dev/null | tail -n +2 || true) ;;
esac
PKG_TOTAL=$(echo "$PKG_LIST_ALL" | grep -c . 2>/dev/null || echo 0)
echo "PKG_COUNT=$PKG_TOTAL"
CURATED_RE="^(vim|curl|wget|git|htop|tmux|net-tools|net-tools-deprecated|dnsutils|bind-utils|bind|bind-tools|bind-dig|lsof|unzip|jq|ca-certificates|bash-completion|rsync|tree|tcpdump|strace|sysstat|iotop|ncdu|ModemManager|modemmanager|snapd|unattended-upgrades|cloud-init|cups|cups-daemon|bluez|postfix|apport|cockpit|telnet|telnet-server|nano)$"
echo "$PKG_LIST_ALL" | grep -E "$CURATED_RE" 2>/dev/null | sort -u | while read -r pn; do
  [ -n "$pn" ] && echo "INST_PKG|$pn"
done

echo "===SECTION:LIVE_ENV==="
if [ -f /etc/linux-init-live.marker ]; then
  echo "IS_LIVE_INSTALLER=1"
else
  echo "IS_LIVE_INSTALLER=0"
fi
if [ -f /run/linux-init/vlan_report.tsv ]; then
  cat /run/linux-init/vlan_report.tsv 2>/dev/null || true
elif [ -f /proc/net/vlan/config ]; then
  awk -F'|' '/\./ {
    dev=$1; vid=$2; phys=$3;
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", dev);
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", vid);
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", phys);
    if (dev != "" && vid ~ /^[0-9]+$/) print "VLAN_ACTIVE|"phys"|"vid"|"dev;
  }' /proc/net/vlan/config 2>/dev/null || true
fi
for iso_f in /media/*/payload/*.iso /media/*/payload/*.ISO; do
  [ -f "$iso_f" ] || continue
  iso_bn=$(basename "$iso_f")
  iso_sz=$(wc -c < "$iso_f" 2>/dev/null | tr -d ' ' || echo 0)
  echo "EMBED_ISO|${iso_bn}|${iso_f}|${iso_sz}"
done
if grep -q ' /mnt/linux-init-iso ' /proc/mounts 2>/dev/null; then
  echo "MOUNTED_ISO_DIR|/mnt/linux-init-iso"
fi
"#;

pub async fn run_system_probe(session: &ActiveSshSession) -> Result<HostProbeInfo> {
    match session.remote_flavor {
        crate::ssh::RemoteOsFlavor::Windows => {
            return crate::ops::win_probe::run_windows_probe(session).await;
        }
        crate::ssh::RemoteOsFlavor::Esxi => {
            return crate::ops::esxi_probe::run_esxi_probe(session).await;
        }
        crate::ssh::RemoteOsFlavor::Linux => {}
    }
    let full_script = format!(
        "{}\n{}\n{}",
        PROBE_SCRIPT,
        crate::ops::firewall::FIREWALL_PROBE_SNIPPET,
        crate::ops::disks::STORAGE_PROBE_SNIPPET
    );
    let out = session
        .exec_privileged(&full_script, None, "系统探针")
        .await
        .context("执行远端系统环境探测失败")?;

    if out.exit_code != 0 && out.stdout.trim().is_empty() {
        anyhow::bail!(
            "系统探测命令返回异常 (exit {}): {}",
            out.exit_code,
            out.stderr.trim()
        );
    }

    parse_probe_output(
        &out.stdout,
        &session.config.host,
        session.config.port,
        &session.config.username,
        session.is_root,
        session.can_sudo,
    )
}

fn detect_soc_vendor(dt_compat: &str, dt_model: &str, cpu_hw: &str, is_jetson: bool) -> String {
    if is_jetson {
        return "NVIDIA Jetson".to_string();
    }
    let combined = format!("{} {} {}", dt_compat, dt_model, cpu_hw).to_lowercase();
    if combined.contains("rockchip") || combined.contains("rk3") || combined.contains("rk2") {
        "Rockchip".to_string()
    } else if combined.contains("brcm,bcm2") || combined.contains("raspberry") {
        "Broadcom / Raspberry Pi".to_string()
    } else if combined.contains("allwinner") || combined.contains("sunxi") || combined.contains("sun50i") || combined.contains("sun8i") {
        "Allwinner".to_string()
    } else if combined.contains("amlogic") || combined.contains("meson") {
        "Amlogic".to_string()
    } else if combined.contains("fsl,imx") || combined.contains("imx6") || combined.contains("imx8") {
        "NXP i.MX".to_string()
    } else if combined.contains("ti,am") || combined.contains("sitara") {
        "TI Sitara".to_string()
    } else if combined.contains("xlnx,zynq") || combined.contains("zynq") {
        "Xilinx Zynq".to_string()
    } else if combined.contains("phytium") {
        "Phytium".to_string()
    } else if combined.contains("hisilicon") || combined.contains("kunpeng") || combined.contains("ascend") {
        "Huawei HiSilicon".to_string()
    } else if combined.contains("spacemit") || combined.contains("starfive") {
        "RISC-V / SpacemiT".to_string()
    } else if combined.contains("mediatek") || combined.contains("mt7") || combined.contains("mt8") {
        "MediaTek".to_string()
    } else if combined.contains("qcom") || combined.contains("qualcomm") {
        "Qualcomm".to_string()
    } else {
        String::new()
    }
}

fn sanitize_dmi_field(raw: Option<&String>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    let t = s.trim();
    match t.to_ascii_lowercase().as_str() {
        "" | "to be filled by o.e.m." | "default string" | "none" | "system serial number"
        | "not specified" | "n/a" | "0" | "00000000-0000-0000-0000-000000000000" => {
            String::new()
        }
        _ => t.to_string(),
    }
}

pub fn parse_probe_output(
    raw: &str,
    host: &str,
    port: u16,
    connected_user: &str,
    is_root: bool,
    can_sudo: bool,
) -> Result<HostProbeInfo> {
    let mut sections: HashMap<String, Vec<&str>> = HashMap::new();
    let mut current_sec = String::new();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("===SECTION:") {
            if let Some(sec_name) = rest.strip_suffix("===") {
                current_sec = sec_name.to_string();
                sections.entry(current_sec.clone()).or_default();
                continue;
            }
        }
        if !current_sec.is_empty() {
            sections.entry(current_sec.clone()).or_default().push(line);
        }
    }

    let parse_kv = |sec: &str| -> HashMap<String, String> {
        let mut map = HashMap::new();
        if let Some(lines) = sections.get(sec) {
            for l in lines {
                if let Some((k, v)) = l.split_once('=') {
                    let clean_v = v.trim().trim_matches('"').to_string();
                    map.insert(k.trim().to_string(), clean_v);
                }
            }
        }
        map
    };

    let os_map = parse_kv("OS");
    let extra_os = parse_kv("EXTRA_OS");
    let soc_env = parse_kv("SOC_ENV");
    let basic = parse_kv("BASIC");
    let netmgr = parse_kv("NETMGR");
    let ssh_sec = parse_kv("SSH_SEC");
    let mirror_map = parse_kv("MIRROR");

    let os_id = os_map
        .get("ID")
        .or_else(|| os_map.get("DISTRIB_ID"))
        .cloned()
        .unwrap_or_else(|| "linux".to_string())
        .to_lowercase();
    let id_like = os_map
        .get("ID_LIKE")
        .cloned()
        .unwrap_or_default()
        .to_lowercase();
    let os_pretty_name = os_map
        .get("PRETTY_NAME")
        .or_else(|| os_map.get("DISTRIB_DESCRIPTION"))
        .cloned()
        .unwrap_or_else(|| os_id.clone());
    let version_id = os_map
        .get("VERSION_ID")
        .or_else(|| os_map.get("DISTRIB_RELEASE"))
        .cloned()
        .unwrap_or_default();
    let version_codename = os_map
        .get("VERSION_CODENAME")
        .or_else(|| os_map.get("UBUNTU_CODENAME"))
        .or_else(|| os_map.get("DISTRIB_CODENAME"))
        .cloned()
        .unwrap_or_default();
    let ubuntu_codename = os_map
        .get("UBUNTU_CODENAME")
        .cloned()
        .unwrap_or_default();

    let is_armbian = extra_os.get("IS_ARMBIAN").map(|s| s == "1").unwrap_or(false);
    let is_raspbian = extra_os
        .get("IS_RASPBIAN")
        .map(|s| s == "1")
        .unwrap_or(false)
        || os_id == "raspbian";

    let dt_model = soc_env.get("DT_MODEL").cloned().unwrap_or_default();
    let dt_compat = soc_env.get("DT_COMPAT").cloned().unwrap_or_default();
    let cpu_hw = soc_env.get("CPU_HW").cloned().unwrap_or_default();
    let is_jetson = soc_env.get("IS_JETSON").map(|s| s == "1").unwrap_or(false);
    let is_openwrt = soc_env.get("IS_OPENWRT").map(|s| s == "1").unwrap_or(false)
        || os_id == "openwrt"
        || os_id == "immortalwrt";
    let pkg_manager = soc_env
        .get("PKG_MGR")
        .cloned()
        .unwrap_or_else(|| "apt".to_string());
    let init_system = soc_env
        .get("INIT_SYS")
        .cloned()
        .unwrap_or_else(|| "systemd".to_string());
    let ssh_server = soc_env
        .get("SSH_SRV")
        .cloned()
        .unwrap_or_else(|| "openssh".to_string());
    let is_busybox = soc_env.get("IS_BUSYBOX").map(|s| s == "1").unwrap_or(false);
    let soc_vendor = detect_soc_vendor(&dt_compat, &dt_model, &cpu_hw, is_jetson);
    let board_model = if !dt_model.is_empty() {
        dt_model
    } else {
        cpu_hw
    };

    let soc_temp_c = soc_env
        .get("SOC_TEMP_RAW")
        .and_then(|s| s.trim().parse::<f32>().ok())
        .map(|v| if v > 1000.0 { v / 1000.0 } else { v });

    let (root_disk_type, rootfs_readonly) = if let Some(mnt) = soc_env.get("ROOT_MNT_LINE") {
        let parts: Vec<&str> = mnt.split('|').collect();
        let dev = parts.first().copied().unwrap_or("");
        let fstype = parts.get(1).copied().unwrap_or("");
        let opts = parts.get(2).copied().unwrap_or("");
        let dtype = if fstype.contains("overlay") || fstype.contains("squashfs") {
            "OverlayFS"
        } else if dev.contains("mmcblk") {
            "SD/eMMC"
        } else if dev.contains("nvme") {
            "NVMe"
        } else if dev.contains("mtd") || dev.contains("ubi") {
            "MTD/NAND"
        } else {
            "Disk"
        };
        let ro = opts.split(',').any(|o| o.trim() == "ro");
        (dtype.to_string(), ro)
    } else {
        ("Disk".to_string(), false)
    };

    // 优先结合实际探测到的包管理器精准分类 DistroFamily（覆盖 LinuxTimeline 2008 至今全主流分支与独立系统）
    let distro_family = if is_openwrt || pkg_manager == "opkg" {
        DistroFamily::OpenWrt
    } else if os_id == "nixos" || pkg_manager == "nix" {
        DistroFamily::NixOs
    } else if os_id == "clear-linux-os" || pkg_manager == "swupd" {
        DistroFamily::ClearLinux
    } else if os_id == "solus" || pkg_manager == "eopkg" {
        DistroFamily::Solus
    } else if os_id == "alpine" || os_id == "postmarketos" || pkg_manager == "apk" {
        DistroFamily::Alpine
    } else if os_id == "void" || pkg_manager == "xbps" {
        DistroFamily::Void
    } else if os_id == "gentoo" || os_id == "funtoo" || os_id == "calculate" || pkg_manager == "emerge" || id_like.contains("gentoo") {
        DistroFamily::Gentoo
    } else if os_id == "slackware" || os_id == "salix" || pkg_manager == "slackpkg" || pkg_manager == "slapt-get" || id_like.contains("slackware") {
        DistroFamily::Slackware
    } else if pkg_manager == "zypper"
        || matches!(
            os_id.as_str(),
            "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "opensuse-microos" | "sles" | "sled" | "suse"
        )
        || id_like.contains("suse")
    {
        DistroFamily::Suse
    } else if pkg_manager == "pacman"
        || matches!(
            os_id.as_str(),
            "arch" | "archarm" | "manjaro" | "endeavouros" | "artix" | "garuda" | "cachyos" | "steamos"
        )
        || id_like.contains("arch")
    {
        DistroFamily::Arch
    } else if pkg_manager == "apt"
        || matches!(
            os_id.as_str(),
            "ubuntu" | "debian" | "raspbian" | "kali" | "linuxmint" | "pop" | "zorin" | "elementary" | "neon" | "mx" | "antix" | "devuan" | "parrot" | "proxmox" | "armbian" | "deepin" | "uos" | "kylin" | "bianbu" | "tails"
        )
        || id_like.contains("debian")
        || id_like.contains("ubuntu")
    {
        DistroFamily::Debian
    } else if pkg_manager == "dnf"
        || pkg_manager == "yum"
        || pkg_manager == "tdnf"
        || pkg_manager == "urpmi"
        || matches!(
            os_id.as_str(),
            "rhel" | "centos" | "rocky" | "almalinux" | "fedora" | "ol" | "openeuler" | "anolis" | "alinux" | "opencloudos" | "mageia" | "pclinuxos" | "photon" | "eurolinux" | "scientific" | "nobara" | "bazzite"
        )
        || id_like.contains("rhel")
        || id_like.contains("centos")
        || id_like.contains("fedora")
    {
        DistroFamily::Rhel
    } else if pkg_manager == "none"
        || matches!(
            os_id.as_str(),
            "buildroot" | "poky" | "petalinux" | "yocto" | "tina" | "tinycore"
        )
    {
        DistroFamily::Embedded
    } else {
        DistroFamily::Other
    };

    let nm_active = netmgr.get("NM_ACTIVE").map(|v| v == "active").unwrap_or(false);
    let nm_managed: usize = netmgr
        .get("NM_MANAGED_COUNT")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let sdn_active = netmgr
        .get("SDN_ACTIVE")
        .map(|v| v == "active")
        .unwrap_or(false);
    let has_netplan = netmgr.get("HAS_NETPLAN").map(|v| v == "1").unwrap_or(false);
    let dhcpcd_active = netmgr
        .get("DHCPCD_ACTIVE")
        .map(|v| v == "active")
        .unwrap_or(false);
    let has_uci = netmgr.get("HAS_UCI").map(|v| v == "1").unwrap_or(false);
    let has_ifcfg = netmgr.get("HAS_IFCFG").map(|v| v == "1").unwrap_or(false);
    let has_interfaces = netmgr
        .get("HAS_INTERFACES")
        .map(|v| v == "1")
        .unwrap_or(false);
    let resolved_active = netmgr
        .get("RESOLVED_ACTIVE")
        .map(|v| v == "active")
        .unwrap_or(false);
    let netplan_renderer = netmgr
        .get("NETPLAN_RENDERER")
        .cloned()
        .unwrap_or_default();
    let time_sync_svc = soc_env
        .get("TIME_SYNC_SVC")
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let privilege_tool = soc_env
        .get("PRIV_TOOL")
        .cloned()
        .unwrap_or_else(|| if is_root { "root" } else { "sudo" }.to_string());
    let sshd_has_include_dir = ssh_sec.get("SSHD_INC").map(|v| v == "1").unwrap_or(false);
    let apt_deb822 = mirror_map
        .get("APT_DEB822")
        .map(|v| v == "1")
        .unwrap_or(false);
    let wicked_active = netmgr
        .get("WICKED_ACTIVE")
        .map(|v| v == "active")
        .unwrap_or(false);
    let has_netifrc = netmgr
        .get("HAS_NETIFRC")
        .map(|v| v == "1")
        .unwrap_or(false);
    let netctl_active = netmgr
        .get("NETCTL_ACTIVE")
        .map(|v| v == "active")
        .unwrap_or(false);
    let has_rc_inet1 = netmgr
        .get("HAS_RC_INET1")
        .map(|v| v == "1")
        .unwrap_or(false);
    let connman_active = netmgr
        .get("CONNMAN_ACTIVE")
        .map(|v| v == "active")
        .unwrap_or(false);

    let netplan_has_ifaces = netmgr
        .get("NETPLAN_HAS_IFACES")
        .map(|v| v == "1")
        .unwrap_or(!netplan_renderer.eq_ignore_ascii_case("NetworkManager"));
    let netplan_delegates_all_to_nm =
        netplan_renderer.eq_ignore_ascii_case("NetworkManager") && !netplan_has_ifaces;

    let network_manager = if has_uci || is_openwrt {
        NetworkManagerKind::Uci
    } else if has_netplan && !netplan_delegates_all_to_nm {
        NetworkManagerKind::Netplan
    } else if nm_active && nm_managed > 0 {
        NetworkManagerKind::Nmcli
    } else if has_netplan {
        NetworkManagerKind::Netplan
    } else if wicked_active {
        NetworkManagerKind::Wicked
    } else if nm_active {
        NetworkManagerKind::Nmcli
    } else if sdn_active {
        NetworkManagerKind::SystemdNetworkd
    } else if connman_active {
        NetworkManagerKind::Connman
    } else if netctl_active {
        NetworkManagerKind::Netctl
    } else if has_netifrc {
        NetworkManagerKind::Netifrc
    } else if has_rc_inet1 {
        NetworkManagerKind::RcInet1
    } else if dhcpcd_active {
        NetworkManagerKind::Dhcpcd
    } else if has_ifcfg {
        NetworkManagerKind::Ifcfg
    } else if has_interfaces {
        NetworkManagerKind::Interfaces
    } else {
        NetworkManagerKind::Unknown
    };

    let mut nics = Vec::new();
    if let Some(nic_lines) = sections.get("NICS") {
        for line in nic_lines {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 10 && parts[0] == "NIC" {
                let dns_list: Vec<String> = parts[6]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                nics.push(NicInfo {
                    name: parts[1].to_string(),
                    mac: parts[2].to_string(),
                    state: parts[3].to_string(),
                    ipv4_cidr: parts[4].to_string(),
                    gateway: parts[5].to_string(),
                    dns: dns_list,
                    connection_name: parts[7].to_string(),
                    is_primary: parts[8] == "1",
                    is_dhcp: parts[9] == "1",
                });
            }
        }
    }
    nics.sort_by(|a, b| b.is_primary.cmp(&a.is_primary).then(a.name.cmp(&b.name)));

    // Parse users
    let mut gid_to_name: HashMap<u32, String> = HashMap::new();
    let mut user_groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut locked_map: HashMap<String, bool> = HashMap::new();
    let mut direct_sudoers: HashSet<String> = HashSet::new();
    let mut users = Vec::new();

    if let Some(u_lines) = sections.get("USERS") {
        let mut sub = "";
        for line in u_lines {
            match *line {
                "---GROUPS---" => {
                    sub = "groups";
                    continue;
                }
                "---SHADOW---" => {
                    sub = "shadow";
                    continue;
                }
                "---SUDOERS_D---" => {
                    sub = "sudoers";
                    continue;
                }
                "---PASSWD---" => {
                    sub = "passwd";
                    continue;
                }
                _ => {}
            }
            match sub {
                "groups" => {
                    let cols: Vec<&str> = line.split(':').collect();
                    if cols.len() >= 4 {
                        let gname = cols[0].to_string();
                        if let Ok(gid) = cols[2].parse::<u32>() {
                            gid_to_name.insert(gid, gname.clone());
                        }
                        for member in cols[3].split(',').filter(|m| !m.trim().is_empty()) {
                            user_groups
                                .entry(member.trim().to_string())
                                .or_default()
                                .push(gname.clone());
                        }
                    }
                }
                "shadow" => {
                    if let Some((u, lk)) = line.split_once(':') {
                        locked_map.insert(u.to_string(), lk.trim() == "1");
                    }
                }
                "sudoers" => {
                    let token = line.trim();
                    if !token.is_empty() && !token.starts_with('%') {
                        direct_sudoers.insert(token.to_string());
                    }
                }
                "passwd" => {
                    let cols: Vec<&str> = line.split(':').collect();
                    if cols.len() >= 7 {
                        let uname = cols[0].to_string();
                        let uid: u32 = cols[2].parse().unwrap_or(65534);
                        let gid: u32 = cols[3].parse().unwrap_or(65534);
                        let home = cols[5].to_string();
                        let shell = cols[6].to_string();
                        let primary_group = gid_to_name
                            .get(&gid)
                            .cloned()
                            .unwrap_or_else(|| gid.to_string());
                        let groups = user_groups.get(&uname).cloned().unwrap_or_default();
                        let is_sudoer = uid == 0
                            || direct_sudoers.contains(&uname)
                            || groups.iter().any(|g| g == "sudo" || g == "wheel");
                        let locked = locked_map.get(&uname).copied().unwrap_or(false);
                        users.push(SystemUserInfo {
                            is_current_login: uname == connected_user,
                            username: uname,
                            uid,
                            gid,
                            primary_group,
                            groups,
                            home,
                            shell,
                            is_sudoer,
                            locked,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    // Parse boot orchestration section
    let mut boot_info = BootOrchestrationProbe {
        init_system: init_system.clone(),
        default_target: if init_system == "systemd" {
            "multi-user.target".into()
        } else if init_system == "openrc" {
            "default".into()
        } else if init_system == "procd" {
            "/etc/rc.d".into()
        } else {
            "/etc/init.d".into()
        },
        rc_local_status: "missing".into(),
        available_targets: Vec::new(),
        items: Vec::new(),
    };
    if let Some(b_lines) = sections.get("BOOT") {
        let mut seen_items: HashSet<(String, String)> = HashSet::new();
        for line in b_lines {
            if let Some(val) = line.strip_prefix("BOOT_DEFAULT=") {
                if !val.trim().is_empty() {
                    boot_info.default_target = val.trim().to_string();
                }
            } else if let Some(val) = line.strip_prefix("RC_LOCAL=") {
                boot_info.rc_local_status = val.trim().to_string();
            } else if let Some(tgt) = line.strip_prefix("BOOT_TARGET|") {
                let t = tgt.trim().to_string();
                if !t.is_empty() && !boot_info.available_targets.contains(&t) {
                    boot_info.available_targets.push(t);
                }
            } else if let Some(rest) = line.strip_prefix("BOOT_ITEM|") {
                let parts: Vec<&str> = rest.splitn(5, '|').collect();
                if parts.len() >= 4 {
                    let kind = parts[0].trim().to_string();
                    let name = parts[1].trim().to_string();
                    let stage_or_priority = parts[2].trim().to_string();
                    let enabled = parts[3].trim() == "1";
                    let detail = parts.get(4).map(|s| s.trim().to_string()).unwrap_or_default();
                    if seen_items.insert((kind.clone(), name.clone())) {
                        boot_info.items.push(BootUnitItem {
                            kind,
                            name,
                            stage_or_priority,
                            enabled,
                            detail,
                        });
                    }
                }
            }
        }
    }
    if boot_info.available_targets.is_empty() {
        boot_info.available_targets = match init_system.as_str() {
            "systemd" => vec![
                "multi-user.target".into(),
                "network-online.target".into(),
                "network.target".into(),
                "local-fs.target".into(),
                "graphical.target".into(),
            ],
            "openrc" => vec!["default".into(), "boot".into(), "sysinit".into()],
            "procd" => vec!["/etc/rc.d".into()],
            "runit" => vec!["/var/service".into()],
            "dinit" => vec!["boot".into()],
            "upstart" => vec!["/etc/init".into()],
            "bsd_rc" => vec!["/etc/rc.d".into()],
            _ => vec!["/etc/init.d".into()],
        };
    }

    // Parse installed packages snapshot
    let mut installed_packages: Vec<String> = Vec::new();
    let mut installed_pkg_count: usize = 0;
    if let Some(pkg_lines) = sections.get("PKGS") {
        for line in pkg_lines {
            if let Some(cnt) = line.strip_prefix("PKG_COUNT=") {
                installed_pkg_count = cnt.trim().parse().unwrap_or(0);
            } else if let Some(pn) = line.strip_prefix("INST_PKG|") {
                let t = pn.trim().to_string();
                if !t.is_empty() && !installed_packages.contains(&t) {
                    installed_packages.push(t);
                }
            }
        }
    }

    let parsed_ssh_port: u16 = ssh_sec
        .get("SSH_PORT")
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);

    let fw_lines: &[&str] = sections.get("FIREWALL").map(|v| v.as_slice()).unwrap_or(&[]);
    let listen_lines: &[&str] = sections
        .get("LISTEN_PORTS")
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    let mut firewall_info = crate::ops::firewall::parse_firewall_and_listen_sections(
        fw_lines,
        listen_lines,
        parsed_ssh_port,
    );
    let fallback_fw_type = ssh_sec
        .get("FW_TYPE")
        .cloned()
        .unwrap_or_else(|| "none".into());
    let fallback_fw_act = ssh_sec.get("FW_ACT").map(|s| s == "1").unwrap_or(false);
    if firewall_info.backend == "none" && fallback_fw_type != "none" {
        firewall_info.backend = fallback_fw_type.clone();
        firewall_info.active = fallback_fw_act;
    }
    let final_fw_type = if firewall_info.backend != "none" {
        firewall_info.backend.clone()
    } else {
        fallback_fw_type
    };
    let final_fw_active = if !fw_lines.is_empty() {
        firewall_info.active
    } else {
        fallback_fw_act
    };

    let st_lines: &[&str] = sections.get("STORAGE").map(|v| v.as_slice()).unwrap_or(&[]);
    let storage_info = crate::ops::disks::parse_storage_section(st_lines);

    let live_lines: &[&str] = sections.get("LIVE_ENV").map(|v| v.as_slice()).unwrap_or(&[]);
    let mut is_live_installer = false;
    let mut discovered_vlans = crate::ops::vlan_scan::parse_vlan_report_lines(live_lines);
    let mut embedded_isos = Vec::new();
    for line in live_lines {
        if let Some(v) = line.strip_prefix("IS_LIVE_INSTALLER=") {
            is_live_installer = v.trim() == "1";
        } else if let Some(rest) = line.strip_prefix("EMBED_ISO|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 3 {
                embedded_isos.push(crate::models::EmbeddedIsoEntry {
                    name: p[0].trim().to_string(),
                    remote_path: p[1].trim().to_string(),
                    size_bytes: p[2].trim().parse::<u64>().unwrap_or(0),
                });
            }
        } else if let Some(rest) = line.strip_prefix("VLAN_ACTIVE|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() >= 3 && !discovered_vlans.iter().any(|v| v.interface_name == p[2].trim()) {
                let vid = p[1].trim().parse::<u16>().ok();
                let iface = p[2].trim().to_string();
                let matched_nic = nics.iter().find(|n| n.name == iface);
                discovered_vlans.push(crate::models::VlanScanEntry {
                    nic: p[0].trim().to_string(),
                    vlan_id: vid,
                    interface_name: iface,
                    has_dhcp: matched_nic.map(|n| n.is_dhcp).unwrap_or(false),
                    assigned_cidr: matched_nic.map(|n| n.ipv4_cidr.clone()).unwrap_or_default(),
                    gateway: matched_nic.map(|n| n.gateway.clone()).unwrap_or_default(),
                    dhcp_server: String::new(),
                    dns: matched_nic.map(|n| n.dns.clone()).unwrap_or_default(),
                    gateway_reachable: matched_nic.map(|n| !n.gateway.is_empty()).unwrap_or(false),
                    internet_reachable: false,
                    latency_ms: None,
                });
            }
        }
    }

    Ok(HostProbeInfo {
        connected_host: host.to_string(),
        connected_port: port,
        connected_user: connected_user.to_string(),
        is_root,
        can_sudo,
        os_id,
        os_pretty_name,
        version_id,
        version_codename,
        is_armbian,
        is_raspbian,
        distro_family,
        arch: basic.get("ARCH").cloned().unwrap_or_else(|| "x86_64".into()),
        kernel: basic.get("KERNEL").cloned().unwrap_or_default(),
        hostname: basic.get("HOSTNAME").cloned().unwrap_or_default(),
        machine_id: basic.get("MACHINE_ID").cloned().unwrap_or_default(),
        timezone: basic.get("TIMEZONE").cloned().unwrap_or_else(|| "UTC".into()),
        system_time: basic.get("SYSTIME").cloned().unwrap_or_default(),
        uptime: basic.get("UPTIME").cloned().unwrap_or_default(),
        memory_summary: basic.get("MEM").cloned().unwrap_or_default(),
        swap_total_mb: basic
            .get("SWAP_MB")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        network_manager,
        nics,
        ssh_port: parsed_ssh_port,
        ssh_password_auth: ssh_sec
            .get("SSH_PASS")
            .map(|s| s != "no")
            .unwrap_or(true),
        ssh_pubkey_auth: ssh_sec
            .get("SSH_PUB")
            .map(|s| s != "no")
            .unwrap_or(true),
        ssh_permit_root: ssh_sec
            .get("SSH_ROOT")
            .cloned()
            .unwrap_or_else(|| "prohibit-password".into()),
        mdns_installed: ssh_sec.get("MDNS_INST").map(|s| s == "1").unwrap_or(false),
        mdns_active: ssh_sec.get("MDNS_ACT").map(|s| s == "1").unwrap_or(false),
        firewall_type: final_fw_type,
        firewall_active: final_fw_active,
        firewall_info,
        selinux_mode: ssh_sec
            .get("SELINUX")
            .cloned()
            .unwrap_or_else(|| "N/A".into()),
        current_mirror_summary: mirror_map
            .get("MIRROR")
            .cloned()
            .unwrap_or_else(|| "默认软件源".into()),
        users,
        soc_vendor,
        board_model,
        soc_temp_c,
        pkg_manager,
        init_system,
        ssh_server,
        is_busybox,
        is_jetson,
        is_openwrt,
        rootfs_readonly,
        root_disk_type,
        time_sync_svc,
        privilege_tool,
        sshd_has_include_dir,
        netplan_renderer,
        apt_deb822,
        resolved_active,
        boot_info,
        storage_info,
        ubuntu_codename,
        installed_packages,
        installed_pkg_count,
        is_live_installer,
        discovered_vlans,
        embedded_isos,
        mounted_iso: None,
        product_serial: sanitize_dmi_field(basic.get("PRODUCT_SERIAL")),
        system_uuid: sanitize_dmi_field(basic.get("SYSTEM_UUID")),
        hardware_model: sanitize_dmi_field(basic.get("HW_MODEL")),
        boot_firmware: basic.get("BOOT_MODE").cloned().unwrap_or_default(),
        primary_nic_speed_mbps: basic
            .get("PRIMARY_NIC_SPEED")
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|v| *v > 0)
            .map(|v| v as u32),
        os_family: crate::models::OsFamily::Linux,
        windows_info: None,
        esxi_info: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_sshd_config_parser_uses_posix_tolower_per_file_no_gnu_ignorecase() {
        assert!(
            !PROBE_SCRIPT.contains("IGNORECASE=1"),
            "BusyBox/mawk 不支持 GNU gawk 专有 IGNORECASE=1"
        );
        assert!(PROBE_SCRIPT.contains("_sshd_cfg_get()"));
        assert!(PROBE_SCRIPT.contains("lo = tolower($0)"));
        assert!(PROBE_SCRIPT.contains("for _f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do"));
    }
}
