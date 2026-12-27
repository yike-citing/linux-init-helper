use crate::models::VlanScanEntry;
use crate::ops::shell_util::sh_quote;
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::{Context, Result};
use std::collections::HashSet;

/// Stage 2 按需定向 VLAN 扫描最大并发数（严格 <= 4，免疫企业交换机 Port-Security err-disable 与风暴抑制）
pub const VLAN_SCAN_MAX_CONCURRENCY: usize = 4;

/// 生成用于 Minimal Live ISO 的开机安全网络与被动 VLAN 嗅探双脚本：
/// 返回 `(udhcpc_hook_script, main_vlan_scan_script)`
///
/// v0.5.0 安全演进：
/// - Stage 1（开机默认）：0 发包被动嗅探（检查 802.1Q / LLDP / ARP / IPv6 RA，不创建子接口、不发包）
/// - Stage 2（仅当配置槽位显式关闭被动模式并提供白名单，或用户按需定向触发时）：
///   并发 <= 4、子接口 up 前强制 `disable_ipv6=1`、确定性路由表 `TBL=$((10000 + VID))`、
///   DHCP `-t 2 -T 2`、探测完成后立即释放租约并清理未选定子接口。
pub fn build_boot_vlan_scanner_scripts(max_vlan: u16) -> (String, String) {
    let clamped_max = max_vlan.clamp(1, 4094);

    let dhcp_hook = r#"#!/bin/sh
# LinuxInitLive udhcpc hook: configures per-interface IP & deterministic source-based policy routing
# using TBL=$((10000 + VID)) (lock-free deterministic table numbering).
set -u
STATE_DIR="/run/linux-init"
LEASE_DIR="$STATE_DIR/leases"
mkdir -p "$LEASE_DIR"

[ -z "${interface:-}" ] && exit 0

compute_rt_table() {
  _iface="$1"
  case "$_iface" in
    *.*)
      _vid="${_iface##*.}"
      case "$_vid" in
        ''|*[!0-9]*) echo 10000 ;;
        *) echo $((10000 + _vid)) ;;
      esac
      ;;
    *)
      _idx=$(cat "/sys/class/net/${_iface}/ifindex" 2>/dev/null || echo 1)
      case "$_idx" in
        ''|*[!0-9]*) _idx=1 ;;
      esac
      echo $((9000 + _idx))
      ;;
  esac
}

case "${1:-}" in
  deconfig)
    # Flush IPv4 only — NEVER wipe IPv6 fe80:: link-local addresses needed for zero-DHCP L2 SSH!
    TBL=$(compute_rt_table "$interface")
    ip -4 addr flush dev "$interface" 2>/dev/null || true
    ip route flush table "$TBL" 2>/dev/null || true
    while ip rule del table "$TBL" 2>/dev/null; do :; done
    ;;
  bound|renew)
    MASK="${subnet:-255.255.255.0}"
    # Convert dotted netmask to CIDR prefix length without external python/ipcalc
    PFX=$(echo "$MASK" | awk -F. '{
      c=0;
      for(i=1;i<=4;i++){
        n=$i+0;
        while(n>0){ c += (n % 2); n = int(n / 2); }
      }
      print c;
    }')
    [ -z "$PFX" ] && PFX=24
    GW=$(echo "${router:-}" | awk '{print $1}')
    SRV="${serverid:-}"
    DNS_CSV=$(echo "${dns:-}" | tr ' ' ',')

    ip addr replace "${ip}/${PFX}" dev "$interface" 2>/dev/null || true
    ip link set "$interface" up 2>/dev/null || true

    # Deterministic policy routing table: 10000 + VID for VLAN subinterfaces, 9000 + ifindex for untagged
    TBL=$(compute_rt_table "$interface")
    PRIO="$TBL"

    ip rule del from "${ip}/32" table "$TBL" 2>/dev/null || true
    ip route flush table "$TBL" 2>/dev/null || true
    if [ -n "$GW" ]; then
      ip route replace default via "$GW" dev "$interface" table "$TBL" 2>/dev/null || true
      # Probe-only mode must NEVER alter main routing table or resolv.conf
      if [ "${LINIT_PROBE_ONLY:-0}" != "1" ]; then
        if ! ip -4 route show default 2>/dev/null | grep -q '^default '; then
          ip route replace default via "$GW" dev "$interface" metric "$TBL" 2>/dev/null || true
        fi
      fi
    fi
    ip rule add from "${ip}/32" table "$TBL" priority "$PRIO" 2>/dev/null || true

    # In on-demand probe-only mode, verify gateway reachability immediately before udhcpc -R releases lease
    BASE_NIC="${LINIT_BASE_NIC:-$interface}"
    if [ "${LINIT_PROBE_ONLY:-0}" = "1" ]; then
      GW_OK=0
      LAT_MS=""
      if [ -n "$GW" ]; then
        P_OUT=$(ping -c 1 -W 1 -I "$interface" "$GW" 2>/dev/null || true)
        if echo "$P_OUT" | grep -q 'time='; then
          GW_OK=1
          LAT_MS=$(echo "$P_OUT" | sed -nE 's/.*time=([0-9]+).*/\1/p' | head -n1)
        elif echo "$P_OUT" | grep -Eq '1 packets received|1 received'; then
          GW_OK=1
        fi
      fi
      OUT_FILE="${LINIT_PROBE_OUT_DIR:-$LEASE_DIR}/${interface}.probe"
      echo "${BASE_NIC}|${interface}|${ip}/${PFX}|${GW}|${SRV}|${DNS_CSV}|${GW_OK}|${LAT_MS}" > "$OUT_FILE"
      exit 0
    fi

    # Persist DNS if resolv.conf is empty
    if [ -n "${dns:-}" ] && ! grep -q '^nameserver ' /etc/resolv.conf 2>/dev/null; then
      for d in $dns; do
        echo "nameserver $d" >> /etc/resolv.conf
      done
    fi

    echo "${BASE_NIC}|${interface}|${ip}/${PFX}|${GW}|${SRV}|${DNS_CSV}||" > "${LEASE_DIR}/${interface}.lease"
    # Immediately update tty1/issue banner and mDNS metadata
    {
      echo "LinuxInitLive ($(hostname 2>/dev/null || echo live)) — SSH :22 (root)"
      echo "IPv4: ${interface} ${ip}/${PFX}  GW: ${GW:-none}"
      FE80=$(ip -6 -o addr show dev "$interface" scope link 2>/dev/null | awk '{print $4; exit}' || true)
      [ -n "$FE80" ] && echo "IPv6 L2: ${FE80}"
      echo ""
    } > /etc/issue 2>/dev/null || true
    echo "[NET] ${interface} 已获取 IPv4: ${ip}/${PFX} (GW: ${GW:-none})" > /dev/tty1 2>/dev/null || true
    if [ -x /usr/local/bin/linux-init-update-mdns ]; then
      /usr/local/bin/linux-init-update-mdns >/dev/null 2>&1 &
    fi
    ;;
esac
exit 0
"#
    .to_string();

    let main_scanner = format!(
        r#"#!/bin/sh
# LinuxInitLive Safe Network & Passive VLAN Discovery (Stage 1 = 0-packet passive sniff by default)
# Active 1..4094 blind VLAN sweep is permanently abolished to prevent switch Port-Security err-disable
# and IPv6 DAD/RS broadcast storms.
set -u
MAX_VLAN={max_vlan}
BATCH_CONCURRENCY={concurrency}
STATE_DIR="/run/linux-init"
LEASE_DIR="$STATE_DIR/leases"
HOOK="/usr/local/libexec/linux-init-dhcp-probe.sh"
REPORT_TSV="$STATE_DIR/vlan_report.tsv"
REPORT_JSON="$STATE_DIR/vlan_report.json"
PASSIVE_LOG="$STATE_DIR/vlan_passive.tsv"

mkdir -p "$LEASE_DIR"
# Keep untagged leases obtained during fast bootstrap; only clear stale tagged VLAN leases & report
rm -f "$LEASE_DIR"/*.*.lease "$REPORT_TSV" "$REPORT_JSON" "$PASSIVE_LOG"

modprobe 8021q 2>/dev/null || true

# Detect physical ethernet NICs
PHYS_NICS=""
for p in /sys/class/net/*; do
  [ -d "$p" ] || continue
  dev=$(basename "$p")
  case "$dev" in
    lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|sit*|ip6tnl*|*.*) continue ;;
  esac
  [ -d "$p/wireless" ] && continue
  if [ -e "$p/device" ]; then
    PHYS_NICS="${{PHYS_NICS}}${{PHYS_NICS:+ }}$dev"
    ip link set "$dev" up 2>/dev/null || true
  fi
done

if [ -z "$PHYS_NICS" ]; then
  echo "[VLAN-SCAN] 未检测到可用物理以太网卡" >&2
  exit 0
fi

# Give PHY link negotiation up to 2 seconds
sleep 2

echo "[VLAN-SCAN] Stage 1: 探测插线物理网口 Untagged 原生 DHCP (${{PHYS_NICS}})..." > /dev/tty1 2>/dev/null || true
for nic in $PHYS_NICS; do
  CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 0)
  [ "$CARRIER" = "0" ] && continue
  if ip -4 addr show dev "$nic" 2>/dev/null | grep -q 'inet ' && [ -f "${{LEASE_DIR}}/${{nic}}.lease" ]; then
    echo "[VLAN-SCAN] 保留 $nic 已有租约，跳过重刷以防断流/丢 fe80::" > /dev/tty1 2>/dev/null || true
    continue
  fi
  # Try fast foreground first; if switch STP/DHCP is slow, fork background udhcpc -b to keep retrying
  if ! udhcpc -i "$nic" -n -q -t 4 -T 1 -s "$HOOK" >/dev/null 2>&1; then
    if ! ps w 2>/dev/null | grep -q "udhcpc -i ${{nic}} "; then
      udhcpc -i "$nic" -t 4 -T 1 -A 3 -b -s "$HOOK" >/dev/null 2>&1 || true
    fi
  fi
done

# Immediate zero-DHCP APIPA (169.254.x.x) fallback for direct-cable peers
if ! ls "$LEASE_DIR"/*.lease >/dev/null 2>&1 && command -v zcip >/dev/null 2>&1 && [ -x /usr/local/libexec/linux-init-zcip-hook.sh ]; then
  for nic in $PHYS_NICS; do
    CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 0)
    [ "$CARRIER" = "0" ] && continue
    ps w 2>/dev/null | grep -q "zcip .*${{nic}}" || zcip -q "$nic" /usr/local/libexec/linux-init-zcip-hook.sh >/dev/null 2>&1 &
  done
fi

# Stage 1 (Default): 0-packet passive L2 sniff (802.1Q VLAN / LLDP / ARP / IPv6 RA)
# NEVER create VLAN subinterfaces or send DHCP broadcasts automatically on boot!
echo "[VLAN-SCAN] Stage 1: 零发包被动嗅探交换机 802.1Q / LLDP / ARP / IPv6 RA..." > /dev/tty1 2>/dev/null || true
rm -f /run/linux-init/l2_vlans_*.txt /run/linux-init/l2_vlans.txt
for nic in $PHYS_NICS; do
  CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 0)
  [ "$CARRIER" = "0" ] && continue
  if [ -x /usr/local/bin/linux-init-l2-sniff ]; then
    /usr/local/bin/linux-init-l2-sniff "$nic" >/dev/null 2>&1 || true
  fi
  if [ -f "/run/linux-init/l2_vlans_${{nic}}.txt" ]; then
    for _vid in $(cat "/run/linux-init/l2_vlans_${{nic}}.txt" 2>/dev/null || true); do
      echo "PASSIVE_VLAN|${{nic}}|${{_vid}}" >> "$PASSIVE_LOG"
    done
  fi
  # Also inspect existing kernel 802.1Q config & IPv6 RA routers without emitting any packets
  if [ -r /proc/net/vlan/config ]; then
    awk -F'|' -v n="$nic" 'NR>2{{gsub(/ /,"",$1); gsub(/ /,"",$2); gsub(/ /,"",$3); if($3==n && $2+0>=1 && $2+0<=4094) printf "PASSIVE_VLAN|%s|%s\n", n, $2}}' /proc/net/vlan/config >> "$PASSIVE_LOG" 2>/dev/null || true
  fi
done

# Optional Stage 2: ONLY runs if config slot explicitly disables passive-only mode AND provides a vlan_allowlist
PASSIVE_ONLY="1"
[ -f "$STATE_DIR/slot_passive_vlan" ] && PASSIVE_ONLY=$(head -n1 "$STATE_DIR/slot_passive_vlan" 2>/dev/null | tr -d '\r\n' || echo "1")
ALLOWLIST=""
[ -f "$STATE_DIR/slot_vlan_allowlist" ] && ALLOWLIST=$(cat "$STATE_DIR/slot_vlan_allowlist" 2>/dev/null | tr ',\r\n' '   ' || true)

probe_vlan_batch_safe() {{
  _nic="$1"
  _batch="$2"
  _created=""
  _pids=""
  for _vid in $_batch; do
    [ "$_vid" -lt 1 ] || [ "$_vid" -gt "$MAX_VLAN" ] && continue
    # Use short name vl.<vid> (<=7B, always <=15B IFNAMSIZ limit even on long NICs like enx001122334455)
    _sub="vl.${{_vid}}"
    if ip link show "$_sub" >/dev/null 2>&1; then
      continue
    fi
    if ip link add link "$_nic" name "$_sub" type vlan id "$_vid" 2>/dev/null; then
      # CRITICAL: Disable IPv6 BEFORE bringing VLAN subinterface up to prevent IPv6 DAD/RS broadcast storm!
      _sysctl_sub=$(echo "$_sub" | tr '.' '/')
      sysctl -w "net.ipv6.conf.${{_sysctl_sub}}.disable_ipv6=1" >/dev/null 2>&1 || true
      echo 1 > "/proc/sys/net/ipv6/conf/${{_sub}}/disable_ipv6" 2>/dev/null || true
      ip link set "$_sub" up 2>/dev/null || true
      _created="${{_created}}${{_created:+ }}$_sub"
      LINIT_PROBE_ONLY=1 LINIT_BASE_NIC="$_nic" LINIT_PROBE_OUT_DIR="$LEASE_DIR" udhcpc -i "$_sub" -n -q -R -t 2 -T 2 -s "$HOOK" >/dev/null 2>&1 &
      _pids="${{_pids}}${{_pids:+ }}$!"
    fi
  done
  for _p in $_pids; do
    wait "$_p" 2>/dev/null || true
  done
  for _sub in $_created; do
    _vid="${{_sub##*.}}"
    _tbl=$((10000 + _vid))
    if [ -f "${{LEASE_DIR}}/${{_sub}}.probe" ]; then
      IFS='|' read -r _bnic _if _cidr _gw _srv _dns _gwok _lat < "${{LEASE_DIR}}/${{_sub}}.probe"
      [ -z "$_bnic" ] && _bnic="$_nic"
      echo "${{_bnic}}|${{_if}}|${{_cidr}}|${{_gw}}|${{_srv}}|${{_dns}}|${{_gwok}}|${{_lat}}" > "${{LEASE_DIR}}/${{_nic}}.${{_vid}}.lease"
      rm -f "${{LEASE_DIR}}/${{_sub}}.probe"
    fi
    # Release & delete temporary unchosen VLAN subinterfaces immediately so DHCP pools are never exhausted
    ip route flush table "$_tbl" 2>/dev/null || true
    while ip rule del table "$_tbl" 2>/dev/null; do :; done
    ip link del "$_sub" 2>/dev/null || true
  done
}}

if [ "$PASSIVE_ONLY" = "0" ] && [ -n "$ALLOWLIST" ]; then
  for nic in $PHYS_NICS; do
    CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 0)
    [ "$CARRIER" = "0" ] && continue
    echo "[VLAN-SCAN] Stage 2: 按白名单低速定向探测 $nic (并发<=${{BATCH_CONCURRENCY}})..." > /dev/tty1 2>/dev/null || true
    BATCH=""
    CNT=0
    for vid in $ALLOWLIST; do
      case "$vid" in
        ''|*[!0-9]*) continue ;;
      esac
      [ "$vid" -lt 1 ] || [ "$vid" -gt "$MAX_VLAN" ] && continue
      BATCH="${{BATCH}}${{BATCH:+ }}$vid"
      CNT=$((CNT + 1))
      if [ "$CNT" -ge "$BATCH_CONCURRENCY" ]; then
        probe_vlan_batch_safe "$nic" "$BATCH"
        BATCH=""
        CNT=0
      fi
    done
    [ -n "$BATCH" ] && probe_vlan_batch_safe "$nic" "$BATCH"
  done
fi

# Stage 3: Verify default-gateway reachability only (offline LAN friendly, no public IP ping waits)
BEST_NET_IF=""
BEST_NET_GW=""
FIRST_VLAN_NIC=""
FIRST_VLAN_ID=""
: > "$REPORT_TSV"
JSON_ITEMS=""

for lf in "$LEASE_DIR"/*.lease; do
  [ -f "$lf" ] || continue
  IFS='|' read -r BASE_NIC IFACE CIDR GW SRV DNS_CSV PROBED_GW_OK PROBED_LAT < "$lf"
  [ -z "$IFACE" ] && continue
  case "$IFACE" in
    *.*)
      VID="${{IFACE##*.}}"
      ;;
    *)
      VID=""
      ;;
  esac
  [ -z "$BASE_NIC" ] && BASE_NIC="$IFACE"
  GW_OK=0
  NET_OK=0
  LAT_MS=""
  if [ -n "$GW" ] && ip link show "$IFACE" >/dev/null 2>&1; then
    P_OUT=$(ping -c 1 -W 1 -I "$IFACE" "$GW" 2>/dev/null || true)
    if echo "$P_OUT" | grep -q 'time='; then
      GW_OK=1
      LAT_MS=$(echo "$P_OUT" | sed -nE 's/.*time=([0-9]+).*/\1/p' | head -n1)
    elif echo "$P_OUT" | grep -Eq '1 packets received|1 received'; then
      GW_OK=1
    fi
    if [ "$GW_OK" = "1" ] && [ -z "$BEST_NET_IF" ]; then
      BEST_NET_IF="$IFACE"
      BEST_NET_GW="$GW"
    fi
  elif [ -n "$PROBED_GW_OK" ]; then
    # Temporary Stage 2 VLAN subinterface was already removed after probing; retain probed gw_ok & latency!
    GW_OK="$PROBED_GW_OK"
    LAT_MS="$PROBED_LAT"
    if [ "$GW_OK" = "1" ] && [ -n "$VID" ] && [ -z "$FIRST_VLAN_NIC" ]; then
      FIRST_VLAN_NIC="$BASE_NIC"
      FIRST_VLAN_ID="$VID"
    fi
  fi

  echo "VLAN_ROW|${{BASE_NIC}}|${{VID}}|${{IFACE}}|1|${{CIDR}}|${{GW}}|${{SRV}}|${{DNS_CSV}}|${{GW_OK}}|${{NET_OK}}|${{LAT_MS}}" >> "$REPORT_TSV"
  ITEM_JSON="{{\"nic\":\"${{BASE_NIC}}\",\"vlan_id\":${{VID:-null}},\"interface\":\"${{IFACE}}\",\"cidr\":\"${{CIDR}}\",\"gateway\":\"${{GW}}\",\"gw_ok\":${{GW_OK}},\"net_ok\":${{NET_OK}},\"lat_ms\":${{LAT_MS:-null}}}}"
  JSON_ITEMS="${{JSON_ITEMS}}${{JSON_ITEMS:+,}}${{ITEM_JSON}}"
done

# If no untagged interface reached its gateway, automatically restore the first gw_ok=1 allowlisted VLAN persistently!
if [ -z "$BEST_NET_IF" ] && [ -n "$FIRST_VLAN_NIC" ] && [ -n "$FIRST_VLAN_ID" ]; then
  _restore_if="vl.${{FIRST_VLAN_ID}}"
  echo "[VLAN-SCAN] Stage 3: 无 Untagged 连通接口，自动恢复首个可达白名单 VLAN ${{_restore_if}} (${{FIRST_VLAN_NIC}})..." > /dev/tty1 2>/dev/null || true
  if ! ip link show "$_restore_if" >/dev/null 2>&1; then
    ip link add link "$FIRST_VLAN_NIC" name "$_restore_if" type vlan id "$FIRST_VLAN_ID" 2>/dev/null || true
  fi
  _sysctl_r=$(echo "$_restore_if" | tr '.' '/')
  sysctl -w "net.ipv6.conf.${{_sysctl_r}}.disable_ipv6=1" >/dev/null 2>&1 || true
  echo 1 > "/proc/sys/net/ipv6/conf/${{_restore_if}}/disable_ipv6" 2>/dev/null || true
  ip link set "$_restore_if" up 2>/dev/null || true
  if ! LINIT_BASE_NIC="$FIRST_VLAN_NIC" udhcpc -i "$_restore_if" -n -q -t 4 -T 2 -s "$HOOK" >/dev/null 2>&1; then
    LINIT_BASE_NIC="$FIRST_VLAN_NIC" udhcpc -i "$_restore_if" -t 4 -T 2 -A 3 -b -s "$HOOK" >/dev/null 2>&1 || true
  fi
  if [ -f "${{LEASE_DIR}}/${{_restore_if}}.lease" ]; then
    IFS='|' read -r _rbn _rif _rcidr _rgw _rsrv _rdns _rgwok _rlat < "${{LEASE_DIR}}/${{_restore_if}}.lease"
    if [ -n "$_rgw" ]; then
      BEST_NET_IF="$_restore_if"
      BEST_NET_GW="$_rgw"
    fi
  fi
fi

if [ -n "$BEST_NET_IF" ] && [ -n "$BEST_NET_GW" ]; then
  ip route replace default via "$BEST_NET_GW" dev "$BEST_NET_IF" metric 10 2>/dev/null || true
fi

echo "[${{JSON_ITEMS}}]" > "$REPORT_JSON"

# Zero-DHCP fallback: start BusyBox zcip (169.254.x.x APIPA) so L2 direct-cable peers stay reachable
if [ ! -s "$REPORT_TSV" ] && command -v zcip >/dev/null 2>&1 && [ -x /usr/local/libexec/linux-init-zcip-hook.sh ]; then
  for nic in $PHYS_NICS; do
    CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 0)
    [ "$CARRIER" = "0" ] && continue
    zcip -q "$nic" /usr/local/libexec/linux-init-zcip-hook.sh >/dev/null 2>&1 &
  done
fi

# Trigger Avahi/mDNS metadata refresh if helper exists
if [ -x /usr/local/bin/linux-init-update-mdns ]; then
  /usr/local/bin/linux-init-update-mdns >/dev/null 2>&1 || true
fi

# Print summary table to VGA console tty1
{{
  echo "=================================================================="
  echo "  Linux 初始化助手 — 裸机装机 Live 引导环境 (安全被动探测完成)"
  echo "  主机名 (mDNS): $(hostname 2>/dev/null).local   SSH 端口: 22"
  echo "------------------------------------------------------------------"
  if [ -s "$REPORT_TSV" ]; then
    printf "  %-10s %-8s %-19s %-15s %-6s %-8s\n" "接口" "VLAN" "IPv4/CIDR" "网关" "网关" "延迟ms"
    while IFS='|' read -r _tag _nic _vid _if _dhcp _cidr _gw _srv _dns _gwok _netok _lat; do
      [ -z "$_vid" ] && _vid="Untag"
      [ "$_gwok" = "1" ] && _gs="OK" || _gs="--"
      printf "  %-10s %-8s %-19s %-15s %-6s %-8s\n" "$_if" "$_vid" "$_cidr" "$_gw" "$_gs" "${{_lat:---}}"
    done < "$REPORT_TSV"
  else
    echo "  未获取到 DHCP 地址，已启用 IPv6 fe80:: / APIPA 零驱动直连。"
  fi
  if [ -s /run/linux-init/l2_vlans.txt ]; then
    echo "  被动嗅探到 802.1Q VLAN: $(cat /run/linux-init/l2_vlans.txt 2>/dev/null)"
  fi
  if [ -s /run/linux-init/lldp_switch.txt ]; then
    echo "  交换机 LLDP 端口提示: $(head -n1 /run/linux-init/lldp_switch.txt 2>/dev/null)"
  fi
  echo "=================================================================="
}} > /dev/tty1 2>/dev/null || true
"#,
        max_vlan = clamped_max,
        concurrency = VLAN_SCAN_MAX_CONCURRENCY,
    );

    (dhcp_hook, main_scanner)
}

/// 解析探针或按需扫描输出的 `VLAN_ROW|...` 行
pub fn parse_vlan_report_lines(lines: &[&str]) -> Vec<VlanScanEntry> {
    let mut entries = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in lines {
        let Some(rest) = line.strip_prefix("VLAN_ROW|") else {
            continue;
        };
        let cols: Vec<&str> = rest.split('|').collect();
        if cols.len() < 10 {
            continue;
        }
        let nic = cols[0].trim().to_string();
        let vlan_id = cols[1]
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|v| *v >= 1 && *v <= 4094);
        let interface_name = cols[2].trim().to_string();
        let dedup_key = format!("{}|{}|{}", nic, vlan_id.unwrap_or(0), interface_name);
        if interface_name.is_empty() || !seen.insert(dedup_key) {
            continue;
        }
        let has_dhcp = cols[3].trim() == "1" || cols[3].trim().eq_ignore_ascii_case("true");
        let assigned_cidr = cols[4].trim().to_string();
        let gateway = cols[5].trim().to_string();
        let dhcp_server = cols[6].trim().to_string();
        let dns = cols[7]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let gateway_reachable = cols[8].trim() == "1";
        let internet_reachable = cols[9].trim() == "1";
        let latency_ms = cols.get(10).and_then(|s| s.trim().parse::<u64>().ok());

        entries.push(VlanScanEntry {
            nic,
            vlan_id,
            interface_name,
            has_dhcp,
            assigned_cidr,
            gateway,
            dhcp_server,
            dns,
            gateway_reachable,
            internet_reachable,
            latency_ms,
        });
    }
    entries.sort_by(|a, b| {
        b.internet_reachable
            .cmp(&a.internet_reachable)
            .then(b.gateway_reachable.cmp(&a.gateway_reachable))
            .then(a.vlan_id.unwrap_or(0).cmp(&b.vlan_id.unwrap_or(0)))
    });
    entries
}

/// 生成按需定向 VLAN 扫描脚本（Stage 2）：
/// - 严格并发限流 `<= 4`
/// - 创建 802.1Q 子接口并 `ip link set up` 前强制禁用 IPv6（`disable_ipv6=1`）
/// - 使用确定性路由表 `TBL=$((10000 + VID))`
/// - 完整支持 `udhcpc` 与 `dhclient`（兼容 Ubuntu/Debian/RHEL/Alpine）
/// - 探测超时 `-t 2 -T 2`，测试默认网关可达性（无公网 223.5.5.5/1.1.1.1 盲等超时）
/// - 探测结束后立刻释放 DHCP 租约（`udhcpc -R` / `dhclient -r`）并清理未选定子接口
pub fn build_on_demand_vlan_scan_script(nic: &str, start_vlan: u16, end_vlan: u16) -> Result<String> {
    let clean_nic = nic.trim();
    if clean_nic.is_empty()
        || !clean_nic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!("无效的物理网卡名称: {}", nic);
    }
    let s = start_vlan.clamp(1, 4094);
    let e = end_vlan.clamp(s, 4094);
    let (hook_script, _) = build_boot_vlan_scanner_scripts(e);

    let script = format!(
        r#"set -u
export LANG=C LC_ALL=C
NIC={nic_q}
START_V={s}
END_V={e}
BATCH_LIMIT={concurrency}
# Prefer /run/linit-vlan-scan.* so Ubuntu AppArmor usr.sbin.dhclient profile allows -cf/-lf/-pf/-sf
if [ -d /run ] && [ -w /run ]; then
  TMP_DIR=$(mktemp -d /run/linit-vlan-scan.XXXXXX)
else
  TMP_DIR=$(mktemp -d /tmp/linit-vlan-scan.XXXXXX)
fi
PROBE_DIR="$TMP_DIR/probes"
mkdir -p "$PROBE_DIR"
cleanup_all() {{
  rm -rf "$TMP_DIR"
}}
trap cleanup_all EXIT

HOOK="$TMP_DIR/dhcp-hook.sh"
cat > "$HOOK" << 'LINIT_HOOK_EOF'
{hook}
LINIT_HOOK_EOF
chmod 755 "$HOOK"
modprobe 8021q 2>/dev/null || true

# Preserve existing report rows if running on LinuxInitLive
if [ -f /run/linux-init/vlan_report.tsv ]; then
  cat /run/linux-init/vlan_report.tsv
fi

# Detect DHCP client: udhcpc (Alpine/BusyBox) or dhclient (Ubuntu/Debian/RHEL/Rocky)
DHCP_BIN=""
if command -v udhcpc >/dev/null 2>&1; then
  DHCP_BIN="udhcpc"
elif command -v dhclient >/dev/null 2>&1; then
  DHCP_BIN="dhclient"
fi

if [ -z "$DHCP_BIN" ]; then
  echo "ERR:NO_DHCP_CLIENT" >&2
  exit 1
fi

DHCLIENT_CONF="$TMP_DIR/dhclient.conf"
cat > "$DHCLIENT_CONF" << 'LINIT_DHC_EOF'
timeout 4;
retry 2;
initial-interval 2;
request subnet-mask, broadcast-address, routers, domain-name-servers;
LINIT_DHC_EOF

cleanup_vlan_sub() {{
  _sub="$1"
  _vid="${{_sub##*.}}"
  _tbl=$((10000 + _vid))
  ip route flush table "$_tbl" 2>/dev/null || true
  while ip rule del table "$_tbl" 2>/dev/null; do :; done
  ip link del "$_sub" 2>/dev/null || true
}}

probe_single_dhclient() {{
  _bsub="$1"
  _bvid="$2"
  _tbl=$((10000 + _bvid))
  _lf="$TMP_DIR/dhclient.${{_bsub}}.leases"
  _pf="$TMP_DIR/dhclient.${{_bsub}}.pid"
  _sf="$TMP_DIR/dhclient-noop.sh"
  if [ ! -x "$_sf" ]; then
    cat > "$_sf" << 'LINIT_DHC_SF'
#!/bin/sh
exit 0
LINIT_DHC_SF
    chmod 755 "$_sf"
  fi

  # Acquire lease using isolated lease/pid file (and no-op script so main routing table/resolv.conf stay untouched)
  if command -v timeout >/dev/null 2>&1; then
    timeout 6 dhclient -1 -q -cf "$DHCLIENT_CONF" -lf "$_lf" -pf "$_pf" -sf "$_sf" "$_bsub" >/dev/null 2>&1 || true
  else
    dhclient -1 -q -cf "$DHCLIENT_CONF" -lf "$_lf" -pf "$_pf" -sf "$_sf" "$_bsub" >/dev/null 2>&1 || true
  fi

  if [ -s "$_lf" ]; then
    _ip=$(awk '/fixed-address /{{gsub(/;/,"",$2); v=$2}} END{{print v}}' "$_lf")
    _mask=$(awk '/option subnet-mask /{{gsub(/;/,"",$3); v=$3}} END{{print v}}' "$_lf")
    _gw=$(awk '/option routers /{{gsub(/[;,]/,"",$3); v=$3}} END{{print v}}' "$_lf")
    _srv=$(awk '/option dhcp-server-identifier /{{gsub(/;/,"",$3); v=$3}} END{{print v}}' "$_lf")
    _dns=$(awk '/option domain-name-servers /{{sub(/^.*domain-name-servers /,""); gsub(/[; ]/,""); v=$0}} END{{print v}}' "$_lf")
    if [ -n "$_ip" ]; then
      [ -z "$_mask" ] && _mask="255.255.255.0"
      _pfx=$(echo "$_mask" | awk -F. '{{c=0; for(i=1;i<=4;i++){{n=$i+0; while(n>0){{c+=(n%2); n=int(n/2);}}}} print c;}}')
      [ -z "$_pfx" ] && _pfx=24
      _cidr="${{_ip}}/${{_pfx}}"
      ip addr replace "$_cidr" dev "$_bsub" 2>/dev/null || true
      ip route flush table "$_tbl" 2>/dev/null || true
      while ip rule del table "$_tbl" 2>/dev/null; do :; done
      if [ -n "$_gw" ]; then
        ip route replace default via "$_gw" dev "$_bsub" table "$_tbl" 2>/dev/null || true
      fi
      ip rule add from "${{_ip}}/32" table "$_tbl" priority "$_tbl" 2>/dev/null || true

      _gw_ok=0
      _lat=""
      if [ -n "$_gw" ]; then
        _pout=$(ping -c 1 -W 1 -I "$_bsub" "$_gw" 2>/dev/null || true)
        if echo "$_pout" | grep -q 'time='; then
          _gw_ok=1
          _lat=$(echo "$_pout" | sed -nE 's/.*time=([0-9]+).*/\1/p' | head -n1)
        elif echo "$_pout" | grep -Eq '1 packets received|1 received'; then
          _gw_ok=1
        fi
      fi
      echo "${{NIC}}|${{_bsub}}|${{_cidr}}|${{_gw}}|${{_srv}}|${{_dns}}|${{_gw_ok}}|${{_lat}}" > "${{PROBE_DIR}}/${{_bsub}}.probe"
      # Immediately release DHCP lease with bounded timeout so unchosen VLAN pools are never exhausted!
      if command -v timeout >/dev/null 2>&1; then
        timeout 4 dhclient -r -q -cf "$DHCLIENT_CONF" -lf "$_lf" -pf "$_pf" -sf "$_sf" "$_bsub" >/dev/null 2>&1 || true
      else
        dhclient -r -q -cf "$DHCLIENT_CONF" -lf "$_lf" -pf "$_pf" -sf "$_sf" "$_bsub" >/dev/null 2>&1 || true
      fi
    fi
  fi
  if [ -s "$_pf" ]; then
    _dpid=$(cat "$_pf" 2>/dev/null || true)
    [ -n "$_dpid" ] && kill "$_dpid" 2>/dev/null || true
  fi
  rm -f "$_lf" "$_pf"
}}

run_vlan_batch() {{
  _batch="$1"
  _created=""
  _pids=""
  for bvid in $_batch; do
    # Short subinterface name vl.<vid> (<=7B, always <=15B IFNAMSIZ even on long NICs like enx001122334455)
    BSUB="vl.${{bvid}}"
    if ip link show "$BSUB" >/dev/null 2>&1; then
      continue
    fi
    if ip link add link "$NIC" name "$BSUB" type vlan id "$bvid" 2>/dev/null; then
      # CRITICAL: Disable IPv6 BEFORE ip link set up to eliminate IPv6 DAD/RS broadcast storm!
      BSUB_SYSCTL=$(echo "$BSUB" | tr '.' '/')
      sysctl -w "net.ipv6.conf.${{BSUB_SYSCTL}}.disable_ipv6=1" >/dev/null 2>&1 || true
      echo 1 > "/proc/sys/net/ipv6/conf/${{BSUB}}/disable_ipv6" 2>/dev/null || true
      ip link set "$BSUB" up 2>/dev/null || true
      _created="${{_created}}${{_created:+ }}$BSUB"
      if [ "$DHCP_BIN" = "udhcpc" ]; then
        LINIT_PROBE_ONLY=1 LINIT_BASE_NIC="$NIC" LINIT_PROBE_OUT_DIR="$PROBE_DIR" udhcpc -i "$BSUB" -n -q -R -t 2 -T 2 -s "$HOOK" >/dev/null 2>&1 &
      else
        probe_single_dhclient "$BSUB" "$bvid" &
      fi
      _pids="${{_pids}}${{_pids:+ }}$!"
    fi
  done
  for _p in $_pids; do
    wait "$_p" 2>/dev/null || true
  done
  for bsub in $_created; do
    if [ -f "${{PROBE_DIR}}/${{bsub}}.probe" ]; then
      IFS='|' read -r BASE_NIC IFACE CIDR GW SRV DNS_CSV GW_OK LAT < "${{PROBE_DIR}}/${{bsub}}.probe"
      VID_N="${{bsub##*.}}"
      [ -z "$BASE_NIC" ] && BASE_NIC="$NIC"
      echo "VLAN_ROW|${{BASE_NIC}}|${{VID_N}}|${{IFACE}}|1|${{CIDR}}|${{GW}}|${{SRV}}|${{DNS_CSV}}|${{GW_OK}}|0|${{LAT}}"
      rm -f "${{PROBE_DIR}}/${{bsub}}.probe"
    fi
    # Always delete temporary unchosen VLAN subinterfaces & flush their deterministic routing tables
    cleanup_vlan_sub "$bsub"
  done
}}

CNT=0
BATCH=""
for vid in $(seq "$START_V" "$END_V"); do
  if ip link show "vl.${{vid}}" >/dev/null 2>&1 || ip link show "${{NIC}}.${{vid}}" >/dev/null 2>&1; then
    continue
  fi
  BATCH="${{BATCH}}${{BATCH:+ }}$vid"
  CNT=$((CNT + 1))
  if [ "$CNT" -ge "$BATCH_LIMIT" ]; then
    run_vlan_batch "$BATCH"
    BATCH=""
    CNT=0
  fi
done
[ -n "$BATCH" ] && run_vlan_batch "$BATCH"
"#,
        nic_q = sh_quote(clean_nic),
        s = s,
        e = e,
        concurrency = VLAN_SCAN_MAX_CONCURRENCY,
        hook = hook_script
    );
    Ok(script)
}

/// 在已连接的远端主机上按需扫描指定 VLAN 区间（并发 <= 4、禁 IPv6、测完自动释放租约并清理子接口）
pub async fn exec_on_demand_vlan_scan(
    session: &ActiveSshSession,
    nic: &str,
    start_vlan: u16,
    end_vlan: u16,
    app: Option<&tauri::AppHandle>,
) -> Result<Vec<VlanScanEntry>> {
    let clean_nic = nic.trim();
    let s = start_vlan.clamp(1, 4094);
    let e = end_vlan.clamp(s, 4094);
    let script = build_on_demand_vlan_scan_script(clean_nic, s, e)?;

    emit_log(
        app,
        "info",
        "VLAN探测",
        format!(
            "正在网卡 {} 上安全定向扫描 VLAN {} ~ {}（并发限流 <= {}、禁 IPv6 DAD、测完自动释放租约）...",
            clean_nic, s, e, VLAN_SCAN_MAX_CONCURRENCY
        ),
    );

    let out = session
        .exec_privileged(&script, app, "VLAN探测")
        .await
        .context("执行按需 VLAN DHCP 扫描失败")?;
    let lines: Vec<&str> = out.stdout.lines().collect();
    let results = parse_vlan_report_lines(&lines);
    emit_log(
        app,
        "success",
        "VLAN探测",
        format!("VLAN 扫描完成，共发现 {} 个活跃网段/DHCP 接口", results.len()),
    );
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_boot_vlan_scripts_default_passive_zero_storm_and_deterministic_table() {
        let (hook, scanner) = build_boot_vlan_scanner_scripts(4094);
        // 1. Deterministic routing table 10000 + VID (no rt_idx.map race or 249 limit)
        assert!(hook.contains("10000 + _vid"));
        assert!(!hook.contains("rt_idx.map"));
        // 2. Preserves IPv6 fe80:: on deconfig
        assert!(hook.contains("ip -4 addr flush dev \"$interface\""));
        assert!(!hook.contains("\n    ip addr flush dev \"$interface\""));
        // 3. Stage 1 boot default is passive 0-packet sniff (no blind 1..4094 / 64-wide sweep!)
        assert!(scanner.contains("PASSIVE_ONLY=\"1\""));
        assert!(scanner.contains("BATCH_CONCURRENCY=4"));
        assert!(!scanner.contains("-ge 64"));
        assert!(!scanner.contains("for(v=1;v<=maxv;v++)"));
        // 4. Disables IPv6 before up and uses -t 2 -T 2 + -R release
        assert!(scanner.contains("disable_ipv6=1"));
        assert!(scanner.contains("udhcpc -i \"$_sub\" -n -q -R -t 2 -T 2"));
        // 5. No blind public internet ping timeouts
        assert!(!scanner.contains("223.5.5.5"));
        assert!(!scanner.contains("1.1.1.1"));
    }

    #[test]
    fn test_on_demand_vlan_scan_script_dhclient_ipv6_disable_and_lease_release() {
        let script = build_on_demand_vlan_scan_script("eth0", 10, 20).unwrap();
        assert!(script.contains("BATCH_LIMIT=4"));
        assert!(script.contains("disable_ipv6=1"));
        assert!(script.contains("10000 + _bvid"));
        assert!(script.contains("udhcpc -i \"$BSUB\" -n -q -R -t 2 -T 2"));
        assert!(script.contains("dhclient -1 -q"));
        assert!(script.contains("dhclient -r -q"));
        assert!(script.contains("cleanup_vlan_sub \"$bsub\""));
        assert!(!script.contains("223.5.5.5"));
        assert!(!script.contains("1.1.1.1"));
        assert!(build_on_demand_vlan_scan_script("eth0;rm -rf /", 1, 10).is_err());
    }

    #[test]
    fn test_vlan_short_subif_long_nic_gw_preserve_apparmor_and_pid_wait() {
        let (hook, scanner) = build_boot_vlan_scanner_scripts(4094);
        let on_demand = build_on_demand_vlan_scan_script("enx001122334455", 4090, 4094).unwrap();

        // 1. Short subinterface vl.<vid> (<=7B) everywhere; never infer BASE_NIC from IFACE%%.*
        assert!(scanner.contains("_sub=\"vl.${_vid}\""));
        assert!(!scanner.contains("_sub=\"${_nic}.${_vid}\""));
        assert!(!scanner.contains("BASE_NIC=\"${IFACE%%.*}\""));
        assert!(on_demand.contains("BSUB=\"vl.${bvid}\""));
        assert!(!on_demand.contains("BSUB=\"${NIC}.${bvid}\""));

        // 2. Stage 2 preserves _gwok/_lat into .lease and Stage 3 restores first reachable VLAN if no untagged net
        assert!(scanner.contains("${_gwok}|${_lat}"));
        assert!(scanner.contains("elif [ -n \"$PROBED_GW_OK\" ]; then"));
        assert!(scanner.contains("_restore_if=\"vl.${FIRST_VLAN_ID}\""));

        // 3. Explicit wait $_p (never bare wait that hangs on background zcip), grep -Eq, AppArmor /run dir, timeout 4 dhclient -r, PID cleanup
        assert!(hook.contains("grep -Eq '1 packets received|1 received'"));
        assert!(!hook.contains("grep -q '1 packets received\\|1 received'"));
        assert!(scanner.contains("grep -Eq '1 packets received|1 received'"));
        assert!(!scanner.contains("grep -q '1 packets received\\|1 received'"));
        assert!(scanner.contains("wait \"$_p\""));
        assert!(!scanner.contains("\n  wait 2>/dev/null"));
        assert!(scanner.contains("l2_vlans_${nic}.txt"));

        assert!(on_demand.contains("/run/linit-vlan-scan.XXXXXX"));
        assert!(on_demand.contains("timeout 4 dhclient -r -q"));
        assert!(on_demand.contains("kill \"$_dpid\""));
        assert!(on_demand.contains("grep -Eq '1 packets received|1 received'"));
        assert!(!on_demand.contains("grep -q '1 packets received\\|1 received'"));
        assert!(on_demand.contains("wait \"$_p\""));
        assert!(!on_demand.contains("\n  wait 2>/dev/null"));

        // 4. Multi-NIC report parsing must preserve identical short vl.<vid> across different physical NICs
        let rows = parse_vlan_report_lines(&[
            "VLAN_ROW|enx001122334455|4094|vl.4094|1|10.1.0.5/24|10.1.0.1|10.1.0.1|10.1.0.1|1|0|2",
            "VLAN_ROW|enx001122334466|4094|vl.4094|1|10.2.0.5/24|10.2.0.1|10.2.0.1|10.2.0.1|1|0|3",
        ]);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| r.nic == "enx001122334455" && r.vlan_id == Some(4094)));
        assert!(rows.iter().any(|r| r.nic == "enx001122334466" && r.vlan_id == Some(4094)));
    }
}

