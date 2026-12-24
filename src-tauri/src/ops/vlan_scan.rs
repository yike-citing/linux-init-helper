use crate::models::VlanScanEntry;
use crate::ops::shell_util::sh_quote;
use crate::ssh::{emit_log, ActiveSshSession};
use anyhow::{Context, Result};
use std::collections::HashSet;

/// 生成用于 Minimal Live ISO 的开机 `VLAN 1..4094` DHCP 与连通性扫描双脚本：
/// 返回 `(udhcpc_hook_script, main_vlan_scan_script)`
pub fn build_boot_vlan_scanner_scripts(max_vlan: u16) -> (String, String) {
    let clamped_max = max_vlan.clamp(1, 4094);

    let dhcp_hook = r#"#!/bin/sh
# LinuxInitLive udhcpc hook: configures per-VLAN IP & source-based policy routing
# so Windows Console can SSH into ANY discovered VLAN IP without asymmetric routing loss.
set -u
STATE_DIR="/run/linux-init"
LEASE_DIR="$STATE_DIR/leases"
mkdir -p "$LEASE_DIR"

[ -z "${interface:-}" ] && exit 0

case "${1:-}" in
  deconfig)
    # Flush IPv4 only — NEVER wipe IPv6 fe80:: link-local addresses needed for zero-DHCP L2 SSH!
    ip -4 addr flush dev "$interface" 2>/dev/null || true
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

    # Assign deterministic policy routing table index (100..250) per active interface
    IDX_FILE="$STATE_DIR/rt_idx.map"
    touch "$IDX_FILE"
    TBL=$(awk -F'|' -v i="$interface" '$1==i{print $2; exit}' "$IDX_FILE")
    if [ -z "$TBL" ]; then
      LAST=$(awk -F'|' 'BEGIN{m=100} $2+0>m{m=$2+0} END{print m}' "$IDX_FILE")
      TBL=$((LAST + 1))
      [ "$TBL" -gt 249 ] && TBL=249
      echo "${interface}|${TBL}" >> "$IDX_FILE"
    fi
    PRIO=$((1000 + TBL))

    ip rule del from "${ip}/32" table "$TBL" 2>/dev/null || true
    ip route flush table "$TBL" 2>/dev/null || true
    if [ -n "$GW" ]; then
      ip route replace default via "$GW" dev "$interface" table "$TBL" 2>/dev/null || true
      # If main routing table has no default route yet, set this temporarily
      if ! ip -4 route show default 2>/dev/null | grep -q '^default '; then
        ip route replace default via "$GW" dev "$interface" metric "$TBL" 2>/dev/null || true
      fi
    fi
    ip rule add from "${ip}/32" table "$TBL" priority "$PRIO" 2>/dev/null || true

    # Persist DNS if resolv.conf is empty
    if [ -n "${dns:-}" ] && ! grep -q '^nameserver ' /etc/resolv.conf 2>/dev/null; then
      for d in $dns; do
        echo "nameserver $d" >> /etc/resolv.conf
      done
    fi

    echo "${interface}|${ip}/${PFX}|${GW}|${SRV}|${DNS_CSV}" > "${LEASE_DIR}/${interface}.lease"
    # Immediately update tty1/issue banner and mDNS metadata without waiting for VLAN sweep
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
# LinuxInitLive Auto Network & VLAN 1..{max_vlan} DHCP + Connectivity Scanner
set -u
MAX_VLAN={max_vlan}
STATE_DIR="/run/linux-init"
LEASE_DIR="$STATE_DIR/leases"
HOOK="/usr/local/libexec/linux-init-dhcp-probe.sh"
REPORT_TSV="$STATE_DIR/vlan_report.tsv"
REPORT_JSON="$STATE_DIR/vlan_report.json"

mkdir -p "$LEASE_DIR"
# Keep untagged leases obtained during fast bootstrap; only clear stale tagged VLAN leases & report
rm -f "$LEASE_DIR"/*.*.lease "$REPORT_TSV" "$REPORT_JSON"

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

# Give PHY link negotiation up to 3 seconds
sleep 2

echo "[VLAN-SCAN] Stage 1: 探测 Untagged 原生 DHCP (${{PHYS_NICS}})..." > /dev/tty1 2>/dev/null || true
for nic in $PHYS_NICS; do
  if ip -4 addr show dev "$nic" 2>/dev/null | grep -q 'inet ' && [ -f "${{LEASE_DIR}}/${{nic}}.lease" ]; then
    echo "[VLAN-SCAN] 保留 $nic 已有租约，跳过重刷以防断流/丢 fe80::" > /dev/tty1 2>/dev/null || true
    continue
  fi
  # Try fast foreground first; if switch STP/DHCP is slow, fork background udhcpc -b to keep retrying!
  if ! udhcpc -i "$nic" -n -q -t 4 -T 1 -s "$HOOK" >/dev/null 2>&1; then
    if ! ps w 2>/dev/null | grep -q "udhcpc -i ${{nic}} "; then
      udhcpc -i "$nic" -t 4 -T 1 -A 3 -b -s "$HOOK" >/dev/null 2>&1 || true
    fi
  fi
done

# Immediate zero-DHCP APIPA (169.254.x.x) fallback without blocking behind VLAN sweep
if ! ls "$LEASE_DIR"/*.lease >/dev/null 2>&1 && command -v zcip >/dev/null 2>&1 && [ -x /usr/local/libexec/linux-init-zcip-hook.sh ]; then
  for nic in $PHYS_NICS; do
    CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 1)
    [ "$CARRIER" = "0" ] && continue
    ps w 2>/dev/null | grep -q "zcip .*${{nic}}" || zcip -q "$nic" /usr/local/libexec/linux-init-zcip-hook.sh >/dev/null 2>&1 &
  done
fi

# Stage 2: Priority common enterprise VLANs first, then remaining 1..MAX_VLAN in 64-wide batches
PRIORITY_LIST="2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 30 40 50 60 70 80 90 99 100 101 102 103 104 105 106 107 108 109 110 120 150 172 192 200 250 254 300 400 500 600 700 800 900 999 1000 1001 2000 3000 4000"

probe_vlan_batch() {{
  _nic="$1"
  _batch="$2"
  _created=""
  for _vid in $_batch; do
    _sub="${{_nic}}.${{_vid}}"
    if ip link add link "$_nic" name "$_sub" type vlan id "$_vid" 2>/dev/null; then
      ip link set "$_sub" up 2>/dev/null || true
      _created="${{_created}}${{_created:+ }}$_sub"
      udhcpc -i "$_sub" -n -q -t 1 -T 1 -s "$HOOK" >/dev/null 2>&1 &
    fi
  done
  wait 2>/dev/null || true
  for _sub in $_created; do
    if [ ! -f "${{LEASE_DIR}}/${{_sub}}.lease" ]; then
      ip link del "$_sub" 2>/dev/null || true
    fi
  done
}}

if [ "$MAX_VLAN" -ge 2 ]; then
  # Pick primary link-up NIC (or scan all link-up physical NICs)
  for nic in $PHYS_NICS; do
    CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 1)
    [ "$CARRIER" = "0" ] && continue

    echo "[VLAN-SCAN] Stage 2: 并发探测 $nic 上 VLAN 1..${{MAX_VLAN}} DHCP..." > /dev/tty1 2>/dev/null || true
    # Pure L2 passive sniff (802.1Q VLAN tags + LLDP switch port hint) before active sweep
    if [ -x /usr/local/bin/linux-init-l2-sniff ]; then
      /usr/local/bin/linux-init-l2-sniff "$nic" >/dev/null 2>&1 || true
    fi
    SNIFFED_VLANS=""
    [ -f /run/linux-init/l2_vlans.txt ] && SNIFFED_VLANS=$(cat /run/linux-init/l2_vlans.txt 2>/dev/null || true)
    SEEN_FILE="$STATE_DIR/seen_${{nic}}.tmp"
    : > "$SEEN_FILE"

    BATCH=""
    CNT=0
    for vid in $SNIFFED_VLANS $PRIORITY_LIST; do
      if [ "$MAX_VLAN" -lt 256 ] && [ "$vid" -gt "$MAX_VLAN" ]; then continue; fi
      grep -qx "$vid" "$SEEN_FILE" 2>/dev/null && continue
      echo "$vid" >> "$SEEN_FILE"
      BATCH="${{BATCH}}${{BATCH:+ }}$vid"
      CNT=$((CNT + 1))
      if [ "$CNT" -ge 64 ]; then
        probe_vlan_batch "$nic" "$BATCH"
        BATCH=""
        CNT=0
      fi
    done
    [ -n "$BATCH" ] && probe_vlan_batch "$nic" "$BATCH"

    # Full sweep for remaining VLAN IDs
    if [ "$MAX_VLAN" -gt 10 ]; then
      awk -v maxv="$MAX_VLAN" 'NR==FNR{{seen[$1]=1; next}} END{{for(v=1;v<=maxv;v++) if(!seen[v]) print v}}' "$SEEN_FILE" /dev/null > "${{SEEN_FILE}}.rem"
      BATCH=""
      CNT=0
      while read -r vid; do
        [ -z "$vid" ] && continue
        BATCH="${{BATCH}}${{BATCH:+ }}$vid"
        CNT=$((CNT + 1))
        if [ "$CNT" -ge 64 ]; then
          probe_vlan_batch "$nic" "$BATCH"
          BATCH=""
          CNT=0
        fi
      done < "${{SEEN_FILE}}.rem"
      [ -n "$BATCH" ] && probe_vlan_batch "$nic" "$BATCH"
      rm -f "${{SEEN_FILE}}.rem"
    fi
    rm -f "$SEEN_FILE"
  done
fi

# Stage 3: Verify 3-tier connectivity for every discovered lease & build report
BEST_NET_IF=""
BEST_NET_GW=""
: > "$REPORT_TSV"
JSON_ITEMS=""

for lf in "$LEASE_DIR"/*.lease; do
  [ -f "$lf" ] || continue
  IFS='|' read -r IFACE CIDR GW SRV DNS_CSV < "$lf"
  [ -z "$IFACE" ] && continue
  case "$IFACE" in
    *.*)
      BASE_NIC="${{IFACE%%.*}}"
      VID="${{IFACE##*.}}"
      ;;
    *)
      BASE_NIC="$IFACE"
      VID=""
      ;;
  esac
  GW_OK=0
  NET_OK=0
  LAT_MS=""
  if [ -n "$GW" ]; then
    if ping -c 1 -W 1 -I "$IFACE" "$GW" >/dev/null 2>&1; then
      GW_OK=1
    fi
  fi
  if [ "$GW_OK" = "1" ]; then
    P_OUT=$(ping -c 1 -W 1 -I "$IFACE" 223.5.5.5 2>/dev/null || ping -c 1 -W 1 -I "$IFACE" 1.1.1.1 2>/dev/null || true)
    if echo "$P_OUT" | grep -q 'time='; then
      NET_OK=1
      LAT_MS=$(echo "$P_OUT" | sed -nE 's/.*time=([0-9]+).*/\1/p' | head -n1)
      if [ -z "$BEST_NET_IF" ]; then
        BEST_NET_IF="$IFACE"
        BEST_NET_GW="$GW"
      fi
    fi
  fi

  echo "VLAN_ROW|${{BASE_NIC}}|${{VID}}|${{IFACE}}|1|${{CIDR}}|${{GW}}|${{SRV}}|${{DNS_CSV}}|${{GW_OK}}|${{NET_OK}}|${{LAT_MS}}" >> "$REPORT_TSV"
  ITEM_JSON="{{\"nic\":\"${{BASE_NIC}}\",\"vlan_id\":${{VID:-null}},\"interface\":\"${{IFACE}}\",\"cidr\":\"${{CIDR}}\",\"gateway\":\"${{GW}}\",\"gw_ok\":${{GW_OK}},\"net_ok\":${{NET_OK}},\"lat_ms\":${{LAT_MS:-null}}}}"
  JSON_ITEMS="${{JSON_ITEMS}}${{JSON_ITEMS:+,}}${{ITEM_JSON}}"
done

if [ -n "$BEST_NET_IF" ] && [ -n "$BEST_NET_GW" ]; then
  ip route replace default via "$BEST_NET_GW" dev "$BEST_NET_IF" metric 10 2>/dev/null || true
fi

echo "[${{JSON_ITEMS}}]" > "$REPORT_JSON"

# Zero-DHCP fallback: start BusyBox zcip (169.254.x.x APIPA) so L2 direct-cable peers stay reachable
if [ ! -s "$REPORT_TSV" ] && command -v zcip >/dev/null 2>&1 && [ -x /usr/local/libexec/linux-init-zcip-hook.sh ]; then
  for nic in $PHYS_NICS; do
    CARRIER=$(cat "/sys/class/net/${{nic}}/carrier" 2>/dev/null || echo 1)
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
  echo "  Linux 初始化助手 — 裸机装机 Live 引导环境 (VLAN 自动探测完成)"
  echo "  主机名 (mDNS): $(hostname 2>/dev/null).local   SSH 端口: 22"
  echo "------------------------------------------------------------------"
  if [ -s "$REPORT_TSV" ]; then
    printf "  %-10s %-8s %-19s %-15s %-6s %-6s\n" "接口" "VLAN" "IPv4/CIDR" "网关" "网关" "外网"
    while IFS='|' read -r _tag _nic _vid _if _dhcp _cidr _gw _srv _dns _gwok _netok _lat; do
      [ -z "$_vid" ] && _vid="Untag"
      [ "$_gwok" = "1" ] && _gs="OK" || _gs="--"
      [ "$_netok" = "1" ] && _ns="OK" || _ns="--"
      printf "  %-10s %-8s %-19s %-15s %-6s %-6s\n" "$_if" "$_vid" "$_cidr" "$_gw" "$_gs" "$_ns"
    done < "$REPORT_TSV"
  else
    echo "  未获取到任何 DHCP 地址，请检查网线或手动配置网络。"
  fi
  echo "=================================================================="
}} > /dev/tty1 2>/dev/null || true
"#,
        max_vlan = clamped_max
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
        if interface_name.is_empty() || !seen.insert(interface_name.clone()) {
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

/// 在已连接的远端主机上按需扫描指定 VLAN 区间（不破坏现有网卡配置）
pub async fn exec_on_demand_vlan_scan(
    session: &ActiveSshSession,
    nic: &str,
    start_vlan: u16,
    end_vlan: u16,
    app: Option<&tauri::AppHandle>,
) -> Result<Vec<VlanScanEntry>> {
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

    emit_log(
        app,
        "info",
        "VLAN探测",
        format!("正在网卡 {} 上扫描 VLAN {} ~ {} 的 DHCP 与连通性...", clean_nic, s, e),
    );

    let script = format!(
        r#"set -u
export LANG=C LC_ALL=C
NIC={nic_q}
START_V={s}
END_V={e}
TMP_DIR=$(mktemp -d /tmp/vlan-scan.XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT
HOOK="$TMP_DIR/dhcp-hook.sh"
cat > "$HOOK" << 'LINIT_HOOK_EOF'
{hook}
LINIT_HOOK_EOF
chmod 755 "$HOOK"
modprobe 8021q 2>/dev/null || true

# Use existing leases if running on LinuxInitLive
if [ -f /run/linux-init/vlan_report.tsv ]; then
  cat /run/linux-init/vlan_report.tsv
fi

# Check DHCP client availability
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

if [ "$DHCP_BIN" = "udhcpc" ]; then
  LEASE_DIR="/run/linux-init/leases"
  mkdir -p "$LEASE_DIR"
  CNT=0
  BATCH=""
  for vid in $(seq "$START_V" "$END_V"); do
    SUB="${{NIC}}.${{vid}}"
    if ip link show "$SUB" >/dev/null 2>&1; then
      continue
    fi
    BATCH="${{BATCH}}${{BATCH:+ }}$vid"
    CNT=$((CNT + 1))
    if [ "$CNT" -ge 32 ]; then
      CREATED=""
      for bvid in $BATCH; do
        BSUB="${{NIC}}.${{bvid}}"
        if ip link add link "$NIC" name "$BSUB" type vlan id "$bvid" 2>/dev/null; then
          ip link set "$BSUB" up 2>/dev/null || true
          CREATED="${{CREATED}}${{CREATED:+ }}$BSUB"
          udhcpc -i "$BSUB" -n -q -t 1 -T 1 -s "$HOOK" >/dev/null 2>&1 &
        fi
      done
      wait 2>/dev/null || true
      for bsub in $CREATED; do
        if [ ! -f "${{LEASE_DIR}}/${{bsub}}.lease" ]; then
          ip link del "$bsub" 2>/dev/null || true
        else
          IFS='|' read -r IFACE CIDR GW SRV DNS_CSV < "${{LEASE_DIR}}/${{bsub}}.lease"
          VID_N="${{IFACE##*.}}"
          GW_OK=0; NET_OK=0; LAT=""
          [ -n "$GW" ] && ping -c 1 -W 1 -I "$IFACE" "$GW" >/dev/null 2>&1 && GW_OK=1
          if [ "$GW_OK" = "1" ]; then
            PO=$(ping -c 1 -W 1 -I "$IFACE" 223.5.5.5 2>/dev/null || true)
            if echo "$PO" | grep -q 'time='; then
              NET_OK=1
              LAT=$(echo "$PO" | sed -nE 's/.*time=([0-9]+).*/\1/p' | head -n1)
            fi
          fi
          echo "VLAN_ROW|${{NIC}}|${{VID_N}}|${{IFACE}}|1|${{CIDR}}|${{GW}}|${{SRV}}|${{DNS_CSV}}|${{GW_OK}}|${{NET_OK}}|${{LAT}}"
        fi
      done
      BATCH=""
      CNT=0
    fi
  done
  if [ -n "$BATCH" ]; then
    CREATED=""
    for bvid in $BATCH; do
      BSUB="${{NIC}}.${{bvid}}"
      if ip link add link "$NIC" name "$BSUB" type vlan id "$bvid" 2>/dev/null; then
        ip link set "$BSUB" up 2>/dev/null || true
        CREATED="${{CREATED}}${{CREATED:+ }}$BSUB"
        udhcpc -i "$BSUB" -n -q -t 1 -T 1 -s "$HOOK" >/dev/null 2>&1 &
      fi
    done
    wait 2>/dev/null || true
    for bsub in $CREATED; do
      if [ ! -f "${{LEASE_DIR}}/${{bsub}}.lease" ]; then
        ip link del "$bsub" 2>/dev/null || true
      else
        IFS='|' read -r IFACE CIDR GW SRV DNS_CSV < "${{LEASE_DIR}}/${{bsub}}.lease"
        VID_N="${{IFACE##*.}}"
        GW_OK=0; NET_OK=0; LAT=""
        [ -n "$GW" ] && ping -c 1 -W 1 -I "$IFACE" "$GW" >/dev/null 2>&1 && GW_OK=1
        if [ "$GW_OK" = "1" ]; then
          PO=$(ping -c 1 -W 1 -I "$IFACE" 223.5.5.5 2>/dev/null || true)
          if echo "$PO" | grep -q 'time='; then
            NET_OK=1
            LAT=$(echo "$PO" | sed -nE 's/.*time=([0-9]+).*/\1/p' | head -n1)
          fi
        fi
        echo "VLAN_ROW|${{NIC}}|${{VID_N}}|${{IFACE}}|1|${{CIDR}}|${{GW}}|${{SRV}}|${{DNS_CSV}}|${{GW_OK}}|${{NET_OK}}|${{LAT}}"
      fi
    done
  fi
fi
"#,
        nic_q = sh_quote(clean_nic),
        s = s,
        e = e,
        hook = hook_script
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
