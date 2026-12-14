#!/usr/bin/env bash
# Whole-home transparent Porta VPN router gateway helper for Linux / Raspberry Pi.
#
# Installs or removes an owned nftables table (inet porta_router_gw) that:
#   - forwards LAN client traffic into the Porta TUN interface (default: porta0),
#   - applies TCP MSS clamping to avoid Path MTU blackholes,
#   - masquerades LAN subnets onto the Porta TUN address, and
#   - enforces a fail-closed kill-switch blocking LAN -> WAN leaks if porta0 drops.
#
# Usage:
#   sudo scripts/router-gateway.sh up     --lan-if eth1 --wan-if eth0 [--tun-if porta0]
#   sudo scripts/router-gateway.sh down
#   sudo scripts/router-gateway.sh status
#   sudo scripts/router-gateway.sh install --lan-if eth1 --wan-if eth0 --profile-file /etc/porta-router/profile.uri [--tun-if porta0] [--bypass-china] [--local-proxy 0.0.0.0:1080]
#   sudo scripts/router-gateway.sh uninstall
set -euo pipefail

NFT_TABLE="porta_router_gw"
CONFIG_FILE="/etc/porta-router/router.conf"
SERVICE_NAME="porta-router-gateway.service"

die() {
  echo "router-gateway: $*" >&2
  exit 1
}

valid_ifname() {
  [[ $1 =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

require_root() {
  [[ $EUID -eq 0 ]] || die "run this command with sudo/root"
}

apply_up() {
  local lan_if=$1
  local wan_if=$2
  local tun_if=$3

  valid_ifname "$lan_if" || die "invalid --lan-if: $lan_if"
  valid_ifname "$wan_if" || die "invalid --wan-if: $wan_if"
  valid_ifname "$tun_if" || die "invalid --tun-if: $tun_if"
  [[ $lan_if != "$wan_if" ]] || die "--lan-if and --wan-if must be distinct interfaces"
  command -v nft >/dev/null 2>&1 || die "nftables (nft) is required"

  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

  nft -f - <<EOF
table inet ${NFT_TABLE}
delete table inet ${NFT_TABLE}
table inet ${NFT_TABLE} {
  comment "porta-managed-router-gateway"
  chain forward {
    type filter hook forward priority filter - 5; policy accept;
    # Fail-closed kill-switch evaluated before established/related so even
    # pre-existing LAN -> WAN connections cannot leak around the VPN tunnel.
    iifname "${lan_if}" oifname "${wan_if}" counter drop
    iifname "${lan_if}" oifname "${tun_if}" tcp flags syn tcp option maxseg size set rt mtu
    iifname "${lan_if}" oifname "${tun_if}" accept
    iifname "${tun_if}" oifname "${lan_if}" ct state established,related accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    iifname "${lan_if}" oifname "${tun_if}" masquerade
  }
}
EOF
  echo "router-gateway: active (LAN=${lan_if} -> TUN=${tun_if}, kill-switch blocking ${lan_if} -> ${wan_if})"
}

apply_down() {
  if command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE"
    echo "router-gateway: removed nftables table inet ${NFT_TABLE}"
  else
    echo "router-gateway: nftables table inet ${NFT_TABLE} is not present"
  fi
}

show_status() {
  if command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    echo "nftables table inet ${NFT_TABLE}: ACTIVE"
    nft list table inet "$NFT_TABLE"
  else
    echo "nftables table inet ${NFT_TABLE}: INACTIVE"
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files "$SERVICE_NAME" >/dev/null 2>&1; then
    systemctl is-active "$SERVICE_NAME" || true
  fi
}

cmd=${1:-}
if [[ -z $cmd || $cmd == --help || $cmd == -h ]]; then
  sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
fi
shift

lan_if=""
wan_if=""
tun_if="porta0"
profile_file="/etc/porta-router/profile.uri"
bypass_china=false
local_proxy=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --lan-if) [[ $# -ge 2 ]] || die "--lan-if requires a value"; lan_if=$2; shift 2 ;;
    --wan-if) [[ $# -ge 2 ]] || die "--wan-if requires a value"; wan_if=$2; shift 2 ;;
    --tun-if) [[ $# -ge 2 ]] || die "--tun-if requires a value"; tun_if=$2; shift 2 ;;
    --profile-file) [[ $# -ge 2 ]] || die "--profile-file requires a value"; profile_file=$2; shift 2 ;;
    --local-proxy) [[ $# -ge 2 ]] || die "--local-proxy requires a value"; local_proxy=$2; shift 2 ;;
    --bypass-china) bypass_china=true; shift ;;
    *) die "unknown option: $1" ;;
  esac
done

case "$cmd" in
  up)
    require_root
    if [[ -z $lan_if && -r $CONFIG_FILE ]]; then
      # shellcheck disable=SC1090
      source "$CONFIG_FILE"
      lan_if=${PORTA_ROUTER_LAN_IF:-}
      wan_if=${PORTA_ROUTER_WAN_IF:-}
      tun_if=${PORTA_ROUTER_TUN_IF:-porta0}
    fi
    [[ -n $lan_if && -n $wan_if ]] || die "up requires --lan-if and --wan-if (or $CONFIG_FILE)"
    apply_up "$lan_if" "$wan_if" "$tun_if"
    ;;
  down)
    require_root
    apply_down
    ;;
  status)
    show_status
    ;;
  install)
    require_root
    [[ -n $lan_if && -n $wan_if ]] || die "install requires --lan-if and --wan-if"
    valid_ifname "$lan_if" || die "invalid --lan-if: $lan_if"
    valid_ifname "$wan_if" || die "invalid --wan-if: $wan_if"
    valid_ifname "$tun_if" || die "invalid --tun-if: $tun_if"
    [[ -r $profile_file ]] || die "missing readable profile file: $profile_file"

    repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
    install -d -m 0700 /etc/porta-router
    if [[ $(realpath "$profile_file") != "/etc/porta-router/profile.uri" ]]; then
      install -m 0600 "$profile_file" /etc/porta-router/profile.uri
    else
      chmod 0600 /etc/porta-router/profile.uri
    fi

    extra_args=("--allow-lan" "--interface" "$tun_if")
    if $bypass_china; then
      die "--bypass-china is incompatible with the strict LAN->WAN kill-switch; route all LAN clients through the tunnel or use per-client profiles"
    fi
    if [[ -n $local_proxy ]]; then
      extra_args+=("--local-proxy" "$local_proxy")
    fi
    {
      printf 'PORTA_ROUTER_LAN_IF=%q\n' "$lan_if"
      printf 'PORTA_ROUTER_WAN_IF=%q\n' "$wan_if"
      printf 'PORTA_ROUTER_TUN_IF=%q\n' "$tun_if"
      printf 'PORTA_ROUTER_EXTRA_ARGS=%q\n' "${extra_args[*]}"
    } >"$CONFIG_FILE"
    chmod 0600 "$CONFIG_FILE"

    install -m 0755 "$repo_root/scripts/router-gateway.sh" /usr/local/sbin/porta-router-gateway
    install -m 0644 "$repo_root/deploy/porta-router-gateway.service" "/etc/systemd/system/${SERVICE_NAME}"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME"
    systemctl restart "$SERVICE_NAME"
    echo "router-gateway: installed and started ${SERVICE_NAME}"
    ;;
  uninstall)
    require_root
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop "$SERVICE_NAME" 2>/dev/null || true
      systemctl disable "$SERVICE_NAME" 2>/dev/null || true
      rm -f "/etc/systemd/system/${SERVICE_NAME}"
      systemctl daemon-reload || true
    fi
    apply_down
    rm -f /usr/local/sbin/porta-router-gateway
    echo "router-gateway: uninstalled (preserved /etc/porta-router for backup)"
    ;;
  *)
    die "unknown command: $cmd (expected up, down, status, install, or uninstall)"
    ;;
esac
