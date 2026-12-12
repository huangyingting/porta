#!/usr/bin/env bash
# Turns this host into a transport relay for a Porta gateway: it forwards
# TCP and UDP on one port, unchanged, to the gateway. Clients keep the
# gateway's URL and dial the relay with --relay-address (or a profile's
# Relay address). Traffic stays encrypted end to end: the relay never holds
# tokens, TLS keys or tunnel traffic, and the gateway is still the exit.
#
# Usage:
#   sudo scripts/relay.sh up GATEWAY_IP:PORT [--port PORT] [--allow CIDR[,CIDR...]] [--persist]
#   sudo scripts/relay.sh down
#   sudo scripts/relay.sh status
#
# --port     the port clients dial on this host (default: the gateway's port)
# --allow    accept only these client networks (default: any)
# --persist  restore the relay at boot with a porta-relay systemd service
set -euo pipefail

table=porta_relay
rules=/etc/porta-relay.nft
unit=/etc/systemd/system/porta-relay.service
sysctl_file=/etc/sysctl.d/90-porta-relay.conf

die() { echo "relay.sh: $*" >&2; exit 2; }
usage() { sed -n '9,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

[[ $# -ge 1 ]] || usage
action=$1
shift
[[ $EUID -eq 0 ]] || die "run with sudo"
command -v nft >/dev/null || die "nft (nftables) is required"

state_dir=${PORTA_RELAY_STATE_DIR:-/run/porta-relay}

case $action in
  down)
    nft delete table inet "$table" 2>/dev/null || true
    if [[ -f $state_dir/sysctl.prev ]]; then
      while IFS='=' read -r key val; do
        [[ -n $key && -n $val ]] && sysctl -qw "$key=$val" 2>/dev/null || true
      done <"$state_dir/sysctl.prev"
      rm -rf "$state_dir"
    fi
    if [[ -f $unit ]]; then
      systemctl disable --now porta-relay.service >/dev/null 2>&1 || true
      rm -f "$unit" "$rules" "$sysctl_file"
      systemctl daemon-reload
    fi
    echo "relay removed"
    exit 0
    ;;
  status)
    nft list table inet "$table" 2>/dev/null || { echo "no relay is configured"; exit 1; }
    exit 0
    ;;
  up) ;;
  *) usage ;;
esac

[[ $# -ge 1 ]] || usage
target=$1
shift
listen_port=
allow=
persist=false
while [[ $# -gt 0 ]]; do
  case $1 in
    --port) [[ $# -ge 2 ]] || usage; listen_port=$2; shift 2 ;;
    --port=*) listen_port=${1#*=}; shift ;;
    --allow) [[ $# -ge 2 ]] || usage; allow=$2; shift 2 ;;
    --allow=*) allow=${1#*=}; shift ;;
    --persist) persist=true; shift ;;
    *) usage ;;
  esac
done

valid_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535)); }
if [[ $target =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}):([0-9]+)$ ]]; then
  family=ip
  gateway=${BASH_REMATCH[1]}
  gateway_port=${BASH_REMATCH[3]}
  IFS=. read -r a b c d <<<"$gateway"
  for octet in "$a" "$b" "$c" "$d"; do
    ((10#$octet <= 255)) || die "invalid gateway address $gateway"
  done
  destination="$gateway:$gateway_port"
elif [[ $target =~ ^\[([0-9A-Fa-f:.]+)\]:([0-9]+)$ ]]; then
  family=ip6
  gateway=${BASH_REMATCH[1]}
  gateway_port=${BASH_REMATCH[2]}
  destination="[$gateway]:$gateway_port"
else
  die "the gateway must be IP:PORT or [IPv6]:PORT, such as 203.0.113.10:8443"
fi
valid_port "$gateway_port" || die "invalid gateway port $gateway_port"
listen_port=${listen_port:-$gateway_port}
valid_port "$listen_port" || die "invalid --port $listen_port"

source_match=
if [[ -n $allow ]]; then
  for network in ${allow//,/ }; do
    if [[ $family == ip ]]; then
      [[ $network =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || die "invalid --allow network $network"
    else
      [[ $network =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]] || die "invalid --allow network $network"
    fi
  done
  source_match="$family saddr { ${allow//,/, } } "
fi

# Clients dial this host; the gateway sees the relay as their address, so
# replies come back through it. New flows are rate limited to blunt floods.
ruleset=$(cat <<EOF
table inet $table {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    meta nfproto $([[ $family == ip ]] && echo ipv4 || echo ipv6) meta l4proto { tcp, udp } th dport $listen_port ${source_match}dnat $family to $destination
  }
  chain forward {
    type filter hook forward priority filter - 1; policy accept;
    ct status dnat $family daddr $gateway meta l4proto { tcp, udp } th dport $gateway_port ct state new limit rate over 200/second burst 400 packets drop
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ct status dnat $family daddr $gateway meta l4proto { tcp, udp } th dport $gateway_port masquerade
  }
}
EOF
)

existing_tables=$(nft list tables 2>/dev/null || true)
{
  if grep -qx "table inet $table" <<<"$existing_tables"; then
    printf 'delete table inet %s\n' "$table"
  fi
  printf '%s\n' "$ruleset"
} | nft -f -
umask 077
mkdir -p "$state_dir"
touch "$state_dir/sysctl.prev"
extra_sysctl_line=
extra_exec_start=
if [[ $family == ip ]]; then
  forwarding=net.ipv4.ip_forward
  if ! grep -q "^$forwarding=" "$state_dir/sysctl.prev"; then
    prev_fwd=$(sysctl -n "$forwarding" 2>/dev/null || echo 0)
    printf '%s=%s\n' "$forwarding" "$prev_fwd" >>"$state_dir/sysctl.prev"
  fi
else
  forwarding=net.ipv6.conf.all.forwarding
  egress_if=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)
  if ! grep -q "^$forwarding=" "$state_dir/sysctl.prev"; then
    prev_fwd=$(sysctl -n "$forwarding" 2>/dev/null || echo 0)
    printf '%s=%s\n' "$forwarding" "$prev_fwd" >>"$state_dir/sysctl.prev"
  fi
  if [[ -n $egress_if && $egress_if =~ ^[A-Za-z0-9_.:-]{1,15}$ ]]; then
    ra_key="net.ipv6.conf.$egress_if.accept_ra"
    if ! grep -q "^$ra_key=" "$state_dir/sysctl.prev"; then
      prev_ra=$(sysctl -n "$ra_key" 2>/dev/null || echo 1)
      printf '%s=%s\n' "$ra_key" "$prev_ra" >>"$state_dir/sysctl.prev"
    fi
  fi
  if [[ -n $egress_if && $egress_if =~ ^[A-Za-z0-9_.:-]{1,15}$ ]]; then
    ra_key="net.ipv6.conf.$egress_if.accept_ra"
    cur_ra=$(sysctl -n "$ra_key" 2>/dev/null || echo 1)
    saved_ra_was_one=false
    if [[ -f $state_dir/sysctl.prev ]] && grep -qx "$ra_key=1" "$state_dir/sysctl.prev"; then
      saved_ra_was_one=true
    fi
    if [[ $cur_ra == 1 || ($cur_ra == 2 && $saved_ra_was_one == true) ]]; then
      sysctl -qw "$ra_key=2"
      extra_sysctl_line="$ra_key = 2"
      extra_exec_start="ExecStart=/usr/sbin/sysctl -qw $ra_key=2"
    fi
  fi
fi
sysctl -qw "$forwarding=1"

if [[ $persist == true ]]; then
  command -v systemctl >/dev/null || die "--persist needs systemd"
  printf '%s\n' "$ruleset" >"$rules"
  {
    [[ -n $extra_sysctl_line ]] && printf '%s\n' "$extra_sysctl_line"
    printf '%s = 1\n' "$forwarding"
  } >"$sysctl_file"
  cat >"$unit" <<EOF
[Unit]
Description=Porta transport relay to $destination
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
${extra_exec_start:+$extra_exec_start
}ExecStart=/usr/sbin/sysctl -qw $forwarding=1
ExecStart=/usr/sbin/nft -f $rules
ExecStop=/usr/sbin/nft delete table inet $table

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable porta-relay.service >/dev/null
fi

echo "relaying TCP and UDP port $listen_port to $destination${allow:+ for $allow}"
echo "clients: keep the gateway URL and set the relay address to <this host's IP>:$listen_port"
