#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: sudo $0 <tun-interface> <gateway-cidr> <pool-cidr> <external-interface> <public-port> [--upstream-interface IF] [--exit-interface IF]... [--local-exit] [--client-host-access] [--allow-smtp] [--ipv6 GATEWAY6-CIDR POOL6-CIDR [--ipv6-routed]]" >&2
  echo "example: sudo $0 porta0 10.66.0.1/24 10.66.0.0/24 eth0 8443" >&2
  echo "dual stack: sudo $0 porta0 10.66.0.1/24 10.66.0.0/24 eth0 8443 --ipv6 fd66::1/64 fd66::/64" >&2
  echo "cascade relay: sudo $0 porta0 10.66.0.1/24 10.66.0.0/24 eth0 8443 --upstream-interface porta-up0" >&2
  exit 2
}
[[ $# -ge 5 ]] || usage

tun_interface=$1
gateway_cidr=$2
pool_cidr=$3
external_interface=$4
public_port=$5
shift 5
upstream_interface=
exit_interfaces=()
local_exit=false
client_host_access=false
allow_smtp=false
ipv6_gateway=
ipv6_pool=
ipv6_routed=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --upstream-interface)
      [[ $# -ge 2 && -z $upstream_interface ]] || usage
      upstream_interface=$2
      shift 2
      ;;
    --exit-interface)
      [[ $# -ge 2 && ${#exit_interfaces[@]} -lt 8 ]] || usage
      exit_interfaces+=("$2")
      shift 2
      ;;
    --local-exit) local_exit=true; shift ;;
    --client-host-access) client_host_access=true; shift ;;
    --allow-smtp) allow_smtp=true; shift ;;
    --ipv6)
      [[ $# -ge 3 && -z $ipv6_pool ]] || usage
      ipv6_gateway=$2
      ipv6_pool=$3
      shift 3
      ;;
    --ipv6-routed) ipv6_routed=true; shift ;;
    *) usage ;;
  esac
done
if [[ -n $ipv6_pool ]]; then
  [[ $ipv6_gateway =~ ^[0-9A-Fa-f:]+/[0-9]{1,3}$ && $ipv6_pool =~ ^[0-9A-Fa-f:]+/[0-9]{1,3}$ ]] || {
    echo "invalid IPv6 gateway or pool CIDR" >&2
    exit 2
  }
  # The next hop of a cascade relay carries IPv4 only; IPv6 would leave
  # through this host instead.
  [[ -z $upstream_interface ]] || {
    echo "--ipv6 is not supported with --upstream-interface" >&2
    exit 2
  }
elif $ipv6_routed; then
  echo "--ipv6-routed requires --ipv6" >&2
  exit 2
fi
for exit_interface in "${exit_interfaces[@]}"; do
  [[ $exit_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ &&
     $exit_interface != "$tun_interface" &&
     $exit_interface != "$external_interface" &&
     $exit_interface != "$upstream_interface" ]] || {
    echo "invalid or reused exit interface" >&2
    exit 2
  }
done
if [[ -n $(printf '%s\n' "${exit_interfaces[@]}" | sort | uniq -d) ]]; then
  echo "exit interfaces must be distinct" >&2
  exit 2
fi
if $local_exit && [[ -z $upstream_interface ]]; then
  echo "--local-exit only applies with --upstream-interface" >&2
  exit 2
fi
[[ $tun_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ &&
   $external_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ &&
   $tun_interface != "$external_interface" &&
   ( -z $upstream_interface ||
     ( $upstream_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ &&
       $upstream_interface != "$tun_interface" &&
       $upstream_interface != "$external_interface" ) ) &&
   $gateway_cidr =~ ^[0-9.]+/[0-9]+$ &&
   $pool_cidr =~ ^[0-9.]+/[0-9]+$ &&
   $public_port =~ ^[0-9]{1,5}$ ]] || {
  echo "invalid interface, IPv4 CIDR, or public port" >&2
  exit 2
}
# Client traffic leaves through the physical interface, or through the
# next-hop gateway's tunnel when this gateway is a cascade relay.
forward_interface=${upstream_interface:-$external_interface}
# Cascade policy routing; server-down.sh removes the same entries. Named
# exit i uses table 10067+i; the daemon routes selected leases to it.
relay_table=10066
relay_priority=10066
first_exit_table=10067
max_exits=8
# Every interface client traffic may leave through: the default egress, the
# named exits, and on a relay with --local-exit the physical interface.
egress_interfaces=("$forward_interface" "${exit_interfaces[@]}")
if $local_exit; then
  egress_interfaces+=("$external_interface")
fi
relay_interfaces=("${exit_interfaces[@]}")
if [[ -n $upstream_interface ]]; then
  relay_interfaces=("$upstream_interface" "${exit_interfaces[@]}")
fi
public_port=$((10#$public_port))
(( public_port >= 1 && public_port <= 65535 )) || {
  echo "invalid public port" >&2
  exit 2
}

state_directory=${PORTA_RUNTIME_DIRECTORY:-/run/porta}
[[ $state_directory == /* && $state_directory != *[$'\n\r\t ']* ]] || {
  echo "invalid Porta runtime directory" >&2
  exit 2
}
umask 077
mkdir -p "$state_directory"
[[ -d $state_directory && ! -L $state_directory ]] || {
  echo "Porta runtime path is not a directory" >&2
  exit 1
}
chmod 0700 "$state_directory"
ip_forward_state="$state_directory/ip-forward-$tun_interface"
ip6_forward_state="$state_directory/ip6-forward-$tun_interface"
accept_ra_state="$state_directory/accept-ra-$tun_interface"
docker_rules_state="$state_directory/docker-rules-$tun_interface"
docker6_rules_state="$state_directory/docker6-rules-$tun_interface"
routing_tables_state="$state_directory/routing-tables-$tun_interface"

restore_saved_accept_ra() {
  [[ -e $accept_ra_state ]] || return 0
  local ra_if orig_ra curr_ra
  ra_if=
  orig_ra=
  read -r ra_if orig_ra <"$accept_ra_state" || true
  if [[ $ra_if =~ ^[A-Za-z0-9_.:-]{1,15}$ && $orig_ra == 1 ]]; then
    curr_ra=$(sysctl -e -n "net/ipv6/conf/$ra_if/accept_ra" 2>/dev/null || true)
    if [[ $curr_ra == 2 ]]; then
      sysctl -w "net/ipv6/conf/$ra_if/accept_ra=1" || true
    fi
  fi
  rm -f "$accept_ra_state"
}

# Docker's DOCKER-USER chain runs before its FORWARD drop policy; IPv6
# rules use ip6tables.
docker_tool=iptables
remove_docker_rule() {
  while true; do
    if "$docker_tool" -w -C DOCKER-USER "$@" 2>/dev/null; then
      "$docker_tool" -w -D DOCKER-USER "$@" || return
      continue
    else
      check_status=$?
    fi
    [[ $check_status -eq 1 ]] && return 0
    return "$check_status"
  done
}

ensure_docker_rule() {
  position=$1
  shift
  if "$docker_tool" -w -C DOCKER-USER "$@" 2>/dev/null; then
    return 0
  else
    check_status=$?
  fi
  [[ $check_status -eq 1 ]] || return "$check_status"
  "$docker_tool" -w -I DOCKER-USER "$position" "$@"
}

nft_tables=$(nft list tables) || {
  echo "could not inspect existing nftables tables" >&2
  exit 1
}
ip link show dev "$tun_interface" >/dev/null
ip link show dev "$external_interface" >/dev/null
for relay_interface in "${relay_interfaces[@]}"; do
  ip link show dev "$relay_interface" >/dev/null
done
if [[ -e $ip_forward_state ]]; then
  original_ip_forward=$(<"$ip_forward_state")
else
  original_ip_forward=$(sysctl -n net.ipv4.ip_forward)
  [[ $original_ip_forward == 0 || $original_ip_forward == 1 ]] || {
    echo "could not read the original IPv4 forwarding state" >&2
    exit 1
  }
  printf '%s\n' "$original_ip_forward" >"$ip_forward_state"
fi
[[ $original_ip_forward == 0 || $original_ip_forward == 1 ]] || {
  echo "invalid saved IPv4 forwarding state" >&2
  exit 1
}
if [[ -n $ipv6_pool ]]; then
  if [[ -e $ip6_forward_state ]]; then
    original_ip6_forward=$(<"$ip6_forward_state")
  else
    original_ip6_forward=$(sysctl -n net.ipv6.conf.all.forwarding) || {
      echo "could not read the IPv6 forwarding state; is IPv6 enabled in the kernel?" >&2
      exit 1
    }
    [[ $original_ip6_forward == 0 || $original_ip6_forward == 1 ]] || {
      echo "could not read the original IPv6 forwarding state" >&2
      exit 1
    }
    printf '%s\n' "$original_ip6_forward" >"$ip6_forward_state"
  fi
  [[ $original_ip6_forward == 0 || $original_ip6_forward == 1 ]] || {
    echo "invalid saved IPv6 forwarding state" >&2
    exit 1
  }
  if [[ -e $accept_ra_state ]]; then
    saved_ra_interface=
    saved_accept_ra=
    read -r saved_ra_interface saved_accept_ra <"$accept_ra_state" || true
    if [[ $saved_ra_interface != "$external_interface" ]]; then
      restore_saved_accept_ra
    fi
  fi
  if [[ ! -e $accept_ra_state ]]; then
    original_accept_ra=$(sysctl -n "net/ipv6/conf/$external_interface/accept_ra") || original_accept_ra=
    printf '%s %s\n' "$external_interface" "$original_accept_ra" >"$accept_ra_state"
  fi
else
  restore_saved_accept_ra
fi

nft_guard_uses_explicit_sets() {
  local version_output major minor patch
  version_output=$(nft -v 2>/dev/null) || return 0
  if [[ $version_output =~ v([0-9]+)\.([0-9]+)(\.([0-9]+))? ]]; then
    major=${BASH_REMATCH[1]}
    minor=${BASH_REMATCH[2]}
    patch=${BASH_REMATCH[4]:-0}
    # Older nftables (notably Ubuntu 22.04's v1.0.2) omits both the "dynamic"
    # set flag and the "stmt" limit clause from `nft -j` output for explicit
    # `update @set` rules, while serializing the complete limit and size for
    # inline `meter` rules.
    if (( major > 1 )) || (( major == 1 && minor > 0 )) || (( major == 1 && minor == 0 && patch >= 9 )); then
      return 0
    fi
    return 1
  fi
  return 0
}

use_explicit_guard_sets=false
if nft_guard_uses_explicit_sets; then
  use_explicit_guard_sets=true
fi

{
  if grep -Fxq 'table ip porta' <<<"$nft_tables"; then
    echo "delete table ip porta"
  fi
  if grep -Fxq 'table inet porta_guard' <<<"$nft_tables"; then
    echo "delete table inet porta_guard"
  fi
  if grep -Fxq 'table ip6 porta' <<<"$nft_tables"; then
    echo "delete table ip6 porta"
  fi
  cat <<EOF
table ip porta {
  chain forward {
    type filter hook forward priority filter; policy accept;
EOF
  # The default egress rules stay first; readiness checks their order.
  for egress_interface in "${egress_interfaces[@]}"; do
    printf '    iifname "%s" oifname "%s" accept\n' "$tun_interface" "$egress_interface"
    printf '    iifname "%s" oifname "%s" ct state established,related accept\n' "$egress_interface" "$tun_interface"
  done
  cat <<EOF
    # Traffic between clients never reaches the kernel: the daemon switches
    # it between sessions under each account's access policy.
    iifname "$tun_interface" drop
    oifname "$tun_interface" drop
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
EOF
  for egress_interface in "${egress_interfaces[@]}"; do
    printf '    oifname "%s" ip saddr %s masquerade\n' "$egress_interface" "$pool_cidr"
  done
  echo "  }"
  echo "  chain forward_mss {"
  echo "    type filter hook forward priority mangle; policy accept;"
  for egress_interface in "${egress_interfaces[@]}"; do
    printf '    iifname "%s" oifname "%s" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n' "$tun_interface" "$egress_interface"
    printf '    iifname "%s" oifname "%s" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n' "$egress_interface" "$tun_interface"
  done
  echo "  }"
  if [[ ${#relay_interfaces[@]} -gt 0 ]]; then
    echo "  chain relay_input {"
    echo "    type filter hook input priority filter; policy accept;"
    for relay_interface in "${relay_interfaces[@]}"; do
      printf '    iifname "%s" ct state established,related accept\n' "$relay_interface"
      printf '    iifname "%s" drop\n' "$relay_interface"
    done
    echo "  }"
  fi
  # Clients never reach link-local services such as cloud instance metadata,
  # which would otherwise disclose the gateway VM's credentials. The forward
  # proxy applies the same rule to CONNECT destinations.
  cat <<EOF
  chain client_forward_guard {
    type filter hook forward priority -10; policy accept;
    iifname "$tun_interface" ip daddr { 169.254.0.0/16, 100.100.100.200 } drop
EOF
  if ! $allow_smtp; then
    printf '    iifname "%s" tcp dport { 25, 465, 587 } drop\n' "$tun_interface"
  fi
  cat <<EOF
  }
  chain metadata_input_guard {
    type filter hook input priority -10; policy accept;
    iifname "$tun_interface" ip daddr { 169.254.0.0/16, 100.100.100.200 } drop
  }
  # Services on the gateway's tunnel address, such as the built-in DNS
  # resolver, serve clients only, never other networks.
  chain gateway_guard {
    type filter hook input priority -5; policy accept;
    iifname != { "lo", "$tun_interface" } ip daddr ${gateway_cidr%/*} drop
  }
EOF
  if ! $client_host_access; then
    # Clients may ping the gateway and use a resolver on it; other host
    # services stay unreachable from the tunnel.
    cat <<EOF
  chain client_input {
    type filter hook input priority filter; policy accept;
    iifname "$tun_interface" ct state established,related accept
    iifname "$tun_interface" icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept
    iifname "$tun_interface" meta l4proto { tcp, udp } th dport 53 accept
    iifname "$tun_interface" drop
  }
EOF
  fi
  echo "}"
  if [[ -n $ipv6_pool ]]; then
    # IPv6 leaves only through the physical interface: named exits and
    # cascade next hops carry IPv4 only.
    cat <<EOF
table ip6 porta {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "$tun_interface" oifname "$external_interface" accept
    iifname "$external_interface" oifname "$tun_interface" ct state established,related accept
    iifname "$tun_interface" drop
    oifname "$tun_interface" drop
  }
  chain forward_mss {
    type filter hook forward priority mangle; policy accept;
    iifname "$tun_interface" oifname "$external_interface" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
    iifname "$external_interface" oifname "$tun_interface" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
  }
EOF
    if ! $ipv6_routed; then
      cat <<EOF
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$external_interface" ip6 saddr $ipv6_pool masquerade
  }
EOF
    fi
    cat <<EOF
  chain client_forward_guard {
    type filter hook forward priority -10; policy accept;
    iifname "$tun_interface" ip6 daddr { fe80::/10, ff00::/8, fd00:ec2::254 } drop
EOF
    if ! $allow_smtp; then
      printf '    iifname "%s" tcp dport { 25, 465, 587 } drop\n' "$tun_interface"
    fi
    cat <<EOF
  }
  chain metadata_input_guard {
    type filter hook input priority -10; policy accept;
    iifname "$tun_interface" ip6 daddr fd00:ec2::254 drop
    iifname "$tun_interface" meta l4proto != icmpv6 ip6 daddr { fe80::/10, ff00::/8 } drop
  }
  chain gateway_guard {
    type filter hook input priority -5; policy accept;
    iifname != { "lo", "$tun_interface" } ip6 daddr ${ipv6_gateway%/*} drop
  }
EOF
    if ! $client_host_access; then
      cat <<EOF
  chain client_input {
    type filter hook input priority filter; policy accept;
    iifname "$tun_interface" ct state established,related accept
    iifname "$tun_interface" icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert } accept
    iifname "$tun_interface" meta l4proto { tcp, udp } th dport 53 accept
    iifname "$tun_interface" drop
  }
EOF
    fi
    echo "}"
  fi
  if $use_explicit_guard_sets; then
    cat <<EOF
table inet porta_guard {
  # Per-source rate tracking uses explicit dynamic sets, the form current
  # nftables lists for the deprecated meter syntax as well.
  set tcp4 { type ipv4_addr; size 65535; flags dynamic,timeout; }
  set tcp6 { type ipv6_addr; size 65535; flags dynamic,timeout; }
  set udp4 { type ipv4_addr; size 65535; flags dynamic,timeout; }
  set udp6 { type ipv6_addr; size 65535; flags dynamic,timeout; }
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$external_interface" meta nfproto ipv4 tcp dport $public_port ct state new tcp flags & (fin | syn | rst | ack) == syn update @tcp4 { ip saddr timeout 10s limit rate over 200/second burst 400 packets } counter drop
    iifname "$external_interface" meta nfproto ipv6 tcp dport $public_port ct state new tcp flags & (fin | syn | rst | ack) == syn update @tcp6 { ip6 saddr timeout 10s limit rate over 200/second burst 400 packets } counter drop
    iifname "$external_interface" meta nfproto ipv4 udp dport $public_port ct state new update @udp4 { ip saddr timeout 10s limit rate over 500/second burst 1000 packets } counter drop
    iifname "$external_interface" meta nfproto ipv6 udp dport $public_port ct state new update @udp6 { ip6 saddr timeout 10s limit rate over 500/second burst 1000 packets } counter drop
  }
}
EOF
  else
    cat <<EOF
table inet porta_guard {
  # Older nftables releases omit set update statements and dynamic flags from
  # JSON listings, so fall back to inline meters which serialize completely.
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$external_interface" meta nfproto ipv4 tcp dport $public_port ct state new tcp flags & (fin | syn | rst | ack) == syn meter tcp4 size 65535 { ip saddr timeout 10s limit rate over 200/second burst 400 packets } counter drop
    iifname "$external_interface" meta nfproto ipv6 tcp dport $public_port ct state new tcp flags & (fin | syn | rst | ack) == syn meter tcp6 size 65535 { ip6 saddr timeout 10s limit rate over 200/second burst 400 packets } counter drop
    iifname "$external_interface" meta nfproto ipv4 udp dport $public_port ct state new meter udp4 size 65535 { ip saddr timeout 10s limit rate over 500/second burst 1000 packets } counter drop
    iifname "$external_interface" meta nfproto ipv6 udp dport $public_port ct state new meter udp6 size 65535 { ip6 saddr timeout 10s limit rate over 500/second burst 1000 packets } counter drop
  }
}
EOF
  fi
} | nft -f -

# Install cascade/named-exit policy routing before enabling TUN traffic or
# kernel forwarding, updating existing tables in-place without dropping active
# relay rules or clobbering unrelated host routing tables.
tracked_routing_tables=()
if [[ -e $routing_tables_state ]]; then
  mapfile -t tracked_routing_tables <"$routing_tables_state"
fi
for tracked_table in "${tracked_routing_tables[@]}"; do
  [[ $tracked_table =~ ^[0-9]+$ ]] && (( tracked_table >= relay_table && tracked_table < first_exit_table + max_exits )) || {
    echo "saved Porta routing table state is invalid" >&2
    exit 1
  }
done

table_is_tracked() {
  local needle=$1 item
  for item in "${tracked_routing_tables[@]}"; do
    [[ $item == "$needle" ]] && return 0
  done
  return 1
}

ensure_table_available() {
  local table=$1 existing
  if table_is_tracked "$table"; then
    return 0
  fi
  existing=$(ip -4 route show table "$table" 2>/dev/null || true)
  if [[ -n $existing ]]; then
    echo "refusing to overwrite pre-existing routes in routing table $table" >&2
    exit 1
  fi
}

relay_rule_count() {
  local rules line count=0
  rules=$(ip -N -4 rule show) || return 2
  while IFS= read -r line; do
    if [[ $line == "$relay_priority:"*" iif $tun_interface lookup $relay_table"* ]]; then
      count=$((count + 1))
    fi
  done <<<"$rules"
  printf '%s\n' "$count"
}

desired_routing_tables=()
for index in "${!exit_interfaces[@]}"; do
  desired_routing_tables+=("$((first_exit_table + index))")
done
if [[ -n $upstream_interface ]]; then
  desired_routing_tables+=("$relay_table")
fi

# Verify no new target table belongs to another service before writing.
for target_table in "${desired_routing_tables[@]}"; do
  ensure_table_available "$target_table"
done

# Record all tables Porta owns (old + new) before mutating so teardown cleans up
# even if a subsequent command fails.
if [[ ${#tracked_routing_tables[@]} -gt 0 || ${#desired_routing_tables[@]} -gt 0 ]]; then
  {
    printf '%s\n' "${tracked_routing_tables[@]}"
    printf '%s\n' "${desired_routing_tables[@]}"
  } | awk 'NF && !seen[$0]++' >"$routing_tables_state"
fi

for index in "${!exit_interfaces[@]}"; do
  # Leases the daemon routes to this exit never fall back to another path.
  exit_table=$((first_exit_table + index))
  ip link set dev "${exit_interfaces[$index]}" up
  ip -4 route replace default dev "${exit_interfaces[$index]}" table "$exit_table"
  ip -4 route replace unreachable default metric 4294967295 table "$exit_table"
done
if [[ -n $upstream_interface ]]; then
  # Send client traffic to the next hop. The unreachable fallback keeps it
  # from reaching the main table's physical default route while the upstream
  # interface is missing; client-to-client traffic stays on the main table,
  # where the forward chain drops it.
  ip link set dev "$upstream_interface" up
  ip -4 route replace default dev "$upstream_interface" table "$relay_table"
  ip -4 route replace unreachable default metric 4294967295 table "$relay_table"
  ip -4 route replace throw "$pool_cidr" table "$relay_table"
  existing_relay_rules=$(relay_rule_count) || { echo "could not inspect policy routing rules" >&2; exit 1; }
  if (( existing_relay_rules == 0 )); then
    ip -4 rule add priority "$relay_priority" iif "$tun_interface" lookup "$relay_table"
  else
    while (( existing_relay_rules > 1 )); do
      ip -4 rule del priority "$relay_priority" iif "$tun_interface" lookup "$relay_table"
      existing_relay_rules=$((existing_relay_rules - 1))
    done
  fi
else
  existing_relay_rules=$(relay_rule_count) || { echo "could not inspect policy routing rules" >&2; exit 1; }
  while (( existing_relay_rules > 0 )); do
    ip -4 rule del priority "$relay_priority" iif "$tun_interface" lookup "$relay_table"
    existing_relay_rules=$((existing_relay_rules - 1))
  done
fi
for tracked_table in "${tracked_routing_tables[@]}"; do
  if [[ " ${desired_routing_tables[*]} " != *" $tracked_table "* ]]; then
    ip -4 route flush table "$tracked_table" 2>/dev/null || true
  fi
done
if [[ ${#desired_routing_tables[@]} -gt 0 ]]; then
  printf '%s\n' "${desired_routing_tables[@]}" >"$routing_tables_state"
else
  rm -f "$routing_tables_state"
fi

# Activate TUN addressing and kernel IPv4/IPv6 forwarding only after the
# atomic nftables isolation, metadata-drop, SMTP-drop, and policy-routing
# rules are committed.
ip address replace "$gateway_cidr" dev "$tun_interface"
ip link set dev "$tun_interface" up
sysctl -w net.ipv4.ip_forward=1
# Live datagram limits can shrink even with a fixed interface MTU.
# Permit gateway ICMP only on the owned TUN, not physical interfaces.
sysctl -w "net/ipv4/conf/$tun_interface/accept_local=1"
sysctl -w "net/ipv4/conf/$tun_interface/rp_filter=2"
if [[ -n $ipv6_pool ]]; then
  # With forwarding on, the kernel ignores router advertisements on
  # interfaces with accept_ra=1, and the host would lose its own IPv6
  # default route; accept_ra=2 keeps accepting them.
  read -r saved_ra_interface saved_accept_ra <"$accept_ra_state" || true
  if [[ $saved_ra_interface == "$external_interface" && $saved_accept_ra == 1 ]]; then
    sysctl -w "net/ipv6/conf/$external_interface/accept_ra=2"
  fi
  sysctl -w net.ipv6.conf.all.forwarding=1
  sysctl -w "net/ipv6/conf/$tun_interface/disable_ipv6=0"
  sysctl -w "net/ipv6/conf/$tun_interface/accept_ra=0"
  ip -6 address replace "$ipv6_gateway" dev "$tun_interface" nodad
elif [[ -e "/proc/sys/net/ipv6/conf/$tun_interface/disable_ipv6" ]]; then
  sysctl -w "net/ipv6/conf/$tun_interface/disable_ipv6=1"
fi
for relay_interface in "${relay_interfaces[@]}"; do
  # Relayed replies arrive on the upstream tunnel although the main table
  # routes their Internet sources through the physical interface. The next
  # hop's gateway may share this gateway's address when pools overlap, so its
  # MTU feedback must not be discarded as a martian.
  sysctl -w "net/ipv4/conf/$relay_interface/rp_filter=2"
  sysctl -w "net/ipv4/conf/$relay_interface/accept_local=1"
  if [[ -e "/proc/sys/net/ipv6/conf/$relay_interface/disable_ipv6" ]]; then
    sysctl -w "net/ipv6/conf/$relay_interface/disable_ipv6=1"
  fi
done

tracked_external_interfaces=()
if [[ -e $docker_rules_state ]]; then
  mapfile -t tracked_external_interfaces <"$docker_rules_state"
fi
for tracked_external_interface in "${tracked_external_interfaces[@]}"; do
  [[ $tracked_external_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || {
    echo "saved Docker rule interface is invalid" >&2
    exit 1
  }
done
if [[ ${#tracked_external_interfaces[@]} -gt 0 ]] && ! command -v iptables >/dev/null; then
  echo "iptables is required to reconcile previously installed Docker rules" >&2
  exit 1
fi
if command -v iptables >/dev/null; then
  docker_rules=$(iptables -w -S) || {
    echo "could not inspect existing Docker rules" >&2
    exit 1
  }
  if ! grep -Fxq -- '-N DOCKER-USER' <<<"$docker_rules"; then
    rm -f "$docker_rules_state"
  else
    {
      printf '%s\n' "${tracked_external_interfaces[@]}"
      printf '%s\n' "${egress_interfaces[@]}"
    } | awk 'NF && !seen[$0]++' >"$docker_rules_state"
    for tracked_external_interface in "${tracked_external_interfaces[@]}"; do
      [[ " ${egress_interfaces[*]} " == *" $tracked_external_interface "* ]] && continue
      remove_docker_rule -i "$tun_interface" -o "$tracked_external_interface" -m comment --comment porta -j ACCEPT ||
        { echo "could not remove previous Porta Docker rule" >&2; exit 1; }
      remove_docker_rule -i "$tracked_external_interface" -o "$tun_interface" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment porta -j ACCEPT ||
        { echo "could not remove previous Porta Docker rule" >&2; exit 1; }
    done
    position=1
    for egress_interface in "${egress_interfaces[@]}"; do
      ensure_docker_rule "$position" -i "$tun_interface" -o "$egress_interface" -m comment --comment porta -j ACCEPT ||
        { echo "could not install Porta Docker rule" >&2; exit 1; }
      ensure_docker_rule "$((position + 1))" -i "$egress_interface" -o "$tun_interface" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment porta -j ACCEPT ||
        { echo "could not install Porta Docker rule" >&2; exit 1; }
      position=$((position + 2))
    done
    printf '%s\n' "${egress_interfaces[@]}" >"$docker_rules_state"
  fi
else
  rm -f "$docker_rules_state"
fi

tracked_ipv6_interface=
if [[ -e $docker6_rules_state ]]; then
  tracked_ipv6_interface=$(<"$docker6_rules_state")
  [[ $tracked_ipv6_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || {
    echo "saved IPv6 Docker rule interface is invalid" >&2
    exit 1
  }
fi
if [[ -n $tracked_ipv6_interface || -n $ipv6_pool ]] && command -v ip6tables >/dev/null; then
  docker_tool=ip6tables
  docker_rules=$(ip6tables -w -S) || {
    echo "could not inspect existing IPv6 Docker rules" >&2
    exit 1
  }
  if ! grep -Fxq -- '-N DOCKER-USER' <<<"$docker_rules"; then
    rm -f "$docker6_rules_state"
  else
    if [[ -n $tracked_ipv6_interface && ( -z $ipv6_pool || $tracked_ipv6_interface != "$external_interface" ) ]]; then
      remove_docker_rule -i "$tun_interface" -o "$tracked_ipv6_interface" -m comment --comment porta -j ACCEPT ||
        { echo "could not remove previous Porta IPv6 Docker rule" >&2; exit 1; }
      remove_docker_rule -i "$tracked_ipv6_interface" -o "$tun_interface" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment porta -j ACCEPT ||
        { echo "could not remove previous Porta IPv6 Docker rule" >&2; exit 1; }
      rm -f "$docker6_rules_state"
    fi
    if [[ -n $ipv6_pool ]]; then
      printf '%s\n' "$external_interface" >"$docker6_rules_state"
      ensure_docker_rule 1 -i "$tun_interface" -o "$external_interface" -m comment --comment porta -j ACCEPT ||
        { echo "could not install Porta IPv6 Docker rule" >&2; exit 1; }
      ensure_docker_rule 2 -i "$external_interface" -o "$tun_interface" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment porta -j ACCEPT ||
        { echo "could not install Porta IPv6 Docker rule" >&2; exit 1; }
    fi
  fi
  docker_tool=iptables
elif [[ -n $tracked_ipv6_interface ]]; then
  echo "ip6tables is required to reconcile previously installed IPv6 Docker rules" >&2
  exit 1
fi

if [[ -n $upstream_interface ]]; then
  echo "configured $tun_interface; client traffic is relayed through $upstream_interface"
  if $local_exit; then
    echo "accounts may select the local exit through $external_interface"
  fi
else
  echo "configured $tun_interface; Porta nftables forwarding and public-input guards are active"
fi
if [[ -n $ipv6_pool ]]; then
  if $ipv6_routed; then
    echo "IPv6 clients in $ipv6_pool are routed through $external_interface"
  else
    echo "IPv6 clients in $ipv6_pool are masqueraded through $external_interface"
  fi
fi
