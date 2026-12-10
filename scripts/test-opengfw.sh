#!/usr/bin/env bash
# Tier 4 DPI regression test against OpenGFW (apernet / ruaue OpenGFW) in
# isolated Docker networks, modeled after SPIN-UMass/ccs26-circumvolve.
#
#   [porta-client] (172.30.10.2)
#         |  client-net
#   [opengfw router] (172.30.10.254 / 172.30.20.254, NFQUEUE + RST injection)
#         |  server-net
#   [porta-server] (172.30.20.2, SNI: edge.blocked.test, target: 192.0.2.80:8080)
#
# OpenGFW enforces both TLS SNI and QUIC SNI blocking rules on
# `edge.blocked.test`. The script verifies that:
#   1. Baseline H2 (`--evasion=off`) is blocked by OpenGFW.
#   2. Tier 1 H2 (`--tls-fragment=sni`, `header`, `version_split`) bypasses
#      OpenGFW with `tls_frag > 0`.
#   3. Adaptive H2 (`--evasion=auto`) detects the reset and escalates
#      (`active_tls > 0`) to bypass OpenGFW.
#   4. Tier 2 H2 (`--tls-sni-mode=trailing_dot`) bypasses OpenGFW while
#      `porta-server` accepts the normalized FQDN SNI.
#   5. H3 PQ baseline (`--transport=h3 --evasion=off`) completes end-to-end
#      through OpenGFW (Porta's X25519MLKEM768 ClientHello spans two QUIC
#      Initial packets, naturally defeating single-packet QUIC DPI).
#   6. Tier 3 H3 (`--quic-evasion=decoy_crypto`) injects decoy CRYPTO packets
#      (`quic_decoy > 0`) and completes end-to-end through OpenGFW.
#   7. Combined preset (`--transport=auto --evasion=aggressive`) bypasses
#      OpenGFW end-to-end.
#
# Usage:
#   scripts/test-opengfw.sh [path-to-porta-server] [path-to-porta-client]
#
# Environment overrides:
#   OPENGFW_IMAGE        Pre-built OpenGFW Docker image (default: porta-opengfw:local)
#   OPENGFW_REPO         Git URL used when building OPENGFW_IMAGE
#                        (default: https://github.com/ruaue/OpenGFW.git)
#   PORTA_RUNTIME_IMAGE  Runtime image for client/server containers whose glibc
#                        matches the host-built binaries (default: ubuntu:24.04)
#   PORTA_FORBIDDEN_HOST Forbidden SNI hostname (default: edge.blocked.test)
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
server_binary=$(realpath "${1:-$repository_root/rust/target/debug/porta-server}")
client_binary=$(realpath "${2:-$repository_root/rust/target/debug/porta-client}")

for binary in "$server_binary" "$client_binary"; do
  [[ -x $binary ]] || {
    echo "missing executable: $binary (build the workspace first: cd rust && cargo build --bins)" >&2
    exit 2
  }
done
for cmd in docker openssl; do
  command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 2; }
done

opengfw_image=${OPENGFW_IMAGE:-porta-opengfw:local}
opengfw_repo=${OPENGFW_REPO:-https://github.com/ruaue/OpenGFW.git}
runtime_image=${PORTA_RUNTIME_IMAGE:-ubuntu:24.04}
forbidden_host=${PORTA_FORBIDDEN_HOST:-edge.blocked.test}
port=8443
suffix=$$

client_net="porta-ogfw-client-$suffix"
server_net="porta-ogfw-server-$suffix"
fw_container="porta-ogfw-fw-$suffix"
srv_container="porta-ogfw-srv-$suffix"
cli_container="porta-ogfw-cli-$suffix"

work=$(mktemp -d /tmp/porta-opengfw.XXXXXX)
chmod 0755 "$work"

cleanup() {
  local status=$?
  trap - EXIT
  if [[ $status -ne 0 ]]; then
    echo "OpenGFW regression test failed; diagnostics:" >&2
    for container in "$fw_container" "$srv_container" "$cli_container"; do
      if docker ps -a --format '{{.Names}}' | grep -qx "$container"; then
        echo "==> docker logs $container" >&2
        docker logs --tail 40 "$container" 2>&1 || true
      fi
    done
    for log in "$work"/*.log; do
      [[ -f $log ]] || continue
      echo "==> $log" >&2
      tail -n 30 "$log" >&2 || true
    done
  fi
  docker rm -f "$cli_container" "$srv_container" "$fw_container" >/dev/null 2>&1 || true
  docker network rm "$client_net" "$server_net" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

# 1. Build OpenGFW image if not already present locally.
if ! docker image inspect "$opengfw_image" >/dev/null 2>&1; then
  echo "building OpenGFW image ($opengfw_image) from $opengfw_repo ..."
  cat >"$work/Dockerfile.opengfw" <<EOF
FROM golang:1.22-alpine AS builder
RUN apk add --no-cache git
WORKDIR /src
RUN git clone --depth 1 "$opengfw_repo" . && go build -o /opengfw .

FROM alpine:3.20
RUN apk add --no-cache iptables ip6tables nftables iproute2 procps
COPY --from=builder /opengfw /usr/local/bin/opengfw
RUN mkdir -p /etc/opengfw
EOF
  docker build -t "$opengfw_image" -f "$work/Dockerfile.opengfw" "$work"
fi

# 2. Generate test CA, server cert for forbidden_host, and shared auth token.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=Porta OpenGFW Test CA" \
  -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=$forbidden_host" \
  -keyout "$work/server.key" -out "$work/server.csr" >/dev/null 2>&1
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 1 \
  -extfile <(printf 'subjectAltName=DNS:%s,IP:172.30.20.2\n' "$forbidden_host") \
  -out "$work/server.crt" >/dev/null 2>&1
token=$(openssl rand -hex 24)
admin_token="admin-opengfw-0123456789abcdef"

# 3. Write OpenGFW config.yaml and rules.yaml (TLS + QUIC SNI blocking).
mkdir -p "$work/opengfw" "$work/bin"
cat >"$work/opengfw/config.yaml" <<'EOF'
io:
  queueSize: 1024
  rcvBuf: 4194304
  sndBuf: 4194304
  local: false
  rst: true
workers:
  count: 4
  queueSize: 64
  tcpMaxBufferedPagesTotal: 65536
  tcpMaxBufferedPagesPerConn: 16
  udpMaxStreams: 4096
EOF

cat >"$work/opengfw/rules.yaml" <<EOF
- name: block porta tls sni
  action: block
  log: true
  expr: hasSuffix(lower(string(tls?.req?.sni)), "$forbidden_host")

- name: block porta quic sni
  action: block
  log: true
  expr: hasSuffix(lower(string(quic?.req?.sni)), "$forbidden_host")
EOF

# Minimal HTTP responder served at 192.0.2.80:8080 inside the server container.
cat >"$work/echo_server.py" <<'EOF'
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"porta-opengfw-ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

http.server.ThreadingHTTPServer(("192.0.2.80", 8080), Handler).serve_forever()
EOF

# 4. Create isolated Docker networks and containers.
docker network create --subnet=172.30.10.0/24 "$client_net" >/dev/null
docker network create --subnet=172.30.20.0/24 "$server_net" >/dev/null

# Start OpenGFW middlebox router attached to both networks.
docker run -d --name "$fw_container" \
  --network "$client_net" --ip 172.30.10.254 \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  --sysctl net.ipv4.ip_forward=1 \
  -v "$work/opengfw:/etc/opengfw:ro" \
  "$opengfw_image" \
  sh -c 'cd /etc/opengfw && exec /usr/local/bin/opengfw -c /etc/opengfw/config.yaml /etc/opengfw/rules.yaml' >/dev/null
docker network connect --ip 172.30.20.254 "$server_net" "$fw_container"

# Start porta-server container on server_net, routing client_net via OpenGFW.
docker run -d --name "$srv_container" \
  --network "$server_net" --ip 172.30.20.2 \
  --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun \
  -e PORTA_TOKEN="$token" -e PORTA_ADMIN_TOKEN="$admin_token" \
  -v "$server_binary:/usr/local/bin/porta-server:ro" \
  -v "$work:/work" \
  "$runtime_image" \
  bash -euo pipefail -c "
    apt-get update -qq && apt-get install -y -qq iproute2 curl python3 >/dev/null
    install -d -m 0700 /tmp/server-state
    ip route add 172.30.10.0/24 via 172.30.20.254
    ip addr add 192.0.2.80/32 dev lo
    python3 /work/echo_server.py >/work/echo.log 2>&1 &
    /usr/local/bin/porta-server \
      --listen :$port \
      --admin-listen 127.0.0.1:9090 \
      --tls-cert /work/server.crt \
      --tls-key /work/server.key \
      --tls-sni '$forbidden_host' \
      --client-registry /tmp/server-state/clients.json \
      --lease-state /tmp/server-state/leases.json \
      --interface porta0 \
      --egress-interface eth0 \
      --pool 10.66.0.0/24 \
      --route 192.0.2.80/32 \
      --dns 192.0.2.53 >/work/server.log 2>&1 &
    for _ in \$(seq 1 100); do
      ip link show dev porta0 >/dev/null 2>&1 && break
      sleep 0.1
    done
    ip addr add 10.66.0.1/24 dev porta0
    ip link set dev porta0 up
    wait
  " >/dev/null

# Start client container on client_net, routing server_net via OpenGFW.
docker run -d --name "$cli_container" \
  --network "$client_net" --ip 172.30.10.2 \
  --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun \
  --add-host "$forbidden_host:172.30.20.2" \
  -e PORTA_TOKEN="$token" \
  -v "$client_binary:/usr/local/bin/porta-client:ro" \
  -v "$work:/work" \
  "$runtime_image" \
  bash -euo pipefail -c '
    apt-get update -qq && apt-get install -y -qq iproute2 curl >/dev/null
    ip route add 172.30.20.0/24 via 172.30.10.254
    exec sleep infinity
  ' >/dev/null

echo "waiting for server, OpenGFW, and client containers to initialize ..."
for _ in $(seq 1 90); do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$fw_container")" == "true" ]] \
    && docker exec "$srv_container" curl -fsS --max-time 2 http://127.0.0.1:9090/healthz >/dev/null 2>&1 \
    && docker exec "$srv_container" ip addr show dev porta0 2>/dev/null | grep -q "10.66.0.1/24" \
    && docker exec "$cli_container" ip route show 172.30.20.0/24 | grep -q 172.30.10.254; then
    break
  fi
  sleep 1
done
[[ "$(docker inspect -f '{{.State.Running}}' "$fw_container")" == "true" ]] || {
  echo "OpenGFW container is not running" >&2
  exit 1
}
docker exec "$srv_container" curl -fsS --max-time 3 http://127.0.0.1:9090/healthz >/dev/null

run_case() {
  local name=$1 expect=$2 timeout_secs=$3 expect_pattern=$4
  shift 4
  local log_file="/work/case-${name}.log"
  local id_dir="/tmp/client-state/device"
  echo "--- case: $name (expect=$expect) ---"

  docker exec "$cli_container" bash -euo pipefail -c "
    install -d -m 0700 '$id_dir'
    /usr/local/bin/porta-client \
      --server 'https://172.30.20.2:$port' \
      --tls-sni '$forbidden_host' \
      --ca /work/ca.pem \
      --identity '$id_dir/identity.json' \
      --manual-network \
      --interface porta-ogfw0 \
      $* >'$log_file' 2>&1 &
    pid=\$!
    trap 'kill -INT \$pid 2>/dev/null || true; wait \$pid 2>/dev/null || true' EXIT
    ok=0
    configured=0
    for _ in \$(seq 1 $timeout_secs); do
      if [[ \$configured -eq 0 ]]; then
        addr=\$(sed -n 's/.*porta-client: connected address=\([0-9.]*\).*/\1/p' '$log_file' 2>/dev/null | tail -n1 || true)
        if [[ -n \$addr ]] && ip link show dev porta-ogfw0 >/dev/null 2>&1; then
          ip addr replace \"\$addr/24\" dev porta-ogfw0
          ip link set dev porta-ogfw0 up
          ip route replace 192.0.2.80/32 dev porta-ogfw0
          configured=1
        fi
      fi
      if [[ \$configured -eq 1 ]] && curl -fsS --max-time 2 http://192.0.2.80:8080/ 2>/dev/null | grep -qx 'porta-opengfw-ok'; then
        ok=1
        break
      fi
      kill -0 \$pid 2>/dev/null || break
      sleep 1
    done
    if [[ '$expect' == pass && \$ok -eq 1 ]]; then
      if [[ -n '$expect_pattern' ]] && ! grep -Eq '$expect_pattern' '$log_file'; then
        echo 'case $name missing expected log pattern: $expect_pattern' >&2
        tail -n 20 '$log_file' >&2 || true
        exit 1
      fi
      exit 0
    elif [[ '$expect' == block && \$ok -eq 0 ]]; then
      exit 0
    else
      echo 'case $name failed: ok='\$ok' expect=$expect' >&2
      tail -n 20 '$log_file' >&2 || true
      exit 1
    fi
  "
  echo "PASS: $name ($expect)"
}

# 5. Run the DPI regression matrix.
run_case "h2-baseline-blocked"  block 8  ""                 "--transport h2 --evasion off"
run_case "h2-sni-fragment"      pass  15 "tls_frag=[1-9]"   "--transport h2 --tls-fragment sni"
run_case "h2-header-fragment"   pass  15 "tls_frag=[1-9]"   "--transport h2 --tls-fragment header"
run_case "h2-version-split"     pass  15 "tls_frag=[1-9]"   "--transport h2 --tls-fragment version_split"
run_case "h2-auto-adaptive"     pass  18 "active_tls=[1-9]" "--transport h2 --evasion auto"
run_case "h2-sni-trailing-dot"  pass  15 "transport=h2"     "--transport h2 --tls-sni-mode trailing_dot"
run_case "h3-pq-natural-bypass" pass  15 "transport=h3"     "--transport h3 --evasion off"
run_case "h3-quic-decoy-crypto" pass  15 "quic_decoy=[1-9]" "--transport h3 --quic-evasion decoy_crypto"
run_case "auto-aggressive"      pass  15 "evasion\\("       "--transport auto --evasion aggressive"

echo "all OpenGFW DPI regression cases passed"
