#!/usr/bin/env bash
# One-command production health, observability & security self-check for a
# deployed Porta gateway node. Run with: sudo ./scripts/porta-doctor.sh
set -euo pipefail

ADMIN_URL="${PORTA_DOCTOR_ADMIN_URL:-http://127.0.0.1:9090}"
ENV_FILE="${PORTA_DOCTOR_ENV_FILE:-/etc/porta/porta.env}"
BACKUP_DIR="${PORTA_DOCTOR_BACKUP_DIR:-/var/backups/porta}"

PASS=0
WARN=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf '  [OK]   %s\n' "$1"; }
warn() { WARN=$((WARN + 1)); printf '  [WARN] %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$1"; }

read_env_var() {
  local key=$1
  local raw=""
  if [ -r "$ENV_FILE" ]; then
    raw=$(awk -F= -v k="$key" '$1 == k { val = substr($0, length(k) + 2) } END { print val }' "$ENV_FILE" | tr -d '\r')
    # Strip matching surrounding double or single quotes (matching deploy.sh).
    if [[ $raw == \"*\" && ${#raw} -ge 2 ]]; then
      raw=${raw#\"}
      raw=${raw%\"}
    elif [[ $raw == \'*\' && ${#raw} -ge 2 ]]; then
      raw=${raw#\'}
      raw=${raw%\'}
    fi
  fi
  printf '%s' "$raw"
}

curl_with_bearer() {
  local token=$1
  local url=$2
  local timeout=${3:-5}
  # Pass Authorization header via stdin (-K -) so secrets never appear in ps / /proc/*/cmdline.
  printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -fsS --max-time "$timeout" -K - "$url"
}

echo "=== Porta Production Doctor ($(hostname -f 2>/dev/null || hostname)) ==="

# 1. Systemd unit
if [ "${PORTA_DOCTOR_SKIP_SYSTEMD:-0}" = "1" ]; then
  ok "systemd check skipped (PORTA_DOCTOR_SKIP_SYSTEMD=1)"
elif command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet porta.service; then
    ok "systemd unit porta.service is active"
  else
    fail "systemd unit porta.service is NOT active"
  fi
else
  warn "systemctl not found; skipping systemd check"
fi

# 2. Local /healthz and /readyz
HEALTHZ=$(curl -fsS --max-time 4 "${ADMIN_URL}/healthz" 2>/dev/null || true)
if grep -q '"ok"' <<<"$HEALTHZ"; then
  ok "${ADMIN_URL}/healthz returned ok"
else
  fail "${ADMIN_URL}/healthz unreachable or unhealthy"
fi

# Omit -f so HTTP 503 readiness diagnostics JSON is captured and shown cleanly.
READYZ=$(curl -sS --max-time 5 "${ADMIN_URL}/readyz" 2>/dev/null || true)
if grep -q '"status":"ready"' <<<"$READYZ"; then
  ok "${ADMIN_URL}/readyz reports status=ready"
else
  fail "${ADMIN_URL}/readyz is NOT ready: ${READYZ:-unreachable}"
fi

# 3. Authenticated metrics, RSS, open FDs, TLS expiry, federation & audit failures
METRICS_TOKEN=$(read_env_var PORTA_METRICS_TOKEN)
if [ -n "$METRICS_TOKEN" ]; then
  METRICS=$(curl_with_bearer "$METRICS_TOKEN" "${ADMIN_URL}/metrics" 5 2>/dev/null || true)
  if [ -n "$METRICS" ]; then
    VER=$(sed -n 's/^porta_build_info{version="\([^"]*\)"}.*/\1/p' <<<"$METRICS" | head -n1)
    RSS=$(awk '/^porta_process_resident_memory_bytes /{print $2}' <<<"$METRICS" | head -n1)
    FDS=$(awk '/^porta_process_open_fds /{print $2}' <<<"$METRICS" | head -n1)
    TUNS=$(awk '/^porta_active_tunnels /{print $2}' <<<"$METRICS" | head -n1)
    AUDIT_ERR=$(awk '/^porta_audit_write_failures_total /{print $2}' <<<"$METRICS" | head -n1)
    STALE_REP=$(awk '/^porta_federation_replicas_stale /{print $2}' <<<"$METRICS" | head -n1)
    ok "metrics scraped: version=${VER:-unknown} active_tunnels=${TUNS:-0} rss_bytes=${RSS:-0} open_fds=${FDS:-0}"
    if [ "${AUDIT_ERR:-0}" != "0" ]; then
      fail "audit log write failures detected: ${AUDIT_ERR}"
    else
      ok "audit log write failures = 0"
    fi
    if [ -n "$STALE_REP" ] && [ "$STALE_REP" != "0" ]; then
      warn "federation primary reports ${STALE_REP} stale replica(s)"
    elif [ -n "$STALE_REP" ]; then
      ok "federation replicas stale = 0"
    fi
    CERT_EXP=$(awk '/^porta_tls_certificate_expiry_timestamp_seconds /{print int($2)}' <<<"$METRICS" | head -n1)
    if [[ $CERT_EXP =~ ^[0-9]+$ ]] && [ "$CERT_EXP" -gt 0 ]; then
      NOW=$(date +%s)
      DAYS=$(( (CERT_EXP - NOW) / 86400 ))
      if [ "$DAYS" -le 3 ]; then
        fail "TLS certificate expires in ${DAYS} day(s)"
      elif [ "$DAYS" -le 14 ]; then
        warn "TLS certificate expires in ${DAYS} day(s)"
      else
        ok "TLS certificate valid for ${DAYS} day(s)"
      fi
    fi
  else
    fail "failed to scrape ${ADMIN_URL}/metrics"
  fi
else
  warn "PORTA_METRICS_TOKEN not readable in ${ENV_FILE}; skipping metrics check"
fi

# 4. Tamper-evident SHA-256 audit hash-chain verification & security posture
ADMIN_TOKEN=$(read_env_var PORTA_ADMIN_TOKEN)
if [ -n "$ADMIN_TOKEN" ]; then
  VERIFY=$(curl_with_bearer "$ADMIN_TOKEN" "${ADMIN_URL}/api/audit/verify" 6 2>/dev/null || true)
  if grep -q '"valid":true' <<<"$VERIFY"; then
    COUNT=$(sed -n 's/.*"verified_events":\([0-9]*\).*/\1/p' <<<"$VERIFY")
    ok "SHA-256 audit hash chain intact (${COUNT:-0} chained events verified)"
  elif [ -n "$VERIFY" ]; then
    fail "SHA-256 audit hash chain FAILED verification: ${VERIFY}"
  else
    warn "could not query ${ADMIN_URL}/api/audit/verify"
  fi
else
  warn "PORTA_ADMIN_TOKEN not readable in ${ENV_FILE}; skipping audit chain verification"
fi

# 5. Disk usage & backup freshness
DISK_PCT=$(df -P /var/lib/porta 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}' || echo "")
if [[ $DISK_PCT =~ ^[0-9]+$ ]]; then
  if [ "$DISK_PCT" -ge 90 ]; then
    fail "/var/lib/porta disk usage critical: ${DISK_PCT}%"
  elif [ "$DISK_PCT" -ge 80 ]; then
    warn "/var/lib/porta disk usage elevated: ${DISK_PCT}%"
  else
    ok "/var/lib/porta disk usage healthy: ${DISK_PCT}%"
  fi
fi

if [ -d "$BACKUP_DIR" ]; then
  LATEST_BK=$(find "$BACKUP_DIR" -maxdepth 1 -name 'porta-*.tar.gz' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n1 || true)
  if [ -n "$LATEST_BK" ]; then
    BK_TS=$(awk '{print int($1)}' <<<"$LATEST_BK")
    AGE_H=$(( ($(date +%s) - BK_TS) / 3600 ))
    if [ "$AGE_H" -gt 48 ]; then
      warn "latest backup in ${BACKUP_DIR} is ${AGE_H}h old"
    else
      ok "latest backup is fresh (${AGE_H}h old)"
    fi
  else
    warn "no porta-*.tar.gz backups found in ${BACKUP_DIR}"
  fi
fi

echo "=== Summary: ${PASS} passed, ${WARN} warnings, ${FAIL} failed ==="
[ "$FAIL" -eq 0 ]
