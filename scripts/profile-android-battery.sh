#!/usr/bin/env bash
# Measures real Android battery drain, wakeups, cellular radio active time,
# CPU usage, and RSS memory for Porta (dev.porta.app) over ADB.
#
# Usage:
#   ./scripts/profile-android-battery.sh reset          # Reset batterystats before standby test
#   ./scripts/profile-android-battery.sh report         # Print wakeups, radio ms, CPU & RSS summary
#   ./scripts/profile-android-battery.sh watch [secs]   # Measure live wakeup/context-switch delta
set -euo pipefail

PKG="${PORTA_ANDROID_PACKAGE:-dev.porta.app}"
ADB="${ADB:-adb}"
CMD="${1:-report}"

command -v "$ADB" >/dev/null 2>&1 || {
  echo "adb not found in PATH (install Android platform-tools)." >&2
  exit 2
}

adb_cmd() {
  if [[ -n "${ANDROID_SERIAL:-}" ]]; then
    "$ADB" -s "$ANDROID_SERIAL" "$@"
  else
    "$ADB" "$@"
  fi
}

case "$CMD" in
  reset)
    adb_cmd shell dumpsys batterystats --reset >/dev/null
    adb_cmd shell dumpsys batterystats --enable full-wake-history >/dev/null 2>&1 || true
    echo "Battery stats reset. Connect Porta VPN, turn screen off, unplug USB (or run over wireless ADB), and run '$0 report' after 1-4 hours."
    ;;
  report)
    echo "=== Porta Android Battery & Memory Report ($PKG) ==="
    echo "--- Memory (RSS / PSS) ---"
    adb_cmd shell dumpsys meminfo "$PKG" | grep -E 'TOTAL PSS:|TOTAL RSS:|Native Heap|Dalvik Heap' | head -n 6 || true
    echo "--- BatteryStats (CPU, Radio, Wakeups, Foreground/Background) ---"
    adb_cmd shell dumpsys batterystats "$PKG" | \
      grep -E 'Estimated power|Uid |Wake lock|Foreground|Background|Mobile radio|Wifi|Job|Alarm|Proc |Total cpu|Sensor|Sync' | \
      head -n 45 || true
    echo "--- Network & Power-Save State ---"
    adb_cmd shell dumpsys deviceidle | grep -E 'mState=|mLightState=' | head -n 4 || true
    ;;
  watch)
    SECS="${2:-30}"
    PID=$(adb_cmd shell pidof -s "$PKG" 2>/dev/null | tr -d '\r' || true)
    [[ -n "$PID" ]] || { echo "$PKG is not running on device." >&2; exit 1; }
    read_ctx() {
      adb_cmd shell "awk '/voluntary_ctxt_switches:/ {s+=\$2} END {print s+0}' /proc/$PID/task/*/status 2>/dev/null" | tr -d '\r'
    }
    read_cpu() {
      adb_cmd shell "awk '{print \$14+\$15}' /proc/$PID/stat 2>/dev/null" | tr -d '\r'
    }
    echo "Sampling PID=$PID for ${SECS}s..."
    C0=$(read_ctx)
    T0=$(read_cpu)
    sleep "$SECS"
    C1=$(read_ctx)
    T1=$(read_cpu)
    echo "Delta (${SECS}s): voluntary_ctxt_switches=$((C1 - C0)), cpu_ticks_10ms=$((T1 - T0))"
    ;;
  *)
    echo "Usage: $0 {reset|report|watch [seconds]}" >&2
    exit 2
    ;;
esac
