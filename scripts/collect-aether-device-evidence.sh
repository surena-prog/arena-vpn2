#!/usr/bin/env bash
# Collect privacy-scoped Android VPN evidence. No device state is changed except optional log clear.
set -euo pipefail

PACKAGE="com.arena.vpn"
LABEL="vless-udp"
DURATION=0
INTERVAL=30
SERIAL=""
APK=""
OUT_ROOT="${HOME}/arena-device-evidence"
CLEAR_LOGS=0

usage() {
  cat <<'EOF'
Usage: scripts/collect-aether-device-evidence.sh [options]
  --serial SERIAL       adb device serial (required when more than one device is attached)
  --package PACKAGE     application id (release: com.arena.vpn; debug: com.arena.vpn.debug)
  --label NAME          filesystem-safe run label (default: vless-udp)
  --duration SECONDS    soak duration; 0 captures one snapshot (default: 0)
  --interval SECONDS    periodic snapshot interval during a soak (default: 30)
  --apk PATH            record the tested APK's SHA-256
  --out DIRECTORY       output parent (default: ~/arena-device-evidence)
  --clear-logs          explicitly clear device logcat before capture (off by default)
  -h, --help            show this help

Open Arena and leave it running before starting. Logcat is restricted to Arena PID(s). Review and
redact endpoint addresses, UUIDs, account names, and other private data before sharing evidence.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --serial) SERIAL="${2:?missing serial}"; shift 2 ;;
    --package) PACKAGE="${2:?missing package}"; shift 2 ;;
    --label) LABEL="${2:?missing label}"; shift 2 ;;
    --duration) DURATION="${2:?missing duration}"; shift 2 ;;
    --interval) INTERVAL="${2:?missing interval}"; shift 2 ;;
    --apk) APK="${2:?missing apk path}"; shift 2 ;;
    --out) OUT_ROOT="${2:?missing output directory}"; shift 2 ;;
    --clear-logs) CLEAR_LOGS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$PACKAGE" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "ERROR: invalid package id" >&2; exit 2; }
[[ "$LABEL" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "ERROR: invalid label" >&2; exit 2; }
[[ "$DURATION" =~ ^[0-9]+$ && "$INTERVAL" =~ ^[0-9]+$ && "$INTERVAL" -gt 0 ]] || {
  echo "ERROR: duration must be non-negative and interval must be positive integers" >&2; exit 2;
}
command -v adb >/dev/null || { echo "ERROR: adb is not installed or not on PATH" >&2; exit 1; }
ADB=(adb)
[[ -n "$SERIAL" ]] && ADB+=(-s "$SERIAL")
"${ADB[@]}" get-state >/dev/null

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT_ROOT}/${STAMP}-${LABEL}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
echo "Evidence directory: $OUT"

capture() {
  local file="$1"; shift
  {
    printf '$'
    printf ' %q' "$@"
    printf '\n\n'
  } > "$file"
  set +e
  "$@" >> "$file" 2>&1
  local rc=$?
  set -e
  printf '\n[exit=%s]\n' "$rc" >> "$file"
  return 0
}

app_pid() {
  "${ADB[@]}" shell pidof -s "$PACKAGE" 2>/dev/null | tr -d '\r\n' || true
}

INITIAL_PID="$(app_pid)"
[[ "$INITIAL_PID" =~ ^[0-9]+$ ]] || {
  echo "ERROR: $PACKAGE is not running. Open Arena, then rerun this script." >&2
  exit 1
}
if [[ "$CLEAR_LOGS" -eq 1 ]]; then
  "${ADB[@]}" logcat -c
fi

{
  echo "schema=arena-device-evidence-v1"
  echo "started_utc=$STAMP"
  echo "package=$PACKAGE"
  echo "label=$LABEL"
  echo "duration_seconds=$DURATION"
  echo "interval_seconds=$INTERVAL"
  echo "initial_pid=$INITIAL_PID"
  echo "host_git_sha=$(git -C "$(dirname "$0")/.." rev-parse HEAD 2>/dev/null || echo unavailable)"
  echo "host_git_dirty=$(git -C "$(dirname "$0")/.." status --porcelain 2>/dev/null | wc -l || echo unavailable)"
  if [[ -n "$APK" ]]; then
    [[ -f "$APK" ]] || { echo "ERROR: APK not found: $APK" >&2; exit 1; }
    echo "apk_name=$(basename "$APK")"
    echo "apk_sha256=$(sha256sum "$APK" | awk '{print $1}')"
  fi
} > "$OUT/run.env"

capture "$OUT/device.txt" "${ADB[@]}" devices -l
capture "$OUT/build-props.txt" "${ADB[@]}" shell sh -c \
  'getprop ro.product.manufacturer; getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.version.sdk; getprop ro.product.cpu.abi; getprop ro.build.fingerprint'
capture "$OUT/package.txt" "${ADB[@]}" shell dumpsys package "$PACKAGE"
capture "$OUT/clock-start.txt" "${ADB[@]}" shell sh -c 'date; uptime'

LOGCAT_HOST_PID=""
LOGCAT_APP_PID=""
start_logcat() {
  local pid="$1"
  if [[ "$pid" == "$LOGCAT_APP_PID" && -n "$LOGCAT_HOST_PID" ]]; then
    return 0
  fi
  if [[ -n "$LOGCAT_HOST_PID" ]]; then
    kill "$LOGCAT_HOST_PID" 2>/dev/null || true
    wait "$LOGCAT_HOST_PID" 2>/dev/null || true
  fi
  LOGCAT_APP_PID="$pid"
  "${ADB[@]}" logcat -b all -v threadtime --pid="$pid" > "$OUT/logcat-pid-${pid}.log" 2>&1 &
  LOGCAT_HOST_PID=$!
  echo "$(date -u +%Y%m%dT%H%M%SZ) logcat_pid=$pid host_pid=$LOGCAT_HOST_PID" >> "$OUT/events.log"
}

stop_logcat() {
  if [[ -n "$LOGCAT_HOST_PID" ]]; then
    kill "$LOGCAT_HOST_PID" 2>/dev/null || true
    wait "$LOGCAT_HOST_PID" 2>/dev/null || true
    LOGCAT_HOST_PID=""
  fi
}
trap stop_logcat EXIT INT TERM
start_logcat "$INITIAL_PID"

snapshot() {
  local name="$1"
  local dir="$OUT/$name"
  mkdir -p "$dir"
  echo "$(date -u +%Y%m%dT%H%M%SZ) snapshot=$name" >> "$OUT/events.log"
  capture "$dir/clock.txt" "${ADB[@]}" shell sh -c 'date; uptime'
  capture "$dir/tun.txt" "${ADB[@]}" shell sh -c 'ip -details link show tun0; ip addr show tun0'
  capture "$dir/routes.txt" "${ADB[@]}" shell sh -c 'ip route show table all; ip -6 route show table all'
  capture "$dir/connectivity.txt" "${ADB[@]}" shell dumpsys connectivity
  capture "$dir/vpn.txt" "${ADB[@]}" shell dumpsys vpn
  capture "$dir/dns.txt" "${ADB[@]}" shell sh -c \
    'settings get global private_dns_mode; settings get global private_dns_specifier; getprop net.dns1; getprop net.dns2; getprop dhcp.tun0.dns1; getprop dhcp.tun0.dns2'
  capture "$dir/meminfo.txt" "${ADB[@]}" shell dumpsys meminfo "$PACKAGE"
  capture "$dir/procstats.txt" "${ADB[@]}" shell sh -c "dumpsys procstats --hours 1 $PACKAGE"
  local pid
  pid="$(app_pid)"
  echo "$pid" > "$dir/pid.txt"
  if [[ "$pid" =~ ^[0-9]+$ ]]; then
    capture "$dir/process-status.txt" "${ADB[@]}" shell cat "/proc/$pid/status"
    capture "$dir/memory-rollup.txt" "${ADB[@]}" shell cat "/proc/$pid/smaps_rollup"
    capture "$dir/fd-count.txt" "${ADB[@]}" shell sh -c "ls /proc/$pid/fd 2>/dev/null | wc -l"
    start_logcat "$pid"
  else
    echo "$(date -u +%Y%m%dT%H%M%SZ) package_not_running snapshot=$name" >> "$OUT/events.log"
  fi
}

snapshot 000-start
if [[ "$DURATION" -gt 0 ]]; then
  elapsed=0
  sequence=1
  while [[ "$elapsed" -lt "$DURATION" ]]; do
    remaining=$((DURATION - elapsed))
    sleep_for=$INTERVAL
    [[ "$remaining" -lt "$sleep_for" ]] && sleep_for=$remaining
    sleep "$sleep_for"
    elapsed=$((elapsed + sleep_for))
    printf -v name '%03d-after-%04ds' "$sequence" "$elapsed"
    snapshot "$name"
    sequence=$((sequence + 1))
  done
fi

stop_logcat
capture "$OUT/logcat-final-dump.txt" "${ADB[@]}" logcat -b all -d -v threadtime --pid="$(app_pid)"
echo "finished_utc=$(date -u +%Y%m%dT%H%M%SZ)" >> "$OUT/run.env"
(
  cd "$OUT"
  find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256
)
cat > "$OUT/NEXT-STEPS.txt" <<EOF
Fill the checklist in docs/validation/vless-udp-device-test-report.md.
Review and redact private data before sharing this directory.
Evidence root: $OUT
EOF
echo "Capture complete. Fill the device-test report and review files for private data."
