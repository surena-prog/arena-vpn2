#!/usr/bin/env bash
set +e
out="${RUNNER_TEMP:-/tmp}/android-emulator-diagnostics"
mkdir -p "$out"
serial="${ANDROID_SERIAL:-emulator-5554}"

# ADB can stall when the emulator remains offline; bound every diagnostic call so
# collecting evidence cannot hold the whole Actions job open indefinitely.
run_limited() {
  python3 - "$@" <<'PY'
import subprocess
import sys
try:
    result = subprocess.run(sys.argv[1:], text=True, timeout=12)
    sys.exit(result.returncode)
except subprocess.TimeoutExpired:
    print(f"Timed out after 12s: {' '.join(sys.argv[1:])}", file=sys.stderr)
    sys.exit(124)
PY
}

{
  echo "=== timestamp ==="
  date -u
  echo "=== host ==="
  uname -a
  sw_vers
  sysctl -n kern.hv_support 2>&1
  df -h
  echo "=== Android SDK binaries ==="
  command -v adb
  run_limited adb version
  command -v emulator
  run_limited emulator -version
  run_limited emulator -accel-check
  echo "=== processes ==="
  ps -Ao pid,ppid,stat,command | grep -E '[e]mulator|[q]emu|[a]db' || true
  echo "=== ADB server/devices ==="
  run_limited adb devices -l
  run_limited adb start-server
  device_list="$(run_limited adb devices -l 2>&1)"
  echo "$device_list"
  if printf '%s\n' "$device_list" | awk -v s="$serial" '$1 == s && $2 == "device" {found=1} END {exit !found}'; then
    run_limited adb -s "$serial" shell getprop > "$out/getprop.txt" 2>&1
    run_limited adb -s "$serial" shell getprop sys.boot_completed > "$out/boot-completed.txt" 2>&1
    run_limited adb -s "$serial" logcat -b all -d -t 5000 > "$out/logcat.txt" 2>&1
  else
    echo "Device is absent/offline; skipped shell/logcat queries." > "$out/device-state.txt"
  fi
} > "$out/host-adb.txt" 2>&1

find "$out" -maxdepth 1 -type f -name 'emulator.log' -print
cat "$out/host-adb.txt"
test ! -f "$out/smoke-results.txt" || cat "$out/smoke-results.txt"
