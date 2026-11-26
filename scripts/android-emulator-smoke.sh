#!/usr/bin/env bash
set -Eeuo pipefail

serial="${ANDROID_SERIAL:-emulator-5554}"
diag_dir="${RUNNER_TEMP:-/tmp}/android-emulator-diagnostics"
mkdir -p "$diag_dir"
results="$diag_dir/smoke-results.txt"
emulator_log="$diag_dir/emulator.log"
: > "$results"
emulator_pid=""
boot_ok=0

record() {
  printf '%s\t%s\n' "$1" "$2" | tee -a "$results"
}

collect_state() {
  set +e
  {
    echo "=== time ==="
    date -u
    echo "=== runner ==="
    uname -a
    sw_vers
    sysctl -n kern.hv_support 2>&1
    echo "=== ADB ==="
    adb version
    adb devices -l
    adb -s "$serial" get-state
    echo "=== boot property ==="
    adb -s "$serial" shell getprop sys.boot_completed
  } > "$diag_dir/final-state.txt" 2>&1
  adb -s "$serial" shell getprop > "$diag_dir/getprop.txt" 2>&1
  adb -s "$serial" logcat -b all -d -t 5000 > "$diag_dir/logcat.txt" 2>&1
  set -e
}

cleanup() {
  local exit_code=$?
  if [[ "$exit_code" -ne 0 ]]; then
    collect_state || true
  fi
  if [[ -n "$emulator_pid" ]] && kill -0 "$emulator_pid" 2>/dev/null; then
    adb -s "$serial" emu kill >/dev/null 2>&1 || kill "$emulator_pid" 2>/dev/null || true
  fi
  exit "$exit_code"
}
trap cleanup EXIT

if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "Expected Intel x86_64 runner, got $(uname -m)" >&2
  exit 1
fi
hv_support="$(sysctl -n kern.hv_support 2>/dev/null || printf '0')"
if [[ "$hv_support" != "1" ]]; then
  echo "Hypervisor.framework unavailable (kern.hv_support=$hv_support); not attempting unaccelerated boot." >&2
  exit 1
fi

adb start-server
adb devices -l
emulator -port 5554 -avd arena-api35 \
  -no-window -gpu swiftshader_indirect -noaudio -no-boot-anim \
  -no-snapshot -camera-back none -accel on > "$emulator_log" 2>&1 &
emulator_pid=$!
echo "Started emulator process pid=$emulator_pid with hardware acceleration required."

# Give Android up to 15 minutes for a cold boot. The timeout is deliberate: do not
# treat an installed AVD or an emulator process as a successful boot.
for attempt in $(seq 1 180); do
  if ! kill -0 "$emulator_pid" 2>/dev/null; then
    echo "Emulator process exited before the ADB device became ready." >&2
    tail -n 250 "$emulator_log" || true
    exit 1
  fi
  device_state="$(adb devices | awk -v s="$serial" '$1 == s {print $2}')"
  if [[ "$device_state" == "device" ]]; then
    boot_completed="$(adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
    if [[ "$boot_completed" == "1" ]]; then
      boot_ok=1
      echo "PASS: adb device is device; sys.boot_completed=1"
      break
    fi
  fi
  if grep -Eqi 'HVF error|failed to initialize HVF|failed to initialize.*accelerat|KVM.*not available' "$emulator_log"; then
    echo "Emulator reported an acceleration failure." >&2
    tail -n 250 "$emulator_log" || true
    exit 1
  fi
  if (( attempt % 12 == 0 )); then
    echo "Boot wait ${attempt}/180; ADB state=${device_state:-not-listed}; sys.boot_completed=${boot_completed:-unset}"
    adb devices -l || true
  fi
  sleep 5
done
if [[ "$boot_ok" -ne 1 ]]; then
  echo "Timed out waiting for adb state=device and sys.boot_completed=1." >&2
  tail -n 400 "$emulator_log" || true
  exit 1
fi
record "emulator-ready" "PASS"

if adb install -r "$GITHUB_WORKSPACE/app/build/outputs/apk/debug/app-debug.apk" > "$diag_dir/install.txt" 2>&1; then
  record "install-debug-apk" "PASS"
else
  cat "$diag_dir/install.txt" >&2
  record "install-debug-apk" "FAIL"
  exit 1
fi

adb logcat -c
if adb shell am start -W -n com.arena.vpn.debug/com.arena.vpn.MainActivity > "$diag_dir/activity-start.txt" 2>&1; then
  cat "$diag_dir/activity-start.txt"
  record "launch-main-activity" "PASS"
else
  cat "$diag_dir/activity-start.txt" >&2
  record "launch-main-activity" "FAIL"
  exit 1
fi

app_pid=""
for attempt in $(seq 1 60); do
  app_pid="$(adb -s "$serial" shell pidof com.arena.vpn.debug 2>/dev/null | tr -d '\r' || true)"
  [[ -n "$app_pid" ]] && break
  sleep 1
done
if [[ -z "$app_pid" ]]; then
  echo "App process did not stay alive after launch." >&2
  adb logcat -d -t 3000 > "$diag_dir/app-logcat.txt" 2>&1 || true
  record "app-process-alive" "FAIL"
  exit 1
fi
record "app-process-alive" "PASS pid=$app_pid"

if adb logcat -d -t 3000 | grep -E 'FATAL EXCEPTION|UnsatisfiedLinkError.*com\.arena\.vpn'; then
  echo "Fatal app/native-load error detected during launch." >&2
  record "no-fatal-launch-errors" "FAIL"
  exit 1
fi
record "no-fatal-launch-errors" "PASS"

if adb shell dumpsys activity activities | grep -E 'mResumedActivity.*com\.arena\.vpn\.debug|topResumedActivity.*com\.arena\.vpn\.debug'; then
  record "main-activity-resumed" "PASS"
else
  record "main-activity-resumed" "FAIL"
  exit 1
fi

collect_state
printf 'Android smoke checks completed successfully. Results: %s\n' "$results"
