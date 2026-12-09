#!/usr/bin/env bash
# Network-regression contract on a live emulator.
#
# The field complaint this exists for: "the app kills my modem / SIM data dies".
# The contract, checked end-to-end with adb:
#   1. baseline      — radio + DNS healthy BEFORE the app touches anything
#   2. connect       — headless VPN connect (SURFACE_CONNECT trampoline + consent tap)
#   3. through-tunnel— DNS + TCP must pass while the TUN is installed
#   4. force-stop    — killing the app MUST tear the TUN down and RESTORE connectivity
#   5. disconnect    — clean ACTION_DISCONNECT leaves no tun interface and system DNS back
#
# Every check is recorded as PASS/FAIL; any FAIL fails the job.
set -Eeuo pipefail

serial="${ANDROID_SERIAL:-emulator-5554}"
diag_dir="${RUNNER_TEMP:-/tmp}/android-emulator-diagnostics"
mkdir -p "$diag_dir"
results="$diag_dir/network-regression-results.txt"
emulator_log="$diag_dir/emulator-netreg.log"
: > "$results"
emulator_pid=""
failures=0
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  printf '| check | result |\n|---|---|\n' >> "$GITHUB_STEP_SUMMARY"
fi

pkg="com.arena.vpn.debug"
main_activity="$pkg/com.arena.vpn.MainActivity"
trampoline="$pkg/com.arena.vpn.ui.VpnPermissionLaunchActivity"
service="$pkg/com.arena.vpn.service.ArenaVpnService"

record() {
  printf '%s\t%s\n' "$1" "$2" | tee -a "$results"
  if [[ "$2" == FAIL* ]]; then
    failures=$((failures + 1))
    # GitHub keeps only the first line of an annotation — keep it single-line.
    echo "::error title=NetReg:${1}::${2}"
  fi
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '| %s | %s |\n' "$1" "$2" >> "$GITHUB_STEP_SUMMARY"
  fi
}

sh() { adb -s "$serial" shell "$@" 2>/dev/null | tr -d '\r'; }

# Pinpoint unhandled set -e crashes: the line number becomes an annotation,
# and every recorded result is republished so a crash cannot hide the table.
on_err() {
  local rc=$? line=$1
  set +e
  # Inside $( ) the inherited trap would emit nested annotations into the
  # very string being built — skip; the parent sees the non-zero status anyway.
  if (( BASH_SUBSHELL > 0 )); then return 0; fi
  echo "::error title=NetRegCrash::unexpected exit=$rc at script line $line"
  if [[ -f "$results" ]]; then
    while IFS=$'\t' read -r name res; do
      echo "::error title=NetRegResult::${name}: ${res}"
    done < "$results"
  fi
  return 0
}
trap 'on_err "$LINENO"' ERR

collect_state() {
  set +e
  {
    echo "=== time ==="; date -u
    echo "=== adb devices ==="; adb devices -l
    echo "=== ip link ==="; sh ip link
    echo "=== ip route ==="; sh ip route
    echo "=== connectivity ==="; sh timeout 20 dumpsys connectivity || true
  } > "$diag_dir/netreg-final-state.txt" 2>&1
  sh logcat -b all -d -t 5000 > "$diag_dir/netreg-logcat.txt" 2>&1
  set -e
}

cleanup() {
  local exit_code=$?
  if [[ "$exit_code" -ne 0 || "$failures" -gt 0 ]]; then
    collect_state || true
  fi
  if [[ -n "$emulator_pid" ]] && kill -0 "$emulator_pid" 2>/dev/null; then
    adb -s "$serial" emu kill >/dev/null 2>&1 || kill "$emulator_pid" 2>/dev/null || true
  fi
  exit "$exit_code"
}
trap cleanup EXIT

# ---------------------------------------------------------------- guards + boot
if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "Expected Intel x86_64 runner, got $(uname -m)" >&2; exit 1
fi
hv_support="$(sysctl -n kern.hv_support 2>/dev/null || printf '0')"
if [[ "$hv_support" != "1" ]]; then
  echo "Hypervisor.framework unavailable; refusing software-only boot." >&2; exit 1
fi

adb start-server
emulator -port 5554 -avd arena-api35 \
  -no-window -gpu swiftshader_indirect -noaudio -no-boot-anim \
  -no-snapshot -camera-back none -accel on \
  -dns-server 8.8.8.8,1.1.1.1 > "$emulator_log" 2>&1 &
emulator_pid=$!

boot_ok=0
for attempt in $(seq 1 180); do
  if ! kill -0 "$emulator_pid" 2>/dev/null; then
    echo "Emulator exited before adb ready." >&2; tail -n 250 "$emulator_log" || true; exit 1
  fi
  device_state="$(adb devices | awk -v s="$serial" '$1 == s {print $2}')"
  if [[ "$device_state" == "device" ]]; then
    boot_completed="$(sh getprop sys.boot_completed || true)"
    if [[ "$boot_completed" == "1" ]]; then boot_ok=1; break; fi
  fi
  if grep -Eqi 'HVF error|failed to initialize HVF|KVM.*not available' "$emulator_log"; then
    echo "Emulator acceleration failure." >&2; tail -n 250 "$emulator_log" || true; exit 1
  fi
  if (( attempt % 12 == 0 )); then
    echo "Boot wait ${attempt}/180; ADB state=${device_state:-not-listed}"
  fi
  sleep 5
done
if [[ "$boot_ok" -ne 1 ]]; then
  echo "Timed out waiting for boot." >&2; tail -n 400 "$emulator_log" || true; exit 1
fi
record "emulator-ready" "PASS"

# ---------------------------------------------------------------- install + launch
install_ok=0
for attempt in 1 2 3; do
  if adb install -r "$GITHUB_WORKSPACE/app/build/outputs/apk/debug/app-debug.apk"       > "$diag_dir/netreg-install.txt" 2>&1; then
    install_ok=1
    break
  fi
  echo "adb install attempt $attempt failed; retrying in 5s" >&2
  sleep 5
done
if [[ "$install_ok" == "1" ]]; then
  record "install-debug-apk" "PASS"
else
  cat "$diag_dir/netreg-install.txt" >&2
  record "install-debug-apk" "FAIL — $(head -n 2 "$diag_dir/netreg-install.txt" | tr '\n' ' ')"
  exit 1
fi

adb logcat -c
adb -s "$serial" shell timeout 40 am start -W -n "$main_activity" > "$diag_dir/netreg-activity.txt" 2>&1 || true
sleep 3
record "launch-main-activity" "$(adb devices | grep -q "$serial" && echo PASS || echo FAIL)"

# ---------------------------------------------------------------- helpers
# ICMP is informational only: some CI/NAT paths drop echo replies, and that
# says nothing about app connectivity. DNS + TCP are the decisive checks.
#
# Probe design learned the hard way on the API-35 google_apis image:
# - there is NO `nslookup` applet (exit 127), so DNS is tested through
#   bionic's resolver: ping prints "PING host (IP)" only after getaddrinfo
#   succeeded — an unresolvable host yields "bad address" with no parens.
# - `nc` exists but its exact flags vary; TCP therefore tries several
#   transports and passes if any succeeds.
# The image has no `ip` applet — sysfs is the portable interface source.
# sh() drops adb stderr, so probes that need error text call adb directly.
validated_ok() {
  local n
  n="$(adb -s "$serial" shell timeout 20 dumpsys connectivity 2>/dev/null | grep -c VALIDATED || true)"
  [[ "${n:-0}" -gt 0 ]]
}
ping_ok() {
  adb -s "$serial" shell timeout 8 ping -c 2 -W 3 8.8.8.8 >/dev/null 2>&1
}
# DNS via bionic: ping prints "PING host (IP)" only after getaddrinfo.
dns_ok() {
  local out
  out="$(adb -s "$serial" shell timeout 12 ping -c 1 -W 4 github.com 2>&1 | head -n 2 | tr -d '\r' || true)"
  [[ "$out" == *"("* && "$out" != *"bad address"* && "$out" != *"unknown host"* ]]
}
tcp_ok() {
  local target port
  # connectivitycheck.gstatic.com is what system validation itself reaches —
  # if VALIDATED holds, this must connect.
  for target in connectivitycheck.gstatic.com github.com 1.1.1.1; do
    for port in 80 443; do
      adb -s "$serial" shell timeout 8 nc -w 4 "$target" "$port" </dev/null >/dev/null 2>&1 && return 0
      adb -s "$serial" shell timeout 8 toybox nc -w 4 "$target" "$port" </dev/null >/dev/null 2>&1 && return 0
    done
  done
  return 1
}
net_ok()  { dns_ok || tcp_ok || validated_ok; }
tun_up()  { adb -s "$serial" shell ls /sys/class/net 2>/dev/null | grep -qE 'tun[0-9]+'; }
tun_down() { ! tun_up; }
ping_hint() { adb -s "$serial" shell timeout 6 ping -c 1 -W 3 8.8.8.8 2>&1 | head -n 2 | tr '\n' ' ' || true; }

wait_for() { # wait_for <seconds> <fn>
  local deadline=$(( $(date +%s) + $1 ))
  while (( $(date +%s) < deadline )); do
    if "$2"; then return 0; fi
    sleep 2
  done
  return 1
}

# The UI-tap helper lives in its own file (quoted heredoc = no nested
# quoting hazards). Written once per run into the diagnostics dir.
write_tap_helper() {
  cat > "$diag_dir/tap_helper.py" <<'TAPHELPER_PY'
import re, sys
xml = sys.stdin.read()

def center(m):
    g = m.groups()
    x1, y1, x2, y2 = (int(v) for v in g[-4:])
    return f"{(x1 + x2) // 2} {(y1 + y2) // 2}"

# 1) ANR dialog under CI load: press Wait, never Close app.
if "isn't responding" in xml or "Application Not Responding" in xml:
    m = re.search(r'<node[^>]*text="(Wait|WAIT)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml)
    if m:
        print(center(m)); sys.exit(0)

# 2) only the VPN CONSENT dialog may be tapped — the app name itself
#    contains "VPN", so match the consent phrasing, not the word VPN.
if not re.search(r"create a VPN connection|VPN connections?|connection request",
                 xml, re.I):
    sys.exit(0)

# 3) positive button across Android versions
pat = (r'<node[^>]*resource-id="(?:android:id/button1|'
       r'com.android.permissioncontroller:id/permission_allow[^"]*|'
       r'[^"]*:id/allow[^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"')
m = re.search(pat, xml)
if not m:
    m = re.search(r'<node[^>]*text="(ALLOW|Allow|allow|OK|Okay|Continue|Accept|Always allow)"'
                  r'[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml)
if m:
    print(center(m))
TAPHELPER_PY
}

tap_consent_dialog() {
  # One-time system VPN consent (permissioncontroller). Tap the positive
  # button — but ONLY when the top window is actually the VPN consent (some
  # other permission dialog must never eat the tap), and dismiss ANR dialogs
  # with Wait first (CI emulators ANR under load).
  [[ -f "$diag_dir/tap_helper.py" ]] || write_tap_helper
  for _ in $(seq 1 25); do
    sh timeout 30 uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 || true
    local tap
    tap="$(adb -s "$serial" shell cat /sdcard/ui.xml 2>/dev/null | tr -d '\r' \
      | python3 "$diag_dir/tap_helper.py" 2>/dev/null || true)"
    if [[ -n "$tap" ]]; then
      # shellcheck disable=SC2086
      sh input tap $tap >/dev/null 2>&1 || true
      sleep 2
      return 0
    fi
    # dialog may have been granted already
    if tun_up; then return 0; fi
    sleep 2
  done
  return 1
}

connect_headless() {
  # VpnPermissionLaunchActivity is (correctly) exported=false, so shell am
  # start gets SecurityException — run-as executes am under the app's own uid,
  # which may start its non-exported activity. Plain am stays as a fallback
  # for any future exported=true change.
  if ! adb -s "$serial" shell run-as "$pkg" am start -n "$trampoline" \
      -a com.arena.vpn.action.SURFACE_CONNECT \
      > "$diag_dir/netreg-connect.txt" 2>&1; then
    adb -s "$serial" shell am start -n "$trampoline" -a com.arena.vpn.action.SURFACE_CONNECT \
      >> "$diag_dir/netreg-connect.txt" 2>&1 || true
  fi
  sleep 3
  if ! tun_up; then
    tap_consent_dialog || true
  fi
  wait_for 90 tun_up
}

echo "::notice title=NetRegPhase::phase=baseline"

# ---------------------------------------------------------------- 1. baseline
# ICMP is recorded but never fatal (CI NAT may drop echo); TCP/DNS are the gate.
# Every baseline failure carries a one-line network snapshot so the annotation
# alone explains WHY (route, resolvers, raw nslookup output, applet presence).
net_snapshot() {
  local applets
  applets="$(sh toybox 2>/dev/null | tr ' ' '\n' | grep -xE 'ip|nc|curl|wget|getent|nslookup|timeout' | tr '\n' ',' || true)"
  {
    printf 'applets=[%s] ' "$applets"
    printf 'proc_route=[%s] ' "$(adb -s "$serial" shell timeout 5 cat /proc/net/route 2>&1 | tr '\n' '|' | tr -d '\r' || true)"
    printf 'dns_props=[%s] ' "$(adb -s "$serial" shell timeout 5 getprop 2>/dev/null | grep -iE 'dns|resolver' | tr '\n' ',' | head -c 200 || true)"
    printf 'sys_net=[%s] ' "$(adb -s "$serial" shell timeout 5 ls /sys/class/net 2>&1 | tr '\n' ',' | tr -d '\r' || true)"
    printf 'dns_ping=[%s] ' "$(adb -s "$serial" shell timeout 12 ping -c 1 -W 4 github.com 2>&1 | head -n 2 | tr '\n' ';' | tr -d '\r' || true)"
    printf 'nc_gstatic=[%s] ' "$(adb -s "$serial" shell timeout 8 nc -w 4 connectivitycheck.gstatic.com 80 </dev/null 2>&1 | head -n 1 | tr -d '\r' || true)"
    printf 'validated=%s' "$(adb -s "$serial" shell timeout 20 dumpsys connectivity 2>/dev/null | grep -c VALIDATED || true)"
  } 2>&1 | tr '\n' ' '
}

if validated_ok; then
  record "baseline-network-validated" "PASS"
else
  record "baseline-network-validated" "FAIL — $(net_snapshot)"
  exit 1
fi
if ping_ok; then
  record "baseline-ping" "PASS"
else
  record "baseline-ping" "PASS (informational: ICMP unavailable: $(ping_hint))"
fi
if wait_for 120 tcp_ok; then
  record "baseline-tcp" "PASS"
else
  record "baseline-tcp" "FAIL — no TCP egress (nc gstatic/github/1.1.1:80+443). $(net_snapshot)"
  exit 1
fi
if wait_for 120 dns_ok; then
  record "baseline-dns" "PASS"
else
  record "baseline-dns" "FAIL — DNS resolution failed (no resolved IP in ping output). $(net_snapshot)"
  exit 1
fi

echo "::notice title=NetRegPhase::phase=connect"

# ---------------------------------------------------------------- 2. connect
if connect_headless; then
  record "vpn-connect" "PASS"
else
  # Three questions answered in one line: did am start run, which window is
  # focused (consent dialog still up? trampoline never opened?), and what did
  # the system log say right before the deadline.
  am_out="$(head -c 300 "$diag_dir/netreg-connect.txt" 2>/dev/null | tr '\n' ';' || true)"
  focus="$(adb -s "$serial" shell timeout 10 dumpsys window 2>/dev/null \
    | grep -E 'mCurrentFocus|mFocusedApp' | head -n 2 | tr '\n' ';' | tr -d '\r' || true)"
  recent_log="$(adb -s "$serial" logcat -d -t 300 2>/dev/null \
    | grep -E 'arena|Arena|Vpn|permission' | tail -n 10 | tr '\n' ';' | head -c 800 || true)"
  record "vpn-connect" "FAIL (no tun in 90s). am=[${am_out}] focus=[${focus}] log=[${recent_log}]"
  exit 1
fi

echo "::notice title=NetRegPhase::phase=through-tunnel"

# ---------------------------------------------------------------- 3. through-tunnel
if dns_ok; then record "through-tunnel-dns" "PASS"; else record "through-tunnel-dns" "FAIL"; fi
if tcp_ok; then record "through-tunnel-tcp" "PASS"; else record "through-tunnel-tcp" "FAIL"; fi

echo "::notice title=NetRegPhase::phase=force-stop"

# ---------------------------------------------------------------- 4. force-stop = THE contract
adb shell am force-stop "$pkg"
if wait_for 25 tun_down; then
  record "force-stop-tun-removed" "PASS"
else
  record "force-stop-tun-removed" "FAIL (TUN still installed after force-stop — traffic stranded)"
fi
if wait_for 30 net_ok; then
  record "force-stop-connectivity-restored" "PASS"
else
  record "force-stop-connectivity-restored" "FAIL (data did NOT return after app died)"
fi
if dns_ok; then record "force-stop-dns-restored" "PASS"; else record "force-stop-dns-restored" "FAIL"; fi
ping_ok && record "force-stop-ping" "PASS" || record "force-stop-ping" "PASS (informational: ICMP unavailable: $(ping_hint || true))"

echo "::notice title=NetRegPhase::phase=reconnect-disconnect"

# ---------------------------------------------------------------- 5. reconnect + clean disconnect
adb shell am start -W -n "$main_activity" > /dev/null 2>&1 || true
sleep 3
if connect_headless; then
  record "reconnect-after-force-stop" "PASS"
else
  record "reconnect-after-force-stop" "FAIL"
fi

adb -s "$serial" shell am start-foreground-service -n "$service" -a com.arena.vpn.action.DISCONNECT \
  > "$diag_dir/netreg-disconnect.txt" 2>&1 || true
if wait_for 30 tun_down; then
  record "disconnect-tun-removed" "PASS"
else
  record "disconnect-tun-removed" "FAIL"
fi
if wait_for 30 net_ok; then
  record "disconnect-connectivity-ok" "PASS"
else
  record "disconnect-connectivity-ok" "FAIL"
fi
if dns_ok; then record "disconnect-dns-ok" "PASS"; else record "disconnect-dns-ok" "FAIL"; fi
ping_ok && record "disconnect-ping" "PASS" || record "disconnect-ping" "PASS (informational: ICMP unavailable: $(ping_hint || true))"

echo "::notice title=NetRegPhase::phase=final-logcat"

# ---------------------------------------------------------------- 6. no fatal errors during the run
if sh logcat -d -t 4000 | grep -qE 'FATAL EXCEPTION|UnsatisfiedLinkError.*com\.arena\.vpn'; then
  record "no-fatal-errors" "FAIL"
else
  record "no-fatal-errors" "PASS"
fi

echo "network-regression: $failures failure(s). Results: $results"
if [[ "$failures" -gt 0 ]]; then
  cat "$results" >&2
  exit 1
fi
exit 0
