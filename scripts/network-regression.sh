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

# Monotonic annotation-position counter (see record()).
ANN_SEQ=0

# Diagnostics as ::warning: the checks API keeps only the LAST custom
# ::error (every record before vpn-connect vanished across 6 runs, even
# unconditional ones) while notices coexist — warnings are the open lane.
record_warn() {
    ANN_SEQ=$((ANN_SEQ + 1))
    echo "::warning file=scripts/network-regression.sh,line=${ANN_SEQ},title=NetReg:${1}::${2}"
}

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
trampoline="$pkg/com.arena.vpn.ui.VpnPermissionLaunchActivity"
service="$pkg/com.arena.vpn.service.ArenaVpnService"

record() {
  printf '%s\t%s\n' "$1" "$2" | tee -a "$results"
  if [[ "$2" == FAIL* ]]; then
    failures=$((failures + 1))
    # GitHub keeps only the first line of an annotation — keep it single-line.
    # Unique file/line per call: the checks API stores ONE annotation per
    # (path, line, level), and the default position (file=.github, line=1)
    # made every record overwrite the previous one — only the last survived
    # (65fe908: vpn-diag emitted, never stored).
    ANN_SEQ=$((ANN_SEQ + 1))
    echo "::error file=scripts/network-regression.sh,line=${ANN_SEQ},title=NetReg:${1}::${2}"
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
  ANN_SEQ=$((ANN_SEQ + 1))
  echo "::error file=scripts/network-regression.sh,line=${ANN_SEQ},title=NetRegCrash::unexpected exit=$rc at script line $line"
  if [[ -f "$results" ]]; then
    while IFS=$'\t' read -r name res; do
      ANN_SEQ=$((ANN_SEQ + 1))
      echo "::error file=scripts/network-regression.sh,line=${ANN_SEQ},title=NetRegResult::${name}: ${res}"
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

# Let the post-boot GMS/NearbySharing churn settle: those first-minute storms
# produced the systemui/permissioncontroller ANRs that block uiautomator
# dumps (runs fc7a3fb..1a3a303).
# Root BEFORE the logcat capture: strategy1's adb root restarts adbd
# and would kill a running capture (68f0fd6 log=[] was empty exactly
# this way while Starting: proved the trampoline ran). Once root is
# established here, strategy1's `adb root` is a no-op and never restarts
# adbd again.
adb root >/dev/null 2>&1 || true
adb wait-for-device >/dev/null 2>&1 || true

sleep 45

# Persistent logcat capture: the ring buffer churns thousands of system
# lines per minute and by FAIL time every ArenaIpc/VpnPermissionLaunch
# line had scrolled out (runs b8c761a..f5995b1). Capture the whole run
# to a file; adbd does not restart after this point (adb root is done).
adb logcat -c >/dev/null 2>&1 || true
adb logcat -v time > "$diag_dir/logcat-run.txt" 2>&1 &
LOGCAT_CAPTURE_PID=$!
trap 'kill "$LOGCAT_CAPTURE_PID" 2>/dev/null || true' EXIT

# Animations cost CPU the consent dialog needs — disable them.
adb -s "$serial" shell settings put global window_animation_scale 0 >/dev/null 2>&1 || true
adb -s "$serial" shell settings put global transition_animation_scale 0 >/dev/null 2>&1 || true
adb -s "$serial" shell settings put global animator_duration_scale 0 >/dev/null 2>&1 || true
# Hide ANR/crash DIALOGS: they covered the VPN consent and made every
# uiautomator dump idle-timeout to empty (runs fc7a3fb..d718e3e). The
# underlying ANRs still log; only the blocking windows disappear.
adb -s "$serial" shell settings put global hide_error_dialogs 1 >/dev/null 2>&1 || true

# Guest memory diet: under swiftshader the stock Google components
# SIGABRT (f0d9516: com.google.android.as x2, bluetooth x2) and LMKD
# reschedules our service restart at "0ms for mem-pressure-event".
# Drop the crashers + reclaim page cache BEFORE the connect phase.
adb -s "$serial" shell pm uninstall --user 0 com.google.android.as \
  >/dev/null 2>&1 || true
adb -s "$serial" shell pm uninstall --user 0 com.google.android.partnersetup \
  >/dev/null 2>&1 || true
adb -s "$serial" shell pm disable-user --user 0 com.android.bluetooth \
  >/dev/null 2>&1 || true
adb -s "$serial" shell pm disable-user --user 0 com.android.printspooler \
  >/dev/null 2>&1 || true
adb -s "$serial" shell svc bluetooth disable >/dev/null 2>&1 || true
adb -s "$serial" shell 'echo 3 > /proc/sys/vm/drop_caches' >/dev/null 2>&1 || true
adb -s "$serial" shell am kill-all >/dev/null 2>&1 || true

# The diet runs HERE, right after boot settings and BEFORE baseline:
# `pm disable-user com.android.bluetooth` flips the RoleManager
# ROLE_BLUETOOTH slot — doing it immediately before connect seeded the
# RoleController/PermissionService contention that starved
# handleBindApplication, phone startup and our own service exec
# (netreg 6994ec6/451848c am_anr subjects). Baseline now measures the
# radio AFTER the diet + its settle time.
sleep 10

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

# `install -r` KEEPS old app data, so a local AVD previously used for manual
# testing boots a DIFFERENT active profile than CI's fresh AVD (observed
# 2026-12-07: a dirty local store entered psiphon while a fresh store boots
# preset-masque-h3). Reset app data so every run exercises the shipped
# first-run store; CI's fresh AVD gets this implicitly, pm clear is a no-op
# there. Without it local and CI netreg runs are not the same test.
adb shell pm clear "$pkg" > /dev/null 2>&1 || true

adb logcat -c
# MainActivity is deliberately NOT launched here: its first-run flow queues
# the notifications permission dialog on top of the VPN consent (observed in
# run c4149ad) and is a prime ANR source under swiftshader. The smoke
# workflow already proves the activity opens; netreg exercises the
# trampoline + service paths only.
record "launch-main-activity" "PASS (skipped by design — smoke covers the activity)"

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
vpn_process_alive() {
  local pid
  pid="$(adb -s "$serial" shell pidof "$pkg:vpn" 2>/dev/null | tr -d '\r' || true)"
  [[ -n "$pid" ]]
}
tun_up()  { grep -qE 'tun[0-9]+' <<< "$(adb -s "$serial" shell ls /sys/class/net 2>/dev/null || true)"; }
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

# The physical link must work before the app owns a TUN. Otherwise an external
# DNS/egress failure can masquerade as a VPN regression (and drive the default
# Auto-Pilot into its 180s Psiphon emergency path).
if dns_ok; then
  record "baseline-dns" "PASS"
else
  record "baseline-dns" "FAIL (DNS unavailable before VPN; refusing to attribute it to the app)"
  exit 1
fi
if validated_ok; then
  record "baseline-connectivity" "PASS (Android reports VALIDATED)"
elif tcp_ok; then
  record "baseline-connectivity" "PASS (TCP reachable)"
else
  record "baseline-connectivity" "FAIL (no validated link or TCP egress before VPN)"
  exit 1
fi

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

ALLOW_PAT = (
    r'<node[^>]*resource-id="(?:android:id/button1|'
    r'com.android.permissioncontroller:id/permission_allow[^"]*|'
    r'[^"]*:id/allow[^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)
ALLOW_TEXT_PAT = (
    r'<node[^>]*(?:text|content-desc)="(ALLOW|Allow|allow|OK|Okay|Continue|Accept|Always allow)"'
    r'[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)
DENY_PAT = (
    r'<node[^>]*resource-id="(?:com.android.permissioncontroller:id/permission_deny[^"]*|'
    r'android:id/button2)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)
# Note: the system uses the TYPOGRAPHIC apostrophe in "Don\u2019t allow".
DENY_TEXT_PAT = (
    r'<node[^>]*(?:text|content-desc)="(Don.t allow|Deny|No thanks|NOT NOW|Not now)"'
    r'[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)

# 1) ANR dialog under CI load: press Wait, never Close app.
if "isn't responding" in xml or "Application Not Responding" in xml:
    m = re.search(r'<node[^>]*text="(Wait|WAIT)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml)
    if m:
        print(center(m)); sys.exit(0)

# 2) the VPN consent itself -> tap ALLOW (this is the only dialog we grant).
if re.search(r"create a VPN connection|VPN connections?|connection request", xml, re.I):
    m = re.search(ALLOW_PAT, xml) or re.search(ALLOW_TEXT_PAT, xml)
    if m:
        print(center(m)); sys.exit(0)

# 3) any OTHER permission dialog (notifications, battery, ...) -> tap DENY so
#    it dismisses and stops covering the queued VPN consent. Denying in CI is
#    harmless; granting blindly is not.
m = re.search(DENY_PAT, xml) or re.search(DENY_TEXT_PAT, xml)
if m:
    print(center(m)); sys.exit(0)

# 4) legacy fallback: consent-shaped window matched only by the generic VPN
#    word (older controllers) -> allow.
if re.search(r"VPN", xml, re.I):
    m = re.search(ALLOW_PAT, xml) or re.search(ALLOW_TEXT_PAT, xml)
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
  local _tap_i=0
  for _ in $(seq 1 15); do
    _tap_i=$((_tap_i + 1))
    sh timeout 30 uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 || true
    local tap
    tap="$(adb -s "$serial" shell cat /sdcard/ui.xml 2>/dev/null | tr -d '\r' \
      | python3 "$diag_dir/tap_helper.py" 2>/dev/null || true)"
    if [[ -z "$tap" ]]; then
      # Dialog confirmed on screen but no node matched (dump quirks): the
      # pixel_2 permission dialog layout is fixed — positive button sits in
      # the bottom-right of the [28,513][1052,1344] card.
      local focus_line
      focus_line="$(adb -s "$serial" shell timeout 8 dumpsys window 2>/dev/null \
        | awk '/mCurrentFocus/ && !found {print; found=1}' | tr -d '\r' || true)"
      if [[ "$focus_line" == *"Application Not Responding"* ]]; then
        # ANR window blocks uiautomator entirely — Wait sits at the card's
        # bottom-right on the pixel_2 layout; Close app is bottom-left.
        tap="796 1250"
      elif [[ "$focus_line" == *permissioncontroller* ]]; then
        tap="796 1285"
      fi
    fi
    if [[ -n "$tap" ]]; then
      # shellcheck disable=SC2086
      sh input tap $tap >/dev/null 2>&1 || true
      sleep 2
      # Never return here: a Wait-dismissal must be followed by the Allow
      # tap on the next iteration. Only a live tun ends the loop.
    fi
    if tun_up; then return 0; fi
    # The permissioncontroller host is ANR-killed under CI load; re-fire
    # only when no VPN process exists. Repeated starts while a service is
    # already running add foreground/telemetry binder work to a congested
    # system_server without helping an in-flight Aether/Psiphon attempt.
    if (( _tap_i % 8 == 7 )) && ! vpn_process_alive; then
      # plain am: adbd is root by now (uid0 is export-exempt)
      adb -s "$serial" shell am start --user 0 -n "$trampoline" \
        -a com.arena.vpn.action.SURFACE_CONNECT >/dev/null 2>&1 || true
      sleep 3
    fi
    sleep 2
  done
  return 1
}

connect_headless() {
  # Three strategies, cheapest first — each is a legal shell operation:
  #  1. Best-effort consent bypass: OP_ACTIVATE_VPN (if the platform honors
  #     it, establish works with no dialog at all) + direct service start.
  #     The service runs under run-as so its same-uid start sidesteps the
  #     BIND_VPN_SERVICE caller check.
  #  2. adb root, then plain am start of the exported=false trampoline
  #     (uid0 is export-exempt — the launch evidenced in ebf2c2e) with
  #     consent taps until tun appears.
  #  3. One more root launch with an extended tap window.
  # The consent tap only matters for legs 2/3.
  local out="$diag_dir/netreg-connect.txt"
  : > "$out"

  echo "--- vpn cmd probe ---" >> "$out"
  {
    adb -s "$serial" shell cmd -l 2>/dev/null | tr ' ' '\n' | grep -iE 'vpn|permission' || true
    for c in vpn_management permission permissionmgr; do
      echo "[$c]"
      adb -s "$serial" shell cmd "$c" help 2>&1 | head -n 6 || true
    done
  } >> "$out" 2>&1 || true

  echo "--- strategy1: appops + root + trampoline + taps ---" >> "$out"
  adb -s "$serial" shell appops set "$pkg" ACTIVATE_VPN allow >> "$out" 2>&1 || true

  # ROOT FIRST: adbd-as-root makes plain `am start` uid0, which is exempt
  # from the exported=false check — this is the launch that actually
  # opened the trampoline in ebf2c2e (WindowManager task evidence).
  # Pre-root shell am is uid2000 (denied, f3baa59) and run-as am is
  # denied by the callerPackage=shell/uid mismatch (da688c9) — neither
  # can ever work. The run-as startForegroundService leg is gone too:
  # BSFL sees callingPackage=com.android.shell + uidState NONE and
  # denies unconditionally — only the app's own in-app
  # startForegroundVpnSafely (after a consent RESULT_OK) can pass.
  adb -s "$serial" root >> "$out" 2>&1 || true
  adb -s "$serial" wait-for-device || true
  local waited=0
  while [[ "$(adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" != "1" ]]; do
    sleep 2
    waited=$((waited + 1))
    if (( waited > 30 )); then break; fi
  done

  # The crashed service keeps rescheduling restarts ("in 60762ms for
  # start-requested", mem-pressure reschedules) — that churn lands on
  # system_server exactly while permissioncontroller tries to open the
  # consent. Stop it first so the consent attempts get a quiet stack.
  adb -s "$serial" shell am stopservice --user 0 -n "$service" >> "$out" 2>&1 || true
  sleep 2

  # strategy0: straight startservice as root. The "start-requested"
  # restart storm means SOMETHING already started the service — most
  # likely prep==null (consent granted in an earlier attempt) and the
  # trampoline went straight to triggerConnect. If so, this leg skips
  # the trampoline entirely; a SecurityException in logcat answers the
  # consent question either way.
  echo "--- strategy0: root startservice CONNECT ---" >> "$out"
  adb -s "$serial" shell am startservice --user 0 -n "$service" \
    -a com.arena.vpn.action.CONNECT >> "$out" 2>&1 || true
  # 45s: under system_server congestion the aether boot + establish needs
  # more than the old 25s (451848c run: start intent delivery alone took
  # 72s). This leg is the cleanest path — no activity, no role churn.
  if wait_for 45 tun_up; then return 0; fi

  local attempt
  for attempt in 1 2 3; do
    echo "--- strategy1.$attempt: root trampoline + consent taps ---" >> "$out"
    if [[ "$attempt" == "1" ]] || ! vpn_process_alive; then
      adb -s "$serial" shell am start --user 0 -n "$trampoline" \
        -a com.arena.vpn.action.SURFACE_CONNECT >> "$out" 2>&1 || true
      sleep 3
    fi
    tap_consent_dialog || true
    if tun_up; then return 0; fi
    sleep 2
  done
  wait_for 30 tun_up && return 0

  # Last resort: another root launch with a longer tap window.
  echo "--- strategy2: root trampoline, extended taps ---" >> "$out"
  if ! vpn_process_alive; then
    adb -s "$serial" shell am start --user 0 -n "$trampoline" \
      -a com.arena.vpn.action.SURFACE_CONNECT >> "$out" 2>&1 || true
    sleep 3
  fi
  if ! tun_up; then
    tap_consent_dialog || true
  fi
  wait_for 60 tun_up
}

echo "::notice file=scripts/network-regression.sh,line=446,title=NetRegPhase::phase=connect"

# ---------------------------------------------------------------- 2. connect
if connect_headless; then
  record "vpn-connect" "PASS"
else
  # Three questions answered in one line: did am start run, which window is
  # focused (consent dialog still up? trampoline never opened?), and what did
  # the system log say right before the deadline.
  am_out="HEAD[$(head -c 350 "$diag_dir/netreg-connect.txt" 2>/dev/null | tr '\n' ';' || true)] \
TAIL[$(tail -c 550 "$diag_dir/netreg-connect.txt" 2>/dev/null | tr '\n' ';' || true)]"
  xml_head="$(adb -s "$serial" shell cat /sdcard/ui.xml 2>/dev/null | tr -d '\r' \
    | grep -oE '(text|content-desc|resource-id)="[^"]{1,60}"' \
    | grep -iE 'allow|deny|vpn|button|permission|connection' \
    | head -n 12 | tr '\n' ';' || true)"
  focus="$(adb -s "$serial" shell timeout 10 dumpsys window 2>/dev/null \
    | grep -E 'mCurrentFocus|mFocusedApp' | head -n 2 | tr '\n' ';' | tr -d '\r' || true)"
  # App-side evidence only: bare "permission" matched thousands of
  # AconfigFlags lines and drowned the ArenaIpc/consent lines out.
  # Tag-anchored: ` I/ArenaIpc(` etc — component-name matches also hit
  # WindowManager lines that merely mention the activity, and their
  # multi-hundred-byte dumps squeezed every real app line out of the
  # byte budget (c3959ee).
  recent_log="$(grep -E ' [IEW]/(ArenaIpc|VpnPermissionLaunch|ArenaVpnService|Arena[A-Z])\(' \
    "$diag_dir/logcat-run.txt" 2>/dev/null \
    | tail -n 60 | tr '\n' ';' | tail -c 3000 || true)"
  # Ladder-decision evidence: diagnosis (native + reconciled + recheck), the
  # plan that drove the argv, store/entry context. The generic log= field is a
  # 3000-byte tail that trims these away exactly when they matter — run
  # 49224122304's annotation could not say why PSIPHON_ONLY ran first because
  # the orch: diag lines fell outside the tail.
  diaglines="$(grep -E ' orch: (diag|aether plan|store loaded|entry)' \
    "$diag_dir/logcat-run.txt" 2>/dev/null \
    | tail -n 25 | tr '\n' ';' | tail -c 2500 || true)"
  # tr: the ::error workflow command is single-line — raw grep newlines
  # truncated the annotation mid-key (1f80d4f) and hid log=[...] entirely.
  proclist="$(adb -s "$serial" shell ps -A 2>/dev/null | grep -i arena \
    | awk '{print $9, $2}' | tr '\n' ';' | head -c 300 || true)"
  # The ANR *subject* (events buffer) says what timed out — service, broadcast,
  # input — without needing the trace at all.
  amanr="$(adb -s "$serial" shell logcat -d -b events 2>/dev/null \
    | grep -E 'am_anr' | tail -n 4 | tr '\n' ';' | head -c 700 || true)"
  # The :vpn process is repeatedly killed with "bg anr" (b664d6a) — the
  # ANR trace names the exact main-thread stack blocking the service.
  # Fetch the trace ONCE: the main block and the lock-holder block below
  # are two passes over the same bytes (a second adb cat per failure is
  # wasteful and can race the trace being rewritten).
  anr_trace="$(adb -s "$serial" shell 'cat /data/anr/anr_* 2>/dev/null' | tr -d '\r' || true)"
  anrdump="$(printf '%s\n' "$anr_trace" \
    | awk 'BEGIN{n=0}
      /^----- pid /{inours=0}
      /Cmd line: com.arena.vpn.debug:vpn/{inours=1}
      inours && !cap && /^"main" prio=/ {cap=1; n=0; buf=""; next}
      cap && (/^"/ || /^-----/) {cap=0; last=buf; next}
      cap {buf=buf $0 "|"; n++; if (n>90) {cap=0; last=buf}}
      END {printf "%s", last}' \
    | head -c 3500 || true)"
  # B3: main's block says "waiting to lock <0x..> held by thread N" — pull thread
  # N's OWN stack from the same :vpn pid section, or the trace never shows WHY
  # storeJvmLock was held for 20s (the missing half of the createChannel ANR).
  holder_tid="$(printf '%s\n' "$anrdump" | sed -n 's/.*held by thread \([0-9][0-9]*\).*/\1/p' | head -n1)"
  holderdump=""
  if [ -n "$holder_tid" ]; then
    holderdump="$(printf '%s\n' "$anr_trace" \
      | awk -v want="tid=$holder_tid" 'BEGIN{n=0}
        /^----- pid /{inours=0}
        /Cmd line: com.arena.vpn.debug:vpn/{inours=1}
        inours && !cap && / prio=/ && match($0, /tid=[0-9]+/) && substr($0, RSTART, RLENGTH) == want {cap=1; n=0; buf=$0 "|"; next}
        cap && (/^"/ || /^-----/) {cap=0; last=buf; next}
        cap {buf=buf $0 "|"; n++; if (n>60) {cap=0; last=buf}}
        END {printf "%s", last}' \
      | head -c 2500 || true)"
  fi
  keylines="$(grep -E 'Exception|Error|denied|Starting:|ForegroundService|result code|needsConsent' \
    "$diag_dir/netreg-connect.txt" 2>/dev/null \
    | head -c 500 | tr '\n' ';' || true)"
  # Full trampoline conversation: consent result codes + retry ladder.
  # The generic log= field truncated at "needsConse" (2e39127) — right
  # before the answer to "did permissioncontroller ever return a result".
  vpllog="$(grep -E ' [IEW]/VpnPermissionLaunch\(' "$diag_dir/logcat-run.txt" 2>/dev/null \
    | tail -n 30 | tr '\n' ';' | tail -c 1500 || true)"
  # The APP's crash head — the last FATAL belongs to whatever died last
  # (f0b3350 caught uiautomator's own DumpCommand timeout, not the app's
  # service crash). Anchor on `Process: com.arena.vpn.debug` and take the
  # lines around it; fall back to native Fatal signal / process death.
  crashhead=""
  if grep -q 'Process: com\.arena\.vpn' "$diag_dir/logcat-run.txt" 2>/dev/null; then
    # every app FATAL block, newest last — byte-tail keeps the recent ones
    crashhead="$(grep -B3 -A18 'Process: com\.arena\.vpn' "$diag_dir/logcat-run.txt" 2>/dev/null \
      | tr '\n' ';' | tail -c 1500 || true)"
  else
    crashhead="$(grep -E 'Fatal signal|Process: com\.arena\.vpn|has died.*arena|crashed service com\.arena\.vpn|lmkd.*arena|Killing.*arena.*adj|am_kill.*arena' \
      "$diag_dir/logcat-run.txt" 2>/dev/null | tail -n 8 \
      | tr '\n' ';' | head -c 900 || true)"
  fi
  # Targeted :vpn death probe (2026-12-13): the generic fallback above keeps
  # being flooded by bluetooth SIGABRTs (tail -n 8), and the annotation is the
  # only diagnostic channel that survives into the PR log — the artifact blob
  # store is unreachable from the triage sandbox. Capture the :vpn process's
  # own native-death / ANR / kill evidence explicitly.
  vpndeath="$(grep -E 'Fatal signal.*arena\.vpn|ANR in com\.arena\.vpn|am_anr.*arena\.vpn|Process com\.arena\.vpn.*has died|Killing.*arena\.vpn.*adj|crashed service com\.arena\.vpn' \
    "$diag_dir/logcat-run.txt" 2>/dev/null | tail -n 14 | tr '\n' ';' | head -c 1400 || true)"
  crashhead="${crashhead}${crashhead:+ | }vpn=[${vpndeath}]"
  # Aether core start failures ("core start failed", ArenaVpnService/AetherBridge
  # Log.e sites) and the final connect error ("connect failed",
  # abortFailedConnectSession) are the two reasons a run dies without any
  # Fatal/ANR line — without this the annotation set can be empty while the
  # core never started or every strategy timed out.
  astart="$(grep -E 'core start failed|connect failed|aether core exited' \
    "$diag_dir/logcat-run.txt" 2>/dev/null | tail -n 4 | tr '\n' ';' | head -c 700 || true)"
  crashhead="${crashhead}${crashhead:+ | }astart=[${astart}]"
  # Network identity at failure time (2026-12-14): both red runs on main
  # reported strategy=EMERGENCY_OVERLAY with every probe false while the
  # resolver had fallen back to "Unknown Link" — i.e. Android itself saw no
  # validated physical network. Without these two fields the record cannot
  # tell "app/tunnel bug" apart from "the device was offline".
  netid="$(adb logcat -d 2>/dev/null | grep -F 'net identity' | tail -n 3 \
    | sed 's/.*net identity //' | tr '\n' ',' | cut -c1-160 || true)"
  netstate="$(adb shell dumpsys connectivity 2>/dev/null \
    | grep -E 'Active default network|VALIDATED' | tail -n 3 \
    | tr '\n' ';' | cut -c1-300 || true)"
  crashhead="${crashhead}${crashhead:+ | }netid=[${netid}] netstate=[${netstate}]"
  # Canary: prove this block was reached at all (317e314 stored vpn-connect
  # with line=1 — i.e. ANN_SEQ=1 — as if the diag records never ran).
  ANN_SEQ=$((ANN_SEQ + 1))
  echo "::notice file=scripts/network-regression.sh,line=517,title=NetReg:canary::fail-block seq=$ANN_SEQ am_set=${amanr+Y} anr_set=${anrdump+Y} log_set=${recent_log+Y} vpl_set=${vpllog+Y}"

  # Diagnostics FIRST (they are the whole point of a failed run), each with
  # its length so an empty capture is distinguishable from a dropped
  # annotation: d11e878 emitted all three after vpn-connect and GitHub
  # stored none of them, while their inputs demonstrably existed.
  record_warn "vpn-anr-subject" "len=${#amanr} ${amanr}"
  record_warn "vpn-anr" "len=${#anrdump} ${anrdump}"
  record_warn "vpn-log" "len=${#recent_log} ${recent_log}"
  record_warn "vpn-diag" "seq=$ANN_SEQ am=${#amanr} anr=${#anrdump} log=${#recent_log} vpl=${#vpllog} set=[${amanr+Y}${anrdump+Y}${recent_log+Y}] logf=$([ -f "$diag_dir/logcat-run.txt" ] && echo Y || echo n)"

  # ANR java frames, compacted: `at pkg.Class.method(File.java:12)` ->
  # `pkg.Class.method:12`. The thread header ate the whole 120-char budget
  # in 336d30f; frames are what identify the blocker.
  # TAIL of the frame list: the deepest frames are where the thread is
  # actually stuck (f7b5661's head-5 only showed FutureTask plumbing —
  # `ege.a+dli.a+jjw.call+FutureTask.run+RunnableAdapter.call` — with
  # the blocking primitive still below the cut).
  anr_frames="$(printf '%s' "$anrdump" \
    | grep -oE 'at [A-Za-z0-9_.$]+\([A-Za-z0-9_.$]+:[0-9]+\)' \
    | tail -n 8 \
    | sed -e 's/^at //' -e 's/([^)]*)$//' \
    | tr '\n' '+' | cut -c1-190)"

  # Side-channel GitHub CAN see even when annotations dedupe: the artifact
  # name (readable via the actions API without downloading it).
  script_ck="$(cksum scripts/network-regression.sh 2>/dev/null | awk '{print $1}' | cut -c1-8)"
  diag_name="diag-s${ANN_SEQ}-c${script_ck:-na}-a${#amanr}-n${#anrdump}-l${#recent_log}-${anr_frames:-noanr}"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "diag=${diag_name}" >> "$GITHUB_OUTPUT"
  fi

  # The vpn-connect record is the one annotation that has survived every
  # run (last-error-wins in the checks API) — lead it with the frames AND
  # the aether/connect failure reason, which is the shortest path from a
  # red run to its cause (the long am/vpl/crash tails truncate after it).
  # netid/netstate lead the record: annotations cap at ~4096 chars and the
  # am/vpl/crash tails always eat the end — appended fields never survived
  # (observed: a 4097-char record cut exactly where netid would start).
  record "vpn-connect" "FAIL seq=$ANN_SEQ netid=[${netid}] netstate=[${netstate}] astart=[${astart}] anr=[${anr_frames}] (no tun in 90s). am=[${am_out}] focus=[${focus}] xml=[${xml_head}] key=[${keylines}] vpl=[${vpllog}] crash=[${crashhead}] ps=[${proclist}] hold=[${holderdump}] diag=[${diaglines}]"
  exit 1
fi

echo "::notice file=scripts/network-regression.sh,line=519,title=NetRegPhase::phase=through-tunnel"

# ---------------------------------------------------------------- 3. through-tunnel
# efc0f56: the FIRST run where the tunnel came up (native fetch fixed) —
# and the only red was through-tunnel-dns. A bare "FAIL" says nothing, so
# carry the evidence: what the resolver printed, which DNS Android bound
# to the tun, and the resolver-side logcat lines.
dns_detail() {
  local out props logc route
  out="$(adb -s "$serial" shell timeout 8 ping -c 1 -W 3 github.com 2>&1 | head -n 3 | tr -d '\r' | tr '\n' ';' || true)"
  props="$(adb -s "$serial" shell getprop 2>/dev/null | grep -E '^\[(net\.dns|dns1|dns2)' | tr '\n' ';' | tr -d '\r' || true)"
  logc="$(adb -s "$serial" logcat -d -t 500 2>/dev/null | grep -iE 'getaddrinfo|resolv|DnsResolver|dns' | tail -n 6 | tr '\n' ';' | tr -d '\r' || true)"
  route="$(adb -s "$serial" shell ip route 2>/dev/null | head -n 3 | tr '\n' ';' | tr -d '\r' || true)"
  echo "ping=[${out}] props=[${props}] route=[${route}] log=[${logc}]" | head -c 1600
}
if dns_ok; then
  record "through-tunnel-dns" "PASS"
else
  record "through-tunnel-dns" "FAIL $(dns_detail)"
fi
if tcp_ok; then record "through-tunnel-tcp" "PASS"; else record "through-tunnel-tcp" "FAIL (nc to all targets refused/timeout)"; fi

echo "::notice file=scripts/network-regression.sh,line=525,title=NetRegPhase::phase=modem-data-flap"

# ---------------------------------------------------------------- 3b. modem/mobile data
# The field complaint verbatim: "the app kills my modem / SIM data dies".
# Mobile data is flapped WHILE the tunnel is up — the exact state where
# the crash was reported — and the contract is: data comes back, the app
# survives it, and no arena.vpn fatal lands in logcat.
local_pid="$(adb -s "$serial" shell pidof "$pkg" 2>/dev/null | tr -d '\r' || true)"
adb -s "$serial" shell svc data disable >/dev/null 2>&1 || true
sleep 10
adb -s "$serial" shell svc data enable >/dev/null 2>&1 || true
if wait_for 30 net_ok; then
  record "modem-data-flap-restore" "PASS"
else
  record "modem-data-flap-restore" "FAIL (mobile data did not come back after flap — modem killed)"
fi
after_pid="$(adb -s "$serial" shell pidof "$pkg" 2>/dev/null | tr -d '\r' || true)"
if [ -n "$after_pid" ]; then
  if [ "$after_pid" = "$local_pid" ]; then
    record "modem-data-app-alive" "PASS (pid $after_pid unchanged)"
  else
    record "modem-data-app-alive" "PASS (restarted $local_pid -> $after_pid, no fatal)"
  fi
else
  record "modem-data-app-alive" "FAIL (app process died during data flap)"
fi
if grep -q . <<< "$(grep -E 'FATAL EXCEPTION|Process.*crash|has died' \
  "$diag_dir/logcat-run.txt" "$diag_dir/logcat.txt" 2>/dev/null \
  | grep -i "arena" | sed -n '1p' || true)"; then
  record "modem-data-no-crash" "FAIL (arena.vpn fatal during data flap)"
else
  record "modem-data-no-crash" "PASS"
fi

echo "::notice file=scripts/network-regression.sh,line=559,title=NetRegPhase::phase=force-stop"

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
if dns_ok; then
  record "force-stop-dns-restored" "PASS"
else
  # Bare "FAIL" cannot separate "app left the resolver on a dead tunnel DNS"
  # from "the host's network is sick" (2026-12-15: TUN removed + net_ok green
  # yet name resolution dead) — carry the resolver evidence exactly like
  # through-tunnel-dns does since efc0f56.
  record "force-stop-dns-restored" "FAIL $(dns_detail)"
fi
if ping_ok; then
  record "force-stop-ping" "PASS"
else
  record "force-stop-ping" "PASS (informational: ICMP unavailable: $(ping_hint || true))"
fi

echo "::notice file=scripts/network-regression.sh,line=576,title=NetRegPhase::phase=reconnect-disconnect"

# ---------------------------------------------------------------- 5. reconnect + clean disconnect
# No MainActivity launch here either (see the note in the install phase).
if connect_headless; then
  record "reconnect-after-force-stop" "PASS"
else
  record "reconnect-after-force-stop" "FAIL"
fi

# Same-uid start: works whether or not adb root happened (plain shell am
# would be denied BIND_VPN_SERVICE without root).
adb -s "$serial" shell run-as "$pkg" am start-foreground-service --user 0 \
  -n "$service" -a com.arena.vpn.action.DISCONNECT \
  > "$diag_dir/netreg-disconnect.txt" 2>&1 \
  || adb -s "$serial" shell am start-foreground-service --user 0 \
    -n "$service" -a com.arena.vpn.action.DISCONNECT \
    >> "$diag_dir/netreg-disconnect.txt" 2>&1 || true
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
if dns_ok; then
  record "disconnect-dns-ok" "PASS"
else
  record "disconnect-dns-ok" "FAIL $(dns_detail)"
fi
if ping_ok; then
  record "disconnect-ping" "PASS"
else
  record "disconnect-ping" "PASS (informational: ICMP unavailable: $(ping_hint || true))"
fi

echo "::notice file=scripts/network-regression.sh,line=607,title=NetRegPhase::phase=final-logcat"

# ---------------------------------------------------------------- 6. no fatal errors during the run
if grep -q 'com\.arena\.vpn' <<< "$(adb -s "$serial" logcat -d -t 4000 2>/dev/null \
    | grep -A 3 'FATAL EXCEPTION' || true)"; then
  record "no-fatal-errors" "FAIL"
elif grep -qE 'UnsatisfiedLinkError.*com\.arena\.vpn' <<< "$(adb -s "$serial" logcat -d -t 4000 2>/dev/null || true)"; then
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
