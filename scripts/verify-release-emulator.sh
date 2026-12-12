#!/usr/bin/env bash
# Bounded headless ART gate with diagnostics available in check annotations as well as artifacts.
set -euo pipefail
apk="${1:?Release APK required}"
baseline="${2:-}"
api="${ART_API_LEVEL:-33}"
case "$api" in 29|33|35) ;; *) echo 'Unsupported ART API'; exit 2;; esac
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:?Android SDK path required}}"
export PATH="$sdk/emulator:$sdk/platform-tools:$sdk/cmdline-tools/latest/bin:$PATH"
# SDK manager and emulator releases use different default home discovery rules.
# Pin every tool to the SAME explicit AVD location, independent of XDG defaults.
export ANDROID_USER_HOME="${RUNNER_TEMP:-/tmp}/arena-android-user"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"

mkdir -p app/build/reports/art
log=app/build/reports/art/emulator.log
pid=''
cleanup() {
  status=$?
  timeout 10 adb logcat -d > app/build/reports/art/logcat.txt 2>&1 || true
  if [ -n "${SWAP_FILE:-}" ]; then
    sudo swapoff "${SWAP_FILE}" 2>/dev/null || true
    sudo rm -f "${SWAP_FILE}" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then
    python3 - <<'PY'
from pathlib import Path
for name in ('sdk-install.log', 'avd-create.log', 'emulator.log', 'baseline-result.log', 'result.log', 'logcat.txt'):
    p = Path('app/build/reports/art') / name
    if p.exists():
        text = p.read_text(errors='replace')[-5000:]
        text = text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
        print(f'::error title=ART gate {name}::{text}')
PY
  fi
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  exit "$status"
}
trap cleanup EXIT
echo '::notice::Releasing Gradle daemon memory before emulator startup'
if [ "${ART_STANDALONE:-0}" != 1 ]; then timeout 30 ./gradlew --stop; fi
echo '::notice::Installing emulator tools and image (bounded to 300 seconds)'
# SDK manager's exit status is authoritative; SIGPIPE from yes is harmless.
set +o pipefail
yes | timeout 300 sdkmanager --install emulator platform-tools "platforms;android-${api}" "system-images;android-${api};google_apis;x86_64" > app/build/reports/art/sdk-install.log 2>&1
set -o pipefail
emulator -accel-check 2>&1 | tee -a "$log"
echo '::notice::Creating emulator (bounded to 60 seconds)'
timeout 60 avdmanager create avd --force --name arena-art --package "system-images;android-${api};google_apis;x86_64" --device pixel_2 --path "$ANDROID_AVD_HOME/arena-art.avd" <<< no > app/build/reports/art/avd-create.log 2>&1
emulator -list-avds >> app/build/reports/art/avd-create.log 2>&1
test -s "$ANDROID_AVD_HOME/arena-art.ini"
emulator -list-avds | grep -Fx arena-art

# OOM fix, layer 1 (host): GH runners carry ~7GB RAM and a thin swap, while qemu keeps the
# guest RAM reserved up-front and javac/d8 spike on top of it — the kernel OOM killer then
# SIGKILLs qemu or the JVM mid-run (exit 137, bare "Killed"). Add a bounded swapfile unless
# the host already has enough; skip gracefully when disk or sudo are unavailable.
ensure_host_swap() {
  need_kb=$((4 * 1024 * 1024))
  have_kb="$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)"
  if [ "${have_kb:-0}" -ge "$need_kb" ]; then return 0; fi
  # Prefer /mnt: GH runners give it ~65GB, while RUNNER_TEMP lives on the same
  # ~14GB volume the SDK, gradle caches and the AVD userdata need — a 4G swapfile
  # there starved the emulator's userdata creation ("need 7372.80 MB"). /mnt
  # absorbs the swap without touching that budget.
  for cand in /mnt "${RUNNER_TEMP:-/tmp}"; do
    free_mb="$(df -Pm "$cand" 2>/dev/null | awk 'NR==2{print $4}')"
    if [ "${free_mb:-0}" -lt 5000 ]; then continue; fi
    if ! sudo -n true 2>/dev/null; then
      echo '::warning::No passwordless sudo; cannot add host swap'
      return 0
    fi
    sf="$cand/arena-ci-swapfile"
    sudo swapoff "$sf" 2>/dev/null || true
    sudo rm -f "$sf"
    if sudo fallocate -l 4096M "$sf" && sudo chmod 600 "$sf" && sudo mkswap -q "$sf" && sudo swapon "$sf"; then
      SWAP_FILE="$sf"
      echo "::notice::Added 4096M host swap on $sf (SwapTotal was ${have_kb}KB)"
      return 0
    fi
  done
  echo '::warning::Host swap setup failed; continuing without it'
}
SWAP_FILE=''
ensure_host_swap
free -m >> "$log" 2>&1 || true

# Test process only links DEX; a 6 GiB guest data disk is unnecessary.
# Bound guest storage so API33 does not fail on otherwise healthy CI runners.
config="$ANDROID_AVD_HOME/arena-art.avd/config.ini"
sed -i '/^disk.dataPartition.size[[:space:]]*=/d' "$config"
printf '\ndisk.dataPartition.size=2048M\n' >> "$config"
echo '::notice::Booting emulator (bounded to 600s first attempt + 2 retries)'
# Boot resilience: emulator 37.x occasionally exits 1 right after its preflight
# (disk/GPU checks pass, then a silent qemu/backend startup failure) with nothing
# actionable in the log. Retry the launch with varied knobs instead of failing the
# gate on one flaky start, and dump the log tail to the CONSOLE (annotations get
# truncated) so a persistent failure stays diagnosable.
boot_emulator() {
  boot_cores="$1"
  boot_mem="$2"
  boot_deadline="$3"
  rm -f "$log"
  # -partition-size overrides the image's 6G data partition directly on the CLI
  # (the config.ini edit proved unreliable); 2G is plenty for a link-only test
  # and cuts the userdata creation requirement ~4.1GB.
  emulator -avd arena-art -port 5554 -no-window -noaudio -no-boot-anim -no-snapshot -no-metrics \
    -gpu swiftshader_indirect -feature -Vulkan -accel on -cores "$boot_cores" -memory "$boot_mem" \
    -partition-size 2048 \
    -qemu -m "$boot_mem" > "$log" 2>&1 &
  pid=$!
  attempt_deadline=$((SECONDS + boot_deadline))
  while true; do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null || true
      return 1
    fi
    boot="$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
    [ "$boot" = "1" ] && return 0
    if [ "$SECONDS" -ge "$attempt_deadline" ]; then
      echo "::warning::Emulator boot attempt (cores=$boot_cores mem=$boot_mem) exceeded ${boot_deadline}s"
      return 1
    fi
    sleep 3
  done
}
dump_boot_failure() {
  echo "::warning::Boot attempt $1 failed — last 80 lines of emulator.log follow"
  tail -n 80 "$log" 2>/dev/null || true
}
kill_emulator() {
  kill "${pid:-}" 2>/dev/null || true
  wait "${pid:-}" 2>/dev/null || true
  timeout 10 adb emu kill >/dev/null 2>&1 || true
  timeout 5 pkill -f qemu-system >/dev/null 2>&1 || true
  sleep 5
}
if boot_emulator 1 2048 600; then
  echo '::notice::Emulator booted (cores=1, guest=2048M)'
else
  dump_boot_failure '1 (cores=1, guest=2048M)'
  kill_emulator
  if boot_emulator 2 2048 420; then
    echo '::notice::Emulator booted on retry (cores=2, guest=2048M)'
  else
    dump_boot_failure '2 (cores=2, guest=2048M)'
    kill_emulator
    if boot_emulator 2 1536 420; then
      echo '::notice::Emulator booted on retry (cores=2, guest=1536M)'
    else
      dump_boot_failure '3 (cores=2, guest=1536M)'
      kill_emulator
      echo '::error::Emulator failed to boot after 3 attempts; see emulator.log annotation/artifact'
      exit 1
    fi
  fi
fi
export ANDROID_SERIAL=emulator-5554
# OOM fix, layer 3: boot_completed=1 does not mean lmkd pressure has settled — GMS keeps
# warming for several seconds after the flag flips and that is exactly when it evicts a
# freshly launched shell process. Give it a bounded settle window before the verifier runs.
sleep 20

# OOM fix, layer 4: if the guest still evicts the verifier once (exit 137), retry a single
# time after another settle window instead of failing the whole gate on a warm-up race.
try_art_verify() {
  apk_path="$1"
  art_mode="${2:-fixed}"
  set +e
  bash scripts/verify-release-art.sh "$apk_path" "$art_mode"
  art_rc=$?
  set -e
  if [ "$art_rc" -eq 137 ]; then
    echo '::warning::ART verifier was SIGKILLed (137); settling 20s and retrying once'
    sleep 20
    set +e
    bash scripts/verify-release-art.sh "$apk_path" "$art_mode"
    art_rc=$?
    set -e
  fi
  return "$art_rc"
}
if [ -n "$baseline" ]; then
  set +e
  try_art_verify "$baseline" link-only
  result=$?
  set -e
  cp app/build/reports/art/result.log app/build/reports/art/baseline-result.log
  if [ "$result" = 42 ] && grep -q ARENA_ART_VERIFY_REJECTED app/build/reports/art/baseline-result.log; then
    echo "::notice::API $api: reference APK rejected by ART (VerifyError reproduced)"
  elif [ "$result" = 0 ]; then
    echo "::notice::API $api: reference APK links; reported VerifyError NOT reproduced on this runtime/reference"
  else
    echo "::error::Reference test failed for a reason other than VerifyError (status $result)"
    exit 1
  fi
fi
try_art_verify "$apk" fixed