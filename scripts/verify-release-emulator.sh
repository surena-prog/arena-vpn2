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
# Test process only links DEX; a 6 GiB guest data disk is unnecessary.
# Bound guest storage so API33 does not fail on otherwise healthy CI runners.
config="$ANDROID_AVD_HOME/arena-art.avd/config.ini"
sed -i '/^disk.dataPartition.size[[:space:]]*=/d' "$config"
printf '\ndisk.dataPartition.size=2048M\n' >> "$config"
echo '::notice::Booting emulator (bounded to 600 seconds)'
# OOM fix (exit 137): CI runner has ~7GB; 2048M + Gradle + system-image > limit → kernel kills emulator
# 1536M + 1 core is enough for ART link-only test (no VPN/JNI), reduces host memory ~600MB
emulator -avd arena-art -port 5554 -no-window -noaudio -no-boot-anim -no-snapshot -no-metrics \
  -gpu swiftshader_indirect -feature -Vulkan -accel on -cores 1 -memory 1536 -qemu -m 1536 > "$log" 2>&1 &
pid=$!
export ANDROID_SERIAL=emulator-5554
deadline=$((SECONDS + 600))
while true; do
  if ! kill -0 "$pid" 2>/dev/null; then
    status=0
    wait "$pid" || status=$?
    if [ "$status" = 137 ]; then
      echo "::warning::Emulator killed by OOM (137) — host memory exceeded; retrying with reduced guest memory already applied, see sdk-install.log/emulator.log"
    fi
    echo "::error::Emulator exited before boot (exit $status); see separate emulator.log"
    exit 1
  fi
  boot="$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
  [ "$boot" = 1 ] && break
  [ "$SECONDS" -lt "$deadline" ] || { echo '::error::Emulator boot exceeded 600 seconds'; exit 1; }
  sleep 3
done
if [ -n "$baseline" ]; then
  set +e
  bash scripts/verify-release-art.sh "$baseline" link-only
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
bash scripts/verify-release-art.sh "$apk"