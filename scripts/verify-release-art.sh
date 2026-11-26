#!/usr/bin/env bash
# Requires a running Android emulator/device and host JDK + Android build-tools.
# Exercises ART linking of the actual release DEX without starting a VPN/JNI session.
set -euo pipefail
apk="${1:?Usage: verify-release-art.sh path/to/release.apk}"
mode="${2:-fixed}"
case "$mode" in fixed|link-only) ;; *) echo 'Invalid verifier mode'; exit 2;; esac
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:?Android SDK path is required}}"
build_tools="$(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)"
android_jar="$(find "$sdk/platforms" -name android.jar | sort -V | tail -1)"
test -s "$apk" && test -s "$android_jar" && test -x "$build_tools/d8"
tmp="$(mktemp -d)"
mkdir -p app/build/reports/art
trap 'timeout 10 adb logcat -d > app/build/reports/art/logcat.txt 2>&1 || true; rm -rf "$tmp"' EXIT
mkdir -p "$tmp/classes" "$tmp/dex"
javac -source 8 -target 8 -cp "$android_jar" -d "$tmp/classes" scripts/android/ReleaseVerifier.java
"$build_tools/d8" --min-api 29 --lib "$android_jar" --output "$tmp/dex" "$tmp/classes/ReleaseVerifier.class"
(cd "$tmp/dex" && zip -q "$tmp/verifier.jar" classes.dex)
adb shell rm -f /data/local/tmp/arena-verifier.jar /data/local/tmp/arena-release.apk
adb push "$tmp/verifier.jar" /data/local/tmp/arena-verifier.jar
adb push "$apk" /data/local/tmp/arena-release.apk
adb shell chmod 444 /data/local/tmp/arena-verifier.jar /data/local/tmp/arena-release.apk
adb logcat -c
timeout 90 adb shell "CLASSPATH=/data/local/tmp/arena-verifier.jar app_process /system/bin ReleaseVerifier /data/local/tmp/arena-release.apk $mode" 2>&1 | tee app/build/reports/art/result.log
grep -q 'ARENA_ART_VERIFY_OK:' app/build/reports/art/result.log
python3 - <<'PYNOTICE'
from pathlib import Path
s = Path('app/build/reports/art/result.log').read_text(errors='replace')[-5000:]
print('::notice title=ART verification::' + s.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A'))
PYNOTICE
