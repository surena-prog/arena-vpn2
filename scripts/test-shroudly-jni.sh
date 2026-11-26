#!/usr/bin/env bash
# Compiles the shipped JNI bridge (core/shroudly/jni/shroudly_jni.c) with the
# real engine sources and runs it against a fake JNIEnv, so the bridge's own
# argument and range guards are executed rather than reasoned about.
#
# The host toolchain has no jni.h; core/test/jni/jni_stub.h stands in. This is a
# host-only check -- it does not replace an NDK build.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$ROOT_DIR/core/shroudly/src"
JNI_DIR="$ROOT_DIR/core/shroudly/jni"
TEST_DIR="$ROOT_DIR/core/test/jni"
BUILD_DIR="${BUILD_DIR:-${TMPDIR:-/tmp}/shroudly-jni-tests}"

CC_BIN="${CC:-cc}"
mkdir -p "$BUILD_DIR"

# main.c is needed for engine_main; the raw packet backends and nfq are the
# SHROUDLY_RAW path, which is never defined here.
sources=()
for f in "$SRC_DIR"/*.c; do
  case "$(basename "$f")" in
    raw_linux.c|raw_windows.c|nfq.c) continue ;;
  esac
  sources+=("$f")
done

echo "[*] compiler: $("$CC_BIN" --version 2>/dev/null | head -1)"
"$CC_BIN" -std=c11 -O1 -w -D_GNU_SOURCE -DSHROUDLY_NO_MAIN -DSHROUDLY_JNI_TESTING \
  -I"$TEST_DIR" -I"$SRC_DIR" \
  "$TEST_DIR/test_jni_desync.c" "$JNI_DIR/shroudly_jni.c" "${sources[@]}" \
  -o "$BUILD_DIR/shroudly-jni-tests" -pthread

"$BUILD_DIR/shroudly-jni-tests"
