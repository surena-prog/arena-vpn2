#!/usr/bin/env bash
# Host-side unit tests for Shroudly's pure C modules (proto / strategy /
# udpdpi / tcpdpi / learnmem) and the platform primitives they use.
#
# The vendored engine headers describe unit tests in `core/test/*.c`
# (test_tcpdpi.c, test_udpdpi.c). Those files were never vendored, and no CI
# job compiled a single line of C, so every behaviour claim in docs/07 rested
# on review alone. This script compiles the real, shipping sources with the
# host compiler and runs the checks: no NDK, no Android, no device.
#
# Usage:
#   scripts/test-shroudly-c.sh              # build into $TMPDIR, run, exit non-zero on failure
#   scripts/test-shroudly-c.sh --sanitize   # same suite under ASan + UBSan
#
# Environment:
#   CC          compiler to use (default: cc)
#   BUILD_DIR   object/output directory (default: ${TMPDIR:-/tmp}/shroudly-c-tests[-asan])
#
# `--sanitize` is the gate for the parts a normal run cannot see: the engine keeps
# raw-socket send buffers, per-connection TLS state and a two-generation DNS cache
# alive across a lot of pointer arithmetic, and a one-byte overrun there is a
# silent tunnel corruption on a device rather than a test failure. The suite is
# pointer-heavy and allocation-light, so ASan/UBSan run it in about a minute.
set -euo pipefail

SANITIZE=0
for arg in "$@"; do
  case "$arg" in
    --sanitize) SANITIZE=1 ;;
    -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$ROOT_DIR/core/shroudly/src"
TEST_C="$ROOT_DIR/core/test/test_shroudly.c"
if [ "$SANITIZE" = "1" ]; then
  BUILD_DIR="${BUILD_DIR:-${TMPDIR:-/tmp}/shroudly-c-tests-asan}"
else
  BUILD_DIR="${BUILD_DIR:-${TMPDIR:-/tmp}/shroudly-c-tests}"
fi
CC_BIN="${CC:-cc}"

if [ ! -f "$TEST_C" ]; then
  echo "ERROR: $TEST_C is missing" >&2
  exit 2
fi

# The first suite covers pure modules. A separate Linux policy suite below
# exercises the actual engine with all sends intercepted by linker wrappers.
# supervise.c is here because it is compiled into the shipping .so on every
# platform yet had no test at all: it is the only module in this list whose
# whole job is a privilege boundary (it opens a path an unprivileged app chose
# and redirects a root process's output to it), so it is the one that most
# needs one.
MODULES=(proto strategy udpdpi tcpdpi fake platform learnmem quicpol cutmem adblock desync conns supervise l7_sim l7_profile)

mkdir -p "$BUILD_DIR"
COMMON=(-std=c11 -O2 -Wall -Wextra -pthread -I"$SRC_DIR")
if [ "$SANITIZE" = "1" ]; then
  # shellcheck disable=SC2054  # the comma is GCC's -fsanitize=address,undefined syntax, not a list
  COMMON+=(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
  # halt_on_error so a UBSan diagnostic is a failure, not a line in the log;
  # detect_leaks off because the engine intentionally keeps process-lifetime
  # allocations (learned-strategy tables, rule sets) that are freed by the OS.
  export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
  export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1}"
  # Instrumented objects must never be reused by a later plain run, and a plain
  # .o must never be linked into an instrumented binary.
  rm -rf "$BUILD_DIR"
  mkdir -p "$BUILD_DIR"
fi

echo "[*] compiler: $("$CC_BIN" --version 2>/dev/null | head -1)"
echo "[*] build dir: $BUILD_DIR"
[ "$SANITIZE" = "1" ] && echo "[*] sanitizers: address + undefined (halt on error)"

objs=()
for m in "${MODULES[@]}"; do
  "$CC_BIN" "${COMMON[@]}" -c "$SRC_DIR/$m.c" -o "$BUILD_DIR/$m.o"
  objs+=("$BUILD_DIR/$m.o")
done

"$CC_BIN" "${COMMON[@]}" "$TEST_C" "${objs[@]}" -o "$BUILD_DIR/shroudly-c-tests"
"$BUILD_DIR/shroudly-c-tests"

# Linux host integration-policy regression: real engine internals, with send and
# sendto intercepted at link time so no packet can leave the test process.
if [ "$(uname -s)" = "Linux" ]; then
  "$CC_BIN" "${COMMON[@]}" "$ROOT_DIR/core/test/test_vless_deception.c" \
    "$SRC_DIR/deception.c" "$SRC_DIR/fake.c" "$SRC_DIR/proto.c" \
    "$SRC_DIR/strategy.c" "$SRC_DIR/platform.c" \
    -Wl,--wrap=vmsplice -Wl,--wrap=splice -Wl,--wrap=sock_wait_sent_drained \
    -o "$BUILD_DIR/vless-deception-tests"
  timeout 20s "$BUILD_DIR/vless-deception-tests"
  "$CC_BIN" "${COMMON[@]}" -D_GNU_SOURCE \
    "$ROOT_DIR/core/test/test_shroudly_dns_generation.c" "$SRC_DIR/platform.c" \
    -Wl,--wrap=getaddrinfo -Wl,--wrap=freeaddrinfo -Wl,--wrap=send -Wl,--wrap=sendto \
    -o "$BUILD_DIR/shroudly-dns-generation-tests"
  "$BUILD_DIR/shroudly-dns-generation-tests"

  engine_sources=()
  for source in "$SRC_DIR"/*.c; do
    case "$(basename "$source")" in engine.c|main.c) continue ;; esac
    engine_sources+=("$source")
  done
  blockcheck_sources=()
  for source in "$SRC_DIR"/*.c; do
    case "$(basename "$source")" in probe.c|main.c) continue ;; esac
    blockcheck_sources+=("$source")
  done
  "$CC_BIN" "${COMMON[@]}" -D_GNU_SOURCE -DSHROUDLY_NO_MAIN \
    "$ROOT_DIR/core/test/test_shroudly_blockcheck.c" "$SRC_DIR/main.c" "${blockcheck_sources[@]}" \
    -Wl,--wrap=now_ms -Wl,--wrap=getaddrinfo -Wl,--wrap=doh_resolve -Wl,--wrap=send -Wl,--wrap=sendto \
    -o "$BUILD_DIR/shroudly-blockcheck-tests"
  timeout 60s "$BUILD_DIR/shroudly-blockcheck-tests"
  "$CC_BIN" "${COMMON[@]}" -D_GNU_SOURCE \
    "$ROOT_DIR/core/test/test_shroudly_dns_policy.c" "${engine_sources[@]}" \
    -Wl,--wrap=send -Wl,--wrap=sendto -o "$BUILD_DIR/shroudly-dns-policy-tests"
  "$BUILD_DIR/shroudly-dns-policy-tests"
  "$CC_BIN" "${COMMON[@]}" -D_GNU_SOURCE -DSHROUDLY_NO_MAIN \
    "$ROOT_DIR/core/test/test_shroudly_lifecycle.c" "$SRC_DIR/main.c" "${engine_sources[@]}" \
    -Wl,--wrap=doh_worker_count -o "$BUILD_DIR/shroudly-lifecycle-tests"
  timeout 60s "$BUILD_DIR/shroudly-lifecycle-tests"

  all_sources=()
  for source in "$SRC_DIR"/*.c; do
    all_sources+=("$source")
  done
  "$CC_BIN" "${COMMON[@]}" -D_GNU_SOURCE -DSHROUDLY_NO_MAIN \
    "$ROOT_DIR/core/test/test_shroudly_conns_detour.c" "${all_sources[@]}" \
    -o "$BUILD_DIR/shroudly-conns-detour-tests"
  timeout 30s "$BUILD_DIR/shroudly-conns-detour-tests"
fi
