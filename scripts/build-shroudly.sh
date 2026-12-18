#!/usr/bin/env bash
# Compiles isolated C11 `libshroudlycore_jni.so` (~85 KB, 16KB ELF page aligned,
# zero external dependencies, -fvisibility=hidden) into app/src/main/jniLibs/<abi>/.
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk ./scripts/build-shroudly.sh [arm64-v8a] [armeabi-v7a] [x86_64]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_LEVEL="${ANDROID_API_LEVEL:-29}"

if [ $# -gt 0 ]; then
    ABIS=("$@")
elif [ -n "${ANDROID_ABIS:-}" ]; then
    read -r -a ABIS <<< "$ANDROID_ABIS"
else
    ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")
fi

NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
    # Auto-discover NDK from ANDROID_HOME / ANDROID_SDK_ROOT (e.g. GitHub ubuntu-24.04 runners)
    for sdk_cand in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "/usr/local/lib/android/sdk"; do
        if [ -n "$sdk_cand" ] && [ -d "$sdk_cand/ndk" ]; then
            latest_ndk="$(ls -1d "$sdk_cand/ndk/"* 2>/dev/null | sort -V | tail -n 1 || true)"
            if [ -n "$latest_ndk" ] && [ -d "$latest_ndk" ]; then
                NDK_DIR="$latest_ndk"
                break
            fi
        fi
    done
fi

if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
    echo "ERROR: ANDROID_NDK_HOME not found for building libshroudlycore_jni.so." >&2
    exit 1
fi

HOST_TAG=""
for cand in linux-x86_64 darwin-x86_64 darwin-arm64; do
    if [ -d "$NDK_DIR/toolchains/llvm/prebuilt/$cand/bin" ]; then
        HOST_TAG="$cand"
        break
    fi
done
if [ -z "$HOST_TAG" ]; then
    echo "ERROR: LLVM prebuilt toolchain not found under $NDK_DIR/toolchains/llvm/prebuilt" >&2
    exit 1
fi

TOOLCHAIN_BIN="$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG/bin"
LLVM_STRIP="$TOOLCHAIN_BIN/llvm-strip"
SHROUDLY_SRC_DIR="$ROOT_DIR/core/shroudly/src"
SHROUDLY_JNI_C="$ROOT_DIR/core/shroudly/jni/shroudly_jni.c"

# bash 3.2-compatible read (macOS runners ship /bin/bash 3.2 — `mapfile` is
# bash4+ and died there with exit 127 the first time netreg rebuilt natives).
CORE_C_FILES=()
while IFS= read -r core_c; do
    CORE_C_FILES+=("$core_c")
done < <(find "$SHROUDLY_SRC_DIR" -maxdepth 1 -name '*.c' | sort)
if [ "${#CORE_C_FILES[@]}" -eq 0 ]; then
    echo "ERROR: No C sources found in $SHROUDLY_SRC_DIR" >&2
    exit 1
fi

for abi in "${ABIS[@]}"; do
    case "$abi" in
        arm64-v8a)
            clang_bin="$TOOLCHAIN_BIN/aarch64-linux-android${API_LEVEL}-clang"
            expected_arch="AArch64"
            ;;
        armeabi-v7a)
            clang_bin="$TOOLCHAIN_BIN/armv7a-linux-androideabi${API_LEVEL}-clang"
            expected_arch="ARM"
            ;;
        x86_64)
            clang_bin="$TOOLCHAIN_BIN/x86_64-linux-android${API_LEVEL}-clang"
            expected_arch="X86-64"
            ;;
        *)
            echo "ERROR: Unsupported ABI '$abi'" >&2
            exit 2
            ;;
    esac

    if [ ! -x "$clang_bin" ]; then
        echo "ERROR: Missing NDK clang compiler: $clang_bin" >&2
        exit 1
    fi

    out_dir="$ROOT_DIR/app/src/main/jniLibs/$abi"
    mkdir -p "$out_dir"
    out_so="$out_dir/libshroudlycore_jni.so"

    echo "[*] Compiling libshroudlycore_jni.so for $abi (16KB page aligned, C11, isolated symbols)..."
    "$clang_bin" \
        -shared -fPIC \
        -std=c11 -O2 -Wall -Wextra \
        -D_GNU_SOURCE -DSHROUDLY_NO_MAIN \
        -fvisibility=hidden -ffunction-sections -fdata-sections \
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
        -I"$SHROUDLY_SRC_DIR" \
        "$SHROUDLY_JNI_C" \
        "${CORE_C_FILES[@]}" \
        -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now \
        -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
        -llog -ldl \
        -o "$out_so"

    if [ -x "$LLVM_STRIP" ]; then
        "$LLVM_STRIP" --strip-unneeded "$out_so"
    fi

    if command -v readelf >/dev/null 2>&1; then
        elf_machine="$(readelf -h "$out_so" | awk -F: '/Machine:/ {print $2}')"
        grep -qi "$expected_arch" <<<"$elf_machine" || {
            echo "ERROR: Wrong ELF arch for $out_so: $elf_machine" >&2
            exit 1
        }
        dynsyms="$(readelf -Ws "$out_so")"
        for req_sym in \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeRun \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeIsBusy \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVersion \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeWsXorMask \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeInspectTcpHealth \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetCount \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetName \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetOrder \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirstConfigured \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeSendTcpOobSegment \
            Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception; do
            grep -q "$req_sym" <<<"$dynsyms" || {
                echo "ERROR: Missing JNI symbol $req_sym in $out_so" >&2
                exit 1
            }
        done
    fi

    ls -lh "$out_so"
done
