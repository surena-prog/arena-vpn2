#!/usr/bin/env bash
# Cross-compiles isolated pure-Rust Geph5 relay binary (`core/geph5-relay` ->
# `app/src/main/jniLibs/<abi>/libgeph5.so`), 16 KB ELF page-aligned, zero OpenSSL,
# zero SQLite, Bionic-only dynamic dependencies.
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk ./scripts/build-geph5.sh [arm64-v8a] [armeabi-v7a] [x86_64]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GEPH5_DIR="$ROOT_DIR/core/geph5-relay"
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
    echo "ERROR: ANDROID_NDK_HOME not found for building libgeph5.so." >&2
    exit 1
fi

export ANDROID_NDK_HOME="$NDK_DIR"
export ANDROID_NDK_ROOT="$NDK_DIR"

HOST_TAG=""
for cand in linux-x86_64 darwin-x86_64 darwin-arm64; do
    if [ -d "$NDK_DIR/toolchains/llvm/prebuilt/$cand/bin" ]; then
        HOST_TAG="$cand"
        break
    fi
done
LLVM_STRIP=""
if [ -n "$HOST_TAG" ] && [ -x "$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG/bin/llvm-strip" ]; then
    LLVM_STRIP="$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG/bin/llvm-strip"
fi

# 16 KB page alignment flags scoped strictly to Android target triples so host proc-macros
# and build scripts compile cleanly without Android linker flags.
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

for abi in "${ABIS[@]}"; do
    case "$abi" in
        arm64-v8a)
            rust_triple="aarch64-linux-android"
            expected_arch="AArch64"
            check_16k="1"
            ;;
        armeabi-v7a)
            rust_triple="armv7-linux-androideabi"
            expected_arch="ARM"
            check_16k="0"
            ;;
        x86_64)
            rust_triple="x86_64-linux-android"
            expected_arch="X86-64"
            check_16k="1"
            ;;
        *)
            echo "ERROR: Unsupported ABI '$abi'" >&2
            exit 2
            ;;
    esac

    rustup target add "$rust_triple" >/dev/null 2>&1 || true

    echo "[*] Building Geph5 native relay (libgeph5.so) for $abi ($rust_triple, API $API_LEVEL)..."
    (
        cd "$GEPH5_DIR"
        cargo ndk -t "$abi" --platform "$API_LEVEL" build --release --bin geph5-relay
    )

    built_bin="$GEPH5_DIR/target/$rust_triple/release/geph5-relay"
    if [ ! -f "$built_bin" ]; then
        echo "ERROR: Expected compiled binary not found at $built_bin" >&2
        exit 1
    fi

    out_dir="$ROOT_DIR/app/src/main/jniLibs/$abi"
    mkdir -p "$out_dir"
    out_so="$out_dir/libgeph5.so"
    cp -f "$built_bin" "$out_so"

    if [ -n "$LLVM_STRIP" ]; then
        "$LLVM_STRIP" --strip-unneeded "$out_so" || true
    fi
    chmod 0755 "$out_so"

    if command -v readelf >/dev/null 2>&1; then
        elf_machine="$(readelf -h "$out_so" | awk -F: '/Machine:/ {print $2}')"
        grep -qi "$expected_arch" <<<"$elf_machine" || {
            echo "ERROR: Wrong ELF arch for $out_so: $elf_machine" >&2
            exit 1
        }

        # Ensure PIE executable carries Android Bionic PT_INTERP
        readelf -l "$out_so" | grep -q "INTERP" || {
            echo "ERROR: $out_so is missing PT_INTERP (not an Android PIE executable)" >&2
            exit 1
        }

        # Verify 16 KB (0x4000) LOAD alignment on 64-bit ABIs (Android 15+ requirement)
        if [ "$check_16k" = "1" ]; then
            bad_align="$(readelf -lW "$out_so" | awk '$1 == "LOAD" { print $NF }' | python3 -c 'import sys; bad=[x for x in sys.stdin.read().split() if int(x, 0) < 16384]; print(" ".join(bad))')"
            if [ -n "$bad_align" ]; then
                echo "ERROR: $out_so has LOAD segment alignment < 16 KB (0x4000): $bad_align" >&2
                exit 1
            fi
        fi

        # Verify zero OpenSSL / SQLite / non-Bionic dynamic library dependencies
        needed_libs="$(readelf -d "$out_so" | awk -F'[][]' '/NEEDED/ {print $2}')"
        for lib in $needed_libs; do
            case "$lib" in
                libc.so|libm.so|libdl.so|liblog.so) ;;
                *)
                    echo "ERROR: Forbidden non-Bionic dynamic dependency '$lib' in $out_so" >&2
                    exit 1
                    ;;
            esac
        done
    fi

    ls -lh "$out_so"
done
