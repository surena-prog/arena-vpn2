#!/usr/bin/env bash
# Builds all native components of Arena VPN for Android:
#   - libarena_jni.so         (Rust JNI + patterniha/Aether core v2.4.0 with --features tor)
#   - libshroudlycore_jni.so  (Isolated C11 Shroudly anti-DPI + DoH + AdBlock engine, 16KB aligned)
#   - libhev-socks5-tunnel.so (C + lwIP high-speed TUN-to-SOCKS5 engine, 16KB page aligned)
#   - liblyrebird.so          (Tor Pluggable Transport: obfs4, webtunnel, snowflake, meek_lite)
#   - libpsiphon.so           (Psiphon tunnel-core console client for chain/reverse/only modes)
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk ./scripts/build-native.sh [arm64-v8a] [armeabi-v7a] [x86_64]
#
# Rebuild contract (`BUG-2026-217`):
#   Three of these libraries used to be guarded by `if [ ! -f ... ]`, so an existing file was
#   treated as a finished build. That is wrong for a script whose whole job is "compile from
#   source": `fetch-native.sh` deposits cached binaries in `app/src/main/jniLibs/` first, so the
#   guard made this script *keep the cached copy* and skip the compile -- a build that calls
#   itself "from source" would ship a `.so` compiled from different source, and nothing in the
#   log said so. It also meant that editing `core/geph5-relay` never actually rebuilt
#   `libgeph5.so` locally once the file existed.
#
#   Every library is now rebuilt whenever this script runs. The explicit opt-out is
#   ARENA_NATIVE_REUSE=1, which is what a caller wants when it has just verified a cache and is
#   only here to fill a gap -- a decision the caller makes knowingly, not one this script makes
#   silently on its behalf.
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

# Set by the caller to keep already-present binaries. Off by default: see the note above.
REUSE_EXISTING_NATIVE="${ARENA_NATIVE_REUSE:-0}"

# `skip_existing <file>` -- true when the caller asked to reuse and the file is already there.
skip_existing() {
    [ "$REUSE_EXISTING_NATIVE" = "1" ] && [ -f "$1" ]
}

NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
    echo "ERROR: ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) must point to Android NDK r26+." >&2
    exit 1
fi
export ANDROID_NDK_HOME="$NDK_DIR"
export ANDROID_NDK_ROOT="$NDK_DIR"

bash "$ROOT_DIR/scripts/setup-deps.sh"

# Seed rust/arena-jni/Cargo.lock from core/aether/Cargo.lock so Cargo preserves the exact
# upstream-tested dependency versions (including boring 5.3.0 / boring-sys 5.3.0).
if [ ! -f "$ROOT_DIR/rust/arena-jni/Cargo.lock" ] && [ -f "$ROOT_DIR/core/aether/Cargo.lock" ]; then
    cp -f "$ROOT_DIR/core/aether/Cargo.lock" "$ROOT_DIR/rust/arena-jni/Cargo.lock"
fi

for abi in "${ABIS[@]}"; do
    case "$abi" in
        arm64-v8a)
            rust_target="aarch64-linux-android"
            goarch="arm64"
            goarm=""
            ;;
        armeabi-v7a)
            rust_target="armv7-linux-androideabi"
            goarch="arm"
            goarm="7"
            ;;
        x86_64)
            rust_target="x86_64-linux-android"
            goarch="amd64"
            goarm=""
            ;;
        *)
            echo "ERROR: Unsupported ABI '$abi'" >&2
            exit 2
            ;;
    esac

    out_jni="$ROOT_DIR/app/src/main/jniLibs/$abi"
    mkdir -p "$out_jni"

    echo "============================================================"
    echo ">>> Building Arena native libraries for $abi ($rust_target)"
    echo "============================================================"

    # 1. Pluggable Transports (lyrebird) + Psiphon (CGO_ENABLED=0 static ELF packaged as .so
    #    so Android's package installer extracts them executable into nativeLibraryDir)
    pt_work="$ROOT_DIR/native/work/$abi/pt"
    mkdir -p "$pt_work"
    if skip_existing "$out_jni/liblyrebird.so"; then
        echo "[*] Reusing existing liblyrebird.so ($goarch) -- ARENA_NATIVE_REUSE=1"
    else
        echo "[*] Building liblyrebird.so ($goarch) ..."
        bash "$ROOT_DIR/core/pt-build.sh" linux "$goarch" "$pt_work" "$goarm"
        cp -f "$pt_work/lyrebird" "$out_jni/liblyrebird.so"
        chmod 0755 "$out_jni/liblyrebird.so"
    fi

    if skip_existing "$out_jni/libpsiphon.so"; then
        echo "[*] Reusing existing libpsiphon.so ($goarch) -- ARENA_NATIVE_REUSE=1"
    else
        echo "[*] Building libpsiphon.so ($goarch) ..."
        bash "$ROOT_DIR/core/psiphon-build.sh" linux "$goarch" "$pt_work" "$goarm"
        cp -f "$pt_work/psiphon-tunnel-core" "$out_jni/libpsiphon.so"
        chmod 0755 "$out_jni/libpsiphon.so"
    fi

    # 2. hev-socks5-tunnel (libhev-socks5-tunnel.so)
    echo "[*] Building libhev-socks5-tunnel.so ($abi) ..."
    "$NDK_DIR/ndk-build" \
        -C "$ROOT_DIR/native/hev-socks5-tunnel" \
        -j"$(nproc 2>/dev/null || echo 4)" \
        APP_ABI="$abi" \
        APP_PLATFORM="android-$API_LEVEL" \
        APP_CFLAGS="-O3" \
        APP_MODULES=hev-socks5-tunnel
    cp -f "$ROOT_DIR/native/hev-socks5-tunnel/libs/$abi/libhev-socks5-tunnel.so" \
        "$out_jni/libhev-socks5-tunnel.so"

    # 2b. Shroudly Direct C11 Core + JNI bridge (libshroudlycore_jni.so)
    bash "$ROOT_DIR/scripts/build-shroudly.sh" "$abi"

    # 2c. Geph5 Pure-Rust Native Relay (libgeph5.so, 16KB page aligned)
    if skip_existing "$out_jni/libgeph5.so"; then
        echo "[*] Reusing existing libgeph5.so ($abi) -- ARENA_NATIVE_REUSE=1"
    else
        bash "$ROOT_DIR/scripts/build-geph5.sh" "$abi"
    fi

    # 3. Rust Aether Core + JNI bridge (libarena_jni.so, 16KB page aligned for Android 15/16+)
    echo "[*] Building libarena_jni.so ($abi, API $API_LEVEL, 16KB page aligned, --features tor) ..."
    under="$(echo "$rust_target" | tr '-' '_')"
    upper="$(echo "$under" | tr '[:lower:]' '[:upper:]')"
    export "BORING_BSSL_RUST_CPPLIB_${under}=static:-bundle=c++"
    export "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384"

    (
        cd "$ROOT_DIR/rust/arena-jni"
        cargo ndk -t "$abi" --platform "$API_LEVEL" build --release
    )

    built_so="$ROOT_DIR/rust/arena-jni/target/$rust_target/release/libarena_jni.so"
    if command -v readelf >/dev/null 2>&1; then
        needed="$(readelf -d "$built_so" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
        echo "[*] $abi libarena_jni.so NEEDED: $(echo "$needed" | tr '\n' ' ')"
        if grep -qx 'libc++_shared.so' <<<"$needed"; then
            echo "ERROR: libarena_jni.so links dynamically to libc++_shared.so!" >&2
            exit 1
        fi
        elf_machine="$(readelf -h "$built_so" | awk -F: '/Machine:/ {print $2}')"
        echo "[*] $abi libarena_jni.so ELF Machine:$elf_machine"
        case "$abi" in
            arm64-v8a)   grep -qi "AArch64" <<<"$elf_machine" || { echo "ERROR: Wrong ELF arch for $abi: $elf_machine" >&2; exit 1; } ;;
            armeabi-v7a) grep -qi "ARM" <<<"$elf_machine"     || { echo "ERROR: Wrong ELF arch for $abi: $elf_machine" >&2; exit 1; } ;;
            x86_64)      grep -qi "X86-64" <<<"$elf_machine"  || { echo "ERROR: Wrong ELF arch for $abi: $elf_machine" >&2; exit 1; } ;;
        esac
        dynsyms="$(readelf -Ws "$built_so")"
        for req_sym in \
            Java_com_arena_vpn_core_ArenaNative_nativeInit \
            Java_com_arena_vpn_core_ArenaNative_nativeStartCore \
            Java_com_arena_vpn_core_ArenaNative_nativeStartSmartScan \
            Java_com_arena_vpn_core_ArenaNative_nativeCheckEchConfigList \
            Java_com_arena_vpn_core_ArenaNative_nativeConnectVlessEchBridge; do
            if ! grep -q "$req_sym" <<<"$dynsyms"; then
                echo "ERROR: Missing exported JNI symbol $req_sym in $built_so!" >&2
                exit 1
            fi
        done

        # Guard against unresolved BoringSSL / C++ symbols (e.g. SSL_CTX_set_grease_sigalgs_enabled
        # if boring-sys drifts from =5.3.0) which pass ELF cdylib linking but fail Android dlopen().
        bad_und="$(awk '/ UND / && $5 != "WEAK" { for (i=6; i<=NF; i++) if ($i == "UND" && (i+1)<=NF) { print $(i+1); break } }' <<<"$dynsyms" \
            | sed 's/@.*//' \
            | grep -E '^(SSL_|CRYPTO_|OPENSSL_|BORINGSSL_|EVP_|BIO_|X509_|_ZN)' || true)"
        if [ -n "$bad_und" ]; then
            echo "ERROR: Unresolved BoringSSL/C++ symbol(s) in $built_so that would fail Android dlopen:" >&2
            echo "$bad_und" >&2
            exit 1
        fi
    fi

    cp -f "$built_so" "$out_jni/libarena_jni.so"
    ls -lh "$out_jni"
done

echo "[+] All requested Android ABIs built into app/src/main/jniLibs/"
