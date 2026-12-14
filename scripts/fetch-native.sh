#!/usr/bin/env bash
# Fetches prebuilt Arena native libraries (.so) into app/src/main/jniLibs/<abi>/
# from GitHub Release `arena-native-cache` (with fallback extraction from `arena-latest`
# APK if `arena-native-cache` has not been created yet).
#
# Allows instant Android Studio & CI APK builds (~1.5 min) without installing Rust, Go, or NDK!
#
# Every extracted ABI is checked against the per-file sha256 recorded in `native-manifest.json`
# (`BUG-2026-047`): a cache assembled from two different runs used to look completely healthy,
# because each `.so` was valid - just not the one the manifest described. On a mismatch this exits
# with status 4 so the caller rebuilds from source instead of publishing the mixture.
#
# Freshness (opt-in, `ARENA_REQUIRE_FRESH=1`): integrity proves the cache is INTERNALLY
# consistent; it does NOT prove the binaries match the CURRENT source tree. A rust-changing
# push starts android-apk.yml (which refreshes the cache) and network-regression.yml (which
# consumes it) at the same moment, so a consumer could silently test yesterday's natives
# against today's JNI code. With the flag set, a mismatch against
# `scripts/native-src-hash.py` (rust/geph5/shroudly) exits with status 5 and writes the stale
# field names to `$GITHUB_OUTPUT.stale_fields` so the caller can rebuild exactly those
# components from source.
#
# Usage:
#   ./scripts/fetch-native.sh                 # Fetches arm64-v8a (default fast dev mode)
#   ./scripts/fetch-native.sh --all           # Fetches arm64-v8a, armeabi-v7a, x86_64
#   ./scripts/fetch-native.sh arm64-v8a ...   # Explicit ABI list
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/app/src/main/jniLibs"
CACHE_TAG="${ARENA_NATIVE_CACHE_TAG:-arena-native-cache}"
LATEST_APK_TAG="${ARENA_LATEST_APK_TAG:-arena-latest}"

ABIS=()
if [ $# -eq 0 ]; then
    ABIS=("arm64-v8a")
else
    for arg in "$@"; do
        case "$arg" in
            --all|all|all-abis)
                ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")
                ;;
            arm64-v8a|armeabi-v7a|x86_64)
                ABIS+=("$arg")
                ;;
            *)
                echo "ERROR: Unknown argument '$arg' (expected --all or ABI name)" >&2
                exit 2
                ;;
        esac
    done
fi

REPO_SLUG="${GITHUB_REPOSITORY:-}"
if [ -z "$REPO_SLUG" ]; then
    remote_url="$(git -C "$ROOT_DIR" remote get-url origin 2>/dev/null || true)"
    REPO_SLUG="$(sed -nE 's#.*github\.com[:/]([^/]+/[^/.]+)(\.git)?$#\1#p' <<<"$remote_url")"
fi
if [ -z "$REPO_SLUG" ]; then
    REPO_SLUG="surena-prog/arena-vpn"
fi

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

verify_abi_dir() {
    local abi="$1"
    local require_shroudly="${2:-1}"
    local dir="$OUT_ROOT/$abi"
    for so in libarena_jni.so libhev-socks5-tunnel.so liblyrebird.so libpsiphon.so; do
        local f="$dir/$so"
        if [ ! -f "$f" ]; then
            echo "[!] Missing $f" >&2
            return 1
        fi
        local sz
        sz="$(wc -c < "$f" | tr -d ' ')"
        if [ "$sz" -le 65536 ]; then
            echo "[!] $f is unexpectedly small ($sz bytes)" >&2
            return 1
        fi
    done

    if [ "$require_shroudly" = "1" ]; then
        local sf="$dir/libshroudlycore_jni.so"
        if [ ! -f "$sf" ]; then
            echo "[!] Missing $sf" >&2
            return 1
        fi
        local ssz
        ssz="$(wc -c < "$sf" | tr -d ' ')"
        if [ "$ssz" -le 24576 ]; then
            echo "[!] $sf is unexpectedly small ($ssz bytes)" >&2
            return 1
        fi
    fi

    if [ "${ARENA_REQUIRE_GEPH5:-1}" = "1" ]; then
        local gf="$dir/libgeph5.so"
        if [ ! -f "$gf" ]; then
            echo "[!] Missing $gf" >&2
            return 1
        fi
        local gsz
        gsz="$(wc -c < "$gf" | tr -d ' ')"
        if [ "$gsz" -le 65536 ]; then
            echo "[!] $gf is unexpectedly small ($gsz bytes)" >&2
            return 1
        fi
    fi

    if command -v readelf >/dev/null 2>&1; then
        local dynsyms bad_und
        dynsyms="$(readelf -Ws "$dir/libarena_jni.so")"
        if ! grep -q "Java_com_arena_vpn_core_ArenaNative_nativeInit" <<<"$dynsyms"; then
            echo "[!] Missing JNI symbol Java_com_arena_vpn_core_ArenaNative_nativeInit in $dir/libarena_jni.so" >&2
            return 1
        fi
        bad_und="$(awk '/ UND / && $5 != "WEAK" { for (i=6; i<=NF; i++) if ($i == "UND" && (i+1)<=NF) { print $(i+1); break } }' <<<"$dynsyms" \
            | sed 's/@.*//' \
            | grep -E '^(SSL_|CRYPTO_|OPENSSL_|BORINGSSL_|EVP_|BIO_|X509_|_ZN)' || true)"
        if [ -n "$bad_und" ]; then
            echo "[!] Rejecting $dir/libarena_jni.so due to unresolved symbol(s): $(echo "$bad_und" | tr '\n' ' ')" >&2
            return 1
        fi
        if [ -f "$dir/libshroudlycore_jni.so" ]; then
            if ! readelf -Ws "$dir/libshroudlycore_jni.so" | grep -q "Java_com_arena_vpn_shroudly_ShroudlyNative_nativeRun"; then
                echo "[!] Missing JNI symbol Java_com_arena_vpn_shroudly_ShroudlyNative_nativeRun in $dir/libshroudlycore_jni.so" >&2
                return 1
            fi
        fi
    fi
    chmod 0755 "$dir/liblyrebird.so" "$dir/libpsiphon.so" "$dir/libgeph5.so" 2>/dev/null || true
    return 0
}

download_release_asset() {
    local tag="$1"
    local asset="$2"
    local dest_dir="$3"
    if command -v gh >/dev/null 2>&1; then
        if gh release download "$tag" --repo "$REPO_SLUG" -p "$asset" -D "$dest_dir" --clobber 2>/dev/null; then
            return 0
        fi
    fi
    local url="https://github.com/${REPO_SLUG}/releases/download/${tag}/${asset}"
    if curl -fsSL --connect-timeout 15 --max-time 180 -o "$dest_dir/$asset" "$url" 2>/dev/null; then
        return 0
    fi
    return 1
}

mkdir -p "$OUT_ROOT"
MISSING_ABIS=()
STAMP_VALUE="prebuilt-boring5.3.0"

echo "[*] Fetching prebuilt native libraries from ${REPO_SLUG} (tag: ${CACHE_TAG}) for: ${ABIS[*]}"
if download_release_asset "$CACHE_TAG" "native-manifest.json" "$TMP_WORK"; then
    parsed_stamp="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("stamp",""))' "$TMP_WORK/native-manifest.json" 2>/dev/null || true)"
    if [ -n "$parsed_stamp" ]; then
        STAMP_VALUE="$parsed_stamp"
    fi
    # Keep a copy beside the binaries: CI reads the cached source hashes from here (a second
    # `gh release download` can fail on its own), and the manifest writer merges into it.
    cp -f "$TMP_WORK/native-manifest.json" "$OUT_ROOT/.native-manifest.json" 2>/dev/null || true
fi

for abi in "${ABIS[@]}"; do
    tarball="jniLibs-${abi}.tar.gz"
    if download_release_asset "$CACHE_TAG" "$tarball" "$TMP_WORK"; then
        rm -rf "${OUT_ROOT:?}/$abi"
        tar -xzf "$TMP_WORK/$tarball" -C "$OUT_ROOT"
        set +e
        python3 "$ROOT_DIR/scripts/native-manifest.py" verify \
            --manifest "$OUT_ROOT/.native-manifest.json" \
            --jni-dir "$OUT_ROOT" \
            --abi "$abi"
        integrity_rc=$?
        set -e
        if [ "$integrity_rc" -eq 1 ]; then
            echo "ERROR: ${CACHE_TAG}/${tarball} does not match native-manifest.json." >&2
            echo "       The release holds a mixture of two publishes; refusing to build on it." >&2
            echo "       Re-run the build workflow: it rebuilds the cache from source." >&2
            exit 4
        fi
        if verify_abi_dir "$abi" 1; then
            echo "[+] Restored verified prebuilt $abi (including Shroudly C11 engine) from ${CACHE_TAG}/${tarball}"
            continue
        elif verify_abi_dir "$abi" 0; then
            echo "[*] Base native core restored for $abi; compiling isolated libshroudlycore_jni.so (~2s)..."
            if bash "$ROOT_DIR/scripts/build-shroudly.sh" "$abi" && verify_abi_dir "$abi" 1; then
                if [ "${SEED_CACHE_RELEASE:-0}" = "1" ] && command -v gh >/dev/null 2>&1; then
                    tar -czf "$TMP_WORK/jniLibs-${abi}.tar.gz" -C "$OUT_ROOT" "$abi"
                    # The tarball just changed, so the manifest must change with it - otherwise the
                    # next run's integrity check would reject a perfectly good cache.
                    if python3 "$ROOT_DIR/scripts/native-manifest.py" write \
                        --out "$OUT_ROOT/.native-manifest.json" \
                        --existing "$OUT_ROOT/.native-manifest.json" \
                        --stamp "$STAMP_VALUE" \
                        --abis "$abi" \
                        --tarballs "$TMP_WORK"; then
                        cp -f "$OUT_ROOT/.native-manifest.json" "$TMP_WORK/native-manifest.json"
                        gh release upload "$CACHE_TAG" --repo "$REPO_SLUG" \
                            "$TMP_WORK/jniLibs-${abi}.tar.gz" "$TMP_WORK/native-manifest.json" --clobber || true
                    else
                        gh release upload "$CACHE_TAG" --repo "$REPO_SLUG" "$TMP_WORK/jniLibs-${abi}.tar.gz" --clobber || true
                    fi
                    echo "[+] Updated ${CACHE_TAG}/jniLibs-${abi}.tar.gz with libshroudlycore_jni.so"
                fi
                continue
            fi
        fi
    fi
    MISSING_ABIS+=("$abi")
done

# Fallback: if arena-native-cache doesn't have an ABI yet, try extracting from arena-latest APK
SEEDED_ARCHIVES=()
if [ "${#MISSING_ABIS[@]}" -gt 0 ]; then
    echo "[*] ${CACHE_TAG} missing (${MISSING_ABIS[*]}); checking ${LATEST_APK_TAG} release APKs for verified .so binaries..."
    STILL_MISSING=()
    UNIVERSAL_FETCHED=0
    for abi in "${MISSING_ABIS[@]}"; do
        apk_candidate="Arena-${abi}-release.apk"
        extracted_ok=0
        if download_release_asset "$LATEST_APK_TAG" "$apk_candidate" "$TMP_WORK"; then
            rm -rf "$TMP_WORK/extract-$abi" "${OUT_ROOT:?}/$abi"
            mkdir -p "$TMP_WORK/extract-$abi" "$OUT_ROOT/$abi"
            if unzip -q "$TMP_WORK/$apk_candidate" "lib/${abi}/*.so" -d "$TMP_WORK/extract-$abi" 2>/dev/null; then
                cp -f "$TMP_WORK/extract-$abi/lib/${abi}/"*.so "$OUT_ROOT/$abi/" 2>/dev/null || true
                rm -f "$OUT_ROOT/$abi/libandroidx.graphics.path.so"
                if verify_abi_dir "$abi"; then
                    extracted_ok=1
                fi
            fi
        fi

        if [ "$extracted_ok" -eq 0 ]; then
            if [ "$UNIVERSAL_FETCHED" -eq 0 ]; then
                download_release_asset "$LATEST_APK_TAG" "Arena-universal-release.apk" "$TMP_WORK" || true
                UNIVERSAL_FETCHED=1
            fi
            if [ -s "$TMP_WORK/Arena-universal-release.apk" ]; then
                rm -rf "$TMP_WORK/extract-u-$abi" "${OUT_ROOT:?}/$abi"
                mkdir -p "$TMP_WORK/extract-u-$abi" "$OUT_ROOT/$abi"
                if unzip -q "$TMP_WORK/Arena-universal-release.apk" "lib/${abi}/*.so" -d "$TMP_WORK/extract-u-$abi" 2>/dev/null; then
                    cp -f "$TMP_WORK/extract-u-$abi/lib/${abi}/"*.so "$OUT_ROOT/$abi/" 2>/dev/null || true
                    rm -f "$OUT_ROOT/$abi/libandroidx.graphics.path.so"
                    if verify_abi_dir "$abi"; then
                        extracted_ok=1
                    fi
                fi
            fi
        fi

        if [ "$extracted_ok" -eq 1 ]; then
            echo "[+] Extracted & verified $abi native binaries from ${LATEST_APK_TAG}"
            tar -czf "$TMP_WORK/jniLibs-${abi}.tar.gz" -C "$OUT_ROOT" "$abi"
            SEEDED_ARCHIVES+=("$TMP_WORK/jniLibs-${abi}.tar.gz")
        else
            STILL_MISSING+=("$abi")
        fi
    done

    # Automatically seed arena-native-cache in CI when SEED_CACHE_RELEASE=1 so future runs take 2s!
    SEEDED_ABIS=()
    for archive in "${SEEDED_ARCHIVES[@]}"; do
        SEEDED_ABIS+=("$(basename "$archive" | sed -E 's/^jniLibs-(.*)\.tar\.gz$/\1/')")
    done
    if [ "${SEED_CACHE_RELEASE:-0}" = "1" ] && [ "${#SEEDED_ARCHIVES[@]}" -gt 0 ] && command -v gh >/dev/null 2>&1; then
        # Opportunistically seed any other verified ABIs present in arena-latest so all-abis releases are also instant!
        for extra_abi in arm64-v8a armeabi-v7a x86_64; do
            if [ ! -f "$TMP_WORK/jniLibs-${extra_abi}.tar.gz" ] && download_release_asset "$LATEST_APK_TAG" "Arena-${extra_abi}-release.apk" "$TMP_WORK"; then
                mkdir -p "$TMP_WORK/seed-extra/$extra_abi"
                if unzip -q "$TMP_WORK/Arena-${extra_abi}-release.apk" "lib/${extra_abi}/*.so" -d "$TMP_WORK/seed-extra-raw-$extra_abi" 2>/dev/null; then
                    cp -f "$TMP_WORK/seed-extra-raw-$extra_abi/lib/${extra_abi}/"*.so "$TMP_WORK/seed-extra/$extra_abi/" 2>/dev/null || true
                    rm -f "$TMP_WORK/seed-extra/$extra_abi/libandroidx.graphics.path.so"
                    tar -czf "$TMP_WORK/jniLibs-${extra_abi}.tar.gz" -C "$TMP_WORK/seed-extra" "$extra_abi"
                    SEEDED_ARCHIVES+=("$TMP_WORK/jniLibs-${extra_abi}.tar.gz")
                fi
            fi
        done
        echo "[*] Seeding ${CACHE_TAG} GitHub Release with extracted verified jniLibs (${#SEEDED_ARCHIVES[@]} archives)..."
        STAMP_VALUE="boring5.3.0-0d0d652"
        # Merge instead of overwrite: this path knows nothing about the Rust sources, so dropping
        # `rust_src_hash` here used to make the next CI run believe the cache was unlabelled.
        python3 "$ROOT_DIR/scripts/native-manifest.py" write \
            --out "$TMP_WORK/native-manifest.json" \
            --existing "$OUT_ROOT/.native-manifest.json" \
            --stamp "$STAMP_VALUE" \
            --source "$LATEST_APK_TAG" \
            --abis "$(IFS=,; echo "${SEEDED_ABIS[*]}")" \
            --tarballs "$TMP_WORK"
        if gh release view "$CACHE_TAG" --repo "$REPO_SLUG" >/dev/null 2>&1; then
            gh release upload "$CACHE_TAG" --repo "$REPO_SLUG" "${SEEDED_ARCHIVES[@]}" "$TMP_WORK/native-manifest.json" --clobber || true
        else
            gh release create "$CACHE_TAG" --repo "$REPO_SLUG" "${SEEDED_ARCHIVES[@]}" "$TMP_WORK/native-manifest.json" \
                --title "Arena Prebuilt Native Core Cache" \
                --notes "Rolling prebuilt Rust/C/Go native libraries (\`libarena_jni.so\`, \`libhev-socks5-tunnel.so\`, \`liblyrebird.so\`, \`libpsiphon.so\`) used by \`android-apk.yml\` and \`scripts/fetch-native.sh\`." \
                --prerelease || true
        fi
    fi

    if [ "${#STILL_MISSING[@]}" -gt 0 ]; then
        echo "ERROR: Prebuilt native libraries not yet available for: ${STILL_MISSING[*]}" >&2
        exit 3
    fi
fi

# Opt-in freshness gate — see header ("Freshness"). Integrity (exit 4, BUG-2026-047) proved
# the restored bytes match the manifest; here we prove the manifest matches THIS checkout.
if [ "${ARENA_REQUIRE_FRESH:-0}" = "1" ]; then
    MANIFEST="$OUT_ROOT/.native-manifest.json"
    stale_joined=""
    for field in rust geph5 shroudly; do
        current="$(python3 "$ROOT_DIR/scripts/native-src-hash.py" --field "$field")"
        cached=""
        if [ -f "$MANIFEST" ]; then
            cached="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' \
                "$MANIFEST" "${field}_src_hash" 2>/dev/null || true)"
        fi
        if [ "$current" != "$cached" ]; then
            echo "[!] stale $field natives: cache=${cached:-none} source=$current"
            stale_joined="${stale_joined:+$stale_joined }$field"
        fi
    done
    if [ -n "$stale_joined" ]; then
        echo "ERROR: arena-native-cache does not match this checkout (stale: $stale_joined)." >&2
        echo "       Rebuild those components from source — network-regression.yml does this" >&2
        echo "       in its 'Rebuild stale natives' step; android-apk.yml refreshes the cache." >&2
        if [ -n "${GITHUB_OUTPUT:-}" ]; then
            echo "stale_fields=$stale_joined" >> "$GITHUB_OUTPUT"
        fi
        exit 5
    fi
    echo "[+] native cache freshness verified: rust/geph5/shroudly all match this checkout"
fi

printf '%s\n' "$STAMP_VALUE" > "$OUT_ROOT/.native-stamp"
echo "[+] Ready in app/src/main/jniLibs/ (stamp: $STAMP_VALUE):"
ls -lh "$OUT_ROOT"/*/
