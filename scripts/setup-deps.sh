#!/usr/bin/env bash
# Fetches pinned native workspace dependencies required to compile Arena's native libraries:
# 1) Cloudflare quiche workspace from patterniha/Aether @ 88393a60b4976f334446ce59f125fa7426fa4ec7 (v2.5.0)
# 2) heiher/hev-socks5-tunnel @ 2.19.3 (with submodules: lwip, yaml, hev-task-system)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AETHER_COMMIT="88393a60b4976f334446ce59f125fa7426fa4ec7"
HEV_TAG="2.19.3"

if [ ! -f "$ROOT_DIR/core/quiche/quiche/Cargo.toml" ]; then
    echo "[*] Fetching quiche from patterniha/Aether @ $AETHER_COMMIT ..."
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT
    curl -fsSL "https://codeload.github.com/patterniha/Aether/tar.gz/$AETHER_COMMIT" \
        | tar -xz -C "$tmp_dir" --strip-components=1
    rm -rf "$ROOT_DIR/core/quiche"
    mv "$tmp_dir/quiche" "$ROOT_DIR/core/quiche"
    rm -rf "$tmp_dir"
    trap - EXIT
    echo "[+] core/quiche ready."
else
    echo "[+] core/quiche already present."
fi

# Pin Cloudflare boring crate inside core/quiche workspace to exact =5.3.0 (matching
# patterniha/Aether 88393a6 (v2.5.0) quiche's SSL_CTX_set_grease_sigalgs_enabled BoringSSL ABI;
# boring >= 5.4.0 updates BoringSSL and drops SSL_CTX_set_grease_sigalgs_enabled).
if [ -f "$ROOT_DIR/core/quiche/Cargo.toml" ]; then
    python3 - "$ROOT_DIR/core/quiche/Cargo.toml" <<'PY'
import sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    txt = f.read()
patched = txt.replace('boring = { version = "5.3" }', 'boring = { version = "=5.3.0" }')
if patched != txt:
    with open(path, "w", encoding="utf-8") as f:
        f.write(patched)
PY
fi

# The Rust unit tests only need the quiche workspace; `ARENA_SKIP_HEV=1` keeps the
# tunnel sources out of that job (they are only used by the Android NDK build).
if [ "${ARENA_SKIP_HEV:-0}" = "1" ]; then
    echo "[*] ARENA_SKIP_HEV=1 -> skipping hev-socks5-tunnel fetch."
elif [ ! -f "$ROOT_DIR/native/hev-socks5-tunnel/jni/Android.mk" ]; then
    echo "[*] Cloning heiher/hev-socks5-tunnel @ $HEV_TAG (recursive) ..."
    rm -rf "$ROOT_DIR/native/hev-socks5-tunnel"
    mkdir -p "$ROOT_DIR/native/hev-socks5-tunnel"
    git clone --quiet --recursive --depth 1 --branch "$HEV_TAG" \
        https://github.com/heiher/hev-socks5-tunnel.git \
        "$ROOT_DIR/native/hev-socks5-tunnel/jni"
    echo "[+] native/hev-socks5-tunnel ready."
else
    echo "[+] native/hev-socks5-tunnel already present."
fi
