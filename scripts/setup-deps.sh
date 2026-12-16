#!/usr/bin/env bash
# Fetches pinned native workspace dependencies required to compile Arena's native libraries:
# 1) The vendored TGIR0 Aether core uses registry quiche 0.30.1 (boring 5.6.1).
# 2) heiher/hev-socks5-tunnel @ 2.19.3 (with submodules: lwip, yaml, hev-task-system)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AETHER_COMMIT="52e295cb8e7999808fd971a109df711d9fa210b8"
echo "[*] Vendored TGIR0/Aether provenance: $AETHER_COMMIT"
HEV_TAG="2.19.3"

if [ -f "$ROOT_DIR/core/quiche/quiche/Cargo.toml" ]; then
    echo "[*] Ignoring stale local core/quiche workspace; core/aether uses crates.io quiche 0.30.1."
fi
python3 - "$ROOT_DIR/core/aether/Cargo.toml" "$ROOT_DIR/rust/arena-jni/Cargo.toml" <<'PY'
import sys
from pathlib import Path
core = Path(sys.argv[1]).read_text()
jni = Path(sys.argv[2]).read_text()
assert 'quiche = { version = "0.30.1"' in core, "Aether registry quiche pin changed"
assert 'boring = "=5.6.1"' in core and 'tokio-boring = "=5.6.1"' in core, "Aether BoringSSL pin changed"
assert 'boring = "=5.6.1"' in jni and 'boring-sys = "=5.6.1"' in jni and 'tokio-boring = "=5.6.1"' in jni, "JNI BoringSSL pin changed"
PY

# `ARENA_SKIP_HEV=1` keeps the tunnel sources out of host Rust tests. The
# Rust dependency itself is resolved by Cargo from crates.io, not this script.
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
