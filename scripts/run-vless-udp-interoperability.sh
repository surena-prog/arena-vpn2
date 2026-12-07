#!/usr/bin/env bash
# Download pinned Linux-amd64 cores, verify their archive digests, then run real loopback tests.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${VLESS_INTEROP_CACHE_DIR:-${HOME}/.cache/arena-aether/vless-interop}"
XRAY_VERSION="26.10.31"
XRAY_ARCHIVE="Xray-linux-64.zip"
XRAY_SHA256="e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214"
SING_BOX_VERSION="1.14.4"
SING_BOX_ARCHIVE="sing-box-${SING_BOX_VERSION}-linux-amd64.tar.gz"
SING_BOX_SHA256="699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968"

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "ERROR: the pinned interoperability tools currently support Linux x86_64 only" >&2
  exit 1
fi
for command in curl sha256sum unzip tar; do
  command -v "$command" >/dev/null || { echo "ERROR: missing required command: $command" >&2; exit 1; }
done
mkdir -p "$CACHE_DIR"

fetch_xray() {
  local archive="$CACHE_DIR/$XRAY_ARCHIVE"
  local url="https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${XRAY_ARCHIVE}"
  if [[ ! -f "$archive" ]]; then
    echo "Downloading Xray-core v${XRAY_VERSION}"
    curl --fail --location --retry 3 --output "$archive.part" "$url"
    mv "$archive.part" "$archive"
  fi
  echo "${XRAY_SHA256}  ${archive}" | sha256sum --check --strict
  rm -rf "$CACHE_DIR/xray-extract"
  mkdir -p "$CACHE_DIR/xray-extract"
  unzip -q "$archive" -d "$CACHE_DIR/xray-extract"
  install -m 0755 "$CACHE_DIR/xray-extract/xray" "$CACHE_DIR/xray"
}

fetch_sing_box() {
  local archive="$CACHE_DIR/$SING_BOX_ARCHIVE"
  local url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${SING_BOX_ARCHIVE}"
  if [[ ! -f "$archive" ]]; then
    echo "Downloading sing-box v${SING_BOX_VERSION}"
    curl --fail --location --retry 3 --output "$archive.part" "$url"
    mv "$archive.part" "$archive"
  fi
  echo "${SING_BOX_SHA256}  ${archive}" | sha256sum --check --strict
  rm -rf "$CACHE_DIR/sing-box-extract"
  mkdir -p "$CACHE_DIR/sing-box-extract"
  tar -xzf "$archive" -C "$CACHE_DIR/sing-box-extract"
  install -m 0755 \
    "$CACHE_DIR/sing-box-extract/sing-box-${SING_BOX_VERSION}-linux-amd64/sing-box" \
    "$CACHE_DIR/sing-box"
}

fetch_xray
fetch_sing_box
"$CACHE_DIR/xray" version
"$CACHE_DIR/sing-box" version

if [[ "${1:-}" == "--download-only" ]]; then
  exit 0
elif [[ $# -ne 0 ]]; then
  echo "Usage: $0 [--download-only]" >&2
  exit 2
fi

cd "$ROOT"
chmod +x ./gradlew
ARENA_VLESS_UDP_INTEGRATION_REQUIRED=1 \
ARENA_XRAY_BIN="$CACHE_DIR/xray" \
ARENA_SING_BOX_BIN="$CACHE_DIR/sing-box" \
  ./gradlew testReleaseUnitTest \
    --tests 'com.arena.vpn.vless.VlessRealServerUdpIntegrationTest'
