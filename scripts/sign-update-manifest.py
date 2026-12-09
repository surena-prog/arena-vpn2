#!/usr/bin/env python3
"""Sign arena-update.json with a pinned Ed25519 private key supplied by CI.

Inputs are environment variables, not command-line arguments, to avoid putting key material in
process listings. The signing key is read from ARENA_UPDATE_SIGNING_PRIVATE_KEY_B64 (base64 PEM),
and its derived raw public key must match ARENA_UPDATE_PUBLIC_KEY_HEX before any signature is
written. The detached signature covers the exact payload used by AppUpdateParser: version code/name,
commit, all direct/API APK URLs, and release-page URL, joined with `|`.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PREFIX = bytes.fromhex("302a300506032b6570032100")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} arena-update.json", file=sys.stderr)
        return 2
    manifest_path = Path(sys.argv[1])
    expected_hex = os.environ.get("ARENA_UPDATE_PUBLIC_KEY_HEX", "").strip()
    if not expected_hex:
        # Single source of truth: the pinned anchor in app/build.gradle.kts, used when the
        # repo variable is not provisioned (the same literal every build embeds in BuildConfig).
        import re

        gradle = (Path(__file__).resolve().parents[1] / "app" / "build.gradle.kts").read_text(
            encoding="utf-8"
        )
        m = re.search(r'pinnedUpdateManifestPublicKeyHex\s*=\s*"([0-9a-fA-F]{64})"', gradle)
        expected_hex = m.group(1) if m else ""
    private_b64 = os.environ.get("ARENA_UPDATE_SIGNING_PRIVATE_KEY_B64", "").strip()
    if len(expected_hex) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected_hex):
        raise SystemExit("ARENA_UPDATE_PUBLIC_KEY_HEX must be exactly 32-byte Ed25519 hex")
    if not private_b64:
        raise SystemExit("ARENA_UPDATE_SIGNING_PRIVATE_KEY_B64 is required")

    key_data = base64.b64decode(private_b64, validate=True)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload_fields = [
        str(manifest["version_code"]),
        str(manifest["version_name"]),
        str(manifest["git_commit"]),
        str(manifest.get("apk_arm64_url", "")),
        str(manifest.get("apk_universal_url", "")),
        str(manifest.get("apk_arm64_api_url", "")),
        str(manifest.get("apk_universal_api_url", "")),
        str(manifest.get("release_page_url", "")),
    ]
    payload = "|".join(payload_fields).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="arena-update-sign-") as td:
        key_path = Path(td) / "update-ed25519.pem"
        payload_path = Path(td) / "manifest-payload.bin"
        key_path.write_bytes(key_data)
        key_path.chmod(0o600)
        payload_path.write_bytes(payload)
        pub_der = subprocess.run(
            ["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
        if len(pub_der) != len(PREFIX) + 32 or not pub_der.startswith(PREFIX):
            raise SystemExit("signing key is not an Ed25519 private key")
        derived_hex = pub_der[len(PREFIX) :].hex()
        if derived_hex.lower() != expected_hex.lower():
            raise SystemExit("signing private key does not match ARENA_UPDATE_PUBLIC_KEY_HEX")
        signature = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key_path), "-in", str(payload_path)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

    manifest["ed25519_pubkey"] = expected_hex.lower()
    manifest["ed25519_signature"] = base64.b64encode(signature).decode("ascii")
    temp_path = manifest_path.with_suffix(manifest_path.suffix + ".tmp")
    temp_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp_path.replace(manifest_path)
    print("Signed arena-update.json with the pinned Ed25519 key")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
