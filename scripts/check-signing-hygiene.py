#!/usr/bin/env python3
"""Fail if tracked signing private keys or inline Gradle signing credentials return."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY_SUFFIXES = {".p12", ".pfx", ".jks", ".keystore"}
PRIVATE_KEY_FILE_SUFFIXES = {".pem", ".key", ".privkey"}
PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)
INLINE_SIGNING_CREDENTIAL = re.compile(
    r"(?m)^\s*(?:storePassword|keyPassword)\s*=\s*['\"][^'\"]+['\"]"
)


def main() -> int:
    listing = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, check=True, stdout=subprocess.PIPE
    ).stdout
    tracked = [ROOT / raw.decode("utf-8", "surrogateescape") for raw in listing.split(b"\0") if raw]
    findings: list[str] = []

    for path in tracked:
        if path.suffix.lower() in KEY_SUFFIXES:
            findings.append(f"tracked signing-keystore file: {path.relative_to(ROOT)}")
            continue
        try:
            content = path.read_bytes()
        except OSError:
            # A staged deletion can appear in the index while the worktree path is absent.
            continue
        if path.suffix.lower() in PRIVATE_KEY_FILE_SUFFIXES and any(
            marker in content for marker in PRIVATE_KEY_MARKERS
        ):
            findings.append(f"tracked private-key PEM material: {path.relative_to(ROOT)}")

    gradle = ROOT / "app/build.gradle.kts"
    if gradle.is_file() and INLINE_SIGNING_CREDENTIAL.search(gradle.read_text(encoding="utf-8")):
        findings.append("inline storePassword/keyPassword literal in app/build.gradle.kts")

    if findings:
        print("Signing hygiene check failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        return 1
    print(f"Signing hygiene OK ({len(tracked)} tracked paths scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
