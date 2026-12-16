#!/usr/bin/env python3
"""Single source of truth for native source-tree hashes (rust / geph5 / shroudly).

The `arena-native-cache` release records these values in `native-manifest.json`
(`rust_src_hash`, `geph5_src_hash`, `shroudly_src_hash`) so every consumer can
tell "the cached binaries were built from THESE sources" from "yesterday's
binaries". Every consumer MUST read the value from this script:

* `android-apk.yml`  — decides needs_rust_refresh / needs_geph5_refresh /
  needs_shroudly_refresh and stamps the manifest on upload;
* `scripts/fetch-native.sh` — the `ARENA_REQUIRE_FRESH=1` gate that stops a
  consumer from silently testing stale natives against current JNI code;
* `scripts/audit-lab.sh` — fails CI if a workflow re-implements the recipe
  inline (the drift class of bug: two recipes, two hashes, silent staleness).

Hash = sha256 over, for every matching file in sorted relative-path order:
    relpath \\0 sha256(content) \\0
reduced to 16 hex chars. Content-only (no absolute paths, no mtime), so the
value is identical on Linux/macOS and in any checkout directory.

Usage:
  native-src-hash.py                 # "rust=<h> geph5=<h> shroudly=<h>"
  native-src-hash.py --field rust    # bare value
  native-src-hash.py --json          # {"rust": "...", ...}
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# field -> (directories walked, file predicate)
# `*.sh`/`Cargo.*` rules mirror the recipes this script replaced in android-apk.yml;
# scripts/setup-deps.sh is part of the rust identity because it validates the registry
# quiche / BoringSSL pins the JNI crate compiles against (a pin bump changes the binary
# without touching a single .rs file — the BUG-2026-046 class, one level up).
def _match_rust(rel: str) -> bool:
    name = os.path.basename(rel)
    return name.endswith(".rs") or name in ("Cargo.toml", "Cargo.lock")


def _match_geph5(rel: str) -> bool:
    return _match_rust(rel)


def _match_shroudly(rel: str) -> bool:
    return rel.endswith(".c") or rel.endswith(".h")


FIELDS: dict[str, tuple[list[str], object, list[str]]] = {
    "rust": (
        ["rust", "core/aether"],
        _match_rust,
        ["scripts/setup-deps.sh"],
    ),
    "geph5": (
        ["core/geph5-relay"],
        _match_geph5,
        ["scripts/build-geph5.sh"],
    ),
    "shroudly": (
        ["core/shroudly"],
        _match_shroudly,
        ["scripts/build-shroudly.sh"],
    ),
}

EXCLUDE_PARTS = ("target", "__pycache__", ".git")


def walk(root_rel: str, match) -> list[str]:
    out: list[str] = []
    base = os.path.join(ROOT, root_rel)
    if os.path.isdir(base):
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in sorted(dirnames) if d not in EXCLUDE_PARTS]
            for name in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, name), ROOT).replace(os.sep, "/")
                if match(rel):
                    out.append(rel)
    return out


def hash_field(field: str) -> str:
    paths, match, extra = FIELDS[field]
    digest = hashlib.sha256()
    files: list[str] = []
    for path in paths:
        files.extend(walk(path, match))
    for extra_file in extra:
        if os.path.isfile(os.path.join(ROOT, extra_file)):
            files.append(extra_file)
    files = sorted(set(files))
    if not files:
        raise SystemExit(f"native-src-hash: no source files found for field '{field}'")
    for rel in files:
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        with open(os.path.join(ROOT, rel), "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        digest.update(b"\0")
    return digest.hexdigest()[:16]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--field", choices=sorted(FIELDS), default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.field:
        print(hash_field(args.field))
        return 0

    values = {name: hash_field(name) for name in sorted(FIELDS)}
    if args.json:
        print(json.dumps(values, indent=2, sort_keys=True))
    else:
        print(" ".join(f"{name}={values[name]}" for name in sorted(values)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
