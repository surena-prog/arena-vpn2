#!/usr/bin/env python3
"""Build and verify `native-manifest.json` for the `arena-native-cache` release.

Two problems this solves (`BUG-2026-046`, `BUG-2026-047`):

* the manifest used to be rewritten from scratch by whoever published last, so the seed path
  (which copies binaries out of an old APK) silently dropped `rust_src_hash`/`geph5_src_hash` and
  every following run saw "no cached hash" - the reason the workflow grew a `git diff HEAD~5..HEAD`
  workaround instead of trusting the hash;
* nothing in the cache described its own contents, so a release assembled from two different runs
  (tarballs from A, manifest from B) looked perfectly healthy: every `.so` was valid, just not the
  ones the manifest talked about.

`write` merges into an existing manifest, keeps hash fields it was not told about, and records the
sha256 of every file **inside the tarball being uploaded** - i.e. exactly the bytes a reader will
extract. `verify` re-checks those bytes after extraction.

Usage:
  native-manifest.py write --out FILE [--existing FILE] --stamp S --scope S
                           --abis arm64-v8a,armeabi-v7a --tarballs DIR
                           [--rust-hash H] [--geph5-hash H] [--shroudly-hash H] [--source S]
                           [--commit C] [--run-id R] [--run-attempt A]
  native-manifest.py verify --manifest FILE --jni-dir DIR --abi ABI
      exit 0 = all recorded files match, 1 = mismatch, 2 = nothing recorded (old manifest)
"""

import argparse
import hashlib
import json
import os
import sys
import tarfile
from datetime import datetime, timezone


def sha256_stream(handle):
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path):
    with open(path, "rb") as handle:
        return sha256_stream(handle)


def parse_abis(raw):
    """Accepts `a,b,c`, `a b c` and repeats of `a,b=dir`-free plain ABI names."""
    out = []
    for chunk in (raw or "").replace(",", " ").split():
        name = chunk.strip()
        if name and name not in out:
            out.append(name)
    return out


def hash_tarball(path):
    """Map every regular file inside the tarball to its sha256, keyed by path below the ABI dir."""
    entries = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if "/" in name:
                name = name.split("/", 1)[1]
            handle = archive.extractfile(member)
            if handle is None:
                continue
            entries[name] = sha256_stream(handle)
    return entries


def load_json(path):
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_manifest(args):
    existing = load_json(args.existing)
    abis = parse_abis(args.abis)
    so_sha256 = dict(existing.get("so_sha256") or {})
    missing = []

    for abi in abis:
        tarball = os.path.join(args.tarballs, "jniLibs-%s.tar.gz" % abi)
        if not os.path.isfile(tarball):
            missing.append(abi)
            continue
        so_sha256[abi] = hash_tarball(tarball)

    if missing:
        # Never publish a manifest that claims ABI content it did not see.
        print("ERROR: no tarball for ABI(s): %s" % " ".join(missing), file=sys.stderr)
        return 2

    manifest = dict(existing)
    manifest.update(
        {
            "stamp": args.stamp or existing.get("stamp", ""),
            "scope": args.scope or existing.get("scope", ""),
            "boring_version": "5.6.1" if args.rust_hash and (not existing.get("rust_src_hash") or args.rust_hash != existing.get("rust_src_hash")) else existing.get("boring_version", "5.6.1"),
            "rust_src_hash": args.rust_hash or existing.get("rust_src_hash", ""),
            "geph5_src_hash": args.geph5_hash or existing.get("geph5_src_hash", ""),
            "shroudly_src_hash": args.shroudly_hash or existing.get("shroudly_src_hash", ""),
            "source": args.source or existing.get("source", "github-actions"),
            "so_sha256": so_sha256,
            "run_id": args.run_id or existing.get("run_id", ""),
            "run_attempt": args.run_attempt or existing.get("run_attempt", ""),
            "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        }
    )
    if args.commit:
        manifest["commit"] = args.commit
        manifest["short_commit"] = args.commit[:7]
    else:
        manifest.setdefault("commit", existing.get("commit", ""))
        manifest.setdefault("short_commit", existing.get("short_commit", ""))

    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(
        "[*] manifest written: stamp=%s scope=%s abis=%s rust_hash=%s geph5_hash=%s shroudly_hash=%s"
        % (
            manifest.get("stamp", ""),
            manifest.get("scope", ""),
            ",".join(abis),
            manifest.get("rust_src_hash", "") or "none",
            manifest.get("geph5_src_hash", "") or "none",
            manifest.get("shroudly_src_hash", "") or "none",
        )
    )
    return 0


def verify(args):
    manifest = load_json(args.manifest)
    recorded = (manifest.get("so_sha256") or {}).get(args.abi)
    if not recorded:
        return 2

    bad = []
    for name, expected in sorted(recorded.items()):
        path = os.path.join(args.jni_dir, args.abi, name)
        if not os.path.isfile(path):
            bad.append("%s (missing)" % name)
            continue
        if sha256_file(path) != expected:
            bad.append("%s (sha256 mismatch)" % name)

    if bad:
        sys.stderr.write(
            "[!] %s from the native cache does not match native-manifest.json: %s\n"
            % (args.abi, ", ".join(bad))
        )
        return 1
    print("[+] %s matches native-manifest.json (%d files)" % (args.abi, len(recorded)))
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    write = sub.add_parser("write")
    write.add_argument("--out", required=True)
    write.add_argument("--existing", default="")
    write.add_argument("--stamp", default="")
    write.add_argument("--scope", default="")
    write.add_argument("--abis", default="")
    write.add_argument("--tarballs", required=True)
    write.add_argument("--rust-hash", default="")
    write.add_argument("--geph5-hash", default="")
    write.add_argument("--shroudly-hash", default="")
    write.add_argument("--source", default="")
    write.add_argument("--commit", default="")
    write.add_argument("--run-id", default="")
    write.add_argument("--run-attempt", default="")
    write.set_defaults(func=write_manifest)

    check = sub.add_parser("verify")
    check.add_argument("--manifest", required=True)
    check.add_argument("--jni-dir", required=True)
    check.add_argument("--abi", required=True)
    check.set_defaults(func=verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
