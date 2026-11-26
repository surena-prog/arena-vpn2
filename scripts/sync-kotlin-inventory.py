#!/usr/bin/env python3
"""Keep the canonical Kotlin inventory and the tree on disk in agreement.

`app/build.gradle.kts` names every Kotlin file this project compiles
(`canonicalMainKt`, `canonicalTestKt`), and the build fails at configuration
time when the two disagree in either direction:

  * a `.kt` file on disk that the list does not name is unreviewed code — it
    would compile and ship without anyone deciding it should exist;
  * a path in the list with no file behind it is a rename or a delete that
    never reached the list, after which the list describes history.

Neither is a compile error, which is why the gate exists, and neither is worth
hand-editing 90 sorted-looking-but-not-sorted entries to fix. This script does
it, in the smallest possible diff: existing entries keep their current order,
new paths are inserted at their alphabetical position among their neighbours,
and nothing outside the two sets is touched.

The two blocks are not actually sorted — they have drifted into feature groups —
so "alphabetical among neighbours" is this script's convention, not a property of
the file. Consequence worth knowing: adding files and then deleting them returns
the file byte for byte, but a path that was already gone from disk and comes back
(an undone rename) may be re-inserted in a different, still-deterministic slot.

Usage:
    scripts/sync-kotlin-inventory.py --check   # exit 1 and print the diff
    scripts/sync-kotlin-inventory.py --write   # make the file match the tree
    scripts/sync-kotlin-inventory.py --verbose

Exit status: 0 when check passes (or write succeeds), 1 on drift, 2 on misuse.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Dict, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GRADLE = os.path.join(ROOT, "app", "build.gradle.kts")
SETS: Tuple[Tuple[str, str], ...] = (
    ("canonicalMainKt", os.path.join("app", "src", "main", "java")),
    ("canonicalTestKt", os.path.join("app", "src", "test", "java")),
)


def block_pattern(name: str) -> "re.Pattern[str]":
    return re.compile(r"(" + re.escape(name) + r" = setOf\()(.*?)(\n\))", re.S)


def read_block(text: str, name: str) -> List[str]:
    return read_block_with_style(text, name)[0]


def read_block_with_style(text: str, name: str) -> Tuple[List[str], bool]:
    """Entries, and whether the *last* entry carries a trailing comma (the sets differ per block)."""
    match = block_pattern(name).search(text)
    if not match:
        raise SystemExit(f"error: `{name} = setOf(...)` not found in {os.path.relpath(GRADLE, ROOT)}")
    body = match.group(2)
    entries = re.findall(r'"([^"]+)"', body)
    stripped = body.rstrip()
    trailing = stripped.endswith(",")
    return entries, trailing


def on_disk(root: str) -> List[str]:
    found: List[str] = []
    for dirpath, _dirnames, filenames in os.walk(os.path.join(ROOT, root)):
        for filename in filenames:
            if filename.endswith(".kt"):
                full = os.path.join(dirpath, filename)
                found.append(os.path.relpath(full, os.path.join(ROOT, root)).replace(os.sep, "/"))
    return sorted(found)


def insert_sorted(entries: List[str], additions: List[str]) -> List[str]:
    """Insert each new path at its alphabetical position; leave existing order alone."""
    out = list(entries)
    for path in sorted(additions):
        index = len(out)
        for i, existing in enumerate(out):
            if path < existing:
                index = i
                break
        out.insert(index, path)
    return out


def render(name: str, entries: List[str], trailing: bool) -> str:
    """One entry per line, preserving the block's own trailing-comma convention.

    The two sets in this file end their last entry *without* a comma; rewriting them with one
    would turn "the inventory changed" into "line 242 changed" in every diff review.
    """
    lines = [f'    "{entry}"' for entry in entries]
    if trailing:
        body = "".join(f"{line},\n" for line in lines)
    else:
        body = "".join(f"{line},\n" for line in lines[:-1]) + (f"{lines[-1]}\n" if lines else "")
    return f"{name} = setOf(\n{body})"


def plan(text: str) -> Tuple[str, List[Tuple[str, List[str], List[str]]]]:
    changes: List[Tuple[str, List[str], List[str]]] = []
    for name, root in SETS:
        registered, trailing = read_block_with_style(text, name)
        disk = on_disk(root)
        extra = [path for path in disk if path not in registered]      # on disk, unregistered
        gone = [path for path in registered if path not in disk]       # registered, missing
        if not extra and not gone:
            changes.append((name, [], []))
            continue
        merged = [path for path in registered if path in disk]
        merged = insert_sorted(merged, extra)
        text = block_pattern(name).sub(
            lambda m, n=name, e=merged, t=trailing: render(n, e, t), text, count=1)
        changes.append((name, extra, gone))
    return text, changes


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="exit 1 if the file and the tree disagree")
    mode.add_argument("--write", action="store_true", help="rewrite the two sets to match the tree")
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args(argv)

    if not os.path.isfile(GRADLE):
        print(f"error: {os.path.relpath(GRADLE, ROOT)} is missing", file=sys.stderr)
        return 2
    text = open(GRADLE, encoding="utf-8").read()
    updated, changes = plan(text)
    drift = any(extra or gone for _name, extra, gone in changes)

    if options.check:
        if not drift:
            counts = ", ".join(f"{name}={len(read_block(text, name))}/{len(on_disk(root))}"
                               for name, root in SETS)
            print(f"inventory OK: {counts}")
            return 0
        for name, extra, gone in changes:
            for path in extra:
                print(f"  + {path}  (on disk, not in {name})")
            for path in gone:
                print(f"  - {path}  (in {name}, not on disk)")
        print("inventory drift; run scripts/sync-kotlin-inventory.py --write", file=sys.stderr)
        return 1

    if not drift:
        print("inventory already matches the tree; nothing written")
        return 0
    if updated == text:
        print("inventory drift detected but rewriting changed nothing — report this", file=sys.stderr)
        return 2
    open(GRADLE, "w", encoding="utf-8").write(updated)
    for name, extra, gone in changes:
        if not extra and not gone:
            continue
        print(f"{name}: +{len(extra)} -{len(gone)}")
        if options.verbose:
            for path in extra:
                print(f"  + {path}")
            for path in gone:
                print(f"  - {path}")
    counts = ", ".join(f"{name}={len(read_block(updated, name))}/{len(on_disk(root))}"
                       for name, root in SETS)
    print(f"inventory written: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
