#!/usr/bin/env python3
"""Lab gate: every visual asset is generated, well-formed and actually used.

Historically the guides promised screenshots in `user-guide/images/` while
the directory held nothing but a README — every "Screenshot (pending)" was
a dead promise.  The figures are now produced by `scripts/gen-ui-figures.py`
and this gate keeps them honest:

  1. generator drift  — regenerating in memory must equal the files on disk;
  2. well-formedness  — every image is parseable (SVG = XML);
  3. no orphans       — every image file is referenced by at least one doc;
  4. no dead embeds   — every image reference in the docs resolves to a file.

Run: python3 scripts/check-figures.py   (exit 1 on any problem)
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import xml.dom.minidom

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMG_EXTS = (".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif")
DOC_ROOTS = ("README.md", "user-guide", "docs", "roadmap")
IMG_REF_RE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")


def doc_files() -> "list[str]":
    out = []
    for root in DOC_ROOTS:
        path = os.path.join(ROOT, root)
        if os.path.isfile(path):
            out.append(path)
        elif os.path.isdir(path):
            for dirpath, _dirs, files in os.walk(path):
                for fname in sorted(files):
                    if fname.endswith(".md"):
                        out.append(os.path.join(dirpath, fname))
    return out


def main() -> int:
    problems: "list[str]" = []

    # 1. generator drift
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "gen-ui-figures.py"), "--check"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        problems.append("gen-ui-figures.py --check reports drift:\n" + proc.stdout.strip())

    # collect image files actually present (tracked trees only)
    images: "list[str]" = []
    for dirpath, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "_site", "node_modules", "build")]
        for fname in sorted(files):
            if fname.lower().endswith(IMG_EXTS):
                images.append(os.path.relpath(os.path.join(dirpath, fname), ROOT))

    # 2. well-formedness
    for rel in sorted(images):
        path = os.path.join(ROOT, rel)
        if rel.lower().endswith(".svg"):
            try:
                xml.dom.minidom.parse(path)
            except Exception as exc:  # noqa: BLE001
                problems.append(f"{rel}: malformed SVG ({exc})")

    # 3. no orphans — every image referenced by some doc
    referenced: "set[str]" = set()
    for md in doc_files():
        with open(md, encoding="utf-8") as fh:
            text = fh.read()
        md_dir = os.path.relpath(os.path.dirname(md), ROOT)
        for target in IMG_REF_RE.findall(text):
            if target.startswith(("http://", "https://", "data:")):
                continue
            resolved = os.path.normpath(os.path.join(md_dir, target)).replace(os.sep, "/")
            referenced.add(resolved)
    for rel in sorted(images):
        if rel not in referenced:
            problems.append(f"{rel}: orphan image — no document references it")

    # 4. no dead embeds
    for target in sorted(referenced):
        if not os.path.isfile(os.path.join(ROOT, target)):
            problems.append(f"broken image reference: {target}")

    if problems:
        for line in problems:
            print(f"FAIL {line}")
        print(f"figures check: {len(problems)} problem(s)")
        return 1
    print(f"figures check: {len(images)} image(s), all generated, well-formed and referenced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
