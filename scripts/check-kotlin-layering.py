#!/usr/bin/env python3
"""Package layering gate: com.arena.vpn must stay a directed acyclic graph.

The rewrite of 2026-12 fixed five real package cycles (data<->util,
shroudly<->service, shroudly<->diagnostics, service<->ui, service<->widget,
ui<->widget). This gate keeps them from coming back. It enforces two things:

1. Rank order — every import must point *down* the declared layer order
   (same-rank imports inside a layer group, e.g. ui.screens -> ui.theme,
   are fine). External `hev.htproxy` (vendored tun stack) is only reachable
   from service and above; `hev` itself must stay free of com.arena.vpn
   imports so it can never close a cycle.
2. Acyclicity — the full package graph (including same-rank edges) is
   checked with a DFS, which catches cycles the rank table cannot express
   (e.g. a future vless <-> geph pair, both rank 5).

Generated root types (R, BuildConfig, Manifest) are exempt: they live in
the root package but are produced by aapt/kotlinc and are not a layer.

Scope: app/src/main only. Tests may cross layers freely — they are a
separate compilation unit that exists to observe every layer.

Exit codes: 0 = clean, 1 = violations found (each printed with file:line).
"""
from __future__ import annotations

import os
import re
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_MAIN = os.path.join(ROOT, "app", "src", "main", "java")
ARENA_ROOT = "com.arena.vpn"

# Top-level package -> layer rank. Lower rank may never import higher rank.
# Keep this table in sync with docs/01-architecture-overview.md.
RANKS: dict[str, int] = {
    "model": 0,          # pure types + enums; imports nothing in-tree
    "i18n": 1,           # strings -> model
    "util": 1,           # shared helpers (LogBuffer, Socks5, ...) -> model
    "core": 2,           # JNI bridges + CLI builders -> util
    "data": 3,           # persistence/settings -> core, util
    "diagnostics": 3,    # flight recorder, DPI fingerprint -> model
    "shroudly": 4,       # C11 engine host -> data, diagnostics
    "vless": 5,          # VLESS engines -> shroudly primitives
    "geph": 5,           # Geph5 relay -> shroudly primitives
    "service": 6,        # orchestrators, IPC, notifications -> engines
    "ui": 7,             # activities/screens/theme (and subpackages)
    "widget": 8,         # home-screen widgets -> service + ui
    "": 9,               # root package: MainActivity, ArenaApplication
}

# Vendored external package: below service, above the engines it depends on
# (it imports nothing in-tree — verified by this gate).
HEV_PKG = "hev.htproxy"
HEV_MIN_RANK = 6

GENERATED_ROOT_TYPES = {"R", "BuildConfig", "Manifest"}

PKG_RE = re.compile(r"^package\s+([\w.]+)", re.M)
IMP_RE = re.compile(r"^import\s+([\w.*]+)", re.M)


def top_rank(full_pkg: str) -> int:
    """Rank of a com.arena.vpn package by its first segment ('' = root)."""
    if full_pkg == ARENA_ROOT:
        return RANKS[""]
    rest = full_pkg[len(ARENA_ROOT) + 1:]
    seg = rest.split(".")[0]
    if seg not in RANKS:
        raise KeyError(seg)
    return RANKS[seg]


def first_segment(full_pkg: str) -> str:
    if full_pkg == ARENA_ROOT:
        return ""
    return full_pkg[len(ARENA_ROOT) + 1:].split(".")[0]


def collect_sources() -> list[str]:
    paths: list[str] = []
    for base, _dirs, files in os.walk(APP_MAIN):
        for name in sorted(files):
            if name.endswith(".kt"):
                paths.append(os.path.join(base, name))
    return sorted(paths)


def read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def main() -> int:
    if not os.path.isdir(APP_MAIN):
        print("check-kotlin-layering: app/src/main/java not found")
        return 1

    sources = collect_sources()

    # Pass 1: known package declarations (longest-prefix import resolution).
    known_packages: set[str] = set()
    parsed: list[tuple[str, str, list[tuple[str, int]]]] = []  # (file, pkg, [(import, line)])
    for path in sources:
        text = read(path)
        m = PKG_RE.search(text)
        if not m:
            continue
        pkg = m.group(1)
        known_packages.add(pkg)
        imports = []
        for im in IMP_RE.finditer(text):
            line = text.count("\n", 0, im.start()) + 1
            imports.append((im.group(1), line))
        parsed.append((path, pkg, imports))

    def resolve_target_package(import_path: str) -> tuple[str, str | None]:
        """Return (target_package, generated_type_or_None)."""
        if not import_path.startswith(ARENA_ROOT + "."):
            return "", None
        rest = import_path[len(ARENA_ROOT) + 1:]
        if rest.endswith(".*"):
            rest = rest[:-2]
        # Longest known package prefix (handles nested classes, functions).
        best = ""
        for pk in known_packages:
            if pk == ARENA_ROOT:
                continue
            if rest == pk[len(ARENA_ROOT) + 1:] or rest.startswith(pk[len(ARENA_ROOT) + 1:] + "."):
                if len(pk) > len(best):
                    best = pk
        if not best:
            best = ARENA_ROOT  # root-package class
        last = rest.rsplit(".", 1)[-1]
        generated = last if (best == ARENA_ROOT and last in GENERATED_ROOT_TYPES) else None
        return best, generated

    violations: list[str] = []
    edges: dict[str, set[str]] = defaultdict(set)  # full pkg -> full pkgs it imports

    for path, pkg, imports in parsed:
        rel = os.path.relpath(path, ROOT)
        try:
            src_rank = top_rank(pkg)
        except KeyError:
            violations.append(f"{rel}: unknown package '{pkg}' — add it to RANKS in this script")
            continue

        for import_path, line in imports:
            if import_path.startswith(ARENA_ROOT + "."):
                target, generated = resolve_target_package(import_path)
                if generated:
                    continue  # aapt/kotlinc output, not a layer
                try:
                    dst_rank = top_rank(target)
                except KeyError:
                    violations.append(
                        f"{rel}:{line}: import {import_path} -> unknown package '{target}'"
                        " — add it to RANKS"
                    )
                    continue
                if target != pkg:
                    edges[pkg].add(target)
                if src_rank < dst_rank:
                    violations.append(
                        f"{rel}:{line}: {first_segment(pkg) or '<root>'} (rank {src_rank}) "
                        f"imports {first_segment(target) or '<root>'} (rank {dst_rank}): "
                        f"{import_path} — upward edge, cycles start here"
                    )
            elif import_path.startswith(HEV_PKG):
                if src_rank < HEV_MIN_RANK:
                    violations.append(
                        f"{rel}:{line}: {first_segment(pkg) or '<root>'} (rank {src_rank}) "
                        f"imports vendored {import_path} — hev is only reachable from "
                        f"rank >= {HEV_MIN_RANK} (service and above)"
                    )

    # hev must stay standalone: no com.arena.vpn imports, ever.
    for base, _dirs, files in os.walk(os.path.join(APP_MAIN, "hev")):
        for name in sorted(files):
            if not name.endswith(".kt"):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, ROOT)
            for im in IMP_RE.finditer(read(path)):
                if im.group(1).startswith(ARENA_ROOT):
                    violations.append(
                        f"{rel}: vendored hev imports {im.group(1)} — external code must "
                        "not depend on com.arena.vpn"
                    )

    # Cycle check over full package names (catches same-rank cycles).
    WHITE, GRAY, BLACK = 0, 1, 2
    color: dict[str, int] = defaultdict(lambda: WHITE)
    stack: list[str] = []

    def dfs(node: str) -> None:
        color[node] = GRAY
        stack.append(node)
        for nxt in sorted(edges.get(node, ())):
            if color[nxt] == GRAY:
                cycle = stack[stack.index(nxt):] + [nxt]
                violations.append("package cycle: " + " -> ".join(cycle))
            elif color[nxt] == WHITE:
                dfs(nxt)
        stack.pop()
        color[node] = BLACK

    for node in sorted(edges):
        if color[node] == WHITE:
            dfs(node)

    n_edges = sum(len(v) for v in edges.values())
    if violations:
        for v in violations:
            print(v)
        print(
            f"check-kotlin-layering: {len(violations)} violation(s) across "
            f"{len(parsed)} files, {n_edges} package edges"
        )
        return 1
    print(
        f"check-kotlin-layering: {len(parsed)} files, {len(known_packages)} packages, "
        f"{n_edges} edges — acyclic, all downward"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
