#!/usr/bin/env python3
"""Consistency checks for the Arena audit lab (`scripts/audit-lab.sh`).

Each subcommand is a focused, exit-code-driven check so the shell orchestrator can
report them individually:

  yaml           every .github/workflows/*.yml parses and declares jobs
  recipe         native source-hash recipes exist in exactly one place (the helper)
  paths          workflows trigger on the sources that can change their behaviour
  version        CHANGELOG.md, app/build.gradle.kts and android-apk.yml agree on the version
  refs           every scripts/<file> a workflow references exists in the checkout
  permissions    every workflow declares a top-level permissions: block (least privilege)
  timeouts       every job sets timeout-minutes (no 6h-default hangs)
  pinning        every external uses: ref is a 40-char commit SHA
                 (dtolnay/rust-toolchain is the documented exception: its ref
                 selects the Rust channel by design)
  runctx         no ${{ inputs.* }} / ref_name / head_ref / event.* spliced into
                 run: blocks — values reach the shell through env: only
  cache-report   advisory: compare arena-native-cache manifest hashes with this checkout
                 (exit 0 = reported, exit 2 = skipped: no gh/network)

Exit codes: 0 = pass, 1 = fail, 2 = skipped (only cache-report uses 2).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml")))


def read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def workflow_on_paths(data: dict, name: str) -> list[str]:
    """`on:` parses as boolean True under YAML 1.1 — accept both spellings."""
    on = data.get("on", data.get(True))
    if not isinstance(on, dict):
        return []
    push = on.get("push") or {}
    paths = push.get("paths") or []
    return [str(p) for p in paths]


def check_yaml() -> int:
    import yaml  # deferred: the workflow pip-installs it first

    failures = []
    for path in WORKFLOWS:
        rel = os.path.relpath(path, ROOT)
        try:
            data = yaml.safe_load(read(path))
        except Exception as exc:  # noqa: BLE001 - report any parse failure
            failures.append(f"{rel}: YAML parse error: {exc}")
            continue
        if not isinstance(data, dict):
            failures.append(f"{rel}: top level is not a mapping")
            continue
        jobs = data.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            failures.append(f"{rel}: no jobs declared")
    for line in failures:
        print(f"FAIL {line}")
    print(f"{len(WORKFLOWS)} workflow file(s), {len(failures)} problem(s)")
    return 1 if failures else 0


def check_recipe() -> int:
    failures: list[str] = []

    for path in WORKFLOWS:
        content = read(path)
        if "xargs sha256sum" in content:
            rel = os.path.relpath(path, ROOT)
            failures.append(
                f"{rel}: inline `xargs sha256sum` hash recipe — use scripts/native-src-hash.py"
            )

    apk = read(os.path.join(ROOT, ".github", "workflows", "android-apk.yml"))
    if "native-src-hash.py" not in apk:
        failures.append("android-apk.yml does not call scripts/native-src-hash.py")
    for token in ("needs_shroudly_refresh", "shroudly_src_hash"):
        if token not in apk:
            failures.append(f"android-apk.yml lost the {token} wiring")

    fetch = read(os.path.join(ROOT, "scripts", "fetch-native.sh"))
    if "native-src-hash.py" not in fetch:
        failures.append("fetch-native.sh does not call scripts/native-src-hash.py")

    netreg = read(os.path.join(ROOT, ".github", "workflows", "network-regression.yml"))
    if "ARENA_REQUIRE_FRESH=1" not in netreg:
        failures.append("network-regression.yml does not use the freshness gate")

    manifest = read(os.path.join(ROOT, "scripts", "native-manifest.py"))
    if "--shroudly-hash" not in manifest:
        failures.append("native-manifest.py does not accept --shroudly-hash")

    for line in failures:
        print(f"FAIL {line}")
    print(f"recipe single-source check: {len(failures)} problem(s)")
    return 1 if failures else 0


def check_paths() -> int:
    import yaml

    failures: list[str] = []
    expectations = {
        "network-regression.yml": [
            "scripts/network-regression.sh",
            "scripts/fetch-native.sh",
            "scripts/native-src-hash.py",
            "rust/**",
            "core/**",
        ],
        "android-emulator-smoke.yml": ["scripts/android-emulator-*.sh"],
        "quick-check.yml": ["scripts/**"],
    }
    for name, required in expectations.items():
        path = os.path.join(ROOT, ".github", "workflows", name)
        if not os.path.isfile(path):
            failures.append(f"{name}: workflow missing")
            continue
        data = yaml.safe_load(read(path))
        paths = workflow_on_paths(data, name)
        for want in required:
            if want not in paths:
                failures.append(f"{name}: on.push.paths is missing {want!r}")
    for line in failures:
        print(f"FAIL {line}")
    print(f"trigger coverage: {len(failures)} problem(s)")
    return 1 if failures else 0


def check_version() -> int:
    failures: list[str] = []

    gradle = read(os.path.join(ROOT, "app", "build.gradle.kts"))
    match = re.search(
        r'val computedVersionName = if \(ciRunNumber != null\) "([0-9]+\.[0-9]+\.[0-9]+)',
        gradle,
    )
    if not match:
        failures.append("app/build.gradle.kts: computedVersionName base not found")
        gradle_base = ""
    else:
        gradle_base = match.group(1)

    changelog = read(os.path.join(ROOT, "CHANGELOG.md"))
    changelog_top = ""
    for line in changelog.splitlines():
        found = re.match(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]", line)
        if found:
            changelog_top = found.group(1)
            break
    if not changelog_top:
        failures.append("CHANGELOG.md: no released version section found")
    if gradle_base and changelog_top and gradle_base != changelog_top:
        failures.append(
            f"version drift: build.gradle.kts={gradle_base} CHANGELOG.md={changelog_top}"
        )

    # android-apk.yml keeps a hardcoded fallback for the meta step; it must equal the
    # gradle base or a pinned release silently ships the wrong name (the BUG the meta
    # step's own comment describes).
    apk = read(os.path.join(ROOT, ".github", "workflows", "android-apk.yml"))
    fallback = re.search(r'VN_BASE="\$\(sed[^"]*"\); if \[ -z "\$VN_BASE" \]; then VN_BASE="([0-9.]+)"', apk)
    if not fallback:
        fallback = re.search(r'then VN_BASE="([0-9]+\.[0-9]+\.[0-9]+)"', apk)
    if not fallback:
        failures.append("android-apk.yml: VN_BASE fallback literal not found")
    elif gradle_base and fallback.group(1) != gradle_base:
        failures.append(
            f"android-apk VN_BASE fallback={fallback.group(1)} != gradle base={gradle_base}"
        )

    for line in failures:
        print(f"FAIL {line}")
    print(
        "version consistency: gradle=%s changelog=%s, %d problem(s)"
        % (gradle_base or "?", changelog_top or "?", len(failures))
    )
    return 1 if failures else 0


def check_refs() -> int:
    failures: list[str] = []
    seen = set()
    pattern = re.compile(r"scripts/([\w.\-]+\.(?:sh|py|mjs))")
    for path in WORKFLOWS:
        rel = os.path.relpath(path, ROOT)
        for name in pattern.findall(read(path)):
            key = (rel, name)
            if key in seen:
                continue
            seen.add(key)
            target = os.path.join(ROOT, "scripts", name)
            if not os.path.isfile(target):
                failures.append(f"{rel}: references scripts/{name} which does not exist")
    for line in failures:
        print(f"FAIL {line}")
    print(f"script references: {len(seen)} checked, {len(failures)} problem(s)")
    return 1 if failures else 0


def check_cache_report() -> int:
    """Advisory: is arena-native-cache fresh relative to this checkout? Never fails."""
    if not shutil_which("gh"):
        print("SKIP cache-report: gh not available")
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.run(
            ["gh", "release", "download", "arena-native-cache",
             "-p", "native-manifest.json", "-D", tmp, "--clobber"],
            cwd=ROOT, capture_output=True, text=True,
            env={**os.environ, "GH_TOKEN": os.environ.get("GH_TOKEN", os.environ.get("GH_TOKEN", ""))},
        )
        manifest_path = os.path.join(tmp, "native-manifest.json")
        if proc.returncode != 0 or not os.path.isfile(manifest_path):
            print("SKIP cache-report: could not download arena-native-cache manifest")
            return 2
        try:
            with open(manifest_path, encoding="utf-8") as handle:
                manifest = json.load(handle)
        except ValueError:
            print("SKIP cache-report: manifest unreadable")
            return 2
        stale = []
        for field in ("rust", "geph5", "shroudly"):
            current = subprocess.run(
                [sys.executable, os.path.join(ROOT, "scripts", "native-src-hash.py"),
                 "--field", field],
                cwd=ROOT, capture_output=True, text=True, check=True,
            ).stdout.strip()
            cached = str(manifest.get(f"{field}_src_hash", "") or "")
            if cached != current:
                stale.append(f"{field}(cache={cached or 'none'} source={current})")
        if stale:
            print(f"NOTICE arena-native-cache is stale for: {' '.join(stale)}")
            print("       android-apk.yml refreshes it on its next run; consumers rebuild meanwhile.")
        else:
            print("OK arena-native-cache matches this checkout (rust/geph5/shroudly)")
        return 0


# ---------------------------------------------------------------------------
# Hardening gates (deep-review pass): least-privilege permissions, bounded
# jobs, pinned action refs, and no ${{ }} interpolation of externally
# controlled contexts into run: blocks (GitHub substitutes before the shell
# parses, so a quote in an input would otherwise become code).


def _parsed_workflows():
    import yaml  # deferred: the workflow pip-installs it first

    for path in WORKFLOWS:
        rel = os.path.relpath(path, ROOT)
        try:
            data = yaml.safe_load(read(path))
        except Exception:  # noqa: BLE001 - the yaml gate reports parse errors
            continue
        if isinstance(data, dict):
            yield rel, data


def check_permissions() -> int:
    failures = []
    for rel, data in _parsed_workflows():
        if "permissions" not in data:
            failures.append(
                f"{rel}: no top-level `permissions:` block — the default "
                "GITHUB_TOKEN permissions apply instead of least privilege"
            )
    for line in failures:
        print(f"FAIL {line}")
    print(f"{len(WORKFLOWS)} workflow file(s), {len(failures)} problem(s)")
    return 1 if failures else 0


def check_timeouts() -> int:
    # Reusable-workflow caller jobs cannot set timeout-minutes. Validate every
    # reachable local callee instead, and fail closed on cycles or unknown refs.
    workflows = dict(_parsed_workflows())
    failures = []
    visited = set()

    def visit(rel: str, stack: tuple[str, ...]) -> None:
        if rel in stack:
            failures.append(f"{rel}: recursive reusable workflow call")
            return
        if rel in visited:
            return
        data = workflows.get(rel)
        if data is None:
            failures.append(f"{rel}: reusable workflow unavailable for timeout verification")
            return
        visited.add(rel)
        jobs = data.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            failures.append(f"{rel}: no jobs to verify")
            return
        for name, job in jobs.items():
            if not isinstance(job, dict):
                failures.append(f"{rel}: job '{name}' is not a mapping")
            elif "uses" in job:
                if "timeout-minutes" in job:
                    failures.append(f"{rel}: reusable workflow caller '{name}' cannot set timeout-minutes")
                target = job["uses"]
                if not isinstance(target, str) or not target.startswith("./.github/workflows/"):
                    failures.append(f"{rel}: job '{name}' has an unverifiable reusable workflow ref: {target}")
                    continue
                target = os.path.normpath(target[2:])
                if not target.startswith(".github/workflows/"):
                    failures.append(f"{rel}: job '{name}' references a workflow outside the workflow directory")
                    continue
                visit(target, (*stack, rel))
            elif "timeout-minutes" not in job:
                failures.append(f"{rel}: job '{name}' has no timeout-minutes")

    for rel in workflows:
        visit(rel, ())
    for line in failures:
        print(f"FAIL {line}")
    print(f"timeout check: {len(failures)} problem(s)")
    return 1 if failures else 0


# The ref of dtolnay/rust-toolchain IS the toolchain channel (stable/beta/
# nightly/1.x) — pinning it to a SHA would break toolchain selection, so this
# one action is allowed to stay branch-pinned by design.
_PINNED_EXCEPTIONS = ("dtolnay/rust-toolchain@",)


def check_pinning() -> int:
    failures = []
    uses_pattern = re.compile(r"uses:\s*([^\s#]+)")
    ref_pattern = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(.+)$")
    for path in WORKFLOWS:
        rel = os.path.relpath(path, ROOT)
        for raw in uses_pattern.findall(read(path)):
            if raw.startswith("./") or raw.startswith(".github/"):
                continue  # local reusable workflow — not an external ref
            match = ref_pattern.match(raw)
            if not match:
                failures.append(f"{rel}: unparsable uses: ref {raw!r}")
                continue
            ref = match.group(1)
            if any(raw.startswith(exc) for exc in _PINNED_EXCEPTIONS):
                continue
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                failures.append(
                    f"{rel}: uses: {raw} is not pinned to a 40-char commit SHA "
                    "(tag/branch refs move under us; Dependabot maintains SHA pins)"
                )
    for line in failures:
        print(f"FAIL {line}")
    print(f"uses-pin check: {len(failures)} problem(s)")
    return 1 if failures else 0


# Contexts whose values are controlled from outside the workflow (dispatch
# inputs, ref/branch names, webhook event payloads) must never be spliced
# into a run: block: GitHub expands ${{ }} before bash parses the script.
_UNSAFE_RUN_CTX = re.compile(
    r"\$\{\{\s*(?:inputs\.|github\.ref_name|github\.head_ref|github\.event\.)"
)


def check_runctx() -> int:
    import yaml  # deferred: the workflow pip-installs it first

    failures = []
    for path in WORKFLOWS:
        rel = os.path.relpath(path, ROOT)
        try:
            data = yaml.safe_load(read(path))
        except Exception:  # noqa: BLE001 - the yaml gate reports parse errors
            continue
        if not isinstance(data, dict):
            continue
        for name, job in (data.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                run = step.get("run")
                if not isinstance(run, str):
                    continue
                for match in _UNSAFE_RUN_CTX.finditer(run):
                    failures.append(
                        f"{rel}: job '{name}' step "
                        f"{str(step.get('name', '?'))[:40]!r} splices "
                        f"{match.group(0)} into run: — pass it through env: "
                        "instead"
                    )
    for line in failures:
        print(f"FAIL {line}")
    print(f"run-context check: {len(failures)} problem(s)")
    return 1 if failures else 0


def shutil_which(name: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in (
        "yaml",
        "recipe",
        "paths",
        "version",
        "refs",
        "permissions",
        "timeouts",
        "pinning",
        "runctx",
        "cache-report",
    ):
        sub.add_parser(name)
    args = parser.parse_args(argv)
    return {
        "yaml": check_yaml,
        "recipe": check_recipe,
        "paths": check_paths,
        "version": check_version,
        "refs": check_refs,
        "permissions": check_permissions,
        "timeouts": check_timeouts,
        "pinning": check_pinning,
        "runctx": check_runctx,
        "cache-report": check_cache_report,
    }[args.command]()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
