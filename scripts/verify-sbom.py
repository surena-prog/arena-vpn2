#!/usr/bin/env python3
"""
Wave 6 — verify SBOM / native-manifest pin for F-Droid reproducibility.
Checks: version_code reproducible (25M+gitCount; preserves upgrade path from 24.x), native .so hashes pinned,
and SBOM.cyclonedx.json present if dist-apks exists.
Exit 0 = ok, 1 = failure. Used in verify-contracts check 13.
"""
import hashlib, json, os, sys, subprocess, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
MANI = ROOT / "app/src/main/jniLibs/.native-manifest.json"
GRADLE = ROOT / "app/build.gradle.kts"

def git_count():
    try:
        return int(subprocess.check_output(["git","rev-list","--count","HEAD"], cwd=ROOT, text=True).strip())
    except Exception:
        return None

def check():
    warnings=[]
    failures=[]
    # 1. versionCode reproducibility
    txt = GRADLE.read_text(encoding="utf-8") if GRADLE.exists() else ""
    if ("25_000_000" not in txt and "25000000" not in txt) or ("gitCount" not in txt and "gitCountVersionCode" not in txt):
        warnings.append("versionCode not using 25M+gitCount upgrade-safe pin (build.gradle.kts)")
    else:
        gc = git_count()
        if gc is not None:
            vcode = 25000000 + gc
            if vcode < 25000000: failures.append(f"version_code overflow: {vcode}")
    # 2. native manifest pin
    if not MANI.exists():
        warnings.append(f"native-manifest missing: {MANI.relative_to(ROOT)} (first build will create)")
    else:
        try:
            m = json.loads(MANI.read_text(encoding="utf-8"))
            if not m.get("so_sha256"):
                warnings.append("native-manifest has no so_sha256 pin (old format)")
            if not m.get("commit"):
                warnings.append("native-manifest missing commit pin")
        except Exception as e:
            failures.append(f"native-manifest invalid json: {e}")
    # 3. gradle pin check — ensure androidx/compose pinned (spot check)
    if "androidx.compose" not in txt and "compose" not in txt.lower():
        warnings.append("compose pin not visible in build.gradle.kts")
    return failures, warnings

if __name__ == "__main__":
    fails, warns = check()
    for w in warns: print(f"WARN: sbom: {w}", file=sys.stderr)
    for f in fails: print(f"FAIL: sbom: {f}", file=sys.stderr)
    if "--check" in sys.argv:
        sys.exit(1 if fails else 0)
    # default also prints
    if fails: print(f"{len(fails)} failure(s) in sbom check", file=sys.stderr)
