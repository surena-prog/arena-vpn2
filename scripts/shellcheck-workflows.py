#!/usr/bin/env python3
"""Shellcheck every `run:` block in .github/workflows/*.yml.

GitHub `${{ ... }}` expressions are not shell syntax, so they are scrubbed
to a neutral `$GH_VAL` reference before linting (otherwise shellcheck drowns
in SC2296/SC2050 false positives). Everything else — quoting, globbing,
pipefail, unquoted expansions — is checked for real at `warning` severity.

Bootstrap: uses `shellcheck` from PATH, else `shellcheck-py` from PyPI.
Exit codes: 0 = all blocks clean, 1 = real findings, 2 = no shellcheck.
"""
from __future__ import annotations

import glob
import pathlib
import re
import shutil
import subprocess
import sys

GH_EXPR = re.compile(r"\$\{\{[^}]*\}\}")
# shellcheck codes that are artifacts of the scrubbing itself:
#   SC2154 — "$GH_VAL" referenced but not assigned (it is a GH expression)
IGNORED = ("SC2154",)


def find_shellcheck() -> list[str] | None:
    exe = shutil.which("shellcheck")
    if exe:
        return [exe]
    try:
        import shellcheck  # type: ignore  # shellcheck-py package

        return [sys.executable, "-m", "shellcheck"]
    except Exception:
        pass
    # Last resort: pip install into the current environment (CI has network).
    r = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "shellcheck-py"],
        capture_output=True,
        text=True,
    )
    if r.returncode == 0 and shutil.which("shellcheck"):
        return [shutil.which("shellcheck")]  # type: ignore[list-item]
    return None


def main() -> int:
    sc = find_shellcheck()
    if not sc:
        print("shellcheck unavailable (not in PATH and shellcheck-py install failed)")
        return 2

    workflows = sorted(glob.glob(".github/workflows/*.yml"))
    if not workflows:
        print("no workflows found")
        return 2

    total = failed = 0
    for wf_path in workflows:
        try:
            import yaml  # PyYAML

            wf = yaml.safe_load(pathlib.Path(wf_path).read_text())
        except Exception as exc:  # parse errors are the YAML gate's job
            print(f"skip {wf_path}: {exc}")
            continue
        for job_name, job in (wf.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                run = step.get("run")
                if not run:
                    continue
                total += 1
                counter = {"n": 0}

                def _unique(_m: re.Match[str]) -> str:
                    counter["n"] += 1
                    return f"$GH_VAL_{counter['n']}"

                scrubbed = GH_EXPR.sub(_unique, run)
                tmp = pathlib.Path(f"/tmp/scw_{abs(hash((wf_path, job_name, step.get('name'))))}.sh")
                tmp.write_text(scrubbed)
                cmd = sc + [
                    "-s", "bash",
                    "-S", "warning",
                    "-e", ",".join(IGNORED),
                    str(tmp),
                ]
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode != 0:
                    failed += 1
                    print(f"FAIL {wf_path} :: {step.get('name')}")
                    print(res.stdout.rstrip())
    print(f"{total - failed}/{total} workflow run blocks shellcheck-clean")
    if failed:
        return 1
    if total == 0:
        print("no run blocks found — gate misconfigured")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
