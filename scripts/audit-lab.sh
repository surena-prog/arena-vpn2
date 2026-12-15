#!/usr/bin/env bash
# Arena quality laboratory — one entry point that runs every static gate,
# consistency check, and documentation check the repository owns, locally and in
# .github/workflows/audit-lab.yml.
#
# Scope: everything that can be verified WITHOUT an emulator or a device. The
# emulator gates (network-regression, smoke) and the build/test gates (android-apk,
# quick-check, contracts, shroudly, native-core, rust-core) remain their own
# workflows; this lab catches the class of bug between them: a script renamed
# without updating a workflow, a hash recipe duplicated until the two copies drift,
# a version bumped in gradle but not in the CHANGELOG, a trigger path that stopped
# covering the file whose change breaks the job.
#
# Every gate runs even when an earlier one fails (BUG-2026-257 pattern: a gate that
# hides other gates is worse than the failure it reports). Exit 1 iff a gate failed;
# advisory checks that cannot run in this environment are reported as SKIP.
set -uo pipefail

export PATH="${HOME}/.local/bin:${PATH}"

FAILED=()
PASSED=()
SKIPPED=()

run_gate() {
  local name="$1"; shift
  printf '\n=== %s ===\n' "$name"
  if "$@"; then
    PASSED+=("$name")
  else
    local rc=$?
    if [ "$rc" -eq 2 ]; then
      SKIPPED+=("$name")
    else
      FAILED+=("$name")
      printf '!!! lab gate failed: %s (exit %d)\n' "$name" "$rc" >&2
    fi
  fi
}

gate_bash_n() {
  local bad=0 f
  while IFS= read -r f; do
    if ! bash -n "$f"; then
      echo "FAIL bash -n: $f"
      bad=1
    fi
  done < <(git ls-files '*.sh')
  return "$bad"
}

gate_shellcheck() {
  git ls-files '*.sh' | xargs shellcheck -S warning
}

gate_pycompile() {
  git ls-files '*.py' | xargs python3 -m py_compile
}

gate_conflict_markers() {
  # `=======` alone is excluded: markdown separators legitimately use it.
  if git grep -n -E '^(<<<<<<< |>>>>>>> )' -- . ':!docs/archive' ':!docs/historical'; then
    echo "FAIL: conflict markers left in the tree"
    return 1
  fi
  echo "no conflict markers"
  return 0
}

# 1. The nine local gates (C11, JNI bridge, contracts, analyzer, Kotlin syntax,
#    imports, layering, inventory, signing hygiene).
run_gate "Preflight (9 gates)" bash scripts/preflight.sh

# 2. Every `run:` block in every workflow, shellchecked after GitHub expressions
#    are scrubbed (fail-closed twin of the contracts-workflow step).
run_gate "Workflow run-blocks shellcheck" python3 scripts/shellcheck-workflows.py

# 3-5. Tracked script hygiene.
run_gate "bash -n syntax (all tracked .sh)" gate_bash_n
run_gate "shellcheck warning-level (all tracked .sh)" gate_shellcheck
run_gate "Python byte-compile (all tracked .py)" gate_pycompile

# 6. Every workflow file parses and declares jobs.
run_gate "Workflow YAML parse" python3 scripts/audit-lab.py yaml

# 7. Native source-hash recipes live in exactly one place (native-src-hash.py).
run_gate "Native hash recipe single-source" python3 scripts/audit-lab.py recipe

# 8. Trigger paths still cover the files whose change breaks the job.
run_gate "Workflow trigger coverage" python3 scripts/audit-lab.py paths

# 9. CHANGELOG.md, build.gradle.kts and android-apk.yml agree on the version.
run_gate "Version consistency (CHANGELOG ↔ gradle ↔ android-apk)" python3 scripts/audit-lab.py version

# 10. Every scripts/<file> referenced by a workflow exists.
run_gate "Workflow script references exist" python3 scripts/audit-lab.py refs

# 11. No merge/conflict markers survived into tracked files.
run_gate "No conflict markers" gate_conflict_markers

# 12. Least privilege: every workflow declares top-level permissions.
run_gate "Workflow permissions declared" python3 scripts/audit-lab.py permissions

# 13. Reusable workflow callers are validated through their bounded local callees.
run_gate "Timeout validation unit tests" python3 scripts/test_audit_timeouts.py
run_gate "Job timeout-minutes set" python3 scripts/audit-lab.py timeouts

# 14. External actions pinned to commit SHAs (Dependabot maintains the pins).
run_gate "Action refs pinned to SHAs" python3 scripts/audit-lab.py pinning

# 15. No inputs/ref/event context spliced into run: blocks (env: indirection).
run_gate "run-block context hygiene" python3 scripts/audit-lab.py runctx

# 16. Advisory: is arena-native-cache fresh vs this checkout? Exit 2 = SKIP.
run_gate "Native cache freshness report (advisory)" python3 scripts/audit-lab.py cache-report

printf '\n================ audit lab summary ================\n'
printf 'passed: %d\n' "${#PASSED[@]}"
for gate in "${PASSED[@]}"; do printf '  ok   %s\n' "$gate"; done
if [ "${#SKIPPED[@]}" -gt 0 ]; then
  printf 'skipped: %d\n' "${#SKIPPED[@]}"
  for gate in "${SKIPPED[@]}"; do printf '  skip %s\n' "$gate"; done
fi
if [ "${#FAILED[@]}" -gt 0 ]; then
  printf 'failed: %d\n' "${#FAILED[@]}"
  for gate in "${FAILED[@]}"; do printf '  FAIL %s\n' "$gate"; done
  printf '\naudit lab: RED (%d gate(s) failed)\n' "${#FAILED[@]}"
  exit 1
fi
printf '\naudit lab: GREEN\n'
