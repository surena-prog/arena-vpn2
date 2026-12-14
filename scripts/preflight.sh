#!/usr/bin/env bash
# Fast local verification gate: C11 test suites, -Werror/-fanalyzer across optimization levels,
# the cross-layer contract checks (Kotlin <-> Rust <-> C: JNI symbols, CLI flags, session-scoped
# environment variables, locale parity), Kotlin syntax/import gates (tree-sitter + stdlib, no
# JVM), the build.gradle.kts canonical Kotlin inventory, and signing-material hygiene.
#
# Every gate runs even when an earlier one fails, and the failures are reported together at the
# end. This used to be a plain `set -e` script, which meant the first failing gate silently
# swallowed every gate after it: the contract check went red on a warning that only means "this
# is a fresh checkout", and the -fanalyzer sweep and the inventory check never ran again
# (BUG-2026-257). A gate that hides other gates is worse than the failure it reports.
set -uo pipefail

FAILED=()
PASSED=()

run_gate() {
  local name="$1"; shift
  printf '\n=== %s ===\n' "$name"
  if "$@"; then
    PASSED+=("$name")
  else
    FAILED+=("$name")
    printf '!!! gate failed: %s\n' "$name" >&2
  fi
}

# These helper scripts are tracked without executable mode (100644). Invoke them
# through bash so the documented `bash scripts/preflight.sh` entry point works
# identically on fresh clones and filesystems that preserve Git's mode bits.
run_gate "Shroudly C11 test suites" bash scripts/test-shroudly-c.sh

# Executes the shipped JNI bridge against a fake JNIEnv. The C suite above tests
# what the bridge calls; this tests the bridge, which is where the "an unknown
# preset must be refused, not clamped to preset 0" guard lives.
run_gate "Shroudly JNI bridge" bash scripts/test-shroudly-jni.sh

# Sub-second, no toolchain needed. A flag the host emits but the core does not parse, or a JNI
# method with no export, fails here instead of on a device.
run_gate "Cross-layer contracts" python3 scripts/verify-contracts.py --strict

run_gate "C11 -fanalyzer sweep" bash -c '
  for opt in -O0 -O1 -O2 -Os; do
    echo "  -- $opt"
    gcc -std=c11 "$opt" -fanalyzer -Wall -Wextra -Werror -Icore/shroudly/src \
      -fsyntax-only core/shroudly/src/*.c || exit 1
  done
'

# Syntax, not semantics: proves every .kt file parses with tree-sitter-kotlin. The other
# Kotlin gates are regex-based and stay green on code no compiler would accept (a missing
# brace, a truncated string). Needs `npm install --no-save web-tree-sitter
# @tree-sitter-grammars/tree-sitter-kotlin`; skipped loudly when node_modules is absent so a
# bare checkout still runs every other gate.
if [ -d node_modules ] || [ -d /tmp/ktsyn/node_modules ]; then
  run_gate "Kotlin syntax (tree-sitter)" node scripts/check-kotlin-syntax.mjs
else
  printf '\n=== Kotlin syntax (tree-sitter) ===\nskipped: run `npm install --no-save web-tree-sitter @tree-sitter-grammars/tree-sitter-kotlin` first\n'
fi

# Renames/deletions a compiler would catch instantly: every `import com.arena.vpn...` must
# resolve to a declaration that still exists in the tree. Pure stdlib, always runs.
run_gate "Kotlin import resolution" python3 scripts/check-kotlin-imports.py

# The package graph must stay acyclic and point down the declared layer order
# (model <- util/i18n <- core <- data/diagnostics <- shroudly <- vless/geph <-
# service <- ui <- widget <- root). Catches upward edges and same-rank cycles
# the rank table alone cannot express. Pure stdlib, always runs.
run_gate "Kotlin package layering" python3 scripts/check-kotlin-layering.py

# One implementation, not two. This used to re-derive the inventory check in a heredoc, which
# meant the gate in app/build.gradle.kts, this script, and the repair tool could disagree about
# what "the tree" is. scripts/sync-kotlin-inventory.py is now the only definition, and it is the
# same file the Gradle failure message tells you to run.
run_gate "Canonical Kotlin inventory" python3 scripts/sync-kotlin-inventory.py --check

# A keystore/private key in Git is not a configuration convenience; it can authorize a malicious
# APK update. Keep this check in the same local gate used before release changes.
run_gate "Signing-material hygiene" python3 scripts/check-signing-hygiene.py

run_gate "Network regression cleanup" python3 scripts/test-network-regression-cleanup.py
run_gate "Network regression probes" python3 scripts/test-network-regression-checks.py
run_gate "Shroudly studio simulation" node shroudly-studio/test.cjs

printf '\n================ preflight summary ================\n'
printf 'passed: %d\n' "${#PASSED[@]}"
for g in "${PASSED[@]}"; do printf '  ok   %s\n' "$g"; done
if [ "${#FAILED[@]}" -eq 0 ]; then
  printf 'failed: 0\n\npreflight: GREEN\n'
  exit 0
fi
printf 'failed: %d\n' "${#FAILED[@]}"
for g in "${FAILED[@]}"; do printf '  FAIL %s\n' "$g"; done
printf '\npreflight: RED (%d gate(s) failed)\n' "${#FAILED[@]}"
exit 1
