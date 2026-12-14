#!/usr/bin/env python3
"""Cross-layer contract checks for Arena.

Arena is four languages in one APK: Kotlin (the host), Rust (`core/aether` +
`rust/arena-jni`), C11 (`core/shroudly`) and a Kotlin VLESS engine that speaks to
a remote server directly. Each boundary between them is an untyped string
contract, and a broken one fails quietly or fails late:

* a Kotlin `external fun` with no matching `Java_...` export compiles fine and
  throws `UnsatisfiedLinkError` on the device;
* a CLI flag the host emits but the core does not parse aborts the session with
  `unknown option`, before any tunnel exists;
* an `AETHER_*` variable the core reads but `reset_session_env` does not clear
  leaks the previous session's value into the next one (the FFI host runs many
  sessions in one process);
* a control the UI advertises whose flag nothing accepts (or nothing forwards)
  is a dead setting;
* a missing `values-fa` string or a `%s` mismatch shows up as English text or a
  crash only in the Persian build.

Every one of those has happened in this repository. This script checks them
mechanically, from the sources, with no build step, no Android SDK and no
network, so CI can fail on the regression instead of a field report.

Usage:
    scripts/verify-contracts.py                # human report, exit 1 on failure
    scripts/verify-contracts.py --json         # machine-readable
    scripts/verify-contracts.py --only cli,env # subset of checks
    scripts/verify-contracts.py --verbose      # also print the "ok" lines

Checks (each also selectable by name):
    jni       Kotlin `external fun` <-> native `Java_*` exports (C and Rust)
    cli       CLI flags the Kotlin host emits <-> flags `core/aether` parses
    ui        CLI flags the UI advertises <-> something that actually accepts them
    env       `AETHER_*` variables read/written <-> `SESSION_CLI_ENV_VARS`
    strings   `values` / `values-fa` string key and placeholder parity
    presets   every Kotlin Shroudly preset parses with the C11 DSL grammar
    shroudly  Shroudly CLI flags the host sends vs the flags its C11 parser reads
    settings  every persisted profile/settings field is read by some consumer
    startargs the JNI → job argv handoff vs run_with()'s settings::fresh()
    android   manifest components, exported flags and foreground-service types vs the code
    docs      relative links in README/docs/roadmap resolve
    assets    the three hand-maintained Shroudly lists vs their parsers and caps

Exit status: 0 when every selected check passes, 1 otherwise, 2 on bad usage.
"""

from __future__ import annotations

import argparse
import glob
import ipaddress
import json
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

KOTLIN_MAIN = os.path.join(ROOT, "app", "src", "main", "java")
KOTLIN_TEST = os.path.join(ROOT, "app", "src", "test", "java")
AETHER_CLI = os.path.join(ROOT, "core", "aether", "src", "cli.rs")
AETHER_SRC = os.path.join(ROOT, "core", "aether", "src")
JNI_RUST = os.path.join(ROOT, "rust", "arena-jni", "src", "lib.rs")
SHROUDLY_JNI = os.path.join(ROOT, "core", "shroudly", "jni", "shroudly_jni.c")
SHROUDLY_MAIN = os.path.join(ROOT, "core", "shroudly", "src", "main.c")
MANIFEST = os.path.join(ROOT, "app", "src", "main", "AndroidManifest.xml")
APP_SRC = os.path.join(ROOT, "app", "src", "main", "java", "com", "arena", "vpn")
SETTINGS_ALLOWLIST = os.path.join(ROOT, "scripts", "settings-allowlist.txt")
# Every flag `core/aether` parses that the host never sends: one line per flag,
# grouped by why. A new core flag has to be classified here (or wired to the host)
# before the `cli` check passes again, which is the point of the file.
AETHER_CORE_ONLY = os.path.join(ROOT, "scripts", "aether-core-only-flags.txt")
SHROUDLY_HOST = os.path.join(KOTLIN_MAIN, "com", "arena", "vpn", "shroudly")
SHROUDLY_SRC = os.path.join(ROOT, "core", "shroudly", "src")
VALUES = os.path.join(ROOT, "app", "src", "main", "res", "values", "strings.xml")
VALUES_FA = os.path.join(ROOT, "app", "src", "main", "res", "values-fa", "strings.xml")

# `core/aether` runs one process for many sessions: `reset_session_env` clears the
# CLI-mapped variables between them. These are written by the JNI host itself on
# every start (`sync_aether_runtime_env_locked`, which runs *after* the reset), so
# they are deliberately not in the list.
JNI_MANAGED_ENV = {
    "AETHER_NETSTACK_TCP_BUF",
    "AETHER_NETSTACK_UDP_BUF",
    "AETHER_BLOCK_QUIC_UDP",
    # Accepted by the JNI host through its own route (not the CLI array); the core
    # also reads them straight from the environment, e.g. for lab experiments.
    "AETHER_QUIC_FAKE_INITIAL",
    "AETHER_QUIC_MIGRATE_SECS",
    "AETHER_QUIC_REORDER",
}
# `AETHER_ROUTE_SNIFF_MS` is written by the JNI HD-stream boost *and* by `--route-sniff-ms`.
# It belongs in the reset list (a flag may set it), and the host re-applies its own
# value after the reset, so the ordering is what makes both work; `cli.rs` has a test
# for the reset half and `arena-jni` sets it inside the same `env_guard` critical
# section as the reset.

# Flags a Kotlin layer emits that `core/aether` deliberately does not parse,
# because another process owns them. Keyed by the owner so a regression names it.
FLAG_OWNERS = {
    "geph5-relay": ("--geph", "--geph-bin", "--geph-bind", "--geph-dir", "--geph-direct-exit",
                    "--geph-force-tcp", "--geph-only", "--geph-region", "--geph-reverse"),
    "shroudly": ("--strategy", "--detour", "--detour-socks", "--fake-sni", "--fake-tls-hex",
                 "--fake-ttl", "--fake-net", "--doh", "--doh-port", "--socks5-listen",
                 "--http-listen", "--block-ip", "--adblock", "--drop-quic", "--smart-quic",
                 "--udp-desync", "--udp-fake-ttl", "--udp-fake-repeats", "--only-mode", "--only",
                 "--allow", "--block", "--direct", "--detour-auth", "--detour-file",
                 "--no-detour-blackhole", "--min-ttl", "--net-scope", "--watch-stdin",
                 "--dns-strict", "--override-dns", "--bypass-ir", "--wifi-modem-guard",
                 "--persistent-udp-v2", "--ipv4-only", "--ipv6", "--rotate-account",
                 "--prewarm-account"),
    "vless-engine": ("--ws-obfs", "--warm-pool", "--staggered-race", "--clean-endpoint",
                     "--cloud-pool", "--aether-hop", "--mode", "--server", "--port", "--path",
                     "--sni", "--profile", "--region", "--country-hint", "--upstream-socks5",
                     "--state-dir", "--auth-file", "--listen", "--direct-exit", "--lock-peer",
                     "--no-fragment"),
    "jni-host": ("--arena-hd-stream",),
}
OWNER_OF = {flag: owner for owner, flags in FLAG_OWNERS.items() for flag in flags}


# ──────────────────────────────────────────────────────────────────────────────
# source scanning helpers
# ──────────────────────────────────────────────────────────────────────────────

def read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def walk(root: str, suffix: str) -> List[str]:
    out: List[str] = []
    for base, _dirs, files in os.walk(root):
        for name in sorted(files):
            if name.endswith(suffix):
                out.append(os.path.join(base, name))
    return sorted(out)


_STRINGS_ONLY = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_comments(text: str) -> str:
    """Removes // and /* */ comments, keeping string literals and offsets stable."""
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            end = n if j < 0 else j + 2
            # Keep the newlines the block spanned. Dropping them kept the text
            # valid to parse but moved every offset after the comment, so a
            # failure pointed at the wrong line (`--no-detour-blackhole` was
            # reported 54 lines early, inside an unrelated function).
            out.append("\n" * text.count("\n", i, end))
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def string_literals(text: str) -> List[str]:
    return [match[1:-1] for match in _STRINGS_ONLY.findall(text)]


def flags_in(text: str) -> Set[str]:
    """Every `--flag` token that appears inside a string literal."""
    found: Set[str] = set()
    for literal in string_literals(strip_comments(text)):
        found.update(re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", literal))
    return found


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def split_top_level(spec: str) -> List[str]:
    """Splits a Shroudly DSL spec on the commas that separate operations.

    `fake(sni_end,ttl=5)` and `multioob(75,75,2)` carry commas *inside* their
    parentheses, so a plain `str.split(",")` invents four operations out of two
    and reports verbs the grammar never had.
    """
    out: List[str] = []
    depth = 0
    current: List[str] = []
    for ch in spec:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        out.append(tail)
    return out


# ──────────────────────────────────────────────────────────────────────────────
# results
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    check: str
    level: str           # fail | warn
    message: str
    where: str = ""

    def render(self) -> str:
        loc = f"  ({self.where})" if self.where else ""
        return f"  {self.level.upper():4s} {self.message}{loc}"


@dataclass
class CheckResult:
    name: str
    title: str
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def fail(self, message: str, where: str = "") -> None:
        self.findings.append(Finding(self.name, "fail", message, where))

    def warn(self, message: str, where: str = "") -> None:
        self.findings.append(Finding(self.name, "warn", message, where))

    @property
    def failures(self) -> List[Finding]:
        return [f for f in self.findings if f.level == "fail"]

    @property
    def warnings(self) -> List[Finding]:
        return [f for f in self.findings if f.level == "warn"]


# ──────────────────────────────────────────────────────────────────────────────
# 1. JNI: Kotlin `external fun` vs native `Java_*` exports
# ──────────────────────────────────────────────────────────────────────────────

_DECL = re.compile(r"\b(class|object|interface)\s+([A-Za-z_]\w*)")
_EXTERNAL = re.compile(r"\bexternal\s+fun\s+([A-Za-z_]\w*)")


def kotlin_externals() -> List[Tuple[str, str, str]]:
    """(fully qualified class, method, file:line) for every `external fun`."""
    out: List[Tuple[str, str, str]] = []
    for path in walk(KOTLIN_MAIN, ".kt"):
        text = strip_comments(read(path))
        package_match = re.search(r"^\s*package\s+([\w.]+)", text, re.M)
        package = package_match.group(1) if package_match else ""
        stack: List[Tuple[str, int]] = []   # (class name, depth at declaration)
        depth = 0
        pos = 0
        for token in re.finditer(r"[{}]|\b(class|object|interface)\s+([A-Za-z_]\w*)|"
                                 r"\bexternal\s+fun\s+([A-Za-z_]\w*)", text):
            lexeme = token.group(0)
            if lexeme == "{":
                depth += 1
                continue
            if lexeme == "}":
                depth -= 1
                while stack and depth < stack[-1][1]:
                    stack.pop()
                continue
            if token.group(1):
                stack.append((token.group(2), depth + 1))
                continue
            method = token.group(3)
            if method:
                owner = ".".join(name for name, _ in stack)
                fqn = f"{package}.{owner}.{method}" if owner else f"{package}.{method}"
                out.append((fqn, method, f"{os.path.relpath(path, ROOT)}:{line_of(text, token.start())}"))
        del pos
    return out


def native_symbols() -> Set[str]:
    found: Set[str] = set()
    sources = [SHROUDLY_JNI, JNI_RUST]
    for candidate in (os.path.join(ROOT, "rust"),):
        for path in walk(candidate, ".rs"):
            sources.append(path)
    for path in sources:
        if os.path.exists(path):
            found.update(re.findall(r"Java_([A-Za-z0-9_]+)", read(path)))
    return found


def check_jni() -> CheckResult:
    result = CheckResult("jni", "Kotlin external functions vs native exports")
    exports = native_symbols()
    externals = kotlin_externals()
    if not externals:
        result.fail("no `external fun` found: the Kotlin scan is broken, not the bridge")
        return result

    third_party = {"hev.htproxy."}
    for fqn, _method, where in externals:
        if any(fqn.startswith(prefix) for prefix in third_party):
            continue
        # JNI name mangling: `_` -> `_1`, `.` -> `_`.
        symbol = fqn.replace("_", "_1").replace(".", "_")
        if symbol in exports:
            continue
        if symbol.replace("_1", "_") in exports:   # tolerated unmangled spelling
            result.warn(f"{fqn}: exported without JNI `_` escaping; works, but only by luck", where)
            continue
        result.fail(f"{fqn} has no matching `Java_{symbol}` export", where)
    result.notes.append(f"{len(externals)} external declarations, {len(exports)} native symbols")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 2. CLI: what the host emits vs what `core/aether` parses
# ──────────────────────────────────────────────────────────────────────────────

def aether_cli_flags() -> Set[str]:
    text = strip_comments(read(AETHER_CLI))
    start = text.find("fn parse_args")
    end = text.find("pub const SESSION_CLI_ENV_VARS")
    region = text[start:end] if start >= 0 and end > start else text
    return set(re.findall(r'"(--?[a-z0-9][a-z0-9-]*)"', region))


def aether_cli_arity() -> Dict[str, int]:
    """Values each `parse_args` arm consumes: 1 when the arm calls `next_value!()`.

    A host that appends the flag without a value makes the core take the *next*
    argument as the value, which is a silently wrong setting rather than an error,
    so the two sides have to agree on this and not only on the flag's spelling.
    """
    text = strip_comments(read(AETHER_CLI))
    start = text.find("fn parse_args")
    end = text.find("pub const SESSION_CLI_ENV_VARS")
    region = text[start:end] if start >= 0 and end > start else text
    arms = list(re.finditer(r'(?m)^\s*((?:"[^"]*"\s*\|\s*)*"[^"]*")\s*=>', region))
    arity: Dict[str, int] = {}
    for index, match in enumerate(arms):
        body_end = arms[index + 1].start() if index + 1 < len(arms) else len(region)
        body = region[match.end():body_end]
        takes_value = 1 if "next_value!()" in body else 0
        for flag in re.findall(r'"(--?[a-z0-9][a-z0-9-]*)"', match.group(1)):
            arity[flag] = takes_value
    return arity


# `add("--flag")` in the builder, and the value (or next flag) that follows it.
_EMIT_CALL = re.compile(r'add\(\s*"(--[a-z][a-z0-9-]*)"\s*\)')
_ANY_ADD = re.compile(r'(?:^|\W)add\(\s*(.*)$')


def _emitted_value_kind(rest: str):
    """0 = the next thing added is another flag, 1 = a value, None = not clear."""
    match = _ANY_ADD.search(rest)
    if not match:
        return None
    argument = match.group(1).strip()
    if not argument or argument.startswith(")"):
        return None
    return 0 if argument.startswith('"--') else 1


def check_cli() -> CheckResult:
    result = CheckResult("cli", "CLI flags emitted by the Kotlin host vs parsed by core/aether")
    accepted = aether_cli_flags()
    builder = os.path.join(KOTLIN_MAIN, "com", "arena", "vpn", "core", "AetherCommandBuilder.kt")
    # Only what is actually appended to the argument list counts as "emitted": a flag
    # literal in the importer's `when (flag)` arms is something the host *accepts*, and
    # treating the two sets as one is what hid the `--tls12-ciphers` bug for a while.
    emit = re.compile(r'\badd\(\s*"(--[a-z][a-z0-9-]*)"\s*\)')
    emitted: Dict[str, List[str]] = {}
    for path in walk(KOTLIN_MAIN, ".kt"):
        if path != builder:
            continue
        text = strip_comments(read(path))
        for match in emit.finditer(text):
            emitted.setdefault(match.group(1), []).append(
                f"{os.path.relpath(path, ROOT)}:{line_of(text, match.start())}")
    # `args.add(if (cond) "--a" else "--b")` is an emission too, and the plain
    # `add("--flag")` scan above cannot see it: two flags are appended from one
    # expression, one per branch.
    branchy = re.compile(
        r'add\(\s*if\s*\([^)]*\)\s*"(--[a-z][a-z0-9-]*)"\s*else\s*"(--[a-z][a-z0-9-]*)"\s*\)')
    for path in walk(KOTLIN_MAIN, ".kt"):
        if path != builder:
            continue
        text = strip_comments(read(path))
        for match in branchy.finditer(text):
            for flag in match.groups():
                emitted.setdefault(flag, []).append(
                    f"{os.path.relpath(path, ROOT)}:{line_of(text, match.start())}")
    if not emitted:
        result.fail("no flags found in AetherCommandBuilder: the scan is broken")
        return result
    for flag in sorted(emitted):
        if flag in accepted or flag in OWNER_OF:
            continue
        result.fail(
            f"{flag} is emitted by AetherCommandBuilder but `parse_args` has no arm for it "
            f"(core answers `unknown option` and the session never starts)",
            emitted[flag][0])

    # The value each flag carries has to match the core, or the core reads the
    # following flag as this one's value. Only emission sites whose next token is
    # unambiguous are judged; a site that ends a block (the next line is `if`,
    # `when` or a statement) is skipped instead of guessed at.
    arity = aether_cli_arity()
    checked = 0
    for path in walk(KOTLIN_MAIN, ".kt"):
        if path != builder:
            continue
        text = strip_comments(read(path))
        lines = text.splitlines()
        rel = os.path.relpath(path, ROOT)
        for number, line in enumerate(lines, start=1):
            for match in _EMIT_CALL.finditer(line):
                flag = match.group(1)
                if flag not in arity:
                    continue
                kind = _emitted_value_kind(line[match.end():])
                if kind is None:
                    for following in lines[number:number + 6]:
                        stripped = following.strip()
                        if not stripped or stripped in ("}", "{"):
                            continue
                        if stripped.startswith(("if ", "if(", "when", "else")):
                            break
                        kind = _emitted_value_kind(stripped)
                        break
                if kind is None:
                    continue
                checked += 1
                if kind == arity[flag]:
                    continue
                if arity[flag] == 1:
                    result.fail(
                        f"{flag} is appended without the value its arm reads with `next_value!()`: "
                        f"the core will consume whatever argument follows it", f"{rel}:{number}")
                else:
                    result.fail(
                        f"{flag} takes no value but the host appends one after it: the core leaves "
                        f"that argument to be parsed as a positional", f"{rel}:{number}")

    # The other direction: a flag the core parses and the host never sends is a
    # decision, not an accident, so it has to be written down somewhere.
    classified = read_allowlist(AETHER_CORE_ONLY)
    core_only = set(accepted) - set(emitted)
    for flag in sorted(core_only - classified):
        result.fail(
            f"{flag} is parsed by core/aether and never sent by the host, and "
            f"{os.path.relpath(AETHER_CORE_ONLY, ROOT)} does not say why")
    for flag in sorted(classified - core_only):
        if flag in emitted:
            result.fail(
                f"{os.path.relpath(AETHER_CORE_ONLY, ROOT)} lists {flag} as unsent, "
                f"but the host sends it now: drop the line")
        elif flag not in accepted:
            result.fail(
                f"{os.path.relpath(AETHER_CORE_ONLY, ROOT)} lists {flag}, which `parse_args` "
                f"no longer parses: drop the line")
    result.notes.append(
        f"{len(emitted)} emitted flags, {len(accepted)} parsed by the core, "
        f"{checked} value arities checked, {len(core_only)} parsed-but-unsent classified")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 3. UI: flags advertised in the UI vs something that accepts them
# ──────────────────────────────────────────────────────────────────────────────

def check_ui_flags() -> CheckResult:
    result = CheckResult("ui", "CLI flags advertised in UI text vs a parser that accepts them")
    accepted = aether_cli_flags()
    importer_path = os.path.join(KOTLIN_MAIN, "com", "arena", "vpn", "core", "AetherCommandBuilder.kt")
    importer_arms = aether_cli_flags() | flags_in(read(importer_path))
    shroudly: Set[str] = set()
    for path in walk(SHROUDLY_SRC, ".c"):
        shroudly |= flags_in(read(path))
    admissible = accepted | shroudly | set(OWNER_OF)
    ui_dirs = [os.path.join(KOTLIN_MAIN, "com", "arena", "vpn", "ui")]
    mentioned: Dict[str, str] = {}
    for directory in ui_dirs:
        for path in walk(directory, ".kt"):
            text = read(path)
            for match in _STRINGS_ONLY.finditer(strip_comments(text)):
                for flag in re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", match.group(0)):
                    mentioned.setdefault(flag, f"{os.path.relpath(path, ROOT)}:{line_of(text, match.start())}")
    if not mentioned:
        result.warn("no CLI flag mentions found in the UI: the scan may be broken")
    for flag in sorted(mentioned):
        if flag in admissible or flag in importer_arms:
            continue
        result.fail(f"the UI advertises {flag}, but no parser accepts it", mentioned[flag])
    result.notes.append(f"{len(mentioned)} flags advertised in the UI")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 4. env: AETHER_* read/written vs the per-session reset list
# ──────────────────────────────────────────────────────────────────────────────

def check_env() -> CheckResult:
    result = CheckResult("env", "AETHER_* variables vs SESSION_CLI_ENV_VARS")
    cli_text = strip_comments(read(AETHER_CLI))
    marker = cli_text.find("pub const SESSION_CLI_ENV_VARS")
    if marker < 0:
        result.fail("SESSION_CLI_ENV_VARS is gone from core/aether/src/cli.rs")
        return result
    reset = set(re.findall(r'"(AETHER_[A-Z0-9_]+)"',
                           cli_text[marker:cli_text.find("];", marker)]))
    read_vars: Dict[str, str] = {}
    written_by_cli: Dict[str, str] = {}
    parse_start = cli_text.find("fn parse_args")
    parse_end = cli_text.find("pub const SESSION_CLI_ENV_VARS")
    for path in walk(AETHER_SRC, ".rs"):
        text = strip_comments(read(path))
        for match in re.finditer(r'var(?:_os)?\(\s*"(AETHER_[A-Z0-9_]+)"', text):
            read_vars.setdefault(match.group(1),
                                 f"{os.path.relpath(path, ROOT)}:{line_of(text, match.start())}")
        if path == AETHER_CLI and parse_start >= 0:
            region = text[parse_start:parse_end]
            for match in re.finditer(r'set\(\s*"(AETHER_[A-Z0-9_]+)"', region):
                written_by_cli.setdefault(
                    match.group(1), f"{os.path.relpath(path, ROOT)}:{line_of(text, parse_start + match.start())}")

    for name in sorted(read_vars):
        if name in reset or name in JNI_MANAGED_ENV:
            continue
        result.fail(f"{name} is read from the environment but never cleared between sessions",
                    read_vars[name])
    for name in sorted(written_by_cli):
        if name in reset:
            continue
        result.fail(f"{name} is written by a CLI flag but never cleared between sessions",
                    written_by_cli[name])
    for name in sorted(read_vars):
        if name in JNI_MANAGED_ENV and name in reset:
            result.warn(f"{name} is both JNI-managed and reset by the CLI path: check the ordering")
    # A name can also be reached indirectly (`std::env::var(key)` over a table), so
    # "stale" means the literal never appears anywhere in the crate, not just that it
    # was not matched by the `var(...)` pattern above.
    mentioned: Set[str] = set()
    for path in walk(AETHER_SRC, ".rs"):
        mentioned.update(re.findall(r"(AETHER_[A-Z0-9_]+)", read(path)))
    stale = sorted(reset - mentioned)
    if stale:
        result.warn("cleared but never referenced by name here (read indirectly?): "
                    + ", ".join(stale))
    result.notes.append(f"{len(read_vars)} variables read, {len(written_by_cli)} written, "
                        f"{len(reset)} cleared per session")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 4b. shroudly: flags the host sends vs flags the C11 core reads
# ──────────────────────────────────────────────────────────────────────────────

def shroudly_parsed_flags() -> Set[str]:
    """Every `--flag` an arm of the C11 argument loop actually matches."""
    text = strip_comments(read(SHROUDLY_MAIN))
    return set(re.findall(r'strcmp\(argv\[i\],\s*"(--[a-z0-9-]+)"\)', text))


def shroudly_emitted_flags() -> List[Tuple[str, str, str]]:
    """(flag, file:line, literal-or-constant) for every flag the host puts on that CLI."""
    out: List[Tuple[str, str, str]] = []
    if not os.path.isdir(SHROUDLY_HOST):
        return out
    sources = sorted(glob.glob(os.path.join(SHROUDLY_HOST, "*.kt")))
    # `const val OPTION = "--auth-file"` and friends: a flag the host may only
    # ever name through a constant, which a literal scan would miss. The
    # constant may live outside shroudly/ (util/Socks5.kt after the layering
    # rewrite), so the map is built from every Kotlin source.
    constants: Dict[str, str] = {}
    for path in sorted(glob.glob(os.path.join(APP_SRC, "**", "*.kt"), recursive=True)):
        text = strip_comments(read(path))
        for name, value in re.findall(r'const val ([A-Z][A-Z0-9_]*) = "(--[a-z0-9-]+)"', text):
            constants.setdefault(name, value)
    for path in sources:
        text = strip_comments(read(path))
        rel = os.path.relpath(path, ROOT)
        for match in re.finditer(r'add\("(--[a-z0-9-]+)"\)', text):
            out.append((match.group(1), f"{rel}:{line_of(text, match.start())}", "literal"))
        # `add(OPTION)` and the qualified `add(Socks5Auth.OPTION)` that a bare
        # constant scan used to skip — the qualifier is what made --auth-file
        # invisible to this check even when the constant lived in shroudly/.
        for match in re.finditer(r'add\((?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Z][A-Z0-9_]*)\)', text):
            value = constants.get(match.group(1))
            if value:
                out.append((value, f"{rel}:{line_of(text, match.start())}", match.group(1)))
    return out


def check_shroudly() -> CheckResult:
    result = CheckResult("shroudly", "Shroudly CLI flags emitted by the host vs read by the C11 core")
    parsed = shroudly_parsed_flags()
    if not parsed:
        result.fail("could not read the argument loop from core/shroudly/src/main.c")
        return result
    emitted = shroudly_emitted_flags()
    if not emitted:
        result.fail("no Shroudly CLI flags found in the host: the scan is broken")
        return result
    for flag, where, how in emitted:
        if flag not in parsed:
            via = "" if how == "literal" else f" (via `{how}`)"
            result.fail(f"the host sends `{flag}`{via}, and no arm of the C11 argument loop "
                        f"matches it: the option is dropped and the setting does nothing",
                        where)
    used = {flag for flag, _w, _h in emitted}
    unused = sorted(parsed - used - {"--help"})
    result.notes.append(f"{len(used)} flags sent by the host, all read by the core; "
                        f"{len(parsed)} arms total, {len(unused)} not used by the app")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 4c. settings: a persisted field nobody reads is a control that does nothing
# ──────────────────────────────────────────────────────────────────────────────

def kotlin_corpus() -> str:
    """Every Kotlin source under the app, comments removed, concatenated once."""
    parts: List[str] = []
    for path in sorted(glob.glob(os.path.join(APP_SRC, "**", "*.kt"), recursive=True)):
        parts.append(strip_comments(read(path)))
    return "\n".join(parts)


def data_class_fields(class_name: str) -> List[str]:
    text = read(os.path.join(APP_SRC, "model", "ArenaModels.kt"))
    match = re.search(r'data class ' + class_name + r'\((.*?)\n\)', text, re.S)
    if not match:
        return []
    return re.findall(r'\n    val ([a-zA-Z_][A-Za-z0-9_]*)', match.group(1))


def check_settings() -> CheckResult:
    result = CheckResult("settings", "every persisted profile/settings field has a consumer")
    corpus = kotlin_corpus()
    if not corpus:
        result.fail("no Kotlin sources found: the scan is broken")
        return result
    # One pass each, then subtract: a field is consumed when at least one
    # occurrence is neither its declaration nor a named-argument write (a
    # `copy(field = …)` only stores it again). Reads inside the model's own
    # accessors count too, which is why the corpus is not filtered by file.
    total = Counter(re.findall(r'\b([A-Za-z_][A-Za-z0-9_]*)\b', corpus))
    declared = Counter(re.findall(r'\b(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)', corpus))
    written = Counter(re.findall(r'(?<![\w.])([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)', corpus))
    allow = read_allowlist(SETTINGS_ALLOWLIST)
    checked = 0
    for class_name in ("ArenaProfile", "GlobalSettings"):
        fields = data_class_fields(class_name)
        if not fields:
            result.fail(f"could not read the {class_name} field list")
            continue
        checked += len(fields)
        for name in fields:
            if name in allow:
                continue
            reads = len(re.findall(r"\b" + re.escape(name) + r"\b", corpus))
            # The previous formula subtracted every declaration and every `x = …`, which meant a
            # dead-store line of the shape `val _c = settings.<field>` counted as a real consumer:
            # three fields were kept "alive" by exactly such lines in ArenaRepository. A consumer
            # is a *bare field read* that is neither the declaration nor the left side of a write.
            if name in declared:
                reads -= len(re.findall(r"\b(?:val|var)\s+" + re.escape(name) + r"\b", corpus))
            reads -= len(re.findall(r"(?<![A-Za-z0-9_.])" + re.escape(name) + r"\s*=(?!=)", corpus))
            if reads <= 0:
                result.fail(f"{class_name}.{name} is never read: it is stored, exported and shown "
                            f"in the editor, but nothing acts on it", f"model/ArenaModels.kt")
    if not result.failures:
        result.notes.append(f"{checked} persisted fields, each with at least one consumer")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 4d. android: the manifest and the code that starts what it declares
# ──────────────────────────────────────────────────────────────────────────────

COMPONENT_BASES = ("Service", "VpnService", "TileService", "BroadcastReceiver", "AppWidgetProvider",
                   "Activity", "ComponentActivity", "AppCompatActivity")


def manifest_components() -> List[Dict[str, object]]:
    """(tag, name, exported, has_filter, foreground_type, attributes) for each component."""
    import xml.etree.ElementTree as ET
    ns = "{http://schemas.android.com/apk/res/android}"
    root = ET.parse(MANIFEST).getroot()
    app = root.find("application")
    out: List[Dict[str, object]] = []
    if app is None:
        return out
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in app.findall(tag):
            out.append({
                "tag": tag,
                "name": node.get(ns + "name", ""),
                "exported": node.get(ns + "exported"),
                "has_filter": node.find("intent-filter") is not None,
                "fst": node.get(ns + "foregroundServiceType", ""),
                "root": root,
            })
    return out


def check_android() -> CheckResult:
    result = CheckResult("android", "manifest components, exported flags and FGS types vs the code")
    components = manifest_components()
    if not components:
        result.fail("no components in AndroidManifest.xml: the scan is broken")
        return result
    pkg_dir = APP_SRC
    declared_classes = set()
    for comp in components:
        name = str(comp["name"])
        if not name.startswith("."):
            declared_classes.add(name.rsplit(".", 1)[-1])
            continue
        rel = name[1:].replace(".", os.sep) + ".kt"
        path = os.path.join(pkg_dir, rel)
        declared_classes.add(name.rsplit(".", 1)[-1])
        if not os.path.isfile(path):
            result.fail(f"the manifest declares `{name}` but {os.path.relpath(path, ROOT)} does not "
                        f"exist: the component can never start", "AndroidManifest.xml")
        if comp["has_filter"] and comp["exported"] is None:
            result.fail(f"`{name}` has an intent filter but no `android:exported`: Android 12+ "
                        f"refuses to install an APK like this", "AndroidManifest.xml")

    # The reverse direction: a component class the manifest forgot is a feature
    # that compiles, ships, and never runs.
    for path in sorted(glob.glob(os.path.join(pkg_dir, "**", "*.kt"), recursive=True)):
        text = strip_comments(read(path))
        for match in re.finditer(r'^(?:internal |private )?class ([A-Za-z0-9_]+)\s*(?:\([^)]*\))?\s*:\s*([A-Za-z0-9_]+)', text, re.M):
            cls, base = match.group(1), match.group(2)
            if base not in COMPONENT_BASES:
                continue
            if cls not in declared_classes:
                result.fail(f"`{cls}` extends {base} but is not declared in AndroidManifest.xml: "
                            f"nothing can start it", os.path.relpath(path, ROOT))

    # A service the code promotes to the foreground must say what kind it is,
    # and hold the permission that kind needs.
    root = components[0]["root"]
    permissions = {n.get("{http://schemas.android.com/apk/res/android}name", "")
                   for n in root.findall("uses-permission")}
    sources = "\n".join(strip_comments(read(p)) for p in
                         glob.glob(os.path.join(pkg_dir, "**", "*.kt"), recursive=True))
    fgs_types = set(re.findall(r'FOREGROUND_SERVICE_TYPE_([A-Z_]+)', sources))
    # Android 14 throws `MissingForegroundServiceTypeException` when a service
    # that calls `startForeground` declares no type. That rule is about the
    # service's own code, not about who starts it: the Quick Settings tile is
    # bound, never started, and owes nothing.
    for comp in components:
        if comp["tag"] != "service":
            continue
        name = str(comp["name"]).rsplit(".", 1)[-1]
        if not str(comp["name"]).startswith("."):
            continue
        path = os.path.join(pkg_dir, str(comp["name"])[1:].replace(".", os.sep) + ".kt")
        if not os.path.isfile(path):
            continue
        body = strip_comments(read(path))
        if "startForeground(" not in body and "ServiceCompat.startForeground(" not in body:
            continue
        if not comp["fst"]:
            result.fail(f"`{name}` calls startForeground but declares no "
                        f"android:foregroundServiceType: Android 14 throws "
                        f"MissingForegroundServiceTypeException", "AndroidManifest.xml")
    for fgs in sorted(fgs_types):
        needed = "android.permission.FOREGROUND_SERVICE_" + fgs
        if fgs != "NONE" and needed not in permissions and fgs != "SPECIAL_USE_NONE":
            result.fail(f"the code asks for the {fgs} type but `{needed}` is not in <uses-permission>",
                        "AndroidManifest.xml")
    result.notes.append(f"{len(components)} components declared, "
                        f"{len(fgs_types)} foreground-service type(s) used")
    return result


def read_allowlist(path: str) -> Set[str]:
    if not os.path.isfile(path):
        return set()
    out: Set[str] = set()
    for line in read(path).splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(line)
    return out


# ──────────────────────────────────────────────────────────────────────────────
# 5. presets: Kotlin Shroudly specs vs the C11 DSL grammar
# ──────────────────────────────────────────────────────────────────────────────

_SHROUDLY_DSL = r"(?:none|split|disorder|fake|httpcase|domcase|rmspace|tlsrec|oob|disoob|" \
               r"tlsminor|multioob|merge|tlsver2|mss)\b"
_SHROUDLY_REF = r"(?:midsld|endsld|sniext|hshdr|ech|alpn|sni_mid|sni_end|sni|host)\b"


def shroudly_grammar() -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
    """Verbs, position references, `key=value` options and bare keywords the C11 parser accepts."""
    text = strip_comments(read(os.path.join(SHROUDLY_SRC, "strategy.c")))
    verbs = set(re.findall(r'strcmp\(\s*(?:tok|cursor)\s*,\s*"([a-z0-9_]+)"\s*\)', text))
    refs = set(re.findall(r'\{"([a-z0-9_]+)",\s*POS_', text))
    options = set(re.findall(r'strncmp\(\s*sub\s*,\s*"([a-z0-9_]+)="', text))
    keywords = set(re.findall(r'strcmp\(\s*sub\s*,\s*"([a-z0-9_]+)"\s*\)', text))
    return verbs, refs, options, keywords


def shroudly_verbs_and_refs() -> Tuple[Set[str], Set[str]]:
    verbs, refs, _options, _keywords = shroudly_grammar()
    return verbs, refs


def shroudly_preset_names() -> List[str]:
    """The preset names the C11 engine registers, in ladder order."""
    text = strip_comments(read(os.path.join(SHROUDLY_SRC, "strategy.c")))
    return re.findall(r'\badd\("([a-z0-9_-]+)"\s*,', text)


def kotlin_native_preset_rows() -> List[Tuple[str, str]]:
    """(name, spec) of the host's mirror of the C preset table."""
    models = os.path.join(KOTLIN_MAIN, "com", "arena", "vpn", "model", "ArenaModels.kt")
    text = strip_comments(read(models))
    return re.findall(r'NativePreset\("([^"]+)",\s*"([^"]+)"\)', text)


def kotlin_preset_specs() -> List[Tuple[str, str, str]]:
    """(origin, spec, file:line) for every Shroudly DSL string the host can send."""
    out: List[Tuple[str, str, str]] = []
    models = os.path.join(KOTLIN_MAIN, "com", "arena", "vpn", "model", "ArenaModels.kt")
    text = strip_comments(read(models))
    # enum entries: NAME("spec", autoProbe, "badge")
    for match in re.finditer(r'^\s{4}([A-Z][A-Z0-9_]*)\("([^"]+)",\s*(?:true|false),', text, re.M):
        out.append((match.group(1), match.group(2),
                    f"{os.path.relpath(models, ROOT)}:{line_of(text, match.start())}"))
    # native preset table: NativePreset("name", "spec")
    for match in re.finditer(r'NativePreset\("([^"]+)",\s*"([^"]+)"\)', text):
        out.append((match.group(1), match.group(2),
                    f"{os.path.relpath(models, ROOT)}:{line_of(text, match.start())}"))
    return out


def check_presets() -> CheckResult:
    result = CheckResult("presets", "Kotlin Shroudly presets vs the C11 DSL grammar")
    verbs, refs, options, keywords = shroudly_grammar()
    if not verbs:
        result.fail("could not read the DSL verb table from core/shroudly/src/strategy.c")
        return result
    specs = kotlin_preset_specs()
    if not specs:
        result.fail("no Shroudly preset specs found in ArenaModels.kt: the scan is broken")
        return result
    for origin, spec, where in specs:
        for op in split_top_level(spec):
            op = op.strip()
            if not op:
                continue
            verb = op.split("(", 1)[0].strip()
            if not re.fullmatch(_SHROUDLY_DSL, verb):
                result.fail(f"{origin}: `{verb}` is not a verb the C11 parser knows "
                            f"(the engine refuses the whole strategy)", where)
                continue
            if "(" in op:
                args = op[op.index("(") + 1:op.rindex(")")] if op.endswith(")") else op[op.index("(") + 1:]
                for arg in args.split(","):
                    arg = arg.strip()
                    if not arg or re.fullmatch(r"[-+]?\d+", arg):
                        continue
                    # `ttl=5` / `pos=sni+1` are options, `badsum` / `md5` bare keywords; the rest
                    # is a position reference with an optional offset or a repeat count.
                    if "=" in arg:
                        key, _, value = arg.partition("=")
                        key = key.strip()
                        if key not in options:
                            result.fail(f"{origin}: `{op}` uses the option `{key}=`, which the "
                                        f"C11 parser does not know", where)
                        elif key == "pos":
                            base = re.split(r"[:+\-]", value.strip(), 1)[0].strip()
                            if base and not re.fullmatch(_SHROUDLY_REF, base):
                                result.fail(f"{origin}: `{op}` uses `pos={value}`, and `{base}` is "
                                            f"not a position reference", where)
                        continue
                    if arg in keywords:
                        continue
                    base = re.split(r"[:+\-]", arg, 1)[0].strip()
                    if base and not re.fullmatch(_SHROUDLY_REF, base):
                        result.fail(f"{origin}: `{op}` uses `{base}`, which is not a position "
                                    f"reference the C11 parser knows", where)
    # Every spec must fit the engine's operation array: `strategy_parse` rejects
    # a spec whose expanded operations exceed MAX_OPS, so a preset that grew one
    # step too long is a preset the engine refuses, not one it truncates.
    max_ops = 16
    header = strip_comments(read(os.path.join(SHROUDLY_SRC, "strategy.h")))
    bound = re.search(r"#define\s+MAX_OPS\s+(\d+)", header)
    if bound:
        max_ops = int(bound.group(1))
    seen: Dict[str, str] = {}
    for origin, spec, where in specs:
        ops = split_top_level(spec)
        if len(ops) > max_ops:
            result.fail(f"{origin}: {len(ops)} operations, the engine's array holds "
                        f"{max_ops} (MAX_OPS) and rejects the whole strategy", where)
        if origin in seen:
            result.fail(f"{origin}: duplicate preset name, also at {seen[origin]}", where)
        else:
            seen[origin] = where

    # The C table and the host's mirror of it must name the same presets: the
    # editor looks a badge up by name (`ShroudlyNativePresets.badgeFor`), so a
    # rename on either side silently falls back to the default badge.
    c_names = shroudly_preset_names()
    kt_names = [name for name, _spec in kotlin_native_preset_rows()]
    if c_names and kt_names:
        missing_in_kt = [n for n in c_names if n not in set(kt_names)]
        missing_in_c = [n for n in kt_names if n not in set(c_names)]
        for name in missing_in_kt:
            result.fail(f"`{name}` is registered by core/shroudly/src/strategy.c but has no "
                        f"mirror in ShroudlyNativePresets", "strategy.c")
        for name in missing_in_c:
            result.fail(f"ShroudlyNativePresets offers `{name}` but core/shroudly never "
                        f"registers a preset of that name", "ArenaModels.kt")
        if not missing_in_kt and not missing_in_c:
            result.notes.append(f"{len(c_names)} C presets mirrored 1:1 in Kotlin")

    result.notes.append(f"{len(specs)} presets checked against {len(verbs)} verbs, "
                        f"{len(refs)} position references, {len(options)} options, "
                        f"MAX_OPS={max_ops}")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 5. strings: values vs values-fa
# ──────────────────────────────────────────────────────────────────────────────

_XML_STRING = re.compile(r'<(string|plurals)\s+name="([^"]+)"[^>]*>(.*?)</\1>', re.S)
_FORMAT = re.compile(r"%(?:\d+\$)?[-#+ 0,(]*\d*(?:\.\d+)?[a-zA-Z]")


def xml_strings(path: str) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = {}
    for _kind, name, body in _XML_STRING.findall(read(path)):
        out[name] = set(_FORMAT.findall(body))
    return out


def check_strings() -> CheckResult:
    result = CheckResult("strings", "values / values-fa parity")
    if not os.path.exists(VALUES_FA):
        result.warn("no values-fa/strings.xml: the Persian build falls back to English")
        return result
    base = xml_strings(VALUES)
    translated = xml_strings(VALUES_FA)
    for name in sorted(set(base) - set(translated)):
        result.fail(f"{name} is missing from values-fa/strings.xml")
    for name in sorted(set(translated) - set(base)):
        result.warn(f"{name} exists only in values-fa/strings.xml")
    for name in sorted(set(base) & set(translated)):
        if base[name] != translated[name]:
            result.fail(f"{name} has different format specifiers: "
                        f"{sorted(base[name])} vs {sorted(translated[name])}")
    result.notes.append(f"{len(base)} strings")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 6. docs: relative links resolve
# ──────────────────────────────────────────────────────────────────────────────

_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def check_docs() -> CheckResult:
    result = CheckResult("docs", "relative links in README/docs/roadmap resolve")
    docs = [os.path.join(ROOT, "README.md")]
    # user-guide + root documents were outside the scan until the audit lab widened it:
    # 192 relative links across 42 files resolved clean on the first run, so the wider
    # scope costs nothing and catches rot in the pages users actually read.
    for directory in ("docs", "roadmap", "user-guide"):
        docs.extend(walk(os.path.join(ROOT, directory), ".md"))
    for name in ("CHANGELOG.md", "PRIVACY.md", "CONTRIBUTING.md"):
        candidate = os.path.join(ROOT, name)
        if os.path.isfile(candidate):
            docs.append(candidate)
    # Historical archive docs are intentionally frozen snapshots — their
    # relative links point to files that existed at archiving time and are
    # not maintained. Counting them as warnings made every run 94 warnings
    # and hid real link rot in live docs (01..11 + README). Exclude them.
    docs = [p for p in docs if "/archive/" not in p and "/historical" not in p]
    broken = 0
    for path in docs:
        if not os.path.exists(path):
            continue
        text = read(path)
        for match in _LINK.finditer(text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
            if not os.path.exists(resolved):
                broken += 1
                result.warn(f"link target does not exist: {target}",
                            f"{os.path.relpath(path, ROOT)}:{line_of(text, match.start())}")
    result.notes.append(f"{len(docs)} documents, {broken} unresolved relative links")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 4f. licences: the notices inside the APK vs the inventory they come from
# ──────────────────────────────────────────────────────────────────────────────

def check_licenses() -> CheckResult:
    """The app ships core/license-inventory.tsv rendered into an asset.

    A licence notice that is generated but never regenerated is a notice that
    describes a build that no longer exists, and nothing in a review notices it.
    The generator is deterministic, so `--check` is the contract: the asset has
    to be exactly what the inventory and the licence texts render today.
    """
    result = CheckResult(
        "licenses",
        "third-party notices in the APK vs core/license-inventory.tsv")
    script = os.path.join(ROOT, "scripts", "gen-app-licenses.py")
    if not os.path.isfile(script):
        result.fail("scripts/gen-app-licenses.py is missing")
        return result
    completed = subprocess.run(
        [sys.executable, script, "--check"],
        cwd=ROOT, capture_output=True, text=True)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        for line in detail[:4]:
            result.fail(line)
        return result
    result.notes.append((completed.stdout or "").strip().splitlines()[0].lstrip("ok ").strip())
    return result


# ──────────────────────────────────────────────────────────────────────────────
# 12. assets: the hand-maintained Shroudly lists vs the parsers that read them
# ──────────────────────────────────────────────────────────────────────────────

ASSETS = os.path.join(ROOT, "app", "src", "main", "assets", "shroudly")


def _asset_lines(name: str) -> List[Tuple[int, str]]:
    """(line number, stripped line) for every non-comment, non-empty line."""
    path = os.path.join(ASSETS, name)
    out: List[Tuple[int, str]] = []
    with open(path, encoding="utf-8") as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.strip()
            if line and not line.startswith("#"):
                out.append((number, line))
    return out


def _cap(source: str, pattern: str) -> Optional[int]:
    path = os.path.join(ROOT, source)
    if not os.path.isfile(path):
        return None
    match = re.search(pattern, read(path))
    return int(match.group(1)) if match else None


def _split_prefix(text: str) -> Tuple[Optional[str], Optional[int]]:
    """`addr[/bits]` exactly as the C side splits it: one slash, plain decimal, no sign."""
    if "/" not in text:
        return text, None
    addr, _, bits = text.partition("/")
    if "/" in bits or not re.fullmatch(r"\d+", bits):
        return None, None          # strtol/`!slash[1]`/`!*end` would reject the line
    return addr, int(bits)


def _ip_version(addr: str) -> int:
    try:
        return ipaddress.ip_address(addr).version
    except ValueError:
        return 0


def check_assets() -> CheckResult:
    """`assets/shroudly/*.txt` are hand-maintained, and every consumer drops bad input silently.

    `doh_add_block_ip()` returns early on anything it cannot parse, `conns_detour_add()` returns -1,
    and `ShroudlyIpBlockDetector`'s `init` says `continue`. Nothing logs, nothing counts, and the
    symptom is a rule that the maintainer believes is active and that never fires. On top of that
    the C side has fixed tables (`MAX_BLOCK_IPS`, `MAX_BLOCK_NETS`, `CONNS_DETOUR`): past the cap
    the extra entries are dropped the same silent way.

    So this check re-implements the *acceptance* rule of each parser (not an approximation of it)
    and reads the caps out of the C sources, so the numbers cannot drift. Regenerating the lists is
    still a product decision (`DEF-2026-01`); keeping what is committed usable is not.
    """
    result = CheckResult("assets", "Shroudly lists vs their parsers and table caps")
    missing = [n for n in ("block-ips.txt", "raw-apps.txt", "sanctioned-domains.txt")
               if not os.path.isfile(os.path.join(ASSETS, n))]
    if missing:
        result.fail(f"missing asset(s): {', '.join(missing)}", "app/src/main/assets/shroudly")
        return result

    max_block_ips = _cap("core/shroudly/src/doh.c", r"#define\s+MAX_BLOCK_IPS\s+(\d+)")
    max_block_nets = _cap("core/shroudly/src/doh.c", r"#define\s+MAX_BLOCK_NETS\s+(\d+)")
    conns_detour = _cap("core/shroudly/src/conns.h", r"#define\s+CONNS_DETOUR\s+(\d+)")
    for name, value in (("MAX_BLOCK_IPS", max_block_ips), ("MAX_BLOCK_NETS", max_block_nets),
                        ("CONNS_DETOUR", conns_detour)):
        if value is None:
            # A cap this check cannot read must fail, not fall back to a guess.
            result.fail(f"could not read `{name}` from the C source",
                        "core/shroudly/src/doh.c" if name != "CONNS_DETOUR"
                        else "core/shroudly/src/conns.h")
    if result.failures:
        return result

    # ── block-ips.txt → `--block-ip` → doh_add_block_ip() ──────────────────────
    single_ips = 0
    nets = 0
    seen_single: Dict[str, int] = {}
    seen_net: Dict[str, int] = {}
    for number, line in _asset_lines("block-ips.txt"):
        addr, bits = _split_prefix(line)
        where = f"block-ips.txt:{number}"
        if addr is None:
            result.fail(f"`{line}` — the `/prefix` is not a plain decimal, so the C side drops it", where)
            continue
        version = _ip_version(addr)
        if version == 0:
            result.fail(f"`{line}` is not an IPv4 or IPv6 literal, so the C side drops it", where)
            continue
        if version == 4:
            if bits is None or bits == 32:
                single_ips += 1
                if addr in seen_single:
                    result.warn(f"`{line}` repeats the entry on line {seen_single[addr]}", where)
                seen_single.setdefault(addr, number)
            elif bits == 0:
                result.fail(f"`{line}` — the C side rejects an IPv4 `/0`", where)
            elif bits > 32:
                result.fail(f"`{line}` — an IPv4 prefix longer than /32 is dropped", where)
            else:
                nets += 1
                if line in seen_net:
                    result.warn(f"`{line}` repeats the entry on line {seen_net[line]}", where)
                seen_net.setdefault(line, number)
        else:
            if bits is None:
                bits = 128
            if bits <= 0 or bits > 128:
                result.fail(f"`{line}` — an IPv6 prefix of /{bits} is dropped", where)
                continue
            nets += 1
            if line in seen_net:
                result.warn(f"`{line}` repeats the entry on line {seen_net[line]}", where)
            seen_net.setdefault(line, number)
    if single_ips > max_block_ips:
        result.fail(f"{single_ips} single addresses but MAX_BLOCK_IPS is {max_block_ips}; "
                    f"{single_ips - max_block_ips} would be dropped", "app/src/main/assets/shroudly/block-ips.txt")
    if nets > max_block_nets:
        result.fail(f"{nets} prefixes but MAX_BLOCK_NETS is {max_block_nets}; "
                    f"{nets - max_block_nets} would be dropped", "app/src/main/assets/shroudly/block-ips.txt")

    # ── raw-apps.txt → ShroudlyIpBlockDetector ────────────────────────────────
    raw_entries = 0
    seen_raw: Dict[str, int] = {}
    for number, line in _asset_lines("raw-apps.txt"):
        where = f"raw-apps.txt:{number}"
        split = line.rfind(" ")
        if split <= 0:
            result.fail(f"`{line}` has no `Label target` pair, so the detector skips it", where)
            continue
        label, target = line[:split].strip(), line[split + 1:].strip()
        if not label:
            result.fail(f"`{line}` has an empty label", where)
            continue
        if target.startswith("."):
            if not re.fullmatch(r"\.[a-z0-9]([a-z0-9.-]*[a-z0-9])?", target):
                result.fail(f"`{target}` is not a usable `.suffix` (lowercase, no trailing dot)", where)
                continue
        else:
            addr, bits = _split_prefix(target)
            if addr is None or "/" not in target:
                result.fail(f"`{target}` is neither a `.suffix` nor a `CIDR`, so the detector "
                            f"skips the whole line", where)
                continue
            version = _ip_version(addr)
            if version == 0:
                result.fail(f"`{target}` does not start with an IP literal, so the detector "
                            f"skips the line", where)
                continue
            limit = 32 if version == 4 else 128
            if bits is None or bits > limit:
                result.fail(f"`{target}` has a /{bits} prefix, which cannot match an IPv{version} "
                            f"address", where)
                continue
        raw_entries += 1
        if target in seen_raw:
            result.warn(f"`{line}` repeats the entry on line {seen_raw[target]}", where)
        seen_raw.setdefault(target, number)

    # ── sanctioned-domains.txt → --detour-file → conns_detour_add() ────────────
    detour_tokens = 0
    for number, line in _asset_lines("sanctioned-domains.txt"):
        for token in re.split(r"[\s,]+", line):
            if not token:
                continue
            detour_tokens += 1
            where = f"sanctioned-domains.txt:{number}"
            if "/" in token:
                addr, bits = _split_prefix(token)
                version = _ip_version(addr) if addr else 0
                limit = 32 if version == 4 else 128
                if version == 0 or bits is None or bits > limit:
                    result.fail(f"`{token}` looks like a CIDR but `conns_detour_add` would "
                                f"reject it", where)
                continue
            lowered = token.lower()
            labels = lowered.split(".")
            ok = (
                len(lowered) <= 253
                and not lowered.startswith(".") and not lowered.endswith(".")
                and "" not in labels
                and re.fullmatch(r"[a-z0-9._-]+", lowered) is not None
                and re.search(r"[a-z_.]", lowered) is not None
            )
            if not ok:
                result.fail(f"`{token}` is not a domain `valid_domain_norm` would accept, so it "
                            f"is silently not detoured", where)
    if detour_tokens > conns_detour:
        result.fail(f"{detour_tokens} detour entries but CONNS_DETOUR is {conns_detour}; "
                    f"{detour_tokens - conns_detour} would be dropped",
                    "app/src/main/assets/shroudly/sanctioned-domains.txt")

    result.notes.append(
        f"3 assets: {single_ips} block ip + {nets} prefix "
        f"(caps {max_block_ips}/{max_block_nets}), {raw_entries} raw-apps, "
        f"{detour_tokens} detour (cap {conns_detour})")
    return result


def check_sbom() -> CheckResult:
    """SBOM pin for F-Droid reproducibility: upgrade-safe 25M+gitCount + so_sha256 + CycloneDX."""
    import importlib.util as imp_util
    result = CheckResult("sbom", "reproducible versionCode + native pin + SBOM artifact")
    spec = imp_util.spec_from_file_location("verify_sbom", os.path.join(ROOT, "scripts", "verify-sbom.py"))
    if spec is None or spec.loader is None:
        result.fail("scripts/verify-sbom.py not loadable")
        return result
    mod = imp_util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
    except Exception as exc:
        result.fail(f"verify-sbom import failed: {exc}")
        return result
    fails, warns = mod.check()  # type: ignore[attr-defined]
    for f in fails:
        result.fail(f)
    # A missing native manifest is not a defect: it is the expected state of a fresh checkout, and
    # the first build creates it. It is reported (so nobody forgets the pin is unset) but as a
    # note, not a warning — a warning here turns --strict red on every fresh clone and, before
    # BUG-2026-257, made preflight.sh abort before its last two gates ever ran.
    deferred = [w for w in warns if w.startswith("native-manifest missing:")]
    for w in warns:
        if w in deferred:
            result.notes.append(f"deferred: {w}")
        else:
            result.warn(w)
    if not fails and not warns:
        result.notes.append("reproducible VCODE + native pin ok")
    elif not fails:
        result.notes.append(f"{len(warns)} warning(s), no failure")
    return result


# ──────────────────────────────────────────────────────────────────────────────
# startargs: the JNI → job argument handoff must survive run_with()'s fresh()
# ──────────────────────────────────────────────────────────────────────────────

def check_startargs() -> CheckResult:
    """Hand the job the argv the first parse validated.

    v2.5.0's `run_with()` opens with `settings::fresh()`, which clears the
    in-process map the JNI's synchronous `parse_args` just filled. The
    pre-2.5.0 core wrote `std::env` instead — an empty `"[]"` re-parse could
    not erase that, so the historical empty handoff was safe and silently
    became a bug in the v2.5.0 merge: the job ran on built-in defaults (no
    masque/gateway/upstream config) and Aether could never connect. This
    check pins both halves of that contract: the core still resets the map
    first, and the JNI still sends `cleaned` instead of a literal."""
    result = CheckResult(
        "startargs",
        "JNI → aether job argv handoff vs run_with()'s settings::fresh()",
    )
    jni_path = os.path.join(ROOT, "rust", "arena-jni", "src", "lib.rs")
    if not os.path.exists(jni_path):
        result.fail("rust/arena-jni/src/lib.rs is missing")
        return result
    jni = strip_comments(read(jni_path))
    jni_rel = os.path.relpath(jni_path, ROOT)

    # 1. The core's run_with() still resets the map before parsing — the whole
    #    handoff contract exists because of that ordering.
    lib_path = os.path.join(AETHER_SRC, "lib.rs")
    if not os.path.exists(lib_path):
        result.fail("core/aether/src/lib.rs is missing")
        return result
    core = strip_comments(read(lib_path))
    lib_rel = os.path.relpath(lib_path, ROOT)
    run_at = core.find("pub async fn run_with")
    if run_at == -1:
        result.fail("could not locate `pub async fn run_with`", lib_rel)
    else:
        head = core[run_at : run_at + 2000]
        fresh_at = head.find("settings::fresh()")
        parse_at = head.find("parse_args")
        if fresh_at == -1:
            result.fail(
                "run_with() no longer calls settings::fresh() — the handoff "
                "contract changed; re-verify the JNI start path",
                lib_rel,
            )
        elif parse_at != -1 and fresh_at > parse_at:
            result.fail(
                "settings::fresh() now runs after parse_args inside run_with() "
                "— re-verify the JNI start path",
                lib_rel,
            )

    # 2. Every aether_core_start call must receive a real argument list, never
    #    a string literal (an empty "[]" leaves the session on defaults).
    calls = [
        (match.start(), match.group(1).strip())
        for match in re.finditer(r"aether_core_start\(([^)]*)\)", jni)
    ]
    if not calls:
        result.fail("aether_core_start is never called from arena-jni", jni_rel)
        return result
    for offset, arg in calls:
        if arg.startswith('"'):
            result.fail(
                "aether_core_start receives a string literal — after "
                "settings::fresh() an empty \"[]\" leaves the whole session on "
                "built-in defaults and Aether can never connect",
                f"{jni_rel}:{line_of(jni, offset)}",
            )

    # 3. The list handed over is serialised from `cleaned`, before the call, and
    #    the call must use that very variable (not some other holder of "[]").
    serialise = re.search(r"let\s+(\w+)\s*=\s*[^;]*serde_json::to_string\(\s*&cleaned\s*\)", jni)
    if serialise is None:
        result.fail(
            "arena-jni never serialises `cleaned` for the job — parse_args "
            "fills the settings map that run_with()'s fresh() then clears",
            jni_rel,
        )
        return result
    if serialise.start() > calls[0][0]:
        result.fail(
            "the serialisation of `cleaned` happens after aether_core_start — "
            "the job would start with an empty list",
            f"{jni_rel}:{line_of(jni, serialise.start())}",
        )
        return result
    handoff = serialise.group(1)
    for offset, arg in calls:
        pointer = re.match(r"([A-Za-z_]\w*)\.as_ptr", arg)
        if pointer is None:
            result.fail(
                f"aether_core_start does not receive `{handoff}` (got `{arg}`) — "
                "the job would not get the argv the first parse validated",
                f"{jni_rel}:{line_of(jni, offset)}",
            )
        elif pointer.group(1) != handoff:
            result.fail(
                f"aether_core_start receives `{pointer.group(1)}` but the argv "
                f"handoff variable is `{handoff}`",
                f"{jni_rel}:{line_of(jni, offset)}",
            )
    return result


# ──────────────────────────────────────────────────────────────────────────────
# registry
# ──────────────────────────────────────────────────────────────────────────────

CHECKS = {
    "jni": check_jni,
    "cli": check_cli,
    "startargs": check_startargs,
    "ui": check_ui_flags,
    "env": check_env,
    "strings": check_strings,
    "presets": check_presets,
    "shroudly": check_shroudly,
    "settings": check_settings,
    "android": check_android,
    "licenses": check_licenses,
    "assets": check_assets,
    "sbom": check_sbom,
    "docs": check_docs,
}


# ──────────────────────────────────────────────────────────────────────────────
# entry point
# ──────────────────────────────────────────────────────────────────────────────

def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-layer contract checks for Arena (no build, no device).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Checks: " + ", ".join(sorted(CHECKS)))
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--only", default="", help="comma separated subset of checks")
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as failures (the CI gate uses this)")
    parser.add_argument("--verbose", action="store_true", help="print passing checks too")
    args = parser.parse_args(argv)

    selected = [name.strip() for name in args.only.split(",") if name.strip()] or list(CHECKS)
    unknown = [name for name in selected if name not in CHECKS]
    if unknown:
        print(f"unknown check(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    results = [CHECKS[name]() for name in selected]
    failing = [f for r in results for f in r.failures]
    warning = [f for r in results for f in r.warnings]
    status = "fail" if failing or (args.strict and warning) else "ok"

    if args.json:
        print(json.dumps({
            "status": status,
            "checks": [{
                "name": r.name,
                "title": r.title,
                "notes": r.notes,
                "findings": [{"level": f.level, "message": f.message, "where": f.where}
                             for f in r.findings],
            } for r in results],
            "failures": len(failing),
            "warnings": len(warning),
        }, indent=2, ensure_ascii=False))
        return 0 if status == "ok" else 1

    for result in results:
        clean = not result.findings
        if clean and not args.verbose:
            print(f"ok   {result.name:8s} {result.title}"
                  + (f"  [{' ; '.join(result.notes)}]" if result.notes else ""))
            continue
        print(f"{'FAIL' if result.failures else ('warn' if result.warnings else 'ok  ')} "
              f"{result.name:8s} {result.title}")
        for finding in result.findings:
            print(finding.render())
        for note in result.notes:
            print(f"       {note}")

    print()
    print(f"{len(failing)} failure(s), {len(warning)} warning(s) across {len(results)} check(s)")
    if failing:
        print("These are cross-layer contract breaks: each one fails on a device, not at build time.")
    # Say why the exit code is non-zero. This printed "0 failure(s)" next to exit 1 for a
    # --strict run whose only finding was a warning, so a reader (and a caller reading the
    # summary rather than $?) concluded the gate was green (BUG-2026-257).
    if status != "ok" and not failing:
        print(
            f"--strict is on: {len(warning)} warning(s) are treated as failure. "
            "Re-run without --strict to see this as informational."
        )
    return 0 if status == "ok" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
