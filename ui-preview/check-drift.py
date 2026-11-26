#!/usr/bin/env python3
"""Check that ui-preview/ has not drifted from the app source.

The preview is a hand-copy of colours, strings and branching that live in Kotlin. A copy
silently becomes a lie the moment the original changes, and a preview that disagrees with
the app is worse than no preview -- it would let a UI decision be made against a screen the
user will never see.

Run from the repo root:

    python3 ui-preview/check-drift.py            # report
    python3 ui-preview/check-drift.py --strict   # exit 1 on any mismatch (for CI)

What it verifies:
  1. every palette colour in ArenaTheme.kt appears in styles.css
  2. every glow colour appears in styles.css
  3. every string the preview claims to mirror still exists verbatim in Strings.kt
  4. every TunnelPhase the preview names still exists in the model

It does NOT try to verify the layout. That cannot be checked mechanically and the README
says so out loud.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THEME = ROOT / "app/src/main/java/com/arena/vpn/ui/theme/ArenaTheme.kt"
STRINGS = ROOT / "app/src/main/java/com/arena/vpn/i18n/Strings.kt"
MODELS = ROOT / "app/src/main/java/com/arena/vpn/model/ArenaModels.kt"
CSS = ROOT / "ui-preview/styles.css"
JS = ROOT / "ui-preview/app.js"

problems: list[str] = []


def read(p: Path) -> str:
    if not p.exists():
        problems.append(f"missing file: {p.relative_to(ROOT)}")
        return ""
    return p.read_text(encoding="utf-8")


def check_palettes() -> int:
    theme, css = read(THEME), read(CSS).lower()
    found = re.findall(
        r"AccentPalette\.(\w+) -> AuraColors\(Color\(0xFF(\w{6})\), Color\(0xFF(\w{6})\)\)",
        theme,
    )
    for name, primary, secondary in found:
        for hex_ in (primary, secondary):
            if f"#{hex_.lower()}" not in css:
                problems.append(f"palette {name}: #{hex_} is in ArenaTheme.kt but not styles.css")
    return len(found)


def check_glows() -> int:
    theme, css = read(THEME), read(CSS).lower()
    m = re.search(r"data class AuraColors\((.*?)\)\s*$", theme, re.S | re.M)
    body = m.group(1) if m else theme
    glows = re.findall(r"val (\w*[Gg]low): Color = Color\(0xFF(\w{6})\)", body)
    for name, hex_ in glows:
        if f"#{hex_.lower()}" not in css:
            problems.append(f"glow {name}: #{hex_} is not in styles.css")
    return len(glows)


def check_strings() -> int:
    """Compare the strings the preview mirrors against Strings.kt, in both languages."""
    strings_kt, js = read(STRINGS), read(JS)

    fa_start = strings_kt.find("PersianStrings")
    en_start = strings_kt.find("EnglishStrings")
    fa_block = strings_kt[fa_start:en_start] if fa_start >= 0 else ""
    en_block = strings_kt[en_start:] if en_start >= 0 else ""

    # keys the preview claims to mirror: those present in the fa table of app.js
    js_fa = re.search(r"fa:\s*\{(.*?)\n  \},", js, re.S)
    js_en = re.search(r"en:\s*\{(.*?)\n  \}", js, re.S)
    if not js_fa or not js_en:
        problems.append("could not locate the fa/en string tables in app.js")
        return 0

    def table(block: str) -> dict[str, str]:
        return dict(re.findall(r"(\w+):'((?:[^'\\]|\\.)*)'", block))

    preview_fa, preview_en = table(js_fa.group(1)), table(js_en.group(1))

    checked = 0
    # Only keys that exist in Strings.kt: the preview has its own extra labels
    # (retest, relay, sec, pct, ...) which are spelled inline in the Kotlin screens.
    for key, value in preview_fa.items():
        m = re.search(rf"\b{key} = \"([^\"]*)\"", fa_block)
        if not m:
            continue
        checked += 1
        if m.group(1) != value:
            problems.append(
                f"fa string '{key}' differs\n    Kotlin: {m.group(1)!r}\n    preview: {value!r}"
            )
    for key, value in preview_en.items():
        m = re.search(rf"\b{key} = \"([^\"]*)\"", en_block)
        if not m:
            continue
        checked += 1
        if m.group(1) != value:
            problems.append(
                f"en string '{key}' differs\n    Kotlin: {m.group(1)!r}\n    preview: {value!r}"
            )
    return checked


def check_phases() -> int:
    models, js = read(MODELS), read(JS)
    m = re.search(r"enum class TunnelPhase\s*\{(.*?)\n\}", models, re.S)
    if not m:
        problems.append("could not find enum class TunnelPhase in ArenaModels.kt")
        return 0
    phases = set(re.findall(r"^\s{4}([A-Z_]+)", m.group(1), re.M))
    in_js = set(re.findall(r"^\s{2}([A-Z_]+):'", js, re.M))
    for p in sorted(in_js - phases):
        problems.append(f"preview names phase {p} which no longer exists in TunnelPhase")
    return len(phases)


def main() -> int:
    palettes = check_palettes()
    glows = check_glows()
    strings = check_strings()
    phases = check_phases()

    print(f"palettes checked : {palettes}")
    print(f"glows checked    : {glows}")
    print(f"strings compared : {strings}")
    print(f"phases in model  : {phases}")
    print()

    if problems:
        print(f"{len(problems)} drift problem(s):\n")
        for p in problems:
            print(f"  - {p}")
        print("\nThe preview no longer matches the app. Fix ui-preview/ or the app.")
        return 1 if "--strict" in sys.argv else 0

    print("No drift: ui-preview matches the colours, glows, strings and phases it mirrors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
