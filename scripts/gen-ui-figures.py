#!/usr/bin/env python3
"""Generate the guide/README UI figures as deterministic SVG files.

The repository carries no binary screenshot assets on purpose (text-only
tree, no raster noise in Git).  Every figure the user guide and README
embed is produced by this script from the app's real design tokens, so:

  * figures can never go missing again — `scripts/check-figures.py` (a
    lab gate) rebuilds them in memory and fails on any drift;
  * regenerating is one command:  python3 scripts/gen-ui-figures.py
  * output is byte-stable (no timestamps, fixed ordering), so rebuilds
    produce empty diffs.

Design tokens mirror ui-preview/styles.css (which is itself drift-checked
against the Compose UI): bg #060A15, surface #0D1426, outline #283552,
primary #38BDF8, secondary #2DD4BF, connected #10B981, connecting
#F59E0B, error #F43F5E, Vazirmatn type.

Usage:
    python3 scripts/gen-ui-figures.py            # write figures to disk
    python3 scripts/gen-ui-figures.py --check    # verify no drift (exit 1 on drift)
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "user-guide", "images")

# ── design tokens ────────────────────────────────────────────────────────────
BG = "#060A15"
SURFACE = "#0D1426"
SURFACE2 = "#111B33"
OUTLINE = "#283552"
INK = "#E8EEFB"
INK_DIM = "#93A4C4"
PRIMARY = "#38BDF8"
SECONDARY = "#2DD4BF"
GREEN = "#10B981"
AMBER = "#F59E0B"
RED = "#F43F5E"
PURPLE = "#A855F7"
FONT = "Vazirmatn, Tahoma, 'Segoe UI', system-ui, sans-serif"

W, H = 360, 780  # phone frame


def esc(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )

# ── primitives ───────────────────────────────────────────────────────────────


def rect(x, y, w, h, r=14, fill=SURFACE, stroke=OUTLINE, sw=1, extra=""):
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}" {extra}/>'
    )


def text(x, y, s, size=14, fill=INK, anchor="start", weight=400, extra=""):
    return (
        f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" '
        f'fill="{fill}" text-anchor="{anchor}" font-weight="{weight}" '
        f'direction="rtl" {extra}>{esc(s)}</text>'
    )


def chip(x, y, label, fg=PRIMARY, bg=None, w=None, size=11.5):
    bg = bg or fg + "22"
    w = w or (len(label) * size * 0.62 + 26)
    parts = [rect(x, y, w, 24, r=12, fill=bg, stroke=fg + "55")]
    parts.append(text(x + w / 2, y + 16.5, label, size=size, fill=fg, anchor="middle", weight=600))
    return "".join(parts), w


def pill_button(cx, y, label, w=170, h=44, fill=PRIMARY, fg="#04121F", size=15):
    x = cx - w / 2
    parts = [rect(x, y, w, h, r=h / 2, fill=fill, stroke="none")]
    parts.append(text(cx, y + h / 2 + 5.5, label, size=size, fill=fg, anchor="middle", weight=700))
    return "".join(parts)


def toggle(x, y, on=True):
    """Small switch; x,y = top-left."""
    fill = GREEN if on else "#3A4B6E"
    knob = x + (30 if on else 8)
    return (
        f'<rect x="{x}" y="{y}" width="{38}" height="{22}" rx="11" fill="{fill}"/>'
        f'<circle cx="{knob}" cy="{y + 11}" r="8" fill="#FFFFFF"/>'
    )


def orb(cx, cy, r, color=PRIMARY, label="", sub=""):
    parts = [
        f'<defs><radialGradient id="orb{cx}{cy}" cx="50%" cy="38%" r="70%">'
        f'<stop offset="0%" stop-color="{color}" stop-opacity="0.95"/>'
        f'<stop offset="55%" stop-color="{color}" stop-opacity="0.55"/>'
        f'<stop offset="100%" stop-color="{color}" stop-opacity="0.12"/></radialGradient></defs>',
        f'<circle cx="{cx}" cy="{cy}" r="{r * 1.45}" fill="{color}" opacity="0.10"/>',
        f'<circle cx="{cx}" cy="{cy}" r="{r * 1.16}" fill="{color}" opacity="0.16"/>',
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="url(#orb{cx}{cy})" stroke="{color}" stroke-width="1.5"/>',
    ]
    if label:
        parts.append(text(cx, cy + 2, label, size=19, fill="#FFFFFF", anchor="middle", weight=700))
    if sub:
        parts.append(text(cx, cy + 24, sub, size=11, fill="#DCE9FF", anchor="middle"))
    return "".join(parts)


def stat(x, y, w, value, label, color=INK):
    return (
        rect(x, y, w, 54, r=12)
        + text(x + w / 2, y + 24, value, size=15, fill=color, anchor="middle", weight=700)
        + text(x + w / 2, y + 42, label, size=10.5, fill=INK_DIM, anchor="middle")
    )


def frame(title, body, connected=True, status_extra=""):
    """Phone chrome: status bar, app bar, body, bottom nav."""
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        f'<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0%" stop-color="#0A1226"/><stop offset="100%" stop-color="{BG}"/>'
        f"</linearGradient></defs>",
        rect(0, 0, W, H, r=26, fill="url(#bg)", stroke="#1B2742", sw=2),
        # status bar
        text(W / 2, 30, "۰۹:۴۱", size=12, fill=INK_DIM, anchor="middle", weight=600),
        f'<rect x="{W - 74}" y="20" width="22" height="11" rx="3" fill="none" stroke="{INK_DIM}" stroke-width="1.2"/>'
        f'<rect x="{W - 71}" y="22.5" width="14" height="6" rx="1.5" fill="{GREEN}"/>'
        f'<path d="M {W - 42} 31 Q {W - 34} 18 {W - 26} 31" fill="none" stroke="{INK_DIM}" stroke-width="1.6"/>'
        + text(24, 30, "Arena", size=12, fill=INK_DIM, weight=700),
        # app bar
        text(24, 64, title, size=17, fill=INK, weight=700),
    ]
    if connected:
        parts += [
            f'<circle cx="{W - 96}" cy="58" r="4.5" fill="{GREEN}"/>',
            text(W - 84, 63, "متصل", size=12, fill=GREEN, weight=600),
        ]
    else:
        parts += [
            f'<circle cx="{W - 108}" cy="58" r="4.5" fill="{INK_DIM}"/>',
            text(W - 96, 63, "قطع", size=12, fill=INK_DIM, weight=600),
        ]
    parts.append(status_extra)
    parts.append(f'<g transform="translate(0,84)">{body}</g>')
    # bottom nav
    nav = [
        ("خانه", True),
        ("پروفایل‌ها", False),
        ("ابزارها", False),
        ("تنظیمات", False),
    ]
    parts.append(rect(10, H - 78, W - 20, 62, r=18, fill="#0A1428", stroke="#1B2742"))
    step = (W - 60) / 3
    for i, (label, active) in enumerate(nav):
        cx = 30 + step * i
        color = PRIMARY if active else INK_DIM
        parts.append(
            f'<circle cx="{cx + 18}" cy="{H - 58}" r="4" fill="{color}"/>'
            + text(cx + 18, H - 38, label, size=10, fill=color, anchor="middle", weight=600 if active else 400)
        )
    parts.append("</svg>")
    return "".join(parts)


# ── screens ──────────────────────────────────────────────────────────────────


def fig_home() -> str:
    body = [
        # network summary strip
        rect(18, 4, W - 36, 40, r=12, fill="#0B1830", stroke="#1B2742"),
        text(34, 29, "📶 وای‌فای خانه", size=12, fill=INK, weight=600),
        text(W - 34, 29, "۳ مگابیت/ثانیه ↓", size=11, fill=SECONDARY, anchor="end"),
        # orb
        orb(W / 2, 172, 74, color=GREEN, label="اتصال برقرار", sub="Aether · MASQUE-H3"),
        # engine chips row
    ]
    x = 26
    for label, fg in (("Aether", PRIMARY), ("Shroudly", AMBER), ("Geph5", GREEN), ("VLESS", PURPLE)):
        s, w = chip(x, 286, label, fg=fg)
        body.append(s)
        x += w + 8
    body += [
        stat(18, 330, 100, "۱۲ms", "پینگ", color=GREEN),
        stat(128, 330, 100, "۲.۱GB", "امروز"),
        stat(238, 330, 100, "۰", "نشت DNS", color=GREEN),
        # AutoPilot card
        rect(18, 402, W - 36, 74, r=16, fill="#0B1830", stroke="#24365E"),
        text(36, 432, "AutoPilot", size=15, fill=INK, weight=700),
        text(36, 454, "موتور را بر اساس شبکه خودکار انتخاب می‌کند", size=11, fill=INK_DIM),
        toggle(W - 74, 426, on=True),
        # quick actions
        rect(18, 492, 156, 66, r=16, fill=SURFACE2, stroke=OUTLINE),
        text(96, 520, "اسکنر IP تمیز", size=12.5, fill=INK, anchor="middle", weight=600),
        text(96, 540, "VLESS", size=10, fill=PURPLE, anchor="middle"),
        rect(186, 492, 156, 66, r=16, fill=SURFACE2, stroke=OUTLINE),
        text(264, 520, "شبکه جهانی", size=12.5, fill=INK, anchor="middle", weight=600),
        text(264, 540, "Heatmap", size=10, fill=SECONDARY, anchor="middle"),
    ]
    return frame("خانه", "".join(body), connected=True)


def fig_profiles() -> str:
    profiles = [
        ("🏡 خانه — وای‌فای", "Aether", PRIMARY, GREEN, "سالم"),
        ("📱 ایرانسل — سفر", "Shroudly", AMBER, GREEN, "سالم"),
        ("🌍 Geph نجات", "Geph5", GREEN, GREEN, "سالم"),
        ("🧪 VLESS آزمایشی", "VLESS", PURPLE, AMBER, "نیاز به بررسی"),
    ]
    body = [
        rect(18, 2, W - 36, 38, r=12, fill="#0B1830", stroke="#1B2742"),
        text(36, 26, "جستجو در پروفایل‌ها…", size=12, fill=INK_DIM),
    ]
    y = 56
    for name, engine, fg, dot, health in profiles:
        body.append(rect(18, y, W - 36, 78, r=16, fill=SURFACE2, stroke=OUTLINE))
        body.append(text(36, y + 30, name, size=13.5, fill=INK, weight=600))
        s, _ = chip(36, y + 42, engine, fg=fg)
        body.append(s)
        body.append(f'<circle cx="{W - 62}" cy="{y + 26}" r="4.5" fill="{dot}"/>')
        body.append(text(W - 72, y + 30, health, size=10.5, fill=dot, anchor="end"))
        body.append(text(W - 34, y + 62, "⋮", size=16, fill=INK_DIM, anchor="middle"))
        y += 92
    body += [
        pill_button(W / 2, y + 8, "＋ پروفایل جدید", w=180, h=42),
        text(W / 2, y + 72, "اشتراک‌ها هر ۶ ساعت داخل تونل به‌روز می‌شوند", size=10.5, fill=INK_DIM, anchor="middle"),
    ]
    return frame("پروفایل‌ها", "".join(body), connected=True)


def fig_engines() -> str:
    engines = [
        ("🔵", "Aether", "MASQUE · WARP · Tor", "عمومی و پایدار", PRIMARY),
        ("🟠", "Shroudly", "zapret2 · ByeByeDPI", "TLS فیلتر، TCP باز", AMBER),
        ("🟢", "Geph5", "رله Rust · ۸ توپولوژی", "وقتی همه‌چیز بسته است", GREEN),
        ("🟣", "VLESS", "بدون Xray · ۶ توپولوژی", "سرور شخصی · Cloudflare", PURPLE),
    ]
    body = [
        text(W / 2, 22, "همه از یک TUN و یک حافظه شبکه استفاده می‌کنند", size=11, fill=INK_DIM, anchor="middle"),
    ]
    y = 44
    for icon, name, sub, best, fg in engines:
        body.append(rect(18, y, W - 36, 108, r=18, fill=SURFACE2, stroke=fg + "44"))
        body.append(f'<circle cx="52" cy="{y + 38}" r="20" fill="{fg}22" stroke="{fg}" stroke-width="1.2"/>')
        body.append(text(52, y + 44, icon, size=18, anchor="middle"))
        body.append(text(86, y + 34, name, size=15, fill=INK, weight=700))
        body.append(text(86, y + 56, sub, size=11, fill=INK_DIM))
        body.append(text(36, y + 88, "بهترین برای: " + best, size=11, fill=fg))
        y += 122
    return frame("موتورها", "".join(body), connected=True)


def fig_aether() -> str:
    modes = [
        ("MASQUE-H3", "سریع‌ترین", GREEN),
        ("MASQUE-H2", "پایدار", GREEN),
        ("WARP", "سرعت بالا", PRIMARY),
        ("Tor", "ناشناسی", PURPLE),
        ("WARP-in-Tor", "ترکیبی", PURPLE),
        ("QUIC", "UDP بومی", SECONDARY),
    ]
    body = [
        text(W / 2, 20, "حالت اتصال Aether را انتخاب کن", size=11.5, fill=INK_DIM, anchor="middle"),
    ]
    for i, (name, sub, fg) in enumerate(modes):
        cx = 18 + (i % 2) * 168
        cy = 40 + (i // 2) * 104
        selected = i == 0
        body.append(rect(cx, cy, 156, 90, r=16, fill="#0B1830" if selected else SURFACE2,
                         stroke=fg if selected else OUTLINE, sw=1.8 if selected else 1))
        body.append(text(cx + 78, cy + 38, name, size=13, fill=INK, anchor="middle", weight=700))
        body.append(text(cx + 78, cy + 62, sub, size=10.5, fill=fg, anchor="middle"))
    body += [
        rect(18, 366, W - 36, 58, r=14, fill="#0B1830", stroke="#24365E"),
        text(36, 390, "Wired Lines · حالت کم‌مصرف", size=12, fill=INK, weight=600),
        text(36, 410, "اتصال پس از قطعی خودکار ادامه می‌یابد", size=10, fill=INK_DIM),
        toggle(W - 74, 384, on=True),
        pill_button(W / 2, 448, "اتصال", w=150, h=44),
    ]
    return frame("Aether", "".join(body), connected=False)


def fig_shroudly() -> str:
    presets = ["AutoPilot", "dpi_ssl_auto", "tls_mod", "fake_tls", "split_1", "multisplit"]
    body = [
        rect(18, 2, W - 36, 66, r=16, fill="#13203C", stroke=AMBER + "55"),
        text(36, 30, "🧠 AutoPilot فعال است", size=13.5, fill=AMBER, weight=700),
        text(36, 52, "بهترین پریست بر اساس نوع فیلترینگ شبکه", size=10.5, fill=INK_DIM),
    ]
    y = 84
    for i, p in enumerate(presets):
        s, w = chip(18 + (i % 2) * 172, y + (i // 2) * 40, p, fg=AMBER if i == 0 else INK_DIM,
                    bg="#13203C" if i == 0 else SURFACE2)
        body.append(s)
    body += [
        rect(18, 216, W - 36, 72, r=16, fill=SURFACE2, stroke=OUTLINE),
        text(36, 246, "Low-Data DNS Standby", size=13, fill=INK, weight=600),
        text(36, 268, "در حالت داده کم، DNS را نگه می‌دارد", size=10.5, fill=INK_DIM),
        toggle(W - 74, 238, on=True),
        rect(18, 302, W - 36, 72, r=16, fill=SURFACE2, stroke=OUTLINE),
        text(36, 332, "حداکثر عملیات (MAX_OPS)", size=13, fill=INK, weight=600),
        text(36, 354, "۱۶ · از گرامر DSL بومی پیروی می‌کند", size=10.5, fill=INK_DIM),
        pill_button(W / 2, 398, "اجرای پریست", w=160, h=44, fill=AMBER, fg="#221200"),
    ]
    return frame("Shroudly", "".join(body), connected=False)


def fig_geph5() -> str:
    topos = [
        ("🆘 نجات", "همه‌چیز بسته است", GREEN, True),
        ("⚡ سریع", "ترافیک روزمره", GREEN, False),
        ("🛡 خصوصی", "چندین رله", PURPLE, False),
        ("🌐 پل‌دار", "پشت فیلتر شدید", PRIMARY, False),
    ]
    body = [
        text(W / 2, 20, "توپولوژی Geph5 را انتخاب کن", size=11.5, fill=INK_DIM, anchor="middle"),
    ]
    y = 40
    for name, sub, fg, selected in topos:
        body.append(rect(18, y, W - 36, 84, r=16, fill="#0B1830" if selected else SURFACE2,
                         stroke=fg if selected else OUTLINE, sw=1.8 if selected else 1))
        body.append(text(36, y + 36, name, size=14, fill=INK, weight=700))
        body.append(text(36, y + 60, sub, size=11, fill=INK_DIM))
        if selected:
            body.append(f'<circle cx="{W - 46}" cy="{y + 42}" r="9" fill="{fg}"/>')
            body.append(f'<path d="M {W - 51} {y + 42} l 3.5 3.5 l 6.5 -7" stroke="#04121F" stroke-width="2" fill="none"/>')
        y += 98
    body += [
        rect(18, 436, W - 36, 54, r=14, fill="#0B1830", stroke="#24365E"),
        text(36, 458, "اتصال اضطراری خودکار", size=12, fill=INK, weight=600),
        text(36, 478, "وقتی موتورهای دیگر قطع شوند", size=10, fill=INK_DIM),
        toggle(W - 74, 452, on=True),
        pill_button(W / 2, 510, "اتصال Geph", w=160, h=44, fill=GREEN, fg="#04121F"),
    ]
    return frame("Geph5", "".join(body), connected=False)


def fig_vless_scanner() -> str:
    rows = [
        ("104.18.32.7", "18ms", "200", "CF-Ray ✓", GREEN),
        ("172.64.33.4", "24ms", "200", "CF-Ray ✓", GREEN),
        ("104.21.6.112", "61ms", "403", "بدون Cloudflare", RED),
    ]
    body = [
        rect(18, 2, W - 36, 52, r=14, fill="#0B1830", stroke="#24365E"),
        text(36, 33, "UUID: 3f2b…-…-9c1a", size=12, fill=INK, weight=600),
        text(W - 34, 33, "vless://", size=11, fill=PURPLE, anchor="end"),
        text(W / 2, 78, "نتایج اسکن · Cloudflare ایران", size=11, fill=INK_DIM, anchor="middle"),
    ]
    y = 94
    for ip, ttfb, code, note, fg in rows:
        body.append(rect(18, y, W - 36, 68, r=14, fill=SURFACE2, stroke=fg + "44"))
        body.append(text(36, y + 28, ip, size=12.5, fill=INK, weight=600))
        body.append(text(36, y + 50, note, size=10, fill=INK_DIM))
        body.append(text(W - 34, y + 28, f"{code} · {ttfb}", size=11, fill=fg, anchor="end"))
        y += 80
    body += [
        rect(18, y + 4, W - 36, 52, r=14, fill="#0B1830", stroke="#24365E"),
        text(36, y + 26, "لیست IP تمیز", size=12, fill=INK, weight=600),
        text(36, y + 46, "هر ۶ ساعت خودکار به‌روز می‌شود", size=10, fill=INK_DIM),
        pill_button(W / 2, y + 76, "اعمال در پروفایل", w=180, h=44, fill=PURPLE, fg="#12041F"),
    ]
    return frame("VLESS · اسکنر IP", "".join(body), connected=True)


def fig_global() -> str:
    body = [
        text(W / 2, 20, "نقشه سلامت اینترنت · ایران", size=11.5, fill=INK_DIM, anchor="middle"),
    ]
    colors = [
        [GREEN, GREEN, AMBER, GREEN, RED, AMBER, GREEN, GREEN],
        [GREEN, AMBER, AMBER, RED, RED, AMBER, GREEN, AMBER],
        [GREEN, GREEN, GREEN, AMBER, RED, AMBER, AMBER, GREEN],
        [GREEN, GREEN, AMBER, AMBER, RED, RED, AMBER, GREEN],
    ]
    cell = 36
    for r, row in enumerate(colors):
        for c, color in enumerate(row):
            body.append(
                f'<rect x="{24 + c * 39}" y="{40 + r * 39}" width="{cell}" height="{cell}" '
                f'rx="7" fill="{color}" opacity="0.82"/>'
            )
    body += [
        text(W / 2, 214, "سبز = سالم · زرد = اختلال · قرمز = فیلتر", size=10, fill=INK_DIM, anchor="middle"),
    ]
    y = 238
    for name, tag, fg in (("وای‌فای خانه", "AUTO_SENSE ✓", GREEN), ("ایرانسل", "AUTO_SENSE ✓", AMBER)):
        body.append(rect(18, y, W - 36, 58, r=14, fill=SURFACE2, stroke=OUTLINE))
        body.append(text(36, y + 26, name, size=12.5, fill=INK, weight=600))
        body.append(text(36, y + 46, "حافظه جداگانه هر شبکه", size=10, fill=INK_DIM))
        body.append(text(W - 34, y + 36, tag, size=10.5, fill=fg, anchor="end"))
        y += 72
    body += [
        rect(18, y, W - 36, 72, r=16, fill="#0B1830", stroke="#24365E"),
        text(36, y + 30, "AUTO_SENSE", size=13, fill=SECONDARY, weight=700),
        text(36, y + 52, "IP · QUIC · مودم — خودکار می‌فهمد", size=10.5, fill=INK_DIM),
        toggle(W - 74, y + 24, on=True),
    ]
    return frame("شبکه جهانی", "".join(body), connected=True)


def fig_privacy() -> str:
    items = [
        ("بدون لاگ", "هیچ ترافیکی ذخیره نمی‌شود", True, GREEN),
        ("قفل DNS", "جلوگیری از نشت DNS", True, GREEN),
        ("BlockCheck زنده", "نشت را لحظه‌ای نشان می‌دهد", True, SECONDARY),
        ("کشتن اتصال", "قطع اضطراری یک‌تپه", False, INK_DIM),
    ]
    body = [
        rect(18, 2, W - 36, 58, r=16, fill="#0B1830", stroke=GREEN + "55"),
        text(36, 28, "🛡 حریم خصوصی", size=13.5, fill=GREEN, weight=700),
        text(36, 48, "همه‌چیز روی دستگاه شما می‌ماند", size=10.5, fill=INK_DIM),
    ]
    y = 76
    for name, sub, on, fg in items:
        body.append(rect(18, y, W - 36, 68, r=14, fill=SURFACE2, stroke=OUTLINE))
        body.append(text(36, y + 28, name, size=13, fill=INK, weight=600))
        body.append(text(36, y + 50, sub, size=10.5, fill=INK_DIM))
        body.append(toggle(W - 74, y + 22, on=on))
        y += 82
    body += [
        rect(18, y, W - 36, 56, r=14, fill="#0B1830", stroke="#24365E"),
        text(36, y + 24, "مانیتور نشت اطلاعات", size=12, fill=INK, weight=600),
        text(36, y + 44, "۰ نشت در ۳۰ روز گذشته", size=10.5, fill=GREEN),
    ]
    return frame("حریم خصوصی", "".join(body), connected=True)


def fig_widgets() -> str:
    body = [
        text(W / 2, 20, "ویجت صفحه اصلی", size=11, fill=INK_DIM, anchor="middle"),
        # widget mock
        rect(28, 36, W - 56, 116, r=20, fill="#0B1830", stroke=PRIMARY + "55"),
        orb(76, 94, 26, color=GREEN, label=""),
        text(118, 84, "Arena VPN", size=15, fill=INK, weight=700),
        text(118, 106, "متصل · Aether MASQUE-H3", size=10.5, fill=GREEN),
        text(118, 126, "۱۲ms · بدون نشت", size=10, fill=INK_DIM),
        text(288, 100, "⋮", size=18, fill=INK_DIM, anchor="middle"),
        text(W / 2, 184, "کاشی تنظیمات سریع", size=11, fill=INK_DIM, anchor="middle"),
        # quick-settings tile mock
        rect(28, 200, 150, 92, r=18, fill="#0B1830", stroke=GREEN + "55"),
        f'<circle cx="60" cy="232" r="14" fill="{GREEN}"/>',
        text(88, 238, "Arena", size=13, fill=INK, weight=700),
        text(48, 272, "قطع اتصال", size=11, fill=INK_DIM),
        rect(192, 200, 140, 92, r=18, fill=SURFACE2, stroke=OUTLINE),
        text(262, 238, "AutoPilot", size=13, fill=INK, anchor="middle", weight=600),
        text(262, 266, "روشن", size=10.5, fill=SECONDARY, anchor="middle"),
    ]
    y = 320
    steps = [
        "۱. نگه‌دار روی صفحه اصلی → ویجت‌ها",
        "۲. ویجت Arena را بکش",
        "۳. یک‌تپ: وصل / قطع",
    ]
    for s in steps:
        body.append(rect(28, y, W - 56, 52, r=12, fill=SURFACE2, stroke=OUTLINE))
        body.append(text(48, y + 32, s, size=12, fill=INK))
        y += 64
    return frame("ویجت‌ها و اتوماسیون", "".join(body), connected=True)


def fig_install() -> str:
    steps = [
        ("۱", "دانلود APK", "از صفحه Releases — فایل Arena-arm64-v8a-release.apk", PRIMARY),
        ("۲", "مجوز نصب", "تنظیمات → نصب از منابع ناشناخته برای مرورگر", AMBER),
        ("۳", "نصب و اجرا", "Play Protect ممکن است هشدار دهد — «به هر حال نصب کن»", GREEN),
    ]
    body = []
    y = 20
    for num, title, sub, fg in steps:
        body.append(rect(18, y, W - 36, 96, r=16, fill=SURFACE2, stroke=fg + "44"))
        body.append(f'<circle cx="52" cy="{y + 34}" r="18" fill="{fg}22" stroke="{fg}" stroke-width="1.4"/>')
        body.append(text(52, y + 40, num, size=15, fill=fg, anchor="middle", weight=700))
        body.append(text(84, y + 32, title, size=14, fill=INK, weight=700))
        body.append(text(36, y + 72, sub, size=10.5, fill=INK_DIM))
        y += 112
    body += [
        rect(18, y, W - 36, 62, r=14, fill="#0B1830", stroke="#24365E"),
        text(36, y + 26, "بدون نیاز به Google Play", size=12, fill=INK, weight=600),
        text(36, y + 46, "نصب مستقیم · بدون روت · بدون سرویس‌های گوگل", size=10, fill=INK_DIM),
    ]
    return frame("نصب", "".join(body), connected=False)


def fig_first_connect() -> str:
    body = [
        orb(W / 2, 120, 58, color=PRIMARY, label="آماده اتصال", sub="Aether · AutoPilot"),
        # VPN permission dialog
        rect(28, 226, W - 56, 168, r=18, fill="#101B36", stroke="#2C3F68"),
        text(W / 2, 262, "درخواست اتصال VPN", size=14, fill=INK, anchor="middle", weight=700),
        text(W / 2, 290, "آرنا می‌خواهد یک اتصال VPN برقرار کند", size=11, fill=INK_DIM, anchor="middle"),
        text(W / 2, 312, "این شبکه می‌تواند ترافیک دستگاه شما را ببیند.", size=10, fill=INK_DIM, anchor="middle"),
        pill_button(120, 332, "مجاز", w=110, h=40, fill=GREEN, fg="#04121F", size=13),
        pill_button(240, 332, "رد", w=110, h=40, fill="#22314F", fg=INK, size=13),
        text(W / 2, 430, "✔ اولین اتصال — چند نکته", size=12.5, fill=INK, anchor="middle", weight=600),
    ]
    tips = [
        "AutoPilot بهترین موتور را خودکار انتخاب می‌کند",
        "هر شبکه حافظه جداگانه دارد",
        "از ویجت هم می‌توانی وصل شوی",
    ]
    y = 452
    for t in tips:
        body.append(rect(36, y, W - 72, 44, r=12, fill=SURFACE2, stroke=OUTLINE))
        body.append(text(52, y + 28, "• " + t, size=10.5, fill=INK))
        y += 54
    return frame("اولین اتصال", "".join(body), connected=False)



def fig_play_protect_warning() -> str:
    dialog = (
        rect(34, 150, W - 68, 300, r=22, fill="#15203C", stroke="#2C3F68", sw=1.5)
        + f'<circle cx="{W / 2}" cy="212" r="30" fill="{AMBER}22" stroke="{AMBER}" stroke-width="1.5"/>'
        + text(W / 2, 222, "🛡", size=26, anchor="middle")
        + text(W / 2, 272, "سپر گوگل (Play Protect)", size=15, fill=INK, anchor="middle", weight=700)
        + text(W / 2, 302, "این برنامه ممکن است مضر باشد", size=12.5, fill=INK_DIM, anchor="middle")
        + text(W / 2, 330, "برنامه‌های ناشناخته می‌توانند داده‌های دستگاه", size=10.5, fill=INK_DIM, anchor="middle")
        + text(W / 2, 352, "شما را تغییر دهند یا آسیب بزنند.", size=10.5, fill=INK_DIM, anchor="middle")
        + pill_button(W / 2 - 78, 380, "نصب نشود", w=132, h=42, fill="#22314F", fg=INK, size=13)
        + pill_button(W / 2 + 78, 380, "جزئیات بیشتر", w=132, h=42, fill="none", fg=PRIMARY, size=13)
    )
    body = (
        text(W / 2, 40, "در حال نصب Arena…", size=12, fill=INK_DIM, anchor="middle")
        + rect(40, 70, W - 80, 64, r=14, fill=SURFACE2, stroke=OUTLINE)
        + text(60, 108, "Arena-arm64-v8a-release.apk", size=11, fill=INK)
        + dialog
    )
    return frame("نصب برنامه", body, connected=False)


def fig_play_protect_allow() -> str:
    dialog = (
        rect(34, 120, W - 68, 372, r=22, fill="#15203C", stroke="#2C3F68", sw=1.5)
        + f'<circle cx="{W / 2}" cy="180" r="28" fill="{RED}22" stroke="{RED}" stroke-width="1.5"/>'
        + text(W / 2, 190, "⚠", size=24, anchor="middle")
        + text(W / 2, 236, "جزئیات بیشتر", size=15, fill=INK, anchor="middle", weight=700)
    )
    notes = [
        "این برنامه از منبعی ناشناخته نصب شده است.",
        "Play Protect برنامه‌های ناشناس را بررسی می‌کند.",
        "اگر به منبع دانلود اعتماد دارید، می‌توانید",
        "ادامه دهید — Arena متن‌باز و قابل راستی‌آزمایی است.",
    ]
    y = 268
    for note in notes:
        dialog += text(W / 2, y, note, size=10.5, fill=INK_DIM, anchor="middle")
        y += 24
    dialog += (
        pill_button(W / 2, 380, "به‌هرحال نصب کن", w=180, h=44, fill=GREEN, fg="#04121F", size=13.5)
        + pill_button(W / 2, 434, "انصراف", w=180, h=40, fill="#22314F", fg=INK, size=13)
    )
    body = (
        text(W / 2, 40, "در حال نصب Arena…", size=12, fill=INK_DIM, anchor="middle")
        + rect(40, 70, W - 80, 36, r=12, fill=SURFACE2, stroke=OUTLINE)
        + dialog
    )
    return frame("نصب برنامه", body, connected=False)


# ── hero banner for README ───────────────────────────────────────────────────


def fig_hero() -> str:
    w, h = 1200, 300
    return "".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
            '<defs>',
            '<linearGradient id="hbg" x1="0" y1="0" x2="1" y2="1">'
            '<stop offset="0%" stop-color="#0B1226"/><stop offset="55%" stop-color="#0D1B38"/>'
            '<stop offset="100%" stop-color="#061021"/></linearGradient>',
            '<radialGradient id="hglow" cx="18%" cy="30%" r="55%">'
            '<stop offset="0%" stop-color="#38BDF8" stop-opacity="0.30"/>'
            '<stop offset="100%" stop-color="#38BDF8" stop-opacity="0"/></radialGradient>',
            '<radialGradient id="hglow2" cx="86%" cy="80%" r="45%">'
            '<stop offset="0%" stop-color="#A855F7" stop-opacity="0.22"/>'
            '<stop offset="100%" stop-color="#A855F7" stop-opacity="0"/></radialGradient>',
            "</defs>",
            f'<rect width="{w}" height="{h}" rx="24" fill="url(#hbg)"/>',
            f'<rect width="{w}" height="{h}" rx="24" fill="url(#hglow)"/>',
            f'<rect width="{w}" height="{h}" rx="24" fill="url(#hglow2)"/>',
            # circuit lines
            '<g stroke="#1E2F52" stroke-width="1.5" fill="none" opacity="0.7">',
            '<path d="M 0 230 H 240 Q 280 230 280 190 V 120 Q 280 80 320 80 H 520"/>',
            '<path d="M 1200 60 H 980 Q 940 60 940 100 V 180 Q 940 220 900 220 H 700"/>',
            '<path d="M 0 120 H 120 Q 160 120 160 160 V 260"/>',
            "</g>",
            '<g fill="#22D3EE" opacity="0.8"><circle cx="280" cy="190" r="4"/><circle cx="940" cy="100" r="4"/><circle cx="160" cy="160" r="4"/></g>',
            # orb mark
            orb(170, 150, 74, color=PRIMARY, label=""),
            f'<path d="M 178 106 L 142 162 H 168 L 158 200 L 200 142 H 174 Z" fill="#EAF6FF" opacity="0.92"/>',
            # wordmark
            text(300, 132, "Arena VPN", size=58, fill="#F2F8FF", weight=800),
            text(302, 178, "وقتی اینترنت می‌برد، Arena می‌ماند", size=25, fill="#9CC7F5", weight=600),
            text(302, 218, "چهار موتور مستقل · بدون روت · بدون Xray · متن‌باز", size=18, fill="#7E96BF"),
            # engine dots
        ]
        + [
            f'<circle cx="{330 + i * 56}" cy="252" r="9" fill="{c}"/>'
            for i, c in enumerate((PRIMARY, AMBER, GREEN, PURPLE))
        ]
        + [
            text(570, 258, "Aether · Shroudly · Geph5 · VLESS", size=16, fill="#6E86AE"),
            "</svg>",
        ]
    )


# ── registry ─────────────────────────────────────────────────────────────────

FIGURES = {
    "hero.svg": fig_hero,
    "home.svg": fig_home,
    "profiles.svg": fig_profiles,
    "engines.svg": fig_engines,
    "aether.svg": fig_aether,
    "shroudly.svg": fig_shroudly,
    "geph5.svg": fig_geph5,
    "vless-scanner.svg": fig_vless_scanner,
    "global.svg": fig_global,
    "privacy.svg": fig_privacy,
    "widgets.svg": fig_widgets,
    "install-hero.svg": fig_install,
    "play-protect-warning.svg": fig_play_protect_warning,
    "play-protect-allow.svg": fig_play_protect_allow,
    "first-connect.svg": fig_first_connect,
}

FIG_META = {
    "hero.svg": ("بنر آرنا", "سربرگ README"),
    "home.svg": ("صفحه اصلی", "خانه، اورب اتصال، انتخاب موتور و آمار زنده — فصل ۰۳"),
    "profiles.svg": ("پروفایل‌ها", "فهرست پروفایل‌ها با چیپ موتور و سلامت — فصل ۰۴"),
    "engines.svg": ("موتورها", "مقایسه چهار موتور در یک نگاه — فصل ۰۵"),
    "aether.svg": ("Aether", "شبکه مودهای اتصال — فصل ۰۶"),
    "shroudly.svg": ("Shroudly", "پریست‌ها و AutoPilot — فصل ۰۷"),
    "geph5.svg": ("Geph5", "انتخاب توپولوژی — فصل ۰۸"),
    "vless-scanner.svg": ("اسکنر VLESS", "نتایج اسکن IP تمیز — فصل ۰۹"),
    "global.svg": ("شبکه جهانی", "نقشه سلامت اینترنت و AUTO_SENSE — فصل ۱۰"),
    "privacy.svg": ("حریم خصوصی", "مرکز حریم خصوصی و BlockCheck — فصل ۱۱"),
    "widgets.svg": ("ویجت‌ها", "ویجت صفحه اصلی و کاشی سریع — فصل ۱۲"),
    "install-hero.svg": ("نصب", "دانلود و نصب APK — فصل ۰۱"),
    "play-protect-warning.svg": ("سپر گوگل — هشدار", "گفت‌وگوی Play Protect — فصل ۰۱ و ۱۳"),
    "play-protect-allow.svg": ("سپر گوگل — نصب به‌هرحال", "مسیر نصب به‌هرحال — فصل ۰۱ و ۱۳"),
    "first-connect.svg": ("اولین اتصال", "مجوز VPN و شروع کار — فصل ۰۲"),
}


def build_all() -> "dict[str, str]":
    return {name: fn() for name, fn in FIGURES.items()}


def main(argv: "list[str]") -> int:
    check = "--check" in argv
    built = build_all()
    drift = []
    os.makedirs(OUT_DIR, exist_ok=True)
    for name, svg in built.items():
        path = os.path.join(OUT_DIR, name)
        if check:
            if not os.path.isfile(path):
                drift.append(f"missing: {name}")
            else:
                with open(path, encoding="utf-8") as fh:
                    if fh.read() != svg:
                        drift.append(f"stale: {name}")
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(svg)
    if check:
        if drift:
            for line in drift:
                print(f"FAIL {line}")
            print(f"figures: {len(drift)} problem(s) — run scripts/gen-ui-figures.py")
            return 1
        print(f"figures: {len(built)} SVG figure(s) in sync with scripts/gen-ui-figures.py")
        return 0
    print(f"figures: wrote {len(built)} SVG file(s) to {os.path.relpath(OUT_DIR, ROOT)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
