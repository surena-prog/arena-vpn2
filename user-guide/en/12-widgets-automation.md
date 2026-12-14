<p align="center" style="font-size:42px; margin:4px 0;">🧩</p>

# 12 — Widgets & Automation

<div style="background:linear-gradient(135deg,#F5F3FF 0%,#EDE9FE 50%,#DDD6FE 100%); border:1px solid #DDD6FE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#5B21B6;">

**Without opening the app — one tap to connect** ⚡<br/>
<span style="font-size:11px;">Widgets, quick tile & Tasker — for pros</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 4 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Beginner → Advanced</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Widgets — 2×2 & 1×1
- Quick Settings tile
- Tasker / Automation — 3 main Intents
- Ready recipes — home, night, Instagram

</div>

---

## 📱 Widgets — on Home screen

<div align="center">

| Widget | Size | Does | When? |
|:---|:---|:---|:---|
| 🔘 **Control** | 2×2 | Connect / disconnect + live status | Default ⭐ |
| 📊 **Compact** | 1×1 | Just connect button | Small |

</div>

<p align="center" style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:10px; padding:8px; font-size:12px;">Add: `Long-press Home → Widgets → Arena` — drag to screen 📌</p>

<div style="background:#EFF6FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px;">

💡 Widget shows live status — no need to open app to know if connected.

</div>

---

## ⚡ Quick Settings tile

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px; text-align:center;">

`Pull down → Edit (✏️) → add Arena tile`<br/>
<span style="font-size:13px; color:#1E40AF;">One tap = connect / disconnect — without opening app 🎯</span>

</div>

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:10px 14px; border-radius:10px; margin:10px 0;">

🔋 Tile uses no battery — just sends an Intent.

</div>

---

## 🤖 Tasker / Automation

<div style="background:#FEFCE8; border-left:4px solid #EAB308; padding:12px 14px; border-radius:10px;">

**3 main Actions:**

<div align="center">

| Action | Does | Icon |
|:---|:---|:---:|
| `com.arena.vpn.CONNECT` | Connect | 🔵 |
| `com.arena.vpn.DISCONNECT` | Disconnect | ⚪️ |
| `com.arena.vpn.TOGGLE` | Toggle | ↕️ |

</div>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:12px; margin:10px 0;">

**Ready recipes:**

- 🏠 `Tasker → Wi-Fi Connected (home) → CONNECT` → auto at home
- 🌙 `Time 23:00 → DISCONNECT` → nights off — morning CONNECT
- 📱 `App Launched (Instagram) → CONNECT` → only for Instagram

> Same Intents work with MacroDroid & Automate.

</div>

<div align="center">

![Widgets](../images/widgets.svg)

<sub><bdi dir="ltr">widgets.svg</bdi> — Widgets — home-screen widget and quick tile</sub>

</div>

<div align="center" style="margin:16px 0;">

<a href="./13-troubleshooting.md" style="background:linear-gradient(90deg,#8B5CF6,#06B6D4); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Troubleshooting →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Privacy](./11-privacy.md) · [Troubleshooting ➡️](./13-troubleshooting.md) · Chapter 12 of 17

</div>
