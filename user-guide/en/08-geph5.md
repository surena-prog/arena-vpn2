<p align="center" style="font-size:42px; margin:4px 0;">🟢</p>

# 08 — Geph5: Emergency Rescue

<div style="background:linear-gradient(135deg,#ECFDF5 0%,#D1FAE5 50%,#A7F3D0 100%); border:1px solid #6EE7B7; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#065F46;">

Rust relay with 8 topologies — when everything else is blocked, this one gets through 🆘<br/>
<span style="font-size:11px;">Slower but resilient — for blackout days</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 4 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Beginner</span> <span style="background:#FEF3C7; border:1px solid #FDE68A; padding:6px 14px; border-radius:20px; font-size:12px; color:#92400E;">🆘 Only when needed</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- When to turn on Geph5
- 8 topologies — direct to Shroudly → Geph5
- Settings & battery
- Field notes

</div>

---

## 🆘 When Geph5?

<div style="background:#FEF2F2; border:1px solid #FECACA; border-radius:12px; padding:14px; text-align:center;">

**When Aether & Shroudly both fail** — e.g. nationwide disruption or new overnight filter.<br/>
Geph5 uses multi-layer relay paths — slower but gets through.

</div>

---

## 🧩 8 topologies

<div align="center">

| Topology | Path | When? |
|:---|:---|:---|
| ① Direct | Direct to relay | Default — simple |
| ② Shroudly → Geph5 | Bypass + relay | SNI blocked |
| ③ Aether → Geph5 | Carry + relay | Tunnel in tunnel |
| ④–⑧ Auto | AutoPilot picks best | Leave on Auto ✅ |

</div>

<div style="background:#EFF6FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px;">

💡 **No need to pick manually** — leave on Auto; AutoPilot measures which topology passes on this ISP.

</div>

---

## ⚙️ Settings

<p align="center" style="font-size:12px; color:#065F46;">`Profile → Engine: Geph5 → Topology: Auto` — that's it!</p>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

- **Geph5 account** auto-created — no signup
- **Exit:** multi-country — auto picks nearest open
- **Geph port** `1824` — auto checked

</div>

<div style="background:#FFFBEB; border-left:4px solid #F59E0B; padding:10px 14px; border-radius:10px; margin:10px 0;">

🔋 Geph5 uses a bit more battery — turn on only when needed; daily use on Aether.

</div>

---

## 💡 Field notes

<div style="background:#F0FDF4; border:1px solid #BBF7D0; border-radius:10px; padding:12px;">

- If Geph5 stalls → try Shroudly → Geph5 — combo often passes
- For voice/video Aether is better — Geph5 for chat & emergency web

</div>


---

## 💡 Inspiration & Innovation — Rescue When All Is Blocked

<div style="background:#F0FDF4; border:1px solid #86EFAC; border-radius:12px; padding:14px; margin:12px 0;">

**Core:** Geph (geph.io) + mizaru2/MelPoW — Rust relay with blind RSA token + Lantern/Psiphon (rescue) + Tor Snowflake (fronting).

**What we did better:**

| Addition | Why better |
|:---|:---|
| **Full PIE isolate (libgeph5.so separate)** | Raw: Geph crash killed app. Ours: each engine isolated — Aether survives. |
| **8 topologies + 4 fronting + PriorityRace** | Raw: one path. We race 8 topologies, remember winner per network. |
| **GP-03.2 hardening for Iran** | DoH-over-SOCKS5, QUIC :443 fast-drop, .ir bypass, isolated mapdns. |
| **24-digit backup + pre-mint** | Raw: heavy PoW daily. We pre-mint tomorrow's token — morning instant. |

> Details in [Ch 16](./16-inspirations.md#3-geph5--when-everything-else-is-blocked) 💡

</div>


<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Geph5 — 8 lifeline topologies + status**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`geph5.png` — Emergency but reliable — when others fail

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

geph5.png · `images/geph5.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./09-vless.md" style="background:linear-gradient(90deg,#22C55E,#059669); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Light VLESS →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Shroudly](./07-shroudly.md) · [VLESS ➡️](./09-vless.md) · Chapter 08 of 17

</div>
