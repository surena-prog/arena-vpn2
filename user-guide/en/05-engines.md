<p align="center" style="font-size:42px; margin:4px 0;">⚙️</p>

# 05 — Engines at a Glance: Which When?

<div style="background:linear-gradient(135deg,#F5F3FF 0%,#EDE9FE 50%,#DDD6FE 100%); border:1px solid #DDD6FE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#5B21B6;">

Arena has four independent engines — all share one `TUN (198.18.0.1/24)` and per-network memory.

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 6 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Intermediate</span> <span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">🧠 AutoPilot auto</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Quick compare — each engine in one line
- Traffic path — from app to Internet
- AutoPilot — pre-connect autopilot
- Special combos — when one is not enough

</div>

---

## 🏎️ Quick compare

<div align="center">

| Engine | One line | ⭐ Best for | Speed | Stability |
|:---|:---|:---|:---:|:---:|
| 🔵 **Aether** | MASQUE H3/H2, WARP, Tor | General, stable | ⚡⚡⚡⚡ | ⭐⭐⭐⭐⭐ |
| 🟠 **Shroudly** | C11 zapret2+ByeByeDPI | When TLS filtered but TCP open | ⚡⚡⚡ | ⭐⭐⭐⭐ |
| 🟢 **Geph5** | Rust relay, 8 topologies | When all blocked — rescue 🆘 | ⚡⚡ | ⭐⭐⭐⭐⭐ |
| 🟣 **VLESS** | No Xray, 6 topologies, IP scanner | Personal server / Cloudflare | ⚡⚡⚡⚡ | ⭐⭐⭐ |

</div>

> [!TIP]
> 💡 **New here?** Leave on `Aether → AutoPilot` — Arena picks the best.

---

## 🗺️ Traffic path

```mermaid
flowchart LR
  App["📱 Apps"] --> TUN[("🔐 TUN<br/>198.18.0.1")]
  TUN --> A["🔵 Aether"]
  TUN --> S["🟠 Shroudly"]
  TUN --> G["🟢 Geph5"]
  TUN --> V["🟣 VLESS"]
  A --> NET["🌐 Internet"]
  S --> NET
  G --> NET
  V --> NET
  style TUN fill:#1E293B,stroke:#38BDF8,color:#fff
  style NET fill:#DCFCE7,stroke:#16A34A
```

<div style="text-align:center; font-size:11px; color:#64748B; margin:6px 0;">

All share one private road — engine just changes the driver.

</div>

---

## 🤖 AutoPilot

<div style="background:#FEFCE8; border-left:4px solid #EAB308; padding:12px 14px; border-radius:10px;">

**On by default ✅** — before each connect:

1. Identifies network in `≤1.5s` (MCI? Irancell? Home Wi-Fi?) — no location permission 🔍
2. Ranks each engine — fastest wins 🏆
3. Saves per-network result (Home Wi-Fi ≠ Irancell) — next time faster

</div>

<div style="background:#F0FDF4; border:1px solid #BBF7D0; border-radius:10px; padding:10px; text-align:center; margin:10px 0; font-size:12px;">

🧠 Per-network memory lasts 30 days — remembers yesterday's winner.

</div>

---

## 🔗 Special combos

<div align="center">

| Combo | Does | When? |
|:---|:---|:---|
| 🟠→🔵 Shroudly → WARP | Bypass + Cloudflare exit | SNI blocked + streaming |
| 🟠→🟢 Shroudly → Geph5 | Bypass + multi-layer rescue | Severe disruption |
| 🧠 Hybrid Smart | 95% direct, only sanctioned via foreign | Speed + access |
| 🟣→🔵 VLESS → Aether | Double-VPN — tunnel in tunnel | More privacy |

</div>

<div style="background:#EFF6FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px;">

💡 **Recommended for most of Iran:** Aether + Shroudly Auto or Hybrid Smart — fast & open.

</div>

<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Engines — 4 cards + combos**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`engines.png` — Which to pick when — one glance

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

engines.png · `images/engines.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./06-aether.md" style="background:linear-gradient(90deg,#0EA5E9,#8B5CF6); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Deep dive: Aether →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Profiles](./04-profiles.md) · [Aether ➡️](./06-aether.md) · Chapter 05 of 17

</div>
