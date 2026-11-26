<p align="center" style="font-size:42px; margin:4px 0;">🔑</p>

# 02 — First Connection in 60 Seconds

<div style="background:linear-gradient(135deg,#ECFDF5 0%,#D1FAE5 50%,#A7F3D0 100%); border:1px solid #6EE7B7; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#065F46;">

**Assume:** Arena is installed. You just want to **connect** — no special settings. ⏱ 60 seconds!

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 4 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Beginner</span> <span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">🎯 Hands-on — step by step</span>

</div>

<div style="text-align:center; margin:14px 0;">

<svg width="56" height="56" viewBox="0 0 56 56"><circle cx="28" cy="28" r="18" fill="none" stroke="#38BDF8" stroke-width="2" opacity="0.32"><animate attributeName="r" values="18;26;18" dur="2.2s" repeatCount="indefinite"/><animate attributeName="opacity" values="0.32;0;0.32" dur="2.2s" repeatCount="indefinite"/></circle><circle cx="28" cy="28" r="11" fill="#0EA5E9" opacity="0.95"/><circle cx="28" cy="28" r="4" fill="white" opacity="0.95"/></svg>

<div style="font-size:11px; color:#64748B; margin-top:6px;">Live status — pulsing dot means tunnel is up</div>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Prepare a profile — three fast ways
- Tap the orbital button — three color states
- Verify — speed, timer & leak test
- Didn't connect? 4 quick steps
- What is Proxy-Only?

</div>

---

## 🪜 Step by step

### ① Prepare a profile

Arena needs a profile to connect. Pick one:

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

<div align="center">

| Have? | Do | ⏱ |
|:---|:---|:---:|
| QR from friend/channel | `Profiles → + → Scan QR` 📷 | 10s |
| Copied `vless://` or `aether://` | `+ → Paste` 📋 | 5s |
| Nothing yet | `Profiles → + → Suggestions` → sample `Aether/WARP` ✨ | 15s |

</div>

</div>

<div style="background:#F0F9FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px; margin:10px 0;">

💡 Editor has 4 tabs (General / Engine / Network / Advanced) — nothing saves until **Save**.

</div>

---

### ② Tap the orbital button

On **Home**, tap the big center button:

<div align="center">

| State | What you see | Meaning |
|:---|:---|:---|
| ⚪️ Grey | Button off | Disconnected — ready |
| 🔵 Glowing blue + sonar | Two waves + orbital arcs | Connecting — AutoPilot racing |
| 🟢 Green + ✓ | White tick on green | Connected! 🎉 |

</div>

<div style="background:linear-gradient(90deg,#ECFEFF,#F0FDF4); border:1px solid #A5F3FC; border-radius:12px; padding:12px; text-align:center; margin:10px 0;">

**Glass pod below button:** status + timer `⏱ 00:12:34` + Exit IP (tap to copy 📋)

</div>

---

### ③ Verify ✅

<div style="background:#EFF6FF; border-left:4px solid #3B82F6; padding:12px 14px; border-radius:10px;">

- Download / upload numbers & sparkline move? 📈 → traffic flows
- Bottom: **Leak Tests → Run** → all three `DNS ✓ &nbsp; IPv4 ✓ &nbsp; IPv6 ✓` → congrats! 🎉
- Timer ticks and Exit IP is stable — tunnel is steady

</div>

---

## 😵 Didn't connect? — 4 quick steps

<div style="background:#FEF2F2; border:1px solid #FECACA; border-radius:12px; padding:14px;">

**1. Wait 10s** — AutoPilot races multiple paths ⏳

**2. Check leak test:** see `10.10.34.*`? That's the ISP block page.

**3. Switch engine:** `Dock → Engine: Shroudly` and retry 🔄 — each network loves its own trick.

**4. Still no?** → [Troubleshooting](./13-troubleshooting.md) 🛠️

</div>

---

## 🔌 Proxy-Only — when to use?

<div style="background:#FFF7ED; border-left:4px solid #F97316; padding:12px 14px; border-radius:10px;">

If you don't want the whole phone in tunnel:

> `Global Network → Mode: Proxy-Only (127.0.0.1:10808)`

Only apps pointed to proxy go through — rest stays direct. Great for browser or single app.

</div>

<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Home — orbital button + glass pod + telemetry**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`first-connect.png` — From picking a profile to verifying Exit IP — all in one screen

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

first-connect.png · `images/first-connect.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./03-home.md" style="background:linear-gradient(90deg,#0EA5E9,#06B6D4); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Meet Home →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Install](./01-install.md) · [Home ➡️](./03-home.md) · Chapter 02 of 17

</div>
