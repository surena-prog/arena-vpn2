<p align="center" style="font-size:42px; margin:4px 0;">🛡️</p>

# 11 — Privacy & Security

<div style="background:linear-gradient(135deg,#ECFDF5 0%,#D1FAE5 50%,#A7F3D0 100%); border:1px solid #6EE7B7; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#065F46;">

**We don't log — your exit is yours, not our server** 🔐<br/>
<span style="font-size:11px; color:#475569;">Arena has no server — it's a client; traffic never passes us</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 5 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Everyone</span> <span style="background:#FEF3C7; border:1px solid #FDE68A; padding:6px 14px; border-radius:20px; font-size:12px; color:#92400E;">🔒 No-log</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- What no-log means — where data lives
- Kill-Switch + leak test — one tap to be sure
- Crucial Android settings — Private DNS & battery
- What stays private, what doesn't

</div>

---

## 🔒 No-log means what?

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:14px 16px; border-radius:10px;">

- Exit is **yours** (Aether / VLESS / Geph5) — we have no server, so nothing to log 🏠
- On device: profiles encrypted as `JSON + AES-GCM` — even if phone shared, unreadable
- Per-network cache 30 days — only “which trick won”, not where you went
- Diagnostic log only in RAM & temporary — per session

</div>

> [!IMPORTANT]
> 🛡️ **No traffic passes our server — we ship an app, not a VPN service.** If someone says Arena logs, it's wrong.

---

## 🧪 Kill-Switch + leak test

<div align="center" style="background:linear-gradient(135deg,#0F172A 0%,#1E293B 50%,#334155 100%); color:#E2E8F0; border-radius:14px; padding:16px; border:1px solid #334155;">

<p style="font-size:13px; margin:2px 0;">`Home → Leak Tests → Run`</p>
<p style="font-size:20px; margin:6px 0;">`DNS ✓ &nbsp; IPv4 ✓ &nbsp; IPv6 ✓` = safe ✅</p>
<p style="font-size:12px; opacity:0.75;">`10.10.34.*` = ISP block page — traffic hit block ⚠️</p>
<p style="font-size:11px; opacity:0.6; margin-top:8px;">Kill-Switch = if VPN drops, internet cuts — no leak · `isLockdownEnabled` monitored</p>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:10px; padding:12px; margin:10px 0;">

**How to test?**
1. Connect → bottom of Home `Leak Tests → Run`
2. All three green → safe ✅
3. Red → Reconnect or switch engine

</div>

---

## ⚠️ Crucial Android settings — just two!

<div style="background:#FEF2F2; border:1px solid #FECACA; border-radius:12px; padding:14px;">

**1. Private DNS → Off or Automatic**

> Conflicts with Shroudly — if `DoT:853` on, it warns and DNS may leak.
>
> Path: `Settings → Network → Private DNS → Off`

**2. Battery: Arena → Unrestricted 🔋**

> Otherwise Android kills tunnel in background.
>
> `Xiaomi/HyperOS: Security → Autostart → Arena ✅` + lock in Recents 🔒<br/>
> `Samsung/OneUI: Battery → Never sleeping`

</div>

---

## 🔍 What stays private?

<div align="center">

| Thing | Status | Explain |
|:---|:---|:---|
| Real IP | Hidden ✅ | Exit IP seen, not home IP |
| DNS | Safe ✅ | Inside tunnel (`1.1.1.1`) |
| App traffic | In TUN ✅ | If Split Tunnel = all |
| Server logs | None ✅ | We have no server |
| Geo | Approximate ⚠️ | Exit shows exit country |

</div>


---

## 💡 Inspiration & Innovation — Honest Privacy, Not Slogans

<div style="background:#F0FDF4; border:1px solid #86EFAC; border-radius:12px; padding:14px; margin:12px 0;">

**Inspirations:** Mullvad / IVPN (no-log transparency) + Intra (DoH leak test) + Android isLockdownEnabled (honest Kill-Switch).

**Why Arena is more honest:**

| What we did | Why better / more honest |
|:---|:---|
| **No central server — egress is yours** | Many say "no log" but own servers. We have no server — exit is your Aether/VLESS/Geph5. |
| **Parallel DNS/IPv4/IPv6 leak test one tap** | Intra: DNS only. We: all three parallel + real Kill-Switch (isLockdownEnabled). |
| **No analytics, no account** | Psiphon/Lantern have accounts/analytics. We have none — even local tunnel log is short-lived & clearable. |

> Philosophy + Mullvad comparison in [Ch 16](./16-inspirations.md#5-network-tun--privacy) 💡

</div>


<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Privacy — no-log + leak test**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`privacy.png` — One tap to be sure — DNS/IPv4/IPv6 green? Safe!

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

privacy.png · `images/privacy.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./12-widgets-automation.md" style="background:linear-gradient(90deg,#22C55E,#06B6D4); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Widgets & Automation →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Global Network](./10-global-network.md) · [Widgets ➡️](./12-widgets-automation.md) · Chapter 11 of 17

</div>
