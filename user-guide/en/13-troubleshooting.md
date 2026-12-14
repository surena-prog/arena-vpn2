<p align="center" style="font-size:42px; margin:4px 0;">🛠️</p>

# 13 — Troubleshooting: When Something Fails

<div style="background:linear-gradient(135deg,#FFFBEB 0%,#FEF3C7 50%,#FDE68A 100%); border:1px solid #FDE68A; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#92400E;">

**Won't connect? Slow? Battery drain? — answers for all here** 🔍<br/>
<span style="font-size:11px; color:#B45309;">Start with quick table, then step-by-step — 90% solved here</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 8 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Everyone</span> <span style="background:#FEE2E2; border:1px solid #FECACA; padding:6px 14px; border-radius:20px; font-size:12px; color:#991B1B;">🚨 Urgent</span>

</div>

<div style="text-align:center; margin:10px 0;">

<span style="background:#DCFCE7; border:1px solid #86EFAC; padding:6px 12px; border-radius:20px; font-size:11px;">✅ First VPN permission</span> <span style="background:#FEF3C7; border:1px solid #FDE68A; padding:6px 12px; border-radius:20px; font-size:11px;">🔍 Then BlockCheck</span> <span style="background:#DBEAFE; border:1px solid #93C5FD; padding:6px 12px; border-radius:20px; font-size:11px;">💬 Finally logs</span> <span style="background:#FCE7F3; border:1px solid #F9A8D4; padding:6px 12px; border-radius:20px; font-size:11px;">🛡️ Play Protect</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Quick table — symptom → fix
- Stuck on Play Protect — full install fix
- Won't connect at all — 5 checks
- Connected but dead / slow / one site only
- Battery & tunnel killed
- Logs for support & clean restart

</div>

---

## 🚨 Quick table

<div align="center">

| Symptom | Try first | ⏱ |
|:---|:---|:---:|
| 🔴 Won't connect at all | VPN permission, profile, internet, Private DNS Off | 30s |
| 🟡 Connected but dead | Leak test `10.10.34.*`? → BlockCheck → VLESS scanner → Geph5 | 1m |
| 🐢 Slow / drops | 1-RTT ping, simple VLESS topology, MTU 1280 | 1m |
| 🎯 Only one site blocked | Hybrid Smart / ONLY-MODE | 30s |
| 📶 Wi-Fi yes, mobile no | Per-network cache — Wi-Fi Toggle or Smart Scan | 10s |
| 🛡️ Play Protect blocked | See below ☟ | 20s |
| 🔋 Tunnel drops by itself | Arena → Unrestricted — see below | 30s |

</div>

---

## 🛡️ Stuck on Play Protect? — Full install fix

<div align="center">

![Play Protect warning — tap «More details»](../images/play-protect-warning.svg)

<sub><bdi dir="ltr">play-protect-warning.svg</bdi> — Play Protect warning — tap «More details»</sub>

</div>

---

<div align="center">

![Play Protect — the «Install anyway» path](../images/play-protect-allow.svg)

<sub><bdi dir="ltr">play-protect-allow.svg</bdi> — Play Protect — the «Install anyway» path</sub>

</div>

<div style="background:linear-gradient(90deg,#FFFBEB,#FFF7ED); border:1px solid #FDE68A; border-radius:14px; padding:14px; text-align:center;">

**Seeing `Blocked by Play Protect`?** Fix in 30 seconds ✅<br/>
<span style="font-size:11px; color:#92400E;">Full illustrated guide in</span> **[Install → Play Protect](./01-install.md#-blocked-by-play-protect--full-explanation-not-a-virus)**

</div>

<div style="background:#FFFBEB; border-left:4px solid #F59E0B; padding:14px; border-radius:12px; margin:12px 0;">

**Quick summary — do now:**

1. On warning → tap **More details**
2. Then **Install anyway** ✅
3. If no button → `Play Store → Play Protect → Settings` → toggle **Scan apps** OFF → install → toggle ON 🔄

> It means **“outside Store”**, not “virus” — every healthy sideloaded VPN triggers it. Only download from `github.com/surena-prog/arena-vpn2/releases` and verify SHA-256.

</div>

<div style="text-align:center; margin:8px 0;">

<span style="background:#FEF3C7; border:1px solid #FDE68A; padding:5px 12px; border-radius:20px; font-size:11px;">📸 Illustrated: `images/play-protect-warning.png` + `play-protect-allow.png`</span>

</div>

---

## 🔴 Won't connect at all — 5 checks

<div style="background:#FEF2F2; border-left:4px solid #EF4444; padding:14px; border-radius:12px;">

**1. VPN permission granted?** — Android Settings → VPN → Arena allowed?<br/>
**2. Profile healthy?** — Profiles → green tick? `vless://` not expired?<br/>
**3. Internet open?** — without VPN, does a `.ir` site load?<br/>
**4. Private DNS off?** — `Settings → Private DNS → Off`<br/>
**5. Two VPNs?** — Turn off Orbot/Psiphon first

> All five fine and still no? → `BlockCheck → Run` — tells which trick works on this ISP.

</div>

---

## 🟡 Connected but dead / 🐢 Slow / 🎯 One site

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

**Connected but pages won't load:**
- Leak test `10.10.34.*`? → ISP block page — switch to Shroudly or Geph5
- VLESS scanner → Quick scan — grab new Clean IP

**Slow / drops:**
- Hit `1-RTT` ping — over 300ms? Change location to `DE` or set MTU to 1200
- Simplify VLESS topology — Direct or Shroudly → VLESS

**Only one site blocked:**
- `Global Network → Hybrid Smart` → 95% direct, only sanctioned via tunnel
- Or `Split Tunnel → ONLY_SELECTED` — only that app via tunnel

</div>

---

## 🔋 Battery & tunnel killed

<div style="background:#FEF2F2; border-left:4px solid #EF4444; padding:14px; border-radius:12px;">

**Symptom:** tunnel drops after minutes / notification gone.

**Fix:**
1. `Settings → Apps → Arena → Battery → Unrestricted` 🔋
2. On Xiaomi/HyperOS: `Security → Autostart → Arena ✅` + lock in Recents 🔒
3. On Samsung/OneUI: `Battery → Background restriction → Never sleeping`

> Android 15 stricter — must be Unrestricted, otherwise Doze always kills.

</div>

---

## 🌙 Proxy-Only not working?

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:12px 14px; border-radius:10px;">

- Make sure target app actually reads `127.0.0.1:10808` — some ignore system proxy
- Set browser to **Manual proxy**, not System

</div>

---

## 🔍 Logs for support

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

For accurate report, copy these three:

1. `System → Console → Copy` 📋 — tunnel log
2. `BlockCheck → Copy` 📋 — 5 packs result
3. ISP name: MCI / Irancell / TC / home Wi-Fi

> [!TIP]
> 💡 Log contains no IP or secrets — just tunnel & DPI status; safe to send.

</div>

---

## 🔄 Clean restart

<div style="background:#EFF6FF; border-left:4px solid #3B82F6; padding:14px; border-radius:10px;">

1. **Disconnect** → wait 3s ⏳ — let tunnel close cleanly
2. Force Stop in Android settings (optional) — if stuck
3. Reconnect — AutoPilot re-measures

> Still no? → toggle Airplane ON/OFF — clears system DNS cache.

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px; margin-top:16px;">

[⬅️ Widgets](./12-widgets-automation.md) · [FAQ ➡️](./14-faq.md) · Chapter 13 of 17

</div>
