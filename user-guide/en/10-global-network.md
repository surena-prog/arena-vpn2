<p align="center" style="font-size:42px; margin:4px 0;">🌐</p>

# 10 — Global Network: All Device Settings

<div style="background:linear-gradient(135deg,#EFF6FF 0%,#DBEAFE 50%,#E0F2FE 100%); border:1px solid #BFDBFE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#1E3A8A;">

6-page hub — separate from profile, for the **whole device** 🖥️📱<br/>
<span style="font-size:11px; color:#64748B;">MTU / DNS / Split Tunnel / Ports / WARP — one tidy hub</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 7 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Intermediate → Advanced</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Connection mode — TUN or Proxy-Only
- TUN & DNS — MTU 1280, Fake DNS & Tunnel DNS
- Ports — from SOCKS 1819 to Geph 1824
- Split Tunnel — all, only selected, or exclude
- Smart Sense & WARP — per-network smarts

</div>

---

## 🔀 Connection mode

<div align="center">

| Mode | Does | When? | Tag |
|:---|:---|:---|:---:|
| 🔐 **TUN VPN** | Whole phone in tunnel | **Default — simple** | ✅ |
| 🔌 **Proxy-Only 127.0.0.1:10808** | Only SOCKS apps | Pro — selective | 🔧 |

</div>

<div style="background:#EFF6FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px;">

💡 **Not sure?** Stay on TUN — simplest & safest; Proxy-Only only when needed.

</div>

---

## 🔧 TUN & DNS

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

<div align="center">

| Option | Value | Meaning |
|:---|:---|:---|
| **MTU 1280** | 1280 | Safe — default ✅ — try 1200 if leaking |
| **IPv6 TUN** | Off | Less battery — turn on if needed |
| **Fake DNS 198.19.0.0/16** | On | Fast — internal map |
| **Tunnel DNS 1.1.1.1, 1.0.0.1** | In tunnel | Secure — away from ISP |

</div>

> Smaller MTU = tinier packets = better through strict MCI filter.

</div>

---

## 🔌 Ports

<div align="center">

| Service | Port | For |
|:---|:---|:---|
| 🧦 SOCKS | 1819 | Main tunnel entry |
| 🌐 HTTP | 1820 / 10809 | HTTP proxy |
| 🧅 Tor | 1822 | When Tor active |
| 🕵️ Psiphon | 1823 | When Psiphon active |
| 🟢 Geph | 1824 | Geph5 relay |

</div>

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:10px 14px; border-radius:10px;">

🔍 Checked before bind — if busy, next free port taken; no manual change needed.

</div>

---

## 🎯 Split Tunnel

<div align="center">

| Mode | Explains | Example |
|:---|:---|:---|
| 📱 ALL_APPS | All via tunnel | Default ✅ |
| ✅ ONLY_SELECTED | Only selected | Only browser |
| 🚫 EXCLUDE_SELECTED | All except selected | Banking apps direct |

</div>

<div style="background:#FEF2F2; border-left:4px solid #EF4444; padding:10px 14px; border-radius:10px;">

⚠️ **Empty list = Fail-Closed** — no traffic leaks; safe even if nothing selected.

</div>

---

## 🧠 Smart Sense

<div style="background:#FEFCE8; border-left:4px solid #EAB308; padding:12px 14px; border-radius:10px;">

AUTO_SENSE for IP / QUIC / modem — per-network (Home Wi-Fi ≠ Irancell) — auto-detects home CPE vs cellular.<br/>
<span style="font-size:11px; color:#92400E;">No location — guesses from IP & QUIC only</span>

</div>

---

## ☁️ WARP

<p align="center" style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:10px; padding:10px; font-size:13px;">Paste `warp+ key` here → Cloudflare exit active ☁️ — fast & clean</p>


---

## 💡 Inspiration & Innovation — Where Global Network Came From

<div style="background:#EFF6FF; border:1px solid #BFDBFE; border-radius:12px; padding:14px; margin:12px 0;">

**Inspirations:** hev-socks5-tunnel (TUN C) + Android VpnService + Intra (DoH) + Lantern/Outline (AutoPilot+Proxy) + Mullvad/IVPN (no-log).

**Arena innovation:**

| Addition | Why better |
|:---|:---|
| **TUN 198.18.0.1/24 + mapdns 198.19.0.0/16 with fdsan fix** | hev raw: SIGABRT on stop. We: TProxyStop before close + MTU 1280 for modem. |
| **Per-network memory + AutoPilot** | Raw: one setting all. We measure each MCC+MNC/Wi-Fi separately. |
| **Proxy-Only 127.0.0.1:10808 without TUN** | For pros — no full device capture. |
| **No central server — true no-log** | Egress is yours (Aether/VLESS/Geph5), no account, no analytics — like Mullvad but decentralized. |

> Full refs in [Ch 16](./16-inspirations.md#5-network-tun--privacy) 💡

</div>


<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Global Network — TUN, DNS & leak test**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`global.png` — All device settings — one tidy hub

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

global.png · `images/global.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./11-privacy.md" style="background:linear-gradient(90deg,#0EA5E9,#06B6D4); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Privacy →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ VLESS](./09-vless.md) · [Privacy ➡️](./11-privacy.md) · Chapter 10 of 17

</div>
