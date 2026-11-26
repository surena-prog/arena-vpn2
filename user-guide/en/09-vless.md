<p align="center" style="font-size:42px; margin:4px 0;">🟣</p>

# 09 — VLESS: Light, No Xray

<div style="background:linear-gradient(135deg,#F5F3FF 0%,#EDE9FE 50%,#DDD6FE 100%); border:1px solid #DDD6FE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#5B21B6;">

Just paste `vless://` — no extra core, no Xray 🪶<br/>
<span style="font-size:11px;">Local SOCKS5/HTTP/DNS-53 + VLESS+WS + Clean-IP scanner + cloud pool</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 7 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Intermediate</span> <span style="background:#F0FDF4; border:1px solid #BBF7D0; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">🪶 Ultra-light</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- 6 topologies — direct to Hybrid
- Clean-IP scanner — SMART_AUTO / ALWAYS_FRESH / manual
- Cloud pool — every 6h auto
- 0-RTT Warm — second connect instant

</div>

---

## 🧠 6 topologies

<div align="center">

| Topology | What | Latency |
|:---|:---|:---:|
| ① Direct | Direct to VLESS server | ⚡ Low |
| ② Shroudly → VLESS | Bypass before VLESS | A bit more |
| ③ Aether → VLESS | Tunnel in tunnel | More |
| ④ Clean + Direct | Selected Clean-IP | ⚡ Optimal |
| ⑤ Clean + Shroudly | Clean + bypass | Stable ⭐ |
| ⑥ Hybrid | Smart — auto best | Auto ✅ |

</div>

> [!TIP]
> 💡 Try Shroudly → VLESS or Hybrid first — bypass + personal server often beats either alone.

---

## 🔍 Clean-IP scanner

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

**What?** Tests hundreds of Cloudflare Anycast IPs in parallel and picks the fastest unblocked — no guessing.

**Three modes:**

<div align="center">

| Mode | Does | When? |
|:---|:---|:---|
| 🤖 SMART_AUTO | Auto — scan only when needed | **Default ✅** |
| 🔄 ALWAYS_FRESH | Always fresh — each connect | When IPs burn fast |
| 👆 MANUAL_ONLY | Manual only | Pro |

</div>

<div align="center" style="margin:10px 0;">

| Scan type | Does | Time |
|:---|:---|:---:|
| ⚡ Quick | ~26 IPs | ~5s |
| 🔬 Deep | ~64 IPs + Multi-Port 443..8443 | ~12s |

</div>

> Multi-Port means if 443 blocked, it tries 2053/2087/8443 — more chances.

</div>

---

## ☁️ Cloud pool — every 6h auto

<div style="background:#ECFFE8; border-left:4px solid #06B6D4; padding:12px 14px; border-radius:10px;">

Clean-IP list auto-syncs every 6h (`xgonce / Cloudflare_IP`) — stays fresh even without scan.<br/>
<span style="font-size:11px; color:#64748B;">File: `vless_clean_pool_v1.json` — only `useTls && !allowInsecure` accepted — safe</span>

</div>

---

## ⚡ 0-RTT Warm

<div style="background:linear-gradient(135deg,#EFF6FF 0%,#DBEAFE 50%,#E0F2FE 100%); border:1px solid #BFDBFE; border-radius:12px; padding:12px; text-align:center;">

First connect warms handshake; second & later near-instant — like tunnel always open 🔥<br/>
<span style="font-size:12px; color:#1E40AF;">PRE_TLS_WARM + FULL_WS_0RTT — no manual config</span>

</div>


---

## 💡 Inspiration & Innovation — Light, No Xray — Why Better

<div style="background:#F5F3FF; border:1px solid #DDD6FE; border-radius:12px; padding:14px; margin:12px 0;">

**Core:** Xray-core/v2ray-core (Go — 60+ MB) + sing-box/hysteria + clean Cloudflare IP idea.

**"Zero Xray" means:**

| We built | Why better than Xray |
|:---|:---|
| **Own Kotlin/C — 0 bytes Go** | Xray: 60MB + GC = battery hog. Ours: < 5MB, 120fps no lag. |
| **0-RTT Warm Pool two-level** | Raw: full handshake each time. Ours: keep warm — second < 200ms. |
| **Dual-context Clean-IP scanner + multi-port** | Raw: manual. We test hundreds across 443..8443 with modem guard ≤50 SYN/s. |
| **6h Cloud Pool + fallback** | Raw: stale manual list. We sync from xgonce/Cloudflare_IP every 6h. |
| **ClientHelloSplitSocket** | Raw: only inside tunnel. We harden direct VLESS path too. |

> Weight comparison + links in [Ch 16](./16-inspirations.md#4-vless-ws--light-fast-no-xray) 💡

</div>


<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**VLESS — Clean-IP scanner + 6 topologies**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`vless-scanner.png` — SMART_AUTO or deep — picks fastest open

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

vless-scanner.png · `images/vless-scanner.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./10-global-network.md" style="background:linear-gradient(90deg,#8B5CF6,#0EA5E9); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Global Network →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Geph5](./08-geph5.md) · [Global Network ➡️](./10-global-network.md) · Chapter 09 of 17

</div>
