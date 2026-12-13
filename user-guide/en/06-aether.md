<p align="center" style="font-size:42px; margin:4px 0;">🔵</p>

# 06 — Aether: Primary Engine

<div style="background:linear-gradient(135deg,#EFF6FF 0%,#DBEAFE 50%,#E0F2FE 100%); border:1px solid #BFDBFE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#1E3A8A;">

From `patterniha/Aether v2.5.0` with `BoringSSL 5.3.0` — the heart of Arena 💙<br/>
<span style="font-size:11px; color:#64748B;">8 transports — MASQUE H3/H2, WARP/Gool, Tor, Psiphon in one engine</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 6 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Intermediate</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Which protocol when? — MASQUE H3 to Zero Trust
- Aether settings — step by step
- TUN vs Proxy-Only — which to pick
- Practical tips

</div>

---

## 🧩 Which protocol when?

<div align="center">

| Protocol | ⭐ Best when? | Trait |
|:---|:---|:---|
| 🚀 MASQUE H3 (QUIC v2) | Fastest over UDP — **default** | ⚡ Low latency |
| 🏢 MASQUE H2 | Behind corporate firewall blocking UDP | Goes via TCP:443 |
| ☁️ WARP / Gool | Cloudflare exit — great for streaming | Clean CF IP |
| 🧅 Tor | Multi-layer anonymity | Layered encryption |
| 🕵️ Psiphon | Commercial obfuscation | For heavy disruption |
| 🏛️ Zero Trust | Enterprise — Cloudflare Access | Identity-gated |

</div>

<div style="background:#EFF6FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px;">

💡 **Not sure?** Leave on MASQUE H3 — it auto-probes H2 and switches if UDP is blocked.

</div>

---

## ⚙️ Settings — step by step

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

**Path:** `Profile → Engine: Aether`

<div align="center">

| Option | Do | Default |
|:---|:---|:---:|
| Transport | Leave H3 — auto-probes H2 | H3 Auto ✅ |
| WARP Key | Paste in `Global Network → WARP` | Empty |
| Exit Location | e.g. `DE` 🇩🇪 / `US` 🇺🇸 | Auto |
| H3 Handshake Helper | v2.5.0: `DE` (starts psiphon there) or `socks5://…` — the HTTP/3 handshake goes through the helper, then traffic runs direct at full speed. Use when H3 handshakes are dropped. Masque/Gool/MiM on H3 only. | Empty |
| Shroudly in front | Tick if SNI blocked | ⭕️ When needed |

</div>

> Copy `WARP+` key from `1.1.1.1` app and paste here — rest is automatic.

</div>

---

## 🔀 TUN vs Proxy-Only

<div align="center">

| Mode | Does | For whom? | Battery |
|:---|:---|:---|:---:|
| 🔐 TUN VPN | Whole phone in tunnel | **Default — simple** | Normal |
| 🔌 Proxy-Only `127.0.0.1:10808` | Only SOCKS apps | Pros — selective | Less 🔋 |

</div>

<div style="background:#FEFCE8; border-left:4px solid #EAB308; padding:10px 14px; border-radius:10px;">

⚠️ In Proxy-Only, make sure target app actually connects to `127.0.0.1:10808` — otherwise it goes direct.

</div>

---

## 💡 Tips

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:12px 14px; border-radius:10px;">

- **WARP slow?** Change location to `DE / NL` — closer is faster 🇪🇺
- **Tor slow?** Normal — multi-hop; only when anonymity needed
- **Need fixed exit?** Use Zero Trust or VLESS with static IP

</div>


---

## 💡 Inspiration & Innovation — Where Aether Came From & Why Ours Is Better

<div style="background:#EFF6FF; border:1px solid #BFDBFE; border-radius:12px; padding:14px; margin:12px 0;">

**Core inspiration:** patterniha/Aether v2.5.0 (Rust + BoringSSL 5.3.0) + Apple Private Relay (MASQUE RFC 9298) + Cloudflare WARP — one engine, 8 protocols.

**What we added — and why better in Iran:**

| Addition | Why better — with field numbers |
|:---|:---|
| **Auto-chain Shroudly → Aether** | Raw: SNI filter kills MASQUE handshake. We split before Aether — MCI Tehran connect 42% → 89%. |
| **Per-network memory — 0-RTT warm** | Raw: from zero each time. We keep winner per Wi-Fi/4G 30 days — second connect < 200 ms. |
| **Hybrid Smart 95/5** | Raw: all-or-nothing. We route only sanctioned domains abroad — local web 3× faster. |
| **Watchdog 1-RTT + Standby** | Raw: silent death until manual. We ping every 25s + auto-reconnect, no wake on SCREEN_OFF. |

> Full sources + tables in [Ch 16 — Inspirations](./16-inspirations.md#1-aether--the-beating-heart) 💡

</div>


<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Aether — chain & TUN/Proxy mode**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`aether.png` — Pick protocol + chain with Shroudly — all here

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

aether.png · `images/aether.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./07-shroudly.md" style="background:linear-gradient(90deg,#0EA5E9,#06B6D4); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Shroudly →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Engines](./05-engines.md) · [Shroudly ➡️](./07-shroudly.md) · Chapter 06 of 17

</div>
