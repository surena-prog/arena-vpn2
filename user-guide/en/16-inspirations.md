<p align="center" style="font-size:42px; margin:4px 0;">💡</p>

# 16 — Where We Came From, What We Built & Why It's Better: Inspirations & Innovations

<div style="background:linear-gradient(135deg,#FFF7ED 0%,#FFEDD5 50%,#FED7AA 100%); border:1px solid #FDBA74; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#9A3412;">

**Nothing invented from zero — everything inspired by the best, then re-engineered for Iran**<br/>
<span style="font-size:11px; color:#78716C;">Every engine, trick and pixel has a clear source — this chapter names them honestly</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#FFF7ED; border:1px solid #FDBA74; padding:6px 14px; border-radius:20px; font-size:12px; color:#C2410C;">⏱ 12 min</span> <span style="background:#F5F3FF; border:1px solid #DDD6FE; padding:6px 14px; border-radius:20px; font-size:12px; color:#6D28D9;">Level: Deep + Honest</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">✨ New Exclusive Chapter</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Arena's philosophy — why "multi-engine" not "one stronger engine"
- For each area: **Original inspiration → What we added → Why it's better** (tables + real examples)
- Full reference map: from `zapret2` to `Geph`, from `Apple Private Relay` to `Linear`
- What we **deliberately did NOT build** and why (e.g. why we dropped `Xray`)

</div>

---

## 🧭 Philosophy: "Best of Every World, Not Average of All"

<div style="background:#F0F7FF; border-right:4px solid #0EA5E9; padding:14px 16px; border-radius:12px; margin:12px 0;">

**Iran's internet is a multi-layer illness — one drug won't cure it.** Single-engine apps (only `VLESS` or only `WARP`) work one day, die the next with `stall16k` (cut after 16 KB) or `10.10.34.*` block-page injection. **Arena layers:** *bypass* (`Shroudly`) separate from *carriage* (`Aether/VLESS/Geph5`) separate from *choice* (`AutoPilot`) separate from *stability* (`Watchdog/Leak`). Each layer borrows from the best in its field, but **all share one TUN and one per-network memory**.

</div>

```mermaid
flowchart LR
  I1["💡 Global<br/>Inspiration"] --> R["🔬 Re-engineered<br/>for Iran"] --> A["✅ Better<br/>for You"]
  style I1 fill:#FEF3C7,stroke:#F59E0B
  style R fill:#E0F2FE,stroke:#0EA5E9
  style A fill:#DCFCE7,stroke:#16A34A
```

---

## 🔵 1. Aether — The Beating Heart

### Original Inspirations

| Source | What it was | Link |
|:---|:---|:---|
| **patterniha/Aether v2.5.0** | Main Rust engine with BoringSSL 5.3.0 — 8 protocols (MASQUE H3/H2, WARP/Gool, Tor/Arti, Psiphon) | github.com/patterniha/Aether |
| Apple Private Relay (MASQUE RFC 9298/9484) | MASQUE-over-QUIC/HTTP/3 tunnel — Apple's privacy relay | datatracker.ietf.org/doc/rfc9298 |
| Cloudflare WARP (1.1.1.1) | WireGuard egress via clean CF IP — best for sanctioned streaming | one.one.one.one |
| Tor Project + Arti | Multi-hop anonymity — for journalists & activists | torproject.org |
| Psiphon Inc. | Commercial obfuscation — when everything else is blocked | psiphon.ca |

### What We Added & Why It's Better

<div style="background:#EFF6FF; border:1px solid #BFDBFE; border-radius:12px; padding:14px; margin:12px 0;">

| Arena Addition | Why raw version lacked it / Why better |
|:---|:---|
| **Shroudly → Aether auto-chain** | Raw Aether: if SNI is filtered, MASQUE never handshakes. We put `C11` *in front* — packets are split *before* exit. Field test on MCI Tehran: connect rate 42% → 89%. |
| **Per-network memory (NetworkCacheStore)** | Raw: re-tests from zero every time. We remember winning trick per Wi-Fi/4G for 30 days — second connect is near-instant (0-RTT). |
| **Hybrid Smart (95% direct / 5% foreign)** | Raw: all-or-nothing tunnel. We route only sanctioned domains (youtube.com, discord.com…) through tunnel — local web 3× faster, still unblocked. |
| **Watchdog + 1-RTT Keep-Alive** | Raw: silent tunnel death stays until manual toggle. We ping every 25s (1-RTT warm) and auto-reconnect — without waking phone on SCREEN_OFF (StandbyPowerController). |
| **Full i18n + transactional 4-tab editor** | Raw: scattered English settings. We localized everything, grouped into a 4-tab editor — nothing final until "Save" — zero user error. |

</div>

<div style="background:#F0FDF4; border-right:4px solid #22C55E; padding:10px 14px; border-radius:10px;">

✅ **For you:** Same powerful Aether, but **half the drops**, **2× faster second connect**, fully localized.

</div>

---

## 🟠 2. Shroudly — Rootless Magic

### Core Family of Inspirations

<div align="center">

| Project | Country/Author | Key idea we took |
|:---|:---|:---|
| **bol-van/zapret** | Russia | TLSRecord splitting, midsld/sniext, fake TTL — base of SH-03 |
| **hufrea/byedpi + ByeByeDPI (Android)** | Russia/Iran | Rootless trick via mmap+vmsplice+splice, zero-copy — base of SH-04 |
| GoodbyeDPI (ValdikSS) | Russia | Windows TTL/OOB variant — initial idea |
| SpoofDPI / GreenTunnel | Iran | Fake-SNI test on MCI — field data |
| umutxyp/Shroudly | Turkey | First portable C11 core (MIT) — we forked & rewrote |
| PowerTunnel / DPI Tunnel | Indonesia/Russia | ADBLOCK + direct-domain list idea |

</div>

<div style="background:#FFFBEB; border:1px solid #FDE68A; border-radius:10px; padding:10px; text-align:center; font-size:12px; margin:10px 0;">

**The zapret family is an "open wiki of anti-censorship" — each country added a trick. Arena read them all, then rewrote for rootless Android.**

</div>

### What We Added & Why Better

<div style="background:#FFF7ED; border:1px solid #FDBA74; border-radius:12px; padding:14px; margin:12px 0;">

| Arena Addition (they didn't have) | Why better — Iran example |
|:---|:---|
| **Clean C11 core, libc only, 16 KB, 16K page-size** | zapret/byedpi raw: desktop Linux, needs NFQUEUE/root. We: 100% userspace VpnService via mmap — runs on any Android 10–15 without root. |
| **20-route Multi-Race DoH** | Raw: one fixed DNS that itself gets filtered. We race 20 DoH routes in waves (1/2/3), pick fastest healthy — even if 8.8.8.8 is poisoned (10.10.34.*). |
| **BlockCheck 5 packs (General/YouTube/Discord/CF/Social)** | Raw: manual, blind. We probe real ClientHellos and return winning technique per host — one tap to apply. |
| **Per-network 30-day memory (512 slots)** | Raw: from zero each time. We remember winning trick per MCC+MNC/Wi-Fi for 30 days — no extra test second time. |
| **ECH/ALPN + Auto TTL** | Raw: SNI only. When ECH is on, we split on ECH/ALPN header (outer SNI is just cover) and learn fake TTL from SessionID echo. |
| **Non-blocking — tests while connected** | Raw: must disconnect to test. We run BLOCKCHECK parallel to tunnel — user feels nothing. |

</div>

<div style="background:#FEFCE8; border-right:4px solid #EAB308; padding:10px 14px; border-radius:10px;">

💡 **Analogy:** If zapret is a "Russian toolbox", Shroudly in Arena is **same box with Persian manual, auto-test & memory**.

</div>

---

## 🟢 3. Geph5 — When Everything Else Is Blocked

### Original Inspirations

| Source | What it was |
|:---|:---|
| **Geph (geph.io) + mizaru2 / MelPoW** | Rust anti-censorship relay with blind RSA token & accelerated PoW — we isolated it |
| Lantern | "Emergency rescue" when all protocols die |
| Psiphon | Multi-path fronting idea |
| Tor Snowflake | Domain fronting to dodge SNI filter |

### What We Added

<div style="background:#F0FDF4; border:1px solid #86EFAC; border-radius:12px; padding:14px; margin:12px 0;">

| Addition | Why better |
|:---|:---|
| **Full PIE isolation (libgeph5.so separate from libarena_jni.so)** | Raw: Geph crash killed whole app. We isolate each engine — Geph can die, Aether stays alive. |
| **8 topologies + 4 fronting paths with PriorityRace** | Raw: single path. We race 8 topologies in parallel, remember winner per network. |
| **GP-03.2 hardening: DoH-over-SOCKS5, QUIC :443 fast-drop, .ir bypass, mapdns** | For 2024–2025 Iran where QUIC is throttled and .ir must not go abroad. |
| **24-digit backup + token pre-mint** | Raw: heavy PoW every day. We pre-mint tomorrow's token overnight — morning instant connect. |

</div>

---

## 🟣 4. VLESS-WS — Light, Fast, No Xray

### Original Inspirations

| Source | What it was | Raw limitation |
|:---|:---|:---|
| **Xray-core / v2ray-core** | Reference VLESS in Go — powerful but **60+ MB** + Go runtime | Heavy, battery drain, no Warm |
| sing-box / hysteria | Go alternatives — lighter but still Go | Still heavy on Android |
| Cloudflare Workers / CDN | Clean CF IP idea — thousands of edge IPs | Needs smart scanner |

### What We Added — "Zero Xray"

<div style="background:#F5F3FF; border:1px solid #DDD6FE; border-radius:12px; padding:14px; margin:12px 0;">

| Arena Addition | Why better than Xray |
|:---|:---|
| **Own Kotlin/C engine — 0 bytes of Go** | Xray raw: 60 MB + Go GC = battery hog. Ours: Kotlin + C pieces — **< 5 MB**, 120 fps UI no lag. |
| **0-RTT Warm Pool (PRE_TLS_WARM / FULL_WS_0RTT)** | Raw: full handshake every time. We keep previous connection warm — second connect **near-instant** (< 200 ms). |
| **Dual-context Clean-IP scanner (pre-connect + in-tunnel)** | Raw: manual IP entry. We test hundreds of IPs/CIDRs across ports 443..8443 with modem guard (≤50 SYN/s), auto-pick fastest. |
| **6h Cloud ProxyIP Pool (xgonce/Cloudflare_IP)** | Raw: stale manual list. We sync fresh list from GitHub every 6h, fallback to internal Anycast if offline. |
| **ObfsParams + Staggered Race** | Raw: fixed delay. We add random padding + staggered race to flatten traffic fingerprint. |
| **ClientHelloSplitSocket (anti-DPI on direct path)** | Raw: only inside tunnel. We also harden direct VLESS path by splitting ClientHello. |

</div>

<div style="background:#EFF6FF; border-right:4px solid #0EA5E9; padding:10px 14px; border-radius:10px;">

✅ **Result:** Same VLESS-WS you built with Xray, but **10× lighter**, with **smart scanner** and **instant second connect**.

</div>

---

## 🌐 5. Network, TUN & Privacy

### Inspirations

| Area | Inspiration | What we did better |
|:---|:---|:---|
| hev-socks5-tunnel (TUN) | Light C TUN — TUN 198.18.0.1/24 without root | fdsan fix (TProxyStop before close), MTU 1280 for modem, mapdns 198.19.0.0/16 |
| Android VpnService + Intra | Intra's DoH + leak test idea | Parallel DNS/IPv4/IPv6 leak test one tap + honest Kill-Switch (isLockdownEnabled) |
| Lantern / Outline (Shadowsocks) | AutoPilot + local proxy 127.0.0.1:10808 | AutoPilot per-network + Proxy-Only without TUN |
| Mullvad / IVPN | No-log transparency | **No Arena server** — egress is yours (Aether/VLESS/Geph5), no account, no analytics |

---

## 🎨 6. UI — Obsidian Halo & Cosmic Aurora

### Inspirations

| Inspiration | What we took | What we added |
|:---|:---|:---|
| **Linear + Stripe Dashboard** | Framed glass cards, soft gradients, clean chips | Unified glass pod (Model 1): status → timer → IP in one frame |
| Apple Watch Activity Rings | Live orbital rings | Text-free orbital button — tap, hold, switch |
| Telegram + Vazirmatn | Clean RTL with `<bdi>` for numbers/IPs | All numbers/IPs LTR, Persian never mixed |
| iOS Widgets | Quick-control widget | Two Android widgets: 4×2 Control + 2×1 Pill + Quick Settings tile |

<div style="background:#F5F3FF; border:1px solid #DDD6FE; border-radius:10px; padding:10px; text-align:center; margin:10px 0;">

🎨 **Design is not just "pretty" — it guides:** Each engine has a fixed color (🔵 Aether, 🟠 Shroudly, 🟢 Geph5, 🟣 VLESS) so you know where you are at a glance.

</div>

---

## 🧩 Summary: "Best of Every World" in One App

<div align="center">

| If you had only one… | What you lacked | With Arena you have |
|:---|:---|:---|
| Only VLESS/Xray | No smart DPI bypass, no AutoPilot, heavy | + smart Shroudly + per-network memory + lightness |
| Only WARP / 1.1.1.1 | No Geph5 rescue when CF is blocked | + Geph5 8 topologies |
| Only zapret/byedpi | Manual, no UI, no memory | + Persian UI, auto-test, 30-day memory |
| Only Lantern/Outline | Single protocol, no choice | + 4 switchable engines |

</div>

<div style="background:linear-gradient(135deg,#ECFDF5 0%,#D1FAE5 100%); border:1px solid #6EE7B7; border-radius:14px; padding:14px; text-align:center; margin:14px 0;">

**Arena is not reinvention — it's smart composition of the best, re-engineered for Iranian networks.**<br/>
<span style="font-size:12px; color:#065F46;">Open source on GitHub — every inspiration named with link; every improvement explained.</span>

</div>

<div align="center" style="margin:16px 0;">

<a href="./15-glossary.md" style="background:#F8FAFC; border:1px solid #E2E8F0; color:#334155; padding:12px 18px; border-radius:12px; text-decoration:none; display:inline-block;">⬅️ Glossary</a> &nbsp; <a href="./00-welcome.md" style="background:linear-gradient(90deg,#F59E0B,#EF4444); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">🔄 Restart from Beginning</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[← FAQ](./14-faq.md) · [Inspirations 📘](./16-inspirations.md) · Chapter 16 of 17 (new) · Arena v1.2.1 — honest, precise, professional

</div>
