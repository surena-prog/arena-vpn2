<div align="center">

<p style="font-size:42px; margin:4px 0;">🌌</p>

# Welcome to Arena

### A lightweight, multi-engine, no-root VPN built for tough networks

<p style="font-size:40px; margin:6px 0;">🛡️ &nbsp; ⚡ &nbsp; 🌐 &nbsp; 🚀</p>

</div>

<div style="background:linear-gradient(135deg,#EFF6FF 0%,#DBEAFE 50%,#E0F2FE 100%); border:1px solid #C7D2FE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#4338CA;">

Every network loves its own trick — Arena remembers, you just connect ✨<br/>
<span style="font-size:11px; color:#64748B;">v1.2.1 · Android 10–15 · Four engines in one app</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 3 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Everyone</span> <span style="background:#F5F3FF; border:1px solid #DDD6FE; padding:6px 14px; border-radius:20px; font-size:12px; color:#6D28D9;">📘 Start of guide</span>

</div>

<div align="center">

![Home — status orb, engine chips and live telemetry](../images/home.svg)

<sub><bdi dir="ltr">home.svg</bdi> — Home: status orb, engine chips and live telemetry</sub>

</div>

> [!TIP]
> **Golden rule:** Never run two VPNs at once! If Orbot, Psiphon or another VPN is active, turn it off before connecting Arena.

> [!NOTE]
> 🛡️ If you see a **Play Protect** warning while installing — it's not a virus. See [Install → Play Protect](./01-install.md#-blocked-by-play-protect--full-explanation-not-a-virus) for the 30-second bypass with screenshots.

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Why four engines? Layered anti-censorship
- Who this guide is for & how to read it
- Overview: from install to first stable tunnel
- What's in the box — unique features

</div>

---

## 🤔 Why 4 engines?

Iran's internet doesn't filter one thing — every day a new excuse:

<div style="background:#FFFBEB; border-left:4px solid #F59E0B; padding:12px 14px; border-radius:12px; margin:12px 0;">

**Real example:** A protocol that passed the first 14KB today may be killed tomorrow by `stall16k` — intentional cut after 16KB. Single-engine apps stay stuck; Arena answers layer by layer.

</div>

<div align="center">

| 🎯 Layer | 🧩 Job | ✨ Example in Arena | 🔍 When? |
|:---:|:---|:---|:---|
| **Bypass** | Clears DPI before exit | Shroudly: Fake SNI, split TLS, OOB | SNI/TLS blocked |
| **Carry** | Moves bytes to exit | Aether MASQUE/WARP, VLESS-WS, Geph5 | Always |
| **Choose** | Tests & ranks & fallback | AutoPilot + BlockCheck + per-network memory | Before connect |
| **Keep** | Keeps tunnel honest | Watchdog, 1-RTT ping, leak test, modem guard | After connect |

</div>

> [!IMPORTANT]
> 💡 **One engine is not enough.** When one slows, another works — no need to install a new app.

---

## 👥 Who is this guide for?

<div style="background:#F0F7FF; border-left:4px solid #3B82F6; padding:14px 16px; border-radius:12px; margin:12px 0;">

**🧑‍🦱 Casual user** who just wants to connect → Chapters 01–04 enough — 5 min ⏱️

**🧑‍💻 Curious user** who wants “why this trick, not that” → Chapters 05–10 🔍

**🧪 Supporter / tester** testing on MCI, Irancell, TC & home Wi-Fi → Chapters 13 & 14 🧪

</div>

---

## 🗺️ Overview — from install to first tunnel

```mermaid
flowchart LR
  A["📥 Install<br/>30 sec"] --> B["🔑 First Connect<br/>60 sec"]
  B --> C["🏠 Home<br/>Orbital button"]
  C --> D["👤 Profiles<br/>aether:// vless://"]
  D --> E["⚙️ Engines<br/>4 engines"]
  E --> F["🌐 Global Network<br/>TUN & DNS"]
  F --> G["🛡️ Leak Test<br/>✓"]
  style A fill:#E0F2FE,stroke:#0284C7,stroke-width:2px
  style G fill:#DCFCE7,stroke:#16A34A,stroke-width:2px
```

<div style="text-align:center; margin:8px 0; font-size:12px; color:#64748B;">

Each arrow is a chapter — go left to right, you won't get lost.

</div>

---

## 📦 What's in the box?

<div align="center">

| Feature | Explain | Tag |
|:---|:---|:---|
| 🔐 **No-log** | Your exit — we have no server | Privacy |
| 🚀 **4 engines in 1 app** | Aether / Shroudly / Geph5 / VLESS | Choice |
| 🧠 **Per-network memory** | Home Wi-Fi ≠ Irancell — each its own trick | Smart |
| 🧪 **BlockCheck 5 packs** | Live test: which bypass works here | Detect |
| ☁️ **6h Cloud pool** | Clean-IP list auto every 6h | Fresh |
| ⚡ **0-RTT Warm** | Second connect near-instant | Speed |
| 🛡️ **Leak test + Kill-Switch** | One tap: DNS/IPv4/IPv6 | Secure |
| 🧩 **Widgets & Tasker** | Connect without opening app | Handy |

</div>

<div style="background:linear-gradient(90deg,#F0FDF4,#ECFDF5); border:1px solid #6EE7B7; border-radius:12px; padding:12px; text-align:center; margin:14px 0;">

**Ready?** Start with install — rest follows ✨<br/>
<span style="font-size:11px; color:#065F46;">Curious "where we came from"? New <a href="./16-inspirations.md">Ch 16 — Inspirations & Innovations 💡</a> names every source — where each engine was inspired, what we added, why better.</span>

</div>

<div style="background:#FFFBEB; border:1px solid #FDE68A; border-radius:10px; padding:10px; text-align:center; font-size:12px; margin:10px 0;">

🗺️ **Guide map — 17 chapters in 4 phases:** `00–04 foundations → 05–09 engines (each with "Inspiration→Innovation" box) → 10–12 network/privacy/widgets → 13–16 support+glossary+inspirations` — each chapter standalone.

</div>

<div align="center" style="margin:16px 0;">

<a href="./01-install.md" style="background:linear-gradient(90deg,#0EA5E9,#06B6D4); color:white; padding:12px 24px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block; box-shadow:0 4px 12px rgba(14,165,233,0.3);">▶️ Start: Install Arena</a> &nbsp; <a href="./02-first-connection.md" style="background:#F8FAFC; border:1px solid #E2E8F0; color:#334155; padding:12px 18px; border-radius:12px; text-decoration:none; display:inline-block;">Jump to first connect →</a>

</div>

---

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:12px; margin-top:16px;">

Arena v1.2.1 · Open-source on GitHub · User guide — separate from docs/ for developers

</div>
