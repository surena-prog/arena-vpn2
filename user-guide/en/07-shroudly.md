<p align="center" style="font-size:42px; margin:4px 0;">🟠</p>

# 07 — Shroudly: Anti-DPI without root

<div style="background:linear-gradient(135deg,#FFF7ED 0%,#FFEDD5 50%,#FED7AA 100%); border:1px solid #FDBA74; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#9A3412;">

C11 core (`libshroudlycore_jni.so`): `zapret2` + `ByeByeDPI` with `mmap+vmsplice+splice` 🧠<br/>
<span style="font-size:11px;">No root, no system mods — just cleans traffic before exit</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 6 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Intermediate</span> <span style="background:#FEF3C7; border:1px solid #FDE68A; padding:6px 14px; border-radius:20px; font-size:12px; color:#92400E;">🧪 BlockCheck auto</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- What it does — 4 main tricks
- Strategy — always Auto first
- BlockCheck — 5 live test packs
- Specials — AdBlock, Hybrid Smart & chaining

</div>

---

## 🧪 What it does

<div align="center">

| Trick | Plain English | Visible? |
|:---|:---|:---:|
| 🎭 Fake-SNI / split TLSRec | Confuses DPI — sends decoy name | No |
| 📦 OOB / disorder / TLSMinor | Scrambles packets — breaks pattern | No |
| 🌐 14 DoH routes | Fastest DoH wins — auto | — |
| 🚫 AdBlock | Drops ads/trackers (OISD/StevenBlack) | Yes — faster |

</div>

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:10px 14px; border-radius:10px;">

✅ **No system privileges** — just shapes packets before exit; turn off and everything is as before.

</div>

---

## 🎯 Strategy — always Auto first

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

**Path:** `Global Network → Shroudly → Strategy`

> [!IMPORTANT]
> 🧠 **Always start with Auto!** BlockCheck tests 5 packs to tell which trick works on **this** network — MCI winner differs from Irancell.

**BlockCheck:** 5 packs `General / YouTube / Discord / Cloudflare / Social` — per-network in `learned-tls.txt` for 30 days.

<div align="center" style="margin:10px 0;">

| Pack | Tests | Why? |
|:---|:---|:---|
| 🌐 General | Generic site | Baseline |
| ▶️ YouTube | Streaming | Heavy filter |
| 💬 Discord | UDP chat | QUIC test |
| ☁️ Cloudflare | Anycast | Cloud exit |
| 👥 Social | Social nets | Common throttling |

</div>

</div>

---

## ✨ Specials

<div align="center">

| Feature | Does | Suggestion |
|:---|:---|:---:|
| 🚫 AdBlock | Drops ads/trackers | ✅ On |
| 🇮🇷 Bypass .ir | .ir sites direct (faster) | ✅ On |
| 🎯 Direct / Detour ONLY | Only direct or only bypass | Advanced |
| 🧠 Hybrid Smart | 95% direct, only sanctioned via foreign | ⭐ Great |
| 🔗 Chain | + WARP / + Geph5 / + VLESS | Combo |

</div>

<div style="background:#FEF2F2; border-left:4px solid #EF4444; padding:10px 14px; border-radius:10px;">

⚠️ If Android Private DNS is on `DoT:853`, Shroudly warns — set to Off or Automatic, as DoT conflicts with internal DoH.

</div>


---

## 💡 Inspiration & Innovation — Where Rootless Magic Came From

<div style="background:#FFF7ED; border:1px solid #FDBA74; border-radius:12px; padding:14px; margin:12px 0;">

**Family:** bol-van/zapret (TLSRecord split) + hufrea/byedpi & ByeByeDPI (mmap+splice rootless) + ValdikSS/GoodbyeDPI + umutxyp/Shroudly (C11) — an open anti-censorship wiki.

**What we added — why better than raw:**

| Arena addition | Why better |
|:---|:---|
| **Clean C11 16KB — libc only, 16K page-size** | Raw: desktop binary + NFQUEUE/root. Ours: 100% VpnService userspace — Android 10–15 any phone. |
| **14-route Multi-Race DoH (waves 1/2/3)** | Raw: one DNS that itself gets filtered. We pick fastest healthy even when 10.10.34.* poisoned. |
| **BlockCheck 5 packs + 30-day memory** | Raw: blind manual. We probe real ClientHellos + keep winner 30 days per network. |
| **ECH/ALPN + Auto TTL** | Raw: SNI only. We split on ECH header when ECH is on, learn fake TTL from echo. |

> Full family table + links in [Ch 16](./16-inspirations.md#2-shroudly--rootless-magic) 💡

</div>


<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Shroudly — strategy, BlockCheck & Hybrid Smart**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`shroudly.png` — Which trick when — auto or manual

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

shroudly.png · `images/shroudly.png`

</div>

</div>

<div align="center" style="margin:16px 0;">

<a href="./08-geph5.md" style="background:linear-gradient(90deg,#F97316,#EA580C); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Geph5 rescue →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Aether](./06-aether.md) · [Geph5 ➡️](./08-geph5.md) · Chapter 07 of 17

</div>
