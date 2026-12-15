<p align="center" style="font-size:42px; margin:4px 0;">📥</p>

# 01 — Install Arena in 30 Seconds

<div style="background:linear-gradient(135deg,#EFF6FF 0%,#DBEAFE 50%,#E0F2FE 100%); border:1px solid #BFDBFE; border-radius:16px; padding:14px 18px; text-align:center; font-size:13px; color:#1E3A8A;">

**⏱ 30 seconds to first launch — no root, no account, one VPN permission**

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 2 min read</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Beginner</span> <span style="background:#FEF3C7; border:1px solid #FDE68A; padding:6px 14px; border-radius:20px; font-size:12px; color:#92400E;">📦 Requires: Android 10–15</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Where to download — pick the right APK
- Permissions — why each is needed
- First language & install size
- Play Protect warnings and release verification
- Common install issues & fixes

</div>

---

## 🚀 Where to download?

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:14px; padding:16px;">

### ① Go to Releases

<a href="https://github.com/surena-prog/arena-vpn2/releases">Releases</a> → grab `Arena-arm64-v8a-release.apk`.
If unsure about architecture, take `universal` — works everywhere.

> [!TIP]
> 💡 **Auto-update:** Arena checks GitHub Releases in-app — no Play Store needed. Permanent: `releases/tag/arena-latest`

### ② Allow install

Browser asks **“Install unknown apps”** → **Allow** → **Install** — only once.

### ③ First run

Open Arena → approve **Allow VPN** once → done! 🎉

<p align="center" style="font-size:14px; letter-spacing:2px;">📱 → ✅ → 🔐 → 🚀</p>

</div>

---

## 🔑 Permissions — why each?

<div align="center">

| Permission | Why | Required? | When asked |
|:---|:---|:---:|:---:|
| 🔐 **VPN** | To create the tunnel | ✅ | First connect |
| 📷 **Camera** | Only for QR import | ⭕️ Optional | QR scan |
| 🔔 **Notification** | Foreground service so Android doesn't kill tunnel | ✅ | First connect |

</div>

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:10px 14px; border-radius:10px; margin:10px 0;">

🛡️ Arena is **no-root** and never touches contacts / SMS / location — only the three above.

</div>

---

## 🌐 First language

First launch reads system language: `fa` → Persian, otherwise English.
Tap `فا / EN` top-right anytime — saved.

## 💾 Install size

<div align="center">

| Item | Size | Note |
|:---|:---|:---|
| APK | ~30–40 MB | `universal` slightly larger |
| Installed | ~80 MB | with per-network cache |
| Android | 10 – 15 (API 29–35) | Tested on HyperOS / OneUI / MIUI |
| Arch | `arm64-v8a` primary | `universal` for others |

</div>

---


---

## 🛡️ Take Play Protect warnings seriously

An unknown-app warning and a harmful-app block are not the same. A warning alone proves neither that a file is safe nor that it is malware. If Play Protect identifies the file as harmful, or you cannot establish its authenticity, **do not install it or disable security scanning**. Keep the file and contact the maintainers through the private [security reporting channel](../../SECURITY.md).

Download only from [Releases](https://github.com/surena-prog/arena-vpn2/releases) and, when provided, check `SHA256SUMS.txt` from that same release. A checksum from the same channel as the APK does not independently authenticate it if the channel is compromised. See [release verification](../../docs/verification-and-field-method-fa.md) for `sha256sum`, `apksigner`, and the limitations of the documented signing fingerprint. Open source alone does not prove an APK is safe.

---

## 🆘 Common install issues

<div align="center">

| Symptom | Fix | ⏱ |
|:---|:---|:---:|
| **App not installed** | Remove old version (Debug/Release signature differs) or free space | 30s |
| **Install blocked by Play Protect** | Do not install; investigate the warning and source as above | — |
| **No icon after install** | Restart launcher or search `Arena` in Drawer | 10s |
| Crashes on open | Force Stop → reopen; then Clear Cache | 20s |

</div>

<div style="background:linear-gradient(135deg,#FFFBEB 0%,#FEF3C7 50%,#FDE68A 100%); border-left:4px solid #F59E0B; padding:10px 14px; border-radius:10px; margin:10px 0;">

⚠️ Never install Debug + Release side-by-side — signature clash fails install. Always take the GitHub Release.

</div>

<div style="border:2px dashed #CBD5E1; border-radius:20px; padding:22px; text-align:center; background:linear-gradient(180deg,#F8FAFC 0%,#F1F5F9 50%,#E2E8F0 100%); margin:16px 0; box-shadow:0 4px 12px rgba(0,0,0,0.06);">

<div style="display:inline-block; background:white; border:1px solid #E2E8F0; border-radius:16px; padding:8px 14px; font-size:12px; color:#64748B; box-shadow:0 2px 8px rgba(0,0,0,0.08);">

📱 Pixel 8 · 1080×2400 — preview

</div>

<div style="font-size:28px; margin:14px 0 8px 0;">📸</div>

**Install & VPN permission — overview**

<div style="font-size:12px; color:#64748B; margin-top:6px;">

`install-hero.png` — From download to first VPN approval — three easy steps

</div>

<div style="margin-top:10px; font-size:11px; color:#94A3B8; background:#F8FAFC; display:inline-block; padding:4px 10px; border-radius:8px; border:1px solid #E2E8F0;">

install-hero.png · `images/install-hero.png`

</div>

</div>

<div align="center" style="margin:18px 0;">

<a href="./02-first-connection.md" style="background:linear-gradient(90deg,#0EA5E9,#06B6D4); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: First Connection in 60s →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Welcome](./00-welcome.md) · [First Connection ➡️](./02-first-connection.md) · Chapter 01 of 17

</div>
