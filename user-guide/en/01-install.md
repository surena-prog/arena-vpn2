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
- Play Protect — full explainer with screenshots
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

## 🛡️ "Blocked by Play Protect" — Full Explanation (Not a Virus)

<div style="text-align:center; margin:12px 0;">

<svg width="64" height="64" viewBox="0 0 64 64" style="margin-bottom:8px;">
  <defs>
    <linearGradient id="shieldG2" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#F59E0B"/>
      <stop offset="100%" stop-color="#EF4444"/>
    </linearGradient>
  </defs>
  <path d="M32 6 L54 16 L54 34 C54 44 44 54 32 58 C20 54 10 44 10 34 L10 16 Z" fill="url(#shieldG2)" opacity="0.92" stroke="#FEF3C7" stroke-width="1.5"/>
  <text x="32" y="38" text-anchor="middle" font-size="20" fill="white">🛡️</text>
  <circle cx="32" cy="32" r="26" fill="none" stroke="#F59E0B" stroke-width="1.2" opacity="0.35">
    <animate attributeName="r" values="26;30;26" dur="2.4s" repeatCount="indefinite"/>
    <animate attributeName="opacity" values="0.35;0;0.35" dur="2.4s" repeatCount="indefinite"/>
  </circle>
</svg>

<div style="font-size:12px; color:#92400E; background:#FFFBEB; border:1px solid #FDE68A; display:inline-block; padding:4px 12px; border-radius:20px;">

**Not malware** — Google is cautious because Arena is sideloaded outside Play Store ⚠️

</div>

</div>

### 🤔 What is this dialog?

<div style="background:#FFFBEB; border-left:4px solid #F59E0B; padding:14px 16px; border-radius:12px; margin:12px 0;">

**Google Play Protect** scans every APK installed outside Play Store.

Because Arena is intentionally distributed on **GitHub** (Play Store is sanctioned/slow for anti-censorship updates), Google labels it **"unknown"** — not "malicious".

You will see one of two variants:

| Variant | What you see | Meaning |
|:---|:---|:---|
| 🟡 **Warning** | `Blocked by Play Protect` / `Unknown app` | Simple caution — one tap to bypass |
| 🔴 **Blocked** | `Harmful app blocked` | Same warning in stronger wording — rarer |

> **Neither means Arena is a virus.** Arena is open-source and every build is inspectable. If you downloaded from this repo, it's safe.

</div>

### ❓ Why does it trigger for Arena (and every good sideloaded VPN)?

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

1. **Outside Play Store** — Play Protect only trusts in-store apps as "known".
2. **Requests `VPNService`** — every VPN needs it; Protect is sensitive to it.
3. **Contains native libs (`.so`)** — `Aether/Shroudly/Geph5` engines are native; heuristic flags unknown native code.
4. **Developer-signed** — APK is signed with the developer key, not Google's.

The same 4 reasons trigger the warning for **any** healthy sideloaded VPN — Mullvad, Amnezia, etc.

</div>

### ✅ Step-by-step: How to allow it (30 seconds)

<div style="background:#ECFDF5; border:1px solid #6EE7B7; border-radius:12px; padding:16px;">

**If you see an Install button:**

1. On the `Blocked by Play Protect` dialog → tap **More details** ⬇️
2. Button **Install anyway** appears → tap it
3. Done! Arena installs 🎉

**If it is hard-blocked:**

1. `Play Store → Profile (top-right) → Play Protect → Settings (gear)`
2. Temporarily toggle **Scan apps with Play Protect** OFF ⏸️
3. Install the APK again
4. Turn the same toggle **ON** again ✅ — phone is protected again.

> [!TIP]
> 💡 **Recommendation:** disable scanning only for this single install and re-enable immediately. No need to leave it off.

</div>

<div style="border:2px dashed #CBD5E1; border-radius:18px; padding:18px; text-align:center; background:linear-gradient(180deg,#FFFBEB 0%,#FEF3C7 100%); margin:14px 0;">

<div style="font-size:26px; margin-bottom:6px;">📸 🛡️</div>

**Play Protect screens — warning & "Install anyway"**

<div style="font-size:12px; color:#92400E; margin-top:6px;">

`play-protect-warning.png` + `play-protect-allow.png` — Pixel 8 screenshots (1080×2400) — to be replaced with real captures

</div>

</div>

### 🔍 How to verify you have the genuine file

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:12px 14px; border-radius:10px;">

- Only from here: `github.com/surena-prog/arena-vpn2/releases` → latest `Arena-arm64-v8a-release.apk` 📦
- Each Release lists its **SHA-256** — compare with your downloaded file
- In-app updater only accepts that hash — tampered file won't install 🔒

> [!CAUTION]
> 🚫 **Don't take re-uploaded APKs** from random channels — they may be tampered. Always use the GitHub source.

</div>

### 📨 Report the false positive (optional but helpful)

<div style="background:#EFF6FF; border:1px solid #BFDBFE; border-radius:12px; padding:14px;">

If you want the warning gone for everyone:

1. In the same Protect dialog → **Send feedback**
2. Write: `This is a legitimate open-source VPN, false positive`
3. Or file via `Play Console → Appeal` — the Arena team also submits each release for Google review.

Your report helps the next version not get flagged 🙏

</div>


---

## 🆘 Common install issues

<div align="center">

| Symptom | Fix | ⏱ |
|:---|:---|:---:|
| **App not installed** | Remove old version (Debug/Release signature differs) or free space | 30s |
| **Install blocked by Play Protect** | See above ☝️ — **More details → Install anyway** | 20s |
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
