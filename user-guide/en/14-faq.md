<p align="center" style="font-size:42px; margin:4px 0;">❓</p>

# 14 — FAQ

<div style="background:linear-gradient(135deg,#EFF6FF 0%,#DBEAFE 50%,#E0F2FE 100%); border:1px solid #BFDBFE; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#1E3A8A;">

**Fastest answers — one glance, one answer** 👀<br/>
<span style="font-size:11px; color:#64748B;">40 real user questions — if not here, ask in Issues</span>

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 8 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Everyone</span>

</div>

<div style="text-align:center; margin:10px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:5px 10px; border-radius:20px; font-size:11px;">🔐 Security</span> <span style="background:#F0FDF4; border:1px solid #BBF7D0; padding:5px 10px; border-radius:20px; font-size:11px;">⚡ Speed</span> <span style="background:#FFF7ED; border:1px solid #FDBA74; padding:5px 10px; border-radius:20px; font-size:11px;">📦 Profiles</span> <span style="background:#FCE7F3; border:1px solid #F9A8D4; padding:5px 10px; border-radius:20px; font-size:11px;">🛡️ Install</span>

</div>

---

## 🔐 Security & privacy

<details>
<summary>🔐 Needs root?</summary>

**No.** Just Android VpnService — no root ✅ — works on stock phone.

</details>

<details>
<summary>📊 Where does data go? Who sees exit?</summary>

Exit is yours (Aether / VLESS / Geph5) — we have no server; app is a client. On-device AES-GCM encrypted — we don't see where you go.

</details>

<details>
<summary>📝 Do you log? Is IP recorded?</summary>

**No.** Only 30-day per-network cache to remember winning trick — not browsing history. Diagnostic log only in RAM & temporary.

</details>

<details>
<summary>🛡️ Play Protect says harmful — is it a virus?</summary>

A warning alone cannot establish whether the file is safe or malware. If it is marked harmful, do not install it or disable protection; see the [install guide](./01-install.md).

</details>

<details>
<summary>🔒 Is Install anyway safe?</summary>

Official download or open source alone does not guarantee safety. Check the hash and APK signature as described in [release verification](../../docs/verification-and-field-method-fa.md), and do not dismiss the warning.

</details>

<details>
<summary>📦 How to verify not tampered?</summary>

Compare the file hash with the same release and verify its signature; see the trust limitations in [release verification](../../docs/verification-and-field-method-fa.md).

</details>

---

## ⚡ Speed & connection

<details>
<summary>🔗 Why not connecting first try?</summary>

AutoPilot races multiple paths — wait 10s. If not, switch engine to Shroudly or do the 5 checks in [Troubleshooting](./13-troubleshooting.md).

</details>

<details>
<summary>🐢 Why slow?</summary>

1) Hit 1-RTT ping — over 300ms? Set location to DE/NL. 2) Set MTU to 1200 on MCI. 3) Simplify VLESS topology.

</details>

<details>
<summary>🔋 Heavy battery?</summary>

Set Arena → Battery → Unrestricted, otherwise Android kills tunnel and reconnects — that churn drains. Proxy-Only uses less.

</details>

<details>
<summary>📶 Wi-Fi yes, mobile no?</summary>

Separate cache! Each network has its own memory — toggle Wi-Fi or hit Smart Scan to find winner for mobile too.

</details>

<details>
<summary>🧠 Hybrid Smart?</summary>

95% direct, only sanctioned sites via foreign — fast + open ⚡ — great for streaming & banking.

</details>

<details>
<summary>🆘 Everything blocked — what now?</summary>

Geph5 — emergency rescue with 8 topologies 🟢 — leave on Auto and connect. Slower but gets through.

</details>

---

## 📦 Profiles & settings

<details>
<summary>🔌 Proxy for another app?</summary>

Yes — Proxy-Only `127.0.0.1:10808` — only apps pointed to proxy go through; rest direct. Great for single browser.

</details>

<details>
<summary>🟣 What is VLESS? Difference from Xray?</summary>

VLESS-WS without Xray — just paste `vless://`; lighter 🪶 and no extra core.

</details>

<details>
<summary>🔍 What is Clean IP?</summary>

Unblocked & nearby Anycast IP — scanner tests hundreds and picks fastest; no guessing.

</details>

<details>
<summary>📷 QR not working?</summary>

Enough light + clean lens + camera permission. Or paste link — same result.

</details>

<details>
<summary>🔄 Subscription not updating?</summary>

Connect first, then `Subscriptions → Refresh` — inside tunnel is safer and Ed25519 passes easier.

</details>

<details>
<summary>🌐 Split Tunnel — which?</summary>

Not sure → ALL_APPS (default). Want only browser → ONLY_SELECTED. Want banking direct → EXCLUDE_SELECTED.

</details>

---

<div style="background:#F0FDF4; border-left:4px solid #22C55E; padding:12px 14px; border-radius:10px; text-align:center;">

💬 **More questions?** Ask in GitHub Issues — this guide improves with your feedback! 🙏<br/>
<span style="font-size:11px; color:#64748B;">Usually under 24h — come with Console + BlockCheck logs</span>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px; margin-top:16px;">

[⬅️ Troubleshooting](./13-troubleshooting.md) · [Glossary ➡️](./15-glossary.md) · Chapter 14 of 17

</div>
