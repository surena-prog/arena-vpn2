<p align="center" style="font-size:42px; margin:4px 0;">👤</p>

# 04 — Profiles: Create, Import & Subscriptions

<div style="background:linear-gradient(135deg,#FFF7ED 0%,#FFEDD5 50%,#FED7AA 100%); border:1px solid #FDBA74; border-radius:14px; padding:14px 18px; text-align:center; font-size:13px; color:#9A3412;">

**Profile = portable bundle:** engine + protocol + server + bypass trick — share via `aether://` or `vless://` 📦

</div>

<div style="text-align:center; margin:10px 0 14px 0;">

<span style="background:#EFF6FF; border:1px solid #BFDBFE; padding:6px 14px; border-radius:20px; font-size:12px; color:#1E40AF;">⏱ 5 min</span> <span style="background:#F0FDF4; border:1px solid #86EFAC; padding:6px 14px; border-radius:20px; font-size:12px; color:#065F46;">Level: Beginner → Intermediate</span>

</div>

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px;">

**📑 In this chapter:**

- Create a profile — from link to suggestions
- Import via QR / file / clipboard
- 4-tab editor — what each tab does
- Subscriptions — safe auto-update
- Sharing & switch without disconnect

</div>

---

## ✨ Create a profile

<p align="center" style="font-size:12px; color:#64748B;">`Profiles → + New` — pick one</p>

<div align="center">

| You paste | Arena understands | Example |
|:---|:---|:---|
| `aether://...` | Full Aether profile (MASQUE/WARP/Tor/Psiphon) | `aether://warp@...` |
| `vless://uuid@host:port?...` | VLESS-WS without Xray | `vless://...#Germany` |
| `arena://...` | Multi-profile bundle + settings | Bulk share |
| Raw `CLI` flags | Converted to profile | `--warp-key ...` |

</div>

<div style="background:#F0F9FF; border-left:4px solid #0EA5E9; padding:10px 14px; border-radius:10px; margin:10px 0;">

📝 **4 tabs — nothing saves until Save:**

**General** (name, icon) → **Engine** (protocol, SNI) → **Network** (MTU/DNS) → **Advanced** (headers, ALPN)

</div>

---

## 📷 Import via QR / File

<div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:12px; padding:14px;">

<div align="center">

| Method | How | Tip |
|:---|:---|:---|
| 📷 **Scan QR** | CameraX + MLKit auto-detects | Enough light + clean lens |
| 📄 **Import .txt/.json** | Feed via SOCKS 127.0.0.1:1819 + Ed25519 pin | MITM-safe |
| 📋 **From clipboard** | One tap — done! | Fastest |

</div>

> Camera permission asked only at scan time.

</div>

---

## 🔄 Subscriptions — auto update

<p align="center" style="font-size:12px; color:#92400E;">`Profiles → Subscriptions` — give URL, rest is automatic</p>

<div style="background:#FFFBEB; border:1px solid #FDE68A; border-radius:12px; padding:14px; text-align:center;">

Give subscription URL → updates every `X` hours **inside tunnel** — **never overwrites personal profiles** 🔒<br/>
Ed25519 pin anti-MITM — bad signature = update rejected 🛡️

</div>

<div style="background:#FEF3C7; border-radius:10px; padding:10px; text-align:center; margin:10px 0; font-size:12px;">

⚠️ If subscription fails, connect first — inside tunnel is safer for update.

</div>

---

## 📤 Sharing

`Long-press → Share` →

<div style="background:#F0FDF4; border:1px solid #BBF7D0; border-radius:12px; padding:12px;">

- `aether://` / `vless://` / `arena://` copy 📋
- Full-screen QR — friend scans
- Share file for messenger

</div>

---

## ⚡ Switch without disconnect

<div style="background:linear-gradient(135deg,#ECFDF5 0%,#D1FAE5 50%,#A7F3D0 100%); border:1px solid #6EE7B7; border-radius:12px; padding:12px; text-align:center;">

`Home → Dock → another profile` → switches without full disconnect.<br/>
<span style="font-size:12px; color:#065F46;">Same engine = warm tunnel 🔥 — faster than reconnect</span>

</div>

<div align="center">

![Profiles](../images/profiles.svg)

<sub><bdi dir="ltr">profiles.svg</bdi> — Profiles — engine chips, health dots and subscriptions</sub>

</div>

<div align="center" style="margin:16px 0;">

<a href="./05-engines.md" style="background:linear-gradient(90deg,#F97316,#F59E0B); color:white; padding:12px 22px; border-radius:12px; text-decoration:none; font-weight:700; display:inline-block;">Next: Engines overview →</a>

</div>

<div style="text-align:center; font-size:11px; color:#94A3B8; border-top:1px solid #E2E8F0; padding-top:10px;">

[⬅️ Home](./03-home.md) · [Engines ➡️](./05-engines.md) · Chapter 04 of 17

</div>
