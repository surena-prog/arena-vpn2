# 13 — User Guide: Install, Create Profiles, and Use Each Engine

> **✨ New & complete guide → [`user-guide/README.md`](../user-guide/README.md) — 17 chapters (fa/en), 4 logical phases, with a dedicated [Inspirations & Innovations](../user-guide/fa/16-inspirations.md) chapter that names every source (zapret/Xray/Geph/WARP) and explains what Arena added & why better. This page is now a concise legacy summary.**

*Audience: end users and testers. Developers: [Introduction](00-introduction.md) → [Build & CI](06-build-ci-and-release.md) → [Playbooks](05-agent-playbooks.md). For the polished everyday guide, open **[📘 User Guide — fa](../user-guide/fa/README.md) · [en](../user-guide/en/README.md)** — same content, designed for 1080×2400 with Mermaid, chips & device previews.*

> **فارسی:** همین راهنما به زبان فارسی — کامل، تصویری و با فصلِ جدیدِ الهامات — در [`user-guide/fa/README.md`](../user-guide/fa/README.md) آمده — مرحله‌به‌مرحله از نصب تا اولین تونل، با باکسِ «الهام → نوآوری: چرا بهتر» در هر موتور و فصلِ ۱۶ِ اختصاصی. این صفحه خلاصهٔ فنی باقی می‌ماند.

---

## 1. Install (30 seconds)

### From Releases (recommended)

1. Open **[Releases](https://github.com/surena-prog/arena-vpn2/releases)** → download the latest `Arena-arm64-v8a-release.apk` (or `universal` if unsure).
2. Android will ask **Install unknown apps** for your browser — allow it → **Install**.
3. Open Arena → **Allow VPN** (system dialog, once) → you are ready.

> *Updating?* Arena checks GitHub Releases in-app (`InAppUpdateManager`, proxied via your active tunnel when connected, DoH+split-socket fallback when not) and offers an APK update — no Play Store needed.

### First Launch Language

On first launch after install, Arena auto-detects the OS locale: **Persian** for `fa` system language, **English** otherwise. Switch anytime via the `EN`/`فا` toggle in the top bar — your manual choice is persisted and never overwritten.

---

## 2. Your First Profile & First Tunnel

### 2.1 Create or Import

*Home → Profiles → **New** (or **Import**):*

| Paste this | Arena does |
|---|---|
| `aether://...` | Full Aether profile (MASQUE/WARP/Tor/Psiphon/ZeroTrust + anti-DPI opts) |
| `vless://uuid@host:port?type=ws&...` | Standalone VLESS-WS profile (`SavedVlessProfile`, no Xray) |
| `arena://...` | Arena bundle (profiles + global settings) |
| Raw CLI flags | Parsed by `AetherCommandBuilder` into a profile |

*Profiles are **transactional** — editing opens a dedicated full-screen `ProfileEditorScreen` (4 tabs); nothing is saved until you press **Save**. Global device settings (TUN, MTU/DNS, Split Tunnel, local ports) live separately in **Global Network** (6-page hub) — see [Architecture](01-architecture-overview.md).*

### 2.2 Connect

*Home → **Orbital Power Button** (living sonar + orbital rings, no inner text):*

- Tap to connect — the **Unified Framed Glass Pod** shows Status → Timer → Exit IP (tap IP to copy).
- The **dock** shows the active profile/engine; tap to quick-switch without disconnecting.
- The **dual telemetry** (Download/Upload) + **Bezier sparkline** + **Leak Tests strip** update live.

### 2.3 Verify You Are Protected

*Home bottom → **Leak Tests** → **Run**:* parallel `DNS / IPv4 / IPv6` check + `Kill-Switch` (`isLockdownEnabled`) monitor. Or *Global → **BlockCheck***: 5 targeted packs (General/YouTube/Discord/Cloudflare/Social) probe DPI on real ClientHellos and report the recommended technique per host.

---

## 3. Using Each Engine

### Aether (primary)

Best for: general browsing, WARP egress, Tor/Psiphon fallback, Zero Trust.

- Pick **Engine: Aether** → choose transport: `MASQUE H3 (QUIC v2)` is fastest; `MASQUE H2` is most compatible behind corporate firewalls.
- **Shroudly Front** toggle chains C11 DPI-bypass *in front of* Aether (`Shroudly → Aether`) — useful when the handshake itself is fingerprinted.
- **TUN VPN** vs **Proxy-Only** (`127.0.0.1:10808`): Proxy-Only leaves system traffic untouched; TUN captures all apps (respects Split Tunneling).

### Shroudly Direct

Best for: when the ISP throttles or injects `10.10.34.*` block pages on TLS but leaves TCP open.

- Pick **Engine: Shroudly Direct** → the C11 core handles DoH (14 routes, auto-ranked) and anti-DPI directly.
- **WARP/Geph5/Psiphon/Tor chaining** — `ShroudlyChainPlanner` can put Shroudly in front of a second hop (MASQUE H2 → WARP is the classic `Shroudly → WARP` combo).
- **AdBlock & Domestic Bypass** — staged OISD/StevenBlack lists + `directDomains` + `.ir` direct bypass; check `core/shroudly/assets/` for caps.
- **BlockCheck** runs *non-blocking* while connected; results feed `learned-tls.txt` (per-network, 30-day disk, live engine memory).

### Geph5 Lifeline

Best for: severe censorship or when Aether/Shroudly are fully blocked — the isolated Rust relay is designed to survive it.

- Enable **Geph5 Lifeline** → Arena spawns `libgeph5.so` as a PIE child; MelPoW (accelerated PoW) mints a daily Mizaru2 token, 24-digit backup restores it.
- 4 fronting paths + 8 topologies are raced (`PriorityRace`); the winner is remembered per network.
- `GP-03.2` hardening: `DoH-over-SOCKS5`, Free/Plus `UDP ASSOCIATE`, `QUIC :443` fast-drop, `.ir` bypass, isolated `mapdns`, Wi-Fi modem guard.
- *No account needed* for Free tier; Plus `Direct/Dedicated Exit` needs credentials in **Global → Geph5**.

### VLESS-WS

Best for: your own `vless://` endpoints, Cloudflare clean IPs, or when you need a lightweight local SOCKS5/HTTP proxy that other apps can point at.

- Pick **Engine: VLESS** → paste `vless://` → Arena validates TLS (`useTls && !allowInsecure`) and WS params.
- **Clean-IP Scanner** — *Profiles → VLESS Clean Scanner*: Dual-Context (pre-connect + in-tunnel), multi-port (`443..8443`), custom CIDR; runs paced (`≤50 SYN/s` on Wi-Fi via modem guard).
- **6h Cloud ProxyIP Pool** — `vless_clean_pool_v1.json` syncs from `xgonce/Cloudflare_IP` automatically every 6h or on-demand; Wave-2 fallback to internal Anycast if the feed is unreachable.
- **Warm Pool** — `FULL_WS_0RTT` keeps full WS sessions warm; `PRE_TLS_WARM` keeps TLS warm; `triggerWarmReplenishAsync` refills after `SCREEN_ON`.
- Exposes `127.0.0.1:<socksPort>` (SOCKS5 + HTTP CONNECT + DNS-53 + UDP ASSOCIATE), optionally `1820/10809` HTTP dedicated port — point any app at it.

---

## 4. Common Tasks

| Task | Where |
|---|---|
| **Switch profile without disconnect** | Home dock → pick profile → `switchProfileWithoutReconnect` |
| **Export/share a profile** | Profiles → long-press → Share → `aether://` / `arena://` / QR |
| **Split Tunneling** | Global Network → *Split Tunnel*: `Only Selected` vs `Exclude Selected` apps (fails closed if no non-self app matches) |
| **Local ports** | Global → `10808` SOCKS, `1820`/`10809` HTTP, `1819`/`1822`/`1823`/`1824` internal TUN/Geph — all reserved-port aware |
| **WARP key** | Global → WARP → paste `warp+` key file; `warp-rotate` tested |
| **Private DNS conflict** | Shroudly auto-detects Android Private DNS `DoT:853` and warns — disable it for C11 DoH to win |
| **Battery exemption** | System → *Battery → Unrestricted* for Arena → `HyperOS/MIUI` & `OneUI` helper in `StandbyPowerController` |

---

## 5. Troubleshooting

| Symptom | What to check |
|---|---|
| **Connected but no data** (`STATS` stuck, page never loads) | Check Leak Test — if `DNS` shows `10.10.34.*` you are on a block page, not a tunnel. Try BlockCheck → apply recommended technique; or switch to Geph5 lifeline. |
| **TUN `fdsan` SIGABRT on disconnect** | Update — fixed (`TProxyStopService()` before `tunPfd.close()`). If you see it, capture `logcat -b crash` and file an issue with the `tombstone`. |
| **`Private DNS` warning** | Settings → Network → Private DNS → **Off/Automatic** — C11 DoH needs port 53. |
| **Wi-Fi works, cellular doesn't (or vice versa)** | Per-ISP cache may hold a stale endpoint — toggle Wi-Fi off/on to trigger `onPhysicalNetworkChanged` + `resolveOrScanOptimalVlessEndpoint`. Or *Global → Smart Scan*. |
| **Only one site blocked** | Try VLESS clean-IP rescan for that host; DoH ranker (`ShroudlyDnsStack`) re-ranks on every `BlockCheck`. |
| **Battery drain** | Ensure `Unrestricted` battery is set; check `adb shell dumpsys batterystats` — `:vpn` should show 0 wakeups on `SCREEN_OFF` (StandbyPowerController). |

For deeper diagnosis (logs, `verify-contracts.py` output, C sanitizer): see [Build, CI & Release](06-build-ci-and-release.md) or capture `System & Style → Console → copy` and attach to an issue.

---

## 6. FAQ

**Q: Do I need root?** No. Every DPI bypass is userspace (`VpnService` TUN + `mmap+vmsplice+splice`).

**Q: Where is my data sent?** Nowhere Arena controls — exits are your Aether/VLESS/Geph5 endpoints or the Tor/Psiphon/WARP edge you chose. No analytics, no account (except optional Geph5 Plus/Zero Trust you configure).

**Q: Can I use Arena as a local proxy for other apps?** Yes — Proxy-Only mode (`127.0.0.1:10808`) + `TUN VPN` off. Point the other app at that SOCKS5/HTTP endpoint.

**Q: How do I report a network that blocks Arena?** Run *System → Console → Copy* + *Global → BlockCheck → Copy* on that network, note ISP (MCC+MNC or Wi-Fi ISP), and open an issue with the [Field Checklist](validation/master-field-test-checklist-fa.md) tags (`FT-SH-*`/`FT-VL-*`).

---

*Next: [Build & CI — from fetch to signed APK](06-build-ci-and-release.md) · [Protocols & Chaining](03-protocols-chaining-and-cli-mapping.md) · [Full docs index](README.md)*
