# 00 — Introduction: What Arena Is, Why It Exists, and How It Works

*Read time: ~5 min. For step-by-step usage, see [13 — User Guide](13-user-guide.md). Full technical index: [docs/README.md](README.md).*

---

## 1. What Arena Is

**Arena** (`v1.0.0-r91`, `com.arena.vpn`) is an Android 10–15 VPN & anti-censorship client that runs **four independent engines** behind a single transactional UI and a single `VpnService` TUN (Sprint 1 Hardening: `ArenaVpnService` God Object `9531→2237` via 37 slices, `inventory 117/117`):

- **Aether** — the primary transport (MASQUE H3/H2, WARP/Gool, Tor, Psiphon, Zero Trust).
- **Shroudly** — a zero-root, zero-dependency C11 DPI-bypass layer (`zapret2` + `ByeByeDPI`) that can run alone or *in front of* any other engine.
- **Geph5** — an isolated Rust lifeline relay for when everything else is throttled.
- **VLESS-WS** — a zero-Xray, C11-accelerated VLESS+WebSocket engine with 0-RTT warm pool and self-updating Cloud ProxyIP pool.

Switching engine or profile never requires reinstalling, re-importing stores, or juggling separate apps — it's a profile field.

**What Arena is not:** a rebrand of V2Ray/Xray, a commercial VPN service, or a server operator. It is a client that speaks open protocols to infrastructure you control or that the community publishes.

---

## 2. Why a Multi-Engine Client?

Iranian networks (and similar environments) do not block one protocol — they fingerprint behaviours: SNI, ClientHello shape, QUIC vs TCP ratio, handshake timing, DNS answer sets, and per-ASN throttling. A single transport that works today can be `stall16k`-cut tomorrow at 14 kB into the download stream.

Arena's answer is **layered, not monolithic**:

| Layer | Role | Example |
|---|---|---|
| **Bypass** (Shroudly C11) | Break DPI classification *before* the handshake leaves the device | `mmap+vmsplice+splice` Fake-SNI, `Multi-TLSRec`, `DisOOB TTL=1+MSG_OOB` |
| **Transport** (Aether / VLESS / Geph5) | Carry bytes to an exit you choose | MASQUE, WARP, Tor, VLESS-WS, Geph5 fronting |
| **Selection** (AutoPilot) | Probe, rank, fallback, remember per network | `NetworkCensorshipProbe` → `AutoPilotSupervisor` → `NetworkCacheStore` (per-ISP) |
| **Sustain** (P3/Standby/Leak) | Keep the tunnel honest after it connects | Dead-Tunnel Watchdog, `1-RTT Keep-Alive` ping, Leak Self-Test, Wi-Fi Modem Guard |

Each layer can be reasoned about and tested in isolation — see [Architecture](01-architecture-overview.md) and [Build, CI & Release](06-build-ci-and-release.md).

---

## 3. The Four Engines in 30 Seconds

### Aether — `patterniha/Aether v2.4.0`
Vendored Rust crate (`core/aether`, BoringSSL `=5.3.0`, static `libc++`) exposed via `rust/arena-jni` (`libarena_jni.so`). 8 transports — `MASQUE H3 (QUIC v2)`, `MASQUE H2`, `WireGuard WARP`, `Gool`, `Gool Classic`, `MASQUE-in-MASQUE`, `Tor (Arti+Lyrebird)`, `Psiphon` — plus Cloudflare Zero Trust and `aether://` URI import/export. See [Protocols & Chaining](03-protocols-chaining-and-cli-mapping.md).

### Shroudly — `SH-01..04.1`
Portable C11 core (`core/shroudly`, `libshroudlycore_jni.so`) with *no* root, no `TCP_WINDOW_CLAMP`, no `SO_ATTACH_FILTER`. Ships `zapret2` record reframing (`Multi-TLSRec`, `midsld/sniext`), `ByeByeDPI` userspace fake (`Fake-TTL`, `udplen`, `OOB`), HTTP `rmspace`, `TLSMinor`, `10.10.34.*` block-page detection, 14-route **Multi-Race DoH**, staged **AdBlock**, and **BlockCheck** (5 packs: General/YouTube/Discord/Cloudflare/Social). Can front `WARP / Psiphon / Tor / any profile` via `ShroudlyChainPlanner`. See [Shroudly](07-shroudly-dual-engine.md).

### Geph5 — `GP-02..03.2`
Isolated pure-Rust `rustls+ring` relay (`core/geph5-relay → libgeph5.so`, 3-ABI PIE). Accelerated MelPoW + Mizaru2 blind tokens, 4 fronting paths, 8 chaining topologies, dual `SynchronousQueue` Edge Router (`DoH-over-SOCKS5`, `QUIC :443` fast-drop, `.ir` bypass, `198.19.0.0/16` mapdns), and real-device hardening (`BUG-2026-022..030`). See [Geph5](11-geph5-native-relay-and-lifeline.md).

### VLESS-WS — `VL-01..05`
Zero-Xray engine: local `SOCKS5/HTTP/DNS-53` listener, VLESS v0 + RFC6455 WS (with `wsXorMask`), adaptive **0-RTT warm pool** (`FULL_WS_0RTT`/`PRE_TLS_WARM`), `ObfsParams` padding, `Staggered Race` dialer, `ClientHelloSplitSocket` (direct-path anti-DPI), **Dual-Context Clean-IP Scanner** (pre-connect + in-tunnel, multi-port `443..8443`, custom CIDR), and **self-updating 6h Cloud ProxyIP pool** (`vless_clean_pool_v1.json`, `useTls && !allowInsecure` guard, Wave-2 fallback to Anycast). Unified Warm `1-RTT Keep-Alive` ping across all engines. See [VLESS & Scanner](09-vless-engine-clean-scanner-and-cloud-pool.md).

---

## 4. Key Properties

- **60/120 fps UI** — `ObsidianHaloCore` orbital button, framed glass `Status/Timer/IP` pod, Bezier `TrafficSparkline`, `HorizontalPager` + capsule nav, `Vazirmatn` RTL.
- **Smart automation** — AutoPilot cascade, per-network `learned-tls.txt` + endpoint cache (`NetworkCacheStore`), Smart Scan, `1-RTT` ping that matches Speedtest (warm `Keep-Alive`, not cold SOCKS+TLS).
- **Battery & modem aware** — `StandbyPowerController` pauses all ` :vpn` loops/timers on `SCREEN_OFF` (`<5 ms` wake); `Smart Wi-Fi Modem Guard` paces probes on home CPE (`mapdns` + `TUN MTU 1280`) without throttling cellular.
- **Leak honest** — one-tap parallel `DNS/IPv4/IPv6` self-test + `isLockdownEnabled` (Kill-Switch) monitor.
- **Auditable** — `verify-contracts.py` fails on mismatched JNI/CLI/env/i18n/docs; Shroudly C under `ASan+UBSan+TSan+fanalyzer`; reproducible `versionCode` + SBOM.

---

## 5. Project Status

| Milestone | What landed | Verified by |
|---|---|---|
| `P1-01..04` AutoPilot | Probe → cascade → watchdog → per-ISP cache | `AutoPilotSuiteTest` |
| `DX-01` CI & Updater | 3-workflow CI (`arena-latest` / `arena-vless-lab`) + `InAppUpdateManager` | `arena-latest` |
| `SH-01..04.1` Shroudly | Dual-Engine + `zapret2` + `ByeByeDPI` + audit (`ASan/UBSan/TSan`) | `ShroudlySuiteTest` |
| `P3-01..04` Resilience | Roaming, zero-wakeup standby, leak test, modem guard | `ResilienceAndLeakSuiteTest` |
| `VL-01..05` VLESS | Standalone engine + warm `0-RTT` + real `1-RTT` ping | `VlessWsSuiteTest` |
| `UI-01..03` Design | `Cosmic Aurora v2` + `Obsidian Halo v2.1` | APK `r62` |
| `GP-01..03.2` Geph5 & VLESS Pool | `libgeph5` lifeline + Cloud ProxyIP + hardened data plane | `GephRelaySuiteTest` + `r90` APK |
| `BUG-2026-034..040` | Data-plane & health instrumentation (`VlessStreamSlots`, watchdog, queue fix) | Device: 695 streams, 0 reject |
| `Sprint 1 Hardening` | God Object `ArenaVpnService 9531→2237` (37 slices: Orchestrators/Managers, `StoreCipher`, `SubscriptionUpdater`, `QrScannerDialog`, `LiveDiagnostics`) + `inventory 117/117` | `preflight 13/13` + `verify 0/0` (`PR #7` `fc09189`) |

Further implementation context: [Roadmap](../roadmap/README.md) and the public maintainer guides in this directory.

---

## 6. Where to Go Next

- **To use Arena:** [User Guide — Install → First Tunnel](13-user-guide.md) (screenshots, each engine, troubleshooting).
- **To build or hack:** [Build & CI](06-build-ci-and-release.md) → [Agent Playbooks](05-agent-playbooks.md) (checklists per task type).
- **To understand a subsystem:** pick it from [docs/README.md](README.md) — each doc names the exact files, FFI symbols, and tests.
- **To see what's coming:** [Roadmap]( ../roadmap/README.md) (`P2`/`P4`/`P5` blueprints) and [Validation Checklist (FA)](validation/master-field-test-checklist-fa.md).

---

* فارسی: این یک کلاینت چندموتوره اندروید (۱۰–۱۵) است که چهار موتور مستقل را پشت یک UI و یک TUN واحد جمع کرده؛ هر موتور را می‌توان جدا تست کرد. برای راهنمای گام‌به‌گام فارسی، [راهنمای استفاده](13-user-guide.md) را ببینید.*
