# Arena VPN — Engineering & Maintainer Documentation

This `docs/` directory is the canonical technical reference and step-by-step operational guide for **Arena** (`com.arena.vpn`), an Android 10+ (`minSdk = 29`, `targetSdk = 35`) anti-censorship VPN and proxy client powered by **[`TGIR0/Aether`](https://github.com/TGIR0/Aether/tree/52e295cb8e7999808fd971a109df711d9fa210b8)** (`v2.5.0`, commit `52e295cb8e7999808fd971a109df711d9fa210b8`).

It helps contributors understand the main subsystems, locate relevant files, and make changes with the project checks in mind.

---

## Documentation Index

**Start here:** **[00 — Introduction](00-introduction.md)** (what Arena is, why multi-engine) → **User? → [📘 User Guide (fa/en)](../user-guide/README.md)** (everyday use, no jargon) → **[13 — User Guide](13-user-guide.md)** (short legacy) → then the deep dives below.

> **New:** everyday user docs moved to **`user-guide/`** (bilingual fa/en, beautiful, complete). `docs/` stays for developers/agents.

| Document | Purpose & When to Read |
| :--- | :--- |
| **[`00-introduction.md`](00-introduction.md)** | **New!** What Arena is, why 4 engines, key properties, project status, where to go next (5 min). |
| **[`13-user-guide.md`](13-user-guide.md)** | **New!** End-user manual: install, first profile, Aether/Shroudly/Geph5/VLESS walkthroughs, common tasks, troubleshooting, FAQ (Persian + English). |
| **[`01-architecture-overview.md`](01-architecture-overview.md)** | Dual-process Android architecture (`main` UI vs `:vpn` background process), loop-free zero-root TUN design, file-descriptor ownership, atomic JSON storage, and broadcast IPC. |
| **[`02-native-core-and-jni.md`](02-native-core-and-jni.md)** | Vendored `core/aether` internals, `rust/arena-jni` (`libarena_jni.so`), isolated pure-Rust `core/geph5-relay` (`libgeph5.so`), BoringSSL static `libc++` linkage, `hev-socks5-tunnel` (`libhev-socks5-tunnel.so`), SELinux W^X binaries (`liblyrebird.so`, `libpsiphon.so`), and telemetry/log ring buffers. |
| **[`03-protocols-chaining-and-cli-mapping.md`](03-protocols-chaining-and-cli-mapping.md)** | Complete reference for all primary transports, Tor/Psiphon/Geph5 forward & reverse chains, local port topology (`1819`/`1820`/`1822`/`1823`/`1824`), `AetherCommandBuilder.kt` flag mapping, `hev-socks5-tunnel` YAML generation (`RFC 2544` `198.19.0.0/16` `mapdns`), and `aether://` profile URIs. |
| **[`04-ui-navigation-and-state.md`](04-ui-navigation-and-state.md)** | Jetpack Compose screen hierarchy, transactional 4-tab `ProfileEditorScreen` (Create/Edit), device-wide `GlobalNetworkScreen`, `OrbitalPowerCore` Canvas rendering, bilingual RTL/LTR (`Vazirmatn`), Home Screen Widgets, and Quick Settings Tile. |
| **[`05-agent-playbooks.md`](05-agent-playbooks.md)** | **Step-by-step checklists** for adding core flags, modifying UI/profiles, updating native dependencies, changing service/widget code, and debugging CI builds. |
| **[`06-build-ci-and-release.md`](06-build-ci-and-release.md)** | Local build scripts (`scripts/setup-deps.sh`, `scripts/build-native.sh`, `scripts/build-shroudly.sh`, `scripts/build-geph5.sh`, `scripts/fetch-native.sh`), Gradle split APKs, R8/ProGuard rules, signing, the **12-workflow CI architecture** (build/test gates, the two real-emulator gates, the 🔬 Audit Lab, native cache freshness gating via `scripts/native-src-hash.py`), and the `core/aether` Rust test job that only runs on Rust changes. |
| **[`07-shroudly-dual-engine.md`](07-shroudly-dual-engine.md)** | Isolated C11 `shroudly-core` (`libshroudlycore_jni.so`), Dual-Engine orchestration (`AETHER_TUNNEL` vs `SHROUDLY_DIRECT`), `zapret2` (`SH-03`) & `ByeByeDPI` (`SH-04`) zero-root anti-DPI, Multi-Race DoH, C11 AdBlock, non-blocking `BlockCheck`, Private DNS detector, and WARP/Geph5/Psiphon/Tor chaining (`SH-02` & `GP-03`). |
| **[`09-vless-engine-clean-scanner-and-cloud-pool.md`](09-vless-engine-clean-scanner-and-cloud-pool.md)** | Standalone zero-Xray `VLESS + WS` engine (`CoreEngineMode.VLESS_ENGINE`), all `VlessConnectionMode` topologies (including `GEPH_AUTO` & `VLESS -> Geph5`), `0-RTT` adaptive warm socket pool & `ObfsParams` padding (`GP-01`), Dual-Context `VlessCleanIpScanner`, self-updating 6h `xgonce/Cloudflare_IP` Cloud `ProxyIP` Pool, and unified Warm `1-RTT` `Keep-Alive` ping. |
| **[`10-cosmic-aurora-v2-and-obsidian-halo-ui.md`](10-cosmic-aurora-v2-and-obsidian-halo-ui.md)** | **Cosmic Aurora v2 & Obsidian Halo v2.1 UI/UX architecture**: `ObsidianHaloCore` living Connect Button (zero inner text), Unified Framed Glass Status/Timer/IP Pod (`Model 1`), Quick-Switch Bottom Sheet, arrow-free `ArenaStepPath` chips, dual Download/Upload telemetry + smooth Bezier `TrafficSparkline`, bottom `Leak Tests` strip, swipeable 4-tab `HorizontalPager` + `LocalSubPageTracker`, isolated `ui-studio/` prototyping, and one-time first-launch OS locale auto-detection (`UI-01` .. `UI-03`). |
| **[`11-geph5-native-relay-and-lifeline.md`](11-geph5-native-relay-and-lifeline.md)** | **Isolated Geph5 Native Relay, 8-Topology Lifeline & Real-Device Hardening (`core/geph5-relay` -> `libgeph5.so` + `GephRelaySession.kt`, `GP-02` .. `GP-03.2`)**: pure-Rust `rustls` + `ring` PIE binary, 4-tier `PriorityRace` Domain Fronting, accelerated `MelPoW` + `mizaru2` blind RSA tokens + 24-digit account backup/pre-minting, dual `SynchronousQueue` Edge Router (`DoH-over-SOCKS5`, Free/Plus `UDP ASSOCIATE`, `QUIC` `:443` fast-drop, `.ir` bypass, isolated `198.19.0.0/16` `mapdns`), `--wifi-modem-guard`, and `arena-native-cache` CI pipeline. |
| **[`verification-and-field-method-fa.md`](verification-and-field-method-fa.md)** | **Persian verification and field methodology**: APK/hash/signature caveats, reproducibility limits, and the Aether H2/H3 DNS data-plane, endpoint fallback, and registration test matrix. |
| **[`validation/master-field-test-checklist-fa.md`](validation/master-field-test-checklist-fa.md)** | **Living Master Field-Test & Acceptance Ledger (Persian)**: categorized real-device test checklist (`FT-SH-*`, `FT-SC-*`, `FT-VL-*`, `FT-RS-*`, `FT-AE-*`, `FT-UI-*`, and reserved `FT-NEXT-*` slots for `Flight-Recorder v2`, `Smart Network Sense`, `HYBRID_SMART`, `VLESS ECH`, `Rust Core`, and `Central Smart Auto`) with ISP tags, pass criteria, and session history log. |
| **[`validation/vless-udp-device-test-report.md`](validation/vless-udp-device-test-report.md)** | **Physical-device and hosted-server UDP checklist**: ADB evidence commands, legacy/persistent UDP v2 matrix, roaming/idle/churn measurements, DNS/MTU/memory tables, explicit TLS and Cloudflare Worker caveats, and release sign-off template. |
| **[`architecture/dns-tun-traffic-path-map.md`](architecture/dns-tun-traffic-path-map.md)** | **Shared TUN / DNS / MTU / QUIC map across all engines**: `mapdns` semantics verified against upstream `hev-socks5-tunnel` (A-only, synthetic `TTL=1`, no upstream resolver), per-engine resolver vantage (`Aether` exit-side `--dns`, `Shroudly` Multi-Race DoH, `VLESS` server-side), MTU and QUIC policy tables, the real effect matrix of the HD streaming toggle, `OBS-01..10` observations, and the device test plan (`T0..T7`). Source-derived only — no device capture, no confirmed defect. |
| **[`architecture/project-rewrite-plan.md`](architecture/project-rewrite-plan.md)** | Compatibility-first modernization plan covering persistence, repositories, VPN lifecycle, native protocols, UI/localization, and per-stage validation gates. |
| **[`../roadmap/README.md`](../roadmap/README.md)** | Phased roadmap (`P1-01` .. `SH-04.1` .. `VL-05` .. `UI-03` .. `P3-04` .. `GP-03.2` in Persian with exact technical file/FFI references), covering smart auto-pilot, clean-IP scanning, Shroudly anti-DPI, standalone VLESS-WS, Geph5 lifeline, Cosmic Aurora / Obsidian Halo UX, and tunnel resilience. |
| **[`images/README.md`](images/README.md)** | Screenshot placeholders for `README.md` hero row (`home.png`, `profiles.png`, `editor.png`, `global.png`). |

---

## Quick Task Routing Matrix for Agents

1. **Adding or changing a per-profile protocol/anti-DPI/routing option**:
   - Read [`03-protocols-chaining-and-cli-mapping.md`](03-protocols-chaining-and-cli-mapping.md) and **Playbook 1** in [`05-agent-playbooks.md`](05-agent-playbooks.md).
   - Touch: `ArenaModels.kt` -> `AetherCommandBuilder.kt` -> `ProfileEditorScreen.kt` -> `Strings.kt` -> `AetherCommandBuilderTest.kt`.
2. **Adding or changing a device-wide setting (TUN, MTU, DNS, local ports, Split Tunneling)**:
   - Read [`04-ui-navigation-and-state.md`](04-ui-navigation-and-state.md) and **Playbook 2** in [`05-agent-playbooks.md`](05-agent-playbooks.md).
   - Touch: `GlobalSettings` in `ArenaModels.kt` -> `AetherCommandBuilder.kt` / `ArenaVpnService.kt` -> `GlobalNetworkScreen.kt` -> `Strings.kt`.
3. **Modifying the VPN lifecycle, TUN interface, notifications, QS tile, or Home Widgets**:
   - Read [`01-architecture-overview.md`](01-architecture-overview.md) first to avoid Android `fdsan`, `RemoteViews`, or API 34+ `ForegroundService` / `TileService` crashes.
   - Touch: `ArenaVpnService.kt`, `ArenaIpc.kt`, `ArenaTileService.kt`, `ArenaControlWidgetProvider.kt`, `ArenaCompactWidgetProvider.kt`.
4. **Updating Rust JNI or native C/Go components**:
   - Read [`02-native-core-and-jni.md`](02-native-core-and-jni.md) and [`06-build-ci-and-release.md`](06-build-ci-and-release.md).
   - Touch: `rust/arena-jni/src/lib.rs`, `ArenaNative.kt`, `scripts/build-native.sh`.
5. **Modifying the standalone VLESS-WS engine, 6-topology routing, Clean IP Scanner, Cloud `ProxyIP` Pool, or Warm 1-RTT Ping**:
   - Touch: `VlessWsProtocol.kt`, `VlessWsEngineSession.kt`, `VlessCleanIpScanner.kt`, `ArenaModels.kt`, `ArenaVpnService.kt`, `TunnelLeakSelfTester.kt`, `OrbitalHomeScreen.kt`, `VlessWsSuiteTest.kt`.
6. **Prototyping or modifying Compose UI screens, `ObsidianHaloCore`, `HorizontalPager` navigation, BiDi step-paths, or locale initialization**:
   - Read [`10-cosmic-aurora-v2-and-obsidian-halo-ui.md`](10-cosmic-aurora-v2-and-obsidian-halo-ui.md) and **Playbook 7** in [`05-agent-playbooks.md`](05-agent-playbooks.md).
   - Prototype in git-ignored `ui-studio/` first when exploring visual layouts; then touch `ArenaDesignSystem.kt`, `OrbitalPowerCore.kt`, `OrbitalHomeScreen.kt`, `MainActivity.kt`, `ArenaRepository.kt`, `Strings.kt`.

---

## Repository Directory Map

```text
Arena-vpn/
├── .github/workflows/          # 7 workflows — 6 focused + 1 experimental (art-regression)
│   ├── native-core.yml            # 1 • Manual/tagged 3-ABI native builder -> arena-native-cache release
│   ├── android-apk.yml            # 2 • Fast APK Build & Release (~5m, compiles fresh libshroudlycore_jni.so)
│   ├── quick-check.yml            # 3 • PR unit tests & LintVital (<90s, no NDK required)
│   ├── rust-core-tests.yml        # 4 • Rust core/aether cargo test (only on Rust changes)
│   ├── shroudly-c-tests.yml       # 5 • Shroudly C11 ASan/UBSan/TSan/fanalyzer (2639 checks)
│   ├── contract-checks.yml        # 6 • JNI/CLI/env/i18n/docs/presets/inventory gate
│   └── art-regression.yml         # • Release DEX root-cause experiment harness
├── app/
│   ├── build.gradle.kts           # Android app config (minSdk 29, targetSdk 35, canonicalMainKt=117 / canonicalTestKt=49)
│   ├── proguard-rules.pro         # R8 keep rules for JNI bridges & kotlinx.serialization models
│   └── src/
│       ├── main/
│       │   ├── AndroidManifest.xml    # CAMERA permission (QR scanner) + VPN foregroundServiceType
│       │   ├── assets/shroudly/       # block-ips.txt & raw-apps.txt CIDR/domain maps for Shroudly
│       │   ├── java/
│       │   │   ├── hev/htproxy/TProxyService.kt          # JNI binding class for libhev-socks5-tunnel.so
│       │   │   └── com/arena/vpn/
│       │   │       ├── ArenaApplication.kt               # Notification channels & process-safe bootstrap
│       │   │       ├── MainActivity.kt                   # Edge-to-edge scaffold, swipeable 4-tab HorizontalPager & liveDiagnostics flow
│       │   │       ├── core/
│       │   │       │   ├── ArenaNative.kt                # JNI external declarations for libarena_jni.so (43 externs)
│       │   │       │   └── AetherCommandBuilder.kt       # Profile/Settings -> CLI args (112 flags), hev YAML & aether:// URIs
│       │   │       ├── data/
│       │   │       │   ├── ArenaRepository.kt            # Multi-process JSON persistence & starter presets
│       │   │       │   ├── AtomicFileWriter.kt           # Shared staged writes, fsync and safe target replacement
│       │   │       │   ├── CrossProcessFileLock.kt       # Bounded JVM + OS lock lease shared by both JSON stores
│       │   │       │   ├── NetworkCacheStore.kt          # Per-ISP (Wi-Fi / MCC+MNC) clean endpoint & RTT cache
│       │   │       │   ├── NetworkFingerprintPolicy.kt   # Pure, length-prefixed physical-link fingerprinting
│       │   │       │   ├── PhysicalNetworkResolver.kt    # Android connectivity adapter & route identity inputs
│       │   │       │   ├── PhysicalNetworkSelectionPolicy.kt # Pure, validated/transport-scored stable route ranking
│       │   │       │   ├── ProfileSubscription.kt        # Subscription parser (SOCKS 127.0.0.1:1819, Ed25519)
│       │   │       │   ├── StoreCipher.kt                # AES-GCM AndroidKeyStore ENC:v1: encryption
│       │   │       │   ├── SubscriptionUpdater.kt        # Auto-refresh of profileSubscriptions inside TUN
│       │   │       │   ├── StarterProfileFactory.kt      # Pure built-in profile and settings defaults
│       │   │       │   ├── StoreMigrationPolicy.kt       # Pure, idempotent starter-profile migrations
│       │   │       │   └── Store*.kt                     # Lock failure policy, JSON merge policy & conflict rules
│       │   │       ├── diagnostics/
│       │   │       │   ├── ArenaDiagnostics.kt           # System health + HealthPing 1-RTT Keep-Alive
│       │   │       │   ├── ArenaFlightRecorder.kt        # Structured STAGE/RTT telemetry logger
│       │   │       │   ├── HealthPing.kt                 # Warm 1-RTT Keep-Alive ping (unified across engines)
│       │   │       │   └── LiveDiagnostics.kt            # 5-probe telemetry (avg/jitter/loss/stdDev) + Stage mapping
│       │   │       ├── geph/
│       │   │       │   └── GephRelaySession.kt           # Isolated Geph5 PIE supervisor (4 frontings, 8 topologies)
│       │   │       ├── i18n/
│       │   │       │   └── Strings.kt                    # Bilingual Persian (RTL) & English (LTR) — 6 strings parity
│       │   │       ├── model/
│       │   │       │   └── ArenaModels.kt                # @Serializable enums, ArenaProfile, GlobalSettings, RuntimeTelemetry (204 fields)
│       │   │       ├── service/  (49 files — God Object 9531→2237 via 37 slices)
│       │   │       │   ├── ArenaVpnService.kt            # :vpn foreground VpnService — now 2237 lines (was 9531 God Object)
│       │   │       │   ├── ArenaIpc.kt / ArenaTileService.kt / ArenaBootReceiver.kt / ArenaAutomationReceiver.kt
│       │   │       │   ├── ServiceWatchersManager.kt · ServiceNotificationManager.kt · TunManager.kt · HevStopGuard.kt
│       │   │       │   ├── NetworkPolicyManager.kt · NetworkSenseResolver.kt · SmartNetworkSense.kt · StandbyPowerController.kt
│       │   │       │   ├── TelemetryManager.kt · TelemetryLoop.kt · TunnelStageMapper.kt · CoreSessionSnapshotReader.kt
│       │   │       │   ├── VpnPortProbeManager.kt · WarmHttpProbe.kt · SocksAuthResolver.kt · OpResultDispatcher.kt
│       │   │       │   ├── VlessPoolSyncManager.kt · VlessStandaloneOrchestrator.kt · VlessEndpointResolver.kt · TunneledVlessRecovery.kt
│       │   │       │   ├── VlessCleanScanOrchestrator.kt · VlessEndpointApplier.kt · GatewayPersistenceManager.kt
│       │   │       │   ├── TunnelOrchestrator.kt · TunnelCascadeOrchestrator.kt · TunnelLeakSelfTester.kt · AutoPilotSupervisor.kt
│       │   │       │   ├── AetherBridgeOrchestrator.kt · AetherSessionManager.kt · AetherJobReaper.kt · ConnectBudgets.kt
│       │   │       │   ├── RoamingCoordinator.kt · SystemDispatchHandler.kt · DestroyTeardownBudget.kt
│       │   │       │   ├── ShroudlyDirectOrchestrator.kt · HybridDetourHelper.kt · ShroudlyTelemetryLoop.kt · ShroudlyIpBlockHandler.kt
│       │   │       │   ├── ShroudlyBlockCheckOrchestrator.kt · SmartNetworkScanOrchestrator.kt · BlockCheckCoordinator.kt
│       │   │       │   └── WidgetRefreshManager.kt · ShroudlyScanValidity.kt · ShroudlyDirectStallMonitor.kt
│       │   │       ├── shroudly/  (6 files)
│       │   │       │   ├── ShroudlyNative.kt             # Isolated JNI loader for libshroudlycore_jni.so
│       │   │       │   ├── ShroudlyEngineSession.kt      # C11 session, learned store, AdBlock & non-blocking BlockCheck (181 blocked IPs)
│       │   │       │   ├── ShroudlyDnsStack.kt           # 14-route Multi-Race DoH, Clean-IP ranker & Private DNS detector
│       │   │       │   ├── ShroudlyAdBlocker.kt          # OISD/StevenBlack staged downloader (110 detour rules)
│       │   │       │   ├── ShroudlyChainPlanner.kt       # Modular Shroudly -> WARP / Psiphon / Tor / Profile planner
│       │   │       │   └── VlessScanBudget.kt            # Shared scan budget (CPE guard) for VLESS/Shroudly
│       │   │       ├── ui/  (7 screens + components + theme)
│       │   │       │   ├── ArenaViewModel.kt             # Reactive state + _liveDiagnostics flow + profile ops
│       │   │       │   ├── InstalledAppsPolicy.kt        # Split-tunnel allow-list resolver
│       │   │       │   ├── VpnPermissionLaunchActivity.kt# Translucent trampoline for VpnService.prepare()
│       │   │       │   ├── components/
│       │   │       │   │   ├── ArenaDesignSystem.kt      # Floating capsule nav, ArenaStepPath, SubPageHost
│       │   │       │   │   ├── OrbitalPowerCore.kt       # ObsidianHaloCore 60/120fps Canvas + TrafficSparkline + LiveDiagnosticsCard
│       │   │       │   │   └── QrScannerDialog.kt        # CameraX MLKit QR scanner (torch/front switch)
│       │   │       │   ├── screens/                      # 7 Compose screens
│       │   │       │   │   ├── OrbitalHomeScreen.kt · ProfilesScreen.kt · ProfileEditorScreen.kt · VlessCleanScannerScreen.kt
│       │   │       │   │   ├── GlobalNetworkScreen.kt · SystemAndStyleScreen.kt · SplitTunnelDialog.kt
│       │   │       │   │   └── (see ui/screens/ for full 7-file list)
│       │   │       │   └── theme/ArenaTheme.kt           # Cosmic Aurora / AMOLED / Light themes + Vazirmatn
│       │   │       ├── util/
│       │   │       │   ├── FormatUtils.kt · QrCodeUtil.kt · BackupVaultManager.kt · BackupCrypto.kt
│       │   │       │   └── …                             # Speed/byte formatters, QR 3.5.3, SAF import/export
│       │   │       ├── vless/  (22 files — Wave 6-7 split 5944→3906 -34% + desync/pool slices)
│       │   │       │   ├── VlessWsProtocol.kt            # Zero-Xray VLESS v0 + RFC 6455 WS (+ C11 XOR) & GP-01 ObfsParams
│       │   │       │   ├── VlessWsEngineSession.kt       # Local SOCKS5/HTTP/DNS-53, Adaptive 0-RTT Warm Pool, Staggered Race (3906L)
│       │   │       │   ├── VlessWarmPoolManager.kt · VlessWarmPoolHealth.kt · VlessWarmDialer.kt · VlessStreamPoolManager.kt
│       │   │       │   ├── VlessRelayEngine.kt · VlessListenerEngine.kt · VlessUdpRelay.kt · VlessSocksCodec.kt
│       │   │       │   ├── VlessCandidateManager.kt · VlessCleanIpScanner.kt · VlessCleanEndpointMemory.kt · VlessDnsProbe.kt
│       │   │       │   ├── VlessAdaptiveTlsEngine.kt · VlessTlsSupport.kt · VlessSplitSockets.kt
│       │   │       │   ├── VlessDesyncEngine.kt · VlessDesyncAutoMemory.kt · VlessDeceptionSocket.kt
│       │   │       │   └── VlessDialCoordinator.kt … (see vless/ for full 22-file list)
│       │   │       └── widget/                           # 3 providers — 4x2 Control Panel & 2x1 Compact Pill RemoteViews
│       │   │           ├── ArenaControlWidgetProvider.kt · ArenaCompactWidgetProvider.kt · ArenaWidgetConfigActivity.kt
│       │   └── res/                                      # Vazirmatn fonts, vector drawables, widget XML, EN/FA strings (values-fa)
│       └── test/java/com/arena/vpn/                      # 49 tests: CommandBuilder, AutoPilot, Shroudly, VlessWs, 0-RTT/Obfs & Resilience/Leak
├── core/
│   ├── aether/                    # Vendored TGIR0/Aether v2.5.0 crate (52e295cb8e7999808fd971a109df711d9fa210b8)
│   ├── geph5-relay/               # Isolated pure-rustls Geph5 native PIE binary crate (libgeph5.so, GP-02)
│   ├── shroudly/                  # Portable C11 shroudly-core + JNI bridge (zapret2 SH-03 + ByeByeDPI SH-04)
│   ├── pt-build.sh                # Builds static CGO_ENABLED=0 lyrebird binary
│   ├── psiphon-build.sh           # Builds static CGO_ENABLED=0 psiphon-tunnel-core binary
│   └── license-texts/             # AGPL-3.0 & third-party MIT/BSD license texts
├── docs/                          # Public maintainer docs + architecture/ + validation/
│   ├── 00-introduction.md … 13-user-guide.md  # Canonical technical reference (see Documentation Index above)
│   ├── architecture/dns-tun-traffic-path-map.md
│   ├── validation/                # master-field-test-checklist-fa.md + vless-udp-device-test-report.md
├── roadmap/                       # Phased anti-censorship roadmap (Persian with technical references) — S1-S37 God Object complete
├── rust/arena-jni/                # Rust cdylib crate wrapping core/aether for Android JNI (43 externs ↔ 39 native symbols)
└── scripts/
    ├── setup-deps.sh              # Validates registry quiche/BoringSSL and clones native/hev-socks5-tunnel (v2.19.3 --recursive)
    ├── fetch-native.sh            # Downloads prebuilt native .so bundle from arena-native-cache in ~3s
    ├── build-shroudly.sh          # Compiles fresh 16 KB page-aligned C11 libshroudlycore_jni.so in ~2s
    ├── build-geph5.sh             # Cross-compiles 16 KB page-aligned libgeph5.so across 3 ABIs (pure rustls)
    ├── build-native.sh            # Compiles all 6 native binaries per ABI into app/src/main/jniLibs/<abi>/
    ├── preflight.sh               # Local gate: sync-kotlin-inventory + verify-contracts (13/13, 0 warnings)
    ├── sync-kotlin-inventory.py   # Enforces canonicalMainKt=117 / canonicalTestKt=49
    └── verify-contracts.py        # Gate: JNI/CLI/env/i18n/docs/presets/inventory — preflight 13/13, 0 warnings
```

---

## Golden Architectural Invariants (Never Violate)

1. **Never load native libraries in the UI process**: `System.loadLibrary("arena_jni")` and `System.loadLibrary("hev-socks5-tunnel")` MUST only be called inside `ArenaVpnService` (`android:process=":vpn"`).
2. **Never close `tunPfd` before `TProxyStopService()`**: `hev-socks5-tunnel` borrows `extern_tun_fd` without duplicating or closing it. Always call `TProxyStopService()` first and `tunPfd.close()` second to prevent Android `fdsan` `SIGABRT`.
3. **Always exclude `packageName` from `VpnService.Builder` unless in `ONLY_SELECTED` mode without `packageName`**: Every socket opened by `libarena_jni.so`, `liblyrebird.so`, and `libpsiphon.so` belongs to Arena's UID. Excluding `packageName` prevents infinite TUN routing loops without root or `protect(fd)` hooks.
4. **Never drop `useLegacyPackaging = true` or `android:extractNativeLibs="true"`**: Android's SELinux W^X policy forbids executing binaries from `filesDir` (`app_data_file`). Packaging `liblyrebird.so` and `libpsiphon.so` inside `jniLibs/<abi>/` with legacy extraction places them in `applicationInfo.nativeLibraryDir` (`apk_data_file`) with `0755` executable permissions.
5. **Keep BoringSSL `libc++` static**: Always export `BORING_BSSL_RUST_CPPLIB_<target_underscored>=static:-bundle=c++` when compiling `rust/arena-jni` so `libarena_jni.so` never depends on `libc++_shared.so`.
6. **Keep Profile Editing Transactional & Separate from Global Network Settings**: Per-profile configuration lives exclusively in `ProfileEditorScreen` (opened as a dedicated page from `ProfilesScreen` or `OrbitalHomeScreen`), whereas device-wide settings (Split Tunneling, local ports, TUN MTU/DNS, Shroudly anti-DPI/DoH/BlockCheck, WARP key files) live in `GlobalNetworkScreen`.
7. **Register Every New `.kt` Source or Test File in `app/build.gradle.kts`**: `app/build.gradle.kts` validates `canonicalMainKt` and `canonicalTestKt` at Gradle configuration time so orphaned or duplicate files fail immediately.
