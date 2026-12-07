# 01 — System & Multi-Process Architecture

## 1. Package Layering (static structure)

All Kotlin under `app/src/main/java/com/arena/vpn` is organized as a **directed
acyclic graph** of packages. Lower layers never import higher ones; same-rank
packages (e.g. `vless` ↔ `geph`, `ui.screens` → `ui.theme`) may import each
other only one-way — a cycle at any rank is a bug.

| Rank | Package(s) | Responsibility | May import |
| :---: | :--- | :--- | :--- |
| 0 | `model` | Pure types & enums (`ArenaModels`, `ShroudlyEvent`, `ChainTitles`) | — (leaf) |
| 1 | `i18n`, `util` | Bilingual strings; shared helpers (`LogBuffer`, `Socks5`, `ModemConcurrencyLimiter`, `SurfaceRefresh`, `FormatUtils`) | `model` |
| 2 | `core` | JNI bridges (`ArenaNative`) + CLI builders (`AetherCommandBuilder`) | `model`, `util` |
| 3 | `data`, `diagnostics` | Atomic JSON stores, settings, network cache; flight recorder & DPI fingerprint | `model`, `util`, `core` |
| 4 | `shroudly` | Host side of the C11 anti-DPI engine (`ShroudlyEngineSession`, `ShroudlyDnsStack`, AdBlock, DoH) | rank ≤ 4 |
| 5 | `vless`, `geph` | VLESS-WS engine + clean-IP scanner; Geph5 relay session | rank ≤ 5 (incl. `shroudly` primitives) |
| 6 | `service` | `ArenaVpnService`, orchestrators, `ArenaIpc`, notifications, tiles | rank ≤ 6 + vendored `hev.htproxy` |
| 7 | `ui` (+ `ui.components`, `ui.screens`, `ui.theme`) | Jetpack Compose screens, theme, activities | rank ≤ 7 |
| 8 | `widget` | Home-screen widgets (RemoteViews) | rank ≤ 8 |
| 9 | *root* (`MainActivity`, `ArenaApplication`) | App shell: crash guard, channel/hook registration, composition root | everything |

Two special rules, both enforced:

* **`hev.htproxy`** (vendored tun stack, outside `com.arena.vpn`) is reachable
  only from rank ≥ 6, and must never import `com.arena.vpn` — external code
  stays external so it can never close a cycle.
* **Generated root types** (`R`, `BuildConfig`, `Manifest`) are exempt: they
  are produced by aapt/kotlinc and are not a layer.

**The gate:** `python3 scripts/check-kotlin-layering.py` (also gate 7 of
`bash scripts/preflight.sh`, 9 gates total). It checks rank order *and* runs a
DFS over the full package graph, so a same-rank cycle a rank table cannot
express (a future `vless` ↔ `geph` pair) still fails the build. Scope is
`app/src/main` only — tests may cross layers freely.

### Cycles removed by the 2026-12 layering rewrite

These were real, and the rules above exist to keep them dead:

| Cycle | Fix |
| :--- | :--- |
| `core` → `shroudly` | `Socks5Auth`/`Socks5Client` → `util/Socks5.kt`; `LogBuffer` → `util/LogBuffer.kt` |
| `data` ↔ `util` | `BackupVaultManager` → `data/` (it persists `PersistedStore`) |
| `shroudly` ↔ `service` | `ShroudlyChainPlanner` → `service/`; `NetworkPolicyManager` → `data/` |
| `shroudly` ↔ `diagnostics` | `ShroudlyEvent` → `model/` (it is a wire contract, not an implementation detail) |
| `service` → `ui` | Activity launches use `Intent.setClassName(...)` (literal class name, no compile-time edge) |
| `service`/`ui` ↔ `widget` | Widget refresh goes through the `util/SurfaceRefresh` hook registry, registered once per process by `ArenaApplication` |

Display strings that both `data` and `ui` need (`modeTitle`,
`detourHelperTitle`) live in `model/ChainTitles.kt` so neither layer has to
import an engine package for a label.

---

## 2. Dual-Process Android Design

Arena intentionally splits execution across **two OS processes** declared in `app/src/main/AndroidManifest.xml`:

| Process | Components | Responsibilities |
| :--- | :--- | :--- |
| **`com.arena.vpn`** (Main Process) | `MainActivity`, `ArenaWidgetConfigActivity`, `VpnPermissionLaunchActivity`, `ArenaControlWidgetProvider`, `ArenaCompactWidgetProvider`, `ArenaTileService`, `ArenaBootReceiver` | Renders 60/120fps Jetpack Compose UI, manages profile & global configuration (`arena_store_v1.json`), updates RemoteViews widgets and Quick Settings tile, and handles Android VPN consent dialogs. **Zero native `.so` libraries are loaded here.** |
| **`com.arena.vpn:vpn`** (`:vpn` Process) | `ArenaVpnService` (2892 lines — was 9531 as a God Object, decomposed via 37 slices into the 50-file `service/` package: `TunManager`, `RoamingCoordinator`, `TunnelOrchestrator`/`TunnelCascadeOrchestrator`, `AetherBridgeOrchestrator`, `VlessStandaloneOrchestrator`, `ShroudlyDirectOrchestrator`, `HybridDetourHelper`, etc.) | Loads `libarena_jni.so`, `libshroudlycore_jni.so`, and `libhev-socks5-tunnel.so`, spawns `libgeph5.so` / `liblyrebird.so` / `libpsiphon.so` child processes when Geph5/Tor/Psiphon is enabled, runs the native `VLESS + WS` engine, establishes the Android `VpnService` TUN interface (via `TunManager.establishAndroidTun()` + `setUnderlyingNetworks` sync), runs the telemetry/exit-probe/AutoPilot loop (`TelemetryLoop`/`TunnelLeakSelfTester`), and handles Smart Scan, Shroudly `BlockCheck`, VLESS Clean IP Scan, Geph5 account pre-minting, Zero Trust enrollment, & WARP key registration. |

### Why `:vpn` Runs in Its Own Process and Recycles on Stop
1. **UI Smoothness & Low Idle RAM**: BoringSSL, Arti (Tor directory consensus + SQLite), smoltcp, and lwIP buffers never contend with Compose UI frame rendering or garbage collection. When disconnected, the `:vpn` process exits completely (`Runtime.getRuntime().exit(0)` once `activeBackgroundOps == 0`), reducing background RAM consumption to zero.
2. **Clean Reset of Upstream `OnceLock` Statics**: Upstream `core/aether` uses process-lifetime `OnceLock` statics in several modules (e.g., `stats::START`, `routing::ROUTES`, `socks` gateway state, `env` variables). Terminating the `:vpn` process after a clean disconnect guarantees that the next connection starts with pristine static state and zero stale `AETHER_*` environment variables.

---

## 3. Loop-Free Zero-Root Android TUN Architecture

On Android, a naive VPN client must call `VpnService.protect(socketFd)` on every outbound socket created by native code—which is impossible for external static child binaries like `libpsiphon.so` (`psiphon-tunnel-core`) and `liblyrebird.so` (`obfs4`/`webtunnel`/`snowflake`).

Arena solves this cleanly at the kernel UID routing table level inside `ArenaVpnService.establishAndroidTun()`:

```text
[ Other Android Apps ]
         │
         ▼  (Captured by Android UID-based VPN routing table)
   [ tun0 fd ]  (MTU 1280, IPv4 198.18.0.1/24, Mapped DNS 198.18.0.2)
         │
         ▼
[ libhev-socks5-tunnel.so ]  (C + lwIP user-space TCP/IP + MapDNS 198.19.0.0/16 RFC 2544)
         │
         ▼  127.0.0.1:<tunTargetSocksPort>  (1819 = Aether, 1822 = Tor, 1823 = Psiphon, 1824 = Geph5)
[ libarena_jni.so / GephRelaySession / Shroudly / VLESS ] ──► [ libgeph5.so / liblyrebird.so / libpsiphon.so ]
         │
         ▼  (UID = com.arena.vpn — EXCLUDED from VpnService.Builder!)
[ Physical Wi-Fi / Mobile Cellular Interface ] ──► Internet
```

### Split-Tunneling UID Rules (`ArenaVpnService.kt`)
- **`SplitTunnelMode.ALL_APPS`**: Calls `builder.addDisallowedApplication(packageName)`. Every app except Arena enters `tun0`.
- **`SplitTunnelMode.BYPASS_SELECTED`**: Calls `builder.addDisallowedApplication(packageName)` plus `builder.addDisallowedApplication(pkg)` for each user-selected app.
- **`SplitTunnelMode.ONLY_SELECTED`**: Calls `builder.addAllowedApplication(pkg)` ONLY for user-selected packages (explicitly filtering `pkg != packageName`). Arena itself is omitted from the allowlist and therefore bypasses `tun0`.

---

## 4. TUN File Descriptor (`ParcelFileDescriptor`) Ownership

A subtle native Android hazard exists with `Android` `fdsan` (File Descriptor Sanitizer, enabled by default on Android 10+):
- When `hev-socks5-tunnel` is started via `TProxyStartService(configPath, tunPfd.fd)` (`extern_tun_fd >= 0`), `hev-socks5-tunnel.c` sets `tun_fd_local = 0` and **does NOT `close(fd)`** when stopping.
- Meanwhile, Kotlin's `ParcelFileDescriptor` owns that integer `fd` via `fdsan` tag ownership.
- **Mandatory 4-Step Shutdown Sequence** (`ArenaVpnService.stopTunnelResourcesOnly()`, `BUG-2026-030` + `fdsan` invariant):
  1. Call `stopCoreJobOnly()` while `tunPfd` and `hev-socks5-tunnel` are still active so engines send clean `TCP FIN`s and any queued synthetic `198.19.0.0/16` `mapdns` sockets terminate inside `tun0` rather than leaking onto `wlan0`.
  2. Call `tProxyService.TProxyStopService()` **strictly while `tunPfd` is still open and valid**.
  3. Detach `setUnderlyingNetworks(null)` and, on physical Wi-Fi only (`0 ms` on cellular), pause `220 ms` so home CPE router NAT conntrack tables settle before Android apps receive `NETWORK_LOST(VPN)`.
  4. Only AFTER `TProxyStopService()` returns, call `tunPfd.close()` and set `tunPfd = null`.
  - Never call `detachFd()` (which leaks the FD) and never close `tunPfd` before `TProxyStopService()` (which triggers `fdsan` `SIGABRT` or `EBADF` inside lwIP).

---

## 5. Multi-Process Persistence & IPC Protocol

Android's `SharedPreferences` is explicitly documented as unsafe across multiple processes (`MODE_MULTI_PROCESS` was deprecated in API 23 and causes lost writes). Arena uses **atomic file replacement + explicit intra-package broadcasts**:

### Atomic Files (`data/ArenaRepository.kt`)
1. **`filesDir/arena_store_v1.json`** (`PersistedStore`):
   - Stores `activeProfileId`, `profiles: List<ArenaProfile>`, and `settings: GlobalSettings`.
   - Written atomically via `arena_store_v1.json.tmp` + `renameTo` (with copy fallback).
2. **`filesDir/arena_runtime_v1.json`** (`RuntimeTelemetry`):
   - Stores current `TunnelPhase`, speeds, cumulative bytes, active endpoint, exit IP/country/colo, RTT, and last error.
   - Allows newly opened UI activities, Home Screen Widgets, and `ArenaTileService` to read the exact connection state synchronously even before the next telemetry broadcast tick.

### Intent Actions & Broadcasts (`service/ArenaIpc.kt`)
- **Commands sent TO `ArenaVpnService` (`:vpn`)**:
  - `ACTION_CONNECT`, `ACTION_DISCONNECT`, `ACTION_TOGGLE`, `ACTION_CYCLE_PROFILE`
  - `ACTION_PROBE_EXIT` (triggers real end-to-end latency & exit check through SOCKS5)
  - `ACTION_START_SMART_SCAN`, `ACTION_CANCEL_SMART_SCAN` (quick/deep multi-profile candidate probing)
  - `ACTION_START_SHROUDLY_BLOCKCHECK`, `ACTION_REFRESH_SHROUDLY_ADBLOCK`, `ACTION_CHAIN_SHROUDLY_EXIT_NOW`
  - `ACTION_FETCH_LOGS`, `ACTION_CLEAR_LOGS`
  - `ACTION_REGISTER_IDENTITY` (`all`, `masque`, `wg`)
  - `ACTION_ZT_REQUEST_CODE`, `ACTION_ZT_SUBMIT_CODE`, `ACTION_ZT_SERVICE_SIGNIN`
- **Broadcasts emitted FROM `ArenaVpnService` (`:vpn`)** (restricted with `Intent.setPackage(packageName)` and received with `ContextCompat.RECEIVER_NOT_EXPORTED`):
  - `BROADCAST_TELEMETRY`: Emitted every ~1 second while active and on every state transition.
  - `BROADCAST_LOGS`: Merged delta log entries (`seq > since_seq`) from both the Rust `ArenaCore` and shared `util/LogBuffer` ring buffer (fed by the C11 engine).
  - `BROADCAST_SMART_SCAN` / `BROADCAST_SHROUDLY_BLOCKCHECK`: Live per-step / per-host scan progress & final recommendations.
  - `BROADCAST_OPERATION_RESULT`: Async completion results for exit ping, BlockCheck, AdBlock refresh, WARP registration, and Zero Trust OTP enrollment.
- **Widget/tile refresh** is *not* a broadcast: `service/WidgetRefreshManager`, `ArenaIpc.refreshExternalSurfaces`, `ArenaBootReceiver` and `ui/ArenaViewModel` all call `util/SurfaceRefresh.refreshAll(context)`. `ArenaApplication.onCreate` registers the two widget providers into that registry once per process (main and `:vpn`), so no layer above `service` needs to import `widget/`, and no layer below `ui` needs to import `widget/` either.

---

## 6. Android 10–15 (API 29–35) Surface Safety

1. **First-Run VPN Consent from Background Surfaces (`ui/VpnPermissionLaunchActivity.kt`)**:
   - Home Screen Widgets, the Quick Settings Tile, and `ArenaBootReceiver` cannot call `startActivityForResult` directly when `VpnService.prepare(context) != null`.
   - `ArenaIpc.triggerConnect()` automatically checks `VpnService.prepare(context)` when `vpnMode == VpnRunMode.TUN_VPN`. If consent is needed, it launches translucent `VpnPermissionLaunchActivity` (`FLAG_ACTIVITY_NEW_TASK`), requests consent, and immediately starts `ArenaVpnService` upon `Activity.RESULT_OK`.
   - `service/` code reaches this activity (and `MainActivity`) only through `Intent.setClassName(...)` with the literal class name — a deliberate no-import edge that keeps `service → ui` at zero (see §1).
2. **Android 14+ (`API 34` / `UPSIDE_DOWN_CAKE`) Quick Settings Tile**:
   - `TileService.startActivityAndCollapse(Intent)` throws `UnsupportedOperationException` on API 34+.
   - `ArenaTileService.kt` branches on `Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE` to pass a `PendingIntent` (`PendingIntent.FLAG_IMMUTABLE`) to `startActivityAndCollapse(PendingIntent)`.
3. **Foreground Service Type (`specialUse`)**:
   - Declared in `AndroidManifest.xml` as `android:foregroundServiceType="specialUse"` with `<property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" .../>` and started via `ServiceCompat.startForeground(..., ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)` on API 34+, supporting both `TUN_VPN` and `PROXY_ONLY` modes without Play/OS foreground-service exceptions.

---

## 7. Android OS Resilience, Zero-Wakeup Standby & Leak Verification (`P3-01` .. `P3-03`)

1. **Seamless Physical Roaming (`P3-01`, `ArenaVpnService.handlePhysicalNetworkChanged` → `RoamingCoordinator`)**:
   - Monitors non-VPN internet networks via `ConnectivityManager.NetworkCallback`, synchronizes `setUnderlyingNetworks(...)` immediately, and on ISP/network hash change runs a single-flight 2.2s liveness probe (`nativeProbeExit`) so surviving QUIC/MASQUE migrations continue uninterrupted while dead sockets soft-rebind without closing `tun0`.
2. **Screen-Aware Zero-Wakeup Standby (`P3-02`, `StandbyPowerController.kt` + `MultiRaceDohForwarder.setStandbyMode`)**:
   - `ArenaVpnService` listens to `ACTION_SCREEN_OFF`, `ACTION_SCREEN_ON`, and `ACTION_POWER_SAVE_MODE_CHANGED` alongside a conflated wake channel (`interactiveWakeSignal`).
   - While `!isDeviceInteractive()`, `:vpn` suspends C11 `STATS` pipe writes, disk JSON checkpoints, `BROADCAST_TELEMETRY` intents, 15s Home Widget/QS Tile refreshes, and 120s cellular RRC DoH warm-up timers, sleeping 30s–60s per lightweight liveness check and waking in `<5ms` on `ACTION_SCREEN_ON`. `MainActivity.onPause()` also stops UI log polling immediately.
   - `StandbyPowerController.inspectBatteryOptimization()` surfaces OEM-specific guidance (`HyperOS/MIUI`, `OneUI`, `ColorOS`, `EMUI`, `OriginOS`) and 1-tap `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`.
3. **Dual-Vantage Post-Connect Leak Self-Test (`P3-03`, `TunnelLeakSelfTester.kt`)**:
   - Runs asynchronously (`<= 2.5s` parallel execution) after `CONNECTED` and on demand (`ACTION_RUN_LEAK_TEST`), comparing the physical `Network.socketFactory` ISP baseline against SOCKS5 egress IPv4/IPv6, executing an encrypted canary DNS query (`www.youtube.com` via `MultiRaceDohForwarder` or RFC 8484 DoH over SOCKS5) checked against bogon/sinkhole ranges (`10.10.34.0/24`, RFC1918, FakeDNS), detecting Android Strict Private DNS conflicts, and reporting OS `VpnService.isAlwaysOn` / `isLockdownEnabled` status.
