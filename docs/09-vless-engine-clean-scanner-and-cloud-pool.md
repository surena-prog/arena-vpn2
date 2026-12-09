# 09 — Standalone VLESS-WS Engine, 6-Topology Chaining, Clean IP Scanner, Self-Updating Cloud Pool & Warm 1-RTT Ping

This document is the canonical technical reference for Arena's third native engine mode (**`CoreEngineMode.VLESS_ENGINE`**), its 6 multi-hop routing topologies, the Dual-Context Clean IP Scanner (**`VlessCleanIpScanner`**), the self-updating 6-hour Cloud `ProxyIP` Pool (**`vless_clean_pool_v1.json`** with automatic Wave-2 Internal Anycast fallback), and the unified **Warm 1-RTT `HTTP/1.1 Keep-Alive` Ping** architecture across `Aether`, `VLESS`, `Shroudly`, and `TunnelLeakSelfTester`.

> **Acceptance status is separate from architecture:** historical PR20/PR21 device evidence is intentionally excluded from this public reference. Validate each release candidate on the target Android versions and record results against its exact APK checksum.

---

## 1. Zero-Xray Standalone VLESS-WS Architecture (`com.arena.vpn.vless`)

Arena implements **VLESS v0 over RFC 6455 WebSocket (`ws` / `wss`)** directly inside `:vpn` in pure Kotlin + C11 (`ShroudlyNative.wsXorMask`) with **zero Xray-core / v2ray-core binary bloat (~0 MB APK overhead)**:

| File | Responsibility |
| :--- | :--- |
| **`app/src/main/java/com/arena/vpn/vless/VlessWsProtocol.kt`** | `vless://` URI parser (`VlessWsConfig`), UUID byte encoder, VLESS v0 TCP (`0x01`) & length-prefixed UDP (`0x02`) framing (`VlessWire`), and zero-allocation RFC 6455 WebSocket stream engine (`VlessWebSocketConnection`) accelerated by 64-bit C11 XOR masking (`nativeWsXorMask` in `core/shroudly/jni/shroudly_jni.c`). |
| **`app/src/main/java/com/arena/vpn/vless/VlessWsEngineSession.kt`** | Core coordinator (now 3906 lines, was 5944 God Object — Wave 6-7 split): local SOCKS5 (`CONNECT` + `UDP ASSOCIATE`) + HTTP `CONNECT` + local UDP-53 DNS-over-VLESS listener, delegates to 7 modular engines below. |
| **`VlessWarmDialer.kt` + `VlessUdpRelay.kt` + `VlessSocksCodec.kt`** | Warm TLS ladder (`WarmDialDeps`), persistent UDP relay (`UdpDeps`: direct/viaVless), and SOCKS5 codec — extracted as `VlessWarmDialer` 145L + `VlessUdpRelay` 86L + `VlessSocksCodec`. |
| **`VlessRelayEngine.kt` + `VlessListenerEngine.kt`** | TCP data-plane: `handleClientSocket`/`relayTcpDirect`/`relayTcpToVless` (`RelayDeps`) + `startInternal`/`bindLocalListener` (`ListenerDeps`) — 651L + 249L split. |
| **`VlessCandidateManager.kt` + `VlessStreamPoolManager.kt` + `VlessWarmPoolManager.kt` + `VlessSocksCodec.kt` + `VlessDnsProbe.kt` + `VlessAdaptiveTlsEngine.kt` + `VlessDialCoordinator.kt`** | Candidate ranking, stream pool GC, warm-pool health, DNS probing & Adaptive TLS slicing — all extracted from monolith. |
| **`app/src/main/java/com/arena/vpn/vless/VlessCleanIpScanner.kt`** | Parallel bounded-concurrency end-to-end VLESS WebSocket Clean IP / ProxyIP scanner (both **Direct Pre-Connect** and **Through Pre-VLESS Tunnel**), custom IP/CIDR/domain parser, and self-updating 6-hour `xgonce/Cloudflare_IP` cloud pool manager (`vless_clean_pool_v1.json`) with Wave-2 internal Anycast fallback. |

### Why VLESS Lives as a First-Class Engine Mode (`CoreEngineMode.VLESS_ENGINE`)
- `CoreEngineMode` (`ArenaModels.kt`) exposes three top-level peer engines on `OrbitalHomeScreen`:
  1. **`AETHER_TUNNEL`** (Rust `patterniha/Aether v2.4.0`: MASQUE H3/H2, WireGuard WARP, Gool, MiM, Tor, Psiphon, Zero Trust)
  2. **`SHROUDLY_DIRECT`** (C11 `shroudly-core`: Serverless zero-root `zapret2` + `ByeByeDPI` anti-DPI, optionally chained into WARP/Psiphon/Tor)
  3. **`VLESS_ENGINE`** (Standalone multi-profile `vless://` engine supporting both pure Direct VLESS and multi-hop chains with `Aether` and `Shroudly`)

---

## 2. Six `VlessConnectionMode` Topologies & Multi-Profile Storage

### 2.1 Multi-Profile Persistence (`SavedVlessProfile`)
`GlobalSettings` (`ArenaModels.kt`) stores an ordered list of `SavedVlessProfile` items (`vlessSavedProfiles`, `vlessActiveProfileId`), where each profile maintains **two independent verified Clean Endpoints** so switching between Direct and Tunneled modes never overwrites the other context's optimal edge IP:
- `cleanEndpoint: String` + `cleanRttMs: Long` — used when VLESS dials the CDN/edge **directly over the physical ISP** (`!mode.hasPreVlessTunnel`).
- `tunnelCleanEndpoint: String` + `tunnelCleanRttMs: Long` — used when VLESS dials the CDN/edge **from inside an upstream `Aether` or `Shroudly` tunnel** (`mode.hasPreVlessTunnel == true`).

### 2.2 Complete 6-Mode Routing Matrix (`VlessConnectionMode`)

| `VlessConnectionMode` | Data-Plane Hop Order (`TUN / Local Proxy` -> `Internet`) | `hasPreVlessTunnel` | When to Use |
| :--- | :--- | :---: | :--- |
| **`DIRECT`** | `App/TUN -> VLESS-WS -> Internet` | `false` | Lowest latency; uses Clean DoH + `ClientHelloSplitSocket` + Clean IP / ProxyIP directly over ISP. |
| **`AETHER_TO_VLESS`** | `App/TUN -> VLESS-WS -> Local Aether SOCKS5 -> Internet` | `true` | ISP throttles or blocks direct VLESS/CDN edges; Aether (WARP/MASQUE/Gool/Psiphon) carries VLESS out to a clean international edge, giving the user their static VLESS exit IP. |
| **`SHROUDLY_TO_VLESS`** | `App/TUN -> VLESS-WS -> Local Shroudly C11 -> Internet` | `true` | Applies full C11 `zapret2`/`ByeByeDPI` desync (`Fake-SNI`, `Multi-TLSRec`, `DisOOB`) to the outer VLESS TLS handshake without adding a second VPN hop's latency. |
| **`SHROUDLY_AETHER_VLESS`** | `App/TUN -> VLESS-WS -> Aether -> Shroudly C11 -> Internet` | `true` | Maximum resilience under severe throttling: Shroudly pierces ISP DPI for Aether, and Aether tunnels VLESS to the remote server. |
| **`VLESS_TO_AETHER`** | `App/TUN -> Aether (WARP/Psiphon/Tor) -> VLESS-WS -> Internet` | `false` | Dials VLESS first, then exits through Cloudflare WARP / Psiphon / Tor (`upstreamProxy = socks5://127.0.0.1:<vlessPort>`) to shield the VPS IP or unlock Cloudflare-protected sites. |
| **`SHROUDLY_VLESS_AETHER`** | `App/TUN -> Aether -> VLESS-WS -> Shroudly C11 -> Internet` | `true` | Triple-stage shield: Shroudly C11 anti-DPI -> VLESS transport -> Aether exit IP. |

> **Important `VlessWsEngineSession` Parameter Contract**: Any local SOCKS5 hop placed **in front of** VLESS (`Shroudly` or `Aether` local listener) is passed via `shroudlyFrontPort: Int` (`0` means direct outbound socket).

---

## 3. Built-In Anti-DPI, Clean DoH & `ClientHelloSplitSocket`

Even in standalone **`DIRECT`** mode (without `Shroudly`), `VlessWsEngineSession` protects every outbound connection against ISP DNS poisoning and stateless SNI inspection:

1. **Poison-Resistant Clean DoH / TCP:53 Bootstrap (`resolveCleanHostIp`)**:
   - Whenever `config.address` is a domain name (and no explicit IP literal override is active), `VlessWsEngineSession` queries encrypted **RFC 8484 DoH** (`1.1.1.1`, `8.8.8.8`, `9.9.9.9` with `5m` TTL cache) and TCP:53 fallback, rejecting bogon/private/Iranian sinkhole ranges (`10.10.34.*`, `127.*`, `0.*`, `198.18.*`) via `isCleanPublicIpv4` before falling back to system DNS.
2. **Zero-FD TLS `ClientHello` Record Splitter (`ClientHelloSplitSocket`)**:
   - Wraps the raw outbound TCP `Socket` before `SSLSocketFactory.createSocket(raw, tlsSni, port, true)` when `useTls && shroudlyFrontPort <= 0`.
   - `splitTlsClientHelloRecord` intercepts **only the very first outbound TLS Handshake record (`0x16 0x03 ...`)**, locates the exact ASCII midpoint of `tlsSni`, and rewrites it into **two RFC 8446-compliant TLS Handshake records** flushed separately with `TCP_NODELAY`, then becomes a zero-copy pass-through for all subsequent traffic.
   - **Android Conscrypt Delegation Invariant**: `ClientHelloSplitSocket` overrides all 18 `java.net.Socket` option/channel/shutdown methods (`receiveBufferSize`, `sendBufferSize`, `keepAlive`, `reuseAddress`, `soLinger`, `oobInline`, `trafficClass`, `channel`, `shutdownInput`, `shutdownOutput`, `sendUrgentData`, etc.) delegating directly to `delegate` so Android `ConscryptEngineSocket` never touches the unconnected superclass `Socket()`.
3. **Universal RFC 6455 Compatibility**:
   - Performs a clean `101 Switching Protocols` HTTP upgrade first (stripping `?ed=2048` query suffixes for standard reverse-proxy compatibility) and sends `[VLESS v0 Header + initial payload]` in the first masked binary WebSocket frame so Nginx, Caddy, Cloudflare Workers, and Xray servers all accept the stream identically.

---

## 4. Dual-Context `VlessCleanIpScanner` & Self-Updating 6h Cloud `ProxyIP` Pool

### 4.1 User-Configurable Scanner Controls (`GlobalSettings`)
All scanner settings are persisted in `GlobalSettings` (`ArenaModels.kt`) and exposed on the **Clean IP Scanner** screen (`VlessCleanScannerScreen`, opened from Profiles / the home-screen scanner entry):
- **`vlessScanPolicy: VlessCleanScanPolicy`** (default **`MANUAL_ONLY`** — product decision: scanning is user-initiated; already-persisted settings keep the user's own choice):
  - `MANUAL_ONLY` (default): Connect never scans; the resolver reuses the saved Clean IP and otherwise falls back to the profile's own host. When no Clean IP is saved in either context (direct or pre-tunnel), the UI shows a one-time "Scan now / Connect without scan" prompt before connecting.
  - `SMART_AUTO` (opt-in): Verifies the fresh process-local cache and profile destinations first; scans the IP pool only if neither is healthy.
  - `ALWAYS_FRESH` (opt-in): Runs a fresh Clean-IP scan on every connect (pre-connect for Direct, post-hop for Tunnel).
- **`vlessScanPoolScope: VlessCleanPoolScope`**: `MULTI_CDN_PRO` (default), `CLOUDFLARE_FAST`.
- **`vlessScanMultiPort: Boolean`**: Tests alternative CDN TLS ports (`443`, `2053`, `2083`, `2087`, `2096`, `8443`) alongside the config's primary port.
- **`vlessCustomCleanIps: String`**: Comma/newline-separated custom IPv4 literals, `/24`–`/32` CIDRs (e.g. `104.18.22.0/24:2053`), or clean domains.
- **`vlessCloudFeedEnabled: Boolean`** & **`vlessCloudFeedUrl: String`**: Enables 6-hour automatic + 1-tap manual synchronization of verified `ProxyIP` nodes from `https://raw.githubusercontent.com/xgonce/Cloudflare_IP/main/result.csv` into `filesDir/vless_clean_pool_v1.json`.

### 4.2 Self-Updating Cloud `ProxyIP` Pool & Security / Fallback Guarantees
1. **Strict End-to-End TLS Verification Guard (`canUseProxyIpEntries`)**:
   - Entries in `xgonce/Cloudflare_IP` are third-party TCP reverse-proxies forwarding to Cloudflare edges (`ProxyIP`s across `FRA`, `AMS`, `ARN`, `LHR`, `CDG`, `WAW`, `HEL`, etc.).
   - `buildCandidatePlan` **STRICTLY gates `ProxyIP` candidates on `config.useTls && !config.allowInsecure`**. Plaintext (`security=none`) or `allowInsecure=1` configs **never** receive third-party `ProxyIP` candidates, guaranteeing cryptographic SNI X.509 certificate verification against MITM.
2. **Tunnel-First Fetch + Direct Protected Fallback (`syncPoolFromCloud`)**:
   - When connected, Arena fetches `result.csv` through the active local SOCKS5 proxy (`127.0.0.1:<port>` with `sessionAuth` when required — because `Arena` excludes its own UID from `tun0` to prevent routing loops). When disconnected, it dials directly via Clean DoH + `VpnService.protect(sock)`.
   - Parses `IP,cf-meta-ip,端口,速度(Mbps),CF归属国,机房,TCP延迟(ms),TLS延迟(ms)`, deduplicates by `/24` + port (`<= 3` per subnet/port, up to `240` top entries), and updates **`filesDir/vless_clean_pool_v1.json`** (`VlessCleanPoolCache`) with a cross-process lock plus same-directory atomic rename.
   - Feed HTTP is bounded to `768 KiB`, follows at most four HTTP/HTTPS redirects, rejects HTTPS downgrade, verifies TLS against each redirect's logical host, emits a correctly bracketed/port-aware `Host`, and rejects truncated `Content-Length`, malformed/truncated chunks, and bodies that exceed the cap. A failed refresh leaves the previous valid pool in place.
3. **Two-Wave Automatic Fallback to Internal Anycast Pool**:
   - **Offline / Feed Blocked**: If GitHub is unreachable during sync, `loadOrSyncFeedPool` seamlessly retains the last cached `vless_clean_pool_v1.json` on disk; if no cache exists yet, `buildCandidatePlan` immediately uses Arena's built-in Anycast CIDR pools (`Cloudflare`, `Fastly`, `GCore`, `CloudFront`).
   - **Dead `ProxyIP` Wave-2 Recovery**: During `runScan`, if Wave 1 (which blends `ProxyIP` entries prioritized by `preferredColo` with built-in Anycast IPs) yields **zero live VLESS hits** (`hits.isEmpty()`), `VlessCleanIpScanner` **automatically launches Wave 2 (`internalOnlyFallbackWave = true`)** scanning purely Arena's internal Anycast pool so stale cloud entries can never strand the user!
4. **Stale Scan Profile/Route Binding**:
   - Every automatic or interactive scan captures `VlessScanBinding(profileId, uri, connectionMode)`. `ArenaRepository.recordVlessCleanEndpointIfCurrent` rechecks that identity while holding the cross-process store lock. If the user changed profile, edited the URI, or changed route during the scan, the result is neither persisted nor hot-swapped; the live WebSocket's `rawUri` must also match before endpoint replacement.

---

## 5. True Warm `1-RTT` `Keep-Alive` Ping Architecture (Speedtest Parity)

### 5.1 Why Naive Tunnel Probes Inflate Ping `6–8×`
Measuring `t0 -> Socket.connect -> SOCKS5 -> Outer TLS + WS 101 -> Inner TLS -> HTTP GET -> Connection: close EOF` sums **6 to 8 sequential network round-trips** (`500–900 ms`) instead of the actual `~75–110 ms` `1 × RTT` packet latency shown by Speedtest. Furthermore, in `Aether` mode, `nativeGetTelemetry()["rtt_ms"]` reported Aether's one-time cold startup trace every second, overwriting manual ping checks.

### 5.2 Unified Warm `HTTP/1.1 Keep-Alive` Measurement (`ArenaVpnService` & `TunnelLeakSelfTester`)
1. **`ArenaVpnService.executeKeepAliveTraceProbe` + `readHttp11Response`**:
   - **Request #1 (Untimed Warmup + Metadata)**: Sends `GET /cdn-cgi/trace HTTP/1.1` with `Connection: keep-alive` over the established tunnel + TLS socket (`one.one.one.one:443`), parses exact `Content-Length` or `Transfer-Encoding: chunked` framing without waiting for TCP `FIN`/`EOF`, and extracts `ip`, `loc`, `colo`, and `warp`.
   - **Requests #2 & #3 (Timed Warm `1 × RTT` Samples)**: On **that exact open, warm socket**, transmits lightweight `GET /cdn-cgi/trace` probes and measures `System.nanoTime()` strictly from `out.flush()` to **the very first response byte (`'H'` of `HTTP/1.1 200 OK`)**, taking `min(sample1, sample2)` (with an identical warm `HEAD /` `Keep-Alive` fallback on `ipinfo.io:443` for Cloudflare Workers).
2. **Pinned Warm RTT in Telemetry (`latestWarmProbeRttMs`)**:
   - `ArenaVpnService` resets `@Volatile latestWarmProbeRttMs = 0L` at the start of each new session, runs a silent warm `runExitProbe(silent = true)` `450–600 ms` after `CONNECTED` across **all three engines (`Aether`, `VLESS`, `Shroudly`)**, and pins `latestWarmProbeRttMs` so the 1-second telemetry loop never overwrites warm `1-RTT` ping with cold startup latency.
3. **Warm Stream RTT in `VlessWsEngineSession` & `TunnelLeakSelfTester`**:
   - `VlessWsEngineSession.measureSingleTargetOverCandidate` records `wsUpgradeMs` (`DNS + TCP + TLS + WS 101`) separately from `streamRttMs` (the `1-RTT` VLESS frame round-trip **after** WebSocket upgrade completes), reporting `streamRttMs` as `vlessRttMs` and ranking scanner hits by `scoreMs = vlessRttMs + (wsUpgradeMs / 5L)`.
   - `TunnelLeakSelfTester.probeTunnelEgress` uses `executeKeepAliveTraceProbe` to populate **`LeakTestReport.tunnelPingMs`**, which `OrbitalHomeScreen`, `GlobalNetworkScreen`, and leak-test snackbars display instead of the multi-task suite's total wall-clock `elapsedMs`.

---

## 6. Zero-Server-Change `0-RTT` Adaptive Warm Pool, `ObfsParams` Padding & Staggered Race (`GP-01`)

Inspired by `geph-official/geph5` (`sillad-conntest`, `sillad-sosistab3` `ObfsParams`, and `priority_race`), Phase `GP-01` upgrades Arena's native `VLESS + WS` engine without requiring any changes on remote `Xray-core`, `sing-box`, or Cloudflare Worker (`edgetunnel` / `BPB`) servers:

### 6.1 Adaptive Two-Tier `0-RTT` Warm Socket Pool (`VlessWsEngineSession`)
1. **`FULL_WS_0RTT` (`12s` TTL) -> `PRE_TLS_WARM` (`20s` TTL) Auto-Adaptation**:
   - Background `vless-warm` replenisher keeps `2` pre-established pipes hot (`1` when `Smart Wi-Fi Modem Guard` is active on home routers) so incoming SOCKS5/HTTP streams skip `TCP SYN + TLS 1.3 + HTTP 101` (`2–3 RTT`s saved).
   - Before checking out an idle `FULL_WS_0RTT` pipe, `VlessWebSocketConnection.peekUnderlyingIdleAlive` executes a non-destructive `1 ms` `mark(4)` + `read()` peek that catches both kernel `CLOSE_WAIT` (`EOF`) and server WebSocket `Close (0x08)` frames while preserving `Ping (0x09)` / `Pong (0x0A)` via `reset()`.
   - If a strict `Xray-core` inbound closes idle upgraded WebSockets within `< 6.5s` (default 4s VLESS handshake timeout), the pool transparently retries on a pristine copy of `combinedFirst` and automatically switches to **`PRE_TLS_WARM`** (holding `TCP + TLS` warm and performing only `1-RTT` `HTTP 101` on checkout).
2. **Zero-Wakeup Standby & Demand Gating**:
   - Primes only after `verifyHandshakeRttMs()` succeeds or real VLESS stream demand arrives (`0` unsolicited background connections during `.ir` / AdBlock-only sessions).
   - `setStandbyMode(true)` (driven by `ACTION_SCREEN_OFF` and `StandbyPowerController`) immediately drains all idle standby sockets (`0` screen-off CPU wakeups) and refills asynchronously on `ACTION_SCREEN_ON`.
   - `updateCleanEndpointOverride`, `onPhysicalNetworkChanged`, and `stop()` immediately drain stale warm sockets.

### 6.2 `ObfsParams` HTTP 101 Padding & Cloudflare-Worker-Safe First-Burst Slicing (`VlessWsProtocol`)
1. **HTTP 101 Upgrade Length Randomization (`buildRandomUpgradePaddingLines`)**:
   - Rotates realistic browser `Accept-Language` profiles, `Cache-Control: no-cache`, optional `Pragma: no-cache`, and `X-Request-Pad` (`24..272` random URL-safe characters, free of underscores so Nginx `underscores_in_headers off` never drops headers), eliminating fixed-size TLS record fingerprints during WebSocket upgrade.
2. **Initial Burst Slicing + RFC 6455 `PING (0x09)` Padding (`sendInitialVlessTcpBurst` & `sendUnslicedBinaryFrame`)**:
   - **Cloudflare Worker Compatibility**: For `CMD_TCP` bursts with `appBytesLen >= 64`, Frame #1 always carries **100% of the VLESS v0 header + `16..56` random bytes** of inner `ClientHello`, followed by a random-payload RFC 6455 `PING (0x09)` (`12..96` bytes, absorbed at the WebSocket control layer with zero bytes leaked into the VLESS payload stream), optional `1..3 ms` micro-jitter, and `1..2` irregular slices for the remainder of `ClientHello`.
   - **`CMD_UDP` Single-Message Guarantee**: Both legacy `relaySingleUdpViaVless` and opt-in persistent UDP use `sendUnslicedBinaryFrame`, so `[VLESS Header + 2B UDP length + datagram]` (first message) and `[2B UDP length + datagram]` (subsequent messages) retain explicit datagram boundaries.
   - **Zero Bulk Throughput Penalty**: After the first `3` burst writes (`burstWritesRemaining == 0`), all subsequent upload/download frames run through the single-frame `ShroudlyNative.wsXorMask` C11 fast path.

### 6.3 Staggered Happy-Eyeballs Clean-Endpoint Race Dialer (`dialWithStaggeredRace`)
- When cold-dialing a stream, `dialWithStaggeredRace` dials the primary candidate immediately (`0` extra sockets when healthy) and only launches the next distinct candidate from `buildDialCandidates()` if the primary has not completed within `500 ms` (`750 ms` under `Smart Wi-Fi Modem Guard`, `1_050 ms` over an upstream SOCKS5 hop), immediately closing the losing leg and promoting the winner to `selectedCandidate`.
- All three `GP-01` switches (`vlessWarmPoolEnabled`, `vlessWsObfsPaddingEnabled`, `vlessStaggeredRaceEnabled`) are enabled by default in `GlobalSettings` and hot-applied live via `ArenaIpc.ACTION_REFRESH_VLESS_TUNING` without reconnecting `tun0`.

### 6.4 Opt-In Persistent UDP v2

`vlessPersistentUdpEnabled` is **false by default**. The legacy path still opens and closes one VLESS WebSocket per datagram. When explicitly enabled in the VLESS acceleration settings:

- Each SOCKS UDP association keeps at most **8 target streams**, with a harder engine-wide ceiling of **16**. Excess traffic is dropped rather than creating unbounded sockets/threads.
- A target's first message contains the VLESS `CMD_UDP` request header and first length-prefixed datagram; subsequent datagrams reuse that WebSocket with their own two-byte length prefix. A dedicated full-duplex reader receives responses independently of uploads to other targets.
- Same-target writes are serialized with a bounded lock wait. Failed streams close and are removed, association teardown closes all targets, and **60 seconds** without datagram activity triggers cleanup. WebSocket pings cover quiet read intervals without counting as payload activity.
- Disabling the switch, changing the Clean IP, stopping the session, or changing physical network state forces persistent streams closed. Domestic direct-bypass and QUIC-drop policy are unchanged.

`VlessPersistentUdpTest` and `VlessPersistentUdpFaultTest` exercise real local SOCKS UDP association, masked WebSocket frames, legacy redial, target reuse, live feature disable, response fragmentation/coalescing, malformed lengths, midstream close/reconnect, idle expiry, 8/16 stream ceilings, association/reader churn, Clean-IP hot-swap, roaming and cleanup. `VlessRealServerUdpIntegrationTest` runs both data planes against real loopback Xray-core and sing-box processes with two UDP destinations and multiple datagram sizes. `scripts/run-vless-udp-interoperability.sh` pins and SHA-256-verifies both cores and is a mandatory Android CI step; required mode fails if either binary is absent.

These are **no-TLS host loopback tests**, not certificate, Android TUN or hosted Cloudflare Worker validation. Keep the flag experimental until the applicable physical-device and hosted-server matrix in [`validation/vless-udp-device-test-report.md`](validation/vless-udp-device-test-report.md) passes.

---

## 7. TUN DNS / MTU and Reverse-Bridge Policy Integration

- `AetherCommandBuilder.computeVlessTunMtu` applies the user's `tunMtu` instead of replacing it with a fixed value. IPv4-only routes have an `1120` floor, IPv6 retains `1280`, Aether-chained VLESS is capped at `1280`, and other VLESS routes at `1380`.
- `ensureTunAndHevForVless` now uses the shared tested HEV YAML builder. `fakeDnsEnabled=true` installs `198.18.0.2` and emits `mapdns`; `false` installs `tunnelDns` and omits that section. Both choices are included in the TUN signature so a later connect cannot silently retain the old DNS mode.
- The VLESS-in-front reverse bridge no longer hard-codes QUIC dropping: it passes `settings.shroudlyDropQuic` to `dropQuicOnWs`, matching the other VLESS service paths.
- `AetherCommandBuilderTest` covers MTU floors/ceilings and optional `mapdns`; GitHub Android CI compiles the service integration. Actual TUN resolver/MTU behavior still requires an Android device test.

---

## 8. Phase-13 VLESS-WS Hardening (`PR #30` — `BUG-2026-124..129`, `LN-21`, `LN-05`, `LN-27`)

- **BoringSSL `TLS 1.3 ECH` + `TYPE=65` Poison Shield (`LN-21`)**: `rust/arena-jni` exposes `nativeVlessEchConnect` with automatic `SSL_get0_ech_retry_configs` recovery, Android `X509TrustManager` chain verification, and authenticated-DoH `HTTPS (RR=65)` filtering in `VlessTlsSupport.kt`.
- **20 KiB Asymmetric First-Window Slicing (`LN-05`)**: `VlessWebSocketConnection.ObfsParams` now slices across the entire initial `20,480`-byte stream window (`64..512` byte slices) while keeping the VLESS header intact in Frame #1, leaving `CMD_UDP` frames unsliced, and capping micro-jitter to `maxJitteredFrames = 8`.
- **Half-Open Pacer & `>24 MiB/s` Dual-Carrier Load Spreading (`LN-27`)**: Paces concurrent SOCKS5 dials (`24/s`) and spreads new TCP flows `50/50` across a secondary verified Clean IP whenever sustained throughput exceeds `24 MiB/s`.
- **Direct MCI `:8443` Resilience & `ClientHelloOobSocket` (`BUG-2026-124..129`)**: Preloads `ShroudlyNative` for Direct VLESS `MSG_OOB` (`oob-mci`), injects `:443` Anycast fallbacks ahead of `:8443`, and transparently replays CGNAT-evicted warm sockets onto fresh cold WebSockets (`Transparent Cold-WS Replay`). Full reference: `24-pr30-log9-log10-forensic-fixes-and-handoff-fa.md` (historical/internal reference omitted from public package) and `25-pr30-phase13-step1-step2-capabilities-and-handoff-fa.md` (historical/internal reference omitted from public package).

