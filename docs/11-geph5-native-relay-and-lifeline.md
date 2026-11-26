# 11 — Geph5 Native Relay (`core/geph5-relay` / `libgeph5.so`), Edge Router & 8-Topology Lifeline Orchestration (`GP-02` .. `GP-03.2`)

This document describes the end-to-end architecture, wire-protocol implementation, Android edge router, 8-topology chaining matrix, UI integration, and CI cache pipeline of Arena's **Geph5 Anti-Blackout Lifeline** across **`GP-02`** (`pre-public development build`), **`GP-03`** (`pre-public development build`), production hardening **`GP-03.1` / `GP-03.2`** (`pre-public development build` / `pre-public development build`), and **CPE-guard hardening `pre-public development build`** (`d37e234` — MASQUE H2 `TURBO 2079×6/45s → 600×2/15s` Wi-Fi modem throttling + `550ms` breather, VLESS `INFO→DEBUG`, `screen-on` silent probe). The final hardening addresses the post-`Connected` data-plane deadlock, RFC 1928 UDP association, shared-CGNAT `mapdns` collision, and network-aware home Wi-Fi disconnect protection (`BUG-2026-022..030`).

---

## 1. Design Goals & Process Isolation

Just like `libpsiphon.so` and `liblyrebird.so`, `libgeph5.so` is compiled as an **Android Position-Independent Executable (`PIE`)** extracted into `applicationInfo.nativeLibraryDir` (`useLegacyPackaging = true`, `chmod 0755`) and supervised as a separate OS child process communicating with `ArenaVpnService` exclusively over loopback `127.0.0.1` (`SOCKS5` TCP + `UDP ASSOCIATE`, optional `HTTP CONNECT`, line-delimited JSON `stdout`, and `stdin` EOF lifecycle pipe).

Why a standalone pure-Rust crate (`core/geph5-relay/`) rather than linking `geph5-client` into `libarena_jni.so`?

1. **Zero TLS / Symbol Collision**: `libarena_jni.so` statically links `boring = "=5.3.0"` (`BoringSSL` + `libc++`). `core/geph5-relay` uses **100% pure-Rust `rustls 0.23` + `ring 0.17` + `webpki-roots`** (`0` OpenSSL, `0` `native-tls`, `0` C++ dependencies), linking dynamically ONLY to Android Bionic (`libc.so`, `libm.so`, `libdl.so`).
2. **Zero SQLite & Zero Userspace TUN Bloat**: Replaces `sqlx` + bundled `libsqlite3-sys` (~2.8 MB) and `ipstack-geph` with an ~8 KB atomic JSON state store (`state.json` written via `.tmp` + `0600` + `rename`), since Arena already manages Android `tun0` via `libhev-socks5-tunnel.so`.
3. **Minimal APK Footprint**: Across `opt-level = "z"`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`, and `llvm-strip`, `libgeph5.so` adds **only `+1.68 MB` compressed** to `Arena-arm64-v8a-release.apk` (`26.95 MB` total) while satisfying Android 15+ **16 KB (`0x4000`) ELF `LOAD` page alignment**.
4. **Clean Open-Source Licensing**: Links only the upstream `ISC`-licensed protocol crates from `geph-official/geph5` pinned at `c07b6ef2a06c8129be6c96bf1d4e1c88345e325a` (`v0.5.0`), while isolating `core/geph5-relay` (`MPL-2.0`) at both Cargo workspace and OS process boundaries (`core/geph5-relay/LICENSE-NOTICES.md`).

---

## 2. Source Layout (`core/geph5-relay/`)

```text
core/geph5-relay/
├── Cargo.toml                  # Standalone Cargo workspace root (edition = "2024", pure rustls + ring)
├── LICENSE-NOTICES.md          # ISC upstream crate notices & MPL-2.0 relay notice
└── src/
    ├── main.rs                 # Entry point, --self-test, stdin EOF watchdog, SIGINT/SIGTERM, E2E test
    ├── cli.rs                  # Zero-dep CLI parser (--socks5-listen, --region, --direct-exit, --upstream-socks5, ...)
    ├── events.rs               # Atomic line-delimited JSON telemetry emitter on stdout
    ├── state_store.rs          # Crash-safe atomic state.json (MelPoW secret, Mizaru tokens, route cache)
    ├── socks5_dialer.rs        # DirectOrSocks5Dialer (direct TCP or chained RFC 1928 SOCKS5 CONNECT)
    ├── sillad_rustls.rs        # RustlsPlainTlsDialer (pure-Rust TLS 1.2 bridge dialer replacing native-tls)
    ├── broker_front.rs         # 4-tier PriorityRace Domain Fronting + AWS Lambda SigV4 bouncer
    ├── auth_tokens.rs          # MelPoW zero-CAPTCHA registration, Mizaru2 blind RSA & Plus !bw-accounting-2
    ├── route_dialer.rs         # Signed ExitRouteDescriptor verifier, IR /24 fallback, recursive dialer builder
    ├── session_loop.rs         # Multi-session PicoMux supervisor, ExitHello verifier, TX/RX byte counters
    └── local_proxy.rs          # Local RFC 1928 SOCKS5 (TCP + multi-flow UDP ASSOCIATE) & HTTP proxy
```

---

## 3. Wire-Protocol Architecture & Iran Hardening

### 3.1 4-Tier `PriorityRace` Broker Domain Fronting (`src/broker_front.rs`)
Broker RPC calls (`nanorpc` over HTTP/HTTPS) race 4 independent censorship-resistant transports with staggered start delays and randomized `X-Padding` headers (`base64_no_pad(7..=375 random bytes)`):

| Delay | Provider | Front URL (TLS SNI) | Inner `Host` / Function |
| :---: | :--- | :--- | :--- |
| **`0 ms`** | **Bunny CDN** | `https://fonts.bunny.net/` | `geph-broker-d5ff98b7.b-cdn.net` |
| **`500 ms`** | **CDN77** | `https://www.cdn77.com/` | `1826209743.rsc.cdn77.org` |
| **`1000 ms`** | **Gcore** | `https://gcore.com/` | `broker-gcore.geph.io` |
| **`1500 ms`** | **AWS Lambda** | `https://lambda.us-east-1.amazonaws.com/...` | `geph-lambda-bouncer` (`SigV4` signed, split Crockford-Base32 `id:secret` + `{statusCode, body}` envelope) |

- When `--upstream-socks5 <ip:port>` is provided (`Shroudly -> Geph5`, `WARP -> Geph5`, `VLESS -> Geph5`), `reqwest` routes all fronting/Lambda HTTPS requests over `socks5h://<ip:port>` (remote DNS resolution, zero local DNS leak) with `redirect::Policy::none()`.
- Custom/updated fronting endpoints and `broker_keys` can also be hot-supplied via `--fronting-config <file.json>`.

### 3.2 Zero-CAPTCHA `MelPoW` & `mizaru2` Blind RSA Authentication (`src/auth_tokens.rs`)
- **Zero-Config Free Tier**: On first launch without `--secret`, `AuthManager` requests a `MelPoW` puzzle (`broker.get_puzzle()`), solves it on a background blocking worker while streaming live `{"event":"pow","difficulty":...,"progress":...}` updates to `stdout`, registers an anonymous secret (`broker.register_user_secret`), and persists `free_secret` in `state.json` so subsequent launches connect instantaneously with zero PoW wait.
- **Unlinkable Blind Tokens**: Mints daily epoch `mizaru2` blind RSA tokens (`Free` or `Plus`), verifies the broker's Blake3 Merkle inclusion proof against the pinned `mizaru_free` / `mizaru_plus` root keys, and asynchronously pre-warms `epoch + 1` so midnight UTC rollovers never interrupt active sessions.
- **Plus Account Bandwidth Accounting**: Automatically detects active Plus subscriptions (`plus_expires_unix > now`), activates the background `mizaru_bw` refiller ONLY for Plus accounts, and runs the `!bw-accounting-2` stream on each `PicoMux` session.

### 3.3 Pure-Rust `PlainTls` Bridge Transport & Iran `/24` Pool Selection (`src/sillad_rustls.rs`, `src/route_dialer.rs`)
- **Pure-Rust `RustlsPlainTlsDialer`**: Replaces `sillad-native-tls` with `tokio-rustls` + `ring` pinned to `TLS 1.2` (`enable_sni = sni_domain.is_some()`), matching `geph5-exit`'s ephemeral `rcgen` ECDSA self-signed TLS wrapper while verifying the TLS handshake signature and authenticating the exit cryptographically via inner `Sosistab3` cookie + Ed25519 `ExitHello`.
- **Iran Bridge Pool Resilience (`IRAN_FALLBACK_SUBNET_V4`)**: Upstream `geph5-broker` inspects `client_metadata` (`{"version": "0.5.0", "ip_addr": "X.Y.Z.0"}`) to include `IR`-dedicated bridges (`PlainTls` + `Meeklike` + `Sosistab3`) and exclude `NOIR` bridges. When `https://checkip.amazonaws.com` is filtered or unreachable on a direct Iranian ISP and `--country-hint IR` is active (default when `--upstream-socks5` is unset), `RouteResolver` automatically supplies `"5.200.0.0"` (`MCI AS197207`) so the broker still serves working `IR` bridge routes instead of unusable `NOIR` bridges.
- **Brokerless `--direct-exit`**: Accepts `--direct-exit <ip:port>/<64-char-hex-ed25519-pubkey>`, bypassing the broker completely and negotiating end-to-end `X25519` + Ed25519 `verify_strict` + `ChaCha20Poly1305` (`ClientExitCryptPipe`).

### 3.4 Multi-Flow Local SOCKS5 (`TCP` + `UDP ASSOCIATE`) & `stdin` Watchdog (`src/local_proxy.rs`, `src/main.rs`)
- Supports RFC 1928 `CONNECT` (`IPv4`, `Domain`, `IPv6`) and **multi-destination `UDP ASSOCIATE`** (up to 32 concurrent per-destination UDP flows per association with 45s idle cleanup and `u16::to_le_bytes()` Geph5 datagram framing), plus optional `--http-listen` (`HTTP CONNECT` & plain HTTP proxy).
- `geph5-stdin-watchdog` monitors `stdin` and triggers clean shutdown immediately on `EOF`, guaranteeing zero orphan `libgeph5.so` processes if `:vpn` is killed by Android LMK.

---

## 4. CLI Contract & JSON `stdout` Telemetry Protocol

### CLI Flags
```text
libgeph5.so \
  --socks5-listen 127.0.0.1:1824 \
  [--http-listen 127.0.0.1:0] \
  --state-dir <filesDir>/geph5 \
  [--region auto|NL|DE|FR|PL|CA|US|FR/Paris|hostname:...] \
  [--secret <plus_or_free_secret>]        # or env ARENA_GEPH5_SECRET
  [--direct-exit <ip:port/ed25519_hex>] \
  [--upstream-socks5 127.0.0.1:1819] \
  [--fronting-config <path/to/fronting.json>] \
  [--country-hint IR|auto] \
  [--force-tcp-bridges] \
  [--allow-direct-race] \
  [--self-test]
```

### Line-Delimited JSON Events (`stdout`)
- `{"event":"stage","phase":"starting|pow|broker_auth|minting_token|fetching_route|dialing_bridge|ready","detail":"..."}`
- `{"event":"pow","difficulty":18,"progress":0.45,"elapsed_ms":620}`
- `{"event":"connected","socks5":"127.0.0.1:1824","exit_country":"NL","exit_city":"Amsterdam","tier":"free","bridge_proto":"sosistab3","bridge_addr":"..."}`
- `{"event":"stats","tx_bytes":1048576,"rx_bytes":8388608,"ping_ms":94,"active_sessions":2,"tier":"free"}`
- `{"event":"warn","code":"session_retry","msg":"..."}`
- `{"event":"error","code":"fatal","msg":"..."}`

---

## 5. Build Script & Incremental CI Cache (`scripts/build-geph5.sh`, `arena-native-cache`)

- **Cross-Compilation**: `./scripts/build-geph5.sh arm64-v8a armeabi-v7a x86_64` builds `libgeph5.so` via `cargo ndk --platform 29`, applies target-scoped `-Wl,-z,max-page-size=16384`, strips unneeded symbols via `llvm-strip`, and audits ELF `Machine`, `PT_INTERP`, `16 KB` `LOAD` alignment, and Bionic-only `NEEDED` entries via `readelf`.
- **Incremental `geph5_src_hash` in `.github/workflows/android-apk.yml`**: Computes a 16-char SHA-256 over `core/geph5-relay/**` and `scripts/build-geph5.sh`. Only when `geph5_src_hash` changes (or `libgeph5.so` is absent) does CI run host `cargo test` (`15/15` unit & E2E tests) + `--self-test` + 3-ABI Android cross-compile and update `arena-native-cache`. On all subsequent Kotlin/UI pushes (`GP-03`+), `fetch-native.sh` restores `libgeph5.so` from `arena-native-cache` in ~3 seconds.

---

## 6. Android Orchestration, Local Edge Router & 8-Topology Chaining (`GP-03`)

### 6.1 Dual-Mode `GephRelaySession` (`app/src/main/java/com/arena/vpn/geph/GephRelaySession.kt`)
`GephRelaySession` supervises `libgeph5.so` exclusively inside the `:vpn` process and supports two operating modes:

1. **Carrier / Bridge Mode (`enableEdgeRouting = false`)**:
   - `libgeph5.so` binds directly on `127.0.0.1:<boundSocksPort>` with zero extra loopback socket hop.
   - Used when an outer cryptographic tunnel (`Aether WARP/MASQUE` in `GephChainMode.REVERSE_OUTSIDE_TUNNEL`) rides inside Geph5 and handles exit routing itself.
2. **Outermost Exit Edge-Router Mode (`enableEdgeRouting = true`)**:
   - `libgeph5.so` binds on an ephemeral `127.0.0.1:<internalGephPort>`, while `GephRelaySession` exposes the user/TUN SOCKS5 listener (default `1824` or `settings.socksPort`) and optional HTTP CONNECT proxy with:
     - **RFC 8484 DoH-over-Geph5 (`:53` TCP & UDP interception)**: DNS queries arriving over SOCKS5 `UDP ASSOCIATE` or `TCP CONNECT` are answered through cached HTTPS `POST /dns-query` (`application/dns-message`) tunnelled over `libgeph5.so` `TCP:443` (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) with zero ISP DNS leak; the TUN path now uses native UDP consistently rather than TCP-encapsulating every datagram.
     - **Domestic `.ir` & Iranian Bank/Service Direct Bypass (`bypassDomesticIr = true`)**: Routes `.ir` domains, Shaparak/banking endpoints, and Iranian IPv4 CIDRs directly via `VpnService.protect(socket)` while explicitly **excluding the synthetic `198.19.0.0/16` `mapdns` range and `198.18.0.0/15`** so mapped DNS flows never bypass the tunnel (the former `100.64.0.0/10` mapdns range was removed to avoid overlap with ISP WAN CGNAT).
     - **Engine-Level Ad & Tracker Blocking (`blockAds = true`)**: Rejects matching domains via `ShroudlyAdBlocker.DomainRuleMatcher` before opening upstream streams and reports live `adsBlocked` telemetry.
     - **Per-Session SOCKS5 Authentication (`ShroudlySocksAuth`)**: Enforces constant-time RFC 1929 `USER/PASS` authentication on `127.0.0.1` in `TUN_VPN` mode (injected into `AetherCommandBuilder.buildHevSocks5TunnelYaml(..., socksAuth)`), preventing untrusted local apps from probing the loopback proxy without `VpnService` routing rules.
     - **Strict Secret Isolation (`ARENA_GEPH5_SECRET`)**: `gephPlusSecret` is passed exclusively via `ProcessBuilder.environment()["ARENA_GEPH5_SECRET"]` (never in CLI `argv` or `/proc/<pid>/cmdline`) and is stripped from all `aether://`, portable CLI, and legacy `arena://` profile exports.

### 6.2 Unified UDP, RFC 1928 Port-Zero, Mapped DNS & QUIC Fast-Drop (`BUG-2026-028..029`)
- Standard SOCKS5 clients send `DST.PORT = 0` for `CMD = 0x03` (`UDP ASSOCIATE`); `readSocksTarget(..., allowZeroPort = (cmd != 0x01))` accepts this only for UDP associate and continues requiring `1..65535` for TCP `CONNECT`.
- **Both Free and Plus/Direct tiers** use `exitIsTcpOnlyOverlay = false` and `hev-socks5-tunnel` `udp: 'udp'`, so Free-tier STUN/TURN voice/video UDP ports work natively through `PicoMux`; DNS `:53` continues through encrypted local DoH-over-Geph5.
- `mapdns` uses isolated `198.19.0.0/16` (`network: 198.19.0.0`, `netmask: 255.255.0.0`; virtual DNS address `198.18.0.2`), replacing shared CGNAT `100.64.0.0/10` to prevent synthetic mapped destinations leaking to home-router WAN after TUN teardown (`BUG-2026-029`).
- UDP destination `:443` (`QUIC`) is dropped locally in both `GephRelaySession.kt` and `core/geph5-relay/src/local_proxy.rs`, matching Geph5 exit policy; clients can immediately fall back to HTTP/2 over TCP `:443` rather than paying for doomed upstream datagrams.

### 6.3 Complete 8-Topology Chaining Matrix (`ArenaVpnService.kt`, `ShroudlyChainPlanner.kt`, `AetherCommandBuilder.kt`)

| # | Topology | Configuration | Loopback Data Path in `:vpn` |
| :-: | :--- | :--- | :--- |
| **1** | **Standalone `Geph5 Lifeline`** | `AetherProtocol.GEPH_ONLY` (`preset-geph5-lifeline`) | `tun0` -> `hev-socks5-tunnel` -> `GephRelaySession` (`libgeph5.so` + DoH `:53`) -> `Geph5 Exit` |
| **2** | **`Shroudly -> Geph5`** | `ShroudlyChainMode.GEPH` or `useShroudlyFrontEnd = true` | `tun0` -> `GephRelaySession` (`--upstream-socks5 127.0.0.1:<shroudlyPort>`) -> `Shroudly C11` -> `Geph5` |
| **3** | **`Geph5 -> VLESS + WS`** | `AETHER_TO_VLESS` + `VlessAetherHop.GEPH_AUTO` (or `GEPH_ONLY` profile) | `tun0` -> `VlessWsEngineSession` -> `GephRelaySession` (`127.0.0.1:<bridgePort>`) -> `VLESS Server` |
| **4** | **`Shroudly -> Geph5 -> VLESS`** | `SHROUDLY_AETHER_VLESS` + `VlessAetherHop.GEPH_AUTO` | `tun0` -> `VLESS` -> `Geph5` -> `Shroudly C11` -> `Internet` |
| **5** | **`VLESS + WS -> Geph5`** | `VLESS_TO_AETHER` + `VlessAetherHop.GEPH_AUTO` (or CF-Worker fallback) | `tun0` -> `GephRelaySession` (`--upstream-socks5 127.0.0.1:<vlessPort>`) -> `VLESS` -> `Geph5 Exit` |
| **6** | **`Geph5 -> WARP / MASQUE`** | `GephChainMode.REVERSE_OUTSIDE_TUNNEL` (`--geph-reverse`) | `tun0` -> `Aether Core` (`--h2 --upstream socks5://127.0.0.1:<gephPort>`) -> `Geph5` -> `WARP Exit` |
| **7** | **`WARP / MASQUE -> Geph5`** | `GephChainMode.CHAIN_INSIDE_TUNNEL` (`--geph`) | `tun0` -> `GephRelaySession` (`1824`, `--upstream-socks5 127.0.0.1:<socksPort>`) -> `Aether WARP` -> `Geph5 Exit` |
| **8** | **`Auto-Pilot` & `IP-Block Fallback`** | `AutoPilotSupervisor` + `ShroudlyFallbackAction.CHAIN_GEPH` | Automatic cascade fallback to `Geph5 Lifeline` when Cloudflare/WARP and Psiphon fail or target IP is blocked |

- **Zero-Drop VLESS Self-Heal Promotion**: In `AETHER_TO_VLESS` / `SHROUDLY_AETHER_VLESS` with `GEPH_AUTO`, `startAetherBridgeLeg` runs `GephRelaySession` with `enableEdgeRouting = true`, `requireSocksAuth = false`, and `domesticIrDirect = false` so `VlessWsEngineSession` dials `NO_AUTH` cleanly while `:53` DoH is already warm if `promoteBridgeToPrimaryTunnel` promotes the Geph5 bridge directly to `tun0` (`0 ms` process restart).
- **Android Lifecycle, Standby & Roaming (`P3-01`..`P3-03`)**:
  - `StandbyPowerController` propagates `setStandbyMode(true/false)` to `activeGephSession` and `bridgeGeph`.
  - Physical network roaming (`Wi-Fi <-> Cellular`) updates `wifiModemGuardActive` and probes `probeLocalSocksExit(liveGeph.boundSocksPort, liveGeph.sessionAuth)` before triggering soft-rebind.
  - Shutdown executes the **4-Step Modem-Safe & `fdsan`-Safe Teardown**: `stopCoreJobOnly()` (`FIN`-closes outbound VPN sockets while `hev-socks5-tunnel` cleanly terminates synthetic `mapdns` sockets inside `tun0`) -> `tProxy.TProxyStopService()` (strictly before closing `tunPfd`) -> `setUnderlyingNetworks(null)` + `220 ms` Wi-Fi NAT settle cushion (`0 ms` on 4G/5G cellular) -> `tunPfd.close()`.

### 6.4 UI Controls (`Obsidian Halo v2.1`) & JUnit Verification (`GephRelaySuiteTest.kt`)
- **Calm `Obsidian Halo v2.1` Integration**:
  - `ObsidianHaloCore` retains **zero operational text inside the Connect Button**; `TunnelPhase.SOLVING_GEPH_POW` (with live `MelPoW` `%`) and `TunnelPhase.STARTING_GEPH` render cleanly inside the Model 1 Framed Glass Status Pod below the button.
  - Quick-Switch Dock Bottom Sheet (`OrbitalHomeScreen.kt`), `GlobalNetworkScreen.kt` (`gephBindPort = 1824`, `ShroudlyChainMode.GEPH`, `ShroudlyFallbackAction.CHAIN_GEPH`), and `ProfileEditorScreen.kt` Tab 3 (`Geph5 Lifeline`, Free `~1.5 Mbps` vs Plus `Full Speed + UDP` tier badge, `Auto/NL/FR/DE/PL/CA` chips, masked `Plus Secret`, `--geph-force-tcp`, `--geph-direct-exit`) provide full bilingual FA/EN control.
  - `ArenaRepository` includes starter profile `preset-geph5-lifeline` and non-destructively appends it during store upgrades without altering `activeProfileId` or custom-only stores.
- **Automated Test Verification (`app/src/test/java/com/arena/vpn/geph/GephRelaySuiteTest.kt`)**:
  - Verified **`91/91` JUnit tests GREEN** + **`16/16` Rust unit & E2E tests GREEN** + `lintRelease` + R8 minification.

### 6.5 Real-Device Hardening, `MelPoW` Acceleration & Account Backup/Pre-Mint (`GP-03.1` — `BUG-2026-022`..`026`)
Following live-network testing on an Iranian mobile device (`pre-public development build`), five production fixes and enhancements were shipped across `core/geph5-relay` and Android:

1. **Singleflight `AuthManager` Locks + Sequential Secondary Session Worker (`BUG-2026-022`)**:
   - `AuthManager` guards `resolve_secret_and_auth_token()` and `obtain_connect_token_for_epoch()` with dedicated non-nested `tokio::sync::Mutex<()>` singleflight locks so `MelPoW` and blind-token minting never run twice concurrently (respecting the Geph5 broker's `<= 20/day` per-account `get_connect_token` quota).
   - Secondary `SessionPool` workers (`slot > 0`) await `pool.wait_until_first_session().await` before opening a backup `PicoMux` session so primary worker `#0` enjoys 100% uncontended CPU and network bandwidth during initial connect.
2. **Release `opt-level = 3` Overrides for Crypto & `MelPoW` Crates (`BUG-2026-023`)**:
   - `core/geph5-relay/Cargo.toml` compiles `blake3`, `melpow`, `mizaru2`, `blind-rsa-signatures`, `rsa`, `num-bigint-dig`, `ring`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, and `sillad-sosistab3` with `opt-level = 3` while keeping `reqwest`/`tokio`/glue code size-optimized (`opt-level = "z"`, `lto = "thin"`), accelerating ARM64 `MelPoW` (`difficulty=23`) ~3x–5x.
3. **Immediate `free_secret` Persistence + Progress-Aware PoW Anti-Cutoff (`BUG-2026-024`)**:
   - `mint_melpow_free_secret()` writes `self.store.set_free_secret(...)` to `state.json` the instant `register_user_secret` returns (before `get_auth_token`), guaranteeing a solved 24-digit account is never lost on transient packet loss.
   - `GephRelaySession.awaitConnected()` dynamically extends its rolling deadline (up to `180s` safety ceiling) whenever live `GephRelayEvent.Pow` progress events are advancing, while preserving crisp `35s–45s` fail-fast timeouts when no PoW is active.
4. **Mizaru2 `SPKI DER` vs `PKCS#1 DER` Merkle Verification Fix (`BUG-2026-026`)**:
   - Upstream `geph5-broker`'s `get_mizaru_subkey` encodes daily RSA public keys as `SPKI DER` (`.to_der()`, ~294B), whereas `mizaru2::SecretKey::blind_sign` populates `BlindedSignature.used_key` and Merkle leaves as `PKCS#1 DER` (`.to_pkcs1_der()`, ~270B). `AuthManager::obtain_connect_token_for_epoch` verifies `root.verify_member(epoch, &blinded_sig.used_key, &blinded_sig.merkle_branch)`, unblinds against `unblind_secret`, and executes client-side `root.blind_verify(random_token, &unblinded_sig)` identical to `geph5-exit`, locked by unit test `mizaru_spki_subkey_and_pkcs1_blind_sig_roundtrip_verifies`.
5. **Isolated `TUN_VPN` Port (`1824`), Safe Edge `EOF` Guard (`BUG-2026-025`), 24-Digit Account Backup & Silent Background `--prewarm-account`**:
   - In `TUN_VPN` mode (`!allowLanShare`), `GEPH_ONLY` binds on isolated `settings.gephBindPort` (`1824`) so an active `hev-socks5-tunnel` from a previous session (`keepExistingTun = true` on `1819`) never touches Geph5 during bootstrap; `acceptEdgeSocksLoop` / `acceptEdgeHttpLoop` catch abrupt client socket `EOFException`s cleanly without triggering `CrashGuard`.
   - `libgeph5.so --prewarm-account` + `GephRelaySession.maybePrewarmAccountInBackground(...)` silently pre-mints and caches the permanent 24-digit anonymous account + daily `Mizaru2` blind token on a low-priority background thread when Geph5 is selected, and `ProfileEditorScreen.kt` lets users view/copy their 24-digit device backup code or paste any existing Free/Plus 24-digit Geph5 account code for instant `0 ms` authentication.

### 6.6 Data-Plane Anti-Deadlock, Unified UDP/QUIC Routing & Home Wi-Fi Modem Disconnect Protection (`GP-03.2` — `BUG-2026-027`..`030`)
Following live validation of `pre-public development build` where Geph5 reached `Connected` cleanly, four post-handshake data-plane and home-router disconnect fixes were implemented:

1. **Dual Elastic `SynchronousQueue` Pools + Dedicated Daemon Loops (`BUG-2026-027`)**:
   - Replaced `ThreadPoolExecutor(8, 96, LinkedBlockingQueue())` (which silently capped `GephRelaySession` at `8` total threads, `4` of which were permanently occupied by `stdout`, `stderr`, `acceptSocks`, and `acceptHttp`, deadlocking all `spliceBidirectional` downlink readers once `>= 4` sockets connected) with dedicated daemon threads for long-lived I/O loops plus **two independent elastic `SynchronousQueue` pools** (`workerPool` and `downlinkPool`, `0..256` threads) with an overflow daemon fallback and unbounded half-close streaming wait.
2. **RFC 1928 `DST.PORT = 0` `UDP ASSOCIATE`, Free-Tier VoIP UDP & Zero-Delay `QUIC` Fast-Drop (`BUG-2026-028`)**:
   - `readSocksTarget(..., allowZeroPort = cmd != 0x01)` accepts `port == 0` on `SOCKS5 UDP ASSOCIATE` (`0x03`) and `hev-socks5` `FWD_UDP` (`0x04` -> `0x07`).
   - `handleSocksUdpAssociate` opens upstream UDP relay to `libgeph5.so` across both Free and Plus/Direct tiers (supporting STUN/TURN VoIP ports whitelisted on Geph5 Free exits), answers `:53` via encrypted `DoH-over-Geph5`, and fast-drops `UDP :443` (`QUIC`) locally in both `GephRelaySession.kt` and `local_proxy.rs` so browsers and apps switch to `HTTP/2` (`TCP :443`) in `< 5 ms`.
3. **Isolated `RFC 2544` `198.19.0.0/16` `Mapped DNS` Pool (`BUG-2026-029`)**:
   - Migrated `hev-socks5-tunnel` `mapdns` in `AetherCommandBuilder` and `ensureTunAndHevForVless` from `100.64.0.0/10` (`RFC 6598` Shared CGNAT — which collides with Iranian ISP WAN CGNAT subnets on home Wi-Fi modems and triggered CPE SPI/SYN-flood lockups when stale packets flushed on `tun0` close) to isolated `198.19.0.0` (`255.255.0.0`).
4. **Network-Aware `--wifi-modem-guard` on `Geph5` & 4-Step Graceful Disconnect (`BUG-2026-030`)**:
   - Added `--wifi-modem-guard` to `core/geph5-relay` (enabled strictly on direct physical Wi-Fi, never on 4G/5G cellular or chained upstream SOCKS5): runs `1` full-speed multiplexed `PicoMux` session instead of `2` and staggers secondary `RouteDescriptor::Race` legs by `120 ms` steps (`0 ms` delay on primary leg #0), plus flushes clean `TCP FIN`s (`35 ms` Tokio drain + `shutdownOutput()`) before closing `tun0`.
   - Disconnect sequence is `stopCoreJobOnly()` -> `TProxyStopService()` -> clear underlying network + `220 ms` Wi-Fi-only settle cushion (`0 ms` cellular) -> `tunPfd.close()`, preserving `fdsan` FD ownership while allowing router NAT state to settle.

### 6.7 Verification & Published Build (`GP-03.2`)
- **Native Rust workflow (`CI #41630104340`)**: `17/17` Rust tests, native `--self-test`, and refreshed 3-ABI `libgeph5.so` stored in `arena-native-cache`.
- **Android release workflow (`CI #41631633749`)**: `92/92` JUnit tests (`GephRelaySuiteTest` `7/7`), `lintRelease`, R8 Full Mode, and native APK ABI/alignment verification passed.
- **Published `arena-vless-lab` artifact**: signed `Arena-arm64-v8a-release.apk`, version `pre-public development build`, commit `d37e234` (CPE-guard + silent probe), size `~27.1 MB`; `android-apk.yml` ignores documentation-only (`*.md`, `docs/**`, `roadmap/**`) changes. Historical `r90` artifact `899c44c` `28,415,864` bytes superseded.

### 6.8 Phase-13 4-Part `Geph5` Upgrade & Disconnect Guard (`PR #30` — `LN-11`, `LN-27`, `BUG-2026-130`)
- **`--override-dns` Anti-Poisoning (`LN-11.1`)**: Pins verified clean fronting IPs for broker connections so initial bootstrap never relies on poisoned ISP DNS.
- **In-Tunnel Broker Refresh (`tunneled_broker`, `LN-11.2`)**: Routes ongoing blind-token refreshes and account queries inside the active encrypted Geph5 tunnel.
- **Signed Persistent `0-RTT` Route Cache (`LN-11.3`)**: Caches `Ed25519`-verified bridge/exit route descriptors on disk for immediate `0-RTT` reconnects while refreshing descriptors in the background.
- **Account Secret Rotation with 7-Day `Geph Plus` Bonus (`LN-11.4`)**: Exposes one-click account secret rotation in UI with automatic backup of the previous 24-digit secret.
- **SOCKS5 Half-Open Pacer (`LN-27`) & Stale `:1824` Probe Suppression (`BUG-2026-130`)**: Adds `24 dials/s` edge pacing and session-generation guards on `runExitProbe` so rapid Geph5 stop/switch never surfaces stale `127.0.0.1:1824 ECONNREFUSED` errors. Full reference: `25-pr30-phase13-step1-step2-capabilities-and-handoff-fa.md` (historical/internal reference omitted from public package).
