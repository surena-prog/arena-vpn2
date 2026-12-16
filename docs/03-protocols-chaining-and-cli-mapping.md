# 03 — Protocols, Chaining, Port Routing & CLI Flag Mapping

`app/src/main/java/com/arena/vpn/core/AetherCommandBuilder.kt` is the single pure-Kotlin translator that turns an `ArenaProfile` + `GlobalSettings` into an `AetherLaunchPlan`:
- `cliArgs: List<String>`: Exact CLI tokens passed as a JSON array to `ArenaNative.nativeStartCore(argsJson)` -> `aether::cli::parse_args()`.
- `tunTargetSocksPort: Int`: Which local SOCKS5 port represents the **final exit** of the active protocol/chain stack.
- `udpOverTcp: Boolean`: Whether `hev-socks5-tunnel` should encapsulate UDP over TCP (`'tcp'`) or use native SOCKS5 `UDP_ASSOCIATE` (`'udp'`).
- `commandPreview: String`: Shell-escaped CLI string displayed in `ProfileEditorScreen` and `GlobalNetworkScreen`.

---

## 1. The Eight Primary Transport Modes (`AetherProtocol`)

| Enum Value | Aether CLI Flag(s) | Underlying Transport & Cryptography |
| :--- | :--- | :--- |
| **`MASQUE_H3`** | `--masque --h3` | HTTP/3 CONNECT-UDP / CONNECT-IP over BoringSSL/quiche QUIC (`QUIC v2` `0x6b3343cf` initial opener enabled unless `quicV2 == false` -> `--no-quic-v2`). |
| **`MASQUE_H2`** | `--masque --h2` | HTTP/2 MASQUE over TCP/TLS 1.3 (`--fragment` ClientHello splitting enabled by default). Ideal when ISP middleboxes drop all UDP/QUIC. |
| **`MASQUE_AUTO`** | `--masque` | Races/falls back between HTTP/3 QUIC and HTTP/2 TCP automatically. |
| **`WIREGUARD`** | `--wg` | Cloudflare WARP WireGuard (`boringtun`) with AmneziaWG/Noize UDP packet morphing (`--noize`). |
| **`GOOL`** | `--gool` | Two-hop **WireGuard-inside-MASQUE**: outer hop connects to a scanned MASQUE endpoint; inner hop tunnels a second Cloudflare WARP WireGuard session through it. |
| **`GOOL_CLASSIC`** | `--gool-classic` | Two-hop **WireGuard-inside-WireGuard** (classic WARP-in-WARP). |
| **`MASQUE_IN_MASQUE`** | `--mim` | Two-hop **MASQUE-inside-MASQUE** (`--mim-outer`, `--mim-inner`, `--mim-peers`, `--mim-scan`). |
| **`TOR_ONLY`** | `--tor-only` | Standalone embedded Arti Tor client (`0.46`) + `liblyrebird.so` (`obfs4`, `webtunnel`, `snowflake`, `meek_lite`, `obfs3`, `scramblesuit`) without Cloudflare WARP. |
| **`PSIPHON_ONLY`** | `--psiphon-only` | Standalone `libpsiphon.so` (`psiphon-tunnel-core` with CDN fronting & regional exit selection) without Cloudflare WARP. |

---

## 2. Chaining Topologies & Local Port Matrix

Default ports in `GlobalSettings` (user-configurable in `GlobalNetworkScreen`):
- `socksPort = 1819` (`--bind`)
- `httpProxyPort = 1820` (`--http-proxy`)
- `torBindPort = 1822` (`--tor-bind`)
- `psiphonBindPort = 1823` (`--psiphon-bind`)

How `tunTargetSocksPort` and `udpOverTcp` resolve across chaining modes:

| Configuration | Active Flags | Flow of Packets | `tunTargetSocksPort` | `hev` `socks5.udp` |
| :--- | :--- | :--- | :---: | :---: |
| Standard single/double hop (`MASQUE_*`, `WIREGUARD`, `GOOL*`, `MIM`) | `--bind <host>:1819` | `TUN -> 1819 (Aether) -> Cloudflare Exit` | **`1819`** | **`'udp'`** |
| **Tor Inside Tunnel** (`TorChainMode.CHAIN_INSIDE_TUNNEL`) | `--bind <host>:1819 --tor --tor-bind <host>:1822` | `TUN -> 1822 (Tor) -> 1819 (Aether) -> Internet` | **`1822`** | **`'tcp'`** |
| **Tor Reverse** (`TorChainMode.REVERSE_OUTSIDE_TUNNEL`) | `--bind <host>:1819 --tor-reverse --tor-bind <host>:1822` | `TUN -> 1819 (Aether) -> Tor Entry -> Cloudflare Exit` | **`1819`** | **`'udp'`** |
| **Standalone Tor** (`AetherProtocol.TOR_ONLY`) | `--bind <host>:1819 --tor-only` | `TUN -> 1819 (Tor) -> Tor Exit` | **`1819`** | **`'tcp'`** |
| **Psiphon Inside Tunnel** (`PsiphonChainMode.CHAIN_INSIDE_TUNNEL`) | `--bind <host>:1819 --psiphon --psiphon-bind <host>:1823` | `TUN -> 1823 (Psiphon) -> 1819 (Aether) -> Psiphon Regional Exit` | **`1823`** | **`'tcp'`** |
| **Psiphon Reverse** (`PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL`) | `--bind <host>:1819 --psiphon-reverse --psiphon-bind <host>:1823` | `TUN -> 1819 (Aether) -> Psiphon CDN Front -> Cloudflare Exit` | **`1819`** | **`'udp'`** |
| **Standalone Psiphon** (`AetherProtocol.PSIPHON_ONLY`) | `--bind <host>:1819 --psiphon-only` | `TUN -> 1819 (Psiphon) -> Psiphon Exit` | **`1819`** | **`'tcp'`** |

> **Mutual Exclusion Guard**: Aether core supports chaining one reverse outer transport at a time. If both `torChainMode` and `psiphonChainMode` are somehow set to `REVERSE_OUTSIDE_TUNNEL`, `AetherCommandBuilder` prioritizes Tor Reverse (`psiphonActive` evaluates `false`) and `ProfileEditorScreen` automatically resets the opposing reverse toggle in the UI.

---

## 3. Complete `ArenaProfile` -> CLI Flag Reference

### Tab 1: Protocol, Scanner & Multi-Hop Endpoints
| `ArenaProfile` Field | Generated CLI Flag(s) | Notes |
| :--- | :--- | :--- |
| `scanMode` | `--scan turbo\|balanced\|thorough\|verified` | Omitted for `TOR_ONLY` / `PSIPHON_ONLY` and omitted when `customPeer` is pinned (`ScanMode.OFF` or explicit `customPeer`). |
| `ipFamily` | `-4`, `-6`, `--dual` | `AUTO` emits nothing. |
| `quickReconnect` | `--no-quick-reconnect` (when `false`) | Enabled by default in Aether v2.5.0. |
| `customPeer` | `--peer <ip:port>` | Manual primary endpoint override. |
| `wgPeer` | `--wg-peer <ip:port>` | Explicit WireGuard endpoint override. |
| `h2Peer` | `--h2-peer <ip:port>` | Explicit MASQUE HTTP/2 TCP endpoint override. |
| `outerPeer` / `innerPeer` / `multiHopPeers` / `multiHopAutoScan` | `--wiw-outer`, `--wiw-inner`, `--wiw-peers`, `--wiw-scan` (for `GOOL`/`GOOL_CLASSIC`) or `--mim-outer`, `--mim-inner`, `--mim-peers`, `--mim-scan` (for `MASQUE_IN_MASQUE`) | Controls two-hop outer/inner relay selection. |

### Tab 2: Anti-DPI, QUIC/TLS Camouflage & BoringSSL Tweaks
| `ArenaProfile` Field | Generated CLI Flag(s) | Notes |
| :--- | :--- | :--- |
| `noizeProfile` | `--noize light\|moderate\|aggressive\|stealth\|gfw\|ru\|ir` | `CUSTOM` + `noizeCustomPath` passes `--noize <path>`. |
| `customSni` | `--sni <domain>` or `--no-sni` (if `omitSni == true`) | Custom TLS Server Name Indication. |
| `quicV2` | `--no-quic-v2` (when `false`) | QUIC v2 initial packet opener (`0x6b3343cf`) is ON by default in Aether v2.5.0. |
| `tlsFragment` / `fragmentSize` / `fragmentDelay` | `--fragment --fragment-size <min-max> --fragment-delay <min-max>` or `--no-fragment` | Splits TCP TLS ClientHello across records/segments. |
| `tlsRecordSize` / `tcpSegmentSize` | `--tls-record-size <bytes>`, `--tcp-segment-size <bytes>` | Granular TCP/TLS record sizing. |
| `echMode` / `echDomain` / `echDoh` | `--ech`, `--no-ech`, `--ech-domain <host>`, `--ech-doh <url>` | Encrypted ClientHello via DoH `HTTPS` RR lookup. |
| `tlsFingerprint` | `--fingerprint chrome\|firefox\|safari\|ios\|android\|okhttp\|edge` | Browser uTLS/BoringSSL ClientHello mimicry. |
| `alpnOverride` | `--alpn <protos>` | Overrides TLS ALPN list. |
| Advanced TLS fields (`advancedTlsEnabled`) | `--tls13-ciphers`, `--tls-ciphers`, `--tls-groups`, `--tls-key-shares`, `--tls-sigalgs`, `--tls-cert-compression`, `--tls-alps`, `--tls-trust-anchors`, `--tls-server-padding`, `--disable-grease`, `--enable-grease-sigalgs`, `--enable-ech-grease`, `--disable-ocsp-stapling`, `--disable-sct`, `--disable-session-ticket`, `--disable-extension-permutation` | Full BoringSSL handshake customization. BoringSSL 5.6.1 couples signature GREASE to general GREASE; `--enable-grease-sigalgs` remains accepted but cannot override `--disable-grease`. |
| `tlsVerify` | `--tls-verify` | Enforces strict server certificate verification. |

### Tab 3: Tor (`liblyrebird.so`) & Psiphon (`libpsiphon.so`)
| `ArenaProfile` Field | Generated CLI Flag(s) | Notes |
| :--- | :--- | :--- |
| `torChainMode` | `--tor` or `--tor-reverse` + `--tor-bind <host>:<torBindPort>` + `--tor-dir <filesDir>/tor-state` | Automatically registers `--tor-pt <pt>=<nativeLibDir>/liblyrebird.so` for all 6 PTs (`obfs4`, `webtunnel`, `snowflake`, `meek_lite`, `obfs3`, `scramblesuit`). |
| `torBridgeMode` / `torManualBridges` | `--tor-bridges`, `--no-tor-bridges`, or repeated `--tor-bridge "<line>"` | `AUTO` uses Arti's built-in bridge fallback. |
| `torRelays` / `torRelayPorts` | `--tor-relays`, `--tor-relay-ports` | Guard relay constraints. |
| `torCountry` | `--tor-country <cc[,cc]>` | Bridgedb country hint for bridge selection (`AETHER_TOR_COUNTRY`); only sent when a Tor leg is active. |
| `psiphonChainMode` | `--psiphon` or `--psiphon-reverse` + `--psiphon-bind <host>:<psiphonBindPort>` + `--psiphon-dir <filesDir>/psiphon-state` + `--psiphon-bin <nativeLibDir>/libpsiphon.so` | Launches bundled static `psiphon-tunnel-core`. |
| `psiphonFrontingMode` / `psiphonRegion` / `psiphonCdnSets` / `psiphonCdnIps` / `psiphonCdnSni` | `--psiphon-mode`, `--psiphon-region`, `--psiphon-cdn-sets`, `--psiphon-cdn-ips`, `--psiphon-cdn-sni` | Configures CDN domain fronting and 2-letter ISO exit country (`DE`, `NL`, `US`, `SG`, `JP`, `GB`, etc.). |
| `protocol == GEPH_ONLY` / `gephChainMode` / `gephRegion` / `gephForceTcpBridges` | Handled by `GephRelaySession` (`libgeph5.so --socks5-listen ... --state-dir <filesDir>/geph5 [--country <ISO2>] [--upstream-socks5 ...] [--force-tcp-bridges] [--wifi-modem-guard]`) | Supports standalone `GEPH_ONLY`, `Geph5 -> WARP` (`TUNNEL_OVER_CHAIN`), and `WARP -> Geph5` (`CHAIN_INSIDE_TUNNEL`); `gephPlusSecret` passes exclusively via `ARENA_GEPH5_SECRET` env var (never `argv` or share URIs). |

### Tab 4: Smart Routing, Upstream Proxy & Zero Trust
| `ArenaProfile` Field | Generated CLI Flag(s) | Notes |
| :--- | :--- | :--- |
| `exitLocSpec` / `exitLocSecs` | `--exit-loc <spec> --exit-loc-secs <15..3600>` | Allows (`DE,NL`) or denies (`!IR,RU,BY`) exit countries and rotates automatically on mismatch. |
| `domesticIrDirect` + `routeDirect` | `--route-direct <csv>` | Bypasses the tunnel for `.ir`, domestic services, CIDR ranges, or ports. |
| `blockAdsAndTrackers` + `routeBlock` | `--route-block <csv>` | Drops ad/tracker domains and SMTP port 25 inside Aether's SOCKS router. |
| `routeSniff` / `routeSniffMs` | `--no-route-sniff`, `--route-sniff-ms <50..2000>` | SNI / HTTP-Host sniffing that makes routing rules work behind `tun0`. Only the *non-default* window is forwarded, so the core default (`400 ms`) and the JNI HD-boost window (`120 ms`) are never overwritten by an untouched profile. |
| `autoReprovision` | `--no-reprovision` | Keeps a Cloudflare-refused WARP identity instead of registering a fresh one (`AETHER_REPROVISION=0`). |
| `upstreamProxy` | `--upstream <scheme://[user:pass@]host:port>` | Dials Aether through an upstream `socks5://` or `http://` proxy. |
| `apiHost` / `apiSni` / `apiAddress` | `--api-host`, `--api-sni`, `--api-address` | Overrides Cloudflare WARP enrollment API endpoint/SNI. |
| `ztEnabled` / `ztTeamName` / `ztAuthMode` / `ztGateway` | `--team <org>`, `--access-id`, `--access-secret`, `--access-token`, `--gateway` | Cloudflare Zero Trust / Cloudflare One Gateway enrollment. |

---

## 4. `hev-socks5-tunnel` YAML Generation & Mapped DNS

`AetherCommandBuilder.buildHevTunnelYaml(settings, targetSocksPort, udpOverTcp)` emits YAML consumed by `TProxyStartService`:
- Sets `tunnel.mtu` to `settings.tunMtu.coerceIn(1200, 1500)` (`1280` default — essential when encapsulating WireGuard/MASQUE/Tor/Geph5 inside mobile LTE/5G paths).
- Sets `socks5.port` to `tunTargetSocksPort` on `127.0.0.1` and `socks5.udp` to `'tcp'` or `'udp'` (`'udp'` across all Geph5 tiers, MASQUE, WireGuard, VLESS, and Shroudly; `'tcp'` for TCP-only Tor/Psiphon overlays).
- When `settings.fakeDnsEnabled == true` (default) or Geph5 is outer (`useMapDns = true`), enables `mapdns` in isolated **`RFC 2544` `198.19.0.0/16`** (`address: 198.18.0.2`, `port: 53`, `network: 198.19.0.0`, `netmask: 255.255.0.0`, `cache-size: 10000` — migrated from `100.64.0.0/10` in `BUG-2026-029` so post-disconnect cached sockets never collide with Iranian ISP WAN CGNAT subnets). Android apps resolve domains instantaneously against `198.18.0.2` without DNS leaks, and `hev-socks5-tunnel` translates mapped `198.19.x.x` flows back into `ATYP=0x03` domain hostnames over SOCKS5 so SNI/domain routing rules (`--route-direct`, `--route-block`) and Geph5 exit resolution work transparently.

---

## 5. `aether://` Share URI, Direct CLI Import & Smart Per-Profile Gateway Persistence

- **`aether://` Default Share URI (`AetherCommandBuilder.exportProfileUri`)**:
  - Exports profiles in standard readable URI format: `aether://<ip:port_or_auto>?protocol=<wg|masque|masque-h2|gool|...>&scan=<mode>&ip=<v4|v6|both>#<url_encoded_name>` (e.g. `aether://162.159.195.11:946?protocol=wg&scan=balanced&ip=v4#ty`).
  - Strips sensitive Zero Trust tokens (`ztAccessToken`, `ztClientSecret`) while preserving non-default anti-DPI, TLS/ECH, overlay, and routing parameters.
- **Unified Import (`AetherCommandBuilder.importProfileText`)**:
  - Accepts `aether://...` URIs (including HTML-escaped `&amp;` query separators and Android `aether://` deep-links), raw `aether` CLI commands (`parseCliCommand`, e.g. `aether --protocol wg --scan balanced --ip v4 --peer 162.159.195.11:946 --quick-reconnect`), and legacy `arena://profile/<base64>` / JSON payloads.
- **Smart Per-Profile Gateway Auto-Save & Rescan Fallback**:
  - When `lockPeerNoRescan == false` (default), `AetherCommandBuilder.build` seeds `<idDir>/aether-{wg,masque}-lastconn.toml` with `profile.customPeer` + `--quick-reconnect` + `--scan <scanMode>` instead of hard `--peer`, so `core/aether` fast-verifies the saved gateway first and automatically rescans when unreachable.
  - Once `ArenaVpnService` verifies a connected data-plane endpoint for the profile's protocol, `ArenaRepository.updateProfileGateway` writes the newly working `ip:port` back into `ArenaProfile.customPeer` and broadcasts `ArenaIpc.BROADCAST_STORE_UPDATED`.

---

## 6. Phase-13 Core Protocol & Anti-DPI Upgrades (`PR #30` — `LN-25`, `LN-26`, `LN-27`)

- **Post-Quantum Chrome 131+ `ClientHello` (`core/aether/src/tls.rs` — `LN-25`)**: `CHROME_GROUPS` is configured to `"X25519MLKEM768:X25519:P-256:P-384"`, emitting hybrid post-quantum `key_share` (`0x11ec` + `0x001d`) and matching Chrome's natural 3-packet `QUIC Initial` footprint.
- **QUIC Initial Reorder & Rootless `TTL=3` `Fake QUIC Initial` (`core/aether/src/quic.rs` — `LN-25`)**: `flush_initial` transmits datagram `#1` 1ms ahead of `#0` (when `>= 2` Initial datagrams exist), preceded on direct public unicast peers by two 1200-byte RFC 9000 §14.1 `Fake QUIC Initial` decoys at `IP_TTL = 3` / `IPV6_UNICAST_HOPS = 3` with immediate hop-limit restoration.
- **Anti-`QDPI` 256B Prefix Shaper & Safe 90s QUIC Port Migration (`core/aether/src/{noize.rs,quic.rs}` — `LN-26`)**: `shape_qdpi_prefix_from` bounds the MSB ratio of the first 256 bytes into `[12%, 28%]` across all `noize` and fake QUIC packets; `quic.rs` proactively migrates UDP source sockets every `90..105s` gated on `conn.available_dcids() >= 2` and reaps retired sockets/readers after `RETIRED_SOCKET_GC_DELAY = 5s` via `ReaderGuard`.
- **SOCKS5 Half-Open Dial Pacer & `multipathtcp=0` (`core/aether/src/socks.rs` — `LN-27`)**: Paces bursty app dials (`24 dials/s`) to protect CPE router NAT tables and enforces `GODEBUG=multipathtcp=0` on Go overlay helpers. Full Persian technical reference: `25-pr30-phase13-step1-step2-capabilities-and-handoff-fa.md` (historical/internal reference omitted from public package).
