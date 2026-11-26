# DNS and TUN Traffic Path Map (Aether / Shroudly / VLESS-WS)

**Status:** source-derived investigation (2026-11-04), updated for the VLESS remediation in PR #21 (2026-11-07). The original review on `7764f2d` made no code change and recorded no device capture or reproduction. The update makes VLESS `tunMtu` / `fakeDnsEnabled` / `tunnelDns` effective and removes the reverse-bridge QUIC override; **the Instagram quality hypothesis still has no device validation.**

**Why this document exists.** A report of Instagram video quality dropping under Arena could not be attributed to a single engine, which moved suspicion to the shared TUN / DNS / HEV layer. This map records what the code actually does on that shared path, so that the next step is a measurement instead of another setting.

---

## 1. Scope and method

- Read-only review of `ArenaVpnService.kt`, `AetherCommandBuilder.kt`, `ShroudlyEngineSession.kt`, `ShroudlyDnsStack.kt`, `VlessWsEngineSession.kt`, `VlessWsProtocol.kt`, `GephRelaySession.kt`, `rust/arena-jni/src/lib.rs`, and `core/aether/src/{socks,sysprofile}.rs`.
- Upstream `hev-socks5-tunnel` behaviour was verified against `heiher/hev-socks5-tunnel` `src/hev-mapped-dns.c` (not against a local copy of the source, which is not vendored here).
- Nothing was executed on a device. Line numbers are approximate anchors; function names are the stable reference.

---

## 2. Shared data path

All three engines converge on the same Android objects:

```
app socket
   │  (no per-app exclusion by default: SplitTunnelMode.ALL_APPS)
   ▼
tun0  (VpnService.Builder, 198.18.0.1/24, route 0.0.0.0/0, optional fc00::1)
   │  DNS server handed to Android: 198.18.0.2  (see §4.2)
   ▼
libhev-socks5-tunnel.so   (lwIP user-space stack, same binary for all engines)
   │  SOCKS5 127.0.0.1:<enginePort>, optional SOCKS auth
   ▼
engine SOCKS server:  aether-core │ shroudly-core │ VlessWsEngineSession
   ▼
exit node
```

The TUN is established by three separate builders but with the same shape:

| Builder | Used by | MTU | DNS server | `udp:` in HEV YAML |
| :--- | :--- | :--- | :--- | :--- |
| `ensureTunAndHevConfigured` | Aether, Geph5 | `plan.effectiveTunMtu` | conditional (§4.2) | `udp` or `tcp` for TCP-only overlays |
| `ensureTunAndHevForLocalSocks` | Shroudly Direct | `8500` | always `198.18.0.2` | `udp` |
| `ensureTunAndHevForVless` | VLESS topologies | user `tunMtu`, capped at `1380` direct / `1280` chained | mapped or configured `tunnelDns` (§4.2) | `udp` |

Shared policy in all three: `addRoute("0.0.0.0", 0)`, `setMetered(false)` on Android Q+, optional IPv6 (`fc00::1`, `::/0`), Split Tunnel applied, and Arena's own UID is always kept **outside** `tun0` (`applySplitTunnelToBuilder`), so Arena's own sockets always use the physical network.

---

## 3. `hev-socks5-tunnel` `mapdns` semantics (verified upstream)

This matters more than any other DNS detail, because all three engines enable `mapdns` by default.

From `src/hev-mapped-dns.c`:

1. A DNS query sent to the mapped address (`198.18.0.2:53`) is **answered locally** with a synthetic `A` record whose address is `network | index` and whose TTL is `1`.
2. **Only `A` (type 1, class 1) questions are answered.** `AAAA` queries receive a response with no answer records.
3. **No upstream resolver is contacted.** The tunnel never performs a real lookup for these names.
4. When a later flow targets the mapped address, the tunnel substitutes the **domain name** and sends an `ATYP=0x03` SOCKS5 request.

Consequence: with `mapdns` enabled, the device does **no real DNS resolution** for mapped names. CDN selection is decided entirely by the resolver that the engine (or its exit) uses — not by the phone's ISP resolver, and not by the "Tunnel DNS" field unless that field reaches that resolver.

---

## 4. DNS: who actually resolves

### 4.1 Resolution vantage per engine

| Engine | Resolver identity | Where it runs | Vantage used for CDN selection |
| :--- | :--- | :--- | :--- |
| **Aether** | `AETHER_DNS`, set from `--dns <settings.tunnelDns>` (default `1.1.1.1,1.0.0.1`) | `core/aether/src/socks.rs` `resolve()` / `dns_resolve()` sends the query through the netstack, i.e. **inside the tunnel** | Exit node |
| **Shroudly** | `MultiRaceDohForwarder` on `127.0.0.1:<random>`; shroudly-core resolves through it (`--doh --doh-port`) | 12 of the 14 default DoH routes dial **directly from the phone**; 2 are SNI-split through `shroudly-core` | Mostly the **phone's ISP**, not the exit (§OBS-04) |
| **VLESS-WS** | Whatever the VLESS server uses | `VlessWire.encodeRequestHeader` sends `ATYP_DOMAIN`; the server resolves | VLESS server |

Notes:

- `ShroudlyCustomDnsClient` (Custom DoH / DoT) dials through the Shroudly SOCKS port, so a *custom* DoH resolver does use the exit vantage; the `tcp` kind dials direct, and `udp` is a direct UDP query.
- VLESS local `resolveCleanDomainIp()` is used only for the **endpoint/clean-IP** path and for configured direct-bypass hosts, not for proxied destinations.

### 4.2 TUN DNS server selection

```kotlin
// ArenaVpnService.ensureTunAndHevConfigured
val useMapDns = settings.fakeDnsEnabled || plan.exitIsTcpOnlyOverlay || isGephOuter
if (useMapDns) builder.addDnsServer("198.18.0.2")
else settings.tunnelDns.split(',', ' ').forEach { builder.addDnsServer(it) }
```

- **Aether/Geph5:** mapped DNS unless `fakeDnsEnabled=false` and neither a TCP-only overlay nor a Geph outer hop is active. With `fakeDnsEnabled=false`, Android queries the real servers in `tunnelDns`; those packets then travel through `tun0` → HEV → engine (still no leak to the ISP).
- **Shroudly:** unconditional `198.18.0.2`.
- **VLESS:** `198.18.0.2` while `fakeDnsEnabled=true`; otherwise the parsed `tunnelDns` list, with `1.1.1.1,1.0.0.1` as the empty-value fallback. The generated HEV YAML contains `mapdns` only in the mapped case.

The value is part of the TUN signature, so changing `fakeDnsEnabled` or `tunnelDns` rebuilds `tun0` on the next connect for Aether and VLESS. Shroudly remains always mapped and therefore has no DNS signature input.

### 4.3 Reach of DNS-related settings

| Setting (UI) | Aether | Shroudly | VLESS-WS |
| :--- | :---: | :---: | :---: |
| `Tunnel DNS (--dns)` | ✅ `--dns` + non-mapped TUN DNS | ❌ | ✅ non-mapped TUN DNS |
| `Mapped DNS (FakeDNS 198.18.0.2)` | ✅ | ❌ (always mapped) | ✅ conditional HEV `mapdns` |
| `shroudlyDnsMode` / Custom DoH / DoT | ❌ | ✅ | ❌ |
| `shroudlyDnsStrict` | ❌ | ✅ | ❌ |

---

## 5. MTU

| Engine | Value | Notes |
| :--- | :--- | :--- |
| Aether | `computeEffectiveTunMtu`: `tunMtu` (default `1280`) clamped to `>= 1120` (`>= 1280` with IPv6), at most `9000`; with HD boost also capped by protocol | Caps: `GOOL/GOOL_CLASSIC/MASQUE_IN_MASQUE` `1160` (`1280` with IPv6), `MASQUE_H3/WIREGUARD` `1280`, `GEPH_ONLY` `1360`, `MASQUE_H2/TOR_ONLY/PSIPHON_ONLY` `1400` |
| Shroudly Direct | `8500` | Hard-coded in `ensureTunAndHevForLocalSocks` |
| VLESS-WS | `computeVlessTunMtu(settings, chainedWithAether)` | Honors user `tunMtu`; clamped to `1120` minimum (`1280` with IPv6), with route ceilings `1380` direct and `1280` via Aether |

With the default `tunMtu = 1280`, HD boost leaves MTU unchanged for most protocols and only caps values the user raised above the protocol ceiling. The one exception is `GOOL` / `GOOL_CLASSIC` / `MASQUE_IN_MASQUE` without IPv6 TUN, where the cap is `1160` and the boost therefore *lowers* the default `1280` to `1160`.

HEV `misc.tcp-buffer-size` is `262144` for Aether and VLESS; the Shroudly YAML leaves it unset (the upstream sample uses `65536`).

---

## 6. QUIC / UDP 443 policy

| Engine | Behaviour | Switch |
| :--- | :--- | :--- |
| Aether | Drops all UDP `:443` in the SOCKS UDP relay | Only when the HD boost is on: JNI maps `--arena-hd-stream` to `AETHER_BLOCK_QUIC_UDP=1` at core start |
| Shroudly | `--drop-quic` (default) or `--smart-quic` | `shroudlyDropQuic` / `shroudlySmartQuic` |
| VLESS-WS | Drops UDP `:443` and `:80` in the SOCKS UDP relay when enabled | `dropQuicOnWs` (default `true`); service paths, including the reverse bridge, pass `shroudlyDropQuic` |
| Geph5 | Drops UDP `:443` for tunnel targets | Always |
| Tor/Psiphon overlays | No UDP at all (`udp: 'tcp'` in HEV) | Topology |

---

## 7. What "HD Video & Streaming Boost" actually changes

| Effect | Aether | Shroudly | VLESS-WS |
| :--- | :---: | :---: | :---: |
| `--arena-hd-stream` → `AETHER_BLOCK_QUIC_UDP=1`, `AETHER_ROUTE_SNIFF_MS=120`, larger netstack TCP/UDP buffers | ✅ | ❌ | ❌ |
| TUN MTU cap (§5) | ✅ | ❌ | ❌ |
| `setUnderlyingNetworks(null)` on a metered link | ✅ | ✅ | ✅ |

The setting is read at connect time (`currentOptimizeStreaming` is refreshed in four connect paths), so a toggle of a live session does nothing until reconnect — and on Shroudly/VLESS the only behavioural difference after reconnect is the underlying-network call.

---

## 8. Metered reporting and underlying networks

`syncUnderlyingPhysicalNetwork()`:

```kotlin
val underlying = when {
    primary == null -> null
    currentOptimizeStreaming && !isPrimaryUnmetered -> null
    else -> arrayOf(primary)
}
```

- Every engine sets `setMetered(false)` on `tun0` (API 29+), i.e. apps see an unmetered network.
- With boost **on** and a metered physical link, `setUnderlyingNetworks(null)` makes Android treat the VPN as having no declared underlying transport.
- Both change what Android reports to apps (`isActiveNetworkMetered`, transport capabilities), which is exactly the surface an app like Instagram consults when choosing initial video quality.

---

## 9. Observations

Confidence is about the **code claim**, not about the quality bug.

| ID | Observation | Confidence | Status |
| :--- | :--- | :--- | :--- |
| `OBS-01` | With `mapdns` on (the default), none of the three engines resolves mapped names on the device; resolution happens at/behind the exit. | **High** (upstream `hev-mapped-dns.c` + all three YAML builders) | Design fact |
| `OBS-02` | Originally, `Tunnel DNS (--dns)` reached Aether only. The PR #21 update connects it to non-mapped VLESS TUN DNS; Shroudly still ignores it. | **High** | VLESS gap fixed; Shroudly design unchanged |
| `OBS-03` | HD boost changes QUIC blocking, MTU and netstack buffers for **Aether only**; on Shroudly/VLESS it only changes the underlying-network call. | **High** | Design fact / UX gap |
| `OBS-04` | Shroudly's default DoH races mostly dial **directly from the phone**, so answers can be selected for the phone's ISP while the media path exits elsewhere; the A-record reordering then re-sorts them by direct `TCP:443` RTT from the phone. | **Medium-High** (`ShroudlyDnsStack.kt` `defaultRoutes()` / `queryDirectHttps()` / `ShroudlyCleanIpRanker`) | Hypothesis with a clean test (§10 T4) |
| `OBS-05` | QUIC is blocked in every engine (different switches, all default on). All video therefore runs over TCP through the tunnel. | **High** as a fact | Cause unproven; forcing TCP is not a bandwidth cap by itself |
| `OBS-06` | All engines report the VPN as unmetered, and HD boost additionally drops the declared underlying network on metered links. | **High** as a fact | Cause unproven; needs on-device `dumpsys` |
| `OBS-07` | Shroudly runs `tun0` at MTU `8500` while Aether/VLESS run `1280`–`1380`. | **High** as a fact | No evidence of effect; the largest divergence in the shared stack |
| `OBS-08` | The AdBlock matcher allow-lists `instagram.com` but not `cdninstagram.com` / `fbcdn.net`; a third-party list could match media CDN hosts. Default is off. | **Medium** | Testable (§10 T6) |
| `OBS-09` | `mapdns` answers only `A`; `AAAA` gets an empty answer, and `TTL` is `1`. | **High** (upstream source) | Not obviously harmful; relevant for IPv6-capable paths |
| `OBS-10` | The Shroudly→VLESS reverse bridge originally hard-coded `dropQuicOnWs = true`. It now receives `settings.shroudlyDropQuic` like the other service paths. | **High** | Fixed in PR #21; unrelated to the unproven quality hypothesis |

No observation above is evidence that Arena causes the reported drop.

---

## 10. Device test plan

The single missing baseline: **the same Instagram video, same network, with Arena fully stopped.** That measurement has not been recorded yet. Do it first; everything else is only meaningful against it.

Practical rules for all runs:

- Same account, same video/reel, same network, same server/exit.
- Force-stop Instagram between runs so it re-evaluates the network instead of reusing a cached quality decision.
- Record three numbers per run: time to first frame, steady-state visible resolution after 30–60 s, and whether quality recovers.
- Repeat each configuration 3 times; Instagram ABR is noisy.

| ID | Comparison | Method | Interpretation |
| :--- | :--- | :--- | :--- |
| **T0** | Arena fully off vs Arena on (one engine) | Stop the service, confirm `tun0` gone (`adb shell ip link`), play | If quality is equally low with Arena off, the cause is not Arena's tunnel |
| **T1** | Aether vs Shroudly vs VLESS, same exit | Three runs, same video | Isolates shared vs engine-specific behaviour |
| **T2** | HD boost on vs off, **Aether**, full reconnect | Toggle, disconnect, reconnect | On Shroudly/VLESS this only changes the underlying-network call (OBS-03) |
| **T3** | `fakeDnsEnabled` on vs off, **Aether and VLESS** | Toggle, reconnect; TUN DNS becomes the real `tunnelDns` list and VLESS omits HEV `mapdns` | Separates mapped-DNS behaviour from real-resolver behaviour |
| **T4** | Shroudly default Multi-Race DoH vs **Custom DoH, strict** | Custom DoH is dialled through the Shroudly SOCKS port, i.e. exit vantage | If strict custom DoH improves quality, OBS-04 (vantage mismatch) is relevant |
| **T5** | Shroudly `dropQuic=false` vs default | Disable Drop QUIC (`--smart-quic` path) | Tests whether forcing TCP costs throughput on this exit |
| **T6** | AdBlock off vs on | Only if AdBlock is enabled | Rules out OBS-08 |
| **T7** | Capture while connected | See commands below | Provides the missing evidence for OBS-06 |

Capture commands:

```bash
adb logcat -c && adb logcat -s ArenaCore:V          # Aether/VLESS native logs
adb shell dumpsys connectivity | grep -iE 'VPN|tun0|Metered'
adb shell settings get global private_dns_mode
adb shell ip link show tun0                          # MTU and state
```

Shroudly's own log is surfaced through the in-app core log buffer (`ShroudlyLogBuffer`), not through `ArenaCore`.

For every test, write down which of the following changed: resolution, time-to-first-frame, or only the subjective "looks soft". These are different failure modes and lead to different fixes.

---

## 11. What this map does **not** establish

- It does not show that Arena lowers Instagram quality.
- It does not rank the observations by likelihood of causing the report.
- It contains no packet capture, no throughput or ABR measurement, and no per-engine device comparison.
- It does not cover Instagram's own client-side settings (Data Saver / media quality), which must be checked on the device before any code change is considered.

---

## 12. Code references

| Area | Location |
| :--- | :--- |
| TUN + HEV for Aether/Geph5 | `ArenaVpnService.ensureTunAndHevConfigured` |
| TUN + HEV for Shroudly | `ArenaVpnService.ensureTunAndHevForLocalSocks` (MTU `8500`) |
| TUN + HEV for VLESS | `ArenaVpnService.ensureTunAndHevForVless`, `AetherCommandBuilder.computeVlessTunMtu` |
| Split tunnel + self exclusion | `ArenaVpnService.applySplitTunnelToBuilder` |
| Metered / underlying network | `ArenaVpnService.syncUnderlyingPhysicalNetwork` |
| Aether MTU + `--arena-hd-stream` | `AetherCommandBuilder.computeEffectiveTunMtu`, `AetherCommandBuilder.build` |
| Aether `--dns` | `AetherCommandBuilder.build` (`settings.tunnelDns`) |
| Aether HEV YAML (`mapdns`) | `AetherCommandBuilder.buildHevSocks5TunnelYaml` |
| HD boost → runtime env | `rust/arena-jni/src/lib.rs` `sync_aether_runtime_env_locked` |
| Aether resolver | `core/aether/src/socks.rs` `resolver_addresses`, `dns_resolve` |
| Aether QUIC block | `core/aether/src/socks.rs` (UDP relay, `AETHER_BLOCK_QUIC_UDP`) |
| Aether buffers | `core/aether/src/sysprofile.rs` |
| Shroudly TUN YAML + DNS args | `ShroudlyEngineSession.buildHevYamlForShroudly`, `ShroudlyEngineSession.start` |
| Shroudly Multi-Race DoH | `ShroudlyDnsStack.MultiRaceDohForwarder` |
| Shroudly A-record ranking | `ShroudlyDnsStack.ShroudlyCleanIpRanker` |
| Shroudly Custom DoH | `ShroudlyDnsStack.ShroudlyCustomDnsClient` |
| VLESS SOCKS UDP relay + QUIC drop | `VlessWsEngineSession` (`dropQuicOnWs`, port 443/80) |
| VLESS domain forwarding | `VlessWsProtocol.VlessWire.encodeRequestHeader` (`ATYP_DOMAIN`) |
| Geph5 QUIC drop | `GephRelaySession` (UDP relay, port 443) |
| Settings defaults | `ArenaModels.GlobalSettings` |
| UI controls | `GlobalNetworkScreen` → TUN / Ports / DNS page |
