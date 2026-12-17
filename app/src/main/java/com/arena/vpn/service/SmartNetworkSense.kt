package com.arena.vpn.service

import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.*
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Smart Network Sense v2 Pro (`SNS-01..05` — `docs/22` Part 1):
 *
 * Sub-480ms parallel physical-wire sensor (SNI-less TLS 1.3 `ClientHello -> ServerHello` wire
 * verification + RFC 9000 GREASE QUIC 1200B PMTU probe + Android 11–15 randomized mobile hotspot
 * fingerprinting) + 10-minute per-`networkHash` cache + non-conflicting policy resolver across
 * `Shroudly`, `VLESS/JVLESS`, `Aether`, `Geph5`, and `TUN`.
 */
object SmartNetworkSense {

    const val PROBE_BUDGET_MS: Long = 480L
    private const val SOCKET_TIMEOUT_MS: Int = 430
    private const val GATEWAY_TIMEOUT_MS: Int = 160
    const val SENSE_CACHE_TTL_MS: Long = 10L * 60_000L
    const val QUIC_PROBE_SIZE_BYTES: Int = 1200

    // BUG-2026-263 (field log 2026-12-12): `1.1.1.1`/`8.8.8.8` are the most
    // DPI-interfered anycast addresses on some links — with only them probed, a
    // perfectly live network whose resolver anycast is intercepted reads
    // `OFFLINE` (false "network crash" verdict while the gateway answers in
    // 2ms). speed.cloudflare.com / Fastly / Quad9 anycast stay reachable where
    // the resolver IPs are intercepted, so `OFFLINE` now means "no route to ANY
    // well-known anycast". All targets race in parallel inside the same budget.
    private val IPV4_TLS_TARGETS = listOf(
        "1.1.1.1" to 443,
        "8.8.8.8" to 443,
        "104.16.132.229" to 443,
        "151.101.1.69" to 443,
        "9.9.9.9" to 443,
    )
    internal val IPV6_TLS_TARGETS = listOf(
        "2606:4700:4700::1111" to 443,
        "2001:4860:4860::8888" to 443,
        "2606:4700:4700::1001" to 443,
        "2620:fe::fe" to 443,
        "2620:fe::9" to 443,
    )
    // Resolver-only QUIC probes can misclassify a filtered resolver path. Include an
    // independent provider and IPv6 in the same race; every target has its own timeout.
    internal val QUIC_UDP_TARGETS = listOf(
        "1.1.1.1" to 443,
        "8.8.8.8" to 443,
        "104.16.132.229" to 443,
        "9.9.9.9" to 443,
        "2606:4700:4700::1111" to 443,
        "2001:4860:4860::8888" to 443,
        "2620:fe::fe" to 443,
    )

    private val COMMON_CPE_SUBNET_OCTETS = setOf(
        0, 1, 2, 3, 8, 10, 11, 16, 18, 31, 50, 88, 100, 178
    )

    private val rng = SecureRandom()

    private val probeExecutor = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "arena-smart-sense").apply { isDaemon = true }
    }

    data class EffectiveSenseConfig(
        val effectiveSettings: GlobalSettings,
        val aetherIpStack: IpStackMode,
        val wifiModemGuardEffective: Boolean,
        val preferTcpCarriers: Boolean,
        val sense: NetworkSenseSnapshot?,
        // UI must not offer writes to raw values that this resolver (or blanket Drop) ignores.
        val smartQuicManaged: Boolean,
        val udpDesyncGuarded: Boolean
    )

    /**
     * `LinkProperties` is advisory, not proof of IPv6 egress. Always test IPv6 so a transient or
     * stale route snapshot cannot suppress the wire measurement that determines reachability.
     */
    internal fun shouldProbeIpv6(
        @Suppress("UNUSED_PARAMETER") hasIpv6RouteHint: Boolean
    ): Boolean = true

    fun isSenseFresh(
        sense: NetworkSenseSnapshot?,
        nowMs: Long = System.currentTimeMillis(),
        ttlMs: Long = SENSE_CACHE_TTL_MS
    ): Boolean {
        if (sense == null || sense.sensedAtEpochMs <= 0L || sense.ipVerdict == SenseIpVerdict.OFFLINE) return false
        val age = nowMs - sense.sensedAtEpochMs
        return age in 0L..ttlMs
    }

    /**
     * Resolves a fresh (< 10 min) cached [NetworkSenseSnapshot] for [identity], or runs a
     * bounded (`<= 480ms`) parallel physical-wire probe and persists it into `NetworkCacheStore`.
     */
    fun resolveOrProbe(
        filesDir: File,
        identity: NetworkCacheStore.PhysicalNetworkIdentity,
        forceRefresh: Boolean = false,
        protectTcp: ((Socket) -> Unit)? = null,
        protectUdp: ((DatagramSocket) -> Unit)? = null,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkSenseSnapshot {
        if (!forceRefresh && NetworkCacheStore.isKnownNetworkHash(identity.networkHash)) {
            val cached = NetworkCacheStore.slotFor(filesDir, identity)?.lastSense
            if (isSenseFresh(cached, nowMs)) {
                return cached!!
            }
        }
        val measured = probeWire(
            identity = identity,
            protectTcp = protectTcp,
            protectUdp = protectUdp,
            nowMs = nowMs
        )
        // OFFLINE means "the probes did not respond" - a transient condition (VPN teardown
        // window, radio re-validation, 480ms budget on a slow cell) and not a property of the
        // network. Persisting it made one bad probe window authoritative for the whole
        // SENSE_CACHE_TTL_MS: every connect within the next 10 minutes served the cached
        // OFFLINE snapshot without re-probing, so the app kept reporting "network probes did
        // not respond" while the link was fine. Healthy verdicts still overwrite each other.
        if (NetworkCacheStore.isKnownNetworkHash(identity.networkHash) &&
            measured.ipVerdict != SenseIpVerdict.OFFLINE
        ) {
            NetworkCacheStore.recordSense(filesDir, identity, measured, nowMs)
        }
        return measured
    }

    /**
     * Executes `SNS-01..05` in parallel on the underlying physical wire within `<= 480ms`.
     */
    fun probeWire(
        identity: NetworkCacheStore.PhysicalNetworkIdentity,
        protectTcp: ((Socket) -> Unit)? = null,
        protectUdp: ((DatagramSocket) -> Unit)? = null,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkSenseSnapshot {
        val startedNs = System.nanoTime()

        val v4Future = CompletableFuture.supplyAsync(
            { raceTlsWireTargets(IPV4_TLS_TARGETS, SOCKET_TIMEOUT_MS, protectTcp) },
            probeExecutor
        )
        // LinkProperties is only a hint: Android can temporarily omit or stale a route/address
        // during handover. Always measure the IPv6 wire independently; a route hint must never
        // suppress the probe that decides whether IPv6 is actually reachable.
        val v6Future = if (shouldProbeIpv6(identity.hasIpv6Route)) {
            CompletableFuture.supplyAsync(
                { raceTlsWireTargets(IPV6_TLS_TARGETS, SOCKET_TIMEOUT_MS, protectTcp) },
                probeExecutor
            )
        } else {
            CompletableFuture.completedFuture(-1L)
        }
        val quicFuture = CompletableFuture.supplyAsync(
            { raceQuicVersionNegotiation(QUIC_UDP_TARGETS, SOCKET_TIMEOUT_MS, protectUdp) },
            probeExecutor
        )
        val gwFuture = if (identity.isWifi && identity.gatewayIpv4.isNotBlank()) {
            CompletableFuture.supplyAsync(
                { probeGatewayRtt(identity.gatewayIpv4, GATEWAY_TIMEOUT_MS, protectTcp) },
                probeExecutor
            )
        } else {
            CompletableFuture.completedFuture(0L)
        }

        runCatching {
            CompletableFuture.allOf(v4Future, v6Future, quicFuture, gwFuture)
                .get(PROBE_BUDGET_MS, TimeUnit.MILLISECONDS)
        }

        val v4Rtt = v4Future.getNow(-1L)
        val v6Rtt = v6Future.getNow(-1L)
        val quicRtt = quicFuture.getNow(-1L)
        val gwRtt = gwFuture.getNow(0L).coerceAtLeast(0L)
        val elapsedMs = ((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(1L)

        return evaluatePure(
            networkHash = identity.networkHash,
            networkLabel = identity.displayLabel,
            isWifi = identity.isWifi,
            isMeteredWifi = identity.isMeteredWifi,
            gatewayIpv4 = identity.gatewayIpv4,
            dnsServers = identity.dnsServers,
            physicalLinkMtu = identity.linkMtu,
            hasIpv6KernelRoute = identity.hasIpv6Route,
            ipv4RttMs = v4Rtt,
            ipv6RttMs = v6Rtt,
            quicRttMs = quicRtt,
            gatewayRttMs = gwRtt,
            elapsedMs = elapsedMs,
            nowMs = nowMs
        )
    }

    /**
     * Pure, deterministic `SNS-01..05` classifier (100% covered by local JVM unit tests).
     */
    fun evaluatePure(
        networkHash: String,
        networkLabel: String,
        isWifi: Boolean,
        isMeteredWifi: Boolean = false,
        gatewayIpv4: String = "",
        dnsServers: List<String> = emptyList(),
        physicalLinkMtu: Int = 0,
        hasIpv6KernelRoute: Boolean,
        ipv4RttMs: Long,
        ipv6RttMs: Long,
        quicRttMs: Long,
        gatewayRttMs: Long = 0L,
        elapsedMs: Long = 1L,
        nowMs: Long = 0L
    ): NetworkSenseSnapshot {
        val v4Ok = ipv4RttMs >= 0L
        val v6Ok = ipv6RttMs >= 0L
        val quicOk = quicRttMs >= 0L

        // SNS-01: Real IPv6 vs Phantom Router RA Blackhole + Latency-Aware Stack Priority
        val phantomV6 = hasIpv6KernelRoute && !v6Ok && v4Ok
        val ipVerdict = when {
            !v4Ok && !v6Ok -> SenseIpVerdict.OFFLINE
            v6Ok && !v4Ok -> SenseIpVerdict.IPV6_ONLY
            v6Ok && v4Ok -> {
                // Prefer IPv6 as primary only when IPv6 wire RTT is genuinely competitive with IPv4
                // (within +28ms on responsive links, or within +70ms when IPv4 itself is congested >= 160ms).
                // Avoids dragging a fast 75ms IPv4 link onto a 127ms+ IPv6 route while still keeping
                // `ipv6WireReachable = true` so Aether `AUTO` can scan dual-stack (`--dual`).
                val v6Competitive = ipv6RttMs <= ipv4RttMs + 28L ||
                    (ipv4RttMs >= 160L && ipv6RttMs <= ipv4RttMs + 70L)
                if (v6Competitive) SenseIpVerdict.DUAL_PREFER_V6 else SenseIpVerdict.DUAL_PREFER_V4
            }
            else -> SenseIpVerdict.IPV4_ONLY
        }

        // SNS-02: UDP:443 QUIC Open vs Blocked/Throttled
        val quicVerdict = if (quicOk) {
            SenseQuicVerdict.QUIC_OPEN
        } else {
            SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP
        }

        // SNS-04: Home/Office CPE Router vs Mobile Hotspot (including Android 11–15 randomized IpServer) / Cellular
        val hotspotLikely = isWifi && isLikelyHotspot(
            isMeteredWifi = isMeteredWifi,
            gatewayIpv4 = gatewayIpv4,
            dnsServers = dnsServers,
            ipv4RttMs = ipv4RttMs,
            gatewayRttMs = gatewayRttMs
        )
        val routerVerdict = if (isWifi && !hotspotLikely) {
            SenseRouterVerdict.CPE_GUARD_ON
        } else {
            SenseRouterVerdict.DIRECT_LINK
        }

        // SNS-03: Optimal TUN MTU (1280..1400) with cellular RIL 1500-inflation clamp
        val useV6Overhead = ipVerdict == SenseIpVerdict.DUAL_PREFER_V6 || ipVerdict == SenseIpVerdict.IPV6_ONLY
        val recMtu = computeRecommendedTunMtu(
            physicalLinkMtu = physicalLinkMtu,
            isWifi = isWifi,
            isHotspotLikely = hotspotLikely,
            ipv6Active = useV6Overhead
        )

        // SNS-05: Carrier UDP vs TCP Steering
        val carrierVerdict = when {
            !v4Ok && !v6Ok && !quicOk -> SenseCarrierVerdict.UNKNOWN
            !quicOk -> SenseCarrierVerdict.STEER_TCP
            else -> SenseCarrierVerdict.UDP_HEALTHY
        }

        return NetworkSenseSnapshot(
            networkHash = networkHash,
            networkLabel = networkLabel,
            isWifi = isWifi,
            isHotspotLikely = hotspotLikely,
            ipv4Reachable = v4Ok,
            ipv4RttMs = if (v4Ok) ipv4RttMs else 0L,
            ipv6KernelRoutePresent = hasIpv6KernelRoute,
            ipv6WireReachable = v6Ok,
            ipv6RttMs = if (v6Ok) ipv6RttMs else 0L,
            ipv6PhantomDetected = phantomV6,
            runtimeDowngradedIpv6 = false,
            quicUdp443Open = quicOk,
            quicRttMs = if (quicOk) quicRttMs else 0L,
            physicalLinkMtu = physicalLinkMtu,
            recommendedTunMtu = recMtu,
            gatewayRttMs = gatewayRttMs,
            gatewayIpv4 = gatewayIpv4,
            ipVerdict = ipVerdict,
            quicVerdict = quicVerdict,
            routerVerdict = routerVerdict,
            carrierVerdict = carrierVerdict,
            elapsedMs = elapsedMs,
            sensedAtEpochMs = nowMs
        )
    }

    /**
     * Detects mobile tethering / Wi-Fi hotspots on Android 9–15, HyperOS/MIUI, OneUI, iOS, and Windows:
     * 1. Explicit Android `NET_CAPABILITY_NOT_METERED == false` on Wi-Fi.
     * 2. Classic hotspot ranges (`192.168.43.*`, `192.168.42.*`, `192.168.49.*`, `172.20.10.*`, `192.168.137.*`).
     * 3. Android 11–15 `IpServer` randomized tethering subnet + host IP (`192.168.<0..255>.<2..253>` —
     *    home/office CPE routers use `.1` or `.254`, whereas Android `IpServer` randomizes the host octet).
     * 4. Non-standard `192.168.<octet3>.1` subnet paired with single-gateway DHCP DNS proxy and cellular-grade WAN RTT.
     */
    fun isLikelyHotspot(
        isMeteredWifi: Boolean,
        gatewayIpv4: String,
        dnsServers: List<String> = emptyList(),
        ipv4RttMs: Long = -1L,
        gatewayRttMs: Long = 0L
    ): Boolean {
        if (isMeteredWifi) return true
        val gw = gatewayIpv4.trim()
        if (gw.isEmpty()) return false
        if (gw.startsWith("192.168.43.") ||
            gw.startsWith("192.168.42.") ||
            gw.startsWith("192.168.49.") ||
            gw.startsWith("172.20.10.") ||
            gw.startsWith("192.168.137.")
        ) {
            return true
        }
        val parts = gw.split('.')
        if (parts.size == 4 && parts[0] == "192" && parts[1] == "168") {
            val octet3 = parts[2].toIntOrNull()
            val octet4 = parts[3].toIntOrNull()
            if (octet3 != null && octet4 != null) {
                // Android 11+ IpServer randomizes both the /24 subnet and the gateway host IP (never .1 or .254)
                if (octet4 in 2..253) {
                    return true
                }
                // Fallback for OEMs using .1 on a randomized /24 with dnsmasq bound solely to gateway IP
                val v4Dns = dnsServers.map { it.trim() }.filter { '.' in it }
                val dnsMatchesGatewayOnly = v4Dns.isNotEmpty() && v4Dns.all { it == gw }
                if (octet3 !in COMMON_CPE_SUBNET_OCTETS &&
                    dnsMatchesGatewayOnly &&
                    ipv4RttMs >= 80L &&
                    gatewayRttMs <= 14L
                ) {
                    return true
                }
            }
        }
        return false
    }

    fun computeRecommendedTunMtu(
        physicalLinkMtu: Int,
        isWifi: Boolean,
        isHotspotLikely: Boolean,
        ipv6Active: Boolean
    ): Int {
        // A phone connected to another phone's Wi-Fi hotspot sees a local 802.11 MTU of 1500
        // on wlan0, masking the hotspot's upstream cellular / 464XLAT / double-NAT MTU (often 1340-1400).
        // Always clamp hotspot links to 1280 so inner packets never fragment across double NAT.
        if (isHotspotLikely) {
            return 1280
        }
        // Many Android cellular RILs (e.g. Xiaomi/MediaTek/Qualcomm rmnet_data) report 1500 even
        // when upstream GTP-U / PGW / CLAT silently fragments >1420B outer packets.
        // On Wi-Fi behind a home/office CPE modem where Android LinkProperties reports `mtu = 0`
        // (no DHCP Option 26 WAN MTU), assume a 1460B PPPoE/DSL ceiling (`1360` TUN MTU) so inner
        // TLS/TCP segments never fragment across TCI/Mokhaberat PPPoE links.
        val baseLink = if (isWifi) {
            if (physicalLinkMtu in 1280..1500) physicalLinkMtu else 1460
        } else {
            if (physicalLinkMtu in 1280..1420) physicalLinkMtu else 1420
        }
        val overhead = if (isWifi) {
            if (ipv6Active) 120 else 100
        } else {
            if (ipv6Active) 100 else 80
        }
        val raw = (baseLink - overhead).coerceIn(1280, 1400)
        // Align to 20-byte clean step (1280, 1300, 1320, 1340, 1360, 1380, 1400)
        return ((raw / 20) * 20).coerceIn(1280, 1400)
    }

    /**
     * Resolves non-destructive runtime settings from [settings] + [sense], strictly honoring
     * every manual user pin (`AutoSenseToggleMode` / `GlobalIpFamilyPolicy`) without mutating disk!
     */
    fun applyTo(
        settings: GlobalSettings,
        sense: NetworkSenseSnapshot?,
        isWifi: Boolean
    ): EffectiveSenseConfig {
        val senseActive = settings.smartNetworkSenseEnabled && sense != null && sense.ipVerdict != SenseIpVerdict.OFFLINE

        // 1. Resolve IP family across Shroudly, VLESS, TUN, and Aether
        // Distinguish `DUAL_PREFER_V4` (live dual-stack wire where IPv4 RTT is lower — keep IPv6
        // Happy-Eyeballs fallback enabled!) from `IPV4_ONLY` (dead or phantom router RA IPv6 —
        // strictly amputate IPv6 so home ADSL/FTTH modems never hang on blackholed AAAA routes).
        val sensedAllowV6 = senseActive && (
            sense?.ipVerdict == SenseIpVerdict.DUAL_PREFER_V4 ||
                sense.ipVerdict == SenseIpVerdict.DUAL_PREFER_V6 ||
                sense.ipVerdict == SenseIpVerdict.IPV6_ONLY
            )
        val sensedPreferV6 = senseActive && (
            sense?.ipVerdict == SenseIpVerdict.DUAL_PREFER_V6 ||
                sense.ipVerdict == SenseIpVerdict.IPV6_ONLY
            )

        val baseAllowV6: Boolean? = when (settings.globalIpFamilyPolicy) {
            GlobalIpFamilyPolicy.IPV4_STRICT -> false
            GlobalIpFamilyPolicy.IPV6_PREFER, GlobalIpFamilyPolicy.DUAL_HAPPY_EYEBALLS -> true
            GlobalIpFamilyPolicy.AUTO_SENSE -> if (senseActive) sensedAllowV6 else null
        }

        val effShroudlyIpv4Only = when (settings.shroudlyIpv4Pin) {
            AutoSenseToggleMode.FORCE_ON -> true
            AutoSenseToggleMode.FORCE_OFF -> false
            AutoSenseToggleMode.AUTO -> baseAllowV6?.not() ?: settings.shroudlyIpv4Only
        }

        val effShroudlyPreferIpv6 = if (effShroudlyIpv4Only) {
            false
        } else {
            when (settings.globalIpFamilyPolicy) {
                GlobalIpFamilyPolicy.IPV4_STRICT, GlobalIpFamilyPolicy.DUAL_HAPPY_EYEBALLS -> false
                GlobalIpFamilyPolicy.IPV6_PREFER -> true
                GlobalIpFamilyPolicy.AUTO_SENSE ->
                    if (senseActive) sensedPreferV6 else settings.shroudlyPreferIpv6
            }
        }

        val effVlessPreferIpv6 = when (settings.vlessIpv6Pin) {
            AutoSenseToggleMode.FORCE_ON -> true
            AutoSenseToggleMode.FORCE_OFF -> false
            AutoSenseToggleMode.AUTO -> when (settings.globalIpFamilyPolicy) {
                GlobalIpFamilyPolicy.IPV4_STRICT, GlobalIpFamilyPolicy.DUAL_HAPPY_EYEBALLS -> false
                GlobalIpFamilyPolicy.IPV6_PREFER -> true
                GlobalIpFamilyPolicy.AUTO_SENSE ->
                    if (senseActive) sensedPreferV6 else settings.vlessPreferIpv6
            }
        }

        val effEnableIpv6Tun = when (settings.tunIpv6Pin) {
            AutoSenseToggleMode.FORCE_ON -> true
            AutoSenseToggleMode.FORCE_OFF -> false
            AutoSenseToggleMode.AUTO -> when (settings.globalIpFamilyPolicy) {
                GlobalIpFamilyPolicy.IPV4_STRICT -> false
                GlobalIpFamilyPolicy.IPV6_PREFER, GlobalIpFamilyPolicy.DUAL_HAPPY_EYEBALLS -> true
                GlobalIpFamilyPolicy.AUTO_SENSE ->
                    if (senseActive) (sense?.ipVerdict == SenseIpVerdict.IPV6_ONLY) else settings.enableIpv6Tun
            }
        }

        val aetherIpStack = when (settings.globalIpFamilyPolicy) {
            GlobalIpFamilyPolicy.IPV4_STRICT -> IpStackMode.IPV4
            // "Prefer IPv6" is a user decision, not a measurement: it means v6 whether
            // or not the sense layer found v6 reachable. The conditional that used to
            // sit here returned `IPV6` on both branches, so it read as an auto-sense
            // decision while actually being a constant. Stated plainly instead.
            GlobalIpFamilyPolicy.IPV6_PREFER -> IpStackMode.IPV6
            GlobalIpFamilyPolicy.DUAL_HAPPY_EYEBALLS -> IpStackMode.DUAL
            GlobalIpFamilyPolicy.AUTO_SENSE -> when {
                !senseActive -> IpStackMode.IPV4
                sense?.ipVerdict == SenseIpVerdict.IPV6_ONLY -> IpStackMode.IPV6
                sense.ipv6WireReachable && sense.ipv4Reachable -> {
                    // True 3-way Aether Auto-Sense:
                    // - Pure `-6` when IPv4 is severely degraded while IPv6 is clean/fast
                    // - `--dual` when both IPv4 and IPv6 wires are healthy so Aether probes both WARP pools
                    // - `-4` whenever IPv6 is absent or phantom
                    if (sense.ipv4RttMs >= 220L && sense.ipv6RttMs + 45L < sense.ipv4RttMs) {
                        IpStackMode.IPV6
                    } else {
                        IpStackMode.DUAL
                    }
                }
                else -> IpStackMode.IPV4
            }
        }

        // 2. Resolve QUIC / UDP:443 policy
        val (effDropQuic, effSmartQuic) = when (settings.quicSensePolicy) {
            AutoSenseToggleMode.FORCE_ON -> false to true
            AutoSenseToggleMode.FORCE_OFF -> true to false
            AutoSenseToggleMode.AUTO -> {
                if (senseActive) {
                    if (sense!!.quicVerdict == SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP) {
                        true to false
                    } else {
                        false to true
                    }
                } else {
                    settings.shroudlyDropQuic to settings.shroudlySmartQuic
                }
            }
        }

        // 3. Resolve Adaptive TUN MTU
        val effTunMtu = when (settings.mtuSensePolicy) {
            AutoSenseToggleMode.FORCE_OFF -> settings.tunMtu
            AutoSenseToggleMode.FORCE_ON, AutoSenseToggleMode.AUTO -> {
                if (senseActive) sense!!.recommendedTunMtu else settings.tunMtu
            }
        }

        // 4. Resolve Home/Office CPE Router Guard
        val effWifiGuard = when (settings.routerSafeSensePolicy) {
            AutoSenseToggleMode.FORCE_ON -> true
            AutoSenseToggleMode.FORCE_OFF -> false
            AutoSenseToggleMode.AUTO -> {
                if (senseActive) {
                    sense!!.routerVerdict == SenseRouterVerdict.CPE_GUARD_ON
                } else {
                    settings.wifiModemGuard && isWifi
                }
            }
        }

        // 5. Resolve Carrier TCP vs UDP Preference
        val preferTcpCarriers = when (settings.carrierSensePolicy) {
            AutoSenseToggleMode.FORCE_ON -> true
            AutoSenseToggleMode.FORCE_OFF -> false
            AutoSenseToggleMode.AUTO ->
                senseActive && sense!!.carrierVerdict == SenseCarrierVerdict.STEER_TCP
        }

        // This guard also applies without an active probe; expose the exact condition to the UI.
        val udpDesyncGuarded = effDropQuic && effWifiGuard && settings.quicSensePolicy == AutoSenseToggleMode.AUTO
        val effUdpDesync = if (udpDesyncGuarded) {
            false
        } else {
            settings.shroudlyUdpDesync
        }

        val resolvedSettings = settings.copy(
            shroudlyIpv4Only = effShroudlyIpv4Only,
            shroudlyPreferIpv6 = effShroudlyPreferIpv6,
            vlessPreferIpv6 = effVlessPreferIpv6,
            enableIpv6Tun = effEnableIpv6Tun,
            shroudlyDropQuic = effDropQuic,
            shroudlySmartQuic = effSmartQuic,
            shroudlyUdpDesync = effUdpDesync,
            tunMtu = effTunMtu,
            wifiModemGuard = effWifiGuard
        )

        return EffectiveSenseConfig(
            effectiveSettings = resolvedSettings,
            aetherIpStack = aetherIpStack,
            wifiModemGuardEffective = effWifiGuard,
            preferTcpCarriers = preferTcpCarriers,
            sense = sense,
            smartQuicManaged = effDropQuic || senseActive || settings.quicSensePolicy != AutoSenseToggleMode.AUTO,
            udpDesyncGuarded = udpDesyncGuarded
        )
    }

    /**
     * Resolves non-destructive runtime adjustments for an [ArenaProfile] based on [resolved]
     * without mutating the user's persisted profile on disk.
     */
    fun resolveProfile(
        prof: ArenaProfile,
        rawSettings: GlobalSettings,
        resolved: EffectiveSenseConfig
    ): ArenaProfile {
        val forceGlobalIpOnProfiles = rawSettings.globalIpFamilyPolicy != GlobalIpFamilyPolicy.AUTO_SENSE
        var nextProf = prof
        if (prof.ipStack == IpStackMode.AUTO || forceGlobalIpOnProfiles) {
            nextProf = nextProf.copy(ipStack = resolved.aetherIpStack)
        }
        if (resolved.preferTcpCarriers && rawSettings.carrierSensePolicy != AutoSenseToggleMode.FORCE_OFF) {
            nextProf = nextProf.copy(
                gephForceTcpBridges = true,
                masqueUseH2ForMultiHop = true,
                fragmentEnabled = if (!prof.lockPeerNoRescan) true else prof.fragmentEnabled
            )
        }
        if (resolved.wifiModemGuardEffective &&
            rawSettings.routerSafeSensePolicy != AutoSenseToggleMode.FORCE_OFF &&
            !prof.lockPeerNoRescan
        ) {
            if (nextProf.noizeProfile == NoizeProfile.AUTO) {
                nextProf = nextProf.copy(noizeProfile = NoizeProfile.LIGHT)
            }
            // CPE fix: don't upscale BALANCED→TURBO on home Wi-Fi (NAT overflow 2079)
            if (nextProf.scanMode == ScanMode.TURBO) {
                nextProf = nextProf.copy(scanMode = ScanMode.BALANCED)
            }
            // Reduce H2 keepalive pressure under bulk video (PING blocked → timeout)
            if (nextProf.wgKeepaliveSecs in 10..15) {
                nextProf = nextProf.copy(wgKeepaliveSecs = 25)
            }
            if (nextProf.fragmentEnabled && nextProf.fragmentSize == "8-16") {
                nextProf = nextProf.copy(fragmentSize = "14-28", fragmentDelay = "1-4")
            }
        }
        return nextProf
    }

    /**
     * Resolves an in-memory [PersistedStore] copy for `:vpn` session startup without touching disk.
     */
    fun applyToStore(
        store: PersistedStore,
        sense: NetworkSenseSnapshot?,
        isWifi: Boolean
    ): Pair<PersistedStore, EffectiveSenseConfig> {
        val resolved = applyTo(store.settings, sense, isWifi)
        val updatedProfiles = store.profiles.map { prof ->
            resolveProfile(prof, store.settings, resolved)
        }
        return store.copy(
            profiles = updatedProfiles,
            settings = resolved.effectiveSettings
        ) to resolved
    }

    /**
     * Builds a compact, SNI-less TLS 1.2/1.3 `ClientHello` record (~118 bytes) with zero domain
     * name extension so ISP middleboxes that spoof TCP `SYN-ACK` and blackhole TLS `ClientHello`
     * are accurately detected without leaking any hostname on the wire.
     */
    internal fun buildSniLessTlsClientHello(): ByteArray {
        val randomBytes = ByteArray(32).also { rng.nextBytes(it) }
        val keySharePub = ByteArray(32).also { rng.nextBytes(it) }

        val exts = ByteArrayOutputStream(56)
        // supported_versions (0x002b): [TLS 1.3 (0x0304), TLS 1.2 (0x0303)]
        exts.write(byteArrayOf(0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03))
        // supported_groups (0x000a): [x25519 (0x001d), secp256r1 (0x0017)]
        exts.write(byteArrayOf(0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17))
        // signature_algorithms (0x000d): [ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256]
        exts.write(byteArrayOf(0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04))
        // key_share (0x0033): 32-byte x25519 key share
        exts.write(byteArrayOf(0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20))
        exts.write(keySharePub)
        val extBytes = exts.toByteArray()

        val body = ByteArrayOutputStream(64 + extBytes.size)
        body.write(0x03)
        body.write(0x03)
        body.write(randomBytes)
        body.write(0x00) // empty legacy_session_id
        // 3 universal cipher suites: TLS_AES_128_GCM_SHA256,ECDHE_ECDSA_AES128_GCM,ECDHE_RSA_AES128_GCM
        body.write(
            byteArrayOf(
                0x00, 0x06,
                0x13, 0x01,
                0xc0.toByte(), 0x2b,
                0xc0.toByte(), 0x2f
            )
        )
        body.write(byteArrayOf(0x01, 0x00)) // null compression
        body.write((extBytes.size ushr 8) and 0xFF)
        body.write(extBytes.size and 0xFF)
        body.write(extBytes)
        val bodyBytes = body.toByteArray()

        val recordLen = 4 + bodyBytes.size
        val out = ByteArrayOutputStream(5 + recordLen)
        out.write(0x16) // TLS Handshake record
        out.write(0x03)
        out.write(0x01)
        out.write((recordLen ushr 8) and 0xFF)
        out.write(recordLen and 0xFF)
        out.write(0x01) // ClientHello
        out.write((bodyBytes.size ushr 16) and 0xFF)
        out.write((bodyBytes.size ushr 8) and 0xFF)
        out.write(bodyBytes.size and 0xFF)
        out.write(bodyBytes)
        return out.toByteArray()
    }

    internal fun isValidTlsServerHelloHeader(buf: ByteArray, len: Int): Boolean {
        if (len < 6) return false
        val contentType = buf[0].toInt() and 0xFF
        val major = buf[1].toInt() and 0xFF
        val hsType = buf[5].toInt() and 0xFF
        return contentType == 0x16 && major == 0x03 && hsType == 0x02
    }

    /**
     * Builds a 1200-byte RFC 9000 QUIC Long Header packet using a reserved GREASE version
     * (`0x1a2a3a4a`) and random 8-byte DCID/SCID with ZERO SNI or domain payload.
     */
    fun buildQuicGreaseProbePacket(dcidOut: ByteArray = ByteArray(8), scidOut: ByteArray = ByteArray(8)): ByteArray {
        require(dcidOut.size == 8 && scidOut.size == 8)
        rng.nextBytes(dcidOut)
        rng.nextBytes(scidOut)
        val pkt = ByteArray(QUIC_PROBE_SIZE_BYTES)
        pkt[0] = 0xC0.toByte()
        pkt[1] = 0x1a
        pkt[2] = 0x2a
        pkt[3] = 0x3a
        pkt[4] = 0x4a
        pkt[5] = 8
        System.arraycopy(dcidOut, 0, pkt, 6, 8)
        pkt[14] = 8
        System.arraycopy(scidOut, 0, pkt, 15, 8)
        return pkt
    }

    /**
     * Verifies an RFC 9000 QUIC Version Negotiation packet (`Long Header` + `Version == 0x00000000`
     * + server's DCID echoes our `scid` and at least one supported version is present).
     */
    fun isValidQuicVersionNegotiationReply(
        buf: ByteArray,
        len: Int,
        @Suppress("UNUSED_PARAMETER") sentDcid: ByteArray,
        sentScid: ByteArray
    ): Boolean {
        if (len < 7 || len > buf.size || sentScid.isEmpty() || sentScid.size > 20) return false
        val first = buf[0].toInt() and 0xFF
        if ((first and 0x80) == 0) return false
        val version = ((buf[1].toInt() and 0xFF) shl 24) or
            ((buf[2].toInt() and 0xFF) shl 16) or
            ((buf[3].toInt() and 0xFF) shl 8) or
            (buf[4].toInt() and 0xFF)
        if (version != 0) return false
        val rxDcidLen = buf[5].toInt() and 0xFF
        val scidOffset = 6 + rxDcidLen
        if (rxDcidLen > 20 || scidOffset >= len) return false
        val rxScidLen = buf[scidOffset].toInt() and 0xFF
        val versionsOffset = scidOffset + 1 + rxScidLen
        if (rxScidLen > 20 || versionsOffset >= len || (len - versionsOffset) % 4 != 0) return false
        if (rxDcidLen != sentScid.size) return false
        for (i in sentScid.indices) {
            if (buf[6 + i] != sentScid[i]) return false
        }
        var supported = false
        var at = versionsOffset
        while (at < len) {
            val value = ((buf[at].toInt() and 0xFF) shl 24) or
                ((buf[at + 1].toInt() and 0xFF) shl 16) or
                ((buf[at + 2].toInt() and 0xFF) shl 8) or (buf[at + 3].toInt() and 0xFF)
            if (value == 0x00000001 || value == 0x6b3343cf) supported = true
            at += 4
        }
        return supported
    }

    /**
     * Space-separated compact log format (< 28 chars per token so privacy token redactors never
     * mask the verdict fields).
     */
    fun formatCompactLogSummary(sense: NetworkSenseSnapshot): String {
        val v6 = when {
            sense.ipv6WireReachable -> "${sense.ipv6RttMs}ms"
            sense.ipv6PhantomDetected -> "phantom_ra"
            sense.runtimeDowngradedIpv6 -> "downgraded"
            else -> "off"
        }
        val quicPol = when {
            sense.quicVerdict == SenseQuicVerdict.QUIC_OPEN -> "OPEN"
            sense.carrierVerdict == SenseCarrierVerdict.UNKNOWN -> "UNKNOWN"
            else -> "STEER_TCP"
        }
        return "[SENSE] link=${if (sense.isWifi) (if (sense.isHotspotLikely) "hotspot" else "wifi_cpe") else "cell"} " +
            "v4=${if (sense.ipv4Reachable) "${sense.ipv4RttMs}ms" else "down"} v6=$v6 " +
            "quic=${if (sense.quicUdp443Open) "${sense.quicRttMs}ms" else if (sense.carrierVerdict == SenseCarrierVerdict.UNKNOWN) "unknown" else "blocked"} " +
            "ip=${if (sense.ipVerdict == SenseIpVerdict.OFFLINE) (if (sense.quicUdp443Open) "TLS_PROBES_FAILED" else "PROBES_FAILED") else sense.ipVerdict.name} quicPol=$quicPol recommended_mtu=${sense.recommendedTunMtu} " +
            "guard=${sense.routerVerdict == SenseRouterVerdict.CPE_GUARD_ON} (${sense.elapsedMs}ms)"
    }

    private fun raceTlsWireTargets(
        targets: List<Pair<String, Int>>,
        timeoutMs: Int,
        protectTcp: ((Socket) -> Unit)?
    ): Long {
        val futures = targets.map { (host, port) ->
            CompletableFuture.supplyAsync(
                { probeSingleTlsWire(host, port, timeoutMs, protectTcp) },
                probeExecutor
            )
        }
        return awaitWireRace(futures, timeoutMs)
    }

    /**
     * Performs a 1-RTT TCP connect + SNI-less TLS `ClientHello -> ServerHello` wire verification
     * within [timeoutMs]. Eliminates false-positive ISP transparent TCP `SYN-ACK` proxies!
     */
    private fun probeSingleTlsWire(
        host: String,
        port: Int,
        timeoutMs: Int,
        protectTcp: ((Socket) -> Unit)?
    ): Long {
        val socket = Socket()
        return try {
            protectTcp?.invoke(socket)
            socket.tcpNoDelay = true
            socket.soTimeout = timeoutMs
            val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
            val connectBudgetMs = (timeoutMs * 2 / 3).coerceAtLeast(180)
            socket.connect(InetSocketAddress(host, port), connectBudgetMs)

            val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
            if (remMs <= 0) return -1L
            socket.soTimeout = remMs
            val hello = buildSniLessTlsClientHello()
            val tTls0 = System.nanoTime()
            val out = socket.getOutputStream()
            out.write(hello)
            out.flush()

            val inp = socket.getInputStream()
            val hdr = ByteArray(6)
            var read = 0
            while (read < hdr.size) {
                val n = inp.read(hdr, read, hdr.size - read)
                if (n <= 0) return -1L
                read += n
            }
            val tlsRttMs = ((System.nanoTime() - tTls0) / 1_000_000L).coerceAtLeast(1L)
            if (isValidTlsServerHelloHeader(hdr, read)) tlsRttMs else -1L
        } catch (_: Throwable) {
            -1L
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun probeSingleTcpConnect(
        host: String,
        port: Int,
        timeoutMs: Int,
        protectTcp: ((Socket) -> Unit)?
    ): Long {
        val socket = Socket()
        return try {
            protectTcp?.invoke(socket)
            socket.tcpNoDelay = true
            val t0 = System.nanoTime()
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Throwable) {
            -1L
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun probeGatewayRtt(
        gatewayIp: String,
        timeoutMs: Int,
        protectTcp: ((Socket) -> Unit)?
    ): Long {
        val r53 = probeSingleTcpConnect(gatewayIp, 53, timeoutMs, protectTcp)
        if (r53 >= 0L) return r53
        val r80 = probeSingleTcpConnect(gatewayIp, 80, timeoutMs, protectTcp)
        return if (r80 >= 0L) r80 else 0L
    }

    private fun raceQuicVersionNegotiation(
        targets: List<Pair<String, Int>>,
        timeoutMs: Int,
        protectUdp: ((DatagramSocket) -> Unit)?
    ): Long {
        val futures = targets.map { (host, port) ->
            CompletableFuture.supplyAsync(
                { probeSingleQuicUdp(host, port, timeoutMs, protectUdp) },
                probeExecutor
            )
        }
        return awaitWireRace(futures, timeoutMs)
    }

    /**
     * Parallel targets share a single deadline. A slow first target must not steal the budget of
     * a later healthy one; select the fastest successful RTT that is available at that deadline.
     */
    internal fun awaitWireRace(futures: List<CompletableFuture<Long>>, timeoutMs: Int): Long {
        if (futures.isEmpty() || timeoutMs <= 0) return -1L
        val started = System.nanoTime()
        val budgetNs = TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
        val remaining = futures.toMutableList()
        while (remaining.isNotEmpty()) {
            val remainingNs = budgetNs - (System.nanoTime() - started)
            if (remainingNs <= 0L) break
            if (remaining.none { it.isDone }) {
                val signalled = runCatching {
                    CompletableFuture.anyOf(*remaining.toTypedArray()).get(remainingNs, TimeUnit.NANOSECONDS)
                }
                if (signalled.isFailure && remaining.none { it.isDone }) break
            }
            var best = -1L
            val iterator = remaining.iterator()
            while (iterator.hasNext()) {
                val future = iterator.next()
                if (future.isDone) {
                    iterator.remove()
                    val rtt = runCatching { future.getNow(-1L) }.getOrDefault(-1L)
                    if (rtt >= 0L && (best < 0L || rtt < best)) best = rtt
                }
            }
            if (best >= 0L) return best
        }
        return futures.filter { it.isDone }
            .map { runCatching { it.getNow(-1L) }.getOrDefault(-1L) }
            .filter { it >= 0L }.minOrNull() ?: -1L
    }

    private fun probeSingleQuicUdp(
        host: String,
        port: Int,
        timeoutMs: Int,
        protectUdp: ((DatagramSocket) -> Unit)?
    ): Long {
        val dest = InetSocketAddress(host, port)
        val sock = runCatching {
            // `DatagramSocket()` can be IPv4-only on JVM/OEM defaults. Bind an IPv6
            // wildcard explicitly for IPv6 targets without affecting IPv4 sockets.
            if (dest.address is java.net.Inet6Address) DatagramSocket(InetSocketAddress("::", 0))
            else DatagramSocket()
        }.getOrNull() ?: return -1L
        return try {
            protectUdp?.invoke(sock)
            sock.soTimeout = timeoutMs
            val dcid = ByteArray(8)
            val scid = ByteArray(8)
            val payload = buildQuicGreaseProbePacket(dcid, scid)
            val t0 = System.nanoTime()
            sock.send(DatagramPacket(payload, payload.size, dest))
            val rxBuf = ByteArray(256)
            val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
            val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
            while (true) {
                val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
                if (remainingMs <= 0) break
                sock.soTimeout = remainingMs
                sock.receive(rxPkt)
                if (rxPkt.address == dest.address && rxPkt.port == dest.port &&
                    isValidQuicVersionNegotiationReply(rxBuf, rxPkt.length, dcid, scid)) {
                    return ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                }
            }
            -1L
        } catch (_: Throwable) {
            -1L
        } finally {
            runCatching { sock.close() }
        }
    }
}
