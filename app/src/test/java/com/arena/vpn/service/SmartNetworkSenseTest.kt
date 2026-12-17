package com.arena.vpn.service

import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.diagnostics.ArenaDiagnostics
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.MultiRaceDohForwarder
import com.arena.vpn.vless.VlessCleanIpScanner
import com.arena.vpn.vless.VlessWsConfig
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SmartNetworkSenseTest {

    @Test
    fun `QUIC and UDP control availability matches runtime ownership including fallback and pins`() {
        val open = SmartNetworkSense.evaluatePure(
            networkHash = "control-ownership", networkLabel = "Wi-Fi", isWifi = true,
            gatewayIpv4 = "192.168.1.1", hasIpv6KernelRoute = false,
            ipv4RttMs = 30L, ipv6RttMs = -1L, quicRttMs = 40L
        )
        val snapshots = listOf(null, open, open.copy(
            quicVerdict = SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP
        ), open.copy(ipVerdict = SenseIpVerdict.OFFLINE))
        for (sense in snapshots) {
            for (enabled in listOf(false, true)) {
                for (policy in AutoSenseToggleMode.entries) {
                    for (guardPolicy in AutoSenseToggleMode.entries) {
                        for (wifi in listOf(false, true)) {
                            for (drop in listOf(false, true)) {
                                val base = GlobalSettings(
                                    smartNetworkSenseEnabled = enabled, quicSensePolicy = policy,
                                    routerSafeSensePolicy = guardPolicy, wifiModemGuard = true,
                                    shroudlyDropQuic = drop, shroudlySmartQuic = false,
                                    shroudlyUdpDesync = true
                                )
                                val resolved = SmartNetworkSense.applyTo(base, sense, wifi)
                                val sensed = enabled && sense != null && sense.ipVerdict != SenseIpVerdict.OFFLINE
                                val smartOwned = resolved.effectiveSettings.shroudlyDropQuic ||
                                    sensed || policy != AutoSenseToggleMode.AUTO
                                val udpOwned = policy == AutoSenseToggleMode.AUTO &&
                                    resolved.effectiveSettings.shroudlyDropQuic && resolved.wifiModemGuardEffective
                                val context = "sense=${sense?.ipVerdict}/${sense?.quicVerdict}, enabled=$enabled, " +
                                    "policy=$policy, guard=$guardPolicy, wifi=$wifi, drop=$drop"
                                assertEquals(context, smartOwned, resolved.smartQuicManaged)
                                assertEquals(context, udpOwned, resolved.udpDesyncGuarded)
                                assertEquals(context, !udpOwned, resolved.effectiveSettings.shroudlyUdpDesync)

                                // A disabled control really cannot affect the effective value; an
                                // editable one must apply both choices (not just agree by coincidence).
                                for (value in listOf(false, true)) {
                                    val changed = SmartNetworkSense.applyTo(base.copy(
                                        shroudlySmartQuic = value, shroudlyUdpDesync = value
                                    ), sense, wifi)
                                    if (!smartOwned) {
                                        assertEquals(context, value, changed.effectiveSettings.shroudlySmartQuic)
                                    } else if (!resolved.effectiveSettings.shroudlyDropQuic) {
                                        assertEquals(context, resolved.effectiveSettings.shroudlySmartQuic,
                                            changed.effectiveSettings.shroudlySmartQuic)
                                    }
                                    assertEquals(context, !udpOwned && value, changed.effectiveSettings.shroudlyUdpDesync)
                                }
                                assertFalse(base.shroudlySmartQuic)
                                assertTrue(base.shroudlyUdpDesync)
                            }
                        }
                    }
                }
            }
        }
    }

    @Test
    fun `modem guard releases UDP without overwriting stored choice and persists when sense is off`() {
        val base = GlobalSettings(
            smartNetworkSenseEnabled = false, quicSensePolicy = AutoSenseToggleMode.AUTO,
            shroudlyDropQuic = true, shroudlyUdpDesync = true,
            routerSafeSensePolicy = AutoSenseToggleMode.AUTO, wifiModemGuard = true
        )
        val wifi = SmartNetworkSense.applyTo(base, null, isWifi = true)
        assertTrue(wifi.udpDesyncGuarded)
        assertFalse(wifi.effectiveSettings.shroudlyUdpDesync)
        val cellular = SmartNetworkSense.applyTo(base, null, isWifi = false)
        assertFalse(cellular.udpDesyncGuarded)
        assertTrue(cellular.effectiveSettings.shroudlyUdpDesync)
        assertTrue(base.shroudlyUdpDesync)
    }

    @Test
    fun `failed probes do not claim device is definitely offline`() {
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "test", networkLabel = "Wi-Fi", isWifi = true,
            hasIpv6KernelRoute = false, ipv4RttMs = -1, ipv6RttMs = -1, quicRttMs = -1
        )
        assertEquals(SenseIpVerdict.OFFLINE, sense.ipVerdict)
        assertEquals(SenseCarrierVerdict.UNKNOWN, sense.carrierVerdict)
        assertTrue(sense.shortBadge(AppLanguage.ENGLISH).contains("Probes failed"))
        assertTrue(SmartNetworkSense.formatCompactLogSummary(sense).contains("ip=PROBES_FAILED"))
        assertTrue(SmartNetworkSense.formatCompactLogSummary(sense).contains("recommended_mtu="))
    }

    @Test
    fun `network probes diversify providers and preserve gateway and unknown QUIC verdict`() {
        assertTrue(SmartNetworkSense.IPV6_TLS_TARGETS.any { it.first.startsWith("2620:fe:") })
        assertTrue(SmartNetworkSense.QUIC_UDP_TARGETS.any { it.first == "9.9.9.9" })
        assertTrue(SmartNetworkSense.QUIC_UDP_TARGETS.any { it.first.contains(':') })
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "network", networkLabel = "Wi-Fi", isWifi = true,
            gatewayIpv4 = "192.168.1.1", hasIpv6KernelRoute = false,
            ipv4RttMs = -1, ipv6RttMs = -1, quicRttMs = -1
        )
        assertEquals("192.168.1.1", sense.gatewayIpv4)
        assertTrue(sense.shortBadge(AppLanguage.ENGLISH).contains("QUIC?"))
        assertTrue(sense.detailedSummary(AppLanguage.ENGLISH).contains("QUIC unknown"))
        assertTrue(SmartNetworkSense.formatCompactLogSummary(sense).contains("quicPol=UNKNOWN"))
        val quicOnly = sense.copy(quicUdp443Open = true, quicVerdict = SenseQuicVerdict.QUIC_OPEN)
        assertTrue(quicOnly.shortBadge(AppLanguage.ENGLISH).contains("TLS probes failed"))
        assertTrue(quicOnly.detailedSummary(AppLanguage.ENGLISH).contains("QUIC responded"))
        assertTrue(SmartNetworkSense.formatCompactLogSummary(quicOnly).contains("TLS_PROBES_FAILED"))
    }

    @Test
    fun `IPv6 wire probe is not suppressed when Android supplies no route hint`() {
        assertTrue(SmartNetworkSense.shouldProbeIpv6(hasIpv6RouteHint = false))
        assertTrue(SmartNetworkSense.shouldProbeIpv6(hasIpv6RouteHint = true))
    }

    @Test
    fun `classifier honors live IPv6 reachability without an Android route hint`() {
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = NetworkCacheStore.UNKNOWN_NETWORK_HASH,
            networkLabel = "Unknown Link",
            isWifi = false,
            hasIpv6KernelRoute = false,
            ipv4RttMs = 62L,
            ipv6RttMs = 70L,
            quicRttMs = -1L
        )

        assertFalse(sense.ipv6KernelRoutePresent)
        assertTrue(sense.ipv6WireReachable)
        assertFalse(sense.ipv6PhantomDetected)
        assertEquals(SenseIpVerdict.DUAL_PREFER_V6, sense.ipVerdict)
    }

    @Test
    fun `home wifi with phantom router IPv6 RA auto-enforces IPv4-only across engines`() {
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "abcd1234ef567890",
            networkLabel = "Wi-Fi • #abcd",
            isWifi = true,
            isMeteredWifi = false,
            gatewayIpv4 = "192.168.1.1",
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 34L,
            ipv6RttMs = -1L,
            quicRttMs = 42L,
            gatewayRttMs = 3L,
            elapsedMs = 410L,
            nowMs = 1_000_000L
        )

        assertTrue(sense.ipv6PhantomDetected)
        assertEquals(SenseIpVerdict.IPV4_ONLY, sense.ipVerdict)
        assertEquals(SenseQuicVerdict.QUIC_OPEN, sense.quicVerdict)
        assertEquals(SenseRouterVerdict.CPE_GUARD_ON, sense.routerVerdict)
        assertEquals(SenseCarrierVerdict.UDP_HEALTHY, sense.carrierVerdict)
        assertEquals(1400, sense.recommendedTunMtu)

        val resolved = SmartNetworkSense.applyTo(GlobalSettings(), sense, isWifi = true)
        assertTrue(resolved.effectiveSettings.shroudlyIpv4Only)
        assertFalse(resolved.effectiveSettings.vlessPreferIpv6)
        assertFalse(resolved.effectiveSettings.enableIpv6Tun)
        assertFalse(resolved.effectiveSettings.shroudlyDropQuic)
        assertTrue(resolved.wifiModemGuardEffective)
        assertEquals(1400, resolved.effectiveSettings.tunMtu)
        assertEquals(IpStackMode.IPV4, resolved.aetherIpStack)
    }

    @Test
    fun `cellular dual-stack with healthy IPv6 and blocked UDP443 enables IPv6 and steers TCP`() {
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "1122334455667788",
            networkLabel = "Mobile • MCI",
            isWifi = false,
            physicalLinkMtu = 1420,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 52L,
            ipv6RttMs = 48L,
            quicRttMs = -1L,
            elapsedMs = 430L,
            nowMs = 2_000_000L
        )

        assertFalse(sense.ipv6PhantomDetected)
        assertEquals(SenseIpVerdict.DUAL_PREFER_V6, sense.ipVerdict)
        assertEquals(SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP, sense.quicVerdict)
        assertEquals(SenseRouterVerdict.DIRECT_LINK, sense.routerVerdict)
        assertEquals(SenseCarrierVerdict.STEER_TCP, sense.carrierVerdict)
        assertEquals(1320, sense.recommendedTunMtu)

        val baseStore = PersistedStore(
            activeProfileId = "p1",
            profiles = listOf(ArenaProfile(id = "p1", name = "Auto", ipStack = IpStackMode.AUTO)),
            settings = GlobalSettings()
        )
        val (effectiveStore, resolved) = SmartNetworkSense.applyToStore(baseStore, sense, isWifi = false)
        val eff = effectiveStore.settings

        assertFalse(eff.shroudlyIpv4Only)
        assertTrue(eff.vlessPreferIpv6)
        assertTrue(eff.shroudlyDropQuic)
        assertFalse(eff.shroudlySmartQuic)
        assertFalse(resolved.wifiModemGuardEffective)
        assertTrue(resolved.preferTcpCarriers)
        assertEquals(IpStackMode.DUAL, effectiveStore.profiles.first().ipStack)
        assertTrue(effectiveStore.profiles.first().gephForceTcpBridges)

        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = effectiveStore.profiles.first(),
            settings = eff,
            diagnosis = null,
            cachedSlot = null,
            preferTcpCarriers = resolved.preferTcpCarriers
        )
        assertEquals(AetherProtocol.MASQUE_H2, steps.first().candidateProfile.protocol)
    }

    @Test
    fun `mobile hotspot is distinguished from home CPE router and uses safe 1280 MTU`() {
        val hotspotSense = SmartNetworkSense.evaluatePure(
            networkHash = "hotspot9988776655",
            networkLabel = "Wi-Fi • #9988",
            isWifi = true,
            isMeteredWifi = false,
            gatewayIpv4 = "192.168.43.1",
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = false,
            ipv4RttMs = 60L,
            ipv6RttMs = -1L,
            quicRttMs = 65L
        )

        assertTrue(hotspotSense.isHotspotLikely)
        assertEquals(SenseRouterVerdict.DIRECT_LINK, hotspotSense.routerVerdict)
        assertEquals(1280, hotspotSense.recommendedTunMtu)
    }

    @Test
    fun `manual user pins override only the pinned control without conflicting with other auto rules`() {
        val phantomWifiSense = SmartNetworkSense.evaluatePure(
            networkHash = "abcd1234ef567890",
            networkLabel = "Wi-Fi • #abcd",
            isWifi = true,
            gatewayIpv4 = "192.168.1.1",
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 30L,
            ipv6RttMs = -1L,
            quicRttMs = -1L
        )

        val userPinnedVlessV6AndMtu = GlobalSettings(
            tunMtu = 1360,
            mtuSensePolicy = AutoSenseToggleMode.FORCE_OFF,
            vlessPreferIpv6 = true,
            vlessIpv6Pin = AutoSenseToggleMode.FORCE_ON
        )
        assertTrue(userPinnedVlessV6AndMtu.hasAnyManualSensePin())

        val resolved = SmartNetworkSense.applyTo(userPinnedVlessV6AndMtu, phantomWifiSense, isWifi = true)
        // Pinned fields stay locked to user's choice:
        assertTrue(resolved.effectiveSettings.vlessPreferIpv6)
        assertEquals(1360, resolved.effectiveSettings.tunMtu)
        // Unpinned fields still benefit from Auto-Sense:
        assertTrue(resolved.effectiveSettings.shroudlyIpv4Only)
        assertTrue(resolved.effectiveSettings.shroudlyDropQuic)
        assertTrue(resolved.wifiModemGuardEffective)

        val reset = userPinnedVlessV6AndMtu.resetAllSenseToAuto()
        assertFalse(reset.hasAnyManualSensePin())
        val afterReset = SmartNetworkSense.applyTo(reset, phantomWifiSense, isWifi = true)
        assertFalse(afterReset.effectiveSettings.vlessPreferIpv6)
        assertEquals(1400, afterReset.effectiveSettings.tunMtu)
    }

    @Test
    fun `runtime self-correction downgrades broken cached IPv6 slot to IPV4_ONLY`() {
        val initial = SmartNetworkSense.evaluatePure(
            networkHash = "mci00112233445566",
            networkLabel = "Mobile • MCI",
            isWifi = false,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 45L,
            ipv6RttMs = 50L,
            quicRttMs = 55L,
            nowMs = 10_000L
        )
        val db1 = NetworkCacheStore.upsertSensePure(
            db = NetworkCacheDatabase(),
            networkHash = "mci00112233445566",
            networkLabel = "Mobile • MCI",
            sense = initial,
            nowMs = 10_000L
        )
        assertEquals(SenseIpVerdict.DUAL_PREFER_V6, db1.slots["mci00112233445566"]?.lastSense?.ipVerdict)

        val db2 = NetworkCacheStore.downgradeSenseIpv6Pure(db1, "mci00112233445566", nowMs = 20_000L)
        val downgraded = db2.slots["mci00112233445566"]?.lastSense
        assertNotNull(downgraded)
        assertEquals(SenseIpVerdict.IPV4_ONLY, downgraded!!.ipVerdict)
        assertTrue(downgraded.runtimeDowngradedIpv6)
        assertFalse(downgraded.ipv6WireReachable)
    }

    @Test
    fun `RFC 9000 GREASE QUIC probe contains zero SNI and validates Version Negotiation reply`() {
        val dcid = ByteArray(8)
        val scid = ByteArray(8)
        val pkt = SmartNetworkSense.buildQuicGreaseProbePacket(dcid, scid)

        assertEquals(SmartNetworkSense.QUIC_PROBE_SIZE_BYTES, pkt.size)
        assertEquals(0xC0, pkt[0].toInt() and 0xFF)
        assertEquals(0x1a, pkt[1].toInt() and 0xFF)
        assertEquals(0x2a, pkt[2].toInt() and 0xFF)
        assertEquals(0x3a, pkt[3].toInt() and 0xFF)
        assertEquals(0x4a, pkt[4].toInt() and 0xFF)

        // Valid RFC 9000 Version Negotiation response echoing client's SCID as rx DCID
        val validReply = ByteArray(27)
        validReply[0] = 0x80.toByte()
        // Version = 0x00000000 (bytes 1..4)
        validReply[5] = 8 // DCID len
        System.arraycopy(scid, 0, validReply, 6, 8)
        validReply[14] = 8 // SCID len
        System.arraycopy(dcid, 0, validReply, 15, 8)
        // Supported version 0x00000001 (QUIC v1)
        validReply[26] = 1

        assertTrue(SmartNetworkSense.isValidQuicVersionNegotiationReply(validReply, validReply.size, dcid, scid))

        // Forged packet with non-zero version or mismatched CID must be rejected
        val badVersion = validReply.clone().apply { this[4] = 1 }
        assertFalse(SmartNetworkSense.isValidQuicVersionNegotiationReply(badVersion, badVersion.size, dcid, scid))

        val wrongCid = validReply.clone().apply { this[6] = (this[6].toInt() xor 0xFF).toByte() }
        assertFalse(SmartNetworkSense.isValidQuicVersionNegotiationReply(wrongCid, wrongCid.size, dcid, scid))
        val noVersions = validReply.copyOf(23)
        assertFalse(SmartNetworkSense.isValidQuicVersionNegotiationReply(noVersions, noVersions.size, dcid, scid))
        val unaligned = validReply.copyOf(26)
        assertFalse(SmartNetworkSense.isValidQuicVersionNegotiationReply(unaligned, unaligned.size, dcid, scid))
        val unsupported = validReply.clone().apply { this[26] = 0x4a }
        assertFalse(SmartNetworkSense.isValidQuicVersionNegotiationReply(unsupported, unsupported.size, dcid, scid))
        val v2 = validReply.clone().apply { this[23] = 0x6b; this[24] = 0x33; this[25] = 0x43; this[26] = 0xcf.toByte() }
        assertTrue(SmartNetworkSense.isValidQuicVersionNegotiationReply(v2, v2.size, dcid, scid))
    }

    @Test
    fun `wire race drains exceptional futures and selects the fastest simultaneous success`() {
        val failed = java.util.concurrent.CompletableFuture<Long>()
        failed.completeExceptionally(IllegalStateException("probe failure"))
        val slow = java.util.concurrent.CompletableFuture.completedFuture(90L)
        val fast = java.util.concurrent.CompletableFuture.completedFuture(12L)
        assertEquals(12L, SmartNetworkSense.awaitWireRace(listOf(failed, slow, fast), 100))
        assertEquals(7L, SmartNetworkSense.awaitWireRace(listOf(failed, java.util.concurrent.CompletableFuture.completedFuture(7L)), 100))
        assertEquals(-1L, SmartNetworkSense.awaitWireRace(listOf(failed), 100))
        val late = java.util.concurrent.CompletableFuture<Long>()
        assertEquals(-1L, SmartNetworkSense.awaitWireRace(listOf(late), 1))
        late.complete(5L)
    }

    @Test
    fun `roaming adopts known hashes and only adopts unknown links when their physical handles change`() {
        fun identity(hash: String, handle: Long) = NetworkCacheStore.PhysicalNetworkIdentity(hash, "link", false, physicalNetworkHandle = handle)
        assertTrue(RoamingCoordinator.shouldAdoptNetworkIdentity("old", identity("new", 1L), 1L))
        assertFalse(RoamingCoordinator.shouldAdoptNetworkIdentity("same", identity("same", 2L), 1L))
        val unknown = NetworkCacheStore.UNKNOWN_NETWORK_HASH
        assertTrue(RoamingCoordinator.shouldAdoptNetworkIdentity("old", identity(unknown, 7L), 1L))
        assertTrue(RoamingCoordinator.shouldAdoptNetworkIdentity(unknown, identity(unknown, 7L), 1L))
        assertFalse(RoamingCoordinator.shouldAdoptNetworkIdentity(unknown, identity(unknown, 7L), 7L))
        assertFalse(RoamingCoordinator.shouldAdoptNetworkIdentity("old", identity(unknown, 0L), 1L))
    }

    @Test
    fun `MultiRaceDohForwarder excludes IPv6 DoH routes when ipv4Only is active`() {
        val forwarder = MultiRaceDohForwarder()
        val dualPlan = forwarder.buildPlan(1_000L)
        assertTrue(dualPlan.any { it.isV6 })

        forwarder.ipv4Only = true
        val v4OnlyPlan = forwarder.buildPlan(1_000L)
        assertTrue(v4OnlyPlan.isNotEmpty())
        assertFalse(v4OnlyPlan.any { it.isV6 })
    }

    @Test
    fun `AetherCommandBuilder resolves IpStackMode AUTO and round-trips URI token`() {
        val profile = ArenaProfile(id = "auto-ip", name = "Auto IP", ipStack = IpStackMode.AUTO)
        val uri = AetherCommandBuilder.exportProfileUri(profile)
        assertTrue(uri.contains("ip=auto"))
        val parsed = AetherCommandBuilder.importProfileText(uri).getOrThrow()
        assertEquals(IpStackMode.AUTO, parsed.ipStack)

        val tmp = File(System.getProperty("java.io.tmpdir"), "arena-sense-cmd-test")
        val planV4 = AetherCommandBuilder.build(
            profile = profile,
            settings = GlobalSettings(vlessPreferIpv6 = false, enableIpv6Tun = false),
            filesDir = tmp,
            nativeLibDir = tmp.absolutePath,
            writeSideEffects = false
        )
        assertTrue(planV4.cliArgs.contains("-4"))

        val planDual = AetherCommandBuilder.build(
            profile = profile,
            settings = GlobalSettings(vlessPreferIpv6 = true, enableIpv6Tun = false),
            filesDir = tmp,
            nativeLibDir = tmp.absolutePath,
            writeSideEffects = false
        )
        assertTrue(planDual.cliArgs.contains("--dual"))

        val planV6 = AetherCommandBuilder.build(
            profile = profile,
            settings = GlobalSettings(
                vlessPreferIpv6 = true,
                enableIpv6Tun = true,
                shroudlyIpv4Only = false
            ),
            filesDir = tmp,
            nativeLibDir = tmp.absolutePath,
            writeSideEffects = false
        )
        assertTrue(planV6.cliArgs.contains("-6"))
    }

    @Test
    fun `Android 11+ randomized IpServer hotspot gateway is detected without metered flag`() {
        // Android 11–15 IpServer picks a randomized 192.168.<subnet>.<2..253> host IP
        val modernHotspot = SmartNetworkSense.evaluatePure(
            networkHash = "modern-hotspot-2201117",
            networkLabel = "Wi-Fi • #77ee",
            isWifi = true,
            isMeteredWifi = false,
            gatewayIpv4 = "192.168.157.82",
            dnsServers = listOf("192.168.157.82"),
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = false,
            ipv4RttMs = 107L,
            ipv6RttMs = -1L,
            quicRttMs = -1L,
            gatewayRttMs = 4L
        )
        assertTrue(modernHotspot.isHotspotLikely)
        assertEquals(SenseRouterVerdict.DIRECT_LINK, modernHotspot.routerVerdict)
        assertEquals(1280, modernHotspot.recommendedTunMtu)

        val resolved = SmartNetworkSense.applyTo(GlobalSettings(), modernHotspot, isWifi = true)
        assertFalse(resolved.wifiModemGuardEffective)
        assertEquals(1280, resolved.effectiveSettings.tunMtu)
        assertEquals(IpStackMode.IPV4, resolved.aetherIpStack)

        // Compact log summary must not trigger 32+ char token redaction
        val logLine = SmartNetworkSense.formatCompactLogSummary(modernHotspot)
        val redacted = ArenaDiagnostics.sanitize(logLine)
        assertFalse(redacted.contains("<redacted-token>"))
        assertTrue(redacted.contains("link=hotspot"))
        assertTrue(redacted.contains("mtu=1280"))

        // Standard home CPE routers (.1 and .254) must still keep CPE guard ON and 1400 MTU
        assertFalse(SmartNetworkSense.isLikelyHotspot(false, "192.168.1.1", listOf("192.168.1.1"), 35L, 2L))
        assertFalse(SmartNetworkSense.isLikelyHotspot(false, "192.168.1.254", listOf("192.168.1.254"), 35L, 2L))
    }

    @Test
    fun `Direct MCI field profile clamps fake 1500 cellular RIL MTU and avoids slow IPv6 preference`() {
        // Exact field profile from Xiaomi 2201117SG on MCI: RIL linkMtu=1500, v4=75ms, v6=127ms, QUIC blocked
        val mciSense = SmartNetworkSense.evaluatePure(
            networkHash = "mci-direct-field",
            networkLabel = "Mobile • MCI",
            isWifi = false,
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 75L,
            ipv6RttMs = 127L,
            quicRttMs = -1L
        )
        assertEquals(SenseIpVerdict.DUAL_PREFER_V4, mciSense.ipVerdict)
        assertTrue(mciSense.ipv6WireReachable)
        assertEquals(1340, mciSense.recommendedTunMtu)

        val resolvedMci = SmartNetworkSense.applyTo(GlobalSettings(), mciSense, isWifi = false)
        // VLESS tries faster 75ms IPv4 first (`vlessPreferIpv6 = false`), while keeping IPv6
        // Happy-Eyeballs fallback alive (`shroudlyIpv4Only = false`, `effectiveVlessAllowIpv6Fallback = true`)
        // and Aether scanning `--dual`!
        assertFalse(resolvedMci.effectiveSettings.vlessPreferIpv6)
        assertFalse(resolvedMci.effectiveSettings.shroudlyIpv4Only)
        assertFalse(resolvedMci.effectiveSettings.shroudlyPreferIpv6)
        assertTrue(resolvedMci.effectiveSettings.effectiveVlessAllowIpv6Fallback())
        assertEquals(IpStackMode.DUAL, resolvedMci.aetherIpStack)

        // Shallow QUIC open (`1.1.1.1:443` answering) must NEVER disable `dropQuicOnWs` on legacy
        // one-shot VLESS-WS (`vlessPersistentUdpEnabled == false`), while honoring persistent UDP v2!
        val shallowQuicSense = SmartNetworkSense.evaluatePure(
            networkHash = "mci-shallow-quic",
            networkLabel = "Mobile • MCI",
            isWifi = false,
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 46L,
            ipv6RttMs = 142L,
            quicRttMs = 48L
        )
        val legacyVlessResolved = SmartNetworkSense.applyTo(
            GlobalSettings(vlessPersistentUdpEnabled = false),
            shallowQuicSense,
            isWifi = false
        )
        assertFalse(legacyVlessResolved.effectiveSettings.shroudlyDropQuic) // Direct Shroudly/Aether uses smart QUIC
        assertTrue(legacyVlessResolved.effectiveSettings.effectiveVlessDropQuicOnWs()) // Legacy VLESS-WS still drops QUIC!

        val persistentUdpVlessResolved = SmartNetworkSense.applyTo(
            GlobalSettings(vlessPersistentUdpEnabled = true),
            shallowQuicSense,
            isWifi = false
        )
        assertFalse(persistentUdpVlessResolved.effectiveSettings.effectiveVlessDropQuicOnWs())

        // Explicit `IPV6_PREFER` policy activates `shroudlyPreferIpv6 = true` (`--ipv6`)
        val forcedV6Pref = SmartNetworkSense.applyTo(
            GlobalSettings(globalIpFamilyPolicy = GlobalIpFamilyPolicy.IPV6_PREFER),
            mciSense,
            isWifi = false
        )
        assertFalse(forcedV6Pref.effectiveSettings.shroudlyIpv4Only)
        assertTrue(forcedV6Pref.effectiveSettings.shroudlyPreferIpv6)

        // Phantom Router RA (`IPV4_ONLY`) strictly suppresses IPv6 across Shroudly AND VLESS fallback!
        val phantomRouterSense = SmartNetworkSense.evaluatePure(
            networkHash = "home-cpe-phantom",
            networkLabel = "Wi-Fi • FTTH",
            isWifi = true,
            physicalLinkMtu = 1492,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 24L,
            ipv6RttMs = -1L,
            quicRttMs = 26L
        )
        assertEquals(SenseIpVerdict.IPV4_ONLY, phantomRouterSense.ipVerdict)
        val phantomResolved = SmartNetworkSense.applyTo(GlobalSettings(), phantomRouterSense, isWifi = true)
        assertTrue(phantomResolved.effectiveSettings.shroudlyIpv4Only)
        assertFalse(phantomResolved.effectiveSettings.shroudlyPreferIpv6)
        assertFalse(phantomResolved.effectiveSettings.effectiveVlessAllowIpv6Fallback())

        // When IPv4 is severely degraded (260ms) while IPv6 is clean (80ms), Aether switches purely to -6!
        val degradedV4Sense = SmartNetworkSense.evaluatePure(
            networkHash = "mci-v4-throttled",
            networkLabel = "Mobile • MCI",
            isWifi = false,
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 260L,
            ipv6RttMs = 80L,
            quicRttMs = -1L
        )
        assertEquals(SenseIpVerdict.DUAL_PREFER_V6, degradedV4Sense.ipVerdict)
        assertEquals(1320, degradedV4Sense.recommendedTunMtu)
        val resolvedDegraded = SmartNetworkSense.applyTo(GlobalSettings(), degradedV4Sense, isWifi = false)
        assertTrue(resolvedDegraded.effectiveSettings.vlessPreferIpv6)
        assertTrue(resolvedDegraded.effectiveSettings.shroudlyPreferIpv6)
        assertEquals(IpStackMode.IPV6, resolvedDegraded.aetherIpStack)
    }

    @Test
    fun `SNI-less TLS ClientHello wire probe frames valid record and verifies ServerHello`() {
        val ch = SmartNetworkSense.buildSniLessTlsClientHello()
        assertEquals(0x16, ch[0].toInt() and 0xFF)
        assertEquals(0x03, ch[1].toInt() and 0xFF)
        val recLen = ((ch[3].toInt() and 0xFF) shl 8) or (ch[4].toInt() and 0xFF)
        assertEquals(ch.size - 5, recLen)
        assertEquals(0x01, ch[5].toInt() and 0xFF) // HandshakeType.client_hello

        val validSh = byteArrayOf(0x16, 0x03, 0x03, 0x00, 0x5a, 0x02)
        assertTrue(SmartNetworkSense.isValidTlsServerHelloHeader(validSh, validSh.size))

        val tlsAlert = byteArrayOf(0x15, 0x03, 0x03, 0x00, 0x02, 0x02)
        assertFalse(SmartNetworkSense.isValidTlsServerHelloHeader(tlsAlert, tlsAlert.size))
    }

    @Test
    fun `starter Aether presets default to AUTO stack and VlessCleanIpScanner prioritizes Anycast over ProxyIP`() {
        val starter = ArenaRepository.createStarterStore(AppLanguage.PERSIAN)
        val warpPresets = starter.profiles.filter { !it.protocol.usesStandaloneOverlay }
        assertTrue(warpPresets.isNotEmpty())
        assertTrue(warpPresets.all { it.ipStack == IpStackMode.AUTO })
        assertEquals(
            TlsFingerprintPreset.CHROME_DEFAULT,
            starter.profiles.first { it.id == "preset-masque-h3" }.tlsPreset
        )
        val torPreset = starter.profiles.first { it.id == "preset-tor-bridges" }
        assertEquals(TorBridgeMode.FORCED_BRIDGES, torPreset.torBridgeMode)
        assertEquals(IpStackMode.AUTO, torPreset.ipStack)

        val cfg = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443?security=tls&sni=edge.example.com&type=ws#Fast"
        ).getOrThrow()
        val feed = listOf(
            VlessFeedPoolEntry(ip = "43.153.10.20", port = 8443, country = "HK", colo = "HKG", tlsMs = 90.0),
            VlessFeedPoolEntry(ip = "80.211.207.26", port = 443, country = "DE", colo = "FRA", tlsMs = 110.0)
        )
        val cappedPlan = VlessCleanIpScanner.buildCandidatePlan(
            config = cfg,
            deepMode = false,
            multiPort = true,
            feedEntries = feed,
            maxCandidatesOverride = 18
        )
        assertEquals(18, cappedPlan.size)
        val firstCfIdx = cappedPlan.indexOfFirst { it.providerTag == "Cloudflare" }
        val firstProxyIdx = cappedPlan.indexOfFirst { it.providerTag.startsWith("ProxyIP") }
        assertTrue(firstCfIdx in 0 until firstProxyIdx)
        // Nearby EU colo (DE/FRA) must beat distant HK/HKG even when preferredColo is blank!
        assertEquals("ProxyIP DE/FRA", cappedPlan[firstProxyIdx].providerTag)
    }

    // ── Log-13 (build r78): MCI dual-stack must not need a manual IPv6 pin ────────────────

    @Test
    fun `Log13 DUAL_PREFER_V4 on a live v6 wire keeps VLESS IPv6 available without a manual pin`() {
        // Exactly the field report: cellular dual-stack, IPv4 59 ms, IPv6 110 ms and reachable,
        // no phantom RA, no runtime downgrade -> DUAL_PREFER_V4.
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "ea269efc74b8083c",
            networkLabel = "Mobile • MCI",
            isWifi = false,
            gatewayIpv4 = "10.24.199.84",
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 59L,
            ipv6RttMs = 110L,
            quicRttMs = 53L,
            gatewayRttMs = 0L,
            nowMs = 5_000_000L
        )
        assertEquals(SenseIpVerdict.DUAL_PREFER_V4, sense.ipVerdict)
        assertTrue(sense.ipv6WireReachable)

        val eff = SmartNetworkSense.applyTo(GlobalSettings(), sense, isWifi = false).effectiveSettings

        // Ordering is untouched: IPv4 still wins the dial order.
        assertFalse(eff.vlessPreferIpv6)
        // DUAL_PREFER_V4 counts as v6-capable, so the sense layer must NOT amputate v6.
        assertFalse(eff.shroudlyIpv4Only)
        assertTrue(eff.effectiveVlessAllowIpv6Fallback())
    }

    @Test
    fun `Log13 an explicit VLESS IPv6 FORCE_OFF pin is honoured on a dual-stack wire`() {
        // The real hole in effectiveVlessAllowIpv6Fallback(): with DUAL_PREFER_V4 the sense layer
        // derives `shroudlyIpv4Only = false`, so the old disjunction
        // `!shroudlyIpv4Only || vlessPreferIpv6` short-circuited to true and the operator's
        // explicit FORCE_OFF was silently ignored — v6 clean edges kept being dialled.
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "abcdabcdabcdabcd",
            networkLabel = "Mobile • MTN",
            isWifi = false,
            gatewayIpv4 = "10.20.30.40",
            physicalLinkMtu = 1500,
            hasIpv6KernelRoute = true,
            ipv4RttMs = 61L,
            ipv6RttMs = 104L,
            quicRttMs = -1L,
            nowMs = 6_000_000L
        )
        assertEquals(SenseIpVerdict.DUAL_PREFER_V4, sense.ipVerdict)

        val off = SmartNetworkSense.applyTo(
            GlobalSettings(vlessIpv6Pin = AutoSenseToggleMode.FORCE_OFF),
            sense,
            isWifi = false
        ).effectiveSettings
        assertFalse(off.vlessPreferIpv6)
        assertFalse("FORCE_OFF must win over the dual-stack heuristic", off.effectiveVlessAllowIpv6Fallback())

        val auto = SmartNetworkSense.applyTo(
            GlobalSettings(vlessIpv6Pin = AutoSenseToggleMode.AUTO),
            sense,
            isWifi = false
        ).effectiveSettings
        assertFalse(auto.vlessPreferIpv6)
        assertTrue("AUTO keeps v6 available as fallback on a live v6 wire", auto.effectiveVlessAllowIpv6Fallback())

        val on = SmartNetworkSense.applyTo(
            GlobalSettings(vlessIpv6Pin = AutoSenseToggleMode.FORCE_ON),
            sense,
            isWifi = false
        ).effectiveSettings
        assertTrue(on.vlessPreferIpv6)
        assertTrue(on.effectiveVlessAllowIpv6Fallback())
    }

    @Test
    fun `Log13 a genuinely IPv6-less link still suppresses VLESS IPv6 fallback`() {
        val sense = SmartNetworkSense.evaluatePure(
            networkHash = "00112233445566aa",
            networkLabel = "Wi-Fi • #6621",
            isWifi = true,
            gatewayIpv4 = "192.168.1.1",
            physicalLinkMtu = 1492,
            hasIpv6KernelRoute = false,
            ipv4RttMs = 24L,
            ipv6RttMs = -1L,
            quicRttMs = 39L,
            gatewayRttMs = 2L,
            nowMs = 7_000_000L
        )
        assertEquals(SenseIpVerdict.IPV4_ONLY, sense.ipVerdict)
        val eff = SmartNetworkSense.applyTo(GlobalSettings(), sense, isWifi = true).effectiveSettings
        assertFalse(eff.vlessPreferIpv6)
        assertFalse(eff.effectiveVlessAllowIpv6Fallback())
    }

    @Test
    fun `Mokhaberat TCI Wi-Fi CPE with unreported linkMtu=0 and blocked QUIC selects 1360 MTU and steers TCP across profile`() {
        val tciSense = SmartNetworkSense.evaluatePure(
            networkHash = "6621001122334455",
            networkLabel = "Wi-Fi • #6621",
            isWifi = true,
            isMeteredWifi = false,
            gatewayIpv4 = "192.168.1.1",
            dnsServers = listOf("192.168.1.1"),
            physicalLinkMtu = 0,
            hasIpv6KernelRoute = false,
            ipv4RttMs = 79L,
            ipv6RttMs = -1L,
            quicRttMs = -1L,
            gatewayRttMs = 2L,
            elapsedMs = 439L,
            nowMs = 8_000_000L
        )
        assertEquals(SenseIpVerdict.IPV4_ONLY, tciSense.ipVerdict)
        assertEquals(SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP, tciSense.quicVerdict)
        assertEquals(SenseRouterVerdict.CPE_GUARD_ON, tciSense.routerVerdict)
        assertEquals(SenseCarrierVerdict.STEER_TCP, tciSense.carrierVerdict)
        assertEquals(1360, tciSense.recommendedTunMtu)

        val baseStore = PersistedStore(
            activeProfileId = "preset-geph5-lif",
            profiles = listOf(
                ArenaProfile(
                    id = "preset-geph5-lif",
                    name = "Geph5 Bridge / Mizaru",
                    protocol = AetherProtocol.GEPH_ONLY,
                    ipStack = IpStackMode.AUTO,
                    scanMode = ScanMode.BALANCED,
                    noizeProfile = NoizeProfile.AUTO,
                    fragmentEnabled = false,
                    gephForceTcpBridges = false
                )
            ),
            settings = GlobalSettings()
        )
        val (effectiveStore, resolved) = SmartNetworkSense.applyToStore(baseStore, tciSense, isWifi = true)
        val effSettings = effectiveStore.settings
        val effProf = effectiveStore.profiles.first()

        assertEquals(1360, effSettings.tunMtu)
        assertTrue(effSettings.shroudlyIpv4Only)
        assertTrue(effSettings.shroudlyDropQuic)
        assertFalse(effSettings.shroudlySmartQuic)
        assertFalse(effSettings.shroudlyUdpDesync)
        assertTrue(effSettings.wifiModemGuard)
        assertTrue(resolved.wifiModemGuardEffective)
        assertTrue(resolved.preferTcpCarriers)

        assertEquals(IpStackMode.IPV4, effProf.ipStack)
        assertTrue(effProf.gephForceTcpBridges)
        assertTrue(effProf.masqueUseH2ForMultiHop)
        assertTrue(effProf.fragmentEnabled)
        assertEquals(NoizeProfile.LIGHT, effProf.noizeProfile)
        // FIX-2026-11 CPE: don't upscale BALANCED→TURBO on Wi-Fi CPE (BALANCED kept)
        assertEquals(ScanMode.BALANCED, effProf.scanMode)
    }

    // Wave 3 — MTU matrix: hotspot, CPE unreported MTU and RIL 1500 inflation
    @Test
    fun `Wave3 MTU matrix covers hotspot CPE and RIL inflation`() {
        // hotspot must always clamp to 1280
        assertEquals(1280, SmartNetworkSense.computeRecommendedTunMtu(0, true, true, false))
        assertEquals(1280, SmartNetworkSense.computeRecommendedTunMtu(1500, true, true, false))
        // CPE with no DHCP MTU (0) assumes 1460 PPPoE ceiling -> 1360 TUN
        assertEquals(1360, SmartNetworkSense.computeRecommendedTunMtu(0, true, false, false))
        assertEquals(1380, SmartNetworkSense.computeRecommendedTunMtu(1492, true, false, false))
        assertEquals(1400, SmartNetworkSense.computeRecommendedTunMtu(1500, true, false, false))
        // cellular RIL fake 1500 clamped via 1420 ceiling -> 1340
        assertEquals(1340, SmartNetworkSense.computeRecommendedTunMtu(1420, false, false, false))
        assertEquals(1340, SmartNetworkSense.computeRecommendedTunMtu(1500, false, false, false))
        val min = SmartNetworkSense.computeRecommendedTunMtu(1280, true, false, false)
        assertTrue("MTU must stay 1280..1400, got $min", min in 1280..1400)
    }

    @Test
    fun `Wave3 QUIC cache TTL is 10 minutes and hotspot MTU 0 clamps to 1280`() {
        assertEquals(10L * 60_000L, SmartNetworkSense.SENSE_CACHE_TTL_MS)
        // Fresh at 9 minutes
        val fresh = NetworkSenseSnapshot(
            networkHash = "h", networkLabel = "l", isWifi = true,
            sensedAtEpochMs = 1_000_000L, recommendedTunMtu = 1360,
            elapsedMs = 10L, ipVerdict = SenseIpVerdict.IPV4_ONLY
        )
        assertTrue(SmartNetworkSense.isSenseFresh(fresh, nowMs = 1_000_000L + 9 * 60_000L))
        // Stale at 11 minutes
        assertFalse(SmartNetworkSense.isSenseFresh(fresh, nowMs = 1_000_000L + 11 * 60_000L))
        // Hotspot with unreported MTU 0 must clamp to 1280 (not 1360 PPPoE assumption)
        val hotspotZero = SmartNetworkSense.evaluatePure(
            networkHash = "hs", networkLabel = "Hotspot", isWifi = true,
            isMeteredWifi = true, gatewayIpv4 = "192.168.43.1",
            physicalLinkMtu = 0, hasIpv6KernelRoute = false,
            ipv4RttMs = 40L, ipv6RttMs = -1L, quicRttMs = 30L, nowMs = 2_000_000L
        )
        assertTrue(hotspotZero.isHotspotLikely)
        assertEquals(1280, hotspotZero.recommendedTunMtu)
        assertEquals(0, hotspotZero.physicalLinkMtu)
    }
}
