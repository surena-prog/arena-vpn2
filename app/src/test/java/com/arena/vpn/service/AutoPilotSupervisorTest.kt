package com.arena.vpn.service

import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.*
import com.arena.vpn.ui.ArenaViewModel
import org.junit.Assert.*
import org.junit.Test

class AutoPilotSupervisorTest {

    @Test
    fun `overlay readiness requires SOCKS response not merely a bound port`() {
        java.net.ServerSocket(0).use { server ->
            val worker = Thread {
                server.accept().use { socket ->
                    val greeting = ByteArray(3)
                    java.io.DataInputStream(socket.getInputStream()).readFully(greeting)
                    if (greeting.contentEquals(byteArrayOf(5, 1, 0))) {
                        socket.getOutputStream().write(byteArrayOf(5, 0))
                    }
                }
            }
            worker.start()
            assertTrue(AutoPilotSupervisor.socksGreetingAnswered(server.localPort, 1000))
            worker.join(2000)
        }
        java.net.ServerSocket(0).use { held ->
            assertFalse(AutoPilotSupervisor.socksGreetingAnswered(held.localPort, 80))
        }
    }

    @Test
    fun `Tor bootstrap budgets survive WiFi guard both standalone and inside tunnel`() {
        val tor = ArenaProfile(protocol = AetherProtocol.TOR_ONLY)
        val chain = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, torChainMode = TorChainMode.CHAIN_INSIDE_TUNNEL)
        assertEquals(180_000L, AutoPilotSupervisor.scanBudgetMsFor(tor))
        val budget = AutoPilotSupervisor.scanBudgetMsFor(chain)
        assertTrue(budget >= 180_000L)
        val step = AutoPilotSupervisor.CascadeStep("tor-chain", "", "", chain, budget)
        val adapted = AutoPilotSupervisor.adaptStepForWifiModemGuard(step, true)
        assertEquals(budget, adapted.connectBudgetMs)
        val psiphon = ArenaProfile(protocol = AetherProtocol.PSIPHON_ONLY)
        val psiphonChain = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL)
        assertEquals(180_000L, AutoPilotSupervisor.scanBudgetMsFor(psiphon))
        assertTrue(AutoPilotSupervisor.scanBudgetMsFor(psiphonChain) >= 180_000L)
    }

    @Test
    fun `Turbo and guarded scans are not cut short before native prober deadlines`() {
        val turbo = ArenaProfile(protocol = AetherProtocol.MASQUE_H3, scanMode = ScanMode.TURBO)
        assertEquals(60_000L, AutoPilotSupervisor.scanBudgetMsFor(turbo))

        val shortTurboStep = AutoPilotSupervisor.CascadeStep(
            id = "turbo",
            titleFa = "",
            titleEn = "",
            candidateProfile = turbo,
            connectBudgetMs = 36_000L
        )
        // FIX-2026-11 CPE modem guard: TURBO (2079 cands) overflows nf_conntrack 2048 → downgrade to BALANCED
        val guardedTurbo = AutoPilotSupervisor.adaptStepForWifiModemGuard(shortTurboStep, true)
        assertEquals(ScanMode.BALANCED, guardedTurbo.candidateProfile.scanMode)
        assertEquals(shortTurboStep.connectBudgetMs, guardedTurbo.connectBudgetMs)

        val balanced = turbo.copy(scanMode = ScanMode.BALANCED)
        val balancedStep = AutoPilotSupervisor.CascadeStep(
            id = "balanced",
            titleFa = "",
            titleEn = "",
            candidateProfile = balanced,
            connectBudgetMs = AutoPilotSupervisor.scanBudgetMsFor(balanced)
        )
        val guardedBalanced = AutoPilotSupervisor.adaptStepForWifiModemGuard(balancedStep, true)
        assertEquals(ScanMode.BALANCED, guardedBalanced.candidateProfile.scanMode)
        assertEquals(balancedStep.connectBudgetMs, guardedBalanced.connectBudgetMs)

        val ironclad = turbo.copy(scanMode = ScanMode.IRONCLAD)
        val ironcladStep = AutoPilotSupervisor.CascadeStep(
            id = "ironclad",
            titleFa = "",
            titleEn = "",
            candidateProfile = ironclad,
            connectBudgetMs = AutoPilotSupervisor.scanBudgetMsFor(ironclad)
        )
        assertEquals(
            ironcladStep.connectBudgetMs,
            AutoPilotSupervisor.adaptStepForWifiModemGuard(ironcladStep, true).connectBudgetMs
        )
    }

    @Test
    fun `Direct restart requires current stopped engine enabled watchdog and bounded budget`() {
        for (enabled in listOf(false, true)) {
            for (current in listOf(false, true)) {
                for (running in listOf(false, true)) {
                    for (attempts in listOf(-1, 0, 1, 2, 4, Int.MAX_VALUE)) {
                        assertEquals(enabled && current && !running && attempts in 0..1,
                            AutoPilotSupervisor.shouldRecoverStoppedDirectEngine(enabled, current, running, attempts))
                    }
                }
            }
        }
        var recoveries = 0 // watchdog reconnects preserve this service-level budget
        repeat(2) {
            assertTrue(AutoPilotSupervisor.shouldRecoverStoppedDirectEngine(true, true, false, recoveries))
            recoveries++
        }
        assertFalse(AutoPilotSupervisor.shouldRecoverStoppedDirectEngine(true, true, false, recoveries))
        // A running but silent engine is deliberately not classified as dead.
        assertFalse(AutoPilotSupervisor.shouldRecoverStoppedDirectEngine(true, true, true, 0))
    }


    @Test
    fun `P1-01 diagnosis parser extracts reachability and recommended strategy`() {
        val raw = """
            {
              "ok": true,
              "udp_quic_reachable": false,
              "udp_rtt_ms": 0,
              "best_udp_peer": "",
              "tcp_tls_fragment_reachable": true,
              "tcp_rtt_ms": 82,
              "best_tcp_peer": "162.159.198.2:443",
              "cloudflare_edge_reachable": true,
              "dns_poisoned": true,
              "recommended_strategy": "MASQUE_H2_FRAGMENT",
              "elapsed_ms": 240
            }
        """.trimIndent()

        val diag = AutoPilotSupervisor.parseDiagnosisJson(raw, nowMs = 1_700_000_000L)
        assertNotNull(diag)
        assertFalse(diag!!.udpQuicReachable)
        assertTrue(diag.tcpTlsFragmentReachable)
        assertEquals(82L, diag.tcpRttMs)
        assertTrue(diag.dnsPoisoned)
        assertEquals(RecommendedStrategy.MASQUE_H2_FRAGMENT, diag.recommendedStrategy)
    }

    @Test
    fun `diagnosis refuses missing booleans and stale or future cache but preserves explicit blackout`() {
        assertNull(AutoPilotSupervisor.parseDiagnosisJson("""{"ok":true,"udp_quic_reachable":false}""", nowMs = 100L))
        assertNull(AutoPilotSupervisor.parseDiagnosisJson("""{"ok":true,"udp_quic_reachable":"false","tcp_tls_fragment_reachable":false}""", nowMs = 100L))
        assertNull(AutoPilotSupervisor.parseDiagnosisJson("""{"ok":true,"udp_quic_reachable":false,"tcp_tls_fragment_reachable":false,"cloudflare_edge_reachable":"false"}""", nowMs = 100L))
        assertNull(AutoPilotSupervisor.parseDiagnosisJson("""{"ok":true,"udp_quic_reachable":false,"tcp_tls_fragment_reachable":false,"cloudflare_edge_reachable":null}""", nowMs = 100L))
        val legacy = requireNotNull(AutoPilotSupervisor.parseDiagnosisJson(
            """{"ok":true,"udp_quic_reachable":false,"tcp_tls_fragment_reachable":false}""", nowMs = 100L))
        assertTrue(legacy.cloudflareEdgeReachable) // absent aggregate is not a blackout measurement
        val explicit = requireNotNull(AutoPilotSupervisor.parseDiagnosisJson(
            """{"ok":true,"udp_quic_reachable":false,"tcp_tls_fragment_reachable":false,"cloudflare_edge_reachable":false}""", nowMs = 100L))
        assertFalse(explicit.cloudflareEdgeReachable)
        assertFalse(AutoPilotSupervisor.isDiagnosisFresh(null, 100L))
        assertFalse(AutoPilotSupervisor.isDiagnosisFresh(explicit.copy(diagnosedAtEpochMs = 0L), 100L))
        assertFalse(AutoPilotSupervisor.isDiagnosisFresh(explicit, 99L))
        assertTrue(AutoPilotSupervisor.isDiagnosisFresh(explicit, 100L))
        assertTrue(AutoPilotSupervisor.isDiagnosisFresh(explicit, 599_999L))
        assertFalse(AutoPilotSupervisor.isDiagnosisFresh(explicit, 600_100L))
    }

    @Test
    fun `standalone overlays preserve selected protocol and never fall through to unbridged WARP`() {
        val settings = GlobalSettings(autoPilotEnabled = true)
        for (protocol in listOf(AetherProtocol.PSIPHON_ONLY, AetherProtocol.GEPH_ONLY)) {
            val profile = ArenaProfile(name = protocol.name, protocol = protocol)
            val steps = AutoPilotSupervisor.buildCascadeSteps(profile, settings, null, null)
            assertEquals(protocol, steps.first().candidateProfile.protocol)
            assertTrue(steps.all { it.candidateProfile.protocol.usesStandaloneOverlay })
            assertTrue(steps.size >= 3)
        }
    }

    @Test
    fun `diagnosis parser reports where the filter acts and whether uploads survive`() {
        fun diagnose(dpi: String, volume: String): NetworkDiagnosisResult {
            val raw = """
                {
                  "ok": true,
                  "udp_quic_reachable": false,
                  "tcp_tls_fragment_reachable": true,
                  "tcp_rtt_ms": 70,
                  "best_tcp_peer": "162.159.198.2:443",
                  "cloudflare_edge_reachable": true,
                  "dns_poisoned": false,
                  "recommended_strategy": "MASQUE_H2_FRAGMENT",
                  "dpi_scope": "$dpi",
                  "upload_volume": "$volume",
                  "elapsed_ms": 200
                }
            """.trimIndent()
            return requireNotNull(AutoPilotSupervisor.parseDiagnosisJson(raw, nowMs = 1L))
        }

        assertEquals(SenseDpiScope.SNI_FILTERED, diagnose("sni", "cut").dpiScope)
        assertEquals(SenseUploadVolume.CUT, diagnose("sni", "cut").uploadVolume)
        assertEquals(SenseDpiScope.IP_FILTERED, diagnose("ip", "ok").dpiScope)
        assertEquals(SenseUploadVolume.OK, diagnose("ip", "ok").uploadVolume)
        assertEquals(SenseDpiScope.OPEN, diagnose("open", "skipped").dpiScope)
        assertEquals(SenseUploadVolume.SKIPPED, diagnose("open", "skipped").uploadVolume)
        // A verdict the probe could not reach is never reported as health.
        assertEquals(SenseDpiScope.UNKNOWN, diagnose("unknown", "unknown").dpiScope)
        assertEquals(SenseUploadVolume.UNKNOWN, diagnose("unknown", "unknown").uploadVolume)

        val sniCut = diagnose("sni", "cut")
        val faSummary = AutoPilotSupervisor.formatDiagnosisSummary(sniCut, AppLanguage.PERSIAN)
        assertTrue(faSummary.contains("فیلتر نام"))
        assertTrue(faSummary.contains("۶۴KB"))
        val enSummary = AutoPilotSupervisor.formatDiagnosisSummary(sniCut, AppLanguage.ENGLISH)
        assertTrue(enSummary.contains("SNI filtering"))
        assertTrue(enSummary.contains("64KB"))

        // Nothing extra is claimed when nothing was measured.
        val quiet = AutoPilotSupervisor.formatDiagnosisSummary(diagnose("open", "skipped"), AppLanguage.ENGLISH)
        assertFalse(quiet.contains("filtering"))
        assertFalse(quiet.contains("64KB"))

        // A diagnosis recorded before these fields existed keeps working.
        val legacy = """
            {"ok":true,"udp_quic_reachable":true,"tcp_tls_fragment_reachable":true,
             "recommended_strategy":"MASQUE_H3","elapsed_ms":90}
        """.trimIndent()
        val old = requireNotNull(AutoPilotSupervisor.parseDiagnosisJson(legacy, nowMs = 1L))
        assertEquals(SenseDpiScope.UNKNOWN, old.dpiScope)
        assertEquals(SenseUploadVolume.SKIPPED, old.uploadVolume)
    }

    @Test
    fun `dpi scope reorders the cascade without adding, dropping or editing a step`() {
        fun step(id: String, profile: ArenaProfile) = AutoPilotSupervisor.CascadeStep(
            id = id,
            titleFa = id,
            titleEn = id,
            candidateProfile = profile,
            connectBudgetMs = 20_000L
        )

        val plain = step("plain", ArenaProfile(name = "plain", protocol = AetherProtocol.MASQUE_H3))
        val withEch = step(
            "ech",
            ArenaProfile(name = "ech", protocol = AetherProtocol.MASQUE_H3, echMode = EchMode.AUTO)
        )
        val customEch = step(
            "custom-ech",
            ArenaProfile(name = "custom", protocol = AetherProtocol.WIREGUARD, echCustomBase64 = "AEX+")
        )
        val overlay = step(
            "tor",
            ArenaProfile(name = "tor", protocol = AetherProtocol.TOR_ONLY, torChainMode = TorChainMode.CHAIN_INSIDE_TUNNEL)
        )
        val cascade = listOf(plain, withEch, customEch, overlay)

        // Nothing measured, nothing moved: the same objects in the same order.
        assertSame(cascade, AutoPilotSupervisor.orderStepsForDpiScope(cascade, null))
        assertSame(cascade, AutoPilotSupervisor.orderStepsForDpiScope(cascade, SenseDpiScope.UNKNOWN))
        assertSame(cascade, AutoPilotSupervisor.orderStepsForDpiScope(cascade, SenseDpiScope.OPEN))

        // Name filtering: ECH-capable profiles first, planner order kept inside each group.
        val forSni = AutoPilotSupervisor.orderStepsForDpiScope(cascade, SenseDpiScope.SNI_FILTERED)
        assertEquals(listOf("ech", "custom-ech", "plain", "tor"), forSni.map { it.id })

        // Address filtering: the step that leaves the address first (overlay / saved gateway).
        val forIp = AutoPilotSupervisor.orderStepsForDpiScope(cascade, SenseDpiScope.IP_FILTERED)
        assertEquals("tor", forIp.first().id)
        assertEquals(cascade.map { it.id }.toSet(), forIp.map { it.id }.toSet())
        assertEquals(cascade.size, forIp.size)

        // A cascade where nothing can help stays exactly as the planner built it.
        val hopeless = listOf(plain)
        assertSame(hopeless, AutoPilotSupervisor.orderStepsForDpiScope(hopeless, SenseDpiScope.SNI_FILTERED))
    }

    @Test
    fun `P1-02 cascade skips UDP protocols immediately when UDP is blocked`() {
        val base = ArenaProfile(
            name = "Default",
            protocol = AetherProtocol.MASQUE_H3,
            domesticIrDirect = true,
            blockAdsAndTrackers = true
        )
        val settings = GlobalSettings(autoPilotEnabled = true, perIspCacheEnabled = true)
        val udpBlockedDiag = NetworkDiagnosisResult(
            udpQuicReachable = false,
            tcpTlsFragmentReachable = true,
            tcpRttMs = 90L,
            cloudflareEdgeReachable = true,
            recommendedStrategy = RecommendedStrategy.MASQUE_H2_FRAGMENT
        )

        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = base,
            settings = settings,
            diagnosis = udpBlockedDiag,
            cachedSlot = null
        )

        assertTrue(steps.isNotEmpty())
        // First step MUST jump straight to MASQUE_H2 with TLS Fragmentation enabled!
        val first = steps.first().candidateProfile
        assertEquals(AetherProtocol.MASQUE_H2, first.protocol)
        assertTrue(first.fragmentEnabled)
        // User's routing preferences (.ir bypass & ad-block) must be preserved
        assertTrue(first.domesticIrDirect)
        assertTrue(first.blockAdsAndTrackers)
        // Pure UDP transports (MASQUE_H3, WIREGUARD) must be skipped entirely
        assertFalse(steps.any { it.candidateProfile.protocol == AetherProtocol.MASQUE_H3 })
        assertFalse(steps.any { it.candidateProfile.protocol == AetherProtocol.WIREGUARD })
    }

    @Test
    fun `known UDP failure skips selected H3 peer but preserves selected H2 peer and fragmentation`() {
        val peer = "162.159.199.2:443"
        val settings = GlobalSettings(autoPilotEnabled = true, perIspCacheEnabled = false)
        val blocked = NetworkDiagnosisResult(udpQuicReachable = false, tcpTlsFragmentReachable = false,
            cloudflareEdgeReachable = false, recommendedStrategy = RecommendedStrategy.EMERGENCY_OVERLAY)
        val h3 = AutoPilotSupervisor.buildCascadeSteps(ArenaProfile(protocol = AetherProtocol.MASQUE_H3, customPeer = peer), settings, blocked, null)
        assertFalse(h3.any { it.candidateProfile.protocol == AetherProtocol.MASQUE_H3 })
        assertTrue(h3.any { it.candidateProfile.protocol == AetherProtocol.MASQUE_H2 })

        val selected = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, customPeer = peer, h2Peer = peer,
            fragmentSize = "4-12", fragmentDelay = "1-3")
        val h2 = AutoPilotSupervisor.buildCascadeSteps(selected, settings, blocked, null)
        val first = h2.first().candidateProfile
        assertEquals(peer, first.customPeer)
        assertEquals(peer, first.h2Peer)
        assertEquals("4-12", first.fragmentSize)
        assertEquals("1-3", first.fragmentDelay)
        val avoided = AutoPilotSupervisor.buildCascadeSteps(selected, settings, blocked, null, avoidEndpoints = setOf(peer))
        val fresh = avoided.first().candidateProfile
        assertEquals("", fresh.customPeer)
        assertEquals("", fresh.h2Peer)
        val locked = AutoPilotSupervisor.buildCascadeSteps(selected.copy(lockPeerNoRescan = true), settings, blocked, null, avoidEndpoints = setOf(peer))
        assertEquals(peer, locked.first().candidateProfile.customPeer)
        assertEquals(peer, locked.first().candidateProfile.h2Peer)
        val manual = AutoPilotSupervisor.buildCascadeSteps(selected.copy(customPeer = ""), settings.copy(autoPilotEnabled = false), blocked, null, avoidEndpoints = setOf(peer))
        assertEquals("", manual.first().candidateProfile.h2Peer)
        val distinct = "162.159.198.2:443"
        val distinctH2 = AutoPilotSupervisor.buildCascadeSteps(selected.copy(h2Peer = distinct), settings, blocked, null, avoidEndpoints = setOf(peer))
        assertEquals("", distinctH2.first().candidateProfile.customPeer)
        assertEquals(distinct, distinctH2.first().candidateProfile.h2Peer)
    }

    @Test
    fun `P1-02 cascade prioritizes Psiphon and Tor when Cloudflare edges are unreachable`() {
        val base = ArenaProfile(name = "Emergency Test")
        val settings = GlobalSettings(autoPilotEnabled = true)
        val blackoutDiag = NetworkDiagnosisResult(
            udpQuicReachable = false,
            tcpTlsFragmentReachable = false,
            cloudflareEdgeReachable = false,
            recommendedStrategy = RecommendedStrategy.EMERGENCY_OVERLAY
        )

        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = base,
            settings = settings,
            diagnosis = blackoutDiag,
            cachedSlot = null
        )

        assertTrue(steps.size >= 2)
        assertEquals(AetherProtocol.PSIPHON_ONLY, steps[0].candidateProfile.protocol)
        assertEquals(AetherProtocol.TOR_ONLY, steps[1].candidateProfile.protocol)
    }

    @Test
    fun `P1-03 per-ISP cache promotes fastest endpoint and evicts after 2 failures`() {
        val hash = NetworkCacheStore.sha256Short("cell:43211")
        var db = NetworkCacheDatabase()

        db = NetworkCacheStore.upsertSuccessPure(
            db = db,
            networkHash = hash,
            networkLabel = "Mobile • IR-MCI",
            endpoint = "162.159.198.183:443",
            protocol = AetherProtocol.MASQUE_H3,
            rttMs = 68L,
            nowMs = 1000L
        )
        db = NetworkCacheStore.upsertSuccessPure(
            db = db,
            networkHash = hash,
            networkLabel = "Mobile • IR-MCI",
            endpoint = "162.159.198.2:443",
            protocol = AetherProtocol.MASQUE_H2,
            rttMs = 95L,
            nowMs = 2000L
        )

        val slot = db.slots[hash]
        assertNotNull(slot)
        // When UDP is allowed, fastest H3 endpoint (68ms) wins
        val bestOpen = NetworkCacheStore.selectBestCachedEndpoint(slot, udpAllowed = true, nowMs = 2_000L)
        assertEquals("162.159.198.183:443", bestOpen?.endpoint)

        // When UDP is blocked on this ISP, selector automatically picks cached H2 TCP endpoint!
        val bestUdpBlocked = NetworkCacheStore.selectBestCachedEndpoint(slot, udpAllowed = false, nowMs = 2_000L)
        assertEquals("162.159.198.2:443", bestUdpBlocked?.endpoint)

        // Two consecutive failures evict the dead endpoint
        db = NetworkCacheStore.markFailurePure(db, hash, "162.159.198.183:443", 3000L)
        assertEquals(1, db.slots[hash]?.bestEndpoints?.find { it.endpoint == "162.159.198.183:443" }?.failCount)

        db = NetworkCacheStore.markFailurePure(db, hash, "162.159.198.183:443", 4000L)
        assertNull(db.slots[hash]?.bestEndpoints?.find { it.endpoint == "162.159.198.183:443" })
    }

    @Test
    fun `P1-04 silent blackhole watchdog stays silent when idle and triggers on asymmetric stall`() {
        val tracker = AutoPilotSupervisor.SilentBlackholeTracker()

        // 1. Complete idle (0 bytes up/down) for 20 ticks -> ZERO probe actions
        for (sec in 1..20) {
            val action = tracker.onTick(
                isConnected = true,
                connectedDurationMs = sec * 1000L,
                upDeltaBytes = 0L,
                downDeltaBytes = 0L,
                nowMs = 100_000L + sec * 1000L
            )
            assertEquals(AutoPilotSupervisor.WatchdogAction.NONE, action)
        }

        // 2. Asymmetric blackhole: apps send 2.5 KB/s for 8 seconds while 0 bytes return
        var lastAction = AutoPilotSupervisor.WatchdogAction.NONE
        for (sec in 1..8) {
            lastAction = tracker.onTick(
                isConnected = true,
                connectedDurationMs = 25_000L + sec * 1000L,
                upDeltaBytes = 2_500L,
                downDeltaBytes = 0L,
                nowMs = 200_000L + sec * 1000L
            )
        }
        assertEquals(AutoPilotSupervisor.WatchdogAction.VERIFY_WITH_PROBE, lastAction)

        // 3. Cooldown prevents immediate re-trigger right after recovery
        tracker.onRecoveryTriggered(nowMs = 210_000L)
        assertEquals(1, tracker.consecutiveRecoveries)
        for (sec in 1..8) {
            val duringCooldown = tracker.onTick(
                isConnected = true,
                connectedDurationMs = 15_000L + sec * 1000L,
                upDeltaBytes = 3_000L,
                downDeltaBytes = 0L,
                nowMs = 211_000L + sec * 1000L
            )
            assertEquals(AutoPilotSupervisor.WatchdogAction.NONE, duringCooldown)
        }
    }

    @Test
    fun `BUG-2026-254 an exhausted budget over a one-way path escalates instead of reporting healthy`() {
        val tracker = AutoPilotSupervisor.SilentBlackholeTracker()
        // Spend the fast rebind budget through genuine asymmetric stalls.
        for (i in 0 until 4) {
            tracker.onRecoveryTriggered(nowMs = 1_000L + i * 100_000L)
        }
        assertEquals(4, tracker.consecutiveRecoveries)
        assertFalse("the ladder must be armed only once the path is proven one-way", tracker.isSlowRetryArmed)

        var lastAction = AutoPilotSupervisor.WatchdogAction.NONE
        for (sec in 1..8) {
            lastAction = tracker.onTick(
                isConnected = true,
                connectedDurationMs = 900_000L,
                upDeltaBytes = 2_500L,
                downDeltaBytes = 0L,
                nowMs = 2_000_000L + sec * 1_000L
            )
        }
        // The old code returned NONE here — indistinguishable from "healthy" — which is how a
        // dead path kept rendering CONNECTED until the process was restarted.
        assertEquals(AutoPilotSupervisor.WatchdogAction.RECOVERY_EXHAUSTED, lastAction)
        assertTrue("escalation must arm the slow ladder itself", tracker.isSlowRetryArmed)
        assertEquals(
            AutoPilotSupervisor.SilentBlackholeTracker.SLOW_RETRY_MIN_MS,
            tracker.slowRetryIntervalMs()
        )
    }

    @Test
    fun `BUG-2026-254 the slow ladder fires once per slot, doubles and is capped`() {
        val tracker = AutoPilotSupervisor.SilentBlackholeTracker()
        tracker.armSlowRetry(nowMs = 10_000L)
        assertFalse(tracker.consumeSlowRetryIfDue(10_000L + 44_999L))
        assertTrue(tracker.consumeSlowRetryIfDue(10_000L + 45_000L))
        assertFalse("one retry per due slot", tracker.consumeSlowRetryIfDue(10_000L + 45_001L))
        assertEquals(90_000L, tracker.slowRetryIntervalMs())
    }

    @Test
    fun `BUG-2026-254 real inbound traffic restarts the recovery budget and the slow ladder`() {
        val tracker = AutoPilotSupervisor.SilentBlackholeTracker()
        for (i in 0 until 4) tracker.onRecoveryTriggered(nowMs = 1_000L + i * 100_000L)
        tracker.armSlowRetry(nowMs = 2_000_000L)
        assertTrue(tracker.isSlowRetryArmed)
        tracker.onTick(true, 900_000L, 2_000L, 8_192L, 3_000_000L)
        assertEquals(0, tracker.consecutiveRecoveries)
        assertFalse(tracker.isSlowRetryArmed)
        assertEquals(
            AutoPilotSupervisor.SilentBlackholeTracker.SLOW_RETRY_MIN_MS,
            tracker.slowRetryIntervalMs()
        )
    }

    @Test
    fun `selected profile gateway and protocol run first even when Auto-Pilot is active`() {
        val importedWg = ArenaProfile(
            name = "ty",
            protocol = AetherProtocol.WIREGUARD,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.IPV4,
            customPeer = "162.159.195.11:946"
        )
        val settings = GlobalSettings(autoPilotEnabled = true, perIspCacheEnabled = true)

        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = importedWg,
            settings = settings,
            diagnosis = null,
            cachedSlot = null
        )

        assertTrue(steps.isNotEmpty())
        assertEquals("step0_selected_profile", steps.first().id)
        assertEquals(AetherProtocol.WIREGUARD, steps.first().candidateProfile.protocol)
        assertEquals("162.159.195.11:946", steps.first().candidateProfile.customPeer)
        assertFalse(steps.first().candidateProfile.lockPeerNoRescan)
    }

    @Test
    fun `explicitly selected WireGuard and manual Balanced scan get full scan budget`() {
        val wgScanProfile = ArenaProfile(
            name = "WG Clean Scan",
            protocol = AetherProtocol.WIREGUARD,
            scanMode = ScanMode.BALANCED
        )
        // Even if 6-IP QUIC :443 probe says false, explicit WireGuard must still run first with early-exit TURBO in Auto-Pilot
        val autoSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = wgScanProfile,
            settings = GlobalSettings(autoPilotEnabled = true),
            diagnosis = NetworkDiagnosisResult(
                udpQuicReachable = false,
                tcpTlsFragmentReachable = true,
                cloudflareEdgeReachable = true
            ),
            cachedSlot = null
        )
        assertEquals(AetherProtocol.WIREGUARD, autoSteps.first().candidateProfile.protocol)
        assertEquals(ScanMode.TURBO, autoSteps.first().candidateProfile.scanMode)

        // Manual mode preserves exact BALANCED mode and gives >= 90s budget matching Aether's Rust prober
        val manualSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = wgScanProfile,
            settings = GlobalSettings(autoPilotEnabled = false),
            diagnosis = null,
            cachedSlot = null
        )
        assertEquals(ScanMode.BALANCED, manualSteps.last().candidateProfile.scanMode)
        assertTrue(manualSteps.last().connectBudgetMs >= 90_000L)
    }

    @Test
    fun `smart network synthesizer builds complementary pack or single golden config accurately`() {
        val sampleReport = """
            {
              "ok": true,
              "deep_mode": true,
              "udp_ok": true,
              "wg_ok": true,
              "wg_crypto_verified": true,
              "best_wg_noize": "light",
              "tcp_ok": true,
              "plain_tls_blocked": true,
              "recommended_frag_size": "4-12",
              "recommended_frag_delay": "3-8",
              "quic_v2_preferred": true,
              "quic_v1_throttled": true,
              "dns_poisoned": true,
              "ipv6_e2e": false,
              "burst_loss_percent": 0,
              "jitter_ms": 9,
              "safe_mtu": 1280,
              "elapsed_ms": 9200,
              "masque_peers": [
                {"endpoint": "162.159.198.183:443", "rtt_ms": 84},
                {"endpoint": "162.159.199.87:8443", "rtt_ms": 96}
              ],
              "wg_peers": [
                {"endpoint": "162.159.195.11:946", "rtt_ms": 91}
              ],
              "tcp_peers": [
                {"endpoint": "162.159.198.2:443", "rtt_ms": 102}
              ]
            }
        """.trimIndent()

        // 1. Single Golden mode -> exact 1 highest-scoring profile
        val singleRes = AutoPilotSupervisor.synthesizeSmartProfiles(
            rawReportJson = sampleReport,
            networkLabel = "Mobile • Irancell",
            packMode = false
        )
        assertTrue(singleRes.completed)
        assertEquals(1, singleRes.candidates.size)
        val golden = singleRes.candidates.first().profile
        assertEquals(AetherProtocol.MASQUE_H3, golden.protocol)
        assertEquals("162.159.198.183:443", golden.customPeer)
        // BUG-2026-150: a failed IPv6 probe is not proof the network has no IPv6 -- it can
        // just as easily mean the path the probe took was filtered. `AUTO` defers the choice
        // to connect time (sense layer + trap learner) instead of pinning the saved profile
        // to the family that may be the trap.
        assertEquals(IpStackMode.AUTO, golden.ipStack)
        assertTrue(golden.quicV2Opener)

        // 2. Pack mode -> 3 distinct complementary profiles (#1 UDP H3, #2 Anti-DPI TCP H2 4-12, #3 2-Hop/WG)
        val packRes = AutoPilotSupervisor.synthesizeSmartProfiles(
            rawReportJson = sampleReport,
            networkLabel = "Mobile • Irancell",
            packMode = true
        )
        assertEquals(3, packRes.candidates.size)
        assertEquals(AetherProtocol.MASQUE_H3, packRes.candidates[0].profile.protocol)
        assertEquals(AetherProtocol.MASQUE_H2, packRes.candidates[1].profile.protocol)
        assertEquals("4-12", packRes.candidates[1].profile.fragmentSize)
        assertEquals("3-8", packRes.candidates[1].profile.fragmentDelay)
        assertNotEquals(packRes.candidates[0].profile.protocol, packRes.candidates[2].profile.protocol)

        // 3. Heavy UDP loss (50%) automatically promotes lossless TCP H2 Fragment to #1 Golden Config
        val lossyUdpReport = sampleReport.replace("\"burst_loss_percent\": 0", "\"burst_loss_percent\": 50")
        val lossyRes = AutoPilotSupervisor.synthesizeSmartProfiles(
            rawReportJson = lossyUdpReport,
            networkLabel = "Mobile • MCI",
            packMode = false
        )
        assertEquals(AetherProtocol.MASQUE_H2, lossyRes.candidates.first().profile.protocol)
        assertTrue(lossyRes.candidates.first().profile.fragmentEnabled)
    }

    @Test
    fun `two-hop profile tries saved outer and inner fast first then rescans fresh hops`() {
        val goolSaved = ArenaProfile(
            name = "Gool Two-Hop",
            protocol = AetherProtocol.GOOL_CLASSIC,
            wiwOuterPeer = "188.114.98.137:890",
            wiwInnerPeer = "162.159.192.149:859",
            lockPeerNoRescan = false
        )

        // Manual mode: Step 0 = saved outer+inner, Step 1 = fresh rescan with cleared hops
        val manualSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = goolSaved,
            settings = GlobalSettings(autoPilotEnabled = false),
            diagnosis = null,
            cachedSlot = null
        )
        assertEquals(2, manualSteps.size)
        assertEquals("188.114.98.137:890", manualSteps[0].candidateProfile.resolvedOuterHop())
        assertEquals("162.159.192.149:859", manualSteps[0].candidateProfile.resolvedInnerHop())
        assertEquals("", manualSteps[1].candidateProfile.resolvedOuterHop())
        assertEquals("", manualSteps[1].candidateProfile.resolvedInnerHop())

        // Locked mode: only Step 0 with pinned outer+inner, no rescan
        val lockedSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = goolSaved.copy(lockPeerNoRescan = true),
            settings = GlobalSettings(autoPilotEnabled = false),
            diagnosis = null,
            cachedSlot = null
        )
        assertEquals(1, lockedSteps.size)
        assertEquals("188.114.98.137:890", lockedSteps[0].candidateProfile.resolvedOuterHop())
    }

    @Test
    fun `LN-01 endpoint switch hysteresis requires both 30 percent and 100ms RTT improvement`() {
        val cand180 = CachedEndpointEntry("162.159.192.10:2408", AetherProtocol.MASQUE_H3, rttMs = 180L, lastSuccessEpochMs = 1_000L)
        val cand95 = CachedEndpointEntry("162.159.192.11:2408", AetherProtocol.MASQUE_H3, rttMs = 95L, lastSuccessEpochMs = 1_000L)
        val cand360 = CachedEndpointEntry("162.159.192.12:2408", AetherProtocol.MASQUE_H3, rttMs = 360L, lastSuccessEpochMs = 1_000L)

        // 250ms -> 180ms is 70ms (28%): fails BOTH >= 100ms and >= 30%
        assertFalse(NetworkCacheStore.shouldSwitchActiveEndpoint("162.159.192.1:2408", 250L, cand180))
        // 500ms -> 360ms is 140ms (>= 100ms) but only 28% (< 30%): must NOT churn
        assertFalse(NetworkCacheStore.shouldSwitchActiveEndpoint("162.159.192.1:2408", 500L, cand360))
        // 150ms -> 95ms is 36.6% (>= 30%) but only 55ms (< 100ms): must NOT churn
        assertFalse(NetworkCacheStore.shouldSwitchActiveEndpoint("162.159.192.1:2408", 150L, cand95))
        // 240ms -> 95ms is 145ms (>= 100ms) AND 60.4% (>= 30%): switch allowed!
        assertTrue(NetworkCacheStore.shouldSwitchActiveEndpoint("162.159.192.1:2408", 240L, cand95))

        val slot = CachedNetworkSlot(
            networkHash = "irancell-5g",
            networkLabel = "Mobile • Irancell",
            bestEndpoints = listOf(
                cand180,
                CachedEndpointEntry(
                    "162.159.192.1:2408",
                    AetherProtocol.MASQUE_H3,
                    rttMs = 250L,
                    lastSuccessEpochMs = 1_000L
                )
            )
        )
        // Sticky active endpoint at 250ms stays pinned over 180ms candidate because gain < 100ms
        val kept = NetworkCacheStore.selectBestCachedEndpoint(
            slot = slot,
            udpAllowed = true,
            stickyActiveEndpoint = "162.159.192.1:2408",
            nowMs = 1_000L
        )
        assertEquals("162.159.192.1:2408", kept?.endpoint)
    }

    @Test
    fun `LN-14 post-outage heavy UDP loss promotes MASQUE H2 and forced TCP Geph5 bridges`() {
        val now = 1_000_000L
        var db = NetworkCacheDatabase()
        db = NetworkCacheStore.recordUdpDegradationPure(
            db = db,
            networkHash = "mci-lte",
            networkLabel = "Mobile • MCI",
            burstLossPercent = 45,
            nowMs = now
        )
        val degradedSlot = requireNotNull(db.slots["mci-lte"])
        assertTrue(NetworkCacheStore.isTcpPreferredForSlot(degradedSlot, now + 60_000L))

        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = ArenaProfile(name = "Auto", protocol = AetherProtocol.MASQUE_H3),
            settings = GlobalSettings(autoPilotEnabled = true, perIspCacheEnabled = true),
            diagnosis = NetworkDiagnosisResult(
                udpQuicReachable = true,
                tcpTlsFragmentReachable = true,
                cloudflareEdgeReachable = true
            ),
            cachedSlot = degradedSlot,
            nowMs = now + 60_000L
        )
        val h2Idx = steps.indexOfFirst { it.candidateProfile.protocol == AetherProtocol.MASQUE_H2 }
        val h3Idx = steps.indexOfFirst { it.candidateProfile.protocol == AetherProtocol.MASQUE_H3 }
        assertTrue("MASQUE_H2 must be promoted ahead of MASQUE_H3 during heavy UDP loss window", h2Idx in 0 until h3Idx)

        val goolStep = steps.first { it.id == "step4_gool_2hop" }
        assertTrue(goolStep.candidateProfile.masqueUseH2ForMultiHop)

        val gephStep = steps.first { it.id == "step5_geph_lifeline" }
        assertTrue(gephStep.candidateProfile.gephForceTcpBridges)

        // Clean scan (<= 10% loss) clears the temporary TCP preference window
        val recoveredDb = NetworkCacheStore.recordUdpDegradationPure(
            db = db,
            networkHash = "mci-lte",
            networkLabel = "Mobile • MCI",
            burstLossPercent = 4,
            nowMs = now + 120_000L
        )
        assertFalse(NetworkCacheStore.isTcpPreferredForSlot(recoveredDb.slots["mci-lte"], now + 130_000L))
    }

    @Test
    fun `chained Aether profiles preserve overlay chain and 2-hop H2 fallback on UDP-blocked mobile carriers`() {
        val udpBlockedMci = NetworkDiagnosisResult(
            udpQuicReachable = false,
            tcpTlsFragmentReachable = true,
            cloudflareEdgeReachable = true,
            recommendedStrategy = RecommendedStrategy.MASQUE_H2_FRAGMENT
        )
        val settings = GlobalSettings(autoPilotEnabled = true)

        // 1. MASQUE_H3 + Psiphon/Tor chain on MCI (UDP blocked) promotes MASQUE_H2 + Fragment WITH chain intact!
        val chainedProfile = ArenaProfile(
            name = "MCI Chained",
            protocol = AetherProtocol.MASQUE_H3,
            psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL
        )
        val chainedSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = chainedProfile,
            settings = settings,
            diagnosis = udpBlockedMci,
            cachedSlot = null
        )
        val firstChained = chainedSteps.first().candidateProfile
        assertEquals(AetherProtocol.MASQUE_H2, firstChained.protocol)
        assertTrue(firstChained.fragmentEnabled)
        assertEquals(PsiphonChainMode.CHAIN_INSIDE_TUNNEL, firstChained.psiphonChainMode)

        // 2. Two-hop GOOL on MCI automatically includes TCP H2 + Fragment outer hop
        val goolProfile = ArenaProfile(
            name = "MCI Gool",
            protocol = AetherProtocol.GOOL,
            masqueUseH2ForMultiHop = false
        )
        val goolSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = goolProfile,
            settings = settings,
            diagnosis = udpBlockedMci,
            cachedSlot = null
        )
        val twoHopH2 = goolSteps.first { it.id == "step0_two_hop_h2_frag" }.candidateProfile
        assertEquals(AetherProtocol.GOOL, twoHopH2.protocol)
        assertTrue(twoHopH2.masqueUseH2ForMultiHop)
        assertTrue(twoHopH2.fragmentEnabled)
    }

    @Test
    fun `Log-5 multi-record TLS 1_3 ClientHello shatters SNI across 8-byte records`() {
        val sni = "speed.cloudflare.com"
        val records = AutoPilotSupervisor.buildMultiRecordFragmentedTls13ClientHello(
            sni = sni,
            maxChunkBytes = 8,
            seed = 123456789L
        )
        assertTrue("Expected at least 12 fragmented TLS records", records.size >= 12)
        val reassembled = java.io.ByteArrayOutputStream()
        for (rec in records) {
            assertEquals(0x16.toByte(), rec[0])
            assertEquals(0x03.toByte(), rec[1])
            assertEquals(0x01.toByte(), rec[2])
            val payloadLen = ((rec[3].toInt() and 0xff) shl 8) or (rec[4].toInt() and 0xff)
            assertTrue(payloadLen in 1..8)
            assertEquals(5 + payloadLen, rec.size)
            val recAscii = String(rec.copyOfRange(5, rec.size), Charsets.ISO_8859_1)
            assertFalse("No single TLS record may contain 'cloudflare'", recAscii.contains("cloudflare"))
            assertFalse("No single TLS record may contain full SNI", recAscii.contains(sni))
            reassembled.write(rec, 5, payloadLen)
        }
        val hs = reassembled.toByteArray()
        assertEquals(0x01.toByte(), hs[0]) // HandshakeType::ClientHello
        assertTrue(String(hs, Charsets.ISO_8859_1).contains(sni))
    }

    @Test
    fun `Log-5 mid-SNI fragmented probe rescues false Cloudflare blackout diagnosis`() {
        val falseBlackout = NetworkDiagnosisResult(
            udpQuicReachable = false,
            tcpTlsFragmentReachable = false,
            cloudflareEdgeReachable = false,
            recommendedStrategy = RecommendedStrategy.EMERGENCY_OVERLAY
        )
        val upgraded = AutoPilotSupervisor.reconcileDiagnosisWithMidSniProbe(
            diag = falseBlackout,
            midSniHit = "104.18.0.6:8443" to 341L,
            nowMs = 99_000L
        )
        assertNotNull(upgraded)
        assertTrue(upgraded!!.tcpTlsFragmentReachable)
        assertTrue(upgraded.cloudflareEdgeReachable)
        assertEquals("104.18.0.6:8443", upgraded.bestTcpPeer)
        assertEquals(341L, upgraded.tcpRttMs)
        assertEquals(RecommendedStrategy.MASQUE_H2_FRAGMENT, upgraded.recommendedStrategy)

        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = ArenaProfile(name = "Starter MASQUE H3", protocol = AetherProtocol.MASQUE_H3),
            settings = GlobalSettings(autoPilotEnabled = true),
            diagnosis = upgraded,
            cachedSlot = null
        )
        assertEquals(AetherProtocol.MASQUE_H2, steps.first().candidateProfile.protocol)
    }

    @Test
    fun `mid-SNI reconciliation trigger covers the tcpFrag=true cfEdge=false combo`() {
        // The combo that used to SKIP reconciliation and fall straight into the
        // blackout ladder (first step = 180s PSIPHON_ONLY emergency).
        assertTrue(
            AutoPilotSupervisor.needsMidSniReconciliation(null)
        )
        assertTrue(
            AutoPilotSupervisor.needsMidSniReconciliation(
                NetworkDiagnosisResult(tcpTlsFragmentReachable = false, cloudflareEdgeReachable = true)
            )
        )
        assertTrue(
            AutoPilotSupervisor.needsMidSniReconciliation(
                NetworkDiagnosisResult(tcpTlsFragmentReachable = true, cloudflareEdgeReachable = false)
            )
        )
        assertFalse(
            AutoPilotSupervisor.needsMidSniReconciliation(
                NetworkDiagnosisResult(tcpTlsFragmentReachable = true, cloudflareEdgeReachable = true)
            )
        )
    }

    @Test
    fun `Log-5 blackout cascade still honors cached ISP TCP peer and explicit user Aether protocol first`() {
        val blackout = NetworkDiagnosisResult(
            udpQuicReachable = false,
            tcpTlsFragmentReachable = false,
            cloudflareEdgeReachable = false,
            recommendedStrategy = RecommendedStrategy.EMERGENCY_OVERLAY
        )
        val cachedSlot = CachedNetworkSlot(
            networkHash = "wifi-1",
            networkLabel = "Wi-Fi",
            bestEndpoints = listOf(
                CachedEndpointEntry(
                    endpoint = "162.159.198.2:443",
                    protocol = AetherProtocol.MASQUE_H2,
                    rttMs = 349L,
                    lastSuccessEpochMs = 5_000L
                )
            )
        )

        // 1. Proven cached MASQUE_H2 endpoint runs before Psiphon even if probe timed out
        val cachedSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = ArenaProfile(name = "Default", protocol = AetherProtocol.MASQUE_H3),
            settings = GlobalSettings(autoPilotEnabled = true, perIspCacheEnabled = true),
            diagnosis = blackout,
            cachedSlot = cachedSlot,
            nowMs = 6_000L
        )
        assertEquals("step0_isp_cache", cachedSteps[0].id)
        assertEquals(AetherProtocol.MASQUE_H2, cachedSteps[0].candidateProfile.protocol)
        assertEquals(AetherProtocol.PSIPHON_ONLY, cachedSteps[1].candidateProfile.protocol)

        // 2. Explicit user-selected GOOL profile tries TCP+Fragment Gool before Psiphon
        val goolSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = ArenaProfile(name = "Gool", protocol = AetherProtocol.GOOL),
            settings = GlobalSettings(autoPilotEnabled = true),
            diagnosis = blackout,
            cachedSlot = null,
            nowMs = 6_000L
        )
        assertEquals("step0_selected_gool_tcp", goolSteps[0].id)
        assertEquals(AetherProtocol.GOOL, goolSteps[0].candidateProfile.protocol)
        assertTrue(goolSteps[0].candidateProfile.masqueUseH2ForMultiHop)
        assertEquals(AetherProtocol.PSIPHON_ONLY, goolSteps[1].candidateProfile.protocol)
    }

    @Test
    fun `Log-5 UI telemetry refresh preserves fresh VPN-consent STARTING and heals stale DISCONNECTING`() {
        assertFalse(TunnelPhase.DISCONNECTING.isConnectedOrConnecting)
        assertTrue(TunnelPhase.STARTING.isConnectedOrConnecting)
        assertTrue(TunnelPhase.CONNECTED.isConnectedOrConnecting)
        assertFalse(TunnelPhase.DISCONNECTED.isConnectedOrConnecting)

        val optimisticStarting = RuntimeTelemetry(
            phase = TunnelPhase.STARTING,
            activeProfileId = "preset-masque-h3"
        )
        val diskDisconnected = RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED)

        // Within 4.5s of vpnConsentLauncher RESULT_OK, onResume() disk refresh must NOT clobber STARTING
        val preserved = ArenaViewModel.reconcileUiTelemetryOnRefresh(
            currentUi = optimisticStarting,
            diskRuntime = diskDisconnected,
            lastOptimisticConnectMs = 10_000L,
            nowMs = 10_250L
        )
        assertEquals(TunnelPhase.STARTING, preserved.phase)

        // After grace window expires, disk DISCONNECTED wins cleanly
        val expired = ArenaViewModel.reconcileUiTelemetryOnRefresh(
            currentUi = optimisticStarting,
            diskRuntime = diskDisconnected,
            lastOptimisticConnectMs = 10_000L,
            nowMs = 16_000L
        )
        assertEquals(TunnelPhase.DISCONNECTED, expired.phase)

        // Stale DISCONNECTING UI state heals immediately when disk runtime is DISCONNECTED
        val healedDisconnect = ArenaViewModel.reconcileUiTelemetryOnRefresh(
            currentUi = RuntimeTelemetry(phase = TunnelPhase.DISCONNECTING),
            diskRuntime = diskDisconnected,
            lastOptimisticConnectMs = 0L,
            nowMs = 20_000L
        )
        assertEquals(TunnelPhase.DISCONNECTED, healedDisconnect.phase)
    }

    @Test
    fun `Log-9 regressions - Gool exitLoc, sensed DUAL bridge stack, CF hairpin bypass, Tor isolation, and Psiphon cache protection`() {
        val starter = com.arena.vpn.data.ArenaRepository.createStarterStore(AppLanguage.PERSIAN)
        val goolStarter = starter.profiles.first { it.id == "preset-gool" }
        val psiphonStarter = starter.profiles.first { it.id == "preset-psiphon-rev" }
        val torStarter = starter.profiles.first { it.id == "preset-tor-bridges" }

        assertEquals("", goolStarter.exitLocSpec)
        assertTrue(psiphonStarter.startupSecs >= 42)
        assertTrue(torStarter.startupSecs >= 55)

        val cachedSlot = CachedNetworkSlot(
            networkHash = "mci-cell",
            networkLabel = "Mobile • MCI",
            bestEndpoints = listOf(
                CachedEndpointEntry(
                    endpoint = "162.159.198.2:443",
                    protocol = AetherProtocol.MASQUE_H2,
                    rttMs = 95L,
                    lastSuccessEpochMs = 5_000L
                )
            )
        )
        val settings = GlobalSettings(autoPilotEnabled = true, perIspCacheEnabled = true)

        // 1. Two-hop GOOL profile with custom `!IR` clears `exitLocSpec` on single-hop WARP fallbacks
        val customGool = goolStarter.copy(exitLocSpec = "!IR")
        val goolSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = customGool,
            settings = settings,
            diagnosis = null,
            cachedSlot = cachedSlot,
            nowMs = 6_000L
        )
        assertEquals("!IR", goolSteps.first { it.id == "step0_selected_profile" }.candidateProfile.exitLocSpec)
        assertEquals("", goolSteps.first { it.id == "step0_isp_cache" }.candidateProfile.exitLocSpec)
        assertEquals("", goolSteps.first { it.id == "step2_masque_h2_frag" }.candidateProfile.exitLocSpec)

        // 2. `TOR_ONLY` never downgrades into `step0_isp_cache` or single-hop Cloudflare WARP
        val torSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = torStarter,
            settings = settings,
            diagnosis = null,
            cachedSlot = cachedSlot,
            nowMs = 6_000L
        )
        assertEquals(AetherProtocol.TOR_ONLY, torSteps.first().candidateProfile.protocol)
        assertTrue(torSteps.first().connectBudgetMs >= 55_000L)
        assertFalse(torSteps.any { it.id == "step0_isp_cache" })
        assertFalse(torSteps.any { it.candidateProfile.protocol in setOf(AetherProtocol.MASQUE_H3, AetherProtocol.MASQUE_H2, AetherProtocol.WIREGUARD) })

        // 3. The preset keeps its historical ID, but now means MASQUE -> Psiphon.
        // Check that topology explicitly rather than treating the ID as a routing contract.
        assertEquals(PsiphonChainMode.CHAIN_INSIDE_TUNNEL, psiphonStarter.psiphonChainMode)
        val psiphonChainSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = psiphonStarter,
            settings = settings,
            diagnosis = null,
            cachedSlot = cachedSlot,
            nowMs = 6_000L
        )
        assertFalse(psiphonChainSteps.any { it.id == "step0_isp_cache" })
        assertEquals("step0_selected_profile", psiphonChainSteps.first().id)
        assertEquals(AetherProtocol.MASQUE_H2, psiphonChainSteps.first().candidateProfile.protocol)
        assertEquals(PsiphonChainMode.CHAIN_INSIDE_TUNNEL,
            psiphonChainSteps.first().candidateProfile.psiphonChainMode)
        assertTrue(psiphonChainSteps.first().connectBudgetMs >= 180_000L)
        val guardedChain = AutoPilotSupervisor.adaptStepsForWifiModemGuard(psiphonChainSteps, true)
        assertEquals(PsiphonChainMode.CHAIN_INSIDE_TUNNEL,
            guardedChain.first().candidateProfile.psiphonChainMode)
        assertTrue(guardedChain.first().connectBudgetMs >= 180_000L)

        // Retain reverse-route cache/fallback coverage with an explicit fixture, independently
        // of which topology the shipped starter preset currently chooses.
        val psiphonReverse = psiphonStarter.copy(psiphonChainMode = PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL)
        val psiphonRevSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = psiphonReverse,
            settings = settings,
            diagnosis = null,
            cachedSlot = cachedSlot,
            nowMs = 6_000L
        )
        assertFalse(psiphonRevSteps.any { it.id == "step0_isp_cache" })
        assertEquals("step0_selected_profile", psiphonRevSteps.first().id)
        assertEquals(PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL, psiphonRevSteps.first().candidateProfile.psiphonChainMode)
        assertTrue(psiphonRevSteps.first().connectBudgetMs >= 50_000L)
        assertEquals(AetherProtocol.PSIPHON_ONLY, psiphonRevSteps[1].candidateProfile.protocol)
        val guarded = AutoPilotSupervisor.adaptStepsForWifiModemGuard(psiphonRevSteps, true)
        assertTrue(guarded.first().connectBudgetMs >= 65_000L)
        assertTrue(guarded[1].connectBudgetMs >= 45_000L)

        // 4. `AETHER_TO_VLESS` honors `sensedAetherIpStack = IpStackMode.DUAL` and `excludeWarpCarriers = true`
        val bridgeSteps = com.arena.vpn.service.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(engineMode = CoreEngineMode.VLESS_ENGINE, vlessConnectionMode = VlessConnectionMode.AETHER_TO_VLESS),
            activeProfile = starter.profiles.first(),
            shroudlyFrontPort = 0,
            cachedSlot = cachedSlot,
            preferTcpMasqueFirst = true,
            useSmartIpStack = true,
            sensedAetherIpStack = IpStackMode.DUAL,
            nowMs = 6_000L
        )
        assertEquals(IpStackMode.DUAL, bridgeSteps.first().candidateProfile.ipStack)

        val nonWarpBridgeSteps = com.arena.vpn.service.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(engineMode = CoreEngineMode.VLESS_ENGINE, vlessConnectionMode = VlessConnectionMode.AETHER_TO_VLESS),
            activeProfile = starter.profiles.first(),
            shroudlyFrontPort = 0,
            excludeWarpCarriers = true
        )
        assertEquals(AetherProtocol.GEPH_ONLY, nonWarpBridgeSteps.first().candidateProfile.protocol)

        // 5. `VLESS_TO_AETHER` with `cloudflareHostedVless = true` skips WARP hairpin and starts at Geph5
        val cfWorkerExitPlan = com.arena.vpn.service.ShroudlyChainPlanner.buildForVlessToAether(
            settings = settings.copy(engineMode = CoreEngineMode.VLESS_ENGINE, vlessConnectionMode = VlessConnectionMode.VLESS_TO_AETHER),
            activeProfile = starter.profiles.first(),
            vlessLocalSocksPort = 43210,
            vlessRemark = "CF-Worker",
            cloudflareHostedVless = true
        )
        assertEquals(AetherProtocol.GEPH_ONLY, cfWorkerExitPlan.steps.first().candidateProfile.protocol)
        assertFalse(cfWorkerExitPlan.steps.any { it.id == "vless_to_warp_h2" || it.id == "vless_to_gool_h2" })
    }
}
