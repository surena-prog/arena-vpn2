package com.arena.vpn

import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.CachedEndpointEntry
import com.arena.vpn.model.CachedNetworkSlot
import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.CoreLogItem
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.model.ShroudlyBlockCheckPack
import com.arena.vpn.model.ShroudlyChainMode
import com.arena.vpn.model.ShroudlyDetourHelper
import com.arena.vpn.model.ShroudlyDnsMode
import com.arena.vpn.model.ShroudlyFallbackAction
import com.arena.vpn.model.ShroudlyStrategyPreset
import com.arena.vpn.model.ShroudlyNativePresets
import com.arena.vpn.model.TorBridgeMode
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.arena.vpn.shroudly.MultiRaceDohForwarder
import com.arena.vpn.ui.LogStreamMerger
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.service.ShroudlyChainPlanner
import com.arena.vpn.shroudly.ShroudlyCustomDnsClient
import com.arena.vpn.shroudly.ShroudlyCustomDnsSpec
import com.arena.vpn.shroudly.ShroudlyDnsCache
import com.arena.vpn.shroudly.ShroudlyDnsWire
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.model.ShroudlyEvent
import com.arena.vpn.shroudly.ShroudlyIpBlockDetector
import com.arena.vpn.shroudly.ShroudlyLearnedStore
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.util.Socks5Auth
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class ShroudlySuiteTest {

    @Test(timeout = 10_000)
    fun dohRaceCancellationDoesNotEscapeLookupOrRunQueuedAttempt() {
        val doh = MultiRaceDohForwarder { }
        doh.setStandbyMode(true) // No public DNS or warm-up in this regression.
        val queued = java.util.concurrent.LinkedBlockingQueue<Runnable>()
        val escaped = java.util.concurrent.atomic.AtomicReference<Throwable?>()
        val interrupted = java.util.concurrent.atomic.AtomicBoolean()
        val attempted = java.util.concurrent.atomic.AtomicBoolean()
        val route = MultiRaceDohForwarder.defaultRoutes().first()
        doh.start()
        val lookup = Thread {
            try {
                assertNull(doh.raceRoutes(listOf(route), java.util.concurrent.Executor { queued.offer(it) },
                    System.nanoTime() / 1_000_000L + 5_000) {
                    attempted.set(true)
                    byteArrayOf(1)
                })
                interrupted.set(Thread.currentThread().isInterrupted)
            } catch (t: Throwable) { escaped.set(t) }
        }
        try {
            lookup.start()
            val late = queued.poll(3, TimeUnit.SECONDS)
            assertNotNull(late)
            lookup.interrupt()
            lookup.join(3_000)
            assertFalse(lookup.isAlive)
            assertNull(escaped.get())
            assertTrue(interrupted.get())
            late!!.run()
            assertFalse(attempted.get())
        } finally {
            lookup.interrupt()
            lookup.join(3_000)
            doh.stop()
        }
    }

    @Test(timeout = 10_000)
    fun dohRaceInterruptedWorkerPublishesFailureWithoutUncaughtException() {
        val doh = MultiRaceDohForwarder { }
        doh.setStandbyMode(true)
        val escaped = java.util.concurrent.atomic.AtomicReference<Throwable?>()
        val interruptPreserved = java.util.concurrent.atomic.AtomicBoolean()
        val executor = Executors.newSingleThreadExecutor { task ->
            Thread(task).apply { uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, t -> escaped.set(t) } }
        }
        doh.start()
        try {
            assertNull(doh.raceRoutes(listOf(MultiRaceDohForwarder.defaultRoutes().first()), executor,
                System.nanoTime() / 1_000_000L + 5_000) {
                Thread.currentThread().interrupt()
                // Models interrupted I/O returning to the result publication path.
                throw InterruptedException("test cancellation")
            })
            // A second task observes that the pool remains usable; ThreadPoolExecutor
            // itself may clear interrupt status between tasks, so test preservation
            // separately with a synchronous executor below.
            executor.submit { }.get(3, TimeUnit.SECONDS)
            assertNull(escaped.get())
            val caller = Thread {
                doh.raceRoutes(listOf(MultiRaceDohForwarder.defaultRoutes().first()),
                    java.util.concurrent.Executor { it.run() }, System.nanoTime() / 1_000_000L + 5_000) {
                    throw InterruptedException("test cancellation")
                }
                interruptPreserved.set(Thread.currentThread().isInterrupted)
            }
            caller.start()
            caller.join(3_000)
            assertFalse(caller.isAlive)
            assertTrue(interruptPreserved.get())
        } finally {
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(3, TimeUnit.SECONDS))
            doh.stop()
        }
    }

    @Test(timeout = 10_000)
    fun dohRaceStillReturnsSuccessfulAnswer() {
        val doh = MultiRaceDohForwarder { }
        doh.setStandbyMode(true)
        doh.start()
        try {
            val route = MultiRaceDohForwarder.defaultRoutes().first()
            val answer = byteArrayOf(1, 2, 3)
            val got = doh.raceRoutes(listOf(route), java.util.concurrent.Executor { it.run() },
                System.nanoTime() / 1_000_000L + 5_000) { answer }
            assertEquals(route, got?.first)
            assertArrayEquals(answer, got?.second)
        } finally { doh.stop() }
    }

    @Test
    fun nativeExtractionRejectsSameSizeOldOrCorruptLibrary() {
        val file = File.createTempFile("native-entry", ".so")
        val expected = byteArrayOf(1, 2, 3, 4)
        val crc = java.util.zip.CRC32().apply { update(expected) }.value
        try {
            file.writeBytes(expected)
            assertTrue(ShroudlyNative.matchesInstalledEntry(file, 4L, crc))
            file.writeBytes(byteArrayOf(4, 3, 2, 1)) // same length, different APK content
            assertFalse(ShroudlyNative.matchesInstalledEntry(file, 4L, crc))
            assertFalse(ShroudlyNative.matchesInstalledEntry(file, 3L, crc))
            assertFalse(ShroudlyNative.matchesInstalledEntry(file, 4L, -1L))
            file.delete()
            assertFalse(ShroudlyNative.matchesInstalledEntry(file, 4L, crc))
        } finally { file.delete() }
    }

    @Test
    fun kotlinWebSocketMaskRejectsOverflowAndKeepsSliceSemantics() {
        val bytes = byteArrayOf(0, 1, 2, 3, 4, 5, 6)
        val original = bytes.copyOf()
        val key = byteArrayOf(7, 8, 9, 10)
        for ((offset, length) in listOf(Int.MAX_VALUE to Int.MAX_VALUE, 1 to Int.MAX_VALUE,
            -1 to 2, 8 to 1, 0 to -1)) {
            ShroudlyNative.wsXorMask(bytes, offset, length, key)
            assertArrayEquals(original, bytes)
        }
        ShroudlyNative.wsXorMask(bytes, 1, 5, key)
        assertArrayEquals(byteArrayOf(0, 6, 10, 10, 14, 2, 6), bytes)
        ShroudlyNative.wsXorMask(bytes, 1, 5, key)
        assertArrayEquals(original, bytes)
    }

    @Test
    fun blockCheckRequestIdsAndMeasuredEvidenceAreRequired() {
        val done = ShroudlyEvent.parseLine(
            """{"type":"blockcheck","id":72,"stage":"done","scope":"aaaaaaaaaaaaaaaa","recommended":"split2","opened":1,"total":2,"elapsed_ms":1000}"""
        ) as ShroudlyEvent.BlockCheck
        assertTrue(done.belongsToRequest(72))
        assertFalse(done.belongsToRequest(71)) // timed-out predecessor cannot complete this request
        assertFalse(done.copy(requestId = 0).belongsToRequest(72)) // legacy event
        assertFalse(done.belongsToRequest(0))
        assertTrue(done.canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertTrue(done.copy(elapsedMs = 34_999).canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.copy(opened = 0).canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.copy(opened = 3).canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.copy(elapsedMs = 35_001).canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        val busy = ShroudlyEvent.parseLine(
            """{"type":"blockcheck","id":73,"stage":"done","interrupted":true,"recommended":"","error":"BlockCheck busy or unavailable"}"""
        ) as ShroudlyEvent.BlockCheck
        assertTrue(busy.belongsToRequest(73))
        assertFalse(busy.canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertEquals("BlockCheck busy or unavailable", busy.error)
    }

    @Test
    fun nativePresetCatalogMatchesShippingSourceAndCustomFormatFailsClosed() {
        val root = generateSequence(File(System.getProperty("user.dir")!!)) { it.parentFile }
            .first { File(it, "core/shroudly/src/strategy.c").isFile }
        val source = File(root, "core/shroudly/src/strategy.c").readText()
        val definitions = Regex("""add\("([^"]+)",\s*"([^"]+)"\);""").findAll(source)
            .map { it.groupValues[1] to it.groupValues[2] }.toList()
        assertEquals(37, definitions.size)
        assertEquals(definitions, ShroudlyNativePresets.entries.map { it.name to it.spec })
        assertNull(ShroudlyEngineSession.validateCustomStrategySpec("  ").getOrThrow())
        assertEquals("split(sni)", ShroudlyEngineSession.validateCustomStrategySpec(" split(sni) ").getOrThrow())
        assertTrue(ShroudlyEngineSession.validateCustomStrategySpec("split(sni); bad").isFailure)
        assertTrue(ShroudlyEngineSession.validateCustomStrategySpec("x".repeat(241)).isFailure)
        // This is only the Kotlin prefilter; grammar remains validated by C at engine startup.
        assertEquals("unknown(sni)", ShroudlyEngineSession.validateCustomStrategySpec("unknown(sni)").getOrThrow())
    }

    @Test
    fun customBlockCheckHostValidationRejectsLocalAndMalformedInput() {
        assertEquals(listOf("example.org", "example.net"), ShroudlyEngineSession.validateCustomBlockCheckHosts(" Example.ORG,example.net ").getOrThrow())
        for (bad in listOf("", "127.0.0.1", "router.local", "localhost", "example.org:443", "-bad.org", "a..org", "ok.org,", "ok.org,ok.org", List(9) { "host$it.org" }.joinToString(","))) {
            assertTrue(bad, ShroudlyEngineSession.validateCustomBlockCheckHosts(bad).isFailure)
        }
    }

    @Test
    fun learnedRemovalChecksVersionPersistsAndFencesLateEvents() {
        val dir = java.nio.file.Files.createTempDirectory("learned-forget-").toFile()
        try {
            val file = File(dir, "learned.txt")
            val store = ShroudlyLearnedStore(file)
            val scope = "aaaaaaaaaaaaaaaa"
            store.remember("a.example", "split(sni)", scope, 1_000L)
            store.remember("b.example", "fake", scope, 2_000L)
            val original = store.snapshot().first { it.host == "a.example" }
            store.remember("a.example", "fake", scope, 3_000L)
            assertFalse(store.forgetIfUnchanged(original))
            val current = store.snapshot().first { it.host == "a.example" }
            assertTrue(store.forgetIfUnchanged(current))
            store.remember("a.example", "split(sni)", scope, 4_000L) // queued old session event
            assertEquals(listOf("b.example"), store.snapshot().map { it.host })
            val reloaded = ShroudlyLearnedStore(file)
            assertEquals(listOf("b.example"), reloaded.snapshot().map { it.host })
            reloaded.remember("a.example", "fake", scope, 5_000L) // a new session may learn again
            assertEquals(2, reloaded.count())
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun measuredBlockCheckMappingsMatchShippingNativeDslExactly() {
        // Prevent an approximate alias from applying a different technique than was measured.
        val root = generateSequence(File(System.getProperty("user.dir")!!)) { it.parentFile }
            .first { File(it, "core/shroudly/src/strategy.c").isFile }
        val source = File(root, "core/shroudly/src/strategy.c").readText()
        val definitions = Regex("""add\("([^"]+)",\s*"([^"]+)"\);""").findAll(source)
        var checked = 0
        for (entry in definitions) {
            val name = entry.groupValues[1]
            val mapped = ShroudlyStrategyPreset.fromMeasuredC11Name(name) ?: continue
            assertEquals(name, entry.groupValues[2], mapped.spec)
            checked++
        }
        assertTrue(checked >= 12)
        assertEquals(ShroudlyStrategyPreset.DNS_ONLY, ShroudlyStrategyPreset.fromMeasuredC11Name("none"))
        for (name in listOf("auto", "unknown", "split-tlsrec", "split-disorder-tlsrec", "disoob-sni", "split-sni")) {
            assertNull(ShroudlyStrategyPreset.fromMeasuredC11Name(name))
        }
    }


    @Test
    fun configuredDirectDomainsReachExitCandidatesWithoutChangingAdvancedProfileRules() {
        val raw = "*.One.Example, TWO.EXAMPLE.;one.example https://url.example/x bad.example:443 192.0.2.0/24"
        val domains = ShroudlyEngineSession.cleanDirectDomains(raw)
        assertEquals(listOf("one.example", "two.example"), domains)
        assertEquals(24, ShroudlyEngineSession.cleanDirectDomains((0..30).joinToString(",") { "d$it.example" }).size)
        val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, routeDirect = "profile.example,203.0.113.0/24,port:8443")
        val dir = Files.createTempDirectory("shroudly-explicit-routes").toFile()
        try {
            for (enabled in listOf(false, true)) for (mode in listOf(ShroudlyChainMode.WARP,
                ShroudlyChainMode.GEPH, ShroudlyChainMode.PSIPHON, ShroudlyChainMode.TOR,
                ShroudlyChainMode.ACTIVE_AETHER_PROFILE)) {
                val settings = GlobalSettings(engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    shroudlyChainMode = mode, shroudlyBypassDomesticIr = enabled, shroudlyDirectDomains = raw)
                val plan = ShroudlyChainPlanner.buildForShroudlyMode(settings, profile, 43120, wifiModemGuard = true)
                for (candidate in plan.steps.map { it.candidateProfile } + plan.baseProfile) {
                    val rules = candidate.routeDirect.split(',')
                    assertTrue(rules.containsAll(domains))
                    assertFalse(rules.any { it.contains("url.example") || it.contains("bad.example") })
                    assertEquals(enabled, candidate.domesticIrDirect)
                    if (mode == ShroudlyChainMode.ACTIVE_AETHER_PROFILE) {
                        assertTrue(rules.containsAll(profile.routeDirect.split(',')))
                    }
                    val args = AetherCommandBuilder.build(candidate, settings, dir, dir.absolutePath, writeSideEffects = false).cliArgs
                    val at = args.indexOf("--route-direct")
                    assertTrue(at >= 0)
                    assertTrue(args[at + 1].split(',').containsAll(domains))
                    val geph = ShroudlyChainPlanner.gephEdgePolicy(candidate, settings, true)
                    assertTrue(geph.directDomains.containsAll(domains))
                    assertFalse(geph.directDomains.any { '/' in it || ':' in it })
                }
                assertTrue(ShroudlyChainPlanner.configurationPreview(settings, profile).contains("one.example,two.example"))
            }
            val wrapped = ShroudlyChainPlanner.buildForProfileFrontEnd(profile, GlobalSettings(), 43120)
            assertTrue(wrapped.steps.all { it.candidateProfile.routeDirect == profile.routeDirect })
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun carrierRoutingIsEmptyWhileVlessExitOwnsExplicitAndDomesticPolicy() {
        val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H3, domesticIrDirect = true,
            routeDirect = "profile.example,203.0.113.0/24,port:8443", routeBlock = "block.example", blockAdsAndTrackers = true)
        for (hop in com.arena.vpn.model.VlessAetherHop.entries) for (enabled in listOf(false, true)) {
            val settings = GlobalSettings(engineMode = CoreEngineMode.VLESS_ENGINE,
                vlessConnectionMode = com.arena.vpn.model.VlessConnectionMode.VLESS_TO_AETHER,
                vlessLabAetherHop = hop, shroudlyBypassDomesticIr = enabled,
                shroudlyDirectDomains = "one.example,two.example", shroudlyAdBlockEnabled = true)
            for (frontPort in listOf(0, 43120)) for (wifi in listOf(false, true)) {
                val bridge = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(settings, profile, frontPort, wifiModemGuard = wifi)
                assertTrue(bridge.isNotEmpty())
                assertTrue(bridge.all { !it.candidateProfile.domesticIrDirect && it.candidateProfile.routeDirect.isEmpty() &&
                    !it.candidateProfile.blockAdsAndTrackers && it.candidateProfile.routeBlock.isEmpty() })
            }
            val carrier = ShroudlyChainPlanner.gephEdgePolicy(profile, settings, false)
            assertFalse(carrier.domesticDirect)
            assertTrue(carrier.directDomains.isEmpty())
            assertFalse(carrier.blockAds)
            val edge = ShroudlyChainPlanner.gephEdgePolicy(profile, settings, true)
            assertTrue(edge.directDomains.containsAll(listOf("one.example", "two.example", "profile.example")))
            assertTrue(edge.blockAds)
            for (mode in listOf(com.arena.vpn.model.VlessConnectionMode.VLESS_TO_AETHER,
                com.arena.vpn.model.VlessConnectionMode.SHROUDLY_VLESS_AETHER)) {
                val exit = ShroudlyChainPlanner.buildForVlessToAether(settings.copy(vlessConnectionMode = mode), profile, 43121, "fixture")
                assertTrue(exit.steps.isNotEmpty())
                for (step in exit.steps) {
                    assertEquals(enabled, step.candidateProfile.domesticIrDirect)
                    val rules = step.candidateProfile.routeDirect.split(',')
                    assertTrue(rules.containsAll(listOf("one.example", "two.example")))
                    if (hop == com.arena.vpn.model.VlessAetherHop.ACTIVE_PROFILE) {
                        assertTrue(rules.containsAll(profile.routeDirect.split(',')))
                    }
                }
            }
        }
    }


    @Test
    fun shroudlyExitCandidatesHonorDomesticToggleAndGeneratedRouteFlags() {
        val dir = Files.createTempDirectory("shroudly-routing-policy").toFile()
        try {
            val modes = listOf(ShroudlyChainMode.WARP, ShroudlyChainMode.GEPH,
                ShroudlyChainMode.PSIPHON, ShroudlyChainMode.TOR, ShroudlyChainMode.ACTIVE_AETHER_PROFILE)
            for (enabled in listOf(false, true)) for (mode in modes) for (wifi in listOf(false, true)) {
                val settings = GlobalSettings(engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    shroudlyChainMode = mode, shroudlyBypassDomesticIr = enabled,
                    language = com.arena.vpn.model.AppLanguage.ENGLISH)
                // In Shroudly mode its toggle wins over the saved profile's opposite default.
                val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, domesticIrDirect = !enabled)
                val cached = CachedNetworkSlot(networkHash = "aaaaaaaaaaaaaaaa", networkLabel = "fixture",
                    bestEndpoints = listOf(CachedEndpointEntry("162.159.198.2:443", AetherProtocol.MASQUE_H3,
                        rttMs = 48L, lastSuccessEpochMs = 1_000L)))
                val plan = ShroudlyChainPlanner.buildForShroudlyMode(settings, profile, 43120,
                    cachedSlot = cached, wifiModemGuard = wifi, nowMs = 2_000L)
                assertEquals(enabled, plan.baseProfile.domesticIrDirect)
                assertTrue(plan.steps.isNotEmpty())
                for (step in plan.steps) {
                    assertEquals("$mode ${step.id}", enabled, step.candidateProfile.domesticIrDirect)
                    // Geph runtime consumes the candidate directly; other exits use these CLI flags.
                    for (sideEffects in listOf(false, true)) {
                        val args = AetherCommandBuilder.build(step.candidateProfile, settings, dir,
                            dir.absolutePath, writeSideEffects = sideEffects).cliArgs
                        val at = args.indexOf("--route-direct")
                        val routes = if (at < 0) emptyList() else args[at + 1].split(',')
                        assertEquals("$mode ${step.id} sideEffects=$sideEffects", enabled, "ir" in routes)
                    }
                }
                val preview = ShroudlyChainPlanner.configurationPreview(settings, profile)
                assertTrue(preview.contains("not a live or executable command"))
                assertTrue(preview.contains("domestic-direct: ${if (enabled) "on" else "off"}; owner: exit engine"))
                assertFalse(preview.contains("--port 1"))
            }
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun profileFrontEndKeepsProfileRoutingPolicyAndPreviewDoesNotInventNativeFlags() {
        for (enabled in listOf(false, true)) {
            val settings = GlobalSettings(shroudlyBypassDomesticIr = !enabled)
            val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H3, domesticIrDirect = enabled)
            val plan = ShroudlyChainPlanner.buildForProfileFrontEnd(profile, settings, 43121)
            assertEquals(enabled, plan.baseProfile.domesticIrDirect)
            assertTrue(plan.steps.isNotEmpty())
            assertTrue(plan.steps.all { it.candidateProfile.domesticIrDirect == enabled })
        }
        val direct = GlobalSettings(engineMode = CoreEngineMode.SHROUDLY_DIRECT,
            shroudlyChainMode = ShroudlyChainMode.DIRECT, shroudlyBypassDomesticIr = false,
            shroudlyDnsStrict = true, shroudlyDnsMode = ShroudlyDnsMode.MULTI_RACE_DOH,
            shroudlyDirectDomains = "one.example,two.example", language = com.arena.vpn.model.AppLanguage.ENGLISH)
        val preview = ShroudlyChainPlanner.configurationPreview(direct, ArenaProfile())
        assertTrue(preview.contains("effective strict: false"))
        assertTrue(preview.contains("one.example,two.example"))
        assertTrue(preview.contains("does not hide your IP"))
        assertFalse(preview.contains("--direct"))
        assertFalse(preview.contains("--dns-strict"))
        val invalidDns = ShroudlyChainPlanner.configurationPreview(
            direct.copy(shroudlyDnsMode = ShroudlyDnsMode.CUSTOM_DOH, shroudlyCustomDnsServer = ""), ArenaProfile())
        assertTrue(invalidDns.contains("invalid custom configuration"))
    }


    @Test
    fun unreachableAlertsUseEventScopeAndResetEvidenceOnRoam() {
        val detector = ShroudlyIpBlockDetector(listOf("Telegram 149.154.160.0/20"))
        val first = ShroudlyEvent.parseLine(
            """{"type":"unreachable","host":"149.154.167.50","stage":"connect","raw":true,"port":443,"scope":"aaaaaaaaaaaaaa11"}"""
        ) as ShroudlyEvent.HostEvent
        assertTrue(ShroudlyLearnedStore.isValidScope(first.scope))
        val second = first.copy(host = "149.154.167.91")
        detector.setNetworkScope("aaaaaaaaaaaaaa11")
        assertNull(detector.evaluateScopedHostEvent(first.copy(scope = null), true, 1000L))
        assertNull(detector.evaluateScopedHostEvent(first.copy(scope = "bad scope"), true, 1000L))
        assertNull(detector.evaluateScopedHostEvent(first, true, 1000L))
        detector.setNetworkScope("bbbbbbbbbbbbbb22")
        assertNull(detector.evaluateScopedHostEvent(second, true, 2000L)) // late A event
        assertNull(detector.evaluateScopedHostEvent(second.copy(scope = "bbbbbbbbbbbbbb22"), true, 3000L))
        detector.setNetworkScope("bbbbbbbbbbbbbb22") // same scope preserves B evidence
        assertNotNull(detector.evaluateScopedHostEvent(first.copy(scope = "bbbbbbbbbbbbbb22"), true, 4000L))
        assertNull(detector.evaluateScopedHostEvent(second.copy(scope = "bbbbbbbbbbbbbb22"), true, 5000L))
        detector.setNetworkScope("aaaaaaaaaaaaaa11") // A's old evidence and B's notification dedup are gone
        assertNull(detector.evaluateScopedHostEvent(first, true, 6000L))
        assertNotNull(detector.evaluateScopedHostEvent(second, true, 7000L))
    }



    @Test
    fun adblockAcknowledgementsRequireMatchingIdPhaseAndPositiveVerdict() {
        val check = com.arena.vpn.shroudly.ShroudlyAdblockRequest(41L, false)
        val ok = ShroudlyEvent.AdblockCheck(true, 10002L, null, 41L, false)
        assertFalse(check.accept(ok.copy(requestId = 40L)))
        assertFalse(check.accept(ok.copy(requestId = 0L))) // legacy/delayed response
        assertFalse(check.accept(ok.copy(applied = true)))
        assertFalse(check.future.isDone)
        assertTrue(check.accept(ok))
        assertEquals(10002L, check.await(0))
        val apply = com.arena.vpn.shroudly.ShroudlyAdblockRequest(42L, true)
        assertFalse(apply.accept(ok))
        val applied = ShroudlyEvent.parseLine(
            """{"type":"adblock_apply","id":42,"ok":true,"entries":10002}"""
        ) as ShroudlyEvent.AdblockCheck
        assertTrue(applied.applied)
        assertTrue(apply.accept(applied))
        assertEquals(10002L, apply.await(0))
        val timeout = com.arena.vpn.shroudly.ShroudlyAdblockRequest(43L, false)
        assertTrue(runCatching { timeout.await(0) }.exceptionOrNull() is java.util.concurrent.TimeoutException)
        val stopped = com.arena.vpn.shroudly.ShroudlyAdblockRequest(44L, false)
        stopped.future.completeExceptionally(IllegalStateException("stopped"))
        assertTrue(runCatching { stopped.await(0) }.isFailure)
        val rejected = com.arena.vpn.shroudly.ShroudlyAdblockRequest(45L, false)
        assertTrue(rejected.accept(ok.copy(ok = false, requestId = 45L, error = "not an ad list")))
        assertTrue(runCatching { rejected.await(0) }.isFailure)
        val empty = com.arena.vpn.shroudly.ShroudlyAdblockRequest(46L, true)
        assertTrue(empty.accept(ok.copy(requestId = 46L, applied = true, entries = 0)))
        assertTrue(runCatching { empty.await(0) }.isFailure)
    }

    @Test
    fun adblockStagingValidationAndAtomicPromotionPreserveOtherFiles() {
        val dir = Files.createTempDirectory("shroudly-adblock-stage").toFile()
        try {
            val active = File(dir, "active.txt").apply { writeText("previous valid file") }
            val invalid = File.createTempFile("candidate-", ".new", dir).apply { writeText("# comment\n".repeat(200)) }
            assertTrue(runCatching { ShroudlyAdBlocker.validateStagingLocally(invalid) }.isFailure)
            assertEquals("previous valid file", active.readText())
            val valid = File.createTempFile("candidate-", ".new", dir)
            valid.bufferedWriter().use { out ->
                repeat(10_000) { out.write("ads$it.fixture-example.org\n") }
                out.write("doubleclick.net\ngooglesyndication.com\n")
            }
            assertEquals(10002L, ShroudlyAdBlocker.validateStagingLocally(valid))
            val untouched = File.createTempFile("candidate-", ".new", dir).apply { writeText("other operation") }
            ShroudlyAdBlocker.promoteStagingFile(valid, active)
            assertFalse(valid.exists())
            assertTrue(active.readText().contains("doubleclick.net"))
            assertEquals("other operation", untouched.readText())
            val before = active.readBytes()
            assertTrue(runCatching { ShroudlyAdBlocker.promoteStagingFile(File(dir, "missing"), active) }.isFailure)
            assertTrue(before.contentEquals(active.readBytes()))
            // Failed atomic move must not fall back to overwriting/copying the target.
            val candidate = File.createTempFile("candidate-", ".new", dir).apply { writeBytes(before) }
            val targetDirectory = File(dir, "nonempty").apply { mkdirs() }
            File(targetDirectory, "keep").writeText("keep")
            assertTrue(runCatching { ShroudlyAdBlocker.promoteStagingFile(candidate, targetDirectory) }.isFailure)
            assertTrue(candidate.exists())
            assertEquals("keep", File(targetDirectory, "keep").readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test(timeout = 10_000)
    fun adblockUpdatesAreExclusiveAndFailuresReleaseOwnership() {
        val worker = Executors.newSingleThreadExecutor()
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        try {
            val first = worker.submit {
                ShroudlyAdBlocker.withExclusiveUpdate {
                    entered.countDown()
                    assertTrue(release.await(3, TimeUnit.SECONDS))
                }
            }
            assertTrue(entered.await(3, TimeUnit.SECONDS))
            assertTrue(runCatching { ShroudlyAdBlocker.withExclusiveUpdate { error("must not enter") } }
                .exceptionOrNull()?.message == "AdBlock update already in progress")
            release.countDown()
            first.get(3, TimeUnit.SECONDS)
            assertTrue(runCatching { ShroudlyAdBlocker.withExclusiveUpdate { error("download failed") } }.isFailure)
            assertEquals(7, ShroudlyAdBlocker.withExclusiveUpdate { 7 })
        } finally {
            release.countDown()
            worker.shutdownNow()
            assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS))
        }
    }



    @Test
    fun tlsBypassLearningUsesEventScopeInsteadOfCurrentNetwork() {
        val dir = Files.createTempDirectory("shroudly-tls-scope").toFile()
        try {
            val store = ShroudlyLearnedStore(File(dir, "tls"))
            val event = ShroudlyEvent.parseLine(
                """{"type":"bypass","host":"example.com","strategy":"split2","scope":"aaaaaaaaaaaaaaaa"}"""
            ) as ShroudlyEvent.HostEvent
            assertFalse(event.raw)
            store.rememberTlsEvent(event, 1_000L)
            assertEquals(listOf("LEARNN aaaaaaaaaaaaaaaa example.com split2 1"),
                store.replayCommands("aaaaaaaaaaaaaaaa", 2_000L))
            assertTrue(store.replayCommands("bbbbbbbbbbbbbbbb", 2_000L).isEmpty())
            for (scope in listOf(null, "", "invalid", "AAAAAAAAAAAAAAAA")) {
                store.rememberTlsEvent(event.copy(scope = scope, host = "ignored.example"), 1_000L)
            }
            store.rememberTlsEvent(event.copy(kind = "cut", host = "cut.example"), 1_000L)
            store.rememberTlsEvent(event.copy(raw = true, host = "raw.example"), 1_000L)
            assertEquals(1, store.count())
            store.rememberTlsEvent(event.copy(scope = "*", host = "global.example"), 1_000L)
            assertEquals(listOf("LEARN global.example split2 1"), store.replayCommands(null, 2_000L))
        } finally {
            dir.deleteRecursively()
        }
    }



    @Test
    fun blockCheckLearningUsesNativeScopeAndRequiresValidProvenance() {
        val dir = Files.createTempDirectory("shroudly-blockcheck-scope").toFile()
        try {
            val store = ShroudlyLearnedStore(File(dir, "tls"))
            val event = ShroudlyEvent.parseLine(
                """{"type":"blockcheck","stage":"host","scope":"aaaaaaaaaaaaaaaa","host":"example.com","ok":true,"strategy":"split2"}"""
            ) as ShroudlyEvent.BlockCheck
            store.rememberBlockCheckEvent(event, 1_000L)
            assertEquals(listOf("LEARNN aaaaaaaaaaaaaaaa example.com split2 1"),
                store.replayCommands("aaaaaaaaaaaaaaaa", 2_000L))
            assertTrue(store.replayCommands("bbbbbbbbbbbbbbbb", 2_000L).isEmpty())
            for (scope in listOf(null, "invalid", "AAAAAAAAAAAAAAAA")) {
                store.rememberBlockCheckEvent(event.copy(scope = scope, host = "ignored.example"), 1_000L)
            }
            store.rememberBlockCheckEvent(event.copy(interrupted = true, host = "canceled.example"), 1_000L)
            store.rememberBlockCheckEvent(event.copy(ok = false, host = "failed.example"), 1_000L)
            store.rememberBlockCheckEvent(event.copy(strategy = "none", host = "plain.example"), 1_000L)
            store.rememberBlockCheckEvent(event.copy(stage = "done", host = "done.example"), 1_000L)
            assertEquals(1, store.count())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun blockCheckRecommendationsRejectInterruptedOrChangedNetworks() {
        val done = ShroudlyEvent.parseLine(
            """{"type":"blockcheck","stage":"done","scope":"aaaaaaaaaaaaaaaa","recommended":"split2","opened":1,"total":1,"elapsed_ms":4,"interrupted":false}"""
        ) as ShroudlyEvent.BlockCheck
        assertTrue(done.canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.canApplyRecommendation("bbbbbbbbbbbbbbbb", false))
        assertFalse(done.canApplyRecommendation("aaaaaaaaaaaaaaaa", true)) // A -> B -> A
        assertFalse(done.copy(interrupted = true).canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.copy(scope = null).canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.copy(recommended = "").canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertFalse(done.copy(stage = "host").canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
        assertTrue(done.copy(scope = "*").canApplyRecommendation(null, false))
        val canceled = ShroudlyEvent.parseLine(
            """{"type":"blockcheck","stage":"done","scope":"aaaaaaaaaaaaaaaa","recommended":"","interrupted":true}"""
        ) as ShroudlyEvent.BlockCheck
        assertTrue(canceled.interrupted)
        assertFalse(canceled.canApplyRecommendation("aaaaaaaaaaaaaaaa", false))
    }



    @Test
    fun networkReplayOrdersScopeRefreshAndBothStoresAndSkipsDuplicateReplay() {
        val dir = Files.createTempDirectory("shroudly-replay").toFile()
        try {
            val tls = ShroudlyLearnedStore(File(dir, "tls"))
            val raw = ShroudlyLearnedStore(File(dir, "raw"))
            val a = "aaaaaaaaaaaaaaaa"
            val b = "bbbbbbbbbbbbbbbb"
            tls.remember("global.example", "split2", null, 1_000L)
            tls.remember("a.example", "split2", a, 1_000L)
            tls.remember("b.example", "disorder2", b, 1_000L)
            raw.remember("203.0.113.9", "raw-split2", a, 1_000L)
            raw.remember("203.0.113.10", "raw-disorder2", b, 1_000L)
            val replay = com.arena.vpn.shroudly.ShroudlyNetworkReplay()
            val batches = mutableListOf<List<String>>()
            val write: (List<String>) -> Boolean = { batches.add(it); true }
            val refresh = ShroudlyEngineSession.buildPhysicalNetworkRoamCommands(true)
            assertTrue(replay.enqueue(a, refresh, tls, raw, 2_000L, write))
            assertEquals(listOf("NET $a") + refresh + tls.replayCommands(a, 2_000L) +
                raw.replayCommands(a, 2_000L), batches.single())
            assertFalse(batches.single().any { it.contains("b.example") || it.contains("203.0.113.10") })
            assertTrue(replay.enqueue(a, refresh, tls, raw, 2_000L, write))
            assertEquals(refresh, batches.last()) // repeated callback must not reset live learning
            assertTrue(replay.enqueue(a, emptyList(), tls, raw, 2_000L, write))
            assertEquals(2, batches.size)
            assertTrue(replay.enqueue(b, refresh, tls, raw, 2_000L, write))
            assertEquals(listOf("NET $b") + refresh + tls.replayCommands(b, 2_000L) +
                raw.replayCommands(b, 2_000L), batches.last())
            assertFalse(batches.last().any { it.contains("a.example") || it.contains("203.0.113.9") })
            assertTrue(replay.enqueue(null, refresh, tls, raw, 2_000L, write))
            assertEquals(listOf("NET *") + refresh + listOf("LEARN global.example split2 1"), batches.last())
            // A new pipe/native run must receive state even if the scope did not change.
            replay.reset()
            assertTrue(replay.enqueue(null, emptyList(), tls, raw, 2_000L, write))
            assertEquals(listOf("NET *", "LEARN global.example split2 1"), batches.last())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun networkReplayRetriesAfterPartialWriteEvenWhenReturningToPreviousScope() {
        val dir = Files.createTempDirectory("shroudly-replay-failure").toFile()
        try {
            val tls = ShroudlyLearnedStore(File(dir, "tls"))
            val raw = ShroudlyLearnedStore(File(dir, "raw"))
            val replay = com.arena.vpn.shroudly.ShroudlyNetworkReplay()
            val a = "aaaaaaaaaaaaaaaa"
            val b = "bbbbbbbbbbbbbbbb"
            var written = emptyList<String>()
            val accept: (List<String>) -> Boolean = { written = it; true }
            assertTrue(replay.enqueue(a, emptyList(), tls, raw, 0L, accept))
            assertFalse(replay.enqueue(b, listOf("DNS-CLEAR"), tls, raw, 0L) {
                assertEquals("NET $b", it.first()) // pretend only this prefix reached native
                false
            })
            assertTrue(replay.enqueue(a, emptyList(), tls, raw, 0L, accept))
            assertEquals(listOf("NET $a"), written)
            assertFalse(replay.enqueue(b, emptyList(), tls, raw, 0L) { false })
            assertTrue(replay.enqueue(b, emptyList(), tls, raw, 0L, accept))
            assertEquals(listOf("NET $b"), written)
            assertTrue(replay.enqueue("invalid\nNET injected", emptyList(), tls, raw, 0L, accept))
            assertEquals(listOf("NET *"), written)
        } finally {
            dir.deleteRecursively()
        }
    }



    @Test
    fun rawLearningUsesEventScopeAndRejectsMissingProvenance() {
        val dir = Files.createTempDirectory("shroudly-raw-scope").toFile()
        try {
            val store = ShroudlyLearnedStore(File(dir, "raw.txt"))
            val event = ShroudlyEvent.parseLine(
                """{"type":"bypass","host":"203.0.113.9","strategy":"raw-split2","raw":true,"scope":"aaaaaaaaaaaaaaaa"}"""
            ) as ShroudlyEvent.HostEvent
            assertEquals("aaaaaaaaaaaaaaaa", event.scope)
            store.rememberRawEvent(event, 1_000L)
            assertEquals(listOf("LEARNN aaaaaaaaaaaaaaaa 203.0.113.9 raw-split2 1"),
                store.replayCommands("aaaaaaaaaaaaaaaa", 2_000L))
            assertTrue(store.replayCommands("bbbbbbbbbbbbbbbb", 2_000L).isEmpty())
            store.rememberRawEvent(event.copy(scope = "bbbbbbbbbbbbbbbb", strategy = "raw-disorder2"), 1_000L)
            assertEquals(listOf("LEARNN bbbbbbbbbbbbbbbb 203.0.113.9 raw-disorder2 1"),
                store.replayCommands("bbbbbbbbbbbbbbbb", 2_000L))
            for (scope in listOf(null, "", "invalid", "AAAAAAAAAAAAAAAA", "* injected")) {
                store.rememberRawEvent(event.copy(scope = scope, host = "ignored.example"), 1_000L)
            }
            store.rememberRawEvent(event.copy(kind = "blocked", host = "blocked.example"), 1_000L)
            store.rememberRawEvent(event.copy(raw = false, host = "tls.example"), 1_000L)
            assertEquals(2, store.count())
            store.rememberRawEvent(event.copy(scope = "*", host = "global.example"), 1_000L)
            assertEquals(listOf("LEARN global.example raw-split2 1"), store.replayCommands(null, 2_000L))
            val reloaded = ShroudlyLearnedStore(File(dir, "raw.txt"))
            assertEquals(store.replayCommands("aaaaaaaaaaaaaaaa", 2_000L),
                reloaded.replayCommands("aaaaaaaaaaaaaaaa", 2_000L))
        } finally {
            dir.deleteRecursively()
        }
    }



    @Test(timeout = 10_000)
    fun dnsCacheRejectsLatePublicationAfterNetworkClear() {
        val cache = ShroudlyDnsCache()
        val query = ShroudlyDnsWire.buildQuery("example.com", 1, 7)
        val answer = buildSyntheticAResponse(query, byteArrayOf(1, 2, 3, 4), 60)
        val oldGeneration = cache.generation()
        cache.put(query, answer)
        val started = java.util.concurrent.CountDownLatch(1)
        val finishLookup = java.util.concurrent.CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        var published = false
        try {
            val delayed = worker.submit<Boolean> {
                started.countDown()
                assertTrue(finishLookup.await(3, TimeUnit.SECONDS))
                cache.publishIfCurrent(oldGeneration) {
                    cache.put(query, answer)
                    published = true // represents delivery to the UDP client
                }
            }
            assertTrue(started.await(3, TimeUnit.SECONDS))
            cache.clear()
            assertNull(cache.get(query))
            finishLookup.countDown()
            assertFalse(delayed.get(3, TimeUnit.SECONDS))
            assertFalse(published)
            assertNull(cache.get(query))
            assertTrue(cache.publishIfCurrent(cache.generation()) { cache.put(query, answer) })
            assertNotNull(cache.get(query))
            cache.clear()
            assertFalse(cache.publishIfCurrent(oldGeneration) { published = true })
        } finally {
            finishLookup.countDown()
            worker.shutdownNow()
            assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS))
        }
    }

    @Test(timeout = 15_000)
    fun forwarderRoamInvalidatesCachedAnswersWithoutPublicDns() {
        val loopback = InetAddress.getByName("127.0.0.1")
        val resolver = DatagramSocket(0, loopback).apply { soTimeout = 5_000 }
        val worker = Executors.newSingleThreadExecutor()
        val forwarder = MultiRaceDohForwarder { }
        // No warm-up, public fallback or multi-address ranking in this regression.
        forwarder.setStandbyMode(true)
        forwarder.configureCustomDns(ShroudlyCustomDnsSpec("udp", "127.0.0.1", resolver.localPort), true)
        try {
            val serving = worker.submit {
                repeat(2) { i ->
                    val packet = DatagramPacket(ByteArray(4096), 4096)
                    resolver.receive(packet)
                    val q = packet.data.copyOf(packet.length)
                    val reply = buildSyntheticAResponse(q, byteArrayOf(1, 2, 3, (4 + i).toByte()), 60)
                    resolver.send(DatagramPacket(reply, reply.size, packet.socketAddress))
                }
            }
            val port = forwarder.start()
            DatagramSocket(0, loopback).use { client ->
                client.soTimeout = 5_000
                client.connect(loopback, port)
                fun query(id: Int): ByteArray {
                    val q = ShroudlyDnsWire.buildQuery("example.com", 1, id)
                    client.send(DatagramPacket(q, q.size))
                    val response = DatagramPacket(ByteArray(4096), 4096)
                    client.receive(response)
                    val bytes = response.data.copyOf(response.length)
                    assertNotNull(ShroudlyDnsWire.matchLiveAnswer(q, bytes))
                    return bytes
                }
                assertEquals("1.2.3.4", ShroudlyDnsWire.firstA(query(1)))
                assertEquals("1.2.3.4", ShroudlyDnsWire.firstA(query(2))) // same-generation cache hit
                forwarder.onNetworkChanged()
                assertEquals("1.2.3.5", ShroudlyDnsWire.firstA(query(3)))
            }
            serving.get(5, TimeUnit.SECONDS)
        } finally {
            forwarder.stop()
            resolver.close()
            worker.shutdownNow()
            assertTrue(worker.awaitTermination(3, TimeUnit.SECONDS))
        }
    }



    @Test(timeout = 30_000)
    fun httpBridgeServes32SimultaneousPlainResponses() = exerciseBridgeBurst(tunnel = false)

    @Test(timeout = 30_000)
    fun httpBridgeServes32SimultaneousConnectTunnels() = exerciseBridgeBurst(tunnel = true)

    private fun exerciseBridgeBurst(tunnel: Boolean) {
        val loopback = InetAddress.getByName("127.0.0.1")
        val socks = java.net.ServerSocket(0, 64, loopback)
        val reserved = java.net.ServerSocket(0, 1, loopback)
        val preferred = reserved.localPort
        reserved.close()
        val bridge = com.arena.vpn.shroudly.ShroudlyHttpProxyBridge(
            "127.0.0.1", preferred, socks.localPort, null
        )
        val peers = java.util.concurrent.ConcurrentHashMap.newKeySet<java.net.Socket>()
        val workers = Executors.newFixedThreadPool(65)
        val allHandlersInSocks = java.util.concurrent.CountDownLatch(32)
        val clients = mutableListOf<java.net.Socket>()
        val plainResponse = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong"
        fun readText(input: java.io.InputStream, length: Int): String {
            val bytes = ByteArray(length)
            java.io.DataInputStream(input).readFully(bytes)
            return bytes.toString(Charsets.ISO_8859_1)
        }
        try {
            val port = bridge.start()
            assertTrue(port > 0)
            assertEquals("duplicate start must reuse the current listener", port, bridge.start())
            val accept = workers.submit<List<java.util.concurrent.Future<*>>> {
                (0 until 32).map {
                    val peer = socks.accept().apply { soTimeout = 8_000 }
                    peers.add(peer)
                    workers.submit {
                        peer.use {
                            val input = java.io.DataInputStream(peer.getInputStream())
                            val output = peer.getOutputStream()
                            val greeting = ByteArray(3)
                            input.readFully(greeting)
                            assertTrue(greeting.contentEquals(byteArrayOf(5, 1, 0)))
                            output.write(byteArrayOf(5, 0))
                            val request = ByteArray(10)
                            input.readFully(request)
                            assertTrue(request.copyOfRange(0, 8).contentEquals(
                                byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1)
                            ))
                            // Force every upload handler to occupy its pool before any response
                            // can be scheduled. The old shared pool cannot run a response pump.
                            allHandlersInSocks.countDown()
                            assertTrue(allHandlersInSocks.await(8, TimeUnit.SECONDS))
                            output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 80))
                            if (tunnel) {
                                assertEquals("ping", readText(input, 4))
                                output.write("pong".toByteArray())
                            } else {
                                val header = StringBuilder()
                                while (!header.endsWith("\r\n\r\n")) {
                                    val byte = input.read()
                                    assertTrue(byte >= 0 && header.length < 8192)
                                    header.append(byte.toChar())
                                }
                                assertTrue(header.startsWith("GET /burst HTTP/1.1\r\n"))
                                assertFalse(header.contains("Proxy-Connection:"))
                                output.write(plainResponse.toByteArray(Charsets.ISO_8859_1))
                            }
                            output.flush()
                            assertEquals("client half-close reaches SOCKS peer", -1, input.read())
                            if (tunnel) output.write("tail".toByteArray())
                        }
                    }
                }
            }
            repeat(32) {
                val client = java.net.Socket().apply {
                    connect(java.net.InetSocketAddress(loopback, port), 2_000)
                    soTimeout = 5_000
                }
                clients.add(client)
                val request = if (tunnel) {
                    "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                } else {
                    "GET http://127.0.0.1/burst HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n"
                }
                client.getOutputStream().write(request.toByteArray(Charsets.ISO_8859_1))
            }
            val reads = clients.map { client ->
                workers.submit {
                    val input = client.getInputStream()
                    if (tunnel) {
                        val established = "HTTP/1.1 200 Connection Established\r\n\r\n"
                        assertEquals(established, readText(input, established.length))
                        client.getOutputStream().write("ping".toByteArray())
                        assertEquals("pong", readText(input, 4))
                    } else {
                        assertEquals(plainResponse, readText(input, plainResponse.length))
                    }
                    client.shutdownOutput()
                    if (tunnel) assertEquals("tail", readText(input, 4))
                    assertEquals(-1, input.read())
                }
            }
            reads.forEach { it.get(10, TimeUnit.SECONDS) }
            accept.get(10, TimeUnit.SECONDS).forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            bridge.stop()
            clients.forEach { runCatching { it.close() } }
            socks.close()
            peers.forEach { runCatching { it.close() } }
            workers.shutdownNow()
            assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS))
        }
    }

    @Test(timeout = 30_000)
    fun httpBridgeStopClosesActiveQueuedAndRejectedClientsAcrossRestart() {
        val loopback = InetAddress.getByName("127.0.0.1")
        java.net.ServerSocket(0, 1, loopback).use { socks ->
            val reserved = java.net.ServerSocket(0, 1, loopback)
            val preferred = reserved.localPort
            reserved.close()
            val bridge = com.arena.vpn.shroudly.ShroudlyHttpProxyBridge(
                "127.0.0.1", preferred, socks.localPort, null
            )
            repeat(3) {
                val clients = mutableListOf<java.net.Socket>()
                try {
                    val port = bridge.start()
                    assertTrue(port > 0)
                    // More than 32 running + 64 queued handlers; never send a full header.
                    repeat(120) {
                        clients.add(java.net.Socket().apply {
                            connect(java.net.InetSocketAddress(loopback, port), 2_000)
                            soTimeout = 2_000
                        })
                    }
                    bridge.stop()
                    assertEquals(0, bridge.boundPort)
                    clients.forEach { client ->
                        try {
                            assertEquals(-1, client.getInputStream().read())
                        } catch (_: java.net.SocketException) {
                            // Reset is also closed. SocketTimeoutException is NOT accepted.
                        }
                    }
                } finally {
                    bridge.stop()
                    clients.forEach { runCatching { it.close() } }
                }
            }
        }
    }



    @Test
    fun liveDnsRepliesRequireIdButCachedRepliesMayRebindIt() {
        val q = ShroudlyDnsWire.buildQuery("example.com", 1, 0x1234)
        val answer = buildSyntheticAResponse(q, byteArrayOf(1, 2, 3, 4), 60)
        assertNotNull(ShroudlyDnsWire.matchLiveAnswer(q, answer))
        val wrongId = answer.copyOf().apply { this[1] = (this[1].toInt() xor 1).toByte() }
        assertNull(ShroudlyDnsWire.matchLiveAnswer(q, wrongId))
        assertNull(ShroudlyDnsWire.matchLiveAnswer(q, byteArrayOf(0)))
        val otherQuestion = ShroudlyDnsWire.buildQuery("another.com", 1, 0x1234)
        assertNull(ShroudlyDnsWire.matchLiveAnswer(otherQuestion, answer))
        val cached = ShroudlyDnsWire.matchAnswer(q, wrongId)
        assertNotNull(cached)
        assertEquals(q[0], cached!![0])
        assertEquals(q[1], cached[1])
    }

    @Test
    fun customUdpDnsIgnoresReplyFromWrongSourcePort() {
        exerciseUdpReplyValidation(wrongSource = true)
    }

    @Test
    fun customUdpDnsRejectsWrongIdIncludingCaseFallbackRetry() {
        exerciseUdpReplyValidation(wrongSource = false)
    }

    private fun exerciseUdpReplyValidation(wrongSource: Boolean) {
        val loopback = InetAddress.getByName("127.0.0.1")
        DatagramSocket(0, loopback).use { resolver ->
            DatagramSocket(0, loopback).use { spoof ->
                resolver.soTimeout = 5_000
                val pool = Executors.newSingleThreadExecutor()
                val client = ShroudlyCustomDnsClient(
                    ShroudlyCustomDnsSpec("udp", "127.0.0.1", resolver.localPort),
                    strict = true,
                    socksPortProvider = { 0 },
                    socksAuthProvider = { null },
                    bootstrapResolver = { error("Literal resolver must not bootstrap") }
                )
                try {
                    val server = pool.submit {
                        // query() retries without randomized case after an invalid reply.
                        repeat(if (wrongSource) 1 else 2) {
                            val packet = DatagramPacket(ByteArray(4096), 4096)
                            resolver.receive(packet)
                            val received = packet.data.copyOf(packet.length)
                            if (wrongSource) {
                                val bad = buildSyntheticAResponse(received, byteArrayOf(9, 9, 9, 9), 60)
                                spoof.send(DatagramPacket(bad, bad.size, packet.socketAddress))
                                val good = buildSyntheticAResponse(received, byteArrayOf(1, 2, 3, 4), 60)
                                resolver.send(DatagramPacket(good, good.size, packet.socketAddress))
                            } else {
                                val bad = buildSyntheticAResponse(received, byteArrayOf(9, 9, 9, 9), 60)
                                bad[1] = (bad[1].toInt() xor 1).toByte()
                                resolver.send(DatagramPacket(bad, bad.size, packet.socketAddress))
                            }
                        }
                    }
                    val q = ShroudlyDnsWire.buildQuery("example.com", 1, 0x1234)
                    val result = runCatching { client.query(q) }
                    if (wrongSource) {
                        assertEquals("1.2.3.4", ShroudlyDnsWire.firstA(result.getOrThrow()))
                    } else {
                        assertTrue("Mismatched ID must fail, not be rebound", result.isFailure)
                    }
                    server.get(6, TimeUnit.SECONDS)
                } finally {
                    client.close()
                    resolver.close()
                    pool.shutdownNow()
                }
            }
        }
    }

    @Test
    fun legacyPersistedStoreDecodesWithAetherTunnelDefault() {
        val legacyJson = """{"profiles":[],"activeProfileId":"p1","settings":{"socksPort":1819}}"""
        val decoded = ArenaRepository.json.decodeFromString<PersistedStore>(legacyJson)
        assertEquals(CoreEngineMode.AETHER_TUNNEL, decoded.settings.engineMode)
        assertEquals(ShroudlyStrategyPreset.AUTO, decoded.settings.shroudlyStrategy)
        assertTrue(decoded.settings.shroudlyDropQuic)
        assertTrue(decoded.settings.shroudlyDetectIpBlocks)
        assertFalse(decoded.settings.shroudlyAutoFallbackToAether)
    }

    @Test
    fun shroudlyDirectEngineModePersistsRoundTripCleanly() {
        val store = PersistedStore(
            profiles = emptyList(),
            activeProfileId = "p1",
            settings = com.arena.vpn.model.GlobalSettings(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyStrategy = ShroudlyStrategyPreset.DISORDER_SNI
            )
        )
        val encoded = ArenaRepository.json.encodeToString(PersistedStore.serializer(), store)
        val decoded = ArenaRepository.json.decodeFromString<PersistedStore>(encoded)
        assertEquals(CoreEngineMode.SHROUDLY_DIRECT, decoded.settings.engineMode)
        assertEquals(ShroudlyStrategyPreset.DISORDER_SNI, decoded.settings.shroudlyStrategy)
    }

    @Test
    fun dnsWireBuildsValidQueryAndParsesAnswers() {
        val query = ShroudlyDnsWire.buildQuery("youtube.com", qtype = 1, id = 0x1234)
        assertTrue(query.size > 16)
        assertTrue(ShroudlyDnsWire.isQuery(query))
        val parsedQuestion = ShroudlyDnsWire.question(query)
        assertNotNull(parsedQuestion)
        assertEquals("youtube.com" to 1, parsedQuestion)

        val cleanResp = buildSyntheticAResponse(
            query,
            byteArrayOf(142.toByte(), 250.toByte(), 185.toByte(), 78),
            ttlSecs = 180
        )
        assertEquals("142.250.185.78", ShroudlyDnsWire.firstA(cleanResp))
        assertEquals(180L, ShroudlyDnsWire.answerTtl(cleanResp))
        assertFalse(ShroudlyDnsWire.serverFailed(cleanResp))
    }

    @Test
    fun customDnsSpecParsesDohDotTcpAndUdp() {
        val doh = ShroudlyCustomDnsSpec.parse("doh", "dns.quad9.net")
        assertNotNull(doh)
        assertEquals("https://dns.quad9.net/dns-query", doh!!.displayLabel())

        val dot = ShroudlyCustomDnsSpec.parse("dot", "tls://cloudflare-dns.com")
        assertNotNull(dot)
        assertEquals("cloudflare-dns.com", dot!!.host)
        assertEquals(853, dot.port)
        assertEquals("tls://cloudflare-dns.com:853", dot.displayLabel())

        val udp = ShroudlyCustomDnsSpec.parse("udp", "9.9.9.9:5353")
        assertNotNull(udp)
        assertEquals("9.9.9.9", udp!!.host)
        assertEquals(5353, udp.port)
    }

    @Test
    fun customDnsSelectionRejectsInvalidEndpointsInsteadOfSilentlyFallingBack() {
        assertTrue(ShroudlyCustomDnsSpec.parseConfigured(ShroudlyDnsMode.MULTI_RACE_DOH, "").isSuccess)
        assertEquals(null, ShroudlyCustomDnsSpec.parseConfigured(ShroudlyDnsMode.MULTI_RACE_DOH, "").getOrThrow())

        for (mode in listOf(
            ShroudlyDnsMode.CUSTOM_DOH,
            ShroudlyDnsMode.CUSTOM_DOT,
            ShroudlyDnsMode.CUSTOM_TCP,
            ShroudlyDnsMode.CUSTOM_UDP
        )) {
            assertTrue("$mode must reject an empty endpoint", ShroudlyCustomDnsSpec.parseConfigured(mode, "").isFailure)
            assertTrue("$mode must reject an invalid endpoint", ShroudlyCustomDnsSpec.parseConfigured(mode, "https://").isFailure)
        }

        assertEquals(
            "dns.quad9.net",
            ShroudlyCustomDnsSpec.parseConfigured(ShroudlyDnsMode.CUSTOM_DOH, "dns.quad9.net")
                .getOrThrow()?.host
        )
    }

    @Test
    fun adBlockAllowlistSanitizesAndCapsDomains() {
        val cleaned = ShroudlyAdBlocker.cleanAllowDomains(
            "  Example.COM., *.sub.domain.org, invalid..host, -bad.com, api.service.io\nmetrics.app.dev "
        )
        assertEquals(listOf("example.com", "sub.domain.org", "api.service.io", "metrics.app.dev"), cleaned)
    }

    @Test
    fun engineEventsParseJsonLinesCleanly() {
        val ready = ShroudlyEvent.parseLine("""{"type":"ready","port":10808,"techniques":6,"pid":4321}""")
        assertTrue(ready is ShroudlyEvent.Ready)
        assertEquals(10808, (ready as ShroudlyEvent.Ready).port)

        val bypass = ShroudlyEvent.parseLine(
            """{"type":"bypass","host":"www.youtube.com","strategy":"disorder(sni)","attempts":2,"raw":false,"port":443}"""
        )
        assertTrue(bypass is ShroudlyEvent.HostEvent)
        assertEquals("disorder(sni)", (bypass as ShroudlyEvent.HostEvent).strategy)
    }

    @Test
    fun ipBlockDetectorIdentifiesTelegramCidrAndYoutubeHostname() {
        val detector = ShroudlyIpBlockDetector(
            listOf(
                "Telegram 149.154.160.0/20",
                "Discord .discord.gg"
            )
        )
        assertEquals("Telegram", detector.identifyService("149.154.167.50"))
        assertEquals("YouTube", detector.identifyService("rr2---sn-4g5ednsd.googlevideo.com"))

        // First raw IP unreachable is buffered; second distinct Telegram DC IP confirms IP-block alert
        val first = detector.evaluateHostEvent(
            ShroudlyEvent.HostEvent("unreachable", "149.154.167.50", "raw", 3, "connect", null, true, 443),
            networkHasTraffic = true,
            nowMs = 1_000L
        )
        assertNull(first)

        val second = detector.evaluateHostEvent(
            ShroudlyEvent.HostEvent("unreachable", "149.154.167.91", "raw", 3, "connect", null, true, 443),
            networkHasTraffic = true,
            nowMs = 3_000L
        )
        assertNotNull(second)
        assertEquals("Telegram", second!!.serviceName)
        assertTrue(second.isIpUnreachable)
    }

    @Test
    fun shroudlyHevYamlRotatesMappedDnsQuartersAndSerializesSocksAuth() {
        val auth = Socks5Auth("deadbeef01234567", "0123456789abcdef0123456789abcdef")
        val q1 = ShroudlyEngineSession.nextMappedQuarterRange()
        val q2 = ShroudlyEngineSession.nextMappedQuarterRange()
        assertTrue(q1 in ShroudlyEngineSession.MAPPED_RANGES)
        assertTrue(q2 in ShroudlyEngineSession.MAPPED_RANGES)
        assertTrue(q1 != q2)

        val yaml = ShroudlyEngineSession.buildHevYamlForShroudly(
            socksPort = 10808,
            mtu = 8500,
            udpRelay = true,
            mappedRange = "198.19.64.0",
            socksAuth = auth
        )
        assertTrue(yaml.contains("port: 10808"))
        assertTrue(yaml.contains("mtu: 8500"))
        assertTrue(yaml.contains("network: 198.19.64.0"))
        assertTrue(yaml.contains("netmask: 255.255.192.0"))
        assertTrue(yaml.contains("username: 'deadbeef01234567'"))
        assertTrue(yaml.contains("password: '0123456789abcdef0123456789abcdef'"))
    }

    @Test
    fun learnedStorePersistsAndReplaysStrategies() {
        val tmpDir = Files.createTempDirectory("shroudly-test").toFile()
        try {
            val file = File(tmpDir, "learned.txt")
            val store = ShroudlyLearnedStore(file, maxEntries = 10)
            store.remember("discord.com", "split(sni)", nowMs = 100_000L)
            val cmds = store.replayCommands(nowMs = 115_000L)
            assertEquals(listOf("LEARN discord.com split(sni) 15"), cmds)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    /* ── console log stream across :vpn restarts (FIX-26) ─────────────────── */

    private fun logItem(seq: Long, msg: String) = CoreLogItem(
        seq = seq,
        tsMs = seq,
        level = "INFO",
        message = msg
    )

    @Test
    fun logStreamKeepsNewLinesAfterServiceRestart() {
        // First run: the console holds what the first :vpn process said.
        val first = listOf(logItem(1, "boot-1 line"), logItem(2, "Ready (first)"))
        val merged1 = LogStreamMerger.merge(
            current = emptyList(), incoming = first, latestSeq = 2,
            boot = "aaaa", lastBoot = null, lastSeq = 0
        )
        assertEquals(2, merged1.logs.size)
        assertEquals(2L, merged1.lastSeq)

        // Disconnect restarted the service: its counters begin again at 1, and
        // the new lines carry numbers the console already stored. Matching on
        // seq alone dropped every one of them -- this is the bug.
        val afterRestart = listOf(logItem(1, "boot-2 line"), logItem(2, "Ready (second)"))
        val merged2 = LogStreamMerger.merge(
            current = merged1.logs, incoming = afterRestart, latestSeq = 2,
            boot = "bbbb", lastBoot = "aaaa", lastSeq = merged1.lastSeq
        )
        assertEquals(2, merged2.logs.size)
        assertEquals(listOf("boot-2 line", "Ready (second)"), merged2.logs.map { it.message })
        assertEquals(2L, merged2.lastSeq)
    }

    @Test
    fun logStreamDedupesWithinOneService() {
        val current = listOf(logItem(1, "a"), logItem(2, "b"))
        // The same payload delivered twice is not shown twice.
        val merged = LogStreamMerger.merge(
            current = current, incoming = listOf(logItem(2, "b"), logItem(3, "c")),
            latestSeq = 3, boot = "aaaa", lastBoot = "aaaa", lastSeq = 2
        )
        assertEquals(listOf("a", "b", "c"), merged.logs.map { it.message })
        assertEquals(3L, merged.lastSeq)
        // The cap keeps the newest lines.
        val capped = LogStreamMerger.merge(
            current = (1L..1000L).map { logItem(it, "l$it") },
            incoming = listOf(logItem(1001, "newest")),
            latestSeq = 1001, boot = "aaaa", lastBoot = "aaaa", lastSeq = 1000, max = 1000
        )
        assertEquals(1000, capped.logs.size)
        assertEquals("newest", capped.logs.last().message)
    }

    @Test
    fun logStreamWithoutBootIdKeepsOldBehaviour() {
        // An older service sends no boot id: merge as before, never drop the
        // console's history on a guess.
        val current = listOf(logItem(5, "kept"))
        val merged = LogStreamMerger.merge(
            current = current, incoming = listOf(logItem(6, "new")),
            latestSeq = 6, boot = null, lastBoot = "aaaa", lastSeq = 5
        )
        assertEquals(listOf("kept", "new"), merged.logs.map { it.message })
        assertEquals(6L, merged.lastSeq)

        // A first payload with a boot id is not a restart either.
        val first = LogStreamMerger.merge(
            current = emptyList(), incoming = listOf(logItem(1, "x")),
            latestSeq = 1, boot = "aaaa", lastBoot = null, lastSeq = 0
        )
        assertEquals(1, first.logs.size)
    }

    /* ── per-network learned store (L4 / FIX-22) ──────────────────────────── */

    @Test
    fun learnedStoreMigratesV1LinesAsUnscoped() {
        val tmpDir = Files.createTempDirectory("shroudly-learned-migrate").toFile()
        try {
            val file = File(tmpDir, "learned.txt")
            file.writeText("example.com split(sni) 1000\ncdn.example.com tlsrec(sni) 2000\n")
            val store = ShroudlyLearnedStore(file, maxEntries = 10)
            assertEquals(2, store.count())
            val onA = store.replayCommands("aabbccddeeff0011", nowMs = 3_000L)
            assertEquals(
                listOf("LEARN example.com split(sni) 2", "LEARN cdn.example.com tlsrec(sni) 1"),
                onA
            )
            // A three-field line was learned before any of this existed: it is
            // unscoped, so every network is taught it exactly as before.
            assertEquals(onA, store.replayCommands("ffffffffffffffff", nowMs = 3_000L))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun learnedStoreKeepsNetworksApart() {
        val tmpDir = Files.createTempDirectory("shroudly-learned-scope").toFile()
        try {
            val file = File(tmpDir, "learned.txt")
            val store = ShroudlyLearnedStore(file, maxEntries = 50)
            val now = 10_000_000L
            store.remember("discord.com", "split(sni)", "aabbccddeeff0011", now)
            store.remember("discord.com", "tlsrec(sni)", "0011223344556677", now + 1)
            store.remember("example.com", "split(alpn)", null, now + 2)
            assertEquals(3, store.count())
            assertEquals(2, store.countFor("aabbccddeeff0011"))

            val onA = store.replayCommands("aabbccddeeff0011", now + 10)
            assertEquals(
                listOf(
                    "LEARNN aabbccddeeff0011 discord.com split(sni) 0",
                    "LEARN example.com split(alpn) 0"
                ),
                onA
            )
            // The technique that won on the other operator is not even taught to
            // this engine; only the unscoped entry is.
            assertEquals(
                listOf("LEARN example.com split(alpn) 0"),
                store.replayCommands("ffffffffffffffff", now + 10)
            )
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun learnedStoreWritesTheScopeToDisk() {
        val tmpDir = Files.createTempDirectory("shroudly-learned-disk").toFile()
        try {
            val file = File(tmpDir, "learned.txt")
            val store = ShroudlyLearnedStore(file, maxEntries = 10)
            val now = 5_000_000L
            store.remember("a.test", "split(sni)", "aabbccddeeff0011", now)
            store.remember("b.test", "split(alpn)", null, now + 1)
            val lines = file.readText().trim().lines()
            assertEquals(2, lines.size)
            assertTrue(lines.any { it.startsWith("aabbccddeeff0011 a.test split(sni) ") })
            assertTrue(lines.any { it.startsWith("* b.test split(alpn) ") })

            val reloaded = ShroudlyLearnedStore(file, maxEntries = 10)
            assertEquals(2, reloaded.count())
            // The scoped entry is taught with its network; the unscoped one is
            // taught everywhere, which is why it is in this list too.
            assertEquals(
                listOf(
                    "LEARNN aabbccddeeff0011 a.test split(sni) 0",
                    "LEARN b.test split(alpn) 0"
                ),
                reloaded.replayCommands("aabbccddeeff0011", now + 10)
            )
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun learnedStoreTreatsGarbageAsUnscopedAndSkipsBadLines() {
        val tmpDir = Files.createTempDirectory("shroudly-learned-garbage").toFile()
        try {
            val file = File(tmpDir, "learned.txt")
            val store = ShroudlyLearnedStore(file, maxEntries = 10)
            val now = 5_000_000L
            store.remember("x.test", "split(sni)", "NOT-A-SCOPE", now)
            store.remember("y.test", "split(sni)", "aabb", now + 1)
            val cmds = store.replayCommands("ffffffffffffffff", now + 10)
            assertEquals(2, cmds.size)
            assertTrue(cmds.all { it.startsWith("LEARN ") })

            // Lines this code did not write are ignored, not guessed at.
            file.writeText("junk\nx.test split(sni)\nz.test split(sni) not-a-number\n")
            assertEquals(0, ShroudlyLearnedStore(file, maxEntries = 10).count())
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun dnsCacheRewritesTxidOnHit() {
        val cache = ShroudlyDnsCache()
        val q1 = ShroudlyDnsWire.buildQuery("cloudflare.com", 1, 0x1111)
        val resp = buildSyntheticAResponse(q1, byteArrayOf(1, 1, 1, 1), ttlSecs = 120)
        cache.put(q1, resp)

        val q2 = q1.copyOf()
        q2[0] = 0x42
        q2[1] = 0x24
        val hit = cache.get(q2)
        assertNotNull(hit)
        assertEquals(0x42.toByte(), hit!![0])
        assertEquals(0x24.toByte(), hit[1])
    }

    @Test
    fun shroudlyChainPlannerBuildsAdaptiveWarpCascadeOverLocalLoopbackSocks5() {
        val tmpDir = Files.createTempDirectory("shroudly-warp-chain").toFile()
        try {
            val settings = GlobalSettings(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.WARP,
                shroudlyStrategy = ShroudlyStrategyPreset.DISORDER_SNI,
                shroudlyAdBlockEnabled = true
            )
            val cached = CachedNetworkSlot(
                networkHash = "mci-lte",
                networkLabel = "MCI LTE",
                bestEndpoints = listOf(
                    CachedEndpointEntry(
                        "162.159.198.2:443",
                        AetherProtocol.MASQUE_H2,
                        rttMs = 48L,
                        lastSuccessEpochMs = 1_000L
                    )
                )
            )
            val plan = ShroudlyChainPlanner.buildForShroudlyMode(
                settings = settings,
                activeProfile = ArenaProfile(),
                shroudlyPort = 42911,
                cachedSlot = cached,
                nowMs = 2_000L
            )
            assertEquals(4, plan.steps.size)
            assertEquals("shroudly_warp_cached_h2", plan.steps[0].id)

            val h3OnlyCache = cached.copy(
                bestEndpoints = cached.bestEndpoints.map { it.copy(protocol = AetherProtocol.MASQUE_H3) }
            )
            val h3Plan = ShroudlyChainPlanner.buildForShroudlyMode(
                settings = settings,
                activeProfile = ArenaProfile(),
                shroudlyPort = 42911,
                cachedSlot = h3OnlyCache,
                nowMs = 2_000L
            )
            assertTrue("an H3-only cache winner must not be replayed as an H2 candidate",
                h3Plan.steps.none { it.id == "shroudly_warp_cached_h2" })
            assertEquals(AetherProtocol.MASQUE_H2, plan.steps[0].candidateProfile.protocol)
            assertEquals("shroudly_warp_h2", plan.steps[1].id)
            assertEquals(AetherProtocol.MASQUE_H2, plan.steps[1].candidateProfile.protocol)
            assertEquals("shroudly_warp_gool_h2", plan.steps[2].id)
            assertEquals(AetherProtocol.GOOL, plan.steps[2].candidateProfile.protocol)
            assertTrue(plan.steps[2].candidateProfile.masqueUseH2ForMultiHop)
            assertEquals("shroudly_warp_h3_udp", plan.steps[3].id)
            assertEquals(AetherProtocol.MASQUE_H3, plan.steps[3].candidateProfile.protocol)

            for (step in plan.steps) {
                assertEquals("socks5://127.0.0.1:42911", step.candidateProfile.upstreamProxy)
                assertTrue(step.candidateProfile.useShroudlyFrontEnd)
                assertTrue(step.candidateProfile.blockAdsAndTrackers)
                val built = AetherCommandBuilder.build(
                    profile = step.candidateProfile,
                    settings = settings,
                    filesDir = tmpDir,
                    nativeLibDir = tmpDir.absolutePath,
                    writeSideEffects = false
                )
                val upIdx = built.cliArgs.indexOf("--upstream")
                assertTrue(upIdx >= 0)
                assertEquals("socks5://127.0.0.1:42911", built.cliArgs[upIdx + 1])
            }
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun shroudlyChainPlannerBuildsPsiphonAndTorUnauthenticatedSocks5Chains() {
        val tmpDir = Files.createTempDirectory("shroudly-overlay-chain").toFile()
        try {
            val psiphonSettings = GlobalSettings(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.PSIPHON,
                shroudlyChainPsiphonRegion = "de"
            )
            val psiphonPlan = ShroudlyChainPlanner.buildForShroudlyMode(
                settings = psiphonSettings,
                activeProfile = ArenaProfile(),
                shroudlyPort = 43120
            )
            assertEquals(1, psiphonPlan.steps.size)
            val builtPsiphon = AetherCommandBuilder.build(
                profile = psiphonPlan.steps[0].candidateProfile,
                settings = psiphonSettings,
                filesDir = tmpDir,
                nativeLibDir = tmpDir.absolutePath,
                writeSideEffects = false
            )
            assertTrue(builtPsiphon.cliArgs.contains("--psiphon-only"))
            assertTrue(builtPsiphon.cliArgs.contains("--psiphon-region"))
            assertTrue(builtPsiphon.cliArgs.contains("DE"))
            assertTrue(builtPsiphon.cliArgs.contains("socks5://127.0.0.1:43120"))

            val torSettings = GlobalSettings(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.TOR,
                shroudlyChainTorBridgeMode = TorBridgeMode.FORCED_BRIDGES
            )
            val torPlan = ShroudlyChainPlanner.buildForShroudlyMode(
                settings = torSettings,
                activeProfile = ArenaProfile(),
                shroudlyPort = 43121
            )
            val builtTor = AetherCommandBuilder.build(
                profile = torPlan.steps[0].candidateProfile,
                settings = torSettings,
                filesDir = tmpDir,
                nativeLibDir = tmpDir.absolutePath,
                writeSideEffects = false
            )
            assertTrue(builtTor.cliArgs.contains("--tor-only"))
            assertTrue(builtTor.cliArgs.contains("socks5://127.0.0.1:43121"))
            // Must never embed user:pass credentials in Tor's upstream SOCKS5 URL (core/aether/src/tor.rs:372)
            assertFalse(torPlan.steps[0].candidateProfile.upstreamProxy.contains("@"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun profileShroudlyFrontEndRoundTripsInAetherUriAndSummaryBadge() {
        val original = ArenaProfile(
            name = "Hybrid H2",
            protocol = AetherProtocol.MASQUE_H2,
            useShroudlyFrontEnd = true,
            shroudlyProfileStrategy = ShroudlyStrategyPreset.DOUBLE_SPLIT
        )
        assertEquals("Shroudly → MASQUE H2", original.summaryBadge())

        val uri = AetherCommandBuilder.exportProfileUri(original)
        assertTrue(uri.contains("shroudly=1"))
        assertTrue(uri.contains("shroudly_strat=double_split"))

        val imported = AetherCommandBuilder.importProfileText(uri).getOrThrow()
        assertTrue(imported.useShroudlyFrontEnd)
        assertEquals(ShroudlyStrategyPreset.DOUBLE_SPLIT, imported.shroudlyProfileStrategy)
        assertEquals("Shroudly → MASQUE H2", imported.summaryBadge())
    }

    @Test
    fun shroudlyFallbackActionsAndReservedPortsBehaveCleanly() {
        assertEquals(ShroudlyChainMode.WARP, ShroudlyFallbackAction.CHAIN_WARP.targetChainModeOrNull())
        assertEquals(ShroudlyChainMode.GEPH, ShroudlyFallbackAction.CHAIN_GEPH.targetChainModeOrNull())
        assertEquals(ShroudlyChainMode.PSIPHON, ShroudlyFallbackAction.CHAIN_PSIPHON.targetChainModeOrNull())
        assertEquals(ShroudlyChainMode.TOR, ShroudlyFallbackAction.CHAIN_TOR.targetChainModeOrNull())
        assertNull(ShroudlyFallbackAction.SWITCH_TO_AETHER.targetChainModeOrNull())

        val reserved = ShroudlyChainPlanner.reservedPortsFor(
            GlobalSettings(
                socksPort = 10808,
                httpProxyEnabled = true,
                httpProxyPort = 10809,
                torBindPort = 1822,
                psiphonBindPort = 1823,
                gephBindPort = 1824
            )
        )
        assertEquals(setOf(10808, 10809, 1822, 1823, 1824), reserved)
    }

    @Test
    fun sh03ZapretPresetsBlockCheckEventsAndSanitizersBehaveCleanly() {
        assertEquals(ShroudlyStrategyPreset.MULTI_TLSREC, ShroudlyStrategyPreset.fromC11Name("multi-tlsrec"))
        assertEquals(ShroudlyStrategyPreset.TLSREC_MIDSLD, ShroudlyStrategyPreset.fromC11Name("tlsrec-midsld"))
        assertEquals(ShroudlyStrategyPreset.TLSREC_SNI_END, ShroudlyStrategyPreset.fromC11Name("tlsrec-sni-end"))
        assertEquals(ShroudlyStrategyPreset.DISORDER_TLSREC, ShroudlyStrategyPreset.fromC11Name("disorder-tlsrec"))
        assertEquals(ShroudlyStrategyPreset.OOB_TLSREC, ShroudlyStrategyPreset.fromC11Name("oob-tlsrec"))
        assertEquals(ShroudlyStrategyPreset.MULTISPLIT_MIDSLD, ShroudlyStrategyPreset.fromC11Name("multisplit"))
        assertEquals(ShroudlyStrategyPreset.DNS_ONLY, ShroudlyStrategyPreset.fromC11Name("none"))
        assertEquals(ShroudlyStrategyPreset.AUTO, ShroudlyStrategyPreset.fromC11Name("auto"))

        val statsEv = ShroudlyEvent.parseLine(
            """{"type":"stats","conns_total":18,"conns_active":3,"bytes_up":4096,"bytes_down":65536,"desync":9,"tls":12,"http":2,"probe_ok":5,"probe_fail":1,"blocked":4,"udp_desync":7,"domestic_bypass":6}"""
        )
        assertTrue(statsEv is ShroudlyEvent.Stats)
        assertEquals(7L, (statsEv as ShroudlyEvent.Stats).udpDesync)
        assertEquals(6L, statsEv.domesticBypass)

        val bcHost = ShroudlyEvent.parseLine(
            """{"type":"blockcheck","stage":"host","index":1,"total":4,"host":"www.youtube.com","ok":true,"strategy":"multi-tlsrec","rtt_ms":84,"dns_blocked":true}"""
        )
        assertTrue(bcHost is ShroudlyEvent.BlockCheck)
        assertEquals("host", (bcHost as ShroudlyEvent.BlockCheck).stage)
        assertTrue(bcHost.ok)
        assertEquals("multi-tlsrec", bcHost.strategy)
        assertEquals(84, bcHost.rttMs)
        assertTrue(bcHost.dnsBlocked)

        val bcDone = ShroudlyEvent.parseLine(
            """{"type":"blockcheck","stage":"done","recommended":"multi-tlsrec","opened":4,"total":4,"elapsed_ms":2410}"""
        )
        assertTrue(bcDone is ShroudlyEvent.BlockCheck)
        assertEquals("done", (bcDone as ShroudlyEvent.BlockCheck).stage)
        assertEquals(4, bcDone.opened)
        assertEquals(2410L, bcDone.elapsedMs)

        assertEquals(
            listOf("mybank.ir", "shaparak.ir", "portal.gov.ir"),
            ShroudlyEngineSession.cleanDirectDomains(" *.MyBank.IR., .shaparak.ir,\nportal.gov.ir ; bad host! ")
        )
        assertEquals(
            "tlsrec(sni+1),tlsrec(midsld),split(2)",
            ShroudlyEngineSession.cleanCustomStrategySpec(" tlsrec(sni+1), tlsrec(midsld), split(2) ")
        )
        assertNull(ShroudlyEngineSession.cleanCustomStrategySpec("tlsrec(sni); rm -rf /"))
    }

    @Test
    fun sh03DnsWireDetectsPoisonedAnswersAndRanksFastestCleanCdnIpFirst() {
        val query = ShroudlyDnsWire.buildQuery("discord.com", qtype = 1, id = 0x55AA)
        val poisonedOnly = buildSyntheticMultiAResponse(
            query,
            listOf(byteArrayOf(10, 10, 34, 35))
        )
        assertTrue(ShroudlyDnsWire.hasOnlyPoisonedARecords(poisonedOnly))

        val multiCdn = buildSyntheticMultiAResponse(
            query,
            listOf(
                byteArrayOf(10, 10, 34, 34),                          // poisoned sinkhole -> pushed last
                byteArrayOf(162.toByte(), 159.toByte(), 135.toByte(), 232.toByte()), // 180ms
                byteArrayOf(162.toByte(), 159.toByte(), 136.toByte(), 232.toByte()), // 42ms -> must move FIRST!
                byteArrayOf(162.toByte(), 159.toByte(), 137.toByte(), 232.toByte())  // unmeasured -> scheduled
            )
        )
        assertFalse(ShroudlyDnsWire.hasOnlyPoisonedARecords(multiCdn))

        val rttTable = mapOf(
            "162.159.135.232" to 180L,
            "162.159.136.232" to 42L
        )
        val (reordered, unmeasured) = ShroudlyDnsWire.reorderARecordsByRtt(multiCdn) { ip -> rttTable[ip] }
        assertEquals(multiCdn.size, reordered.size)
        assertEquals("162.159.136.232", ShroudlyDnsWire.firstA(reordered))
        assertEquals(listOf("162.159.137.232"), unmeasured)
    }

    @Test
    fun sh04ByeByeDpiPresetsFakeSniWildcardsRepeatSlicersAndPacksBehaveCleanly() {
        assertEquals(ShroudlyStrategyPreset.DISOOB_TLSREC, ShroudlyStrategyPreset.fromC11Name("disoob-tlsrec"))
        assertEquals(ShroudlyStrategyPreset.DISOOB_TLSREC, ShroudlyStrategyPreset.fromC11Name("disoob-sni"))
        assertEquals(ShroudlyStrategyPreset.FAKE_TLSREC, ShroudlyStrategyPreset.fromC11Name("fake-tlsrec"))
        assertEquals(ShroudlyStrategyPreset.FAKE_SPLIT, ShroudlyStrategyPreset.fromC11Name("fake-split"))
        assertEquals(ShroudlyStrategyPreset.TLSMINOR_SLICER, ShroudlyStrategyPreset.fromC11Name("tlsminor-slicer"))

        // ByeByeDPI repeat slicer (`split(sni:4:3)`) & disoob/tlsminor/rmspace DSL validation
        assertEquals(
            "tlsminor(3),split(sni:4:3)",
            ShroudlyEngineSession.cleanCustomStrategySpec(" tlsminor(3), split(sni:4:3) ")
        )
        assertEquals(
            "disoob(midsld),tlsrec(sni+1)",
            ShroudlyEngineSession.cleanCustomStrategySpec("disoob(midsld),tlsrec(sni+1)")
        )

        // Fake SNI wildcard & URL sanitizer
        assertEquals(
            "cdn-??-#.shaparak.ir",
            ShroudlyEngineSession.cleanFakeSni("  https://CDN-??-#.Shaparak.IR/login ")
        )
        assertEquals(
            "www.wikipedia.org",
            ShroudlyEngineSession.cleanFakeSni("bad host; rm -rf /")
        )

        // BlockCheck target packs (General, YouTube, Discord, Cloudflare, Social)
        assertEquals(5, ShroudlyBlockCheckPack.entries.size)
        for (pack in ShroudlyBlockCheckPack.entries) {
            val hosts = pack.hostsCsv.split(',').filter { it.isNotBlank() }
            assertTrue("Pack ${pack.name} must contain >= 4 hosts", hosts.size >= 4)
        }

        // Backward-compatible JSON round-trip with SH-04 settings
        val store = PersistedStore(
            activeProfileId = "p1",
            profiles = emptyList(),
            settings = GlobalSettings(
                shroudlyStrategy = ShroudlyStrategyPreset.FAKE_TLSREC,
                shroudlyFakeSni = "dl.google.com",
                shroudlyFakeTtl = 6,
                shroudlyBlockCheckPack = ShroudlyBlockCheckPack.YOUTUBE
            )
        )
        val encoded = ArenaRepository.json.encodeToString(PersistedStore.serializer(), store)
        val decoded = ArenaRepository.json.decodeFromString(PersistedStore.serializer(), encoded)
        assertEquals(ShroudlyStrategyPreset.FAKE_TLSREC, decoded.settings.shroudlyStrategy)
        assertEquals("dl.google.com", decoded.settings.shroudlyFakeSni)
        assertEquals(6, decoded.settings.shroudlyFakeTtl)
        assertEquals(ShroudlyBlockCheckPack.YOUTUBE, decoded.settings.shroudlyBlockCheckPack)
    }

    @Test
    fun auditHardeningChainedLoopbackAvoidsDoubleFragmentAndDohRestartCleanly() {
        val tmpDir = Files.createTempDirectory("shroudly-audit").toFile()
        try {
            // 1. Chained MASQUE_H2 ahead of Shroudly must NOT inject redundant loopback --fragment sleeps
            val dualSettings = GlobalSettings(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.WARP,
                shroudlyIpv4Only = false
            )
            val chainPlan = ShroudlyChainPlanner.buildForShroudlyMode(
                settings = dualSettings,
                activeProfile = ArenaProfile(),
                shroudlyPort = 44210
            )
            assertEquals(IpStackMode.DUAL, chainPlan.baseProfile.ipStack)
            val chainedH2 = AetherCommandBuilder.build(
                profile = chainPlan.baseProfile,
                settings = dualSettings,
                filesDir = tmpDir,
                nativeLibDir = tmpDir.absolutePath,
                writeSideEffects = false
            )
            assertFalse(chainedH2.cliArgs.contains("--fragment"))

            // Direct MASQUE_H2 (without Shroudly front-end) still auto-enables --fragment
            val directH2 = AetherCommandBuilder.build(
                profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, useShroudlyFrontEnd = false),
                settings = GlobalSettings(),
                filesDir = tmpDir,
                nativeLibDir = tmpDir.absolutePath,
                writeSideEffects = false
            )
            assertTrue(directH2.cliArgs.contains("--fragment"))

            // 2. ShroudlyLearnedStore accepts ':' repeat-slicer specs
            val storeFile = tmpDir.resolve("learned-audit.txt")
            val store = ShroudlyLearnedStore(storeFile)
            store.remember("rr4---sn-abc.googlevideo.com", "split(sni:4:3)", nowMs = 2_000_000L)
            assertEquals(1, store.count())

            // 3. MultiRaceDohForwarder start -> stop -> start -> stop cleanly shuts down & re-inits pools
            val doh = MultiRaceDohForwarder {}
            val p1 = doh.start(0)
            assertTrue(p1 > 0)
            doh.stop()
            val p2 = doh.start(0)
            assertTrue(p2 > 0)
            doh.stop()
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    private fun buildSyntheticMultiAResponse(query: ByteArray, ipv4List: List<ByteArray>, ttlSecs: Int = 60): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(query[0].toInt())
        out.write(query[1].toInt())
        out.write(0x81); out.write(0x80)
        out.write(0x00); out.write(0x01)
        out.write((ipv4List.size ushr 8) and 0xff)
        out.write(ipv4List.size and 0xff)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(query, 12, query.size - 12)
        for (ip in ipv4List) {
            out.write(0xC0); out.write(0x0C)
            out.write(0x00); out.write(0x01)
            out.write(0x00); out.write(0x01)
            out.write((ttlSecs ushr 24) and 0xff)
            out.write((ttlSecs ushr 16) and 0xff)
            out.write((ttlSecs ushr 8) and 0xff)
            out.write(ttlSecs and 0xff)
            out.write(0x00); out.write(0x04)
            out.write(ip)
        }
        return out.toByteArray()
    }

    private fun buildSyntheticAResponse(query: ByteArray, ipv4: ByteArray, ttlSecs: Int = 60): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(query[0].toInt())
        out.write(query[1].toInt())
        out.write(0x81); out.write(0x80) // standard response, no error
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x01) // ANCOUNT = 1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        // Copy Question section from query
        out.write(query, 12, query.size - 12)
        // Answer pointer to offset 12 (0xC00C), TYPE A (1), CLASS IN (1)
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        out.write((ttlSecs ushr 24) and 0xff)
        out.write((ttlSecs ushr 16) and 0xff)
        out.write((ttlSecs ushr 8) and 0xff)
        out.write(ttlSecs and 0xff)
        out.write(0x00); out.write(0x04)
        out.write(ipv4)
        return out.toByteArray()
    }

    /* ── DNS 0x20 (FIX-19) ────────────────────────────────────────────────── */

    @Test
    fun dns0x20RandomizesTheQuestionCase() {
        val q = ShroudlyDnsWire.buildQuery("www.Example.COM", 1, 0x4242)
        val original = requireNotNull(ShroudlyDnsWire.question(q))
        var differed = 0
        repeat(20) {
            val r = requireNotNull(ShroudlyDnsWire.randomizeQnameCase(q))
            assertEquals(q.size, r.size)
            assertEquals(ShroudlyDnsWire.questionEnd(q), ShroudlyDnsWire.questionEnd(r))
            assertTrue(ShroudlyDnsWire.isQuery(r))
            val parsed = requireNotNull(ShroudlyDnsWire.question(r))
            assertEquals(original.first.lowercase(), parsed.first.lowercase())
            if (!r.contentEquals(q)) differed++
        }
        // Twenty draws all keeping every letter's case has probability ~2^-280,
        // so this is a property assertion, not a flake.
        assertTrue(differed > 0)
    }

    @Test
    fun dns0x20AnswerMustEchoTheCase() {
        val q = ShroudlyDnsWire.buildQuery("discord.com", 1, 0x1111)
        // Single-draw flake: if the randomizer happens to keep every letter's
        // original case (p = 2^-11 for "discord.com"), the exact-case negative
        // assertion below would see an identical case and fail. Retry until the
        // case actually differs — after64 draws the miss probability is ~2^-704.
        var r = requireNotNull(ShroudlyDnsWire.randomizeQnameCase(q))
        var guard = 0
        while (r.contentEquals(q) && guard++ < 64) {
            r = requireNotNull(ShroudlyDnsWire.randomizeQnameCase(q))
        }
        assertFalse("randomizeQnameCase never changed the case", r.contentEquals(q))

        val exact = r.copyOf()
        exact[2] = 0x81.toByte()          // QR + RD: a plain successful answer
        assertNotNull(ShroudlyDnsWire.matchAnswer(r, exact, exactCase = true))

        val normalized = q.copyOf()        // a resolver that rewrote the case
        normalized[2] = 0x81.toByte()
        assertNull(ShroudlyDnsWire.matchAnswer(r, normalized, exactCase = true))
        // ... which the ordinary (case-insensitive) match still accepts, which is
        // exactly why the 0x20 mode needs its own flag.
        assertNotNull(ShroudlyDnsWire.matchAnswer(r, normalized, exactCase = false))
    }

    @Test
    fun dns0x20LeavesUnusableQuestionsAlone() {
        assertNull(ShroudlyDnsWire.randomizeQnameCase(ByteArray(0)))
        assertNull(ShroudlyDnsWire.randomizeQnameCase(ByteArray(11)))
        // A name with no letters has nothing to flip, so the caller keeps its bytes.
        assertNull(ShroudlyDnsWire.randomizeQnameCase(ShroudlyDnsWire.buildQuery("123.456", 1, 7)))
    }

    @Test
    fun wave2PresetsKernelStallStatsAndInstagramCdnAllowlistBehaveCleanly() {
        assertEquals(ShroudlyStrategyPreset.HSHDR_TLSVER2, ShroudlyStrategyPreset.fromMeasuredC11Name("hshdr-tlsver2"))
        assertEquals(ShroudlyStrategyPreset.MULTIOOB_MERGE, ShroudlyStrategyPreset.fromMeasuredC11Name("multioob-merge"))
        assertEquals(ShroudlyStrategyPreset.MSS_HSHDR, ShroudlyStrategyPreset.fromMeasuredC11Name("mss-hshdr"))
        assertEquals(ShroudlyStrategyPreset.ECH_MULTIOOB, ShroudlyStrategyPreset.fromMeasuredC11Name("ech-multioob"))

        assertEquals(ShroudlyStrategyPreset.HSHDR_TLSVER2, ShroudlyStrategyPreset.fromC11Name("hshdr-tlsver2"))
        assertEquals(ShroudlyStrategyPreset.MULTIOOB_MERGE, ShroudlyStrategyPreset.fromC11Name("multioob-merge"))
        assertEquals(ShroudlyStrategyPreset.MSS_HSHDR, ShroudlyStrategyPreset.fromC11Name("mss-hshdr"))
        assertEquals(ShroudlyStrategyPreset.ECH_MULTIOOB, ShroudlyStrategyPreset.fromC11Name("ech-multioob"))

        val statsEv = ShroudlyEvent.parseLine(
            """{"type":"stats","conns_total":24,"conns_active":2,"bytes_up":8192,"bytes_down":16384,"desync":14,"tls":16,"http":1,"probe_ok":4,"probe_fail":0,"blocked":3,"udp_desync":5,"domestic_bypass":2,"kernel_stalls":3,"forged_rst":7,"remote_rst":1,"half_open_throttled":9}"""
        ) as ShroudlyEvent.Stats
        assertEquals(3L, statsEv.kernelStalls)
        assertEquals(7L, statsEv.forgedRst)
        assertEquals(1L, statsEv.remoteRst)
        assertEquals(9L, statsEv.halfOpenThrottled)

        // OBS-08: Instagram & Meta media CDNs must never be blocked even if an upstream list poisons them
        val poisonedLines = sequenceOf(
            "0.0.0.0 instagram.com",
            "0.0.0.0 cdninstagram.com",
            "0.0.0.0 fbcdn.net",
            "0.0.0.0 doubleclick.net"
        )
        val matcher = ShroudlyAdBlocker.buildMatcherFromLines(poisonedLines, includeBuiltins = true)
        assertFalse(matcher.isBlocked("instagram.com"))
        assertFalse(matcher.isBlocked("cdninstagram.com"))
        assertFalse(matcher.isBlocked("scontent-fra5-1.cdninstagram.com"))
        assertFalse(matcher.isBlocked("fbcdn.net"))
        assertFalse(matcher.isBlocked("instagram.fthr1-1.fna.fbcdn.net"))
        assertTrue(matcher.isBlocked("doubleclick.net"))
    }

    @Test
    fun wave3OobMciDohRoutesAndSettingsParityBehaveCleanly() {
        assertEquals(ShroudlyStrategyPreset.OOB_MCI, ShroudlyStrategyPreset.fromMeasuredC11Name("oob-mci"))
        assertEquals(ShroudlyStrategyPreset.OOB_SNI, ShroudlyStrategyPreset.fromMeasuredC11Name("oob-sni"))
        assertEquals("merge(30),multioob(75,75,2)", ShroudlyStrategyPreset.OOB_MCI.spec)
        assertFalse(ShroudlyStrategyPreset.OOB_MCI.isEchAnchored)
        assertTrue(ShroudlyStrategyPreset.ECH_MULTIOOB.isEchAnchored)

        val defaults = GlobalSettings()
        assertEquals(2, defaults.shroudlyUdpFakeRepeats)
        assertTrue(defaults.vlessPreferIpv6)

        val routes = com.arena.vpn.shroudly.MultiRaceDohForwarder.defaultRoutes()
        assertEquals(20, routes.size)
        assertTrue(routes.any { it.id == "cloudflare-engine-clean" && it.ip == "162.159.36.1" && it.sni == "one.one.one.one" })
        assertTrue(routes.any { it.id == "cloudflare-engine-6a" && it.ip == "2606:4700:4700::1111" && it.viaEngine && it.isV6 })
        assertTrue(routes.any { it.id == "quad9-engine" && "dns.quad9.net" in it.certNames })

        // Verify backoff caps at <= 45s and buildPlan never starves when all routes are backed off
        val now = 1_000_000L
        val forwarder = com.arena.vpn.shroudly.MultiRaceDohForwarder {}
        try {
            forwarder.socksPort = 1819
            forwarder.routes.forEach { r ->
                repeat(8) { r.recordFailure(now) }
                assertTrue("Backoff exceeded 45s cap: ${r.restUntilMs - now}", r.restUntilMs - now <= 45_000L)
            }
            val recoveryPlan = forwarder.buildPlan(now + 1_000L)
            assertTrue("Recovery plan must include at least 6 diverse routes", recoveryPlan.size >= 6)
            assertTrue(recoveryPlan.any { it.viaEngine })
            assertTrue(recoveryPlan.any { it.isV6 })
        } finally {
            forwarder.stop()
        }
    }

    @Test
    fun widgetProfileCyclingRotatesPinnedWidgetOverrideIndependently() {
        val p1 = ArenaProfile(id = "prof-1", name = "First")
        val p2 = ArenaProfile(id = "prof-2", name = "Second")
        val p3 = ArenaProfile(id = "prof-3", name = "Third")
        val store = PersistedStore(
            activeProfileId = "prof-1",
            profiles = listOf(p1, p2, p3),
            settings = GlobalSettings(
                engineMode = CoreEngineMode.VLESS_ENGINE,
                widgetProfileOverrides = mapOf(77 to "prof-1")
            )
        )

        // Pinned widget #77 rotates its own override prof-1 -> prof-2 and binds to AETHER_TUNNEL
        val (afterPinned, pinnedNextId, pinnedEngine) =
            ArenaRepository.cycleNextWidgetTargetForWidgetStore(store, widgetId = 77)
        assertEquals("prof-2", pinnedNextId)
        assertEquals(CoreEngineMode.AETHER_TUNNEL, pinnedEngine)
        assertEquals("prof-2", afterPinned.settings.widgetProfileOverrides[77])
        assertEquals("prof-1", afterPinned.activeProfileId)

        // Unpinned widget (-1) rotates active store target without touching pinned widget #77
        val (afterUnpinned, unpinnedNextId, unpinnedEngine) =
            ArenaRepository.cycleNextWidgetTargetForWidgetStore(afterPinned, widgetId = -1)
        assertEquals("prof-2", unpinnedNextId)
        assertNull(unpinnedEngine)
        assertEquals("prof-2", afterUnpinned.activeProfileId)
        assertEquals("prof-2", afterUnpinned.settings.widgetProfileOverrides[77])
    }

    @Test
    fun ln17ConnsEventParsingRuleCleanersAndLn02HybridSmartPlanner() {
        // 1. HYBRID_SMART preserves direct exit IP for general traffic (LeakSelfTest compatibility)
        assertFalse(ShroudlyChainMode.DIRECT.changesExitIp)
        assertFalse(ShroudlyChainMode.HYBRID_SMART.changesExitIp)
        assertTrue(ShroudlyChainMode.WARP.changesExitIp)
        assertTrue(ShroudlyChainMode.GEPH.changesExitIp)

        // 2. CONNS & STATS JSON event parser
        val connEv = ShroudlyEvent.parseLine(
            """{"type":"conn","host":"chatgpt.com","route":"detour","tech":"detour","port":443,"active":2,"conns":9,"up":4096,"down":65536,"age_ms":120,"blocked":false,"detour":true,"tor":true,"only":false,"err":""}"""
        )
        assertTrue(connEv is ShroudlyEvent.ConnRow)
        val row = (connEv as ShroudlyEvent.ConnRow).row
        assertEquals("chatgpt.com", row.host)
        assertEquals("detour", row.route)
        assertEquals(2, row.active)
        assertEquals(9L, row.conns)
        assertEquals(4096L, row.upBytes)
        assertEquals(65536L, row.downBytes)
        assertTrue(row.detour)
        assertFalse(row.blocked)

        val endEv = ShroudlyEvent.parseLine("""{"type":"conns_end","count":1,"only_mode":true}""")
        assertTrue(endEv is ShroudlyEvent.ConnsEnd)
        assertEquals(1, (endEv as ShroudlyEvent.ConnsEnd).count)
        assertTrue(endEv.onlyMode)

        val statsEv = ShroudlyEvent.parseLine(
            """{"type":"stats","conns_total":12,"conns_active":3,"bytes_up":100,"bytes_down":500,"desync":4,"udp_desync":1,"domestic_bypass":2,"tls":8,"http":1,"probe_ok":2,"probe_fail":0,"blocked":1,"kernel_stalls":0,"forged_rst":0,"remote_rst":0,"half_open_throttled":1,"detour_routed":5,"user_blocked":2}"""
        )
        assertTrue(statsEv is ShroudlyEvent.Stats)
        assertEquals(5L, (statsEv as ShroudlyEvent.Stats).detourRouted)
        assertEquals(2L, statsEv.userBlocked)

        // 3. Domain & CIDR rule cleaners (strips URL paths while preserving IPv4/IPv6 CIDR prefix lengths!)
        val detourCleaned = ShroudlyEngineSession.cleanDetourRules(
            "https://ChatGPT.com/c/123, *.claude.ai, !platform.openai.com\n149.154.160.0/20\n2001:b28:f23d::/48"
        )
        assertEquals(
            listOf("chatgpt.com", "claude.ai", "platform.openai.com", "149.154.160.0/20", "2001:b28:f23d::/48"),
            detourCleaned
        )
        assertEquals(
            listOf("youtube.com", "sub.evil.example"),
            ShroudlyEngineSession.cleanRuleDomains("https://youtube.com/watch?v=1, *.sub.evil.example.")
        )

        // 4. Hybrid Smart configurationPreview & modeTitle
        val preview = ShroudlyChainPlanner.configurationPreview(
            GlobalSettings(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.HYBRID_SMART,
                shroudlyDetourHelper = ShroudlyDetourHelper.GEPH_AUTO,
                shroudlyOnlyModeEnabled = true,
                shroudlyOnlyDomains = "youtube.com, x.com"
            ),
            ArenaProfile(id = "p1", name = "Default")
        )
        assertTrue(preview.contains("Hybrid Smart (Direct + Geph5 Lifeline Detour)"))
        assertTrue(preview.contains("hybrid-detour-helper: Geph5 Lifeline"))
        assertTrue(preview.contains("only-mode: on (2 domain(s))"))

        // 5. Sanctioned asset pack exists and parses cleanly
        val sanctionsFile = java.io.File("src/main/assets/shroudly/sanctioned-domains.txt")
            .takeIf { it.isFile }
            ?: java.io.File("app/src/main/assets/shroudly/sanctioned-domains.txt")
        assertTrue("sanctioned-domains.txt must exist", sanctionsFile.isFile)
        val rawRules = sanctionsFile.readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        val cleanedPack = ShroudlyEngineSession.cleanDetourRules(rawRules.joinToString("\n"))
        assertEquals(rawRules.size, cleanedPack.size)
        assertTrue("chatgpt.com" in cleanedPack)
        assertTrue("claude.ai" in cleanedPack)
        assertTrue("developer.android.com" in cleanedPack)
        assertTrue("149.154.160.0/20" in cleanedPack)
    }

    @Test
    fun pr30SettingsSerializationBackwardCompatAndEventGracefulHandling() {
        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        // 1. Legacy persisted JSON (prior to PR #30 fields) must deserialize with safe defaults.
        val legacyDecoded = json.decodeFromString<GlobalSettings>("""{"socksPort":1819}""")
        assertEquals(ShroudlyDetourHelper.WARP_AUTO, legacyDecoded.shroudlyDetourHelper)
        assertTrue(legacyDecoded.shroudlyUseDefaultSanctionedList)
        assertTrue(legacyDecoded.shroudlyDetourBlackhole)
        assertEquals("", legacyDecoded.shroudlyDetourDomains)
        assertEquals("", legacyDecoded.shroudlyUndetourDomains)
        assertEquals("", legacyDecoded.shroudlyBlockedDomains)
        assertFalse(legacyDecoded.shroudlyOnlyModeEnabled)
        assertEquals("", legacyDecoded.shroudlyOnlyDomains)

        // 2. Full round-trip serialization preserves every LN-17 + LN-02 field.
        val customized = GlobalSettings(
            engineMode = CoreEngineMode.SHROUDLY_DIRECT,
            shroudlyChainMode = ShroudlyChainMode.HYBRID_SMART,
            shroudlyDetourHelper = ShroudlyDetourHelper.VLESS_ACTIVE,
            shroudlyUseDefaultSanctionedList = false,
            shroudlyDetourBlackhole = false,
            shroudlyDetourDomains = "chatgpt.com, claude.ai",
            shroudlyUndetourDomains = "platform.openai.com",
            shroudlyBlockedDomains = "ads.example.com",
            shroudlyOnlyModeEnabled = true,
            shroudlyOnlyDomains = "youtube.com"
        )
        val roundTrip = json.decodeFromString<GlobalSettings>(json.encodeToString(customized))
        assertEquals(customized, roundTrip)

        // 3. Control-ack JSON lines (`fake_tls_template`, `detour_socks`, `only_mode`, `detour_file`)
        //    must parse cleanly without throwing or misclassifying as EngineError.
        val ackLines = listOf(
            """{"type":"fake_tls_template","ok":true,"bytes":517}""",
            """{"type":"fake_tls_template","ok":false,"bytes":0}""",
            """{"type":"detour_socks","host":"127.0.0.1","port":1824}""",
            """{"type":"detour_file","ok":true,"path":"/data/user/0/sanctions.txt"}""",
            """{"type":"only_mode","on":true}"""
        )
        for (ack in ackLines) {
            val ev = ShroudlyEvent.parseLine(ack)
            assertFalse("Control ack must never parse as EngineError: $ack", ev is ShroudlyEvent.EngineError)
        }
    }

    @Test
    fun badgeForResolvesAll37NativePresetSpecsAndFallsBackCleanly() {
        for (preset in ShroudlyNativePresets.entries) {
            assertEquals(preset.name, ShroudlyNativePresets.badgeFor(preset.spec, "Auto DPI"))
            assertEquals(preset.name, ShroudlyNativePresets.badgeFor("  ${preset.spec}  ", "Auto DPI"))
        }
        assertEquals("Auto DPI", ShroudlyNativePresets.badgeFor("", "Auto DPI"))
        assertEquals("Auto DPI", ShroudlyNativePresets.badgeFor("   ", "Auto DPI"))
        assertEquals("Auto DPI", ShroudlyNativePresets.badgeFor("split(1),split(999)", "Auto DPI"))
    }
}
