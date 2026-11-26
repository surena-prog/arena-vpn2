package com.arena.vpn.diagnostics

import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.SenseQuicVerdict
import com.arena.vpn.model.SenseRouterVerdict
import com.arena.vpn.model.ShroudlyBlockCheckHostResult
import com.arena.vpn.model.ShroudlyBlockCheckPack
import com.arena.vpn.shroudly.ShroudlyEvent
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class DpiFingerprintTest {

    private fun sense(
        isWifi: Boolean = false,
        isHotspot: Boolean = false,
        quicBlocked: Boolean = false,
        cpeOn: Boolean = false
    ) = NetworkSenseSnapshot(
        networkHash = "aabbccddeeff0011",
        isWifi = isWifi,
        isHotspotLikely = isHotspot,
        quicUdp443Open = !quicBlocked,
        quicVerdict = if (quicBlocked) SenseQuicVerdict.QUIC_BLOCKED_STEER_TCP else SenseQuicVerdict.QUIC_OPEN,
        routerVerdict = if (cpeOn) SenseRouterVerdict.CPE_GUARD_ON else SenseRouterVerdict.DIRECT_LINK,
        gatewayRttMs = if (cpeOn) 45L else 5L
    )

    private fun ok(host: String, strategy: String = "ech-tlsrec") =
        ShroudlyBlockCheckHostResult(host = host, ok = true, strategy = strategy)

    private fun blocked(host: String) =
        ShroudlyBlockCheckHostResult(host = host, ok = false, strategy = "none")

    @Test
    fun `empty when nothing observed`() {
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "*",
            results = emptyList(),
            sense = null,
            nowMs = 1000L
        )
        assertTrue(fp.isEmpty())
        assertEquals("*", fp.scopeHash)
        assertEquals("clean", fp.closestProfile)
    }

    @Test
    fun `MCI-like fingerprint — youtube blocked, 16KB cut, QUIC blocked`() {
        val results = listOf(
            blocked("www.youtube.com"),
            blocked("m.youtube.com"),
            ok("www.wikipedia.org", "ech-tlsrec"),
            ok("x.com", "oob-mci"),
            blocked("www.instagram.com")
        )
        val cuts = setOf("m.youtube.com", "www.youtube.com")
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "aabbccddeeff0011",
            results = results,
            cutHosts = cuts,
            sense = sense(quicBlocked = true, isWifi = false),
            pack = ShroudlyBlockCheckPack.GENERAL,
            nowMs = 9999L
        )
        assertEquals(5, fp.totalProbed)
        assertEquals(3, fp.totalBlocked)
        assertEquals(2, fp.totalCut)
        assertTrue(fp.sniBlockRate in 0.59f..0.61f)
        assertTrue(fp.byteCapDetected)
        assertEquals(16384, fp.byteCapBytes)
        assertTrue(fp.byteCapConfidence in 0.39f..0.41f)
        assertTrue(fp.quicBlocked)
        assertEquals("mci", fp.closestProfile)
        assertTrue(fp.sniBlockedCategories.contains("youtube"))
        assertTrue(fp.toCompactLog().contains("scope=aabb"))
    }

    @Test
    fun `TCI-like fingerprint — telegram only, no byte cap`() {
        val results = listOf(
            blocked("web.telegram.org"),
            ok("www.youtube.com", "tlsrec-midsld"),
            ok("www.wikipedia.org", "ech-tlsrec"),
            ok("x.com", "oob-mci"),
            ok("discord.com", "fake")
        )
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "1122334455667788",
            results = results,
            sense = sense(isWifi = true),
            nowMs = 2000L
        )
        assertEquals(5, fp.totalProbed)
        assertEquals(1, fp.totalBlocked)
        assertFalse(fp.byteCapDetected)
        assertNull(fp.byteCapBytes)
        assertEquals("tci", fp.closestProfile)
    }

    @Test
    fun `Irancell hypothesis — low SNI + ECH suspect gives 32K cap`() {
        // 5 probed, 1 blocked, 2 cut, but ECH pattern (all ok with non-ECH strategies)
        val results = listOf(
            ok("www.youtube.com", "tlsrec-midsld"),
            ok("www.wikipedia.org", "tlsrec-midsld"),
            ok("x.com", "oob-mci"),
            blocked("www.example.com"),
            ok("www.google.com", "tlsrec-midsld")
        )
        val cuts = setOf("www.youtube.com", "m.youtube.com")
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "deadbeefcafebabe",
            results = results,
            cutHosts = cuts,
            sense = sense(isWifi = false),
            nowMs = 3000L
        )
        // ECH suspected (no ECH wins) + sniRate 0.2 <0.3 => 32K
        assertTrue(fp.byteCapDetected)
        assertEquals(32768, fp.byteCapBytes)
        assertEquals("irancell", fp.closestProfile)
    }

    @Test
    fun `single cut with heavy SNI still detected low confidence`() {
        val results = listOf(
            blocked("www.youtube.com"),
            blocked("m.youtube.com"),
            blocked("www.instagram.com"),
            ok("www.wikipedia.org"),
            ok("x.com")
        )
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "aabbccddeeff0011",
            results = results,
            cutHosts = setOf("m.youtube.com"),
            sense = sense(),
            nowMs = 4000L
        )
        assertTrue(fp.byteCapDetected)
        assertTrue(fp.byteCapConfidence in 0.19f..0.21f)
        // confidence <0.5 => WARN in CI, not FAIL
        assertTrue(fp.byteCapConfidence < 0.5f)
    }

    @Test
    fun `no cut means no cap`() {
        val results = listOf(ok("www.youtube.com"), ok("x.com"), ok("discord.com"))
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "aabbccddeeff0011",
            results = results,
            sense = sense(),
            nowMs = 5000L
        )
        assertFalse(fp.byteCapDetected)
        assertNull(fp.byteCapBytes)
    }

    @Test
    fun `merge same scope sums counters and recomputes`() {
        val a = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "aabbccddeeff0011",
            results = listOf(blocked("www.youtube.com"), ok("x.com")),
            cutHosts = setOf("m.youtube.com", "www.youtube.com"),
            sense = sense(),
            nowMs = 1000L
        )
        val b = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "aabbccddeeff0011",
            results = listOf(blocked("www.instagram.com"), ok("www.wikipedia.org"), ok("discord.com")),
            cutHosts = emptySet(),
            sense = sense(quicBlocked = true),
            nowMs = 2000L
        )
        val merged = DpiFingerprintBuilder.merge(a, b)!!
        assertEquals(5, merged.totalProbed)
        assertEquals(2, merged.totalBlocked)
        assertEquals(2, merged.totalCut)
        assertTrue(merged.quicBlocked) // OR
        assertEquals("aabbccddeeff0011", merged.scopeHash)
        assertEquals(2000L, merged.capturedAtMs)
    }

    @Test
    fun `merge different scopes returns null`() {
        val a = DpiFingerprintBuilder.fromBlockCheck("aabbccddeeff0011", listOf(blocked("x.com")), nowMs = 1000L)
        val b = DpiFingerprintBuilder.fromBlockCheck("bbccddeeff001122", listOf(blocked("x.com")), nowMs = 1000L)
        assertNull(DpiFingerprintBuilder.merge(a, b))
    }

    @Test
    fun `aggregate list requires same scope`() {
        val fps = listOf(
            DpiFingerprintBuilder.fromBlockCheck("aabbccddeeff0011", listOf(blocked("a.com")), nowMs = 1000L),
            DpiFingerprintBuilder.fromBlockCheck("aabbccddeeff0011", listOf(ok("b.com")), nowMs = 2000L)
        )
        val agg = DpiFingerprintBuilder.aggregate(fps)!!
        assertEquals(2, agg.totalProbed)
        val mixed = listOf(
            DpiFingerprintBuilder.fromBlockCheck("aabbccddeeff0011", listOf(blocked("a.com")), nowMs = 1000L),
            DpiFingerprintBuilder.fromBlockCheck("bb00000000000000", listOf(blocked("b.com")), nowMs = 1000L)
        )
        assertNull(DpiFingerprintBuilder.aggregate(mixed))
    }

    @Test
    fun `categorizeHost is privacy-safe — custom hosts bucketed not stored raw`() {
        assertEquals("youtube", DpiFingerprint.categorizeHost("www.youtube.com"))
        assertEquals("youtube", DpiFingerprint.categorizeHost("rr1---sn-abc.googlevideo.com"))
        assertEquals("youtube", DpiFingerprint.categorizeHost("yt3.ggpht.com"))
        assertEquals("telegram", DpiFingerprint.categorizeHost("web.telegram.org"))
        assertEquals("telegram", DpiFingerprint.categorizeHost("t.me"))
        assertEquals("instagram", DpiFingerprint.categorizeHost("scontent.cdninstagram.com"))
        assertEquals("discord", DpiFingerprint.categorizeHost("gateway.discord.gg"))
        // Custom user domain → not raw, just bucket
        val cat = DpiFingerprint.categorizeHost("my-private-server.example123.net")
        assertTrue(cat.startsWith("custom:"))
        assertFalse(cat.contains("my-private-server"))
    }

    @Test
    fun `normalizeScopeHash accepts only 16 hex or star`() {
        assertEquals("*", DpiFingerprint.normalizeScopeHash(null))
        assertEquals("*", DpiFingerprint.normalizeScopeHash(""))
        assertEquals("*", DpiFingerprint.normalizeScopeHash("zz-not-hex"))
        assertEquals("aabbccddeeff0011", DpiFingerprint.normalizeScopeHash("AABBCCDDEEFF0011"))
        assertEquals("aabbccddeeff0011", DpiFingerprint.normalizeScopeHash("aabbccddeeff0011"))
        assertEquals("*", DpiFingerprint.normalizeScopeHash("short"))
    }

    @Test
    fun `fromEngineEvents respects scope isolation`() {
        val events = listOf(
            ShroudlyEvent.HostEvent(kind = "bypass", host = "www.youtube.com", strategy = "ech-tlsrec", attempts = 1, stage = null, note = "ech", raw = false, port = 443, scope = "aabbccddeeff0011"),
            ShroudlyEvent.HostEvent(kind = "cut", host = "m.youtube.com", strategy = "ech-tlsrec", attempts = 2, stage = "stall16k", note = "stall16k", raw = false, port = 443, scope = "aabbccddeeff0011"),
            ShroudlyEvent.HostEvent(kind = "cut", host = "m.youtube.com", strategy = "ech-tlsrec", attempts = 2, stage = "stall16k", note = "stall16k", raw = false, port = 443, scope = "bb00000000000000") // other network
        )
        val fpA = DpiFingerprintBuilder.fromEngineEvents("aabbccddeeff0011", events, sense(isWifi = false), nowMs = 6000L)
        assertEquals(2, fpA.totalProbed) // www.youtube.com + m.youtube.com (second cut same host deduped)
        assertEquals(1, fpA.totalCut)
        // Other network's cut not counted
        val fpB = DpiFingerprintBuilder.fromEngineEvents("bb00000000000000", events, sense(), nowMs = 6000L)
        assertEquals(1, fpB.totalCut)
    }

    @Test
    fun `toL7Spec generates deterministic rule text`() {
        val fp = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "aabbccddeeff0011",
            results = listOf(blocked("www.youtube.com"), blocked("m.youtube.com"), ok("x.com"), blocked("www.instagram.com"), ok("www.wikipedia.org")),
            cutHosts = setOf("m.youtube.com", "www.youtube.com"),
            sense = sense(quicBlocked = true),
            nowMs = 7000L
        )
        val spec = DpiFingerprintBuilder.toL7Spec(fp)
        assertTrue(spec.contains("sni_block .youtube.com"))
        assertTrue(spec.contains("byte_cap 16384"))
    }

    @Test
    fun `json round-trip preserves all fields`() {
        val orig = DpiFingerprintBuilder.fromBlockCheck(
            scopeHash = "deadbeefcafebabe",
            results = listOf(blocked("www.youtube.com"), ok("x.com", "oob-mci")),
            cutHosts = setOf("m.youtube.com"),
            sense = sense(isHotspot = true),
            pack = ShroudlyBlockCheckPack.GENERAL,
            nowMs = 8000L
        )
        val json = orig.toJson()
        val restored = DpiFingerprint.fromJson(json)!!
        assertEquals(orig.scopeHash, restored.scopeHash)
        assertEquals(orig.sniBlockRate, restored.sniBlockRate, 0.001f)
        assertEquals(orig.byteCapBytes, restored.byteCapBytes)
        assertEquals(orig.totalCut, restored.totalCut)
    }

    @Test
    fun `store bounded and TTL-evicted`() {
        val dir = Files.createTempDirectory("dpi-store-test").toFile()
        try {
            DpiFingerprintStore.clear(dir)
            val now = 1_000_000L
            val fp = DpiFingerprintBuilder.fromBlockCheck("aabbccddeeff0011", listOf(blocked("www.youtube.com")), nowMs = now)
            DpiFingerprintStore.record(dir, fp, nowMs = now)
            assertEquals(1, DpiFingerprintStore.load(dir, nowMs = now).size)
            // Second different network
            val fp2 = DpiFingerprintBuilder.fromBlockCheck("bbccddeeff001122", listOf(ok("x.com")), nowMs = now)
            DpiFingerprintStore.record(dir, fp2, nowMs = now)
            assertEquals(2, DpiFingerprintStore.load(dir, nowMs = now).size)
            // Expired (31 days)
            val expiredNow = now + 31L * 24 * 60 * 60 * 1000L
            assertEquals(0, DpiFingerprintStore.load(dir, nowMs = expiredNow).size)
            // Over-capacity eviction: add 17 networks, only 16 remain
            DpiFingerprintStore.clear(dir)
            for (i in 0 until 17) {
                val h = "%016x".format(i.toLong())
                val f = DpiFingerprintBuilder.fromBlockCheck(h, listOf(blocked("a$i.test")), nowMs = now + i)
                DpiFingerprintStore.record(dir, f, nowMs = now + i)
            }
            assertEquals(16, DpiFingerprintStore.load(dir, nowMs = now + 100).size)
            // formatForReport never leaks full hash
            val report = DpiFingerprintStore.formatForReport(dir, nowMs = now + 100)
            assertTrue(report.contains("scope="))
            assertFalse(report.contains("aabbccddeeff0011")) // full hash not in report, only prefix
            assertTrue(report.contains("aabb") || report.contains("scope=0"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `scopeHash empty produces empty fingerprint`() {
        val fp = DpiFingerprint(scopeHash = "", capturedAtMs = 1000L)
        assertTrue(fp.isEmpty())
        assertEquals("*", DpiFingerprint.normalizeScopeHash(""))
    }
}
