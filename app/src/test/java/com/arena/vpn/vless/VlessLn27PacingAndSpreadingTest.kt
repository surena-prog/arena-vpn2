package com.arena.vpn.vless

import java.net.SocketException
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for LN-27 (`FG-08` Half-Open Dial Rate Limiter + `FG-07` > 24 MiB/s Multi-IP Load Spreading).
 */
class VlessLn27PacingAndSpreadingTest {

    @Test
    fun `half-open dial limiter allows 8-token instant burst then paces at 41ms and caps storms`() {
        val limiter = VlessHalfOpenDialLimiter(
            maxConcurrent = 24,
            paceMs = 41L,
            burstTokens = 8,
            maxQueueMs = 1_200L
        )
        val t0 = 50_000L
        // Initial 8-token burst passes with 0ms delay
        repeat(8) {
            assertEquals(0L, limiter.scheduleWaitMs(t0))
        }
        // Boundary slot at exact t0 is still 0ms, next slot paces by 41ms
        assertEquals(0L, limiter.scheduleWaitMs(t0))
        assertEquals(41L, limiter.scheduleWaitMs(t0))
        assertEquals(82L, limiter.scheduleWaitMs(t0))

        // Exhausting the 1,200ms queue trips the storm circuit breaker (-1L) without wedging
        var rejected = 0
        repeat(40) {
            val w = limiter.scheduleWaitMs(t0)
            if (w < 0L) rejected++
        }
        assertTrue("Expected storm circuit breaker rejections", rejected >= 10)

        // Advancing clock by >= burst window refills full zero-wait burst immediately
        assertEquals(0L, limiter.scheduleWaitMs(t0 + 2_500L))
    }

    @Test
    fun `withHalfOpenSlot counts throttled bursts and releases semaphore on storm rejection`() {
        val limiter = VlessHalfOpenDialLimiter(
            maxConcurrent = 4,
            paceMs = 20L,
            burstTokens = 2,
            maxQueueMs = 35L
        )
        val throttled = AtomicInteger(0)
        // Drain burst + fill queue up to storm cap
        repeat(4) {
            limiter.withHalfOpenSlot(timeoutMs = 500, onThrottled = { throttled.incrementAndGet() }) {}
        }
        assertTrue(throttled.get() >= 1)

        // Storm excess throws SocketException and releases semaphore cleanly
        val stormLimiter = VlessHalfOpenDialLimiter(
            maxConcurrent = 2,
            paceMs = 90L,
            burstTokens = 1,
            maxQueueMs = 25L
        )
        var threw = false
        try {
            val now = System.currentTimeMillis()
            repeat(3) { stormLimiter.scheduleWaitMs(now) }
            stormLimiter.withHalfOpenSlot(timeoutMs = 500) {}
        } catch (_: SocketException) {
            threw = true
        }
        assertTrue(threw)
        Thread.sleep(95L)
        // Verify semaphore permit was released on storm rejection
        var postStormRan = false
        stormLimiter.withHalfOpenSlot(timeoutMs = 500) { postStormRan = true }
        assertTrue(postStormRan)
    }

    @Test
    fun `throughput load spreader activates at 24 MiB per sec and holds hysteresis`() {
        val spreader = VlessThroughputLoadSpreader(
            highWaterBps = 24L * 1024L * 1024L,
            lowWaterBps = 16L * 1024L * 1024L,
            holdWindowMs = 15_000L,
            sampleWindowMs = 1_000L
        )
        var bytes = 0L
        assertFalse(spreader.sampleAndCheckActive(bytes, 1_000L))

        // 10 MiB/s stays on single Clean IP
        bytes += 10L * 1024L * 1024L
        assertFalse(spreader.sampleAndCheckActive(bytes, 2_000L))

        // 26 MiB/s crosses 24 MiB/s threshold -> multi-IP load spreading activates
        bytes += 26L * 1024L * 1024L
        assertTrue(spreader.sampleAndCheckActive(bytes, 3_000L))

        // 18 MiB/s sustained across the 7s window (3_000 -> 10_000) (> 16 MiB/s low water) refreshes hysteresis hold
        bytes += 7L * 18L * 1024L * 1024L
        assertTrue(spreader.sampleAndCheckActive(bytes, 10_000L))

        // Idle for < 15s keeps load spreading active; >= 15s below low water deactivates cleanly
        assertTrue(spreader.sampleAndCheckActive(bytes, 24_000L))
        assertFalse(spreader.sampleAndCheckActive(bytes, 25_500L))
    }

    @Test
    fun `session stripes streams 50-50 across distinct Clean IPs above 24 MiB per sec`() {
        val uri = "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443" +
            "?encryption=none&security=tls&type=ws&host=cdn.example.com&sni=cdn.example.com&path=%2Fws#test"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            cleanEndpointOverride = "172.66.40.10:443",
            backupCleanEndpoints = listOf("172.66.44.91:443"),
            warmPoolEnabled = false
        )

        // Below 24 MiB/s: 100% of streams stay on primary clean-override IP
        session.throughputLoadSpreader.sampleAndCheckActive(0L, 1_000L)
        val (belowCand, belowStriped) = session.selectStreamDialCandidate(1_500L)
        assertEquals("172.66.40.10", belowCand.dialHost)
        assertFalse(belowStriped)

        // Simulate 28 MiB transferred in 1 second -> > 24 MiB/s load spreading activates
        session.bytesDown.set(28L * 1024L * 1024L)
        val sec = session.resolveSecondarySpreadCandidate(nowMs = 2_100L)
        assertNotNull(sec)
        assertEquals("172.66.44.91", sec!!.dialHost)

        val pickedHosts = mutableSetOf<String>()
        repeat(4) {
            val (cand, _) = session.selectStreamDialCandidate(2_100L)
            pickedHosts += cand.dialHost
        }
        assertEquals(setOf("172.66.40.10", "172.66.44.91"), pickedHosts)
        assertEquals(2L, session.loadSpreadStripedStreams.get())
        assertNotEquals(belowCand.dialHost, sec.dialHost)
    }
}
