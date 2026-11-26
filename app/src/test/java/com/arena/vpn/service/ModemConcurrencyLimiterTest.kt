package com.arena.vpn.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Regression suite for `BUG-2026-252` (home-CPE NAT/DNS saturation) and `BUG-2026-253`
 * (a connect parked behind a scan), plus the new observability surface.
 *
 * These tests are deliberately about *behaviour that the old object did not have*:
 * the previous `Semaphore(1)` passed a "serialises jobs" test trivially, which is exactly why
 * the defect survived — none of its real properties (rate, boundedness, cancellability,
 * observability) were asserted anywhere.
 */
class ModemConcurrencyLimiterTest {

    @Test
    fun `permit is released even when the block throws, so a crash cannot wedge every later scan`() {
        val result = kotlinx.coroutines.runBlocking {
            runCatching {
                ModemConcurrencyLimiter.withPermit(isWifiModem = true) {
                    throw IllegalStateException("scanner blew up mid-wave")
                }
            }
            // The permit must be back: the very next scan has to be able to run.
            ModemConcurrencyLimiter.withPermit(isWifiModem = true) { "second scan ran" }
        }
        assertEquals("second scan ran", result)
        assertEquals(
            ModemConcurrencyLimiter.WIFI_CONCURRENCY,
            ModemConcurrencyLimiter.permitsAvailable(isWifiModem = true)
        )
    }

    @Test
    fun `an unavailable permit returns null instead of hanging forever`() {
        // Hold the only Wi-Fi permit on another thread for longer than the wait timeout.
        val holderStarted = CountDownLatch(1)
        val releaseHolder = CountDownLatch(1)
        val holder = Thread {
            kotlinx.coroutines.runBlocking {
                ModemConcurrencyLimiter.withPermit(isWifiModem = true) {
                    holderStarted.countDown()
                    releaseHolder.await(10, TimeUnit.SECONDS)
                }
            }
        }
        holder.isDaemon = true
        holder.start()
        assertTrue("holder never acquired", holderStarted.await(5, TimeUnit.SECONDS))

        // A 150 ms budget must expire rather than waiting for the 10 s holder.
        val t0 = System.currentTimeMillis()
        val refused = kotlinx.coroutines.runBlocking {
            ModemConcurrencyLimiter.withPermit(isWifiModem = true, timeoutMs = 150L) { "should not run" }
        }
        val elapsed = System.currentTimeMillis() - t0

        releaseHolder.countDown()
        holder.join(5_000)

        assertNull("a refused permit must be observable as null, not a silent no-op", refused)
        assertTrue("the wait must be bounded by the timeout, took ${elapsed}ms", elapsed < 3_000L)
    }

    @Test
    fun `pacing spaces successive dials by the guarded interval`() {
        // Warm the deadline so the first call does not consume an unrelated wait.
        ModemConcurrencyLimiter.paceDial(isWifiModem = true)
        val t0 = System.nanoTime()
        repeat(4) { ModemConcurrencyLimiter.paceDial(isWifiModem = true) }
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        // Four dials at 60 ms must take at least three gaps (~180 ms). Allow slack for a loaded CI
        // box, but never zero — zero is the old (burst) behaviour this fix removes.
        assertTrue(
            "4 paced dials took ${elapsedMs}ms; expected >= 150ms at " +
                "${ModemConcurrencyLimiter.WIFI_DIAL_SPACING_MS}ms spacing",
            elapsedMs >= 150L
        )
    }

    @Test
    fun `the open-socket budget is a hard ceiling and is fully released`() {
        ModemConcurrencyLimiter.resetForTest()
        var granted = 0
        // Ask for far more than the budget: exactly the budget may be granted.
        repeat(200) {
            if (ModemConcurrencyLimiter.openSocket(isWifiModem = true)) granted++
        }
        assertEquals(
            "the CPE budget must be a hard ceiling, not a suggestion",
            ModemConcurrencyLimiter.WIFI_OPEN_SOCKET_BUDGET.toInt(),
            granted
        )
        repeat(granted) { ModemConcurrencyLimiter.closeSocket() }
        val snap = ModemConcurrencyLimiter.snapshot()
        assertEquals(0L, snap.openSockets)
        assertEquals(
            ModemConcurrencyLimiter.WIFI_OPEN_SOCKET_BUDGET,
            snap.socketHighWater
        )
        assertTrue("refusals must be counted for diagnostics", snap.throttledEvents > 0L)
    }

    @Test
    fun `snapshot exposes the evidence the diagnostics screen and ledger need`() {
        ModemConcurrencyLimiter.resetForTest()
        assertNotNull(ModemConcurrencyLimiter.openSocket(isWifiModem = false))
        ModemConcurrencyLimiter.closeSocket()
        val snap = ModemConcurrencyLimiter.snapshot()
        assertTrue(snap.wifiPermitsAvailable >= 0)
        assertTrue(snap.cellularPermitsAvailable >= 0)
        assertFalse("high-water must be a Long, not a negative sentinel", snap.socketHighWater < 0L)
    }
}
