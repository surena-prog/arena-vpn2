package com.arena.vpn.vless

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the VLESS data-plane health view (`BUG-2026-038`, `BUG-2026-039`).
 *
 * The point of the health line is that a "connected but nothing moves" session must stop being
 * invisible: a dead listener or a saturated pool has to be visible in the console, while an idle
 * tunnel must stay silent so the ring buffer is not flooded.
 */
class VlessStreamHealthTest {

    private fun snapshot(
        activeStreams: Int = 0,
        totalStreams: Long = 0L,
        upThreads: Int = 0,
        upQueue: Int = 0,
        downThreads: Int = 0,
        downQueue: Int = 0,
        rejectedStreams: Long = 0L,
        evictedStreams: Long = 0L,
        acceptAlive: Boolean = true,
        sinceLastDialOkMs: Long? = 1_000L
    ) = VlessStreamHealth.Snapshot(
        activeStreams = activeStreams,
        totalStreams = totalStreams,
        upThreads = upThreads,
        upQueue = upQueue,
        upCapacity = 64,
        downThreads = downThreads,
        downQueue = downQueue,
        downCapacity = 72,
        rejectedStreams = rejectedStreams,
        acceptAlive = acceptAlive,
        sinceLastDialOkMs = sinceLastDialOkMs,
        evictedStreams = evictedStreams
    )

    @Test
    fun `an idle healthy tunnel is reported as OK`() {
        assertTrue(VlessStreamHealth.format(snapshot()).contains("Health OK"))
    }

    @Test
    fun `an idle healthy tunnel stays silent`() {
        assertFalse(snapshot().shouldReport)
    }

    @Test
    fun `live streams make the line worth printing`() {
        assertTrue(snapshot(activeStreams = 3).shouldReport)
    }

    @Test
    fun `a rejected connection makes the line worth printing even when idle`() {
        assertTrue(snapshot(rejectedStreams = 1L).shouldReport)
    }

    @Test
    fun `a reclaimed stream makes the line worth printing even when idle`() {
        assertTrue(snapshot(evictedStreams = 2L).shouldReport)
    }

    @Test
    fun `a dead listener is reported as DEAD`() {
        val line = VlessStreamHealth.format(snapshot(acceptAlive = false))
        assertTrue(line, line.contains("Health DEAD"))
        assertTrue(snapshot(acceptAlive = false).shouldReport)
    }

    @Test
    fun `a dead listener wins over saturation in the reported state`() {
        val line = VlessStreamHealth.format(
            snapshot(upThreads = 64, upQueue = 32, acceptAlive = false)
        )
        assertTrue(line, line.contains("Health DEAD"))
    }

    @Test
    fun `full pools with a waiting queue are reported as SATURATED`() {
        val saturated = snapshot(upThreads = 64, upQueue = 2)
        assertTrue(saturated.saturated)
        assertTrue(VlessStreamHealth.format(saturated).contains("Health SATURATED"))
    }

    @Test
    fun `full pools with an empty queue are not saturation`() {
        assertFalse(snapshot(upThreads = 64, upQueue = 0).saturated)
    }

    @Test
    fun `a waiting queue with spare threads is not saturation`() {
        assertFalse(snapshot(upThreads = 10, upQueue = 5).saturated)
    }

    @Test
    fun `the line carries every counter that matters`() {
        val line = VlessStreamHealth.format(
            snapshot(
                activeStreams = 4,
                totalStreams = 900,
                rejectedStreams = 7,
                evictedStreams = 5,
                sinceLastDialOkMs = 3_000L
            )
        )
        assertTrue(line, line.contains("streams=4/900"))
        assertTrue(line, line.contains("up=0/64q0"))
        assertTrue(line, line.contains("down=0/72q0"))
        assertTrue(line, line.contains("rejected=7"))
        assertTrue(line, line.contains("evicted=5"))
        assertTrue(line, line.contains("lastDial=3s"))
    }

    @Test
    fun `an age that never happened is a dash`() {
        assertEquals("-", VlessStreamHealth.describeAge(null))
        assertTrue(VlessStreamHealth.format(snapshot(sinceLastDialOkMs = null)).contains("lastDial=-"))
    }

    @Test
    fun `ages are shortened to a readable unit`() {
        assertEquals("0ms", VlessStreamHealth.describeAge(0L))
        assertEquals("450ms", VlessStreamHealth.describeAge(450L))
        assertEquals("5s", VlessStreamHealth.describeAge(5_900L))
        assertEquals("3m", VlessStreamHealth.describeAge(180_000L))
        assertEquals("2h", VlessStreamHealth.describeAge(7_200_000L))
    }

    @Test
    fun `a negative age cannot appear`() {
        assertEquals("0ms", VlessStreamHealth.describeAge(-5L))
    }
}
