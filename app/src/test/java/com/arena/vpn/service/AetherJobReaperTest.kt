package com.arena.vpn.service

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for `BUG-2026-034`: a failed Aether teardown must never orphan a native job.
 */
class AetherJobReaperTest {

    private class Harness(
        var now: Long = 0L,
        val missing: MutableSet<Long> = mutableSetOf(),
        val doneAfter: Long = 0L
    ) {
        var cancels = 0
        var polls = 0
        var frees = 0
        var cancelThrows = false
        var freeThrows = false
        var freeOk = true
        var pollGarbage = false
        var awaitResult: Boolean? = null
        var awaitThrows = false
        var awaitCalls = 0
        var awaitBudgetMs = -1L
        val freed = mutableListOf<Long>()

        /** Advance the fake clock per poll so a bounded wait always terminates. */
        var clockStepMs = 15L

        fun reaper() = AetherJobReaper(
            cancelJob = { id ->
                cancels++
                if (cancelThrows) error("jni bridge is gone")
                if (id in missing) """{"ok":false,"error":"there is no job $id"}"""
                else """{"ok":true,"cancelled":$id}"""
            },
            pollJob = { id ->
                polls++
                when {
                    pollGarbage -> "<html>not json</html>"
                    id in missing -> """{"ok":false,"error":"there is no job $id"}"""
                    now >= doneAfter -> """{"ok":true,"state":"done"}"""
                    else -> """{"ok":true,"state":"running"}"""
                }
            },
            freeJob = { id ->
                frees++
                if (freeThrows) error("jni bridge is gone")
                if (freeOk) {
                    freed += id
                    """{"ok":true,"freed":$id}"""
                } else {
                    """{"ok":false,"error":"registry is busy"}"""
                }
            },
            delayMs = { ms -> now += maxOf(ms, clockStepMs) },
            nowMs = { now },
            awaitExit = awaitResult?.let { answer ->
                { _, budget ->
                    awaitCalls++
                    awaitBudgetMs = budget
                    if (awaitThrows) throw UnsatisfiedLinkError("no such symbol")
                    answer
                }
            },
            exitGraceMs = 240L,
            pollStepMs = 15L
        )
    }

    @Test
    fun `a cancelled and finished job is freed and stops being tracked`() = runBlocking {
        val h = Harness(doneAfter = 0L)
        val reaper = h.reaper()
        reaper.track(7L)

        assertEquals(1, reaper.reap())
        assertEquals(listOf(7L), h.freed)
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `a throwing cancel keeps the job tracked so the next teardown retries it`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply { cancelThrows = true }
        val reaper = h.reaper()
        reaper.track(11L)

        assertEquals(0, reaper.reap())
        assertEquals(listOf(11L), reaper.pendingJobIds)
        assertEquals(0, h.frees)

        // The bridge recovers: the retry on the next teardown must not lose the id.
        h.cancelThrows = false
        assertEquals(1, reaper.reap())
        assertEquals(listOf(11L), h.freed)
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `a throwing free keeps the job tracked instead of dropping it`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply { freeThrows = true }
        val reaper = h.reaper()
        reaper.track(12L)

        assertEquals(0, reaper.reap())
        assertEquals(listOf(12L), reaper.pendingJobIds)

        h.freeThrows = false
        assertEquals(1, reaper.reap())
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `a rejected free keeps the job tracked`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply { freeOk = false }
        val reaper = h.reaper()
        reaper.track(13L)

        assertEquals(0, reaper.reap())
        assertEquals(listOf(13L), reaper.pendingJobIds)
    }

    @Test
    fun `an unknown job is dropped because nothing is left to free`() = runBlocking {
        val h = Harness()
        h.missing += 21L
        val reaper = h.reaper()
        reaper.track(21L)

        assertEquals(1, reaper.reap())
        assertEquals(0, h.polls)
        assertEquals(0, h.frees)
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `a garbage poll reply ends the bounded wait and the job is still freed`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply { pollGarbage = true }
        val reaper = h.reaper()
        reaper.track(31L)

        assertEquals(1, reaper.reap())
        // garbage poll output stops the wait early, but the free still had to happen
        assertEquals(1, h.frees)
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `the wait is bounded when the core never reports done`() = runBlocking {
        val h = Harness(doneAfter = Long.MAX_VALUE)
        val reaper = h.reaper()
        reaper.track(41L)

        assertEquals(1, reaper.reap())
        // 240ms grace / 15ms step => the poll loop must not spin forever
        assertTrue("polled ${h.polls} times", h.polls in 1..40)
        assertTrue(h.now >= 240L)
        assertEquals(listOf(41L), h.freed)
    }

    @Test
    fun `several tracked jobs are released in one pass`() = runBlocking {
        val h = Harness(doneAfter = 0L)
        val reaper = h.reaper()
        reaper.track(51L)
        reaper.track(52L)
        reaper.track(-1L)
        reaper.track(0L)

        assertEquals(2, reaper.reap())
        assertEquals(listOf(51L, 52L), h.freed)
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `a native exit confirmation skips the poll loop entirely`() = runBlocking {
        val h = Harness(doneAfter = Long.MAX_VALUE).apply { awaitResult = true }
        val reaper = h.reaper()
        reaper.track(61L)

        assertEquals(1, reaper.reap())
        assertEquals(1, h.awaitCalls)
        assertEquals(AetherJobReaper.EXIT_GRACE_MS, h.awaitBudgetMs)
        assertEquals(0, h.polls)
        assertEquals(0, reaper.unconfirmedExits)
        assertEquals(listOf(61L), h.freed)
    }

    @Test
    fun `an unconfirmed native exit is counted instead of being called clean`() = runBlocking {
        val h = Harness(doneAfter = Long.MAX_VALUE).apply { awaitResult = false }
        val reaper = h.reaper()
        reaper.track(62L)

        assertEquals(1, reaper.reap())
        // the await already spent the whole budget, so polling it again would only cost time
        assertEquals(0, h.polls)
        assertEquals(1, reaper.unconfirmedExits)
        assertEquals(listOf(62L), h.freed)
        assertFalse(reaper.hasPending)
    }

    @Test
    fun `a missing native symbol falls back to polling`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply {
            awaitResult = true
            awaitThrows = true
        }
        val reaper = h.reaper()
        reaper.track(63L)

        assertEquals(1, reaper.reap())
        assertEquals(1, h.awaitCalls)
        assertTrue("polling must still confirm the exit", h.polls >= 1)
        assertEquals(0, reaper.unconfirmedExits)
        assertEquals(listOf(63L), h.freed)
    }

    @Test
    fun `the pending set stays bounded when the bridge is permanently broken`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply { cancelThrows = true }
        val reaper = h.reaper()
        repeat(AetherJobReaper.MAX_PENDING + 5) { i -> reaper.track(100L + i) }

        assertEquals(AetherJobReaper.MAX_PENDING, reaper.pendingJobIds.size)
        assertEquals(0, reaper.reap())
        // newest ids survive, oldest are evicted
        assertEquals(105L, reaper.pendingJobIds.first())
    }

    @Test
    fun `stopAndAwait releases a single owned job and retains it on bridge failure`() = runBlocking {
        val h = Harness(doneAfter = 0L).apply { freeThrows = true }
        val reaper = h.reaper()

        assertFalse(reaper.stopAndAwait(77L))
        assertEquals(listOf(77L), reaper.pendingJobIds)

        h.freeThrows = false
        assertTrue(reaper.stopAndAwait(77L))
        assertEquals(listOf(77L), h.freed)
        assertFalse(reaper.hasPending)
    }
}
