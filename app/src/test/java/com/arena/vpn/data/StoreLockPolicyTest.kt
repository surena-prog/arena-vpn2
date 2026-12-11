package com.arena.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the lock-failure policy (`BUG-2026-049`).
 *
 * The rule worth pinning: a write never proceeds without the cross-process lock, and a lockless
 * read is always visible in the log instead of being indistinguishable from a normal one.
 */
class StoreLockPolicyTest {

    @Test
    fun `a write never runs without the lock`() {
        val outcome = StoreLockPolicy.onUnavailable(StoreLockPolicy.Stage.WRITE)
        assertFalse(outcome.proceedWithoutLock)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("refusing to write"))
    }

    @Test
    fun `a read proceeds but says so`() {
        val outcome = StoreLockPolicy.onUnavailable(StoreLockPolicy.Stage.READ)
        assertTrue(outcome.proceedWithoutLock)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("reading without it"))
    }

    @Test
    fun `the two stages never share a verdict`() {
        val write = StoreLockPolicy.onUnavailable(StoreLockPolicy.Stage.WRITE)
        val read = StoreLockPolicy.onUnavailable(StoreLockPolicy.Stage.READ)
        assertFalse(write.proceedWithoutLock == read.proceedWithoutLock)
        assertFalse(write.message == read.message)
    }

    @Test
    fun `retries stop after the configured number of attempts`() {
        assertEquals(40, StoreLockPolicy.ATTEMPTS)
        assertTrue(StoreLockPolicy.shouldRetry(1))
        assertTrue(StoreLockPolicy.shouldRetry(39))
        assertFalse(StoreLockPolicy.shouldRetry(40))
        assertFalse(StoreLockPolicy.shouldRetry(41))
    }

    /**
     * The lock wait must stay bounded well under the 5s ANR threshold. This is
     * the regression that let `FileChannel.lock()` park `:vpn` in fcntl
     * indefinitely while the main process held the store lock (netreg 6130af7:
     * `FileDispatcherImpl_lock0` in the ANR trace). The loop now polls
     * `tryLock()` with this budget, so the worst case is the budget, not forever.
     */
    @Test
    fun `the lock wait budget stays under the ANR threshold`() {
        val worstCaseMs = StoreLockPolicy.ATTEMPTS * StoreLockPolicy.RETRY_DELAY_MS
        assertTrue("budget=${worstCaseMs}ms must beat the 5s ANR limit", worstCaseMs < 5_000)
        assertTrue("budget must still absorb a real store overlap", worstCaseMs >= 1_000)
    }

    @Test
    fun `every verdict carries a diagnostic`() {
        StoreLockPolicy.Stage.values().forEach { stage ->
            assertTrue(StoreLockPolicy.onUnavailable(stage).message.isNotBlank())
        }
    }
}
