package com.arena.vpn.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the `hev-socks5-tunnel` stop verdict (`BUG-2026-043`).
 *
 * The point is narrow and worth pinning: upstream clears `is_running` even when `pthread_join`
 * fails, so a "not running" reading cannot be trusted on its own, and a retry cannot repair the
 * case because the same call already cleared `thread_joinable`.
 */
class HevStopGuardTest {

    @Test
    fun `an accepted stop with the library reporting down is confirmed silently`() {
        val outcome = HevStopGuard.evaluate(accepted = true, stillRunning = false)
        assertTrue(outcome.confirmed)
        assertFalse(outcome.warn)
        assertTrue(outcome.message.isEmpty())
    }

    @Test
    fun `a failed join is never a success even when the library reports down`() {
        val outcome = HevStopGuard.evaluate(accepted = false, stillRunning = false)
        assertFalse(outcome.confirmed)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("pthread_join"))
    }

    @Test
    fun `an accepted stop that leaves the tunnel running is reported`() {
        val outcome = HevStopGuard.evaluate(accepted = true, stillRunning = true)
        assertFalse(outcome.confirmed)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("still reports running"))
    }

    @Test
    fun `a rejected stop with the tunnel still running is reported`() {
        val outcome = HevStopGuard.evaluate(accepted = false, stillRunning = true)
        assertFalse(outcome.confirmed)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("did not stop"))
    }

    @Test
    fun `only one of the four combinations is silent`() {
        val outcomes = listOf(
            HevStopGuard.evaluate(true, false),
            HevStopGuard.evaluate(false, false),
            HevStopGuard.evaluate(true, true),
            HevStopGuard.evaluate(false, true)
        )
        assertTrue(outcomes.count { it.confirmed } == 1)
        assertTrue(outcomes.count { it.warn } == 3)
    }

    @Test
    fun `every unconfirmed verdict carries a non-empty diagnostic`() {
        listOf(
            HevStopGuard.evaluate(false, false),
            HevStopGuard.evaluate(true, true),
            HevStopGuard.evaluate(false, true)
        ).forEach { outcome ->
            assertFalse(outcome.confirmed)
            assertTrue(outcome.message.isNotBlank())
        }
    }
}
