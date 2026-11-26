package com.arena.vpn.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the destroy-time teardown budget (`BUG-2026-044`, `BUG-2026-045`).
 *
 * The narrow point worth pinning: only a teardown that finished inside the budget lets `onDestroy`
 * return without touching `tun0` itself. Every other outcome must both force the close and say why,
 * because a silent fallback would look exactly like a clean teardown.
 */
class DestroyTeardownBudgetTest {

    @Test
    fun `a teardown that finished inside the budget needs no fallback and stays silent`() {
        val outcome = DestroyTeardownBudget.evaluate(finishedWithinBudget = true)
        assertFalse(outcome.forceCloseTun)
        assertFalse(outcome.warn)
        assertTrue(outcome.message.isEmpty())
    }

    @Test
    fun `an unfinished teardown forces the close and reports it`() {
        val outcome = DestroyTeardownBudget.evaluate(finishedWithinBudget = false)
        assertTrue(outcome.forceCloseTun)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("did not finish"))
    }

    @Test
    fun `the fallback names the budget that actually elapsed`() {
        val outcome = DestroyTeardownBudget.evaluate(finishedWithinBudget = false, budgetMs = 1_500L)
        assertTrue(outcome.message.contains("1500ms"))
        assertEquals(DestroyTeardownBudget.BUDGET_MS, 900L)
    }

    @Test
    fun `only one of the two verdicts is silent`() {
        val outcomes = listOf(
            DestroyTeardownBudget.evaluate(finishedWithinBudget = true),
            DestroyTeardownBudget.evaluate(finishedWithinBudget = false)
        )
        assertEquals(1, outcomes.count { !it.forceCloseTun })
        assertEquals(1, outcomes.count { it.warn })
    }

    @Test
    fun `the fallback never claims the teardown was clean`() {
        val message = DestroyTeardownBudget.evaluate(finishedWithinBudget = false).message.lowercase()
        assertFalse(message.contains("clean"))
        assertFalse(message.contains("success"))
    }

    @Test
    fun `a non-positive budget still yields the fallback instead of silence`() {
        val outcome = DestroyTeardownBudget.evaluate(finishedWithinBudget = false, budgetMs = 0L)
        assertTrue(outcome.forceCloseTun)
        assertTrue(outcome.warn)
        assertTrue(outcome.message.contains("0ms"))
    }
}
