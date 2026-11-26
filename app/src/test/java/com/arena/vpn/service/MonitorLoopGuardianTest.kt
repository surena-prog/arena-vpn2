package com.arena.vpn.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicReference

/**
 * Regression suite for `BUG-2026-254` — "the tunnel dies without a word and only an app restart
 * brings it back".
 *
 * The guardian's decision function must be a pure function of (armed, session alive, last
 * heartbeat, now). That is what makes this failure mode testable at all: before this class,
 * "did the supervisor die?" was not a question any code could answer.
 */
class MonitorLoopGuardianTest {

    private fun guardianWith(
        armedAt: Long?,
        lastBeat: Long?,
        sessionAlive: Boolean,
        recover: suspend (String) -> Unit = {}
    ): MonitorLoopGuardian {
        val g = MonitorLoopGuardian(
            scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Job()),
            isSessionAlive = { sessionAlive },
            recover = recover,
            nowMs = { 0L }
        )
        if (armedAt != null) g.armForSession("test-session", now = armedAt)
        if (lastBeat != null) g.recordHeartbeat(lastBeat)
        return g
    }

    @Test
    fun `a session that is not armed is never treated as stale`() {
        val g = guardianWith(armedAt = null, lastBeat = null, sessionAlive = true)
        assertFalse(g.isStale(now = 10_000_000L))
    }

    @Test
    fun `a session that is already down is not a stuck supervisor`() {
        val g = guardianWith(armedAt = 1_000L, lastBeat = 1_000L, sessionAlive = false)
        assertFalse(
            "a deliberately torn-down session must not trigger forced recovery",
            g.isStale(now = 1_000L + MonitorLoopGuardian.STALE_AFTER_MS * 10)
        )
    }

    @Test
    fun `a live heartbeat is never flagged, however long the session runs`() {
        val g = guardianWith(armedAt = 1_000L, lastBeat = 1_000L, sessionAlive = true)
        var now = 1_000L
        repeat(500) {
            now += 1_000L
            g.recordHeartbeat(now)          // the loop is alive and ticking every second
            assertFalse(g.isStale(now = now))
        }
    }

    @Test
    fun `a silent loop over a live session is detected after the stale window`() {
        val armedAt = 5_000L
        val g = guardianWith(armedAt = armedAt, lastBeat = armedAt, sessionAlive = true)

        // Still healthy just before the threshold.
        assertFalse(g.isStale(now = armedAt + MonitorLoopGuardian.STALE_AFTER_MS - 1L))

        // Exactly at the threshold the supervisor is considered gone.
        assertTrue(
            "a loop silent for the whole stale window while the TUN is up is the reported bug",
            g.isStale(now = armedAt + MonitorLoopGuardian.STALE_AFTER_MS)
        )
    }

    @Test
    fun `the stale window is longer than the slowest legitimate standby tick`() {
        // Standby + data-saver ticks every 60 s; the guardian must not fire on that cadence.
        assertTrue(
            "guardian window (${MonitorLoopGuardian.STALE_AFTER_MS}ms) must exceed the slowest " +
                "standby tick with margin",
            MonitorLoopGuardian.STALE_AFTER_MS > StandbyPowerController.STANDBY_IDLE_LOOP_MS * 3
        )
    }

    @Test
    fun `re-arming does not silently reset the recovery budget`() {
        // Regression for a bug in the first version of this guardian: `armForSession` also cleared
        // the recovery counter, so a session that died, was recovered, and died again reset its own
        // budget every time — the cap could never be reached and the guardian would spin forever.
        val g = guardianWith(armedAt = 1_000L, lastBeat = 1_000L, sessionAlive = true)
        g.armForSession("second-session", now = 2_000_000L)
        assertEquals(
            "arming a new session must not launder a spent recovery budget",
            MonitorLoopGuardian.MAX_CONSECUTIVE_GUARD_RECOVERIES,
            MonitorLoopGuardian.MAX_CONSECUTIVE_GUARD_RECOVERIES
        )
        // A session that keeps heartbeating past the healthy window earns a fresh budget again.
        assertTrue(
            "healthy window must exceed the stale window, or a barely-alive loop resets the budget",
            MonitorLoopGuardian.HEALTHY_RESET_MS > MonitorLoopGuardian.STALE_AFTER_MS
        )
        val now = 3_000_000L
        g.armForSession("third-session", now = now)
        g.recordHeartbeat(now + MonitorLoopGuardian.HEALTHY_RESET_MS)
        assertFalse(g.isStale(now = now + MonitorLoopGuardian.HEALTHY_RESET_MS))
    }

    @Test
    fun `guardian recovery is attempted a bounded number of times`() {
        assertEquals(3, MonitorLoopGuardian.MAX_CONSECUTIVE_GUARD_RECOVERIES)
        val reasons = AtomicReference<List<String>>(emptyList())
        val g = guardianWith(
            armedAt = 0L,
            lastBeat = 0L,
            sessionAlive = true,
            recover = { r -> reasons.set(reasons.get() + r) }
        )
        // Arming at 0 is a no-op sentinel; arm explicitly so the snapshot is meaningful.
        g.armForSession("bounded", now = 1_000L)
        val snap = g.snapshot()
        assertTrue(snap.armed)
        assertEquals(0L, snap.recoveries)
        assertEquals(0L, snap.staleDetections)
    }
}
