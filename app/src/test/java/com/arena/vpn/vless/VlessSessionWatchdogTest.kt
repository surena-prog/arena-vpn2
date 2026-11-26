package com.arena.vpn.vless

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the VLESS rebuild decision (`BUG-2026-039`).
 *
 * A local accept loop can die while `isRunning` keeps answering `true`, because that flag means
 * "this is the active engine" rather than "the listener is alive". The service monitor owns a
 * bounded soft-rebind recovery, but it only fires when it is told the session is unhealthy — so
 * the deaf state has to be part of the decision. Without this, the tunnel stays up, the UI keeps
 * saying CONNECTED, and every new connection is refused by a listener that no longer exists.
 */
class VlessSessionWatchdogTest {

    private fun healthy() = VlessSessionWatchdog.shouldRecover(
        sessionRunning = true,
        acceptLoopDead = false,
        shroudlyFrontRunning = true,
        bridgeDied = false,
        gephBridgeDied = false
    )

    @Test
    fun `a healthy session is left alone`() {
        assertFalse(healthy())
    }

    @Test
    fun `a deaf session that still claims to be running must be rebuilt`() {
        val rebuild = VlessSessionWatchdog.shouldRecover(
            sessionRunning = true,
            acceptLoopDead = true,
            shroudlyFrontRunning = true,
            bridgeDied = false,
            gephBridgeDied = false
        )
        assertTrue(rebuild)
    }

    @Test
    fun `a session that was asked to stop is rebuilt`() {
        val rebuild = VlessSessionWatchdog.shouldRecover(
            sessionRunning = false,
            acceptLoopDead = false,
            shroudlyFrontRunning = true,
            bridgeDied = false,
            gephBridgeDied = false
        )
        assertTrue(rebuild)
    }

    @Test
    fun `a dead shroudly front is rebuilt`() {
        val rebuild = VlessSessionWatchdog.shouldRecover(
            sessionRunning = true,
            acceptLoopDead = false,
            shroudlyFrontRunning = false,
            bridgeDied = false,
            gephBridgeDied = false
        )
        assertTrue(rebuild)
    }

    @Test
    fun `a finished carrier core is rebuilt`() {
        val rebuild = VlessSessionWatchdog.shouldRecover(
            sessionRunning = true,
            acceptLoopDead = false,
            shroudlyFrontRunning = true,
            bridgeDied = true,
            gephBridgeDied = false
        )
        assertTrue(rebuild)
    }

    @Test
    fun `a dead geph bridge is rebuilt`() {
        val rebuild = VlessSessionWatchdog.shouldRecover(
            sessionRunning = true,
            acceptLoopDead = false,
            shroudlyFrontRunning = true,
            bridgeDied = false,
            gephBridgeDied = true
        )
        assertTrue(rebuild)
    }

    @Test
    fun `every reason at once is still just a rebuild`() {
        val rebuild = VlessSessionWatchdog.shouldRecover(
            sessionRunning = false,
            acceptLoopDead = true,
            shroudlyFrontRunning = false,
            bridgeDied = true,
            gephBridgeDied = true
        )
        assertTrue(rebuild)
    }
}
