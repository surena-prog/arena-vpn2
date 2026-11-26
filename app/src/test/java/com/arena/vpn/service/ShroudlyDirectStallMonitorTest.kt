package com.arena.vpn.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShroudlyDirectStallMonitorTest {
    @Test fun idleAsymmetryAndResetAreNotConfused() {
        val monitor = ShroudlyDirectStallMonitor()
        assertFalse(monitor.tick(true, "A", 0, 0, 20_000, 20_000))
        repeat(20) { assertFalse(monitor.tick(true, "A", 0, 0, 30_000, 30_000 + it * 1000L)) }
        repeat(7) { assertFalse(monitor.tick(true, "A", (it + 1) * 2000L, 0, 60_000, 60_000 + it * 1000L)) }
        assertTrue(monitor.tick(true, "A", 16_000, 0, 70_000, 70_000))
        assertFalse(monitor.tick(true, "A", 16_000, 4096, 71_000, 71_000))
        assertFalse(monitor.tick(true, "B", 20_000, 4096, 72_000, 72_000))
        assertFalse(monitor.tick(true, "A", 22_000, 4096, 73_000, 73_000))
        assertFalse(monitor.tick(false, "A", 25_000, 4096, 74_000, 74_000))
        assertFalse(monitor.tick(true, "A", 100, 0, 75_000, 75_000))
    }

    @Test fun kernelStallsTriggerImmediateSuspectedWarningAndClearOnHealthyDownstream() {
        val monitor = ShroudlyDirectStallMonitor()
        assertFalse(monitor.tick(true, "ISP-1", 4_000, 8_000, 20_000, 20_000, kernelStalls = 0))
        // Healthy one-way upload without kernelStalls does NOT immediately flag a stall on tick 1
        assertFalse(monitor.tick(true, "ISP-1", 64_000, 8_000, 21_000, 21_000, kernelStalls = 0))
        // LN-01: Linux SIOCOUTQ + TCP_INFO kernel stall increment triggers immediate suspected flag
        assertTrue(monitor.tick(true, "ISP-1", 65_000, 8_000, 22_000, 22_000, kernelStalls = 1))
        // Healthy downstream recovery (>= 4 KiB) clears the warning
        assertFalse(monitor.tick(true, "ISP-1", 66_000, 14_000, 23_000, 23_000, kernelStalls = 1))
        // Session/counter reset clears state cleanly
        assertFalse(monitor.tick(true, "ISP-1", 66_000, 14_000, 24_000, 24_000, kernelStalls = 0))
    }
}
