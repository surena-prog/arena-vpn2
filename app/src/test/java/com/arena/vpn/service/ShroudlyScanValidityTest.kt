package com.arena.vpn.service

import org.junit.Assert.*
import org.junit.Test

class ShroudlyScanValidityTest {
    @Test fun staleAndAbaResultsCannotBeApplied() {
        val guard = ShroudlyScanValidity()
        assertTrue(guard.begin("").isEmpty())
        val a = guard.begin("network-A")
        assertFalse(guard.canApply(a, "network-A", "split"))
        assertTrue(guard.complete(a, "network-A", "split"))
        assertTrue(guard.canApply(a, "network-A", "split"))
        assertFalse(guard.canApply(a, "network-B", "split"))
        assertFalse(guard.canApply(a, "network-A", "fake"))
        guard.invalidate()
        assertFalse(guard.canApply(a, "network-A", "split")) // A-B-A
        val fresh = guard.begin("network-A")
        assertNotEquals(a, fresh)
        assertFalse(guard.complete(a, "network-A", "split"))
        assertTrue(guard.complete(fresh, "network-A", "fake"))
        assertFalse(guard.canApply(a, "network-A", "fake"))
    }
}
