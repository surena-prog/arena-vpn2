package com.arena.vpn.vless

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Regression suite for the stream-reclaim policy (`BUG-2026-038`, `BUG-2026-040`).
 *
 * The worker pool is a hard ceiling with one thread per stream, and a phone keeps dozens of idle
 * keep-alive sockets open. When the pool is spent, the only safe victim is the stream that has
 * been silent the longest — never one that moved data a moment ago, and never the same one twice.
 * These cases pin that policy without any socket, thread or Android type.
 */
class VlessStreamSlotsTest {

    private val second = 1_000_000_000L
    private val minIdleNs = 15 * second

    @Test
    fun `a registered stream is counted`() {
        val slots = VlessStreamSlots()
        slots.register(AtomicLong(0L), nowNs = 0L) {}
        assertEquals(1, slots.size)
    }

    @Test
    fun `unregistering removes the stream`() {
        val slots = VlessStreamSlots()
        val id = slots.register(AtomicLong(0L), nowNs = 0L) {}
        slots.unregister(id)
        assertEquals(0, slots.size)
    }

    @Test
    fun `the longest idle stream is reclaimed first`() {
        val slots = VlessStreamSlots()
        val oldest = slots.register(AtomicLong(0L), nowNs = 0L) {}            // 60 s idle
        slots.register(AtomicLong(50 * second), nowNs = 0L) {}                // 10 s idle
        slots.register(AtomicLong(20 * second), nowNs = 0L) {}                // 40 s idle
        assertEquals(oldest, slots.evictLongestIdle(60 * second, minIdleNs) ?: -1L)
    }

    @Test
    fun `a stream that moved data recently is never reclaimed`() {
        val slots = VlessStreamSlots()
        slots.register(AtomicLong(59 * second), nowNs = 0L) {}
        assertNull(slots.evictLongestIdle(60 * second, minIdleNs))
    }

    @Test
    fun `idle time exactly at the threshold is eligible`() {
        val slots = VlessStreamSlots()
        val id = slots.register(AtomicLong(45 * second), nowNs = 0L) {}
        assertEquals(id, slots.evictLongestIdle(60 * second, minIdleNs) ?: -1L)
    }

    @Test
    fun `the same stream is never reclaimed twice`() {
        val slots = VlessStreamSlots()
        slots.register(AtomicLong(0L), nowNs = 0L) {}
        assertNotNull(slots.evictLongestIdle(60 * second, minIdleNs))
        assertNull(slots.evictLongestIdle(60 * second, minIdleNs))
    }

    @Test
    fun `nothing is reclaimed when the registry is empty`() {
        assertNull(VlessStreamSlots().evictLongestIdle(60 * second, minIdleNs))
    }

    @Test
    fun `only the oldest stream is closed`() {
        val slots = VlessStreamSlots()
        val closed = AtomicInteger(0)
        slots.register(AtomicLong(10 * second), nowNs = 0L) { closed.incrementAndGet() }
        slots.register(AtomicLong(0L), nowNs = 0L) { closed.incrementAndGet() }
        slots.evictLongestIdle(60 * second, minIdleNs)
        assertEquals(1, closed.get())
    }

    @Test
    fun `a reclaimed stream runs its close action exactly once`() {
        val slots = VlessStreamSlots()
        val closed = AtomicInteger(0)
        slots.register(AtomicLong(0L), nowNs = 0L) { closed.incrementAndGet() }
        slots.evictLongestIdle(60 * second, minIdleNs)
        slots.evictLongestIdle(120 * second, minIdleNs)
        assertEquals(1, closed.get())
    }

    @Test
    fun `an uninitialised activity clock is not treated as idle since boot`() {
        val slots = VlessStreamSlots()
        slots.register(AtomicLong(0L), nowNs = 50 * second) {}
        // Effective activity is the registration time, so only 10 s have passed.
        assertNull(slots.evictLongestIdle(60 * second, minIdleNs))
    }

    @Test
    fun `clear drops every registration`() {
        val slots = VlessStreamSlots()
        slots.register(AtomicLong(0L), nowNs = 0L) {}
        slots.register(AtomicLong(0L), nowNs = 0L) {}
        slots.clear()
        assertEquals(0, slots.size)
        assertNull(slots.evictLongestIdle(60 * second, minIdleNs))
    }

    @Test
    fun `ids stay unique across many registrations`() {
        val slots = VlessStreamSlots()
        val ids = (1..500).map { slots.register(AtomicLong(0L), nowNs = 0L) {} }
        assertEquals(500, ids.toSet().size)
        assertEquals(500, slots.size)
    }

    @Test
    fun `an evicted stream stops counting once its owner unregisters`() {
        val slots = VlessStreamSlots()
        val id = slots.register(AtomicLong(0L), nowNs = 0L) {}
        slots.evictLongestIdle(60 * second, minIdleNs)
        slots.unregister(id)
        assertEquals(0, slots.size)
    }
}
