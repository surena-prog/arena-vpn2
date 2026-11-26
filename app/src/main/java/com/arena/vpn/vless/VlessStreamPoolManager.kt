package com.arena.vpn.vless

import java.util.concurrent.ThreadPoolExecutor

/**
 * Wave 6 slice 7 — pool-pressure helpers from VlessWsEngineSession (~5174 LOC).
 * Bounded reclaim + submit with idle eviction (BUG-2026-038/040).
 * Session passes its slots/counters/logger; no behavior change.
 */
internal object VlessStreamPoolManager {

    fun noteRejected(
        stage: String,
        rejectedCtr: java.util.concurrent.atomic.AtomicLong,
        activeStreams: java.util.concurrent.atomic.AtomicInteger,
        log: (String, String) -> Unit
    ) {
        val total = rejectedCtr.incrementAndGet()
        if (total == 1L || total % 64L == 0L) {
            log("WARN", "[VLESS-WS] Rejected $total local connection(s) — worker pool saturated (stage=$stage, active=${activeStreams.get()})")
        }
    }

    fun reclaimIdle(
        stage: String,
        slots: VlessStreamSlots,
        evictedCtr: java.util.concurrent.atomic.AtomicLong,
        log: (String, String) -> Unit,
        minIdleNs: Long
    ): Boolean {
        val id = slots.evictLongestIdle(System.nanoTime(), minIdleNs) ?: return false
        val total = evictedCtr.incrementAndGet()
        if (total == 1L || total % 64L == 0L) {
            log("INFO", "[VLESS-WS] Reclaimed an idle stream to free a worker slot (stage=$stage, reclaimed=$total, live=${slots.size}, evictedSlot=$id)")
        }
        return true
    }

    fun submitWithReclaim(
        pool: ThreadPoolExecutor,
        task: Runnable,
        slots: VlessStreamSlots,
        evictedCtr: java.util.concurrent.atomic.AtomicLong,
        log: (String, String) -> Unit,
        minIdleNs: Long,
        maxEvictions: Int = 3,
        evictWaitMs: Long = 5L,
        maxWaitSteps: Int = 4
    ): Boolean {
        if (pool.activeCount >= pool.maximumPoolSize && pool.queue.isNotEmpty()) {
            reclaimIdle("queued", slots, evictedCtr, log, minIdleNs)
        }
        if (tryExec(pool, task)) return true
        repeat(maxEvictions) {
            if (!reclaimIdle("full", slots, evictedCtr, log, minIdleNs)) return false
            if (waitForSpace(pool, evictWaitMs, maxWaitSteps)) {
                if (tryExec(pool, task)) return true
            }
        }
        return tryExec(pool, task)
    }

    private fun tryExec(pool: ThreadPoolExecutor, task: Runnable): Boolean = try { pool.execute(task); true } catch (_: Throwable) { false }

    private fun waitForSpace(pool: ThreadPoolExecutor, stepMs: Long, steps: Int): Boolean {
        repeat(steps) {
            if (pool.queue.remainingCapacity() > 0 || pool.activeCount < pool.maximumPoolSize) return true
            try { Thread.sleep(stepMs) } catch (ie: InterruptedException) { Thread.currentThread().interrupt(); return false }
        }
        return pool.queue.remainingCapacity() > 0 || pool.activeCount < pool.maximumPoolSize
    }
}
