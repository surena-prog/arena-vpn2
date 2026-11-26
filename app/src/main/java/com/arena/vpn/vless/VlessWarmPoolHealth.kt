package com.arena.vpn.vless

import java.util.concurrent.atomic.AtomicLong

/**
 * Wave 7 — Warm-pool health telemetry.
 * Formats non-sensitive counters for the periodic health line
 * without adding new background work. Session owns the counters,
 * this object owns the formatting so the health line stays
 * readable and the periodic logger stays single-writer.
 */
internal object VlessWarmPoolHealth {

    data class Snapshot(
        val hits: Long,
        val preTlsUpgrades: Long,
        val earlyEvictions: Long,
        val size: Int,
        val mode: VlessWarmPoolMode
    )

    fun snapshot(
        hits: AtomicLong,
        preTlsUpgrades: AtomicLong,
        earlyEvictions: AtomicLong,
        size: Int,
        mode: VlessWarmPoolMode
    ): Snapshot = Snapshot(
        hits = hits.get(),
        preTlsUpgrades = preTlsUpgrades.get(),
        earlyEvictions = earlyEvictions.get(),
        size = size,
        mode = mode
    )

    fun format(s: Snapshot): String =
        "[VLESS-WARM] hits=${s.hits} preTlsUpgrades=${s.preTlsUpgrades} " +
            "earlyEvictions=${s.earlyEvictions} size=${s.size} mode=${s.mode}"

    fun shouldLog(lastLogAtMs: Long, nowMs: Long, intervalMs: Long = 30_000L): Boolean =
        nowMs - lastLogAtMs >= intervalMs
}
