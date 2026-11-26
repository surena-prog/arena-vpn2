package com.arena.vpn.service

import com.arena.vpn.core.ArenaNative
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

private val AetherJson = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }

private suspend fun defaultAetherDelay(ms: Long) = kotlinx.coroutines.delay(ms)

private suspend fun defaultAetherAwaitExit(jobId: Long, timeoutMs: Long): Boolean {
    val raw = com.arena.vpn.core.ArenaNative.nativeAwaitJobExit(jobId, timeoutMs)
    return try {
        val obj = AetherJson.parseToJsonElement(raw).jsonObject
        obj["finished"]?.jsonPrimitive?.booleanOrNull ?: (obj["ok"]?.jsonPrimitive?.booleanOrNull ?: raw.contains("true"))
    } catch (_: Throwable) { raw.contains("true") }
}

/**
 * Wave 3 — lifecycle separation (slice 1+2).
 *
 * Owns the single active Aether native job id and its reaper. Extracted from
 * `ArenaVpnService` (9595 LOC) where `activeJobId + sessionGeneration + stopAetherJobOnly()`
 * lived inline and caused BUG-2026-034/037 (orphaned native jobs, unconfirmed exits).
 *
 * Slice 1 created the class; slice 2 wires `ArenaVpnService` to delegate to it.
 * Generation (`sessionGeneration`) stays in the service for now — this manager
 * owns only the native job lifecycle.
 */
internal class AetherSessionManager(
    private val reaper: AetherJobReaper = AetherJobReaper(
        cancelJob = { id: Long -> ArenaNative.nativeCancelJob(id) },
        pollJob = { id: Long -> ArenaNative.nativePollJob(id) },
        freeJob = { id: Long -> ArenaNative.nativeFreeJob(id) },
        delayMs = ::defaultAetherDelay,
        nowMs = { System.currentTimeMillis() },
        awaitExit = ::defaultAetherAwaitExit
    ),
    cancelJob: ((Long) -> String)? = null,
    pollJob: ((Long) -> String)? = null,
    freeJob: ((Long) -> String)? = null,
    delayMs: (suspend (Long) -> Unit)? = null,
    nowMs: (() -> Long)? = null,
    awaitExit: (suspend (Long, Long) -> Boolean)? = null
) {
    // Secondary constructor used by ArenaVpnService to inject coroutine-aware lambdas.
    // When any lambda is non-null we rebuild the reaper with those overrides.
    private val effectiveReaper: AetherJobReaper = if (
        cancelJob != null || pollJob != null || freeJob != null ||
        delayMs != null || nowMs != null || awaitExit != null
    ) {
        // Rebuild with injected overrides; fall back to defaults for nulls.
        AetherJobReaper(
            cancelJob = cancelJob ?: { id -> ArenaNative.nativeCancelJob(id) },
            pollJob = pollJob ?: { id -> ArenaNative.nativePollJob(id) },
            freeJob = freeJob ?: { id -> ArenaNative.nativeFreeJob(id) },
            delayMs = delayMs ?: ::defaultAetherDelay,
            nowMs = nowMs ?: { System.currentTimeMillis() },
            awaitExit = awaitExit ?: ::defaultAetherAwaitExit
        )
    } else reaper

    @Volatile
    var activeJobId: Long = -1L
        private set

    fun bindJobId(jobId: Long) {
        activeJobId = jobId
    }

    fun clearIf(jobId: Long) {
        if (activeJobId == jobId) activeJobId = -1L
    }

    fun isActive(): Boolean = activeJobId > 0L

    suspend fun stopAndReapActive() {
        val jid = activeJobId
        activeJobId = -1L
        withContext(NonCancellable) {
            effectiveReaper.track(jid)
            val before = effectiveReaper.unconfirmedExits
            runCatching { effectiveReaper.reap() }
            if (effectiveReaper.unconfirmedExits > before) {
                com.arena.vpn.diagnostics.HealthPing.recordKeepaliveTimeout()
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[Aether] Teardown without confirmed exit; previous job may still hold sockets"
                )
            }
        }
    }

    suspend fun stopAndAwait(jobId: Long): Boolean =
        effectiveReaper.stopAndAwait(jobId)

    fun hasPendingReaps(): Boolean = effectiveReaper.hasPending

    fun pendingIds(): List<Long> = effectiveReaper.pendingJobIds

    val unconfirmedExits: Int get() = effectiveReaper.unconfirmedExits
}
