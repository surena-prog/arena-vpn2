package com.arena.vpn.service

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.LinkedHashSet

/**
 * Owns the lifecycle bookkeeping of Aether native job ids (`BUG-2026-034`).
 *
 * Before this class, `ArenaVpnService.stopAetherJobOnly()` cleared `activeJobId` first and then
 * cancelled/polled/freed inside `runCatching { }`: any exception from the JNI bridge skipped
 * `nativeFreeJob`, and because the id had already been cleared the orphaned core could never be
 * reclaimed. That core keeps listening on its local SOCKS5 port, so the next connect can rebind
 * the same preferred port only by luck, and every failed teardown leaks one more native job.
 *
 * The contract here is intentionally narrow:
 *  - an id handed to [track] stays pending until it is provably gone (`free` succeeded, or the
 *    native registry answered "there is no job"), so a failure is retried by the next teardown;
 *  - only a bounded number of ids is retained, so a permanently broken bridge cannot grow memory;
 *  - native calls never escape as exceptions: an unreadable cancel/free reply keeps the id
 *    pending for a retry, while an unreadable poll reply merely ends the bounded wait;
 *  - the exit of a cancelled task is *confirmed* by the core itself (`aether_job_await`) rather
 *    than guessed from a poll budget, and an unconfirmed exit is counted instead of being
 *    reported as a clean disconnect (`BUG-2026-037`).
 *
 * Every native call is injected, so the whole state machine is unit-testable without Android.
 */
internal class AetherJobReaper(
    private val cancelJob: (Long) -> String,
    private val pollJob: (Long) -> String,
    private val freeJob: (Long) -> String,
    private val delayMs: suspend (Long) -> Unit,
    private val nowMs: () -> Long,
    /**
     * Blocks until the core task is over or the budget runs out, answering `true` when it is
     * confirmed finished. Backed by `nativeAwaitJobExit` (`BUG-2026-037`). When it is `null` or
     * throws (a `libarena_jni.so` older than this build), the poll loop below is the fallback.
     */
    private val awaitExit: (suspend (jobId: Long, timeoutMs: Long) -> Boolean)? = null,
    private val exitGraceMs: Long = EXIT_GRACE_MS,
    private val pollStepMs: Long = POLL_STEP_MS
) {
    companion object {
        /** How long a cancelled core gets to drop its local sockets before it is freed anyway. */
        const val EXIT_GRACE_MS: Long = 240L
        const val POLL_STEP_MS: Long = 15L

        /** Upper bound of retained ids; only reachable while the native bridge keeps failing. */
        const val MAX_PENDING: Int = 8

        /** Verbatim message from `core/aether/src/ffi.rs` when the registry has no such job. */
        private const val MISSING_JOB_MARKER = "there is no job"

        /** The only in-flight state `aether_job_poll` reports. */
        private const val STATE_RUNNING = "running"
    }

    private val pendingLock = Any()
    private val reapMutex = Mutex()
    private val pending = LinkedHashSet<Long>()

    internal val pendingJobIds: List<Long>
        get() = synchronized(pendingLock) { pending.toList() }

    internal val hasPending: Boolean
        get() = synchronized(pendingLock) { pending.isNotEmpty() }

    /**
     * How many teardowns ended without a confirmed native exit. Non-zero means the previous core
     * may still have been alive when the new session started; the service surfaces it in the log
     * instead of pretending the disconnect was clean.
     */
    internal var unconfirmedExits: Int = 0
        private set

    /** Records [jobId] as needing teardown. Non-positive ids are ignored. */
    fun track(jobId: Long) {
        if (jobId <= 0L) return
        synchronized(pendingLock) {
            pending.add(jobId)
            while (pending.size > MAX_PENDING) {
                pending.remove(pending.first())
            }
        }
    }

    /**
     * Tracks [jobId] and immediately cancels, awaits exit, and frees that job.
     *
     * Returns `true` when [jobId] has been released (or was already absent from the native
     * registry); returns `false` and retains [jobId] in [pendingJobIds] if the JNI bridge failed,
     * so the next [reap] retries it automatically.
     */
    suspend fun stopAndAwait(jobId: Long): Boolean {
        if (jobId <= 0L) return true
        track(jobId)
        return reapMutex.withLock {
            val stillTracked = synchronized(pendingLock) { pending.contains(jobId) }
            if (!stillTracked) return@withLock true
            if (release(jobId)) {
                synchronized(pendingLock) { pending.remove(jobId) }
                true
            } else {
                false
            }
        }
    }

    /**
     * Cancels, waits for exit and frees every tracked id.
     *
     * Ids that could not be released stay pending for the next call; ids the native registry no
     * longer knows are dropped, because there is nothing left to free.
     *
     * @return how many ids were released by this call.
     */
    suspend fun reap(): Int = reapMutex.withLock {
        val snapshot = synchronized(pendingLock) {
            if (pending.isEmpty()) return@withLock 0
            pending.toList()
        }
        var released = 0
        for (id in snapshot) {
            if (release(id)) {
                synchronized(pendingLock) { pending.remove(id) }
                released++
            }
        }
        released
    }

    private suspend fun release(id: Long): Boolean {
        // A throwing bridge must never escape: ids are tracked precisely so that a failure can be
        // retried instead of silently dropping a live native job.
        val cancel = call { cancelJob(id) } ?: return false
        if (!cancel.ok) {
            // `aether_job_cancel` fails only when the registry has no such job: already gone.
            return cancel.isMissingJob
        }

        if (!awaitExitConfirmed(id)) {
            unconfirmedExits++
        }

        val free = call { freeJob(id) } ?: return false
        return free.ok
    }

    /**
     * Waits for the cancelled task to be over.
     *
     * Returns `true` only when the native side confirmed the exit. A poll budget that ran out, or
     * an unreadable reply, means the core may still hold its sockets — the id is still freed (the
     * registry entry must not leak) but the caller can see it in [unconfirmedExits].
     */
    private suspend fun awaitExitConfirmed(id: Long): Boolean {
        val native = awaitExit
        if (native != null) {
            val confirmed = runCatching { native(id, exitGraceMs) }.getOrNull()
            if (confirmed != null) {
                // `aether_job_await` already spent the whole budget; polling would repeat it.
                return confirmed
            }
            // Older native library without the symbol: fall through to the poll loop.
        }
        return pollForExit(id)
    }

    private suspend fun pollForExit(id: Long): Boolean {
        val deadline = nowMs() + exitGraceMs
        while (nowMs() < deadline) {
            val poll = call { pollJob(id) } ?: return false
            if (!poll.ok) return true // gone from the registry
            if (poll.state != STATE_RUNNING) return true // finished or unknown
            delayMs(pollStepMs)
        }
        return false
    }

    private fun call(native: () -> String): NativeReply? =
        runCatching { parseReply(native()) }.getOrNull()

    private data class NativeReply(
        val ok: Boolean,
        val error: String?,
        val state: String?
    ) {
        val isMissingJob: Boolean
            get() = error?.contains(MISSING_JOB_MARKER, ignoreCase = true) == true
    }

    private fun parseReply(raw: String): NativeReply? = runCatching {
        val obj = JSON.parseToJsonElement(raw).jsonObject
        NativeReply(
            ok = obj["ok"]?.jsonPrimitive?.booleanOrNull ?: false,
            error = obj["error"]?.jsonPrimitive?.contentOrNull,
            state = obj["state"]?.jsonPrimitive?.contentOrNull
        )
    }.getOrNull()
}

private val JSON = Json { ignoreUnknownKeys = true }
