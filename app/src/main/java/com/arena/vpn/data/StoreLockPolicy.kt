package com.arena.vpn.data

/**
 * What to do when the cross-process file lock cannot be taken (`BUG-2026-049`).
 *
 * `withCrossProcessLock()` used to fall through to the block **without any lock** whenever the lock
 * file could not be opened or `FileChannel.tryLock()` did not grant a lease — silently,
 * and for every caller. For a read that is survivable (writes go through an atomic rename, so a
 * reader sees either the old or new file). For a write, that is not safe: two processes could
 * interleave a read-modify-write and one update would disappear.
 *
 * The policy splits by direction instead of pretending one answer fits both:
 *
 *  - **[Stage.WRITE]** never proceeds unlocked. The caller turns this into a failed save (see
 *    `saveStore()`) or a no-op update, and the failure is reported instead of hidden.
 *  - **[Stage.READ]** proceeds — refusing to read would make the app unusable during a transient
 *    filesystem hiccup — but always warns, so a lockless read is never invisible.
 *
 * Both paths retry [ATTEMPTS] times with [RETRY_DELAY_MS] between attempts first, because the
 * common cause is a momentary overlap with the other process, not a broken filesystem.
 */
internal object StoreLockPolicy {

    const val ATTEMPTS: Int = 3
    const val RETRY_DELAY_MS: Long = 12L

    enum class Stage { WRITE, READ }

    data class Outcome(
        val proceedWithoutLock: Boolean,
        val warn: Boolean,
        val message: String
    )

    /** Whether another attempt is worth making after [failedAttempts] failures (1-based count). */
    fun shouldRetry(failedAttempts: Int): Boolean = failedAttempts < ATTEMPTS

    fun onUnavailable(stage: Stage): Outcome = when (stage) {
        Stage.WRITE -> Outcome(
            proceedWithoutLock = false,
            warn = true,
            message = "cross-process store lock unavailable; refusing to write without it " +
                "(${ATTEMPTS} attempts)"
        )
        Stage.READ -> Outcome(
            proceedWithoutLock = true,
            warn = true,
            message = "cross-process store lock unavailable; reading without it " +
                "(${ATTEMPTS} attempts) - writers use atomic rename, so the file is either the " +
                "old or the new version"
        )
    }
}
