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
 * Both paths retry [ATTEMPTS] times with [RETRY_DELAY_MS] between attempts (≈1s write budget), because the
 * common cause is a momentary overlap with the other process, not a broken filesystem.
 */
internal object StoreLockPolicy {

    /**
     * Lock-acquisition attempts and pause between them for WRITES. With
     * `tryLock()` (see `ArenaRepository.withCrossProcessLockStrict`) the loop
     * polls instead of blocking in fcntl: 20 x 50ms = 1s worst case — several
     * stacked writes still fit inside the 5s ANR threshold, while a normal
     * cross-process overlap (tens of ms) is absorbed on the first attempts.
     * Reads never enter this loop at all: `withCrossProcessLock` does a single
     * tryLock and falls back lockless immediately (atomic rename makes that
     * safe). The original 3 x 12ms budget only existed because `lock()` was
     * assumed to fail fast; it never returned while contended, which is how
     * the `:vpn` process ANR'd in netreg runs 6130af7/ca5389d.
     */
    const val ATTEMPTS: Int = 20
    const val RETRY_DELAY_MS: Long = 50L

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
