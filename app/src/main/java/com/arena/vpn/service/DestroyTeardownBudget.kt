package com.arena.vpn.service

/**
 * Decides what `onDestroy` owes the device after its bounded wait for the lifecycle teardown
 * (`BUG-2026-044`, `BUG-2026-045`).
 *
 * Two separate defects meet here:
 *
 *  - `onDestroy` used to run `stopTunnelResourcesOnly()` **without** `lifecycleMutex`, so it could
 *    tear resources down while another path held the lock and owned the same resources
 *    (`BUG-2026-044`).
 *  - it also ran that teardown with `runBlocking` **on the main thread**, waiting for waits that are
 *    bounded only by the engines: `ShroudlyEngineSession.stop()` joins for 4 s, Geph spends up to
 *    620 ms in `waitFor`, and `AetherJobReaper` allows 240 ms per pending native id
 *    (`BUG-2026-045`).
 *
 * Moving the teardown to a worker thread fixes the first defect (the work now takes the same mutex
 * as every other path) and the second one only if the main thread stops waiting for it. This object
 * owns that second decision: wait at most [BUDGET_MS], and if the teardown is still running, the
 * main thread must not keep waiting — it must guarantee the two things that cannot be left to a
 * slow thread, in the same order as Golden Invariant #2: stop `hev-socks5-tunnel`, then close
 * `tun0`.
 *
 * The reason the fallback is safe even when it races the worker: `stopCoreJobOnly()` drains
 * inner → outer (VLESS → Geph → Aether → Shroudly), and the slowest step (Shroudly's 4 s join) is
 * the **last** one. If the budget expires, the engines are normally already down and only the
 * drain's tail is missing, not its beginning. Both the HEV stop and `ParcelFileDescriptor.close()`
 * are idempotent, so whichever path arrives second changes nothing.
 */
internal object DestroyTeardownBudget {

    /**
     * How long the main thread may wait for the mutex-protected teardown before it takes the
     * fallback. Well under the 5 s input-dispatch ANR window, and far above the tens of
     * milliseconds a normal destroy takes.
     */
    const val BUDGET_MS: Long = 900L

    /**
     * @param forceCloseTun the main thread must stop HEV and close `tun0` itself; the worker is
     *   still draining engines and will find nothing left to close.
     * @param warn whether this verdict must be visible in the log.
     * @param message diagnostic for the `WARN` line; empty only for the silent verdict.
     */
    data class Outcome(
        val forceCloseTun: Boolean,
        val warn: Boolean,
        val message: String
    )

    /**
     * @param finishedWithinBudget the worker reported completion before [budgetMs] elapsed.
     * @param budgetMs the budget that was actually used, so the log names a real number.
     */
    fun evaluate(
        finishedWithinBudget: Boolean,
        budgetMs: Long = BUDGET_MS
    ): Outcome = if (finishedWithinBudget) {
        // The worker did the whole job under the lock: nothing for the main thread to do, and
        // nothing worth a log line.
        Outcome(
            forceCloseTun = false,
            warn = false,
            message = ""
        )
    } else {
        // The worker is still inside the lock. The main thread cannot wait for an engine that may
        // be wedged, but `tun0` must never outlive the service, so it takes the invariant's order
        // into its own hands.
        Outcome(
            forceCloseTun = true,
            warn = true,
            message = "onDestroy gave the lifecycle teardown ${budgetMs}ms and it did not finish; " +
                "stopping hev-socks5-tunnel and closing tun0 now, the engine drain continues in " +
                "the background"
        )
    }
}
