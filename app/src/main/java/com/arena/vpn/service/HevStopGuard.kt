package com.arena.vpn.service

/**
 * Decides whether a `hev-socks5-tunnel` stop can be trusted (`BUG-2026-043`).
 *
 * `TProxyStopService()` returns a `jboolean` that every call site used to discard, and the teardown
 * then marked the tunnel state as gone unconditionally. Upstream `hev-jni.c` (2.19.3) makes that
 * dangerous in a specific way:
 *
 * ```c
 * if (!thread_joinable) goto exit;                 // already reaped -> returns TRUE, does nothing
 * if (is_running) hev_socks5_tunnel_quit();
 * res = pthread_join (work_thread, NULL);          // may fail and return non-NULL
 * thread_joinable = 0;
 * atomic_store (&is_running, 0);                   // cleared even when the join failed
 * return res == 0 ? JNI_TRUE : JNI_FALSE;
 * ```
 *
 * Two consequences drive the policy below:
 *
 * 1. A failed `pthread_join` still clears `is_running`, so `TProxyIsRunning()` answers `false`
 *    while the tunnel thread may still be alive and still holding the tun fd and its local SOCKS
 *    port. The **return value** is therefore the only signal that can catch it.
 * 2. Retrying is not a repair: the same call has already set `thread_joinable = 0`, so a second
 *    attempt returns `TRUE` without doing anything — a blind retry would manufacture a false
 *    "stopped" result and hide the leak it was meant to fix.
 *
 * The counterintuitive combination (`accepted == false`, `stillRunning == false`) is exactly case 1
 * and must be reported, not treated as success.
 */
internal object HevStopGuard {

    /**
     * @param accepted `TProxyStopService()` returned true, i.e. `pthread_join` succeeded (or there
     *   was nothing to join).
     * @param stillRunning `TProxyIsRunning()` read *after* the stop returned.
     */
    data class Outcome(
        val confirmed: Boolean,
        val warn: Boolean,
        val message: String
    )

    fun evaluate(accepted: Boolean, stillRunning: Boolean): Outcome = when {
        // The join succeeded and the library agrees it is down: nothing to say.
        accepted && !stillRunning -> Outcome(
            confirmed = true,
            warn = false,
            message = ""
        )

        // The join failed even though the flag was cleared: the thread may still be running with
        // the tun fd and the SOCKS port it bound. This is the case a retry would fake away.
        !accepted && !stillRunning -> Outcome(
            confirmed = false,
            warn = true,
            message = "hev-socks5-tunnel stop was not accepted (pthread_join failed); " +
                "its worker thread may still hold the tun fd and the local SOCKS port"
        )

        // The join reported success but the library still says it runs.
        accepted && stillRunning -> Outcome(
            confirmed = false,
            warn = true,
            message = "hev-socks5-tunnel still reports running after an accepted stop"
        )

        // Both signals agree something is wrong.
        else -> Outcome(
            confirmed = false,
            warn = true,
            message = "hev-socks5-tunnel did not stop (stop rejected and the library still reports running)"
        )
    }
}
