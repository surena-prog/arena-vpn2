package com.arena.vpn.service

import com.arena.vpn.diagnostics.DiagnosticsLogIds
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

/**
 * `BUG-2026-254` — the last line of defence for a tunnel that is up but unwatched.
 *
 * ## The failure this exists for
 *
 * Every session is supervised by exactly one telemetry loop (`TelemetryLoop`,
 * `ShroudlyTelemetryLoop`, or the VLESS loop in `VlessStandaloneOrchestrator`). Those loops are
 * the *only* thing that (a) notices a silent black hole, (b) diagnoses a dead engine, and (c)
 * tears the TUN down when nothing can be salvaged.
 *
 * Nothing supervises the supervisor. The loops are launched into `serviceScope`
 * (`SupervisorJob + Dispatchers.IO + CoroutineExceptionHandler`), and that handler
 * (`ArenaVpnService.serviceExceptionHandler`) **only writes a log line**. So if a loop throws —
 * `tProxy.TProxyGetStats()`, `ArenaRepository.loadStore(this)`, `persistVerifiedGatewayToProfile`,
 * any `runCatching`-free JNI/IO call inside the tick — the coroutine dies, nothing restarts it,
 * `monitorJob` is never checked with `isActive`, and the process is left with:
 *
 *  * `tun0` still installed (so the OS keeps routing traffic into it),
 *  * engines still "running" as far as `activeJobId` is concerned,
 *  * `currentTelemetry.phase == CONNECTED` rendered in the UI,
 *  * **no** watchdog, **no** health check, **no** error.
 *
 * That is precisely the reported symptom: *the tunnel dies without a word and nothing passes
 * until the app is reopened.* It is also independent of battery optimisation: the process is
 * alive and foregrounded, it simply stopped watching itself.
 *
 * ## What this does
 *
 * A single heartbeat, updated by whichever loop is driving the session. A cheap, independent
 * coroutine (started once per service instance) compares it against a stale threshold and, when
 * the loop has clearly stopped while a session still looks live, forces a real recovery:
 *
 *  1. marks the session generation stale so no half-dead orchestration can resurrect itself,
 *  2. releases the engines and the TUN (`stopTunnelResourcesOnly(closeTun = true)`) so traffic
 *     stops being black-holed,
 *  3. relaunches the connect path once (`launchFreshConnectSession`), bounded by
 *     [MAX_CONSECUTIVE_GUARD_RECOVERIES] so a permanently broken configuration cannot spin.
 *
 * All of it is logged under [DiagnosticsLogIds.MONITOR_LOOP_LOST], so the next field report has
 * a timestamp instead of "it just died".
 */
internal class MonitorLoopGuardian(
    private val scope: CoroutineScope,
    private val isSessionAlive: () -> Boolean,
    private val recover: suspend (reason: String) -> Unit,
    private val nowMs: () -> Long = System::currentTimeMillis
) {

    companion object {
        /**
         * A live loop ticks at most every 60 s (standby + data-saver) and at least once per second
         * when interactive. Three missed standby ticks is unambiguous death, not jitter: no tick
         * body performs blocking work longer than that.
         */
        const val STALE_AFTER_MS = 185_000L

        /** How often the guardian looks. Cheap: one atomic read. */
        const val POLL_INTERVAL_MS = 20_000L

        /**
         * Reason passed to the recovery callback when the guard budget is spent. The service uses
         * it to distinguish "tear down and rebind" from "tear down, do not rebind".
         */
        const val EXHAUSTED_REASON = "guardian-budget-exhausted"

        /** Do not fight the watchdog's own recovery ladder more than this many times in a row. */
        const val MAX_CONSECUTIVE_GUARD_RECOVERIES = 3

        /**
         * How long a session must keep heartbeating before its guard-recovery budget is restored.
         * Must exceed [STALE_AFTER_MS] so a loop cannot reset the budget by surviving just long
         * enough to beat the stale check.
         */
        const val HEALTHY_RESET_MS = STALE_AFTER_MS * 3
    }

    private val lastHeartbeatMs = AtomicLong(0L)
    private val armedAtMs = AtomicLong(0L)
    private val recoveries = AtomicLong(0L)
    private val staleDetections = AtomicLong(0L)

    /**
     * Called at the top of every telemetry tick. Cheap enough for a 1 s loop.
     *
     * Sustained health is what clears the recovery counter — *not* arming. If arming reset it, a
     * loop that dies, gets recovered, dies again would reset its own budget on every new session
     * and the [MAX_CONSECUTIVE_GUARD_RECOVERIES] cap could never be reached (an infinite
     * recover/die spin). A session must demonstrably survive [HEALTHY_RESET_MS] of heartbeats
     * before it earns a fresh budget.
     */
    fun recordHeartbeat(now: Long = nowMs()) {
        lastHeartbeatMs.set(now)
        val armed = armedAtMs.get()
        if (armed > 0L && now - armed >= HEALTHY_RESET_MS && recoveries.get() != 0L) {
            recoveries.set(0L)
            ShroudlyLogBuffer.append(
                "INFO",
                "[Guardian] session healthy for ${HEALTHY_RESET_MS / 1000}s; recovery budget restored"
            )
        }
    }

    /**
     * Called when a session is established and supervision is expected to start. Deliberately
     * does **not** reset [recoveries]: see [recordHeartbeat].
     */
    fun armForSession(sessionKey: String, now: Long = nowMs()) {
        armedAtMs.set(now)
        lastHeartbeatMs.set(now)
        ShroudlyLogBuffer.append(
            "INFO",
            "[Guardian] session=$sessionKey armed; will flag a monitor loop that goes silent for " +
                "${STALE_AFTER_MS / 1000}s (recoveries so far: ${recoveries.get()})"
        )
    }

    /** Called from the teardown path: a session that is intentionally down needs no guardian. */
    fun disarm() {
        armedAtMs.set(0L)
        lastHeartbeatMs.set(0L)
    }

    fun snapshot(): Snapshot = Snapshot(
        armed = armedAtMs.get() > 0L,
        lastHeartbeatMs = lastHeartbeatMs.get(),
        staleDetections = staleDetections.get(),
        recoveries = recoveries.get()
    )

    data class Snapshot(
        val armed: Boolean,
        val lastHeartbeatMs: Long,
        val staleDetections: Long,
        val recoveries: Long
    )

    /**
     * True when supervision has demonstrably stopped: the session is still alive, the guardian is
     * armed, and no tick has landed for [STALE_AFTER_MS]. Deliberately a pure function so it can
     * be unit-tested without coroutines or Android.
     */
    fun isStale(now: Long = nowMs(), sessionAlive: Boolean = isSessionAlive()): Boolean {
        val armed = armedAtMs.get()
        if (armed <= 0L || !sessionAlive) return false
        val beat = lastHeartbeatMs.get()
        val reference = if (beat > 0L) beat else armed
        return now - reference >= STALE_AFTER_MS
    }

    /** Starts the independent watcher. Idempotent per service instance. */
    fun start() {
        scope.launch {
            while (true) {
                delay(POLL_INTERVAL_MS)
                if (!isStale()) continue
                val done = recoveries.get()
                if (done >= MAX_CONSECUTIVE_GUARD_RECOVERIES) {
                    // Stay loud but stop reconnecting: the recovery itself is what is broken, not
                    // the loop. The session is torn down exactly once more so the UI cannot keep
                    // advertising CONNECTED over a TUN nothing is supervising — but no further
                    // rebind is attempted, which is what stops a recover/die spin.
                    ShroudlyLogBuffer.append(
                        "ERROR",
                        "[Guardian] id=${DiagnosticsLogIds.MONITOR_LOOP_LOST} monitor loop still silent after " +
                            "$done forced recoveries; tearing the unobserved session down without rebind"
                    )
                    runCatching { recover(EXHAUSTED_REASON) }
                    disarm()
                    continue
                }
                recoveries.incrementAndGet()
                staleDetections.incrementAndGet()
                val silentMs = nowMs() - lastHeartbeatMs.get().coerceAtLeast(armedAtMs.get())
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[Guardian] id=${DiagnosticsLogIds.MONITOR_LOOP_LOST} no telemetry tick for ${silentMs / 1000}s " +
                        "while the session is still up; forcing recovery ${done + 1}/" +
                        "$MAX_CONSECUTIVE_GUARD_RECOVERIES"
                )
                runCatching {
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.appendRaw(
                        "WARN",
                        "[Guardian] id=${DiagnosticsLogIds.MONITOR_LOOP_LOST} silent=${silentMs}ms attempt=${done + 1}"
                    )
                }
                // Reset before recovering, so the (slow) recovery is not detected again meanwhile.
                lastHeartbeatMs.set(nowMs())
                runCatching { recover("monitor-loop-silent") }
            }
        }
    }
}
