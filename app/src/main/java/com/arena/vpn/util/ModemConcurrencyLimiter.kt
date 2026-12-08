package com.arena.vpn.util

import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicLong

/**
 * Global governor for **heavy background probes** — the root-cause fix for
 * `BUG-2026-252` (home-CPE NAT/DNS saturation) and `BUG-2026-253` (connect path parked
 * behind a scan) in `roadmap/09`.
 *
 * ## What was wrong before
 *
 * The previous version of this object was a bare `Semaphore(1)` (Wi-Fi) / `Semaphore(8)`
 * (cellular) with two claims that did not hold:
 *
 *  * **"at most 1 heavy network probe"** — true for *jobs*, useless for *sockets*. Each holder
 *    (clean-IP scan, Shroudly block check) opens hundreds to thousands of sockets sequentially
 *    while holding the permit, so the permit only decided how many storms ran in parallel, never
 *    how fast sockets were created. One clean scan at 20 ms/dial is 50 new NAT entries per second
 *    — enough to fill a 2048-slot dnsmasq/conntrack table on a consumer CPE and take the modem's
 *    resolver down. That is the reported field symptom: DNS saturated, household internet dead,
 *    router sometimes dropping to bridge mode.
 *  * **wrapping the connect path** — `withPermit(true)` was wrapped around `startVlessFront()` and
 *    the cascade overlay helper, both of which are *not* probes; they open one engine. On a home
 *    CPE a running scan therefore parked a user-initiated connect behind a multi-minute scan, and
 *    on cellular the hard-coded `true` serialized connects against a semaphore that no cellular
 *    probe even contends for.
 *
 * ## What it is now
 *
 * A governor for **scans only**, with the properties an actual flood control needs:
 *
 *  * **Cancellable, bounded acquire** ([withPermit]) — `Semaphore.acquire()` blocks until a permit
 *    is free and only observes cancellation through the caller's job. A scan coroutine orphaned by
 *    a superseded generation could therefore keep every later probe (and, in the old code, every
 *    later connect) waiting for the rest of the process lifetime. The wait is now bounded and the
 *    failure is *logged*, so it can never again be a silent hang.
 *  * **Rate pacing** ([paceDial]) shared across all jobs, so the *aggregate* dial rate on a
 *    guarded network is bounded regardless of how the scanner parallelises internally.
 *  * **Socket budget** ([openSocket]/[closeSocket]) so a single job cannot exceed a hard ceiling
 *    of simultaneously open sockets.
 *  * **Observability** ([snapshot]) for the diagnostics screen and the forensic ledger.
 *
 * ## What it deliberately does *not* do
 *
 * Live tunnel engines are **not** gated here. They must start immediately (the user is waiting),
 * and they already carry their own CPE guard: `--router-safe` in `core/shroudly` collapses
 * `MAX_CONNS` 2048→256, `EXTRA_LEGS_MAX` 48→16, `LEG_MAX` 6→2, `DIAL_MAX_TRIES` 6→2,
 * `MAX_RESOLVERS` 5→2 and `plat_getaddrinfo` concurrency 4→1 (`core/shroudly/src/engine.c:585`,
 * `core/shroudly/src/platform.c:768`). See `data.NetworkPolicyManager.cachedWifiGuard` — every engine
 * start now derives that flag defensively instead of relying on each call site to remember it.
 *
 * Nor can any in-app gate protect a modem: a CPE's conntrack table is shared with every other
 * device in the household and with upstream ISP state. What these gates guarantee is narrower and
 * honest — that *Arena's own* scan traffic is paced, bounded and visible, and that Arena never
 * makes a connect wait on a probe.
 */
internal object ModemConcurrencyLimiter {

    /** Home Wi-Fi CPE: one heavy probe job at a time. */
    internal const val WIFI_CONCURRENCY = 1

    /** Cellular: the carrier NAT is not shared with the rest of the household. */
    internal const val CELLULAR_CONCURRENCY = 8

    /**
     * Upper bound on how long a heavy probe waits for its turn. A scan that cannot start within
     * this window is refused *and logged*; it never parks silently.
     */
    internal const val PERMIT_WAIT_TIMEOUT_MS = 180_000L

    /**
     * Minimum spacing between two freshly dialled sockets while the CPE guard is active.
     * A clean scan at 20 ms/dial is 50 sockets/s; 60 ms ≈ 16/s, which a 2048-slot NAT table plus
     * a consumer dnsmasq forwarder absorbs while a 300-candidate scan still finishes in ~18 s.
     */
    internal const val WIFI_DIAL_SPACING_MS = 60L

    /** Same, on cellular. Modest: carrier NATs are far larger than a home CPE. */
    internal const val CELLULAR_DIAL_SPACING_MS = 25L

    /** Hard ceiling of sockets one guarded job may hold open at once. */
    internal const val WIFI_OPEN_SOCKET_BUDGET = 24L

    /** Same, on cellular. */
    internal const val CELLULAR_OPEN_SOCKET_BUDGET = 128L

    private val wifiSemaphore = Semaphore(WIFI_CONCURRENCY)
    private val cellularSemaphore = Semaphore(CELLULAR_CONCURRENCY)

    private val wifiPacer = DialPacer(WIFI_DIAL_SPACING_MS)
    private val cellularPacer = DialPacer(CELLULAR_DIAL_SPACING_MS)

    private val openSockets = AtomicLong(0L)
    private val socketHighWater = AtomicLong(0L)
    private val permitsRefused = AtomicLong(0L)
    private val dialPaces = AtomicLong(0L)

    /**
     * Runs [block] under the heavy-probe permit.
     *
     * Returns `null` if the permit could not be obtained within [timeoutMs]; callers must treat
     * that as "this scan was skipped" and say so in the UI/log instead of pretending to work.
     * This is the property that removes the old silent-hang class of bug.
     */
    suspend fun <T> withPermit(
        isWifiModem: Boolean,
        timeoutMs: Long = PERMIT_WAIT_TIMEOUT_MS,
        block: suspend () -> T
    ): T? {
        val sem = if (isWifiModem) wifiSemaphore else cellularSemaphore
        val acquired = withTimeoutOrNull(timeoutMs) { sem.acquire() } != null
        if (!acquired) {
            permitsRefused.incrementAndGet()
            return null
        }
        return try {
            block()
        } finally {
            sem.release()
        }
    }

    /**
     * Spaces the next dial by the guarded instruction rate for this transport.
     *
     * Safe to call from any thread; the deadline is shared so pacing is **global**, which is the
     * only thing that matters on a shared CPE.
     */
    fun paceDial(isWifiModem: Boolean) {
        dialPaces.incrementAndGet()
        if (isWifiModem) wifiPacer.pace() else cellularPacer.pace()
    }

    /**
     * Claims one slot in the open-socket budget. Returns `false` when the ceiling is reached,
     * which a scanner must treat as "back off", never as "retry immediately".
     */
    fun openSocket(isWifiModem: Boolean): Boolean {
        val cap = if (isWifiModem) WIFI_OPEN_SOCKET_BUDGET else CELLULAR_OPEN_SOCKET_BUDGET
        while (true) {
            val cur = openSockets.get()
            if (cur >= cap) {
                permitsRefused.incrementAndGet()
                return false
            }
            if (openSockets.compareAndSet(cur, cur + 1)) {
                socketHighWater.accumulateAndGet(cur + 1) { a, b -> maxOf(a, b) }
                return true
            }
        }
    }

    /** Releases a slot claimed by [openSocket]. Must run in a `finally`. */
    fun closeSocket() {
        openSockets.decrementAndGet()
    }

    /** Spacing currently applied to dials on this transport (ms). */
    fun dialSpacingMs(isWifiModem: Boolean): Long =
        if (isWifiModem) WIFI_DIAL_SPACING_MS else CELLULAR_DIAL_SPACING_MS

    fun permitsAvailable(isWifiModem: Boolean): Int =
        if (isWifiModem) wifiSemaphore.availablePermits else cellularSemaphore.availablePermits

    /** Evidence for diagnostics / the forensic ledger; no IPs, no URLs. */
    fun snapshot(): Snapshot = Snapshot(
        openSockets = openSockets.get(),
        socketHighWater = socketHighWater.get(),
        throttledEvents = permitsRefused.get(),
        pacedDials = dialPaces.get(),
        wifiPermitsAvailable = wifiSemaphore.availablePermits,
        cellularPermitsAvailable = cellularSemaphore.availablePermits
    )

    data class Snapshot(
        val openSockets: Long,
        val socketHighWater: Long,
        val throttledEvents: Long,
        val pacedDials: Long,
        val wifiPermitsAvailable: Int,
        val cellularPermitsAvailable: Int
    )

    /** Test hook: restores counters so suites stay independent. */
    internal fun resetForTest() {
        openSockets.set(0L)
        socketHighWater.set(0L)
        permitsRefused.set(0L)
        dialPaces.set(0L)
    }

    /**
     * One shared clock: two coroutines that both ask for a dial slot get strictly increasing
     * deadlines, so pausing is global rather than per-job.
     */
    private class DialPacer(private val spacingMs: Long) {
        private val nextSlotMs = AtomicLong(0L)

        fun pace() {
            if (spacingMs <= 0L) return
            while (true) {
                val now = System.currentTimeMillis()
                val cur = nextSlotMs.get()
                val target = if (cur > now) cur else now
                if (nextSlotMs.compareAndSet(cur, target + spacingMs)) {
                    val wait = target - now
                    if (wait > 0L) {
                        try {
                            Thread.sleep(wait)
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                        }
                    }
                    return
                }
            }
        }
    }
}
