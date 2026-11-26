package com.arena.vpn.vless

import com.arena.vpn.diagnostics.ArenaFlightRecorder
import com.arena.vpn.diagnostics.DiagnosticsLogIds
import com.arena.vpn.diagnostics.HealthPing
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Wave 6 slice 5 — extracted staggered dial race from VlessWsEngineSession (~5413 LOC).
 * Session delegates via lambdas/state holders; no behavior change.
 */
internal object VlessDialCoordinator {

    data class DialRaceDeps(
        val resolvePrimary: () -> VlessDialCandidate,
        val buildCandidates: () -> List<VlessDialCandidate>,
        val candidateSig: (VlessDialCandidate) -> String,
        val isEvicted: (String, Long) -> Boolean,
        val effectiveStaggerMs: () -> Long,
        val cleanEndpointOverride: String,
        val dialSingle: (VlessDialCandidate, ByteArray?, Int, AtomicReference<Socket?>?) -> VlessWebSocketConnection,
        val dialPool: ThreadPoolExecutor?,
        val onBackupWin: (VlessDialCandidate) -> Unit
    )

    fun openWebSocket(
        earlyDataPayload: ByteArray?,
        candidateOverride: VlessDialCandidate?,
        timeoutOverrideMs: Int,
        staggeredEnabled: Boolean,
        isLive: () -> Boolean,
        resolvePrimary: () -> VlessDialCandidate,
        deps: DialRaceDeps
    ): VlessWebSocketConnection {
        if (candidateOverride != null || !staggeredEnabled || !isLive()) {
            val cand = candidateOverride ?: resolvePrimary()
            return deps.dialSingle(cand, earlyDataPayload, timeoutOverrideMs, null)
        }
        return dialWithStaggeredRace(earlyDataPayload, timeoutOverrideMs, deps)
    }

    private fun dialWithStaggeredRace(
        earlyDataPayload: ByteArray?,
        timeoutOverrideMs: Int,
        deps: DialRaceDeps
    ): VlessWebSocketConnection {
        val primaryCand = deps.resolvePrimary()
        val primarySig = deps.candidateSig(primaryCand)
        val nowMs = System.currentTimeMillis()
        val nonPrimaryCandidates = deps.buildCandidates().filter { cand ->
            val sig = deps.candidateSig(cand)
            sig != primarySig && !deps.isEvicted(sig, nowMs)
        }
        val backupCand = if (deps.cleanEndpointOverride.isNotBlank()) {
            nonPrimaryCandidates.firstOrNull { VlessWire.isIpLiteral(it.dialHost) }
                ?: nonPrimaryCandidates.firstOrNull()
        } else {
            nonPrimaryCandidates.firstOrNull()
        }
        val pool = deps.dialPool
        if (backupCand == null || pool == null) {
            return deps.dialSingle(primaryCand, earlyDataPayload, timeoutOverrideMs, null)
        }
        val staggerMs = deps.effectiveStaggerMs()
        ArenaFlightRecorder.recordStaggeredRace(
            primary = "${primaryCand.dialHost}:${primaryCand.dialPort}[${primaryCand.label}]",
            backup = "${backupCand.dialHost}:${backupCand.dialPort}[${backupCand.label}]",
            winner = "racing",
            staggerMs = staggerMs,
            guardActive = false
        )

        val winnerRef = AtomicReference<Pair<Int, VlessWebSocketConnection>?>(null)
        val err0Ref = AtomicReference<Throwable?>(null)
        val err1Ref = AtomicReference<Throwable?>(null)
        val leg0Done = AtomicBoolean(false)
        val cancelledByCaller = AtomicBoolean(false)
        val abortSock0 = AtomicReference<Socket?>(null)
        val abortSock1 = AtomicReference<Socket?>(null)
        val primaryWakeLatch = CountDownLatch(1)
        val finalDoneLatch = CountDownLatch(1)
        val remainingLegs = AtomicInteger(1)

        val launched0 = try {
            pool.execute {
                var ws0: VlessWebSocketConnection? = null
                var won0 = false
                try {
                    ws0 = deps.dialSingle(primaryCand, earlyDataPayload, timeoutOverrideMs, abortSock0)
                    if (!cancelledByCaller.get() && winnerRef.compareAndSet(null, 0 to ws0)) {
                        won0 = true
                        runCatching { abortSock1.get()?.close() }
                        finalDoneLatch.countDown()
                    }
                } catch (t: Throwable) {
                    err0Ref.set(t)
                } finally {
                    if (!won0 && ws0 != null) runCatching { ws0.close() }
                    leg0Done.set(true)
                    primaryWakeLatch.countDown()
                    if (remainingLegs.decrementAndGet() <= 0) finalDoneLatch.countDown()
                }
            }
            true
        } catch (_: Throwable) { false }

        if (!launched0) return deps.dialSingle(primaryCand, earlyDataPayload, timeoutOverrideMs, null)

        try {
            primaryWakeLatch.await(staggerMs, TimeUnit.MILLISECONDS)
        } catch (ie: InterruptedException) {
            cancelledByCaller.set(true)
            runCatching { abortSock0.get()?.close() }
            Thread.currentThread().interrupt()
            throw java.io.IOException("Interrupted during VLESS dial", ie)
        }

        winnerRef.get()?.let { return it.second }

        remainingLegs.incrementAndGet()
        val launched1 = try {
            pool.execute {
                var ws1: VlessWebSocketConnection? = null
                var won1 = false
                try {
                    if (cancelledByCaller.get() || winnerRef.get() != null) return@execute
                    ws1 = deps.dialSingle(backupCand, earlyDataPayload, timeoutOverrideMs, abortSock1)
                    if (!cancelledByCaller.get() && winnerRef.compareAndSet(null, 1 to ws1)) {
                        won1 = true
                        deps.onBackupWin(backupCand)
                        runCatching { abortSock0.get()?.close() }
                        HealthPing.recordVlessStaggeredWin()
                        ShroudlyLogBuffer.append("DEBUG", "[VLESS-WS] id=${DiagnosticsLogIds.VLESS_STAGGERED_WIN} backup won -> ${backupCand.dialHost}:${backupCand.dialPort} [${backupCand.label}] stagger=${staggerMs}ms")
                        ArenaFlightRecorder.appendRaw("DEBUG", "[VLESS] id=${DiagnosticsLogIds.VLESS_STAGGERED_WIN} backup=${backupCand.dialHost}:${backupCand.dialPort}[${backupCand.label}] stagger=${staggerMs}ms")
                        finalDoneLatch.countDown()
                    }
                } catch (t: Throwable) {
                    err1Ref.set(t)
                } finally {
                    if (!won1 && ws1 != null) runCatching { ws1.close() }
                    if (remainingLegs.decrementAndGet() <= 0) finalDoneLatch.countDown()
                }
            }
            true
        } catch (_: Throwable) {
            if (remainingLegs.decrementAndGet() <= 0) finalDoneLatch.countDown()
            false
        }

        if (!launched1 && leg0Done.get()) {
            winnerRef.get()?.let { return it.second }
            throw (err0Ref.get() ?: java.io.IOException("Primary VLESS candidate failed"))
        }

        val waitBudgetMs = timeoutOverrideMs.toLong() + 1_000L
        try {
            finalDoneLatch.await(waitBudgetMs, TimeUnit.MILLISECONDS)
        } catch (ie: InterruptedException) {
            cancelledByCaller.set(true)
            runCatching { abortSock0.get()?.close() }
            runCatching { abortSock1.get()?.close() }
            winnerRef.getAndSet(null)?.second?.let { runCatching { it.close() } }
            Thread.currentThread().interrupt()
            throw java.io.IOException("Interrupted during staggered VLESS dial", ie)
        }

        val winner = winnerRef.get()
        if (winner != null) {
            if (winner.first == 0) {
                ArenaFlightRecorder.appendRaw("DEBUG", "[VLESS] id=${DiagnosticsLogIds.VLESS_STAGGERED_RACE} primary won ${primaryCand.dialHost}:${primaryCand.dialPort}[${primaryCand.label}] stagger=${staggerMs}ms")
            }
            return winner.second
        }
        cancelledByCaller.set(true)
        runCatching { abortSock0.get()?.close() }
        runCatching { abortSock1.get()?.close() }
        HealthPing.recordVlessStaggeredTimeout()
        val ex = err0Ref.get() ?: err1Ref.get() ?: java.io.IOException("All staggered VLESS dial candidates timed out")
        ShroudlyLogBuffer.append("DEBUG", "[VLESS-WS] id=${DiagnosticsLogIds.VLESS_STAGGERED_TIMEOUT} ${ex.message} primary=${primaryCand.dialHost}:${primaryCand.dialPort} backup=${backupCand.dialHost}:${backupCand.dialPort} stagger=${staggerMs}ms")
        ArenaFlightRecorder.appendRaw("DEBUG", "[VLESS] id=${DiagnosticsLogIds.VLESS_STAGGERED_TIMEOUT} primary=${primaryCand.dialHost}:${primaryCand.dialPort} backup=${backupCand.dialHost}:${backupCand.dialPort} stagger=${staggerMs}ms err=${ex.message}")
        throw ex
    }
}
