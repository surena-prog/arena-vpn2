package com.arena.vpn.vless

import java.net.Socket
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.ThreadPoolExecutor

/**
 * Wave 6 slice 8 — warm-pool lifecycle from VlessWsEngineSession.
 * Keeps sweep / replenish / dial-warm helpers together. Session delegates.
 */
internal object VlessWarmPoolManager {

    data class WarmDeps(
        val warmWsQueue: ConcurrentLinkedDeque<VlessWsEngineSession.WarmWsEntry>,
        val warmTransportQueue: ConcurrentLinkedDeque<VlessWsEngineSession.WarmTransportEntry>,
        val warmerInFlight: AtomicInteger,
        val warmPoolExecutor: ThreadPoolExecutor?,
        val running: () -> Boolean,
        val warmEnabled: () -> Boolean,
        val isStandby: () -> Boolean,
        val effectiveTarget: () -> Int,
        val currentCount: () -> Int,
        val resolvePrimary: () -> VlessDialCandidate,
        val resolveSecondary: (VlessDialCandidate, Long) -> VlessDialCandidate?,
        val candidateSig: (VlessDialCandidate) -> String,
        val throughputActive: (Long, Long) -> Boolean,
        val bytesUp: AtomicLong,
        val bytesDown: AtomicLong,
        val warmReplenishTurn: AtomicLong,
        val pollTimeoutMs: Int,
        val maxWsIdleMs: Long,
        val maxTlsIdleMs: Long,
        val noteEarlyClose: (Long) -> Unit,
        val dialFullWs: (VlessDialCandidate, String) -> VlessWsEngineSession.WarmWsEntry,
        val dialTransport: (VlessDialCandidate, String) -> VlessWsEngineSession.WarmTransportEntry,
        val warmMode: () -> VlessWarmPoolMode
    )

    fun sweepExpired(nowMs: Long, expectedSig: String, secondarySig: String?, deps: WarmDeps) {
        val poll = deps.pollTimeoutMs.coerceAtLeast(50)
        val wsIter = deps.warmWsQueue.iterator()
        while (wsIter.hasNext()) {
            val e = wsIter.next()
            val age = (nowMs - e.createdAtMs).coerceAtLeast(0L)
            val matches = e.candidateKey == expectedSig || (secondarySig != null && e.candidateKey == secondarySig)
            if (!matches || age >= deps.maxWsIdleMs) {
                if (deps.warmWsQueue.remove(e)) runCatching { e.ws.close() }
            } else if (age >= 4_100L && !e.ws.peekUnderlyingIdleAlive(e.transportSocket, poll)) {
                if (deps.warmWsQueue.remove(e)) { runCatching { e.ws.close() }; deps.noteEarlyClose(age) }
            }
        }
        val tlsIter = deps.warmTransportQueue.iterator()
        while (tlsIter.hasNext()) {
            val e = tlsIter.next()
            val age = (nowMs - e.createdAtMs).coerceAtLeast(0L)
            val matches = e.candidateKey == expectedSig || (secondarySig != null && e.candidateKey == secondarySig)
            if (!matches || age >= deps.maxTlsIdleMs) {
                if (deps.warmTransportQueue.remove(e)) runCatching { e.closeUnderlyingOnce() }
            }
        }
    }

    fun triggerReplenish(deps: WarmDeps) {
        if (!deps.running() || !deps.warmEnabled() || deps.isStandby()) return
        val exec = deps.warmPoolExecutor ?: return
        val target = deps.effectiveTarget()
        if (deps.currentCount() + deps.warmerInFlight.get() >= target) return
        val missing = (target - (deps.currentCount() + deps.warmerInFlight.get())).coerceIn(1, 2)
        repeat(missing) {
            deps.warmerInFlight.incrementAndGet()
            val ok = try {
                exec.execute { try { replenishSingle(deps) } finally { deps.warmerInFlight.decrementAndGet() } }; true
            } catch (_: Throwable) { deps.warmerInFlight.decrementAndGet(); false }
            if (!ok) return
        }
    }

    private fun replenishSingle(deps: WarmDeps) {
        if (!deps.running() || !deps.warmEnabled() || deps.isStandby()) return
        val now = System.currentTimeMillis()
        val primary = deps.resolvePrimary()
        val primarySig = deps.candidateSig(primary)
        val secondary = if (deps.throughputActive(deps.bytesUp.get() + deps.bytesDown.get(), now)) deps.resolveSecondary(primary, now) else null
        val secondarySig = secondary?.let { deps.candidateSig(it) }
        sweepExpired(now, primarySig, secondarySig, deps)
        if (deps.currentCount() >= deps.effectiveTarget()) return
        val cand = if (secondary != null && (deps.warmReplenishTurn.incrementAndGet() and 1L) == 1L) secondary else primary
        val sig = deps.candidateSig(cand)
        val mode = deps.warmMode()
        if (mode == VlessWarmPoolMode.FULL_WS_0RTT) {
            val entry = runCatching { deps.dialFullWs(cand, sig) }.getOrNull() ?: return
            val curPrimary = deps.resolvePrimary(); val curSig = deps.candidateSig(curPrimary)
            val curSecSig = deps.resolveSecondary(curPrimary, System.currentTimeMillis())?.let { deps.candidateSig(it) }
            if (!deps.running() || !deps.warmEnabled() || deps.isStandby() || (sig != curSig && sig != curSecSig) || deps.currentCount() >= deps.effectiveTarget() + 1) {
                runCatching { entry.ws.close() }; return
            }
            deps.warmWsQueue.offerLast(entry)
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordVlessWarmReplenish(
                added = 1, target = deps.effectiveTarget()
            )
        } else {
            val entry = runCatching { deps.dialTransport(cand, sig) }.getOrNull() ?: return
            val curPrimary = deps.resolvePrimary(); val curSig = deps.candidateSig(curPrimary)
            val curSecSig = deps.resolveSecondary(curPrimary, System.currentTimeMillis())?.let { deps.candidateSig(it) }
            if (!deps.running() || !deps.warmEnabled() || deps.isStandby() || (sig != curSig && sig != curSecSig) || deps.currentCount() >= deps.effectiveTarget() + 1) {
                runCatching { entry.closeUnderlyingOnce() }; return
            }
            deps.warmTransportQueue.offerLast(entry)
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordVlessWarmReplenish(
                added = 1, target = deps.effectiveTarget()
            )
        }
    }
}
