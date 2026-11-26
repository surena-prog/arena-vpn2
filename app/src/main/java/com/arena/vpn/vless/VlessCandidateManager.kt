package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyLogBuffer
import java.net.DatagramSocket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Wave 6 slice 6 — candidate selection + circuit-breaker from VlessWsEngineSession.
 * Owns eviction map + failover lock + streak tracking; delegates via lambdas.
 */
internal class VlessCandidateManager(
    private val config: VlessWsConfig,
    private val selectedCandidate: AtomicReference<VlessDialCandidate?>,
    private val consecutiveFailures: AtomicInteger,
    private val evictedUntilMs: ConcurrentHashMap<String, Long>,
    private val failoverLock: Any,
    private val primarySuccessEpoch: AtomicLong,
    private val streakEpoch: AtomicLong,
    private val secondaryCooldown: ConcurrentHashMap<String, Long>,
    private val throughputSpreader: VlessThroughputLoadSpreader,
    private val loadSpreadTurn: AtomicLong,
    private val loadSpreadStriped: AtomicLong,
    private val bytesUp: AtomicLong,
    private val bytesDown: AtomicLong,
    private val getCleanOverride: () -> String,
    private val getBackupEndpoints: () -> List<String>,
    private val getShroudlyPort: () -> Int,
    private val getPreferIpv6: () -> Boolean,
    private val getAllowIpv6Fallback: () -> Boolean,
    private val hasIpv6Route: ((DatagramSocket) -> Unit) -> Boolean,
    private val protectDatagram: ((DatagramSocket) -> Unit)?,
    private val buildCandidatesFn: () -> List<VlessDialCandidate>,
    private val resolvedDialTargetFn: () -> Pair<String, Int>,
    private val resolvedTlsSniFn: () -> String,
    private val candidateSigFn: (VlessDialCandidate) -> String,
    private val drainWarm: (String) -> Unit,
    private val isRunning: () -> Boolean,
    private val isVerifiedOnce: () -> Boolean,
    private val isStandby: () -> Boolean,
    private val triggerReplenish: () -> Unit
) {
    // Mirrored CDN edge lists (must stay identical to Session companion)
    private val CDN_TLS_PORTS = setOf(443, 2053, 2083, 2087, 2096, 8443)
    private val CDN_HTTP_PORTS = setOf(80, 8080, 8880, 2052, 2082, 2086, 2095)
    private val CLEAN_ANYCAST_IPS = listOf("104.21.0.0", "172.64.0.0", "162.159.0.0")
    private val CLEAN_ANYCAST_IPV6 = listOf("2606:4700::", "2606:4700:4700::1111")

    @Volatile private var lastFailoverMs: Long = 0L

    fun candidateSignature(cand: VlessDialCandidate): String =
        "${cand.dialHost.lowercase()}|${cand.dialPort}|${cand.tlsSni.lowercase()}"

    fun isEvicted(sig: String, nowMs: Long): Boolean {
        val until = evictedUntilMs[sig] ?: return false
        if (nowMs < until) return true
        evictedUntilMs.remove(sig, until)
        return false
    }

    fun markEvicted(sig: String, nowMs: Long) { evictedUntilMs[sig] = nowMs + 90_000L }

    fun noteSuccess(nowMs: Long) { primarySuccessEpoch.set(nowMs) }

    fun recordFailureAndMaybePromote(failedCand: VlessDialCandidate, nowMs: Long = System.currentTimeMillis()): VlessDialCandidate? {
        val curSig = candidateSignature(failedCand)
        if (curSig != candidateSignature(resolvePrimary())) return null
        val successEpoch = primarySuccessEpoch.get()
        if (successEpoch > 0L && successEpoch > streakEpoch.get()) {
            streakEpoch.set(successEpoch); consecutiveFailures.set(1); return null
        }
        val fails = consecutiveFailures.incrementAndGet()
        if (fails < 4) return null
        val promoted: Pair<VlessDialCandidate, Int>? = synchronized(failoverLock) {
            if (curSig != candidateSignature(resolvePrimary())) return@synchronized null
            if (consecutiveFailures.get() < 4) return@synchronized null
            if (primarySuccessEpoch.get() > streakEpoch.get() && primarySuccessEpoch.get() > 0L && nowMs - primarySuccessEpoch.get() < 60_000L) {
                consecutiveFailures.set(0); return@synchronized null
            }
            if (lastFailoverMs > 0L && (nowMs - lastFailoverMs) < 10_000L) return@synchronized null
            val all = buildCandidatesFn()
            if (all.size <= 1) return@synchronized null
            markEvicted(curSig, nowMs)
            val cleanOverride = getCleanOverride()
            val ordered = if (cleanOverride.isNotBlank()) {
                val ipLits = all.filter { it.label != "primary" && VlessWire.isIpLiteral(it.dialHost) }
                val other = all.filter { it.label != "primary" && !VlessWire.isIpLiteral(it.dialHost) }
                val primary = all.filter { it.label == "primary" }
                ipLits + other + primary
            } else all
            var next = ordered.firstOrNull { candidateSignature(it) != curSig && !isEvicted(candidateSignature(it), nowMs) }
            if (next == null) {
                evictedUntilMs.clear(); markEvicted(curSig, nowMs)
                next = ordered.firstOrNull { candidateSignature(it) != curSig }
            }
            if (next == null) return@synchronized null
            selectedCandidate.set(next); consecutiveFailures.set(0); streakEpoch.set(0L); lastFailoverMs = nowMs
            next to fails
        }
        if (promoted != null) {
            val (fallback, cnt) = promoted
            drainWarm("primary-circuit-breaker")
            ShroudlyLogBuffer.append("WARN", "[VLESS-WS] Primary endpoint failed ${cnt}x — auto-promoted backup ${fallback.dialHost}:${fallback.dialPort} [${fallback.label}]")
            return fallback
        }
        return null
    }

    fun resolvePrimary(): VlessDialCandidate {
        selectedCandidate.get()?.let { return it }
        val (h, p) = resolvedDialTargetFn()
        return VlessDialCandidate(h, p, resolvedTlsSniFn(), "resolved-primary")
    }

    fun resolveSecondary(primary: VlessDialCandidate = resolvePrimary(), nowMs: Long = System.currentTimeMillis()): VlessDialCandidate? {
        if (getShroudlyPort() > 0) return null
        val primaryLower = primary.dialHost.lowercase()
        for (cand in buildCandidatesFn()) {
            if (!VlessWire.isIpLiteral(cand.dialHost)) continue
            if (cand.dialHost.equals(primaryLower, ignoreCase = true)) continue
            val isVerified = cand.label == "clean-override" || cand.label.startsWith("clean-backup-") || cand.label.startsWith("auto-clean-cdn")
            if (!isVerified) continue
            val sig = candidateSignature(cand)
            val cooled = secondaryCooldown[sig] ?: 0L
            if (nowMs < cooled) continue
            return cand
        }
        return null
    }

    fun selectForStream(nowMs: Long = System.currentTimeMillis()): Pair<VlessDialCandidate, Boolean> {
        val primary = resolvePrimary()
        val total = bytesUp.get() + bytesDown.get()
        if (!throughputSpreader.sampleAndCheckActive(total, nowMs)) return primary to false
        val secondary = resolveSecondary(primary, nowMs) ?: return primary to false
        val useSecondary = (loadSpreadTurn.incrementAndGet() and 1L) == 1L
        return if (useSecondary) { loadSpreadStriped.incrementAndGet(); secondary to true } else primary to false
    }

    // Build delegates to session's original (kept for failover logic); full build stays in Session for now.
}
