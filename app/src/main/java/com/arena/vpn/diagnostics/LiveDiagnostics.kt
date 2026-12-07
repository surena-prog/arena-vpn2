package com.arena.vpn.diagnostics

import kotlin.math.abs
import kotlin.math.sqrt

/**
 * P5-01 — Live packet-loss, jitter & handshake diagnostics holder.
 *
 * Collects 5 consecutive 1-RTT probes (pings) and computes avg RTT,
 * jitter (mean abs delta), packet-loss %, and handshake stage.
 * UI (OrbitalHomeScreen) will render this as a tiny sparkline + stepper.
 */
data class LiveDiagnostics(
    val probesMs: List<Long> = emptyList(),
    val stage: Stage = Stage.IDLE,
    val handshakeError: String = ""
) {
    enum class Stage { IDLE, KEY_SCAN, HANDSHAKE, VERIFY, TUN_ACTIVE }

    val avgRttMs: Long get() = if (probesMs.isEmpty()) 0 else probesMs.average().toLong()
    val packetLossPct: Int get() = if (probesMs.isEmpty()) 0 else probesMs.count { it < 0 } * 100 / probesMs.size
    val jitterMs: Long get() {
        if (probesMs.size < 2) return 0
        val valid = probesMs.filter { it >= 0 }
        if (valid.size < 2) return 0
        var sum = 0L
        for (i in 1 until valid.size) sum += abs(valid[i] - valid[i - 1])
        return sum / (valid.size - 1)
    }
    val stdDevMs: Long get() {
        val valid = probesMs.filter { it >= 0 }
        if (valid.size < 2) return 0
        val mean = valid.average()
        val variance = valid.map { (it - mean) * (it - mean) }.average()
        return sqrt(variance).toLong()
    }

    fun withProbe(rttMs: Long): LiveDiagnostics {
        val next = (probesMs + rttMs).takeLast(5)
        return copy(probesMs = next)
    }

    fun withStage(s: Stage): LiveDiagnostics = copy(stage = s)
    fun withError(e: String): LiveDiagnostics = copy(handshakeError = e)

    companion object {
        fun errorToHumanMessage(error: String, isFa: Boolean): Pair<String, String> {
            val lower = error.lowercase()
            return when {
                "quic" in lower && "timeout" in lower -> if (isFa)
                    "UDP مسدود است — آزمایش فوری با MASQUE H2 (TCP)" to "QUIC handshake timed out"
                else "UDP blocked — try MASQUE H2 (TCP)" to error
                "tls" in lower && "handshake" in lower -> if (isFa)
                    "هندشیک TLS شکست — سوییچ به فرگمنت دیگر" to error
                else "TLS handshake failed — try different fragment" to error
                else -> error to error
            }
        }
    }
}
