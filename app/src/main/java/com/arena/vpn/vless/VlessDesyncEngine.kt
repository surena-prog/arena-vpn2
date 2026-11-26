package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyNative
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * Wave 6 — extracted from VlessWsEngineSession (5665 LOC).
 * Holds embedded-desync helpers so the session file shrinks toward ~2k target.
 * All methods are pure helpers; session passes its config/limiter/isLive.
 */
internal object VlessDesyncEngine {

    fun bindDirectSocketForEmbeddedDesync(socket: Socket, usesEmbeddedDesync: Boolean) {
        if (!usesEmbeddedDesync || socket.isClosed || socket.isConnected || socket.isBound) return
        runCatching { socket.bind(null) }
    }

    fun connectWanSocketWithHalfOpenGate(
        sock: Socket,
        targetAddr: InetSocketAddress,
        timeoutMs: Int,
        desyncPreset: Int = -1,
        desyncDsl: String = "",
        usesDeception: Boolean,
        deceptionDsl: String,
        halfOpenLimiter: VlessHalfOpenDialLimiter,
        isLive: () -> Boolean,
        onThrottled: () -> Unit
    ) {
        val hostStr = targetAddr.hostString.orEmpty()
        val isLoopback = targetAddr.address?.isLoopbackAddress == true ||
            hostStr.equals("localhost", ignoreCase = true) ||
            hostStr.startsWith("127.") ||
            hostStr == "::1"
        if (usesDeception) {
            val clamp = ShroudlyNative.applyDesyncMssBeforeConnect(sock, -1, deceptionDsl)
            if (clamp < 0) {
                throw SocketException("VLESS deception strategy/backend unavailable before SYN")
            }
        } else if (desyncPreset >= 0 || desyncDsl.isNotBlank()) {
            ShroudlyNative.applyDesyncMssBeforeConnect(sock, desyncPreset, desyncDsl)
        }
        if (isLoopback) {
            sock.connect(targetAddr, timeoutMs)
            return
        }
        val startedMs = System.currentTimeMillis()
        halfOpenLimiter.withHalfOpenSlot(
            timeoutMs = timeoutMs,
            shouldAbort = { !isLive() || Thread.currentThread().isInterrupted },
            onThrottled = { onThrottled() }
        ) {
            val spentMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(0L).toInt()
            val remTimeoutMs = (timeoutMs - spentMs).coerceAtLeast(450)
            sock.connect(targetAddr, remTimeoutMs)
        }
    }

    fun shouldRecordTlsFlavor(usesEmbeddedDesync: Boolean): Boolean = !usesEmbeddedDesync

    fun effectiveWarmTargetCount(wifiModemGuardActive: Boolean, spreaderActive: Boolean): Int =
        if (wifiModemGuardActive && !spreaderActive) 1 else 2

    fun effectiveStaggerDelayMs(
        overrideMs: Long,
        shroudlyFrontPort: Int,
        cleanEndpointOverride: String,
        wifiModemGuardActive: Boolean
    ): Long {
        if (overrideMs > 0L) return overrideMs
        return when {
            shroudlyFrontPort > 0 -> 1_050L
            cleanEndpointOverride.isNotBlank() -> 900L
            wifiModemGuardActive -> 750L
            else -> 500L
        }
    }

    // -- Auto-desync ladder (was MAX_* + isRetryable* in VlessWsEngineSession companion) ---

    const val MAX_AUTO_DESYNC_ATTEMPTS = 4
    const val MAX_AUTO_DESYNC_ATTEMPT_TIMEOUT_MS = 6_500

    fun isRetryableDesyncAutoFailure(error: Throwable): Boolean {
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth++ < 12) {
            if (current is java.security.cert.CertificateException ||
                current is SSLPeerUnverifiedException ||
                current is IllegalArgumentException
            ) return false
            if (current is SocketTimeoutException || current is EOFException ||
                current is SocketException || current is SSLException
            ) return true
            current = current.cause
        }
        return false
    }

    fun shroudlyFrontPortPresent(port: Int): Boolean = port > 0
}
