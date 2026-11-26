package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyNative
import java.io.EOFException
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.cert.CertificateException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Wave 6 slice 4 — extracted adaptive TLS ladder from VlessWsEngineSession.
 * Pure logic: per-SNI split cache + flavor ladder + DPI retry predicate +
 * adaptive direct TLS dial (LN-09) with OOB/RECORD_SPLIT fallback.
 * Session delegates; no behavior change.
 */
internal object VlessAdaptiveTlsEngine {

    private const val ADAPTIVE_TLS_SPLIT_CACHE_TTL_MS = 15 * 60_000L
    private const val MAX_ADAPTIVE_TLS_SPLIT_ENTRIES = 128

    private data class AdaptiveTlsSplitState(
        val flavor: TlsHandshakeFlavor,
        val expiresAtEpochMs: Long
    ) {
        val useSplit: Boolean get() = flavor == TlsHandshakeFlavor.RECORD_SPLIT
    }

    private val adaptiveTlsSplitCache = ConcurrentHashMap<String, AdaptiveTlsSplitState>()

    internal data class AdaptiveDirectTlsPair(
        val raw: Socket,
        val ssl: SSLSocket
    ) {
        fun closeQuietly() {
            runCatching { raw.close() }
            runCatching { ssl.close() }
        }
    }

    internal fun clearAdaptiveTlsSplitCacheForTest() {
        adaptiveTlsSplitCache.clear()
    }

    internal fun shouldStartWithSplitTls(
        scopeKey: String,
        mode: TlsRecordSplitMode = TlsRecordSplitMode.AUTO_ADAPTIVE,
        nowEpochMs: Long = System.currentTimeMillis()
    ): Boolean = when (mode) {
        TlsRecordSplitMode.NEVER_SPLIT, TlsRecordSplitMode.OOB_SLICE, TlsRecordSplitMode.ENGINE -> false
        TlsRecordSplitMode.ALWAYS_SPLIT -> true
        TlsRecordSplitMode.AUTO_ADAPTIVE -> {
            val key = scopeKey.trim().lowercase()
            if (key.isEmpty()) {
                false
            } else {
                val cached = adaptiveTlsSplitCache[key]
                if (cached != null && nowEpochMs < cached.expiresAtEpochMs) {
                    cached.useSplit
                } else {
                    if (cached != null) adaptiveTlsSplitCache.remove(key, cached)
                    false
                }
            }
        }
    }

    internal fun hasCachedAdaptiveTlsFlavor(
        scopeKey: String,
        nowEpochMs: Long = System.currentTimeMillis()
    ): Boolean {
        val key = scopeKey.trim().lowercase()
        if (key.isEmpty()) return false
        val cached = adaptiveTlsSplitCache[key] ?: return false
        return nowEpochMs < cached.expiresAtEpochMs
    }

    internal fun buildTlsFlavorLadder(
        scopeKey: String,
        mode: TlsRecordSplitMode = TlsRecordSplitMode.AUTO_ADAPTIVE,
        nowEpochMs: Long = System.currentTimeMillis(),
        embeddedDesyncEnabled: Boolean = false
    ): List<TlsHandshakeFlavor> = if (embeddedDesyncEnabled) {
        listOf(TlsHandshakeFlavor.RECORD_SPLIT)
    } else when (mode) {
        TlsRecordSplitMode.NEVER_SPLIT -> listOf(TlsHandshakeFlavor.UNSPLIT)
        TlsRecordSplitMode.ALWAYS_SPLIT -> listOf(TlsHandshakeFlavor.RECORD_SPLIT)
        TlsRecordSplitMode.OOB_SLICE -> listOf(TlsHandshakeFlavor.OOB_SLICE, TlsHandshakeFlavor.UNSPLIT)
        TlsRecordSplitMode.ENGINE -> listOf(TlsHandshakeFlavor.UNSPLIT)
        TlsRecordSplitMode.AUTO_ADAPTIVE -> {
            val key = scopeKey.trim().lowercase()
            val cached = if (key.isNotEmpty()) adaptiveTlsSplitCache[key] else null
            val primary = if (cached != null && nowEpochMs < cached.expiresAtEpochMs) {
                cached.flavor
            } else {
                if (cached != null && key.isNotEmpty()) adaptiveTlsSplitCache.remove(key, cached)
                TlsHandshakeFlavor.UNSPLIT
            }
            val candidates = ArrayList<TlsHandshakeFlavor>(3)
            candidates.add(primary)
            if (ShroudlyNative.ensureOobReady() && TlsHandshakeFlavor.OOB_SLICE !in candidates) {
                candidates.add(TlsHandshakeFlavor.OOB_SLICE)
            }
            if (TlsHandshakeFlavor.RECORD_SPLIT !in candidates) {
                candidates.add(TlsHandshakeFlavor.RECORD_SPLIT)
            }
            if (TlsHandshakeFlavor.UNSPLIT !in candidates) {
                candidates.add(TlsHandshakeFlavor.UNSPLIT)
            }
            candidates
        }
    }

    internal fun recordAdaptiveTlsFlavorOutcome(
        scopeKey: String,
        flavor: TlsHandshakeFlavor,
        succeeded: Boolean,
        nowEpochMs: Long = System.currentTimeMillis()
    ) {
        val key = scopeKey.trim().lowercase()
        if (key.isEmpty()) return
        if (succeeded) {
            if (adaptiveTlsSplitCache.size >= MAX_ADAPTIVE_TLS_SPLIT_ENTRIES && !adaptiveTlsSplitCache.containsKey(key)) {
                adaptiveTlsSplitCache.keys.firstOrNull()?.let { adaptiveTlsSplitCache.remove(it) }
            }
            adaptiveTlsSplitCache[key] = AdaptiveTlsSplitState(
                flavor = flavor,
                expiresAtEpochMs = nowEpochMs + ADAPTIVE_TLS_SPLIT_CACHE_TTL_MS
            )
        } else {
            val existing = adaptiveTlsSplitCache[key]
            if (existing != null && existing.flavor == flavor) {
                adaptiveTlsSplitCache.remove(key, existing)
            }
        }
    }

    internal fun recordAdaptiveTlsOutcome(
        scopeKey: String,
        usedSplit: Boolean,
        succeeded: Boolean,
        nowEpochMs: Long = System.currentTimeMillis()
    ) {
        recordAdaptiveTlsFlavorOutcome(
            scopeKey = scopeKey,
            flavor = if (usedSplit) TlsHandshakeFlavor.RECORD_SPLIT else TlsHandshakeFlavor.UNSPLIT,
            succeeded = succeeded,
            nowEpochMs = nowEpochMs
        )
    }

    internal fun isRetriableTlsDpiInterference(err: Throwable): Boolean {
        var cur: Throwable? = err
        var depth = 0
        while (cur != null && depth < 12) {
            if (cur is CertificateException || cur is SSLPeerUnverifiedException || cur is IllegalArgumentException) {
                return false
            }
            cur = cur.cause
            depth++
        }
        return err is SocketTimeoutException || err is EOFException || err is SocketException || err is SSLException || err is IOException
    }

    internal fun openAdaptiveDirectTlsSocket(
        targetAddr: InetSocketAddress,
        sniHost: String,
        port: Int,
        timeoutMs: Int,
        protectSocket: ((Socket) -> Unit)? = null,
        sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
        mode: TlsRecordSplitMode = TlsRecordSplitMode.AUTO_ADAPTIVE,
        desyncPreset: Int = -1,
        desyncDsl: String = ""
    ): AdaptiveDirectTlsPair {
        val scope = sniHost.trim().lowercase()
        val embeddedDesyncEnabled = desyncPreset >= 0 || desyncDsl.isNotBlank()
        val ladder = buildTlsFlavorLadder(
            scopeKey = scope,
            mode = mode,
            embeddedDesyncEnabled = embeddedDesyncEnabled
        )
        val deadlineMs = System.currentTimeMillis() + timeoutMs.coerceAtLeast(500)

        fun attemptOnce(flavor: TlsHandshakeFlavor, budgetMs: Int): AdaptiveDirectTlsPair {
            val raw = Socket(Proxy.NO_PROXY)
            var ssl: SSLSocket? = null
            try {
                if (embeddedDesyncEnabled && !raw.isBound) {
                    runCatching { raw.bind(null) }
                }
                protectSocket?.invoke(raw)
                raw.tcpNoDelay = true
                raw.soTimeout = budgetMs
                if (embeddedDesyncEnabled) {
                    ShroudlyNative.applyDesyncMssBeforeConnect(raw, desyncPreset, desyncDsl)
                }
                raw.connect(targetAddr, budgetMs)
                val base: Socket = when (flavor) {
                    TlsHandshakeFlavor.UNSPLIT -> raw
                    TlsHandshakeFlavor.OOB_SLICE -> ClientHelloOobSocket(raw)
                    TlsHandshakeFlavor.RECORD_SPLIT -> ClientHelloSplitSocket(raw, sniHost, desyncPreset, desyncDsl)
                }
                val created = sslFactory.createSocket(base, sniHost, port, false) as SSLSocket
                ssl = created
                created.soTimeout = budgetMs
                VlessTlsSupport.prepareSocket(created, sniHost, sniHost, verifyPeer = true)
                created.startHandshake()
                VlessTlsSupport.verifyPeerOrThrow(created, sniHost)
                return AdaptiveDirectTlsPair(raw, created)
            } catch (t: Throwable) {
                runCatching { raw.close() }
                runCatching { ssl?.close() }
                throw t
            }
        }

        var lastErr: Throwable? = null
        for ((idx, flavor) in ladder.withIndex()) {
            val stepBudget = if (idx == 0) timeoutMs else maxOf((deadlineMs - System.currentTimeMillis()).toInt(), (timeoutMs / 2).coerceAtLeast(900))
            try {
                return attemptOnce(flavor, stepBudget).also {
                    if (!embeddedDesyncEnabled) recordAdaptiveTlsFlavorOutcome(scope, flavor, succeeded = true)
                }
            } catch (err: Throwable) {
                lastErr = err
                if (!embeddedDesyncEnabled) recordAdaptiveTlsFlavorOutcome(scope, flavor, succeeded = false)
                if (idx >= ladder.lastIndex || !isRetriableTlsDpiInterference(err)) throw err
            }
        }
        throw (lastErr ?: IOException("Adaptive direct TLS failed"))
    }
}
