package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlySocks5Client
import java.io.BufferedInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Wave 7 slice 11 — warm-dial helpers from VlessWsEngineSession (~4921 LOC).
 * Contains dialWarmFullWsEntry + dialWarmTransportEntry (the large TLS ladder
 * + direct/SOCKS branching). Session delegates via explicit deps.
 */
internal object VlessWarmDialer {

    data class WarmDialDeps(
        val dialSingleWs: (VlessDialCandidate, ByteArray?, Int, AtomicReference<Socket?>?, AtomicReference<Socket?>?) -> VlessWebSocketConnection,
        val connectTimeoutMs: Int,
        val probeEpoch: () -> Long,
        val isLive: () -> Boolean,
        val shroudlyPort: Int,
        val upstreamAuth: Any?,
        val resolveDirectAddr: (String, Int) -> InetSocketAddress,
        val bindForDesync: (Socket) -> Unit,
        val protectSocket: ((Socket) -> Unit)?,
        val connectWan: (Socket, InetSocketAddress, Int, Int, String) -> Unit,
        val wrapWithEch: (Socket, String, Int, String, Int, TlsHandshakeFlavor, () -> Socket) -> Pair<Socket, Socket>,
        val buildLadder: (String, TlsRecordSplitMode, Long, Boolean) -> List<TlsHandshakeFlavor>,
        val hasCachedFlavor: (String) -> Boolean,
        val recordFlavor: (String, TlsHandshakeFlavor, Boolean) -> Unit,
        val isRetriable: (Throwable) -> Boolean,
        val outboundSockets: MutableCollection<Socket>,
        val config: VlessWsConfig
    )

    fun dialFullWs(cand: VlessDialCandidate, sig: String, deps: WarmDialDeps): VlessWsEngineSession.WarmWsEntry {
        val rawHolder = AtomicReference<Socket?>(null)
        val transHolder = AtomicReference<Socket?>(null)
        val ws = deps.dialSingleWs(cand, null, deps.connectTimeoutMs, rawHolder, transHolder)
        val raw = rawHolder.get() ?: throw IOException("Missing raw socket")
        val trans = transHolder.get() ?: raw
        return VlessWsEngineSession.WarmWsEntry(ws, raw, trans, sig, System.currentTimeMillis())
    }

    fun dialTransport(cand: VlessDialCandidate, sig: String, deps: WarmDialDeps): VlessWsEngineSession.WarmTransportEntry {
        val dialEpoch = deps.probeEpoch()
        val deadlineMs = System.currentTimeMillis() + deps.connectTimeoutMs.coerceAtLeast(500)
        var activeRaw = Socket(Proxy.NO_PROXY)
        deps.outboundSockets.add(activeRaw)
        var transportSocket: Socket = activeRaw
        try {
            if (deps.probeEpoch() != dialEpoch || !deps.isLive()) throw SocketException("Outbound dial aborted")
            var resolvedDirectAddr: InetSocketAddress? = null
            activeRaw.tcpNoDelay = true
            activeRaw.soTimeout = deps.connectTimeoutMs
            if (deps.shroudlyPort > 0) {
                activeRaw.connect(InetSocketAddress("127.0.0.1", deps.shroudlyPort), deps.connectTimeoutMs)
                @Suppress("UNCHECKED_CAST")
                ShroudlySocks5Client.connect(activeRaw, cand.dialHost, cand.dialPort, deps.upstreamAuth as com.arena.vpn.shroudly.ShroudlySocksAuth?)
            } else {
                val targetAddr = deps.resolveDirectAddr(cand.dialHost, cand.dialPort)
                resolvedDirectAddr = targetAddr
                deps.bindForDesync(activeRaw)
                deps.protectSocket?.invoke(activeRaw)
                deps.connectWan(activeRaw, targetAddr, deps.connectTimeoutMs, deps.config.desyncPreset, deps.config.desyncDsl)
            }
            if (deps.config.useTls) {
                if (deps.shroudlyPort > 0) {
                    val (updatedRaw, tlsSock) = deps.wrapWithEch(activeRaw, cand.dialHost, cand.dialPort, cand.tlsSni, deps.connectTimeoutMs, TlsHandshakeFlavor.UNSPLIT) {
                        val remMs = maxOf((deadlineMs - System.currentTimeMillis()).toInt(), (deps.connectTimeoutMs / 2).coerceAtLeast(900))
                        deps.outboundSockets.remove(activeRaw)
                        runCatching { activeRaw.close() }
                        if (deps.probeEpoch() != dialEpoch || !deps.isLive()) throw SocketException("Outbound dial aborted")
                        val fresh = Socket(Proxy.NO_PROXY).also { deps.outboundSockets.add(it); it.tcpNoDelay = true; it.soTimeout = remMs; it.connect(InetSocketAddress("127.0.0.1", deps.shroudlyPort), remMs); ShroudlySocks5Client.connect(it, cand.dialHost, cand.dialPort, deps.upstreamAuth as com.arena.vpn.shroudly.ShroudlySocksAuth?) }
                        activeRaw = fresh; transportSocket = fresh; fresh
                    }
                    activeRaw = updatedRaw; transportSocket = tlsSock
                } else {
                    val splitScope = VlessTlsSupport.authorityHost(cand.tlsSni).ifBlank { cand.dialHost }.lowercase()
                    val ladder = deps.buildLadder(splitScope, deps.config.tlsRecordSplitMode, System.currentTimeMillis(), deps.config.usesEmbeddedDesync && deps.shroudlyPort <= 0)
                    var lastErr: Throwable? = null
                    var connectedTls: Socket? = null
                    for ((idx, flavor) in ladder.withIndex()) {
                        if (idx > 0) {
                            val remMs = maxOf((deadlineMs - System.currentTimeMillis()).toInt(), (deps.connectTimeoutMs / 2).coerceAtLeast(900))
                            deps.outboundSockets.remove(activeRaw); runCatching { activeRaw.close() }
                            if (deps.probeEpoch() != dialEpoch || !deps.isLive()) throw (lastErr ?: SocketException("Outbound dial aborted"))
                            val retryRaw = Socket(Proxy.NO_PROXY).also { deps.outboundSockets.add(it) }
                            activeRaw = retryRaw; transportSocket = retryRaw
                            val targetAddr = resolvedDirectAddr ?: deps.resolveDirectAddr(cand.dialHost, cand.dialPort)
                            retryRaw.tcpNoDelay = true; retryRaw.soTimeout = remMs
                            deps.bindForDesync(retryRaw); deps.protectSocket?.invoke(retryRaw)
                            deps.connectWan(retryRaw, targetAddr, remMs, deps.config.desyncPreset, deps.config.desyncDsl)
                        }
                        val stepBudgetMs = if (idx == 0) {
                            if (ladder.size > 1 && flavor == TlsHandshakeFlavor.UNSPLIT && !deps.hasCachedFlavor(splitScope)) minOf(deps.connectTimeoutMs, 1_500) else deps.connectTimeoutMs
                        } else maxOf((deadlineMs - System.currentTimeMillis()).toInt(), (deps.connectTimeoutMs / 2).coerceAtLeast(900))
                        try {
                            val (updatedRaw, tlsSock) = deps.wrapWithEch(activeRaw, cand.dialHost, cand.dialPort, cand.tlsSni, stepBudgetMs, flavor) {
                                val remMs = maxOf((deadlineMs - System.currentTimeMillis()).toInt(), (deps.connectTimeoutMs / 2).coerceAtLeast(900))
                                deps.outboundSockets.remove(activeRaw); runCatching { activeRaw.close() }
                                if (deps.probeEpoch() != dialEpoch || !deps.isLive()) throw SocketException("Outbound dial aborted")
                                val fresh = Socket(Proxy.NO_PROXY).also { deps.outboundSockets.add(it) }
                                activeRaw = fresh; transportSocket = fresh
                                val tAddr = resolvedDirectAddr ?: deps.resolveDirectAddr(cand.dialHost, cand.dialPort)
                                fresh.tcpNoDelay = true; fresh.soTimeout = remMs
                                deps.bindForDesync(fresh); deps.protectSocket?.invoke(fresh)
                                deps.connectWan(fresh, tAddr, remMs, deps.config.desyncPreset, deps.config.desyncDsl); fresh
                            }
                            activeRaw = updatedRaw; connectedTls = tlsSock
                            deps.recordFlavor(splitScope, flavor, true); break
                        } catch (e: Throwable) {
                            lastErr = e; deps.recordFlavor(splitScope, flavor, false)
                            val aborted = deps.probeEpoch() != dialEpoch || !deps.isLive() || activeRaw.isClosed || Thread.currentThread().isInterrupted
                            if (aborted || idx >= ladder.lastIndex || !deps.isRetriable(e)) throw e
                        }
                    }
                    transportSocket = connectedTls ?: throw (lastErr ?: IOException("TLS handshake failed"))
                }
            }
            val finalRaw = activeRaw; val finalTransport = transportSocket
            val closedOnce = AtomicBoolean(false)
            val closeFn = {
                if (closedOnce.compareAndSet(false, true)) {
                    deps.outboundSockets.remove(finalRaw); runCatching { finalRaw.close() }
                    if (finalTransport !== finalRaw) runCatching { finalTransport.close() }
                }
            }
            val bufferedIn = BufferedInputStream(finalTransport.getInputStream(), 16_384)
            return VlessWsEngineSession.WarmTransportEntry(finalRaw, finalTransport, bufferedIn, sig, System.currentTimeMillis(), closeFn)
        } catch (t: Throwable) {
            deps.outboundSockets.remove(activeRaw); runCatching { activeRaw.close() }
            if (transportSocket !== activeRaw) runCatching { transportSocket.close() }
            throw t
        }
    }
}
