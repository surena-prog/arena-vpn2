package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import com.arena.vpn.shroudly.ShroudlySocksAuth
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Wave 7 slice 13 — relay helpers from VlessWsEngineSession (≈4611 LOC).
 * Contains handleClientSocket / handleSocks5Client / handleHttpProxyClient
 * + relayTcpDirect / relayTcpToVless + consumeResponseHeaderWithDeadline.
 * Session delegates via explicit RelayDeps.
 */
internal object VlessRelayEngine {

    internal const val IO_CHUNK_BYTES = 16_384
    private const val FIRST_RESPONSE_HEADER_TIMEOUT_NS = 15_000_000_000L

    data class RelayDeps(
        val config: VlessWsConfig,
        val shroudlyFrontPort: Int,
        val connectTimeoutMs: Int,
        val socketPollTimeoutMs: Int,
        val streamMaxIdleMs: Long,
        val wsObfsPaddingEnabled: () -> Boolean,
        val isRunning: () -> Boolean,
        val isLive: () -> Boolean,
        val outboundSockets: MutableCollection<Socket>,
        val bytesUp: AtomicLong,
        val bytesDown: AtomicLong,
        val activeStreams: AtomicInteger,
        val totalStreams: AtomicLong,
        val domesticBypassCount: AtomicLong,
        val adBlockedCount: AtomicLong,
        val adBlockMatcher: ((String) -> Boolean)?,
        val bypassDomesticIr: Boolean,
        val directDomains: Set<String>,
        val protectDirectSocket: ((Socket) -> Unit)?,
        val resolveCleanDomainIp: (String) -> String?,
        val connectWan: (Socket, InetSocketAddress, Int, Int, String) -> Unit,
        val streamSlots: VlessStreamSlots,
        val candidateSignature: (VlessDialCandidate) -> String,
        val resolvePrimary: () -> VlessDialCandidate,
        val recordPrimaryFailure: (VlessDialCandidate) -> Unit,
        val notePrimarySuccess: () -> Unit,
        val noteEarlyIdle: (Long) -> Unit,
        val notePostPayload: () -> Unit,
        val wanFamilyOf: (InetAddress?) -> Boolean?,
        val onStreamOutcome: () -> ((Boolean, Boolean, Boolean?) -> Unit)?,
        val acquireOrOpen: (Int, ByteArray?) -> Acquisition,
        val openWs: (ByteArray?, VlessDialCandidate?, Int) -> VlessWebSocketConnection,
        val consecutiveFailures: AtomicInteger,
        val earlyDataFrozen: AtomicBoolean,
        val handleUdpAssociate: ((Socket, InputStream, OutputStream, ThreadPoolExecutor) -> Unit)? = null,
        val udpAssocPermits: java.util.concurrent.Semaphore? = null
    )

    data class Acquisition(
        val ws: VlessWebSocketConnection,
        val fromWarmPool: Boolean,
        val earlyDataSent: Boolean,
        val candidate: VlessDialCandidate,
        val warmAgeMs: Long = 0L
    )

    fun handleClientSocket(
        client: Socket,
        auth: ShroudlySocksAuth?,
        downPool: ThreadPoolExecutor,
        deps: RelayDeps
    ) {
        client.tcpNoDelay = true
        client.soTimeout = 12_000
        val clientIn = BufferedInputStream(client.getInputStream(), IO_CHUNK_BYTES)
        val clientOut = client.getOutputStream()
        clientIn.mark(4)
        val firstByte = clientIn.read()
        if (firstByte < 0) return
        if (firstByte == 0x05) {
            handleSocks5Client(client, clientIn, clientOut, auth, downPool, deps)
        } else if (auth == null) {
            clientIn.reset()
            handleHttpProxyClient(client, clientIn, clientOut, downPool, deps)
        }
    }

    private fun handleSocks5Client(
        client: Socket,
        clientIn: BufferedInputStream,
        clientOut: OutputStream,
        auth: ShroudlySocksAuth?,
        downPool: ThreadPoolExecutor,
        deps: RelayDeps
    ) {
        val nMethods = clientIn.read()
        if (nMethods <= 0) return
        val methods = ByteArray(nMethods)
        VlessSocksCodec.readExact(clientIn, methods, 0, nMethods)

        if (auth != null) {
            if (!methods.any { (it.toInt() and 0xff) == 0x02 }) {
                clientOut.write(byteArrayOf(0x05, 0xFF.toByte()))
                clientOut.flush()
                return
            }
            clientOut.write(byteArrayOf(0x05, 0x02))
            clientOut.flush()
            val authVer = clientIn.read()
            if (authVer != 0x01) return
            val uLen = clientIn.read()
            if (uLen < 0) return
            val uBytes = ByteArray(uLen)
            VlessSocksCodec.readExact(clientIn, uBytes, 0, uLen)
            val pLen = clientIn.read()
            if (pLen < 0) return
            val pBytes = ByteArray(pLen)
            VlessSocksCodec.readExact(clientIn, pBytes, 0, pLen)
            val ok = String(uBytes, Charsets.US_ASCII) == auth.user &&
                String(pBytes, Charsets.US_ASCII) == auth.pass
            clientOut.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
            clientOut.flush()
            if (!ok) return
        } else {
            clientOut.write(byteArrayOf(0x05, 0x00))
            clientOut.flush()
        }

        val ver = clientIn.read()
        val cmd = clientIn.read()
        val rsv = clientIn.read()
        val atyp = clientIn.read()
        if (ver != 0x05 || rsv < 0 || atyp < 0) return
        val targetHost = VlessSocksCodec.readSocksAddress(clientIn, atyp) ?: run {
            VlessSocksCodec.sendSocksReply(clientOut, 0x08)
            return
        }
        val hiPort = clientIn.read()
        val loPort = clientIn.read()
        if (hiPort < 0 || loPort < 0) return
        val targetPort = ((hiPort and 0xff) shl 8) or (loPort and 0xff)

        when (cmd) {
            0x01 -> {
                if (!VlessWire.isIpLiteral(targetHost) && isBlockedHost(targetHost, deps)) {
                    VlessSocksCodec.sendSocksReply(clientOut, 0x02)
                    return
                }
                VlessSocksCodec.sendSocksReply(clientOut, 0x00)
                relayTcpToVless(client, clientIn, clientOut, targetHost, targetPort, null, downPool, deps)
            }
            0x03 -> {
                val permits = deps.udpAssocPermits
                val handler = deps.handleUdpAssociate
                if (permits == null || handler == null || !permits.tryAcquire()) {
                    VlessSocksCodec.sendSocksReply(clientOut, 0x01)
                    return
                }
                try {
                    handler.invoke(client, clientIn, clientOut, downPool)
                } finally {
                    permits.release()
                }
                return
            }
            else -> {
                VlessSocksCodec.sendSocksReply(clientOut, 0x07)
            }
        }
    }

    private fun handleHttpProxyClient(
        client: Socket,
        clientIn: BufferedInputStream,
        clientOut: OutputStream,
        downPool: ThreadPoolExecutor,
        deps: RelayDeps
    ) {
        val requestLine = VlessSocksCodec.readAsciiLine(clientIn) ?: return
        val parts = requestLine.trim().split(' ')
        if (parts.size < 2) return
        val method = parts[0].uppercase()
        val rawTarget = parts[1]
        val headers = ArrayList<String>()
        var hostHeader = ""
        while (true) {
            val line = VlessSocksCodec.readAsciiLine(clientIn) ?: break
            if (line.isEmpty()) break
            headers += line
            if (line.startsWith("Host:", ignoreCase = true)) {
                hostHeader = line.substring(5).trim()
            }
        }
        if (method == "CONNECT") {
            val parsed = VlessWsConfig.parseCleanEndpointOverride(rawTarget, 443) ?: return
            val h = parsed.first
            val p = parsed.second
            if (!VlessWire.isIpLiteral(h) && isBlockedHost(h, deps)) {
                clientOut.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                clientOut.flush()
                return
            }
            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
            clientOut.flush()
            relayTcpToVless(client, clientIn, clientOut, h, p, null, downPool, deps)
        } else {
            val parsed = VlessSocksCodec.parsePlainHttpTarget(rawTarget, hostHeader) ?: return
            val (targetHost, targetPort, relativePath) = parsed
            if (!VlessWire.isIpLiteral(targetHost) && isBlockedHost(targetHost, deps)) {
                clientOut.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                clientOut.flush()
                return
            }
            val rebuiltReq = buildString {
                append(method).append(' ').append(relativePath).append(" HTTP/1.1\r\n")
                for (hdr in headers) {
                    if (!hdr.startsWith("Proxy-", ignoreCase = true)) {
                        append(hdr).append("\r\n")
                    }
                }
                append("\r\n")
            }.toByteArray(Charsets.ISO_8859_1)
            relayTcpToVless(client, clientIn, clientOut, targetHost, targetPort, rebuiltReq, downPool, deps)
        }
    }

    private fun isBlockedHost(host: String, deps: RelayDeps): Boolean {
        if (host.isEmpty()) return false
        val blocked = runCatching { deps.adBlockMatcher?.invoke(host) == true }.getOrDefault(false)
        if (blocked) deps.adBlockedCount.incrementAndGet()
        return blocked
    }

    private fun isDirectBypassHost(host: String, deps: RelayDeps): Boolean =
        ShroudlyAdBlocker.shouldBypassDirectDomain(host, deps.bypassDomesticIr, deps.directDomains)

    private fun extractHttpHostFromBytes(buf: ByteArray): String? {
        if (buf.size < 12) return null
        val head = String(buf, 0, minOf(buf.size, 1_024), Charsets.ISO_8859_1)
        for (line in head.split("\r\n")) {
            if (line.startsWith("Host:", ignoreCase = true)) {
                val raw = line.substring(5).trim()
                val parsed = VlessWsConfig.parseCleanEndpointOverride(raw, 80)?.first ?: raw
                return parsed.takeIf { it.isNotBlank() }
            }
        }
        return null
    }

    fun relayTcpDirect(
        client: Socket,
        clientIn: BufferedInputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        initialAppBytes: ByteArray,
        downPool: ThreadPoolExecutor,
        pollTimeoutMs: Int,
        maxIdleNs: Long,
        deps: RelayDeps
    ) {
        val dialHost = if (VlessWire.isIpLiteral(targetHost)) {
            targetHost.removePrefix("[").removeSuffix("]")
        } else {
            deps.resolveCleanDomainIp(targetHost)
                ?: runCatching { InetAddress.getByName(targetHost).hostAddress }.getOrNull()
                ?: targetHost
        }
        val directSock = Socket(Proxy.NO_PROXY)
        deps.outboundSockets.add(directSock)
        deps.activeStreams.incrementAndGet()
        deps.totalStreams.incrementAndGet()
        val downDone = CountDownLatch(1)
        val downActive = AtomicBoolean(true)
        val lastPayloadActivityNs = AtomicLong(System.nanoTime())
        val slotId = deps.streamSlots.register(lastPayloadActivityNs) {
            runCatching { directSock.close() }
            runCatching { client.close() }
        }
        try {
            deps.protectDirectSocket?.invoke(directSock)
            directSock.tcpNoDelay = true
            directSock.soTimeout = pollTimeoutMs
            deps.connectWan(directSock, InetSocketAddress(dialHost, targetPort), deps.connectTimeoutMs, -1, "")
            val directOut = directSock.getOutputStream()
            val directIn = directSock.getInputStream()
            if (initialAppBytes.isNotEmpty()) {
                directOut.write(initialAppBytes)
                directOut.flush()
                deps.bytesUp.addAndGet(initialAppBytes.size.toLong())
                lastPayloadActivityNs.set(System.nanoTime())
            }
            val scheduled = try {
                downPool.execute {
                    try {
                        val buf = ByteArray(IO_CHUNK_BYTES)
                        while (deps.isRunning()) {
                            val got = try {
                                directIn.read(buf)
                            } catch (_: SocketTimeoutException) {
                                if (System.nanoTime() - lastPayloadActivityNs.get() < maxIdleNs) continue
                                break
                            }
                            if (got < 0) break
                            if (got > 0) {
                                lastPayloadActivityNs.set(System.nanoTime())
                                clientOut.write(buf, 0, got)
                                clientOut.flush()
                                deps.bytesDown.addAndGet(got.toLong())
                            }
                        }
                    } catch (_: Throwable) {
                    } finally {
                        downActive.set(false)
                        runCatching { client.shutdownOutput() }
                        downDone.countDown()
                    }
                }
                true
            } catch (_: Throwable) {
                downActive.set(false)
                downDone.countDown()
                false
            }
            if (!scheduled) return
            val upBuf = ByteArray(IO_CHUNK_BYTES)
            var bothDirectionsIdleTimedOut = false
            while (deps.isRunning() && downActive.get()) {
                val n = try {
                    clientIn.read(upBuf)
                } catch (_: SocketTimeoutException) {
                    if (!downActive.get()) break
                    if (System.nanoTime() - lastPayloadActivityNs.get() >= maxIdleNs) {
                        bothDirectionsIdleTimedOut = true
                        break
                    }
                    continue
                }
                if (n < 0) break
                if (n > 0) {
                    lastPayloadActivityNs.set(System.nanoTime())
                    directOut.write(upBuf, 0, n)
                    directOut.flush()
                    deps.bytesUp.addAndGet(n.toLong())
                }
            }
            runCatching { directSock.shutdownOutput() }
            if (!bothDirectionsIdleTimedOut) {
                while (deps.isRunning() && !downDone.await(pollTimeoutMs.toLong(), TimeUnit.MILLISECONDS)) {
                    if (System.nanoTime() - lastPayloadActivityNs.get() >= maxIdleNs) break
                }
            } else {
                downDone.await(1_500L, TimeUnit.MILLISECONDS)
            }
        } finally {
            deps.activeStreams.decrementAndGet()
            deps.streamSlots.unregister(slotId)
            deps.outboundSockets.remove(directSock)
            runCatching { directSock.close() }
            runCatching { client.close() }
        }
    }

    fun relayTcpToVless(
        client: Socket,
        clientIn: BufferedInputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        preReadBytes: ByteArray?,
        downPool: ThreadPoolExecutor,
        deps: RelayDeps
    ) {
        var initialAppBytes: ByteArray = preReadBytes ?: ByteArray(0)
        if (initialAppBytes.isEmpty()) {
            val tmp = ByteArray(1_536)
            client.soTimeout = 25
            val n = try {
                clientIn.read(tmp, 0, tmp.size)
            } catch (_: SocketTimeoutException) {
                0
            }
            if (n < 0) return
            if (n > 0) initialAppBytes = tmp.copyOf(n)
        }
        val pollTimeoutMs = deps.socketPollTimeoutMs.coerceAtLeast(50)
        val maxIdleNs = TimeUnit.MILLISECONDS.toNanos(deps.streamMaxIdleMs.coerceAtLeast(pollTimeoutMs.toLong() * 2L))
        val pingIntervalNs = TimeUnit.MILLISECONDS.toNanos(pollTimeoutMs.toLong())
        client.soTimeout = pollTimeoutMs

        val effectiveHost = if (VlessWire.isIpLiteral(targetHost)) {
            VlessWsEngineSession.extractTlsSni(initialAppBytes)
                ?: extractHttpHostFromBytes(initialAppBytes)
                ?: targetHost
        } else {
            targetHost
        }
        if (!VlessWire.isIpLiteral(effectiveHost)) {
            if (isBlockedHost(effectiveHost, deps)) return
            if (isDirectBypassHost(effectiveHost, deps)) {
                deps.domesticBypassCount.incrementAndGet()
                relayTcpDirect(client, clientIn, clientOut, targetHost, targetPort, initialAppBytes, downPool, pollTimeoutMs, maxIdleNs, deps)
                return
            }
        }

        val vlessHeader = VlessWire.encodeRequestHeader(
            uuidBytes = deps.config.uuidBytes,
            command = VlessWire.CMD_TCP,
            targetHost = targetHost,
            targetPort = targetPort,
            wireVersion = deps.config.wireVersion
        )
        val combinedFirst = ByteArray(vlessHeader.size + initialAppBytes.size)
        System.arraycopy(vlessHeader, 0, combinedFirst, 0, vlessHeader.size)
        if (initialAppBytes.isNotEmpty()) {
            System.arraycopy(initialAppBytes, 0, combinedFirst, vlessHeader.size, initialAppBytes.size)
        }
        val acquired = deps.acquireOrOpen(deps.connectTimeoutMs, combinedFirst)
        var ws = acquired.ws
        var usedWarmSocket = acquired.fromWarmPool
        var streamCandidate = acquired.candidate
        val wsRef = AtomicReference(ws)
        val followUpAppBytesSent = AtomicBoolean(false)

        deps.activeStreams.incrementAndGet()
        deps.totalStreams.incrementAndGet()
        val downDone = CountDownLatch(1)
        val downActive = AtomicBoolean(true)
        val lastPayloadActivityNs = AtomicLong(System.nanoTime())
        val lastWsSendNs = AtomicLong(System.nanoTime())
        val bodyBytesSeen = AtomicBoolean(false)
        val outcomeReported = AtomicBoolean(false)
        var downTaskScheduled = false
        val slotId = deps.streamSlots.register(lastPayloadActivityNs) {
            runCatching { wsRef.get()?.close() }
            runCatching { client.close() }
        }

        try {
            if (usedWarmSocket) {
                val warmCopy = combinedFirst.copyOf()
                try {
                    ws.sendInitialVlessTcpBurst(warmCopy, vlessHeader.size)
                } catch (_: IOException) {
                    deps.noteEarlyIdle(acquired.warmAgeMs.coerceAtLeast(1L))
                    runCatching { ws.close() }
                    ws = deps.openWs(null, null, deps.connectTimeoutMs)
                    usedWarmSocket = false
                    streamCandidate = deps.resolvePrimary()
                    wsRef.set(ws)
                    ws.sendInitialVlessTcpBurst(combinedFirst.copyOf(), vlessHeader.size)
                }
            } else if (!acquired.earlyDataSent) {
                ws.sendInitialVlessTcpBurst(combinedFirst.copyOf(), vlessHeader.size)
            }
            lastWsSendNs.set(System.nanoTime())
            if (initialAppBytes.isNotEmpty()) {
                deps.bytesUp.addAndGet(initialAppBytes.size.toLong())
            }

            val downTask = Runnable {
                var gotVlessResponseHeader = false
                try {
                    val pollMs = deps.socketPollTimeoutMs.coerceAtLeast(50)
                    val coldHdrBudgetMs = when {
                        acquired.earlyDataSent -> minOf(pollMs, 6_000)
                        deps.shroudlyFrontPort <= 0 && initialAppBytes.isNotEmpty() -> minOf(pollMs, 6_500)
                        initialAppBytes.isNotEmpty() -> minOf(pollMs, 10_000)
                        else -> minOf(pollMs, 15_000)
                    }
                    var activeWs = wsRef.get()
                    var gotHeader = if (usedWarmSocket && initialAppBytes.isNotEmpty()) {
                        val warmReadMs = minOf(pollMs, 3_500)
                        activeWs.setReadTimeoutMs(warmReadMs)
                        val warmDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(warmReadMs.toLong())
                        runCatching { consumeResponseHeaderWithDeadline(activeWs.payloadInputStream, warmDeadlineNs, deps) }.getOrDefault(false)
                    } else {
                        activeWs.setReadTimeoutMs(coldHdrBudgetMs)
                        val hdrDeadlineNs = if (initialAppBytes.isNotEmpty()) {
                            System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(coldHdrBudgetMs.toLong())
                        } else {
                            System.nanoTime() + minOf(maxIdleNs, FIRST_RESPONSE_HEADER_TIMEOUT_NS)
                        }
                        consumeResponseHeaderWithDeadline(activeWs.payloadInputStream, hdrDeadlineNs, deps)
                    }
                    if (!gotHeader && usedWarmSocket && !followUpAppBytesSent.get() && initialAppBytes.isNotEmpty() && deps.isRunning()) {
                        deps.noteEarlyIdle(acquired.warmAgeMs.coerceAtLeast(1L))
                        runCatching { activeWs.close() }
                        val replayedWs = deps.openWs(null, null, deps.connectTimeoutMs)
                        usedWarmSocket = false
                        streamCandidate = deps.resolvePrimary()
                        if (!followUpAppBytesSent.get() && deps.isRunning()) {
                            replayedWs.sendInitialVlessTcpBurst(combinedFirst.copyOf(), vlessHeader.size)
                            lastWsSendNs.set(System.nanoTime())
                            activeWs = replayedWs
                            wsRef.set(replayedWs)
                            replayedWs.setReadTimeoutMs(coldHdrBudgetMs)
                            val replayDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(coldHdrBudgetMs.toLong())
                            gotHeader = consumeResponseHeaderWithDeadline(replayedWs.payloadInputStream, replayDeadlineNs, deps)
                        } else {
                            runCatching { replayedWs.close() }
                        }
                    }
                    if (gotHeader) {
                        gotVlessResponseHeader = true
                        if (deps.candidateSignature(streamCandidate) == deps.candidateSignature(deps.resolvePrimary())) {
                            deps.consecutiveFailures.set(0)
                            deps.notePrimarySuccess()
                        }
                        val wsIn = activeWs.payloadInputStream
                        activeWs.setReadTimeoutMs(pollMs)
                        lastPayloadActivityNs.set(System.nanoTime())
                        val buf = ByteArray(IO_CHUNK_BYTES)
                        while (deps.isRunning()) {
                            val got = try {
                                wsIn.read(buf)
                            } catch (_: SocketTimeoutException) {
                                if (System.nanoTime() - lastPayloadActivityNs.get() < maxIdleNs) continue
                                break
                            }
                            if (got < 0) break
                            if (got > 0) {
                                lastPayloadActivityNs.set(System.nanoTime())
                                clientOut.write(buf, 0, got)
                                clientOut.flush()
                                deps.bytesDown.addAndGet(got.toLong())
                                bodyBytesSeen.set(true)
                            }
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    val movedBytes = bodyBytesSeen.get()
                    val reportable = initialAppBytes.isNotEmpty() && (gotVlessResponseHeader || movedBytes)
                    if (reportable && deps.isRunning() && outcomeReported.compareAndSet(false, true)) {
                        val family = deps.wanFamilyOf(wsRef.get()?.remoteAddress)
                        runCatching { deps.onStreamOutcome()?.invoke(gotVlessResponseHeader, movedBytes, family) }
                    }
                    if (!gotVlessResponseHeader && deps.isRunning() && initialAppBytes.isNotEmpty()) {
                        if (acquired.earlyDataSent && deps.earlyDataFrozen.compareAndSet(false, true)) {
                            ShroudlyLogBuffer.append("WARN", "[VLESS-WS] 0-RTT upgrade header stalled post-101 — switching cold streams to sliced WS burst framing")
                        }
                        if (movedBytes) {
                            deps.notePostPayload()
                        } else {
                            deps.recordPrimaryFailure(streamCandidate)
                        }
                    }
                    downActive.set(false)
                    if (!gotVlessResponseHeader) {
                        runCatching { client.close() }
                    } else {
                        runCatching { client.soTimeout = 1_500 }
                        runCatching { client.shutdownOutput() }
                    }
                    runCatching { wsRef.get()?.close() }
                    downDone.countDown()
                }
            }

            val scheduled = try {
                downPool.execute(downTask)
                true
            } catch (_: Throwable) {
                downActive.set(false)
                downDone.countDown()
                false
            }
            downTaskScheduled = scheduled
            if (!scheduled) return
            val upBuf = ByteArray(IO_CHUNK_BYTES)
            var bothDirectionsIdleTimedOut = false
            while (deps.isRunning() && downActive.get()) {
                val n = try {
                    clientIn.read(upBuf)
                } catch (_: SocketTimeoutException) {
                    val nowNs = System.nanoTime()
                    if (!downActive.get()) break
                    if (nowNs - lastPayloadActivityNs.get() >= maxIdleNs) {
                        bothDirectionsIdleTimedOut = true
                        break
                    }
                    if (nowNs - lastWsSendNs.get() >= pingIntervalNs) {
                        if (wsRef.get()?.sendPingQuietly() == true) {
                            lastWsSendNs.set(nowNs)
                        }
                    }
                    continue
                }
                if (n < 0) break
                if (n > 0) {
                    followUpAppBytesSent.set(true)
                    val nowNs = System.nanoTime()
                    lastPayloadActivityNs.set(nowNs)
                    lastWsSendNs.set(nowNs)
                    wsRef.get()?.sendBinaryFrameInPlace(upBuf, 0, n)
                    deps.bytesUp.addAndGet(n.toLong())
                }
            }
            if (!bothDirectionsIdleTimedOut) {
                while (deps.isRunning() && !downDone.await(pollTimeoutMs.toLong(), TimeUnit.MILLISECONDS)) {
                    val nowNs = System.nanoTime()
                    if (nowNs - lastPayloadActivityNs.get() >= maxIdleNs) break
                    if (nowNs - lastWsSendNs.get() >= pingIntervalNs) {
                        if (wsRef.get()?.sendPingQuietly() == true) {
                            lastWsSendNs.set(nowNs)
                        }
                    }
                }
            } else {
                downDone.await(1_500L, TimeUnit.MILLISECONDS)
            }
        } finally {
            if (!downTaskScheduled && deps.isRunning() && initialAppBytes.isNotEmpty() && outcomeReported.compareAndSet(false, true)) {
                val family = deps.wanFamilyOf(wsRef.get()?.remoteAddress)
                runCatching { deps.onStreamOutcome()?.invoke(false, false, family) }
            }
            deps.activeStreams.decrementAndGet()
            deps.streamSlots.unregister(slotId)
            runCatching { wsRef.get()?.close() }
            runCatching { client.close() }
        }
    }

    internal fun consumeResponseHeaderWithDeadline(wsIn: InputStream, deadlineNs: Long, deps: RelayDeps): Boolean {
        while (deps.isRunning()) {
            try {
                return VlessWire.consumeResponseHeader(wsIn, deps.config.wireVersion)
            } catch (_: SocketTimeoutException) {
                if (System.nanoTime() < deadlineNs) continue
                return false
            }
        }
        return false
    }
}
