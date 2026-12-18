package com.arena.vpn.vless

import android.os.Build
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.util.Socks5Client
import com.arena.vpn.util.Socks5Auth
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Featherlight, memory-bounded, zero-Xray VLESS v0 + RFC 6455 WebSocket local proxy engine.
 *
 * Designed for sustained Android `:vpn` traffic without thread/FD exhaustion or Conscrypt TLS
 * close deadlocks. Supports chaining outbound over any local SOCKS5 hop (`Shroudly C11` or
 * `Shroudly C11 -> Aether Core`).
 */
internal enum class TlsHandshakeFlavor {
    UNSPLIT,
    OOB_SLICE,
    RECORD_SPLIT
}

enum class VlessWarmPoolMode {
    FULL_WS_0RTT,
    PRE_TLS_WARM
}

data class VlessDialCandidate(
    val dialHost: String,
    val dialPort: Int,
    val tlsSni: String,
    val label: String
)

/** Non-sensitive UDP-v2 counters formatted for the in-app support report. */
internal data class VlessUdpHealthSnapshot(
    val activeStreams: Int,
    val opened: Long,
    val reused: Long,
    val responses: Long,
    val failures: Long,
    val idleExpiries: Long,
    val capacityDrops: Long,
    val networkResets: Long,
    val quicPolicy: String
) {
    fun format(): String =
        "[VLESS-UDP] event=v2-health activeStreams=$activeStreams opened=$opened " +
            "reused=$reused responses=$responses failures=$failures idleExpiries=$idleExpiries " +
            "capacityDrops=$capacityDrops networkResets=$networkResets quicPolicy=$quicPolicy"
}

class VlessWsEngineSession(
    val config: VlessWsConfig,
    private val shroudlyFrontPort: Int = 0,
    private val upstreamLabel: String = "Shroudly C11",
    private val upstreamSocksAuth: Socks5Auth? = null,
    @Volatile private var cleanEndpointOverride: String = "",
    private val dropQuicOnWs: Boolean = true,
    private val connectTimeoutMs: Int = 9_000,
    private val customSslSocketFactory: SSLSocketFactory? = null,
    private val protectSocket: ((Socket) -> Unit)? = null,
    private val protectDatagramSocket: ((DatagramSocket) -> Unit)? = null,
    private val socketPollTimeoutMs: Int = DEFAULT_SOCKET_POLL_TIMEOUT_MS,
    private val streamMaxIdleMs: Long = DEFAULT_STREAM_MAX_IDLE_MS,
    private val bypassDomesticIr: Boolean = false,
    private val directDomains: Set<String> = emptySet(),
    private val adBlockMatcher: ((String) -> Boolean)? = null,
    private val protectDirectSocket: ((Socket) -> Unit)? = protectSocket,
    private val protectDirectDatagramSocket: ((DatagramSocket) -> Unit)? = protectDatagramSocket,
    @Volatile var warmPoolEnabled: Boolean = false,
    @Volatile var wsObfsPaddingEnabled: Boolean = false,
    @Volatile var staggeredRaceEnabled: Boolean = false,
    @Volatile var persistentUdpEnabled: Boolean = false,
    @Volatile var wifiModemGuardActive: Boolean = false,
    /**
     * `BUG-2026-232`: this session exists only to *probe* endpoints (the Clean IP scanner, a
     * single cached-endpoint re-verify, subscription feed sync). Such a session is built and then
     * `measureCandidateForScanner()` is called straight away — it is never `start()`ed, because it
     * never binds a local SOCKS5 listener.
     *
     * Every outbound-path liveness check is written as `!running.get()`, and `running` is only set
     * by `start()`. For a probe session that flag therefore reads `false` for its whole life, so
     * the half-open dial gate aborted *every* WAN dial with `SocketException("Outbound dial
     * aborted")` before a single byte left the device — instantly, which is why a full Direct scan
     * of 68 candidates completed in ~1s with `Passed=0/68 • Best=none (0ms)`. Loopback targets
     * skipped the gate, which is exactly why the old `127.0.0.1`-only scanner test stayed green
     * while the field path was dead.
     *
     * A probe session is live from construction until `stop()`, so liveness means "this session
     * still wants traffic", not "a listener is bound". (`abortOutboundProbes()` cancels dials that
     * are already in flight via `probeAbortEpoch`; it does not end the session, exactly as for a
     * listener session.)
     */
    private val probeOnlySession: Boolean = false,
    // Compatibility alias for tests restored from 49f0e5d era (BUG-2026-167): older tests used
    // `outboundProbeOnly` name; keep both so restored tests compile without renaming.
    private val outboundProbeOnly: Boolean = false,
    @Volatile var preferIpv6: Boolean = true,
    @Volatile var allowIpv6Fallback: Boolean = preferIpv6,
    /**
     * Fix-13 (Log-13): reports what a finished stream actually did, so the caller can learn which
     * address family is real on this network.
     *
     * (sawHeader, payloadArrived, wasIpv6). A stream that got the response header and then
     * carried no body over IPv4 is the MCI "trap": the carrier completes the handshake and never
     * moves the payload, which no wire probe to `1.1.1.1` can observe. Called at most once per
     * stream, off the down-loop's critical path.
     *
     * BUG-2026-140: `wasIpv6` is nullable. The family comes from the connected socket; `null`
     * means a SOCKS front hid it and the learner must not guess -- reporting "IPv4" there would
     * charge every fronted stream to the exact family the learner is suspicious of.
     */
    var onStreamOutcome: ((sawHeader: Boolean, payloadArrived: Boolean, wasIpv6: Boolean?) -> Unit)? = null,
    @Volatile private var backupCleanEndpoints: List<String> = emptyList(),
    internal val maxWarmWsIdleMs: Long = DEFAULT_MAX_WARM_WS_IDLE_MS,
    internal val maxWarmTlsIdleMs: Long = DEFAULT_MAX_WARM_TLS_IDLE_MS,
    internal val shortHandshakeDetectMs: Long = DEFAULT_SHORT_HANDSHAKE_DETECT_MS,
    internal val staggerDelayOverrideMs: Long = -1L,
    internal val startupStageHook: ((String) -> Unit)? = null,
    internal val persistentUdpIdleMs: Long = PERSISTENT_UDP_IDLE_MS,
    /** Auto ladder attempts per socket; Clean-IP fan-out uses one preset per candidate. */
    private val autoDesyncAttemptBudget: Int = 4,
    /** Opaque identity of the physical link; separate from Aether's persistent network cache. */
    private val networkScope: String = VlessNetworkScope.UNKNOWN_SCOPE
) {
    init {
        require(!config.usesDeception || (config.useTls && !config.desyncAuto && config.desyncPreset < 0 &&
            config.desyncDsl.isBlank() && config.tlsRecordSplitMode != TlsRecordSplitMode.ENGINE)) {
            "Conflicting VLESS deception configuration: disable legacy embedded desync (including tlssplit=engine)"
        }
        require(!config.usesDeception || shroudlyFrontPort <= 0) {
            "Independent VLESS deception requires Direct mode, not a SOCKS chain"
        }
    }

    internal data class WarmWsEntry(
        val ws: VlessWebSocketConnection,
        val rawSocket: Socket,
        val transportSocket: Socket,
        val candidateKey: String,
        val createdAtMs: Long
    )

    internal data class WarmTransportEntry(
        val rawSocket: Socket,
        val transportSocket: Socket,
        val bufferedIn: BufferedInputStream,
        val candidateKey: String,
        val createdAtMs: Long,
        val closeUnderlyingOnce: () -> Unit
    )

    internal data class WebSocketAcquisition(
        val ws: VlessWebSocketConnection,
        val fromWarmPool: Boolean,
        val earlyDataSent: Boolean,
        val candidate: VlessDialCandidate,
        val warmAgeMs: Long = 0L
    )

    /** One bounded, full-duplex CMD_UDP WebSocket for a single remote target. */
    private inner class PersistentUdpStream(
        val key: String,
        val targetHost: String,
        val targetPort: Int,
        val associationId: Int
    ) {
        val writeLock = ReentrantLock()
        val closed = AtomicBoolean(false)
        val idleExpiryRecorded = AtomicBoolean(false)
        val lastActivityMs = AtomicLong(System.currentTimeMillis())

        @Volatile
        var ws: VlessWebSocketConnection? = null
    }

    /**
     * Per-SOCKS-association target table. Opening is serialized only for the same target; readers
     * are independent, so a slow DNS response cannot block uploads to another destination.
     */
    private inner class PersistentUdpAssociation(
        private val udpSock: DatagramSocket,
        private val udpSendLock: Any,
        private val clientUdpAddr: AtomicReference<InetSocketAddress?>,
        private val lastUdpActivityMs: AtomicLong
    ) {
        private val mapLock = Any()
        private val streams = HashMap<String, PersistentUdpStream>()
        private val associationId = persistentUdpAssociationIds.incrementAndGet()

        fun relay(dstHost: String, dstPort: Int, payload: ByteArray) {
            if (!running.get() || !persistentUdpEnabled || payload.isEmpty()) return
            closeIdleStreams()
            val key = "${dstHost.trim().trimEnd('.').lowercase()}|$dstPort"
            val stream = synchronized(mapLock) {
                streams[key]?.takeUnless { it.closed.get() }?.let { existing ->
                    return@synchronized existing
                }
                streams.remove(key)
                if (streams.size >= MAX_PERSISTENT_UDP_TARGETS_PER_ASSOC) {
                    notePersistentUdpCapacityDrop("association-target-cap")
                    return@synchronized null
                }
                if (!persistentUdpStreamPermits.tryAcquire()) {
                    notePersistentUdpCapacityDrop("global-stream-cap")
                    return@synchronized null
                }
                PersistentUdpStream(key, dstHost, dstPort, associationId).also { created ->
                    streams[key] = created
                    persistentUdpStreams.add(created)
                }
            } ?: return

            val locked = try {
                stream.writeLock.tryLock(6_500L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (!locked) return
            try {
                if (stream.closed.get() || !running.get() || !persistentUdpEnabled) {
                    closeStream(stream)
                    return
                }
                val framed = ByteArray(2 + payload.size)
                framed[0] = ((payload.size ushr 8) and 0xff).toByte()
                framed[1] = (payload.size and 0xff).toByte()
                System.arraycopy(payload, 0, framed, 2, payload.size)

                val existingWs = stream.ws
                if (existingWs != null) {
                    existingWs.sendUnslicedBinaryFrame(framed, 0, framed.size)
                    persistentUdpReusedDatagrams.incrementAndGet()
                } else {
                    val requestHeader = VlessWire.encodeRequestHeader(
                        uuidBytes = config.uuidBytes,
                        command = VlessWire.CMD_UDP,
                        targetHost = dstHost,
                        targetPort = dstPort,
                        wireVersion = config.wireVersion
                    )
                    val firstChunk = ByteArray(requestHeader.size + framed.size)
                    System.arraycopy(requestHeader, 0, firstChunk, 0, requestHeader.size)
                    System.arraycopy(framed, 0, firstChunk, requestHeader.size, framed.size)
                    val opened = openPersistentUdpWebSocket(firstChunk)
                    stream.ws = opened
                    if (stream.closed.get() || !running.get() || !persistentUdpEnabled) {
                        runCatching { opened.close() }
                        closeStream(stream)
                        return
                    }
                    startPersistentReader(stream, opened)
                    val openedCount = persistentUdpStreamsOpened.incrementAndGet()
                    LogBuffer.append(
                        "INFO",
                        "[VLESS-UDP] event=v2-stream-open association=${stream.associationId} " +
                            "targetKind=${persistentUdpTargetKind(stream.targetHost)} " +
                            "active=${persistentUdpActiveStreamCount()} opened=$openedCount"
                    )
                }
                stream.lastActivityMs.set(System.currentTimeMillis())
            } catch (t: Throwable) {
                notePersistentUdpFailure("open-or-send", t)
                closeStream(stream)
            } finally {
                stream.writeLock.unlock()
            }
        }

        private fun startPersistentReader(
            stream: PersistentUdpStream,
            ws: VlessWebSocketConnection
        ) {
            val reader = Thread(null, {
                try {
                    readPersistentResponses(stream, ws)
                } finally {
                    persistentUdpReaderThreads.remove(Thread.currentThread())
                    closeStream(stream)
                }
            }, "vless-udp-v2-reader", WORKER_STACK_BYTES).apply { isDaemon = true }
            persistentUdpReaderThreads.add(reader)
            try {
                reader.start()
            } catch (t: Throwable) {
                persistentUdpReaderThreads.remove(reader)
                throw t
            }
        }

        private fun readPersistentResponses(
            stream: PersistentUdpStream,
            ws: VlessWebSocketConnection
        ) {
            val wsIn = ws.payloadInputStream
            var responseHeaderPending = true
            var lastPingMs = System.currentTimeMillis()
            while (running.get() && persistentUdpEnabled && !stream.closed.get() && !udpSock.isClosed) {
                try {
                    if (responseHeaderPending) {
                        if (!VlessWire.consumeResponseHeader(wsIn, config.wireVersion)) break
                        responseHeaderPending = false
                    }
                    var lengthReadTimedOut = false
                    val g0 = try {
                        wsIn.read()
                    } catch (_: SocketTimeoutException) {
                        lengthReadTimedOut = true
                        -2
                    }
                    if (lengthReadTimedOut) {
                        val now = System.currentTimeMillis()
                        if (now - stream.lastActivityMs.get() >= persistentUdpIdleMs) {
                            notePersistentUdpIdleExpiry(stream)
                            break
                        }
                        if (now - lastPingMs >= 30_000L) {
                            if (!ws.sendPingQuietly()) break
                            lastPingMs = now
                        }
                        continue
                    }
                    if (g0 < 0) break
                    val g1 = wsIn.read()
                    if (g1 < 0) break
                    val responseLength = ((g0 and 0xff) shl 8) or (g1 and 0xff)
                    if (responseLength !in 1..MAX_UDP_PAYLOAD_BYTES) {
                        throw IOException("Invalid persistent VLESS UDP response length: $responseLength")
                    }
                    val body = ByteArray(responseLength)
                    readExact(wsIn, body, 0, responseLength)
                    val dstClient = clientUdpAddr.get() ?: continue
                    if (udpSock.isClosed || stream.closed.get()) break
                    val socksDgram = buildSocksUdpDatagram(stream.targetHost, stream.targetPort, body)
                    synchronized(udpSendLock) {
                        udpSock.send(DatagramPacket(socksDgram, socksDgram.size, dstClient))
                    }
                    bytesDown.addAndGet(responseLength.toLong())
                    val now = System.currentTimeMillis()
                    stream.lastActivityMs.set(now)
                    lastUdpActivityMs.set(now)
                    notePersistentUdpResponse()
                } catch (t: Throwable) {
                    // Closing a stream for stop/live-disable/roaming is lifecycle, not a UDP failure.
                    if (running.get() && persistentUdpEnabled && !stream.closed.get() && !udpSock.isClosed) {
                        notePersistentUdpFailure("reader", t)
                    }
                    break
                }
            }
        }

        private fun closeIdleStreams() {
            val now = System.currentTimeMillis()
            val snapshot = synchronized(mapLock) { streams.values.toList() }
            for (stream in snapshot) {
                if (now - stream.lastActivityMs.get() < persistentUdpIdleMs) continue
                if (!stream.writeLock.tryLock()) continue
                try {
                    notePersistentUdpIdleExpiry(stream)
                    closeStream(stream)
                } finally {
                    stream.writeLock.unlock()
                }
            }
        }

        private fun closeStream(stream: PersistentUdpStream) {
            synchronized(mapLock) {
                if (streams[stream.key] === stream) streams.remove(stream.key)
            }
            closePersistentUdpStream(stream)
        }

        fun closeAll() {
            val snapshot = synchronized(mapLock) {
                val values = streams.values.toList()
                streams.clear()
                values
            }
            snapshot.forEach { closePersistentUdpStream(it) }
        }
    }

    private fun closeAllPersistentUdpStreams(): Int {
        val snapshot = persistentUdpStreams.toList()
        snapshot.forEach { closePersistentUdpStream(it) }
        return snapshot.size
    }

    private fun notePersistentUdpResponse() {
        val total = persistentUdpResponses.incrementAndGet()
        if (total == 1L) {
            LogBuffer.append(
                "INFO",
                "[VLESS-UDP] event=v2-first-response responses=1 " +
                    "active=${persistentUdpActiveStreamCount()}"
            )
        } else if (total % 64L == 0L) {
            LogBuffer.append(
                "DEBUG",
                "[VLESS-UDP] event=v2-response-progress responses=$total " +
                    "active=${persistentUdpActiveStreamCount()}"
            )
        }
    }

    private fun notePersistentUdpFailure(stage: String, error: Throwable) {
        val total = persistentUdpFailures.incrementAndGet()
        if (total == 1L || total % 8L == 0L) {
            // Exception messages can contain dial targets; the class and local stage are sufficient.
            LogBuffer.append(
                "WARN",
                "[VLESS-UDP] event=v2-failure stage=$stage " +
                    "type=${error.javaClass.simpleName} failures=$total " +
                    "active=${persistentUdpActiveStreamCount()}"
            )
        }
    }

    private fun notePersistentUdpCapacityDrop(scope: String) {
        val total = persistentUdpCapacityDrops.incrementAndGet()
        if (total == 1L || total % 16L == 0L) {
            LogBuffer.append(
                "WARN",
                "[VLESS-UDP] event=v2-capacity-drop scope=$scope drops=$total " +
                    "active=${persistentUdpActiveStreamCount()}"
            )
        }
    }

    private fun notePersistentUdpIdleExpiry(stream: PersistentUdpStream) {
        if (!stream.idleExpiryRecorded.compareAndSet(false, true)) return
        val total = persistentUdpIdleExpiries.incrementAndGet()
        if (total == 1L || total % 8L == 0L) {
            LogBuffer.append(
                "INFO",
                "[VLESS-UDP] event=v2-idle-expiry expiries=$total " +
                    "idleMs=$persistentUdpIdleMs recovery=next-datagram"
            )
        }
    }

    private fun closePersistentUdpStream(stream: PersistentUdpStream) {
        // Mark first so a reader woken by close cannot misreport intentional teardown as a failure.
        if (stream.closed.compareAndSet(false, true)) {
            persistentUdpStreams.remove(stream)
            persistentUdpStreamPermits.release()
        }
        // Always close the currently assigned WS, even if another thread already marked it closed.
        runCatching { stream.ws?.close() }
    }

    private val lifecycleLock = Any()
    private val running = AtomicBoolean(false)
    private val ln31RouteFallbackLogged = AtomicBoolean(false)
    /** Set once by [stopResourcesInternal]; makes [isLive] answer `false` for a probe session. */
    private val stopped = AtomicBoolean(false)

    /**
     * `BUG-2026-232`: "this session still wants outbound traffic".
     *
     * The listener lifecycle flag [running] answers a different question — "is a local SOCKS5/HTTP
     * listener bound". A [probeOnlySession] never binds one, so it must not be judged by that flag
     * or every dial it makes is torn down before it starts. For a real listener session
     * ([probeOnlySession] `false`) this is byte-for-byte the old `running.get()` behaviour.
     */
    private fun isLive(): Boolean =
        if (probeOnlySession || outboundProbeOnly) !stopped.get() else running.get()

    // Compatibility with 49f0e5d-era tests (BUG-2026-167): old name for isLive()
    private fun mayDialOutbound(): Boolean = isLive()
    internal fun mayDialOutboundForTest(): Boolean = mayDialOutbound()
    private var serverSocket: ServerSocket? = null
    private var httpServerSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var httpAcceptThread: Thread? = null
    private var workerPool: ThreadPoolExecutor? = null
    private var downlinkPool: ThreadPoolExecutor? = null
    private var warmPoolExecutor: ThreadPoolExecutor? = null
    private var dialRacePool: ThreadPoolExecutor? = null

    private val standbyMode = AtomicBoolean(false)
    private val verifiedOnce = AtomicBoolean(false)
    private val warmerInFlight = AtomicInteger(0)
    private val warmPoolModeRef = AtomicReference(VlessWarmPoolMode.FULL_WS_0RTT)
    private val warmWsQueue = ConcurrentLinkedDeque<WarmWsEntry>()
    private val warmTransportQueue = ConcurrentLinkedDeque<WarmTransportEntry>()

    private val clientSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val outboundSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val udpRelaySockets = ConcurrentHashMap.newKeySet<DatagramSocket>()
    private val udpAssocPermits = Semaphore(MAX_CONCURRENT_UDP_ASSOC)
    private val persistentUdpStreamPermits = Semaphore(MAX_PERSISTENT_UDP_STREAMS)
    private val persistentUdpStreams = ConcurrentHashMap.newKeySet<PersistentUdpStream>()
    private val persistentUdpReaderThreads = ConcurrentHashMap.newKeySet<Thread>()

    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)
    val activeStreams = AtomicInteger(0)
    val totalStreams = AtomicLong(0L)
    val adBlockedCount = AtomicLong(0L)
    val domesticBypassCount = AtomicLong(0L)
    val warmPoolHits = AtomicLong(0L)
    val warmPoolPreTlsUpgrades = AtomicLong(0L)
    val warmPoolEarlyEvictions = AtomicLong(0L)
    val staggeredBackupWins = AtomicLong(0L)
    val halfOpenThrottledCount = AtomicLong(0L)
    val loadSpreadStripedStreams = AtomicLong(0L)
    private val halfOpenLimiter = VlessHalfOpenDialLimiter(
        maxConcurrent = if (wifiModemGuardActive) 24 else 64,
        paceMs = if (wifiModemGuardActive) 18L else 8L,
        burstTokens = if (wifiModemGuardActive) 12 else 24,
        maxQueueMs = if (wifiModemGuardActive) 3_500L else 4_500L
    )
    internal val throughputLoadSpreader = VlessThroughputLoadSpreader()
    private val loadSpreadTurn = AtomicLong(0L)
    private val warmReplenishTurn = AtomicLong(0L)
    private val secondarySpreadCooldownUntilMs = ConcurrentHashMap<String, Long>()
    val persistentUdpStreamsOpened = AtomicLong(0L)
    val persistentUdpReusedDatagrams = AtomicLong(0L)
    val persistentUdpResponses = AtomicLong(0L)
    val persistentUdpFailures = AtomicLong(0L)
    val persistentUdpIdleExpiries = AtomicLong(0L)
    val persistentUdpCapacityDrops = AtomicLong(0L)
    val persistentUdpNetworkResets = AtomicLong(0L)
    private val persistentUdpAssociationIds = AtomicInteger(0)
    private val lastPersistentUdpNetworkResetLogMs = AtomicLong(0L)
    private val persistentUdpHealthLock = Any()
    private var lastPersistentUdpHealthLine = ""

    /**
     * Connections closed before they ever reached the tunnel because both worker pools were full
     * (`BUG-2026-038`). Before this counter existed the drop was completely silent: the client saw
     * an immediate close, the tunnel still reported "connected", and nothing was written to the log.
     */
    val rejectedStreams = AtomicLong(0L)

    /**
     * Every live stream is registered here with its own "last activity" clock so a saturated pool
     * can reclaim a slot instead of queueing or dropping the connection the user is waiting for
     * (`BUG-2026-038`, `BUG-2026-040`).
     */
    private val streamSlots = VlessStreamSlots()

    /** Streams closed by the reclaim path (not by the client or the exit) to free a worker slot. */
    val evictedStreams = AtomicLong(0L)

    /** Set when a local listener loop died while `running` is still true: the session is deaf. */
    private val acceptLoopDied = AtomicBoolean(false)

    /** Last successful outbound WS dial, so a stall can be told apart from a never-connected line. */
    private val lastDialOkAtMs = AtomicLong(0L)

    @Volatile
    var boundSocksPort: Int = 0
        private set

    @Volatile
    var boundHttpPort: Int = 0
        private set

    @Volatile
    var sessionAuth: Socks5Auth? = null
        private set

    @Volatile
    var lastError: String = ""
        private set

    /**
     * "This session is the active one and was never asked to stop" — *not* "the listener is alive".
     *
     * A dead accept loop keeps answering `true` here (`BUG-2026-039`), because the toggle, the
     * always-on recycler and the TUN target check all read this flag as ownership rather than as
     * liveness; making it false there would turn a live tunnel into a "nothing is connected"
     * state. Whoever needs actual health must also read [isAcceptLoopDead], which is what
     * [VlessSessionWatchdog] exists for.
     */
    val isRunning: Boolean
        get() = running.get() && serverSocket?.isClosed == false

    /**
     * True when a listener loop died but the session was never told to stop (`BUG-2026-039`).
     * `isRunning` stays true in this state, which is why the service monitor could not notice it.
     */
    val isAcceptLoopDead: Boolean
        get() = running.get() && acceptLoopDied.get()

    internal fun persistentUdpActiveStreamCount(): Int = persistentUdpStreams.size

    internal fun persistentUdpActiveReaderCount(): Int = persistentUdpReaderThreads.size

    internal fun persistentUdpHealthSnapshot(): VlessUdpHealthSnapshot = VlessUdpHealthSnapshot(
        activeStreams = persistentUdpActiveStreamCount(),
        opened = persistentUdpStreamsOpened.get(),
        reused = persistentUdpReusedDatagrams.get(),
        responses = persistentUdpResponses.get(),
        failures = persistentUdpFailures.get(),
        idleExpiries = persistentUdpIdleExpiries.get(),
        capacityDrops = persistentUdpCapacityDrops.get(),
        networkResets = persistentUdpNetworkResets.get(),
        quicPolicy = if (dropQuicOnWs) "drop-80-443-for-tcp-fallback" else "relay"
    )

    /** Returns one changed summary per service health tick; steady idle state is not spammed. */
    internal fun persistentUdpDiagnosticsLine(): String? {
        if (!persistentUdpEnabled) return null
        val line = persistentUdpHealthSnapshot().format()
        return synchronized(persistentUdpHealthLock) {
            if (line == lastPersistentUdpHealthLine) {
                null
            } else {
                lastPersistentUdpHealthLine = line
                line
            }
        }
    }

    /** One-shot view of the data plane for the periodic health line. Never blocks. */
    internal fun healthSnapshot(nowMs: Long = System.currentTimeMillis()): VlessStreamHealth.Snapshot {
        val up = workerPool
        val down = downlinkPool
        return VlessStreamHealth.Snapshot(
            activeStreams = activeStreams.get(),
            totalStreams = totalStreams.get(),
            upThreads = up?.activeCount ?: 0,
            upQueue = up?.queue?.size ?: 0,
            upCapacity = MAX_CONCURRENT_WORKERS,
            downThreads = down?.activeCount ?: 0,
            downQueue = down?.queue?.size ?: 0,
            downCapacity = MAX_CONCURRENT_WORKERS + 8,
            rejectedStreams = rejectedStreams.get(),
            evictedStreams = evictedStreams.get(),
            acceptAlive = running.get() && !acceptLoopDied.get(),
            sinceLastDialOkMs = lastDialOkAtMs.get().takeIf { it > 0L }?.let { nowMs - it }
        )
    }

    internal fun warmPoolHealthLine(): String {
        val snap = VlessWarmPoolHealth.snapshot(warmPoolHits, warmPoolPreTlsUpgrades, warmPoolEarlyEvictions, currentWarmPoolCount(), currentWarmPoolMode())
        return VlessWarmPoolHealth.format(snap)
    }

    val isStandbyMode: Boolean
        get() = standbyMode.get()

    fun currentWarmPoolMode(): VlessWarmPoolMode = warmPoolModeRef.get()

    fun currentWarmPoolCount(): Int = warmWsQueue.size + warmTransportQueue.size

    fun currentCleanEndpointOverride(): String = cleanEndpointOverride

    /**
     * Synchronizes background 0-RTT socket warming with `StandbyPowerController`:
     * immediately drains idle standby sockets and pauses background warming when screen turns OFF,
     * and replenishes warm pipes asynchronously when screen turns ON.
     */
    fun setStandbyMode(standby: Boolean) {
        if (standbyMode.getAndSet(standby) == standby) return
        if (standby) {
            drainWarmPool("screen-off-standby")
        } else if (running.get() && warmPoolEnabled && verifiedOnce.get()) {
            triggerWarmReplenishAsync()
        }
    }

    /**
     * Applies live transport tuning updates (`GP-01`) without tearing down `ServerSocket` or `tun0`.
     */
    fun updateTransportTuning(
        warmPool: Boolean,
        wsObfsPadding: Boolean,
        staggeredRace: Boolean,
        wifiModemGuard: Boolean,
        persistentUdp: Boolean = persistentUdpEnabled
    ) {
        val wasWarm = warmPoolEnabled
        val wasPersistentUdp = persistentUdpEnabled
        warmPoolEnabled = warmPool
        wsObfsPaddingEnabled = wsObfsPadding
        staggeredRaceEnabled = staggeredRace
        persistentUdpEnabled = persistentUdp
        wifiModemGuardActive = wifiModemGuard
        val closedPersistent = if (!persistentUdp) closeAllPersistentUdpStreams() else 0
        if (wasPersistentUdp != persistentUdp) {
            synchronized(persistentUdpHealthLock) { lastPersistentUdpHealthLine = "" }
            LogBuffer.append(
                "INFO",
                if (persistentUdp) {
                    "[VLESS-UDP] event=v2-live-enabled idleMs=$persistentUdpIdleMs " +
                        "recovery=new-datagram-stream"
                } else {
                    "[VLESS-UDP] event=v2-live-disabled closedStreams=$closedPersistent mode=legacy"
                }
            )
        }
        if (!warmPool && wasWarm) {
            drainWarmPool("disabled-by-settings")
        } else if (warmPool && !wasWarm && running.get() && !standbyMode.get() && verifiedOnce.get()) {
            triggerWarmReplenishAsync()
        }
    }

    /**
     * Explicitly primes the 0-RTT warm pool (called automatically after `verifyHandshakeRttMs()`
     * succeeds or on demand).
     */
    fun primeWarmPool() {
        verifiedOnce.set(true)
        if (running.get() && warmPoolEnabled && !standbyMode.get()) {
            triggerWarmReplenishAsync()
        }
    }

    /**
     * Fix-11 (Log-13): records an upstream close that arrived after payload had already moved.
     * Intentionally side-effect free: it must not touch the dial breaker, candidate selection or
     * the warm pool. Rate-limited so a pathological edge cannot flood the log.
     */
    private fun notePostPayloadUpstreamClose() {
        val n = postPayloadUpstreamCloses.incrementAndGet()
        if (n == 1 || n % 8 == 0) {
            LogBuffer.append(
                "DEBUG",
                "[VLESS-WS] Upstream closed after payload (post-payload=$n) — endpoint kept " +
                    "(transfer event, not a dial failure)"
            )
        }
    }

    internal fun drainWarmPool(reason: String = "flush") {
        val sizeBefore = warmWsQueue.size + warmTransportQueue.size
        var closedCount = 0
        while (true) {
            val e = warmWsQueue.pollFirst() ?: break
            closedCount++
            runCatching { e.ws.close() }
        }
        while (true) {
            val e = warmTransportQueue.pollFirst() ?: break
            closedCount++
            runCatching { e.closeUnderlyingOnce() }
        }
        if (closedCount > 0) {
            LogBuffer.append(
                "DEBUG",
                "[VLESS-WS] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.VLESS_WARM_DRAIN} Drained $closedCount warm standby socket(s) ($reason) size=$sizeBefore->0"
            )
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordVlessWarmDrain(
                reason = reason,
                sizeBefore = sizeBefore,
                sizeAfter = 0
            )
        }
    }

    /**
     * Zero-drop live hot-swap of the outbound Clean `IP:Port` for all subsequent VLESS streams
     * without closing `ServerSocket` or disturbing `tun0` (`hev-socks5-tunnel`).
     */
    fun updateCleanEndpointOverride(newEndpoint: String, backups: List<String> = emptyList()) {
        val trimmed = newEndpoint.trim()
        cleanEndpointOverride = trimmed
        if (backups.isNotEmpty() || trimmed.isEmpty()) {
            backupCleanEndpoints = backups.map { it.trim() }.filter { it.isNotEmpty() && it != trimmed }.distinct()
        }
        earlyDataFrozenOnUpstream.set(false)
        consecutivePrimaryDialFailures.set(0)
        closeAllPersistentUdpStreams()
        val parsed = VlessWsConfig.parseCleanEndpointOverride(trimmed, config.serverPort)
        synchronized(failoverLock) {
            lastPrimaryFailoverEpochMs = 0L
        }
        evictedUntilEpochMs.clear()
        consecutivePrimaryDialFailures.set(0)
        if (parsed != null) {
            selectedCandidate.set(
                VlessDialCandidate(
                    dialHost = parsed.first,
                    dialPort = parsed.second,
                    tlsSni = resolvedTlsSni(),
                    label = "clean-scanner-hotswap"
                )
            )
            drainWarmPool("clean-hotswap")
            if (running.get() && warmPoolEnabled && !standbyMode.get() && verifiedOnce.get()) {
                triggerWarmReplenishAsync()
            }
            LogBuffer.append(
                "INFO",
                "[VLESS-WS] Hot-swapped clean endpoint -> ${parsed.first}:${parsed.second}"
            )
        } else {
            selectedCandidate.set(null)
            drainWarmPool("clean-cleared")
        }
    }

    private val probeAbortEpoch = AtomicLong(0L)
    private val earlyDataFrozenOnUpstream = AtomicBoolean(false)

    internal fun abortOutboundProbes() {
        probeAbortEpoch.incrementAndGet()
        drainWarmPool("abort-probes")
        for (s in outboundSockets) {
            runCatching { s.close() }
        }
        outboundSockets.clear()
    }

    /**
     * Flushes cached DNS entries and drops direct pre-roaming TCP sockets bound to a departed
     * physical interface (`Wi-Fi <-> 4G/5G`) while keeping local SOCKS5/HTTP listeners intact.
     */
    fun onPhysicalNetworkChanged() {
        cleanDnsCache.clear()
        earlyDataFrozenOnUpstream.set(false)
        synchronized(failoverLock) {
            lastPrimaryFailoverEpochMs = 0L
        }
        evictedUntilEpochMs.clear()
        consecutivePrimaryDialFailures.set(0)
        drainWarmPool("network-roam")
        val closedPersistent = closeAllPersistentUdpStreams()
        if (persistentUdpEnabled) {
            val resets = persistentUdpNetworkResets.incrementAndGet()
            val now = System.currentTimeMillis()
            val previousLog = lastPersistentUdpNetworkResetLogMs.get()
            if (closedPersistent > 0 || now - previousLog >= 10_000L) {
                lastPersistentUdpNetworkResetLogMs.set(now)
                LogBuffer.append(
                    "INFO",
                    "[VLESS-UDP] event=v2-network-reset resets=$resets " +
                        "closedStreams=$closedPersistent recovery=next-datagram"
                )
            }
        }
        if (shroudlyFrontPort <= 0) {
            val staleCount = outboundSockets.size
            abortOutboundProbes()
            if (staleCount > 0) {
                LogBuffer.append(
                    "INFO",
                    "[VLESS-WS] Physical link changed — reset $staleCount stale direct socket(s) & DNS cache"
                )
            }
        }
        if (running.get() && warmPoolEnabled && !standbyMode.get() && verifiedOnce.get()) {
            triggerWarmReplenishAsync()
        }
    }

    private val insecureSslFactory: SSLSocketFactory by lazy {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply {
            init(null, trustAll, SecureRandom())
        }.socketFactory
    }

    private val selectedCandidate = AtomicReference<VlessDialCandidate?>(null)
    private val consecutivePrimaryDialFailures = AtomicInteger(0)
    private val failoverLock = Any()
    /**
     * Fix-11 (Log-13): upstream closes that happened *after* the stream carried payload.
     * Logged, never fed to [recordPrimaryDialFailureAndMaybePromote]: the endpoint demonstrably
     * works, and evicting onto a backup only loses the live sockets of every other stream.
     */
    private val postPayloadUpstreamCloses = AtomicInteger(0)
    /**
     * Fix-11 (Log-13): proof that the primary endpoint is alive, and when.
     *
     * A failure streak that spans a success is not evidence of a dead endpoint — it is evidence
     * of a busy one: on mobile CGNAT, opening a dozen streams at once makes some of them land on
     * a slow/rate-limited CDN edge and close before the response header, while the rest are
     * happily downloading. Counting those four closes promoted a healthy primary and drained
     * live standbys in the middle of a transfer.
     */
    private val primarySuccessEpoch = AtomicLong(0L)
    /** The success epoch this failure streak has already accounted for (0 = none yet). */
    private val streakEpoch = AtomicLong(0L)
    @Volatile
    private var lastPrimaryFailoverEpochMs: Long = 0L
    private val evictedUntilEpochMs = ConcurrentHashMap<String, Long>()
    private val candidateManager by lazy {
        VlessCandidateManager(
            config = config,
            selectedCandidate = selectedCandidate,
            consecutiveFailures = consecutivePrimaryDialFailures,
            evictedUntilMs = evictedUntilEpochMs,
            failoverLock = failoverLock,
            primarySuccessEpoch = primarySuccessEpoch,
            streakEpoch = streakEpoch,
            secondaryCooldown = secondarySpreadCooldownUntilMs,
            throughputSpreader = throughputLoadSpreader,
            loadSpreadTurn = loadSpreadTurn,
            loadSpreadStriped = loadSpreadStripedStreams,
            bytesUp = bytesUp,
            bytesDown = bytesDown,
            getCleanOverride = { cleanEndpointOverride },
            getBackupEndpoints = { backupCleanEndpoints },
            getShroudlyPort = { shroudlyFrontPort },
            getPreferIpv6 = { preferIpv6 },
            getAllowIpv6Fallback = { allowIpv6Fallback },
            hasIpv6Route = { wrap -> hasGlobalIpv6Route(wrap) },
            protectDatagram = protectDirectDatagramSocket,
            buildCandidatesFn = { buildDialCandidates() },
            resolvedDialTargetFn = { resolvedDialTarget() },
            resolvedTlsSniFn = { resolvedTlsSni() },
            candidateSigFn = { c -> candidateSignature(c) },
            drainWarm = { reason -> drainWarmPool(reason) },
            isRunning = { running.get() },
            isVerifiedOnce = { verifiedOnce.get() },
            isStandby = { standbyMode.get() },
            triggerReplenish = { triggerWarmReplenishAsync() }
        )
    }

    private fun isCandidateEvicted(sig: String, nowMs: Long = System.currentTimeMillis()): Boolean = candidateManager.isEvicted(sig, nowMs)

    private fun markCandidateEvicted(sig: String, nowMs: Long = System.currentTimeMillis()) = candidateManager.markEvicted(sig, nowMs)

    /**
     * Bounded, cooldown-protected primary endpoint circuit-breaker (`BUG-2026-053` / `BUG-2026-124`):
     * - Prevents concurrent multi-stream upstream resets (e.g. Cloudflare Worker rate-limits or
     *   chained scan bursts) from ping-ponging `[clean-override] <-> [primary]` 40x/second and
     *   flooding home Wi-Fi CPE conntrack tables.
     * - Enforces at least `10_000ms` between promotions, tracks evicted candidates in a thread-safe
     *   TTL map (`90s`) shared with `dialWithStaggeredRace()` so an evicted endpoint cannot bounce
     *   back 1 second later on a staggered backup race, and deprioritizes non-IP-literal domains
     *   when an explicit `cleanEndpointOverride` is configured.
     */
    /**
     * Fix-11 (Log-13): the primary endpoint answered something (a stream got its response header,
     * or the E2E handshake verified). A failure that comes *after* this is not a strike against
     * the endpoint: on a busy mobile link some streams land on a slow edge and close before the
     * header while the rest download normally.
     */
    internal fun notePrimaryEndpointSuccess(nowMs: Long = System.currentTimeMillis()) = candidateManager.noteSuccess(nowMs)

    internal fun recordPrimaryDialFailureAndMaybePromote(
        failedCand: VlessDialCandidate,
        nowMs: Long = System.currentTimeMillis()
    ): VlessDialCandidate? = candidateManager.recordFailureAndMaybePromote(failedCand, nowMs)

    fun resolvedDialTarget(): Pair<String, Int> {
        selectedCandidate.get()?.let { return it.dialHost to it.dialPort }
        VlessWsConfig.parseCleanEndpointOverride(cleanEndpointOverride, config.serverPort)
            ?.let { return it }
        return config.serverAddress to config.serverPort
    }

    fun resolvedTlsSni(): String =
        selectedCandidate.get()?.tlsSni ?: config.effectiveSni()

    /**
     * Builds an ordered, deduplicated list of dial & TLS SNI candidates so dirty `@address` IPs,
     * dead ISP scanner domains, or mismatched `sni=` fields heal automatically.
     */
    fun buildDialCandidates(): List<VlessDialCandidate> {
        val out = ArrayList<VlessDialCandidate>(6)
        val seen = HashSet<String>()
        val baseSni = config.effectiveSni()
        val wsHostClean = VlessTlsSupport.authorityHost(config.wsHost)
        val sniClean = VlessTlsSupport.authorityHost(config.sni)

        fun addCand(host: String, port: Int, sni: String, label: String) {
            val h = host.trim().removePrefix("[").removeSuffix("]")
            if (h.isEmpty() || port !in 1..65535) return
            val key = "${h.lowercase()}|$port|${sni.lowercase()}"
            if (seen.add(key)) {
                out += VlessDialCandidate(h, port, sni, label)
            }
        }

        // 1. Explicit Clean IP / CDN Host override if set by user or CleanScan
        VlessWsConfig.parseCleanEndpointOverride(cleanEndpointOverride, config.serverPort)
            ?.let { (h, p) -> addCand(h, p, baseSni, "clean-override") }

        // 1b. Additional verified CleanScan backup endpoints so staggered race & failover stay on clean edges!
        //     Restricted to IP literals so round-robin/DPI-poisoned Origin/WS-Host domains never sit
        //     ahead of verified Clean IPs (domains already occupy `[primary]` / `[ws-host]` below).
        var cleanBackupIdx = 0
        for (backupRaw in backupCleanEndpoints) {
            VlessWsConfig.parseCleanEndpointOverride(backupRaw, config.serverPort)
                ?.takeIf { (h, _) -> VlessWire.isIpLiteral(h) }
                ?.let { (h, p) ->
                    cleanBackupIdx++
                    addCand(h, p, baseSni, "clean-backup-$cleanBackupIdx")
                }
        }

        // 2. Original serverAddress:serverPort from vless:// URI
        addCand(config.serverAddress, config.serverPort, baseSni, "primary")

        // 3. Origin/CDN wsHost & sni domain substitution (bypasses dirty/dead @address IPs!)
        if (wsHostClean.isNotEmpty()) {
            addCand(wsHostClean, config.serverPort, baseSni, "ws-host")
            // 4. Aligned TLS SNI = wsHost when sni= in URI was dirty/mismatched
            if (config.useTls && !VlessWire.isIpLiteral(wsHostClean) && !wsHostClean.equals(baseSni, ignoreCase = true)) {
                addCand(wsHostClean, config.serverPort, wsHostClean, "ws-host-aligned-sni")
                addCand(config.serverAddress, config.serverPort, wsHostClean, "primary-aligned-sni")
            }
        }
        if (sniClean.isNotEmpty()) {
            addCand(sniClean, config.serverPort, baseSni, "sni-host")
        }

        // 5. Automatic Clean Anycast CDN Edge IPs when port is a standard CDN HTTP/HTTPS port.
        //    When a TLS CDN config specifies a non-443 port (e.g. `:8443`, heavily TCP-RST'd on MCI),
        //    include `:443` Anycast edges first because Cloudflare terminates the exact same TLS SNI
        //    on `:443` without hitting mobile carrier `:8443` port blocks!
        val isCdnPort = if (config.useTls) {
            config.serverPort in CDN_TLS_PORTS
        } else {
            config.serverPort in CDN_HTTP_PORTS
        }
        val hasDomainHost = (wsHostClean.isNotEmpty() && !VlessWire.isIpLiteral(wsHostClean)) ||
            (sniClean.isNotEmpty() && !VlessWire.isIpLiteral(sniClean)) ||
            !VlessWire.isIpLiteral(config.serverAddress)

        if (isCdnPort && hasDomainHost) {
            val bestSni = if (wsHostClean.isNotEmpty() && !VlessWire.isIpLiteral(wsHostClean)) {
                baseSni.ifBlank { wsHostClean }
            } else {
                baseSni
            }
            val canUseIpv6 = shroudlyFrontPort > 0 || hasGlobalIpv6Route(protectDirectDatagramSocket)
            // `allowIpv6Fallback` is the permission gate: when the user pins IPv6 off
            // (`vlessIpv6Pin=FORCE_OFF`) or the effective policy forbids v6, the raw
            // `preferIpv6` switch must not put v6 edges first. Without this check the
            // pin only ever *reduced* v6 usage in the interleave branch below, but
            // could not *prevent* v6-first dialling when the raw switch was on.
            if (preferIpv6 && allowIpv6Fallback && canUseIpv6) {
                for (edgeIpv6 in CLEAN_CDN_ANYCAST_IPV6) {
                    if (config.useTls && config.serverPort != 443) {
                        addCand(edgeIpv6, 443, bestSni, "auto-clean-cdn-v6-443")
                    }
                    addCand(edgeIpv6, config.serverPort, bestSni, "auto-clean-cdn-v6")
                }
            }
            if (config.useTls && config.serverPort != 443) {
                for (edgeIp in CLEAN_CDN_ANYCAST_IPS) {
                    addCand(edgeIp, 443, bestSni, "auto-clean-cdn-443")
                }
            }
            for (edgeIp in CLEAN_CDN_ANYCAST_IPS) {
                addCand(edgeIp, config.serverPort, bestSni, "auto-clean-cdn")
            }
            if (!preferIpv6 && allowIpv6Fallback && canUseIpv6) {
                // Fix-12 (Log-13): on a live dual-stack wire where IPv4 merely wins the RTT race
                // (carrier sense: DUAL_PREFER_V4), v6 edges used to be appended *after* every v4
                // edge — and this list is only ever walked in order, so a perfectly dialable v6
                // CDN edge was effectively never tried. That is why MCI users reported needing
                // `vlessIpv6Pin=FORCE_ON` by hand even though the sense layer already reported
                // `ipv6_wire_reachable=true`. Interleaving puts one v6 edge directly behind each
                // v4 edge: v4 keeps its priority (still first, still the majority).
                var v6Idx = 0
                for (edgeIp in CLEAN_CDN_ANYCAST_IPS) {
                    if (config.useTls && config.serverPort != 443) {
                        addCand(edgeIp, 443, bestSni, "auto-clean-cdn-443")
                    }
                    addCand(edgeIp, config.serverPort, bestSni, "auto-clean-cdn")
                    val edgeIpv6 = CLEAN_CDN_ANYCAST_IPV6.getOrNull(v6Idx++) ?: continue
                    addCand(edgeIpv6, config.serverPort, bestSni, "auto-clean-cdn-v6")
                }
                while (v6Idx < CLEAN_CDN_ANYCAST_IPV6.size) {
                    val edgeIpv6 = CLEAN_CDN_ANYCAST_IPV6[v6Idx++]
                    if (config.useTls && config.serverPort != 443) {
                        addCand(edgeIpv6, 443, bestSni, "auto-clean-cdn-v6-443")
                    }
                    addCand(edgeIpv6, config.serverPort, bestSni, "auto-clean-cdn-v6")
                }
            }
        }

        return out
    }

    fun start(
        listenHost: String = "127.0.0.1",
        preferredPort: Int = 0,
        requireSocksAuth: Boolean = false,
        reservedPorts: Set<Int> = emptySet(),
        httpProxyPort: Int = 0
    ): Result<Int> = synchronized(lifecycleLock) {
        if (running.get()) {
            Result.failure(IllegalStateException("VLESS-WS session is already running"))
        } else {
            runCatching {
                startInternal(listenHost, preferredPort, requireSocksAuth, reservedPorts, httpProxyPort)
            }.onFailure {
                runCatching { stopResourcesInternal() }
            }
        }
    }

    private fun startInternal(
        listenHost: String,
        preferredPort: Int,
        requireSocksAuth: Boolean,
        reservedPorts: Set<Int>,
        httpProxyPort: Int
    ): Int = VlessListenerEngine.startInternal(listenHost, preferredPort, requireSocksAuth, reservedPorts, httpProxyPort, listenerDeps())

    /**
     * Performs a fast Happy-Eyeballs staggered E2E verification (`0-RTT VLESS TCP -> generate_204`)
     * across `buildDialCandidates()` (up to 4 top candidates, 300ms stagger) so dirty `@address` IPs
     * or mismatched SNIs heal automatically in < 1.5s, while dead/blocked configs fail fast so
     * `Shroudly -> Aether` can take over seamlessly.
     */
    fun verifyHandshakeRttMs(): Result<Long> = runCatching {
        if (!running.get() || Thread.currentThread().isInterrupted) {
            throw InterruptedException("VLESS verification cancelled")
        }
        val probeTimeoutMs = connectTimeoutMs.coerceIn(3_500, 6_500)

        // Live mid-session watchdog checks (`verifiedOnce == true`) verify the active endpoint first
        // without spraying parallel 300ms-staggered handshakes at secondary/dirty candidates whenever
        // mobile cellular RTT exceeds 300ms! If the active endpoint actually fails, fall through to
        // full multi-candidate Happy-Eyeballs recovery.
        if (verifiedOnce.get()) {
            val activeCand = resolvePrimaryDialCandidate()
            val liveCheck = runCatching { probeCandidateE2E(activeCand, probeTimeoutMs) }
            if (liveCheck.isSuccess && running.get()) {
                val rtt = liveCheck.getOrThrow()
                if (warmPoolEnabled && !standbyMode.get()) {
                    triggerWarmReplenishAsync()
                }
                LogBuffer.append(
                    "INFO",
                    "[VLESS-WS] E2E verified in ${rtt}ms via ${activeCand.dialHost}:${activeCand.dialPort} [${activeCand.label}] (${config.remark})"
                )
                return@runCatching rtt
            }
        }

        val candidates = buildDialCandidates().take(MAX_PROBE_CANDIDATES)
        check(candidates.isNotEmpty()) { "No VLESS dial candidates available" }

        // When an explicit `clean-override` is configured (e.g. just selected by VLESS-CleanScan),
        // verify it directly first so 300ms cellular jitter never lets `clean-backup-1` clobber
        // the #1 verified Clean IP before user traffic even starts (`BUG-2026-124`)!
        val firstCand = candidates.first()
        var raceCandidates = candidates
        if (firstCand.label == "clean-override" && !isCandidateEvicted(candidateSignature(firstCand))) {
            val cleanFirstCheck = runCatching {
                probeCandidateE2E(firstCand, minOf(probeTimeoutMs, 2_800))
            }
            if (cleanFirstCheck.isSuccess && running.get()) {
                val rtt = cleanFirstCheck.getOrThrow()
                selectedCandidate.set(firstCand)
                verifiedOnce.set(true)
                if (warmPoolEnabled && !standbyMode.get()) {
                    triggerWarmReplenishAsync()
                }
                LogBuffer.append(
                    "INFO",
                    "[VLESS-WS] E2E verified in ${rtt}ms via ${firstCand.dialHost}:${firstCand.dialPort} [${firstCand.label}] (${config.remark})"
                )
                return@runCatching rtt
            }
            if (candidates.size > 1) {
                raceCandidates = candidates.drop(1)
            } else {
                throw (cleanFirstCheck.exceptionOrNull() ?: IOException("VLESS clean-override failed verification"))
            }
        }

        val winnerRef = AtomicReference<Pair<VlessDialCandidate, Long>?>(null)
        val lastErrRef = AtomicReference<Throwable?>(null)
        val doneLatch = CountDownLatch(1)
        val remaining = AtomicInteger(raceCandidates.size)

        val probeThreads = raceCandidates.mapIndexed { idx, cand ->
            Thread(null, {
                try {
                    if (idx > 0) {
                        val shouldExit = doneLatch.await(idx * 300L, TimeUnit.MILLISECONDS)
                        if (shouldExit || winnerRef.get() != null || !running.get() || Thread.currentThread().isInterrupted) {
                            return@Thread
                        }
                    }
                    if (!running.get() || Thread.currentThread().isInterrupted) return@Thread
                    val rtt = probeCandidateE2E(cand, probeTimeoutMs)
                    if (winnerRef.compareAndSet(null, cand to rtt)) {
                        doneLatch.countDown()
                    }
                } catch (t: Throwable) {
                    lastErrRef.set(t)
                } finally {
                    if (remaining.decrementAndGet() <= 0) {
                        doneLatch.countDown()
                    }
                }
            }, "vless-probe-$idx", WORKER_STACK_BYTES).apply {
                isDaemon = true
                uncaughtExceptionHandler = SAFE_UNCAUGHT_HANDLER
                start()
            }
        }

        val totalWaitMs = probeTimeoutMs.toLong() + (raceCandidates.size - 1) * 300L + 400L
        try {
            doneLatch.await(totalWaitMs, TimeUnit.MILLISECONDS)
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
            abortOutboundProbes()
            probeThreads.forEach { it.interrupt() }
            throw ie
        }

        val winner = winnerRef.get()
        if (winner == null || !running.get()) {
            abortOutboundProbes()
            probeThreads.forEach { it.interrupt() }
            if (!running.get()) {
                throw InterruptedException("VLESS session stopped during verification")
            }
            throw (lastErrRef.get() ?: IOException("All VLESS dial candidates failed verification"))
        }

        val (bestCand, rtt) = winner
        selectedCandidate.set(bestCand)
        verifiedOnce.set(true)
        if (warmPoolEnabled && !standbyMode.get()) {
            triggerWarmReplenishAsync()
        }
        LogBuffer.append(
            "INFO",
            "[VLESS-WS] E2E verified in ${rtt}ms via ${bestCand.dialHost}:${bestCand.dialPort} [${bestCand.label}] (${config.remark})"
        )
        rtt
    }.onFailure { err ->
        val msg = err.message ?: err.javaClass.simpleName
        lastError = msg
        if (!running.get() || err is InterruptedException) {
            LogBuffer.append("DEBUG", "[VLESS-WS] Verification cancelled: $msg")
        } else {
            LogBuffer.append("ERROR", "[VLESS-WS] Verification failed: $msg")
        }
    }

    /**
     * Measures `(wsUpgradeMs, totalVlessE2eRttMs)` for a single [candidate] over either Direct ISP
     * (`shroudlyFrontPort <= 0` with `protectSocket` + `ClientHelloSplitSocket`) or an active
     * pre-VLESS tunnel (`127.0.0.1:shroudlyFrontPort`).
     */
    internal fun measureCandidateForScanner(
        candidate: VlessDialCandidate,
        timeoutMs: Int
    ): Pair<Long, Long> {
        val firstAttempt = runCatching {
            measureSingleTargetOverCandidate(
                candidate = candidate,
                targetHost = "connectivitycheck.gstatic.com",
                targetPort = 80,
                payload = PROBE_HTTP_204_BYTES,
                timeoutMs = timeoutMs,
                sustainedMultiPacket = true
            )
        }
        if (firstAttempt.isSuccess) return firstAttempt.getOrThrow()

        val err = firstAttempt.exceptionOrNull()!!
        val msg = err.message.orEmpty()
        if (msg.contains("response header") || msg.contains("EOF")) {
            return measureSingleTargetOverCandidate(
                candidate = candidate,
                targetHost = "www.gstatic.com",
                targetPort = 443,
                payload = PROBE_HTTPS_443_BYTES,
                timeoutMs = timeoutMs,
                sustainedMultiPacket = true
            )
        }
        throw err
    }

    private fun measureSingleTargetOverCandidate(
        candidate: VlessDialCandidate,
        targetHost: String,
        targetPort: Int,
        payload: ByteArray,
        timeoutMs: Int,
        sustainedMultiPacket: Boolean
    ): Pair<Long, Long> {
        val vlessHdr = VlessWire.encodeRequestHeader(
            uuidBytes = config.uuidBytes,
            command = VlessWire.CMD_TCP,
            targetHost = targetHost,
            targetPort = targetPort,
            wireVersion = config.wireVersion
        )
        val firstChunk = ByteArray(vlessHdr.size + payload.size)
        System.arraycopy(vlessHdr, 0, firstChunk, 0, vlessHdr.size)
        System.arraycopy(payload, 0, firstChunk, vlessHdr.size, payload.size)

        val tStart = System.nanoTime()
        val ws = openVlessWebSocket(
            earlyDataPayload = null,
            candidateOverride = candidate,
            timeoutOverrideMs = timeoutMs
        )
        val wsUpgradeMs = ((System.nanoTime() - tStart) / 1_000_000L).coerceAtLeast(1L)
        try {
            val tStreamReq = System.nanoTime()
            val wsIn = ws.payloadInputStream
            val pacingNs = if (sustainedMultiPacket) {
                // LN-10: Sustained multi-packet post-handshake verification (> 6 TCP packets in both
                // C->S and S->C directions BEFORE "\r\n\r\n" finishes) while keeping 100% of VLESS
                // header intact in Frame #1 (`BUG-2026-017`) and subtracting local pacing from RTT!
                ws.sendSustainedScannerProbeBurst(firstChunk, vlessHdr.size)
            } else {
                ws.sendInitialVlessTcpBurst(
                    combinedFirst = firstChunk,
                    vlessHeaderLen = vlessHdr.size,
                    allowMicroJitter = false
                )
                0L
            }
            if (!VlessWire.consumeResponseHeader(wsIn, config.wireVersion)) {
                throw IOException("VLESS server closed without response header (${candidate.label})")
            }
            if (sustainedMultiPacket) {
                verifySustainedHttpProbeResponse(wsIn, candidate.label, if (targetPort == 443) 400 else 204)
            } else {
                val head = ByteArray(2)
                readExact(wsIn, head, 0, 2)
            }
            val elapsedNetNs = (System.nanoTime() - tStreamReq - pacingNs).coerceAtLeast(1_000_000L)
            val streamRttMs = (elapsedNetNs / 1_000_000L).coerceAtLeast(1L)
            if (candidateSignature(candidate) == candidateSignature(resolvePrimaryDialCandidate())) {
                consecutivePrimaryDialFailures.set(0)
                notePrimaryEndpointSuccess()
            }
            ws.sendCloseQuietly()
            // The scanner ranks complete setup, not just the last request on an already-open WS.
            return wsUpgradeMs to (wsUpgradeMs + streamRttMs)
        } finally {
            runCatching { ws.close() }
        }
    }

    /**
     * LN-10: Reads the HTTP response status line + headers up to `\r\n\r\n` (bounded at 2 KB),
     * confirming genuine HTTP status delivery past the 6-packet freeze ceiling AND draining the
     * response header cleanly so closing the socket never leaves unread bytes in `sk_receive_queue`.
     */
    internal fun verifySustainedHttpProbeResponse(wsIn: InputStream, label: String, expectedStatus: Int = 204) {
        val statusPrefix = ByteArray(12)
        readExact(wsIn, statusPrefix, 0, statusPrefix.size)
        val statusHead = String(statusPrefix, Charsets.ISO_8859_1)
        if (!(statusHead.startsWith("HTTP/1.0 ") || statusHead.startsWith("HTTP/1.1 ")) ||
            statusHead.substring(9, 12).toIntOrNull() != expectedStatus
        ) {
            throw IOException("Unexpected HTTP probe status ($label); expected $expectedStatus")
        }
        // A prefix or half a header is not proof of an HTTP response. Keep a strict byte cap.
        var state = 0
        var scanned = 0
        while (scanned < 2_048 && state < 4) {
            val b = wsIn.read()
            if (b < 0) throw EOFException("Truncated HTTP probe response header ($label)")
            scanned++
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> 4
                b == '\r'.code -> 1
                else -> 0
            }
        }
        if (state != 4) throw IOException("HTTP probe response header exceeds 2048 bytes ($label)")
    }

    private fun probeCandidateE2E(candidate: VlessDialCandidate, timeoutMs: Int): Long {
        val first = runCatching {
            measureSingleTargetOverCandidate(
                candidate = candidate,
                targetHost = "connectivitycheck.gstatic.com",
                targetPort = 80,
                payload = PROBE_HTTP_204_BYTES,
                timeoutMs = timeoutMs,
                sustainedMultiPacket = false
            )
        }
        if (first.isSuccess) return first.getOrThrow().second

        val port80Err = first.exceptionOrNull()!!
        // If the WebSocket handshake itself failed (e.g. dirty IP, TLS reset, HTTP 403/400), fail fast;
        // if WS upgraded cleanly (`101`) and only outbound port 80 was blocked on the VPS, retry over 443!
        val msg = port80Err.message.orEmpty()
        if (msg.contains("response header") || msg.contains("EOF")) {
            return measureSingleTargetOverCandidate(
                candidate = candidate,
                targetHost = "www.gstatic.com",
                targetPort = 443,
                payload = PROBE_HTTPS_443_BYTES,
                timeoutMs = timeoutMs,
                sustainedMultiPacket = false
            ).second
        }
        throw port80Err
    }

    fun stop() = synchronized(lifecycleLock) {
        stopResourcesInternal()
    }

    private fun stopResourcesInternal() {
        running.set(false)
        // `BUG-2026-232`: a probe session has no listener to tear down, so `running=false` alone
        // would leave it "live" forever. Mark it stopped so in-flight dials abort promptly.
        stopped.set(true)
        probeAbortEpoch.incrementAndGet()
        drainWarmPool("session-stop")
        closeAllPersistentUdpStreams()
        runCatching { serverSocket?.close() }
        serverSocket = null
        boundSocksPort = 0
        runCatching { httpServerSocket?.close() }
        httpServerSocket = null
        boundHttpPort = 0
        sessionAuth = null
        for (s in outboundSockets) {
            runCatching { s.shutdownOutput() }
            runCatching { s.close() }
        }
        outboundSockets.clear()
        for (s in clientSockets) {
            runCatching { s.close() }
        }
        clientSockets.clear()
        for (u in udpRelaySockets) {
            runCatching { u.close() }
        }
        udpRelaySockets.clear()
        runCatching { warmPoolExecutor?.shutdownNow() }
        runCatching { dialRacePool?.shutdownNow() }
        runCatching { workerPool?.shutdownNow() }
        runCatching { downlinkPool?.shutdownNow() }
        warmPoolExecutor = null
        dialRacePool = null
        workerPool = null
        downlinkPool = null
        acceptThread?.interrupt()
        acceptThread = null
        httpAcceptThread?.interrupt()
        httpAcceptThread = null
        LogBuffer.append("INFO", "[VLESS-WS] Session stopped cleanly")
    }

    private fun handleClientSocket(
        client: Socket,
        auth: Socks5Auth?,
        downPool: ThreadPoolExecutor
    ) = VlessRelayEngine.handleClientSocket(client, auth, downPool, relayDeps())

    private fun isBlockedHost(host: String): Boolean {
        if (host.isEmpty()) return false
        val blocked = runCatching { adBlockMatcher?.invoke(host) == true }.getOrDefault(false)
        if (blocked) {
            adBlockedCount.incrementAndGet()
        }
        return blocked
    }

    private fun isDirectBypassHost(host: String): Boolean =
        ShroudlyAdBlocker.shouldBypassDirectDomain(
            rawHost = host,
            bypassDomesticIr = bypassDomesticIr,
            directDomains = directDomains
        )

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

    private fun relayTcpDirect(
        client: Socket,
        clientIn: BufferedInputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        initialAppBytes: ByteArray,
        downPool: ThreadPoolExecutor,
        pollTimeoutMs: Int,
        maxIdleNs: Long
    ) = VlessRelayEngine.relayTcpDirect(client, clientIn, clientOut, targetHost, targetPort, initialAppBytes, downPool, pollTimeoutMs, maxIdleNs, relayDeps())

    private fun relayTcpToVless(
        client: Socket,
        clientIn: BufferedInputStream,
        clientOut: OutputStream,
        targetHost: String,
        targetPort: Int,
        preReadBytes: ByteArray?,
        downPool: ThreadPoolExecutor
    ) = VlessRelayEngine.relayTcpToVless(client, clientIn, clientOut, targetHost, targetPort, preReadBytes, downPool, relayDeps())

    private fun consumeResponseHeaderWithDeadline(
        wsIn: InputStream,
        deadlineNs: Long
    ): Boolean = VlessRelayEngine.consumeResponseHeaderWithDeadline(wsIn, deadlineNs, relayDeps())

    private fun handleSocks5UdpAssociate(
        tcpControl: Socket,
        tcpIn: InputStream,
        tcpOut: OutputStream,
        downPool: ThreadPoolExecutor
    ) {
        val udpSock = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        udpSock.soTimeout = 1_500
        udpRelaySockets.add(udpSock)

        val clientUdpAddr = AtomicReference<InetSocketAddress?>(null)
        val lastUdpActivityMs = AtomicLong(System.currentTimeMillis())
        val inFlightUdp = Semaphore(MAX_CONCURRENT_UDP_PER_ASSOC)
        val udpSendLock = Any()
        val idleReapedByUs = AtomicBoolean(false)
        val relayedAnyDatagram = AtomicBoolean(false)
        val onlyDnsRelayed = AtomicBoolean(true)
        val persistentUdp = PersistentUdpAssociation(
            udpSock = udpSock,
            udpSendLock = udpSendLock,
            clientUdpAddr = clientUdpAddr,
            lastUdpActivityMs = lastUdpActivityMs
        )

        fun effectiveAssociationIdleMs(): Long = when {
            persistentUdpEnabled -> persistentUdpIdleMs
            relayedAnyDatagram.get() && onlyDnsRelayed.get() -> DNS_UDP_IDLE_MS
            else -> MAX_UDP_IDLE_MS
        }

        try {
            val localPort = udpSock.localPort
            val reply = byteArrayOf(
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                ((localPort ushr 8) and 0xff).toByte(),
                (localPort and 0xff).toByte()
            )
            tcpOut.write(reply)
            tcpOut.flush()

            downPool.execute {
                val pktBuf = ByteArray(4_096)
                while (running.get() && !udpSock.isClosed && !tcpControl.isClosed) {
                    val associationIdleMs = effectiveAssociationIdleMs()
                    if (System.currentTimeMillis() - lastUdpActivityMs.get() > associationIdleMs) {
                        idleReapedByUs.set(true)
                        runCatching { tcpControl.close() }
                        break
                    }
                    val dgram = DatagramPacket(pktBuf, pktBuf.size)
                    try {
                        udpSock.receive(dgram)
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (_: Throwable) {
                        break
                    }
                    val len = dgram.length
                    if (len < 10) continue
                    if (pktBuf[0].toInt() != 0 || pktBuf[1].toInt() != 0 || pktBuf[2].toInt() != 0) continue

                    val parsed = parseSocksUdpHeader(pktBuf, len) ?: continue
                    val (dstHost, dstPort, hdrLen) = parsed
                    val payloadLen = len - hdrLen
                    if (payloadLen <= 0) continue
                    // Drop QUIC/HTTP3 (UDP 443 & 80) in 0ms so apps (Instagram Proxygen / Chrome)
                    // fall back to TCP+TLS immediately. Critically, `hev-socks5-tunnel` opens one
                    // dedicated `SOCKS5 UDP ASSOCIATE` per UDP flow: if this association has never
                    // relayed valid traffic, tear down `tcpControl` immediately (<1ms) instead of
                    // holding a `udpAssocPermits` slot for 18-60s and starving DNS (`UDP:53`)!
                    if (dropQuicOnWs && (dstPort == 443 || dstPort == 80 || (!persistentUdpEnabled && dstPort != 53))) {
                        if (!relayedAnyDatagram.get()) {
                            idleReapedByUs.set(true)
                            runCatching { tcpControl.close() }
                            break
                        }
                        continue
                    }
                    if (!VlessWire.isIpLiteral(dstHost) && isBlockedHost(dstHost)) continue

                    relayedAnyDatagram.set(true)
                    if (dstPort != 53) {
                        onlyDnsRelayed.set(false)
                    }
                    lastUdpActivityMs.set(System.currentTimeMillis())
                    clientUdpAddr.set(InetSocketAddress(dgram.address, dgram.port))

                    val payload = pktBuf.copyOfRange(hdrLen, len)
                    if (!inFlightUdp.tryAcquire()) {
                        if (persistentUdpEnabled) notePersistentUdpCapacityDrop("association-inflight")
                        continue
                    }

                    val dispatchPool = workerPool ?: downPool
                    val dispatched = try {
                        dispatchPool.execute {
                            try {
                                bytesUp.addAndGet(payload.size.toLong())
                                if (!VlessWire.isIpLiteral(dstHost) && isDirectBypassHost(dstHost)) {
                                    domesticBypassCount.incrementAndGet()
                                    relaySingleUdpDirect(dstHost, dstPort, payload, udpSock, udpSendLock, clientUdpAddr)
                                } else if (persistentUdpEnabled) {
                                    persistentUdp.relay(dstHost, dstPort, payload)
                                } else {
                                    relaySingleUdpViaVless(dstHost, dstPort, payload, udpSock, udpSendLock, clientUdpAddr)
                                }
                            } catch (_: Throwable) {
                            } finally {
                                inFlightUdp.release()
                            }
                        }
                        true
                    } catch (_: Throwable) {
                        false
                    }
                    if (!dispatched) {
                        if (persistentUdpEnabled) notePersistentUdpCapacityDrop("worker-dispatch")
                        inFlightUdp.release()
                    }
                }
            }

            tcpControl.soTimeout = 2_000
            while (running.get()) {
                val r = try {
                    tcpIn.read()
                } catch (_: SocketTimeoutException) {
                    val associationIdleMs = effectiveAssociationIdleMs()
                    if (System.currentTimeMillis() - lastUdpActivityMs.get() > associationIdleMs) break
                    continue
                } catch (se: SocketException) {
                    if (idleReapedByUs.get() || tcpControl.isClosed || !running.get()) break
                    throw se
                }
                if (r < 0) break
            }
        } finally {
            persistentUdp.closeAll()
            udpRelaySockets.remove(udpSock)
            runCatching { udpSock.close() }
        }
    }

    private fun relaySingleUdpDirect(dstHost: String, dstPort: Int, payload: ByteArray, udpSock: DatagramSocket, udpSendLock: Any, clientUdpAddr: AtomicReference<InetSocketAddress?>) = VlessUdpRelay.relayDirect(dstHost,dstPort,payload,udpSock,udpSendLock,clientUdpAddr,protectDirectDatagramSocket,{h->resolveCleanDomainIp(h)}, {h,p,b->buildSocksUdpDatagram(h,p,b)}, bytesDown)

    private fun openPersistentUdpWebSocket(firstChunk: ByteArray): VlessWebSocketConnection = VlessUdpRelay.openPersistentUdp(firstChunk, {tm,d->acquireOrOpenVlessWebSocket(tm,d)}, {e,c,tm->openVlessWebSocket(e,c,tm)})

    private fun relaySingleUdpViaVless(dstHost: String, dstPort: Int, payload: ByteArray, udpSock: DatagramSocket, udpSendLock: Any, clientUdpAddr: AtomicReference<InetSocketAddress?>) = VlessUdpRelay.relayViaVless(dstHost,dstPort,payload,udpSock,udpSendLock,clientUdpAddr,config,{shouldSuppressUpgradeEarlyData()},{m,c->eligibleVlessEarlyData(m,c)},{resolvePrimaryDialCandidate()},{e,c,tm->openVlessWebSocket(e,c,tm)},{h,p,b->buildSocksUdpDatagram(h,p,b)},bytesDown,{inp,dst,off,len->readExact(inp,dst,off,len)})

    private fun candidateSignature(cand: VlessDialCandidate): String = candidateManager.candidateSignature(cand)

    internal fun resolvePrimaryDialCandidate(): VlessDialCandidate = candidateManager.resolvePrimary()

    internal fun resolveSecondarySpreadCandidate(
        primary: VlessDialCandidate = resolvePrimaryDialCandidate(),
        nowMs: Long = System.currentTimeMillis()
    ): VlessDialCandidate? = candidateManager.resolveSecondary(primary, nowMs)

    internal fun selectStreamDialCandidate(
        nowMs: Long = System.currentTimeMillis()
    ): Pair<VlessDialCandidate, Boolean> = candidateManager.selectForStream(nowMs)

    /**
     * `ParcelFileDescriptor.fromSocket()` needs a live descriptor. A newly
     * allocated Java Socket may not create its OS fd until bind/connect, so for
     * an embedded strategy bind the wildcard local address first; that is the
     * same implicit bind TCP would do at connect(), but lets protection and the
     * OP_MSS clamp run on the real descriptor before the SYN.
     */
    private fun bindDirectSocketForEmbeddedDesync(socket: Socket) =
        VlessDesyncEngine.bindDirectSocketForEmbeddedDesync(socket, config.usesEmbeddedDesync)

    private fun connectWanSocketWithHalfOpenGate(
        sock: Socket,
        targetAddr: InetSocketAddress,
        timeoutMs: Int,
        desyncPreset: Int = -1,
        desyncDsl: String = ""
    ) = VlessDesyncEngine.connectWanSocketWithHalfOpenGate(
        sock, targetAddr, timeoutMs, desyncPreset, desyncDsl,
        usesDeception = config.usesDeception,
        deceptionDsl = config.deceptionDsl,
        halfOpenLimiter = halfOpenLimiter,
        isLive = { isLive() },
        onThrottled = { halfOpenThrottledCount.incrementAndGet() }
    )

    /**
     * Adaptive TLS flavor learning only describes the unsplit/OOB/record-split wrapper. When the
     * embedded Shroudly arsenal owns the first flight, caching RECORD_SPLIT would mislabel its
     * success and could bias a later non-embedded session for the same SNI.
     */
    private fun recordTlsFlavorOutcomeUnlessEmbedded(
        scopeKey: String,
        flavor: TlsHandshakeFlavor,
        succeeded: Boolean
    ) {
        if (!VlessDesyncEngine.shouldRecordTlsFlavor(config.usesEmbeddedDesync)) return
        recordAdaptiveTlsFlavorOutcome(scopeKey, flavor, succeeded)
    }

    private fun effectiveWarmTargetCount(): Int =
        VlessDesyncEngine.effectiveWarmTargetCount(wifiModemGuardActive, throughputLoadSpreader.isActive())

    private fun effectiveStaggerDelayMs(): Long =
        VlessDesyncEngine.effectiveStaggerDelayMs(staggerDelayOverrideMs, shroudlyFrontPort, cleanEndpointOverride, wifiModemGuardActive)

    private fun warmDeps() = VlessWarmPoolManager.WarmDeps(warmWsQueue,warmTransportQueue,warmerInFlight,warmPoolExecutor,{running.get()},{warmPoolEnabled},{standbyMode.get()},{effectiveWarmTargetCount()},{currentWarmPoolCount()},{resolvePrimaryDialCandidate()},{c,t->resolveSecondarySpreadCandidate(c,t)},{c->candidateSignature(c)},{tp,now->throughputLoadSpreader.sampleAndCheckActive(tp,now)},bytesUp,bytesDown,warmReplenishTurn,socketPollTimeoutMs,maxWarmWsIdleMs,maxWarmTlsIdleMs,{age->noteEarlyIdleWsClose(age)},{c,s->dialWarmFullWsEntry(c,s)},{c,s->dialWarmTransportEntry(c,s)},{warmPoolModeRef.get()})
    private fun warmDialDeps() = VlessWarmDialer.WarmDialDeps({c, d, tm, a, tr->dialSingleWebSocket(c,d,tm,a,tr)}, connectTimeoutMs, {probeAbortEpoch.get()}, {isLive()}, shroudlyFrontPort, upstreamSocksAuth, {h,p->resolveDirectSocketAddress(h,p)}, {s->bindDirectSocketForEmbeddedDesync(s)}, protectSocket, {s,a,tm,pr,dsl->connectWanSocketWithHalfOpenGate(s,a,tm,pr,dsl)},{raw,h,p,sni,tm,f,r->wrapWithTlsWithEchRecovery(raw,h,p,sni,tm,f,r)},{k,m,now,e->buildTlsFlavorLadder(k,m,now,e)},{k->hasCachedAdaptiveTlsFlavor(k)},{k,f,s->recordTlsFlavorOutcomeUnlessEmbedded(k,f,s)},{e->isRetriableTlsDpiInterference(e)}, outboundSockets, config)
    private fun relayDeps() = VlessRelayEngine.RelayDeps(
        config = config,
        shroudlyFrontPort = shroudlyFrontPort,
        connectTimeoutMs = connectTimeoutMs,
        socketPollTimeoutMs = socketPollTimeoutMs,
        streamMaxIdleMs = streamMaxIdleMs,
        wsObfsPaddingEnabled = { wsObfsPaddingEnabled },
        isRunning = { running.get() },
        isLive = { isLive() },
        outboundSockets = outboundSockets,
        bytesUp = bytesUp,
        bytesDown = bytesDown,
        activeStreams = activeStreams,
        totalStreams = totalStreams,
        domesticBypassCount = domesticBypassCount,
        adBlockedCount = adBlockedCount,
        adBlockMatcher = adBlockMatcher,
        bypassDomesticIr = bypassDomesticIr,
        directDomains = directDomains,
        protectDirectSocket = protectDirectSocket,
        resolveCleanDomainIp = { h -> resolveCleanDomainIp(h) },
        connectWan = { s, a, tm, pr, dsl -> connectWanSocketWithHalfOpenGate(s, a, tm, pr, dsl) },
        streamSlots = streamSlots,
        candidateSignature = { c -> candidateSignature(c) },
        resolvePrimary = { resolvePrimaryDialCandidate() },
        recordPrimaryFailure = { c -> recordPrimaryDialFailureAndMaybePromote(c) },
        notePrimarySuccess = { notePrimaryEndpointSuccess() },
        noteEarlyIdle = { age -> noteEarlyIdleWsClose(age) },
        notePostPayload = { notePostPayloadUpstreamClose() },
        wanFamilyOf = { addr -> wanFamilyOf(addr) },
        onStreamOutcome = { onStreamOutcome },
        acquireOrOpen = { tm, data ->
            val acq = acquireOrOpenVlessWebSocket(tm, data)
            VlessRelayEngine.Acquisition(acq.ws, acq.fromWarmPool, acq.earlyDataSent, acq.candidate, acq.warmAgeMs)
        },
        openWs = { payload, cand, tm -> openVlessWebSocket(payload, cand, tm) },
        consecutiveFailures = consecutivePrimaryDialFailures,
        earlyDataFrozen = earlyDataFrozenOnUpstream,
        handleUdpAssociate = { sock, inp, out, pool -> handleSocks5UdpAssociate(sock, inp, out, pool) },
        udpAssocPermits = udpAssocPermits
    )
    private fun listenerDeps() = VlessListenerEngine.ListenerDeps(
        config = config,
        shroudlyFrontPort = shroudlyFrontPort,
        upstreamLabel = upstreamLabel,
        persistentUdpEnabled = { persistentUdpEnabled },
        persistentUdpIdleMs = persistentUdpIdleMs,
        dropQuicOnWs = dropQuicOnWs,
        bypassDomesticIr = bypassDomesticIr,
        directDomains = directDomains,
        startupStageHook = startupStageHook,
        running = running,
        acceptLoopDied = acceptLoopDied,
        rejectedStreams = rejectedStreams,
        lastDialOkAtMs = lastDialOkAtMs,
        evictedStreams = evictedStreams,
        streamSlots = streamSlots,
        persistentUdpHealthLock = persistentUdpHealthLock,
        setLastHealthLine = { s -> lastPersistentUdpHealthLine = s },
        getBoundSocksPort = { boundSocksPort },
        setBoundSocksPort = { v -> boundSocksPort = v },
        setServerSocket = { v -> serverSocket = v },
        setSessionAuth = { v -> sessionAuth = v },
        setWorkerPool = { v -> workerPool = v },
        setDownlinkPool = { v -> downlinkPool = v },
        setWarmPoolExecutor = { v -> warmPoolExecutor = v },
        setDialRacePool = { v -> dialRacePool = v },
        setHttpServerSocket = { v -> httpServerSocket = v },
        setBoundHttpPort = { v -> boundHttpPort = v },
        setHttpAcceptThread = { v -> httpAcceptThread = v },
        setAcceptThread = { v -> acceptThread = v },
        getClientSocketsAdd = { s -> clientSockets.add(s) },
        getClientSocketsRemove = { s -> clientSockets.remove(s) },
        resolvedDialTarget = { resolvedDialTarget() },
        handleClientSocket = { s, a, p -> handleClientSocket(s, a, p) },
        submitStreamTask = { p, t -> submitStreamTask(p, t) },
        noteAcceptLoopDied = { s -> noteAcceptLoopDied(s) },
        noteRejectedStream = { s -> noteRejectedStream(s) }
    )

    /**
     * Records a connection that never reached the tunnel because both pools were full, and says so
     * in the console instead of dropping it silently (`BUG-2026-038`).
     *
     * Logging is throttled to the first occurrence and every 64th after it, so a saturated pool
     * cannot flood the ring buffer while the condition lasts.
     */
    private fun noteRejectedStream(stage: String) = VlessStreamPoolManager.noteRejected(stage, rejectedStreams, activeStreams) { lvl, msg -> LogBuffer.append(lvl, msg) }

    /**
     * Closes the registered stream that has been silent the longest so its worker thread can serve
     * a connection that is actually waiting (`BUG-2026-038`, `BUG-2026-040`).
     *
     * Only called under pressure. A stream that moved bytes in either direction within the last
     * [MIN_EVICT_IDLE_NS] is never a candidate, so an active download or upload cannot be reclaimed.
     */
    private fun reclaimIdleStream(stage: String): Boolean = VlessStreamPoolManager.reclaimIdle(stage, streamSlots, evictedStreams, { lvl, msg -> LogBuffer.append(lvl, msg) }, MIN_EVICT_IDLE_NS)

    /**
     * Hands a freshly accepted local connection to the relay pool.
     *
     * With a full pool the connection used to sit in the queue without ever being read — the app
     * saw a successful connect and then no data at all until its own timeout (`BUG-2026-040`). The
     * pool is a hard ceiling (one thread per stream for the whole life of the stream), so the only
     * useful move at that point is to give the slot to the connection that is waiting: the
     * longest-idle stream is closed, its thread returns, and the submit is retried.
     *
     * Everything stays bounded: at most [MAX_EVICTIONS_PER_CONNECTION] reclaims and
     * [MAX_EVICT_WAIT_STEPS] * [EVICT_WAIT_STEP_MS] of waiting, then the previous behaviour
     * (reject + counter) is kept.
     */
    private fun submitStreamTask(pool: ThreadPoolExecutor, task: Runnable): Boolean = VlessStreamPoolManager.submitWithReclaim(pool, task, streamSlots, evictedStreams, { lvl, msg -> LogBuffer.append(lvl, msg) }, MIN_EVICT_IDLE_NS, MAX_EVICTIONS_PER_CONNECTION, EVICT_WAIT_STEP_MS, MAX_EVICT_WAIT_STEPS)
    private fun tryExecute(pool: ThreadPoolExecutor, task: Runnable): Boolean = try { pool.execute(task); true } catch (_: Throwable) { false }
    private fun waitForPoolSpace(pool: ThreadPoolExecutor): Boolean { repeat(MAX_EVICT_WAIT_STEPS) { if (pool.queue.remainingCapacity() > 0 || pool.activeCount < pool.maximumPoolSize) return true; try { Thread.sleep(EVICT_WAIT_STEP_MS) } catch (ie: InterruptedException) { Thread.currentThread().interrupt(); return false } }; return pool.queue.remainingCapacity() > 0 || pool.activeCount < pool.maximumPoolSize }

    /**
     * A local listener loop ended while the session was never asked to stop. That makes the whole
     * session deaf while `isRunning` keeps answering true (`BUG-2026-039`).
     */
    private fun noteAcceptLoopDied(stage: String) {
        lastError = "Local VLESS listener closed unexpectedly ($stage)"
        if (acceptLoopDied.compareAndSet(false, true)) {
            LogBuffer.append(
                "WARN",
                "[VLESS-WS] Accept loop died ($stage) while the session is still marked running — " +
                    "new connections will never be served until it is restarted"
            )
        }
    }

    private fun noteEarlyIdleWsClose(ageMs: Long) {
        warmPoolEarlyEvictions.incrementAndGet()
        if (!config.desyncAuto && config.tlsRecordSplitMode != TlsRecordSplitMode.ENGINE &&
            ageMs < shortHandshakeDetectMs &&
            warmPoolModeRef.compareAndSet(VlessWarmPoolMode.FULL_WS_0RTT, VlessWarmPoolMode.PRE_TLS_WARM)
        ) {
            LogBuffer.append(
                "INFO",
                "[VLESS-WS] Server closed idle WS after ${ageMs}ms — switched warm pool to PRE_TLS_WARM"
            )
        }
    }

    private fun peekTransportIdleAlive(entry: WarmTransportEntry): Boolean {
        val sock = entry.transportSocket
        if (entry.rawSocket.isClosed ||
            sock.isClosed ||
            !sock.isConnected ||
            sock.isInputShutdown ||
            sock.isOutputShutdown
        ) {
            return false
        }
        return try {
            sock.soTimeout = 1
            entry.bufferedIn.mark(4)
            val b = try {
                entry.bufferedIn.read()
            } catch (_: SocketTimeoutException) {
                return true
            }
            if (b < 0) {
                false
            } else {
                entry.bufferedIn.reset()
                true
            }
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { sock.soTimeout = connectTimeoutMs }
        }
    }

    private fun shouldSuppressUpgradeEarlyData(): Boolean {
        if (consecutivePrimaryDialFailures.get() > 0 || earlyDataFrozenOnUpstream.get()) return true
        // On Direct ISP TLS links with GP-01 anti-DPI slicing enabled, sending a 1.5–2.1 KB Base64URL
        // `Sec-WebSocket-Protocol` header skips post-101 multi-frame slicing + PING padding and hits
        // Iran's stateful 6-packet post-handshake connection freeze (`LN-10`) & ProxyIP header limits!
        return shroudlyFrontPort <= 0 && config.useTls && wsObfsPaddingEnabled
    }

    private fun acquireOrOpenVlessWebSocket(
        timeoutOverrideMs: Int = connectTimeoutMs,
        initialVlessData: ByteArray? = null
    ): WebSocketAcquisition {
        val activePrimary = resolvePrimaryDialCandidate()
        // Health is updated only after a usable warm or cold WebSocket has actually been acquired.
        // A failed dial must leave the previous success timestamp untouched.
        if (warmPoolEnabled && !standbyMode.get() && running.get()) {
            verifiedOnce.set(true)
            val targetSig = candidateSignature(activePrimary)
            val pollTimeoutMs = socketPollTimeoutMs.coerceAtLeast(50)
            val nowMs = System.currentTimeMillis()

            while (true) {
                val entry = warmWsQueue.pollFirst() ?: break
                val ageMs = (nowMs - entry.createdAtMs).coerceAtLeast(0L)
                if (entry.candidateKey != targetSig || ageMs >= maxWarmWsIdleMs) {
                    runCatching { entry.ws.close() }
                    continue
                }
                if (entry.ws.peekUnderlyingIdleAlive(entry.transportSocket, pollTimeoutMs)) {
                    warmPoolHits.incrementAndGet()
                    lastDialOkAtMs.set(System.currentTimeMillis())
                    triggerWarmReplenishAsync()
                    return WebSocketAcquisition(
                        ws = entry.ws,
                        fromWarmPool = true,
                        earlyDataSent = false,
                        candidate = activePrimary,
                        warmAgeMs = ageMs
                    )
                } else {
                    runCatching { entry.ws.close() }
                    noteEarlyIdleWsClose(ageMs)
                }
            }

            while (true) {
                val entry = warmTransportQueue.pollFirst() ?: break
                val ageMs = (nowMs - entry.createdAtMs).coerceAtLeast(0L)
                if (entry.candidateKey != targetSig || ageMs >= maxWarmTlsIdleMs) {
                    runCatching { entry.closeUnderlyingOnce() }
                    continue
                }
                if (!peekTransportIdleAlive(entry)) {
                    runCatching { entry.closeUnderlyingOnce() }
                    warmPoolEarlyEvictions.incrementAndGet()
                    continue
                }
                val upgraded = runCatching {
                    entry.transportSocket.soTimeout = timeoutOverrideMs
                    entry.rawSocket.soTimeout = timeoutOverrideMs
                    val obfs = wsObfsPaddingEnabled
                    val ws = VlessWebSocketConnection.performClientUpgrade(
                        rawInput = entry.bufferedIn,
                        rawOutput = entry.transportSocket.getOutputStream(),
                        hostHeader = config.effectiveHostHeader(),
                        requestPath = config.wsPath,
                        earlyDataBytes = null,
                        earlyDataHeaderName = config.earlyDataHeaderName,
                        obfuscateUpgrade = obfs,
                        desyncSocket = if (!config.useTls && shroudlyFrontPort <= 0 && config.usesEmbeddedDesync) entry.rawSocket else null,
                        desyncFakeSni = config.desyncFakeSni,
                        desyncFakeTtl = config.desyncFakeTtl,
                        desyncPreset = config.desyncPreset,
                        desyncDsl = config.desyncDsl,
                        obfuscateBurstFrames = obfs,
                        burstMicroJitterMaxMs = if (obfs) VlessWebSocketConnection.DEFAULT_OBFS_MICRO_JITTER_MAX_MS else 0,
                        // BUG-2026-140: snapshot the connected peer so the trap learner gets a
                        // measurement instead of a hostname guess. Behind the Shroudly front this
                        // socket is loopback and says nothing about the WAN family, so it is null.
                        remoteAddress = if (shroudlyFrontPort > 0) null else entry.rawSocket.inetAddress,
                        onAdjustReadTimeout = { newTimeout ->
                            runCatching { entry.transportSocket.soTimeout = newTimeout }
                            runCatching { entry.rawSocket.soTimeout = newTimeout }
                        },
                        onCloseUnderlying = entry.closeUnderlyingOnce
                    )
                    entry.transportSocket.soTimeout = pollTimeoutMs
                    entry.rawSocket.soTimeout = pollTimeoutMs
                    ws
                }.onFailure {
                    runCatching { entry.closeUnderlyingOnce() }
                }.getOrNull()

                if (upgraded != null) {
                    warmPoolHits.incrementAndGet()
                    warmPoolPreTlsUpgrades.incrementAndGet()
                    lastDialOkAtMs.set(System.currentTimeMillis())
                    triggerWarmReplenishAsync()
                    return WebSocketAcquisition(upgraded, fromWarmPool = true, earlyDataSent = false, candidate = activePrimary)
                }
            }
        }

        // If the primary endpoint recently suffered a dial timeout/failure, or when Direct TLS anti-DPI
        // burst slicing is active, omit upgrade early-data so `openVlessWebSocket` runs staggered
        // Happy-Eyeballs race AND `sendInitialVlessTcpBurst` slices post-101 frames safely!
        val earlyData = if (shouldSuppressUpgradeEarlyData()) {
            null
        } else {
            initialVlessData?.let { eligibleVlessEarlyData(config.maxEarlyData, it) }
        }
        val dialTarget = resolvePrimaryDialCandidate()
        val coldWs = openVlessWebSocket(
            earlyDataPayload = earlyData,
            // A raced early-data request can reach multiple candidate servers and replay the same
            // application bytes. Use one dial target whenever the handshake carries user data.
            candidateOverride = if (earlyData != null) dialTarget else null,
            timeoutOverrideMs = timeoutOverrideMs
        )
        val resolvedWinner = resolvePrimaryDialCandidate()
        lastDialOkAtMs.set(System.currentTimeMillis())
        if (warmPoolEnabled && !standbyMode.get() && running.get()) {
            verifiedOnce.set(true)
            triggerWarmReplenishAsync()
        }
        return WebSocketAcquisition(
            ws = coldWs,
            fromWarmPool = false,
            earlyDataSent = earlyData != null,
            candidate = resolvedWinner
        )
    }

    private fun sweepExpiredWarmEntries(nowMs: Long, expectedSig: String, secondarySig: String? = null) = VlessWarmPoolManager.sweepExpired(nowMs, expectedSig, secondarySig, warmDeps())

    private fun triggerWarmReplenishAsync() = VlessWarmPoolManager.triggerReplenish(warmDeps())

    private fun replenishSingleWarmSlot() {
        if (!running.get() || !warmPoolEnabled || standbyMode.get()) return
        val nowMs = System.currentTimeMillis()
        val primary = resolvePrimaryDialCandidate()
        val primarySig = candidateSignature(primary)
        val secondary = if (throughputLoadSpreader.sampleAndCheckActive(bytesUp.get() + bytesDown.get(), nowMs)) {
            resolveSecondarySpreadCandidate(primary, nowMs)
        } else {
            null
        }
        val secondarySig = secondary?.let { candidateSignature(it) }
        sweepExpiredWarmEntries(nowMs, primarySig, secondarySig)
        if (currentWarmPoolCount() >= effectiveWarmTargetCount()) return
        val cand = if (secondary != null && (warmReplenishTurn.incrementAndGet() and 1L) == 1L) {
            secondary
        } else {
            primary
        }
        val sig = candidateSignature(cand)

        val mode = warmPoolModeRef.get()
        if (mode == VlessWarmPoolMode.FULL_WS_0RTT) {
            val entry = runCatching { dialWarmFullWsEntry(cand, sig) }.getOrNull() ?: return
            val curPrimary = resolvePrimaryDialCandidate()
            val curPrimarySig = candidateSignature(curPrimary)
            val curSecSig = resolveSecondarySpreadCandidate(curPrimary, System.currentTimeMillis())?.let { candidateSignature(it) }
            if (!running.get() || !warmPoolEnabled || standbyMode.get() ||
                (sig != curPrimarySig && sig != curSecSig) ||
                currentWarmPoolCount() >= effectiveWarmTargetCount() + 1
            ) {
                runCatching { entry.ws.close() }
                return
            }
            warmWsQueue.offerLast(entry)
        } else {
            val entry = runCatching { dialWarmTransportEntry(cand, sig) }.getOrNull() ?: return
            val curPrimary = resolvePrimaryDialCandidate()
            val curPrimarySig = candidateSignature(curPrimary)
            val curSecSig = resolveSecondarySpreadCandidate(curPrimary, System.currentTimeMillis())?.let { candidateSignature(it) }
            if (!running.get() || !warmPoolEnabled || standbyMode.get() ||
                (sig != curPrimarySig && sig != curSecSig) ||
                currentWarmPoolCount() >= effectiveWarmTargetCount() + 1
            ) {
                runCatching { entry.closeUnderlyingOnce() }
                return
            }
            warmTransportQueue.offerLast(entry)
        }
    }

    private fun dialWarmFullWsEntry(cand: VlessDialCandidate, sig: String): WarmWsEntry = VlessWarmDialer.dialFullWs(cand, sig, warmDialDeps())

    private fun dialWarmTransportEntry(cand: VlessDialCandidate, sig: String): WarmTransportEntry = VlessWarmDialer.dialTransport(cand, sig, warmDialDeps())

    private fun openVlessWebSocket(
        earlyDataPayload: ByteArray?,
        candidateOverride: VlessDialCandidate? = null,
        timeoutOverrideMs: Int = connectTimeoutMs
    ): VlessWebSocketConnection = VlessDialCoordinator.openWebSocket(
        earlyDataPayload = earlyDataPayload,
        candidateOverride = candidateOverride,
        timeoutOverrideMs = timeoutOverrideMs,
        staggeredEnabled = staggeredRaceEnabled,
        isLive = { isLive() },
        resolvePrimary = { resolvePrimaryDialCandidate() },
        deps = VlessDialCoordinator.DialRaceDeps(
            resolvePrimary = { resolvePrimaryDialCandidate() },
            buildCandidates = { buildDialCandidates() },
            candidateSig = { c -> candidateSignature(c) },
            isEvicted = { sig, now -> isCandidateEvicted(sig, now) },
            effectiveStaggerMs = { effectiveStaggerDelayMs() },
            cleanEndpointOverride = cleanEndpointOverride,
            dialSingle = { cand, payload, tMs, sockOut -> dialSingleWebSocket(cand, payload, tMs, sockOut) },
            dialPool = dialRacePool,
            onBackupWin = { cand -> staggeredBackupWins.incrementAndGet(); selectedCandidate.set(cand) }
        )
    )

    private fun dialSingleWebSocket(
        cand: VlessDialCandidate,
        earlyDataPayload: ByteArray?,
        timeoutOverrideMs: Int = connectTimeoutMs,
        abortSocketOut: AtomicReference<Socket?>? = null,
        transportSocketOut: AtomicReference<Socket?>? = null
    ): VlessWebSocketConnection {
        val embeddedAuto = !config.usesDeception && (config.desyncAuto || config.tlsRecordSplitMode == TlsRecordSplitMode.ENGINE)
        if (!embeddedAuto && !config.usesDeception && config.usesEmbeddedDesync && shroudlyFrontPort > 0 &&
            ln31RouteFallbackLogged.compareAndSet(false, true)
        ) {
            LogBuffer.append(
                "WARN",
                "[VLESS-LN31] embedded direct-socket strategy is not applied through SOCKS front; " +
                    "upstream owns first-flight anti-DPI"
            )
        }
        if (!embeddedAuto || shroudlyFrontPort > 0 || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            if (embeddedAuto) {
                val reason = when {
                    shroudlyFrontPort > 0 -> "SOCKS-fronted route bypasses the direct-fd hook"
                    Build.VERSION.SDK_INT < Build.VERSION_CODES.Q -> "native socket-fd hook requires Android API 29+"
                    else -> "native hook unavailable"
                }
                LogBuffer.append("WARN", "[VLESS-LN31] Auto native ladder skipped: $reason; classic fallback may be blocked")
            }
            return dialSingleWebSocketOnce(
                cand = cand,
                earlyDataPayload = earlyDataPayload,
                timeoutOverrideMs = timeoutOverrideMs,
                abortSocketOut = abortSocketOut,
                transportSocketOut = transportSocketOut,
                desyncPreset = config.desyncPreset,
                desyncDsl = config.desyncDsl
            )
        }

        val order = ShroudlyNative.desyncPresetOrder(
            echPresent = config.useTls && config.echMode != VlessEchMode.DISABLED
        )
        val attemptBudget = autoDesyncAttemptBudget.coerceIn(1, VlessDesyncEngine.MAX_AUTO_DESYNC_ATTEMPTS)
        val maxAttempts = minOf(order.size, attemptBudget)
        if (maxAttempts == 0) {
            LogBuffer.append(
                "ERROR",
                "[VLESS-LN31] Auto requested but the native preset ladder is unavailable " +
                    "(loaded=${ShroudlyNative.isLoaded()}, api=${Build.VERSION.SDK_INT}); classic fallback only"
            )
            return dialSingleWebSocketOnce(
                cand = cand,
                earlyDataPayload = earlyDataPayload,
                timeoutOverrideMs = timeoutOverrideMs,
                abortSocketOut = abortSocketOut,
                transportSocketOut = transportSocketOut,
                desyncPreset = config.desyncPreset,
                desyncDsl = config.desyncDsl
            )
        }

        val autoKey = VlessDesyncAutoMemory.keyFor(networkScope, config)
        val autoDiskKey = VlessDesyncAutoMemory.diskKeyFor(networkScope, config)
        val autoDialEpoch = probeAbortEpoch.get()
        val perAttemptTimeoutMs = timeoutOverrideMs.coerceAtMost(VlessDesyncEngine.MAX_AUTO_DESYNC_ATTEMPT_TIMEOUT_MS).coerceAtLeast(500)
        var lastRetryableError: Throwable? = null
        repeat(maxAttempts) { attemptIndex ->
            val preset = VlessDesyncAutoMemory.beginTrial(
                key = autoKey,
                order = order,
                preferLearned = attemptIndex == 0,
                diskKey = autoDiskKey
            ) ?: return@repeat
            val nativeFirstFlightAttempted = AtomicBoolean(false)
            try {
                val upgraded = dialSingleWebSocketOnce(
                    cand = cand,
                    earlyDataPayload = earlyDataPayload,
                    timeoutOverrideMs = perAttemptTimeoutMs,
                    abortSocketOut = abortSocketOut,
                    transportSocketOut = transportSocketOut,
                    desyncPreset = preset,
                    desyncDsl = "",
                    onNativeFirstFlightAttempted = { nativeFirstFlightAttempted.set(it) },
                    countEndpointFailure = false
                )
                val nativeFirstFlightWasSent = nativeFirstFlightAttempted.get()
                VlessDesyncAutoMemory.finishTrial(
                    key = autoKey,
                    preset = preset,
                    order = order,
                    firstFlightApplied = nativeFirstFlightWasSent,
                    verifiedWebSocketUpgrade = true,
                    retryableTransportFailure = false,
                    diskKey = autoDiskKey,
                    firstFlightAttempted = nativeFirstFlightWasSent
                )
                if (nativeFirstFlightWasSent) {
                    LogBuffer.append(
                        "INFO",
                        "[VLESS-LN31] Auto verified preset=${ShroudlyNative.desyncPresetName(preset) ?: preset} " +
                            "after ${attemptIndex + 1} trial(s)"
                    )
                } else {
                    LogBuffer.append(
                        "WARN",
                        "[VLESS-LN31] Auto fallback succeeded without native first-flight evidence; preset not learned"
                    )
                }
                return upgraded
            } catch (t: Throwable) {
                val nativeFlightAttempted = nativeFirstFlightAttempted.get()
                val retryable = nativeFlightAttempted && isRetryableDesyncAutoFailure(t)
                VlessDesyncAutoMemory.finishTrial(
                    key = autoKey,
                    preset = preset,
                    order = order,
                    firstFlightApplied = false,
                    verifiedWebSocketUpgrade = false,
                    retryableTransportFailure = retryable,
                    diskKey = autoDiskKey,
                    firstFlightAttempted = nativeFlightAttempted
                )
                if (!retryable) {
                    if (!nativeFlightAttempted) {
                        LogBuffer.append(
                            "ERROR",
                            "[VLESS-LN31] Auto did not reach native first-flight for preset=" +
                                "${ShroudlyNative.desyncPresetName(preset) ?: preset}; not retrying the same unavailable hook"
                        )
                    }
                    recordAutoEndpointFailure(cand, autoDialEpoch)
                    throw t
                }
                lastRetryableError = t
                val hasMoreAttempts = attemptIndex < maxAttempts - 1
                LogBuffer.append(
                    "WARN",
                    "[VLESS-LN31] Auto preset=${ShroudlyNative.desyncPresetName(preset) ?: preset} " +
                        "failed before WebSocket verification (${t.javaClass.simpleName}); " +
                        if (hasMoreAttempts) "trying next preset" else "ladder advanced for the next dial"
                )
                if (!hasMoreAttempts) {
                    recordAutoEndpointFailure(cand, autoDialEpoch)
                    throw t
                }
            }
        }
        lastRetryableError?.let {
            recordAutoEndpointFailure(cand, autoDialEpoch)
            throw it
        }
        // A simultaneous dial can reserve every ladder entry. In that rare case, preserve the
        // non-Auto TLS fallback rather than blocking or sending an unselected native technique.
        return dialSingleWebSocketOnce(
            cand = cand,
            earlyDataPayload = earlyDataPayload,
            timeoutOverrideMs = timeoutOverrideMs,
            abortSocketOut = abortSocketOut,
            transportSocketOut = transportSocketOut,
            desyncPreset = config.desyncPreset,
            desyncDsl = config.desyncDsl
        )
    }

    private fun isRetryableDesyncAutoFailure(error: Throwable): Boolean =
        VlessDesyncEngine.isRetryableDesyncAutoFailure(error)

    private fun recordAutoEndpointFailure(cand: VlessDialCandidate, dialEpoch: Long) {
        if (isLive() && probeAbortEpoch.get() == dialEpoch && !Thread.currentThread().isInterrupted) {
            recordPrimaryDialFailureAndMaybePromote(cand)
        }
    }

    private fun dialSingleWebSocketOnce(
        cand: VlessDialCandidate,
        earlyDataPayload: ByteArray?,
        timeoutOverrideMs: Int = connectTimeoutMs,
        abortSocketOut: AtomicReference<Socket?>? = null,
        transportSocketOut: AtomicReference<Socket?>? = null,
        desyncPreset: Int = config.desyncPreset,
        desyncDsl: String = config.desyncDsl,
        onNativeFirstFlightAttempted: ((Boolean) -> Unit)? = null,
        countEndpointFailure: Boolean = true
    ): VlessWebSocketConnection {
        val dialEpoch = probeAbortEpoch.get()
        val dialHost = cand.dialHost
        val dialPort = cand.dialPort
        val tlsSni = cand.tlsSni
        val connectDeadlineMs = System.currentTimeMillis() + timeoutOverrideMs.coerceAtLeast(500)
        var activeRaw = Socket(Proxy.NO_PROXY)
        abortSocketOut?.set(activeRaw)
        outboundSockets.add(activeRaw)
        var transportSocket: Socket = activeRaw
        try {
            if (probeAbortEpoch.get() != dialEpoch || Thread.currentThread().isInterrupted) {
                throw java.net.SocketException("Outbound dial aborted")
            }
            var resolvedDirectAddr: InetSocketAddress? = null
            activeRaw.tcpNoDelay = true
            activeRaw.soTimeout = timeoutOverrideMs
            if (shroudlyFrontPort > 0) {
                activeRaw.connect(InetSocketAddress("127.0.0.1", shroudlyFrontPort), timeoutOverrideMs)
                Socks5Client.connect(activeRaw, dialHost, dialPort, upstreamSocksAuth)
            } else {
                val targetAddr = resolveDirectSocketAddress(dialHost, dialPort)
                resolvedDirectAddr = targetAddr
                bindDirectSocketForEmbeddedDesync(activeRaw)
                protectSocket?.invoke(activeRaw)
                connectWanSocketWithHalfOpenGate(activeRaw, targetAddr, timeoutOverrideMs, desyncPreset, desyncDsl)
            }

            if (config.useTls) {
                if (shroudlyFrontPort > 0) {
                    val (updatedRaw, tlsSock) = wrapWithTlsWithEchRecovery(
                        initialRaw = activeRaw,
                        dialHost = dialHost,
                        dialPort = dialPort,
                        effectiveSni = tlsSni,
                        timeoutMs = timeoutOverrideMs,
                        flavor = TlsHandshakeFlavor.UNSPLIT,
                        reconnectRaw = {
                            val remMs = maxOf(
                                (connectDeadlineMs - System.currentTimeMillis()).toInt(),
                                (timeoutOverrideMs / 2).coerceAtLeast(900)
                            )
                            outboundSockets.remove(activeRaw)
                            runCatching { activeRaw.close() }
                            if (probeAbortEpoch.get() != dialEpoch || Thread.currentThread().isInterrupted) {
                                throw SocketException("Outbound dial aborted")
                            }
                            val fresh = Socket(Proxy.NO_PROXY)
                            activeRaw = fresh
                            transportSocket = fresh
                            abortSocketOut?.set(fresh)
                            outboundSockets.add(fresh)
                            fresh.tcpNoDelay = true
                            fresh.soTimeout = remMs
                            fresh.connect(InetSocketAddress("127.0.0.1", shroudlyFrontPort), remMs)
                            Socks5Client.connect(fresh, dialHost, dialPort, upstreamSocksAuth)
                            fresh
                        }
                    )
                    activeRaw = updatedRaw
                    transportSocket = tlsSock
                } else {
                    val splitScope = VlessTlsSupport.authorityHost(tlsSni).ifBlank { dialHost }.lowercase()
                    val ladder = buildTlsFlavorLadder(
                        scopeKey = splitScope,
                        mode = config.tlsRecordSplitMode,
                        embeddedDesyncEnabled = config.usesEmbeddedDesync && shroudlyFrontPort <= 0
                    )
                    var lastTlsErr: Throwable? = null
                    var connectedTls: Socket? = null
                    for ((attemptIdx, flavor) in ladder.withIndex()) {
                        if (attemptIdx > 0) {
                            val remainingMs = (connectDeadlineMs - System.currentTimeMillis()).toInt()
                            val retryBudgetMs = maxOf(remainingMs, (timeoutOverrideMs / 2).coerceAtLeast(900))
                            outboundSockets.remove(activeRaw)
                            runCatching { activeRaw.close() }
                            if (probeAbortEpoch.get() != dialEpoch || Thread.currentThread().isInterrupted) {
                                throw (lastTlsErr ?: SocketException("Outbound dial aborted"))
                            }
                            val retryRaw = Socket(Proxy.NO_PROXY)
                            activeRaw = retryRaw
                            transportSocket = retryRaw
                            abortSocketOut?.set(retryRaw)
                            outboundSockets.add(retryRaw)
                            val targetAddr = resolvedDirectAddr ?: resolveDirectSocketAddress(dialHost, dialPort)
                            retryRaw.tcpNoDelay = true
                            retryRaw.soTimeout = retryBudgetMs
                            bindDirectSocketForEmbeddedDesync(retryRaw)
                            protectSocket?.invoke(retryRaw)
                            connectWanSocketWithHalfOpenGate(retryRaw, targetAddr, retryBudgetMs, desyncPreset, desyncDsl)
                        }
                        val stepBudgetMs = if (attemptIdx == 0) {
                            if (ladder.size > 1 && flavor == TlsHandshakeFlavor.UNSPLIT && !hasCachedAdaptiveTlsFlavor(splitScope)) {
                                minOf(timeoutOverrideMs, 1_500)
                            } else {
                                timeoutOverrideMs
                            }
                        } else {
                            maxOf((connectDeadlineMs - System.currentTimeMillis()).toInt(), (timeoutOverrideMs / 2).coerceAtLeast(900))
                        }
                        try {
                            val (updatedRaw, tlsSock) = wrapWithTlsWithEchRecovery(
                                initialRaw = activeRaw,
                                dialHost = dialHost,
                                dialPort = dialPort,
                                effectiveSni = tlsSni,
                                timeoutMs = stepBudgetMs,
                                flavor = flavor,
                                reconnectRaw = {
                                    val remMs = maxOf(
                                        (connectDeadlineMs - System.currentTimeMillis()).toInt(),
                                        (timeoutOverrideMs / 2).coerceAtLeast(900)
                                    )
                                    outboundSockets.remove(activeRaw)
                                    runCatching { activeRaw.close() }
                                    if (probeAbortEpoch.get() != dialEpoch || Thread.currentThread().isInterrupted) {
                                        throw SocketException("Outbound dial aborted")
                                    }
                                    val fresh = Socket(Proxy.NO_PROXY)
                                    activeRaw = fresh
                                    transportSocket = fresh
                                    abortSocketOut?.set(fresh)
                                    outboundSockets.add(fresh)
                                    val targetAddr = resolvedDirectAddr
                                        ?: resolveDirectSocketAddress(dialHost, dialPort)
                                    fresh.tcpNoDelay = true
                                    fresh.soTimeout = remMs
                                    bindDirectSocketForEmbeddedDesync(fresh)
                                    protectSocket?.invoke(fresh)
                                    connectWanSocketWithHalfOpenGate(fresh, targetAddr, remMs, desyncPreset, desyncDsl)
                                    fresh
                                },
                                desyncPreset = desyncPreset,
                                desyncDsl = desyncDsl,
                                onNativeFirstFlightAttempted = onNativeFirstFlightAttempted
                            )
                            activeRaw = updatedRaw
                            connectedTls = tlsSock
                            recordTlsFlavorOutcomeUnlessEmbedded(splitScope, flavor, succeeded = true)
                            break
                        } catch (tlsErr: Throwable) {
                            lastTlsErr = tlsErr
                            recordTlsFlavorOutcomeUnlessEmbedded(splitScope, flavor, succeeded = false)
                            val locallyAborted = probeAbortEpoch.get() != dialEpoch ||
                                activeRaw.isClosed ||
                                Thread.currentThread().isInterrupted
                            if (locallyAborted ||
                                attemptIdx >= ladder.lastIndex ||
                                !isRetriableTlsDpiInterference(tlsErr)
                            ) {
                                throw tlsErr
                            }
                        }
                    }
                    transportSocket = connectedTls ?: throw (lastTlsErr ?: IOException("TLS handshake failed"))
                }
            }
            transportSocketOut?.set(transportSocket)

            val closedOnce = AtomicBoolean(false)
            val finalRaw = activeRaw
            val finalTransport = transportSocket
            val obfs = wsObfsPaddingEnabled
            val ws = VlessWebSocketConnection.performClientUpgrade(
                rawInput = finalTransport.getInputStream(),
                rawOutput = finalTransport.getOutputStream(),
                hostHeader = config.effectiveHostHeader(),
                requestPath = config.websocketRequestPath(sendEarlyData = earlyDataPayload != null),
                earlyDataBytes = earlyDataPayload,
                earlyDataHeaderName = config.earlyDataHeaderName,
                obfuscateUpgrade = obfs,
                desyncSocket = if (!config.useTls && shroudlyFrontPort <= 0 && config.usesEmbeddedDesync) finalRaw else null,
                desyncFakeSni = config.desyncFakeSni,
                desyncFakeTtl = config.desyncFakeTtl,
                desyncPreset = desyncPreset,
                desyncDsl = desyncDsl,
                onNativeFirstFlightAttempted = onNativeFirstFlightAttempted,
                obfuscateBurstFrames = obfs,
                burstMicroJitterMaxMs = if (obfs) VlessWebSocketConnection.DEFAULT_OBFS_MICRO_JITTER_MAX_MS else 0,
                // BUG-2026-140: the connected peer, not a fresh DNS answer. Through a SOCKS front
                // this points at loopback and must not be read as an address family at all.
                remoteAddress = if (shroudlyFrontPort > 0) null else finalRaw.inetAddress,
                onAdjustReadTimeout = { newTimeout ->
                    runCatching { finalTransport.soTimeout = newTimeout }
                    runCatching { finalRaw.soTimeout = newTimeout }
                },
                onCloseUnderlying = {
                    if (closedOnce.compareAndSet(false, true)) {
                        outboundSockets.remove(finalRaw)
                        // Close finalRaw FIRST so Conscrypt SSLSocket never blocks in SSL_shutdown!
                        runCatching { finalRaw.close() }
                        if (finalTransport !== finalRaw) {
                            runCatching { finalTransport.close() }
                        }
                    }
                }
            )
            if (config.usesDeception) LogBuffer.append("INFO", "[VLESS-DECEPTION] event=tls-ws-verified")
            val pollTimeoutMs = socketPollTimeoutMs.coerceAtLeast(50)
            finalTransport.soTimeout = pollTimeoutMs
            finalRaw.soTimeout = pollTimeoutMs
            return ws
        } catch (t: Throwable) {
            outboundSockets.remove(activeRaw)
            runCatching { activeRaw.close() }
            if (transportSocket !== activeRaw) {
                runCatching { transportSocket.close() }
            }
            // `BUG-2026-232`: `running.get()` here suppressed breaker accounting for every probe
            // session. A scanner probe that fails must still count as a failure, otherwise the
            // "Primary endpoint failed 4x — auto-promoted backup" signal the field logs rely on
            // never fires for a Direct scan.
            if (countEndpointFailure && isLive() &&
                probeAbortEpoch.get() == dialEpoch &&
                !Thread.currentThread().isInterrupted
            ) {
                recordPrimaryDialFailureAndMaybePromote(cand)
            }
            throw t
        }
    }

    /**
     * LN-21: Wraps [initialRaw] in TLS (preferring BoringSSL `TLS 1.3 ECH` when available),
     * automatically reconnecting once if the server returns RFC 9849 `retry_configs`
     * ([EchRetryRequiredException]), or seamlessly falling back to standard verified TLS on
     * non-ECH origins when `config.echMode == VlessEchMode.AUTO`.
     */
    private fun wrapWithTlsWithEchRecovery(
        initialRaw: Socket,
        dialHost: String,
        dialPort: Int,
        effectiveSni: String,
        timeoutMs: Int,
        flavor: TlsHandshakeFlavor,
        reconnectRaw: () -> Socket,
        desyncPreset: Int = config.desyncPreset,
        desyncDsl: String = config.desyncDsl,
        onNativeFirstFlightAttempted: ((Boolean) -> Unit)? = null
    ): Pair<Socket, Socket> {
        var currentRaw = initialRaw
        try {
            val sock = wrapWithTls(
                underlying = currentRaw,
                dialHost = dialHost,
                dialPort = dialPort,
                effectiveSni = effectiveSni,
                timeoutMs = timeoutMs,
                flavor = flavor,
                allowEch = true,
                desyncPreset = desyncPreset,
                desyncDsl = desyncDsl,
                onNativeFirstFlightAttempted = onNativeFirstFlightAttempted
            )
            return currentRaw to sock
        } catch (_: EchRetryRequiredException) {
            // Outer ECH public_name cert verified & fresh retry_configs cached -> reconnect once with fresh ECH key!
            currentRaw = reconnectRaw()
            val sock = wrapWithTls(
                underlying = currentRaw,
                dialHost = dialHost,
                dialPort = dialPort,
                effectiveSni = effectiveSni,
                timeoutMs = timeoutMs,
                flavor = flavor,
                allowEch = true,
                desyncPreset = desyncPreset,
                desyncDsl = desyncDsl,
                onNativeFirstFlightAttempted = onNativeFirstFlightAttempted
            )
            return currentRaw to sock
        } catch (hsErr: SSLHandshakeException) {
            val isNonCertEchUnsupported = config.echMode == VlessEchMode.AUTO &&
                !isCertificateVerificationFailure(hsErr) &&
                !isDeceptionFailure(hsErr) &&
                hsErr.message.orEmpty().contains("ECH", ignoreCase = true)
            if (!isNonCertEchUnsupported) {
                throw hsErr
            }
            VlessTlsSupport.markHostNonEchTemporarily(effectiveSni)
            currentRaw = reconnectRaw()
            val fallbackSock = wrapWithTls(
                underlying = currentRaw,
                dialHost = dialHost,
                dialPort = dialPort,
                effectiveSni = effectiveSni,
                timeoutMs = timeoutMs,
                flavor = flavor,
                allowEch = false,
                desyncPreset = desyncPreset,
                desyncDsl = desyncDsl,
                onNativeFirstFlightAttempted = onNativeFirstFlightAttempted
            )
            return currentRaw to fallbackSock
        }
    }

    private fun isDeceptionFailure(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur.message.orEmpty().contains("VLESS deception", ignoreCase = true)) return true
            cur = cur.cause
        }
        return false
    }

    private fun isCertificateVerificationFailure(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is CertificateException || cur is SSLPeerUnverifiedException) return true
            val msg = cur.message.orEmpty()
            if (msg.contains("Untrusted TLS certificate", ignoreCase = true) ||
                msg.contains("SAN does not match", ignoreCase = true) ||
                msg.contains("endpoint identification", ignoreCase = true) ||
                msg.contains("missing outer public_name", ignoreCase = true)
            ) {
                return true
            }
            cur = cur.cause
        }
        return false
    }

    private fun wrapWithTls(
        underlying: Socket,
        dialHost: String,
        dialPort: Int,
        effectiveSni: String,
        timeoutMs: Int,
        flavor: TlsHandshakeFlavor = TlsHandshakeFlavor.UNSPLIT,
        allowEch: Boolean = true,
        desyncPreset: Int = config.desyncPreset,
        desyncDsl: String = config.desyncDsl,
        onNativeFirstFlightAttempted: ((Boolean) -> Unit)? = null
    ): Socket {
        val factory: SSLSocketFactory = when {
            customSslSocketFactory != null -> customSslSocketFactory
            config.allowInsecure -> insecureSslFactory
            else -> SSLSocketFactory.getDefault() as SSLSocketFactory
        }
        val verificationHost = VlessTlsSupport.verificationHost(config, effectiveSni)
        val cleanSni = VlessTlsSupport.authorityHost(effectiveSni)
        val verifyPeer = !config.allowInsecure
        if (verifyPeer) {
            require(verificationHost.isNotBlank()) { "TLS peer identity is required" }
        }
        val socketForTls: Socket = if (config.usesDeception) {
            VlessDeceptionSocket(underlying) { hello ->
                val cover = config.deceptionCoverSni()
                VlessDeceptionSocket.validateCoverSni(hello, cover)
                ShroudlyNative.sendVlessDeception(underlying, hello, config.deceptionDsl, cover, config.desyncFakeTtl)
                LogBuffer.append("INFO", "[VLESS-DECEPTION] event=cover-queued-real-released bytes=${hello.size}")
            }
        } else if (shroudlyFrontPort > 0) {
            underlying
        } else {
            when (flavor) {
                TlsHandshakeFlavor.UNSPLIT -> underlying
                TlsHandshakeFlavor.OOB_SLICE -> ClientHelloOobSocket(underlying)
                TlsHandshakeFlavor.RECORD_SPLIT ->
                    ClientHelloSplitSocket(
                        delegate = underlying,
                        sni = cleanSni,
                        fakeSni = config.desyncFakeSni,
                        fakeTtl = config.desyncFakeTtl,
                        desyncPreset = desyncPreset,
                        desyncDsl = desyncDsl,
                        onNativeFirstFlightAttempted = onNativeFirstFlightAttempted
                    )
            }
        }

        fun requireTransaction(transport: Socket): Socket {
            try {
                (socketForTls as? VlessDeceptionSocket)?.requireReleased()
            } catch (error: Throwable) {
                runCatching { transport.close() }
                throw error
            }
            return transport
        }

        if (allowEch &&
            customSslSocketFactory == null &&
            ArenaNative.isLibraryLoaded() &&
            config.echMode != VlessEchMode.DISABLED
        ) {
            val echConfigB64 = VlessTlsSupport.resolveEchConfigForHandshake(
                config = config,
                cleanSni = cleanSni,
                dialHost = dialHost,
                shroudlyFrontPort = shroudlyFrontPort,
                upstreamSocksAuth = upstreamSocksAuth,
                protectSocket = protectSocket
            )
            if (echConfigB64 != null) {
                val transport = try {
                    VlessTlsSupport.connectBoringEchOverSocket(
                        socketForTls = socketForTls,
                        cleanSni = cleanSni,
                        verificationHost = verificationHost,
                        echConfigBase64 = echConfigB64,
                        verifyPeer = verifyPeer,
                        timeoutMs = timeoutMs
                    )
                } catch (error: Throwable) {
                    // The bridge has separate reader/writer pumps. The first generic socket-close
                    // can race the actual native failure; never mask it or retry it as ECH fallback.
                    throw ((socketForTls as? VlessDeceptionSocket)?.failure() ?: error)
                }
                return requireTransaction(transport)
            }
            if (config.echMode == VlessEchMode.ENABLED) {
                throw SSLHandshakeException(
                    "ECH explicitly required (&ech=1), but no unpoisoned ECHConfigList available for '$cleanSni'"
                )
            }
        }

        // The logical origin, never the Clean-IP dial address, is supplied as the peer name.
        // Pass autoClose = false so closing rawSocket and SSLSocket never double-closes native FDs under fdsan!
        val ssl = factory.createSocket(
            socketForTls,
            verificationHost.ifBlank { cleanSni },
            dialPort,
            false
        ) as SSLSocket
        ssl.soTimeout = timeoutMs
        VlessTlsSupport.prepareSocket(
            socket = ssl,
            sniHost = cleanSni,
            verificationHost = verificationHost,
            verifyPeer = verifyPeer
        )
        ssl.startHandshake()
        if (verifyPeer) VlessTlsSupport.verifyPeerOrThrow(ssl, verificationHost)
        return requireTransaction(ssl)
    }

    private fun resolveCleanDomainIp(domain: String): String? =
        resolveCleanPublicIp(
            domain = domain,
            protectSocket = protectDirectSocket,
            protectDatagram = protectDirectDatagramSocket,
            preferIpv6 = preferIpv6
        )

    /**
     * Resolves [dialHost] safely for Direct VLESS mode without ever getting poisoned by Iran ISP
     * DNS (`10.10.34.35` / `2001:4188:2:600::/64`) or looping back into `hev-socks5-tunnel` `mapdns`
     * fake IPs (`100.64.x.x` / `198.18.x.x`), preferring `AAAA` when [preferIpv6] and global IPv6
     * routing are available (MCI / Irancell dual-stack).
     */
    internal fun resolveDirectSocketAddress(dialHost: String, dialPort: Int): InetSocketAddress {
        val cleanHost = dialHost.trim().removePrefix("[").removeSuffix("]")
        if (VlessWire.isIpLiteral(cleanHost) || cleanHost.equals("localhost", ignoreCase = true)) {
            return InetSocketAddress(cleanHost, dialPort)
        }
        val resolved = resolveCleanPublicIp(
            domain = cleanHost,
            protectSocket = protectSocket,
            protectDatagram = protectDatagramSocket,
            preferIpv6 = preferIpv6
        )
        if (resolved != null) {
            return InetSocketAddress(InetAddress.getByName(resolved), dialPort)
        }
        throw IOException("Clean DNS could not resolve VLESS host '$cleanHost' (poisoned or unreachable)")
    }

    companion object {
        /**
         * BUG-2026-148: the WAN family of this stream, or null when the peer cannot tell us.
         *
         * The guard used to be `shroudlyFrontPort > 0` alone, so any *direct* connection whose
         * peer was on the device still reported a family: a local relay, the VLESS lab, a
         * loopback test all yield `127.0.0.1`, which is `Inet4Address`, which reads as IPv4.
         * But `false` is exactly the value a trap strike is attributed to, so those streams
         * could arm the learner on evidence that says nothing about the carrier.
         *
         * This is not hypothetical: `VlessV4TrapOutcomeTest` drives a loopback server, gets
         * `sawHeader = true, payloadArrived = false` -- the trap shape -- and before this change
         * the third element was `false`, i.e. an IPv4 strike. The test only asserted the first
         * two, which is why it passed.
         *
         * Loopback, link-local and any-local peers are therefore "unknown", not IPv4.
         */
        private fun wanFamilyOf(addr: InetAddress?): Boolean? {
            if (addr == null) return null
            if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isAnyLocalAddress) {
                return null
            }
            return addr is Inet6Address
        }

        /**
         * Test seam for [wanFamilyOf]: the test asserts the shipped decision for peer classes it
         * cannot dial, rather than re-implementing it and proving nothing.
         */
        internal fun wanFamilyOfForTest(addr: InetAddress?): Boolean? = wanFamilyOf(addr)

        private const val MAX_CONCURRENT_WORKERS = 128
        private const val FIRST_RESPONSE_HEADER_TIMEOUT_NS = 15_000_000_000L
        private const val EVICTED_CANDIDATE_TTL_MS = 90_000L
        /**
         * Fix-11 (Log-13): how long a primary success keeps the circuit-breaker disarmed. Covers
         * the burst pattern that produced the false promotion (dozens of parallel stream opens
         * from one page load) while staying far shorter than the reconnect watchdog, so a
         * genuinely dead endpoint is still promoted promptly.
         */
        private const val PRIMARY_SUCCESS_GRACE_MS = 60_000L
        private const val ONE_SHOT_UDP_READ_TIMEOUT_MS = 4_500
        private const val DNS_UDP_IDLE_MS = 5_000L
        private const val MAX_CONCURRENT_UDP_ASSOC = 48
        private const val MAX_CONCURRENT_UDP_PER_ASSOC = 6
        internal const val MAX_PERSISTENT_UDP_TARGETS_PER_ASSOC = 8
        internal const val MAX_PERSISTENT_UDP_STREAMS = 16
        internal const val MAX_UDP_PAYLOAD_BYTES = 4_096

        internal fun persistentUdpTargetKind(host: String): String =
            if (VlessWire.isIpLiteral(host)) "ip-literal" else "domain"

        private const val MAX_PROBE_CANDIDATES = 4
        /** Bound an Auto connect to four family-diverse native strategies, not the whole 37-step table. */
        private const val MAX_AUTO_DESYNC_ATTEMPTS = 4
        private const val MAX_AUTO_DESYNC_ATTEMPT_TIMEOUT_MS = 6_500
        private const val IO_CHUNK_BYTES = 16_384

        /**
         * Parses a TLS `ClientHello` record (`0x16 0x03 ...`) and extracts the RFC 6066 `server_name`
         * (SNI) hostname when an app connects to a raw IP literal (`BUG-2026-010`).
         */
        internal fun extractTlsSni(buf: ByteArray): String? {
            if (buf.size < 43) return null
            if ((buf[0].toInt() and 0xff) != 0x16 || (buf[1].toInt() and 0xff) != 0x03) return null
            val recLen = ((buf[3].toInt() and 0xff) shl 8) or (buf[4].toInt() and 0xff)
            val limit = minOf(buf.size, 5 + recLen)
            if (limit < 43 || (buf[5].toInt() and 0xff) != 0x01) return null
            val hsLen = ((buf[6].toInt() and 0xff) shl 16) or
                ((buf[7].toInt() and 0xff) shl 8) or
                (buf[8].toInt() and 0xff)
            val hsEnd = minOf(limit, 9 + hsLen)

            var pos = 9 + 2 + 32 // client_version (2) + random (32)
            if (pos >= hsEnd) return null
            val sidLen = buf[pos].toInt() and 0xff
            pos += 1 + sidLen
            if (pos + 2 > hsEnd) return null
            val csLen = ((buf[pos].toInt() and 0xff) shl 8) or (buf[pos + 1].toInt() and 0xff)
            pos += 2 + csLen
            if (pos + 1 > hsEnd) return null
            val compLen = buf[pos].toInt() and 0xff
            pos += 1 + compLen
            if (pos + 2 > hsEnd) return null
            val extTotalLen = ((buf[pos].toInt() and 0xff) shl 8) or (buf[pos + 1].toInt() and 0xff)
            pos += 2
            val extEnd = minOf(hsEnd, pos + extTotalLen)

            while (pos + 4 <= extEnd) {
                val extType = ((buf[pos].toInt() and 0xff) shl 8) or (buf[pos + 1].toInt() and 0xff)
                val extLen = ((buf[pos + 2].toInt() and 0xff) shl 8) or (buf[pos + 3].toInt() and 0xff)
                pos += 4
                if (pos + extLen > extEnd) return null
                if (extType == 0x0000 && extLen >= 5) {
                    var sniPos = pos + 2
                    val sniListLen = ((buf[pos].toInt() and 0xff) shl 8) or (buf[pos + 1].toInt() and 0xff)
                    val sniEnd = minOf(pos + extLen, sniPos + sniListLen)
                    while (sniPos + 3 <= sniEnd) {
                        val nameType = buf[sniPos].toInt() and 0xff
                        val nameLen = ((buf[sniPos + 1].toInt() and 0xff) shl 8) or (buf[sniPos + 2].toInt() and 0xff)
                        sniPos += 3
                        if (sniPos + nameLen > sniEnd) return null
                        if (nameType == 0x00 && nameLen in 1..253) {
                            return String(buf, sniPos, nameLen, Charsets.US_ASCII)
                                .trim()
                                .lowercase()
                                .takeIf { it.isNotBlank() }
                        }
                        sniPos += nameLen
                    }
                }
                pos += extLen
            }
            return null
        }
        // Use 0L (Android ART system default ~1 MB virtual stack on 64-bit) so BoringSSL + Conscrypt
        // X.509 certificate verification never hits Bionic's PROT_NONE stack guard page!
        private const val WORKER_STACK_BYTES = 0L
        // 45s read poll + RFC 6455 Ping keeps Cloudflare's ~100s WS idle timer alive during multi-hour
        // downloads/uploads while reclaiming worker slots after 5m of true bidirectional silence.
        internal const val DEFAULT_SOCKET_POLL_TIMEOUT_MS = 45_000
        internal const val DEFAULT_STREAM_MAX_IDLE_MS = 300_000L
        /**
         * A stream silent for longer than this is a reclaim candidate when the pool is spent.
         * Fifteen seconds is far above any live request/response gap the relays produce, and far
         * below the 300 s idle ceiling, so only genuinely dead weight gets closed (`BUG-2026-038`).
         */
        internal const val MIN_EVICT_IDLE_NS = 15_000_000_000L
        private const val MAX_EVICTIONS_PER_CONNECTION = 3
        private const val EVICT_WAIT_STEP_MS = 5L
        private const val MAX_EVICT_WAIT_STEPS = 4
        internal const val DEFAULT_MAX_WARM_WS_IDLE_MS = 12_000L
        internal const val DEFAULT_MAX_WARM_TLS_IDLE_MS = 20_000L
        internal const val DEFAULT_SHORT_HANDSHAKE_DETECT_MS = 6_500L
        private const val MAX_UDP_IDLE_MS = 10_000L
        internal const val PERSISTENT_UDP_IDLE_MS = 60_000L
        private const val CLEAN_DNS_TTL_MS = 300_000L

        private val cleanDnsCache = ConcurrentHashMap<String, Pair<String, Long>>()
        private val CLEAN_DNS_SERVERS get() = VlessDnsProbe.CLEAN_DNS_SERVERS
        private val CLEAN_DNS_SERVERS_V6 get() = VlessDnsProbe.CLEAN_DNS_SERVERS_V6
        private val CLEAN_DOH_ENDPOINTS get() = VlessDnsProbe.CLEAN_DOH_ENDPOINTS
        private val CLEAN_DOH_ENDPOINTS_V6 get() = VlessDnsProbe.CLEAN_DOH_ENDPOINTS_V6
        internal const val DNS_TYPE_A = 1
        internal const val DNS_TYPE_AAAA = 28

        @Volatile
        private var cachedIpv6RouteAtMs: Long = 0L

        @Volatile
        private var cachedIpv6RouteAvailable: Boolean = false

        /**
         * Zero-packet kernel routing-table probe: checks whether the physical/protected socket
         * interface has a real global unicast IPv6 (`2000::/3`) source address & route without
         * transmitting a single byte on the wire.
         */
        internal fun hasGlobalIpv6Route(protectDatagram: ((DatagramSocket) -> Unit)? = null): Boolean = VlessDnsProbe.hasGlobalIpv6Route(protectDatagram)

        /**
         * Splits an initial RFC 8446 / TLS 1.2+ `ClientHello` record (`0x16 0x03 ...`) right across
         * the middle of [sni] into two valid TLS Handshake records so stateless/record-level SNI DPI
         * never sees the complete domain in a single record, while 100% of TLS servers reassemble it
         * identically in their handshake layer.
         */
        internal fun splitTlsClientHelloRecord(
            src: ByteArray,
            offset: Int,
            length: Int,
            sni: String
        ): Pair<ByteArray, ByteArray>? {
            if (length < 24 || offset < 0 || offset + length > src.size) return null
            if ((src[offset].toInt() and 0xff) != 0x16 || (src[offset + 1].toInt() and 0xff) != 0x03) {
                return null
            }
            val recLen = ((src[offset + 3].toInt() and 0xff) shl 8) or (src[offset + 4].toInt() and 0xff)
            if (recLen < 16 || 5 + recLen > length) return null

            val payloadStart = offset + 5
            val rng = ThreadLocalRandom.current()
            val defaultBound = minOf(41, recLen - 4).coerceAtLeast(5)
            var splitInPayload = if (defaultBound > 6) rng.nextInt(6, defaultBound + 1) else 4
            if (sni.length >= 4 && !VlessWire.isIpLiteral(sni)) {
                val needle = sni.toByteArray(Charsets.US_ASCII)
                val idx = indexOfSubArray(src, payloadStart, recLen, needle)
                if (idx >= 0 && needle.size >= 2) {
                    // Randomized intra-SNI offset [idx + 1 .. idx + needle.size - 1]: neither record
                    // ever contains the full SNI, and the first record size is non-constant across dials.
                    val relCut = rng.nextInt(1, needle.size)
                    val candidateCut = idx + relCut
                    if (candidateCut in 4 until recLen) {
                        splitInPayload = candidateCut
                    }
                }
            }

            val part2PayloadLen = recLen - splitInPayload
            val trailingBytes = length - (5 + recLen)

            val rec1 = ByteArray(5 + splitInPayload)
            rec1[0] = 0x16
            rec1[1] = src[offset + 1]
            rec1[2] = src[offset + 2]
            rec1[3] = ((splitInPayload ushr 8) and 0xff).toByte()
            rec1[4] = (splitInPayload and 0xff).toByte()
            System.arraycopy(src, payloadStart, rec1, 5, splitInPayload)

            val rec2 = ByteArray(5 + part2PayloadLen + trailingBytes)
            rec2[0] = 0x16
            rec2[1] = src[offset + 1]
            rec2[2] = src[offset + 2]
            rec2[3] = ((part2PayloadLen ushr 8) and 0xff).toByte()
            rec2[4] = (part2PayloadLen and 0xff).toByte()
            System.arraycopy(src, payloadStart + splitInPayload, rec2, 5, part2PayloadLen)
            if (trailingBytes > 0) {
                System.arraycopy(src, payloadStart + recLen, rec2, 5 + part2PayloadLen, trailingBytes)
            }
            return rec1 to rec2
        }

        private fun indexOfSubArray(
            haystack: ByteArray,
            start: Int,
            len: Int,
            needle: ByteArray
        ): Int {
            if (needle.isEmpty() || needle.size > len) return -1
            val maxRel = len - needle.size
            outer@ for (i in 0..maxRel) {
                for (j in needle.indices) {
                    if (haystack[start + i + j] != needle[j]) continue@outer
                }
                return i
            }
            return -1
        }

        private val CDN_TLS_PORTS = setOf(443, 2053, 2083, 2087, 2096, 8443)
        private val CDN_HTTP_PORTS = setOf(80, 8080, 8880, 2052, 2082, 2086, 2095)
        private val CLEAN_CDN_ANYCAST_IPS = listOf(
            "104.18.2.161",
            "172.64.155.209",
            "104.16.132.229"
        )
        private val CLEAN_CDN_ANYCAST_IPV6 = listOf(
            "2606:4700::6810:85e5",
            "2a06:98c0:3600::103",
            "2606:4700:3030::6815:1001"
        )
        private val PROBE_HTTP_204_BYTES = (
            "GET /generate_204 HTTP/1.1\r\n" +
                "Host: connectivitycheck.gstatic.com\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        // Speaking plain HTTP to Google's 443 triggers an immediate 400 HTTP response over TCP in 1 RTT without port 80!
        private val PROBE_HTTPS_443_BYTES = (
            "GET / HTTP/1.0\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)

        private val SAFE_UNCAUGHT_HANDLER = Thread.UncaughtExceptionHandler { t, err ->
            LogBuffer.append(
                "WARN",
                "[VLESS-WS] Uncaught worker throwable on ${t.name}: ${err.message ?: err.javaClass.simpleName}"
            )
        }

        private fun newBoundedPool(prefix: String, maxThreads: Int): ThreadPoolExecutor {
            val seq = AtomicInteger(0)
            val tf = ThreadFactory { r ->
                Thread(null, {
                    try {
                        r.run()
                    } catch (_: Throwable) {
                        // Never allow background Throwable/Error to kill the :vpn process
                    }
                }, "$prefix-${seq.incrementAndGet()}", WORKER_STACK_BYTES).apply {
                    isDaemon = true
                    uncaughtExceptionHandler = SAFE_UNCAUGHT_HANDLER
                }
            }
            // CRITICAL: corePoolSize MUST equal maxThreads (with allowCoreThreadTimeOut(true))
            // so streams #1..#maxThreads spawn threads IMMEDIATELY in 0ms without sitting in the queue!
            return ThreadPoolExecutor(
                maxThreads,
                maxThreads,
                20L,
                TimeUnit.SECONDS,
                LinkedBlockingQueue(32),
                tf
            ).apply {
                allowCoreThreadTimeOut(true)
            }
        }

        internal fun buildDnsRecordQuery(domain: String, qtype: Int = DNS_TYPE_A): ByteArray {
            val out = ByteArrayOutputStream(64)
            val txId = (System.nanoTime().toInt() and 0xffff)
            out.write((txId ushr 8) and 0xff)
            out.write(txId and 0xff)
            out.write(0x01) // RD = 1
            out.write(0x00)
            out.write(0x00); out.write(0x01) // QDCOUNT = 1
            out.write(0x00); out.write(0x00) // ANCOUNT
            out.write(0x00); out.write(0x00) // NSCOUNT
            out.write(0x00); out.write(0x00) // ARCOUNT
            for (label in domain.trim('.').split('.')) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                require(bytes.size in 1..63) { "Invalid DNS label in $domain" }
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0x00)
            out.write((qtype ushr 8) and 0xff); out.write(qtype and 0xff) // QTYPE = A (1) or AAAA (28)
            out.write(0x00); out.write(0x01) // QCLASS = IN (1)
            return out.toByteArray()
        }

        private fun skipDnsName(buf: ByteArray, start: Int, limit: Int): Int {
            var pos = start
            var steps = 0
            while (pos < limit && steps++ < 64) {
                val len = buf[pos].toInt() and 0xff
                if (len == 0) return pos + 1
                if ((len and 0xc0) == 0xc0) return if (pos + 1 < limit) pos + 2 else -1
                pos += 1 + len
            }
            return -1
        }

        internal fun parseFirstCleanIpRecord(
            buf: ByteArray,
            len: Int,
            id0: Byte,
            id1: Byte,
            expectedQtype: Int = DNS_TYPE_A
        ): String? {
            if (len < 12 || buf[0] != id0 || buf[1] != id1) return null
            val rcode = buf[3].toInt() and 0x0f
            if (rcode != 0) return null
            val qdCount = ((buf[4].toInt() and 0xff) shl 8) or (buf[5].toInt() and 0xff)
            val anCount = ((buf[6].toInt() and 0xff) shl 8) or (buf[7].toInt() and 0xff)
            if (anCount <= 0) return null

            var pos = 12
            repeat(qdCount) {
                pos = skipDnsName(buf, pos, len)
                if (pos < 0 || pos + 4 > len) return null
                pos += 4
            }
            repeat(anCount) {
                pos = skipDnsName(buf, pos, len)
                if (pos < 0 || pos + 10 > len) return null
                val rtype = ((buf[pos].toInt() and 0xff) shl 8) or (buf[pos + 1].toInt() and 0xff)
                val rdLen = ((buf[pos + 8].toInt() and 0xff) shl 8) or (buf[pos + 9].toInt() and 0xff)
                pos += 10
                if (pos + rdLen > len) return null
                if (expectedQtype == DNS_TYPE_A && rtype == DNS_TYPE_A && rdLen == 4) {
                    val raw = buf.copyOfRange(pos, pos + 4)
                    val addr = InetAddress.getByAddress(raw)
                    if (isUsablePublicEndpointIp(addr)) {
                        return addr.hostAddress
                    }
                } else if (expectedQtype == DNS_TYPE_AAAA && rtype == DNS_TYPE_AAAA && rdLen == 16) {
                    val raw = buf.copyOfRange(pos, pos + 16)
                    val addr = InetAddress.getByAddress(raw)
                    if (isUsablePublicEndpointIp(addr)) {
                        return addr.hostAddress?.substringBefore('%')
                    }
                }
                pos += rdLen
            }
            return null
        }

        internal fun isUsablePublicEndpointIp(addr: InetAddress): Boolean {
            if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
                addr.isSiteLocalAddress || addr.isMulticastAddress
            ) {
                return false
            }
            val raw = addr.address
            if (raw.size == 4) {
                return isUsablePublicIpv4Bytes(
                    raw[0].toInt() and 0xff,
                    raw[1].toInt() and 0xff
                )
            }
            if (raw.size == 16) {
                val b0 = raw[0].toInt() and 0xff
                val b1 = raw[1].toInt() and 0xff
                val b2 = raw[2].toInt() and 0xff
                val b3 = raw[3].toInt() and 0xff
                // ULA fc00::/7, Multicast ff00::/8, Link-local fe80::/10
                if ((b0 and 0xfe) == 0xfc || b0 == 0xff) return false
                if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return false
                // RFC 6666 discard-only 100::/64
                if (b0 == 0x01 && b1 == 0x00 && (2 until 8).all { raw[it].toInt() == 0 }) return false
                // RFC 3849 documentation 2001:db8::/32 & RFC 5180 benchmarking 2001:2::/48
                if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0d && b3 == 0xb8) return false
                if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x02 &&
                    raw[4].toInt() == 0 && raw[5].toInt() == 0
                ) {
                    return false
                }
                // LN-15: Iran TIC national IPv6 DNS poison sinkhole prefix 2001:4188:2:600::/64
                if (b0 == 0x20 && b1 == 0x01 && b2 == 0x41 && b3 == 0x88 &&
                    (raw[4].toInt() and 0xff) == 0x00 &&
                    (raw[5].toInt() and 0xff) == 0x02 &&
                    (raw[6].toInt() and 0xff) == 0x06 &&
                    (raw[7].toInt() and 0xff) == 0x00
                ) {
                    return false
                }
                // IPv4-mapped ::ffff:0:0/96 -> enforce full IPv4 bogon/poison checks
                if ((0 until 10).all { raw[it].toInt() == 0 } &&
                    (raw[10].toInt() and 0xff) == 0xff &&
                    (raw[11].toInt() and 0xff) == 0xff
                ) {
                    val v4b0 = raw[12].toInt() and 0xff
                    val v4b1 = raw[13].toInt() and 0xff
                    if (v4b0 == 192 && v4b1 == 168) return false
                    if (v4b0 == 172 && v4b1 in 16..31) return false
                    if (v4b0 == 169 && v4b1 == 254) return false
                    if (v4b0 >= 224) return false
                    return isUsablePublicIpv4Bytes(v4b0, v4b1)
                }
            }
            return true
        }

        private fun isUsablePublicIpv4Bytes(b0: Int, b1: Int): Boolean {
            // Reject Iran ISP poison `10.x.x.x`, CGNAT/`mapdns` `100.64.0.0/10`, and benchmark/`tun0` `198.18.0.0/15`
            if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) return false
            if (b0 == 100 && (b1 and 0xc0) == 64) return false
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false
            return true
        }

        internal data class AdaptiveDirectTlsPair(
            val raw: Socket,
            val ssl: SSLSocket
        ) {
            fun closeQuietly() {
                // Always close underlying raw socket FIRST so Conscrypt SSLSocket never blocks in SSL_shutdown
                runCatching { raw.close() }
                runCatching { ssl.close() }
            }
        }

        internal fun clearAdaptiveTlsSplitCacheForTest() =
            VlessAdaptiveTlsEngine.clearAdaptiveTlsSplitCacheForTest()

        internal fun shouldStartWithSplitTls(
            scopeKey: String,
            mode: TlsRecordSplitMode = TlsRecordSplitMode.AUTO_ADAPTIVE,
            nowEpochMs: Long = System.currentTimeMillis()
        ): Boolean = VlessAdaptiveTlsEngine.shouldStartWithSplitTls(scopeKey, mode, nowEpochMs)

        internal fun hasCachedAdaptiveTlsFlavor(scopeKey: String, nowEpochMs: Long = System.currentTimeMillis()): Boolean =
            VlessAdaptiveTlsEngine.hasCachedAdaptiveTlsFlavor(scopeKey, nowEpochMs)

        internal fun buildTlsFlavorLadder(
            scopeKey: String,
            mode: TlsRecordSplitMode = TlsRecordSplitMode.AUTO_ADAPTIVE,
            nowEpochMs: Long = System.currentTimeMillis(),
            embeddedDesyncEnabled: Boolean = false
        ): List<TlsHandshakeFlavor> = VlessAdaptiveTlsEngine.buildTlsFlavorLadder(scopeKey, mode, nowEpochMs, embeddedDesyncEnabled)

                internal fun recordAdaptiveTlsFlavorOutcome(scopeKey: String, flavor: TlsHandshakeFlavor, succeeded: Boolean, nowEpochMs: Long = System.currentTimeMillis()) =
            VlessAdaptiveTlsEngine.recordAdaptiveTlsFlavorOutcome(scopeKey, flavor, succeeded, nowEpochMs)

        internal fun recordAdaptiveTlsOutcome(scopeKey: String, usedSplit: Boolean, succeeded: Boolean, nowEpochMs: Long = System.currentTimeMillis()) =
            VlessAdaptiveTlsEngine.recordAdaptiveTlsOutcome(scopeKey, usedSplit, succeeded, nowEpochMs)

        internal fun isRetriableTlsDpiInterference(err: Throwable): Boolean =
            VlessAdaptiveTlsEngine.isRetriableTlsDpiInterference(err)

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
            val pair = VlessAdaptiveTlsEngine.openAdaptiveDirectTlsSocket(targetAddr, sniHost, port, timeoutMs, protectSocket, sslFactory, mode, desyncPreset, desyncDsl)
            return AdaptiveDirectTlsPair(pair.raw, pair.ssl)
        }

                private fun bindLocalListener(
            host: String,
            preferredPort: Int,
            reservedPorts: Set<Int>
        ): ServerSocket {
            val addr = InetAddress.getByName(host)
            if (preferredPort in 1024..65535 && preferredPort !in reservedPorts) {
                runCatching {
                    val srv = ServerSocket()
                    srv.reuseAddress = true
                    srv.bind(InetSocketAddress(addr, preferredPort), 128)
                    return srv
                }
            }
            repeat(12) {
                val srv = ServerSocket()
                srv.reuseAddress = false
                srv.bind(InetSocketAddress(addr, 0), 128)
                if (srv.localPort !in reservedPorts) return srv
                runCatching { srv.close() }
            }
            return ServerSocket(0, 128, addr)
        }

        private fun readSocksAddress(input: InputStream, atyp: Int): String? = VlessSocksCodec.readSocksAddress(input, atyp)

        private fun sendSocksReply(out: OutputStream, rep: Int) = VlessSocksCodec.sendSocksReply(out, rep)

        private fun parseSocksUdpHeader(buf: ByteArray, totalLen: Int): Triple<String, Int, Int>? = VlessSocksCodec.parseSocksUdpHeader(buf, totalLen)

        private fun buildSocksUdpDatagram(host: String, port: Int, payload: ByteArray): ByteArray = VlessSocksCodec.buildSocksUdpDatagram(host, port, payload)

        private fun parsePlainHttpTarget(rawTarget: String, hostHeader: String): Triple<String, Int, String>? = VlessSocksCodec.parsePlainHttpTarget(rawTarget, hostHeader)

        private fun readAsciiLine(input: InputStream): String? = VlessSocksCodec.readAsciiLine(input)

        private fun readExact(input: InputStream, dst: ByteArray, offset: Int, len: Int) = VlessSocksCodec.readExact(input, dst, offset, len)

        internal data class AntiDpiHttpResponse(
            val statusCode: Int,
            val headersLower: Map<String, String>,
            val body: String
        )

        internal fun resolveCleanPublicIp(
            domain: String,
            protectSocket: ((Socket) -> Unit)? = null,
            protectDatagram: ((DatagramSocket) -> Unit)? = null,
            preferIpv6: Boolean = true
        ): String? {
            val cleanHost = domain.trim().removePrefix("[").removeSuffix("]")
            if (cleanHost.isEmpty()) return null
            if (VlessWire.isIpLiteral(cleanHost) || cleanHost.equals("localhost", ignoreCase = true)) {
                return cleanHost
            }

            val useV6First = preferIpv6 && hasGlobalIpv6Route(protectDatagram)
            val cacheKey = "${cleanHost.lowercase()}|v6=$useV6First"
            val now = System.currentTimeMillis()
            cleanDnsCache[cacheKey]?.let { (ip, expMs) ->
                if (now < expMs) return ip
            }

            val qtypes = if (useV6First) listOf(DNS_TYPE_AAAA, DNS_TYPE_A) else listOf(DNS_TYPE_A)
            val dohEndpoints = if (useV6First) CLEAN_DOH_ENDPOINTS_V6 + CLEAN_DOH_ENDPOINTS else CLEAN_DOH_ENDPOINTS
            val udpServers = if (useV6First) CLEAN_DNS_SERVERS_V6 + CLEAN_DNS_SERVERS else CLEAN_DNS_SERVERS

            fun queryDohOnce(dohIp: String, dohHost: String, qtype: Int): String? = runCatching {
                val query = buildDnsRecordQuery(cleanHost, qtype)
                val pair = openAdaptiveDirectTlsSocket(
                    targetAddr = InetSocketAddress(InetAddress.getByName(dohIp), 443),
                    sniHost = dohHost,
                    port = 443,
                    timeoutMs = 2_200,
                    protectSocket = protectSocket
                )
                try {
                    val socket = pair.ssl
                    val out = socket.getOutputStream()
                    val hdr = (
                        "POST /dns-query HTTP/1.1\r\n" +
                            "Host: $dohHost\r\n" +
                            "Content-Type: application/dns-message\r\n" +
                            "Accept: application/dns-message\r\n" +
                            "Content-Length: ${query.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.US_ASCII)
                    out.write(hdr)
                    out.write(query)
                    out.flush()

                    val inp = BufferedInputStream(socket.getInputStream(), 2_048)
                    val statusLine = readAsciiLine(inp) ?: return@runCatching null
                    if (!statusLine.contains(" 200")) return@runCatching null
                    var contentLen = -1
                    while (true) {
                        val line = readAsciiLine(inp) ?: break
                        if (line.isEmpty()) break
                        if (line.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLen = line.substringAfter(':').trim().toIntOrNull() ?: -1
                        }
                    }
                    val dnsBytes = if (contentLen in 12..4096) {
                        val b = ByteArray(contentLen)
                        readExact(inp, b, 0, contentLen)
                        b
                    } else {
                        inp.readBytes()
                    }
                    parseFirstCleanIpRecord(dnsBytes, dnsBytes.size, query[0], query[1], qtype)
                } finally {
                    pair.closeQuietly()
                }
            }.getOrNull()

            for (qtype in qtypes) {
                for ((dohIp, dohHost) in dohEndpoints) {
                    val resolved = queryDohOnce(dohIp, dohHost, qtype)
                    if (resolved != null) {
                        cleanDnsCache[cacheKey] = resolved to (now + CLEAN_DNS_TTL_MS)
                        return resolved
                    }
                }
            }

            for (qtype in qtypes) {
                for (resolverIp in udpServers) {
                    val resolved = runCatching {
                        val query = buildDnsRecordQuery(cleanHost, qtype)
                        val sock = DatagramSocket()
                        try {
                            protectDatagram?.invoke(sock)
                            sock.soTimeout = 1_400
                            sock.send(DatagramPacket(query, query.size, InetSocketAddress(InetAddress.getByName(resolverIp), 53)))
                            val resp = ByteArray(512)
                            val pkt = DatagramPacket(resp, resp.size)
                            sock.receive(pkt)
                            parseFirstCleanIpRecord(resp, pkt.length, query[0], query[1], qtype)
                        } finally {
                            runCatching { sock.close() }
                        }
                    }.getOrNull()
                    if (resolved != null) {
                        cleanDnsCache[cacheKey] = resolved to (now + CLEAN_DNS_TTL_MS)
                        return resolved
                    }
                }
            }

            for (qtype in qtypes) {
                for (resolverIp in udpServers.take(2)) {
                    val resolved = runCatching {
                        val query = buildDnsRecordQuery(cleanHost, qtype)
                        val sock = Socket(Proxy.NO_PROXY)
                        try {
                            protectSocket?.invoke(sock)
                            sock.tcpNoDelay = true
                            sock.soTimeout = 1_900
                            sock.connect(InetSocketAddress(InetAddress.getByName(resolverIp), 53), 1_900)
                            val out = sock.getOutputStream()
                            val framed = ByteArray(2 + query.size)
                            framed[0] = ((query.size ushr 8) and 0xff).toByte()
                            framed[1] = (query.size and 0xff).toByte()
                            System.arraycopy(query, 0, framed, 2, query.size)
                            out.write(framed)
                            out.flush()
                            val inp = sock.getInputStream()
                            val b0 = inp.read()
                            val b1 = inp.read()
                            if (b0 < 0 || b1 < 0) return@runCatching null
                            val len = ((b0 and 0xff) shl 8) or (b1 and 0xff)
                            if (len !in 12..2048) return@runCatching null
                            val resp = ByteArray(len)
                            readExact(inp, resp, 0, len)
                            parseFirstCleanIpRecord(resp, len, query[0], query[1], qtype)
                        } finally {
                            runCatching { sock.close() }
                        }
                    }.getOrNull()
                    if (resolved != null) {
                        cleanDnsCache[cacheKey] = resolved to (now + CLEAN_DNS_TTL_MS)
                        return resolved
                    }
                }
            }

            return runCatching {
                val all = InetAddress.getAllByName(cleanHost).filter { isUsablePublicEndpointIp(it) }
                val sorted = if (useV6First) {
                    all.sortedByDescending { it is Inet6Address }
                } else {
                    all.sortedByDescending { it is Inet4Address }
                }
                sorted.firstOrNull()?.hostAddress?.substringBefore('%')
            }.getOrNull()?.also { ip ->
                cleanDnsCache[cacheKey] = ip to (now + 60_000L)
            }
        }

        /**
         * Performs an HTTPS `GET` using Clean DoH DNS + `ClientHelloSplitSocket` SNI splitting
         * so in-app Update Check (`BUG-2026-013`) succeeds even when Arena is disconnected on
         * a DPI-restricted ISP that poisons DNS or resets `github.com` / `api.github.com` SNI.
         */
        internal fun fetchHttpsTextAntiDpi(
            urlStr: String,
            userAgent: String = "ArenaVPN-Updater/2.4",
            acceptHeader: String = "application/json",
            timeoutMs: Int = 8_500,
            maxRedirects: Int = 4
        ): AntiDpiHttpResponse {
            var currentUrl = java.net.URL(urlStr)
            repeat(maxRedirects + 1) {
                if (!currentUrl.protocol.equals("https", ignoreCase = true)) {
                    throw IOException("Unsupported protocol '${currentUrl.protocol}' in updater")
                }
                val host = currentUrl.host.takeIf { it.isNotBlank() }
                    ?: throw IOException("Missing host in updater URL")
                val port = if (currentUrl.port in 1..65535) currentUrl.port else 443
                val pathAndQuery = buildString {
                    append(currentUrl.path.ifEmpty { "/" })
                    if (!currentUrl.query.isNullOrEmpty()) append('?').append(currentUrl.query)
                }

                // Companion updater path has no VLESS session policy; preserve the resolver's
                // existing default (prefer IPv6 when a global route is available).
                val targetIp = resolveCleanPublicIp(host)
                    ?: throw IOException("Clean DNS could not resolve '$host'")
                val pair = openAdaptiveDirectTlsSocket(
                    targetAddr = InetSocketAddress(InetAddress.getByName(targetIp), port),
                    sniHost = host,
                    port = port,
                    timeoutMs = timeoutMs
                )
                val ssl: SSLSocket = pair.ssl
                try {
                    val bracketedHost = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
                    val hostHdr = if (port == 443) bracketedHost else "$bracketedHost:$port"
                    val req = (
                        "GET $pathAndQuery HTTP/1.1\r\n" +
                            "Host: $hostHdr\r\n" +
                            "User-Agent: $userAgent\r\n" +
                            "Accept: $acceptHeader\r\n" +
                            "Accept-Encoding: identity\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.ISO_8859_1)
                    ssl.getOutputStream().apply {
                        write(req)
                        flush()
                    }

                    val inp = BufferedInputStream(ssl.getInputStream(), 16_384)
                    val statusLine = readAsciiLine(inp)
                        ?: throw IOException("Empty HTTP status line from $host")
                    val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull()
                        ?: throw IOException("Malformed HTTP status '$statusLine'")
                    val hdrs = LinkedHashMap<String, String>()
                    while (true) {
                        val h = readAsciiLine(inp) ?: break
                        if (h.isEmpty()) break
                        val colon = h.indexOf(':')
                        if (colon > 0) {
                            hdrs[h.substring(0, colon).trim().lowercase()] = h.substring(colon + 1).trim()
                        }
                    }

                    if (code in setOf(301, 302, 303, 307, 308)) {
                        val loc = hdrs["location"].orEmpty()
                        if (loc.isNotBlank()) {
                            currentUrl = java.net.URL(currentUrl, loc)
                            return@repeat
                        }
                    }

                    val bodyBytes = if (hdrs["transfer-encoding"]?.contains("chunked", ignoreCase = true) == true) {
                        readChunkedHttpBody(inp, maxBytes = 512 * 1024)
                    } else {
                        val cLen = hdrs["content-length"]?.toIntOrNull() ?: -1
                        if (cLen in 0..(512 * 1024)) {
                            val b = ByteArray(cLen)
                            readExact(inp, b, 0, cLen)
                            b
                        } else {
                            readBoundedToEof(inp, maxBytes = 512 * 1024)
                        }
                    }
                    return AntiDpiHttpResponse(
                        statusCode = code,
                        headersLower = hdrs,
                        body = String(bodyBytes, Charsets.UTF_8)
                    )
                } finally {
                    pair.closeQuietly()
                }
            }
            throw IOException("Too many redirects fetching $urlStr")
        }

        private fun readChunkedHttpBody(inp: InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream(4_096)
            while (true) {
                val sizeLine = readAsciiLine(inp) ?: break
                val hexPart = sizeLine.substringBefore(';').trim()
                val chunkLen = hexPart.toIntOrNull(16) ?: break
                if (chunkLen <= 0) {
                    readAsciiLine(inp)
                    break
                }
                if (out.size() + chunkLen > maxBytes) {
                    throw IOException("HTTP chunked response exceeded $maxBytes bytes")
                }
                val buf = ByteArray(chunkLen)
                readExact(inp, buf, 0, chunkLen)
                out.write(buf)
                readAsciiLine(inp) // trailing CRLF
            }
            return out.toByteArray()
        }

        private fun readBoundedToEof(inp: InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream(4_096)
            val buf = ByteArray(8_192)
            while (true) {
                val n = inp.read(buf)
                if (n < 0) break
                if (out.size() + n > maxBytes) {
                    throw IOException("HTTP response exceeded $maxBytes bytes")
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }
}


/**
 * Read-only health view of the VLESS data plane (`BUG-2026-038`, `BUG-2026-039`).
 *
 * The point is to make a "connected but nothing moves" state observable: it says how many streams
 * are live, whether the worker pools are at their ceiling, how many local connections were turned
 * away, whether the listener loops are still alive, and how long ago the outbound line last worked.
 *
 * Everything here is a pure function of a [Snapshot] so it can be unit-tested without Android.
 */
internal object VlessStreamHealth {

    data class Snapshot(
        val activeStreams: Int,
        val totalStreams: Long,
        val upThreads: Int,
        val upQueue: Int,
        val upCapacity: Int,
        val downThreads: Int,
        val downQueue: Int,
        val downCapacity: Int,
        val rejectedStreams: Long,
        val acceptAlive: Boolean,
        val sinceLastDialOkMs: Long?,
        /** Streams reclaimed to free a worker slot; non-zero means the pool really hit its roof. */
        val evictedStreams: Long = 0L
    ) {
        /** Every worker is busy and someone is already waiting for a thread. */
        val saturated: Boolean
            get() = (upThreads >= upCapacity || downThreads >= downCapacity) &&
                (upQueue > 0 || downQueue > 0)

        /**
         * Whether the line is worth printing. An idle tunnel with healthy counters stays silent;
         * the moment anything is live, rejected, or dead, the line appears.
         */
        val shouldReport: Boolean
            get() = activeStreams > 0 || rejectedStreams > 0 || evictedStreams > 0 || !acceptAlive
    }

    /** Human-readable age for the "last good dial" field; `-` when it never happened. */
    fun describeAge(ms: Long?): String {
        if (ms == null) return "-"
        if (ms < 1_000L) return "${ms.coerceAtLeast(0)}ms"
        val secs = ms / 1_000L
        if (secs < 60L) return "${secs}s"
        val mins = secs / 60L
        return if (mins < 60L) "${mins}m" else "${mins / 60L}h"
    }

    /**
     * One line for the ring buffer. Kept ASCII and compact because it is printed every 30 s while
     * a session is busy.
     */
    fun format(snapshot: Snapshot): String {
        val state = when {
            !snapshot.acceptAlive -> "DEAD"
            snapshot.saturated -> "SATURATED"
            else -> "OK"
        }
        return "[VLESS] Health $state streams=${snapshot.activeStreams}/${snapshot.totalStreams}" +
            " up=${snapshot.upThreads}/${snapshot.upCapacity}q${snapshot.upQueue}" +
            " down=${snapshot.downThreads}/${snapshot.downCapacity}q${snapshot.downQueue}" +
            " rejected=${snapshot.rejectedStreams}" +
            " evicted=${snapshot.evictedStreams}" +
            " lastDial=${describeAge(snapshot.sinceLastDialOkMs)}"
    }
}

/**
 * Tracks the streams that currently own a relay worker slot (`BUG-2026-038`, `BUG-2026-040`).
 *
 * The uplink pool is a hard ceiling: one thread per local TCP stream, held from `accept` until the
 * client or the exit closes the connection. A phone keeps dozens of idle keep-alive sockets open,
 * so the pool fills up long before the user is actually moving data — and from that moment a new
 * connection is either queued and never read (the app waits until its own connect timeout) or
 * dropped outright.
 *
 * This registry lets the accept loop pick a better victim than the newest connection: the stream
 * that has been silent for the longest time. Closing it returns a worker to the pool so the
 * connection the user is waiting for is served instead. Selection is deliberately free of sockets,
 * threads and Android types so the policy can be unit-tested.
 */
/**
 * Decides when a VLESS session has to be rebuilt (`BUG-2026-039`).
 *
 * [VlessWsEngineSession.isRunning] deliberately keeps answering `true` for a session whose local
 * accept loop died: the rest of the service reads it as "this engine is the active one the user
 * asked for" (the toggle, the always-on recycler, the TUN target check), so redefining it would
 * flip those decisions on a tunnel that is still up. The death of the listener is therefore
 * reported separately through `isAcceptLoopDead`, and this predicate is the single place that has
 * to combine the two — the service monitor that already owns the bounded soft-rebind recovery.
 */
internal object VlessSessionWatchdog {

    /**
     * @param sessionRunning `VlessWsEngineSession.isRunning`
     * @param acceptLoopDead `VlessWsEngineSession.isAcceptLoopDead` — a deaf session that still
     *   claims to be running, which is exactly the state `isRunning` cannot express
     * @param shroudlyFrontRunning false only when a Shroudly front is attached and has died
     * @param bridgeDied the core carrying the VLESS hop reported `done`
     * @param gephBridgeDied the Geph bridge carrying the VLESS hop is no longer running
     */
    fun shouldRecover(
        sessionRunning: Boolean,
        acceptLoopDead: Boolean,
        shroudlyFrontRunning: Boolean,
        bridgeDied: Boolean,
        gephBridgeDied: Boolean
    ): Boolean = !sessionRunning || acceptLoopDead || !shroudlyFrontRunning || bridgeDied || gephBridgeDied
}

internal class VlessStreamSlots {

    private class Slot(
        val lastActivityNs: AtomicLong,
        val registeredAtNs: Long,
        val closeAction: () -> Unit
    ) {
        /** Downgrades an uninitialised clock to "just opened" instead of "idle since boot". */
        fun effectiveActivityNs(): Long = lastActivityNs.get().takeIf { it > 0L } ?: registeredAtNs

        /** Guards against reclaiming the same stream twice while it is still unwinding. */
        val evicted = AtomicBoolean(false)
    }

    private val slots = ConcurrentHashMap<Long, Slot>()
    private val ids = AtomicLong(0L)

    val size: Int
        get() = slots.size

    /**
     * Registers one live stream. [lastActivityNs] is the stream's own clock (updated on every byte
     * in either direction); [closeAction] must be safe to call from any thread.
     *
     * The returned id has to be passed to [unregister] on every exit path of the stream.
     */
    fun register(
        lastActivityNs: AtomicLong,
        nowNs: Long = System.nanoTime(),
        closeAction: () -> Unit
    ): Long {
        val id = ids.incrementAndGet()
        slots[id] = Slot(lastActivityNs, nowNs, closeAction)
        return id
    }

    fun unregister(id: Long) {
        slots.remove(id)
    }

    /**
     * Closes the registered stream that has been silent for at least [minIdleNs] and for longer
     * than any other candidate, and returns its id. Returns `null` when nothing is idle enough to
     * be sacrificed — the caller then keeps its old behaviour.
     */
    fun evictLongestIdle(nowNs: Long, minIdleNs: Long): Long? {
        var bestId = -1L
        var bestIdle = minIdleNs - 1L
        for ((id, slot) in slots) {
            if (slot.evicted.get()) continue
            val idle = nowNs - slot.effectiveActivityNs()
            if (idle < minIdleNs) continue
            if (idle > bestIdle) {
                bestIdle = idle
                bestId = id
            }
        }
        if (bestId < 0L) return null
        val slot = slots[bestId] ?: return null
        if (!slot.evicted.compareAndSet(false, true)) return null
        runCatching { slot.closeAction() }
        return bestId
    }

    /** Drops every registration without closing anything; used when a session is (re)started. */
    fun clear() {
        slots.clear()
    }
}

/**
 * LN-27 / FG-08: Outbound Half-Open TCP Dial Rate Limiter & Conntrack Storm Circuit Breaker.
 *
 * Permits an instant zero-latency burst ([burstTokens] sockets) for foreground page/app opens,
 * paces sustained background retry storms to ~24 dials/sec ([paceMs] = 41 ms), caps concurrent
 * half-open handshakes to [maxConcurrent], and fast-rejects excess queue storms beyond [maxQueueMs].
 */
internal class VlessHalfOpenDialLimiter(
    maxConcurrent: Int = 24,
    val paceMs: Long = 41L,
    val burstTokens: Int = 8,
    val maxQueueMs: Long = 1_200L
) {
    private val inflightSemaphore = Semaphore(maxConcurrent.coerceAtLeast(1))
    private val pacerLock = Any()
    private var nextSlotMs: Long = 0L

    fun scheduleWaitMs(nowMs: Long): Long = synchronized(pacerLock) {
        val burstWindowMs = paceMs * burstTokens.coerceAtLeast(1)
        if (nextSlotMs > nowMs + maxQueueMs + paceMs) {
            nextSlotMs = nowMs
        }
        val floorMs = (nowMs - burstWindowMs).coerceAtLeast(0L)
        if (nextSlotMs < floorMs) {
            nextSlotMs = floorMs
        }
        val scheduled = nextSlotMs
        val waitMs = (scheduled - nowMs).coerceAtLeast(0L)
        if (waitMs > maxQueueMs) {
            return@synchronized -1L
        }
        nextSlotMs = scheduled + paceMs
        waitMs
    }

    fun <T> withHalfOpenSlot(
        timeoutMs: Int,
        shouldAbort: () -> Boolean = { false },
        onThrottled: () -> Unit = {},
        block: () -> T
    ): T {
        val acquireBudgetMs = minOf(maxQueueMs, timeoutMs.coerceAtLeast(100).toLong())
        val acquired = try {
            inflightSemaphore.tryAcquire(acquireBudgetMs, TimeUnit.MILLISECONDS)
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
            throw SocketException("Interrupted waiting for half-open dial slot")
        }
        if (!acquired) {
            onThrottled()
            throw SocketTimeoutException("Half-open dial storm circuit breaker tripped")
        }
        try {
            if (shouldAbort()) {
                throw SocketException("Outbound dial aborted")
            }
            val waitMs = scheduleWaitMs(System.currentTimeMillis())
            if (waitMs < 0L) {
                onThrottled()
                throw SocketException("Half-open dial rate queue exceeded ${maxQueueMs}ms storm cap")
            }
            if (waitMs > 0L) {
                onThrottled()
                var remaining = waitMs
                while (remaining > 0L) {
                    if (shouldAbort()) {
                        throw SocketException("Outbound dial aborted")
                    }
                    val step = minOf(remaining, 20L)
                    try {
                        Thread.sleep(step)
                    } catch (ie: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw SocketException("Interrupted during half-open dial pacing")
                    }
                    remaining -= step
                }
            }
            return block()
        } finally {
            inflightSemaphore.release()
        }
    }
}

/**
 * LN-27 / FG-07: Rolling 1-second throughput monitor for automatic > 24 MiB/s multi-IP load spreading.
 *
 * Activates when combined tunnel throughput `(bytesUp + bytesDown)` reaches [highWaterBps]
 * (`24 MiB/s`), holds active across [holdWindowMs] hysteresis while throughput stays above
 * [lowWaterBps] (`16 MiB/s`), and deactivates cleanly once bulk transfer subsides.
 */
internal class VlessThroughputLoadSpreader(
    val highWaterBps: Long = 24L * 1024L * 1024L,
    val lowWaterBps: Long = 16L * 1024L * 1024L,
    val holdWindowMs: Long = 15_000L,
    val sampleWindowMs: Long = 1_000L
) {
    private val lock = Any()
    private var initialized = false
    private var lastSampleAtMs = 0L
    private var lastTotalBytes = 0L
    private var lastAboveLowWaterAtMs = 0L

    @Volatile
    private var spreadActive = false

    fun isActive(): Boolean = spreadActive

    fun sampleAndCheckActive(totalBytes: Long, nowMs: Long): Boolean {
        synchronized(lock) {
            if (!initialized || nowMs < lastSampleAtMs) {
                initialized = true
                lastSampleAtMs = nowMs
                lastTotalBytes = totalBytes.coerceAtLeast(0L)
                return spreadActive
            }
            val elapsedMs = nowMs - lastSampleAtMs
            if (elapsedMs < sampleWindowMs) {
                return spreadActive
            }
            val safeTotal = totalBytes.coerceAtLeast(lastTotalBytes)
            val deltaBytes = safeTotal - lastTotalBytes
            lastSampleAtMs = nowMs
            lastTotalBytes = safeTotal

            val rateBps = (deltaBytes * 1_000L) / elapsedMs.coerceAtLeast(1L)
            if (rateBps >= highWaterBps) {
                spreadActive = true
                lastAboveLowWaterAtMs = nowMs
            } else if (spreadActive) {
                if (rateBps >= lowWaterBps) {
                    lastAboveLowWaterAtMs = nowMs
                } else if (nowMs - lastAboveLowWaterAtMs >= holdWindowMs) {
                    spreadActive = false
                }
            }
            return spreadActive
        }
    }
}
