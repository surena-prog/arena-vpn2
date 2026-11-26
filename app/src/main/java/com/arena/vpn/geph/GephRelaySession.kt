package com.arena.vpn.geph

import android.content.Context
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.GephChainMode
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.model.ShroudlyChainMode
import com.arena.vpn.model.VlessAetherHop
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyDnsWire
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import com.arena.vpn.shroudly.ShroudlySocks5Client
import com.arena.vpn.shroudly.ShroudlySocksAuth
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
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
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Structured events emitted as line-delimited JSON on `stdout` by `core/geph5-relay` (`libgeph5.so`).
 */
sealed class GephRelayEvent {
    data class Stage(val phase: String, val detail: String) : GephRelayEvent()
    data class Pow(val difficulty: Int, val progress: Double, val elapsedMs: Long) : GephRelayEvent()
    data class Connected(
        val socks5: String,
        val http: String,
        val exitCountry: String,
        val exitCity: String,
        val tier: String,
        val bridgeProto: String,
        val bridgeAddr: String
    ) : GephRelayEvent()
    data class Stats(
        val txBytes: Long,
        val rxBytes: Long,
        val pingMs: Long,
        val activeSessions: Int,
        val tier: String
    ) : GephRelayEvent()
    data class Warn(val code: String, val msg: String) : GephRelayEvent()
    data class Error(val code: String, val msg: String) : GephRelayEvent()

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        fun parseLine(rawLine: String): GephRelayEvent? {
            val trimmed = rawLine.trim()
            if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null
            val obj = runCatching { json.parseToJsonElement(trimmed).jsonObject }.getOrNull() ?: return null
            return when (obj["event"]?.jsonPrimitive?.content) {
                "stage" -> Stage(
                    phase = obj["phase"]?.jsonPrimitive?.content.orEmpty(),
                    detail = obj["detail"]?.jsonPrimitive?.content.orEmpty()
                )
                "pow" -> Pow(
                    difficulty = obj["difficulty"]?.jsonPrimitive?.intOrNull ?: 0,
                    progress = (obj["progress"]?.jsonPrimitive?.doubleOrNull ?: 0.0).coerceIn(0.0, 1.0),
                    elapsedMs = obj["elapsed_ms"]?.jsonPrimitive?.longOrNull ?: 0L
                )
                "connected" -> Connected(
                    socks5 = obj["socks5"]?.jsonPrimitive?.content.orEmpty(),
                    http = obj["http"]?.jsonPrimitive?.content.orEmpty(),
                    exitCountry = obj["exit_country"]?.jsonPrimitive?.content.orEmpty().uppercase(),
                    exitCity = obj["exit_city"]?.jsonPrimitive?.content.orEmpty(),
                    tier = obj["tier"]?.jsonPrimitive?.content.orEmpty().lowercase().ifBlank { "free" },
                    bridgeProto = obj["bridge_proto"]?.jsonPrimitive?.content.orEmpty(),
                    bridgeAddr = obj["bridge_addr"]?.jsonPrimitive?.content.orEmpty()
                )
                "stats" -> Stats(
                    txBytes = obj["tx_bytes"]?.jsonPrimitive?.longOrNull ?: 0L,
                    rxBytes = obj["rx_bytes"]?.jsonPrimitive?.longOrNull ?: 0L,
                    pingMs = obj["ping_ms"]?.jsonPrimitive?.longOrNull ?: 0L,
                    activeSessions = obj["active_sessions"]?.jsonPrimitive?.intOrNull ?: 0,
                    tier = obj["tier"]?.jsonPrimitive?.content.orEmpty().lowercase()
                )
                "warn" -> Warn(
                    code = obj["code"]?.jsonPrimitive?.content.orEmpty(),
                    msg = obj["msg"]?.jsonPrimitive?.content.orEmpty()
                )
                "error" -> Error(
                    code = obj["code"]?.jsonPrimitive?.content.orEmpty(),
                    msg = obj["msg"]?.jsonPrimitive?.content.orEmpty()
                )
                else -> null
            }
        }
    }
}

data class GephRelaySnapshot(
    val connected: Boolean = false,
    val phase: String = "starting",
    val detail: String = "",
    val powProgress: Double = 0.0,
    val powDifficulty: Int = 0,
    val exitCountry: String = "",
    val exitCity: String = "",
    val tier: String = "free",
    val bridgeProto: String = "",
    val bridgeAddr: String = "",
    val upBytes: Long = 0L,
    val downBytes: Long = 0L,
    val pingMs: Long = 0L,
    val activeSessions: Int = 0,
    val adsBlocked: Long = 0L,
    val domesticBypassed: Long = 0L,
    val lastError: String = ""
) {
    val isFullSpeedTier: Boolean
        get() = tier == "plus" || tier == "direct"

    val exitRelay: String
        get() = listOf(exitCountry, exitCity)
            .filter { it.isNotBlank() }
            .joinToString(" • ")
            .ifBlank { bridgeAddr }

    val rttMs: Long
        get() = pingMs
}

/**
 * Isolated supervisor & optional edge-router for `libgeph5.so` (`core/geph5-relay`).
 *
 * Two operating modes:
 * 1. **Carrier / Bridge Mode (`enableEdgeRouting = false`)**:
 *    `libgeph5.so` binds directly on `127.0.0.1:<boundSocksPort>` with zero extra socket hop
 *    (used for `Geph5 -> WARP/MASQUE`, `Geph5 -> VLESS`, and `Shroudly -> Geph5 -> VLESS`).
 * 2. **Outermost Exit Mode (`enableEdgeRouting = true`)**:
 *    `libgeph5.so` binds on an internal `127.0.0.1` loopback port while [GephRelaySession] exposes
 *    the user/TUN SOCKS5 + optional HTTP CONNECT listeners with:
 *    - **Encrypted DoH-over-Geph5 (`TCP:443`)** for any `:53` TCP/UDP DNS query (so hardcoded
 *      `8.8.8.8:53` / `1.1.1.1:53` queries and `TunnelLeakSelfTester` succeed 100% even on Geph5
 *      Free Tier where exit port 53 is firewalled!),
 *    - **Domestic `.ir` & Iranian Bank/App Direct Bypass** (`domesticIrDirect = true`),
 *    - **Ad & Tracker Blocking** (`blockAdsAndTrackers = true`),
 *    - **Per-session SOCKS5 Authentication** (`requireSocksAuth = true`) in TUN mode.
 */
class GephRelaySession(
    private val nativeLibDir: String,
    private val stateDir: File,
    private val region: String = "",
    private val plusSecret: String = "",
    private val directExit: String = "",
    private val upstreamSocksPort: Int = 0,
    private val forceTcpBridges: Boolean = false,
    wifiModemGuard: Boolean = false,
    private val enableEdgeRouting: Boolean = true,
    private val bypassDomesticIr: Boolean = true,
    private val directDomains: Set<String> = emptySet(),
    private val blockAds: Boolean = false,
    private val adBlockMatcher: ShroudlyAdBlocker.DomainRuleMatcher? = null,
    private val protectDirectSocket: ((Socket) -> Unit)? = null,
    private val protectDirectDatagramSocket: ((DatagramSocket) -> Unit)? = null,
    private val onEvent: ((GephRelayEvent) -> Unit)? = null
) {
    private val running = AtomicBoolean(false)
    private val connectedFlag = AtomicBoolean(false)
    private val standbyMode = AtomicBoolean(false)
    private val connectedLatch = CountDownLatch(1)

    private val edgeUpBytes = AtomicLong(0L)
    private val edgeDownBytes = AtomicLong(0L)
    private val adsBlockedCount = AtomicLong(0L)
    private val domesticBypassCount = AtomicLong(0L)

    @Volatile
    var boundSocksPort: Int = 0
        private set

    @Volatile
    var boundHttpPort: Int = 0
        private set

    @Volatile
    var internalGephPort: Int = 0
        private set

    @Volatile
    var sessionAuth: ShroudlySocksAuth? = null
        private set

    @Volatile
    var wifiModemGuardActive: Boolean = wifiModemGuard

    @Volatile
    private var latestCoreSnap = GephRelaySnapshot()

    @Volatile
    private var childProcess: Process? = null

    @Volatile
    private var childStdinPipe: OutputStream? = null

    @Volatile
    private var edgeSocksServer: ServerSocket? = null

    @Volatile
    private var edgeHttpServer: ServerSocket? = null

    @Volatile
    private var socksAcceptThread: Thread? = null

    @Volatile
    private var httpAcceptThread: Thread? = null

    private val activeSockets: MutableSet<Socket> = Collections.synchronizedSet(HashSet())
    private val activeDatagrams: MutableSet<DatagramSocket> = Collections.synchronizedSet(HashSet())
    private val dohCache = ConcurrentHashMap<String, CachedDnsAnswer>()
    private val lastPowActivityMs = AtomicLong(0L)
    private val registrationStartedMs = AtomicLong(0L)
    private val lastLoggedPowMilestone = AtomicInteger(-1)

    /**
     * BUG-2026-138: monotonic clock in milliseconds for connect/PoW deadlines so NTP or manual
     * wall-clock jumps mid-connect cannot prematurely time out or stall `awaitConnected`.
     * Uses Android's `SystemClock.elapsedRealtime()` when non-zero (device runtime) and falls back
     * to `System.nanoTime()` in host JVM unit tests.
     */
    internal var clockMs: () -> Long = {
        val elapsed = runCatching { android.os.SystemClock.elapsedRealtime() }.getOrDefault(0L)
        if (elapsed > 0L) elapsed else (System.nanoTime() / 1_000_000L)
    }

    @Volatile
    private var workerPool: ThreadPoolExecutor? = null

    @Volatile
    private var downlinkPool: ThreadPoolExecutor? = null

    val isRunning: Boolean
        get() = running.get() && (childProcess == null || childProcess?.isAlive == true)

    fun snapshot(): GephRelaySnapshot {
        val core = latestCoreSnap
        return core.copy(
            upBytes = maxOf(core.upBytes, edgeUpBytes.get()),
            downBytes = maxOf(core.downBytes, edgeDownBytes.get()),
            adsBlocked = adsBlockedCount.get(),
            domesticBypassed = domesticBypassCount.get()
        )
    }

    fun setStandbyMode(standby: Boolean) {
        standbyMode.set(standby)
    }

    /**
     * Starts `libgeph5.so` (and optional local Edge Router listeners) without blocking for broker
     * handshake. Call [awaitConnected] afterwards with a coroutine/timeout budget.
     */
    fun start(
        listenHost: String = "127.0.0.1",
        preferredPort: Int = 1824,
        requireSocksAuth: Boolean = false,
        reservedPorts: Set<Int> = emptySet(),
        httpProxyPort: Int = 0
    ): Result<Int> = runCatching {
        if (!running.compareAndSet(false, true)) {
            return@runCatching boundSocksPort
        }
        try {
            yieldOrStopBackgroundPrewarm()
            lastPowActivityMs.set(0L)
            registrationStartedMs.set(0L)
            lastLoggedPowMilestone.set(-1)

            val binFile = File(nativeLibDir, "libgeph5.so")
            require(binFile.isFile && binFile.length() > 65_536L) {
                "libgeph5.so is missing from nativeLibraryDir (${binFile.absolutePath})"
            }
            stateDir.mkdirs()

            val pool = newElasticPool("geph5-edge")
            val downPool = newElasticPool("geph5-down")
            workerPool = pool
            downlinkPool = downPool

            if (enableEdgeRouting) {
                val auth = if (requireSocksAuth) ShroudlySocksAuth.random() else null
                sessionAuth = auth

                val socksSrv = bindServerSocket(listenHost, preferredPort, reservedPorts)
                edgeSocksServer = socksSrv
                boundSocksPort = socksSrv.localPort

                val usedPorts = reservedPorts + setOf(boundSocksPort)
                if (httpProxyPort > 0) {
                    val httpSrv = runCatching {
                        bindServerSocket(listenHost, httpProxyPort, usedPorts)
                    }.getOrNull()
                    if (httpSrv != null) {
                        edgeHttpServer = httpSrv
                        boundHttpPort = httpSrv.localPort
                    }
                }

                val internalPort = allocateEphemeralLoopbackPort(
                    reserved = usedPorts + setOfNotNull(boundHttpPort.takeIf { it > 0 })
                )
                internalGephPort = internalPort

                spawnGephProcess(
                    gephBin = binFile,
                    gephSocksListen = "127.0.0.1:$internalPort",
                    gephHttpListen = ""
                )

                // Dedicated accept threads outside workerPool (`BUG-2026-027`)
                socksAcceptThread = startDaemonThread("geph5-accept-socks") {
                    acceptEdgeSocksLoop(socksSrv)
                }
                edgeHttpServer?.let { hSrv ->
                    httpAcceptThread = startDaemonThread("geph5-accept-http") {
                        acceptEdgeHttpLoop(hSrv)
                    }
                }
            } else {
                sessionAuth = null
                val chosenPort = if (preferredPort > 0 && preferredPort !in reservedPorts && isLoopbackPortFree(preferredPort)) {
                    preferredPort
                } else {
                    allocateEphemeralLoopbackPort(reservedPorts)
                }
                boundSocksPort = chosenPort
                internalGephPort = chosenPort

                val gephHttp = if (httpProxyPort > 0 && httpProxyPort != chosenPort && isLoopbackPortFree(httpProxyPort)) {
                    boundHttpPort = httpProxyPort
                    "$listenHost:$httpProxyPort"
                } else {
                    ""
                }

                spawnGephProcess(
                    gephBin = binFile,
                    gephSocksListen = "$listenHost:$chosenPort",
                    gephHttpListen = gephHttp
                )
            }

            boundSocksPort
        } catch (t: Throwable) {
            stop()
            throw t
        }
    }

    /**
     * Starts ONLY the local Edge Router pointing to an already-listening upstream SOCKS5 port
     * (used in deterministic JVM unit tests without spawning the Android ELF binary).
     */
    internal fun startEdgeRouterOnlyForTest(
        upstreamTestSocksPort: Int,
        listenHost: String = "127.0.0.1",
        preferredPort: Int = 0,
        requireSocksAuth: Boolean = false
    ): Int {
        check(running.compareAndSet(false, true)) { "Already running" }
        internalGephPort = upstreamTestSocksPort
        connectedFlag.set(true)
        latestCoreSnap = latestCoreSnap.copy(connected = true, phase = "ready")
        connectedLatch.countDown()

        val pool = newElasticPool("geph5-edge-test")
        val downPool = newElasticPool("geph5-down-test")
        workerPool = pool
        downlinkPool = downPool
        sessionAuth = if (requireSocksAuth) ShroudlySocksAuth.random() else null

        val socksSrv = bindServerSocket(listenHost, preferredPort, setOf(upstreamTestSocksPort))
        edgeSocksServer = socksSrv
        boundSocksPort = socksSrv.localPort
        socksAcceptThread = startDaemonThread("geph5-test-accept-socks") {
            acceptEdgeSocksLoop(socksSrv)
        }
        return boundSocksPort
    }

    /**
     * Waits up to [timeoutMs] for `libgeph5.so` to emit `{"event":"connected",...}` AND bind its
     * internal SOCKS5 listener, returning early if the child process exits or [cancelCheck] fires.
     *
     * Progress-aware anti-cutoff (`BUG-2026-024`): whenever first-time `MelPoW` registration is
     * actively advancing (`lastPowActivityMs`), dynamically extends the deadline (up to 180s max)
     * so `libgeph5.so` is never killed mid-PoW while still failing fast when no PoW is running.
     */
    fun awaitConnected(
        timeoutMs: Long,
        cancelCheck: () -> Boolean = { false }
    ): Result<GephRelaySnapshot> = runCatching {
        // BUG-2026-138: a wall-clock deadline is not a duration. If NTP or the user
        // moves the clock backwards mid-connect, `now < deadline` stays true for as
        // long as the jump was, and the 180s ceiling silently becomes unbounded;
        // forwards, and a healthy connect is declared a timeout. `clockMs()` is
        // monotonic and survives deep sleep on Android (`elapsedRealtime`).
        val startedMs = clockMs()
        val hardCeilingMs = startedMs + maxOf(timeoutMs.coerceAtLeast(1_000L), 180_000L)
        var rollingDeadlineMs = startedMs + timeoutMs.coerceAtLeast(1_000L)

        while (clockMs() < rollingDeadlineMs) {
            if (!running.get() || cancelCheck()) {
                error("Cancelled while connecting Geph5")
            }
            if (connectedFlag.get() && isPortOpen("127.0.0.1", internalGephPort, 180)) {
                return@runCatching snapshot()
            }
            val proc = childProcess
            if (proc != null && !proc.isAlive) {
                val err = latestCoreSnap.lastError.ifBlank {
                    "Geph5 process exited early (code ${runCatching { proc.exitValue() }.getOrDefault(-1)})"
                }
                error(err)
            }
            val powAt = lastPowActivityMs.get()
            val now = clockMs()
            if (powAt > 0L && (now - powAt) in 0L until 15_000L) {
                rollingDeadlineMs = minOf(hardCeilingMs, maxOf(rollingDeadlineMs, now + 45_000L))
            }
            // Registration gets one bounded network budget, not a renewed budget per retry.
            val registrationAt = registrationStartedMs.get()
            if (registrationAt > 0L) {
                rollingDeadlineMs = minOf(hardCeilingMs, maxOf(rollingDeadlineMs, registrationAt + 90_000L))
            }
            connectedLatch.await(120L, TimeUnit.MILLISECONDS)
        }
        val err = latestCoreSnap.lastError.ifBlank { "Timed out establishing Geph5 bridge/exit session" }
        error(err)
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        connectedFlag.set(false)
        connectedLatch.countDown()

        runCatching { edgeSocksServer?.close() }
        edgeSocksServer = null
        runCatching { edgeHttpServer?.close() }
        edgeHttpServer = null
        socksAcceptThread?.interrupt()
        socksAcceptThread = null
        httpAcceptThread?.interrupt()
        httpAcceptThread = null

        synchronized(activeSockets) {
            for (s in activeSockets) {
                runCatching { s.shutdownOutput() }
                runCatching { s.close() }
            }
            activeSockets.clear()
        }
        synchronized(activeDatagrams) {
            for (d in activeDatagrams) {
                runCatching { d.close() }
            }
            activeDatagrams.clear()
        }

        // Trigger clean stdin-EOF shutdown in libgeph5.so (`BUG-2026-030` 35ms FIN flush) BEFORE SIGTERM
        val stdin = childStdinPipe
        childStdinPipe = null
        runCatching { stdin?.close() }

        val proc = childProcess
        childProcess = null
        if (proc != null) {
            val exitedCleanly = runCatching { proc.waitFor(420L, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            if (!exitedCleanly) {
                runCatching { proc.destroy() }
                val afterTerm = runCatching { proc.waitFor(200L, TimeUnit.MILLISECONDS) }.getOrDefault(false)
                if (!afterTerm) {
                    runCatching { proc.destroyForcibly() }
                }
            }
        }

        workerPool?.let { pool ->
            runCatching { pool.shutdownNow() }
        }
        workerPool = null
        downlinkPool?.let { pool ->
            runCatching { pool.shutdownNow() }
        }
        downlinkPool = null
        dohCache.clear()
        boundSocksPort = 0
        boundHttpPort = 0
        internalGephPort = 0
        sessionAuth = null
    }

    private fun spawnGephProcess(
        gephBin: File,
        gephSocksListen: String,
        gephHttpListen: String
    ) {
        val overrideDnsEntries = if (upstreamSocksPort <= 0 && directExit.isBlank()) {
            resolveDirectBrokerOverrideDns(protectDirectSocket)
        } else {
            emptyList()
        }
        val args = buildCliArgs(
            binaryPath = gephBin.absolutePath,
            socks5Listen = gephSocksListen,
            httpListen = gephHttpListen,
            stateDirPath = stateDir.absolutePath,
            region = region,
            directExit = directExit,
            upstreamSocksPort = upstreamSocksPort,
            forceTcpBridges = forceTcpBridges,
            wifiModemGuard = wifiModemGuardActive,
            overrideDns = overrideDnsEntries
        )

        val pb = ProcessBuilder(args)
            .directory(stateDir)
            .redirectErrorStream(false)
        pb.environment()["GODEBUG"] = "multipathtcp=0"

        val trimmedSecret = plusSecret.trim()
        if (trimmedSecret.isNotEmpty()) {
            pb.environment()[ENV_GEPH5_SECRET] = trimmedSecret
        } else {
            pb.environment().remove(ENV_GEPH5_SECRET)
        }

        val proc = pb.start()
        childProcess = proc
        childStdinPipe = proc.outputStream

        // Dedicated daemon threads for child stdout/stderr (`BUG-2026-027`)
        startDaemonThread("geph5-stdout") { readStdoutEvents(proc.inputStream) }
        startDaemonThread("geph5-stderr") { readStderrDiagnostics(proc.errorStream) }
    }

    private fun readStdoutEvents(stream: InputStream) {
        runCatching {
            BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                while (running.get()) {
                    val line = reader.readLine() ?: break
                    val ev = GephRelayEvent.parseLine(line) ?: continue
                    handleRelayEvent(ev)
                }
            }
        }
    }

    private fun readStderrDiagnostics(stream: InputStream) {
        runCatching {
            BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                while (running.get()) {
                    val line = reader.readLine()?.trim() ?: break
                    if (line.isNotEmpty()) {
                        val lvl = if (line.contains("[warn]", ignoreCase = true) ||
                            line.contains("error", ignoreCase = true)
                        ) "WARN" else "INFO"
                        ShroudlyLogBuffer.append(lvl, line)
                    }
                }
            }
        }
    }

    internal fun handleRelayEvent(ev: GephRelayEvent) {
        when (ev) {
            is GephRelayEvent.Stage -> {
                // Registration and token exchange are network operations, not active PoW.
                if (ev.phase != "pow" || ev.detail.contains("Registering", ignoreCase = true)) {
                    lastPowActivityMs.set(0L)
                }
                if (ev.detail.contains("Registering", ignoreCase = true) &&
                    (ev.phase == "pow" || ev.phase == "broker_auth")) {
                    registrationStartedMs.compareAndSet(0L, clockMs())
                }
                latestCoreSnap = latestCoreSnap.copy(
                    phase = ev.phase,
                    detail = ev.detail
                )
                ShroudlyLogBuffer.append("INFO", "[Geph5] stage=${ev.phase}: ${ev.detail}")
            }
            is GephRelayEvent.Pow -> {
                // A completed/cached puzzle can be reported repeatedly during broker retries.
                // It must not masquerade as ongoing computation and renew the deadline.
                if (ev.progress >= 1.0) lastPowActivityMs.set(0L)
                else lastPowActivityMs.set(clockMs())
                latestCoreSnap = latestCoreSnap.copy(
                    phase = "pow",
                    powDifficulty = ev.difficulty,
                    powProgress = ev.progress
                )
                val pct = (ev.progress * 100.0).toInt().coerceIn(0, 100)
                val milestone = when {
                    pct >= 100 -> 100
                    pct >= 75 -> 75
                    pct >= 50 -> 50
                    pct >= 25 -> 25
                    else -> 0
                }
                if (milestone > lastLoggedPowMilestone.get()) {
                    lastLoggedPowMilestone.set(milestone)
                    ShroudlyLogBuffer.append(
                        "INFO",
                        "[Geph5] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.GEPH_POW_PROGRESS} MelPoW ${pct}% diff=${ev.difficulty} elapsed=${ev.elapsedMs / 1000}s"
                    )
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.recordGephPow(
                        pct = pct,
                        difficulty = ev.difficulty,
                        elapsedSec = ev.elapsedMs / 1000
                    )
                }
            }
            is GephRelayEvent.Connected -> {
                latestCoreSnap = latestCoreSnap.copy(
                    connected = true,
                    phase = "ready",
                    exitCountry = ev.exitCountry,
                    exitCity = ev.exitCity,
                    tier = ev.tier,
                    bridgeProto = ev.bridgeProto,
                    bridgeAddr = ev.bridgeAddr,
                    lastError = ""
                )
                connectedFlag.set(true)
                connectedLatch.countDown()
                val frontingNote = if (ev.bridgeProto.isNotBlank()) " via ${ev.bridgeProto}" else ""
                ShroudlyLogBuffer.append(
                    "INFO",
                    "[Geph5] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.GEPH_FRONTING_RACE} Connected (${ev.tier.uppercase()}) -> ${ev.exitCountry}/${ev.exitCity}$frontingNote (${ev.bridgeAddr})"
                )
                com.arena.vpn.diagnostics.ArenaFlightRecorder.recordGephFrontingRace(
                    winnerHost = ev.bridgeAddr.takeIf { it.isNotBlank() } ?: ev.exitCountry,
                    rttMs = latestCoreSnap.pingMs
                )
            }
            is GephRelayEvent.Stats -> {
                latestCoreSnap = latestCoreSnap.copy(
                    upBytes = ev.txBytes,
                    downBytes = ev.rxBytes,
                    pingMs = if (ev.pingMs > 0L) ev.pingMs else latestCoreSnap.pingMs,
                    activeSessions = ev.activeSessions,
                    tier = ev.tier.ifBlank { latestCoreSnap.tier }
                )
            }
            is GephRelayEvent.Warn -> {
                ShroudlyLogBuffer.append("WARN", "[Geph5][${ev.code}] ${ev.msg}")
            }
            is GephRelayEvent.Error -> {
                latestCoreSnap = latestCoreSnap.copy(lastError = ev.msg)
                ShroudlyLogBuffer.append("ERROR", "[Geph5][${ev.code}] ${ev.msg}")
                connectedLatch.countDown()
            }
        }
        runCatching { onEvent?.invoke(ev) }
    }

    // =========================================================================
    // Edge Router: SOCKS5 (TCP + UDP ASSOCIATE), HTTP CONNECT, DoH-over-Geph5,
    // Domestic .ir Direct Bypass & AdBlock
    // =========================================================================

    private fun acceptEdgeSocksLoop(server: ServerSocket) {
        while (running.get() && !server.isClosed) {
            val client = runCatching { server.accept() }.getOrNull() ?: continue
            val pool = workerPool
            if (!running.get() || pool == null) {
                runCatching { client.close() }
                break
            }
            activeSockets.add(client)
            runCatching {
                pool.execute {
                    try {
                        handleEdgeSocksClient(client)
                    } catch (_: Throwable) {
                        // Early client disconnects (`EOFException`) during hot-switch are benign (`BUG-2026-025`)
                    } finally {
                        activeSockets.remove(client)
                        runCatching { client.close() }
                    }
                }
            }.onFailure {
                activeSockets.remove(client)
                runCatching { client.close() }
            }
        }
    }

    private fun acceptEdgeHttpLoop(server: ServerSocket) {
        while (running.get() && !server.isClosed) {
            val client = runCatching { server.accept() }.getOrNull() ?: continue
            val pool = workerPool
            if (!running.get() || pool == null) {
                runCatching { client.close() }
                break
            }
            activeSockets.add(client)
            runCatching {
                pool.execute {
                    try {
                        handleEdgeHttpClient(client)
                    } catch (_: Throwable) {
                        // Early HTTP client disconnects on localhost are benign (`BUG-2026-025`)
                    } finally {
                        activeSockets.remove(client)
                        runCatching { client.close() }
                    }
                }
            }.onFailure {
                activeSockets.remove(client)
                runCatching { client.close() }
            }
        }
    }

    private fun handleEdgeSocksClient(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = 20_000
        val inp = BufferedInputStream(client.getInputStream(), 8_192)
        val out = client.getOutputStream()

        val ver = inp.read()
        if (ver != 0x05) return
        val nMethods = inp.read()
        if (nMethods <= 0) return
        val methods = ByteArray(nMethods)
        readFullyExact(inp, methods, 0, nMethods)

        val requiredAuth = sessionAuth
        if (requiredAuth != null) {
            if (!methods.any { (it.toInt() and 0xFF) == 0x02 }) {
                out.write(byteArrayOf(0x05, 0xFF.toByte()))
                out.flush()
                return
            }
            out.write(byteArrayOf(0x05, 0x02))
            out.flush()

            val authVer = inp.read()
            if (authVer != 0x01) return
            val uLen = inp.read()
            if (uLen <= 0) return
            val uBytes = ByteArray(uLen)
            readFullyExact(inp, uBytes, 0, uLen)
            val pLen = inp.read()
            if (pLen <= 0) return
            val pBytes = ByteArray(pLen)
            readFullyExact(inp, pBytes, 0, pLen)
            val ok = constantTimeEquals(String(uBytes, Charsets.US_ASCII), requiredAuth.user) &&
                constantTimeEquals(String(pBytes, Charsets.US_ASCII), requiredAuth.pass)
            out.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
            out.flush()
            if (!ok) return
        } else {
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()
        }

        val reqHdr = ByteArray(4)
        readFullyExact(inp, reqHdr, 0, 4)
        if ((reqHdr[0].toInt() and 0xFF) != 0x05) return
        val cmd = reqHdr[1].toInt() and 0xFF
        val atyp = reqHdr[3].toInt() and 0xFF
        // RFC 1928 §4: UDP ASSOCIATE (0x03) and hev-socks5 FWD_UDP (0x04) send DST.PORT = 0 (`BUG-2026-028`)
        val target = readSocksTarget(inp, atyp, allowZeroPort = cmd != 0x01) ?: run {
            writeSocksReply(out, 0x08)
            return
        }

        when (cmd) {
            0x01 -> handleSocksTcpConnect(client, inp, out, target)
            0x03 -> handleSocksUdpAssociate(client, inp, out)
            else -> writeSocksReply(out, 0x07)
        }
    }

    private fun handleSocksTcpConnect(
        client: Socket,
        inp: InputStream,
        out: OutputStream,
        target: SocksTarget
    ) {
        if (shouldBlockHost(target.host)) {
            adsBlockedCount.incrementAndGet()
            writeSocksReply(out, 0x02)
            return
        }

        // Intercept TCP DNS (:53) and resolve over encrypted DoH inside Geph5 (TCP:443)
        // so DNS works 100% even on Geph5 Free Tier where exit port 53 is firewalled!
        if (target.port == 53 && !isPrivateOrLoopbackHost(target.host)) {
            writeSocksReply(out, 0x00)
            handleTcpDnsOverDohStream(client, inp, out)
            return
        }

        val direct = shouldBypassDirect(target.host)
        val upstream = Socket(Proxy.NO_PROXY)
        activeSockets.add(upstream)
        try {
            upstream.tcpNoDelay = true
            upstream.keepAlive = true
            if (direct) {
                domesticBypassCount.incrementAndGet()
                protectDirectSocket?.invoke(upstream)
                upstream.connect(InetSocketAddress(target.host, target.port), 9_000)
            } else {
                val gephPort = internalGephPort
                if (gephPort <= 0) {
                    writeSocksReply(out, 0x01)
                    return
                }
                upstream.connect(InetSocketAddress("127.0.0.1", gephPort), 9_000)
                upstream.soTimeout = 25_000
                ShroudlySocks5Client.connect(upstream, target.host, target.port, auth = null)
            }

            writeSocksReply(out, 0x00)
            client.soTimeout = 0
            upstream.soTimeout = 0
            spliceBidirectional(client, inp, out, upstream)
        } catch (_: Throwable) {
            runCatching { writeSocksReply(out, 0x04) }
        } finally {
            activeSockets.remove(upstream)
            runCatching { upstream.close() }
        }
    }

    private fun handleSocksUdpAssociate(
        tcpControl: Socket,
        tcpIn: InputStream,
        tcpOut: OutputStream
    ) {
        val bindHost = tcpControl.localAddress ?: InetAddress.getByName("127.0.0.1")
        val udpRelay = DatagramSocket(InetSocketAddress(bindHost, 0))
        activeDatagrams.add(udpRelay)
        var upstreamUdp: DatagramSocket? = null
        var upstreamTcpAssoc: Socket? = null
        try {
            udpRelay.soTimeout = 2_000
            writeSocksUdpReply(tcpOut, bindHost, udpRelay.localPort)
            tcpControl.soTimeout = 0

            val pool = workerPool ?: return
            val assocAlive = AtomicBoolean(true)
            var clientUdpAddr: InetSocketAddress? = null

            // Monitor TCP control socket EOF per RFC 1928 on a dedicated daemon thread
            startDaemonThread("geph5-udp-ctrl") {
                try {
                    val scratch = ByteArray(64)
                    while (running.get() && assocAlive.get()) {
                        val n = tcpIn.read(scratch)
                        if (n <= 0) break
                    }
                } catch (_: Throwable) {
                } finally {
                    assocAlive.set(false)
                    runCatching { udpRelay.close() }
                }
            }

            // Open upstream UDP ASSOCIATE to libgeph5.so on BOTH Free and Plus/Direct tiers
            // (`BUG-2026-028`: Geph5 exits permit STUN/TURN/VoIP UDP on Free tier too!)
            if (internalGephPort > 0) {
                runCatching {
                    val assocSock = Socket(Proxy.NO_PROXY)
                    assocSock.tcpNoDelay = true
                    assocSock.connect(InetSocketAddress("127.0.0.1", internalGephPort), 4_000)
                    assocSock.soTimeout = 6_000
                    val gOut = assocSock.getOutputStream()
                    val gIn = assocSock.getInputStream()
                    gOut.write(byteArrayOf(0x05, 0x01, 0x00))
                    gOut.flush()
                    val m = ByteArray(2)
                    readFullyExact(gIn, m, 0, 2)
                    gOut.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    gOut.flush()
                    val rh = ByteArray(4)
                    readFullyExact(gIn, rh, 0, 4)
                    if ((rh[1].toInt() and 0xFF) == 0x00) {
                        val relayTarget = readSocksTarget(gIn, rh[3].toInt() and 0xFF)
                        if (relayTarget != null) {
                            val uSock = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
                            activeDatagrams.add(uSock)
                            upstreamUdp = uSock
                            upstreamTcpAssoc = assocSock
                            activeSockets.add(assocSock)
                            val gephUdpEndpoint = InetSocketAddress("127.0.0.1", relayTarget.port)
                            uSock.connect(gephUdpEndpoint)
                            startDaemonThread("geph5-udp-down") {
                                val rbuf = ByteArray(65_535)
                                while (running.get() && assocAlive.get() && !uSock.isClosed) {
                                    val pkt = DatagramPacket(rbuf, rbuf.size)
                                    val ok = runCatching { uSock.receive(pkt) }.isSuccess
                                    if (!ok) continue
                                    val dstClient = clientUdpAddr ?: continue
                                    edgeDownBytes.addAndGet(pkt.length.toLong())
                                    val outPkt = DatagramPacket(pkt.data, pkt.offset, pkt.length, dstClient)
                                    runCatching { udpRelay.send(outPkt) }
                                }
                            }
                        } else {
                            assocSock.close()
                        }
                    } else {
                        assocSock.close()
                    }
                }
            }

            val buf = ByteArray(65_535)
            while (running.get() && assocAlive.get() && !udpRelay.isClosed) {
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    udpRelay.receive(pkt)
                } catch (_: IOException) {
                    if (!running.get() || !assocAlive.get() || udpRelay.isClosed) break
                    continue
                }
                if (pkt.length < 10) continue
                val srcAddr = InetSocketAddress(pkt.address, pkt.port)
                clientUdpAddr = srcAddr

                val parsed = parseSocks5UdpPacket(pkt.data, pkt.offset, pkt.length) ?: continue
                if (shouldBlockHost(parsed.target.host)) {
                    adsBlockedCount.incrementAndGet()
                    continue
                }

                // Always answer UDP :53 via encrypted DoH-over-Geph5 (TCP:443)!
                if (parsed.target.port == 53 && !isPrivateOrLoopbackHost(parsed.target.host)) {
                    val queryCopy = parsed.payload
                    val headerCopy = pkt.data.copyOfRange(pkt.offset, pkt.offset + parsed.headerLen)
                    runCatching {
                        pool.execute {
                            val ans = resolveDnsViaGephDoh(queryCopy) ?: return@execute
                            val replyFrame = ByteArray(headerCopy.size + ans.size)
                            System.arraycopy(headerCopy, 0, replyFrame, 0, headerCopy.size)
                            System.arraycopy(ans, 0, replyFrame, headerCopy.size, ans.size)
                            edgeDownBytes.addAndGet(ans.size.toLong())
                            runCatching {
                                udpRelay.send(DatagramPacket(replyFrame, replyFrame.size, srcAddr))
                            }
                        }
                    }
                    continue
                }

                // Fast-drop QUIC (UDP :443) for tunnel targets (`BUG-2026-028`): Geph5 exits ban
                // UDP :443 across all tiers (`geph5-exit/src/proxy.rs`), so dropping locally lets
                // Chrome / YouTube / Instagram switch to HTTP/2 over TCP :443 in <5ms!
                if (parsed.target.port == 443 && !shouldBypassDirect(parsed.target.host)) {
                    continue
                }

                if (shouldBypassDirect(parsed.target.host)) {
                    val payloadCopy = parsed.payload
                    val headerCopy = pkt.data.copyOfRange(pkt.offset, pkt.offset + parsed.headerLen)
                    val targetHost = parsed.target.host
                    val targetPort = parsed.target.port
                    runCatching {
                        pool.execute {
                            DatagramSocket().use { directUdp ->
                                protectDirectDatagramSocket?.invoke(directUdp)
                                directUdp.soTimeout = 4_000
                                runCatching {
                                    val dst = InetSocketAddress(targetHost, targetPort)
                                    directUdp.send(DatagramPacket(payloadCopy, payloadCopy.size, dst))
                                    val r = ByteArray(8_192)
                                    val rp = DatagramPacket(r, r.size)
                                    directUdp.receive(rp)
                                    val wrapped = ByteArray(headerCopy.size + rp.length)
                                    System.arraycopy(headerCopy, 0, wrapped, 0, headerCopy.size)
                                    System.arraycopy(rp.data, rp.offset, wrapped, headerCopy.size, rp.length)
                                    udpRelay.send(DatagramPacket(wrapped, wrapped.size, srcAddr))
                                }
                            }
                        }
                    }
                    continue
                }

                val uSock = upstreamUdp
                if (uSock != null && !uSock.isClosed) {
                    val rawFrame = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
                    edgeUpBytes.addAndGet(parsed.payload.size.toLong())
                    runCatching {
                        uSock.send(DatagramPacket(rawFrame, rawFrame.size))
                    }
                }
            }
        } finally {
            activeDatagrams.remove(udpRelay)
            runCatching { udpRelay.close() }
            upstreamUdp?.let {
                activeDatagrams.remove(it)
                runCatching { it.close() }
            }
            upstreamTcpAssoc?.let {
                activeSockets.remove(it)
                runCatching { it.close() }
            }
        }
    }

    private fun handleEdgeHttpClient(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = 20_000
        val inp = BufferedInputStream(client.getInputStream(), 8_192)
        val out = client.getOutputStream()

        val firstLine = readAsciiLine(inp, 4_096)?.trim() ?: return
        val parts = firstLine.split(' ').filter { it.isNotBlank() }
        if (parts.size < 2) return
        val method = parts[0].uppercase()
        val rawUri = parts[1]

        val headers = mutableListOf<String>()
        var hostHeader = ""
        while (true) {
            val h = readAsciiLine(inp, 4_096) ?: break
            val trimmed = h.trimEnd('\r', '\n')
            if (trimmed.isEmpty()) break
            if (trimmed.startsWith("Host:", ignoreCase = true)) {
                hostHeader = trimmed.substringAfter(':').trim()
            }
            if (!trimmed.startsWith("Proxy-", ignoreCase = true)) {
                headers += trimmed
            }
        }

        if (method == "CONNECT") {
            val hp = parseHostPort(rawUri, 443) ?: return
            if (shouldBlockHost(hp.first)) {
                adsBlockedCount.incrementAndGet()
                out.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                return
            }
            val upstream = openOutboundTcp(hp.first, hp.second) ?: run {
                out.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                return
            }
            activeSockets.add(upstream)
            try {
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                client.soTimeout = 0
                upstream.soTimeout = 0
                spliceBidirectional(client, inp, out, upstream)
            } finally {
                activeSockets.remove(upstream)
                runCatching { upstream.close() }
            }
        } else {
            val parsedTarget = parsePlainHttpProxyTarget(rawUri, hostHeader) ?: return
            if (shouldBlockHost(parsedTarget.host)) {
                adsBlockedCount.incrementAndGet()
                out.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                return
            }
            val upstream = openOutboundTcp(parsedTarget.host, parsedTarget.port) ?: run {
                out.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                return
            }
            activeSockets.add(upstream)
            try {
                val uOut = upstream.getOutputStream()
                val reqHead = buildString {
                    append(method).append(' ').append(parsedTarget.path).append(" HTTP/1.1\r\n")
                    for (hdr in headers) {
                        append(hdr).append("\r\n")
                    }
                    append("\r\n")
                }
                uOut.write(reqHead.toByteArray(Charsets.ISO_8859_1))
                uOut.flush()
                client.soTimeout = 0
                upstream.soTimeout = 0
                spliceBidirectional(client, inp, out, upstream)
            } finally {
                activeSockets.remove(upstream)
                runCatching { upstream.close() }
            }
        }
    }

    private fun openOutboundTcp(host: String, port: Int): Socket? {
        val sock = Socket(Proxy.NO_PROXY)
        return try {
            sock.tcpNoDelay = true
            sock.keepAlive = true
            if (shouldBypassDirect(host)) {
                domesticBypassCount.incrementAndGet()
                protectDirectSocket?.invoke(sock)
                sock.connect(InetSocketAddress(host, port), 9_000)
            } else {
                val gephPort = internalGephPort
                if (gephPort <= 0) {
                    sock.close()
                    return null
                }
                sock.connect(InetSocketAddress("127.0.0.1", gephPort), 9_000)
                sock.soTimeout = 25_000
                ShroudlySocks5Client.connect(sock, host, port, auth = null)
            }
            sock
        } catch (_: Throwable) {
            runCatching { sock.close() }
            null
        }
    }

    private fun handleTcpDnsOverDohStream(client: Socket, inp: InputStream, out: OutputStream) {
        client.soTimeout = 8_000
        val dis = DataInputStream(inp)
        while (running.get() && !client.isClosed) {
            val qLen = try {
                dis.readUnsignedShort()
            } catch (_: IOException) {
                break
            }
            if (qLen !in 12..4_096) break
            val query = ByteArray(qLen)
            try {
                dis.readFully(query)
            } catch (_: IOException) {
                break
            }
            val answer = resolveDnsViaGephDoh(query) ?: break
            synchronized(out) {
                out.write((answer.size ushr 8) and 0xFF)
                out.write(answer.size and 0xFF)
                out.write(answer)
                out.flush()
            }
        }
    }

    /**
     * Resolves an RFC 1035 DNS wire packet over **HTTPS (`TCP:443`)** inside `libgeph5.so`
     * (`POST /dns-query`, `application/dns-message`), completely bypassing Geph5 Free Tier's
     * port-53 restriction while keeping 100% of DNS encrypted inside the tunnel.
     */
    internal fun resolveDnsViaGephDoh(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val cacheKey = extractDnsCacheKey(query)
        val nowMs = System.currentTimeMillis()
        if (cacheKey != null) {
            dohCache[cacheKey]?.let { hit ->
                if (nowMs < hit.expiresAtMs && hit.wire.size >= 12) {
                    val cloned = hit.wire.copyOf()
                    cloned[0] = query[0]
                    cloned[1] = query[1]
                    return cloned
                } else {
                    dohCache.remove(cacheKey)
                }
            }
        }

        for (endpoint in DOH_ENDPOINTS) {
            val resp = querySingleDohEndpointOverGeph(endpoint, query)
            if (resp != null && resp.size >= 12) {
                resp[0] = query[0]
                resp[1] = query[1]
                if (cacheKey != null) {
                    if (dohCache.size > 512) {
                        dohCache.entries.removeIf { nowMs >= it.value.expiresAtMs }
                    }
                    dohCache[cacheKey] = CachedDnsAnswer(resp.copyOf(), nowMs + 90_000L)
                }
                return resp
            }
        }
        return null
    }

    private fun querySingleDohEndpointOverGeph(endpoint: DohTarget, query: ByteArray): ByteArray? {
        val gephPort = internalGephPort
        if (gephPort <= 0) return null
        return runCatching {
            Socket(Proxy.NO_PROXY).use { raw ->
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress("127.0.0.1", gephPort), 5_500)
                raw.soTimeout = 6_500
                ShroudlySocks5Client.connect(raw, endpoint.connectHost, 443, auth = null)
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ssl = factory.createSocket(raw, endpoint.sniHost, 443, true) as SSLSocket
                val params: SSLParameters = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(endpoint.sniHost))
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()

                val out = ssl.outputStream
                val reqHead = (
                    "POST ${endpoint.path} HTTP/1.1\r\n" +
                        "Host: ${endpoint.sniHost}\r\n" +
                        "Content-Type: application/dns-message\r\n" +
                        "Accept: application/dns-message\r\n" +
                        "Content-Length: ${query.size}\r\n" +
                        "Connection: close\r\n\r\n"
                    ).toByteArray(Charsets.ISO_8859_1)
                out.write(reqHead)
                out.write(query)
                out.flush()

                val inp = BufferedInputStream(ssl.inputStream, 4_096)
                val statusLine = readAsciiLine(inp, 1_024)?.trim() ?: return@runCatching null
                if (!statusLine.contains(" 200")) return@runCatching null
                var contentLength = -1
                var chunked = false
                while (true) {
                    val hdr = readAsciiLine(inp, 2_048)?.trimEnd('\r', '\n') ?: break
                    if (hdr.isEmpty()) break
                    if (hdr.startsWith("Content-Length:", ignoreCase = true)) {
                        contentLength = hdr.substringAfter(':').trim().toIntOrNull() ?: -1
                    } else if (hdr.startsWith("Transfer-Encoding:", ignoreCase = true) &&
                        hdr.contains("chunked", ignoreCase = true)
                    ) {
                        chunked = true
                    }
                }

                when {
                    contentLength in 12..8_192 -> {
                        val body = ByteArray(contentLength)
                        readFullyExact(inp, body, 0, contentLength)
                        body
                    }
                    chunked -> readChunkedHttpBody(inp, 8_192)
                    else -> {
                        val baos = ByteArrayOutputStream()
                        val scratch = ByteArray(1_024)
                        while (baos.size() < 8_192) {
                            val n = inp.read(scratch)
                            if (n <= 0) break
                            baos.write(scratch, 0, n)
                        }
                        baos.toByteArray().takeIf { it.size >= 12 }
                    }
                }
            }
        }.getOrNull()
    }

    private fun spliceBidirectional(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        upstream: Socket
    ) {
        val downPool = downlinkPool ?: return
        val uIn = upstream.getInputStream()
        val uOut = upstream.getOutputStream()
        val done = CountDownLatch(1)

        val downTask = Runnable {
            val buf = ByteArray(32_768)
            try {
                while (running.get()) {
                    val n = uIn.read(buf)
                    if (n <= 0) break
                    edgeDownBytes.addAndGet(n.toLong())
                    clientOut.write(buf, 0, n)
                    clientOut.flush()
                }
            } catch (_: Throwable) {
            } finally {
                runCatching { client.shutdownOutput() }
                done.countDown()
            }
        }
        // Dispatch downlink on isolated SynchronousQueue pool (`BUG-2026-027`); if saturated,
        // fall back to a dedicated daemon thread so downlink can NEVER starve behind uplink!
        runCatching {
            downPool.execute(downTask)
        }.onFailure {
            startDaemonThread("geph5-down-overflow") { downTask.run() }
        }

        val upBuf = ByteArray(32_768)
        try {
            while (running.get()) {
                val n = clientIn.read(upBuf)
                if (n <= 0) break
                edgeUpBytes.addAndGet(n.toLong())
                uOut.write(upBuf, 0, n)
                uOut.flush()
            }
        } catch (_: Throwable) {
        } finally {
            runCatching { upstream.shutdownOutput() }
        }

        // Wait cleanly until downlink EOF or session stop without cutting >15s downloads (`BUG-2026-027`)
        while (running.get() && !done.await(2L, TimeUnit.SECONDS)) {
            if (upstream.isClosed || client.isClosed) break
        }
    }

    private fun shouldBlockHost(host: String): Boolean {
        if (!blockAds && adBlockMatcher == null) return false
        val clean = host.trim().trimEnd('.').lowercase()
        if (clean.isEmpty() || isIpLiteral(clean)) return false
        if (adBlockMatcher?.isBlocked(clean) == true) return true
        if (!blockAds) return false
        return BUILTIN_AD_SUFFIXES.any { clean == it || clean.endsWith(".$it") }
    }

    private fun shouldBypassDirect(host: String): Boolean {
        val clean = host.trim().trimEnd('.').lowercase()
        if (clean.isEmpty()) return false
        if (isPrivateOrLoopbackHost(clean)) return true
        if (directDomains.any { d -> clean == d || clean.endsWith(".$d") }) return true
        if (!bypassDomesticIr) return false
        if (clean.endsWith(".ir")) return true
        return DOMESTIC_IR_DOMAINS.any { d -> clean == d || clean.endsWith(".$d") }
    }

    private fun newElasticPool(prefix: String, maxThreads: Int = 256): ThreadPoolExecutor {
        val seq = AtomicInteger(1)
        val tf = ThreadFactory { r ->
            // Use default 0L OS stack size so Conscrypt/BoringSSL X.509 DoH handshakes never hit
            // Bionic's 256KB stack guard on Android 12-16 (`HIST-2026-005`).
            Thread(null, r, "$prefix-${seq.getAndIncrement()}", 0L).apply {
                isDaemon = true
            }
        }
        // `corePoolSize = 0` + `SynchronousQueue()` spawns threads immediately on demand up to
        // `maxThreads` (unlike unbounded `LinkedBlockingQueue` which locked total threads at 8!).
        return ThreadPoolExecutor(
            0,
            maxThreads,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            tf
        )
    }

    private fun startDaemonThread(name: String, block: () -> Unit): Thread =
        Thread(null, Runnable { block() }, name, 0L).apply {
            isDaemon = true
            start()
        }

    private data class SocksTarget(val host: String, val port: Int)
    private data class ParsedUdpSocksFrame(val target: SocksTarget, val headerLen: Int, val payload: ByteArray)
    private data class PlainHttpTarget(val host: String, val port: Int, val path: String)
    private data class DohTarget(val connectHost: String, val sniHost: String, val path: String)
    private data class CachedDnsAnswer(val wire: ByteArray, val expiresAtMs: Long)

    companion object {
        const val ENV_GEPH5_SECRET = "ARENA_GEPH5_SECRET"

        private val prewarmJson = Json { ignoreUnknownKeys = true }
        private val prewarmRunning = AtomicBoolean(false)
        private val prewarmProgressPct = AtomicInteger(0)

        @Volatile
        private var activePrewarmProcess: Process? = null

        @Volatile
        private var activePrewarmStdin: OutputStream? = null

        /**
         * Reads the auto-minted 24-digit anonymous Geph5 account code (`free_secret`) from
         * `<filesDir>/geph5/state.json` without logging or exposing it on stdout.
         * Returns `""` if no anonymous account has been minted yet.
         */
        fun readCachedFreeSecret(filesDir: File): String {
            val stateFile = File(File(filesDir, "geph5"), "state.json")
            if (!stateFile.isFile || stateFile.length() <= 2L) return ""
            return runCatching {
                val root = prewarmJson.parseToJsonElement(stateFile.readText(Charsets.UTF_8)).jsonObject
                root["free_secret"]?.jsonPrimitive?.takeIf { it.isString }?.content?.trim().orEmpty()
            }.getOrDefault("")
        }

        /**
         * Ensures a background `--prewarm-account` process never collides on `state.json` with a
         * live VPN tunnel launch: if prewarm is already >=65% done, waits briefly (`<=8s`) so the
         * solved `MelPoW` secret finishes saving; otherwise closes prewarm `stdin` cleanly.
         */
        fun yieldOrStopBackgroundPrewarm() {
            if (!prewarmRunning.get()) return
            val proc = activePrewarmProcess
            if (proc != null && proc.isAlive && prewarmProgressPct.get() >= 65) {
                runCatching { proc.waitFor(8_000L, TimeUnit.MILLISECONDS) }
            }
            if (prewarmRunning.get()) {
                runCatching { activePrewarmStdin?.close() }
                runCatching { activePrewarmProcess?.waitFor(250L, TimeUnit.MILLISECONDS) }
                runCatching { activePrewarmProcess?.destroy() }
            }
        }

        /**
         * Runs `libgeph5.so --prewarm-account --state-dir <filesDir>/geph5` synchronously to mint
         * and cache a permanent 24-digit `free_secret` + daily `Mizaru2` blind connect token.
         */
        fun prewarmAccountBlocking(
            nativeLibDir: String,
            filesDir: File,
            secretOverride: String = "",
            upstreamSocksPort: Int = 0,
            onProgressPct: ((Int) -> Unit)? = null
        ): Result<String> = runCatching {
            val existing = readCachedFreeSecret(filesDir)
            if (existing.isNotEmpty() && secretOverride.isBlank()) {
                onProgressPct?.invoke(100)
                return@runCatching existing
            }
            if (!prewarmRunning.compareAndSet(false, true)) {
                val proc = activePrewarmProcess
                if (proc != null) {
                    runCatching { proc.waitFor(90L, TimeUnit.SECONDS) }
                }
                val afterWait = readCachedFreeSecret(filesDir)
                if (afterWait.isNotEmpty()) return@runCatching afterWait
                error("Geph5 account pre-mint already in progress")
            }

            prewarmProgressPct.set(0)
            try {
                val binFile = File(nativeLibDir, "libgeph5.so")
                require(binFile.isFile && binFile.length() > 65_536L) {
                    "libgeph5.so not found at ${binFile.absolutePath}"
                }
                val stateDir = File(filesDir, "geph5").apply { mkdirs() }
                val args = buildList {
                    add(binFile.absolutePath)
                    add("--prewarm-account")
                    add("--state-dir")
                    add(stateDir.absolutePath)
                    if (upstreamSocksPort in 1..65535) {
                        add("--upstream-socks5")
                        add("127.0.0.1:$upstreamSocksPort")
                    } else {
                        for (spec in resolveDirectBrokerOverrideDns(null)) {
                            add("--override-dns")
                            add(spec)
                        }
                    }
                    add("--watch-stdin")
                }
                val pb = ProcessBuilder(args)
                pb.directory(stateDir)
                pb.environment()["GODEBUG"] = "multipathtcp=0"
                if (secretOverride.isNotBlank()) {
                    pb.environment()[ENV_GEPH5_SECRET] = secretOverride.trim()
                } else {
                    pb.environment().remove(ENV_GEPH5_SECRET)
                }

                val proc = pb.start()
                activePrewarmProcess = proc
                activePrewarmStdin = proc.outputStream
                var lastErr = ""

                val errReader = Thread({
                    runCatching {
                        BufferedReader(InputStreamReader(proc.errorStream, Charsets.UTF_8)).use { br ->
                            while (br.readLine() != null) {
                                // Drain stderr cleanly so pipe never blocks
                            }
                        }
                    }
                }, "geph5-prewarm-stderr").apply {
                    isDaemon = true
                    start()
                }

                BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        when (val ev = GephRelayEvent.parseLine(line)) {
                            is GephRelayEvent.Pow -> {
                                val pct = (ev.progress * 100.0).toInt().coerceIn(1, 100)
                                prewarmProgressPct.set(pct)
                                onProgressPct?.invoke(pct)
                            }
                            is GephRelayEvent.Error -> {
                                lastErr = ev.msg
                            }
                            else -> Unit
                        }
                    }
                }

                val finished = proc.waitFor(150L, TimeUnit.SECONDS)
                if (!finished) {
                    runCatching { proc.outputStream.close() }
                    runCatching { proc.destroyForcibly() }
                    error("Timed out pre-minting Geph5 account")
                }
                runCatching { errReader.join(200L) }
                val saved = readCachedFreeSecret(filesDir)
                if (proc.exitValue() != 0 && saved.isEmpty() && secretOverride.isBlank()) {
                    error(lastErr.ifBlank { "Geph5 prewarm exited with code ${proc.exitValue()}" })
                }
                onProgressPct?.invoke(100)
                if (saved.isNotEmpty() && secretOverride.isBlank()) {
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.recordGephTokenMint(
                        tokenAgeHours = 0L,
                        detail = "minted 24-digit free_secret",
                        nowMs = System.currentTimeMillis()
                    )
                    com.arena.vpn.shroudly.ShroudlyLogBuffer.append(
                        "INFO",
                        "[Geph5] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.GEPH_TOKEN_MINT} minted new free_secret (age=0h, 24-digit)"
                    )
                }
                saved.ifEmpty { secretOverride.trim() }
            } finally {
                runCatching { activePrewarmStdin?.close() }
                activePrewarmStdin = null
                activePrewarmProcess = null
                prewarmProgressPct.set(0)
                prewarmRunning.set(false)
            }
        }

        /**
         * Silently pre-mints a permanent anonymous 24-digit Geph5 account on a low-priority
         * background daemon thread the first time the user selects/configures Geph5 and no
         * `free_secret` exists yet, making the first Connect tap skip `MelPoW` (`0 ms`).
         */
        fun maybePrewarmAccountInBackground(context: Context, store: PersistedStore) {
            val active = ArenaRepository.resolveActiveProfile(store)
            val usesGeph = active.protocol == AetherProtocol.GEPH_ONLY ||
                active.gephChainMode != GephChainMode.OFF ||
                store.settings.shroudlyChainMode == ShroudlyChainMode.GEPH ||
                store.settings.vlessLabAetherHop == VlessAetherHop.GEPH_AUTO
            if (!usesGeph) return
            if (active.gephDirectExit.isNotBlank() || active.gephPlusSecret.isNotBlank()) return
            if (prewarmRunning.get()) return
            if (readCachedFreeSecret(context.filesDir).isNotEmpty()) return

            val appCtx = context.applicationContext
            Thread({
                runCatching {
                    val nativeDir = ArenaNative.resolvedLibraryDir(appCtx)
                    val res = prewarmAccountBlocking(nativeDir, appCtx.filesDir)
                    if (res.isSuccess && res.getOrNull()?.isNotEmpty() == true) {
                        ShroudlyLogBuffer.append(
                            "INFO",
                            "[Geph5] Background pre-mint complete: 24-digit anonymous account & blind token ready"
                        )
                    }
                }
            }, "geph5-bg-prewarm").apply {
                isDaemon = true
                priority = Thread.MIN_PRIORITY + 1
                start()
            }
        }

        private val DOH_ENDPOINTS = listOf(
            DohTarget("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
            DohTarget("8.8.8.8", "dns.google", "/dns-query")
        )

        private val BROKER_FRONTING_HOSTS = listOf(
            "fonts.bunny.net",
            "www.cdn77.com",
            "gcore.com"
        )

        @Volatile
        private var cachedBrokerOverrideDns: Pair<Long, List<String>>? = null

        data class AccountRotationResult(
            val rotated: Boolean,
            val activeSecret: String,
            val previousSecret: String? = null,
            val userId: Long? = null,
            val plusExpiresUnix: Long? = null,
            val statusSummary: String = ""
        )

        private const val ROTATION_JSON_PREFIX = "ARENA_GEPH5_ROTATION_JSON:"

        fun parseRotationOutputLine(line: String): AccountRotationResult? {
            val trimmed = line.trim()
            if (!trimmed.startsWith(ROTATION_JSON_PREFIX)) return null
            val payload = trimmed.removePrefix(ROTATION_JSON_PREFIX).trim()
            if (!payload.startsWith("{")) return null
            return runCatching {
                val obj = prewarmJson.parseToJsonElement(payload).jsonObject
                AccountRotationResult(
                    rotated = obj["rotated"]?.jsonPrimitive?.booleanOrNull ?: false,
                    activeSecret = obj["active_secret"]?.jsonPrimitive?.takeIf { it.isString }?.content.orEmpty(),
                    previousSecret = obj["previous_secret"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                    userId = obj["user_id"]?.jsonPrimitive?.longOrNull,
                    plusExpiresUnix = obj["plus_expires_unix"]?.jsonPrimitive?.longOrNull,
                    statusSummary = obj["status_summary"]?.jsonPrimitive?.takeIf { it.isString }?.content.orEmpty()
                )
            }.getOrNull()
        }

        /**
         * LN-11: Runs `libgeph5.so --rotate-account` to inspect the 24-digit account code and
         * upgrade legacy `9`-prefixed / eligible secrets to an `8`-prefixed code with 7-day
         * `Geph Plus` reward while keeping an atomic backup in `state.json`.
         */
        fun rotateAccountBlocking(
            nativeLibDir: String,
            filesDir: File,
            secretOverride: String = "",
            upstreamSocksPort: Int = 0
        ): Result<AccountRotationResult> = runCatching {
            yieldOrStopBackgroundPrewarm()
            val binFile = File(nativeLibDir, "libgeph5.so")
            require(binFile.isFile && binFile.length() > 65_536L) {
                "libgeph5.so not found at ${binFile.absolutePath}"
            }
            val stateDir = File(filesDir, "geph5").apply { mkdirs() }
            val cmd = buildList {
                add(binFile.absolutePath)
                add("--rotate-account")
                add("--state-dir")
                add(stateDir.absolutePath)
                add("--watch-stdin")
                if (upstreamSocksPort in 1..65535) {
                    add("--upstream-socks5")
                    add("127.0.0.1:$upstreamSocksPort")
                } else {
                    for (entry in resolveDirectBrokerOverrideDns(null)) {
                        add("--override-dns")
                        add(entry)
                    }
                }
            }
            val pb = ProcessBuilder(cmd).directory(stateDir)
            pb.environment()["GODEBUG"] = "multipathtcp=0"
            if (secretOverride.isNotBlank()) {
                pb.environment()[ENV_GEPH5_SECRET] = secretOverride.trim()
            } else {
                pb.environment().remove(ENV_GEPH5_SECRET)
            }

            val proc = pb.start()
            try {
                var lastErr = ""
                var parsedResult: AccountRotationResult? = null
                val errReader = Thread({
                    runCatching {
                        BufferedReader(InputStreamReader(proc.errorStream, Charsets.UTF_8)).use { br ->
                            while (br.readLine() != null) {
                                // Drain stderr cleanly
                            }
                        }
                    }
                }, "geph5-rotate-stderr").apply {
                    isDaemon = true
                    start()
                }
                BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        parseRotationOutputLine(line)?.let { parsedResult = it }
                        when (val ev = GephRelayEvent.parseLine(line)) {
                            is GephRelayEvent.Error -> lastErr = ev.msg
                            else -> Unit
                        }
                    }
                }
                val finished = proc.waitFor(35L, TimeUnit.SECONDS)
                if (!finished) {
                    runCatching { proc.outputStream.close() }
                    runCatching { proc.destroyForcibly() }
                    error("Timed out checking/rotating Geph5 account code")
                }
                runCatching { errReader.join(200L) }
                parsedResult?.let { return@runCatching it }
                error(lastErr.ifBlank { "Geph5 account rotation exited with code ${proc.exitValue()}" })
            } finally {
                runCatching { proc.outputStream.close() }
                runCatching { proc.destroy() }
            }
        }

        /**
         * LN-11: Pre-resolves clean, unpoisoned DoH edge IPs (`1.1.1.1` / `8.8.8.8` over direct
         * TLS 1.3) for Geph5's Domain Fronting CDN hosts so `libgeph5.so` never touches poisoned
         * ISP DNS (`10.10.34.*` / `2001:4188:2:600::/64`) in standalone `GEPH_ONLY` mode.
         */
        fun resolveDirectBrokerOverrideDns(
            protectSocket: ((Socket) -> Unit)? = null
        ): List<String> {
            val nowMs = System.currentTimeMillis()
            cachedBrokerOverrideDns?.let { (expiresAt, entries) ->
                if (nowMs < expiresAt) return entries
            }
            val resolvedEntries = ArrayList<String>(BROKER_FRONTING_HOSTS.size)
            val deadEndpoints = BooleanArray(DOH_ENDPOINTS.size)
            val deadlineMs = nowMs + 1_600L
            for (host in BROKER_FRONTING_HOSTS) {
                if (System.currentTimeMillis() >= deadlineMs) break
                val query = buildDnsQueryPacket(host, ShroudlyDnsWire.TYPE_A) ?: continue
                var cleanIps: List<String> = emptyList()
                for ((idx, doh) in DOH_ENDPOINTS.withIndex()) {
                    if (deadEndpoints[idx] || System.currentTimeMillis() >= deadlineMs) continue
                    val wire = queryDirectDohWire(doh, query, protectSocket)
                    if (wire == null) {
                        deadEndpoints[idx] = true
                        continue
                    }
                    val candidates = ShroudlyDnsWire.extractARecords(wire).filter { ip ->
                        val parts = ip.split('.')
                        parts.size == 4 && !ShroudlyDnsWire.isPoisonedIpv4(
                            parts[0].toIntOrNull() ?: 0,
                            parts[1].toIntOrNull() ?: 0,
                            parts[2].toIntOrNull() ?: 0,
                            parts[3].toIntOrNull() ?: 0
                        )
                    }.distinct()
                    if (candidates.isNotEmpty()) {
                        cleanIps = candidates.take(3)
                        break
                    }
                }
                if (cleanIps.isNotEmpty()) {
                    resolvedEntries += "$host=${cleanIps.joinToString(",")}"
                }
            }
            val ttlMs = if (resolvedEntries.isNotEmpty()) 600_000L else 180_000L
            cachedBrokerOverrideDns = (System.currentTimeMillis() + ttlMs) to resolvedEntries
            return resolvedEntries
        }

        private fun buildDnsQueryPacket(domain: String, qtype: Int): ByteArray? {
            val labels = domain.trim().trimEnd('.').lowercase().split('.').filter { it.isNotEmpty() }
            if (labels.isEmpty() || labels.any { it.length > 63 }) return null
            val out = ByteArrayOutputStream(64)
            out.write(0x41)
            out.write(0x52) // ID = 0x4152
            out.write(0x01)
            out.write(0x00) // RD = 1
            out.write(0x00)
            out.write(0x01) // QDCOUNT = 1
            repeat(6) { out.write(0x00) }
            for (lbl in labels) {
                val bytes = lbl.toByteArray(Charsets.US_ASCII)
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0x00)
            out.write((qtype ushr 8) and 0xFF)
            out.write(qtype and 0xFF)
            out.write(0x00)
            out.write(0x01) // QCLASS = IN
            return out.toByteArray()
        }

        private fun queryDirectDohWire(
            endpoint: DohTarget,
            query: ByteArray,
            protectSocket: ((Socket) -> Unit)?
        ): ByteArray? = runCatching {
            Socket(Proxy.NO_PROXY).use { raw ->
                raw.tcpNoDelay = true
                protectSocket?.invoke(raw)
                raw.connect(InetSocketAddress(endpoint.connectHost, 443), 750)
                raw.soTimeout = 850
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ssl = factory.createSocket(raw, endpoint.sniHost, 443, true) as SSLSocket
                val params: SSLParameters = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(endpoint.sniHost))
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()

                val out = ssl.outputStream
                val reqHead = (
                    "POST ${endpoint.path} HTTP/1.1\r\n" +
                        "Host: ${endpoint.sniHost}\r\n" +
                        "Content-Type: application/dns-message\r\n" +
                        "Accept: application/dns-message\r\n" +
                        "Content-Length: ${query.size}\r\n" +
                        "Connection: close\r\n\r\n"
                    ).toByteArray(Charsets.ISO_8859_1)
                out.write(reqHead)
                out.write(query)
                out.flush()

                val inp = BufferedInputStream(ssl.inputStream, 4_096)
                val statusLine = readAsciiLine(inp, 1_024)?.trim() ?: return@runCatching null
                if (!statusLine.contains(" 200")) return@runCatching null
                var contentLength = -1
                var chunked = false
                while (true) {
                    val hdr = readAsciiLine(inp, 2_048)?.trimEnd('\r', '\n') ?: break
                    if (hdr.isEmpty()) break
                    if (hdr.startsWith("Content-Length:", ignoreCase = true)) {
                        contentLength = hdr.substringAfter(':').trim().toIntOrNull() ?: -1
                    } else if (hdr.startsWith("Transfer-Encoding:", ignoreCase = true) &&
                        hdr.contains("chunked", ignoreCase = true)
                    ) {
                        chunked = true
                    }
                }
                when {
                    contentLength in 12..8_192 -> {
                        val body = ByteArray(contentLength)
                        readFullyExact(inp, body, 0, contentLength)
                        body
                    }
                    chunked -> readChunkedHttpBody(inp, 8_192)
                    else -> null
                }
            }
        }.getOrNull()

        private val BUILTIN_AD_SUFFIXES = listOf(
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "app-measurement.com",
            "adservice.google.com"
        )

        private val DOMESTIC_IR_DOMAINS = listOf(
            "shaparak.ir",
            "aparat.com",
            "digikala.com",
            "snapp.ir",
            "divar.ir",
            "torob.com",
            "filimo.com",
            "telewebion.com",
            "bale.ai",
            "eitaa.com",
            "rubika.ir"
        )

        /**
         * Pure, deterministic CLI builder for `libgeph5.so`.
         * Note: `plusSecret` is intentionally passed via [ENV_GEPH5_SECRET] in `ProcessBuilder.environment()`
         * rather than `--secret` in `argv` so secrets never appear in `/proc/<pid>/cmdline` or logs.
         */
        fun buildCliArgs(
            binaryPath: String,
            socks5Listen: String,
            httpListen: String = "",
            stateDirPath: String,
            region: String = "",
            directExit: String = "",
            upstreamSocksPort: Int = 0,
            forceTcpBridges: Boolean = false,
            wifiModemGuard: Boolean = false,
            overrideDns: List<String> = emptyList()
        ): List<String> = buildList {
            add(binaryPath)
            add("--socks5-listen")
            add(socks5Listen)
            if (httpListen.isNotBlank()) {
                add("--http-listen")
                add(httpListen.trim())
            }
            add("--state-dir")
            add(stateDirPath)

            val cleanDirect = directExit.trim()
            if (cleanDirect.isNotEmpty()) {
                add("--direct-exit")
                add(cleanDirect)
            } else {
                val cleanRegion = region.trim()
                add("--region")
                add(if (cleanRegion.isEmpty() || cleanRegion.equals("auto", ignoreCase = true)) "auto" else cleanRegion)
            }

            if (upstreamSocksPort in 1..65535) {
                add("--upstream-socks5")
                add("127.0.0.1:$upstreamSocksPort")
                add("--country-hint")
                add("auto")
            } else {
                add("--country-hint")
                add("IR")
                if (wifiModemGuard) {
                    add("--wifi-modem-guard")
                }
                for (entry in overrideDns) {
                    val cleanEntry = entry.trim()
                    if (cleanEntry.contains('=')) {
                        add("--override-dns")
                        add(cleanEntry)
                    }
                }
            }

            if (forceTcpBridges) {
                add("--force-tcp-bridges")
            }
        }

        private fun bindServerSocket(
            host: String,
            preferredPort: Int,
            reservedPorts: Set<Int>
        ): ServerSocket {
            val addr = InetAddress.getByName(host)
            if (preferredPort in 1..65535 && preferredPort !in reservedPorts) {
                runCatching {
                    return ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(addr, preferredPort), 128)
                    }
                }
            }
            repeat(24) {
                val srv = ServerSocket()
                srv.reuseAddress = true
                srv.bind(InetSocketAddress(addr, 0), 128)
                if (srv.localPort !in reservedPorts) return srv
                runCatching { srv.close() }
            }
            return ServerSocket(0, 128, addr)
        }

        private fun allocateEphemeralLoopbackPort(reserved: Set<Int>): Int {
            repeat(24) {
                val p = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1")).use { it.localPort }
                if (p !in reserved) return p
            }
            return ServerSocket(0, 16, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        }

        private fun isLoopbackPortFree(port: Int): Boolean = runCatching {
            ServerSocket().use { srv ->
                srv.reuseAddress = true
                srv.bind(InetSocketAddress("127.0.0.1", port), 8)
                true
            }
        }.getOrDefault(false)

        private fun isPortOpen(host: String, port: Int, timeoutMs: Int): Boolean {
            if (port !in 1..65535) return false
            return runCatching {
                Socket(Proxy.NO_PROXY).use { s ->
                    s.connect(InetSocketAddress(host, port), timeoutMs)
                    true
                }
            }.getOrDefault(false)
        }

        private fun readFullyExact(inp: InputStream, buf: ByteArray, off: Int, len: Int) {
            var done = 0
            while (done < len) {
                val n = inp.read(buf, off + done, len - done)
                if (n < 0) throw EOFException("Unexpected EOF")
                done += n
            }
        }

        private fun readSocksTarget(
            inp: InputStream,
            atyp: Int,
            allowZeroPort: Boolean = false
        ): SocksTarget? {
            val host = when (atyp) {
                0x01 -> {
                    val ip = ByteArray(4)
                    readFullyExact(inp, ip, 0, 4)
                    InetAddress.getByAddress(ip).hostAddress ?: return null
                }
                0x03 -> {
                    val dLen = inp.read()
                    if (dLen <= 0) return null
                    val d = ByteArray(dLen)
                    readFullyExact(inp, d, 0, dLen)
                    String(d, Charsets.UTF_8)
                }
                0x04 -> {
                    val ip = ByteArray(16)
                    readFullyExact(inp, ip, 0, 16)
                    InetAddress.getByAddress(ip).hostAddress ?: return null
                }
                else -> return null
            }
            val pBytes = ByteArray(2)
            readFullyExact(inp, pBytes, 0, 2)
            val port = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)
            val minPort = if (allowZeroPort) 0 else 1
            if (port !in minPort..65535) return null
            return SocksTarget(host, port)
        }

        private fun parseSocks5UdpPacket(buf: ByteArray, offset: Int, length: Int): ParsedUdpSocksFrame? {
            if (length < 10) return null
            val frag = buf[offset + 2].toInt() and 0xFF
            if (frag != 0) return null
            val atyp = buf[offset + 3].toInt() and 0xFF
            var idx = offset + 4
            val end = offset + length
            val host = when (atyp) {
                0x01 -> {
                    if (idx + 6 > end) return null
                    val ip = buf.copyOfRange(idx, idx + 4)
                    idx += 4
                    InetAddress.getByAddress(ip).hostAddress ?: return null
                }
                0x03 -> {
                    if (idx + 1 > end) return null
                    val dLen = buf[idx].toInt() and 0xFF
                    idx += 1
                    if (dLen <= 0 || idx + dLen + 2 > end) return null
                    val h = String(buf, idx, dLen, Charsets.UTF_8)
                    idx += dLen
                    h
                }
                0x04 -> {
                    if (idx + 18 > end) return null
                    val ip = buf.copyOfRange(idx, idx + 16)
                    idx += 16
                    InetAddress.getByAddress(ip).hostAddress ?: return null
                }
                else -> return null
            }
            val port = ((buf[idx].toInt() and 0xFF) shl 8) or (buf[idx + 1].toInt() and 0xFF)
            idx += 2
            if (port !in 1..65535) return null
            val hdrLen = idx - offset
            val payload = buf.copyOfRange(idx, end)
            return ParsedUdpSocksFrame(SocksTarget(host, port), hdrLen, payload)
        }

        private fun writeSocksReply(out: OutputStream, rep: Int) {
            out.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
        }

        private fun writeSocksUdpReply(out: OutputStream, addr: InetAddress, port: Int) {
            val raw = addr.address
            val atyp: Byte = if (raw.size == 16) 0x04 else 0x01
            val resp = ByteArray(4 + raw.size + 2)
            resp[0] = 0x05
            resp[1] = 0x00
            resp[2] = 0x00
            resp[3] = atyp
            System.arraycopy(raw, 0, resp, 4, raw.size)
            resp[4 + raw.size] = ((port ushr 8) and 0xFF).toByte()
            resp[5 + raw.size] = (port and 0xFF).toByte()
            out.write(resp)
            out.flush()
        }

        private fun readAsciiLine(inp: InputStream, maxBytes: Int): String? {
            val sb = StringBuilder()
            while (sb.length < maxBytes) {
                val b = inp.read()
                if (b < 0) return if (sb.isEmpty()) null else sb.toString()
                sb.append(b.toChar())
                if (b == '\n'.code) return sb.toString()
            }
            return sb.toString()
        }

        private fun readChunkedHttpBody(inp: InputStream, maxBytes: Int): ByteArray? {
            val baos = ByteArrayOutputStream()
            while (baos.size() < maxBytes) {
                val sizeLine = readAsciiLine(inp, 128)?.trim()?.substringBefore(';') ?: return null
                val chunkLen = sizeLine.toIntOrNull(16) ?: return null
                if (chunkLen == 0) {
                    readAsciiLine(inp, 128)
                    break
                }
                if (chunkLen < 0 || baos.size() + chunkLen > maxBytes) return null
                val chunk = ByteArray(chunkLen)
                readFullyExact(inp, chunk, 0, chunkLen)
                baos.write(chunk)
                readAsciiLine(inp, 8)
            }
            return baos.toByteArray().takeIf { it.size >= 12 }
        }

        private fun parseHostPort(raw: String, defaultPort: Int): Pair<String, Int>? {
            val t = raw.trim()
            if (t.isEmpty()) return null
            if (t.startsWith("[")) {
                val close = t.indexOf(']')
                if (close <= 1) return null
                val host = t.substring(1, close)
                val port = if (close + 1 < t.length && t[close + 1] == ':') {
                    t.substring(close + 2).toIntOrNull() ?: return null
                } else defaultPort
                return if (port in 1..65535) host to port else null
            }
            val colon = t.lastIndexOf(':')
            return if (colon > 0 && t.indexOf(':') == colon) {
                val host = t.substring(0, colon)
                val port = t.substring(colon + 1).toIntOrNull() ?: return null
                if (port in 1..65535) host to port else null
            } else {
                t to defaultPort
            }
        }

        private fun parsePlainHttpProxyTarget(rawUri: String, hostHeader: String): PlainHttpTarget? {
            if (rawUri.startsWith("http://", ignoreCase = true)) {
                val rest = rawUri.substring(7)
                val authority = rest.substringBefore('/')
                val path = "/" + rest.substringAfter('/', "")
                val hp = parseHostPort(authority, 80) ?: return null
                return PlainHttpTarget(hp.first, hp.second, path)
            }
            if (hostHeader.isNotBlank()) {
                val hp = parseHostPort(hostHeader, 80) ?: return null
                val path = if (rawUri.startsWith("/")) rawUri else "/$rawUri"
                return PlainHttpTarget(hp.first, hp.second, path)
            }
            return null
        }

        private fun extractDnsCacheKey(query: ByteArray): String? {
            val qEnd = ShroudlyDnsWire.questionEnd(query, query.size)
            if (qEnd <= 16 || qEnd > query.size) return null
            return query.copyOfRange(12, qEnd).joinToString("") { "%02x".format(it) }
        }

        private fun constantTimeEquals(a: String, b: String): Boolean {
            val ab = a.toByteArray(Charsets.UTF_8)
            val bb = b.toByteArray(Charsets.UTF_8)
            var diff = ab.size xor bb.size
            val len = minOf(ab.size, bb.size)
            for (i in 0 until len) {
                diff = diff or (ab[i].toInt() xor bb[i].toInt())
            }
            return diff == 0
        }

        private fun isIpLiteral(host: String): Boolean {
            val h = host.trim()
            if (':' in h) return true
            val parts = h.split('.')
            return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
        }

        internal fun isPrivateOrLoopbackHost(host: String): Boolean {
            val h = host.trim().lowercase()
            if (h == "localhost" || h.endsWith(".local")) return true
            if (!isIpLiteral(h)) return false
            val addr = runCatching { InetAddress.getByName(h) }.getOrNull() ?: return false
            if (addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress) return true
            if (addr is Inet4Address) {
                val b = addr.address
                val b0 = b[0].toInt() and 0xFF
                val b1 = b[1].toInt() and 0xFF
                // Exclude 100.64.0.0/10 (`hev-socks5-tunnel` mapdns synthetic range!) from direct bypass!
                if (b0 == 100 && (b1 and 0xC0) == 64) return false
                if (b0 == 198 && (b1 == 18 || b1 == 19)) return false
            }
            if (addr is Inet6Address) {
                val b0 = addr.address[0].toInt() and 0xFE
                if (b0 == 0xFC) return false
            }
            return false
        }
    }
}
