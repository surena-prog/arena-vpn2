package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyLogBuffer
import com.arena.vpn.shroudly.ShroudlySocksAuth
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Wave 7 slice 14 — listener/startup from VlessWsEngineSession (4013→ ~3880).
 * Contains startInternal + bindLocalListener/newBoundedPool helpers.
 * Session delegates via explicit ListenerDeps.
 */
internal object VlessListenerEngine {

    private const val MAX_CONCURRENT_WORKERS = 128
    private const val WORKER_STACK_BYTES = 0L
    private const val MAX_PERSISTENT_UDP_TARGETS_PER_ASSOC = 8
    private const val MAX_PERSISTENT_UDP_STREAMS = 16
    private const val MAX_UDP_PAYLOAD_BYTES = 4_096

    private val SAFE_UNCAUGHT_HANDLER = Thread.UncaughtExceptionHandler { t, err ->
        ShroudlyLogBuffer.append("WARN", "[VLESS-WS] Uncaught worker throwable on ${t.name}: ${err.message ?: err.javaClass.simpleName}")
    }

    data class ListenerDeps(
        val config: VlessWsConfig,
        val shroudlyFrontPort: Int,
        val upstreamLabel: String,
        val persistentUdpEnabled: () -> Boolean,
        val persistentUdpIdleMs: Long,
        val dropQuicOnWs: Boolean,
        val bypassDomesticIr: Boolean,
        val directDomains: Set<String>,
        val startupStageHook: ((String) -> Unit)?,
        val running: AtomicBoolean,
        val acceptLoopDied: AtomicBoolean,
        val rejectedStreams: AtomicLong,
        val lastDialOkAtMs: AtomicLong,
        val evictedStreams: AtomicLong,
        val streamSlots: VlessStreamSlots,
        val persistentUdpHealthLock: Any,
        val setLastHealthLine: (String) -> Unit,
        val getBoundSocksPort: () -> Int,
        val setBoundSocksPort: (Int) -> Unit,
        val setServerSocket: (ServerSocket?) -> Unit,
        val setSessionAuth: (ShroudlySocksAuth?) -> Unit,
        val setWorkerPool: (ThreadPoolExecutor?) -> Unit,
        val setDownlinkPool: (ThreadPoolExecutor?) -> Unit,
        val setWarmPoolExecutor: (ThreadPoolExecutor?) -> Unit,
        val setDialRacePool: (ThreadPoolExecutor?) -> Unit,
        val setHttpServerSocket: (ServerSocket?) -> Unit,
        val setBoundHttpPort: (Int) -> Unit,
        val setHttpAcceptThread: (Thread?) -> Unit,
        val setAcceptThread: (Thread?) -> Unit,
        val getClientSocketsAdd: (Socket) -> Unit,
        val getClientSocketsRemove: (Socket) -> Unit,
        val resolvedDialTarget: () -> Pair<String, Int>,
        val handleClientSocket: (Socket, ShroudlySocksAuth?, ThreadPoolExecutor) -> Unit,
        val submitStreamTask: (ThreadPoolExecutor, Runnable) -> Boolean,
        val noteAcceptLoopDied: (String) -> Unit,
        val noteRejectedStream: (String) -> Unit
    )

    fun startInternal(
        listenHost: String,
        preferredPort: Int,
        requireSocksAuth: Boolean,
        reservedPorts: Set<Int>,
        httpProxyPort: Int,
        deps: ListenerDeps
    ): Int {
        val auth = if (requireSocksAuth) ShroudlySocksAuth.random() else null
        deps.setSessionAuth(auth)
        val socksReserved = if (httpProxyPort > 0 && httpProxyPort != preferredPort) {
            reservedPorts + httpProxyPort
        } else {
            reservedPorts
        }
        val srv = bindLocalListener(listenHost, preferredPort, socksReserved)
        deps.setServerSocket(srv)
        deps.setBoundSocksPort(srv.localPort)
        deps.running.set(true)
        deps.acceptLoopDied.set(false)
        deps.rejectedStreams.set(0L)
        deps.lastDialOkAtMs.set(0L)
        deps.evictedStreams.set(0L)
        deps.streamSlots.clear()
        synchronized(deps.persistentUdpHealthLock) { deps.setLastHealthLine("") }
        ShroudlyLogBuffer.append(
            "INFO",
            if (deps.persistentUdpEnabled()) {
                "[VLESS-UDP] event=v2-config enabled=true idleMs=${deps.persistentUdpIdleMs} " +
                    "maxTargets=$MAX_PERSISTENT_UDP_TARGETS_PER_ASSOC " +
                    "maxStreams=$MAX_PERSISTENT_UDP_STREAMS maxPayload=$MAX_UDP_PAYLOAD_BYTES " +
                    "quicPolicy=${if (deps.dropQuicOnWs) "drop-80-443-for-tcp-fallback" else "relay"} " +
                    "directBypass=${deps.bypassDomesticIr || deps.directDomains.isNotEmpty()}"
            } else {
                "[VLESS-UDP] event=legacy-config enabled=false mode=one-shot-per-datagram"
            }
        )
        deps.startupStageHook?.invoke("listener-bound")
        val upPool = newBoundedPool("vless-up", MAX_CONCURRENT_WORKERS)
        val downPool = newBoundedPool("vless-dn", MAX_CONCURRENT_WORKERS + 8)
        deps.setWorkerPool(upPool)
        deps.setDownlinkPool(downPool)
        deps.setWarmPoolExecutor(newBoundedPool("vless-warm", 2))
        deps.setDialRacePool(newBoundedPool("vless-race", 12))
        deps.startupStageHook?.invoke("pools-created")

        if (httpProxyPort > 0 && httpProxyPort != deps.getBoundSocksPort()) {
            runCatching {
                bindLocalListener(listenHost, httpProxyPort, reservedPorts + deps.getBoundSocksPort())
            }.onSuccess { httpSrv ->
                deps.setHttpServerSocket(httpSrv)
                deps.setBoundHttpPort(httpSrv.localPort)
                val httpThread = Thread(null, {
                    try {
                        while (deps.running.get() && !httpSrv.isClosed) {
                            val client = try {
                                httpSrv.accept()
                            } catch (_: Throwable) {
                                if (deps.running.get()) deps.noteAcceptLoopDied("http")
                                break
                            }
                            deps.getClientSocketsAdd(client)
                            val task = Runnable {
                                try {
                                    deps.handleClientSocket(client, null, downPool)
                                } catch (_: Throwable) {
                                } finally {
                                    deps.getClientSocketsRemove(client)
                                    runCatching { client.close() }
                                }
                            }
                            val submitted = deps.submitStreamTask(upPool, task)
                            if (!submitted) {
                                deps.noteRejectedStream("http")
                                deps.getClientSocketsRemove(client)
                                runCatching { client.close() }
                            }
                        }
                    } catch (_: Throwable) {
                        if (deps.running.get()) deps.noteAcceptLoopDied("http")
                    }
                }, "vless-ws-http-accept", WORKER_STACK_BYTES).apply {
                    isDaemon = true
                    uncaughtExceptionHandler = SAFE_UNCAUGHT_HANDLER
                    start()
                }
                deps.setHttpAcceptThread(httpThread)
            }
        }

        val (dialHost, dialPort) = deps.resolvedDialTarget()
        val viaLabel = if (deps.shroudlyFrontPort > 0) {
            "via ${deps.upstreamLabel} (127.0.0.1:${deps.shroudlyFrontPort})"
        } else {
            "direct socket"
        }
        ShroudlyLogBuffer.append(
            "INFO",
            "[VLESS-WS] Listening on $listenHost:${deps.getBoundSocksPort()} -> $dialHost:$dialPort (${deps.config.summaryBadge()}, $viaLabel)"
        )

        val acceptThread = Thread(null, {
            try {
                while (deps.running.get() && !srv.isClosed) {
                    val client = try {
                        srv.accept()
                    } catch (_: Throwable) {
                        if (deps.running.get()) deps.noteAcceptLoopDied("socks")
                        break
                    }
                    deps.getClientSocketsAdd(client)
                    val task = Runnable {
                        try {
                            deps.handleClientSocket(client, auth, downPool)
                        } catch (t: Throwable) {
                            if (deps.running.get()) {
                                ShroudlyLogBuffer.append("DEBUG", "[VLESS-WS] Stream closed: ${t.message ?: t.javaClass.simpleName}")
                            }
                        } finally {
                            deps.getClientSocketsRemove(client)
                            runCatching { client.close() }
                        }
                    }
                    val submitted = deps.submitStreamTask(upPool, task)
                    if (!submitted) {
                        deps.noteRejectedStream("socks")
                        deps.getClientSocketsRemove(client)
                        runCatching { client.close() }
                    }
                }
            } catch (_: Throwable) {
                if (deps.running.get()) deps.noteAcceptLoopDied("socks-outer")
            }
        }, "vless-ws-accept", WORKER_STACK_BYTES).apply {
            isDaemon = true
            uncaughtExceptionHandler = SAFE_UNCAUGHT_HANDLER
            start()
        }
        deps.setAcceptThread(acceptThread)
        return deps.getBoundSocksPort()
    }

    private fun bindLocalListener(host: String, preferredPort: Int, reservedPorts: Set<Int>): ServerSocket {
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

    private fun newBoundedPool(prefix: String, maxThreads: Int): ThreadPoolExecutor {
        val seq = AtomicInteger(0)
        val tf = ThreadFactory { r ->
            Thread(null, {
                try { r.run() } catch (_: Throwable) { }
            }, "$prefix-${seq.incrementAndGet()}", WORKER_STACK_BYTES).apply {
                isDaemon = true
                uncaughtExceptionHandler = SAFE_UNCAUGHT_HANDLER
            }
        }
        return ThreadPoolExecutor(
            maxThreads, maxThreads, 20L, TimeUnit.SECONDS, LinkedBlockingQueue(32), tf
        ).apply { allowCoreThreadTimeOut(true) }
    }
}
