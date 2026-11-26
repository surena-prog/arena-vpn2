package com.arena.vpn.service

import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.delay

/**
 * Sprint 1 Slice 14 — Local port liveness helpers extracted 1:1 from ArenaVpnService.
 *
 * Service keeps orchestration; this manager only answers "is port up?" and
 * "wait until it is released".
 */
object VpnPortProbeManager {

    fun isLocalPortListening(port: Int): Boolean {
        return runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", port), 120)
                true
            }
        }.getOrDefault(false)
    }

    suspend fun waitForPortRelease(port: Int, maxWaitMs: Long) {
        val deadline = System.currentTimeMillis() + maxWaitMs
        while (System.currentTimeMillis() < deadline) {
            if (!isLocalPortListening(port)) return
            delay(40L)
        }
    }
}
