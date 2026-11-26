package com.arena.vpn.vless

import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Real SOCKS UDP + RFC6455 + VLESS CMD_UDP regression for the opt-in persistent data plane. */
class VlessPersistentUdpTest {

    @Test
    fun `UDP v2 is opt-in with explicit stream and idle bounds`() {
        assertFalse(GlobalSettings().vlessPersistentUdpEnabled)
        assertEquals(8, VlessWsEngineSession.MAX_PERSISTENT_UDP_TARGETS_PER_ASSOC)
        assertEquals(16, VlessWsEngineSession.MAX_PERSISTENT_UDP_STREAMS)
        assertEquals(60_000L, VlessWsEngineSession.PERSISTENT_UDP_IDLE_MS)
        assertEquals(4_096, VlessWsEngineSession.MAX_UDP_PAYLOAD_BYTES)
    }

    @Test
    fun `persistent UDP reuses one stream per target while legacy redials and both clean up`() {
        val server = VlessMockUdpServer()
        try {
            val legacy = runSession(server, persistent = false)
            assertEquals("legacy must redial for every datagram", 2, server.connections.get())
            assertEquals(0L, legacy.opened)
            assertEquals(0L, legacy.reused)
            assertEquals(0, legacy.activeAfterAssociationClose)

            server.connections.set(0)
            server.datagrams.set(0)
            val persistent = runSession(server, persistent = true)
            assertEquals("one WS for each of two targets", 2, server.connections.get())
            assertEquals(3, server.datagrams.get())
            assertEquals(2L, persistent.opened)
            assertEquals("second datagram reuses the first target stream", 1L, persistent.reused)
            assertEquals(0, persistent.activeAfterAssociationClose)
            server.assertHealthy()
        } finally {
            server.close()
        }
    }

    @Test
    fun `disabling UDP v2 live closes persistent state and returns to one-shot relay`() {
        val server = VlessMockUdpServer()
        try {
            val result = runSession(server, persistent = true, disableAfterFirst = true)
            assertEquals("first v2 stream plus legacy fallback after disable", 2, server.connections.get())
            assertEquals(1L, result.opened)
            assertEquals(0L, result.reused)
            assertEquals(0, result.activeAfterAssociationClose)
            server.assertHealthy()
        } finally {
            server.close()
        }
    }

    @Test
    fun `support logs prove UDP round trips and omit destination identities`() {
        val server = VlessMockUdpServer()
        val session = VlessWsEngineSession(
            config = VlessUdpTestSupport.mockConfig(server.server.localPort),
            persistentUdpEnabled = true,
            dropQuicOnWs = false
        )
        ShroudlyLogBuffer.clear()
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                assertTrue(association.exchange("evidence").endsWith(":evidence"))
                awaitCondition("first-response diagnostic") { session.persistentUdpResponses.get() == 1L }
                session.onPhysicalNetworkChanged()
                session.updateTransportTuning(
                    warmPool = false,
                    wsObfsPadding = false,
                    staggeredRace = false,
                    wifiModemGuard = false,
                    persistentUdp = false
                )
            }
            awaitCondition("intentional reader teardown") { session.persistentUdpActiveReaderCount() == 0 }
            val udpLogs = ShroudlyLogBuffer.snapshotSince(0L).second
                .map { it.message }
                .filter { it.contains("[VLESS-UDP]") }
            assertTrue(udpLogs.any { it.contains("event=v2-config") })
            assertTrue(udpLogs.any { it.contains("event=v2-stream-open") })
            assertTrue(udpLogs.any { it.contains("event=v2-first-response") })
            assertTrue(udpLogs.any { it.contains("event=v2-network-reset") })
            assertTrue(udpLogs.any { it.contains("event=v2-live-disabled") })
            assertTrue(udpLogs.any { it.contains("targetKind=ip-literal") })
            assertTrue(udpLogs.none { it.contains("8.8.8.8") || it.contains("worker.test") })
            assertEquals(1L, session.persistentUdpResponses.get())
            assertEquals(0L, session.persistentUdpFailures.get())
            assertTrue(session.persistentUdpHealthSnapshot().format().contains("responses=1"))
        } finally {
            session.stop()
            server.close()
        }
    }

    private data class SessionResult(
        val opened: Long,
        val reused: Long,
        val activeAfterAssociationClose: Int
    )

    private fun runSession(
        server: VlessMockUdpServer,
        persistent: Boolean,
        disableAfterFirst: Boolean = false
    ): SessionResult {
        val session = VlessWsEngineSession(
            config = VlessUdpTestSupport.mockConfig(server.server.localPort),
            persistentUdpEnabled = persistent,
            dropQuicOnWs = false
        )
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                assertTrue(association.exchange("one").endsWith(":one"))
                if (disableAfterFirst) {
                    session.updateTransportTuning(
                        warmPool = false,
                        wsObfsPadding = false,
                        staggeredRace = false,
                        wifiModemGuard = false,
                        persistentUdp = false
                    )
                }
                assertTrue(association.exchange("two").endsWith(":two"))
                if (persistent && !disableAfterFirst) {
                    assertTrue(
                        association.exchange("three", target = byteArrayOf(1, 1, 1, 1)).endsWith(":three")
                    )
                }
            }
            awaitCondition("association cleanup") { session.persistentUdpActiveStreamCount() == 0 }
            return SessionResult(
                opened = session.persistentUdpStreamsOpened.get(),
                reused = session.persistentUdpReusedDatagrams.get(),
                activeAfterAssociationClose = session.persistentUdpActiveStreamCount()
            )
        } finally {
            session.stop()
        }
    }
}

internal fun awaitCondition(description: String, timeoutMs: Long = 2_000L, condition: () -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (System.currentTimeMillis() < deadline) {
        if (condition()) return
        Thread.sleep(20L)
    }
    if (!condition()) throw AssertionError("Timed out waiting for $description")
}
