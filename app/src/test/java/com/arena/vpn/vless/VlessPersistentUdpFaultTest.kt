package com.arena.vpn.vless

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.SocketTimeoutException

class VlessPersistentUdpFaultTest {

    @Test
    fun `fragmented and coalesced WS responses preserve UDP framing`() {
        runFramedSession(VlessMockUdpBehavior(fragmentResponses = true), coalesced = false)
        runFramedSession(VlessMockUdpBehavior(coalesceResponsePairs = true), coalesced = true)
    }

    private fun runFramedSession(behavior: VlessMockUdpBehavior, coalesced: Boolean) {
        val server = VlessMockUdpServer(behavior)
        val session = newSession(server)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                if (coalesced) {
                    association.send("one".toByteArray())
                    association.send("two".toByteArray())
                    val responses = listOf(
                        String(association.receive(), Charsets.UTF_8),
                        String(association.receive(), Charsets.UTF_8)
                    )
                    assertEquals(setOf("one", "two"), responses.map { it.substringAfter(':') }.toSet())
                } else {
                    assertTrue(association.exchange("one").endsWith(":one"))
                    assertTrue(association.exchange("two").endsWith(":two"))
                }
            }
            awaitCondition("framed session cleanup") {
                session.persistentUdpActiveStreamCount() == 0 &&
                    session.persistentUdpActiveReaderCount() == 0
            }
            server.assertHealthy()
        } finally {
            session.stop()
            server.close()
        }
    }

    @Test
    fun `idle expiry closes reader and a later association can reconnect`() {
        val server = VlessMockUdpServer()
        val session = newSession(server, idleMs = 250L)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                assertTrue(association.exchange("one").endsWith(":one"))
                assertEquals(1, session.persistentUdpActiveStreamCount())
                awaitCondition("injected idle expiry") {
                    session.persistentUdpActiveStreamCount() == 0 &&
                        session.persistentUdpActiveReaderCount() == 0
                }
            }
            VlessUdpTestSupport.openAssociation(port).use { association ->
                assertTrue(association.exchange("two").endsWith(":two"))
            }
            awaitCondition("post-idle association cleanup") {
                session.persistentUdpActiveStreamCount() == 0
            }
            assertEquals(2L, session.persistentUdpStreamsOpened.get())
            assertEquals(2, server.connections.get())
            server.assertHealthy()
        } finally {
            session.stop()
            server.close()
        }
    }

    @Test
    fun `server midstream close drops old stream and next datagram reconnects`() {
        val server = VlessMockUdpServer(
            VlessMockUdpBehavior(closeFirstConnectionAfterResponse = true)
        )
        val session = newSession(server)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                assertTrue(association.exchange("one").endsWith(":one"))
                awaitCondition("server-side close detection") {
                    session.persistentUdpActiveStreamCount() == 0
                }
                assertTrue(association.exchange("two").endsWith(":two"))
            }
            awaitCondition("reconnected stream cleanup") {
                session.persistentUdpActiveStreamCount() == 0
            }
            assertEquals(2L, session.persistentUdpStreamsOpened.get())
            assertEquals(2, server.connections.get())
            server.assertHealthy()
        } finally {
            session.stop()
            server.close()
        }
    }

    @Test
    fun `malformed response length closes only the bad stream and permits reconnect`() {
        val server = VlessMockUdpServer(
            VlessMockUdpBehavior(malformedFirstResponseLength = true)
        )
        val session = newSession(server)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                association.send("malformed".toByteArray())
                expectDropped("zero-length VLESS UDP response", association)
                awaitCondition("malformed stream cleanup") {
                    session.persistentUdpActiveStreamCount() == 0 &&
                        session.persistentUdpActiveReaderCount() == 0
                }
                assertTrue(association.exchange("valid").endsWith(":valid"))
            }
            awaitCondition("valid stream cleanup after malformed response") {
                session.persistentUdpActiveStreamCount() == 0
            }
            assertEquals(2, server.connections.get())
            server.assertHealthy()
        } finally {
            session.stop()
            server.close()
        }
    }

    @Test
    fun `per-association and global caps drop excess traffic without leaking permits`() {
        val server = VlessMockUdpServer()
        val session = newSession(server, idleMs = 10_000L)
        val associations = ArrayList<VlessUdpAssociation>(3)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            val first = VlessUdpTestSupport.openAssociation(port)
            associations += first
            exchangeTargets(first, 1..8)
            first.send("ninth".toByteArray(), target = target(9))
            expectDropped("ninth target in the same association", first)

            val second = VlessUdpTestSupport.openAssociation(port)
            associations += second
            exchangeTargets(second, 11..18)
            assertEquals(16, session.persistentUdpActiveStreamCount())
            assertEquals(16, session.persistentUdpActiveReaderCount())

            val third = VlessUdpTestSupport.openAssociation(port)
            associations += third
            third.send("global-overflow".toByteArray(), target = target(19))
            expectDropped("stream beyond the global ceiling", third)

            assertEquals(16, server.connections.get())
            assertEquals(16L, session.persistentUdpStreamsOpened.get())
            assertEquals(16, session.persistentUdpActiveStreamCount())
            server.assertHealthy()
        } finally {
            associations.forEach { it.close() }
            awaitCondition("cap test cleanup") {
                session.persistentUdpActiveStreamCount() == 0 &&
                    session.persistentUdpActiveReaderCount() == 0
            }
            session.stop()
            server.close()
        }
    }

    @Test
    fun `association churn releases every stream reader and global permit`() {
        val server = VlessMockUdpServer()
        val session = newSession(server, idleMs = 10_000L)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            repeat(12) { index ->
                VlessUdpTestSupport.openAssociation(port).use { association ->
                    assertTrue(association.exchange("one-$index").endsWith(":one-$index"))
                    assertTrue(association.exchange("two-$index").endsWith(":two-$index"))
                }
                awaitCondition("association churn cleanup $index") {
                    session.persistentUdpActiveStreamCount() == 0 &&
                        session.persistentUdpActiveReaderCount() == 0
                }
            }
            assertEquals(12L, session.persistentUdpStreamsOpened.get())
            assertEquals(12L, session.persistentUdpReusedDatagrams.get())
            assertEquals(12, server.connections.get())
            server.assertHealthy()
        } finally {
            session.stop()
            server.close()
        }
    }

    @Test
    fun `clean endpoint hotswap and physical roaming force fresh UDP streams`() {
        val server = VlessMockUdpServer()
        val session = newSession(server, idleMs = 10_000L)
        try {
            val port = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(port).use { association ->
                assertTrue(association.exchange("one").endsWith(":one"))
                session.updateCleanEndpointOverride("127.0.0.1:${server.server.localPort}")
                awaitCondition("clean endpoint hotswap cleanup") {
                    session.persistentUdpActiveStreamCount() == 0
                }
                assertTrue(association.exchange("two").endsWith(":two"))
                session.onPhysicalNetworkChanged()
                awaitCondition("roaming cleanup") {
                    session.persistentUdpActiveStreamCount() == 0 &&
                        session.persistentUdpActiveReaderCount() == 0
                }
                assertTrue(association.exchange("three").endsWith(":three"))
            }
            awaitCondition("roaming association cleanup") {
                session.persistentUdpActiveStreamCount() == 0
            }
            assertEquals(3L, session.persistentUdpStreamsOpened.get())
            server.assertHealthy()
        } finally {
            session.stop()
            server.close()
        }
    }

    private fun newSession(server: VlessMockUdpServer, idleMs: Long = 60_000L): VlessWsEngineSession =
        VlessWsEngineSession(
            config = VlessUdpTestSupport.mockConfig(server.server.localPort),
            persistentUdpEnabled = true,
            dropQuicOnWs = false,
            persistentUdpIdleMs = idleMs
        )

    private fun target(index: Int): ByteArray = byteArrayOf(10, 0, 0, index.toByte())

    private fun exchangeTargets(association: VlessUdpAssociation, range: IntRange) {
        for (index in range) {
            val text = "target-$index"
            assertTrue(association.exchange(text, target = target(index)).endsWith(":$text"))
        }
    }

    private fun expectDropped(description: String, association: VlessUdpAssociation) {
        try {
            association.receive(timeoutMs = 300)
            fail("Expected $description to be dropped")
        } catch (_: SocketTimeoutException) {
            // Deliberate bounded backpressure/drop, not a new stream.
        }
    }
}
