package com.arena.vpn.vless

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Mandatory when ARENA_VLESS_UDP_INTEGRATION_REQUIRED=1.
 *
 * These tests start the pinned real Xray-core/sing-box processes on loopback, with no TLS and no
 * user credentials, then forward real UDP echo traffic through both Aether UDP data planes.
 */
class VlessRealServerUdpIntegrationTest {

    @Test
    fun `xray core legacy UDP interoperates with multiple datagrams and targets`() {
        runProvider(Provider.XRAY, requiredBinary("ARENA_XRAY_BIN"), persistent = false)
    }

    @Test
    fun `xray core persistent UDP interoperates with multiple datagrams and targets`() {
        runProvider(Provider.XRAY, requiredBinary("ARENA_XRAY_BIN"), persistent = true)
    }

    @Test
    fun `sing box legacy UDP interoperates with multiple datagrams and targets`() {
        runProvider(Provider.SING_BOX, requiredBinary("ARENA_SING_BOX_BIN"), persistent = false)
    }

    @Test
    fun `sing box persistent UDP interoperates with multiple datagrams and targets`() {
        runProvider(Provider.SING_BOX, requiredBinary("ARENA_SING_BOX_BIN"), persistent = true)
    }

    private fun requiredBinary(environmentName: String): File {
        val required = System.getenv("ARENA_VLESS_UDP_INTEGRATION_REQUIRED") == "1"
        val raw = System.getenv(environmentName).orEmpty()
        if (raw.isBlank()) {
            if (required) fail("$environmentName is required but is not set")
            assumeTrue("$environmentName not set; run scripts/run-vless-udp-interoperability.sh", false)
        }
        val binary = File(raw)
        if (!binary.isFile || !binary.canExecute()) {
            if (required) fail("$environmentName does not point to an executable: $raw")
            assumeTrue("Missing integration binary: $raw", false)
        }
        return binary
    }

    private fun runProvider(provider: Provider, binary: File, persistent: Boolean) {
        UdpEchoServer().use { echoOne ->
            UdpEchoServer().use { echoTwo ->
                RealVlessServer(provider, binary).use { server ->
                    runMode(server, echoOne, echoTwo, persistent = persistent)
                    echoOne.assertHealthy()
                    echoTwo.assertHealthy()
                    assertTrue("Core exited unexpectedly:\n${server.logs()}", server.isAlive())
                }
            }
        }
    }

    private fun runMode(
        server: RealVlessServer,
        echoOne: UdpEchoServer,
        echoTwo: UdpEchoServer,
        persistent: Boolean
    ) {
        val session = VlessWsEngineSession(
            config = VlessUdpTestSupport.mockConfig(server.port),
            persistentUdpEnabled = persistent,
            dropQuicOnWs = false,
            connectTimeoutMs = 5_000
        )
        try {
            val localPort = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            VlessUdpTestSupport.openAssociation(localPort).use { association ->
                val payloads = listOf(
                    payload(512, 1),
                    payload(1_024, 2),
                    payload(2_048, 3)
                )
                val destinations = listOf(echoOne, echoTwo, echoOne)
                val expected = payloads.mapIndexed { index, bytes ->
                    destinations[index].responsePrefix() + bytes
                }.toMutableList()
                payloads.forEachIndexed { index, bytes ->
                    association.send(
                        bytes,
                        target = byteArrayOf(127, 0, 0, 1),
                        targetPort = destinations[index].port
                    )
                }
                repeat(payloads.size) {
                    val response = association.receive(timeoutMs = 8_000)
                    val match = expected.indexOfFirst { candidate -> candidate.contentEquals(response) }
                    assertTrue(
                        "Unknown, duplicated or cross-target UDP response (${response.size} bytes)",
                        match >= 0
                    )
                    expected.removeAt(match)
                }
                assertTrue("Missing UDP responses: ${expected.size}", expected.isEmpty())
            }
            awaitCondition("real-server association cleanup") {
                session.persistentUdpActiveStreamCount() == 0 &&
                    session.persistentUdpActiveReaderCount() == 0
            }
            if (persistent) {
                assertEquals(2L, session.persistentUdpStreamsOpened.get())
                assertEquals(1L, session.persistentUdpReusedDatagrams.get())
            } else {
                assertEquals(0L, session.persistentUdpStreamsOpened.get())
                assertEquals(0L, session.persistentUdpReusedDatagrams.get())
            }
        } catch (t: Throwable) {
            val causes = generateSequence(t as Throwable?) { it.cause }
                .joinToString(" <- ") { "${it.javaClass.simpleName}: ${it.message}" }
            throw AssertionError(
                "${server.provider.displayName}, persistent=$persistent failed: $causes\n" +
                    "Echo one ${echoOne.snapshot()}; echo two ${echoTwo.snapshot()}\n" +
                    "Core log:\n${server.logs()}",
                t
            )
        } finally {
            session.stop()
        }
    }

    private fun payload(size: Int, seed: Int): ByteArray = ByteArray(size) { index ->
        ((index * 31 + seed * 17) and 0xff).toByte()
    }

    private enum class Provider(val displayName: String) {
        XRAY("Xray-core"),
        SING_BOX("sing-box")
    }

    private class UdpEchoServer : AutoCloseable {
        private val socket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        private val running = AtomicBoolean(true)
        private val failures = ConcurrentLinkedQueue<Throwable>()
        private val received = AtomicInteger(0)
        private val replied = AtomicInteger(0)
        val port: Int = socket.localPort
        private val thread = Thread({
            val buffer = ByteArray(8_192)
            while (running.get()) {
                try {
                    val request = DatagramPacket(buffer, buffer.size)
                    socket.receive(request)
                    received.incrementAndGet()
                    val prefix = responsePrefix()
                    val response = ByteArrayOutputStream(prefix.size + request.length)
                    response.write(prefix)
                    response.write(request.data, request.offset, request.length)
                    val bytes = response.toByteArray()
                    socket.send(DatagramPacket(bytes, bytes.size, request.address, request.port))
                    replied.incrementAndGet()
                } catch (t: Throwable) {
                    if (running.get()) failures += t
                }
            }
        }, "real-vless-udp-echo-$port").apply {
            isDaemon = true
            start()
        }

        fun responsePrefix(): ByteArray = "echo-$port:".toByteArray(Charsets.US_ASCII)

        fun snapshot(): String = "port=$port received=${received.get()} replied=${replied.get()}"

        fun assertHealthy() {
            failures.firstOrNull()?.let { throw AssertionError("UDP echo server $port failed", it) }
        }

        override fun close() {
            running.set(false)
            socket.close()
            thread.join(1_000L)
            assertHealthy()
        }
    }

    private class RealVlessServer(
        val provider: Provider,
        binary: File
    ) : AutoCloseable {
        private val directory = Files.createTempDirectory("arena-vless-${provider.name.lowercase()}").toFile()
        private val logFile = File(directory, "core.log")
        private val configFile = File(directory, "config.json")
        private val process: Process
        val port: Int = freeTcpPort()

        init {
            configFile.writeText(configuration())
            process = ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(directory)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
            awaitReady()
        }

        fun isAlive(): Boolean = process.isAlive

        fun logs(): String = buildString {
            append(logFile.readText().takeLast(16_000))
        }

        private fun awaitReady() {
            val deadline = System.currentTimeMillis() + 10_000L
            var lastFailure: Throwable? = null
            while (System.currentTimeMillis() < deadline) {
                if (!process.isAlive) {
                    throw AssertionError("${provider.displayName} exited during startup:\n${logs()}")
                }
                try {
                    Socket().use { socket ->
                        socket.connect(java.net.InetSocketAddress("127.0.0.1", port), 200)
                    }
                    return
                } catch (t: Throwable) {
                    lastFailure = t
                    Thread.sleep(100L)
                }
            }
            throw AssertionError("${provider.displayName} did not listen on $port: $lastFailure\n${logs()}")
        }

        private fun configuration(): String = when (provider) {
            Provider.XRAY -> """
                {
                  "log": { "loglevel": "debug" },
                  "inbounds": [{
                    "tag": "vless-ws",
                    "listen": "127.0.0.1",
                    "port": $port,
                    "protocol": "vless",
                    "settings": {
                      "clients": [{ "id": "$TEST_UUID", "level": 0 }],
                      "decryption": "none"
                    },
                    "streamSettings": {
                      "network": "ws",
                      "security": "none",
                      "wsSettings": { "path": "/ws" }
                    }
                  }],
                  "outbounds": [
                    {
                      "tag": "direct",
                      "protocol": "freedom",
                      "settings": {
                        "finalRules": [{
                          "action": "allow",
                          "network": ["udp"],
                          "ip": ["127.0.0.0/8"]
                        }]
                      }
                    },
                    { "tag": "block", "protocol": "blackhole", "settings": {} }
                  ]
                }
            """.trimIndent()

            Provider.SING_BOX -> """
                {
                  "log": { "level": "warn", "timestamp": false },
                  "inbounds": [{
                    "type": "vless",
                    "tag": "vless-ws",
                    "listen": "127.0.0.1",
                    "listen_port": $port,
                    "users": [{ "name": "loopback", "uuid": "$TEST_UUID" }],
                    "transport": { "type": "ws", "path": "/ws" }
                  }],
                  "outbounds": [{ "type": "direct", "tag": "direct" }],
                  "route": { "final": "direct" }
                }
            """.trimIndent()
        }

        override fun close() {
            process.destroy()
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(3, TimeUnit.SECONDS)
            }
            directory.deleteRecursively()
        }

        companion object {
            private fun freeTcpPort(): Int = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use {
                it.localPort
            }
        }
    }

    companion object {
        private val TEST_UUID: String = VlessUdpTestSupport.TEST_UUID
    }
}
