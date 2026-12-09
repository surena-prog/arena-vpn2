package com.arena.vpn.vless

import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.VlessFeedPoolEntry
import com.arena.vpn.shroudly.ShroudlyEngineSession
import kotlinx.serialization.json.Json
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * Phase GP-01 Verification Suite:
 * 1. HTTP 101 Upgrade padding (`ObfsParams`) variance & RFC 6455 header cleanliness.
 * 2. Initial burst frame slicing + RFC 6455 `PING (0x09)` padding + Cloudflare-Worker-safe
 *    intact VLESS header in Frame #1 + unsliced `CMD_UDP` datagram framing + 100% bit-exact stream integrity.
 * 3. Two-tier Adaptive `0-RTT` Warm Pool (`FULL_WS_0RTT` -> `PRE_TLS_WARM` auto-downgrade on
 *    short server handshake timeouts, `1 ms` `CLOSE_WAIT` detection, screen-off drain, clean-IP hot-swap).
 * 4. Staggered Happy-Eyeballs Clean-Endpoint Race Dialer failover & socket cleanup.
 */
class VlessZeroRttAndObfsTest {

    private val testUuid = "b831381d-6324-4d53-ad4f-8cda48b30811"

    @Test
    fun `GlobalSettings legacy JSON defaults enable GP-01 zero-RTT and obfuscation flags`() {
        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        val decoded = json.decodeFromString<GlobalSettings>("{}")
        assertTrue(decoded.vlessWarmPoolEnabled)
        assertTrue(decoded.vlessWsObfsPaddingEnabled)
        assertTrue(decoded.vlessStaggeredRaceEnabled)
    }

    @Test
    fun `configured WebSocket early data is base64url encoded in the selected upgrade header`() {
        val payload = byteArrayOf(0, 1, 2, 3, 0x7f, 0xff.toByte())
        val received = CopyOnWriteArrayList<String>()
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val serverThread = thread(isDaemon = true, name = "vless-ed-header-test") {
            server.accept().use { sock ->
                sock.soTimeout = 2_000
                val request = readRawHttpUpgrade(sock.getInputStream()) ?: return@use
                received += request.headers["sec-websocket-protocol"].orEmpty()
                acceptWebSocketHandshake(sock.getOutputStream(), request.wsKey)
            }
        }

        try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", server.localPort), 2_000)
                sock.soTimeout = 2_000
                val ws = VlessWebSocketConnection.performClientUpgrade(
                    rawInput = sock.getInputStream(),
                    rawOutput = sock.getOutputStream(),
                    hostHeader = "edge.example.com",
                    requestPath = "/ws?ed=32",
                    earlyDataBytes = payload,
                    earlyDataHeaderName = "Sec-WebSocket-Protocol",
                    onCloseUnderlying = { runCatching { sock.close() } }
                )
                ws.close()
            }
            serverThread.join(2_000)
            assertEquals(1, received.size)
            assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(payload), received.single())
        } finally {
            runCatching { server.close() }
            serverThread.join(2_000)
        }
    }

    @Test
    fun `upgrade header padding randomizes HTTP 101 byte length and preserves clean RFC 6455 handshake`() {
        val upgradeSizes = CopyOnWriteArrayList<Int>()
        val padHeaders = CopyOnWriteArrayList<String>()
        val running = AtomicBoolean(true)
        val server = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort

        val serverThread = thread(isDaemon = true, name = "gp01-upgrade-pad-srv") {
            while (running.get() && !server.isClosed) {
                val client = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    client.use { s ->
                        s.soTimeout = 3_000
                        val hdr = readRawHttpUpgrade(s.getInputStream()) ?: return@use
                        upgradeSizes.add(hdr.rawByteCount)
                        hdr.headers["x-request-pad"]?.let { padHeaders.add(it) }
                        acceptWebSocketHandshake(s.getOutputStream(), hdr.wsKey)
                    }
                }
            }
        }

        try {
            val paddedLengths = mutableSetOf<Int>()
            repeat(12) {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress("127.0.0.1", port), 2_000)
                    sock.soTimeout = 2_000
                    val ws = VlessWebSocketConnection.performClientUpgrade(
                        rawInput = sock.getInputStream(),
                        rawOutput = sock.getOutputStream(),
                        hostHeader = "edge.example.com",
                        requestPath = "/ws?ed=2048",
                        obfuscateUpgrade = true,
                        onCloseUnderlying = { runCatching { sock.close() } }
                    )
                    paddedLengths.add(ws.upgradeRequestByteLength)
                    ws.close()
                }
            }

            val unpaddedLengths = mutableSetOf<Int>()
            repeat(4) {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress("127.0.0.1", port), 2_000)
                    sock.soTimeout = 2_000
                    val ws = VlessWebSocketConnection.performClientUpgrade(
                        rawInput = sock.getInputStream(),
                        rawOutput = sock.getOutputStream(),
                        hostHeader = "edge.example.com",
                        requestPath = "/ws?ed=2048",
                        obfuscateUpgrade = false,
                        onCloseUnderlying = { runCatching { sock.close() } }
                    )
                    unpaddedLengths.add(ws.upgradeRequestByteLength)
                    ws.close()
                }
            }

            // Unpadded upgrade has deterministic fixed byte length; padded upgrade varies widely
            assertEquals("Unpadded upgrade must have fixed length", 1, unpaddedLengths.size)
            assertTrue(
                "Expected >= 6 distinct padded HTTP Upgrade byte sizes across 12 handshakes, got ${paddedLengths.size}: $paddedLengths",
                paddedLengths.size >= 6
            )
            assertEquals(12, padHeaders.size)
            padHeaders.forEach { pad ->
                assertTrue("X-Request-Pad length (${pad.length}) out of 24..272 bounds", pad.length in 24..272)
                assertFalse("Header value must not contain CR/LF", pad.contains('\r') || pad.contains('\n'))
            }
        } finally {
            running.set(false)
            runCatching { server.close() }
            serverThread.join(1_000)
        }
    }

    @Test
    fun `first-burst slicing preserves intact VLESS header in Frame 1, unsliced UDP frames, PING isolation, and bit-exact TCP stream`() {
        val observedTcpBinaryFrameSizes = Collections.synchronizedList(mutableListOf<Int>())
        val observedUdpBinaryFrameSizes = Collections.synchronizedList(mutableListOf<Int>())
        val observedPingSizes = Collections.synchronizedList(mutableListOf<Int>())
        val firstFrameContainedFullVlessHeader = AtomicBoolean(false)

        val mockServer = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            onTcpFirstBinaryFrame = { firstFrameBytes, vlessHeaderLen ->
                if (firstFrameBytes.size >= vlessHeaderLen + 16) {
                    firstFrameContainedFullVlessHeader.set(true)
                }
            },
            onBinaryFrame = { isUdp, len ->
                if (isUdp) observedUdpBinaryFrameSizes.add(len) else observedTcpBinaryFrameSizes.add(len)
            },
            onPingFrame = { len ->
                observedPingSizes.add(len)
            }
        )
        mockServer.start()

        val uri = "vless://$testUuid@127.0.0.1:${mockServer.port}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#GP01-Obfs"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            dropQuicOnWs = false,
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = false
        )

        try {
            val socksPort = session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()

            // 1. TCP Stream: 640B initial simulated TLS ClientHello + 2,048B second write + 16,384B bulk frame
            val rnd = Random(42)
            val burst1 = rnd.nextBytes(640)
            val burst2 = rnd.nextBytes(2_048)
            val bulk3 = rnd.nextBytes(16_384)
            val expectedTotal = burst1 + burst2 + bulk3

            Socket("127.0.0.1", socksPort).use { client ->
                client.soTimeout = 5_000
                client.tcpNoDelay = true
                val cin = client.getInputStream()
                val cout = client.getOutputStream()

                // SOCKS5 greeting + CONNECT tcp-echo.internal:443
                cout.write(byteArrayOf(0x05, 0x01, 0x00))
                cout.flush()
                val greet = ByteArray(2)
                readExact(cin, greet, 0, 2)
                assertArrayEquals(byteArrayOf(0x05, 0x00), greet)

                val hostBytes = "tcp-echo.internal".toByteArray(Charsets.US_ASCII)
                val req = ByteBuffer.allocate(7 + hostBytes.size)
                    .put(0x05.toByte()).put(0x01.toByte()).put(0x00.toByte()).put(0x03.toByte())
                    .put(hostBytes.size.toByte())
                    .put(hostBytes)
                    .putShort(443.toShort())
                    .array()
                cout.write(req)
                cout.flush()
                val rep = ByteArray(10)
                readExact(cin, rep, 0, 10)
                assertEquals(0x00.toByte(), rep[1])

                // Initial burst (triggers sendInitialVlessTcpBurst)
                cout.write(burst1)
                cout.flush()
                Thread.sleep(25)
                // Second burst (triggers remainingBurstSlicesToSplit = 2)
                cout.write(burst2)
                cout.flush()
                Thread.sleep(25)
                // Bulk transfer (must run fast single-frame path after burst counter reaches 0)
                cout.write(bulk3)
                cout.flush()

                val echoed = ByteArray(expectedTotal.size)
                readExact(cin, echoed, 0, echoed.size)
                assertArrayEquals("TCP stream echoed through VLESS+WS obfs slicer must be 100% bit-exact", expectedTotal, echoed)
            }

            assertTrue("First binary frame MUST carry 100% of VLESS header + >=16B payload for Cloudflare Worker compatibility", firstFrameContainedFullVlessHeader.get())
            assertTrue("Initial TCP bursts should slice into >= 5 binary frames total, got ${observedTcpBinaryFrameSizes.size}", observedTcpBinaryFrameSizes.size >= 5)
            assertTrue("Expected >= 1 interspersed RFC 6455 PING (0x09) padding frame, got ${observedPingSizes.size}", observedPingSizes.isNotEmpty())
            observedPingSizes.forEach { pLen ->
                assertTrue("PING padding payload ($pLen B) must stay within RFC 6455 <= 125B limit", pLen in 12..96)
            }

            // 2. UDP Associate: 180-byte datagram (> 96B) MUST NOT be sliced across two WS binary messages!
            Socket("127.0.0.1", socksPort).use { ctrl ->
                ctrl.soTimeout = 4_000
                val cin = ctrl.getInputStream()
                val cout = ctrl.getOutputStream()
                cout.write(byteArrayOf(0x05, 0x01, 0x00))
                cout.flush()
                readExact(cin, ByteArray(2), 0, 2)

                // UDP ASSOCIATE 0.0.0.0:0
                cout.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                cout.flush()
                val rep = ByteArray(10)
                readExact(cin, rep, 0, 10)
                assertEquals(0x00.toByte(), rep[1])
                val relayUdpPort = ((rep[8].toInt() and 0xFF) shl 8) or (rep[9].toInt() and 0xFF)

                DatagramSocket().use { dg ->
                    dg.soTimeout = 4_000
                    val udpPayload = rnd.nextBytes(180)
                    // SOCKS5 UDP header: RSV(2) + FRAG(0) + ATYP(1=IPv4) + 1.1.1.1 + port 53 + payload
                    val pktBuf = ByteBuffer.allocate(10 + udpPayload.size)
                        .putShort(0.toShort()).put(0.toByte()).put(1.toByte())
                        .put(byteArrayOf(1, 1, 1, 1))
                        .putShort(53.toShort())
                        .put(udpPayload)
                        .array()
                    dg.send(DatagramPacket(pktBuf, pktBuf.size, InetAddress.getByName("127.0.0.1"), relayUdpPort))

                    val recvBuf = ByteArray(512)
                    val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                    dg.receive(recvPkt)
                    val echoedUdp = recvBuf.copyOfRange(10, recvPkt.length)
                    assertArrayEquals("UDP payload through unsliced VLESS-WS frame must match", udpPayload, echoedUdp)
                }
            }

            assertEquals(
                "CMD_UDP datagram must arrive as exactly 1 intact WS binary message (Cloudflare Worker compatibility)",
                1,
                observedUdpBinaryFrameSizes.size
            )
        } finally {
            session.stop()
            mockServer.close()
        }
    }

    @Test
    fun `VLESS ed carries first TCP request in upgrade header without replaying a WebSocket frame`() {
        val initial = "initial-client-hello".toByteArray(Charsets.US_ASCII)
        val earlyPayloads = CopyOnWriteArrayList<ByteArray>()
        val requestTargets = CopyOnWriteArrayList<String>()
        val binaryFrames = AtomicInteger()
        val mockServer = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            onBinaryFrame = { _, _ -> binaryFrames.incrementAndGet() },
            onEarlyData = { payload, target ->
                earlyPayloads.add(payload)
                requestTargets.add(target)
            }
        )
        mockServer.start()

        val uri = "vless://$testUuid@127.0.0.1:${mockServer.port}" +
            "?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws%3Fed%3D512#GP01-ProtocolEarlyData"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = false,
            staggeredRaceEnabled = true
        )

        try {
            val socksPort = session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()
            val echoed = performSocksEcho(socksPort, "early-data.example.com", initial)
            assertArrayEquals(initial, echoed)

            val deadline = System.currentTimeMillis() + 500L
            while (binaryFrames.get() < 1 && System.currentTimeMillis() < deadline) Thread.sleep(5L)
            val expectedHeader = VlessWire.encodeRequestHeader(
                uuidBytes = cfg.uuidBytes,
                command = VlessWire.CMD_TCP,
                targetHost = "early-data.example.com",
                targetPort = 443
            )
            val expected = expectedHeader + initial
            assertEquals(1, earlyPayloads.size)
            assertArrayEquals(expected, earlyPayloads.single())
            assertEquals(listOf("/ws?ed=512"), requestTargets)
            assertEquals("Only the upgrade-carried initial data is sent; no duplicate first binary frame", 1, binaryFrames.get())
        } finally {
            session.stop()
            mockServer.close()
        }
    }

    @Test
    fun `FULL_WS_0RTT warm pool dispatches pre-warmed WebSocket in 0-RTT and drains immediately on screen-off standby`() {
        val mockServer = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            upgradeDelayMs = 150L
        )
        mockServer.start()

        val uri = "vless://$testUuid@127.0.0.1:${mockServer.port}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#GP01-Warm"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            warmPoolEnabled = true,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = false
        )

        try {
            val socksPort = session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()
            // verifyHandshakeRttMs() validates endpoint (paying cold 150ms WS upgrade wall-clock)
            // while returning pure post-upgrade 1-RTT streamRttMs AND triggering primeWarmPool()!
            val tVerify0 = System.nanoTime()
            val probeStreamRtt = session.verifyHandshakeRttMs().getOrThrow()
            val verifyWallMs = (System.nanoTime() - tVerify0) / 1_000_000L
            assertTrue("Cold verification wall-clock (${verifyWallMs}ms) should reflect 150ms upgrade delay", verifyWallMs >= 120L)
            assertTrue("Post-upgrade 1-RTT streamRttMs ($probeStreamRtt ms) must be >= 1ms", probeStreamRtt >= 1L)

            // Wait for background warm pool replenisher to finish pre-warming >= 1 FULL_WS_0RTT pipe
            val deadline = System.currentTimeMillis() + 2_000L
            while (session.currentWarmPoolCount() < 1 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20)
            }
            assertTrue("Warm pool should hold >= 1 pre-upgraded WS pipe", session.currentWarmPoolCount() >= 1)
            assertEquals(VlessWarmPoolMode.FULL_WS_0RTT, session.currentWarmPoolMode())

            // Dispatch a real SOCKS5 stream and measure latency — since 150ms WS upgrade is ALREADY done,
            // round-trip echo over localhost should complete well below the 150ms upgrade delay!
            val t0 = System.nanoTime()
            val reply = performSocksEcho(socksPort, "fast-0rtt.example.com", "hello-0rtt".toByteArray())
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L

            assertEquals("hello-0rtt", String(reply, Charsets.UTF_8))
            assertTrue("Expected warmPoolHits >= 1, got ${session.warmPoolHits.get()}", session.warmPoolHits.get() >= 1L)
            assertTrue(
                "0-RTT warm dispatch took ${elapsedMs}ms — expected < 110ms (bypassing 150ms WS upgrade)",
                elapsedMs < 110L
            )

            // Let replenisher refill, then verify Screen-Off standby drains all idle sockets immediately
            val refillDeadline = System.currentTimeMillis() + 1_500L
            while (session.currentWarmPoolCount() < 1 && System.currentTimeMillis() < refillDeadline) {
                Thread.sleep(20)
            }
            assertTrue(session.currentWarmPoolCount() >= 1)

            session.setStandbyMode(true)
            assertEquals("Screen-off standby MUST immediately drain all warm sockets (zero-wakeup)", 0, session.currentWarmPoolCount())

            // Waking screen back up and updating clean endpoint drains old pool cleanly
            session.setStandbyMode(false)
            session.primeWarmPool()
            val wakeDeadline = System.currentTimeMillis() + 1_500L
            while (session.currentWarmPoolCount() < 1 && System.currentTimeMillis() < wakeDeadline) {
                Thread.sleep(20)
            }
            assertTrue("Pool should refill after screen-on", session.currentWarmPoolCount() >= 1)
        } finally {
            session.stop()
            mockServer.close()
        }
    }

    @Test
    fun `warm pool auto-downgrades from FULL_WS_0RTT to PRE_TLS_WARM when server closes idle upgraded WebSockets early`() {
        // Simulate strict Xray-core server closing upgraded WS pipes if no VLESS header arrives within 90ms,
        // while keeping pre-upgrade TCP/TLS sockets alive!
        val mockServer = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            idlePostUpgradeTimeoutMs = 90
        )
        mockServer.start()

        val uri = "vless://$testUuid@127.0.0.1:${mockServer.port}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#GP01-XrayAdapt"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            warmPoolEnabled = true,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = false,
            shortHandshakeDetectMs = 6_500L
        )

        try {
            val socksPort = session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()
            session.primeWarmPool()

            val warmDeadline = System.currentTimeMillis() + 1_500L
            while (session.currentWarmPoolCount() < 1 && System.currentTimeMillis() < warmDeadline) {
                Thread.sleep(15)
            }
            assertTrue(session.currentWarmPoolCount() >= 1)

            // Wait 180ms so the strict mock Xray server closes the idle upgraded WebSocket (CLOSE_WAIT / EOF)
            Thread.sleep(180)

            // Client request MUST still succeed seamlessly on first try via 1ms peek eviction + fallback,
            // AND automatically switch the pool to PRE_TLS_WARM!
            val echoed1 = performSocksEcho(socksPort, "adapt1.example.com", "first-seamless".toByteArray())
            assertEquals("first-seamless", String(echoed1, Charsets.UTF_8))
            assertEquals(
                "Pool must auto-downgrade to PRE_TLS_WARM when server closes idle WS < 6.5s",
                VlessWarmPoolMode.PRE_TLS_WARM,
                session.currentWarmPoolMode()
            )
            assertTrue("Expected warmPoolEarlyEvictions >= 1", session.warmPoolEarlyEvictions.get() >= 1L)

            // Wait for PRE_TLS_WARM replenishment, wait another 180ms (pre-upgrade socket stays alive!),
            // and verify second request hits PRE_TLS_WARM cleanly!
            val preTlsDeadline = System.currentTimeMillis() + 1_500L
            while (session.currentWarmPoolCount() < 1 && System.currentTimeMillis() < preTlsDeadline) {
                Thread.sleep(15)
            }
            Thread.sleep(180)

            val echoed2 = performSocksEcho(socksPort, "adapt2.example.com", "second-pretls-hit".toByteArray())
            assertEquals("second-pretls-hit", String(echoed2, Charsets.UTF_8))
            assertTrue(
                "Expected warmPoolPreTlsUpgrades >= 1, got ${session.warmPoolPreTlsUpgrades.get()}",
                session.warmPoolPreTlsUpgrades.get() >= 1L
            )
        } finally {
            session.stop()
            mockServer.close()
        }
    }

    @Test
    fun `staggered Happy-Eyeballs dialer promotes fast backup candidate when primary stalls`() {
        // Primary candidate stalls for 950ms before replying HTTP 101; backup candidate replies in 0ms!
        val slowPrimary = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            upgradeDelayMs = 950L
        )
        val fastBackup = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            upgradeDelayMs = 0L
        )
        slowPrimary.start()
        fastBackup.start()

        // config.serverAddress points to fastBackup; cleanEndpointOverride points to slowPrimary
        val uri = "vless://$testUuid@127.0.0.1:${fastBackup.port}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#GP01-Race"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            cleanEndpointOverride = "127.0.0.1:${slowPrimary.port}",
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = true,
            staggerDelayOverrideMs = 70L
        )

        try {
            val socksPort = session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()
            val t0 = System.nanoTime()
            val echoed = performSocksEcho(socksPort, "race-target.example.com", "stagger-win".toByteArray())
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L

            assertEquals("stagger-win", String(echoed, Charsets.UTF_8))
            assertTrue(
                "Staggered backup (70ms head-start) should beat 950ms stalled primary in < 550ms, took ${elapsedMs}ms",
                elapsedMs < 550L
            )
            assertTrue("Expected staggeredBackupWins >= 1", session.staggeredBackupWins.get() >= 1L)
            assertEquals("Winner candidate should be promoted", "127.0.0.1" to fastBackup.port, session.resolvedDialTarget())
        } finally {
            session.stop()
            slowPrimary.close()
            fastBackup.close()
        }
    }

    @Test
    fun `BUG-2026-017 verifyHandshakeRttMs and scanner probe never split VLESS header under wsObfsPaddingEnabled`() {
        val mockServer = StreamingMockVlessWsServer(expectedUuid = testUuid)
        mockServer.start()

        val uri = "vless://$testUuid@127.0.0.1:${mockServer.port}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#GP01-Bug017"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = false
        )

        try {
            session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()
            val cand = session.buildDialCandidates().first()
            // Run 16 consecutive probes with random burst-slice boundaries: every Frame #1 MUST keep
            // 100% of the 51-byte VLESS v0 header intact for Cloudflare Worker compatibility!
            repeat(16) { iter ->
                val rtt = session.verifyHandshakeRttMs().getOrElse { err ->
                    throw AssertionError("verifyHandshakeRttMs failed on iteration $iter: ${err.message}", err)
                }
                assertTrue(rtt >= 1L)
                val (_, streamMs) = session.measureCandidateForScanner(cand, 3_000)
                assertTrue(streamMs >= 1L)
            }
        } finally {
            session.stop()
            mockServer.close()
        }
    }

    @Test
    fun `LN-10 sustained multi-packet scanner probe exchanges over 10 post-handshake frames and rejects 6-packet freeze servers`() {
        // Part A: Clean server observes >= 5 WS Binary frames + >= 5 WS Ping frames (>10 post-upgrade frames)
        val binaryFrames = AtomicInteger(0)
        val pingFrames = AtomicInteger(0)
        val cleanServer = StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            onBinaryFrame = { _, _ -> binaryFrames.incrementAndGet() },
            onPingFrame = { _ -> pingFrames.incrementAndGet() }
        )
        cleanServer.start()
        try {
            val cfg = VlessWsConfig.parse(
                "vless://$testUuid@127.0.0.1:${cleanServer.port}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#CleanSustained"
            ).getOrThrow()
            val hit = VlessCleanIpScanner.verifySingleEndpoint(
                config = cfg,
                endpoint = "127.0.0.1:${cleanServer.port}",
                timeoutMs = 3_000
            ).getOrThrow()
    assertTrue(hit.vlessRttMs >= 1L)
    // Frames are still in flight when verifySingleEndpoint returns; under CI
    // load the mock server's reads can lag behind. LN-10 still demands the
    // same >=5 binary + >=5 ping post-upgrade frames — wait up to 1s for the
    // already-sent frames to be observed before asserting (delivery latency,
    // not a weakened protocol requirement).
    val frameDeadline = System.currentTimeMillis() + 1_000L
    while ((binaryFrames.get() < 5 || pingFrames.get() < 5) &&
        System.currentTimeMillis() < frameDeadline
    ) {
        Thread.sleep(20L)
    }
    assertTrue("Expected >= 5 binary frames, got ${binaryFrames.get()}", binaryFrames.get() >= 5)
    assertTrue("Expected >= 5 ping frames, got ${pingFrames.get()}", pingFrames.get() >= 5)
        } finally {
            cleanServer.close()
        }

        // Part B: Simulated Iran GFW 6-Packet Post-Handshake Freeze Server:
        // Completes TCP + HTTP 101 WebSocket Upgrade + accepts post-upgrade frames #1..#5 cleanly,
        // then silently blackholes/freezes all traffic starting at packet #6!
        // A legacy 1-burst scanner would falsely mark this IP clean; LN-10 MUST reject it!
        val freezeServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val freezeAccepts = AtomicInteger(0)
        val freezeWorker = thread(isDaemon = true) {
            while (!freezeServer.isClosed) {
                val sock = try {
                    freezeServer.accept()
                } catch (_: Throwable) {
                    break
                }
                freezeAccepts.incrementAndGet()
                thread(isDaemon = true) {
                    sock.use { client ->
                        runCatching {
                            client.soTimeout = 2_000
                            client.tcpNoDelay = true
                            val ins = client.getInputStream()
                            val out = client.getOutputStream()
                            val up = readRawHttpUpgrade(ins) ?: return@runCatching
                            val accept = Base64.getEncoder().encodeToString(
                                MessageDigest.getInstance("SHA-1")
                                    .digest((up.wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
                            )
                            out.write(
                                (
                                    "HTTP/1.1 101 Switching Protocols\r\n" +
                                        "Upgrade: websocket\r\n" +
                                        "Connection: Upgrade\r\n" +
                                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                                    ).toByteArray(Charsets.US_ASCII)
                            )
                            out.flush()

                            // Allow only the first 4 post-upgrade WS frames (packets #2..#5 after Upgrade),
                            // then freeze silently (simulating stateful 6-packet GFW connection freeze)!
                            repeat(4) {
                                val b0 = ins.read()
                                if (b0 < 0) return@runCatching
                                val b1 = ins.read()
                                if (b1 < 0) return@runCatching
                                val masked = (b1 and 0x80) != 0
                                var len = (b1 and 0x7f)
                                if (len == 126) {
                                    len = ((ins.read() and 0xff) shl 8) or (ins.read() and 0xff)
                                }
                                val skip = (if (masked) 4 else 0) + len
                                val buf = ByteArray(skip)
                                readExact(ins, buf, 0, skip)
                            }
                            // Connection frozen: hold socket silent past scanner timeout!
                            Thread.sleep(1_200L)
                        }
                    }
                }
            }
        }

        try {
            val frozenCfg = VlessWsConfig.parse(
                "vless://$testUuid@127.0.0.1:${freezeServer.localPort}?encryption=none&security=none&type=ws&host=127.0.0.1&path=%2Fws#Frozen6Pkt"
            ).getOrThrow()
            val frozenRes = VlessCleanIpScanner.verifySingleEndpoint(
                config = frozenCfg,
                endpoint = "127.0.0.1:${freezeServer.localPort}",
                timeoutMs = 700
            )
            assertTrue("6-packet frozen server MUST be rejected by LN-10 scanner!", frozenRes.isFailure)
            assertTrue(freezeAccepts.get() >= 1)
        } finally {
            runCatching { freezeServer.close() }
            freezeWorker.join(1_500L)
        }
    }

    // ── Helpers & Streaming RFC 6455 VLESS v0 Mock Server ──────────────────────

    private fun performSocksEcho(socksPort: Int, targetHost: String, payload: ByteArray): ByteArray {
        Socket("127.0.0.1", socksPort).use { client ->
            client.soTimeout = 4_000
            client.tcpNoDelay = true
            val cin = client.getInputStream()
            val cout = client.getOutputStream()

            cout.write(byteArrayOf(0x05, 0x01, 0x00))
            cout.flush()
            val greet = ByteArray(2)
            readExact(cin, greet, 0, 2)
            assertArrayEquals(byteArrayOf(0x05, 0x00), greet)

            val hostBytes = targetHost.toByteArray(Charsets.US_ASCII)
            val req = ByteBuffer.allocate(7 + hostBytes.size)
                .put(0x05.toByte()).put(0x01.toByte()).put(0x00.toByte()).put(0x03.toByte())
                .put(hostBytes.size.toByte())
                .put(hostBytes)
                .putShort(443.toShort())
                .array()
            cout.write(req)
            cout.flush()
            val rep = ByteArray(10)
            readExact(cin, rep, 0, 10)
            assertEquals(0x00.toByte(), rep[1])

            cout.write(payload)
            cout.flush()
            val out = ByteArray(payload.size)
            readExact(cin, out, 0, out.size)
            return out
        }
    }

    private data class ParsedHttpUpgrade(
        val requestTarget: String,
        val wsKey: String,
        val headers: Map<String, String>,
        val rawByteCount: Int
    )

    private fun readRawHttpUpgrade(ins: InputStream): ParsedHttpUpgrade? {
        val raw = ByteArrayOutputStream()
        var state = 0
        while (raw.size() < 16_384) {
            val b = ins.read()
            if (b < 0) return null
            raw.write(b)
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> 4
                b == '\r'.code -> 1
                else -> 0
            }
            if (state == 4) break
        }
        if (state != 4) return null
        val text = raw.toByteArray().toString(Charsets.ISO_8859_1)
        val lines = text.split("\r\n")
        val hdrs = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val idx = line.indexOf(':')
            if (idx > 0) {
                hdrs[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
        }
        val requestTarget = lines.firstOrNull()?.split(' ')?.getOrNull(1) ?: return null
        val key = hdrs["sec-websocket-key"] ?: return null
        return ParsedHttpUpgrade(requestTarget, key, hdrs, raw.size())
    }

    private fun acceptWebSocketHandshake(out: OutputStream, wsKey: String) {
        val accept = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-1")
                .digest((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
        )
        val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Accept: $accept\r\n\r\n"
        out.write(resp.toByteArray(Charsets.US_ASCII))
        out.flush()
    }

    private class StreamingMockVlessWsServer(
        expectedUuid: String,
        private val upgradeDelayMs: Long = 0L,
        private val idlePostUpgradeTimeoutMs: Int = 10_000,
        private val dropBeforeVlessHeaderCount: Int = 0,
        private val onTcpFirstBinaryFrame: ((ByteArray, Int) -> Unit)? = null,
        private val onBinaryFrame: ((Boolean, Int) -> Unit)? = null,
        private val onPingFrame: ((Int) -> Unit)? = null,
        private val onEarlyData: ((ByteArray, String) -> Unit)? = null
    ) : AutoCloseable {
        private val expectedUuidBytes =
            VlessWsConfig.parse("vless://$expectedUuid@127.0.0.1:443?security=none&type=ws")
                .getOrThrow()
                .uuidBytes
        private val serverSocket = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
        private val running = AtomicBoolean(false)
        private val activeClients = CopyOnWriteArrayList<Socket>()
        val acceptedCount = AtomicInteger(0)
        val droppedPreHeaderCount = AtomicInteger(0)

        val port: Int get() = serverSocket.localPort

        fun start() {
            if (!running.compareAndSet(false, true)) return
            thread(isDaemon = true, name = "gp01-vless-mock-$port") {
                while (running.get() && !serverSocket.isClosed) {
                    val sock = runCatching { serverSocket.accept() }.getOrNull() ?: break
                    acceptedCount.incrementAndGet()
                    activeClients.add(sock)
                    thread(isDaemon = true) {
                        try {
                            handleClient(sock)
                        } catch (_: Throwable) {
                        } finally {
                            activeClients.remove(sock)
                            runCatching { sock.close() }
                        }
                    }
                }
            }
        }

        private fun handleClient(sock: Socket) {
            // Allow pre-upgrade sockets (`PRE_TLS_WARM`) to stay open up to 15s waiting for HTTP Upgrade
            sock.soTimeout = 15_000
            sock.tcpNoDelay = true
            val ins = sock.getInputStream()
            val out = sock.getOutputStream()

            val upgrade = readUpgrade(ins) ?: return
            if (upgradeDelayMs > 0L) {
                Thread.sleep(upgradeDelayMs)
            }
            val accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1")
                    .digest((upgrade.wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
            )
            out.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                    ).toByteArray(Charsets.US_ASCII)
            )
            out.flush()

            // Post-upgrade idle timeout (models Xray-core 4s handshake timeout when configured short)
            sock.soTimeout = idlePostUpgradeTimeoutMs

            val earlyPayload = upgrade.headers["sec-websocket-protocol"]?.let { encoded ->
                runCatching { Base64.getUrlDecoder().decode(encoded) }.getOrNull()
            }
            if (earlyPayload != null) onEarlyData?.invoke(earlyPayload, upgrade.requestTarget)

            // VLESS WS early-data is the first stream payload already carried in the HTTP upgrade;
            // only wait for a binary frame when the client did not send the configured header.
            val firstPayload = earlyPayload ?: readNextClientBinaryFrame(ins, out) ?: run {
                // Send WS Close (0x88, 0x00) before closing TCP on idle timeout
                runCatching {
                    out.write(byteArrayOf(0x88.toByte(), 0x00))
                    out.flush()
                }
                return
            }

            // Once VLESS stream starts, restore generous stream timeout
            sock.soTimeout = 10_000
            if (dropBeforeVlessHeaderCount > 0) {
                while (true) {
                    val cur = droppedPreHeaderCount.get()
                    if (cur >= dropBeforeVlessHeaderCount) break
                    if (droppedPreHeaderCount.compareAndSet(cur, cur + 1)) {
                        runCatching { sock.close() }
                        return
                    }
                }
            }

            // Parse VLESS v0 header strictly inside Frame #1 (just like Cloudflare Workers!)
            if (firstPayload.size < 22) return
            if (firstPayload[0].toInt() != 0x00) return
            val uuidSlice = firstPayload.copyOfRange(1, 17)
            if (!uuidSlice.contentEquals(expectedUuidBytes)) return
            val addonsLen = firstPayload[17].toInt() and 0xFF
            var idx = 18 + addonsLen
            val cmd = firstPayload[idx].toInt() and 0xFF
            idx += 1
            val targetPort = ((firstPayload[idx].toInt() and 0xFF) shl 8) or (firstPayload[idx + 1].toInt() and 0xFF)
            idx += 2
            val atyp = firstPayload[idx].toInt() and 0xFF
            idx += 1
            val targetHost = when (atyp) {
                1 -> {
                    val h = "${firstPayload[idx].toInt() and 0xFF}.${firstPayload[idx + 1].toInt() and 0xFF}.${firstPayload[idx + 2].toInt() and 0xFF}.${firstPayload[idx + 3].toInt() and 0xFF}"
                    idx += 4
                    h
                }
                2 -> {
                    val dLen = firstPayload[idx].toInt() and 0xFF
                    idx += 1
                    val h = String(firstPayload, idx, dLen, Charsets.US_ASCII)
                    idx += dLen
                    h
                }
                3 -> {
                    idx += 16
                    "::1"
                }
                else -> return
            }
            val vlessHeaderLen = idx
            val isUdp = cmd == VlessWire.CMD_UDP
            onBinaryFrame?.invoke(isUdp, firstPayload.size)

            if (isUdp) {
                // Cloudflare Worker processVlessUdpHeader invariant: [2B len + datagram] inside single frame
                if (firstPayload.size < vlessHeaderLen + 2) return
                val dgLen = ((firstPayload[vlessHeaderLen].toInt() and 0xFF) shl 8) or
                    (firstPayload[vlessHeaderLen + 1].toInt() and 0xFF)
                if (firstPayload.size < vlessHeaderLen + 2 + dgLen) return
                val dgPayload = firstPayload.copyOfRange(vlessHeaderLen + 2, vlessHeaderLen + 2 + dgLen)

                // Echo VLESS response header [0x00, 0x00] + [2B len] + dgPayload
                val resp = ByteBuffer.allocate(4 + dgPayload.size)
                    .put(0x00.toByte()).put(0x00.toByte())
                    .putShort(dgPayload.size.toShort())
                    .put(dgPayload)
                    .array()
                writeServerWsBinaryFrame(out, resp)
                return
            }

            onTcpFirstBinaryFrame?.invoke(firstPayload, vlessHeaderLen)
            val initialAppBytes = firstPayload.copyOfRange(vlessHeaderLen, firstPayload.size)

            // Handle connectivitycheck.gstatic.com / cp.cloudflare.com probe from verifyHandshakeRttMs():
            // Must consume all sliced initial-burst WS frames up to "\r\n\r\n" before closing so Linux
            // TCP never sends RST due to unread frames remaining in sk_receive_queue (BUG-2026-019).
            if (targetHost == "connectivitycheck.gstatic.com" || targetHost == "cp.cloudflare.com" || targetPort == 80) {
                val reqAccum = ByteArrayOutputStream()
                reqAccum.write(initialAppBytes)
                while (!reqAccum.toByteArray().toString(Charsets.ISO_8859_1).contains("\r\n\r\n")) {
                    val more = readNextClientBinaryFrame(ins, out) ?: break
                    onBinaryFrame?.invoke(false, more.size)
                    reqAccum.write(more)
                }
                val http204 = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII)
                val full = ByteArray(2 + http204.size)
                full[0] = 0x00
                full[1] = 0x00
                System.arraycopy(http204, 0, full, 2, http204.size)
                writeServerWsBinaryFrame(out, full)
                sock.soTimeout = 500
                while (readNextClientBinaryFrame(ins, out) != null) {
                    // Drain until client closes cleanly after reading 204
                }
                return
            }

            // Echo mode for TCP streams: send [0x00, 0x00] VLESS response header + initial slice, then echo all subsequent binary frames!
            val firstResp = ByteArray(2 + initialAppBytes.size)
            firstResp[0] = 0x00
            firstResp[1] = 0x00
            System.arraycopy(initialAppBytes, 0, firstResp, 2, initialAppBytes.size)
            writeServerWsBinaryFrame(out, firstResp)

            while (running.get() && !sock.isClosed) {
                val nextChunk = readNextClientBinaryFrame(ins, out) ?: break
                onBinaryFrame?.invoke(false, nextChunk.size)
                writeServerWsBinaryFrame(out, nextChunk)
            }
        }

        private fun readUpgrade(ins: InputStream): ParsedHttpUpgrade? {
            val raw = ByteArrayOutputStream()
            var state = 0
            while (raw.size() < 16_384) {
                val b = runCatching { ins.read() }.getOrElse { -1 }
                if (b < 0) return null
                raw.write(b)
                state = when {
                    state == 0 && b == '\r'.code -> 1
                    state == 1 && b == '\n'.code -> 2
                    state == 2 && b == '\r'.code -> 3
                    state == 3 && b == '\n'.code -> 4
                    b == '\r'.code -> 1
                    else -> 0
                }
                if (state == 4) break
            }
            if (state != 4) return null
            val lines = raw.toByteArray().toString(Charsets.ISO_8859_1).split("\r\n")
            val requestTarget = lines.firstOrNull()?.split(' ')?.getOrNull(1) ?: return null
            val headers = LinkedHashMap<String, String>()
            for (line in lines.drop(1)) {
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
            }
            val key = headers["sec-websocket-key"] ?: return null
            return ParsedHttpUpgrade(requestTarget, key, headers, raw.size())
        }

        private fun readNextClientBinaryFrame(ins: InputStream, out: OutputStream): ByteArray? {
            val fragBuf = ByteArrayOutputStream()
            while (true) {
                val b0 = try {
                    ins.read()
                } catch (_: Throwable) {
                    return null
                }
                if (b0 < 0) return null
                val b1 = ins.read()
                if (b1 < 0) return null

                val fin = (b0 and 0x80) != 0
                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                var len = (b1 and 0x7F).toLong()
                if (len == 126L) {
                    val ext = ByteArray(2)
                    readExact(ins, ext, 0, 2)
                    len = (((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)).toLong()
                } else if (len == 127L) {
                    val ext = ByteArray(8)
                    readExact(ins, ext, 0, 8)
                    len = ByteBuffer.wrap(ext).long
                }

                val maskKey = if (masked) {
                    ByteArray(4).also { readExact(ins, it, 0, 4) }
                } else {
                    null
                }
                val payload = ByteArray(len.toInt())
                if (payload.isNotEmpty()) {
                    readExact(ins, payload, 0, payload.size)
                }
                if (maskKey != null) {
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                    }
                }

                when (opcode) {
                    0x08 -> return null // Close
                    0x09 -> { // Ping -> reply Pong (0x8A) and DO NOT leak into VLESS stream!
                        onPingFrame?.invoke(payload.size)
                        synchronized(out) {
                            out.write(0x8A)
                            out.write(payload.size and 0x7F)
                            if (payload.isNotEmpty()) out.write(payload)
                            out.flush()
                        }
                    }
                    0x0A -> Unit // Pong
                    0x01, 0x02, 0x00 -> {
                        fragBuf.write(payload)
                        if (fin) return fragBuf.toByteArray()
                    }
                }
            }
        }

        private fun writeServerWsBinaryFrame(out: OutputStream, payload: ByteArray) {
            synchronized(out) {
                out.write(0x82)
                when {
                    payload.size <= 125 -> out.write(payload.size)
                    payload.size <= 65_535 -> {
                        out.write(126)
                        out.write((payload.size ushr 8) and 0xFF)
                        out.write(payload.size and 0xFF)
                    }
                    else -> {
                        out.write(127)
                        val ext = ByteBuffer.allocate(8).putLong(payload.size.toLong()).array()
                        out.write(ext)
                    }
                }
                out.write(payload)
                out.flush()
            }
        }

        override fun close() {
            running.set(false)
            runCatching { serverSocket.close() }
            activeClients.forEach { runCatching { it.close() } }
            activeClients.clear()
        }
    }

    @Test
    fun `Log10 backupCleanEndpoints precede dirty serverAddress and Cloudflare Worker detector classifies hosts`() {
        val uri = "vless://$testUuid@blocked.workers.dev:443?encryption=none&security=tls&sni=blocked.workers.dev&type=ws&path=%2F%3Fed%3D2560#Worker"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        assertEquals(2560, cfg.maxEarlyData)

        val session = VlessWsEngineSession(
            config = cfg,
            cleanEndpointOverride = "104.18.0.10:2053",
            backupCleanEndpoints = listOf("172.67.1.20:8443", "162.159.135.42:443"),
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = true
        )
        try {
            val cands = session.buildDialCandidates()
            assertEquals("clean-override", cands[0].label)
            assertEquals("104.18.0.10" to 2053, cands[0].dialHost to cands[0].dialPort)
            assertEquals("clean-backup-1", cands[1].label)
            assertEquals("172.67.1.20" to 8443, cands[1].dialHost to cands[1].dialPort)
            assertEquals("clean-backup-2", cands[2].label)
            assertEquals("162.159.135.42" to 443, cands[2].dialHost to cands[2].dialPort)
            val primaryIdx = cands.indexOfFirst { it.label == "primary" }
            assertTrue("Dirty serverAddress must sit behind verified clean-backup-* endpoints", primaryIdx >= 3)

            session.updateCleanEndpointOverride("104.18.9.99:443", listOf("104.18.8.88:2053"))
            val updated = session.buildDialCandidates()
            assertEquals("104.18.9.99" to 443, updated[0].dialHost to updated[0].dialPort)
            assertEquals("104.18.8.88" to 2053, updated[1].dialHost to updated[1].dialPort)
        } finally {
            session.stop()
        }

        assertTrue(com.arena.vpn.service.ShroudlyChainPlanner.isCloudflareHairpinProneVless(cfg, "80.211.207.26"))
        val customDomainCfg = VlessWsConfig.parse(
            "vless://$testUuid@edge.mycustomdomain.org:443?security=tls&sni=edge.mycustomdomain.org&type=ws#Custom"
        ).getOrThrow()
        assertTrue(com.arena.vpn.service.ShroudlyChainPlanner.isCloudflareHairpinProneVless(customDomainCfg, "188.114.98.224"))
        assertTrue(com.arena.vpn.service.ShroudlyChainPlanner.isCloudflareHairpinProneVless(customDomainCfg, "2606:4700::6810:85e5"))
        assertFalse(com.arena.vpn.service.ShroudlyChainPlanner.isCloudflareHairpinProneVless(customDomainCfg, "80.211.207.26"))
    }

    @Test
    fun `Log11 buildDialCandidates drops hostname clean-backup and injects 443 Anycast ahead of 8443`() {
        val uri = "vless://$testUuid@edge8443.workers.dev:8443?encryption=none&security=tls&sni=edge8443.workers.dev&type=ws#Mci8443"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            cleanEndpointOverride = "104.18.20.44:443",
            backupCleanEndpoints = listOf(
                "edge8443.workers.dev:8443",
                "80.211.207.26:443",
                "another-host.example.com:443"
            ),
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = true
        )
        try {
            val cands = session.buildDialCandidates()
            assertEquals("clean-override", cands[0].label)
            assertEquals("104.18.20.44" to 443, cands[0].dialHost to cands[0].dialPort)
            val backupLabels = cands.filter { it.label.startsWith("clean-backup-") }
            assertEquals("Only IP literals may populate clean-backup-*", 1, backupLabels.size)
            assertEquals("80.211.207.26" to 443, backupLabels[0].dialHost to backupLabels[0].dialPort)

            val firstAuto443 = cands.indexOfFirst { it.label == "auto-clean-cdn-443" && it.dialPort == 443 }
            val firstAuto8443 = cands.indexOfFirst { it.label == "auto-clean-cdn" && it.dialPort == 8443 }
            assertTrue("Standard TLS :443 Anycast must precede blocked :8443 Anycast", firstAuto443 in 0 until firstAuto8443)
        } finally {
            session.stop()
        }
    }

    @Test
    fun `Log11 buildCandidatePlan reserves ProxyIP slots with IPv6 and prioritizes 443 on 8443 TLS`() {
        val cfg8443 = VlessWsConfig.parse(
            "vless://$testUuid@edge8443.workers.dev:8443?encryption=none&security=tls&sni=edge8443.workers.dev&type=ws#Mci8443"
        ).getOrThrow()
        val feed = listOf(
            VlessFeedPoolEntry(ip = "80.211.207.26", port = 443, country = "DE", colo = "FRA", tlsMs = 95.0),
            VlessFeedPoolEntry(ip = "91.107.140.12", port = 2053, country = "NL", colo = "AMS", tlsMs = 105.0),
            VlessFeedPoolEntry(ip = "195.201.10.50", port = 8443, country = "FI", colo = "HEL", tlsMs = 120.0)
        )
        val plan = VlessCleanIpScanner.buildCandidatePlan(
            config = cfg8443,
            deepMode = false,
            multiPort = true,
            feedEntries = feed,
            includeIpv6 = true
        )
        assertEquals(28, plan.size)
        val proxyCandidates = plan.filter { it.providerTag.startsWith("ProxyIP") }
        assertTrue(
            "Dual-Stack IPv6 slots must not crowd out ProxyIP relays in Wave-1 (found ${proxyCandidates.size})",
            proxyCandidates.size >= 3
        )
        val cf443Count = plan.count { it.providerTag == "Cloudflare" && it.port == 443 }
        assertTrue(
            "Non-443 TLS configs must probe :443 Anycast candidates in Wave-1 (found $cf443Count)",
            cf443Count >= 6
        )
    }

    @Test
    fun `Log11 warm pool pre-header reset transparently replays VLESS stream onto fresh cold WebSocket`() {
        StreamingMockVlessWsServer(
            expectedUuid = testUuid,
            dropBeforeVlessHeaderCount = 1
        ).use { mock ->
            mock.start()
            val cfg = VlessWsConfig.parse(
                "vless://$testUuid@127.0.0.1:${mock.port}?encryption=none&security=none&type=ws&path=%2Fws#WarmReplay"
            ).getOrThrow()
            val session = VlessWsEngineSession(
                config = cfg,
                warmPoolEnabled = true,
                wsObfsPaddingEnabled = true,
                staggeredRaceEnabled = false,
                shortHandshakeDetectMs = 6_500L
            )
            try {
                val socksPort = session.start(listenHost = "127.0.0.1", preferredPort = 0).getOrThrow()
                session.primeWarmPool()
                val deadline = System.currentTimeMillis() + 2_000L
                while (session.currentWarmPoolCount() < 1 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(20L)
                }
                assertTrue("Warm pool should pre-open at least 1 WebSocket", session.currentWarmPoolCount() >= 1)

                val payload = "PING-OVER-WARM-RESET-MCI".toByteArray(Charsets.US_ASCII)
                val echoed = performSocksEcho(socksPort, "echo.internal", payload)
                assertArrayEquals(payload, echoed)
                assertTrue("Warm socket must be popped first", session.warmPoolHits.get() >= 1L)
                assertEquals(1, mock.droppedPreHeaderCount.get())
                assertTrue("Early pre-header drop must be recorded for warm-pool adaptation", session.warmPoolEarlyEvictions.get() >= 1L)
                assertTrue("Stream must replay onto a fresh cold WebSocket", mock.acceptedCount.get() >= 2)
            } finally {
                session.stop()
            }
        }
    }

    @Test
    fun `Log11 ClientHelloOobSocket coalesces fragmented TLS writes slices at 75 and emits OOB without Shroudly pre-start`() {
        val bodyLen = 220
        val fakeClientHello = ByteArray(5 + bodyLen) { idx ->
            when (idx) {
                0 -> 0x16.toByte()
                1 -> 0x03.toByte()
                2 -> 0x01.toByte()
                3 -> ((bodyLen ushr 8) and 0xFF).toByte()
                4 -> (bodyLen and 0xFF).toByte()
                else -> ((idx * 31 + 7) and 0xFF).coerceAtLeast(1).toByte()
            }
        }

        // 1. Standard server (`SO_OOBINLINE = false`) strips urgent byte and reconstructs 100% intact ClientHello
        ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { srv ->
            val recvHolder = AtomicInteger(0)
            var receivedBytes = ByteArray(0)
            val reader = thread(isDaemon = true) {
                srv.accept().use { peer ->
                    peer.soTimeout = 3_000
                    peer.oobInline = false
                    val buf = ByteArray(fakeClientHello.size)
                    readExact(peer.getInputStream(), buf, 0, buf.size)
                    receivedBytes = buf
                    recvHolder.set(buf.size)
                }
            }
            Socket("127.0.0.1", srv.localPort).use { raw ->
                raw.tcpNoDelay = true
                val oobSock = ClientHelloOobSocket(raw, sliceOffset = 75, interSegmentDelayMs = 15L)
                // Simulate split 5-byte TLS record header write + body write
                oobSock.getOutputStream().write(fakeClientHello, 0, 5)
                oobSock.getOutputStream().write(fakeClientHello, 5, fakeClientHello.size - 5)
                oobSock.getOutputStream().flush()
            }
            reader.join(3_000)
            assertEquals(fakeClientHello.size, recvHolder.get())
            assertArrayEquals(fakeClientHello, receivedBytes)
        }

        // 2. Inline-OOB probe (`SO_OOBINLINE = true`) proves urgent 0x00 byte was actually emitted at offset 75!
        ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { srv ->
            var inlineReceived = ByteArray(0)
            val reader = thread(isDaemon = true) {
                srv.accept().use { peer ->
                    peer.soTimeout = 3_000
                    peer.oobInline = true
                    val buf = ByteArray(fakeClientHello.size + 1)
                    readExact(peer.getInputStream(), buf, 0, buf.size)
                    inlineReceived = buf
                }
            }
            Socket("127.0.0.1", srv.localPort).use { raw ->
                raw.tcpNoDelay = true
                val oobSock = ClientHelloOobSocket(raw, sliceOffset = 75, interSegmentDelayMs = 15L)
                oobSock.getOutputStream().write(fakeClientHello, 0, fakeClientHello.size)
                oobSock.getOutputStream().flush()
            }
            reader.join(3_000)
            assertEquals(fakeClientHello.size + 1, inlineReceived.size)
            assertEquals("Urgent OOB 0x00 byte must appear right after 75-byte first slice", 0x00.toByte(), inlineReceived[75])
            assertArrayEquals(fakeClientHello.copyOfRange(0, 75), inlineReceived.copyOfRange(0, 75))
            assertArrayEquals(fakeClientHello.copyOfRange(75, fakeClientHello.size), inlineReceived.copyOfRange(76, inlineReceived.size))
        }
    }

    @Test
    fun `ln05 20480-byte stream window slices initial 20KB and switches to zero-overhead bulk frames`() {
        ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { server ->
            val frameSizes = CopyOnWriteArrayList<Int>()
            val decodedStream = ByteArrayOutputStream()
            val readerThread = thread(isDaemon = true) {
                server.accept().use { peer ->
                    peer.soTimeout = 4_000
                    val pIn = peer.getInputStream()
                    val pOut = peer.getOutputStream()
                    var secKey = ""
                    while (true) {
                        val line = readHttpLine(pIn) ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("sec-websocket-key:")) {
                            secKey = line.substringAfter(':').trim()
                        }
                    }
                    val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                    val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                    pOut.write(resp.toByteArray(Charsets.ISO_8859_1))
                    pOut.flush()

                    while (true) {
                        val b0 = pIn.read()
                        if (b0 < 0) break
                        val b1 = pIn.read()
                        if (b1 < 0) break
                        val opcode = b0 and 0x0f
                        val masked = (b1 and 0x80) != 0
                        var len = b1 and 0x7f
                        if (len == 126) {
                            len = ((pIn.read() and 0xff) shl 8) or (pIn.read() and 0xff)
                        } else if (len == 127) {
                            var l = 0L
                            repeat(8) { l = (l shl 8) or (pIn.read().toLong() and 0xffL) }
                            len = l.toInt()
                        }
                        val mask = ByteArray(4)
                        if (masked) readExact(pIn, mask, 0, 4)
                        val payload = ByteArray(len)
                        if (len > 0) readExact(pIn, payload, 0, len)
                        if (masked) {
                            for (i in payload.indices) {
                                payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
                            }
                        }
                        if (opcode == 0x02) {
                            frameSizes.add(len)
                            decodedStream.write(payload)
                        } else if (opcode == 0x08) {
                            break
                        }
                    }
                }
            }

            val rnd = Random(2026)
            val vlessHdr = rnd.nextBytes(26)
            val firstApp = rnd.nextBytes(1_000)
            val chunkA = rnd.nextBytes(12_000)
            val chunkB = rnd.nextBytes(10_000) // Crosses the 20,480-byte boundary!
            val bulkAfterWindow = rnd.nextBytes(8_192)
            val expectedAll = vlessHdr + firstApp + chunkA + chunkB + bulkAfterWindow

            Socket("127.0.0.1", server.localPort).use { sock ->
                sock.tcpNoDelay = true
                sock.soTimeout = 4_000
                val ws = VlessWebSocketConnection.performClientUpgrade(
                    rawInput = sock.getInputStream(),
                    rawOutput = sock.getOutputStream(),
                    hostHeader = "edge.example.com",
                    requestPath = "/ws",
                    obfsParams = VlessWebSocketConnection.ObfsParams(
                        enabled = true,
                        initialWindowBytes = 20_480,
                        minSliceBytes = 64,
                        maxSliceBytes = 512,
                        microJitterMaxMs = 2,
                        maxJitteredFrames = 8
                    ),
                    onCloseUnderlying = { runCatching { sock.close() } }
                )

                ws.sendInitialVlessTcpBurst(vlessHdr + firstApp, vlessHdr.size, allowMicroJitter = true)
                assertEquals(20_480 - (vlessHdr.size + firstApp.size), ws.obfsWindowBytesRemainingForTest())

                ws.sendBinaryFrame(chunkA)
                ws.sendBinaryFrame(chunkB)
                assertEquals("Obfs window must reach 0 after crossing 20,480 stream bytes", 0, ws.obfsWindowBytesRemainingForTest())
                assertTrue(
                    "Micro-jitter must be strictly capped to <= 8 frames across 20KB window, got ${ws.jitteredFramesSentCount.get()}",
                    ws.jitteredFramesSentCount.get() in 1..8
                )

                val framesBeforeBulk = ws.binaryFramesSentCount.get()
                ws.sendBinaryFrame(bulkAfterWindow)
                assertEquals(
                    "Write after 20,480-byte window must emit exactly 1 unsliced WS frame",
                    framesBeforeBulk + 1,
                    ws.binaryFramesSentCount.get()
                )
                ws.close()
            }

            readerThread.join(3_000)
            assertArrayEquals(expectedAll, decodedStream.toByteArray())
            assertTrue("Expected >= 40 variable-sized frames across 20KB window, got ${frameSizes.size}", frameSizes.size >= 40)
            assertEquals("Trailing bulk write must arrive as a single 8,192-byte frame", 8_192, frameSizes.last())
        }
    }

    @Test
    fun `ln05 loopback TLS ClientHello capture yields genuine host TLS 1_3 record`() {
        val hex = ShroudlyEngineSession.captureLoopbackClientHelloHex("www.wikipedia.org")
        assertTrue("Loopback ClientHello capture must return non-empty hex", !hex.isNullOrBlank())
        val nonNullHex = hex!!
        assertEquals("Hex string must have even length", 0, nonNullHex.length % 2)
        assertTrue("TLS record must start with 0x16 0x03", nonNullHex.startsWith("1603"))
        val recLen = nonNullHex.substring(6, 10).toInt(16)
        assertEquals("5-byte TLS record header + recLen must match captured byte count", (5 + recLen) * 2, nonNullHex.length)
        assertEquals("Handshake message type at byte[5] must be ClientHello (0x01)", "01", nonNullHex.substring(10, 12))
    }

    @Test
    fun `ln05 disabled obfs emits unsliced frames and tiny initial payload stays single-frame`() {
        fun runSingleWsCapture(block: (VlessWebSocketConnection, ByteArray) -> Unit): List<Int> {
            val frameSizes = Collections.synchronizedList(mutableListOf<Int>())
            val vlessHdr = ByteArray(26) { (0x10 + it).toByte() }
            ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { server ->
                val readerThread = kotlin.concurrent.thread(name = "ln05-edge-ws") {
                    server.accept().use { peer ->
                        peer.soTimeout = 4_000
                        val pIn = peer.getInputStream()
                        val pOut = peer.getOutputStream()
                        var secKey = ""
                        while (true) {
                            val line = readHttpLine(pIn) ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("sec-websocket-key:")) {
                                secKey = line.substringAfter(':').trim()
                            }
                        }
                        val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                        val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n"
                        pOut.write(resp.toByteArray(Charsets.ISO_8859_1))
                        pOut.flush()
                        while (true) {
                            val b0 = pIn.read()
                            if (b0 < 0) break
                            val b1 = pIn.read()
                            if (b1 < 0) break
                            val opcode = b0 and 0x0f
                            val masked = (b1 and 0x80) != 0
                            var len = b1 and 0x7f
                            if (len == 126) {
                                len = ((pIn.read() and 0xff) shl 8) or (pIn.read() and 0xff)
                            } else if (len == 127) {
                                var l = 0L
                                repeat(8) { l = (l shl 8) or (pIn.read().toLong() and 0xffL) }
                                len = l.toInt()
                            }
                            val mask = ByteArray(4)
                            if (masked) readExact(pIn, mask, 0, 4)
                            val payload = ByteArray(len)
                            if (len > 0) readExact(pIn, payload, 0, len)
                            if (opcode == 0x02) frameSizes.add(len)
                            else if (opcode == 0x08) break
                        }
                    }
                }
                Socket("127.0.0.1", server.localPort).use { sock ->
                    sock.tcpNoDelay = true
                    sock.soTimeout = 4_000
                    val ws = VlessWebSocketConnection.performClientUpgrade(
                        rawInput = sock.getInputStream(),
                        rawOutput = sock.getOutputStream(),
                        hostHeader = "edge.example.com",
                        requestPath = "/ws",
                        obfsParams = VlessWebSocketConnection.ObfsParams(enabled = false),
                        onCloseUnderlying = { runCatching { sock.close() } }
                    )
                    block(ws, vlessHdr)
                    ws.close()
                }
                readerThread.join(3_000)
            }
            return frameSizes.toList()
        }

        val unslicedSizes = runSingleWsCapture { ws, vlessHdr ->
            assertEquals(0, ws.obfsWindowBytesRemainingForTest())
            ws.sendInitialVlessTcpBurst(
                vlessHdr + ByteArray(4_096) { (it and 0xff).toByte() },
                vlessHdr.size,
                allowMicroJitter = true
            )
            ws.sendBinaryFrame(ByteArray(8_192) { ((it * 3) and 0xff).toByte() })
            assertEquals("Disabled obfs must emit 2 unsliced WS frames", 2, ws.binaryFramesSentCount.get())
            assertEquals("Disabled obfs must never sleep micro-jitter", 0, ws.jitteredFramesSentCount.get())
        }
        assertEquals(listOf(26 + 4_096, 8_192), unslicedSizes)
    }

    private fun readHttpLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString()
            if (c == '\n'.code) {
                if (sb.endsWith("\r")) sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(c.toChar())
        }
    }
    // ── Log-13 (build r78): IPv6 must be reachable without a manual FORCE_ON pin ──────────

    @Test
    fun `Log13 cellular DUAL_PREFER_V4 interleaves IPv6 edges behind IPv4 instead of appending them`() {
        // The field log: MCI dual-stack, `vlessPreferIpv6=false` (IPv4 is faster). v6 candidates
        // *were* built, but appended after every v4 edge — where the ordered dial/failover walk
        // effectively never reached them, which is why users pinned FORCE_ON by hand.
        val uri = "vless://$testUuid@edge8443.workers.dev:8443?encryption=none&security=tls&sni=edge8443.workers.dev&type=ws#MciV6"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            preferIpv6 = false,
            allowIpv6Fallback = true,
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = true,
            staggeredRaceEnabled = true
        )
        try {
            val cands = session.buildDialCandidates()
            val v6 = cands.filter { it.label.contains("-v6") }
            // CI/JVM almost never has a global IPv6 route, so the runtime gate may legitimately
            // produce no v6 candidate at all. Only assert ordering when v6 was actually built.
            if (v6.isNotEmpty()) {
                val firstV4 = cands.indexOfFirst {
                    it.label == "auto-clean-cdn-443" || it.label == "auto-clean-cdn"
                }
                val firstV6 = cands.indexOfFirst { it.label.contains("-v6") }
                assertTrue("IPv4 keeps priority: a v4 edge must come first", firstV4 in 0 until firstV6)
                // Interleaved, not appended: a v6 edge must appear before the last v4 edge.
                val lastV4 = cands.indexOfLast {
                    it.label == "auto-clean-cdn-443" || it.label == "auto-clean-cdn"
                }
                assertTrue(
                    "v6 must be interleaved behind v4, not appended after all of them",
                    firstV6 < lastV4
                )
            }
        } finally {
            session.stop()
        }
    }

}

private fun readExact(ins: InputStream, dst: ByteArray, offset: Int, length: Int) {
    var readTotal = 0
    while (readTotal < length) {
        val n = ins.read(dst, offset + readTotal, length - readTotal)
        if (n < 0) throw EOFException("Unexpected EOF after $readTotal/$length bytes")
        readTotal += n
    }
}
