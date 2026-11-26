package com.arena.vpn.vless

import com.arena.vpn.model.*
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyChainPlanner
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.shroudly.ShroudlySocks5Client
import com.arena.vpn.shroudly.ShroudlySocksAuth
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class VlessWsSuiteTest {

    @Test
    fun `profile destinations include domains and bracketed IPv6 without changing TLS or WS identity`() {
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@origin.example:443" +
                "?security=tls&type=ws&sni=cover.example&host=worker.example%3A8443&path=%2Fsecret"
        ).getOrThrow()
        assertEquals(listOf("origin.example:443", "worker.example:443", "cover.example:443"),
            cfg.logicalDialEndpoints())
        val plan = VlessCleanIpScanner.buildCandidatePlan(cfg, false, includeBuiltInPools = false)
        assertEquals(listOf("origin.example", "worker.example", "cover.example"), plan.map { it.host })
        assertEquals("cover.example", cfg.effectiveSni())
        assertEquals("worker.example:8443", cfg.effectiveHostHeader())
        assertFalse(cfg.allowInsecure)
        val v6 = cfg.copy(serverAddress = "2001:db8::1", wsHost = "[2001:db8::2]:8443", sni = "")
        assertEquals(listOf("[2001:db8::1]:443", "[2001:db8::2]:443"), v6.logicalDialEndpoints())
    }

    @Test
    fun `scanner rejects every truncated HTTP header and unexpected probe status`() {
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@localhost:443?security=tls&type=ws"
        ).getOrThrow()
        val session = VlessWsEngineSession(config = cfg, probeOnlySession = true)
        val good = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".toByteArray()
        for (size in 0 until good.size) {
            assertTrue("truncated at $size must fail", runCatching {
                session.verifySustainedHttpProbeResponse(ByteArrayInputStream(good.copyOf(size)), "test")
            }.isFailure)
        }
        session.verifySustainedHttpProbeResponse(ByteArrayInputStream(good), "test")
        session.verifySustainedHttpProbeResponse(
            ByteArrayInputStream("HTTP/1.0 204 No Content\r\n\r\n".toByteArray()), "test")
        for (status in listOf(200, 301, 400, 403, 500)) {
            assertTrue(runCatching {
                session.verifySustainedHttpProbeResponse(
                    ByteArrayInputStream("HTTP/1.1 $status Response\r\n\r\n".toByteArray()), "test")
            }.isFailure)
        }
        // The existing port-443 fallback deliberately expects Google's plaintext-to-TLS 400.
        session.verifySustainedHttpProbeResponse(
            ByteArrayInputStream("HTTP/1.1 400 Bad Request\r\n\r\n".toByteArray()), "test", 400)
        assertTrue(runCatching {
            session.verifySustainedHttpProbeResponse(
                ByteArrayInputStream(("HTTP/1.1 204 No Content\r\nX: " + "a".repeat(2050) + "\r\n\r\n").toByteArray()),
                "test")
        }.isFailure)
    }

    private fun controlledScanWave(
        candidates: Int = 1,
        onProgress: ((VlessCleanScanState) -> Unit)? = null,
        measure: (VlessDialCandidate, Int) -> Pair<Long, Long>
    ): VlessCleanScanState = VlessCleanIpScanner.executeCandidateWave(
        candidates = (0 until candidates).map { VlessCleanIpScanner.ScanCandidateSpec("edge-$it.example", 443, "test") },
        config = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@origin.example:443?security=tls&type=ws"
        ).getOrThrow(),
        upstreamSocksPort = 0, upstreamSocksAuth = null, routeLabel = "test", deepMode = false,
        earlyStopCleanHits = 1, syncedPoolCount = 0, usedFallback = false, wifiModemGuard = false,
        cancelFlag = AtomicBoolean(false), customSslSocketFactory = null,
        protectSocket = null, protectDatagramSocket = null, onProgress = onProgress, measureOverride = measure
    )

    @Test
    fun `failed finalist confirmation is removed instead of retained with a score penalty`() {
        val attempts = AtomicInteger(0)
        val result = controlledScanWave { _, _ ->
            if (attempts.incrementAndGet() > 1) throw IOException("HTTP probe response failed")
            5L to 10L
        }
        assertEquals(2, attempts.get())
        assertTrue(result.completed)
        assertTrue(result.hits.isEmpty())
        assertEquals("", result.bestEndpoint)
    }

    @Test
    fun `scan failure summaries classify causes without exposing peer text`() {
        assertEquals("dns", VlessCleanIpScanner.probeFailureCategory(java.net.UnknownHostException("secret")))
        assertEquals("tls", VlessCleanIpScanner.probeFailureCategory(javax.net.ssl.SSLHandshakeException("secret")))
        assertEquals("upstream", VlessCleanIpScanner.probeFailureCategory(IOException("SOCKS auth rejected")))
        assertEquals("websocket", VlessCleanIpScanner.probeFailureCategory(IOException("WebSocket Upgrade failed")))
        assertEquals("timeout", VlessCleanIpScanner.probeFailureCategory(java.net.SocketTimeoutException()))
        val result = controlledScanWave { _, _ -> throw javax.net.ssl.SSLHandshakeException("private-uri-secret") }
        assertTrue(result.error.contains("tls=1"))
        assertFalse(result.error.contains("private-uri-secret"))
    }

    @Test
    fun `late discovery workers cannot publish running progress after terminal scan state`() {
        val callbacks = java.util.concurrent.CopyOnWriteArrayList<VlessCleanScanState>()
        val late = java.util.concurrent.CountDownLatch(1)
        val result = try {
            controlledScanWave(candidates = 24, onProgress = { callbacks.add(it) }) { cand, _ ->
                if (cand.dialHost.substringAfter("edge-").substringBefore('.').toInt() >= 12 &&
                    cand.label != "jitter-confirm") {
                    // Simulate an I/O operation which notices cancellation only after some delay.
                    try { late.await(5, java.util.concurrent.TimeUnit.SECONDS) }
                    catch (_: InterruptedException) { Thread.sleep(150) }
                }
                1L to 2L
            }
        } finally { late.countDown() }
        assertTrue(result.completed)
        assertFalse(callbacks.last().running)
        val frozenCount = callbacks.size
        Thread.sleep(200)
        assertEquals("no late running=true callback after return", frozenCount, callbacks.size)
        assertEquals(result.hits, callbacks.last().hits)
    }

    @Test
    fun `parses Cloudflare Worker VLESS WS URI with ed=2048 stripped from wire path`() {
        val uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@104.16.132.229:2053" +
            "?encryption=none&security=tls&sni=my-worker.pages.dev&fp=chrome" +
            "&type=ws&host=my-worker.pages.dev&path=%2F%3Fed%3D2048#CF%20Fast%20Worker"

        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        assertEquals("d342d11ed4244583b36e524ab1f0afa4", cfg.uuidHex)
        assertEquals(16, cfg.uuidBytes.size)
        assertEquals(0xd3.toByte(), cfg.uuidBytes[0])
        assertEquals(0xa4.toByte(), cfg.uuidBytes[15])
        assertEquals("104.16.132.229", cfg.serverAddress)
        assertEquals(2053, cfg.serverPort)
        assertTrue(cfg.useTls)
        assertFalse(cfg.allowInsecure)
        assertEquals("my-worker.pages.dev", cfg.effectiveSni())
        assertEquals("my-worker.pages.dev", cfg.effectiveHostHeader())
        assertEquals("/", cfg.wsPath)
        assertEquals(2048, cfg.maxEarlyData)
        assertEquals("CF Fast Worker", cfg.remark)

        // When neither wsHost nor sni is provided on a raw IP literal, `:port` IS appended:
        val rawIpUri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@198.51.100.42:8080?security=none&type=ws&path=%2Fws#RawIP"
        val rawIpCfg = VlessWsConfig.parse(rawIpUri).getOrThrow()
        assertEquals("198.51.100.42:8080", rawIpCfg.effectiveHostHeader())
    }

    @Test
    fun `LN-31 Front SNI stays independent from WebSocket Host through URI edits`() {
        val uuid = "11111111-2222-3333-4444-555555555555"
        val uri = "vless://$uuid@203.0.113.9:443" +
            "?security=tls&type=ws&sni=front-cover.example.net&host=origin-worker.example.org&path=%2Fws"
        val parsed = VlessWsConfig.parse(uri).getOrThrow()
        assertEquals("front-cover.example.net", parsed.effectiveSni())
        assertEquals("origin-worker.example.org", parsed.effectiveHostHeader())

        val rebuilt = VlessWsConfig.rebuildUri(
            uri,
            sniOverride = "front-next.example.net",
            wsHostOverride = "origin-next.example.org"
        ).getOrThrow()
        val updated = VlessWsConfig.parse(rebuilt).getOrThrow()
        assertEquals("front-next.example.net", updated.effectiveSni())
        assertEquals("origin-next.example.org", updated.effectiveHostHeader())
    }

    @Test
    fun `derived Host authority includes nondefault origin ports and parser rejects unsupported modes`() {
        val uuid = "11111111-2222-3333-4444-555555555555"
        val derived = VlessWsConfig.parse(
            "vless://$uuid@edge.example.com:8443?security=tls&type=ws&path=%2Fws"
        ).getOrThrow()
        assertEquals("edge.example.com:8443", derived.effectiveHostHeader())

        val derivedFromSni = VlessWsConfig.parse(
            "vless://$uuid@192.0.2.10:2053?security=tls&type=ws&sni=cdn.example.com"
        ).getOrThrow()
        assertEquals("cdn.example.com:2053", derivedFromSni.effectiveHostHeader())

        val explicit = VlessWsConfig.parse(
            "vless://$uuid@192.0.2.10:2053?security=tls&type=ws&host=origin.example.com:9443"
        ).getOrThrow()
        assertEquals("origin.example.com:9443", explicit.effectiveHostHeader())

        assertTrue(VlessWsConfig.parse("vless://$uuid@edge.example.com:443?security=auto&type=ws").isFailure)
        assertTrue(
            VlessWsConfig.parse(
                "vless://$uuid@edge.example.com:443?security=tls&type=ws&flow=xtls-rprx-vision"
            ).isFailure
        )
        assertTrue(
            VlessWsConfig.parse(
                "vless://$uuid@edge.example.com:443?security=tls&type=ws&encryption=aes-128-gcm"
            ).isFailure
        )
    }

    @Test
    fun `VLESS ed is emitted on live request path only when eligible initial data is sent`() {
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443" +
                "?type=ws&security=tls&path=%2Fws%3Ftoken%3Dx%26ed%3D32"
        ).getOrThrow()

        assertEquals("/ws?token=x", cfg.wsPath)
        assertEquals("/ws?token=x&ed=32", cfg.websocketRequestPath(sendEarlyData = true))
        assertEquals("/ws?token=x", cfg.websocketRequestPath(sendEarlyData = false))

        val withinLimit = byteArrayOf(1, 2, 3)
        assertArrayEquals(withinLimit, eligibleVlessEarlyData(3, withinLimit))
        assertTrue(eligibleVlessEarlyData(2, withinLimit) == null)
        assertTrue(eligibleVlessEarlyData(0, withinLimit) == null)
        assertTrue(eligibleVlessEarlyData(3, ByteArray(0)) == null)
    }

    @Test
    fun `VLESS start failure after binding rolls back resources and permits retry`() {
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=ws&security=none"
        ).getOrThrow()
        val injectFailure = AtomicBoolean(true)
        var failedBindPort = 0
        lateinit var session: VlessWsEngineSession
        session = VlessWsEngineSession(
            config = cfg,
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = false,
            staggeredRaceEnabled = false,
            startupStageHook = { stage ->
                if (stage == "pools-created" && injectFailure.getAndSet(false)) {
                    failedBindPort = session.boundSocksPort
                    error("injected startup failure")
                }
            }
        )

        val failed = session.start(listenHost = "127.0.0.1", preferredPort = 0)
        assertTrue(failed.isFailure)
        assertFalse(session.isRunning)
        assertEquals(0, session.boundSocksPort)
        assertTrue("startup should have bound a port before the injected failure", failedBindPort > 0)
        ServerSocket().use { probe ->
            probe.bind(InetSocketAddress("127.0.0.1", failedBindPort))
        }

        try {
            assertTrue(session.start(listenHost = "127.0.0.1", preferredPort = 0).isSuccess)
            assertTrue(session.isRunning)
        } finally {
            session.stop()
        }
    }

    @Test
    fun `failed VLESS acquisition does not advance successful dial health timestamp`() {
        val refusedPort = ServerSocket(0).use { it.localPort }
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:$refusedPort" +
                "?security=none&type=ws&path=%2Fws"
        ).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            connectTimeoutMs = 300,
            warmPoolEnabled = false,
            wsObfsPaddingEnabled = false,
            staggeredRaceEnabled = false
        )
        try {
            val localPort = session.start("127.0.0.1", 0).getOrThrow()
            Socket(Proxy.NO_PROXY).use { client ->
                client.connect(InetSocketAddress("127.0.0.1", localPort), 1_000)
                client.soTimeout = 1_500
                // Local SOCKS acknowledges CONNECT before the asynchronous VLESS acquisition.
                // Send one byte and wait for the refused upstream to close the stream.
                ShroudlySocks5Client.connect(client, "health-check.example", 80, null)
                client.getOutputStream().write(1)
                client.getOutputStream().flush()
                assertEquals(-1, client.getInputStream().read())
            }
            assertNull(session.healthSnapshot().sinceLastDialOkMs)
        } finally {
            session.stop()
        }
    }

    @Test
    fun `Direct VLESS splits initial TLS ClientHello record across SNI midpoint without corrupting bytes`() {
        val sni = "edge-worker.example.com"
        val payload = ByteArrayOutputStream().apply {
            // Simulated ClientHello handshake header + random + session id + SNI extension
            write(ByteArray(42) { (0x10 + it).toByte() })
            write(sni.toByteArray(Charsets.US_ASCII))
            write(ByteArray(28) { (0x80 + it).toByte() })
        }.toByteArray()

        val fullRecord = ByteArray(5 + payload.size)
        fullRecord[0] = 0x16 // Handshake
        fullRecord[1] = 0x03
        fullRecord[2] = 0x01
        fullRecord[3] = ((payload.size ushr 8) and 0xff).toByte()
        fullRecord[4] = (payload.size and 0xff).toByte()
        System.arraycopy(payload, 0, fullRecord, 5, payload.size)

        val split = VlessWsEngineSession.splitTlsClientHelloRecord(fullRecord, 0, fullRecord.size, sni)
        assertNotNull(split)
        val (rec1, rec2) = split!!

        // Both fragments are valid TLS 0x16 Handshake records
        assertEquals(0x16, rec1[0].toInt() and 0xff)
        assertEquals(0x03, rec1[1].toInt() and 0xff)
        assertEquals(0x16, rec2[0].toInt() and 0xff)
        assertEquals(0x03, rec2[1].toInt() and 0xff)

        val len1 = ((rec1[3].toInt() and 0xff) shl 8) or (rec1[4].toInt() and 0xff)
        val len2 = ((rec2[3].toInt() and 0xff) shl 8) or (rec2[4].toInt() and 0xff)
        assertEquals(rec1.size - 5, len1)
        assertEquals(rec2.size - 5, len2)

        // Neither record alone contains the full plaintext SNI!
        assertFalse(String(rec1, Charsets.ISO_8859_1).contains(sni))
        assertFalse(String(rec2, Charsets.ISO_8859_1).contains(sni))

        // Reassembled handshake payload is 100% bit-identical to original ClientHello!
        val reassembled = ByteArray(len1 + len2)
        System.arraycopy(rec1, 5, reassembled, 0, len1)
        System.arraycopy(rec2, 5, reassembled, len1, len2)
        assertArrayEquals(payload, reassembled)
    }

    @Test
    fun `preserves non-ed query params in WebSocket path and decodes Base64 subscription`() {
        val raw = "vless://11111111-2222-3333-4444-555555555555@[2606:4700::6810:84e5]:443" +
            "?type=ws&security=tls&allowInsecure=1&sni=edge.example.com" +
            "&path=%2Fapi%2Fv1%3Ftoken%3Da%2Bb%26ed%3D2560#IPv6-Node"
        val b64 = Base64.getEncoder().encodeToString(raw.toByteArray(Charsets.UTF_8))

        val cfg = VlessWsConfig.parse(b64).getOrThrow()
        assertEquals("2606:4700::6810:84e5", cfg.serverAddress)
        assertEquals(443, cfg.serverPort)
        assertTrue(cfg.useTls)
        assertTrue(cfg.allowInsecure)
        assertEquals("/api/v1?token=a+b", cfg.wsPath)
        assertEquals(2560, cfg.maxEarlyData)
        assertEquals("IPv6-Node", cfg.remark)

        // Rejects Reality / gRPC cleanly
        val realityUri = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&type=tcp"
        assertTrue(VlessWsConfig.parse(realityUri).isFailure)
    }

    @Test
    fun `encodes spec-exact VLESS v0 request headers for IPv4 Domain and IPv6`() {
        val uuid = ByteArray(16) { (it + 1).toByte() }

        // Domain target: port BEFORE addressType (VLESS v0 spec!)
        val domHdr = VlessWire.encodeRequestHeader(uuid, VlessWire.CMD_TCP, "example.com", 443)
        assertEquals(0x00, domHdr[0].toInt() and 0xff) // Version
        assertArrayEquals(uuid, domHdr.copyOfRange(1, 17))
        assertEquals(0x00, domHdr[17].toInt() and 0xff) // Addons len
        assertEquals(0x01, domHdr[18].toInt() and 0xff) // CMD_TCP
        assertEquals(0x01, domHdr[19].toInt() and 0xff) // Port 443 hi (0x01BB)
        assertEquals(0xBB, domHdr[20].toInt() and 0xff) // Port 443 lo
        assertEquals(VlessWire.ATYP_DOMAIN, domHdr[21].toInt() and 0xff)
        assertEquals(11, domHdr[22].toInt() and 0xff)
        assertEquals("example.com", String(domHdr, 23, 11, Charsets.US_ASCII))

        // IPv4 target (CMD_UDP)
        val v4Hdr = VlessWire.encodeRequestHeader(uuid, VlessWire.CMD_UDP, "8.8.4.4", 53)
        assertEquals(0x02, v4Hdr[18].toInt() and 0xff)
        assertEquals(0x00, v4Hdr[19].toInt() and 0xff)
        assertEquals(53, v4Hdr[20].toInt() and 0xff)
        assertEquals(VlessWire.ATYP_IPV4, v4Hdr[21].toInt() and 0xff)
        assertArrayEquals(byteArrayOf(8, 8, 4, 4), v4Hdr.copyOfRange(22, 26))

        // Response header stripper with addons
        val respStream = ByteArrayInputStream(byteArrayOf(0x00, 0x03, 0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 'O'.code.toByte(), 'K'.code.toByte()))
        assertTrue(VlessWire.consumeResponseHeader(respStream))
        val payload = respStream.readBytes()
        assertEquals("OK", String(payload, Charsets.US_ASCII))
    }

    @Test
    fun `wsXorMask round-trips unaligned payload slices accurately`() {
        val original = ByteArray(1037) { ((it * 73 + 19) and 0xff).toByte() }
        val working = original.copyOf()
        val mask = byteArrayOf(0x37, 0xFA.toByte(), 0x21, 0x3D)

        ShroudlyNative.wsXorMask(working, 5, 1021, mask)
        // Prefix & suffix untouched
        assertArrayEquals(original.copyOfRange(0, 5), working.copyOfRange(0, 5))
        assertArrayEquals(original.copyOfRange(1026, 1037), working.copyOfRange(1026, 1037))
        // Unmask restores exact original bytes
        ShroudlyNative.wsXorMask(working, 5, 1021, mask)
        assertArrayEquals(original, working)
    }

    @Test
    fun `end-to-end VLESS WS 0-RTT session relays TCP and UDP through local Shroudly SOCKS5 proxy`() {
        val shroudConnections = AtomicInteger(0)
        val earlyDataHits = AtomicInteger(0)

        // 1. Start mock VLESS v0 + WebSocket server supporting ?ed=2048 0-RTT early data, Ping, TCP & UDP
        val mockVlessServer = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        val vlessServerPort = mockVlessServer.localPort
        val serverThread = Thread({
            while (!mockVlessServer.isClosed) {
                val sock = try {
                    mockVlessServer.accept()
                } catch (_: Throwable) {
                    break
                }
                Thread({
                    sock.use { s ->
                        val bin = BufferedInputStream(s.getInputStream(), 16_384)
                        val bout = s.getOutputStream()
                        val reqLine = readHttpLine(bin) ?: return@use
                        assertTrue(
                            "Unexpected WebSocket request line: $reqLine",
                            reqLine.startsWith("GET /ws?ed=2048 HTTP/1.1") || reqLine.startsWith("GET /ws HTTP/1.1")
                        )
                        var secKey = ""
                        var earlyB64 = ""
                        while (true) {
                            val h = readHttpLine(bin) ?: break
                            if (h.isEmpty()) break
                            if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                secKey = h.substringAfter(':').trim()
                            } else if (h.startsWith("Sec-WebSocket-Protocol:", ignoreCase = true)) {
                                earlyB64 = h.substringAfter(':').trim()
                            }
                        }
                        val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                        val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n"
                        bout.write(resp.toByteArray(Charsets.ISO_8859_1))
                        bout.flush()

                        // Send a server WS Ping frame right away to verify automatic client Pong handling
                        bout.write(byteArrayOf(0x89.toByte(), 0x02, 'h'.code.toByte(), 'i'.code.toByte()))
                        bout.flush()

                        val streamBuf = ByteArrayOutputStream()
                        if (earlyB64.isNotEmpty()) {
                            earlyDataHits.incrementAndGet()
                            val padded = earlyB64.replace('-', '+').replace('_', '/').let { p ->
                                val r = p.length % 4
                                if (r == 0) p else p + "=".repeat(4 - r)
                            }
                            streamBuf.write(Base64.getDecoder().decode(padded))
                        } else {
                            val firstFrame = readClientWsFrame(bin) ?: return@use
                            if (firstFrame.first == 0x08) return@use // pre-flight handshake check
                            streamBuf.write(firstFrame.second)
                        }

                        val firstBytes = streamBuf.toByteArray()
                        if (firstBytes.isEmpty()) return@use
                        val bIn = ByteArrayInputStream(firstBytes)
                        assertEquals(0, bIn.read()) // VLESS version 0
                        val rxUuid = ByteArray(16)
                        bIn.read(rxUuid)
                        val addons = bIn.read()
                        if (addons > 0) bIn.skip(addons.toLong())
                        val cmd = bIn.read()
                        val dstPort = (bIn.read() shl 8) or bIn.read()
                        val atyp = bIn.read()
                        val dstHost = when (atyp) {
                            1 -> "${bIn.read()}.${bIn.read()}.${bIn.read()}.${bIn.read()}"
                            2 -> {
                                val l = bIn.read()
                                val db = ByteArray(l)
                                bIn.read(db)
                                String(db, Charsets.US_ASCII)
                            }
                            else -> "ipv6"
                        }
                        val leftover = bIn.readBytes()

                        if (cmd == VlessWire.CMD_TCP) {
                            val replyPayload = ByteArrayOutputStream()
                            replyPayload.write(byteArrayOf(0x00, 0x00)) // VLESS v0 response header
                            val msg = if (leftover.isNotEmpty()) {
                                leftover
                            } else {
                                var nextData: ByteArray? = null
                                while (nextData == null) {
                                    val fr = readClientWsFrame(bin) ?: break
                                    if (fr.first == 0x02) nextData = fr.second
                                }
                                nextData ?: ByteArray(0)
                            }
                            replyPayload.write("ECHO[$dstHost:$dstPort]:".toByteArray(Charsets.UTF_8))
                            replyPayload.write(msg)
                            writeServerWsBinary(bout, replyPayload.toByteArray())
                            // Close WS cleanly
                            bout.write(byteArrayOf(0x88.toByte(), 0x00))
                            bout.flush()
                        } else if (cmd == VlessWire.CMD_UDP) {
                            val uLen = ((leftover[0].toInt() and 0xff) shl 8) or (leftover[1].toInt() and 0xff)
                            val uData = leftover.copyOfRange(2, 2 + uLen)
                            val echoed = "DNS_OK($dstHost:$dstPort):".toByteArray(Charsets.UTF_8) + uData
                            val outFrame = ByteArrayOutputStream()
                            outFrame.write(byteArrayOf(0x00, 0x00)) // VLESS response header
                            outFrame.write((echoed.size ushr 8) and 0xff)
                            outFrame.write(echoed.size and 0xff)
                            outFrame.write(echoed)
                            writeServerWsBinary(bout, outFrame.toByteArray())
                        }
                    }
                }).apply { isDaemon = true; start() }
            }
        }, "mock-vless-srv").apply { isDaemon = true; start() }

        // 2. Start mock Shroudly C11 local SOCKS5 forwarder
        val mockShroudly = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        val shroudlyPort = mockShroudly.localPort
        Thread({
            while (!mockShroudly.isClosed) {
                val c = try { mockShroudly.accept() } catch (_: Throwable) { break }
                shroudConnections.incrementAndGet()
                Thread({
                    c.use { client ->
                        val ins = client.getInputStream()
                        val outs = client.getOutputStream()
                        val ver = ins.read()
                        val nm = ins.read()
                        ins.readNBytes(nm)
                        assertEquals(0x05, ver)
                        outs.write(byteArrayOf(0x05, 0x00))
                        outs.flush()
                        ins.read() // ver
                        ins.read() // cmd
                        ins.read() // rsv
                        val atyp = ins.read()
                        val host = when (atyp) {
                            0x01 -> {
                                val b = ins.readNBytes(4)
                                "${b[0].toInt() and 0xff}.${b[1].toInt() and 0xff}.${b[2].toInt() and 0xff}.${b[3].toInt() and 0xff}"
                            }
                            0x03 -> {
                                val l = ins.read()
                                String(ins.readNBytes(l), Charsets.US_ASCII)
                            }
                            else -> "127.0.0.1"
                        }
                        val port = (ins.read() shl 8) or ins.read()
                        Socket(Proxy.NO_PROXY).use { up ->
                            up.connect(InetSocketAddress(host, port), 3000)
                            outs.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                            outs.flush()
                            val t = Thread {
                                runCatching { up.getInputStream().copyTo(outs); outs.flush() }
                                runCatching { client.shutdownOutput() }
                            }.apply { isDaemon = true; start() }
                            runCatching { ins.copyTo(up.getOutputStream()); up.shutdownOutput() }
                            t.join(2000)
                        }
                    }
                }).apply { isDaemon = true; start() }
            }
        }, "mock-shroudly").apply { isDaemon = true; start() }

        // 3. Parse VLESS URI & start VlessWsEngineSession chained through mockShroudly + Clean IP override
        val vlessUri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@blocked-edge.example.com:80" +
            "?security=none&type=ws&host=worker.example.com&path=%2Fws%3Fed%3D2048#LabNode"
        val cfg = VlessWsConfig.parse(vlessUri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            shroudlyFrontPort = shroudlyPort,
            cleanEndpointOverride = "127.0.0.1:$vlessServerPort"
        )

        try {
            val localPort = session.start(
                listenHost = "127.0.0.1",
                preferredPort = 0,
                requireSocksAuth = true
            ).getOrThrow()
            val auth = session.sessionAuth
            assertNotNull(auth)

            // Pre-flight handshake verification
            val rtt = session.verifyHandshakeRttMs().getOrThrow()
            assertTrue(rtt >= 1L)

            // Test SOCKS5 TCP relay with 0-RTT early data
            Socket(Proxy.NO_PROXY).use { appSock ->
                appSock.connect(InetSocketAddress("127.0.0.1", localPort), 3000)
                appSock.soTimeout = 3000
                ShroudlySocks5Client.connect(appSock, "api.youtube.com", 443, auth)
                appSock.getOutputStream().write("PING_PAYLOAD".toByteArray(Charsets.UTF_8))
                appSock.getOutputStream().flush()
                appSock.shutdownOutput()
                val echoed = String(appSock.getInputStream().readBytes(), Charsets.UTF_8)
                assertEquals("ECHO[api.youtube.com:443]:PING_PAYLOAD", echoed)
            }

            // Test SOCKS5 UDP Associate (`UDP:53` forwarded via VLESS CMD_UDP, `UDP:443` QUIC dropped)
            Socket(Proxy.NO_PROXY).use { ctrl ->
                ctrl.connect(InetSocketAddress("127.0.0.1", localPort), 3000)
                ctrl.soTimeout = 3000
                val cIn = ctrl.getInputStream()
                val cOut = ctrl.getOutputStream()
                cOut.write(byteArrayOf(0x05, 0x01, 0x02))
                assertArrayEquals(byteArrayOf(0x05, 0x02), cIn.readNBytes(2))
                val uBytes = auth!!.user.toByteArray(Charsets.US_ASCII)
                val pBytes = auth.pass.toByteArray(Charsets.US_ASCII)
                cOut.write(byteArrayOf(0x01, uBytes.size.toByte()) + uBytes + byteArrayOf(pBytes.size.toByte()) + pBytes)
                assertArrayEquals(byteArrayOf(0x01, 0x00), cIn.readNBytes(2))

                // Request UDP ASSOCIATE (cmd = 0x03)
                cOut.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                cOut.flush()
                val rep = cIn.readNBytes(10)
                assertEquals(0x00, rep[1].toInt())
                val relayUdpPort = ((rep[8].toInt() and 0xff) shl 8) or (rep[9].toInt() and 0xff)

                DatagramSocket().use { dSock ->
                    dSock.soTimeout = 3000
                    val query = "q-dns".toByteArray(Charsets.UTF_8)
                    val socksUdp = byteArrayOf(0, 0, 0, 0x01, 8, 8, 8, 8, 0, 53) + query
                    dSock.send(DatagramPacket(socksUdp, socksUdp.size, InetAddress.getByName("127.0.0.1"), relayUdpPort))

                    val rxBuf = ByteArray(512)
                    val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
                    dSock.receive(rxPkt)
                    val udpBody = String(rxBuf, 10, rxPkt.length - 10, Charsets.UTF_8)
                    assertEquals("DNS_OK(8.8.8.8:53):q-dns", udpBody)
                }
            }

            // Flood 40 concurrent hev-socks5-tunnel CMD=0x04 (`udp: 'tcp'`) requests and verify
            // instant 0x05 0x07 rejection without exhausting worker threads
            val rejectedCount = AtomicInteger(0)
            val floodThreads = (1..40).map {
                Thread {
                    Socket(Proxy.NO_PROXY).use { uSock ->
                        uSock.connect(InetSocketAddress("127.0.0.1", localPort), 3000)
                        uSock.soTimeout = 3000
                        val uIn = uSock.getInputStream()
                        val uOut = uSock.getOutputStream()
                        uOut.write(byteArrayOf(0x05, 0x01, 0x02))
                        assertArrayEquals(byteArrayOf(0x05, 0x02), uIn.readNBytes(2))
                        val uBytes = auth!!.user.toByteArray(Charsets.US_ASCII)
                        val pBytes = auth.pass.toByteArray(Charsets.US_ASCII)
                        uOut.write(byteArrayOf(0x01, uBytes.size.toByte()) + uBytes + byteArrayOf(pBytes.size.toByte()) + pBytes)
                        assertArrayEquals(byteArrayOf(0x01, 0x00), uIn.readNBytes(2))
                        // CMD = 0x04 (hev-socks5-tunnel UDP-in-TCP)
                        uOut.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 142.toByte(), 250.toByte(), 185.toByte(), 206.toByte(), 0x01, 0xBB.toByte()))
                        uOut.flush()
                        val rep = uIn.readNBytes(10)
                        if (rep.size == 10 && rep[0].toInt() == 0x05 && rep[1].toInt() == 0x07) {
                            rejectedCount.incrementAndGet()
                        }
                    }
                }.apply { start() }
            }
            floodThreads.forEach { it.join(3000) }
            assertEquals("All 40 CMD=0x04 UDP-in-TCP requests must reject cleanly", 40, rejectedCount.get())

            // Verify TCP stream still succeeds immediately right after the 40x UDP-in-TCP burst
            Socket(Proxy.NO_PROXY).use { appSock ->
                appSock.connect(InetSocketAddress("127.0.0.1", localPort), 3000)
                appSock.soTimeout = 3000
                ShroudlySocks5Client.connect(appSock, "chat.openai.com", 443, auth)
                appSock.getOutputStream().write("AFTER_FLOOD".toByteArray(Charsets.UTF_8))
                appSock.getOutputStream().flush()
                appSock.shutdownOutput()
                val echoed = String(appSock.getInputStream().readBytes(), Charsets.UTF_8)
                assertEquals("ECHO[chat.openai.com:443]:AFTER_FLOOD", echoed)
            }

            // Regression test for ThreadPoolExecutor queue freeze: hold 12 streams open SIMULTANEOUSLY!
            // (Under the old corePoolSize=4 + LinkedBlockingQueue(64) bug, streams #5..#12 froze forever.)
            val concurrentStreams = 12
            val allOpenLatch = java.util.concurrent.CountDownLatch(concurrentStreams)
            val releaseGate = java.util.concurrent.CountDownLatch(1)
            val concurrentSuccess = AtomicInteger(0)
            val concurrentThreads = (1..concurrentStreams).map { idx ->
                Thread {
                    Socket(Proxy.NO_PROXY).use { cSock ->
                        cSock.connect(InetSocketAddress("127.0.0.1", localPort), 3000)
                        cSock.soTimeout = 4000
                        ShroudlySocks5Client.connect(cSock, "stream-$idx.example.com", 443, auth)
                        allOpenLatch.countDown()
                        releaseGate.await(3, java.util.concurrent.TimeUnit.SECONDS)
                        cSock.getOutputStream().write("CONC_$idx".toByteArray(Charsets.UTF_8))
                        cSock.getOutputStream().flush()
                        cSock.shutdownOutput()
                        val echoed = String(cSock.getInputStream().readBytes(), Charsets.UTF_8)
                        if (echoed == "ECHO[stream-$idx.example.com:443]:CONC_$idx") {
                            concurrentSuccess.incrementAndGet()
                        }
                    }
                }.apply { start() }
            }
            assertTrue("All 12 concurrent streams must open immediately without queueing", allOpenLatch.await(3, java.util.concurrent.TimeUnit.SECONDS))
            releaseGate.countDown()
            concurrentThreads.forEach { it.join(4000) }
            assertEquals("All 12 concurrent VLESS streams must complete cleanly", concurrentStreams, concurrentSuccess.get())

            assertTrue("Shroudly front-end must carry VLESS connections", shroudConnections.get() >= 15)
            assertTrue("Cold TCP and UDP streams should carry eligible VLESS ed data", earlyDataHits.get() >= 2)
            assertTrue(session.bytesUp.get() > 0L)
            assertTrue(session.bytesDown.get() > 0L)
        } finally {
            session.stop()
            runCatching { mockShroudly.close() }
            runCatching { mockVlessServer.close() }
            serverThread.join(1000)
        }
    }

    @Test
    fun `standalone VLESS engine, Direct VLESS, Aether to VLESS, and anti-poison IP filter work`() {
        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        val savedProf = SavedVlessProfile(
            id = "vp-1",
            name = "Germany-WS",
            uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@de.example.com:443?security=tls&type=ws#Germany-WS",
            cleanEndpoint = "104.18.2.161"
        )
        val store = PersistedStore(
            activeProfileId = "p-wg",
            profiles = emptyList(),
            settings = GlobalSettings(
                engineMode = CoreEngineMode.VLESS_ENGINE,
                vlessConnectionMode = VlessConnectionMode.SHROUDLY_VLESS_AETHER,
                vlessSavedProfiles = listOf(savedProf),
                vlessActiveProfileId = "vp-1",
                vlessLabAetherHop = VlessAetherHop.ACTIVE_PROFILE
            )
        )
        val decoded = json.decodeFromString<PersistedStore>(json.encodeToString(store))
        assertEquals(CoreEngineMode.VLESS_ENGINE, decoded.settings.engineMode)
        assertTrue(decoded.settings.isVlessEngineSelected())
        assertEquals(VlessConnectionMode.SHROUDLY_VLESS_AETHER, decoded.settings.effectiveVlessConnectionMode())
        assertEquals(savedProf.uri, decoded.settings.effectiveVlessUri())
        assertEquals("104.18.2.161", decoded.settings.effectiveVlessCleanEndpoint())

        // 1. 3-Hop Shroudly -> VLESS -> Aether (UDP WireGuard profile coerced to MASQUE_H2!)
        val wgProfile = ArenaProfile(
            id = "p-wg",
            name = "WG Profile",
            protocol = AetherProtocol.WIREGUARD
        )
        val planC = ShroudlyChainPlanner.buildForVlessToAether(
            settings = decoded.settings,
            activeProfile = wgProfile,
            vlessLocalSocksPort = 28080,
            vlessRemark = "Worker-EU"
        )
        assertEquals("Shroudly → VLESS (Worker-EU) → Aether", planC.profileNameEn)
        assertTrue(planC.steps.size >= 2)
        assertEquals("socks5://127.0.0.1:28080", planC.steps.first().candidateProfile.upstreamProxy)
        assertEquals(AetherProtocol.MASQUE_H2, planC.steps.first().candidateProfile.protocol)
        assertEquals(AetherProtocol.PSIPHON_ONLY, planC.steps.last().candidateProfile.protocol)

        // 2. Direct 2-Hop VLESS -> Aether WITHOUT Shroudly (`VLESS_TO_AETHER`)
        val planDirectV2A = ShroudlyChainPlanner.buildForVlessToAether(
            settings = decoded.settings.copy(vlessConnectionMode = VlessConnectionMode.VLESS_TO_AETHER),
            activeProfile = wgProfile,
            vlessLocalSocksPort = 28081,
            vlessRemark = "Worker-EU"
        )
        assertEquals("VLESS (Worker-EU) → Aether", planDirectV2A.profileNameEn)
        assertEquals(false, planDirectV2A.steps.first().candidateProfile.useShroudlyFrontEnd)

        // 3. 3-Hop Shroudly (loopback 29090) -> Aether Bridge -> VLESS
        val stepsB = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = GlobalSettings(
                engineMode = CoreEngineMode.VLESS_ENGINE,
                vlessConnectionMode = VlessConnectionMode.SHROUDLY_AETHER_VLESS
            ),
            activeProfile = wgProfile,
            shroudlyFrontPort = 29090,
            cachedSlot = null
        )
        assertEquals(5, stepsB.size)
        assertEquals("socks5://127.0.0.1:29090", stepsB.first().candidateProfile.upstreamProxy)
        assertEquals(AetherProtocol.MASQUE_H2, stepsB[0].candidateProfile.protocol)
        assertEquals(AetherProtocol.GOOL, stepsB[1].candidateProfile.protocol)
        assertEquals(AetherProtocol.MASQUE_H3, stepsB[2].candidateProfile.protocol)
        assertEquals(AetherProtocol.GEPH_ONLY, stepsB[3].candidateProfile.protocol)
        assertEquals(AetherProtocol.PSIPHON_ONLY, stepsB[4].candidateProfile.protocol)

        // 4. Direct Native Aether -> VLESS WITHOUT Shroudly (`shroudlyFrontPort == 0`):
        // Uses full native UDP WIREGUARD + Noize -> MASQUE_H3 -> MASQUE_H2 -> GOOL -> GEPH_ONLY -> PSIPHON!
        val directAetherSteps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = GlobalSettings(
                engineMode = CoreEngineMode.VLESS_ENGINE,
                vlessConnectionMode = VlessConnectionMode.AETHER_TO_VLESS
            ),
            activeProfile = wgProfile,
            shroudlyFrontPort = 0,
            cachedSlot = null
        )
        assertEquals(6, directAetherSteps.size)
        assertEquals("", directAetherSteps.first().candidateProfile.upstreamProxy)
        assertEquals(AetherProtocol.WIREGUARD, directAetherSteps[0].candidateProfile.protocol)
        assertEquals(AetherProtocol.MASQUE_H3, directAetherSteps[1].candidateProfile.protocol)
        assertEquals(AetherProtocol.MASQUE_H2, directAetherSteps[2].candidateProfile.protocol)
        assertEquals(AetherProtocol.GOOL, directAetherSteps[3].candidateProfile.protocol)
        assertEquals(AetherProtocol.GEPH_ONLY, directAetherSteps[4].candidateProfile.protocol)
        assertEquals(AetherProtocol.PSIPHON_ONLY, directAetherSteps[5].candidateProfile.protocol)

        // 5. Anti-poison / anti-mapdns IP filter for Direct VLESS
        assertEquals(false, VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName("10.10.34.35")))
        assertEquals(false, VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName("100.64.0.1")))
        assertEquals(false, VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName("198.18.0.2")))
        assertEquals(false, VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName("127.0.0.1")))
        assertEquals(true, VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName("104.18.2.161")))
        assertEquals(true, VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName("142.250.185.14")))

        // 6. Smart Dial Candidate builder substitutes wsHost, aligned SNI, and Clean CDN Anycast IPs
        val dirtyUri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@dirty-scanner.invalid:443" +
            "?security=tls&sni=dirty-sni.example.net&type=ws&host=clean-worker.pages.dev&path=%2F%3Fed%3D2048#DirtyNode"
        val dirtyCfg = VlessWsConfig.parse(dirtyUri).getOrThrow()
        val dirtySession = VlessWsEngineSession(config = dirtyCfg)
        val cands = dirtySession.buildDialCandidates()
        assertTrue(cands.any { it.dialHost == "clean-worker.pages.dev" && it.label == "ws-host" })
        assertTrue(cands.any { it.dialHost == "clean-worker.pages.dev" && it.tlsSni == "clean-worker.pages.dev" })
        assertTrue(cands.any { it.dialHost == "104.18.2.161" && it.label == "auto-clean-cdn" })
    }

    @Test
    fun `rewriteUriWithCleanEndpoint preserves implicit SNI and Host when replacing domain with Clean IP`() {
        val rawImplicit = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.my-domain.com:443" +
            "?security=tls&type=ws&path=%2Fws%3Fed%3D2048#MyEdge"
        val rewritten = VlessWsConfig.rewriteUriWithCleanEndpoint(
            rawUri = rawImplicit,
            cleanEndpoint = "104.18.2.161:2053",
            remarkSuffix = "[Clean]"
        ).getOrThrow()

        val reparsed = VlessWsConfig.parse(rewritten).getOrThrow()
        assertEquals("104.18.2.161", reparsed.serverAddress)
        assertEquals(2053, reparsed.serverPort)
        assertEquals("edge.my-domain.com", reparsed.effectiveSni())
        assertEquals("edge.my-domain.com", reparsed.effectiveHostHeader())
        assertEquals("/ws", reparsed.wsPath)
        assertEquals(2048, reparsed.maxEarlyData)
        assertEquals("MyEdge [Clean]", reparsed.remark)
    }

    @Test
    fun `VlessConnectionMode separates Direct pre-connect vs Post-Tunnel Clean IP slots`() {
        assertFalse(VlessConnectionMode.DIRECT.hasPreVlessTunnel)
        assertFalse(VlessConnectionMode.VLESS_TO_AETHER.hasPreVlessTunnel)
        assertTrue(VlessConnectionMode.AETHER_TO_VLESS.hasPreVlessTunnel)
        assertTrue(VlessConnectionMode.SHROUDLY_TO_VLESS.hasPreVlessTunnel)
        assertTrue(VlessConnectionMode.SHROUDLY_AETHER_VLESS.hasPreVlessTunnel)
        assertTrue(VlessConnectionMode.SHROUDLY_VLESS_AETHER.hasPreVlessTunnel)

        val prof = SavedVlessProfile(
            id = "vp-1",
            name = "Worker",
            uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@1.2.3.4:443?type=ws&security=tls&sni=w.dev",
            cleanEndpoint = "104.18.10.10:2053",
            tunnelCleanEndpoint = "172.64.155.209:443"
        )
        val st = GlobalSettings(
            engineMode = CoreEngineMode.VLESS_ENGINE,
            vlessSavedProfiles = listOf(prof),
            vlessActiveProfileId = "vp-1"
        )
        assertEquals("104.18.10.10:2053", st.effectiveVlessCleanEndpointForContext(viaPreTunnel = false))
        assertEquals("172.64.155.209:443", st.effectiveVlessCleanEndpointForContext(viaPreTunnel = true))
        val binding = st.currentVlessScanBinding()
        assertTrue(st.matchesVlessScanBinding(binding))
        assertFalse(st.copy(vlessActiveProfileId = "other").matchesVlessScanBinding(binding))
        assertFalse(
            st.copy(vlessSavedProfiles = listOf(prof.copy(uri = prof.uri + "&host=changed")))
                .matchesVlessScanBinding(binding)
        )
        assertFalse(
            st.copy(vlessConnectionMode = VlessConnectionMode.AETHER_TO_VLESS)
                .matchesVlessScanBinding(binding)
        )
        val withLegacyTimestamps = st.copy(
            vlessLastDirectScanEpochMs = 111L,
            vlessLastTunnelScanEpochMs = 222L
        )
        assertEquals(0L, withLegacyTimestamps.lastVlessScanEpochMsForContext(viaPreTunnel = false))
        assertEquals(0L, withLegacyTimestamps.lastVlessScanEpochMsForContext(viaPreTunnel = true))
        assertEquals(
            111L,
            withLegacyTimestamps.copy(vlessSavedProfiles = emptyList(), vlessActiveProfileId = "")
                .lastVlessScanEpochMsForContext(viaPreTunnel = false)
        )

        val cidrSpecs = VlessCleanIpScanner.parseCustomInputSpecs("104.18.22.0/24:2083, 172.64.10.5", 443, 10)
        assertTrue(cidrSpecs.any { it.host.startsWith("104.18.22.") && it.port == 2083 })
        assertTrue(cidrSpecs.any { it.host == "172.64.10.5" && it.port == 443 })
    }

    @Test
    fun `VlessCleanIpScanner finds fastest Clean IP Direct and through authenticated Pre-VLESS Tunnel`() {
        fun startMockVlessNode(delayMs: Long): ServerSocket {
            val srv = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
            Thread({
                while (!srv.isClosed) {
                    val sock = try {
                        srv.accept()
                    } catch (_: Throwable) {
                        break
                    }
                    Thread({
                        sock.use { s ->
                            val bin = BufferedInputStream(s.getInputStream(), 8_192)
                            val bout = s.getOutputStream()
                            val reqLine = readHttpLine(bin) ?: return@use
                            if (!reqLine.startsWith("GET ")) return@use
                            var secKey = ""
                            while (true) {
                                val h = readHttpLine(bin) ?: break
                                if (h.isEmpty()) break
                                if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                    secKey = h.substringAfter(':').trim()
                                }
                            }
                            if (delayMs > 0L) Thread.sleep(delayMs)
                            val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                            bout.write(
                                (
                                    "HTTP/1.1 101 Switching Protocols\r\n" +
                                        "Upgrade: websocket\r\n" +
                                        "Connection: Upgrade\r\n" +
                                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                                    ).toByteArray(Charsets.ISO_8859_1)
                            )
                            bout.flush()
                            val accum = ByteArrayOutputStream()
                            var replied = false
                            while (!replied) {
                                val frame = try {
                                    readClientWsFrame(bin)
                                } catch (_: Throwable) {
                                    null
                                } ?: break
                                when (frame.first) {
                                    0x09 -> {
                                        val p = frame.second
                                        val pong = ByteArray(2 + p.size)
                                        pong[0] = 0x8A.toByte()
                                        pong[1] = (p.size and 0x7f).toByte()
                                        if (p.isNotEmpty()) System.arraycopy(p, 0, pong, 2, p.size)
                                        bout.write(pong)
                                        bout.flush()
                                    }
                                    0x08 -> break
                                    0x00, 0x01, 0x02 -> {
                                        accum.write(frame.second)
                                        val rawBytes = accum.toByteArray()
                                        if (rawBytes.size > 20 &&
                                            String(rawBytes, Charsets.ISO_8859_1).contains("\r\n\r\n")
                                        ) {
                                            if (delayMs > 0L) Thread.sleep(delayMs)
                                            val httpResp =
                                                "HTTP/1.1 204 No Content\r\n\r\n".toByteArray(Charsets.US_ASCII)
                                            val vlessReply = ByteArray(2 + httpResp.size)
                                            System.arraycopy(httpResp, 0, vlessReply, 2, httpResp.size)
                                            writeServerWsBinary(bout, vlessReply)
                                            replied = true
                                        }
                                    }
                                }
                            }
                            if (replied) {
                                sock.soTimeout = 400
                                while (true) {
                                    val tail = try {
                                        readClientWsFrame(bin)
                                    } catch (_: Throwable) {
                                        null
                                    } ?: break
                                    if (tail.first == 0x08) break
                                }
                            }
                        }
                    }).apply { isDaemon = true; start() }
                }
            }).apply { isDaemon = true; start() }
            return srv
        }

        val slowNode = startMockVlessNode(delayMs = 160L)
        val fastNode = startMockVlessNode(delayMs = 1L)

        // Start an authenticated mock pre-VLESS SOCKS5 tunnel. The scanner and the live engine
        // must both propagate these credentials; an unauthenticated probe is rejected here.
        val upstreamAuth = ShroudlySocksAuth(
            user = "a1b2c3d4",
            pass = "0123456789abcdef0123456789abcdef"
        )
        val tunnelHits = AtomicInteger(0)
        val mockPreTunnel = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        Thread({
            while (!mockPreTunnel.isClosed) {
                val c = try {
                    mockPreTunnel.accept()
                } catch (_: Throwable) {
                    break
                }
                Thread({
                    c.use { client ->
                        val cin = client.getInputStream()
                        val cout = client.getOutputStream()
                        val ver = cin.read()
                        if (ver != 0x05) return@use
                        val nMethods = cin.read()
                        val methods = cin.readNBytes(nMethods)
                        if (methods.none { it.toInt() == 0x02 }) {
                            cout.write(byteArrayOf(0x05, 0xff.toByte()))
                            cout.flush()
                            return@use
                        }
                        cout.write(byteArrayOf(0x05, 0x02))
                        cout.flush()
                        val authVersion = cin.read()
                        val userLen = cin.read()
                        val user = String(cin.readNBytes(userLen), Charsets.UTF_8)
                        val passLen = cin.read()
                        val pass = String(cin.readNBytes(passLen), Charsets.UTF_8)
                        if (authVersion != 0x01 || user != upstreamAuth.user || pass != upstreamAuth.pass) {
                            cout.write(byteArrayOf(0x01, 0x01))
                            cout.flush()
                            return@use
                        }
                        cout.write(byteArrayOf(0x01, 0x00))
                        cout.flush()
                        val hdr = cin.readNBytes(4)
                        if (hdr.size < 4 || hdr[1].toInt() != 0x01) return@use
                        val dstHost = when (hdr[3].toInt() and 0xff) {
                            0x01 -> InetAddress.getByAddress(cin.readNBytes(4)).hostAddress!!
                            0x03 -> String(cin.readNBytes(cin.read()), Charsets.US_ASCII)
                            else -> return@use
                        }
                        val portBytes = cin.readNBytes(2)
                        val dstPort = ((portBytes[0].toInt() and 0xff) shl 8) or (portBytes[1].toInt() and 0xff)
                        val up = Socket(Proxy.NO_PROXY)
                        try {
                            up.connect(InetSocketAddress(dstHost, dstPort), 1_500)
                        } catch (_: Throwable) {
                            cout.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                            cout.flush()
                            return@use
                        }
                        tunnelHits.incrementAndGet()
                        cout.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                        cout.flush()
                        val t = Thread({
                            runCatching { up.getInputStream().copyTo(cout); cout.flush() }
                            runCatching { client.shutdownOutput() }
                        }).apply { isDaemon = true; start() }
                        runCatching { cin.copyTo(up.getOutputStream()); up.getOutputStream().flush() }
                        runCatching { up.shutdownOutput() }
                        t.join(1_500)
                        runCatching { up.close() }
                    }
                }).apply { isDaemon = true; start() }
            }
        }).apply { isDaemon = true; start() }

        try {
            val baseUri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@127.0.0.1:${slowNode.localPort}" +
                "?encryption=none&security=none&type=ws&path=%2Fws#TestScan"
            val cfg = VlessWsConfig.parse(baseUri).getOrThrow()
            val customTargets = "127.0.0.1:${slowNode.localPort}, 127.0.0.1:${fastNode.localPort}"

            // Verify built-in Multi-CDN + Multi-Port candidate planner generates full pool
            val fullPlan = VlessCleanIpScanner.buildCandidatePlan(
                config = cfg,
                deepMode = true,
                poolScope = VlessCleanPoolScope.MULTI_CDN_PRO,
                multiPort = true,
                customRaw = customTargets
            )
            assertTrue("Expected >= 64 candidates in deep Multi-CDN plan, got ${fullPlan.size}", fullPlan.size >= 64)
            assertTrue(fullPlan.any { it.providerTag == "Cloudflare" })
            assertTrue(fullPlan.any { it.providerTag == "Fastly" })

            // 1. Direct Pre-Connect Scan (`upstreamSocksPort = 0`): picks fastNode without touching pre-tunnel
            val directScan = VlessCleanIpScanner.runScan(
                config = cfg,
                upstreamSocksPort = 0,
                routeLabel = "Direct ISP",
                deepMode = false,
                multiPort = false,
                customRaw = customTargets,
                includeBuiltInPools = false
            )
            assertTrue(directScan.completed)
            assertFalse(directScan.viaTunnel)
            assertEquals("127.0.0.1:${fastNode.localPort}", directScan.bestEndpoint)
            assertEquals(0, tunnelHits.get())

            // 2a. Omitting credentials cannot accidentally fall back to an unauthenticated probe.
            val rejectedScan = VlessCleanIpScanner.runScan(
                config = cfg,
                upstreamSocksPort = mockPreTunnel.localPort,
                routeLabel = "Authenticated Aether Tunnel",
                deepMode = false,
                multiPort = false,
                customRaw = customTargets,
                includeBuiltInPools = false
            )
            assertTrue(rejectedScan.hits.isEmpty())
            assertEquals(0, tunnelHits.get())

            // 2b. Post-Tunnel In-Tunnel Scan routes authenticated probes through the established
            // pre-VLESS tunnel and picks fastNode.
            val tunnelScan = VlessCleanIpScanner.runScan(
                config = cfg,
                upstreamSocksPort = mockPreTunnel.localPort,
                upstreamSocksAuth = upstreamAuth,
                routeLabel = "Aether Tunnel",
                deepMode = false,
                multiPort = false,
                customRaw = customTargets,
                includeBuiltInPools = false
            )
            assertTrue(tunnelScan.completed)
            assertTrue(tunnelScan.viaTunnel)
            assertEquals("127.0.0.1:${fastNode.localPort}", tunnelScan.bestEndpoint)
            assertTrue(tunnelHits.get() >= 2)

            // 3. Live hot-swap verification on VlessWsEngineSession
            val session = VlessWsEngineSession(
                config = cfg,
                shroudlyFrontPort = mockPreTunnel.localPort,
                upstreamSocksAuth = upstreamAuth
            )
            session.updateCleanEndpointOverride(tunnelScan.bestEndpoint)
            assertEquals("127.0.0.1" to fastNode.localPort, session.resolvedDialTarget())
        } finally {
            runCatching { slowNode.close() }
            runCatching { fastNode.close() }
            runCatching { mockPreTunnel.close() }
        }
    }

    @Test
    fun `cloud feed sync updates disk internal pool enforces verified TLS and auto falls back to internal pool`() {
        val sampleCsv = (
            "\uFEFFIP,cf-meta-ip,端口,速度(Mbps),CF归属国,机房,TCP延迟(ms),TLS延迟(ms)\r\n" +
                "127.0.0.1,127.0.0.1,443,99.9,DE,FRA,1,1\r\n" +
                "192.168.1.10,192.168.1.10,443,99.9,DE,FRA,1,1\r\n" +
                "141.147.34.132,141.147.34.132,443,89.1,DE,FRA,21.0,45.0\r\n" +
                "141.147.34.133,141.147.34.133,443,88.0,DE,FRA,22.0,46.0\r\n" +
                "141.147.34.134,141.147.34.134,443,87.0,DE,FRA,23.0,47.0\r\n" +
                "141.147.34.135,141.147.34.135,443,86.0,DE,FRA,24.0,48.0\r\n" +
                "80.211.207.26,80.211.207.26,8443,72.4,NL,AMS,19.0,39.0\r\n" +
                "217.154.34.234,217.154.34.234,2053,61.2,GB,LHR,28.0,52.0\r\n"
            )

        // 1. CSV parsing: rejects loopback/private IPs, handles UTF-8 BOM + CRLF, caps /24 subnet to max 3
        val (validTotal, rankedEntries) = VlessCleanIpScanner.parseFeedCsv(sampleCsv, maxEntries = 20)
        assertEquals(6, validTotal)
        assertEquals(5, rankedEntries.size) // 4th node in 141.147.34.0/24:443 capped by /24 diversity!
        assertFalse(rankedEntries.any { it.ip == "127.0.0.1" || it.ip.startsWith("192.168.") })

        // 2. Real HTTP Cloud Sync -> updates persistent on-disk internal pool (`vless_clean_pool_v1.json`)
        val tempDir = java.nio.file.Files.createTempDirectory("arena-vless-pool-test").toFile()
        val feedServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        Thread({
            while (!feedServer.isClosed) {
                val client = runCatching { feedServer.accept() }.getOrNull() ?: break
                Thread({
                    client.use { sock ->
                        val inp = sock.getInputStream()
                        val requestLine = readHttpLine(inp).orEmpty()
                        while (true) {
                            val line = readHttpLine(inp) ?: break
                            if (line.isEmpty()) break
                        }
                        val path = requestLine.split(' ').getOrNull(1).orEmpty()
                        val bodyBytes = sampleCsv.toByteArray(Charsets.UTF_8)
                        val output = sock.getOutputStream()
                        when (path) {
                            "/redirect.csv" -> output.write(
                                "HTTP/1.1 302 Found\r\nLocation: /result.csv\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .toByteArray(Charsets.US_ASCII)
                            )
                            "/loop.csv" -> output.write(
                                "HTTP/1.1 302 Found\r\nLocation: /loop.csv\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .toByteArray(Charsets.US_ASCII)
                            )
                            "/truncated.csv" -> {
                                output.write(
                                    "HTTP/1.1 200 OK\r\nContent-Length: ${bodyBytes.size + 50}\r\nConnection: close\r\n\r\n"
                                        .toByteArray(Charsets.US_ASCII)
                                )
                                output.write(bodyBytes)
                            }
                            "/oversize.csv" -> output.write(
                                "HTTP/1.1 200 OK\r\nContent-Length: ${768 * 1024 + 1}\r\nConnection: close\r\n\r\n"
                                    .toByteArray(Charsets.US_ASCII)
                            )
                            "/chunked.csv" -> {
                                output.write(
                                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                                        .toByteArray(Charsets.US_ASCII)
                                )
                                output.write("${bodyBytes.size.toString(16)}\r\n".toByteArray(Charsets.US_ASCII))
                                output.write(bodyBytes.copyOf(bodyBytes.size / 2))
                            }
                            else -> {
                                output.write(
                                    ("HTTP/1.1 200 OK\r\n" +
                                        "Content-Type: text/csv; charset=utf-8\r\n" +
                                        "Content-Length: ${bodyBytes.size}\r\n" +
                                        "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII)
                                )
                                output.write(bodyBytes)
                            }
                        }
                        output.flush()
                    }
                }).apply { isDaemon = true; start() }
            }
        }).apply { isDaemon = true; start() }

        try {
            val feedUrl = "http://127.0.0.1:${feedServer.localPort}/result.csv"
            val synced = VlessCleanIpScanner.syncPoolFromCloud(
                filesDir = tempDir,
                feedUrl = feedUrl
            ).getOrThrow()
            assertEquals(6, synced.totalSourceCount)
            assertEquals(5, synced.entries.size)
            assertTrue(java.io.File(tempDir, VlessCleanIpScanner.POOL_CACHE_FILENAME).isFile)

            val redirected = VlessCleanIpScanner.syncPoolFromCloud(
                filesDir = tempDir,
                feedUrl = "http://127.0.0.1:${feedServer.localPort}/redirect.csv"
            ).getOrThrow()
            assertEquals(5, redirected.entries.size)
            assertTrue(
                VlessCleanIpScanner.syncPoolFromCloud(
                    tempDir,
                    "http://127.0.0.1:${feedServer.localPort}/loop.csv"
                ).isFailure
            )
            assertTrue(
                VlessCleanIpScanner.syncPoolFromCloud(
                    tempDir,
                    "http://127.0.0.1:${feedServer.localPort}/truncated.csv"
                ).isFailure
            )
            assertTrue(
                VlessCleanIpScanner.syncPoolFromCloud(
                    tempDir,
                    "http://127.0.0.1:${feedServer.localPort}/oversize.csv"
                ).isFailure
            )
            assertTrue(
                VlessCleanIpScanner.syncPoolFromCloud(
                    tempDir,
                    "http://127.0.0.1:${feedServer.localPort}/chunked.csv"
                ).isFailure
            )

            // Shut down cloud server to simulate GitHub blocked / offline!
            feedServer.close()

            // Force stale timestamp on disk so `loadOrSyncFeedPool` attempts network sync, fails cleanly,
            // and seamlessly returns our saved internal pool from disk!
            val staleCache = synced.copy(updatedAtEpochMs = 1_000L)
            VlessCleanIpScanner.saveCachedPool(tempDir, staleCache)

            val fallbackLoaded = VlessCleanIpScanner.loadOrSyncFeedPool(
                filesDir = tempDir,
                cloudFeedEnabled = true,
                feedUrl = feedUrl,
                upstreamSocksPort = 0
            )
            assertEquals(5, fallbackLoaded.entries.size)
            assertTrue(fallbackLoaded.entries.any { it.ip == "80.211.207.26" && it.colo == "AMS" })

            // 3. Security Guard: plaintext (`security=none`) or `allowInsecure=1` NEVER receives ProxyIPs!
            val plainCfg = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:80?security=none&type=ws#Plain"
            ).getOrThrow()
            val insecureTlsCfg = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443?security=tls&allowInsecure=1&sni=edge.example.com&type=ws#Insec"
            ).getOrThrow()
            val verifiedTlsCfg = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443?security=tls&sni=edge.example.com&type=ws#Verified"
            ).getOrThrow()

            val plainPlan = VlessCleanIpScanner.buildCandidatePlan(
                config = plainCfg,
                deepMode = true,
                feedEntries = fallbackLoaded.entries
            )
            val insecurePlan = VlessCleanIpScanner.buildCandidatePlan(
                config = insecureTlsCfg,
                deepMode = true,
                feedEntries = fallbackLoaded.entries
            )
            assertFalse(plainPlan.any { it.providerTag.startsWith("ProxyIP") })
            assertFalse(insecurePlan.any { it.providerTag.startsWith("ProxyIP") })

            // Verified TLS includes ProxyIPs and prioritizes matching `preferredColo = "AMS"` first!
            val verifiedPlan = VlessCleanIpScanner.buildCandidatePlan(
                config = verifiedTlsCfg,
                deepMode = false,
                multiPort = true,
                feedEntries = fallbackLoaded.entries,
                preferredColo = "AMS"
            )
            val firstProxyCandidate = verifiedPlan.first { it.providerTag.startsWith("ProxyIP") }
            assertEquals("80.211.207.26", firstProxyCandidate.host)
            assertEquals(8443, firstProxyCandidate.port)
            assertEquals("ProxyIP NL/AMS", firstProxyCandidate.providerTag)

            // Wave-2 `internalOnlyFallbackWave = true` builds pure internal Anycast pool with 0 ProxyIPs!
            val wave2InternalPlan = VlessCleanIpScanner.buildCandidatePlan(
                config = verifiedTlsCfg,
                deepMode = false,
                multiPort = true,
                feedEntries = emptyList(),
                internalOnlyFallbackWave = true
            )
            assertFalse(wave2InternalPlan.any { it.providerTag.startsWith("ProxyIP") })
            assertTrue(wave2InternalPlan.any { it.providerTag == "Cloudflare" })
        } finally {
            runCatching { feedServer.close() }
            tempDir.deleteRecursively()
        }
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

    private fun readClientWsFrame(input: InputStream): Pair<Int, ByteArray>? {
        while (true) {
            val b0 = input.read()
            if (b0 < 0) return null
            val b1 = input.read()
            if (b1 < 0) throw EOFException()
            val opcode = b0 and 0x0f
            val masked = (b1 and 0x80) != 0
            var len = (b1 and 0x7f)
            if (len == 126) {
                len = (input.read() shl 8) or input.read()
            }
            val mask = if (masked) input.readNBytes(4) else ByteArray(4)
            val body = input.readNBytes(len)
            if (masked) ShroudlyNative.wsXorMask(body, 0, body.size, mask)
            if (opcode == 0x0A) continue // Ignore client Pong reply to our server Ping!
            return opcode to body
        }
    }

    private fun writeServerWsBinary(out: OutputStream, data: ByteArray) {
        out.write(0x82)
        if (data.size <= 125) {
            out.write(data.size)
        } else {
            out.write(126)
            out.write((data.size ushr 8) and 0xff)
            out.write(data.size and 0xff)
        }
        out.write(data)
        out.flush()
    }

    @Test
    fun `Warm Keep-Alive trace probe measures 1-RTT stream ping instead of cold handshake latency`() {
        val srv = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        try {
            Thread({
                srv.accept().use { s ->
                    s.tcpNoDelay = true
                    val inp = BufferedInputStream(s.getInputStream())
                    val out = s.getOutputStream()
                    var reqIdx = 0
                    while (true) {
                        val line = readHttpLine(inp) ?: break
                        if (line.isEmpty()) continue
                        var wantClose = false
                        while (true) {
                            val h = readHttpLine(inp) ?: break
                            if (h.isEmpty()) break
                            if (h.contains("close", ignoreCase = true)) wantClose = true
                        }
                        reqIdx++
                        // Simulate a 360ms cold initial route setup on Request #1,
                        // followed by true 15ms 1-RTT latency on warm Keep-Alive Request #2 & #3!
                        if (reqIdx == 1) {
                            Thread.sleep(360L)
                            val body = "fl=29f1\nip=104.28.198.44\nloc=DE\ncolo=FRA\nwarp=on\n"
                            val chunkHex = body.toByteArray().size.toString(16)
                            val resp = "HTTP/1.1 200 OK\r\n" +
                                "Transfer-Encoding: chunked\r\n" +
                                "Connection: keep-alive\r\n\r\n" +
                                "$chunkHex\r\n$body\r\n0\r\n\r\n"
                            out.write(resp.toByteArray(Charsets.ISO_8859_1))
                            out.flush()
                        } else {
                            Thread.sleep(15L)
                            val body = "ip=104.28.198.44\nloc=DE\ncolo=FRA\nwarp=on\n"
                            val bytes = body.toByteArray(Charsets.UTF_8)
                            val connHdr = if (wantClose) "close" else "keep-alive"
                            val resp = "HTTP/1.1 200 OK\r\n" +
                                "Content-Length: ${bytes.size}\r\n" +
                                "Connection: $connHdr\r\n\r\n$body"
                            out.write(resp.toByteArray(Charsets.ISO_8859_1))
                            out.flush()
                            if (wantClose) break
                        }
                    }
                }
            }, "mock-keepalive-trace").apply { isDaemon = true; start() }

            Socket().use { cli ->
                cli.tcpNoDelay = true
                cli.connect(InetSocketAddress("127.0.0.1", srv.localPort), 3_000)
                cli.soTimeout = 3_000
                val res = com.arena.vpn.service.ArenaVpnService.executeKeepAliveTraceProbe(
                    inp = cli.getInputStream(),
                    out = cli.getOutputStream(),
                    hostHeader = "one.one.one.one"
                )
                assertEquals("104.28.198.44", res.ip)
                assertEquals("DE", res.country)
                assertEquals("FRA", res.colo)
                assertTrue(res.warp)
                assertTrue(
                    "Expected warm 1-RTT ping (< 120ms) instead of cold 360ms setup, got ${res.rttMs}ms",
                    res.rttMs in 10L..120L
                )
            }
        } finally {
            runCatching { srv.close() }
        }
    }

    @Test
    fun `ClientHelloSplitSocket delegates all Conscrypt Socket option getters and setters cleanly`() {
        val srv = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        try {
            val accepted = Thread {
                runCatching { srv.accept().use { Thread.sleep(150L) } }
            }.apply { isDaemon = true; start() }

            val raw = Socket()
            raw.connect(InetSocketAddress("127.0.0.1", srv.localPort), 2_000)
            ClientHelloSplitSocket(raw, "edge.example.com").use { split ->
                assertTrue(split.isConnected)
                assertFalse(split.isClosed)
                split.tcpNoDelay = true
                assertTrue(split.tcpNoDelay)
                split.keepAlive = true
                assertTrue(split.keepAlive)
                assertTrue(split.receiveBufferSize > 0)
                assertTrue(split.sendBufferSize > 0)
                split.receiveBufferSize = 32_768
                split.sendBufferSize = 32_768
                assertTrue(split.soLinger >= -1)
                assertFalse(split.oobInline)
                val reuse = split.reuseAddress
                val tc = split.trafficClass
                assertTrue(tc >= 0 || reuse || !reuse)
                split.shutdownOutput()
                split.shutdownInput()
            }
            accepted.join(1_000L)
        } finally {
            runCatching { srv.close() }
        }
    }

    @Test
    fun `Smart Wi-Fi Modem Guard paces Direct VLESS scanner while keeping Mobile Data and In-Tunnel full concurrency`() {
        // Cellular / In-Tunnel (wifiModemGuard = false): full 10 / 14 concurrency
        assertEquals(10, VlessCleanIpScanner.computeWaveConcurrency(deepMode = false, totalCandidates = 26, wifiModemGuard = false))
        assertEquals(14, VlessCleanIpScanner.computeWaveConcurrency(deepMode = true, totalCandidates = 64, wifiModemGuard = false))

        // Direct Wi-Fi (wifiModemGuard = true): CPE-fix router-safe 2 / 3 concurrency (was 5/7, capped for 2048-slot CPE)
        assertEquals(2, VlessCleanIpScanner.computeWaveConcurrency(deepMode = false, totalCandidates = 26, wifiModemGuard = true))
        assertEquals(3, VlessCleanIpScanner.computeWaveConcurrency(deepMode = true, totalCandidates = 64, wifiModemGuard = true))
        assertEquals(2, VlessCleanIpScanner.computeWaveConcurrency(deepMode = false, totalCandidates = 3, wifiModemGuard = true))

        // ShroudlyChainPlanner Aether bridge steps keep BALANCED on Wi-Fi (CPE fix: no BALANCED→TURBO upscale)
        val settings = GlobalSettings()
        val activeProf = ArenaProfile(id = "p1", name = "Default")
        val cellBridgeSteps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = activeProf,
            shroudlyFrontPort = 0,
            wifiModemGuard = false
        )
        val wifiBridgeSteps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = activeProf,
            shroudlyFrontPort = 0,
            wifiModemGuard = true
        )
        val cellWg = cellBridgeSteps.first { it.id == "direct_aether_wg_noize" }
        val wifiWg = wifiBridgeSteps.first { it.id == "direct_aether_wg_noize" }
        assertEquals(ScanMode.BALANCED, cellWg.candidateProfile.scanMode)
        // CPE fix: BALANCED stays BALANCED on Wi-Fi (previously remapped to TURBO, now capped)
        assertEquals(ScanMode.BALANCED, wifiWg.candidateProfile.scanMode)
        assertEquals(NoizeProfile.LIGHT, wifiWg.candidateProfile.noizeProfile)
    }

    @Test
    fun `BUG-2026-001 long unidirectional download survives uplink silence with WS Ping keepalive and reclaims true idle streams`() {
        val pingFramesReceived = AtomicInteger(0)
        val mockVlessServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val serverPort = mockVlessServer.localPort

        val serverThread = Thread({
            while (!mockVlessServer.isClosed) {
                val accepted = try {
                    mockVlessServer.accept()
                } catch (_: Throwable) {
                    break
                }
                Thread({
                    accepted.use { raw ->
                        raw.soTimeout = 4_000
                        val bin = BufferedInputStream(raw.getInputStream())
                        val bout = raw.getOutputStream()
                        val writeGuard = Any()

                        val reqLine = readHttpLine(bin) ?: return@use
                        if (!reqLine.startsWith("GET /ws HTTP/1.1")) return@use
                        var secKey = ""
                        while (true) {
                            val h = readHttpLine(bin) ?: break
                            if (h.isEmpty()) break
                            if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                secKey = h.substringAfter(':').trim()
                            }
                        }
                        val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                        val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n"
                        synchronized(writeGuard) {
                            bout.write(resp.toByteArray(Charsets.ISO_8859_1))
                            bout.flush()
                        }

                        val firstFrame = readClientWsFrame(bin) ?: return@use
                        if (firstFrame.first == 0x08) return@use
                        val bIn = ByteArrayInputStream(firstFrame.second)
                        assertEquals(0, bIn.read())
                        bIn.skip(16)
                        val addons = bIn.read()
                        if (addons > 0) bIn.skip(addons.toLong())
                        val cmd = bIn.read()
                        val dstPort = (bIn.read() shl 8) or bIn.read()
                        val atyp = bIn.read()
                        val dstHost = when (atyp) {
                            1 -> "${bIn.read()}.${bIn.read()}.${bIn.read()}.${bIn.read()}"
                            2 -> {
                                val l = bIn.read()
                                String(bIn.readNBytes(l), Charsets.US_ASCII)
                            }
                            else -> "ipv6"
                        }
                        if (cmd != VlessWire.CMD_TCP || dstPort <= 0) return@use

                        // Concurrently watch incoming client WS frames and answer Ping (0x09) with Pong (0x0A)
                        val pingWatcher = Thread {
                            while (!raw.isClosed) {
                                val fr = try {
                                    readClientWsFrame(bin)
                                } catch (_: Throwable) {
                                    null
                                } ?: break
                                if (fr.first == 0x09) {
                                    pingFramesReceived.incrementAndGet()
                                    synchronized(writeGuard) {
                                        runCatching {
                                            val payload = fr.second
                                            val pong = ByteArray(2 + payload.size)
                                            pong[0] = 0x8A.toByte()
                                            pong[1] = (payload.size and 0x7f).toByte()
                                            if (payload.isNotEmpty()) {
                                                System.arraycopy(payload, 0, pong, 2, payload.size)
                                            }
                                            bout.write(pong)
                                            bout.flush()
                                        }
                                    }
                                } else if (fr.first == 0x08) {
                                    break
                                }
                            }
                        }.apply { isDaemon = true; start() }

                        if (dstHost == "download.example.com") {
                            // Stream 6 chunks across ~450 ms (> 5x socketPollTimeoutMs=80ms!) while client sends 0 bytes
                            synchronized(writeGuard) {
                                writeServerWsBinary(bout, byteArrayOf(0x00, 0x00))
                            }
                            for (chunkIdx in 1..6) {
                                Thread.sleep(85L)
                                val chunkBytes = "CHUNK-$chunkIdx|".toByteArray(Charsets.UTF_8)
                                synchronized(writeGuard) {
                                    writeServerWsBinary(bout, chunkBytes)
                                }
                            }
                            synchronized(writeGuard) {
                                bout.write(byteArrayOf(0x88.toByte(), 0x00))
                                bout.flush()
                            }
                        } else if (dstHost == "idle.example.com") {
                            // Send VLESS response header only, then stay completely silent on payload
                            synchronized(writeGuard) {
                                writeServerWsBinary(bout, byteArrayOf(0x00, 0x00))
                            }
                            pingWatcher.join(2_500L)
                        } else {
                            // E2E probe (`connectivitycheck.gstatic.com:80` / `cp.cloudflare.com:80`)
                            val probeReply = byteArrayOf(0x00, 0x00) +
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII)
                            synchronized(writeGuard) {
                                writeServerWsBinary(bout, probeReply)
                                bout.write(byteArrayOf(0x88.toByte(), 0x00))
                                bout.flush()
                            }
                        }
                        pingWatcher.join(500L)
                    }
                }).apply { isDaemon = true; start() }
            }
        }, "mock-vless-longdl").apply { isDaemon = true; start() }

        val uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@127.0.0.1:$serverPort?security=none&type=ws&path=%2Fws#LongDl"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            shroudlyFrontPort = 0,
            cleanEndpointOverride = "127.0.0.1:$serverPort",
            socketPollTimeoutMs = 80,
            streamMaxIdleMs = 480L
        )

        try {
            val localPort = session.start(
                listenHost = "127.0.0.1",
                preferredPort = 0,
                requireSocksAuth = false
            ).getOrThrow()

            // 1. Long unidirectional download WITHOUT client shutdownOutput() must receive 100% of chunks + emit WS Ping!
            Socket(Proxy.NO_PROXY).use { dlSock ->
                dlSock.connect(InetSocketAddress("127.0.0.1", localPort), 2_000)
                dlSock.soTimeout = 3_000
                ShroudlySocks5Client.connect(dlSock, "download.example.com", 443, null)
                dlSock.getOutputStream().write("GET /video.mp4 HTTP/1.1\r\n\r\n".toByteArray(Charsets.UTF_8))
                dlSock.getOutputStream().flush()
                // Deliberately keep client output stream OPEN (silent uplink, active downlink)
                val fullBody = String(dlSock.getInputStream().readBytes(), Charsets.UTF_8)
                assertEquals("CHUNK-1|CHUNK-2|CHUNK-3|CHUNK-4|CHUNK-5|CHUNK-6|", fullBody)
            }
            assertTrue(
                "Session must emit RFC 6455 Ping keepalives during silent-uplink downloads",
                pingFramesReceived.get() >= 2
            )

            // 2. Truly idle stream (zero uplink + zero downlink bytes, even with Pong replies) must expire cleanly
            Socket(Proxy.NO_PROXY).use { idleSock ->
                idleSock.connect(InetSocketAddress("127.0.0.1", localPort), 2_000)
                idleSock.soTimeout = 2_000
                ShroudlySocks5Client.connect(idleSock, "idle.example.com", 443, null)
                idleSock.getOutputStream().write("HELLO".toByteArray(Charsets.UTF_8))
                idleSock.getOutputStream().flush()
                val eof = idleSock.getInputStream().read()
                assertEquals("Truly idle stream must close after streamMaxIdleMs", -1, eof)
            }
            Thread.sleep(60L)
            assertEquals("Worker pool must reclaim closed stream slots", 0, session.activeStreams.get())

            // 3. Roaming link reset (`BUG-2026-004`) keeps local listener alive for immediate reconnect
            session.onPhysicalNetworkChanged()
            assertTrue(session.isRunning)
            assertTrue(session.verifyHandshakeRttMs().isSuccess)
        } finally {
            session.stop()
            runCatching { mockVlessServer.close() }
            serverThread.join(1_000L)
        }
    }

    @Test
    fun `FIX-02 BUG-2026-009 SOCKS5 UDP ASSOCIATE relays multiple datagrams in parallel without head-of-line blocking`() {
        val mockVlessServer = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        val serverPort = mockVlessServer.localPort
        val activeUdpOnServer = AtomicInteger(0)
        val peakParallelUdp = AtomicInteger(0)

        val serverThread = Thread({
            while (!mockVlessServer.isClosed) {
                val accepted = try {
                    mockVlessServer.accept()
                } catch (_: Throwable) {
                    break
                }
                Thread({
                    accepted.use { raw ->
                        raw.soTimeout = 4_000
                        val bin = BufferedInputStream(raw.getInputStream())
                        val bout = raw.getOutputStream()

                        val reqLine = readHttpLine(bin) ?: return@use
                        if (!reqLine.startsWith("GET /ws HTTP/1.1")) return@use
                        var secKey = ""
                        while (true) {
                            val h = readHttpLine(bin) ?: break
                            if (h.isEmpty()) break
                            if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                secKey = h.substringAfter(':').trim()
                            }
                        }
                        val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                        val hs = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n"
                        bout.write(hs.toByteArray(Charsets.ISO_8859_1))
                        bout.flush()

                        val firstFrame = readClientWsFrame(bin) ?: return@use
                        if (firstFrame.first == 0x08) return@use
                        val bIn = ByteArrayInputStream(firstFrame.second)
                        assertEquals(0, bIn.read())
                        bIn.skip(16)
                        val addons = bIn.read()
                        if (addons > 0) bIn.skip(addons.toLong())
                        val cmd = bIn.read()
                        val dstPort = (bIn.read() shl 8) or bIn.read()
                        val atyp = bIn.read()
                        if (atyp == 1) bIn.skip(4) else if (atyp == 2) bIn.skip(bIn.read().toLong())
                        if (cmd != VlessWire.CMD_UDP || dstPort <= 0) return@use

                        val uLen = (bIn.read() shl 8) or bIn.read()
                        val udpReq = bIn.readNBytes(uLen)

                        val cur = activeUdpOnServer.incrementAndGet()
                        while (true) {
                            val prev = peakParallelUdp.get()
                            if (cur <= prev || peakParallelUdp.compareAndSet(prev, cur)) break
                        }
                        try {
                            Thread.sleep(220L)
                            val echo = ("ACK:" + String(udpReq, Charsets.UTF_8)).toByteArray(Charsets.UTF_8)
                            val vlessUdpResp = ByteArray(2 + 2 + echo.size)
                            vlessUdpResp[2] = ((echo.size ushr 8) and 0xff).toByte()
                            vlessUdpResp[3] = (echo.size and 0xff).toByte()
                            System.arraycopy(echo, 0, vlessUdpResp, 4, echo.size)
                            writeServerWsBinary(bout, vlessUdpResp)
                            bout.write(byteArrayOf(0x88.toByte(), 0x00))
                            bout.flush()
                        } finally {
                            activeUdpOnServer.decrementAndGet()
                        }
                    }
                }).apply { isDaemon = true; start() }
            }
        }, "mock-vless-udp-parallel").apply { isDaemon = true; start() }

        val uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@127.0.0.1:$serverPort?security=none&type=ws&path=%2Fws#UdpPar"
        val session = VlessWsEngineSession(
            config = VlessWsConfig.parse(uri).getOrThrow(),
            cleanEndpointOverride = "127.0.0.1:$serverPort"
        )

        try {
            val socksPort = session.start("127.0.0.1", 0, requireSocksAuth = false).getOrThrow()
            Socket(Proxy.NO_PROXY).use { ctrl ->
                ctrl.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
                ctrl.soTimeout = 3_000
                val cout = ctrl.getOutputStream()
                val cin = ctrl.getInputStream()
                cout.write(byteArrayOf(0x05, 0x01, 0x00))
                cout.flush()
                assertEquals(0x05, cin.read())
                assertEquals(0x00, cin.read())

                // Request UDP ASSOCIATE (`CMD = 0x03`)
                cout.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                cout.flush()
                val assocReply = ByteArray(10)
                var off = 0
                while (off < 10) {
                    val n = cin.read(assocReply, off, 10 - off)
                    assertTrue(n > 0)
                    off += n
                }
                assertEquals(0x00, assocReply[1].toInt() and 0xff)
                val relayUdpPort = ((assocReply[8].toInt() and 0xff) shl 8) or (assocReply[9].toInt() and 0xff)
                assertTrue(relayUdpPort in 1..65535)

                DatagramSocket().use { clientUdp ->
                    clientUdp.soTimeout = 2_500
                    val hostBytes = "dns.example.org".toByteArray(Charsets.US_ASCII)
                    val startedMs = System.currentTimeMillis()
                    for (i in 1..4) {
                        val payload = "Q$i".toByteArray(Charsets.UTF_8)
                        val dgram = ByteArray(4 + 1 + hostBytes.size + 2 + payload.size)
                        dgram[3] = 0x03
                        dgram[4] = hostBytes.size.toByte()
                        System.arraycopy(hostBytes, 0, dgram, 5, hostBytes.size)
                        val pIdx = 5 + hostBytes.size
                        dgram[pIdx] = 0x00
                        dgram[pIdx + 1] = 53
                        System.arraycopy(payload, 0, dgram, pIdx + 2, payload.size)
                        clientUdp.send(
                            DatagramPacket(dgram, dgram.size, InetAddress.getByName("127.0.0.1"), relayUdpPort)
                        )
                    }

                    val received = HashSet<String>()
                    val rBuf = ByteArray(512)
                    repeat(4) {
                        val rPkt = DatagramPacket(rBuf, rBuf.size)
                        clientUdp.receive(rPkt)
                        val text = String(rBuf, 0, rPkt.length, Charsets.ISO_8859_1)
                        val marker = text.indexOf("ACK:Q")
                        assertTrue("Expected ACK:Q* in UDP datagram, got: $text", marker >= 0)
                        received += text.substring(marker, marker + 6)
                    }
                    val elapsedMs = System.currentTimeMillis() - startedMs
                    assertEquals(setOf("ACK:Q1", "ACK:Q2", "ACK:Q3", "ACK:Q4"), received)
                    assertTrue(
                        "Expected genuine server-side parallel UDP handling (>=2 concurrent), got ${peakParallelUdp.get()}",
                        peakParallelUdp.get() >= 2
                    )
                    assertTrue(
                        "4 x 220ms UDP queries must complete in parallel (<800ms vs 880ms+ sequential), took ${elapsedMs}ms",
                        elapsedMs < 800L
                    )
                }
            }
        } finally {
            session.stop()
            runCatching { mockVlessServer.close() }
            serverThread.join(1_000L)
        }
    }

    @Test
    fun `FIX-02 BUG-2026-010 and BUG-2026-011 VLESS session enforces ir direct bypass AdBlock rules TLS SNI extraction and dedicated HTTP proxy port`() {
        // 1. Verify RFC 6066 TLS ClientHello SNI extraction for raw-IP sockets
        val sampleClientHello = buildSyntheticTlsClientHello("bpm.shaparak.ir")
        assertEquals("bpm.shaparak.ir", VlessWsEngineSession.extractTlsSni(sampleClientHello))

        val directOrigin = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val mockVlessServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val directHits = AtomicInteger(0)
        val vlessHits = AtomicInteger(0)

        val directThread = Thread({
            while (!directOrigin.isClosed) {
                val c = try { directOrigin.accept() } catch (_: Throwable) { break }
                Thread({
                    c.use { s ->
                        directHits.incrementAndGet()
                        val r = s.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                        while (r.readLine()?.isNotEmpty() == true) { /* drain */ }
                        val body = "DIRECT-IR-BANK-OK"
                        val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                        s.getOutputStream().write(resp.toByteArray(Charsets.ISO_8859_1))
                        s.getOutputStream().flush()
                    }
                }).apply { isDaemon = true; start() }
            }
        }, "mock-direct-ir").apply { isDaemon = true; start() }

        val vlessThread = Thread({
            while (!mockVlessServer.isClosed) {
                val accepted = try { mockVlessServer.accept() } catch (_: Throwable) { break }
                Thread({
                    accepted.use { raw ->
                        raw.soTimeout = 4_000
                        val bin = BufferedInputStream(raw.getInputStream())
                        val bout = raw.getOutputStream()
                        val reqLine = readHttpLine(bin) ?: return@use
                        if (!reqLine.startsWith("GET /ws HTTP/1.1")) return@use
                        var secKey = ""
                        while (true) {
                            val h = readHttpLine(bin) ?: break
                            if (h.isEmpty()) break
                            if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                secKey = h.substringAfter(':').trim()
                            }
                        }
                        val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                        bout.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                        bout.flush()

                        val firstFrame = readClientWsFrame(bin) ?: return@use
                        if (firstFrame.first == 0x08) return@use
                        vlessHits.incrementAndGet()
                        val body = "TUNNELED-VIA-VLESS"
                        val httpResp = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                        writeServerWsBinary(bout, byteArrayOf(0x00, 0x00) + httpResp.toByteArray(Charsets.ISO_8859_1))
                        bout.write(byteArrayOf(0x88.toByte(), 0x00))
                        bout.flush()
                    }
                }).apply { isDaemon = true; start() }
            }
        }, "mock-vless-routing").apply { isDaemon = true; start() }

        val matcher = ShroudlyAdBlocker.buildMatcherFromLines(
            lines = sequenceOf("||ads.blocked-sdk.example^"),
            includeBuiltins = true
        )
        val freeHttpCandidate = ServerSocket(0).use { it.localPort }
        val uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@127.0.0.1:${mockVlessServer.localPort}?security=none&type=ws&path=%2Fws#Routing"
        val protectedCount = AtomicInteger(0)
        val session = VlessWsEngineSession(
            config = VlessWsConfig.parse(uri).getOrThrow(),
            cleanEndpointOverride = "127.0.0.1:${mockVlessServer.localPort}",
            bypassDomesticIr = true,
            directDomains = setOf("custom-direct.example"),
            adBlockMatcher = { host -> matcher.isBlocked(host) },
            protectDirectSocket = { protectedCount.incrementAndGet() }
        )

        try {
            val socksPort = session.start(
                listenHost = "127.0.0.1",
                preferredPort = 0,
                requireSocksAuth = true,
                httpProxyPort = freeHttpCandidate
            ).getOrThrow()
            val httpPort = session.boundHttpPort
            assertTrue("Dedicated HTTP proxy port must bind alongside authenticated SOCKS5", httpPort > 0 && httpPort != socksPort)
            assertNotNull(session.sessionAuth)

            // 2. AdBlock rejection over dedicated HTTP proxy port (`0` VLESS WS connections opened!)
            Socket(Proxy.NO_PROXY).use { adClient ->
                adClient.connect(InetSocketAddress("127.0.0.1", httpPort), 2_000)
                adClient.soTimeout = 2_000
                adClient.getOutputStream().write(
                    "GET http://ads.blocked-sdk.example/banner.js HTTP/1.1\r\nHost: ads.blocked-sdk.example\r\nConnection: close\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                adClient.getOutputStream().flush()
                val resp = String(adClient.getInputStream().readBytes(), Charsets.ISO_8859_1)
                assertTrue("Expected 403 Forbidden for blocked ad host, got: $resp", resp.startsWith("HTTP/1.1 403"))
            }
            assertEquals(1L, session.adBlockedCount.get())
            assertEquals(0, vlessHits.get())

            // 3. `.ir` domestic bypass on raw-IP socket via HTTP `Host: bpm.shaparak.ir` header over authenticated SOCKS5!
            Socket(Proxy.NO_PROXY).use { irClient ->
                irClient.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
                irClient.soTimeout = 3_000
                ShroudlySocks5Client.connect(irClient, "127.0.0.1", directOrigin.localPort, session.sessionAuth)
                irClient.getOutputStream().write(
                    "GET /pay HTTP/1.1\r\nHost: bpm.shaparak.ir\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
                )
                irClient.getOutputStream().flush()
                val resp = String(irClient.getInputStream().readBytes(), Charsets.ISO_8859_1)
                assertTrue("Expected direct `.ir` origin response, got: $resp", resp.contains("DIRECT-IR-BANK-OK"))
            }
            assertEquals(1L, session.domesticBypassCount.get())
            assertEquals(1, directHits.get())
            assertEquals("Direct `.ir` socket must invoke protectDirectSocket to avoid tun0 loop", 1, protectedCount.get())
            assertEquals("`.ir` traffic must NOT traverse VLESS server", 0, vlessHits.get())

            // 4. Foreign traffic over dedicated unauthenticated `httpPort` routes through VLESS cleanly
            Socket(Proxy.NO_PROXY).use { foreignClient ->
                foreignClient.connect(InetSocketAddress("127.0.0.1", httpPort), 2_000)
                foreignClient.soTimeout = 3_000
                foreignClient.getOutputStream().write(
                    "GET http://foreign.example.com/hello HTTP/1.1\r\nHost: foreign.example.com\r\nConnection: close\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                foreignClient.getOutputStream().flush()
                val resp = String(foreignClient.getInputStream().readBytes(), Charsets.ISO_8859_1)
                assertTrue("Expected VLESS tunneled response over dedicated HTTP port, got: $resp", resp.contains("TUNNELED-VIA-VLESS"))
            }
            assertEquals(1, vlessHits.get())
        } finally {
            session.stop()
            runCatching { directOrigin.close() }
            runCatching { mockVlessServer.close() }
            directThread.join(1_000L)
            vlessThread.join(1_000L)
        }
    }

    @Test
    fun `BUG-2026-014 rejects malformed RFC 6455 HTTP 101 upgrade headers`() {
        fun expectHandshakeFailure(rawHttpResponse: String) {
            val out = ByteArrayOutputStream()
            val inp = ByteArrayInputStream(rawHttpResponse.toByteArray(Charsets.ISO_8859_1))
            val failed = runCatching {
                VlessWebSocketConnection.performClientUpgrade(
                    rawInput = inp,
                    rawOutput = out,
                    hostHeader = "edge.example.com",
                    requestPath = "/ws",
                    onCloseUnderlying = {}
                )
            }
            assertTrue("Expected handshake failure for:\n$rawHttpResponse", failed.isFailure)
            assertTrue(failed.exceptionOrNull() is IOException)
        }

        // 1. Missing Sec-WebSocket-Accept header (previously bypassed when absent!)
        expectHandshakeFailure(
            "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n\r\n"
        )

        // 2. Missing Upgrade: websocket token
        expectHandshakeFailure(
            "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: h2c\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        )

        // 3. Missing Connection: Upgrade token
        expectHandshakeFailure(
            "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: keep-alive\r\n" +
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        )

        // 4. Unsolicited Sec-WebSocket-Extensions tested on live key-matched handshake
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            server.accept().use { raw ->
                val bin = BufferedInputStream(raw.getInputStream())
                val bout = raw.getOutputStream()
                var secKey = ""
                while (true) {
                    val h = readHttpLine(bin) ?: break
                    if (h.isEmpty()) break
                    if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                        secKey = h.substringAfter(':').trim()
                    }
                }
                val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: keep-alive\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: $accept\r\n" +
                    "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
                bout.write(resp.toByteArray(Charsets.ISO_8859_1))
                bout.flush()
            }
        }.apply { isDaemon = true; start() }
        try {
            Socket("127.0.0.1", server.localPort).use { cli ->
                cli.soTimeout = 3_000
                val res = runCatching {
                    VlessWebSocketConnection.performClientUpgrade(
                        rawInput = cli.getInputStream(),
                        rawOutput = cli.getOutputStream(),
                        hostHeader = "edge.example.com",
                        requestPath = "/ws",
                        onCloseUnderlying = { runCatching { cli.close() } }
                    )
                }
                assertTrue(res.isFailure)
                assertTrue(res.exceptionOrNull() is IOException)
            }
        } finally {
            runCatching { server.close() }
            t.join(1_000L)
        }
    }

    @Test
    fun `BUG-2026-014 enforces RFC 6455 RSV control-frame and fragmentation invariants`() {
        fun runRawServerFrames(framesAfterHandshake: ByteArray): Result<ByteArray> = runCatching {
            val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
            val serverThread = Thread {
                runCatching {
                    server.accept().use { raw ->
                        val bin = BufferedInputStream(raw.getInputStream())
                        val bout = raw.getOutputStream()
                        var secKey = ""
                        while (true) {
                            val h = readHttpLine(bin) ?: break
                            if (h.isEmpty()) break
                            if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                secKey = h.substringAfter(':').trim()
                            }
                        }
                        val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                        val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Connection: keep-alive\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n"
                        bout.write(resp.toByteArray(Charsets.ISO_8859_1))
                        bout.write(framesAfterHandshake)
                        bout.flush()
                    }
                }
            }.apply { isDaemon = true; start() }

            try {
                Socket("127.0.0.1", server.localPort).use { cli ->
                    cli.soTimeout = 3_000
                    val ws = VlessWebSocketConnection.performClientUpgrade(
                        rawInput = cli.getInputStream(),
                        rawOutput = cli.getOutputStream(),
                        hostHeader = "edge.example.com",
                        requestPath = "/ws",
                        onCloseUnderlying = { runCatching { cli.close() } }
                    )
                    ws.use { conn ->
                        val acc = ByteArrayOutputStream()
                        val buf = ByteArray(64)
                        while (true) {
                            val n = conn.payloadInputStream.read(buf)
                            if (n < 0) break
                            acc.write(buf, 0, n)
                        }
                        acc.toByteArray()
                    }
                }
            } finally {
                runCatching { server.close() }
                serverThread.join(1_000L)
            }
        }

        // 1. Non-zero RSV1 bit (0x80 | 0x40 | 0x02 = 0xC2) -> rejected
        val rsvRes = runRawServerFrames(byteArrayOf(0xC2.toByte(), 0x02, 0x11, 0x22))
        assertTrue(rsvRes.isFailure)
        assertTrue(rsvRes.exceptionOrNull() is IOException)

        // 2. Fragmented Ping control frame (FIN=0, opcode=0x09 -> 0x09) -> rejected
        val fragPingRes = runRawServerFrames(byteArrayOf(0x09, 0x02, 'h'.code.toByte(), 'i'.code.toByte()))
        assertTrue(fragPingRes.isFailure)
        assertTrue(fragPingRes.exceptionOrNull() is IOException)

        // 3. Oversized Ping control frame (FIN=1, opcode=0x09, lenIndicator=126 -> 130 bytes) -> rejected
        val oversizedPing = ByteArray(4 + 130).apply {
            this[0] = 0x89.toByte()
            this[1] = 126.toByte()
            this[2] = 0x00
            this[3] = 130.toByte()
        }
        val overPingRes = runRawServerFrames(oversizedPing)
        assertTrue(overPingRes.isFailure)
        assertTrue(overPingRes.exceptionOrNull() is IOException)

        // 4. Illegal 1-byte Close payload (FIN=1, opcode=0x08, len=1) -> rejected
        val badCloseRes = runRawServerFrames(byteArrayOf(0x88.toByte(), 0x01, 0x03))
        assertTrue(badCloseRes.isFailure)
        assertTrue(badCloseRes.exceptionOrNull() is IOException)

        // 5. Unexpected Continuation frame (opcode=0x00 when no message open) -> rejected
        val unexpectedContRes = runRawServerFrames(byteArrayOf(0x80.toByte(), 0x01, 0x41))
        assertTrue(unexpectedContRes.isFailure)
        assertTrue(unexpectedContRes.exceptionOrNull() is IOException)

        // 6. New Binary frame (opcode=0x02) interleaved before FIN of open message -> rejected
        val interleavedDataRes = runRawServerFrames(
            byteArrayOf(
                0x02, 0x02, 'A'.code.toByte(), 'B'.code.toByte(), // Binary, FIN=0
                0x82.toByte(), 0x02, 'C'.code.toByte(), 'D'.code.toByte() // Illegal new Binary before FIN!
            )
        )
        assertTrue(interleavedDataRes.isFailure)
        assertTrue(interleavedDataRes.exceptionOrNull() is IOException)

        // 7. Valid fragmented Binary message with an injected Ping control frame in the middle + clean 2-byte Close!
        val validFragmented = byteArrayOf(
            0x02, 0x03, 'A'.code.toByte(), 'R'.code.toByte(), 'E'.code.toByte(), // Binary, FIN=0 ("ARE")
            0x89.toByte(), 0x02, 'o'.code.toByte(), 'k'.code.toByte(), // Injected Ping ("ok") mid-fragment!
            0x00, 0x00, // Empty continuation frame, FIN=0
            0x80.toByte(), 0x02, 'N'.code.toByte(), 'A'.code.toByte(), // Final continuation, FIN=1 ("NA")
            0x88.toByte(), 0x02, 0x03, 0xE8.toByte() // Valid 2-byte Close (status 1000)
        )
        val okBytes = runRawServerFrames(validFragmented).getOrThrow()
        assertEquals("ARENA", String(okBytes, Charsets.US_ASCII))
    }

    @Test
    fun `LN-15 VlessWsEngineSession isUsablePublicEndpointIp rejects Iran IPv6 sinkholes and bogons`() {
        fun check(ip: String): Boolean =
            VlessWsEngineSession.isUsablePublicEndpointIp(InetAddress.getByName(ip))

        assertFalse(check("2001:4188:2:600::1"))
        assertFalse(check("2001:4188:2:600:10:10:34:36"))
        assertFalse(check("::ffff:10.10.34.35"))
        assertFalse(check("::ffff:100.64.1.2"))
        assertFalse(check("fd00:dead:beef::1"))
        assertFalse(check("fe80::1"))
        assertFalse(check("100::1"))
        assertFalse(check("2001:db8::42"))
        assertFalse(check("2001:2::1"))

        assertTrue(check("2606:4700::6810:84e5"))
        assertTrue(check("2a06:98c1:3120::1"))
        assertTrue(check("2001:4188:2:601::1"))
    }

    @Test
    fun `LN-09 TlsRecordSplitMode defaults to AUTO_ADAPTIVE and randomizes intra-SNI fallback splits`() {
        val baseUri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@104.16.132.229:443?security=tls&type=ws&sni=worker.pages.dev"
        assertEquals(
            TlsRecordSplitMode.AUTO_ADAPTIVE,
            VlessWsConfig.parse("$baseUri#Auto").getOrThrow().tlsRecordSplitMode
        )
        assertEquals(
            TlsRecordSplitMode.NEVER_SPLIT,
            VlessWsConfig.parse("$baseUri&tlsSplit=never#Never").getOrThrow().tlsRecordSplitMode
        )
        assertEquals(
            TlsRecordSplitMode.ALWAYS_SPLIT,
            VlessWsConfig.parse("$baseUri&tlsSplit=always#Always").getOrThrow().tlsRecordSplitMode
        )

        // Verify adaptive winner cache lifecycle
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
        assertFalse(VlessWsEngineSession.shouldStartWithSplitTls("worker.pages.dev", TlsRecordSplitMode.AUTO_ADAPTIVE, 1_000L))
        assertTrue(VlessWsEngineSession.shouldStartWithSplitTls("worker.pages.dev", TlsRecordSplitMode.ALWAYS_SPLIT, 1_000L))
        assertFalse(VlessWsEngineSession.shouldStartWithSplitTls("worker.pages.dev", TlsRecordSplitMode.NEVER_SPLIT, 1_000L))

        // Record split winner -> subsequent dials start with split until TTL expiry or failure
        VlessWsEngineSession.recordAdaptiveTlsOutcome("worker.pages.dev", usedSplit = true, succeeded = true, nowEpochMs = 1_000L)
        assertTrue(VlessWsEngineSession.shouldStartWithSplitTls("worker.pages.dev", TlsRecordSplitMode.AUTO_ADAPTIVE, 5_000L))
        // Expired after 15m TTL -> resets back to unsplit-first
        assertFalse(VlessWsEngineSession.shouldStartWithSplitTls("worker.pages.dev", TlsRecordSplitMode.AUTO_ADAPTIVE, 1_000L + 16 * 60_000L))

        // Randomized intra-SNI split: across 32 splits, never leaks full SNI and produces >1 distinct record size
        val sni = "cloudflare-worker.example.com"
        val ch = buildSyntheticTlsClientHello(sni)
        val firstLengths = HashSet<Int>()
        repeat(32) {
            val split = VlessWsEngineSession.splitTlsClientHelloRecord(ch, 0, ch.size, sni)
            assertNotNull(split)
            val (r1, r2) = split!!
            firstLengths += r1.size
            assertFalse(String(r1, Charsets.ISO_8859_1).contains(sni))
            assertFalse(String(r2, Charsets.ISO_8859_1).contains(sni))
        }
        assertTrue("Expected randomized intra-SNI split lengths, got $firstLengths", firstLengths.size > 1)
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
    }

    @Test
    fun `abortOutboundProbes suppresses LN-09 adaptive TLS fallback retry and scanner cancel emits terminal state`() {
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
        val acceptedCount = AtomicInteger(0)
        val connectedLatch = java.util.concurrent.CountDownLatch(1)
        val releaseServerLatch = java.util.concurrent.CountDownLatch(1)
        ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { server ->
            val port = server.localPort
            val serverThread = Thread {
                while (!server.isClosed) {
                    val sock = runCatching { server.accept() }.getOrNull() ?: break
                    acceptedCount.incrementAndGet()
                    connectedLatch.countDown()
                    // Hold TCP open without sending ServerHello until abortOutboundProbes closes client socket
                    runCatching { releaseServerLatch.await(3, java.util.concurrent.TimeUnit.SECONDS) }
                    runCatching { sock.close() }
                }
            }.apply { isDaemon = true; start() }

            val uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@127.0.0.1:$port?security=tls&type=ws&sni=abort-check.pages.dev#AbortTest"
            val cfg = VlessWsConfig.parse(uri).getOrThrow()
            val session = VlessWsEngineSession(config = cfg)
            val candidate = VlessDialCandidate(
                dialHost = "127.0.0.1",
                dialPort = port,
                tlsSni = "abort-check.pages.dev",
                label = "test"
            )

            val probeResRef = java.util.concurrent.atomic.AtomicReference<Result<Pair<Long, Long>>>()
            val probeThread = Thread {
                probeResRef.set(runCatching { session.measureCandidateForScanner(candidate, timeoutMs = 3_000) })
            }.apply { start() }

            assertTrue("Expected initial outbound TLS dial", connectedLatch.await(2, java.util.concurrent.TimeUnit.SECONDS))
            Thread.sleep(40L)
            session.abortOutboundProbes()
            probeThread.join(2_500)
            releaseServerLatch.countDown()
            runCatching { server.close() }
            serverThread.join(1_000)

            assertEquals("Aborted TLS dial must NOT retry alternate LN-09 split leg", 1, acceptedCount.get())
            assertTrue(probeResRef.get()?.isFailure == true)
            assertFalse(
                "Local probe abort must not poison adaptive TLS cache",
                VlessWsEngineSession.shouldStartWithSplitTls("abort-check.pages.dev", TlsRecordSplitMode.AUTO_ADAPTIVE)
            )
        }

        // Verify VlessCleanIpScanner.runScan emits terminal running=false progress on cancelFlag
        val cfg = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@104.16.132.229:443?security=tls&type=ws&sni=worker.pages.dev#CancelScan"
        ).getOrThrow()
        val callbacks = java.util.concurrent.CopyOnWriteArrayList<VlessCleanScanState>()
        val cancelFlag = AtomicBoolean(true)
        val result = VlessCleanIpScanner.runScan(
            config = cfg,
            cloudFeedEnabled = false,
            includeBuiltInPools = false,
            customRaw = "104.16.132.229:443",
            cancelFlag = cancelFlag,
            onProgress = { callbacks.add(it) }
        )
        assertFalse(result.running)
        assertEquals("cancelled", result.error)
        assertEquals(1, callbacks.size)
        assertFalse(callbacks.last().running)
        assertEquals("cancelled", callbacks.last().error)
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
    }

    @Test
    fun ln19JvlessSchemeSwapsWireVersionByte0x78AndPreservesSchemeOnRewrite() {
        val rawJvless = "jvless://11111111-2222-3333-4444-555555555555@edge.example.com:443?type=ws&security=tls&sni=cdn.example.com&path=%2Fws%3Fed%3D2048#Lantern-JVLESS"
        assertTrue(VlessWsConfig.isVlessUri(rawJvless))

        val cfg = VlessWsConfig.parse(rawJvless).getOrThrow()
        assertTrue(cfg.isJvless)
        assertEquals(VlessWire.VERSION_JVLESS, cfg.wireVersion)
        assertEquals(0x78, cfg.wireVersion.toInt() and 0xff)
        assertEquals("JVLESS•WS+TLS 0-RTT", cfg.summaryBadge())

        val reqHdr = VlessWire.encodeRequestHeader(
            uuidBytes = cfg.uuidBytes,
            command = VlessWire.CMD_TCP,
            targetHost = "1.1.1.1",
            targetPort = 443,
            wireVersion = cfg.wireVersion
        )
        assertEquals(0x78, reqHdr[0].toInt() and 0xff)

        // Response header accepts 0x78 for jvless:// and rejects mismatched 0x00
        val okIn = java.io.ByteArrayInputStream(byteArrayOf(0x78, 0x00, 'O'.code.toByte()))
        assertTrue(VlessWire.consumeResponseHeader(okIn, VlessWire.VERSION_JVLESS))
        assertEquals('O'.code, okIn.read())

        val mismatchIn = java.io.ByteArrayInputStream(byteArrayOf(0x00, 0x00))
        assertTrue(runCatching { VlessWire.consumeResponseHeader(mismatchIn, VlessWire.VERSION_JVLESS) }.isFailure)

        // Clean-IP rewrite preserves `jvless://` scheme
        val rewritten = VlessWsConfig.rewriteUriWithCleanEndpoint(rawJvless, "104.16.132.229:2053").getOrThrow()
        assertTrue(rewritten.startsWith("jvless://"))
        val reparsed = VlessWsConfig.parse(rewritten).getOrThrow()
        assertTrue(reparsed.isJvless)
        assertEquals("104.16.132.229", reparsed.serverAddress)
        assertEquals(2053, reparsed.serverPort)
        assertEquals("cdn.example.com", reparsed.effectiveSni())
    }

    /**
     * LN-31: the embedded desync choice must survive a URI rebuild.
     *
     * The editor writes the user's selection by rewriting `?desync=` on the profile's URI, so
     * this round trip is the whole persistence path. `rewriteUriWithCleanEndpoint` also copies
     * every query parameter forward, which is what keeps the choice alive when the scanner later
     * stamps a Clean IP onto the same profile.
     */
    @Test
    fun `LN-31 desync selection round-trips through rebuildUri and survives a Clean IP rewrite`() {
        val base = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443" +
            "?type=ws&security=tls&sni=edge.example.com&path=%2Fws#Node1"

        // Absent by default: every profile that never opted in keeps its old behaviour.
        assertFalse(VlessWsConfig.parse(base).getOrThrow().usesEmbeddedDesync)

        // A preset index is written and read back as a preset, not as a DSL string.
        val withPreset = VlessWsConfig.rebuildUri(base, desyncOverride = "5").getOrThrow()
        val presetCfg = VlessWsConfig.parse(withPreset).getOrThrow()
        assertTrue("a preset must count as embedded desync", presetCfg.usesEmbeddedDesync)
        assertEquals(5, presetCfg.desyncPreset)
        assertEquals("", presetCfg.desyncDsl)

        // Auto survives sharing as a distinct choice, rather than being mistaken for custom DSL.
        val withAuto = VlessWsConfig.rebuildUri(base, desyncOverride = "auto").getOrThrow()
        val autoCfg = VlessWsConfig.parse(withAuto).getOrThrow()
        assertTrue(autoCfg.usesEmbeddedDesync)
        assertTrue(autoCfg.desyncAuto)
        assertEquals(-1, autoCfg.desyncPreset)
        assertEquals("", autoCfg.desyncDsl)
        val autoAfterCleanRewrite = VlessWsConfig.parse(
            VlessWsConfig.rewriteUriWithCleanEndpoint(withAuto, "104.16.132.229:443").getOrThrow()
        ).getOrThrow()
        assertTrue("Clean-IP rewrites must preserve Auto", autoAfterCleanRewrite.desyncAuto)

        // A DSL string is written and read back as free text.
        val withDsl = VlessWsConfig.rebuildUri(base, desyncOverride = "tlsrec(midsld),fake(sni_end,ttl=5)")
            .getOrThrow()
        val dslCfg = VlessWsConfig.parse(withDsl).getOrThrow()
        assertTrue(dslCfg.usesEmbeddedDesync)
        assertEquals(-1, dslCfg.desyncPreset)
        assertEquals("tlsrec(midsld),fake(sni_end,ttl=5)", dslCfg.desyncDsl)

        // Off removes the key entirely rather than writing `desync=off`, so a shared URI stays
        // clean for clients that do not understand it.
        for (off in listOf("", "off", "OFF", "  ")) {
            val cleared = VlessWsConfig.rebuildUri(withPreset, desyncOverride = off).getOrThrow()
            assertFalse("`$off` must disable embedded desync", VlessWsConfig.parse(cleared).getOrThrow().usesEmbeddedDesync)
            assertFalse("`$off` must not leave a desync key behind", cleared.contains("desync"))
        }

        // null means "do not touch", like every other override.
        val untouched = VlessWsConfig.rebuildUri(withPreset, desyncOverride = null).getOrThrow()
        assertEquals(5, VlessWsConfig.parse(untouched).getOrThrow().desyncPreset)

        // And the Clean-IP rewrite the scanner performs must not drop the choice.
        val rewritten = VlessWsConfig.rewriteUriWithCleanEndpoint(withDsl, "104.18.2.161:443").getOrThrow()
        val rewrittenCfg = VlessWsConfig.parse(rewritten).getOrThrow()
        assertEquals("104.18.2.161", rewrittenCfg.serverAddress)
        assertEquals("tlsrec(midsld),fake(sni_end,ttl=5)", rewrittenCfg.desyncDsl)
    }

    @Test
    fun `LN-31 Auto learns only a sent preset with a verified upgrade and scopes by network`() {
        val memory = VlessDesyncAutoMemoryStore(ttlMs = 1_000L)
        val order = intArrayOf(0, 36, 33)
        val wifiKey = "wifi-fingerprint:target"
        val cellularKey = "cell-fingerprint:target"

        assertEquals(0, memory.beginTrial(wifiKey, order, nowMs = 100L) ?: -1)
        memory.finishTrial(
            key = wifiKey,
            preset = 0,
            strategyOrder = order,
            firstFlightApplied = true,
            verifiedWebSocketUpgrade = false,
            retryableTransportFailure = true,
            nowMs = 200L
        )
        assertNull("a failed trial is not a learned winner", memory.learnedPreset(wifiKey, nowMs = 201L))
        assertEquals("failure advances to the native ladder's next candidate", 36,
            memory.beginTrial(wifiKey, order, preferLearned = false, nowMs = 300L) ?: -1)

        memory.finishTrial(
            key = wifiKey,
            preset = 36,
            strategyOrder = order,
            firstFlightApplied = false,
            verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false,
            nowMs = 400L
        )
        assertNull("classic fallback success is not evidence for the native preset", memory.learnedPreset(wifiKey, nowMs = 401L))
        assertEquals(0, memory.beginTrial(cellularKey, order, nowMs = 402L) ?: -1)
        memory.finishTrial(
            key = wifiKey,
            preset = 36,
            strategyOrder = order,
            firstFlightApplied = true,
            verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false,
            nowMs = 500L
        )
        assertEquals(36, memory.learnedPreset(wifiKey, nowMs = 501L))
        assertNull("a different network must not inherit the Wi-Fi winner", memory.learnedPreset(cellularKey, nowMs = 501L))
        assertEquals("the verified winner is tried first", 36, memory.beginTrial(wifiKey, order, nowMs = 600L) ?: -1)
        assertNull("winner expires after its lease", memory.learnedPreset(wifiKey, nowMs = 1_501L))
    }

    @Test
    fun `LN-31 Auto does not reuse a learned winner when physical network scope is unknown`() {
        val config = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443" +
                "?type=ws&security=tls&sni=edge.example.com&path=%2Fws"
        ).getOrThrow()
        val firstDialKey = VlessDesyncAutoMemory.keyFor(VlessNetworkScope.UNKNOWN_SCOPE, config)
        val nextDialKey = VlessDesyncAutoMemory.keyFor(VlessNetworkScope.UNKNOWN_SCOPE, config)
        assertNotEquals("an unidentified physical link must not share Auto learning across dials", firstDialKey, nextDialKey)
    }

    @Test
    fun `VLESS Clean endpoint cache expires forgets and isolates route and network scopes`() {
        val memory = VlessCleanEndpointMemoryStore(
            ttlMs = 1_000L,
            maxNetworkScopes = 2,
            maxEntries = 8,
            maxEndpointsPerEntry = 2
        )
        val direct = VlessEndpointCacheKey("network-a", "target", viaPreTunnel = false)
        val tunneled = direct.copy(viaPreTunnel = true)
        val otherNetwork = direct.copy(networkScope = "network-b")
        memory.remember(direct, listOf("203.0.113.10:443" to 45L, "203.0.113.11:443" to 70L), nowMs = 100L)
        memory.remember(tunneled, listOf("203.0.113.12:443" to 80L), nowMs = 100L)

        assertEquals(listOf("203.0.113.10:443", "203.0.113.11:443"),
            memory.candidates(direct, nowMs = 200L).map { it.endpoint })
        assertEquals(emptyList<VlessCachedEndpoint>(), memory.candidates(otherNetwork, nowMs = 200L))
        memory.forget(direct, "203.0.113.10:443", nowMs = 300L)
        assertEquals(listOf("203.0.113.11:443"), memory.candidates(direct, nowMs = 301L).map { it.endpoint })
        assertEquals("route type is isolated", listOf("203.0.113.12:443"),
            memory.candidates(tunneled, nowMs = 301L).map { it.endpoint })
        assertTrue("expired entries must not leak into another scan", memory.candidates(direct, nowMs = 1_101L).isEmpty())

        val invalidClockMemory = VlessCleanEndpointMemoryStore(ttlMs = 1_000L)
        val invalidClockKey = VlessEndpointCacheKey("network-c", "target-c", viaPreTunnel = false)
        invalidClockMemory.remember(invalidClockKey, listOf("203.0.113.20:443" to 40L), nowMs = 0L)
        assertTrue("an entry with an invalid verification timestamp is never reusable",
            invalidClockMemory.candidates(invalidClockKey, nowMs = 100L).isEmpty())
        invalidClockMemory.remember(invalidClockKey, listOf("203.0.113.21:443" to 42L), nowMs = 100L)
        assertTrue("an invalid read clock must not make entries look fresh",
            invalidClockMemory.candidates(invalidClockKey, nowMs = 0L).isEmpty())
        assertEquals("a later valid clock can still reuse the unexpired entry",
            "203.0.113.21:443", invalidClockMemory.candidates(invalidClockKey, nowMs = 101L).single().endpoint)
    }

    @Test
    fun `Wave 3 OOB_SLICE JVLESS rebuildUri and IPv6 AAAA Clean DNS reject TIC poison`() {
        assertEquals(TlsRecordSplitMode.OOB_SLICE, TlsRecordSplitMode.fromParam("oob"))
        assertEquals(TlsRecordSplitMode.OOB_SLICE, TlsRecordSplitMode.fromParam("oob.0,0"))
        assertEquals("oob", TlsRecordSplitMode.OOB_SLICE.toParamValue())

        val baseUri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@edge.example.com:443?type=ws&security=tls&sni=edge.example.com&path=%2Fws#Node1"
        val upgraded = VlessWsConfig.rebuildUri(
            rawUri = baseUri,
            isJvlessOverride = true,
            tlsRecordSplitOverride = TlsRecordSplitMode.OOB_SLICE,
            sniOverride = "sni.mci-worker.dev",
            wsHostOverride = "host.mci-worker.dev",
            wsPathOverride = "/v59",
            serverAddressOverride = "2606:4700::6810:85e5",
            serverPortOverride = 2053
        ).getOrThrow()
        assertTrue(upgraded.startsWith("jvless://"))
        val cfg = VlessWsConfig.parse(upgraded).getOrThrow()
        assertTrue(cfg.isJvless)
        assertEquals(TlsRecordSplitMode.OOB_SLICE, cfg.tlsRecordSplitMode)
        assertEquals("2606:4700::6810:85e5", cfg.serverAddress)
        assertEquals(2053, cfg.serverPort)
        assertEquals("sni.mci-worker.dev", cfg.sni)
        assertEquals("host.mci-worker.dev", cfg.wsHost)
        assertEquals("/v59", cfg.wsPath)

        // Build synthetic DNS AAAA response containing Iran TIC 2001:4188:2:600::10 first, then clean Cloudflare 2606:4700::6810:85e5
        val q = VlessWsEngineSession.buildDnsRecordQuery("worker.example.com", VlessWsEngineSession.DNS_TYPE_AAAA)
        val resp = ByteArrayOutputStream()
        resp.write(q[0].toInt() and 0xff)
        resp.write(q[1].toInt() and 0xff)
        resp.write(0x81); resp.write(0x80) // standard response, NOERROR
        resp.write(0x00); resp.write(0x01) // QDCOUNT = 1
        resp.write(0x00); resp.write(0x02) // ANCOUNT = 2
        resp.write(0x00); resp.write(0x00)
        resp.write(0x00); resp.write(0x00)
        resp.write(q, 12, q.size - 12) // echo question

        fun writeAaaaAnswer(ipv6Literal: String) {
            resp.write(0xc0); resp.write(0x0c) // pointer to question name
            resp.write(0x00); resp.write(28) // TYPE = AAAA (28)
            resp.write(0x00); resp.write(0x01) // CLASS = IN
            resp.write(0x00); resp.write(0x00); resp.write(0x00); resp.write(0x3c) // TTL = 60
            resp.write(0x00); resp.write(16) // RDLENGTH = 16
            resp.write(InetAddress.getByName(ipv6Literal).address)
        }
        writeAaaaAnswer("2001:4188:2:600::10") // Poisoned Iran TIC IPv6!
        writeAaaaAnswer("2606:4700::6810:85e5") // Clean Cloudflare IPv6!

        val respBytes = resp.toByteArray()
        val cleanV6 = VlessWsEngineSession.parseFirstCleanIpRecord(
            respBytes,
            respBytes.size,
            q[0],
            q[1],
            VlessWsEngineSession.DNS_TYPE_AAAA
        )
        assertEquals("2606:4700:0:0:0:0:6810:85e5".let { InetAddress.getByName(it).hostAddress?.substringBefore('%') }, cleanV6)

        // Verify IPv6 Clean IP Scanner candidate generation
        val ipv6Plan = VlessCleanIpScanner.buildCandidatePlan(
            config = cfg,
            deepMode = false,
            includeIpv6 = true
        )
        assertTrue(ipv6Plan.any { it.providerTag == "Cloudflare IPv6" && it.endpointString().startsWith("[") })
    }

    private fun buildSyntheticTlsClientHello(sni: String): ByteArray {
        val hostBytes = sni.toByteArray(Charsets.US_ASCII)
        // server_name extension (0x0000)
        val sniListLen = 1 + 2 + hostBytes.size
        val extDataLen = 2 + sniListLen
        val ext = ByteArrayOutputStream()
        ext.write(0x00); ext.write(0x00) // type = server_name (0)
        ext.write((extDataLen ushr 8) and 0xff); ext.write(extDataLen and 0xff)
        ext.write((sniListLen ushr 8) and 0xff); ext.write(sniListLen and 0xff)
        ext.write(0x00) // name_type = host_name (0)
        ext.write((hostBytes.size ushr 8) and 0xff); ext.write(hostBytes.size and 0xff)
        ext.write(hostBytes)
        val extBytes = ext.toByteArray()

        val chBody = ByteArrayOutputStream()
        chBody.write(0x03); chBody.write(0x03) // TLS 1.2 legacy_version
        chBody.write(ByteArray(32) { 0x11 }) // random
        chBody.write(0x00) // session_id len = 0
        chBody.write(0x00); chBody.write(0x02); chBody.write(0x13); chBody.write(0x01) // 1 cipher suite
        chBody.write(0x01); chBody.write(0x00) // compression methods = null
        chBody.write((extBytes.size ushr 8) and 0xff); chBody.write(extBytes.size and 0xff)
        chBody.write(extBytes)
        val bodyBytes = chBody.toByteArray()

        val hs = ByteArrayOutputStream()
        hs.write(0x01) // ClientHello
        hs.write((bodyBytes.size ushr 16) and 0xff)
        hs.write((bodyBytes.size ushr 8) and 0xff)
        hs.write(bodyBytes.size and 0xff)
        hs.write(bodyBytes)
        val hsBytes = hs.toByteArray()

        val rec = ByteArrayOutputStream()
        rec.write(0x16); rec.write(0x03); rec.write(0x01)
        rec.write((hsBytes.size ushr 8) and 0xff); rec.write(hsBytes.size and 0xff)
        rec.write(hsBytes)
        return rec.toByteArray()
    }

    @Test
    fun `cellular AETHER_TO_VLESS prioritizes TCP MASQUE H2, honors cached protocol, and caps tunnel scan concurrency`() {
        val mciSlot = CachedNetworkSlot(
            networkHash = "ea269efc",
            networkLabel = "Mobile • MCI",
            bestEndpoints = listOf(
                CachedEndpointEntry(
                    endpoint = "[2606:4700:d0::a29f:c001]:443",
                    protocol = AetherProtocol.MASQUE_H2,
                    rttMs = 148L,
                    lastSuccessEpochMs = 1_000L
                )
            )
        )
        val settings = GlobalSettings(
            engineMode = CoreEngineMode.VLESS_ENGINE,
            vlessConnectionMode = VlessConnectionMode.AETHER_TO_VLESS,
            perIspCacheEnabled = true,
            smartNetworkSenseEnabled = true
        )
        val baseProfile = ArenaProfile(protocol = AetherProtocol.MASQUE_H3, ipStack = IpStackMode.IPV4)

        // 1. Cellular mode (`preferTcpMasqueFirst = true, useSmartIpStack = true`) honors cached MASQUE_H2
        //    instead of forcing WireGuard, upgrades ipStack to AUTO, and places MASQUE_H2 ahead of UDP WG/H3!
        val cellSteps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = mciSlot,
            preferTcpMasqueFirst = true,
            useSmartIpStack = true,
            nowMs = 2_000L
        )
        assertEquals("direct_aether_cached", cellSteps[0].id)
        assertEquals(AetherProtocol.MASQUE_H2, cellSteps[0].candidateProfile.protocol)
        assertTrue(cellSteps[0].candidateProfile.fragmentEnabled)
        assertEquals(IpStackMode.AUTO, cellSteps[0].candidateProfile.ipStack)

        val h2Idx = cellSteps.indexOfFirst { it.id == "direct_aether_masque_h2" }
        val wgIdx = cellSteps.indexOfFirst { it.id == "direct_aether_wg_noize" }
        assertTrue("MASQUE_H2 must precede WireGuard on cellular bridge cascade", h2Idx in 1 until wgIdx)

        // 2. TCP bridge escalation (`excludeUdpCarriers = true`) removes UDP WireGuard & H3 completely
        val tcpOnlySteps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = mciSlot,
            preferTcpMasqueFirst = true,
            excludeUdpCarriers = true,
            useSmartIpStack = true,
            nowMs = 2_000L
        )
        assertFalse(tcpOnlySteps.any { it.candidateProfile.protocol == AetherProtocol.WIREGUARD })
        assertFalse(tcpOnlySteps.any { it.candidateProfile.protocol == AetherProtocol.MASQUE_H3 })
        assertTrue(tcpOnlySteps.first { it.id == "direct_aether_gool" }.candidateProfile.masqueUseH2ForMultiHop)

        // A Shroudly cached-H2 step must not replay an H3-only winner as a TCP candidate.
        val h3OnlySlot = mciSlot.copy(
            bestEndpoints = mciSlot.bestEndpoints.map { it.copy(protocol = AetherProtocol.MASQUE_H3) }
        )
        val shroudlyBridgeSteps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = baseProfile,
            shroudlyFrontPort = 43_219,
            cachedSlot = h3OnlySlot,
            preferTcpMasqueFirst = true,
            useSmartIpStack = true,
            nowMs = 2_000L
        )
        assertFalse(shroudlyBridgeSteps.any { it.id == "aether_bridge_cached_h2" })

        // 3. In-tunnel CleanScan concurrency is gently capped (4 quick / 5 deep) while Direct ISP stays (10 / 14)
        assertEquals(10, VlessCleanIpScanner.computeWaveConcurrency(deepMode = false, totalCandidates = 28, wifiModemGuard = false))
        assertEquals(4, VlessCleanIpScanner.computeWaveConcurrency(deepMode = false, totalCandidates = 28, wifiModemGuard = false, viaTunnel = true))
        assertEquals(5, VlessCleanIpScanner.computeWaveConcurrency(deepMode = true, totalCandidates = 28, wifiModemGuard = false, viaTunnel = true))
    }

    @Test
    fun primaryFailoverCircuitBreakerEnforcesCooldownAndAvoidsPingPongToRawPrimary() {
        val cfg = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@blocked.workers.dev:443" +
                "?encryption=none&security=tls&sni=blocked.workers.dev&type=ws&host=blocked.workers.dev&path=%2F#CFWorker"
        ).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            cleanEndpointOverride = "198.41.209.10:443"
        )
        try {
            val initial = session.resolvePrimaryDialCandidate()
            assertEquals("198.41.209.10", initial.dialHost)
            assertEquals("resolved-primary", initial.label)

            // First 3 failures must NOT promote (threshold is 4)
            repeat(3) {
                assertNull(session.recordPrimaryDialFailureAndMaybePromote(initial, nowMs = 1_000L))
            }

            // 4th failure promotes to a clean CDN fallback, NEVER raw [primary] when clean override is set
            val promoted1 = session.recordPrimaryDialFailureAndMaybePromote(initial, nowMs = 1_000L)
            assertNotNull(promoted1)
            assertFalse("Must not bounce to ISP-blocked raw primary", promoted1!!.label == "primary")
            assertFalse(promoted1.dialHost == "198.41.209.10")

            // 20 concurrent stream failures within 10s cooldown must NOT trigger ping-pong failover
            repeat(20) {
                assertNull(session.recordPrimaryDialFailureAndMaybePromote(promoted1, nowMs = 3_500L))
            }
            assertEquals(promoted1.dialHost, session.resolvePrimaryDialCandidate().dialHost)

            // Once 10s cooldown expires, next failure advances monotonically to a fresh candidate (not initial!)
            val promoted2 = session.recordPrimaryDialFailureAndMaybePromote(promoted1, nowMs = 12_500L)
            assertNotNull(promoted2)
            assertFalse("Must not ping-pong back to evicted clean-override", promoted2!!.dialHost == "198.41.209.10")
            assertFalse(promoted2.dialHost == promoted1.dialHost)
            assertFalse("Must not promote raw blocked primary ahead of clean CDN pool", promoted2.label == "primary")

            // Hot-swapping clean endpoint resets eviction history cleanly
            session.updateCleanEndpointOverride("162.159.135.42:443")
            assertEquals("162.159.135.42", session.resolvePrimaryDialCandidate().dialHost)
        } finally {
            session.stop()
        }
    }

    @Test
    fun log13PrimaryCircuitBreakerIgnoresFailureStreaksInterruptedByASuccess() {
        // The field log: a healthy primary was promoted away ("Primary endpoint failed 4x —")
        // and every warm standby drained ("Drained 2 warm standby socket(s)
        // (primary-circuit-breaker)") *while downloading*, because four header-less closes
        // happened in the same second as successful streams on that very endpoint.
        val cfg = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@blocked.workers.dev:443" +
                "?encryption=none&security=tls&sni=blocked.workers.dev&type=ws&host=blocked.workers.dev&path=%2F#CFWorker"
        ).getOrThrow()
        val session = VlessWsEngineSession(
            config = cfg,
            cleanEndpointOverride = "198.41.209.10:443"
        )
        try {
            val initial = session.resolvePrimaryDialCandidate()
            // 3 strikes, the endpoint answers, 3 more strikes, answers again, 3 more.
            // Nine failures, but never four *in a row*: no promotion.
            repeat(3) { assertNull(session.recordPrimaryDialFailureAndMaybePromote(initial, nowMs = 1_000L)) }
            session.notePrimaryEndpointSuccess(nowMs = 1_050L)
            repeat(3) { assertNull(session.recordPrimaryDialFailureAndMaybePromote(initial, nowMs = 2_000L)) }
            session.notePrimaryEndpointSuccess(nowMs = 2_050L)
            repeat(3) { assertNull(session.recordPrimaryDialFailureAndMaybePromote(initial, nowMs = 3_000L)) }
            assertEquals(
                "A primary that keeps answering must keep its slot",
                initial.dialHost,
                session.resolvePrimaryDialCandidate().dialHost
            )

            // A genuinely dead endpoint still promotes: four failures with no success between.
            var promoted: VlessDialCandidate? = null
            repeat(4) {
                if (promoted == null) {
                    promoted = session.recordPrimaryDialFailureAndMaybePromote(initial, nowMs = 20_000L)
                }
            }
            assertNotNull("A real four-in-a-row outage must still fail over", promoted)
            assertFalse(promoted!!.dialHost == initial.dialHost)
        } finally {
            session.stop()
        }
    }

    @Test
    fun vlessToAetherPlanLocksSingleAnycastPeerAndSuppressesScanStorm() {
        val settings = GlobalSettings(
            engineMode = CoreEngineMode.VLESS_ENGINE,
            vlessConnectionMode = VlessConnectionMode.SHROUDLY_VLESS_AETHER,
            vlessLabAetherHop = VlessAetherHop.WARP_AUTO
        )
        val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H3, customPeer = "")
        val plan = ShroudlyChainPlanner.buildForVlessToAether(
            settings = settings,
            activeProfile = profile,
            vlessLocalSocksPort = 43199,
            vlessRemark = "Worker",
            wifiModemGuard = true
        )
        val h2Step = plan.steps.first { it.id == "vless_to_warp_h2" }
        assertEquals("162.159.198.2:443", h2Step.candidateProfile.customPeer)
        assertTrue(h2Step.candidateProfile.lockPeerNoRescan)
        assertEquals(NoizeProfile.OFF, h2Step.candidateProfile.noizeProfile)
        assertEquals(9, h2Step.candidateProfile.startupSecs)
        assertEquals(9_500L, h2Step.connectBudgetMs)

        val goolStep = plan.steps.first { it.id == "vless_to_gool_h2" }
        assertEquals("162.159.199.87:443", goolStep.candidateProfile.customPeer)
        assertTrue(goolStep.candidateProfile.lockPeerNoRescan)
        assertEquals(9_500L, goolStep.connectBudgetMs)

        val activePlan = ShroudlyChainPlanner.buildForVlessToAether(
            settings = settings.copy(vlessLabAetherHop = VlessAetherHop.ACTIVE_PROFILE),
            activeProfile = profile,
            vlessLocalSocksPort = 43199,
            vlessRemark = "Worker",
            wifiModemGuard = true
        )
        val activeStep = activePlan.steps.first { it.id == "vless_to_active_profile" }
        assertTrue(activeStep.candidateProfile.lockPeerNoRescan)
        assertEquals("162.159.198.2:443", activeStep.candidateProfile.customPeer)
        assertEquals(12_000L, activeStep.connectBudgetMs)

        // Pre-cancelled verifySingleEndpoint aborts immediately without opening sockets
        val cfg = VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@example.workers.dev:443?security=tls&type=ws#Test"
        ).getOrThrow()
        val cancelRes = VlessCleanIpScanner.verifySingleEndpoint(
            config = cfg,
            endpoint = "198.41.209.10:443",
            cancelFlag = AtomicBoolean(true)
        )
        assertTrue(cancelRes.isFailure)
    }
}

/**
 * `BUG-2026-232`: a Clean IP scan on the raw physical ISP returned `Passed=0/N • Best=none (0ms)`
 * for every candidate while the *same* candidate list passed 37/68 when chained through Shroudly.
 *
 * The scanner builds a `VlessWsEngineSession` purely to probe endpoints and never calls `start()`
 * (it binds no local listener). Every outbound liveness check was `!running.get()`, and `running`
 * is only ever set by `start()`, so the half-open dial gate aborted each WAN dial with
 * `SocketException("Outbound dial aborted")` before a single byte went out. Loopback targets skip
 * that gate, which is why the older scanner test — which dialled `127.0.0.1` — stayed green.
 *
 * The fix marks such sessions `probeOnlySession = true`, and liveness becomes `!stopped` instead
 * of `!running`. These tests pin both halves of that: a probe session must reach a *non-loopback*
 * endpoint, and a real listener session must keep its exact old abort/unabort behaviour.
 */
class VlessProbeSessionLivenessTest {

    // Keep scanner socket tests with the private mock-node fixture they exercise.
    @Test
    fun `domain-only profile scans and verifies locally without a supplied clean IP`() {
        val node = startMockNode("127.0.0.1")
        try {
            val cfg = VlessWsConfig.parse(
                "vless://11111111-2222-3333-4444-555555555555@localhost:${node.localPort}" +
                    "?security=none&type=ws&path=%2Fws"
            ).getOrThrow()
            val result = VlessCleanIpScanner.runScan(
                config = cfg, deepMode = false, multiPort = false, includeBuiltInPools = false,
                cloudFeedEnabled = false, includeIpv6 = false
            )
            assertTrue(result.completed)
            assertEquals("localhost:${node.localPort}", result.bestEndpoint)
            assertEquals(1, result.hits.size)
            assertTrue(result.hits.single().vlessRttMs >= result.hits.single().tcpTlsMs)
        } finally { node.close() }
    }


    /**
     * Starts the suite's mock VLESS-WS node on [bindAddress] and returns the listener.
     *
     * Liveness tests deliberately bind a non-loopback address:
     * `connectWanSocketWithHalfOpenGate` short-circuits loopback to `sock.connect(...)`.
     * The domain-only scanner regression instead uses loopback to stay local and offline.
     */
    private fun startMockNode(bindAddress: String): ServerSocket {
        val srv = ServerSocket(0, 16, InetAddress.getByName(bindAddress))
        Thread({
            while (!srv.isClosed) {
                val sock = try {
                    srv.accept()
                } catch (_: Throwable) {
                    break
                }
                Thread({
                    runCatching {
                        sock.use { s ->
                            val bin = BufferedInputStream(s.getInputStream(), 8_192)
                            val bout = s.getOutputStream()
                            val reqLine = readHttpLine(bin) ?: return@use
                            if (!reqLine.startsWith("GET ")) return@use
                            var secKey = ""
                            while (true) {
                                val h = readHttpLine(bin) ?: break
                                if (h.isEmpty()) break
                                if (h.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                                    secKey = h.substringAfter(':').trim()
                                }
                            }
                            val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                            bout.write(
                                (
                                    "HTTP/1.1 101 Switching Protocols\r\n" +
                                        "Upgrade: websocket\r\n" +
                                        "Connection: Upgrade\r\n" +
                                        "Sec-WebSocket-Accept: $accept\r\n\r\n"
                                    ).toByteArray(Charsets.ISO_8859_1)
                            )
                            bout.flush()
                            val accum = ByteArrayOutputStream()
                            var replied = false
                            while (!replied) {
                                val frame = try {
                                    readClientWsFrame(bin)
                                } catch (_: Throwable) {
                                    null
                                } ?: break
                                when (frame.first) {
                                    0x09 -> {
                                        val p = frame.second
                                        val pong = ByteArray(2 + p.size)
                                        pong[0] = 0x8A.toByte()
                                        pong[1] = (p.size and 0x7f).toByte()
                                        if (p.isNotEmpty()) System.arraycopy(p, 0, pong, 2, p.size)
                                        bout.write(pong)
                                        bout.flush()
                                    }
                                    0x08 -> break
                                    0x00, 0x01, 0x02 -> {
                                        accum.write(frame.second)
                                        val rawBytes = accum.toByteArray()
                                        if (rawBytes.size > 20 &&
                                            String(rawBytes, Charsets.ISO_8859_1).contains("\r\n\r\n")
                                        ) {
                                            val httpResp =
                                                "HTTP/1.1 204 No Content\r\n\r\n".toByteArray(Charsets.US_ASCII)
                                            val vlessReply = ByteArray(2 + httpResp.size)
                                            System.arraycopy(httpResp, 0, vlessReply, 2, httpResp.size)
                                            writeServerWsBinary(bout, vlessReply)
                                            replied = true
                                        }
                                    }
                                }
                            }
                        }
                    }
                }).apply { isDaemon = true; start() }
            }
        }).apply { isDaemon = true; start() }
        return srv
    }

    /** First non-loopback IPv4 this host can bind, or null when the sandbox has none. */
    private fun nonLoopbackBindableIpv4(): String? {
        val candidates = runCatching {
            java.net.NetworkInterface.getNetworkInterfaces().toList()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.toList() }
                .filterIsInstance<java.net.Inet4Address>()
                .map { it.hostAddress ?: "" }
        }.getOrDefault(emptyList())
        for (ip in candidates) {
            if (ip.isBlank() || ip.startsWith("127.")) continue
            val ok = runCatching {
                ServerSocket(0, 1, InetAddress.getByName(ip)).close()
                true
            }.getOrDefault(false)
            if (ok) return ip
        }
        return null
    }

    private fun readHttpLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
        }
    }

    private fun readClientWsFrame(input: InputStream): Pair<Int, ByteArray>? {
        val b0 = input.read()
        if (b0 < 0) return null
        val b1 = input.read()
        if (b1 < 0) return null
        val opcode = b0 and 0x0f
        val masked = (b1 and 0x80) != 0
        var len = (b1 and 0x7f).toLong()
        if (len == 126L) {
            val e = input.readNBytes(2)
            if (e.size < 2) return null
            len = (((e[0].toInt() and 0xff) shl 8) or (e[1].toInt() and 0xff)).toLong()
        } else if (len == 127L) {
            val e = input.readNBytes(8)
            if (e.size < 8) return null
            len = 0L
            for (v in e) len = (len shl 8) or (v.toLong() and 0xff)
        }
        val mask = if (masked) input.readNBytes(4) else ByteArray(0)
        if (masked && mask.size < 4) return null
        val payload = input.readNBytes(len.toInt())
        if (payload.size < len.toInt()) return null
        if (masked) for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        return opcode to payload
    }

    private fun writeServerWsBinary(out: OutputStream, data: ByteArray) {
        out.write(0x82)
        when {
            data.size < 126 -> out.write(data.size)
            data.size < 65_536 -> {
                out.write(126)
                out.write((data.size shr 8) and 0xff)
                out.write(data.size and 0xff)
            }
            else -> {
                out.write(127)
                for (shift in 56 downTo 0 step 8) out.write(((data.size.toLong() shr shift) and 0xff).toInt())
            }
        }
        out.write(data)
        out.flush()
    }

    @Test
    fun `a probe session that was never started still reaches a non-loopback endpoint`() {
        val ip = nonLoopbackBindableIpv4() ?: return // no non-loopback IPv4 here; nothing to prove
        val node = startMockNode(ip)
        try {
            val cfg = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@$ip:${node.localPort}" +
                    "?encryption=none&security=none&type=ws&path=%2Fws#Probe"
            ).getOrThrow()

            val scan = VlessCleanIpScanner.runScan(
                config = cfg,
                upstreamSocksPort = 0,
                routeLabel = "Direct ISP",
                deepMode = false,
                multiPort = false,
                customRaw = "$ip:${node.localPort}",
                includeBuiltInPools = false
            )

            // Before the fix this was always empty: the candidate dial was aborted instantly,
            // so the scan reported Passed=0 and Best=none (0ms) exactly as the field log shows.
            assertEquals(
                "a Direct probe must reach a non-loopback endpoint; an empty hit list means the " +
                    "session was judged 'not running' and every dial was aborted (BUG-2026-232)",
                1,
                scan.hits.size
            )
            assertEquals("$ip:${node.localPort}", scan.bestEndpoint)
            assertTrue("a real round trip must be measured, not a 0ms abort", scan.bestRttMs >= 1L)
        } finally {
            runCatching { node.close() }
        }
    }

    @Test
    fun `a real listener session that is not started must still abort outbound dials`() {
        val ip = nonLoopbackBindableIpv4() ?: return
        val node = startMockNode(ip)
        try {
            val cfg = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@$ip:${node.localPort}" +
                    "?encryption=none&security=none&type=ws&path=%2Fws#Listener"
            ).getOrThrow()

            // No `probeOnlySession`: this is the live-tunnel shape, and its old semantics must hold
            // bit for bit — an unstarted listener session aborts, so `stop()` stays authoritative.
            val session = VlessWsEngineSession(config = cfg)
            val cand = VlessDialCandidate(
                dialHost = ip,
                dialPort = node.localPort,
                tlsSni = cfg.effectiveSni(),
                label = "must-abort"
            )
            val res = runCatching { session.measureCandidateForScanner(cand, 1_500) }
            assertTrue("an unstarted real session must not dial (old behaviour preserved)", res.isFailure)
            session.stop()
        } finally {
            runCatching { node.close() }
        }
    }

    @Test
    fun `stopping a probe session aborts its in-flight dials`() {
        val ip = nonLoopbackBindableIpv4() ?: return
        val node = startMockNode(ip)
        try {
            val cfg = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@$ip:${node.localPort}" +
                    "?encryption=none&security=none&type=ws&path=%2Fws#Stopped"
            ).getOrThrow()
            val session = VlessWsEngineSession(config = cfg, probeOnlySession = true)
            session.stop()
            val cand = VlessDialCandidate(
                dialHost = ip,
                dialPort = node.localPort,
                tlsSni = cfg.effectiveSni(),
                label = "stopped"
            )
            val res = runCatching { session.measureCandidateForScanner(cand, 1_500) }
            assertTrue("a stopped probe session must not dial", res.isFailure)
        } finally {
            runCatching { node.close() }
        }
    }
}