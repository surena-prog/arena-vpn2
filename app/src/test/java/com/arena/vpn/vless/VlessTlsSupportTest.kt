package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyDnsWire
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.PushbackInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class VlessTlsSupportTest {

    /**
     * LN-31: the desync choice rides on the ordinary URI query, so it survives
     * sharing and subscription import like everything else. The branch logic is
     * easy to get wrong in a way that silently sends technique 0, so every case
     * is pinned here.
     */
    @Test
    fun `the desync URI parameter maps to a preset or a DSL, and off means off`() {
        fun cfg(query: String) = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@origin.example.com:443" +
                "?security=tls&type=ws&sni=cdn.example.com$query"
        ).getOrThrow()

        // Absent and explicit off are the same thing: no embedded desync, i.e.
        // exactly the behaviour before LN-31 existed.
        assertEquals(-1, cfg("").desyncPreset)
        assertEquals("", cfg("").desyncDsl)
        assertFalse(cfg("").usesEmbeddedDesync)

        assertEquals(-1, cfg("&desync=off").desyncPreset)
        assertEquals(-1, cfg("&desync=OFF").desyncPreset)
        assertEquals(-1, cfg("&desync=").desyncPreset)
        assertFalse(cfg("&desync=off").usesEmbeddedDesync)

        // A number is a preset index.
        assertEquals(0, cfg("&desync=0").desyncPreset)
        assertEquals(12, cfg("&desync=12").desyncPreset)
        assertEquals("", cfg("&desync=12").desyncDsl)
        assertTrue(cfg("&desync=12").usesEmbeddedDesync)

        // A negative number is not "preset -1 means use the DSL": it is off.
        assertEquals(-1, cfg("&desync=-3").desyncPreset)
        assertEquals("", cfg("&desync=-3").desyncDsl)
        assertFalse(cfg("&desync=-3").usesEmbeddedDesync)

        // Anything else is a strategy spec, kept verbatim except outer spaces.
        assertEquals("tlsrec(midsld)", cfg("&desync=tlsrec(midsld)").desyncDsl)
        assertEquals(-1, cfg("&desync=tlsrec(midsld)").desyncPreset)
        assertTrue(cfg("&desync=tlsrec(midsld)").usesEmbeddedDesync)
        // A spec containing digits must not be mistaken for an index.
        assertEquals("tlsver2(3)", cfg("&desync=tlsver2(3)").desyncDsl)
        assertEquals(-1, cfg("&desync=tlsver2(3)").desyncPreset)
        assertEquals("fake(sni_end,ttl=5)", cfg("&desync=fake(sni_end,ttl=5)").desyncDsl)
    }

    @Test
    fun `TLS identity survives Clean IP dialing and IP literals`() {
        val domainConfig = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@origin.example.com:443" +
                "?security=tls&type=ws&sni=cdn.example.com"
        ).getOrThrow()
        // 192.0.2.20 represents a Clean-IP dial override and must not become the certificate name.
        assertEquals(
            "cdn.example.com",
            VlessTlsSupport.verificationHost(domainConfig, domainConfig.effectiveSni())
        )

        val ipConfig = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.9:443" +
                "?security=tls&type=ws"
        ).getOrThrow()
        assertEquals("", ipConfig.effectiveSni())
        assertEquals("203.0.113.9", VlessTlsSupport.verificationHost(ipConfig, ""))
    }

    @Test
    fun `TLS authority parsing strips ports and IPv6 brackets without DNS`() {
        assertEquals("edge.example.com", VlessTlsSupport.authorityHost("edge.example.com:8443"))
        assertEquals("2001:db8::1", VlessTlsSupport.authorityHost("[2001:db8::1]:8443"))
        assertEquals("2001:db8::1", VlessTlsSupport.authorityHost("2001:db8::1"))
        assertEquals("192.0.2.8", VlessTlsSupport.authorityHost("192.0.2.8"))
    }

    @Test
    fun `real TLS handshakes verify DNS and IP SANs even with a custom socket factory`() {
        // The local client factory trusts the test certificate deliberately. Identity verification
        // must therefore be the only reason the mismatched handshakes fail.
        assertTrue(handshakeWithLocalCertificate("origin.example.com").isSuccess)
        assertTrue(handshakeWithLocalCertificate("203.0.113.9", sniHost = "").isSuccess)
        assertTrue(handshakeWithLocalCertificate("wrong.example.com").isFailure)
        assertTrue(handshakeWithLocalCertificate("203.0.113.10", sniHost = "").isFailure)
        assertTrue(
            handshakeWithLocalCertificate(
                "wrong.example.com",
                verifyPeer = false
            ).isSuccess
        )
    }

    @Test
    fun `LN-21 ECH seed config validator, URI ech param, Cloudflare CIDR detection, and DER SAN verifier work accurately`() {
        VlessTlsSupport.clearEchCacheForTest()

        // 1. Verify Cloudflare RFC 9849 seed ECHConfigList parses cleanly and extracts public_name
        val seedBytes = Base64.getDecoder().decode(VlessTlsSupport.CLOUDFLARE_ECH_SEED_B64)
        assertTrue(VlessTlsSupport.isValidEchConfigListBytes(seedBytes))
        assertEquals("cloudflare-ech.com", VlessTlsSupport.extractFirstEchPublicName(seedBytes))
        assertFalse(VlessTlsSupport.isValidEchConfigListBytes(byteArrayOf(0x00, 0x04, 0x01, 0x02, 0x03, 0x04)))

        // 2. Verify vless:// &ech= parameter modes (AUTO default, DISABLED, ENABLED, explicit Base64)
        val autoCfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@worker.pages.dev:443?security=tls&type=ws"
        ).getOrThrow()
        assertEquals(VlessEchMode.AUTO, autoCfg.echMode)

        val offCfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@worker.pages.dev:443?security=tls&type=ws&ech=off"
        ).getOrThrow()
        assertEquals(VlessEchMode.DISABLED, offCfg.echMode)

        val explicitCfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@origin.example.com:443?security=tls&type=ws&ech=" +
                java.net.URLEncoder.encode(VlessTlsSupport.CLOUDFLARE_ECH_SEED_B64, "UTF-8")
        ).getOrThrow()
        assertEquals(VlessEchMode.ENABLED, explicitCfg.echMode)
        assertEquals(VlessTlsSupport.CLOUDFLARE_ECH_SEED_B64, explicitCfg.echConfigListBase64)
        assertEquals(
            VlessTlsSupport.CLOUDFLARE_ECH_SEED_B64,
            VlessTlsSupport.resolveEchConfigForHandshake(
                config = explicitCfg,
                cleanSni = "origin.example.com",
                dialHost = "203.0.113.50",
                shroudlyFrontPort = 0,
                upstreamSocksAuth = null,
                protectSocket = null
            )
        )

        // 3. Verify universal Cloudflare vs non-Cloudflare detection (domain suffix + Anycast IPv4/IPv6 CIDR)
        assertTrue(VlessTlsSupport.isCloudflareFrontedCandidate("my-app.workers.dev", "203.0.113.10"))
        assertTrue(VlessTlsSupport.isCloudflareFrontedCandidate("custom.domain.org", "104.18.22.45"))
        assertTrue(VlessTlsSupport.isCloudflareFrontedCandidate("custom.domain.org", "172.67.150.10"))
        assertTrue(VlessTlsSupport.isCloudflareFrontedCandidate("custom.domain.org", "2606:4700:3030::6815:1001"))
        assertFalse("Direct non-Cloudflare VPS must not be misclassified as Cloudflare",
            VlessTlsSupport.isCloudflareFrontedCandidate("vps.myserver.de", "91.107.200.15"))

        // 4. Verify DER X.509 certificate chain + SAN / IP-SAN verification (used on BoringSSL peer_certs & outer public_name)
        val ks = KeyStore.getInstance("PKCS12").apply {
            load(ByteArrayInputStream(Base64.getDecoder().decode(TEST_PKCS12)), PASSWORD)
        }
        val alias = ks.aliases().nextElement()
        val testCert = ks.getCertificate(alias) as X509Certificate
        val certDerB64 = listOf(Base64.getEncoder().encodeToString(testCert.encoded))
        val permissiveTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val rejectingTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw java.security.cert.CertificateException("Self-signed MITM rejected")
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        // Valid DNS SAN & IP SAN succeed when CA chain is trusted
        VlessTlsSupport.verifyDerCertificateChainOrThrow(certDerB64, "origin.example.com", permissiveTm)
        VlessTlsSupport.verifyDerCertificateChainOrThrow(certDerB64, "203.0.113.9", permissiveTm)
        // Wrong hostname or untrusted MITM CA must fail closed
        assertTrue(
            runCatching {
                VlessTlsSupport.verifyDerCertificateChainOrThrow(certDerB64, "evil.example.com", permissiveTm)
            }.isFailure
        )
        assertTrue(
            runCatching {
                VlessTlsSupport.verifyDerCertificateChainOrThrow(certDerB64, "origin.example.com", rejectingTm)
            }.isFailure
        )
    }

    @Test
    fun `LN-21 HTTPS RR TYPE-65 parser extracts valid ECHConfigList and shields against Iranian DNS poisoning`() {
        val seedBytes = Base64.getDecoder().decode(VlessTlsSupport.CLOUDFLARE_ECH_SEED_B64)

        // Build clean TYPE=65 DNS response with SvcPriority=1, TargetName=".", ipv4hint=104.18.10.20, ech=seedBytes
        val cleanWire = buildTestHttpsRrDnsReply(
            qname = "worker.example.com",
            targetName = "",
            ipv4Hint = byteArrayOf(104, 18, 10, 20),
            ipv6Hint = null,
            echBytes = seedBytes
        )
        assertFalse(ShroudlyDnsWire.hasPoisonedHttpsRecord(cleanWire))
        val extracted = ShroudlyDnsWire.extractHttpsEchConfigLists(cleanWire)
        assertEquals(1, extracted.size)
        assertArrayEquals(seedBytes, extracted[0])

        // Poisoned ipv4hint (10.10.34.35 Iranian DNS sinkhole) -> MUST be rejected!
        val poisonedV4Wire = buildTestHttpsRrDnsReply(
            qname = "worker.example.com",
            targetName = "",
            ipv4Hint = byteArrayOf(10, 10, 34, 35),
            ipv6Hint = null,
            echBytes = seedBytes
        )
        assertTrue(ShroudlyDnsWire.hasPoisonedHttpsRecord(poisonedV4Wire))
        assertTrue(ShroudlyDnsWire.extractHttpsEchConfigLists(poisonedV4Wire).isEmpty())

        // Poisoned ipv6hint (2001:4188:2:600::10 Iran TIC IPv6 sinkhole) -> MUST be rejected!
        val ticSinkholeV6 = ShroudlyDnsWire.parseIpv6LiteralBytes("2001:4188:2:600::10")
        assertNotNull(ticSinkholeV6)
        val poisonedV6Wire = buildTestHttpsRrDnsReply(
            qname = "worker.example.com",
            targetName = "",
            ipv4Hint = null,
            ipv6Hint = ticSinkholeV6,
            echBytes = seedBytes
        )
        assertTrue(ShroudlyDnsWire.hasPoisonedHttpsRecord(poisonedV6Wire))
        assertTrue(ShroudlyDnsWire.extractHttpsEchConfigLists(poisonedV6Wire).isEmpty())

        // Poisoned TargetName ("peyvandha.ir") -> MUST be rejected!
        val peyvandhaWire = buildTestHttpsRrDnsReply(
            qname = "worker.example.com",
            targetName = "peyvandha.ir",
            ipv4Hint = byteArrayOf(104, 18, 10, 20),
            ipv6Hint = null,
            echBytes = seedBytes
        )
        assertTrue(ShroudlyDnsWire.hasPoisonedHttpsRecord(peyvandhaWire))
        assertTrue(ShroudlyDnsWire.extractHttpsEchConfigLists(peyvandhaWire).isEmpty())
    }

    @Test
    fun `LN-09 AUTO_ADAPTIVE connects unsplit first falls back to split on SNI reset and never retries bad cert`() {
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()

        // 1. Modern DPI mode (drops small multi-record ClientHello splits, allows standard 1-record ClientHello)
        runMiddleboxTlsScenario(
            dropIfFirstRecordContainsFullSni = false,
            dropIfFirstRecordShorterThan = 80
        ) { port, accepts ->
            val pair = VlessWsEngineSession.openAdaptiveDirectTlsSocket(
                targetAddr = InetSocketAddress(InetAddress.getByName("127.0.0.1"), port),
                sniHost = "origin.example.com",
                port = port,
                timeoutMs = 3_000,
                sslFactory = trustingClientContext.socketFactory,
                mode = TlsRecordSplitMode.AUTO_ADAPTIVE
            )
            pair.closeQuietly()
            // Succeeded on Attempt #1 (unsplit)!
            assertEquals(1, accepts.get())
            assertFalse(VlessWsEngineSession.shouldStartWithSplitTls("origin.example.com"))
        }

        // 2. Legacy SNI middlebox (resets single-record ClientHello containing "origin.example.com", allows split!)
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
        runMiddleboxTlsScenario(
            dropIfFirstRecordContainsFullSni = true,
            dropIfFirstRecordShorterThan = 0
        ) { port, accepts ->
            // Connection #1: tries unsplit (reset) -> automatically retries split -> succeeds (2 accepts total)
            val pair1 = VlessWsEngineSession.openAdaptiveDirectTlsSocket(
                targetAddr = InetSocketAddress(InetAddress.getByName("127.0.0.1"), port),
                sniHost = "origin.example.com",
                port = port,
                timeoutMs = 3_000,
                sslFactory = trustingClientContext.socketFactory,
                mode = TlsRecordSplitMode.AUTO_ADAPTIVE
            )
            pair1.closeQuietly()
            assertEquals(2, accepts.get())
            assertTrue(VlessWsEngineSession.shouldStartWithSplitTls("origin.example.com"))

            // Connection #2: uses cached split winner immediately -> only 1 additional accept (total 3)!
            val pair2 = VlessWsEngineSession.openAdaptiveDirectTlsSocket(
                targetAddr = InetSocketAddress(InetAddress.getByName("127.0.0.1"), port),
                sniHost = "origin.example.com",
                port = port,
                timeoutMs = 3_000,
                sslFactory = trustingClientContext.socketFactory,
                mode = TlsRecordSplitMode.AUTO_ADAPTIVE
            )
            pair2.closeQuietly()
            assertEquals(3, accepts.get())
        }

        // 3. Certificate identity mismatch MUST fail immediately without retrying!
        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
        runMiddleboxTlsScenario(
            dropIfFirstRecordContainsFullSni = false,
            dropIfFirstRecordShorterThan = 0
        ) { port, accepts ->
            val res = runCatching {
                VlessWsEngineSession.openAdaptiveDirectTlsSocket(
                    targetAddr = InetSocketAddress(InetAddress.getByName("127.0.0.1"), port),
                    sniHost = "wrong.example.com",
                    port = port,
                    timeoutMs = 3_000,
                    sslFactory = trustingClientContext.socketFactory,
                    mode = TlsRecordSplitMode.AUTO_ADAPTIVE
                )
            }
            assertTrue(res.isFailure)
            assertEquals(1, accepts.get())
        }

        VlessWsEngineSession.clearAdaptiveTlsSplitCacheForTest()
    }

    private fun runMiddleboxTlsScenario(
        dropIfFirstRecordContainsFullSni: Boolean,
        dropIfFirstRecordShorterThan: Int,
        block: (port: Int, accepts: AtomicInteger) -> Unit
    ) {
        val accepts = AtomicInteger(0)
        val srv = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val worker = Thread {
            while (!srv.isClosed) {
                val raw = try {
                    srv.accept()
                } catch (_: Throwable) {
                    break
                }
                accepts.incrementAndGet()
                Thread {
                    raw.use { sock ->
                        runCatching {
                            sock.soTimeout = 3_000
                            val pb = PushbackInputStream(sock.getInputStream(), 16_384)
                            val hdr = ByteArray(5)
                            readExactBytes(pb, hdr, 0, 5)
                            val recLen = ((hdr[3].toInt() and 0xff) shl 8) or (hdr[4].toInt() and 0xff)
                            val body = ByteArray(recLen)
                            readExactBytes(pb, body, 0, recLen)
                            val fullRec = ByteArray(5 + recLen)
                            System.arraycopy(hdr, 0, fullRec, 0, 5)
                            System.arraycopy(body, 0, fullRec, 5, recLen)

                            val hasFullSni = String(body, Charsets.ISO_8859_1).contains("origin.example.com")
                            if ((dropIfFirstRecordContainsFullSni && hasFullSni) ||
                                (dropIfFirstRecordShorterThan > 0 && recLen < dropIfFirstRecordShorterThan)
                            ) {
                                sock.setSoLinger(true, 0) // Immediate TCP RST like DPI middlebox
                                sock.close()
                                return@runCatching
                            }

                            pb.unread(fullRec)
                            val replaySock = object : Socket() {
                                override fun getInputStream(): InputStream = pb
                                override fun getOutputStream() = sock.getOutputStream()
                                override fun isConnected(): Boolean = sock.isConnected
                                override fun isClosed(): Boolean = sock.isClosed
                                override fun isBound(): Boolean = sock.isBound
                                override fun isInputShutdown(): Boolean = sock.isInputShutdown
                                override fun isOutputShutdown(): Boolean = sock.isOutputShutdown
                                override fun getInetAddress(): InetAddress? = sock.inetAddress
                                override fun getLocalAddress(): InetAddress = sock.localAddress
                                override fun getPort(): Int = sock.port
                                override fun getLocalPort(): Int = sock.localPort
                                override fun getRemoteSocketAddress() = sock.remoteSocketAddress
                                override fun getLocalSocketAddress() = sock.localSocketAddress
                                override fun setSoTimeout(timeout: Int) {
                                    sock.soTimeout = timeout
                                }
                                override fun getSoTimeout(): Int = sock.soTimeout
                                override fun setTcpNoDelay(on: Boolean) {
                                    sock.tcpNoDelay = on
                                }
                                override fun getTcpNoDelay(): Boolean = sock.tcpNoDelay
                                override fun setKeepAlive(on: Boolean) {
                                    sock.keepAlive = on
                                }
                                override fun getKeepAlive(): Boolean = sock.keepAlive
                                override fun setReceiveBufferSize(size: Int) {
                                    sock.receiveBufferSize = size
                                }
                                override fun getReceiveBufferSize(): Int = sock.receiveBufferSize
                                override fun setSendBufferSize(size: Int) {
                                    sock.sendBufferSize = size
                                }
                                override fun getSendBufferSize(): Int = sock.sendBufferSize
                                override fun setReuseAddress(on: Boolean) {
                                    sock.reuseAddress = on
                                }
                                override fun getReuseAddress(): Boolean = sock.reuseAddress
                                override fun setOOBInline(on: Boolean) {
                                    sock.oobInline = on
                                }
                                override fun getOOBInline(): Boolean = sock.oobInline
                                override fun setSoLinger(on: Boolean, linger: Int) {
                                    sock.setSoLinger(on, linger)
                                }
                                override fun getSoLinger(): Int = sock.soLinger
                                override fun setTrafficClass(tc: Int) {
                                    sock.trafficClass = tc
                                }
                                override fun getTrafficClass(): Int = sock.trafficClass
                                override fun getChannel() = sock.channel
                                override fun shutdownInput() = sock.shutdownInput()
                                override fun shutdownOutput() = sock.shutdownOutput()
                                override fun close() = sock.close()
                            }
                            val sslServer = serverContext.socketFactory.createSocket(
                                replaySock,
                                "127.0.0.1",
                                sock.port,
                                false
                            ) as SSLSocket
                            sslServer.useClientMode = false
                            sslServer.soTimeout = 3_000
                            sslServer.startHandshake()
                            sslServer.soTimeout = 500
                            runCatching { sslServer.inputStream.read() }
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        try {
            block(srv.localPort, accepts)
        } finally {
            runCatching { srv.close() }
            worker.join(2_000)
        }
    }

    private fun readExactBytes(ins: InputStream, dst: ByteArray, off: Int, len: Int) {
        var got = 0
        while (got < len) {
            val n = ins.read(dst, off + got, len - got)
            if (n < 0) throw EOFException()
            got += n
        }
    }

    private fun handshakeWithLocalCertificate(
        verificationHost: String,
        sniHost: String = verificationHost,
        verifyPeer: Boolean = true
    ): Result<Unit> {
        val server = serverContext.serverSocketFactory.createServerSocket(
            0,
            1,
            InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket
        val serverThread = Thread {
            runCatching {
                (server.accept() as SSLSocket).use { socket ->
                    socket.soTimeout = 3_000
                    socket.startHandshake()
                }
            }
        }
        serverThread.isDaemon = true
        serverThread.start()
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        try {
            raw = Socket(Proxy.NO_PROXY)
            raw.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), server.localPort), 3_000)
            ssl = trustingClientContext.socketFactory.createSocket(
                raw,
                verificationHost,
                server.localPort,
                false
            ) as SSLSocket
            ssl.soTimeout = 3_000
            return runCatching {
                VlessTlsSupport.prepareSocket(ssl, sniHost, verificationHost, verifyPeer = verifyPeer)
                ssl.startHandshake()
                if (verifyPeer) VlessTlsSupport.verifyPeerOrThrow(ssl, verificationHost)
            }
        } finally {
            runCatching { ssl?.close() }
            runCatching { raw?.close() }
            runCatching { server.close() }
            serverThread.join(3_000)
        }
    }

    private fun buildTestHttpsRrDnsReply(
        qname: String,
        targetName: String,
        ipv4Hint: ByteArray?,
        ipv6Hint: ByteArray?,
        echBytes: ByteArray?
    ): ByteArray {
        val out = ByteArrayOutputStream(256)
        // Header: ID=0x4543, Flags=0x8180 (QR=1, RD=1, RA=1, RCODE=0), QDCOUNT=1, ANCOUNT=1
        out.write(byteArrayOf(0x45, 0x43, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        for (lbl in qname.split('.').filter { it.isNotEmpty() }) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        out.write(byteArrayOf(0x00, 65, 0x00, 0x01)) // QTYPE=65 (HTTPS), QCLASS=IN

        // Answer RR: Name pointer 0xC00C, TYPE=65, CLASS=IN, TTL=300
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 65, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C))

        val rdata = ByteArrayOutputStream(128)
        rdata.write(byteArrayOf(0x00, 0x01)) // SvcPriority = 1
        if (targetName.isNotEmpty()) {
            for (lbl in targetName.split('.').filter { it.isNotEmpty() }) {
                val b = lbl.toByteArray(Charsets.US_ASCII)
                rdata.write(b.size)
                rdata.write(b)
            }
        }
        rdata.write(0x00) // Root terminator of TargetName

        // SvcParams in ascending SvcParamKey order (4 = ipv4hint, 5 = ech, 6 = ipv6hint)
        if (ipv4Hint != null) {
            rdata.write(byteArrayOf(0x00, 0x04, ((ipv4Hint.size ushr 8) and 0xFF).toByte(), (ipv4Hint.size and 0xFF).toByte()))
            rdata.write(ipv4Hint)
        }
        if (echBytes != null) {
            rdata.write(byteArrayOf(0x00, 0x05, ((echBytes.size ushr 8) and 0xFF).toByte(), (echBytes.size and 0xFF).toByte()))
            rdata.write(echBytes)
        }
        if (ipv6Hint != null) {
            rdata.write(byteArrayOf(0x00, 0x06, ((ipv6Hint.size ushr 8) and 0xFF).toByte(), (ipv6Hint.size and 0xFF).toByte()))
            rdata.write(ipv6Hint)
        }

        val rdBytes = rdata.toByteArray()
        out.write(((rdBytes.size ushr 8) and 0xFF))
        out.write(rdBytes.size and 0xFF)
        out.write(rdBytes)
        return out.toByteArray()
    }

    private val serverContext: SSLContext by lazy {
        val store = KeyStore.getInstance("PKCS12")
        store.load(ByteArrayInputStream(Base64.getDecoder().decode(TEST_PKCS12)), PASSWORD)
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keys.init(store, PASSWORD)
        SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, SecureRandom()) }
    }

    private val trustingClientContext: SSLContext by lazy {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }
    }

    private companion object {
        val PASSWORD = "changeit".toCharArray()

        /** Test-only keypair: SANs are origin.example.com and 203.0.113.9. Not a production secret. */
        const val TEST_PKCS12 =
            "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"
    }
}
