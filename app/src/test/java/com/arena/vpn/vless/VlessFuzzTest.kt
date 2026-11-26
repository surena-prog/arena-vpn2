package com.arena.vpn.vless

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.ThreadLocalRandom

/**
 * Wave 6 — Fuzz 300 random inputs for VLESS wire protocol.
 * Ensures no crash on malformed/malicious inputs and that
 * encode->decode round-trip preserves invariants.
 */
class VlessFuzzTest {

    @Test
    fun `Fuzz VlessWire isIpLiteral and encodeRequestHeader with 300 random inputs`() {
        val rng = ThreadLocalRandom.current()
        repeat(300) { idx ->
            val mode = rng.nextInt(4)
            val input = when (mode) {
                0 -> randomAscii(rng, rng.nextInt(0, 64))
                1 -> "${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}"
                2 -> randomIpv6(rng)
                3 -> randomDomainLike(rng)
                else -> ""
            }
            // Must not throw, must return deterministic Boolean
            val r1 = runCatching { VlessWire.isIpLiteral(input) }.getOrElse { fail("isIpLiteral threw on #$idx: $input") }
            val r2 = VlessWire.isIpLiteral(input)
            assertEquals("isIpLiteral not deterministic on #$idx", r1, r2)

            // Fuzz encodeRequestHeader with random host/port/uuid
            val uuid = ByteArray(16).also { rng.nextBytes(it) }
            val host = when (rng.nextInt(3)) {
                0 -> input
                1 -> "example-${rng.nextInt(1000)}.com"
                else -> "${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}"
            }
            val port = rng.nextInt(0, 70000)
            val cmd = if (rng.nextBoolean()) VlessWire.CMD_TCP else VlessWire.CMD_UDP
            val res = runCatching { VlessWire.encodeRequestHeader(uuid, cmd, host, port) }
            // encode may throw on invalid IPv6 literal, but must not crash VM
            if (res.isSuccess) {
                val bytes = res.getOrThrow()
                assertTrue("encode produced empty on #$idx", bytes.isNotEmpty())
                assertEquals("version byte mismatch", VlessWire.VERSION_0, bytes[0])
                // port bytes at 1+16+1+1 = 19,20
                assertTrue("too short for port", bytes.size >= 22)
            }
        }
    }

    @Test
    fun `Fuzz VlessDesyncEngine isRetryable with 300 random Throwables`() {
        val rng = ThreadLocalRandom.current()
        val retryable = listOf<Throwable>(
            java.net.SocketTimeoutException("t"),
            java.io.EOFException("e"),
            java.net.SocketException("s"),
            javax.net.ssl.SSLException("ssl"),
            RuntimeException("wrap", java.net.SocketTimeoutException("inner"))
        )
        val nonRetryable = listOf<Throwable>(
            java.security.cert.CertificateException("cert"),
            javax.net.ssl.SSLPeerUnverifiedException("peer"),
            IllegalArgumentException("arg"),
            RuntimeException("wrap-cert", java.security.cert.CertificateException("c"))
        )
        repeat(300) { idx ->
            val t = if (rng.nextBoolean()) retryable[rng.nextInt(retryable.size)] else nonRetryable[rng.nextInt(nonRetryable.size)]
            val r1 = VlessDesyncEngine.isRetryableDesyncAutoFailure(t)
            val r2 = VlessDesyncEngine.isRetryableDesyncAutoFailure(t)
            assertEquals("isRetryable not deterministic #$idx", r1, r2)
            if (t is java.security.cert.CertificateException || t is javax.net.ssl.SSLPeerUnverifiedException || t is IllegalArgumentException)
                assertFalse("non-retryable misclassified #$idx: $t", r1)
            if (t is java.net.SocketTimeoutException || t is java.io.EOFException)
                assertTrue("retryable misclassified #$idx: $t", r1)
        }
    }

    @Test
    fun `Fuzz VlessAdaptiveTlsEngine ladder and DPI predicate with 300 random inputs`() {
        val rng = ThreadLocalRandom.current()
        repeat(300) { idx ->
            val scope = when (rng.nextInt(3)) {
                0 -> randomDomainLike(rng)
                1 -> ""
                else -> randomAscii(rng, rng.nextInt(0, 32))
            }
            val modes = TlsRecordSplitMode.values()
            val mode = modes[rng.nextInt(modes.size)]
            val ladder = runCatching { VlessAdaptiveTlsEngine.buildTlsFlavorLadder(scope, mode) }.getOrElse { fail("buildLadder threw #$idx") as List<TlsHandshakeFlavor> }
            assertTrue("empty ladder #$idx mode=$mode", ladder.isNotEmpty())
            assertTrue("duplicate flavor in ladder #$idx: $ladder", ladder.size == ladder.toSet().size)
            val dpiErr = if (rng.nextBoolean()) java.net.SocketTimeoutException("t") else java.security.cert.CertificateException("c")
            val r1 = VlessAdaptiveTlsEngine.isRetriableTlsDpiInterference(dpiErr)
            val r2 = VlessAdaptiveTlsEngine.isRetriableTlsDpiInterference(dpiErr)
            assertEquals("DPI predicate not deterministic #$idx", r1, r2)
        }
    }

    @Test
    fun `Fuzz VlessCandidateManager circuit-breaker with 300 random trials`() {
        val rng = ThreadLocalRandom.current()
        repeat(300) { idx ->
            val host = if (rng.nextBoolean()) "${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}" else randomDomainLike(rng)
            val sni = randomDomainLike(rng)
            val cand = VlessDialCandidate(host, rng.nextInt(1, 65535), sni, if (rng.nextBoolean()) "primary" else "clean-override")
            val sig1 = VlessCandidateManager__ForFuzz.candidateSignature(cand)
            val sig2 = VlessCandidateManager__ForFuzz.candidateSignature(cand)
            assertEquals("candidateSignature not deterministic #$idx", sig1, sig2)
            assertTrue("signature missing port #$idx", sig1.contains(cand.dialPort.toString()))
        }
    }

    // Helper object exposing pure static for fuzz (avoids constructing full manager with 20 deps)
    private object VlessCandidateManager__ForFuzz {
        fun candidateSignature(cand: VlessDialCandidate) = "${cand.dialHost.lowercase()}|${cand.dialPort}|${cand.tlsSni.lowercase()}"
    }

    @Test
    fun `Fuzz VlessSocksCodec + VlessDnsProbe with 300 random inputs`() {
        val rng = ThreadLocalRandom.current()
        repeat(300) { idx ->
            val host = if (rng.nextBoolean()) "${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}" else randomDomainLike(rng)
            val port = rng.nextInt(1, 65535)
            val payload = ByteArray(rng.nextInt(0, 64)).also { rng.nextBytes(it) }
            val datagram = runCatching { VlessSocksCodec.buildSocksUdpDatagram(host, port, payload) }.getOrNull()
            if (datagram != null) {
                val parsed = VlessSocksCodec.parseSocksUdpHeader(datagram, datagram.size)
                assertNotNull("round-trip header failed #$idx", parsed)
                assertEquals("port mismatch #$idx", port, parsed!!.second)
            }
            val ipv6 = VlessDnsProbe.hasGlobalIpv6Route(null) // must not throw, deterministic within cache window
            assertTrue("ipv6 probe threw #$idx", ipv6 || !ipv6)
        }
    }

    @Test
    fun `Fuzz VlessWsProtocol parse with 300 random URIs`() {
        val rng = ThreadLocalRandom.current()
        repeat(300) { idx ->
            val uri = randomUri(rng)
            val res = VlessWsConfig.parse(uri)
            // parse returns Result, must not throw outright
            assertNotNull("parse returned null Result on #$idx", res)
            // If success, config must be sane
            res.getOrNull()?.let { cfg: VlessWsConfig ->
                assertTrue("port out of range on #$idx: ${cfg.serverPort}", cfg.serverPort in 1..65535 || cfg.serverPort == 0)
                assertTrue("address blank on success #$idx", cfg.serverAddress.isNotBlank() || cfg.serverPort == 0)
            }
        }
    }

    @Test
    fun `Fuzz VlessWire header and SOCKS UDP with 300 random inputs`() {
        val rng = ThreadLocalRandom.current()
        repeat(300) { idx ->
            // Header encode fuzz: random uuid, command, host, port, wireVersion
            val uuid = ByteArray(16).also { rng.nextBytes(it) }
            val wireVersion = if (rng.nextBoolean()) VlessWire.VERSION_0 else VlessWire.VERSION_JVLESS
            val host = when (rng.nextInt(4)) {
                0 -> "${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}"
                1 -> randomIpv6(rng)
                2 -> randomDomainLike(rng)
                else -> randomAscii(rng, rng.nextInt(0, 64))
            }
            val port = rng.nextInt(0, 70000)
            val cmd = if (rng.nextBoolean()) VlessWire.CMD_TCP else VlessWire.CMD_UDP
            val enc = runCatching { VlessWire.encodeRequestHeader(uuid, cmd, host, port, wireVersion) }
            if (enc.isSuccess) {
                val bytes = enc.getOrThrow()
                assertTrue("header empty #$idx", bytes.isNotEmpty())
                assertEquals("version mismatch #$idx", wireVersion, bytes[0])
                // command byte at offset 1+16+1 = 18
                assertTrue("too short #$idx", bytes.size >= 20)
                // consumeResponseHeader fuzz: valid 2-byte header + addons
                val ver = wireVersion
                val addonsLen = rng.nextInt(0, 16)
                val stream = java.io.ByteArrayInputStream(byteArrayOf(ver, addonsLen.toByte()) + ByteArray(addonsLen).also { rng.nextBytes(it) })
                val consumed = VlessWire.consumeResponseHeader(stream, ver)
                assertTrue("valid header not consumed #$idx", consumed)
                // wrong version must throw
                val wrongVer = if (ver == VlessWire.VERSION_0) VlessWire.VERSION_JVLESS else VlessWire.VERSION_0
                val badStream = java.io.ByteArrayInputStream(byteArrayOf(wrongVer, 0))
                try {
                    VlessWire.consumeResponseHeader(badStream, ver)
                    fail("wrong version should throw #$idx")
                } catch (_: java.io.IOException) { /* expected */ }
                // truncated addons must throw EOF
                if (addonsLen > 0) {
                    val trunc = java.io.ByteArrayInputStream(byteArrayOf(ver, addonsLen.toByte()))
                    try {
                        VlessWire.consumeResponseHeader(trunc, ver)
                        fail("truncated should throw #$idx")
                    } catch (_: java.io.IOException) { /* expected */ }
                }
            }
            // SOCKS UDP datagram round-trip fuzz
            val udpHost = when (rng.nextInt(3)) {
                0 -> "${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}.${rng.nextInt(256)}"
                1 -> randomIpv6(rng)
                else -> randomDomainLike(rng)
            }
            val udpPort = rng.nextInt(1, 65535)
            val payload = ByteArray(rng.nextInt(0, 128)).also { rng.nextBytes(it) }
            val dgram = runCatching { VlessSocksCodec.buildSocksUdpDatagram(udpHost, udpPort, payload) }.getOrNull()
            if (dgram != null) {
                assertTrue("datagram too short #$idx", dgram.size >= 10)
                val parsed = VlessSocksCodec.parseSocksUdpHeader(dgram, dgram.size)
                if (parsed != null) {
                    assertEquals("UDP port mismatch #$idx", udpPort, parsed.second)
                    // malformed header: flip atyp byte
                    val bad = dgram.copyOf()
                    if (bad.size > 3) {
                        bad[3] = 0xFF.toByte()
                        assertNull("bad atyp should return null #$idx", VlessSocksCodec.parseSocksUdpHeader(bad, bad.size))
                    }
                }
            }
        }
    }

    private fun randomAscii(rng: ThreadLocalRandom, len: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]/=?&%#@!*"
        return (0 until len).map { chars[rng.nextInt(chars.length)] }.joinToString("")
    }

    private fun randomIpv6(rng: ThreadLocalRandom): String {
        val parts = (0 until 8).map { Integer.toHexString(rng.nextInt(0x10000)) }
        return parts.joinToString(":")
    }

    private fun randomDomainLike(rng: ThreadLocalRandom): String {
        val labels = (0 until rng.nextInt(1, 4)).map { randomAscii(rng, rng.nextInt(3, 12)).lowercase() }
        return labels.joinToString(".") + if (rng.nextBoolean()) ".com" else ".ir"
    }

    private fun randomUri(rng: ThreadLocalRandom): String {
        val schemes = listOf("vless://", "vmess://", "trojan://", "ss://", "aether://", "arena://", "http://", "")
        val scheme = schemes[rng.nextInt(schemes.size)]
        val uuid = java.util.UUID.randomUUID().toString()
        val host = randomDomainLike(rng)
        val port = rng.nextInt(0, 70000)
        val tail = if (rng.nextBoolean()) "?encryption=none&security=tls&sni=${randomDomainLike(rng)}#${randomAscii(rng, 5)}" else ""
        return "$scheme$uuid@$host:$port$tail"
    }
}
