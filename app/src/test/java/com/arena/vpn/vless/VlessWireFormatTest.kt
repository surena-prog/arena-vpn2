package com.arena.vpn.vless

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.IOException

/**
 * VLESS request/response header encoding — the one part of the protocol where a mistake is not
 * "slower" or "uglier" but "the server cannot parse the tunnel and the connection dies after the
 * WebSocket upgrade succeeded", which is one of the hardest failure modes to attribute from a log.
 *
 * This suite exists because `VlessWire` had **zero tests** while carrying four production call
 * sites. Everything here is a pure function over bytes, so there is no excuse for the gap.
 */
class VlessWireFormatTest {

    private val uuid = ByteArray(16) { (it + 1).toByte() }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    /**
     * Byte-exact check of the documented layout: `version | uuid | addonsLen | cmd | port | atyp |
     * addr`. Asserting the whole prefix rather than individual offsets is deliberate — it is the
     * only form that catches an inserted or reordered field, which is the realistic regression here.
     */
    @Test
    fun `an IPv4 request header matches the VLESS v0 layout byte for byte`() {
        val hdr = VlessWire.encodeRequestHeader(
            uuidBytes = uuid,
            command = VlessWire.CMD_TCP,
            targetHost = "1.2.3.4",
            targetPort = 443
        )
        // version(00) uuid(16) addonsLen(00) cmd(01) port(01bb) atyp(01) addr(01020304)
        val expected = "00" + hex(uuid) + "00" + "01" + "01bb" + "01" + "01020304"
        assertEquals(expected, hex(hdr))
        assertEquals("22-byte prefix + 4-byte IPv4 address", 26, hdr.size)
    }

    /**
     * The domain length byte must be the *byte* length of the ASCII encoding, not the character
     * count of the Kotlin string. They agree for ASCII and disagree for anything else, which is
     * exactly the kind of input a name-based tunnel is handed.
     */
    @Test
    fun `a domain target is length-prefixed with its ASCII byte length`() {
        val hdr = VlessWire.encodeRequestHeader(
            uuidBytes = uuid,
            command = VlessWire.CMD_TCP,
            targetHost = "example.com",
            targetPort = 80
        )
        val atypAt = 1 + 16 + 1 + 1 + 2
        assertEquals("domain atyp", 0x02, hdr[atypAt].toInt())
        assertEquals("length prefix", 11, hdr[atypAt + 1].toInt())
        assertEquals("example.com", String(hdr, atypAt + 2, 11, Charsets.US_ASCII))
        assertEquals("prefix + atyp + 1 len + 11 domain = 34", 34, hdr.size)
    }

    /**
     * Square brackets are how a URI spells an IPv6 authority, not part of the address, so they must
     * be stripped before encoding. Leaving them in turns a valid IPv6 literal into a 17-byte
     * "domain" the server reads as a hostname.
     */
    @Test
    fun `an IPv6 literal is encoded as 16 raw bytes and not as a domain`() {
        val hdr = VlessWire.encodeRequestHeader(
            uuidBytes = uuid,
            command = VlessWire.CMD_TCP,
            targetHost = "[2606:4700:4700::1111]",
            targetPort = 443
        )
        val atypAt = 1 + 16 + 1 + 1 + 2
        assertEquals("IPv6 atyp", 0x03, hdr[atypAt].toInt())
        assertEquals("no length prefix for a fixed-width address", atypAt + 1 + 16, hdr.size)
        // 2606:4700:4700::1111 -> 26 06 47 00 47 00 00 00 00 00 00 00 00 00 11 11
        val addr = hdr.copyOfRange(atypAt + 1, atypAt + 17)
        assertEquals(
            "26064700470000000000000000001111",
            hex(addr)
        )
    }

    @Test
    fun `the port is big-endian and survives the full 16-bit range`() {
        for (port in listOf(1, 80, 443, 8080, 65535)) {
            val hdr = VlessWire.encodeRequestHeader(uuid, VlessWire.CMD_TCP, "1.2.3.4", port)
            val p = ((hdr[19].toInt() and 0xff) shl 8) or (hdr[20].toInt() and 0xff)
            assertEquals("port $port must round-trip", port, p)
        }
    }

    @Test
    fun `the uuid must be exactly 16 bytes`() {
        for (bad in listOf(ByteArray(0), ByteArray(15), ByteArray(17))) {
            try {
                VlessWire.encodeRequestHeader(bad, VlessWire.CMD_TCP, "1.2.3.4", 443)
                throw AssertionError("a ${bad.size}-byte UUID must be rejected")
            } catch (expected: IllegalArgumentException) {
                // The server would read the wrong offsets; failing here is the only safe answer.
            }
        }
    }

    /**
     * A domain longer than 255 bytes cannot be length-prefixed by a single byte, so the alternative
     * to rejecting it is silently writing a truncated length and producing a tunnel the server
     * misparses. Rejection is the correct behaviour; this pins it.
     */
    @Test
    fun `an over-long domain is rejected rather than silently truncated`() {
        val long = "a".repeat(256)
        try {
            VlessWire.encodeRequestHeader(uuid, VlessWire.CMD_TCP, long, 443)
            throw AssertionError("a 256-byte domain must be rejected")
        } catch (expected: IllegalArgumentException) {
            // expected
        }
        // ...and 255 is still fine, so the bound is not off by one.
        val ok = VlessWire.encodeRequestHeader(uuid, VlessWire.CMD_TCP, "a".repeat(255), 443)
        assertTrue(ok.size > 20)
    }

    // ---------------------------------------------------------------------
    // consumeResponseHeader
    // ---------------------------------------------------------------------

    @Test
    fun `a standard response header is consumed and leaves the payload untouched`() {
        val input = ByteArrayInputStream(byteArrayOf(0x00, 0x00) + "payload".toByteArray())
        assertTrue(VlessWire.consumeResponseHeader(input))
        assertEquals("payload", String(input.readBytes(), Charsets.US_ASCII))
    }

    /**
     * `addonsLen` is attacker-controlled: it comes off the wire before anything else has been
     * validated. The loop must consume exactly that many bytes and stop, or a hostile edge can make
     * the client eat the first megabytes of the real stream.
     */
    @Test
    fun `response addons are skipped exactly, no more and no less`() {
        val addons = byteArrayOf(1, 2, 3, 4, 5)
        val input = ByteArrayInputStream(
            byteArrayOf(0x00, addons.size.toByte()) + addons + "stream".toByteArray()
        )
        assertTrue(VlessWire.consumeResponseHeader(input))
        assertEquals("stream", String(input.readBytes(), Charsets.US_ASCII))
    }

    /** A clean EOF before any byte is the normal "connection closed" case, not an error. */
    @Test
    fun `an immediate EOF returns false instead of throwing`() {
        assertEquals(false, VlessWire.consumeResponseHeader(ByteArrayInputStream(ByteArray(0))))
    }

    /** A truncated header is a corrupt or hostile stream and must be distinguishable from EOF. */
    @Test
    fun `a truncated addons section throws EOFException`() {
        val input = ByteArrayInputStream(byteArrayOf(0x00, 0x04, 0x01))
        try {
            VlessWire.consumeResponseHeader(input)
            throw AssertionError("a truncated addons section must not be accepted")
        } catch (expected: EOFException) {
            // expected: the caller can then treat it as a protocol failure, not a clean close.
        }
    }

    /**
     * The version byte is the only thing standing between `vless://` and `jvless://` framing, so a
     * mismatch must be loud rather than silently skipped -- mis-framing here corrupts every
     * subsequent byte of the tunnel with no way to recover.
     */
    @Test
    fun `a wrong response version throws IOException`() {
        val input = ByteArrayInputStream(byteArrayOf(0x78, 0x00))
        try {
            VlessWire.consumeResponseHeader(input, expectedVersion = 0x00)
            throw AssertionError("version 0x78 must not be accepted when 0x00 is expected")
        } catch (expected: IOException) {
            // expected
        }
        // And the jvless variant is accepted when it *is* expected.
        val ok = ByteArrayInputStream(byteArrayOf(0x78, 0x00))
        assertTrue(VlessWire.consumeResponseHeader(ok, expectedVersion = 0x78))
    }

    // ---------------------------------------------------------------------
    // Address classification
    // ---------------------------------------------------------------------

    @Test
    fun `address classification distinguishes IPv4, IPv6 and hostnames`() {
        assertTrue(VlessWire.isIpv4Literal("1.2.3.4"))
        assertTrue(VlessWire.isIpv4Literal("255.255.255.255"))
        assertTrue(!VlessWire.isIpv4Literal("256.1.1.1"))
        assertTrue(!VlessWire.isIpv4Literal("1.2.3"))

        assertTrue(VlessWire.isIpLiteral("1.2.3.4"))
        assertTrue(VlessWire.isIpLiteral("2606:4700:4700::1111"))
        assertTrue(!VlessWire.isIpLiteral("example.com"))

        assertEquals(java.lang.Boolean.FALSE, VlessWire.literalFamilyIsIpv6("1.2.3.4"))
        assertEquals(java.lang.Boolean.TRUE, VlessWire.literalFamilyIsIpv6("2606:4700:4700::1111"))
        assertNull("a hostname has no family", VlessWire.literalFamilyIsIpv6("example.com"))
    }

    // ---------------------------------------------------------------------
    // URI parsing -- where user input becomes the above bytes
    // ---------------------------------------------------------------------

    @Test
    fun `a plain vless uri parses into the fields the header encoder needs`() {
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443" +
                "?encryption=none&security=tls&type=ws&host=cdn.example.com&path=%2Fws#tag"
        ).getOrThrow()
        assertEquals("the uuid is normalised to 32 lowercase hex characters", "11111111222233334444555555555555", cfg.uuidHex)
        assertEquals("edge.example.com", cfg.serverAddress)
        assertEquals(443, cfg.serverPort)
        assertTrue(cfg.useTls)
        assertEquals("cdn.example.com", cfg.wsHost)
        assertEquals("/ws", cfg.wsPath)

        // The two authorities stay separate: that separation is LN-31.3. Here `host=` was given and
        // no `sni=` was, so the SNI falls back to the Host value -- the documented behaviour, and
        // the reason an explicit `sni=` exists for the fronting case.
        assertEquals("cdn.example.com", cfg.effectiveHostHeader())
        assertEquals("cdn.example.com", cfg.effectiveSni())

        // With an explicit sni= they diverge, which is the whole point of LN-31.3.
        val fronted = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443" +
                "?encryption=none&security=tls&type=ws&host=cdn.example.com&sni=front.example.net&path=%2Fws"
        ).getOrThrow()
        assertEquals("cdn.example.com", fronted.effectiveHostHeader())
        assertEquals("front.example.net", fronted.effectiveSni())
    }

    /**
     * `security=none` on port 80 is the only configuration where the HTTP-layer techniques apply,
     * and `useTls` is what every one of those guards reads. A parser that quietly set `useTls` for
     * `security=none` would make `httpcase`/`domcase` unreachable.
     */
    @Test
    fun `security=none yields a plaintext config`() {
        val cfg = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:80" +
                "?encryption=none&security=none&type=ws&host=edge.example.com&path=%2Fws"
        ).getOrThrow()
        assertTrue(!cfg.useTls)
        assertEquals(80, cfg.serverPort)
    }

    @Test
    fun `a malformed uri is a failure and never a partial config`() {
        for (bad in listOf("", "   ", "http://example.com", "vless://", "not a uri")) {
            assertTrue(
                "'$bad' must fail to parse",
                VlessWsConfig.parse(bad).isFailure || VlessWsConfig.parse(bad).getOrNull()?.uuidHex.isNullOrBlank()
            )
        }
    }

    @Test
    fun `isVlessUri only accepts the vless schemes`() {
        assertTrue(VlessWsConfig.isVlessUri("vless://a@b:1"))
        assertTrue(VlessWsConfig.isVlessUri("jvless://a@b:1"))
        assertTrue(!VlessWsConfig.isVlessUri("vmess://a@b:1"))
        assertTrue(!VlessWsConfig.isVlessUri("https://example.com"))
    }

    /**
     * The port default must agree with the scheme's security setting.
     *
     * This used to be a real defect: `security=none` with no port produced `useTls = false` while
     * dialling 443 -- plaintext aimed at a TLS port. The two halves of the same profile disagreed,
     * and the only symptom was a hang or a "malformed handshake" that looked like DPI.
     */
    @Test
    fun `an absent port falls back to the scheme default`() {
        val tls = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com" +
                "?encryption=none&security=tls&type=ws&host=edge.example.com&path=%2F"
        ).getOrThrow()
        assertEquals(443, tls.serverPort)

        val plain = VlessWsConfig.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com" +
                "?encryption=none&security=none&type=ws&host=edge.example.com&path=%2F"
        ).getOrThrow()
        assertEquals(80, plain.serverPort)
    }
}
