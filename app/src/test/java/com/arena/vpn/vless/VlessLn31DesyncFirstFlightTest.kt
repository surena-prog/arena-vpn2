package com.arena.vpn.vless

import com.arena.vpn.shroudly.NativeDesyncPartialSendException
import com.arena.vpn.shroudly.ShroudlyNative
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert
import org.junit.Test

/**
 * LN-31: the first-flight desync hook on the VLESS socket.
 *
 * [ClientHelloSplitSocket] now decides between two techniques for the first
 * write:
 *   - the classic single record split (what it always did), and
 *   - the embedded Shroudly arsenal (`nativeDesyncFirst`), when a preset or a
 *     DSL is configured.
 *
 * These tests pin the Kotlin decision and the `security=none` HTTP Upgrade
 * fallback; native MSS/HTTP behavior is exercised by the C/JNI suite. Configuring
 * nothing keeps the old behavior, and a configured hook must never duplicate a
 * first-flight write.
 */
class VlessLn31DesyncFirstFlightTest {

    private class CapturingSocket : Socket() {
        val sent = ByteArrayOutputStream()
        var closedByOwner = false
        override fun getOutputStream() = sent
        override fun close() { closedByOwner = true }
    }

    private fun tlsRecord(payload: ByteArray, minorVersion: Int = 1): ByteArray =
        ByteArrayOutputStream().apply {
            write(0x16)
            write(0x03)
            write(minorVersion)
            write((payload.size ushr 8) and 0xff)
            write(payload.size and 0xff)
            write(payload)
        }.toByteArray()

    @Test fun nativePartialResultNeverPermitsLegacyReplay() {
        listOf(-3, 0, 50, 101).forEach { result ->
            try {
                ShroudlyNative.desyncSendResult(result, 100)
                Assert.fail("Native result $result allowed replay")
            } catch (_: java.io.IOException) { }
        }
        Assert.assertFalse(ShroudlyNative.desyncSendResult(-2, 100))
        Assert.assertTrue(ShroudlyNative.desyncSendResult(100, 100))
    }

    /** A minimal, well-formed TLS 1.2 ClientHello record with an SNI. */
    private fun clientHello(sni: String): ByteArray {
        val name = sni.toByteArray(Charsets.US_ASCII)
        val sniExt = ByteArray(9 + name.size)
        var i = 0
        sniExt[i++] = 0x00; sniExt[i++] = 0x00          // type: server_name
        val listLen = 1 + 2 + name.size
        sniExt[i++] = ((listLen + 2) ushr 8).toByte(); sniExt[i++] = (listLen + 2).toByte()
        sniExt[i++] = (listLen ushr 8).toByte(); sniExt[i++] = listLen.toByte()
        sniExt[i++] = 0x00                               // host_name
        sniExt[i++] = (name.size ushr 8).toByte(); sniExt[i++] = name.size.toByte()
        name.copyInto(sniExt, i)

        val body = java.io.ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03))                         // client_version
        body.write(ByteArray(32) { (it + 1).toByte() })             // random
        body.write(0x00)                                             // session_id len
        body.write(byteArrayOf(0x00, 0x02, 0x00, 0x2f))              // cipher suites
        body.write(byteArrayOf(0x01, 0x00))                          // compression
        body.write(byteArrayOf(((sniExt.size) ushr 8).toByte(), sniExt.size.toByte()))
        body.write(sniExt)

        val helloBody = body.toByteArray()
        val handshake = java.io.ByteArrayOutputStream()
        handshake.write(0x01)                                        // ClientHello
        handshake.write((helloBody.size ushr 16) and 0xff)
        handshake.write((helloBody.size ushr 8) and 0xff)
        handshake.write(helloBody.size and 0xff)
        handshake.write(helloBody)

        val payload = handshake.toByteArray()
        val out = java.io.ByteArrayOutputStream()
        out.write(0x16)                                              // handshake record
        out.write(byteArrayOf(0x03, 0x01))                           // record version
        out.write(byteArrayOf(((payload.size) ushr 8).toByte(), payload.size.toByte()))
        out.write(payload)
        return out.toByteArray()
    }

    @Test
    fun `native first flight buffers fragmented provider writes until one complete ClientHello`() {
        val hello = clientHello("example.com")
        val peer = CapturingSocket()
        var sends = 0
        var nativePayload: ByteArray? = null
        val outcomes = mutableListOf<Boolean>()
        val split = ClientHelloSplitSocket(
            delegate = peer,
            sni = "example.com",
            desyncPreset = 0,
            onNativeFirstFlightAttempted = { outcomes += it },
            firstFlightSender = { _, bytes, offset, length ->
                sends++
                nativePayload = bytes.copyOfRange(offset, offset + length)
                true
            }
        )
        val out = split.outputStream
        out.write(hello, 0, 2)
        out.flush()
        out.write(hello, 2, 17)
        out.write(hello, 19, hello.size - 19)

        Assert.assertEquals("one native call only after the whole TLS record arrived", 1, sends)
        Assert.assertArrayEquals(hello, requireNotNull(nativePayload))
        Assert.assertEquals(listOf(true), outcomes)
        Assert.assertEquals("native sender owns the first flight", 0, peer.sent.size())

        val applicationData = byteArrayOf(23, 3, 3, 0, 1, 42)
        out.write(applicationData)
        Assert.assertArrayEquals(applicationData, peer.sent.toByteArray())
    }

    @Test
    fun `single-byte provider writes are accumulated rather than bypassing LN31`() {
        val hello = clientHello("example.com")
        val peer = CapturingSocket()
        var sends = 0
        val split = ClientHelloSplitSocket(
            delegate = peer,
            sni = "example.com",
            desyncPreset = 0,
            firstFlightSender = { _, _, _, _ -> sends++; true }
        )
        hello.forEach { split.outputStream.write(it.toInt()) }
        Assert.assertEquals(1, sends)
        Assert.assertEquals(0, peer.sent.size())
    }

    @Test
    fun `provider record-fragmented hello is preserved and not falsely reported as native`() {
        val hello = clientHello("example.com")
        val payload = hello.copyOfRange(5, hello.size)
        val splitAt = 2 // split even the four-byte TLS handshake header across records
        val wire = tlsRecord(payload.copyOfRange(0, splitAt)) +
            tlsRecord(payload.copyOfRange(splitAt, payload.size), minorVersion = 3)
        val peer = CapturingSocket()
        var sends = 0
        val outcomes = mutableListOf<Boolean>()
        val split = ClientHelloSplitSocket(
            delegate = peer,
            sni = "example.com",
            desyncPreset = 0,
            onNativeFirstFlightAttempted = { outcomes += it },
            firstFlightSender = { _, _, _, _ -> sends++; true }
        )
        split.outputStream.write(wire)

        Assert.assertEquals("native offsets only support a single TLS record", 0, sends)
        Assert.assertEquals(listOf(false), outcomes)
        Assert.assertArrayEquals("wire framing must remain byte-identical", wire, peer.sent.toByteArray())
    }

    @Test
    fun `possibly partial native send closes and is never replayed`() {
        val hello = clientHello("example.com")
        val peer = CapturingSocket()
        val outcomes = mutableListOf<Boolean>()
        val split = ClientHelloSplitSocket(
            delegate = peer,
            sni = "example.com",
            desyncPreset = 0,
            onNativeFirstFlightAttempted = { outcomes += it },
            firstFlightSender = { _, _, _, _ -> ShroudlyNative.desyncSendResult(-3, hello.size) }
        )
        val out = split.outputStream
        try {
            out.write(hello)
            Assert.fail("a possibly partial native write must fail closed")
        } catch (_: NativeDesyncPartialSendException) { }

        Assert.assertEquals(listOf(true), outcomes)
        Assert.assertTrue(peer.closedByOwner)
        Assert.assertEquals("no legacy replay is allowed", 0, peer.sent.size())
        try {
            out.write(hello)
            Assert.fail("the failed first flight must not be replayable")
        } catch (_: NativeDesyncPartialSendException) { }
    }

    @Test
    fun `declined native send falls back to one classic split`() {
        val hello = clientHello("example.com")
        val peer = CapturingSocket()
        val outcomes = mutableListOf<Boolean>()
        val split = ClientHelloSplitSocket(
            delegate = peer,
            sni = "example.com",
            desyncPreset = 0,
            onNativeFirstFlightAttempted = { outcomes += it },
            firstFlightSender = { _, _, _, _ -> false }
        )
        split.outputStream.write(hello)
        Assert.assertEquals(listOf(false), outcomes)
        Assert.assertEquals(hello.size + 5, peer.sent.size())
    }

    @Test
    fun `with no desync configured the classic split preserves the handshake payload`() {
        val hello = clientHello("example.com")
        val peer = CapturingSocket()
        val classic = ClientHelloSplitSocket(peer, "example.com")

        // The split helper defines the classic wire transformation. Exercise the
        // default wrapper too, with writes fragmented the way a TLS provider may emit them.
        val split = VlessWsEngineSession.splitTlsClientHelloRecord(hello, 0, hello.size, "example.com")
        Assert.assertNotNull("the fixture must be a split-able ClientHello", split)
        split!!
        // The split is NOT a byte-for-byte partition of the original: the
        // second piece gets a fresh 5-byte record header, which is the whole
        // point -- a filter tracking one TCP segment never sees a complete
        // ClientHello. So the payload must be preserved, not the framing.
        Assert.assertEquals(0x16, split.first[0].toInt() and 0xff)
        Assert.assertEquals(0x16, split.second[0].toInt() and 0xff)
        Assert.assertEquals(
            "the two records must cover the original payload",
            hello.size - 5,               // original payload, without its header
            (split.first.size - 5) + (split.second.size - 5)
        )
        // The SNI must not appear whole in either record: that is the property
        // the technique exists for.
        val name = "example.com".toByteArray(Charsets.US_ASCII)
        Assert.assertFalse("SNI must not survive whole in the first record", split.first.indexOfSlice(name) >= 0)
        Assert.assertFalse("SNI must not survive whole in the second record", split.second.indexOfSlice(name) >= 0)

        val out = classic.outputStream
        out.write(hello, 0, 11)
        out.flush()
        Assert.assertEquals("an incomplete provider write remains buffered", 0, peer.sent.size())
        out.write(hello, 11, hello.size - 11)
        out.flush()
        val wire = peer.sent.toByteArray()
        Assert.assertEquals("the classic split adds exactly one TLS record header", hello.size + 5, wire.size)
        Assert.assertEquals(0x16, wire[0].toInt() and 0xff)
        val firstRecordSize = 5 + (((wire[3].toInt() and 0xff) shl 8) or (wire[4].toInt() and 0xff))
        Assert.assertEquals(0x16, wire[firstRecordSize].toInt() and 0xff)
        val payload = wire.copyOfRange(5, firstRecordSize) + wire.copyOfRange(firstRecordSize + 5, wire.size)
        Assert.assertArrayEquals(hello.copyOfRange(5, hello.size), payload)
    }

    @Test
    fun `a configured preset is only attempted for a live non-loopback peer`() {
        // sendDesyncFirstFlight refuses loopback: a local peer has no DPI in
        // front of it, and fake-packet techniques are actively wrong on lo.
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val client = Socket(InetAddress.getLoopbackAddress(), server.localPort)
        try {
            val hello = clientHello("example.com")
            val sent = ShroudlyNative.sendDesyncFirstFlight(
                client, hello, 0, hello.size, preset = 0, dsl = null
            )
            Assert.assertFalse("loopback must never take the desync path", sent)
        } finally {
            runCatching { client.close() }
            runCatching { server.close() }
        }
    }

    @Test
    fun `blank configuration and blank dsl are both refused before any send`() {
        val hello = clientHello("example.com")
        val socket = Socket()
        // preset -1 with no DSL is "nothing configured" -- must not be sent.
        Assert.assertFalse(ShroudlyNative.sendDesyncFirstFlight(socket, hello, 0, hello.size, -1, null))
        Assert.assertFalse(ShroudlyNative.sendDesyncFirstFlight(socket, hello, 0, hello.size, -1, "   "))
        // Out-of-range arguments must be refused too, never clamped.
        Assert.assertFalse(ShroudlyNative.sendDesyncFirstFlight(socket, hello, -1, hello.size, 0, null))
        Assert.assertFalse(ShroudlyNative.sendDesyncFirstFlight(socket, hello, 0, hello.size + 99, 0, null))
        Assert.assertFalse(ShroudlyNative.sendDesyncFirstFlight(socket, hello, hello.size, 1, 0, null))
    }

    @Test
    fun `configured embedded arsenal owns the first TLS attempt for every split mode`() {
        for (mode in TlsRecordSplitMode.values()) {
            Assert.assertEquals(
                "embedded desync must not be hidden behind an unsplit-first success ($mode)",
                listOf(TlsHandshakeFlavor.RECORD_SPLIT),
                VlessWsEngineSession.buildTlsFlavorLadder(
                    scopeKey = "edge.example.com",
                    mode = mode,
                    nowEpochMs = 1_000L,
                    embeddedDesyncEnabled = true
                )
            )
        }
        Assert.assertEquals(
            listOf(TlsHandshakeFlavor.UNSPLIT),
            VlessWsEngineSession.buildTlsFlavorLadder(
                scopeKey = "edge.example.com",
                mode = TlsRecordSplitMode.NEVER_SPLIT,
                nowEpochMs = 1_000L
            )
        )
    }

    @Test
    fun `MSS hook is a no-op when disabled and refuses an already-connected socket`() {
        val unused = Socket()
        try {
            Assert.assertEquals(0, ShroudlyNative.applyDesyncMssBeforeConnect(unused, preset = -1, dsl = ""))
            Assert.assertEquals(
                "a fresh unbound Socket has no usable descriptor for TCP_MAXSEG",
                -1,
                ShroudlyNative.applyDesyncMssBeforeConnect(unused, preset = 32, dsl = null)
            )
        } finally {
            runCatching { unused.close() }
        }

        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val client = Socket(InetAddress.getLoopbackAddress(), server.localPort)
        try {
            Assert.assertEquals(
                "TCP_MAXSEG must never be attempted after connect()",
                -1,
                ShroudlyNative.applyDesyncMssBeforeConnect(client, preset = 32, dsl = null)
            )
        } finally {
            runCatching { client.close() }
            runCatching { server.close() }
        }
    }

    @Test
    fun `plain WebSocket Upgrade falls back to one raw HTTP write on loopback`() {
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val capturedRequest = AtomicReference("")
        val serverThread = Thread {
            server.accept().use { peer ->
                peer.soTimeout = 3_000
                val reader = BufferedReader(InputStreamReader(peer.getInputStream(), Charsets.ISO_8859_1))
                val headers = StringBuilder()
                var secKey = ""
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                    headers.append(line).append("\r\n")
                    if (line.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                        secKey = line.substringAfter(':').trim()
                    }
                }
                capturedRequest.set(headers.toString())
                val accept = VlessWebSocketConnection.computeAcceptKey(secKey)
                peer.getOutputStream().write(
                    ("HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: $accept\r\n\r\n")
                        .toByteArray(Charsets.ISO_8859_1)
                )
                peer.getOutputStream().flush()
            }
        }.apply { isDaemon = true; start() }

        try {
            Socket(InetAddress.getLoopbackAddress(), server.localPort).use { client ->
                client.soTimeout = 3_000
                val ws = VlessWebSocketConnection.performClientUpgrade(
                    rawInput = client.getInputStream(),
                    rawOutput = client.getOutputStream(),
                    hostHeader = "edge.example.com",
                    requestPath = "/ws",
                    desyncSocket = client,
                    desyncPreset = 0,
                    onCloseUnderlying = { runCatching { client.close() } }
                )
                ws.close()
            }
        } finally {
            runCatching { server.close() }
            serverThread.join(1_000L)
        }

        val request = capturedRequest.get()
        Assert.assertTrue(request.startsWith("GET /ws HTTP/1.1\r\n"))
        Assert.assertTrue(request.contains("Host: edge.example.com\r\n"))
        Assert.assertEquals(1, Regex("(?m)^GET ").findAll(request).count())
    }

    @Test
    fun `the preset table the editor reads is non-empty and named`() {
        // Native may be absent in a JVM test; when it is present the table must
        // be usable, which is what the editor relies on.
        val n = ShroudlyNative.desyncPresetCount()
        if (n == 0) return   // no native library on this host: nothing to assert
        Assert.assertTrue("preset count must be positive when native is loaded", n > 0)
        for (i in 0 until n) {
            val name = ShroudlyNative.desyncPresetName(i)
            Assert.assertNotNull("preset $i must have a name", name)
            Assert.assertTrue("preset $i name must not be blank", !name.isNullOrBlank())
        }
        val plainOrder = ShroudlyNative.desyncPresetOrder(echPresent = false)
        val echOrder = ShroudlyNative.desyncPresetOrder(echPresent = true)
        Assert.assertEquals("native order must be a full preset permutation", n, plainOrder.size)
        Assert.assertEquals("ECH order must be a full preset permutation", n, echOrder.size)
        if (n >= 37) {
            Assert.assertArrayEquals(intArrayOf(0, 36, 33, 18, 1, 32, 8, 14), plainOrder.copyOfRange(0, 8))
            Assert.assertArrayEquals(intArrayOf(36, 33), echOrder.copyOfRange(0, 2))
        }
        Assert.assertNull(ShroudlyNative.desyncPresetName(-1))
        Assert.assertNull(ShroudlyNative.desyncPresetName(n))
    }
}

/** Index of [needle] in this array, or -1. */
private fun ByteArray.indexOfSlice(needle: ByteArray): Int {
    if (needle.isEmpty() || needle.size > size) return -1
    outer@ for (i in 0..size - needle.size) {
        for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
        return i
    }
    return -1
}
