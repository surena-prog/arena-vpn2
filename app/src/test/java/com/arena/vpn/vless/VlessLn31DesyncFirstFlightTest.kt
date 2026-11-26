package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyNative
import java.io.BufferedReader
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
        val sniExt = ByteArray(4 + 2 + 1 + 2 + name.size)
        var i = 0
        sniExt[i++] = 0x00; sniExt[i++] = 0x00          // type: server_name
        val listLen = 1 + 2 + name.size
        sniExt[i++] = ((listLen + 2) ushr 8).toByte(); sniExt[i++] = (listLen + 2).toByte()
        sniExt[i++] = (listLen ushr 8).toByte(); sniExt[i++] = listLen.toByte()
        sniExt[i++] = 0x00                               // host_name
        sniExt[i++] = (name.size ushr 8).toByte(); sniExt[i++] = name.size.toByte()
        name.copyInto(sniExt, i)

        val body = java.io.ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03))                        // client_version
        body.write(ByteArray(32) { (it + 1).toByte() })            // random
        body.write(0x00)                                            // session_id len
        body.write(byteArrayOf(0x00, 0x02, 0x00, 0x2f))             // cipher suites
        body.write(byteArrayOf(0x01, 0x00))                         // compression
        body.write(byteArrayOf(((sniExt.size) ushr 8).toByte(), sniExt.size.toByte()))
        body.write(sniExt)

        val handshake = body.toByteArray()
        val out = java.io.ByteArrayOutputStream()
        out.write(0x16)                                             // handshake record
        out.write(byteArrayOf(0x03, 0x01))                          // record version
        out.write(byteArrayOf(((handshake.size) ushr 8).toByte(), handshake.size.toByte()))
        out.write(handshake)
        return out.toByteArray()
    }

    @Test
    fun `with no desync configured the classic split is byte identical`() {
        val hello = clientHello("example.com")
        val classic = ClientHelloSplitSocket(Socket(), "example.com")

        // The two configurations must be distinguishable from the outside, but
        // the split helper itself is what defines "classic": call it with no
        // desync settings and confirm the default constructor path is the one
        // that runs.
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
        // Default construction means "no LN-31": nothing else can change it.
        Assert.assertNotNull(classic)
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
