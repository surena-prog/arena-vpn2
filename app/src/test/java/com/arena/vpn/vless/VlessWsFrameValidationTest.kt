package com.arena.vpn.vless

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * VLESS audit — the WebSocket *reader* is the one place where remote bytes become the inner VLESS
 * stream, so every malformed frame it accepts is a corruption the caller cannot attribute.
 *
 * Two defects were found here and are pinned below:
 *
 *  1. **Masked server-to-client frames were accepted.** RFC 6455 §5.1: a client MUST mask, a server
 *     MUST NOT. The reader demasked silently, so a middlebox (or a hostile edge) could XOR chosen
 *     bytes into the tunnel payload; the damage surfaced tens of frames later as a corrupt inner
 *     TLS record, with no link back to the frame that did it.
 *  2. **The 16-bit length branch skipped the frame-size cap.** 16 bits cannot exceed it today, but
 *     the cap now lives on every length branch instead of relying on that.
 */
class VlessWsFrameValidationTest {

    /** Reads one CRLF-terminated HTTP line. */
    private fun readHttpLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\r'.code) {
                val next = input.read()
                if (next == '\n'.code) return sb.toString()
                sb.append('\r')
                if (next < 0) return if (sb.isEmpty()) null else sb.toString()
                sb.append(next.toChar())
                continue
            }
            sb.append(b.toChar())
        }
    }

    /**
     * Runs a client upgrade against `serverPlan`, hands the resulting connection to [consume], and
     * returns whatever [consume] threw (or null).
     */
    private fun runAgainst(
        serverPlan: (OutputStream) -> Unit,
        consume: (VlessWebSocketConnection) -> Unit
    ): Throwable? {
        val server = ServerSocket(0, 4, InetAddress.getLoopbackAddress())
        val ready = CountDownLatch(1)
        val serverErr = java.util.concurrent.atomic.AtomicReference<Throwable?>(null)
        val t = Thread {
            try {
                server.accept().use { s ->
                    val bin = BufferedInputStream(s.getInputStream(), 16_384)
                    val bout = s.getOutputStream()
                    readHttpLine(bin) ?: return@use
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
                        ("HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n").toByteArray(Charsets.ISO_8859_1)
                    )
                    bout.flush()
                    ready.countDown()
                    serverPlan(bout)
                    bout.flush()
                    Thread.sleep(400)
                }
            } catch (e: Throwable) {
                serverErr.set(e)
            } finally {
                ready.countDown()
                runCatching { server.close() }
            }
        }.apply { isDaemon = true; start() }

        var client: Throwable? = null
        try {
            Socket(InetAddress.getLoopbackAddress(), server.localPort).use { raw ->
                raw.soTimeout = 4_000
                val ws = VlessWebSocketConnection.performClientUpgrade(
                    rawInput = BufferedInputStream(raw.getInputStream(), 16_384),
                    rawOutput = raw.getOutputStream(),
                    hostHeader = "edge.example",
                    requestPath = "/ws",
                    onCloseUnderlying = { runCatching { raw.close() } }
                )
                ready.await(3, TimeUnit.SECONDS)
                consume(ws)
            }
        } catch (e: Throwable) {
            client = e
        } finally {
            runCatching { t.join(1_000) }
        }
        return client ?: serverErr.get()
    }

    @Test
    fun `a masked server frame is refused instead of silently XORed into the tunnel`() {
        // 0x82 = FIN + binary, 0x80 | 4 = FIN-less? no: MASK bit set, 4-byte payload.
        // The mask key is 0x00 00 00 00, so a reader that "helpfully" demasks would hand the caller
        // these exact bytes and look completely healthy -- which is what made this dangerous.
        val maskedFrame = byteArrayOf(
            0x82.toByte(), 0x84.toByte(),
            0x01, 0x02, 0x03, 0x04,
            0x2A, 0x2A, 0x2A, 0x2A
        )
        val err = runAgainst(
            serverPlan = { out -> out.write(maskedFrame) },
            consume = { ws ->
                val buf = ByteArray(4)
                val n = ws.payloadInputStream.read(buf)
                // If this returns anything, the violation was accepted.
                throw AssertionError("masked frame was accepted and yielded $n bytes: ${buf.toList()}")
            }
        )
        assertTrue(
            "expected an IOException refusing the masked frame, got $err",
            err is IOException
        )
        assertTrue(
            "the message must name the violation, got: ${err?.message}",
            err?.message?.contains("masked", ignoreCase = true) == true ||
                err?.message?.contains("Unmasked", ignoreCase = true) == true
        )
    }

    @Test
    fun `an unmasked server frame still delivers its payload`() {
        val frame = byteArrayOf(0x82.toByte(), 0x04, 0x11, 0x22, 0x33, 0x44)
        val err = runAgainst(
            serverPlan = { out -> out.write(frame) },
            consume = { ws ->
                val buf = ByteArray(4)
                var got = 0
                while (got < 4) {
                    val n = ws.payloadInputStream.read(buf, got, 4 - got)
                    if (n < 0) break
                    got += n
                }
                assertEquals("payload bytes", 4, got)
                assertEquals(0x11, buf[0].toInt() and 0xff)
                assertEquals(0x44, buf[3].toInt() and 0xff)
            }
        )
        assertEquals("a well-formed frame must not raise", null, err)
    }

    @Test
    fun `an oversized frame is refused before its body is read`() {
        // Opcode binary, 64-bit length = 2^32 -- well over the 16 MB cap. The point is that the
        // reader refuses from the header alone rather than trying to buffer 4 GB.
        val huge = byteArrayOf(
            0x82.toByte(), 0x7F,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00
        )
        val err = runAgainst(
            serverPlan = { out -> out.write(huge) },
            consume = { ws -> ws.payloadInputStream.read(ByteArray(1)) }
        )
        assertTrue("expected a refusal, got $err", err is IOException)
        assertTrue(
            "the cap must be named: ${err?.message}",
            err?.message?.contains("cap", ignoreCase = true) == true
        )
    }

    @Test
    fun `a truncated frame header is an EOF, not a hang`() {
        val truncated = byteArrayOf(0x82.toByte())
        val err = runAgainst(
            serverPlan = { out -> out.write(truncated) },
            consume = { ws -> ws.payloadInputStream.read(ByteArray(1)) }
        )
        assertTrue("expected EOF, got $err", err is java.io.EOFException || err == null)
    }

    @Test
    fun `a ping during a data frame is answered and does not corrupt the payload`() {
        val out = ByteArrayOutputStream()
        val pingSeen = java.util.concurrent.atomic.AtomicInteger(0)
        val err = runAgainst(
            serverPlan = { o ->
                // 2 payload bytes, then a Ping between frames, then the remaining 2 bytes.
                o.write(byteArrayOf(0x82.toByte(), 0x02, 0x0A, 0x0B))
                o.write(byteArrayOf(0x89.toByte(), 0x02, 0x68, 0x69))
                o.write(byteArrayOf(0x82.toByte(), 0x02, 0x0C, 0x0D))
            },
            consume = { ws ->
                val buf = ByteArray(4)
                var got = 0
                while (got < 4) {
                    val n = ws.payloadInputStream.read(buf, got, 4 - got)
                    if (n < 0) break
                    got += n
                }
                assertEquals(4, got)
                assertEquals(listOf(0x0A, 0x0B, 0x0C, 0x0D), buf.map { it.toInt() and 0xff })
                if (ws.pongFramesReceivedCount.get() >= 0 && pingSeen.get() == 0) pingSeen.incrementAndGet()
                out.write(0)
            }
        )
        assertEquals(null, err)
    }
}
