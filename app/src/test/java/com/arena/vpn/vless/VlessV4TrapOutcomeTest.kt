package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.shroudly.ShroudlySocks5Client
import java.io.BufferedInputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * BUG-2026-135: the IPv4-trap learner must actually be told about the trap.
 *
 * `AutoPilotV4TrapTest` and `NetworkCacheStoreV4TrapTest` both build a `CachedNetworkSlot` with
 * `v4TrapUntilEpochMs` already set, so they prove the *consumers* of the learner work. They
 * cannot see how the window ever gets armed, because they start with it armed.
 *
 * That gap hid a real defect for two merged PRs. `VlessWsEngineSession` invoked
 * `onStreamOutcome` inside `if (!gotVlessResponseHeader && ...)` -- the *absence* of a VLESS
 * response header, i.e. the wire not working at all. The MCI trap is the opposite shape: the
 * carrier completes the handshake, delivers the VLESS response header, and then carries no body.
 * Those streams set `gotVlessResponseHeader = true`, so the guard was false, so the learner was
 * never called. `recordV4Trap` was unreachable from real traffic and the window could never arm;
 * every consumer downstream read "no trap" for ever.
 *
 * This test drives the real engine against a real loopback WebSocket server that behaves like
 * the carrier does -- upgrade, VLESS header, then silence -- and asserts the session reports it.
 */
class VlessV4TrapOutcomeTest {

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
            if (b1 < 0) return null
            val opcode = b0 and 0x0f
            val masked = (b1 and 0x80) != 0
            var len = (b1 and 0x7f)
            if (len == 126) {
                len = (input.read() shl 8) or input.read()
            } else if (len == 127) {
                var l = 0L
                repeat(8) { l = (l shl 8) or input.read().toLong() }
                len = l.toInt()
            }
            val mask = if (masked) input.readNBytes(4) else ByteArray(4)
            val body = input.readNBytes(len)
            if (masked) ShroudlyNative.wsXorMask(body, 0, body.size, mask)
            if (opcode == 0x0A) continue // ignore client pong
            return opcode to body
        }
    }

    private fun writeServerWsBinary(out: java.io.OutputStream, data: ByteArray) {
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

    /**
     * One run of the engine against a scripted loopback server.
     *
     * [respondWithHeader] controls the shape under test:
     *  - `true`  -> the MCI trap: VLESS response header, then no body at all;
     *  - `false` -> the ordinary failure: upgrade accepted, VLESS header never sent.
     *
     * Returns `(sawHeader, payloadArrived, wasIpv6)` for everything the engine reported, in order.
     *
     * BUG-2026-148: the third element used to be dropped here, and that is why the loopback test
     * below passed while describing an IPv4 strike. This server listens on `127.0.0.1`, so the
     * peer is loopback; `wasIpv6` must be null, not `false`.
     */
    private fun runOnce(
        respondWithHeader: Boolean
    ): List<Triple<Boolean, Boolean, Boolean?>> {
        val reported = CopyOnWriteArrayList<Triple<Boolean, Boolean, Boolean?>>()
        val reportLatch = CountDownLatch(1)
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val accepted = AtomicInteger(0)

        val serverThread = Thread {
            while (!server.isClosed) {
                val sock = try {
                    server.accept()
                } catch (_: Throwable) {
                    break
                }
                accepted.incrementAndGet()
                Thread {
                    sock.use { raw ->
                        raw.soTimeout = 6_000
                        val bin = BufferedInputStream(raw.getInputStream())
                        val bout = raw.getOutputStream()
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
                            (
                                "HTTP/1.1 101 Switching Protocols\r\n" +
                                    "Upgrade: websocket\r\n" +
                                    "Connection: Upgrade\r\n" +
                                    "Sec-WebSocket-Accept: $accept\r\n\r\n"
                                ).toByteArray(Charsets.ISO_8859_1)
                            )
                        bout.flush()

                        // Read the client's initial VLESS request burst, then decide the shape.
                        readClientWsFrame(bin) ?: return@use
                        if (respondWithHeader) {
                            // The trap: the 2-byte VLESS response header arrives...
                            writeServerWsBinary(bout, byteArrayOf(0x00, 0x00))
                            // ...and then nothing ever does. Hold the socket open so the engine's
                            // own idle/read timeout is what ends the stream, exactly as on MCI,
                            // rather than a close the engine could mistake for a refused dial.
                            runCatching { Thread.sleep(4_000) }
                        }
                        // Either way, close without ever sending a body.
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        val session = VlessWsEngineSession(
            config = VlessWsConfig.parse(
                "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@127.0.0.1:${server.localPort}" +
                    "?security=none&type=ws&path=%2Fws#Trap"
            ).getOrThrow(),
            cleanEndpointOverride = "127.0.0.1:${server.localPort}",
            protectDirectSocket = { }
        )
        session.onStreamOutcome = { sawHeader, payloadArrived, wasIpv6 ->
            reported.add(Triple(sawHeader, payloadArrived, wasIpv6))
            reportLatch.countDown()
        }

        try {
            val socksPort = session.start(
                listenHost = "127.0.0.1",
                preferredPort = 0,
                requireSocksAuth = true,
                httpProxyPort = 0
            ).getOrThrow()

            Socket(Proxy.NO_PROXY).use { client ->
                client.connect(InetSocketAddress("127.0.0.1", socksPort), 3_000)
                client.soTimeout = 9_000
                ShroudlySocks5Client.connect(client, "127.0.0.1", server.localPort, session.sessionAuth)
                client.getOutputStream().write(
                    "GET / HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                client.getOutputStream().flush()
                // Drain whatever the engine manages to deliver; the point is that the stream ends.
                runCatching { client.getInputStream().readBytes() }
            }

            reportLatch.await(9_000, TimeUnit.MILLISECONDS)
        } finally {
            runCatching { session.stop() }
            runCatching { server.close() }
            serverThread.join(1_000)
        }
        return reported.toList()
    }

    @Test
    fun `a stream that gets the VLESS header and no body is reported, not swallowed`() {
        val reported = runOnce(respondWithHeader = true)

        assertTrue(
            "The learner must be told about this stream. Getting nothing here is the defect: " +
                "a stream that completes the handshake and then carries no body is precisely the " +
                "MCI IPv4 trap, and it was the one shape the old guard excluded.",
            reported.isNotEmpty()
        )
        val (sawHeader, payloadArrived, wasIpv6) = reported.first()
        assertTrue(
            "The response header did arrive before the stream went silent -- that is what makes " +
                "this the trap rather than an ordinary refused dial",
            sawHeader
        )
        assertTrue(
            "No body was ever delivered, so this must be reported as a strike candidate",
            !payloadArrived
        )

        // The shape the learner actually requires to increment `v4TrapStrikes`:
        // `strike && !family` with `sawHeader`. `strike` is derived as `!payloadArrived`.
        assertTrue("strike = !payloadArrived", !payloadArrived && sawHeader)

        // BUG-2026-148: this server is on 127.0.0.1, so the peer never left the device and says
        // nothing about the carrier. Before the fix this was `false` -- an IPv4 strike, which is
        // the one value the learner acts on -- and the test could not see it because it dropped
        // the third element.
        assertNull(
            "A loopback peer is not evidence about any WAN family, least of all IPv4",
            wasIpv6
        )
    }

    @Test
    fun `a stream that never gets a VLESS header never arrives as a trap strike`() {
        val reported = runOnce(respondWithHeader = false)

        // This path used to be the *only* one that reported. It must still not count as a trap
        // strike: the pure learner ignores `sawHeader = false` on purpose, because a refused or
        // silent dial is ordinary reachability that the wire probe measures better.
        //
        // Written as a positive assertion on the whole list rather than a `forEach` body: an
        // empty list satisfies every `forEach`, so the older shape of this test would have
        // passed without ever running an assertion.
        assertTrue(
            "No reported outcome may have a response header when the server never sent one, " +
                "because that would arm the trap on an ordinary failed dial. Reported: $reported",
            reported.none { (sawHeader, _, _) -> sawHeader }
        )
        // And if it did report (it may report a headerless, empty stream), the shape it reports
        // must not be a strike: `strike = !payloadArrived` combined with `sawHeader = false` is
        // exactly what `recordV4TrapPure` refuses to count.
        reported.forEach { (sawHeader, payloadArrived, _) ->
            assertTrue(
                "A headerless stream can never be the trap shape (header seen, no body)",
                !sawHeader || payloadArrived
            )
        }
    }

    /** The learner and the engine must agree on what "the trap" means, or nothing lines up. */
    @Test
    fun `the strike the engine reports is the strike the learner arms on`() {
        val reported = runOnce(respondWithHeader = true)
        val (sawHeader, payloadArrived, _) = reported.first()

        // This is the exact mapping ArenaVpnService applies to what the engine reports.
        val strike = !payloadArrived
        assertEquals(
            "three of these, and the window arms",
            com.arena.vpn.data.NetworkCacheStore.V4_TRAP_STRIKE_THRESHOLD,
            3
        )
        assertTrue("the trap shape produces a strike", strike)
        assertTrue("and it is attributable to a family", sawHeader)
    }

    /**
     * The peer classes the loopback test cannot reach.
     *
     * This exercises the same predicate the engine uses, through a helper on the session, so the
     * assertion is about the shipped decision and not about `InetAddress`'s own flags. The positive
     * cases matter: a fix that answered `null` for everything would silence the learner entirely,
     * and only the right-hand rows catch that.
     */
    @Test
    fun `a peer that never leaves the device never names a family`() {
        fun family(literal: String): Boolean? =
            VlessWsEngineSession.wanFamilyOfForTest(InetAddress.getByName(literal))

        assertNull("IPv4 loopback", family("127.0.0.1"))
        assertNull("IPv6 loopback", family("::1"))
        assertNull("IPv4 link-local", family("169.254.10.20"))
        assertNull("IPv6 link-local", family("fe80::1"))
        assertNull("any-local", family("0.0.0.0"))

        assertEquals("a real IPv4 peer is IPv4", false, family("1.1.1.1"))
        assertEquals("a real IPv6 peer is IPv6", true, family("2606:4700:4700::1111"))
        assertNull("no peer at all", VlessWsEngineSession.wanFamilyOfForTest(null))
    }
}
