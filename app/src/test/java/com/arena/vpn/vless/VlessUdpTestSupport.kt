package com.arena.vpn.vless

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

internal object VlessUdpTestSupport {
    const val TEST_UUID = "d342d11e-d424-4583-b36e-524ab1f0afa4"
    val DEFAULT_TARGET = byteArrayOf(8, 8, 8, 8)

    fun mockConfig(port: Int): VlessWsConfig = VlessWsConfig.parse(
        "vless://$TEST_UUID@127.0.0.1:$port" +
            "?security=none&type=ws&host=worker.test&path=%2Fws#Mock"
    ).getOrThrow()

    fun openAssociation(localPort: Int): VlessUdpAssociation {
        val control = Socket(Proxy.NO_PROXY)
        try {
            control.connect(InetSocketAddress("127.0.0.1", localPort), 2_000)
            control.soTimeout = 5_000
            val inp = control.getInputStream()
            val out = control.getOutputStream()
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            check(inp.readNBytes(2).contentEquals(byteArrayOf(5, 0))) { "SOCKS greeting failed" }
            out.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
            out.flush()
            val reply = inp.readNBytes(10)
            check(reply.size == 10 && reply[0].toInt() == 5 && reply[1].toInt() == 0) {
                "UDP associate failed: ${reply.joinToString()}"
            }
            val relayPort = ((reply[8].toInt() and 0xff) shl 8) or (reply[9].toInt() and 0xff)
            val udp = DatagramSocket()
            return VlessUdpAssociation(control, udp, relayPort)
        } catch (t: Throwable) {
            runCatching { control.close() }
            throw t
        }
    }
}

internal class VlessUdpAssociation(
    private val control: Socket,
    private val udp: DatagramSocket,
    val relayPort: Int
) : Closeable {
    fun send(
        payload: ByteArray,
        target: ByteArray = VlessUdpTestSupport.DEFAULT_TARGET,
        targetPort: Int = 53
    ) {
        val request = byteArrayOf(0, 0, 0, 1) + target + byteArrayOf(
            ((targetPort ushr 8) and 0xff).toByte(),
            (targetPort and 0xff).toByte()
        ) + payload
        udp.send(
            DatagramPacket(
                request,
                request.size,
                InetAddress.getByName("127.0.0.1"),
                relayPort
            )
        )
    }

    fun receive(timeoutMs: Int = 4_000): ByteArray {
        udp.soTimeout = timeoutMs
        val buf = ByteArray(8_192)
        val packet = DatagramPacket(buf, buf.size)
        udp.receive(packet)
        val bytes = buf.copyOf(packet.length)
        check(bytes.size >= 10 && bytes[0].toInt() == 0 && bytes[1].toInt() == 0 && bytes[2].toInt() == 0) {
            "Malformed SOCKS UDP response"
        }
        val headerLength = when (bytes[3].toInt()) {
            1 -> 10
            3 -> 7 + (bytes[4].toInt() and 0xff)
            4 -> 22
            else -> throw AssertionError("Unknown SOCKS UDP ATYP: ${bytes[3]}")
        }
        check(packet.length > headerLength) { "Empty SOCKS UDP response" }
        return bytes.copyOfRange(headerLength, packet.length)
    }

    fun exchange(
        text: String,
        target: ByteArray = VlessUdpTestSupport.DEFAULT_TARGET,
        targetPort: Int = 53,
        timeoutMs: Int = 4_000
    ): String = String(exchange(text.toByteArray(Charsets.UTF_8), target, targetPort, timeoutMs), Charsets.UTF_8)

    fun exchange(
        payload: ByteArray,
        target: ByteArray = VlessUdpTestSupport.DEFAULT_TARGET,
        targetPort: Int = 53,
        timeoutMs: Int = 4_000
    ): ByteArray {
        send(payload, target, targetPort)
        return receive(timeoutMs)
    }

    override fun close() {
        runCatching { udp.close() }
        runCatching { control.close() }
    }
}

internal data class VlessMockUdpBehavior(
    val fragmentResponses: Boolean = false,
    val coalesceResponsePairs: Boolean = false,
    val closeFirstConnectionAfterResponse: Boolean = false,
    val malformedFirstResponseLength: Boolean = false
)

/** A strict, multi-message VLESS CMD_UDP over RFC6455 server with observable thread failures. */
internal class VlessMockUdpServer(
    private val behavior: VlessMockUdpBehavior = VlessMockUdpBehavior()
) : Closeable {
    val server = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
    val connections = AtomicInteger(0)
    val datagrams = AtomicInteger(0)
    @Volatile private var closing = false
    private val failures = ConcurrentLinkedQueue<Throwable>()
    private val clientSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val clientThreads = ConcurrentHashMap.newKeySet<Thread>()

    private val acceptThread = Thread({
        while (!server.isClosed) {
            val socket = runCatching { server.accept() }.getOrNull() ?: break
            val connectionId = connections.incrementAndGet()
            clientSockets.add(socket)
            val thread = Thread({
                try {
                    serve(socket, connectionId)
                } catch (t: Throwable) {
                    if (!closing) failures.add(t)
                } finally {
                    clientSockets.remove(socket)
                    clientThreads.remove(Thread.currentThread())
                    runCatching { socket.close() }
                }
            }, "mock-vless-udp-connection-$connectionId")
            clientThreads.add(thread)
            thread.isDaemon = true
            thread.start()
        }
    }, "mock-vless-udp-accept").apply {
        isDaemon = true
        start()
    }

    private fun serve(socket: Socket, connectionId: Int) {
        val inp = BufferedInputStream(socket.getInputStream())
        val out = socket.getOutputStream()
        readHttpLine(inp)
        var key = ""
        while (true) {
            val header = readHttpLine(inp) ?: return
            if (header.isEmpty()) break
            if (header.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) {
                key = header.substringAfter(':').trim()
            }
        }
        val response = "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\nConnection: Upgrade\r\n" +
            "Sec-WebSocket-Accept: ${acceptKey(key)}\r\n\r\n"
        out.write(response.toByteArray(Charsets.US_ASCII))
        out.flush()

        val first = readClientFrame(inp) ?: return
        check(first.first == 0x02) { "First client WS frame is not binary" }
        val header = ByteArrayInputStream(first.second)
        check(header.read() == 0) { "Unsupported VLESS version" }
        header.skip(16)
        val addons = header.read()
        if (addons > 0) header.skip(addons.toLong())
        check(header.read() == VlessWire.CMD_UDP) { "Expected CMD_UDP" }
        header.read()
        header.read()
        when (header.read()) {
            1 -> header.skip(4)
            3 -> header.skip(header.read().toLong())
            4 -> header.skip(16)
        }

        var pending = header.readBytes()
        var includeResponseHeader = true
        val coalesced = ArrayList<ByteArray>(2)
        while (true) {
            if (pending.isNotEmpty()) {
                check(pending.size >= 2) { "Missing UDP length prefix" }
                val size = ((pending[0].toInt() and 0xff) shl 8) or (pending[1].toInt() and 0xff)
                check(size + 2 == pending.size) { "Expected one datagram per client WS message" }
                val sequence = datagrams.incrementAndGet()
                val responseBytes = udpResponse(
                    pending.copyOfRange(2, pending.size),
                    includeResponseHeader,
                    sequence
                )
                val responseHeaderBytes = if (includeResponseHeader) 2 else 0
                includeResponseHeader = false
                when {
                    behavior.malformedFirstResponseLength && connectionId == 1 -> {
                        val malformed = responseBytes.copyOf(responseHeaderBytes + 2)
                        malformed[responseHeaderBytes] = 0
                        malformed[responseHeaderBytes + 1] = 0
                        writeServerFrame(out, malformed)
                    }
                    behavior.coalesceResponsePairs -> {
                        coalesced += responseBytes
                        if (coalesced.size == 2) {
                            writeServerFrame(out, coalesced.fold(ByteArrayOutputStream()) { acc, bytes ->
                                acc.write(bytes)
                                acc
                            }.toByteArray())
                            coalesced.clear()
                        }
                    }
                    behavior.fragmentResponses -> writeFragmentedResponse(out, responseBytes)
                    else -> writeServerFrame(out, responseBytes)
                }
                if (behavior.closeFirstConnectionAfterResponse && connectionId == 1) return
            }
            val frame = readClientFrame(inp) ?: break
            when (frame.first) {
                0x08 -> break
                0x09 -> writeServerFrame(out, frame.second, opcode = 0x0A)
                0x0A -> Unit
                0x02 -> pending = frame.second
            }
        }
    }

    fun assertHealthy() {
        failures.firstOrNull()?.let { throw AssertionError("Mock VLESS server failed", it) }
    }

    override fun close() {
        closing = true
        runCatching { server.close() }
        clientSockets.forEach { runCatching { it.close() } }
        acceptThread.join(1_000L)
        clientThreads.forEach { it.join(1_000L) }
        assertHealthy()
    }

    companion object {
        private fun acceptKey(key: String): String = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-1").digest(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII)
            )
        )

        private fun readHttpLine(inp: InputStream): String? {
            val out = StringBuilder()
            while (true) {
                val b = inp.read()
                if (b < 0) return if (out.isEmpty()) null else out.toString()
                if (b == '\n'.code) return out.toString().removeSuffix("\r")
                out.append(b.toChar())
            }
        }

        private fun readClientFrame(inp: InputStream): Pair<Int, ByteArray>? {
            val b0 = inp.read()
            if (b0 < 0) return null
            val b1 = inp.read()
            if (b1 < 0) throw EOFException("Truncated WS frame")
            var length = b1 and 0x7f
            if (length == 126) length = (inp.read() shl 8) or inp.read()
            check(length in 0..16_384) { "Unexpected test WS frame length: $length" }
            val masked = (b1 and 0x80) != 0
            val mask = if (masked) inp.readNBytes(4) else ByteArray(0)
            val body = inp.readNBytes(length)
            check(body.size == length) { "Truncated WS frame body" }
            if (masked) {
                for (i in body.indices) body[i] = (body[i].toInt() xor mask[i % 4].toInt()).toByte()
            }
            return (b0 and 0x0f) to body
        }

        private fun writeFragmentedResponse(out: OutputStream, body: ByteArray) {
            check(body.size > 6)
            val firstCut = 1
            val secondCut = 4
            writeServerFrame(out, body.copyOfRange(0, firstCut))
            writeServerFrame(out, body.copyOfRange(firstCut, secondCut))
            writeServerFrame(out, body.copyOfRange(secondCut, body.size))
        }

        private fun writeServerFrame(out: OutputStream, body: ByteArray, opcode: Int = 0x02) {
            out.write(0x80 or opcode)
            if (body.size <= 125) {
                out.write(body.size)
            } else {
                out.write(126)
                out.write((body.size ushr 8) and 0xff)
                out.write(body.size and 0xff)
            }
            out.write(body)
            out.flush()
        }

        private fun udpResponse(payload: ByteArray, includeHeader: Boolean, sequence: Int): ByteArray {
            val body = "R$sequence:${String(payload, Charsets.UTF_8)}".toByteArray(Charsets.UTF_8)
            val out = ByteArrayOutputStream()
            if (includeHeader) out.write(byteArrayOf(0, 0))
            out.write((body.size ushr 8) and 0xff)
            out.write(body.size and 0xff)
            out.write(body)
            return out.toByteArray()
        }
    }
}
