package com.arena.vpn.vless

import com.arena.vpn.shroudly.NativeDesyncPartialSendException
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.util.LogBuffer
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket

private const val LN31_MAX_FIRST_FLIGHT_BYTES = 65_536
private const val LN31_MAX_TLS_RECORD_BYTES = 18_432

internal class ClientHelloSplitSocket(
    private val delegate: Socket,
    private val sni: String,
    /**
     * LN-31: the embedded desync technique for the first flight.
     *
     * A configured native strategy must receive the complete TLS ClientHello, not
     * whichever fragment the TLS provider happened to pass to OutputStream.write first.
     * If the native bridge declines before sending, the old single-record split remains
     * the safe fallback. A possibly-partial native send is terminal: close, never replay.
     */
    private val desyncPreset: Int = -1,
    private val desyncDsl: String? = null,
    private val onNativeFirstFlightAttempted: ((Boolean) -> Unit)? = null,
    private val fakeSni: String? = null,
    private val fakeTtl: Int = 0,
    /** Injectable seam for deterministic JVM tests; production uses ShroudlyNative. */
    private val firstFlightSender: ((Socket, ByteArray, Int, Int) -> Boolean)? = null
) : Socket() {
    private val nativeDesyncConfigured: Boolean
        get() = desyncPreset >= 0 || !desyncDsl.isNullOrBlank()

    private sealed class HelloProbe {
        object NeedMore : HelloProbe()
        object Invalid : HelloProbe()
        data class Complete(val byteCount: Int, val recordCount: Int) : HelloProbe()
    }

    /** Incremental framing parser; it never assumes one write == one TLS record. */
    private class ClientHelloProgress {
        private val handshakeHeader = ByteArray(4)
        private var cursor = 0
        private var recordPayloadRemaining = 0
        private var recordCount = 0
        private var handshakeBytes = 0
        private var expectedHandshakeBytes = -1

        fun inspect(bytes: ByteArray, size: Int): HelloProbe {
            while (true) {
                if (recordPayloadRemaining == 0) {
                    if (cursor >= size) return HelloProbe.NeedMore
                    if (size - cursor < 5) return HelloProbe.NeedMore
                    if ((bytes[cursor].toInt() and 0xff) != 22 ||
                        (bytes[cursor + 1].toInt() and 0xff) != 3
                    ) return HelloProbe.Invalid
                    val recordLength = ((bytes[cursor + 3].toInt() and 0xff) shl 8) or
                        (bytes[cursor + 4].toInt() and 0xff)
                    if (recordLength !in 1..LN31_MAX_TLS_RECORD_BYTES) return HelloProbe.Invalid
                    cursor += 5
                    recordPayloadRemaining = recordLength
                    recordCount++
                }

                if (cursor >= size) return HelloProbe.NeedMore
                val available = minOf(size - cursor, recordPayloadRemaining)
                if (expectedHandshakeBytes >= 0 && handshakeBytes >= expectedHandshakeBytes) {
                    val trailing = minOf(available, recordPayloadRemaining)
                    cursor += trailing
                    recordPayloadRemaining -= trailing
                    return if (recordPayloadRemaining == 0) {
                        HelloProbe.Complete(cursor, recordCount)
                    } else {
                        HelloProbe.NeedMore
                    }
                }

                var consumed = 0
                while (consumed < available) {
                    val value = bytes[cursor + consumed]
                    if (handshakeBytes == 0 && value != 1.toByte()) return HelloProbe.Invalid
                    if (handshakeBytes < handshakeHeader.size) {
                        handshakeHeader[handshakeBytes] = value
                    }
                    handshakeBytes++
                    consumed++
                    if (handshakeBytes == handshakeHeader.size) {
                        val bodyLength = ((handshakeHeader[1].toInt() and 0xff) shl 16) or
                            ((handshakeHeader[2].toInt() and 0xff) shl 8) or
                            (handshakeHeader[3].toInt() and 0xff)
                        if (bodyLength !in 1..(LN31_MAX_FIRST_FLIGHT_BYTES - handshakeHeader.size)) {
                            return HelloProbe.Invalid
                        }
                        expectedHandshakeBytes = handshakeHeader.size + bodyLength
                    }
                    if (expectedHandshakeBytes >= 0 && handshakeBytes >= expectedHandshakeBytes) break
                }
                cursor += consumed
                recordPayloadRemaining -= consumed

                if (expectedHandshakeBytes >= 0 && handshakeBytes >= expectedHandshakeBytes) {
                    // Preserve the TLS record as a unit, including any trailing bytes in it.
                    val trailing = minOf(size - cursor, recordPayloadRemaining)
                    cursor += trailing
                    recordPayloadRemaining -= trailing
                    return if (recordPayloadRemaining == 0) {
                        HelloProbe.Complete(cursor, recordCount)
                    } else {
                        HelloProbe.NeedMore
                    }
                }
                if (recordPayloadRemaining > 0) return HelloProbe.NeedMore
            }
        }
    }

    private val splitOutput: OutputStream by lazy {
        object : OutputStream() {
            private val rawOut = delegate.getOutputStream()
            private var firstFlightHandled = false
            private var terminalFailure: NativeDesyncPartialSendException? = null
            private var pending = ByteArray(256)
            private var pendingSize = 0
            private val helloProgress = ClientHelloProgress()

            @Synchronized
            override fun write(value: Int) {
                terminalFailure?.let { throw it }
                if (firstFlightHandled) rawOut.write(value)
                else writeFirstFlight(byteArrayOf(value.toByte()), 0, 1)
            }

            @Synchronized
            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                require(offset >= 0 && length >= 0 && offset <= bytes.size - length)
                if (length <= 0) return
                terminalFailure?.let { throw it }
                if (firstFlightHandled) rawOut.write(bytes, offset, length)
                else writeFirstFlight(bytes, offset, length)
            }

            private fun writeFirstFlight(bytes: ByteArray, offset: Int, length: Int) {
                var at = offset
                val end = offset + length
                while (at < end && !firstFlightHandled) {
                    val room = LN31_MAX_FIRST_FLIGHT_BYTES - pendingSize
                    if (room <= 0) {
                        releasePendingVerbatim("size-limit")
                        break
                    }
                    val take = minOf(room, end - at)
                    ensurePendingCapacity(pendingSize + take)
                    bytes.copyInto(pending, pendingSize, at, at + take)
                    pendingSize += take
                    at += take

                    when (val probe = helloProgress.inspect(pending, pendingSize)) {
                        is HelloProbe.Complete -> emitCompleteHello(probe.byteCount, probe.recordCount)
                        HelloProbe.Invalid -> releasePendingVerbatim("invalid-clienthello")
                        HelloProbe.NeedMore -> if (pendingSize == LN31_MAX_FIRST_FLIGHT_BYTES) {
                            releasePendingVerbatim("size-limit")
                        }
                    }
                }
                if (at < end) rawOut.write(bytes, at, end - at)
            }

            private fun ensurePendingCapacity(required: Int) {
                if (required <= pending.size) return
                var next = pending.size
                while (next < required) next = minOf(LN31_MAX_FIRST_FLIGHT_BYTES, next * 2)
                pending = pending.copyOf(next)
            }

            private fun emitCompleteHello(helloLength: Int, recordCount: Int) {
                val combined = pending.copyOf(pendingSize)
                val hello = combined.copyOfRange(0, helloLength)
                val trailing = combined.copyOfRange(helloLength, combined.size)
                firstFlightHandled = true
                pendingSize = 0

                if (recordCount != 1) {
                    if (nativeDesyncConfigured) {
                        onNativeFirstFlightAttempted?.invoke(false)
                        LogBuffer.append(
                            "WARN",
                            "[VLESS-LN31] ClientHello spans $recordCount TLS records; native single-record strategy skipped"
                        )
                    }
                    rawOut.write(hello)
                    if (trailing.isNotEmpty()) rawOut.write(trailing)
                    return
                }

                if (!nativeDesyncConfigured) {
                    val split = VlessWsEngineSession.splitTlsClientHelloRecord(hello, 0, hello.size, sni)
                    if (split != null) {
                        rawOut.write(split.first)
                        rawOut.flush()
                        rawOut.write(split.second)
                        rawOut.flush()
                    } else {
                        rawOut.write(hello)
                    }
                    if (trailing.isNotEmpty()) rawOut.write(trailing)
                    return
                }

                val applied = try {
                    firstFlightSender?.invoke(delegate, hello, 0, hello.size)
                        ?: ShroudlyNative.sendDesyncFirstFlight(
                            delegate, hello, 0, hello.size, desyncPreset, desyncDsl, fakeSni, fakeTtl
                        )
                } catch (error: NativeDesyncPartialSendException) {
                    // The preset ladder may try a different technique only on a new socket.
                    terminalFailure = error
                    runCatching { delegate.close() }
                    runCatching { onNativeFirstFlightAttempted?.invoke(true) }
                    LogBuffer.append("WARN", "[VLESS-LN31] native first-flight may be partial; socket closed, no replay")
                    throw error
                }
                onNativeFirstFlightAttempted?.invoke(applied)
                if (applied) {
                    if (trailing.isNotEmpty()) rawOut.write(trailing)
                    return
                }
                LogBuffer.append("WARN", "[VLESS-LN31] native first-flight declined; using classic TLS split fallback")
                val split = VlessWsEngineSession.splitTlsClientHelloRecord(hello, 0, hello.size, sni)
                if (split != null) {
                    rawOut.write(split.first)
                    rawOut.flush()
                    rawOut.write(split.second)
                    rawOut.flush()
                } else {
                    rawOut.write(hello)
                }
                if (trailing.isNotEmpty()) rawOut.write(trailing)
            }

            private fun releasePendingVerbatim(reason: String) {
                firstFlightHandled = true
                val length = pendingSize
                pendingSize = 0
                if (nativeDesyncConfigured) onNativeFirstFlightAttempted?.invoke(false)
                LogBuffer.append("WARN", "[VLESS-LN31] first-flight buffered bytes not a complete ClientHello ($reason); raw fallback")
                if (length > 0) rawOut.write(pending, 0, length)
            }

            @Synchronized
            override fun flush() {
                terminalFailure?.let { throw it }
                // Do not flush an incomplete ClientHello: a later provider write may complete it.
                if (firstFlightHandled) rawOut.flush()
            }

            override fun close() = rawOut.close()
        }
    }

    override fun getInputStream(): InputStream = delegate.getInputStream()
    override fun getOutputStream(): OutputStream = splitOutput
    override fun isConnected(): Boolean = delegate.isConnected
    override fun isClosed(): Boolean = delegate.isClosed
    override fun isBound(): Boolean = delegate.isBound
    override fun isInputShutdown(): Boolean = delegate.isInputShutdown
    override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
    override fun getInetAddress(): InetAddress? = delegate.inetAddress
    override fun getLocalAddress(): InetAddress = delegate.localAddress
    override fun getPort(): Int = delegate.port
    override fun getLocalPort(): Int = delegate.localPort
    override fun getRemoteSocketAddress() = delegate.remoteSocketAddress
    override fun getLocalSocketAddress() = delegate.localSocketAddress
    override fun setSoTimeout(timeout: Int) {
        delegate.soTimeout = timeout
    }
    override fun getSoTimeout(): Int = delegate.soTimeout
    override fun setTcpNoDelay(on: Boolean) {
        delegate.tcpNoDelay = on
    }
    override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
    override fun setKeepAlive(on: Boolean) {
        delegate.keepAlive = on
    }
    override fun getKeepAlive(): Boolean = delegate.keepAlive
    override fun setReceiveBufferSize(size: Int) {
        delegate.receiveBufferSize = size
    }
    override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize
    override fun setSendBufferSize(size: Int) {
        delegate.sendBufferSize = size
    }
    override fun getSendBufferSize(): Int = delegate.sendBufferSize
    override fun setReuseAddress(on: Boolean) {
        delegate.reuseAddress = on
    }
    override fun getReuseAddress(): Boolean = delegate.reuseAddress
    override fun setOOBInline(on: Boolean) {
        delegate.oobInline = on
    }
    override fun getOOBInline(): Boolean = delegate.oobInline
    override fun setSoLinger(on: Boolean, linger: Int) {
        delegate.setSoLinger(on, linger)
    }
    override fun getSoLinger(): Int = delegate.soLinger
    override fun setTrafficClass(tc: Int) {
        delegate.trafficClass = tc
    }
    override fun getTrafficClass(): Int = delegate.trafficClass
    override fun getChannel() = delegate.channel
    override fun shutdownInput() = delegate.shutdownInput()
    override fun shutdownOutput() = delegate.shutdownOutput()
    override fun sendUrgentData(data: Int) = delegate.sendUrgentData(data)
    override fun close() = delegate.close()
}

/**
 * Wave 3 (`oob.0,0` MCI Serverless): Lightweight zero-FD `Socket` wrapper that keeps authentic
 * single-record TLS `ClientHello` framing (NO `tlsrec` record splitting!) while slicing the first
 * outbound write at byte 75 (`fragment("1-1", 75, delay=28ms, maxSplit=2)`) and appending a
 * payload-attached `MSG_OOB` urgent byte (`0x00`) to each of the first two TCP segments at normal
 * socket TTL.
 */
internal class ClientHelloOobSocket(
    private val delegate: Socket,
    private val sliceOffset: Int = 75,
    private val interSegmentDelayMs: Long = 30L
) : Socket() {
    private val oobOutput: OutputStream by lazy {
        object : OutputStream() {
            private val rawOut = delegate.getOutputStream()
            private var handshakeHandled = false
            private val coalesceBuf = ByteArrayOutputStream(576)

            private fun sendOobSlice(buf: ByteArray, offset: Int, length: Int) {
                if (length <= 0) return
                if (ShroudlyNative.sendSocketOobSegment(delegate, buf, offset, length, 0x00)) {
                    return
                }
                rawOut.write(buf, offset, length)
                rawOut.flush()
            }

            private fun emitSlicedClientHello(full: ByteArray, off: Int, len: Int) {
                val cut = sliceOffset.coerceIn(16, 120)
                val isLoopback = delegate.inetAddress?.isLoopbackAddress == true
                if (len > cut + 8) {
                    sendOobSlice(full, off, cut)
                    if (interSegmentDelayMs > 0L && !Thread.currentThread().isInterrupted) {
                        runCatching { Thread.sleep(interSegmentDelayMs) }
                    }
                    if (!isLoopback) {
                        sendOobSlice(full, off + cut, len - cut)
                    } else {
                        rawOut.write(full, off + cut, len - cut)
                        rawOut.flush()
                    }
                } else {
                    sendOobSlice(full, off, len)
                }
            }

            override fun write(b: Int) {
                write(byteArrayOf(b.toByte()), 0, 1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len <= 0) return
                if (handshakeHandled) {
                    rawOut.write(b, off, len)
                    return
                }
                val minSliceLen = sliceOffset.coerceIn(16, 120) + 9
                if (coalesceBuf.size() == 0 && len >= minSliceLen) {
                    handshakeHandled = true
                    emitSlicedClientHello(b, off, len)
                    return
                }
                val firstByte = if (coalesceBuf.size() > 0) {
                    coalesceBuf.toByteArray()[0].toInt() and 0xff
                } else {
                    b[off].toInt() and 0xff
                }
                if (firstByte != 0x16) {
                    handshakeHandled = true
                    emitSlicedClientHello(b, off, len)
                    return
                }
                coalesceBuf.write(b, off, len)
                val cur = coalesceBuf.toByteArray()
                if (cur.size >= 5) {
                    val recBodyLen = ((cur[3].toInt() and 0xff) shl 8) or (cur[4].toInt() and 0xff)
                    val expectedTotal = 5 + recBodyLen
                    if (cur.size >= expectedTotal || cur.size >= minSliceLen || expectedTotal > 8192) {
                        handshakeHandled = true
                        coalesceBuf.reset()
                        emitSlicedClientHello(cur, 0, cur.size)
                    }
                }
            }

            override fun flush() {
                if (!handshakeHandled && coalesceBuf.size() >= sliceOffset.coerceIn(16, 120) + 9) {
                    val cur = coalesceBuf.toByteArray()
                    handshakeHandled = true
                    coalesceBuf.reset()
                    emitSlicedClientHello(cur, 0, cur.size)
                    return
                }
                rawOut.flush()
            }

            override fun close() {
                if (!handshakeHandled && coalesceBuf.size() > 0) {
                    val cur = coalesceBuf.toByteArray()
                    handshakeHandled = true
                    coalesceBuf.reset()
                    runCatching { rawOut.write(cur, 0, cur.size) }
                }
                rawOut.close()
            }
        }
    }

    override fun getInputStream(): InputStream = delegate.getInputStream()
    override fun getOutputStream(): OutputStream = oobOutput
    override fun isConnected(): Boolean = delegate.isConnected
    override fun isClosed(): Boolean = delegate.isClosed
    override fun isBound(): Boolean = delegate.isBound
    override fun isInputShutdown(): Boolean = delegate.isInputShutdown
    override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
    override fun getInetAddress(): InetAddress? = delegate.inetAddress
    override fun getLocalAddress(): InetAddress = delegate.localAddress
    override fun getPort(): Int = delegate.port
    override fun getLocalPort(): Int = delegate.localPort
    override fun getRemoteSocketAddress() = delegate.remoteSocketAddress
    override fun getLocalSocketAddress() = delegate.localSocketAddress
    override fun setSoTimeout(timeout: Int) {
        delegate.soTimeout = timeout
    }
    override fun getSoTimeout(): Int = delegate.soTimeout
    override fun setTcpNoDelay(on: Boolean) {
        delegate.tcpNoDelay = on
    }
    override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
    override fun setKeepAlive(on: Boolean) {
        delegate.keepAlive = on
    }
    override fun getKeepAlive(): Boolean = delegate.keepAlive
    override fun setReceiveBufferSize(size: Int) {
        delegate.receiveBufferSize = size
    }
    override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize
    override fun setSendBufferSize(size: Int) {
        delegate.sendBufferSize = size
    }
    override fun getSendBufferSize(): Int = delegate.sendBufferSize
    override fun setReuseAddress(on: Boolean) {
        delegate.reuseAddress = on
    }
    override fun getReuseAddress(): Boolean = delegate.reuseAddress
    override fun setOOBInline(on: Boolean) {
        delegate.oobInline = on
    }
    override fun getOOBInline(): Boolean = delegate.oobInline
    override fun setSoLinger(on: Boolean, linger: Int) {
        delegate.setSoLinger(on, linger)
    }
    override fun getSoLinger(): Int = delegate.soLinger
    override fun setTrafficClass(tc: Int) {
        delegate.trafficClass = tc
    }
    override fun getTrafficClass(): Int = delegate.trafficClass
    override fun getChannel() = delegate.channel
    override fun shutdownInput() = delegate.shutdownInput()
    override fun shutdownOutput() = delegate.shutdownOutput()
    override fun sendUrgentData(data: Int) = delegate.sendUrgentData(data)
}
