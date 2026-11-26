package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyNative
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket

internal class ClientHelloSplitSocket(
    private val delegate: Socket,
    private val sni: String,
    /**
     * LN-31: the embedded desync technique for the first flight.
     *
     * `preset` -1 with a blank `dsl` (the default) keeps the behaviour this
     * class had: one record split at a fixed point. Otherwise the whole
     * Shroudly arsenal is applied instead, and the split below is skipped --
     * doing both would cut a handshake twice, which is not a technique but a
     * malformed record.
     */
    private val desyncPreset: Int = -1,
    private val desyncDsl: String? = null,
    private val onDesyncFirstFlightApplied: ((Boolean) -> Unit)? = null,
    private val fakeSni: String? = null,
    private val fakeTtl: Int = 0
) : Socket() {
    private val splitOutput: OutputStream by lazy {
        object : OutputStream() {
            private val rawOut = delegate.getOutputStream()
            private var firstWrite = true

            override fun write(b: Int) {
                firstWrite = false
                rawOut.write(b)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len <= 0) return
                if (firstWrite) {
                    firstWrite = false
                    // LN-31 first: the full arsenal owns the first flight when
                    // it is configured. It sends the bytes itself, so a true
                    // return means this write is done.
                    if (desyncPreset >= 0 || !desyncDsl.isNullOrBlank()) {
                        val applied = ShroudlyNative.sendDesyncFirstFlight(
                            delegate, b, off, len, desyncPreset, desyncDsl, fakeSni, fakeTtl
                        )
                        onDesyncFirstFlightApplied?.invoke(applied)
                        if (applied) return
                        // Not sent (no native, old API, loopback): fall through
                        // to the classic split rather than plain-writing, so a
                        // configured profile still gets its split.
                    }
                    val split = VlessWsEngineSession.splitTlsClientHelloRecord(b, off, len, sni)
                    if (split != null) {
                        rawOut.write(split.first)
                        rawOut.flush()
                        rawOut.write(split.second)
                        rawOut.flush()
                        return
                    }
                }
                rawOut.write(b, off, len)
            }

            override fun flush() = rawOut.flush()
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
