package com.arena.vpn.vless

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketException

/** Buffers one full TLS record before the strict native cover transaction.
 * The original ClientHello bytes are never edited or plain-written as fallback.
 * Later records use the same socket normally. Not a listener or a SOCKS chain. */
internal class VlessDeceptionSocket(
    private val delegate: Socket,
    private val transact: (ByteArray) -> Unit
) : Socket() {
    @Volatile private var transactionReleased = false

    /** A TLS provider that bypassed our stream must not report an ordinary
     * handshake as a successful deception connection. */
    fun requireReleased() {
        if (!transactionReleased) {
            runCatching { delegate.close() }
            throw SocketException("TLS provider did not execute the VLESS deception transaction")
        }
    }

    private val output = object : OutputStream() {
        private val first = ByteArrayOutputStream()
        private var target = 5
        private var released = false
        private var failed = false
        override fun write(value: Int) = write(byteArrayOf(value.toByte()), 0, 1)
        @Synchronized
        override fun write(bytes: ByteArray, offset: Int, length: Int) {
            require(offset >= 0 && length >= 0 && offset <= bytes.size - length)
            if (failed) throw SocketException("VLESS deception transaction already failed")
            try {
                var at = offset
                val end = offset + length
                while (!released && at < end) {
                    val take = minOf(target - first.size(), end - at)
                    first.write(bytes, at, take)
                    at += take
                    if (first.size() != target) continue
                    if (target == 5) {
                        val head = first.toByteArray()
                        require(head[0] == 22.toByte() && head[1] == 3.toByte()) { "Expected TLS ClientHello" }
                        target = 5 + ((head[3].toInt() and 255) shl 8) + (head[4].toInt() and 255)
                        require(target in 9..65536) { "Invalid TLS cover size" }
                    } else {
                        transact(first.toByteArray())
                        transactionReleased = true
                        released = true
                        first.reset()
                    }
                }
                if (at < end) delegate.getOutputStream().write(bytes, at, end - at)
            } catch (error: Throwable) {
                failed = true
                runCatching { delegate.close() }
                throw error
            }
        }
        override fun flush() { if (released) delegate.getOutputStream().flush() }
        override fun close() = delegate.close()
    }

    override fun getInputStream(): InputStream = delegate.getInputStream()
    override fun getOutputStream(): OutputStream = output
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
