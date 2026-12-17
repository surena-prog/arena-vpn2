package com.arena.vpn.vless

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketException

/** Buffers the complete TLS ClientHello, including provider fragmentation, before the strict
 * native cover transaction. The original wire framing is never edited or plain-written as
 * fallback. Later records use the same socket normally. Not a listener or a SOCKS chain. */
internal class VlessDeceptionSocket(
    private val delegate: Socket,
    private val transact: (ByteArray) -> Unit
) : Socket() {
    @Volatile private var transactionReleased = false
    @Volatile private var transactionFailure: Throwable? = null

    internal fun failure(): Throwable? = transactionFailure

    /** A TLS provider that bypassed our stream must not report an ordinary
     * handshake as a successful deception connection. */
    fun requireReleased() {
        if (!transactionReleased) {
            runCatching { delegate.close() }
            throw (transactionFailure ?: SocketException("TLS provider did not execute the VLESS deception transaction"))
        }
    }

    private val output = object : OutputStream() {
        private val first = ByteArrayOutputStream()
        private val header = ByteArray(5)
        private val handshakeHeader = ByteArray(4)
        private var headerAt = 0
        private var recordRemaining = 0
        private var handshakeSeen = 0
        private var handshakeTarget = 0
        private var released = false
        private var failed = false

        override fun write(value: Int) = write(byteArrayOf(value.toByte()), 0, 1)
        @Synchronized
        override fun write(bytes: ByteArray, offset: Int, length: Int) {
            require(offset >= 0 && length >= 0 && offset <= bytes.size - length)
            if (failed) throw (transactionFailure ?: SocketException("VLESS deception transaction already failed"))
            try {
                var at = offset
                val end = offset + length
                while (!released && at < end) {
                    if (recordRemaining == 0) {
                        val take = minOf(5 - headerAt, end - at)
                        bytes.copyInto(header, headerAt, at, at + take)
                        headerAt += take
                        at += take
                        if (headerAt < 5) continue
                        require(header[0] == 22.toByte() && header[1] == 3.toByte()) { "Expected TLS ClientHello" }
                        recordRemaining = ((header[3].toInt() and 255) shl 8) + (header[4].toInt() and 255)
                        require(recordRemaining in 1..18_432) { "Invalid TLS cover size" }
                        require(first.size() + 5 + recordRemaining <= 65_536) { "VLESS deception ClientHello exceeds 65536 bytes" }
                        first.write(header, 0, 5)
                        headerAt = 0
                        continue
                    }
                    val take = minOf(recordRemaining, if (handshakeTarget > 0) handshakeTarget - handshakeSeen else end - at)
                        .coerceAtMost(end - at)
                    if (handshakeSeen == 0) require(bytes[at] == 1.toByte()) { "Expected TLS ClientHello handshake" }
                    val copyHeader = minOf(4 - handshakeSeen.coerceAtMost(4), take)
                    if (copyHeader > 0) bytes.copyInto(handshakeHeader, handshakeSeen, at, at + copyHeader)
                    first.write(bytes, at, take)
                    at += take
                    recordRemaining -= take
                    handshakeSeen += take
                    if (handshakeSeen >= 4 && handshakeTarget == 0) {
                        val body = ((handshakeHeader[1].toInt() and 255) shl 16) +
                            ((handshakeHeader[2].toInt() and 255) shl 8) + (handshakeHeader[3].toInt() and 255)
                        require(body > 0 && body <= 65_527) { "Invalid TLS ClientHello length" }
                        handshakeTarget = 4 + body
                    }
                    if (handshakeTarget > 0) {
                        require(handshakeSeen <= handshakeTarget) { "VLESS deception does not support a coalesced trailing handshake message" }
                    }
                    if (handshakeTarget > 0 && handshakeSeen == handshakeTarget) {
                        require(recordRemaining == 0) { "VLESS deception does not support a coalesced trailing handshake message" }
                        transact(first.toByteArray())
                        transactionReleased = true
                        released = true
                        first.reset()
                    }
                }
                if (at < end) delegate.getOutputStream().write(bytes, at, end - at)
            } catch (error: Throwable) {
                failed = true
                transactionFailure = error
                runCatching { delegate.close() }
                throw error
            }
        }
        override fun flush() { if (released) delegate.getOutputStream().flush() }
        override fun close() = delegate.close()
    }

    companion object {
        internal fun validateCoverSni(wire: ByteArray, cover: String) {
            if (cover.isEmpty()) return // native Auto selects a distinct, fitting cover
            val wireSni = clientHelloSni(wire) ?: return // native reports malformed/missing SNI
            if (cover.equals(wireSni, ignoreCase = true)) {
                throw SocketException("VLESS deception cover SNI equals the real wire SNI; choose a different cover or Auto; no fallback was sent")
            }
            val coverLength = cover.toByteArray(Charsets.US_ASCII).size
            if (coverLength > wireSni.length) {
                throw SocketException("VLESS deception cover SNI is too long ($coverLength > wire SNI ${wireSni.length}); choose a shorter cover or Auto; no fallback was sent")
            }
        }

        /** Real wire SNI size, independent of the configured URI (ECH may change the outer name). */
        internal fun clientHelloSniLength(wire: ByteArray): Int? = clientHelloSni(wire)?.length

        internal fun clientHelloSni(wire: ByteArray): String? {
            if (wire.size < 9) return null
            val flat = ByteArrayOutputStream()
            var at = 0
            while (at < wire.size) {
                if (at + 5 > wire.size || wire[at] != 22.toByte() || wire[at + 1] != 3.toByte()) return null
                val length = ((wire[at + 3].toInt() and 255) shl 8) + (wire[at + 4].toInt() and 255)
                if (length == 0 || at + 5 + length > wire.size) return null
                if (at == 0) flat.write(wire, 0, 5)
                flat.write(wire, at + 5, length)
                at += 5 + length
            }
            val data = flat.toByteArray()
            if (data.size < 9 || data[5] != 1.toByte()) return null
            val handshakeLength = ((data[6].toInt() and 255) shl 16) + ((data[7].toInt() and 255) shl 8) + (data[8].toInt() and 255)
            if (handshakeLength + 9 != data.size || data.size < 44 || (data[43].toInt() and 255) > 32) return null
            var p = 44 + (data[43].toInt() and 255)
            if (p + 2 > data.size) return null
            p += 2 + ((data[p].toInt() and 255) shl 8) + (data[p + 1].toInt() and 255)
            if (p + 1 > data.size) return null
            p += 1 + (data[p].toInt() and 255)
            if (p + 2 > data.size) return null
            val end = minOf(data.size, p + 2 + ((data[p].toInt() and 255) shl 8) + (data[p + 1].toInt() and 255))
            p += 2
            while (p + 4 <= end) {
                val type = ((data[p].toInt() and 255) shl 8) + (data[p + 1].toInt() and 255)
                val len = ((data[p + 2].toInt() and 255) shl 8) + (data[p + 3].toInt() and 255)
                p += 4
                if (p + len > end) return null
                if (type == 0 && len >= 5 && data[p + 2] == 0.toByte()) {
                    val nameLen = ((data[p + 3].toInt() and 255) shl 8) + (data[p + 4].toInt() and 255)
                    if (nameLen !in 1..251 || p + 5 + nameLen > p + len) return null
                    return String(data, p + 5, nameLen, Charsets.US_ASCII)
                }
                p += len
            }
            return null
        }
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
