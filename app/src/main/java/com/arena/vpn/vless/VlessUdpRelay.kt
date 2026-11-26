package com.arena.vpn.vless

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicReference

/**
 * Wave 7 slice 12 — UDP one-shot helpers from VlessWsEngineSession (~4727 LOC).
 * relaySingleUdpDirect + relaySingleUdpViaVless + openPersistentUdpWebSocket
 * are pure I/O helpers; session delegates.
 */
internal object VlessUdpRelay {

    fun openPersistentUdp(
        firstChunk: ByteArray,
        acquireFn: (Int, ByteArray?) -> VlessWsEngineSession.WebSocketAcquisition,
        openWs: (ByteArray?, VlessDialCandidate?, Int) -> VlessWebSocketConnection
    ): VlessWebSocketConnection {
        val acq = acquireFn(5_500, firstChunk)
        var ws = acq.ws
        if (acq.fromWarmPool) {
            try { ws.sendUnslicedBinaryFrame(firstChunk, 0, firstChunk.size) }
            catch (_: IOException) { runCatching { ws.close() }; ws = openWs(null, null, 5_500); ws.sendUnslicedBinaryFrame(firstChunk, 0, firstChunk.size) }
        } else if (!acq.earlyDataSent) ws.sendUnslicedBinaryFrame(firstChunk, 0, firstChunk.size)
        return ws
    }

    fun relayDirect(
        dstHost: String, dstPort: Int, payload: ByteArray,
        udpSock: DatagramSocket, udpSendLock: Any, clientAddr: AtomicReference<InetSocketAddress?>,
        protectDgram: ((DatagramSocket)->Unit)?, resolveIp: (String)->String?,
        buildDgram: (String,Int,ByteArray)->ByteArray,
        bytesDown: java.util.concurrent.atomic.AtomicLong
    ) {
        val dialIp = if (VlessWire.isIpLiteral(dstHost)) dstHost.removePrefix("[").removeSuffix("]") else resolveIp(dstHost) ?: runCatching { InetAddress.getByName(dstHost).hostAddress }.getOrNull() ?: return
        DatagramSocket().use { outUdp ->
            protectDgram?.invoke(outUdp); outUdp.soTimeout = 4_000
            outUdp.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dialIp), dstPort))
            val buf = ByteArray(4096); val pkt = DatagramPacket(buf, buf.size); outUdp.receive(pkt)
            if (pkt.length in 1..4096 && !udpSock.isClosed) {
                val body = buf.copyOfRange(0, pkt.length)
                val dst = clientAddr.get() ?: return
                val dgram = buildDgram(dstHost, dstPort, body)
                synchronized(udpSendLock) { udpSock.send(DatagramPacket(dgram, dgram.size, dst)) }
                bytesDown.addAndGet(body.size.toLong())
            }
        }
    }

    fun relayViaVless(
        dstHost: String, dstPort: Int, payload: ByteArray,
        udpSock: DatagramSocket, udpSendLock: Any, clientAddr: AtomicReference<InetSocketAddress?>,
        config: VlessWsConfig, shouldSuppressEarly: ()->Boolean, eligibleEarly: (Int,ByteArray)->ByteArray?,
        resolvePrimary: ()->VlessDialCandidate, openWs: (ByteArray?, VlessDialCandidate?, Int)->VlessWebSocketConnection,
        buildDgram: (String,Int,ByteArray)->ByteArray, bytesDown: java.util.concurrent.atomic.AtomicLong,
        readExactFn: (java.io.InputStream, ByteArray, Int, Int)->Unit
    ) {
        val framed = ByteArray(2+payload.size); framed[0]=((payload.size ushr 8) and 0xff).toByte(); framed[1]=(payload.size and 0xff).toByte(); System.arraycopy(payload,0,framed,2,payload.size)
        val hdr = VlessWire.encodeRequestHeader(config.uuidBytes, VlessWire.CMD_UDP, dstHost, dstPort, config.wireVersion)
        val first = ByteArray(hdr.size+framed.size); System.arraycopy(hdr,0,first,0,hdr.size); System.arraycopy(framed,0,first,hdr.size,framed.size)
        val early = if (shouldSuppressEarly()) null else eligibleEarly(config.maxEarlyData, first)
        val ws = openWs(early, if (early!=null) resolvePrimary() else null, 5_500)
        try {
            if (early==null) ws.sendUnslicedBinaryFrame(first,0,first.size)
            ws.setReadTimeoutMs(4_500)
            val ins = ws.payloadInputStream
            if (VlessWire.consumeResponseHeader(ins, config.wireVersion)) {
                val g0=ins.read(); val g1=ins.read()
                if (g0>=0 && g1>=0) {
                    val len=((g0 and 0xff) shl 8) or (g1 and 0xff)
                    if (len in 1..4096) {
                        val body=ByteArray(len); readExactFn(ins, body,0,len)
                        val dst=clientAddr.get()
                        if (dst!=null && !udpSock.isClosed) {
                            val dgram=buildDgram(dstHost,dstPort,body); synchronized(udpSendLock){ udpSock.send(DatagramPacket(dgram,dgram.size,dst)) }
                            bytesDown.addAndGet(len.toLong())
                        }
                    }
                }
            }
        } finally { runCatching { ws.close() } }
    }
}
