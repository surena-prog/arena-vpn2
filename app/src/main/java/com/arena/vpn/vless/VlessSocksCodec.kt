package com.arena.vpn.vless

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Wave 6 slice 9 — SOCKS/HTTP codec helpers extracted from VlessWsEngineSession companion.
 * Pure byte parsers, no session state. Session delegates.
 */
internal object VlessSocksCodec {

    fun readSocksAddress(input: InputStream, atyp: Int): String? = when (atyp) {
        0x01 -> { val b = ByteArray(4); readExact(input, b, 0, 4); "${b[0].toInt() and 0xff}.${b[1].toInt() and 0xff}.${b[2].toInt() and 0xff}.${b[3].toInt() and 0xff}" }
        0x03 -> { val len = input.read(); if (len <= 0) null else { val b = ByteArray(len); readExact(input, b, 0, len); String(b, Charsets.US_ASCII) } }
        0x04 -> { val b = ByteArray(16); readExact(input, b, 0, 16); InetAddress.getByAddress(b).hostAddress }
        else -> null
    }

    fun sendSocksReply(out: OutputStream, rep: Int) { out.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush() }

    fun parseSocksUdpHeader(buf: ByteArray, totalLen: Int): Triple<String, Int, Int>? {
        if (totalLen < 10) return null
        val atyp = buf[3].toInt() and 0xff
        var idx = 4
        val host = when (atyp) {
            0x01 -> { if (totalLen < idx + 6) return null; val h="${buf[idx].toInt() and 0xff}.${buf[idx+1].toInt() and 0xff}.${buf[idx+2].toInt() and 0xff}.${buf[idx+3].toInt() and 0xff}"; idx+=4; h }
            0x03 -> { val dLen=buf[idx].toInt() and 0xff; idx+=1; if (dLen<=0||totalLen<idx+dLen+2) return null; val h=String(buf, idx, dLen, Charsets.US_ASCII); idx+=dLen; h }
            0x04 -> { if (totalLen < idx+18) return null; val ip6=buf.copyOfRange(idx, idx+16); idx+=16; InetAddress.getByAddress(ip6).hostAddress ?: return null }
            else -> return null
        }
        val port=((buf[idx].toInt() and 0xff) shl 8) or (buf[idx+1].toInt() and 0xff); idx+=2
        return Triple(host, port, idx)
    }

    fun buildSocksUdpDatagram(host: String, port: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(24+payload.size)
        out.write(byteArrayOf(0x00,0x00,0x00))
        val clean=host.removePrefix("[").removeSuffix("]")
        when {
            VlessWire.isIpv4Literal(clean) -> { out.write(0x01); out.write((InetAddress.getByName(clean) as Inet4Address).address) }
            clean.contains(':') -> { out.write(0x04); out.write((InetAddress.getByName(clean) as Inet6Address).address) }
            else -> { val b=clean.toByteArray(Charsets.US_ASCII); out.write(0x03); out.write(b.size); out.write(b) }
        }
        out.write((port ushr 8) and 0xff); out.write(port and 0xff); out.write(payload); return out.toByteArray()
    }

    fun parsePlainHttpTarget(rawTarget: String, hostHeader: String): Triple<String, Int, String>? {
        if (rawTarget.startsWith("http://", ignoreCase=true)) {
            val rest=rawTarget.substring(7); val slash=rest.indexOf('/'); val hostPort=if(slash>=0) rest.substring(0,slash) else rest; val path=if(slash>=0) rest.substring(slash) else "/"
            val (h,p)=VlessWsConfig.parseCleanEndpointOverride(hostPort,80) ?: return null; return Triple(h,p,path)
        }
        if (hostHeader.isNotBlank()) {
            val (h,p)=VlessWsConfig.parseCleanEndpointOverride(hostHeader,80) ?: return null; return Triple(h,p,rawTarget.ifBlank{"/"})
        }
        return null
    }

    fun readAsciiLine(input: InputStream): String? {
        val sb=StringBuilder(64)
        while(true){ val c=input.read(); if(c<0) return if(sb.isEmpty()) null else sb.toString(); if(c=='\n'.code){ if(sb.endsWith("\r")) sb.setLength(sb.length-1); return sb.toString() }; if(sb.length>8192) throw IOException("HTTP proxy line too long"); sb.append(c.toChar()) }
    }

    fun readExact(input: InputStream, dst: ByteArray, offset: Int, len: Int){ var got=0; while(got<len){ val n=input.read(dst, offset+got, len-got); if(n<0) throw EOFException("Unexpected EOF"); got+=n } }
}
