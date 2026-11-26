package com.arena.vpn.shroudly

import com.arena.vpn.model.ShroudlyDnsMode
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Build
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.IDN
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.RejectedExecutionHandler
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Per-session SOCKS5 credential (`--auth-file`, mode `0600`) used in TUN VPN mode so
 * untrusted background apps cannot dial `127.0.0.1:<socksPort>` around Split Tunneling.
 */
class ShroudlySocksAuth(val user: String, val pass: String) {
    companion object {
        const val OPTION = "--auth-file"
        private val TOKEN = Regex("^[0-9a-f]{8,64}$")

        fun isToken(s: String): Boolean = TOKEN.matches(s)

        fun random(rng: SecureRandom = SecureRandom()): ShroudlySocksAuth {
            fun hex(n: Int) = ByteArray(n).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
            return ShroudlySocksAuth(hex(8), hex(16))
        }
    }

    init {
        require(isToken(user) && isToken(pass)) { "Invalid SOCKS5 auth token" }
    }

    fun writeSecureFile(file: File) {
        file.delete()
        val fd: FileDescriptor = Os.open(
            file.path,
            OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_WRONLY,
            384 /* 0600 */
        )
        FileOutputStream(fd).use {
            it.write("$user:$pass\n".toByteArray(Charsets.US_ASCII))
        }
    }
}

/**
 * Minimal RFC 1035 DNS wire parser & HTTP/1.1 DoH reader (zero external dependencies).
 */
object ShroudlyDnsWire {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65

    private fun u16(m: ByteArray, p: Int): Int =
        ((m[p].toInt() and 0xff) shl 8) or (m[p + 1].toInt() and 0xff)

    fun questionEnd(m: ByteArray, len: Int = m.size): Int {
        if (len < 17 || u16(m, 4) != 1) return -1
        var p = 12
        while (true) {
            if (p >= len) return -1
            val l = m[p].toInt() and 0xff
            if (l == 0) {
                p++
                break
            }
            if (l and 0xc0 != 0) return -1
            p += 1 + l
        }
        return if (p + 4 <= len) p + 4 else -1
    }

    fun isQuery(m: ByteArray, len: Int = m.size): Boolean {
        if (len < 17 || len > 4096) return false
        val flags = m[2].toInt() and 0xff
        if (flags and 0x80 != 0) return false
        if ((flags shr 3) and 0x0f != 0) return false
        return questionEnd(m, len) > 0
    }

    fun matchAnswer(query: ByteArray, answer: ByteArray, exactCase: Boolean = false): ByteArray? {
        val qEnd = questionEnd(query)
        if (qEnd < 0 || answer.size < qEnd) return null
        if (answer[2].toInt() and 0x80 == 0) return null
        if (questionEnd(answer) != qEnd) return null
        for (i in 12 until qEnd) {
            val a = query[i].toInt() and 0xff
            val b = answer[i].toInt() and 0xff
            /* exactCase is the 0x20 mode: the answer must echo the case we sent,
             * not merely the same name. */
            if (a != b && (exactCase || lowerAscii(a) != lowerAscii(b))) return null
        }
        val out = answer.copyOf()
        out[0] = query[0]
        out[1] = query[1]
        return out
    }

    /** Live replies must echo the transaction ID. Cache lookup deliberately uses
     * matchAnswer instead, since a cached reply belongs to an earlier query. */
    fun matchLiveAnswer(query: ByteArray, answer: ByteArray, exactCase: Boolean = false): ByteArray? {
        if (query.size < 12 || answer.size < 12) return null
        if (query[0] != answer[0] || query[1] != answer[1]) return null
        return matchAnswer(query, answer, exactCase)
    }

    private fun lowerAscii(c: Int): Int = if (c in 'A'.code..'Z'.code) c + 32 else c

    fun serverFailed(m: ByteArray): Boolean = m.size >= 12 && (m[3].toInt() and 0x0f) == 2

    fun failReply(query: ByteArray): ByteArray? {
        val end = questionEnd(query)
        if (end < 0) return null
        val out = query.copyOf(end)
        out[2] = (0x80 or (query[2].toInt() and 0x79)).toByte()
        out[3] = 0x82.toByte()
        for (i in 6 until 12) out[i] = 0
        return out
    }

    fun question(m: ByteArray): Pair<String, Int>? {
        val end = questionEnd(m)
        if (end < 0) return null
        val parts = ArrayList<String>()
        var p = 12
        while (true) {
            val l = m[p].toInt() and 0xff
            if (l == 0) break
            parts.add(String(m, p + 1, l, Charsets.ISO_8859_1).lowercase())
            p += 1 + l
        }
        return parts.joinToString(".") to u16(m, end - 4)
    }

    fun answerTtl(m: ByteArray): Long? {
        return try {
            if (m.size < 12 || (m[3].toInt() and 0x0f) != 0) return null
            val an = u16(m, 6)
            if (an == 0) return null
            var p = questionEnd(m)
            if (p < 0) return null
            var min = Long.MAX_VALUE
            repeat(an) {
                while (true) {
                    val l = m[p].toInt() and 0xff
                    if (l == 0) {
                        p++
                        break
                    }
                    if (l and 0xc0 != 0) {
                        p += 2
                        break
                    }
                    p += 1 + l
                }
                val ttl = (u16(m, p + 4).toLong() shl 16) or u16(m, p + 6).toLong()
                val len = u16(m, p + 8)
                if (p + 10 + len > m.size) return null
                if (ttl < min) min = ttl
                p += 10 + len
            }
            min
        } catch (_: IndexOutOfBoundsException) {
            null
        }
    }

    fun firstA(m: ByteArray?): String? {
        if (m == null) return null
        try {
            val end = questionEnd(m)
            if (end < 0) return null
            var p = end
            repeat(u16(m, 6)) {
                while (true) {
                    val l = m[p].toInt() and 0xff
                    if (l == 0) {
                        p++
                        break
                    }
                    if (l and 0xc0 != 0) {
                        p += 2
                        break
                    }
                    p += 1 + l
                }
                val type = u16(m, p)
                val len = u16(m, p + 8)
                if (type == TYPE_A && len == 4) {
                    return (0 until 4).joinToString(".") {
                        (m[p + 10 + it].toInt() and 0xff).toString()
                    }
                }
                p += 10 + len
            }
        } catch (_: IndexOutOfBoundsException) {
        }
        return null
    }

    fun isPoisonedIpv4(b0: Int, b1: Int, b2: Int, b3: Int): Boolean {
        if (b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0) return true
        if (b0 == 127) return true
        // Iranian national DNS filter sinkhole range 10.10.34.0/24 (10.10.34.34..36)
        if (b0 == 10 && b1 == 10 && b2 == 34) return true
        return false
    }

    /**
     * LN-15: Detects poisoned or bogon IPv6 `AAAA` answers on raw 16-byte network-order bytes,
     * including Iran TIC's national IPv6 DNS filter prefix `2001:4188:2:600::/64`, IPv4-mapped
     * sinkholes (`::ffff:10.10.34.*`), unspecified `::`, loopback `::1`, link-local `fe80::/10`,
     * ULA `fc00::/7`, multicast `ff00::/8`, and RFC 6666 discard `100::/64`.
     */
    fun isPoisonedIpv6Bytes(raw: ByteArray, offset: Int = 0): Boolean {
        if (offset < 0 || offset + 16 > raw.size) return true
        var allZero = true
        for (i in 0 until 15) {
            if (raw[offset + i].toInt() != 0) {
                allZero = false
                break
            }
        }
        val last = raw[offset + 15].toInt() and 0xff
        if (allZero && (last == 0 || last == 1)) return true // :: or ::1

        val b0 = raw[offset].toInt() and 0xff
        val b1 = raw[offset + 1].toInt() and 0xff
        if (b0 == 0xff) return true // ff00::/8 multicast
        if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return true // fe80::/10 link-local
        if ((b0 and 0xfe) == 0xfc) return true // fc00::/7 ULA
        // 100::/64 RFC 6666 discard-only prefix
        if (b0 == 0x01 && b1 == 0x00 &&
            (2 until 8).all { raw[offset + it].toInt() == 0 }
        ) {
            return true
        }
        // Iran TIC national IPv6 DNS filter sinkhole prefix: 2001:4188:2:600::/64
        if (b0 == 0x20 && b1 == 0x01 &&
            (raw[offset + 2].toInt() and 0xff) == 0x41 &&
            (raw[offset + 3].toInt() and 0xff) == 0x88 &&
            (raw[offset + 4].toInt() and 0xff) == 0x00 &&
            (raw[offset + 5].toInt() and 0xff) == 0x02 &&
            (raw[offset + 6].toInt() and 0xff) == 0x06 &&
            (raw[offset + 7].toInt() and 0xff) == 0x00
        ) {
            return true
        }
        // IPv4-mapped ::ffff:0:0/96
        if ((0 until 10).all { raw[offset + it].toInt() == 0 } &&
            (raw[offset + 10].toInt() and 0xff) == 0xff &&
            (raw[offset + 11].toInt() and 0xff) == 0xff
        ) {
            return isPoisonedIpv4(
                raw[offset + 12].toInt() and 0xff,
                raw[offset + 13].toInt() and 0xff,
                raw[offset + 14].toInt() and 0xff,
                raw[offset + 15].toInt() and 0xff
            )
        }
        return false
    }

    /**
     * Pure network-free parser for IPv6 literal strings (supports `::` compression, `[...]`
     * brackets, `%zone` suffixes, and embedded trailing IPv4 like `::ffff:10.10.34.35`).
     * Never invokes `InetAddress.getByName`, guaranteeing zero accidental DNS lookups.
     */
    fun parseIpv6LiteralBytes(input: String): ByteArray? {
        var s = input.trim().removePrefix("[").removeSuffix("]")
        val pct = s.indexOf('%')
        if (pct >= 0) s = s.substring(0, pct)
        if (s.isEmpty() || ':' !in s) return null

        // Handle optional trailing dotted IPv4 (e.g. ::ffff:10.10.34.35)
        var v4Tail: ByteArray? = null
        val lastColon = s.lastIndexOf(':')
        if (lastColon >= 0 && '.' in s.substring(lastColon + 1)) {
            val v4Parts = s.substring(lastColon + 1).split('.')
            if (v4Parts.size != 4) return null
            val b = ByteArray(4)
            for (i in 0 until 4) {
                val n = v4Parts[i].toIntOrNull() ?: return null
                if (n !in 0..255) return null
                b[i] = n.toByte()
            }
            v4Tail = b
            s = s.substring(0, lastColon + 1) + "0:0"
        }

        val dbl = s.indexOf("::")
        if (dbl >= 0 && s.indexOf("::", dbl + 2) >= 0) return null // at most one "::"

        val headGroups = if (dbl >= 0) {
            val left = s.substring(0, dbl)
            if (left.isEmpty()) emptyList() else left.split(':')
        } else {
            s.split(':')
        }
        val tailGroups = if (dbl >= 0) {
            val right = s.substring(dbl + 2)
            if (right.isEmpty()) emptyList() else right.split(':')
        } else {
            emptyList()
        }

        if (dbl < 0 && headGroups.size != 8) return null
        if (dbl >= 0 && headGroups.size + tailGroups.size > 7) return null

        val out = ByteArray(16)
        var pos = 0
        for (g in headGroups) {
            if (g.isEmpty() || g.length > 4) return null
            val v = g.toIntOrNull(16) ?: return null
            out[pos++] = ((v ushr 8) and 0xff).toByte()
            out[pos++] = (v and 0xff).toByte()
        }
        if (dbl >= 0) {
            val zeroGroups = 8 - (headGroups.size + tailGroups.size)
            pos += zeroGroups * 2
        }
        for (g in tailGroups) {
            if (g.isEmpty() || g.length > 4) return null
            val v = g.toIntOrNull(16) ?: return null
            out[pos++] = ((v ushr 8) and 0xff).toByte()
            out[pos++] = (v and 0xff).toByte()
        }
        if (pos != 16) return null
        if (v4Tail != null) {
            System.arraycopy(v4Tail, 0, out, 12, 4)
        }
        return out
    }

    fun isPoisonedIpv6(ip: String): Boolean {
        val bytes = parseIpv6LiteralBytes(ip) ?: return true
        return isPoisonedIpv6Bytes(bytes, 0)
    }

    private fun collectRecordDataOffsets(m: ByteArray, targetType: Int, expectedLen: Int): List<Int> {
        val offsets = ArrayList<Int>(4)
        try {
            if (m.size < 12 || (m[3].toInt() and 0x0f) != 0) return emptyList()
            val end = questionEnd(m)
            if (end < 0) return emptyList()
            var p = end
            repeat(u16(m, 6)) {
                while (true) {
                    val l = m[p].toInt() and 0xff
                    if (l == 0) {
                        p++
                        break
                    }
                    if (l and 0xc0 != 0) {
                        p += 2
                        break
                    }
                    p += 1 + l
                }
                val type = u16(m, p)
                val len = u16(m, p + 8)
                if (p + 10 + len > m.size) return offsets
                if (type == targetType && len == expectedLen) {
                    offsets += (p + 10)
                }
                p += 10 + len
            }
        } catch (_: IndexOutOfBoundsException) {
        }
        return offsets
    }

    private fun collectARecordDataOffsets(m: ByteArray): List<Int> =
        collectRecordDataOffsets(m, TYPE_A, 4)

    private fun collectAAAARecordDataOffsets(m: ByteArray): List<Int> =
        collectRecordDataOffsets(m, TYPE_AAAA, 16)

    fun extractARecords(m: ByteArray): List<String> =
        collectARecordDataOffsets(m).map { off ->
            val b0 = m[off].toInt() and 0xff
            val b1 = m[off + 1].toInt() and 0xff
            val b2 = m[off + 2].toInt() and 0xff
            val b3 = m[off + 3].toInt() and 0xff
            "$b0.$b1.$b2.$b3"
        }

    fun extractAAAARecords(m: ByteArray): List<String> =
        collectAAAARecordDataOffsets(m).mapNotNull { off ->
            runCatching {
                InetAddress.getByAddress(m.copyOfRange(off, off + 16)).hostAddress
            }.getOrNull()
        }

    fun hasOnlyPoisonedARecords(m: ByteArray): Boolean {
        val offsets = collectARecordDataOffsets(m)
        if (offsets.isEmpty()) return false
        return offsets.all { off ->
            isPoisonedIpv4(
                m[off].toInt() and 0xff,
                m[off + 1].toInt() and 0xff,
                m[off + 2].toInt() and 0xff,
                m[off + 3].toInt() and 0xff
            )
        }
    }

    fun hasOnlyPoisonedAAAARecords(m: ByteArray): Boolean {
        val offsets = collectAAAARecordDataOffsets(m)
        if (offsets.isEmpty()) return false
        return offsets.all { off -> isPoisonedIpv6Bytes(m, off) }
    }

    /**
     * LN-15: Returns true when the DNS reply contains one or more `A` and/or `AAAA` address
     * records and EVERY returned address record is a poisoned/sinkhole address (e.g. `10.10.34.*`
     * or `2001:4188:2:600::/64`). Returns false on genuine `NODATA` (0 address records).
     */
    fun hasOnlyPoisonedIpRecords(m: ByteArray): Boolean {
        val aOffsets = collectARecordDataOffsets(m)
        val aaaaOffsets = collectAAAARecordDataOffsets(m)
        if (aOffsets.isEmpty() && aaaaOffsets.isEmpty()) return false
        val allAPoisoned = aOffsets.all { off ->
            isPoisonedIpv4(
                m[off].toInt() and 0xff,
                m[off + 1].toInt() and 0xff,
                m[off + 2].toInt() and 0xff,
                m[off + 3].toInt() and 0xff
            )
        }
        val allAAAAPoisoned = aaaaOffsets.all { off -> isPoisonedIpv6Bytes(m, off) }
        return allAPoisoned && allAAAAPoisoned
    }

    /**
     * LN-21: Parses RFC 9460 `HTTPS` (`TYPE = 65`) resource records and returns `true` if ANY
     * `HTTPS` record (or accompanying `A`/`AAAA` record) exhibits Iranian DNS censorship poisoning:
     *  - `TargetName` pointing to `peyvandha.ir` / `10.10.34.*`
     *  - `ipv4hint` (`SvcParamKey = 4`) containing `10.10.34.0/24`, loopback, or `0.0.0.0`
     *  - `ipv6hint` (`SvcParamKey = 6`) containing `2001:4188:2:600::/64` or bogon IPv6
     */
    fun hasPoisonedHttpsRecord(m: ByteArray): Boolean {
        if (m.size < 12) return false
        if (hasOnlyPoisonedIpRecords(m)) return true
        return try {
            if ((m[3].toInt() and 0x0f) != 0) return false
            var p = questionEnd(m)
            if (p < 0) return false
            val anCount = u16(m, 6)
            repeat(anCount) {
                while (true) {
                    val l = m[p].toInt() and 0xff
                    if (l == 0) {
                        p++
                        break
                    }
                    if (l and 0xc0 != 0) {
                        p += 2
                        break
                    }
                    p += 1 + l
                }
                val rrType = u16(m, p)
                val rdLen = u16(m, p + 8)
                val rdStart = p + 10
                val rdEnd = rdStart + rdLen
                if (rdEnd > m.size) return false
                if (rrType == TYPE_HTTPS && rdLen >= 3) {
                    var rp = rdStart + 2 // skip SvcPriority (u16)
                    val targetLabels = ArrayList<String>(4)
                    while (rp < rdEnd) {
                        val l = m[rp].toInt() and 0xff
                        rp++
                        if (l == 0) break
                        if ((l and 0xc0) != 0 || rp + l > rdEnd) return true
                        targetLabels += String(m, rp, l, Charsets.ISO_8859_1).lowercase()
                        rp += l
                    }
                    val targetHost = targetLabels.joinToString(".")
                    if (targetHost.endsWith("peyvandha.ir") || targetHost.startsWith("10.10.34.")) {
                        return true
                    }
                    while (rp + 4 <= rdEnd) {
                        val paramKey = u16(m, rp)
                        val paramLen = u16(m, rp + 2)
                        rp += 4
                        if (rp + paramLen > rdEnd) return true
                        when (paramKey) {
                            4 -> { // ipv4hint (multiples of 4 bytes)
                                if (paramLen == 0 || paramLen % 4 != 0) return true
                                var off = rp
                                while (off < rp + paramLen) {
                                    if (isPoisonedIpv4(
                                            m[off].toInt() and 0xff,
                                            m[off + 1].toInt() and 0xff,
                                            m[off + 2].toInt() and 0xff,
                                            m[off + 3].toInt() and 0xff
                                        )
                                    ) {
                                        return true
                                    }
                                    off += 4
                                }
                            }
                            6 -> { // ipv6hint (multiples of 16 bytes)
                                if (paramLen == 0 || paramLen % 16 != 0) return true
                                var off = rp
                                while (off < rp + paramLen) {
                                    if (isPoisonedIpv6Bytes(m, off)) return true
                                    off += 16
                                }
                            }
                        }
                        rp += paramLen
                    }
                }
                p = rdEnd
            }
            false
        } catch (_: IndexOutOfBoundsException) {
            true
        }
    }

    /**
     * LN-21: Extracts unpoisoned RFC 9460 `SvcParamKey = 5` (`ech`) raw `ECHConfigList` byte arrays
     * from a DNS `TYPE = 65` (`HTTPS`) reply, ordered by ascending `SvcPriority` (`> 0` ServiceMode).
     * Returns `emptyList()` if the packet is malformed or flagged by [hasPoisonedHttpsRecord].
     */
    fun extractHttpsEchConfigLists(m: ByteArray): List<ByteArray> {
        if (m.size < 12 || (m[3].toInt() and 0x0f) != 0) return emptyList()
        if (hasPoisonedHttpsRecord(m)) return emptyList()
        data class Entry(val priority: Int, val order: Int, val echBytes: ByteArray)
        val found = ArrayList<Entry>(2)
        try {
            var p = questionEnd(m)
            if (p < 0) return emptyList()
            val anCount = u16(m, 6)
            for (idx in 0 until anCount) {
                while (true) {
                    val l = m[p].toInt() and 0xff
                    if (l == 0) {
                        p++
                        break
                    }
                    if (l and 0xc0 != 0) {
                        p += 2
                        break
                    }
                    p += 1 + l
                }
                val rrType = u16(m, p)
                val rdLen = u16(m, p + 8)
                val rdStart = p + 10
                val rdEnd = rdStart + rdLen
                if (rdEnd > m.size) break
                if (rrType == TYPE_HTTPS && rdLen >= 3) {
                    val svcPriority = u16(m, rdStart)
                    if (svcPriority > 0) { // ServiceMode (0 = AliasMode, which carries no SvcParams)
                        var rp = rdStart + 2
                        var validTarget = false
                        while (rp < rdEnd) {
                            val l = m[rp].toInt() and 0xff
                            rp++
                            if (l == 0) {
                                validTarget = true
                                break
                            }
                            if ((l and 0xc0) != 0 || rp + l > rdEnd) break
                            rp += l
                        }
                        if (validTarget) {
                            while (rp + 4 <= rdEnd) {
                                val paramKey = u16(m, rp)
                                val paramLen = u16(m, rp + 2)
                                rp += 4
                                if (rp + paramLen > rdEnd) break
                                if (paramKey == 5 && paramLen >= 4) { // SvcParamKey 5 = ech
                                    val ech = m.copyOfRange(rp, rp + paramLen)
                                    found += Entry(svcPriority, idx, ech)
                                }
                                rp += paramLen
                            }
                        }
                    }
                }
                p = rdEnd
            }
        } catch (_: IndexOutOfBoundsException) {
            return emptyList()
        }
        return found
            .sortedWith(compareBy<Entry> { it.priority }.thenBy { it.order })
            .map { it.echBytes }
    }

    /**
     * Pushes poisoned IPv6 `AAAA` records (`2001:4188:2:600::/64`, `::`, `::1`, etc.) to the
     * end of multi-record answers in-place without changing packet length or compression offsets.
     */
    fun deprioritizePoisonedAAAARecords(m: ByteArray): ByteArray {
        val offsets = collectAAAARecordDataOffsets(m)
        if (offsets.size < 2) return m
        data class AAAAEntry(val idx: Int, val bytes: ByteArray, val poisoned: Boolean)
        val entries = offsets.mapIndexed { idx, off ->
            AAAAEntry(idx, m.copyOfRange(off, off + 16), isPoisonedIpv6Bytes(m, off))
        }
        val sorted = entries.sortedWith(compareBy<AAAAEntry> { it.poisoned }.thenBy { it.idx })
        if (sorted.indices.none { sorted[it].idx != it }) return m
        val out = m.copyOf()
        for (i in offsets.indices) {
            System.arraycopy(sorted[i].bytes, 0, out, offsets[i], 16)
        }
        return out
    }

    /**
     * Reorders multiple IPv4 `A` records in-place (`zapret2` `mdig`-style clean CDN IP ranking)
     * without altering packet size or RFC 1035 compression pointers:
     * 1. Poisoned / sinkhole IPs (`10.10.34.*`, `0.0.0.0`, `127.*`) are pushed to the very end.
     * 2. Known lowest-RTT clean CDN edge IPs are placed FIRST; unmeasured clean IPs keep their
     *    relative order and are returned so the caller can rank them asynchronously off-path.
     */
    fun reorderARecordsByRtt(
        m: ByteArray,
        rttLookup: (String) -> Long?
    ): Pair<ByteArray, List<String>> {
        val offsets = collectARecordDataOffsets(m)
        if (offsets.size < 2) return m to emptyList()

        data class AEntry(
            val originalIdx: Int,
            val ip: String,
            val bytes: ByteArray,
            val poisoned: Boolean,
            val rttMs: Long?
        )

        val entries = offsets.mapIndexed { idx, off ->
            val b0 = m[off].toInt() and 0xff
            val b1 = m[off + 1].toInt() and 0xff
            val b2 = m[off + 2].toInt() and 0xff
            val b3 = m[off + 3].toInt() and 0xff
            val ip = "$b0.$b1.$b2.$b3"
            val pois = isPoisonedIpv4(b0, b1, b2, b3)
            AEntry(
                originalIdx = idx,
                ip = ip,
                bytes = byteArrayOf(m[off], m[off + 1], m[off + 2], m[off + 3]),
                poisoned = pois,
                rttMs = if (pois) null else rttLookup(ip)
            )
        }

        val unmeasuredClean = entries
            .filter { !it.poisoned && it.rttMs == null }
            .map { it.ip }
            .distinct()

        val sorted = entries.sortedWith(
            compareBy<AEntry> { it.poisoned }
                .thenBy { it.rttMs ?: 50_000L }
                .thenBy { it.originalIdx }
        )

        val changed = sorted.indices.any { sorted[it].originalIdx != it }
        if (!changed) return m to unmeasuredClean

        val out = m.copyOf()
        for ((i, off) in offsets.withIndex()) {
            System.arraycopy(sorted[i].bytes, 0, out, off, 4)
        }
        return out to unmeasuredClean
    }

    private val qnameRnd = java.security.SecureRandom()

    /**
     * 0x20 encoding (draft-vixie-dnsext-dns0x20): a copy of `msg` whose question
     * name has had its letter case flipped at random, so an off-path injector
     * has to guess the 16-bit id *and* the case of every letter before its
     * answer is believed. Pure, and it returns null when there is no usable
     * name, so a caller can always fall back to the bytes it already had.
     */
    fun randomizeQnameCase(msg: ByteArray): ByteArray? {
        val qEnd = questionEnd(msg)
        if (qEnd < 0) return null
        val out = msg.copyOf()
        var letters = 0
        var p = 12
        while (p < qEnd - 4) {
            val l = out[p].toInt() and 0xff
            if (l == 0) break
            if (l and 0xc0 != 0) return null
            for (i in 1..l) {
                val idx = p + i
                if (idx >= qEnd - 4) break
                val c = out[idx].toInt().toChar()
                if (c in 'a'..'z' || c in 'A'..'Z') {
                    val flipped = if (qnameRnd.nextBoolean()) c.uppercaseChar() else c.lowercaseChar()
                    out[idx] = flipped.code.toByte()
                    letters++
                }
            }
            p += 1 + l
        }
        return if (letters > 0) out else null
    }

    fun buildQuery(name: String, qtype: Int, id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((id shr 8) and 0xff)
        out.write(id and 0xff)
        out.write(0x01)
        out.write(0x00)
        out.write(0)
        out.write(1)
        repeat(6) { out.write(0) }
        for (label in name.split('.').filter { it.isNotEmpty() }) {
            val b = label.toByteArray(Charsets.ISO_8859_1)
            require(b.size in 1..63) { "Invalid DNS label" }
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        out.write((qtype shr 8) and 0xff)
        out.write(qtype and 0xff)
        out.write(0)
        out.write(1)
        return out.toByteArray()
    }
}

/**
 * Background TCP:443 latency ranker for multi-record CDN `A` answers (`mdig`-style).
 * Never blocks the DNS reply path: ranks newly seen CDN IPs asynchronously so subsequent
 * lookups immediately place the fastest reachable edge IP at index 0.
 */
internal class ShroudlyCleanIpRanker {
    private data class Slot(val rttMs: Long, val measuredAtMs: Long)

    private val entries = LinkedHashMap<String, Slot>(128, 0.75f, true)
    private val inFlight = HashSet<String>()

    @Volatile
    private var probePool: ThreadPoolExecutor = newProbePool()

    private fun newProbePool(): ThreadPoolExecutor = ThreadPoolExecutor(
        0,
        3,
        15L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(24),
        { r -> Thread(r, "shroudly-ip-rank").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardPolicy()
    )

    @Synchronized
    fun ensureActive() {
        if (probePool.isShutdown) {
            probePool = newProbePool()
        }
    }

    @Synchronized
    fun lookupRtt(ip: String, nowMs: Long = System.currentTimeMillis()): Long? {
        val s = entries[ip] ?: return null
        if (nowMs - s.measuredAtMs > 10 * 60_000L) {
            entries.remove(ip)
            return null
        }
        return s.rttMs
    }

    @Synchronized
    fun clear() {
        entries.clear()
        inFlight.clear()
    }

    @Synchronized
    fun shutdown() {
        clear()
        probePool.shutdownNow()
    }

    fun scheduleRanking(ips: List<String>) {
        if (ips.isEmpty()) return
        for (ip in ips.take(4)) {
            val poolToUse: ThreadPoolExecutor? = synchronized(this) {
                if (probePool.isShutdown || ip in inFlight || lookupRtt(ip) != null) {
                    null
                } else {
                    inFlight += ip
                    probePool
                }
            }
            if (poolToUse == null) continue
            poolToUse.execute {
                val rtt = measureTcp443(ip)
                synchronized(this) {
                    inFlight.remove(ip)
                    while (entries.size >= 128) {
                        val firstKey = entries.keys.firstOrNull() ?: break
                        entries.remove(firstKey)
                    }
                    entries[ip] = Slot(rtt, System.currentTimeMillis())
                }
            }
        }
    }

    private fun measureTcp443(ip: String): Long {
        val t0 = System.nanoTime()
        return try {
            Socket(Proxy.NO_PROXY).use { s ->
                s.connect(InetSocketAddress(InetAddress.getByName(ip), 443), 900)
            }
            maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
        } catch (_: Exception) {
            99_999L
        }
    }
}

object ShroudlyHttp1 {
    class Response(val status: Int, val headers: Map<String, String>, val body: ByteArray)

    fun read(input: InputStream, maxBody: Int = 65535): Response {
        val statusLine = readLine(input) ?: throw IOException("Empty HTTP response")
        val status = Regex("^HTTP/1\\.[01] (\\d{3})").find(statusLine)?.groupValues?.get(1)?.toIntOrNull()
            ?: throw IOException("Bad HTTP status line")
        val headers = LinkedHashMap<String, String>()
        while (true) {
            val line = readLine(input) ?: throw IOException("Incomplete HTTP headers")
            if (line.isEmpty()) break
            val idx = line.indexOf(':')
            if (idx > 0) {
                val name = line.substring(0, idx).trim().lowercase()
                val value = line.substring(idx + 1).trim()
                // A repeated `Content-Length` with a *different* value is a request-smuggling
                // shape (RFC 9112 §6.3) and there is no safe way to pick one. Case matters too:
                // `Content-Length: 5` then `Content-Length: 9` means two different bodies.
                val prior = headers[name]
                if (name == "content-length" && prior != null && prior != value) {
                    throw IOException("Conflicting Content-Length: $prior vs $value")
                }
                headers[name] = value
            }
        }
        val te = headers["transfer-encoding"]?.lowercase().orEmpty()
        val hasChunked = te.contains("chunked")
        val rawCl = headers["content-length"]
        val body = when {
            hasChunked -> readChunked(input, maxBody)
            rawCl != null -> {
                // A `Content-Length` that is present but unparseable is a protocol error, not an
                // absent header. It used to fall through to `readToEnd`, which on a
                // `Connection: close` response means "read until the peer hangs up" -- so a
                // response claiming `18446744073709551616` bytes could hold the caller until the
                // socket timed out. Anything that is not a plain non-negative decimal is refused.
                val cl = rawCl.toIntOrNull()
                    ?: throw IOException("Invalid Content-Length '$rawCl'")
                if (cl < 0 || cl > maxBody) throw IOException("Invalid Content-Length $cl")
                readExact(input, cl)
            }
            else -> readToEnd(input, maxBody)
        }
        return Response(status, headers, body)
    }

    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString()
            if (c == '\n'.code) {
                if (sb.endsWith("\r")) sb.setLength(sb.length - 1)
                return sb.toString()
            }
            if (sb.length > 8192) throw IOException("HTTP header line too long")
            sb.append(c.toChar())
        }
    }

    private fun readExact(input: InputStream, len: Int): ByteArray {
        val out = ByteArray(len)
        var got = 0
        while (got < len) {
            val n = input.read(out, got, len - got)
            if (n < 0) throw IOException("Unexpected EOF in HTTP body")
            got += n
        }
        return out
    }

    private fun readChunked(input: InputStream, max: Int): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val size = readLine(input)?.substringBefore(';')?.trim()?.toIntOrNull(16)
                ?: throw IOException("Invalid chunk header")
            if (size == 0) {
                // The zero chunk ends the body and *begins* the trailer section, which is zero or
                // more `name: value` lines terminated by a blank line (RFC 9112 §7.1.2). Reading
                // one line consumed at most the first trailer and left the rest in the stream --
                // harmless only because every caller in this tree opens a fresh connection, and a
                // latent corruption of the next response for anything that ever reuses one.
                while (true) {
                    val trailer = readLine(input) ?: throw IOException("Incomplete chunked trailer")
                    if (trailer.isEmpty()) break
                }
                break
            }
            if (size < 0 || out.size() + size > max) throw IOException("Chunked body too large")
            out.write(readExact(input, size))
            readLine(input)
        }
        return out.toByteArray()
    }

    private fun readToEnd(input: InputStream, max: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > max) throw IOException("HTTP body too large")
        }
        return out.toByteArray()
    }
}

object ShroudlySocks5Client {
    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun connect(sock: Socket, host: String, port: Int, auth: ShroudlySocksAuth? = null) {
        val cred = auth?.let { it.user to it.pass }
        val out = sock.getOutputStream()
        val input = sock.getInputStream()

        out.write(if (cred != null) byteArrayOf(5, 1, 2) else byteArrayOf(5, 1, 0))
        out.flush()
        val greetReply = ByteArray(2)
        readFully(input, greetReply)
        val expectedMethod = if (cred != null) 2 else 0
        if (greetReply[0].toInt() != 5 || greetReply[1].toInt() != expectedMethod) {
            throw IOException("SOCKS5 greeting rejected")
        }

        if (cred != null) {
            val u = cred.first.toByteArray(Charsets.UTF_8)
            val p = cred.second.toByteArray(Charsets.UTF_8)
            out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p)
            out.flush()
            val authReply = ByteArray(2)
            readFully(input, authReply)
            if (authReply[1].toInt() != 0) throw IOException("SOCKS5 auth failed")
        }

        val portBytes = byteArrayOf((port shr 8).toByte(), port.toByte())
        val req = when {
            IPV4.matches(host) -> {
                val parts = host.split('.').map { it.toInt() }
                byteArrayOf(5, 1, 0, 1) + parts.map { it.toByte() }.toByteArray() + portBytes
            }
            host.contains(':') -> {
                byteArrayOf(5, 1, 0, 4) + InetAddress.getByName(host).address + portBytes
            }
            else -> {
                val nb = host.toByteArray(Charsets.US_ASCII)
                byteArrayOf(5, 1, 0, 3, nb.size.toByte()) + nb + portBytes
            }
        }
        out.write(req)
        out.flush()

        val head = ByteArray(5)
        readFully(input, head)
        if (head[1].toInt() != 0) throw IOException("SOCKS5 connect error (${head[1]})")
        val tailLen = when (head[3].toInt()) {
            1 -> 5
            4 -> 17
            3 -> 2 + (head[4].toInt() and 0xff)
            else -> throw IOException("SOCKS5 unknown address type")
        }
        readFully(input, ByteArray(tailLen))
    }

    private fun readFully(input: InputStream, dst: ByteArray) {
        var got = 0
        while (got < dst.size) {
            val n = input.read(dst, got, dst.size - got)
            if (n < 0) throw IOException("SOCKS5 EOF")
            got += n
        }
    }
}

class ShroudlyDnsCache(private val maxEntries: Int = 1500) {
    private class Entry(val answer: ByteArray, val expiresMs: Long)

    private val map = LinkedHashMap<String, Entry>(64, 0.75f, true)
    private var generation = 0L

    @Synchronized
    fun generation(): Long = generation

    /** Serialize publication with invalidation, including cache insertion and UDP send.
     * A lookup started before clear() may finish, but cannot publish into a new network. */
    @Synchronized
    fun publishIfCurrent(expectedGeneration: Long, publish: () -> Unit): Boolean {
        if (generation != expectedGeneration) return false
        publish()
        return true
    }


    @Synchronized
    fun get(query: ByteArray, nowMs: Long = System.currentTimeMillis()): ByteArray? {
        val q = ShroudlyDnsWire.question(query) ?: return null
        val key = "${q.first}|${q.second}"
        val entry = map[key] ?: return null
        if (entry.expiresMs <= nowMs) {
            map.remove(key)
            return null
        }
        return ShroudlyDnsWire.matchAnswer(query, entry.answer)
    }

    @Synchronized
    fun put(query: ByteArray, answer: ByteArray, nowMs: Long = System.currentTimeMillis()) {
        val q = ShroudlyDnsWire.question(query) ?: return
        val ttlSecs = ShroudlyDnsWire.answerTtl(answer) ?: return
        if (ttlSecs <= 0L) return
        if (ShroudlyDnsWire.matchAnswer(query, answer) == null) return
        val it = map.keys.iterator()
        while (map.size >= maxEntries && it.hasNext()) {
            it.next()
            it.remove()
        }
        map["${q.first}|${q.second}"] = Entry(
            answer = answer.copyOf(),
            expiresMs = nowMs + minOf(ttlSecs, 300L) * 1000L
        )
    }

    @Synchronized
    fun clear() {
        generation++
        map.clear()
    }
}

data class ShroudlyCustomDnsSpec(
    val kind: String, // "doh", "dot", "tcp", "udp"
    val host: String,
    val port: Int,
    val path: String = ""
) {
    companion object {
        fun parse(kind: String, rawText: String): ShroudlyCustomDnsSpec? {
            var s = rawText.trim()
            if (s.isEmpty()) return null
            if (kind == "doh") {
                val uri = runCatching {
                    URI(if (Regex("^[a-z]+://", RegexOption.IGNORE_CASE).containsMatchIn(s)) s else "https://$s")
                }.getOrNull() ?: return null
                if (!uri.scheme.equals("https", ignoreCase = true)) return null
                val host = uri.host?.removePrefix("[")?.removeSuffix("]")?.takeIf { it.isNotBlank() } ?: return null
                if (!isValidDnsHost(host) || uri.rawUserInfo != null || uri.rawFragment != null) return null
                val port = if (uri.port == -1) 443 else uri.port
                if (port !in 1..65535) return null
                val path = (uri.rawPath?.takeIf { it.isNotEmpty() && it != "/" } ?: "/dns-query") +
                    (uri.rawQuery?.let { "?$it" } ?: "")
                return ShroudlyCustomDnsSpec("doh", host, port, path)
            }
            val defaultPort = if (kind == "dot") 853 else 53
            s = s.replace(Regex("^(tls|dot|tcp|udp|dns)://", RegexOption.IGNORE_CASE), "").trimEnd('/')
            var host = s
            var port = defaultPort
            val v6 = Regex("^\\[([^\\]]+)\\](?::(\\d+))?$").matchEntire(s)
            if (v6 != null) {
                host = v6.groupValues[1]
                if (v6.groupValues[2].isNotEmpty()) port = v6.groupValues[2].toIntOrNull() ?: return null
            } else if (s.count { it == ':' } == 1) {
                host = s.substringBefore(':')
                port = s.substringAfter(':').toIntOrNull() ?: return null
            }
            if (host.isBlank() || port !in 1..65535 || !isValidDnsHost(host)) return null
            return ShroudlyCustomDnsSpec(kind, host, port)
        }

        private fun isValidDnsHost(host: String): Boolean {
            if (host.contains(':')) {
                return runCatching { InetAddress.getByName(host) is Inet6Address }.getOrDefault(false)
            }
            val ascii = runCatching { IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES) }
                .getOrNull()?.trimEnd('.') ?: return false
            if (ascii.isEmpty() || ascii.length > 253) return false
            if (ascii.matches(Regex("^\\d+(?:\\.\\d+){3}$"))) {
                return ascii.split('.').all { octet -> octet.toIntOrNull()?.let { it in 0..255 } == true }
            }
            val label = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
            return ascii.split('.').all { it.length in 1..63 && label.matches(it) }
        }

        fun parseConfigured(mode: ShroudlyDnsMode, rawText: String): Result<ShroudlyCustomDnsSpec?> {
            val kind = when (mode) {
                ShroudlyDnsMode.MULTI_RACE_DOH -> return Result.success(null)
                ShroudlyDnsMode.CUSTOM_DOH -> "doh"
                ShroudlyDnsMode.CUSTOM_DOT -> "dot"
                ShroudlyDnsMode.CUSTOM_TCP -> "tcp"
                ShroudlyDnsMode.CUSTOM_UDP -> "udp"
            }
            val spec = parse(kind, rawText)
                ?: return Result.failure(IllegalArgumentException("Invalid $mode DNS server address"))
            return Result.success(spec)
        }
    }

    fun displayLabel(): String {
        val h = if (host.contains(':')) "[$host]" else host
        return if (kind == "doh") {
            "https://$h${if (port == 443) "" else ":$port"}$path"
        } else {
            val scheme = if (kind == "dot") "tls" else kind
            "$scheme://$h:$port"
        }
    }
}

class ShroudlyCustomDnsClient(
    val spec: ShroudlyCustomDnsSpec,
    var strict: Boolean,
    private val socksPortProvider: () -> Int,
    private val socksAuthProvider: () -> ShroudlySocksAuth?,
    private val bootstrapResolver: (String) -> String?
) {
    private class PooledConn(val sock: Socket, val input: InputStream, val output: OutputStream)

    private val idle = ConcurrentLinkedDeque<PooledConn>()
    private val verifier = HttpsURLConnection.getDefaultHostnameVerifier()

    @Volatile
    private var resolvedIp: String? = null

    @Volatile
    private var resolvedAtMs: Long = 0L

    @Volatile
    var fails: Int = 0

    @Volatile
    var restUntilMs: Long = 0L

    private fun isIpLiteral(h: String): Boolean =
        Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(h) || h.contains(':')

    private fun resolveTargetIp(): String {
        val clean = spec.host.removePrefix("[").removeSuffix("]")
        if (isIpLiteral(clean)) return clean
        val now = System.currentTimeMillis()
        resolvedIp?.let { if (now - resolvedAtMs < 600_000L) return it }
        val ip = bootstrapResolver(clean) ?: throw IOException("Could not bootstrap custom DNS ${spec.host}")
        resolvedIp = ip
        resolvedAtMs = now
        return ip
    }

    fun query(msg: ByteArray): ByteArray {
        /* 0x20: send a case-randomized question and require the answer to echo
         * it. A resolver that rewrites the case (rare, and broken) gets exactly
         * one retry with the original bytes, so this can never take DNS down. */
        val randomized = ShroudlyDnsWire.randomizeQnameCase(msg)
        if (randomized != null) {
            try {
                return queryOnce(randomized, exactCase = true)
            } catch (_: IOException) {
                /* fall through to the untouched question */
            } catch (_: Exception) {
                /* same: one clean retry, then the error propagates below */
            }
        }
        return queryOnce(msg, exactCase = false)
    }

    private fun queryOnce(msg: ByteArray, exactCase: Boolean): ByteArray {
        if (spec.kind == "udp") return queryUdp(msg, exactCase)
        repeat(2) { attempt ->
            val conn = (if (attempt == 0) idle.pollFirst() else null) ?: openStreamConn()
            try {
                val rawAns = if (spec.kind == "doh") sendDoh(conn, msg) else sendLengthPrefixed(conn, msg)
                val matched = ShroudlyDnsWire.matchLiveAnswer(msg, rawAns, exactCase)
                    ?: throw IOException("Mismatched DNS response")
                if (idle.size < 4) idle.offerFirst(conn) else runCatching { conn.sock.close() }
                return matched
            } catch (e: Exception) {
                runCatching { conn.sock.close() }
                if (attempt == 1) throw e
            }
        }
        throw IOException("Custom DNS query failed")
    }

    private fun openStreamConn(): PooledConn {
        val addr = resolveTargetIp()
        val sPort = if (spec.kind == "tcp") 0 else socksPortProvider()
        val raw = Socket(Proxy.NO_PROXY)
        try {
            if (sPort > 0 && !addr.contains(':')) {
                raw.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), sPort), 2500)
                raw.soTimeout = 2500
                ShroudlySocks5Client.connect(raw, addr, spec.port, socksAuthProvider())
            } else {
                raw.connect(InetSocketAddress(InetAddress.getByName(addr), spec.port), 2500)
                raw.soTimeout = 2500
            }
            if (spec.kind == "tcp") {
                return PooledConn(raw, raw.getInputStream().buffered(), raw.getOutputStream())
            }
            val sniHost = if (isIpLiteral(spec.host)) null else spec.host
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, sniHost ?: addr, spec.port, true) as SSLSocket
            if (sniHost != null) {
                ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(sniHost)) }
            }
            ssl.startHandshake()
            val verifyName = sniHost ?: addr
            if (!verifier.verify(verifyName, ssl.session)) {
                throw IOException("TLS certificate mismatch for $verifyName")
            }
            return PooledConn(ssl, ssl.inputStream.buffered(), ssl.outputStream)
        } catch (e: Exception) {
            runCatching { raw.close() }
            throw e
        }
    }

    private fun sendDoh(conn: PooledConn, msg: ByteArray): ByteArray {
        val hostHdr = if (spec.host.contains(':')) "[${spec.host}]" else spec.host
        val portHdr = if (spec.port == 443) "" else ":${spec.port}"
        val reqHead = "POST ${spec.path} HTTP/1.1\r\n" +
            "Host: $hostHdr$portHdr\r\n" +
            "Content-Type: application/dns-message\r\n" +
            "Accept: application/dns-message\r\n" +
            "Content-Length: ${msg.size}\r\n" +
            "Connection: keep-alive\r\n\r\n"
        conn.output.write(reqHead.toByteArray(Charsets.ISO_8859_1) + msg)
        conn.output.flush()
        val resp = ShroudlyHttp1.read(conn.input)
        if (resp.status != 200 || resp.body.size < 12) throw IOException("DoH HTTP ${resp.status}")
        return resp.body
    }

    private fun sendLengthPrefixed(conn: PooledConn, msg: ByteArray): ByteArray {
        val framed = ByteArray(2 + msg.size)
        framed[0] = ((msg.size shr 8) and 0xff).toByte()
        framed[1] = (msg.size and 0xff).toByte()
        System.arraycopy(msg, 0, framed, 2, msg.size)
        conn.output.write(framed)
        conn.output.flush()
        val din = DataInputStream(conn.input)
        val len = din.readUnsignedShort()
        if (len < 12) throw IOException("Short DoT/TCP DNS answer")
        val ans = ByteArray(len)
        din.readFully(ans)
        return ans
    }

    private fun queryUdp(msg: ByteArray, exactCase: Boolean): ByteArray {
        val target = InetSocketAddress(InetAddress.getByName(resolveTargetIp()), spec.port)
        DatagramSocket().use { ds ->
            // Kernel filters responses to the selected resolver address AND port.
            ds.connect(target)
            ds.send(DatagramPacket(msg, msg.size, target))
            val buf = ByteArray(4096)
            val pkt = DatagramPacket(buf, buf.size)
            try {
                ds.soTimeout = 800
                ds.receive(pkt)
            } catch (_: SocketTimeoutException) {
                ds.send(DatagramPacket(msg, msg.size, target))
                ds.soTimeout = 1700
                ds.receive(pkt)
            }
            return ShroudlyDnsWire.matchLiveAnswer(msg, pkt.data.copyOf(pkt.length), exactCase)
                ?: throw IOException("Invalid UDP DNS answer")
        }
    }

    fun close() {
        while (true) {
            val c = idle.pollFirst() ?: break
            runCatching { c.sock.close() }
        }
    }
}

class DohRouteCandidate(
    val id: String,
    val op: String,
    val ip: String,
    val certNames: List<String>,
    val sni: String? = null
) {
    init {
        // `isV6` is `ip.contains(':')`, which is the right test for an *address* and the wrong
        // test for `address:port` -- "1.1.1.1:443" contains a colon and would be bracketed
        // into "[1.1.1.1:443]". Every route in `defaultRoutes()` is a bare literal today, so
        // this is a contract rather than a bug fix: it makes the assumption checkable before
        // someone adds a port-bearing candidate.
        require(ip.isNotBlank()) { "DohRouteCandidate.ip must not be blank" }
        val colons = ip.count { it == ':' }
        require(colons == 0 || colons > 1 || !ip.contains('.')) {
            "DohRouteCandidate.ip must be a bare IPv4/IPv6 literal, not host:port: '" + ip + "'"
        }
    }

    val viaEngine: Boolean get() = sni != null
    val isV6: Boolean get() = ip.contains(':')
    val urlHost: String get() = if (isV6) "[$ip]" else ip

    @Volatile
    var verifier: HostnameVerifier = createVerifier()
        private set

    @Volatile
    var fails: Int = 0

    @Volatile
    var restUntilMs: Long = 0L

    @Volatile
    var ewmaMs: Long = 0L

    private fun createVerifier(): HostnameVerifier {
        val def = HttpsURLConnection.getDefaultHostnameVerifier()
        return HostnameVerifier { _, session ->
            def.verify(ip, session) || certNames.any { def.verify(it, session) }
        }
    }

    fun resetForNetwork() {
        verifier = createVerifier()
        fails = 0
        restUntilMs = 0L
    }

    fun recordSuccess(rttMs: Long) {
        ewmaMs = if (ewmaMs == 0L) rttMs else (ewmaMs * 7 + rttMs * 3) / 10
        fails = 0
        restUntilMs = 0L
    }

    fun recordFailure(nowMs: Long) {
        fails++
        // Cap per-route rest window at 45s (never 5 minutes!) so transient cellular handovers heal immediately.
        val backoff = (2000L shl minOf(fails - 1, 5)).coerceAtMost(45_000L)
        restUntilMs = nowMs + backoff
    }
}

/**
 * Shroudly's Multi-Operator Racing Encrypted DNS-over-HTTPS Forwarder (`127.0.0.1:<dohPort>`).
 * Races Cloudflare, Google, Quad9, AdGuard, OpenDNS, and DNS.SB over IP-direct HTTPS (zero SNI leakage)
 * plus IPv6 & Clean-Anycast anti-DPI routes through `shroudly-core`.
 */
class MultiRaceDohForwarder(
    private val onLog: (String) -> Unit = {}
) {
    companion object {
        private const val QUERY_TIMEOUT_MS = 2500
        private const val STALE_MS = 3500L
        private const val ANSWER_BY_MS = 3800L
        private val CF_NAMES = listOf("cloudflare-dns.com", "one.one.one.one")
        private val GOOGLE_NAMES = listOf("dns.google", "dns.google.com")
        private val QUAD9_NAMES = listOf("dns.quad9.net")

        fun defaultRoutes(): List<DohRouteCandidate> = listOf(
            DohRouteCandidate("cloudflare-1", "cloudflare", "1.1.1.1", CF_NAMES),
            DohRouteCandidate("cloudflare-6a", "cloudflare", "2606:4700:4700::1111", CF_NAMES),
            DohRouteCandidate("cloudflare-engine-6a", "cloudflare-front", "2606:4700:4700::1111", CF_NAMES, sni = "one.one.one.one"),
            DohRouteCandidate("cloudflare-engine-clean", "cloudflare-front", "162.159.36.1", CF_NAMES, sni = "one.one.one.one"),
            DohRouteCandidate("google-1", "google", "8.8.8.8", GOOGLE_NAMES),
            DohRouteCandidate("google-6a", "google", "2001:4860:4860::8888", GOOGLE_NAMES),
            DohRouteCandidate("google-engine-6a", "google-front", "2001:4860:4860::8888", GOOGLE_NAMES, sni = "dns.google"),
            DohRouteCandidate("quad9-1", "quad9", "9.9.9.9", QUAD9_NAMES),
            DohRouteCandidate("quad9-6a", "quad9", "2620:fe::fe", QUAD9_NAMES),
            DohRouteCandidate("quad9-engine", "quad9-front", "149.112.112.112", QUAD9_NAMES, sni = "dns.quad9.net"),
            DohRouteCandidate("adguard-1", "adguard", "94.140.14.140", listOf("unfiltered.adguard-dns.com", "dns.adguard-dns.com")),
            DohRouteCandidate("opendns-1", "opendns", "208.67.222.222", listOf("doh.opendns.com", "dns.opendns.com")),
            DohRouteCandidate("dnssb-1", "dnssb", "185.222.222.222", listOf("doh.sb", "dns.sb")),
            DohRouteCandidate("cloudflare-2", "cloudflare", "1.0.0.1", CF_NAMES),
            DohRouteCandidate("google-2", "google", "8.8.4.4", GOOGLE_NAMES),
            DohRouteCandidate("adguard-2", "adguard", "94.140.14.141", listOf("unfiltered.adguard-dns.com", "dns.adguard-dns.com")),
            DohRouteCandidate("opendns-2", "opendns", "208.67.220.220", listOf("doh.opendns.com", "dns.opendns.com")),
            DohRouteCandidate("cloudflare-3", "cloudflare", "162.159.36.1", CF_NAMES),
            DohRouteCandidate("cloudflare-front-1", "cloudflare-front", "104.16.248.249", CF_NAMES, sni = "cloudflare-dns.com"),
            DohRouteCandidate("cloudflare-front-2", "cloudflare-front", "104.16.249.249", CF_NAMES, sni = "cloudflare-dns.com")
        )
    }

    internal val routes = defaultRoutes()
    private val cache = ShroudlyDnsCache()
    private val defaultVerifier = HttpsURLConnection.getDefaultHostnameVerifier()

    @Volatile
    private var preferredId: String? = null

    @Volatile
    var socksPort: Int = 0

    @Volatile
    var socksAuth: ShroudlySocksAuth? = null

    @Volatile
    private var customDns: ShroudlyCustomDnsClient? = null

    @Volatile
    private var running = false

    @Volatile
    private var standbyMode = false

    @Volatile
    private var lastWarmEpochMs = 0L

    private var udpSocket: DatagramSocket? = null
    private var serveThread: Thread? = null
    private var warmTimer: ScheduledExecutorService? = null

    /** Set from `StandbyTickPlan.pauseDohWarmProbes` on every telemetry tick (`BUG-2026-256`). */
    @Volatile
    private var warmProbesPaused: Boolean = false
    private val ipRanker = ShroudlyCleanIpRanker()
    private val wifiOutboundSemaphore = Semaphore(12)

    @Volatile
    var wifiModemGuard: Boolean = false

    @Volatile
    var ipv4Only: Boolean = false

    @Volatile
    var dataSaverEnabled: Boolean = false

    @Volatile
    private var lookupPool = createBoundedPool("shroudly-doh-lookup", 12, 64, ThreadPoolExecutor.DiscardOldestPolicy())

    @Volatile
    private var queryPool = createBoundedPool("shroudly-doh-race", 24, 128, ThreadPoolExecutor.AbortPolicy())

    private fun createBoundedPool(
        prefix: String,
        threads: Int,
        queueCap: Int,
        handler: RejectedExecutionHandler
    ): ThreadPoolExecutor {
        val seq = AtomicInteger(0)
        return ThreadPoolExecutor(
            threads,
            threads,
            30L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(queueCap),
            { r -> Thread(r, "$prefix-${seq.incrementAndGet()}").apply { isDaemon = true } },
            handler
        ).apply { allowCoreThreadTimeOut(true) }
    }

    fun configureCustomDns(spec: ShroudlyCustomDnsSpec?, strict: Boolean) {
        customDns?.close()
        cache.clear()
        customDns = spec?.let { s ->
            ShroudlyCustomDnsClient(
                spec = s,
                strict = strict,
                socksPortProvider = { socksPort },
                socksAuthProvider = { socksAuth },
                bootstrapResolver = { host ->
                    val q = ShroudlyDnsWire.buildQuery(host, ShroudlyDnsWire.TYPE_A, (Math.random() * 65535).toInt())
                    ShroudlyDnsWire.firstA(resolveBuiltInRoutes(q, System.nanoTime() / 1_000_000L + ANSWER_BY_MS))
                }
            )
        }
    }

    fun start(port: Int = 0): Int {
        if (lookupPool.isShutdown) {
            lookupPool = createBoundedPool("shroudly-doh-lookup", 12, 64, ThreadPoolExecutor.DiscardOldestPolicy())
        }
        if (queryPool.isShutdown) {
            queryPool = createBoundedPool("shroudly-doh-race", 24, 128, ThreadPoolExecutor.AbortPolicy())
        }
        ipRanker.ensureActive()
        val s = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port))
        udpSocket = s
        running = true
        serveThread = Thread({ serveLoop(s) }, "shroudly-doh-udp").apply {
            isDaemon = true
            start()
        }
        if (warmTimer == null) {
            warmTimer = Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, "shroudly-doh-warm").apply { isDaemon = true }
            }.also {
                it.scheduleWithFixedDelay({ warmBestRoutes() }, 1_800L, 120_000L, TimeUnit.MILLISECONDS)
            }
        }
        return s.localPort
    }

    fun setStandbyMode(standby: Boolean) {
        val wasStandby = standbyMode
        standbyMode = standby
        if (wasStandby && !standby && running) {
            val now = System.currentTimeMillis()
            if (now - lastWarmEpochMs >= 180_000L) {
                runCatching { warmTimer?.execute { warmBestRoutes() } }
            }
        }
    }

    /**
     * `BUG-2026-256`: `StandbyTickPlan.pauseDohWarmProbes` was computed by
     * `StandbyPowerController.computeTickPlan` and then **never read by anything** — the only
     * references were its own declaration and a unit test. So the standby warm-probe pause that
     * the battery design promised did not exist, and a backgrounded session kept firing a
     * `cloudflare.com` DoH query on up to two routes every 120 s at the *modem*.
     *
     * This is the setter the plan was always missing. It is intentionally separate from
     * [setStandbyMode] (which also drives the "wake up and re-warm" behaviour) because the tick
     * plan can ask for a pause without the engine being in standby at all.
     */
    fun setWarmProbesPaused(paused: Boolean) {
        warmProbesPaused = paused
    }

    fun isStandbyMode(): Boolean = standbyMode

    fun onNetworkChanged() {
        // Invalidate before resetting resolver health: old queued/in-flight answers
        // must not repopulate the cache or be delivered after this boundary.
        cache.clear()
        routes.forEach { it.resetForNetwork() }
        ipRanker.clear()
        customDns?.let {
            it.close()
            it.fails = 0
            it.restUntilMs = 0L
        }
        if (!standbyMode) {
            runCatching { warmTimer?.execute { warmBestRoutes() } }
        }
    }

    fun activeSummary(): String {
        val c = customDns
        if (c != null && (c.strict || c.restUntilMs <= System.currentTimeMillis())) {
            return c.spec.displayLabel()
        }
        val now = System.currentTimeMillis()
        return routes.filter { (!it.viaEngine || socksPort > 0) && (!ipv4Only || !it.isV6) && it.ewmaMs > 0L && it.restUntilMs <= now }
            .sortedBy { it.ewmaMs }
            .take(2)
            .joinToString(", ") { "${it.id} (${it.ewmaMs}ms)" }
            .ifBlank { "Multi-Race DoH" }
    }

    fun stop() {
        running = false
        customDns?.close()
        cache.clear()
        ipRanker.shutdown()
        warmTimer?.shutdownNow()
        warmTimer = null
        runCatching { udpSocket?.close() }
        udpSocket = null
        lookupPool.shutdownNow()
        queryPool.shutdownNow()
        socksPort = 0
    }

    private fun serveLoop(socket: DatagramSocket) {
        val buf = ByteArray(4096)
        while (running) {
            val pkt = DatagramPacket(buf, buf.size)
            try {
                socket.receive(pkt)
            } catch (_: IOException) {
                if (!running || socket.isClosed) return
                continue
            }
            if (!ShroudlyDnsWire.isQuery(pkt.data, pkt.length)) continue
            val msg = pkt.data.copyOf(pkt.length)
            val clientAddr = pkt.socketAddress

            val requestGeneration = cache.generation()
            val cached = cache.get(msg)
            if (cached != null) {
                cache.publishIfCurrent(requestGeneration) {
                    runCatching { socket.send(DatagramPacket(cached, cached.size, clientAddr)) }
                }
                continue
            }

            val rxMs = System.nanoTime() / 1_000_000L
            lookupPool.execute {
                if (cache.generation() != requestGeneration) return@execute
                if (System.nanoTime() / 1_000_000L - rxMs > STALE_MS) return@execute
                val ans = resolveQuery(msg, rxMs + ANSWER_BY_MS)
                    ?: if (customDns?.strict == true) ShroudlyDnsWire.failReply(msg) else null
                if (ans != null) {
                    cache.publishIfCurrent(requestGeneration) {
                        cache.put(msg, ans)
                        runCatching { socket.send(DatagramPacket(ans, ans.size, clientAddr)) }
                    }
                }
            }
        }
    }

    private fun rankAndCleanAnswer(raw: ByteArray?): ByteArray? {
        if (raw == null) return null
        val (reordered, unmeasured) = ShroudlyDnsWire.reorderARecordsByRtt(raw) { ip ->
            ipRanker.lookupRtt(ip)
        }
        if (unmeasured.size >= 2) {
            ipRanker.scheduleRanking(if (wifiModemGuard) unmeasured.take(2) else unmeasured)
        }
        return ShroudlyDnsWire.deprioritizePoisonedAAAARecords(reordered)
    }

    private fun resolveQuery(msg: ByteArray, answerByMs: Long): ByteArray? {
        val c = customDns
        if (c != null && c.strict) {
            return rankAndCleanAnswer(
                runCatching { c.query(msg) }.onFailure {
                    onLog("Custom DNS (${c.spec.displayLabel()}) failed in strict mode: ${it.message}")
                }.getOrNull()
            )
        }
        if (c != null && c.restUntilMs <= System.currentTimeMillis()) {
            try {
                val ans = c.query(msg)
                if (ShroudlyDnsWire.hasOnlyPoisonedIpRecords(ans)) {
                    throw IOException("Poisoned sinkhole A/AAAA record returned")
                }
                c.fails = 0
                c.restUntilMs = 0L
                return rankAndCleanAnswer(ans)
            } catch (e: Exception) {
                c.fails++
                if (c.fails >= 2) {
                    c.restUntilMs = System.currentTimeMillis() + 30_000L
                    onLog("Custom DNS (${c.spec.displayLabel()}) failed/poisoned (${e.message}); falling back to Multi-Race DoH")
                }
            }
        }
        return rankAndCleanAnswer(resolveBuiltInRoutes(msg, answerByMs))
    }

    internal fun buildPlan(nowMs: Long): List<DohRouteCandidate> {
        val engineUp = socksPort > 0
        fun score(r: DohRouteCandidate): Long =
            if (r.restUntilMs > nowMs) 1_000_000_000L + (r.restUntilMs - nowMs)
            else if (r.ewmaMs > 0L) r.ewmaMs else 380L

        val sorted = routes.filter { (!it.viaEngine || engineUp) && (!ipv4Only || !it.isV6) }.sortedWith { a, b ->
            val pa = a.id == preferredId && a.restUntilMs <= nowMs
            val pb = b.id == preferredId && b.restUntilMs <= nowMs
            when {
                pa && !pb -> -1
                pb && !pa -> 1
                else -> score(a).compareTo(score(b))
            }
        }
        val awake = sorted.filter { it.restUntilMs <= nowMs }
        var plan = if (awake.isNotEmpty()) {
            awake
        } else {
            // All routes hit backoff (e.g. momentary cellular handover): build a family-diverse
            // 6-route recovery wave across IPv6, Engine Anti-DPI, and IPv4 instead of 3 dead IPv4s!
            val rec = LinkedHashSet<DohRouteCandidate>()
            sorted.firstOrNull { it.viaEngine && it.isV6 }?.let { rec += it }
            sorted.firstOrNull { !it.viaEngine && it.isV6 }?.let { rec += it }
            sorted.firstOrNull { it.viaEngine && !it.isV6 }?.let { rec += it }
            sorted.firstOrNull { !it.viaEngine && !it.isV6 }?.let { rec += it }
            for (cand in sorted) {
                if (rec.size >= 6) break
                rec += cand
            }
            rec.toList()
        }
        if (plan.size > 2) {
            val first = plan[0]
            val rest = plan.drop(1)
            val engineAlt = rest.firstOrNull { it.viaEngine != first.viaEngine }
            val familyAlt = rest.firstOrNull { it !== engineAlt && it.isV6 != first.isV6 }
            val otherOp = rest.firstOrNull {
                it !== engineAlt && it !== familyAlt &&
                    it.op.removeSuffix("-front") != first.op.removeSuffix("-front")
            }
            val head = listOfNotNull(first, engineAlt, familyAlt, otherOp).distinct()
            plan = head + rest.filter { it !in head }
        }
        // Data Saver: cap parallel races to 2 (vs default 6-20) — saves 70-80% DNS egress
        return if (dataSaverEnabled) plan.take(2) else plan
    }

    private fun resolveBuiltInRoutes(msg: ByteArray, answerByMs: Long): ByteArray? {
        val fullPlan = buildPlan(System.currentTimeMillis())
        val plan = when {
            dataSaverEnabled -> fullPlan.take(2)
            wifiModemGuard -> fullPlan.take(3)
            else -> fullPlan
        }
        if (plan.isEmpty()) return null
        val servfailOps = HashSet<String>()
        var heldServfail: ByteArray? = null

        val won = raceRoutes(plan, queryPool, answerByMs) { route ->
            val ans = querySingleRoute(route, msg)
            if (ShroudlyDnsWire.serverFailed(ans)) {
                synchronized(servfailOps) {
                    if (heldServfail == null) heldServfail = ans
                    servfailOps.add(route.op.removeSuffix("-front"))
                    if (servfailOps.size < 2) throw IOException("Single-operator SERVFAIL")
                }
            }
            ans
        } ?: return heldServfail

        if (!ShroudlyDnsWire.serverFailed(won.second)) {
            preferredId = won.first.id
        }
        return won.second
    }

    private fun querySingleRoute(route: DohRouteCandidate, msg: ByteArray): ByteArray {
        val guard = wifiModemGuard
        if (guard && !wifiOutboundSemaphore.tryAcquire(1_200L, TimeUnit.MILLISECONDS)) {
            throw IOException("Wi-Fi Modem Guard DoH concurrency budget busy")
        }
        val t0 = System.nanoTime()
        try {
            val raw = if (route.viaEngine) queryViaEngineSniSplit(route, msg) else queryDirectHttps(route, msg)
            val matched = ShroudlyDnsWire.matchAnswer(msg, raw) ?: throw IOException("DNS ID/question mismatch")
            if (ShroudlyDnsWire.hasOnlyPoisonedIpRecords(matched)) {
                throw IOException("Poisoned sinkhole A/AAAA record from ${route.id}")
            }
            route.recordSuccess((System.nanoTime() - t0) / 1_000_000L)
            return matched
        } catch (e: Exception) {
            route.recordFailure(System.currentTimeMillis())
            throw e
        } finally {
            if (guard) {
                wifiOutboundSemaphore.release()
            }
        }
    }

    private fun queryDirectHttps(route: DohRouteCandidate, msg: ByteArray): ByteArray {
        val conn = (URL("https://${route.urlHost}/dns-query").openConnection(Proxy.NO_PROXY) as HttpsURLConnection).apply {
            hostnameVerifier = route.verifier
            connectTimeout = QUERY_TIMEOUT_MS
            readTimeout = QUERY_TIMEOUT_MS
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/dns-message")
            setRequestProperty("Accept", "application/dns-message")
            setFixedLengthStreamingMode(msg.size)
        }
        try {
            conn.outputStream.use { it.write(msg) }
            val code = conn.responseCode
            if (code != 200) throw IOException("HTTP $code")
            val body = conn.inputStream.use { it.readBytes() }
            if (body.size !in 12..65535) throw IOException("Invalid DoH body size")
            return body
        } catch (e: Exception) {
            conn.disconnect()
            throw e
        }
    }

    private fun queryViaEngineSniSplit(route: DohRouteCandidate, msg: ByteArray): ByteArray {
        val sPort = socksPort
        val sni = route.sni ?: throw IOException("Missing SNI")
        if (sPort <= 0) throw IOException("Shroudly SOCKS not ready")
        val raw = Socket(Proxy.NO_PROXY)
        try {
            raw.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), sPort), QUERY_TIMEOUT_MS)
            raw.soTimeout = QUERY_TIMEOUT_MS
            ShroudlySocks5Client.connect(raw, route.ip, 443, socksAuth)
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, sni, 443, true) as SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(sni)) }
            ssl.startHandshake()
            if (!defaultVerifier.verify(sni, ssl.session) && !route.verifier.verify(sni, ssl.session)) {
                throw IOException("Certificate mismatch for $sni")
            }
            val head = "POST /dns-query HTTP/1.1\r\nHost: $sni\r\n" +
                "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n" +
                "Content-Length: ${msg.size}\r\nConnection: close\r\n\r\n"
            ssl.outputStream.write(head.toByteArray(Charsets.ISO_8859_1) + msg)
            ssl.outputStream.flush()
            val resp = ShroudlyHttp1.read(ssl.inputStream.buffered())
            ssl.close()
            if (resp.status != 200 || resp.body.size < 12) throw IOException("Engine DoH HTTP ${resp.status}")
            return resp.body
        } finally {
            runCatching { raw.close() }
        }
    }

    private fun warmBestRoutes() {
        if (!running || standbyMode) return
        // Do not warm the resolver while the screen is off / data saver asked us to back off:
        // this query leaves the phone and lands on the household modem.
        if (warmProbesPaused) return
        lastWarmEpochMs = System.currentTimeMillis()
        val probe = runCatching { ShroudlyDnsWire.buildQuery("cloudflare.com", ShroudlyDnsWire.TYPE_A, 0) }.getOrNull()
            ?: return
        val portReady = socksPort > 0
        val plan = buildPlan(System.currentTimeMillis())
            .filter { portReady || !it.viaEngine }
            .take(if (dataSaverEnabled) 1 else if (wifiModemGuard) 1 else 2)
        for (r in plan) {
            try {
                queryPool.execute { runCatching { querySingleRoute(r, probe) } }
            } catch (_: RejectedExecutionException) {
                return
            }
        }
    }

    internal fun raceRoutes(
        plan: List<DohRouteCandidate>,
        executor: Executor,
        answerByMs: Long,
        attempt: (DohRouteCandidate) -> ByteArray
    ): Pair<DohRouteCandidate, ByteArray>? {
        if (!running || Thread.currentThread().isInterrupted) return null
        val done = AtomicBoolean(false)
        try {
            val results = LinkedBlockingQueue<Pair<DohRouteCandidate, ByteArray?>>()
            var started = 0
            var pending = 0

            fun launchOne() {
                val r = plan[started++]
                try {
                    executor.execute {
                        val got = if (done.get() || !running || Thread.currentThread().isInterrupted) null else {
                            try {
                                attempt(r)
                            } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                null
                            } catch (_: Exception) {
                                null
                            }
                        }
                        // Unbounded, per-race queue: put() needlessly throws when
                        // shutdownNow interrupts a worker completing its result.
                        if (!done.get()) results.offer(r to got)
                    }
                    pending++
                } catch (_: RejectedExecutionException) {
                }
            }

            fun launchUpTo(n: Int) {
                while (started < minOf(n, plan.size) && running && !Thread.currentThread().isInterrupted) {
                    launchOne()
                }
                while (pending == 0 && started < plan.size && running && !Thread.currentThread().isInterrupted) {
                    launchOne()
                }
            }

            val guard = wifiModemGuard
            val t0 = System.nanoTime() / 1_000_000L
            val deadline = minOf(answerByMs, t0 + if (guard) 4_500L else 5_500L)
            var stage = 0
            var nextWaveMs = t0 + if (guard) 360L else 250L
            launchUpTo(1)

            while (pending > 0 && running) {
                val now = System.nanoTime() / 1_000_000L
                if (now >= deadline) return null
                if (started < plan.size && now >= nextWaveMs) {
                    if (stage == 0) {
                        launchUpTo(if (guard) 2 else 3)
                        stage = 1
                        nextWaveMs = t0 + if (guard) 1_000L else 900L
                    } else {
                        launchUpTo(started + if (guard) 2 else 3)
                        nextWaveMs = now + if (guard) 800L else 650L
                    }
                    continue
                }
                val wait = maxOf(1L, (if (started < plan.size) nextWaveMs else deadline) - now)
                val res = results.poll(wait, TimeUnit.MILLISECONDS) ?: continue
                pending--
                val ans = res.second
                if (!running || Thread.currentThread().isInterrupted) return null
                if (ans != null) return res.first to ans
                if (pending == 0 && started < plan.size) launchUpTo(started + 1)
            }
            return null
        } catch (_: InterruptedException) {
            // shutdownNow is normal cancellation, not an uncaught lookup crash.
            Thread.currentThread().interrupt()
            return null
        } finally {
            done.set(true)
        }
    }
}

sealed interface AndroidPrivateDnsStatus {
    data object Inactive : AndroidPrivateDnsStatus
    data class StrictHostname(val hostname: String) : AndroidPrivateDnsStatus
}

/**
 * Detects strict Android System Private DNS (`DoT` on TCP/853, e.g. `dns.google` or
 * `one.one.one.one`), modeled after `romanvht/ByeByeDPI`'s `PrivateDnsUtils`.
 * On censored ISPs where port 853 is blocked or throttled, strict Private DNS either
 * stalls resolution across the entire phone or bypasses Mapped-DNS / Multi-Race DoH.
 */
object ShroudlyPrivateDnsDetector {
    fun detect(context: Context): AndroidPrivateDnsStatus {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return AndroidPrivateDnsStatus.Inactive
        }
        // 1. Check LinkProperties on active & underlying networks
        runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                val activeHost = cm.activeNetwork
                    ?.let { cm.getLinkProperties(it)?.privateDnsServerName }
                    ?.trim()
                if (!activeHost.isNullOrEmpty()) {
                    return AndroidPrivateDnsStatus.StrictHostname(activeHost)
                }
            }
        }
        // 2. Fallback to Settings.Global ("private_dns_mode" == "hostname")
        runCatching {
            val mode = Settings.Global.getString(context.contentResolver, "private_dns_mode")
                ?.trim()?.lowercase()
            if (mode == "hostname") {
                val spec = Settings.Global.getString(context.contentResolver, "private_dns_specifier")
                    ?.trim().orEmpty()
                if (spec.isNotEmpty()) {
                    return AndroidPrivateDnsStatus.StrictHostname(spec)
                }
            }
        }
        return AndroidPrivateDnsStatus.Inactive
    }

    fun openSystemSettings(context: Context): Boolean {
        val actions = listOf(
            Settings.ACTION_WIRELESS_SETTINGS,
            Settings.ACTION_WIFI_SETTINGS,
            Settings.ACTION_SETTINGS
        )
        for (action in actions) {
            val ok = runCatching {
                context.startActivity(
                    Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
                true
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }
}

