package com.arena.vpn.util

import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import java.security.SecureRandom

/**
 * Generic SOCKS5 primitives shared by the Shroudly C11 engine, the VLESS stack,
 * Geph5 and Aether's hev-socks5 bridge. They used to live in
 * `shroudly/ShroudlyDnsStack.kt`, which forced core/, vless/ and geph/ to import
 * the engine package just to dial or mint loopback SOCKS5 credentials.
 */

/**
 * Per-session SOCKS5 credential (`--auth-file`, mode `0600`) used in TUN VPN mode so
 * untrusted background apps cannot dial `127.0.0.1:<socksPort>` around Split Tunneling.
 */
class Socks5Auth(val user: String, val pass: String) {
    companion object {
        const val OPTION = "--auth-file"
        private val TOKEN = Regex("^[0-9a-f]{8,64}$")

        fun isToken(s: String): Boolean = TOKEN.matches(s)

        fun random(rng: SecureRandom = SecureRandom()): Socks5Auth {
            fun hex(n: Int) = ByteArray(n).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
            return Socks5Auth(hex(8), hex(16))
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

object Socks5Client {
    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun connect(sock: Socket, host: String, port: Int, auth: Socks5Auth? = null) {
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
