package com.arena.vpn.vless

import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Wave 6 slice 10 — DNS/IPv6 probe helpers from VlessWsEngineSession companion.
 * Pure helpers + cached IPv6 route probe. Session delegates.
 */
internal object VlessDnsProbe {
    private val cleanDnsCache = ConcurrentHashMap<String, Pair<String, Long>>()
    val CLEAN_DNS_SERVERS = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")
    val CLEAN_DNS_SERVERS_V6 = listOf("2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe")
    val CLEAN_DOH_ENDPOINTS = listOf("104.18.2.161" to "challenges.cloudflare.com", "1.1.1.1" to "cloudflare-dns.com", "8.8.8.8" to "dns.google", "9.9.9.9" to "dns.quad9.net")
    val CLEAN_DOH_ENDPOINTS_V6 = listOf("2606:4700:4700::1111" to "cloudflare-dns.com", "2001:4860:4860::8888" to "dns.google", "2620:fe::fe" to "dns.quad9.net")
    const val DNS_TYPE_A = 1
    const val DNS_TYPE_AAAA = 28
    private const val CLEAN_DNS_TTL_MS = 300_000L
    @Volatile private var cachedRouteAtMs: Long = 0L
    @Volatile private var cachedRouteOk: Boolean = false

    fun hasGlobalIpv6Route(protect: ((DatagramSocket)->Unit)? = null): Boolean {
        val now = System.currentTimeMillis()
        if (now - cachedRouteAtMs in 0L..15_000L) return cachedRouteOk
        val ok = runCatching {
            DatagramSocket().use { sock ->
                protect?.invoke(sock)
                sock.connect(InetSocketAddress(InetAddress.getByName("2606:4700:4700::1111"), 53))
                val local = sock.localAddress
                local is Inet6Address && !local.isAnyLocalAddress && !local.isLoopbackAddress && !local.isLinkLocalAddress && !local.isSiteLocalAddress && ((local.address[0].toInt() and 0xe0) == 0x20)
            }
        }.getOrDefault(false)
        cachedRouteOk = ok; cachedRouteAtMs = now; return ok
    }

    fun cleanCacheGet(host: String): String? {
        val (ip, exp) = cleanDnsCache[host.lowercase()] ?: return null
        if (System.currentTimeMillis() > exp) { cleanDnsCache.remove(host.lowercase()); return null }
        return ip
    }
    fun cleanCachePut(host: String, ip: String) { cleanDnsCache[host.lowercase()] = ip to (System.currentTimeMillis() + CLEAN_DNS_TTL_MS) }
    fun cleanCacheClear() = cleanDnsCache.clear()
}
