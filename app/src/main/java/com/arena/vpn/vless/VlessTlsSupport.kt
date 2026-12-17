package com.arena.vpn.vless

import com.arena.vpn.core.ArenaNative
import com.arena.vpn.shroudly.ShroudlyDnsWire
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.util.Socks5Client
import com.arena.vpn.util.Socks5Auth
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.IDN
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Thrown when an ECH-capable server rejects a stale/seed `ECHConfigList` (`ECH_REJECTED`),
 * authenticates its outer `public_name` X.509 certificate per RFC 9849 §6.1.6, and supplies
 * fresh `retry_configs` (already cached in [VlessTlsSupport] for immediate reconnect).
 */
internal class EchRetryRequiredException(
    val retryConfigsBase64: String,
    message: String
) : SSLHandshakeException(message)

/**
 * Shared TLS identity & `LN-21` BoringSSL `TLS 1.3 ECH` rules for VLESS, Clean DNS, and Clean-IP.
 *
 * The dial address (Clean IP / ProxyIP / resolved A record) is deliberately absent from identity
 * rules. Certificate identity belongs to the logical origin in the URI, while SNI is only the DNS
 * name sent in ClientHello (or encrypted inside `encrypted_client_hello` when ECH is active).
 */
internal object VlessTlsSupport {

    /**
     * Syntactically valid RFC 9849 (`0xfe0d`) X25519 `cloudflare-ech.com` seed `ECHConfigList`.
     * When Iranian ISPs block DoH `HTTPS RR (TYPE=65)` lookups on Cloudflare-fronted workers/pages,
     * BoringSSL encrypts the user's real inner SNI behind `outer_name = cloudflare-ech.com`; if
     * Cloudflare rotated its HPKE key, Cloudflare returns signed `retry_configs` (`SSL_get0_ech_retry_configs`)
     * so handshake #2 succeeds with 0 cleartext SNI packets ever sent on the wire (`LN-21`).
     */
    const val CLOUDFLARE_ECH_SEED_B64 =
        "AEn+DQBFAQAgACDLzecn7imVOmud2oSnCSmAcsexvAFxe9juXqFzkzcGEgAIAAEAAQABAANAEmNsb3VkZmxhcmUtZWNoLmNvbQAA"

    private const val ECH_VERSION_RFC9849 = 0xFE0D
    private const val HPKE_KEM_X25519_SHA256 = 0x0020
    private const val HPKE_KDF_HKDF_SHA256 = 0x0001
    private val HPKE_SUPPORTED_AEADS = setOf(0x0001, 0x0002, 0x0003)

    private const val POSITIVE_ECH_TTL_MS = 900_000L // 15 min
    private const val NEGATIVE_ECH_TTL_MS = 300_000L // 5 min

    private data class CachedEchDecision(
        val echConfigBase64: String?, // null = verified non-ECH origin (NODATA / unsupported)
        val expiresAtMs: Long
    )

    private data class DohEndpoint(val connectHost: String, val sniHost: String, val path: String)

    private val DOH_ENDPOINTS = listOf(
        DohEndpoint("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
        DohEndpoint("8.8.8.8", "dns.google", "/dns-query")
    )

    private val echDecisionCache = ConcurrentHashMap<String, CachedEchDecision>()
    private val echInflightProbes = ConcurrentHashMap<String, Boolean>()
    private val echBridgeJson = Json { ignoreUnknownKeys = true }

    private val defaultX509TrustManager: X509TrustManager by lazy {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw IllegalStateException("No system X509TrustManager available")
    }

    internal fun clearEchCacheForTest() {
        echDecisionCache.clear()
        echInflightProbes.clear()
    }

    internal fun cacheEchConfigBase64(sniHost: String, echConfigBase64: String, ttlMs: Long = POSITIVE_ECH_TTL_MS) {
        val key = authorityHost(sniHost).lowercase()
        if (key.isEmpty()) return
        val bytes = runCatching { Base64.getDecoder().decode(echConfigBase64.trim()) }.getOrNull() ?: return
        if (!isValidEchConfigListBytes(bytes)) return
        echDecisionCache[key] = CachedEchDecision(echConfigBase64.trim(), System.currentTimeMillis() + ttlMs)
    }

    internal fun markHostNonEchTemporarily(sniHost: String, ttlMs: Long = NEGATIVE_ECH_TTL_MS) {
        val key = authorityHost(sniHost).lowercase()
        if (key.isEmpty()) return
        echDecisionCache[key] = CachedEchDecision(null, System.currentTimeMillis() + ttlMs)
    }

    /** Removes an optional HTTP-authority port and IPv6 brackets without using DNS. */
    fun authorityHost(raw: String): String {
        val value = raw.trim()
        if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close > 1) return value.substring(1, close)
        }
        val firstColon = value.indexOf(':')
        val lastColon = value.lastIndexOf(':')
        if (firstColon > 0 && firstColon == lastColon && value.substringAfter(':').toIntOrNull() != null) {
            return value.substringBefore(':').trim()
        }
        return value.removePrefix("[").removeSuffix("]")
    }

    /**
     * Candidate SNI may be aligned by dial-candidate healing. If it is blank, the original URI
     * address remains the certificate identity; a Clean IP must never replace it with `dialHost`.
     */
    fun verificationHost(config: VlessWsConfig, candidateSni: String): String =
        authorityHost(
            candidateSni.ifBlank {
                config.sni.ifBlank { config.wsHost.ifBlank { config.serverAddress } }
            }
        )

    /** Configures ALPN/SNI and enables endpoint identification before the handshake starts. */
    fun prepareSocket(
        socket: SSLSocket,
        sniHost: String,
        verificationHost: String,
        verifyPeer: Boolean
    ) {
        val cleanSni = authorityHost(sniHost)
        val cleanVerification = authorityHost(verificationHost)
        if (verifyPeer) {
            require(cleanVerification.isNotBlank()) { "TLS peer identity is required" }
        }
        val params = socket.sslParameters
        if (cleanSni.isNotBlank() && !VlessWire.isIpLiteral(cleanSni)) {
            val asciiSni = IDN.toASCII(cleanSni)
            runCatching { params.serverNames = listOf(SNIHostName(asciiSni)) }
        }
        runCatching { params.applicationProtocols = arrayOf("http/1.1") }
        if (verifyPeer) {
            // Raw SSLSocket does not consistently enable HTTPS endpoint identification across
            // Conscrypt/OpenJDK providers. Enable it here and assert it after the handshake so a
            // provider/factory that silently drops the setting fails closed.
            params.endpointIdentificationAlgorithm = "HTTPS"
        }
        socket.sslParameters = params
    }

    /**
     * Fails closed unless the completed handshake really used HTTPS endpoint identification.
     * The provider performs DNS-SAN/IP-SAN matching during `startHandshake()`; unlike the
     * `HttpsURLConnection` fallback verifier, this also works on OpenJDK and for IP literals.
     */
    fun verifyPeerOrThrow(socket: SSLSocket, expectedHost: String) {
        val host = authorityHost(expectedHost)
        if (host.isBlank()) {
            runCatching { socket.close() }
            throw SSLHandshakeException("TLS peer identity is blank")
        }
        val endpointIdentification = socket.sslParameters.endpointIdentificationAlgorithm
        val hasPeerCertificate = runCatching { socket.session.peerCertificates.isNotEmpty() }.getOrDefault(false)
        if (!endpointIdentification.equals("HTTPS", ignoreCase = true) || !hasPeerCertificate) {
            runCatching { socket.close() }
            throw SSLHandshakeException("TLS endpoint identification was not completed for: $host")
        }
    }

    /**
     * Pure RFC 9849 (`0xfe0d`) `ECHConfigList` validator matching `aether::tls::check_ech_config_list`:
     * ensures BoringSSL 5.3.0 will actually offer HPKE X25519 ECH rather than silently falling back
     * to cleartext SNI + GREASE.
     */
    fun isValidEchConfigListBytes(list: ByteArray): Boolean =
        extractFirstEchPublicName(list) != null

    /**
     * Parses `list` as an RFC 9849 `ECHConfigList` and returns the lowercase `public_name` of the
     * first offerable `0xfe0d` X25519 config (or `null` if malformed / unsupported).
     */
    fun extractFirstEchPublicName(list: ByteArray): String? {
        if (list.size < 6) return null
        fun u16(off: Int): Int = ((list[off].toInt() and 0xFF) shl 8) or (list[off + 1].toInt() and 0xFF)
        val totalLen = u16(0)
        if (totalLen <= 0 || totalLen + 2 != list.size) return null

        var p = 2
        val end = list.size
        var pickedPublicName: String? = null
        while (p < end) {
            if (p + 4 > end) return null
            val version = u16(p)
            val contentLen = u16(p + 2)
            p += 4
            if (p + contentLen > end) return null
            val cEnd = p + contentLen
            if (version == ECH_VERSION_RFC9849) {
                var cp = p
                if (cp + 5 > cEnd) return null
                cp += 1 // config_id
                val kemId = u16(cp)
                cp += 2
                val pkLen = u16(cp)
                cp += 2
                if (pkLen <= 0 || cp + pkLen > cEnd) return null
                cp += pkLen
                if (cp + 2 > cEnd) return null
                val suitesLen = u16(cp)
                cp += 2
                if (suitesLen <= 0 || suitesLen % 4 != 0 || cp + suitesLen > cEnd) return null
                var hasSupportedSuite = false
                var sp = cp
                while (sp < cp + suitesLen) {
                    val kdf = u16(sp)
                    val aead = u16(sp + 2)
                    if (kdf == HPKE_KDF_HKDF_SHA256 && aead in HPKE_SUPPORTED_AEADS) {
                        hasSupportedSuite = true
                    }
                    sp += 4
                }
                cp += suitesLen
                if (cp + 2 > cEnd) return null
                cp += 1 // maximum_name_length
                val pubNameLen = list[cp].toInt() and 0xFF
                cp += 1
                if (pubNameLen <= 0 || cp + pubNameLen > cEnd) return null
                val pubNameBytes = list.copyOfRange(cp, cp + pubNameLen)
                cp += pubNameLen
                if (cp + 2 > cEnd) return null
                val extLen = u16(cp)
                cp += 2
                if (cp + extLen != cEnd) return null
                if (isValidEchPublicName(pubNameBytes)) {
                    var ep = cp
                    var mandatoryExt = false
                    while (ep < cEnd) {
                        if (ep + 4 > cEnd) return null
                        val extType = u16(ep)
                        val eLen = u16(ep + 2)
                        ep += 4
                        if (ep + eLen > cEnd) return null
                        if ((extType and 0x8000) != 0) mandatoryExt = true
                        ep += eLen
                    }
                    if (!mandatoryExt && kemId == HPKE_KEM_X25519_SHA256 && pkLen == 32 && hasSupportedSuite) {
                        if (pickedPublicName == null) {
                            pickedPublicName = String(pubNameBytes, Charsets.US_ASCII).lowercase()
                        }
                    }
                }
            }
            p = cEnd
        }
        return pickedPublicName
    }

    private fun isValidEchPublicName(bytes: ByteArray): Boolean {
        val str = String(bytes, Charsets.ISO_8859_1)
        val labels = str.split('.')
        if (labels.isEmpty()) return false
        for (lbl in labels) {
            if (lbl.isEmpty() || lbl.length > 63 || lbl.startsWith('-') || lbl.endsWith('-')) return false
            if (!lbl.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }) return false
        }
        val last = labels.last()
        if (last.all { it in '0'..'9' }) return false
        if (last.length >= 2 && (last.startsWith("0x") || last.startsWith("0X")) &&
            last.substring(2).all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        ) {
            return false
        }
        return true
    }

    /**
     * Verifies a peer DER certificate chain returned by BoringSSL against [trustManager] (defaults
     * to Android/JVM's system `X509TrustManager`) AND enforces strict RFC 6125 DNS-SAN / IP-SAN
     * matching against [expectedHost].
     */
    fun verifyDerCertificateChainOrThrow(
        derCertsBase64: List<String>,
        expectedHost: String,
        trustManager: X509TrustManager = defaultX509TrustManager
    ) {
        val cleanHost = authorityHost(expectedHost)
        if (cleanHost.isBlank()) {
            throw SSLHandshakeException("TLS peer identity is blank")
        }
        if (derCertsBase64.isEmpty()) {
            throw SSLHandshakeException("TLS peer presented no X.509 certificates for: $cleanHost")
        }
        val cf = CertificateFactory.getInstance("X.509")
        val certs = derCertsBase64.mapIndexed { idx, b64 ->
            val der = try {
                Base64.getDecoder().decode(b64.trim())
            } catch (e: IllegalArgumentException) {
                throw SSLHandshakeException("Malformed DER certificate #$idx: ${e.message}")
            }
            (cf.generateCertificate(ByteArrayInputStream(der)) as? X509Certificate)
                ?: throw SSLHandshakeException("Non-X.509 peer certificate #$idx")
        }.toTypedArray()

        val authType = when (certs[0].publicKey.algorithm.uppercase()) {
            "EC", "ECDSA" -> "ECDHE_ECDSA"
            "RSA" -> "ECDHE_RSA"
            else -> certs[0].publicKey.algorithm.ifBlank { "GENERIC" }
        }
        try {
            trustManager.checkServerTrusted(certs, authType)
        } catch (t: Throwable) {
            throw SSLHandshakeException("Untrusted TLS certificate chain for '$cleanHost': ${t.message}").apply {
                initCause(t)
            }
        }

        if (!matchesCertificateHostIdentity(certs[0], cleanHost)) {
            throw SSLHandshakeException("TLS certificate SAN does not match '$cleanHost'")
        }
    }

    internal fun matchesCertificateHostIdentity(leaf: X509Certificate, expectedHost: String): Boolean {
        val cleanHost = authorityHost(expectedHost)
        if (cleanHost.isBlank()) return false
        val sans = runCatching { leaf.subjectAlternativeNames }.getOrNull().orEmpty()

        if (VlessWire.isIpLiteral(cleanHost)) {
            val targetBytes = parseIpLiteralBytesNoDns(cleanHost) ?: return false
            for (entry in sans) {
                if (entry.size < 2) continue
                val type = entry[0] as? Int ?: continue
                if (type == 7) { // iPAddress
                    val sanIpStr = entry[1] as? String ?: continue
                    val sanBytes = parseIpLiteralBytesNoDns(sanIpStr) ?: continue
                    if (targetBytes.contentEquals(sanBytes)) return true
                }
            }
            return false
        }

        val asciiTarget = runCatching { IDN.toASCII(cleanHost).lowercase().trimEnd('.') }.getOrNull()
            ?.takeIf { it.isNotEmpty() } ?: return false

        var sawDnsSan = false
        for (entry in sans) {
            if (entry.size < 2) continue
            val type = entry[0] as? Int ?: continue
            if (type == 2) { // dNSName
                sawDnsSan = true
                val pattern = (entry[1] as? String)?.lowercase()?.trim()?.trimEnd('.').orEmpty()
                if (matchesRfc6125DnsPattern(asciiTarget, pattern)) return true
            }
        }
        if (sawDnsSan) return false

        // Legacy fallback ONLY when certificate contains zero dNSName SANs
        val dn = leaf.subjectX500Principal?.name.orEmpty()
        val cn = extractCnFromDistinguishedName(dn)?.lowercase()?.trimEnd('.') ?: return false
        return matchesRfc6125DnsPattern(asciiTarget, cn)
    }

    private fun matchesRfc6125DnsPattern(hostLower: String, patternLower: String): Boolean {
        if (patternLower.isEmpty() || hostLower.isEmpty()) return false
        if (!patternLower.startsWith("*.")) {
            return hostLower == patternLower
        }
        val suffix = patternLower.removePrefix("*.") // e.g. "example.com"
        if ('.' !in suffix || '*' in suffix) return false // forbid "*.com" or "*.*.example.com"
        if (!hostLower.endsWith(".$suffix")) return false
        val leftLabel = hostLower.substring(0, hostLower.length - suffix.length - 1)
        return leftLabel.isNotEmpty() && '.' !in leftLabel // single-label match only
    }

    private fun extractCnFromDistinguishedName(dn: String): String? {
        for (part in dn.split(',')) {
            val trimmed = part.trim()
            if (trimmed.startsWith("CN=", ignoreCase = true)) {
                return trimmed.substring(3).trim().removeSurrounding("\"")
            }
        }
        return null
    }

    private fun parseIpLiteralBytesNoDns(ip: String): ByteArray? {
        val clean = authorityHost(ip)
        if (':' in clean) {
            return ShroudlyDnsWire.parseIpv6LiteralBytes(clean)
        }
        val parts = clean.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val v = parts[i].toIntOrNull() ?: return null
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    /**
     * Detects whether a VLESS candidate targets a Cloudflare edge (by domain suffix or official
     * Cloudflare Anycast IPv4/IPv6 CIDR) where `cloudflare-ech.com` seed + `retry_configs` recovery
     * is valid even when ISP DNS / DoH `TYPE=65` is completely blocked.
     */
    fun isCloudflareFrontedCandidate(sniHost: String, dialHost: String): Boolean {
        val sni = authorityHost(sniHost).lowercase()
        if (sni.endsWith(".workers.dev") ||
            sni.endsWith(".pages.dev") ||
            sni.endsWith(".trycloudflare.com") ||
            sni.endsWith(".cloudflare.com")
        ) {
            return true
        }
        val dialClean = authorityHost(dialHost)
        if (!VlessWire.isIpLiteral(dialClean)) return false
        val ipBytes = parseIpLiteralBytesNoDns(dialClean) ?: return false
        return if (ipBytes.size == 4) {
            val v = ((ipBytes[0].toInt() and 0xFF) shl 24) or
                ((ipBytes[1].toInt() and 0xFF) shl 16) or
                ((ipBytes[2].toInt() and 0xFF) shl 8) or
                (ipBytes[3].toInt() and 0xFF)
            inIpv4Cidr(v, 0x6810_0000L.toInt(), 12) || // 104.16.0.0/12 (104.16..104.31)
                inIpv4Cidr(v, 0xAC40_0000L.toInt(), 13) || // 172.64.0.0/13
                inIpv4Cidr(v, 0xA29E_0000L.toInt(), 15) || // 162.158.0.0/15
                inIpv4Cidr(v, 0xC629_8000L.toInt(), 17) || // 198.41.128.0/17
                inIpv4Cidr(v, 0xBC72_6000L.toInt(), 20) || // 188.114.96.0/20
                inIpv4Cidr(v, 0x6CA2_C000L.toInt(), 18) || // 108.162.192.0/18
                inIpv4Cidr(v, 0x8D65_4000L.toInt(), 18) || // 141.101.64.0/18
                inIpv4Cidr(v, 0x6715_F400L.toInt(), 22) || // 103.21.244.0/22
                inIpv4Cidr(v, 0x6716_C800L.toInt(), 22) || // 103.22.200.0/22
                inIpv4Cidr(v, 0x671F_0400L.toInt(), 22) || // 103.31.4.0/22
                inIpv4Cidr(v, 0xBE5D_F000L.toInt(), 20) || // 190.93.240.0/20
                inIpv4Cidr(v, 0xC5EA_F000L.toInt(), 22) // 197.234.240.0/22
        } else {
            val w0 = ((ipBytes[0].toInt() and 0xFF) shl 8) or (ipBytes[1].toInt() and 0xFF)
            val w1 = ((ipBytes[2].toInt() and 0xFF) shl 8) or (ipBytes[3].toInt() and 0xFF)
            (w0 == 0x2606 && w1 == 0x4700) || // 2606:4700::/32
                (w0 == 0x2400 && w1 == 0xCB00) || // 2400:cb00::/32
                (w0 == 0x2803 && w1 == 0xF800) || // 2803:f800::/32
                (w0 == 0x2C0F && w1 == 0xF248) || // 2c0f:f248::/32
                (w0 == 0x2A06 && (w1 and 0xFFF8) == 0x98C0) // 2a06:98c0::/29
        }
    }

    private fun inIpv4Cidr(addr: Int, network: Int, prefixLen: Int): Boolean {
        val mask = if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
        return (addr and mask) == (network and mask)
    }

    /**
     * LN-21 Universal ECH Resolver:
     * 1. Honors `VlessEchMode.DISABLED` and explicit `&ech=<base64>` overrides;
     * 2. Returns cached `ECHConfigList` (including live `retry_configs`) or cached `NODATA` in 0ms;
     * 3. Queries Clean DoH `HTTPS RR (TYPE=65)` for ANY domain/CDN (`Cloudflare`, `Fastly`, `Caddy`, etc.)
     *    while strictly rejecting poisoned Iranian DNS replies (`10.10.34.*` / `2001:4188:2:600::/64`);
     * 4. Falls back to `CLOUDFLARE_ECH_SEED_B64` when DoH is blocked on Cloudflare edges or when
     *    `echMode == VlessEchMode.ENABLED`.
     */
    fun resolveEchConfigForHandshake(
        config: VlessWsConfig,
        cleanSni: String,
        dialHost: String,
        shroudlyFrontPort: Int,
        upstreamSocksAuth: Socks5Auth?,
        protectSocket: ((Socket) -> Unit)?
    ): String? {
        if (config.echMode == VlessEchMode.DISABLED) return null
        if (cleanSni.isBlank() || VlessWire.isIpLiteral(cleanSni)) return null

        if (config.echConfigListBase64.isNotBlank()) {
            val raw = config.echConfigListBase64.trim()
            val decoded = runCatching { Base64.getDecoder().decode(raw) }.getOrNull()
            if (decoded != null && isValidEchConfigListBytes(decoded)) {
                return raw
            }
        }

        val cacheKey = cleanSni.lowercase()
        if (config.echMode == VlessEchMode.AUTO &&
            (cacheKey.endsWith(".workers.dev") || cacheKey.endsWith(".pages.dev"))
        ) {
            return null
        }

        val nowMs = System.currentTimeMillis()
        echDecisionCache[cacheKey]?.let { hit ->
            if (nowMs < hit.expiresAtMs) {
                val cachedB64 = hit.echConfigBase64
                if (cachedB64 != null) {
                    if (config.echMode == VlessEchMode.AUTO && shroudlyFrontPort <= 0) {
                        val publicName = runCatching {
                            extractFirstEchPublicName(Base64.getDecoder().decode(cachedB64))
                        }.getOrNull()
                        if (publicName.equals("cloudflare-ech.com", ignoreCase = true)) {
                            return null
                        }
                    }
                    return cachedB64
                }
                if (config.echMode == VlessEchMode.AUTO) return null
                return CLOUDFLARE_ECH_SEED_B64
            } else {
                echDecisionCache.remove(cacheKey)
            }
        }

        if (config.echMode == VlessEchMode.AUTO) {
            // Never stall an already-connected TCP socket waiting on potentially blocked DoH!
            // Kick off a singleflight background HTTPS RR lookup for subsequent streams and let
            // the current handshake proceed in 0ms on native zero-copy Conscrypt.
            if (echInflightProbes.putIfAbsent(cacheKey, true) == null) {
                Thread({
                    try {
                        queryAndCacheEchFromDoh(
                            cleanSni = cleanSni,
                            cacheKey = cacheKey,
                            shroudlyFrontPort = shroudlyFrontPort,
                            upstreamSocksAuth = upstreamSocksAuth,
                            protectSocket = protectSocket
                        )
                    } finally {
                        echInflightProbes.remove(cacheKey)
                    }
                }, "vless-ech-doh").apply {
                    isDaemon = true
                    start()
                }
            }
            return null
        }

        val resolvedB64 = queryAndCacheEchFromDoh(
            cleanSni = cleanSni,
            cacheKey = cacheKey,
            shroudlyFrontPort = shroudlyFrontPort,
            upstreamSocksAuth = upstreamSocksAuth,
            protectSocket = protectSocket
        )
        if (resolvedB64 != null) return resolvedB64

        // Explicit `&ech=1` mode: fall back to Cloudflare seed + BoringSSL retry_configs recovery.
        if (config.echMode == VlessEchMode.ENABLED || isCloudflareFrontedCandidate(cleanSni, dialHost)) {
            return CLOUDFLARE_ECH_SEED_B64
        }
        return null
    }

    private fun queryAndCacheEchFromDoh(
        cleanSni: String,
        cacheKey: String,
        shroudlyFrontPort: Int,
        upstreamSocksAuth: Socks5Auth?,
        protectSocket: ((Socket) -> Unit)?
    ): String? {
        val nowMs = System.currentTimeMillis()
        val query = buildHttpsRrDnsQuery(cleanSni)
        if (query != null) {
            for (doh in DOH_ENDPOINTS) {
                val wire = queryDohHttpsRr(
                    endpoint = doh,
                    query = query,
                    shroudlyFrontPort = shroudlyFrontPort,
                    upstreamSocksAuth = upstreamSocksAuth,
                    protectSocket = protectSocket
                ) ?: continue
                if (ShroudlyDnsWire.hasPoisonedHttpsRecord(wire)) {
                    continue
                }
                val rcode = wire[3].toInt() and 0x0F
                for (echBytes in ShroudlyDnsWire.extractHttpsEchConfigLists(wire)) {
                    if (isValidEchConfigListBytes(echBytes)) {
                        val b64 = Base64.getEncoder().encodeToString(echBytes)
                        echDecisionCache[cacheKey] = CachedEchDecision(b64, System.currentTimeMillis() + POSITIVE_ECH_TTL_MS)
                        return b64
                    }
                }
                if (rcode == 0 || rcode == 3) {
                    break
                }
            }
        }
        // Cache both genuine NODATA and blocked/unreachable DoH for 5 minutes so subsequent
        // streams never repeat multi-second DoH timeouts on every connection.
        echDecisionCache[cacheKey] = CachedEchDecision(null, nowMs + NEGATIVE_ECH_TTL_MS)
        return null
    }

    /**
     * LN-21: Performs a BoringSSL 5.3.0 `TLS 1.3 ECH` handshake over [socketForTls] via `libarena_jni.so`
     * using an ephemeral `127.0.0.1` loopback wire bridge (0% Android `fdsan` risk, 100% compatible
     * with `protectSocket`, `SOCKS5` chaining, and `ClientHelloSplitSocket` / `ClientHelloOobSocket`).
     */
    fun connectBoringEchOverSocket(
        socketForTls: Socket,
        cleanSni: String,
        verificationHost: String,
        echConfigBase64: String,
        verifyPeer: Boolean,
        timeoutMs: Int
    ): Socket {
        val wireServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        wireServer.soTimeout = 3_500
        val bridgeAlive = AtomicBoolean(true)
        val acceptedWireSocket = AtomicReference<Socket?>(null)
        val wireFailure = AtomicReference<Throwable?>(null)

        val acceptPumpThread = Thread({
            try {
                val localWire = wireServer.accept()
                acceptedWireSocket.set(localWire)
                localWire.tcpNoDelay = true
                runCatching { localWire.soTimeout = 0 }
                runCatching { socketForTls.soTimeout = 0 }
                runCatching { wireServer.close() }

                val downThread = Thread({
                    val buf = ByteArray(32_768)
                    try {
                        val remoteIn = socketForTls.getInputStream()
                        val localOut = localWire.getOutputStream()
                        while (bridgeAlive.get()) {
                            val n = try {
                                remoteIn.read(buf)
                            } catch (_: SocketTimeoutException) {
                                continue
                            }
                            if (n < 0) break
                            if (n > 0) {
                                localOut.write(buf, 0, n)
                                localOut.flush()
                            }
                        }
                    } catch (error: Throwable) {
                        if (bridgeAlive.get()) wireFailure.compareAndSet(null, error)
                    } finally {
                        runCatching { localWire.shutdownOutput() }
                    }
                }, "vless-ech-wire-down").apply {
                    isDaemon = true
                    start()
                }

                val upBuf = ByteArray(32_768)
                try {
                    val localIn = localWire.getInputStream()
                    val remoteOut = socketForTls.getOutputStream()
                    while (bridgeAlive.get()) {
                        val n = try {
                            localIn.read(upBuf)
                        } catch (_: SocketTimeoutException) {
                            continue
                        }
                        if (n < 0) break
                        if (n > 0) {
                            remoteOut.write(upBuf, 0, n)
                            remoteOut.flush()
                        }
                    }
                } catch (error: Throwable) {
                    if (bridgeAlive.get()) wireFailure.compareAndSet(null, error)
                } finally {
                    runCatching { socketForTls.shutdownOutput() }
                    runCatching { downThread.join(300L) }
                }
            } catch (error: Throwable) {
                if (bridgeAlive.get()) wireFailure.compareAndSet(null, error)
            } finally {
                runCatching { wireServer.close() }
            }
        }, "vless-ech-wire-up").apply {
            isDaemon = true
            start()
        }

        val closeWireBridge = {
            if (bridgeAlive.compareAndSet(true, false)) {
                runCatching { wireServer.close() }
                runCatching { acceptedWireSocket.get()?.close() }
            }
        }

        val rawJson = ArenaNative.connectVlessEchBridgeSafe(
            wirePort = wireServer.localPort,
            sniHost = cleanSni,
            echConfigBase64 = echConfigBase64,
            timeoutMs = timeoutMs
        )
        if (rawJson.isNullOrBlank()) {
            closeWireBridge()
            throw SSLHandshakeException("Native BoringSSL ECH bridge unavailable")
        }

        val root = try {
            echBridgeJson.parseToJsonElement(rawJson).jsonObject
        } catch (t: Throwable) {
            closeWireBridge()
            throw SSLHandshakeException("Invalid ECH bridge response: ${t.message}")
        }

        val ok = root["ok"]?.jsonPrimitive?.booleanOrNull ?: false
        if (ok) {
            val plainPort = root["plain_port"]?.jsonPrimitive?.intOrNull ?: 0
            val peerCerts = root["peer_certs_b64"]?.jsonArray
                ?.mapNotNull { it.jsonPrimitive.takeIf { p -> p.isString }?.content }
                .orEmpty()

            if (plainPort !in 1..65535) {
                closeWireBridge()
                throw SSLHandshakeException("Invalid BoringSSL ECH plain loopback port: $plainPort")
            }

            if (verifyPeer) {
                try {
                    verifyDerCertificateChainOrThrow(peerCerts, verificationHost)
                } catch (certErr: Throwable) {
                    closeWireBridge()
                    throw certErr
                }
            }

            return try {
                EchBridgedSocket(
                    host = "127.0.0.1",
                    port = plainPort,
                    connectTimeoutMs = minOf(timeoutMs.coerceAtLeast(800), 3_000),
                    initialSoTimeoutMs = timeoutMs,
                    onCloseHook = {
                        closeWireBridge()
                        runCatching { acceptPumpThread.join(150L) }
                    }
                )
            } catch (t: Throwable) {
                closeWireBridge()
                throw SSLHandshakeException("Failed connecting ECH plaintext bridge: ${t.message}").apply {
                    initCause(t)
                }
            }
        }

        closeWireBridge()
        val echRejected = root["ech_rejected"]?.jsonPrimitive?.booleanOrNull ?: false
        val errMsg = root["error"]?.jsonPrimitive?.takeIf { it.isString }?.content
            .orEmpty()
            .ifBlank { "BoringSSL ECH handshake failed" }

        if (echRejected) {
            val retryB64 = root["retry_configs_b64"]?.jsonPrimitive?.takeIf { it.isString }?.content.orEmpty()
            val publicName = root["public_name"]?.jsonPrimitive?.takeIf { it.isString }?.content.orEmpty()
            val outerCerts = root["outer_certs_b64"]?.jsonArray
                ?.mapNotNull { it.jsonPrimitive.takeIf { p -> p.isString }?.content }
                .orEmpty()

            if (retryB64.isNotBlank()) {
                // RFC 9849 §6.1.6: MUST verify outer `public_name` certificate before accepting retry_configs!
                if (verifyPeer) {
                    if (publicName.isBlank()) {
                        throw SSLHandshakeException("ECH retry_configs rejected: missing outer public_name")
                    }
                    verifyDerCertificateChainOrThrow(outerCerts, publicName)
                }
                cacheEchConfigBase64(cleanSni, retryB64)
                LogBuffer.append(
                    "INFO",
                    "[VLESS-ECH] Verified outer '$publicName' cert & recovered fresh ECH retry_configs for '$cleanSni'"
                )
                throw EchRetryRequiredException(retryB64, "ECH key rotated; retrying with verified retry_configs")
            }
        }

        val wireError = wireFailure.get()
        if (wireError != null) {
            throw SSLHandshakeException("$errMsg (wire bridge: ${wireError.message ?: wireError.javaClass.simpleName})").apply { initCause(wireError) }
        }
        throw SSLHandshakeException(errMsg)
    }

    private fun buildHttpsRrDnsQuery(domain: String): ByteArray? {
        val ascii = runCatching { IDN.toASCII(domain.trim().trimEnd('.')).lowercase() }.getOrNull() ?: return null
        val labels = ascii.split('.').filter { it.isNotEmpty() }
        if (labels.isEmpty() || labels.any { it.length > 63 }) return null
        val out = ByteArrayOutputStream(64)
        out.write(0x45)
        out.write(0x43) // ID = 0x4543 ("EC")
        out.write(0x01)
        out.write(0x00) // RD = 1
        out.write(0x00)
        out.write(0x01) // QDCOUNT = 1
        repeat(6) { out.write(0x00) }
        for (lbl in labels) {
            val bytes = lbl.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write(0x00)
        out.write(ShroudlyDnsWire.TYPE_HTTPS) // QTYPE = 65 (HTTPS)
        out.write(0x00)
        out.write(0x01) // QCLASS = IN
        return out.toByteArray()
    }

    private fun queryDohHttpsRr(
        endpoint: DohEndpoint,
        query: ByteArray,
        shroudlyFrontPort: Int,
        upstreamSocksAuth: Socks5Auth?,
        protectSocket: ((Socket) -> Unit)?
    ): ByteArray? = runCatching {
        Socket(Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            if (shroudlyFrontPort > 0) {
                raw.connect(InetSocketAddress("127.0.0.1", shroudlyFrontPort), 2_200)
                raw.soTimeout = 2_500
                Socks5Client.connect(raw, endpoint.connectHost, 443, upstreamSocksAuth)
            } else {
                protectSocket?.invoke(raw)
                raw.connect(InetSocketAddress(endpoint.connectHost, 443), 1_400)
                raw.soTimeout = 1_600
            }
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(raw, endpoint.sniHost, 443, true) as SSLSocket
            val params: SSLParameters = ssl.sslParameters
            params.serverNames = listOf(SNIHostName(endpoint.sniHost))
            params.endpointIdentificationAlgorithm = "HTTPS"
            ssl.sslParameters = params
            ssl.startHandshake()

            val out = ssl.outputStream
            val head = (
                "POST ${endpoint.path} HTTP/1.1\r\n" +
                    "Host: ${endpoint.sniHost}\r\n" +
                    "Content-Type: application/dns-message\r\n" +
                    "Accept: application/dns-message\r\n" +
                    "Content-Length: ${query.size}\r\n" +
                    "Connection: close\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            out.write(head)
            out.write(query)
            out.flush()

            val inp = BufferedInputStream(ssl.inputStream, 4_096)
            val status = readHttpLine(inp, 1_024)?.trim() ?: return@runCatching null
            if (!status.contains(" 200")) return@runCatching null
            var contentLen = -1
            var chunked = false
            while (true) {
                val hdr = readHttpLine(inp, 2_048)?.trimEnd('\r', '\n') ?: break
                if (hdr.isEmpty()) break
                if (hdr.startsWith("Content-Length:", ignoreCase = true)) {
                    contentLen = hdr.substringAfter(':').trim().toIntOrNull() ?: -1
                } else if (hdr.startsWith("Transfer-Encoding:", ignoreCase = true) &&
                    hdr.contains("chunked", ignoreCase = true)
                ) {
                    chunked = true
                }
            }
            when {
                contentLen in 12..16_384 -> {
                    val body = ByteArray(contentLen)
                    readExact(inp, body, 0, contentLen)
                    body
                }
                chunked -> {
                    val baos = ByteArrayOutputStream()
                    while (baos.size() < 16_384) {
                        val szLine = readHttpLine(inp, 128)?.trim()?.substringBefore(';') ?: return@runCatching null
                        val n = szLine.toIntOrNull(16) ?: return@runCatching null
                        if (n == 0) break
                        if (n < 0 || baos.size() + n > 16_384) return@runCatching null
                        val chunk = ByteArray(n)
                        readExact(inp, chunk, 0, n)
                        baos.write(chunk)
                        readHttpLine(inp, 8)
                    }
                    baos.toByteArray().takeIf { it.size >= 12 }
                }
                else -> null
            }
        }
    }.getOrNull()

    private fun readHttpLine(inp: InputStream, maxBytes: Int): String? {
        val sb = StringBuilder()
        while (sb.length < maxBytes) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            sb.append(b.toChar())
            if (b == '\n'.code) return sb.toString()
        }
        return sb.toString()
    }

    private fun readExact(inp: InputStream, dst: ByteArray, off: Int, len: Int) {
        var got = 0
        while (got < len) {
            val n = inp.read(dst, off + got, len - got)
            if (n < 0) throw EOFException("Unexpected EOF")
            got += n
        }
    }
}

private class EchBridgedSocket(
    host: String,
    port: Int,
    connectTimeoutMs: Int,
    initialSoTimeoutMs: Int,
    private val onCloseHook: () -> Unit
) : Socket(Proxy.NO_PROXY) {
    private val closedOnce = AtomicBoolean(false)

    init {
        tcpNoDelay = true
        connect(InetSocketAddress(host, port), connectTimeoutMs)
        soTimeout = initialSoTimeoutMs
    }

    override fun close() {
        try {
            super.close()
        } finally {
            if (closedOnce.compareAndSet(false, true)) {
                onCloseHook()
            }
        }
    }
}
