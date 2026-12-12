package com.arena.vpn.data

import java.security.MessageDigest

/** Privacy-preserving, stable inputs to the canonical physical-network fingerprint. */
internal data class NetworkFingerprintInput(
    val transport: String,
    val stableNetworkId: String = "",
    val interfaceName: String = "",
    val defaultGateways: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val linkMtu: Int = 0
)

/** Pure, locale-independent network-key construction shared by the Android resolver and cache. */
internal object NetworkFingerprintPolicy {

    fun fingerprint(input: NetworkFingerprintInput): String {
        val transport = when (input.transport.trim().lowercase()) {
            "wi-fi", "wifi" -> "wifi"
            else -> input.transport.trim().lowercase()
        }
        fun canonicalAddressList(values: List<String>): String = values
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
            // Nested length prefixes make list boundaries unambiguous even if an input contains
            // punctuation that would otherwise be used as a join delimiter.
            .joinToString(separator = "") { "${it.length}:$it" }
        val fields = listOf(
            "arena-network-scope-v2",
            transport,
            input.stableNetworkId.trim(),
            input.interfaceName.trim().lowercase(),
            canonicalAddressList(input.defaultGateways),
            canonicalAddressList(input.dnsServers),
            input.linkMtu.coerceAtLeast(0).toString()
        )
        // Length-prefix each field instead of joining with a magic delimiter: SSIDs are user data
        // and may themselves contain that delimiter, so an unescaped join can alias two links.
        val signature = fields.joinToString(separator = "") { "${it.length}:$it" }
        return sha256Short(signature)
    }

    /** First eight digest bytes as lowercase ASCII hex, without locale-sensitive formatting. */
    fun sha256Short(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        val hex = "0123456789abcdef"
        val output = CharArray(16)
        for (index in 0 until 8) {
            val value = digest[index].toInt() and 0xff
            output[index * 2] = hex[value ushr 4]
            output[index * 2 + 1] = hex[value and 0x0f]
        }
        return String(output)
    }
}
