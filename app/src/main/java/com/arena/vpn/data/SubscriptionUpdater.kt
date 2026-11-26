package com.arena.vpn.data

import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.PersistedStore
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import kotlinx.serialization.json.contentOrNull

/**
 * P4-01 + LN-13 — fetches subscription bodies through tunnel-aware proxies
 * and verifies optional Ed25519 signatures before importing.
 *
 * Personal profiles (created locally, id not in subscription payload) are
 * never deleted or overwritten — only subscription-owned ids are replaced.
 */
object SubscriptionUpdater {

    /** Builds the ordered proxy list: current tunnel SOCKS5 first, then direct. */
    fun buildProxies(tunnelSocksPort: Int = 1819): List<Proxy> {
        // Mirror AppUpdateParser.buildUpdaterProxies ordering without coupling to telemetry model
        val socksProxy = runCatching {
            Proxy(Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", tunnelSocksPort))
        }.getOrNull()
        return listOfNotNull(socksProxy, Proxy.NO_PROXY)
    }

    fun fetchBody(urlStr: String, proxies: List<Proxy> = buildProxies()): FetchOutcome {
        var lastErr: Throwable? = null
        for (proxy in proxies) {
            try {
                val conn = (URL(urlStr).openConnection(proxy) as HttpURLConnection).apply {
                    instanceFollowRedirects = true
                    requestMethod = "GET"
                    connectTimeout = 10_000
                    readTimeout = 10_000
                    setRequestProperty("Accept", "application/json, text/plain, */*")
                    setRequestProperty("User-Agent", "ArenaVPN/2.4.0")
                }
                try {
                    val code = conn.responseCode
                    val headers = conn.headerFields
                        .filterKeys { it != null }
                        .mapKeys { it.key!!.lowercase() }
                        .mapValues { it.value.joinToString(",") }
                    val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                        ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                    val sigHeader = headers["x-signature-ed25519"].orEmpty()
                    return FetchOutcome(code, headers, body, sigHeader)
                } finally {
                    conn.disconnect()
                }
            } catch (t: Throwable) {
                lastErr = t
            }
        }
        throw lastErr ?: IllegalStateException("fetch failed: $urlStr")
    }

    data class FetchOutcome(
        val statusCode: Int,
        val headersLower: Map<String, String>,
        val body: String,
        val detachedSignature: String
    )

    /** Verifies detached Ed25519 signature over body bytes. Returns false if key empty or sig missing. */
    fun verifyEd25519(body: String, signatureB64: String, publicKeyHex: String): Boolean {
        if (publicKeyHex.isBlank() || signatureB64.isBlank()) return false
        return runCatching {
            val pubBytes = hexToBytes(publicKeyHex)
            require(pubBytes.size == 32) { "Ed25519 pubkey must be 32 bytes" }
            val sigBytes = java.util.Base64.getDecoder().decode(
                signatureB64.trim().filterNot(Char::isWhitespace)
            )
            val kf = java.security.KeyFactory.getInstance("Ed25519")
            val pubKey = kf.generatePublic(java.security.spec.X509EncodedKeySpec(encodeEd25519X509(pubBytes)))
            val sig = java.security.Signature.getInstance("Ed25519")
            sig.initVerify(pubKey)
            sig.update(body.toByteArray(Charsets.UTF_8))
            sig.verify(sigBytes)
        }.getOrDefault(false)
    }

    fun isSignatureRequired(sub: ProfileSubscription): Boolean = sub.publicKeyHex.isNotBlank()

    /** Parses body as either `arena://` lines or JSON `{"profiles":[...]}` and returns profile URIs. */
    fun parseProfileUris(body: String): List<String> {
        val trimmed = body.trim()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            // Try JSON: {"profiles":["arena://..."]} or ["arena://..."] or object with signature
            return runCatching {
                val el = kotlinx.serialization.json.Json.parseToJsonElement(trimmed)
                val arr = when {
                    el is kotlinx.serialization.json.JsonArray -> el
                    el is kotlinx.serialization.json.JsonObject && el.containsKey("profiles") ->
                        el["profiles"] as? kotlinx.serialization.json.JsonArray ?: el["profiles"]?.let {
                            kotlinx.serialization.json.JsonArray(listOf(it))
                        } ?: kotlinx.serialization.json.JsonArray(emptyList())
                    el is kotlinx.serialization.json.JsonObject && el.containsKey("payload") -> {
                        // Signed envelope {payload: "...json...", signature: "..."}
                        val payload = el["payload"]?.let {
                            it as? kotlinx.serialization.json.JsonPrimitive
                        }?.contentOrNull ?: return@runCatching emptyList()
                        return parseProfileUris(payload)
                    }
                    else -> kotlinx.serialization.json.JsonArray(emptyList())
                }
                arr.mapNotNull { it as? kotlinx.serialization.json.JsonPrimitive }
                    .mapNotNull { it.contentOrNull?.trim()?.takeIf { s -> s.startsWith("arena://") } }
            }.getOrDefault(emptyList())
        }
        // Plain text lines
        return trimmed.lines().map { it.trim() }
            .filter { it.startsWith("arena://") }
    }

    /**
     * Merges subscription profiles into the store without touching personal ids.
     *
     * This is the only writer that turns a verified subscription body into profiles. It used to
     * have no caller at all: the UI fetched the body, verified the signature, counted the URIs and
     * threw them away ("merge handled via Store — for now just count"), so a subscription the user
     * added never produced a single profile. [replaceExisting] is what makes a *refresh* idempotent
     * — a re-sync of the same subscription swaps its own profiles instead of appending duplicates,
     * and every profile whose id is not in [replaceExisting] (personal profiles, other
     * subscriptions) is left exactly as it was.
     */
    fun mergeIntoStore(
        store: PersistedStore,
        subscription: ProfileSubscription,
        profileUris: List<String>,
        replaceExisting: List<String> = emptyList()
    ): Pair<PersistedStore, List<String>> {
        // Empty/invalid bodies are ambiguous: they can mean a broken endpoint, not "delete every
        // server". Keep the last known good import until at least one new profile parses.
        if (profileUris.isEmpty()) return store to emptyList()
        val imported = mutableListOf<ArenaProfile>()
        val importedContent = mutableSetOf<ArenaProfile>()
        for (uri in profileUris.distinct()) {
            val profile = AetherCommandBuilder.importProfileText(uri).getOrNull() ?: continue
            // importProfileText intentionally gives imports fresh local ids. Compare payloads with
            // the id stripped, otherwise every duplicate URI looks unique after parsing.
            if (importedContent.add(profile.copy(id = ""))) imported += profile
        }
        // Likewise, do not erase a working imported set just because every new URI failed to parse.
        if (imported.isEmpty()) return store to emptyList()
        val staleIds = replaceExisting.toSet()
        val kept = if (staleIds.isEmpty()) {
            // A first sync can still collide with an id the user already has (same server, same
            // uuid). The imported copy wins, which is what "this URI is in the subscription" means.
            store.profiles.filterNot { existing -> imported.any { it.id == existing.id } }
        } else {
            // A refresh replaces exactly the ids it previously imported. Nothing else is touched,
            // so a profile the user added by hand between two syncs survives the sync.
            store.profiles.filterNot { it.id in staleIds || imported.any { p -> p.id == it.id } }
        }
        val nextActiveId = if (store.activeProfileId in staleIds) {
            imported.firstOrNull()?.id ?: kept.firstOrNull()?.id.orEmpty()
        } else {
            store.activeProfileId
        }
        val next = store.copy(profiles = kept + imported, activeProfileId = nextActiveId)
        return next to imported.map { it.id }
    }

    /**
     * Removes the profiles a subscription previously imported, for when the subscription itself is
     * deleted. Returns the store unchanged when it owned nothing.
     */
    fun removeImportedProfiles(store: PersistedStore, importedIds: List<String>): PersistedStore {
        if (importedIds.isEmpty()) return store
        val stale = importedIds.toSet()
        val kept = store.profiles.filterNot { it.id in stale }
        if (kept.size == store.profiles.size) return store
        // The active profile may have been one of them: fall back to the first survivor so the
        // store never points at an id that no longer exists.
        val active = if (store.activeProfileId in stale) {
            kept.firstOrNull()?.id.orEmpty()
        } else {
            store.activeProfileId
        }
        return store.copy(profiles = kept, activeProfileId = active)
    }

    // Minimal X.509 SPKI wrapper for raw 32B Ed25519 pubkey (RFC 8410)
    private fun encodeEd25519X509(rawPub: ByteArray): ByteArray {
        // 1.3.6.1.5.5.7.6.32 = OID id-Ed25519 + BIT STRING
        val prefix = byteArrayOf(
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
        )
        return prefix + rawPub
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim().removePrefix("0x").replace(Regex("[^0-9a-fA-F]"), "")
        require(clean.length % 2 == 0) { "hex length must be even" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
