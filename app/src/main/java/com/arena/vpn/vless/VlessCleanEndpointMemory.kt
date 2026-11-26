package com.arena.vpn.vless

import android.content.Context
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.VlessCleanIpHit
import java.io.File
import java.security.MessageDigest
import java.util.LinkedHashMap

/**
 * Bounded VLESS endpoint memory. A small process-local table avoids repeated disk reads, while
 * verified results are also persisted atomically in the shared network cache. Endpoints remain
 * hints: callers must run the normal VLESS end-to-end verification before reuse.
 */
internal data class VlessEndpointCacheKey(
    /** Opaque fingerprint of the physical network, never the SSID/operator text itself. */
    val networkScope: String,
    /** Fingerprint of the logical VLESS target, excluding UUIDs and other credentials. */
    val targetScope: String,
    /** A direct ISP edge and a post-tunnel edge are kept in distinct candidate sets. */
    val viaPreTunnel: Boolean
) {
    /** Only opaque hashes and a route bit reach disk; never persist server names or credentials. */
    val persistentTargetScopeKey: String
        get() = "$targetScope:${if (viaPreTunnel) "tunnel" else "direct"}"
}

internal data class VlessCachedEndpoint(
    val endpoint: String,
    val rttMs: Long,
    val verifiedAtEpochMs: Long
)

/** Pure bounded state holder so expiry, ordering and eviction can be tested without Android. */
internal class VlessCleanEndpointMemoryStore(
    private val ttlMs: Long = DEFAULT_TTL_MS,
    private val maxNetworkScopes: Int = MAX_NETWORK_SCOPES,
    private val maxEntries: Int = MAX_TARGET_ENTRIES,
    private val maxEndpointsPerEntry: Int = MAX_ENDPOINTS_PER_ENTRY
) {
    private val entries = LinkedHashMap<VlessEndpointCacheKey, List<VlessCachedEndpoint>>(16, 0.75f, true)

    @Synchronized
    fun candidates(key: VlessEndpointCacheKey, nowMs: Long = System.currentTimeMillis()): List<VlessCachedEndpoint> {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope) || key.targetScope.isBlank() || nowMs <= 0L) {
            return emptyList()
        }
        val current = entries[key] ?: return emptyList()
        val fresh = current.filter { isFresh(it.verifiedAtEpochMs, nowMs) }
        if (fresh.isEmpty()) {
            entries.remove(key)
            return emptyList()
        }
        if (fresh.size != current.size) entries[key] = fresh
        return fresh.toList()
    }

    /** Store only endpoints which the caller has just verified via VLESS. Most recent/ranked first. */
    @Synchronized
    fun remember(
        key: VlessEndpointCacheKey,
        endpoints: List<Pair<String, Long>>,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope) || key.targetScope.isBlank() || nowMs <= 0L) return
        val seen = HashSet<String>()
        val next = endpoints.asSequence()
            .map { (raw, rtt) -> VlessCachedEndpoint(raw.trim(), rtt.coerceAtLeast(0L), nowMs) }
            .filter { it.endpoint.isNotEmpty() && seen.add(it.endpoint.lowercase()) }
            .take(maxEndpointsPerEntry.coerceAtLeast(1))
            .toList()
        if (next.isEmpty()) {
            entries.remove(key)
            return
        }
        entries[key] = next
        trim(nowMs)
    }

    /** A successful re-check moves the endpoint to the front and refreshes its lease. */
    @Synchronized
    fun markHealthy(
        key: VlessEndpointCacheKey,
        endpoint: String,
        rttMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ) {
        val clean = endpoint.trim()
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope) || key.targetScope.isBlank() ||
            clean.isEmpty() || nowMs <= 0L
        ) return
        val existing = candidates(key, nowMs)
        val value = VlessCachedEndpoint(clean, rttMs.coerceAtLeast(0L), nowMs)
        val next = buildList {
            add(value)
            existing.filterNot { it.endpoint.equals(clean, ignoreCase = true) }.forEach(::add)
        }.take(maxEndpointsPerEntry.coerceAtLeast(1))
        entries[key] = next
        trim(nowMs)
    }

    /** Drop a cached endpoint immediately after a failed end-to-end verification. */
    @Synchronized
    fun forget(
        key: VlessEndpointCacheKey,
        endpoint: String,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope) || key.targetScope.isBlank() ||
            endpoint.isBlank() || nowMs <= 0L
        ) return
        val current = candidates(key, nowMs)
        val next = current.filterNot { it.endpoint.equals(endpoint.trim(), ignoreCase = true) }
        if (next.isEmpty()) entries.remove(key) else entries[key] = next
    }

    @Synchronized
    fun clear() = entries.clear()

    @Synchronized
    fun size(): Int = entries.size

    private fun isFresh(verifiedAtMs: Long, nowMs: Long): Boolean {
        if (nowMs <= 0L || verifiedAtMs <= 0L) return false
        val age = nowMs - verifiedAtMs
        return age in 0L..ttlMs
    }

    private fun trim(nowMs: Long) {
        val staleKeys = entries.mapNotNull { (key, values) ->
            if (values.none { isFresh(it.verifiedAtEpochMs, nowMs) }) key else null
        }
        staleKeys.forEach(entries::remove)

        while (entries.size > maxEntries.coerceAtLeast(1)) {
            val oldest = entries.entries.iterator()
            if (!oldest.hasNext()) break
            oldest.next()
            oldest.remove()
        }
        while (entries.keys.map { it.networkScope }.distinct().size > maxNetworkScopes.coerceAtLeast(1)) {
            val oldestNetwork = entries.keys.firstOrNull()?.networkScope ?: break
            entries.keys.filter { it.networkScope == oldestNetwork }.forEach(entries::remove)
        }
    }

    companion object {
        const val DEFAULT_TTL_MS: Long = 30L * 60_000L
        const val MAX_NETWORK_SCOPES: Int = 16
        const val MAX_TARGET_ENTRIES: Int = 96
        const val MAX_ENDPOINTS_PER_ENTRY: Int = 5
    }
}

/** VLESS-specific façade over process memory and the durable per-network endpoint cache. */
internal object VlessCleanEndpointMemory {
    const val DEFAULT_TTL_MS: Long = VlessCleanEndpointMemoryStore.DEFAULT_TTL_MS

    private val store = VlessCleanEndpointMemoryStore()

    fun keyFor(networkScope: String, config: VlessWsConfig, viaPreTunnel: Boolean): VlessEndpointCacheKey {
        val logicalTargetFields = listOf(
            config.serverAddress.trim().lowercase(),
            config.serverPort.toString(),
            if (config.useTls) "tls" else "plain",
            config.effectiveSni().trim().lowercase(),
            config.effectiveHostHeader().trim().lowercase(),
            config.websocketRequestPath(sendEarlyData = false)
        )
        // URI authority/path fields can contain punctuation. Length-prefix each component so
        // distinct logical targets cannot alias through the delimiter used for their digest input.
        val logicalTarget = logicalTargetFields.joinToString(separator = "") { "${it.length}:$it" }
        return VlessEndpointCacheKey(
            networkScope = networkScope.trim().takeIf(NetworkCacheStore::isKnownNetworkHash)
                ?: VlessNetworkScope.UNKNOWN_SCOPE,
            targetScope = sha256Short("vless-clean-target-v1|$logicalTarget"),
            viaPreTunnel = viaPreTunnel
        )
    }

    fun candidates(
        key: VlessEndpointCacheKey,
        filesDir: File? = null,
        nowMs: Long = System.currentTimeMillis()
    ): List<VlessCachedEndpoint> {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope)) return emptyList()
        val inMemory = store.candidates(key, nowMs)
        val persisted = filesDir?.let {
            NetworkCacheStore.cachedVlessEndpoints(
                filesDir = it,
                networkHash = key.networkScope,
                targetScopeKey = key.persistentTargetScopeKey,
                nowMs = nowMs
            ).map { entry -> VlessCachedEndpoint(entry.endpoint, entry.rttMs, entry.lastSuccessEpochMs) }
        }.orEmpty()
        return (inMemory + persisted)
            .distinctBy { it.endpoint.lowercase() }
            .sortedWith(
                compareBy<VlessCachedEndpoint> { it.rttMs.takeIf { rtt -> rtt > 0L } ?: Long.MAX_VALUE }
                    .thenByDescending { it.verifiedAtEpochMs }
            )
            .take(VlessCleanEndpointMemoryStore.MAX_ENDPOINTS_PER_ENTRY)
    }

    fun rememberVerifiedHits(
        key: VlessEndpointCacheKey,
        hits: List<VlessCleanIpHit>,
        filesDir: File? = null,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope)) return
        val verifiedIpHits = hits.filter { VlessWire.isIpLiteral(it.host) }
            .map { it.endpoint.trim() to it.vlessRttMs }
            .filter { it.first.isNotBlank() }
        if (verifiedIpHits.isEmpty()) return
        store.remember(key, verifiedIpHits, nowMs)
        filesDir?.let {
            NetworkCacheStore.recordVlessSuccesses(
                filesDir = it,
                networkHash = key.networkScope,
                targetScopeKey = key.persistentTargetScopeKey,
                endpoints = verifiedIpHits,
                nowMs = nowMs
            )
        }
    }

    fun rememberVerifiedEndpoint(
        key: VlessEndpointCacheKey,
        endpoint: String,
        rttMs: Long,
        filesDir: File? = null,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope)) return
        val host = VlessWsConfig.parseCleanEndpointOverride(endpoint, 443)?.first ?: return
        if (!VlessWire.isIpLiteral(host)) return
        store.markHealthy(key, endpoint, rttMs, nowMs)
        filesDir?.let {
            NetworkCacheStore.recordVlessSuccesses(
                filesDir = it,
                networkHash = key.networkScope,
                targetScopeKey = key.persistentTargetScopeKey,
                endpoints = listOf(endpoint.trim() to rttMs),
                nowMs = nowMs
            )
        }
    }

    fun forget(
        key: VlessEndpointCacheKey,
        endpoint: String,
        filesDir: File? = null,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (!NetworkCacheStore.isKnownNetworkHash(key.networkScope)) return
        store.forget(key, endpoint, nowMs)
        filesDir?.let {
            NetworkCacheStore.forgetVlessEndpoint(
                filesDir = it,
                networkHash = key.networkScope,
                targetScopeKey = key.persistentTargetScopeKey,
                endpoint = endpoint,
                nowMs = nowMs
            )
        }
    }

    internal fun clearForTests() = store.clear()

    private fun sha256Short(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            .take(16).joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

/** Stable identity plus a separate handover token for rejecting mid-scan network changes. */
internal data class VlessNetworkScopeSnapshot(
    val scope: String,
    val routeToken: String
)

/**
 * VLESS and Aether must agree on the underlying physical link. Cache identity is therefore
 * delegated to `NetworkCacheStore`; the ephemeral Android network handle is used only for the
 * route token that protects a scan from spanning a handover.
 */
internal object VlessNetworkScope {
    const val UNKNOWN_SCOPE: String = NetworkCacheStore.UNKNOWN_NETWORK_HASH

    fun snapshot(context: Context): VlessNetworkScopeSnapshot {
        val identity = NetworkCacheStore.identifyPhysicalNetwork(context)
        val scope = identity.networkHash.takeIf(NetworkCacheStore::isKnownNetworkHash) ?: UNKNOWN_SCOPE
        return VlessNetworkScopeSnapshot(
            scope = scope,
            routeToken = "${identity.networkHash}:${identity.physicalNetworkHandle}"
        )
    }

    fun current(context: Context): String = snapshot(context).scope

    fun currentRouteToken(context: Context): String = snapshot(context).routeToken
}
