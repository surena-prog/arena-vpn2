package com.arena.vpn.vless

import com.arena.vpn.data.NetworkCacheStore
import java.security.MessageDigest
import java.util.LinkedHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Small, process-local learner for LN-31 Auto. The key is a VLESS network scope plus the logical
 * service name/port/HTTP authority, not a profile URI or credential. Native C supplies the actual
 * strategy ladder; this table only tracks which entry to try and which one has proven itself.
 */
internal class VlessDesyncAutoMemoryStore(
    private val ttlMs: Long = DEFAULT_TTL_MS,
    private val maxEntries: Int = MAX_ENTRIES,
    private val learnedFailureThreshold: Int = LEARNED_FAILURE_THRESHOLD
) {
    private data class State(
        var learnedPreset: Int? = null,
        var learnedAtEpochMs: Long = 0L,
        var learnedFailureCount: Int = 0,
        var nextIndex: Int = 0,
        val inFlightPresets: MutableSet<Int> = linkedSetOf()
    )

    private val states = LinkedHashMap<String, State>(16, 0.75f, true)

    /** Reserve a distinct ladder entry for this live trial; returns null for an empty/invalid ladder. */
    @Synchronized
    fun beginTrial(
        key: String,
        strategyOrder: IntArray,
        preferLearned: Boolean = true,
        nowMs: Long = System.currentTimeMillis()
    ): Int? {
        if (key.isBlank()) return null
        val order = strategyOrder.distinct().filter { it >= 0 }
        if (order.isEmpty()) return null
        val state = states.getOrPut(key) { State() }
        expireLearned(state, nowMs)
        val learned = state.learnedPreset
        if (preferLearned && learned != null && learned in order && learned !in state.inFlightPresets) {
            state.inFlightPresets += learned
            return learned
        }

        for (step in order.indices) {
            val idx = (state.nextIndex + step) % order.size
            val candidate = order[idx]
            if (candidate != learned && candidate !in state.inFlightPresets) {
                state.inFlightPresets += candidate
                trim()
                return candidate
            }
        }
        return null
    }

    /**
     * Complete a trial. A strategy is learned only when the native first-flight hook actually sent
     * it and the TLS/HTTP stack completed a valid WebSocket 101 + Sec-WebSocket-Accept exchange.
     * Merely connecting TCP, or even completing TLS, is not enough evidence.
     */
    @Synchronized
    fun finishTrial(
        key: String,
        preset: Int,
        strategyOrder: IntArray,
        firstFlightApplied: Boolean,
        verifiedWebSocketUpgrade: Boolean,
        retryableTransportFailure: Boolean,
        nowMs: Long = System.currentTimeMillis(),
        firstFlightAttempted: Boolean = firstFlightApplied
    ) {
        if (key.isBlank() || preset < 0) return
        val order = strategyOrder.distinct().filter { it >= 0 }
        val state = states[key] ?: return
        state.inFlightPresets.remove(preset)
        val position = order.indexOf(preset)
        if (position < 0) return

        if (firstFlightApplied && verifiedWebSocketUpgrade) {
            // A complete HTTP 101 + Sec-WebSocket-Accept is concrete evidence that this preset
            // works. Replace a stale winner when a fallback proves better on the current wire.
            state.learnedPreset = preset
            state.learnedAtEpochMs = nowMs
            state.learnedFailureCount = 0
            state.nextIndex = (position + 1) % order.size
            trim()
            return
        }

        // A failure before JNI is entered says nothing about the strategy. A native call that
        // may have partially written still consumes this preset: Auto must advance to another
        // preset on a fresh socket, never replay on the failed one. HTTP/certificate errors are
        // not network desync failures.
        if (!firstFlightAttempted || !retryableTransportFailure) return
        state.nextIndex = (position + 1) % order.size
        if (state.learnedPreset == preset) {
            state.learnedFailureCount += 1
            if (state.learnedFailureCount >= learnedFailureThreshold.coerceAtLeast(1)) {
                state.learnedPreset = null
                state.learnedAtEpochMs = 0L
                state.learnedFailureCount = 0
            }
        }
        trim()
    }

    @Synchronized
    fun learnedPreset(key: String, nowMs: Long = System.currentTimeMillis()): Int? {
        val state = states[key] ?: return null
        expireLearned(state, nowMs)
        return state.learnedPreset
    }

    /**
     * Seed a winner that the disk store already proved on this scope (BUG-2026-197 cold start).
     * A RAM winner always wins: the in-memory state is fresher (it may have been demoted since
     * the disk write), so seeding never overwrites it.
     */
    @Synchronized
    fun seedLearned(key: String, preset: Int, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (key.isBlank() || preset < 0) return false
        val state = states.getOrPut(key) { State() }
        expireLearned(state, nowMs)
        if (state.learnedPreset != null) return false
        state.learnedPreset = preset
        state.learnedAtEpochMs = nowMs
        trim()
        return true
    }

    @Synchronized
    fun nextIndex(key: String): Int? = states[key]?.nextIndex

    @Synchronized
    fun clear() = states.clear()

    @Synchronized
    fun size(): Int = states.size

    private fun expireLearned(state: State, nowMs: Long) {
        val learnedAt = state.learnedAtEpochMs
        if (state.learnedPreset != null && nowMs - learnedAt !in 0L..ttlMs) {
            state.learnedPreset = null
            state.learnedAtEpochMs = 0L
            state.learnedFailureCount = 0
        }
    }

    private fun trim() {
        while (states.size > maxEntries.coerceAtLeast(1)) {
            val oldest = states.entries.iterator()
            if (!oldest.hasNext()) break
            oldest.next()
            oldest.remove()
        }
    }

    companion object {
        const val DEFAULT_TTL_MS: Long = 30L * 60_000L
        const val MAX_ENTRIES: Int = 128
        const val LEARNED_FAILURE_THRESHOLD: Int = 2
    }
}

internal object VlessDesyncAutoMemory {
    private val store = VlessDesyncAutoMemoryStore()
    private val unknownScopeSequence = AtomicLong()

    /**
     * Disk persistence for learned winners (BUG-2026-197).
     *
     * The learner used to be RAM-only, so a winner died with the process and every restart paid
     * the full ladder again — exactly the bug the per-network disk store was built to fix. That
     * store (`NetworkCacheStore.enginePresets`, scope `net:<hash>|<origin>`, 24 h TTL) was wired
     * into the abandoned `EmbeddedDesync` object instead of into this live learner; these hooks
     * are the wiring the dial path actually reaches. RAM stays the hot path: a warm lookup never
     * touches the loader, and a throwing loader/writer can never fail a dial.
     */
    fun interface DiskLoader {
        fun load(scopeKey: String, nowMs: Long): Int?
    }

    /**
     * One abstract method so this stays a valid Kotlin fun interface (SAM-constructible from the
     * service and from tests): [preset] is the winner to persist, or null to forget the scope.
     */
    fun interface DiskWriter {
        fun write(scopeKey: String, preset: Int?, nowMs: Long)
    }

    @Volatile
    private var diskLoader: DiskLoader? = null

    @Volatile
    private var diskWriter: DiskWriter? = null

    /** Installed once by the service; null (tests, degraded builds) keeps RAM-only behaviour. */
    fun installDisk(loader: DiskLoader?, writer: DiskWriter?) {
        diskLoader = loader
        diskWriter = writer
    }

    /**
     * The disk scope for [config] on [networkScope], or null when it must not touch disk.
     *
     * `NetworkCacheStore` keys presets by `net:<network-hash>|<origin>` and refuses unknown
     * networks and empty origins, so those are exactly the cases that return null: an unidentifiable
     * link must not write a winner into another network's slot.
     */
    fun diskKeyFor(networkScope: String, config: VlessWsConfig): String? {
        val hash = networkScope.trim().lowercase()
        if (hash.isEmpty() || hash == VlessNetworkScope.UNKNOWN_SCOPE) return null
        if (!runCatching { NetworkCacheStore.isKnownNetworkHash(hash) }.getOrDefault(false)) return null
        val origin = config.effectiveSni().trim().lowercase()
            .removePrefix(".").trimEnd('.')
            .ifEmpty { config.effectiveHostHeader().trim().lowercase().removePrefix(".").trimEnd('.') }
        if (origin.isEmpty()) return null
        return "net:$hash|$origin"
    }
    fun keyFor(networkScope: String, config: VlessWsConfig): String {
        val target = listOf(
            config.serverAddress.trim().lowercase(),
            config.serverPort.toString(),
            config.effectiveSni().trim().lowercase(),
            config.effectiveHostHeader().trim().lowercase(),
            config.websocketRequestPath(sendEarlyData = false),
            if (config.useTls) "tls" else "plain",
            config.echMode.name,
            if (config.usesDeception) config.deceptionCoverSni() else config.desyncFakeSni,
            config.desyncFakeTtl.toString()
        ).joinToString("|").let { target ->
            if (config.usesDeception) "$target|deception=${config.deceptionDsl}" else target
        }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("vless-ln31-target-v1|$target".toByteArray(Charsets.UTF_8))
            .take(16).joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val suppliedScope = networkScope.trim()
        // Do not let a winner learned while the OS cannot identify the physical link leak across
        // networks. The key is computed once per Auto dial, so trials in that ladder still share it.
        val scopedNetwork = if (suppliedScope.isBlank() || suppliedScope == VlessNetworkScope.UNKNOWN_SCOPE) {
            "${VlessNetworkScope.UNKNOWN_SCOPE}:trial-${unknownScopeSequence.incrementAndGet()}"
        } else suppliedScope
        return "$scopedNetwork:$digest"
    }

    fun beginTrial(
        key: String,
        order: IntArray,
        preferLearned: Boolean = true,
        nowMs: Long = System.currentTimeMillis(),
        diskKey: String? = null
    ): Int? {
        // Cold start: RAM has no winner but the disk store may. Seed first so this very trial
        // already prefers the proven preset instead of walking the ladder to rediscover it.
        if (preferLearned && diskKey != null && store.learnedPreset(key, nowMs) == null) {
            val seeded = runCatching { diskLoader?.load(diskKey, nowMs) }.getOrNull()
            if (seeded != null && seeded >= 0) {
                runCatching { store.seedLearned(key, seeded, nowMs) }
            }
        }
        return store.beginTrial(key, order, preferLearned, nowMs)
    }

    fun finishTrial(
        key: String,
        preset: Int,
        order: IntArray,
        firstFlightApplied: Boolean,
        verifiedWebSocketUpgrade: Boolean,
        retryableTransportFailure: Boolean,
        nowMs: Long = System.currentTimeMillis(),
        diskKey: String? = null,
        firstFlightAttempted: Boolean = firstFlightApplied
    ) {
        val before = store.learnedPreset(key, nowMs)
        store.finishTrial(
            key = key,
            preset = preset,
            strategyOrder = order,
            firstFlightApplied = firstFlightApplied,
            verifiedWebSocketUpgrade = verifiedWebSocketUpgrade,
            retryableTransportFailure = retryableTransportFailure,
            nowMs = nowMs,
            firstFlightAttempted = firstFlightAttempted
        )
        if (diskKey == null) return
        val writer = diskWriter ?: return
        val after = store.learnedPreset(key, nowMs)
        // Write-through only on an actual winner change: a no-op trial must not pay file I/O,
        // and a winner demoted after repeated failures must be forgotten on disk too — otherwise
        // the next cold start would read the bad winner straight back.
        when {
            after != null && after != before -> runCatching { writer.write(diskKey, after, nowMs) }
            after == null && before != null -> runCatching { writer.write(diskKey, null, nowMs) }
        }
    }

    fun learnedPreset(key: String): Int? = store.learnedPreset(key)

    internal fun clearForTests() = store.clear()
}
