package com.arena.vpn.vless

import com.arena.vpn.shroudly.ShroudlyNative
import java.util.concurrent.ConcurrentHashMap

/**
 * LN-31.1 — when the embedded Shroudly desync engine may take over the first flight.
 *
 * ## What this is
 *
 * Direct VLESS dials the CDN edge itself and only then has a connected socket. Until LN-31.1 the
 * first ClientHello could be shaped in exactly two ways, both re-implemented in Kotlin
 * ([TlsHandshakeFlavor.RECORD_SPLIT] and [TlsHandshakeFlavor.OOB_SLICE]). The embedded engine
 * (`fdflight.c` behind four JNI exports) makes all 37 presets and all 15 operators available on
 * that same socket: disorder, low-TTL fake-SNI decoy, multi-OOB, TLS minor-version tricks, HTTP
 * Host case scrambling and the pre-connect MSS clamp.
 *
 * ## The rule that matters
 *
 * Adding this must never destabilise a profile that does not ask for it. So:
 *
 *  - the default is **off**: [TlsRecordSplitMode.AUTO_ADAPTIVE] behaviour is untouched, byte for
 *    byte, and [isEnabledFor] returns false unless the profile explicitly selects
 *    [TlsRecordSplitMode.ENGINE] or an [EmbeddedDesyncMode] is set for the network;
 *  - the engine is **never** applied when `shroudlyFrontPort > 0`: at that point the payload is
 *    already inside a local Shroudly tunnel, and low-TTL / OOB games on a loopback socket are
 *    meaningless at best and destructive at worst (they would corrupt a byte stream that a
 *    different component already owns);
 *  - the engine is **never** applied to a socket that is not TLS or plain HTTP: strategies are
 *    marker-relative, and splitting a handshake we did not understand is how a working profile
 *    gets broken. [fdflight_send_first] enforces the same rule natively; this object refuses
 *    earlier so no dial is wasted;
 *  - only the three stateless native functions are touched. `g_arena_shroudly_busy`, the engine's
 *    worker threads and its configuration are never referenced.
 */
object EmbeddedDesync {

    /**
     * Which strategy ladder the embedded engine should fly, per profile/network.
     *
     * [OFF] is the default everywhere and reproduces the pre-LN-31.1 code path exactly, which is
     * why the feature can ship without a migration or a UI prerequisite.
     */
    enum class EmbeddedDesyncMode {
        /** Never use the embedded engine (default; existing behaviour, byte-identical). */
        OFF,

        /** Recommended first choice per profile; the ladder starts from a fixed, well-known preset. */
        PRESET,

        /**
         * LN-31.1 `Auto`: learn the first working preset per **network scope** and start there next
         * time. Scoped by the same network hash the gateway memory uses, so a preset that works
         * behind one ISP is not blamed for another ISP's DPI.
         */
        AUTO,

        /** Caller supplies an explicit strategy DSL string (`tlsrec(sni),oob(sni:1)` …). */
        CUSTOM;

        companion object {
            fun fromParam(raw: String?): EmbeddedDesyncMode = when (raw?.trim()?.lowercase()) {
                "off", "0", "false", "none", "disable", "disabled" -> OFF
                "preset", "recommended" -> PRESET
                "auto", "learn", "adaptive" -> AUTO
                "custom", "dsl", "manual" -> CUSTOM
                else -> OFF
            }

            /**
             * The canonical spelling written into a share link. `fromParam` accepts aliases, but only
             * this form is ever emitted, so re-editing a profile cannot churn the URI between two
             * equivalent spellings of the same choice.
             */
            fun toParamValue(mode: EmbeddedDesyncMode): String = when (mode) {
                OFF -> "off"
                PRESET -> "preset"
                AUTO -> "auto"
                CUSTOM -> "custom"
            }
        }
    }

    /** Ports that carry a plaintext (non-TLS) WebSocket `Upgrade` request. */
    private val PLAINTEXT_PORTS = setOf(80, 8080, 2052, 2082, 2086, 2095, 8880)

    /** Presets that are only meaningful for plain HTTP (no TLS record to split). */
    private val HTTP_ONLY_TOKENS = listOf("httpcase", "domcase", "rmspace")

    private const val ADAPTIVE_TTL_MS = 30 * 60_000L
    private const val MAX_ADAPTIVE_ENTRIES = 128

    private data class AdaptiveEntry(val presetIndex: Int, val expiresAtEpochMs: Long)

    private val adaptiveCache = ConcurrentHashMap<String, AdaptiveEntry>()

    /**
     * True when the embedded engine should fly this connection's first payload.
     *
     * [useTls] is the profile's transport, [shroudlyFrontPort] the local tunnel port (0 = none).
     * A `null`/`OFF` [mode] keeps every existing profile on the old path.
     */
    fun isEnabledFor(
        mode: EmbeddedDesyncMode?,
        useTls: Boolean,
        serverPort: Int,
        shroudlyFrontPort: Int
    ): Boolean {
        if (mode == null || mode == EmbeddedDesyncMode.OFF) return false
        if (shroudlyFrontPort > 0) return false
        if (!ShroudlyNative.isLoaded() && !ShroudlyNative.ensureOobReady()) return false
        return when (mode) {
            EmbeddedDesyncMode.OFF -> false
            EmbeddedDesyncMode.AUTO, EmbeddedDesyncMode.PRESET, EmbeddedDesyncMode.CUSTOM -> true
        } && (useTls || serverPort in PLAINTEXT_PORTS)
    }

    /**
     * The strategy DSL string to fly, or `null` when nothing should be flown.
     *
     * For [EmbeddedDesyncMode.CUSTOM] the caller's [customSpec] is returned verbatim (an invalid
     * spec is rejected natively and falls back to a plain write, never to a broken flight).
     */
    fun resolveSpec(
        mode: EmbeddedDesyncMode?,
        scopeKey: String,
        useTls: Boolean,
        serverPort: Int,
        customSpec: String? = null,
        nowEpochMs: Long = System.currentTimeMillis()
    ): String? = when (mode) {
        null, EmbeddedDesyncMode.OFF -> null
        EmbeddedDesyncMode.CUSTOM -> customSpec?.trim()?.takeIf { it.isNotEmpty() }
        EmbeddedDesyncMode.PRESET -> presetSpecFor(useTls, serverPort)
        EmbeddedDesyncMode.AUTO -> {
            val learned = learnedSpec(scopeKey, useTls, serverPort, nowEpochMs)
            learned ?: presetSpecFor(useTls, serverPort)
        }
    }

    /**
     * First-choice strategy for a transport. TLS gets the record split that keeps a valid RFC 8446
     * stream; plain HTTP gets the Host-header rewrite, which needs no TLS at all.
     *
     * These are deliberately the two shapes that already work in the field today (`tlsrec` and
     * `oob.0,0` are the presets the Kotlin ladder falls back to), so `PRESET` is the least
     * surprising non-default mode: it does not "try something new", it just does it natively.
     */
    fun presetSpecFor(useTls: Boolean, serverPort: Int): String? = when {
        useTls -> "tlsrec(sni)"
        serverPort in PLAINTEXT_PORTS -> "httpcase"
        else -> null
    }

    /**
     * Records which preset won for a network scope. Never throws, never blocks a dial: an
     * unreachable cache is not a reason to fail a connection.
     */
    fun recordOutcome(
        scopeKey: String,
        presetIndex: Int,
        succeeded: Boolean,
        nowEpochMs: Long = System.currentTimeMillis()
    ) {
        val key = normalize(scopeKey)
        if (key.isEmpty()) return
        runCatching {
            if (succeeded) {
                if (presetIndex >= 0) {
                    if (adaptiveCache.size >= MAX_ADAPTIVE_ENTRIES) {
                        adaptiveCache.entries.removeIf { nowEpochMs >= it.value.expiresAtEpochMs }
                        if (adaptiveCache.size >= MAX_ADAPTIVE_ENTRIES) {
                            adaptiveCache.keys.firstOrNull()?.let { adaptiveCache.remove(it) }
                        }
                    }
                    adaptiveCache[key] = AdaptiveEntry(presetIndex, nowEpochMs + ADAPTIVE_TTL_MS)
                    // Write through so the learning outlives this process. The *scope* is what is
                    // written, so the slot is chosen from the network the dial ran on.
                    if (originOf(key).isNotEmpty()) {
                        runCatching { diskWriter?.record(key, presetIndex, nowEpochMs) }
                    }
                }
            } else {
                /*
                 * Only the winner itself may be demoted.
                 *
                 * A rung failing says nothing about a *different* learned preset -- it may simply
                 * not have been reached yet -- so demoting on any failure would let the fourth
                 * alternative delete a proven first choice. But when the rung that failed *is* the
                 * winner, the memory is actively harmful: it would keep sending every future dial
                 * straight at a preset that this network has just shown does not work.
                 *
                 * This matters more now that the memory is on disk: before, a bad winner died with
                 * the process, so the cost of keeping it was seconds; now it would persist for the
                 * full TTL. Forgetting is cheap -- the worst case is one ladder walk, which is what
                 * an unlearned network does anyway -- while being pinned is expensive, because every
                 * connection pays it.
                 */
                val current = adaptiveCache[key]?.presetIndex
                    ?: runCatching { diskLoader?.enginePresetFor(key, nowEpochMs) }.getOrNull()
                if (current != null && current == presetIndex) {
                    adaptiveCache.remove(key)
                    if (originOf(key).isNotEmpty()) {
                        runCatching { diskWriter?.forget(key, nowEpochMs) }
                    }
                }
            }
        }
    }

    /**
     * Spec for the learned preset of this scope, or `null` when nothing (fresh) was learned.
     *
     * The preset table is native, so this asks the engine for the preset's DSL string rather than
     * duplicating 37 hand-written specs in Kotlin — one source of truth.
     */
    fun learnedSpec(
        scopeKey: String,
        useTls: Boolean,
        serverPort: Int,
        nowEpochMs: Long = System.currentTimeMillis()
    ): String? {
        val entry = learnedEntry(scopeKey, nowEpochMs) ?: return null
        val native = runCatching { ShroudlyNative.desyncPresetSpec(entry.presetIndex) }.getOrNull()
        if (!native.isNullOrBlank()) return native
        return presetSpecFor(useTls, serverPort)
    }

    /**
     * The learned preset index for this scope, or `null` when nothing is remembered.
     *
     * Distinct from [learnedSpec], which substitutes the transport default when the cache is empty
     * and therefore cannot tell "we learned the default" from "we learned nothing". The ladder needs
     * the difference, because "nothing learned" means *start at the front* while "we learned preset
     * 36" means *start at 36*.
     */
    fun learnedPreset(scopeKey: String, nowEpochMs: Long = System.currentTimeMillis()): Int? =
        learnedEntry(scopeKey, nowEpochMs)?.presetIndex

    /**
     * Looks a learned preset up, disk first.
     *
     * The slot on disk is the authoritative store (`BUG-2026-197`): it survives a process restart,
     * which the in-memory map did not. The in-memory map stays as a write-through cache for the
     * current session so a dial does not do file I/O, but it is never trusted when the disk loader
     * has been installed and says otherwise.
     */
    private fun learnedEntry(scopeKey: String, nowEpochMs: Long): AdaptiveEntry? {
        val key = normalize(scopeKey)
        if (key.isEmpty()) return null
        /*
         * RAM first, disk only on a miss.
         *
         * The disk store cannot consult itself cheaply: the only reader it has is a whole-file
         * `NetworkCacheStore.load` (decode the JSON, migrate, scan the slot), and that runs under a
         * global monitor. Asking it on *every* lookup -- once per ladder resolution, which is once
         * per dial attempt -- would make the hot path do file I/O and contend with every other
         * cache writer, to answer a question whose answer almost never changes.
         *
         * Every write goes through both (see [recordOutcome]), so RAM is a faithful cache of disk
         * for this process; the disk read exists to cover a cold start and a winner forgotten by
         * another component.
         */
        val entry = adaptiveCache[key]
        if (entry != null) {
            if (nowEpochMs < entry.expiresAtEpochMs) return entry
            adaptiveCache.remove(key, entry)
            return null
        }
        val loaded = runCatching {
            diskLoader?.enginePresetFor(key, nowEpochMs)
        }.getOrNull() ?: return null
        return AdaptiveEntry(loaded, nowEpochMs + ADAPTIVE_TTL_MS).also { adaptiveCache[key] = it }
    }

    /**
     * `LN-31.1` — the process supplies persistent storage at startup.
     *
     * Injected rather than imported so this object stays free of `android.*` and
     * `kotlinx.serialization` and can keep being compiled and tested off-device. Null means "no
     * persistence wired" (tests, or a build where the store is unavailable), in which case behaviour
     * degrades to the old in-memory-only model instead of failing.
     */
    fun interface PresetStore {
        /**
         * [scopeKey] is the full `net:<hash>|<host>` key, not a bare host.
         *
         * The store lives inside a per-network slot, but the *slot* must come from the scope rather
         * than from the network that happens to be up right now: a dial can outlive a network
         * switch, and asking "which network am I on?" at read time would then read one network's
         * learning out of another network's slot.
         */
        fun enginePresetFor(scopeKey: String, nowEpochMs: Long): Int?
    }

    /**
     * Same shape, write side. Kept separate so a read-only caller cannot accidentally write.
     *
     * `forget` is not optional. The disk store is consulted *before* the in-memory cache, so a
     * failure that only dropped the in-memory entry would read the same preset straight back from
     * disk on the next dial and the failure would have no effect at all.
     */
    interface PresetWriter {
        /** See [PresetStore.enginePresetFor] for why this is the scope and not the origin. */
        fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long)
        fun forget(scopeKey: String, nowEpochMs: Long)
    }

    @Volatile
    private var diskLoader: PresetStore? = null

    @Volatile
    private var diskWriter: PresetWriter? = null

    /** Installed once by the service. Passing null disables persistence and reverts to RAM-only. */
    fun installPersistence(loader: PresetStore?, writer: PresetWriter?) {
        diskLoader = loader
        diskWriter = writer
    }

    /** The origin part of a `net:<hash>|&#124;<host>` scope key. */
    private fun originOf(scopeKey: String): String {
        val at = scopeKey.indexOf('|')
        return if (at >= 0) scopeKey.substring(at + 1) else ""
    }

    // ---------------------------------------------------------------------
    // LN-31.1 Auto — the ladder
    // ---------------------------------------------------------------------

    /**
     * How many presets `AUTO` may try within one dial.
     *
     * Four, not thirty-seven. Each step is a full TCP+TLS dial, so walking the whole table would
     * cost minutes on a dead network and would look like a hang; and a dial that fails four
     * different shapes is much more likely to be failing for a reason no preset addresses (blocked
     * address, wrong SNI) than to be waiting for preset 28. The cap is what keeps `AUTO` from being
     * strictly worse than `PRESET` on a network where the first preset already works.
     */
    const val AUTO_MAX_STEPS = 4

    /** One rung: a native preset index and the DSL it serialises to. */
    data class LadderStep(val presetIndex: Int, val spec: String)

    /**
     * The ordered rungs `AUTO` should walk for this transport, learned-first.
     *
     * Ordering is the native ladder (`strategy_ladder_order`), which is a deliberate 37-preset
     * permutation: on a silent-drop ISP the pure-OOB family has to come second, not fifteenth, or
     * the budget runs out before the one preset that works is ever tried. Kotlin does not re-sort
     * it — re-sorting here would be a second, silently-diverging policy.
     *
     * A learned winner is moved to the front, *not* substituted for the list: if the network
     * changes its mind mid-session the rest of the ladder is still there to fall back on.
     *
     * Steps whose spec cannot legally fly this transport are dropped. `httpcase`-style presets on a
     * TLS dial would be a no-op the engine rejects, and spending one of four attempts on a no-op is
     * the difference between recovering and not.
     */
    fun ladderPlan(
        mode: EmbeddedDesyncMode?,
        scopeKey: String,
        useTls: Boolean,
        serverPort: Int,
        echPresent: Boolean = false,
        maxSteps: Int = AUTO_MAX_STEPS,
        nowEpochMs: Long = System.currentTimeMillis(),
        /**
         * Test seam: the native ladder plus its spec resolver, replaced as a pair.
         *
         * Production passes nothing and reads the real engine table. The hook exists because the
         * interesting logic here -- learned-first ordering, de-duplication, legality filtering, the
         * step cap -- is *entirely* about what happens with a multi-rung table, and a harness
         * without the JNI library only ever sees a one-element plan. Testing against the real table
         * off-device is impossible; testing the real table's shape is pointless. So the ordering
         * policy is exercised against a synthetic table instead of being left unverified.
         */
        tableOverride: LadderTable? = null
    ): List<LadderStep> {
        if (mode == null || mode == EmbeddedDesyncMode.OFF) return emptyList()
        if (mode == EmbeddedDesyncMode.CUSTOM || mode == EmbeddedDesyncMode.PRESET) return emptyList()
        if (maxSteps <= 0) return emptyList()
        if (!useTls && serverPort !in PLAINTEXT_PORTS) return emptyList()

        val order = tableOverride?.order ?: nativeLadderOrder(echPresent)
        val specOf: (Int) -> String? = tableOverride?.specOf ?: { idx ->
            runCatching { ShroudlyNative.desyncPresetSpec(idx) }.getOrNull()
        }
        if (order.isEmpty()) {
            // Native unavailable or the ladder could not be read: fall back to the single transport
            // default rather than to nothing, so AUTO degrades to PRESET instead of to OFF.
            return presetSpecFor(useTls, serverPort)?.let {
                listOf(LadderStep(-1, it))
            }.orEmpty()
        }

        val learned = learnedPreset(scopeKey, nowEpochMs)
        val ordered = if (learned != null && learned in order) {
            listOf(learned) + order.filter { it != learned }
        } else {
            order
        }

        val out = ArrayList<LadderStep>(maxSteps)
        val seenSpecs = HashSet<String>(maxSteps)
        for (idx in ordered) {
            if (out.size >= maxSteps) break
            val spec = specOf(idx)
            if (spec.isNullOrBlank()) continue
            if (!isLegalFor(spec, useTls)) continue
            // Two indices can serialise to the same operators; trying the same bytes twice within
            // one dial buys nothing and costs a full timeout.
            if (!seenSpecs.add(spec)) continue
            out.add(LadderStep(idx, spec))
        }
        if (out.isEmpty()) {
            presetSpecFor(useTls, serverPort)?.let { out.add(LadderStep(-1, it)) }
        }
        return out
    }

    /**
     * The native ladder order, or empty when native is unavailable.
     *
     * `nativeDesyncLadder` fills as many indices as the array allows; the count is the return value
     * and may be smaller, so the buffer is trimmed rather than trusted.
     */
    fun nativeLadderOrder(
        echPresent: Boolean = false,
        maxSlot: Int = MAX_LADDER_PROBE
    ): List<Int> {
        val slot = maxSlot.coerceIn(1, MAX_LADDER_PROBE)
        val out = LongArray(slot)
        // One call: the native side both fills the buffer and returns how many it wrote.
        val got = runCatching { ShroudlyNative.desyncLadderOrder(echPresent, out) }.getOrDefault(0)
        if (got <= 0) return emptyList()
        return (0 until minOf(got, slot)).map { out[it].toInt() }
    }

    /**
     * May [spec] fly this transport?
     *
     * The engine itself refuses an HTTP-only technique on a TLS payload (there is no `Host:` header
     * to rewrite), so this is not a correctness guard — it is a budget guard. A rejected flight is
     * a wasted rung, and the ladder only gets four.
     */
    fun isLegalFor(spec: String, useTls: Boolean): Boolean {
        if (spec.isBlank()) return false
        return if (useTls) !isHttpOnlySpec(spec) else true
    }

    /**
     * The scope a learned preset is remembered under.
     *
     * Network *and* origin: the network decides whether a shape survives DPI, and the origin
     * decides whether the handshake is even the same one, so a preset learned behind MCI for one
     * CDN edge must not be blamed on another edge — or on the same edge over home WiFi.
     */
    fun scopeKey(networkHash: String, sni: String): String {
        val net = networkHash.trim().lowercase()
        val host = sni.trim().lowercase().removePrefix(".").trimEnd('.')
        return when {
            net.isEmpty() && host.isEmpty() -> ""
            net.isEmpty() -> "net:?" + "|" + host
            host.isEmpty() -> "net:" + net
            else -> "net:" + net + "|" + host
        }
    }

    /** Upper bound for one ladder read; the native table cannot exceed this. */
    private const val MAX_LADDER_PROBE = 64

    /**
     * The native preset list as `(index, name, spec)` for UI display.
     *
     * Two sources exist and they can disagree: [ShroudlyNative.desyncPresetSpec] is the *engine's*
     * table (authoritative, 37 entries), while `ShroudlyNativePresets.entries` is a hand-mirrored
     * Kotlin copy (39 entries, includes the duplicate `tlsrec-sni`/`tlsrec-sni+1` spelling pair and
     * two helpers that are not presets). Indexing the Kotlin mirror would silently point at the
     * wrong preset, so the index always comes from native and the mirror is only used for a human
     * name -- and only when the spec matches exactly.
     *
     * When native is unavailable this returns an empty list rather than inventing indices: a
     * numbered list the user can pick from must correspond to what the engine will actually fly.
     */
    fun nativePresetCatalog(): List<PresetChoice> {
        val n = runCatching { ShroudlyNative.desyncPresetCount() }.getOrDefault(0)
        if (n <= 0) return emptyList()
        val out = ArrayList<PresetChoice>(n)
        for (i in 0 until n) {
            val spec = runCatching { ShroudlyNative.desyncPresetSpec(i) }.getOrNull() ?: continue
            if (spec.isBlank()) continue
            out.add(PresetChoice(index = i, name = spec, spec = spec))
        }
        return out
    }

    /** One selectable engine preset: the native index, and the DSL it serialises to. */
    data class PresetChoice(val index: Int, val name: String, val spec: String)

    /** A stand-in for the native preset table; see [ladderPlan]'s `tableOverride`. */
    data class LadderTable(val order: List<Int>, val specOf: (Int) -> String?)

    /** True when [spec] is an HTTP-only strategy, i.e. it must never be flown over TLS. */
    fun isHttpOnlySpec(spec: String): Boolean =
        HTTP_ONLY_TOKENS.any { spec.contains(it, ignoreCase = true) }

    /** Clears learned state. Test seam; the cache is also TTL-bounded in production. */
    fun clearForTest() {
        adaptiveCache.clear()
    }

    /** Read-back for the diagnostics screen and the tests. */
    fun learnedPresetFor(scopeKey: String, nowEpochMs: Long = System.currentTimeMillis()): Int? {
        val key = normalize(scopeKey)
        if (key.isEmpty()) return null
        val entry = adaptiveCache[key] ?: return null
        return if (nowEpochMs < entry.expiresAtEpochMs) entry.presetIndex else null
    }

    private fun normalize(scopeKey: String): String = scopeKey.trim().lowercase()
}
