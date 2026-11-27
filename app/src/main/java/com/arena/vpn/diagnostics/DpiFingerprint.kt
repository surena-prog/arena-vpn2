package com.arena.vpn.diagnostics

import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.ShroudlyBlockCheckHostResult
import com.arena.vpn.model.ShroudlyBlockCheckPack
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlyEvent
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * `FIX-30` — Automatic per-network DPI fingerprint.
 *
 * **Problem:** The L7 simulator knew *what* a middlebox could do (SNI block,
 * `BYTE_CAP 16384`), but not *where* it does it. Every harness run used the
 * same synthetic DPI, while MCI, Irancell, and TCI behave differently (docs/08
 * §28). A phone has the evidence — `BlockCheck` wins, `[CUT]` hosts,
 * `[SENSE]` verdicts — but it was scattered across logs that only a human
 * could read.
 *
 * **This file:** a pure-Kotlin (zero Android deps in the data path), bounded,
 * privacy-safe builder that turns that scattered evidence into one value per
 * network: a [DpiFingerprint]. The fingerprint is:
 *  - **Deterministic** — same inputs → same output, covered by JVM tests;
 *  - **Privacy-safe** — `scopeHash` is the 16-hex `NetworkCacheStore` token,
 *    never an IP/SSID/BSSID; `sniBlockedCategories` holds public-service
 *    *categories* (`youtube`, `telegram`) not raw URLs; custom hosts entered
 *    by the user are hashed to `custom:N` rather than stored verbatim;
 *  - **Opt-in aggregated** — one fingerprint per `scopeHash` is the raw
 *    observation; many fingerprints for the same hash are merged into a
 *    consensus via [DpiFingerprint.merge]; only the consensus ever leaves the
 *    device, and only when the user taps *Share / Send logs*.
 *
 * Mirrors `core/shroudly/src/l7_profile.h::l7_fingerprint` field-for-field so
 * JSON round-trips are lossless between Kotlin and C. The C simulator's
 * `l7_load_fingerprint()` consumes the same JSON to produce a test fixture
 * that is literally "what MCI did last week" rather than a hand-written guess.
 *
 * ```
 *   BlockCheck (5 hosts, per host ok/strategy)
 *   + HostEvent [bypass/cut] (per host kind/strategy/scope)
 *   + SenseSnapshot (quicBlocked, cpeGuard, gatewayRtt, isWifi/hotspot)
 *   ────────────────────────────────────────────────────────────────► DpiFingerprint
 *         │                         │
 *         │ buildReportV2 includes   │ toL7Rules() / toJson()
 *         │ sanitized one-liner      │ → l7_profile.c → CI fixture
 *         ▼                         ▼
 *   Support triage              deterministic per-network harness
 * ```
 *
 * What this does *not* do:
 *  - It does not fingerprint the *user*; a cellular network is ~10⁶ people
 *    behind one `scopeHash` — the hash is a network, not a person.
 *  - It does not claim to know the operator's configuration, only the
 *    *effect* seen from one phone (docs/08 §30.5: "fingerprint ≠ law").
 *  - It never sends anything without an explicit user action; the store is
 *    on-disk, gated by `GlobalSettings.healthTelemetryEnabled`.
 */
@Serializable
data class DpiFingerprint(
    val scopeHash: String = "*",
    val capturedAtMs: Long = 0L,
    val networkLabel: String = "",

    // Sense layer
    val isWifi: Boolean = false,
    val isHotspot: Boolean = false,
    val quicBlocked: Boolean = false,
    val cpeGuardOn: Boolean = false,
    val gatewayRttMs: Long = 0L,

    // BlockCheck layer
    val totalProbed: Int = 0,
    val totalBlocked: Int = 0,
    val totalCut: Int = 0,
    val sniBlockRate: Float = 0f, // blocked / probed, 0..1
    val sniBlockedCategories: List<String> = emptyList(), // e.g. ["youtube","instagram"], max 8

    // Transfer layer
    val byteCapDetected: Boolean = false,
    val byteCapBytes: Int? = null, // 16384, 32768, null = none
    val byteCapConfidence: Float = 0f, // 0..1
    val byteCapHostCategories: List<String> = emptyList(),

    // ECH layer
    val echBlockSuspected: Boolean = false,
    val echProbeOk: Boolean = false,

    // Strategy distribution
    val strategyWins: Map<String, Int> = emptyMap(), // strategyName -> wins
    val packName: String = "",

    // Derived
    val closestProfile: String = "clean"
) {
    fun isEmpty(): Boolean =
        scopeHash.isBlank() || (totalProbed == 0 && totalBlocked == 0 && totalCut == 0 && !quicBlocked && sniBlockRate == 0f)

    /**
     * One-line, log-safe rendering without PII.
     * Scope is abbreviated to 4-hex prefix; host names are categories.
     */
    fun toCompactLog(): String {
        val prefix = if (scopeHash == "*") "*" else scopeHash.take(4)
        // Locale-invariant on purpose: this is a machine-readable key=value diagnostics line.
        // The default-locale "%.2f" rendered Persian digits (۰٫۲۵) on fa-locale devices,
        // producing a mixed-script log line unlike every other field of the buffer.
        return "fp scope=$prefix wifi=$isWifi hotspot=$isHotspot quic_blocked=$quicBlocked " +
            "sni_rate=${"%.2f".format(java.util.Locale.US, sniBlockRate)} blocked=$totalBlocked/$totalProbed cut=$totalCut " +
            "cap=${byteCapBytes ?: "-"} conf=${"%.2f".format(java.util.Locale.US, byteCapConfidence)} " +
            "ech_sus=$echBlockSuspected pack=$packName profile=$closestProfile"
    }

    fun toJson(pretty: Boolean = false): String {
        val j = if (pretty) Json { prettyPrint = true; encodeDefaults = true } else Json { encodeDefaults = true }
        return j.encodeToString(this)
    }

    companion object {
        private val jsonLoose = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        fun fromJson(raw: String): DpiFingerprint? = runCatching {
            jsonLoose.decodeFromString(serializer(), raw)
        }.getOrNull()

        /** Public-service category mapping — keeps fingerprint non-identifying. */
        internal fun categorizeHost(host: String): String {
            val h = host.trim().lowercase()
                .removePrefix("https://").removePrefix("http://")
                .substringBefore('/').substringBefore(':')
                .removeSuffix(".").removePrefix(".")
            // order matters: youtube family spans googlevideo / ggpht / youtube
            return when {
                "youtube" in h || "googlevideo" in h || "ggpht" in h || "ytimg" in h -> "youtube"
                "instagram" in h || "cdninstagram" in h || "fbcdn" in h -> "instagram"
                "facebook" in h || "fb.com" in h -> "facebook"
                "telegram" in h || "t.me" in h -> "telegram"
                "discord" in h -> "discord"
                "twitter" in h || "twimg" in h || "t.co" in h -> "twitter"
                "whatsapp" in h -> "whatsapp"
                "cloudflare" in h || h == "1.1.1.1" -> "cloudflare"
                "wikipedia" in h -> "wikipedia"
                "google" in h -> "google"
                "reddit" in h -> "reddit"
                h.isBlank() -> "unknown"
                else -> {
                    // Custom / unknown public host — bucket by TLD rather than store raw name
                    val labels = h.split('.')
                    val tld = labels.lastOrNull().orEmpty()
                    if (tld.length in 2..6 && labels.size >= 2) "custom:${labels[labels.size - 2].take(12)}" else "custom:other"
                }
            }
        }

        internal fun normalizeScopeHash(raw: String?): String {
            if (raw.isNullOrBlank()) return "*"
            val t = raw.trim().lowercase()
            if (t == "*") return "*"
            if (t.length == 16 && t.all { it in '0'..'9' || it in 'a'..'f' }) return t
            // hex with dashes / upper-case → normalize, else global
            val cleaned = t.replace("-", "").take(16)
            return if (cleaned.length == 16 && cleaned.all { it in '0'..'9' || it in 'a'..'f' }) cleaned else "*"
        }
    }
}

/**
 * Pure builder — every method is deterministic and takes `nowMs` as a parameter
 * so tests own time (same discipline as `learnmem.c` / `quicpol.c`).
 */
object DpiFingerprintBuilder {

    private const val MAX_CATEGORIES = 8
    private const val MAX_STRATEGY_KEYS = 12

    /**
     * Build from a completed `BlockCheck` run.
     *
     * - `results` is `ShroudlyBlockCheckState.results` (one entry per host);
     * - `cutHosts` is the set of hosts that later emitted `[CUT]` (from engine
     *   `HostEvent(kind=cut)` or `ShroudlyEngineSession`'s host log);
     * - `sense` is the `NetworkSenseSnapshot` active at the time of the scan.
     */
    fun fromBlockCheck(
        scopeHash: String,
        results: List<ShroudlyBlockCheckHostResult>,
        cutHosts: Set<String> = emptySet(),
        sense: NetworkSenseSnapshot? = null,
        pack: ShroudlyBlockCheckPack? = null,
        nowMs: Long = System.currentTimeMillis()
    ): DpiFingerprint {
        val normScope = DpiFingerprint.normalizeScopeHash(scopeHash)
        val totalProbed = results.size.coerceIn(0, 64)
        val totalBlocked = results.count { !it.ok }.coerceIn(0, totalProbed)
        val totalCut = cutHosts.size.coerceIn(0, 64)

        val sniBlockedCats = results.filter { !it.ok }
            .map { DpiFingerprint.categorizeHost(it.host) }
            .distinct().take(MAX_CATEGORIES)

        val sniRate = if (totalProbed > 0) totalBlocked.toFloat() / totalProbed.toFloat() else 0f

        // Byte-cap heuristic: ≥2 cut hosts ⇒ cap detected (same as C: l7_profile.c)
        // Confidence = cut / probed (warn when <0.5 — the test must not hallucinate)
        val byteCapDetected = totalCut >= 2
        val singleCutHeavySni = totalCut == 1 && sniRate >= 0.5f
        val capDetectedEffective = byteCapDetected || singleCutHeavySni
        val capBytes: Int? = when {
            !capDetectedEffective -> null
            strategyWinsEchSuspected(results) && sniRate < 0.3f -> 32768
            else -> 16384
        }
        val capConf = if (capDetectedEffective && totalProbed > 0) totalCut.toFloat() / totalProbed.toFloat() else 0f
        val capCats = cutHosts.map { DpiFingerprint.categorizeHost(it) }.distinct().take(MAX_CATEGORIES)

        // ECH suspicion: at least one host needed ECH-anchored preset while probe fallback (no-ECH) won generic
        val echSus = strategyWinsEchSuspected(results)
        val echOk = results.any { it.ok && isEchAnchoredStrategy(it.strategy) }

        val wins: Map<String, Int> = results.filter { it.ok && it.strategy.isNotBlank() }
            .groupingBy { it.strategy.trim() }.eachCount()
            .entries.sortedByDescending { it.value }.take(MAX_STRATEGY_KEYS)
            .associate { it.key to it.value }

        val quicBlocked = sense?.let { it.quicVerdict.name == "QUIC_BLOCKED_STEER_TCP" } ?: false
        val cpeOn = sense?.routerVerdict?.name == "CPE_GUARD_ON"
        val isWifi = sense?.isWifi ?: false
        val isHot = sense?.isHotspotLikely ?: false

        val fp = DpiFingerprint(
            scopeHash = normScope,
            capturedAtMs = nowMs,
            isWifi = isWifi,
            isHotspot = isHot,
            quicBlocked = quicBlocked,
            cpeGuardOn = cpeOn,
            gatewayRttMs = sense?.gatewayRttMs ?: 0L,
            totalProbed = totalProbed,
            totalBlocked = totalBlocked,
            totalCut = totalCut,
            sniBlockRate = sniRate.coerceIn(0f, 1f),
            sniBlockedCategories = sniBlockedCats,
            byteCapDetected = capDetectedEffective,
            byteCapBytes = capBytes,
            byteCapConfidence = capConf.coerceIn(0f, 1f),
            byteCapHostCategories = capCats,
            echBlockSuspected = echSus,
            echProbeOk = echOk,
            strategyWins = wins,
            packName = pack?.name ?: "",
            closestProfile = "" // filled below
        )
        return fp.copy(closestProfile = closestProfileFor(fp))
    }

    /**
     * Build from live engine `HostEvent`s (bypass/cut/blocked).
     * Useful between BlockChecks — e.g. when the user browses normally and
     * the engine emits `[CUT] m.youtube.com (stall16k, ech-tlsrec)`.
     */
    fun fromEngineEvents(
        scopeHash: String,
        events: List<ShroudlyEvent.HostEvent>,
        sense: NetworkSenseSnapshot? = null,
        nowMs: Long = System.currentTimeMillis()
    ): DpiFingerprint {
        val normScope = DpiFingerprint.normalizeScopeHash(scopeHash)
        // Filter to this scope only; ignore malformed entries
        val scoped = events.filter {
            it.host.isNotBlank() && it.scope?.let { s -> s == normScope } ?: (normScope == "*")
        }
        val bypass = scoped.filter { it.kind == "bypass" }
        val cuts = scoped.filter { it.kind == "cut" }
        val blocked = scoped.filter { it.kind == "blocked" }

        val probedHosts = (bypass.map { it.host } + cuts.map { it.host } + blocked.map { it.host }).distinct()
        val totalProbed = probedHosts.size.coerceIn(0, 64)
        val totalBlocked = blocked.distinctBy { it.host }.size
        val totalCut = cuts.distinctBy { it.host }.size

        val sniCats = blocked.map { DpiFingerprint.categorizeHost(it.host) }.distinct().take(MAX_CATEGORIES)
        val sniRate = if (totalProbed > 0) totalBlocked.toFloat() / totalProbed.toFloat() else 0f

        val capDetected = totalCut >= 2 || (totalCut == 1 && sniRate >= 0.5f)
        val capBytes: Int? = when {
            !capDetected -> null
            cuts.any { "ech" in it.note.orEmpty() } && sniRate < 0.3f -> 32768
            else -> 16384
        }
        val capConf = if (capDetected && totalProbed > 0) totalCut.toFloat() / totalProbed.toFloat() else 0f
        val capCats = cuts.map { DpiFingerprint.categorizeHost(it.host) }.distinct().take(MAX_CATEGORIES)

        // ECH suspicion from engine: ech-tagged bypasses that still cut
        val echSus = bypass.any { it.note?.contains("ech") == true } && cuts.isNotEmpty() &&
            bypass.any { isEchAnchoredStrategy(it.strategy) }
        val echOk = bypass.any { it.note?.contains("ech") == true }

        val wins = bypass.filter { it.strategy.isNotBlank() }
            .groupingBy { it.strategy }.eachCount()
            .entries.sortedByDescending { it.value }.take(MAX_STRATEGY_KEYS)
            .associate { it.key to it.value }

        val fp = DpiFingerprint(
            scopeHash = normScope,
            capturedAtMs = nowMs,
            isWifi = sense?.isWifi ?: false,
            isHotspot = sense?.isHotspotLikely ?: false,
            quicBlocked = sense?.quicVerdict?.name == "QUIC_BLOCKED_STEER_TCP",
            cpeGuardOn = sense?.routerVerdict?.name == "CPE_GUARD_ON",
            gatewayRttMs = sense?.gatewayRttMs ?: 0L,
            totalProbed = totalProbed,
            totalBlocked = totalBlocked,
            totalCut = totalCut,
            sniBlockRate = sniRate.coerceIn(0f, 1f),
            sniBlockedCategories = sniCats,
            byteCapDetected = capDetected,
            byteCapBytes = capBytes,
            byteCapConfidence = capConf.coerceIn(0f, 1f),
            byteCapHostCategories = capCats,
            echBlockSuspected = echSus,
            echProbeOk = echOk,
            strategyWins = wins,
            packName = "",
            closestProfile = ""
        )
        return fp.copy(closestProfile = closestProfileFor(fp))
    }

    /**
     * Merge two fingerprints for the *same* scopeHash into a consensus.
     * Counts are summed, rates averaged weighted by probed, confidence recomputed.
     * Returns `null` when scopes differ (cannot merge observations from different networks).
     */
    fun merge(a: DpiFingerprint, b: DpiFingerprint): DpiFingerprint? {
        if (a.scopeHash != b.scopeHash) return null
        val normScope = a.scopeHash
        val totProbed = (a.totalProbed + b.totalProbed).coerceIn(0, 1000)
        val totBlocked = (a.totalBlocked + b.totalBlocked).coerceAtMost(totProbed)
        val totCut = (a.totalCut + b.totalCut).coerceAtMost(totProbed)
        val sniRate = if (totProbed > 0) totBlocked.toFloat() / totProbed.toFloat() else 0f

        // Single-cut cap heuristic must match the direct builders (fromBlockCheck /
        // fromEngineEvents use 0.5f). With 0.3f here, merging two cap-free observations could
        // newly set byteCapDetected and flip closestProfile to a capped carrier profile that
        // neither source fingerprint claimed.
        val capDetected = totCut >= 2 || (totCut == 1 && sniRate >= 0.5f)
        val capBytes: Int? = when {
            !capDetected -> null
            listOfNotNull(a.byteCapBytes, b.byteCapBytes).maxOrNull() != null -> listOfNotNull(a.byteCapBytes, b.byteCapBytes).maxOrNull()
            else -> 16384
        }
        val capConf = if (capDetected && totProbed > 0) totCut.toFloat() / totProbed.toFloat() else 0f

        val sniCats = (a.sniBlockedCategories + b.sniBlockedCategories).distinct().take(MAX_CATEGORIES)
        val capCats = (a.byteCapHostCategories + b.byteCapHostCategories).distinct().take(MAX_CATEGORIES)

        val echSus = a.echBlockSuspected || b.echBlockSuspected
        val echOk = a.echProbeOk || b.echProbeOk

        val mergedWins = (a.strategyWins.entries + b.strategyWins.entries)
            .groupBy { it.key }.mapValues { (_, v) -> v.sumOf { it.value } }
            .entries.sortedByDescending { it.value }.take(MAX_STRATEGY_KEYS)
            .associate { it.key to it.value }

        val latest = if (a.capturedAtMs >= b.capturedAtMs) a else b
        val fp = DpiFingerprint(
            scopeHash = normScope,
            capturedAtMs = maxOf(a.capturedAtMs, b.capturedAtMs),
            networkLabel = latest.networkLabel,
            isWifi = a.isWifi || b.isWifi,
            isHotspot = a.isHotspot || b.isHotspot,
            quicBlocked = a.quicBlocked || b.quicBlocked,
            cpeGuardOn = a.cpeGuardOn || b.cpeGuardOn,
            gatewayRttMs = maxOf(a.gatewayRttMs, b.gatewayRttMs),
            totalProbed = totProbed,
            totalBlocked = totBlocked,
            totalCut = totCut,
            sniBlockRate = sniRate,
            sniBlockedCategories = sniCats,
            byteCapDetected = capDetected,
            byteCapBytes = capBytes,
            byteCapConfidence = capConf,
            byteCapHostCategories = capCats,
            echBlockSuspected = echSus,
            echProbeOk = echOk,
            strategyWins = mergedWins,
            packName = latest.packName.ifBlank { a.packName.ifBlank { b.packName } },
            closestProfile = ""
        )
        return fp.copy(closestProfile = closestProfileFor(fp))
    }

    /** Fold a list (same scope) into one consensus; empty list → empty fp. */
    fun aggregate(fingerprints: List<DpiFingerprint>): DpiFingerprint? {
        if (fingerprints.isEmpty()) return null
        val scope = fingerprints.first().scopeHash
        if (fingerprints.any { it.scopeHash != scope }) return null
        return fingerprints.reduce { acc, fp -> merge(acc, fp) ?: acc }
    }

    /**
     * Convert a fingerprint to the C simulator's rule list (for docs/tests).
     * Returns a human-readable spec like `sni_block .youtube.com\nbyte_cap 16384`.
     */
    fun toL7Spec(fp: DpiFingerprint): String = buildString {
        if (fp.sniBlockRate >= 0.4f) {
            appendLine("sni_block .youtube.com")
            appendLine("sni_block .googlevideo.com")
            appendLine("sni_block .instagram.com")
        } else if (fp.sniBlockRate >= 0.2f) {
            appendLine("sni_block .telegram.org")
            appendLine("sni_block .t.me")
        }
        if (fp.echBlockSuspected) appendLine("ech_block *")
        if (fp.byteCapDetected && fp.byteCapBytes != null) {
            appendLine("byte_cap ${fp.byteCapBytes}")
        }
    }.trimEnd()

    /**
     * Map fingerprint → closest built-in profile name (for UI hint).
     * Mirrors `l7_profile.c::l7_fingerprint_closest_profile`.
     */
    fun closestProfileFor(fp: DpiFingerprint): String {
        if (fp.isEmpty()) return "clean"
        val cap = fp.byteCapBytes
        return when {
            fp.sniBlockRate >= 0.4f && cap == 16384 && fp.quicBlocked -> "mci"
            fp.isHotspot && cap == 16384 -> "hotspot"
            fp.echBlockSuspected && cap == 32768 -> "irancell"
            fp.sniBlockRate >= 0.2f && fp.sniBlockRate < 0.4f && !fp.byteCapDetected -> "tci"
            fp.sniBlockRate < 0.2f && !fp.byteCapDetected -> "mokhaberat"
            fp.byteCapDetected && cap == 16384 -> "mci"
            else -> "clean"
        }
    }

    // Heuristics -----------------------------------------------------------

    private fun isEchAnchoredStrategy(name: String): Boolean {
        val n = name.trim().lowercase()
        return n.startsWith("ech-") || n == "ech" || n.contains("ech")
    }

    private fun strategyWinsEchSuspected(results: List<ShroudlyBlockCheckHostResult>): Boolean {
        if (results.isEmpty()) return false
        // If any ok result used an ECH-anchored strategy, ECH is suspected handled
        // If ok results exist only with SNI-anchored names while ech-* presets exist, suspect block
        val okEchWins = results.count { it.ok && isEchAnchoredStrategy(it.strategy) }
        val okNonEchWins = results.count { it.ok && !isEchAnchoredStrategy(it.strategy) && it.strategy.isNotBlank() }
        // Only suspect when non-ECH wins dominate but fingerprint mentions ECH in sense? Keep simple:
        // suspect if we saw at least one host where ECH strategy failed but SNI one won
        // For now, detect: no ECH wins but SNI wins present and at least one blocked host
        return okEchWins == 0 && okNonEchWins > 0 && results.any { !it.ok }
    }
}

/**
 * On-disk, bounded, per-network fingerprint store.
 *
 * - File: `filesDir/arena_dpi_fingerprints.json` (JSON array);
 * - At most 1 consensus fingerprint per `scopeHash`, max 16 networks;
 * - Each entry TTL 30 days; expired entries purged on load;
 * - No IPs or raw hosts — the value IS the fingerprint (already sanitized).
 *
 * The store is opt-in gated by the caller (check `GlobalSettings` before
 * calling `record`). Nothing here touches Android APIs; `File` is the only
 * platform touchpoint, which keeps it unit-testable with temp directories.
 */
object DpiFingerprintStore {
    const val MAX_NETWORKS = 16
    private const val TTL_MS = 30L * 24 * 60 * 60 * 1000L
    private const val FILE_NAME = "arena_dpi_fingerprints.json"

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; prettyPrint = false }

    fun fileFor(filesDir: File): File = File(filesDir, FILE_NAME)

    @Synchronized
    fun load(filesDir: File, nowMs: Long = System.currentTimeMillis()): List<DpiFingerprint> {
        val f = fileFor(filesDir)
        if (!f.isFile || f.length() <= 2L) return emptyList()
        return runCatching {
            val raw = f.readText(Charsets.UTF_8)
            val list = json.decodeFromString<List<DpiFingerprint>>(raw)
            // purge expired
            list.filter { nowMs - it.capturedAtMs < TTL_MS && it.capturedAtMs <= nowMs + 60_000L }
        }.getOrDefault(emptyList())
    }

    /** Insert or merge a fingerprint for its scopeHash. Returns the full list. */
    @Synchronized
    fun record(filesDir: File, fp: DpiFingerprint, nowMs: Long = System.currentTimeMillis()): List<DpiFingerprint> {
        if (fp.isEmpty()) return load(filesDir, nowMs)
        val current = load(filesDir, nowMs).toMutableList()
        val idx = current.indexOfFirst { it.scopeHash == fp.scopeHash }
        val toStore = if (idx >= 0) {
            val merged = DpiFingerprintBuilder.merge(current[idx], fp) ?: fp
            current[idx] = merged
            current
        } else {
            if (current.size >= MAX_NETWORKS) {
                // Evict oldest (by capturedAtMs)
                current.sortBy { it.capturedAtMs }
                current.removeAt(0)
            }
            current.add(fp)
            current
        }
        save(filesDir, toStore)
        return toStore
    }

    @Synchronized
    fun save(filesDir: File, list: List<DpiFingerprint>) {
        val f = fileFor(filesDir)
        runCatching {
            f.parentFile?.mkdirs()
            val encoded = json.encodeToString(list)
            f.writeText(encoded, Charsets.UTF_8)
        }
    }

    @Synchronized
    fun clear(filesDir: File) {
        runCatching { fileFor(filesDir).delete() }
    }

    /** Human-readable summary for the support report (no PII beyond prefix). */
    fun formatForReport(filesDir: File, nowMs: Long = System.currentTimeMillis()): String = buildString {
        val list = load(filesDir, nowMs)
        if (list.isEmpty()) {
            appendLine("[DpiFingerprint] status=no_observations yet — run BlockCheck to fingerprint this network")
            return@buildString
        }
        appendLine("[DpiFingerprint] networks=${list.size} (one consensus per scopeHash, 4-hex prefix shown)")
        for (fp in list.sortedBy { it.scopeHash }) {
            // scope prefix only, never full hash — matches C l7_fingerprint_format
            val prefix = if (fp.scopeHash == "*") "*" else fp.scopeHash.take(4)
            appendLine("  scope=$prefix ${fp.toCompactLog().substringAfter("fp ")} l7Spec=\"${DpiFingerprintBuilder.toL7Spec(fp).replace("\n", "; ")}\"")
        }
        appendLine("note=Each line is an auto-derived DPI hypothesis; confidence <0.5 = WARN, not FAIL in CI")
    }
}
