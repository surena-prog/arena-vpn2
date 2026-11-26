package com.arena.vpn.shroudly

import android.content.Context
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.diagnostics.ArenaFlightRecorder
import com.arena.vpn.diagnostics.DpiFingerprintBuilder
import com.arena.vpn.diagnostics.DpiFingerprintStore
import com.arena.vpn.model.CoreLogItem
import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.service.NetworkPolicyManager
import com.arena.vpn.model.ShroudlyBlockCheckHostResult
import com.arena.vpn.model.ShroudlyBlockCheckPack
import com.arena.vpn.model.ShroudlyBlockCheckState
import com.arena.vpn.model.ShroudlyDomainConnRow
import com.arena.vpn.model.ShroudlyLearnedEntry
import com.arena.vpn.model.ShroudlyDnsMode
import com.arena.vpn.model.ShroudlyStrategyPreset
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Modular chain-stage descriptor designed so Phase 1 runs serverless Direct Anti-DPI
 * (`DirectDesync`) while Phase 2 can chain Shroudly's anti-DPI front-end with WARP,
 * Psiphon (`libpsiphon.so`), or Tor (`liblyrebird.so` / `arti`) to change exit IP.
 */
sealed class ShroudlyChainTarget {
    data object DirectDesync : ShroudlyChainTarget()
    data class WarpRelay(val endpoint: String, val identityPath: String) : ShroudlyChainTarget()
    data class GephRelay(val localSocksPort: Int, val region: String = "") : ShroudlyChainTarget()
    data class PsiphonRelay(val localSocksPort: Int) : ShroudlyChainTarget()
    data class TorRelay(val localSocksPort: Int, val bridgeSpec: String = "") : ShroudlyChainTarget()
}

data class ShroudlyStatsSnapshot(
    val connsTotal: Long = 0L,
    val connsActive: Long = 0L,
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
    val desyncApplied: Long = 0L,
    val udpDesyncApplied: Long = 0L,
    val domesticBypassed: Long = 0L,
    val tlsSeen: Long = 0L,
    val httpSeen: Long = 0L,
    val probeOk: Long = 0L,
    val probeFail: Long = 0L,
    val adBlocked: Long = 0L,
    val adBlockRules: Long = 0L,
    val kernelStalls: Long = 0L,
    val forgedRst: Long = 0L,
    val remoteRst: Long = 0L,
    val halfOpenThrottled: Long = 0L,
    val detourRouted: Long = 0L,
    val userBlocked: Long = 0L
)

data class ShroudlyIpBlockAlert(
    val serviceName: String,
    val isIpUnreachable: Boolean,
    val sampleEndpoint: String,
    val detectedAtMs: Long = System.currentTimeMillis()
)

sealed class ShroudlyEvent {
    data class Ready(val port: Int, val techniques: Int, val pid: Int) : ShroudlyEvent()
    data class Stats(
        val connsTotal: Long,
        val connsActive: Long,
        val bytesUp: Long,
        val bytesDown: Long,
        val desync: Long,
        val tls: Long,
        val http: Long,
        val probeOk: Long,
        val probeFail: Long,
        val blocked: Long,
        val udpDesync: Long = 0L,
        val domesticBypass: Long = 0L,
        val kernelStalls: Long = 0L,
        val forgedRst: Long = 0L,
        val remoteRst: Long = 0L,
        val halfOpenThrottled: Long = 0L,
        val detourRouted: Long = 0L,
        val userBlocked: Long = 0L
    ) : ShroudlyEvent()

    data class ConnRow(val row: ShroudlyDomainConnRow) : ShroudlyEvent()
    data class ConnsEnd(val count: Int, val onlyMode: Boolean) : ShroudlyEvent()

    data class BlockCheck(
        val stage: String,
        val index: Int = 0,
        val total: Int = 0,
        val host: String = "",
        val ok: Boolean = false,
        val strategy: String = "",
        val rttMs: Int = 0,
        val dnsBlocked: Boolean = false,
        val recommended: String = "",
        val opened: Int = 0,
        val elapsedMs: Long = 0L,
        val echless: Boolean = false,
        val scope: String? = null,
        val interrupted: Boolean = false,
        val requestId: Long = 0L,
        val error: String? = null
    ) : ShroudlyEvent() {
        fun belongsToRequest(id: Long): Boolean = id > 0L && requestId == id
        fun canApplyRecommendation(currentScope: String?, networkChanged: Boolean): Boolean =
            stage == "done" && !interrupted && !networkChanged && recommended.isNotBlank() &&
                total > 0 && opened in 1..total && elapsedMs in 0L..35_000L &&
                ShroudlyLearnedStore.isValidScope(scope) &&
                ShroudlyLearnedStore.normalizeScope(scope) == ShroudlyLearnedStore.normalizeScope(currentScope)
    }

    data class HostEvent(
        val kind: String, // bypass, blocked, cut, unreachable, send_failed
        val host: String,
        val strategy: String,
        val attempts: Int,
        val stage: String?,
        val note: String?,
        val raw: Boolean,
        val port: Int,
        val scope: String? = null
    ) : ShroudlyEvent()

    data class NetDns(val host: String, val addr: String, val stage: String) : ShroudlyEvent()
    data class AdblockStatus(val on: Boolean, val entries: Long, val error: String?) : ShroudlyEvent()
    data class AdblockCheck(
        val ok: Boolean, val entries: Long, val error: String?,
        val requestId: Long = 0L, val applied: Boolean = false
    ) : ShroudlyEvent()
    data class EngineError(val message: String, val code: Int?) : ShroudlyEvent()
    data object Stopped : ShroudlyEvent()
    data class RawText(val line: String) : ShroudlyEvent()

    companion object {
        private val HOST_KINDS = setOf("bypass", "blocked", "cut", "unreachable", "send_failed")

        fun parseLine(line: String): ShroudlyEvent {
            val trimmed = line.trim()
            if (!trimmed.startsWith("{")) return RawText(trimmed)
            val obj: JsonObject = runCatching { Json.parseToJsonElement(trimmed).jsonObject }.getOrNull()
                ?: return RawText(trimmed)
            fun str(k: String) = obj[k]?.jsonPrimitive?.contentOrNull
            fun lng(k: String) = obj[k]?.jsonPrimitive?.longOrNull ?: 0L
            fun integer(k: String) = obj[k]?.jsonPrimitive?.intOrNull ?: 0
            fun bool(k: String) = obj[k]?.jsonPrimitive?.booleanOrNull ?: false

            return when (val type = str("type") ?: return RawText(trimmed)) {
                "ready" -> Ready(integer("port"), integer("techniques"), integer("pid"))
                "stats" -> Stats(
                    connsTotal = lng("conns_total"),
                    connsActive = lng("conns_active"),
                    bytesUp = lng("bytes_up"),
                    bytesDown = lng("bytes_down"),
                    desync = lng("desync"),
                    tls = lng("tls"),
                    http = lng("http"),
                    probeOk = lng("probe_ok"),
                    probeFail = lng("probe_fail"),
                    blocked = lng("blocked"),
                    udpDesync = lng("udp_desync"),
                    domesticBypass = lng("domestic_bypass"),
                    kernelStalls = lng("kernel_stalls"),
                    forgedRst = lng("forged_rst"),
                    remoteRst = lng("remote_rst"),
                    halfOpenThrottled = lng("half_open_throttled"),
                    detourRouted = lng("detour_routed"),
                    userBlocked = lng("user_blocked")
                )
                "conn" -> ConnRow(
                    ShroudlyDomainConnRow(
                        host = str("host").orEmpty(),
                        route = str("route") ?: "direct",
                        tech = str("tech").orEmpty(),
                        port = integer("port").takeIf { it > 0 } ?: 443,
                        active = integer("active"),
                        conns = lng("conns"),
                        upBytes = lng("up"),
                        downBytes = lng("down"),
                        ageMs = lng("age_ms"),
                        blocked = bool("blocked"),
                        detour = bool("detour") || bool("tor"),
                        only = bool("only"),
                        error = str("err").orEmpty()
                    )
                )
                "conns_end" -> ConnsEnd(
                    count = integer("count"),
                    onlyMode = bool("only_mode")
                )
                "blockcheck" -> BlockCheck(
                    stage = str("stage").orEmpty(),
                    index = integer("index"),
                    total = integer("total"),
                    host = str("host").orEmpty(),
                    ok = bool("ok"),
                    strategy = str("strategy").orEmpty(),
                    rttMs = integer("rtt_ms"),
                    dnsBlocked = bool("dns_blocked"),
                    recommended = str("recommended").orEmpty(),
                    opened = integer("opened"),
                    elapsedMs = lng("elapsed_ms"),
                    echless = bool("echless"),
                    scope = str("scope"),
                    interrupted = bool("interrupted"), requestId = lng("id"), error = str("error")
                )
                "adblock" -> AdblockStatus(bool("on"), lng("entries"), str("error"))
                "adblock_check", "adblock_apply" -> AdblockCheck(
                    bool("ok"), lng("entries"), str("error"), lng("id"), type == "adblock_apply"
                )
                in HOST_KINDS -> HostEvent(
                    kind = type,
                    host = str("host").orEmpty(),
                    strategy = str("strategy").orEmpty(),
                    attempts = integer("attempts"),
                    stage = str("stage"),
                    note = str("note"),
                    raw = bool("raw"),
                    port = integer("port"),
                    scope = str("scope")
                )
                "netdns" -> NetDns(str("host").orEmpty(), str("addr").orEmpty(), str("stage").orEmpty())
                "error" -> EngineError(str("msg") ?: "Engine error ${integer("code")}", obj["code"]?.jsonPrimitive?.intOrNull)
                "stopped" -> Stopped
                else -> RawText(trimmed)
            }
        }
    }
}

/** A late CHECK/APPLY response must never approve a different staged file. */
internal class ShroudlyAdblockRequest(val id: Long, val apply: Boolean) {
    val future = CompletableFuture<ShroudlyEvent.AdblockCheck>()

    fun accept(event: ShroudlyEvent.AdblockCheck): Boolean =
        event.requestId == id && event.applied == apply && future.complete(event)

    fun await(timeoutMs: Long): Long {
        val verdict = try {
            future.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        }
        check(verdict.ok && verdict.entries >= ShroudlyAdBlocker.MIN_DOWNLOADED_RULES) {
            verdict.error ?: "Native AdBlock validation/application failed"
        }
        return verdict.entries
    }
}

/** Orders scope selection and replay on the control pipe. A successful write is
 * not an acknowledgement from native; failures invalidate the marker for retry. */
internal class ShroudlyNetworkReplay {
    private var lastWrittenScope: String? = null

    @Synchronized
    fun reset() { lastWrittenScope = null }

    @Synchronized
    fun enqueue(
        scope: String?,
        refreshCommands: List<String>,
        tls: ShroudlyLearnedStore,
        raw: ShroudlyLearnedStore,
        nowMs: Long,
        writeBatch: (List<String>) -> Boolean
    ): Boolean {
        val token = ShroudlyLearnedStore.normalizeScope(scope)
        val replay = token != lastWrittenScope
        val commands = buildList {
            if (replay) add("NET $token")
            addAll(refreshCommands)
            if (replay) {
                addAll(tls.replayCommands(token, nowMs))
                addAll(raw.replayCommands(token, nowMs))
            }
        }
        if (commands.isNotEmpty() && !writeBatch(commands)) {
            // A prefix (including NET) may already have reached native. Even returning
            // to the previously written scope must therefore resend the entire state.
            lastWrittenScope = null
            return false
        }
        lastWrittenScope = token
        return true
    }
}

/**
 * Persists per-domain / per-IP learned DPI strategies across sessions.
 *
 * Where a technique was learned is part of what is known about it (`L4`,
 * docs/08 §21): the same host can need one technique on an operator's mobile
 * network and another on home Wi-Fi. So a line names its network —
 *
 *     <scope> <host> <technique> <timestamp>
 *
 * with `*` for "no network in particular". Three-field lines are the v1 format,
 * written before any of this existed, and are read as `*`: unscoped knowledge is
 * what every network falls back to, so an old file keeps working everywhere.
 *
 * Replay is where the scope pays off: [replayCommands] sends `LEARN` for the
 * unscoped entries and `LEARNN <scope> ...` for those of the network the
 * session is on, and nothing else — a technique that won on another operator is
 * never even taught to this engine.
 */
class ShroudlyLearnedStore(private val file: File, private val maxEntries: Int = 300) {
    companion object {
        private const val TTL_MS = 30L * 24 * 60 * 60 * 1000L
        const val GLOBAL_SCOPE = "*"
        private val HOST_RE = Regex("^[a-zA-Z0-9.:_-]{1,253}$")
        private val TECH_RE = Regex("^[\\w.:(),=+-]{1,63}$")
        /** The same token the engine accepts: 16 lowercase hex, or `*`. */
        private val SCOPE_RE = Regex("^(\\*|[0-9a-f]{16})$")

        fun isValidScope(scope: String?): Boolean = scope != null && SCOPE_RE.matches(scope)
        fun normalizeScope(scope: String?): String = if (isValidScope(scope)) scope!! else GLOBAL_SCOPE
    }

    data class Entry(val scope: String, val host: String, val technique: String, val ts: Long)

    /** Keyed by `scope NUL host`: the same host may be known twice, once per network. */
    private val entries = LinkedHashMap<String, Entry>()
    // A forgotten item must not be resurrected by already-queued events from this session.
    private val forgotten = HashSet<String>()

    init {
        if (file.isFile) {
            runCatching {
                file.useLines { seq ->
                    seq.forEach { line ->
                        val parts = line.trim().split(' ')
                        val parsed = when (parts.size) {
                            3 -> Triple(GLOBAL_SCOPE, parts[0], parts[1]) to parts[2]
                            4 -> Triple(parts[0], parts[1], parts[2]) to parts[3]
                            else -> null
                        } ?: return@forEach
                        val (key, tsRaw) = parsed
                        val ts = tsRaw.toLongOrNull() ?: return@forEach
                        val scope = normalizeScope(key.first)
                        if (!HOST_RE.matches(key.second) || !TECH_RE.matches(key.third)) return@forEach
                        put(Entry(scope, key.second, key.third, ts))
                    }
                }
            }
        }
    }

    private fun slot(scope: String, host: String) = "$scope\u0000$host"

    private fun put(e: Entry) {
        entries[slot(e.scope, e.host)] = e
    }

    /** Raw provenance must come from native, never from the UI's current network.
     * Ignore legacy/malformed events rather than promote them to global knowledge. */
    fun rememberRawEvent(event: ShroudlyEvent.HostEvent, nowMs: Long = System.currentTimeMillis()) {
        if (!event.raw || event.kind != "bypass" || !isValidScope(event.scope)) return
        remember(event.host, event.strategy, event.scope, nowMs)
    }

    fun rememberTlsEvent(event: ShroudlyEvent.HostEvent, nowMs: Long = System.currentTimeMillis()) {
        if (event.raw || event.kind != "bypass" || !isValidScope(event.scope)) return
        remember(event.host, event.strategy, event.scope, nowMs)
    }

    fun rememberBlockCheckEvent(event: ShroudlyEvent.BlockCheck, nowMs: Long = System.currentTimeMillis()) {
        if (event.stage != "host" || !event.ok || event.interrupted || !isValidScope(event.scope) ||
            event.strategy.isBlank() || event.strategy == "none") return
        remember(event.host, event.strategy, event.scope, nowMs)
    }

    /** Something worked, on [scope] (null or an invalid token means "unknown network"). */
    @Synchronized
    fun remember(
        host: String,
        technique: String,
        scope: String? = null,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (!HOST_RE.matches(host) || !TECH_RE.matches(technique)) return
        val entry = Entry(normalizeScope(scope), host, technique, nowMs)
        if (slot(entry.scope, entry.host) in forgotten) return
        entries.remove(slot(entry.scope, entry.host))
        put(entry)
        val valid = entries.values
            .filter { nowMs - it.ts < TTL_MS && it.ts <= nowMs + 60_000L }
            .sortedBy { it.ts }
            .takeLast(maxEntries)
        entries.clear()
        valid.forEach { put(it) }
        saveToDisk()
    }

    /**
     * What this engine is to be taught: every unscoped entry, plus the ones
     * learned on [scope]. Entries of other networks stay on disk.
     */
    @Synchronized
    fun replayCommands(
        scope: String? = null,
        nowMs: Long = System.currentTimeMillis()
    ): List<String> {
        val current = normalizeScope(scope)
        return entries.values
            .filter { it.scope == GLOBAL_SCOPE || it.scope == current }
            .filter { nowMs - it.ts < TTL_MS && it.ts <= nowMs + 60_000L }
            .sortedBy { it.ts }
            .map { e ->
                val age = maxOf(0L, (nowMs - e.ts) / 1000L)
                if (e.scope == GLOBAL_SCOPE) "LEARN ${e.host} ${e.technique} $age"
                else "LEARNN ${e.scope} ${e.host} ${e.technique} $age"
            }
    }

    @Synchronized
    fun snapshot(): List<Entry> = entries.values.sortedByDescending { it.ts }

    /** Reject stale UI rows; persist before reporting success and fence later events. */
    @Synchronized
    fun forgetIfUnchanged(expected: Entry): Boolean {
        if (!isValidScope(expected.scope) || !HOST_RE.matches(expected.host)) return false
        val key = slot(expected.scope, expected.host)
        if (entries[key] != expected) return false
        entries.remove(key)
        try {
            val parent = file.absoluteFile.parentFile ?: error("No learned store directory")
            check(parent.isDirectory || parent.mkdirs()) { "Cannot create learned store directory" }
            val tmp = File.createTempFile("learned-", ".tmp", parent)
            try {
                val bytes = entries.values.joinToString("\n") { "${it.scope} ${it.host} ${it.technique} ${it.ts}" }.toByteArray(Charsets.UTF_8)
                tmp.outputStream().use { out -> out.write(bytes); out.fd.sync() }
                check(tmp.renameTo(file)) { "Cannot replace learned store" }
            } finally {
                tmp.delete()
            }
            forgotten.add(key)
            return true
        } catch (_: Exception) {
            entries[key] = expected
            return false
        }
    }

    @Synchronized
    fun count(): Int = entries.size

    @Synchronized
    fun countFor(scope: String?): Int {
        val sc = normalizeScope(scope)
        return entries.values.count { it.scope == GLOBAL_SCOPE || it.scope == sc }
    }

    @Synchronized
    fun clear() {
        entries.clear()
        runCatching { file.delete() }
    }

    private fun saveToDisk() {
        runCatching {
            file.parentFile?.mkdirs()
            val body = entries.values.joinToString("\n") { "${it.scope} ${it.host} ${it.technique} ${it.ts}" }
            file.writeText(body)
        }
    }
}

/**
 * Maps blocked/unreachable endpoints to known apps & services (`assets/shroudly/raw-apps.txt` + common domains)
 * so Arena can detect when an app's destination IP is outright censored (requiring an Aether relay tunnel).
 */
class ShroudlyIpBlockDetector(rawAppsLines: List<String>) {
    private data class CidrRange(val service: String, val net: ByteArray, val bits: Int)

    private val ranges = ArrayList<CidrRange>()
    private val domains = ArrayList<Pair<String, String>>()
    private val notifiedServices = HashSet<String>()
    private val seenByKey = HashMap<String, MutableList<Pair<String, Long>>>()
    private var alertScope = ShroudlyLearnedStore.GLOBAL_SCOPE

    init {
        for (raw in rawAppsLines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val sp = line.lastIndexOf(' ')
            if (sp <= 0) continue
            val name = line.substring(0, sp).trim()
            val target = line.substring(sp + 1).trim()
            if (target.startsWith(".")) {
                domains += name to target.lowercase()
                continue
            }
            val slash = target.indexOf('/')
            if (slash <= 0) continue
            val addr = parseLiteral(target.substring(0, slash)) ?: continue
            val bits = target.substring(slash + 1).toIntOrNull() ?: continue
            ranges += CidrRange(name, addr, bits)
        }
        // Enrich with major web services commonly IP-blocked or stateful-DPI-blocked
        listOf(
            "YouTube" to ".youtube.com",
            "YouTube" to ".googlevideo.com",
            "Telegram" to ".telegram.org",
            "Telegram" to ".t.me",
            "Instagram" to ".instagram.com",
            "WhatsApp" to ".whatsapp.net",
            "Discord" to ".discord.com",
            "Discord" to ".discord.gg",
            "X / Twitter" to ".x.com",
            "X / Twitter" to ".twitter.com",
            "Signal" to ".signal.org"
        ).forEach { domains += it }
    }

    fun identifyService(host: String): String? {
        val clean = host.trim().lowercase().removeSuffix(".").removePrefix("[").removeSuffix("]")
        if (clean.isEmpty()) return null
        val ipBytes = parseLiteral(clean)
        if (ipBytes != null) {
            return ranges.firstOrNull { it.net.size == ipBytes.size && prefixMatches(ipBytes, it.net, it.bits) }?.service
        }
        return domains.firstOrNull { (_, suffix) ->
            clean == suffix.removePrefix(".") || clean.endsWith(suffix)
        }?.first
    }

    @Synchronized
    fun resetSession() {
        notifiedServices.clear()
        seenByKey.clear()
    }

    @Synchronized
    fun setNetworkScope(scope: String?) {
        val next = ShroudlyLearnedStore.normalizeScope(scope)
        if (next != alertScope) {
            alertScope = next
            resetSession()
        }
    }

    /** Live events need provenance; the unqualified evaluator remains useful for pure tests. */
    @Synchronized
    fun evaluateScopedHostEvent(
        ev: ShroudlyEvent.HostEvent,
        networkHasTraffic: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ): ShroudlyIpBlockAlert? {
        if (!ShroudlyLearnedStore.isValidScope(ev.scope) ||
            ShroudlyLearnedStore.normalizeScope(ev.scope) != alertScope) return null
        return evaluateHostEvent(ev, networkHasTraffic, nowMs)
    }

    @Synchronized
    fun evaluateHostEvent(
        ev: ShroudlyEvent.HostEvent,
        networkHasTraffic: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ): ShroudlyIpBlockAlert? {
        if (ev.kind != "unreachable" && ev.kind != "blocked") return null
        if (ev.kind == "unreachable" && ev.stage == "dns") return null
        if (ev.kind == "blocked" && ev.note == "silent") return null
        if (!networkHasTraffic) return null

        val service = identifyService(ev.host) ?: ev.host.takeIf { !ev.raw && '.' in it } ?: return null
        val key = "${ev.kind}:$service"
        if (key in notifiedServices) return null

        val endpointLabel = if (ev.port > 0) "${ev.host}:${ev.port}" else ev.host
        val history = seenByKey.getOrPut(key) { ArrayList() }
        history.removeAll { nowMs - it.second > 300_000L }
        val repeatedSame = history.any { it.first == endpointLabel && nowMs - it.second >= 12_000L }
        history += endpointLabel to nowMs
        val distinctCount = history.map { it.first }.distinct().size

        // Trigger alert immediately for web hostname stateful-DPI blocks (`!ev.raw && ev.kind == "blocked"`)
        // or once 2 distinct IPs / repeated IP failure confirms a non-TLS service IP block
        val confirmed = (!ev.raw && ev.kind == "blocked" && ev.attempts >= 2) ||
            distinctCount >= 2 ||
            repeatedSame
        if (!confirmed) return null

        notifiedServices += key
        return ShroudlyIpBlockAlert(
            serviceName = service,
            isIpUnreachable = ev.kind == "unreachable",
            sampleEndpoint = endpointLabel,
            detectedAtMs = nowMs
        )
    }

    private fun parseLiteral(s: String): ByteArray? {
        val isV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(s)
        val isV6 = s.contains(':') && Regex("^[0-9a-fA-F:.]+$").matches(s)
        if (!isV4 && !isV6) return null
        if (isV4 && s.split('.').any { it.toInt() > 255 }) return null
        return runCatching { InetAddress.getByName(s).address }.getOrNull()
    }

    private fun prefixMatches(a: ByteArray, b: ByteArray, bits: Int): Boolean {
        var rem = bits
        var idx = 0
        while (rem > 0 && idx < a.size) {
            val mask = if (rem >= 8) 0xff else ((0xff shl (8 - rem)) and 0xff)
            if ((a[idx].toInt() and mask) != (b[idx].toInt() and mask)) return false
            rem -= 8
            idx++
        }
        return true
    }
}

/**
 * Thread-safe sequence-numbered ring buffer allowing Shroudly logs to stream into Arena's Live Logs UI.
 */
object ShroudlyLogBuffer {
    private const val MAX_ITEMS = 600
    private val seqGen = AtomicLong(500_000L)
    private val items = ArrayDeque<CoreLogItem>()

    @Synchronized
    fun append(level: String, message: String) {
        if (items.size >= MAX_ITEMS) items.removeFirst()
        items.addLast(
            CoreLogItem(
                seq = seqGen.incrementAndGet(),
                tsMs = System.currentTimeMillis(),
                level = level,
                message = message
            )
        )
    }

    @Synchronized
    fun snapshotSince(sinceSeq: Long): Pair<Long, List<CoreLogItem>> {
        val latest = items.lastOrNull()?.seq ?: sinceSeq
        val filtered = items.filter { it.seq > sinceSeq }
        return latest to filtered
    }

    @Synchronized
    fun clear() {
        items.clear()
    }
}

/**
 * Manages one live `shroudly-core` + `MultiRaceDohForwarder` + `AdBlock` session inside `:vpn`.
 */
class ShroudlyEngineSession(
    private val context: Context,
    private val onIpBlockAlert: (ShroudlyIpBlockAlert) -> Unit
) {
    companion object {
        private val adblockRequestIds = AtomicLong(0L)
        private val blockCheckRequestIds = AtomicLong(0L)
        const val DEFAULT_BLOCKCHECK_HOSTS = "www.youtube.com,discord.com,www.cloudflare.com,x.com,www.wikipedia.org"
        const val DEFAULT_FAKE_SNI = "www.wikipedia.org"
        private val DIRECT_DOMAIN_RE = Regex("^[a-z0-9.-]{2,120}$")
        private val DETOUR_CIDR_OR_DOMAIN_RE = Regex("^[a-z0-9.:/_-]{2,128}$")
        private val FAKE_SNI_RE = Regex("^[a-z0-9.*?#-]{3,120}$")
        private val CUSTOM_SPEC_RE = Regex("^[a-zA-Z0-9_(),=+:.-]{3,240}$")
        val MAPPED_RANGES = listOf("198.19.0.0", "198.19.64.0", "198.19.128.0", "198.19.192.0")
        private val mapGeneration = AtomicInteger(0)

        fun cleanDirectDomains(raw: String): List<String> =
            raw.split(',', ';', '\n', '\r', ' ', '\t')
                .map { it.trim().lowercase().removePrefix("*.").removePrefix(".").removeSuffix(".") }
                .filter { it.isNotEmpty() && '.' in it && DIRECT_DOMAIN_RE.matches(it) }
                .distinct()
                .take(24)

        fun cleanRuleDomains(raw: String, limit: Int = 256): List<String> =
            raw.split(',', ';', '\n', '\r', ' ', '\t')
                .map {
                    it.trim().lowercase()
                        .removePrefix("https://").removePrefix("http://")
                        .substringBefore('/')
                        .removePrefix("*.").removePrefix(".").removeSuffix(".")
                }
                .filter { it.isNotEmpty() && '.' in it && DIRECT_DOMAIN_RE.matches(it) }
                .distinct()
                .take(limit)

        fun cleanDetourRules(raw: String, limit: Int = 512): List<String> =
            raw.split(',', ';', '\n', '\r', ' ', '\t')
                .map { token ->
                    var s = token.trim().lowercase()
                        .removePrefix("!").removePrefix("-")
                        .removePrefix("https://").removePrefix("http://")
                        .removePrefix("*.").removePrefix(".").removeSuffix(".")
                    if ('/' in s) {
                        val suffix = s.substringAfter('/')
                        val pfx = suffix.toIntOrNull()
                        if (pfx == null || pfx !in 0..128 || '/' in suffix) {
                            s = s.substringBefore('/')
                        }
                    }
                    s.removeSuffix(".")
                }
                .filter {
                    it.isNotEmpty() &&
                        ('.' in it || ':' in it) &&
                        DETOUR_CIDR_OR_DOMAIN_RE.matches(it)
                }
                .distinct()
                .take(limit)

        fun cleanFakeSni(raw: String): String {
            val clean = raw.trim().lowercase().removePrefix("https://").removePrefix("http://")
                .substringBefore('/').trim()
            if (clean.isEmpty() || '.' !in clean || !FAKE_SNI_RE.matches(clean)) {
                return DEFAULT_FAKE_SNI
            }
            return clean
        }

        fun cleanCustomStrategySpec(raw: String): String? {
            val clean = raw.trim().replace(" ", "")
            if (clean.isEmpty()) return null
            if (!CUSTOM_SPEC_RE.matches(clean)) return null
            return clean
        }

        /** A nonempty malformed custom value must never silently fall back to a preset. */
        fun validateCustomStrategySpec(raw: String): Result<String?> = runCatching {
            val clean = cleanCustomStrategySpec(raw)
            require(raw.isBlank() || clean != null) { "Invalid custom Shroudly strategy format" }
            clean
        }

        /** User-consented public DNS names only; native checks the resolved address again. */
        fun validateCustomBlockCheckHosts(raw: String): Result<List<String>> = runCatching {
            val parts = raw.split(',').map { it.trim().lowercase() }
            require(parts.size in 1..8 && parts.all { it.isNotEmpty() }) { "Enter 1 to 8 comma-separated hostnames" }
            for (host in parts) {
                require(host.length <= 120 && host.contains('.') && host.none { it == ':' }) { "Invalid hostname" }
                val labels = host.split('.')
                require(labels.all { label -> label.length in 1..63 && label.first().isLetterOrDigit() && label.last().isLetterOrDigit() && label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' } }) { "Invalid hostname" }
                require(labels.last().any { it in 'a'..'z' } && labels.last() !in setOf("local", "localhost", "internal", "lan", "home", "test", "invalid", "example")) { "Local or reserved hostname not allowed" }
            }
            require(parts.distinct().size == parts.size) { "Duplicate hostname" }
            parts
        }

        fun nextMappedQuarterRange(): String =
            MAPPED_RANGES[Math.floorMod(mapGeneration.getAndIncrement(), MAPPED_RANGES.size)]

        internal fun buildPhysicalNetworkRoamCommands(wifiModemGuard: Boolean?): List<String> = buildList {
            add("DNS-CLEAR")
            if (wifiModemGuard != null) {
                add("ROUTER-SAFE ${if (wifiModemGuard) 1 else 0}")
                add("MIN-TTL ${if (wifiModemGuard) 2 else 1}")
            }
        }

        fun buildHevYamlForShroudly(
            socksPort: Int,
            mtu: Int = 1350,
            ipv6Tun: Boolean = false,
            udpRelay: Boolean = true,
            mappedRange: String = MAPPED_RANGES[0],
            socksAuth: ShroudlySocksAuth? = null
        ): String {
            val authLines = if (socksAuth != null) {
                "  username: '${socksAuth.user}'\n  password: '${socksAuth.pass}'\n"
            } else {
                ""
            }
            return buildString {
                appendLine("tunnel:")
                appendLine("  name: tun0")
                appendLine("  mtu: $mtu")
                appendLine("  multi-queue: false")
                appendLine("  ipv4: 198.18.0.1")
                if (ipv6Tun) {
                    appendLine("  ipv6: 'fc00::1'")
                }
                appendLine("  icmp: 'reply'")
                appendLine("socks5:")
                appendLine("  port: $socksPort")
                appendLine("  address: 127.0.0.1")
                appendLine("  udp: '${if (udpRelay) "udp" else "tcp"}'")
                append(authLines)
                appendLine("mapdns:")
                appendLine("  address: 198.18.0.2")
                appendLine("  port: 53")
                appendLine("  network: $mappedRange")
                appendLine("  netmask: 255.255.192.0")
                appendLine("  cache-size: 10000")
                appendLine("misc:")
                appendLine("  task-stack-size: 86016")
                appendLine("  connect-timeout: 10000")
                appendLine("  tcp-read-write-timeout: 3600000")
                appendLine("  udp-read-write-timeout: 120000")
                appendLine("  max-session-count: 1600")
                appendLine("  log-level: warn")
            }
        }

        internal fun findFreeLocalPort(
            listenHost: String = "127.0.0.1",
            reservedPorts: Set<Int> = emptySet()
        ): Int {
            val bindAddr = InetAddress.getByName(listenHost)
            repeat(12) {
                val port = ServerSocket().use {
                    it.reuseAddress = false
                    it.bind(InetSocketAddress(bindAddr, 0))
                    it.localPort
                }
                if (port !in reservedPorts) return port
            }
            return ServerSocket().use {
                it.reuseAddress = false
                it.bind(InetSocketAddress(bindAddr, 0))
                it.localPort
            }
        }

        /**
         * LN-05 (`Twiddle`-style JA3/JA4 parity): captures the host OS / Android Conscrypt
         * `ClientHello` record once per process over an ephemeral `127.0.0.1` loopback socket
         * (zero external network packets, ~2ms cost) so C11 `fake.c` templates carry the
         * device's exact cipher list, extension order, GREASE slots, and signature algorithms.
         */
        internal val capturedConscryptClientHelloHex: String? by lazy {
            captureLoopbackClientHelloHex()
        }

        internal fun captureLoopbackClientHelloHex(seedHost: String = "www.wikipedia.org"): String? = runCatching {
            ServerSocket().use { server ->
                server.reuseAddress = false
                server.bind(InetSocketAddress("127.0.0.1", 0))
                server.soTimeout = 400
                val port = server.localPort

                val clientThread = Thread({
                    runCatching {
                        Socket().use { raw ->
                            raw.connect(InetSocketAddress("127.0.0.1", port), 300)
                            raw.soTimeout = 300
                            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                            (factory.createSocket(raw, seedHost, port, true) as SSLSocket).use { ssl ->
                                ssl.useClientMode = true
                                runCatching {
                                    val params = ssl.sslParameters
                                    params.serverNames = listOf(SNIHostName(seedHost))
                                    runCatching { params.applicationProtocols = arrayOf("h2", "http/1.1") }
                                    ssl.sslParameters = params
                                }
                                ssl.startHandshake()
                            }
                        }
                    }
                }, "shroudly-ch-capture").apply {
                    isDaemon = true
                    start()
                }

                try {
                    server.accept().use { accepted ->
                        accepted.soTimeout = 400
                        val input = accepted.getInputStream()
                        val hdr = ByteArray(5)
                        var got = 0
                        while (got < 5) {
                            val r = input.read(hdr, got, 5 - got)
                            if (r <= 0) return@runCatching null
                            got += r
                        }
                        if (hdr[0] != 0x16.toByte() || hdr[1] != 0x03.toByte()) return@runCatching null
                        val recLen = ((hdr[3].toInt() and 0xff) shl 8) or (hdr[4].toInt() and 0xff)
                        if (recLen < 43 || recLen > 2048 - 5) return@runCatching null

                        val full = ByteArray(5 + recLen)
                        System.arraycopy(hdr, 0, full, 0, 5)
                        var bodyGot = 0
                        while (bodyGot < recLen) {
                            val r = input.read(full, 5 + bodyGot, recLen - bodyGot)
                            if (r <= 0) return@runCatching null
                            bodyGot += r
                        }
                        if (full[5] != 0x01.toByte()) return@runCatching null

                        val sb = StringBuilder(full.size * 2)
                        for (b in full) {
                            val v = b.toInt() and 0xff
                            sb.append("0123456789abcdef"[v ushr 4])
                            sb.append("0123456789abcdef"[v and 0x0f])
                        }
                        sb.toString()
                    }
                } finally {
                    runCatching { clientThread.join(250L) }
                }
            }
        }.getOrNull()

        /**
         * Runs a standalone ephemeral C11 `BLOCKCHECK` session when Arena is currently disconnected,
         * persisting all newly learned per-domain strategies into `learned-tls.txt`.
         */
        fun runStandaloneBlockCheck(
            context: Context,
            settings: GlobalSettings,
            pack: ShroudlyBlockCheckPack = settings.shroudlyBlockCheckPack,
            hostsCsv: String = pack.hostsCsv,
            onProgress: (ShroudlyBlockCheckState) -> Unit,
            onSession: (ShroudlyEngineSession?) -> Unit = {},
            isCurrent: () -> Boolean = { true }
        ): Result<ShroudlyBlockCheckState> = runCatching {
            val temp = ShroudlyEngineSession(context.applicationContext) { /* ignore alerts during standalone scan */ }
            onSession(temp)
            try {
                temp.start(
                    listenHost = "127.0.0.1",
                    preferredPort = 0,
                    requireSocksAuth = false,
                    strategy = ShroudlyStrategyPreset.AUTO,
                    dropQuic = true,
                    ipv4Only = settings.shroudlyIpv4Only,
                    preferIpv6 = settings.shroudlyPreferIpv6,
                    dnsMode = settings.shroudlyDnsMode,
                    customDnsServer = settings.shroudlyCustomDnsServer,
                    dnsStrict = settings.shroudlyDnsStrict,
                    adBlockEnabled = false,
                    adBlockAllowRaw = "",
                    smartQuic = false,
                    udpDesync = false,
                    fakeSni = settings.shroudlyFakeSni,
                    fakeTtl = settings.shroudlyFakeTtl,
                    bypassDomesticIr = false,
                    reservedPorts = setOf(settings.socksPort, settings.httpProxyPort, settings.torBindPort, settings.psiphonBindPort)
                ).getOrThrow()
                temp.runBlockCheck(hostsCsv = hostsCsv, pack = pack, onProgress = onProgress, isCurrent = isCurrent).getOrThrow()
            } finally {
                try { temp.stop() } finally { onSession(null) }
            }
        }
    }

    private val shroudlyDir = File(context.filesDir, "shroudly").apply { mkdirs() }
    private val learnedTls = ShroudlyLearnedStore(File(shroudlyDir, "learned-tls.txt"), maxEntries = 300)
    private val learnedRaw = ShroudlyLearnedStore(File(shroudlyDir, "learned-raw.txt"), maxEntries = 100)

    /**
     * The network these connections leave on, as the 16-hex token
     * [NetworkCacheStore.identifyPhysicalNetwork] already derives for the
     * endpoint cache (MCC+MNC on cellular, interface + gateway + resolvers on
     * Wi-Fi — never the SSID). What is learned is remembered per network, and
     * the engine is told which one it is on. `null` means unknown, which is the
     * unscoped memory — exactly what the engine used before `L4`.
     */
    @Volatile
    private var networkScope: String? = null

    private fun readNetworkScope(): String? = runCatching {
        val id = NetworkCacheStore.identifyPhysicalNetwork(context)
        /* The sentinel is a placeholder, not a network: using it would give every offline
         * stretch a scope of its own. */
        if (!NetworkCacheStore.isKnownNetworkHash(id.networkHash)) null
        else id.networkHash.takeIf { ShroudlyLearnedStore.isValidScope(it) }
    }.getOrNull()

    private val networkReplay = ShroudlyNetworkReplay()

    /** Null explicitly means unknown; omitting the argument discovers the current network. */
    fun updateNetworkScope(scope: String? = readNetworkScope()) {
        synchronized(cmdLock) {
            enqueueNetworkState(scope, emptyList())
        }
    }

    // Caller holds cmdLock: local state, replay selection and all writes form one batch.
    private fun enqueueNetworkState(scope: String?, refreshCommands: List<String>) {
        val nextScope = ShroudlyLearnedStore.normalizeScope(scope)
            .takeUnless { it == ShroudlyLearnedStore.GLOBAL_SCOPE }
        if (networkScope != nextScope) {
            pendingBlockCheck.get()?.networkChanged = true
            // New network — clear live cut/bypass observation so MCI never leaks into TCI
            synchronized(observedCutHosts) { observedCutHosts.clear() }
            synchronized(observedBypassHosts) { observedBypassHosts.clear() }
        }
        networkScope = nextScope
        ipBlockDetector.setNetworkScope(nextScope)
        if (!active) return // READY/startup will enqueue the latest state.
        if (!networkReplay.enqueue(networkScope, refreshCommands, learnedTls, learnedRaw,
                System.currentTimeMillis(), ::sendCommands)) {
            ShroudlyLogBuffer.append("WARN", "[Shroudly] Network state was not fully written; replay remains pending")
        }
    }

    private val blockIps: List<String> by lazy { loadAssetLines("shroudly/block-ips.txt") }
    private val defaultSanctionedRules: List<String> by lazy { loadAssetLines("shroudly/sanctioned-domains.txt") }
    private val ipBlockDetector: ShroudlyIpBlockDetector by lazy {
        ShroudlyIpBlockDetector(loadAssetLines("shroudly/raw-apps.txt"))
    }

    private fun stageSanctionedRulesFile(): File? = runCatching {
        if (defaultSanctionedRules.isEmpty()) return null
        shroudlyDir.mkdirs()
        val f = File(shroudlyDir, "sanctioned-domains.txt")
        f.writeText(defaultSanctionedRules.joinToString("\n") + "\n", Charsets.UTF_8)
        f
    }.getOrNull()

    private val dohForwarder = MultiRaceDohForwarder { msg ->
        ShroudlyLogBuffer.append("INFO", "[DoH] $msg")
    }

    private val cmdLock = Any()

    @Volatile
    private var cmdWriter: OutputStreamWriter? = null

    @Volatile
    private var runThread: Thread? = null

    @Volatile
    private var active = false

    @Volatile
    var boundSocksPort: Int = 0
        private set

    @Volatile
    var boundHttpPort: Int = 0
        private set

    @Volatile
    private var httpBridge: ShroudlyHttpProxyBridge? = null

    @Volatile
    var boundDohPort: Int = 0
        private set

    @Volatile
    var sessionAuth: ShroudlySocksAuth? = null
        private set

    @Volatile
    var latestStats = ShroudlyStatsSnapshot()
        private set

    @Volatile
    var latestConns: List<ShroudlyDomainConnRow> = emptyList()
        private set

    @Volatile
    var onlyModeActive: Boolean = false
        private set

    private val pendingConnsAccumulator = ArrayList<ShroudlyDomainConnRow>(128)

    @Volatile
    var lastError: String = ""
        private set

    @Volatile
    private var suppressIpBlockAlerts: Boolean = false

    private val pendingAdblockCheck = AtomicReference<ShroudlyAdblockRequest?>(null)
    private val adblockEpoch = AtomicLong(0L)

    private class PendingBlockCheck(
        val requestId: Long,
        val pack: ShroudlyBlockCheckPack = ShroudlyBlockCheckPack.GENERAL,
        val hostsAccumulator: MutableList<ShroudlyBlockCheckHostResult> = ArrayList(),
        var totalHosts: Int = 5,
        val onProgress: (ShroudlyBlockCheckState) -> Unit,
        val isCurrent: () -> Boolean,
        val doneFuture: CompletableFuture<ShroudlyBlockCheckState> = CompletableFuture(),
        @Volatile var networkChanged: Boolean = false
    )

    private val pendingBlockCheck = AtomicReference<PendingBlockCheck?>(null)

    @Volatile
    private var lastSenseSnapshot: NetworkSenseSnapshot? = null

    /** Called from ArenaVpnService when SmartNetworkSense resolves a fresh snapshot. */
    fun updateSenseSnapshot(sense: NetworkSenseSnapshot?) {
        lastSenseSnapshot = sense
    }

    // Bounded observation of live [CUT]/[DPI Bypass] for auto-fingerprint outside BlockCheck
    private val observedCutHosts = mutableSetOf<String>()
    private val observedBypassHosts = mutableSetOf<String>()

    private fun recordFingerprintFromBlockCheck(state: ShroudlyBlockCheckState, atMs: Long = System.currentTimeMillis()) {
        val scope = ShroudlyLearnedStore.normalizeScope(networkScope)
        if (state.results.isEmpty()) return
        runCatching {
            val sense = lastSenseSnapshot
            val fp = DpiFingerprintBuilder.fromBlockCheck(
                scopeHash = scope,
                results = state.results,
                cutHosts = emptySet(),
                sense = sense,
                pack = state.pack,
                nowMs = atMs
            )
            if (!fp.isEmpty()) {
                DpiFingerprintStore.record(context.filesDir, fp, atMs)
                ArenaFlightRecorder.recordDpiFingerprint(fp, atMs)
            }
        }
    }

    private fun recordFingerprintFromLiveCut(atMs: Long = System.currentTimeMillis()) {
        val scope = ShroudlyLearnedStore.normalizeScope(networkScope)
        // Need at least 2 distinct cut hosts or 1 cut + recent bypass to form a meaningful fingerprint
        if (observedCutHosts.isEmpty()) return
        runCatching {
            val events = mutableListOf<ShroudlyEvent.HostEvent>()
            for (h in observedCutHosts) events += ShroudlyEvent.HostEvent(kind = "cut", host = h, strategy = "", attempts = 1, stage = "stall16k", note = null, raw = false, port = 443, scope = scope)
            for (h in observedBypassHosts) events += ShroudlyEvent.HostEvent(kind = "bypass", host = h, strategy = "unknown", attempts = 1, stage = null, note = null, raw = false, port = 443, scope = scope)
            if (events.isEmpty()) return@runCatching
            val fp = DpiFingerprintBuilder.fromEngineEvents(scopeHash = scope, events = events, sense = lastSenseSnapshot, nowMs = atMs)
            if (!fp.isEmpty() && fp.byteCapDetected) {
                // Only record when a cap is actually suspected — avoids noise from one stray cut
                DpiFingerprintStore.record(context.filesDir, fp, atMs)
                ArenaFlightRecorder.recordDpiFingerprint(fp, atMs)
            }
        }
    }

    val isRunning: Boolean
        get() = active && runThread?.isAlive == true

    /**
     * How many techniques this session is being taught: the unscoped ones plus
     * those learned on the current network. Not the size of the file — an entry
     * learned on another operator is on disk and deliberately not replayed
     * here, so it must not be counted as if the engine knew it (`L4`).
     */
    fun learnedEntries(): List<ShroudlyLearnedEntry> =
        (learnedTls.snapshot().map { ShroudlyLearnedEntry("TLS", it.scope, it.host, it.technique, it.ts) } +
            learnedRaw.snapshot().map { ShroudlyLearnedEntry("RAW", it.scope, it.host, it.technique, it.ts) })
            .sortedByDescending { it.timestampMs }

    /** Removes persisted knowledge for this live session; native memory needs a reconnect. */
    fun forgetLearned(entry: ShroudlyLearnedEntry): Boolean {
        if (!isRunning) return false
        val store = when (entry.kind) { "TLS" -> learnedTls; "RAW" -> learnedRaw; else -> return false }
        return store.forgetIfUnchanged(ShroudlyLearnedStore.Entry(entry.scope, entry.host, entry.technique, entry.timestampMs))
    }

    fun learnedCount(): Int =
        learnedTls.countFor(networkScope) + learnedRaw.countFor(networkScope)

    /** What the log calls the current network: the token, or `*` when unknown. */
    private fun scopeLabel(): String = networkScope ?: ShroudlyLearnedStore.GLOBAL_SCOPE

    fun activeDnsSummary(): String = dohForwarder.activeSummary()

    fun setStandbyMode(standby: Boolean) {
        dohForwarder.setStandbyMode(standby)
    }

    /**
     * `BUG-2026-256`: propagates `StandbyTickPlan.pauseDohWarmProbes`, which until now had no
     * consumer anywhere in the app. Pausing it stops the 120 s background DoH warm query from
     * reaching the household modem while the screen is off.
     */
    fun setWarmProbesPaused(paused: Boolean) {
        dohForwarder.setWarmProbesPaused(paused)
    }

    @Volatile
    private var lastAppliedRoamScope: String? = null

    @Volatile
    private var lastAppliedWifiGuard: Boolean? = null

    @Volatile
    private var lastAppliedIpv4Only: Boolean? = null

    fun onPhysicalNetworkChanged(
        wifiModemGuard: Boolean? = null,
        scope: String? = readNetworkScope(),
        ipv4Only: Boolean? = null
    ) {
        val normalizedNext = ShroudlyLearnedStore.normalizeScope(scope)
            .takeUnless { it == ShroudlyLearnedStore.GLOBAL_SCOPE }
        synchronized(cmdLock) {
            if (active &&
                normalizedNext != null &&
                normalizedNext == lastAppliedRoamScope &&
                (wifiModemGuard == null || wifiModemGuard == lastAppliedWifiGuard) &&
                (ipv4Only == null || ipv4Only == lastAppliedIpv4Only)
            ) {
                // Signal-bar / bandwidth fluctuation on the exact same physical network:
                // do NOT wipe the DoH cache or interrupt active C11 Auto-Probe ladders!
                return
            }
            if (wifiModemGuard != null) {
                dohForwarder.wifiModemGuard = wifiModemGuard
                lastAppliedWifiGuard = wifiModemGuard
            }
            if (ipv4Only != null) {
                dohForwarder.ipv4Only = ipv4Only
                lastAppliedIpv4Only = ipv4Only
            }
            lastAppliedRoamScope = normalizedNext
            dohForwarder.onNetworkChanged()
            enqueueNetworkState(scope, buildPhysicalNetworkRoamCommands(wifiModemGuard))
        }
        ipBlockDetector.resetSession()
        ShroudlyLogBuffer.append(
            "INFO",
            "[Shroudly] Physical network changed — net-scope=${scopeLabel()}, learned=${learnedCount()}, router-safe=${wifiModemGuard ?: "unchanged"}, v4only=${ipv4Only ?: "unchanged"}"
        )
    }

    fun start(
        listenHost: String,
        preferredPort: Int,
        requireSocksAuth: Boolean,
        strategy: ShroudlyStrategyPreset,
        dropQuic: Boolean,
        ipv4Only: Boolean,
        dnsMode: ShroudlyDnsMode,
        customDnsServer: String,
        dnsStrict: Boolean,
        adBlockEnabled: Boolean,
        adBlockAllowRaw: String,
        customStrategySpec: String = "",
        smartQuic: Boolean = true,
        udpDesync: Boolean = true,
        udpFakeTtl: Int = 3,
        udpFakeRepeats: Int = 2,
        fakeSni: String = DEFAULT_FAKE_SNI,
        fakeTtl: Int = 5,
        bypassDomesticIr: Boolean = true,
        directDomainsRaw: String = "",
        chainTarget: ShroudlyChainTarget = ShroudlyChainTarget.DirectDesync,
        reservedPorts: Set<Int> = emptySet(),
        wifiModemGuard: Boolean = false,
        dataSaverEnabled: Boolean = false,
        httpProxyPort: Int = 0,
        preferIpv6: Boolean = false,
        detourSocksEndpoint: String = "",
        detourSocksAuth: ShroudlySocksAuth? = null,
        detourBlackhole: Boolean = true,
        cutNoreplyMs: Int = 0,
        preloadDetourRules: Boolean = false,
        useDefaultSanctionedList: Boolean = false,
        detourDomainsRaw: String = "",
        undetourDomainsRaw: String = "",
        blockedDomainsRaw: String = "",
        onlyModeEnabled: Boolean = false,
        onlyDomainsRaw: String = ""
    ): Result<Int> = runCatching {
        val validatedCustomSpec = validateCustomStrategySpec(customStrategySpec).getOrThrow()
        suppressIpBlockAlerts = chainTarget !is ShroudlyChainTarget.DirectDesync
        // `BUG-2026-253`: never trust the caller to remember the CPE guard. Seven of the eighteen
        // call sites had silently drifted to the default `false`, so a home-Wi-Fi run could start
        // the full 2048-connection / 48-extra-leg budget. Resolution is fail-safe (unknown
        // transport ⇒ guard on) and is a single definition in `NetworkPolicyManager`.
        val effectiveWifiGuard = wifiModemGuard || NetworkPolicyManager.cachedWifiGuard(
            context = context,
            settings = null,
            netIdentity = null
        )
        if (effectiveWifiGuard && !wifiModemGuard) {
            ShroudlyLogBuffer.append(
                "INFO",
                "[CPE-GUARD] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.CPE_GUARD_AUTO} " +
                    "caller omitted the guard; applying --router-safe from live network policy"
            )
        }
        dohForwarder.wifiModemGuard = effectiveWifiGuard
        dohForwarder.ipv4Only = ipv4Only
        dohForwarder.dataSaverEnabled = dataSaverEnabled
        lastAppliedWifiGuard = effectiveWifiGuard
        lastAppliedIpv4Only = ipv4Only
        ShroudlyNative.ensureLoaded(context).getOrThrow()
        val busyWaitDeadline = System.currentTimeMillis() + 2_500L
        while (ShroudlyNative.nativeIsBusy() && System.currentTimeMillis() < busyWaitDeadline) {
            Thread.sleep(25L)
        }
        if (ShroudlyNative.nativeIsBusy()) {
            error("Previous Shroudly native thread is still shutting down")
        }

        // Configure & start local Anti-Poisoning Multi-Race DoH Forwarder
        val customSpec = ShroudlyCustomDnsSpec.parseConfigured(dnsMode, customDnsServer).getOrThrow()
        dohForwarder.configureCustomDns(customSpec, strict = dnsStrict && customSpec != null)
        val dohPort = dohForwarder.start(0)
        boundDohPort = dohPort

        try {
            val effectiveReserved = if (httpProxyPort > 0 && httpProxyPort != preferredPort) {
                reservedPorts + httpProxyPort
            } else {
                reservedPorts
            }
            // Bind target SOCKS5/HTTP port (fall back to ephemeral free port when preferredPort is 0, reserved, or taken)
            val targetPort = if (
                preferredPort !in effectiveReserved &&
                isPortAvailable(listenHost, preferredPort)
            ) {
                preferredPort
            } else {
                findFreeLocalPort(listenHost, effectiveReserved)
            }

            val authObj = if (requireSocksAuth) {
                val a = ShroudlySocksAuth.random()
                val authFile = File(shroudlyDir, "socks-auth.secret")
                a.writeSecureFile(authFile)
                a
            } else {
                null
            }
            sessionAuth = authObj

            val allowDomains = ShroudlyAdBlocker.cleanAllowDomains(adBlockAllowRaw)
            val adBlockFile = if (adBlockEnabled && ShroudlyAdBlocker.hasReadyList(context)) {
                ShroudlyAdBlocker.activeListFile(context)
            } else {
                null
            }

            val effectiveSpec = validatedCustomSpec ?: strategy.spec
            val directDomains = buildSet {
                addAll(cleanDirectDomains(directDomainsRaw))
                if (dataSaverEnabled) addAll(com.arena.vpn.model.IranDirectData.directBypassDomains)
            }
            val clampedUdpTtl = udpFakeTtl.coerceIn(if (effectiveWifiGuard) 2 else 1, 8)
            val clampedUdpRepeats = if (effectiveWifiGuard) 1 else udpFakeRepeats.coerceIn(1, 6)
            val sanitizedFakeSni = cleanFakeSni(fakeSni)
            val clampedFakeTtl = fakeTtl.coerceIn(if (effectiveWifiGuard) 3 else 2, 12)
            lastAppliedWifiGuard = effectiveWifiGuard

            val args = buildList {
                add("--listen"); add(listenHost)
                add("--port"); add(targetPort.toString())
                add("--strategy"); add(effectiveSpec)
                if (strategy.autoProbe && validatedCustomSpec == null) add("--auto")
                add("--fake-sni"); add(sanitizedFakeSni)
                add("--fake-ttl"); add(clampedFakeTtl.toString())
                capturedConscryptClientHelloHex?.let { chHex ->
                    add("--fake-tls-hex"); add(chHex)
                }
                if (effectiveWifiGuard) {
                    add("--router-safe")
                    add("--min-ttl"); add("2")
                }
                add("--doh")
                add("--doh-port"); add(dohPort.toString())
                if (dnsStrict && customSpec != null) add("--dns-strict")
                if (authObj != null) {
                    add(ShroudlySocksAuth.OPTION)
                    add(File(shroudlyDir, "socks-auth.secret").absolutePath)
                }
                add("--fake-net"); add("198.18.0.0/15")
                if (networkScope == null) networkScope = readNetworkScope()
                // Prime sense from cache so BlockCheck fingerprint has quic/cpe context even before the first live probe
                if (lastSenseSnapshot == null) {
                    lastSenseSnapshot = runCatching {
                        val id = NetworkCacheStore.identifyPhysicalNetwork(context)
                        NetworkCacheStore.slotFor(context.filesDir, id)?.lastSense
                    }.getOrNull()
                }
                lastAppliedRoamScope = networkScope
                ipBlockDetector.setNetworkScope(networkScope)
                networkScope?.let { scope ->
                    add("--net-scope"); add(scope)
                }
                for (bip in blockIps) {
                    add("--block-ip"); add(bip)
                }
                if (dropQuic) add("--drop-quic")
                else if (smartQuic) add("--smart-quic")
                if (udpDesync) {
                    add("--udp-desync")
                    add("--udp-fake-ttl"); add(clampedUdpTtl.toString())
                    add("--udp-fake-repeats"); add(clampedUdpRepeats.toString())
                }
                if (bypassDomesticIr) add("--bypass-ir")
                for (dd in directDomains) {
                    add("--direct"); add(dd)
                }
                if (ipv4Only) {
                    add("--ipv4-only")
                } else if (preferIpv6) {
                    add("--ipv6") // Prefer AAAA first, with IPv4 Happy-Eyeballs fallback
                }
                // When neither `--ipv4-only` nor `--ipv6` is passed (`DUAL_PREFER_V4` / `DUAL_HAPPY_EYEBALLS`),
                // Shroudly's C11 `dial_ex` tries fast IPv4 first and automatically falls back to IPv6 Happy Eyeballs!
                if (adBlockFile != null) {
                    add("--adblock"); add(adBlockFile.absolutePath)
                    for (dom in allowDomains) {
                        add("--allow"); add(dom)
                    }
                }
                val cleanDetourEndpoint = detourSocksEndpoint.trim()
                if (cleanDetourEndpoint.isNotEmpty()) {
                    add("--detour-socks"); add(cleanDetourEndpoint)
                    if (detourSocksAuth != null) {
                        add("--detour-auth")
                        add("${detourSocksAuth.user}:${detourSocksAuth.pass}")
                    }
                    if (!detourBlackhole) {
                        add("--no-detour-blackhole")
                    }
                }
                // The engine's own default is 10 s; a host may ask for the measured
                // 2 s. Out-of-range values are clamped by the engine, so the flag is
                // only appended for a value that is meant.
                if (cutNoreplyMs in 1500..30000) {
                    add("--cut-noreply-ms"); add(cutNoreplyMs.toString())
                }
                if (cleanDetourEndpoint.isNotEmpty() || preloadDetourRules) {
                    if (useDefaultSanctionedList) {
                        stageSanctionedRulesFile()?.let { sf ->
                            add("--detour-file"); add(sf.absolutePath)
                        }
                    }
                    for (item in cleanDetourRules(detourDomainsRaw)) {
                        add("--detour"); add(item)
                    }
                    for (item in cleanDetourRules(undetourDomainsRaw)) {
                        add("--detour"); add("!$item")
                    }
                }
                for (dom in cleanRuleDomains(blockedDomainsRaw)) {
                    add("--block"); add(dom)
                }
                val cleanOnlyList = cleanRuleDomains(onlyDomainsRaw)
                for (dom in cleanOnlyList) {
                    add("--only"); add(dom)
                }
                if (onlyModeEnabled) {
                    add("--only-mode")
                }
            }
            onlyModeActive = onlyModeEnabled
            latestConns = emptyList()
            synchronized(pendingConnsAccumulator) { pendingConnsAccumulator.clear() }

            val cmdPipe = ParcelFileDescriptor.createPipe()
            var evPipe: Array<ParcelFileDescriptor>? = null
            var cmdReadDetached = false
            var cmdWriteAdopted = false
            var evReadAdopted = false
            var evWriteDetached = false
            val readyLatch = CountDownLatch(1)
            val readyPort = AtomicInteger(-1)

            try {
                val createdEvPipe = ParcelFileDescriptor.createPipe()
                evPipe = createdEvPipe

                val writerStream = ParcelFileDescriptor.AutoCloseOutputStream(cmdPipe[1])
                cmdWriteAdopted = true
                synchronized(cmdLock) {
                    adblockEpoch.incrementAndGet()
                    cmdWriter = OutputStreamWriter(writerStream, Charsets.UTF_8)
                    networkReplay.reset()
                }

                active = true
                ipBlockDetector.resetSession()

                val readerStream = ParcelFileDescriptor.AutoCloseInputStream(createdEvPipe[0])
                evReadAdopted = true

                // Reader thread for engine JSON events
                Thread({
                    try {
                        readerStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                            lines.forEach { rawLine ->
                                val ev = ShroudlyEvent.parseLine(rawLine)
                                handleEngineEvent(ev, readyPort, readyLatch)
                            }
                        }
                    } catch (_: Exception) {
                    } finally {
                        runCatching { readerStream.close() }
                        readyLatch.countDown()
                    }
                }, "shroudly-events").apply {
                    isDaemon = true
                    try {
                        start()
                    } catch (t: Throwable) {
                        runCatching { readerStream.close() }
                        throw t
                    }
                }

                val cmdFdNative = cmdPipe[0].detachFd()
                cmdReadDetached = true
                val evFdNative = createdEvPipe[1].detachFd()
                evWriteDetached = true
                val argArray = args.toTypedArray()

                val engineThread = Thread({
                    val rc = ShroudlyNative.nativeRun(argArray, cmdFdNative, evFdNative)
                    if (active && rc != 0) {
                        lastError = "shroudly-core exited with code $rc"
                        ShroudlyLogBuffer.append("ERROR", "[Shroudly] Engine exited with code $rc")
                    }
                    active = false
                }, "shroudly-core-main").apply {
                    isDaemon = true
                    try {
                        start()
                    } catch (t: Throwable) {
                        runCatching { ParcelFileDescriptor.adoptFd(cmdFdNative).close() }
                        runCatching { ParcelFileDescriptor.adoptFd(evFdNative).close() }
                        throw t
                    }
                }
                runThread = engineThread
            } catch (t: Throwable) {
                active = false
                if (!cmdReadDetached) runCatching { cmdPipe[0].close() }
                if (!cmdWriteAdopted) runCatching { cmdPipe[1].close() }
                evPipe?.let { ep ->
                    if (!evReadAdopted) runCatching { ep[0].close() }
                    if (!evWriteDetached) runCatching { ep[1].close() }
                }
                synchronized(cmdLock) {
                    runCatching { cmdWriter?.close() }
                    cmdWriter = null
                }
                throw t
            }

            val startedInTime = readyLatch.await(6_000L, TimeUnit.MILLISECONDS)
            val finalPort = readyPort.get()
            if (!startedInTime || finalPort <= 0) {
                val reason = lastError.ifBlank { "Timed out waiting for shroudly-core ready event" }
                error(reason)
            }

            boundSocksPort = finalPort
            dohForwarder.socksPort = finalPort
            dohForwarder.socksAuth = authObj

            if (httpProxyPort > 0 && httpProxyPort != finalPort) {
                val bridge = ShroudlyHttpProxyBridge(
                    listenHost = listenHost,
                    preferredHttpPort = httpProxyPort,
                    targetSocksPort = finalPort,
                    socksAuth = authObj
                )
                val boundHttp = bridge.start(allowEphemeralFallback = true)
                if (boundHttp > 0) {
                    httpBridge = bridge
                    boundHttpPort = boundHttp
                } else {
                    bridge.stop()
                }
            }

            // Also repairs a scope change that arrived while startup had no command writer.
            synchronized(cmdLock) {
                enqueueNetworkState(networkScope, emptyList())
            }

            val chainLabel = when (chainTarget) {
                is ShroudlyChainTarget.DirectDesync -> "Direct Serverless Anti-DPI"
                is ShroudlyChainTarget.WarpRelay -> if (chainTarget.identityPath.startsWith("vless")) {
                    "Chain -> VLESS (${chainTarget.endpoint})"
                } else {
                    "Chain -> WARP (${chainTarget.endpoint})"
                }
                is ShroudlyChainTarget.GephRelay -> "Chain -> Geph5 (127.0.0.1:${chainTarget.localSocksPort})"
                is ShroudlyChainTarget.PsiphonRelay -> "Chain -> Psiphon (127.0.0.1:${chainTarget.localSocksPort})"
                is ShroudlyChainTarget.TorRelay -> "Chain -> Tor (127.0.0.1:${chainTarget.localSocksPort})"
            }
            ShroudlyLogBuffer.append(
                "INFO",
                "[Shroudly] Ready on $listenHost:$finalPort ($chainLabel, strategy=${strategy.name}, DoH=127.0.0.1:$dohPort, net-scope=${scopeLabel()}, learned=${learnedCount()})"
            )

            // Background AdBlock list bootstrap / weekly refresh if enabled
            if (adBlockEnabled && ShroudlyAdBlocker.needsRefresh(context)) {
                val refreshEpoch = adblockEpoch.get()
                Thread({
                    refreshAndApplyAdBlockList(allowDomains, refreshEpoch)
                }, "shroudly-adblock-sync").apply {
                    isDaemon = true
                    start()
                }
            }

            finalPort
        } catch (t: Throwable) {
            stop()
            throw t
        }
    }

    fun invalidatePendingBlockCheck() {
        synchronized(cmdLock) { pendingBlockCheck.get()?.networkChanged = true }
    }

    fun requestStatsTick() {
        if (isRunning) {
            sendCommand("STATS")
        }
    }

    fun requestConnsTick() {
        if (isRunning) {
            sendCommand("CONNS")
        }
    }

    fun updateDetourSocks(
        endpoint: String,
        auth: ShroudlySocksAuth? = null,
        blackholeFallback: Boolean = true
    ): Boolean {
        if (!isRunning) return false
        val clean = endpoint.trim()
        if (clean.isEmpty() || clean.equals("off", ignoreCase = true)) {
            return sendCommand("DETOUR-SOCKS off")
        }
        val parts = buildList {
            add("DETOUR-SOCKS")
            add(clean)
            if (auth != null) add("${auth.user}:${auth.pass}")
            if (!blackholeFallback) add("noblackhole")
        }
        return sendCommand(parts.joinToString(" "))
    }

    fun setDomainDetour(hostOrCidr: String, enabled: Boolean): Boolean {
        if (!isRunning) return false
        val clean = cleanDetourRules(hostOrCidr, limit = 1).firstOrNull() ?: return false
        val verb = if (enabled) "DETOUR" else "UNDETOUR"
        return sendCommands(listOf("$verb $clean", "CONNS"))
    }

    fun setDomainBlocked(host: String, blocked: Boolean): Boolean {
        if (!isRunning) return false
        val clean = cleanRuleDomains(host, limit = 1).firstOrNull() ?: return false
        val verb = if (blocked) "BLOCK" else "UNBLOCK"
        return sendCommands(listOf("$verb $clean", "CONNS"))
    }

    fun setDomainOnly(host: String, included: Boolean): Boolean {
        if (!isRunning) return false
        val clean = cleanRuleDomains(host, limit = 1).firstOrNull() ?: return false
        val verb = if (included) "ONLY" else "UNONLY"
        return sendCommands(listOf("$verb $clean", "CONNS"))
    }

    fun setOnlyMode(enabled: Boolean): Boolean {
        if (!isRunning) return false
        onlyModeActive = enabled
        return sendCommands(listOf("ONLY-MODE ${if (enabled) "on" else "off"}", "CONNS"))
    }

    fun syncDomainRules(
        detourActive: Boolean,
        useDefaultSanctionedList: Boolean,
        detourDomainsRaw: String,
        undetourDomainsRaw: String,
        blockedDomainsRaw: String,
        onlyModeEnabled: Boolean,
        onlyDomainsRaw: String
    ): Boolean {
        if (!isRunning) return false
        val cmds = buildList {
            add("DETOUR-CLEAR")
            if (detourActive) {
                if (useDefaultSanctionedList) {
                    stageSanctionedRulesFile()?.let { sf ->
                        add("DETOUR-FILE ${sf.absolutePath}")
                    }
                }
                for (item in cleanDetourRules(detourDomainsRaw)) {
                    add("DETOUR $item")
                }
                for (item in cleanDetourRules(undetourDomainsRaw)) {
                    add("UNDETOUR $item")
                }
            }
            add("BLOCK-CLEAR")
            for (dom in cleanRuleDomains(blockedDomainsRaw)) {
                add("BLOCK $dom")
            }
            add("ONLY-CLEAR")
            for (dom in cleanRuleDomains(onlyDomainsRaw)) {
                add("ONLY $dom")
            }
            add("ONLY-MODE ${if (onlyModeEnabled) "on" else "off"}")
            add("CONNS")
        }
        onlyModeActive = onlyModeEnabled
        return sendCommands(cmds)
    }

    fun runBlockCheck(
        hostsCsv: String = DEFAULT_BLOCKCHECK_HOSTS,
        pack: ShroudlyBlockCheckPack = ShroudlyBlockCheckPack.GENERAL,
        onProgress: (ShroudlyBlockCheckState) -> Unit,
        isCurrent: () -> Boolean = { true }
    ): Result<ShroudlyBlockCheckState> = runCatching {
        check(isCurrent()) { "BlockCheck network changed before start" }
        if (!isRunning) error("Shroudly engine is not running")
        val sanitizedHosts = hostsCsv.split(',')
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && DIRECT_DOMAIN_RE.matches(it) }
            .take(8)
            .ifEmpty { DEFAULT_BLOCKCHECK_HOSTS.split(',') }
        val tracker = PendingBlockCheck(
            requestId = blockCheckRequestIds.incrementAndGet(),
            pack = pack,
            totalHosts = sanitizedHosts.size,
            onProgress = onProgress,
            isCurrent = isCurrent
        )
        try {
            onProgress(ShroudlyBlockCheckState(running = true, pack = pack, totalHosts = sanitizedHosts.size))
            synchronized(cmdLock) {
                check(isRunning) { "Shroudly engine stopped before BlockCheck" }
                check(pendingBlockCheck.compareAndSet(null, tracker)) { "BlockCheck is already running" }
                check(sendCommand("BLOCKCHECK-ID ${tracker.requestId} ${sanitizedHosts.joinToString(",")}")) {
                    "Could not send BLOCKCHECK command to engine"
                }
            }
            try {
                tracker.doneFuture.get(40_000L, TimeUnit.MILLISECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: java.util.concurrent.TimeoutException) {
                error("BlockCheck result timed out; no recommendation applied")
            }
        } finally {
            pendingBlockCheck.compareAndSet(tracker, null)
        }
    }

    private fun requireAdblockUpdateCurrent(epoch: Long, live: Boolean) {
        check(adblockEpoch.get() == epoch && !Thread.currentThread().isInterrupted && isRunning == live) {
            "AdBlock update canceled by session change"
        }
    }

    private fun awaitAdblockRequest(staged: File, apply: Boolean, epoch: Long): Long {
        val request = ShroudlyAdblockRequest(adblockRequestIds.incrementAndGet(), apply)
        try {
            synchronized(cmdLock) {
                requireAdblockUpdateCurrent(epoch, true)
                check(pendingAdblockCheck.compareAndSet(null, request)) { "AdBlock request already pending" }
                val verb = if (apply) "ADBLOCK-APPLY-ID" else "ADBLOCK-CHECK-ID"
                check(sendCommand("$verb ${request.id} ${staged.absolutePath}")) { "Could not send AdBlock request" }
            }
            // Timeout, stop and exceptional completion are failures, never permission to promote.
            return try {
                request.await(15_000L)
            } catch (e: java.util.concurrent.TimeoutException) {
                error(if (apply) "Native AdBlock apply status unknown after timeout; file not promoted"
                      else "Native AdBlock validation timed out; file not promoted")
            }
        } finally {
            pendingAdblockCheck.compareAndSet(request, null)
        }
    }

    fun refreshAndApplyAdBlockList(allowDomains: List<String>): Result<Long> =
        refreshAndApplyAdBlockList(allowDomains, null)

    private fun refreshAndApplyAdBlockList(allowDomains: List<String>, expectedEpoch: Long?): Result<Long> = runCatching {
        ShroudlyAdBlocker.withExclusiveUpdate {
            val (epoch, live) = synchronized(cmdLock) { adblockEpoch.get() to isRunning }
            check(expectedEpoch == null || (expectedEpoch == epoch && live)) { "AdBlock bootstrap belongs to an old session" }
            var staged: File? = null
            try {
                val candidate = ShroudlyAdBlocker.downloadToStaging(
                    context = context, socksPort = boundSocksPort, auth = sessionAuth,
                    httpProxyPort = boundHttpPort,
                    isCancelled = { adblockEpoch.get() != epoch }
                ).getOrThrow()
                staged = candidate
                requireAdblockUpdateCurrent(epoch, live)
                val count = if (live) {
                    awaitAdblockRequest(candidate, false, epoch)
                    awaitAdblockRequest(candidate, true, epoch)
                } else {
                    // Offline refresh validates with the local matcher, not approximate line counts.
                    ShroudlyAdBlocker.validateStagingLocally(candidate)
                }
                synchronized(cmdLock) {
                    requireAdblockUpdateCurrent(epoch, live)
                    if (live) {
                        val cleanAllow = ShroudlyAdBlocker.cleanAllowDomains(allowDomains.joinToString("\n"))
                        check(sendCommands(listOf("ALLOW-CLEAR") + cleanAllow.map { "ALLOW $it" })) {
                            "Could not write AdBlock allowlist"
                        }
                    }
                    try {
                        ShroudlyAdBlocker.promoteStagingToActive(context, candidate)
                    } catch (e: Exception) {
                        throw IllegalStateException(
                            if (live) "Native AdBlock list applied but persistence failed; previous disk file retained"
                            else "AdBlock persistence failed; previous disk file retained", e
                        )
                    }
                    if (live) {
                        ShroudlyAdBlocker.recordVerifiedEntries(context, count)
                        latestStats = latestStats.copy(adBlockRules = count)
                    } else ShroudlyAdBlocker.clearVerifiedEntries(context)
                }
                count
            } finally {
                staged?.delete() // only this operation's candidate; never another update's staging
            }
        }
    }

    fun stop() {
        synchronized(cmdLock) {
            adblockEpoch.incrementAndGet()
            active = false
            pendingAdblockCheck.getAndSet(null)?.future?.completeExceptionally(
                IllegalStateException("Shroudly engine stopped")
            )
        }
        pendingBlockCheck.getAndSet(null)?.doneFuture?.completeExceptionally(
            IllegalStateException("Shroudly engine stopped")
        )
        sendCommand("STOP")
        synchronized(cmdLock) {
            runCatching { cmdWriter?.close() }
            cmdWriter = null
        }
        val t = runThread
        if (t != null && t !== Thread.currentThread()) {
            runCatching { t.join(4_000L) }
        }
        val nativeStillBusy = runCatching { ShroudlyNative.nativeIsBusy() }.getOrDefault(t?.isAlive == true)
        if (nativeStillBusy) {
            ShroudlyLogBuffer.append(
                "WARN",
                "[Shroudly] Stop requested but native workers are still draining; a new session is blocked until they exit"
            )
        }
        runThread = null
        httpBridge?.stop()
        httpBridge = null
        dohForwarder.stop()
        boundSocksPort = 0
        boundHttpPort = 0
        boundDohPort = 0
        runCatching { File(shroudlyDir, "socks-auth.secret").delete() }
        sessionAuth = null
    }

    private fun sendCommand(cmd: String): Boolean = sendCommands(listOf(cmd))

    private fun sendCommands(commands: List<String>): Boolean {
        // Validate the entire batch before writing any prefix.
        if (commands.any { '\n' in it || '\r' in it }) return false
        synchronized(cmdLock) {
            val w = cmdWriter ?: return false
            return try {
                for (cmd in commands) w.write("$cmd\n")
                w.flush()
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    private fun handleEngineEvent(
        ev: ShroudlyEvent,
        readyPort: AtomicInteger,
        readyLatch: CountDownLatch
    ) {
        when (ev) {
            is ShroudlyEvent.Ready -> {
                readyPort.set(ev.port)
                readyLatch.countDown()
            }
            is ShroudlyEvent.Stats -> {
                latestStats = latestStats.copy(
                    connsTotal = ev.connsTotal,
                    connsActive = ev.connsActive,
                    bytesUp = ev.bytesUp,
                    bytesDown = ev.bytesDown,
                    desyncApplied = ev.desync,
                    udpDesyncApplied = ev.udpDesync,
                    domesticBypassed = ev.domesticBypass,
                    tlsSeen = ev.tls,
                    httpSeen = ev.http,
                    probeOk = ev.probeOk,
                    probeFail = ev.probeFail,
                    adBlocked = ev.blocked,
                    kernelStalls = ev.kernelStalls,
                    forgedRst = ev.forgedRst,
                    remoteRst = ev.remoteRst,
                    halfOpenThrottled = ev.halfOpenThrottled,
                    detourRouted = ev.detourRouted,
                    userBlocked = ev.userBlocked
                )
            }
            is ShroudlyEvent.ConnRow -> {
                synchronized(pendingConnsAccumulator) {
                    if (pendingConnsAccumulator.size < 256) {
                        pendingConnsAccumulator.add(ev.row)
                    }
                }
            }
            is ShroudlyEvent.ConnsEnd -> {
                val snap = synchronized(pendingConnsAccumulator) {
                    val copy = pendingConnsAccumulator.toList()
                    pendingConnsAccumulator.clear()
                    copy
                }
                onlyModeActive = ev.onlyMode
                latestConns = snap
            }
            is ShroudlyEvent.BlockCheck -> {
                val tracker = pendingBlockCheck.get()
                if (!isRunning || tracker == null || !ev.belongsToRequest(tracker.requestId)) return
                when (ev.stage) {
                    "start" -> {
                        if (ev.total > 0) {
                            tracker.totalHosts = ev.total
                            tracker.onProgress(
                                ShroudlyBlockCheckState(
                                    running = true,
                                    pack = tracker.pack,
                                    totalHosts = ev.total
                                )
                            )
                        }
                    }
                    "host" -> {
                        synchronized(cmdLock) {
                            if (!tracker.networkChanged && tracker.isCurrent() && ShroudlyLearnedStore.isValidScope(ev.scope) &&
                                ShroudlyLearnedStore.normalizeScope(ev.scope) == ShroudlyLearnedStore.normalizeScope(networkScope)) {
                                learnedTls.rememberBlockCheckEvent(ev)
                            }
                        }
                        ShroudlyLogBuffer.append(
                            if (ev.ok) "INFO" else "WARN",
                            "[BlockCheck] ${ev.host} -> ${if (ev.ok) "${ev.strategy} (${ev.rttMs}ms)" else "blocked"}"
                        )
                        synchronized(tracker.hostsAccumulator) {
                            tracker.hostsAccumulator += ShroudlyBlockCheckHostResult(
                                host = ev.host,
                                ok = ev.ok,
                                strategy = ev.strategy,
                                rttMs = ev.rttMs,
                                dnsBlocked = ev.dnsBlocked
                            )
                            val snap = tracker.hostsAccumulator.toList()
                            tracker.onProgress(
                                ShroudlyBlockCheckState(
                                    running = true,
                                    pack = tracker.pack,
                                    totalHosts = maxOf(tracker.totalHosts, ev.total),
                                    results = snap,
                                    openedCount = snap.count { it.ok }
                                )
                            )
                        }
                    }
                    "done" -> {
                        if (!tracker.isCurrent()) {
                            tracker.doneFuture.completeExceptionally(
                                IllegalStateException("Network changed during BlockCheck; please run scan again")
                            )
                            ShroudlyLogBuffer.append("WARN", "[BlockCheck] Result not applicable to the current network")
                            return
                        }
                        val snap = synchronized(tracker.hostsAccumulator) { tracker.hostsAccumulator.toList() }
                        if (!ev.interrupted && !tracker.networkChanged && ev.opened == 0 && ev.total > 0 && ev.elapsedMs in 0L..35_000L) {
                            val zeroState = ShroudlyBlockCheckState(
                                running = false,
                                completed = true,
                                pack = tracker.pack,
                                totalHosts = maxOf(tracker.totalHosts, ev.total),
                                results = snap,
                                recommendedC11Strategy = "",
                                recommendedPreset = ShroudlyStrategyPreset.AUTO,
                                openedCount = 0,
                                elapsedMs = ev.elapsedMs,
                                error = "0/${ev.total} hosts opened — destination IPs may be blocked on this ISP (enable Exit Chaining +WARP / +VLESS)"
                            )
                            ShroudlyLogBuffer.append(
                                "WARN",
                                "[BlockCheck] Done in ${ev.elapsedMs}ms — 0/${ev.total} hosts opened (IP blocked or exit tunnel required)"
                            )
                            tracker.onProgress(zeroState)
                            tracker.doneFuture.complete(zeroState)
                            recordFingerprintFromBlockCheck(zeroState, System.currentTimeMillis())
                            return
                        }
                        if (!ev.canApplyRecommendation(networkScope, tracker.networkChanged)) {
                            tracker.doneFuture.completeExceptionally(
                                IllegalStateException(ev.error ?: "Scan interrupted or network changed during test; please scan again")
                            )
                            ShroudlyLogBuffer.append("WARN", "[BlockCheck] Result not applicable to the current network")
                            return
                        }
                        val recPreset = ShroudlyStrategyPreset.fromMeasuredC11Name(ev.recommended)
                            ?: ShroudlyStrategyPreset.fromC11Name(ev.recommended).takeIf {
                                com.arena.vpn.model.ShroudlyNativePresets.entries.any { np ->
                                    np.name.equals(ev.recommended.trim(), ignoreCase = true)
                                }
                            }
                        if (recPreset == null) {
                            tracker.doneFuture.completeExceptionally(IllegalStateException(
                                "Measured strategy (${ev.recommended}) has no matching preset"
                            ))
                            return
                        }
                        ShroudlyLogBuffer.append(
                            "INFO",
                            "[BlockCheck] Done in ${ev.elapsedMs}ms — opened ${ev.opened}/${ev.total}, recommended=${ev.recommended}${if (ev.echless) " [no ECH]" else ""}"
                        )
                        val finalState = ShroudlyBlockCheckState(
                            running = false,
                            completed = true,
                            pack = tracker.pack,
                            totalHosts = maxOf(tracker.totalHosts, ev.total),
                            results = snap,
                            recommendedC11Strategy = ev.recommended,
                            recommendedPreset = recPreset,
                            openedCount = ev.opened,
                            elapsedMs = ev.elapsedMs
                        )
                        tracker.onProgress(finalState)
                        tracker.doneFuture.complete(finalState)
                        recordFingerprintFromBlockCheck(finalState, System.currentTimeMillis())
                    }
                }
            }
            is ShroudlyEvent.AdblockStatus -> {
                if (ev.on && ev.entries > 0L) {
                    latestStats = latestStats.copy(adBlockRules = ev.entries)
                    ShroudlyAdBlocker.recordVerifiedEntries(context, ev.entries)
                    ShroudlyLogBuffer.append("INFO", "[AdBlock] Active with ${ev.entries} blocked domains")
                } else if (ev.error != null) {
                    ShroudlyLogBuffer.append("WARN", "[AdBlock] ${ev.error}")
                }
            }
            is ShroudlyEvent.AdblockCheck -> {
                pendingAdblockCheck.get()?.accept(ev)
            }
            is ShroudlyEvent.HostEvent -> {
                when (ev.kind) {
                    "bypass" -> {
                        if (ev.host.isNotBlank() && ev.strategy.isNotBlank()) {
                            if (ev.raw) learnedRaw.rememberRawEvent(ev)
                            else learnedTls.rememberTlsEvent(ev)
                            // Feed auto-fingerprint (bounded, per-scope — MCI never leaks to TCI)
                            synchronized(observedBypassHosts) { if (observedBypassHosts.size < 16) observedBypassHosts.add(ev.host) }
                            /* The note carries what the log cannot otherwise
                             * show: "silent" (nothing was ever refused) and
                             * "ech" (this ClientHello carried ECH, so the
                             * ECH-anchored presets were in play). */
                            val tag = ev.note?.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                            ShroudlyLogBuffer.append(
                                "INFO",
                                "[DPI Bypass] ${ev.host} -> ${ev.strategy} (${ev.attempts} tries)$tag"
                            )
                        }
                    }
                    "blocked", "unreachable" -> {
                        ShroudlyLogBuffer.append(
                            "WARN",
                            "[${ev.kind.uppercase()}] ${ev.host}${if (ev.port > 0) ":${ev.port}" else ""} (${ev.stage ?: "dpi"})"
                        )
                        if (!suppressIpBlockAlerts) {
                            val hasNetTraffic = latestStats.bytesDown > 1024L
                            val alert = ipBlockDetector.evaluateScopedHostEvent(ev, networkHasTraffic = hasNetTraffic)
                            if (alert != null) {
                                onIpBlockAlert(alert)
                            }
                        }
                    }
                    "cut", "send_failed" -> {
                        /* A cut is not a bypass: the handshake opened but the
                         * transfer stopped. Show it at WARN, with the sign the
                         * relay saw and the technique the connection used — so
                         * a reader never mistakes a cut page for a bypassed
                         * one (BUG-2026-059). */
                        val parts = mutableListOf<String>()
                        if (ev.strategy.isNotBlank()) parts += ev.strategy
                        if (ev.note.orEmpty().isNotBlank()) parts += ev.note.orEmpty()
                        ShroudlyLogBuffer.append(
                            "WARN",
                            "[CUT] ${ev.host} (${parts.joinToString(", ")})"
                        )
                            synchronized(observedCutHosts) { if (observedCutHosts.size < 32) observedCutHosts.add(ev.host) }
                            // Auto-fingerprint when at least 2 distinct hosts cut (MCI 16K pattern) — bounded, not per-packet
                            if (observedCutHosts.size >= 2) {
                                recordFingerprintFromLiveCut(System.currentTimeMillis())
                            }
                    }
                }
            }
            is ShroudlyEvent.NetDns -> {
                ShroudlyLogBuffer.append("INFO", "[NetDNS] ${ev.host} -> ${ev.addr} (${ev.stage})")
            }
            is ShroudlyEvent.EngineError -> {
                lastError = ev.message
                ShroudlyLogBuffer.append("ERROR", "[Shroudly] ${ev.message}")
            }
            is ShroudlyEvent.Stopped -> {
                ShroudlyLogBuffer.append("INFO", "[Shroudly] Engine stopped cleanly")
            }
            is ShroudlyEvent.RawText -> {
                if (ev.line.isNotBlank()) {
                    ShroudlyLogBuffer.append("DEBUG", ev.line)
                }
            }
        }
    }

    private fun isPortAvailable(host: String, port: Int): Boolean {
        if (port !in 1024..65535) return false
        return runCatching {
            ServerSocket().use {
                it.reuseAddress = true
                it.bind(InetSocketAddress(InetAddress.getByName(host), port))
                true
            }
        }.getOrDefault(false)
    }

    private fun loadAssetLines(assetPath: String): List<String> = runCatching {
        context.assets.open(assetPath).bufferedReader(Charsets.UTF_8).useLines { seq ->
            seq.map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.toList()
        }
    }.getOrDefault(emptyList())
}
