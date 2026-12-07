package com.arena.vpn.model

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

/**
 * Scope-token grammar shared by the Shroudly learned endpoint store and the
 * block-check recommendation carried on [ShroudlyEvent.BlockCheck]: `*` (any
 * network) or one 16-char lowercase hex network hash. Extracted to model so
 * the event hierarchy can validate its own `scope` field without importing
 * the engine package.
 */
object ShroudlyScope {
    const val GLOBAL_SCOPE = "*"
    private val SCOPE_RE = Regex("^(\\*|[0-9a-f]{16})$")

    fun isValidScope(scope: String?): Boolean = scope != null && SCOPE_RE.matches(scope)

    fun normalizeScope(scope: String?): String = if (isValidScope(scope)) scope!! else GLOBAL_SCOPE
}

/**
 * One line of the C11 engine's stdout, parsed into a typed event.
 *
 * Lives in model because diagnostics/ (DpiFingerprint) consumes [HostEvent]
 * and must not depend on the engine package — the event stream is a contract,
 * not an implementation detail.
 */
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
                ShroudlyScope.isValidScope(scope) &&
                ShroudlyScope.normalizeScope(scope) == ShroudlyScope.normalizeScope(currentScope)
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
