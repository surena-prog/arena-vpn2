package com.arena.vpn.diagnostics

import com.arena.vpn.model.CoreLogItem
import com.arena.vpn.model.NetworkSenseSnapshot
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Privacy-scoped, clipboard-friendly support reports (`v1` + `Flight-Recorder v2`).
 *
 * This object deliberately has no Android dependencies so redaction and report formatting are
 * covered by local JVM tests. Metadata must contain support facts only: never profile names,
 * server addresses, network labels, exit IPs, configuration URIs or credentials.
 */
object ArenaDiagnostics {
    private const val MAX_MESSAGE_CHARS = 2_000
    private const val MAX_FORMATTED_LOG_CHARS = 192_000
    private const val MAX_CRASH_LINES = 24
    private const val UDP_TAG = "[VLESS-UDP]"

    private val ANSI_RE = Regex("\\u001B\\[[;\\d]*m")
    private val CONFIG_URI_RE = Regex(
        "(?i)\\b(?:j?vless|vmess|trojan|ssr?|hysteria2?|hy2|tuic|aether|arena)://\\S+"
    )
    private val WEB_URL_RE = Regex("(?i)\\bhttps?://\\S+")
    private val UUID_RE = Regex(
        "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\b"
    )
    private val EMAIL_RE = Regex("(?i)\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,63}\\b")
    private val SECRET_VALUE_RE = Regex(
        "(?i)\\b(password|passwd|token|secret|uuid|private[_-]?key|client[_-]?secret)" +
            "(\\s*[=:]\\s*)(\"[^\"]*\"|'[^']*'|[^\\s,;]+)"
    )
    private val IPV4_RE = Regex(
        "(?<![\\d.])(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{1,5})?(?![\\d.])"
    )
    private val BRACKETED_IPV6_RE = Regex("(?i)\\[[0-9a-f:]{2,}\\](?::\\d{1,5})?")
    private val FULL_IPV6_RE = Regex(
        "(?i)(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![0-9a-f:])"
    )
    private val COMPRESSED_IPV6_RE = Regex(
        "(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:)*[0-9a-f]{0,4}::" +
            "(?:[0-9a-f]{0,4}:?)*(?![0-9a-f:])"
    )
    /**
     * Preserves non-sensitive code/stacktrace/artifact tokens (e.g. `java.net.SocketTimeoutException`,
     * `VlessWsEngineSession.kt:842`, `libshroudlycore_jni.so`, `arena_store_v1.json`, `oob.0,0`)
     * from false-positive `<redacted-host>` replacement while redacting all real hostnames/domains.
     */
    private val SAFE_DIAGNOSTIC_TOKEN_RE = Regex(
        "(?:\\b(?:java|javax|kotlin|kotlinx|android|androidx|dalvik|sun|com\\.arena\\.vpn)\\.[A-Za-z0-9_\$.]+(?::\\d+)?\\b)|" +
            "(?:\\b[A-Za-z0-9_-]+\\.(?:kt|kts|java|cpp|hpp)(?::\\d+)?\\b)|" +
            "(?:\\b(?:lib[a-z0-9_-]+\\.so|arena_[a-z0-9_.-]+\\.(?:json|log|lock|bak)|aether[a-z0-9_-]*\\.toml|hev_[a-z0-9_-]+\\.ya?ml)\\b)|" +
            "(?:\\boob\\.\\d+(?:,\\d+)?\\b)"
    )
    private val DOMAIN_RE = Regex(
        "(?i)(?<![\\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+" +
            "[a-z]{2,63}(?::\\d{1,5})?"
    )
    private val LONG_TOKEN_RE = Regex("(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{32,}={0,2}(?![A-Za-z0-9_+/-])")

    /** Best-effort redaction; the UI still asks the user to review a report before sending it. */
    fun sanitize(raw: String): String {
        var out = ANSI_RE.replace(raw.replace('\u0000', ' '), "")
        out = CONFIG_URI_RE.replace(out, "<redacted-config>")
        out = WEB_URL_RE.replace(out, "<redacted-url>")
        out = UUID_RE.replace(out, "<redacted-uuid>")
        out = EMAIL_RE.replace(out, "<redacted-email>")
        out = SECRET_VALUE_RE.replace(out) { match ->
            match.groupValues[1] + match.groupValues[2] + "<redacted>"
        }
        out = IPV4_RE.replace(out, "<redacted-ip>")
        out = BRACKETED_IPV6_RE.replace(out, "<redacted-ip>")
        out = FULL_IPV6_RE.replace(out, "<redacted-ip>")
        out = COMPRESSED_IPV6_RE.replace(out, "<redacted-ip>")

        val shielded = ArrayList<String>(4)
        out = SAFE_DIAGNOSTIC_TOKEN_RE.replace(out) { m ->
            val idx = shielded.size
            shielded.add(m.value)
            "\u0000SAFE_${idx}\u0000"
        }

        out = DOMAIN_RE.replace(out, "<redacted-host>")
        out = LONG_TOKEN_RE.replace(out, "<redacted-token>")

        for (i in shielded.indices) {
            out = out.replace("\u0000SAFE_${i}\u0000", shielded[i])
        }
        return out.take(MAX_MESSAGE_CHARS)
    }

    /** Sanitized logs in chronological order, retaining the newest entries when capped. */
    fun formatLogs(logs: List<CoreLogItem>, maxLogs: Int = 400): String {
        val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.UTC)
        val rendered = logs.takeLast(maxLogs.coerceIn(1, 1_000)).joinToString("\n") { item ->
            val timestamp = runCatching { formatter.format(Instant.ofEpochMilli(item.tsMs)) }
                .getOrDefault("unknown-time")
            "$timestamp [${item.level}] ${sanitize(item.message)}"
        }
        if (rendered.length <= MAX_FORMATTED_LOG_CHARS) return rendered
        val tail = rendered.takeLast(MAX_FORMATTED_LOG_CHARS)
        val firstNewline = tail.indexOf('\n')
        val completeLines = if (firstNewline >= 0) tail.substring(firstNewline + 1) else tail
        return "<older logs omitted>\n$completeLines"
    }

    private fun appendUdpObservationsSection(sb: StringBuilder, logs: List<CoreLogItem>) {
        val udpLines = logs.filter { it.message.contains(UDP_TAG) }
        fun events(name: String): Int = udpLines.count { it.message.contains("event=$name") }
        val responseSummaries = udpLines.count {
            it.message.contains("event=v2-first-response") ||
                it.message.contains("event=v2-response-progress") ||
                it.message.contains("event=v2-health") && it.message.contains(Regex("responses=[1-9]\\d*"))
        }
        sb.appendLine("[UDP v2 observations]")
        sb.appendLine("udp_log_lines=${udpLines.size}")
        sb.appendLine("configuration_events=${events("v2-config") + events("legacy-config")}")
        sb.appendLine("stream_open_events=${events("v2-stream-open")}")
        sb.appendLine("first_response_events=${events("v2-first-response")}")
        sb.appendLine("response_or_health_summaries=$responseSummaries")
        sb.appendLine("idle_expiry_events=${events("v2-idle-expiry")}")
        sb.appendLine("network_reset_events=${events("v2-network-reset")}")
        sb.appendLine("live_disable_events=${events("v2-live-disabled")}")
        sb.appendLine("failure_events=${events("v2-failure")}")
        sb.appendLine("capacity_drop_events=${events("v2-capacity-drop")}")
        sb.appendLine("note=enabled without stream-open/response does not prove UDP v2 traffic")
        sb.appendLine("note=check quicPolicy; UDP/80/443 may intentionally use TCP fallback")
    }

    /**
     * Builds one self-contained v1 report for clipboard or Android's text share sheet.
     * UDP observations are counts of structured events, not a claim that the tunnel is healthy.
     */
    fun buildReport(
        metadata: Map<String, String>,
        logs: List<CoreLogItem>,
        generatedAt: Instant = Instant.now(),
        maxLogs: Int = 400
    ): String = buildString {
        appendLine("Arena Diagnostics Report v1")
        appendLine("generated_at=${generatedAt}")
        appendLine("privacy=automatic redaction applied; review before sharing")
        metadata.forEach { (key, value) ->
            if (key.isNotBlank() && value.isNotBlank()) {
                appendLine("${key.trim()}=${sanitize(value).replace('\n', ' ')}")
            }
        }
        appendLine()
        appendUdpObservationsSection(this, logs)
        appendLine()
        appendLine("[Sanitized logs; oldest to newest]")
        append(formatLogs(logs, maxLogs))
    }

    /**
     * Flight-Recorder Diagnostics v2 (`docs/22` Part 2):
     * Combines user issue tag & note, Smart Network Sense (`SNS-01..05`), full zero-PII effective
     * configuration snapshot, last uncaught crash tail, UI/Settings breadcrumbs (`[UI-ACT]`,
     * `[CFG-DIFF]`), and sanitized core logs into one lightweight, support-ready report.
     */
    fun buildReportV2(
        metadata: Map<String, String>,
        logs: List<CoreLogItem>,
        breadcrumbs: List<CoreLogItem> = emptyList(),
        effectiveConfig: Map<String, String> = emptyMap(),
        sense: NetworkSenseSnapshot? = null,
        issueCategory: BugIssueCategory? = null,
        userNote: String = "",
        lastCrashRaw: String = "",
        generatedAt: Instant = Instant.now(),
        maxBreadcrumbs: Int = 200,
        maxLogs: Int = 450
    ): String = buildString {
        appendLine("Arena Diagnostics Report v2 (Flight-Recorder)")
        appendLine("generated_at=$generatedAt")
        appendLine("privacy=automatic redaction applied; zero personal URIs/IPs/SSIDs exported")

        if (issueCategory != null || userNote.isNotBlank()) {
            appendLine()
            appendLine("[User bug report]")
            if (issueCategory != null) {
                appendLine("issue_category=${issueCategory.code} (${issueCategory.labelEn})")
            }
            val cleanNote = userNote.trim()
            if (cleanNote.isNotBlank()) {
                appendLine("user_note=${sanitize(cleanNote).replace('\n', ' ').take(400)}")
            }
        }

        appendLine()
        appendLine("[System & runtime metadata]")
        metadata.forEach { (key, value) ->
            if (key.isNotBlank() && value.isNotBlank()) {
                appendLine("${key.trim()}=${sanitize(value).replace('\n', ' ')}")
            }
        }

        appendLine()
        appendLine("[Smart Network Sense]")
        if (sense == null) {
            appendLine("status=not_sensed_yet")
        } else {
            appendLine("link_kind=${if (sense.isWifi) (if (sense.isHotspotLikely) "wifi_hotspot" else "wifi_cpe") else "cellular_or_other"}")
            appendLine("ip_verdict=${sense.ipVerdict.name}")
            appendLine("ipv4_reachable=${sense.ipv4Reachable} (rttMs=${sense.ipv4RttMs})")
            appendLine("ipv6_kernel_route=${sense.ipv6KernelRoutePresent}")
            appendLine("ipv6_wire_reachable=${sense.ipv6WireReachable} (rttMs=${sense.ipv6RttMs})")
            appendLine("ipv6_phantom_ra=${sense.ipv6PhantomDetected}")
            appendLine("ipv6_runtime_downgraded=${sense.runtimeDowngradedIpv6}")
            appendLine("quic_udp443_open=${sense.quicUdp443Open} (rttMs=${sense.quicRttMs}) -> ${sense.quicVerdict.name}")
            appendLine("recommended_tun_mtu=${sense.recommendedTunMtu} (linkMtu=${sense.physicalLinkMtu})")
            appendLine("router_verdict=${sense.routerVerdict.name} (gatewayRttMs=${sense.gatewayRttMs})")
            appendLine("carrier_verdict=${sense.carrierVerdict.name}")
            appendLine("probe_elapsed_ms=${sense.elapsedMs}")
        }

        if (effectiveConfig.isNotEmpty()) {
            appendLine()
            appendLine("[Effective configuration snapshot]")
            effectiveConfig.forEach { (k, v) ->
                if (k.isNotBlank() && v.isNotBlank()) {
                    appendLine("${k.trim()}=${sanitize(v).replace('\n', ' ')}")
                }
            }
        }

        appendLine()
        appendLine("[Last uncaught crash]")
        val cleanCrash = lastCrashRaw.trim()
        if (cleanCrash.isEmpty()) {
            appendLine("status=none")
        } else {
            cleanCrash.lineSequence()
                .map { it.trimEnd() }
                .filter { it.isNotEmpty() }
                .take(MAX_CRASH_LINES)
                .forEach { line -> appendLine(sanitize(line)) }
        }

        appendLine()
        appendUdpObservationsSection(this, logs)

        appendLine()
        appendLine("[Flight-Recorder UI & config breadcrumbs; oldest to newest]")
        if (breadcrumbs.isEmpty()) {
            appendLine("<no UI actions recorded in this session>")
        } else {
            appendLine(formatLogs(breadcrumbs, maxBreadcrumbs))
        }

        appendLine()
        appendLine("[Sanitized logs; oldest to newest]")
        if (logs.isEmpty()) {
            append("<no core logs collected yet>")
        } else {
            append(formatLogs(logs, maxLogs))
        }
    }
}
