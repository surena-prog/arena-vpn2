package com.arena.vpn.vless

import com.arena.vpn.shroudly.NativeDesyncPartialSendException
import com.arena.vpn.shroudly.ShroudlyNative
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

enum class TlsRecordSplitMode {
    /**
     * LN-09: Send standard single-record TLS ClientHello first (matching authentic Chrome/Conscrypt
     * framing so Iran's multi-record ClientHello DPI heuristic cannot flag the flow), and
     * automatically retry with payload-attached TCP `MSG_OOB` (`oob.0,0`) or randomized intra-SNI
     * record splitting if a middlebox resets or drops the unsplit handshake. Caches the winning
     * mode per SNI scope.
     */
    AUTO_ADAPTIVE,

    /** Always emit a standard unsplit TLS ClientHello record. */
    NEVER_SPLIT,

    /** Always split the initial TLS ClientHello across two TLS records (`tlsrec`). */
    ALWAYS_SPLIT,

    /**
     * Wave 3 (`oob.0,0` MCI Serverless): Keep authentic single-record TLS framing (never `tlsrec`!)
     * while slicing the TCP `ClientHello` at byte 75 and appending a trailing `MSG_OOB` urgent byte
     * (`0x00`) to the first two TCP segments at normal socket TTL.
     */
    OOB_SLICE,

    /**
     * LN-31.1: route the very first ClientHello through the embedded Shroudly desync engine
     * (`fdflight` / `desync_send_first`) instead of the Kotlin-only two-shape splitter. This is
     * what unlocks all 37 preset strategies and all 15 operators (disorder, fake-SNI decoy,
     * multi-OOB, TLS minor version, HTTP case scrambling, MSS clamp) on a socket Arena dialled
     * itself.
     *
     * Selecting it (or importing `tlssplit=engine|embedded|desync|l31`) is a standalone request
     * for the engine: `usesEmbeddedDesync` treats it exactly like `desync=auto` and the session
     * runs the native Auto ladder on the first flight. The existing AUTO_ADAPTIVE ladder stays
     * the default and is byte-for-byte unchanged, so no profile that does not ask for it alters
     * its behaviour.
     */
    ENGINE;

    fun toParamValue(): String = when (this) {
        AUTO_ADAPTIVE -> "auto"
        NEVER_SPLIT -> "never"
        ALWAYS_SPLIT -> "always"
        OOB_SLICE -> "oob"
        ENGINE -> "engine"
    }

    companion object {
        fun fromParam(raw: String?): TlsRecordSplitMode = when (raw?.trim()?.lowercase()) {
            "never", "off", "false", "0", "none", "unsplit" -> NEVER_SPLIT
            "always", "on", "true", "1", "split", "force" -> ALWAYS_SPLIT
            "oob", "oob_slice", "oob-slice", "oob.0,0", "mci" -> OOB_SLICE
            "engine", "embedded", "desync", "l31" -> ENGINE
            else -> AUTO_ADAPTIVE
        }
    }
}

enum class VlessEchMode {
    /**
     * LN-21 default: automatically discover ECH via Clean DoH `HTTPS RR (TYPE=65)` (or Cloudflare
     * seed + `retry_configs` recovery when DoH is blocked on Cloudflare edges), and seamlessly
     * use standard TLS + fragmentation on plain non-ECH VPS origins.
     */
    AUTO,

    /** Force ECH (`&ech=1` / `&ech=<base64>`); never send inner SNI in cleartext. */
    ENABLED,

    /** Explicitly disable ECH (`&ech=off` / `&ech=0`). */
    DISABLED;

    companion object {
        fun parseParam(raw: String?): Pair<VlessEchMode, String> {
            val v = raw?.trim().orEmpty()
            if (v.isEmpty()) return AUTO to ""
            return when (v.lowercase()) {
                "off", "false", "0", "none", "disable", "disabled" -> DISABLED to ""
                "auto" -> AUTO to ""
                "on", "true", "1", "yes", "enable", "enabled" -> ENABLED to ""
                else -> ENABLED to v
            }
        }
    }
}

data class VlessWsConfig(
    val rawUri: String,
    val uuidHex: String,
    val uuidBytes: ByteArray,
    val serverAddress: String,
    val serverPort: Int,
    val useTls: Boolean,
    val allowInsecure: Boolean,
    /** Outer TLS ClientHello / Front SNI (`sni=`); intentionally independent of the HTTP Host. */
    val sni: String,
    /** Inner WebSocket Upgrade `Host:` authority (`host=`), independent of the TLS SNI. */
    val wsHost: String,
    val wsPath: String,
    val maxEarlyData: Int,
    val earlyDataHeaderName: String,
    val remark: String,
    val tlsRecordSplitMode: TlsRecordSplitMode = TlsRecordSplitMode.AUTO_ADAPTIVE,
    val isJvless: Boolean = false,
    val echMode: VlessEchMode = VlessEchMode.AUTO,
    val echConfigListBase64: String = "",

    /* ── LN-31: the embedded Shroudly desync engine on the first flight ─────
     *
     * Empty/-1 means "off": the connection then behaves exactly as before, with
     * the classic `tlsRecordSplitMode` handling above. Setting either one hands
     * the first flight to the full arsenal instead, and the split mode is then
     * not applied (splitting a handshake twice is a malformed record, not a
     * technique).
     *
     * They are separate fields rather than one "mode" enum because they come
     * from different places: `desyncPreset` is a number from the engine's own
     * table, `desyncDsl` is free text the user typed, and an index into a table
     * is not a stable thing to persist when the table can grow.
     */
    val desyncPreset: Int = -1,
    val desyncDsl: String = "",
    /** Selects Shroudly's native preset ladder and learns a verified winner for this network. */
    val desyncAuto: Boolean = false,
    val desyncFakeSni: String = VlessWsConfig.DEFAULT_DECOY_SNI,
    /** 0 = Auto; an explicit DSL ttl remains authoritative. */
    val desyncFakeTtl: Int = 0,
    /** Independent full-cover transaction. Empty keeps every existing path unchanged. */
    val deceptionDsl: String = "",
    /** Distinguishes an explicit default-value pin from the automatic, wire-sized cover. */
    val desyncFakeSniExplicit: Boolean = false
) {
    /** Empty is the native Auto sentinel: choose a cover that fits the actual wire SNI (including ECH public_name). */
    fun deceptionCoverSni(): String = if (!desyncFakeSniExplicit && desyncFakeSni == DEFAULT_DECOY_SNI) "" else desyncFakeSni

    /** True when LN-31 owns the first flight for this config. */
    val usesEmbeddedDesync: Boolean
        get() = usesDeception || desyncAuto || desyncPreset >= 0 || desyncDsl.isNotBlank() ||
            // `tlssplit=engine` (aliases: embedded/desync/l31) is a standalone way to ask for the
            // embedded engine without writing `?desync=`. It used to parse into the enum and then
            // die at the ladder (ENGINE -> UNSPLIT, no desync fields set), so an imported link
            // silently degraded to an unsplit handshake; the session now runs the Auto ladder for
            // it exactly as if `desync=auto` had been written.
            tlsRecordSplitMode == TlsRecordSplitMode.ENGINE
    val usesDeception: Boolean get() = deceptionDsl.isNotBlank()
    val wireVersion: Byte
        get() = if (isJvless) VlessWire.VERSION_JVLESS else VlessWire.VERSION_0
    /** Dial destinations supplied by the profile, not random CDN IPs. SNI/Host stay unchanged. */
    fun logicalDialEndpoints(): List<String> = listOf(
        serverAddress, VlessTlsSupport.authorityHost(wsHost), VlessTlsSupport.authorityHost(sni)
    ).map { it.trim().removePrefix("[").removeSuffix("]") }
        .filter { it.isNotBlank() }
        .distinctBy { it.lowercase() }
        .map { if (it.contains(':')) "[$it]:$serverPort" else "$it:$serverPort" }

    fun effectiveSni(): String = when {
        sni.isNotBlank() -> sni
        wsHost.isNotBlank() && !VlessWire.isIpLiteral(wsHost) -> wsHost
        !VlessWire.isIpLiteral(serverAddress) -> serverAddress
        else -> ""
    }

    /**
     * Builds the HTTP authority used by the WebSocket Upgrade.
     *
     * An explicit `host=` is a user-supplied authority and is preserved (apart from adding the
     * brackets required around a bare IPv6 literal). When Host is derived from SNI or the origin
     * address, RFC 7230 requires the port whenever it is not the default for the selected scheme.
     * Clean-IP overrides never participate in this decision: they change the dial address, not the
     * logical origin carried in Host.
     */
    fun effectiveHostHeader(): String {
        if (wsHost.isNotBlank()) return formatExplicitAuthority(wsHost)
        val defaultPort = if (useTls) 443 else 80
        val includePort = serverPort != defaultPort
        if (sni.isNotBlank()) return formatDerivedAuthority(sni, serverPort, includePort)
        return formatDerivedAuthority(serverAddress, serverPort, includePort)
    }

    private fun formatExplicitAuthority(raw: String): String {
        val value = raw.trim()
        if (value.startsWith("[")) return value
        // A single colon can be an IPv4/domain + port separator. More than one without brackets is
        // a bare IPv6 literal and must be bracketed in an HTTP authority.
        return if (value.count { it == ':' } > 1) "[$value]" else value
    }

    private fun formatDerivedAuthority(raw: String, port: Int, includePort: Boolean): String {
        val value = raw.trim()
        if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close > 0) {
                val base = value.substring(0, close + 1)
                val hasPort = value.substring(close + 1).startsWith(":")
                return if (includePort && !hasPort) "$base:$port" else value
            }
        }
        val colonCount = value.count { it == ':' }
        if (colonCount > 1) return if (includePort) "[$value]:$port" else "[$value]"
        if (colonCount == 1 && value.substringAfter(':').toIntOrNull() != null) return value
        return if (includePort) "$value:$port" else value
    }

    fun websocketRequestPath(sendEarlyData: Boolean): String {
        if (!sendEarlyData || maxEarlyData <= 0) return wsPath
        val separator = if (wsPath.contains('?')) '&' else '?'
        return "$wsPath${separator}ed=$maxEarlyData"
    }

    fun summaryBadge(): String = buildString {
        append(if (isJvless) "JVLESS•WS" else "VLESS•WS")
        if (useTls) append("+TLS")
        if (usesDeception) append(" • Deception (experimental)")
        if (maxEarlyData > 0) append(" 0-RTT")
    }

    fun shortSummary(isFa: Boolean): String {
        val tlsTag = if (useTls) "TLS (${effectiveSni().ifBlank { "IP" }})" else (if (isFa) "بدون TLS" else "Plain WS")
        val edTag = if (maxEarlyData > 0) " • ed=$maxEarlyData" else ""
        return "${remark.ifBlank { "$serverAddress:$serverPort" }} • $serverAddress:$serverPort • $tlsTag$edTag"
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VlessWsConfig) return false
        return rawUri == other.rawUri &&
            uuidHex == other.uuidHex &&
            serverAddress == other.serverAddress &&
            serverPort == other.serverPort &&
            useTls == other.useTls &&
            allowInsecure == other.allowInsecure &&
            sni == other.sni &&
            wsHost == other.wsHost &&
            wsPath == other.wsPath &&
            maxEarlyData == other.maxEarlyData &&
            earlyDataHeaderName == other.earlyDataHeaderName &&
            remark == other.remark &&
            tlsRecordSplitMode == other.tlsRecordSplitMode &&
            isJvless == other.isJvless &&
            echMode == other.echMode &&
            echConfigListBase64 == other.echConfigListBase64 &&
            desyncPreset == other.desyncPreset &&
            desyncDsl == other.desyncDsl &&
            desyncAuto == other.desyncAuto &&
            desyncFakeSni == other.desyncFakeSni &&
            desyncFakeTtl == other.desyncFakeTtl &&
            desyncFakeSniExplicit == other.desyncFakeSniExplicit &&
            deceptionDsl == other.deceptionDsl
    }

    override fun hashCode(): Int = rawUri.hashCode()

    companion object {
        private val HEX_UUID_RE = Regex("^[0-9a-f]{32}$")
        const val DEFAULT_DECOY_SNI = "www.wikipedia.org"

        fun isVlessUri(raw: String): Boolean {
            val s = raw.trim()
            return s.startsWith("vless://", ignoreCase = true) ||
                s.startsWith("jvless://", ignoreCase = true)
        }

        fun parse(rawInput: String): Result<VlessWsConfig> = runCatching {
            val candidateLine = extractVlessLine(rawInput)
                ?: throw IllegalArgumentException("Missing vless:// or jvless:// link")

            val schemeIsJvless = candidateLine.startsWith("jvless://", ignoreCase = true)
            val schemeLen = if (schemeIsJvless) "jvless://".length else "vless://".length
            val withoutScheme = candidateLine.substring(schemeLen).trim()
            val hashIdx = withoutScheme.indexOf('#')
            val rawFragment = if (hashIdx >= 0) withoutScheme.substring(hashIdx + 1) else ""
            val beforeHash = if (hashIdx >= 0) withoutScheme.substring(0, hashIdx) else withoutScheme

            val qIdx = beforeHash.indexOf('?')
            val rawQuery = if (qIdx >= 0) beforeHash.substring(qIdx + 1) else ""
            val userAndHost = if (qIdx >= 0) beforeHash.substring(0, qIdx) else beforeHash

            val atIdx = userAndHost.lastIndexOf('@')
            require(atIdx > 0) { "Invalid vless:// user@host syntax" }

            val rawUser = urlDecodeSafe(userAndHost.substring(0, atIdx)).trim()
            val cleanUuidHex = rawUser.replace("-", "").lowercase()
            require(HEX_UUID_RE.matches(cleanUuidHex)) {
                "Invalid VLESS UUID (expected 32 hex chars)"
            }
            val uuidBytes = ByteArray(16) { idx ->
                cleanUuidHex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
            }

            val hostPortPart = userAndHost.substring(atIdx + 1).trim()

            val params = parseQueryParams(rawQuery)
            val netType = (params["type"] ?: params["network"]).orEmpty().trim().lowercase()
            require(netType.isEmpty() || netType == "ws" || netType == "websocket") {
                "Only VLESS + WebSocket (type=ws) is supported in lightweight native mode (got type=$netType)"
            }

            val rawSecurity = params["security"]?.trim()?.lowercase()
            require(rawSecurity != "reality" && rawSecurity != "xtls") {
                "VLESS Reality/XTLS requires Xray-core; please use a VLESS + WebSocket (ws) config"
            }
            val useTls = when (rawSecurity) {
                "tls", "ssl" -> true
                "none", "plain", "" -> false
                null -> {
                    // No explicit security param: infer from the authority port if present,
                    // otherwise default to TLS (443). Must not call splitHostAndPort yet.
                    val hasExplicitPort = hostPortPart.contains(':') || hostPortPart.contains(']')
                    if (hasExplicitPort) {
                        val probePort = try { splitHostAndPort(hostPortPart, 443).second } catch (_: Exception) { 443 }
                        probePort in setOf(443, 2053, 2083, 2087, 2096, 8443)
                    } else true
                }
                else -> throw IllegalArgumentException(
                    "Unsupported VLESS security='$rawSecurity'; expected tls or none"
                )
            }
            val defaultPortForScheme = if (useTls) 443 else 80
            val (parsedHost, parsedPort) = splitHostAndPort(hostPortPart, defaultPort = defaultPortForScheme)
            require(parsedHost.isNotBlank()) { "Missing VLESS server address" }
            require(parsedPort in 1..65535) { "Invalid VLESS server port: $parsedPort" }
            val encryption = params["encryption"]?.trim()?.lowercase().orEmpty()
            require(encryption.isEmpty() || encryption == "none") {
                "Unsupported VLESS encryption='$encryption'; this engine implements VLESS encryption=none"
            }
            val flow = params["flow"]?.trim()?.lowercase().orEmpty()
            require(flow.isEmpty() || flow == "none") {
                "Unsupported VLESS flow='$flow'; XTLS flows are not available on the WebSocket engine"
            }

            val allowInsecure = params["allowinsecure"].isTruthy() ||
                params["insecure"].isTruthy() ||
                params["allow_insecure"].isTruthy()

            val rawPathDecoded = params["path"]?.takeIf { it.isNotBlank() } ?: "/"
            val (cleanWsPath, pathEarlyData) = extractAndStripEarlyDataFromPath(rawPathDecoded)
            val explicitEd = (params["ed"] ?: params["maxearlydata"])?.trim()?.toIntOrNull() ?: 0
            val maxEarlyData = maxOf(pathEarlyData, explicitEd).coerceIn(0, 4096)

            val earlyHeader = (params["eh"] ?: params["earlydataheadername"])
                ?.trim()
                ?.takeIf { it.isNotBlank() && !it.contains('\r') && !it.contains('\n') }
                ?: "Sec-WebSocket-Protocol"

            val rawHostHdr = sanitizeHeaderToken(params["host"].orEmpty())
            // Import-only alias from the retired relay; never substitute a decoy for real SNI.
            val rawSni = sanitizeHeaderToken((params["front_sni"] ?: params["sni"] ?: params["peer"]).orEmpty())
            val splitMode = TlsRecordSplitMode.fromParam(params["tlssplit"] ?: params["recordsplit"])
            val (echMode, echConfigB64) = VlessEchMode.parseParam(params["ech"] ?: params["echconfiglist"])
            val isJvless = schemeIsJvless ||
                params["jvless"].isTruthy() ||
                params["version"]?.trim()?.lowercase() in setOf("0x78", "120", "jvless")
            val remark = urlDecodeSafe(rawFragment).trim().ifBlank { "$parsedHost:$parsedPort" }

            /* LN-31: the embedded desync choice, carried as ordinary URI params
             * so it survives sharing and subscription import like every other
             * setting. `desync` is Auto, a preset number, or a DSL string --
             * "off"/absent means no embedded desync, which is the old
             * behaviour. A number is only honoured when it is in range at send
             * time (nativeDesyncFirst refuses the rest), so a stale index
             * degrades to the classic split instead of sending technique 0. */
            val rawDesync = params["desync"]?.trim()?.lowercase()
            val desyncAuto = rawDesync == "auto"
            val desyncPreset = if (desyncAuto) -1 else rawDesync?.toIntOrNull()?.takeIf { it >= 0 } ?: -1
            val desyncDsl = when {
                rawDesync == null || rawDesync == "off" || rawDesync.isEmpty() || desyncAuto -> ""
                rawDesync.toIntOrNull() != null -> ""      // it was the preset number
                else -> params["desync"]!!.trim()          // free-text strategy
            }

            val explicitFakeSni = params["desync_sni"]?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            val fakeSni = explicitFakeSni ?: DEFAULT_DECOY_SNI
            require(Regex("[a-z0-9.*?#-]{3,127}").matches(fakeSni)) { "Invalid decoy SNI" }
            val fakeTtl = params["desync_ttl"]?.let { it.toIntOrNull() ?: error("Invalid decoy TTL") } ?: 0
            require(fakeTtl == 0 || fakeTtl in 2..12) { "Decoy TTL must be Auto (0) or 2..12" }
            // Retired relay links must not silently turn into a different topology.
            require(params["sni_forwarder"].orEmpty().trim() in setOf("", "0")) {
                "External SNI forwarder was removed; remove sni_forwarder from the URI. Use deception=on only for internal Direct TLS."
            }

            val deception = params["deception"].orEmpty().trim().let {
                when (it.lowercase()) { "", "off" -> ""; "on" -> "fake,split(midsld)"; else -> it }
            }
            require(deception.isEmpty() || useTls) { "VLESS deception currently requires TLS" }
            require(deception.isEmpty() || (!desyncAuto && desyncPreset < 0 && desyncDsl.isEmpty() &&
                splitMode != TlsRecordSplitMode.ENGINE)) {
                "Choose independent deception OR legacy embedded desync (including tlssplit=engine), not both"
            }

            VlessWsConfig(
                rawUri = candidateLine,
                uuidHex = cleanUuidHex,
                uuidBytes = uuidBytes,
                serverAddress = parsedHost,
                serverPort = parsedPort,
                useTls = useTls,
                allowInsecure = allowInsecure,
                sni = rawSni,
                wsHost = rawHostHdr,
                wsPath = cleanWsPath,
                maxEarlyData = maxEarlyData,
                earlyDataHeaderName = earlyHeader,
                remark = remark,
                tlsRecordSplitMode = splitMode,
                isJvless = isJvless,
                echMode = echMode,
                echConfigListBase64 = echConfigB64,
                desyncPreset = desyncPreset,
                desyncDsl = desyncDsl,
                desyncAuto = desyncAuto,
                desyncFakeSni = fakeSni,
                desyncFakeTtl = fakeTtl,
                deceptionDsl = deception,
                desyncFakeSniExplicit = explicitFakeSni != null
            )
        }

        fun parseCleanEndpointOverride(raw: String, defaultPort: Int): Pair<String, Int>? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val (host, port) = splitHostAndPort(trimmed, defaultPort = defaultPort)
            if (host.isBlank() || port !in 1..65535) return null
            return host to port
        }

        /**
         * Rewrites [rawUri] so `@address:port` is replaced with [cleanEndpoint] while explicitly
         * preserving `sni=` and `host=` (even if they were previously implicit in `@domain:port`)
         * plus all original query parameters (`?ed=`, `fp=`, `alpn=`, etc.).
         */
        fun rewriteUriWithCleanEndpoint(
            rawUri: String,
            cleanEndpoint: String,
            remarkSuffix: String = ""
        ): Result<String> = runCatching {
            val cfg = parse(rawUri).getOrThrow()
            val (newHost, newPort) = parseCleanEndpointOverride(cleanEndpoint, cfg.serverPort)
                ?: error("Invalid clean endpoint: $cleanEndpoint")

            val rawSchemeLen = if (cfg.rawUri.startsWith("jvless://", ignoreCase = true)) 9 else 8
            val withoutScheme = cfg.rawUri.substring(rawSchemeLen)
            val hashIdx = withoutScheme.indexOf('#')
            val beforeHash = if (hashIdx >= 0) withoutScheme.substring(0, hashIdx) else withoutScheme
            val qIdx = beforeHash.indexOf('?')
            val rawQuery = if (qIdx >= 0) beforeHash.substring(qIdx + 1) else ""

            val orderedParams = LinkedHashMap<String, String>()
            if (rawQuery.isNotEmpty()) {
                for (pair in rawQuery.split('&')) {
                    if (pair.isBlank()) continue
                    val eq = pair.indexOf('=')
                    val k = if (eq >= 0) urlDecodeSafe(pair.substring(0, eq)).trim() else urlDecodeSafe(pair).trim()
                    val v = if (eq >= 0) urlDecodeSafe(pair.substring(eq + 1)) else ""
                    if (k.isNotEmpty()) orderedParams[k] = v
                }
            }
            // Import-only compatibility for old links: preserve the real TLS name,
            // but do not emit the retired alias/relay option in edited or clean-IP URIs.
            if (orderedParams.keys.any { it.equals("front_sni", ignoreCase = true) }) {
                orderedParams.keys.removeAll { it.equals("front_sni", ignoreCase = true) }
                orderedParams["sni"] = cfg.sni
            }
            orderedParams.keys.removeAll { it.equals("sni_forwarder", ignoreCase = true) }
            orderedParams.putIfAbsent("encryption", "none")
            orderedParams.putIfAbsent("security", if (cfg.useTls) "tls" else "none")
            orderedParams.putIfAbsent("type", "ws")

            val effSni = cfg.effectiveSni()
            if (cfg.useTls && effSni.isNotBlank() && !VlessWire.isIpLiteral(effSni)) {
                if (orderedParams["sni"].isNullOrBlank() && orderedParams["peer"].isNullOrBlank()) {
                    orderedParams["sni"] = effSni
                }
            }
            val effHost = cfg.effectiveHostHeader()
            if (effHost.isNotBlank() && !VlessWire.isIpLiteral(effHost.substringBefore(':'))) {
                if (orderedParams["host"].isNullOrBlank()) {
                    orderedParams["host"] = effHost
                }
            }
            if (orderedParams["path"].isNullOrBlank()) {
                val fullPath = if (cfg.maxEarlyData > 0) {
                    val sep = if (cfg.wsPath.contains('?')) '&' else '?'
                    "${cfg.wsPath}${sep}ed=${cfg.maxEarlyData}"
                } else {
                    cfg.wsPath
                }
                orderedParams["path"] = fullPath
            }

            val dashedUuid = "${cfg.uuidHex.substring(0, 8)}-${cfg.uuidHex.substring(8, 12)}-" +
                "${cfg.uuidHex.substring(12, 16)}-${cfg.uuidHex.substring(16, 20)}-${cfg.uuidHex.substring(20, 32)}"
            val formattedHost = if (newHost.contains(':') && !newHost.startsWith("[")) "[$newHost]" else newHost
            val encodedQuery = orderedParams.entries.joinToString("&") { (k, v) ->
                "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
            }
            val finalRemark = buildString {
                append(cfg.remark)
                if (remarkSuffix.isNotBlank() && !cfg.remark.contains(remarkSuffix)) {
                    append(' ').append(remarkSuffix)
                }
            }
            val encodedRemark = URLEncoder.encode(finalRemark, "UTF-8").replace("+", "%20")
            val outScheme = if (cfg.isJvless) "jvless" else "vless"
            "$outScheme://$dashedUuid@$formattedHost:$newPort?$encodedQuery#$encodedRemark"
        }

        /**
         * Rebuilds a `vless://` or `jvless://` URI with updated protocol/TLS/WS fields while
         * preserving all unknown query parameters (`fp=`, `alpn=`, custom headers, etc.).
         */
        fun rebuildUri(
            rawUri: String,
            isJvlessOverride: Boolean? = null,
            tlsRecordSplitOverride: TlsRecordSplitMode? = null,
            sniOverride: String? = null,
            wsHostOverride: String? = null,
            wsPathOverride: String? = null,
            allowInsecureOverride: Boolean? = null,
            remarkOverride: String? = null,
            serverAddressOverride: String? = null,
            serverPortOverride: Int? = null,
            /**
             * LN-31: replace the embedded-desync choice carried in `?desync=`.
             *
             * `null` leaves it untouched (every other override here behaves the same way).
             * An empty string clears it, which is the "Off" state. Anything else is written
             * verbatim: a preset number or a DSL string. The parser already distinguishes the
             * two, and a stale index degrades to the classic split at send time, so no
             * validation belongs here — rejecting a user's DSL locally would be worse than
             * letting the engine refuse it.
             */
            desyncOverride: String? = null,
            desyncFakeSniOverride: String? = null,
            desyncFakeTtlOverride: Int? = null,
            deceptionDslOverride: String? = null
        ): Result<String> = runCatching {
            val cfg = parse(rawUri).getOrThrow()
            val rawSchemeLen = if (cfg.rawUri.startsWith("jvless://", ignoreCase = true)) 9 else 8
            val withoutScheme = cfg.rawUri.substring(rawSchemeLen)
            val hashIdx = withoutScheme.indexOf('#')
            val beforeHash = if (hashIdx >= 0) withoutScheme.substring(0, hashIdx) else withoutScheme
            val qIdx = beforeHash.indexOf('?')
            val rawQuery = if (qIdx >= 0) beforeHash.substring(qIdx + 1) else ""

            val orderedParams = LinkedHashMap<String, String>()
            if (rawQuery.isNotEmpty()) {
                for (pair in rawQuery.split('&')) {
                    if (pair.isBlank()) continue
                    val eq = pair.indexOf('=')
                    val k = if (eq >= 0) urlDecodeSafe(pair.substring(0, eq)).trim() else urlDecodeSafe(pair).trim()
                    val v = if (eq >= 0) urlDecodeSafe(pair.substring(eq + 1)) else ""
                    if (k.isNotEmpty()) orderedParams[k] = v
                }
            }
            // Import-only compatibility for old links: preserve the real TLS name,
            // but do not emit the retired alias/relay option in edited or clean-IP URIs.
            if (orderedParams.keys.any { it.equals("front_sni", ignoreCase = true) }) {
                orderedParams.keys.removeAll { it.equals("front_sni", ignoreCase = true) }
                orderedParams["sni"] = cfg.sni
            }
            orderedParams.keys.removeAll { it.equals("sni_forwarder", ignoreCase = true) }
            orderedParams.putIfAbsent("encryption", "none")
            orderedParams.putIfAbsent("security", if (cfg.useTls) "tls" else "none")
            orderedParams.putIfAbsent("type", "ws")

            if (sniOverride != null) {
                orderedParams.remove("front_sni")
                val clean = sniOverride.trim()
                if (clean.isEmpty()) {
                    orderedParams.remove("sni")
                    orderedParams.remove("peer")
                } else {
                    orderedParams["sni"] = clean
                    orderedParams.remove("peer")
                }
            }
            if (wsHostOverride != null) {
                val clean = wsHostOverride.trim()
                if (clean.isEmpty()) orderedParams.remove("host") else orderedParams["host"] = clean
            }
            if (wsPathOverride != null) {
                val clean = wsPathOverride.trim().let { if (it.isEmpty()) "/" else if (it.startsWith("/")) it else "/$it" }
                orderedParams["path"] = clean
            }
            if (allowInsecureOverride != null) {
                orderedParams.remove("insecure")
                if (allowInsecureOverride) orderedParams["allowInsecure"] = "1" else orderedParams.remove("allowInsecure")
            }
            if (tlsRecordSplitOverride != null) {
                orderedParams.remove("recordsplit")
                if (tlsRecordSplitOverride == TlsRecordSplitMode.AUTO_ADAPTIVE) {
                    orderedParams.remove("tlssplit")
                } else {
                    orderedParams["tlssplit"] = tlsRecordSplitOverride.toParamValue()
                }
            }
            if (desyncOverride != null) {
                val clean = desyncOverride.trim()
                // "off" and "" both mean Off; writing `desync=off` would also parse as Off but
                // leaving the key out keeps a shared URI clean for clients that do not know it.
                if (clean.isEmpty() || clean.equals("off", ignoreCase = true)) {
                    orderedParams.remove("desync")
                } else {
                    orderedParams["desync"] = clean
                }
            }

            if (desyncFakeSniOverride != null) {
                val clean = desyncFakeSniOverride.trim().lowercase()
                require(clean.isEmpty() || Regex("[a-z0-9.*?#-]{3,127}").matches(clean)) { "Invalid decoy SNI" }
                if (clean.isEmpty()) orderedParams.remove("desync_sni") else orderedParams["desync_sni"] = clean
            }
            if (desyncFakeTtlOverride != null) {
                require(desyncFakeTtlOverride == 0 || desyncFakeTtlOverride in 2..12)
                if (desyncFakeTtlOverride == 0) orderedParams.remove("desync_ttl")
                else orderedParams["desync_ttl"] = desyncFakeTtlOverride.toString()
            }
            if (deceptionDslOverride != null) {
                val clean = deceptionDslOverride.trim()
                if (clean.isEmpty()) orderedParams.remove("deception") else orderedParams["deception"] = clean
            }

            val dashedUuid = "${cfg.uuidHex.substring(0, 8)}-${cfg.uuidHex.substring(8, 12)}-" +
                "${cfg.uuidHex.substring(12, 16)}-${cfg.uuidHex.substring(16, 20)}-${cfg.uuidHex.substring(20, 32)}"
            val nextHost = (serverAddressOverride?.trim()?.removePrefix("[")?.removeSuffix("]")?.takeIf { it.isNotEmpty() }
                ?: cfg.serverAddress)
            val nextPort = (serverPortOverride?.takeIf { it in 1..65535 } ?: cfg.serverPort)
            val formattedHost = if (nextHost.contains(':') && !nextHost.startsWith("[")) "[$nextHost]" else nextHost
            val encodedQuery = orderedParams.entries.joinToString("&") { (k, v) ->
                "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
            }
            val finalRemark = remarkOverride?.trim() ?: cfg.remark
            val encodedRemark = URLEncoder.encode(finalRemark, "UTF-8").replace("+", "%20")
            val outScheme = if (isJvlessOverride ?: cfg.isJvless) "jvless" else "vless"
            val rebuilt = if (encodedRemark.isNotEmpty()) {
                "$outScheme://$dashedUuid@$formattedHost:$nextPort?$encodedQuery#$encodedRemark"
            } else {
                "$outScheme://$dashedUuid@$formattedHost:$nextPort?$encodedQuery"
            }
            if (deceptionDslOverride != null || cfg.usesDeception) parse(rebuilt).getOrThrow()
            rebuilt
        }

        private fun normalizeVlessSchemeLine(line: String): String? = when {
            line.startsWith("jvless://", ignoreCase = true) -> "jvless://" + line.substring(9)
            line.startsWith("vless://", ignoreCase = true) -> "vless://" + line.substring(8)
            else -> null
        }

        private fun extractVlessLine(rawInput: String): String? {
            val trimmed = rawInput.trim()
            if (trimmed.isEmpty()) return null
            trimmed.lineSequence()
                .map { it.trim() }
                .firstNotNullOfOrNull { normalizeVlessSchemeLine(it) }
                ?.let { return it }

            // Also support single-line Base64 / Base64URL encoded subscription snippets
            val compact = trimmed.replace("\\s".toRegex(), "")
            val decoded = runCatching {
                String(Base64.getDecoder().decode(compact), Charsets.UTF_8)
            }.recoverCatching {
                val padded = compact.replace('-', '+').replace('_', '/').let { s ->
                    val rem = s.length % 4
                    if (rem == 0) s else s + "=".repeat(4 - rem)
                }
                String(Base64.getDecoder().decode(padded), Charsets.UTF_8)
            }.getOrNull() ?: return null

            return decoded.lineSequence()
                .map { it.trim() }
                .firstNotNullOfOrNull { normalizeVlessSchemeLine(it) }
        }

        private fun splitHostAndPort(hostPort: String, defaultPort: Int): Pair<String, Int> {
            val s = hostPort.trim().trimEnd('/')
            if (s.startsWith("[")) {
                val closeIdx = s.indexOf(']')
                require(closeIdx > 1) { "Malformed IPv6 bracket address" }
                val ipv6 = s.substring(1, closeIdx)
                val rem = s.substring(closeIdx + 1)
                val port = if (rem.startsWith(":")) {
                    rem.substring(1).toIntOrNull() ?: throw IllegalArgumentException("Invalid port")
                } else {
                    defaultPort
                }
                return ipv6 to port
            }
            val firstColon = s.indexOf(':')
            val lastColon = s.lastIndexOf(':')
            if (firstColon > 0 && firstColon == lastColon) {
                val h = s.substring(0, firstColon).trim()
                val p = s.substring(firstColon + 1).trim().toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid port in $s")
                return h to p
            }
            return s to defaultPort
        }

        private fun parseQueryParams(rawQuery: String): Map<String, String> {
            if (rawQuery.isBlank()) return emptyMap()
            val out = LinkedHashMap<String, String>()
            for (part in rawQuery.split('&')) {
                if (part.isBlank()) continue
                val eq = part.indexOf('=')
                if (eq < 0) {
                    out[urlDecodeSafe(part).lowercase()] = ""
                } else {
                    val k = urlDecodeSafe(part.substring(0, eq)).trim().lowercase()
                    val v = urlDecodeSafe(part.substring(eq + 1))
                    if (k.isNotEmpty()) out[k] = v
                }
            }
            return out
        }

        /**
         * Matches Xray-core & Cloudflare Worker early-data convention:
         * `/?ed=2048` -> wire path `"/"` + `maxEarlyData = 2048`
         * `/ws?token=abc&ed=2560` -> wire path `"/ws?token=abc"` + `maxEarlyData = 2560`
         */
        private fun extractAndStripEarlyDataFromPath(rawPath: String): Pair<String, Int> {
            val normalized = if (rawPath.startsWith("/")) rawPath else "/$rawPath"
            val qIdx = normalized.indexOf('?')
            if (qIdx < 0) return sanitizePath(normalized) to 0

            val basePath = normalized.substring(0, qIdx).ifEmpty { "/" }
            val query = normalized.substring(qIdx + 1)
            var foundEd = 0
            val keptParams = ArrayList<String>()
            for (seg in query.split('&')) {
                if (seg.isBlank()) continue
                val eq = seg.indexOf('=')
                val key = (if (eq >= 0) seg.substring(0, eq) else seg).trim().lowercase()
                val value = if (eq >= 0) seg.substring(eq + 1).trim() else ""
                if (key == "ed" || key == "maxearlydata") {
                    value.toIntOrNull()?.let { if (it > 0) foundEd = it }
                } else {
                    keptParams += seg
                }
            }
            val finalPath = if (keptParams.isEmpty()) {
                basePath
            } else {
                "$basePath?${keptParams.joinToString("&")}"
            }
            return sanitizePath(finalPath) to foundEd
        }

        private fun sanitizePath(p: String): String =
            p.replace("\r", "").replace("\n", "").replace(" ", "%20").ifBlank { "/" }

        private fun sanitizeHeaderToken(s: String): String =
            s.trim().replace("\r", "").replace("\n", "")

        private fun urlDecodeSafe(s: String): String = runCatching {
            // Preserve '+' inside query values before URLDecoder converts '+' -> space unless %2B
            URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        }.getOrDefault(s)

        private fun String?.isTruthy(): Boolean {
            val v = this?.trim()?.lowercase() ?: return false
            return v == "1" || v == "true" || v == "yes"
        }
    }
}

internal fun eligibleVlessEarlyData(maxEarlyData: Int, payload: ByteArray): ByteArray? {
    if (maxEarlyData <= 0 || payload.isEmpty() || payload.size > maxEarlyData) return null
    return payload.copyOf()
}

/**
 * Spec-exact VLESS v0 Wire Header Encoder & Decoder (`XTLS/Xray-core/proxy/vless/encoding`).
 *
 * Request format:
 *   [1B Version = 0x00]
 *   [16B UUID]
 *   [1B AddonsLen = 0x00]
 *   [1B Command: 0x01 = TCP, 0x02 = UDP]
 *   [2B Port (Big-Endian)]
 *   [1B AddressType: 0x01 = IPv4(4B), 0x02 = Domain(1B len + ASCII), 0x03 = IPv6(16B)]
 *   [Address]
 */
object VlessWire {
    const val VERSION_0: Byte = 0x00
    const val VERSION_JVLESS: Byte = 0x78
    const val CMD_TCP: Int = 0x01
    const val CMD_UDP: Int = 0x02

    const val ATYP_IPV4: Int = 0x01
    const val ATYP_DOMAIN: Int = 0x02
    const val ATYP_IPV6: Int = 0x03

    private val IPV4_RE = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun isIpv4Literal(host: String): Boolean {
        if (!IPV4_RE.matches(host)) return false
        return host.split('.').all { (it.toIntOrNull() ?: -1) in 0..255 }
    }

    fun isIpLiteral(host: String): Boolean {
        val clean = host.removePrefix("[").removeSuffix("]")
        return isIpv4Literal(clean) || clean.contains(':')
    }

    /**
     * Which family a *literal* address is, or `null` when `host` is a name.
     *
     * The distinction matters for the IPv4-trap learner (Fix-13): a v6 literal is
     * IPv6, a v4 literal is IPv4, but a name says nothing on its own -- the caller
     * has to know how it was resolved. Returning null instead of `false` keeps
     * "I don't know" from being silently read as "IPv4", which is what made every
     * domain-based VLESS server look like a v4 stream.
     */
    fun literalFamilyIsIpv6(host: String): Boolean? {
        val clean = host.trim().removePrefix("[").removeSuffix("]")
        if (isIpv4Literal(clean)) return false
        if (clean.contains(':')) return true
        return null
    }

    fun encodeRequestHeader(
        uuidBytes: ByteArray,
        command: Int,
        targetHost: String,
        targetPort: Int,
        wireVersion: Byte = VERSION_0
    ): ByteArray {
        require(uuidBytes.size == 16) { "UUID must be 16 bytes" }
        val cleanHost = targetHost.trim().removePrefix("[").removeSuffix("]")
        val out = ByteArrayOutputStream(48)
        out.write(wireVersion.toInt() and 0xff)
        out.write(uuidBytes)
        out.write(0x00) // Addons length = 0
        out.write(command and 0xff)
        out.write((targetPort ushr 8) and 0xff)
        out.write(targetPort and 0xff)

        when {
            isIpv4Literal(cleanHost) -> {
                out.write(ATYP_IPV4)
                for (part in cleanHost.split('.')) {
                    out.write(part.toInt() and 0xff)
                }
            }
            cleanHost.contains(':') -> {
                val addr = InetAddress.getByName(cleanHost)
                require(addr is Inet6Address && addr.address.size == 16) {
                    "Invalid IPv6 target: $cleanHost"
                }
                out.write(ATYP_IPV6)
                out.write(addr.address)
            }
            else -> {
                val domainBytes = cleanHost.toByteArray(Charsets.US_ASCII)
                require(domainBytes.size in 1..255) { "Invalid domain length: ${domainBytes.size}" }
                out.write(ATYP_DOMAIN)
                out.write(domainBytes.size)
                out.write(domainBytes)
            }
        }
        return out.toByteArray()
    }

    /**
     * Reads and strips the one-time server response header `[expectedVersion, addonsLen, ...addons]`
     * (`0x00` for standard `vless://`, `0x78` `'x'` for `jvless://`) from the incoming stream.
     * Returns `false` on clean immediate EOF.
     */
    fun consumeResponseHeader(
        input: InputStream,
        expectedVersion: Byte = VERSION_0
    ): Boolean {
        val version = input.read()
        if (version < 0) return false
        val expected = expectedVersion.toInt() and 0xff
        if (version != expected) {
            throw IOException("Unexpected VLESS response version: $version (expected $expected)")
        }
        val addonsLen = input.read()
        if (addonsLen < 0) throw EOFException("Truncated VLESS response header")
        var rem = addonsLen
        while (rem > 0) {
            val skipped = input.skip(rem.toLong())
            if (skipped > 0) {
                rem -= skipped.toInt()
            } else {
                if (input.read() < 0) throw EOFException("Truncated VLESS response addons")
                rem--
            }
        }
        return true
    }
}

/**
 * Lightweight zero-dependency RFC 6455 WebSocket client connection with C11 64-bit XOR frame
 * masking (`ShroudlyNative.wsXorMask`), 0-RTT Early Data (`Sec-WebSocket-Protocol` raw Base64URL),
 * and `LN-05` (`Samizdat` + Geph5 `ObfsParams`) HTTP 101 length padding + `20,480`-byte initial
 * stream slicing with bounded `1..12ms` micro-jitter across the first `8` frames.
 */
class VlessWebSocketConnection private constructor(
    private val rawInput: BufferedInputStream,
    private val rawOutput: OutputStream,
    private val obfuscateBurstFrames: Boolean = false,
    private val burstMicroJitterMaxMs: Int = 0,
    private val initialObfsWindowBytes: Int = DEFAULT_OBFS_WINDOW_BYTES,
    private val obfsMinSliceBytes: Int = DEFAULT_OBFS_MIN_SLICE_BYTES,
    private val obfsMaxSliceBytes: Int = DEFAULT_OBFS_MAX_SLICE_BYTES,
    private val maxJitteredFrames: Int = DEFAULT_OBFS_MAX_JITTERED_FRAMES,
    internal val upgradeRequestByteLength: Int = 0,
    /**
     * BUG-2026-140: the connected WAN peer, or null when a local SOCKS front hid it.
     *
     * The trap learner has to know which address family a stream actually used. The old answer
     * was inferred from the *hostname* plus `preferIpv6` -- a guess. Through the Shroudly SOCKS
     * front the engine never resolves the name at all (the C11 side picks the family), so the
     * guess was wrong by construction: every stream behind the front was reported as IPv4, which
     * is exactly the family the learner is supposed to be suspicious of. Snapshotting the
     * connected socket is the only answer that is a measurement rather than an inference, and
     * `null` says "unknown" instead of silently claiming IPv4.
     */
    internal val remoteAddress: InetAddress? = null,
    private val onAdjustReadTimeout: ((Int) -> Unit)? = null,
    private val onCloseUnderlying: () -> Unit
) : AutoCloseable {

    data class ObfsParams(
        val enabled: Boolean = true,
        val initialWindowBytes: Int = DEFAULT_OBFS_WINDOW_BYTES,
        val minSliceBytes: Int = DEFAULT_OBFS_MIN_SLICE_BYTES,
        val maxSliceBytes: Int = DEFAULT_OBFS_MAX_SLICE_BYTES,
        val microJitterMaxMs: Int = DEFAULT_OBFS_MICRO_JITTER_MAX_MS,
        val maxJitteredFrames: Int = DEFAULT_OBFS_MAX_JITTERED_FRAMES
    )

    fun setReadTimeoutMs(timeoutMs: Int) {
        if (!closed.get()) {
            onAdjustReadTimeout?.invoke(timeoutMs.coerceAtLeast(50))
        }
    }

    private val writeLock = Any()
    private val closed = AtomicBoolean(false)
    // Armed ONLY after `sendInitialVlessTcpBurst` transmits Frame #1 with 100% intact VLESS header,
    // so direct callers of `sendBinaryFrameInPlace` (including `CMD_UDP`) can NEVER split a VLESS
    // v0 header or length-prefixed UDP datagram (`BUG-2026-017`).
    private val obfsWindowBytesRemaining = AtomicInteger(0)
    @Volatile
    private var followUpJitterEnabled: Boolean = false

    internal val binaryFramesSentCount = AtomicInteger(0)
    internal val jitteredFramesSentCount = AtomicInteger(0)
    internal val obfsPaddingPingsSentCount = AtomicInteger(0)
    internal val pongFramesReceivedCount = AtomicInteger(0)

    internal fun obfsWindowBytesRemainingForTest(): Int = obfsWindowBytesRemaining.get()

    val payloadInputStream: InputStream = WsPayloadInputStream()

    /**
     * Non-destructive 1 ms liveness peek used by `VlessWarmConnectionPool` before handing a
     * pre-warmed `FULL_WS_0RTT` connection to an incoming application stream.
     *
     * Detects both kernel `CLOSE_WAIT` (`EOF = -1`) and server-initiated WebSocket `Close (0x08)`
     * frames (e.g. `Xray-core`'s 4-second inbound VLESS handshake timeout) while preserving any
     * server `Ping (0x09)` / `Pong (0x0A)` frames inside [rawInput] via `mark`/`reset`.
     */
    internal fun peekUnderlyingIdleAlive(
        underlyingSocket: Socket,
        restoreTimeoutMs: Int
    ): Boolean {
        if (closed.get() ||
            underlyingSocket.isClosed ||
            !underlyingSocket.isConnected ||
            underlyingSocket.isInputShutdown ||
            underlyingSocket.isOutputShutdown
        ) {
            return false
        }
        return try {
            underlyingSocket.soTimeout = 1
            rawInput.mark(4)
            val b = try {
                rawInput.read()
            } catch (_: SocketTimeoutException) {
                return true
            }
            if (b < 0) {
                false
            } else {
                val rsv = b and 0x70
                val opcode = b and 0x0f
                if (rsv != 0 || opcode == 0x08) {
                    false
                } else if (opcode == 0x09 || opcode == 0x0A || opcode == 0x02 || opcode == 0x01) {
                    rawInput.reset()
                    true
                } else {
                    false
                }
            }
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { underlyingSocket.soTimeout = restoreTimeoutMs }
        }
    }

    /**
     * Sends a binary WebSocket frame as a single intact RFC 6455 message without slicing
     * (mandatory for `CMD_UDP` datagrams on Cloudflare Workers where `event.data` must hold the
     * complete `[VLESS Header + 2B UDP length + datagram]`), while keeping caller's array pristine.
     */
    fun sendUnslicedBinaryFrame(
        data: ByteArray,
        offset: Int = 0,
        length: Int = data.size - offset,
        appendObfsPing: Boolean = true
    ) {
        if (length <= 0 || closed.get()) return
        val copy = data.copyOfRange(offset, offset + length)
        val firstOnPipe = binaryFramesSentCount.get() == 0
        obfsWindowBytesRemaining.set(0)
        writeSingleMaskedBinaryFrame(copy, 0, length)
        if (firstOnPipe && appendObfsPing && obfuscateBurstFrames) {
            sendRandomObfsPaddingPing(minBytes = 12, maxBytes = 68)
        }
    }

    /**
     * Sends a binary WebSocket frame while copying `[offset, offset + length)` so the caller's
     * array remains untouched.
     */
    fun sendBinaryFrame(data: ByteArray, offset: Int = 0, length: Int = data.size - offset) {
        if (length <= 0 || closed.get()) return
        val copy = data.copyOfRange(offset, offset + length)
        sendBinaryFrameInPlace(copy, 0, length)
    }

    /**
     * Sends the initial `[VLESS v0 Header + initialAppBytes]` TCP stream burst.
     *
     * When [obfuscateBurstFrames] is enabled:
     * - Keeps 100% of [vlessHeaderLen] intact inside Frame #1 (plus a randomized `16..56`-byte
     *   prefix of `initialAppBytes` when `appBytesLen >= 64`) so both Cloudflare Workers
     *   (`edgetunnel` / `BPB`) and `Xray-core` / `sing-box` parse the complete VLESS header cleanly.
     * - Injects a variable-length RFC 6455 `PING (0x09)` control frame (`12..96` random bytes)
     *   that is consumed by the remote WebSocket layer without touching the VLESS byte stream.
     * - Slices the remaining inner TLS `ClientHello` / HTTP request across `1..2` irregular
     *   binary frames with optional bounded micro-jitter (`1..burstMicroJitterMaxMs` ms).
     */
    private fun maybeSleepObfsMicroJitter(allowJitter: Boolean) {
        if (!allowJitter || burstMicroJitterMaxMs <= 0 || maxJitteredFrames <= 0) return
        while (true) {
            val cur = jitteredFramesSentCount.get()
            if (cur >= maxJitteredFrames) return
            if (jitteredFramesSentCount.compareAndSet(cur, cur + 1)) break
        }
        val jitterMs = ThreadLocalRandom.current().nextInt(1, burstMicroJitterMaxMs + 1).toLong()
        try {
            Thread.sleep(jitterMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private fun consumeObfsWindow(requestedBytes: Int): Int {
        if (requestedBytes <= 0) return 0
        while (true) {
            val rem = obfsWindowBytesRemaining.get()
            if (rem <= 0) return 0
            val take = minOf(rem, requestedBytes)
            if (obfsWindowBytesRemaining.compareAndSet(rem, rem - take)) {
                return take
            }
        }
    }

    private fun writeSlicedObfsSpan(
        scratch: ByteArray,
        startOffset: Int,
        spanLength: Int,
        allowJitter: Boolean
    ) {
        if (spanLength <= 0 || closed.get()) return
        val minSlice = obfsMinSliceBytes.coerceAtLeast(24)
        val maxSlice = obfsMaxSliceBytes.coerceAtLeast(minSlice)
        if (spanLength <= minSlice + 24) {
            if (binaryFramesSentCount.get() in 1 until maxJitteredFrames) {
                maybeSleepObfsMicroJitter(allowJitter)
            }
            writeSingleMaskedBinaryFrame(scratch, startOffset, spanLength)
            return
        }
        val rng = ThreadLocalRandom.current()
        var pos = startOffset
        val end = startOffset + spanLength
        var pendingUnflushed = false
        while (pos < end && !closed.get()) {
            val left = end - pos
            val chunk = if (left <= maxSlice) {
                if (left >= minSlice * 2) {
                    val hi = (left - 24).coerceAtLeast(minSlice)
                    if (hi > minSlice) rng.nextInt(minSlice, hi + 1) else left
                } else {
                    left
                }
            } else {
                val hi = minOf(maxSlice, left - 24).coerceAtLeast(minSlice)
                if (hi > minSlice) rng.nextInt(minSlice, hi + 1) else minSlice
            }
            val inInitialJitterWindow = binaryFramesSentCount.get() in 1 until maxJitteredFrames
            if (inInitialJitterWindow) {
                maybeSleepObfsMicroJitter(allowJitter)
            }
            val flushNow = inInitialJitterWindow || (pos + chunk >= end)
            writeSingleMaskedBinaryFrame(scratch, pos, chunk, flushNow = flushNow)
            pendingUnflushed = !flushNow
            pos += chunk
        }
        if (pendingUnflushed && !closed.get()) {
            synchronized(writeLock) {
                if (!closed.get()) rawOutput.flush()
            }
        }
    }

    fun sendInitialVlessTcpBurst(
        combinedFirst: ByteArray,
        vlessHeaderLen: Int,
        allowMicroJitter: Boolean = true
    ) {
        if (combinedFirst.isEmpty() || closed.get()) return

        val appBytesLen = combinedFirst.size - vlessHeaderLen
        if (!obfuscateBurstFrames || vlessHeaderLen <= 0 || appBytesLen < 0 || initialObfsWindowBytes <= 0) {
            followUpJitterEnabled = false
            obfsWindowBytesRemaining.set(0)
            writeSingleMaskedBinaryFrame(combinedFirst, 0, combinedFirst.size)
            return
        }

        followUpJitterEnabled = allowMicroJitter
        val remainingAfterFirstWrite = (initialObfsWindowBytes - combinedFirst.size).coerceAtLeast(0)

        if (appBytesLen < MIN_OBFS_SLICE_APP_BYTES) {
            writeSingleMaskedBinaryFrame(combinedFirst, 0, combinedFirst.size)
            if (appBytesLen > 0) {
                sendRandomObfsPaddingPing(minBytes = 12, maxBytes = 72)
            }
            obfsWindowBytesRemaining.set(remainingAfterFirstWrite)
            return
        }

        val rng = ThreadLocalRandom.current()
        val maxPrefix = minOf(56, appBytesLen - 20)
        val prefixAppBytes = if (maxPrefix > 16) rng.nextInt(16, maxPrefix + 1) else 16
        val len1 = vlessHeaderLen + prefixAppBytes
        val rem = combinedFirst.size - len1

        // Frame #1 ALWAYS carries 100% of `vlessHeaderLen` + initial app bytes (`BUG-2026-017`).
        writeSingleMaskedBinaryFrame(combinedFirst, 0, len1)
        sendRandomObfsPaddingPing(minBytes = 12, maxBytes = 96)

        val windowInFirstRest = minOf(rem, (initialObfsWindowBytes - len1).coerceAtLeast(0))
        if (windowInFirstRest > 0) {
            writeSlicedObfsSpan(combinedFirst, len1, windowInFirstRest, allowMicroJitter)
        }
        val unslicedTail = rem - windowInFirstRest
        if (unslicedTail > 0) {
            writeSingleMaskedBinaryFrame(combinedFirst, len1 + windowInFirstRest, unslicedTail)
        }
        obfsWindowBytesRemaining.set(remainingAfterFirstWrite)
    }

    /**
     * LN-10: Transmits a sustained multi-packet scanner probe (`5` flushed WS Binary frames +
     * `5` interleaved RFC 6455 `PING` frames = `10` post-upgrade outbound segments, `11` total
     * post-handshake C->S TCP packets including HTTP Upgrade, eliciting `7+` post-handshake S->C
     * TCP packets including `101` + `5` `PONG`s + VLESS HTTP response) BEFORE `\r\n\r\n` finishes.
     *
     * Defeats Iran's stateful 6-packet post-handshake connection freeze: any candidate IP whose
     * flow freezes at packet <= 6 drops the trailing frames and never delivers the HTTP response.
     * Frame #1 always preserves 100% of [vlessHeaderLen] intact (`BUG-2026-017` invariant).
     *
     * @return Total deliberate local micro-pacing duration in nanoseconds so callers can subtract
     *         it from measured wire RTT.
     */
    internal fun sendSustainedScannerProbeBurst(
        firstChunk: ByteArray,
        vlessHeaderLen: Int
    ): Long {
        if (firstChunk.isEmpty() || closed.get()) return 0L
        val safeHdrLen = vlessHeaderLen.coerceIn(0, firstChunk.size)
        val appLen = firstChunk.size - safeHdrLen
        if (appLen < 16) {
            val copy = firstChunk.copyOf()
            writeSingleMaskedBinaryFrame(copy, 0, copy.size)
            repeat(6) {
                sendRandomObfsPaddingPing(minBytes = 32, maxBytes = 104)
            }
            return 0L
        }

        // Partition app payload into 5 non-empty slices:
        // Frame #1 = [0 .. safeHdrLen + s1) (100% intact VLESS v0 header + initial request bytes)
        // Frames #2..#5 = remaining 4 slices completing "\r\n\r\n" only on Frame #5!
        val baseStep = (appLen / 5).coerceAtLeast(3)
        val c1 = baseStep
        val c2 = (baseStep * 2).coerceAtMost(appLen - 3)
        val c3 = (baseStep * 3).coerceAtMost(appLen - 2)
        val c4 = (baseStep * 4).coerceAtMost(appLen - 1)
        val cuts = intArrayOf(0, c1, c2, c3, c4, appLen)

        var totalPacingNs = 0L
        for (segIdx in 0 until 5) {
            val appStart = cuts[segIdx]
            val appEnd = cuts[segIdx + 1]
            val sliceBytes = if (segIdx == 0) {
                firstChunk.copyOfRange(0, safeHdrLen + appEnd)
            } else {
                firstChunk.copyOfRange(safeHdrLen + appStart, safeHdrLen + appEnd)
            }
            if (sliceBytes.isNotEmpty()) {
                writeSingleMaskedBinaryFrame(sliceBytes, 0, sliceBytes.size)
            }
            sendRandomObfsPaddingPing(minBytes = 32, maxBytes = 108)
            if (segIdx < 4) {
                val tSleep = System.nanoTime()
                try {
                    Thread.sleep(1L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw IOException("Scanner probe interrupted")
                }
                totalPacingNs += (System.nanoTime() - tSleep).coerceAtLeast(0L)
            }
        }
        return totalPacingNs
    }

    /**
     * Zero-allocation hot-path writer: masks `scratch[offset .. offset + length)` in-place
     * and writes `[RFC 6455 header + 4B mask + masked payload]` under `writeLock`.
     * Across the `LN-05` initial `20,480`-byte stream window after [sendInitialVlessTcpBurst],
     * slices payload spans into variable `[64 .. 512]`-byte frames (with `1..12ms` micro-jitter
     * strictly capped to the first `8` frames); all subsequent bulk traffic runs with zero overhead.
     */
    fun sendBinaryFrameInPlace(scratch: ByteArray, offset: Int, length: Int) {
        if (length <= 0 || closed.get()) return
        val claimedWindow = if (obfsWindowBytesRemaining.get() > 0) consumeObfsWindow(length) else 0
        if (claimedWindow > 0) {
            writeSlicedObfsSpan(scratch, offset, claimedWindow, followUpJitterEnabled)
            val rest = length - claimedWindow
            if (rest > 0) {
                writeSingleMaskedBinaryFrame(scratch, offset + claimedWindow, rest)
            }
            return
        }
        writeSingleMaskedBinaryFrame(scratch, offset, length)
    }

    private fun writeSingleMaskedBinaryFrame(
        scratch: ByteArray,
        offset: Int,
        length: Int,
        flushNow: Boolean = true
    ) {
        if (length <= 0 || closed.get()) return
        val rnd = ThreadLocalRandom.current().nextInt()
        val maskKey = byteArrayOf(
            (rnd ushr 24).toByte(),
            (rnd ushr 16).toByte(),
            (rnd ushr 8).toByte(),
            rnd.toByte()
        )
        ShroudlyNative.wsXorMask(scratch, offset, length, maskKey)

        val header = ByteArray(14)
        var hLen = 0
        header[hLen++] = 0x82.toByte() // FIN = 1, Opcode = 0x2 (Binary)
        when {
            length <= 125 -> {
                header[hLen++] = (0x80 or length).toByte()
            }
            length <= 65535 -> {
                header[hLen++] = (0x80 or 126).toByte()
                header[hLen++] = ((length ushr 8) and 0xff).toByte()
                header[hLen++] = (length and 0xff).toByte()
            }
            else -> {
                header[hLen++] = (0x80 or 127).toByte()
                val l = length.toLong()
                for (shift in 56 downTo 0 step 8) {
                    header[hLen++] = ((l ushr shift) and 0xffL).toByte()
                }
            }
        }
        System.arraycopy(maskKey, 0, header, hLen, 4)
        hLen += 4

        synchronized(writeLock) {
            if (closed.get()) throw IOException("WebSocket closed")
            rawOutput.write(header, 0, hLen)
            rawOutput.write(scratch, offset, length)
            if (flushNow) {
                rawOutput.flush()
            }
        }
        binaryFramesSentCount.incrementAndGet()
    }

    private fun sendRandomObfsPaddingPing(minBytes: Int, maxBytes: Int) {
        if (closed.get()) return
        val rng = ThreadLocalRandom.current()
        val padLen = rng.nextInt(minBytes, maxBytes.coerceAtMost(125) + 1)
        val pad = ByteArray(padLen)
        rng.nextBytes(pad)
        runCatching {
            sendControlFrame(0x09, pad)
            obfsPaddingPingsSentCount.incrementAndGet()
        }
    }

    private fun sendControlFrame(opcode: Int, payload: ByteArray = ByteArray(0)) {
        if (closed.get()) return
        val len = payload.size.coerceAtMost(125)
        val rnd = ThreadLocalRandom.current().nextInt()
        val maskKey = byteArrayOf(
            (rnd ushr 24).toByte(),
            (rnd ushr 16).toByte(),
            (rnd ushr 8).toByte(),
            rnd.toByte()
        )
        val body = payload.copyOf(len)
        ShroudlyNative.wsXorMask(body, 0, len, maskKey)

        val frame = ByteArray(6 + len)
        frame[0] = (0x80 or (opcode and 0x0f)).toByte()
        frame[1] = (0x80 or len).toByte()
        System.arraycopy(maskKey, 0, frame, 2, 4)
        if (len > 0) System.arraycopy(body, 0, frame, 6, len)

        synchronized(writeLock) {
            if (closed.get()) return
            rawOutput.write(frame)
            rawOutput.flush()
        }
    }

    fun sendPingQuietly(payload: ByteArray = ByteArray(0)): Boolean =
        runCatching {
            if (closed.get()) return false
            sendControlFrame(0x09, payload)
            true
        }.getOrDefault(false)

    fun sendCloseQuietly() {
        runCatching { sendControlFrame(0x08) }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            onCloseUnderlying()
        }
    }

    private inner class WsPayloadInputStream : InputStream() {
        private var currentFrameRemaining: Long = 0L
        private var currentFrameMasked: Boolean = false
        private val currentMaskKey = ByteArray(4)
        private var currentFrameReadOffset: Int = 0
        private var expectingContinuation: Boolean = false
        private var closedByPeer: Boolean = false
        private val singleByte = ByteArray(1)

        override fun read(): Int {
            val n = read(singleByte, 0, 1)
            return if (n <= 0) -1 else (singleByte[0].toInt() and 0xff)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (currentFrameRemaining <= 0L) {
                if (closedByPeer) return -1
                if (!advanceNextDataFrame()) return -1
            }
            val toRead = minOf(len.toLong(), currentFrameRemaining).toInt()
            val got = rawInput.read(b, off, toRead)
            if (got < 0) {
                closedByPeer = true
                return -1
            }
            if (currentFrameMasked && got > 0) {
                for (i in 0 until got) {
                    val m = currentMaskKey[(currentFrameReadOffset + i) and 3]
                    b[off + i] = (b[off + i].toInt() xor m.toInt()).toByte()
                }
            }
            currentFrameReadOffset += got
            currentFrameRemaining -= got.toLong()
            return got
        }

        private fun advanceNextDataFrame(): Boolean {
            while (true) {
                val b0 = rawInput.read()
                if (b0 < 0) {
                    closedByPeer = true
                    return false
                }
                val b1 = rawInput.read()
                if (b1 < 0) throw EOFException("Truncated WebSocket frame header")

                val fin = (b0 and 0x80) != 0
                val rsv = b0 and 0x70
                if (rsv != 0) {
                    throw IOException("Non-zero WebSocket RSV bits without negotiated extension: 0x${rsv.toString(16)}")
                }
                val opcode = b0 and 0x0f
                val masked = (b1 and 0x80) != 0
                // RFC 6455 §5.1: server-to-client frames MUST NOT be masked; a masked frame is hostile.
                if (masked) {
                    throw IOException("Masked WebSocket frame from server (RFC 6455 §5.1: server MUST NOT mask)")
                }
                val rawLen = b1 and 0x7f
                if (opcode >= 0x08) {
                    if (!fin) {
                        throw IOException("Fragmented WebSocket control frame (opcode=0x${opcode.toString(16)})")
                    }
                    if (rawLen > 125) {
                        throw IOException("Oversized WebSocket control frame (lenIndicator=$rawLen, opcode=0x${opcode.toString(16)})")
                    }
                }

                var payloadLen = rawLen.toLong()
                if (payloadLen == 126L) {
                    val hi = rawInput.read()
                    val lo = rawInput.read()
                    if (hi < 0 || lo < 0) throw EOFException("Truncated WS 16-bit length")
                    payloadLen = ((hi shl 8) or lo).toLong()
                    if (payloadLen > MAX_WS_FRAME_BYTES) {
                        throw IOException("WebSocket frame exceeds 16 MB safety cap: $payloadLen")
                    }
                } else if (payloadLen == 127L) {
                    var l = 0L
                    repeat(8) {
                        val v = rawInput.read()
                        if (v < 0) throw EOFException("Truncated WS 64-bit length")
                        l = (l shl 8) or v.toLong()
                    }
                    if (l < 0L || l > MAX_WS_FRAME_BYTES) {
                        throw IOException("WebSocket frame exceeds 16 MB safety cap: $l")
                    }
                    payloadLen = l
                }

                val maskKey = ByteArray(4)
                if (masked) {
                    readExact(rawInput, maskKey, 0, 4)
                }

                when (opcode) {
                    0x00 -> {
                        if (!expectingContinuation) {
                            throw IOException("Unexpected WebSocket continuation frame (opcode=0x00)")
                        }
                        expectingContinuation = !fin
                        if (payloadLen == 0L) continue
                        currentFrameRemaining = payloadLen
                        currentFrameMasked = masked
                        if (masked) System.arraycopy(maskKey, 0, currentMaskKey, 0, 4)
                        currentFrameReadOffset = 0
                        return true
                    }
                    0x01, 0x02 -> {
                        if (expectingContinuation) {
                            throw IOException("New WebSocket data frame (opcode=0x${opcode.toString(16)}) before FIN")
                        }
                        expectingContinuation = !fin
                        if (payloadLen == 0L) continue
                        currentFrameRemaining = payloadLen
                        currentFrameMasked = masked
                        if (masked) System.arraycopy(maskKey, 0, currentMaskKey, 0, 4)
                        currentFrameReadOffset = 0
                        return true
                    }
                    0x08 -> { // Close (RFC 6455 §5.5.1: 0 bytes or >= 2 bytes; 1 byte is illegal)
                        if (payloadLen == 1L) {
                            throw IOException("Invalid 1-byte WebSocket Close payload")
                        }
                        if (payloadLen > 0L) {
                            val skipBuf = ByteArray(payloadLen.toInt())
                            runCatching { readExact(rawInput, skipBuf, 0, skipBuf.size) }
                        }
                        closedByPeer = true
                        runCatching { sendControlFrame(0x08) }
                        return false
                    }
                    0x09 -> { // Ping -> reply Pong (RFC 6455 §5.5.2: payloadLen guaranteed 0..125)
                        val pingData = ByteArray(payloadLen.toInt())
                        if (pingData.isNotEmpty()) {
                            readExact(rawInput, pingData, 0, pingData.size)
                            if (masked) ShroudlyNative.wsXorMask(pingData, 0, pingData.size, maskKey)
                        }
                        runCatching { sendControlFrame(0x0A, pingData) }
                    }
                    0x0A -> { // Pong -> discard payload (RFC 6455 §5.5.3: payloadLen guaranteed 0..125)
                        if (payloadLen > 0L) {
                            val discard = ByteArray(payloadLen.toInt())
                            readExact(rawInput, discard, 0, discard.size)
                        }
                        pongFramesReceivedCount.incrementAndGet()
                    }
                    else -> throw IOException("Unsupported WebSocket opcode: $opcode")
                }
            }
        }
    }

    companion object {
        private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private const val MAX_WS_FRAME_BYTES = 16L * 1024L * 1024L
        const val DEFAULT_OBFS_WINDOW_BYTES = 20_480
        const val DEFAULT_OBFS_MIN_SLICE_BYTES = 64
        const val DEFAULT_OBFS_MAX_SLICE_BYTES = 512
        const val DEFAULT_OBFS_MICRO_JITTER_MAX_MS = 3
        const val DEFAULT_OBFS_MAX_JITTERED_FRAMES = 8
        internal const val MIN_OBFS_SLICE_APP_BYTES = 64
        private val SHARED_RNG = SecureRandom()
        private const val PAD_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-"
        private val BROWSER_ACCEPT_LANGS = arrayOf(
            "en-US,en;q=0.9",
            "en-GB,en-US;q=0.9,en;q=0.8",
            "en-US,en;q=0.9,de;q=0.8",
            "en-US,en;q=0.9,fr;q=0.8",
            "en-US,en;q=0.9,nl;q=0.7"
        )

        private fun headerContainsToken(headerValue: String?, expectedToken: String): Boolean {
            if (headerValue.isNullOrBlank()) return false
            return headerValue.split(',').any { it.trim().equals(expectedToken, ignoreCase = true) }
        }

        internal fun buildRandomUpgradePaddingLines(): String {
            val rng = ThreadLocalRandom.current()
            val acceptLang = BROWSER_ACCEPT_LANGS[rng.nextInt(BROWSER_ACCEPT_LANGS.size)]
            val padLen = rng.nextInt(24, 273)
            val sb = StringBuilder(padLen + 96)
            sb.append("Accept-Language: ").append(acceptLang).append("\r\n")
            if (rng.nextBoolean()) {
                sb.append("Pragma: no-cache\r\n")
            }
            sb.append("Cache-Control: no-cache\r\n")
            sb.append("X-Request-Pad: ")
            repeat(padLen) {
                sb.append(PAD_ALPHABET[rng.nextInt(PAD_ALPHABET.length)])
            }
            sb.append("\r\n")
            return sb.toString()
        }

        fun performClientUpgrade(
            rawInput: InputStream,
            rawOutput: OutputStream,
            hostHeader: String,
            requestPath: String,
            earlyDataBytes: ByteArray? = null,
            earlyDataHeaderName: String = "Sec-WebSocket-Protocol",
            obfuscateUpgrade: Boolean = false,
            /* LN-31.2: on a direct security=none profile this socket is the
             * unencrypted TCP peer; its first HTTP Upgrade can be handled by
             * the same embedded first-flight engine as a TLS ClientHello. */
            desyncSocket: Socket? = null,
            desyncPreset: Int = -1,
            desyncDsl: String = "",
            desyncFakeSni: String? = null,
            desyncFakeTtl: Int = 0,
            onNativeFirstFlightAttempted: ((Boolean) -> Unit)? = null,
            obfuscateBurstFrames: Boolean = false,
            burstMicroJitterMaxMs: Int = 0,
            obfsParams: ObfsParams? = null,
            remoteAddress: InetAddress? = null,
            onAdjustReadTimeout: ((Int) -> Unit)? = null,
            onCloseUnderlying: () -> Unit
        ): VlessWebSocketConnection {
            val bufferedIn = if (rawInput is BufferedInputStream) {
                rawInput
            } else {
                BufferedInputStream(rawInput, 16_384)
            }

            val nonce = ByteArray(16).also { SHARED_RNG.nextBytes(it) }
            val secKey = Base64.getEncoder().encodeToString(nonce)
            val expectedAccept = computeAcceptKey(secKey)

            val earlyHeaderLine = if (earlyDataBytes != null && earlyDataBytes.isNotEmpty()) {
                val b64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(earlyDataBytes)
                "$earlyDataHeaderName: $b64Url\r\n"
            } else {
                ""
            }
            val obfsLines = if (obfsParams?.enabled ?: obfuscateUpgrade) buildRandomUpgradePaddingLines() else ""

            val req = buildString(512) {
                append("GET ").append(requestPath.ifBlank { "/" }).append(" HTTP/1.1\r\n")
                append("Host: ").append(hostHeader).append("\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: ").append(secKey).append("\r\n")
                append("Sec-WebSocket-Version: 13\r\n")
                append("User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36\r\n")
                append(obfsLines)
                append(earlyHeaderLine)
                append("\r\n")
            }

            val reqBytes = req.toByteArray(Charsets.ISO_8859_1)
            val desyncConfigured = desyncSocket != null && (desyncPreset >= 0 || desyncDsl.isNotBlank())
            val desyncHandled = try {
                desyncConfigured && ShroudlyNative.sendDesyncFirstFlight(
                    desyncSocket!!,
                    reqBytes,
                    offset = 0,
                    length = reqBytes.size,
                    preset = desyncPreset,
                    dsl = desyncDsl,
                    fakeSni = desyncFakeSni,
                    fakeTtl = desyncFakeTtl
                )
            } catch (error: NativeDesyncPartialSendException) {
                // A failed native send can have put part of the Upgrade on the wire. The
                // Auto ladder may retry on a fresh socket, but this request is never replayed.
                runCatching { onCloseUnderlying() }
                runCatching { onNativeFirstFlightAttempted?.invoke(true) }
                throw error
            }
            if (desyncConfigured) onNativeFirstFlightAttempted?.invoke(desyncHandled)
            if (!desyncHandled) rawOutput.write(reqBytes)
            rawOutput.flush()

            val statusLine = readHttpHeaderLine(bufferedIn)
                ?: throw EOFException("Empty response during WebSocket handshake")
            val statusCode = Regex("^HTTP/1\\.[01]\\s+(\\d{3})").find(statusLine)
                ?.groupValues?.get(1)?.toIntOrNull()
                ?: throw IOException("Malformed HTTP status: $statusLine")

            val headers = LinkedHashMap<String, String>()
            while (true) {
                val line = readHttpHeaderLine(bufferedIn)
                    ?: throw EOFException("Incomplete WebSocket response headers")
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val key = line.substring(0, colon).trim().lowercase()
                    val value = line.substring(colon + 1).trim()
                    val existing = headers[key]
                    headers[key] = if (existing == null) value else "$existing, $value"
                }
            }

            if (statusCode != 101) {
                throw IOException("WebSocket upgrade rejected (HTTP $statusCode: $statusLine)")
            }

            if (!headerContainsToken(headers["upgrade"], "websocket")) {
                throw IOException("Missing or invalid Upgrade: websocket header")
            }
            if (!headerContainsToken(headers["connection"], "upgrade")) {
                throw IOException("Missing or invalid Connection: Upgrade header")
            }

            val acceptHdr = headers["sec-websocket-accept"].orEmpty()
            if (acceptHdr != expectedAccept) {
                throw IOException("Missing or invalid Sec-WebSocket-Accept header")
            }

            val negotiatedExt = headers["sec-websocket-extensions"].orEmpty()
            if (negotiatedExt.isNotBlank()) {
                throw IOException("Unsolicited Sec-WebSocket-Extensions header: $negotiatedExt")
            }

            val effectiveBurstObfs = obfsParams?.enabled ?: obfuscateBurstFrames
            val effectiveJitterMax = obfsParams?.microJitterMaxMs ?: burstMicroJitterMaxMs
            val effectiveWindow = obfsParams?.initialWindowBytes ?: DEFAULT_OBFS_WINDOW_BYTES
            val effectiveMinSlice = obfsParams?.minSliceBytes ?: DEFAULT_OBFS_MIN_SLICE_BYTES
            val effectiveMaxSlice = obfsParams?.maxSliceBytes ?: DEFAULT_OBFS_MAX_SLICE_BYTES
            val effectiveMaxJittered = obfsParams?.maxJitteredFrames ?: DEFAULT_OBFS_MAX_JITTERED_FRAMES

            val bufferedOut = if (rawOutput is BufferedOutputStream) {
                rawOutput
            } else {
                BufferedOutputStream(rawOutput, 16_384)
            }

            return VlessWebSocketConnection(
                rawInput = bufferedIn,
                rawOutput = bufferedOut,
                obfuscateBurstFrames = effectiveBurstObfs,
                burstMicroJitterMaxMs = effectiveJitterMax,
                initialObfsWindowBytes = effectiveWindow,
                obfsMinSliceBytes = effectiveMinSlice,
                obfsMaxSliceBytes = effectiveMaxSlice,
                maxJitteredFrames = effectiveMaxJittered,
                upgradeRequestByteLength = reqBytes.size,
                remoteAddress = remoteAddress,
                onAdjustReadTimeout = onAdjustReadTimeout,
                onCloseUnderlying = onCloseUnderlying
            )
        }

        internal fun computeAcceptKey(secWebSocketKey: String): String {
            val sha1 = MessageDigest.getInstance("SHA-1")
            val digest = sha1.digest((secWebSocketKey + WS_GUID).toByteArray(Charsets.US_ASCII))
            return Base64.getEncoder().encodeToString(digest)
        }

        private fun readHttpHeaderLine(input: InputStream): String? {
            val sb = StringBuilder(96)
            while (true) {
                val c = input.read()
                if (c < 0) return if (sb.isEmpty()) null else sb.toString()
                if (c == '\n'.code) {
                    if (sb.endsWith("\r")) sb.setLength(sb.length - 1)
                    return sb.toString()
                }
                if (sb.length > 8192) throw IOException("WebSocket HTTP header line too long")
                sb.append(c.toChar())
            }
        }

        private fun readExact(input: InputStream, dst: ByteArray, offset: Int, len: Int) {
            var got = 0
            while (got < len) {
                val n = input.read(dst, offset + got, len - got)
                if (n < 0) throw EOFException("Unexpected EOF in WebSocket frame")
                got += n
            }
        }
    }
}
