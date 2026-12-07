package com.arena.vpn.shroudly

import android.content.Context
import java.io.BufferedInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import com.arena.vpn.util.Socks5Auth
import com.arena.vpn.util.Socks5Client

/**
 * Manages Shroudly & VLESS engine-level Ad/Tracker domain rules, `.ir` domestic direct-bypass
 * matching (`BUG-2026-010`), and the lightweight local HTTP-to-SOCKS5 proxy bridge (`BUG-2026-011`).
 */
object ShroudlyAdBlocker {
    private const val LIST_URL = "https://raw.githubusercontent.com/umutxyp/Shroudly/site-list/adblock.txt"
    const val MAX_BYTES = 16 * 1024 * 1024
    internal const val MIN_DOWNLOADED_RULES = 10_000
    private val updateBusy = AtomicBoolean(false)

    internal fun <T> withExclusiveUpdate(block: () -> T): T {
        check(updateBusy.compareAndSet(false, true)) { "AdBlock update already in progress" }
        try { return block() } finally { updateBusy.set(false) }
    }

    internal fun validateStagingLocally(file: File): Long {
        require(file.isFile && file.length() in 1025L..MAX_BYTES.toLong()) { "Invalid AdBlock staging size" }
        val matcher = file.bufferedReader(Charsets.UTF_8).useLines {
            buildMatcherFromLines(it, includeBuiltins = false)
        }
        require(matcher.ruleCount >= MIN_DOWNLOADED_RULES) { "Downloaded AdBlock list has too few usable rules" }
        require(matcher.isBlocked("doubleclick.net") && matcher.isBlocked("googlesyndication.com")) {
            "Downloaded file is not an AdBlock list"
        }
        return matcher.ruleCount.toLong()
    }

    internal fun promoteStagingFile(staged: File, active: File): File {
        require(staged.canonicalFile != active.canonicalFile && staged.parentFile?.canonicalFile == active.parentFile?.canonicalFile)
        require(staged.isFile && staged.length() in 1025L..MAX_BYTES.toLong()) { "Invalid AdBlock staging file" }
        // No copy-over-active fallback: failure must leave the previous file intact.
        Files.move(staged.toPath(), active.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        cachedMatcher = null
        return active
    }

    const val REFRESH_INTERVAL_MS = 7L * 24 * 60 * 60 * 1000L
    const val ALLOW_MAX = 512

    private val DOMAIN_REGEX = Regex("^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")

    /**
     * Built-in baseline ad/telemetry suffixes so `AdBlock` works immediately out-of-the-box
     * even before the weekly external blocklist file has been downloaded.
     */
    private val BUILTIN_AD_DOMAINS = setOf(
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "app-measurement.com",
        "ads.tiktok.com",
        "analytics.tiktok.com",
        "unityads.unity3d.com",
        "applovin.com",
        "applvn.com",
        "chartboost.com",
        "flurry.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "criteo.net",
        "adnxs.com",
        "rubiconproject.com",
        "pubmatic.com",
        "adsrvr.org",
        "moatads.com",
        "scorecardresearch.com",
        "adcolony.com",
        "vungle.com",
        "inmobi.com",
        "ironsrc.com",
        "tapsell.ir",
        "yektanet.com",
        "sabavision.com",
        "adivery.com"
    )

    /**
     * Domains never blocked regardless of external list contents (mirrors `core/shroudly/src/adblock.c`).
     */
    private val NEVER_BLOCK_DOMAINS = setOf(
        "codeshare.me",
        "github.com",
        "githubusercontent.com",
        "cloudflare-dns.com",
        "one.one.one.one",
        "dns.google",
        "quad9.net",
        "adguard-dns.com",
        "opendns.com",
        "dns.sb",
        "mullvad.net",
        "google.com",
        "www.google.com",
        "youtube.com",
        "www.youtube.com",
        "googlevideo.com",
        "gstatic.com",
        "googleapis.com",
        "wikipedia.org",
        "apple.com",
        "icloud.com",
        "microsoft.com",
        "cloudflare.com",
        "challenges.cloudflare.com",
        "telegram.org",
        "t.me",
        "whatsapp.com",
        "whatsapp.net",
        "discord.com",
        "discordapp.com",
        "discord.gg",
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
        "x.com",
        "twitter.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com"
    )

    private val SHARED_HOSTING_PARENTS = setOf(
        "github.io",
        "githubusercontent.com",
        "gitlab.io",
        "pages.dev",
        "vercel.app",
        "netlify.app",
        "workers.dev",
        "r2.dev",
        "cloudfront.net",
        "amazonaws.com",
        "googleusercontent.com",
        "googleapis.com",
        "gstatic.com",
        "fastly.net",
        "akamaized.net",
        "trycloudflare.com"
    )

    class DomainRuleMatcher(
        private val blockedDomains: Set<String>,
        private val allowedDomains: Set<String>
    ) {
        fun isBlocked(rawHost: String): Boolean {
            val host = normalizeHost(rawHost)
            if (host.isEmpty() || !host.contains('.')) return false
            if (matchesSuffixSet(host, NEVER_BLOCK_DOMAINS)) return false
            if (matchesSuffixSet(host, allowedDomains)) return false
            return matchesSuffixSet(host, blockedDomains)
        }

        val ruleCount: Int
            get() = blockedDomains.size
    }

    private data class CachedMatcherSlot(
        val path: String,
        val lastModified: Long,
        val length: Long,
        val allowRaw: String,
        val matcher: DomainRuleMatcher
    )

    @Volatile
    private var cachedMatcher: CachedMatcherSlot? = null

    fun normalizeHost(rawHost: String): String {
        val trimmed = rawHost.trim()
            .removePrefix("[")
            .removeSuffix("]")
            .substringBefore(':')
            .trimEnd('.')
            .lowercase(Locale.ROOT)
        if (trimmed.isEmpty() || trimmed.length > 253) return ""
        return trimmed
    }

    fun matchesSuffixSet(normalizedHost: String, suffixes: Set<String>): Boolean {
        if (suffixes.isEmpty()) return false
        var cursor = normalizedHost
        while (true) {
            if (cursor in suffixes) return true
            val dot = cursor.indexOf('.')
            if (dot < 0) return false
            cursor = cursor.substring(dot + 1)
            if (!cursor.contains('.')) return false
        }
    }

    /**
     * Pure `.ir` & custom `directDomains` bypass evaluator (`BUG-2026-010`).
     * Ensures Iranian banking gateways (`*.shaparak.ir`, `*.ir`) and user-listed direct domains
     * bypass foreign proxy tunnels cleanly when [bypassDomesticIr] / [directDomains] are configured.
     */
    fun shouldBypassDirectDomain(
        rawHost: String,
        bypassDomesticIr: Boolean,
        directDomains: Set<String>
    ): Boolean {
        val host = normalizeHost(rawHost)
        if (host.isEmpty()) return false
        if (bypassDomesticIr && (host == "ir" || host.endsWith(".ir"))) {
            return true
        }
        if (directDomains.isNotEmpty() && matchesSuffixSet(host, directDomains)) {
            return true
        }
        return false
    }

    fun buildMatcherFromLines(
        lines: Sequence<String>,
        allowRaw: String = "",
        includeBuiltins: Boolean = true,
        maxEntries: Int = 180_000
    ): DomainRuleMatcher {
        val blocked = HashSet<String>(if (includeBuiltins) 256 else 64)
        val allowed = HashSet<String>()
        if (includeBuiltins) {
            blocked.addAll(BUILTIN_AD_DOMAINS)
        }
        allowed.addAll(cleanAllowDomains(allowRaw))

        for (rawLine in lines) {
            val commentCut = rawLine.indexOf('#')
            var line = (if (commentCut >= 0) rawLine.substring(0, commentCut) else rawLine).trim()
            if (line.isEmpty() || line.startsWith("!") || line.startsWith("[")) continue

            var isException = false
            if (line.startsWith("@@")) {
                isException = true
                line = line.substring(2).trim()
            }

            if (line.startsWith("||")) {
                var rule = line.substring(2)
                val caret = rule.indexOf('^')
                if (caret >= 0) {
                    val options = rule.substring(caret + 1)
                    if (options.isNotEmpty() && options.contains("important").not() && options.contains("domain=")) {
                        continue
                    }
                    rule = rule.substring(0, caret)
                }
                val slash = rule.indexOf('/')
                if (slash >= 0) continue
                val norm = normalizeHost(rule.removePrefix("*."))
                if (isUsableRuleDomain(norm)) {
                    if (isException) {
                        allowed += norm
                    } else if (blocked.size < maxEntries) {
                        blocked += norm
                    }
                }
                continue
            }

            // Hosts-style `0.0.0.0 ads.example.com` or plain domain list `ads.example.com`
            val tokens = line.split(Regex("\\s+")).filter { it.isNotEmpty() }
            if (tokens.isEmpty()) continue
            val startIdx = if (tokens.size >= 2 && isIpAddressToken(tokens[0])) 1 else 0
            for (i in startIdx until tokens.size) {
                val norm = normalizeHost(tokens[i].removePrefix("*."))
                if (isUsableRuleDomain(norm)) {
                    if (isException) {
                        allowed += norm
                    } else if (blocked.size < maxEntries) {
                        blocked += norm
                    }
                }
            }
        }
        return DomainRuleMatcher(blockedDomains = blocked, allowedDomains = allowed)
    }

    private fun isUsableRuleDomain(norm: String): Boolean {
        if (norm.length !in 4..253 || !norm.contains('.')) return false
        if (norm in SHARED_HOSTING_PARENTS) return false
        if (norm.all { it == '.' || it in '0'..'9' }) return false
        return DOMAIN_REGEX.matches(norm)
    }

    private fun isIpAddressToken(tok: String): Boolean =
        tok == "0.0.0.0" || tok == "127.0.0.1" || tok == "::" || tok == "::1" ||
            tok.all { it == '.' || it in '0'..'9' }

    fun getOrLoadMatcher(context: Context, allowRaw: String): DomainRuleMatcher {
        val file = activeListFile(context)
        val exists = file.isFile && file.length() > 128L
        val mod = if (exists) file.lastModified() else 0L
        val len = if (exists) file.length() else 0L
        val path = file.absolutePath

        cachedMatcher?.let { slot ->
            if (slot.path == path && slot.lastModified == mod && slot.length == len && slot.allowRaw == allowRaw) {
                return slot.matcher
            }
        }

        val built = if (exists) {
            runCatching {
                file.bufferedReader(Charsets.UTF_8).useLines { seq ->
                    buildMatcherFromLines(seq, allowRaw = allowRaw, includeBuiltins = true)
                }
            }.getOrElse {
                buildMatcherFromLines(emptySequence(), allowRaw = allowRaw, includeBuiltins = true)
            }
        } else {
            buildMatcherFromLines(emptySequence(), allowRaw = allowRaw, includeBuiltins = true)
        }
        cachedMatcher = CachedMatcherSlot(path, mod, len, allowRaw, built)
        return built
    }

    private fun dir(context: Context): File = File(context.filesDir, "shroudly").apply { mkdirs() }

    fun activeListFile(context: Context): File = File(dir(context), "adblock-list.txt")

    fun stagingListFile(context: Context): File = File.createTempFile("adblock-list-", ".new", dir(context))

    private fun metaFile(context: Context): File = File(dir(context), "adblock-meta.txt")

    fun hasReadyList(context: Context): Boolean {
        val f = activeListFile(context)
        return f.isFile && f.length() > 1024L
    }

    fun needsRefresh(context: Context, nowMs: Long = System.currentTimeMillis()): Boolean {
        val f = activeListFile(context)
        if (!f.isFile || f.length() <= 1024L) return true
        return nowMs - f.lastModified() >= REFRESH_INTERVAL_MS
    }

    fun recordVerifiedEntries(context: Context, entries: Long) {
        runCatching {
            metaFile(context).writeText("$entries|${System.currentTimeMillis()}")
        }
    }

    fun clearVerifiedEntries(context: Context) { metaFile(context).delete() }

    fun verifiedEntryCount(context: Context): Long {
        val raw = runCatching { metaFile(context).readText().trim() }.getOrNull().orEmpty()
        return raw.substringBefore('|').toLongOrNull() ?: 0L
    }

    fun cleanAllowDomains(rawText: String): List<String> {
        val out = LinkedHashSet<String>()
        for (token in rawText.split(Regex("[\\s,;]+"))) {
            var d = token.trim().lowercase(Locale.ROOT)
            if (d.isEmpty()) continue
            d = d.replace(Regex("^[a-z]+://"), "").removePrefix("*.")
            val cut = d.indexOfFirst { it == '/' || it == ':' || it == '?' || it == '#' }
            if (cut != -1) d = d.substring(0, cut)
            d = d.removeSuffix(".")
            if (d.length in 3..253 && DOMAIN_REGEX.matches(d)) {
                out += d
                if (out.size >= ALLOW_MAX) break
            }
        }
        return out.toList()
    }

    /**
     * Downloads the blocklist into [stagingListFile]. If [httpProxyPort] > 0 (or [socksPort] > 0
     * with no auth), attempts to fetch through the local tunnel proxy first, falling back to direct HTTPS.
     */
    fun downloadToStaging(
        context: Context,
        socksPort: Int = 0,
        auth: Socks5Auth? = null,
        httpProxyPort: Int = 0,
        isCancelled: () -> Boolean = { false }
    ): Result<File> = runCatching {
        val out = stagingListFile(context)

        val proxyCandidates = buildList {
            if (httpProxyPort in 1..65535) {
                add(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", httpProxyPort)))
            }
            if (socksPort in 1..65535 && auth == null) {
                add(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
            }
            add(Proxy.NO_PROXY)
        }

        var lastErr: Throwable? = null
        for (proxy in proxyCandidates) {
            try {
                if (isCancelled() || Thread.currentThread().isInterrupted) throw IOException("AdBlock update canceled")
                val conn = (URL(LIST_URL).openConnection(proxy) as HttpsURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 15_000
                    readTimeout = 45_000
                    setRequestProperty("User-Agent", "ArenaVPN-Shroudly/2.6")
                }
                try {
                    val code = conn.responseCode
                    if (code !in 200..299) throw IOException("HTTP $code")
                    var total = 0L
                    conn.inputStream.use { input ->
                        out.outputStream().buffered().use { output ->
                            val buf = ByteArray(16 * 1024)
                            while (true) {
                                if (isCancelled() || Thread.currentThread().isInterrupted) throw IOException("AdBlock update canceled")
                                val n = input.read(buf)
                                if (n < 0) break
                                total += n
                                if (total > MAX_BYTES) throw IOException("Blocklist exceeded 16 MB limit")
                                output.write(buf, 0, n)
                            }
                        }
                    }
                    if (total < 1024L) throw IOException("Downloaded blocklist too small ($total bytes)")
                    return@runCatching out
                } finally {
                    conn.disconnect()
                }
            } catch (t: Throwable) {
                out.delete()
                if (isCancelled() || Thread.currentThread().isInterrupted) throw t
                lastErr = t
            }
        }
        throw (lastErr ?: IOException("Failed to download AdBlock list"))
    }

    fun promoteStagingToActive(context: Context, staged: File): File =
        promoteStagingFile(staged, activeListFile(context))

}

/**
 * Lightweight local HTTP Proxy (`CONNECT` + plain `GET/POST/HEAD`) to SOCKS5 bridge (`BUG-2026-011`)
 * so `Shroudly Direct` serves the user's dedicated `httpProxyPort` (`1820` / `10809`) for LAN Share
 * and Proxy-Only clients even when `boundSocksPort` requires internal SOCKS5 auth for `tun0`.
 */
class ShroudlyHttpProxyBridge(
    private val listenHost: String,
    private val preferredHttpPort: Int,
    private val targetSocksPort: Int,
    private val socksAuth: Socks5Auth?
) {
    // A stopped generation must never observe a later start's running flag/sockets.
    private class BridgeRun {
        val running = AtomicBoolean(true)
        val sockets = ConcurrentHashMap.newKeySet<Socket>()

        fun register(socket: Socket): Boolean = synchronized(this) {
            if (!running.get()) {
                runCatching { socket.close() }
                false
            } else {
                sockets.add(socket)
                true
            }
        }

        fun stop() = synchronized(this) {
            running.set(false)
            sockets.forEach { runCatching { it.close() } }
            sockets.clear()
        }
    }
    private var currentRun: BridgeRun? = null
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var pool: ThreadPoolExecutor? = null
    private var downstreamPool: ThreadPoolExecutor? = null

    @Volatile
    var boundPort: Int = 0
        private set

    @Synchronized
    fun start(allowEphemeralFallback: Boolean = true): Int {
        if (currentRun != null) return boundPort
        if (preferredHttpPort <= 0 || preferredHttpPort == targetSocksPort) return 0
        val bindAddr = InetAddress.getByName(listenHost)
        val srv = runCatching {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(bindAddr, preferredHttpPort), 128)
            }
        }.getOrElse {
            if (!allowEphemeralFallback) return 0
            runCatching {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(bindAddr, 0), 128)
                }
            }.getOrNull() ?: return 0
        }

        serverSocket = srv
        boundPort = srv.localPort
        val run = BridgeRun()
        currentRun = run

        val exec = newPool("shroudly-http-upload", 64)
        // Never queue response pumps behind handlers that wait for those responses.
        // Each of the 32 handlers owns at most one pump; both pools/queues are bounded.
        val downstream = newPool("shroudly-http-download", 32)
        pool = exec
        downstreamPool = downstream

        acceptThread = Thread({
            while (run.running.get() && !srv.isClosed) {
                val client = try {
                    srv.accept()
                } catch (_: Throwable) {
                    break
                }
                if (!run.register(client)) break
                val submitted = try {
                    exec.execute {
                        try {
                            handleHttpClient(client, downstream, run)
                        } catch (_: Throwable) {
                        } finally {
                            run.sockets.remove(client)
                            runCatching { client.close() }
                        }
                    }
                    true
                } catch (_: Throwable) {
                    false
                }
                if (!submitted) {
                    run.sockets.remove(client)
                    runCatching { client.close() }
                }
            }
        }, "shroudly-http-accept").apply {
            isDaemon = true
            start()
        }
        return boundPort
    }

    @Synchronized
    fun stop() {
        val run = currentRun ?: return
        currentRun = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        boundPort = 0
        // Registration and stop are serialized: no late socket can escape this drain.
        run.stop()
        runCatching { pool?.shutdownNow() }
        runCatching { downstreamPool?.shutdownNow() }
        pool = null
        downstreamPool = null
        acceptThread?.interrupt()
        acceptThread = null
    }

    private fun newPool(name: String, queueSize: Int) = ThreadPoolExecutor(
        32, 32, 30L, TimeUnit.SECONDS, LinkedBlockingQueue<Runnable>(queueSize)
    ) { r -> Thread(r, name).apply { isDaemon = true } }.apply {
        allowCoreThreadTimeOut(true)
    }

    private fun handleHttpClient(client: Socket, downstream: ThreadPoolExecutor, run: BridgeRun) {
        client.tcpNoDelay = true
        client.soTimeout = 45_000
        val clientIn = BufferedInputStream(client.getInputStream(), 16_384)
        val clientOut = client.getOutputStream()

        val reqLine = readHeaderLine(clientIn) ?: return
        val parts = reqLine.trim().split(' ')
        if (parts.size < 2) return
        val method = parts[0].uppercase(Locale.ROOT)
        val rawTarget = parts[1]

        val headers = ArrayList<String>()
        var hostHeader = ""
        while (true) {
            val h = readHeaderLine(clientIn) ?: break
            if (h.isEmpty()) break
            headers += h
            if (h.startsWith("Host:", ignoreCase = true)) {
                hostHeader = h.substring(5).trim()
            }
        }

        val targetHost: String
        val targetPort: Int
        val initialPayload: ByteArray?
        if (method == "CONNECT") {
            val parsed = parseHostPort(rawTarget, 443) ?: return
            targetHost = parsed.first
            targetPort = parsed.second
            initialPayload = null
        } else {
            val parsed = parsePlainHttpTarget(rawTarget, hostHeader) ?: return
            targetHost = parsed.first
            targetPort = parsed.second
            val relPath = parsed.third
            initialPayload = buildString {
                append(method).append(' ').append(relPath).append(" HTTP/1.1\r\n")
                for (hdr in headers) {
                    if (!hdr.startsWith("Proxy-", ignoreCase = true)) {
                        append(hdr).append("\r\n")
                    }
                }
                append("\r\n")
            }.toByteArray(Charsets.ISO_8859_1)
        }

        val upstream = Socket(Proxy.NO_PROXY)
        if (!run.register(upstream)) return
        try {
            upstream.tcpNoDelay = true
            upstream.soTimeout = 45_000
            upstream.connect(InetSocketAddress("127.0.0.1", targetSocksPort), 8_000)
            Socks5Client.connect(upstream, targetHost, targetPort, socksAuth)

            if (method == "CONNECT") {
                clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                clientOut.flush()
            } else if (initialPayload != null) {
                upstream.getOutputStream().write(initialPayload)
                upstream.getOutputStream().flush()
            }

            val downDone = java.util.concurrent.CountDownLatch(1)
            downstream.execute {
                try {
                    val buf = ByteArray(16_384)
                    val uIn = upstream.getInputStream()
                    while (run.running.get()) {
                        val n = uIn.read(buf)
                        if (n < 0) break
                        if (n > 0) {
                            clientOut.write(buf, 0, n)
                            clientOut.flush()
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    runCatching { client.shutdownOutput() }
                    downDone.countDown()
                }
            }

            val upBuf = ByteArray(16_384)
            val uOut = upstream.getOutputStream()
            while (run.running.get()) {
                val n = clientIn.read(upBuf)
                if (n < 0) break
                if (n > 0) {
                    uOut.write(upBuf, 0, n)
                    uOut.flush()
                }
            }
            runCatching { upstream.shutdownOutput() }
            downDone.await(60_000L, TimeUnit.MILLISECONDS)
        } finally {
            run.sockets.remove(upstream)
            runCatching { upstream.close() }
        }
    }

    private fun readHeaderLine(ins: InputStream): String? {
        val sb = StringBuilder(96)
        while (sb.length < 8_192) {
            val b = ins.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString().trimEnd('\r')
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
        }
        return sb.toString().trimEnd('\r')
    }

    private fun parseHostPort(raw: String, defaultPort: Int): Pair<String, Int>? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        if (s.startsWith("[")) {
            val close = s.indexOf(']')
            if (close <= 1) return null
            val h = s.substring(1, close)
            val rest = s.substring(close + 1)
            val p = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() ?: return null else defaultPort
            return if (p in 1..65535) h to p else null
        }
        val colon = s.lastIndexOf(':')
        return if (colon > 0 && s.indexOf(':') == colon) {
            val h = s.substring(0, colon).trim()
            val p = s.substring(colon + 1).toIntOrNull() ?: return null
            if (h.isNotEmpty() && p in 1..65535) h to p else null
        } else {
            s to defaultPort
        }
    }

    private fun parsePlainHttpTarget(rawTarget: String, hostHeader: String): Triple<String, Int, String>? {
        return runCatching {
            if (rawTarget.startsWith("http://", ignoreCase = true)) {
                val u = URL(rawTarget)
                val h = u.host.takeIf { it.isNotBlank() } ?: return null
                val p = if (u.port in 1..65535) u.port else 80
                val path = buildString {
                    append(u.path.ifEmpty { "/" })
                    if (!u.query.isNullOrEmpty()) append('?').append(u.query)
                }
                Triple(h, p, path)
            } else {
                val (h, p) = parseHostPort(hostHeader, 80) ?: return null
                Triple(h, p, rawTarget.ifEmpty { "/" })
            }
        }.getOrNull()
    }
}
