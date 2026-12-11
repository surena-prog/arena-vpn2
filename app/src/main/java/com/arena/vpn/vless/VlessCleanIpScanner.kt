package com.arena.vpn.vless

import com.arena.vpn.model.VlessCleanIpHit
import com.arena.vpn.model.VlessCleanPoolCache
import com.arena.vpn.model.VlessCleanPoolScope
import com.arena.vpn.model.VlessCleanScanState
import com.arena.vpn.model.VlessFeedPoolEntry
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.util.Socks5Client
import com.arena.vpn.util.Socks5Auth
import com.arena.vpn.util.ModemConcurrencyLimiter
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs

/**
 * Featherlight, zero-Xray Clean IP & Self-Updating Cloud ProxyIP Pool Scanner for VLESS + WebSocket:
 *
 * 1. **Direct Pre-Connect Mode (`upstreamSocksPort <= 0`)**:
 *    Scans directly over the physical ISP link (`protectSocket` + native `ClientHelloSplitSocket`
 *    TLS SNI record splitting) BEFORE VLESS connects, finding the lowest-RTT unblocked Clean `IP:Port`.
 *
 * 2. **Post-Tunnel In-Tunnel Mode (`upstreamSocksPort > 0`)**:
 *    Runs AFTER the pre-VLESS tunnel(s) (`Aether`, `Shroudly C11`, or `Shroudly C11 -> Aether`) are
 *    established, dialing every candidate *through* `127.0.0.1:upstreamSocksPort` so the user gets
 *    the fastest, zero-loss CDN edge / ProxyIP from the exact exit of that tunnel to the VLESS backend!
 *
 * 3. **Self-Updating 6-Hour Cloud Pool + Resilient Internal Pool Fallback**:
 *    - Syncs fresh verified ProxyIPs from `xgonce/Cloudflare_IP/main/result.csv` (using anti-DPI
 *      Clean DoH + TLS SNI Split when direct, or the live SOCKS5 tunnel when tunneled) and atomically
 *      updates the local internal pool (`vless_clean_pool_v1.json`) on disk every time it succeeds.
 *    - Enforces end-to-end TLS verification (`config.useTls && !config.allowInsecure`) before ever
 *      routing over third-party ProxyIPs.
 *    - If the cloud feed or its ProxyIPs are unreachable/blocked, seamlessly falls back to the
 *      built-in internal Anycast pool (`Cloudflare + Fastly + GCore + CloudFront`) after E2E verification; neither pool availability nor successful connectivity is guaranteed.
 */
object VlessCleanIpScanner {

    const val DEFAULT_CLOUD_FEED_URL =
        "https://raw.githubusercontent.com/xgonce/Cloudflare_IP/main/result.csv"
    const val POOL_CACHE_FILENAME = "vless_clean_pool_v1.json"
    const val CLOUD_SYNC_INTERVAL_MS = 6L * 3_600_000L
    const val FEED_AUTO_SYNC_INTERVAL_MS = CLOUD_SYNC_INTERVAL_MS
    private const val MAX_SAVED_FEED_ENTRIES = 240
    private const val MAX_FEED_DOWNLOAD_BYTES = 768 * 1024
    private const val MAX_FEED_REDIRECTS = 4

    private val poolJson = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    data class ScanCandidateSpec(
        val host: String,
        val port: Int,
        val providerTag: String,
        val fromCloudPool: Boolean = false
    ) {
        fun endpointString(): String =
            if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"
    }

    /**
     * Built-in pre-seeded European high-throughput ProxyIP snapshot (`DE/FRA`, `NL/AMS`, `GB/LHR`,
     * `FR/CDG`, `CH/GVA`, `SE/ARN`) so even on the very first offline launch before GitHub is ever
     * contacted, the internal pool already starts warm — and gets overwritten/updated on disk as
     * soon as `syncPoolFromCloud` succeeds!
     */
    private val BUILTIN_SEED_FEED_ENTRIES = listOf(
        VlessFeedPoolEntry("194.147.88.44", 443, 89.1, "GB", "LHR", 109.3),
        VlessFeedPoolEntry("31.59.179.193", 443, 84.5, "DE", "FRA", 128.3),
        VlessFeedPoolEntry("45.77.61.133", 443, 75.0, "FR", "CDG", 132.6),
        VlessFeedPoolEntry("206.189.240.110", 443, 69.9, "NL", "AMS", 113.4),
        VlessFeedPoolEntry("34.39.62.53", 443, 60.6, "GB", "LHR", 123.2),
        VlessFeedPoolEntry("79.137.197.212", 443, 52.0, "NL", "FRA", 131.9),
        VlessFeedPoolEntry("87.106.198.216", 443, 43.8, "DE", "FRA", 127.7),
        VlessFeedPoolEntry("91.134.43.127", 443, 40.3, "FR", "AMS", 135.1),
        VlessFeedPoolEntry("95.181.174.88", 8443, 39.9, "DE", "FRA", 121.4),
        VlessFeedPoolEntry("138.124.230.140", 443, 36.5, "DE", "FRA", 128.0),
        VlessFeedPoolEntry("47.245.131.215", 2053, 35.6, "DE", "FRA", 133.1),
        VlessFeedPoolEntry("168.222.13.69", 443, 32.7, "GB", "LHR", 108.4),
        VlessFeedPoolEntry("83.228.193.188", 443, 32.2, "CH", "GVA", 137.8),
        VlessFeedPoolEntry("89.150.59.208", 443, 32.0, "NL", "AMS", 136.8),
        VlessFeedPoolEntry("92.118.168.112", 443, 31.9, "FR", "CDG", 103.6),
        VlessFeedPoolEntry("193.68.89.220", 8443, 27.8, "SE", "ARN", 137.8),
        VlessFeedPoolEntry("46.225.149.10", 443, 26.8, "DE", "FRA", 113.0),
        VlessFeedPoolEntry("31.207.45.95", 443, 26.6, "NL", "AMS", 94.4)
    )

    private val NEARBY_PRIORITY_COUNTRIES = setOf(
        "DE", "NL", "FI", "GB", "FR", "SE", "CH", "AT", "PL", "IT", "ES", "TR", "AE", "BH", "LV", "CZ"
    )

    private val CLOUDFLARE_ANCHOR_IPS = listOf(
        "104.18.2.161",
        "172.64.155.209",
        "104.16.132.229",
        "104.17.147.22",
        "162.159.135.42",
        "188.114.97.3",
        "104.21.48.202",
        "198.41.200.53"
    )

    /**
     * `BUG-2026-233`: latency an IPv6 edge may give away and still be ranked first while the user
     * prefers IPv6. Same magnitude as the existing 1st-party-over-3rd-party bonus, so it reorders
     * near-ties and never drags in a genuinely slow endpoint.
     */
    private val IPV6_PREFERENCE_BONUS_MS = 45L

    private val CLOUDFLARE_IPV6_ANCHORS = listOf(
        "2606:4700::6810:85e5",
        "2a06:98c0:3600::103",
        "2606:4700:3030::6815:1001",
        "2606:4700:20::681a:842",
        "2606:4700:10::6814:155",
        "2a06:98c0:3600::104"
    )

    private val CLOUDFLARE_IPV6_PREFIXES = listOf(
        "2606:4700::6810:",
        "2606:4700:3030::6815:",
        "2606:4700:3031::6815:",
        "2606:4700:20::681a:",
        "2a06:98c0:3600::"
    )

    private val CLOUDFLARE_SUBNET_PREFIXES = listOf(
        "104.16.66", "104.16.124", "104.17.64", "104.17.211",
        "104.18.14", "104.18.36", "104.19.142", "104.19.193",
        "104.21.18", "104.21.74", "104.22.11", "104.24.42",
        "104.26.8", "162.159.128", "162.159.138", "172.64.146",
        "172.64.152", "172.66.40", "172.67.142", "172.67.188",
        "188.114.96", "188.114.98", "198.41.192", "198.41.209",
        "141.101.90", "108.162.196"
    )

    private val FASTLY_SUBNET_PREFIXES = listOf(
        "151.101.1", "151.101.65", "151.101.129", "199.232.37"
    )

    private val GCORE_SUBNET_PREFIXES = listOf(
        "92.223.84", "92.223.112", "92.223.122"
    )

    private val CLOUDFRONT_SUBNET_PREFIXES = listOf(
        "13.224.161", "18.160.41"
    )

    private val CF_TLS_PORTS = listOf(443, 2053, 2083, 2087, 2096, 8443)
    private val CF_HTTP_PORTS = listOf(80, 8080, 8880, 2052, 2082, 2086, 2095)

    @Synchronized
    fun loadCachedPool(filesDir: File?): VlessCleanPoolCache? {
        if (filesDir == null) return null
        val f = File(filesDir, POOL_CACHE_FILENAME)
        if (!f.exists()) return null
        return runCatching {
            val decoded = poolJson.decodeFromString<VlessCleanPoolCache>(f.readText())
            decoded.takeIf { it.entries.isNotEmpty() }
        }.getOrNull()
    }

    @Synchronized
    fun loadOrInitCachedPool(filesDir: File?): VlessCleanPoolCache {
        loadCachedPool(filesDir)?.let { return it }
        val seedCache = VlessCleanPoolCache(
            sourceUrl = DEFAULT_CLOUD_FEED_URL,
            totalSourceCount = BUILTIN_SEED_FEED_ENTRIES.size,
            updatedAtEpochMs = 0L,
            entries = BUILTIN_SEED_FEED_ENTRIES
        )
        if (filesDir != null) {
            saveCachedPool(filesDir, seedCache)
        }
        return seedCache
    }

    fun loadOrSyncFeedPool(
        filesDir: File?,
        cloudFeedEnabled: Boolean = true,
        feedUrl: String = DEFAULT_CLOUD_FEED_URL,
        upstreamSocksPort: Int = 0,
        upstreamSocksAuth: Socks5Auth? = null,
        protectSocket: ((Socket) -> Unit)? = null,
        protectDatagramSocket: ((DatagramSocket) -> Unit)? = null,
        cancelFlag: AtomicBoolean? = null,
        allowBlockingNetworkSync: Boolean = true,
        onPoolSynced: ((VlessCleanPoolCache) -> Unit)? = null
    ): VlessCleanPoolCache {
        var poolCache = loadCachedPool(filesDir)
        if (filesDir != null &&
            cloudFeedEnabled &&
            allowBlockingNetworkSync &&
            cancelFlag?.get() != true &&
            !Thread.currentThread().isInterrupted
        ) {
            val now = System.currentTimeMillis()
            val ageMs = if (poolCache != null && poolCache.updatedAtEpochMs > 0L) {
                now - poolCache.updatedAtEpochMs
            } else {
                Long.MAX_VALUE
            }
            val shouldRefresh = poolCache == null ||
                poolCache.updatedAtEpochMs <= 0L ||
                ageMs >= CLOUD_SYNC_INTERVAL_MS ||
                (upstreamSocksPort > 0 && ageMs >= 2L * 3_600_000L && poolCache.sourceUrl != feedUrl.trim())
            if (shouldRefresh) {
                syncPoolFromCloud(
                    filesDir = filesDir,
                    feedUrl = feedUrl,
                    upstreamSocksPort = upstreamSocksPort,
                    upstreamSocksAuth = upstreamSocksAuth,
                    timeoutMs = if (upstreamSocksPort > 0) 3_600 else 2_400,
                    protectSocket = protectSocket,
                    protectDatagramSocket = protectDatagramSocket
                ).onSuccess { refreshed ->
                    if (cancelFlag?.get() != true) {
                        poolCache = refreshed
                        onPoolSynced?.invoke(refreshed)
                    }
                }
            }
        }
        return poolCache ?: loadOrInitCachedPool(filesDir)
    }

    @Synchronized
    fun saveCachedPool(filesDir: File, cache: VlessCleanPoolCache) {
        var lockFile: RandomAccessFile? = null
        var fileLock: java.nio.channels.FileLock? = null
        val tmp = File(filesDir, ".$POOL_CACHE_FILENAME.${Thread.currentThread().id}.tmp")
        try {
            filesDir.mkdirs()
            val openedLock = RandomAccessFile(File(filesDir, "$POOL_CACHE_FILENAME.lock"), "rw")
            lockFile = openedLock
            // Bounded tryLock, never lock(): FileChannel.lock() parks in fcntl
            // forever if another process holds the pool lock — the exact wait
            // that ANR'd :vpn in netreg 6130af7. Writers are already safe
            // without the lock (unique per-thread tmp + atomic rename), so a
            // lockless save after the budget is a correct fallback, not a risk.
            var waited = 0
            while (fileLock == null && waited < 2_000) {
                fileLock = runCatching { openedLock.channel.tryLock() }.getOrNull()
                if (fileLock == null) {
                    runCatching { Thread.sleep(50) }
                    waited += 50
                }
            }
            if (fileLock == null) {
                LogBuffer.append("WARN", "[VLESS-Pool] pool lock busy after ${waited}ms; saving lockless")
            }
            val target = File(filesDir, POOL_CACHE_FILENAME)
            tmp.writeText(poolJson.encodeToString(cache), Charsets.UTF_8)
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: AtomicMoveNotSupportedException) {
                // Same-directory rename is still used; never fall back to a partial target write.
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (t: Throwable) {
            LogBuffer.append("WARN", "[VLESS-Pool] atomic cross-process save failed: ${t.message}")
        } finally {
            runCatching { fileLock?.release() }
            runCatching { lockFile?.close() }
            runCatching { tmp.delete() }
        }
    }

    /**
     * Parses `xgonce/Cloudflare_IP/main/result.csv` (`IP,cf-meta-ip,端口,速度(Mbps),CF归属国,机房,TCP延迟(ms),TLS延迟(ms)`)
     * as well as generic CSV or `IP:Port` text feeds, filtering out poisoned/bogon IPs and keeping
     * the top [maxEntries] high-speed diverse `/24` entries.
     */
    fun parseFeedCsv(
        rawText: String,
        maxEntries: Int = MAX_SAVED_FEED_ENTRIES
    ): Pair<Int, List<VlessFeedPoolEntry>> {
        val cleaned = rawText.removePrefix("\uFEFF")
        val rawItems = ArrayList<VlessFeedPoolEntry>(512)
        var validTotal = 0

        for (rawLine in cleaned.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            if (line.startsWith("IP,", ignoreCase = true) || line.startsWith("ip,", ignoreCase = true)) {
                continue
            }

            val cols = line.split(',').map { it.trim() }
            val entry: VlessFeedPoolEntry? = if (cols.size >= 3 && cols[2].toIntOrNull() != null) {
                val ip = cols[0].removePrefix("[").removeSuffix("]")
                val port = cols[2].toIntOrNull() ?: 443
                val speed = cols.getOrNull(3)?.toDoubleOrNull() ?: 0.0
                val cc = cols.getOrNull(4)?.uppercase().orEmpty()
                val colo = cols.getOrNull(5)?.uppercase().orEmpty()
                val tlsMs = cols.getOrNull(7)?.toDoubleOrNull()
                    ?: cols.getOrNull(6)?.toDoubleOrNull()
                    ?: 0.0
                if (port in 1..65535 && isValidPublicFeedIp(ip)) {
                    VlessFeedPoolEntry(
                        ip = ip,
                        port = port,
                        speedMbps = speed,
                        country = cc,
                        colo = colo,
                        tlsMs = tlsMs
                    )
                } else null
            } else {
                // Fallback support for plain `IP:Port` or `IP,Port` lines
                val token = cols[0]
                val explicitPort = cols.getOrNull(1)?.toIntOrNull()
                val parsedPair = if (explicitPort != null) {
                    token.removePrefix("[").removeSuffix("]") to explicitPort
                } else {
                    VlessWsConfig.parseCleanEndpointOverride(token, 443)
                }
                if (parsedPair != null && parsedPair.second in 1..65535 && isValidPublicFeedIp(parsedPair.first)) {
                    VlessFeedPoolEntry(ip = parsedPair.first, port = parsedPair.second)
                } else null
            }

            if (entry != null) {
                validTotal++
                rawItems += entry
            }
        }

        if (rawItems.isEmpty()) return 0 to emptyList()

        // Rank by regional proximity to Iran/EU exits + measured Mbps throughput + low TLS RTT
        val ranked = rawItems.sortedByDescending { item ->
            val regionBonus = if (item.country in NEARBY_PRIORITY_COUNTRIES) 45.0 else 0.0
            val speedScore = item.speedMbps.coerceIn(0.0, 150.0)
            val tlsPenalty = (item.tlsMs.coerceIn(0.0, 500.0)) * 0.12
            regionBonus + speedScore - tlsPenalty
        }

        val selected = ArrayList<VlessFeedPoolEntry>(maxEntries)
        val seenExact = HashSet<String>()
        val perSubnetCount = HashMap<String, Int>()

        for (item in ranked) {
            if (selected.size >= maxEntries) break
            val exactKey = "${item.ip.lowercase()}:${item.port}"
            if (!seenExact.add(exactKey)) continue
            val subnetKey = ipv4Prefix24OrSelf(item.ip) + ":${item.port}"
            val curSub = perSubnetCount[subnetKey] ?: 0
            if (curSub >= 3) continue
            perSubnetCount[subnetKey] = curSub + 1
            selected += item
        }

        return validTotal to selected
    }

    /**
     * Downloads the latest `result.csv` feed (either *through* `127.0.0.1:upstreamSocksPort` when
     * a tunnel is active, or via Clean DoH + `protectSocket` + `ClientHelloSplitSocket` TLS SNI
     * Record Split when direct) and atomically updates the persistent internal pool on disk!
     */
    fun syncPoolFromCloud(
        filesDir: File,
        feedUrl: String = DEFAULT_CLOUD_FEED_URL,
        upstreamSocksPort: Int = 0,
        upstreamSocksAuth: Socks5Auth? = null,
        timeoutMs: Int = if (upstreamSocksPort > 0) 4_500 else 3_200,
        protectSocket: ((Socket) -> Unit)? = null,
        protectDatagramSocket: ((DatagramSocket) -> Unit)? = null
    ): Result<VlessCleanPoolCache> = runCatching {
        val trimmedUrl = feedUrl.trim().ifEmpty { DEFAULT_CLOUD_FEED_URL }
        val csvText = fetchHttpTextResilient(
            urlString = trimmedUrl,
            upstreamSocksPort = upstreamSocksPort,
            upstreamSocksAuth = upstreamSocksAuth,
            timeoutMs = timeoutMs,
            protectSocket = protectSocket,
            protectDatagramSocket = protectDatagramSocket
        )
        val (totalValid, topEntries) = parseFeedCsv(csvText, MAX_SAVED_FEED_ENTRIES)
        check(topEntries.isNotEmpty()) { "Feed contained 0 valid public Clean IPs" }

        val cache = VlessCleanPoolCache(
            sourceUrl = trimmedUrl,
            totalSourceCount = totalValid,
            updatedAtEpochMs = System.currentTimeMillis(),
            entries = topEntries
        )
        saveCachedPool(filesDir, cache)
        LogBuffer.append(
            "INFO",
            "[VLESS-CleanPool] Updated internal pool from cloud feed: ${topEntries.size} top nodes (out of $totalValid)"
        )
        cache
    }.onFailure { err ->
        LogBuffer.append(
            "WARN",
            "[VLESS-CleanPool] Cloud feed unreachable (${err.message ?: err.javaClass.simpleName}) — using saved internal pool"
        )
    }

    /**
     * Fast single-candidate E2E health & RTT probe used by `SMART_AUTO` mode to verify if a
     * previously discovered Direct or Post-Tunnel Clean `IP:Port` is still clean & low-latency.
     */
    fun verifySingleEndpoint(
        config: VlessWsConfig,
        endpoint: String,
        upstreamSocksPort: Int = 0,
        upstreamSocksAuth: Socks5Auth? = null,
        timeoutMs: Int = 2_400,
        customSslSocketFactory: SSLSocketFactory? = null,
        protectSocket: ((Socket) -> Unit)? = null,
        protectDatagramSocket: ((DatagramSocket) -> Unit)? = null,
        cancelFlag: AtomicBoolean? = null,
        networkScope: String = VlessNetworkScope.UNKNOWN_SCOPE,
        onProbeSessionReady: ((VlessWsEngineSession) -> Unit)? = null
    ): Result<VlessCleanIpHit> = runCatching {
        if (cancelFlag?.get() == true || Thread.currentThread().isInterrupted) {
            throw InterruptedException("Endpoint verification cancelled")
        }
        val (host, port) = VlessWsConfig.parseCleanEndpointOverride(endpoint, config.serverPort)
            ?: error("Invalid endpoint: $endpoint")
        val formattedOverride = if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"
        val probeSession = VlessWsEngineSession(
            config = config,
            shroudlyFrontPort = upstreamSocksPort,
            upstreamLabel = if (upstreamSocksPort > 0) "Pre-VLESS Tunnel" else "Direct Socket",
            upstreamSocksAuth = upstreamSocksAuth,
            cleanEndpointOverride = formattedOverride,
            connectTimeoutMs = timeoutMs,
            customSslSocketFactory = customSslSocketFactory,
            protectSocket = protectSocket,
            protectDatagramSocket = protectDatagramSocket,
            probeOnlySession = true,
            networkScope = networkScope
        )
        onProbeSessionReady?.invoke(probeSession)
        try {
            if (cancelFlag?.get() == true || Thread.currentThread().isInterrupted) {
                throw InterruptedException("Endpoint verification cancelled")
            }
            val cand = VlessDialCandidate(
                dialHost = host,
                dialPort = port,
                tlsSni = config.effectiveSni(),
                label = "cached-verify"
            )
            val (wsMs, vlessMs) = probeSession.measureCandidateForScanner(cand, timeoutMs)
            VlessCleanIpHit(
                endpoint = if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port",
                host = host,
                port = port,
                providerTag = classifyProviderTag(host),
                tcpTlsMs = wsMs,
                vlessRttMs = vlessMs,
                jitterMs = 0L,
                scoreMs = vlessMs,
                viaTunnel = upstreamSocksPort > 0
            )
        } finally {
            probeSession.abortOutboundProbes()
        }
    }

    /**
     * Builds the deduplicated candidate list for Quick (`~28` candidates) or Deep (`~68` candidates)
     * Clean IP scanning:
     * - Enforces `config.useTls && !config.allowInsecure` before including third-party ProxyIPs.
     * - Prioritizes ProxyIPs matching [preferredColo] (e.g. `FRA` / `AMS` when scanning inside Aether!).
     * - Blends synced ProxyIPs with built-in Anycast subnets so both worlds compete fairly!
     */
    fun buildCandidatePlan(
        config: VlessWsConfig,
        deepMode: Boolean,
        poolScope: VlessCleanPoolScope = VlessCleanPoolScope.MULTI_CDN_PRO,
        multiPort: Boolean = true,
        customRaw: String = "",
        seedEndpoints: List<String> = emptyList(),
        includeBuiltInPools: Boolean = true,
        feedEntries: List<VlessFeedPoolEntry> = emptyList(),
        preferredColo: String = "",
        internalOnlyFallbackWave: Boolean = false,
        includeIpv6: Boolean = false,
        maxCandidatesOverride: Int = 0
    ): List<ScanCandidateSpec> {
        val maxTotal = when {
            maxCandidatesOverride > 0 -> maxCandidatesOverride
            deepMode -> 68
            else -> 28
        }
        val out = ArrayList<ScanCandidateSpec>(maxTotal + 8)
        val seen = HashSet<String>()

        fun addSpec(host: String, port: Int, tag: String, fromCloud: Boolean = false) {
            val h = host.trim().removePrefix("[").removeSuffix("]")
            if (h.isEmpty() || port !in 1..65535) return
            val key = "${h.lowercase()}:$port"
            if (seen.add(key)) {
                out += ScanCandidateSpec(h, port, tag, fromCloudPool = fromCloud)
            }
        }

        if (!internalOnlyFallbackWave) {
            // 0. Custom user-entered CIDRs / IP:Ports / Hosts first (highest user priority!)
            for (spec in parseCustomInputSpecs(customRaw, config.serverPort, if (deepMode) 24 else 12)) {
                addSpec(spec.host, spec.port, spec.providerTag)
            }

            // 1. Existing cached Clean Endpoints + Origin Server + wsHost (protects non-CDN VPS!)
            for (seed in seedEndpoints) {
                VlessWsConfig.parseCleanEndpointOverride(seed, config.serverPort)?.let { (h, p) ->
                    addSpec(h, p, "Saved")
                }
            }
            for ((index, endpoint) in config.logicalDialEndpoints().withIndex()) {
                VlessWsConfig.parseCleanEndpointOverride(endpoint, config.serverPort)?.let { (host, port) ->
                    addSpec(host, port, if (index == 0) "Origin" else "Profile-Domain")
                }
            }
        }

        if (!includeBuiltInPools) {
            return out.take(maxTotal)
        }

        val rng = ThreadLocalRandom.current()
        val allowedPorts = buildPortPalette(config, multiPort, deepMode || internalOnlyFallbackWave)
        val canUseProxyIpPool = !internalOnlyFallbackWave &&
            config.useTls &&
            !config.allowInsecure &&
            feedEntries.isNotEmpty()
        val reservedProxySlots = if (canUseProxyIpPool && !deepMode) {
            if (maxTotal <= 18) 3 else 4
        } else {
            0
        }
        val preFeedCap = (maxTotal - reservedProxySlots).coerceAtLeast(1)
        // Mobile ISPs (e.g. MCI 4G) heavily TCP-RST non-443 Cloudflare TLS ports (`:8443`) while
        // standard HTTPS `:443` / `:2053` on the exact same Cloudflare SNI succeed (`BUG-2026-125`).
        val preferTls443OnNon443Cdn = config.useTls &&
            multiPort &&
            config.serverPort in CF_TLS_PORTS &&
            config.serverPort != 443
        val primaryCdnPort = if (preferTls443OnNon443Cdn) 443 else config.serverPort

        // 2a. First-party high-reputation Cloudflare IPv4 Anycast anchors (internal 100 Gbps+ pool!)
        //     Tested AHEAD of 3rd-party ProxyIP relays and predominantly on `:443`
        //     so healthy direct Anycast (e.g. 75ms FRA) is never shadowed by slow 275ms ProxyIP VPSes
        //     or ISP-throttled non-443 ports!
        val anchorsToTake = if (deepMode || internalOnlyFallbackWave) {
            CLOUDFLARE_ANCHOR_IPS.size
        } else if (maxTotal <= 18) {
            3
        } else {
            6
        }
        for ((idx, ip) in CLOUDFLARE_ANCHOR_IPS.take(anchorsToTake).withIndex()) {
            if (out.size >= preFeedCap) break
            val port = when {
                preferTls443OnNon443Cdn && idx < 2 -> 443
                preferTls443OnNon443Cdn && idx == 2 -> 2053
                idx < 4 -> config.serverPort
                else -> allowedPorts[idx % allowedPorts.size]
            }
            addSpec(ip, port, "Cloudflare")
        }

        // 2b. Sampled Cloudflare /24 Anycast subnets across diverse AS13335 blocks
        val shuffledCf = CLOUDFLARE_SUBNET_PREFIXES.shuffled(rng)
        val cfQuota = when {
            internalOnlyFallbackWave -> maxTotal
            deepMode && poolScope == VlessCleanPoolScope.MULTI_CDN_PRO -> 24
            deepMode -> 30
            maxTotal <= 18 -> 6
            poolScope == VlessCleanPoolScope.MULTI_CDN_PRO -> 12
            else -> 14
        }
        val primaryPortQuota = if (preferTls443OnNon443Cdn) {
            (cfQuota / 2).coerceAtLeast(1)
        } else {
            ((cfQuota * 7) / 10).coerceAtLeast(1)
        }
        var cfAdded = 0
        var round = 0
        while (cfAdded < cfQuota && out.size < preFeedCap && round < 3) {
            for (prefix in shuffledCf) {
                if (cfAdded >= cfQuota || out.size >= preFeedCap) break
                val hostOctet = rng.nextInt(2, 253)
                val port = if (cfAdded < primaryPortQuota) {
                    primaryCdnPort
                } else {
                    allowedPorts[(cfAdded + round) % allowedPorts.size]
                }
                addSpec("$prefix.$hostOctet", port, "Cloudflare")
                cfAdded++
            }
            round++
        }

        // 2c. Cloudflare IPv6 Anycast anchors & sampled /112 edges (`2606:4700::`, `2a06:98c0::`)
        if (includeIpv6 && out.size < preFeedCap) {
            val v6AnchorsToTake = when {
                deepMode || internalOnlyFallbackWave -> CLOUDFLARE_IPV6_ANCHORS.size
                maxTotal <= 18 -> 2
                else -> 3
            }
            for ((idx, ipv6) in CLOUDFLARE_IPV6_ANCHORS.take(v6AnchorsToTake).withIndex()) {
                if (out.size >= preFeedCap) break
                val port = if (idx == 0) primaryCdnPort else if (idx == 1) config.serverPort else allowedPorts[idx % allowedPorts.size]
                addSpec(ipv6, port, "Cloudflare IPv6")
            }
            val v6SampleQuota = if (deepMode) 8 else if (maxTotal <= 18) 2 else 3
            repeat(v6SampleQuota) { idx ->
                if (out.size < preFeedCap) {
                    val pfx = CLOUDFLARE_IPV6_PREFIXES[idx % CLOUDFLARE_IPV6_PREFIXES.size]
                    val hexTail = rng.nextInt(0x101, 0xfffd).toString(16)
                    val port = if (idx == 0) primaryCdnPort else allowedPorts[(idx + 1) % allowedPorts.size]
                    addSpec("$pfx$hexTail", port, "Cloudflare IPv6")
                }
            }
        }

        // 3. Multi-CDN Pro edges (Fastly, GCore, CloudFront) for non-Cloudflare CDN backends
        if (poolScope == VlessCleanPoolScope.MULTI_CDN_PRO && out.size < preFeedCap) {
            val extraPools = listOf(
                FASTLY_SUBNET_PREFIXES to "Fastly",
                GCORE_SUBNET_PREFIXES to "GCore",
                CLOUDFRONT_SUBNET_PREFIXES to "CloudFront"
            )
            val perPool = if (deepMode || internalOnlyFallbackWave) 3 else 1
            for ((prefixes, tag) in extraPools) {
                for (prefix in prefixes.shuffled(rng).take(perPool)) {
                    if (out.size >= preFeedCap) break
                    val hostOctet = rng.nextInt(2, 253)
                    addSpec("$prefix.$hostOctet", primaryCdnPort, tag)
                }
            }
        }

        // 4. Synced Cloud / On-Disk ProxyIP Fallback Pool (strictly verified-TLS only, nearby EU/ME prioritized!)
        if (canUseProxyIpPool && out.size < maxTotal) {
            val feedBudget = when {
                deepMode -> 22
                maxTotal <= 18 -> 4
                else -> 6
            }
            val normColo = preferredColo.trim().uppercase()
            val prioritizedFeed = if (normColo.isNotEmpty()) {
                val exactColo = feedEntries.filter { it.colo.equals(normColo, ignoreCase = true) }
                val euRest = feedEntries.filter {
                    !it.colo.equals(normColo, ignoreCase = true) && it.country in NEARBY_PRIORITY_COUNTRIES
                }.shuffled(rng)
                val globalRest = feedEntries.filter {
                    !it.colo.equals(normColo, ignoreCase = true) && it.country !in NEARBY_PRIORITY_COUNTRIES
                }.shuffled(rng)
                exactColo + euRest + globalRest
            } else {
                // Even without a manual preferredColo, always prefer nearby EU / Middle-East colos
                // (DE/FRA, NL/AMS, GB/LHR, SE, CH, AE, TR...) over 270ms+ East-Asia / Americas relays!
                val nearbyEuMe = feedEntries.filter { it.country in NEARBY_PRIORITY_COUNTRIES }
                    .take(36)
                    .shuffled(rng)
                val globalFallback = feedEntries.filter { it.country !in NEARBY_PRIORITY_COUNTRIES }
                    .take(24)
                    .shuffled(rng)
                nearbyEuMe + globalFallback
            }

            var addedFromFeed = 0
            for (entry in prioritizedFeed) {
                if (addedFromFeed >= feedBudget || out.size >= maxTotal) break
                val portToDial = if (multiPort || entry.port == config.serverPort) {
                    entry.port
                } else {
                    config.serverPort
                }
                val locBadge = listOf(entry.country, entry.colo)
                    .filter { it.isNotBlank() }
                    .distinct()
                    .joinToString("/")
                val tag = if (locBadge.isNotEmpty()) "ProxyIP $locBadge" else "ProxyIP"
                val prev = out.size
                addSpec(entry.ip, portToDial, tag, fromCloud = true)
                if (out.size > prev) addedFromFeed++
            }
        }

        // 5. Fill remaining slots with multi-port Cloudflare Anycast permutations
        var safety = 0
        while (out.size < maxTotal && safety++ < 96) {
            val prefix = CLOUDFLARE_SUBNET_PREFIXES[rng.nextInt(CLOUDFLARE_SUBNET_PREFIXES.size)]
            val octet = rng.nextInt(2, 253)
            val port = if (safety % 2 == 1) config.serverPort else allowedPorts[rng.nextInt(allowedPorts.size)]
            addSpec("$prefix.$octet", port, "Cloudflare")
        }

        return out.take(maxTotal)
    }

    /**
     * Runs the bounded parallel VLESS Clean IP & Port scan with:
     * 1. Auto-updating internal pool sync from `xgonce/Cloudflare_IP` (if enabled & due),
     * 2. Direct pre-connect (`upstreamSocksPort <= 0`) OR In-Tunnel (`upstreamSocksPort > 0`) probing,
     * 3. Automatic Wave-2 Internal Anycast Pool fallback whenever Cloud/ProxyIP candidates are
     *    unreachable or blocked!
     */
    fun runScan(
        config: VlessWsConfig,
        upstreamSocksPort: Int = 0,
        upstreamSocksAuth: Socks5Auth? = null,
        routeLabel: String = if (upstreamSocksPort > 0) "Pre-VLESS Tunnel" else "Direct ISP",
        deepMode: Boolean = true,
        poolScope: VlessCleanPoolScope = VlessCleanPoolScope.MULTI_CDN_PRO,
        multiPort: Boolean = true,
        customRaw: String = "",
        seedEndpoints: List<String> = emptyList(),
        includeBuiltInPools: Boolean = true,
        filesDir: File? = null,
        cloudFeedEnabled: Boolean = true,
        cloudFeedUrl: String = DEFAULT_CLOUD_FEED_URL,
        preferredColo: String = "",
        earlyStopCleanHits: Int = if (deepMode) Int.MAX_VALUE else 6,
        cancelFlag: AtomicBoolean = AtomicBoolean(false),
        customSslSocketFactory: SSLSocketFactory? = null,
        protectSocket: ((Socket) -> Unit)? = null,
        protectDatagramSocket: ((DatagramSocket) -> Unit)? = null,
        wifiModemGuard: Boolean = false,
        includeIpv6: Boolean = true,
        /**
         * `BUG-2026-233`: rank a reachable IPv6 edge ahead of an IPv4 edge of comparable quality.
         *
         * The user sets `vlessIpv6Pin`/`vlessPreferIpv6`, and every *connection* path honours it
         * (`VlessWsEngineSession` puts v6 candidates first), but the scanner did not: an IPv6 hit
         * and an IPv4 hit were scored by latency alone, so on a healthy dual-stack wire IPv4
         * simply won on millisecond jitter and the manual `FORCE_ON` pin was the only way to get a
         * v6 clean endpoint written back. This flag moves the scan's *selection* in line with the
         * setting that already governs dialling.
         */
        preferIpv6: Boolean = false,
        /**
         * Wire-level evidence that IPv6 actually carries traffic (from `SmartNetworkSense`,
         * which measures it over TLS on TCP). When known `true` it is trusted alongside the
         * UDP/route probe below, because a probe that cannot run is not proof of a dead wire.
         */
        ipv6WireReachable: Boolean? = null,
        networkScope: String = VlessNetworkScope.UNKNOWN_SCOPE,
        onPoolSynced: ((VlessCleanPoolCache) -> Unit)? = null,
        onProgress: ((VlessCleanScanState) -> Unit)? = null
    ): VlessCleanScanState {
        val viaTunnel = upstreamSocksPort > 0
        // `BUG-2026-233`: `viaTunnel` used to short-circuit the wire probe entirely, and the probe
        // itself is a UDP `connect()` used only as a routing-table hint. Prefer positive evidence
        // from the sense layer, and still fall back to the probe when the sense layer is silent.
        val effectiveIncludeIpv6 = includeIpv6 && (
            viaTunnel ||
                ipv6WireReachable == true ||
                VlessWsEngineSession.hasGlobalIpv6Route(protectDatagramSocket)
            )
        val effectivePreferIpv6 = preferIpv6 && effectiveIncludeIpv6
        if (cancelFlag.get()) {
            val cancelled = VlessCleanScanState(
                running = false,
                completed = false,
                deepMode = deepMode,
                viaTunnel = viaTunnel,
                routeLabel = routeLabel,
                error = "cancelled"
            )
            onProgress?.invoke(cancelled)
            return cancelled
        }
        val effectiveWifiGuard = wifiModemGuard && !viaTunnel
        val isAutoQuickScan = !deepMode && earlyStopCleanHits < Int.MAX_VALUE
        val effectiveEarlyStop = if (effectiveWifiGuard && isAutoQuickScan) {
            earlyStopCleanHits.coerceAtMost(4)
        } else {
            earlyStopCleanHits
        }

        // Step A: Load persistent internal pool & refresh from 6h cloud feed if due!
        // During pre-connect auto-scans on the raw physical ISP (`isAutoQuickScan && !viaTunnel`),
        // never stall pre-connect on blocked GitHub HTTPS — scan immediately with on-disk or
        // built-in Anycast + seed pools, and refresh GitHub only on manual scans or inside a tunnel!
        val existingDiskPool = loadCachedPool(filesDir)
        val allowNetSyncNow = !isAutoQuickScan || viaTunnel
        val poolCache: VlessCleanPoolCache? = if (cloudFeedEnabled && includeBuiltInPools && !cancelFlag.get()) {
            loadOrSyncFeedPool(
                filesDir = filesDir,
                cloudFeedEnabled = true,
                feedUrl = cloudFeedUrl,
                upstreamSocksPort = upstreamSocksPort,
                upstreamSocksAuth = upstreamSocksAuth,
                protectSocket = protectSocket,
                protectDatagramSocket = protectDatagramSocket,
                cancelFlag = cancelFlag,
                allowBlockingNetworkSync = allowNetSyncNow,
                onPoolSynced = onPoolSynced
            )
        } else {
            existingDiskPool
        }

        if (cancelFlag.get()) {
            val cancelled = VlessCleanScanState(
                running = false,
                completed = false,
                deepMode = deepMode,
                viaTunnel = viaTunnel,
                routeLabel = routeLabel,
                error = "cancelled"
            )
            onProgress?.invoke(cancelled)
            return cancelled
        }

        val activeFeedEntries: List<VlessFeedPoolEntry> = when {
            !cloudFeedEnabled || !includeBuiltInPools -> emptyList()
            poolCache != null && poolCache.entries.isNotEmpty() -> poolCache.entries
            else -> BUILTIN_SEED_FEED_ENTRIES
        }
        val syncedPoolCount = poolCache?.entries?.size ?: if (cloudFeedEnabled) BUILTIN_SEED_FEED_ENTRIES.size else 0

        val wave1Candidates = buildCandidatePlan(
            config = config,
            deepMode = deepMode,
            poolScope = poolScope,
            multiPort = multiPort,
            customRaw = customRaw,
            seedEndpoints = seedEndpoints,
            includeBuiltInPools = includeBuiltInPools,
            feedEntries = activeFeedEntries,
            preferredColo = preferredColo,
            internalOnlyFallbackWave = false,
            includeIpv6 = effectiveIncludeIpv6,
            maxCandidatesOverride = if (effectiveWifiGuard && isAutoQuickScan) 18 else 0
        )

        if (wave1Candidates.isEmpty()) {
            return VlessCleanScanState(
                running = false,
                completed = false,
                deepMode = deepMode,
                viaTunnel = viaTunnel,
                routeLabel = routeLabel,
                syncedPoolCount = syncedPoolCount,
                error = "No scan candidates generated"
            )
        }

        val wave1HadCloudCandidates = wave1Candidates.any { it.fromCloudPool }
        val wave1State = executeCandidateWave(
            candidates = wave1Candidates,
            config = config,
            upstreamSocksPort = upstreamSocksPort,
            upstreamSocksAuth = upstreamSocksAuth,
            routeLabel = routeLabel,
            deepMode = deepMode,
            earlyStopCleanHits = effectiveEarlyStop,
            syncedPoolCount = syncedPoolCount,
            usedFallback = false,
            wifiModemGuard = effectiveWifiGuard,
            cancelFlag = cancelFlag,
            customSslSocketFactory = customSslSocketFactory,
            protectSocket = protectSocket,
            protectDatagramSocket = protectDatagramSocket,
            preferIpv6 = effectivePreferIpv6,
            networkScope = networkScope,
            onProgress = onProgress
        )

        // Automatic Wave-2 Internal Pool Fallback:
        // If Wave 1 tested Cloud/ProxyIP entries and NONE of the Cloud ProxyIPs responded (e.g.
        // cloud ProxyIPs blocked on this ISP or incompatible with this server) while overall
        // quality is empty or weak, immediately sweep the pure Built-in Internal Anycast Pool!
        val cloudHitsCount = wave1State.hits.count { it.providerTag.startsWith("ProxyIP") }
        // Fast-path pre-connect auto-scan (`isAutoQuickScan`): when Wave 1 already verified a responsive
        // clean endpoint (`<= 450ms`), connect immediately instead of stalling 3.5–4s on a redundant Wave 2!
        val needsInternalRescue = if (isAutoQuickScan) {
            wave1State.hits.isEmpty() || wave1State.bestRttMs > 450L
        } else {
            wave1State.hits.isEmpty() ||
                (cloudHitsCount == 0 && (wave1State.hits.size < 2 || wave1State.bestRttMs > 380L))
        }

        if (!cancelFlag.get() &&
            includeBuiltInPools &&
            (wave1State.hits.isEmpty() || (wave1HadCloudCandidates && needsInternalRescue))
        ) {
            if (effectiveWifiGuard) {
                runCatching { Thread.sleep(220L) }
                if (cancelFlag.get()) return wave1State
            }
            LogBuffer.append(
                "WARN",
                if (wave1HadCloudCandidates) {
                    "[VLESS-CleanScan] Cloud ProxyIPs unreachable on $routeLabel — auto-scanning pure Internal Anycast Pool!"
                } else {
                    "[VLESS-CleanScan] Wave-1 found 0 clean edges on $routeLabel — auto-scanning multi-port Internal Anycast Pool!"
                }
            )
            val alreadyTested = wave1Candidates.map { "${it.host.lowercase()}:${it.port}" }.toHashSet()
            val rawWave2Candidates = buildCandidatePlan(
                config = config,
                deepMode = deepMode,
                poolScope = poolScope,
                multiPort = multiPort,
                customRaw = "",
                seedEndpoints = emptyList(),
                includeBuiltInPools = true,
                feedEntries = emptyList(),
                internalOnlyFallbackWave = true,
                includeIpv6 = effectiveIncludeIpv6
            ).filterNot { "${it.host.lowercase()}:${it.port}" in alreadyTested }
            val wave2Candidates = if (effectiveWifiGuard && isAutoQuickScan && rawWave2Candidates.size > 16) {
                rawWave2Candidates.take(16)
            } else {
                rawWave2Candidates
            }

            if (wave2Candidates.isNotEmpty()) {
                com.arena.vpn.diagnostics.ArenaFlightRecorder.recordVlessScannerWave2(
                    wave1Hits = wave1State.passedCount,
                    wave2Hits = wave2Candidates.size,
                    wave2Capped = effectiveWifiGuard && isAutoQuickScan && rawWave2Candidates.size > 16
                )
                val wave2State = executeCandidateWave(
                    candidates = wave2Candidates,
                    config = config,
                    upstreamSocksPort = upstreamSocksPort,
                    upstreamSocksAuth = upstreamSocksAuth,
                    routeLabel = "$routeLabel (Internal Pool)",
                    deepMode = deepMode,
                    earlyStopCleanHits = effectiveEarlyStop,
                    syncedPoolCount = syncedPoolCount,
                    usedFallback = true,
                    wifiModemGuard = effectiveWifiGuard,
                    cancelFlag = cancelFlag,
                    customSslSocketFactory = customSslSocketFactory,
                    protectSocket = protectSocket,
                    protectDatagramSocket = protectDatagramSocket,
                    preferIpv6 = effectivePreferIpv6,
                    networkScope = networkScope,
                    onProgress = onProgress
                )
                val mergedHits = (wave1State.hits + wave2State.hits)
                    .distinctBy { it.endpoint.lowercase() }
                    .sortedBy { it.scoreMs }
                    .take(12)
                val bestMerged = mergedHits.firstOrNull()
                val mergedFinal = wave2State.copy(
                    passedCount = mergedHits.size,
                    bestEndpoint = bestMerged?.endpoint.orEmpty(),
                    bestRttMs = bestMerged?.vlessRttMs ?: 0L,
                    hits = mergedHits,
                    usedInternalFallback = true,
                    error = if (mergedHits.isEmpty()) wave2State.error else ""
                )
                onProgress?.invoke(mergedFinal)
                return mergedFinal
            }
        }

        return wave1State
    }

    internal fun computeWaveConcurrency(
        deepMode: Boolean,
        totalCandidates: Int,
        wifiModemGuard: Boolean,
        viaTunnel: Boolean = false
    ): Int {
        // CPE fix: was 7/5 on wifi → still hammered NAT table (68+60 probes parallel)
        // Cap to 3/2 to keep concurrent sockets < 20 on 2048-slot CPE.
        val base = when {
            viaTunnel && deepMode -> 5
            viaTunnel -> 4
            wifiModemGuard && deepMode -> 3
            wifiModemGuard -> 2
            deepMode -> 14
            else -> 10
        }
        return base.coerceAtMost(totalCandidates.coerceAtLeast(1))
    }

    /** Bounded diagnostic categories; never expose URIs, credentials or arbitrary peer text. */
    internal fun probeFailureCategory(error: Exception): String {
        val chain = generateSequence<Throwable>(error) { it.cause }.take(8).toList()
        val message = chain.joinToString(" ") { it.message.orEmpty() }.lowercase()
        return when {
            chain.any { it is InterruptedException } -> "cancelled"
            chain.any { it is javax.net.ssl.SSLException } -> "tls"
            chain.any { it is java.net.UnknownHostException } || message.contains("clean dns") -> "dns"
            message.contains("socks") -> "upstream"
            message.contains("websocket") || message.contains("upgrade") -> "websocket"
            message.contains("http probe") || message.contains("response header") -> "e2e"
            chain.any { it is java.net.SocketTimeoutException } -> "timeout"
            else -> "connect"
        }
    }

    internal fun executeCandidateWave(
        candidates: List<ScanCandidateSpec>,
        config: VlessWsConfig,
        upstreamSocksPort: Int,
        upstreamSocksAuth: Socks5Auth?,
        routeLabel: String,
        deepMode: Boolean,
        earlyStopCleanHits: Int,
        syncedPoolCount: Int,
        usedFallback: Boolean,
        wifiModemGuard: Boolean,
        cancelFlag: AtomicBoolean,
        customSslSocketFactory: SSLSocketFactory?,
        protectSocket: ((Socket) -> Unit)?,
        protectDatagramSocket: ((DatagramSocket) -> Unit)?,
        /**
         * `BUG-2026-233`: whether a comparable IPv6 edge should outrank its IPv4 twin.
         *
         * Passed in rather than read from a field, because the decision is made once per scan by
         * `runScan` (it needs the wire evidence and the user's pin) and both waves must rank
         * identically — a wave that ranked differently from its sibling would make the merged
         * result depend on which wave happened to answer first.
         */
        preferIpv6: Boolean = false,
        networkScope: String = VlessNetworkScope.UNKNOWN_SCOPE,
        onProgress: ((VlessCleanScanState) -> Unit)?,
        // Deterministic lifecycle tests exercise the real coordinator without Internet or JNI.
        measureOverride: ((VlessDialCandidate, Int) -> Pair<Long, Long>)? = null
    ): VlessCleanScanState {
        val viaTunnel = upstreamSocksPort > 0
        val total = candidates.size
        val probeTimeoutMs = when {
            viaTunnel && deepMode -> 3_800
            viaTunnel -> 3_100
            wifiModemGuard && deepMode -> 2_900
            wifiModemGuard -> 2_300
            deepMode -> 3_200
            else -> 2_500
        }
        val concurrency = computeWaveConcurrency(
            deepMode = deepMode,
            totalCandidates = total,
            wifiModemGuard = wifiModemGuard,
            viaTunnel = viaTunnel
        )
        // `BUG-2026-252`: pacing is no longer a local, per-scan constant. Two identical scans
        // started one after the other used to each open 50 sockets/s; the modem saw 100. The
        // spacing now comes from the process-wide governor, so the *aggregate* dial rate on a
        // guarded network is bounded no matter how many scanners are alive.
        val dialPaceMs = when {
            viaTunnel -> 35L
            wifiModemGuard -> ModemConcurrencyLimiter.WIFI_DIAL_SPACING_MS
            else -> ModemConcurrencyLimiter.CELLULAR_DIAL_SPACING_MS
        }
        val nextDialSlotMs = AtomicLong(0L)

        val probeEngine = VlessWsEngineSession(
            config = config,
            shroudlyFrontPort = upstreamSocksPort,
            upstreamLabel = routeLabel,
            upstreamSocksAuth = upstreamSocksAuth,
            connectTimeoutMs = probeTimeoutMs,
            customSslSocketFactory = customSslSocketFactory,
            protectSocket = protectSocket,
            protectDatagramSocket = protectDatagramSocket,
            probeOnlySession = true,
            // A deep scan fans out across many endpoints: spend one Auto preset per endpoint and
            // advance through the shared network ladder instead of multiplying each probe by four.
            // With an unknown scope there is no cross-candidate learner, so keep the bounded local
            // ladder budget to avoid repeatedly testing only its first preset.
            autoDesyncAttemptBudget = if (
                networkScope.isBlank() || networkScope == VlessNetworkScope.UNKNOWN_SCOPE
            ) 4 else 1,
            networkScope = networkScope
        )

        val measure = measureOverride ?: probeEngine::measureCandidateForScanner

        val hits = Collections.synchronizedList(ArrayList<VlessCleanIpHit>())
        val scanned = AtomicInteger(0)
        val fastHitsCount = AtomicInteger(0)
        val earlyCutFlag = AtomicBoolean(false)
        val lastProgressEmitMs = AtomicLong(0L)
        val progressLock = Any()
        var discoveryOpen = true // accessed only under progressLock
        val failures = java.util.concurrent.ConcurrentHashMap<String, AtomicInteger>()
        val confirmPool = Executors.newFixedThreadPool(3) { r ->
            Thread(r, "vless-clean-confirm").apply { isDaemon = true }
        }

        fun snapshotState(runningNow: Boolean, completedNow: Boolean, errMsg: String = ""): VlessCleanScanState {
            val sorted = synchronized(hits) {
                hits.sortedBy { it.scoreMs }.take(12)
            }
            val top = sorted.firstOrNull()
            return VlessCleanScanState(
                running = runningNow,
                completed = completedNow,
                deepMode = deepMode,
                viaTunnel = viaTunnel,
                routeLabel = routeLabel,
                scannedCount = scanned.get().coerceAtMost(total),
                totalCount = total,
                passedCount = hits.size,
                bestEndpoint = top?.endpoint.orEmpty(),
                bestRttMs = top?.vlessRttMs ?: 0L,
                hits = sorted,
                usedInternalFallback = usedFallback,
                syncedPoolCount = syncedPoolCount,
                error = errMsg
            )
        }

        if (cancelFlag.get()) {
            val cancelled = snapshotState(runningNow = false, completedNow = false, errMsg = "cancelled")
            onProgress?.invoke(cancelled)
            return cancelled
        }

        onProgress?.invoke(snapshotState(runningNow = true, completedNow = false))

        val seq = AtomicInteger(0)
        val safeHandler = Thread.UncaughtExceptionHandler { t, err ->
            LogBuffer.append(
                "WARN",
                "[VLESS-CleanScan] Worker throwable on ${t.name}: ${err.message ?: err.javaClass.simpleName}"
            )
        }
        val pool = Executors.newFixedThreadPool(concurrency, ThreadFactory { r ->
            Thread(null, {
                try {
                    r.run()
                } catch (_: Throwable) {
                    // Never allow worker throwable to propagate to default uncaught handler
                }
            }, "vless-clean-scan-${seq.incrementAndGet()}", 0L).apply {
                isDaemon = true
                uncaughtExceptionHandler = safeHandler
            }
        })
        val doneLatch = CountDownLatch(total)

        try {
            val minScannedForEarlyCut = if (wifiModemGuard) {
                (total / 3).coerceAtLeast(6)
            } else {
                (total / 2).coerceAtLeast(10)
            }
            for (spec in candidates) {
                pool.execute {
                    var attempted = false
                    try {
                        if (cancelFlag.get() || earlyCutFlag.get() ||
                            !synchronized(progressLock) { discoveryOpen }) return@execute
                        if (dialPaceMs > 0L) {
                            while (true) {
                                val now = System.currentTimeMillis()
                                val cur = nextDialSlotMs.get()
                                val target = maxOf(now, cur)
                                if (nextDialSlotMs.compareAndSet(cur, target + dialPaceMs)) {
                                    val sleepFor = target - now
                                    if (sleepFor > 0L) {
                                        runCatching { Thread.sleep(sleepFor) }
                                    }
                                    break
                                }
                            }
                            if (cancelFlag.get() || earlyCutFlag.get()) return@execute
                        }
                        // Process-wide pacing: a second scanner (or a warm-probe replenish) shares
                        // the same deadline, so the CPE never sees the sum of both bursts.
                        ModemConcurrencyLimiter.paceDial(wifiModemGuard)
                        val cand = VlessDialCandidate(
                            dialHost = spec.host,
                            dialPort = spec.port,
                            tlsSni = config.effectiveSni(),
                            label = spec.providerTag
                        )
                        if (!synchronized(progressLock) { discoveryOpen }) return@execute
                        attempted = true
                        val (wsMs, vlessMs) = measure(cand, probeTimeoutMs)
                        val biasMs = computeCandidateQualityBiasMs(spec.providerTag, spec.port, config.serverPort) -
                            ipv6PreferenceBonusMs(spec.host, preferIpv6)
                        val hit = VlessCleanIpHit(
                            endpoint = spec.endpointString(),
                            host = spec.host,
                            port = spec.port,
                            providerTag = spec.providerTag,
                            tcpTlsMs = wsMs,
                            vlessRttMs = vlessMs,
                            jitterMs = 0L,
                            scoreMs = vlessMs + (wsMs / 5L) + biasMs,
                            viaTunnel = viaTunnel
                        )
                        synchronized(progressLock) {
                            if (discoveryOpen) {
                                hits.add(hit)
                                if (vlessMs <= 340L && !spec.fromCloudPool &&
                                    fastHitsCount.incrementAndGet() >= earlyStopCleanHits &&
                                    scanned.get() >= minScannedForEarlyCut
                                ) earlyCutFlag.set(true)
                            }
                        }
                    } catch (err: Exception) {
                        if (err is InterruptedException) Thread.currentThread().interrupt()
                        synchronized(progressLock) {
                            if (discoveryOpen && attempted && !cancelFlag.get()) {
                                failures.computeIfAbsent(probeFailureCategory(err)) { AtomicInteger(0) }.incrementAndGet()
                            }
                        }
                    } finally {
                        synchronized(progressLock) {
                            if (discoveryOpen && attempted) {
                                val doneNow = scanned.incrementAndGet()
                                val now = System.currentTimeMillis()
                                val prev = lastProgressEmitMs.get()
                                if (onProgress != null && !cancelFlag.get() &&
                                    (doneNow == total || (now - prev >= 140L && lastProgressEmitMs.compareAndSet(prev, now)))
                                ) onProgress.invoke(snapshotState(runningNow = true, completedNow = false))
                            }
                        }
                        doneLatch.countDown()
                    }
                }
            }

            val maxWaitSec = if (deepMode) 24L else 12L
            var waitedMs = 0L
            try {
                while (doneLatch.count > 0 && waitedMs < maxWaitSec * 1_000L) {
                    if (cancelFlag.get() || Thread.currentThread().isInterrupted) {
                        cancelFlag.set(true)
                        probeEngine.abortOutboundProbes()
                        pool.shutdownNow()
                        break
                    }
                    if (earlyCutFlag.get()) break
                    if (doneLatch.await(25L, TimeUnit.MILLISECONDS)) break
                    waitedMs += 25L
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                cancelFlag.set(true)
                probeEngine.abortOutboundProbes()
                pool.shutdownNow()
            }

            // Freeze results/callbacks before closing sockets: queued or late workers must not
            // publish after the terminal state or race with stability confirmation.
            synchronized(progressLock) { discoveryOpen = false }
            pool.shutdownNow()
            probeEngine.abortOutboundProbes()
            val discoveryStopped = try {
                pool.awaitTermination(2_000L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                cancelFlag.set(true)
                false
            }

            if (cancelFlag.get()) {
                val cancelled = snapshotState(runningNow = false, completedNow = false, errMsg = "cancelled")
                onProgress?.invoke(cancelled)
                return cancelled
            }

            // Stage 2: Stability & Jitter verification on Top-3 finalists!
            val topFinalists = synchronized(hits) {
                hits.sortedBy { it.scoreMs }.take(3)
            }
            if (discoveryStopped && topFinalists.isNotEmpty() && !cancelFlag.get()) {
                val confirmLatch = CountDownLatch(topFinalists.size)
                val updatedMap = HashMap<String, VlessCleanIpHit?>()
                for (finalist in topFinalists) {
                    confirmPool.execute {
                        try {
                            if (cancelFlag.get()) return@execute
                            val cand = VlessDialCandidate(
                                dialHost = finalist.host,
                                dialPort = finalist.port,
                                tlsSni = config.effectiveSni(),
                                label = "jitter-confirm"
                            )
                            val (ws2, rtt2) = measure(
                                cand,
                                (probeTimeoutMs - 400).coerceAtLeast(1_600)
                            )
                            val avg = ((finalist.vlessRttMs + rtt2) / 2L).coerceAtLeast(1L)
                            val jitter = abs(finalist.vlessRttMs - rtt2)
                            val avgWs = ((finalist.tcpTlsMs + ws2) / 2L).coerceAtLeast(1L)
                            val biasMs = computeCandidateQualityBiasMs(
                                finalist.providerTag,
                                finalist.port,
                                config.serverPort
                            ) - ipv6PreferenceBonusMs(finalist.host, preferIpv6)
                            val refined = finalist.copy(
                                tcpTlsMs = avgWs,
                                vlessRttMs = avg,
                                jitterMs = jitter,
                                scoreMs = avg + avgWs / 5L + jitter * 2L + biasMs
                            )
                            synchronized(updatedMap) {
                                updatedMap[finalist.endpoint] = refined
                            }
                        } catch (err: Exception) {
                            if (err is InterruptedException) Thread.currentThread().interrupt()
                            synchronized(updatedMap) {
                                failures.computeIfAbsent(probeFailureCategory(err)) { AtomicInteger(0) }.incrementAndGet()
                                updatedMap[finalist.endpoint] = null
                            }
                        } finally {
                            confirmLatch.countDown()
                        }
                    }
                }
                var confirmWaited = 0L
                while (confirmLatch.count > 0 && confirmWaited < 2_600L) {
                    if (cancelFlag.get()) {
                        probeEngine.abortOutboundProbes()
                        break
                    }
                    try {
                        if (confirmLatch.await(60L, TimeUnit.MILLISECONDS)) break
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        cancelFlag.set(true)
                        break
                    }
                    confirmWaited += 60L
                }
                if (cancelFlag.get()) {
                    val cancelled = snapshotState(runningNow = false, completedNow = false, errMsg = "cancelled")
                    onProgress?.invoke(cancelled)
                    return cancelled
                }
                val confirmations = synchronized(updatedMap) { updatedMap.toMap() }
                val finalistEndpoints = topFinalists.map { it.endpoint }.toSet()
                synchronized(hits) {
                    // Failed or unfinished confirmation is not a merely slower usable endpoint.
                    hits.removeAll { it.endpoint in finalistEndpoints && confirmations[it.endpoint] == null }
                    for (i in hits.indices) {
                        confirmations[hits[i].endpoint]?.let { hits[i] = it }
                    }
                }
            }
        } finally {
            synchronized(progressLock) { discoveryOpen = false }
            pool.shutdownNow()
            confirmPool.shutdownNow()
            probeEngine.abortOutboundProbes()
        }

        val failureSummary = failures.toSortedMap().entries.joinToString(", ") { "${it.key}=${it.value.get()}" }
        val finalState = if (hits.isEmpty()) {
            snapshotState(
                runningNow = false,
                completedNow = true,
                errMsg = "No destination passed VLESS E2E verification" +
                    if (failureSummary.isEmpty()) "" else " ($failureSummary)"
            )
        } else {
            snapshotState(runningNow = false, completedNow = true)
        }

        LogBuffer.append(
            if (finalState.bestEndpoint.isNotEmpty()) "INFO" else "WARN",
            "[VLESS-CleanScan] Route=$routeLabel • Passed=${finalState.passedCount}/${finalState.totalCount} • Best=${finalState.bestEndpoint.ifEmpty { "none" }} (${finalState.bestRttMs}ms) • Failures=[$failureSummary]"
        )
        onProgress?.invoke(finalState)
        return finalState
    }

    /**
     * Fetches text over HTTPS/HTTP either through an established SOCKS5 tunnel (`upstreamSocksPort > 0`)
     * or directly via Encrypted Clean DoH + `protectSocket` + `ClientHelloSplitSocket` TLS SNI split!
     */
    private fun fetchHttpTextResilient(
        urlString: String,
        upstreamSocksPort: Int,
        upstreamSocksAuth: Socks5Auth?,
        timeoutMs: Int,
        protectSocket: ((Socket) -> Unit)?,
        protectDatagramSocket: ((DatagramSocket) -> Unit)?
    ): String {
        var currentUri = URI(urlString)
        var tlsRequired = currentUri.scheme.equals("https", ignoreCase = true)

        repeat(MAX_FEED_REDIRECTS + 1) { redirectAttempt ->
            val uri = currentUri
            val scheme = uri.scheme?.lowercase() ?: "https"
            require(scheme == "http" || scheme == "https") { "Unsupported feed URL scheme: $scheme" }
            val useTls = scheme == "https"
            require(!tlsRequired || useTls) { "HTTPS feed redirected to insecure HTTP" }
            if (useTls) tlsRequired = true
            val host = uri.host?.trim().orEmpty()
            require(host.isNotEmpty()) { "Invalid feed URL host: $uri" }
            val port = if (uri.port > 0) uri.port else if (useTls) 443 else 80
            val rawPath = buildString {
                append(uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/")
                if (!uri.rawQuery.isNullOrEmpty()) append('?').append(uri.rawQuery)
            }

            val dummyCfg = VlessWsConfig(
                rawUri = "vless://00000000-0000-0000-0000-000000000000@$host:$port?type=ws",
                uuidHex = "00000000000000000000000000000000",
                uuidBytes = ByteArray(16),
                serverAddress = host,
                serverPort = port,
                useTls = useTls,
                allowInsecure = false,
                sni = host,
                wsHost = "",
                wsPath = "/",
                maxEarlyData = 0,
                earlyDataHeaderName = "Sec-WebSocket-Protocol",
                remark = "feed-sync"
            )
            val helperSession = VlessWsEngineSession(
                config = dummyCfg,
                shroudlyFrontPort = upstreamSocksPort,
                protectSocket = protectSocket,
                protectDatagramSocket = protectDatagramSocket,
                probeOnlySession = true
            )

            var raw: Socket? = null
            var ssl: SSLSocket? = null
            try {
                val transport: Socket = if (useTls && upstreamSocksPort <= 0) {
                    val addr = helperSession.resolveDirectSocketAddress(host, port)
                    val pair = VlessWsEngineSession.openAdaptiveDirectTlsSocket(
                        targetAddr = addr,
                        sniHost = host,
                        port = port,
                        timeoutMs = timeoutMs,
                        protectSocket = protectSocket
                    )
                    raw = pair.raw
                    ssl = pair.ssl
                    pair.ssl
                } else {
                    val sock = Socket(Proxy.NO_PROXY)
                    raw = sock
                    sock.tcpNoDelay = true
                    sock.soTimeout = timeoutMs
                    if (upstreamSocksPort > 0) {
                        sock.connect(InetSocketAddress("127.0.0.1", upstreamSocksPort), timeoutMs)
                        Socks5Client.connect(sock, host, port, upstreamSocksAuth)
                    } else {
                        val addr = helperSession.resolveDirectSocketAddress(host, port)
                        protectSocket?.invoke(sock)
                        sock.connect(addr, timeoutMs)
                    }
                    if (useTls) {
                        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        val created = factory.createSocket(sock, host, port, false) as SSLSocket
                        created.soTimeout = timeoutMs
                        VlessTlsSupport.prepareSocket(created, host, host, verifyPeer = true)
                        created.startHandshake()
                        VlessTlsSupport.verifyPeerOrThrow(created, host)
                        ssl = created
                        created
                    } else {
                        sock
                    }
                }

                val req = (
                    "GET $rawPath HTTP/1.1\r\n" +
                        "Host: ${dummyCfg.effectiveHostHeader()}\r\n" +
                        "User-Agent: Arena-CleanScanner/2.4\r\n" +
                        "Accept: text/csv, text/plain, */*\r\n" +
                        "Accept-Encoding: identity\r\n" +
                        "Connection: close\r\n\r\n"
                    ).toByteArray(Charsets.US_ASCII)
                val out = transport.getOutputStream()
                out.write(req)
                out.flush()

                val inp = BufferedInputStream(transport.getInputStream(), 16_384)
                val statusLine = readHttpAsciiLine(inp) ?: throw IOException("Empty HTTP response from feed")
                val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull()
                    ?: throw IOException("Malformed HTTP status from feed: $statusLine")
                var contentLen = -1L
                var chunked = false
                var location: String? = null
                var headerCount = 0
                while (true) {
                    val hdr = readHttpAsciiLine(inp)
                        ?: throw IOException("Truncated HTTP headers from feed")
                    if (hdr.isEmpty()) break
                    if (++headerCount > 100) throw IOException("Too many HTTP feed headers")
                    when {
                        hdr.startsWith("Content-Length:", ignoreCase = true) -> {
                            contentLen = hdr.substringAfter(':').trim().toLongOrNull()
                                ?: throw IOException("Invalid feed Content-Length")
                            require(contentLen >= 0L) { "Invalid negative feed Content-Length" }
                        }
                        hdr.startsWith("Transfer-Encoding:", ignoreCase = true) &&
                            hdr.contains("chunked", ignoreCase = true) -> chunked = true
                        hdr.startsWith("Location:", ignoreCase = true) -> {
                            location = hdr.substringAfter(':').trim()
                        }
                    }
                }

                if (statusCode in setOf(301, 302, 303, 307, 308)) {
                    require(redirectAttempt < MAX_FEED_REDIRECTS) { "Too many feed redirects" }
                    val target = location?.takeIf { it.isNotBlank() }
                        ?: throw IOException("Feed redirect is missing Location")
                    currentUri = uri.resolve(URI(target))
                    return@repeat
                }
                if (statusCode != 200) throw IOException("Feed returned $statusLine")
                if (contentLen > MAX_FEED_DOWNLOAD_BYTES) {
                    throw IOException("Feed exceeds $MAX_FEED_DOWNLOAD_BYTES bytes")
                }

                val bodyBytes = when {
                    chunked -> readChunkedBodyBounded(inp, MAX_FEED_DOWNLOAD_BYTES)
                    contentLen >= 0L -> readExactBytes(inp, contentLen.toInt())
                    else -> readBoundedBytes(inp, MAX_FEED_DOWNLOAD_BYTES)
                }
                return String(bodyBytes, Charsets.UTF_8)
            } finally {
                runCatching { raw?.close() }
                runCatching { ssl?.close() }
            }
        }
        throw IOException("Feed redirect limit exhausted")
    }

    private fun readHttpAsciiLine(inp: InputStream): String? {
        val sb = StringBuilder(96)
        while (sb.length < 4096) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                if (sb.endsWith("\r")) sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
        }
        throw IOException("HTTP feed line exceeds 4096 bytes")
    }

    private fun readBoundedBytes(inp: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(minOf(maxBytes + 1, 65_536))
        val buf = ByteArray(8_192)
        var total = 0
        while (total <= maxBytes) {
            val toRead = minOf(buf.size, maxBytes + 1 - total)
            val n = inp.read(buf, 0, toRead)
            if (n < 0) break
            if (n > 0) {
                out.write(buf, 0, n)
                total += n
            }
        }
        if (total > maxBytes) throw IOException("Feed exceeds $maxBytes bytes")
        return out.toByteArray()
    }

    private fun readExactBytes(inp: InputStream, expectedBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(minOf(expectedBytes, 65_536))
        val buf = ByteArray(8_192)
        var remaining = expectedBytes
        while (remaining > 0) {
            val n = inp.read(buf, 0, minOf(buf.size, remaining))
            if (n < 0) throw IOException("Truncated feed body: $remaining bytes missing")
            if (n == 0) continue
            out.write(buf, 0, n)
            remaining -= n
        }
        return out.toByteArray()
    }

    private fun readChunkedBodyBounded(inp: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(65_536)
        var total = 0L
        while (true) {
            val sizeLine = readHttpAsciiLine(inp)
                ?: throw IOException("Truncated chunk size in feed")
            val chunkSize = sizeLine.substringBefore(';').trim().toLongOrNull(16)
                ?: throw IOException("Invalid chunk size in feed: $sizeLine")
            require(chunkSize >= 0L) { "Invalid negative chunk size" }
            if (chunkSize == 0L) {
                var trailerCount = 0
                while (true) {
                    val trailer = readHttpAsciiLine(inp)
                        ?: throw IOException("Truncated feed chunk trailers")
                    if (trailer.isEmpty()) return out.toByteArray()
                    if (++trailerCount > 100) throw IOException("Too many feed chunk trailers")
                }
            }
            if (chunkSize > maxBytes - total) throw IOException("Chunked feed exceeds $maxBytes bytes")
            var remaining = chunkSize
            val buf = ByteArray(8_192)
            while (remaining > 0L) {
                val n = inp.read(buf, 0, minOf(buf.size.toLong(), remaining).toInt())
                if (n < 0) throw IOException("Truncated feed chunk: $remaining bytes missing")
                if (n == 0) continue
                out.write(buf, 0, n)
                remaining -= n
                total += n
            }
            val cr = inp.read()
            val lf = inp.read()
            if (cr != '\r'.code || lf != '\n'.code) {
                throw IOException("Malformed chunk terminator in feed")
            }
        }
    }

    internal fun parseCustomInputSpecs(
        raw: String,
        defaultPort: Int,
        maxGenerated: Int = 24
    ): List<ScanCandidateSpec> {
        if (raw.isBlank()) return emptyList()
        val tokens = raw.split('\n', '\r', ',', ';', ' ')
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        if (tokens.isEmpty()) return emptyList()

        val out = ArrayList<ScanCandidateSpec>()
        val rng = ThreadLocalRandom.current()
        for (tok in tokens) {
            if (out.size >= maxGenerated) break
            if (tok.contains('/') && !VlessWsConfig.isVlessUri(tok)) {
                val slashIdx = tok.indexOf('/')
                val ipPart = tok.substring(0, slashIdx).trim()
                val rest = tok.substring(slashIdx + 1).trim()
                val prefixStr = rest.substringBefore(':')
                val explicitPort = rest.substringAfter(':', "").toIntOrNull() ?: defaultPort
                val prefixLen = prefixStr.toIntOrNull()
                val baseInt = ipv4ToIntOrNull(ipPart)
                if (baseInt != null && prefixLen != null && prefixLen in 16..32) {
                    if (prefixLen == 32) {
                        out += ScanCandidateSpec(ipPart, explicitPort, "Custom")
                    } else {
                        val hostBits = 32 - prefixLen
                        val mask = (-1 shl hostBits)
                        val networkBase = baseInt and mask
                        val totalHosts = (1L shl hostBits)
                        val sampleCount = minOf(6L, (totalHosts - 2L).coerceAtLeast(1L)).toInt()
                        // `return@repeat` only ends one iteration, so the old loop kept spinning
                        // over the remaining samples after the caller's cap was reached: stopping
                        // the loop is what "stop generating" meant.
                        var sample = 0
                        while (sample < sampleCount && out.size < maxGenerated) {
                            val offset = if (totalHosts <= 2L) 0L else rng.nextLong(1L, totalHosts - 1L)
                            val sampledIp = intToIpv4(networkBase or offset.toInt())
                            out += ScanCandidateSpec(sampledIp, explicitPort, "Custom CIDR")
                            sample++
                        }
                    }
                    continue
                }
            }
            VlessWsConfig.parseCleanEndpointOverride(tok, defaultPort)?.let { (h, p) ->
                out += ScanCandidateSpec(h, p, "Custom")
            }
        }
        return out
    }

    /**
     * Throughput-aware quality bias for built-in candidates (user `Custom` / `Origin` / `Saved`
     * targets receive 0 bias):
     * - 3rd-party `ProxyIP *` relays receive `+45ms` so 1st-party 100 Gbps Cloudflare Anycast wins
     *   whenever direct Anycast is reachable at comparable latency.
     * - Non-default alternate ports (`8443`, `2053`, ...) receive `+20ms` so `:443` wins unless
     *   `:443` is blocked or significantly slower.
     */
    internal fun computeCandidateQualityBiasMs(
        providerTag: String,
        port: Int,
        defaultPort: Int
    ): Long {
        if (providerTag == "Custom" ||
            providerTag == "Custom CIDR" ||
            providerTag == "Origin" ||
            providerTag == "WS-Host" ||
            providerTag == "Saved"
        ) {
            return 0L
        }
        var bias = 0L
        if (providerTag.startsWith("ProxyIP")) {
            bias += 45L
        }
        if (port != defaultPort) {
            bias += 20L
        }
        return bias
    }

    /**
     * `BUG-2026-233`: "is this scan candidate an IPv6 edge, and should it be favoured?"
     *
     * Returns the number of milliseconds of latency advantage an IPv6 hit is allowed to *lose* and
     * still be ranked first while the user prefers v6. Deliberately separate from
     * [computeCandidateQualityBiasMs] because it depends on the candidate host, not its tag.
     */
    internal fun ipv6PreferenceBonusMs(host: String, preferIpv6: Boolean): Long {
        if (!preferIpv6) return 0L
        val clean = host.trim().removePrefix("[").removeSuffix("]")
        val isV6 = clean.contains(':') && VlessWire.isIpLiteral(clean)
        return if (isV6) IPV6_PREFERENCE_BONUS_MS else 0L
    }

    private fun buildPortPalette(config: VlessWsConfig, multiPort: Boolean, deepMode: Boolean): List<Int> {
        if (!multiPort) return listOf(config.serverPort)
        val standardPool = if (config.useTls) CF_TLS_PORTS else CF_HTTP_PORTS
        if (!deepMode && config.serverPort !in standardPool) {
            return listOf(config.serverPort)
        }
        val ordered = LinkedHashSet<Int>()
        if (config.useTls && config.serverPort in CF_TLS_PORTS && config.serverPort != 443) {
            ordered.add(443)
        }
        ordered.add(config.serverPort)
        for (p in standardPool) ordered.add(p)
        return if (deepMode) ordered.toList() else ordered.take(4)
    }

    private fun isValidPublicFeedIp(ip: String): Boolean {
        if (!VlessWire.isIpLiteral(ip)) return false
        return runCatching {
            val addr = InetAddress.getByName(ip)
            VlessWsEngineSession.isUsablePublicEndpointIp(addr)
        }.getOrDefault(false)
    }

    private fun ipv4Prefix24OrSelf(ip: String): String {
        val dots = ip.split('.')
        return if (dots.size == 4) "${dots[0]}.${dots[1]}.${dots[2]}" else ip.lowercase()
    }

    private fun classifyProviderTag(host: String): String {
        val lower = host.lowercase()
        return when {
            lower.startsWith("2606:4700:") || lower.startsWith("2a06:98c0:") || lower.startsWith("2803:f800:") -> "Cloudflare IPv6"
            lower.contains(':') -> "IPv6 Direct"
            lower.startsWith("151.101.") || lower.startsWith("199.232.") -> "Fastly"
            lower.startsWith("92.223.") -> "GCore"
            lower.startsWith("13.224.") || lower.startsWith("18.160.") -> "CloudFront"
            lower.startsWith("104.") || lower.startsWith("172.6") ||
                lower.startsWith("162.159.") || lower.startsWith("188.114.") ||
                lower.startsWith("198.41.") || lower.startsWith("141.101.") ||
                lower.startsWith("108.162.") -> "Cloudflare"
            else -> "ProxyIP / Direct"
        }
    }

    private fun ipv4ToIntOrNull(ip: String): Int? {
        val parts = ip.split('.')
        if (parts.size != 4) return null
        var acc = 0
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            acc = (acc shl 8) or v
        }
        return acc
    }

    private fun intToIpv4(v: Int): String =
        "${(v ushr 24) and 0xff}.${(v ushr 16) and 0xff}.${(v ushr 8) and 0xff}.${v and 0xff}"
}
