package com.arena.vpn.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import com.arena.vpn.model.*
import com.arena.vpn.util.LogBuffer
import kotlinx.serialization.encodeToString
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.channels.FileLock
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.MessageDigest

/** Stable, privacy-preserving inputs to the canonical physical-network fingerprint. */
internal data class NetworkFingerprintInput(
    val transport: String,
    val stableNetworkId: String = "",
    val interfaceName: String = "",
    val defaultGateways: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val linkMtu: Int = 0
)

/**
 * P1-03: Privacy-preserving, zero-permission Per-ISP / Per-Network Clean Endpoint Cache.
 *
 * Identifies the underlying physical network (hashed carrier/SIM or Wi-Fi identity plus stable
 * link hints), without requiring ACCESS_FINE_LOCATION. Aether and VLESS share that identity and
 * persist verified endpoints in an atomic multi-process JSON file; stale/failed endpoints expire
 * or are evicted rather than being reused indefinitely.
 */
object NetworkCacheStore {

    private const val CACHE_FILE_NAME = "arena_net_cache_v1.json"
    private const val CACHE_SCHEMA_VERSION = 2
    private const val MAX_NETWORK_SLOTS = 16
    private const val MAX_ENDPOINTS_PER_SLOT = 5
    private const val MAX_VLESS_TARGET_SCOPES_PER_NETWORK = 24
    private const val MAX_VLESS_ENDPOINTS_PER_TARGET = 5
    const val MAX_FAILURES_BEFORE_EVICT = 2
    const val AETHER_ENDPOINT_TTL_MS: Long = 7L * 24L * 60L * 60L * 1_000L
    const val VLESS_ENDPOINT_TTL_MS: Long = 30L * 60L * 1_000L
    const val UNKNOWN_NETWORK_HASH: String = "network-unknown-v2"
    // LN-31.1 per-network engine preset memory (BUG-2026-197): TTL 24h, cap 16, LRU eviction.
    const val ENGINE_PRESET_TTL_MS: Long = 24L * 60L * 60L * 1_000L
    const val MAX_ENGINE_PRESETS_PER_SLOT = 16

    data class PhysicalNetworkIdentity(
        val networkHash: String,
        val displayLabel: String,
        val isCellular: Boolean,
        val isWifi: Boolean = false,
        val isMeteredWifi: Boolean = false,
        val gatewayIpv4: String = "",
        val dnsServers: List<String> = emptyList(),
        val linkMtu: Int = 0,
        val hasIpv6Route: Boolean = false,
        /** Ephemeral Android handle, used only to detect mid-scan handovers; never part of cache identity. */
        val physicalNetworkHandle: Long = 0L
    )

    // Wave 2: .bak parity with ArenaRepository — keeps cache across corrupt mid-write on power loss
    private const val CACHE_BACKUP_NAME = "arena_net_cache_v1.json.bak"
    private fun cacheBackupFile(filesDir: File): File = File(filesDir, CACHE_BACKUP_NAME)

    private fun decodeValidCache(file: File): NetworkCacheDatabase? {
        if (!file.isFile || file.length() <= 2L) return null
        return runCatching {
            val db = ArenaRepository.json.decodeFromString<NetworkCacheDatabase>(file.readText(Charsets.UTF_8))
            if (db.schemaVersion < CACHE_SCHEMA_VERSION) null else db
        }.getOrNull()
    }

    @Synchronized
    fun load(filesDir: File): NetworkCacheDatabase {
        val file = File(filesDir, CACHE_FILE_NAME)
        val backup = cacheBackupFile(filesDir)
        // Primary valid → ensure backup exists
        decodeValidCache(file)?.let { valid ->
            if (!backup.isFile) {
                runCatching { backup.writeText(ArenaRepository.json.encodeToString(valid), Charsets.UTF_8) }
            }
            return valid
        }
        // Primary missing/corrupt → self-heal from .bak
        decodeValidCache(backup)?.let { recovered ->
            runCatching {
                // Restore primary atomically from backup
                val encoded = ArenaRepository.json.encodeToString(recovered)
                FileOutputStream(file).use { out ->
                    out.write(encoded.toByteArray(Charsets.UTF_8))
                    out.flush()
                    runCatching { out.fd.sync() }
                }
            }
            LogBuffer.append("WARN", "[NetworkCache] restored from .bak after primary corrupt/missing")
            return recovered
        }
        // No valid file — preserve corrupt for forensics then start fresh v2
        if (file.isFile && file.length() > 0L) {
            val corruptSnap = File(filesDir, "$CACHE_FILE_NAME.corrupt")
            runCatching { file.copyTo(corruptSnap, overwrite = true) }
        }
        return NetworkCacheDatabase(schemaVersion = CACHE_SCHEMA_VERSION)
    }

    fun load(context: Context): NetworkCacheDatabase = load(context.filesDir)

    private fun cacheLockFile(filesDir: File): File = File(filesDir, "$CACHE_FILE_NAME.lock")

    /**
     * BUG-2026-139: the cache write is now a real transaction, not just a monitor.
     *
     * `@Synchronized` on `load`/`save` only excludes *this process*. The VPN service, the UI
     * process and the widget/tile providers all read and rebuild the same JSON file, so two
     * processes could interleave a read-modify-write and one of them would vanish -- taking, for
     * instance, a trap strike the whole MCI adaptation depends on. `StoreLockPolicy` already
     * existed for exactly this (`BUG-2026-049`) and states the rule: a write never proceeds
     * without the lock. This applies it to the net cache, which had been left on the monitor-only
     * path.
     *
     * The monitor is still taken *around* the file lock so the order is always
     * object-monitor -> file-lock; taking them in the other order from a nested `load` would
     * deadlock.
     */
    private fun <T> withWriteLock(filesDir: File, block: () -> T): T? = synchronized(this) {
        filesDir.mkdirs()
        var attempt = 0
        var held: RandomAccessFile? = null
        var lock: FileLock? = null
        while (lock == null) {
            attempt++
            val opened = runCatching { RandomAccessFile(cacheLockFile(filesDir), "rw") }.getOrNull()
            if (opened != null) {
                // tryLock, never lock(): see ArenaRepository — an indefinite
                // fcntl park here ANR'd the :vpn process (netreg 6130af7).
                val acquired = runCatching { opened.channel.tryLock() }.getOrNull()
                if (acquired != null) {
                    held = opened
                    lock = acquired
                    break
                }
                runCatching { opened.close() }
            }
            if (!StoreLockPolicy.shouldRetry(attempt)) return@synchronized null
            runCatching { Thread.sleep(StoreLockPolicy.RETRY_DELAY_MS) }
        }
        try {
            block()
        } finally {
            runCatching { lock?.release() }
            runCatching { held?.close() }
        }
    }

    private fun warnWriteUnavailable() {
        LogBuffer.append(
            "WARN",
            "[NetworkCache] ${StoreLockPolicy.onUnavailable(StoreLockPolicy.Stage.WRITE).message}"
        )
    }

    private fun warnWriteFailed() {
        LogBuffer.append("WARN", "[NetworkCache] write failed; previous cache kept")
    }

    /**
     * Caller holds both locks.
     *
     * Three separate hazards are handled here and each one was a real way to lose the cache:
     *  - a *unique* temp name, because the old fixed `$CACHE_FILE_NAME.tmp` meant two concurrent
     *    writers truncated each other's temp file and one published a half-written JSON;
     *  - `fsync` before the move, because a rename is atomic with respect to readers but says
     *    nothing about whether the bytes reached the disk before the process died;
     *  - `ATOMIC_MOVE` with `REPLACE_EXISTING`, because the old `renameTo` fallback did a
     *    `copyTo(overwrite = true)` over the live file -- a failed copy truncated the previous
     *    cache instead of preserving it.
     *
     * On any failure the previous file is left exactly as it was and `false` is returned.
     */
    private fun saveUnlocked(filesDir: File, db: NetworkCacheDatabase): Boolean = runCatching {
        filesDir.mkdirs()
        val target = File(filesDir, CACHE_FILE_NAME)
        val tmp = File.createTempFile(".$CACHE_FILE_NAME.", ".tmp", filesDir)
        try {
            FileOutputStream(tmp).use { out ->
                out.write(ArenaRepository.json.encodeToString(db.copy(schemaVersion = CACHE_SCHEMA_VERSION)).toByteArray(Charsets.UTF_8))
                out.flush()
                runCatching { out.fd.sync() }
            }
            // Prefer an atomic move. `ATOMIC_MOVE` is not guaranteed on every filesystem
            // (and throws rather than silently degrading), so fall back to a same-directory
            // rename, which is atomic on POSIX for anything but a cross-device move and cannot
            // truncate the target the way `copyTo(overwrite = true)` could.
            val moved = runCatching {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            }.isSuccess
            if (!moved && !tmp.renameTo(target)) {
                // Last resort: a plain copy, but only onto a temp target so a partial write can
                // never replace a good cache.
                val partial = File.createTempFile(".$CACHE_FILE_NAME.", ".copy", filesDir)
                try {
                    tmp.copyTo(partial, overwrite = true)
                    if (!partial.renameTo(target)) return@runCatching false
                } finally {
                    runCatching { partial.delete() }
                }
            }
            // Wave 2: mirror to .bak so next load can self-heal after power loss mid-write
            runCatching {
                val backup = cacheBackupFile(filesDir)
                val encodedBak = ArenaRepository.json.encodeToString(db.copy(schemaVersion = CACHE_SCHEMA_VERSION))
                FileOutputStream(backup).use { out ->
                    out.write(encodedBak.toByteArray(Charsets.UTF_8))
                    out.flush()
                    runCatching { out.fd.sync() }
                }
            }
            true
        } finally {
            runCatching { tmp.delete() }
        }
    }.getOrDefault(false)

    /** Returns whether the write actually landed. Failure is reported, never silent. */
    fun save(filesDir: File, db: NetworkCacheDatabase): Boolean {
        val written = withWriteLock(filesDir) { saveUnlocked(filesDir, db) }
        if (written == null) {
            warnWriteUnavailable()
            return false
        }
        if (!written) warnWriteFailed()
        return written
    }

    /**
     * The whole read -> modify -> write as one transaction.
     *
     * Every persisted mutator used to do `val current = load(); ...; save(updated)` and rely on
     * `@Synchronized` for mutual exclusion. That is a read-modify-write across two separately
     * synchronised calls, which is precisely the shape `BUG-2026-133` was about -- and the fix
     * there only widened the monitor, it did not make the pair atomic across processes. Routing
     * every mutator through this closes it properly.
     */
    private fun mutate(filesDir: File, transform: (NetworkCacheDatabase) -> NetworkCacheDatabase): NetworkCacheDatabase {
        val outcome = withWriteLock(filesDir) {
            val current = load(filesDir)
            val updated = transform(current)
            updated to (updated == current || saveUnlocked(filesDir, updated))
        }
        if (outcome == null) {
            warnWriteUnavailable()
            return load(filesDir)
        }
        if (!outcome.second) {
            warnWriteFailed()
            return load(filesDir)
        }
        return outcome.first
    }

    fun clearAll(context: Context) {
        val cleared = withWriteLock(context.filesDir) {
            runCatching {
                val target = File(context.filesDir, CACHE_FILE_NAME)
                val legacyTmp = File(context.filesDir, "$CACHE_FILE_NAME.tmp")
                (!target.exists() || target.delete()) && (!legacyTmp.exists() || legacyTmp.delete())
            }.getOrDefault(false)
        }
        if (cleared == null) warnWriteUnavailable()
        else if (!cleared) warnWriteFailed()
    }

    /** Stable SHA-256 identity shared by Aether, VLESS and Shroudly; no Android Network handle. */
    internal fun fingerprintNetwork(input: NetworkFingerprintInput): String {
        val transport = when (input.transport.trim().lowercase()) {
            "wi-fi", "wifi" -> "wifi"
            else -> input.transport.trim().lowercase()
        }
        fun canonicalAddressList(values: List<String>): String = values
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
            // Nested length prefixes make list boundaries unambiguous even if an input contains
            // punctuation that would otherwise be used as a join delimiter.
            .joinToString(separator = "") { "${it.length}:$it" }
        val fields = listOf(
            "arena-network-scope-v2",
            transport,
            input.stableNetworkId.trim(),
            input.interfaceName.trim().lowercase(),
            canonicalAddressList(input.defaultGateways),
            canonicalAddressList(input.dnsServers),
            input.linkMtu.coerceAtLeast(0).toString()
        )
        // Length-prefix each field instead of joining with a magic delimiter: SSIDs are user data
        // and may themselves contain that delimiter, so an unescaped join can alias two links.
        val signature = fields.joinToString(separator = "") { "${it.length}:$it" }
        return sha256Short(signature)
    }

    fun isKnownNetworkHash(networkHash: String): Boolean =
        networkHash.isNotBlank() && !networkHash.trim().equals(UNKNOWN_NETWORK_HASH, ignoreCase = true)

    internal fun unknownNetworkIdentity(
        networkHandle: Long = 0L,
        hasIpv6Route: Boolean = false
    ) = PhysicalNetworkIdentity(
        networkHash = UNKNOWN_NETWORK_HASH,
        displayLabel = "Unknown Link",
        isCellular = false,
        hasIpv6Route = hasIpv6Route,
        physicalNetworkHandle = networkHandle
    )

    /**
     * During validation/handover, an unvalidated active network must not short-circuit selection
     * and hide a different validated physical route. It remains a candidate if nothing better exists.
     */
    internal fun canUseActivePhysicalNetworkImmediately(
        isVpn: Boolean,
        hasInternet: Boolean,
        isValidated: Boolean
    ): Boolean = !isVpn && hasInternet && isValidated

    /** LinkProperties route evidence is independent of a transient NetworkCapabilities snapshot. */
    internal fun ipv6RoutePresent(
        linkAddresses: Iterable<InetAddress>,
        hasDefaultV6Gateway: Boolean
    ): Boolean = hasDefaultV6Gateway || linkAddresses.any { address ->
        address is Inet6Address &&
            !address.isLinkLocalAddress && !address.isLoopbackAddress && !address.isMulticastAddress
    }

    private fun hasIpv6RouteHint(link: LinkProperties?): Boolean = runCatching {
        ipv6RoutePresent(
            linkAddresses = link?.linkAddresses.orEmpty().map { it.address },
            hasDefaultV6Gateway = link?.routes.orEmpty().any { route ->
                route.isDefaultRoute && route.gateway is Inet6Address
            }
        )
    }.getOrDefault(false)

    /**
     * Resolve the actual default physical link when there is no VPN. When a VPN owns Android's
     * default network, prefer a validated non-VPN link deterministically rather than allowing
     * `allNetworks` iteration order to decide which ISP's cache is consulted.
     */
    @Suppress("DEPRECATION")
    fun findPrimaryPhysicalNetwork(context: Context): Network? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val active = runCatching { cm.activeNetwork }.getOrNull()
        val activeCaps = active?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        if (active != null && activeCaps != null && canUseActivePhysicalNetworkImmediately(
                isVpn = activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                hasInternet = activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                isValidated = activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            )
        ) {
            return active
        }

        val candidates = buildList {
            active?.let(::add)
            addAll(runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList()))
        }.distinct().mapNotNull { network ->
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) return@mapNotNull null
            val transportPriority = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 40
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 30
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
                else -> 5
            }
            val score = (if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 1_000 else 0) +
                transportPriority + if (network == active) 20 else 0
            network to score
        }
        return candidates.maxByOrNull { it.second }?.first
    }

    /**
     * Returns true strictly when the selected underlying physical link is Wi-Fi, even while
     * Android's `tun0` VPN interface is active.
     */
    fun isPhysicalWifiActive(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val physicalNet = findPrimaryPhysicalNetwork(context) ?: return false
        val caps = runCatching { cm.getNetworkCapabilities(physicalNet) }.getOrNull() ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }

    /**
     * Returns one canonical, hashed identity for the selected physical route. Wi-Fi SSID/BSSID
     * are inputs to the digest but never enter the stored label; a carrier name/code may appear
     * in the human-readable local label. `physicalNetworkHandle` is deliberately separate and
     * ephemeral so it can detect a handover without changing the persistent key on reconnection.
     */
    @Suppress("DEPRECATION")
    fun identifyPhysicalNetwork(context: Context): PhysicalNetworkIdentity {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return unknownNetworkIdentity()
        val physicalNet = findPrimaryPhysicalNetwork(context)
        if (physicalNet == null) {
            // If the active link is explicitly non-VPN but is not currently advertising Internet,
            // preserve its route hint while keeping the identity non-cacheable. If capabilities
            // are unavailable (or identify a VPN), do not attribute that link's routes to a
            // physical network; Smart Sense still probes the wire independently of this hint.
            val active = runCatching { cm.activeNetwork }.getOrNull() ?: return unknownNetworkIdentity()
            val activeCaps = runCatching { cm.getNetworkCapabilities(active) }.getOrNull()
            if (activeCaps == null || activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return unknownNetworkIdentity()
            }
            val activeHandle = runCatching { active.networkHandle }.getOrDefault(0L)
            val activeLink = runCatching { cm.getLinkProperties(active) }.getOrNull()
            return unknownNetworkIdentity(activeHandle, hasIpv6RouteHint(activeLink))
        }
        val physicalHandle = runCatching { physicalNet.networkHandle }.getOrDefault(0L)
        val caps = runCatching { cm.getNetworkCapabilities(physicalNet) }.getOrNull()
        val link = runCatching { cm.getLinkProperties(physicalNet) }.getOrNull()
        // Capabilities and LinkProperties can be observed between separate callbacks during a
        // handover. Keep route evidence even when the capability snapshot is temporarily absent;
        // callers may run an uncached live probe, but must not treat this as a cache identity.
        val hasIpv6Route = hasIpv6RouteHint(link)
        if (caps == null) return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return unknownNetworkIdentity(physicalHandle)
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
        }

        val isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        val linkMtu = runCatching { link?.mtu ?: 0 }.getOrDefault(0).coerceAtLeast(0)
        val defaultGateways = link?.routes.orEmpty()
            .filter { it.isDefaultRoute }
            .mapNotNull { it.gateway?.hostAddress?.trim()?.takeIf { address -> address.isNotEmpty() && address != "0.0.0.0" && address != "::" } }
            .distinct().sorted()
        val dnsList = link?.dnsServers.orEmpty()
            .mapNotNull { it.hostAddress?.trim()?.takeIf { address -> address.isNotEmpty() } }
            .distinct().sorted()
        val interfaceName = link?.interfaceName.orEmpty()
        val defaultV4Gw = link?.routes.orEmpty()
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress?.takeIf { it.isNotEmpty() && it != "0.0.0.0" }.orEmpty()
        if (isCellular) {
            val telephony = context.getSystemService(TelephonyManager::class.java)
            val operator = runCatching { telephony?.networkOperator.orEmpty().trim() }.getOrDefault("")
            val operatorName = runCatching { telephony?.networkOperatorName.orEmpty().trim() }.getOrDefault("")
            val dataSubId = runCatching { SubscriptionManager.getDefaultDataSubscriptionId() }
                .getOrDefault(SubscriptionManager.INVALID_SUBSCRIPTION_ID)
            val stableCarrier = buildList {
                operator.takeIf { it.isNotBlank() }?.let { add("mccmnc=$it") }
                if (dataSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) add("sub=$dataSubId")
                if (isEmpty()) operatorName.takeIf { it.isNotBlank() }?.let { add("carrier=$it") }
            }.joinToString("|")
            val fallback = stableCarrier.isBlank()
            if (fallback && interfaceName.isBlank() && defaultGateways.isEmpty() && dnsList.isEmpty()) {
                return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
            }
            val hash = fingerprintNetwork(
                NetworkFingerprintInput(
                    transport = "cellular",
                    stableNetworkId = stableCarrier,
                    interfaceName = interfaceName.takeIf { fallback }.orEmpty(),
                    defaultGateways = defaultGateways.takeIf { fallback }.orEmpty(),
                    dnsServers = dnsList.takeIf { fallback }.orEmpty(),
                    linkMtu = linkMtu.takeIf { fallback } ?: 0
                )
            )
            val displayCarrier = when {
                operatorName.isNotBlank() -> operatorName.take(18)
                operator.isNotBlank() -> operator
                else -> "#${hash.take(4)}"
            }
            return PhysicalNetworkIdentity(
                networkHash = hash,
                displayLabel = "Mobile • $displayCarrier",
                isCellular = true,
                isWifi = false,
                isMeteredWifi = false,
                gatewayIpv4 = defaultV4Gw,
                linkMtu = linkMtu,
                hasIpv6Route = hasIpv6Route,
                physicalNetworkHandle = physicalHandle
            )
        }

        val wifiInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { caps.transportInfo as? WifiInfo }.getOrNull()
        } else null
        val ssid = wifiInfo?.ssid.orEmpty().trim().trim('"')
            .takeUnless { it.isBlank() || it.equals("<unknown ssid>", ignoreCase = true) }
        val wifiNetworkId = wifiInfo?.networkId?.takeIf { it >= 0 }
        val bssid = wifiInfo?.bssid.orEmpty().trim()
            .takeUnless { it.isBlank() || it.equals("02:00:00:00:00:00", ignoreCase = true) }
        val stableNetworkId = when {
            ssid != null && wifiNetworkId != null -> "ssid=$ssid|config=$wifiNetworkId"
            ssid != null -> "ssid=$ssid"
            wifiNetworkId != null -> "config=$wifiNetworkId"
            bssid != null -> "bssid=$bssid"
            else -> ""
        }

        val kind = when {
            isWifi -> "wifi"
            isEthernet -> "ethernet"
            else -> "other"
        }
        if (stableNetworkId.isBlank() && interfaceName.isBlank() &&
            defaultGateways.isEmpty() && dnsList.isEmpty()
        ) return unknownNetworkIdentity(physicalHandle, hasIpv6Route)
        val hash = fingerprintNetwork(
            NetworkFingerprintInput(
                transport = kind,
                stableNetworkId = stableNetworkId,
                interfaceName = interfaceName,
                defaultGateways = defaultGateways,
                dnsServers = dnsList,
                linkMtu = linkMtu
            )
        )
        val labelPrefix = when {
            isWifi -> "Wi-Fi"
            isEthernet -> "Ethernet"
            else -> "Network"
        }
        return PhysicalNetworkIdentity(
            networkHash = hash,
            displayLabel = "$labelPrefix • #${hash.take(4)}",
            isCellular = false,
            isWifi = isWifi,
            isMeteredWifi = isWifi && isMetered,
            gatewayIpv4 = defaultV4Gw.ifEmpty { defaultGateways.firstOrNull { '.' in it }.orEmpty() },
            dnsServers = dnsList,
            linkMtu = linkMtu,
            hasIpv6Route = hasIpv6Route,
            physicalNetworkHandle = physicalHandle
        )
    }

    fun slotFor(filesDir: File, identity: PhysicalNetworkIdentity): CachedNetworkSlot? =
        if (isKnownNetworkHash(identity.networkHash)) load(filesDir).slots[identity.networkHash] else null

    @Synchronized
    fun recordDiagnosis(
        filesDir: File,
        identity: PhysicalNetworkIdentity,
        diagnosis: NetworkDiagnosisResult,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(identity.networkHash)) return load(filesDir)
        return mutate(filesDir) { current ->
            upsertDiagnosisPure(current, identity.networkHash, identity.displayLabel, diagnosis, nowMs)
        }
    }

    @Synchronized
    fun recordSuccess(
        filesDir: File,
        identity: PhysicalNetworkIdentity,
        endpoint: String,
        protocol: AetherProtocol,
        rttMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(identity.networkHash)) return load(filesDir)
        return mutate(filesDir) { current ->
            upsertSuccessPure(
                db = current,
                networkHash = identity.networkHash,
                networkLabel = identity.displayLabel,
                endpoint = endpoint,
                protocol = protocol,
                rttMs = rttMs,
                nowMs = nowMs
            )
        }
    }

    @Synchronized
    fun recordFailure(
        filesDir: File,
        networkHash: String,
        endpoint: String,
        nowMs: Long = System.currentTimeMillis(),
        protocol: AetherProtocol? = null
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || endpoint.isBlank()) return load(filesDir)
        return mutate(filesDir) { current -> markFailurePure(current, networkHash, endpoint, nowMs, protocol) }
    }

    /** Read only fresh, target- and route-scoped VLESS hits for one known physical network. */
    fun cachedVlessEndpoints(
        filesDir: File,
        networkHash: String,
        targetScopeKey: String,
        nowMs: Long = System.currentTimeMillis()
    ): List<CachedVlessEndpointEntry> {
        if (!isKnownNetworkHash(networkHash) || targetScopeKey.isBlank() || nowMs <= 0L) return emptyList()
        val slot = load(filesDir).slots[networkHash] ?: return emptyList()
        return freshVlessEndpoints(slot.vlessEndpointSets[targetScopeKey].orEmpty(), nowMs)
    }

    /**
     * Persist a batch of just-verified VLESS IP:port hits in one atomic transaction. The key is
     * already a digest of the logical VLESS target plus direct/tunneled route; no UUID, hostname,
     * SNI, SSID or operator text is written to this cache.
     */
    @Synchronized
    fun recordVlessSuccesses(
        filesDir: File,
        networkHash: String,
        targetScopeKey: String,
        endpoints: List<Pair<String, Long>>,
        nowMs: Long = System.currentTimeMillis(),
        networkLabel: String = ""
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || targetScopeKey.isBlank() || endpoints.isEmpty()) return load(filesDir)
        return mutate(filesDir) { current ->
            upsertVlessSuccessesPure(
                db = current,
                networkHash = networkHash,
                networkLabel = networkLabel,
                targetScopeKey = targetScopeKey,
                endpoints = endpoints,
                nowMs = nowMs
            )
        }
    }

    /** A failed end-to-end recheck removes only this target/route's cached VLESS hit. */
    @Synchronized
    fun forgetVlessEndpoint(
        filesDir: File,
        networkHash: String,
        targetScopeKey: String,
        endpoint: String,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || targetScopeKey.isBlank() || endpoint.isBlank()) return load(filesDir)
        return mutate(filesDir) { current ->
            forgetVlessEndpointPure(current, networkHash, targetScopeKey, endpoint, nowMs)
        }
    }

    @Synchronized
    fun recordUdpDegradation(
        filesDir: File,
        identity: PhysicalNetworkIdentity,
        burstLossPercent: Int,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(identity.networkHash)) return load(filesDir)
        return mutate(filesDir) { current ->
            recordUdpDegradationPure(
                db = current,
                networkHash = identity.networkHash,
                networkLabel = identity.displayLabel,
                burstLossPercent = burstLossPercent,
                nowMs = nowMs
            )
        }
    }

    @Synchronized
    fun recordSense(
        filesDir: File,
        identity: PhysicalNetworkIdentity,
        sense: NetworkSenseSnapshot,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(identity.networkHash)) return load(filesDir)
        return mutate(filesDir) { current ->
            upsertSensePure(
                db = current,
                networkHash = identity.networkHash,
                networkLabel = identity.displayLabel,
                sense = sense,
                nowMs = nowMs
            )
        }
    }

    @Synchronized
    fun downgradeSenseIpv6(
        filesDir: File,
        networkHash: String,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkSenseSnapshot? {
        if (!isKnownNetworkHash(networkHash)) return null
        return mutate(filesDir) { current -> downgradeSenseIpv6Pure(current, networkHash, nowMs) }
            .slots[networkHash]?.lastSense
    }

    // ========================================================================
    // Pure, deterministic state transitions (directly covered by JUnit tests)
    // ========================================================================

    fun upsertSensePure(
        db: NetworkCacheDatabase,
        networkHash: String,
        networkLabel: String,
        sense: NetworkSenseSnapshot,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || nowMs <= 0L) return db
        val existing = db.slots[networkHash] ?: CachedNetworkSlot(
            networkHash = networkHash,
            networkLabel = networkLabel
        )
        val updatedSlot = existing.copy(
            networkLabel = networkLabel.ifBlank { existing.networkLabel },
            lastSense = sense,
            updatedAtEpochMs = nowMs
        )
        return trimSlots(db.copy(slots = db.slots + (networkHash to updatedSlot)))
    }

    fun downgradeSenseIpv6Pure(
        db: NetworkCacheDatabase,
        networkHash: String,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || nowMs <= 0L) return db
        val existing = db.slots[networkHash] ?: return db
        val prevSense = existing.lastSense ?: return db
        val downgraded = prevSense.copy(
            ipv6WireReachable = false,
            runtimeDowngradedIpv6 = true,
            ipVerdict = if (prevSense.ipv4Reachable) SenseIpVerdict.IPV4_ONLY else SenseIpVerdict.OFFLINE,
            sensedAtEpochMs = nowMs
        )
        val updatedSlot = existing.copy(
            lastSense = downgraded,
            updatedAtEpochMs = nowMs
        )
        return db.copy(slots = db.slots + (networkHash to updatedSlot))
    }

    fun upsertDiagnosisPure(
        db: NetworkCacheDatabase,
        networkHash: String,
        networkLabel: String,
        diagnosis: NetworkDiagnosisResult,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || nowMs <= 0L) return db
        val existing = db.slots[networkHash] ?: CachedNetworkSlot(
            networkHash = networkHash,
            networkLabel = networkLabel
        )
        val updatedSlot = existing.copy(
            networkLabel = networkLabel.ifBlank { existing.networkLabel },
            lastDiagnosis = diagnosis,
            updatedAtEpochMs = nowMs
        )
        return trimSlots(db.copy(slots = db.slots + (networkHash to updatedSlot)))
    }

    fun upsertSuccessPure(
        db: NetworkCacheDatabase,
        networkHash: String,
        networkLabel: String,
        endpoint: String,
        protocol: AetherProtocol,
        rttMs: Long,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || nowMs <= 0L) return db
        val existing = db.slots[networkHash] ?: CachedNetworkSlot(
            networkHash = networkHash,
            networkLabel = networkLabel
        )
        val cleanEp = endpoint.trim()
        val freshExisting = existing.bestEndpoints.filter { isAetherEndpointFresh(it, nowMs) }
        val accepted = nowMs > 0L && cleanEp.isNotBlank() && isDirectIpPortEndpoint(cleanEp)
        val nextEndpoints = if (accepted) {
            val prev = freshExisting.find {
                it.endpoint.equals(cleanEp, ignoreCase = true) && it.protocol == protocol
            }
            val blendedRtt = when {
                rttMs <= 0L -> prev?.rttMs ?: 120L
                prev != null && prev.rttMs > 0L -> ((prev.rttMs * 2L + rttMs) / 3L)
                else -> rttMs
            }
            val entry = CachedEndpointEntry(
                endpoint = cleanEp,
                protocol = protocol,
                rttMs = blendedRtt,
                lastSuccessEpochMs = nowMs,
                failCount = 0
            )
            (listOf(entry) + freshExisting.filterNot {
                it.endpoint.equals(cleanEp, ignoreCase = true) && it.protocol == protocol
            })
                .sortedWith(
                    compareBy<CachedEndpointEntry> { it.failCount }
                        .thenBy { it.rttMs.coerceAtLeast(1L) }
                        .thenByDescending { it.lastSuccessEpochMs }
                )
                .take(MAX_ENDPOINTS_PER_SLOT)
        } else {
            freshExisting
        }

        val updatedSlot = existing.copy(
            networkLabel = networkLabel.ifBlank { existing.networkLabel },
            bestEndpoints = nextEndpoints,
            lastWorkingProtocol = if (accepted) protocol else existing.lastWorkingProtocol,
            updatedAtEpochMs = nowMs
        )
        return trimSlots(db.copy(slots = db.slots + (networkHash to updatedSlot)))
    }

    fun markFailurePure(
        db: NetworkCacheDatabase,
        networkHash: String,
        endpoint: String,
        nowMs: Long,
        protocol: AetherProtocol? = null
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || endpoint.isBlank() || nowMs <= 0L) return db
        val slot = db.slots[networkHash] ?: return db
        val cleanEp = endpoint.trim()
        val updatedList = slot.bestEndpoints.mapNotNull { entry ->
            if (!isAetherEndpointFresh(entry, nowMs)) {
                null
            } else if (entry.endpoint.equals(cleanEp, ignoreCase = true) &&
                (protocol == null || entry.protocol == protocol)
            ) {
                val nextFails = entry.failCount + 1
                if (nextFails >= MAX_FAILURES_BEFORE_EVICT) null else entry.copy(failCount = nextFails)
            } else {
                entry
            }
        }
        val updatedSlot = slot.copy(
            bestEndpoints = updatedList,
            updatedAtEpochMs = nowMs
        )
        return db.copy(slots = db.slots + (networkHash to updatedSlot))
    }

    fun upsertVlessSuccessesPure(
        db: NetworkCacheDatabase,
        networkHash: String,
        networkLabel: String,
        targetScopeKey: String,
        endpoints: List<Pair<String, Long>>,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || targetScopeKey.isBlank() || nowMs <= 0L) return db
        val existing = db.slots[networkHash] ?: CachedNetworkSlot(
            networkHash = networkHash,
            networkLabel = networkLabel.ifBlank { "Network • #${networkHash.take(4)}" }
        )
        val currentSets = existing.vlessEndpointSets.mapNotNull { (key, values) ->
            val fresh = freshVlessEndpoints(values, nowMs)
            if (fresh.isEmpty()) null else key to fresh
        }.toMap()
        val prior = currentSets[targetScopeKey].orEmpty()
        val incoming = LinkedHashMap<String, CachedVlessEndpointEntry>()
        endpoints.forEach { (raw, rtt) ->
            val clean = raw.trim()
            if (clean.isBlank() || !isDirectIpPortEndpoint(clean)) return@forEach
            val old = prior.firstOrNull { it.endpoint.equals(clean, ignoreCase = true) }
            val nextRtt = when {
                rtt <= 0L -> old?.rttMs ?: 0L
                old != null && old.rttMs > 0L -> (old.rttMs * 2L + rtt) / 3L
                else -> rtt
            }
            incoming[clean.lowercase()] = CachedVlessEndpointEntry(
                endpoint = clean,
                rttMs = nextRtt,
                lastSuccessEpochMs = nowMs,
                failCount = 0
            )
        }
        if (incoming.isEmpty()) return db
        val merged = (incoming.values + prior.filterNot { it.endpoint.lowercase() in incoming.keys })
            .distinctBy { it.endpoint.lowercase() }
            .sortedWith(
                compareBy<CachedVlessEndpointEntry> { it.failCount }
                    .thenBy { it.rttMs.takeIf { rtt -> rtt > 0L } ?: Long.MAX_VALUE }
                    .thenByDescending { it.lastSuccessEpochMs }
            )
            .take(MAX_VLESS_ENDPOINTS_PER_TARGET)
        val updatedSets = (currentSets + (targetScopeKey to merged))
            .entries
            .sortedByDescending { (_, values) -> values.maxOfOrNull { it.lastSuccessEpochMs } ?: 0L }
            .take(MAX_VLESS_TARGET_SCOPES_PER_NETWORK)
            .associate { it.key to it.value }
        val updatedSlot = existing.copy(
            networkLabel = networkLabel.ifBlank { existing.networkLabel },
            vlessEndpointSets = updatedSets,
            updatedAtEpochMs = nowMs
        )
        return trimSlots(db.copy(slots = db.slots + (networkHash to updatedSlot)))
    }

    fun forgetVlessEndpointPure(
        db: NetworkCacheDatabase,
        networkHash: String,
        targetScopeKey: String,
        endpoint: String,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || targetScopeKey.isBlank() || endpoint.isBlank() || nowMs <= 0L) return db
        val slot = db.slots[networkHash] ?: return db
        val clean = endpoint.trim()
        val nextEndpoints = freshVlessEndpoints(slot.vlessEndpointSets[targetScopeKey].orEmpty(), nowMs)
            .filterNot { it.endpoint.equals(clean, ignoreCase = true) }
        val nextSets = if (nextEndpoints.isEmpty()) {
            slot.vlessEndpointSets - targetScopeKey
        } else {
            slot.vlessEndpointSets + (targetScopeKey to nextEndpoints)
        }
        if (nextSets == slot.vlessEndpointSets) return db
        val updated = slot.copy(vlessEndpointSets = nextSets, updatedAtEpochMs = nowMs)
        return db.copy(slots = db.slots + (networkHash to updated))
    }

    fun freshVlessEndpoints(
        endpoints: List<CachedVlessEndpointEntry>,
        nowMs: Long
    ): List<CachedVlessEndpointEntry> = endpoints.asSequence()
        .filter { isVlessEndpointFresh(it, nowMs) && it.failCount < MAX_FAILURES_BEFORE_EVICT }
        .sortedWith(
            compareBy<CachedVlessEndpointEntry> { it.failCount }
                .thenBy { it.rttMs.takeIf { rtt -> rtt > 0L } ?: Long.MAX_VALUE }
                .thenByDescending { it.lastSuccessEpochMs }
        )
        .toList()

    private fun isAetherEndpointFresh(entry: CachedEndpointEntry, nowMs: Long): Boolean {
        // A legacy/malformed entry with no timestamp cannot be given an unlimited lease. Schema
        // migration drops pre-v2 winners, and new successes always carry a positive epoch time.
        if (nowMs <= 0L || entry.lastSuccessEpochMs <= 0L) return false
        val age = nowMs - entry.lastSuccessEpochMs
        return age in 0L..AETHER_ENDPOINT_TTL_MS
    }

    private fun isVlessEndpointFresh(entry: CachedVlessEndpointEntry, nowMs: Long): Boolean {
        if (nowMs <= 0L || entry.lastSuccessEpochMs <= 0L) return false
        val age = nowMs - entry.lastSuccessEpochMs
        return age in 0L..VLESS_ENDPOINT_TTL_MS
    }

    const val HYSTERESIS_MIN_RTT_GAIN_MS: Long = 100L
    const val HYSTERESIS_MIN_RATIO_GAIN_PERCENT: Int = 30
    const val HEAVY_UDP_LOSS_THRESHOLD_PERCENT: Int = 35
    const val TCP_PREFERENCE_WINDOW_MS: Long = 3L * 60L * 60L * 1_000L
    /**
     * Fix-13: how many consecutive header-but-no-body streams on IPv4 make it a "trap".
     * Three, because a single empty body is normal (204s, HEAD, a rate-limited edge once) while
     * three in a row on the same network is a pattern, not an accident.
     */
    const val V4_TRAP_STRIKE_THRESHOLD: Int = 3
    /**
     * Fix-13: how long the preference lives once armed. Same 3 h as the UDP learner: long enough
     * to cover a session, short enough that a fixed network recovers without user action.
     */
    const val V4_TRAP_WINDOW_MS: Long = 3L * 60L * 60L * 1_000L

    fun isTcpPreferredForSlot(slot: CachedNetworkSlot?, nowMs: Long): Boolean {
        return slot != null && nowMs > 0L && slot.preferTcpUntilEpochMs > nowMs
    }

    /**
     * LN-01 / SOPEN-01 Endpoint Switch Hysteresis:
     * Prevents unnecessary endpoint churn unless a candidate is healthy (`failCount == 0`) AND
     * beats the currently active working endpoint by BOTH `>= 30%` AND `>= 100ms` RTT.
     */
    fun shouldSwitchActiveEndpoint(
        currentEndpoint: String,
        currentRttMs: Long,
        candidate: CachedEndpointEntry
    ): Boolean {
        if (candidate.failCount > 0) return false
        val curClean = currentEndpoint.trim()
        if (curClean.isEmpty()) return true
        if (candidate.endpoint.equals(curClean, ignoreCase = true)) return false
        if (currentRttMs <= 0L || candidate.rttMs <= 0L) return false
        val gainMs = currentRttMs - candidate.rttMs
        if (gainMs < HYSTERESIS_MIN_RTT_GAIN_MS) return false
        return (gainMs * 100L) >= (currentRttMs * HYSTERESIS_MIN_RATIO_GAIN_PERCENT)
    }

    fun recordUdpDegradationPure(
        db: NetworkCacheDatabase,
        networkHash: String,
        networkLabel: String,
        burstLossPercent: Int,
        nowMs: Long
    ): NetworkCacheDatabase {
        if (!isKnownNetworkHash(networkHash) || nowMs <= 0L) return db
        val clampedLoss = burstLossPercent.coerceIn(0, 100)
        val existing = db.slots[networkHash] ?: CachedNetworkSlot(
            networkHash = networkHash,
            networkLabel = networkLabel
        )
        val nextPreferTcpUntil = when {
            clampedLoss >= HEAVY_UDP_LOSS_THRESHOLD_PERCENT ->
                maxOf(existing.preferTcpUntilEpochMs, nowMs + TCP_PREFERENCE_WINDOW_MS)
            clampedLoss <= 10 -> 0L
            else -> existing.preferTcpUntilEpochMs
        }
        val updatedSlot = existing.copy(
            networkLabel = networkLabel.ifBlank { existing.networkLabel },
            preferTcpUntilEpochMs = nextPreferTcpUntil,
            lastBurstLossPercent = clampedLoss,
            updatedAtEpochMs = nowMs
        )
        return trimSlots(db.copy(slots = db.slots + (networkHash to updatedSlot)))
    }

    /**
     * Fix-13 (Log-13): learning the IPv4 "trap" from real traffic.
     *
     * Why this is not another probe: the existing wire probe asks whether IPv4 can complete a
     * TLS handshake to `1.1.1.1`, and on MCI it can (faster than IPv6, so the sense layer picks
     * `DUAL_PREFER_V4`). The failure the user actually feels is different — the carrier's path to
     * the CDN edge completes the handshake (HTTP 101, even the VLESS response header) and then
     * carries no body at all. No probe aimed at a third-party anycast address can see that, so
     * the only honest signal is the stream itself: header seen, zero payload bytes, repeatedly.
     *
     * Semantics mirror [recordUdpDegradationPure] deliberately — same "learn from the failure,
     * expire on its own, never sticky forever" shape:
     *   - [strike] with [sawHeader] and no payload on IPv4  -> one strike; at the threshold, arm
     *     the window;
     *   - [payloadArrived] (any family)                     -> a working transfer clears the strikes;
     *     a v6 transfer also ends the window early, because the trap is demonstrably avoidable;
     *   - [strike] on IPv6 with no payload                  -> not the v4 trap; ignored here so a
     *     genuinely broken edge does not get blamed on IPv4.
     *
     * Pure: no I/O, no clock of its own, one slot in and one slot out. That keeps it testable
     * off-device, exactly like the UDP path it is modelled on.
     */
    fun recordV4TrapPure(
        db: NetworkCacheDatabase,
        networkHash: String,
        networkLabel: String,
        strike: Boolean = false,
        sawHeader: Boolean = false,
        payloadArrived: Boolean = false,
        family: Boolean? = false,   // true = IPv6, false = IPv4, null = hidden by a SOCKS front
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        // BUG-2026-140: an unknown family is not evidence. Returning early matters more than it
        // looks: `false` is the *suspicious* value here, so a stream whose family could not be
        // measured must not be written down as IPv4 -- that would manufacture exactly the
        // strikes the learner is looking for, out of a SOCKS front's silence.
        if (!isKnownNetworkHash(networkHash) || family == null || nowMs <= 0L) return db
        val existing = db.slots[networkHash] ?: CachedNetworkSlot(
            networkHash = networkHash,
            networkLabel = networkLabel
        )
        var strikes = existing.v4TrapStrikes
        var until = existing.v4TrapUntilEpochMs
        // A window that has already lapsed is not a state, it is history.
        if (until in 1L until nowMs) until = 0L

        when {
            payloadArrived -> {
                strikes = 0
                if (family == true) {
                    // Real bytes over IPv6 while the window is armed: the trap is avoidable and the
                    // alternative is working, so keep preferring it.
                    if (until > nowMs) until = maxOf(until, nowMs + V4_TRAP_WINDOW_MS)
                } else {
                    // BUG-2026-136: a *working IPv4 transfer* is proof the trap is over.
                    //
                    // Before this, only an IPv6 payload could touch an armed window, and even
                    // then only to extend it. Nothing in the learner could ever end the window
                    // early -- so once armed, the app dialled IPv6 for the full three hours even
                    // after IPv4 had started carrying traffic again. On MCI that is the "it fixed
                    // itself by hand last time and now it will not" complaint: the user switches
                    // to IPv4, it works, switches back, and the app still refuses IPv4 because
                    // the window is one-way.
                    //
                    // A payload arriving over IPv4 is stronger evidence than the three headerless
                    // streams that armed it: it is the positive observation the strikes were only
                    // ever inferring the absence of.
                    until = 0L
                }
            }
            strike && family == false -> {
                if (sawHeader) {
                    strikes += 1
                    if (strikes >= V4_TRAP_STRIKE_THRESHOLD) {
                        until = maxOf(until, nowMs + V4_TRAP_WINDOW_MS)
                        strikes = 0
                    }
                } else {
                    // "Consecutive" has to mean consecutive. The window arms on three
                    // header-but-no-body streams in a row; an ordinary refused dial in the
                    // middle of that run used to leave the count standing, so three failures
                    // spread over an hour armed the same window as three back to back. The
                    // threshold only means something if the pattern is unbroken.
                    strikes = 0
                }
            }
            // A refused/silent IPv4 dial is ordinary reachability, which the wire probe already
            // measures better than we can here. Only the "header but no body" shape is the trap.
        }

        val updatedSlot = existing.copy(
            networkLabel = networkLabel.ifBlank { existing.networkLabel },
            v4TrapStrikes = strikes,
            v4TrapUntilEpochMs = until,
            updatedAtEpochMs = if (strikes != existing.v4TrapStrikes || until != existing.v4TrapUntilEpochMs) {
                nowMs
            } else {
                existing.updatedAtEpochMs
            }
        )
        return trimSlots(db.copy(slots = db.slots + (networkHash to updatedSlot)))
    }

    fun isV4TrapForSlot(slot: CachedNetworkSlot?, nowMs: Long): Boolean =
        slot != null && nowMs > 0L && slot.v4TrapUntilEpochMs > nowMs

    /**
     * BUG-2026-135: does this stream outcome carry any information at all?
     *
     * `recordV4TrapPure` is cheap and pure, but its persisted wrapper is a full
     * read-modify-write of one JSON file. Once the engine started reporting *every* completed
     * stream (see Fix-28) -- including the overwhelmingly common "header and body both fine"
     * case -- that would have written the cache to disk once per stream, on a tunnel whose whole
     * purpose is carrying many streams. That is a real regression, not a theoretical one, and it
     * is not worth paying for.
     *
     * Almost every successful stream says nothing new: it clears strikes that are already zero,
     * and it does not touch an unarmed window. The three shapes that can actually change the
     * stored state are:
     *   - a strike with a header on IPv4;
     *   - an IPv4 payload while a window is armed (this ends it);
     *   - an IPv6 payload while a window is armed (this extends it).
     * Anything else is a no-op and must not be written.
     *
     * Kept pure and separate from persistence so it can be asserted directly.
     */
    fun v4TrapOutcomeChangesState(
        slot: CachedNetworkSlot?,
        sawHeader: Boolean,
        payloadArrived: Boolean,
        family: Boolean?,
        nowMs: Long
    ): Boolean {
        // Unknown family: recordV4TrapPure writes nothing, so neither may we.
        if (family == null) return false
        val armed = isV4TrapForSlot(slot, nowMs)
        val strikes = slot?.v4TrapStrikes ?: 0
        return when {
            // A working transfer clears the strike count too, not just the window. If it did not,
            // a single ordinary payload in the middle of a run of trap streams would leave the
            // count standing, the "three consecutive" rule would be counting non-consecutive
            // failures, and the window would arm later than the evidence warrants -- or not at
            // all. So a payload is a state change whenever there is anything to clear.
            payloadArrived -> armed || strikes > 0
            // Strikes only ever accrue from "header seen, no payload" on IPv4.
            family == false && sawHeader -> true
            // An ordinary refused IPv4 dial now resets the run, so it is a state change when
            // there is a run to reset.
            family == false && strikes > 0 -> true
            else -> false
        }
    }

    /** Persisted variant of [recordV4TrapPure]; same atomic write path as the UDP learner. */
    @Synchronized
    fun recordV4Trap(
        filesDir: File,
        identity: PhysicalNetworkIdentity,
        strike: Boolean = false,
        sawHeader: Boolean = false,
        payloadArrived: Boolean = false,
        family: Boolean? = false,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        // Unknown link/family: nothing to write. See recordV4TrapPure.
        if (!isKnownNetworkHash(identity.networkHash) || family == null) return load(filesDir)
        return mutate(filesDir) { current ->
            recordV4TrapPure(
                db = current,
                networkHash = identity.networkHash,
                networkLabel = identity.displayLabel,
                strike = strike,
                sawHeader = sawHeader,
                payloadArrived = payloadArrived,
                family = family,
                nowMs = nowMs
            )
        }
    }

    fun usableCachedEndpoints(
        slot: CachedNetworkSlot?,
        udpAllowed: Boolean,
        avoidEndpoints: Set<String> = emptySet(),
        nowMs: Long = System.currentTimeMillis()
    ): List<CachedEndpointEntry> {
        if (slot == null) return emptyList()
        return slot.bestEndpoints.asSequence()
            .filter { entry ->
                // Overlay endpoints describe a bridge or relay, not a reusable WARP gateway.
                !entry.protocol.usesStandaloneOverlay &&
                    entry.failCount < MAX_FAILURES_BEFORE_EVICT &&
                    isDirectIpPortEndpoint(entry.endpoint) &&
                    avoidEndpoints.none { it.equals(entry.endpoint, ignoreCase = true) } &&
                    (udpAllowed || !isUdpOnlyProtocol(entry.protocol)) &&
                    isAetherEndpointFresh(entry, nowMs)
            }
            .sortedWith(
                compareBy<CachedEndpointEntry> { it.failCount }
                    .thenBy { it.rttMs.takeIf { rtt -> rtt > 0L } ?: Long.MAX_VALUE }
                    .thenByDescending { it.lastSuccessEpochMs }
            )
            .toList()
    }

    fun selectBestCachedEndpoint(
        slot: CachedNetworkSlot?,
        udpAllowed: Boolean,
        avoidEndpoints: Set<String> = emptySet(),
        stickyActiveEndpoint: String = "",
        nowMs: Long = System.currentTimeMillis()
    ): CachedEndpointEntry? {
        val eligible = usableCachedEndpoints(slot, udpAllowed, avoidEndpoints, nowMs)
        if (eligible.isEmpty()) return null
        val tcpPreferred = isTcpPreferredForSlot(slot, nowMs)
        val ranked = if (tcpPreferred) {
            eligible.firstOrNull { it.failCount == 0 && !isUdpOnlyProtocol(it.protocol) }
                ?: eligible.first()
        } else {
            eligible.first()
        }

        val stickyClean = stickyActiveEndpoint.trim()
        if (stickyClean.isNotEmpty()) {
            val sticky = eligible.firstOrNull {
                it.failCount == 0 &&
                    it.endpoint.equals(stickyClean, ignoreCase = true) &&
                    (!tcpPreferred || !isUdpOnlyProtocol(it.protocol))
            }
            if (sticky != null && !shouldSwitchActiveEndpoint(sticky.endpoint, sticky.rttMs, ranked)) {
                return sticky
            }
        }
        return ranked
    }

    private fun isUdpOnlyProtocol(protocol: AetherProtocol): Boolean = when (protocol) {
        AetherProtocol.MASQUE_H3,
        AetherProtocol.WIREGUARD,
        AetherProtocol.GOOL_CLASSIC -> true
        else -> false
    }

    private fun isDirectIpPortEndpoint(raw: String): Boolean {
        val value = raw.trim()
        if (value.isEmpty() || value.any { it.isWhitespace() } || '/' in value) return false
        val host: String
        val portText: String
        if (value.startsWith('[')) {
            val end = value.indexOf(']')
            if (end <= 1 || value.getOrNull(end + 1) != ':') return false
            host = value.substring(1, end)
            portText = value.substring(end + 2)
        } else {
            val colon = value.lastIndexOf(':')
            if (colon <= 0 || value.indexOf(':') != colon) return false
            host = value.substring(0, colon)
            portText = value.substring(colon + 1)
        }
        if (portText.toIntOrNull()?.let { it in 1..65_535 } != true) return false

        val address = when {
            host.all { it.isDigit() || it == '.' } -> {
                val octets = host.split('.')
                if (octets.size != 4 || octets.any { it.isEmpty() || it.toIntOrNull()?.let { n -> n in 0..255 } != true }) {
                    return false
                }
                runCatching { InetAddress.getByName(host) }.getOrNull()
            }
            ':' in host && '%' !in host -> runCatching { InetAddress.getByName(host) }.getOrNull()
            else -> null
        } ?: return false
        return when (address) {
            is Inet4Address, is Inet6Address ->
                !address.isAnyLocalAddress && !address.isLoopbackAddress &&
                    !address.isLinkLocalAddress && !address.isMulticastAddress
            else -> false
        }
    }

    /**
     * BUG-2026-151: keep the networks that are still telling us something.
     *
     * The eviction order was pure recency, and an armed trap window is *state that outlives
     * the last write*: a slot whose window is still open can be the only thing standing
     * between the user and the same trap on the next connection, yet a user with more than
     * sixteen networks who had not been back to it for a while would have its window evicted
     * by a write on some *other* network. The learner would then re-arm from scratch — three
     * strikes — so the cost is silent and paid in exactly the situation the learner exists
     * for.
     *
     * Ordering is: an open window first (closest expiry first, so the ones about to be useful
     * survive the *next* trim too), then plain recency. An expired window sorts with the rest:
     * it is history, not state.
     */
    private fun trimSlots(db: NetworkCacheDatabase, nowMs: Long = System.currentTimeMillis()): NetworkCacheDatabase {
        if (db.slots.size <= MAX_NETWORK_SLOTS) return db
        val kept = db.slots.values
            .sortedWith(
                compareByDescending<CachedNetworkSlot> { it.v4TrapUntilEpochMs > nowMs }
                    .thenByDescending { if (it.v4TrapUntilEpochMs > nowMs) it.v4TrapUntilEpochMs else 0L }
                    .thenByDescending { it.updatedAtEpochMs }
            )
            .take(MAX_NETWORK_SLOTS)
            .associateBy { it.networkHash }
        return NetworkCacheDatabase(slots = kept, schemaVersion = db.schemaVersion)
    }

    // -------------------------------------------------------------------------
    // LN-31.1 per-network engine preset persistence (BUG-2026-197)
    // Scope is `net:<hash>|<host>` — network separation from slot name, not key.
    // -------------------------------------------------------------------------

    private fun engineScopeNetworkHash(scopeKey: String): String {
        val t = scopeKey.trim().lowercase()
        if (!t.startsWith("net:")) return ""
        return t.substringAfter("net:").substringBefore("|").trim().lowercase()
    }

    private fun engineScopeOrigin(scopeKey: String): String {
        val idx = scopeKey.indexOf('|')
        return if (idx < 0) "" else scopeKey.substring(idx + 1).trim().lowercase().removePrefix(".").trimEnd('.')
    }

    private fun isEnginePresetsFresh(slot: CachedNetworkSlot, nowMs: Long): Boolean {
        if (slot.enginePresets.isEmpty()) return true
        if (slot.enginePresetsAtEpochMs == 0L) return false
        val age = nowMs - slot.enginePresetsAtEpochMs
        return age in 0L..ENGINE_PRESET_TTL_MS
    }

    /** Pure: read learned preset for a scope, or null if none/expired/unknown network. */
    fun enginePresetForPure(
        db: NetworkCacheDatabase,
        scopeKey: String,
        nowMs: Long = System.currentTimeMillis()
    ): Int? {
        val hash = engineScopeNetworkHash(scopeKey)
        val origin = engineScopeOrigin(scopeKey)
        if (origin.isEmpty()) return null
        if (!isKnownNetworkHash(hash)) return null
        val slot = db.slots[hash] ?: return null
        if (!isEnginePresetsFresh(slot, nowMs)) return null
        return slot.enginePresets[origin]
    }

    fun recordEnginePresetPure(
        db: NetworkCacheDatabase,
        scopeKey: String,
        presetIndex: Int,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        if (presetIndex < 0) return db
        val hash = engineScopeNetworkHash(scopeKey)
        val origin = engineScopeOrigin(scopeKey)
        if (origin.isEmpty() || !isKnownNetworkHash(hash)) return db
        val existingSlot = db.slots[hash] ?: CachedNetworkSlot(
            networkHash = hash,
            networkLabel = hash
        )
        // TTL expiry clears map before write
        var map = existingSlot.enginePresets
        var ts = existingSlot.enginePresetsAtEpochMs
        if (!isEnginePresetsFresh(existingSlot, nowMs) && map.isNotEmpty()) {
            map = emptyMap()
            ts = 0L
        }
        // Evict coldest (insertion order) if cap exceeded
        val mutable = LinkedHashMap<String, Int>(map)
        if (origin in mutable) {
            mutable.remove(origin)
        } else if (mutable.size >= MAX_ENGINE_PRESETS_PER_SLOT) {
            val oldest = mutable.keys.firstOrNull()
            if (oldest != null) mutable.remove(oldest)
        }
        mutable[origin] = presetIndex
        val updatedSlot = existingSlot.copy(
            enginePresets = mutable,
            enginePresetsAtEpochMs = nowMs,
            updatedAtEpochMs = nowMs
        )
        val newSlots = db.slots.toMutableMap()
        newSlots[hash] = updatedSlot
        val withSlot = db.copy(slots = newSlots)
        return trimSlots(withSlot, nowMs)
    }

    fun forgetEnginePresetPure(
        db: NetworkCacheDatabase,
        scopeKey: String,
        nowMs: Long = System.currentTimeMillis()
    ): NetworkCacheDatabase {
        val hash = engineScopeNetworkHash(scopeKey)
        val origin = engineScopeOrigin(scopeKey)
        if (origin.isEmpty() || !isKnownNetworkHash(hash)) return db
        val slot = db.slots[hash] ?: return db
        if (origin !in slot.enginePresets) return db
        if (!isEnginePresetsFresh(slot, nowMs) && slot.enginePresets.isNotEmpty()) {
            // Expired already — treat as empty, nothing to forget
            val cleared = slot.copy(enginePresets = emptyMap(), enginePresetsAtEpochMs = 0L, updatedAtEpochMs = nowMs)
            val newSlots = db.slots.toMutableMap()
            newSlots[hash] = cleared
            return db.copy(slots = newSlots)
        }
        val mutable = LinkedHashMap<String, Int>(slot.enginePresets)
        mutable.remove(origin)
        val updated = slot.copy(
            enginePresets = mutable,
            // Keep original timestamp unless map becomes empty
            enginePresetsAtEpochMs = if (mutable.isEmpty()) 0L else slot.enginePresetsAtEpochMs,
            updatedAtEpochMs = nowMs
        )
        val newSlots = db.slots.toMutableMap()
        newSlots[hash] = updated
        return db.copy(slots = newSlots)
    }

    /** File-backed read: delegates to pure after loading. */
    fun enginePresetFor(filesDir: File, scopeKey: String, nowMs: Long = System.currentTimeMillis()): Int? {
        val db = load(filesDir)
        return enginePresetForPure(db, scopeKey, nowMs)
    }

    fun recordEnginePreset(filesDir: File, scopeKey: String, presetIndex: Int, nowMs: Long = System.currentTimeMillis()): NetworkCacheDatabase {
        if (presetIndex < 0) return load(filesDir)
        val hash = engineScopeNetworkHash(scopeKey)
        val origin = engineScopeOrigin(scopeKey)
        if (origin.isEmpty() || !isKnownNetworkHash(hash)) return load(filesDir)
        return mutate(filesDir) { cur -> recordEnginePresetPure(cur, scopeKey, presetIndex, nowMs) }
    }

    fun forgetEnginePreset(filesDir: File, scopeKey: String, nowMs: Long = System.currentTimeMillis()): NetworkCacheDatabase {
        val hash = engineScopeNetworkHash(scopeKey)
        val origin = engineScopeOrigin(scopeKey)
        if (origin.isEmpty() || !isKnownNetworkHash(hash)) return load(filesDir)
        return mutate(filesDir) { cur -> forgetEnginePresetPure(cur, scopeKey, nowMs) }
    }

    fun sha256Short(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }
}
