package com.arena.vpn.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.arena.vpn.ArenaApplication
import com.arena.vpn.MainActivity
import com.arena.vpn.R
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.geph.GephRelayEvent
import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.geph.GephRelaySnapshot
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyChainPlanner
import com.arena.vpn.shroudly.ShroudlyChainTarget
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlyIpBlockAlert
import com.arena.vpn.shroudly.VlessScanBudget
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.shroudly.ShroudlySocksAuth
import com.arena.vpn.util.FormatUtils
import com.arena.vpn.vless.VlessCleanIpScanner
import com.arena.vpn.vless.VlessCleanEndpointMemory
import com.arena.vpn.vless.VlessNetworkScope
import com.arena.vpn.vless.VlessWsConfig
import com.arena.vpn.vless.VlessSessionWatchdog
import com.arena.vpn.vless.VlessStreamHealth
import com.arena.vpn.vless.VlessWsEngineSession
import com.arena.vpn.widget.ArenaCompactWidgetProvider
import com.arena.vpn.widget.ArenaControlWidgetProvider
import hev.htproxy.TProxyService
import kotlinx.coroutines.*
import kotlinx.coroutines.withContext
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.coroutineContext

internal suspend fun ArenaVpnService.resolveOrScanOptimalVlessEndpointInternal(
        generation: Long,
        settings: GlobalSettings,
        vlessCfg: VlessWsConfig,
        upstreamSocksPort: Int,
        routeLabelFa: String,
        routeLabelEn: String,
        preferredColo: String = "",
        baseTel: RuntimeTelemetry
    ): ArenaVpnService.ResolvedVlessCleanEndpoints { val self = this; return withContext(Dispatchers.IO) scan@ {
        val viaTunnel = upstreamSocksPort > 0
        val upstreamSocksAuth = socksAuthForActiveEndpoint(upstreamSocksPort)
        val isFa = settings.language == AppLanguage.PERSIAN
        val networkScopeSnapshot = VlessNetworkScope.snapshot(self)
        val networkScope = networkScopeSnapshot.scope
        val networkRouteToken = networkScopeSnapshot.routeToken
        val endpointCacheKey = VlessCleanEndpointMemory.keyFor(networkScope, vlessCfg, viaTunnel)
        val savedEndpoint = settings.effectiveVlessCleanEndpointForContext(viaTunnel)
        val scanBinding = settings.currentVlessScanBinding()
        val policy = settings.vlessScanPolicy

        if (policy == VlessCleanScanPolicy.MANUAL_ONLY) {
            return@scan ArenaVpnService.ResolvedVlessCleanEndpoints(savedEndpoint)
        }
        runCatching { ShroudlyNative.ensureLoaded(applicationContext) }

        val directProtectTcp: ((Socket) -> Unit)? = if (!viaTunnel) {
            { sock -> if (tunPfd != null) runCatching { protect(sock) } }
        } else null
        val directProtectUdp: ((java.net.DatagramSocket) -> Unit)? = if (!viaTunnel) {
            { dgram -> if (tunPfd != null) runCatching { protect(dgram) } }
        } else null

        val cancelFlag = AtomicBoolean(false)
        activeConnectScanCancelFlag.set(cancelFlag)
        val callerJob = coroutineContext[Job]
        val cancelHandle = callerJob?.invokeOnCompletion {
            cancelFlag.set(true)
            inFlightVlessSession.getAndSet(null)?.let { runCatching { it.abortOutboundProbes() } }
        }

        // Prefer the process-local VLESS cache, whose key includes the physical network, logical
        // VLESS target and direct-vs-pre-tunnel route. Persistent profile endpoints remain a legacy
        // fallback, but are always re-verified before reuse and never populate Aether's cache.
        val avoided = HashSet(sessionAvoidEndpoints)
        if (policy == VlessCleanScanPolicy.SMART_AUTO && isGenerationCurrent(generation)) {
            val memoryEndpoints = VlessCleanEndpointMemory.candidates(endpointCacheKey, filesDir = filesDir)
                .map { it.endpoint }
            val savedAgeMs = System.currentTimeMillis() - settings.lastVlessScanEpochMsForContext(viaTunnel)
            val savedIsFresh = savedAgeMs in 0L..VlessCleanEndpointMemory.DEFAULT_TTL_MS
            // Try the configured domain through the exact selected chain before broad IP scanning.
            // This is destination discovery, not an SNI rewrite or a TLS verification bypass.
            val quickCandidates = (memoryEndpoints + savedEndpoint.takeIf { savedIsFresh }.orEmpty() +
                vlessCfg.logicalDialEndpoints())
                .filter { it.isNotBlank() && it !in avoided }
                .distinct()
            for (candidateEndpoint in quickCandidates) {
                if (!isGenerationCurrent(generation) || cancelFlag.get() ||
                    VlessNetworkScope.currentRouteToken(self) != networkRouteToken
                ) break
                var verifyProbeRef: VlessWsEngineSession? = null
                val quickCheck = try {
                    VlessCleanIpScanner.verifySingleEndpoint(
                        config = vlessCfg,
                        endpoint = candidateEndpoint,
                        upstreamSocksPort = upstreamSocksPort,
                        upstreamSocksAuth = upstreamSocksAuth,
                        timeoutMs = if (viaTunnel) 2_600 else 2_100,
                        protectSocket = directProtectTcp,
                        protectDatagramSocket = directProtectUdp,
                        cancelFlag = cancelFlag,
                        networkScope = networkScope,
                        onProbeSessionReady = { probe ->
                            verifyProbeRef = probe
                            inFlightVlessSession.set(probe)
                        }
                    )
                } finally {
                    verifyProbeRef?.let { inFlightVlessSession.compareAndSet(it, null) }
                }
                if (quickCheck.isSuccess && isGenerationCurrent(generation) &&
                    VlessNetworkScope.currentRouteToken(self) == networkRouteToken
                ) {
                    val hit = quickCheck.getOrThrow()
                    VlessCleanEndpointMemory.rememberVerifiedEndpoint(
                        key = endpointCacheKey,
                        endpoint = candidateEndpoint,
                        rttMs = hit.vlessRttMs,
                        filesDir = filesDir
                    )
                    val maxFastRttMs = if (viaTunnel) 520L else 750L
                    if (hit.vlessRttMs <= maxFastRttMs) {
                        cancelHandle?.dispose()
                        activeConnectScanCancelFlag.compareAndSet(cancelFlag, null)
                        ShroudlyLogBuffer.append(
                            "INFO",
                            "[VLESS-CleanScan] Verified ${if (viaTunnel) "Post-Tunnel" else "Direct"} destination $candidateEndpoint (${hit.vlessRttMs}ms)"
                        )
                        return@scan ArenaVpnService.ResolvedVlessCleanEndpoints(candidateEndpoint)
                    }
                } else if (candidateEndpoint in memoryEndpoints &&
                    VlessNetworkScope.currentRouteToken(self) == networkRouteToken
                ) {
                    VlessCleanEndpointMemory.forget(endpointCacheKey, candidateEndpoint, filesDir = filesDir)
                }
            }
        }

        val networkStillMatches = VlessNetworkScope.currentRouteToken(self) == networkRouteToken
        if (!isGenerationCurrent(generation) || !networkStillMatches) {
            cancelHandle?.dispose()
            activeConnectScanCancelFlag.compareAndSet(cancelFlag, null)
            return@scan ArenaVpnService.ResolvedVlessCleanEndpoints(if (networkStillMatches) savedEndpoint else "")
        }
        val wifiGuard = !viaTunnel && isWifiModemGuardActive(settings)
        val seeds = (
            VlessCleanEndpointMemory.candidates(endpointCacheKey, filesDir = filesDir).map { it.endpoint } + listOfNotNull(
                savedEndpoint.takeIf { it.isNotBlank() && it !in avoided },
                settings.effectiveVlessCleanEndpoint().takeIf { it.isNotBlank() && it !in avoided },
                settings.effectiveVlessTunnelCleanEndpoint().takeIf { it.isNotBlank() && it !in avoided }
            )
        ).filter { it !in avoided }.distinct()

        val initialBanner = if (isFa) {
            if (viaTunnel) {
                "اسکن آی‌پی تمیز VLESS از دل $routeLabelFa برای بالاترین کیفیت..."
            } else {
                "اسکن پیش از اتصال VLESS روی $routeLabelFa برای یافتن بهترین آی‌پی تمیز..."
            }
        } else {
            if (viaTunnel) {
                "Scanning VLESS Clean IPs through $routeLabelEn for peak quality..."
            } else {
                "Pre-connect Direct VLESS Clean IP scan on $routeLabelEn..."
            }
        }
        publishTelemetry(
            baseTel.copy(
                phase = TunnelPhase.SCANNING,
                autoPilotStageLabel = initialBanner
            ),
            forceWidgetUpdate = false
        )

        val scanResult = try {
            VlessCleanIpScanner.runScan(
                config = vlessCfg,
                upstreamSocksPort = upstreamSocksPort,
                upstreamSocksAuth = upstreamSocksAuth,
                routeLabel = if (isFa) routeLabelFa else routeLabelEn,
                deepMode = true,
                poolScope = settings.vlessScanPoolScope,
                multiPort = settings.vlessScanMultiPort,
                customRaw = settings.vlessCustomCleanIps,
                seedEndpoints = seeds,
                filesDir = filesDir,
                cloudFeedEnabled = settings.vlessCloudFeedEnabled,
                cloudFeedUrl = settings.vlessCloudFeedUrl,
                preferredColo = preferredColo.ifBlank { currentTelemetry.exitColo },
                onPoolSynced = { cache ->
                    ArenaRepository.recordVlessPoolSynced(self, cache)
                    sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
                },
                earlyStopCleanHits = Int.MAX_VALUE,
                cancelFlag = cancelFlag,
                protectSocket = directProtectTcp,
                protectDatagramSocket = directProtectUdp,
                wifiModemGuard = wifiGuard,
                includeIpv6 = settings.effectiveVlessAllowIpv6Fallback(),
                // `BUG-2026-233`: the scanner used to ignore the user's IPv6 preference entirely
                // and rank on latency alone, so `FORCE_ON` was the only way to get a v6 edge.
                preferIpv6 = settings.effectiveVlessPreferIpv6(),
                ipv6WireReachable = latestNetworkSense?.ipv6WireReachable,
                networkScope = networkScope,
                onProgress = { prog ->
                    if (sessionGeneration.get() != generation || callerJob?.isActive == false) {
                        cancelFlag.set(true)
                    } else {
                        broadcastVlessCleanScanState(prog)
                        val bestSnippet = if (prog.bestEndpoint.isNotEmpty()) {
                            " • ${prog.bestEndpoint} (${prog.bestRttMs}ms)"
                        } else ""
                        val liveBanner = if (isFa) {
                            val prefix = if (viaTunnel) "اسکن از دل $routeLabelFa" else "اسکن مستقیم پیش از اتصال"
                            "$prefix (${prog.scannedCount}/${prog.totalCount})$bestSnippet"
                        } else {
                            val prefix = if (viaTunnel) "In-Tunnel Scan ($routeLabelEn)" else "Pre-Connect Direct Scan"
                            "$prefix (${prog.scannedCount}/${prog.totalCount})$bestSnippet"
                        }
                        publishTelemetry(
                            baseTel.copy(
                                phase = TunnelPhase.SCANNING,
                                autoPilotStageLabel = liveBanner
                            ),
                            forceWidgetUpdate = false
                        )
                    }
                }
            )
        } finally {
            cancelHandle?.dispose()
            activeConnectScanCancelFlag.compareAndSet(cancelFlag, null)
        }

        if (!isGenerationCurrent(generation)) return@scan ArenaVpnService.ResolvedVlessCleanEndpoints(savedEndpoint)
        if (VlessNetworkScope.currentRouteToken(self) != networkRouteToken) {
            ShroudlyLogBuffer.append("WARN", "[VLESS-CleanScan] discarded result: physical network changed during scan")
            return@scan ArenaVpnService.ResolvedVlessCleanEndpoints("")
        }
        VlessCleanEndpointMemory.rememberVerifiedHits(endpointCacheKey, scanResult.hits, filesDir = filesDir)

        // Prefer verified IP-literal Clean edges over round-robin Origin/WS-Host domain hits (`BUG-2026-124`)
        val chosenHit = scanResult.hits.firstOrNull {
            it.endpoint.isNotBlank() && it.endpoint !in avoided && com.arena.vpn.vless.VlessWire.isIpLiteral(it.host)
        } ?: scanResult.hits.firstOrNull {
            it.endpoint.isNotBlank() && com.arena.vpn.vless.VlessWire.isIpLiteral(it.host)
        } ?: scanResult.hits.firstOrNull {
            it.endpoint.isNotBlank() && it.endpoint !in avoided
        } ?: scanResult.hits.firstOrNull { it.endpoint.isNotBlank() }
        val winner = chosenHit?.endpoint ?: scanResult.bestEndpoint.takeIf { it !in avoided }.orEmpty()
        val winnerRtt = chosenHit?.vlessRttMs ?: scanResult.bestRttMs
        val backups = scanResult.hits
            .filter { com.arena.vpn.vless.VlessWire.isIpLiteral(it.host) }
            .map { it.endpoint.trim() }
            .filter { it.isNotBlank() && it != winner && it !in avoided }
            .distinct()
            .take(4)
        if (winner.isNotEmpty()) {
            VlessCleanEndpointMemory.rememberVerifiedEndpoint(
                key = endpointCacheKey,
                endpoint = winner,
                rttMs = winnerRtt,
                filesDir = filesDir
            )
            val recorded = ArenaRepository.recordVlessCleanEndpointIfCurrent(
                context = self,
                endpoint = winner,
                viaTunnel = viaTunnel,
                rttMs = winnerRtt,
                expectedBinding = scanBinding
            )
            if (recorded == null) {
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[VLESS-CleanScan] discarded result: profile, URI or route changed during scan"
                )
                broadcastVlessCleanScanState(
                    scanResult.copy(error = "Profile or route changed; scan result discarded")
                )
                return@scan ArenaVpnService.ResolvedVlessCleanEndpoints(savedEndpoint)
            }
            sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
            broadcastVlessCleanScanState(
                scanResult.copy(
                    bestEndpoint = winner,
                    bestRttMs = winnerRtt,
                    appliedAutomatically = true
                )
            )
            return@scan ArenaVpnService.ResolvedVlessCleanEndpoints(winner, backups)
        }
        // Never wipe `savedEndpoint` to `""` when a transient cellular scan finds 0/28 hits:
        // keeping the last known Clean IP avoids guaranteed `Connection reset` on blocked `@address`!
        ArenaVpnService.ResolvedVlessCleanEndpoints(savedEndpoint, backups)
    }
}
