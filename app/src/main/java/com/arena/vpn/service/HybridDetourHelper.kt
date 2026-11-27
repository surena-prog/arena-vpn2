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

internal suspend fun ArenaVpnService.startHybridSmartDetourHelperAsyncInternal(
        generation: Long,
        store: PersistedStore,
        shroudlySession: ShroudlyEngineSession,
        shroudlyBoundPort: Int,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity
    ) {
        val settings = store.settings
        val isFa = settings.language == AppLanguage.PERSIAN
        val reserved = ShroudlyChainPlanner.reservedPortsFor(settings) + shroudlyBoundPort +
            setOfNotNull(shroudlySession.boundHttpPort.takeIf { it > 0 }, shroudlySession.boundDohPort.takeIf { it > 0 })
        val wifiGuard = isWifiModemGuardActive(settings, netIdentity)
        activeHybridDetourLabel = if (isFa) "در حال اتصال کمکی..." else "Connecting helper..."

        when (settings.shroudlyDetourHelper) {
            ShroudlyDetourHelper.WARP_AUTO -> {
                val cancelFlag = AtomicBoolean(false)
                val callerJob = coroutineContext[Job]
                val cancelHandle = callerJob?.invokeOnCompletion { cancelFlag.set(true) }
                val warpStore = store.copy(
                    settings = settings.copy(vlessLabAetherHop = VlessAetherHop.WARP_AUTO)
                )
                val res = try {
                    startSilentTempAetherForScanner(
                        store = warpStore,
                        shroudlyFrontPort = 0,
                        reservedPorts = reserved,
                        cancelFlag = cancelFlag,
                        scanEpoch = vlessCleanScanEpoch.get()
                    )
                } finally {
                    cancelHandle?.dispose()
                }
                if (res.isSuccess) {
                    val (jobId, helperPort, colo) = res.getOrThrow()
                    val adopted = withContext(NonCancellable) {
                        lifecycleMutex.withLock {
                            if (isGenerationCurrent(generation) && activeShroudlySession === shroudlySession) {
                                activeJobId = jobId
                                activeHybridDetourPort = helperPort
                                activeHybridDetourLabel = if (colo.isNotBlank()) "WARP+ ($colo)" else "WARP+"
                                true
                            } else false
                        }
                    }
                    if (adopted) {
                        shroudlySession.updateDetourSocks(
                            endpoint = "127.0.0.1:$helperPort",
                            auth = null,
                            blackholeFallback = settings.shroudlyDetourBlackhole
                        )
                        ShroudlyLogBuffer.append(
                            "INFO",
                            "[Hybrid Smart] Standby WARP+ detour helper ready on 127.0.0.1:$helperPort ($activeHybridDetourLabel)"
                        )
                    } else {
                        withContext(NonCancellable) {
                            runCatching { aetherSessionManager.stopAndAwait(jobId) }
                        }
                    }
                } else if (isGenerationCurrent(generation) && activeShroudlySession === shroudlySession) {
                    activeHybridDetourLabel = if (isFa) "کمکی WARP ناموفق" else "WARP helper unavailable"
                    ShroudlyLogBuffer.append(
                        "WARN",
                        "[Hybrid Smart] WARP detour helper could not start: ${res.exceptionOrNull()?.message ?: "unknown"}"
                    )
                }
            }

            ShroudlyDetourHelper.GEPH_AUTO -> {
                val nativeLibDir = ArenaNative.resolvedLibraryDir(this)
                val stateDir = File(filesDir, "geph5").apply { mkdirs() }
                val activeProf = ArenaRepository.resolveActiveProfile(store)
                val geph = GephRelaySession(
                    nativeLibDir = nativeLibDir,
                    stateDir = stateDir,
                    region = settings.shroudlyChainGephRegion.ifBlank { activeProf.gephRegion },
                    plusSecret = activeProf.gephPlusSecret,
                    directExit = activeProf.gephDirectExit,
                    upstreamSocksPort = 0,
                    forceTcpBridges = activeProf.gephForceTcpBridges,
                    wifiModemGuard = wifiGuard,
                    enableEdgeRouting = false,
                    bypassDomesticIr = false,
                    directDomains = emptySet(),
                    blockAds = false,
                    adBlockMatcher = null,
                    protectDirectSocket = { sock -> runCatching { protect(sock) } },
                    protectDirectDatagramSocket = { ds -> runCatching { protect(ds) } },
                    onEvent = {}
                )
                val started = geph.start(
                    listenHost = "127.0.0.1",
                    preferredPort = 0,
                    requireSocksAuth = true,
                    reservedPorts = reserved
                )
                if (started.isFailure) {
                    runCatching { geph.stop() }
                    if (isGenerationCurrent(generation) && activeShroudlySession === shroudlySession) {
                        activeHybridDetourLabel = if (isFa) "کمکی Geph5 ناموفق" else "Geph5 helper unavailable"
                    }
                    return
                }
                val snapRes = geph.awaitConnected(42_000L)
                if (snapRes.isSuccess) {
                    val helperPort = geph.boundSocksPort
                    val snap = snapRes.getOrThrow()
                    val adopted = withContext(NonCancellable) {
                        lifecycleMutex.withLock {
                            if (isGenerationCurrent(generation) && activeShroudlySession === shroudlySession) {
                                activeGephSession = geph
                                activeHybridDetourPort = helperPort
                                val exitTag = snap.exitCountry.ifBlank { settings.shroudlyChainGephRegion.uppercase() }
                                activeHybridDetourLabel = if (exitTag.isNotBlank()) "Geph5 ($exitTag)" else "Geph5"
                                true
                            } else false
                        }
                    }
                    if (adopted) {
                        shroudlySession.updateDetourSocks(
                            endpoint = "127.0.0.1:$helperPort",
                            auth = geph.sessionAuth,
                            blackholeFallback = settings.shroudlyDetourBlackhole
                        )
                        ShroudlyLogBuffer.append(
                            "INFO",
                            "[Hybrid Smart] Standby Geph5 detour helper ready on 127.0.0.1:$helperPort ($activeHybridDetourLabel)"
                        )
                    } else {
                        withContext(NonCancellable) { runCatching { geph.stop() } }
                    }
                } else {
                    withContext(NonCancellable) { runCatching { geph.stop() } }
                    if (isGenerationCurrent(generation) && activeShroudlySession === shroudlySession) {
                        activeHybridDetourLabel = if (isFa) "کمکی Geph5 ناموفق" else "Geph5 helper unavailable"
                    }
                }
            }

            ShroudlyDetourHelper.VLESS_ACTIVE -> {
                val rawUri = settings.effectiveVlessUri()
                val parsed = VlessWsConfig.parse(rawUri)
                if (rawUri.isBlank() || parsed.isFailure) {
                    activeHybridDetourLabel = if (isFa) "پروفایل VLESS تنظیم نشده" else "No VLESS URI configured"
                    ShroudlyLogBuffer.append("WARN", "[Hybrid Smart] VLESS helper selected, but no valid VLESS URI is configured")
                    return
                }
                val vlessCfg = parsed.getOrThrow()
                val resolvedClean = resolveOrScanOptimalVlessEndpoint(
                    generation = generation,
                    settings = settings,
                    vlessCfg = vlessCfg,
                    upstreamSocksPort = 0,
                    routeLabelFa = "کمکی VLESS هیبرید",
                    routeLabelEn = "Hybrid VLESS Helper",
                    baseTel = currentTelemetry
                )
                if (!isGenerationCurrent(generation) || activeShroudlySession !== shroudlySession) return
                val vless = VlessWsEngineSession(
                    config = vlessCfg,
                    shroudlyFrontPort = 0,
                    upstreamLabel = "Direct Socket",
                    upstreamSocksAuth = null,
                    cleanEndpointOverride = resolvedClean.bestEndpoint,
                    backupCleanEndpoints = resolvedClean.backupEndpoints,
                    dropQuicOnWs = settings.effectiveVlessDropQuicOnWs(),
                    bypassDomesticIr = false,
                    directDomains = emptySet(),
                    adBlockMatcher = null,
                    protectSocket = { s -> if (tunPfd != null) runCatching { protect(s) } },
                    protectDatagramSocket = { d -> if (tunPfd != null) runCatching { protect(d) } },
                    warmPoolEnabled = settings.vlessWarmPoolEnabled,
                    wsObfsPaddingEnabled = settings.vlessWsObfsPaddingEnabled,
                    staggeredRaceEnabled = settings.vlessStaggeredRaceEnabled,
                    persistentUdpEnabled = settings.vlessPersistentUdpEnabled,
                    wifiModemGuardActive = wifiGuard,
                    preferIpv6 = settings.effectiveVlessPreferIpv6(),
                    allowIpv6Fallback = settings.effectiveVlessAllowIpv6Fallback(),
                    networkScope = VlessNetworkScope.current(this)
                )
                val startVless = vless.start(
                    listenHost = "127.0.0.1",
                    preferredPort = 0,
                    requireSocksAuth = true,
                    reservedPorts = reserved
                )
                if (startVless.isFailure) {
                    runCatching { vless.stop() }
                    activeHybridDetourLabel = if (isFa) "کمکی VLESS ناموفق" else "VLESS helper unavailable"
                    return
                }
                val helperPort = startVless.getOrThrow()
                val adopted = withContext(NonCancellable) {
                    lifecycleMutex.withLock {
                        if (isGenerationCurrent(generation) && activeShroudlySession === shroudlySession) {
                            activeVlessSession = vless
                            activeHybridDetourPort = helperPort
                            activeHybridDetourLabel = "VLESS WS"
                            true
                        } else false
                    }
                }
                if (adopted) {
                    shroudlySession.updateDetourSocks(
                        endpoint = "127.0.0.1:$helperPort",
                        auth = vless.sessionAuth,
                        blackholeFallback = settings.shroudlyDetourBlackhole
                    )
                    ShroudlyLogBuffer.append(
                        "INFO",
                        "[Hybrid Smart] Standby VLESS WS detour helper ready on 127.0.0.1:$helperPort"
                    )
                } else {
                    withContext(NonCancellable) { runCatching { vless.stop() } }
                }
            }
        }
    }

    internal fun ArenaVpnService.ensureTunAndHevForShroudly(
        settings: GlobalSettings,
        session: ShroudlyEngineSession
    ): Result<Unit> = ensureTunAndHevForLocalSocks(
        settings = settings,
        socksPort = session.boundSocksPort,
        socksAuth = session.sessionAuth,
        udpRelay = true,
        sessionLabel = "Arena • Shroudly Direct"
    )

    internal fun ArenaVpnService.ensureTunAndHevForLocalSocks(
        settings: GlobalSettings,
        socksPort: Int,
        socksAuth: ShroudlySocksAuth?,
        udpRelay: Boolean,
        sessionLabel: String
    ): Result<Unit> = runCatching {
        if (!TProxyService.ensureLoaded(ArenaNative.resolvedLibraryDir(this))) {
            error("libhev-socks5-tunnel.so is not loaded")
        }

        // FIX: 8500 MTU caused PMTUD fragmentation on PPPoE CPE (1460) → video ABR drop; align to Aether 1360
        val shroudlyMtu = 1350
        val ipv6Tun = settings.enableIpv6Tun && !settings.shroudlyIpv4Only
        val desiredTunSig = buildString {
            append("shroudly|").append(shroudlyMtu).append('|').append(ipv6Tun).append('|')
            append(udpRelay).append('|')
            append(settings.splitTunnelMode.name).append('|')
            if (settings.splitTunnelMode != SplitTunnelMode.ALL_APPS) {
                append(settings.selectedApps.sorted().joinToString(","))
            }
        }

        var pfd = tunPfd
        if (tunManager.needsTunRebuild(desiredTunSig)) {
            stopHevTunnelVerified("tun-rebuild")
            currentHevSocksPort = -1
            currentHevTcpOnly = false
            currentHevAuthSig = ""
            runCatching { pfd?.close() }
            tunPfd = null
            pfd = null
        }

        if (pfd == null) {
            val builder = Builder()
                .setSession(sessionLabel)
                .setMtu(shroudlyMtu)
                .addAddress("198.18.0.1", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("198.18.0.2")

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            builder.setConfigureIntent(openAppPendingIntent)

            if (ipv6Tun) {
                builder.addAddress("fc00::1", 128)
                builder.addRoute("::", 0)
            }

            applySplitTunnelToBuilder(builder, settings)

            pfd = builder.establish()
                ?: error("VPN permission not granted or blocked by another Always-On VPN")
            tunPfd = pfd
            currentTunSignature = desiredTunSig
        }
        syncUnderlyingPhysicalNetwork()

        stopHevTunnelVerified("shroudly-start")
        val mappedQuarter = ShroudlyEngineSession.nextMappedQuarterRange()
        val hevConfigFile = File(cacheDir, "hev_shroudly_tunnel.yml")
        hevConfigFile.writeText(
            ShroudlyEngineSession.buildHevYamlForShroudly(
                socksPort = socksPort,
                mtu = shroudlyMtu,
                ipv6Tun = ipv6Tun,
                udpRelay = udpRelay,
                mappedRange = mappedQuarter,
                socksAuth = socksAuth
            )
        )
        val fd = pfd?.fd ?: return Result.failure(IllegalStateException("TUN fd is null"))
        val started = tProxy.TProxyStartService(hevConfigFile.absolutePath, fd)
        if (!started) {
            runCatching { pfd?.close() }
            tunPfd = null
            currentHevSocksPort = -1
            error("hev-socks5-tunnel failed to start")
        }
        currentHevSocksPort = socksPort
        currentHevTcpOnly = !udpRelay
        // Keep the auth signature in lockstep with the Aether path (`ensureTunAndHevConfigured`):
        // it consults `needsHevRestart(port, tcpOnly, authSig)`, so a stale value left behind by
        // this Shroudly start could convince a later Aether switch that HEV already serves the
        // right SOCKS credentials and skip a mandatory restart.
        currentHevAuthSig = socksAuth?.let { "${it.user}:${it.pass}" } ?: ""
    }

    /**
     * Dedicated TUN + `hev-socks5-tunnel` launcher for VLESS topologies:
     * - Clamps the user's `tunMtu` to the WebSocket route envelope (1280 via Aether, 1380 otherwise).
     * - Honors `fakeDnsEnabled`: mapped DNS uses isolated `198.19.0.0/16`; otherwise the configured
     *   `tunnelDns` servers are installed on `tun0` and no mapdns section is emitted.
     */
    internal fun ArenaVpnService.ensureTunAndHevForVless(
        settings: GlobalSettings,
        socksPort: Int,
        socksAuth: ShroudlySocksAuth?,
        chainedWithAether: Boolean,
        sessionLabel: String
    ): Result<Unit> = runCatching {
        if (!TProxyService.ensureLoaded(ArenaNative.resolvedLibraryDir(this))) {
            error("libhev-socks5-tunnel.so is not loaded")
        }

        val vlessMtu = AetherCommandBuilder.computeVlessTunMtu(settings, chainedWithAether)
        val ipv6Tun = settings.enableIpv6Tun && !settings.shroudlyIpv4Only
        val useMapDns = settings.fakeDnsEnabled
        // BUG-2026-142: validated literals only, and IPv6 is excluded when tun0 has no IPv6
        // address. `ipv6Tun` already folds in the IPv4-only pin.
        val configuredDns = AetherCommandBuilder.resolveTunnelDnsServers(
            settings.tunnelDns,
            enableIpv6 = ipv6Tun
        )
        val tunDnsServers = if (useMapDns) listOf("198.18.0.2") else configuredDns
        val desiredTunSig = buildString {
            append("vless|").append(vlessMtu).append('|').append(ipv6Tun).append('|')
            append(useMapDns).append('|')
            if (!useMapDns) append(configuredDns.joinToString(","))
            append('|').append(settings.splitTunnelMode.name).append('|')
            if (settings.splitTunnelMode != SplitTunnelMode.ALL_APPS) {
                append(settings.selectedApps.sorted().joinToString(","))
            }
        }

        var pfd = tunPfd
        if (tunManager.needsTunRebuild(desiredTunSig)) {
            stopHevTunnelVerified("tun-rebuild")
            currentHevSocksPort = -1
            currentHevTcpOnly = false
            currentHevAuthSig = ""
            runCatching { pfd?.close() }
            tunPfd = null
            pfd = null
        }

        if (pfd == null) {
            val builder = Builder()
                .setSession(sessionLabel)
                .setMtu(vlessMtu)
                .addAddress("198.18.0.1", 24)
                .addRoute("0.0.0.0", 0)

            // BUG-2026-142: `resolveTunnelDnsServers` has already guaranteed these are usable
            // literals of an enabled family, so a rejection here is a real fault and must be
            // visible rather than swallowed into a TUN with no resolver at all.
            tunDnsServers.forEach { dnsIp ->
                runCatching { builder.addDnsServer(dnsIp) }.onFailure {
                    ShroudlyLogBuffer.append(
                        "WARN",
                        "[TUN] addDnsServer rejected '$dnsIp': ${it.javaClass.simpleName}"
                    )
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            builder.setConfigureIntent(openAppPendingIntent)

            if (ipv6Tun) {
                builder.addAddress("fc00::1", 128)
                builder.addRoute("::", 0)
            }

            applySplitTunnelToBuilder(builder, settings)

            pfd = builder.establish()
                ?: error("VPN permission not granted or blocked by another Always-On VPN")
            tunPfd = pfd
            currentTunSignature = desiredTunSig
        }
        syncUnderlyingPhysicalNetwork()

        stopHevTunnelVerified("vless-start")
        val hevYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = socksPort,
            mtu = vlessMtu,
            enableIpv6 = ipv6Tun,
            enableMapDns = useMapDns,
            tcpOnlyOverlay = false,
            socksAuth = socksAuth,
            udpRecvBufferSize = 1_048_576,
            udpReadWriteTimeoutMs = 30_000
        )
        val hevConfigFile = File(cacheDir, "hev_vless_tunnel.yml")
        hevConfigFile.writeText(hevYaml)
        val fd = pfd?.fd ?: return Result.failure(IllegalStateException("TUN fd is null"))
        val started = tProxy.TProxyStartService(hevConfigFile.absolutePath, fd)
        if (!started) {
            runCatching { pfd?.close() }
            tunPfd = null
            currentHevSocksPort = -1
            error("hev-socks5-tunnel failed to start for VLESS")
        }
        currentHevSocksPort = socksPort
        currentHevTcpOnly = false
        // Same lockstep requirement as the Shroudly start above: `needsHevRestart` in the
        // Aether path compares this signature, so leaving the previous engine's value here
        // could make an engine switch skip restarting HEV with the new SOCKS credentials.
        currentHevAuthSig = socksAuth?.let { "${it.user}:${it.pass}" } ?: ""
    }

internal data class ConnectedAetherBridge(
        val jobId: Long,
        val socksPort: Int,
        val candidate: ArenaProfile,
        val plan: AetherCommandBuilder.BuiltTunnelPlan,
        val bridgeSettings: GlobalSettings,
        val verifiedEndpoint: String,
        val exitIp: String,
        val exitCountry: String,
        val exitColo: String,
        val verifiedRtt: Long,
        val stepNum: Int,
        val totalSteps: Int,
        val stageBanner: String
    )
