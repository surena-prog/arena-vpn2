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
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.contentOrNull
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

internal suspend fun ArenaVpnService.recoverTunneledVlessSessionInternal(
        generation: Long,
        store: PersistedStore,
        vlessCfg: VlessWsConfig,
        initialBridge: ConnectedAetherBridge,
        initialCleanOverride: String,
        boundFrontPort: Int,
        reservedPorts: Set<Int>,
        listenHost: String,
        requireSocksAuth: Boolean,
        requestedHttpPort: Int,
        directDomainSet: Set<String>,
        vlessAdBlockMatcher: ((String) -> Boolean)?,
        alwaysProtectDirectTcp: (Socket) -> Unit,
        alwaysProtectDirectUdp: (java.net.DatagramSocket) -> Unit,
        vlessWifiGuard: Boolean,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        baseTel: RuntimeTelemetry
    ): RecoveredTunneledVless? {
        val settings = store.settings
        val isFa = settings.language == AppLanguage.PERSIAN
        val upstreamLabel = if (boundFrontPort > 0) "Shroudly + Aether" else "Aether Tunnel"

        suspend fun buildAndVerifyOn(
            bridge: ConnectedAetherBridge,
            cleanEp: String,
            backups: List<String> = emptyList()
        ): RecoveredTunneledVless {
            val sess = VlessWsEngineSession(
                config = vlessCfg,
                shroudlyFrontPort = bridge.socksPort,
                upstreamLabel = upstreamLabel,
                upstreamSocksAuth = socksAuthForActiveEndpoint(bridge.socksPort),
                cleanEndpointOverride = cleanEp,
                backupCleanEndpoints = backups,
                dropQuicOnWs = settings.effectiveVlessDropQuicOnWs(),
                connectTimeoutMs = 6_500,
                protectSocket = null,
                protectDatagramSocket = null,
                bypassDomesticIr = settings.shroudlyBypassDomesticIr,
                directDomains = directDomainSet,
                adBlockMatcher = vlessAdBlockMatcher,
                protectDirectSocket = alwaysProtectDirectTcp,
                protectDirectDatagramSocket = alwaysProtectDirectUdp,
                warmPoolEnabled = settings.vlessWarmPoolEnabled,
                wsObfsPaddingEnabled = settings.vlessWsObfsPaddingEnabled,
                staggeredRaceEnabled = settings.vlessStaggeredRaceEnabled,
                persistentUdpEnabled = settings.vlessPersistentUdpEnabled,
                wifiModemGuardActive = vlessWifiGuard,
                preferIpv6 = settings.effectiveVlessPreferIpv6(),
                allowIpv6Fallback = settings.effectiveVlessAllowIpv6Fallback(),
                networkScope = VlessNetworkScope.current(this)
            )
            val startRes = sess.start(
                listenHost = listenHost,
                preferredPort = settings.socksPort,
                requireSocksAuth = requireSocksAuth,
                reservedPorts = setOfNotNull(boundFrontPort.takeIf { it > 0 }, bridge.socksPort),
                httpProxyPort = requestedHttpPort
            )
            val verifyRes = if (startRes.isSuccess) {
                verifyProvisionalVlessSession(generation, sess)
            } else {
                Result.failure(startRes.exceptionOrNull() ?: IllegalStateException("VLESS bind failed"))
            }
            if (verifyRes.isFailure) sess.stop()
            return RecoveredTunneledVless(sess, startRes, verifyRes, bridge)
        }

        val snap = if (initialBridge.jobId > 0L) readCoreSessionSnapshot(initialBridge.jobId) else null
        val bridgeAlive = initialBridge.jobId <= 0L || (
            snap?.get("job_state")?.jsonPrimitive?.contentOrNull != "done" &&
                mapNativeStage(snap?.get("stage")?.jsonPrimitive?.contentOrNull ?: "") == TunnelPhase.CONNECTED
            )

        if (bridgeAlive && settings.vlessScanPolicy != VlessCleanScanPolicy.MANUAL_ONLY && isGenerationCurrent(generation)) {
            val routeFa = if (boundFrontPort > 0) "زنجیره Shroudly → Aether" else "تانل Aether (${initialBridge.exitColo.ifBlank { "فعال" }})"
            val scannedRes = resolveOrScanOptimalVlessEndpoint(
                generation = generation,
                settings = settings,
                vlessCfg = vlessCfg,
                upstreamSocksPort = initialBridge.socksPort,
                routeLabelFa = routeFa,
                routeLabelEn = upstreamLabel,
                preferredColo = initialBridge.exitColo,
                baseTel = baseTel
            )
            if (!isGenerationCurrent(generation)) return null
            if (scannedRes.bestEndpoint.isNotBlank() && scannedRes.bestEndpoint != initialCleanOverride) {
                val scannedAttempt = buildAndVerifyOn(initialBridge, scannedRes.bestEndpoint, scannedRes.backupEndpoints)
                if (scannedAttempt.verifyResult.isSuccess) return scannedAttempt
            }
        }

        val usedUdpBridge = initialBridge.candidate.protocol in setOf(AetherProtocol.WIREGUARD, AetherProtocol.MASQUE_H3)
        if ((!bridgeAlive || usedUdpBridge) && isGenerationCurrent(generation)) {
            if (initialBridge.verifiedEndpoint.isNotBlank()) {
                val rawEp = initialBridge.verifiedEndpoint.substringBefore(' ').trim()
                if (rawEp.isNotBlank()) {
                    sessionAvoidEndpoints.add(rawEp)
                    NetworkCacheStore.recordFailure(
                        filesDir = filesDir,
                        networkHash = netIdentity.networkHash,
                        endpoint = rawEp,
                        protocol = initialBridge.candidate.protocol
                    )
                }
            }
            ShroudlyLogBuffer.append(
                "WARN",
                "[Aether-Bridge] ${initialBridge.candidate.protocol.badge} bridge stalled under VLESS load; escalating to TCP MASQUE H2 + Fragment"
            )
            publishTelemetry(
                baseTel.copy(
                    phase = TunnelPhase.RECONNECTING,
                    autoPilotStageLabel = if (isFa) {
                        "حامل UDP محدود شد — سوئیچ خودکار تانل میانی به MASQUE H2 (TCP)..."
                    } else {
                        "UDP bridge throttled — switching middle Aether hop to TCP MASQUE H2..."
                    }
                ),
                forceWidgetUpdate = false
            )
            val tcpBridgeRes = startAetherBridgeLeg(
                generation = generation,
                store = store,
                shroudlyFrontPort = boundFrontPort,
                reservedPorts = reservedPorts,
                baseTel = baseTel,
                forceTcpBridge = true
            )
            if (!isGenerationCurrent(generation)) return null
            if (tcpBridgeRes.isSuccess) {
                val tcpBridge = tcpBridgeRes.getOrThrow()
                val savedTunnelEp = settings.effectiveVlessCleanEndpointForContext(viaPreTunnel = true)
                val tcpAttempt = buildAndVerifyOn(tcpBridge, savedTunnelEp)
                if (tcpAttempt.verifyResult.isSuccess || settings.vlessScanPolicy == VlessCleanScanPolicy.MANUAL_ONLY) {
                    if (tcpAttempt.verifyResult.isSuccess) return tcpAttempt
                } else {
                    val routeFa = "تانل TCP Aether (${tcpBridge.exitColo.ifBlank { "H2" }})"
                    val scannedOnTcp = resolveOrScanOptimalVlessEndpoint(
                        generation = generation,
                        settings = settings,
                        vlessCfg = vlessCfg,
                        upstreamSocksPort = tcpBridge.socksPort,
                        routeLabelFa = routeFa,
                        routeLabelEn = upstreamLabel,
                        preferredColo = tcpBridge.exitColo,
                        baseTel = baseTel
                    )
                    if (!isGenerationCurrent(generation)) return null
                    if (scannedOnTcp.bestEndpoint.isNotBlank() && scannedOnTcp.bestEndpoint != savedTunnelEp) {
                        val scannedTcpAttempt = buildAndVerifyOn(tcpBridge, scannedOnTcp.bestEndpoint, scannedOnTcp.backupEndpoints)
                        if (scannedTcpAttempt.verifyResult.isSuccess) return scannedTcpAttempt
                    }
                }
            }
        }

        // Cloudflare WARP -> Cloudflare Worker Hairpin Escalation:
        // When the middle bridge used Cloudflare WARP (`MASQUE_H2` / `H3` / `WG` / `GOOL`) and 0/N
        // VLESS handshakes succeeded through WARP (CF edge blocking WARP-to-Worker hairpin), escalate
        // the middle bridge to a non-Cloudflare carrier (`Geph5` -> `Psiphon`)!
        val usedWarpCarrier = initialBridge.candidate.protocol !in setOf(
            AetherProtocol.GEPH_ONLY,
            AetherProtocol.PSIPHON_ONLY,
            AetherProtocol.TOR_ONLY
        )
        if (usedWarpCarrier && !settings.vlessLabAutoFallbackAether && isGenerationCurrent(generation)) {
            ShroudlyLogBuffer.append(
                "WARN",
                "[Aether-Bridge] VLESS unreachable over Cloudflare WARP carrier (${initialBridge.candidate.protocol.badge}); escalating middle hop to non-Cloudflare Geph5 carrier"
            )
            publishTelemetry(
                baseTel.copy(
                    phase = TunnelPhase.RECONNECTING,
                    autoPilotStageLabel = if (isFa) {
                        "انسداد کلودفلر به کلودفلر (Hairpin) — سوئیچ خودکار تانل میانی به Geph5..."
                    } else {
                        "Cloudflare WARP-to-Worker hairpin detected — switching middle carrier to Geph5..."
                    }
                ),
                forceWidgetUpdate = false
            )
            val nonWarpBridgeRes = startAetherBridgeLeg(
                generation = generation,
                store = store,
                shroudlyFrontPort = boundFrontPort,
                reservedPorts = reservedPorts,
                baseTel = baseTel,
                forceTcpBridge = true,
                forceNonWarpBridge = true
            )
            if (!isGenerationCurrent(generation)) return null
            if (nonWarpBridgeRes.isSuccess) {
                val nonWarpBridge = nonWarpBridgeRes.getOrThrow()
                val savedTunnelEp = settings.effectiveVlessCleanEndpointForContext(viaPreTunnel = true)
                val nonWarpAttempt = buildAndVerifyOn(nonWarpBridge, savedTunnelEp)
                if (nonWarpAttempt.verifyResult.isSuccess || settings.vlessScanPolicy == VlessCleanScanPolicy.MANUAL_ONLY) {
                    return nonWarpAttempt
                }
                val scannedOnNonWarp = resolveOrScanOptimalVlessEndpoint(
                    generation = generation,
                    settings = settings,
                    vlessCfg = vlessCfg,
                    upstreamSocksPort = nonWarpBridge.socksPort,
                    routeLabelFa = "حامل Geph5",
                    routeLabelEn = "Geph5 Carrier",
                    preferredColo = nonWarpBridge.exitColo,
                    baseTel = baseTel
                )
                if (!isGenerationCurrent(generation)) return null
                if (scannedOnNonWarp.bestEndpoint.isNotBlank()) {
                    return buildAndVerifyOn(nonWarpBridge, scannedOnNonWarp.bestEndpoint, scannedOnNonWarp.backupEndpoints)
                }
                return nonWarpAttempt
            }
        }
        return null
    }
