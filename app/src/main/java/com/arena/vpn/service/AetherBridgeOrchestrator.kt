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

internal suspend fun ArenaVpnService.startAetherBridgeLegInternal(
        generation: Long,
        store: PersistedStore,
        shroudlyFrontPort: Int,
        reservedPorts: Set<Int>,
        baseTel: RuntimeTelemetry,
        forceTcpBridge: Boolean = false,
        forceNonWarpBridge: Boolean = false
    ): Result<ConnectedAetherBridge> {
        val initRes = initNativeEngine()
        if (initRes.isFailure) {
            return Result.failure(initRes.exceptionOrNull() ?: IllegalStateException("Aether core unavailable"))
        }
        val settings = store.settings
        val activeProf = ArenaRepository.resolveActiveProfile(store)
        val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(this)
        val bridgeWifiGuard = isWifiModemGuardActive(settings, netIdentity)
        val cachedSlot = NetworkCacheStore.slotFor(filesDir, netIdentity)
        val sensedStack = if (settings.smartNetworkSenseEnabled) {
            SmartNetworkSense.applyTo(
                settings = settings,
                sense = cachedSlot?.lastSense ?: latestNetworkSense,
                isWifi = netIdentity.isWifi
            ).aetherIpStack
        } else {
            IpStackMode.AUTO
        }
        val steps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = activeProf,
            shroudlyFrontPort = shroudlyFrontPort,
            cachedSlot = cachedSlot,
            avoidEndpoints = HashSet(sessionAvoidEndpoints),
            wifiModemGuard = bridgeWifiGuard,
            preferTcpMasqueFirst = !netIdentity.isWifi || forceTcpBridge,
            excludeUdpCarriers = forceTcpBridge,
            useSmartIpStack = settings.smartNetworkSenseEnabled,
            sensedAetherIpStack = sensedStack,
            excludeWarpCarriers = forceNonWarpBridge
        )

        val bridgePort = runCatching {
            repeat(16) {
                val p = java.net.ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
                if (p !in reservedPorts && p != shroudlyFrontPort) return@runCatching p
            }
            0
        }.getOrDefault(0)
        if (bridgePort <= 0) {
            return Result.failure(IllegalStateException("Could not allocate local Aether bridge port"))
        }

        val bridgeSettings = settings.copy(
            socksPort = bridgePort,
            httpProxyEnabled = false,
            allowLanShare = false
        )
        var lastErr = "Aether tunnel failed to connect"
        val totalSteps = steps.size

        // `BUG-2026-252`: the bridge ladder is a heavy probe (it dials every cascade step), so it
        // stays behind the governor — but the governor is now bounded. A refused permit returns
        // `null`, which must be turned into a real failure instead of an NPE at `!!`.
        val governed = ModemConcurrencyLimiter.withPermit(bridgeWifiGuard) {
            for ((index, step) in steps.withIndex()) {
            if (!isGenerationCurrent(generation)) {
                return@withPermit Result.failure(CancellationException())
            }
            val stepNum = index + 1
            val banner = step.label(settings.language)
            publishTelemetry(
                baseTel.copy(
                    autoPilotActive = totalSteps > 1,
                    autoPilotStep = stepNum,
                    autoPilotTotalSteps = totalSteps,
                    autoPilotStageLabel = banner
                ),
                forceWidgetUpdate = false
            )
            lifecycleMutex.withLock { stopAetherAndGephJobsOnly() }
            waitForPortRelease(bridgePort, maxWaitMs = 250L)

            val plan = AetherCommandBuilder.build(
                profile = step.candidateProfile,
                settings = bridgeSettings,
                filesDir = filesDir,
                nativeLibDir = applicationInfo.nativeLibraryDir,
                wifiModemGuard = bridgeWifiGuard
            )

            if (step.candidateProfile.protocol == AetherProtocol.GEPH_ONLY) {
                val gephBridgeRes = spawnAndAwaitGephSession(
                    generation = generation,
                    profile = ShroudlyChainPlanner.carrierProfile(step.candidateProfile),
                    settings = bridgeSettings,
                    listenHost = "127.0.0.1",
                    preferredPort = bridgePort,
                    httpProxyPort = 0,
                    upstreamSocks5 = step.candidateProfile.upstreamProxy,
                    enableEdgeRouting = false, // transport carrier: no endpoint-domain bypass/filter wrapper
                    requireSocksAuth = false,
                    timeoutMs = step.connectBudgetMs.coerceIn(15_000L, 50_000L),
                    progressBaseTel = baseTel.copy(
                        autoPilotActive = totalSteps > 1,
                        autoPilotStep = stepNum,
                        autoPilotTotalSteps = totalSteps,
                        autoPilotStageLabel = banner
                    )
                )
                if (!isGenerationCurrent(generation)) {
                    return@withPermit Result.failure(CancellationException())
                }
                if (gephBridgeRes.isSuccess) {
                    val (gephBridge, gephSnap) = gephBridgeRes.getOrThrow()
                    activeGephSession = gephBridge
                    val verifiedEp = gephSnap.exitRelay.ifBlank { gephSnap.bridgeAddr.ifBlank { "Geph5 Sosistab3" } }
                    val gephPlan = plan.copy(
                        primarySocksListen = "127.0.0.1:${gephBridge.boundSocksPort}",
                        tunTargetSocksPort = gephBridge.boundSocksPort,
                        exitIsTcpOnlyOverlay = false
                    )
                    ShroudlyLogBuffer.append(
                        "INFO",
                        "[Geph5-Bridge] Connected on 127.0.0.1:${gephBridge.boundSocksPort} via $verifiedEp (${step.id})"
                    )
                    return@withPermit Result.success(
                        ConnectedAetherBridge(
                            jobId = -1L,
                            socksPort = gephBridge.boundSocksPort,
                            candidate = step.candidateProfile,
                            plan = gephPlan,
                            bridgeSettings = bridgeSettings,
                            verifiedEndpoint = verifiedEp,
                            exitIp = "",
                            exitCountry = gephSnap.exitCountry,
                            exitColo = "",
                            verifiedRtt = gephSnap.rttMs,
                            stepNum = stepNum,
                            totalSteps = totalSteps,
                            stageBanner = banner
                        )
                    )
                } else {
                    lastErr = gephBridgeRes.exceptionOrNull()?.message ?: lastErr
                    lifecycleMutex.withLock { stopGephSessionOnly() }
                    if (bridgeWifiGuard && index < steps.lastIndex && isGenerationCurrent(generation)) {
                        delay(1200L)
                    }
                    continue
                }
            }

            val provisionRes = ensureWarpIdentitiesProvisioned(
                generation = generation,
                profile = step.candidateProfile,
                settings = bridgeSettings,
                baseTel = baseTel
            )
            if (!isGenerationCurrent(generation)) {
                return@withPermit Result.failure(CancellationException("Bridge start superseded"))
            }
            if (provisionRes.isFailure) {
                lastErr = provisionRes.exceptionOrNull()?.message ?: lastErr
            }

            val startCoreRes = startTrackedSessionCoreJob(plan.argsJson, generation)
            if (startCoreRes.isFailure) {
                if (!isGenerationCurrent(generation)) {
                    return@withPermit Result.failure(
                        startCoreRes.exceptionOrNull() ?: CancellationException("Bridge start superseded")
                    )
                }
                lastErr = startCoreRes.exceptionOrNull()?.message ?: lastErr
                continue
            }
            val jobId = startCoreRes.getOrThrow()

            var deadline = System.currentTimeMillis() + step.connectBudgetMs
            var extendedForLiveCandidates = false
            var prevPhase: TunnelPhase? = null
            var prevEp = ""

            while (System.currentTimeMillis() < deadline && isGenerationCurrent(generation)) {
                val snap = readCoreSessionSnapshot(jobId)
                if (snap?.get("job_state")?.jsonPrimitive?.contentOrNull == "done") {
                    lastErr = snap["job_error"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: lastErr
                    if (lastErr.contains("400")) com.arena.vpn.diagnostics.HealthPing.recordLease400()
                    ArenaNative.nativeFreeJob(jobId)
                    aetherSessionManager.clearIf(jobId)
                    break
                }

                val stage = snap?.get("stage")?.jsonPrimitive?.contentOrNull ?: "scanning"
                val ep = snap?.get("active_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                val outerEp = snap?.get("outer_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                val innerEp = snap?.get("inner_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                val displayEp = if (outerEp.isNotBlank() && innerEp.isNotBlank()) "$outerEp → $innerEp" else ep
                val candidatesFound = snap?.get("candidates_found")?.jsonPrimitive?.intOrNull ?: 0
                if (candidatesFound > 500) {
                    com.arena.vpn.diagnostics.HealthPing.recordTurboRescan(candidatesFound)
                    if (candidatesFound >= 300) {
                        com.arena.vpn.diagnostics.HealthPing.recordTurboGuard()
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTurboGuard(
                            origCandidates = candidatesFound, cappedCandidates = 300, concurrency = 1, budgetMs = 12_000L
                        )
                    }
                }
                val snapErr = snap?.get("last_error")?.jsonPrimitive?.contentOrNull.orEmpty()
                if (snapErr.isNotBlank()) lastErr = snapErr

                // Never cut Aether off mid-selection once clean endpoints are discovered!
                val isLockedOrCachedStep = step.cachedEndpointUsed.isNotBlank() || step.candidateProfile.lockPeerNoRescan
                if (!extendedForLiveCandidates &&
                    (candidatesFound > 0 || (ep.isNotBlank() && !isLockedOrCachedStep)) &&
                    (deadline - System.currentTimeMillis()) < 26_000L
                ) {
                    extendedForLiveCandidates = true
                    deadline = System.currentTimeMillis() + 26_000L
                }

                val mappedPhase = mapNativeStage(stage)
                if (mappedPhase == TunnelPhase.CONNECTED && isLocalPortListening(plan.tunTargetSocksPort)) {
                    val exitIp = snap?.get("exit_ip")?.jsonPrimitive?.contentOrNull.orEmpty()
                    val exitCc = snap?.get("exit_country")?.jsonPrimitive?.contentOrNull.orEmpty()
                    val exitColo = snap?.get("exit_colo")?.jsonPrimitive?.contentOrNull.orEmpty()
                    val rtt = snap?.get("rtt_ms")?.jsonPrimitive?.longOrNull ?: 0L
                    val verifiedEp = displayEp.ifBlank { step.cachedEndpointUsed }

                    if (settings.perIspCacheEnabled && verifiedEp.isNotBlank() &&
                        !step.candidateProfile.protocol.usesStandaloneOverlay &&
                        step.candidateProfile.torChainMode == TorChainMode.OFF &&
                        step.candidateProfile.psiphonChainMode == PsiphonChainMode.OFF &&
                        step.candidateProfile.gephChainMode == GephChainMode.OFF) {
                        NetworkCacheStore.recordSuccess(
                            filesDir = filesDir,
                            identity = netIdentity,
                            endpoint = ep.ifBlank { step.cachedEndpointUsed },
                            protocol = step.candidateProfile.protocol,
                            rttMs = rtt
                        )
                    }

                    ShroudlyLogBuffer.append(
                        "INFO",
                        "[Aether-Bridge] Connected on 127.0.0.1:${plan.tunTargetSocksPort} via $verifiedEp (${step.id})"
                    )
                    return@withPermit Result.success(
                        ConnectedAetherBridge(
                            jobId = jobId,
                            socksPort = plan.tunTargetSocksPort,
                            candidate = step.candidateProfile,
                            plan = plan,
                            bridgeSettings = bridgeSettings,
                            verifiedEndpoint = verifiedEp,
                            exitIp = exitIp,
                            exitCountry = exitCc,
                            exitColo = exitColo,
                            verifiedRtt = rtt,
                            stepNum = stepNum,
                            totalSteps = totalSteps,
                            stageBanner = banner
                        )
                    )
                } else if (mappedPhase != prevPhase || displayEp != prevEp) {
                    prevPhase = mappedPhase
                    prevEp = displayEp
                    publishTelemetry(
                        baseTel.copy(
                            phase = mappedPhase,
                            activeEndpoint = displayEp,
                            autoPilotActive = totalSteps > 1,
                            autoPilotStep = stepNum,
                            autoPilotTotalSteps = totalSteps,
                            autoPilotStageLabel = banner
                        ),
                        forceWidgetUpdate = false
                    )
                }
                delay(140L)
            }

            if (!isGenerationCurrent(generation)) {
                reapOwnedJobIfStillPresent(jobId)
                return@withPermit Result.failure(CancellationException("Bridge leg superseded"))
            }

            if (step.cachedEndpointUsed.isNotBlank()) {
                sessionAvoidEndpoints.add(step.cachedEndpointUsed)
                NetworkCacheStore.recordFailure(
                    filesDir = filesDir,
                    networkHash = netIdentity.networkHash,
                    endpoint = step.cachedEndpointUsed,
                    protocol = step.candidateProfile.protocol
                )
            }
            lifecycleMutex.withLock { stopAetherAndGephJobsOnly() }
            if (bridgeWifiGuard && index < steps.lastIndex && isGenerationCurrent(generation)) {
                delay(1200L)
            }
            }
            return@withPermit Result.failure(IllegalStateException(lastErr))
        }
        return governed ?: Result.failure(
            IllegalStateException(
                "Aether bridge skipped: modem-heavy probe permit unavailable for " +
                    "${ModemConcurrencyLimiter.PERMIT_WAIT_TIMEOUT_MS / 1000}s"
            )
        )
    }

    internal data class RecoveredTunneledVless(
        val session: VlessWsEngineSession,
        val startResult: Result<Int>,
        val verifyResult: Result<Long>,
        val bridge: ConnectedAetherBridge
    )