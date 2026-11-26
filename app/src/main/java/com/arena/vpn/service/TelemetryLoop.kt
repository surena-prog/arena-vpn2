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

internal suspend fun ArenaVpnService.runTelemetryLoopInternal(
        generation: Long,
        jobId: Long,
        baseProfile: ArenaProfile,
        displayProfileId: String,
        displayProfileName: String,
        isSyntheticChainProfile: Boolean,
        effectiveEngineMode: CoreEngineMode,
        wantsShroudlyFrontEnd: Boolean,
        boundFrontPort: Int,
        activeCandidate: ArenaProfile,
        settings: GlobalSettings,
        plan: AetherCommandBuilder.BuiltTunnelPlan,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        diagnosis: NetworkDiagnosisResult?,
        stepNum: Int,
        totalSteps: Int,
        stepBanner: String,
        sessionStartedMs: Long,
        gephSession: GephRelaySession? = null
    ) {
        var prevUp = 0L
        var prevDown = 0L
        var prevTickMs = System.currentTimeMillis()
        var connectedSinceMs = sessionStartedMs
        var autoProbedExit = false
        var autoRanLeakCheck = false
        var savedVerifiedEndpoint = false
        var lastPersistedHopSig = ""
        var lastWidgetRefreshMs = 0L
        var prevPhase = currentTelemetry.phase
        var lastHealthSummaryMs = 0L

        // `BUG-2026-254`: arming the guardian here is what makes this loop's death *observable*.
        // If the body below throws, this coroutine ends and no watchdog remains; before the
        // guardian existed, the TUN would keep black-holing traffic behind a CONNECTED badge
        // until the user restarted the app.
        runCatching { monitorLoopGuardian.armForSession("aether-or-vless job=$jobId") }

        // P1-04: Silent Blackhole Watchdog state
        val watchdog = AutoPilotSupervisor.SilentBlackholeTracker()
        var watchdogProbeInFlight = false

        suspend fun isSessionStillCurrent(): Boolean {
            if (!isGenerationCurrent(generation)) return false
            if (jobId > 0L && activeJobId != jobId) return false
            if (gephSession != null && activeGephSession !== gephSession) return false
            return jobId > 0L || gephSession != null
        }

        while (isSessionStillCurrent()) {
            runCatching { monitorLoopGuardian.recordHeartbeat() }
            val tickPlan = StandbyPowerController.computeTickPlan(
                isScreenInteractive = isDeviceInteractive(),
                isPowerSaveMode = systemWatchers.powerSaveActive,
                deadTunnelWatchdogEnabled = settings.deadTunnelWatchdog,
                dataSaverEnabled = settings.dataSaverEnabled
            )
            val nativeTel = if (jobId > 0L) readCoreSessionSnapshot(jobId) else null
            val aetherDone = jobId > 0L && nativeTel?.get("job_state")?.jsonPrimitive?.contentOrNull == "done"
            val gephSnap = gephSession?.snapshot()
            val gephDied = gephSession != null && !gephSession.isRunning

            if (aetherDone || gephDied) {
                val err = when {
                    aetherDone -> nativeTel?.get("job_error")?.jsonPrimitive?.contentOrNull.orEmpty()
                    gephDied -> gephSnap?.lastError.orEmpty().ifBlank { "Geph5 relay exited unexpectedly" }
                    else -> ""
                }
                val ok = if (aetherDone) {
                    (nativeTel?.get("job_ok")?.jsonPrimitive?.booleanOrNull ?: err.isEmpty()) && !gephDied
                } else {
                    false
                }

                // If unexpected runtime drop while watchdog/autopilot is enabled, self-heal automatically!
                if (!ok && err != "cancelled" && settings.deadTunnelWatchdog && sessionAutoRecoveries < 4) {
                    val deadEp = currentTelemetry.activeEndpoint.substringBefore(" →").trim()
                    if (deadEp.isNotBlank() && jobId > 0L) {
                        sessionAvoidEndpoints.add(deadEp)
                        NetworkCacheStore.recordFailure(
                            filesDir = filesDir,
                            networkHash = netIdentity.networkHash,
                            endpoint = deadEp,
                            protocol = activeCandidate.protocol
                        )
                    }
                    sessionAutoRecoveries++
                    launchFreshConnectSession(
                        explicitProfileId = if (isSyntheticChainProfile) null else baseProfile.id,
                        explicitEngineMode = effectiveEngineMode,
                        keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                    return
                }

                lifecycleMutex.withLock {
                    stopTunnelResourcesOnly(closeTun = true)
                }
                val finalPhase = if (!ok && err.isNotBlank() && err != "cancelled") {
                    TunnelPhase.ERROR
                } else {
                    TunnelPhase.DISCONNECTED
                }
                publishTelemetry(
                    RuntimeTelemetry(
                        phase = finalPhase,
                        activeProfileId = displayProfileId,
                        activeProfileName = displayProfileName,
                        protocolSummary = activeCandidate.summaryBadge(),
                        engineMode = effectiveEngineMode,
                        shroudlyChainMode = settings.shroudlyChainMode,
                        shroudlyFrontEndActive = wantsShroudlyFrontEnd,
                        networkLabel = netIdentity.displayLabel,
                        diagnosis = diagnosis,
                        lastError = if (finalPhase == TunnelPhase.ERROR) err else ""
                    ),
                    forceWidgetUpdate = true
                )
                stopForegroundCompat()
                stopSelf()
                return
            }

            gephSession?.setStandbyMode(tickPlan.isStandby)
            // `BUG-2026-256`: this flag was computed on every tick and never consumed.
            activeShroudlySession?.setWarmProbesPaused(tickPlan.pauseDohWarmProbes)
            if (tickPlan.pollC11Stats) {
                activeShroudlySession?.requestStatsTick()
            }

            val rawStage = when {
                jobId > 0L -> nativeTel?.get("stage")?.jsonPrimitive?.contentOrNull ?: "connected"
                gephSnap != null -> if (gephSnap.connected) "connected" else gephSnap.phase.ifBlank { "starting_geph" }
                else -> "connected"
            }
            val mappedPhase = mapNativeStage(rawStage)

            if (mappedPhase == TunnelPhase.CONNECTED && connectedSinceMs == 0L) {
                connectedSinceMs = System.currentTimeMillis()
            }

            val aetherUp = nativeTel?.get("up_bytes")?.jsonPrimitive?.longOrNull ?: 0L
            val aetherDown = nativeTel?.get("down_bytes")?.jsonPrimitive?.longOrNull ?: 0L
            val gephUp = gephSnap?.upBytes ?: 0L
            val gephDown = gephSnap?.downBytes ?: 0L
            val vlessBridgeUp = activeVlessSession?.bytesUp?.get() ?: 0L
            val vlessBridgeDown = activeVlessSession?.bytesDown?.get() ?: 0L

            var tunUp = 0L
            var tunDown = 0L
            if (settings.vpnMode == VpnRunMode.TUN_VPN && tunPfd != null && tProxy.TProxyIsRunning()) {
                val stats = tProxy.TProxyGetStats()
                if (stats.size >= 4) {
                    tunUp = stats[1].coerceAtLeast(0L)
                    tunDown = stats[3].coerceAtLeast(0L)
                }
            }

            val totalUp = maxOf(aetherUp, gephUp, vlessBridgeUp, tunUp)
            val totalDown = maxOf(aetherDown, gephDown, vlessBridgeDown, tunDown)
            val nowMs = System.currentTimeMillis()
            val upDelta = (totalUp - prevUp).coerceAtLeast(0L)
            val downDelta = (totalDown - prevDown).coerceAtLeast(0L)
            val dtSec = ((nowMs - prevTickMs).coerceAtLeast(250L)) / 1000.0
            val upSpeed = (upDelta / dtSec).toLong()
            val downSpeed = (downDelta / dtSec).toLong()
            prevUp = totalUp
            prevDown = totalDown
            prevTickMs = nowMs

            val uptimeSecs = ((nowMs - connectedSinceMs) / 1000L).coerceAtLeast(0L)

            val endpoint = nativeTel?.get("active_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
            val outerEndpoint = nativeTel?.get("outer_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
            val innerEndpoint = nativeTel?.get("inner_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
            val aetherDisplayEp = if (outerEndpoint.isNotBlank() && innerEndpoint.isNotBlank()) {
                "$outerEndpoint → $innerEndpoint"
            } else {
                endpoint
            }
            val gephEp = gephSnap?.exitRelay?.ifBlank { gephSnap.bridgeAddr }.orEmpty()
            val displayEndpoint = when {
                jobId <= 0L -> gephEp.ifBlank { currentTelemetry.activeEndpoint }
                activeCandidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL ->
                    listOf(aetherDisplayEp, gephEp.ifBlank { "Geph5" }).filter { it.isNotBlank() }.joinToString(" → ")
                activeCandidate.gephChainMode == GephChainMode.REVERSE_OUTSIDE_TUNNEL ->
                    listOf(gephEp.ifBlank { "Geph5" }, aetherDisplayEp).filter { it.isNotBlank() }.joinToString(" → ")
                else -> aetherDisplayEp
            }

            val isGephOuterExit = gephSnap != null &&
                (jobId <= 0L || activeCandidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL)
            val exitIp = if (isGephOuterExit) {
                currentTelemetry.exitIp
            } else {
                nativeTel?.get("exit_ip")?.jsonPrimitive?.contentOrNull.orEmpty()
                    .ifBlank { currentTelemetry.exitIp }
            }
            val exitCountry = if (isGephOuterExit) {
                gephSnap?.exitCountry.orEmpty().ifBlank { currentTelemetry.exitCountry }
            } else {
                nativeTel?.get("exit_country")?.jsonPrimitive?.contentOrNull.orEmpty()
                    .ifBlank { currentTelemetry.exitCountry }
            }
            val exitColo = if (isGephOuterExit) {
                currentTelemetry.exitColo
            } else {
                nativeTel?.get("exit_colo")?.jsonPrimitive?.contentOrNull.orEmpty()
            }
            val rttMs = latestWarmProbeRttMs.takeIf { it > 0L }
                ?: (if (isGephOuterExit) gephSnap?.rttMs else null)?.takeIf { it > 0L }
                ?: (nativeTel?.get("rtt_ms")?.jsonPrimitive?.longOrNull ?: 0L)
            val warpOn = if (isGephOuterExit) {
                false
            } else {
                nativeTel?.get("warp_on")?.jsonPrimitive?.booleanOrNull ?: false
            }
            val lastErr = nativeTel?.get("last_error")?.jsonPrimitive?.contentOrNull.orEmpty()
                .ifBlank { gephSnap?.lastError.orEmpty() }

            // Refresh Per-ISP cache & profile gateway(s) once exit RTT & endpoint(s) are confirmed
            val hopSig = "$endpoint|$outerEndpoint|$innerEndpoint"
            if (jobId > 0L && mappedPhase == TunnelPhase.CONNECTED && endpoint.isNotBlank()) {
                if (!savedVerifiedEndpoint && rttMs > 0L) {
                    savedVerifiedEndpoint = true
                    if (settings.perIspCacheEnabled && !activeCandidate.protocol.usesStandaloneOverlay &&
                        activeCandidate.torChainMode == TorChainMode.OFF &&
                        activeCandidate.psiphonChainMode == PsiphonChainMode.OFF &&
                        activeCandidate.gephChainMode == GephChainMode.OFF) {
                        NetworkCacheStore.recordSuccess(
                            filesDir = filesDir,
                            identity = netIdentity,
                            endpoint = endpoint,
                            protocol = activeCandidate.protocol,
                            rttMs = rttMs
                        )
                    }
                }
                if (!isSyntheticChainProfile && hopSig != lastPersistedHopSig) {
                    lastPersistedHopSig = hopSig
                    persistVerifiedGatewayToProfile(
                        baseProfile = baseProfile,
                        activeCandidate = activeCandidate,
                        endpoint = endpoint,
                        outerHop = outerEndpoint,
                        innerHop = innerEndpoint
                    )
                }
            }

            val shroudlySnap = activeShroudlySession?.latestStats
            val totalAdsBlocked = (shroudlySnap?.adBlocked ?: 0L) + (gephSnap?.adsBlocked ?: 0L)
            val updated = RuntimeTelemetry(
                phase = mappedPhase,
                activeProfileId = displayProfileId,
                activeProfileName = displayProfileName,
                protocolSummary = activeCandidate.summaryBadge(),
                vpnMode = settings.vpnMode,
                socksListen = plan.primarySocksListen,
                httpListen = plan.httpProxyListen,
                activeEndpoint = displayEndpoint,
                exitIp = exitIp,
                exitCountry = exitCountry,
                exitColo = exitColo,
                rttMs = rttMs,
                warpEnabled = warpOn,
                connectedAtEpochMs = connectedSinceMs,
                uptimeSecs = uptimeSecs,
                upBytes = totalUp,
                downBytes = totalDown,
                upSpeedBps = upSpeed,
                downSpeedBps = downSpeed,
                lastError = lastErr,
                autoPilotActive = settings.autoPilotEnabled || totalSteps > 1,
                autoPilotStep = stepNum,
                autoPilotTotalSteps = totalSteps,
                autoPilotStageLabel = stepBanner,
                autoRecoveriesCount = sessionAutoRecoveries,
                networkLabel = activeNetworkLabel.ifBlank { netIdentity.displayLabel },
                diagnosis = diagnosis,
                engineMode = effectiveEngineMode,
                shroudlyChainMode = settings.shroudlyChainMode,
                shroudlyFrontEndActive = wantsShroudlyFrontEnd,
                shroudlyFrontPort = boundFrontPort,
                shroudlyDesyncCount = shroudlySnap?.desyncApplied ?: 0L,
                shroudlyLearnedHosts = activeShroudlySession?.learnedCount() ?: 0,
                shroudlyAdsBlocked = totalAdsBlocked,
                shroudlyAdBlockRules = shroudlySnap?.adBlockRules?.takeIf { it > 0L }
                    ?: ShroudlyAdBlocker.verifiedEntryCount(this),
                shroudlyActiveDns = activeShroudlySession?.activeDnsSummary().orEmpty(),
                leakReport = currentTelemetry.leakReport
            )

            val phaseChanged = mappedPhase != prevPhase
            prevPhase = mappedPhase
            val shouldUpdateWidgets = phaseChanged ||
                (!tickPlan.isStandby && nowMs - lastWidgetRefreshMs >= tickPlan.widgetRefreshIntervalMs)
            if (shouldUpdateWidgets) {
                lastWidgetRefreshMs = nowMs
            }

            publishTelemetry(updated, forceWidgetUpdate = shouldUpdateWidgets)
            updateForegroundNotification(updated)

            // Automatically probe exit IP / country / true warm 1-RTT ping once right after tunnel becomes CONNECTED
            if (mappedPhase == TunnelPhase.CONNECTED && !autoProbedExit) {
                autoProbedExit = true
                serviceScope.launch {
                    delay(600L)
                    if (isSessionStillCurrent()) {
                        runExitProbe(silent = true)
                    }
                }
            }

            // P3-03: Asynchronous Post-Connect DNS / IPv4 / IPv6 Leak Self-Test (zero connect-time penalty)
            if (mappedPhase == TunnelPhase.CONNECTED && !autoRanLeakCheck && settings.autoLeakTestOnConnect) {
                autoRanLeakCheck = true
                serviceScope.launch {
                    delay(950L)
                    if (isSessionStillCurrent()) {
                        runTunnelLeakSelfTest(expectedGeneration = generation, manualTrigger = false)
                    }
                }
            }

            // P1-04: Silent Blackhole Watchdog check (zero battery cost when idle!)
            if (settings.deadTunnelWatchdog && !watchdogProbeInFlight) {
                val action = watchdog.onTick(
                    isConnected = mappedPhase == TunnelPhase.CONNECTED,
                    connectedDurationMs = nowMs - connectedSinceMs,
                    upDeltaBytes = upDelta,
                    downDeltaBytes = downDelta,
                    nowMs = nowMs
                )
                if (action == AutoPilotSupervisor.WatchdogAction.RECOVERY_EXHAUSTED) {
                    // `BUG-2026-254`: the fast recovery budget is gone, but the path is still
                    // asymmetric (apps sending, nothing returning). The old code fell through to
                    // "do nothing", which left the UI on CONNECTED over a black hole until the
                    // user force-stopped the app. Instead: say it out loud, and let the slow
                    // loop keep trying with a long, capped backoff.
                    ShroudlyLogBuffer.append(
                        "WARN",
                        "[Watchdog] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.MONITOR_LOOP_LOST} " +
                            "recovery budget exhausted (${watchdog.consecutiveRecoveries}) with traffic still " +
                            "one-way; escalating to slow retry instead of silently reporting CONNECTED"
                    )
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.appendRaw(
                        "WARN",
                        "[Watchdog] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.MONITOR_LOOP_LOST} " +
                            "burst-recovers exhausted; slow retry armed"
                    )
                    watchdog.armSlowRetry(System.currentTimeMillis())
                }
                if (watchdog.isSlowRetryArmed &&
                    watchdog.consumeSlowRetryIfDue(System.currentTimeMillis()) &&
                    isSessionStillCurrent()
                ) {
                    // The path has been one-way for long enough that the fast ladder gave up.
                    // Rebuild the session on a fresh endpoint instead of staying wedged; the
                    // interval doubles so a permanently dead route costs minutes, not seconds.
                    sessionAutoRecoveries++
                    launchFreshConnectSession(
                        explicitProfileId = if (isSyntheticChainProfile) null else baseProfile.id,
                        explicitEngineMode = effectiveEngineMode,
                        keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                    return
                }
                if (action == AutoPilotSupervisor.WatchdogAction.VERIFY_WITH_PROBE) {
                    watchdogProbeInFlight = true
                    val downBeforeProbe = totalDown
                    serviceScope.launch {
                        try {
                            val gephAuth = gephSession?.takeIf { plan.tunTargetSocksPort == it.boundSocksPort }?.sessionAuth
                            val probeOk = if (gephAuth != null) {
                                withContext(Dispatchers.IO) {
                                    probeLocalSocksExit(plan.tunTargetSocksPort, gephAuth, timeoutMs = 4500).isSuccess
                                }
                            } else {
                                val probeRaw = ArenaNative.nativeProbeExit("127.0.0.1:${plan.tunTargetSocksPort}")
                                parseJsonObj(probeRaw)?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
                            }
                            val trafficArrivedDuringProbe = (currentTelemetry.downBytes - downBeforeProbe) >= 1_024L
                            val checkNow = System.currentTimeMillis()
                            if (probeOk || trafficArrivedDuringProbe) {
                                watchdog.onProbeSucceeded(checkNow)
                            } else if (isSessionStillCurrent()) {
                                // Confirmed silent ISP blackhole! Evict dead endpoint & soft-rebind without dropping TUN
                                watchdog.onRecoveryTriggered(checkNow)
                                if (endpoint.isNotBlank() && jobId > 0L) {
                                    sessionAvoidEndpoints.add(endpoint)
                                    NetworkCacheStore.recordFailure(
                                        filesDir = filesDir,
                                        networkHash = netIdentity.networkHash,
                                        endpoint = endpoint,
                                        nowMs = checkNow,
                                        protocol = activeCandidate.protocol
                                    )
                                }
                                sessionAutoRecoveries++
                                launchFreshConnectSession(
                                    explicitProfileId = if (isSyntheticChainProfile) null else baseProfile.id,
                                    explicitEngineMode = effectiveEngineMode,
                                    keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                                    isWatchdogSoftRebind = true
                                )
                            }
                        } finally {
                            watchdogProbeInFlight = false
                        }
                    }
                }
            }

            // Whole-project health summary every ~60s when connected and not in standby
            if (!tickPlan.isStandby && mappedPhase == TunnelPhase.CONNECTED && nowMs - lastHealthSummaryMs >= 60_000L) {
                lastHealthSummaryMs = nowMs
                val summary = com.arena.vpn.diagnostics.HealthPing.formatForLog()
                com.arena.vpn.shroudly.ShroudlyLogBuffer.append("INFO", "[HEALTH] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.HEALTH_SUMMARY} $summary")
                com.arena.vpn.diagnostics.ArenaFlightRecorder.recordHealthSummary(nowMs)
            }

            awaitNextTelemetryTick(tickPlan.loopDelayMs)
        }
        runCatching { monitorLoopGuardian.disarm() }
    }
