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

internal suspend fun ArenaVpnService.runShroudlyTelemetryLoopInternal(
        generation: Long,
        session: ShroudlyEngineSession,
        settings: GlobalSettings,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        summaryBadge: String,
        socksListenLabel: String,
        httpListenLabel: String,
        sessionStartedMs: Long
    ) {
        val isFa = settings.language == AppLanguage.PERSIAN
        var prevUp = 0L
        var prevDown = 0L
        var prevTickMs = System.currentTimeMillis()
        var lastWidgetRefreshMs = 0L
        var lastHealthSummaryMs = 0L
        var probedDirectExit = false
        var autoRanLeakCheck = false
        val stallMonitor = ShroudlyDirectStallMonitor()
        runCatching { monitorLoopGuardian.armForSession("shroudly-direct") }

        while (isGenerationCurrent(generation) && activeShroudlySession === session) {
            runCatching { monitorLoopGuardian.recordHeartbeat() }
            if (!session.isRunning) {
                // A replaced/stopped service must not be resurrected by its old monitor.
                val sessionCurrent = isGenerationCurrent(generation) && activeShroudlySession === session
                if (!sessionCurrent) return
                if (AutoPilotSupervisor.shouldRecoverStoppedDirectEngine(
                        watchdogEnabled = settings.deadTunnelWatchdog,
                        sessionCurrent = sessionCurrent,
                        engineRunning = session.isRunning,
                        recoveries = sessionAutoRecoveries
                    )) {
                    sessionAutoRecoveries++
                    ShroudlyLogBuffer.append("WARN",
                        "[Direct watchdog] Engine stopped; restart attempt $sessionAutoRecoveries/2 (not a silent-traffic diagnosis)")
                    launchFreshConnectSession(
                        explicitProfileId = null,
                        explicitEngineMode = CoreEngineMode.SHROUDLY_DIRECT,
                        keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                    return
                }
                val err = session.lastError
                lifecycleMutex.withLock { stopTunnelResourcesOnly(closeTun = true) }
                activeNetworkHash = ""
                activeNetworkLabel = ""
                publishTelemetry(
                    RuntimeTelemetry(
                        phase = if (err.isNotBlank()) TunnelPhase.ERROR else TunnelPhase.DISCONNECTED,
                        engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                        protocolSummary = summaryBadge,
                        networkLabel = activeNetworkLabel.ifBlank { netIdentity.displayLabel },
                        lastError = err
                    ),
                    forceWidgetUpdate = true
                )
                stopForegroundCompat()
                stopSelf()
                return
            }

            val tickPlan = StandbyPowerController.computeTickPlan(
                isScreenInteractive = isDeviceInteractive(),
                isPowerSaveMode = systemWatchers.powerSaveActive,
                // No traffic probes in standby: this loop only detects engine death.
                deadTunnelWatchdogEnabled = false,
                dataSaverEnabled = false
            )

            // `BUG-2026-256`: the plan's warm-probe pause now actually reaches the forwarder.
            session.setWarmProbesPaused(tickPlan.pauseDohWarmProbes)
            if (tickPlan.pollC11Stats) {
                session.requestStatsTick()
                session.requestConnsTick()
                delay(tickPlan.shroudlySettleDelayMs)
                if (!isGenerationCurrent(generation) || activeShroudlySession !== session) return
            }

            val st = session.latestStats
            var tunUp = 0L
            var tunDown = 0L
            if (settings.vpnMode == VpnRunMode.TUN_VPN && tunPfd != null && tProxy.TProxyIsRunning()) {
                val stats = tProxy.TProxyGetStats()
                if (stats.size >= 4) {
                    tunUp = stats[1].coerceAtLeast(0L)
                    tunDown = stats[3].coerceAtLeast(0L)
                }
            }

            val totalUp = maxOf(st.bytesUp, tunUp)
            val totalDown = maxOf(st.bytesDown, tunDown)
            val nowMs = System.currentTimeMillis()
            val dtSec = ((nowMs - prevTickMs).coerceAtLeast(250L)) / 1000.0
            val upSpeed = ((totalUp - prevUp).coerceAtLeast(0L) / dtSec).toLong()
            val downSpeed = ((totalDown - prevDown).coerceAtLeast(0L) / dtSec).toLong()
            prevUp = totalUp
            prevDown = totalDown
            prevTickMs = nowMs

            // A traffic heuristic is only a warning: it neither proves a blackhole
            // nor restarts the tunnel. Reset across standby and network changes.
            val stallSuspected = stallMonitor.tick(
                enabled = settings.deadTunnelWatchdog && !tickPlan.isStandby,
                network = activeNetworkHash,
                up = totalUp,
                down = totalDown,
                connectedMs = (nowMs - sessionStartedMs).coerceAtLeast(0L),
                nowMs = nowMs,
                kernelStalls = st.kernelStalls
            )

            // `BUG-2026-255`: `stallSuspected` used to be *only* a UI flag — it was written to
            // telemetry and nothing else. A trapped/blackholed Shroudly-direct path therefore
            // rendered "stall suspected" indefinitely while the app kept saying it was connected,
            // and no recovery was ever attempted. Escalate it like the other two loops escalate a
            // black hole: first a slow ladder once the budget is spent, and a bounded rebind when
            // the ladder is due.
            if (stallSuspected && settings.deadTunnelWatchdog && !tickPlan.isStandby) {
                if (sessionAutoRecoveries < AutoPilotSupervisor.SilentBlackholeTracker
                        .SLOW_RETRY_MAX_CONSECUTIVE_RECOVERIES
                ) {
                    ShroudlyLogBuffer.append(
                        "WARN",
                        "[Direct watchdog] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.MONITOR_LOOP_LOST} " +
                            "traffic stall persisted (${sessionAutoRecoveries + 1}/" +
                            "${AutoPilotSupervisor.SilentBlackholeTracker.SLOW_RETRY_MAX_CONSECUTIVE_RECOVERIES}); " +
                            "rebuilding the direct engine instead of only flagging the UI"
                    )
                    sessionAutoRecoveries++
                    launchFreshConnectSession(
                        explicitProfileId = null,
                        explicitEngineMode = CoreEngineMode.SHROUDLY_DIRECT,
                        keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                    return
                }
            }

            val blockAlert = latestShroudlyBlockAlert
            val isHybridMode = settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART
            val detourPortSnap = activeHybridDetourPort
            val detourLblSnap = activeHybridDetourLabel
            val helperName = ShroudlyChainPlanner.detourHelperTitle(settings.shroudlyDetourHelper, settings.language)
            // Whole-project health summary every ~60s when not in standby (privacy-safe, rate-limited)
            if (!tickPlan.isStandby && nowMs - lastHealthSummaryMs >= 60_000L) {
                lastHealthSummaryMs = nowMs
                val summary = com.arena.vpn.diagnostics.HealthPing.formatForLog()
                ShroudlyLogBuffer.append("INFO", "[HEALTH] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.HEALTH_SUMMARY} $summary")
                com.arena.vpn.diagnostics.ArenaFlightRecorder.recordHealthSummary(nowMs)
            }

            val updated = currentTelemetry.copy(
                phase = TunnelPhase.CONNECTED,
                activeProfileId = if (isHybridMode) "shroudly-hybrid-smart" else "shroudly-direct",
                activeProfileName = if (isHybridMode) {
                    if (isFa) "هیبرید هوشمند Shroudly (مستقیم + $helperName)" else "Shroudly Hybrid Smart (Direct + $helperName)"
                } else {
                    if (isFa) "سپر مستقیم Shroudly (بدون سرور)" else "Shroudly Direct Anti-DPI"
                },
                protocolSummary = summaryBadge,
                vpnMode = settings.vpnMode,
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = settings.shroudlyChainMode,
                autoRecoveriesCount = sessionAutoRecoveries,
                shroudlyFrontEndActive = false,
                shroudlyFrontPort = 0,
                shroudlyDirectStallSuspected = stallSuspected,
                warpEnabled = isHybridMode && settings.shroudlyDetourHelper == ShroudlyDetourHelper.WARP_AUTO && detourPortSnap > 0,
                socksListen = socksListenLabel,
                httpListen = httpListenLabel,
                activeEndpoint = if (settings.vpnMode == VpnRunMode.PROXY_ONLY) {
                    "Local Proxy $socksListenLabel"
                } else {
                    val specLbl = ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec)
                        ?: settings.shroudlyStrategy.spec
                    if (isHybridMode && detourPortSnap > 0) {
                        "Direct + ${detourLblSnap.ifBlank { helperName }} • $specLbl"
                    } else if (isHybridMode) {
                        "Hybrid Direct • $specLbl"
                    } else {
                        "Direct IP • $specLbl"
                    }
                },
                connectedAtEpochMs = sessionStartedMs,
                uptimeSecs = ((nowMs - sessionStartedMs) / 1000L).coerceAtLeast(0L),
                upBytes = totalUp,
                downBytes = totalDown,
                upSpeedBps = upSpeed,
                downSpeedBps = downSpeed,
                networkLabel = activeNetworkLabel.ifBlank { netIdentity.displayLabel },
                shroudlyDesyncCount = st.desyncApplied,
                shroudlyUdpDesyncCount = st.udpDesyncApplied,
                shroudlyDomesticBypassCount = st.domesticBypassed,
                shroudlyLearnedHosts = session.learnedCount(),
                shroudlyAdsBlocked = st.adBlocked,
                shroudlyAdBlockRules = st.adBlockRules.takeIf { it > 0L }
                    ?: ShroudlyAdBlocker.verifiedEntryCount(this),
                shroudlyActiveDns = session.activeDnsSummary(),
                shroudlyIpBlockService = blockAlert?.serviceName.orEmpty(),
                shroudlyIpBlockEndpoint = blockAlert?.sampleEndpoint.orEmpty(),
                shroudlyDetourActive = detourPortSnap > 0,
                shroudlyDetourPort = detourPortSnap,
                shroudlyDetourLabel = detourLblSnap,
                shroudlyDetourRoutedCount = st.detourRouted,
                shroudlyUserBlockedCount = st.userBlocked,
                shroudlyOnlyModeActive = session.onlyModeActive,
                shroudlyLiveConns = session.latestConns
            )

            val shouldRefreshWidgets = !tickPlan.isStandby &&
                (nowMs - lastWidgetRefreshMs >= tickPlan.widgetRefreshIntervalMs)
            if (shouldRefreshWidgets) lastWidgetRefreshMs = nowMs

            publishTelemetry(updated, forceWidgetUpdate = shouldRefreshWidgets)
            updateForegroundNotification(updated)

            if (!probedDirectExit) {
                probedDirectExit = true
                serviceScope.launch {
                    delay(500L)
                    if (isGenerationCurrent(generation) && activeShroudlySession === session) {
                        runExitProbe(silent = true)
                    }
                }
            }

            if (!autoRanLeakCheck && settings.autoLeakTestOnConnect) {
                autoRanLeakCheck = true
                serviceScope.launch {
                    delay(950L)
                    if (isGenerationCurrent(generation) && activeShroudlySession === session) {
                        runTunnelLeakSelfTest(expectedGeneration = generation, manualTrigger = false)
                    }
                }
            }

            val remainingDelay = if (tickPlan.isStandby) {
                tickPlan.loopDelayMs
            } else {
                (tickPlan.loopDelayMs - tickPlan.shroudlySettleDelayMs).coerceAtLeast(250L)
            }
            awaitNextTelemetryTick(remainingDelay)
        }
    }

