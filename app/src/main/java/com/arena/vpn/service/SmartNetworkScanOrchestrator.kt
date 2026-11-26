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

internal suspend fun ArenaVpnService.runSmartNetworkScanForProfilesInternal(deepMode: Boolean, packMode: Boolean) {
        activeBackgroundOps++
        var nativeScanStarted = false
        var terminalStateBroadcast = false
        try {
            val initRes = initNativeEngine()
            if (initRes.isFailure) {
                val reason = initRes.exceptionOrNull()?.message ?: "Native engine unavailable"
                terminalStateBroadcast = true
                broadcastSmartScanState(
                    SmartNetworkScanState(
                        running = false,
                        deepMode = deepMode,
                        packMode = packMode,
                        error = reason
                    )
                )
                return
            }

            val store = ArenaRepository.loadStore(this)
            val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(this)
            val (initFa, initEn) = AutoPilotSupervisor.stageLabelsFor("dns_ipv6")
            broadcastSmartScanState(
                SmartNetworkScanState(
                    running = true,
                    deepMode = deepMode,
                    packMode = packMode,
                    stageNum = 1,
                    totalStages = 6,
                    progressPercent = 4,
                    stageLabelFa = initFa,
                    stageLabelEn = initEn,
                    networkLabel = netIdentity.displayLabel
                )
            )

            val startRaw = ArenaNative.nativeStartSmartScan(deepMode)
            val startOk = parseJsonObj(startRaw)?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
            if (!startOk) {
                val err = parseJsonObj(startRaw)?.get("error")?.jsonPrimitive?.contentOrNull
                    ?: "Could not start network observatory"
                terminalStateBroadcast = true
                broadcastSmartScanState(
                    SmartNetworkScanState(
                        running = false,
                        deepMode = deepMode,
                        packMode = packMode,
                        networkLabel = netIdentity.displayLabel,
                        error = err
                    )
                )
                return
            }
            nativeScanStarted = true

            val deadline = System.currentTimeMillis() + if (deepMode) 35_000L else 18_000L
            while (System.currentTimeMillis() < deadline) {
                delay(220L)
                val pollRaw = ArenaNative.nativePollSmartScan()
                val state = AutoPilotSupervisor.parseSmartScanPoll(
                    rawPollJson = pollRaw,
                    networkLabel = netIdentity.displayLabel,
                    packMode = packMode
                ) ?: continue

                if (!state.running) {
                    nativeScanStarted = false
                    terminalStateBroadcast = true
                }
                broadcastSmartScanState(state)

                if (!state.running) {
                    if (state.completed && store.settings.perIspCacheEnabled) {
                        NetworkCacheStore.recordUdpDegradation(
                            filesDir = filesDir,
                            identity = netIdentity,
                            burstLossPercent = state.burstLossPercent
                        )
                        for (cand in state.candidates) {
                            val ep = cand.profile.effectiveGateway()
                            if (ep.isNotBlank() && cand.measuredRttMs > 0L &&
                                !cand.profile.protocol.usesStandaloneOverlay &&
                                cand.profile.torChainMode == TorChainMode.OFF &&
                                cand.profile.psiphonChainMode == PsiphonChainMode.OFF &&
                                cand.profile.gephChainMode == GephChainMode.OFF) {
                                NetworkCacheStore.recordSuccess(
                                    filesDir = filesDir,
                                    identity = netIdentity,
                                    endpoint = ep,
                                    protocol = cand.profile.protocol,
                                    rttMs = cand.measuredRttMs
                                )
                            }
                        }
                    }
                    return
                }
            }

            nativeScanStarted = false
            terminalStateBroadcast = true
            ArenaNative.nativeCancelSmartScan()
            broadcastSmartScanState(
                SmartNetworkScanState(
                    running = false,
                    deepMode = deepMode,
                    packMode = packMode,
                    networkLabel = netIdentity.displayLabel,
                    error = if (store.settings.language == AppLanguage.PERSIAN) {
                        "مهلت زمانی رصد شبکه به پایان رسید"
                    } else {
                        "Network scan timed out"
                    }
                )
            )
        } finally {
            if (nativeScanStarted || !terminalStateBroadcast) {
                withContext(NonCancellable) {
                    if (nativeScanStarted) {
                        runCatching { ArenaNative.nativeCancelSmartScan() }
                    }
                    if (!terminalStateBroadcast) {
                        broadcastSmartScanState(
                            SmartNetworkScanState(
                                running = false,
                                deepMode = deepMode,
                                packMode = packMode,
                                error = "cancelled"
                            )
                        )
                    }
                }
            }
            activeBackgroundOps--
        }
    }

    internal fun ArenaVpnService.runExitProbe(silent: Boolean = false) {
        val probeGen = sessionGeneration.get()
        fun isProbeStillValid(): Boolean =
            sessionGeneration.get() == probeGen && currentTelemetry.phase == TunnelPhase.CONNECTED

        if (currentTelemetry.phase != TunnelPhase.CONNECTED) {
            if (!silent) {
                val isFa = cachedLanguage == AppLanguage.PERSIAN
                val msg = if (isFa) {
                    "ابتدا صبر کنید تا اتصال برقرار شود"
                } else {
                    "Wait until tunnel is connected"
                }
                sendOpResult("probe_exit", false, msg)
            }
            return
        }

        val vless = activeVlessSession
        if (vless != null && vless.isRunning && currentTunTargetPort == vless.boundSocksPort) {
            var res = probeLocalSocksExit(vless.boundSocksPort, vless.sessionAuth, timeoutMs = 6500)
            if (res.isFailure && isProbeStillValid() && vless.isRunning && currentTunTargetPort == vless.boundSocksPort) {
                res = probeLocalSocksExit(vless.boundSocksPort, vless.sessionAuth, timeoutMs = 5500)
            }
            if (!isProbeStillValid()) return
            res.onSuccess { (ip, cc, colo, rtt, _) ->
                latestWarmProbeRttMs = rtt
                publishTelemetry(
                    currentTelemetry.copy(
                        exitIp = ip.ifBlank { currentTelemetry.exitIp },
                        exitCountry = cc.ifBlank { currentTelemetry.exitCountry },
                        exitColo = colo.ifBlank { currentTelemetry.exitColo },
                        rttMs = rtt,
                        warpEnabled = false
                    ),
                    forceWidgetUpdate = true
                )
                if (!silent) {
                    val effCc = cc.ifBlank { currentTelemetry.exitCountry }
                    val effColo = colo.ifBlank { currentTelemetry.exitColo }
                    val locLabel = if (effCc.isNotBlank() || effColo.isNotBlank()) {
                        FormatUtils.countryDisplay(effCc, effColo)
                    } else {
                        "VLESS"
                    }
                    sendOpResult("probe_exit", true, "$locLabel • ${rtt}ms")
                }
            }.onFailure { err ->
                if (!silent && isProbeStillValid()) {
                    sendOpResult("probe_exit", false, err.message ?: "VLESS exit probe failed")
                }
            }
            return
        }

        val geph = activeGephSession
        if (geph != null && geph.isRunning && currentTunTargetPort == geph.boundSocksPort) {
            var res = probeLocalSocksExit(geph.boundSocksPort, geph.sessionAuth, timeoutMs = 7000)
            if (res.isFailure && isProbeStillValid() && geph.isRunning && currentTunTargetPort == geph.boundSocksPort) {
                res = probeLocalSocksExit(geph.boundSocksPort, geph.sessionAuth, timeoutMs = 5500)
            }
            if (!isProbeStillValid()) return
            res.onSuccess { (ip, cc, colo, rtt, _) ->
                latestWarmProbeRttMs = rtt
                val effCc = cc.ifBlank { geph.snapshot().exitCountry.ifBlank { currentTelemetry.exitCountry } }
                val effColo = colo.ifBlank { currentTelemetry.exitColo }
                publishTelemetry(
                    currentTelemetry.copy(
                        exitIp = ip.ifBlank { currentTelemetry.exitIp },
                        exitCountry = effCc,
                        exitColo = effColo,
                        rttMs = rtt,
                        warpEnabled = false
                    ),
                    forceWidgetUpdate = true
                )
                if (!silent) {
                    val locLabel = if (effCc.isNotBlank() || effColo.isNotBlank()) {
                        FormatUtils.countryDisplay(effCc, effColo)
                    } else {
                        "Geph5"
                    }
                    sendOpResult("probe_exit", true, "$locLabel • ${rtt}ms")
                }
            }.onFailure { err ->
                if (!silent && isProbeStillValid()) {
                    sendOpResult("probe_exit", false, err.message ?: "Geph5 exit probe failed")
                }
            }
            return
        }

        val shroudly = activeShroudlySession
        // Only probe Shroudly directly in pure Serverless Direct mode (activeJobId <= 0L && no Geph5 exit).
        // In Chained mode (Shroudly -> WARP / Geph5 / Psiphon / Tor), currentTunTargetPort points to the
        // outer exit listener so probeLocalSocksExit reports the changed exit IP & country!
        if (shroudly != null && shroudly.isRunning && activeJobId <= 0L && (geph == null || !geph.isRunning)) {
            val res = probeShroudlyExit(shroudly)
            if (!isProbeStillValid()) return
            res.onSuccess { (ip, cc, colo, rtt, _) ->
                latestWarmProbeRttMs = rtt
                publishTelemetry(
                    currentTelemetry.copy(
                        exitIp = ip.ifBlank { currentTelemetry.exitIp },
                        exitCountry = cc.ifBlank { currentTelemetry.exitCountry },
                        exitColo = colo.ifBlank { currentTelemetry.exitColo },
                        rttMs = rtt,
                        warpEnabled = false
                    ),
                    forceWidgetUpdate = true
                )
                if (!silent) {
                    sendOpResult("probe_exit", true, "${FormatUtils.countryDisplay(cc, colo)} • ${rtt}ms")
                }
            }.onFailure { err ->
                if (!silent && isProbeStillValid()) {
                    sendOpResult("probe_exit", false, err.message ?: "Direct exit probe failed")
                }
            }
            return
        }

        val port = currentTunTargetPort.takeIf { it > 0 } ?: 1819
        // Measure true 1-RTT warm HTTP Keep-Alive latency over Aether's local SOCKS5 listener first
        // so Aether reports real tunnel ping (~70-120ms) instead of cold TLS + TCP handshake time!
        val warmAether = probeLocalSocksExit(port, auth = null, timeoutMs = 5500)
        if (!isProbeStillValid()) return
        if (warmAether.isSuccess) {
            val (ip, cc, colo, rtt, warpFlag) = warmAether.getOrThrow()
            latestWarmProbeRttMs = rtt
            publishTelemetry(
                currentTelemetry.copy(
                    exitIp = ip.ifBlank { currentTelemetry.exitIp },
                    exitCountry = cc.ifBlank { currentTelemetry.exitCountry },
                    exitColo = colo.ifBlank { currentTelemetry.exitColo },
                    rttMs = rtt,
                    warpEnabled = warpFlag || currentTelemetry.warpEnabled
                ),
                forceWidgetUpdate = true
            )
            if (!silent) {
                sendOpResult("probe_exit", true, "${FormatUtils.countryDisplay(cc, colo)} • ${rtt}ms")
            }
            return
        }

        if (initNativeEngine().isFailure) return
        val raw = ArenaNative.nativeProbeExit("127.0.0.1:$port")
        if (!isProbeStillValid()) return
        val obj = parseJsonObj(raw)
        val ok = obj?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
        if (ok) {
            val ip = obj?.get("ip")?.jsonPrimitive?.contentOrNull.orEmpty()
            val cc = obj?.get("country")?.jsonPrimitive?.contentOrNull.orEmpty()
            val colo = obj?.get("colo")?.jsonPrimitive?.contentOrNull.orEmpty()
            val rtt = obj?.get("rtt_ms")?.jsonPrimitive?.longOrNull ?: 0L
            val warp = obj?.get("warp")?.jsonPrimitive?.booleanOrNull ?: false
            if (rtt > 0L) latestWarmProbeRttMs = rtt
            publishTelemetry(
                currentTelemetry.copy(
                    exitIp = ip.ifBlank { currentTelemetry.exitIp },
                    exitCountry = cc.ifBlank { currentTelemetry.exitCountry },
                    exitColo = colo.ifBlank { currentTelemetry.exitColo },
                    rttMs = rtt,
                    warpEnabled = warp
                ),
                forceWidgetUpdate = true
            )
            if (!silent) {
                sendOpResult("probe_exit", true, "${FormatUtils.countryDisplay(cc, colo)} • ${rtt}ms")
            }
        } else if (!silent && isProbeStillValid()) {
            val err = obj?.get("error")?.jsonPrimitive?.contentOrNull ?: "Exit probe failed"
            sendOpResult("probe_exit", false, err)
        }
    }
