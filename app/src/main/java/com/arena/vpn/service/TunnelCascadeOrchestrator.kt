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
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.arena.vpn.R
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.geph.GephRelayEvent
import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.geph.GephRelaySnapshot
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyChainTarget
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.util.Socks5Auth
import hev.htproxy.TProxyService
import kotlinx.coroutines.*
import kotlinx.coroutines.withContext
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

internal suspend fun ArenaVpnService.runPreparedTunnelCascadeInternal(
        generation: Long,
        store: PersistedStore,
        userProfile: ArenaProfile,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        cachedSlot: CachedNetworkSlot?,
        initialDiagnosis: NetworkDiagnosisResult?,
        wantsShroudlyFrontEnd: Boolean,
        isVlessToAetherMode: Boolean,
        boundFrontPort: Int,
        chainedPlan: ShroudlyChainPlanner.ChainedSessionPlan?,
        shouldRunProbe: Boolean,
        isWatchdogSoftRebind: Boolean,
        preferTcpCarriers: Boolean = false
    ) {
        if (!isGenerationCurrent(generation)) return
        val settings = store.settings
        val effectiveEngineMode = settings.engineMode
        val isFa = settings.language == AppLanguage.PERSIAN
        var diagnosis = initialDiagnosis
        val baseProfile = chainedPlan?.baseProfile ?: userProfile
        val displayProfileId = chainedPlan?.profileId ?: baseProfile.id
        val displayProfileName = chainedPlan?.displayName(settings.language) ?: baseProfile.name
        val isSyntheticChainProfile = chainedPlan?.isSyntheticChainProfile == true

        if (!wantsShroudlyFrontEnd && !isVlessToAetherMode) {
            val initialTel = RuntimeTelemetry(
                phase = if (isWatchdogSoftRebind) TunnelPhase.RECONNECTING else TunnelPhase.STARTING,
                activeProfileId = displayProfileId,
                activeProfileName = displayProfileName,
                protocolSummary = baseProfile.summaryBadge(),
                vpnMode = settings.vpnMode,
                engineMode = effectiveEngineMode,
                autoPilotActive = settings.autoPilotEnabled,
                autoRecoveriesCount = sessionAutoRecoveries,
                networkLabel = netIdentity.displayLabel,
                autoPilotStageLabel = if (shouldRunProbe) {
                    if (isFa) "پیش‌پایش وضعیت فیلترینگ خط..." else "Probing line censorship..."
                } else "",
                diagnosis = diagnosis
            )
            publishTelemetry(initialTel, forceWidgetUpdate = true)
            promoteToForeground(initialTel)
        }

        if (shouldRunProbe) {
            diagnosis = executeResilientCensorshipDiagnosis(
                generation = generation,
                settings = settings,
                netIdentity = netIdentity
            ) ?: diagnosis
        }

        // A blackout verdict (cfEdge=false) reorders the whole ladder into the
        // 180s PSIPHON_ONLY-first emergency path, and it may be the CACHED
        // verdict of a moment when the HOST was broken rather than the network:
        // netreg run 49224122304 diagnosed during post-install dex2oat + a
        // phone/systemui ANR storm, cached cfEdge=false, and every later session
        // reused it without one fresh probe (shouldRunProbe requires
        // diagnosis == null, so the cache short-circuits the whole probe path).
        // Re-verify every blackout verdict against the current network right
        // before the ladder is built — the same mid-SNI rescue the fresh path
        // trusts (Log-5); a hit upgrades to the default ladder, a miss keeps
        // the honest verdict. Costs <=3s, only on blackout verdicts.
        if (diagnosis != null && !diagnosis.cloudflareEdgeReachable) {
            val midSniHit = withContext(Dispatchers.IO) {
                AutoPilotSupervisor.probeCloudflareTcpMidSniFragmented(timeoutMs = 3_000L, protectTcp = { socket -> protectTcpSocket(socket).getOrThrow() })
            }
            if (!isGenerationCurrent(generation)) return
            val rechecked = AutoPilotSupervisor.reconcileDiagnosisWithMidSniProbe(diagnosis, midSniHit)
                ?: diagnosis
            Log.i(
                "ArenaVpnService",
                "orch: diag-recheck cfEdge=${rechecked.cloudflareEdgeReachable} " +
                    "rescued=${rechecked.cloudflareEdgeReachable}"
            )
            diagnosis = rechecked
        }

        if (!isGenerationCurrent(generation)) return

        // P1-02 / SH-02: Build Adaptive Cascade Steps
        val cascadeWifiGuard = isWifiModemGuardActive(settings, netIdentity)
        val plannedSteps = chainedPlan?.steps ?: AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = baseProfile,
            settings = settings,
            diagnosis = diagnosis,
            cachedSlot = cachedSlot,
            avoidEndpoints = HashSet(sessionAvoidEndpoints),
            wifiModemGuard = cascadeWifiGuard,
            preferTcpCarriers = preferTcpCarriers
        )

        // Where no upstream was requested, retry an automatically-fronted Tor or Psiphon
        // step directly if the helper path fails. Snowflake also requires direct WebRTC.
        // Never bypass an explicitly chained or proxy-pinned session.
        val steps = if (chainedPlan == null && boundFrontPort <= 0 && !isVlessToAetherMode) {
            plannedSteps.flatMap { step ->
                val p = step.candidateProfile
                if ((p.protocol == AetherProtocol.TOR_ONLY || p.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL ||
                        p.protocol == AetherProtocol.PSIPHON_ONLY || p.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL) &&
                    p.upstreamProxy.isBlank()) {
                    listOf(step, step.copy(id = step.id + "_direct_overlay_retry"))
                } else listOf(step)
            }
        } else plannedSteps

        var lastFailureReason = ""
        // Only a helper created here is recycled between steps; user-selected fronts are untouched.
        var autoOverlayFront: ShroudlyEngineSession? = null

        for ((index, step) in steps.withIndex()) {
            if (!isGenerationCurrent(generation)) return
            if (autoOverlayFront != null) {
                lifecycleMutex.withLock {
                    stopAetherAndGephJobsOnly()
                    if (activeShroudlySession === autoOverlayFront) stopShroudlySessionOnly()
                }
                autoOverlayFront = null
            }

            val stepNum = index + 1
            val totalSteps = steps.size
            val candidate = step.candidateProfile
            var effectiveCandidateForAether = if (candidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL) {
                candidate.copy(gephChainMode = GephChainMode.OFF)
            } else {
                candidate
            }
            val needsOverlayFront = candidate.protocol == AetherProtocol.PSIPHON_ONLY ||
                candidate.protocol == AetherProtocol.TOR_ONLY ||
                candidate.psiphonChainMode == PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL ||
                candidate.torChainMode == TorChainMode.REVERSE_OUTSIDE_TUNNEL
            var autoOverlayPort = 0
            // FIX مودم: Shroudly helper (Multi-Race DoH 50+) باید با Semaphore(2) محدود شود (قبل با BlockCheck+CleanScan همزمان مودم را می‌انداخت)
            suspend fun runOverlayHelper(): Int {
                if (!needsOverlayFront || step.id.endsWith("_direct_overlay_retry") || candidate.upstreamProxy.isNotBlank() ||
                    activeShroudlySession != null || isVlessToAetherMode || boundFrontPort > 0
                ) return 0
                val front = ShroudlyEngineSession(applicationContext) {}
                val strategy = if (cascadeWifiGuard && settings.shroudlyStrategy == ShroudlyStrategyPreset.AUTO) {
                    ShroudlyStrategyPreset.DISOOB_TLSREC
                } else settings.shroudlyStrategy
                val result = startProvisionalShroudlySession(generation, front) {
                    front.start(
                        listenHost = "127.0.0.1", preferredPort = 0, requireSocksAuth = false,
                        strategy = strategy, dropQuic = false,
                        ipv4Only = settings.shroudlyIpv4Only, preferIpv6 = settings.shroudlyPreferIpv6,
                        dnsMode = ShroudlyDnsMode.MULTI_RACE_DOH,
                        customDnsServer = settings.shroudlyCustomDnsServer, dnsStrict = false,
                        adBlockEnabled = false, adBlockAllowRaw = "", customStrategySpec = "",
                        smartQuic = false, udpDesync = false,
                        fakeSni = settings.shroudlyFakeSni, fakeTtl = settings.shroudlyFakeTtl,
                        bypassDomesticIr = false, chainTarget = ShroudlyChainTarget.DirectDesync,
                        reservedPorts = ShroudlyChainPlanner.reservedPortsFor(settings),
                        wifiModemGuard = cascadeWifiGuard,
                        dataSaverEnabled = settings.dataSaverEnabled
                    )
                }
                if (!isGenerationCurrent(generation)) { front.stop(); return 0 }
                if (result.isSuccess) {
                    val port = result.getOrThrow()
                    front.setStandbyMode(!isDeviceInteractive())
                    activeShroudlySession = front
                    autoOverlayFront = front
                    effectiveCandidateForAether = effectiveCandidateForAether.copy(
                        upstreamProxy = "socks5://127.0.0.1:$port"
                    )
                    LogBuffer.append("INFO", "[Overlay] Using loopback Shroudly anti-DPI carrier")
                    return port
                } else {
                    front.stop()
                    LogBuffer.append("WARN", "[Overlay] Shroudly helper unavailable; trying direct: ${result.exceptionOrNull()?.message}")
                    return 0
                }
            }
            // `BUG-2026-253`: the overlay helper is ONE engine start (and returns 0 immediately
            // when it is not needed), not a heavy probe. It must never wait on the scan governor:
            // on a home CPE a manual scan holding the single permit would park the whole cascade
            // here with no log line and no timeout. The guard that matters for this start is the
            // engine's own `--router-safe` budget, which `start()` now applies fail-safe.
            autoOverlayPort = runOverlayHelper()
            if (!isGenerationCurrent(generation)) return
            val psiphonDns = activeShroudlySession?.boundDohPort?.takeIf { it > 0 }?.let {
                "127.0.0.1:$it,1.1.1.1:53,8.8.8.8:53,9.9.9.9:53"
            }.orEmpty()
            var plan = AetherCommandBuilder.build(
                profile = effectiveCandidateForAether,
                settings = settings,
                filesDir = filesDir,
                nativeLibDir = applicationInfo.nativeLibraryDir,
                wifiModemGuard = cascadeWifiGuard,
                psiphonDnsOverride = psiphonDns
            )
            // Which profile actually drove the argv (entry's `profile=null` only shows the
            // explicit override, not the store default) — the one line that answers "why did
            // the core start psiphon / masque / geph" straight from logcat.
            Log.i(
                "ArenaVpnService",
                "orch: aether plan step=$stepNum profile=${effectiveCandidateForAether.id} " +
                    "proto=${effectiveCandidateForAether.protocol} " +
                    "chain=${effectiveCandidateForAether.psiphonChainMode} " +
                    "via=${effectiveCandidateForAether.h3HandshakeVia}"
            )
            currentTunTargetPort = if (candidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL) {
                settings.gephBindPort
            } else {
                plan.tunTargetSocksPort
            }

            val stageBanner = if (settings.autoPilotEnabled || totalSteps > 1) {
                if (isFa) {
                    "گام $stepNum از $totalSteps • ${step.label(settings.language)}"
                } else {
                    "Step $stepNum/$totalSteps • ${step.label(settings.language)}"
                }
            } else {
                step.label(settings.language)
            }

            val stepStartingTel = RuntimeTelemetry(
                phase = if (isWatchdogSoftRebind) TunnelPhase.RECONNECTING else TunnelPhase.STARTING,
                activeProfileId = displayProfileId,
                activeProfileName = displayProfileName,
                protocolSummary = candidate.summaryBadge(),
                vpnMode = settings.vpnMode,
                socksListen = plan.primarySocksListen,
                httpListen = plan.httpProxyListen,
                autoPilotActive = settings.autoPilotEnabled || totalSteps > 1,
                autoPilotStep = stepNum,
                autoPilotTotalSteps = totalSteps,
                autoPilotStageLabel = stageBanner,
                autoRecoveriesCount = sessionAutoRecoveries,
                networkLabel = netIdentity.displayLabel,
                diagnosis = diagnosis,
                engineMode = effectiveEngineMode,
                shroudlyChainMode = settings.shroudlyChainMode,
                shroudlyFrontEndActive = wantsShroudlyFrontEnd || autoOverlayPort > 0,
                shroudlyFrontPort = if (autoOverlayPort > 0) autoOverlayPort else boundFrontPort,
                shroudlyLearnedHosts = activeShroudlySession?.learnedCount() ?: 0,
                shroudlyActiveDns = activeShroudlySession?.activeDnsSummary().orEmpty()
            )
            publishTelemetry(stepStartingTel, forceWidgetUpdate = index == 0)
            updateForegroundNotification(stepStartingTel)

            // Ensure clean port state before launching this step's engine(s) (preserve Shroudly/VLESS front-end!)
            lifecycleMutex.withLock {
                stopAetherAndGephJobsOnly()
            }
            waitForPortRelease(plan.tunTargetSocksPort, maxWaitMs = 300L)
            if (candidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL) {
                waitForPortRelease(settings.gephBindPort, maxWaitMs = 250L)
            }
            if (!isGenerationCurrent(generation)) return

            // ── Topology A: Standalone or Chained Geph5 Exit (`GEPH_ONLY`, `Shroudly -> Geph5`, `VLESS -> Geph5`) ──
            if (candidate.protocol == AetherProtocol.GEPH_ONLY) {
                val bindHost = if (settings.allowLanShare) "0.0.0.0" else "127.0.0.1"
                val requireAuth = settings.vpnMode == VpnRunMode.TUN_VPN && !settings.allowLanShare
                // Isolate TUN_VPN Geph5 on `gephBindPort` (`1824`) so an active `hev-socks5-tunnel`
                // from a previous session (`keepExistingTun = true` on `socksPort = 1819`) never
                // hammers Geph5's authenticated port during bootstrap (`BUG-2026-025`).
                val targetGephPort = if (requireAuth) settings.gephBindPort else settings.socksPort
                if (targetGephPort != plan.tunTargetSocksPort) {
                    waitForPortRelease(targetGephPort, maxWaitMs = 250L)
                }
                val initialGephUpstream = candidate.upstreamProxy.ifBlank {
                    if (boundFrontPort > 0) "socks5://127.0.0.1:$boundFrontPort" else ""
                }
                var gephRes = spawnAndAwaitGephSession(
                    generation = generation,
                    profile = candidate,
                    settings = settings,
                    listenHost = bindHost,
                    preferredPort = targetGephPort,
                    httpProxyPort = if (settings.httpProxyEnabled) settings.httpProxyPort else 0,
                    upstreamSocks5 = initialGephUpstream,
                    enableEdgeRouting = true,
                    requireSocksAuth = requireAuth,
                    timeoutMs = step.connectBudgetMs.coerceIn(25_000L, 60_000L),
                    progressBaseTel = stepStartingTel
                )
                if (!isGenerationCurrent(generation)) return
                // If direct GEPH_ONLY failed on the raw ISP wire (e.g. TCI/Mokhaberat SNI/TLS DPI
                // blocking direct CDN fronting), automatically spin up a loopback Shroudly C11
                // anti-DPI front-end and retry Geph5 over it (reusing any cached PendingMelPow).
                if (gephRes.isFailure && initialGephUpstream.isBlank() && activeShroudlySession == null && isGenerationCurrent(generation)) {
                    lifecycleMutex.withLock { stopGephSessionOnly() }
                    waitForPortRelease(targetGephPort, maxWaitMs = 250L)
                    val rescueStrategy = if (cascadeWifiGuard && settings.shroudlyStrategy == ShroudlyStrategyPreset.AUTO) {
                        ShroudlyStrategyPreset.DISOOB_TLSREC
                    } else {
                        settings.shroudlyStrategy
                    }
                    LogBuffer.append(
                        "INFO",
                        "[Geph5] Direct broker/bridge path failed (${gephRes.exceptionOrNull()?.message}); " +
                            "activating loopback Shroudly C11 anti-DPI front-end (${rescueStrategy.badge}) for Geph5 retry"
                    )
                    val rescueFront = ShroudlyEngineSession(
                        context = applicationContext,
                        onIpBlockAlert = { /* Suppressed for loopback carrier front-end */ }
                    )
                    val rescueFrontRes = startProvisionalShroudlySession(generation, rescueFront) {
                        rescueFront.start(
                            listenHost = "127.0.0.1",
                            preferredPort = 0,
                            requireSocksAuth = false,
                            strategy = rescueStrategy,
                            dropQuic = false,
                            ipv4Only = settings.shroudlyIpv4Only,
                            preferIpv6 = settings.shroudlyPreferIpv6,
                            dnsMode = settings.shroudlyDnsMode,
                            customDnsServer = settings.shroudlyCustomDnsServer,
                            dnsStrict = settings.shroudlyDnsStrict,
                            adBlockEnabled = false,
                            adBlockAllowRaw = "",
                            customStrategySpec = "",
                            smartQuic = false,
                            udpDesync = false,
                            udpFakeTtl = settings.shroudlyUdpFakeTtl,
                            udpFakeRepeats = settings.shroudlyUdpFakeRepeats,
                            fakeSni = settings.shroudlyFakeSni,
                            fakeTtl = settings.shroudlyFakeTtl,
                            bypassDomesticIr = false,
                            chainTarget = ShroudlyChainTarget.GephRelay(targetGephPort, candidate.gephRegion),
                            reservedPorts = ShroudlyChainPlanner.reservedPortsFor(settings),
                            wifiModemGuard = cascadeWifiGuard,
                            dataSaverEnabled = settings.dataSaverEnabled
                        )
                    }
                    if (rescueFrontRes.isSuccess && isGenerationCurrent(generation)) {
                        val rescuePort = rescueFrontRes.getOrThrow()
                        rescueFront.setStandbyMode(!isDeviceInteractive())
                        activeShroudlySession = rescueFront
                        val rescueTel = stepStartingTel.copy(
                            shroudlyFrontEndActive = true,
                            shroudlyFrontPort = rescuePort,
                            autoPilotStageLabel = if (isFa) {
                                "تلاش مجدد Geph5 از مسیر سپر ضد فیلترینگ C11 شرادلی..."
                            } else {
                                "Retrying Geph5 via Shroudly C11 Anti-DPI front-end..."
                            }
                        )
                        publishTelemetry(rescueTel, forceWidgetUpdate = false)
                        updateForegroundNotification(rescueTel)
                        gephRes = spawnAndAwaitGephSession(
                            generation = generation,
                            profile = candidate.copy(gephForceTcpBridges = true),
                            settings = settings,
                            listenHost = bindHost,
                            preferredPort = targetGephPort,
                            httpProxyPort = if (settings.httpProxyEnabled) settings.httpProxyPort else 0,
                            upstreamSocks5 = "socks5://127.0.0.1:$rescuePort",
                            enableEdgeRouting = true,
                            requireSocksAuth = requireAuth,
                            timeoutMs = 38_000L,
                            progressBaseTel = rescueTel
                        )
                        if (gephRes.isFailure) {
                            lifecycleMutex.withLock {
                                activeShroudlySession?.stop()
                                activeShroudlySession = null
                            }
                        }
                    } else {
                        rescueFront.stop()
                    }
                }
                if (!isGenerationCurrent(generation)) return
                if (gephRes.isFailure) {
                    lastFailureReason = gephRes.exceptionOrNull()?.message ?: "Geph5 failed to connect"
                    lifecycleMutex.withLock { stopGephSessionOnly() }
                    if (cascadeWifiGuard && index < steps.lastIndex && isGenerationCurrent(generation)) {
                        delay(600L)
                    }
                    continue
                }

                val (gephSession, gephSnap) = gephRes.getOrThrow()
                activeGephSession = gephSession
                val gephListenHost = if (settings.allowLanShare) "0.0.0.0" else "127.0.0.1"
                val gephPlan = plan.copy(
                    primarySocksListen = "$gephListenHost:${gephSession.boundSocksPort}",
                    httpProxyListen = if (gephSession.boundHttpPort > 0) "$gephListenHost:${gephSession.boundHttpPort}" else "",
                    tunTargetSocksPort = gephSession.boundSocksPort,
                    exitIsTcpOnlyOverlay = false
                )
                currentTunTargetPort = gephSession.boundSocksPort

                if (settings.vpnMode == VpnRunMode.TUN_VPN) {
                    val tunRes = lifecycleMutex.withLock {
                        ensureTunAndHevConfigured(
                            profile = candidate,
                            settings = settings,
                            plan = gephPlan,
                            socksAuth = gephSession.sessionAuth
                        )
                    }
                    if (tunRes.isFailure) {
                        val err = tunRes.exceptionOrNull()?.message ?: "Could not establish Android TUN for Geph5"
                        abortFailedConnectSession(stepStartingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                        return
                    }
                }

                val gephEndpoint = gephSnap.exitRelay.ifBlank { gephSnap.bridgeAddr.ifBlank { "Geph5 Sosistab3" } }
                val connectedMs = System.currentTimeMillis()
                val gephConnectedTel = stepStartingTel.copy(
                    phase = TunnelPhase.CONNECTED,
                    socksListen = gephPlan.primarySocksListen,
                    httpListen = gephPlan.httpProxyListen,
                    activeEndpoint = gephEndpoint,
                    exitCountry = gephSnap.exitCountry,
                    rttMs = gephSnap.rttMs,
                    warpEnabled = false,
                    connectedAtEpochMs = connectedMs,
                    shroudlyAdBlockRules = if (candidate.blockAdsAndTrackers) {
                        ShroudlyAdBlocker.verifiedEntryCount(this)
                    } else 0L
                )
                publishTelemetry(gephConnectedTel, forceWidgetUpdate = true)
                updateForegroundNotification(gephConnectedTel)

                monitorJob = serviceScope.launch {
                    runTelemetryLoop(
                        generation = generation,
                        jobId = -1L,
                        baseProfile = baseProfile,
                        displayProfileId = displayProfileId,
                        displayProfileName = displayProfileName,
                        isSyntheticChainProfile = isSyntheticChainProfile,
                        effectiveEngineMode = effectiveEngineMode,
                        wantsShroudlyFrontEnd = wantsShroudlyFrontEnd,
                        boundFrontPort = boundFrontPort,
                        activeCandidate = candidate,
                        settings = settings,
                        plan = gephPlan,
                        netIdentity = netIdentity,
                        diagnosis = diagnosis,
                        stepNum = stepNum,
                        totalSteps = totalSteps,
                        stepBanner = stageBanner,
                        sessionStartedMs = connectedMs,
                        gephSession = gephSession
                    )
                }
                return
            }

            // ── Topology B: Reverse Geph5 Carrier (`Geph5 -> WARP/MASQUE`, `Shroudly -> Geph5 -> WARP/MASQUE`) ──
            if (candidate.gephChainMode == GephChainMode.REVERSE_OUTSIDE_TUNNEL) {
                val carrierRes = spawnAndAwaitGephSession(
                    generation = generation,
                    profile = candidate,
                    settings = settings,
                    listenHost = "127.0.0.1",
                    preferredPort = 0,
                    httpProxyPort = 0,
                    upstreamSocks5 = candidate.upstreamProxy,
                    enableEdgeRouting = false,
                    requireSocksAuth = false,
                    timeoutMs = 34_000L,
                    progressBaseTel = stepStartingTel
                )
                if (!isGenerationCurrent(generation)) return
                if (carrierRes.isFailure) {
                    lastFailureReason = carrierRes.exceptionOrNull()?.message ?: "Geph5 reverse carrier failed"
                    lifecycleMutex.withLock { stopGephSessionOnly() }
                    continue
                }
                val (gephCarrier, _) = carrierRes.getOrThrow()
                activeGephSession = gephCarrier
                effectiveCandidateForAether = candidate.copy(
                    upstreamProxy = "socks5://127.0.0.1:${gephCarrier.boundSocksPort}"
                )
                plan = AetherCommandBuilder.build(
                    profile = effectiveCandidateForAether,
                    settings = settings,
                    filesDir = filesDir,
                    nativeLibDir = applicationInfo.nativeLibraryDir,
                    wifiModemGuard = cascadeWifiGuard,
                    psiphonDnsOverride = psiphonDns
                )
            }

            val provisionRes = ensureWarpIdentitiesProvisioned(
                generation = generation,
                profile = effectiveCandidateForAether,
                settings = settings,
                baseTel = stepStartingTel
            )
            if (!isGenerationCurrent(generation)) {
                withContext(NonCancellable) {
                    lifecycleMutex.withLock { stopGephSessionOnly() }
                }
                return
            }
            if (provisionRes.isFailure) {
                lastFailureReason = provisionRes.exceptionOrNull()?.message ?: lastFailureReason
            }

            val startCoreRes = startTrackedSessionCoreJob(plan.argsJson, generation)
            if (startCoreRes.isFailure) {
                if (!isGenerationCurrent(generation)) {
                    withContext(NonCancellable) {
                        lifecycleMutex.withLock { stopGephSessionOnly() }
                    }
                    return
                }
                lastFailureReason = startCoreRes.exceptionOrNull()?.message
                    ?: "Failed to start Aether core"
                lifecycleMutex.withLock { stopGephSessionOnly() }
                continue
            }

            val jobId = startCoreRes.getOrThrow()

            // Wait up to 4.2s for local SOCKS5 port bind, then ensure Android TUN is up (leak-free!)
            var portBound = false
            val bindStartedMs = System.currentTimeMillis()
            val bindDeadline = bindStartedMs + 4_200L
            var jobExitedEarly = false

            while (System.currentTimeMillis() < bindDeadline && isGenerationCurrent(generation)) {
                val pollObj = parseJsonObj(ArenaNative.nativePollJob(jobId))
                if (pollObj?.get("state")?.jsonPrimitive?.contentOrNull == "done") {
                    val resObj = pollObj["result"]?.jsonObject
                    lastFailureReason = resObj?.get("error")?.jsonPrimitive?.contentOrNull
                        ?: "Core exited during startup"
                    // job_error is otherwise only written to LogBuffer (a file):
                    // netreg's logcat annotations would show a red run with no
                    // recorded reason while the core died on its first error.
                    Log.e("ArenaVpnService", "aether core exited: $lastFailureReason")
                    ArenaNative.nativeFreeJob(jobId)
                    aetherSessionManager.clearIf(jobId)
                    jobExitedEarly = true
                    break
                }
                if (isLocalPortListening(plan.tunTargetSocksPort)) {
                    portBound = true
                    Log.i(
                        "ArenaVpnService",
                        "aether socks bound after ${System.currentTimeMillis() - bindStartedMs}ms " +
                            "port=${plan.tunTargetSocksPort}"
                    )
                    break
                }
                delay(if (System.currentTimeMillis() - bindStartedMs < 600L) 35L else 80L)
            }

            if (!isGenerationCurrent(generation)) {
                reapOwnedJobIfStillPresent(jobId)
                return
            }
            if (jobExitedEarly) {
                lifecycleMutex.withLock { stopGephSessionOnly() }
                if (step.cachedEndpointUsed.isNotBlank()) {
                    sessionAvoidEndpoints.add(step.cachedEndpointUsed)
                    NetworkCacheStore.recordFailure(
                        filesDir = filesDir,
                        networkHash = netIdentity.networkHash,
                        endpoint = step.cachedEndpointUsed,
                        protocol = step.candidateProfile.protocol
                    )
                }
                continue
            }

            // Only reconfigure TUN early if tun0 is ALREADY open (hot profile switch / watchdog soft-rebind)
            // AND this step doesn't still need an outer Geph5 exit hop (`CHAIN_INSIDE_TUNNEL`)!
            if (settings.vpnMode == VpnRunMode.TUN_VPN &&
                portBound &&
                tunPfd != null &&
                candidate.gephChainMode != GephChainMode.CHAIN_INSIDE_TUNNEL
            ) {
                val tunRes = lifecycleMutex.withLock {
                    ensureTunAndHevConfigured(candidate, settings, plan)
                }
                if (tunRes.isFailure) {
                    val err = tunRes.exceptionOrNull()?.message ?: "Could not reconfigure Android TUN interface"
                    abortFailedConnectSession(stepStartingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                    return
                }
            }

            // Wait within step budget for core stage == "connected"
            var stepDeadline = System.currentTimeMillis() + step.connectBudgetMs
            var extendedForLiveCandidates = false
            var stepVerified = false
            var verifiedEndpoint = ""
            var verifiedOuterHop = ""
            var verifiedInnerHop = ""
            var verifiedRtt = 0L
            var prevConnPhase: TunnelPhase? = null
            var prevRawStage = ""
            var prevConnEp = ""
            var prevConnErr = ""
            var overlayReady = false
            var nextOverlayCheckMs = 0L
            val insideOverlay = candidate.torChainMode == TorChainMode.CHAIN_INSIDE_TUNNEL ||
                candidate.psiphonChainMode == PsiphonChainMode.CHAIN_INSIDE_TUNNEL

            while (System.currentTimeMillis() < stepDeadline && isGenerationCurrent(generation)) {
                val nativeTel = readCoreSessionSnapshot(jobId)
                if (nativeTel?.get("job_state")?.jsonPrimitive?.contentOrNull == "done") {
                    lastFailureReason = nativeTel["job_error"]?.jsonPrimitive?.contentOrNull
                        ?.takeIf { it.isNotBlank() }
                        ?: "Step ended before establishing tunnel"
                    // Same visibility contract as the startup-exit site above:
                    // the core's own error must reach logcat for netreg.
                    Log.e("ArenaVpnService", "aether core exited: $lastFailureReason")
                    if (lastFailureReason.contains("400")) com.arena.vpn.diagnostics.HealthPing.recordLease400()
                    ArenaNative.nativeFreeJob(jobId)
                    aetherSessionManager.clearIf(jobId)
                    break
                }

                if (!portBound && isLocalPortListening(plan.tunTargetSocksPort)) {
                    portBound = true
                    Log.i(
                        "ArenaVpnService",
                        "aether socks bound late port=${plan.tunTargetSocksPort} " +
                            "(after the 4.2s startup window; step loop picked it up)"
                    )
                    if (settings.vpnMode == VpnRunMode.TUN_VPN && tunPfd != null) {
                        val tunRes = lifecycleMutex.withLock {
                            ensureTunAndHevConfigured(candidate, settings, plan)
                        }
                        if (tunRes.isFailure) {
                            lastFailureReason = tunRes.exceptionOrNull()?.message ?: "TUN setup failed"
                            break
                        }
                    }
                }

                val rawStage = nativeTel?.get("stage")?.jsonPrimitive?.contentOrNull ?: "scanning"
                if (rawStage != prevRawStage) {
                    prevRawStage = rawStage
                    Log.i(
                        "ArenaVpnService",
                        "aether stage=$rawStage cands=${nativeTel?.get("candidates_found")?.jsonPrimitive?.intOrNull ?: 0} " +
                            "err=${nativeTel?.get("last_error")?.jsonPrimitive?.contentOrNull.orEmpty()}"
                    )
                }
                val mappedPhase = if (isWatchdogSoftRebind && rawStage != "connected") {
                    TunnelPhase.RECONNECTING
                } else {
                    mapNativeStage(rawStage)
                }
                val ep = nativeTel?.get("active_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                val outerEp = nativeTel?.get("outer_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                val innerEp = nativeTel?.get("inner_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                val displayEp = if (outerEp.isNotBlank() && innerEp.isNotBlank()) {
                    "$outerEp → $innerEp"
                } else {
                    ep
                }
                val candidatesFound = nativeTel?.get("candidates_found")?.jsonPrimitive?.intOrNull ?: 0
                if (candidatesFound > 300) {
                    com.arena.vpn.diagnostics.HealthPing.recordTurboRescan(candidatesFound)
                    if (candidatesFound >= 300) {
                        com.arena.vpn.diagnostics.HealthPing.recordTurboGuard()
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTurboGuard(candidatesFound, 300, 1, 12_000L)
                    }
                }
                val exitCc = nativeTel?.get("exit_country")?.jsonPrimitive?.contentOrNull.orEmpty()
                val exitIp = nativeTel?.get("exit_ip")?.jsonPrimitive?.contentOrNull.orEmpty()
                val exitColo = nativeTel?.get("exit_colo")?.jsonPrimitive?.contentOrNull.orEmpty()
                val rtt = nativeTel?.get("rtt_ms")?.jsonPrimitive?.longOrNull ?: 0L
                val downBytes = nativeTel?.get("down_bytes")?.jsonPrimitive?.longOrNull ?: 0L
                val lastErr = nativeTel?.get("last_error")?.jsonPrimitive?.contentOrNull.orEmpty()
                if (lastErr.isNotBlank()) lastFailureReason = lastErr

                // If Aether's scanner has ALREADY found working endpoints and is finalizing best-of-N
                // or establishing the inner hop, never cut it off mid-selection!
                // Never apply this scan-finalization extension to a locked/cached single-peer step,
                // where `ep` is pre-populated at 0ms (`using forced peer <ip>`).
                val isLockedOrCachedStep = step.cachedEndpointUsed.isNotBlank() || candidate.lockPeerNoRescan
                if (!extendedForLiveCandidates &&
                    (candidatesFound > 0 || (ep.isNotBlank() && !isLockedOrCachedStep)) &&
                    (stepDeadline - System.currentTimeMillis()) < 26_000L
                ) {
                    extendedForLiveCandidates = true
                    stepDeadline = System.currentTimeMillis() + 26_000L
                }

                if (mappedPhase != TunnelPhase.CONNECTED) {
                    if (mappedPhase != prevConnPhase || displayEp != prevConnEp || lastErr != prevConnErr) {
                        prevConnPhase = mappedPhase
                        prevConnEp = displayEp
                        prevConnErr = lastErr
                        val progressTel = stepStartingTel.copy(
                            phase = mappedPhase,
                            activeEndpoint = displayEp,
                            lastError = lastErr
                        )
                        publishTelemetry(progressTel, forceWidgetUpdate = false)
                    }
                } else {
                    // The underlying tunnel may be connected while an inside-Tor/Psiphon
                    // listener is merely bound and not yet serving. Never promote the chain
                    // on that signal alone. Pace greetings to avoid filling a held backlog.
                    if (insideOverlay && !overlayReady) {
                        val now = android.os.SystemClock.elapsedRealtime()
                        if (now >= nextOverlayCheckMs) {
                            nextOverlayCheckMs = now + 4_000L
                            overlayReady = AutoPilotSupervisor.socksGreetingAnswered(plan.tunTargetSocksPort)
                        }
                        if (!overlayReady) {
                            val phase = if (candidate.torChainMode == TorChainMode.CHAIN_INSIDE_TUNNEL)
                                TunnelPhase.BOOTSTRAPPING_TOR else TunnelPhase.STARTING_PSIPHON
                            publishTelemetry(stepStartingTel.copy(phase = phase, activeEndpoint = displayEp), forceWidgetUpdate = false)
                            delay(220L)
                            continue
                        }
                        LogBuffer.append("INFO", "[AutoPilot] inside overlay SOCKS listener is answering; checking tunnel readiness")
                    }
                    // Core reports connected!
                    // Unless the user explicitly enabled --no-data-check (skipDataCheck), Aether v2.5.0
                    // has ALREADY performed end-to-end data-plane validation inside the tunnel before
                    // starting socks::serve ("socks5 server listening on ...").
                    val coreAlreadyValidatedDataPlane = !candidate.skipDataCheck ||
                        exitCc.isNotBlank() ||
                        downBytes > 128L

                    if (coreAlreadyValidatedDataPlane) {
                        stepVerified = true
                        verifiedEndpoint = ep.ifBlank { step.cachedEndpointUsed }
                        verifiedOuterHop = outerEp.ifBlank { candidate.resolvedOuterHop() }
                        verifiedInnerHop = innerEp.ifBlank { candidate.resolvedInnerHop() }
                        val connDisplayEp = if (verifiedOuterHop.isNotBlank() && verifiedInnerHop.isNotBlank()) {
                            "$verifiedOuterHop → $verifiedInnerHop"
                        } else {
                            verifiedEndpoint
                        }
                        verifiedRtt = rtt
                        if (candidate.gephChainMode != GephChainMode.CHAIN_INSIDE_TUNNEL) {
                            publishTelemetry(
                                stepStartingTel.copy(
                                    phase = TunnelPhase.CONNECTED,
                                    activeEndpoint = connDisplayEp,
                                    exitIp = exitIp,
                                    exitCountry = exitCc,
                                    exitColo = exitColo,
                                    rttMs = rtt
                                ),
                                forceWidgetUpdate = true
                            )
                        }
                        break
                    } else {
                        // Only reached when --no-data-check was manually forced: verify via exit probe OR live inbound bytes
                        if (settings.vpnMode == VpnRunMode.TUN_VPN && tunPfd == null) {
                            lifecycleMutex.withLock {
                                ensureTunAndHevConfigured(candidate, settings, plan)
                            }
                        }
                        publishTelemetry(
                            stepStartingTel.copy(
                                phase = TunnelPhase.VERIFYING,
                                activeEndpoint = displayEp
                            ),
                            forceWidgetUpdate = false
                        )
                        val preChainProbePort = if (candidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL) {
                            settings.socksPort
                        } else {
                            plan.tunTargetSocksPort
                        }
                        val probeRaw = ArenaNative.nativeProbeExit("127.0.0.1:$preChainProbePort")
                        val probeObj = parseJsonObj(probeRaw)
                        val probeOk = probeObj?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
                        val afterSnap = readCoreSessionSnapshot(jobId)
                        val afterDown = afterSnap?.get("down_bytes")?.jsonPrimitive?.longOrNull ?: 0L
                        val tunRx = if (settings.vpnMode == VpnRunMode.TUN_VPN && tunPfd != null && tProxy.TProxyIsRunning()) {
                            tProxy.TProxyGetStats().getOrNull(3) ?: 0L
                        } else 0L

                        if (probeOk || afterDown > 256L || tunRx > 512L) {
                            stepVerified = true
                            verifiedEndpoint = ep.ifBlank { step.cachedEndpointUsed }
                            verifiedOuterHop = outerEp.ifBlank { candidate.resolvedOuterHop() }
                            verifiedInnerHop = innerEp.ifBlank { candidate.resolvedInnerHop() }
                            verifiedRtt = probeObj?.get("rtt_ms")?.jsonPrimitive?.longOrNull ?: rtt
                            break
                        } else {
                            lastFailureReason = probeObj?.get("error")?.jsonPrimitive?.contentOrNull
                                ?: "Handshake succeeded (--no-data-check) but zero inbound packets arrived"
                            break
                        }
                    }
                }

                delay(220L)
            }

            if (!isGenerationCurrent(generation)) {
                reapOwnedJobIfStillPresent(jobId)
                return
            }

            if (stepVerified) {
                var effectivePlan = plan
                var tunSocksAuth: Socks5Auth? = null

                // ── Topology C: Outer Geph5 Exit inside WARP/MASQUE (`CHAIN_INSIDE_TUNNEL`) ──
                if (candidate.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL) {
                    val bindHost = if (settings.allowLanShare) "0.0.0.0" else "127.0.0.1"
                    val requireAuth = settings.vpnMode == VpnRunMode.TUN_VPN && !settings.allowLanShare
                    val outerGephRes = spawnAndAwaitGephSession(
                        generation = generation,
                        profile = candidate,
                        settings = settings,
                        listenHost = bindHost,
                        preferredPort = settings.gephBindPort,
                        httpProxyPort = 0,
                        upstreamSocks5 = "127.0.0.1:${settings.socksPort}",
                        enableEdgeRouting = true,
                        requireSocksAuth = requireAuth,
                        timeoutMs = 34_000L,
                        progressBaseTel = stepStartingTel.copy(activeEndpoint = verifiedEndpoint)
                    )
                    if (!isGenerationCurrent(generation)) {
                        reapOwnedJobIfStillPresent(jobId)
                        return
                    }
                    if (outerGephRes.isFailure) {
                        lastFailureReason = outerGephRes.exceptionOrNull()?.message ?: "Geph5 outer exit failed"
                        lifecycleMutex.withLock { stopAetherAndGephJobsOnly() }
                        if (cascadeWifiGuard && index < steps.lastIndex && isGenerationCurrent(generation)) {
                            delay(600L)
                        }
                        continue
                    }
                    val (gephOut, gephSnap) = outerGephRes.getOrThrow()
                    activeGephSession = gephOut
                    tunSocksAuth = gephOut.sessionAuth
                    effectivePlan = plan.copy(
                        primarySocksListen = "$bindHost:${gephOut.boundSocksPort}",
                        tunTargetSocksPort = gephOut.boundSocksPort,
                        exitIsTcpOnlyOverlay = false
                    )
                    currentTunTargetPort = gephOut.boundSocksPort
                    val chainEp = listOf(verifiedEndpoint, gephSnap.exitRelay.ifBlank { "Geph5" })
                        .filter { it.isNotBlank() }
                        .joinToString(" → ")
                    publishTelemetry(
                        stepStartingTel.copy(
                            phase = TunnelPhase.CONNECTED,
                            socksListen = effectivePlan.primarySocksListen,
                            activeEndpoint = chainEp,
                            exitCountry = gephSnap.exitCountry,
                            rttMs = gephSnap.rttMs.takeIf { it > 0L } ?: verifiedRtt,
                            warpEnabled = false
                        ),
                        forceWidgetUpdate = true
                    )
                }

                // Ensure Android TUN + hev-socks5-tunnel are configured and pointing to this verified step's SOCKS5 port
                if (settings.vpnMode == VpnRunMode.TUN_VPN) {
                    val tunRes = lifecycleMutex.withLock {
                        ensureTunAndHevConfigured(candidate, settings, effectivePlan, socksAuth = tunSocksAuth)
                    }
                    if (tunRes.isFailure) {
                        val err = tunRes.exceptionOrNull()?.message ?: "Could not establish Android TUN"
                        abortFailedConnectSession(stepStartingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                        return
                    }
                }

                // P1-03: Persist verified clean endpoint & protocol for this physical network!
                if (settings.perIspCacheEnabled && verifiedEndpoint.isNotBlank() &&
                    !candidate.protocol.usesStandaloneOverlay &&
                    candidate.torChainMode == TorChainMode.OFF &&
                    candidate.psiphonChainMode == PsiphonChainMode.OFF &&
                    candidate.gephChainMode == GephChainMode.OFF) {
                    NetworkCacheStore.recordSuccess(
                        filesDir = filesDir,
                        identity = netIdentity,
                        endpoint = verifiedEndpoint,
                        protocol = candidate.protocol,
                        rttMs = verifiedRtt
                    )
                }

                // Persist discovered/updated gateway(s) back into the selected profile when user-owned!
                if (!isSyntheticChainProfile) {
                    persistVerifiedGatewayToProfile(
                        baseProfile = baseProfile,
                        activeCandidate = candidate,
                        endpoint = verifiedEndpoint,
                        outerHop = verifiedOuterHop,
                        innerHop = verifiedInnerHop
                    )
                }

                val sessionStartedMs = System.currentTimeMillis()
                val liveGephForLoop = activeGephSession
                monitorJob = serviceScope.launch {
                    runTelemetryLoop(
                        generation = generation,
                        jobId = jobId,
                        baseProfile = baseProfile,
                        displayProfileId = displayProfileId,
                        displayProfileName = displayProfileName,
                        isSyntheticChainProfile = isSyntheticChainProfile,
                        effectiveEngineMode = effectiveEngineMode,
                        wantsShroudlyFrontEnd = wantsShroudlyFrontEnd || autoOverlayPort > 0,
                        boundFrontPort = if (autoOverlayPort > 0) autoOverlayPort else boundFrontPort,
                        activeCandidate = candidate,
                        settings = settings,
                        plan = effectivePlan,
                        netIdentity = netIdentity,
                        diagnosis = diagnosis,
                        stepNum = stepNum,
                        totalSteps = totalSteps,
                        stepBanner = stageBanner,
                        sessionStartedMs = sessionStartedMs,
                        gephSession = liveGephForLoop
                    )
                }
                return
            }

            if (System.currentTimeMillis() >= stepDeadline) {
                val priorError = lastFailureReason
                lastFailureReason = "Step ${step.id} timed out after its connection budget" +
                    if (priorError.isNotBlank()) "; last error: $priorError" else ""
                LogBuffer.append("WARN", "[AutoPilot] $lastFailureReason; stopping step before fallback")
            } else {
                LogBuffer.append("WARN", "[AutoPilot] step ${step.id} ended before connection: $lastFailureReason")
            }
            // Step failed or timed out -> record cache miss if Step 0, cancel Aether/Geph jobs, advance to next step!
            if (step.cachedEndpointUsed.isNotBlank()) {
                sessionAvoidEndpoints.add(step.cachedEndpointUsed)
                NetworkCacheStore.recordFailure(
                    filesDir = filesDir,
                    networkHash = netIdentity.networkHash,
                    endpoint = step.cachedEndpointUsed,
                    protocol = step.candidateProfile.protocol
                )
            }
            lifecycleMutex.withLock {
                stopAetherAndGephJobsOnly()
            }
            // On Home Wi-Fi with Modem Guard active, allow the router's NAT table & SPI flood window
            // to drain half-open sockets cleanly before starting the next protocol wave!
            if (cascadeWifiGuard && index < steps.lastIndex && isGenerationCurrent(generation)) {
                delay(600L)
            }
        }

        // All cascade steps exhausted without verified data plane
        if (!isGenerationCurrent(generation)) return

        // If `Shroudly -> VLESS -> Aether` passed VLESS handshake but the VLESS node dropped inner tunnels,
        // seamlessly fall back to direct `Shroudly -> Aether`!
        if (isVlessToAetherMode && activeVlessSession != null && settings.vlessLabAutoFallbackAether) {
            lifecycleMutex.withLock { stopVlessSessionOnly() }
            val rescueBaseTel = RuntimeTelemetry(
                phase = TunnelPhase.RECONNECTING,
                activeProfileId = "shroudly-aether-auto-heal",
                activeProfileName = if (isFa) "Shroudly ⇄ Aether (جایگزین خودکار)" else "Shroudly ⇄ Aether (Auto-Healed)",
                protocolSummary = "Shroudly ⇄ Aether",
                vpnMode = settings.vpnMode,
                engineMode = effectiveEngineMode,
                shroudlyChainMode = ShroudlyChainMode.VLESS_WS,
                shroudlyFrontEndActive = boundFrontPort > 0,
                networkLabel = netIdentity.displayLabel
            )
            val rescueRes = startAetherBridgeLeg(
                generation = generation,
                store = store,
                shroudlyFrontPort = boundFrontPort,
                reservedPorts = ShroudlyChainPlanner.reservedPortsFor(settings),
                baseTel = rescueBaseTel
            )
            if (rescueRes.isSuccess && isGenerationCurrent(generation)) {
                promoteBridgeToPrimaryTunnel(
                    generation = generation,
                    store = store,
                    bridge = rescueRes.getOrThrow(),
                    boundFrontPort = boundFrontPort,
                    netIdentity = netIdentity,
                    reasonNoteFa = "جایگزینی خودکار با تانل درهم Shroudly → Aether ✓",
                    reasonNoteEn = "Auto-substituted Shroudly → Aether ✓"
                )
                return
            }
        }

        val finalErr = lastFailureReason.ifBlank {
            if (isFa) "هیچ گیت‌وی سالمی در شرایط فعلی شبکه پاسخ نداد"
            else "All anti-censorship strategies timed out on this network"
        }
        abortFailedConnectSession(
            RuntimeTelemetry(
                phase = TunnelPhase.ERROR,
                activeProfileId = displayProfileId,
                activeProfileName = displayProfileName,
                protocolSummary = baseProfile.summaryBadge(),
                engineMode = effectiveEngineMode,
                shroudlyChainMode = settings.shroudlyChainMode,
                shroudlyFrontEndActive = wantsShroudlyFrontEnd,
                autoPilotActive = settings.autoPilotEnabled,
                networkLabel = netIdentity.displayLabel,
                diagnosis = diagnosis,
                lastError = finalErr
            )
        )
    }

    /**
     * Establishes Android VpnService TUN once and keeps it open across Auto-Pilot steps and
     * Watchdog soft-rebinds. Only restarts hev-socks5-tunnel on the existing FD if target port
     * or UDP/TCP overlay mode changed (100% fdsan-safe since extern_tun_fd is borrowed, not closed).
     */
    internal fun ArenaVpnService.ensureTunAndHevConfigured(
        profile: ArenaProfile,
        settings: GlobalSettings,
        plan: AetherCommandBuilder.BuiltTunnelPlan,
        socksAuth: Socks5Auth? = null
    ): Result<Unit> = runCatching {
        val self = this
        if (!TProxyService.ensureLoaded(ArenaNative.resolvedLibraryDir(self))) {
            error("libhev-socks5-tunnel.so is not loaded")
        }

        currentOptimizeStreaming = settings.optimizeStreamingQuality
        val mtu = plan.effectiveTunMtu
        val isGephOuter = profile.protocol == AetherProtocol.GEPH_ONLY ||
            profile.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL
        val useMapDns = settings.fakeDnsEnabled || plan.exitIsTcpOnlyOverlay || isGephOuter
        // BUG-2026-147: the signature must describe what is *installed*, not what was typed.
        //
        // `resolveTunnelDnsServers` normalizes -- trims, dedupes, drops unusable literals, falls
        // back -- so signing the raw string meant a whitespace or separator edit tore the tunnel
        // down and rebuilt it for an identical resolver set. The VLESS path below already signs
        // the resolved list; this one did not, which made the same file inconsistent with itself.
        val tunDnsServers = if (useMapDns) {
            listOf("198.18.0.2")
        } else {
            AetherCommandBuilder.resolveTunnelDnsServers(
                settings.tunnelDns,
                enableIpv6 = settings.enableIpv6Tun
            )
        }
        val desiredTunSig = buildString {
            append(mtu).append('|')
            append(settings.enableIpv6Tun).append('|')
            append(useMapDns).append('|')
            if (!useMapDns) append(tunDnsServers.joinToString(","))
            append('|').append(settings.splitTunnelMode.name).append('|')
            if (settings.splitTunnelMode != SplitTunnelMode.ALL_APPS) {
                append(settings.selectedApps.sorted().joinToString(","))
            }
        }

        var pfd = tunPfd
        if (tunManager.needsTunRebuild(desiredTunSig)) {
            // MTU, DNS, IPv6, or Split-Tunnel app selection changed — cleanly rebuild tun0
            stopHevTunnelVerified("tun-rebuild")
            currentHevSocksPort = -1
            currentHevTcpOnly = false
            currentHevAuthSig = ""
            runCatching { pfd?.close() }
            if (pfd != null) com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTunEvent(
                eventId = com.arena.vpn.diagnostics.DiagnosticsLogIds.TUN_CLOSE,
                tunSig = currentTunSignature,
                mtu = mtu,
                details = "reason=tun-rebuild",
                level = "INFO"
            )
            tunPfd = null
            pfd = null
            // MTU change triggers rebuild — record as update
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTunEvent(
                eventId = com.arena.vpn.diagnostics.DiagnosticsLogIds.TUN_UPDATE_MTU,
                tunSig = desiredTunSig,
                mtu = mtu,
                details = "rebuild",
                level = "INFO"
            )
        }

        if (pfd == null) {
            val builder = Builder()
                .setSession("Arena • ${profile.summaryBadge()}")
                .setMtu(mtu)
                .addAddress("198.18.0.1", 24)
                .addRoute("0.0.0.0", 0)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            builder.setConfigureIntent(openAppPendingIntent)

            if (settings.enableIpv6Tun) {
                builder.addAddress("fc00::1", 128)
                builder.addRoute("::", 0)
            }

            // Always prefer Mapped DNS 198.18.0.2 when fakeDnsEnabled so switching between UDP & TCP overlays never requires recreating tun0
            // Same list the signature was computed from, so the two cannot disagree. Still wrapped:
            // `resolveTunnelDnsServers` validates every entry, so this should not throw, but a
            // rejected DNS server must never take down the whole tunnel bring-up.
            tunDnsServers.forEach { dnsIp ->
                runCatching { builder.addDnsServer(dnsIp) }.onFailure {
                    LogBuffer.append(
                        "WARN",
                        "[TUN] addDnsServer rejected '$dnsIp': ${it.javaClass.simpleName}"
                    )
                }
            }

            // Prevent routing loops by ALWAYS keeping our own UID outside TUN, plus apply Split Tunneling
            applySplitTunnelToBuilder(builder, settings)

            pfd = builder.establish()
                ?: error("VPN permission not granted or blocked by another Always-On VPN")
            tunPfd = pfd
            currentTunSignature = desiredTunSig
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTunEvent(
                eventId = com.arena.vpn.diagnostics.DiagnosticsLogIds.TUN_CREATE,
                tunSig = desiredTunSig,
                mtu = mtu,
                details = "profile=${profile.id.take(16)} mode=${settings.vpnMode.name}",
                level = "INFO"
            )
        }
        syncUnderlyingPhysicalNetwork()

        val authSig = if (socksAuth != null) "${socksAuth.user}:${socksAuth.pass}" else ""
        val needsHevRestart = tunManager.needsHevRestart(plan.tunTargetSocksPort, plan.exitIsTcpOnlyOverlay, authSig)

        if (needsHevRestart) {
            stopHevTunnelVerified("port-change")
            val hevConfigFile = File(cacheDir, "hev_socks5_tunnel.yml")
            hevConfigFile.writeText(
                AetherCommandBuilder.buildHevSocks5TunnelYaml(
                    socksPort = plan.tunTargetSocksPort,
                    mtu = mtu,
                    enableIpv6 = settings.enableIpv6Tun,
                    enableMapDns = useMapDns,
                    tcpOnlyOverlay = plan.exitIsTcpOnlyOverlay,
                    socksAuth = socksAuth
                )
            )
            val started = tProxy.TProxyStartService(hevConfigFile.absolutePath, pfd!!.fd)
            if (!started) {
                runCatching { pfd?.close() }
                tunPfd = null
                currentHevSocksPort = -1
                currentHevAuthSig = ""
                error("hev-socks5-tunnel failed to start")
            }
            currentHevSocksPort = plan.tunTargetSocksPort
            currentHevTcpOnly = plan.exitIsTcpOnlyOverlay
            currentHevAuthSig = authSig
        }
    }

    internal suspend fun ArenaVpnService.spawnAndAwaitGephSession(
        generation: Long,
        profile: ArenaProfile,
        settings: GlobalSettings,
        listenHost: String,
        preferredPort: Int,
        httpProxyPort: Int,
        upstreamSocks5: String,
        enableEdgeRouting: Boolean,
        requireSocksAuth: Boolean,
        timeoutMs: Long,
        progressBaseTel: RuntimeTelemetry
    ): Result<Pair<GephRelaySession, GephRelaySnapshot>> { val self = this; return withContext(Dispatchers.IO) gephScan@ {
        val nativeLibDir = ArenaNative.resolvedLibraryDir(self)
        val stateDir = File(filesDir, "geph5").apply { mkdirs() }
        val edgePolicy = ShroudlyChainPlanner.gephEdgePolicy(profile, settings, enableEdgeRouting)
        val matcher = if (edgePolicy.blockAds) {
            ShroudlyAdBlocker.getOrLoadMatcher(applicationContext, settings.shroudlyAdBlockAllowlist)
        } else null
        val isFa = settings.language == AppLanguage.PERSIAN
        val upstreamPort = upstreamSocks5.trim()
            .substringAfterLast(':', "")
            .substringBefore('/')
            .toIntOrNull()
            ?.takeIf { it in 1..65535 } ?: 0
        val callerJob = coroutineContext[Job]
        val directWifiGuard = upstreamPort <= 0 && isWifiModemGuardActive(settings)

        val session = GephRelaySession(
            nativeLibDir = nativeLibDir,
            stateDir = stateDir,
            region = profile.gephRegion,
            plusSecret = profile.gephPlusSecret,
            directExit = profile.gephDirectExit,
            upstreamSocksPort = upstreamPort,
            forceTcpBridges = profile.gephForceTcpBridges,
            wifiModemGuard = directWifiGuard,
            enableEdgeRouting = enableEdgeRouting,
            bypassDomesticIr = edgePolicy.domesticDirect,
            directDomains = edgePolicy.directDomains,
            blockAds = edgePolicy.blockAds,
            adBlockMatcher = matcher,
            protectDirectSocket = { sock -> runCatching { protect(sock) } },
            protectDirectDatagramSocket = { ds -> runCatching { protect(ds) } },
            onEvent = { ev ->
                if (callerJob?.isActive == false || sessionGeneration.get() != generation) return@GephRelaySession
                when (ev) {
                    is GephRelayEvent.Pow -> {
                        val pct = (ev.progress * 100.0).toInt().coerceIn(0, 100)
                        val label = if (isFa) {
                            "ثبت اولیه ضدسانسور Geph5 ($pct٪ — فقط یک‌بار)..."
                        } else {
                            "One-time Geph5 anti-censorship setup ($pct%)..."
                        }
                        publishTelemetry(
                            progressBaseTel.copy(
                                phase = TunnelPhase.SOLVING_GEPH_POW,
                                autoPilotStageLabel = label
                            ),
                            forceWidgetUpdate = false
                        )
                    }
                    is GephRelayEvent.Stage -> {
                        publishTelemetry(
                            progressBaseTel.copy(
                                phase = TunnelPhase.STARTING_GEPH,
                                autoPilotStageLabel = ev.detail.ifBlank { progressBaseTel.autoPilotStageLabel }
                            ),
                            forceWidgetUpdate = false
                        )
                    }
                    // Note: `GephRelaySession.handleRelayEvent` already records Stage, Pow milestones,
                    // Connected, Warn, and Error once in `LogBuffer` without duplicate lines.
                    is GephRelayEvent.Warn,
                    is GephRelayEvent.Error,
                    is GephRelayEvent.Connected,
                    is GephRelayEvent.Stats -> Unit
                }
            }
        )

        val activePorts = buildSet {
            addAll(ShroudlyChainPlanner.reservedPortsFor(settings))
            activeShroudlySession?.boundSocksPort?.takeIf { it in 1..65535 }?.let { add(it) }
            activeShroudlySession?.boundDohPort?.takeIf { it in 1..65535 }?.let { add(it) }
            activeShroudlySession?.boundHttpPort?.takeIf { it in 1..65535 }?.let { add(it) }
            activeGephSession?.boundSocksPort?.takeIf { it in 1..65535 }?.let { add(it) }
        }
        val reservedPorts = activePorts - setOf(preferredPort)
        val startRes = session.start(
            listenHost = listenHost,
            preferredPort = preferredPort,
            requireSocksAuth = requireSocksAuth,
            reservedPorts = reservedPorts,
            httpProxyPort = httpProxyPort
        )
        if (startRes.isFailure) {
            val cause = startRes.exceptionOrNull()
            com.arena.vpn.util.LogBuffer.append("WARN", "[Geph] start failed on $listenHost:$preferredPort reserved=$reservedPorts cause=${cause?.message}")
            return@gephScan Result.failure(
                cause ?: IllegalStateException("Could not start Geph5 relay")
            )
        }
        session.setStandbyMode(!isDeviceInteractive())

        val connRes = session.awaitConnected(
            timeoutMs = timeoutMs,
            cancelCheck = { callerJob?.isActive == false || sessionGeneration.get() != generation }
        )
        if (connRes.isFailure) {
            runCatching { session.stop() }
            return@gephScan Result.failure(
                connRes.exceptionOrNull() ?: IllegalStateException("Geph5 handshake timed out")
            )
        }
        Result.success(session to connRes.getOrThrow())
    } }

