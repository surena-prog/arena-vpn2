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
import android.util.Log
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.arena.vpn.R
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.ShroudlyChainTarget
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.vless.VlessNetworkScope
import com.arena.vpn.vless.VlessWsConfig
import com.arena.vpn.vless.VlessWsEngineSession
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

internal suspend fun ArenaVpnService.startTunnelOrchestratorInternal(
        generation: Long,
        explicitProfileId: String?,
        explicitEngineMode: CoreEngineMode?,
        keepExistingTun: Boolean,
        isWatchdogSoftRebind: Boolean
    ) {
        // logcat breadcrumbs: LogBuffer is memory-only, so CI (and field
        // logcat captures) were blind past "launchFreshConnectSession
        // scheduled" — netreg 3295ed5 had to guess where the orchestration
        // stalled. One line per step boundary.
        Log.i(
            "ArenaVpnService",
            "orch: entry gen=$generation profile=$explicitProfileId " +
                "engine=$explicitEngineMode keepTun=$keepExistingTun watchdog=$isWatchdogSoftRebind"
        )
        // If a disconnected manual VLESS Clean-IP scan is running a temporary pre-tunnel, cancel
        // and await its cleanup before bringing up the primary tunnel so native jobs never overlap.
        val runningManualScan = vlessCleanScanJob
        if (runningManualScan?.isActive == true && !isWatchdogSoftRebind) {
            vlessCleanScanEpoch.incrementAndGet()
            vlessCleanScanCancelFlag.set(true)
            runningManualScan.cancel()
            broadcastVlessCleanScanState(
                lastBroadcastVlessScanState.copy(running = false, completed = false, error = "cancelled"),
                force = true
            )
            runCatching { runningManualScan.join() }
        }

        lifecycleMutex.withLock {
            stopTunnelResourcesOnly(closeTun = !keepExistingTun)
        }
        Log.i("ArenaVpnService", "orch: pre-clean done gen=$generation")
        if (!isGenerationCurrent(generation)) return

        var store = ArenaRepository.loadStore(this)
        Log.i(
            "ArenaVpnService",
            "orch: store loaded engine=${store.settings.engineMode} active=${store.activeProfileId}"
        )
        // The snapshot this orchestrator's edits are based on; lets the save merge with a
        // concurrent UI write instead of overwriting it (`BUG-2026-050`).
        val storeBase = store
        var storeUpdated = false
        if (explicitProfileId != null && store.profiles.any { it.id == explicitProfileId }) {
            store = store.copy(activeProfileId = explicitProfileId)
            storeUpdated = true
        }
        if (explicitEngineMode != null && store.settings.engineMode != explicitEngineMode) {
            store = store.copy(settings = store.settings.copy(engineMode = explicitEngineMode))
            storeUpdated = true
        }
        if (storeUpdated) {
            ArenaRepository.saveStore(this, store, previous = storeBase)
            sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
        }

        // Smart Network Sense (`SNS-01..05`): Resolve physical wire capabilities in <=480ms (or 0ms cached)
        val (effectiveStore, effectiveSense) = resolveEffectiveStoreForActiveNetwork(store)
        store = effectiveStore
        Log.i("ArenaVpnService", "orch: sns resolved sense=${effectiveSense != null}")

        // Branch into Shroudly Direct C11 engine when ChainMode is DIRECT or HYBRID_SMART
        if (store.settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT &&
            (store.settings.shroudlyChainMode == ShroudlyChainMode.DIRECT ||
                store.settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART)
        ) {
            startShroudlyDirectOrchestrator(
                generation = generation,
                store = store,
                keepExistingTun = keepExistingTun
            )
            return
        }

        // Branch into featherlight zero-Xray VLESS + WebSocket engine whenever VLESS is the exit
        // (`DIRECT`, `AETHER_TO_VLESS`, `SHROUDLY_TO_VLESS`, or `SHROUDLY_AETHER_VLESS`).
        // When `effectiveVlessConnectionMode().aetherIsExit` is true (`VLESS_TO_AETHER` or
        // `SHROUDLY_VLESS_AETHER`), fall through into Aether's orchestrator with VLESS as carrier!
        if (store.settings.isVlessEngineSelected() &&
            !store.settings.effectiveVlessConnectionMode().aetherIsExit
        ) {
            startStandaloneVlessOrchestrator(
                generation = generation,
                store = store,
                keepExistingTun = keepExistingTun
            )
            return
        }

        Log.i("ArenaVpnService", "orch: init native engine...")
        val initRes = initNativeEngine()
        if (initRes.isFailure) {
            val err = initRes.exceptionOrNull()?.message ?: "Native Aether library failed to load"
            Log.i("ArenaVpnService", "orch: native init FAILED: $err")
            abortFailedConnectSession(
                RuntimeTelemetry(
                    phase = TunnelPhase.ERROR,
                    engineMode = store.settings.engineMode,
                    shroudlyChainMode = store.settings.shroudlyChainMode,
                    lastError = err
                )
            )
            return
        }

        Log.i("ArenaVpnService", "orch: native ready")
        val userProfile = ArenaRepository.resolveActiveProfile(store)
        val settings = store.settings
        val effectiveEngineMode = settings.engineMode
        val vlessMode = settings.effectiveVlessConnectionMode()
        val isVlessToAetherMode = settings.isVlessEngineSelected() && vlessMode.aetherIsExit
        val isShroudlyChainedMode = effectiveEngineMode == CoreEngineMode.SHROUDLY_DIRECT &&
            settings.shroudlyChainMode != ShroudlyChainMode.DIRECT &&
            settings.shroudlyChainMode != ShroudlyChainMode.VLESS_WS
        val wantsShroudlyFrontEnd = (!isVlessToAetherMode && (isShroudlyChainedMode || userProfile.useShroudlyFrontEnd)) ||
            (isVlessToAetherMode && vlessMode.usesShroudly)
        cachedLanguage = settings.language
        val isFa = settings.language == AppLanguage.PERSIAN

        currentOptimizeStreaming = settings.optimizeStreamingQuality
        if ((settings.vpnMode != VpnRunMode.TUN_VPN || (isVlessToAetherMode && !isWatchdogSoftRebind)) && tunPfd != null) {
            lifecycleMutex.withLock {
                stopTunnelResourcesOnly(closeTun = true)
            }
        }

        // P1-03: Fingerprint underlying physical network & load cached clean endpoints
        val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(this)
        activeNetworkHash = netIdentity.networkHash
        activeNetworkHandle = netIdentity.physicalNetworkHandle
        activeNetworkLabel = netIdentity.displayLabel
        Log.i("ArenaVpnService", "orch: net identity ${netIdentity.displayLabel}")
        val cacheDb = NetworkCacheStore.load(filesDir)
        val cachedSlot = if (NetworkCacheStore.isKnownNetworkHash(netIdentity.networkHash)) {
            cacheDb.slots[netIdentity.networkHash]
        } else null

        // Reuse fresh diagnosis (<= 10 min) — 3m was too short, caused sequential re-probing
        var diagnosis: NetworkDiagnosisResult? = cachedSlot?.lastDiagnosis?.takeIf {
            (System.currentTimeMillis() - it.diagnosedAtEpochMs) < 600_000L
        }
        // BUG-2026-193: "known" must mean *proven on this network, recently*.
        //
        // This used to be `userProfile.effectiveGateway().isNotBlank() || bestEndpoints.isNotEmpty()`
        // -- any leftover gateway string, of any age, from any network, disabled the pre-connect
        // censorship probe below. The probe is the only thing that tells the planner UDP is dead or
        // Cloudflare edges are unreachable; without it `udpAllowed` defaults to `true` and
        // `cfBlocked` to `false`, which is a guess, not a measurement.
        //
        // A hand-pinned profile peer still counts: the user said so, and it is not an inference.
        val pinnedByUser = userProfile.lockPeerNoRescan && userProfile.effectiveGateway().isNotBlank()
        // FIX تشخیص: بدون diagnosis نباید ادعا کنیم gateway سریع داریم (قبل udpAllowed=true حدس می‌زد و probe را skip می‌کرد)
        val hasKnownFastGateway = pinnedByUser ||
            (diagnosis != null && settings.perIspCacheEnabled && NetworkCacheStore.usableCachedEndpoints(
                slot = cachedSlot,
                udpAllowed = diagnosis.udpQuicReachable,
                nowMs = System.currentTimeMillis()
            ).isNotEmpty())

        val shouldRunProbe = !wantsShroudlyFrontEnd &&
            !isVlessToAetherMode &&
            settings.preConnectCensorshipProbe &&
            diagnosis == null &&
            !hasKnownFastGateway &&
            (settings.autoPilotEnabled || !userProfile.protocol.usesStandaloneOverlay)

        // Start internal loopback Shroudly C11 Anti-DPI front-end when chaining (`SH-02`)
        var boundFrontPort = 0
        var chainedPlan: ShroudlyChainPlanner.ChainedSessionPlan? = null

        if (isVlessToAetherMode) {
            val rawUri = settings.effectiveVlessUri()
            val parsedVless = VlessWsConfig.parse(rawUri)
            if (rawUri.isEmpty() || parsedVless.isFailure) {
                val errDetail = parsedVless.exceptionOrNull()?.message
                    ?: if (isFa) "لینک vless:// را وارد کنید" else "Paste a valid vless:// link first"
                abortFailedConnectSession(
                    RuntimeTelemetry(
                        phase = TunnelPhase.ERROR,
                        engineMode = CoreEngineMode.VLESS_ENGINE,
                        networkLabel = netIdentity.displayLabel,
                        lastError = errDetail
                    )
                )
                return
            }
            val vlessCfg = parsedVless.getOrThrow()
            val modeTitle = if (vlessMode.usesShroudly) "Shroudly → VLESS → Aether" else "VLESS → Aether"
            val startBannerTel = RuntimeTelemetry(
                phase = if (isWatchdogSoftRebind) TunnelPhase.RECONNECTING else TunnelPhase.STARTING,
                activeProfileId = if (vlessMode.usesShroudly) "shroudly-vless-aether" else "vless-to-aether",
                activeProfileName = modeTitle,
                protocolSummary = modeTitle,
                vpnMode = settings.vpnMode,
                engineMode = CoreEngineMode.VLESS_ENGINE,
                shroudlyFrontEndActive = vlessMode.usesShroudly,
                networkLabel = netIdentity.displayLabel,
                autoPilotStageLabel = if (isFa) {
                    if (vlessMode.usesShroudly) {
                        "گام ۱: راه‌اندازی سپر Shroudly و پل میانی VLESS (${vlessCfg.remark})..."
                    } else {
                        "گام ۱: برقراری اتصال مستقیم به سرور VLESS (${vlessCfg.remark})..."
                    }
                } else {
                    if (vlessMode.usesShroudly) {
                        "Step 1: Starting Shroudly C11 & middle VLESS bridge (${vlessCfg.remark})..."
                    } else {
                        "Step 1: Connecting direct VLESS carrier (${vlessCfg.remark})..."
                    }
                }
            )
            publishTelemetry(startBannerTel, forceWidgetUpdate = true)
            promoteToForeground(startBannerTel)

            val reserved = ShroudlyChainPlanner.reservedPortsFor(settings)
            val wifiGuard = isWifiModemGuardActive(settings, netIdentity)
            if (vlessMode.usesShroudly) {
                val frontSession = ShroudlyEngineSession(
                    context = applicationContext,
                    onIpBlockAlert = {}
                )
                val frontRes = startProvisionalShroudlySession(generation, frontSession) {
                    frontSession.start(
                        listenHost = "127.0.0.1",
                        preferredPort = 0,
                        requireSocksAuth = false,
                        strategy = settings.shroudlyStrategy,
                        dropQuic = false,
                        ipv4Only = settings.shroudlyIpv4Only,
                        preferIpv6 = settings.shroudlyPreferIpv6,
                        dnsMode = settings.shroudlyDnsMode,
                        customDnsServer = settings.shroudlyCustomDnsServer,
                        dnsStrict = settings.shroudlyDnsStrict,
                        adBlockEnabled = false,
                        adBlockAllowRaw = "",
                        customStrategySpec = settings.shroudlyCustomStrategySpec,
                        smartQuic = false,
                        udpDesync = settings.shroudlyUdpDesync,
                        udpFakeTtl = settings.shroudlyUdpFakeTtl,
                        udpFakeRepeats = settings.shroudlyUdpFakeRepeats,
                        fakeSni = settings.shroudlyFakeSni,
                        fakeTtl = settings.shroudlyFakeSni.length.let { settings.shroudlyFakeTtl },
                        bypassDomesticIr = false,
                        chainTarget = ShroudlyChainTarget.WarpRelay(vlessCfg.serverAddress, "vless-bridge"),
                        reservedPorts = reserved,
                        wifiModemGuard = wifiGuard,
                        dataSaverEnabled = settings.dataSaverEnabled
                    )
                }
                if (!isGenerationCurrent(generation)) {
                    frontSession.stop()
                    return
                }
                if (frontRes.isFailure) {
                    val err = frontRes.exceptionOrNull()?.message ?: "Shroudly front-end failed"
                    abortFailedConnectSession(startBannerTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                    return
                }
                boundFrontPort = frontRes.getOrThrow()
                frontSession.setStandbyMode(!isDeviceInteractive())
                activeShroudlySession = frontSession
            }

            // Scan/verify Clean IP before connecting (Direct ISP when boundFrontPort == 0,
            // or through the established Shroudly C11 front-end when boundFrontPort > 0)
            val routeLabelForBridge = if (boundFrontPort > 0) "Shroudly C11" else "Direct ISP"
            val resolvedBridgeClean = resolveOrScanOptimalVlessEndpoint(
                generation = generation,
                settings = settings,
                vlessCfg = vlessCfg,
                upstreamSocksPort = boundFrontPort,
                routeLabelFa = if (boundFrontPort > 0) "سپر Shroudly" else "اینترنت مستقیم",
                routeLabelEn = routeLabelForBridge,
                baseTel = startBannerTel
            )
            if (!isGenerationCurrent(generation)) {
                stopCoreJobOnly()
                return
            }

            val vlessBridge = VlessWsEngineSession(
                config = vlessCfg,
                shroudlyFrontPort = boundFrontPort,
                upstreamLabel = if (boundFrontPort > 0) "Shroudly C11" else "Direct Socket",
                upstreamSocksAuth = socksAuthForActiveEndpoint(boundFrontPort),
                cleanEndpointOverride = resolvedBridgeClean.bestEndpoint,
                backupCleanEndpoints = resolvedBridgeClean.backupEndpoints,
                dropQuicOnWs = settings.effectiveVlessDropQuicOnWs(),
                bypassDomesticIr = false,
                directDomains = emptySet(),
                adBlockMatcher = null,
                protectSocket = if (boundFrontPort <= 0) ({ s -> if (tunPfd != null) runCatching { protect(s) } }) else null,
                protectDatagramSocket = if (boundFrontPort <= 0) ({ d -> if (tunPfd != null) runCatching { protect(d) } }) else null,
                warmPoolEnabled = settings.vlessWarmPoolEnabled,
                wsObfsPaddingEnabled = settings.vlessWsObfsPaddingEnabled,
                staggeredRaceEnabled = settings.vlessStaggeredRaceEnabled,
                persistentUdpEnabled = settings.vlessPersistentUdpEnabled,
                wifiModemGuardActive = wifiGuard,
                preferIpv6 = settings.effectiveVlessPreferIpv6(),
                allowIpv6Fallback = settings.effectiveVlessAllowIpv6Fallback(),
                networkScope = VlessNetworkScope.current(this)
            )
            val vlessBind = vlessBridge.start(
                listenHost = "127.0.0.1",
                preferredPort = 0,
                requireSocksAuth = false,
                reservedPorts = reserved + setOfNotNull(boundFrontPort.takeIf { it > 0 })
            )
            if (vlessBind.isFailure) {
                val err = vlessBind.exceptionOrNull()?.message ?: "VLESS bridge failed to bind"
                abortFailedConnectSession(startBannerTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                return
            }
            val verifyVless = verifyProvisionalVlessSession(generation, vlessBridge)
            if (!isGenerationCurrent(generation)) {
                vlessBridge.stop()
                stopCoreJobOnly()
                return
            }
            if (verifyVless.isFailure) {
                vlessBridge.stop()
                if (settings.vlessLabAutoFallbackAether) {
                    LogBuffer.append(
                        "WARN",
                        "[VLESS-Lab] VLESS hop unreachable (${verifyVless.exceptionOrNull()?.message}); auto-replacing with Shroudly -> Aether"
                    )
                    if (boundFrontPort <= 0) {
                        val rescueFront = ShroudlyEngineSession(context = applicationContext, onIpBlockAlert = {})
                        val rfRes = startProvisionalShroudlySession(generation, rescueFront) {
                            rescueFront.start(
                                listenHost = "127.0.0.1",
                                preferredPort = 0,
                                requireSocksAuth = false,
                                strategy = settings.shroudlyStrategy,
                                dropQuic = false,
                                ipv4Only = settings.shroudlyIpv4Only,
                                preferIpv6 = settings.shroudlyPreferIpv6,
                                dnsMode = settings.shroudlyDnsMode,
                                customDnsServer = settings.shroudlyCustomDnsServer,
                                dnsStrict = settings.shroudlyDnsStrict,
                                adBlockEnabled = false,
                                adBlockAllowRaw = "",
                                customStrategySpec = settings.shroudlyCustomStrategySpec,
                                smartQuic = false,
                                udpDesync = settings.shroudlyUdpDesync,
                                udpFakeTtl = settings.shroudlyUdpFakeTtl,
                                udpFakeRepeats = settings.shroudlyUdpFakeRepeats,
                                fakeSni = settings.shroudlyFakeSni,
                                fakeTtl = settings.shroudlyFakeTtl,
                                bypassDomesticIr = false,
                                chainTarget = ShroudlyChainTarget.WarpRelay("auto-h2", "identities/aether-masque.toml"),
                                reservedPorts = reserved,
                                wifiModemGuard = wifiGuard,
                                dataSaverEnabled = settings.dataSaverEnabled
                            )
                        }
                        if (!isGenerationCurrent(generation)) {
                            rescueFront.stop()
                            stopCoreJobOnly()
                            return
                        }
                        if (rfRes.isSuccess) {
                            boundFrontPort = rfRes.getOrThrow()
                            rescueFront.setStandbyMode(!isDeviceInteractive())
                            activeShroudlySession = rescueFront
                        }
                    }
                    publishTelemetry(
                        startBannerTel.copy(
                            activeProfileName = if (isFa) "Shroudly ⇄ Aether (جایگزین خودکار)" else "Shroudly ⇄ Aether (Auto-Healed)",
                            protocolSummary = "Shroudly → Aether",
                            autoPilotStageLabel = if (isFa) {
                                "SNI/آدرس VLESS پاسخ نداد — جایگزینی خودکار با تانل درهم Shroudly → Aether..."
                            } else {
                                "VLESS SNI/address unreachable — auto-substituting Shroudly → Aether..."
                            }
                        ),
                        forceWidgetUpdate = true
                    )
                    val fallbackPlan = if (boundFrontPort > 0) {
                        val warpSettings = settings.copy(
                            shroudlyChainMode = when (settings.vlessLabAetherHop) {
                                VlessAetherHop.ACTIVE_PROFILE -> ShroudlyChainMode.ACTIVE_AETHER_PROFILE
                                VlessAetherHop.GEPH_AUTO -> ShroudlyChainMode.GEPH
                                VlessAetherHop.WARP_AUTO -> ShroudlyChainMode.WARP
                            }
                        )
                        ShroudlyChainPlanner.buildForShroudlyMode(
                            settings = warpSettings,
                            activeProfile = userProfile,
                            shroudlyPort = boundFrontPort,
                            diagnosis = diagnosis,
                            cachedSlot = cachedSlot,
                            avoidEndpoints = HashSet(sessionAvoidEndpoints),
                            wifiModemGuard = wifiGuard,
                            useSmartIpStack = settings.smartNetworkSenseEnabled,
                            nowMs = System.currentTimeMillis()
                        ).copy(
                            profileId = "shroudly-aether-auto-heal",
                            profileNameFa = "Shroudly ⇄ Aether (جایگزین خودکار VLESS)",
                            profileNameEn = "Shroudly ⇄ Aether (Auto-Healed VLESS)",
                            summaryBadge = "Shroudly ⇄ Aether"
                        )
                    } else null
                    chainedPlan = fallbackPlan
                } else {
                    val rawErr = verifyVless.exceptionOrNull()?.message ?: "VLESS bridge unreachable"
                    val msg = if (isFa) {
                        "سرور میانی VLESS پاسخ نداد ($rawErr) — کلید جایگزینی خودکار یا آی‌پی تمیز را بررسی کنید"
                    } else {
                        "Middle VLESS server failed ($rawErr) — check Clean IP / SNI or enable Auto-Fallback"
                    }
                    abortFailedConnectSession(startBannerTel.copy(phase = TunnelPhase.ERROR, lastError = msg))
                    return
                }
            } else {
                vlessBridge.setStandbyMode(!isDeviceInteractive())
                activeVlessIsMiddleCarrier = true
                activeVlessSession = vlessBridge
                activePreVlessUpstreamPort = boundFrontPort
                activePreVlessRouteLabel = routeLabelForBridge
                val dialHost = vlessBridge.resolvedDialTarget().first
                val isCfHosted = ShroudlyChainPlanner.isCloudflareHairpinProneVless(vlessCfg, dialHost)
                chainedPlan = ShroudlyChainPlanner.buildForVlessToAether(
                    settings = settings,
                    activeProfile = userProfile,
                    vlessLocalSocksPort = vlessBind.getOrThrow(),
                    vlessRemark = vlessCfg.remark,
                    wifiModemGuard = wifiGuard,
                    cloudflareHostedVless = isCfHosted
                )
            }
        } else if (wantsShroudlyFrontEnd) {
            val frontStrategy = if (isShroudlyChainedMode) {
                settings.shroudlyStrategy
            } else {
                userProfile.shroudlyProfileStrategy
            }
            val prelimTitle = if (isShroudlyChainedMode) {
                ChainTitles.modeTitle(
                    mode = settings.shroudlyChainMode,
                    psiphonRegion = settings.shroudlyChainPsiphonRegion,
                    activeProfileName = userProfile.name,
                    lang = settings.language,
                    gephRegion = settings.shroudlyChainGephRegion
                )
            } else {
                userProfile.name
            }
            val prelimSummary = if (isShroudlyChainedMode) {
                "Shroudly ${settings.shroudlyChainMode.shortBadge}"
            } else {
                userProfile.summaryBadge()
            }

            val frontStartingTel = RuntimeTelemetry(
                phase = if (isWatchdogSoftRebind) TunnelPhase.RECONNECTING else TunnelPhase.STARTING,
                activeProfileId = userProfile.id,
                activeProfileName = prelimTitle,
                protocolSummary = prelimSummary,
                vpnMode = settings.vpnMode,
                engineMode = effectiveEngineMode,
                shroudlyChainMode = settings.shroudlyChainMode,
                shroudlyFrontEndActive = true,
                autoRecoveriesCount = sessionAutoRecoveries,
                networkLabel = netIdentity.displayLabel,
                autoPilotStageLabel = if (isFa) {
                    "راه‌اندازی سپر C11 شرادلی و اتصال به لایه تغییر IP..."
                } else {
                    "Starting Shroudly C11 Anti-DPI front-end & IP relay..."
                }
            )
            publishTelemetry(frontStartingTel, forceWidgetUpdate = true)
            promoteToForeground(frontStartingTel)

            val frontSession = ShroudlyEngineSession(
                context = applicationContext,
                onIpBlockAlert = { /* Suppressed automatically for chained carrier legs */ }
            )
            val prelimTarget = when {
                isShroudlyChainedMode && settings.shroudlyChainMode == ShroudlyChainMode.GEPH ->
                    ShroudlyChainTarget.GephRelay(settings.socksPort, settings.shroudlyChainGephRegion)
                isShroudlyChainedMode && settings.shroudlyChainMode == ShroudlyChainMode.PSIPHON ->
                    ShroudlyChainTarget.PsiphonRelay(settings.socksPort)
                isShroudlyChainedMode && settings.shroudlyChainMode == ShroudlyChainMode.TOR ->
                    ShroudlyChainTarget.TorRelay(settings.socksPort)
                else ->
                    ShroudlyChainTarget.WarpRelay("auto", "identities/aether.toml")
            }
            val frontRes = startProvisionalShroudlySession(generation, frontSession) {
                frontSession.start(
                    listenHost = "127.0.0.1",
                    preferredPort = 0,
                    requireSocksAuth = false,
                    strategy = frontStrategy,
                    dropQuic = false,
                    ipv4Only = settings.shroudlyIpv4Only,
                    preferIpv6 = settings.shroudlyPreferIpv6,
                    dnsMode = settings.shroudlyDnsMode,
                    customDnsServer = settings.shroudlyCustomDnsServer,
                    dnsStrict = settings.shroudlyDnsStrict,
                    adBlockEnabled = false,
                    adBlockAllowRaw = "",
                    customStrategySpec = if (isShroudlyChainedMode) settings.shroudlyCustomStrategySpec else "",
                    smartQuic = false,
                    udpDesync = settings.shroudlyUdpDesync,
                    udpFakeTtl = settings.shroudlyUdpFakeTtl,
                    udpFakeRepeats = settings.shroudlyUdpFakeRepeats,
                    fakeSni = settings.shroudlyFakeSni,
                    fakeTtl = settings.shroudlyFakeTtl,
                    bypassDomesticIr = false,
                    chainTarget = prelimTarget,
                    reservedPorts = ShroudlyChainPlanner.reservedPortsFor(settings),
                    wifiModemGuard = isWifiModemGuardActive(settings, netIdentity),
                        dataSaverEnabled = settings.dataSaverEnabled
                )
            }
            if (!isGenerationCurrent(generation)) {
                frontSession.stop()
                return
            }
            if (frontRes.isFailure) {
                val err = frontRes.exceptionOrNull()?.message ?: "Shroudly front-end failed to start"
                abortFailedConnectSession(frontStartingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                return
            }
            boundFrontPort = frontRes.getOrThrow()
            frontSession.setStandbyMode(!isDeviceInteractive())
            activeShroudlySession = frontSession

            val frontWifiGuard = isWifiModemGuardActive(settings, netIdentity)
            chainedPlan = if (isShroudlyChainedMode) {
                ShroudlyChainPlanner.buildForShroudlyMode(
                    settings = settings,
                    activeProfile = userProfile,
                    shroudlyPort = boundFrontPort,
                    diagnosis = diagnosis,
                    cachedSlot = cachedSlot,
                    avoidEndpoints = HashSet(sessionAvoidEndpoints),
                    wifiModemGuard = frontWifiGuard,
                    useSmartIpStack = settings.smartNetworkSenseEnabled,
                    nowMs = System.currentTimeMillis()
                )
            } else {
                ShroudlyChainPlanner.buildForProfileFrontEnd(
                    baseProfile = userProfile,
                    settings = settings,
                    shroudlyPort = boundFrontPort,
                    diagnosis = diagnosis,
                    cachedSlot = cachedSlot,
                    avoidEndpoints = HashSet(sessionAvoidEndpoints),
                    wifiModemGuard = frontWifiGuard
                )
            }
        }

        // Keep setup and cascade in separate suspend state machines. The previous
        // monolithic method produced a very large register/control-flow graph in release DEX.
        runPreparedTunnelCascade(
            generation, store, userProfile, netIdentity, cachedSlot, diagnosis,
            wantsShroudlyFrontEnd, isVlessToAetherMode, boundFrontPort, chainedPlan,
            shouldRunProbe, isWatchdogSoftRebind, effectiveSense.preferTcpCarriers
        )
    }
