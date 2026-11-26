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

internal suspend fun ArenaVpnService.startShroudlyDirectOrchestratorInternal(
        generation: Long,
        store: PersistedStore,
        keepExistingTun: Boolean
    ) {
        val settings = store.settings
        cachedLanguage = settings.language
        currentOptimizeStreaming = settings.optimizeStreamingQuality
        val isFa = settings.language == AppLanguage.PERSIAN

        if (settings.vpnMode != VpnRunMode.TUN_VPN && tunPfd != null) {
            lifecycleMutex.withLock { stopTunnelResourcesOnly(closeTun = true) }
        }

        val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(this)
        activeNetworkHash = netIdentity.networkHash
        activeNetworkLabel = netIdentity.displayLabel
        latestShroudlyBlockAlert = null
        activeHybridDetourPort = 0
        activeHybridDetourLabel = ""

        val isHybridSmart = settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART
        val helperShort = ShroudlyChainPlanner.detourHelperTitle(settings.shroudlyDetourHelper, settings.language)
        val badge = ShroudlyNativePresets.badgeFor(
            settings.shroudlyCustomStrategySpec,
            settings.shroudlyStrategy.badge
        )
        val summaryBadge = if (isHybridSmart) {
            "Shroudly Hybrid • $badge"
        } else {
            "Shroudly • $badge"
        }
        val profileDisplayName = if (isHybridSmart) {
            if (isFa) "هیبرید هوشمند Shroudly (مستقیم + $helperShort)" else "Shroudly Hybrid Smart (Direct + $helperShort)"
        } else {
            if (isFa) "سپر مستقیم Shroudly (بدون سرور)" else "Shroudly Direct Anti-DPI"
        }
        val startingTel = RuntimeTelemetry(
            phase = TunnelPhase.STARTING,
            activeProfileId = if (isHybridSmart) "shroudly-hybrid-smart" else "shroudly-direct",
            activeProfileName = profileDisplayName,
            protocolSummary = summaryBadge,
            vpnMode = settings.vpnMode,
            engineMode = CoreEngineMode.SHROUDLY_DIRECT,
            shroudlyChainMode = settings.shroudlyChainMode,
            networkLabel = netIdentity.displayLabel,
            autoPilotStageLabel = if (isFa) {
                "راه‌اندازی موتور C11 ضد-DPI و DoH چندمسیره..."
            } else {
                "Starting C11 DPI-desync engine & Multi-Race DoH..."
            }
        )
        publishTelemetry(startingTel, forceWidgetUpdate = true)
        promoteToForeground(startingTel)

        val listenHost = if (settings.allowLanShare) "0.0.0.0" else "127.0.0.1"
        val requireSocksAuth = settings.vpnMode == VpnRunMode.TUN_VPN &&
            !settings.allowLanShare &&
            !settings.httpProxyEnabled

        val session = ShroudlyEngineSession(
            context = applicationContext,
            onIpBlockAlert = { alert ->
                handleShroudlyIpBlockAlert(generation, alert)
            }
        )

        val effectiveSpecLabel = ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec)
            ?: settings.shroudlyStrategy.spec

        val startRes = startProvisionalShroudlySession(generation, session) {
            session.start(
                listenHost = listenHost,
                preferredPort = settings.socksPort,
                requireSocksAuth = requireSocksAuth,
                strategy = settings.shroudlyStrategy,
                dropQuic = settings.shroudlyDropQuic,
                ipv4Only = settings.shroudlyIpv4Only,
                preferIpv6 = settings.shroudlyPreferIpv6,
                dnsMode = settings.shroudlyDnsMode,
                customDnsServer = settings.shroudlyCustomDnsServer,
                dnsStrict = settings.shroudlyDnsStrict,
                adBlockEnabled = settings.shroudlyAdBlockEnabled,
                adBlockAllowRaw = settings.shroudlyAdBlockAllowlist,
                customStrategySpec = settings.shroudlyCustomStrategySpec,
                smartQuic = settings.shroudlySmartQuic,
                udpDesync = settings.shroudlyUdpDesync,
                udpFakeTtl = settings.shroudlyUdpFakeTtl,
                udpFakeRepeats = settings.shroudlyUdpFakeRepeats,
                fakeSni = settings.shroudlyFakeSni,
                fakeTtl = settings.shroudlyFakeTtl,
                bypassDomesticIr = settings.shroudlyBypassDomesticIr,
                directDomainsRaw = settings.shroudlyDirectDomains,
                chainTarget = ShroudlyChainTarget.DirectDesync,
                wifiModemGuard = isWifiModemGuardActive(settings, netIdentity),
                dataSaverEnabled = settings.dataSaverEnabled,
                httpProxyPort = if (settings.httpProxyEnabled) settings.httpProxyPort else 0,
                detourBlackhole = settings.shroudlyDetourBlackhole,
                cutNoreplyMs = if (settings.shroudlyFastCutNoreply) 2000 else 0,
                preloadDetourRules = isHybridSmart,
                useDefaultSanctionedList = isHybridSmart && settings.shroudlyUseDefaultSanctionedList,
                detourDomainsRaw = settings.shroudlyDetourDomains,
                undetourDomainsRaw = settings.shroudlyUndetourDomains,
                blockedDomainsRaw = settings.shroudlyBlockedDomains,
                onlyModeEnabled = settings.shroudlyOnlyModeEnabled,
                onlyDomainsRaw = settings.shroudlyOnlyDomains
            )
        }

        if (!isGenerationCurrent(generation)) {
            session.stop()
            return
        }

        if (startRes.isFailure) {
            val err = startRes.exceptionOrNull()?.message ?: "Shroudly engine failed to start"
            abortFailedConnectSession(startingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
            return
        }

        val boundPort = startRes.getOrThrow()
        session.setStandbyMode(!isDeviceInteractive())
        activeShroudlySession = session
        currentTunTargetPort = boundPort

        if (settings.vpnMode == VpnRunMode.TUN_VPN) {
            val tunRes = lifecycleMutex.withLock {
                ensureTunAndHevForShroudly(settings, session)
            }
            if (tunRes.isFailure) {
                val err = tunRes.exceptionOrNull()?.message ?: "Failed to establish Android TUN for Shroudly"
                abortFailedConnectSession(startingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                return
            }
        }

        val listenLabel = "$listenHost:$boundPort"
        val httpLabel = when {
            session.boundHttpPort > 0 -> "$listenHost:${session.boundHttpPort}"
            !requireSocksAuth -> "$listenHost:$boundPort (HTTP CONNECT)"
            else -> ""
        }
        val connectedAt = System.currentTimeMillis()

        val connectedTel = startingTel.copy(
            phase = TunnelPhase.CONNECTED,
            socksListen = listenLabel,
            httpListen = httpLabel,
            activeEndpoint = if (settings.vpnMode == VpnRunMode.PROXY_ONLY) {
                "Local Proxy $listenLabel"
            } else if (isHybridSmart) {
                "Hybrid Direct • $effectiveSpecLabel"
            } else {
                "Direct IP • $effectiveSpecLabel"
            },
            connectedAtEpochMs = connectedAt,
            autoPilotStageLabel = "",
            shroudlyLearnedHosts = session.learnedCount(),
            shroudlyAdBlockRules = ShroudlyAdBlocker.verifiedEntryCount(this),
            shroudlyActiveDns = session.activeDnsSummary(),
            shroudlyOnlyModeActive = session.onlyModeActive
        )
        publishTelemetry(connectedTel, forceWidgetUpdate = true)
        updateForegroundNotification(connectedTel)

        if (isHybridSmart) {
            serviceScope.launch(Dispatchers.IO) {
                startHybridSmartDetourHelperAsync(
                    generation = generation,
                    store = store,
                    shroudlySession = session,
                    shroudlyBoundPort = boundPort,
                    netIdentity = netIdentity
                )
            }
        }

        monitorJob = serviceScope.launch {
            runShroudlyTelemetryLoop(
                generation = generation,
                session = session,
                settings = settings,
                netIdentity = netIdentity,
                summaryBadge = summaryBadge,
                socksListenLabel = listenLabel,
                httpListenLabel = httpLabel,
                sessionStartedMs = connectedAt
            )
        }
    }
