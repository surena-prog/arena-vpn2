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

internal suspend fun ArenaVpnService.runManualVlessCleanScanInternal(
        deepMode: Boolean,
        scanEpoch: Long = vlessCleanScanEpoch.get()
    ) {
        if (scanEpoch != vlessCleanScanEpoch.get()) return
        if (!vlessCleanScanInFlight.compareAndSet(false, true)) return
        // `BUG-2026-252`: heavy-scan governor. The permit is not just a job counter — inside
        // `runVlessCleanScanInternalLocked` every dial is paced by `ModemConcurrencyLimiter.paceDial`
        // and bounded by its open-socket budget, so the CPE sees a metered stream of NAT entries
        // instead of a burst. The wait for the permit is bounded (`withPermit` returns null on
        // timeout): a scan that cannot start says so, rather than sitting silently forever on a
        // semaphore — the shape that used to look like "the tunnel died and only an app restart
        // helped".
        val isWifiGuard = isWifiModemGuardActive(ArenaRepository.loadStore(this).settings)
        try {
            val started = ModemConcurrencyLimiter.withPermit(isWifiGuard) {
                runVlessCleanScanInternalLocked(deepMode, scanEpoch)
                true
            }
            if (started != true) {
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[VLESS-CleanScan] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.CPE_GUARD_CAPPED} " +
                        "scan skipped: heavy-probe permit not available within " +
                        "${ModemConcurrencyLimiter.PERMIT_WAIT_TIMEOUT_MS / 1000}s (another scan holds it)"
                )
                broadcastVlessCleanScanState(
                    VlessCleanScanState(
                        running = false,
                        completed = false,
                        deepMode = deepMode,
                        error = "busy"
                    ),
                    scanEpoch = scanEpoch,
                    force = scanEpoch == vlessCleanScanEpoch.get()
                )
            }
        } finally {
            // The governor may refuse the work before ever entering the locked body (whose own
            // `finally` owns the normal reset); without this the "in flight" latch would wedge
            // and every later scan would be dropped at `compareAndSet`.
            vlessCleanScanInFlight.set(false)
        }
    }

    private suspend fun ArenaVpnService.runVlessCleanScanInternalLocked(
        deepMode: Boolean,
        scanEpoch: Long
    ) {
        if (scanEpoch != vlessCleanScanEpoch.get()) return
        // already checked in outer, but keep for safety after semaphore wait
        vlessCleanScanCancelFlag.set(false)
        activeBackgroundOps++
        var tempShroudly: ShroudlyEngineSession? = null
        var tempAetherJobId: Long = -1L
        var terminalStateSent = false
        var isFa = true
        var viaTunnel = false
        val scanJob = coroutineContext[Job]

        fun isScanCancelled(): Boolean =
            vlessCleanScanCancelFlag.get() ||
                vlessCleanScanEpoch.get() != scanEpoch ||
                scanJob?.isActive == false

        try {
            runCatching { ShroudlyNative.ensureLoaded(applicationContext) }
            val rawStore = ArenaRepository.loadStore(this)
            val store = resolveEffectiveStoreForActiveNetwork(rawStore).first
            val settings = store.settings
            isFa = settings.language == AppLanguage.PERSIAN
            if (isScanCancelled()) {
                terminalStateSent = true
                broadcastVlessCleanScanState(
                    VlessCleanScanState(running = false, completed = false, deepMode = deepMode, error = "cancelled"),
                    scanEpoch = scanEpoch,
                    force = scanEpoch == vlessCleanScanEpoch.get()
                )
                return
            }
            val rawUri = settings.effectiveVlessUri()
            val parsed = VlessWsConfig.parse(rawUri)
            if (rawUri.isEmpty() || parsed.isFailure) {
                val msg = parsed.exceptionOrNull()?.message
                    ?: if (isFa) "ابتدا لینک vless:// معتبر وارد کنید" else "Enter a valid vless:// link first"
                terminalStateSent = true
                broadcastVlessCleanScanState(
                    VlessCleanScanState(running = false, completed = false, deepMode = deepMode, error = msg),
                    scanEpoch = scanEpoch
                )
                sendOpResult("vless_clean_scan", false, msg)
                return
            }

            val vlessCfg = parsed.getOrThrow()
            val scanBinding = settings.currentVlessScanBinding()
            val vlessMode = settings.effectiveVlessConnectionMode()
            val liveVless = activeVlessSession?.takeIf { it.isRunning }
            val tunnelConnected = currentTelemetry.phase == TunnelPhase.CONNECTED

            var upstreamPort = 0
            var routeLabel = if (isFa) "اینترنت مستقیم" else "Direct ISP"
            var preferredColo = currentTelemetry.exitColo

            if (liveVless != null) {
                upstreamPort = activePreVlessUpstreamPort
                viaTunnel = upstreamPort > 0
                routeLabel = if (viaTunnel) {
                    activePreVlessRouteLabel.ifBlank { if (isFa) "تانل فعال" else "Active Tunnel" }
                } else {
                    if (isFa) "مستقیم (در حال اتصال)" else "Direct (Protected)"
                }
            } else if (tunnelConnected && currentTunTargetPort > 0 && !settings.isVlessEngineSelected() && vlessMode.hasPreVlessTunnel) {
                // User already has Aether or Shroudly connected AND selected a pre-tunneled VLESS mode -> scan through it!
                // (When Direct VLESS or VLESS->Aether is selected, always bind CleanScan sockets directly to the physical ISP via protect(sock)!)
                upstreamPort = currentTunTargetPort
                viaTunnel = true
                routeLabel = if (isFa) "تانل فعال فعلی" else "Current Active Tunnel"
            } else if (!currentTelemetry.phase.isActiveOrTransitioning && vlessMode.hasPreVlessTunnel) {
                // Disconnected + Tunnel Mode selected -> bring up temporary pre-VLESS tunnel so the
                // scan measures true post-tunnel quality!
                viaTunnel = true
                val prepLabel = if (isFa) {
                    "در حال تشکیل موقت ${vlessMode.shortBadge} برای اسکن از دل تانل..."
                } else {
                    "Starting temporary ${vlessMode.shortBadge} pre-tunnel for scan..."
                }
                broadcastVlessCleanScanState(
                    VlessCleanScanState(
                        running = true,
                        completed = false,
                        deepMode = deepMode,
                        viaTunnel = true,
                        routeLabel = prepLabel
                    ),
                    scanEpoch = scanEpoch
                )

                val reserved = ShroudlyChainPlanner.reservedPortsFor(settings)
                var frontPort = 0
                if (vlessMode.usesShroudly && !isScanCancelled()) {
                    val s = ShroudlyEngineSession(context = applicationContext, onIpBlockAlert = {})
                    val sRes = s.start(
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
                        chainTarget = if (vlessMode.usesAether && !vlessMode.aetherIsExit) {
                            ShroudlyChainTarget.WarpRelay("auto-h2", "identities/aether-masque.toml")
                        } else {
                            ShroudlyChainTarget.WarpRelay(vlessCfg.serverAddress, "vless-scan")
                        },
                        reservedPorts = reserved,
                        wifiModemGuard = isWifiModemGuardActive(settings)
                    )
                    if (sRes.isFailure) {
                        val err = sRes.exceptionOrNull()?.message ?: "Shroudly pre-tunnel failed"
                        terminalStateSent = true
                        broadcastVlessCleanScanState(
                            VlessCleanScanState(running = false, completed = false, deepMode = deepMode, viaTunnel = true, error = err),
                            scanEpoch = scanEpoch
                        )
                        sendOpResult("vless_clean_scan", false, err)
                        return
                    }
                    tempShroudly = s
                    if (isScanCancelled()) {
                        terminalStateSent = true
                        broadcastVlessCleanScanState(
                            VlessCleanScanState(running = false, completed = false, deepMode = deepMode, viaTunnel = true, error = "cancelled"),
                            scanEpoch = scanEpoch,
                            force = scanEpoch == vlessCleanScanEpoch.get()
                        )
                        return
                    }
                    frontPort = sRes.getOrThrow()
                    upstreamPort = frontPort
                    routeLabel = "Shroudly C11"
                }

                if (vlessMode.usesAether && !vlessMode.aetherIsExit && !isScanCancelled()) {
                    val tempBridgeRes = startSilentTempAetherForScanner(
                        store = store,
                        shroudlyFrontPort = frontPort,
                        reservedPorts = reserved,
                        cancelFlag = vlessCleanScanCancelFlag,
                        scanEpoch = scanEpoch
                    )
                    if (tempBridgeRes.isFailure) {
                        val err = tempBridgeRes.exceptionOrNull()?.message ?: "Temporary Aether pre-tunnel failed"
                        terminalStateSent = true
                        broadcastVlessCleanScanState(
                            VlessCleanScanState(running = false, completed = false, deepMode = deepMode, viaTunnel = true, error = err),
                            scanEpoch = scanEpoch,
                            force = err == "cancelled" && scanEpoch == vlessCleanScanEpoch.get()
                        )
                        if (err == "cancelled") {
                            val cancelMsg = if (isFa) "اسکن آی‌پی تمیز لغو شد" else "Clean IP scan cancelled"
                            sendOpResult("vless_clean_scan", false, cancelMsg)
                        } else {
                            sendOpResult("vless_clean_scan", false, err)
                        }
                        return
                    }
                    val (jid, bPort, colo) = tempBridgeRes.getOrThrow()
                    tempAetherJobId = jid
                    upstreamPort = bPort
                    if (colo.isNotBlank()) preferredColo = colo
                    routeLabel = if (frontPort > 0) {
                        "Shroudly → Aether${if (colo.isNotBlank()) " ($colo)" else ""}"
                    } else {
                        "Aether${if (colo.isNotBlank()) " ($colo)" else ""}"
                    }
                }
            }

            if (isScanCancelled()) {
                terminalStateSent = true
                broadcastVlessCleanScanState(
                    VlessCleanScanState(running = false, completed = false, deepMode = deepMode, viaTunnel = viaTunnel, error = "cancelled"),
                    scanEpoch = scanEpoch,
                    force = scanEpoch == vlessCleanScanEpoch.get()
                )
                val cancelMsg = if (isFa) "اسکن آی‌پی تمیز لغو شد" else "Clean IP scan cancelled"
                sendOpResult("vless_clean_scan", false, cancelMsg)
                return
            }

            val directProtectTcp: ((Socket) -> Unit)? = if (upstreamPort <= 0) {
                { sock -> if (tunPfd != null) runCatching { protect(sock) } }
            } else null
            val directProtectUdp: ((java.net.DatagramSocket) -> Unit)? = if (upstreamPort <= 0) {
                { dgram -> if (tunPfd != null) runCatching { protect(dgram) } }
            } else null

            val scanNetworkSnapshot = VlessNetworkScope.snapshot(this)
            val scanNetworkScope = scanNetworkSnapshot.scope
            val scanRouteToken = scanNetworkSnapshot.routeToken
            val endpointCacheKey = VlessCleanEndpointMemory.keyFor(scanNetworkScope, vlessCfg, viaTunnel)
            val seeds = (
                VlessCleanEndpointMemory.candidates(endpointCacheKey, filesDir = filesDir).map { it.endpoint } + listOfNotNull(
                    settings.effectiveVlessCleanEndpoint().takeIf { it.isNotBlank() },
                    settings.effectiveVlessTunnelCleanEndpoint().takeIf { it.isNotBlank() }
                )
            ).distinct()

            val upstreamSocksAuth = socksAuthForActiveEndpoint(upstreamPort)
            val doneState = VlessCleanIpScanner.runScan(
                config = vlessCfg,
                upstreamSocksPort = upstreamPort,
                upstreamSocksAuth = upstreamSocksAuth,
                routeLabel = routeLabel,
                deepMode = deepMode,
                poolScope = settings.vlessScanPoolScope,
                multiPort = settings.vlessScanMultiPort,
                customRaw = settings.vlessCustomCleanIps,
                seedEndpoints = seeds,
                filesDir = filesDir,
                cloudFeedEnabled = settings.vlessCloudFeedEnabled,
                cloudFeedUrl = settings.vlessCloudFeedUrl,
                preferredColo = preferredColo,
                onPoolSynced = { cache ->
                    ArenaRepository.recordVlessPoolSynced(this, cache)
                    sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
                },
                earlyStopCleanHits = Int.MAX_VALUE, // Full completion for manual scan so user sees full ranking!
                cancelFlag = vlessCleanScanCancelFlag,
                protectSocket = directProtectTcp,
                protectDatagramSocket = directProtectUdp,
                wifiModemGuard = upstreamPort <= 0 && isWifiModemGuardActive(settings),
                includeIpv6 = settings.effectiveVlessAllowIpv6Fallback(),
                preferIpv6 = settings.effectiveVlessPreferIpv6(),
                ipv6WireReachable = latestNetworkSense?.ipv6WireReachable,
                networkScope = scanNetworkScope,
                onProgress = { broadcastVlessCleanScanState(it, scanEpoch = scanEpoch) }
            )

            if (doneState.error == "cancelled" || isScanCancelled()) {
                terminalStateSent = true
                broadcastVlessCleanScanState(
                    doneState.copy(running = false, completed = false, error = "cancelled"),
                    scanEpoch = scanEpoch,
                    force = scanEpoch == vlessCleanScanEpoch.get()
                )
                val msg = if (isFa) "اسکن آی‌پی تمیز لغو شد" else "Clean IP scan cancelled"
                sendOpResult("vless_clean_scan", false, msg)
                return
            }
            if (VlessNetworkScope.currentRouteToken(this) != scanRouteToken) {
                terminalStateSent = true
                val msg = if (isFa) "شبکه هنگام اسکن تغییر کرد؛ نتیجه کنار گذاشته شد" else "Network changed during scan; result discarded"
                broadcastVlessCleanScanState(doneState.copy(running = false, error = msg), scanEpoch = scanEpoch)
                sendOpResult("vless_clean_scan", false, msg)
                return
            }
            VlessCleanEndpointMemory.rememberVerifiedHits(endpointCacheKey, doneState.hits, filesDir = filesDir)

            if (doneState.bestEndpoint.isNotEmpty()) {
                val chosenBestHit = doneState.hits.firstOrNull {
                    it.endpoint.isNotBlank() && com.arena.vpn.vless.VlessWire.isIpLiteral(it.host)
                }
                val chosenBestEp = chosenBestHit?.endpoint ?: doneState.bestEndpoint
                val chosenBestRtt = chosenBestHit?.vlessRttMs ?: doneState.bestRttMs
                val backupEps = doneState.hits
                    .filter { com.arena.vpn.vless.VlessWire.isIpLiteral(it.host) }
                    .map { it.endpoint.trim() }
                    .filter { it.isNotBlank() && it != chosenBestEp }
                    .distinct()
                    .take(4)
                val applied = applySelectedVlessCleanEndpoint(
                    endpoint = chosenBestEp,
                    rttMs = chosenBestRtt,
                    viaTunnel = viaTunnel,
                    silentToast = true,
                    expectedBinding = scanBinding,
                    backupEndpoints = backupEps
                )
                terminalStateSent = true
                if (!applied) {
                    val msg = if (isFa) {
                        "پروفایل یا مسیر هنگام اسکن تغییر کرد؛ نتیجه کنار گذاشته شد"
                    } else {
                        "Profile or route changed during scan; result discarded"
                    }
                    broadcastVlessCleanScanState(doneState.copy(running = false, error = msg), scanEpoch = scanEpoch)
                    sendOpResult("vless_clean_scan", false, msg)
                    return
                }
                broadcastVlessCleanScanState(
                    doneState.copy(
                        running = false,
                        bestEndpoint = chosenBestEp,
                        bestRttMs = chosenBestRtt,
                        appliedAutomatically = true
                    ),
                    scanEpoch = scanEpoch
                )
                val msg = if (isFa) {
                    "بهترین آی‌پی تمیز ($chosenBestEp • ${chosenBestRtt}ms) از مسیر «$routeLabel» جایگذاری شد ✓"
                } else {
                    "Applied best Clean IP ($chosenBestEp • ${chosenBestRtt}ms) via $routeLabel ✓"
                }
                sendOpResult("vless_clean_scan", true, msg)
            } else {
                terminalStateSent = true
                broadcastVlessCleanScanState(doneState.copy(running = false), scanEpoch = scanEpoch)
                val msg = if (isFa) {
                    "آی‌پی تمیز پاسخگو یافت نشد — حالت «تانل Aether → VLESS» یا لینک خود را بررسی کنید"
                } else {
                    "No responsive VLESS Clean IP found — try 'Aether → VLESS' mode or check config"
                }
                sendOpResult("vless_clean_scan", false, msg)
            }
        } catch (ce: CancellationException) {
            if (!terminalStateSent && scanEpoch == vlessCleanScanEpoch.get()) {
                terminalStateSent = true
                broadcastVlessCleanScanState(
                    lastBroadcastVlessScanState.copy(
                        running = false,
                        completed = false,
                        deepMode = deepMode,
                        viaTunnel = viaTunnel,
                        error = "cancelled"
                    ),
                    scanEpoch = scanEpoch,
                    force = true
                )
            }
            throw ce
        } finally {
            withContext(NonCancellable) {
                if (!terminalStateSent && scanEpoch == vlessCleanScanEpoch.get()) {
                    broadcastVlessCleanScanState(
                        lastBroadcastVlessScanState.copy(
                            running = false,
                            completed = false,
                            deepMode = deepMode,
                            viaTunnel = viaTunnel,
                            error = "cancelled"
                        ),
                        scanEpoch = scanEpoch,
                        force = true
                    )
                }
                if (tempAetherJobId > 0L) {
                    runCatching { aetherSessionManager.stopAndAwait(tempAetherJobId) }
                }
                if (tempShroudly != null) {
                    runCatching { tempShroudly.stop() }
                }
            }
            vlessCleanScanInFlight.set(false)
            activeBackgroundOps--
        }
    }
