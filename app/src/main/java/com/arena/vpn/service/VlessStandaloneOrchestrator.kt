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

internal suspend fun ArenaVpnService.startStandaloneVlessOrchestratorInternal(
    generation: Long,
    store: PersistedStore,
    keepExistingTun: Boolean
) {
        val self = this
        val settings = store.settings
        cachedLanguage = settings.language
        currentOptimizeStreaming = settings.optimizeStreamingQuality
        val isFa = settings.language == AppLanguage.PERSIAN

        // Preserve `tun0` seamlessly across Watchdog / Roaming soft-rebinds (`keepExistingTun == true`)
        // so phone traffic never leaks out on the physical ISP link; close `tun0` on cold starts or Proxy-Only switches!
        if ((settings.vpnMode != VpnRunMode.TUN_VPN || !keepExistingTun) && tunPfd != null) {
            lifecycleMutex.withLock { stopTunnelResourcesOnly(closeTun = true) }
        }

        val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(self)
        activeNetworkHash = netIdentity.networkHash
        activeNetworkLabel = netIdentity.displayLabel
        latestShroudlyBlockAlert = null

        val rawUri = settings.effectiveVlessUri()
        if (rawUri.isEmpty()) {
            val msg = if (isFa) {
                "ابتدا لینک کانفیگ vless:// (نوع WebSocket) را در بخش مستقل VLESS صفحه اصلی وارد کنید"
            } else {
                "Paste a vless:// WebSocket config link in the VLESS panel on Home first"
            }
            abortFailedConnectSession(
                RuntimeTelemetry(
                    phase = TunnelPhase.ERROR,
                    engineMode = CoreEngineMode.VLESS_ENGINE,
                    networkLabel = netIdentity.displayLabel,
                    lastError = msg
                )
            )
            return
        }

        val parsedRes = VlessWsConfig.parse(rawUri)
        if (parsedRes.isFailure) {
            val rawErr = parsedRes.exceptionOrNull()?.message ?: "Invalid vless:// link"
            val msg = if (isFa) "کانفیگ VLESS نامعتبر: $rawErr" else "Invalid VLESS config: $rawErr"
            abortFailedConnectSession(
                RuntimeTelemetry(
                    phase = TunnelPhase.ERROR,
                    engineMode = CoreEngineMode.VLESS_ENGINE,
                    networkLabel = netIdentity.displayLabel,
                    lastError = msg
                )
            )
            return
        }
        val vlessCfg = parsedRes.getOrThrow()
        val vlessMode = settings.effectiveVlessConnectionMode()
        val useShroudly = vlessMode.usesShroudly
        val useMiddleAether = vlessMode.usesAether && !vlessMode.aetherIsExit

        val profileTitle = when {
            useMiddleAether && useShroudly -> "Shroudly → Aether → ${vlessCfg.remark}"
            useMiddleAether -> "Aether → ${vlessCfg.remark}"
            useShroudly -> "Shroudly → ${vlessCfg.remark}"
            else -> "VLESS Direct • ${vlessCfg.remark}"
        }
        val summaryBadge = when {
            useMiddleAether && useShroudly -> "Shroudly → Aether → VLESS"
            useMiddleAether -> "Aether → VLESS"
            useShroudly -> "Shroudly → VLESS"
            else -> "VLESS Direct (${vlessCfg.summaryBadge()})"
        }

        val startingTel = RuntimeTelemetry(
            phase = TunnelPhase.STARTING,
            activeProfileId = "vless-${vlessMode.name.lowercase()}",
            activeProfileName = profileTitle,
            protocolSummary = summaryBadge,
            vpnMode = settings.vpnMode,
            engineMode = CoreEngineMode.VLESS_ENGINE,
            shroudlyFrontEndActive = useShroudly,
            networkLabel = netIdentity.displayLabel,
            autoPilotStageLabel = when {
                useMiddleAether && useShroudly -> if (isFa) {
                    "راه‌اندازی زنجیره ۳ لایه (Shroudly → Aether → VLESS)..."
                } else {
                    "Starting 3-hop chain (Shroudly → Aether → VLESS)..."
                }
                useMiddleAether -> if (isFa) {
                    "گام ۱: راه‌اندازی مستقیم تانل Aether برای اتصال به VLESS (${vlessCfg.remark})..."
                } else {
                    "Step 1: Starting direct Aether tunnel for VLESS (${vlessCfg.remark})..."
                }
                useShroudly -> if (isFa) {
                    "راه‌اندازی سپر C11 شرادلی و دست‌دهی با سرور VLESS (${vlessCfg.remark})..."
                } else {
                    "Starting Shroudly C11 Anti-DPI & VLESS handshake (${vlessCfg.remark})..."
                }
                else -> if (isFa) {
                    "برقراری اتصال مستقیم VLESS (${vlessCfg.remark}) با DNS ضد مسمومیت..."
                } else {
                    "Connecting Direct VLESS (${vlessCfg.remark}) with clean DNS..."
                }
            }
        )
        publishTelemetry(startingTel, forceWidgetUpdate = true)
        promoteToForeground(startingTel)

        var boundFrontPort = 0
        var shroudlyFront: ShroudlyEngineSession? = null
        val reservedPorts = ShroudlyChainPlanner.reservedPortsFor(settings)

        // Only start Shroudly C11 when explicitly requested (`SHROUDLY_TO_VLESS` or `SHROUDLY_AETHER_VLESS`).
        // Pure `DIRECT` and `AETHER_TO_VLESS` run with zero Shroudly!
        if (useShroudly) {
            val initialCleanHint = settings.effectiveVlessCleanEndpointForContext(viaPreTunnel = true)
            val (dialHost, dialPort) = VlessWsConfig.parseCleanEndpointOverride(
                initialCleanHint,
                vlessCfg.serverPort
            ) ?: (vlessCfg.serverAddress to vlessCfg.serverPort)

            val frontTarget = if (useMiddleAether) {
                ShroudlyChainTarget.WarpRelay("auto-h2", "identities/aether-masque.toml")
            } else {
                ShroudlyChainTarget.WarpRelay("$dialHost:$dialPort", "vless-ws")
            }

            val vlessFrontWifiGuard = isWifiModemGuardActive(settings, netIdentity)
            val front = ShroudlyEngineSession(
                context = applicationContext,
                onIpBlockAlert = { /* Suppressed for chained VLESS leg */ }
            )
            suspend fun startVlessFront(): Result<Int> = startProvisionalShroudlySession(generation, front) {
                front.start(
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
                    fakeSni = settings.shroudlyFakeSni,
                    fakeTtl = settings.shroudlyFakeTtl,
                    bypassDomesticIr = false,
                    chainTarget = frontTarget,
                    reservedPorts = reservedPorts,
                    wifiModemGuard = vlessFrontWifiGuard,
                    dataSaverEnabled = settings.dataSaverEnabled
                )
            }
            // `BUG-2026-253`: the front-end is ONE engine start, not a heavy probe. Parking it
            // behind the scan governor meant a running clean scan held the only Wi-Fi permit and
            // the user's connect waited for minutes (and on cellular the hard-coded `true` made it
            // contend against a semaphore nothing else used). The engine's own CPE budget
            // (`--router-safe`, applied inside `start()`) is the correct guard for a single start.
            val frontRes = startVlessFront()
            if (!isGenerationCurrent(generation)) {
                front.stop()
                return
            }
            if (frontRes.isFailure) {
                val err = frontRes.exceptionOrNull()?.message ?: "Shroudly C11 front-end failed to start"
                abortFailedConnectSession(startingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                return
            }
            boundFrontPort = frontRes.getOrThrow()
            front.setStandbyMode(!isDeviceInteractive())
            shroudlyFront = front
            activeShroudlySession = front
        }

        // Optional Middle Hop: Direct `Aether → VLESS` (`boundFrontPort == 0`) or `Shroudly → Aether → VLESS`
        var connectedBridge: ConnectedAetherBridge? = null
        var activeMiddleAether = useMiddleAether
        var upstreamForVlessPort = boundFrontPort
        var upstreamForVlessLabel = if (boundFrontPort > 0) "Shroudly C11" else "Direct Socket"
        if (useMiddleAether) {
            val bridgeRes = startAetherBridgeLeg(
                generation = generation,
                store = store,
                shroudlyFrontPort = boundFrontPort,
                reservedPorts = reservedPorts,
                baseTel = startingTel
            )
            if (!isGenerationCurrent(generation)) {
                stopCoreJobOnly()
                return
            }
            if (bridgeRes.isFailure) {
                val rawErr = bridgeRes.exceptionOrNull()?.message ?: "Aether bridge failed"
                val hopName = if (boundFrontPort > 0) "Shroudly → Aether" else "Aether"
                abortFailedConnectSession(
                    startingTel.copy(
                        phase = TunnelPhase.ERROR,
                        lastError = if (isFa) "خطا در تانل میانی $hopName: $rawErr" else "Middle $hopName hop failed: $rawErr"
                    )
                )
                return
            }
            val bridge = bridgeRes.getOrThrow()
            connectedBridge = bridge
            upstreamForVlessPort = bridge.socksPort
            upstreamForVlessLabel = if (boundFrontPort > 0) "Shroudly + Aether" else "Aether Tunnel"
            publishTelemetry(
                startingTel.copy(
                    phase = TunnelPhase.VERIFYING,
                    activeEndpoint = bridge.verifiedEndpoint,
                    autoPilotStageLabel = if (isFa) {
                        "گام ۲: تانل Aether برقرار شد ✓ — دست‌دهی با سرور VLESS (${vlessCfg.remark}) از درون تانل..."
                    } else {
                        "Step 2: Aether tunnel up ✓ — dialing VLESS (${vlessCfg.remark}) inside tunnel..."
                    }
                ),
                forceWidgetUpdate = false
            )
        }

        val listenHost = if (settings.allowLanShare) "0.0.0.0" else "127.0.0.1"
        val requireSocksAuth = settings.vpnMode == VpnRunMode.TUN_VPN &&
            !settings.allowLanShare &&
            !settings.httpProxyEnabled

        // Protect outbound direct sockets whenever VLESS dials directly (`upstreamForVlessPort <= 0`)
        // so once `tun0` establishes, neither Direct VLESS streams nor clean DNS queries ever loop back into `tun0`!
        val alwaysProtectDirectTcp: (Socket) -> Unit = { sock ->
            if (tunPfd != null) runCatching { protect(sock) }
        }
        val alwaysProtectDirectUdp: (java.net.DatagramSocket) -> Unit = { dgram ->
            if (tunPfd != null) runCatching { protect(dgram) }
        }
        val directProtectTcp: ((Socket) -> Unit)? = if (upstreamForVlessPort <= 0) alwaysProtectDirectTcp else null
        val directProtectUdp: ((java.net.DatagramSocket) -> Unit)? = if (upstreamForVlessPort <= 0) alwaysProtectDirectUdp else null

        val directDomainSet = ShroudlyEngineSession.cleanDirectDomains(settings.shroudlyDirectDomains).toSet()
        val loadedAdBlockMatcher = if (settings.shroudlyAdBlockEnabled) {
            ShroudlyAdBlocker.getOrLoadMatcher(applicationContext, settings.shroudlyAdBlockAllowlist)
        } else null
        val vlessAdBlockMatcher: ((String) -> Boolean)? = loadedAdBlockMatcher?.let { m ->
            { host -> m.isBlocked(host) }
        }
        val activeAdBlockRules = if (loadedAdBlockMatcher != null) {
            maxOf(
                ShroudlyAdBlocker.verifiedEntryCount(self),
                loadedAdBlockMatcher.ruleCount.toLong()
            )
        } else 0L
        val requestedHttpPort = if (settings.httpProxyEnabled) settings.httpProxyPort else 0

        // Phase-Aware Clean IP Scan & Zero-Storm Tunnel Dial:
        // - Direct / Shroudly VLESS (`!activeMiddleAether`): scans BEFORE connecting on the ISP.
        // - `Aether -> VLESS` (`activeMiddleAether`): we are already exiting from Cloudflare's edge!
        //   Dial VLESS with 1 single stream first (zero multi-stream UDP burst storm on MCI), and only
        //   run a gentle (`concurrency=4`) in-tunnel scan inside `recoverTunneledVlessSession` if needed.
        val routeLabelFa = when {
            activeMiddleAether && boundFrontPort > 0 -> "زنجیره Shroudly → Aether"
            activeMiddleAether -> "تانل Aether (${connectedBridge?.exitColo?.ifBlank { "فعال" } ?: "فعال"})"
            boundFrontPort > 0 -> "سپر Shroudly"
            else -> "اینترنت مستقیم"
        }
        val cleanResolution = if (activeMiddleAether) {
            ArenaVpnService.ResolvedVlessCleanEndpoints(settings.effectiveVlessCleanEndpointForContext(viaPreTunnel = true))
        } else {
            resolveOrScanOptimalVlessEndpoint(
                generation = generation,
                settings = settings,
                vlessCfg = vlessCfg,
                upstreamSocksPort = upstreamForVlessPort,
                routeLabelFa = routeLabelFa,
                routeLabelEn = upstreamForVlessLabel,
                preferredColo = connectedBridge?.exitColo.orEmpty(),
                baseTel = startingTel
            )
        }
        val cleanOverride = cleanResolution.bestEndpoint
        if (!isGenerationCurrent(generation)) {
            stopCoreJobOnly()
            return
        }

        val vlessWifiGuard = isWifiModemGuardActive(settings, netIdentity)
        runCatching { ShroudlyNative.ensureLoaded(applicationContext) }
        // Fix-13: has this network taught us that IPv4 completes the handshake and then carries
        // nothing? Read once per start; the learner above keeps it current for the next start.
        val v4TrapLearned = runCatching {
            NetworkCacheStore.isV4TrapForSlot(
                NetworkCacheStore.slotFor(filesDir, netIdentity),
                System.currentTimeMillis()
            )
        }.getOrDefault(false)

        var vlessSession = VlessWsEngineSession(
            config = vlessCfg,
            shroudlyFrontPort = upstreamForVlessPort,
            upstreamLabel = upstreamForVlessLabel,
            upstreamSocksAuth = socksAuthForActiveEndpoint(upstreamForVlessPort),
            cleanEndpointOverride = cleanOverride,
            backupCleanEndpoints = cleanResolution.backupEndpoints,
            dropQuicOnWs = settings.effectiveVlessDropQuicOnWs(),
            connectTimeoutMs = if (activeMiddleAether) 6_500 else 5_200,
            protectSocket = directProtectTcp,
            protectDatagramSocket = directProtectUdp,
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
            // Fix-13 (Log-13): real traffic beats the wire probe. If this network has already
            // proven IPv4 to be a trap (handshake completes, no body follows), dial IPv6 first
            // even though the sense probe measured IPv4 as reachable and faster.
            preferIpv6 = settings.effectiveVlessPreferIpv6() || v4TrapLearned,
            allowIpv6Fallback = settings.effectiveVlessAllowIpv6Fallback(),
            networkScope = VlessNetworkScope.current(self)
        )
        // Fix-13: feed every finished stream back into the per-network learner. The session is
        // the only place that knows both facts — did the handshake complete, and did any body
        // follow — so this is where "IPv4 is a trap here" is decided.
        if (v4TrapLearned) {
            ShroudlyLogBuffer.append(
                "INFO",
                "[VLESS-WS] IPv4 marked as a trap on this network (handshake completes, no body) — dialling IPv6 first"
            )
        }
        // Fix-26: one handler, attached to *every* session this function can end up using.
        //
        // The recovery paths below replace `vlessSession` with a freshly built one
        // (the Aether-bridge resume at `recovered.session`, and the rescue leg at
        // `wrappedVless`). A callback assigned only to the first session is silently
        // lost on both, which turned Fix-13 off exactly when the connection was in
        // trouble -- the case it exists for. Keeping the body in a local lambda and
        // attaching it at each construction site is the only way that stays true.
        // BUG-2026-135: the guard below exists because the engine now reports *every* completed
        // stream, not just the ones that never got a response header. Without it, a healthy
        // tunnel would rewrite the whole cache JSON once per stream -- thousands of writes an
        // hour to record that nothing had changed. `v4TrapOutcomeChangesState` is the pure
        // predicate for "would this outcome alter anything on disk?", so the common case costs
        // one function call and no I/O at all.
        // BUG-2026-140: `wasIpv6` is nullable. `null` means the address family could not be
        // measured (a SOCKS front hid it) and the learner must not guess, because guessing
        // "IPv4" would charge every fronted stream to the family the learner is suspicious of.
        val v4TrapOutcomeHandler: (Boolean, Boolean, Boolean?) -> Unit = { sawHeader, payloadArrived, wasIpv6 ->
            // All of this is dispatched, including the read. The callback runs on the engine's
            // downlink pool, and `load` parses the whole cache file under the store's monitor --
            // doing that inline would put a synchronous disk read on the thread that is supposed
            // to be draining the tunnel.
            serviceScope.launch(Dispatchers.IO) {
                runCatching {
                    val now = System.currentTimeMillis()
                    // BUG-2026-149: one read, not two. Each `load` decodes the whole JSON file,
                    // so doing it twice per stream is exactly the cost this guard exists to
                    // avoid -- and taking `before` from one snapshot while asking the predicate
                    // about another makes the log compare two different states.
                    val slotBefore = NetworkCacheStore.slotFor(filesDir, netIdentity)
                    val before = slotBefore?.v4TrapUntilEpochMs ?: 0L
                    // Ask before writing: an ordinary healthy stream clears strikes that are
                    // already zero and cannot change anything, and `recordV4Trap` is a full
                    // read-modify-write of the JSON file. Checking first keeps a healthy tunnel
                    // from rewriting the cache once per stream.
                    // The predicate and the write are two separate monitored calls, so a writer
                    // can land between them. That is harmless: the predicate is only a *hint* to
                    // avoid pointless I/O. A missed write here is not lost state -- the next
                    // stream re-asks, and `recordV4Trap` itself is the serialisation point.
                    if (!NetworkCacheStore.v4TrapOutcomeChangesState(
                            slot = slotBefore,
                            sawHeader = sawHeader,
                            payloadArrived = payloadArrived,
                            family = wasIpv6,
                            nowMs = now
                        )
                    ) {
                        return@launch
                    }
                    val updatedCache = NetworkCacheStore.recordV4Trap(
                        filesDir = filesDir,
                        identity = netIdentity,
                        strike = !payloadArrived,
                        sawHeader = sawHeader,
                        payloadArrived = payloadArrived,
                        family = wasIpv6,
                        nowMs = now
                    )
                    val after = if (NetworkCacheStore.isKnownNetworkHash(netIdentity.networkHash)) {
                        updatedCache.slots[netIdentity.networkHash]?.v4TrapUntilEpochMs ?: 0L
                    } else {
                        0L
                    }
                    when {
                        after > before -> ShroudlyLogBuffer.append(
                            "INFO",
                            "[VLESS-WS] IPv4 trap confirmed on this network — preferring IPv6 for the next ${NetworkCacheStore.V4_TRAP_WINDOW_MS / 60_000} min"
                        )
                        // BUG-2026-136: say when the trap ends, because that is the moment the app
                        // stops steering around IPv4. Silence here made a self-healing window look
                        // identical to a stuck one.
                        before > 0L && after == 0L -> ShroudlyLogBuffer.append(
                            "INFO",
                            "[VLESS-WS] IPv4 carried a real transfer again — IPv4 trap cleared on this network"
                        )
                    }
                }
            }
        }
        vlessSession.onStreamOutcome = v4TrapOutcomeHandler

        val vlessReserved = buildSet {
            if (boundFrontPort > 0) add(boundFrontPort)
            if (upstreamForVlessPort > 0) add(upstreamForVlessPort)
        }
        var vlessStartRes = vlessSession.start(
            listenHost = listenHost,
            preferredPort = settings.socksPort,
            requireSocksAuth = requireSocksAuth,
            reservedPorts = vlessReserved,
            httpProxyPort = requestedHttpPort
        )
        if (!isGenerationCurrent(generation)) {
            vlessSession.stop()
            stopCoreJobOnly()
            return
        }
        if (vlessStartRes.isFailure) {
            val err = vlessStartRes.exceptionOrNull()?.message ?: "VLESS local proxy failed to bind"
            if (connectedBridge != null && settings.vlessLabAutoFallbackAether) {
                promoteBridgeToPrimaryTunnel(
                    generation = generation,
                    store = store,
                    bridge = connectedBridge,
                    boundFrontPort = boundFrontPort,
                    netIdentity = netIdentity,
                    reasonNoteFa = "جایگزینی خودکار با تانل Aether ✓",
                    reasonNoteEn = "Auto-healed via Aether ✓"
                )
                return
            }
            abortFailedConnectSession(startingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
            return
        }

        // Real pre-flight E2E verification across clean host/IP/SNI candidates
        var verifyRes = verifyProvisionalVlessSession(generation, vlessSession)
        // Runtime Self-Correction (`SNS-01`): ONLY when dialing directly on the physical wire
        // (`upstreamForVlessPort <= 0 && connectedBridge == null`), if cached sense auto-preferred IPv6
        // yet IPv6 handshake failed on the wire, downgrade this network slot to IPV4_ONLY and retry!
        // Never blame physical ISP IPv6 for a local loopback SOCKS5 pre-tunnel timeout (`Aether`/`Shroudly`).
        if (verifyRes.isFailure &&
            upstreamForVlessPort <= 0 &&
            connectedBridge == null &&
            vlessSession.preferIpv6 &&
            settings.smartNetworkSenseEnabled &&
            settings.globalIpFamilyPolicy == GlobalIpFamilyPolicy.AUTO_SENSE &&
            settings.vlessIpv6Pin == AutoSenseToggleMode.AUTO &&
            isGenerationCurrent(generation)
        ) {
            val downgraded = NetworkCacheStore.downgradeSenseIpv6(filesDir, netIdentity.networkHash)
            if (downgraded != null) {
                latestNetworkSense = downgraded
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[SENSE] VLESS handshake failed with IPv6 preferred; auto-downgrading network ${netIdentity.networkHash.take(8)} to IPV4_ONLY and retrying"
                )
            }
            vlessSession.preferIpv6 = false
            verifyRes = verifyProvisionalVlessSession(generation, vlessSession)
        }
        if (!isGenerationCurrent(generation)) {
            vlessSession.stop()
            stopCoreJobOnly()
            return
        }

        if (verifyRes.isFailure && connectedBridge != null) {
            vlessSession.stop()
            val recovered = recoverTunneledVlessSession(
                generation = generation,
                store = store,
                vlessCfg = vlessCfg,
                initialBridge = connectedBridge,
                initialCleanOverride = cleanOverride,
                boundFrontPort = boundFrontPort,
                reservedPorts = reservedPorts,
                listenHost = listenHost,
                requireSocksAuth = requireSocksAuth,
                requestedHttpPort = requestedHttpPort,
                directDomainSet = directDomainSet,
                vlessAdBlockMatcher = vlessAdBlockMatcher,
                alwaysProtectDirectTcp = alwaysProtectDirectTcp,
                alwaysProtectDirectUdp = alwaysProtectDirectUdp,
                vlessWifiGuard = vlessWifiGuard,
                netIdentity = netIdentity,
                baseTel = startingTel
            )
            if (!isGenerationCurrent(generation)) {
                recovered?.session?.stop()
                stopCoreJobOnly()
                return
            }
            if (recovered != null) {
                connectedBridge = recovered.bridge
                upstreamForVlessPort = recovered.bridge.socksPort
                upstreamForVlessLabel = if (boundFrontPort > 0) "Shroudly + Aether" else "Aether Tunnel"
                if (recovered.verifyResult.isSuccess) {
                    vlessSession = recovered.session
                    vlessSession.onStreamOutcome = v4TrapOutcomeHandler
                    vlessStartRes = recovered.startResult
                    verifyRes = recovered.verifyResult
                }
            }
        }

        if (verifyRes.isFailure) {
            vlessSession.stop()

            // Case 1: Already running over Aether (`Aether -> VLESS` or `Shroudly -> Aether -> VLESS`)
            if (connectedBridge != null && settings.vlessLabAutoFallbackAether) {
                promoteBridgeToPrimaryTunnel(
                    generation = generation,
                    store = store,
                    bridge = connectedBridge,
                    boundFrontPort = boundFrontPort,
                    netIdentity = netIdentity,
                    reasonNoteFa = "جایگزینی خودکار با تانل Aether (سرور VLESS پاسخ نداد) ✓",
                    reasonNoteEn = "Auto-substituted Aether tunnel (VLESS server unreachable) ✓"
                )
                return
            }

            // Case 2: Direct VLESS or Shroudly -> VLESS failed and Auto-Fallback is ON ->
            // Automatically bring up Aether bridge, retry VLESS inside Aether first, and if still dead, keep Aether!
            if (!activeMiddleAether && settings.vlessLabAutoFallbackAether) {
                if (isWifiModemGuardActive(settings, netIdentity)) {
                    delay(1200L)
                    if (!isGenerationCurrent(generation)) {
                        stopCoreJobOnly()
                        return
                    }
                }
                publishTelemetry(
                    startingTel.copy(
                        autoPilotStageLabel = if (isFa) {
                            "دست‌دهی مستقیم پاسخ نداد — تلاش خودکار از طریق تانل Aether → VLESS..."
                        } else {
                            "Direct handshake blocked — auto-retrying via Aether → VLESS..."
                        }
                    ),
                    forceWidgetUpdate = true
                )

                val rescueBridgeRes = startAetherBridgeLeg(
                    generation = generation,
                    store = store,
                    shroudlyFrontPort = boundFrontPort,
                    reservedPorts = reservedPorts,
                    baseTel = startingTel
                )
                if (!isGenerationCurrent(generation)) {
                    stopCoreJobOnly()
                    return
                }
                if (rescueBridgeRes.isSuccess) {
                    val rescueBridge = rescueBridgeRes.getOrThrow()
                    val rescueClean = settings.effectiveVlessCleanEndpointForContext(viaPreTunnel = true)
                    val wrappedVless = VlessWsEngineSession(
                        config = vlessCfg,
                        shroudlyFrontPort = rescueBridge.socksPort,
                        upstreamLabel = if (boundFrontPort > 0) "Shroudly + Aether" else "Aether Tunnel",
                        upstreamSocksAuth = socksAuthForActiveEndpoint(rescueBridge.socksPort),
                        cleanEndpointOverride = rescueClean,
                        dropQuicOnWs = settings.effectiveVlessDropQuicOnWs(),
                        connectTimeoutMs = 6_000,
                        protectSocket = null,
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
                        networkScope = VlessNetworkScope.current(self)
                    )
                    val wrappedStart = wrappedVless.start(
                        listenHost = listenHost,
                        preferredPort = settings.socksPort,
                        requireSocksAuth = requireSocksAuth,
                        reservedPorts = setOfNotNull(boundFrontPort.takeIf { it > 0 }, rescueBridge.socksPort),
                        httpProxyPort = requestedHttpPort
                    )
                    val wrappedVerify = if (wrappedStart.isSuccess) {
                        verifyProvisionalVlessSession(generation, wrappedVless)
                    } else {
                        Result.failure(wrappedStart.exceptionOrNull() ?: IllegalStateException())
                    }
                    if (!isGenerationCurrent(generation)) {
                        wrappedVless.stop()
                        stopCoreJobOnly()
                        return
                    }
                    if (wrappedVerify.isSuccess) {
                        wrappedVless.onStreamOutcome = v4TrapOutcomeHandler
                        vlessSession = wrappedVless
                        vlessStartRes = wrappedStart
                        verifyRes = wrappedVerify
                        connectedBridge = rescueBridge
                        activeMiddleAether = true
                        upstreamForVlessPort = rescueBridge.socksPort
                        upstreamForVlessLabel = if (boundFrontPort > 0) "Shroudly + Aether" else "Aether Tunnel"
                    } else {
                        wrappedVless.stop()
                        promoteBridgeToPrimaryTunnel(
                            generation = generation,
                            store = store,
                            bridge = rescueBridge,
                            boundFrontPort = boundFrontPort,
                            netIdentity = netIdentity,
                            reasonNoteFa = "جایگزینی خودکار با تانل Aether (SNI/آدرس VLESS پاسخ نداد) ✓",
                            reasonNoteEn = "Auto-substituted Aether (VLESS SNI/address unreachable) ✓"
                        )
                        return
                    }
                }
            }

            if (verifyRes.isFailure) {
                val rawErr = verifyRes.exceptionOrNull()?.message ?: "VLESS handshake failed"
                val hopHintFa = if (activeMiddleAether) {
                    "تانل Aether متصل شد ولی سرور VLESS از داخل تانل هم پاسخ نداد ($rawErr)"
                } else {
                    "عدم پاسخ سرور VLESS ($rawErr) — حالت «تانل Aether → VLESS» یا آی‌پی تمیز را امتحان کنید"
                }
                val hopHintEn = if (activeMiddleAether) {
                    "Aether connected, but VLESS server did not respond inside tunnel ($rawErr)"
                } else {
                    "VLESS handshake failed ($rawErr) — try 'Aether → VLESS' mode or Clean IP"
                }
                abortFailedConnectSession(
                    startingTel.copy(
                        phase = TunnelPhase.ERROR,
                        lastError = if (isFa) hopHintFa else hopHintEn
                    )
                )
                return
            }
        }

        val finalProfileTitle = when {
            activeMiddleAether && boundFrontPort > 0 -> "Shroudly → Aether → ${vlessCfg.remark}"
            activeMiddleAether -> "Aether → ${vlessCfg.remark}"
            boundFrontPort > 0 -> "Shroudly → ${vlessCfg.remark}"
            else -> "VLESS Direct • ${vlessCfg.remark}"
        }
        val finalSummaryBadge = when {
            activeMiddleAether && boundFrontPort > 0 -> "Shroudly → Aether → VLESS"
            activeMiddleAether -> "Aether → VLESS"
            boundFrontPort > 0 -> "Shroudly → VLESS"
            else -> "VLESS Direct (${vlessCfg.summaryBadge()})"
        }

        val handshakeRtt = verifyRes.getOrDefault(0L)
        val boundVlessPort = vlessStartRes.getOrThrow()
        vlessSession.setStandbyMode(!isDeviceInteractive())
        activeVlessIsMiddleCarrier = false
        activeVlessSession = vlessSession
        activePreVlessUpstreamPort = upstreamForVlessPort
        activePreVlessRouteLabel = upstreamForVlessLabel
        currentTunTargetPort = boundVlessPort

        if (settings.vpnMode == VpnRunMode.TUN_VPN) {
            val tunRes = lifecycleMutex.withLock {
                ensureTunAndHevForVless(
                    settings = settings,
                    socksPort = boundVlessPort,
                    socksAuth = vlessSession.sessionAuth,
                    chainedWithAether = activeMiddleAether,
                    sessionLabel = "Arena • $finalSummaryBadge"
                )
            }
            if (tunRes.isFailure) {
                val err = tunRes.exceptionOrNull()?.message ?: "Failed to establish Android TUN for VLESS"
                abortFailedConnectSession(startingTel.copy(phase = TunnelPhase.ERROR, lastError = err))
                return
            }
        }

        val (dialHost, dialPort) = vlessSession.resolvedDialTarget()
        val listenLabel = "$listenHost:$boundVlessPort"
        val httpLabel = when {
            vlessSession.boundHttpPort > 0 -> "$listenHost:${vlessSession.boundHttpPort}"
            !requireSocksAuth -> "$listenHost:$boundVlessPort (HTTP CONNECT)"
            else -> ""
        }
        val chainTag = when {
            activeMiddleAether && boundFrontPort > 0 -> " • Shroudly→Aether"
            activeMiddleAether -> " • via Aether"
            boundFrontPort > 0 -> " • via Shroudly"
            else -> " • Direct"
        }
        val endpointLabel = if (settings.vpnMode == VpnRunMode.PROXY_ONLY) {
            "Local $listenLabel → $dialHost:$dialPort"
        } else {
            "$dialHost:$dialPort$chainTag"
        }
        // FIX: کش IP سالم — VLESS standalone هم مثل Aether کش کند (قبل فقط اسکن دستی کش می‌کرد)
        if (settings.perIspCacheEnabled && dialHost.isNotBlank() && dialPort in 1..65535) {
            runCatching {
                val ep = "$dialHost:$dialPort"
                // از متد VLESS استفاده کن نه Aether (NetworkCacheStore فقط Aether بلده)
                com.arena.vpn.data.ArenaRepository.recordVlessCleanEndpoint(
                    context = this,
                    endpoint = ep,
                    viaTunnel = activeMiddleAether,
                    rttMs = handshakeRtt
                )
                com.arena.vpn.data.NetworkCacheStore.recordSuccess(
                    filesDir = filesDir,
                    identity = netIdentity,
                    endpoint = ep,
                    protocol = com.arena.vpn.model.AetherProtocol.MASQUE_H3, // نماینده Aether برای per-ISP slot
                    rttMs = handshakeRtt
                )
            }
        }

        val connectedAt = System.currentTimeMillis()

        val connectedTel = startingTel.copy(
            phase = TunnelPhase.CONNECTED,
            activeProfileName = finalProfileTitle,
            protocolSummary = finalSummaryBadge,
            engineMode = CoreEngineMode.VLESS_ENGINE,
            shroudlyFrontEndActive = boundFrontPort > 0,
            socksListen = listenLabel,
            httpListen = httpLabel,
            activeEndpoint = endpointLabel,
            rttMs = handshakeRtt,
            connectedAtEpochMs = connectedAt,
            autoPilotStageLabel = "",
            shroudlyFrontPort = boundFrontPort,
            shroudlyLearnedHosts = shroudlyFront?.learnedCount() ?: 0,
            shroudlyAdBlockRules = activeAdBlockRules,
            shroudlyActiveDns = shroudlyFront?.activeDnsSummary().orEmpty()
        )
        publishTelemetry(connectedTel, forceWidgetUpdate = true)
        updateForegroundNotification(connectedTel)

        monitorJob = serviceScope.launch {
            runVlessTelemetryLoop(
                generation = generation,
                vlessSession = vlessSession,
                shroudlyFront = shroudlyFront,
                settings = settings,
                netIdentity = netIdentity,
                profileTitle = finalProfileTitle,
                summaryBadge = finalSummaryBadge,
                endpointLabel = endpointLabel,
                socksListenLabel = listenLabel,
                httpListenLabel = httpLabel,
                sessionStartedMs = connectedAt,
                activeAdBlockRules = activeAdBlockRules
            )
        }
    }

    internal suspend fun ArenaVpnService.runVlessTelemetryLoop(
        generation: Long,
        vlessSession: VlessWsEngineSession,
        shroudlyFront: ShroudlyEngineSession?,
        settings: GlobalSettings,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        profileTitle: String,
        summaryBadge: String,
        endpointLabel: String,
        socksListenLabel: String,
        httpListenLabel: String,
        sessionStartedMs: Long,
        activeAdBlockRules: Long = 0L
    ) {
        var prevUp = 0L
        var prevDown = 0L
        var prevTickMs = System.currentTimeMillis()
        var lastWidgetRefreshMs = 0L
        var lastVlessHealthLogMs = 0L
        var lastHealthSummaryMs = 0L
        var probedExit = false
        var autoRanLeakCheck = false
        val watchdog = AutoPilotSupervisor.SilentBlackholeTracker()
        val watchdogProbeInFlight = AtomicBoolean(false)

        val bridgeGeph = activeGephSession
        runCatching { monitorLoopGuardian.armForSession("vless-standalone") }

        while (isGenerationCurrent(generation) && activeVlessSession === vlessSession) {
            runCatching { monitorLoopGuardian.recordHeartbeat() }
            bridgeGeph?.setStandbyMode(!isDeviceInteractive())
            val bridgeJobId = activeJobId
            val bridgeSnap = if (bridgeJobId > 0L) readCoreSessionSnapshot(bridgeJobId) else null
            val bridgeDied = bridgeSnap?.get("job_state")?.jsonPrimitive?.contentOrNull == "done"
            val gephBridgeDied = bridgeGeph != null && !bridgeGeph.isRunning

            // `isRunning` stays true for a deaf session on purpose (`BUG-2026-039`); the listener
            // death has to be asked for separately or this whole recovery branch never fires.
            val vlessNeedsRebuild = VlessSessionWatchdog.shouldRecover(
                sessionRunning = vlessSession.isRunning,
                acceptLoopDead = vlessSession.isAcceptLoopDead,
                shroudlyFrontRunning = shroudlyFront?.isRunning ?: true,
                bridgeDied = bridgeDied,
                gephBridgeDied = gephBridgeDied
            )

            if (vlessNeedsRebuild) {
                if (bridgeDied && bridgeJobId > 0L) {
                    ArenaNative.nativeFreeJob(bridgeJobId)
                    aetherSessionManager.clearIf(bridgeJobId)
                }
                val bridgeErr = bridgeSnap?.get("job_error")?.jsonPrimitive?.contentOrNull.orEmpty()
                    .ifBlank { if (gephBridgeDied) bridgeGeph?.snapshot()?.lastError.orEmpty() else "" }
                val err = vlessSession.lastError
                    .ifBlank { bridgeErr }
                    .ifBlank { shroudlyFront?.lastError.orEmpty() }
                // Self-heal unexpected VLESS / middle-bridge drops seamlessly without dropping tun0!
                if (settings.deadTunnelWatchdog && sessionAutoRecoveries < 4) {
                    val (deadH, deadP) = vlessSession.resolvedDialTarget()
                    if (deadH.isNotBlank()) sessionAvoidEndpoints.add("$deadH:$deadP")
                    vlessSession.currentCleanEndpointOverride().takeIf { it.isNotBlank() }
                        ?.let { sessionAvoidEndpoints.add(it) }
                    sessionAutoRecoveries++
                    launchFreshConnectSession(
                        explicitProfileId = null,
                        explicitEngineMode = CoreEngineMode.VLESS_ENGINE,
                        keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                    return
                }
                lifecycleMutex.withLock { stopTunnelResourcesOnly(closeTun = true) }
                activeNetworkHash = ""
                activeNetworkLabel = ""
                publishTelemetry(
                    RuntimeTelemetry(
                        phase = if (err.isNotBlank()) TunnelPhase.ERROR else TunnelPhase.DISCONNECTED,
                        engineMode = CoreEngineMode.VLESS_ENGINE,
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
                deadTunnelWatchdogEnabled = settings.deadTunnelWatchdog,
                dataSaverEnabled = settings.dataSaverEnabled
            )
            vlessSession.setStandbyMode(tickPlan.isStandby)
            // `BUG-2026-256`: the Shroudly front-end of a VLESS session has its own DoH forwarder;
            // it must honour the same warm-probe pause instead of querying the modem every 120 s.
            shroudlyFront?.setWarmProbesPaused(tickPlan.pauseDohWarmProbes)

            if (shroudlyFront != null && tickPlan.pollC11Stats) {
                shroudlyFront.requestStatsTick()
                delay(tickPlan.shroudlySettleDelayMs)
                if (!isGenerationCurrent(generation) || activeVlessSession !== vlessSession) return
            }

            val st = shroudlyFront?.latestStats
            var tunUp = 0L
            var tunDown = 0L
            if (settings.vpnMode == VpnRunMode.TUN_VPN && tunPfd != null && tProxy.TProxyIsRunning()) {
                val stats = tProxy.TProxyGetStats()
                if (stats.size >= 4) {
                    tunUp = stats[1].coerceAtLeast(0L)
                    tunDown = stats[3].coerceAtLeast(0L)
                }
            }

            val totalUp = maxOf(vlessSession.bytesUp.get(), tunUp, st?.bytesUp ?: 0L)
            val totalDown = maxOf(vlessSession.bytesDown.get(), tunDown, st?.bytesDown ?: 0L)
            val nowMs = System.currentTimeMillis()
            val dtSec = ((nowMs - prevTickMs).coerceAtLeast(250L)) / 1000.0
            val upDelta = (totalUp - prevUp).coerceAtLeast(0L)
            val downDelta = (totalDown - prevDown).coerceAtLeast(0L)
            val upSpeed = (upDelta / dtSec).toLong()
            val downSpeed = (downDelta / dtSec).toLong()
            prevUp = totalUp
            prevDown = totalDown
            prevTickMs = nowMs

            // `BUG-2026-038`: make "connected but nothing moves" observable. Printed only when the
            // line is doing something (live streams, rejected connections, or a dead listener), so
            // an idle tunnel stays silent.
            if (nowMs - lastVlessHealthLogMs >= ArenaVpnService.VLESS_HEALTH_LOG_INTERVAL_MS) {
                lastVlessHealthLogMs = nowMs
                val health = runCatching { vlessSession.healthSnapshot(nowMs) }.getOrNull()
                if (health != null && health.shouldReport) {
                    ShroudlyLogBuffer.append(
                        if (health.acceptAlive) "INFO" else "WARN",
                        VlessStreamHealth.format(health)
                    )
                }
                vlessSession.persistentUdpDiagnosticsLine()?.let { line ->
                    ShroudlyLogBuffer.append("INFO", line)
                }
                // Whole-project health summary every 60s (only when not in standby, privacy-safe)
                if (!tickPlan.isStandby && nowMs - lastHealthSummaryMs >= 60_000L) {
                    lastHealthSummaryMs = nowMs
                    val summary = com.arena.vpn.diagnostics.HealthPing.formatForLog()
                    ShroudlyLogBuffer.append("INFO", "[HEALTH] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.HEALTH_SUMMARY} $summary")
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.recordHealthSummary(nowMs)
                }
            }

            val updated = currentTelemetry.copy(
                phase = TunnelPhase.CONNECTED,
                activeProfileId = "vless-${settings.effectiveVlessConnectionMode().name.lowercase()}",
                activeProfileName = profileTitle,
                protocolSummary = summaryBadge,
                vpnMode = settings.vpnMode,
                engineMode = CoreEngineMode.VLESS_ENGINE,
                shroudlyFrontEndActive = shroudlyFront != null,
                shroudlyFrontPort = shroudlyFront?.boundSocksPort ?: 0,
                warpEnabled = false,
                socksListen = socksListenLabel,
                httpListen = httpListenLabel,
                activeEndpoint = endpointLabel,
                connectedAtEpochMs = sessionStartedMs,
                uptimeSecs = ((nowMs - sessionStartedMs) / 1000L).coerceAtLeast(0L),
                upBytes = totalUp,
                downBytes = totalDown,
                upSpeedBps = upSpeed,
                downSpeedBps = downSpeed,
                autoRecoveriesCount = sessionAutoRecoveries,
                networkLabel = activeNetworkLabel.ifBlank { netIdentity.displayLabel },
                shroudlyDesyncCount = st?.desyncApplied ?: 0L,
                shroudlyUdpDesyncCount = st?.udpDesyncApplied ?: 0L,
                shroudlyDomesticBypassCount = (st?.domesticBypassed ?: 0L) + vlessSession.domesticBypassCount.get(),
                shroudlyAdsBlocked = (st?.adBlocked ?: 0L) + vlessSession.adBlockedCount.get(),
                shroudlyAdBlockRules = activeAdBlockRules,
                shroudlyLearnedHosts = shroudlyFront?.learnedCount() ?: 0,
                shroudlyActiveDns = shroudlyFront?.activeDnsSummary().orEmpty()
            )

            val shouldRefreshWidgets = !tickPlan.isStandby &&
                (nowMs - lastWidgetRefreshMs >= tickPlan.widgetRefreshIntervalMs)
            if (shouldRefreshWidgets) lastWidgetRefreshMs = nowMs

            publishTelemetry(updated, forceWidgetUpdate = shouldRefreshWidgets)
            updateForegroundNotification(updated)

            // Silent Blackhole Watchdog for VLESS topologies (`BUG-2026-004`)
            if (settings.deadTunnelWatchdog && !watchdogProbeInFlight.get()) {
                val action = watchdog.onTick(
                    isConnected = true,
                    connectedDurationMs = nowMs - sessionStartedMs,
                    upDeltaBytes = upDelta,
                    downDeltaBytes = downDelta,
                    nowMs = nowMs
                )
                if (action == AutoPilotSupervisor.WatchdogAction.RECOVERY_EXHAUSTED) {
                    // `BUG-2026-263`: the fast recovery ladder is spent, but traffic is still
                    // one-way. Falling through here did nothing, so the UI stayed CONNECTED
                    // over a black hole until the user noticed and force-stopped. Mirror the
                    // Aether loop (`BUG-2026-254`): surface it, then let a long, capped
                    // slow-retry ladder keep rebuilding the session.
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
                    isGenerationCurrent(generation) && activeVlessSession === vlessSession
                ) {
                    // The path has been one-way for long enough that the fast ladder gave up.
                    // Rebuild the session on a fresh endpoint instead of staying wedged; the
                    // interval doubles so a permanently dead route costs minutes, not seconds.
                    sessionAutoRecoveries++
                    launchFreshConnectSession(
                        explicitProfileId = null,
                        explicitEngineMode = CoreEngineMode.VLESS_ENGINE,
                        keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                    return
                }
                if (action == AutoPilotSupervisor.WatchdogAction.VERIFY_WITH_PROBE &&
                    watchdogProbeInFlight.compareAndSet(false, true)
                ) {
                    val downBeforeProbe = totalDown
                    serviceScope.launch {
                        try {
                            val probeRes = withTimeoutOrNull(2_800L) {
                                withContext(Dispatchers.IO) { vlessSession.verifyHandshakeRttMs() }
                            }
                            val probeOk = probeRes?.isSuccess == true
                            val trafficArrivedDuringProbe = (currentTelemetry.downBytes - downBeforeProbe) >= 1_024L
                            val checkNow = System.currentTimeMillis()
                            if (probeOk || trafficArrivedDuringProbe) {
                                watchdog.onProbeSucceeded(checkNow)
                                probeRes?.getOrNull()?.takeIf { it > 0L }?.let { latestWarmProbeRttMs = it }
                            } else if (isGenerationCurrent(generation) && activeVlessSession === vlessSession) {
                                watchdog.onRecoveryTriggered(checkNow)
                                val (deadH, deadP) = vlessSession.resolvedDialTarget()
                                if (deadH.isNotBlank()) sessionAvoidEndpoints.add("$deadH:$deadP")
                                vlessSession.currentCleanEndpointOverride().takeIf { it.isNotBlank() }
                                    ?.let { sessionAvoidEndpoints.add(it) }
                                sessionAutoRecoveries++
                                launchFreshConnectSession(
                                    explicitProfileId = null,
                                    explicitEngineMode = CoreEngineMode.VLESS_ENGINE,
                                    keepExistingTun = settings.vpnMode == VpnRunMode.TUN_VPN,
                                    isWatchdogSoftRebind = true
                                )
                            }
                        } finally {
                            watchdogProbeInFlight.set(false)
                        }
                    }
                }
            }

            if (!probedExit) {
                probedExit = true
                serviceScope.launch {
                    delay(450L)
                    if (isGenerationCurrent(generation) && activeVlessSession === vlessSession) {
                        runExitProbe(silent = true)
                    }
                }
            }

            if (!autoRanLeakCheck && settings.autoLeakTestOnConnect) {
                autoRanLeakCheck = true
                serviceScope.launch {
                    delay(950L)
                    if (isGenerationCurrent(generation) && activeVlessSession === vlessSession) {
                        runTunnelLeakSelfTest(expectedGeneration = generation, manualTrigger = false)
                    }
                }
            }

            val remainingDelay = if (tickPlan.isStandby || shroudlyFront == null) {
                tickPlan.loopDelayMs
            } else {
                (tickPlan.loopDelayMs - tickPlan.shroudlySettleDelayMs).coerceAtLeast(250L)
            }
            awaitNextTelemetryTick(remainingDelay)
        }
    }

