package com.arena.vpn.service

import android.util.Log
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
import com.arena.vpn.R
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyChainTarget
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlyIpBlockAlert
import com.arena.vpn.shroudly.VlessScanBudget
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.util.Socks5Auth
import com.arena.vpn.vless.VlessWsConfig
import com.arena.vpn.vless.VlessWsEngineSession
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
import com.arena.vpn.data.NetworkPolicyManager

class ArenaVpnService : VpnService() {

    private val serviceExceptionHandler = CoroutineExceptionHandler { _, err ->
        Log.e(
            "ArenaVpnService",
            "Handled service coroutine exception: ${err.javaClass.simpleName}: ${err.message}",
            err
        )
        LogBuffer.append(
            "WARN",
            "[VPN-Safe] Handled service coroutine exception: ${err.javaClass.simpleName}: ${err.message}"
        )
    }
    internal val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + serviceExceptionHandler)
    internal val lifecycleMutex = Mutex()
    internal val tunManager = TunManager()
    internal val tProxy: TProxyService get() = tunManager.tProxy
    private val telemetryManager = TelemetryManager()
    internal val sessionGeneration = AtomicLong(0L)
    internal val blockCheckInFlight = AtomicBoolean(false)
    internal val blockCheckValidityLock = Any()
    internal val blockCheckValidity = ShroudlyScanValidity()
    @Volatile internal var temporaryBlockCheckSession: ShroudlyEngineSession? = null

    internal val vlessCleanScanInFlight = AtomicBoolean(false)
    internal val vlessCleanScanCancelFlag = AtomicBoolean(false)
    internal val vlessCleanScanEpoch = AtomicLong(0L)
    @Volatile internal var lastBroadcastVlessScanState: VlessCleanScanState = VlessCleanScanState()
    internal val activeConnectScanCancelFlag = AtomicReference<AtomicBoolean?>(null)
    internal val vlessPoolSyncInFlight = AtomicBoolean(false)
    internal val roamingProbeInFlight = AtomicBoolean(false)
    private val leakTestInFlight = AtomicBoolean(false)
    internal val interactiveWakeSignal = Channel<Unit>(Channel.CONFLATED)

    @Volatile
    internal var latestWarmProbeRttMs: Long = 0L

    @Volatile
    internal var activePreVlessUpstreamPort: Int = 0

    @Volatile
    internal var activePreVlessRouteLabel: String = ""

    internal lateinit var systemWatchers: ServiceWatchersManager

    internal val inFlightVlessSession = AtomicReference<VlessWsEngineSession?>(null)

    private val inFlightShroudlySession = AtomicReference<ShroudlyEngineSession?>(null)

    @Volatile
    internal var activeVlessIsMiddleCarrier: Boolean = false

    internal val aetherSessionManager = AetherSessionManager(
        cancelJob = { id -> ArenaNative.nativeCancelJob(id) },
        pollJob = { id -> ArenaNative.nativePollJob(id) },
        freeJob = { id -> ArenaNative.nativeFreeJob(id) },
        delayMs = { ms -> delay(ms) },
        nowMs = { System.currentTimeMillis() },
        awaitExit = { id, timeoutMs ->
            withContext(Dispatchers.IO) {
                val raw = ArenaNative.nativeAwaitJobExit(id, timeoutMs)
                val parsed = requireNotNull(parseJsonObj(raw)) { "unreadable job-await reply" }
                parsed["finished"]?.jsonPrimitive?.booleanOrNull ?: false
            }
        }
    )
    internal var activeJobId: Long
        get() = aetherSessionManager.activeJobId
        set(value) = aetherSessionManager.bindJobId(value)
    // aetherJobReaper is now owned by aetherSessionManager

    @Volatile
    internal var activeShroudlySession: ShroudlyEngineSession? = null

    @Volatile
    internal var activeHybridDetourPort: Int = 0

    @Volatile
    internal var activeHybridDetourLabel: String = ""

    @Volatile
    internal var activeVlessSession: VlessWsEngineSession? = null

    @Volatile
    internal var activeGephSession: GephRelaySession? = null

    @Volatile
    internal var latestShroudlyBlockAlert: ShroudlyIpBlockAlert? = null

    @Volatile
    internal var connectOrchestratorJob: Job? = null
    /**
     * Raw target of the in-flight `launchFreshConnectSession` — profile,
     * engine mode, keepExistingTun. Used to coalesce duplicate triggers
     * (netreg 6994ec6): an identical target joins the running orchestration
     * instead of cancelling it and restarting from zero.
     */
    internal var inFlightConnectTarget: Triple<String?, CoreEngineMode?, Boolean>? = null

    @Volatile
    internal var monitorJob: Job? = null

    /**
     * `BUG-2026-254`: watches the watcher. A telemetry loop that dies silently used to leave the
     * TUN installed and the UI on CONNECTED with nothing left to detect the black hole. See
     * [MonitorLoopGuardian] for the full failure analysis.
     */
    internal val monitorLoopGuardian: MonitorLoopGuardian by lazy {
        MonitorLoopGuardian(
            scope = serviceScope,
            isSessionAlive = { tunnelLooksAliveForGuardian() },
            recover = { reason -> forceRecoveryForSilentMonitorLoop(reason) }
        )
    }

    /**
     * A session is "alive" for guardian purposes when an engine or the TUN is still standing.
     * `currentTelemetry.phase` is deliberately excluded: a loop that died mid-teardown can leave
     * the phase at CONNECTED, and trusting it here would make the guardian refuse to act on
     * exactly the case it exists for.
     */
    private fun tunnelLooksAliveForGuardian(): Boolean =
        tunPfd != null ||
            activeJobId > 0L ||
            activeShroudlySession?.isRunning == true ||
            activeVlessSession?.isRunning == true ||
            activeGephSession?.isRunning == true

    /**
     * Called by the guardian when supervision has demonstrably stopped. Tears the black hole down
     * first (so the user's traffic stops vanishing) and only then rebuilds, which is the opposite
     * of what the old code did — nothing at all.
     */
    private suspend fun forceRecoveryForSilentMonitorLoop(reason: String) {
        LogBuffer.append(
            "WARN",
            "[Guardian] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.MONITOR_LOOP_LOST} " +
                "forcing teardown+rebind (reason=$reason)"
        )
        runCatching {
            lifecycleMutex.withLock { stopTunnelResourcesOnly(closeTun = true) }
        }
        if (reason == MonitorLoopGuardian.EXHAUSTED_REASON) {
            // Budget spent: tear the black hole down, surface it, and do NOT rebind. Reconnecting
            // again would just repeat the same death, and the user must be told the tunnel is off
            // rather than shown CONNECTED over an unsupervised TUN.
            publishTelemetry(
                currentTelemetry.copy(
                    phase = TunnelPhase.ERROR,
                    lastError = "Telemetry supervisor lost; tunnel torn down after repeated recoveries"
                ),
                forceWidgetUpdate = true
            )
            stopForegroundCompat()
            stopSelf()
            return
        }
        val store = runCatching { ArenaRepository.loadStore(this) }.getOrNull() ?: return
        sessionAutoRecoveries++
        // Deliberately the same call shape as the other watchdog recoveries: no explicit profile,
        // the store's own engine mode, and a soft rebind so the recovery budget is shared.
        launchFreshConnectSession(
            explicitProfileId = null,
            explicitEngineMode = store.settings.engineMode,
            keepExistingTun = store.settings.vpnMode == VpnRunMode.TUN_VPN,
            isWatchdogSoftRebind = true
        )
    }

    internal var tunPfd: ParcelFileDescriptor?
        get() = tunManager.tunPfd
        set(v) = tunManager.bindPfd(v)
    internal var currentHevSocksPort: Int
        get() = tunManager.currentHevSocksPort
        set(v) { tunManager.currentHevSocksPort = v }
    internal var currentHevTcpOnly: Boolean
        get() = tunManager.currentHevTcpOnly
        set(v) { tunManager.currentHevTcpOnly = v }
    internal var currentHevAuthSig: String
        get() = tunManager.currentHevAuthSig
        set(v) { tunManager.currentHevAuthSig = v }

    @Volatile
    internal var currentTunTargetPort: Int = 1819

    internal var currentTelemetry: RuntimeTelemetry
        get() = telemetryManager.currentTelemetry
        set(v) { telemetryManager.currentTelemetry = v }

    @Volatile
    internal var activeBackgroundOps: Int = 0

    @Volatile
    internal var sessionAutoRecoveries: Int = 0

    @Volatile
    internal var cachedLanguage: AppLanguage = ArenaRepository.detectSystemLanguage()

    internal var lastRuntimeDiskSaveMs: Long
        get() = telemetryManager.lastRuntimeDiskSaveMs
        set(v) { telemetryManager.lastRuntimeDiskSaveMs = v }
    internal var lastSavedPhase: TunnelPhase
        get() = telemetryManager.lastSavedPhase
        set(v) { telemetryManager.lastSavedPhase = v }

    internal var lastNotifUpdateMs: Long
        get() = telemetryManager.lastNotifUpdateMs
        set(v) { telemetryManager.lastNotifUpdateMs = v }
    internal var lastNotifPhase: TunnelPhase
        get() = telemetryManager.lastNotifPhase
        set(v) { telemetryManager.lastNotifPhase = v }
    /** Set once so a refused foreground promotion is logged once, not per telemetry tick. */
    private var foregroundRefusalLogged = false

    @Volatile
    internal var idleRecycleJob: Job? = null

    @Volatile
    internal var smartScanJob: Job? = null

    @Volatile
    internal var vlessCleanScanJob: Job? = null

    @Volatile
    internal var blockCheckJob: Job? = null

    internal var currentTunSignature: String
        get() = tunManager.currentTunSignature
        set(v) = tunManager.setTunSignature(v)

    @Volatile
    internal var activeNetworkHash: String = ""

    @Volatile
    internal var activeNetworkHandle: Long = 0L

    @Volatile
    internal var activeNetworkLabel: String = ""

    @Volatile
    internal var latestNetworkSense: NetworkSenseSnapshot? = null

    @Volatile
    internal var lastRoamingRebindMs: Long = 0L

    @Volatile
    internal var currentOptimizeStreaming: Boolean = true

    internal val unifiedLogSeq = AtomicLong(0L)

    /**
     * Names this :vpn process in every log payload it sends. The counters that
     * number log lines are per process (they start at 0 and at 500_000 again
     * after a restart), while the console in the app process keeps what it has
     * already shown — so without this, the lines of a restarted service carry
     * numbers the console has already seen and are quietly dropped as
     * duplicates. See `LogStreamMerger`.
     */
    private val logBootId: String = java.util.UUID.randomUUID().toString().take(8)

    @Volatile
    internal var lastAetherLogSeq: Long = 0L

    @Volatile
    internal var lastShroudlyLogSeq: Long = 0L

    internal val powerManager: PowerManager? by lazy {
        getSystemService(PowerManager::class.java)
    }

    internal val openAppPendingIntent: PendingIntent by lazy {
        PendingIntent.getActivity(
            this,
            10,
            Intent().setClassName(this, "com.arena.vpn.MainActivity"),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    internal val stopTunnelPendingIntent: PendingIntent by lazy {
        PendingIntent.getService(
            this,
            11,
            Intent(this, ArenaVpnService::class.java).apply { action = ArenaIpc.ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    internal val switchProfilePendingIntent: PendingIntent by lazy {
        PendingIntent.getService(
            this,
            12,
            Intent(this, ArenaVpnService::class.java).apply { action = ArenaIpc.ACTION_CYCLE_PROFILE },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    internal val switchToAetherPendingIntent: PendingIntent by lazy {
        PendingIntent.getService(
            this,
            13,
            Intent(this, ArenaVpnService::class.java).apply { action = ArenaIpc.ACTION_SWITCH_TO_AETHER_NOW },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    internal val chainShroudlyExitPendingIntent: PendingIntent by lazy {
        PendingIntent.getService(
            this,
            14,
            Intent(this, ArenaVpnService::class.java).apply { action = ArenaIpc.ACTION_CHAIN_SHROUDLY_EXIT_NOW },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    internal val sessionAvoidEndpoints: MutableSet<String> =
        Collections.synchronizedSet(mutableSetOf())

    override fun onCreate() {
        super.onCreate()
        // loadStore triggers kotlinx.serialization <clinit> (netreg 2e39127
        // ANR: main thread in AetherProtocolSerializer.<clinit> while the
        // system_server was congested) — that work must never delay the
        // startForeground deadline on the main thread.
        serviceScope.launch {
            runCatching { cachedLanguage = ArenaRepository.loadStore(this@ArenaVpnService).settings.language }
        }
        systemWatchers = ServiceWatchersManager(
            service = this,
            serviceScope = serviceScope,
            onRequestStop = { serviceScope.launch { stopTunnelSession(recycleProcess = true, immediateProcessKill = false) } },
            onSyncUnderlying = { syncUnderlyingPhysicalNetwork() },
            onPhysicalChanged = {
                invalidateBlockCheckForNetworkChange()
                handlePhysicalNetworkChanged()
            }
        )
        systemWatchers.screenInteractive = powerManager?.isInteractive ?: true
        systemWatchers.powerSaveActive = powerManager?.isPowerSaveMode ?: false
        serviceScope.launch {
            runCatching { ShroudlyNative.ensureLoaded(applicationContext) }
            initNativeEngine()
        }
        // `BUG-2026-254`: one cheap poller per service instance; it does nothing until a session
        // arms it, and it is the only thing in the process that notices a dead telemetry loop.
        runCatching { monitorLoopGuardian.start() }
        // LN-31.1 BUG-2026-197: wire the per-network engine preset store into the LIVE Auto
        // learner (VlessDesyncAutoMemory). The previous wiring fed the abandoned EmbeddedDesync
        // object, which no dial path ever consulted, so learned winners still died with the
        // process — the disk store is now reached from beginTrial/finishTrial write-through.
        runCatching {
            val dir = filesDir
            com.arena.vpn.vless.VlessDesyncAutoMemory.installDisk(
                loader = com.arena.vpn.vless.VlessDesyncAutoMemory.DiskLoader { scopeKey, nowMs ->
                    runCatching { NetworkCacheStore.enginePresetFor(dir, scopeKey, nowMs) }.getOrNull()
                },
                writer = com.arena.vpn.vless.VlessDesyncAutoMemory.DiskWriter { scopeKey, preset, nowMs ->
                    if (preset == null) {
                        runCatching { NetworkCacheStore.forgetEnginePreset(dir, scopeKey, nowMs) }
                    } else {
                        runCatching { NetworkCacheStore.recordEnginePreset(dir, scopeKey, preset, nowMs) }
                    }
                }
            )
        }
        registerPhysicalNetworkWatcher()
        registerScreenAndPowerWatcher()
        registerControlCommandWatcher()
    }

    internal fun registerScreenAndPowerWatcher() {
        systemWatchers.registerScreenAndPowerWatcher(
            setStandby = { standby ->
                activeShroudlySession?.setStandbyMode(standby)
                activeVlessSession?.setStandbyMode(standby)
                activeGephSession?.setStandbyMode(standby)
            },
            wakeSignal = interactiveWakeSignal,
            powerManager = powerManager,
            onScreenOn = {
                if (currentTelemetry.phase == TunnelPhase.CONNECTED) {
                    val gen = sessionGeneration.get()
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.appendRaw("INFO", "[STANDBY] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.SCREEN_ON_PROBE} gen=$gen silent=true")
                    com.arena.vpn.diagnostics.ArenaFlightRecorder.recordScreenOnProbe(gen = gen, result = "triggered")
                    serviceScope.launch {
                        val startMs = System.currentTimeMillis()
                        val res = runCatching { runExitProbe(silent = true) }
                        val rttMs = System.currentTimeMillis() - startMs
                        val ok = res.isSuccess
                        val result = if (ok) "ok" else "fail:${res.exceptionOrNull()?.message?.take(60)}"
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordScreenOnProbe(gen = gen, result = result, rttMs = rttMs)
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordScreenOnProbeResult(gen = gen, ok = ok, rttMs = rttMs, detail = result)
                    }
                }
            }
        )
    }

    internal fun registerControlCommandWatcher() = systemWatchers.registerControlCommandWatcher()

    internal fun registerPhysicalNetworkWatcher() = systemWatchers.registerPhysicalNetworkWatcher()

    internal fun blockCheckNetworkSignature(): String =
        BlockCheckCoordinator.networkSignature(this, systemWatchers.hasPhysicalWatcher())

    internal fun invalidateBlockCheckForNetworkChange() =
        BlockCheckCoordinator.invalidateForNetworkChange(
            lock = blockCheckValidityLock,
            validity = blockCheckValidity,
            onBroadcast = { broadcastBlockCheckState(it) },
            onSessionsInvalidated = {
                activeShroudlySession?.invalidatePendingBlockCheck()
                temporaryBlockCheckSession?.invalidatePendingBlockCheck()
            }
        )

    internal fun syncUnderlyingPhysicalNetwork() = tunManager.syncUnderlying(this, currentOptimizeStreaming)

    internal fun isWifiModemGuardActive(
        settings: GlobalSettings,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity? = null
    ): Boolean = NetworkPolicyManager.isWifiModemGuardActive(this, settings, netIdentity)

    internal fun resolveEffectiveStoreForActiveNetwork(
        rawStore: PersistedStore,
        identityOverride: NetworkCacheStore.PhysicalNetworkIdentity? = null,
        forceRefresh: Boolean = false
    ): Pair<PersistedStore, SmartNetworkSense.EffectiveSenseConfig> =
        NetworkSenseResolver.resolveEffectiveStore(
            context = this,
            rawStore = rawStore,
            identityOverride = identityOverride,
            forceRefresh = forceRefresh,
            isTunActive = tunPfd != null,
            protectTcp = ::protectTcpSocket,
            protectUdp = ::protectUdpSocket,
            onSenseCaptured = { latestNetworkSense = it
                activeShroudlySession?.updateSenseSnapshot(it)
                temporaryBlockCheckSession?.updateSenseSnapshot(it) }
        )

    internal fun handlePhysicalNetworkChanged() = RoamingCoordinator.handle(this)

    internal fun initNativeEngine(): Result<Unit> {
        // Pinpoint breadcrumbs: netreg 0ba4cf8 stalled exactly between
        // "orch: init native engine..." and "orch: native ready" — split
        // the two native steps (dlopen vs JNI nativeInit) so the next run
        // names the hanger.
        Log.i("ArenaVpnService", "orch: ensureLoaded...")
        val loaded = ArenaNative.ensureLoaded(this)
        Log.i("ArenaVpnService", "orch: ensureLoaded done ok=${loaded.isSuccess}")
        return loaded.mapCatching { libDir ->
            val effectiveLibDir = libDir.ifBlank { applicationInfo.nativeLibraryDir }
            Log.i("ArenaVpnService", "orch: nativeInit...")
            ArenaNative.nativeInit(
                filesDir.absolutePath,
                cacheDir.absolutePath,
                effectiveLibDir
            )
            check(ArenaNative.nativeSetProtectCallback(this)) { "could not register Android socket protection" }
            Log.i("ArenaVpnService", "orch: nativeInit done")
        }
    }

    internal fun isTunnelBusyOrActive(): Boolean =
        activeJobId > 0L ||
            activeShroudlySession?.isRunning == true ||
            activeVlessSession?.isRunning == true ||
            activeGephSession?.isRunning == true ||
            connectOrchestratorJob?.isActive == true ||
            currentTelemetry.phase.isConnectedOrConnecting

    internal fun handleSystemAlwaysOnStart() = handleSystemAlwaysOnStartInternal()
    internal fun teardownOnDestroyBounded() {
        val latch = CountDownLatch(1)
        val worker = Thread({
            try {
                runBlocking {
                    lifecycleMutex.withLock {
                        stopTunnelResourcesOnly(closeTun = true)
                    }
                }
            } catch (t: Throwable) {
                LogBuffer.append(
                    "WARN",
                    "[Teardown] onDestroy teardown failed: ${t.javaClass.simpleName}"
                )
            } finally {
                latch.countDown()
            }
        }, "arena-teardown-on-destroy")
        worker.isDaemon = true
        worker.start()

        val finished = runCatching {
            latch.await(DestroyTeardownBudget.BUDGET_MS, TimeUnit.MILLISECONDS)
        }.getOrDefault(false)
        val outcome = DestroyTeardownBudget.evaluate(finishedWithinBudget = finished)
        if (!outcome.forceCloseTun) return

        // Golden Invariant #2 order, taken over by the main thread because the worker is late.
        runCatching { stopHevTunnelVerified("destroy-budget") }
        runCatching { setUnderlyingNetworks(null) }
        val pfd = tunPfd
        tunPfd = null
        runCatching { pfd?.close() }
        if (outcome.warn) {
            LogBuffer.append("WARN", "[Teardown] ${outcome.message}")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            val osAlwaysOn = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                runCatching { isAlwaysOn }.getOrDefault(false)
            if (osAlwaysOn) {
                processActivityEpoch.incrementAndGet()
                handleSystemAlwaysOnStart()
                return START_STICKY
            }
            // Do not auto-resurrect a background VPN service without an explicit user/Always-On intent
            runCatching { ArenaRepository.saveRuntime(this, RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED)) }
            stopSelf()
            return START_NOT_STICKY
        }
        processActivityEpoch.incrementAndGet()
        val action = intent.action ?: ArenaIpc.ACTION_CONNECT
        Log.i("ArenaVpnService", "onStartCommand action=$action startId=$startId")

        when (action) {
            SERVICE_INTERFACE -> {
                handleSystemAlwaysOnStart()
            }

            ArenaIpc.ACTION_CONNECT -> {
                idleRecycleJob?.cancel()
                val explicitProfileId = intent?.getStringExtra(ArenaIpc.EXTRA_PROFILE_ID)
                val explicitEngineMode = intent?.getStringExtra(ArenaIpc.EXTRA_ENGINE_MODE)
                    ?.let { raw -> runCatching { CoreEngineMode.valueOf(raw) }.getOrNull() }
                if (canJoinConnectSession(explicitProfileId, explicitEngineMode, keepExistingTun = false)) {
                    Log.i("ArenaVpnService", "onStartCommand coalesced CONNECT before foreground/telemetry startId=$startId")
                    return START_STICKY
                }
                val summary = when (explicitEngineMode) {
                    CoreEngineMode.SHROUDLY_DIRECT -> "Shroudly Direct"
                    CoreEngineMode.VLESS_ENGINE -> "VLESS + WS"
                    else -> "Arena Core"
                }
                val initialBootTel = RuntimeTelemetry(
                    phase = TunnelPhase.STARTING,
                    engineMode = explicitEngineMode ?: CoreEngineMode.AETHER_TUNNEL,
                    protocolSummary = summary
                )
                // Mark the phase immediately so the coalescing guard sees STARTING. Disk and
                // broadcast are off-main: in netreg f5d6aeb they added ~7s inside onStartCommand
                // after foreground, while the service was already close to Android's ANR budget.
                currentTelemetry = initialBootTel
                promoteToForeground(initialBootTel)
                Log.i("ArenaVpnService", "promoteToForeground done phase=${initialBootTel.phase}")
                launchFreshConnectSession(
                    explicitProfileId = explicitProfileId,
                    explicitEngineMode = explicitEngineMode,
                    keepExistingTun = false
                )
                Log.i("ArenaVpnService", "launchFreshConnectSession scheduled")
                serviceScope.launch {
                    publishTelemetry(initialBootTel, forceWidgetUpdate = false, onlyIfCurrent = true)
                    Log.i("ArenaVpnService", "publishTelemetry done")
                }
            }

            ArenaIpc.ACTION_RECONNECT -> {
                idleRecycleJob?.cancel()
                val explicitProfileId = intent?.getStringExtra(ArenaIpc.EXTRA_PROFILE_ID)
                val explicitEngineMode = intent?.getStringExtra(ArenaIpc.EXTRA_ENGINE_MODE)
                    ?.let { raw -> runCatching { CoreEngineMode.valueOf(raw) }.getOrNull() }
                promoteToForeground(
                    currentTelemetry.copy(
                        phase = TunnelPhase.RECONNECTING,
                        engineMode = explicitEngineMode ?: currentTelemetry.engineMode,
                        protocolSummary = currentTelemetry.protocolSummary.ifBlank { "Arena Core" }
                    )
                )
                launchFreshConnectSession(
                    explicitProfileId = explicitProfileId,
                    explicitEngineMode = explicitEngineMode,
                    keepExistingTun = true,
                    isWatchdogSoftRebind = false
                )
            }

            ArenaIpc.ACTION_DISCONNECT -> {
                serviceScope.launch {
                    stopTunnelSession(recycleProcess = true, immediateProcessKill = false)
                }
                return START_NOT_STICKY
            }

            ArenaIpc.ACTION_TOGGLE -> {
                val busyOrConnected = activeJobId > 0L ||
                    activeShroudlySession?.isRunning == true ||
                    activeVlessSession?.isRunning == true ||
                    activeGephSession?.isRunning == true ||
                    connectOrchestratorJob?.isActive == true ||
                    currentTelemetry.phase.isConnectedOrConnecting
                if (busyOrConnected) {
                    serviceScope.launch {
                        stopTunnelSession(recycleProcess = true, immediateProcessKill = false)
                    }
                    return START_NOT_STICKY
                } else {
                    idleRecycleJob?.cancel()
                    promoteToForeground(RuntimeTelemetry(phase = TunnelPhase.STARTING))
                    launchFreshConnectSession(null, keepExistingTun = false)
                }
            }

            ArenaIpc.ACTION_CYCLE_PROFILE -> {
                idleRecycleJob?.cancel()
                serviceScope.launch {
                    val next = ArenaRepository.cycleNextProfile(this@ArenaVpnService)
                    val busyOrConnected = activeJobId > 0L ||
                        activeShroudlySession?.isRunning == true ||
                        activeVlessSession?.isRunning == true ||
                        activeGephSession?.isRunning == true ||
                        connectOrchestratorJob?.isActive == true ||
                        currentTelemetry.phase.isActiveOrTransitioning
                    if (busyOrConnected) {
                        launchFreshConnectSession(
                            explicitProfileId = next.id,
                            explicitEngineMode = CoreEngineMode.AETHER_TUNNEL,
                            keepExistingTun = true
                        )
                    } else {
                        refreshExternalSurfaces()
                    }
                }
            }

            ArenaIpc.ACTION_PROBE_EXIT -> {
                serviceScope.launch(Dispatchers.IO) {
                    runExitProbe()
                }
            }

            ArenaIpc.ACTION_RUN_LEAK_TEST -> {
                val gen = sessionGeneration.get()
                serviceScope.launch {
                    runTunnelLeakSelfTest(expectedGeneration = gen, manualTrigger = true)
                }
            }

            ArenaIpc.ACTION_DIAGNOSE_NETWORK -> {
                serviceScope.launch {
                    runStandaloneNetworkDiagnosis()
                }
            }

            ArenaIpc.ACTION_START_SMART_SCAN -> {
                idleRecycleJob?.cancel()
                val deepMode = intent?.getBooleanExtra(ArenaIpc.EXTRA_SMART_SCAN_DEEP, true) ?: true
                val packMode = intent?.getBooleanExtra(ArenaIpc.EXTRA_SMART_SCAN_PACK, true) ?: true
                smartScanJob?.cancel()
                smartScanJob = serviceScope.launch {
                    runSmartNetworkScanForProfiles(deepMode, packMode)
                }
            }

            ArenaIpc.ACTION_CANCEL_SMART_SCAN -> {
                smartScanJob?.cancel()
                smartScanJob = null
                serviceScope.launch {
                    if (initNativeEngine().isSuccess) {
                        ArenaNative.nativeCancelSmartScan()
                    }
                    broadcastSmartScanState(SmartNetworkScanState(running = false, error = "cancelled"))
                }
            }

            ArenaIpc.ACTION_CLEAR_NET_CACHE -> {
                serviceScope.launch {
                    NetworkCacheStore.clearAll(this@ArenaVpnService)
                    sessionAvoidEndpoints.clear()
                    latestNetworkSense = null
                    publishTelemetry(currentTelemetry.copy(networkSense = null), forceWidgetUpdate = false)
                    val lang = ArenaRepository.loadStore(this@ArenaVpnService).settings.language
                    val msg = if (lang == AppLanguage.PERSIAN) {
                        "حافظه هوشمند شبکه‌ها و IPهای ذخیره‌شده پاک‌سازی شد"
                    } else {
                        "Per-ISP endpoint cache cleared"
                    }
                    sendOpResult("clear_net_cache", true, msg)
                }
            }

            ArenaIpc.ACTION_RUN_SMART_SENSE -> {
                idleRecycleJob?.cancel()
                serviceScope.launch(Dispatchers.IO) {
                    val rawStore = ArenaRepository.loadStore(this@ArenaVpnService)
                    val isFa = rawStore.settings.language == AppLanguage.PERSIAN
                    val curNet = NetworkCacheStore.identifyPhysicalNetwork(this@ArenaVpnService)
                    val (_, resolved) = resolveEffectiveStoreForActiveNetwork(
                        rawStore = rawStore,
                        identityOverride = curNet,
                        forceRefresh = true
                    )
                    val sense = resolved.sense
                    val eff = resolved.effectiveSettings
                    activeShroudlySession?.takeIf { it.isRunning }?.onPhysicalNetworkChanged(
                        wifiModemGuard = resolved.wifiModemGuardEffective,
                        scope = curNet.networkHash.takeIf(NetworkCacheStore::isKnownNetworkHash),
                        ipv4Only = eff.shroudlyIpv4Only
                    )
                    activeVlessSession?.takeIf { it.isRunning }?.let { live ->
                        live.preferIpv6 = eff.effectiveVlessPreferIpv6()
                        live.allowIpv6Fallback = eff.effectiveVlessAllowIpv6Fallback()
                        live.wifiModemGuardActive = resolved.wifiModemGuardEffective
                    }
                    activeGephSession?.takeIf { it.isRunning }?.let { geph ->
                        geph.wifiModemGuardActive = resolved.wifiModemGuardEffective
                    }
                    if (sense != null) {
                        publishTelemetry(currentTelemetry.copy(networkSense = sense), forceWidgetUpdate = false)
                        sendOpResult("smart_sense", true, sense.detailedSummary(rawStore.settings.language))
                    } else {
                        sendOpResult(
                            "smart_sense",
                            false,
                            if (isFa) "سنجش شبکه تکمیل نشد" else "Network sense did not complete"
                        )
                    }
                }
            }

            ArenaIpc.ACTION_FETCH_LOGS -> {
                val since = intent?.getLongExtra(ArenaIpc.EXTRA_SINCE_SEQ, 0L) ?: 0L
                val maxLvl = intent?.getIntExtra(ArenaIpc.EXTRA_MAX_LEVEL, 5) ?: 5
                serviceScope.launch {
                    emitLogsSnapshot(since, maxLvl)
                }
            }

            ArenaIpc.ACTION_CLEAR_LOGS -> {
                serviceScope.launch {
                    LogBuffer.clear()
                    lastAetherLogSeq = 0L
                    lastShroudlyLogSeq = 0L
                    unifiedLogSeq.set(0L)
                    if (initNativeEngine().isSuccess) {
                        ArenaNative.nativeClearLogs()
                    }
                    emitLogsSnapshot(0L, 5)
                }
            }

            ArenaIpc.ACTION_REFRESH_SHROUDLY_ADBLOCK -> {
                serviceScope.launch {
                    runShroudlyAdBlockRefresh()
                }
            }

            ArenaIpc.ACTION_FETCH_SHROUDLY_LEARNED -> {
                serviceScope.launch(Dispatchers.IO) { publishShroudlyLearned() }
            }

            ArenaIpc.ACTION_FORGET_SHROUDLY_LEARNED -> {
                val raw = intent?.getStringExtra(ArenaIpc.EXTRA_SHROUDLY_LEARNED_JSON)
                serviceScope.launch(Dispatchers.IO) {
                    val item = raw?.let { runCatching { ArenaRepository.json.decodeFromString<ShroudlyLearnedEntry>(it) }.getOrNull() }
                    val session = activeShroudlySession?.takeIf { it.isRunning }
                    val removed = item != null && session != null && session.forgetLearned(item)
                    publishShroudlyLearned(if (removed) "removed" else "failed")
                }
            }

            ArenaIpc.ACTION_APPLY_SHROUDLY_BLOCKCHECK -> {
                val token = intent?.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_TOKEN).orEmpty()
                val measured = intent?.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_MEASURED).orEmpty()
                val expectedEngine = intent?.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_EXPECTED_ENGINE)
                val expectedCustom = intent?.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_EXPECTED_CUSTOM)
                serviceScope.launch(Dispatchers.IO) { applyBlockCheckRecommendation(token, measured, expectedEngine, expectedCustom) }
            }

            ArenaIpc.ACTION_START_SHROUDLY_BLOCKCHECK -> {
                idleRecycleJob?.cancel()
                val packName = intent?.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_PACK)
                val customHosts = intent?.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_CUSTOM_HOSTS)
                blockCheckJob = serviceScope.launch(Dispatchers.IO) {
                    runShroudlyBlockCheckScan(packName, customHosts)
                }
            }

            ArenaIpc.ACTION_CANCEL_SHROUDLY_BLOCKCHECK -> {
                synchronized(blockCheckValidityLock) {
                    blockCheckValidity.invalidate()
                }
                activeShroudlySession?.invalidatePendingBlockCheck()
                val tempSession = temporaryBlockCheckSession
                tempSession?.invalidatePendingBlockCheck()
                blockCheckJob?.cancel()
                blockCheckJob = null
                broadcastBlockCheckState(ShroudlyBlockCheckState(running = false, completed = false, error = "cancelled"))
                if (tempSession != null) {
                    serviceScope.launch(Dispatchers.IO) {
                        runCatching { tempSession.stop() }
                    }
                }
            }

            ArenaIpc.ACTION_START_VLESS_CLEAN_SCAN -> {
                idleRecycleJob?.cancel()
                val deepMode = intent?.getBooleanExtra(ArenaIpc.EXTRA_VLESS_SCAN_DEEP, false) ?: true
                val epoch = vlessCleanScanEpoch.incrementAndGet()
                val prevJob = vlessCleanScanJob
                if (prevJob?.isActive == true) {
                    vlessCleanScanCancelFlag.set(true)
                    prevJob.cancel()
                }
                vlessCleanScanJob = serviceScope.launch(Dispatchers.IO) {
                    prevJob?.join()
                    runManualVlessCleanScan(deepMode = deepMode, scanEpoch = epoch)
                }
            }

            ArenaIpc.ACTION_CANCEL_VLESS_CLEAN_SCAN -> {
                vlessCleanScanEpoch.incrementAndGet()
                vlessCleanScanCancelFlag.set(true)
                vlessCleanScanJob?.cancel()
                vlessCleanScanJob = null
                broadcastVlessCleanScanState(
                    lastBroadcastVlessScanState.copy(
                        running = false,
                        completed = false,
                        error = "cancelled"
                    ),
                    force = true
                )
            }

            ArenaIpc.ACTION_APPLY_VLESS_CLEAN_IP -> {
                val ep = intent?.getStringExtra(ArenaIpc.EXTRA_VLESS_CLEAN_ENDPOINT)?.trim().orEmpty()
                val rtt = intent?.getLongExtra(ArenaIpc.EXTRA_VLESS_CLEAN_RTT_MS, 0L) ?: 0L
                val viaTunnel = intent?.getBooleanExtra(ArenaIpc.EXTRA_VLESS_VIA_TUNNEL, false) ?: false
                if (ep.isNotEmpty()) {
                    serviceScope.launch(Dispatchers.IO) {
                        applySelectedVlessCleanEndpoint(ep, rtt, viaTunnel)
                    }
                }
            }

            ArenaIpc.ACTION_SYNC_VLESS_CLEAN_POOL -> {
                idleRecycleJob?.cancel()
                serviceScope.launch(Dispatchers.IO) {
                    runSyncVlessCleanPool(manualUserTrigger = true)
                }
            }

            ArenaIpc.ACTION_REFRESH_VLESS_TUNING -> {
                val live = activeVlessSession?.takeIf { it.isRunning }
                serviceScope.launch(Dispatchers.IO) {
                    val rawStore = runCatching { ArenaRepository.loadStore(this@ArenaVpnService) }.getOrNull()
                        ?: return@launch
                    val curNet = NetworkCacheStore.identifyPhysicalNetwork(this@ArenaVpnService)
                    val (_, resolved) = resolveEffectiveStoreForActiveNetwork(rawStore, curNet)
                    val snap = resolved.effectiveSettings
                    activeShroudlySession?.takeIf { it.isRunning }?.onPhysicalNetworkChanged(
                        wifiModemGuard = resolved.wifiModemGuardEffective,
                        scope = curNet.networkHash.takeIf(NetworkCacheStore::isKnownNetworkHash),
                        ipv4Only = snap.shroudlyIpv4Only
                    )
                    if (live != null) {
                        live.preferIpv6 = snap.effectiveVlessPreferIpv6()
                        live.allowIpv6Fallback = snap.effectiveVlessAllowIpv6Fallback()
                        live.updateTransportTuning(
                            warmPool = snap.vlessWarmPoolEnabled,
                            wsObfsPadding = snap.vlessWsObfsPaddingEnabled,
                            staggeredRace = snap.vlessStaggeredRaceEnabled,
                            wifiModemGuard = resolved.wifiModemGuardEffective,
                            persistentUdp = snap.vlessPersistentUdpEnabled
                        )
                    }
                }
            }

            ArenaIpc.ACTION_SYNC_SHROUDLY_RULES -> {
                val liveShroudly = activeShroudlySession?.takeIf { it.isRunning }
                if (liveShroudly != null) {
                    serviceScope.launch(Dispatchers.IO) {
                        val s = runCatching { ArenaRepository.loadStore(this@ArenaVpnService).settings }.getOrNull()
                            ?: return@launch
                        val detourOn = s.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART && activeHybridDetourPort > 0
                        liveShroudly.syncDomainRules(
                            detourActive = detourOn || s.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART,
                            useDefaultSanctionedList = s.shroudlyUseDefaultSanctionedList,
                            detourDomainsRaw = s.shroudlyDetourDomains,
                            undetourDomainsRaw = s.shroudlyUndetourDomains,
                            blockedDomainsRaw = s.shroudlyBlockedDomains,
                            onlyModeEnabled = s.shroudlyOnlyModeEnabled,
                            onlyDomainsRaw = s.shroudlyOnlyDomains
                        )
                        delay(45L)
                        if (activeShroudlySession === liveShroudly && currentTelemetry.phase == TunnelPhase.CONNECTED) {
                            publishTelemetry(
                                currentTelemetry.copy(
                                    shroudlyOnlyModeActive = liveShroudly.onlyModeActive,
                                    shroudlyLiveConns = liveShroudly.latestConns
                                ),
                                forceWidgetUpdate = false
                            )
                        }
                    }
                }
            }

            ArenaIpc.ACTION_SHROUDLY_DOMAIN_ACTION -> {
                val verb = intent?.getStringExtra(ArenaIpc.EXTRA_SHROUDLY_DOMAIN_VERB).orEmpty()
                val target = intent?.getStringExtra(ArenaIpc.EXTRA_SHROUDLY_DOMAIN_TARGET).orEmpty()
                val liveShroudly = activeShroudlySession?.takeIf { it.isRunning }
                if (liveShroudly != null && verb.isNotBlank()) {
                    serviceScope.launch(Dispatchers.IO) {
                        when (verb) {
                            "DETOUR" -> liveShroudly.setDomainDetour(target, enabled = true)
                            "UNDETOUR" -> liveShroudly.setDomainDetour(target, enabled = false)
                            "BLOCK" -> liveShroudly.setDomainBlocked(target, blocked = true)
                            "UNBLOCK" -> liveShroudly.setDomainBlocked(target, blocked = false)
                            "ONLY" -> liveShroudly.setDomainOnly(target, included = true)
                            "UNONLY" -> liveShroudly.setDomainOnly(target, included = false)
                            "ONLY_MODE_ON" -> liveShroudly.setOnlyMode(true)
                            "ONLY_MODE_OFF" -> liveShroudly.setOnlyMode(false)
                        }
                        delay(45L)
                        if (activeShroudlySession === liveShroudly && currentTelemetry.phase == TunnelPhase.CONNECTED) {
                            publishTelemetry(
                                currentTelemetry.copy(
                                    shroudlyOnlyModeActive = liveShroudly.onlyModeActive,
                                    shroudlyLiveConns = liveShroudly.latestConns
                                ),
                                forceWidgetUpdate = false
                            )
                        }
                    }
                }
            }

            ArenaIpc.ACTION_CHAIN_SHROUDLY_EXIT_NOW -> {
                idleRecycleJob?.cancel()
                latestShroudlyBlockAlert = null
                var store = ArenaRepository.loadStore(this@ArenaVpnService)
                val requestedRaw = intent?.getStringExtra(ArenaIpc.EXTRA_SHROUDLY_CHAIN_MODE)
                val requestedChain = requestedRaw?.let { raw ->
                    ShroudlyChainMode.entries.firstOrNull { it.name == raw }
                } ?: store.settings.shroudlyFallbackAction.targetChainModeOrNull()
                    ?: ShroudlyChainMode.WARP

                val base = store
                store = store.copy(
                    settings = store.settings.copy(
                        engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                        shroudlyChainMode = requestedChain
                    )
                )
                ArenaRepository.saveStore(this@ArenaVpnService, store, previous = base)
                sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))

                val activeProf = ArenaRepository.resolveActiveProfile(store)
                val chainTitle = ChainTitles.modeTitle(
                    mode = requestedChain,
                    psiphonRegion = store.settings.shroudlyChainPsiphonRegion,
                    activeProfileName = activeProf.name,
                    lang = store.settings.language
                )
                val switchingTel = currentTelemetry.copy(
                    phase = TunnelPhase.RECONNECTING,
                    engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    shroudlyChainMode = requestedChain,
                    shroudlyFrontEndActive = true,
                    activeProfileId = "shroudly-chain-${requestedChain.name.lowercase()}",
                    activeProfileName = chainTitle,
                    protocolSummary = "Shroudly ${requestedChain.shortBadge}",
                    shroudlyIpBlockService = "",
                    shroudlyIpBlockEndpoint = "",
                    lastError = ""
                )
                publishTelemetry(switchingTel, forceWidgetUpdate = true)
                promoteToForeground(switchingTel)
                launchFreshConnectSession(
                    explicitProfileId = null,
                    explicitEngineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    keepExistingTun = store.settings.vpnMode == VpnRunMode.TUN_VPN,
                    isWatchdogSoftRebind = true
                )
            }

            ArenaIpc.ACTION_SWITCH_TO_AETHER_NOW -> {
                idleRecycleJob?.cancel()
                latestShroudlyBlockAlert = null
                var store = ArenaRepository.loadStore(this@ArenaVpnService)
                if (store.settings.engineMode != CoreEngineMode.AETHER_TUNNEL) {
                    val base = store
                    store = store.copy(settings = store.settings.copy(engineMode = CoreEngineMode.AETHER_TUNNEL))
                    ArenaRepository.saveStore(this@ArenaVpnService, store, previous = base)
                }
                sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
                val activeProf = ArenaRepository.resolveActiveProfile(store)
                val switchingTel = currentTelemetry.copy(
                    phase = TunnelPhase.RECONNECTING,
                    engineMode = CoreEngineMode.AETHER_TUNNEL,
                    activeProfileId = activeProf.id,
                    activeProfileName = activeProf.name,
                    protocolSummary = activeProf.summaryBadge(),
                    shroudlyIpBlockService = "",
                    shroudlyIpBlockEndpoint = ""
                )
                publishTelemetry(switchingTel, forceWidgetUpdate = true)
                promoteToForeground(switchingTel)
                launchFreshConnectSession(
                    explicitProfileId = null,
                    explicitEngineMode = CoreEngineMode.AETHER_TUNNEL,
                    keepExistingTun = store.settings.vpnMode == VpnRunMode.TUN_VPN,
                    isWatchdogSoftRebind = true
                )
            }

            ArenaIpc.ACTION_REGISTER_IDENTITY -> {
                val which = intent?.getStringExtra(ArenaIpc.EXTRA_REGISTER_WHICH) ?: "all"
                serviceScope.launch {
                    runIdentityRegistration(which)
                }
            }

            ArenaIpc.ACTION_ZT_REQUEST_CODE -> {
                val team = intent?.getStringExtra(ArenaIpc.EXTRA_ZT_TEAM).orEmpty()
                val email = intent?.getStringExtra(ArenaIpc.EXTRA_ZT_EMAIL).orEmpty()
                serviceScope.launch {
                    runZtRequestCode(team, email)
                }
            }

            ArenaIpc.ACTION_ZT_SUBMIT_CODE -> {
                val session = intent?.getLongExtra(ArenaIpc.EXTRA_ZT_SESSION, 0L) ?: 0L
                val code = intent?.getStringExtra(ArenaIpc.EXTRA_ZT_CODE).orEmpty()
                serviceScope.launch {
                    runZtSubmitCode(session, code)
                }
            }

            ArenaIpc.ACTION_ZT_SERVICE_SIGNIN -> {
                val team = intent?.getStringExtra(ArenaIpc.EXTRA_ZT_TEAM).orEmpty()
                val clientId = intent?.getStringExtra(ArenaIpc.EXTRA_ZT_CLIENT_ID).orEmpty()
                val secret = intent?.getStringExtra(ArenaIpc.EXTRA_ZT_CLIENT_SECRET).orEmpty()
                serviceScope.launch {
                    runZtServiceTokenSignIn(team, clientId, secret)
                }
            }
        }

        return START_STICKY
    }

    override fun onRevoke() {
        serviceScope.launch {
            stopTunnelSession(recycleProcess = true, immediateProcessKill = true)
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        idleRecycleJob?.cancel()
        if (::systemWatchers.isInitialized) runCatching { systemWatchers.unregisterAll() }
        interactiveWakeSignal.close()
        sessionGeneration.incrementAndGet()
        activeConnectScanCancelFlag.getAndSet(null)?.set(true)
        inFlightVlessSession.getAndSet(null)?.let { runCatching { it.stop() } }
        activeVlessSession?.abortOutboundProbes()
        vlessCleanScanEpoch.incrementAndGet()
        vlessCleanScanCancelFlag.set(true)
        vlessCleanScanJob?.cancel()
        smartScanJob?.cancel()
        blockCheckJob?.cancel()
        connectOrchestratorJob?.cancel()
        // `BUG-2026-044`: this used to be `runBlocking { stopTunnelResourcesOnly(...) }` directly on
        // the main thread — the only teardown path that bypassed `lifecycleMutex`, so it could pull
        // `tun0` and the engines out from under a path that owned them. `BUG-2026-045`: it also
        // waited for engine joins (up to ~6.8 s of bounded waits plus an unbounded HEV join) on the
        // main thread. Both are handled by the same helper: same work, same mutex, worker thread,
        // bounded wait.
        teardownOnDestroyBounded()
        runCatching { ArenaNative.nativeSetProtectCallback(null) }
        serviceScope.cancel()
        super.onDestroy()
    }



    private fun canJoinConnectSession(
        explicitProfileId: String?,
        explicitEngineMode: CoreEngineMode?,
        keepExistingTun: Boolean,
        isWatchdogSoftRebind: Boolean = false
    ): Boolean = ConnectCoalescingPolicy.canJoin(
        active = connectOrchestratorJob?.isActive == true,
        phase = currentTelemetry.phase,
        inFlightTarget = inFlightConnectTarget,
        requestedTarget = ConnectCoalescingPolicy.target(explicitProfileId, explicitEngineMode, keepExistingTun),
        isWatchdogSoftRebind = isWatchdogSoftRebind
    )

    internal fun launchFreshConnectSession(
        explicitProfileId: String?,
        explicitEngineMode: CoreEngineMode? = null,
        keepExistingTun: Boolean,
        isWatchdogSoftRebind: Boolean = false
    ) {
        // Coalesce duplicate triggers (netreg 6994ec6). Every CONNECT intent
        // used to cancel the in-flight orchestration and restart it from
        // zero: the run logged triggerConnect 8s apart, startId=1 and
        // startId=2 within 1s, two `launchFreshConnectSession scheduled`
        // lines a second apart — each cancelling the previous — so no
        // attempt ever survived long enough to reach establish() and tun
        // never appeared in 90s. On real devices the same storm comes from
        // widget + tile + boot + watchdog firing together ("connect loops
        // forever, internet looks dead"). While an orchestration is active
        // and still building, an identical target JOINS it instead.
        val target = ConnectCoalescingPolicy.target(explicitProfileId, explicitEngineMode, keepExistingTun)
        if (canJoinConnectSession(explicitProfileId, explicitEngineMode, keepExistingTun, isWatchdogSoftRebind)) {
            Log.i(
                "ArenaVpnService",
                "launchFreshConnectSession coalesced " +
                    "(phase=${currentTelemetry.phase}, gen=${sessionGeneration.get()})"
            )
            return
        }
        processActivityEpoch.incrementAndGet()
        idleRecycleJob?.cancel()
        val gen = sessionGeneration.incrementAndGet()
        inFlightConnectTarget = target
        activeConnectScanCancelFlag.getAndSet(null)?.set(true)
        inFlightVlessSession.getAndSet(null)?.let { runCatching { it.stop() } }
        activeVlessSession?.abortOutboundProbes()
        connectOrchestratorJob?.cancel()
        monitorJob?.cancel()
        latestWarmProbeRttMs = 0L
        activeVlessIsMiddleCarrier = false
        currentTelemetry = currentTelemetry.copy(leakReport = null)

        if (!isWatchdogSoftRebind) {
            sessionAutoRecoveries = 0
            sessionAvoidEndpoints.clear()
        }

        connectOrchestratorJob = serviceScope.launch {
            // BUG-2026-131: `startTunnelOrchestrator` is ~520 lines with fourteen
            // returns and no try/finally. Anything it throws used to reach
            // `serviceExceptionHandler`, which only writes a log line — so the
            // telemetry phase was left wherever the failing step had put it
            // (STARTING / SCANNING / VERIFYING). For the rest of the process's
            // life the UI then reported an in-progress connection, the connect
            // button stayed latched, `isTunnelBusyOrActive()` stayed true so the
            // idle reaper never ran, and the next connect was refused. This
            // wrapper guarantees a terminal phase no matter how the body exits.
            //
            // CancellationException is rethrown on purpose: a superseded
            // generation or an explicit stop already publishes its own phase, and
            // reporting an error over a user-requested disconnect would be wrong.
            try {
                startTunnelOrchestrator(
                    generation = gen,
                    explicitProfileId = explicitProfileId,
                    explicitEngineMode = explicitEngineMode,
                    keepExistingTun = keepExistingTun,
                    isWatchdogSoftRebind = isWatchdogSoftRebind
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Throwable) {
                Log.e(
                    "ArenaVpnService",
                    "Connect orchestration failed: ${e.javaClass.simpleName}: ${e.message}",
                    e
                )
                LogBuffer.append(
                    "WARN",
                    "[VPN-Safe] Connect orchestration failed: " +
                        "${e.javaClass.simpleName}: ${e.message}"
                )
                // Only if this attempt is still the current one: a newer connect may
                // already own the phase, and overwriting it would cancel it visually.
                //
                // The generation is compared directly rather than through
                // `isGenerationCurrent`, which also requires the coroutine to still be
                // active. A job can be cancelled and *then* throw a non-cancellation
                // exception out of a `finally`, and in that case the check must still be
                // decided by ownership of the generation -- not by whether this job is
                // allowed to keep running. Cancellation proper was already rethrown above.
                if (sessionGeneration.get() == gen) {
                    runCatching {
                        abortFailedConnectSession(
                            currentTelemetry.copy(
                                phase = TunnelPhase.ERROR,
                                lastError = e.message ?: e.javaClass.simpleName
                            )
                        )
                    }.onFailure {
                        // Even the teardown failed: publish the terminal phase
                        // directly so the UI can never be stuck on a spinner.
                        runCatching {
                            publishTelemetry(
                                RuntimeTelemetry(
                                    phase = TunnelPhase.DISCONNECTED,
                                    lastError = e.message ?: e.javaClass.simpleName
                                ),
                                forceWidgetUpdate = true
                            )
                        }
                    }
                }
            }
        }
    }

    internal suspend fun isGenerationCurrent(gen: Long): Boolean =
        coroutineContext.isActive && sessionGeneration.get() == gen

    /**
     * Phase 1 Self-Healing Connect Orchestrator:
     * 1. Identifies underlying physical ISP/Wi-Fi network without location permissions (P1-03).
     * 2. Runs <= 1.4s concurrent wire-level censorship probe (UDP/QUIC, TCP/TLS Fragment, DNS) (P1-01).
     * 3. Executes Auto-Pilot Cascade (or Per-ISP Fast Cache + Selected Profile) while keeping
     *    Android tun0 leak-free across step transitions and verifying real data-plane reachability (P1-02).
     * 4. Hands off to 1s Telemetry + Silent Blackhole Watchdog loop (P1-04).
     */
    internal suspend fun startTunnelOrchestrator(
        generation: Long,
        explicitProfileId: String?,
        explicitEngineMode: CoreEngineMode?,
        keepExistingTun: Boolean,
        isWatchdogSoftRebind: Boolean
    ) = startTunnelOrchestratorInternal(generation, explicitProfileId, explicitEngineMode, keepExistingTun, isWatchdogSoftRebind)

    internal suspend fun executeResilientCensorshipDiagnosis(
        generation: Long,
        settings: GlobalSettings,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity
    ): NetworkDiagnosisResult? {
        val rawDiag = withContext(Dispatchers.IO) {
            // The automatic path skips the 64 KiB upload probe: it costs data, and
            // `estimate` is only ever shown to the user after they ask.
            ArenaNative.nativeDiagnoseNetwork(1_550, volumeProbe = false)
        }
        if (!isGenerationCurrent(generation)) return null
        var diag = AutoPilotSupervisor.parseDiagnosisJson(rawDiag)
        // Raw native verdict, BEFORE the mid-SNI reconcile below may upgrade it —
        // without this line a reconciled cfEdge=true would hide the original false
        // that decided the ladder in earlier runs.
        Log.i(
            "ArenaVpnService",
            "orch: diag-native " + (diag?.let {
                "udp=${it.udpQuicReachable} tcpFrag=${it.tcpTlsFragmentReachable} cfEdge=${it.cloudflareEdgeReachable}"
            } ?: "null")
        )
        if (AutoPilotSupervisor.needsMidSniReconciliation(diag)) {
            val midSniHit = withContext(Dispatchers.IO) {
                AutoPilotSupervisor.probeCloudflareTcpMidSniFragmented(timeoutMs = 1_850L, protectTcp = { socket -> protectTcpSocket(socket).getOrThrow() })
            }
            if (!isGenerationCurrent(generation)) return null
            diag = AutoPilotSupervisor.reconcileDiagnosisWithMidSniProbe(diag, midSniHit)
        }
        if (diag != null) {
            LogBuffer.append(
                "INFO",
                "[AutoPilot-Diag] udpQuic=${diag.udpQuicReachable}(${diag.udpRttMs}ms) " +
                    "tcpFrag=${diag.tcpTlsFragmentReachable}(${diag.tcpRttMs}ms) " +
                    "cfEdge=${diag.cloudflareEdgeReachable} dnsPoison=${diag.dnsPoisoned} " +
                    "strategy=${diag.recommendedStrategy.name}"
            )
            // logcat too: this value PICKS the cascade ladder (cfEdge=false switches the
            // default profile to the blackout ladder whose first step is the 180s
            // PSIPHON_ONLY emergency — netreg's window can never outlast it). LogBuffer
            // is file-only, so the annotation channel could never see why psiphon ran
            // first (the same blind spot b40176b closed for terminal errors).
            Log.i(
                "ArenaVpnService",
                "orch: diag udp=${diag.udpQuicReachable} tcpFrag=${diag.tcpTlsFragmentReachable} " +
                    "cfEdge=${diag.cloudflareEdgeReachable} dnsPoison=${diag.dnsPoisoned} " +
                    "strategy=${diag.recommendedStrategy.name} elapsed=${diag.elapsedMs}ms"
            )
            if (settings.perIspCacheEnabled) {
                NetworkCacheStore.recordDiagnosis(filesDir, netIdentity, diag)
            }
        } else {
            Log.i("ArenaVpnService", "orch: diag=null native-diagnose-no-result")
        }
        return diag
    }

    internal suspend fun runPreparedTunnelCascade(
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
    ) = runPreparedTunnelCascadeInternal(generation, store, userProfile, netIdentity, cachedSlot, initialDiagnosis, wantsShroudlyFrontEnd, isVlessToAetherMode, boundFrontPort, chainedPlan, shouldRunProbe, isWatchdogSoftRebind, preferTcpCarriers)
    internal suspend fun runTelemetryLoop(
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
    ) = runTelemetryLoopInternal(generation, jobId, baseProfile, displayProfileId, displayProfileName, isSyntheticChainProfile, effectiveEngineMode, wantsShroudlyFrontEnd, boundFrontPort, activeCandidate, settings, plan, netIdentity, diagnosis, stepNum, totalSteps, stepBanner, sessionStartedMs, gephSession)

    internal suspend fun stopTunnelSession(
        recycleProcess: Boolean,
        immediateProcessKill: Boolean = false
    ) {
        val epochAtStop = processActivityEpoch.incrementAndGet()
        val genAtStop = sessionGeneration.incrementAndGet()

        var supersededByNewerSession = false
        lifecycleMutex.withLock {
            // Disconnect→connect race: between the user tapping disconnect and this coroutine
            // being granted the lifecycle mutex, a newer ACTION_CONNECT / ACTION_RECONNECT may
            // have bumped the session generation and launched a fresh orchestrator. Tearing down
            // here would kill that fresh session (its engines, its tun) and stopSelf() the
            // service out from under it — the user's next connect then fails with a network
            // error in every engine even though the physical link is fine. The generation is
            // the ownership token: if it moved on, this stop is obsolete and the newer session
            // owns the lifecycle now. (BUG-2026-262)
            if (sessionGeneration.get() != genAtStop) {
                supersededByNewerSession = true
                LogBuffer.append(
                    "INFO",
                    "[VPN-Safe] Disconnect superseded by a newer connect session " +
                        "(gen $genAtStop -> ${sessionGeneration.get()}); skipping teardown"
                )
            } else {
                // Abort in-flight probe sockets and cancel the orchestrator this stop owns.
                // These used to run before waiting on the mutex, which is also how a stale stop
                // could cancel a newer session's orchestrator (the field is reassigned by every
                // connect): under the ownership guard they can only ever hit this generation.
                activeConnectScanCancelFlag.getAndSet(null)?.set(true)
                inFlightVlessSession.getAndSet(null)?.let { runCatching { it.stop() } }
                activeVlessSession?.abortOutboundProbes()
                vlessCleanScanCancelFlag.set(true)
                connectOrchestratorJob?.cancel()
                connectOrchestratorJob = null
                monitorJob?.cancel()
                monitorJob = null

                publishTelemetry(
                    currentTelemetry.copy(phase = TunnelPhase.DISCONNECTING),
                    forceWidgetUpdate = false
                )
                // BUG-2026-131: a throw from here used to leave the phase at DISCONNECTING
                // for the lifetime of the process. `isConnectedOrConnecting` is false for
                // that phase, so the UI showed a stopped tunnel, but `isActiveOrTransitioning`
                // is true — so `isTunnelBusyOrActive()` stayed true, the idle reaper never
                // ran, and the next connect was refused by the busy guard. Disconnect is the
                // one path that must always finish: swallow the teardown failure, log it, and
                // still publish DISCONNECTED.
                runCatching { stopTunnelResourcesOnly(closeTun = true) }
                    .onFailure {
                        LogBuffer.append(
                            "WARN",
                            "[VPN-Safe] Resource teardown failed during disconnect: " +
                                "${it.javaClass.simpleName}: ${it.message}"
                        )
                    }
                activeNetworkHash = ""
                activeNetworkHandle = 0L
                activeNetworkLabel = ""
                // Second ownership check: the teardown above can take seconds (engine joins,
                // hev stop). A connect that arrived while it ran bumped the generation; that
                // session owns the phases now, so this stop must neither publish DISCONNECTED
                // over it nor stopSelf() the service out from under its orchestrator.
                if (sessionGeneration.get() != genAtStop) {
                    supersededByNewerSession = true
                    LogBuffer.append(
                        "INFO",
                        "[VPN-Safe] Connect arrived during disconnect teardown " +
                            "(gen $genAtStop -> ${sessionGeneration.get()}); leaving phase to the new session"
                    )
                } else {
                    publishTelemetry(
                        RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED),
                        forceWidgetUpdate = true
                    )
                    runCatching { stopForegroundCompat() }
                    runCatching { stopSelf() }
                }
            }
        }

        // A superseded stop must not arm the idle process reaper either: the newer session is
        // busy connecting, and `processActivityEpoch` has moved on anyway.
        if (!supersededByNewerSession && recycleProcess && activeBackgroundOps <= 0) {
            val graceMs = if (immediateProcessKill) 350L else IDLE_PROCESS_WARM_GRACE_MS
            scheduleIdleProcessReaper(expectedEpoch = epochAtStop, delayMs = graceMs)
        }
    }

    /**
     * Unified failure teardown (`BUG-2026-002`): guarantees that even when a hot-switch or
     * soft-rebind started with `keepExistingTun = true`, any failure stops `hev-socks5-tunnel`
     * first (fdsan-safe), drains all engines, and closes `tunPfd` so `tun0` never stays orphaned!
     */
    internal suspend fun abortFailedConnectSession(errorTelemetry: RuntimeTelemetry) {
        val epochAtAbort = processActivityEpoch.incrementAndGet()
        lifecycleMutex.withLock {
            // BUG-2026-131: this is the failure path, so it is the one place that
            // must not throw. A teardown exception here used to escape before
            // ERROR was published, which left the phase at whatever step failed
            // and made the caller's own recovery look like a hang. Publish the
            // error first if the teardown will not cooperate.
            runCatching { stopTunnelResourcesOnly(closeTun = true) }
                .onFailure {
                    LogBuffer.append(
                        "WARN",
                        "[VPN-Safe] Resource teardown failed while aborting connect: " +
                            "${it.javaClass.simpleName}: ${it.message}"
                    )
                }
            activeNetworkHash = ""
            activeNetworkHandle = 0L
            activeNetworkLabel = ""
            // The final connect error must reach logcat too: telemetry alone is
            // invisible to netreg's annotations, so a run could fail with no
            // recorded reason at all ("connect failed" is the greppable phrase).
            Log.e(
                "ArenaVpnService",
                "connect failed: ${errorTelemetry.lastError ?: "unknown (no lastError set)"}"
            )
            publishTelemetry(
                errorTelemetry.copy(phase = TunnelPhase.ERROR),
                forceWidgetUpdate = true
            )
            runCatching { stopForegroundCompat() }
            runCatching { stopSelf() }
        }
        if (activeBackgroundOps <= 0) {
            scheduleIdleProcessReaper(expectedEpoch = epochAtAbort, delayMs = IDLE_PROCESS_WARM_GRACE_MS)
        }
    }

    internal fun applySplitTunnelToBuilder(builder: Builder, settings: GlobalSettings) =
        tunManager.applySplitTunnel(builder, settings, packageName, packageManager)

    /**
     * Stops `hev-socks5-tunnel` and records whether the stop is provable (`BUG-2026-043`).
     *
     * Behaviour is unchanged - the stop is attempted exactly as before, once. What is new is that
     * the native reply is no longer discarded: a stop that cannot be confirmed leaves a `WARN`
     * instead of a silent `currentHevSocksPort = -1`, because upstream clears `is_running` even
     * when `pthread_join` fails, so the tunnel thread could still hold the tun fd and its SOCKS
     * port while the service believed the tunnel was gone. See [HevStopGuard] for why retrying
     * would be a lie rather than a repair.
     *
     * @return true when the tunnel is provably down (or was never running).
     */
    internal fun stopHevTunnelVerified(stage: String): Boolean = tunManager.stopHevVerified(stage)

    internal suspend fun stopAetherJobOnly() = aetherSessionManager.stopAndReapActive()

    internal suspend fun verifyProvisionalVlessSession(
        generation: Long,
        session: VlessWsEngineSession
    ): Result<Long> {
        if (!isGenerationCurrent(generation)) {
            session.stop()
            return Result.failure(InterruptedException("Connect generation superseded"))
        }
        inFlightVlessSession.set(session)
        return try {
            val res = withContext(Dispatchers.IO) { session.verifyHandshakeRttMs() }
            if (!isGenerationCurrent(generation)) {
                session.stop()
                Result.failure(InterruptedException("Connect generation superseded"))
            } else {
                res
            }
        } catch (ce: CancellationException) {
            session.stop()
            throw ce
        } finally {
            inFlightVlessSession.compareAndSet(session, null)
        }
    }

    internal suspend inline fun startProvisionalShroudlySession(
        generation: Long,
        session: ShroudlyEngineSession,
        startCall: () -> Result<Int>
    ): Result<Int> {
        if (!isGenerationCurrent(generation)) {
            return Result.failure(InterruptedException("Connect generation superseded"))
        }
        inFlightShroudlySession.set(session)
        return try {
            val res = startCall()
            if (!isGenerationCurrent(generation)) {
                session.stop()
                Result.failure(InterruptedException("Connect generation superseded"))
            } else {
                res
            }
        } catch (t: Throwable) {
            runCatching { session.stop() }
            throw t
        } finally {
            inFlightShroudlySession.compareAndSet(session, null)
        }
    }

    internal suspend fun stopShroudlySessionOnly() {
        val provisional = inFlightShroudlySession.getAndSet(null)
        val shroudly = activeShroudlySession
        activeShroudlySession = null
        activeHybridDetourPort = 0
        activeHybridDetourLabel = ""
        latestShroudlyBlockAlert = null
        if (provisional != null || shroudly != null) {
            withContext(NonCancellable) {
                if (provisional != null && provisional !== shroudly) {
                    runCatching { provisional.stop() }
                }
                if (shroudly != null) {
                    runCatching { shroudly.stop() }
                }
            }
        }
    }

    internal suspend fun stopVlessSessionOnly() {
        val provisional = inFlightVlessSession.getAndSet(null)
        val vless = activeVlessSession
        activeVlessSession = null
        activePreVlessUpstreamPort = 0
        activePreVlessRouteLabel = ""
        activeVlessIsMiddleCarrier = false
        if (provisional != null || vless != null) {
            withContext(NonCancellable) {
                if (provisional != null && provisional !== vless) {
                    runCatching { provisional.stop() }
                }
                if (vless != null) {
                    runCatching { vless.stop() }
                }
            }
        }
    }

    internal suspend fun stopGephSessionOnly() {
        val geph = activeGephSession
        activeGephSession = null
        if (geph != null) {
            withContext(NonCancellable + Dispatchers.IO) {
                runCatching { geph.stop() }
            }
        }
    }

    internal suspend fun stopAetherAndGephJobsOnly() {
        stopGephSessionOnly()
        stopAetherJobOnly()
    }

    internal suspend fun stopCoreJobOnly() {
        // Tear down inner -> middle -> outer cleanly so local loopback relays never write to closed sockets:
        // - In `VLESS -> Aether` / `Shroudly -> VLESS -> Aether`, Geph5/Aether is the inner exit running OVER VLESS!
        // - In `Aether -> VLESS` / `Shroudly -> Aether -> VLESS`, VLESS is the inner exit running OVER Aether!
        if (activeHybridDetourPort > 0) {
            stopShroudlySessionOnly()
            stopVlessSessionOnly()
            stopGephSessionOnly()
            stopAetherJobOnly()
        } else if (activeVlessIsMiddleCarrier) {
            stopGephSessionOnly()
            stopAetherJobOnly()
            stopVlessSessionOnly()
            stopShroudlySessionOnly()
        } else {
            stopVlessSessionOnly()
            stopGephSessionOnly()
            stopAetherJobOnly()
            stopShroudlySessionOnly()
        }
        currentTunTargetPort = 0
    }

    internal suspend fun stopTunnelResourcesOnly(closeTun: Boolean) {
        monitorJob?.cancel()
        monitorJob = null

        // 1. Drain & FIN-close all outbound VPN engines (VLESS / Geph5 / Aether / Shroudly) FIRST
        //    while `hev-socks5-tunnel` is still attached to `tun0` (`BUG-2026-030`): any app socket
        //    stuck on a synthetic `mapdns` IP (`198.19.x.x`) cleanly terminates INSIDE `tun0` via
        //    lwIP instead of spilling SYN/RST bursts onto `wlan0` when `tun0` closes!
        stopCoreJobOnly()

        if (closeTun) {
            val wifiGuard = runCatching {
                isWifiModemGuardActive(ArenaRepository.loadStore(this).settings)
            }.getOrDefault(false)
            tunManager.closeTunWithHevVerified(
                isWifiGuard = wifiGuard,
                detachUnderlying = { runCatching { setUnderlyingNetworks(null) } },
                delayMs = { ms -> withContext(NonCancellable) { delay(ms) } }
            )
        }
    }

    internal suspend fun runStandaloneNetworkDiagnosis() {
        activeBackgroundOps++
        try {
            val initRes = initNativeEngine()
            if (initRes.isFailure) {
                val reason = initRes.exceptionOrNull()?.message ?: "Native engine unavailable"
                sendOpResult("diagnose_network", false, reason)
                return
            }
            val store = ArenaRepository.loadStore(this)
            val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(this)
            // User-initiated: measure the upload ceiling too, once.
            val raw = ArenaNative.nativeDiagnoseNetwork(1500, volumeProbe = true)
            val diag = AutoPilotSupervisor.parseDiagnosisJson(raw)
            if (diag != null) {
                if (store.settings.perIspCacheEnabled) {
                    NetworkCacheStore.recordDiagnosis(filesDir, netIdentity, diag)
                }
                publishTelemetry(
                    currentTelemetry.copy(
                        networkLabel = netIdentity.displayLabel,
                        diagnosis = diag
                    ),
                    forceWidgetUpdate = false
                )
                val summary = AutoPilotSupervisor.formatDiagnosisSummary(diag, store.settings.language)
                sendOpResult("diagnose_network", true, "${netIdentity.displayLabel} • $summary")
            } else {
                sendOpResult("diagnose_network", false, "Network diagnosis failed")
            }
        } finally {
            activeBackgroundOps--
        }
    }

    internal fun broadcastSmartScanState(state: SmartNetworkScanState) {
        val encoded = ArenaRepository.json.encodeToString(state)
        val intent = Intent(ArenaIpc.BROADCAST_SMART_SCAN).apply {
            setPackage(packageName)
            putExtra(ArenaIpc.EXTRA_SMART_SCAN_JSON, encoded)
        }
        sendBroadcast(intent)
    }

    internal suspend fun runSmartNetworkScanForProfiles(deepMode: Boolean, packMode: Boolean) = runSmartNetworkScanForProfilesInternal(deepMode, packMode)

    internal fun emitLogsSnapshot(sinceSeq: Long, maxLevel: Int) {
        if (sinceSeq <= 0L) {
            lastAetherLogSeq = 0L
            lastShroudlyLogSeq = 0L
            unifiedLogSeq.set(0L)
        }

        data class PendingLog(val tsMs: Long, val level: String, val message: String)
        val freshItems = mutableListOf<PendingLog>()

        if (initNativeEngine().isSuccess) {
            val aetherObj = parseJsonObj(ArenaNative.nativeFetchLogs(lastAetherLogSeq, maxLevel))
            val latestAether = aetherObj?.get("latest_seq")?.jsonPrimitive?.longOrNull ?: lastAetherLogSeq
            if (latestAether > lastAetherLogSeq) lastAetherLogSeq = latestAether
            aetherObj?.get("entries")?.jsonArray?.forEach { elem ->
                runCatching {
                    val o = elem.jsonObject
                    freshItems += PendingLog(
                        tsMs = o["ts_ms"]?.jsonPrimitive?.longOrNull ?: System.currentTimeMillis(),
                        level = o["level"]?.jsonPrimitive?.contentOrNull ?: "INFO",
                        message = o["message"]?.jsonPrimitive?.contentOrNull.orEmpty()
                    )
                }
            }
        }

        val (latestShroudly, shroudlyItems) = LogBuffer.snapshotSince(lastShroudlyLogSeq)
        if (latestShroudly > lastShroudlyLogSeq) lastShroudlyLogSeq = latestShroudly
        for (item in shroudlyItems) {
            freshItems += PendingLog(
                tsMs = item.tsMs,
                level = item.level,
                message = item.message
            )
        }

        freshItems.sortBy { it.tsMs }
        val mergedEntries = freshItems.map { item ->
            val seq = unifiedLogSeq.incrementAndGet()
            buildJsonObject {
                put("seq", seq)
                put("ts_ms", item.tsMs)
                put("level", item.level)
                put("message", item.message)
            }
        }

        val payload = buildJsonObject {
            put("boot", logBootId)
            put("latest_seq", unifiedLogSeq.get())
            put("entries", JsonArray(mergedEntries))
        }.toString()

        val intent = Intent(ArenaIpc.BROADCAST_LOGS).apply {
            setPackage(packageName)
            putExtra(ArenaIpc.EXTRA_LOGS_JSON, payload)
        }
        sendBroadcast(intent)
    }

    // -------------------------------------------------------------------------
    // Isolated Shroudly Direct Serverless Anti-DPI Orchestrator & Helpers
    // -------------------------------------------------------------------------

    internal suspend fun startShroudlyDirectOrchestrator(
        generation: Long,
        store: PersistedStore,
        keepExistingTun: Boolean
    ) = startShroudlyDirectOrchestratorInternal(generation, store, keepExistingTun)

    internal suspend fun startHybridSmartDetourHelperAsync(
        generation: Long,
        store: PersistedStore,
        shroudlySession: ShroudlyEngineSession,
        shroudlyBoundPort: Int,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity
    ) = startHybridSmartDetourHelperAsyncInternal(generation, store, shroudlySession, shroudlyBoundPort, netIdentity)
    internal suspend fun startAetherBridgeLeg(
        generation: Long,
        store: PersistedStore,
        shroudlyFrontPort: Int,
        reservedPorts: Set<Int>,
        baseTel: RuntimeTelemetry,
        forceTcpBridge: Boolean = false,
        forceNonWarpBridge: Boolean = false
    ): Result<ConnectedAetherBridge> {
        return startAetherBridgeLegInternal(generation, store, shroudlyFrontPort, reservedPorts, baseTel, forceTcpBridge, forceNonWarpBridge)
    }
    internal suspend fun recoverTunneledVlessSession(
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
    ): RecoveredTunneledVless? = recoverTunneledVlessSessionInternal(generation, store, vlessCfg, initialBridge, initialCleanOverride, boundFrontPort, reservedPorts, listenHost, requireSocksAuth, requestedHttpPort, directDomainSet, vlessAdBlockMatcher, alwaysProtectDirectTcp, alwaysProtectDirectUdp, vlessWifiGuard, netIdentity, baseTel)
    internal suspend fun promoteBridgeToPrimaryTunnel(
        generation: Long,
        store: PersistedStore,
        bridge: ConnectedAetherBridge,
        boundFrontPort: Int,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        reasonNoteFa: String,
        reasonNoteEn: String
    ) {
        val settings = store.settings
        val isFa = settings.language == AppLanguage.PERSIAN
        val chainPrefix = if (boundFrontPort > 0) "Shroudly ⇄ Aether" else "Aether Direct"
        val title = if (isFa) "$chainPrefix (جایگزین خودکار VLESS)" else "$chainPrefix (Auto-Healed)"
        val badge = "$chainPrefix • ${bridge.candidate.summaryBadge()}"
        currentTunTargetPort = bridge.plan.tunTargetSocksPort

        if (settings.vpnMode == VpnRunMode.TUN_VPN) {
            val tunRes = lifecycleMutex.withLock {
                ensureTunAndHevConfigured(bridge.candidate, settings, bridge.plan)
            }
            if (tunRes.isFailure) {
                val err = tunRes.exceptionOrNull()?.message ?: "Could not establish Android TUN"
                abortFailedConnectSession(
                    RuntimeTelemetry(
                        phase = TunnelPhase.ERROR,
                        activeProfileId = "shroudly-aether-auto-heal",
                        activeProfileName = title,
                        protocolSummary = badge,
                        engineMode = CoreEngineMode.VLESS_ENGINE,
                        networkLabel = netIdentity.displayLabel,
                        lastError = err
                    )
                )
                return
            }
        }

        val sessionStartedMs = System.currentTimeMillis()
        val banner = if (isFa) reasonNoteFa else reasonNoteEn
        val connectedTel = RuntimeTelemetry(
            phase = TunnelPhase.CONNECTED,
            activeProfileId = "shroudly-aether-auto-heal",
            activeProfileName = title,
            protocolSummary = badge,
            vpnMode = settings.vpnMode,
            engineMode = CoreEngineMode.VLESS_ENGINE,
            shroudlyFrontEndActive = boundFrontPort > 0,
            shroudlyFrontPort = boundFrontPort,
            socksListen = bridge.plan.primarySocksListen,
            httpListen = bridge.plan.httpProxyListen,
            activeEndpoint = bridge.verifiedEndpoint,
            exitIp = bridge.exitIp,
            exitCountry = bridge.exitCountry,
            exitColo = bridge.exitColo,
            rttMs = bridge.verifiedRtt,
            warpEnabled = !bridge.candidate.protocol.usesStandaloneOverlay,
            connectedAtEpochMs = sessionStartedMs,
            autoPilotActive = true,
            autoPilotStep = bridge.stepNum,
            autoPilotTotalSteps = bridge.totalSteps,
            autoPilotStageLabel = banner,
            networkLabel = netIdentity.displayLabel,
            shroudlyLearnedHosts = activeShroudlySession?.learnedCount() ?: 0,
            shroudlyActiveDns = activeShroudlySession?.activeDnsSummary().orEmpty()
        )
        publishTelemetry(connectedTel, forceWidgetUpdate = true)
        updateForegroundNotification(connectedTel)
        LogBuffer.append("INFO", "[Auto-Heal] Substituted live $chainPrefix tunnel (${bridge.candidate.summaryBadge()})")

        val activeProf = ArenaRepository.resolveActiveProfile(store)
        val liveGephForHeal = activeGephSession
        monitorJob = serviceScope.launch {
            runTelemetryLoop(
                generation = generation,
                jobId = bridge.jobId,
                baseProfile = activeProf,
                displayProfileId = "shroudly-aether-auto-heal",
                displayProfileName = title,
                isSyntheticChainProfile = true,
                effectiveEngineMode = CoreEngineMode.VLESS_ENGINE,
                wantsShroudlyFrontEnd = boundFrontPort > 0,
                boundFrontPort = boundFrontPort,
                activeCandidate = bridge.candidate,
                settings = settings,
                plan = bridge.plan,
                netIdentity = netIdentity,
                diagnosis = null,
                stepNum = bridge.stepNum,
                totalSteps = bridge.totalSteps,
                stepBanner = banner,
                sessionStartedMs = sessionStartedMs,
                gephSession = liveGephForHeal
            )
        }
    }

    internal suspend fun startStandaloneVlessOrchestrator(
        generation: Long,
        store: PersistedStore,
        keepExistingTun: Boolean
    ) = startStandaloneVlessOrchestratorInternal(generation, store, keepExistingTun)
    internal suspend fun runShroudlyTelemetryLoop(
        generation: Long,
        session: ShroudlyEngineSession,
        settings: GlobalSettings,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity,
        summaryBadge: String,
        socksListenLabel: String,
        httpListenLabel: String,
        sessionStartedMs: Long
    ) = runShroudlyTelemetryLoopInternal(generation, session, settings, netIdentity, summaryBadge, socksListenLabel, httpListenLabel, sessionStartedMs)
    internal fun handleShroudlyIpBlockAlert(generation: Long, alert: ShroudlyIpBlockAlert) = handleShroudlyIpBlockAlertInternal(generation, alert)

    internal suspend fun runShroudlyAdBlockRefresh() {
        activeBackgroundOps++
        try {
            val store = ArenaRepository.loadStore(this)
            val isFa = store.settings.language == AppLanguage.PERSIAN
            val allow = ShroudlyAdBlocker.cleanAllowDomains(store.settings.shroudlyAdBlockAllowlist)
            val live = activeShroudlySession?.takeIf { it.isRunning }
            val res = if (live != null) {
                live.refreshAndApplyAdBlockList(allow)
            } else {
                val temp = ShroudlyEngineSession(applicationContext) {}
                try {
                    temp.refreshAndApplyAdBlockList(allow)
                } finally {
                    temp.stop()
                }
            }
            res.onSuccess { count ->
                val msg = if (live == null) {
                    if (isFa) "لیست با بررسی محلی ذخیره شد ($count قاعده)؛ تأیید نیتیو انجام نشده است"
                    else "Blocklist saved after local validation ($count rules); not native-verified"
                } else if (isFa) {
                    "لیست مسدودساز تبلیغات و ردیاب‌ها به‌روز شد ($count دامنه فعال)"
                } else {
                    "Ad & tracker blocklist updated ($count domains active)"
                }
                sendOpResult("shroudly_adblock", true, msg)
            }.onFailure { err ->
                val msg = if (isFa) {
                    "خطا در دریافت لیست AdBlock: ${err.message}"
                } else {
                    "AdBlock update failed: ${err.message}"
                }
                sendOpResult("shroudly_adblock", false, msg)
            }
        } finally {
            activeBackgroundOps--
        }
    }

    internal fun publishShroudlyLearned(message: String = "") {
        val session = activeShroudlySession?.takeIf { it.isRunning }
        val state = ShroudlyLearnedState(available = session != null, entries = session?.learnedEntries().orEmpty(), message = message)
        sendBroadcast(Intent(ArenaIpc.BROADCAST_SHROUDLY_LEARNED)
            .setPackage(packageName)
            .putExtra(ArenaIpc.EXTRA_SHROUDLY_LEARNED_JSON, ArenaRepository.json.encodeToString(state)))
    }

    internal fun broadcastBlockCheckState(state: ShroudlyBlockCheckState) {
        val raw = ArenaRepository.json.encodeToString(state)
        sendBroadcast(
            Intent(ArenaIpc.BROADCAST_SHROUDLY_BLOCKCHECK)
                .setPackage(packageName)
                .putExtra(ArenaIpc.EXTRA_BLOCKCHECK_JSON, raw)
        )
    }

    internal fun applyBlockCheckRecommendation(token: String, measured: String, expectedEngine: String?, expectedCustom: String?) {
        var applied = false
        var reconnect = false
        synchronized(blockCheckValidityLock) {
            val preset = ShroudlyStrategyPreset.fromMeasuredC11Name(measured)
            val nativeMatch = com.arena.vpn.model.ShroudlyNativePresets.entries.firstOrNull {
                it.name.equals(measured.trim(), ignoreCase = true)
            }
            if ((preset != null || nativeMatch != null) && blockCheckValidity.canApply(token, blockCheckNetworkSignature(), measured)) {
                val store = ArenaRepository.loadStore(this)
                val mode = if (store.settings.engineMode == CoreEngineMode.VLESS_ENGINE) CoreEngineMode.VLESS_ENGINE else CoreEngineMode.SHROUDLY_DIRECT
                val targetPreset = preset ?: ShroudlyStrategyPreset.fromC11Name(measured)
                val targetCustomSpec = if (preset != null) "" else nativeMatch?.spec ?: ""
                val updated = store.copy(
                    settings = store.settings.copy(
                        engineMode = mode,
                        shroudlyStrategy = targetPreset,
                        shroudlyCustomStrategySpec = targetCustomSpec
                    )
                )
                if (expectedEngine == store.settings.engineMode.name && expectedCustom == store.settings.shroudlyCustomStrategySpec &&
                    blockCheckNetworkSignature().isNotBlank() && blockCheckValidity.canApply(token, blockCheckNetworkSignature(), measured)) {
                    applied = ArenaRepository.saveStore(this, updated, previous = store)
                    if (applied) {
                        reconnect = currentTelemetry.phase.isActiveOrTransitioning
                        blockCheckValidity.invalidate()
                        broadcastBlockCheckState(ShroudlyBlockCheckState())
                    }
                }
            }
            if (!applied) broadcastBlockCheckState(ShroudlyBlockCheckState(error = "Scan expired, network changed, or settings could not be saved; scan again"))
        }
        if (applied) {
            sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
            sendOpResult("shroudly_blockcheck_apply", true, "BlockCheck selection saved")
            if (reconnect) {
                promoteToForeground(currentTelemetry.copy(phase = TunnelPhase.RECONNECTING))
                launchFreshConnectSession(explicitProfileId = null, keepExistingTun = true)
            }
        } else sendOpResult("shroudly_blockcheck_apply", false, "BlockCheck selection not applied; scan again")
    }

    internal suspend fun runShroudlyBlockCheckScan(packRaw: String? = null, customHosts: String? = null) = runShroudlyBlockCheckScanInternal(packRaw, customHosts)

    internal fun broadcastVlessCleanScanState(
        state: VlessCleanScanState,
        scanEpoch: Long = vlessCleanScanEpoch.get(),
        force: Boolean = false
    ) {
        if (!force) {
            if (scanEpoch != vlessCleanScanEpoch.get()) return
            if (state.running && vlessCleanScanCancelFlag.get()) return
        }
        lastBroadcastVlessScanState = state
        val raw = ArenaRepository.json.encodeToString(state)
        sendBroadcast(
            Intent(ArenaIpc.BROADCAST_VLESS_CLEAN_SCAN)
                .setPackage(packageName)
                .putExtra(ArenaIpc.EXTRA_VLESS_SCAN_JSON, raw)
        )
    }

    /**
     * Atomically starts an Aether core session job for [generation] and binds it to [activeJobId]
     * under [lifecycleMutex], reaping any previous [activeJobId] first and immediately reaping the
     * newly created native job if [generation] was cancelled or superseded while JNI executed.
     */
    internal suspend fun startTrackedSessionCoreJob(
        argsJson: String,
        generation: Long
    ): Result<Long> {
        if (!isGenerationCurrent(generation)) {
            return Result.failure(CancellationException("Session superseded before core start"))
        }
        lifecycleMutex.withLock {
            if (!isGenerationCurrent(generation)) {
                return Result.failure(CancellationException("Session superseded before core start"))
            }
            stopAetherJobOnly()
        }

        val callerJob = coroutineContext[Job]
        val startJson = ArenaNative.nativeStartCore(argsJson)
        val startObj = parseJsonObj(startJson)
        val startOk = startObj?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
        if (!startOk) {
            val err = startObj?.get("error")?.jsonPrimitive?.contentOrNull
                ?: "Failed to start Aether core"
            // Logged (not just returned): the failure otherwise vanishes into a
            // Result and netreg's logcat annotations can never show WHY the
            // core did not start ("core start failed" is the greppable phrase).
            Log.e("ArenaVpnService", "Aether core start failed: $err")
            return Result.failure(IllegalStateException(err))
        }
        val jobId = startObj?.get("job")?.jsonPrimitive?.longOrNull ?: -1L
        if (jobId <= 0L) {
            Log.e("ArenaVpnService", "Aether core start failed: invalid job id reply=$startJson")
            return Result.failure(IllegalStateException("Native core returned invalid job id"))
        }

        val adopted = withContext(NonCancellable) {
            lifecycleMutex.withLock {
                if (callerJob?.isActive != false && sessionGeneration.get() == generation) {
                    activeJobId = jobId
                    true
                } else {
                    false
                }
            }
        }
        if (!adopted) {
            withContext(NonCancellable) {
                aetherSessionManager.stopAndAwait(jobId)
            }
            return Result.failure(CancellationException("Session superseded during core start"))
        }
        return Result.success(jobId)
    }

    internal suspend fun reapOwnedJobIfStillPresent(jobId: Long) {
        if (jobId <= 0L) return
        withContext(NonCancellable) {
            lifecycleMutex.withLock {
                val stopped = aetherSessionManager.stopAndAwait(jobId)
                if (stopped) aetherSessionManager.clearIf(jobId)
            }
        }
    }

    /** Returns credentials only when [port] is the exact listener owned by a live local session. */
    internal fun socksAuthForActiveEndpoint(port: Int): Socks5Auth? = SocksAuthResolver.socksAuthForActiveEndpoint(
        port = port,
        activeVlessSession = activeVlessSession,
        activeGephSession = activeGephSession,
        activeShroudlySession = activeShroudlySession
    )

    internal data class ResolvedVlessCleanEndpoints(
        val bestEndpoint: String,
        val backupEndpoints: List<String> = emptyList()
    )

    /**
     * Context-aware Clean IP Scanner & Auto-Replacer invoked during VLESS connection setup:
     * - When [upstreamSocksPort] <= 0 (**Direct VLESS**): scans directly on the ISP link BEFORE connecting.
     * - When [upstreamSocksPort] > 0 (**Tunneled VLESS**): runs AFTER the pre-VLESS tunnel(s)
     *   (`Aether`, `Shroudly`, or `Shroudly + Aether`) have formed, scanning *through* `127.0.0.1:upstreamSocksPort`!
     */
    internal suspend fun resolveOrScanOptimalVlessEndpoint(
        generation: Long,
        settings: GlobalSettings,
        vlessCfg: VlessWsConfig,
        upstreamSocksPort: Int,
        routeLabelFa: String,
        routeLabelEn: String,
        preferredColo: String = "",
        baseTel: RuntimeTelemetry
    ): ResolvedVlessCleanEndpoints = withContext(Dispatchers.IO) { resolveOrScanOptimalVlessEndpointInternal(generation, settings, vlessCfg, upstreamSocksPort, routeLabelFa, routeLabelEn, preferredColo, baseTel) }
    internal suspend fun runManualVlessCleanScan(
        deepMode: Boolean,
        scanEpoch: Long = vlessCleanScanEpoch.get()
    ) = runManualVlessCleanScanInternal(deepMode, scanEpoch)
    internal suspend fun startSilentTempAetherForScanner(
        store: PersistedStore,
        shroudlyFrontPort: Int,
        reservedPorts: Set<Int>,
        cancelFlag: AtomicBoolean,
        scanEpoch: Long
    ): Result<Triple<Long, Int, String>> {
        val initRes = initNativeEngine()
        if (initRes.isFailure) {
            return Result.failure(initRes.exceptionOrNull() ?: IllegalStateException("Native Aether unavailable"))
        }
        val settings = store.settings
        val activeProf = ArenaRepository.resolveActiveProfile(store)
        val netIdentity = NetworkCacheStore.identifyPhysicalNetwork(this)
        val scannerWifiGuard = isWifiModemGuardActive(settings, netIdentity)
        val cachedSlot = NetworkCacheStore.slotFor(filesDir, netIdentity)
        val steps = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings,
            activeProfile = activeProf,
            shroudlyFrontPort = shroudlyFrontPort,
            cachedSlot = cachedSlot,
            avoidEndpoints = HashSet(sessionAvoidEndpoints),
            wifiModemGuard = scannerWifiGuard,
            preferTcpMasqueFirst = !netIdentity.isWifi,
            useSmartIpStack = settings.smartNetworkSenseEnabled
        )
        val tempPort = runCatching {
            repeat(16) {
                val p = java.net.ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
                if (p !in reservedPorts && p != shroudlyFrontPort) return@runCatching p
            }
            0
        }.getOrDefault(0)
        if (tempPort <= 0) return Result.failure(IllegalStateException("Could not bind temporary Aether port"))

        val bridgeSettings = settings.copy(socksPort = tempPort, httpProxyEnabled = false, allowLanShare = false)
        var lastErr = "Could not establish pre-VLESS Aether tunnel"
        val callerJob = coroutineContext[Job]
        fun isCancelledNow(): Boolean =
            cancelFlag.get() || vlessCleanScanEpoch.get() != scanEpoch || callerJob?.isActive == false

        for (step in steps) {
            if (isCancelledNow()) return Result.failure(IllegalStateException("cancelled"))
            // A step whose protocol needs a separate overlay process cannot connect here: this
            // probe starts an Aether core and waits, and never bootstraps Geph5/Psiphon/Tor.
            // Skipping it by decision (not by timeout) keeps the scanner from spending a full
            // cap on a connection that cannot be made -- and from reporting, when such a step is
            // last, that no tunnel could be established.
            if (!VlessScanBudget.shouldAttempt(step.candidateProfile.protocol)) {
                lastErr = "Skipped ${step.id}: ${step.candidateProfile.protocol} needs an overlay bootstrap this probe does not perform"
                continue
            }
            waitForPortRelease(tempPort, maxWaitMs = 200L)
            ensureWarpIdentitiesProvisioned(
                generation = -1L,
                profile = step.candidateProfile,
                settings = bridgeSettings,
                baseTel = null
            )
            if (isCancelledNow()) return Result.failure(IllegalStateException("cancelled"))
            val plan = AetherCommandBuilder.build(
                profile = step.candidateProfile,
                settings = bridgeSettings,
                filesDir = filesDir,
                nativeLibDir = applicationInfo.nativeLibraryDir,
                wifiModemGuard = scannerWifiGuard
            )
            val startObj = parseJsonObj(ArenaNative.nativeStartCore(plan.argsJson))
            if (startObj?.get("ok")?.jsonPrimitive?.booleanOrNull != true) {
                lastErr = startObj?.get("error")?.jsonPrimitive?.contentOrNull ?: lastErr
                Log.e("ArenaVpnService", "Aether candidate core start failed: $lastErr")
                continue
            }
            val jobId = startObj["job"]?.jsonPrimitive?.longOrNull ?: -1L
            if (jobId <= 0L) continue

            var handedOffToCaller = false
            try {
                val stepStartedMs = System.currentTimeMillis()
                var deadline = stepStartedMs + VlessScanBudget.initialBudgetMs(step.connectBudgetMs)
                var extended = false
                var connected = false
                var colo = ""
                val isLockedOrCachedStep = step.cachedEndpointUsed.isNotBlank() || step.candidateProfile.lockPeerNoRescan
                while (System.currentTimeMillis() < deadline && !isCancelledNow()) {
                    val snap = readCoreSessionSnapshot(jobId)
                    if (snap?.get("job_state")?.jsonPrimitive?.contentOrNull == "done") {
                        lastErr = snap["job_error"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: lastErr
                        break
                    }
                    val stage = snap?.get("stage")?.jsonPrimitive?.contentOrNull ?: "scanning"
                    val ep = snap?.get("active_endpoint")?.jsonPrimitive?.contentOrNull.orEmpty()
                    val candidatesFound = snap?.get("candidates_found")?.jsonPrimitive?.intOrNull ?: 0
                if (candidatesFound > 300) {
                    com.arena.vpn.diagnostics.HealthPing.recordTurboRescan(candidatesFound)
                    if (candidatesFound >= 300) {
                        com.arena.vpn.diagnostics.HealthPing.recordTurboGuard()
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTurboGuard(candidatesFound, 300, 1, 12_000L)
                    }
                }
                    if (!extended &&
                        (candidatesFound > 0 || (ep.isNotBlank() && !isLockedOrCachedStep))
                    ) {
                        extended = true
                        // An extension may not push the wait past what the planner declared.
                        // Unsigned arithmetic bug predecessor: `now + 18_000` gave a step that
                        // declared 9 500 a total of 18 060 ms.
                        deadline = stepStartedMs + VlessScanBudget.deadlineAfterExtension(
                            declaredMs = step.connectBudgetMs,
                            elapsedMs = System.currentTimeMillis() - stepStartedMs,
                            sawProgress = true
                        )
                    }
                    if (mapNativeStage(stage) == TunnelPhase.CONNECTED && isLocalPortListening(plan.tunTargetSocksPort)) {
                        colo = snap?.get("exit_colo")?.jsonPrimitive?.contentOrNull.orEmpty()
                        connected = true
                        break
                    }
                    delay(140L)
                }
                if (connected && !isCancelledNow()) {
                    handedOffToCaller = true
                    return Result.success(Triple(jobId, plan.tunTargetSocksPort, colo))
                }
                if (isCancelledNow()) {
                    return Result.failure(IllegalStateException("cancelled"))
                }
            } finally {
                if (!handedOffToCaller) {
                    withContext(NonCancellable) {
                        runCatching { aetherSessionManager.stopAndAwait(jobId) }
                    }
                }
            }
        }
        return Result.failure(IllegalStateException(lastErr))
    }

    internal fun applySelectedVlessCleanEndpoint(
        endpoint: String,
        rttMs: Long,
        viaTunnel: Boolean,
        silentToast: Boolean = false,
        expectedBinding: VlessScanBinding? = null,
        backupEndpoints: List<String> = emptyList()
    ): Boolean = VlessEndpointApplier.apply(
        context = this,
        packageName = packageName,
        endpoint = endpoint,
        rttMs = rttMs,
        viaTunnel = viaTunnel,
        silentToast = silentToast,
        expectedBinding = expectedBinding,
        backupEndpoints = backupEndpoints,
        activeVlessSession = activeVlessSession,
        activePreVlessUpstreamPort = activePreVlessUpstreamPort,
        currentTelemetry = currentTelemetry,
        onPublishTelemetry = { tel, force -> publishTelemetry(tel, force) },
        onSendBroadcast = { sendBroadcast(it) },
        onSendOpResult = { k, ok, m -> sendOpResult(k, ok, m) }
    )

    internal suspend fun runIdentityRegistration(which: String) {
        activeBackgroundOps++
        try {
            val initRes = initNativeEngine()
            if (initRes.isFailure) {
                val reason = initRes.exceptionOrNull()?.message ?: "Native engine unavailable"
                sendOpResult("register_identity", false, reason)
                return
            }
            val store = ArenaRepository.loadStore(this)
            val profile = ArenaRepository.resolveActiveProfile(store)
            val res = provisionWarpIdentityWithAntiDpi(
                which = which,
                profile = profile,
                settings = store.settings,
                generation = -1L,
                baseTel = null
            )
            val ok = res.isSuccess
            val msg = if (ok) {
                if (store.settings.language == AppLanguage.PERSIAN) {
                    "کلیدهای هویت WARP ($which) با موفقیت ثبت و ذخیره شدند ✓"
                } else {
                    "Identity ($which) provisioned & saved"
                }
            } else {
                res.exceptionOrNull()?.message ?: "Registration failed"
            }
            sendOpResult("register_identity", ok, msg)
        } finally {
            activeBackgroundOps--
        }
    }

    /**
     * Automatic Fresh-Install Anti-DPI WARP Identity Bootstrapper:
     * Returns immediately in 0ms when all `.toml` identity files needed by [profile] already exist.
     * On a fresh install (or first 2-hop `Gool`/`MiM` connect) on restricted carriers like MCI
     * (`همراه اول`) where `api.devices.cloudflare.com` & `api.cloudflareclient.com` are DNS-poisoned
     * and SNI-inspected, provisions the missing identity keys via:
     * - Stage 0: Existing active upstream proxy (if already bound, e.g. `Shroudly` / `VLESS` / `Geph5`).
     * - Stage 1: Ephemeral local `ShroudlyEngineSession` (`OOB_MCI` -> `DISOOB_TLSREC` + `MULTI_RACE_DOH` Clean DoH).
     * - Stage 2: Clean Cloudflare Anycast IPv6/IPv4 `--api-address` fronting + TLS ClientHello fragmentation.
     * - Stage 3: Emergency ephemeral `Geph5` Sosistab3 lifeline carrier.
     */
    internal suspend fun ensureWarpIdentitiesProvisioned(
        generation: Long,
        profile: ArenaProfile,
        settings: GlobalSettings,
        baseTel: RuntimeTelemetry?
    ): Result<Boolean> {
        val which = AetherCommandBuilder.missingIdentityRegisterTarget(profile, filesDir)
            ?: return Result.success(false)
        if (generation > 0L && !isGenerationCurrent(generation)) {
            return Result.failure(CancellationException())
        }
        val isFa = settings.language == AppLanguage.PERSIAN
        if (baseTel != null) {
            publishTelemetry(
                baseTel.copy(
                    phase = TunnelPhase.STARTING,
                    autoPilotStageLabel = if (isFa) {
                        "ثبت کلیدهای اولیه حساب WARP با سپر ضد فیلترینگ..."
                    } else {
                        "Provisioning WARP Identity (Anti-DPI Bootstrap)..."
                    }
                ),
                forceWidgetUpdate = false
            )
        }
        LogBuffer.append(
            "INFO",
            "[WARP-Bootstrap] Missing '$which' identity file(s); starting resilient Anti-DPI enrollment"
        )
        return provisionWarpIdentityWithAntiDpi(
            which = which,
            profile = profile,
            settings = settings,
            generation = generation,
            baseTel = baseTel
        ).map { true }
    }

    internal suspend fun provisionWarpIdentityWithAntiDpi(
        which: String,
        profile: ArenaProfile,
        settings: GlobalSettings,
        generation: Long,
        baseTel: RuntimeTelemetry?
    ): Result<Unit> {
        suspend fun cancelled(): Boolean = generation > 0L && !isGenerationCurrent(generation)
        var lastErr = "WARP API registration failed"

        // Stage 0: Reuse an already-running upstream SOCKS5 proxy (`profile.upstreamProxy` or `activeShroudlySession`)
        val activeUpstream = profile.upstreamProxy.trim().ifEmpty {
            val existingPort = activeShroudlySession?.boundSocksPort ?: 0
            if (existingPort in 1..65535) "socks5://127.0.0.1:$existingPort" else ""
        }
        if (activeUpstream.isNotEmpty()) {
            val stage0Args = AetherCommandBuilder.buildIdentityRegisterArgs(
                which = which,
                filesDir = filesDir,
                profile = profile,
                upstreamSocksUrl = activeUpstream
            )
            val stage0Res = executeRegisterCoreCall(stage0Args, timeoutMs = 18_000L, generation = generation)
            if (stage0Res.isSuccess) {
                LogBuffer.append("INFO", "[WARP-Bootstrap] Provisioned '$which' identity via active upstream")
                return Result.success(Unit)
            }
            lastErr = stage0Res.exceptionOrNull()?.message ?: lastErr
            if (cancelled()) return Result.failure(CancellationException())
        }

        // Stage 1: Ephemeral Shroudly C11 Anti-DPI Front-End (`OOB_MCI` + `DISOOB_TLSREC` + Clean Multi-Race DoH)
        val shroudlyReady = runCatching { ShroudlyNative.ensureLoaded(applicationContext).isSuccess }.getOrDefault(false)
        if (shroudlyReady && activeShroudlySession == null && !ShroudlyNative.nativeIsBusy()) {
            val strategies = buildList {
                if (settings.shroudlyStrategy != ShroudlyStrategyPreset.AUTO &&
                    settings.shroudlyStrategy != ShroudlyStrategyPreset.DNS_ONLY
                ) {
                    add(settings.shroudlyStrategy)
                }
                if (ShroudlyStrategyPreset.OOB_MCI !in this) add(ShroudlyStrategyPreset.OOB_MCI)
                if (ShroudlyStrategyPreset.DISOOB_TLSREC !in this) add(ShroudlyStrategyPreset.DISOOB_TLSREC)
            }
            for (strat in strategies) {
                if (cancelled()) return Result.failure(CancellationException())
                val stage1Res = tryRegisterViaShroudlyStrategy(
                    which = which,
                    profile = profile,
                    settings = settings,
                    strategy = strat,
                    generation = generation
                )
                if (stage1Res.isSuccess) {
                    LogBuffer.append(
                        "INFO",
                        "[WARP-Bootstrap] Provisioned '$which' identity via ephemeral Shroudly (${strat.badge})"
                    )
                    return Result.success(Unit)
                }
                lastErr = stage1Res.exceptionOrNull()?.message ?: lastErr
            }
        }

        // Stage 2: Direct Clean Cloudflare Anycast IPv6/IPv4 Fronting + TLS ClientHello Fragmentation
        val preferIpv6 = !settings.shroudlyIpv4Only && (
            latestNetworkSense?.let { it.ipv6WireReachable && !it.runtimeDowngradedIpv6 } == true ||
                settings.effectiveVlessPreferIpv6()
            )
        val apiEdges = if (profile.apiAddress.isNotBlank()) {
            listOf(profile.apiAddress.trim())
        } else {
            AetherCommandBuilder.fallbackWarpApiEdges(preferIpv6 = preferIpv6)
        }
        for (edge in apiEdges) {
            if (cancelled()) return Result.failure(CancellationException())
            val stage2Args = AetherCommandBuilder.buildIdentityRegisterArgs(
                which = which,
                filesDir = filesDir,
                profile = profile,
                apiAddressOverride = edge,
                fragmentSize = "12-28",
                fragmentDelay = "2-6"
            )
            val stage2Res = executeRegisterCoreCall(stage2Args, timeoutMs = 11_000L, generation = generation)
            if (stage2Res.isSuccess) {
                LogBuffer.append(
                    "INFO",
                    "[WARP-Bootstrap] Provisioned '$which' identity via clean WARP API edge $edge"
                )
                return Result.success(Unit)
            }
            lastErr = stage2Res.exceptionOrNull()?.message ?: lastErr
        }

        // Stage 3: Emergency Geph5 Lifeline Bootstrap (total SNI + Anycast blackout)
        if (!cancelled() && activeGephSession == null) {
            val stage3Res = tryRegisterViaGephLifeline(
                which = which,
                profile = profile,
                settings = settings,
                generation = generation,
                baseTel = baseTel
            )
            if (stage3Res.isSuccess) {
                LogBuffer.append(
                    "INFO",
                    "[WARP-Bootstrap] Provisioned '$which' identity via emergency Geph5 lifeline"
                )
                return Result.success(Unit)
            }
            lastErr = stage3Res.exceptionOrNull()?.message ?: lastErr
        }

        LogBuffer.append("WARN", "[WARP-Bootstrap] All registration stages failed for '$which': $lastErr")
        return Result.failure(IllegalStateException(lastErr))
    }

    internal suspend fun tryRegisterViaShroudlyStrategy(
        which: String,
        profile: ArenaProfile,
        settings: GlobalSettings,
        strategy: ShroudlyStrategyPreset,
        generation: Long
    ): Result<Unit> {
        val tempShroudly = ShroudlyEngineSession(
            context = applicationContext,
            onIpBlockAlert = {}
        )
        return try {
            val wifiGuard = isWifiModemGuardActive(settings)
            val startRes = tempShroudly.start(
                listenHost = "127.0.0.1",
                preferredPort = 0,
                requireSocksAuth = false,
                strategy = strategy,
                dropQuic = false,
                ipv4Only = settings.shroudlyIpv4Only,
                preferIpv6 = settings.shroudlyPreferIpv6,
                dnsMode = ShroudlyDnsMode.MULTI_RACE_DOH,
                customDnsServer = settings.shroudlyCustomDnsServer,
                dnsStrict = false,
                adBlockEnabled = false,
                adBlockAllowRaw = "",
                customStrategySpec = if (strategy == settings.shroudlyStrategy) settings.shroudlyCustomStrategySpec else "",
                smartQuic = false,
                udpDesync = false,
                fakeSni = settings.shroudlyFakeSni,
                fakeTtl = settings.shroudlyFakeTtl,
                bypassDomesticIr = false,
                chainTarget = ShroudlyChainTarget.WarpRelay("api.devices.cloudflare.com", "identities/aether.toml"),
                reservedPorts = ShroudlyChainPlanner.reservedPortsFor(settings),
                wifiModemGuard = wifiGuard,
                dataSaverEnabled = settings.dataSaverEnabled
            )
            if (startRes.isFailure) {
                return Result.failure(startRes.exceptionOrNull() ?: IllegalStateException("Temp Shroudly start failed"))
            }
            val port = startRes.getOrThrow()
            val args = AetherCommandBuilder.buildIdentityRegisterArgs(
                which = which,
                filesDir = filesDir,
                profile = profile,
                upstreamSocksUrl = "socks5://127.0.0.1:$port"
            )
            executeRegisterCoreCall(args, timeoutMs = 15_000L, generation = generation)
        } finally {
            withContext(NonCancellable) {
                runCatching { tempShroudly.stop() }
                val waitEnd = System.currentTimeMillis() + 700L
                while (runCatching { ShroudlyNative.nativeIsBusy() }.getOrDefault(false) &&
                    System.currentTimeMillis() < waitEnd
                ) {
                    delay(25L)
                }
            }
        }
    }

    internal suspend fun tryRegisterViaGephLifeline(
        which: String,
        profile: ArenaProfile,
        settings: GlobalSettings,
        generation: Long,
        baseTel: RuntimeTelemetry?
    ): Result<Unit> {
        val isFa = settings.language == AppLanguage.PERSIAN
        val tel = (baseTel ?: currentTelemetry).copy(
            phase = TunnelPhase.STARTING,
            autoPilotStageLabel = if (isFa) {
                "ثبت کلیدهای WARP از طریق پل اضطراری Geph5..."
            } else {
                "Provisioning WARP Identity via Geph5 Lifeline..."
            }
        )
        if (baseTel != null) publishTelemetry(tel, forceWidgetUpdate = false)
        val gephRes = spawnAndAwaitGephSession(
            generation = if (generation > 0L) generation else sessionGeneration.get(),
            profile = profile.copy(protocol = AetherProtocol.GEPH_ONLY, domesticIrDirect = false, routeDirect = ""),
            settings = settings,
            listenHost = "127.0.0.1",
            preferredPort = 0,
            httpProxyPort = 0,
            upstreamSocks5 = "",
            enableEdgeRouting = false,
            requireSocksAuth = false,
            timeoutMs = 22_000L,
            progressBaseTel = tel
        )
        if (gephRes.isFailure) {
            return Result.failure(gephRes.exceptionOrNull() ?: IllegalStateException("Geph5 bootstrap failed"))
        }
        val (gephSess, _) = gephRes.getOrThrow()
        return try {
            val args = AetherCommandBuilder.buildIdentityRegisterArgs(
                which = which,
                filesDir = filesDir,
                profile = profile,
                upstreamSocksUrl = "socks5://127.0.0.1:${gephSess.boundSocksPort}"
            )
            executeRegisterCoreCall(args, timeoutMs = 16_000L, generation = generation)
        } finally {
            withContext(NonCancellable) {
                runCatching { gephSess.stop() }
            }
        }
    }

    internal suspend fun executeRegisterCoreCall(
        args: List<String>,
        timeoutMs: Long,
        generation: Long = -1L
    ): Result<Unit> {
        val reply = parseJsonObj(ArenaNative.nativeStartCore(ArenaRepository.json.encodeToString(args)))
        val jobId = reply?.get("job")?.jsonPrimitive?.longOrNull ?: -1L
        if (jobId <= 0L) {
            val err = reply?.get("error")?.jsonPrimitive?.contentOrNull ?: "Failed to start WARP registration job"
            Log.e("ArenaVpnService", "Aether core start failed (register job): $err")
            return Result.failure(IllegalStateException(err))
        }
        var freedCleanly = false
        return try {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                if (generation > 0L && !isGenerationCurrent(generation)) {
                    return Result.failure(CancellationException())
                }
                val polled = parseJsonObj(ArenaNative.nativePollJob(jobId))
                if (polled?.get("state")?.jsonPrimitive?.contentOrNull == "done") {
                    val resObj = polled["result"]?.jsonObject
                    val ok = resObj?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
                    val err = resObj?.get("error")?.jsonPrimitive?.contentOrNull ?: "WARP registration failed"
                    ArenaNative.nativeFreeJob(jobId)
                    freedCleanly = true
                    return if (ok) Result.success(Unit) else Result.failure(IllegalStateException(err))
                }
                delay(90L)
            }
            Result.failure(IllegalStateException("WARP registration timed out"))
        } finally {
            if (!freedCleanly) {
                withContext(NonCancellable) {
                    runCatching { aetherSessionManager.stopAndAwait(jobId) }
                }
            }
        }
    }

    internal suspend fun runZtRequestCode(team: String, email: String) {
        activeBackgroundOps++
        try {
            val initRes = initNativeEngine()
            if (initRes.isFailure) {
                val reason = initRes.exceptionOrNull()?.message ?: "Native engine unavailable"
                sendOpResult("zt_request_code", false, reason)
                return
            }
            val payload = buildJsonObject {
                put("team", team.trim())
                put("email", email.trim())
            }.toString()
            val startObj = parseJsonObj(ArenaNative.nativeTeamRequestCode(payload))
            val jobId = startObj?.get("job")?.jsonPrimitive?.longOrNull ?: -1L
            if (jobId <= 0L) {
                val err = startObj?.get("error")?.jsonPrimitive?.contentOrNull ?: "Invalid team or email"
                sendOpResult("zt_request_code", false, err)
                return
            }
            val result = awaitNativeJob(jobId, timeoutMs = 30_000L)
            val ok = result?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
            val sessionId = result?.get("session")?.jsonPrimitive?.longOrNull ?: 0L
            val msg = if (ok) "One-time code sent to $email" else {
                result?.get("error")?.jsonPrimitive?.contentOrNull ?: "Failed to request code"
            }
            sendOpResult("zt_request_code", ok, msg, session = sessionId)
        } finally {
            activeBackgroundOps--
        }
    }

    internal suspend fun runZtSubmitCode(sessionId: Long, code: String) {
        activeBackgroundOps++
        try {
            val initRes = initNativeEngine()
            if (initRes.isFailure) {
                val reason = initRes.exceptionOrNull()?.message ?: "Native engine unavailable"
                sendOpResult("zt_submit_code", false, reason)
                return
            }
            val startObj = parseJsonObj(ArenaNative.nativeTeamSubmitCode(sessionId, code.trim()))
            val jobId = startObj?.get("job")?.jsonPrimitive?.longOrNull ?: -1L
            if (jobId <= 0L) {
                val err = startObj?.get("error")?.jsonPrimitive?.contentOrNull ?: "Invalid code session"
                sendOpResult("zt_submit_code", false, err)
                return
            }
            val result = awaitNativeJob(jobId, timeoutMs = 30_000L)
            val signedIn = result?.get("signed_in")?.jsonPrimitive?.booleanOrNull ?: false
            val token = result?.get("token")?.jsonPrimitive?.contentOrNull.orEmpty()
            if (signedIn && token.isNotBlank()) {
                ArenaNative.nativeTeamFreeSession(sessionId)
                sendOpResult("zt_submit_code", true, "Zero Trust signed in!", token = token)
            } else {
                val err = result?.get("error")?.jsonPrimitive?.contentOrNull ?: "Incorrect verification code"
                sendOpResult("zt_submit_code", false, err)
            }
        } finally {
            activeBackgroundOps--
        }
    }

    internal suspend fun runZtServiceTokenSignIn(team: String, clientId: String, secret: String) {
        activeBackgroundOps++
        try {
            val initRes = initNativeEngine()
            if (initRes.isFailure) {
                val reason = initRes.exceptionOrNull()?.message ?: "Native engine unavailable"
                sendOpResult("zt_service_signin", false, reason)
                return
            }
            val payload = buildJsonObject {
                put("team", team.trim())
                put("client_id", clientId.trim())
                put("client_secret", secret.trim())
            }.toString()
            val startObj = parseJsonObj(ArenaNative.nativeTeamSignIn(payload))
            val jobId = startObj?.get("job")?.jsonPrimitive?.longOrNull ?: -1L
            if (jobId <= 0L) {
                val err = startObj?.get("error")?.jsonPrimitive?.contentOrNull ?: "Invalid service credentials"
                sendOpResult("zt_service_signin", false, err)
                return
            }
            val result = awaitNativeJob(jobId, timeoutMs = 30_000L)
            val ok = result?.get("ok")?.jsonPrimitive?.booleanOrNull ?: false
            val token = result?.get("token")?.jsonPrimitive?.contentOrNull.orEmpty()
            val msg = if (ok && token.isNotBlank()) {
                "Service token verified!"
            } else {
                result?.get("error")?.jsonPrimitive?.contentOrNull ?: "Service token sign-in failed"
            }
            sendOpResult("zt_service_signin", ok && token.isNotBlank(), msg, token = token)
        } finally {
            activeBackgroundOps--
        }
    }

    internal suspend fun awaitNativeJob(jobId: Long, timeoutMs: Long): JsonObject? {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val polled = parseJsonObj(ArenaNative.nativePollJob(jobId))
            if (polled?.get("state")?.jsonPrimitive?.contentOrNull == "done") {
                ArenaNative.nativeFreeJob(jobId)
                return polled["result"]?.jsonObject
            }
            delay(100L)
        }
        ArenaNative.nativeCancelJob(jobId)
        ArenaNative.nativeFreeJob(jobId)
        return buildJsonObject {
            put("ok", false)
            put("error", "Operation timed out")
        }
    }

    internal fun sendOpResult(
        kind: String,
        ok: Boolean,
        message: String,
        token: String = "",
        session: Long = 0L
    ) = OpResultDispatcher.sendOpResult(
        context = this,
        packageName = packageName,
        kind = kind,
        ok = ok,
        message = message,
        token = token,
        session = session,
        onBroadcast = { sendBroadcast(it) }
    )

    internal fun isDeviceInteractive(): Boolean =
        systemWatchers.screenInteractive && (powerManager?.isInteractive ?: true)

    internal suspend fun awaitNextTelemetryTick(delayMs: Long) =
        telemetryManager.awaitNextTick(delayMs, isDeviceInteractive(), interactiveWakeSignal)

    internal suspend fun runTunnelLeakSelfTest(expectedGeneration: Long, manualTrigger: Boolean) {
        val store = ArenaRepository.loadStore(this)
        val lang = store.settings.language
        val isFa = lang == AppLanguage.PERSIAN

        if (currentTelemetry.phase != TunnelPhase.CONNECTED) {
            if (manualTrigger) {
                val msg = if (isFa) {
                    "ابتدا به تونل متصل شوید تا تست امنیت و عدم نشت اجرا شود"
                } else {
                    "Connect the tunnel first to run the leak self-test"
                }
                sendOpResult("leak_test", false, msg)
            }
            return
        }

        if (!leakTestInFlight.compareAndSet(false, true)) return
        activeBackgroundOps++
        try {
            if (manualTrigger || currentTelemetry.leakReport == null) {
                publishTelemetry(
                    currentTelemetry.copy(leakReport = LeakTestReport(verdict = LeakVerdict.RUNNING)),
                    forceWidgetUpdate = false
                )
            }

            val vlessLive = activeVlessSession?.takeIf { it.isRunning }
            val isVlessOuterExit = vlessLive != null && currentTunTargetPort == vlessLive.boundSocksPort
            val gephLive = activeGephSession?.takeIf { it.isRunning }
            val isGephOuterExit = gephLive != null && currentTunTargetPort == gephLive.boundSocksPort
            val shroudlyLive = activeShroudlySession?.takeIf { it.isRunning }
            val isPureShroudlyDirect = shroudlyLive != null && activeJobId <= 0L && vlessLive == null && gephLive == null
            val socksPort = when {
                isVlessOuterExit -> vlessLive?.boundSocksPort ?: 0
                isGephOuterExit -> gephLive?.boundSocksPort ?: 0
                isPureShroudlyDirect -> shroudlyLive?.boundSocksPort ?: 0
                else -> currentTunTargetPort.takeIf { it > 0 } ?: store.settings.socksPort
            }
            val socksAuth = when {
                isVlessOuterExit -> vlessLive?.sessionAuth
                isGephOuterExit -> gephLive?.sessionAuth
                isPureShroudlyDirect -> shroudlyLive?.sessionAuth
                else -> null
            }
            val shroudlyDohPort = shroudlyLive?.boundDohPort ?: 0
            val ipv6TunActive = if (isPureShroudlyDirect || isVlessOuterExit) {
                store.settings.enableIpv6Tun && !store.settings.shroudlyIpv4Only
            } else {
                store.settings.enableIpv6Tun
            }
            val fakeDnsOrDoh = vlessLive != null ||
                gephLive != null ||
                isPureShroudlyDirect ||
                shroudlyLive != null ||
                store.settings.fakeDnsEnabled

            val osAlwaysOn = runCatching { isAlwaysOn }.getOrDefault(false)
            val osLockdown = runCatching { isLockdownEnabled }.getOrDefault(false)

            val report = TunnelLeakSelfTester.runLiveCheck(
                context = this,
                vpnMode = currentTelemetry.vpnMode,
                engineMode = currentTelemetry.engineMode,
                shroudlyChainMode = currentTelemetry.shroudlyChainMode,
                ipv6TunEnabled = ipv6TunActive,
                fakeDnsOrDohActive = fakeDnsOrDoh,
                socksPort = socksPort,
                socksAuth = socksAuth,
                shroudlyDohPort = shroudlyDohPort,
                isAlwaysOnEnabled = osAlwaysOn,
                isLockdownEnabled = osLockdown
            )

            if (sessionGeneration.get() == expectedGeneration &&
                currentTelemetry.phase == TunnelPhase.CONNECTED
            ) {
                val newlyFoundExit = currentTelemetry.exitIp.isBlank() && report.tunnelExitIp.isNotBlank()
                if (report.tunnelPingMs > 0L &&
                    (latestWarmProbeRttMs <= 0L || report.tunnelPingMs < latestWarmProbeRttMs)
                ) {
                    latestWarmProbeRttMs = report.tunnelPingMs
                }
                val bestRtt = when {
                    latestWarmProbeRttMs > 0L -> latestWarmProbeRttMs
                    report.tunnelPingMs > 0L -> report.tunnelPingMs
                    else -> currentTelemetry.rttMs
                }
                val merged = currentTelemetry.copy(
                    exitIp = currentTelemetry.exitIp.ifBlank { report.tunnelExitIp },
                    exitCountry = currentTelemetry.exitCountry.ifBlank { report.tunnelExitCountry },
                    rttMs = bestRtt,
                    leakReport = report
                )
                publishTelemetry(merged, forceWidgetUpdate = newlyFoundExit)
                if (manualTrigger) {
                    val ok = report.verdict != LeakVerdict.LEAK_DETECTED
                    val pingTag = (report.tunnelPingMs.takeIf { it > 0L } ?: bestRtt)
                        .takeIf { it > 0L }
                        ?.let { " • ${it}ms" }
                        .orEmpty()
                    sendOpResult("leak_test", ok, "${report.headline(lang)}$pingTag")
                }
            }
        } finally {
            leakTestInFlight.set(false)
            activeBackgroundOps--
        }
    }

    internal fun scheduleSilentVlessPoolSyncIfDue() = VlessPoolSyncManager.scheduleSilentVlessPoolSyncIfDue(this)

    internal suspend fun runSyncVlessCleanPool(manualUserTrigger: Boolean) = VlessPoolSyncManager.runSyncVlessCleanPool(this, manualUserTrigger)

    internal fun publishTelemetry(
        rawTelemetry: RuntimeTelemetry,
        forceWidgetUpdate: Boolean,
        onlyIfCurrent: Boolean = false
    ) = telemetryManager.publish(
            context = this,
            rawTelemetry = rawTelemetry,
            latestNetworkSense = latestNetworkSense,
            isInteractive = isDeviceInteractive(),
            forceWidgetUpdate = forceWidgetUpdate,
            onPhaseConnected = { scheduleSilentVlessPoolSyncIfDue() },
            onSurfacesRefresh = { refreshExternalSurfaces() },
            onlyIfCurrent = onlyIfCurrent
        )

    internal fun refreshExternalSurfaces() {
        // Some telemetry publications still originate in main-thread service actions, and
        // WidgetRefreshManager does a binder call into system_server
        // (TileService.requestListeningState → StatusBarManager →
        // ServiceManager.getService). netreg 554e28a caught that call blocked
        // for 33.7s under the emulator's system_server stall — the entire
        // connect pipeline (promote → publish → launchFresh) froze at
        // onStartCommand:606 and no tun could ever come up. Surface refreshes
        // are cosmetic; run them off-main so they can never gate connect.
        serviceScope.launch(Dispatchers.IO) {
            runCatching { WidgetRefreshManager.refresh(this@ArenaVpnService) }
                .onFailure {
                    LogBuffer.append(
                        "WARN",
                        "[Surfaces] refresh failed: ${it.javaClass.simpleName}: ${it.message}"
                    )
                }
        }
    }

    internal fun promoteToForeground(telemetry: RuntimeTelemetry) =
        ServiceNotificationManager.promoteToForeground(
            service = this, telemetry = telemetry,
            getLastPhase = { lastNotifPhase }, setLastPhase = { lastNotifPhase = it },
            getLastMs = { lastNotifUpdateMs }, setLastMs = { lastNotifUpdateMs = it },
            getRefusalLogged = { foregroundRefusalLogged }, setRefusalLogged = { foregroundRefusalLogged = it },
            buildNotif = { buildStatusNotification(it) }, stopSelf = { stopSelf() }
        )

    internal fun updateForegroundNotification(telemetry: RuntimeTelemetry) =
        ServiceNotificationManager.updateForegroundNotification(
            service = this, telemetry = telemetry,
            getLastPhase = { lastNotifPhase }, setLastPhase = { lastNotifPhase = it },
            getLastMs = { lastNotifUpdateMs }, setLastMs = { lastNotifUpdateMs = it },
            isInteractive = { isDeviceInteractive() },
            buildNotif = { buildStatusNotification(it) }
        )

    internal fun stopForegroundCompat() = ServiceNotificationManager.stopForegroundCompat(this)

    internal fun buildStatusNotification(telemetry: RuntimeTelemetry): Notification =
        ServiceNotificationManager.buildStatusNotification(this, telemetry, cachedLanguage)

    internal fun mapNativeStage(stage: String): TunnelPhase = TunnelStageMapper.mapNativeStage(stage)

    internal fun isLocalPortListening(port: Int): Boolean = VpnPortProbeManager.isLocalPortListening(port)

    internal suspend fun waitForPortRelease(port: Int, maxWaitMs: Long) = VpnPortProbeManager.waitForPortRelease(port, maxWaitMs)

    internal fun protectTcpSocket(sock: java.net.Socket): Result<Unit> =
        if (tunPfd != null) runCatching { check(protect(sock)) { "VpnService.protect rejected TCP socket" } } else Result.success(Unit)

    internal fun protectUdpSocket(dgram: java.net.DatagramSocket): Result<Unit> =
        if (tunPfd != null) runCatching { check(protect(dgram)) { "VpnService.protect rejected UDP socket" } } else Result.success(Unit)

    internal fun persistVerifiedGatewayToProfile(
        baseProfile: ArenaProfile,
        activeCandidate: ArenaProfile,
        endpoint: String,
        outerHop: String = "",
        innerHop: String = ""
    ) = GatewayPersistenceManager.persistVerifiedGateway(
        context = applicationContext,
        packageName = packageName,
        baseProfile = baseProfile,
        activeCandidate = activeCandidate,
        endpoint = endpoint,
        outerHop = outerHop,
        innerHop = innerHop,
        onBroadcast = { sendBroadcast(it) }
    )

    internal fun readCoreSessionSnapshot(jobId: Long): JsonObject? = CoreSessionSnapshotReader.readCoreSessionSnapshot(jobId)

    internal fun parseJsonObj(raw: String): JsonObject? = CoreSessionSnapshotReader.parseJsonObj(raw)

    internal data class QuadExitInfo(
        val ip: String,
        val country: String,
        val colo: String,
        val rttMs: Long,
        val warp: Boolean = false
    )

    companion object {
        internal const val NOTIFICATION_ID = 1819

        /** Cadence of the VLESS data-plane health line (`BUG-2026-038`). */
        internal const val VLESS_HEALTH_LOG_INTERVAL_MS = 30_000L
        internal const val IDLE_PROCESS_WARM_GRACE_MS = 180_000L
        internal val processActivityEpoch = AtomicLong(0L)

        private fun scheduleIdleProcessReaper(expectedEpoch: Long, delayMs: Long) {
            Thread({
                try {
                    Thread.sleep(delayMs)
                    if (processActivityEpoch.get() == expectedEpoch) {
                        android.os.Process.killProcess(android.os.Process.myPid())
                    }
                } catch (_: InterruptedException) {
                }
            }, "arena-vpn-idle-reaper").apply {
                isDaemon = true
                start()
            }
        }

        internal fun executeKeepAliveTraceProbe(
            inp: java.io.InputStream,
            out: java.io.OutputStream,
            hostHeader: String = "one.one.one.one"
        ): QuadExitInfo = WarmHttpProbe.executeKeepAliveTraceProbe(inp, out, hostHeader)

        internal fun readHttp11Response(
            inp: java.io.InputStream,
            isHead: Boolean
        ): WarmHttpProbe.ParsedWarmHttpResponse = WarmHttpProbe.readHttp11Response(inp, isHead)
    }
}
