package com.arena.vpn.ui

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.arena.vpn.BuildConfig
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.diagnostics.ArenaDiagnostics
import com.arena.vpn.diagnostics.ArenaFlightRecorder
import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.diagnostics.BugIssueCategory
import com.arena.vpn.diagnostics.LiveDiagnostics
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.*
import com.arena.vpn.service.ArenaIpc
import com.arena.vpn.service.ArenaVpnService
import com.arena.vpn.service.BatteryOptimizationStatus
import com.arena.vpn.service.SmartNetworkSense
import com.arena.vpn.service.StandbyPowerController
import com.arena.vpn.shroudly.AndroidPrivateDnsStatus
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.shroudly.ShroudlyPrivateDnsDetector
import com.arena.vpn.vless.VlessWsConfig
import com.arena.vpn.vless.VlessWsEngineSession
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlinx.serialization.json.contentOrNull
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import com.arena.vpn.util.SurfaceRefresh

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean
)

class ArenaViewModel(app: Application) : AndroidViewModel(app) {

    private val appContext: Context get() = getApplication<Application>().applicationContext

    private val vmExceptionHandler = CoroutineExceptionHandler { _, err ->
        com.arena.vpn.util.LogBuffer.append(
            "WARN",
            "[UI-Safe] Handled coroutine exception: ${err.javaClass.simpleName}: ${err.message}"
        )
    }
    private val safeIo = Dispatchers.IO + vmExceptionHandler

    private val _store = MutableStateFlow(
        runCatching { ArenaRepository.loadStore(appContext) }.getOrElse {
            PersistedStore(activeProfileId = "default", profiles = listOf(ArenaProfile(id = "default", name = "Arena Auto")))
        }
    )
    val store: StateFlow<PersistedStore> = _store.asStateFlow()

    private val _telemetry = MutableStateFlow(runCatching { ArenaRepository.loadRuntime(appContext) }.getOrDefault(RuntimeTelemetry()))
    val telemetry: StateFlow<RuntimeTelemetry> = _telemetry.asStateFlow()

    private val _downHistory = MutableStateFlow(List(28) { 0L })
    val downHistory: StateFlow<List<Long>> = _downHistory.asStateFlow()

    private val _upHistory = MutableStateFlow(List(28) { 0L })
    val upHistory: StateFlow<List<Long>> = _upHistory.asStateFlow()

    private val _logs = MutableStateFlow<List<CoreLogItem>>(emptyList())
    val logs: StateFlow<List<CoreLogItem>> = _logs.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppItem>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppItem>> = _installedApps.asStateFlow()

    private val _appsLoading = MutableStateFlow(false)
    val appsLoading: StateFlow<Boolean> = _appsLoading.asStateFlow()

    private val _probingExit = MutableStateFlow(false)
    val probingExit: StateFlow<Boolean> = _probingExit.asStateFlow()

    private val _testingLeaks = MutableStateFlow(false)
    val testingLeaks: StateFlow<Boolean> = _testingLeaks.asStateFlow()

    private val _batteryOptStatus = MutableStateFlow(
        StandbyPowerController.inspectBatteryOptimization(appContext)
    )
    val batteryOptStatus: StateFlow<BatteryOptimizationStatus> = _batteryOptStatus.asStateFlow()

    private val _showBatteryOptPrompt = MutableStateFlow(false)
    val showBatteryOptPrompt: StateFlow<Boolean> = _showBatteryOptPrompt.asStateFlow()

    private val _showCleanScanPrompt = MutableStateFlow(false)
    val showCleanScanPrompt: StateFlow<Boolean> = _showCleanScanPrompt.asStateFlow()

    private val _diagnosingNetwork = MutableStateFlow(false)
    val diagnosingNetwork: StateFlow<Boolean> = _diagnosingNetwork.asStateFlow()

    private val _adBlockBusy = MutableStateFlow(false)
    val adBlockBusy: StateFlow<Boolean> = _adBlockBusy.asStateFlow()

    private val _shroudlyLearned = MutableStateFlow(ShroudlyLearnedState())
    val shroudlyLearned: StateFlow<ShroudlyLearnedState> = _shroudlyLearned.asStateFlow()

    private var blockCheckUiRequest = 0L
    @Volatile private var blockCheckCancelledUntilMs = 0L
    private val _blockCheckState = MutableStateFlow(ShroudlyBlockCheckState())
    val blockCheckState: StateFlow<ShroudlyBlockCheckState> = _blockCheckState.asStateFlow()

    private var vlessCleanScanRequestSeq = 0L
    @Volatile private var vlessCleanScanCancelledUntilMs = 0L
    @Volatile private var smartScanCancelledUntilMs = 0L

    private val _vlessCleanScanState = MutableStateFlow(VlessCleanScanState())
    val vlessCleanScanState: StateFlow<VlessCleanScanState> = _vlessCleanScanState.asStateFlow()

    private val _syncingVlessPool = MutableStateFlow(false)
    val syncingVlessPool: StateFlow<Boolean> = _syncingVlessPool.asStateFlow()

    private val _privateDnsHost = MutableStateFlow(
        (ShroudlyPrivateDnsDetector.detect(appContext) as? AndroidPrivateDnsStatus.StrictHostname)?.hostname.orEmpty()
    )
    val privateDnsHost: StateFlow<String> = _privateDnsHost.asStateFlow()

    private val _smartScanState = MutableStateFlow(SmartNetworkScanState())
    val smartScanState: StateFlow<SmartNetworkScanState> = _smartScanState.asStateFlow()

    private val _networkCacheDb = MutableStateFlow(NetworkCacheStore.load(appContext))
    val networkCacheDb: StateFlow<NetworkCacheDatabase> = _networkCacheDb.asStateFlow()

    private val _runningSmartSense = MutableStateFlow(false)
    val runningSmartSense: StateFlow<Boolean> = _runningSmartSense.asStateFlow()

    private val _liveDiagnostics = MutableStateFlow(LiveDiagnostics())
    val liveDiagnostics: StateFlow<LiveDiagnostics> = _liveDiagnostics.asStateFlow()

    private val _currentSenseSnapshot = MutableStateFlow<NetworkSenseSnapshot?>(
        _telemetry.value.networkSense
    )
    val currentSenseSnapshot: StateFlow<NetworkSenseSnapshot?> = _currentSenseSnapshot.asStateFlow()

    private val _needsReconnectBanner = MutableStateFlow(false)
    val needsReconnectBanner: StateFlow<Boolean> = _needsReconnectBanner.asStateFlow()

    private val _ztSessionId = MutableStateFlow(0L)
    val ztSessionId: StateFlow<Long> = _ztSessionId.asStateFlow()

    private val _ztBusy = MutableStateFlow(false)
    val ztBusy: StateFlow<Boolean> = _ztBusy.asStateFlow()

    private val _ztTokenEvents = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val ztTokenEvents: SharedFlow<String> = _ztTokenEvents.asSharedFlow()

    private val _savedIdentityFiles = MutableStateFlow<List<String>>(emptyList())
    val savedIdentityFiles: StateFlow<List<String>> = _savedIdentityFiles.asStateFlow()

    private val _updateState = MutableStateFlow(AppUpdateState())
    val updateState: StateFlow<AppUpdateState> = _updateState.asStateFlow()

    private val _snackbarEvents = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val snackbarEvents: SharedFlow<String> = _snackbarEvents.asSharedFlow()

    private var lastLogSeq = 0L

    /** The :vpn process the console is currently tailing (see LogStreamMerger). */
    private var lastLogBoot: String? = null
    private var lastHistoryUptimeSecs = -1L
    private var logPollingJob: Job? = null
    private var disconnectWatchdogJob: Job? = null
    @Volatile
    private var lastOptimisticConnectMs: Long = 0L
    private val storeWriteMutex = Mutex()

    private val ipcReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                ArenaIpc.BROADCAST_TELEMETRY -> {
                    val raw = intent.getStringExtra(ArenaIpc.EXTRA_TELEMETRY_JSON) ?: return
                    runCatching {
                        val tel = ArenaRepository.json.decodeFromString<RuntimeTelemetry>(raw)
                        lastOptimisticConnectMs = 0L
                        if (tel.phase != TunnelPhase.DISCONNECTING) {
                            disconnectWatchdogJob?.cancel()
                            disconnectWatchdogJob = null
                        }
                        _telemetry.value = tel
                        // P5-01 LiveDiagnostics: derive stage + probes from telemetry
                        _liveDiagnostics.value = tel.toLiveDiagnostics(_liveDiagnostics.value)
                        if (tel.networkSense != null && tel.networkSense != _currentSenseSnapshot.value) {
                            _currentSenseSnapshot.value = tel.networkSense
                            ArenaFlightRecorder.recordSenseVerdict(tel.networkSense)
                        }
                        if (tel.phase == TunnelPhase.CONNECTED) {
                            if (tel.uptimeSecs != lastHistoryUptimeSecs) {
                                lastHistoryUptimeSecs = tel.uptimeSecs
                                _downHistory.update { (it.drop(1) + tel.downSpeedBps) }
                                _upHistory.update { (it.drop(1) + tel.upSpeedBps) }
                            }
                            if (tel.uptimeSecs == 1L) {
                                viewModelScope.launch(Dispatchers.IO) {
                                    _networkCacheDb.value = NetworkCacheStore.load(appContext)
                                }
                            }
                        } else if (tel.phase == TunnelPhase.DISCONNECTED) {
                            lastHistoryUptimeSecs = -1L
                            _needsReconnectBanner.value = false
                            _downHistory.value = List(28) { 0L }
                            _upHistory.value = List(28) { 0L }
                        }
                    }
                }

                ArenaIpc.BROADCAST_LOGS -> {
                    val raw = intent.getStringExtra(ArenaIpc.EXTRA_LOGS_JSON) ?: return
                    parseIncomingLogs(raw)
                }

                ArenaIpc.BROADCAST_STORE_UPDATED -> {
                    viewModelScope.launch(Dispatchers.IO) {
                        adoptStoreFromDisk(ArenaRepository.loadStore(appContext))
                    }
                }

                ArenaIpc.BROADCAST_SMART_SCAN -> {
                    val raw = intent.getStringExtra(ArenaIpc.EXTRA_SMART_SCAN_JSON) ?: return
                    runCatching {
                        val state = ArenaRepository.json.decodeFromString<SmartNetworkScanState>(raw)
                        if (state.running && System.currentTimeMillis() < smartScanCancelledUntilMs) {
                            return@runCatching
                        }
                        _smartScanState.value = state
                        if (state.completed) {
                            viewModelScope.launch(Dispatchers.IO) {
                                _networkCacheDb.value = NetworkCacheStore.load(appContext)
                            }
                        }
                    }
                }

                ArenaIpc.BROADCAST_SHROUDLY_LEARNED -> {
                    val raw = intent.getStringExtra(ArenaIpc.EXTRA_SHROUDLY_LEARNED_JSON) ?: return
                    runCatching { _shroudlyLearned.value = ArenaRepository.json.decodeFromString<ShroudlyLearnedState>(raw) }
                }

                ArenaIpc.BROADCAST_SHROUDLY_BLOCKCHECK -> {
                    val raw = intent.getStringExtra(ArenaIpc.EXTRA_BLOCKCHECK_JSON) ?: return
                    runCatching {
                        val state = ArenaRepository.json.decodeFromString<ShroudlyBlockCheckState>(raw)
                        if (state.running && System.currentTimeMillis() < blockCheckCancelledUntilMs) {
                            return@runCatching
                        }
                        _blockCheckState.value = state
                    }
                }

                ArenaIpc.BROADCAST_VLESS_CLEAN_SCAN -> {
                    val raw = intent.getStringExtra(ArenaIpc.EXTRA_VLESS_SCAN_JSON) ?: return
                    runCatching {
                        val state = ArenaRepository.json.decodeFromString<VlessCleanScanState>(raw)
                        if (state.running && System.currentTimeMillis() < vlessCleanScanCancelledUntilMs) {
                            return@runCatching
                        }
                        _vlessCleanScanState.value = state
                        if (state.appliedAutomatically) {
                            refreshFromDisk()
                        }
                    }
                }

                ArenaIpc.BROADCAST_OPERATION_RESULT -> {
                    val kind = intent.getStringExtra(ArenaIpc.EXTRA_OP_KIND).orEmpty()
                    val ok = intent.getBooleanExtra(ArenaIpc.EXTRA_OP_OK, false)
                    val msg = intent.getStringExtra(ArenaIpc.EXTRA_OP_MESSAGE).orEmpty()
                    val token = intent.getStringExtra(ArenaIpc.EXTRA_OP_TOKEN).orEmpty()
                    val session = intent.getLongExtra(ArenaIpc.EXTRA_OP_SESSION, 0L)

                    when (kind) {
                        "probe_exit" -> {
                            _probingExit.value = false
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "leak_test" -> {
                            _testingLeaks.value = false
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "diagnose_network" -> {
                            _diagnosingNetwork.value = false
                            _networkCacheDb.value = NetworkCacheStore.load(appContext)
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "clear_net_cache" -> {
                            _networkCacheDb.value = NetworkCacheStore.load(appContext)
                            _currentSenseSnapshot.value = null
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "smart_sense" -> {
                            _runningSmartSense.value = false
                            val db = NetworkCacheStore.load(appContext)
                            _networkCacheDb.value = db
                            val curNet = NetworkCacheStore.identifyPhysicalNetwork(appContext)
                            val cachedSense = if (NetworkCacheStore.isKnownNetworkHash(curNet.networkHash)) {
                                db.slots[curNet.networkHash]?.lastSense
                            } else null
                            val sense = cachedSense ?: _telemetry.value.networkSense
                            if (sense != null) {
                                _currentSenseSnapshot.value = sense
                                ArenaFlightRecorder.recordSenseVerdict(sense)
                            }
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "register_identity" -> {
                            _ztBusy.value = false
                            refreshIdentityFiles()
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "zt_request_code" -> {
                            _ztBusy.value = false
                            if (ok && session > 0L) {
                                _ztSessionId.value = session
                            }
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "zt_submit_code", "zt_service_signin" -> {
                            _ztBusy.value = false
                            if (ok && token.isNotBlank()) {
                                _ztSessionId.value = 0L
                                _ztTokenEvents.tryEmit(token)
                            }
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "shroudly_adblock" -> {
                            _adBlockBusy.value = false
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "shroudly_blockcheck" -> {
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "shroudly_fallback" -> {
                            refreshFromDisk()
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "shroudly_ip_block" -> {
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "vless_clean_scan", "vless_apply_clean" -> {
                            refreshFromDisk()
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                        "vless_pool_sync" -> {
                            _syncingVlessPool.value = false
                            refreshFromDisk()
                            if (msg.isNotBlank()) emitMessage(msg)
                        }
                    }
                }
            }
        }
    }

    init {
        val filter = IntentFilter().apply {
            addAction(ArenaIpc.BROADCAST_TELEMETRY)
            addAction(ArenaIpc.BROADCAST_LOGS)
            addAction(ArenaIpc.BROADCAST_OPERATION_RESULT)
            addAction(ArenaIpc.BROADCAST_STORE_UPDATED)
            addAction(ArenaIpc.BROADCAST_SMART_SCAN)
            addAction(ArenaIpc.BROADCAST_SHROUDLY_BLOCKCHECK)
            addAction(ArenaIpc.BROADCAST_SHROUDLY_LEARNED)
            addAction(ArenaIpc.BROADCAST_VLESS_CLEAN_SCAN)
        }
        ContextCompat.registerReceiver(
            appContext,
            ipcReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        viewModelScope.launch(safeIo) {
            runCatching {
                val curNet = NetworkCacheStore.identifyPhysicalNetwork(appContext)
                val knownNetwork = NetworkCacheStore.isKnownNetworkHash(curNet.networkHash)
                val cachedSense = if (knownNetwork) {
                    _networkCacheDb.value.slots[curNet.networkHash]?.lastSense
                        ?.takeIf { SmartNetworkSense.isSenseFresh(it) }
                } else null
                if (cachedSense != null) {
                    _currentSenseSnapshot.value = cachedSense
                } else if (_store.value.settings.smartNetworkSenseEnabled &&
                    !_telemetry.value.phase.isActiveOrTransitioning
                ) {
                    // Unknown identity disables persistence, not live probing. In particular,
                    // transient capability gaps must not hide a working IPv6 wire.
                    val initialSense = SmartNetworkSense.resolveOrProbe(
                        filesDir = appContext.filesDir,
                        identity = curNet
                    )
                    _currentSenseSnapshot.value = initialSense
                    if (knownNetwork) _networkCacheDb.value = NetworkCacheStore.load(appContext)
                    ArenaFlightRecorder.recordSenseVerdict(initialSense)
                }
                if (_store.value.settings.vlessPoolCachedCount <= 0) {
                    val initCache = com.arena.vpn.vless.VlessCleanIpScanner.loadOrInitCachedPool(appContext.filesDir)
                    if (initCache.entries.isNotEmpty()) {
                        adoptStoreFromDisk(ArenaRepository.recordVlessPoolSynced(appContext, initCache))
                    }
                }
                com.arena.vpn.geph.GephRelaySession.maybePrewarmAccountInBackground(appContext, _store.value)
            }
        }
    }

    override fun onCleared() {
        runCatching { appContext.unregisterReceiver(ipcReceiver) }
        super.onCleared()
    }

    /**
     * The snapshot the in-memory [com.arena.vpn.model.PersistedStore] is known to match on disk
     * (`BUG-2026-050`). Every assignment to `_store` refreshes it, so a later whole-store save can
     * tell "the UI changed this field" from "the `:vpn` process changed it behind us" and merge
     * instead of overwriting.
     */
    @Volatile
    private var syncedStore: PersistedStore? = null

    private fun adoptStoreFromDisk(store: PersistedStore) {
        _store.value = store
        syncedStore = store
    }

    /**
     * Writes [updated], keeping any change the other process made to a field this edit did not
     * touch. Answers whether the store reached disk — `false` is reported, never assumed away.
     */
    private suspend fun writeStoreMerged(updated: PersistedStore, base: PersistedStore?): Boolean =
        ArenaRepository.saveStore(appContext, updated, previous = base).also { written ->
            if (written) syncedStore = updated
        }

    /**
     * The store write did not happen (`BUG-2026-048`). The UI must not keep showing values that are
     * not on disk, so the in-memory snapshot is rolled back to what is really there — but only when
     * no newer edit has landed in the meantime.
     */
    private fun onStoreWriteFailed(rejected: PersistedStore) {
        LogBuffer.append(
            "WARN",
            "[UI] store write was rejected; rolling the in-memory snapshot back to disk"
        )
        emitMessage(stringsFor(_store.value.settings.language).settingsSaveFailed)
        if (_store.value !== rejected) return
        val fromDisk = runCatching { ArenaRepository.loadStore(appContext) }.getOrNull() ?: return
        _store.value = fromDisk
        syncedStore = fromDisk
    }

    fun refreshFromDisk() {
        viewModelScope.launch(safeIo) {
            runCatching {
                adoptStoreFromDisk(ArenaRepository.loadStore(appContext))
                val runtime = ArenaRepository.loadRuntime(appContext)
                _telemetry.update { cur ->
                    reconcileUiTelemetryOnRefresh(
                        currentUi = cur,
                        diskRuntime = runtime,
                        lastOptimisticConnectMs = lastOptimisticConnectMs,
                        nowMs = System.currentTimeMillis()
                    )
                }
                val db = NetworkCacheStore.load(appContext)
                _networkCacheDb.value = db
                val curNet = NetworkCacheStore.identifyPhysicalNetwork(appContext)
                val cachedSense = if (NetworkCacheStore.isKnownNetworkHash(curNet.networkHash)) {
                    db.slots[curNet.networkHash]?.lastSense
                } else null
                val sense = runtime.networkSense ?: cachedSense
                if (sense != null) {
                    _currentSenseSnapshot.value = sense
                }
                _privateDnsHost.value =
                    (ShroudlyPrivateDnsDetector.detect(appContext) as? AndroidPrivateDnsStatus.StrictHostname)
                        ?.hostname.orEmpty()
                _batteryOptStatus.value = StandbyPowerController.inspectBatteryOptimization(appContext)
            }
        }
        refreshIdentityFiles()
    }

    fun openPrivateDnsSettings() {
        ShroudlyPrivateDnsDetector.openSystemSettings(appContext)
    }

    fun requestUnrestrictedBattery() {
        StandbyPowerController.requestIgnoreBatteryOptimizations(appContext)
    }

    /** Called only while the activity is resumed; never launches system UI automatically. */
    fun maybeShowBatteryOptPrompt() {
        val status = StandbyPowerController.inspectBatteryOptimization(appContext)
        _batteryOptStatus.value = status
        val settings = _store.value.settings
        val now = System.currentTimeMillis()
        if (_showBatteryOptPrompt.value || !settings.shouldShowBatteryOptPrompt(
                isConnected = _telemetry.value.phase == TunnelPhase.CONNECTED,
                isUnrestricted = status.isUnrestricted,
                nowMs = now
            )
        ) return

        // Reserve the cooldown as soon as it is displayed, including on process death.
        updateSettings(markNeedsReconnect = false) {
            it.copy(batteryOptPromptSuppressedUntilEpochMs = now + 7L * 24 * 60 * 60 * 1000)
        }
        _showBatteryOptPrompt.value = true
    }

    fun closeBatteryOptPrompt(dontAskAgain: Boolean = false) {
        _showBatteryOptPrompt.value = false
        if (dontAskAgain) {
            updateSettings(markNeedsReconnect = false) { it.copy(batteryOptPromptDismissed = true) }
        }
    }

    fun openSystemVpnSettings() {
        runCatching {
            appContext.startActivity(
                Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }
    }

    fun refreshIdentityFiles() {
        viewModelScope.launch(Dispatchers.IO) {
            val idDir = File(appContext.filesDir, "identities")
            val files = idDir.listFiles()
                ?.filter { it.isFile && it.length() > 0L }
                ?.map { it.name }
                ?.sorted()
                .orEmpty()
            _savedIdentityFiles.value = files
        }
    }

    fun emitMessage(text: String) {
        _snackbarEvents.tryEmit(text)
    }

    fun activeProfile(): ArenaProfile = ArenaRepository.resolveActiveProfile(_store.value)

    fun recordUiBreadcrumb(screen: String, action: String, detail: String = "") {
        ArenaFlightRecorder.recordUiAction(screen = screen, action = action, detail = detail)
    }

    private fun persistStore(
        updated: PersistedStore,
        markNeedsReconnect: Boolean = true,
        afterSaved: (() -> Unit)? = null
    ) {
        // Captured before the in-memory state is replaced: this is the snapshot the caller's edit
        // was based on, which is what makes the concurrent-change merge decide correctly.
        val prevInMemory = _store.value
        val base = syncedStore
        _store.value = updated
        if (prevInMemory.settings != updated.settings) {
            ArenaFlightRecorder.recordSettingsDiff(prevInMemory.settings, updated.settings)
        }
        if (prevInMemory.activeProfileId != updated.activeProfileId) {
            ArenaFlightRecorder.recordUiAction(
                screen = "Profiles",
                action = "SelectProfile",
                detail = "id=${updated.activeProfileId.take(16)}"
            )
        }
        if (markNeedsReconnect && _telemetry.value.phase.isConnectedOrConnecting) {
            _needsReconnectBanner.value = true
        }
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                if (writeStoreMerged(updated, base)) {
                    SurfaceRefresh.refreshAll(appContext)
                } else {
                    onStoreWriteFailed(updated)
                }
            }
            runCatching {
                if (!_telemetry.value.phase.isActiveOrTransitioning) {
                    com.arena.vpn.geph.GephRelaySession.maybePrewarmAccountInBackground(appContext, updated)
                }
            }
            runCatching { afterSaved?.invoke() }
        }
    }

    fun markOptimisticConnecting(profile: ArenaProfile = activeProfile()) {
        disconnectWatchdogJob?.cancel()
        disconnectWatchdogJob = null
        lastOptimisticConnectMs = System.currentTimeMillis()
        _needsReconnectBanner.value = false
        val st = _store.value.settings
        ArenaFlightRecorder.recordUiAction(
            screen = "Home",
            action = "ConnectTapped",
            detail = "engine=${st.engineMode.name}"
        )
        val isVless = st.isVlessEngineSelected()
        val isShroudly = !isVless && st.engineMode == CoreEngineMode.SHROUDLY_DIRECT
        val isFa = st.language == AppLanguage.PERSIAN
        _telemetry.update { cur ->
            cur.copy(
                phase = TunnelPhase.STARTING,
                engineMode = if (isVless) CoreEngineMode.VLESS_ENGINE else st.engineMode,
                activeProfileId = when {
                    isVless -> "vless-${st.effectiveVlessConnectionMode().name.lowercase()}"
                    isShroudly -> "shroudly-direct"
                    else -> profile.id
                },
                activeProfileName = when {
                    isVless -> st.effectiveVlessConnectionMode().shortBadge
                    isShroudly -> if (isFa) "سپر مستقیم Shroudly (بدون سرور)" else "Shroudly Direct Anti-DPI"
                    else -> profile.name
                },
                protocolSummary = when {
                    isVless -> st.effectiveVlessConnectionMode().shortBadge
                    isShroudly -> "Shroudly • ${ShroudlyNativePresets.badgeFor(st.shroudlyCustomStrategySpec, st.shroudlyStrategy.badge)}"
                    else -> profile.summaryBadge()
                },
                lastError = ""
            )
        }
    }

    fun markOptimisticDisconnecting() {
        lastOptimisticConnectMs = 0L
        _needsReconnectBanner.value = false
        ArenaFlightRecorder.recordUiAction(screen = "Home", action = "DisconnectTapped")
        _telemetry.update { cur ->
            cur.copy(phase = TunnelPhase.DISCONNECTING)
        }
    }

    fun selectProfile(profileId: String, autoReconnectIfActive: Boolean = false) {
        val current = _store.value
        val switchingEngine = current.settings.engineMode != CoreEngineMode.AETHER_TUNNEL
        if (current.activeProfileId == profileId && !switchingEngine) return
        val shouldSwitchNow = autoReconnectIfActive && _telemetry.value.phase.isConnectedOrConnecting
        persistStore(
            updated = current.copy(
                activeProfileId = profileId,
                settings = current.settings.copy(engineMode = CoreEngineMode.AETHER_TUNNEL)
            ),
            markNeedsReconnect = !autoReconnectIfActive,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    @Suppress("DEPRECATION")
    fun selectEngineMode(mode: CoreEngineMode) {
        val current = _store.value
        val curSet = current.settings
        if (curSet.engineMode == mode &&
            !(mode == CoreEngineMode.SHROUDLY_DIRECT && curSet.shroudlyChainMode == ShroudlyChainMode.VLESS_WS)
        ) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting

        var nextSettings = curSet.copy(engineMode = mode)
        if (mode == CoreEngineMode.SHROUDLY_DIRECT && nextSettings.shroudlyChainMode == ShroudlyChainMode.VLESS_WS) {
            nextSettings = nextSettings.copy(shroudlyChainMode = ShroudlyChainMode.DIRECT)
        }
        if (mode == CoreEngineMode.VLESS_ENGINE &&
            nextSettings.vlessSavedProfiles.isEmpty() &&
            nextSettings.vlessLabUri.isNotBlank()
        ) {
            val parsedName = VlessWsConfig.parse(nextSettings.vlessLabUri).getOrNull()?.remark ?: "VLESS #1"
            val migrated = SavedVlessProfile(
                id = "vless-${System.currentTimeMillis()}",
                name = parsedName,
                uri = nextSettings.vlessLabUri.trim(),
                cleanEndpoint = nextSettings.vlessLabCleanEndpoint.trim(),
                tunnelCleanEndpoint = nextSettings.vlessLabTunnelCleanEndpoint.trim(),
                lastDirectScanEpochMs = nextSettings.vlessLastDirectScanEpochMs,
                lastTunnelScanEpochMs = nextSettings.vlessLastTunnelScanEpochMs
            )
            nextSettings = nextSettings.copy(
                vlessSavedProfiles = listOf(migrated),
                vlessActiveProfileId = migrated.id
            )
        }

        persistStore(
            updated = current.copy(settings = nextSettings),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    fun selectShroudlyStrategy(preset: ShroudlyStrategyPreset) {
        val current = _store.value
        val keepEngine = if (current.settings.engineMode == CoreEngineMode.VLESS_ENGINE) {
            CoreEngineMode.VLESS_ENGINE
        } else {
            CoreEngineMode.SHROUDLY_DIRECT
        }
        if (current.settings.shroudlyStrategy == preset &&
            current.settings.shroudlyCustomStrategySpec.isBlank() &&
            current.settings.engineMode == keepEngine
        ) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(
                    engineMode = keepEngine,
                    shroudlyStrategy = preset,
                    shroudlyCustomStrategySpec = ""
                )
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    fun refreshShroudlyLearned() {
        runCatching { appContext.startService(Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_FETCH_SHROUDLY_LEARNED
        }) }
    }

    fun forgetShroudlyLearned(entry: ShroudlyLearnedEntry) {
        runCatching { appContext.startService(Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_FORGET_SHROUDLY_LEARNED
            putExtra(ArenaIpc.EXTRA_SHROUDLY_LEARNED_JSON, ArenaRepository.json.encodeToString(entry))
        }) }
    }

    fun applyShroudlyBlockCheck(state: ShroudlyBlockCheckState) {
        if (!state.completed || state.validityToken.isBlank() || state.recommendedC11Strategy.isBlank()) return
        runCatching { appContext.startService(Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_APPLY_SHROUDLY_BLOCKCHECK
            putExtra(ArenaIpc.EXTRA_BLOCKCHECK_TOKEN, state.validityToken)
            putExtra(ArenaIpc.EXTRA_BLOCKCHECK_MEASURED, state.recommendedC11Strategy)
            putExtra(ArenaIpc.EXTRA_BLOCKCHECK_EXPECTED_ENGINE, _store.value.settings.engineMode.name)
            putExtra(ArenaIpc.EXTRA_BLOCKCHECK_EXPECTED_CUSTOM, _store.value.settings.shroudlyCustomStrategySpec)
        }) }
    }

    fun startShroudlyBlockCheck(pack: ShroudlyBlockCheckPack = _store.value.settings.shroudlyBlockCheckPack, customHosts: String? = null) {
        if (_blockCheckState.value.running) return
        blockCheckCancelledUntilMs = 0L
        val request = ++blockCheckUiRequest
        if (_store.value.settings.shroudlyBlockCheckPack != pack) {
            updateSettings(markNeedsReconnect = false) { it.copy(shroudlyBlockCheckPack = pack) }
        }
        val hostCount = (customHosts ?: pack.hostsCsv).split(',').count { it.isNotBlank() }.coerceAtLeast(1)
        _blockCheckState.value = ShroudlyBlockCheckState(running = true, customTargets = customHosts != null, pack = pack, totalHosts = hostCount)
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_START_SHROUDLY_BLOCKCHECK
            putExtra(ArenaIpc.EXTRA_BLOCKCHECK_PACK, pack.name)
            if (customHosts != null) putExtra(ArenaIpc.EXTRA_BLOCKCHECK_CUSTOM_HOSTS, customHosts)
        }
        runCatching { appContext.startService(intent) }
        viewModelScope.launch {
            delay(18_000L)
            if (request == blockCheckUiRequest && _blockCheckState.value.running) {
                _blockCheckState.update { it.copy(running = false, error = "BlockCheck timed out") }
            }
        }
    }

    fun cancelShroudlyBlockCheck() {
        ++blockCheckUiRequest
        blockCheckCancelledUntilMs = System.currentTimeMillis() + 3_000L
        _blockCheckState.update { it.copy(running = false, completed = false, error = "cancelled") }
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_CANCEL_SHROUDLY_BLOCKCHECK
        }
        runCatching { appContext.startService(intent) }
    }

    fun selectShroudlyChainMode(mode: ShroudlyChainMode) {
        if (mode == ShroudlyChainMode.VLESS_WS) {
            selectEngineMode(CoreEngineMode.VLESS_ENGINE)
            return
        }
        val current = _store.value
        if (current.settings.shroudlyChainMode == mode &&
            current.settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT
        ) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(
                    engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    shroudlyChainMode = mode
                )
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    fun selectShroudlyPsiphonRegion(region: String) {
        val clean = region.trim().uppercase()
        val current = _store.value
        if (current.settings.shroudlyChainPsiphonRegion == clean) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting &&
            current.settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT &&
            current.settings.shroudlyChainMode == ShroudlyChainMode.PSIPHON
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(shroudlyChainPsiphonRegion = clean)
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    fun selectShroudlyGephRegion(region: String) {
        val clean = region.trim().uppercase()
        val current = _store.value
        if (current.settings.shroudlyChainGephRegion == clean) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting &&
            current.settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT &&
            (current.settings.shroudlyChainMode == ShroudlyChainMode.GEPH ||
                (current.settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART &&
                    current.settings.shroudlyDetourHelper == ShroudlyDetourHelper.GEPH_AUTO))
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(shroudlyChainGephRegion = clean)
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    fun selectShroudlyDetourHelper(helper: ShroudlyDetourHelper) {
        val current = _store.value
        if (current.settings.shroudlyDetourHelper == helper) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting &&
            current.settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT &&
            current.settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(shroudlyDetourHelper = helper)
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    private fun sendLiveShroudlyDomainAction(verb: String, target: String = "") {
        if (!_telemetry.value.phase.isActiveOrTransitioning) return
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_SHROUDLY_DOMAIN_ACTION
            putExtra(ArenaIpc.EXTRA_SHROUDLY_DOMAIN_VERB, verb)
            putExtra(ArenaIpc.EXTRA_SHROUDLY_DOMAIN_TARGET, target)
        }
        runCatching { appContext.startService(intent) }
    }

    fun toggleShroudlyDomainDetour(hostOrCidr: String, detour: Boolean) {
        val clean = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanDetourRules(hostOrCidr, limit = 1)
            .firstOrNull() ?: return
        val current = _store.value
        val curDetour = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanDetourRules(current.settings.shroudlyDetourDomains).toMutableList()
        val curUndetour = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanDetourRules(current.settings.shroudlyUndetourDomains).toMutableList()
        if (detour) {
            curUndetour.removeAll { it == clean }
            if (clean !in curDetour) curDetour.add(clean)
        } else {
            curDetour.removeAll { it == clean }
            if (clean !in curUndetour) curUndetour.add(clean)
        }
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(
                    shroudlyDetourDomains = curDetour.joinToString("\n"),
                    shroudlyUndetourDomains = curUndetour.joinToString("\n")
                )
            ),
            markNeedsReconnect = false,
            afterSaved = {
                sendLiveShroudlyDomainAction(if (detour) "DETOUR" else "UNDETOUR", clean)
            }
        )
    }

    fun toggleShroudlyDomainBlocked(host: String, blocked: Boolean) {
        val clean = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanRuleDomains(host, limit = 1)
            .firstOrNull() ?: return
        val current = _store.value
        val curBlocked = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanRuleDomains(current.settings.shroudlyBlockedDomains).toMutableList()
        if (blocked) {
            if (clean !in curBlocked) curBlocked.add(clean)
        } else {
            curBlocked.removeAll { it == clean }
        }
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(
                    shroudlyBlockedDomains = curBlocked.joinToString("\n")
                )
            ),
            markNeedsReconnect = false,
            afterSaved = {
                sendLiveShroudlyDomainAction(if (blocked) "BLOCK" else "UNBLOCK", clean)
            }
        )
    }

    fun toggleShroudlyDomainOnly(host: String, included: Boolean) {
        val clean = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanRuleDomains(host, limit = 1)
            .firstOrNull() ?: return
        val current = _store.value
        val curOnly = com.arena.vpn.shroudly.ShroudlyEngineSession.cleanRuleDomains(current.settings.shroudlyOnlyDomains).toMutableList()
        if (included) {
            if (clean !in curOnly) curOnly.add(clean)
        } else {
            curOnly.removeAll { it == clean }
        }
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(
                    shroudlyOnlyDomains = curOnly.joinToString("\n")
                )
            ),
            markNeedsReconnect = false,
            afterSaved = {
                sendLiveShroudlyDomainAction(if (included) "ONLY" else "UNONLY", clean)
            }
        )
    }

    fun setShroudlyOnlyMode(enabled: Boolean) {
        val current = _store.value
        if (current.settings.shroudlyOnlyModeEnabled == enabled) return
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(shroudlyOnlyModeEnabled = enabled)
            ),
            markNeedsReconnect = false,
            afterSaved = {
                sendLiveShroudlyDomainAction(if (enabled) "ONLY_MODE_ON" else "ONLY_MODE_OFF")
            }
        )
    }

    fun chainShroudlyExitNow(overrideMode: ShroudlyChainMode? = null) {
        _needsReconnectBanner.value = false
        val current = _store.value
        val targetMode = overrideMode
            ?: current.settings.shroudlyFallbackAction.targetChainModeOrNull()
            ?: ShroudlyChainMode.WARP
        val activeProf = ArenaRepository.resolveActiveProfile(current)
        val title = ChainTitles.modeTitle(
            mode = targetMode,
            psiphonRegion = current.settings.shroudlyChainPsiphonRegion,
            activeProfileName = activeProf.name,
            lang = current.settings.language,
            gephRegion = current.settings.shroudlyChainGephRegion
        )
        _telemetry.update { cur ->
            cur.copy(
                phase = TunnelPhase.RECONNECTING,
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = targetMode,
                shroudlyFrontEndActive = true,
                activeProfileId = "shroudly-chain-${targetMode.name.lowercase()}",
                activeProfileName = title,
                protocolSummary = "Shroudly ${targetMode.shortBadge}",
                shroudlyIpBlockService = "",
                shroudlyIpBlockEndpoint = "",
                lastError = ""
            )
        }
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(
                    engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    shroudlyChainMode = targetMode
                )
            ),
            markNeedsReconnect = false,
            afterSaved = {
                ArenaIpc.triggerChainShroudlyExit(appContext, targetMode)
            }
        )
    }

    fun switchToAetherTunnelNow() {
        _needsReconnectBanner.value = false
        val current = _store.value
        val active = ArenaRepository.resolveActiveProfile(current)
        _telemetry.update { cur ->
            cur.copy(
                phase = TunnelPhase.RECONNECTING,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                activeProfileId = active.id,
                activeProfileName = active.name,
                protocolSummary = active.summaryBadge(),
                shroudlyIpBlockService = "",
                shroudlyIpBlockEndpoint = "",
                lastError = ""
            )
        }
        persistStore(
            updated = current.copy(
                settings = current.settings.copy(engineMode = CoreEngineMode.AETHER_TUNNEL)
            ),
            markNeedsReconnect = false,
            afterSaved = {
                ArenaIpc.triggerSwitchToAetherTunnel(appContext)
            }
        )
    }

    fun refreshShroudlyAdBlock() {
        _adBlockBusy.value = true
        ArenaIpc.triggerRefreshShroudlyAdBlock(appContext)
    }

    fun resetProfileGateway(profileId: String) {
        val current = _store.value
        val target = current.profiles.firstOrNull { it.id == profileId } ?: return
        val cleared = target.clearSavedGateways()
        val nextProfiles = current.profiles.map { if (it.id == profileId) cleared else it }
        val isActiveAndRunning = profileId == current.activeProfileId &&
            _telemetry.value.phase.isConnectedOrConnecting
        val isFa = current.settings.language == AppLanguage.PERSIAN

        persistStore(
            updated = current.copy(profiles = nextProfiles),
            markNeedsReconnect = false,
            afterSaved = {
                val idDir = File(appContext.filesDir, "identities")
                File(idDir, "aether-wg-lastconn.toml").delete()
                File(idDir, "aether-masque-lastconn.toml").delete()
                emitMessage(
                    if (isFa) "گیت‌وی ذخیره‌شده پاک شد؛ اتصال بعدی اسکن تازه انجام می‌دهد"
                    else "Saved gateway cleared; next connect will scan a fresh edge"
                )
                if (isActiveAndRunning) {
                    reconnectActiveTunnel()
                }
            }
        )
    }

    fun updateActiveProfile(transform: (ArenaProfile) -> ArenaProfile) {
        val current = _store.value
        val active = ArenaRepository.resolveActiveProfile(current)
        val modified = transform(active)
        val newList = current.profiles.map { if (it.id == active.id) modified else it }
        persistStore(current.copy(profiles = newList))
    }

    fun quickSelectProtocol(protocol: AetherProtocol) {
        val current = _store.value
        val active = ArenaRepository.resolveActiveProfile(current)
        val modified = active.copy(protocol = protocol)
        val newList = current.profiles.map { if (it.id == active.id) modified else it }
        val shouldReconnect = _telemetry.value.phase.isConnectedOrConnecting
        // Selecting an explicit protocol chip disables Auto-Pilot override so the chosen transport runs directly
        persistStore(
            updated = current.copy(
                profiles = newList,
                settings = current.settings.copy(autoPilotEnabled = false)
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldReconnect) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    fun diagnoseNetworkNow() {
        if (_diagnosingNetwork.value) return
        _diagnosingNetwork.value = true
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_DIAGNOSE_NETWORK
        }
        runCatching { appContext.startService(intent) }
        viewModelScope.launch {
            delay(5_000L)
            _diagnosingNetwork.value = false
        }
    }

    fun startSmartNetworkScan(deepMode: Boolean, packMode: Boolean) {
        if (_smartScanState.value.running) return
        smartScanCancelledUntilMs = 0L
        _smartScanState.value = SmartNetworkScanState(
            running = true,
            completed = false,
            deepMode = deepMode,
            packMode = packMode,
            stageNum = 1,
            totalStages = 6,
            progressPercent = 4,
            stageLabelFa = "۱/۶ بررسی سلامت DNS و مسیر واقعی IPv6...",
            stageLabelEn = "1/6 Checking DNS integrity & native IPv6..."
        )
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_START_SMART_SCAN
            putExtra(ArenaIpc.EXTRA_SMART_SCAN_DEEP, deepMode)
            putExtra(ArenaIpc.EXTRA_SMART_SCAN_PACK, packMode)
        }
        runCatching { appContext.startService(intent) }.onFailure { err ->
            _smartScanState.value = SmartNetworkScanState(
                running = false,
                deepMode = deepMode,
                packMode = packMode,
                error = err.message ?: "Could not launch background scanner"
            )
        }
    }

    fun cancelSmartNetworkScan() {
        smartScanCancelledUntilMs = System.currentTimeMillis() + 3_000L
        _smartScanState.value = SmartNetworkScanState()
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_CANCEL_SMART_SCAN
        }
        runCatching { appContext.startService(intent) }
    }

    fun resetSmartScanState() {
        if (!_smartScanState.value.running) {
            _smartScanState.value = SmartNetworkScanState()
        }
    }

    fun applySmartGeneratedProfiles(
        generated: List<ArenaProfile>,
        connectNow: Boolean
    ) {
        if (generated.isEmpty()) return
        val current = _store.value
        val isFa = current.settings.language == AppLanguage.PERSIAN
        val fresh = generated.map { p ->
            p.copy(id = java.util.UUID.randomUUID().toString())
        }
        val primary = fresh.first()
        val alreadyRunning = _telemetry.value.phase.isActiveOrTransitioning

        if (connectNow) {
            markOptimisticConnecting(primary)
        }

        persistStore(
            updated = current.copy(
                activeProfileId = primary.id,
                profiles = fresh + current.profiles
            ),
            markNeedsReconnect = !connectNow,
            afterSaved = {
                val count = fresh.size
                emitMessage(
                    if (isFa) {
                        if (count == 1) "کانفیگ طلایی «${primary.name}» ساخته و فعال شد"
                        else "$count کانفیگ اختصاصی ساخته شد و «${primary.name}» فعال گردید"
                    } else {
                        if (count == 1) "Golden config '${primary.name}' created & selected"
                        else "$count tailored configs created; '${primary.name}' selected"
                    }
                )
                if (connectNow) {
                    if (alreadyRunning) {
                        ArenaIpc.triggerReconnect(appContext, primary.id, CoreEngineMode.AETHER_TUNNEL)
                    } else {
                        ArenaIpc.triggerConnect(appContext, primary.id, CoreEngineMode.AETHER_TUNNEL)
                    }
                }
            }
        )
        _smartScanState.value = SmartNetworkScanState()
    }

    fun clearNetworkCache() {
        NetworkCacheStore.clearAll(appContext)
        _networkCacheDb.value = NetworkCacheDatabase()
        if (_telemetry.value.phase.isActiveOrTransitioning) {
            val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                action = ArenaIpc.ACTION_CLEAR_NET_CACHE
            }
            runCatching { appContext.startService(intent) }
        } else {
            val isFa = _store.value.settings.language == AppLanguage.PERSIAN
            emitMessage(
                if (isFa) "حافظه هوشمند شبکه‌ها و IPهای ذخیره‌شده پاک‌سازی شد"
                else "Per-ISP endpoint cache cleared"
            )
        }
    }

    fun updateSettings(
        markNeedsReconnect: Boolean = true,
        transform: (GlobalSettings) -> GlobalSettings
    ) {
        val current = _store.value
        val oldSet = current.settings
        val newSet = transform(oldSet)
        val vlessTuningChanged =
            oldSet.vlessWarmPoolEnabled != newSet.vlessWarmPoolEnabled ||
                oldSet.vlessWsObfsPaddingEnabled != newSet.vlessWsObfsPaddingEnabled ||
                oldSet.vlessStaggeredRaceEnabled != newSet.vlessStaggeredRaceEnabled ||
                oldSet.vlessPersistentUdpEnabled != newSet.vlessPersistentUdpEnabled ||
                oldSet.vlessPreferIpv6 != newSet.vlessPreferIpv6 ||
                oldSet.shroudlyIpv4Only != newSet.shroudlyIpv4Only ||
                oldSet.wifiModemGuard != newSet.wifiModemGuard ||
                oldSet.smartNetworkSenseEnabled != newSet.smartNetworkSenseEnabled ||
                oldSet.globalIpFamilyPolicy != newSet.globalIpFamilyPolicy ||
                oldSet.routerSafeSensePolicy != newSet.routerSafeSensePolicy ||
                oldSet.shroudlyIpv4Pin != newSet.shroudlyIpv4Pin ||
                oldSet.vlessIpv6Pin != newSet.vlessIpv6Pin
        val shroudlyRulesChanged =
            oldSet.shroudlyUseDefaultSanctionedList != newSet.shroudlyUseDefaultSanctionedList ||
                oldSet.shroudlyDetourDomains != newSet.shroudlyDetourDomains ||
                oldSet.shroudlyUndetourDomains != newSet.shroudlyUndetourDomains ||
                oldSet.shroudlyBlockedDomains != newSet.shroudlyBlockedDomains ||
                oldSet.shroudlyOnlyModeEnabled != newSet.shroudlyOnlyModeEnabled ||
                oldSet.shroudlyOnlyDomains != newSet.shroudlyOnlyDomains
        persistStore(
            current.copy(settings = newSet),
            markNeedsReconnect = markNeedsReconnect && !shroudlyRulesChanged,
            afterSaved = {
                if (vlessTuningChanged && _telemetry.value.phase.isActiveOrTransitioning) {
                    val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                        action = ArenaIpc.ACTION_REFRESH_VLESS_TUNING
                    }
                    runCatching { appContext.startService(intent) }
                }
                if (shroudlyRulesChanged && _telemetry.value.phase.isActiveOrTransitioning) {
                    val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                        action = ArenaIpc.ACTION_SYNC_SHROUDLY_RULES
                    }
                    runCatching { appContext.startService(intent) }
                }
            }
        )
    }

    fun runSmartSenseNow() {
        if (_runningSmartSense.value) return
        ArenaFlightRecorder.recordUiAction("SmartSense", "RetestNow")
        _runningSmartSense.value = true
        if (_telemetry.value.phase.isActiveOrTransitioning) {
            val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                action = ArenaIpc.ACTION_RUN_SMART_SENSE
            }
            runCatching { appContext.startService(intent) }
            viewModelScope.launch {
                delay(4_000L)
                _runningSmartSense.value = false
            }
        } else {
            viewModelScope.launch(safeIo) {
                try {
                    val curNet = NetworkCacheStore.identifyPhysicalNetwork(appContext)
                    // A missing cache identity must not block a live IPv6 probe. Unknown links
                    // are probed but SmartNetworkSense deliberately does not persist their result.
                    val knownNetwork = NetworkCacheStore.isKnownNetworkHash(curNet.networkHash)
                    val sense = SmartNetworkSense.resolveOrProbe(
                        filesDir = appContext.filesDir,
                        identity = curNet,
                        forceRefresh = true
                    )
                    _currentSenseSnapshot.value = sense
                    if (knownNetwork) _networkCacheDb.value = NetworkCacheStore.load(appContext)
                    ArenaFlightRecorder.recordSenseVerdict(sense)
                    emitMessage(sense.detailedSummary(_store.value.settings.language))
                } finally {
                    _runningSmartSense.value = false
                }
            }
        }
    }

    fun resetSmartSenseToAuto() {
        ArenaFlightRecorder.recordUiAction("SmartSense", "ResetAllToAuto")
        val isFa = _store.value.settings.language == AppLanguage.PERSIAN
        updateSettings(markNeedsReconnect = false) { it.resetAllSenseToAuto() }
        emitMessage(
            if (isFa) "تمام سنجش‌های هوشمند به حالت خودکار (Auto-Sense) بازنشانی شد"
            else "All network sense controls reset to Auto-Sense"
        )
    }

    fun saveCreatedProfile(draft: ArenaProfile, activate: Boolean = true): ArenaProfile {
        val current = _store.value
        val cleanName = draft.name.trim().ifBlank {
            "Custom ${draft.summaryBadge()} #${current.profiles.size + 1}"
        }
        val finalized = draft.copy(
            id = draft.id.ifBlank { java.util.UUID.randomUUID().toString() },
            name = cleanName
        )
        val nextActiveId = if (activate) finalized.id else current.activeProfileId
        persistStore(
            updated = current.copy(
                activeProfileId = nextActiveId,
                profiles = current.profiles + finalized
            ),
            markNeedsReconnect = activate
        )
        return finalized
    }

    fun saveEditedProfile(updated: ArenaProfile): ArenaProfile {
        val current = _store.value
        val cleanName = updated.name.trim().ifBlank { "Profile ${updated.summaryBadge()}" }
        val finalized = updated.copy(name = cleanName)
        val exists = current.profiles.any { it.id == finalized.id }
        val nextProfiles = if (exists) {
            current.profiles.map { if (it.id == finalized.id) finalized else it }
        } else {
            current.profiles + finalized
        }
        val editedIsActive = finalized.id == current.activeProfileId
        persistStore(
            updated = current.copy(profiles = nextProfiles),
            markNeedsReconnect = editedIsActive
        )
        return finalized
    }

    fun duplicateProfile(profile: ArenaProfile) {
        val current = _store.value
        val copy = profile.copy(
            id = java.util.UUID.randomUUID().toString(),
            name = "${profile.name} (Copy)"
        )
        persistStore(
            current.copy(
                activeProfileId = copy.id,
                profiles = current.profiles + copy
            )
        )
    }

    fun deleteProfile(profileId: String) {
        val current = _store.value
        if (current.profiles.size <= 1) return
        val remaining = current.profiles.filterNot { it.id == profileId }
        val nextActive = if (current.activeProfileId == profileId) remaining.first().id else current.activeProfileId
        persistStore(current.copy(activeProfileId = nextActive, profiles = remaining))
    }

    fun selectVlessConnectionMode(mode: VlessConnectionMode) {
        val current = _store.value
        val curSet = current.settings
        if (curSet.engineMode == CoreEngineMode.VLESS_ENGINE && curSet.vlessConnectionMode == mode) return
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting
        persistStore(
            updated = current.copy(
                settings = curSet.copy(
                    engineMode = CoreEngineMode.VLESS_ENGINE,
                    vlessConnectionMode = mode,
                    vlessLabUseShroudly = mode.usesShroudly
                )
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    @Suppress("DEPRECATION")
    fun selectSavedVlessProfile(profileId: String) {
        val current = _store.value
        val curSet = current.settings
        val target = curSet.vlessSavedProfiles.firstOrNull { it.id == profileId } ?: return
        if (curSet.engineMode == CoreEngineMode.VLESS_ENGINE &&
            curSet.vlessActiveProfileId == target.id &&
            curSet.vlessLabUri == target.uri
        ) {
            return
        }
        val shouldSwitchNow = _telemetry.value.phase.isConnectedOrConnecting
        persistStore(
            updated = current.copy(
                settings = curSet.copy(
                    engineMode = CoreEngineMode.VLESS_ENGINE,
                    vlessActiveProfileId = target.id,
                    vlessLabUri = target.uri,
                    vlessLabCleanEndpoint = target.cleanEndpoint,
                    vlessLabTunnelCleanEndpoint = target.tunnelCleanEndpoint
                )
            ),
            markNeedsReconnect = false,
            afterSaved = if (shouldSwitchNow) {
                { reconnectActiveTunnel() }
            } else {
                null
            }
        )
    }

    @Suppress("DEPRECATION")
    fun deleteSavedVlessProfile(profileId: String) {
        val current = _store.value
        val curSet = current.settings
        val remaining = curSet.vlessSavedProfiles.filterNot { it.id == profileId }
        val nextActive = remaining.firstOrNull { it.id == curSet.vlessActiveProfileId } ?: remaining.firstOrNull()
        persistStore(
            updated = current.copy(
                settings = curSet.copy(
                    vlessSavedProfiles = remaining,
                    vlessActiveProfileId = nextActive?.id.orEmpty(),
                    vlessLabUri = nextActive?.uri.orEmpty(),
                    vlessLabCleanEndpoint = nextActive?.cleanEndpoint.orEmpty(),
                    vlessLabTunnelCleanEndpoint = nextActive?.tunnelCleanEndpoint.orEmpty()
                )
            ),
            markNeedsReconnect = _telemetry.value.phase.isConnectedOrConnecting && curSet.isVlessEngineSelected()
        )
    }

    @Suppress("DEPRECATION")
    fun saveVlessProfile(
        existingId: String?,
        customName: String,
        rawUri: String,
        directCleanEndpoint: String,
        tunnelCleanEndpoint: String,
        activateNow: Boolean = true
    ): Result<SavedVlessProfile> {
        val parsed = VlessWsConfig.parse(rawUri)
        parsed.onSuccess { cfg ->
            val current = _store.value
            val curSet = current.settings
            val finalName = customName.trim().ifBlank { cfg.remark }
            val existing = existingId?.let { targetId ->
                curSet.vlessSavedProfiles.firstOrNull { it.id == targetId }
            }
            val saved = SavedVlessProfile(
                id = existing?.id ?: "vless-${System.currentTimeMillis()}",
                name = finalName,
                uri = cfg.rawUri.trim(),
                cleanEndpoint = directCleanEndpoint.trim(),
                tunnelCleanEndpoint = tunnelCleanEndpoint.trim(),
                lastDirectRttMs = existing?.lastDirectRttMs ?: 0L,
                lastTunnelRttMs = existing?.lastTunnelRttMs ?: 0L,
                lastDirectScanEpochMs = existing?.lastDirectScanEpochMs ?: 0L,
                lastTunnelScanEpochMs = existing?.lastTunnelScanEpochMs ?: 0L
            )
            val nextList = if (existing != null) {
                curSet.vlessSavedProfiles.map { if (it.id == saved.id) saved else it }
            } else {
                listOf(saved) + curSet.vlessSavedProfiles
            }
            val makeActive = activateNow || curSet.vlessActiveProfileId == saved.id || curSet.vlessSavedProfiles.isEmpty()
            val shouldReconnect = makeActive && _telemetry.value.phase.isConnectedOrConnecting && curSet.isVlessEngineSelected()
            persistStore(
                updated = current.copy(
                    settings = curSet.copy(
                        vlessSavedProfiles = nextList,
                        vlessActiveProfileId = if (makeActive) saved.id else curSet.vlessActiveProfileId,
                        vlessLabUri = if (makeActive) saved.uri else curSet.vlessLabUri,
                        vlessLabCleanEndpoint = if (makeActive) saved.cleanEndpoint else curSet.vlessLabCleanEndpoint,
                        vlessLabTunnelCleanEndpoint = if (makeActive) saved.tunnelCleanEndpoint else curSet.vlessLabTunnelCleanEndpoint
                    )
                ),
                markNeedsReconnect = false,
                afterSaved = if (shouldReconnect) {
                    { reconnectActiveTunnel() }
                } else {
                    null
                }
            )
            return Result.success(saved)
        }
        return parsed.map { SavedVlessProfile(id = "vless-tmp", name = it.remark, uri = it.rawUri) }
    }

    fun mutateActiveVlessUri(
        isJvlessOverride: Boolean? = null,
        tlsRecordSplitOverride: com.arena.vpn.vless.TlsRecordSplitMode? = null,
        sniOverride: String? = null,
        wsHostOverride: String? = null,
        wsPathOverride: String? = null,
        allowInsecureOverride: Boolean? = null,
        remarkOverride: String? = null,
        serverAddressOverride: String? = null,
        serverPortOverride: Int? = null
    ): Result<String> {
        val current = _store.value
        val curSet = current.settings
        val activeSaved = curSet.vlessSavedProfiles.firstOrNull { it.id == curSet.vlessActiveProfileId }
        val sourceUri = curSet.effectiveVlessUri()
        val rebuilt = VlessWsConfig.rebuildUri(
            rawUri = sourceUri,
            isJvlessOverride = isJvlessOverride,
            tlsRecordSplitOverride = tlsRecordSplitOverride,
            sniOverride = sniOverride,
            wsHostOverride = wsHostOverride,
            wsPathOverride = wsPathOverride,
            allowInsecureOverride = allowInsecureOverride,
            remarkOverride = remarkOverride,
            serverAddressOverride = serverAddressOverride,
            serverPortOverride = serverPortOverride
        )
        rebuilt.onSuccess { newUri ->
            saveVlessProfile(
                existingId = activeSaved?.id,
                customName = remarkOverride?.trim()?.takeIf { it.isNotEmpty() } ?: activeSaved?.name.orEmpty(),
                rawUri = newUri,
                directCleanEndpoint = curSet.effectiveVlessCleanEndpoint(),
                tunnelCleanEndpoint = curSet.effectiveVlessTunnelCleanEndpoint(),
                activateNow = true
            )
        }
        return rebuilt
    }

    fun setWidgetProfileOverride(widgetId: Int, profileId: String?) {
        updateSettings(markNeedsReconnect = false) { cur ->
            val nextMap = LinkedHashMap(cur.widgetProfileOverrides)
            if (profileId.isNullOrBlank()) {
                nextMap.remove(widgetId)
            } else {
                nextMap[widgetId] = profileId
            }
            cur.copy(widgetProfileOverrides = nextMap)
        }
    }

    fun clearWidgetProfileOverrides() {
        val curSet = _store.value.settings
        if (curSet.widgetProfileOverrides.isEmpty()) return
        updateSettings(markNeedsReconnect = false) { cur ->
            cur.copy(widgetProfileOverrides = emptyMap())
        }
    }

    fun startVlessCleanScan(deepMode: Boolean = true) {
        if (_vlessCleanScanState.value.running) return
        vlessCleanScanCancelledUntilMs = 0L
        val reqSeq = ++vlessCleanScanRequestSeq
        _vlessCleanScanState.value = VlessCleanScanState(
            running = true,
            completed = false,
            deepMode = deepMode,
            viaTunnel = _store.value.settings.effectiveVlessConnectionMode().hasPreVlessTunnel
        )
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                if (reqSeq != vlessCleanScanRequestSeq || !_vlessCleanScanState.value.running) {
                    return@withLock
                }
                writeStoreMerged(_store.value, syncedStore)
                if (reqSeq != vlessCleanScanRequestSeq || !_vlessCleanScanState.value.running) {
                    return@withLock
                }
                val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                    action = ArenaIpc.ACTION_START_VLESS_CLEAN_SCAN
                    putExtra(ArenaIpc.EXTRA_VLESS_SCAN_DEEP, deepMode)
                }
                runCatching { appContext.startService(intent) }.onFailure { err ->
                    _vlessCleanScanState.update {
                        it.copy(running = false, completed = false, error = err.message ?: "Could not start Clean IP scan")
                    }
                }
            }
        }
    }

    fun cancelVlessCleanScan() {
        ++vlessCleanScanRequestSeq
        vlessCleanScanCancelledUntilMs = System.currentTimeMillis() + 3_000L
        _vlessCleanScanState.update {
            it.copy(running = false, completed = false, error = "cancelled")
        }
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_CANCEL_VLESS_CLEAN_SCAN
        }
        runCatching { appContext.startService(intent) }
    }

    fun applyVlessCleanEndpoint(endpoint: String, rttMs: Long = 0L, viaTunnel: Boolean = false) {
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                writeStoreMerged(_store.value, syncedStore)
                val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                    action = ArenaIpc.ACTION_APPLY_VLESS_CLEAN_IP
                    putExtra(ArenaIpc.EXTRA_VLESS_CLEAN_ENDPOINT, endpoint)
                    putExtra(ArenaIpc.EXTRA_VLESS_CLEAN_RTT_MS, rttMs)
                    putExtra(ArenaIpc.EXTRA_VLESS_VIA_TUNNEL, viaTunnel)
                }
                runCatching { appContext.startService(intent) }
            }
        }
    }

    fun syncVlessCleanPoolNow() {
        if (_syncingVlessPool.value) return
        _syncingVlessPool.value = true
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                writeStoreMerged(_store.value, syncedStore)
                val intent = Intent(appContext, ArenaVpnService::class.java).apply {
                    action = ArenaIpc.ACTION_SYNC_VLESS_CLEAN_POOL
                }
                runCatching { appContext.startService(intent) }.onFailure {
                    _syncingVlessPool.value = false
                }
            }
        }
    }

    fun updateVlessScannerPrefs(
        policy: VlessCleanScanPolicy = _store.value.settings.vlessScanPolicy,
        poolScope: VlessCleanPoolScope = _store.value.settings.vlessScanPoolScope,
        multiPort: Boolean = _store.value.settings.vlessScanMultiPort,
        customIps: String = _store.value.settings.vlessCustomCleanIps,
        cloudFeedEnabled: Boolean = _store.value.settings.vlessCloudFeedEnabled,
        cloudFeedUrl: String = _store.value.settings.vlessCloudFeedUrl
    ) {
        val current = _store.value
        val curSet = current.settings
        if (curSet.vlessScanPolicy == policy &&
            curSet.vlessScanPoolScope == poolScope &&
            curSet.vlessScanMultiPort == multiPort &&
            curSet.vlessCustomCleanIps == customIps &&
            curSet.vlessCloudFeedEnabled == cloudFeedEnabled &&
            curSet.vlessCloudFeedUrl == cloudFeedUrl
        ) return
        val updated = current.copy(
            settings = curSet.copy(
                vlessScanPolicy = policy,
                vlessScanPoolScope = poolScope,
                vlessScanMultiPort = multiPort,
                vlessCustomCleanIps = customIps,
                vlessCloudFeedEnabled = cloudFeedEnabled,
                vlessCloudFeedUrl = cloudFeedUrl
            )
        )
        val base = syncedStore
        _store.value = updated
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                if (!writeStoreMerged(updated, base)) onStoreWriteFailed(updated)
            }
        }
    }

    fun updateVlessLabSettings(
        uri: String = _store.value.settings.effectiveVlessUri(),
        cleanEndpoint: String = _store.value.settings.effectiveVlessCleanEndpoint(),
        connectionMode: VlessConnectionMode = _store.value.settings.effectiveVlessConnectionMode(),
        aetherHop: VlessAetherHop = _store.value.settings.vlessLabAetherHop,
        autoFallbackAether: Boolean = _store.value.settings.vlessLabAutoFallbackAether
    ) {
        val current = _store.value
        val curSet = current.settings
        if (curSet.effectiveVlessUri() == uri &&
            curSet.effectiveVlessCleanEndpoint() == cleanEndpoint &&
            curSet.vlessConnectionMode == connectionMode &&
            curSet.vlessLabAetherHop == aetherHop &&
            curSet.vlessLabAutoFallbackAether == autoFallbackAether
        ) return

        val markReconnect = _telemetry.value.phase.isConnectedOrConnecting && curSet.isVlessEngineSelected()

        val updatedProfiles = if (curSet.vlessActiveProfileId.isNotEmpty() &&
            curSet.vlessSavedProfiles.any { it.id == curSet.vlessActiveProfileId }
        ) {
            curSet.vlessSavedProfiles.map { prof ->
                if (prof.id == curSet.vlessActiveProfileId) {
                    val refreshedName = VlessWsConfig.parse(uri).getOrNull()?.remark ?: prof.name
                    prof.copy(name = refreshedName, uri = uri, cleanEndpoint = cleanEndpoint)
                } else {
                    prof
                }
            }
        } else {
            curSet.vlessSavedProfiles
        }

        val updated = current.copy(
            settings = curSet.copy(
                vlessConnectionMode = connectionMode,
                vlessSavedProfiles = updatedProfiles,
                vlessLabUri = uri,
                vlessLabCleanEndpoint = cleanEndpoint,
                vlessLabUseShroudly = connectionMode.usesShroudly,
                vlessLabAetherHop = aetherHop,
                vlessLabAutoFallbackAether = autoFallbackAether
            )
        )
        val base = syncedStore
        _store.value = updated
        if (markReconnect) {
            _needsReconnectBanner.value = true
        }
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                if (!writeStoreMerged(updated, base)) onStoreWriteFailed(updated)
            }
        }
    }

    fun tryImportVlessUriToLab(raw: String): Result<VlessWsConfig> {
        val parsed = VlessWsConfig.parse(raw)
        parsed.onSuccess { cfg ->
            val current = _store.value
            val curSet = current.settings
            val shouldReconnect = _telemetry.value.phase.isConnectedOrConnecting

            val existing = curSet.vlessSavedProfiles.firstOrNull { it.uri.trim() == cfg.rawUri.trim() }
            val savedItem = existing?.copy(name = cfg.remark) ?: SavedVlessProfile(
                id = "vless-${System.currentTimeMillis()}",
                name = cfg.remark,
                uri = cfg.rawUri.trim(),
                // A different origin starts with no scan result. Reusing the previous profile's
                // Clean IP can silently dial an unrelated route and poison its first connection.
                cleanEndpoint = "",
                tunnelCleanEndpoint = "",
                lastDirectRttMs = 0L,
                lastTunnelRttMs = 0L,
                lastDirectScanEpochMs = 0L,
                lastTunnelScanEpochMs = 0L
            )
            val nextList = if (existing != null) {
                curSet.vlessSavedProfiles.map { if (it.id == existing.id) savedItem else it }
            } else {
                listOf(savedItem) + curSet.vlessSavedProfiles
            }

            persistStore(
                updated = current.copy(
                    settings = curSet.copy(
                        engineMode = CoreEngineMode.VLESS_ENGINE,
                        vlessActiveProfileId = savedItem.id,
                        vlessSavedProfiles = nextList,
                        vlessLabUri = savedItem.uri,
                        vlessLabCleanEndpoint = savedItem.cleanEndpoint,
                        vlessLabTunnelCleanEndpoint = savedItem.tunnelCleanEndpoint
                    )
                ),
                markNeedsReconnect = false,
                afterSaved = if (shouldReconnect) {
                    { reconnectActiveTunnel() }
                } else {
                    null
                }
            )
        }
        return parsed
    }

    /**
     * Imports the profiles a verified subscription body carries and persists the result.
     *
     * Returns the ids that are now in the store, in payload order. A refresh passes the ids the
     * subscription imported last time, so a re-sync swaps its own profiles instead of appending a
     * duplicate set, and any profile the user created by hand survives untouched.
     */
    fun importSubscriptionProfiles(
        subscription: com.arena.vpn.data.ProfileSubscription,
        profileUris: List<String>
    ): List<String> {
        if (profileUris.isEmpty()) return emptyList()
        val current = _store.value
        val (nextStore, importedIds) = com.arena.vpn.data.SubscriptionUpdater.mergeIntoStore(
            store = current,
            subscription = subscription,
            profileUris = profileUris,
            replaceExisting = subscription.importedProfileIds
        )
        if (nextStore == current) return emptyList()
        persistStore(nextStore, markNeedsReconnect = false)
        return importedIds
    }

    /**
     * Removes the profiles a deleted subscription had imported. Ids the user never had are a
     * no-op, so a stale id list cannot delete anything else.
     */
    fun removeSubscriptionProfiles(importedIds: List<String>) {
        if (importedIds.isEmpty()) return
        val current = _store.value
        val next = com.arena.vpn.data.SubscriptionUpdater.removeImportedProfiles(current, importedIds)
        if (next == current) return
        persistStore(next, markNeedsReconnect = false)
    }

    fun importProfileFromText(raw: String, customName: String = ""): Result<ArenaProfile> {
        val res = AetherCommandBuilder.importProfileText(raw, customName)
        res.onSuccess { imported ->
            val current = _store.value
            persistStore(
                current.copy(
                    activeProfileId = imported.id,
                    profiles = listOf(imported) + current.profiles
                )
            )
        }
        return res
    }

    fun connectActiveEngine() {
        // MANUAL_ONLY policy with no saved Clean IP: offer an explicit "scan now?" choice
        // instead of silently falling back to the profile's own host. Every prompt path
        // resolves through the handlers below, so the connect flow is never left hanging.
        if (_store.value.settings.vlessCleanScanPromptNeeded()) {
            _showCleanScanPrompt.value = true
            return
        }
        proceedConnectActiveEngine()
    }

    private fun proceedConnectActiveEngine() {
        markOptimisticConnecting()
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                val cur = _store.value
                ArenaIpc.triggerConnect(
                    context = appContext,
                    explicitProfileId = null,
                    explicitEngineMode = cur.settings.engineMode
                )
            }
        }
    }

    /** Back/outside dismiss: drop the offer without connecting. */
    fun dismissCleanScanPrompt() {
        _showCleanScanPrompt.value = false
    }

    /** User picked "Connect without scan": proceed with the profile host as-is. */
    fun cleanScanPromptConnectWithoutScan() {
        _showCleanScanPrompt.value = false
        proceedConnectActiveEngine()
    }

    /** User picked "Scan now": start the quick Clean-IP scan (UI also opens the scanner). */
    fun cleanScanPromptScanNow() {
        _showCleanScanPrompt.value = false
        startVlessCleanScan(deepMode = false)
    }

    /** One-time welcome sheet: mark the intro seen (language may have been picked on it). */
    fun completeOnboarding() {
        updateSettings(markNeedsReconnect = false) { it.copy(onboardingDone = true) }
    }

    fun disconnectActiveEngine() {
        markOptimisticDisconnecting()
        disconnectWatchdogJob?.cancel()
        disconnectWatchdogJob = viewModelScope.launch(safeIo) {
            val dispatched = ArenaIpc.triggerDisconnect(appContext)
            if (!dispatched) {
                _telemetry.update { cur ->
                    if (cur.phase == TunnelPhase.DISCONNECTING) {
                        RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED)
                    } else {
                        cur
                    }
                }
                return@launch
            }
            delay(2_800L)
            if (_telemetry.value.phase == TunnelPhase.DISCONNECTING) {
                val disk = ArenaRepository.loadRuntime(appContext)
                if (disk.phase == TunnelPhase.DISCONNECTED || !ArenaRepository.isVpnProcessRunning(appContext)) {
                    _telemetry.value = RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED)
                }
            }
        }
    }

    fun reconnectActiveTunnel() {
        _needsReconnectBanner.value = false
        val st = _store.value.settings
        val isVless = st.isVlessEngineSelected()
        val isShroudly = !isVless && st.engineMode == CoreEngineMode.SHROUDLY_DIRECT
        val isFa = st.language == AppLanguage.PERSIAN
        val active = activeProfile()
        _telemetry.update { cur ->
            cur.copy(
                phase = TunnelPhase.RECONNECTING,
                engineMode = if (isVless) CoreEngineMode.VLESS_ENGINE else st.engineMode,
                shroudlyChainMode = st.shroudlyChainMode,
                activeProfileId = when {
                    isVless -> "vless-${st.effectiveVlessConnectionMode().name.lowercase()}"
                    isShroudly -> "shroudly-direct"
                    else -> active.id
                },
                activeProfileName = when {
                    isVless -> st.effectiveVlessConnectionMode().shortBadge
                    isShroudly -> if (isFa) "سپر مستقیم Shroudly (بدون سرور)" else "Shroudly Direct Anti-DPI"
                    else -> active.name
                },
                protocolSummary = when {
                    isVless -> st.effectiveVlessConnectionMode().shortBadge
                    isShroudly -> "Shroudly • ${ShroudlyNativePresets.badgeFor(st.shroudlyCustomStrategySpec, st.shroudlyStrategy.badge)}"
                    else -> active.summaryBadge()
                },
                lastError = ""
            )
        }
        viewModelScope.launch(safeIo) {
            storeWriteMutex.withLock {
                val cur = _store.value
                ArenaIpc.triggerReconnect(
                    context = appContext,
                    explicitProfileId = null,
                    explicitEngineMode = cur.settings.engineMode
                )
            }
        }
    }

    fun probeExitLatency() {
        if (!_telemetry.value.phase.isActiveOrTransitioning) return
        _probingExit.value = true
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_PROBE_EXIT
        }
        runCatching { appContext.startService(intent) }
        viewModelScope.launch {
            delay(10_000L)
            _probingExit.value = false
        }
    }

    fun runTunnelLeakTest() {
        if (_telemetry.value.phase != TunnelPhase.CONNECTED) {
            val isFa = _store.value.settings.language == AppLanguage.PERSIAN
            emitMessage(
                if (isFa) "ابتدا به تونل متصل شوید تا تست امنیت و عدم نشت اجرا شود"
                else "Connect the tunnel first to run the leak self-test"
            )
            return
        }
        _testingLeaks.value = true
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_RUN_LEAK_TEST
        }
        runCatching { appContext.startService(intent) }
        viewModelScope.launch {
            delay(8_500L)
            _testingLeaks.value = false
        }
    }

    fun fetchLogsOnce(fullSnapshot: Boolean = false) {
        if (!ArenaRepository.isVpnProcessRunning(appContext)) return
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_FETCH_LOGS
            putExtra(ArenaIpc.EXTRA_SINCE_SEQ, if (fullSnapshot) 0L else lastLogSeq)
            putExtra(ArenaIpc.EXTRA_MAX_LEVEL, 5)
        }
        runCatching { appContext.startService(intent) }
    }

    fun buildSmartDiagnosticsReport(
        issueCategory: BugIssueCategory? = null,
        userNote: String = ""
    ): String {
        val storeSnap = _store.value
        val tel = _telemetry.value
        val sense = tel.networkSense ?: _currentSenseSnapshot.value
        val isWifiNow = sense?.isWifi ?: runCatching { NetworkCacheStore.isPhysicalWifiActive(appContext) }.getOrDefault(false)
        val (effectiveStoreSnap, _) = SmartNetworkSense.applyToStore(storeSnap, sense, isWifiNow)
        val settings = effectiveStoreSnap.settings
        val activeProf = ArenaRepository.resolveActiveProfile(effectiveStoreSnap)

        val (_, uiLogs) = LogBuffer.snapshotSince(0L)
        val mergedLogs: List<CoreLogItem> = (_logs.value + uiLogs)
            .distinctBy { item -> "${item.tsMs}:${item.message}" }
            .sortedWith(compareBy<CoreLogItem> { it.tsMs }.thenBy { it.seq })

        val lastCrash = runCatching {
            val crashFile = File(appContext.filesDir, LogBuffer.LAST_CRASH_FILE)
            if (crashFile.exists() && crashFile.isFile) crashFile.readText().take(4_096) else ""
        }.getOrDefault("")

        val metadata = linkedMapOf(
            "app_version" to BuildConfig.VERSION_NAME,
            "version_code" to BuildConfig.VERSION_CODE.toString(),
            "git_commit" to BuildConfig.GIT_COMMIT,
            "build_time" to BuildConfig.BUILD_TIME_UTC,
            "android" to "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
            "supported_abis" to Build.SUPPORTED_ABIS.joinToString(","),
            "tunnel_phase" to tel.phase.name,
            "engine" to tel.engineMode.name,
            "vpn_mode" to tel.vpnMode.name,
            "stage_label" to tel.autoPilotStageLabel,
            "uptime_secs" to tel.uptimeSecs.toString(),
            "rx_tx_bytes" to "${tel.downBytes}/${tel.upBytes}",
            "leak_verdict" to (tel.leakReport?.verdict?.name ?: "NOT_RUN"),
            "auto_recoveries" to tel.autoRecoveriesCount.toString(),
            "last_error" to tel.lastError
        )

        val effectiveConfig = ArenaFlightRecorder.buildEffectiveConfigSnapshot(
            settings = settings,
            activeProfile = activeProf,
            privateDnsActive = _privateDnsHost.value.isNotBlank(),
            batteryUnrestricted = _batteryOptStatus.value.isUnrestricted
        )

        return ArenaDiagnostics.buildReportV2(
            metadata = metadata,
            logs = mergedLogs,
            breadcrumbs = ArenaFlightRecorder.snapshot(),
            effectiveConfig = effectiveConfig,
            sense = sense,
            issueCategory = issueCategory,
            userNote = userNote,
            lastCrashRaw = lastCrash
        )
    }

    fun startLogStream() {
        if (logPollingJob?.isActive == true) return
        logPollingJob = viewModelScope.launch {
            while (isActive) {
                if (_telemetry.value.phase != TunnelPhase.DISCONNECTED || lastLogSeq == 0L) {
                    fetchLogsOnce()
                }
                delay(1200L)
            }
        }
    }

    fun stopLogStream() {
        logPollingJob?.cancel()
        logPollingJob = null
    }

    fun clearLogs() {
        _logs.value = emptyList()
        lastLogSeq = 0L
        ArenaFlightRecorder.clear()
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_CLEAR_LOGS
        }
        runCatching { appContext.startService(intent) }
    }

    fun registerIdentity(which: String) {
        _ztBusy.value = true
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_REGISTER_IDENTITY
            putExtra(ArenaIpc.EXTRA_REGISTER_WHICH, which)
        }
        runCatching { appContext.startService(intent) }
    }

    fun wipeSavedIdentities() {
        viewModelScope.launch(Dispatchers.IO) {
            val idDir = File(appContext.filesDir, "identities")
            idDir.listFiles()?.forEach { it.delete() }
            refreshIdentityFiles()
            emitMessage("Saved WARP/MASQUE identities cleared; fresh ones will be registered on next connect")
        }
    }

    fun requestZeroTrustEmailCode(team: String, email: String) {
        _ztBusy.value = true
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_ZT_REQUEST_CODE
            putExtra(ArenaIpc.EXTRA_ZT_TEAM, team)
            putExtra(ArenaIpc.EXTRA_ZT_EMAIL, email)
        }
        runCatching { appContext.startService(intent) }
    }

    fun submitZeroTrustEmailCode(code: String) {
        val sid = _ztSessionId.value
        if (sid <= 0L) return
        _ztBusy.value = true
        val intent = Intent(appContext, ArenaVpnService::class.java).apply {
            action = ArenaIpc.ACTION_ZT_SUBMIT_CODE
            putExtra(ArenaIpc.EXTRA_ZT_SESSION, sid)
            putExtra(ArenaIpc.EXTRA_ZT_CODE, code)
        }
        runCatching { appContext.startService(intent) }
    }

    fun previewCliForProfile(profile: ArenaProfile): String {
        val rawStore = _store.value
        val sense = _telemetry.value.networkSense ?: _currentSenseSnapshot.value
        val isWifiNow = sense?.isWifi ?: runCatching { NetworkCacheStore.isPhysicalWifiActive(appContext) }.getOrDefault(false)
        val (s, senseResolved) = SmartNetworkSense.applyToStore(rawStore, sense, isWifiNow)
        val effectiveProfile = SmartNetworkSense.resolveProfile(profile, rawStore.settings, senseResolved)
        if (s.settings.isVlessEngineSelected()) {
            val st = s.settings
            val mode = st.effectiveVlessConnectionMode()
            val cleanEp = st.effectiveVlessCleanEndpointForContext(mode.hasPreVlessTunnel)
            val parsed = VlessWsConfig.parse(st.effectiveVlessUri()).getOrNull()
            val host = if (st.allowLanShare) "0.0.0.0" else "127.0.0.1"
            val parts = buildList {
                add("vless-ws")
                add("--listen $host:${st.socksPort}")
                add("--mode ${mode.name.lowercase()}")
                if (parsed != null) {
                    add("--server ${parsed.serverAddress}:${parsed.serverPort}")
                    add("--sni \"${parsed.effectiveSni()}\"")
                    add("--path \"${parsed.wsPath}\"")
                }
                if (cleanEp.isNotBlank()) add("--clean-endpoint \"$cleanEp\"")
                if (mode.usesAether) add("--aether-hop ${st.vlessLabAetherHop.name.lowercase()}")
                if (st.vlessCloudFeedEnabled) add("--cloud-pool 6h+fallback")
                if (st.vlessWarmPoolEnabled) add("--warm-pool 0rtt-adaptive")
                if (st.vlessWsObfsPaddingEnabled) add("--ws-obfs pad+burst-slice")
                if (st.vlessStaggeredRaceEnabled) add("--staggered-race")
                if (st.vlessPersistentUdpEnabled) add("--persistent-udp-v2")
            }
            val note = if (st.language == AppLanguage.PERSIAN) "طرح تنظیمات VLESS؛ فرمان زنده یا قابل اجرا نیست"
                else "VLESS configuration sketch; not a live or executable command"
            return note + "\n" + parts.joinToString(" ")
        }
        if (s.settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT) {
            return com.arena.vpn.service.ShroudlyChainPlanner.configurationPreview(s.settings, effectiveProfile)
        }
        if (effectiveProfile.protocol == AetherProtocol.GEPH_ONLY) {
            val st = s.settings
            val host = if (st.allowLanShare) "0.0.0.0" else "127.0.0.1"
            val targetPort = if (st.vpnMode == VpnRunMode.TUN_VPN && !st.allowLanShare) st.gephBindPort else st.socksPort
            val upstreamPort = effectiveProfile.upstreamProxy.trim()
                .substringAfterLast(':', "").substringBefore('/').toIntOrNull()
                ?.takeIf { it in 1..65535 } ?: 0
            val gephParts = GephRelaySession.buildCliArgs(
                binaryPath = "geph5-relay",
                socks5Listen = "$host:$targetPort",
                httpListen = if (st.httpProxyEnabled && st.httpProxyPort > 0) "$host:${st.httpProxyPort}" else "",
                stateDirPath = File(appContext.filesDir, "geph5").absolutePath,
                region = effectiveProfile.gephRegion,
                directExit = effectiveProfile.gephDirectExit,
                upstreamSocksPort = upstreamPort,
                forceTcpBridges = effectiveProfile.gephForceTcpBridges,
                wifiModemGuard = senseResolved.wifiModemGuardEffective
            )
            val note = if (st.language == AppLanguage.PERSIAN)
                "پیش‌نمایش مؤثر Geph5 (با اعمال حسگر هوشمند خط)؛ پورت و مسیر نهایی در اجرا تعیین می‌شود\n"
            else
                "Effective Geph5 preview (with Auto-Sense applied); runtime port and front-end selection may differ\n"
            return note + gephParts.joinToString(" ")
        }
        val plan = AetherCommandBuilder.build(
            profile = effectiveProfile,
            settings = s.settings,
            filesDir = appContext.filesDir,
            nativeLibDir = appContext.applicationInfo.nativeLibraryDir,
            writeSideEffects = false,
            wifiModemGuard = senseResolved.wifiModemGuardEffective
        )
        val note = if (s.settings.language == AppLanguage.PERSIAN)
            "پیش‌نمایش تنظیمات Aether؛ پورت، front-end و انتخاب fallback در اجرا ممکن است تغییر کند\n"
            else "Aether settings preview; runtime ports, front-end and fallback selection may differ\n"
        return note + "aether " + plan.cliArgs.joinToString(" ") { arg ->
            if (arg.contains(' ') || arg.contains(';')) "\"$arg\"" else arg
        }
    }

    fun previewEffectiveCli(): String = previewCliForProfile(activeProfile())

    fun loadInstalledAppsIfNeeded() {
        if (_installedApps.value.isNotEmpty() || _appsLoading.value) return
        _appsLoading.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val pm = appContext.packageManager
            val myPkg = appContext.packageName
            fun toItem(appInfo: ApplicationInfo): InstalledAppItem {
                val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(appInfo.packageName)
                val isSys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                return InstalledAppItem(
                    packageName = appInfo.packageName,
                    label = label,
                    isSystemApp = isSys
                )
            }

            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { toItem(it) }
            // ADR-04: without QUERY_ALL_PACKAGES the call above is filtered by the platform and
            // returns almost nothing, so the launcher query is what keeps this screen usable.
            // With the permission, it adds only packages already listed; InstalledAppsPolicy
            // unions the two and keeps the platform's own system-app verdict.
            val launchable = runCatching {
                val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                pm.queryIntentActivities(intent, 0)
                    .mapNotNull { it.activityInfo?.applicationInfo }
                    .distinctBy { it.packageName }
                    .map { toItem(it) }
            }.getOrDefault(emptyList())
            val items = InstalledAppsPolicy.merge(installed, launchable, myPkg)
            _installedApps.value = items
            _appsLoading.value = false
        }
    }

    fun checkForAppUpdate() {
        if (_updateState.value.checking) return
        val rawRepo = _store.value.settings.updateRepoSlug.trim()
            .ifBlank { BuildConfig.GITHUB_REPO }
            .removePrefix("https://github.com/")
            .removePrefix("http://github.com/")
            .trim('/')
        val releasePage = "https://github.com/$rawRepo/releases/tag/arena-latest"
        val supportedAbis = Build.SUPPORTED_ABIS.toList().ifEmpty { listOf("arm64-v8a") }
        val preferredAbi = supportedAbis.first()
        val directFallbackApk = "https://github.com/$rawRepo/releases/download/arena-latest/Arena-$preferredAbi-release.apk"
        val manifestUrl = "https://github.com/$rawRepo/releases/download/arena-latest/arena-update.json"
        val apiUrl = "https://api.github.com/repos/$rawRepo/releases/tags/arena-latest"
        val userAgent = "ArenaVPN/${BuildConfig.VERSION_NAME}"

        _updateState.value = AppUpdateState(
            checking = true,
            releasePageUrl = releasePage,
            downloadUrl = directFallbackApk
        )

        viewModelScope.launch(safeIo) {
            val cacheFile = File(getApplication<Application>().filesDir, AppUpdateParser.RELEASE_CACHE_FILENAME)
            runCatching {
                val apiAttempt = runCatching {
                    fetchUpdateResource(
                        urlStr = apiUrl,
                        userAgent = userAgent,
                        acceptHeader = "application/vnd.github+json"
                    )
                }

                val apiResp = apiAttempt.getOrNull()
                if (apiResp != null && apiResp.statusCode in 200..299) {
                    val parsed = AppUpdateParser.parseGithubReleaseUpdate(
                        body = apiResp.body,
                        supportedAbis = supportedAbis,
                        currentVersionCode = BuildConfig.VERSION_CODE,
                        currentCommit = BuildConfig.GIT_COMMIT,
                        releasePageUrl = releasePage,
                        fallbackDownloadUrl = directFallbackApk
                    )
                    AppUpdateParser.saveCachedReleaseState(cacheFile, parsed)
                    _updateState.value = parsed
                    return@launch
                }

                // Fallback to static `arena-update.json` asset (immune to `api.github.com` 60 req/hr IP rate limit!)
                val manifestAttempt = runCatching {
                    fetchUpdateResource(
                        urlStr = manifestUrl,
                        userAgent = userAgent,
                        acceptHeader = "application/json"
                    )
                }
                val manifestResp = manifestAttempt.getOrNull()
                if (manifestResp != null && manifestResp.statusCode in 200..299) {
                    val parsed = AppUpdateParser.parseArenaManifestUpdate(
                        body = manifestResp.body,
                        supportedAbis = supportedAbis,
                        currentVersionCode = BuildConfig.VERSION_CODE,
                        currentCommit = BuildConfig.GIT_COMMIT,
                        releasePageUrl = releasePage,
                        fallbackDownloadUrl = directFallbackApk
                    )
                    AppUpdateParser.saveCachedReleaseState(cacheFile, parsed)
                    _updateState.value = parsed
                    return@launch
                }

                // LN-18: If `github.com/.../releases/download/...` SNI was filtered, also try cached Asset ID API URL
                val cachedState = AppUpdateParser.loadCachedReleaseState(
                    cacheFile = cacheFile,
                    currentVersionCode = BuildConfig.VERSION_CODE,
                    currentCommit = BuildConfig.GIT_COMMIT
                )

                val rateLimited = apiResp != null && AppUpdateParser.isRateLimitedResponse(
                    statusCode = apiResp.statusCode,
                    headersLower = apiResp.headersLower,
                    body = apiResp.body
                )
                val code = apiResp?.statusCode ?: manifestResp?.statusCode ?: 0
                if (rateLimited) {
                    _updateState.value = (cachedState ?: AppUpdateState()).copy(
                        checking = false,
                        checkedOnce = true,
                        privateOrManualOnly = false,
                        downloadUrl = cachedState?.downloadUrl?.ifBlank { directFallbackApk } ?: directFallbackApk,
                        releasePageUrl = releasePage,
                        statusFa = "سقف موقت درخواست API گیت‌هاب روی IP مشترک پر شده است؛ با دکمه زیر مستقیماً آخرین APK را دریافت کنید.",
                        statusEn = "GitHub API rate limit reached on shared IP; use the direct download button below."
                    )
                    return@launch
                }
                if (code == 401 || code == 404 || code == 403) {
                    _updateState.value = AppUpdateState(
                        checking = false,
                        checkedOnce = true,
                        privateOrManualOnly = true,
                        downloadUrl = directFallbackApk,
                        releasePageUrl = releasePage,
                        statusFa = "ریپازیتوری $rawRepo خصوصی است یا نسخه arena-latest هنوز منتشر نشده؛ صفحه Releases را باز کنید.",
                        statusEn = "Repository $rawRepo is private or release 'arena-latest' was not found; open Releases below."
                    )
                    return@launch
                }
                val lastErr = apiAttempt.exceptionOrNull()
                    ?: manifestAttempt.exceptionOrNull()
                    ?: IllegalStateException("HTTP $code")
                throw lastErr
            }.onFailure { err ->
                val cachedState = AppUpdateParser.loadCachedReleaseState(
                    cacheFile = cacheFile,
                    currentVersionCode = BuildConfig.VERSION_CODE,
                    currentCommit = BuildConfig.GIT_COMMIT
                )
                _updateState.value = (cachedState ?: AppUpdateState()).copy(
                    checking = false,
                    checkedOnce = true,
                    downloadUrl = cachedState?.downloadUrl?.ifBlank { directFallbackApk } ?: directFallbackApk,
                    releasePageUrl = releasePage,
                    statusFa = "خطا در بررسی آپدیت (${err.message ?: "عدم دسترسی به گیت‌هاب"})",
                    statusEn = "Update check failed (${err.message ?: "network error"})"
                )
            }
        }
    }

    /**
     * Rejects anything that is not plain HTTPS. The URL is built from `settings.updateRepoSlug`,
     * which the user can edit, and the response decides what the app offers to download, so a
     * `file:`/`http:`/`ftp:` slug must not become a fetch target (`BUG-2026-261`).
     */
    private fun requireHttps(urlStr: String): URL {
        val url = URL(urlStr)
        require(url.protocol.equals("https", ignoreCase = true)) {
            "Update fetch refused non-HTTPS URL: ${url.protocol}"
        }
        return url
    }

    private fun fetchUpdateResource(
        urlStr: String,
        userAgent: String,
        acceptHeader: String,
        redirectHops: Int = 0
    ): VlessWsEngineSession.Companion.AntiDpiHttpResponse {
        requireHttps(urlStr)
        require(redirectHops <= 5) { "Updater exceeded the maximum of five HTTPS redirects" }
        val tel = _telemetry.value
        val settings = _store.value.settings
        val proxies = AppUpdateParser.buildUpdaterProxies(tel, settings)

        var lastNetworkErr: Throwable? = null
        for (proxy in proxies) {
            try {
                val conn = (requireHttps(urlStr).openConnection(proxy) as HttpURLConnection).apply {
                    // Redirects are followed by hand below: the default follows into `http:` and
                    // into another host without any check, and the final body is what the update
                    // decision is made from (`BUG-2026-261`).
                    instanceFollowRedirects = false
                    requestMethod = "GET"
                    connectTimeout = 8_500
                    readTimeout = 8_500
                    setRequestProperty("Accept", acceptHeader)
                    setRequestProperty("User-Agent", userAgent)
                }
                try {
                    val code = conn.responseCode
                    if (code in 300..399) {
                        val next = conn.getHeaderField("Location").orEmpty()
                        require(next.isNotBlank()) { "redirect $code without a Location header" }
                        val target = requireHttps(URL(URL(urlStr), next).toString())
                        conn.disconnect()
                        return fetchUpdateResource(
                            target.toString(), userAgent, acceptHeader, redirectHops + 1
                        )
                    }
                    val hdrs = LinkedHashMap<String, String>()
                    for ((k, vals) in conn.headerFields) {
                        if (k != null && !vals.isNullOrEmpty()) {
                            hdrs[k.lowercase()] = vals.joinToString(",")
                        }
                    }
                    val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                    val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                    return VlessWsEngineSession.Companion.AntiDpiHttpResponse(
                        statusCode = code,
                        headersLower = hdrs,
                        body = body
                    )
                } finally {
                    conn.disconnect()
                }
            } catch (t: Throwable) {
                lastNetworkErr = t
            }
        }

        // Anti-DPI fallback when disconnected or when direct Java TLS/DNS is poisoned or reset by ISP DPI
        return try {
            VlessWsEngineSession.fetchHttpsTextAntiDpi(
                urlStr = urlStr,
                userAgent = userAgent,
                acceptHeader = acceptHeader,
                timeoutMs = 8_500
            )
        } catch (antiDpiErr: Throwable) {
            throw (lastNetworkErr ?: antiDpiErr)
        }
    }

    private fun parseIncomingLogs(rawJson: String) {
        val obj = runCatching { Json.parseToJsonElement(rawJson).jsonObject }.getOrNull() ?: return
        val latest = obj["latest_seq"]?.jsonPrimitive?.longOrNull ?: lastLogSeq
        val arr = obj["entries"]?.jsonArray ?: return
        if (arr.isEmpty()) return

        val incoming = arr.mapNotNull { elem ->
            val o = elem.jsonObject
            val seq = o["seq"]?.jsonPrimitive?.longOrNull ?: return@mapNotNull null
            val ts = o["ts_ms"]?.jsonPrimitive?.longOrNull ?: 0L
            val lvl = o["level"]?.jsonPrimitive?.contentOrNull ?: "INFO"
            val msg = o["message"]?.jsonPrimitive?.contentOrNull ?: ""
            CoreLogItem(seq = seq, tsMs = ts, level = lvl, message = msg)
        }
        val boot = obj["boot"]?.jsonPrimitive?.contentOrNull
        val merged = LogStreamMerger.merge(
            current = _logs.value,
            incoming = incoming,
            latestSeq = latest,
            boot = boot,
            lastBoot = lastLogBoot,
            lastSeq = lastLogSeq
        )
        lastLogBoot = boot ?: lastLogBoot
        lastLogSeq = merged.lastSeq
        _logs.value = merged.logs
    }

    companion object {
        internal const val OPTIMISTIC_CONNECT_GRACE_MS = 4_500L

        /**
         * Guards optimistic `STARTING` telemetry against `MainActivity.onResume()` disk refresh
         * immediately after `vpnConsentLauncher` returns `RESULT_OK` (while `:vpn` is still
         * cold-booting and has not written `arena_runtime_v1.json` yet), while healing any stale
         * `DISCONNECTING` state to `DISCONNECTED` once disk runtime is `DISCONNECTED`.
         */
        internal fun reconcileUiTelemetryOnRefresh(
            currentUi: RuntimeTelemetry,
            diskRuntime: RuntimeTelemetry,
            lastOptimisticConnectMs: Long,
            nowMs: Long
        ): RuntimeTelemetry {
            if (diskRuntime.phase == TunnelPhase.DISCONNECTED &&
                currentUi.phase == TunnelPhase.STARTING &&
                lastOptimisticConnectMs > 0L &&
                (nowMs - lastOptimisticConnectMs) in 0L..OPTIMISTIC_CONNECT_GRACE_MS
            ) {
                return currentUi
            }
            return diskRuntime
        }
    }
}

/**
 * Folds one log payload into what the console already shows.
 *
 * The counters that number log lines are per `:vpn` process — `unifiedLogSeq`
 * starts at 0, and `LogBuffer`'s at 500_000, every time that process is
 * started, which happens on every disconnect. The console lives in the app
 * process and keeps its list across those restarts, so matching lines by `seq`
 * alone silently dropped everything a *new* service produced: its numbers were
 * ones the console had already stored. That is why, after the first run, no
 * Shroudly line appeared again (docs/08 §27).
 *
 * So each payload names the process that produced it. A different name means a
 * new service: the console starts over from its lines, which is what a live
 * tail is for, and the numbers are compared only within one process.
 * `boot == null` (a payload from an older build) keeps the old behaviour.
 */
internal object LogStreamMerger {
    data class Merged(val logs: List<CoreLogItem>, val lastSeq: Long)

    fun merge(
        current: List<CoreLogItem>,
        incoming: List<CoreLogItem>,
        latestSeq: Long,
        boot: String?,
        lastBoot: String?,
        lastSeq: Long,
        max: Int = 1000
    ): Merged {
        val restarted = boot != null && lastBoot != null && boot != lastBoot
        val base = if (restarted) emptyList() else current
        val floor = if (restarted) 0L else lastSeq
        val merged = (base + incoming).distinctBy { it.seq }
        val capped = if (merged.size > max) merged.takeLast(max) else merged
        return Merged(capped, maxOf(floor, latestSeq))
    }
}

internal object AppUpdateParser {
    const val RELEASE_CACHE_FILENAME = "arena_cached_release_v1.json"
    const val OCTET_STREAM_ACCEPT = "application/octet-stream"

    data class ApkDownloadEndpoint(
        val url: String,
        val acceptHeader: String,
        val viaApiAssetId: Boolean
    )

    private val META_COMMENT_RE = Regex(
        """<!--\s*arena-meta:\s*version_code=(\d+)\s+version_name=([^\s]+)\s+commit=([^\s]+)(?:\s+native=([^\s-]+(?:-[^\s]+)*))?\s*-->"""
    )
    private val REPO_SLUG_FROM_URL_RE = Regex(
        """https?://(?:api\.)?github\.com/(?:repos/)?([^/\s]+/[^/\s]+)/releases"""
    )

    private fun extractRepoSlug(vararg urls: String): String {
        for (u in urls) {
            val m = REPO_SLUG_FROM_URL_RE.find(u) ?: continue
            val slug = m.groupValues.getOrNull(1).orEmpty().trim('/')
            if (slug.contains('/')) return slug
        }
        return ""
    }

    /**
     * LN-18: Builds ordered APK download endpoints pairing the standard GitHub browser download URL
     * with the censorship-resistant `https://api.github.com/repos/<repo>/releases/assets/<id>`
     * endpoint (`Accept: application/octet-stream`), which streams binary bytes over `api.github.com`
     * when `github.com/.../releases/download/...` redirects are SNI-filtered.
     */
    fun buildApkDownloadEndpoints(state: AppUpdateState): List<ApkDownloadEndpoint> {
        val out = ArrayList<ApkDownloadEndpoint>(2)
        val primary = state.downloadUrl.trim()
        val apiAsset = state.apiAssetDownloadUrl.trim()
        if (primary.isNotEmpty() && primary != state.releasePageUrl.trim()) {
            out += ApkDownloadEndpoint(
                url = primary,
                acceptHeader = OCTET_STREAM_ACCEPT,
                viaApiAssetId = primary.contains("/releases/assets/")
            )
        }
        if (apiAsset.isNotEmpty() && out.none { it.url == apiAsset }) {
            out += ApkDownloadEndpoint(
                url = apiAsset,
                acceptHeader = OCTET_STREAM_ACCEPT,
                viaApiAssetId = true
            )
        }
        return out
    }

    fun saveCachedReleaseState(cacheFile: File, state: AppUpdateState) {
        runCatching {
            cacheFile.parentFile?.mkdirs()
            val tmp = File(cacheFile.parentFile, "${cacheFile.name}.tmp")
            tmp.writeText(
                ArenaRepository.json.encodeToString(AppUpdateState.serializer(), state),
                Charsets.UTF_8
            )
            if (!tmp.renameTo(cacheFile)) {
                cacheFile.writeText(tmp.readText(Charsets.UTF_8), Charsets.UTF_8)
                tmp.delete()
            }
        }
    }

    fun loadCachedReleaseState(
        cacheFile: File,
        currentVersionCode: Int,
        currentCommit: String
    ): AppUpdateState? {
        if (!cacheFile.isFile) return null
        val decoded = runCatching {
            ArenaRepository.json.decodeFromString(
                AppUpdateState.serializer(),
                cacheFile.readText(Charsets.UTF_8)
            )
        }.getOrNull() ?: return null
        // Old cache schema had no provenance marker and may have been populated by the unsigned
        // manifest path. Never reuse it as a download instruction after introducing verification.
        if (!decoded.trustedDownloadSource) return null
        val stillNewer = when {
            decoded.latestVersionCode > 0 -> decoded.latestVersionCode > currentVersionCode
            decoded.latestCommit.isNotBlank() && currentCommit != "local" ->
                !decoded.latestCommit.equals(currentCommit, ignoreCase = true)
            else -> false
        }
        return decoded.copy(
            checking = false,
            checkedOnce = true,
            updateAvailable = stillNewer
        )
    }

    fun parseLocalProxyPort(listenLabel: String): Int {
        val token = listenLabel.trim().substringBefore(' ').trim()
        if (token.isEmpty()) return 0
        val colon = token.lastIndexOf(':')
        if (colon <= 0 || colon + 1 >= token.length) return 0
        val port = token.substring(colon + 1).toIntOrNull() ?: return 0
        return if (port in 1..65535) port else 0
    }

    fun buildUpdaterProxies(tel: RuntimeTelemetry, settings: GlobalSettings): List<Proxy> {
        val out = ArrayList<Proxy>(3)
        if (tel.phase == TunnelPhase.CONNECTED) {
            val httpPort = parseLocalProxyPort(tel.httpListen)
            if (httpPort > 0) {
                out += Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", httpPort))
            }
            val unauthSocksAvailable = tel.vpnMode == VpnRunMode.PROXY_ONLY ||
                settings.allowLanShare ||
                settings.httpProxyEnabled ||
                tel.engineMode == CoreEngineMode.AETHER_TUNNEL
            if (unauthSocksAvailable) {
                val socksPort = parseLocalProxyPort(tel.socksListen)
                if (socksPort > 0 && socksPort != httpPort) {
                    out += Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
                }
            }
        }
        out += Proxy.NO_PROXY
        return out
    }

    fun isRateLimitedResponse(
        statusCode: Int,
        headersLower: Map<String, String>,
        body: String
    ): Boolean {
        if (statusCode == 429) return true
        if (statusCode != 403) return false
        if (headersLower["x-ratelimit-remaining"]?.trim() == "0") return true
        val lowerBody = body.lowercase()
        return lowerBody.contains("api rate limit exceeded") ||
            lowerBody.contains("secondary rate limit")
    }

    fun parseGithubReleaseUpdate(
        body: String,
        supportedAbis: List<String>,
        currentVersionCode: Int,
        currentCommit: String,
        releasePageUrl: String,
        fallbackDownloadUrl: String
    ): AppUpdateState {
        val obj = Json.parseToJsonElement(body).jsonObject
        val title = obj["name"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val releaseTag = obj["tag_name"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val releaseApiUrl = obj["url"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val repoSlug = extractRepoSlug(releaseApiUrl, releasePageUrl, fallbackDownloadUrl)
        val notesRaw = obj["body"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val published = obj["published_at"]?.jsonPrimitive?.contentOrNull
            .orEmpty()
            .take(16)
            .replace('T', ' ')

        val metaMatch = META_COMMENT_RE.find(notesRaw)
        val remoteCode = metaMatch?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0
        val remoteVName = metaMatch?.groupValues?.getOrNull(2).orEmpty()
        val remoteCommit = metaMatch?.groupValues?.getOrNull(3).orEmpty()
        val remoteNative = metaMatch?.groupValues?.getOrNull(4).orEmpty()

        val cleanChangelog = notesRaw
            .replace(Regex("""<!--\s*arena-meta:.*?-->"""), "")
            .trim()

        val assets = obj["assets"]?.jsonArray.orEmpty()
        val assetMap = mutableMapOf<String, String>()
        val apiAssetMap = mutableMapOf<String, String>()
        for (el in assets) {
            val ao = el.jsonObject
            val aname = ao["name"]?.jsonPrimitive?.contentOrNull ?: continue
            ao["browser_download_url"]?.jsonPrimitive?.contentOrNull
                ?.takeIf { it.isNotBlank() }
                ?.let { assetMap[aname] = it }

            val explicitApiUrl = ao["url"]?.jsonPrimitive?.contentOrNull
                ?.takeIf { it.contains("/releases/assets/") }
            val assetId = ao["id"]?.jsonPrimitive?.longOrNull ?: 0L
            val resolvedApiUrl = explicitApiUrl
                ?: if (assetId > 0L && repoSlug.isNotEmpty()) {
                    "https://api.github.com/repos/$repoSlug/releases/assets/$assetId"
                } else {
                    null
                }
            if (!resolvedApiUrl.isNullOrBlank()) {
                apiAssetMap[aname] = resolvedApiUrl
            }
        }

        val chosenApiAsset = supportedAbis.firstNotNullOfOrNull { abi ->
            apiAssetMap["Arena-$abi-release.apk"]
        } ?: apiAssetMap["Arena-universal-release.apk"]
            ?: apiAssetMap["Arena-arm64-v8a-release.apk"]
            .orEmpty()

        val chosenDownload = supportedAbis.firstNotNullOfOrNull { abi ->
            assetMap["Arena-$abi-release.apk"]
        } ?: assetMap["Arena-universal-release.apk"]
            ?: assetMap["Arena-arm64-v8a-release.apk"]
            ?: chosenApiAsset.ifBlank { fallbackDownloadUrl.ifBlank { releasePageUrl } }

        return buildResolvedUpdateState(
            title = title,
            remoteCode = remoteCode,
            remoteVName = remoteVName,
            remoteCommit = remoteCommit,
            remoteNative = remoteNative,
            published = published,
            changelog = cleanChangelog,
            chosenDownload = chosenDownload,
            apiAssetDownloadUrl = chosenApiAsset,
            releaseTag = releaseTag,
            releasePageUrl = releasePageUrl,
            currentVersionCode = currentVersionCode,
            currentCommit = currentCommit
        ).copy(trustedDownloadSource = true) // GitHub API response arrived over validated HTTPS
    }

    /**
     * LN-13: verifies the detached Ed25519 signature over
     * a canonical pipe-delimited payload containing the version, commit, every APK/API asset URL,
     * and release-page URL, using the public key embedded at build time. Never trusts a key supplied
     * by the manifest: a self-signed document is not a trust
     * chain (`BUG-2026-260`). An unset build-time pin rejects the static-manifest fallback.
     */
    fun verifyArenaManifestSignature(
        body: String,
        trustedPublicKeyHex: String = BuildConfig.UPDATE_MANIFEST_PUBLIC_KEY_HEX
    ): Boolean {
        val trustedKey = trustedPublicKeyHex.trim()
        if (!trustedKey.matches(Regex("[0-9a-fA-F]{64}"))) return false
        val obj = runCatching { Json.parseToJsonElement(body).jsonObject }.getOrNull() ?: return false
        val sigB64 = obj["ed25519_signature"]?.jsonPrimitive?.contentOrNull.orEmpty().trim()
        if (sigB64.isEmpty()) return false
        val remoteCode = obj["version_code"]?.jsonPrimitive?.intOrNull ?: 0
        val remoteVName = obj["version_name"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val remoteCommit = obj["git_commit"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val signedFields = listOf(
            remoteCode.toString(), remoteVName, remoteCommit,
            obj["apk_arm64_url"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            obj["apk_universal_url"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            obj["apk_arm64_api_url"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            obj["apk_universal_api_url"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            obj["release_page_url"]?.jsonPrimitive?.contentOrNull.orEmpty()
        )
        val payload = signedFields.joinToString("|")
        return com.arena.vpn.data.SubscriptionUpdater.verifyEd25519(payload, sigB64, trustedKey)
    }

    fun parseArenaManifestUpdate(
        body: String,
        supportedAbis: List<String>,
        currentVersionCode: Int,
        currentCommit: String,
        releasePageUrl: String,
        fallbackDownloadUrl: String,
        // Defaults to the build-time pin; tests inject their own trust anchor to exercise
        // the signed positive path without the CI-held private key.
        trustedPublicKeyHex: String = BuildConfig.UPDATE_MANIFEST_PUBLIC_KEY_HEX
    ): AppUpdateState {
        val obj = Json.parseToJsonElement(body).jsonObject
        // LN-13 / BUG-2026-260: fail closed unless the signature verifies against the
        // build-time trust anchor. `ed25519_pubkey` from the response is deliberately ignored;
        // accepting a key and signature from one document would only prove self-consistency.
        if (!verifyArenaManifestSignature(body, trustedPublicKeyHex)) {
            return AppUpdateState(
                checking = false, checkedOnce = true, updateAvailable = false,
                latestVersionCode = 0, latestVersionName = "", latestCommit = "",
                releasePageUrl = releasePageUrl,
                statusFa = "مانیفست بروزرسانی امضا/کلید معتبر ندارد — نادیده گرفته شد",
                statusEn = "Update manifest is unsigned or has an invalid signature — ignored"
            )
        }
        val remoteCode = obj["version_code"]?.jsonPrimitive?.intOrNull ?: 0
        val remoteVName = obj["version_name"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val remoteCommit = obj["git_commit"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val remoteNative = obj["native_core_stamp"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val releaseTag = obj["release_tag"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val published = obj["built_at_utc"]?.jsonPrimitive?.contentOrNull
            .orEmpty()
            .take(16)
            .replace('T', ' ')
        val changelog = obj["changelog"]?.jsonPrimitive?.contentOrNull.orEmpty().trim()
        val arm64Url = obj["apk_arm64_url"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val univUrl = obj["apk_universal_url"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val arm64ApiUrl = obj["apk_arm64_api_url"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val univApiUrl = obj["apk_universal_api_url"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val manifestReleasePage = obj["release_page_url"]?.jsonPrimitive?.contentOrNull
            ?.takeIf { it.isNotBlank() } ?: releasePageUrl

        val wantsArm64 = supportedAbis.any { it.equals("arm64-v8a", ignoreCase = true) }
        val chosenApiAsset = when {
            wantsArm64 && arm64ApiUrl.isNotBlank() -> arm64ApiUrl
            univApiUrl.isNotBlank() -> univApiUrl
            arm64ApiUrl.isNotBlank() -> arm64ApiUrl
            else -> ""
        }
        val chosenDownload = when {
            wantsArm64 && arm64Url.isNotBlank() -> arm64Url
            univUrl.isNotBlank() -> univUrl
            arm64Url.isNotBlank() -> arm64Url
            chosenApiAsset.isNotBlank() -> chosenApiAsset
            else -> fallbackDownloadUrl.ifBlank { manifestReleasePage }
        }

        return buildResolvedUpdateState(
            title = if (remoteVName.isNotBlank()) "Arena $remoteVName" else "Arena Latest",
            remoteCode = remoteCode,
            remoteVName = remoteVName,
            remoteCommit = remoteCommit,
            remoteNative = remoteNative,
            published = published,
            changelog = changelog,
            chosenDownload = chosenDownload,
            apiAssetDownloadUrl = chosenApiAsset,
            releaseTag = releaseTag,
            releasePageUrl = manifestReleasePage,
            currentVersionCode = currentVersionCode,
            currentCommit = currentCommit
        ).copy(trustedDownloadSource = true) // Signature was verified against the build-time pin
    }

    private fun buildResolvedUpdateState(
        title: String,
        remoteCode: Int,
        remoteVName: String,
        remoteCommit: String,
        remoteNative: String,
        published: String,
        changelog: String,
        chosenDownload: String,
        apiAssetDownloadUrl: String = "",
        releaseTag: String = "",
        releasePageUrl: String,
        currentVersionCode: Int,
        currentCommit: String
    ): AppUpdateState {
        val isNewer = when {
            remoteCode > 0 -> remoteCode > currentVersionCode
            remoteCommit.isNotBlank() && currentCommit != "local" ->
                !remoteCommit.equals(currentCommit, ignoreCase = true)
            else -> false
        }
        return AppUpdateState(
            checking = false,
            checkedOnce = true,
            updateAvailable = isNewer,
            latestTitle = title,
            latestVersionName = remoteVName,
            latestVersionCode = remoteCode,
            latestCommit = remoteCommit,
            latestNativeStamp = remoteNative,
            publishedAt = published,
            changelog = changelog,
            downloadUrl = chosenDownload,
            apiAssetDownloadUrl = apiAssetDownloadUrl,
            releaseTag = releaseTag,
            releasePageUrl = releasePageUrl,
            statusFa = if (isNewer) {
                "نسخه جدید آماده نصب است (${remoteVName.ifBlank { title }} • کامیت ${remoteCommit.ifBlank { "جدید" }})"
            } else {
                "شما آخرین نسخه منتشرشده را نصب دارید ✓"
            },
            statusEn = if (isNewer) {
                "New update available (${remoteVName.ifBlank { title }} • commit ${remoteCommit.ifBlank { "latest" }})"
            } else {
                "You are running the latest build ✓"
            }
        )
    }
}

private fun RuntimeTelemetry.toLiveDiagnostics(prev: LiveDiagnostics): LiveDiagnostics {
    val stage = when (phase) {
        TunnelPhase.DISCONNECTED -> LiveDiagnostics.Stage.IDLE
        TunnelPhase.STARTING, TunnelPhase.SCANNING, TunnelPhase.REGISTERING,
        TunnelPhase.BOOTSTRAPPING_TOR, TunnelPhase.STARTING_PSIPHON,
        TunnelPhase.SOLVING_GEPH_POW, TunnelPhase.STARTING_GEPH -> LiveDiagnostics.Stage.KEY_SCAN
        TunnelPhase.VERIFYING -> LiveDiagnostics.Stage.HANDSHAKE
        TunnelPhase.RECONNECTING -> LiveDiagnostics.Stage.VERIFY
        TunnelPhase.CONNECTED -> LiveDiagnostics.Stage.TUN_ACTIVE
        else -> prev.stage
    }
    var cur = prev.withStage(stage).withError(lastError)
    if (phase == TunnelPhase.CONNECTED && rttMs > 0) cur = cur.withProbe(rttMs)
    else if (phase == TunnelPhase.ERROR && prev.probesMs.size < 5) cur = cur.withProbe(-1)
    else if (phase == TunnelPhase.DISCONNECTED) cur = LiveDiagnostics()
    return cur
}
