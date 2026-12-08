package com.arena.vpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.arena.vpn.vless.VlessWsConfig
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.model.VpnRunMode
import com.arena.vpn.ui.ArenaViewModel
import com.arena.vpn.ui.components.ArenaFloatingNavBar
import com.arena.vpn.ui.components.ArenaNavTabItem
import com.arena.vpn.ui.components.BatteryOptPromptDialog
import com.arena.vpn.ui.components.CleanScanPromptDialog
import com.arena.vpn.ui.components.LocalSubPageTracker
import com.arena.vpn.ui.components.OnboardingDialog
import com.arena.vpn.ui.screens.GlobalNetworkScreen
import com.arena.vpn.ui.screens.NetworkHubPage
import com.arena.vpn.ui.screens.OrbitalHomeScreen
import com.arena.vpn.ui.screens.ProfileEditorScreen
import com.arena.vpn.ui.screens.ProfilesScreen
import com.arena.vpn.ui.screens.SystemAndStyleScreen
import com.arena.vpn.ui.theme.ArenaTheme
import com.arena.vpn.ui.theme.LocalAuraColors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

private data class ProfileEditorSession(
    val isCreateMode: Boolean,
    val initialProfile: ArenaProfile
)

class MainActivity : ComponentActivity() {

    private val viewModel: ArenaViewModel by viewModels()
    private val activityResumed = MutableStateFlow(true)

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        handleIncomingDeepLink(intent)

        setContent {
            val store by viewModel.store.collectAsStateWithLifecycle()
            val telemetry by viewModel.telemetry.collectAsStateWithLifecycle()
            val downHistory by viewModel.downHistory.collectAsStateWithLifecycle()
            val upHistory by viewModel.upHistory.collectAsStateWithLifecycle()
            val logs by viewModel.logs.collectAsStateWithLifecycle()
            val installedApps by viewModel.installedApps.collectAsStateWithLifecycle()
            val appsLoading by viewModel.appsLoading.collectAsStateWithLifecycle()
            val probingExit by viewModel.probingExit.collectAsStateWithLifecycle()
            val testingLeaks by viewModel.testingLeaks.collectAsStateWithLifecycle()
            val batteryOptStatus by viewModel.batteryOptStatus.collectAsStateWithLifecycle()
            val showBatteryOptPrompt by viewModel.showBatteryOptPrompt.collectAsStateWithLifecycle()
            val showCleanScanPrompt by viewModel.showCleanScanPrompt.collectAsStateWithLifecycle()
            val diagnosingNetwork by viewModel.diagnosingNetwork.collectAsStateWithLifecycle()
            val isResumed by activityResumed.collectAsStateWithLifecycle()
            val smartScanState by viewModel.smartScanState.collectAsStateWithLifecycle()
            val networkCacheDb by viewModel.networkCacheDb.collectAsStateWithLifecycle()
            val needsReconnect by viewModel.needsReconnectBanner.collectAsStateWithLifecycle()
            val ztSessionId by viewModel.ztSessionId.collectAsStateWithLifecycle()
            val ztBusy by viewModel.ztBusy.collectAsStateWithLifecycle()
            val identityFiles by viewModel.savedIdentityFiles.collectAsStateWithLifecycle()
            val updateState by viewModel.updateState.collectAsStateWithLifecycle()
            val adBlockBusy by viewModel.adBlockBusy.collectAsStateWithLifecycle()
            val blockCheckState by viewModel.blockCheckState.collectAsStateWithLifecycle()
            val shroudlyLearned by viewModel.shroudlyLearned.collectAsStateWithLifecycle()
            val vlessCleanScanState by viewModel.vlessCleanScanState.collectAsStateWithLifecycle()
            val syncingVlessPool by viewModel.syncingVlessPool.collectAsStateWithLifecycle()
            val privateDnsHost by viewModel.privateDnsHost.collectAsStateWithLifecycle()
            val currentSenseSnapshot by viewModel.currentSenseSnapshot.collectAsStateWithLifecycle()
            val liveDiagnostics by viewModel.liveDiagnostics.collectAsStateWithLifecycle()
            val runningSmartSense by viewModel.runningSmartSense.collectAsStateWithLifecycle()

            LaunchedEffect(isResumed, telemetry.phase) {
                if (telemetry.phase != TunnelPhase.CONNECTED) {
                    viewModel.closeBatteryOptPrompt()
                } else if (isResumed) {
                    viewModel.maybeShowBatteryOptPrompt()
                }
            }

            val settings = store.settings
            val activeProfile = ArenaRepository.resolveActiveProfile(store)
            val strings = stringsFor(settings.language)
            val snackbarHostState = remember { SnackbarHostState() }
            val pagerState = rememberPagerState(initialPage = 0, pageCount = { 4 })
            val navScope = rememberCoroutineScope()
            val rootView = LocalView.current
            val openSubPageHosts = remember { mutableStateMapOf<Any, Boolean>() }
            val anyNestedSubPageOpen = openSubPageHosts.values.any { it }

            val navigateToTab: (Int) -> Unit = { target ->
                if (target in 0..3 && target != pagerState.targetPage) {
                    navScope.launch {
                        pagerState.animateScrollToPage(target)
                    }
                }
            }

            var editorSession by remember { mutableStateOf<ProfileEditorSession?>(null) }
            var profilesVlessSegment by remember { mutableStateOf<Boolean?>(null) }
            var openVlessScannerSignal by remember { mutableIntStateOf(0) }
            var requestedNetworkPage by remember { mutableStateOf<NetworkHubPage?>(null) }
            var requestedNetworkPageSignal by remember { mutableIntStateOf(0) }
            var consoleVisible by remember { mutableStateOf(false) }

            var lastSettledTab by remember { mutableIntStateOf(0) }
            LaunchedEffect(pagerState.settledPage) {
                if (pagerState.settledPage != lastSettledTab) {
                    lastSettledTab = pagerState.settledPage
                    val tabName = when (pagerState.settledPage) {
                        0 -> "Home"
                        1 -> "Profiles"
                        2 -> "GlobalNetwork"
                        else -> "System"
                    }
                    viewModel.recordUiBreadcrumb("MainNav", "SwitchTab", "to=$tabName")
                    if (pagerState.settledPage == 3) {
                        viewModel.fetchLogsOnce(fullSnapshot = true)
                    }
                    if (settings.hapticsEnabled) {
                        rootView.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    }
                }
            }

            BackHandler(
                enabled = pagerState.currentPage != 0 && editorSession == null && !anyNestedSubPageOpen
            ) {
                navigateToTab(0)
            }

            val notifLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.RequestPermission()
            ) { /* optional */ }

            val vpnConsentLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.StartActivityForResult()
            ) { res ->
                if (res.resultCode == Activity.RESULT_OK) {
                    viewModel.connectActiveEngine()
                }
            }

            LaunchedEffect(Unit) {
                viewModel.refreshFromDisk()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val granted = ContextCompat.checkSelfPermission(
                        this@MainActivity,
                        Manifest.permission.POST_NOTIFICATIONS
                    ) == PackageManager.PERMISSION_GRANTED
                    if (!granted) {
                        notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }
            }

            val streamLogsLive = isResumed && (
                (pagerState.settledPage == 3 && consoleVisible) ||
                    telemetry.phase.isConnectingPhase
                )
            LaunchedEffect(streamLogsLive) {
                if (streamLogsLive) {
                    viewModel.startLogStream()
                } else {
                    viewModel.stopLogStream()
                }
            }

            LaunchedEffect(Unit) {
                viewModel.snackbarEvents.collect { msg ->
                    snackbarHostState.showSnackbar(msg)
                }
            }

            val triggerToggle: () -> Unit = {
                if (telemetry.phase.isActiveOrTransitioning) {
                    viewModel.disconnectActiveEngine()
                } else {
                    if (settings.vpnMode == VpnRunMode.TUN_VPN) {
                        val prep = VpnService.prepare(this@MainActivity)
                        if (prep != null) {
                            vpnConsentLauncher.launch(prep)
                        } else {
                            viewModel.connectActiveEngine()
                        }
                    } else {
                        viewModel.connectActiveEngine()
                    }
                }
            }

            ArenaTheme(
                themeMode = settings.themeMode,
                accentPalette = settings.accentPalette,
                language = settings.language
            ) {
                if (showBatteryOptPrompt) {
                    BatteryOptPromptDialog(
                        lang = settings.language,
                        oemProfile = batteryOptStatus.oemProfile,
                        onGrant = {
                            viewModel.closeBatteryOptPrompt()
                            viewModel.requestUnrestrictedBattery()
                        },
                        onSnoozeWeek = { viewModel.closeBatteryOptPrompt() },
                        onDismiss = { viewModel.closeBatteryOptPrompt(dontAskAgain = true) }
                    )
                }
                if (showCleanScanPrompt) {
                    CleanScanPromptDialog(
                        lang = settings.language,
                        onScanNow = {
                            // Same path as the home-screen entry: Profiles → VLESS segment →
                            // Clean IP Scanner subpage, with the quick scan started immediately.
                            profilesVlessSegment = true
                            openVlessScannerSignal += 1
                            navigateToTab(1)
                            viewModel.cleanScanPromptScanNow()
                        },
                        onConnectWithoutScan = { viewModel.cleanScanPromptConnectWithoutScan() },
                        onCancel = { viewModel.dismissCleanScanPrompt() }
                    )
                }
                if (!settings.onboardingDone) {
                    OnboardingDialog(
                        lang = settings.language,
                        onLanguage = { lang ->
                            viewModel.updateSettings(markNeedsReconnect = false) { cur ->
                                cur.copy(language = lang, languageInitialized = true)
                            }
                        },
                        onStart = { viewModel.completeOnboarding() },
                        onTestConnect = {
                            viewModel.completeOnboarding()
                            if (settings.vpnMode == VpnRunMode.TUN_VPN) {
                                val prep = VpnService.prepare(this@MainActivity)
                                if (prep != null) {
                                    vpnConsentLauncher.launch(prep)
                                } else {
                                    viewModel.connectActiveEngine()
                                }
                            } else {
                                viewModel.connectActiveEngine()
                            }
                        }
                    )
                }
                val aura = LocalAuraColors.current
                val currentStrings = LocalArenaStrings.current

                CompositionLocalProvider(
                    LocalSubPageTracker provides { key, isOpen ->
                        if (isOpen) {
                            openSubPageHosts[key] = true
                        } else {
                            openSubPageHosts.remove(key)
                        }
                    }
                ) {
                    Box(modifier = Modifier.fillMaxSize()) {
                        Scaffold(
                            modifier = Modifier.fillMaxSize(),
                            snackbarHost = { SnackbarHost(snackbarHostState) },
                            bottomBar = {
                                val navItems = remember(currentStrings) {
                                    listOf(
                                        ArenaNavTabItem(0, currentStrings.tabHome, Icons.Rounded.Flare),
                                        ArenaNavTabItem(1, currentStrings.tabProfiles, Icons.Rounded.Bookmarks),
                                        ArenaNavTabItem(2, currentStrings.tabGlobalNetwork, Icons.Rounded.Router),
                                        ArenaNavTabItem(3, currentStrings.tabSystem, Icons.Rounded.Tune)
                                    )
                                }
                                ArenaFloatingNavBar(
                                    items = navItems,
                                    selectedTab = pagerState.targetPage,
                                    onSelectTab = { navigateToTab(it) }
                                )
                            }
                        ) { innerPadding ->
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(innerPadding)
                            ) {
                                HorizontalPager(
                                    state = pagerState,
                                    userScrollEnabled = editorSession == null && !anyNestedSubPageOpen,
                                    modifier = Modifier.fillMaxSize()
                                ) { tab ->
                                when (tab) {
                                    0 -> OrbitalHomeScreen(
                                        activeProfile = activeProfile,
                                        allAetherProfiles = store.profiles,
                                        settings = settings,
                                        telemetry = telemetry,
                                        currentSenseSnapshot = currentSenseSnapshot,
                                        downHistory = downHistory,
                                        upHistory = upHistory,
                                        probingExit = probingExit,
                                        testingLeaks = testingLeaks,
                                        diagnosingNetwork = diagnosingNetwork,
                                        needsReconnect = needsReconnect,
                                        privateDnsHost = privateDnsHost,
                                        vlessCleanScanState = vlessCleanScanState,
                                        onToggleConnection = triggerToggle,
                                        onReconnect = {
                                            if (settings.vpnMode == VpnRunMode.TUN_VPN) {
                                                val prep = VpnService.prepare(this@MainActivity)
                                                if (prep != null) vpnConsentLauncher.launch(prep)
                                                else viewModel.reconnectActiveTunnel()
                                            } else {
                                                viewModel.reconnectActiveTunnel()
                                            }
                                        },
                                        onSelectEngineMode = { mode ->
                                            viewModel.selectEngineMode(mode)
                                        },
                                        onSelectAetherProfile = { id ->
                                            viewModel.selectProfile(id, autoReconnectIfActive = true)
                                        },
                                        onSelectShroudlyStrategy = { preset ->
                                            viewModel.selectShroudlyStrategy(preset)
                                        },
                                        onSelectShroudlyChainMode = { chainMode ->
                                            viewModel.selectShroudlyChainMode(chainMode)
                                        },
                                        onSelectShroudlyPsiphonRegion = { region ->
                                            viewModel.selectShroudlyPsiphonRegion(region)
                                        },
                                        onSelectShroudlyGephRegion = { region ->
                                            viewModel.selectShroudlyGephRegion(region)
                                        },
                                        onSelectShroudlyDetourHelper = { helper ->
                                            viewModel.selectShroudlyDetourHelper(helper)
                                        },
                                        onChainShroudlyExitNow = {
                                            viewModel.chainShroudlyExitNow()
                                        },
                                        onSwitchToAetherNow = {
                                            viewModel.switchToAetherTunnelNow()
                                        },
                                        onToggleAutoPilot = { enabled ->
                                            viewModel.updateSettings(markNeedsReconnect = true) {
                                                it.copy(autoPilotEnabled = enabled)
                                            }
                                        },
                                        onDiagnoseNetwork = { viewModel.diagnoseNetworkNow() },
                                        onQuickSelectProtocol = { proto ->
                                            viewModel.quickSelectProtocol(proto)
                                        },
                                        onToggleVpnMode = {
                                            viewModel.updateSettings(markNeedsReconnect = true) { cur ->
                                                val next = if (cur.vpnMode == VpnRunMode.TUN_VPN) {
                                                    VpnRunMode.PROXY_ONLY
                                                } else {
                                                    VpnRunMode.TUN_VPN
                                                }
                                                cur.copy(vpnMode = next)
                                            }
                                        },
                                        onToggleLanguage = {
                                            viewModel.updateSettings(markNeedsReconnect = false) { cur ->
                                                val next = if (cur.language == AppLanguage.PERSIAN) {
                                                    AppLanguage.ENGLISH
                                                } else {
                                                    AppLanguage.PERSIAN
                                                }
                                                cur.copy(language = next, languageInitialized = true)
                                            }
                                        },
                                        onProbeExit = { viewModel.probeExitLatency() },
                                        onRunLeakTest = { viewModel.runTunnelLeakTest() },
                                        onOpenProfilesTab = { openVless ->
                                            profilesVlessSegment = openVless
                                            navigateToTab(1)
                                        },
                                        onOpenVlessCleanScanner = {
                                            profilesVlessSegment = true
                                            openVlessScannerSignal += 1
                                            navigateToTab(1)
                                        },
                                        onOpenShroudlySubPage = {
                                            requestedNetworkPage = NetworkHubPage.SHROUDLY_SUITE
                                            requestedNetworkPageSignal += 1
                                            navigateToTab(2)
                                        },
                                        onOpenLeakSubPage = {
                                            requestedNetworkPage = NetworkHubPage.LEAK_AND_KILLSWITCH
                                            requestedNetworkPageSignal += 1
                                            navigateToTab(2)
                                        },
                                        onOpenSmartSenseSubPage = {
                                            requestedNetworkPage = NetworkHubPage.SMART_NETWORK_SENSE
                                            requestedNetworkPageSignal += 1
                                            navigateToTab(2)
                                        },
                                        onOpenPrivateDnsSettings = { viewModel.openPrivateDnsSettings() },
                                        onEditActiveProfile = {
                                            editorSession = ProfileEditorSession(
                                                isCreateMode = false,
                                                initialProfile = activeProfile
                                            )
                                        },
                                        onSelectVlessConnectionMode = { mode ->
                                            viewModel.selectVlessConnectionMode(mode)
                                        },
                                        onSelectSavedVlessProfile = { id ->
                                            viewModel.selectSavedVlessProfile(id)
                                        },
                                        onImportVlessUri = { raw ->
                                            viewModel.tryImportVlessUriToLab(raw)
                                        },
                                        onUpdateVlessHopAndFallback = { hop, autoFallback ->
                                            viewModel.updateVlessLabSettings(
                                                aetherHop = hop,
                                                autoFallbackAether = autoFallback
                                            )
                                        },
                                        onToggleWatchdog = {
                                            val next = !settings.deadTunnelWatchdog
                                            viewModel.updateSettings(markNeedsReconnect = false) {
                                                it.copy(deadTunnelWatchdog = next)
                                            }
                                            viewModel.emitMessage(
                                                if (settings.language == AppLanguage.PERSIAN) {
                                                    if (next) "پایشگر خودکار مرگ تانل روشن شد ✓" else "پایشگر خودکار مرگ تانل خاموش شد"
                                                } else {
                                                    if (next) "Dead Tunnel Watchdog enabled ✓" else "Dead Tunnel Watchdog disabled"
                                                }
                                            )
                                        },
                                        onShowMessage = { msg -> viewModel.emitMessage(msg) }
                                    )

                                    1 -> ProfilesScreen(
                                        profiles = store.profiles,
                                        activeProfileId = store.activeProfileId,
                                        settings = settings,
                                        smartScanState = smartScanState,
                                        vlessCleanScanState = vlessCleanScanState,
                                        syncingVlessPool = syncingVlessPool,
                                        initialVlessSegment = profilesVlessSegment,
                                        openVlessScannerSignal = openVlessScannerSignal,
                                        onSelectProfile = { id ->
                                            viewModel.selectProfile(id, autoReconnectIfActive = true)
                                        },
                                        onOpenCreateEditor = {
                                            editorSession = ProfileEditorSession(
                                                isCreateMode = true,
                                                initialProfile = ArenaProfile(
                                                    name = "",
                                                    ipStack = IpStackMode.AUTO
                                                )
                                            )
                                        },
                                        onOpenEditEditor = { targetProfile ->
                                            editorSession = ProfileEditorSession(
                                                isCreateMode = false,
                                                initialProfile = targetProfile
                                            )
                                        },
                                        onDuplicateProfile = { p -> viewModel.duplicateProfile(p) },
                                        onDeleteProfile = { id -> viewModel.deleteProfile(id) },
                                        onResetProfileGateway = { id -> viewModel.resetProfileGateway(id) },
                                        onStartSmartScan = { deepMode, packMode ->
                                            viewModel.startSmartNetworkScan(deepMode, packMode)
                                        },
                                        onCancelSmartScan = { viewModel.cancelSmartNetworkScan() },
                                        onResetSmartScan = { viewModel.resetSmartScanState() },
                                        onApplySmartProfiles = { generated, connectNow ->
                                            viewModel.applySmartGeneratedProfiles(generated, connectNow)
                                            if (connectNow) {
                                                navigateToTab(0)
                                            }
                                        },
                                        onImportRawText = { raw, customName ->
                                            val vlessLines = raw.lines()
                                                .map { it.trim() }
                                                .filter { VlessWsConfig.isVlessUri(it) }
                                            if (vlessLines.isNotEmpty()) {
                                                var importedCount = 0
                                                var lastError = ""
                                                vlessLines.forEachIndexed { idx, line ->
                                                    val res = if (customName.isNotBlank() && vlessLines.size == 1) {
                                                        viewModel.saveVlessProfile(
                                                            existingId = null,
                                                            customName = customName,
                                                            rawUri = line,
                                                            directCleanEndpoint = settings.vlessLabCleanEndpoint,
                                                            tunnelCleanEndpoint = settings.vlessLabTunnelCleanEndpoint,
                                                            activateNow = true
                                                        ).map { }
                                                    } else {
                                                        viewModel.tryImportVlessUriToLab(line).map { }
                                                    }
                                                    res.onSuccess { importedCount += 1 }
                                                        .onFailure { if (idx == 0) lastError = it.message.orEmpty() }
                                                }
                                                val isFaNow = viewModel.store.value.settings.language == AppLanguage.PERSIAN
                                                if (importedCount > 0) {
                                                    viewModel.emitMessage(
                                                        if (isFaNow) "✓ $importedCount کانفیگ VLESS اضافه و آماده اتصال شد"
                                                        else "✓ Imported $importedCount VLESS config(s)"
                                                    )
                                                    true
                                                } else {
                                                    viewModel.emitMessage(lastError.ifBlank { strings.invalidProfileData })
                                                    false
                                                }
                                            } else {
                                                val res = viewModel.importProfileFromText(raw, customName)
                                                viewModel.emitMessage(
                                                    if (res.isSuccess) strings.profileImported else strings.invalidProfileData
                                                )
                                                res.isSuccess
                                            }
                                        },
                                        onSelectVlessProfile = { id ->
                                            viewModel.selectSavedVlessProfile(id)
                                        },
                                        onSaveVlessProfile = { existingId, name, uri, directEp, tunnelEp ->
                                            viewModel.saveVlessProfile(
                                                existingId = existingId,
                                                customName = name,
                                                rawUri = uri,
                                                directCleanEndpoint = directEp,
                                                tunnelCleanEndpoint = tunnelEp,
                                                activateNow = true
                                            )
                                        },
                                        onDeleteVlessProfile = { id ->
                                            viewModel.deleteSavedVlessProfile(id)
                                        },
                                        onSelectVlessConnectionMode = { mode ->
                                            viewModel.selectVlessConnectionMode(mode)
                                        },
                                        onStartVlessCleanScan = { deep ->
                                            viewModel.startVlessCleanScan(deepMode = deep)
                                        },
                                        onCancelVlessCleanScan = {
                                            viewModel.cancelVlessCleanScan()
                                        },
                                        onApplyVlessCleanEndpoint = { ep, rtt, viaTun ->
                                            viewModel.applyVlessCleanEndpoint(ep, rtt, viaTun)
                                        },
                                        onClearVlessCleanEndpoint = { viaTun ->
                                            viewModel.applyVlessCleanEndpoint("", 0L, viaTun)
                                        },
                                        onSyncVlessCleanPoolNow = {
                                            viewModel.syncVlessCleanPoolNow()
                                        },
                                        onUpdateVlessScannerPrefs = { pol, scope, mp, customIps, cloudEnabled, cloudUrl ->
                                            viewModel.updateVlessScannerPrefs(
                                                policy = pol,
                                                poolScope = scope,
                                                multiPort = mp,
                                                customIps = customIps,
                                                cloudFeedEnabled = cloudEnabled,
                                                cloudFeedUrl = cloudUrl
                                            )
                                        },
                                        onUpdateSettings = { rec, fn -> viewModel.updateSettings(rec, fn) },
                                        onImportSubscriptionProfiles = { sub, uris ->
                                            viewModel.importSubscriptionProfiles(sub, uris)
                                        },
                                        onRemoveSubscriptionProfiles = { ids ->
                                            viewModel.removeSubscriptionProfiles(ids)
                                        },
                                        onShowMessage = { msg -> viewModel.emitMessage(msg) }
                                    )

                                    2 -> GlobalNetworkScreen(
                                        settings = settings,
                                        telemetry = telemetry,
                                        currentSenseSnapshot = currentSenseSnapshot,
                                        runningSmartSense = runningSmartSense,
                                        testingLeaks = testingLeaks,
                                        batteryOptStatus = batteryOptStatus,
                                        networkCacheDb = networkCacheDb,
                                        diagnosingNetwork = diagnosingNetwork,
                                        adBlockBusy = adBlockBusy,
                                        blockCheckState = blockCheckState,
                                        learnedState = shroudlyLearned,
                                        liveDiagnostics = liveDiagnostics,
                                        needsReconnect = needsReconnect,
                                        privateDnsHost = privateDnsHost,
                                        installedApps = installedApps,
                                        appsLoading = appsLoading,
                                        identityFiles = identityFiles,
                                        identityBusy = ztBusy,
                                        requestedPage = requestedNetworkPage,
                                        requestedPageSignal = requestedNetworkPageSignal,
                                        onSelectEngineMode = { mode -> viewModel.selectEngineMode(mode) },
                                        onUpdateSettings = { rec, fn -> viewModel.updateSettings(rec, fn) },
                                        onRunSmartSenseNow = { viewModel.runSmartSenseNow() },
                                        onResetSmartSenseToAuto = { viewModel.resetSmartSenseToAuto() },
                                        onDiagnoseNetwork = { viewModel.diagnoseNetworkNow() },
                                        onRunLeakTest = { viewModel.runTunnelLeakTest() },
                                        onRequestUnrestrictedBattery = { viewModel.requestUnrestrictedBattery() },
                                        onOpenVpnSettings = { viewModel.openSystemVpnSettings() },
                                        onClearNetworkCache = { viewModel.clearNetworkCache() },
                                        onRefreshAdBlock = { viewModel.refreshShroudlyAdBlock() },
                                        onRefreshLearned = { viewModel.refreshShroudlyLearned() },
                                        onForgetLearned = { entry -> viewModel.forgetShroudlyLearned(entry) },
                                        onStartBlockCheck = { pack -> viewModel.startShroudlyBlockCheck(pack) },
                                        onStartCustomBlockCheck = { hosts -> viewModel.startShroudlyBlockCheck(customHosts = hosts) },
                                        onCancelBlockCheck = { viewModel.cancelShroudlyBlockCheck() },
                                        onApplyBlockCheckPreset = { state -> viewModel.applyShroudlyBlockCheck(state) },
                                        onReconnect = { viewModel.reconnectActiveTunnel() },
                                        onOpenPrivateDnsSettings = { viewModel.openPrivateDnsSettings() },
                                        onOpenSplitApps = { viewModel.loadInstalledAppsIfNeeded() },
                                        onRegisterIdentity = { target -> viewModel.registerIdentity(target) },
                                        onWipeIdentities = { viewModel.wipeSavedIdentities() },
                                        onToggleDomainDetour = { host, detour -> viewModel.toggleShroudlyDomainDetour(host, detour) },
                                        onToggleDomainBlocked = { host, blocked -> viewModel.toggleShroudlyDomainBlocked(host, blocked) },
                                        onToggleDomainOnly = { host, included -> viewModel.toggleShroudlyDomainOnly(host, included) }
                                    )

                                    else -> {
                                        val cliPreview = remember(
                                            activeProfile,
                                            settings,
                                            currentSenseSnapshot,
                                            telemetry.networkSense
                                        ) {
                                            viewModel.previewCliForProfile(activeProfile)
                                        }
                                        SystemAndStyleScreen(
                                            settings = settings,
                                            logs = logs,
                                            telemetry = telemetry,
                                            effectiveCliPreview = cliPreview,
                                            allProfiles = store.profiles,
                                            widgetProfileOverrides = settings.widgetProfileOverrides,
                                            batteryOptStatus = batteryOptStatus,
                                            updateState = updateState,
                                            onConsoleVisibilityChanged = { visible ->
                                                consoleVisible = visible
                                            },
                                            onCheckUpdate = { viewModel.checkForAppUpdate() },
                                            onRequestUnrestrictedBattery = { viewModel.requestUnrestrictedBattery() },
                                            onSetWidgetProfileOverride = { wId, pId ->
                                                viewModel.setWidgetProfileOverride(wId, pId)
                                            },
                                            onClearWidgetProfileOverrides = {
                                                viewModel.clearWidgetProfileOverrides()
                                            },
                                            onUpdateSettings = { rec, fn -> viewModel.updateSettings(rec, fn) },
                                            onClearLogs = { viewModel.clearLogs() },
                                            onShowMessage = { msg -> viewModel.emitMessage(msg) },
                                            onFetchLogsOnce = { viewModel.fetchLogsOnce(fullSnapshot = true) },
                                            onBuildSmartReport = { cat, note ->
                                                viewModel.buildSmartDiagnosticsReport(cat, note)
                                            }
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Dedicated Full-Screen Manual Create / Edit Aether Profile Page
                    AnimatedVisibility(
                        visible = editorSession != null,
                        enter = slideInVertically(initialOffsetY = { it / 3 }) + fadeIn(),
                        exit = slideOutVertically(targetOffsetY = { it / 3 }) + fadeOut()
                    ) {
                        editorSession?.let { session ->
                            ProfileEditorScreen(
                                isCreateMode = session.isCreateMode,
                                initialProfile = session.initialProfile,
                                developerOptionsEnabled = settings.developerOptionsEnabled,
                                ztSessionId = ztSessionId,
                                ztBusy = ztBusy,
                                ztTokenEvents = viewModel.ztTokenEvents,
                                onPreviewCli = { draft -> viewModel.previewCliForProfile(draft) },
                                onRequestZtCode = { team, email ->
                                    viewModel.requestZeroTrustEmailCode(team, email)
                                },
                                onSubmitZtCode = { code ->
                                    viewModel.submitZeroTrustEmailCode(code)
                                },
                                onSave = { finalDraft, activateAfterSave ->
                                    if (session.isCreateMode) {
                                        viewModel.saveCreatedProfile(finalDraft, activateAfterSave)
                                        viewModel.emitMessage(currentStrings.profileCreated)
                                    } else {
                                        viewModel.saveEditedProfile(finalDraft)
                                        viewModel.emitMessage(currentStrings.profileSaved)
                                    }
                                    editorSession = null
                                },
                                onCancel = {
                                    editorSession = null
                                }
                            )
                        }
                    }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        activityResumed.value = true
        viewModel.refreshFromDisk()
    }

    override fun onPause() {
        activityResumed.value = false
        viewModel.stopLogStream()
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingDeepLink(intent)
    }

    private fun handleIncomingDeepLink(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (VlessWsConfig.isVlessUri(data)) {
            val vRes = viewModel.tryImportVlessUriToLab(data)
            val isFa = viewModel.store.value.settings.language == AppLanguage.PERSIAN
            vRes.onSuccess { cfg ->
                viewModel.emitMessage(
                    if (isFa) "کانفیگ VLESS «${cfg.remark}» آماده اتصال است"
                    else "VLESS config '${cfg.remark}' ready to connect"
                )
            }.onFailure { err ->
                viewModel.emitMessage(err.message ?: "Invalid vless:// link")
            }
            return
        }
        if (data.startsWith("aether://", ignoreCase = true) ||
            data.startsWith("arena://", ignoreCase = true)
        ) {
            val res = viewModel.importProfileFromText(data)
            val strings = stringsFor(viewModel.store.value.settings.language)
            res.onSuccess {
                viewModel.emitMessage("${strings.profileImported}: ${it.name}")
            }.onFailure {
                viewModel.emitMessage(strings.invalidProfileData)
            }
        }
    }
}
