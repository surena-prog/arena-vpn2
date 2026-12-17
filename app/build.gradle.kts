import java.io.File
import java.time.Instant
import java.util.concurrent.TimeUnit
import org.gradle.api.GradleException

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

val enableAbiSplits = project.findProperty("splitApks")?.toString()?.toBoolean() ?: false
val allowMissingNativeLibs =
    project.findProperty("allowMissingNativeLibs")?.toString()?.toBoolean() ?: false
val allSupportedAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
val requiredNativeBinaries = mapOf(
    "libarena_jni.so" to 65_536L,
    "libshroudlycore_jni.so" to 24_576L,
    "libhev-socks5-tunnel.so" to 65_536L,
    "liblyrebird.so" to 65_536L,
    "libpsiphon.so" to 65_536L,
    "libgeph5.so" to 65_536L
)
val jniLibsRoot = File(projectDir, "src/main/jniLibs")
val populatedNativeAbis = allSupportedAbis.filter { abi ->
    val abiDir = File(jniLibsRoot, abi)
    requiredNativeBinaries.all { (so, minBytes) ->
        val f = File(abiDir, so)
        f.isFile && f.length() > minBytes
    }
}
val requestedTargetAbis = project.findProperty("targetAbis")?.toString()
    ?.split(',')
    ?.map { it.trim() }
    ?.filter { it in allSupportedAbis }
    .orEmpty()
val effectiveAbis = when {
    requestedTargetAbis.isNotEmpty() -> requestedTargetAbis
    populatedNativeAbis.isNotEmpty() -> populatedNativeAbis
    enableAbiSplits -> allSupportedAbis
    else -> listOf("arm64-v8a")
}

// Reproducible: prefer git commit count (deterministic per commit) over wall-clock
// ticks, so the same source always yields the same versionCode (F-Droid, SBOM).
// Fallback to time ticks when git is unavailable (local tarball).
val gitCountVersionCode: Int? = runCatching {
    val proc = ProcessBuilder("git", "rev-list", "--count", "HEAD")
        .redirectErrorStream(true).start()
    proc.waitFor(2, TimeUnit.SECONDS)
    proc.inputStream.bufferedReader().readText().trim().toInt()
}.getOrNull()
// Keep versionCode above the previous 2.4.x line so existing installs can upgrade,
// even though the user-facing versionName restarted at 1.0.0.
val defaultTickVersionCode = 25_000_000 + (gitCountVersionCode
    ?: (((System.currentTimeMillis() / 1000L) - 1_735_689_600L).coerceAtLeast(1L) / 10L).toInt())
val computedVersionCode = System.getenv("ARENA_VERSION_CODE")?.toIntOrNull() ?: defaultTickVersionCode
val ciRunNumber = System.getenv("GITHUB_RUN_NUMBER")?.takeIf { it.isNotBlank() }
// 1.2.0 = the LN-31 correctness + v2.5.0 exposure release (see CHANGELOG.md).
val computedVersionName = if (ciRunNumber != null) "1.2.0-r$ciRunNumber" else "1.2.0"

val gitCommitShort = (System.getenv("GITHUB_SHA")?.take(7) ?: "local")
    .replace("\\", "").replace("\"", "")
val githubRepoSlug = (System.getenv("GITHUB_REPOSITORY")?.takeIf { it.isNotBlank() }
    ?: "surena-prog/arena-vpn2")
    .replace("\\", "").replace("\"", "")
val buildTimeUtc = Instant.now().toString().take(16).replace('T', ' ') + " UTC"
val nativeCoreStamp = (System.getenv("ARENA_NATIVE_STAMP")?.takeIf { it.isNotBlank() }
    ?: "boring-5.6.1")
    .replace("\\", "").replace("\"", "")
// This is a public trust anchor, not a key carried by the manifest itself. The pinned fallback
// keeps every build (local and CI) verifying arena-update.json against a known key even before
// the repo variable is provisioned; rotation = change this literal together with the CI secret
// ARENA_UPDATE_SIGNING_PRIVATE_KEY_B64. An empty or malformed anchor is rejected fail-closed.
val pinnedUpdateManifestPublicKeyHex =
    "7485b107833ff07a08678c872db15817f59646fd1a6737dd8f864a90946155f0"
val updateManifestPublicKeyHex = System.getenv("ARENA_UPDATE_PUBLIC_KEY_HEX").orEmpty().trim()
    .ifEmpty { pinnedUpdateManifestPublicKeyHex }
    .also {
        if (!it.matches(Regex("[0-9a-fA-F]{64}"))) {
            throw GradleException("ARENA_UPDATE_PUBLIC_KEY_HEX must be exactly 32-byte Ed25519 hex")
        }
    }

android {
    namespace = "com.arena.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.arena.vpn"
        minSdk = 29
        targetSdk = 35
        versionCode = computedVersionCode
        versionName = computedVersionName

        buildConfigField("String", "GIT_COMMIT", "\"$gitCommitShort\"")
        buildConfigField("String", "GITHUB_REPO", "\"$githubRepoSlug\"")
        buildConfigField("String", "BUILD_TIME_UTC", "\"$buildTimeUtc\"")
        buildConfigField("String", "NATIVE_CORE_STAMP", "\"$nativeCoreStamp\"")
        buildConfigField("String", "UPDATE_MANIFEST_PUBLIC_KEY_HEX", "\"$updateManifestPublicKeyHex\"")

        vectorDrawables {
            useSupportLibrary = true
        }

        if (!enableAbiSplits) {
            ndk {
                // Only package ABIs whose complete native library set is present so AndroidX
                // companion .so files never create partial ABI directories in single-ABI builds.
                abiFilters += effectiveAbis
            }
        }
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    signingConfigs {
        create("releaseSigning") {
            val ksPath = System.getenv("SIGNING_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
            if (ksPath != null) {
                val externalKeystore = File(ksPath)
                if (!externalKeystore.isFile) {
                    throw GradleException("SIGNING_KEYSTORE_PATH does not point to a file")
                }
                val storePass = System.getenv("SIGNING_STORE_PASSWORD")
                    ?: throw GradleException("SIGNING_STORE_PASSWORD is required with SIGNING_KEYSTORE_PATH")
                val alias = System.getenv("SIGNING_KEY_ALIAS")
                    ?: throw GradleException("SIGNING_KEY_ALIAS is required with SIGNING_KEYSTORE_PATH")
                val keyPass = System.getenv("SIGNING_KEY_PASSWORD")
                    ?: throw GradleException("SIGNING_KEY_PASSWORD is required with SIGNING_KEYSTORE_PATH")
                storeFile = externalKeystore
                storePassword = storePass
                keyAlias = alias
                keyPassword = keyPass
            }
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            val releaseKs = signingConfigs.getByName("releaseSigning")
            signingConfig = if (releaseKs.storeFile != null) {
                releaseKs
            } else {
                // CI passes -PrequireReleaseSigning so a misconfigured secret can never ship a
                // debug-signed "release"; local contributors keep the debug fallback but see it.
                if (project.hasProperty("requireReleaseSigning")) {
                    throw GradleException(
                        "requireReleaseSigning is set but SIGNING_KEYSTORE_PATH was not provided — " +
                            "refusing to debug-sign a release APK"
                    )
                }
                logger.warn(
                    "!!! Release APK is being signed with the DEBUG key (SIGNING_KEYSTORE_PATH unset) — " +
                        "do not distribute this build."
                )
                signingConfigs.getByName("debug")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    splits {
        abi {
            isEnable = enableAbiSplits
            reset()
            include(*effectiveAbis.toTypedArray())
            // Only emit a fat universal APK when packaging multiple ABIs simultaneously
            isUniversalApk = effectiveAbis.size > 1
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            // Required so Android extracts liblyrebird.so and libpsiphon.so into
            // applicationInfo.nativeLibraryDir with executable permissions under SELinux W^X.
            useLegacyPackaging = true
            keepDebugSymbols += setOf(
                "**/liblyrebird.so",
                "**/libpsiphon.so",
                "**/libgeph5.so",
                "**/libarena_jni.so",
                "**/libshroudlycore_jni.so",
                "**/libhev-socks5-tunnel.so",
                "**/libandroidx.graphics.path.so"
            )
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

// Keep the expected Kotlin source inventory explicit without deleting developer files.
val canonicalMainKt = setOf(
    "com/arena/vpn/ArenaApplication.kt",
    "com/arena/vpn/MainActivity.kt",
    "com/arena/vpn/core/AetherCommandBuilder.kt",
    "com/arena/vpn/core/ArenaNative.kt",
    "com/arena/vpn/data/ArenaRepository.kt",
    "com/arena/vpn/data/BackupVaultManager.kt",
    "com/arena/vpn/data/NetworkCacheStore.kt",
    "com/arena/vpn/data/NetworkPolicyManager.kt",
    "com/arena/vpn/data/AtomicFileWriter.kt",
    "com/arena/vpn/data/CrossProcessFileLock.kt",
    "com/arena/vpn/data/NetworkFingerprintPolicy.kt",
    "com/arena/vpn/data/PhysicalNetworkResolver.kt",
    "com/arena/vpn/data/PhysicalNetworkSelectionPolicy.kt",
    "com/arena/vpn/data/StarterProfileFactory.kt",
    "com/arena/vpn/data/StoreLockPolicy.kt",
    "com/arena/vpn/data/StoreMergePolicy.kt",
    "com/arena/vpn/data/StoreMigrationPolicy.kt",
    "com/arena/vpn/diagnostics/ArenaDiagnostics.kt",
    "com/arena/vpn/diagnostics/ArenaFlightRecorder.kt",
    "com/arena/vpn/diagnostics/DiagnosticsLogIds.kt",
    "com/arena/vpn/diagnostics/DpiFingerprint.kt",
    "com/arena/vpn/diagnostics/HealthPing.kt",
    "com/arena/vpn/geph/GephRelaySession.kt",
    "com/arena/vpn/i18n/Strings.kt",
    "com/arena/vpn/model/ArenaModels.kt",
    "com/arena/vpn/data/StoreCipher.kt",
    "com/arena/vpn/model/ChainTitles.kt",
    "com/arena/vpn/model/IranDirectData.kt",
    "com/arena/vpn/model/ShroudlyEvent.kt",
    "com/arena/vpn/service/AetherJobReaper.kt",
    "com/arena/vpn/service/AetherSessionManager.kt",
    "com/arena/vpn/service/ConnectCoalescingPolicy.kt",
    "com/arena/vpn/service/MonitorLoopGuardian.kt",
    "com/arena/vpn/service/ServiceWatchersManager.kt",
    "com/arena/vpn/service/ShroudlyChainPlanner.kt",
    "com/arena/vpn/service/TunManager.kt",
    "com/arena/vpn/service/TelemetryManager.kt",
    "com/arena/vpn/ui/components/BatteryOptPromptDialog.kt",
    "com/arena/vpn/ui/components/CleanScanPromptDialog.kt",
    "com/arena/vpn/ui/components/OnboardingDialog.kt",
    "com/arena/vpn/util/BackupCrypto.kt",
    "com/arena/vpn/util/LogBuffer.kt",
    "com/arena/vpn/util/ModemConcurrencyLimiter.kt",
    "com/arena/vpn/util/QrCodeUtil.kt",
    "com/arena/vpn/service/BlockCheckCoordinator.kt",
    "com/arena/vpn/service/WidgetRefreshManager.kt",
    "com/arena/vpn/service/ServiceNotificationManager.kt",
    "com/arena/vpn/service/NetworkSenseResolver.kt",
    "com/arena/vpn/service/VlessEndpointApplier.kt",
    "com/arena/vpn/service/VpnPortProbeManager.kt",
    "com/arena/vpn/service/GatewayPersistenceManager.kt",
    "com/arena/vpn/service/CoreSessionSnapshotReader.kt",
    "com/arena/vpn/service/TunnelStageMapper.kt",
    "com/arena/vpn/service/WarmHttpProbe.kt",
    "com/arena/vpn/service/SocksAuthResolver.kt",
    "com/arena/vpn/service/OpResultDispatcher.kt",
    "com/arena/vpn/service/VlessPoolSyncManager.kt",
    "com/arena/vpn/service/RoamingCoordinator.kt",
    "com/arena/vpn/service/VlessStandaloneOrchestrator.kt",
    "com/arena/vpn/service/ShroudlyTelemetryLoop.kt",
    "com/arena/vpn/service/TunnelCascadeOrchestrator.kt",
    "com/arena/vpn/service/TelemetryLoop.kt",
    "com/arena/vpn/service/SmartNetworkScanOrchestrator.kt",
    "com/arena/vpn/service/VlessEndpointResolver.kt",
    "com/arena/vpn/service/TunneledVlessRecovery.kt",
    "com/arena/vpn/service/ShroudlyIpBlockHandler.kt",
    "com/arena/vpn/service/ShroudlyDirectOrchestrator.kt",
    "com/arena/vpn/service/HybridDetourHelper.kt",
    "com/arena/vpn/service/VlessCleanScanOrchestrator.kt",
    "com/arena/vpn/service/ShroudlyBlockCheckOrchestrator.kt",
    "com/arena/vpn/service/SystemDispatchHandler.kt",
    "com/arena/vpn/service/TunnelOrchestrator.kt",
    "com/arena/vpn/service/AetherBridgeOrchestrator.kt",
    "com/arena/vpn/diagnostics/LiveDiagnostics.kt",
    "com/arena/vpn/service/ArenaAutomationReceiver.kt",
    "com/arena/vpn/data/ProfileSubscription.kt",
    "com/arena/vpn/data/SubscriptionUpdater.kt",
    "com/arena/vpn/service/ArenaBootReceiver.kt",
    "com/arena/vpn/service/ArenaIpc.kt",
    "com/arena/vpn/service/ArenaTileService.kt",
    "com/arena/vpn/service/ArenaVpnService.kt",
    "com/arena/vpn/service/AutoPilotSupervisor.kt",
    "com/arena/vpn/service/ConnectBudgets.kt",
    "com/arena/vpn/service/DestroyTeardownBudget.kt",
    "com/arena/vpn/service/HevStopGuard.kt",
    "com/arena/vpn/service/StandbyPowerController.kt",
    "com/arena/vpn/service/ShroudlyDirectStallMonitor.kt",
    "com/arena/vpn/service/ShroudlyScanValidity.kt",
    "com/arena/vpn/service/SmartNetworkSense.kt",
    "com/arena/vpn/service/TunnelLeakSelfTester.kt",
    "com/arena/vpn/shroudly/ShroudlyAdBlocker.kt",
    "com/arena/vpn/shroudly/ShroudlyDnsStack.kt",
    "com/arena/vpn/shroudly/ShroudlyEngineSession.kt",
    "com/arena/vpn/shroudly/ShroudlyNative.kt",
    "com/arena/vpn/shroudly/VlessScanBudget.kt",
    "com/arena/vpn/ui/ArenaViewModel.kt",
    "com/arena/vpn/ui/InstalledAppsPolicy.kt",
    "com/arena/vpn/ui/VpnPermissionLaunchActivity.kt",
    "com/arena/vpn/ui/components/ArenaDesignSystem.kt",
    "com/arena/vpn/ui/components/QrScannerDialog.kt",
    "com/arena/vpn/ui/components/OrbitalPowerCore.kt",
    "com/arena/vpn/ui/screens/GlobalNetworkScreen.kt",
    "com/arena/vpn/ui/screens/OrbitalHomeScreen.kt",
    "com/arena/vpn/ui/screens/ProfileEditorScreen.kt",
    "com/arena/vpn/ui/screens/ProfilesScreen.kt",
    "com/arena/vpn/ui/screens/SplitTunnelDialog.kt",
    "com/arena/vpn/ui/screens/SystemAndStyleScreen.kt",
    "com/arena/vpn/ui/screens/VlessCleanScannerScreen.kt",
    "com/arena/vpn/ui/theme/ArenaTheme.kt",
    "com/arena/vpn/util/FormatUtils.kt",
    "com/arena/vpn/util/Socks5.kt",
    "com/arena/vpn/util/SurfaceRefresh.kt",
    "com/arena/vpn/vless/VlessCleanEndpointMemory.kt",
    "com/arena/vpn/vless/VlessCleanIpScanner.kt",
    "com/arena/vpn/vless/VlessDesyncAutoMemory.kt",
    "com/arena/vpn/vless/VlessTlsSupport.kt",
    "com/arena/vpn/vless/VlessWsEngineSession.kt",
    "com/arena/vpn/vless/VlessAdaptiveTlsEngine.kt",
    "com/arena/vpn/vless/VlessCandidateManager.kt",
    "com/arena/vpn/vless/VlessDnsProbe.kt",
    "com/arena/vpn/vless/VlessListenerEngine.kt",
    "com/arena/vpn/vless/VlessRelayEngine.kt",
    "com/arena/vpn/vless/VlessUdpRelay.kt",
    "com/arena/vpn/vless/VlessWarmPoolHealth.kt",
    "com/arena/vpn/vless/VlessWarmDialer.kt",
    "com/arena/vpn/vless/VlessSocksCodec.kt",
    "com/arena/vpn/vless/VlessWarmPoolManager.kt",
    "com/arena/vpn/vless/VlessStreamPoolManager.kt",
    "com/arena/vpn/vless/VlessDialCoordinator.kt",
    "com/arena/vpn/vless/VlessDesyncEngine.kt",
    "com/arena/vpn/vless/VlessDeceptionSocket.kt",
    "com/arena/vpn/vless/VlessSplitSockets.kt",
    "com/arena/vpn/vless/VlessWsProtocol.kt",
    "com/arena/vpn/widget/ArenaCompactWidgetProvider.kt",
    "com/arena/vpn/widget/ArenaControlWidgetProvider.kt",
    "com/arena/vpn/widget/ArenaWidgetConfigActivity.kt",
    "hev/htproxy/TProxyService.kt"
)
val canonicalTestKt = setOf(
    "com/arena/vpn/ShroudlySuiteTest.kt",
    "com/arena/vpn/core/AetherCommandBuilderTest.kt",
    "com/arena/vpn/data/AtomicFileWriterTest.kt",
    "com/arena/vpn/data/CrossProcessFileLockTest.kt",
    "com/arena/vpn/data/NetworkCacheScopedEndpointTest.kt",
    "com/arena/vpn/data/NetworkCacheStoreV4TrapTest.kt",
    "com/arena/vpn/data/NetworkCacheStoreTransactionTest.kt",
    "com/arena/vpn/data/NetworkFingerprintPolicyTest.kt",
    "com/arena/vpn/data/NotificationLanguageReadTest.kt",
    "com/arena/vpn/data/PhysicalNetworkSelectionPolicyTest.kt",
    "com/arena/vpn/data/StarterProfileFactoryTest.kt",
    "com/arena/vpn/data/StoreCipherDowngradeTest.kt",
    "com/arena/vpn/data/StoreLockPolicyTest.kt",
    "com/arena/vpn/data/StoreMergePolicyTest.kt",
    "com/arena/vpn/data/StoreMigrationPolicyTest.kt",
    "com/arena/vpn/data/StoreSchemaCompatibilityTest.kt",
    "com/arena/vpn/data/SubscriptionImportTest.kt",
    "com/arena/vpn/diagnostics/ArenaDiagnosticsTest.kt",
    "com/arena/vpn/diagnostics/DpiFingerprintTest.kt",
    "com/arena/vpn/geph/GephRelaySuiteTest.kt",
    "com/arena/vpn/i18n/ArenaStringsParityTest.kt",
    "com/arena/vpn/model/BatteryOptPromptTest.kt",
    "com/arena/vpn/model/GlobalSettingsIpv6PreferenceTest.kt",
    "com/arena/vpn/model/OnboardingStateTest.kt",
    "com/arena/vpn/model/VlessScanPolicyDefaultTest.kt",
    "com/arena/vpn/service/AetherJobReaperTest.kt",
    "com/arena/vpn/service/ArenaIntentContractTest.kt",
    "com/arena/vpn/service/ConnectBudgetsTest.kt",
    "com/arena/vpn/service/ConnectCoalescingPolicyTest.kt",
    "com/arena/vpn/service/DestroyTeardownBudgetTest.kt",
    "com/arena/vpn/service/HevStopGuardTest.kt",
    "com/arena/vpn/service/AutoPilotSupervisorTest.kt",
    "com/arena/vpn/service/AutoPilotV4TrapTest.kt",
    "com/arena/vpn/service/KotlinInventoryGateTest.kt",
    "com/arena/vpn/service/CiGateReachabilityTest.kt",
    "com/arena/vpn/service/MonitorLoopGuardianTest.kt",
    "com/arena/vpn/shroudly/ShroudlyNativeTcpHealthContractTest.kt",
    "com/arena/vpn/ui/InstalledAppsPolicyTest.kt",
    "com/arena/vpn/service/ShroudlyDirectStallMonitorTest.kt",
    "com/arena/vpn/service/ShroudlyScanValidityTest.kt",
    "com/arena/vpn/service/NativeBuildScriptContractTest.kt",
    "com/arena/vpn/shroudly/DohRouteCandidateTest.kt",
    "com/arena/vpn/shroudly/ShroudlyHttp1Test.kt",
    "com/arena/vpn/shroudly/VlessScanBudgetTest.kt",
    "com/arena/vpn/service/SmartNetworkSenseTest.kt",
    "com/arena/vpn/service/ResilienceAndLeakSuiteTest.kt",
    "com/arena/vpn/util/ModemConcurrencyLimiterTest.kt",
    "com/arena/vpn/vless/VlessEmbeddedDesyncTest.kt",
    "com/arena/vpn/vless/VlessLn27PacingAndSpreadingTest.kt",
    "com/arena/vpn/vless/VlessLn31DesyncFirstFlightTest.kt",
    "com/arena/vpn/vless/VlessDeceptionTest.kt",
    "com/arena/vpn/vless/VlessPersistentUdpFaultTest.kt",
    "com/arena/vpn/vless/VlessPersistentUdpTest.kt",
    "com/arena/vpn/vless/VlessProbeOnlyDialTest.kt",
    "com/arena/vpn/vless/VlessRealServerUdpIntegrationTest.kt",
    "com/arena/vpn/vless/VlessSessionWatchdogTest.kt",
    "com/arena/vpn/vless/VlessStreamHealthTest.kt",
    "com/arena/vpn/vless/VlessStreamSlotsTest.kt",
    "com/arena/vpn/vless/VlessTlsSupportTest.kt",
    "com/arena/vpn/vless/VlessUdpTestSupport.kt",
    "com/arena/vpn/vless/VlessWireFamilyTest.kt",
    "com/arena/vpn/vless/VlessWireFormatTest.kt",
    "com/arena/vpn/vless/VlessWsFrameValidationTest.kt",
    "com/arena/vpn/vless/VlessFuzzTest.kt",
    "com/arena/vpn/vless/VlessRelayIntegrationTest.kt",
    "com/arena/vpn/vless/VlessWsSuiteTest.kt",
    "com/arena/vpn/vless/VlessZeroRttAndObfsTest.kt",
    "com/arena/vpn/vless/VlessV4TrapOutcomeTest.kt"
)

/**
 * The canonical inventory is a list of every Kotlin file this project compiles, and it is checked in
 * both directions on purpose:
 *
 *  - a file on disk that the list does not name is *unreviewed code*: it compiles, ships and no one
 *    remembers deciding it should exist (this is the case the gate was built for);
 *  - a name in the list with no file behind it means a rename or a delete that did not update the
 *    list, so the list stops describing the build and starts describing history.
 *
 * Neither is a compile error, which is why this fails here instead of on a device. The message names
 * the set to edit and the one command that reproduces every file-level gate without a toolchain.
 */
fun verifyCanonicalKotlinSources(root: File, allowedRelativePaths: Set<String>, setName: String) {
    if (!root.exists()) return
    val onDisk = root.walkTopDown()
        .filter { it.isFile && it.extension == "kt" }
        .map { it.relativeTo(root).invariantSeparatorsPath }
        .toSet()
    val unexpected = (onDisk - allowedRelativePaths).sorted()
    val missing = (allowedRelativePaths - onDisk).sorted()
    if (unexpected.isEmpty() && missing.isEmpty()) return

    // Opt-in, loud bypass for mirrors that rsync this tree into another repository and carry Kotlin
    // files of their own. It prints every path it ignored, so a build that used it says so in its
    // own log instead of passing quietly. This repository never sets it.
    val allowUnregistered =
        findProperty("inventory.allowUnregistered")?.toString()?.equals("true", ignoreCase = true) == true ||
            System.getenv("ARENA_INVENTORY_ALLOW_UNREGISTERED") == "1"
    if (allowUnregistered) {
        println(
            "WARNING: inventory bypassed for $setName (inventory.allowUnregistered). Ignored: " +
                (unexpected.map { "+$it" } + missing.map { "-$it (missing)" }).joinToString(", ")
        )
        return
    }
    val message = StringBuilder()
    message.append("Kotlin source inventory `").append(setName)
        .append("` does not match ").append(root.path).append(".\n")
    if (unexpected.isNotEmpty()) {
        message.append("On disk but not registered in `").append(setName)
            .append("` (app/build.gradle.kts) — add each path, or delete the file if it is a ")
            .append("leftover:\n")
        unexpected.forEach { message.append("  + ").append(it).append('\n') }
    }
    if (missing.isNotEmpty()) {
        message.append("Registered in `").append(setName)
            .append("` but absent on disk — a rename or a delete that did not update ")
            .append("app/build.gradle.kts:\n")
        missing.forEach { message.append("  - ").append(it).append('\n') }
    }
    message.append("Fix: python3 scripts/sync-kotlin-inventory.py --write   ")
    message.append("(then review the diff; it only adds/removes inventory lines)\n")
    message.append("If this checkout is a mirror that cannot run the fixer, set ")
    message.append("ARENA_INVENTORY_ALLOW_UNREGISTERED=1 to proceed loudly.\n")
    message.append("Reproduce without a toolchain: bash scripts/preflight.sh")
    throw GradleException(message.toString())
}
verifyCanonicalKotlinSources(File(projectDir, "src/main/java"), canonicalMainKt, "canonicalMainKt")
verifyCanonicalKotlinSources(File(projectDir, "src/test/java"), canonicalTestKt, "canonicalTestKt")

// Hard build-time guard: never allow assembleDebug/assembleRelease to silently produce an APK
// without libarena_jni.so & companion native binaries (which causes "Native engine unavailable").
val verifyArenaNativeLibraries = tasks.register("verifyArenaNativeLibraries") {
    group = "verification"
    description = "Verifies that prebuilt Rust/C/Go native .so libraries exist in app/src/main/jniLibs before packaging APKs."
    doLast {
        if (allowMissingNativeLibs) return@doLast
        val requiredAbis = if (requestedTargetAbis.isNotEmpty()) {
            requestedTargetAbis
        } else if (enableAbiSplits) {
            allSupportedAbis
        } else {
            val ready = allSupportedAbis.filter { abi ->
                val abiDir = File(jniLibsRoot, abi)
                requiredNativeBinaries.all { (so, minBytes) ->
                    val f = File(abiDir, so)
                    f.isFile && f.length() > minBytes
                }
            }
            if (ready.isEmpty()) listOf("arm64-v8a") else ready
        }

        val missing = mutableListOf<String>()
        for (abi in requiredAbis) {
            val abiDir = File(jniLibsRoot, abi)
            for ((so, minBytes) in requiredNativeBinaries) {
                val f = File(abiDir, so)
                if (!f.isFile || f.length() <= minBytes) {
                    missing += "app/src/main/jniLibs/$abi/$so"
                }
            }
        }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "Arena native engine libraries are missing or empty!\n" +
                    "Missing files:\n  - " + missing.joinToString("\n  - ") + "\n" +
                    "Fetch prebuilt native binaries in seconds via `./scripts/fetch-native.sh` " +
                    "or compile from source via `./scripts/build-native.sh`."
            )
        }
    }
}

tasks.matching {
    it.name == "mergeReleaseJniLibFolders" || it.name == "mergeDebugJniLibFolders"
}.configureEach {
    dependsOn(verifyArenaNativeLibraries)
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.zxing.core)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.mlkit.barcode.scanning)

    testImplementation(libs.junit)
    // ArenaStringsParityTest reflects over ArenaStrings fields.
    testImplementation(kotlin("reflect"))
}
