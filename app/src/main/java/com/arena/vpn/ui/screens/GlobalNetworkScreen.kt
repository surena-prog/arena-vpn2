package com.arena.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.diagnostics.ArenaFlightRecorder
import com.arena.vpn.diagnostics.HealthPing
import com.arena.vpn.diagnostics.LiveDiagnostics
import com.arena.vpn.model.*
import com.arena.vpn.service.BatteryOptimizationStatus
import com.arena.vpn.service.SmartNetworkSense
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlyCustomDnsSpec
import com.arena.vpn.ui.InstalledAppItem
import com.arena.vpn.ui.components.ArenaHubCard
import com.arena.vpn.ui.components.ArenaSectionCard
import com.arena.vpn.ui.components.ArenaSubPageHost
import com.arena.vpn.ui.components.ArenaSubPageScaffold
import com.arena.vpn.ui.components.ArenaSwitchRow
import com.arena.vpn.ui.theme.LocalAuraColors
import com.arena.vpn.util.FormatUtils
import java.text.SimpleDateFormat
import java.util.Locale

enum class NetworkHubPage {
    SMART_NETWORK_SENSE,
    SPLIT_AND_RUN_MODE,
    DATA_SAVER,
    SHROUDLY_SUITE,
    LEAK_AND_KILLSWITCH,
    AUTOPILOT_AND_ISP_CACHE,
    TUN_PORTS_AND_DNS,
    WARP_IDENTITIES,
    LIVE_DIAGNOSTICS
}

@Composable
fun GlobalNetworkScreen(
    settings: GlobalSettings,
    telemetry: RuntimeTelemetry = RuntimeTelemetry(),
    currentSenseSnapshot: NetworkSenseSnapshot? = null,
    runningSmartSense: Boolean = false,
    testingLeaks: Boolean = false,
    batteryOptStatus: BatteryOptimizationStatus = BatteryOptimizationStatus(),
    networkCacheDb: NetworkCacheDatabase,
    diagnosingNetwork: Boolean,
    adBlockBusy: Boolean,
    blockCheckState: ShroudlyBlockCheckState,
    learnedState: ShroudlyLearnedState,
    liveDiagnostics: LiveDiagnostics = LiveDiagnostics(),
    needsReconnect: Boolean = false,
    privateDnsHost: String = "",
    installedApps: List<InstalledAppItem>,
    appsLoading: Boolean,
    identityFiles: List<String>,
    identityBusy: Boolean,
    requestedPage: NetworkHubPage? = null,
    requestedPageSignal: Int = 0,
    onSelectEngineMode: (CoreEngineMode) -> Unit,
    onUpdateSettings: (Boolean, (GlobalSettings) -> GlobalSettings) -> Unit,
    onRunSmartSenseNow: () -> Unit = {},
    onResetSmartSenseToAuto: () -> Unit = {},
    onDiagnoseNetwork: () -> Unit,
    onRunLeakTest: () -> Unit = {},
    onRequestUnrestrictedBattery: () -> Unit = {},
    onOpenVpnSettings: () -> Unit = {},
    onClearNetworkCache: () -> Unit,
    onRefreshAdBlock: () -> Unit,
    onRefreshLearned: () -> Unit,
    onForgetLearned: (ShroudlyLearnedEntry) -> Unit,
    onStartBlockCheck: (ShroudlyBlockCheckPack) -> Unit,
    onStartCustomBlockCheck: (String) -> Unit,
    onCancelBlockCheck: () -> Unit = {},
    onApplyBlockCheckPreset: (ShroudlyBlockCheckState) -> Unit,
    onReconnect: () -> Unit = {},
    onOpenPrivateDnsSettings: () -> Unit = {},
    onOpenSplitApps: () -> Unit,
    onRegisterIdentity: (String) -> Unit,
    onWipeIdentities: () -> Unit,
    onToggleDomainDetour: (String, Boolean) -> Unit = { _, _ -> },
    onToggleDomainBlocked: (String, Boolean) -> Unit = { _, _ -> },
    onToggleDomainOnly: (String, Boolean) -> Unit = { _, _ -> }
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    var currentPage by remember { mutableStateOf<NetworkHubPage?>(null) }
    var lastHandledSignal by remember { mutableIntStateOf(0) }
    LaunchedEffect(requestedPageSignal) {
        if (requestedPageSignal > lastHandledSignal) {
            lastHandledSignal = requestedPageSignal
            currentPage = requestedPage
        }
    }

    val topSense = telemetry.networkSense ?: currentSenseSnapshot
    val resolvedSense = remember(settings, topSense) {
        SmartNetworkSense.applyTo(settings, topSense, topSense?.isWifi ?: false)
    }
    val effectiveSettings = resolvedSense.effectiveSettings

    var showSplitDialog by remember { mutableStateOf(false) }
    var confirmLanShare by remember { mutableStateOf(false) }
    var confirmBlockCheck by remember { mutableStateOf(false) }
    var confirmBlockCheckName by remember { mutableStateOf("") }
    var confirmBlockCheckToken by remember { mutableStateOf("") }
    var confirmBlockCheckEngine by remember { mutableStateOf(settings.engineMode) }
    var confirmBlockCheckCustom by remember { mutableStateOf("") }
    var customBlockCheckHosts by remember { mutableStateOf("") }
    var showLearned by remember { mutableStateOf(false) }
    var learnedFilter by remember { mutableStateOf("") }
    var learnedLimit by remember { mutableIntStateOf(30) }
    var entryToForget by remember { mutableStateOf<ShroudlyLearnedEntry?>(null) }
    var showNativePresets by remember { mutableStateOf(false) }
    var nativePresetFilter by remember { mutableStateOf("") }
    if (confirmBlockCheck) {
        val preset = blockCheckState.recommendedPreset
        AlertDialog(
            onDismissRequest = { confirmBlockCheck = false },
            title = { Text(if (isFa) "اعمال پیشنهاد BlockCheck؟" else "Apply BlockCheck suggestion?") },
            text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(if (isFa) "پیشنهاد اسکن بدون ECH؛ نتیجهٔ محدود به هدف‌های آزمایش‌شده است. در اتصال فعال، اعمال آن اتصال مجدد را درخواست می‌کند."
                    else "This ECH-less scan is limited to the tested targets. Applying it requests reconnection when a session is active.")
                Text(preset.badge, fontWeight = FontWeight.Bold)
                Text(preset.spec, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                Text(if (isFa) "پیشنهاد سراسری است و با یادگیری هر دامنه یکسان نیست." else "A global selection is not the same as per-host learning.", style = MaterialTheme.typography.bodySmall)
                if (settings.shroudlyCustomStrategySpec.isNotBlank()) {
                    Text(if (isFa) "فرمول سفارشی فعلی پاک می‌شود." else "The current custom strategy will be cleared.", style = MaterialTheme.typography.bodySmall)
                }
                if (settings.engineMode != CoreEngineMode.VLESS_ENGINE && settings.engineMode != CoreEngineMode.SHROUDLY_DIRECT) {
                    Text(if (isFa) "موتور انتخاب‌شده به Shroudly Direct تغییر می‌کند." else "The selected engine will change to Shroudly Direct.", style = MaterialTheme.typography.bodySmall)
                }
            } },
            confirmButton = { TextButton(onClick = {
                confirmBlockCheck = false
                if (blockCheckState.completed && blockCheckState.openedCount > 0 &&
                    blockCheckState.recommendedC11Strategy == confirmBlockCheckName &&
                    blockCheckState.validityToken.isNotBlank() && blockCheckState.validityToken == confirmBlockCheckToken &&
                    settings.engineMode == confirmBlockCheckEngine && settings.shroudlyCustomStrategySpec == confirmBlockCheckCustom) {
                    onApplyBlockCheckPreset(blockCheckState)
                }
            }) { Text(if (isFa) "اعمال" else "Apply") } },
            dismissButton = { TextButton(onClick = { confirmBlockCheck = false }) { Text(if (isFa) "انصراف" else "Cancel") } }
        )
    }
    entryToForget?.let { entry ->
        AlertDialog(
            onDismissRequest = { entryToForget = null },
            title = { Text(if (isFa) "حذف یادگیری ذخیره‌شده؟" else "Remove saved learning?") },
            text = { Text(if (isFa) "فقط ردیف ${entry.host} (${entry.kind}) از ذخیره حذف می‌شود؛ ردیف‌های دیگر باقی می‌مانند. حافظهٔ موتور فعال تا اتصال مجدد باقی می‌ماند و پس از آن ممکن است دوباره آموخته شود."
                else "Only the ${entry.host} (${entry.kind}) entry is removed; other entries remain. Live engine memory remains until reconnect, and it may be learned again later.") },
            confirmButton = { TextButton(onClick = { onForgetLearned(entry); entryToForget = null }) { Text(if (isFa) "حذف" else "Remove") } },
            dismissButton = { TextButton(onClick = { entryToForget = null }) { Text(if (isFa) "انصراف" else "Cancel") } }
        )
    }
    if (confirmLanShare) {
        AlertDialog(
            onDismissRequest = { confirmLanShare = false },
            title = { Text(if (isFa) "اشتراک پراکسی بدون احراز هویت؟" else "Share an unauthenticated proxy?") },
            text = { Text(if (isFa)
                "این گزینه می‌تواند پراکسی را روی همهٔ رابط‌های IPv4 (0.0.0.0)، نه فقط هات‌اسپات، بدون رمز در دسترس قرار دهد. دستگاه‌های دارای دسترسی شبکه ممکن است از اتصال و سهمیهٔ شما استفاده کنند. فقط روی شبکهٔ مورد اعتماد فعال کنید و پس از استفاده خاموش کنید."
                else "This can expose an unauthenticated proxy on all IPv4 interfaces (0.0.0.0), not just the hotspot. Reachable devices may use your connection and data allowance. Enable only on a trusted network and turn it off after use.") },
            confirmButton = { TextButton(onClick = {
                confirmLanShare = false
                onUpdateSettings(true) { it.copy(allowLanShare = true) }
            }) { Text(if (isFa) "خطر را می‌پذیرم؛ فعال کن" else "Accept risk and enable") } },
            dismissButton = { TextButton(onClick = { confirmLanShare = false }) {
                Text(if (isFa) "لغو" else "Cancel")
            } }
        )
    }


    ArenaSubPageHost(
        currentPage = currentPage,
        hubContent = {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 18.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(11.dp)
            ) {
                Text(
                    text = strings.globalNetTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = if (isFa) {
                        "هر بخش را لمس کنید تا وارد صفحهٔ اختصاصی همان تنظیمات شوید"
                    } else {
                        "Select any category to open its dedicated configuration page"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (privateDnsHost.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.85f),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = if (isFa) {
                                    "Private DNS سیستم ($privateDnsHost) ممکن است بر مسیر DNS اثر بگذارد"
                                } else {
                                    "Android Private DNS ($privateDnsHost) may affect DNS routing"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = onOpenPrivateDnsSettings) {
                                Text(if (isFa) "اصلاح" else "Fix", fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(2.dp))

                // 0. Smart Network Sense (SNS-01..05) — Unified Auto/Manual Network Sensor
                val liveSense = telemetry.networkSense ?: currentSenseSnapshot
                val hasPins = settings.hasAnyManualSensePin()
                val senseBadge = when {
                    !settings.smartNetworkSenseEnabled -> if (isFa) "دستی" else "Manual"
                    runningSmartSense -> if (isFa) "در حال سنجش..." else "Probing..."
                    liveSense != null -> buildString {
                        append(liveSense.shortBadge(strings.lang))
                        if (hasPins) append(if (isFa) " • پین" else " • Pin")
                    }
                    hasPins -> if (isFa) "Auto + پین دستی" else "Auto + Pins"
                    else -> "Auto-Sense"
                }
                ArenaHubCard(
                    title = if (isFa) "سنجش هوشمند خط و تطبیق خودکار (Smart Sense)" else "Smart Network Sense & Auto-Adapt",
                    subtitle = if (isFa) {
                        "تشخیص ۰.۴ ثانیه‌ای IPv6 واقعی/کاذب، QUIC، بهترین MTU و محافظ مودم برای همه موتورها با امکان قفل دستی بدون تداخل"
                    } else {
                        "Sub-480ms IPv6/Phantom-RA, UDP:443 QUIC, MTU & CPE router sensor across all engines with non-conflicting manual pins"
                    },
                    icon = Icons.Rounded.Explore,
                    badgeText = senseBadge,
                    badgeColor = if (settings.smartNetworkSenseEnabled) aura.connectedGlow else aura.primary,
                    onClick = { currentPage = NetworkHubPage.SMART_NETWORK_SENSE }
                )

                // 1. Split Tunneling & Run Mode
                val splitBadge = when {
                    settings.vpnMode == VpnRunMode.PROXY_ONLY -> "Proxy-Only"
                    settings.splitTunnelMode == SplitTunnelMode.ALL_APPS -> if (isFa) "TUN • همه" else "TUN • All"
                    else -> "${settings.selectedApps.size} Apps"
                }
                ArenaHubCard(
                    title = if (isFa) "تفکیک برنامه‌ها و حالت اجرا" else "Split Tunneling & Run Mode",
                    subtitle = if (isFa) {
                        "انتخاب برنامه‌های مجاز یا مستثنی (Split Tunneling) و سوییچ بین TUN سراسری یا فقط پراکسی محلی"
                    } else {
                        "Per-app VPN routing rules and Android TUN vs Proxy-Only listener mode"
                    },
                    icon = Icons.Rounded.Apps,
                    badgeText = splitBadge,
                    onClick = { currentPage = NetworkHubPage.SPLIT_AND_RUN_MODE }
                )

                // 2b. Data Saver — صرفه‌جویی حجم/هزینه (MVP)
                val dataSaverBadge = if (settings.dataSaverEnabled) if (isFa) "فعال • کم‌مصرف" else "On • Saver" else if (isFa) "خاموش" else "Off"
                ArenaHubCard(
                    title = if (isFa) "صرفه‌جویی در مصرف (Data Saver)" else "Data Saver",
                    subtitle = if (isFa) "اسپلیت ایران-بهینه + راهنمای کم‌مصرف — ۲۰-۴۰٪ هزینه کمتر" else "Iran-optimized split + saver guidance — 20-40% less cost",
                    icon = Icons.Rounded.Savings,
                    badgeText = dataSaverBadge,
                    badgeColor = if (settings.dataSaverEnabled) aura.connectedGlow else aura.primary,
                    onClick = { currentPage = NetworkHubPage.DATA_SAVER }
                )

                // 2. Shroudly Anti-DPI, DoH, AdBlock & BlockCheck
                val shroudlyBadge = buildString {
                    append(ShroudlyNativePresets.badgeFor(settings.shroudlyCustomStrategySpec, settings.shroudlyStrategy.badge))
                    if (settings.shroudlyAdBlockEnabled) append(" • AdBlock")
                }
                ArenaHubCard(
                    title = if (isFa) "سپر ضد-DPI شرادلی، DoH و BlockCheck" else "Shroudly Anti-DPI, DoH & BlockCheck",
                    subtitle = if (isFa) {
                        "استراتژی‌های C11، بسته جعلی TCP/UDP، اسکنر محدود BlockCheck، DoH مسابقه‌ای و مسدودساز تبلیغات"
                    } else {
                        "C11 DPI strategies, Fake-SNI/TTL, limited BlockCheck, 14x DoH & engine AdBlocker"
                    },
                    icon = Icons.Rounded.Shield,
                    badgeText = shroudlyBadge,
                    onClick = { currentPage = NetworkHubPage.SHROUDLY_SUITE }
                )

                // 3. Security, Leak Self-Test & OS Kill-Switch
                val leakReport = telemetry.leakReport
                val (leakBadge, leakColor) = when (leakReport?.verdict) {
                    LeakVerdict.SECURE, LeakVerdict.SHIELDED_DIRECT ->
                        (if (isFa) "بررسی محدود ✓" else "Limited checks ✓") to aura.connectedGlow
                    LeakVerdict.LEAK_DETECTED ->
                        (if (isFa) "خطر نشت!" else "Leak!") to aura.errorGlow
                    LeakVerdict.RUNNING ->
                        (if (isFa) "در حال تست..." else "Testing...") to aura.primary
                    else ->
                        (if (settings.autoLeakTestOnConnect) (if (isFa) "تست خودکار" else "Auto") else "Manual") to aura.primary
                }
                ArenaHubCard(
                    title = if (isFa) "بررسی نشت و Kill-Switch" else "Leak Self-Test & Kill-Switch",
                    subtitle = if (isFa) {
                        "پروب‌های محدود DNS و خروجی IP؛ بدون تضمین نبود نشت، همراه تنظیمات Kill-Switch"
                    } else {
                        "Limited DNS and IP egress probes, not proof of no leaks + Android Kill-Switch"
                    },
                    icon = Icons.Rounded.VerifiedUser,
                    badgeText = leakBadge,
                    badgeColor = leakColor,
                    onClick = { currentPage = NetworkHubPage.LEAK_AND_KILLSWITCH }
                )

                // 4. AutoPilot AI & Per-ISP Cache
                val slotCount = networkCacheDb.slots.size
                ArenaHubCard(
                    title = if (isFa) "خلبان خودکار و حافظهٔ اپراتورها" else "AutoPilot AI & Per-ISP Cache",
                    subtitle = if (isFa) {
                        "آبشار هوشمند پروتکل‌ها، واچ‌داگ ضد-فریز بدون قطعی و حافظه اختصاصی آی‌پی تمیز هر اپراتور"
                    } else {
                        "Smart fallback cascade, silent blackhole watchdog & per-carrier clean endpoint memory"
                    },
                    icon = Icons.Rounded.AutoAwesome,
                    badgeText = if (settings.autoPilotEnabled) {
                        if (isFa) "فعال • $slotCount شبکه" else "On • $slotCount ISPs"
                    } else {
                        if (isFa) "خاموش" else "Off"
                    },
                    onClick = { currentPage = NetworkHubPage.AUTOPILOT_AND_ISP_CACHE }
                )

                // 5. TUN Interface, Local Ports & DNS
                ArenaHubCard(
                    title = if (isFa) "رابط TUN، پورت‌های محلی و DNS" else "TUN Interface, Local Ports & DNS",
                    subtitle = if (isFa) {
                        "اندازه MTU، بهینه‌سازی استریم ویدیو HD، اشتراک هات‌اسپات (0.0.0.0) و پورت‌های SOCKS5 / HTTP"
                    } else {
                        "TUN MTU, HD streaming boost, FakeDNS, LAN/Hotspot proxy sharing & SOCKS5/HTTP ports"
                    },
                    icon = Icons.Rounded.SettingsEthernet,
                    badgeText = "MTU ${effectiveSettings.tunMtu} • :${settings.socksPort}",
                    onClick = { currentPage = NetworkHubPage.TUN_PORTS_AND_DNS }
                )

                // 6. WARP & Zero Trust Identities
                ArenaHubCard(
                    title = if (isFa) "کلیدها و هویت‌های کلودفلر WARP" else "WARP & MASQUE Identities",
                    subtitle = if (isFa) {
                        "مدیریت، پیش‌ثبت ۵ کلید رمزنگاری‌شده و نوسازی هویت‌های کلودفلر WARP / MASQUE"
                    } else {
                        "Pre-register, inspect, or rotate saved Cloudflare WARP & MASQUE cryptographic keys"
                    },
                    icon = Icons.Rounded.Key,
                    badgeText = if (identityFiles.isEmpty()) {
                        if (isFa) "خودکار" else "Auto"
                    } else {
                        "${identityFiles.size} Keys"
                    },
                    onClick = { currentPage = NetworkHubPage.WARP_IDENTITIES }
                )

                // 7. Live Diagnostics — جدا و تفکیک‌شده از Shroudly (P5-01)
                val diag = liveDiagnostics
                val diagBadge = when {
                    diag.stage == LiveDiagnostics.Stage.TUN_ACTIVE && diag.packetLossPct == 0 -> if (isFa) "پایدار • ${diag.avgRttMs}ms" else "Stable • ${diag.avgRttMs}ms"
                    diag.stage != LiveDiagnostics.Stage.IDLE -> diag.stage.name
                    diag.probesMs.isNotEmpty() -> "${diag.avgRttMs}ms • loss ${diag.packetLossPct}%"
                    else -> if (isFa) "آماده" else "Ready"
                }
                ArenaHubCard(
                    title = if (isFa) "عیب‌یابی زنده (Live Diagnostics)" else "Live Diagnostics",
                    subtitle = if (isFa) "۵ پروب پیوسته RTT، جیتر، لاس و مراحل هندشیک/تون — جدا از گزارش نشت" else "5-probe RTT, jitter, loss & handshake-stage stepper — separate from leak test",
                    icon = Icons.Rounded.BugReport,
                    badgeText = diagBadge,
                    badgeColor = when {
                        diag.handshakeError.isNotBlank() -> aura.errorGlow
                        diag.packetLossPct > 0 -> aura.connectingGlow
                        diag.stage == LiveDiagnostics.Stage.TUN_ACTIVE -> aura.connectedGlow
                        else -> aura.primary
                    },
                    onClick = { currentPage = NetworkHubPage.LIVE_DIAGNOSTICS }
                )

                Spacer(modifier = Modifier.height(16.dp))
            }
        },
        pageContent = { page ->
            when (page) {
                NetworkHubPage.SMART_NETWORK_SENSE -> {
                    val liveSense = telemetry.networkSense ?: currentSenseSnapshot
                    ArenaSubPageScaffold(
                        title = if (isFa) "سنجش هوشمند خط (Smart Sense)" else "Smart Network Sense",
                        subtitle = if (isFa) {
                            "هماهنگی خودکار Shroudly، VLESS، Aether، Geph5 و TUN بر اساس وضعیت واقعی خط"
                        } else {
                            "Sub-480ms physical wire sensor & non-conflicting manual pins across all engines"
                        },
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = if (isFa) "وضعیت زنده خط اینترنت (SNS-01..05)" else "Live Physical Wire Verdict (SNS-01..05)",
                            icon = Icons.Rounded.Explore
                        ) {
                            ArenaSwitchRow(
                                title = if (isFa) "سنجش هوشمند خودکار هنگام اتصال و تغییر شبکه" else "Automatic Smart Network Sense",
                                subtitle = if (isFa) {
                                    "تست موازی ۰.۴ ثانیه‌ای روی خط واقعی با ذخیره ۳۰ دقیقه‌ای به تفکیک هر وای‌فای/اپراتور (صفر مصرف باتری در پس‌زمینه)"
                                } else {
                                    "<=480ms parallel physical-wire probe cached for 30m per networkHash (zero background battery drain)"
                                },
                                checked = settings.smartNetworkSenseEnabled,
                                onCheckedChange = { v ->
                                    onUpdateSettings(false) { it.copy(smartNetworkSenseEnabled = v) }
                                }
                            )

                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                border = BorderStroke(1.dp, aura.primary.copy(alpha = 0.28f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    if (liveSense == null) {
                                        Text(
                                            text = if (isFa) {
                                                "هنوز سنجشی روی شبکه فعلی ثبت نشده است. با دکمه زیر یا اولین اتصال، خط در کمتر از نیم ثانیه بررسی می‌شود."
                                            } else {
                                                "No wire probe recorded for this network yet. Tap Re-test below or connect to measure in <480ms."
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    } else {
                                        Text(
                                            text = liveSense.detailedSummary(strings.lang),
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.Bold,
                                            color = aura.primary
                                        )
                                        val v6Text = when {
                                            liveSense.ipv6WireReachable ->
                                                if (isFa) "IPv6 واقعی سالم (${liveSense.ipv6RttMs}ms)" else "True IPv6 Reachable (${liveSense.ipv6RttMs}ms)"
                                            liveSense.ipv6PhantomDetected ->
                                                if (isFa) "IPv6 کاذب مودم (Phantom RA — سیاه‌چاله مسدود شد ✓)" else "Phantom Router IPv6 Blackhole Blocked ✓"
                                            liveSense.runtimeDowngradedIpv6 ->
                                                if (isFa) "تغییر خودکار به IPv4 پس از خطای هندشیک IPv6 ✓" else "Runtime self-corrected to IPv4-Only ✓"
                                            else ->
                                                if (isFa) "بدون مسیر IPv6 روی خط" else "No IPv6 on physical link"
                                        }
                                        val quicText = if (liveSense.quicUdp443Open) {
                                            if (isFa) "پورت UDP:443 باز (${liveSense.quicRttMs}ms)" else "UDP:443 QUIC Open (${liveSense.quicRttMs}ms)"
                                        } else {
                                            if (isFa) "پورت UDP:443 بسته یا محدود -> هدایت هوشمند به TCP/HTTP2" else "UDP:443 Blocked -> Steering to TCP/HTTP2"
                                        }
                                        val linkText = when {
                                            liveSense.isWifi && liveSense.isHotspotLikely ->
                                                if (isFa) "هات‌اسپات موبایل • MTU بهینه ${liveSense.recommendedTunMtu}" else "Mobile Hotspot • Optimal MTU ${liveSense.recommendedTunMtu}"
                                            liveSense.isWifi ->
                                                if (isFa) "وای‌فای خانگی/اداری • محافظ اشباع NAT مودم فعال • MTU ${liveSense.recommendedTunMtu}" else "Home/Office CPE Wi-Fi • NAT Guard On • MTU ${liveSense.recommendedTunMtu}"
                                            else ->
                                                if (isFa) "دیتای سیم‌کارت • MTU بهینه ${liveSense.recommendedTunMtu}" else "Cellular Data • Optimal MTU ${liveSense.recommendedTunMtu}"
                                        }
                                        Text("• $v6Text", style = MaterialTheme.typography.bodySmall)
                                        Text("• $quicText", style = MaterialTheme.typography.bodySmall)
                                        Text("• $linkText (${liveSense.elapsedMs}ms)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilledTonalButton(
                                    onClick = onRunSmartSenseNow,
                                    enabled = !runningSmartSense,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(17.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        if (runningSmartSense) {
                                            if (isFa) "در حال سنجش..." else "Probing..."
                                        } else {
                                            if (isFa) "سنجش مجدد خط (۰.۴ ثانیه)" else "Re-test Wire Now"
                                        }
                                    )
                                }
                                if (settings.hasAnyManualSensePin() || !settings.smartNetworkSenseEnabled) {
                                    OutlinedButton(
                                        onClick = onResetSmartSenseToAuto,
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(Icons.Rounded.Autorenew, contentDescription = null, modifier = Modifier.size(17.dp))
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(if (isFa) "بازنشانی همه به Auto" else "Reset All to Auto")
                                    }
                                }
                            }
                        }

                        ArenaSectionCard(
                            title = if (isFa) "کنترل دستی یا خودکار هر بخش (بدون تداخل)" else "Granular Auto / Manual Overrides",
                            icon = Icons.Rounded.Tune
                        ) {
                            Text(
                                text = if (isFa) {
                                    "هر گزینه به صورت پیش‌فرض روی «هوشمند (Auto)» است. اگر در اینجا یا در صفحات Shroudly / VLESS / TUN گزینه‌ای را دستی تغییر دهید، همان گزینه بدون تداخل روی انتخاب شما قفل می‌ماند."
                                } else {
                                    "Every subsystem defaults to Auto-Sense. Pinning any control here or in engine screens locks only that control without conflict."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            Text(
                                text = if (isFa) "۱. سیاست سراسری IPv4 / IPv6 (همه موتورها و TUN)" else "1. Global IPv4 / IPv6 Stack Policy",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    GlobalIpFamilyPolicy.AUTO_SENSE to (if (isFa) "هوشمند (Auto)" else "Auto-Sense"),
                                    GlobalIpFamilyPolicy.IPV4_STRICT to (if (isFa) "فقط IPv4" else "IPv4 Strict"),
                                    GlobalIpFamilyPolicy.IPV6_PREFER to (if (isFa) "اولویت IPv6" else "Prefer IPv6"),
                                    GlobalIpFamilyPolicy.DUAL_HAPPY_EYEBALLS to (if (isFa) "دوگانه (Dual)" else "Dual-Stack")
                                ).forEach { (pol, lbl) ->
                                    FilterChip(
                                        selected = settings.globalIpFamilyPolicy == pol,
                                        onClick = {
                                            onUpdateSettings(true) {
                                                it.copy(
                                                    globalIpFamilyPolicy = pol,
                                                    shroudlyIpv4Pin = AutoSenseToggleMode.AUTO,
                                                    vlessIpv6Pin = AutoSenseToggleMode.AUTO,
                                                    tunIpv6Pin = AutoSenseToggleMode.AUTO
                                                )
                                            }
                                        },
                                        label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }

                            Text(
                                text = if (isFa) "۲. مدیریت هوشمند QUIC و پورت UDP:443" else "2. QUIC / UDP:443 Handling",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    AutoSenseToggleMode.AUTO to (if (isFa) "هوشمند (Auto)" else "Auto-Sense"),
                                    AutoSenseToggleMode.FORCE_ON to (if (isFa) "حفظ QUIC" else "Allow QUIC"),
                                    AutoSenseToggleMode.FORCE_OFF to (if (isFa) "مسدودسازی QUIC (TCP)" else "Drop QUIC (TCP)")
                                ).forEach { (pol, lbl) ->
                                    FilterChip(
                                        selected = settings.quicSensePolicy == pol,
                                        onClick = { onUpdateSettings(true) { it.copy(quicSensePolicy = pol) } },
                                        label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }

                            Text(
                                text = if (isFa) "۳. اندازه بسته و MTU رابط TUN" else "3. Adaptive TUN MTU",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    AutoSenseToggleMode.AUTO to (if (isFa) "هوشمند (1280..1400)" else "Auto-Sense (1280..1400)"),
                                    AutoSenseToggleMode.FORCE_OFF to (if (isFa) "عدد دستی (${settings.tunMtu})" else "Manual (${settings.tunMtu})")
                                ).forEach { (pol, lbl) ->
                                    FilterChip(
                                        selected = (settings.mtuSensePolicy == AutoSenseToggleMode.AUTO) == (pol == AutoSenseToggleMode.AUTO),
                                        onClick = { onUpdateSettings(true) { it.copy(mtuSensePolicy = pol) } },
                                        label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }

                            Text(
                                text = if (isFa) "۴. محافظ اشباع NAT مودم خانگی و فیبر" else "4. Home Router / CPE NAT Guard",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    AutoSenseToggleMode.AUTO to (if (isFa) "هوشمند (تشخیص مودم/هات‌اسپات)" else "Auto (CPE vs Hotspot)"),
                                    AutoSenseToggleMode.FORCE_ON to (if (isFa) "همیشه روشن" else "Force On"),
                                    AutoSenseToggleMode.FORCE_OFF to (if (isFa) "همیشه خاموش" else "Force Off")
                                ).forEach { (pol, lbl) ->
                                    FilterChip(
                                        selected = settings.routerSafeSensePolicy == pol,
                                        onClick = { onUpdateSettings(false) { it.copy(routerSafeSensePolicy = pol) } },
                                        label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }

                            Text(
                                text = if (isFa) "۵. اولویت حامل Aether و Geph5 (TCP در برابر UDP)" else "5. Aether & Geph5 Carrier Preference",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    AutoSenseToggleMode.AUTO to (if (isFa) "هوشمند (بر اساس UDP خط)" else "Auto (by UDP Wire)"),
                                    AutoSenseToggleMode.FORCE_ON to (if (isFa) "اولویت TCP/TLS" else "Prefer TCP/TLS"),
                                    AutoSenseToggleMode.FORCE_OFF to (if (isFa) "اولویت UDP/MASQUE" else "Prefer UDP/MASQUE")
                                ).forEach { (pol, lbl) ->
                                    FilterChip(
                                        selected = settings.carrierSensePolicy == pol,
                                        onClick = { onUpdateSettings(true) { it.copy(carrierSensePolicy = pol) } },
                                        label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }
                        }
                    }
                }

                NetworkHubPage.SPLIT_AND_RUN_MODE -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "تفکیک برنامه‌ها و حالت اجرا" else "Split Tunneling & Run Mode",
                        subtitle = if (isFa) "مدیریت مسیر برنامه‌ها و حالت عملکرد در اندروید" else "Per-app routing & Android network mode",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = strings.secRunMode,
                            icon = Icons.Rounded.VpnLock
                        ) {
                            listOf(
                                Triple(
                                    VpnRunMode.TUN_VPN,
                                    strings.modeTun,
                                    if (isFa) {
                                        "هدایت امن تمام ترافیک گوشی از طریق رابط TUN و موتور lwIP بدون نیاز به روت"
                                    } else {
                                        "Routes device traffic through Android VpnService & lwIP TUN engine"
                                    }
                                ),
                                Triple(
                                    VpnRunMode.PROXY_ONLY,
                                    strings.modeProxyOnly,
                                    if (isFa) {
                                        "اجرای سبک SOCKS5 و HTTP روی پورت‌های محلی بدون اشغال اسلات VPN اندروید"
                                    } else {
                                        "Exposes local SOCKS5/HTTP listeners without capturing device-wide TUN"
                                    }
                                )
                            ).forEach { (mode, title, desc) ->
                                val selected = settings.vpnMode == mode
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (selected) aura.primary.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                                    border = BorderStroke(
                                        width = if (selected) 1.5.dp else 1.dp,
                                        color = if (selected) aura.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                                    ),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(14.dp))
                                        .clickable { onUpdateSettings(true) { it.copy(vpnMode = mode) } }
                                ) {
                                    Row(
                                        modifier = Modifier.padding(12.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        RadioButton(
                                            selected = selected,
                                            onClick = { onUpdateSettings(true) { it.copy(vpnMode = mode) } }
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold)
                                            Text(
                                                desc,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        ArenaSectionCard(
                            title = strings.splitTunnelTitle,
                            icon = Icons.Rounded.Apps
                        ) {
                            val modeSummary = when (settings.splitTunnelMode) {
                                SplitTunnelMode.ALL_APPS ->
                                    if (isFa) "تمام برنامه‌های گوشی از VPN عبور می‌کنند" else "All installed apps use the VPN tunnel"
                                SplitTunnelMode.BYPASS_SELECTED ->
                                    if (isFa) "${settings.selectedApps.size} برنامه انتخابی مستقیم (بدون VPN) وصل می‌شوند"
                                    else "${settings.selectedApps.size} selected apps bypass the VPN"
                                SplitTunnelMode.ONLY_SELECTED ->
                                    if (isFa) "فقط ${settings.selectedApps.size} برنامه انتخابی از VPN عبور می‌کنند"
                                    else "Only ${settings.selectedApps.size} selected apps use the VPN"
                            }
                            Text(
                                text = modeSummary,
                                style = MaterialTheme.typography.bodySmall,
                                color = aura.primary
                            )

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                listOf(
                                    SplitTunnelMode.ALL_APPS to strings.splitAllApps,
                                    SplitTunnelMode.BYPASS_SELECTED to strings.splitBypassApps,
                                    SplitTunnelMode.ONLY_SELECTED to strings.splitOnlySelected
                                ).forEach { (m, lbl) ->
                                    FilterChip(
                                        selected = settings.splitTunnelMode == m,
                                        onClick = { onUpdateSettings(true) { it.copy(splitTunnelMode = m) } },
                                        label = { Text(lbl) }
                                    )
                                }
                            }

                            Button(
                                onClick = {
                                    onOpenSplitApps()
                                    showSplitDialog = true
                                },
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.Checklist, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    if (isFa) "انتخاب برنامه‌ها (${settings.selectedApps.size})"
                                    else "Manage Selected Apps (${settings.selectedApps.size})"
                                )
                            }
                        }
                    }
                }

                NetworkHubPage.DATA_SAVER -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "صرفه‌جویی در مصرف" else "Data Saver",
                        subtitle = if (isFa) "کم کردن حجم و هزینه بدون لو دادن حریم خصوصی" else "Lower data usage without compromising privacy",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(title = if (isFa) "حالت کم‌مصرف" else "Low Data Mode", icon = Icons.Rounded.Savings) {
                            ArenaSwitchRow(
                                title = if (isFa) "صرفه‌جویی فعال" else "Enable Data Saver",
                                subtitle = if (isFa) "DNS سبک ۲-مسیره + بک‌گراند ۶۰ث + ۱۶۲ دامین ایران Direct — ۳۰-۵۰٪ کمتر" else "Light DNS 2-race + 60s standby + 162 Iran domains Direct — 30-50% less",
                                checked = settings.dataSaverEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(dataSaverEnabled = v) } }
                            )
                            Text(
                                text = if (isFa) "اسپلیت ایران-بهینه: بانک/اسنپ/بله/روبیکا/دیوار/آپارات را Direct کن تا نیم‌بها بماند. VPN فقط برای فیلترشده‌ها. فاز۲: DNS از ۱۴→۲، استندبای ۳۰→۶۰ث، ۱۶۲ دامین غیر-.ir از v2fly/domain-list-community (MIT) هم Direct می‌شن." else "Iran-optimized split: keep banks/Snapp/Bale/Rubika/Divar direct for half-price; VPN only for filtered. Phase2: DNS 14→2, standby 30→60s, 162 non-.ir Iran domains from v2fly/domain-list-community (MIT) also Direct.",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                Button(onClick = {
                                    onUpdateSettings(true) {
                                        it.copy(splitTunnelMode = SplitTunnelMode.BYPASS_SELECTED, selectedApps = it.selectedApps + IranSplitPreset.bypassPackages)
                                    }
                                }, shape = RoundedCornerShape(12.dp), modifier = Modifier.weight(1f)) {
                                    Text(if (isFa) "اعمال اسپلیت ایران" else "Apply Iran Split")
                                }
                                OutlinedButton(onClick = { onUpdateSettings(true) { it.copy(splitTunnelMode = SplitTunnelMode.ALL_APPS) } }, shape = RoundedCornerShape(12.dp), modifier = Modifier.weight(1f)) {
                                    Text(if (isFa) "همه از VPN" else "All via VPN")
                                }
                            }
                            if (settings.dataSaverEnabled) {
                                Text(
                                    text = if (isFa) "فعال: ۱۶۲ دامین (digikala.com, torob.com, cafebazaar.ir و...) + تمام ‎.ir خودکار Direct شدند — اتصال مجدد لازم است." else "Active: 162 domains (digikala.com, torob.com, cafebazaar.ir etc.) + all .ir auto Direct — reconnect to apply.",
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                        ArenaSectionCard(title = if (isFa) "شفافیت مصرف" else "Usage Transparency", icon = Icons.Rounded.Info) {
                            Text(
                                text = if (isFa) "فاز۲ فعال: DoH مسابقه‌ای ۱۴→۲ (۷۰٪ DNS کمتر)، استندبای ۳۰→۶۰ث (۵۰٪ بیداری کمتر)، ۱۶۲ دامین ایران غیر-.ir مستقیم. قبلا ۳۰MB/شب بک‌گراند می‌ساخت." else "Phase2 active: DoH race 14→2 (70% less DNS), standby 30→60s (50% less wakeups), 162 Iran non-.ir Direct. Previously 30MB/night background.",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                NetworkHubPage.SHROUDLY_SUITE -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "سپر ضد-DPI شرادلی، DoH و BlockCheck" else "Shroudly Shield, DoH & BlockCheck",
                        subtitle = if (isFa) "موتور C11 بدون روت • استراتژی‌های zapret2 / ByeByeDPI" else "Root-free C11 engine • zapret2 / ByeByeDPI strategies",
                        onBack = { currentPage = null }
                    ) {
                        if (privateDnsHost.isNotBlank()) {
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.88f),
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (isFa) "Private DNS سیستم ($privateDnsHost)" else "Android Private DNS ($privateDnsHost)",
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = MaterialTheme.colorScheme.onErrorContainer
                                        )
                                        Text(
                                            text = if (isFa) {
                                                "Private DNS ممکن است بر مسیر DNS اثر بگذارد؛ فعال بودن آن به‌تنهایی علت قطعی خطا نیست. تنظیمات سیستم را بررسی کنید."
                                            } else {
                                                "Private DNS may affect DNS routing; its presence alone does not prove a failure. Review system settings."
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onErrorContainer.copy(alpha = 0.9f)
                                        )
                                    }
                                    TextButton(onClick = onOpenPrivateDnsSettings) {
                                        Text(if (isFa) "تنظیمات" else "Fix")
                                    }
                                }
                            }
                        }

                        ArenaSectionCard(
                            title = if (isFa) "مسیر و تنظیمات انتخاب‌شده" else "Selected route and settings",
                            subtitle = if (isFa) "پیش‌نمایش پیکربندی؛ نه اثبات مسیر ترافیک واقعی" else "Configuration preview; not proof of live traffic routing",
                            icon = Icons.Rounded.Tune
                        ) {
                            val custom = ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec)
                            val invalidCustom = settings.shroudlyCustomStrategySpec.isNotBlank() && custom == null
                            Text(if (isFa) "خروجی انتخاب‌شده: ${settings.shroudlyChainMode.shortBadge}" else "Selected exit: ${settings.shroudlyChainMode.shortBadge}")
                            Text(if (isFa) "استراتژی: ${if (custom != null) "سفارشی" else settings.shroudlyStrategy.badge}" else "Strategy: ${if (custom != null) "Custom" else settings.shroudlyStrategy.badge}")
                            Text("DNS: ${settings.shroudlyDnsMode.name}", style = MaterialTheme.typography.bodySmall)
                            if (invalidCustom) Text(if (isFa) "فرمول سفارشی نامعتبر است؛ راه‌اندازی رد می‌شود." else "Invalid custom strategy format; startup will be rejected.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                            if (settings.shroudlyChainMode == ShroudlyChainMode.DIRECT && settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT) {
                                Text(if (isFa) "حالت مستقیم IP را تغییر نمی‌دهد و ترافیک بدون رمز را رمزنگاری نمی‌کند." else "Direct does not hide your IP or encrypt plaintext traffic.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Text(if (isFa) "در زنجیره‌ها، سیاست دامنه و QUIC به موتور خروجی و مسیر وابسته است." else "In chains, domain and QUIC policies depend on the exit engine and topology.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (needsReconnect) {
                                Text(if (isFa) "تنظیمات ذخیره شده‌اند؛ اتصال فعال برای اعمال تغییرات به اتصال مجدد نیاز دارد." else "Settings are saved; reconnect the active session to apply them.", style = MaterialTheme.typography.bodySmall)
                                FilledTonalButton(onClick = onReconnect) { Text(if (isFa) "اتصال مجدد" else "Reconnect") }
                            }
                        }

                        // Card A: Exit Chaining & 1-Tap BlockCheck Scanner
                        ArenaSectionCard(
                            title = if (isFa) "اسکنر استراتژی خط (BlockCheck)" else "ISP Strategy Scanner (BlockCheck)",
                            icon = Icons.Rounded.Radar,
                            trailingHeader = {
                                if (blockCheckState.running) {
                                    FilledTonalButton(
                                        onClick = onCancelBlockCheck,
                                        colors = ButtonDefaults.filledTonalButtonColors(
                                            containerColor = MaterialTheme.colorScheme.errorContainer,
                                            contentColor = MaterialTheme.colorScheme.onErrorContainer
                                        ),
                                        shape = RoundedCornerShape(10.dp),
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                                    ) {
                                        Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(if (isFa) "توقف تست" else "Stop")
                                    }
                                } else {
                                    FilledTonalButton(
                                        onClick = { onStartBlockCheck(settings.shroudlyBlockCheckPack) },
                                        shape = RoundedCornerShape(10.dp),
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                                    ) {
                                        Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(if (isFa) "شروع تست" else "Scan")
                                    }
                                }
                            }
                        ) {
                            Text(
                                text = if (isFa) {
                                    "آزمون محدود ServerHello بدون ECH روی پک انتخابی؛ نتیجه تضمین عملکرد همهٔ سایت‌ها یا انتقال داده نیست و زمان پایان به شبکه بستگی دارد."
                                } else {
                                    "Limited ECH-less ServerHello checks on the selected targets. Results do not prove all sites or data transfers work; duration depends on the network."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                ShroudlyBlockCheckPack.entries.forEach { pack ->
                                    FilterChip(
                                        selected = settings.shroudlyBlockCheckPack == pack,
                                        enabled = !blockCheckState.running,
                                        onClick = { onUpdateSettings(false) { it.copy(shroudlyBlockCheckPack = pack) } },
                                        label = { Text(if (isFa) pack.labelFa else pack.labelEn) }
                                    )
                                }
                            }

                            OutlinedTextField(
                                value = customBlockCheckHosts,
                                onValueChange = { customBlockCheckHosts = it },
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !blockCheckState.running,
                                label = { Text(if (isFa) "دامنه‌های دلخواه (اختیاری)" else "Custom hostnames (optional)") },
                                placeholder = { Text("example.org, example.net") },
                                isError = customBlockCheckHosts.isNotBlank() && ShroudlyEngineSession.validateCustomBlockCheckHosts(customBlockCheckHosts).isFailure,
                                supportingText = { Text(if (isFa) "۱ تا ۸ نام دامنه عمومی، جداشده با ویرگول؛ اسکن به آن‌ها متصل می‌شود و نام‌ها ممکن است در لاگ و یادگیری ذخیره شوند. آدرس‌های محلی مسدود می‌شوند." else "1–8 public hostnames separated by commas. Scanning contacts them; names may be saved in logs and learned data. Local addresses are blocked.") }
                            )
                            OutlinedButton(
                                onClick = { onStartCustomBlockCheck(customBlockCheckHosts) },
                                enabled = !blockCheckState.running && customBlockCheckHosts.isNotBlank() && ShroudlyEngineSession.validateCustomBlockCheckHosts(customBlockCheckHosts).isSuccess
                            ) { Text(if (isFa) "اسکن دامنه‌های دلخواه" else "Scan custom hostnames") }

                            if (blockCheckState.customTargets && (blockCheckState.running || blockCheckState.completed)) {
                                Text(if (isFa) "نتیجهٔ دامنه‌های دلخواه" else "Custom hostname scan", style = MaterialTheme.typography.labelMedium)
                            }

                            if (blockCheckState.results.isNotEmpty()) {
                                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                    blockCheckState.results.forEach { hr ->
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                                            ) {
                                                Icon(
                                                    imageVector = if (hr.ok) Icons.Rounded.Check else Icons.Rounded.Close,
                                                    contentDescription = null,
                                                    tint = if (hr.ok) aura.primary else MaterialTheme.colorScheme.error,
                                                    modifier = Modifier.size(15.dp)
                                                )
                                                Text(
                                                    text = hr.host,
                                                    style = MaterialTheme.typography.bodySmall,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                            }
                                            Text(
                                                text = if (hr.ok) {
                                                    "${hr.strategy} • ${hr.rttMs}ms" + if (hr.dnsBlocked) " (DNS Poisoned)" else ""
                                                } else {
                                                    if (isFa) "در این آزمون پاسخی دریافت نشد" else "No response in this test"
                                                },
                                                style = MaterialTheme.typography.labelSmall,
                                                color = if (hr.ok) aura.primary else MaterialTheme.colorScheme.error,
                                                fontWeight = FontWeight.SemiBold
                                            )
                                        }
                                    }
                                }
                            }

                            if (blockCheckState.completed && blockCheckState.openedCount > 0) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = if (isFa) {
                                            "پیشنهاد اسکن بدون ECH: ${blockCheckState.recommendedPreset.badge} (${blockCheckState.elapsedMs}ms)"
                                        } else {
                                            "ECH-less scan suggestion: ${blockCheckState.recommendedPreset.badge} (${blockCheckState.elapsedMs}ms)"
                                        },
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = aura.primary,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Button(
                                        onClick = {
                                            confirmBlockCheckName = blockCheckState.recommendedC11Strategy
                                            confirmBlockCheckToken = blockCheckState.validityToken
                                            confirmBlockCheckEngine = settings.engineMode
                                            confirmBlockCheckCustom = settings.shroudlyCustomStrategySpec
                                            confirmBlockCheck = true
                                        },
                                        shape = RoundedCornerShape(10.dp),
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                                    ) {
                                        Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(15.dp))
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(if (isFa) "مرور و اعمال" else "Review & apply")
                                    }
                                }
                            } else if (blockCheckState.error.isNotBlank() && blockCheckState.error != "cancelled") {
                                Text(
                                    text = blockCheckState.error,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }

                        // Card B: Chaining Mode, DPI Strategy & Zero-Root Fake Packet
                        ArenaSectionCard(
                            title = if (isFa) "زنجیره‌سازی خروج و تکنیک ضد-DPI" else "Exit Chaining & Anti-DPI Strategy",
                            icon = Icons.Rounded.Shield
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                listOf(
                                    CoreEngineMode.AETHER_TUNNEL to "Aether",
                                    CoreEngineMode.SHROUDLY_DIRECT to "Shroudly",
                                    CoreEngineMode.VLESS_ENGINE to "VLESS"
                                ).forEach { (mode, lbl) ->
                                    FilterChip(
                                        selected = (mode == CoreEngineMode.VLESS_ENGINE && settings.isVlessEngineSelected()) ||
                                            (mode != CoreEngineMode.VLESS_ENGINE && !settings.isVlessEngineSelected() && settings.engineMode == mode),
                                        onClick = { onSelectEngineMode(mode) },
                                        label = { Text(lbl, maxLines = 1) },
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }

                            Text(
                                text = if (isFa) "حالت خروج و زنجیره‌سازی Shroudly:" else "Shroudly Exit & Chaining Mode:",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    ShroudlyChainMode.DIRECT to (if (isFa) "⚡ مستقیم" else "⚡ Direct"),
                                    ShroudlyChainMode.HYBRID_SMART to (if (isFa) "🧠 هیبرید هوشمند" else "🧠 Hybrid Smart"),
                                    ShroudlyChainMode.WARP to ("☁️ + WARP"),
                                    ShroudlyChainMode.GEPH to ("🛡️ + Geph5"),
                                    ShroudlyChainMode.PSIPHON to (if (isFa) "🌐 + سایفون" else "🌐 + Psiphon"),
                                    ShroudlyChainMode.TOR to ("🧅 + Tor"),
                                    ShroudlyChainMode.ACTIVE_AETHER_PROFILE to (if (isFa) "🔗 + پروفایل فعال" else "🔗 + Active Profile")
                                ).forEach { (cm, lbl) ->
                                    FilterChip(
                                        selected = settings.shroudlyChainMode == cm,
                                        onClick = { onUpdateSettings(true) { it.copy(shroudlyChainMode = cm) } },
                                        label = { Text(lbl) }
                                    )
                                }
                            }

                            if (settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART) {
                                Text(
                                    text = if (isFa) "موتور کمکی تحریم‌شکن (فقط برای دامنه‌های تحریمی):"
                                    else "Selective Foreign-IP Detour Helper:",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        ShroudlyDetourHelper.WARP_AUTO to (if (isFa) "☁️ WARP+ هوشمند" else "☁️ Smart WARP+"),
                                        ShroudlyDetourHelper.GEPH_AUTO to (if (isFa) "🛡️ نجات‌بخش Geph5" else "🛡️ Geph5 Lifeline"),
                                        ShroudlyDetourHelper.VLESS_ACTIVE to (if (isFa) "⚡ VLESS فعال" else "⚡ Active VLESS")
                                    ).forEach { (helper, lbl) ->
                                        FilterChip(
                                            selected = settings.shroudlyDetourHelper == helper,
                                            onClick = { onUpdateSettings(true) { it.copy(shroudlyDetourHelper = helper) } },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                            }

                            if (settings.shroudlyChainMode == ShroudlyChainMode.GEPH ||
                                (settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART &&
                                    settings.shroudlyDetourHelper == ShroudlyDetourHelper.GEPH_AUTO)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        "" to (if (isFa) "خودکار" else "Auto"),
                                        "NL" to "🇳🇱 NL",
                                        "FR" to "🇫🇷 FR",
                                        "DE" to "🇩🇪 DE",
                                        "PL" to "🇵🇱 PL",
                                        "CA" to "🇨🇦 CA"
                                    ).forEach { (cc, lbl) ->
                                        FilterChip(
                                            selected = settings.shroudlyChainGephRegion.equals(cc, ignoreCase = true),
                                            onClick = { onUpdateSettings(true) { it.copy(shroudlyChainGephRegion = cc) } },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                            }

                            if (settings.shroudlyChainMode == ShroudlyChainMode.PSIPHON) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        "" to (if (isFa) "خودکار" else "Auto"),
                                        "DE" to "🇩🇪 DE",
                                        "NL" to "🇳🇱 NL",
                                        "US" to "🇺🇸 US",
                                        "GB" to "🇬🇧 GB",
                                        "SE" to "🇸🇪 SE",
                                        "CH" to "🇨🇭 CH",
                                        "SG" to "🇸🇬 SG",
                                        "JP" to "🇯🇵 JP"
                                    ).forEach { (cc, lbl) ->
                                        FilterChip(
                                            selected = settings.shroudlyChainPsiphonRegion.equals(cc, ignoreCase = true),
                                            onClick = { onUpdateSettings(true) { it.copy(shroudlyChainPsiphonRegion = cc) } },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                            }

                            if (settings.shroudlyChainMode == ShroudlyChainMode.TOR) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        TorBridgeMode.AUTO to (if (isFa) "پل Tor: خودکار" else "Bridges: Auto"),
                                        TorBridgeMode.FORCED_BRIDGES to (if (isFa) "فقط با پل" else "Force Bridges"),
                                        TorBridgeMode.DISABLED to (if (isFa) "بدون پل" else "No Bridges")
                                    ).forEach { (bm, lbl) ->
                                        FilterChip(
                                            selected = settings.shroudlyChainTorBridgeMode == bm,
                                            onClick = { onUpdateSettings(true) { it.copy(shroudlyChainTorBridgeMode = bm) } },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                            }

                            Text(
                                text = if (isFa) "پریست تکنیک ضد-DPI:" else "DPI Bypass Strategy Preset:",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                ShroudlyStrategyPreset.entries.forEach { preset ->
                                    val chipLabel = if (preset == ShroudlyStrategyPreset.OOB_MCI) {
                                        "★ ${preset.badge}"
                                    } else {
                                        preset.badge
                                    }
                                    FilterChip(
                                        selected = settings.shroudlyStrategy == preset && settings.shroudlyCustomStrategySpec.isBlank(),
                                        onClick = {
                                            onUpdateSettings(true) {
                                                it.copy(shroudlyStrategy = preset, shroudlyCustomStrategySpec = "")
                                            }
                                        },
                                        label = { Text(chipLabel) }
                                    )
                                }
                            }

                            if (settings.shroudlyStrategy.isEchAnchored && settings.shroudlyCustomStrategySpec.isBlank()) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.55f),
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.45f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(10.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = if (isFa) {
                                                "💡 نکته فنی ECH + FakeDNS: در حالت TUN، مپ‌دی‌ان‌اس (198.18.x.x) فقط رکوردهای A/AAAA تولید می‌کند؛ بنابراین استراتژی‌های مبتنی بر ECH تنها در مرورگرهایی که Secure DNS داخلی دارند کلید ECH دریافت می‌کنند. روی همراه اول و سایر اپ‌ها، حالت «OOB-MCI (oob.0,0)» یا «Auto» بدون نیاز به ECH عمل می‌کند."
                                            } else {
                                                "💡 ECH + TUN FakeDNS note: TUN mapdns (198.18.x.x) only synthesizes A/AAAA records, so ECH-anchored presets only see ECH keys when an app uses built-in Secure DNS. For MCI & all apps, OOB-MCI (oob.0,0) or Auto works without ECH."
                                            },
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            FilledTonalButton(
                                                onClick = {
                                                    onUpdateSettings(true) {
                                                        it.copy(shroudlyStrategy = ShroudlyStrategyPreset.OOB_MCI, shroudlyCustomStrategySpec = "")
                                                    }
                                                },
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                shape = RoundedCornerShape(8.dp)
                                            ) {
                                                Text(
                                                    text = if (isFa) "انتخاب OOB-MCI ★" else "Switch to OOB-MCI ★",
                                                    style = MaterialTheme.typography.labelSmall
                                                )
                                            }
                                            OutlinedButton(
                                                onClick = {
                                                    onUpdateSettings(true) {
                                                        it.copy(shroudlyStrategy = ShroudlyStrategyPreset.AUTO, shroudlyCustomStrategySpec = "")
                                                    }
                                                },
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                shape = RoundedCornerShape(8.dp)
                                            ) {
                                                Text(
                                                    text = if (isFa) "بازگشت به Auto" else "Switch to Auto",
                                                    style = MaterialTheme.typography.labelSmall
                                                )
                                            }
                                        }
                                    }
                                }
                            }

                            Text(
                                text = if (isFa) "فرمول انتخاب‌شده: ${ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec) ?: settings.shroudlyStrategy.spec}"
                                    else "Selected formula: ${ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec) ?: settings.shroudlyStrategy.spec}",
                                fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                text = if (isFa) "Auto فقط با پریست خودکار و بدون فرمول سفارشی فعال است؛ اعتبار نهایی فرمول در هسته بررسی می‌شود."
                                    else "Auto runs only with the Auto preset and no custom formula; the core validates the final DSL.",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedButton(onClick = { showNativePresets = !showNativePresets }) {
                                Text(if (isFa) "پریست‌های داخلی موتور (۳۲)" else "Native engine presets (32)")
                            }
                            if (showNativePresets) {
                                OutlinedTextField(
                                    value = nativePresetFilter,
                                    onValueChange = { nativePresetFilter = it },
                                    label = { Text(if (isFa) "جست‌وجوی پریست" else "Search presets") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Text(if (isFa) "انتخاب، فرمول را سفارشی می‌کند و Auto را غیرفعال می‌کند؛ نام مشابه به معنی فرمول یکسان نیست."
                                    else "Selection sets a custom formula and disables Auto; similar names need not mean the same formula.",
                                    style = MaterialTheme.typography.bodySmall)
                                ShroudlyNativePresets.entries.filter { it.name.contains(nativePresetFilter.trim(), ignoreCase = true) }.forEach { native ->
                                    TextButton(onClick = { onUpdateSettings(true) { it.copy(shroudlyCustomStrategySpec = native.spec) } }, modifier = Modifier.fillMaxWidth()) {
                                        Column(modifier = Modifier.fillMaxWidth()) {
                                            Text(native.name, fontWeight = FontWeight.SemiBold)
                                            Text(native.spec, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                                        }
                                    }
                                }
                            }
                            OutlinedTextField(
                                value = settings.shroudlyCustomStrategySpec,
                                onValueChange = { v -> onUpdateSettings(true) { it.copy(shroudlyCustomStrategySpec = v) } },
                                singleLine = true,
                                label = {
                                    Text(
                                        if (isFa) "فرمول سفارشی zapret2 / ByeByeDPI (اختیاری)"
                                        else "Custom zapret2 / ByeByeDPI DSL (optional)",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                shape = RoundedCornerShape(12.dp),
                                isError = settings.shroudlyCustomStrategySpec.isNotBlank() && ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec) == null,
                                supportingText = {
                                    if (settings.shroudlyCustomStrategySpec.isNotBlank() && ShroudlyEngineSession.cleanCustomStrategySpec(settings.shroudlyCustomStrategySpec) == null)
                                        Text(if (isFa) "قالب یا طول نامعتبر است؛ اتصال رد می‌شود." else "Invalid format or length; startup will be rejected.")
                                    else Text(if (isFa) "اعتبار دستورها و مقادیر هنگام راه‌اندازی هسته بررسی می‌شود." else "Operations and values are validated by the core at startup.")
                                },
                                modifier = Modifier.fillMaxWidth()
                            )

                            OutlinedTextField(
                                value = settings.shroudlyFakeSni,
                                isError = settings.shroudlyFakeSni.isNotBlank() && ShroudlyEngineSession.cleanFakeSni(settings.shroudlyFakeSni) == ShroudlyEngineSession.DEFAULT_FAKE_SNI && !settings.shroudlyFakeSni.trim().lowercase().removePrefix("https://").removePrefix("http://").substringBefore('/').trim().equals(ShroudlyEngineSession.DEFAULT_FAKE_SNI),
                                supportingText = {
                                    Text(if (isFa) "ورودی نامعتبر با دامنهٔ پیش‌فرض جایگزین می‌شود." else "Invalid input is replaced by the default decoy hostname.")
                                },
                                onValueChange = { v -> onUpdateSettings(true) { it.copy(shroudlyFakeSni = v) } },
                                singleLine = true,
                                label = {
                                    Text(
                                        if (isFa) "دامنه پوششی Fake SNI (? حرف، # عدد، * ترکیبی)"
                                        else "Decoy Fake SNI Hostname (? letter, # digit, * alnum)",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            )

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    "www.wikipedia.org" to "Wikipedia",
                                    "dl.google.com" to "Google DL",
                                    "cdn-??-#.shaparak.ir" to "Shaparak Wildcard"
                                ).forEach { (sniVal, sniLbl) ->
                                    FilterChip(
                                        selected = settings.shroudlyFakeSni.equals(sniVal, ignoreCase = true),
                                        onClick = { onUpdateSettings(true) { it.copy(shroudlyFakeSni = sniVal) } },
                                        label = { Text(sniLbl) }
                                    )
                                }
                                listOf(3, 4, 5, 6, 8).forEach { fttl ->
                                    FilterChip(
                                        selected = settings.shroudlyFakeTtl == fttl,
                                        onClick = { onUpdateSettings(true) { it.copy(shroudlyFakeTtl = fttl) } },
                                        label = { Text(if (isFa) "TTL پیش‌فرض $fttl" else "Default Fake TTL $fttl") }
                                    )
                                }
                            }
                            Text(
                                text = if (isFa) "TTL صریح در strategy بر این مقدار پیش‌فرض مقدم است؛ محدودیت‌های ایمنی و TTL آموخته‌شدهٔ پایین‌تر همچنان اعمال می‌شوند."
                                else "An explicit strategy TTL overrides this default; safety limits and lower learned TTLs still apply.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }

                        // Card C: QUIC, UDP Anti-DPI, Domestic .ir & IP-Block Recovery
                        ArenaSectionCard(
                            title = if (isFa) "رفتار پروتکل‌های UDP / QUIC و تشخیص مسدودیت IP" else "QUIC / UDP Rules & IP-Block Recovery",
                            icon = Icons.Rounded.Tune
                        ) {
                            ArenaSwitchRow(
                                title = if (isFa) "مسدودسازی سراسری QUIC (UDP/443) برای اجبار عبور از TLS/TCP" else "Drop All QUIC (UDP/443) to force TLS/TCP desync",
                                checked = effectiveSettings.shroudlyDropQuic,
                                onCheckedChange = { v ->
                                    val pin = if (v) AutoSenseToggleMode.FORCE_OFF else AutoSenseToggleMode.FORCE_ON
                                    onUpdateSettings(true) { it.copy(shroudlyDropQuic = v, quicSensePolicy = pin) }
                                }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "تشخیص هوشمند سیاهچاله QUIC" else "Smart Selective QUIC (Keep working HTTP/3 fast)",
                                subtitle = when {
                                    effectiveSettings.shroudlyDropQuic -> if (isFa)
                                        "غیرقابل تغییر: با مسدودسازی سراسری QUIC، تشخیص انتخابی استفاده نمی‌شود. ابتدا مسدودسازی سراسری را خاموش کنید."
                                    else "Unavailable while Drop All QUIC is on: selective detection is not used. Turn off blanket blocking first."
                                    settings.quicSensePolicy != AutoSenseToggleMode.AUTO -> if (isFa)
                                        "مدیریت‌شده توسط سیاست دستی QUIC؛ این کلید مستقل نیست. برای بازنشانی سیاست، تنظیمات Auto-Sense را بررسی کنید."
                                    else "Controlled by the manual QUIC policy, not independently editable. Review Auto-Sense settings to reset the policy."
                                    resolvedSense.smartQuicManaged -> if (isFa)
                                        "مدیریت‌شده توسط Auto-Sense بر اساس سنجش شبکه؛ تغییر دستی در این حالت اعمال نمی‌شود. برای کنترل دستی، Auto-Sense را در تنظیماتش خاموش کنید."
                                    else "Managed by Auto-Sense using the network probe; manual changes do not apply in this mode. Turn off Auto-Sense in its settings for manual control."
                                    else -> ""
                                },
                                checked = effectiveSettings.shroudlySmartQuic,
                                enabled = !resolvedSense.smartQuicManaged,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlySmartQuic = v) } }
                            )

                            ArenaSwitchRow(
                                title = if (isFa) "ضد-DPI سطح UDP بدون روت (دیسکورد ویس / STUN / تماس)" else "Unrooted UDP Anti-DPI (Discord Voice / STUN / VoIP)",
                                subtitle = if (resolvedSense.udpDesyncGuarded) {
                                    if (isFa) "برای محافظت از مودم خاموش نگه داشته شده: سیاست QUIC خودکار است، مسدودسازی QUIC و محافظ مودم فعال‌اند. تا تغییر این شرایط قابل روشن‌کردن نیست؛ خاموش‌کردن Auto-Sense به‌تنهایی لزوماً قفل را برنمی‌دارد."
                                    else "Kept off to protect the modem: QUIC policy is Auto, Drop QUIC and Modem Guard are active. Cannot enable until these conditions change; turning off Auto-Sense alone may not release this guard."
                                } else "",
                                checked = effectiveSettings.shroudlyUdpDesync,
                                enabled = !resolvedSense.udpDesyncGuarded,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlyUdpDesync = v) } }
                            )
                            if (resolvedSense.smartQuicManaged || resolvedSense.udpDesyncGuarded) {
                                TextButton(onClick = { currentPage = NetworkHubPage.SMART_NETWORK_SENSE }) {
                                    Text(if (isFa) "بررسی تنظیمات Auto-Sense" else "Review Auto-Sense settings")
                                }
                            }
                            if (effectiveSettings.shroudlyUdpDesync) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(2, 3, 4, 5).forEach { ttl ->
                                        FilterChip(
                                            selected = settings.shroudlyUdpFakeTtl == ttl,
                                            onClick = { onUpdateSettings(true) { it.copy(shroudlyUdpFakeTtl = ttl) } },
                                            label = { Text("UDP TTL $ttl") }
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(1, 2, 3, 4, 5).forEach { reps ->
                                        FilterChip(
                                            selected = settings.shroudlyUdpFakeRepeats == reps,
                                            onClick = { onUpdateSettings(true) { it.copy(shroudlyUdpFakeRepeats = reps) } },
                                            label = {
                                                Text(
                                                    if (isFa) "تکرار فیک UDP: ${reps}x" else "UDP Repeats: ${reps}x"
                                                )
                                            }
                                        )
                                    }
                                }
                            }

                            ArenaSwitchRow(
                                title = if (isFa) "عبور مستقیم سایت‌های داخلی (.ir و بانک‌ها)" else "Direct Domestic & .ir Bypass",
                                subtitle = if (telemetry.shroudlyDomesticBypassCount > 0L) {
                                    if (isFa) "اتصال‌های داخلی عبور مستقیم در این نشست: ${telemetry.shroudlyDomesticBypassCount}"
                                    else "Direct domestic bypasses this session: ${telemetry.shroudlyDomesticBypassCount}"
                                } else "",
                                checked = settings.shroudlyBypassDomesticIr,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlyBypassDomesticIr = v) } }
                            )
                            OutlinedTextField(
                                value = settings.shroudlyDirectDomains,
                                onValueChange = { v -> onUpdateSettings(true) { it.copy(shroudlyDirectDomains = v) } },
                                singleLine = true,
                                supportingText = { Text(if (isFa)
                                    "مستقل از کلید داخلی؛ این دامنه‌ها خروجی تانل را دور می‌زنند. فقط نام دامنه، نه URL یا CIDR."
                                    else "Independent of domestic toggle; these domains bypass the tunnel exit. Domain names only, not URLs or CIDRs.") },
                                label = {
                                    Text(
                                        if (isFa) "دامنه‌های مستقیم مستقل (جدا با کاما)"
                                        else "Independent Direct Domains (comma-separated)",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            )

                            val acceptedDirectDomains = remember(settings.shroudlyDirectDomains) {
                                ShroudlyEngineSession.cleanDirectDomains(settings.shroudlyDirectDomains)
                            }
                            if (settings.shroudlyDirectDomains.isNotBlank()) {
                                Text(
                                    text = if (isFa) "دامنه‌های پذیرفته‌شده (${acceptedDirectDomains.size}/24): ${acceptedDirectDomains.joinToString(", ").ifBlank { "هیچ‌کدام" }}"
                                        else "Accepted domains (${acceptedDirectDomains.size}/24): ${acceptedDirectDomains.joinToString(", ").ifBlank { "none" }}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            val shV4Pinned = settings.shroudlyIpv4Pin != AutoSenseToggleMode.AUTO
                            ArenaSwitchRow(
                                title = if (isFa) {
                                    "فقط IPv4 در خروجی موتور Shroudly" +
                                        if (shV4Pinned) " (تنظیم دستی)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                                } else {
                                    "IPv4-Only Upstream in Shroudly" +
                                        if (shV4Pinned) " (Manual Pin)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                                },
                                checked = effectiveSettings.shroudlyIpv4Only,
                                onCheckedChange = { v ->
                                    val pin = if (v) AutoSenseToggleMode.FORCE_ON else AutoSenseToggleMode.FORCE_OFF
                                    onUpdateSettings(true) { it.copy(shroudlyIpv4Only = v, shroudlyIpv4Pin = pin) }
                                }
                            )
                            if (shV4Pinned && settings.smartNetworkSenseEnabled) {
                                TextButton(
                                    onClick = { onUpdateSettings(false) { it.copy(shroudlyIpv4Pin = AutoSenseToggleMode.AUTO) } },
                                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
                                ) {
                                    Icon(Icons.Rounded.Autorenew, contentDescription = null, modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(5.dp))
                                    Text(
                                        text = if (isFa) "بازگرداندن IPv4/IPv6 شرادلی به حالت خودکار (Auto-Sense)" else "Return Shroudly IP stack to Auto-Sense",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }

                            ArenaSwitchRow(
                                title = if (isFa) "تشخیص هوشمند مسدودیت IP (تلگرام / یوتیوب / دیسکورد)" else "Smart IP-Block Detection",
                                checked = settings.shroudlyDetectIpBlocks,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(shroudlyDetectIpBlocks = v) } }
                            )
                            if (settings.shroudlyDetectIpBlocks) {
                                ArenaSwitchRow(
                                    title = if (isFa) "واکنش خودکار به محض تشخیص مسدودیت IP" else "Auto-Fallback Immediately when IP Block Detected",
                                    checked = settings.shroudlyAutoFallbackToAether,
                                    onCheckedChange = { v -> onUpdateSettings(false) { it.copy(shroudlyAutoFallbackToAether = v) } }
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        ShroudlyFallbackAction.CHAIN_WARP to ("+ WARP"),
                                        ShroudlyFallbackAction.CHAIN_GEPH to ("+ Geph5"),
                                        ShroudlyFallbackAction.CHAIN_PSIPHON to (if (isFa) "+ سایفون" else "+ Psiphon"),
                                        ShroudlyFallbackAction.CHAIN_TOR to ("+ Tor"),
                                        ShroudlyFallbackAction.SWITCH_TO_AETHER to (if (isFa) "تونل Aether" else "Aether Tunnel")
                                    ).forEach { (act, lbl) ->
                                        FilterChip(
                                            selected = settings.shroudlyFallbackAction == act,
                                            onClick = { onUpdateSettings(false) { it.copy(shroudlyFallbackAction = act) } },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                            }
                        }

                        // Card D: Encrypted DoH & Engine AdBlocker
                        ArenaSectionCard(
                            title = if (isFa) "DNS و مسدودساز تبلیغات (AdBlock)" else "DNS & Engine AdBlocker",
                            icon = Icons.Rounded.Dns
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    ShroudlyDnsMode.MULTI_RACE_DOH to (if (isFa) "DoH مسابقه‌ای (۲۰ مسیر IPv4/IPv6)" else "Multi-Race DoH (20x v4/v6)"),
                                    ShroudlyDnsMode.CUSTOM_DOH to "Custom DoH",
                                    ShroudlyDnsMode.CUSTOM_DOT to "Custom DoT",
                                    ShroudlyDnsMode.CUSTOM_TCP to "Custom TCP",
                                    ShroudlyDnsMode.CUSTOM_UDP to "Custom UDP"
                                ).forEach { (dm, lbl) ->
                                    FilterChip(
                                        selected = settings.shroudlyDnsMode == dm,
                                        onClick = { onUpdateSettings(true) { it.copy(shroudlyDnsMode = dm) } },
                                        label = { Text(lbl) }
                                    )
                                }
                            }

                            if (settings.shroudlyDnsMode != ShroudlyDnsMode.MULTI_RACE_DOH) {
                                if (settings.shroudlyDnsMode == ShroudlyDnsMode.CUSTOM_TCP || settings.shroudlyDnsMode == ShroudlyDnsMode.CUSTOM_UDP) {
                                    Text(if (isFa) "DNS از نوع TCP یا UDP سفارشی ذاتاً رمزنگاری‌شده نیست." else "Custom TCP/UDP DNS is not inherently encrypted.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                                }
                                OutlinedTextField(
                                    value = settings.shroudlyCustomDnsServer,
                                    isError = ShroudlyCustomDnsSpec.parseConfigured(settings.shroudlyDnsMode, settings.shroudlyCustomDnsServer).isFailure,
                                    supportingText = {
                                        if (ShroudlyCustomDnsSpec.parseConfigured(settings.shroudlyDnsMode, settings.shroudlyCustomDnsServer).isFailure)
                                            Text(if (isFa) "آدرس DNS معتبر نیست؛ راه‌اندازی رد می‌شود." else "Invalid DNS address; startup will be rejected.")
                                    },
                                    onValueChange = { v -> onUpdateSettings(true) { it.copy(shroudlyCustomDnsServer = v) } },
                                    singleLine = true,
                                    label = {
                                        Text(
                                            if (isFa) "آدرس سرور DNS سفارشی" else "Custom DNS Server",
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth()
                                )
                                ArenaSwitchRow(
                                    title = if (isFa) "حالت سخت‌گیرانه DNS (بدون بازگشت به DoH پیش‌فرض)" else "Strict Custom DNS (No fallback)",
                                    checked = settings.shroudlyDnsStrict,
                                    onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlyDnsStrict = v) } }
                                )
                            }

                            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

                            ArenaSwitchRow(
                                title = if (isFa) "مسدودساز تبلیغات و ردیاب در سطح موتور C11" else "Engine-Level Ad & Tracker Blocker (C11 AdBlock)",
                                subtitle = if (telemetry.shroudlyAdBlockRules > 0L) {
                                    if (isFa) "دامنه‌های تبلیغاتی فعال در فیلتر: ${telemetry.shroudlyAdBlockRules}"
                                    else "Active C11 AdBlock rules loaded: ${telemetry.shroudlyAdBlockRules}"
                                } else "",
                                checked = settings.shroudlyAdBlockEnabled,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlyAdBlockEnabled = v) } }
                            )

                            OutlinedTextField(
                                value = settings.shroudlyAdBlockAllowlist,
                                onValueChange = { v -> onUpdateSettings(true) { it.copy(shroudlyAdBlockAllowlist = v) } },
                                minLines = 1,
                                maxLines = 3,
                                label = {
                                    Text(
                                        if (isFa) "دامنه‌های استثنا در AdBlock (جدا با کاما)"
                                        else "AdBlock Allowlist Domains (comma-separated)",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            )

                            FilledTonalButton(
                                onClick = onRefreshAdBlock,
                                enabled = !adBlockBusy,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.SecurityUpdateGood, contentDescription = null, modifier = Modifier.size(17.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    if (adBlockBusy) {
                                        if (isFa) "در حال دانلود و اعتبارسنجی لیست..." else "Updating & Verifying Blocklist..."
                                    } else {
                                        if (isFa) "به‌روزرسانی و اعمال آنی لیست AdBlock" else "Update & Hot-Reload AdBlock List"
                                    }
                                )
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "مسیرگزینی انتخابی (Detour / Block / ONLY-MODE)" else "Selective Domain Routing (Detour / Block / ONLY-MODE)",
                            subtitle = if (isFa) {
                                "اعمال زنده و آنی بدون قطع تونل (LN-17 + LN-02)"
                            } else {
                                "Hot-reloaded live over stdin pipe with zero reconnect (LN-17 + LN-02)"
                            },
                            icon = Icons.Rounded.SwapHoriz
                        ) {
                            if (settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART) {
                                ArenaSwitchRow(
                                    title = if (isFa) "بستهٔ پیش‌فرض سایت‌های تحریمی و هوش مصنوعی" else "Default Sanctioned AI, Cloud & Telegram Pack",
                                    subtitle = if (isFa) "شامل OpenAI، Claude، Gemini، Android Developers، Docker، Spotify و آی‌پی‌های تلگرام" else "Includes OpenAI, Claude, Gemini, Android Developers, Docker, Spotify & Telegram DC CIDRs",
                                    checked = settings.shroudlyUseDefaultSanctionedList,
                                    onCheckedChange = { v -> onUpdateSettings(false) { it.copy(shroudlyUseDefaultSanctionedList = v) } }
                                )
                                ArenaSwitchRow(
                                    title = if (isFa) "هدایت خودکار آی‌پی‌های مسدودشده (TCP Blackhole)" else "Auto-Detour TCP Blackholed IPs",
                                    subtitle = if (isFa) "در صورت شکست اتصال مستقیم TCP، اتصال به صورت شفاف از کمکی برقرار می‌شود" else "Automatically recovers failed direct TCP SYN connections through the detour helper",
                                    checked = settings.shroudlyDetourBlackhole,
                                    onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlyDetourBlackhole = v) } }
                                )
                                ArenaSwitchRow(
                                    title = if (isFa) "تشخیص سریع «بی‌پاسخ» (۲ ثانیه)" else "Faster Dead-Request Cut (2 s)",
                                    subtitle = if (isFa) {
                                        "درخواستی که سرور پاسخش نمی‌دهد بعد از ۲ ثانیه «قطع» شمرده می‌شود (پیش‌فرض ۱۰ ثانیه) و نردبان زودتر بالا می‌رود؛ روی خطوط کند ممکن است اتصال سالم را هم زودتر رها کند"
                                    } else {
                                        "Report a request the server never answers as cut after 2 s instead of 10 s, so the ladder moves on sooner; on a slow line it can also abandon a connection that would have worked"
                                    },
                                    checked = settings.shroudlyFastCutNoreply,
                                    onCheckedChange = { v -> onUpdateSettings(true) { it.copy(shroudlyFastCutNoreply = v) } }
                                )
                                OutlinedTextField(
                                    value = settings.shroudlyDetourDomains,
                                    onValueChange = { v -> onUpdateSettings(false) { it.copy(shroudlyDetourDomains = v) } },
                                    minLines = 1,
                                    maxLines = 4,
                                    label = {
                                        Text(
                                            if (isFa) "دامنه‌ها یا CIDRهای Detour سفارشی (اعمال آنی)"
                                            else "Custom Detour Domains or CIDRs (live hot-reload)",
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth()
                                )
                                OutlinedTextField(
                                    value = settings.shroudlyUndetourDomains,
                                    onValueChange = { v -> onUpdateSettings(false) { it.copy(shroudlyUndetourDomains = v) } },
                                    minLines = 1,
                                    maxLines = 3,
                                    label = {
                                        Text(
                                            if (isFa) "استثناهای مستقیم زیردامنه (مثلاً platform.openai.com)"
                                            else "Direct Subdomain Exclusions (UNDETOUR)",
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth()
                                )
                                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
                            }

                            ArenaSwitchRow(
                                title = if (isFa) "حالت ONLY-MODE (فقط دامنه‌های منتخب ضد-DPI شوند)" else "ONLY-MODE (Desync ONLY listed domains)",
                                subtitle = if (isFa) "سایر دامنه‌ها کاملاً دست‌نخورده و مستقیم عبور می‌کنند" else "All unlisted domains pass through untouched without DPI modification",
                                checked = settings.shroudlyOnlyModeEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(shroudlyOnlyModeEnabled = v) } }
                            )
                            if (settings.shroudlyOnlyModeEnabled) {
                                OutlinedTextField(
                                    value = settings.shroudlyOnlyDomains,
                                    onValueChange = { v -> onUpdateSettings(false) { it.copy(shroudlyOnlyDomains = v) } },
                                    minLines = 1,
                                    maxLines = 4,
                                    label = {
                                        Text(
                                            if (isFa) "دامنه‌های مشمول ONLY-MODE (مثلاً youtube.com, x.com)"
                                            else "ONLY-MODE Domains (e.g. youtube.com, x.com)",
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }

                            OutlinedTextField(
                                value = settings.shroudlyBlockedDomains,
                                onValueChange = { v -> onUpdateSettings(false) { it.copy(shroudlyBlockedDomains = v) } },
                                minLines = 1,
                                maxLines = 3,
                                label = {
                                    Text(
                                        if (isFa) "دامنه‌های مسدودشده توسط کاربر (BLOCK)"
                                        else "User-Blocked Domains (BLOCK)",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        ArenaSectionCard(
                            title = if (isFa) "جدول زندهٔ دامنه‌ها و کنترل تک‌کلیکی (CONNS)" else "Live Domain Table & 1-Click Control (CONNS)",
                            subtitle = if (isFa) {
                                "مشاهدهٔ بلادرنگ مسیر، تکنیک DPI، حجم مصرفی و تغییر آنی مسیر هر دامنه"
                            } else {
                                "Real-time route, winning DPI technique, traffic bytes & instant 1-click Direct / Detour / Block"
                            },
                            icon = Icons.Rounded.Hub
                        ) {
                            var connsSearch by remember { mutableStateOf("") }
                            var connsLimit by remember { mutableIntStateOf(25) }
                            val isShroudlyConnected = telemetry.phase == TunnelPhase.CONNECTED &&
                                telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT
                            if (!isShroudlyConnected) {
                                Text(
                                    text = if (isFa) "برای مشاهدهٔ زندهٔ دامنه‌ها، در حالت Shroudly Direct یا Hybrid Smart متصل شوید."
                                    else "Connect in Shroudly Direct or Hybrid Smart mode to inspect live domains.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                if (telemetry.shroudlyDetourActive) {
                                    Text(
                                        text = if (isFa) {
                                            "کمکی فعال: ${telemetry.shroudlyDetourLabel} (127.0.0.1:${telemetry.shroudlyDetourPort}) • هدایت‌شده: ${telemetry.shroudlyDetourRoutedCount} • مسدود: ${telemetry.shroudlyUserBlockedCount}"
                                        } else {
                                            "Active helper: ${telemetry.shroudlyDetourLabel} (127.0.0.1:${telemetry.shroudlyDetourPort}) • Detoured: ${telemetry.shroudlyDetourRoutedCount} • Blocked: ${telemetry.shroudlyUserBlockedCount}"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = aura.connectedGlow
                                    )
                                }
                                OutlinedTextField(
                                    value = connsSearch,
                                    onValueChange = { connsSearch = it; connsLimit = 25 },
                                    singleLine = true,
                                    label = { Text(if (isFa) "فیلتر دامنه (مثلاً openai یا youtube)" else "Filter domain (e.g. openai or youtube)") },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(12.dp)
                                )
                                val filteredConns = telemetry.shroudlyLiveConns.filter {
                                    connsSearch.isBlank() || it.host.contains(connsSearch.trim(), ignoreCase = true)
                                }
                                Text(
                                    text = if (isFa) "${filteredConns.size} دامنهٔ ثبت‌شده در این نشست"
                                    else "${filteredConns.size} domain(s) observed in this session",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                filteredConns.take(connsLimit).forEach { row ->
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 3.dp)
                                    ) {
                                        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = row.host,
                                                    fontFamily = FontFamily.Monospace,
                                                    fontWeight = FontWeight.SemiBold,
                                                    style = MaterialTheme.typography.bodySmall,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                val routeBadge = when {
                                                    row.blocked || row.route == "blocked" -> "BLOCKED"
                                                    row.route == "detour" || row.detour -> "DETOUR"
                                                    row.route == "only-skip" -> "PASSTHROUGH"
                                                    else -> "DIRECT"
                                                }
                                                Text(
                                                    text = routeBadge,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontWeight = FontWeight.Bold,
                                                    color = when (routeBadge) {
                                                        "BLOCKED" -> aura.errorGlow
                                                        "DETOUR" -> aura.connectingGlow
                                                        else -> aura.connectedGlow
                                                    }
                                                )
                                            }
                                            val techTag = row.tech.takeIf { it.isNotBlank() }?.let { " • $it" }.orEmpty()
                                            val errTag = row.error.takeIf { it.isNotBlank() }?.let { " • err:$it" }.orEmpty()
                                            Text(
                                                text = "↑ ${FormatUtils.formatBytes(row.upBytes)}  ↓ ${FormatUtils.formatBytes(row.downBytes)} • active:${row.active}/${row.conns}$techTag$errTag",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .horizontalScroll(rememberScrollState()),
                                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                                            ) {
                                                if (settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART) {
                                                    AssistChip(
                                                        onClick = { onToggleDomainDetour(row.host, !row.detour) },
                                                        label = {
                                                            Text(
                                                                if (row.detour) {
                                                                    if (isFa) "تبدیل به مستقیم" else "Set Direct"
                                                                } else {
                                                                    if (isFa) "هدایت از کمکی (Detour)" else "Detour"
                                                                },
                                                                style = MaterialTheme.typography.labelSmall
                                                            )
                                                        }
                                                    )
                                                }
                                                AssistChip(
                                                    onClick = { onToggleDomainBlocked(row.host, !row.blocked) },
                                                    label = {
                                                        Text(
                                                            if (row.blocked) {
                                                                if (isFa) "رفع مسدودی" else "Unblock"
                                                            } else {
                                                                if (isFa) "مسدود (Block)" else "Block"
                                                            },
                                                            style = MaterialTheme.typography.labelSmall
                                                        )
                                                    }
                                                )
                                                if (settings.shroudlyOnlyModeEnabled) {
                                                    AssistChip(
                                                        onClick = { onToggleDomainOnly(row.host, !row.only) },
                                                        label = {
                                                            Text(
                                                                if (row.only) "- ONLY" else "+ ONLY",
                                                                style = MaterialTheme.typography.labelSmall
                                                            )
                                                        }
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                                if (filteredConns.size > connsLimit) {
                                    TextButton(onClick = { connsLimit += 25 }) {
                                        Text(if (isFa) "نمایش دامنه‌های بیشتر" else "Show more domains")
                                    }
                                }
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "یادگیری مقصدها" else "Learned destinations",
                            subtitle = if (isFa) "نام مقصدها حساس‌اند؛ فقط به درخواست شما نمایش داده می‌شوند." else "Destination names are sensitive and shown only on request.",
                            icon = Icons.Rounded.Info
                        ) {
                            OutlinedButton(onClick = { showLearned = true; learnedLimit = 30; onRefreshLearned() }) {
                                Text(if (isFa) "نمایش و به‌روزرسانی فهرست" else "Show and refresh list")
                            }
                            if (showLearned) {
                                Text(if (isFa) "نمایش و حذف فقط هنگام فعال بودن نشست شرادلی ممکن است. حذف از ذخیره انجام می‌شود؛ حافظهٔ زنده تا اتصال مجدد باقی می‌ماند."
                                    else "Viewing and removal require a running Shroudly session. Removal updates storage; live memory remains until reconnect.",
                                    style = MaterialTheme.typography.bodySmall)
                                if (learnedState.message == "removed") Text(if (isFa) "مورد ذخیره‌شده حذف شد؛ برای پاک‌شدن حافظهٔ فعال اتصال مجدد لازم است." else "Saved entry removed; reconnect to clear live memory.", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                                if (learnedState.message == "failed") Text(if (isFa) "مورد تغییر کرده، نشست متوقف شده یا ذخیره ناموفق بوده است؛ فهرست را تازه کنید." else "Entry changed, session stopped, or saving failed; refresh and retry.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                if (!learnedState.available) {
                                    Text(if (isFa) "نشست فعال در دسترس نیست." else "No active session available.", style = MaterialTheme.typography.bodySmall)
                                } else {
                                    OutlinedTextField(value = learnedFilter, onValueChange = { learnedFilter = it; learnedLimit = 30 }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                                        label = { Text(if (isFa) "جست‌وجوی مقصد" else "Search destinations") })
                                    val visible = learnedState.entries.filter { it.host.contains(learnedFilter.trim(), ignoreCase = true) }
                                    Text(if (isFa) "${visible.size} مورد" else "${visible.size} entries", style = MaterialTheme.typography.labelSmall)
                                    visible.take(learnedLimit).forEach { item ->
                                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(item.host, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                                Text("${item.kind} • ${item.technique} • ${if (item.scope == "*") "global" else item.scope} • ${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(item.timestampMs))}", style = MaterialTheme.typography.labelSmall)
                                            }
                                            TextButton(onClick = { entryToForget = item }) { Text(if (isFa) "حذف" else "Remove") }
                                        }
                                    }
                                    if (visible.size > learnedLimit) TextButton(onClick = { learnedLimit += 30 }) { Text(if (isFa) "نمایش بیشتر" else "Show more") }
                                }
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "تشخیص موتور شرادلی" else "Shroudly diagnostics",
                            subtitle = if (isFa) "شمارنده‌های محدود؛ اجرای موتور به‌تنهایی اثبات عبور ترافیک نیست" else "Limited counters; a running engine does not prove traffic is flowing",
                            icon = Icons.Rounded.Info
                        ) {
                            val shroudlyLive = telemetry.phase == TunnelPhase.CONNECTED &&
                                (telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT || telemetry.shroudlyFrontEndActive)
                            if (shroudlyLive) {
                                Text(if (isFa) "شبکه: ${telemetry.networkLabel.ifBlank { "نامشخص" }}" else "Network: ${telemetry.networkLabel.ifBlank { "Unknown" }}")
                                Text("TCP desync: ${telemetry.shroudlyDesyncCount} • UDP desync: ${telemetry.shroudlyUdpDesyncCount}")
                                Text(if (isFa) "مقصدهای آموخته‌شده: ${telemetry.shroudlyLearnedHosts} • تبلیغات مسدودشده: ${telemetry.shroudlyAdsBlocked}" else "Learned hosts: ${telemetry.shroudlyLearnedHosts} • Ads blocked: ${telemetry.shroudlyAdsBlocked}")
                                Text("DNS: ${telemetry.shroudlyActiveDns.ifBlank { "—" }}", style = MaterialTheme.typography.bodySmall)
                                if (telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT && !telemetry.shroudlyFrontEndActive && telemetry.shroudlyDirectStallSuspected) {
                                    Text(if (isFa) "احتمال توقف مسیر: ترافیک خروجی دیده شد اما پاسخ کمی دریافت شد. این تشخیص قطعی نیست؛ اینترنت و مقصد را بررسی کنید."
                                        else "Possible traffic stall: outbound traffic was observed with little response. This is not conclusive; check the network and destination.",
                                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                                }
                            } else {
                                Text(if (isFa) "نشست فعال شرادلی در دسترس نیست." else "No active Shroudly session is available.")
                            }
                            Text(if (isFa) "یادگیری، نشانهٔ دسترسی فعلی همهٔ مقصدها نیست. هشدار توقف فقط با watchdog روشن و صفحه فعال بررسی می‌شود؛ نشانهٔ ترافیکی است، قطعی نیست و اتصال را بازیابی نمی‌کند."
                                else "Learning does not prove reachability. Stall warnings are checked only while the watchdog and screen are on; they are traffic heuristics, not proof, and do not trigger recovery.",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }

                NetworkHubPage.LEAK_AND_KILLSWITCH -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "بررسی نشت و Kill-Switch" else "Leak Self-Test & Kill-Switch",
                        subtitle = if (isFa) "بررسی DNS، IPv4، IPv6 و محافظ سیستم اندروید" else "DNS, IPv4, IPv6 egress verification & OS Lockdown",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = if (isFa) "گزارش زنده امنیت تونل" else "Live Tunnel Security Report",
                            icon = Icons.Rounded.VerifiedUser
                        ) {
                            ArenaSwitchRow(
                                title = if (isFa) "بررسی خودکار عدم نشت پس از هر اتصال" else "Automatic Post-Connect Leak Self-Test",
                                checked = settings.autoLeakTestOnConnect,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(autoLeakTestOnConnect = v) } }
                            )

                            val report = telemetry.leakReport
                            val isConnected = telemetry.phase == TunnelPhase.CONNECTED
                            val isRunning = testingLeaks || report?.verdict == LeakVerdict.RUNNING

                            if (report != null && report.verdict != LeakVerdict.IDLE) {
                                val headerColor = when (report.verdict) {
                                    LeakVerdict.SECURE -> aura.connectedGlow
                                    LeakVerdict.SHIELDED_DIRECT -> aura.primary
                                    LeakVerdict.LEAK_DETECTED -> aura.errorGlow
                                    LeakVerdict.WARNING, LeakVerdict.PROXY_ONLY_INFO -> aura.connectingGlow
                                    LeakVerdict.RUNNING -> aura.primary
                                    LeakVerdict.IDLE -> MaterialTheme.colorScheme.onSurfaceVariant
                                }

                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = headerColor.copy(alpha = 0.11f),
                                    border = BorderStroke(1.dp, headerColor.copy(alpha = 0.42f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Text(
                                                text = if (isRunning) {
                                                    if (isFa) "در حال تست زنده DNS و مسیر خروجی..." else "Probing live DNS & egress routes..."
                                                } else {
                                                    report.headline(strings.lang)
                                                },
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.Bold,
                                                color = headerColor,
                                                modifier = Modifier.weight(1f)
                                            )
                                            val displayPingMs = report.tunnelPingMs.takeIf { it > 0L } ?: telemetry.rttMs
                                            if (!isRunning && displayPingMs > 0L) {
                                                Text(
                                                    text = "${displayPingMs}ms",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                        }

                                        if (!isRunning) {
                                            LeakCheckRow(
                                                label = if (isFa) "۱. امنیت DNS" else "1. DNS Shield",
                                                summary = report.dnsSummary(strings.lang),
                                                badge = report.dnsBadge,
                                                passColor = aura.connectedGlow,
                                                infoColor = aura.primary,
                                                warnColor = aura.connectingGlow,
                                                failColor = aura.errorGlow
                                            )
                                            LeakCheckRow(
                                                label = if (isFa) "۲. خروجی IPv4" else "2. IPv4 Egress",
                                                summary = report.ipv4Summary(strings.lang),
                                                badge = report.ipv4Badge,
                                                passColor = aura.connectedGlow,
                                                infoColor = aura.primary,
                                                warnColor = aura.connectingGlow,
                                                failColor = aura.errorGlow
                                            )
                                            LeakCheckRow(
                                                label = if (isFa) "۳. محافظت IPv6" else "3. IPv6 Shield",
                                                summary = report.ipv6Summary(strings.lang),
                                                badge = report.ipv6Badge,
                                                passColor = aura.connectedGlow,
                                                infoColor = aura.primary,
                                                warnColor = aura.connectingGlow,
                                                failColor = aura.errorGlow
                                            )
                                            LeakCheckRow(
                                                label = if (isFa) "۴. Kill-Switch سیستم" else "4. OS Kill-Switch",
                                                summary = report.lockdownSummary(strings.lang),
                                                badge = report.lockdownBadge,
                                                passColor = aura.connectedGlow,
                                                infoColor = aura.primary,
                                                warnColor = aura.connectingGlow,
                                                failColor = aura.errorGlow
                                            )
                                        }
                                    }
                                }
                            } else {
                                Text(
                                    text = if (isConnected) {
                                        if (isFa) "برای اجرای پروب‌های محدود DNS و IP دکمه زیر را لمس کنید؛ این تست نبود همهٔ نشت‌ها را اثبات نمی‌کند."
                                        else "Tap below to verify DNS hijack protection, IPv4/IPv6 egress, and OS Kill-Switch."
                                    } else {
                                        if (isFa) "پس از برقراری اتصال، تست عدم نشت DNS و IPv4/IPv6 به‌صورت خودکار اجرا می‌شود."
                                        else "Once connected, DNS & IPv4/IPv6 leak verification runs automatically."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = onRunLeakTest,
                                    enabled = isConnected && !isRunning,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = when {
                                            isRunning -> if (isFa) "در حال بررسی..." else "Testing..."
                                            isFa -> "اجرای تست نشت"
                                            else -> "Run Leak Test"
                                        }
                                    )
                                }
                                OutlinedButton(
                                    onClick = onOpenVpnSettings,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Rounded.VpnLock, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(if (isFa) "تنظیمات Kill-Switch" else "VPN Kill-Switch")
                                }
                            }
                        }
                    }
                }

                NetworkHubPage.AUTOPILOT_AND_ISP_CACHE -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "خلبان خودکار و حافظهٔ اپراتورها" else "AutoPilot AI & Per-ISP Cache",
                        subtitle = strings.autoPilotSubtitle,
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = strings.secAntiCensorshipAi,
                            icon = Icons.Rounded.AutoAwesome
                        ) {
                            ArenaSwitchRow(
                                title = if (isFa) "خلبان خودکار آبشاری (Auto-Pilot Cascade)" else "Smart Auto-Pilot Fallback Cascade",
                                checked = settings.autoPilotEnabled,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(autoPilotEnabled = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "پیش‌پایش ۱.۵ ثانیه‌ای سانسور خط (UDP / TCP / DNS)" else "1.5s Pre-Connect Censorship Probe (UDP / TCP / DNS)",
                                checked = settings.preConnectCensorshipProbe,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(preConnectCensorshipProbe = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "پایشگر خودکار مرگ تانل (Dead Tunnel Watchdog)" else "Dead Tunnel Watchdog & Auto-Recovery",
                                subtitle = if (isFa)
                                    "در تانل‌های VLESS / Aether پس از ۲۵ ثانیه سکوت دریافتی، تست سلامت HTTP 204 اجرا کرده و در صورت قطعی واقعی به صورت خودکار اتصال را ترمیم می‌کند (در Direct فقط توقف موتور بررسی می‌شود). اگر روی لینک‌های پرنوسان تمایلی به ترمیم خودکار ندارید، خاموش کنید."
                                    else "Runs an active HTTP 204 health check after 25s of downlink silence on VLESS/Aether tunnels and auto-heals dead links (Direct mode checks engine liveness only). Disable if testing high-loss links without auto-reconnect.",
                                checked = settings.deadTunnelWatchdog,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(deadTunnelWatchdog = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "حافظه هوشمند IP تمیز به تفکیک اپراتور و شبکه" else "Per-ISP / Per-Network Clean Endpoint Memory",
                                checked = settings.perIspCacheEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(perIspCacheEnabled = v) } }
                            )
                            val routerPinned = settings.routerSafeSensePolicy != AutoSenseToggleMode.AUTO
                            ArenaSwitchRow(
                                title = if (isFa) {
                                    "محافظ هوشمند مودم وای‌فای (ضد اشباع NAT و قطع اینترنت خانگی)" +
                                        if (routerPinned) " (دستی)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                                } else {
                                    "Smart Wi-Fi Modem Guard (Home Router NAT & Flood Shield)" +
                                        if (routerPinned) " (Pin)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                                },
                                checked = effectiveSettings.wifiModemGuard,
                                onCheckedChange = { v ->
                                    val pin = if (v) AutoSenseToggleMode.FORCE_ON else AutoSenseToggleMode.FORCE_OFF
                                    onUpdateSettings(false) { it.copy(wifiModemGuard = v, routerSafeSensePolicy = pin) }
                                }
                            )

                            val slotCount = networkCacheDb.slots.size
                            val endpointCount = networkCacheDb.slots.values.sumOf { slot ->
                                slot.bestEndpoints.size + slot.vlessEndpointSets.values.sumOf { it.size }
                            }
                            Text(
                                text = if (isFa) {
                                    "حافظه محلی شبکه‌ها: $slotCount شبکه شناسایی‌شده • $endpointCount آی‌پی تمیز تأییدشده"
                                } else {
                                    "Cached ISP memory: $slotCount networks • $endpointCount verified clean endpoints"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = aura.primary
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilledTonalButton(
                                    onClick = onDiagnoseNetwork,
                                    enabled = !diagnosingNetwork,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(if (diagnosingNetwork) strings.diagnosingLine else strings.diagnoseLineAction)
                                }
                                OutlinedButton(
                                    onClick = onClearNetworkCache,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(strings.clearIspCacheAction)
                                }
                            }

                            if (!batteryOptStatus.isUnrestricted) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = aura.connectingGlow.copy(alpha = 0.14f),
                                    border = BorderStroke(1.dp, aura.connectingGlow.copy(alpha = 0.45f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(10.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Text(
                                                text = if (isFa) "⚠ محدودیت باتری پس‌زمینه فعال است" else "⚠ Background Battery Restriction Active",
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.Bold,
                                                color = aura.connectingGlow,
                                                modifier = Modifier.weight(1f)
                                            )
                                            TextButton(onClick = onRequestUnrestrictedBattery) {
                                                Text(
                                                    text = if (isFa) "حذف محدودیت" else "Unrestrict",
                                                    fontWeight = FontWeight.Bold
                                                )
                                            }
                                        }
                                        Text(
                                            text = batteryOptStatus.oemGuidance(strings.lang),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                NetworkHubPage.TUN_PORTS_AND_DNS -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "رابط TUN، پورت‌های محلی و DNS" else "TUN Interface, Local Ports & DNS",
                        subtitle = if (isFa) "تنظیمات MTU، استریم HD و پراکسی محلی" else "MTU, HD streaming boost & local proxy listeners",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = strings.secTunDns,
                            icon = Icons.Rounded.SettingsEthernet
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                GlobalIntField(
                                    value = effectiveSettings.tunMtu,
                                    onValueChange = { m ->
                                        onUpdateSettings(true) {
                                            it.copy(
                                                tunMtu = m.coerceIn(1120, 9000),
                                                mtuSensePolicy = AutoSenseToggleMode.FORCE_OFF
                                            )
                                        }
                                    },
                                    label = if (settings.mtuSensePolicy == AutoSenseToggleMode.AUTO && settings.smartNetworkSenseEnabled) {
                                        "TUN MTU (Auto)"
                                    } else {
                                        "TUN MTU (Pin)"
                                    },
                                    modifier = Modifier.weight(1f)
                                )
                                OutlinedTextField(
                                    value = settings.tunnelDns,
                                    onValueChange = { v -> onUpdateSettings(true) { it.copy(tunnelDns = v) } },
                                    singleLine = true,
                                    label = { Text("Tunnel DNS (--dns)", style = MaterialTheme.typography.labelSmall) },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(2f)
                                )
                            }

                            ArenaSwitchRow(
                                title = if (isFa) "بهینه‌سازی کیفیت ویدیو و استریم HD (اینستاگرام / یوتیوب)" else "HD Video & Streaming Boost (Instagram / YouTube)",
                                subtitle = if (isFa) {
                                    "هدایت هوشمند استریم HTTP/3 به مسیر بدون ریزش HTTP/2 و تنظیم خودکار MTU در تونل‌های دوپله‌ای"
                                } else {
                                    "Steers HTTP/3 video onto lossless HTTP/2 and aligns 2-hop inner MTU"
                                },
                                checked = settings.optimizeStreamingQuality,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(optimizeStreamingQuality = v) } }
                            )

                            ArenaSwitchRow(
                                title = if (isFa) "مسیریابی هوشمند دامنه در TUN (Mapped DNS 198.18.0.2)" else "Mapped DNS (FakeDNS 198.18.0.2)",
                                checked = settings.fakeDnsEnabled,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(fakeDnsEnabled = v) } }
                            )
                            val tunV6Pinned = settings.tunIpv6Pin != AutoSenseToggleMode.AUTO
                            ArenaSwitchRow(
                                title = if (isFa) {
                                    "فعال‌سازی مسیر IPv6 در رابط TUN" +
                                        if (tunV6Pinned) " (تنظیم دستی)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                                } else {
                                    "Enable IPv6 inside Android TUN" +
                                        if (tunV6Pinned) " (Manual Pin)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                                },
                                checked = effectiveSettings.enableIpv6Tun,
                                onCheckedChange = { v ->
                                    val pin = if (v) AutoSenseToggleMode.FORCE_ON else AutoSenseToggleMode.FORCE_OFF
                                    onUpdateSettings(true) { it.copy(enableIpv6Tun = v, tunIpv6Pin = pin) }
                                }
                            )
                            if ((tunV6Pinned || settings.mtuSensePolicy != AutoSenseToggleMode.AUTO) && settings.smartNetworkSenseEnabled) {
                                TextButton(
                                    onClick = {
                                        onUpdateSettings(false) {
                                            it.copy(
                                                tunIpv6Pin = AutoSenseToggleMode.AUTO,
                                                mtuSensePolicy = AutoSenseToggleMode.AUTO
                                            )
                                        }
                                    },
                                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
                                ) {
                                    Icon(Icons.Rounded.Autorenew, contentDescription = null, modifier = Modifier.size(15.dp))
                                    Spacer(modifier = Modifier.width(5.dp))
                                    Text(
                                        text = if (isFa) "بازگرداندن MTU و IPv6 رابط TUN به حالت خودکار (Auto-Sense)" else "Return TUN MTU & IPv6 to Auto-Sense",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }

                            Text(
                                text = if (isFa) "پروفایل کارایی سیستم هسته (--profile):" else "Core Performance Profile (--profile):",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                listOf("auto", "low", "medium", "high").forEach { perf ->
                                    FilterChip(
                                        selected = settings.perfProfile == perf,
                                        onClick = { onUpdateSettings(true) { it.copy(perfProfile = perf) } },
                                        label = { Text(if (perf == "auto") "auto" else "--perf $perf") }
                                    )
                                }
                            }
                        }

                        ArenaSectionCard(
                            title = strings.secLocalPorts,
                            icon = Icons.Rounded.Router
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilterChip(
                                    selected = settings.socksPort == 10808,
                                    onClick = {
                                        onUpdateSettings(true) {
                                            it.copy(socksPort = 10808, httpProxyPort = 10809)
                                        }
                                    },
                                    label = {
                                        Text(
                                            if (isFa) "پریست 10808 (استاندارد)"
                                            else "Preset 10808 (Standard)"
                                        )
                                    }
                                )
                                FilterChip(
                                    selected = settings.socksPort == 1819,
                                    onClick = {
                                        onUpdateSettings(true) {
                                            it.copy(socksPort = 1819, httpProxyPort = 8080)
                                        }
                                    },
                                    label = {
                                        Text(
                                            if (isFa) "پریست 1819 (Aether)"
                                            else "Preset 1819 (Aether)"
                                        )
                                    }
                                )
                            }

                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                GlobalIntField(
                                    value = settings.socksPort,
                                    onValueChange = { p -> onUpdateSettings(true) { it.copy(socksPort = p.coerceIn(1024, 65535)) } },
                                    label = "SOCKS5 Port",
                                    modifier = Modifier.weight(1f)
                                )
                                GlobalIntField(
                                    value = settings.httpProxyPort,
                                    onValueChange = { p -> onUpdateSettings(true) { it.copy(httpProxyPort = p.coerceIn(1024, 65535)) } },
                                    label = "HTTP Port",
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                GlobalIntField(
                                    value = settings.torBindPort,
                                    onValueChange = { p -> onUpdateSettings(true) { it.copy(torBindPort = p.coerceIn(1024, 65535)) } },
                                    label = "Tor Port",
                                    modifier = Modifier.weight(1f)
                                )
                                GlobalIntField(
                                    value = settings.psiphonBindPort,
                                    onValueChange = { p -> onUpdateSettings(true) { it.copy(psiphonBindPort = p.coerceIn(1024, 65535)) } },
                                    label = "Psiphon Port",
                                    modifier = Modifier.weight(1f)
                                )
                                GlobalIntField(
                                    value = settings.gephBindPort,
                                    onValueChange = { p -> onUpdateSettings(true) { it.copy(gephBindPort = p.coerceIn(1024, 65535)) } },
                                    label = "Geph5 Port",
                                    modifier = Modifier.weight(1f)
                                )
                            }

                            ArenaSwitchRow(
                                title = if (isFa) "فعال‌سازی پراکسی محلی HTTP CONNECT" else "Enable Local HTTP CONNECT Proxy",
                                checked = settings.httpProxyEnabled,
                                onCheckedChange = { v -> onUpdateSettings(true) { it.copy(httpProxyEnabled = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "اشتراک پراکسی روی وای‌فای / هات‌اسپات (0.0.0.0)" else "Share Proxy on LAN / Hotspot (0.0.0.0)",
                                subtitle = if (isFa) "هشدار: دسترسی بدون رمز روی رابط‌های شبکه؛ فقط شبکهٔ مورد اعتماد" else "Warning: unauthenticated network access; trusted networks only",
                                checked = settings.allowLanShare,
                                onCheckedChange = { v ->
                                    if (v) confirmLanShare = true
                                    else onUpdateSettings(true) { it.copy(allowLanShare = false) }
                                }
                            )
                        }

                        ArenaSectionCard(
                            title = if (isFa) "شتاب‌دهنده ۰-RTT و مبهم‌ساز VLESS-WS" else "VLESS-WS 0-RTT & Anti-Fingerprinting",
                            icon = Icons.Rounded.Bolt
                        ) {
                            ArenaSwitchRow(
                                title = if (isFa) "استخر دوحالته کانال‌های گرم 0-RTT" else "Adaptive 0-RTT Warm Socket Pool",
                                subtitle = if (isFa) {
                                    "پیش‌گرمایش هوشمند سوکت‌های TLS/WS با سازگاری خودکار Xray و توقف صفر-بیداری در صفحه خاموش"
                                } else {
                                    "Pre-warms TLS/WS pipes with automatic Xray timeout adaptation & zero-wakeup screen-off pause"
                                },
                                checked = settings.vlessWarmPoolEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessWarmPoolEnabled = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "پدینگ هدر ارتقا و برش فریم‌های اولیه (ObfsParams)" else "WS Upgrade Padding & First-Burst Slicing",
                                subtitle = if (isFa) {
                                    "حذف اثرانگشت سایز ثابت HTTP 101 و شکستن فریم‌های شروع جریان بدون افت سرعت دانلود"
                                } else {
                                    "Randomizes HTTP 101 record sizes & initial frame boundaries with zero bulk overhead"
                                },
                                checked = settings.vlessWsObfsPaddingEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessWsObfsPaddingEnabled = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "دیالر مسابقه‌ای پله‌ای آی‌پی تمیز (Happy-Eyeballs)" else "Staggered Clean-Endpoint Race Dialer",
                                subtitle = if (isFa) {
                                    "شروع موازی کاندیدای پشتیبان در صورت مکث یا پکت‌لاس لحظه‌ای روی دکل موبایل"
                                } else {
                                    "Launches a parallel backup clean candidate automatically if the primary stalls"
                                },
                                checked = settings.vlessStaggeredRaceEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessStaggeredRaceEnabled = v) } }
                            )
                            ArenaSwitchRow(
                                title = if (isFa) "UDP پایدار نسخه ۲ (آزمایشی)" else "Persistent UDP v2 (Experimental)",
                                subtitle = if (isFa) {
                                    "استفاده مجدد از WebSocket برای DNS و UDP چندبسته‌ای با سقف اتصال و بستن خودکار؛ پیش‌فرض خاموش"
                                } else {
                                    "Bounded full-duplex WebSocket reuse for DNS/games with idle cleanup; disabled by default"
                                },
                                checked = settings.vlessPersistentUdpEnabled,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessPersistentUdpEnabled = v) } }
                            )
                        }
                    }
                }

                NetworkHubPage.WARP_IDENTITIES -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "کلیدها و هویت‌های کلودفلر WARP" else "WARP & MASQUE Identities",
                        subtitle = if (isFa) "مدیریت کلیدهای رمزنگاری‌شده کلودفلر" else "Cryptographic identity provisioning & rotation",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = strings.secGlobalIdentities,
                            icon = Icons.Rounded.Key
                        ) {
                            val statusLine = if (identityFiles.isEmpty()) {
                                if (isFa) "هنوز کلیدی ذخیره نشده است (در اولین اتصال به صورت خودکار ساخته می‌شود)"
                                else "No saved keys yet (automatically provisioned on first connect)"
                            } else {
                                if (isFa) "فایل‌های هویت فعال: ${identityFiles.joinToString(", ")}"
                                else "Provisioned files: ${identityFiles.joinToString(", ")}"
                            }
                            Text(
                                text = statusLine,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = { onRegisterIdentity("all") },
                                    enabled = !identityBusy,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(if (isFa) "ثبت هر ۵ هویت (all)" else "Register All 5 Keys")
                                }
                                OutlinedButton(
                                    onClick = onWipeIdentities,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(if (isFa) "حذف و نوسازی هویت‌ها" else "Reset Saved Keys")
                                }
                            }
                        }
                    }
                }

                NetworkHubPage.LIVE_DIAGNOSTICS -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "سلامت و عیب‌یابی زنده" else "Health & Live Diagnostics",
                        subtitle = if (isFa) "RTT زنده، سلامت جلسه، شمارنده‌ها و رویدادهای پروازنگار" else "Live RTT, session health, counters & flight-recorder events",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = if (isFa) "وضعیت زنده اتصال" else "Live Connection Health",
                            subtitle = if (isFa) "۵ پروب آخر، مرحله هندشیک و خطای انسانی" else "Last 5 probes, handshake stage & human error",
                            icon = Icons.Rounded.BugReport
                        ) {
                            LiveDiagnosticsCard(
                                diag = liveDiagnostics,
                                isFa = isFa,
                                isConnected = telemetry.phase == TunnelPhase.CONNECTED,
                                isConnecting = telemetry.phase.isConnectingPhase
                            )
                            if (liveDiagnostics.probesMs.isEmpty() && liveDiagnostics.stage == LiveDiagnostics.Stage.IDLE && liveDiagnostics.handshakeError.isBlank()) {
                                Text(
                                    text = if (isFa) "هنوز عیب‌یابی ثبت نشده — پس از اتصال، اینجا RTT و جیتر زنده نمایش داده می‌شود." else "No diagnostics yet — after connect, live RTT & jitter will appear here.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "سلامت جلسه" else "Session Health",
                            subtitle = if (isFa) "خروجی، موتور، ترافیک و خودترمیمی" else "Exit, engine, traffic & self-healing",
                            icon = Icons.Rounded.Favorite
                        ) {
                            val sessionRows = buildList {
                                add((if (isFa) "فاز" else "Phase") to telemetry.phase.name)
                                add((if (isFa) "موتور" else "Engine") to "${telemetry.engineMode.name} • ${telemetry.protocolSummary}")
                                val exit = listOf(telemetry.exitColo, telemetry.exitCountry, telemetry.exitIp)
                                    .filter { it.isNotBlank() }
                                    .joinToString(" • ")
                                add((if (isFa) "خروجی" else "Exit") to exit.ifBlank { "—" })
                                if (telemetry.rttMs > 0) add("RTT" to "${telemetry.rttMs} ms")
                                if (telemetry.connectedAtEpochMs > 0) {
                                    add((if (isFa) "مدت اتصال" else "Uptime") to FormatUtils.formatDuration(telemetry.uptimeSecs))
                                }
                                add(
                                    (if (isFa) "دانلود / آپلود" else "Down / Up") to
                                        "${FormatUtils.formatBytes(telemetry.downBytes)} / ${FormatUtils.formatBytes(telemetry.upBytes)}"
                                )
                                if (telemetry.autoRecoveriesCount > 0) {
                                    add((if (isFa) "خودترمیمی" else "Auto-heals") to telemetry.autoRecoveriesCount.toString())
                                }
                                if (telemetry.networkLabel.isNotBlank()) {
                                    add((if (isFa) "شبکه" else "Network") to telemetry.networkLabel)
                                }
                            }
                            sessionRows.forEach { (label, value) ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = label,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(modifier = Modifier.width(12.dp))
                                    Text(
                                        text = value,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "شمارنده‌های پایداری" else "Resilience Counters",
                            subtitle = if (isFa) "از آخرین ریست دیاگنوستیک — با دکمه تازه می‌شود" else "Since last diagnostics reset — refreshable",
                            icon = Icons.Rounded.HealthAndSafety
                        ) {
                            var countersTick by remember { mutableIntStateOf(0) }
                            val hp = remember(countersTick) { HealthPing.snapshot() }
                            val counterRows = listOf(
                                (if (isFa) "keepalive منقضی‌شده" else "Keepalive timeouts") to hp.keepaliveTimeouts,
                                (if (isFa) "timeout گیت‌وی" else "Gateway timeouts") to hp.gatewayTimeouts,
                                (if (isFa) "ریست مودم" else "Modem reboots") to hp.modemReboots,
                                (if (isFa) "فعال‌شدن CPE Guard" else "CPE guard activations") to hp.cpeGuardActivations,
                                (if (isFa) "赱/timeout استگرد" else "Staggered win/timeout") to "${hp.vlessStaggeredWins}/${hp.vlessStaggeredTimeouts}",
                                (if (isFa) "TON ساخت/بسته" else "TUN created/closed") to "${hp.tunCreates}/${hp.tunCloses}",
                                (if (isFa) "رفت‌وبرگشت standby" else "Standby transitions") to hp.standbyTransitions,
                                (if (isFa) "پروب روشن‌شدن صفحه" else "Screen-on probes") to hp.screenOnProbes,
                                (if (isFa) "اثر انگشت DPI" else "DPI fingerprints") to hp.dpiFingerprints,
                                (if (isFa) "مدت این جلسه" else "Counters uptime") to FormatUtils.formatDuration(hp.uptimeMs / 1000L)
                            )
                            counterRows.forEach { (label, value) ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = label,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(modifier = Modifier.width(12.dp))
                                    Text(
                                        text = value.toString(),
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                            }
                            TextButton(onClick = { countersTick++ }) {
                                Text(if (isFa) "تازه‌سازی" else "Refresh")
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "رویدادهای اخیر" else "Recent Events",
                            subtitle = if (isFa) "پروازنگار، بدون اطلاعات شخصی — آخرین ۱۴ مورد" else "Flight recorder, privacy-safe — last 14 entries",
                            icon = Icons.Rounded.History
                        ) {
                            var eventsTick by remember { mutableIntStateOf(0) }
                            val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
                            val events = remember(eventsTick) { ArenaFlightRecorder.snapshot().takeLast(14).reversed() }
                            if (events.isEmpty()) {
                                Text(
                                    text = if (isFa) "هنوز رویدادی ثبت نشده." else "No events recorded yet.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                events.forEach { item ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 2.dp),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Text(
                                            text = timeFmt.format(java.util.Date(item.tsMs)),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = item.level,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontWeight = FontWeight.Bold,
                                            color = when (item.level) {
                                                "ERROR" -> aura.errorGlow
                                                "WARN" -> aura.connectingGlow
                                                else -> aura.primary
                                            }
                                        )
                                        Text(
                                            text = item.message,
                                            style = MaterialTheme.typography.bodySmall,
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                }
                            }
                            TextButton(onClick = { eventsTick++ }) {
                                Text(if (isFa) "تازه‌سازی" else "Refresh")
                            }
                        }
                        ArenaSectionCard(
                            title = if (isFa) "راهنما" else "About",
                            icon = Icons.Rounded.Info
                        ) {
                            Text(
                                text = if (isFa) "این بخش با تست نشت متفاوت است: Leak تست DNS/IPv4 بیرونی را چک می‌کند، Live Diagnostics تاخیر و پایداری تونل فعلی را نشان می‌دهد. تفکیک باعث خطای تفسیر کمتر می‌شود." else "This is separate from leak test: leak checks external DNS/IPv4 egress, Live Diagnostics shows current tunnel latency & stability.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    )

    if (showSplitDialog) {
        SplitTunnelDialog(
            mode = settings.splitTunnelMode,
            selectedPackages = settings.selectedApps,
            apps = installedApps,
            loading = appsLoading,
            onModeChange = { newMode ->
                onUpdateSettings(true) { it.copy(splitTunnelMode = newMode) }
            },
            onTogglePackage = { pkg ->
                onUpdateSettings(true) { cur ->
                    val next = if (pkg in cur.selectedApps) cur.selectedApps - pkg else cur.selectedApps + pkg
                    cur.copy(selectedApps = next)
                }
            },
            onReplaceSelected = { nextSet ->
                onUpdateSettings(true) { cur -> cur.copy(selectedApps = nextSet) }
            },
            onDismiss = { showSplitDialog = false }
        )
    }
}

@Composable
private fun LiveDiagnosticsCard(
    diag: LiveDiagnostics,
    isFa: Boolean,
    isConnected: Boolean,
    isConnecting: Boolean
) {
    val aura = LocalAuraColors.current
    val hasData = diag.probesMs.isNotEmpty() || diag.stage != LiveDiagnostics.Stage.IDLE || isConnecting || isConnected || diag.handshakeError.isNotBlank()
    if (!hasData) return
    val stageOrder = LiveDiagnostics.Stage.entries
    val curIdx = stageOrder.indexOf(diag.stage)
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.18f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (isFa) "عیب‌یابی زنده" else "Live Diagnostics",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold
                )
                if (diag.handshakeError.isNotBlank()) {
                    val (human, _) = LiveDiagnostics.errorToHumanMessage(diag.handshakeError, isFa)
                    com.arena.vpn.ui.components.ArenaStatusPill(text = human.take(32), color = aura.errorGlow)
                } else if (diag.stage == LiveDiagnostics.Stage.TUN_ACTIVE && diag.packetLossPct == 0) {
                    com.arena.vpn.ui.components.ArenaStatusPill(text = if (isFa) "پایدار" else "Stable", color = aura.connectedGlow)
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(0.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                stageOrder.forEachIndexed { idx, st ->
                    val isDone = idx < curIdx
                    val isCur = idx == curIdx
                    val circleColor = when {
                        isDone -> aura.connectedGlow
                        isCur -> if (diag.handshakeError.isNotBlank()) aura.errorGlow else aura.connectingGlow
                        else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
                    }
                    val label = when (st) {
                        LiveDiagnostics.Stage.IDLE -> if (isFa) "آماده" else "IDLE"
                        LiveDiagnostics.Stage.KEY_SCAN -> if (isFa) "کلید" else "KEY"
                        LiveDiagnostics.Stage.HANDSHAKE -> if (isFa) "هندشیک" else "HS"
                        LiveDiagnostics.Stage.VERIFY -> if (isFa) "تایید" else "VERIFY"
                        LiveDiagnostics.Stage.TUN_ACTIVE -> if (isFa) "تانل" else "TUN"
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(56.dp)) {
                        Box(
                            modifier = Modifier.size(22.dp).clip(CircleShape).background(circleColor),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (isDone) "✓" else (idx + 1).toString(),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = Color.White
                            )
                        }
                        Spacer(modifier = Modifier.height(3.dp))
                        Text(label, style = MaterialTheme.typography.labelSmall, fontWeight = if (isCur) FontWeight.Bold else FontWeight.Normal, color = if (isCur) circleColor else MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                    }
                    if (idx < stageOrder.lastIndex) {
                        Box(modifier = Modifier.width(14.dp).height(2.dp).background(if (idx < curIdx) aura.connectedGlow.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)))
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val chips = listOf(
                    (if (isFa) "میانگین ${diag.avgRttMs}ms" else "avg ${diag.avgRttMs}ms") to aura.primary,
                    (if (isFa) "جیرتر ${diag.jitterMs}ms" else "jitter ${diag.jitterMs}ms") to aura.connectedGlow,
                    "loss ${diag.packetLossPct}%" to if (diag.packetLossPct > 0) aura.errorGlow else aura.connectedGlow,
                    "σ ${diag.stdDevMs}ms" to MaterialTheme.colorScheme.onSurfaceVariant
                )
                chips.forEach { (txt, col) ->
                    Surface(shape = RoundedCornerShape(8.dp), color = col.copy(alpha = 0.10f), border = BorderStroke(1.dp, col.copy(alpha = 0.28f))) {
                        Text(txt, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = col, modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp))
                    }
                }
            }
            if (diag.probesMs.isNotEmpty()) {
                val maxProbe = diag.probesMs.filter { it >= 0 }.maxOrNull()?.coerceAtLeast(1L) ?: 1L
                Row(modifier = Modifier.fillMaxWidth().height(18.dp), horizontalArrangement = Arrangement.spacedBy(3.dp), verticalAlignment = Alignment.Bottom) {
                    diag.probesMs.forEach { v ->
                        val hFrac = if (v < 0) 0.08f else (v.toFloat() / maxProbe.toFloat()).coerceIn(0.08f, 1f)
                        val col = if (v < 0) aura.errorGlow else if (v > maxProbe * 0.7) aura.connectingGlow else aura.connectedGlow
                        Box(modifier = Modifier.weight(1f).fillMaxHeight(hFrac).clip(RoundedCornerShape(3.dp)).background(col))
                    }
                }
            }
            if (diag.handshakeError.isNotBlank()) {
                val (_, raw) = LiveDiagnostics.errorToHumanMessage(diag.handshakeError, isFa)
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(raw, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.error, modifier = Modifier.fillMaxWidth())
                }
            }
        }
    }
}

@Composable
private fun GlobalIntField(
    value: Int,
    onValueChange: (Int) -> Unit,
    label: String,
    modifier: Modifier = Modifier
) {
    var text by remember(value) { mutableStateOf(value.toString()) }
    OutlinedTextField(
        value = text,
        onValueChange = { raw ->
            val filtered = raw.filter { it.isDigit() }.take(5)
            text = filtered
            filtered.toIntOrNull()?.let(onValueChange)
        },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        label = { Text(label, style = MaterialTheme.typography.labelSmall) },
        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
    )
}

@Composable
private fun LeakCheckRow(
    label: String,
    summary: String,
    badge: LeakCheckBadge,
    passColor: Color,
    infoColor: Color,
    warnColor: Color,
    failColor: Color
) {
    val badgeColor = when (badge) {
        LeakCheckBadge.PASS -> passColor
        LeakCheckBadge.INFO -> infoColor
        LeakCheckBadge.WARN -> warnColor
        LeakCheckBadge.FAIL -> failColor
    }
    val symbol = when (badge) {
        LeakCheckBadge.PASS -> "✓"
        LeakCheckBadge.INFO -> "i"
        LeakCheckBadge.WARN -> "!"
        LeakCheckBadge.FAIL -> "✕"
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Surface(
            shape = RoundedCornerShape(6.dp),
            color = badgeColor.copy(alpha = 0.2f)
        ) {
            Text(
                text = symbol,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = badgeColor,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = badgeColor
            )
            Text(
                text = summary,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
