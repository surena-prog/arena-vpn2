package com.arena.vpn.ui.screens

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.arena.vpn.BuildConfig
import com.arena.vpn.diagnostics.ArenaDiagnostics
import com.arena.vpn.diagnostics.ArenaFlightRecorder
import com.arena.vpn.diagnostics.HealthPing
import com.arena.vpn.diagnostics.BugIssueCategory
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.model.*
import com.arena.vpn.service.BatteryOptimizationStatus
import com.arena.vpn.ui.components.ArenaHubCard
import com.arena.vpn.ui.components.ArenaSectionCard
import com.arena.vpn.ui.components.ArenaStatusPill
import com.arena.vpn.ui.components.ArenaSubPageHost
import com.arena.vpn.ui.components.ArenaSubPageScaffold
import com.arena.vpn.ui.components.ArenaSwitchRow
import com.arena.vpn.ui.theme.LocalAuraColors
import com.arena.vpn.ui.theme.auraForPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class SystemHubPage {
    LIVE_CONSOLE,
    BATTERY_AND_BOOT,
    WIDGETS_HUB,
    UPDATES_AND_ABOUT,
    LICENCES
}

@Composable
fun SystemAndStyleScreen(
    settings: GlobalSettings,
    logs: List<CoreLogItem>,
    telemetry: RuntimeTelemetry,
    effectiveCliPreview: String,
    allProfiles: List<ArenaProfile> = emptyList(),
    widgetProfileOverrides: Map<Int, String> = emptyMap(),
    batteryOptStatus: BatteryOptimizationStatus = BatteryOptimizationStatus(),
    updateState: AppUpdateState = AppUpdateState(),
    onConsoleVisibilityChanged: (Boolean) -> Unit = {},
    onCheckUpdate: () -> Unit = {},
    onRequestUnrestrictedBattery: () -> Unit = {},
    onSetWidgetProfileOverride: (Int, String?) -> Unit = { _, _ -> },
    onClearWidgetProfileOverrides: () -> Unit = {},
    onUpdateSettings: (Boolean, (GlobalSettings) -> GlobalSettings) -> Unit,
    onClearLogs: () -> Unit,
    onShowMessage: (String) -> Unit,
    onFetchLogsOnce: () -> Unit = {},
    onBuildSmartReport: ((BugIssueCategory?, String) -> String)? = null
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    var currentPage by remember { mutableStateOf<SystemHubPage?>(null) }
    var logSearch by remember { mutableStateOf("") }
    var levelFilter by remember { mutableStateOf("ALL") }
    var showBreadcrumbsOnly by remember { mutableStateOf(false) }
    var showCliModal by remember { mutableStateOf(false) }
    var showSmartBugModal by remember { mutableStateOf(false) }
    var selectedBugCategory by remember { mutableStateOf<BugIssueCategory?>(BugIssueCategory.CANNOT_CONNECT) }
    var bugUserNote by remember { mutableStateOf("") }
    // P4-02 encrypted vault states
    var vaultPassword by remember { mutableStateOf("") }
    var vaultPastedBlob by remember { mutableStateOf("") }
    var vaultMessage by remember { mutableStateOf("") }
    var pendingExportBlob by remember { mutableStateOf<String?>(null) }
    val createVaultDocLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null && pendingExportBlob != null) {
            val r = com.arena.vpn.util.BackupVaultManager.exportToUri(context, uri, vaultPassword)
            vaultMessage = if (r.ok) if (isFa) "ذخیره شد: ${r.message}" else r.message else if (isFa) "ناموفق: ${r.message}" else "Failed: ${r.message}"
            pendingExportBlob = null
            if (r.ok) onShowMessage(vaultMessage)
        }
    }
    val openVaultDocLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            if (vaultPassword.isBlank()) {
                vaultMessage = if (isFa) "ابتدا رمز را وارد کنید" else "Enter password first"
                return@rememberLauncherForActivityResult
            }
            val r = com.arena.vpn.util.BackupVaultManager.importFromUri(context, uri, vaultPassword)
            vaultMessage = if (r.ok) if (isFa) "بازگردانی موفق: ${r.message}" else "Restore ok: ${r.message}" else if (isFa) "ناموفق: ${r.message}" else "Failed: ${r.message}"
            if (r.ok) onShowMessage(vaultMessage)
        }
    }

    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    fun buildReportPayload(cat: BugIssueCategory? = null, note: String = ""): String {
        if (onBuildSmartReport != null) {
            return onBuildSmartReport(cat, note)
        }
        return ArenaDiagnostics.buildReportV2(
            metadata = linkedMapOf(
                "app_version" to BuildConfig.VERSION_NAME,
                "version_code" to BuildConfig.VERSION_CODE.toString(),
                "git_commit" to BuildConfig.GIT_COMMIT,
                "build_time" to BuildConfig.BUILD_TIME_UTC,
                "android" to "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
                "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
                "tunnel_phase" to telemetry.phase.name,
                "engine" to telemetry.engineMode.name,
                "vpn_mode" to telemetry.vpnMode.name,
                "leak_verdict" to (telemetry.leakReport?.verdict?.name ?: "NOT_RUN"),
                "auto_recoveries" to telemetry.autoRecoveriesCount.toString(),
                "last_error" to telemetry.lastError
            ),
            logs = logs,
            breadcrumbs = ArenaFlightRecorder.snapshot(),
            effectiveConfig = ArenaFlightRecorder.buildEffectiveConfigSnapshot(settings),
            sense = telemetry.networkSense,
            issueCategory = cat,
            userNote = note
        )
    }

    fun shareDiagnostics(cat: BugIssueCategory? = null, note: String = "") {
        val reportText = buildReportPayload(cat, note)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Arena Flight-Recorder ${BuildConfig.VERSION_NAME}")
            putExtra(Intent.EXTRA_TEXT, reportText)
        }
        runCatching {
            context.startActivity(
                Intent.createChooser(send, if (isFa) "ارسال گزارش هوشمند باگ" else "Share Smart Bug Report")
            )
        }.onFailure {
            clipboard.setText(AnnotatedString(reportText))
            onShowMessage(
                if (isFa) "اشتراک‌گذاری ممکن نبود؛ گزارش امن کپی شد"
                else "Share unavailable; redacted report copied instead"
            )
        }
    }

    LaunchedEffect(currentPage) {
        onConsoleVisibilityChanged(currentPage == SystemHubPage.LIVE_CONSOLE)
    }
    DisposableEffect(Unit) {
        onDispose {
            onConsoleVisibilityChanged(false)
        }
    }

    ArenaSubPageHost(
        currentPage = currentPage,
        hubContent = {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 18.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = if (isFa) "سیستم، ظاهر و ابزارها" else "System, Style & Tools",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = if (isFa) {
                        "شخصی‌سازی تم کیهانی، زبان، مصرف باتری، ویجت‌ها و کنسول زنده هسته"
                    } else {
                        "Cosmic Aurora theme, language, battery guard, widgets & live core console"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // Upfront Appearance, Language & Power Orb Card
                ArenaSectionCard(
                    title = if (isFa) "ظاهر کیهانی و زبان برنامه" else "Cosmic Appearance & Language",
                    icon = Icons.Rounded.Palette
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AppLanguage.entries.forEach { lang ->
                            FilterChip(
                                selected = settings.language == lang,
                                onClick = {
                                    onUpdateSettings(false) {
                                        it.copy(language = lang, languageInitialized = true)
                                    }
                                },
                                label = { Text(if (lang == AppLanguage.PERSIAN) "فارسی (RTL)" else "English (LTR)") }
                            )
                        }
                    }

                    Text(
                        text = strings.themeSection,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            ThemeMode.COSMIC_DARK to (if (isFa) "کیهانی تیره" else "Cosmic Dark"),
                            ThemeMode.PURE_AMOLED to (if (isFa) "مشکی AMOLED" else "Pure AMOLED"),
                            ThemeMode.LIGHT to (if (isFa) "روشن" else "Solar Light")
                        ).forEach { (tm, lbl) ->
                            FilterChip(
                                selected = settings.themeMode == tm,
                                onClick = { onUpdateSettings(false) { it.copy(themeMode = tm) } },
                                label = { Text(lbl) }
                            )
                        }
                    }

                    Text(
                        text = strings.accentSection,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        AccentPalette.entries.forEach { pal ->
                            val c = auraForPalette(pal)
                            val selected = settings.accentPalette == pal
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { onUpdateSettings(false) { it.copy(accentPalette = pal) } }
                                    .padding(6.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(36.dp)
                                        .clip(CircleShape)
                                        .background(c.primary)
                                        .border(
                                            width = if (selected) 3.dp else 1.dp,
                                            color = if (selected) Color.White else Color.Transparent,
                                            shape = CircleShape
                                        )
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = pal.name.substringBefore("_"),
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        }
                    }

                    Text(
                        text = strings.orbStyleSection,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OrbVisualStyle.entries.forEach { os ->
                            FilterChip(
                                selected = settings.orbStyle == os,
                                onClick = { onUpdateSettings(false) { it.copy(orbStyle = os) } },
                                label = { Text(os.name.replace("_", " ")) }
                            )
                        }
                    }

                    ArenaSwitchRow(
                        title = if (isFa) "بازخورد لمسی (Haptic)" else "Haptic Feedback",
                        checked = settings.hapticsEnabled,
                        onCheckedChange = { v -> onUpdateSettings(false) { it.copy(hapticsEnabled = v) } }
                    )
                }

                // 1-Tap Flight-Recorder v2 Smart Bug Report Hub Card
                ArenaHubCard(
                    title = if (isFa) "ارسال گزارش هوشمند باگ (Flight-Recorder v2)" else "Smart Bug Report (Flight-Recorder v2)",
                    subtitle = if (isFa) {
                        "ثبت مشکل با یادداشت کوتاه + وضعیت شبکه، تنظیمات فعال و ردپای دکمه‌ها بدون هیچ اطلاعات شخصی"
                    } else {
                        "1-tap issue report with optional note, Smart Sense verdict, config snapshot & UI breadcrumbs (100% redacted)"
                    },
                    icon = Icons.Rounded.BugReport,
                    badgeText = "v2 Safe",
                    badgeColor = aura.connectedGlow,
                    onClick = {
                        onFetchLogsOnce()
                        ArenaFlightRecorder.recordUiAction("System", "OpenSmartBugReport")
                        showSmartBugModal = true
                    }
                )

                // 4 Dedicated System Sub-Page Cards
                ArenaHubCard(
                    title = if (isFa) "کنسول زنده و پیش‌نمایش تنظیمات" else "Live Console & Settings Preview",
                    subtitle = if (isFa) {
                        "مشاهده لحظه‌ای لاگ‌های هسته Aether / Shroudly / VLESS، فیلتر خطاها و طرح تنظیمات پیش از اتصال"
                    } else {
                        "Real-time core logs, severity filtering & pre-connect settings preview"
                    },
                    icon = Icons.Rounded.Terminal,
                    badgeText = "--${settings.logLevel}",
                    onClick = { currentPage = SystemHubPage.LIVE_CONSOLE }
                )

                val batOk = batteryOptStatus.isUnrestricted
                ArenaHubCard(
                    title = if (isFa) "بهینه‌سازی باتری و اجرای خودکار" else "Battery Guard & Auto-Boot",
                    subtitle = if (isFa) {
                        "حالت استندبای بدون بیداری CPU، معافیت پس‌زمینه اندروید و اتصال خودکار هنگام روشن شدن گوشی"
                    } else {
                        "Zero-wakeup standby, background battery exemption & auto-connect on device boot"
                    },
                    icon = Icons.Rounded.BatteryChargingFull,
                    badgeText = if (batOk) {
                        if (isFa) "بهینه ✓" else "Optimal ✓"
                    } else {
                        if (isFa) "نیاز به مجوز" else "Restricted"
                    },
                    badgeColor = if (batOk) aura.connectedGlow else aura.connectingGlow,
                    onClick = { currentPage = SystemHubPage.BATTERY_AND_BOOT }
                )

                ArenaHubCard(
                    title = if (isFa) "ویجت‌های صفحهٔ اصلی" else "Home Screen Widgets",
                    subtitle = if (isFa) {
                        "تنظیم شفافیت شیشه‌ای ویجت و نمایش پینگ و پرچم کشور روی صفحه اصلی گوشی"
                    } else {
                        "Customize widget glass opacity and exit country / latency display"
                    },
                    icon = Icons.Rounded.Widgets,
                    badgeText = "${settings.widgetOpacityPercent}%",
                    onClick = { currentPage = SystemHubPage.WIDGETS_HUB }
                )

                ArenaHubCard(
                    title = if (isFa) "بروزرسانی برنامه و درباره Arena" else "App Update & Build Info",
                    subtitle = if (isFa) {
                        "بررسی مستقیم نسخه جدید از گیت‌هاب، دانلود درجا و مشخصات فنی بیلد"
                    } else {
                        "In-app GitHub release updater, direct APK download & native build diagnostics"
                    },
                    icon = Icons.Rounded.SystemUpdate,
                    badgeText = if (updateState.updateAvailable) {
                        if (isFa) "نسخه جدید!" else "Update!"
                    } else {
                        BuildConfig.VERSION_NAME
                    },
                    badgeColor = if (updateState.updateAvailable) aura.connectedGlow else aura.primary,
                    onClick = { currentPage = SystemHubPage.UPDATES_AND_ABOUT }
                )

                ArenaHubCard(
                    title = strings.licencesTab,
                    subtitle = strings.licencesTabSubtitle,
                    icon = Icons.Rounded.Gavel,
                    badgeText = if (isFa) "آفلاین" else "Offline",
                    onClick = { currentPage = SystemHubPage.LICENCES }
                )

                // Wave 1: Developer Options gate — hides advanced profile knobs for normal users
                ArenaSectionCard(
                    title = if (isFa) "گزینه‌های توسعه‌دهنده" else "Developer Options",
                    icon = Icons.Rounded.Code
                ) {
                    ArenaSwitchRow(
                        title = if (isFa) "نمایش تنظیمات پیشرفته" else "Show Advanced Settings",
                        subtitle = if (isFa) "ShroudlyPreset, Noize, TOR country, route-sniff و Fragment" else "Shroudly preset, Noize, Tor country, route-sniff & Fragment",
                        checked = settings.developerOptionsEnabled,
                        onCheckedChange = { v -> onUpdateSettings(false) { it.copy(developerOptionsEnabled = v) } }
                    )
                    if (!settings.developerOptionsEnabled) {
                        Text(
                            text = if (isFa) "پیش‌فرض: MASQUE H3 AUTO + SmartSense ON — برای اکثر کاربران کافی است"
                            else "Default: MASQUE H3 AUTO + SmartSense ON — enough for most users",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp), color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
                    ArenaSwitchRow(
                        title = if (isFa) "ارسال ناشناس آمار سلامت (opt-in)" else "Anonymous Health Telemetry",
                        subtitle = if (isFa) "شمارش keepalive/400/TURBO فقط روی دستگاه — هیچ IP/آدرس ارسال نمی‌شود" else "Counts keepalive/400/TURBO on-device only — no IP sent",
                        checked = settings.healthTelemetryEnabled,
                        onCheckedChange = { v -> onUpdateSettings(false) { it.copy(healthTelemetryEnabled = v) } }
                    )
                    if (settings.healthTelemetryEnabled) {
                        var hpSnap by remember { mutableStateOf(HealthPing.snapshot()) }
                        LaunchedEffect(settings.healthTelemetryEnabled) { hpSnap = HealthPing.snapshot() }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = HealthPing.formatForLog(hpSnap),
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { HealthPing.reset(); hpSnap = HealthPing.snapshot() }) {
                                Text(if (isFa) "پاک‌سازی" else "Reset")
                            }
                            TextButton(onClick = { hpSnap = HealthPing.snapshot() }) {
                                Text(if (isFa) "بروزرسانی" else "Refresh")
                            }
                        }
                    }
                }

                // P4-02 Encrypted vault — clipboard-based (SAF variant uses BackupVaultManager directly)
                ArenaSectionCard(
                    title = if (isFa) "پشتیبان رمزنگاری‌شده (.arena-backup)" else "Encrypted Backup Vault (.arena-backup)",
                    icon = Icons.Rounded.Save
                ) {
                    Text(
                        text = if (isFa) "کل پروفایل‌ها + تنظیمات را با رمز عبور شما (PBKDF2 120k + AES-GCM) در یک فایل متنی رمز می‌کند. بدون رمز، قابل بازگشایی نیست."
                        else "Exports all profiles + settings as a password-protected blob (PBKDF2 120k + AES-GCM). Without the password it cannot be opened.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = vaultPassword,
                        onValueChange = { vaultPassword = it },
                        label = { Text(if (isFa) "رمز عبور پشتیبان" else "Vault password") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = {
                                if (vaultPassword.isBlank()) { vaultMessage = if (isFa) "رمز را وارد کنید" else "Enter password"; return@Button }
                                val res = runCatching {
                                    val blob = com.arena.vpn.util.BackupVaultManager.exportToFile(context.filesDir, vaultPassword)
                                    clipboard.setText(AnnotatedString(blob))
                                    if (isFa) "پشتیبان رمز شد و کپی شد ✓ (${blob.length} کاراکتر)" else "Vault encrypted & copied ✓ (${blob.length} chars)"
                                }.getOrElse { if (isFa) "خطا: ${it.message}" else "Error: ${it.message}" }
                                vaultMessage = res
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text(if (isFa) "خروجی + کپی" else "Export & Copy") }
                        OutlinedButton(
                            onClick = {
                                if (vaultPassword.isBlank() || vaultPastedBlob.isBlank()) { vaultMessage = if (isFa) "رمز و متن پشتیبان لازم است" else "Password + pasted blob required"; return@OutlinedButton }
                                val res = com.arena.vpn.util.BackupVaultManager.importFromFile(context.filesDir, vaultPastedBlob, vaultPassword)
                                vaultMessage = if (res.ok) if (isFa) "بازگردانی موفق: ${res.message}" else "Restore ok: ${res.message}" else if (isFa) "ناموفق: ${res.message}" else "Failed: ${res.message}"
                                if (res.ok) { vaultPastedBlob = ""; onShowMessage(vaultMessage) }
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text(if (isFa) "بازگردانی" else "Restore") }
                    }
                    // SAF file pickers — offline, no extra permission, vault files are encrypted blobs
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                if (vaultPassword.isBlank()) { vaultMessage = if (isFa) "رمز را وارد کنید" else "Enter password"; return@OutlinedButton }
                                pendingExportBlob = runCatching { com.arena.vpn.util.BackupVaultManager.exportToFile(context.filesDir, vaultPassword) }.getOrNull()
                                if (pendingExportBlob == null) { vaultMessage = if (isFa) "خطا در رمزگذاری" else "Encryption failed"; return@OutlinedButton }
                                createVaultDocLauncher.launch("arena-backup-${System.currentTimeMillis()}.arena-backup")
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text(if (isFa) "ذخیره فایل" else "Save to File") }
                        OutlinedButton(
                            onClick = { openVaultDocLauncher.launch(arrayOf("*/*")) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text(if (isFa) "بارگذاری فایل" else "Pick File") }
                    }
                    OutlinedTextField(
                        value = vaultPastedBlob,
                        onValueChange = { vaultPastedBlob = it },
                        label = { Text(if (isFa) "متن پشتیبان رمز (paste)" else "Pasted vault blob") },
                        placeholder = { Text("ABK:v1:...") },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 2,
                        maxLines = 4
                    )
                    if (vaultMessage.isNotBlank()) {
                        Text(vaultMessage, style = MaterialTheme.typography.bodySmall, color = aura.primary, fontWeight = FontWeight.SemiBold)
                    }
                }

                // P4-03 Secure automation (Tasker/MacroDroid) — pin-gated, off by default
                ArenaSectionCard(
                    title = if (isFa) "اتوماسیون امن (Tasker/MacroDroid)" else "Secure Automation (Tasker/MacroDroid)",
                    icon = Icons.Rounded.SmartToy
                ) {
                    Text(
                        text = if (isFa) "وقتی فعال باشد، اپ‌های اتوماسیون با ارسال Broadcast و پین مخفی می‌توانند VPN را وصل/قطع کنند. پیش‌فرض خاموش است."
                        else "When enabled, automation apps can toggle VPN via Broadcast with a secret PIN. Off by default.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    ArenaSwitchRow(
                        title = if (isFa) "فعال‌سازی اتوماسیون" else "Enable Automation",
                        checked = settings.automationEnabled,
                        onCheckedChange = { v -> onUpdateSettings(false) { it.copy(automationEnabled = v) } }
                    )
                    OutlinedTextField(
                        value = settings.automationSecretPin,
                        onValueChange = { pin -> onUpdateSettings(false) { it.copy(automationSecretPin = pin.take(64)) } },
                        label = { Text(if (isFa) "پین مخفی (اختیاری، تا 64 کاراکتر)" else "Secret PIN (optional, up to 64 chars)") },
                        placeholder = { Text("s3cr3t-pin-...") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = settings.automationEnabled
                    )
                    if (settings.automationEnabled && settings.automationSecretPin.isBlank()) {
                        Text(if (isFa) "⚠ بدون پین، همه درخواست‌ها رد می‌شوند (fail-closed)" else "⚠ Without PIN, all requests are rejected (fail-closed)", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))
            }
        },
        pageContent = { page ->
            when (page) {
                SystemHubPage.LIVE_CONSOLE -> {
                    ArenaSubPageScaffold(
                        title = strings.consoleTab,
                        subtitle = "Aether v2.4 • Shroudly C11 • VLESS WS",
                        scrollable = false,
                        onBack = { currentPage = null },
                        trailingAction = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(onClick = { showCliModal = true }) {
                                    Icon(Icons.Rounded.Code, contentDescription = strings.showCliCommand, tint = aura.primary)
                                }
                                IconButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString(ArenaDiagnostics.formatLogs(logs)))
                                        onShowMessage(strings.logsCopied)
                                    }
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = strings.copyLogs)
                                }
                                IconButton(onClick = onClearLogs) {
                                    Icon(Icons.Rounded.DeleteSweep, contentDescription = strings.clearLogs)
                                }
                            }
                        }
                    ) {
                        OutlinedTextField(
                            value = logSearch,
                            onValueChange = { logSearch = it },
                            singleLine = true,
                            placeholder = {
                                Text(
                                    if (isFa) "جستجو در لاگ هسته..." else "Filter core logs...",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            },
                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        )

                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        Icons.AutoMirrored.Rounded.FactCheck,
                                        contentDescription = null,
                                        tint = aura.primary,
                                        modifier = Modifier.size(20.dp)
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (isFa) "گزارش آماده ارسال برای پشتیبانی"
                                            else "Support-ready diagnostics",
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        Text(
                                            text = if (isFa) {
                                                "وضعیت UDP v2، idle/roaming و لاگ‌های پنهان‌سازی‌شده؛ پیش از ارسال بازبینی کنید"
                                            } else {
                                                "UDP v2, idle/roaming state & redacted logs; review before sharing"
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Button(
                                        onClick = {
                                            onFetchLogsOnce()
                                            showSmartBugModal = true
                                        },
                                        modifier = Modifier.weight(1.25f),
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                                    ) {
                                        Icon(Icons.Rounded.BugReport, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(if (isFa) "گزارش هوشمند باگ" else "Smart Bug Report", maxLines = 1)
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            clipboard.setText(AnnotatedString(buildReportPayload()))
                                            onShowMessage(
                                                if (isFa) "گزارش کامل Flight-Recorder v2 کپی شد ✓"
                                                else "Flight-Recorder v2 report copied ✓"
                                            )
                                        },
                                        modifier = Modifier.weight(1f),
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                                    ) {
                                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(if (isFa) "کپی سریع" else "Quick Copy", maxLines = 1)
                                    }
                                }
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            FilterChip(
                                selected = showBreadcrumbsOnly,
                                onClick = {
                                    showBreadcrumbsOnly = !showBreadcrumbsOnly
                                    if (showBreadcrumbsOnly) levelFilter = "ALL"
                                },
                                label = { Text(if (isFa) "ردپای دکمه/تنظیمات" else "UI / Config", style = MaterialTheme.typography.labelSmall) }
                            )
                            FilterChip(
                                selected = logSearch == "[VLESS-UDP]",
                                onClick = {
                                    showBreadcrumbsOnly = false
                                    logSearch = if (logSearch == "[VLESS-UDP]") "" else "[VLESS-UDP]"
                                    levelFilter = "ALL"
                                },
                                label = { Text("UDP v2", style = MaterialTheme.typography.labelSmall) }
                            )
                            listOf("ALL", "ERROR", "WARN", "INFO", "DEBUG").forEach { lvl ->
                                FilterChip(
                                    selected = levelFilter == lvl && !showBreadcrumbsOnly,
                                    onClick = {
                                        showBreadcrumbsOnly = false
                                        levelFilter = lvl
                                    },
                                    label = { Text(lvl, style = MaterialTheme.typography.labelSmall) }
                                )
                            }

                            Spacer(modifier = Modifier.width(6.dp))
                            Text("|", style = MaterialTheme.typography.labelSmall)
                            listOf("info", "debug", "trace").forEach { coreLvl ->
                                FilterChip(
                                    selected = settings.logLevel == coreLvl,
                                    onClick = { onUpdateSettings(true) { it.copy(logLevel = coreLvl) } },
                                    label = { Text("--$coreLvl", style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                        // Structured ID quick filters (tap = filter by id=, tap again = clear) — whole-project observability
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            val idFilters = listOf(
                                "CPE" to "CPE_GUARD",
                                "TURBO" to "TURBO_",
                                "MODEM" to "MODEM_",
                                "H2" to "H2_KEEPALIVE",
                                "VLESS" to "VLESS_",
                                "TUN" to "TUN_",
                                "GEPH" to "GEPH_",
                                "STANDBY" to "STANDBY_",
                                "HEALTH" to "HEALTH_SUMMARY"
                            )
                            idFilters.forEach { (label, query) ->
                                FilterChip(
                                    selected = logSearch.equals(query, ignoreCase = true) || logSearch.contains(query, ignoreCase = true),
                                    onClick = {
                                        showBreadcrumbsOnly = false
                                        levelFilter = "ALL"
                                        logSearch = if (logSearch.equals(query, ignoreCase = true)) "" else query
                                    },
                                    label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                            if (logSearch.isNotBlank()) {
                                AssistChip(
                                    onClick = { logSearch = ""; levelFilter = "ALL"; showBreadcrumbsOnly = false },
                                    label = { Text(if (isFa) "حذف فیلتر" else "Clear", style = MaterialTheme.typography.labelSmall) },
                                    leadingIcon = { Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(14.dp)) }
                                )
                            }
                        }

                        val visibleLogs = remember(logs, logSearch, levelFilter, showBreadcrumbsOnly) {
                            val source = if (showBreadcrumbsOnly) ArenaFlightRecorder.snapshot() else logs
                            val q = logSearch.trim().lowercase()
                            source.filter { item ->
                                (levelFilter == "ALL" || item.level.equals(levelFilter, ignoreCase = true)) &&
                                    (q.isEmpty() || item.message.lowercase().contains(q))
                            }.asReversed()
                        }

                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .weight(1f),
                                shape = RoundedCornerShape(16.dp),
                                color = Color(0xFF050811)
                            ) {
                                if (visibleLogs.isEmpty()) {
                                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                        Text(
                                            text = "Arena Multi-Engine Console Ready",
                                            color = Color(0xFF64748B),
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 12.sp
                                        )
                                    }
                                } else {
                                    LazyColumn(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(5.dp)
                                    ) {
                                        items(visibleLogs, key = { it.seq }) { item ->
                                            val color = when (item.level.uppercase(Locale.US)) {
                                                "ERROR" -> Color(0xFFFB7185)
                                                "WARN" -> Color(0xFFFBBF24)
                                                "DEBUG", "TRACE" -> Color(0xFF94A3B8)
                                                else -> if (item.message.contains("Selected") ||
                                                    item.message.contains("Connected") ||
                                                    item.message.contains("Exit")
                                                ) Color(0xFF34D399) else Color(0xFFCBD5E1)
                                            }
                                            Text(
                                                text = "${timeFmt.format(Date(item.tsMs))} [${item.level}] ${item.message}",
                                                color = color,
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 11.sp,
                                                lineHeight = 15.sp
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                SystemHubPage.BATTERY_AND_BOOT -> {
                    ArenaSubPageScaffold(
                        title = if (isFa) "بهینه‌سازی باتری و اجرای خودکار" else "Battery Guard & Auto-Boot",
                        subtitle = if (isFa) "پایداری پس‌زمینه بدون بیداری اضافی CPU" else "Zero-wakeup standby & background persistence",
                        onBack = { currentPage = null }
                    ) {
                        val batColor = if (batteryOptStatus.isUnrestricted) aura.connectedGlow else aura.connectingGlow
                        ArenaSectionCard(
                            title = if (isFa) "وضعیت سهمیه پس‌زمینه اندروید" else "Background Battery Exemption",
                            icon = Icons.Rounded.BatteryChargingFull
                        ) {
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = batColor.copy(alpha = 0.12f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(5.dp)
                                ) {
                                    Text(
                                        text = if (batteryOptStatus.isUnrestricted) {
                                            if (isFa) "✓ معاف از محدودیت باتری (حالت استندبای بدون بیداری CPU فعال)"
                                            else "✓ Unrestricted Battery (Zero-Wakeup Standby Active)"
                                        } else {
                                            if (isFa) "⚠ محدودیت باتری پس‌زمینه فعال است"
                                            else "⚠ Background Battery Optimization Active"
                                        },
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Bold,
                                        color = batColor
                                    )
                                    Text(
                                        text = batteryOptStatus.oemGuidance(strings.lang),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }

                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        if (!batteryOptStatus.isUnrestricted) {
                                            onRequestUnrestrictedBattery()
                                        } else {
                                            runCatching {
                                                context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        text = if (batteryOptStatus.isUnrestricted) {
                                            if (isFa) "لیست بهینه‌سازی باتری" else "Battery Exemptions"
                                        } else {
                                            if (isFa) "حذف محدودیت باتری" else "Unrestrict Battery"
                                        },
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        runCatching {
                                            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        if (isFa) "تنظیمات VPN سیستم" else "System VPN Settings",
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                }
                            }

                            ArenaSwitchRow(
                                title = if (isFa) "اتصال خودکار پس از روشن شدن گوشی" else "Auto-Connect on Device Boot",
                                checked = settings.autoConnectOnBoot,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(autoConnectOnBoot = v) } }
                            )
                        }
                    }
                }

                SystemHubPage.WIDGETS_HUB -> {
                    ArenaSubPageScaffold(
                        title = strings.widgetSection,
                        subtitle = if (isFa) "تنظیم ظاهر ویجت‌های کوچک و کنترلی Arena" else "Compact & control home-screen widget preferences",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = strings.widgetSection,
                            icon = Icons.Rounded.Widgets
                        ) {
                            Text(
                                text = if (isFa) {
                                    "شفافیت پنل ویجت صفحه اصلی: ${settings.widgetOpacityPercent}%"
                                } else {
                                    "Home Widget Panel Opacity: ${settings.widgetOpacityPercent}%"
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Slider(
                                value = settings.widgetOpacityPercent.toFloat(),
                                onValueChange = { v ->
                                    onUpdateSettings(false) { it.copy(widgetOpacityPercent = v.toInt()) }
                                },
                                valueRange = 45f..100f
                            )

                            ArenaSwitchRow(
                                title = if (isFa) "نمایش کشور خروج و پینگ روی ویجت" else "Show Exit Country & Ping on Widget",
                                checked = settings.widgetShowIpAndCountry,
                                onCheckedChange = { v -> onUpdateSettings(false) { it.copy(widgetShowIpAndCountry = v) } }
                            )
                        }

                        ArenaSectionCard(
                            title = if (isFa) "پروفایل‌های اختصاصی ویجت‌ها (Widget Overrides)" else "Pinned Widget Profile Overrides",
                            icon = Icons.Rounded.PushPin
                        ) {
                            if (widgetProfileOverrides.isEmpty()) {
                                Text(
                                    text = if (isFa) {
                                        "در حال حاضر همه ویجت‌های صفحه اصلی از پروفایل فعال برنامه پیروی می‌کنند."
                                    } else {
                                        "All home-screen widgets currently follow the active app profile."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                widgetProfileOverrides.entries.forEach { (widgetId, profId) ->
                                    val profName = allProfiles.firstOrNull { it.id == profId }?.name ?: profId
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(10.dp),
                                            verticalArrangement = Arrangement.spacedBy(6.dp)
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = if (isFa) "ویجت #$widgetId ← $profName" else "Widget #$widgetId → $profName",
                                                    style = MaterialTheme.typography.labelMedium,
                                                    fontWeight = FontWeight.SemiBold
                                                )
                                                IconButton(
                                                    onClick = { onSetWidgetProfileOverride(widgetId, null) },
                                                    modifier = Modifier.size(28.dp)
                                                ) {
                                                    Icon(
                                                        Icons.Rounded.Close,
                                                        contentDescription = "Clear widget override",
                                                        modifier = Modifier.size(16.dp)
                                                    )
                                                }
                                            }
                                            if (allProfiles.isNotEmpty()) {
                                                Row(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .horizontalScroll(rememberScrollState()),
                                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                                ) {
                                                    allProfiles.forEach { p ->
                                                        FilterChip(
                                                            selected = p.id == profId,
                                                            onClick = { onSetWidgetProfileOverride(widgetId, p.id) },
                                                            label = {
                                                                Text(p.name, style = MaterialTheme.typography.labelSmall)
                                                            }
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                OutlinedButton(
                                    onClick = onClearWidgetProfileOverrides,
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = if (isFa) "حذف تمام اتصال‌های اختصاصی ویجت" else "Reset All Widget Profile Overrides",
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                }
                            }
                        }
                    }
                }

                SystemHubPage.LICENCES -> {
                    // Rendered by scripts/gen-app-licenses.py from core/license-inventory.tsv
                    // and shipped inside the APK, so the screen works in aeroplane mode: a
                    // licence notice that needs the network is not a notice. The `licenses`
                    // contract check fails when the asset and the inventory disagree.
                    val noticesText = remember(context) {
                        runCatching {
                            context.assets.open("licenses/NOTICES.txt")
                                .bufferedReader(Charsets.UTF_8)
                                .use { it.readText() }
                        }.getOrDefault("")
                    }
                    ArenaSubPageScaffold(
                        title = strings.licencesTab,
                        subtitle = strings.licencesTabSubtitle,
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = strings.licencesTab,
                            icon = Icons.Rounded.Gavel
                        ) {
                            if (noticesText.isBlank()) {
                                Text(
                                    text = strings.licencesMissing,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                Text(
                                    text = noticesText,
                                    fontSize = 11.sp,
                                    lineHeight = 16.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }

                SystemHubPage.UPDATES_AND_ABOUT -> {
                    val primaryAbi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a" }
                    val effectiveRepo = settings.updateRepoSlug.ifBlank { BuildConfig.GITHUB_REPO }

                    ArenaSubPageScaffold(
                        title = if (isFa) "بروزرسانی و شناسنامهٔ برنامه" else "App Update & Build Info",
                        subtitle = "${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE}) • $primaryAbi",
                        onBack = { currentPage = null }
                    ) {
                        ArenaSectionCard(
                            title = if (isFa) "بررسی نسخه جدید و شناسنامه بیلد" else "Release Updater & Build Stamp",
                            icon = Icons.Rounded.SystemUpdate,
                            trailingHeader = {
                                ArenaStatusPill(
                                    text = "${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})",
                                    color = aura.primary
                                )
                            }
                        ) {
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(10.dp),
                                        verticalArrangement = Arrangement.spacedBy(3.dp)
                                    ) {
                                        Text(
                                            text = "Commit: ${BuildConfig.GIT_COMMIT} • Built: ${BuildConfig.BUILD_TIME_UTC}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace
                                        )
                                        Text(
                                            text = "Native: ${BuildConfig.NATIVE_CORE_STAMP} • ABI: $primaryAbi",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }

                            OutlinedTextField(
                                value = settings.updateRepoSlug,
                                onValueChange = { next ->
                                    onUpdateSettings(false) { it.copy(updateRepoSlug = next) }
                                },
                                singleLine = true,
                                label = {
                                    Text(
                                        if (isFa) "مخزن گیت‌هاب برای دریافت آپدیت (پیش‌فرض: ${BuildConfig.GITHUB_REPO})"
                                        else "GitHub Repo for Updates (default: ${BuildConfig.GITHUB_REPO})",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                placeholder = {
                                    Text(BuildConfig.GITHUB_REPO, style = MaterialTheme.typography.bodySmall)
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = onCheckUpdate,
                                    enabled = !updateState.checking,
                                    colors = ButtonDefaults.buttonColors(containerColor = aura.primary),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    if (updateState.checking) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(16.dp),
                                            strokeWidth = 2.dp,
                                            color = Color.Black
                                        )
                                        Spacer(modifier = Modifier.width(8.dp))
                                    } else {
                                        Icon(
                                            Icons.Rounded.Refresh,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp),
                                            tint = Color.Black
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                    }
                                    Text(
                                        text = if (isFa) "بررسی نسخه جدید" else "Check for Update",
                                        color = Color.Black,
                                        fontWeight = FontWeight.Bold,
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                }

                                OutlinedButton(
                                    onClick = {
                                        val url = updateState.releasePageUrl.ifBlank {
                                            "https://github.com/${effectiveRepo.trim('/')}/releases/tag/arena-latest"
                                        }
                                        runCatching {
                                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp)
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("Releases", style = MaterialTheme.typography.labelMedium)
                                }
                            }

                            if (updateState.checkedOnce) {
                                val statusMsg = if (isFa) updateState.statusFa else updateState.statusEn
                                val statusColor = when {
                                    updateState.updateAvailable -> Color(0xFF34D399)
                                    updateState.privateOrManualOnly -> Color(0xFFFBBF24)
                                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                                }
                                Text(
                                    text = statusMsg,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = if (updateState.updateAvailable) FontWeight.Bold else FontWeight.Normal,
                                    color = statusColor
                                )

                                if (updateState.updateAvailable || updateState.privateOrManualOnly) {
                                    val dlUrl = updateState.downloadUrl.ifBlank { updateState.releasePageUrl }
                                    if (dlUrl.isNotBlank()) {
                                        FilledTonalButton(
                                            onClick = {
                                                runCatching {
                                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(dlUrl)))
                                                }
                                            },
                                            shape = RoundedCornerShape(12.dp),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                                            Spacer(modifier = Modifier.width(6.dp))
                                            Text(
                                                text = if (isFa) "دانلود مستقیم APK ($primaryAbi)" else "Download Latest APK ($primaryAbi)",
                                                fontWeight = FontWeight.SemiBold
                                            )
                                        }
                                    }
                                }

                                if (updateState.changelog.isNotBlank()) {
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = Color(0xFF050811),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = updateState.changelog.take(900),
                                            color = Color(0xFFCBD5E1),
                                            style = MaterialTheme.typography.bodySmall,
                                            fontSize = 11.sp,
                                            lineHeight = 16.sp,
                                            modifier = Modifier.padding(10.dp)
                                        )
                                    }
                                }
                            }
                        }

                        ArenaSectionCard(
                            title = if (isFa) "درباره Arena" else "About Arena",
                            icon = Icons.Rounded.Info
                        ) {
                            Text(
                                text = "Arena Android Client ${BuildConfig.VERSION_NAME} • AGPL-3.0-only",
                                style = MaterialTheme.typography.bodySmall,
                                color = aura.primary,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Powered by CluvexStudio/Aether v2.4.0 (Rust BoringSSL/quiche MASQUE H3/H2, WireGuard, Gool, MiM, Arti + Lyrebird Tor, Psiphon, Zero Trust), " +
                                    "Shroudly C11 Anti-DPI + 14x DoH + AdBlock, " +
                                    "native Xray-free VLESS+WS with 6h Cloud Clean-IP Scanner, " +
                                    "and 16KB-aligned hev-socks5-tunnel.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    )

    if (showCliModal) {
        AlertDialog(
            onDismissRequest = { showCliModal = false },
            title = { Text(if (isFa) "پیش‌نمایش تنظیمات (نه فرمان زنده)" else "Settings preview (not a live command)") },
            text = {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = Color(0xFF050811)
                    ) {
                        Text(
                            text = effectiveCliPreview,
                            color = Color(0xFF38BDF8),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(effectiveCliPreview))
                        showCliModal = false
                    }
                ) {
                    Text(strings.copyLogs)
                }
            },
            dismissButton = {
                TextButton(onClick = { showCliModal = false }) {
                    Text("OK")
                }
            }
        )
    }

    if (showSmartBugModal) {
        AlertDialog(
            onDismissRequest = { showSmartBugModal = false },
            title = {
                Text(
                    text = if (isFa) "گزارش هوشمند باگ (Flight-Recorder v2)" else "Smart Bug Report (Flight-Recorder v2)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = if (isFa) {
                            "نوع مشکل را انتخاب کنید و در صورت تمایل توضیح کوتاهی بنویسید. تمام لینک‌های سرور، آی‌پی‌ها و اطلاعات شخصی به صورت خودکار سانسور می‌شوند."
                        } else {
                            "Select the issue category and optionally describe what happened. Server URIs, IPs, and personal identifiers are automatically redacted."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        BugIssueCategory.entries.forEach { cat ->
                            FilterChip(
                                selected = selectedBugCategory == cat,
                                onClick = { selectedBugCategory = cat },
                                label = {
                                    Text(
                                        text = cat.label(strings.lang),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }

                    OutlinedTextField(
                        value = bugUserNote,
                        onValueChange = { bugUserNote = it.take(360) },
                        label = {
                            Text(
                                text = if (isFa) "توضیح کوتاه شما (مثلاً روی همراه اول یوتیوب باز نشد)" else "Optional note (e.g. YouTube stuck on cellular)",
                                style = MaterialTheme.typography.labelSmall
                            )
                        },
                        minLines = 2,
                        maxLines = 4,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            val txt = buildReportPayload(selectedBugCategory, bugUserNote)
                            clipboard.setText(AnnotatedString(txt))
                            showSmartBugModal = false
                            onShowMessage(
                                if (isFa) "گزارش هوشمند کپی شد ✓ می‌توانید در تلگرام یا گیت‌هاب بفرستید"
                                else "Smart Bug Report copied to clipboard ✓"
                            )
                        }
                    ) {
                        Text(if (isFa) "کپی" else "Copy")
                    }
                    Button(
                        onClick = {
                            val cat = selectedBugCategory
                            val note = bugUserNote
                            showSmartBugModal = false
                            shareDiagnostics(cat, note)
                        }
                    ) {
                        Text(if (isFa) "ارسال" else "Share")
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { showSmartBugModal = false }) {
                    Text(if (isFa) "بستن" else "Cancel")
                }
            }
        )
    }
}
