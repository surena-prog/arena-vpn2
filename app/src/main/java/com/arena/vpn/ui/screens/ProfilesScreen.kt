package com.arena.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import androidx.compose.ui.unit.sp
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.model.*
import com.arena.vpn.ui.components.ArenaHubCard
import com.arena.vpn.ui.components.ArenaStatusPill
import com.arena.vpn.ui.components.ArenaSubPageHost
import com.arena.vpn.ui.components.displayTitle
import com.arena.vpn.ui.theme.LocalAuraColors
import com.arena.vpn.vless.TlsRecordSplitMode
import com.arena.vpn.vless.VlessWsConfig

/** Shared with OrbitalHomeScreen (same package) for the manual-policy scan-age hint. */
fun formatRelativeScanAge(epochMs: Long, isFa: Boolean): String {
    if (epochMs <= 0L) return ""
    val diffMin = ((System.currentTimeMillis() - epochMs).coerceAtLeast(0L)) / 60_000L
    return when {
        diffMin < 1L -> if (isFa) "همین الان" else "just now"
        diffMin < 60L -> if (isFa) "${diffMin}د پیش" else "${diffMin}m ago"
        diffMin < 1440L -> if (isFa) "${diffMin / 60L}س پیش" else "${diffMin / 60L}h ago"
        else -> if (isFa) "${diffMin / 1440L}روز پیش" else "${diffMin / 1440L}d ago"
    }
}

private enum class ProfilesSubPage {
    VLESS_CLEAN_SCANNER
}

@Composable
fun ProfilesScreen(
    profiles: List<ArenaProfile>,
    activeProfileId: String,
    settings: GlobalSettings,
    onUpdateSubscription: ((List<com.arena.vpn.data.ProfileSubscription>) -> Unit)? = null,
    /**
     * Persists the profiles a verified subscription body carries and returns the ids that ended up
     * in the store. Required for the refresh button to mean anything: without it the body is only
     * counted, which is exactly the defect this parameter exists to make visible (`BUG-2026-247`).
     */
    onImportSubscriptionProfiles: ((com.arena.vpn.data.ProfileSubscription, List<String>) -> List<String>)? = null,
    /** Removes profiles a deleted subscription had imported, so unsubscribing leaves no orphans. */
    onRemoveSubscriptionProfiles: ((List<String>) -> Unit)? = null,
    smartScanState: SmartNetworkScanState = SmartNetworkScanState(),
    vlessCleanScanState: VlessCleanScanState = VlessCleanScanState(),
    syncingVlessPool: Boolean = false,
    initialVlessSegment: Boolean? = null,
    openVlessScannerSignal: Int = 0,
    onSelectProfile: (String) -> Unit,
    onOpenCreateEditor: () -> Unit,
    onOpenEditEditor: (ArenaProfile) -> Unit,
    onDuplicateProfile: (ArenaProfile) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onResetProfileGateway: (String) -> Unit = {},
    onStartSmartScan: (deepMode: Boolean, packMode: Boolean) -> Unit = { _, _ -> },
    onCancelSmartScan: () -> Unit = {},
    onResetSmartScan: () -> Unit = {},
    onApplySmartProfiles: (profiles: List<ArenaProfile>, connectNow: Boolean) -> Unit = { _, _ -> },
    onImportRawText: (raw: String, customName: String) -> Boolean,
    onSelectVlessProfile: (String) -> Unit = {},
    onSaveVlessProfile: (
        existingId: String?,
        customName: String,
        rawUri: String,
        directCleanEp: String,
        tunnelCleanEp: String
    ) -> Result<SavedVlessProfile> = { _, _, u, _, _ ->
        VlessWsConfig.parse(u).map { SavedVlessProfile(id = "vless-tmp", name = it.remark, uri = it.rawUri) }
    },
    onDeleteVlessProfile: (String) -> Unit = {},
    onSelectVlessConnectionMode: (VlessConnectionMode) -> Unit = {},
    onStartVlessCleanScan: (deepMode: Boolean) -> Unit = {},
    onCancelVlessCleanScan: () -> Unit = {},
    onApplyVlessCleanEndpoint: (endpoint: String, rttMs: Long, viaTunnel: Boolean) -> Unit = { _, _, _ -> },
    onClearVlessCleanEndpoint: (viaTunnel: Boolean) -> Unit = {},
    onSyncVlessCleanPoolNow: () -> Unit = {},
    onUpdateVlessScannerPrefs: (
        policy: VlessCleanScanPolicy,
        poolScope: VlessCleanPoolScope,
        multiPort: Boolean,
        customIps: String,
        cloudFeedEnabled: Boolean,
        cloudFeedUrl: String
    ) -> Unit = { _, _, _, _, _, _ -> },
    onUpdateSettings: ((Boolean, (GlobalSettings) -> GlobalSettings) -> Unit)? = null,
    onShowMessage: (String) -> Unit
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val clipboard = LocalClipboardManager.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    var isVlessTab by remember {
        mutableStateOf(initialVlessSegment ?: settings.isVlessEngineSelected())
    }
    LaunchedEffect(initialVlessSegment) {
        if (initialVlessSegment != null) {
            isVlessTab = initialVlessSegment
        }
    }

    var activeSubPage by remember { mutableStateOf<ProfilesSubPage?>(null) }
    var lastHandledScannerSignal by remember { mutableIntStateOf(0) }
    LaunchedEffect(openVlessScannerSignal) {
        if (openVlessScannerSignal > lastHandledScannerSignal) {
            lastHandledScannerSignal = openVlessScannerSignal
            isVlessTab = true
            activeSubPage = ProfilesSubPage.VLESS_CLEAN_SCANNER
        }
    }

    var showCliOrUriDialog by remember { mutableStateOf(false) }
    var showSmartBuilderDialog by remember { mutableStateOf(false) }
    var editingVlessProfile by remember { mutableStateOf<SavedVlessProfile?>(null) }
    var creatingVlessProfile by remember { mutableStateOf(false) }
    var qrDialogUri by remember { mutableStateOf<String?>(null) }
    var showQrScanner by remember { mutableStateOf(false) }
    var newSubUrl by remember { mutableStateOf("") }
    var newSubName by remember { mutableStateOf("") }
    var subBusyId by remember { mutableStateOf<String?>(null) }

    ArenaSubPageHost(
        currentPage = activeSubPage,
        pageContent = { subPage ->
            when (subPage) {
                ProfilesSubPage.VLESS_CLEAN_SCANNER -> {
                    VlessCleanScannerScreen(
                        settings = settings,
                        vlessCleanScanState = vlessCleanScanState,
                        syncingVlessPool = syncingVlessPool,
                        onBack = { activeSubPage = null },
                        onSelectVlessConnectionMode = onSelectVlessConnectionMode,
                        onStartVlessCleanScan = onStartVlessCleanScan,
                        onCancelVlessCleanScan = onCancelVlessCleanScan,
                        onApplyVlessCleanEndpoint = onApplyVlessCleanEndpoint,
                        onClearVlessCleanEndpoint = onClearVlessCleanEndpoint,
                        onSyncVlessCleanPoolNow = onSyncVlessCleanPoolNow,
                        onUpdateVlessScannerPrefs = onUpdateVlessScannerPrefs,
                        onUpdateSettings = onUpdateSettings,
                        onShowMessage = onShowMessage
                    )
                }
            }
        },
        hubContent = {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 18.dp, vertical = 12.dp)
            ) {
                // Header
                Text(
                    text = strings.profilesTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = if (isFa) {
                        "مدیریت یکپارچه پروفایل‌های Aether، کانفیگ‌های VLESS و اسکنرهای هوشمند"
                    } else {
                        "Unified Aether profiles, VLESS configs & smart clean-endpoint scanners"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 2.dp)
                )

                Spacer(modifier = Modifier.height(12.dp))

                // Top Cosmic Segmented Switcher: Aether | VLESS
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.9f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        listOf(
                            false to (if (isFa) "پروفایل‌های Aether (${profiles.size})" else "Aether (${profiles.size})"),
                            true to (if (isFa) "کانفیگ‌های VLESS (${settings.vlessSavedProfiles.size})" else "VLESS (${settings.vlessSavedProfiles.size})")
                        ).forEach { (vlessSeg, segTitle) ->
                            val selected = isVlessTab == vlessSeg
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (selected) aura.primary.copy(alpha = 0.20f) else Color.Transparent,
                                border = if (selected) BorderStroke(1.dp, aura.primary.copy(alpha = 0.55f)) else null,
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { isVlessTab = vlessSeg }
                            ) {
                                Text(
                                    text = segTitle,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    color = if (selected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(vertical = 9.dp, horizontal = 6.dp)
                                )
                            }
                        }
                    }
                }

                // P4-01 Subscriptions — censorship-resistant, Ed25519-pinned
                if (settings.profileSubscriptions.isNotEmpty() || newSubUrl.isNotBlank() || newSubName.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.Link, contentDescription = null, tint = aura.primary, modifier = Modifier.size(18.dp))
                            Text(if (isFa) "اشتراک‌های مقاوم (Subscription)" else "Censorship-Resistant Subscriptions", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            if (settings.profileSubscriptions.isNotEmpty()) ArenaStatusPill(text = "${settings.profileSubscriptions.size}", color = aura.primary)
                        }
                        Text(if (isFa) "لینک اشتراک را یک‌بار اضافه کنید؛ آپدیت از داخل تونل (SOCKS 127.0.0.1:1819) و با امضای Ed25519 امن می‌شود. پروفایل‌های شخصی هرگز رونویسی نمی‌شوند."
                            else "Add once, auto-update via tunnel SOCKS 127.0.0.1:1819 with optional Ed25519 pin. Personal profiles are never overwritten.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (settings.profileSubscriptions.isNotEmpty()) {
                            settings.profileSubscriptions.forEach { sub ->
                                Surface(shape = RoundedCornerShape(10.dp), color = MaterialTheme.colorScheme.surface.copy(alpha = 0.7f), modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(sub.name.ifBlank { sub.url }, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(sub.url, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                            if (sub.publicKeyHex.isNotBlank()) Icon(Icons.Rounded.VerifiedUser, contentDescription = "pinned", tint = aura.connectedGlow, modifier = Modifier.size(14.dp))
                                            Text(if (sub.lastUpdatedAt > 0L) formatRelativeScanAge(sub.lastUpdatedAt, isFa) else if (isFa) "هرگز بروز نشده" else "never synced", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            if (sub.lastError.isNotBlank()) Text(sub.lastError, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                            Spacer(modifier = Modifier.weight(1f))
                                            IconButton(onClick = {
                                                subBusyId = sub.id
                                                // lightweight refresh on IO thread
                                                kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                                                    try {
                                                        val fetch = com.arena.vpn.data.SubscriptionUpdater.fetchBody(sub.url)
                                                        if (fetch.statusCode !in 200..299) throw IllegalStateException("HTTP ${fetch.statusCode}")
                                                        val sig = fetch.detachedSignature.ifBlank {
                                                            runCatching { org.json.JSONObject(fetch.body).optString("signature") }.getOrDefault("")
                                                        }
                                                        if (com.arena.vpn.data.SubscriptionUpdater.isSignatureRequired(sub) && !com.arena.vpn.data.SubscriptionUpdater.verifyEd25519(fetch.body, sig, sub.publicKeyHex)) {
                                                            throw SecurityException("Ed25519 signature invalid")
                                                        }
                                                        val uris = com.arena.vpn.data.SubscriptionUpdater.parseProfileUris(fetch.body)
                                                        // This is the write that used to be missing: the body was
                                                        // verified, parsed, counted and thrown away, so a
                                                        // subscription never produced a profile. Import it now;
                                                        // the store merge replaces exactly the ids this
                                                        // subscription owned last time and leaves personal
                                                        // profiles alone.
                                                        val importedIds = onImportSubscriptionProfiles?.invoke(sub, uris).orEmpty()
                                                        val snap = uris.size
                                                        val updated = sub.copy(
                                                            lastUpdatedAt = System.currentTimeMillis(),
                                                            lastError = if (onImportSubscriptionProfiles == null) {
                                                                if (isFa) "✓ ${snap} پروفایل در بدنه (وارد نشد)" else "✓ $snap in body (not imported)"
                                                            } else {
                                                                if (isFa) "✓ ${importedIds.size} پروفایل وارد شد" else "✓ ${importedIds.size} profile(s) imported"
                                                            },
                                                            lastVerifiedSignature = sig,
                                                            // Empty/invalid responses are not proof that the publisher wants to delete its
                                                            // previous set. The merge preserves those profiles; keep their ownership ids too.
                                                            importedProfileIds = if (onImportSubscriptionProfiles == null || importedIds.isEmpty()) {
                                                                sub.importedProfileIds
                                                            } else importedIds
                                                        )
                                                        val nextList = settings.profileSubscriptions.map { if (it.id == sub.id) updated else it }
                                                        if (onUpdateSubscription != null) onUpdateSubscription(nextList) else onUpdateSettings?.invoke(false) { it.copy(profileSubscriptions = nextList) }
                                                        onShowMessage(
                                                            if (isFa) "اشتراک بروز شد: ${importedIds.size} پروفایل وارد شد از $snap"
                                                            else "Subscription refreshed: ${importedIds.size} of $snap profile(s) imported"
                                                        )
                                                    } catch (e: Exception) {
                                                        val err = sub.copy(lastError = e.message ?: "error")
                                                        val nextList = settings.profileSubscriptions.map { if (it.id == sub.id) err else it }
                                                        if (onUpdateSubscription != null) onUpdateSubscription(nextList) else onUpdateSettings?.invoke(false) { it.copy(profileSubscriptions = nextList) }
                                                        onShowMessage(e.message ?: "refresh failed")
                                                    } finally { subBusyId = null }
                                                }
                                            }, modifier = Modifier.size(28.dp), enabled = subBusyId == null) {
                                                if (subBusyId == sub.id) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp) else Icon(Icons.Rounded.Refresh, contentDescription = "refresh", modifier = Modifier.size(16.dp))
                                            }
                                            IconButton(onClick = {
                                                // Removing the subscription also removes the profiles it
                                                // imported: leaving them behind would keep pointing the
                                                // user at servers they just unsubscribed from, and there
                                                // would be no way to tell them apart from personal ones.
                                                if (sub.importedProfileIds.isNotEmpty()) {
                                                    onRemoveSubscriptionProfiles?.invoke(sub.importedProfileIds)
                                                }
                                                val nextList = settings.profileSubscriptions.filterNot { it.id == sub.id }
                                                if (onUpdateSubscription != null) onUpdateSubscription(nextList) else onUpdateSettings?.invoke(false) { it.copy(profileSubscriptions = nextList) }
                                            }, modifier = Modifier.size(28.dp)) {
                                                Icon(Icons.Rounded.DeleteOutline, contentDescription = "delete", tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        OutlinedTextField(value = newSubName, onValueChange = { newSubName = it }, label = { Text(if (isFa) "نام دلخواه" else "Display name (optional)", style = MaterialTheme.typography.labelSmall) }, singleLine = true, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(value = newSubUrl, onValueChange = { newSubUrl = it }, label = { Text("https://…/arena-profiles.json  or  publicKeyHex (64 hex)", style = MaterialTheme.typography.labelSmall) }, singleLine = true, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth())
                        Button(onClick = {
                            if (newSubUrl.isBlank()) return@Button
                            val id = "sub-${System.currentTimeMillis()}"
                            // support "url|pubkeyHex" syntax for pinned subs
                            val parts = newSubUrl.split("|").map { it.trim() }
                            val url = parts.getOrNull(0).orEmpty()
                            val pubHex = parts.getOrNull(1).orEmpty().takeIf { it.length == 64 } ?: ""
                            val sub = com.arena.vpn.data.ProfileSubscription(id = id, name = newSubName.ifBlank { url.take(40) }, url = url, publicKeyHex = pubHex)
                            val nextList = settings.profileSubscriptions + sub
                            if (onUpdateSubscription != null) onUpdateSubscription(nextList) else onUpdateSettings?.invoke(false) { it.copy(profileSubscriptions = nextList) }
                            newSubUrl = ""
                            newSubName = ""
                            onShowMessage(if (isFa) "اشتراک اضافه شد" else "Subscription added")
                        }, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth(), enabled = newSubUrl.isNotBlank()) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp)); Spacer(modifier = Modifier.width(6.dp)); Text(if (isFa) "افزودن اشتراک" else "Add subscription")
                        }
                    }
                }
                }

                Spacer(modifier = Modifier.height(12.dp))

                if (!isVlessTab) {
                    // ─── SEGMENT 0: AETHER PROFILES & SMART NETWORK BUILDER ───
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Button(
                            onClick = onOpenCreateEditor,
                            modifier = Modifier.weight(1.05f),
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(5.dp))
                            Text(strings.newProfile, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }

                        FilledTonalButton(
                            onClick = { showCliOrUriDialog = true },
                            modifier = Modifier.weight(1.0f),
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Rounded.Terminal, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(5.dp))
                            Text(strings.cliImportButton, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }

                        OutlinedIconButton(
                            onClick = {
                                val clip = clipboard.getText()?.text?.trim().orEmpty()
                                if (clip.isBlank()) {
                                    showCliOrUriDialog = true
                                } else {
                                    val looksVless = clip.lines().any { VlessWsConfig.isVlessUri(it) }
                                    if (onImportRawText(clip, "") && looksVless) {
                                        isVlessTab = true
                                    }
                                }
                            },
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ContentPaste,
                                contentDescription = strings.importProfile
                            )
                        }
                        OutlinedIconButton(
                            onClick = { showQrScanner = true },
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Icon(imageVector = Icons.Rounded.QrCodeScanner, contentDescription = "Scan QR")
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    ArenaHubCard(
                        title = if (isFa) "ساخت هوشمند کانفیگ با رصد شبکه" else "Smart Config Builder",
                        subtitle = when {
                            smartScanState.running -> {
                                val st = if (isFa) smartScanState.stageLabelFa else smartScanState.stageLabelEn
                                "${smartScanState.progressPercent}% • $st"
                            }
                            smartScanState.completed && smartScanState.candidates.isNotEmpty() ->
                                if (isFa) "✓ ${smartScanState.candidates.size} کانفیگ آماده ذخیره است"
                                else "✓ ${smartScanState.candidates.size} tailored configs ready"
                            else ->
                                if (isFa) "پویش QUIC، WireGuard+Noize، فرگمنت TLS و MTU خط فعلی"
                                else "Probes QUIC, WireGuard+Noize, TLS Fragment & MTU on your line"
                        },
                        icon = Icons.Rounded.AutoAwesome,
                        badgeText = if (smartScanState.running) "${smartScanState.progressPercent}%" else "AI Scan",
                        onClick = { showSmartBuilderDialog = true }
                    )

                    Spacer(modifier = Modifier.height(12.dp))

                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        contentPadding = PaddingValues(bottom = 24.dp)
                    ) {
                        items(profiles, key = { it.id }) { profile ->
                            val isSelected = profile.id == activeProfileId && !settings.isVlessEngineSelected()
                            val effectiveGw = profile.effectiveGatewayDisplay()

                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(18.dp))
                                    .clickable { onSelectProfile(profile.id) },
                                shape = RoundedCornerShape(18.dp),
                                color = if (isSelected) {
                                    aura.primary.copy(alpha = 0.12f)
                                } else {
                                    MaterialTheme.colorScheme.surface.copy(alpha = 0.90f)
                                },
                                border = BorderStroke(
                                    width = if (isSelected) 1.5.dp else 1.dp,
                                    color = if (isSelected) aura.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.28f)
                                )
                            ) {
                                Column(modifier = Modifier.padding(14.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        RadioButton(
                                            selected = isSelected,
                                            onClick = { onSelectProfile(profile.id) }
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = profile.name,
                                                style = MaterialTheme.typography.titleMedium,
                                                fontWeight = FontWeight.Bold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = profile.protocol.shortTitle,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        ArenaStatusPill(text = profile.summaryBadge(), color = aura.primary)
                                    }

                                    val badges = buildList {
                                        if (effectiveGw.isNotBlank()) {
                                            val modeTag = if (profile.lockPeerNoRescan) {
                                                if (isFa) "قفل" else "Locked"
                                            } else {
                                                "Scan ${profile.scanMode.flagValue}"
                                            }
                                            add("GW: $effectiveGw ($modeTag)")
                                        } else if (!profile.protocol.usesStandaloneOverlay) {
                                            add("Scan: ${profile.scanMode.flagValue}")
                                        }
                                        if (profile.fragmentEnabled) add("TLS Fragment")
                                        if (profile.echMode != EchMode.OFF) add("ECH")
                                        if (profile.domesticIrDirect) add(if (isFa) "مستقیم .ir" else ".ir Direct")
                                        if (profile.exitLocSpec.isNotBlank()) add("Exit ${profile.exitLocSpec}")
                                        if (profile.ztEnabled && profile.ztTeamName.isNotBlank()) add("ZeroTrust")
                                    }
                                    if (badges.isNotEmpty()) {
                                        Text(
                                            text = badges.joinToString("  •  "),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.padding(start = 12.dp, top = 4.dp)
                                        )
                                    }

                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(top = 8.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        FilledTonalButton(
                                            onClick = { onOpenEditEditor(profile) },
                                            shape = RoundedCornerShape(10.dp),
                                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Edit,
                                                contentDescription = strings.editProfileAction,
                                                modifier = Modifier.size(16.dp)
                                            )
                                            Spacer(modifier = Modifier.width(6.dp))
                                            Text(
                                                text = strings.editProfileAction,
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.SemiBold
                                            )
                                        }

                                        Row {
                                            if (effectiveGw.isNotBlank()) {
                                                IconButton(onClick = { onResetProfileGateway(profile.id) }) {
                                                    Icon(
                                                        imageVector = Icons.Rounded.RestartAlt,
                                                        contentDescription = "Reset Gateway",
                                                        tint = aura.primary
                                                    )
                                                }
                                            }
                                            IconButton(
                                                onClick = {
                                                    val uri = AetherCommandBuilder.exportProfileUri(profile)
                                                    clipboard.setText(AnnotatedString(uri))
                                                    onShowMessage(strings.exportCopied)
                                                }
                                            ) {
                                                Icon(Icons.Rounded.Share, contentDescription = "Share aether://")
                                            }
                                            IconButton(onClick = { qrDialogUri = AetherCommandBuilder.exportProfileUri(profile) }) {
                                                Icon(Icons.Rounded.QrCode2, contentDescription = "QR")
                                            }
                                            IconButton(
                                                onClick = {
                                                    val cli = AetherCommandBuilder.exportPortableCliCommand(profile)
                                                    clipboard.setText(AnnotatedString(cli))
                                                    onShowMessage(
                                                        if (isFa) "دستور CLI پروفایل کپی شد"
                                                        else "Portable aether CLI command copied"
                                                    )
                                                }
                                            ) {
                                                Icon(Icons.Rounded.Code, contentDescription = "Copy CLI")
                                            }
                                            IconButton(onClick = { onDuplicateProfile(profile) }) {
                                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Clone")
                                            }
                                            if (profiles.size > 1) {
                                                IconButton(onClick = { onDeleteProfile(profile.id) }) {
                                                    Icon(
                                                        Icons.Rounded.DeleteOutline,
                                                        contentDescription = "Delete",
                                                        tint = MaterialTheme.colorScheme.error
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // ─── SEGMENT 1: VLESS CONFIGS & DEDICATED CLEAN IP / CLOUD POOL SCANNER ───
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Button(
                            onClick = { creatingVlessProfile = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (isFa) "افزودن VLESS / JVLESS" else "Add VLESS / JVLESS",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        FilledTonalButton(
                            onClick = {
                                val clip = clipboard.getText()?.text?.trim().orEmpty()
                                if (clip.isBlank()) {
                                    creatingVlessProfile = true
                                } else {
                                    onImportRawText(clip, "")
                                }
                            },
                            modifier = Modifier.weight(0.95f),
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (isFa) "ایمپورت کلیپ‌بورد" else "Paste Clipboard",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    val activeMode = settings.effectiveVlessConnectionMode()
                    val currentCleanEp = settings.effectiveVlessCleanEndpointForContext(activeMode.hasPreVlessTunnel)

                    ArenaHubCard(
                        title = if (isFa) "اسکنر آی‌پی تمیز و استخر ابری خودبروزرسان" else "Clean IP Scanner & 6h Cloud Pool",
                        subtitle = if (currentCleanEp.isNotBlank()) {
                            if (isFa) "آی‌پی تمیز فعال: $currentCleanEp • همگام‌سازی خودکار ۶ ساعته + استخر پشتیبان"
                            else "Active Clean IP: $currentCleanEp • 6h Cloud Pool + Anycast fallback"
                        } else {
                            if (isFa) "پویش سریع و عمیق ProxyIPهای ابری + استخر داخلی با جایگذاری خودکار"
                            else "Quick & Deep TLS/WS verification across 6h Cloud ProxyIPs & Anycast pool"
                        },
                        icon = Icons.Rounded.Radar,
                        badgeText = if (vlessCleanScanState.running) {
                            "${vlessCleanScanState.scannedCount}/${vlessCleanScanState.totalCount}"
                        } else if (currentCleanEp.isNotBlank()) {
                            "Clean ✓"
                        } else {
                            "${settings.vlessPoolCachedCount.coerceAtLeast(18)} IPs"
                        },
                        badgeColor = if (currentCleanEp.isNotBlank()) aura.connectedGlow else aura.primary,
                        onClick = { activeSubPage = ProfilesSubPage.VLESS_CLEAN_SCANNER }
                    )

                    Spacer(modifier = Modifier.height(10.dp))

                    // Compact Active Topology Selector Strip
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        VlessConnectionMode.entries.forEach { mode ->
                            FilterChip(
                                selected = activeMode == mode,
                                onClick = { onSelectVlessConnectionMode(mode) },
                                label = {
                                    Text(
                                        text = mode.displayTitle(isFa),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(6.dp))

                    // Quick MCI / Irancell IPv6 & Dead-Tunnel Watchdog Strip
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        val vlessV6Pinned = settings.vlessIpv6Pin != AutoSenseToggleMode.AUTO
                        FilterChip(
                            selected = settings.vlessPreferIpv6,
                            onClick = {
                                val next = !settings.vlessPreferIpv6
                                val nextPin = if (next) AutoSenseToggleMode.FORCE_ON else AutoSenseToggleMode.FORCE_OFF
                                onUpdateSettings?.invoke(true) {
                                    it.copy(vlessPreferIpv6 = next, vlessIpv6Pin = nextPin)
                                }
                                onShowMessage(
                                    if (isFa) {
                                        if (next) "IPv6 دستی برای VLESS قفل شد ✓ (قابل بازگشت به Auto در تنظیمات شبکه)"
                                        else "فقط IPv4 دستی برای VLESS قفل شد"
                                    } else {
                                        if (next) "IPv6 manually pinned for VLESS ✓"
                                        else "IPv4-only manually pinned for VLESS"
                                    }
                                )
                            },
                            leadingIcon = {
                                Icon(Icons.Rounded.Language, contentDescription = null, modifier = Modifier.size(15.dp))
                            },
                            label = {
                                val suffix = if (vlessV6Pinned) {
                                    if (isFa) " • دستی" else " • Pin"
                                } else if (settings.smartNetworkSenseEnabled) {
                                    " • Auto"
                                } else ""
                                Text(
                                    text = (if (isFa) "IPv6 همراه اول/ایرانسل" else "IPv6 Happy Eyeballs") + suffix,
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        )
                        if (vlessV6Pinned) {
                            AssistChip(
                                onClick = {
                                    onUpdateSettings?.invoke(false) { it.copy(vlessIpv6Pin = AutoSenseToggleMode.AUTO) }
                                    onShowMessage(
                                        if (isFa) "تشخیص IPv6 دوباره به سنجش هوشمند خط (Auto-Sense) سپرده شد"
                                        else "VLESS IPv6 returned to Smart Network Sense (Auto)"
                                    )
                                },
                                label = {
                                    Text(
                                        text = if (isFa) "بازگشت به Auto" else "Reset Auto",
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            )
                        }

                        FilterChip(
                            selected = settings.deadTunnelWatchdog,
                            onClick = {
                                val next = !settings.deadTunnelWatchdog
                                onUpdateSettings?.invoke(false) { it.copy(deadTunnelWatchdog = next) }
                                onShowMessage(
                                    if (isFa) {
                                        if (next) "پایشگر خودکار مرگ تانل (Watchdog) روشن شد ✓"
                                        else "پایشگر خودکار مرگ تانل خاموش شد (بدون قطع خودکار)"
                                    } else {
                                        if (next) "Dead Tunnel Watchdog enabled ✓"
                                        else "Dead Tunnel Watchdog disabled"
                                    }
                                )
                            },
                            leadingIcon = {
                                Icon(Icons.Rounded.HealthAndSafety, contentDescription = null, modifier = Modifier.size(15.dp))
                            },
                            label = {
                                Text(
                                    text = if (isFa) {
                                        if (settings.deadTunnelWatchdog) "پایشگر تانل: روشن" else "پایشگر تانل: خاموش"
                                    } else {
                                        if (settings.deadTunnelWatchdog) "Watchdog: ON" else "Watchdog: OFF"
                                    },
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        )
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    if (settings.vlessSavedProfiles.isEmpty()) {
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.RocketLaunch,
                                    contentDescription = null,
                                    tint = aura.primary,
                                    modifier = Modifier.size(34.dp)
                                )
                                Text(
                                    text = if (isFa) "هنوز کانفیگ VLESS ذخیره نشده است" else "No Saved VLESS Configs Yet",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (isFa) {
                                        "یک لینک vless:// (WebSocket + TLS) از کلیپ‌بورد جای‌گذاری کنید یا به صورت دستی اضافه نمایید."
                                    } else {
                                        "Paste a vless:// (WebSocket + TLS) URI from your clipboard or add one manually."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                    } else {
                        LazyColumn(
                            modifier = Modifier.fillMaxSize(),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                            contentPadding = PaddingValues(bottom = 24.dp)
                        ) {
                            items(settings.vlessSavedProfiles, key = { it.id }) { vProf ->
                                val isSelected = vProf.id == settings.vlessActiveProfileId && settings.isVlessEngineSelected()
                                val parsed = remember(vProf.uri) { VlessWsConfig.parse(vProf.uri).getOrNull() }

                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(18.dp))
                                        .clickable { onSelectVlessProfile(vProf.id) },
                                    shape = RoundedCornerShape(18.dp),
                                    color = if (isSelected) {
                                        aura.primary.copy(alpha = 0.12f)
                                    } else {
                                        MaterialTheme.colorScheme.surface.copy(alpha = 0.90f)
                                    },
                                    border = BorderStroke(
                                        width = if (isSelected) 1.5.dp else 1.dp,
                                        color = if (isSelected) aura.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.28f)
                                    )
                                ) {
                                    Column(modifier = Modifier.padding(14.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            RadioButton(
                                                selected = isSelected,
                                                onClick = { onSelectVlessProfile(vProf.id) }
                                            )
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = vProf.name.ifBlank { parsed?.remark ?: "VLESS Server" },
                                                    style = MaterialTheme.typography.titleMedium,
                                                    fontWeight = FontWeight.Bold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                Text(
                                                    text = parsed?.shortSummary(isFa) ?: vProf.uri.take(44),
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                            val protoTag = buildString {
                                                append(if (parsed?.isJvless == true) "JVLESS 0x78" else "VLESS")
                                                if (parsed?.useTls == true) append("+TLS")
                                                if (parsed?.tlsRecordSplitMode == TlsRecordSplitMode.OOB_SLICE) append(" • OOB")
                                                /* LN-31: show that the first flight is going through the
                                                 * embedded arsenal, and which technique. Without this the
                                                 * setting is invisible: the connection either works or
                                                 * it does not, and the user has no way to tell whether
                                                 * the technique they configured is the one running. */
                                                if (parsed?.usesEmbeddedDesync == true) {
                                                    val tech = when {
                                                        parsed.usesDeception -> "Deception"
                                                        parsed.desyncAuto -> "Auto"
                                                        parsed.desyncPreset >= 0 -> ShroudlyNativePresets.entries
                                                            .getOrNull(parsed.desyncPreset)?.name ?: "#${parsed.desyncPreset}"
                                                        else -> parsed.desyncDsl
                                                    }
                                                    append(" • DSYNC $tech")
                                                }
                                            }
                                            ArenaStatusPill(
                                                text = protoTag,
                                                color = if (parsed?.isJvless == true) aura.connectedGlow else aura.primary
                                            )
                                        }

                                        val cleanBadges = buildList {
                                            if (vProf.cleanEndpoint.isNotBlank()) {
                                                val rtt = if (vProf.lastDirectRttMs > 0L) " (${vProf.lastDirectRttMs}ms)" else ""
                                                val age = formatRelativeScanAge(vProf.lastDirectScanEpochMs, isFa)
                                                    .let { if (it.isNotEmpty()) " • $it" else "" }
                                                add("Direct: ${vProf.cleanEndpoint}$rtt$age")
                                            }
                                            if (vProf.tunnelCleanEndpoint.isNotBlank()) {
                                                val rtt = if (vProf.lastTunnelRttMs > 0L) " (${vProf.lastTunnelRttMs}ms)" else ""
                                                val age = formatRelativeScanAge(vProf.lastTunnelScanEpochMs, isFa)
                                                    .let { if (it.isNotEmpty()) " • $it" else "" }
                                                add("Tunnel: ${vProf.tunnelCleanEndpoint}$rtt$age")
                                            }
                                        }
                                        if (cleanBadges.isNotEmpty()) {
                                            Text(
                                                text = "✓ " + cleanBadges.joinToString("  •  "),
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace,
                                                color = aura.connectedGlow,
                                                modifier = Modifier.padding(start = 12.dp, top = 4.dp)
                                            )
                                        }

                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(top = 8.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Row(
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                FilledTonalButton(
                                                    onClick = { editingVlessProfile = vProf },
                                                    shape = RoundedCornerShape(10.dp),
                                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                                                ) {
                                                    Icon(Icons.Rounded.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                                                    Spacer(modifier = Modifier.width(6.dp))
                                                    Text(
                                                        text = strings.editProfileAction,
                                                        style = MaterialTheme.typography.labelMedium,
                                                        fontWeight = FontWeight.SemiBold
                                                    )
                                                }
                                                if (parsed != null) {
                                                    OutlinedButton(
                                                        onClick = {
                                                            val nextJvless = !parsed.isJvless
                                                            VlessWsConfig.rebuildUri(
                                                                rawUri = vProf.uri,
                                                                isJvlessOverride = nextJvless
                                                            ).onSuccess { newUri ->
                                                                onSaveVlessProfile(
                                                                    vProf.id,
                                                                    vProf.name,
                                                                    newUri,
                                                                    vProf.cleanEndpoint,
                                                                    vProf.tunnelCleanEndpoint
                                                                )
                                                                onShowMessage(
                                                                    if (isFa) {
                                                                        if (nextJvless) "پروتکل به JVLESS (0x78) تغییر یافت ✓"
                                                                        else "پروتکل به VLESS استاندارد (0x00) بازگشت ✓"
                                                                    } else {
                                                                        if (nextJvless) "Switched to JVLESS (0x78) ✓"
                                                                        else "Switched to standard VLESS (0x00) ✓"
                                                                    }
                                                                )
                                                            }
                                                        },
                                                        shape = RoundedCornerShape(10.dp),
                                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                                                    ) {
                                                        Icon(Icons.Rounded.SwapHoriz, contentDescription = null, modifier = Modifier.size(15.dp))
                                                        Spacer(modifier = Modifier.width(4.dp))
                                                        Text(
                                                            text = if (parsed.isJvless) "JVLESS" else "VLESS",
                                                            style = MaterialTheme.typography.labelSmall,
                                                            fontWeight = FontWeight.Bold
                                                        )
                                                    }
                                                }
                                            }

                                            Row {
                                                val bestClean = vProf.cleanEndpoint.ifBlank { vProf.tunnelCleanEndpoint }
                                                if (bestClean.isNotBlank()) {
                                                    IconButton(
                                                        onClick = {
                                                            VlessWsConfig.rewriteUriWithCleanEndpoint(
                                                                rawUri = vProf.uri,
                                                                cleanEndpoint = bestClean,
                                                                remarkSuffix = "[Clean]"
                                                            ).onSuccess { cleanUri ->
                                                                clipboard.setText(AnnotatedString(cleanUri))
                                                                onShowMessage(
                                                                    if (isFa) "لینک vless:// با آی‌پی تمیز کپی شد ✓"
                                                                    else "Copied rewritten Clean-IP vless:// URI ✓"
                                                                )
                                                            }
                                                        }
                                                    ) {
                                                        Icon(
                                                            Icons.Rounded.AutoFixHigh,
                                                            contentDescription = "Copy Clean URI",
                                                            tint = aura.connectedGlow
                                                        )
                                                    }
                                                }
                                                IconButton(
                                                    onClick = {
                                                        clipboard.setText(AnnotatedString(vProf.uri))
                                                        onShowMessage(
                                                            if (isFa) "لینک vless:// در کلیپ‌بورد کپی شد"
                                                            else "vless:// URI copied to clipboard"
                                                        )
                                                    }
                                                ) {
                                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy URI")
                                                }
                                                IconButton(onClick = { qrDialogUri = vProf.uri }) {
                                                    Icon(Icons.Rounded.QrCode2, contentDescription = "QR")
                                                }
                                                IconButton(onClick = { onDeleteVlessProfile(vProf.id) }) {
                                                    Icon(
                                                        Icons.Rounded.DeleteOutline,
                                                        contentDescription = "Delete",
                                                        tint = MaterialTheme.colorScheme.error
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    )

    if (showCliOrUriDialog) {
        DirectCliAndUriImportDialog(
            isFa = isFa,
            onDismiss = { showCliOrUriDialog = false },
            onSubmit = { rawText, customName ->
                val looksVless = rawText.lines().any { VlessWsConfig.isVlessUri(it) }
                if (onImportRawText(rawText, customName)) {
                    showCliOrUriDialog = false
                    if (looksVless) isVlessTab = true
                }
            }
        )
    }

    if (showSmartBuilderDialog) {
        SmartConfigBuilderDialog(
            isFa = isFa,
            state = smartScanState,
            onStartScan = { deep, pack -> onStartSmartScan(deep, pack) },
            onCancelScan = onCancelSmartScan,
            onResetScan = onResetSmartScan,
            onApply = { chosen, connectNow ->
                showSmartBuilderDialog = false
                onApplySmartProfiles(chosen, connectNow)
            },
            onDismiss = { showSmartBuilderDialog = false }
        )
    }

    if (creatingVlessProfile || editingVlessProfile != null) {
        VlessProfileEditorDialog(
            isFa = isFa,
            initial = editingVlessProfile,
            onDismiss = {
                creatingVlessProfile = false
                editingVlessProfile = null
            },
            onSave = { name, uri, directEp, tunnelEp ->
                onSaveVlessProfile(editingVlessProfile?.id, name, uri, directEp, tunnelEp)
                    .onSuccess {
                        creatingVlessProfile = false
                        editingVlessProfile = null
                        onShowMessage(
                            if (isFa) "کانفیگ VLESS ذخیره شد ✓"
                            else "VLESS config saved ✓"
                        )
                    }
                    .onFailure { err ->
                        onShowMessage(err.message ?: strings.invalidProfileData)
                    }
            }
        )
    }

    if (showQrScanner) {
        com.arena.vpn.ui.components.QrScannerDialog(
            onScanned = { raw ->
                showQrScanner = false
                val wasVless = com.arena.vpn.util.QrCodeUtil.isProbablyArenaUri(raw) || VlessWsConfig.isVlessUri(raw) || raw.trim().startsWith("aether://") || raw.trim().startsWith("arena://")
                if (onImportRawText(raw.trim(), "")) {
                    onShowMessage(if (isFa) "QR وارد شد ✓" else "QR imported ✓")
                    if (wasVless) isVlessTab = true
                } else {
                    onShowMessage(if (isFa) "QR نامعتبر: ${raw.take(40)}" else "Invalid QR: ${raw.take(40)}")
                }
            },
            onDismiss = { showQrScanner = false }
        )
    }

    qrDialogUri?.let { uri ->
        val bmp = remember(uri) { com.arena.vpn.util.QrCodeUtil.generateBitmap(uri, 560) }
        AlertDialog(
            onDismissRequest = { qrDialogUri = null },
            title = { Text(if (isFa) "QR آفلاین — اسکن کن" else "Offline QR — scan to import") },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (bmp != null) {
                        Image(bitmap = bmp.asImageBitmap(), contentDescription = "QR", modifier = Modifier.size(260.dp).clip(RoundedCornerShape(12.dp)))
                    } else {
                        Text(if (isFa) "ساخت QR ناموفق" else "QR generation failed", color = MaterialTheme.colorScheme.error)
                    }
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Text(uri, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace, maxLines = 3, overflow = TextOverflow.Ellipsis)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(uri)); onShowMessage(if (isFa) "لینک کپی شد" else "URI copied"); qrDialogUri = null
                }) { Text(if (isFa) "کپی لینک" else "Copy URI") }
            },
            dismissButton = { TextButton(onClick = { qrDialogUri = null }) { Text("OK") } }
        )
    }
}

@Composable
private fun VlessProfileEditorDialog(
    isFa: Boolean,
    initial: SavedVlessProfile?,
    onDismiss: () -> Unit,
    onSave: (name: String, uri: String, directCleanEp: String, tunnelCleanEp: String) -> Unit
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val clipboard = LocalClipboardManager.current

    var nameDraft by remember(initial) { mutableStateOf(initial?.name.orEmpty()) }
    var uriDraft by remember(initial) { mutableStateOf(initial?.uri.orEmpty()) }
    var directCleanDraft by remember(initial) { mutableStateOf(initial?.cleanEndpoint.orEmpty()) }
    var tunnelCleanDraft by remember(initial) { mutableStateOf(initial?.tunnelCleanEndpoint.orEmpty()) }

    val parsed = remember(uriDraft) {
        if (uriDraft.isBlank()) null else VlessWsConfig.parse(uriDraft)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (initial == null) {
                    if (isFa) "افزودن کانفیگ VLESS" else "Add VLESS Config"
                } else {
                    if (isFa) "ویرایش کانفیگ VLESS" else "Edit VLESS Config"
                },
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = nameDraft,
                    onValueChange = { nameDraft = it },
                    singleLine = true,
                    label = {
                        Text(
                            if (isFa) "نام دلخواه (خالی = نام داخل لینک)" else "Display Name (blank = URI remark)",
                            style = MaterialTheme.typography.labelSmall
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )

                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = uriDraft,
                        onValueChange = { uriDraft = it },
                        minLines = 2,
                        maxLines = 4,
                        label = { Text("vless:// or jvless:// URI (WS)", style = MaterialTheme.typography.labelSmall) },
                        placeholder = {
                            Text(
                                "vless://uuid@domain:443?type=ws&security=tls&sni=...&path=%2F#Worker",
                                fontSize = 11.sp
                            )
                        },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    TextButton(
                        onClick = {
                            val clip = clipboard.getText()?.text?.trim().orEmpty()
                            if (clip.isNotBlank()) uriDraft = clip
                        },
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(if (isFa) "جای‌گذاری لینک" else "Paste URI")
                    }
                    if (uriDraft.isNotBlank()) {
                        TextButton(
                            onClick = { uriDraft = "" },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            Text(strings.clearLogs, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }

                if (parsed != null) {
                    parsed.fold(
                        onSuccess = { cfg ->
                            var showStructuredFields by remember { mutableStateOf(false) }
                            var dslDraft by remember(initial) { mutableStateOf<String?>(null) }
                            Text(
                                text = "✓ ${cfg.summaryBadge()} • ${cfg.shortSummary(isFa)} • Path: ${cfg.wsPath}",
                                style = MaterialTheme.typography.labelSmall,
                                color = aura.connectedGlow,
                                fontWeight = FontWeight.SemiBold
                            )

                            Text(if (isFa) "LN-31 — چرخهٔ فریب کامل VLESS (آزمایشی)" else "LN-31 — full-cover VLESS transaction (experimental)",
                                style = MaterialTheme.typography.labelLarge)
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Switch(checked = cfg.usesDeception,
                                    enabled = cfg.usesDeception || (cfg.useTls && !cfg.usesEmbeddedDesync),
                                    onCheckedChange = { enabled ->
                                        VlessWsConfig.rebuildUri(uriDraft, deceptionDslOverride = if (enabled) "fake,split(midsld)" else "")
                                            .onSuccess { uriDraft = it }
                                    })
                                Text(if (isFa) "فریب کامل ← آزادسازی اصل TLS؛ داخل برنامه، بدون Chain" else "Full cover → original TLS release; internal, no chain",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                            Text(if (isFa) "فقط Direct و TLS؛ Embedded قدیمی و tlssplit=engine را خاموش کنید. کاور خودکار با اندازهٔ SNI واقعی (از جمله نام بیرونی ECH) انتخاب می‌شود؛ مقدار دستی باید جا شود. این روش تضمین عبور از DPI نیست و در نبود پشتیبانی به روش دیگری برنمی‌گردد."
                                else "Direct TLS only; turn legacy Embedded and tlssplit=engine off. Auto cover fits the real wire SNI (including ECH outer name); manual cover must fit. No DPI-bypass guarantee or fallback if unavailable.",
                                style = MaterialTheme.typography.bodySmall)
                            if (cfg.usesDeception) {
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("fake", "fake,split(midsld)", "fake,split(sni),mss(512)").forEach { recipe ->
                                        FilterChip(selected = cfg.deceptionDsl == recipe, onClick = {
                                            VlessWsConfig.rebuildUri(uriDraft, deceptionDslOverride = recipe).onSuccess { uriDraft = it }
                                        }, label = { Text(recipe) })
                                    }
                                }
                                Text(if (isFa) "عملگرهای پشتیبانی‌شدهٔ این چرخه: fake، split و mss. سایر روش‌های Shroudly متعلق به مسیر قبلی‌اند؛ اینجا پذیرفته نمی‌شوند."
                                    else "This transaction supports fake, split and mss. Other Shroudly recipes remain on the legacy path and are refused here.",
                                    style = MaterialTheme.typography.bodySmall)
                            }

                            // 1-Tap Protocol Scheme (`VLESS` vs `JVLESS 0x78`) & Anti-DPI Handshake Mode (`OOB_SLICE` MCI!)
                            Text(
                                text = if (isFa) "پروتکل سیم و ضد-فیلترینگ TLS (همراه اول / Serverless):" else "Wire Protocol & TLS Anti-DPI Mode:",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                FilterChip(
                                    selected = !cfg.isJvless,
                                    onClick = {
                                        VlessWsConfig.rebuildUri(uriDraft, isJvlessOverride = false)
                                            .onSuccess { uriDraft = it }
                                    },
                                    label = { Text("VLESS (0x00)", style = MaterialTheme.typography.labelSmall) }
                                )
                                FilterChip(
                                    selected = cfg.isJvless,
                                    onClick = {
                                        VlessWsConfig.rebuildUri(uriDraft, isJvlessOverride = true)
                                            .onSuccess { uriDraft = it }
                                    },
                                    label = { Text("JVLESS (0x78)", style = MaterialTheme.typography.labelSmall) }
                                )
                            }

                            if (cfg.useTls) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        TlsRecordSplitMode.AUTO_ADAPTIVE to (if (isFa) "خودکار (Auto)" else "Auto"),
                                        TlsRecordSplitMode.OOB_SLICE to (if (isFa) "OOB همراه اول ★" else "OOB Slice (MCI ★)"),
                                        TlsRecordSplitMode.ALWAYS_SPLIT to (if (isFa) "برش رکورد TLS" else "Record Split"),
                                        TlsRecordSplitMode.NEVER_SPLIT to (if (isFa) "بدون برش" else "Unsplit")
                                    ).forEach { (mode, title) ->
                                        FilterChip(
                                            selected = !cfg.usesEmbeddedDesync && cfg.tlsRecordSplitMode == mode,
                                            enabled = !cfg.usesEmbeddedDesync,
                                            onClick = {
                                                VlessWsConfig.rebuildUri(uriDraft, tlsRecordSplitOverride = mode)
                                                    .onSuccess { uriDraft = it }
                                            },
                                            label = { Text(title, style = MaterialTheme.typography.labelSmall) }
                                        )
                                    }
                                }
                            }

                            if (cfg.useTls && cfg.usesEmbeddedDesync) {
                                Text(if (isFa) "پرواز اول را موتور تعبیه‌شده مدیریت می‌کند؛ کنترل‌های TLS کلاسیک فعلاً غیرفعال‌اند."
                                    else "Embedded mode owns the first flight; classic TLS controls are inactive.",
                                    style = MaterialTheme.typography.bodySmall)
                            }

                            HorizontalDivider()
                            /* LN-31: the embedded Shroudly desync arsenal on this profile's
                             * first flight. Until now this was reachable only by hand-editing
                             * `?desync=` in the URI, so the whole feature was invisible and
                             * effectively unusable -- BUG-2026-232/233 made the plumbing work,
                             * this makes it selectable.
                             *
                             * Off is the default and means the profile keeps the classic split,
                             * so nothing changes for anyone who never opens this. */
                            Text(
                                text = if (isFa) "موتور ضد-DPI تعبیه‌شدهٔ Shroudly (LN-31):" else "Embedded Shroudly Anti-DPI Engine (LN-31):",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                FilterChip(
                                    selected = !cfg.usesEmbeddedDesync,
                                    enabled = !cfg.usesDeception,
                                    onClick = {
                                        dslDraft = null
                                        // OFF must also retire a standalone `tlssplit=engine`
                                        // (usesEmbeddedDesync includes ENGINE), otherwise the
                                        // chip clears `?desync=` and the engine stays armed.
                                        val splitClear = if (cfg.tlsRecordSplitMode == TlsRecordSplitMode.ENGINE) {
                                            TlsRecordSplitMode.AUTO_ADAPTIVE
                                        } else null
                                        VlessWsConfig.rebuildUri(
                                            uriDraft,
                                            desyncOverride = "",
                                            tlsRecordSplitOverride = splitClear
                                        ).onSuccess { uriDraft = it }
                                    },
                                    label = { Text(if (isFa) "خاموش" else "Off", style = MaterialTheme.typography.labelSmall) }
                                )
                                FilterChip(
                                    selected = cfg.desyncAuto,
                                    enabled = !cfg.usesDeception,
                                    onClick = {
                                        dslDraft = null
                                        VlessWsConfig.rebuildUri(uriDraft, desyncOverride = "auto")
                                            .onSuccess { uriDraft = it }
                                    },
                                    label = { Text(if (isFa) "خودکار" else "Auto", style = MaterialTheme.typography.labelSmall) }
                                )
                                // The UI and :vpn are separate processes. Loading a library in
                                // the service cannot populate UI-process native state. Use the
                                // contract-checked catalog; the service owns native availability.
                                val presetNames = remember { ShroudlyNativePresets.entries.map { it.name } }
                                for ((idx, presetName) in presetNames.withIndex()) {
                                    FilterChip(
                                        selected = cfg.desyncPreset == idx,
                                        enabled = !cfg.usesDeception,
                                        onClick = {
                                            dslDraft = null
                                            VlessWsConfig.rebuildUri(uriDraft, desyncOverride = idx.toString())
                                                .onSuccess { uriDraft = it }
                                        },
                                        label = {
                                            Text(
                                                text = if (presetName.isNotEmpty()) presetName else "#$idx",
                                                style = MaterialTheme.typography.labelSmall
                                            )
                                        }
                                    )
                                }
                            }

                            /* The text field keeps its own draft instead of reading back
                             * `cfg.desyncDsl`. A bare number in `?desync=` *is* a preset index,
                             * so binding the field straight to the parsed value would delete
                             * the character the instant someone typed a digit. The draft is
                             * only a display aid: the URI stays the single source of truth and
                             * is still rewritten on every keystroke. */
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                OutlinedTextField(
                                    value = dslDraft ?: cfg.desyncDsl,
                                    enabled = !cfg.usesDeception,
                                    onValueChange = { next ->
                                        dslDraft = next
                                        VlessWsConfig.rebuildUri(uriDraft, desyncOverride = next)
                                            .onSuccess { uriDraft = it }
                                    },
                                    singleLine = true,
                                    label = {
                                        Text(
                                            if (isFa) "DSL سفارشی (مثلاً tlsrec(midsld),fake(ttl=5))"
                                            else "Custom DSL (e.g. tlsrec(midsld),fake(ttl=5))",
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }
                            if (cfg.usesEmbeddedDesync) {
                                // Say what is actually configured, because a preset index alone
                                // tells the user nothing and a silently-ignored DSL is exactly the
                                // failure mode this whole phase was fixing.
                                val activeLabel = when {
                                    cfg.usesDeception -> "Deception: ${cfg.deceptionDsl}"
                                    cfg.desyncAuto -> if (isFa) "خودکار" else "Auto"
                                    cfg.desyncPreset >= 0 -> ShroudlyNativePresets.entries.getOrNull(cfg.desyncPreset)?.name ?: "#${cfg.desyncPreset}"
                                    else -> cfg.desyncDsl
                                }
                                Text(
                                    text = if (isFa && cfg.usesDeception) "انتخاب‌شده: $activeLabel — چرخهٔ مستقل؛ بدون fallback."
                                        else if (isFa) "انتخاب‌شده: $activeLabel — اعتبارسنجی native هنگام اتصال؛ در نبود پشتیبانی، حالت کلاسیک."
                                        else if (cfg.usesDeception) "Requested: $activeLabel — strict transaction; no fallback."
                                        else "Requested: $activeLabel — native validation at connect; classic fallback if unavailable.",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }

                            if (cfg.usesEmbeddedDesync) {
                                var fakeDraft by remember(cfg.desyncFakeSni, cfg.desyncFakeSniExplicit, cfg.usesDeception) {
                                    mutableStateOf(if (cfg.usesDeception && !cfg.desyncFakeSniExplicit) "" else cfg.desyncFakeSni)
                                }
                                val fakeValid = (cfg.usesDeception && fakeDraft.isBlank()) ||
                                    Regex("[a-z0-9.*?#-]{3,127}").matches(fakeDraft.trim().lowercase())
                                OutlinedTextField(
                                    value = fakeDraft, onValueChange = { fakeDraft = it },
                                    label = { Text(if (isFa) "SNI فریب (نه SNI واقعی TLS)" else "Decoy SNI (not real TLS SNI)") },
                                    placeholder = { if (cfg.usesDeception) Text(if (isFa) "خودکار: متناسب با SNI واقعی" else "Auto: fits the real wire SNI") },
                                    isError = !fakeValid, singleLine = true, modifier = Modifier.fillMaxWidth()
                                )
                                TextButton(enabled = fakeValid, onClick = {
                                    VlessWsConfig.rebuildUri(uriDraft, desyncFakeSniOverride = fakeDraft)
                                        .onSuccess { uriDraft = it }
                                }) { Text(if (cfg.usesDeception && fakeDraft.isBlank()) (if (isFa) "استفاده از Auto" else "Use Auto") else (if (isFa) "اعمال SNI فریب" else "Apply decoy SNI")) }
                                val strategySpec = if (cfg.usesDeception) cfg.deceptionDsl else ShroudlyNativePresets.entries.getOrNull(cfg.desyncPreset)?.spec ?: cfg.desyncDsl
                                val fixedTtl = Regex("ttl=([0-9]+)").find(strategySpec)?.groupValues?.get(1)?.toIntOrNull()?.coerceIn(2, 12)
                                if (fixedTtl != null) {
                                    Text(if (isFa) "TTL مؤثر $fixedTtl؛ تحت مدیریت استراتژی (مقدار پیش‌فرض ذخیره‌شده اعمال نمی‌شود)."
                                        else "Effective TTL $fixedTtl is managed by the strategy (stored default is inactive).",
                                        style = MaterialTheme.typography.bodySmall)
                                }
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    (listOf(0) + (2..12)).forEach { ttl ->
                                        FilterChip(selected = (fixedTtl ?: cfg.desyncFakeTtl) == ttl, enabled = fixedTtl == null, onClick = {
                                            VlessWsConfig.rebuildUri(uriDraft, desyncFakeTtlOverride = ttl).onSuccess { uriDraft = it }
                                        }, label = { Text(if (ttl == 0) "TTL Auto" else "TTL $ttl") })
                                    }
                                }
                                Text(
                                    if (isFa) "پیش‌فرض TTL فریب؛ TTL صریح DSL اولویت دارد. در زنجیرهٔ SOCKS فقط upstream ضد-DPI را انجام می‌دهد و این تنظیمات تعبیه‌شده اعمال نمی‌شوند."
                                    else "Default decoy TTL; explicit strategy TTL wins. With a SOCKS chain, only the upstream owns anti-DPI; these embedded settings are not applied.",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }

                            TextButton(
                                onClick = { showStructuredFields = !showStructuredFields },
                                contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
                            ) {
                                Icon(
                                    if (showStructuredFields) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = if (isFa) "ویرایش ساختاریافته SNI / Host / Path / Port" else "Structured SNI / Host / Path / Port Fields",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }

                            if (showStructuredFields) {
                                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            OutlinedTextField(
                                                value = cfg.serverAddress,
                                                onValueChange = { next ->
                                                    VlessWsConfig.rebuildUri(uriDraft, serverAddressOverride = next)
                                                        .onSuccess { uriDraft = it }
                                                },
                                                singleLine = true,
                                                label = { Text("Server Host / IP", style = MaterialTheme.typography.labelSmall) },
                                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                                shape = RoundedCornerShape(10.dp),
                                                modifier = Modifier.weight(1f)
                                            )
                                            OutlinedTextField(
                                                value = cfg.serverPort.toString(),
                                                onValueChange = { next ->
                                                    next.toIntOrNull()?.takeIf { it in 1..65535 }?.let { p ->
                                                        VlessWsConfig.rebuildUri(uriDraft, serverPortOverride = p)
                                                            .onSuccess { uriDraft = it }
                                                    }
                                                },
                                                singleLine = true,
                                                label = { Text("Port", style = MaterialTheme.typography.labelSmall) },
                                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                                shape = RoundedCornerShape(10.dp),
                                                modifier = Modifier.width(88.dp)
                                            )
                                        }
                                        if (cfg.useTls) {
                                            OutlinedTextField(
                                                value = cfg.sni,
                                                onValueChange = { next ->
                                                    VlessWsConfig.rebuildUri(uriDraft, sniOverride = next)
                                                        .onSuccess { uriDraft = it }
                                                },
                                                singleLine = true,
                                                label = {
                                                    Text(
                                                        if (isFa) "SNI جلویی TLS" else "Front / TLS SNI",
                                                        style = MaterialTheme.typography.labelSmall
                                                    )
                                                },
                                                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                                shape = RoundedCornerShape(10.dp),
                                                modifier = Modifier.fillMaxWidth()
                                            )
                                        }
                                        OutlinedTextField(
                                            value = cfg.wsHost,
                                            onValueChange = { next ->
                                                VlessWsConfig.rebuildUri(uriDraft, wsHostOverride = next)
                                                    .onSuccess { uriDraft = it }
                                            },
                                            singleLine = true,
                                            label = { Text("WebSocket Host Header", style = MaterialTheme.typography.labelSmall) },
                                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth()
                                        )
                                        OutlinedTextField(
                                            value = cfg.wsPath,
                                            onValueChange = { next ->
                                                VlessWsConfig.rebuildUri(uriDraft, wsPathOverride = next)
                                                    .onSuccess { uriDraft = it }
                                            },
                                            singleLine = true,
                                            label = { Text("WebSocket Path", style = MaterialTheme.typography.labelSmall) },
                                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth()
                                        )
                                        if (cfg.useTls) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = if (isFa) "نادیده‌گرفتن گواهی TLS (allowInsecure)" else "Allow Insecure TLS Cert",
                                                    style = MaterialTheme.typography.labelSmall
                                                )
                                                Switch(
                                                    checked = cfg.allowInsecure,
                                                    onCheckedChange = { next ->
                                                        VlessWsConfig.rebuildUri(uriDraft, allowInsecureOverride = next)
                                                            .onSuccess { uriDraft = it }
                                                    }
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        onFailure = { err ->
                            Text(
                                text = "⚠ ${err.message}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    )
                }

                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = directCleanDraft,
                        onValueChange = { directCleanDraft = it },
                        singleLine = true,
                        label = {
                            Text(
                                if (isFa) "Clean IP حالت مستقیم (اختیاری)" else "Direct Clean IP[:Port] (optional)",
                                style = MaterialTheme.typography.labelSmall
                            )
                        },
                        placeholder = { Text("138.2.155.80:443", fontSize = 11.sp) },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )

                    OutlinedTextField(
                        value = tunnelCleanDraft,
                        onValueChange = { tunnelCleanDraft = it },
                        singleLine = true,
                        label = {
                            Text(
                                if (isFa) "Clean IP حالت تانل (اختیاری)" else "Tunnel Clean IP[:Port] (optional)",
                                style = MaterialTheme.typography.labelSmall
                            )
                        },
                        placeholder = { Text("104.18.2.161:443", fontSize = 11.sp) },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = parsed?.isSuccess == true,
                onClick = { onSave(nameDraft, uriDraft, directCleanDraft, tunnelCleanDraft) }
            ) {
                Text(if (isFa) "ذخیره" else "Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(strings.cancelAction)
            }
        }
    )
}

@Composable
private fun SmartConfigBuilderDialog(
    isFa: Boolean,
    state: SmartNetworkScanState,
    onStartScan: (deepMode: Boolean, packMode: Boolean) -> Unit,
    onCancelScan: () -> Unit,
    onResetScan: () -> Unit,
    onApply: (profiles: List<ArenaProfile>, connectNow: Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val aura = LocalAuraColors.current
    var deepMode by remember { mutableStateOf(state.deepMode) }
    var packMode by remember { mutableStateOf(state.packMode) }

    val selectedIndices = remember(state.candidates) {
        mutableStateListOf<Int>().apply {
            addAll(state.candidates.indices)
        }
    }

    AlertDialog(
        onDismissRequest = {
            if (!state.running) onDismiss()
        },
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(Icons.Rounded.AutoAwesome, contentDescription = null, tint = aura.primary)
                Text(
                    text = if (isFa) "رصد هوشمند شبکه و ساخت کانفیگ" else "Smart Network Config Builder",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 470.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                when {
                    state.running -> {
                        val stageTitle = if (isFa) state.stageLabelFa else state.stageLabelEn
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = aura.primary.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, aura.primary.copy(alpha = 0.35f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (state.networkLabel.isNotBlank()) {
                                            state.networkLabel
                                        } else if (isFa) {
                                            "در حال آنالیز خط فعلی..."
                                        } else {
                                            "Analyzing active link..."
                                        },
                                        style = MaterialTheme.typography.labelMedium,
                                        color = aura.primary,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        text = "${state.progressPercent}%",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontFamily = FontFamily.Monospace,
                                        color = aura.primary,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                LinearProgressIndicator(
                                    progress = { (state.progressPercent / 100f).coerceIn(0.04f, 1f) },
                                    modifier = Modifier.fillMaxWidth(),
                                    color = aura.primary
                                )
                                Text(
                                    text = stageTitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }

                        val findings = if (isFa) state.findingsFa else state.findingsEn
                        if (findings.isNotEmpty()) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                findings.forEach { item ->
                                    Row(
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                        verticalAlignment = Alignment.Top
                                    ) {
                                        Text(
                                            text = "✓",
                                            color = aura.primary,
                                            fontWeight = FontWeight.Bold,
                                            style = MaterialTheme.typography.bodySmall
                                        )
                                        Text(
                                            text = item,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }

                    state.completed && state.candidates.isNotEmpty() -> {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = aura.primary.copy(alpha = 0.11f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = if (isFa) {
                                        "گزارش خط (${state.networkLabel.ifBlank { "شبکه فعلی" }}):"
                                    } else {
                                        "Line Report (${state.networkLabel.ifBlank { "Active Link" }}):"
                                    },
                                    style = MaterialTheme.typography.labelMedium,
                                    color = aura.primary,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (isFa) state.summaryFa else state.summaryEn,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }

                        state.candidates.forEachIndexed { idx, cand ->
                            val isChecked = selectedIndices.contains(idx)
                            val gw = cand.profile.effectiveGateway().ifBlank { "auto-scan" }
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        if (state.candidates.size > 1) {
                                            if (isChecked && selectedIndices.size > 1) {
                                                selectedIndices.remove(idx)
                                            } else if (!isChecked) {
                                                selectedIndices.add(idx)
                                            }
                                        }
                                    },
                                shape = RoundedCornerShape(14.dp),
                                color = if (isChecked) {
                                    aura.primary.copy(alpha = 0.12f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
                                },
                                border = BorderStroke(
                                    1.dp,
                                    if (idx == 0 && isChecked) aura.primary
                                    else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                                )
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = if (isFa) cand.roleBadgeFa else cand.roleBadgeEn,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = aura.primary,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Surface(
                                            shape = RoundedCornerShape(8.dp),
                                            color = aura.primary.copy(alpha = 0.2f)
                                        ) {
                                            Text(
                                                text = if (cand.measuredRttMs > 0L) {
                                                    "${cand.score}/100 • ${cand.measuredRttMs}ms"
                                                } else {
                                                    "${cand.score}/100"
                                                },
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace,
                                                color = aura.primary,
                                                fontWeight = FontWeight.Bold,
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                                            )
                                        }
                                    }

                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        if (state.candidates.size > 1) {
                                            Checkbox(
                                                checked = isChecked,
                                                onCheckedChange = null,
                                                modifier = Modifier.size(18.dp)
                                            )
                                        }
                                        Text(
                                            text = cand.profile.name,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }

                                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                        Text(
                                            text = "${cand.profile.summaryBadge()}  •  $gw",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }

                                    Text(
                                        text = if (isFa) cand.reasonFa else cand.reasonEn,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            TextButton(onClick = onResetScan) {
                                Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(if (isFa) "رصد مجدد" else "Scan Again")
                            }
                            OutlinedButton(
                                onClick = {
                                    val chosen = selectedIndices.sorted().map { state.candidates[it].profile }
                                    onApply(chosen, false)
                                },
                                shape = RoundedCornerShape(10.dp)
                            ) {
                                Text(if (isFa) "فقط ذخیره" else "Save Only")
                            }
                        }
                    }

                    else -> {
                        if (state.error.isNotBlank() && state.error != "cancelled") {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.4f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = state.error,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFFF87171),
                                    modifier = Modifier.padding(10.dp)
                                )
                            }
                        }

                        Text(
                            text = if (isFa) {
                                "آرنا وضعیت واقعی اپراتور فعلی شما (پورت‌های باز QUIC v1/v2، هندشیک WireGuard+Noize، سایز دقیق فرگمنت TLS برای عبور از فیلتر SNI، درصد پکت‌لاس و MTU امن) را می‌سنجد و بهترین کانفیگ اختصاصی را می‌سازد."
                            } else {
                                "Arena probes your ISP's live censorship profile (QUIC v1/v2, WireGuard+Noize ports, exact TLS Fragment split against SNI DPI, burst loss & Path MTU) and builds tailored configs."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Text(
                            text = if (isFa) "۱. عمق رصد شبکه" else "1. Scan Depth",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold
                        )
                        SmartOptionTile(
                            selected = deepMode,
                            title = if (isFa) "رصد کامل و عمیق چندلایه (پیشنهادی • ۱۲ ثانیه)" else "Deep Multi-Layer Scan (Recommended • ~12s)",
                            subtitle = if (isFa) {
                                "بررسی بیش از ۴۰ ترکیب ساب‌نت و پورت، کالیبراسیون ۳ حالت فرگمنت TLS، تست پکت‌لاس رگباری و سقف MTU"
                            } else {
                                "Sweeps 40+ subnet/port pairs, calibrates 3 TLS fragment modes, burst loss & Path MTU"
                            },
                            onClick = { deepMode = true }
                        )
                        SmartOptionTile(
                            selected = !deepMode,
                            title = if (isFa) "رصد سریع هوشمند (~۵ ثانیه)" else "Quick Smart Scan (~5s)",
                            subtitle = if (isFa) {
                                "پویش سریع سیدهای اصلی UDP، WireGuard و TCP برای ساخت فوری کانفیگ"
                            } else {
                                "Fast sweep across top UDP, WireGuard & TCP seeds for instant setup"
                            },
                            onClick = { deepMode = false }
                        )

                        Text(
                            text = if (isFa) "۲. حالت خروجی کانفیگ" else "2. Generated Output",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold
                        )
                        SmartOptionTile(
                            selected = packMode,
                            title = if (isFa) "پکیج هوشمند مکمل (۲ تا ۳ کانفیگ تخصصی)" else "Complementary Smart Pack (2–3 Configs)",
                            subtitle = if (isFa) {
                                "ساخت کانفیگ طلایی سرعت/استریم + جایگزین ضدسانسور + بک‌آپ دوپله‌ای"
                            } else {
                                "Creates #1 Speed/Stream config + Anti-DPI alternate carrier + 2-Hop resilient backup"
                            },
                            onClick = { packMode = true }
                        )
                        SmartOptionTile(
                            selected = !packMode,
                            title = if (isFa) "فقط ۱ کانفیگ طلایی (بهترینِ مطلق)" else "Single Golden Config (#1 Best Match Only)",
                            subtitle = if (isFa) {
                                "ساخت و انتخاب تنها ۱ کانفیگ با بالاترین امتیاز و کمترین پینگ"
                            } else {
                                "Creates only the single highest-scoring config for your current ISP"
                            },
                            onClick = { packMode = false }
                        )
                    }
                }
            }
        },
        confirmButton = {
            when {
                state.running -> {
                    OutlinedButton(onClick = onCancelScan) {
                        Text(if (isFa) "توقف رصد" else "Stop Scan")
                    }
                }
                state.completed && state.candidates.isNotEmpty() -> {
                    Button(
                        onClick = {
                            val chosen = selectedIndices.sorted().map { state.candidates[it].profile }
                            onApply(chosen, true)
                        }
                    ) {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(if (isFa) "ذخیره و اتصال فوری" else "Save & Connect Now")
                    }
                }
                else -> {
                    Button(onClick = { onStartScan(deepMode, packMode) }) {
                        Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (isFa) "شروع رصد و ساخت کانفیگ" else "Start Scan & Build")
                    }
                }
            }
        },
        dismissButton = {
            if (!state.running) {
                TextButton(onClick = onDismiss) {
                    Text(if (isFa) "بستن" else "Close")
                }
            }
        }
    )
}

@Composable
private fun SmartOptionTile(
    selected: Boolean,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    val aura = LocalAuraColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) aura.primary.copy(alpha = 0.14f)
        else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
        border = BorderStroke(
            1.dp,
            if (selected) aura.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.2f)
        )
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            RadioButton(
                selected = selected,
                onClick = null,
                modifier = Modifier.size(18.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun DirectCliAndUriImportDialog(
    isFa: Boolean,
    onDismiss: () -> Unit,
    onSubmit: (rawText: String, customName: String) -> Unit
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val clipboard = LocalClipboardManager.current

    var rawInput by remember { mutableStateOf("") }
    var customName by remember { mutableStateOf("") }

    val vlessPreview = remember(rawInput) {
        val firstVless = rawInput.lines().firstOrNull { VlessWsConfig.isVlessUri(it) }
        if (firstVless != null) VlessWsConfig.parse(firstVless) else null
    }
    val livePreview = remember(rawInput, customName) {
        if (rawInput.isBlank() || vlessPreview != null) null
        else AetherCommandBuilder.importProfileText(rawInput, customName).getOrNull()
    }
    val canSubmit = livePreview != null || vlessPreview?.isSuccess == true

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (isFa) "ورود لینک (aether:// یا vless://) یا دستور CLI" else "Import URI (aether:// or vless://) or CLI",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = if (isFa) {
                        "لینک aether://، لینک vless:// یا دستور مستقیم خط فرمان را جای‌گذاری کنید:"
                    } else {
                        "Paste an aether:// URI, vless:// URI, or portable aether CLI command:"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = customName,
                    onValueChange = { customName = it },
                    singleLine = true,
                    label = {
                        Text(
                            if (isFa) "نام دلخواه (اختیاری)" else "Custom Name (Optional)",
                            style = MaterialTheme.typography.labelSmall
                        )
                    },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )

                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = rawInput,
                        onValueChange = { rawInput = it },
                        minLines = 3,
                        maxLines = 6,
                        placeholder = {
                            Text(
                                text = "aether://162.159.195.11:946?protocol=wg&scan=balanced#Warp\n" +
                                    "vless://uuid@domain:443?type=ws&security=tls&sni=...#Server",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                        },
                        textStyle = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(
                        onClick = {
                            val clip = clipboard.getText()?.text.orEmpty()
                            if (clip.isNotBlank()) rawInput = clip
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(if (isFa) "جای‌گذاری از کلیپ‌بورد" else "Paste Clipboard")
                    }

                    if (rawInput.isNotBlank()) {
                        TextButton(
                            onClick = { rawInput = "" },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Text(strings.clearLogs, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }

                if (rawInput.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (canSubmit) {
                            aura.primary.copy(alpha = 0.12f)
                        } else {
                            MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.35f)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val previewText = when {
                            vlessPreview?.isSuccess == true -> {
                                val cfg = vlessPreview.getOrThrow()
                                "✓ VLESS: ${cfg.remark} • ${cfg.shortSummary(isFa)}"
                            }
                            livePreview != null -> {
                                val gw = livePreview.effectiveGateway().ifBlank { "auto-scan" }
                                "✓ Aether: ${livePreview.name} • ${livePreview.summaryBadge()} • GW: $gw"
                            }
                            else -> strings.invalidProfileData
                        }
                        Text(
                            text = previewText,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (canSubmit) aura.primary else Color(0xFFF87171),
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                enabled = canSubmit,
                onClick = { onSubmit(rawInput, customName) }
            ) {
                Text(if (isFa) "افزودن" else "Import")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(strings.cancelAction)
            }
        }
    )
}
