package com.arena.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.model.*
import com.arena.vpn.ui.components.ArenaSectionCard
import com.arena.vpn.ui.components.ArenaStatusPill
import com.arena.vpn.ui.components.ArenaSubPageScaffold
import com.arena.vpn.ui.components.ArenaSwitchRow
import com.arena.vpn.ui.components.displayTitle
import com.arena.vpn.ui.theme.LocalAuraColors
import com.arena.vpn.vless.VlessWsConfig
import kotlinx.coroutines.delay

@Composable
fun VlessCleanScannerScreen(
    settings: GlobalSettings,
    vlessCleanScanState: VlessCleanScanState,
    syncingVlessPool: Boolean,
    onBack: () -> Unit,
    onSelectVlessConnectionMode: (VlessConnectionMode) -> Unit,
    onStartVlessCleanScan: (deepMode: Boolean) -> Unit,
    onCancelVlessCleanScan: () -> Unit,
    onApplyVlessCleanEndpoint: (endpoint: String, rttMs: Long, viaTunnel: Boolean) -> Unit,
    onClearVlessCleanEndpoint: (viaTunnel: Boolean) -> Unit,
    onSyncVlessCleanPoolNow: () -> Unit,
    onUpdateVlessScannerPrefs: (
        policy: VlessCleanScanPolicy,
        poolScope: VlessCleanPoolScope,
        multiPort: Boolean,
        customIps: String,
        cloudFeedEnabled: Boolean,
        cloudFeedUrl: String
    ) -> Unit,
    onUpdateSettings: ((Boolean, (GlobalSettings) -> GlobalSettings) -> Unit)? = null,
    onShowMessage: (String) -> Unit
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val context = LocalContext.current
    val isFa = strings.lang == AppLanguage.PERSIAN

    val activeMode = settings.effectiveVlessConnectionMode()
    val isTunnelScanMode = activeMode.hasPreVlessTunnel
    val activeUri = settings.effectiveVlessUri()
    val parsedVless = remember(activeUri) {
        if (activeUri.isBlank()) null else VlessWsConfig.parse(activeUri)
    }
    val activeSavedProf = settings.vlessSavedProfiles.firstOrNull { it.id == settings.vlessActiveProfileId }
    val currentRouteClean = settings.effectiveVlessCleanEndpointForContext(isTunnelScanMode)
    val currentRouteRtt = if (isTunnelScanMode) {
        activeSavedProf?.lastTunnelRttMs ?: 0L
    } else {
        activeSavedProf?.lastDirectRttMs ?: 0L
    }

    var customPoolDraft by remember(settings.vlessCustomCleanIps) {
        mutableStateOf(settings.vlessCustomCleanIps)
    }
    var cloudFeedUrlDraft by remember(settings.vlessCloudFeedUrl) {
        mutableStateOf(settings.vlessCloudFeedUrl)
    }
    var showAdvancedFeed by remember { mutableStateOf(false) }

    LaunchedEffect(customPoolDraft, cloudFeedUrlDraft) {
        if (customPoolDraft != settings.vlessCustomCleanIps ||
            cloudFeedUrlDraft != settings.vlessCloudFeedUrl
        ) {
            delay(320L)
            onUpdateVlessScannerPrefs(
                settings.vlessScanPolicy,
                settings.vlessScanPoolScope,
                settings.vlessScanMultiPort,
                customPoolDraft,
                settings.vlessCloudFeedEnabled,
                cloudFeedUrlDraft
            )
        }
    }

    ArenaSubPageScaffold(
        title = if (isFa) "اسکنر آی‌پی تمیز و استخر ابری VLESS" else "VLESS Clean IP Scanner & Cloud Pool",
        subtitle = if (isTunnelScanMode) {
            if (isFa) "حالت تانل (${activeMode.shortBadge}) • اسکن واقعی از دل تانل"
            else "Tunnel Context (${activeMode.shortBadge}) • Scans inside tunnel"
        } else {
            if (isFa) "حالت مستقیم • اسکن کمترین پینگ روی اپراتور فعلی"
            else "Direct Context • Lowest-RTT scan on active carrier"
        },
        onBack = onBack,
        accentColor = aura.primary
    ) {
        // 1. Active Config & Applied Clean Endpoint Summary
        ArenaSectionCard(
            title = if (isFa) "کانفیگ هدف و مسیر اسکن" else "Target Config & Scan Context",
            icon = Icons.Rounded.RocketLaunch,
            trailingHeader = {
                ArenaStatusPill(
                    text = activeMode.shortBadge,
                    color = aura.primary
                )
            }
        ) {
            if (parsedVless == null || parsedVless.isFailure) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = if (isFa) {
                            "ابتدا یک کانفیگ vless:// معتبر در بخش پروفایل‌ها وارد یا انتخاب کنید تا اسکنر آی‌پی تمیز روی SNI و مسیر WebSocket واقعی سرور شما تست بگیرد."
                        } else {
                            "Add or select a valid vless:// config in Profiles first so the scanner can verify real TLS SNI + WebSocket handshakes against your server."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            } else {
                val cfg = parsedVless.getOrThrow()
                Text(
                    text = "✓ ${cfg.remark} • ${cfg.shortSummary(isFa)}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = aura.connectedGlow
                )
                Text(
                    text = "SNI: ${cfg.effectiveSni().ifBlank { cfg.serverAddress }} • Path: ${cfg.wsPath}",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            // Quick Topology Context Selector
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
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

            if (currentRouteClean.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = aura.connectedGlow.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, aura.connectedGlow.copy(alpha = 0.36f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isFa) {
                                    if (isTunnelScanMode) "آی‌پی تمیز فعال داخل تانل" else "آی‌پی تمیز فعال مستقیم"
                                } else {
                                    if (isTunnelScanMode) "Active Tunnel Clean IP" else "Active Direct Clean IP"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = currentRouteClean + if (currentRouteRtt > 0L) " (${currentRouteRtt} ms)" else "",
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = aura.connectedGlow
                            )
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            IconButton(
                                onClick = {
                                    val rewritten = VlessWsConfig.rewriteUriWithCleanEndpoint(
                                        rawUri = activeUri,
                                        cleanEndpoint = currentRouteClean,
                                        remarkSuffix = if (isTunnelScanMode) "[Tunnel-Clean]" else "[Clean]"
                                    )
                                    rewritten.onSuccess { outUri ->
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                        cm?.setPrimaryClip(ClipData.newPlainText("VLESS Clean URI", outUri))
                                        onShowMessage(
                                            if (isFa) "لینک vless:// با آی‌پی تمیز ($currentRouteClean) کپی شد ✓"
                                            else "Copied rewritten vless:// link ($currentRouteClean) ✓"
                                        )
                                    }.onFailure { err ->
                                        onShowMessage(err.message ?: "Invalid URI")
                                    }
                                }
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "Copy Clean URI",
                                    tint = aura.connectedGlow,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            IconButton(
                                onClick = { onClearVlessCleanEndpoint(isTunnelScanMode) }
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = "Clear Clean IP",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        // 2. Scanner Launchpad & Live Ranked Results
        ArenaSectionCard(
            title = if (isFa) "اجرای اسکن زنده و نتایج رتبه‌بندی‌شده" else "Live Scanner & Ranked Endpoints",
            icon = Icons.Rounded.Radar,
            subtitle = if (isFa) {
                "تست موازی دوگانه (استخر ابری ProxyIP + فالبک خودکار استخر داخلی Anycast) با بررسی واقعی TLS و WebSocket"
            } else {
                "Dual-wave concurrent TLS + WebSocket verification across Cloud ProxyIPs & Internal Anycast fallback"
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (vlessCleanScanState.running) {
                    Button(
                        onClick = onCancelVlessCleanScan,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.StopCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (isFa) "توقف اسکن در حال اجرا" else "Stop Running Scan",
                            fontWeight = FontWeight.Bold
                        )
                    }
                } else {
                    Button(
                        onClick = { onStartVlessCleanScan(false) },
                        enabled = parsedVless?.isSuccess == true,
                        colors = ButtonDefaults.buttonColors(containerColor = aura.primary),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            Icons.Rounded.FlashOn,
                            contentDescription = null,
                            tint = Color.Black,
                            modifier = Modifier.size(17.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (isFa) "اسکن سریع" else "Quick Scan",
                            color = Color.Black,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    FilledTonalButton(
                        onClick = { onStartVlessCleanScan(true) },
                        enabled = parsedVless?.isSuccess == true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.TravelExplore, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (isFa) "اسکن عمیق حرفه‌ای" else "Deep Pro Scan",
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            if (vlessCleanScanState.usedInternalFallback) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = aura.primary.copy(alpha = 0.12f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = if (isFa) {
                            "🛡️ نودهای فید ابری روی این مسیر پاسخگو نبودند — اسکنر به صورت خودکار وارد موج دوم (استخر داخلی Anycast) شد ✓"
                        } else {
                            "🛡️ Cloud ProxyIPs unreachable on this route — automatically switched to Internal Anycast Pool ✓"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = aura.primary,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            if (vlessCleanScanState.running) {
                val frac = if (vlessCleanScanState.totalCount > 0) {
                    (vlessCleanScanState.scannedCount.toFloat() / vlessCleanScanState.totalCount.toFloat())
                        .coerceIn(0f, 1f)
                } else 0f
                if (vlessCleanScanState.totalCount > 0) {
                    LinearProgressIndicator(
                        progress = { frac },
                        modifier = Modifier.fillMaxWidth(),
                        color = aura.primary
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = aura.primary
                    )
                }
                Text(
                    text = if (isFa) {
                        val bestPart = if (vlessCleanScanState.bestEndpoint.isNotEmpty()) {
                            " • بهترین: ${vlessCleanScanState.bestEndpoint} (${vlessCleanScanState.bestRttMs}ms)"
                        } else ""
                        "${vlessCleanScanState.routeLabel} • ${vlessCleanScanState.scannedCount}/${vlessCleanScanState.totalCount} تست شد (${vlessCleanScanState.passedCount} سالم)$bestPart"
                    } else {
                        val bestPart = if (vlessCleanScanState.bestEndpoint.isNotEmpty()) {
                            " • Best: ${vlessCleanScanState.bestEndpoint} (${vlessCleanScanState.bestRttMs}ms)"
                        } else ""
                        "${vlessCleanScanState.routeLabel} • ${vlessCleanScanState.scannedCount}/${vlessCleanScanState.totalCount} (${vlessCleanScanState.passedCount} clean)$bestPart"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else if (vlessCleanScanState.error.isNotEmpty() && vlessCleanScanState.error != "cancelled") {
                Text(
                    text = "⚠ ${vlessCleanScanState.error}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }

            if (vlessCleanScanState.hits.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.18f))
                Text(
                    text = if (isFa) "روی هر آی‌پی بزنید تا بلافاصله جایگذاری شود:" else "Tap any verified endpoint to apply immediately:",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    vlessCleanScanState.hits.take(10).forEachIndexed { idx, hit ->
                        val isApplied = hit.endpoint.equals(currentRouteClean, ignoreCase = true)
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (isApplied) {
                                aura.connectedGlow.copy(alpha = 0.14f)
                            } else {
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.36f)
                            },
                            border = BorderStroke(
                                width = 1.dp,
                                color = if (isApplied) aura.connectedGlow.copy(alpha = 0.45f) else Color.Transparent
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable {
                                    onApplyVlessCleanEndpoint(hit.endpoint, hit.vlessRttMs, hit.viaTunnel)
                                    onShowMessage(
                                        if (isFa) "آی‌پی تمیز ${hit.endpoint} اعمال شد ✓"
                                        else "Applied clean endpoint ${hit.endpoint} ✓"
                                    )
                                }
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        text = "#${idx + 1}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = if (idx == 0) aura.connectedGlow else aura.primary
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = hit.endpoint,
                                            style = MaterialTheme.typography.bodySmall,
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "${hit.providerTag} • TLS ${hit.tcpTlsMs}ms" +
                                                if (hit.jitterMs > 0L) " • Jitter ±${hit.jitterMs}ms" else "",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                                ArenaStatusPill(
                                    text = if (isApplied) "✓ ${hit.vlessRttMs} ms" else "${hit.vlessRttMs} ms",
                                    color = if (isApplied) aura.connectedGlow else aura.primary
                                )
                            }
                        }
                    }
                }
            }
        }

        // 3. Self-Updating 6h Cloud Pool & Scanner Policy Card
        val poolCount = settings.vlessPoolCachedCount.coerceAtLeast(18)
        val totalFeed = settings.vlessPoolTotalSourceCount
        val poolAgeMin = if (settings.vlessPoolUpdatedAtEpochMs > 0L) {
            ((System.currentTimeMillis() - settings.vlessPoolUpdatedAtEpochMs) / 60_000L).coerceAtLeast(0L)
        } else -1L
        val poolAgeLabel = when {
            poolAgeMin < 0L -> if (isFa) "استخر پیش‌فرض آماده" else "Built-in seed ready"
            poolAgeMin < 1L -> if (isFa) "همین الان بروز شد" else "Synced just now"
            poolAgeMin < 60L -> if (isFa) "$poolAgeMin دقیقه پیش" else "${poolAgeMin}m ago"
            else -> {
                val hrs = poolAgeMin / 60L
                if (isFa) "$hrs ساعت پیش" else "${hrs}h ago"
            }
        }

        ArenaSectionCard(
            title = if (isFa) "استخر ابری خودبروزشونده (۶ ساعته) و سیاست اسکن" else "6h Self-Updating Cloud Pool & Policy",
            icon = Icons.Rounded.CloudSync,
            trailingHeader = {
                OutlinedButton(
                    onClick = onSyncVlessCleanPoolNow,
                    enabled = !syncingVlessPool,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    if (syncingVlessPool) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = aura.primary
                        )
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                    }
                    Spacer(modifier = Modifier.width(5.dp))
                    Text(
                        text = if (isFa) "بروزرسانی" else "Sync Now",
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            }
        ) {
            val directScanAge = settings.lastVlessScanEpochMsForContext(viaPreTunnel = false).takeIf { it > 0L }?.let { ts ->
                val m = ((System.currentTimeMillis() - ts).coerceAtLeast(0L)) / 60_000L
                if (m < 1L) (if (isFa) "همین الان" else "just now") else if (m < 60L) "${m}m" else "${m / 60L}h"
            }
            val tunnelScanAge = settings.lastVlessScanEpochMsForContext(viaPreTunnel = true).takeIf { it > 0L }?.let { ts ->
                val m = ((System.currentTimeMillis() - ts).coerceAtLeast(0L)) / 60_000L
                if (m < 1L) (if (isFa) "همین الان" else "just now") else if (m < 60L) "${m}m" else "${m / 60L}h"
            }

            Text(
                text = if (isFa) {
                    val srcPart = if (totalFeed > poolCount) " از $totalFeed نود فید ابری" else ""
                    "$poolCount نود منتخب در حافظه محلی$srcPart • آخرین همگام‌سازی: $poolAgeLabel"
                } else {
                    val srcPart = if (totalFeed > poolCount) " of $totalFeed feed nodes" else ""
                    "$poolCount curated nodes cached$srcPart • Last sync: $poolAgeLabel"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (directScanAge != null || tunnelScanAge != null) {
                Text(
                    text = buildList {
                        directScanAge?.let { add(if (isFa) "اسکن مستقیم: $it" else "Last Direct Scan: $it") }
                        tunnelScanAge?.let { add(if (isFa) "اسکن تانل: $it" else "Last Tunnel Scan: $it") }
                    }.joinToString("  •  "),
                    style = MaterialTheme.typography.labelSmall,
                    color = aura.primary
                )
            }

            Text(
                text = if (isFa) "سیاست اسکن خودکار هنگام اتصال:" else "Auto-Scan Policy on Connect:",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = if (isFa)
                    "خودکار: ابتدا کش و مقصدهای کانفیگ با همان زنجیره بررسی می‌شوند؛ اسکن IP فقط در صورت نیاز انجام می‌شود. SNI و Host مستقل‌اند، اما باید با گواهی و مسیریابی سرور سازگار باشند؛ SNI دلخواه جای مقصد قابل‌دسترسی را نمی‌گیرد."
                else "Smart Auto verifies cached and profile destinations through the selected chain first; IP scanning is a fallback. SNI and Host are independent but must match certificate and server routing requirements; an arbitrary SNI cannot replace a reachable destination.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    VlessCleanScanPolicy.SMART_AUTO to (if (isFa) "⚡ خودکار (کش، دامنه، سپس اسکن)" else "⚡ Smart Auto"),
                    VlessCleanScanPolicy.ALWAYS_FRESH to (if (isFa) "🔄 اسکن تازه در هر اتصال" else "🔄 Scan Every Connect"),
                    VlessCleanScanPolicy.MANUAL_ONLY to (if (isFa) "✋ فقط دستی" else "✋ Manual Only")
                ).forEach { (pol, polTitle) ->
                    FilterChip(
                        selected = settings.vlessScanPolicy == pol,
                        onClick = {
                            onUpdateVlessScannerPrefs(
                                pol,
                                settings.vlessScanPoolScope,
                                settings.vlessScanMultiPort,
                                customPoolDraft,
                                settings.vlessCloudFeedEnabled,
                                cloudFeedUrlDraft
                            )
                        },
                        label = { Text(polTitle, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    VlessCleanPoolScope.MULTI_CDN_PRO to (if (isFa) "🌐 همه CDNها (CF + Fastly + GCore)" else "🌐 All CDNs Pro"),
                    VlessCleanPoolScope.CLOUDFLARE_FAST to (if (isFa) "☁️ تمرکز ویژه Cloudflare" else "☁️ Cloudflare Fast")
                ).forEach { (sc, scLabel) ->
                    FilterChip(
                        selected = settings.vlessScanPoolScope == sc,
                        onClick = {
                            onUpdateVlessScannerPrefs(
                                settings.vlessScanPolicy,
                                sc,
                                settings.vlessScanMultiPort,
                                customPoolDraft,
                                settings.vlessCloudFeedEnabled,
                                cloudFeedUrlDraft
                            )
                        },
                        label = { Text(scLabel, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            ArenaSwitchRow(
                title = if (isFa) "فید خودکار گیت‌هاب + همگام‌سازی استخر داخلی" else "Auto 6h Cloud ProxyIP Feed + Internal Pool Sync",
                subtitle = if (isFa) {
                    "در صورت عدم دسترس‌پذیری فید یا مسدود بودن نودهای ابری، استخر داخلی Anycast بدون وقفه جایگزین می‌شود"
                } else {
                    "Automatically falls back to built-in Anycast pool if cloud feed is unreachable or blocked"
                },
                checked = settings.vlessCloudFeedEnabled,
                onCheckedChange = { enabled ->
                    onUpdateVlessScannerPrefs(
                        settings.vlessScanPolicy,
                        settings.vlessScanPoolScope,
                        settings.vlessScanMultiPort,
                        customPoolDraft,
                        enabled,
                        cloudFeedUrlDraft
                    )
                }
            )

            ArenaSwitchRow(
                title = if (isFa) "تست مولتی‌پورت کلودفلر (443 / 2053 / 2083 / 8443)" else "Multi-Port TLS Sweep (443 / 2053 / 2083 / 8443)",
                checked = settings.vlessScanMultiPort,
                onCheckedChange = { mp ->
                    onUpdateVlessScannerPrefs(
                        settings.vlessScanPolicy,
                        settings.vlessScanPoolScope,
                        mp,
                        customPoolDraft,
                        settings.vlessCloudFeedEnabled,
                        cloudFeedUrlDraft
                    )
                }
            )

            if (onUpdateSettings != null) {
                val isV6Pinned = settings.vlessIpv6Pin != AutoSenseToggleMode.AUTO
                ArenaSwitchRow(
                    title = if (isFa) {
                        "اولویت IPv6 و رنج‌های کلودفلر" +
                            if (isV6Pinned) " (تنظیم دستی)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                    } else {
                        "IPv6 AAAA & Cloudflare IPv6 Anycast Scan" +
                            if (isV6Pinned) " (Manual Pin)" else if (settings.smartNetworkSenseEnabled) " (Auto-Sense)" else ""
                    },
                    subtitle = if (isFa) {
                        "در حالت Auto-Sense به صورت خودکار بر اساس سلامت واقعی IPv6 خط تنظیم می‌شود؛ تغییر دستی این دکمه فقط همین گزینه را قفل می‌کند"
                    } else {
                        "Auto-managed by Smart Network Sense unless manually pinned here"
                    },
                    checked = settings.vlessPreferIpv6,
                    onCheckedChange = { v ->
                        val pin = if (v) AutoSenseToggleMode.FORCE_ON else AutoSenseToggleMode.FORCE_OFF
                        onUpdateSettings(false) { it.copy(vlessPreferIpv6 = v, vlessIpv6Pin = pin) }
                    }
                )
                if (isV6Pinned && settings.smartNetworkSenseEnabled) {
                    TextButton(
                        onClick = { onUpdateSettings(false) { it.copy(vlessIpv6Pin = AutoSenseToggleMode.AUTO) } },
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
                    ) {
                        Icon(Icons.Rounded.Autorenew, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(
                            text = if (isFa) "سپردن دوباره IPv6 به سنجش هوشمند (Auto-Sense)" else "Return IPv6 to Smart Network Sense (Auto)",
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                }
            }

            TextButton(
                onClick = { showAdvancedFeed = !showAdvancedFeed },
                contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
            ) {
                Icon(
                    imageVector = if (showAdvancedFeed) Icons.Rounded.ExpandLess else Icons.Rounded.Tune,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = if (isFa) "آدرس سفارشی فید ابری و رنج‌های CIDR دلخواه" else "Custom Cloud Feed URL & Custom CIDRs",
                    style = MaterialTheme.typography.labelMedium
                )
            }

            AnimatedVisibility(visible = showAdvancedFeed) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (settings.vlessCloudFeedEnabled) {
                        OutlinedTextField(
                            value = cloudFeedUrlDraft,
                            onValueChange = { cloudFeedUrlDraft = it },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            label = {
                                Text(
                                    if (isFa) "آدرس فید CSV آی‌پی تمیز (۶ ساعته)" else "6h Clean IP CSV Feed URL",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        )
                    }
                    OutlinedTextField(
                        value = customPoolDraft,
                        onValueChange = { customPoolDraft = it },
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 3,
                        shape = RoundedCornerShape(12.dp),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        label = {
                            Text(
                                if (isFa) "رنج CIDR یا IP:Port اختصاصی (اختیاری)" else "Custom CIDR / IP:Port List (optional)",
                                style = MaterialTheme.typography.labelSmall
                            )
                        },
                        placeholder = {
                            Text(
                                "104.18.22.0/24, [2606:4700::6810:85e5]:443, 104.18.2.161:2053",
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    )
                }
            }
        }

        if (onUpdateSettings != null) {
            ArenaSectionCard(
                title = if (isFa) "شتاب‌دهنده ۰-RTT و مبهم‌ساز ضد-DPI (بدون تغییر سرور)" else "0-RTT Acceleration & Anti-DPI Obfuscation",
                icon = Icons.Rounded.Bolt
            ) {
                ArenaSwitchRow(
                    title = if (isFa) "استخر دوحالته کانال‌های گرم 0-RTT" else "Adaptive 0-RTT Warm Socket Pool",
                    subtitle = if (isFa) {
                        "آماده نگه‌داشتن لوله‌های TLS/WS برای شروع آنی جریان (توقف خودکار در حالت صفحه خاموش)"
                    } else {
                        "Keeps pre-warmed TLS/WS pipes hot for instant 0ms dispatch (pauses automatically when screen is off)"
                    },
                    checked = settings.vlessWarmPoolEnabled,
                    onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessWarmPoolEnabled = v) } }
                )
                ArenaSwitchRow(
                    title = if (isFa) "پدینگ هدر و برش تصادفی فریم‌های اولیه (ObfsParams)" else "Upgrade Padding & First-Burst Frame Slicing",
                    subtitle = if (isFa) {
                        "تغییر تصادفی اندازه رکورد HTTP 101 و فریم‌های ابتدایی برای حذف اثرانگشت سایز پکت بدون افت سرعت"
                    } else {
                        "Randomizes HTTP 101 record sizes and initial burst frames with zero throughput penalty"
                    },
                    checked = settings.vlessWsObfsPaddingEnabled,
                    onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessWsObfsPaddingEnabled = v) } }
                )
                ArenaSwitchRow(
                    title = if (isFa) "دیالر مسابقه‌ای پله‌ای (Staggered Happy-Eyeballs)" else "Staggered Happy-Eyeballs Race Dialer",
                    subtitle = if (isFa) {
                        "استارت موازی کاندیدای تمیز دوم در صورت مکث هندشیک کاندیدای اول"
                    } else {
                        "Starts backup clean candidate in parallel if the primary handshake stalls"
                    },
                    checked = settings.vlessStaggeredRaceEnabled,
                    onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessStaggeredRaceEnabled = v) } }
                )
                ArenaSwitchRow(
                    title = if (isFa) "UDP پایدار نسخه ۲ (آزمایشی)" else "Persistent UDP v2 (Experimental)",
                    subtitle = if (isFa) {
                        "استفاده مجدد از WebSocket برای DNS و UDP چندبسته‌ای؛ پیش‌فرض خاموش و دارای سقف اتصال و پاک‌سازی خودکار"
                    } else {
                        "Reuses bounded full-duplex WebSockets for DNS/games; off by default, with idle cleanup"
                    },
                    checked = settings.vlessPersistentUdpEnabled,
                    onCheckedChange = { v -> onUpdateSettings(false) { it.copy(vlessPersistentUdpEnabled = v) } }
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}
