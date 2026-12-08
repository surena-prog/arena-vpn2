package com.arena.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.view.HapticFeedbackConstants
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.model.*
import com.arena.vpn.service.SmartNetworkSense
import com.arena.vpn.ui.components.ArenaStatusDotPill
import com.arena.vpn.ui.components.ArenaStatusPill
import com.arena.vpn.ui.components.ArenaStepPath
import com.arena.vpn.ui.components.ArenaSwitchRow
import com.arena.vpn.ui.components.ObsidianHaloCore
import com.arena.vpn.ui.components.TrafficSparkline
import com.arena.vpn.ui.components.displaySubtitle
import com.arena.vpn.ui.components.displayTitle
import com.arena.vpn.ui.components.hopSteps
import com.arena.vpn.ui.theme.LocalAuraColors
import com.arena.vpn.util.FormatUtils
import com.arena.vpn.vless.VlessWsConfig

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OrbitalHomeScreen(
    activeProfile: ArenaProfile,
    allAetherProfiles: List<ArenaProfile>,
    settings: GlobalSettings,
    telemetry: RuntimeTelemetry,
    currentSenseSnapshot: NetworkSenseSnapshot? = null,
    downHistory: List<Long>,
    upHistory: List<Long>,
    probingExit: Boolean,
    testingLeaks: Boolean = false,
    diagnosingNetwork: Boolean,
    needsReconnect: Boolean,
    privateDnsHost: String = "",
    vlessCleanScanState: VlessCleanScanState = VlessCleanScanState(),
    onToggleConnection: () -> Unit,
    onReconnect: () -> Unit,
    onSelectEngineMode: (CoreEngineMode) -> Unit,
    onSelectAetherProfile: (String) -> Unit,
    onSelectShroudlyStrategy: (ShroudlyStrategyPreset) -> Unit,
    onSelectShroudlyChainMode: (ShroudlyChainMode) -> Unit,
    onSelectShroudlyPsiphonRegion: (String) -> Unit,
    onSelectShroudlyGephRegion: (String) -> Unit = {},
    onSelectShroudlyDetourHelper: (ShroudlyDetourHelper) -> Unit = {},
    onChainShroudlyExitNow: () -> Unit,
    onSwitchToAetherNow: () -> Unit,
    onToggleAutoPilot: (Boolean) -> Unit,
    onDiagnoseNetwork: () -> Unit,
    onQuickSelectProtocol: (AetherProtocol) -> Unit,
    onToggleVpnMode: () -> Unit,
    onToggleLanguage: () -> Unit,
    onProbeExit: () -> Unit,
    onRunLeakTest: () -> Unit = {},
    onOpenProfilesTab: (openVlessSegment: Boolean) -> Unit,
    onOpenVlessCleanScanner: () -> Unit,
    onOpenShroudlySubPage: () -> Unit,
    onOpenLeakSubPage: () -> Unit,
    onOpenSmartSenseSubPage: () -> Unit = {},
    onOpenPrivateDnsSettings: () -> Unit = {},
    onEditActiveProfile: () -> Unit,
    onSelectVlessConnectionMode: (VlessConnectionMode) -> Unit = {},
    onSelectSavedVlessProfile: (String) -> Unit = {},
    onImportVlessUri: (String) -> Result<VlessWsConfig> = { VlessWsConfig.parse(it) },
    onUpdateVlessHopAndFallback: (hop: VlessAetherHop, autoFallback: Boolean) -> Unit = { _, _ -> },
    onToggleWatchdog: () -> Unit = {},
    onShowMessage: (String) -> Unit = {}
) {
    val strings = LocalArenaStrings.current
    val aura = LocalAuraColors.current
    val view = LocalView.current
    val context = LocalContext.current
    val isFa = strings.lang == AppLanguage.PERSIAN
    val isVlessMode = settings.isVlessEngineSelected()
    val isShroudlyMode = !isVlessMode && settings.engineMode == CoreEngineMode.SHROUDLY_DIRECT
    val isConnected = telemetry.phase == TunnelPhase.CONNECTED
    val isConnecting = telemetry.phase.isConnectingPhase

    var showQuickSwitchSheet by remember { mutableStateOf(false) }

    val ambientColor by animateColorAsState(
        targetValue = when {
            isConnected -> aura.connectedGlow
            isConnecting -> aura.connectingGlow
            telemetry.phase == TunnelPhase.ERROR -> aura.errorGlow
            else -> aura.primary
        },
        animationSpec = tween(550),
        label = "obsidianAmbientBackdrop"
    )

    val vlessMode = settings.effectiveVlessConnectionMode()
    val parsedActiveVless = remember(settings.effectiveVlessUri()) {
        val u = settings.effectiveVlessUri()
        if (u.isBlank()) null else VlessWsConfig.parse(u).getOrNull()
    }
    val activeCleanIp = settings.effectiveVlessCleanEndpointForContext(vlessMode.hasPreVlessTunnel)

    val dockTitle = when {
        isVlessMode -> parsedActiveVless?.remark ?: (if (isFa) "انتخاب یا افزودن سرور VLESS" else "Select or Import VLESS")
        isShroudlyMode -> if (isFa) "سپر ضد-DPI هسته Shroudly" else "Shroudly Anti-DPI Shield"
        else -> activeProfile.name.ifBlank { "Arena Auto" }
    }

    val activeHopSteps = remember(
        isVlessMode,
        isShroudlyMode,
        vlessMode,
        settings.shroudlyChainMode,
        activeProfile.name,
        activeProfile.protocol,
        activeProfile.gephChainMode,
        activeProfile.useShroudlyFrontEnd
    ) {
        when {
            isVlessMode -> vlessMode.hopSteps()
            isShroudlyMode -> settings.shroudlyChainMode.hopSteps(activeProfile.name)
            else -> buildList {
                if (activeProfile.useShroudlyFrontEnd) add("Shroudly")
                when {
                    activeProfile.protocol == AetherProtocol.GEPH_ONLY -> add("Geph5")
                    activeProfile.gephChainMode == GephChainMode.REVERSE_OUTSIDE_TUNNEL -> {
                        add("Geph5")
                        add(activeProfile.protocol.badge)
                    }
                    activeProfile.gephChainMode == GephChainMode.CHAIN_INSIDE_TUNNEL -> {
                        add(activeProfile.protocol.badge)
                        add("Geph5")
                    }
                    else -> add(activeProfile.protocol.badge)
                }
            }
        }
    }

    val statusPhaseTitle = when (telemetry.phase) {
        TunnelPhase.CONNECTED -> if (isFa) "متصل و ایمن" else "Protected"
        TunnelPhase.SCANNING -> strings.statusScanning
        TunnelPhase.STARTING -> strings.statusStarting
        TunnelPhase.REGISTERING -> strings.statusRegistering
        TunnelPhase.BOOTSTRAPPING_TOR -> strings.statusBootstrappingTor
        TunnelPhase.STARTING_PSIPHON -> strings.statusStartingPsiphon
        TunnelPhase.SOLVING_GEPH_POW -> strings.statusSolvingGephPow
        TunnelPhase.STARTING_GEPH -> strings.statusStartingGeph
        TunnelPhase.VERIFYING -> strings.statusVerifying
        TunnelPhase.RECONNECTING -> strings.statusReconnecting
        TunnelPhase.DISCONNECTING -> strings.statusDisconnecting
        TunnelPhase.ERROR -> strings.statusError
        TunnelPhase.DISCONNECTED -> if (isFa) "آماده اتصال" else "Ready to connect"
    }

    val underButtonTitle = when {
        telemetry.phase == TunnelPhase.ERROR -> strings.statusError
        vlessCleanScanState.running && isVlessMode ->
            if (isFa) "اسکن آی‌پی تمیز (${vlessCleanScanState.scannedCount}/${vlessCleanScanState.totalCount})..."
            else "Clean IP Scan (${vlessCleanScanState.scannedCount}/${vlessCleanScanState.totalCount})..."
        isConnecting && telemetry.autoPilotStageLabel.isNotBlank() -> telemetry.autoPilotStageLabel
        isConnecting -> statusPhaseTitle
        isConnected -> if (isFa) "متصل و ایمن" else "Protected & Encrypted"
        else -> if (isFa) "آماده اتصال — دکمه را لمس کنید" else "Ready — Tap button to connect"
    }

    val underButtonTitleColor = when {
        telemetry.phase == TunnelPhase.ERROR -> aura.errorGlow
        isConnecting -> aura.connectingGlow
        isConnected -> aura.connectedGlow
        else -> MaterialTheme.colorScheme.onBackground
    }

    val statusCardBorderColor by animateColorAsState(
        targetValue = when {
            isConnected -> aura.connectedGlow.copy(alpha = 0.34f)
            isConnecting -> aura.connectingGlow.copy(alpha = 0.36f)
            telemetry.phase == TunnelPhase.ERROR -> aura.errorGlow.copy(alpha = 0.42f)
            else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)
        },
        animationSpec = tween(380),
        label = "statusPodBorder"
    )

    val statusCardGlowTint by animateColorAsState(
        targetValue = when {
            isConnected -> aura.connectedGlow.copy(alpha = 0.10f)
            isConnecting -> aura.connectingGlow.copy(alpha = 0.10f)
            telemetry.phase == TunnelPhase.ERROR -> aura.errorGlow.copy(alpha = 0.11f)
            else -> aura.primary.copy(alpha = 0.05f)
        },
        animationSpec = tween(380),
        label = "statusPodGlowTint"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .drawBehind {
                // Primary cosmic aura nebula behind the core
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            ambientColor.copy(alpha = if (isConnected) 0.22f else 0.17f),
                            aura.secondary.copy(alpha = 0.06f),
                            Color.Transparent
                        ),
                        center = Offset(size.width * 0.50f, size.height * 0.23f),
                        radius = size.maxDimension * 0.64f
                    ),
                    radius = size.maxDimension * 0.64f,
                    center = Offset(size.width * 0.50f, size.height * 0.23f)
                )
                // Secondary warm nebula glow behind dock & telemetry
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            aura.secondary.copy(alpha = 0.09f),
                            Color.Transparent
                        ),
                        center = Offset(size.width * 0.86f, size.height * 0.68f),
                        radius = size.maxDimension * 0.46f
                    ),
                    radius = size.maxDimension * 0.46f,
                    center = Offset(size.width * 0.86f, size.height * 0.68f)
                )
            }
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Minimal Obsidian Halo v2 Header (Brand + Status Pill | Geo/Engine Pill + Compact EN/فا Toggle)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 2.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp),
                modifier = Modifier.weight(1f, fill = false)
            ) {
                Text(
                    text = "Arena",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground
                )
                ArenaStatusDotPill(
                    text = statusPhaseTitle,
                    dotColor = when {
                        isConnected -> aura.connectedGlow
                        isConnecting -> aura.connectingGlow
                        telemetry.phase == TunnelPhase.ERROR -> aura.errorGlow
                        else -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)
                    },
                    isHighlighted = isConnected || isConnecting || telemetry.phase == TunnelPhase.ERROR,
                    pulsing = isConnecting
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                val hasExitGeo = isConnected && (telemetry.exitCountry.isNotBlank() || telemetry.exitColo.isNotBlank())
                val trailingBadgeText = if (hasExitGeo) {
                    val flag = FormatUtils.countryFlag(telemetry.exitCountry)
                    val code = telemetry.exitColo.ifBlank { telemetry.exitCountry }
                    "$flag $code ▾".trim()
                } else {
                    when {
                        isVlessMode -> "VLESS ▾"
                        isShroudlyMode -> "Shroudly ▾"
                        else -> "Aether ▾"
                    }
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(9.dp))
                        .clickable { showQuickSwitchSheet = true }
                ) {
                    ArenaStatusPill(
                        text = trailingBadgeText,
                        color = if (hasExitGeo) aura.connectedGlow else aura.primary
                    )
                }

                // Compact top-bar EN / فا language toggle button
                Surface(
                    shape = RoundedCornerShape(9.dp),
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)),
                    modifier = Modifier
                        .height(26.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .clickable {
                            if (settings.hapticsEnabled) {
                                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                            }
                            onToggleLanguage()
                        }
                ) {
                    Box(
                        modifier = Modifier.padding(horizontal = 8.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (isFa) "EN" else "فا",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // 2. Contextual Smart Banners (0dp height unless actively needed)
        AnimatedVisibility(visible = needsReconnect && telemetry.phase.isActiveOrTransitioning) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = aura.connectingGlow.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, aura.connectingGlow.copy(alpha = 0.38f)),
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
                        text = strings.applyReconnectHint,
                        style = MaterialTheme.typography.labelMedium,
                        color = aura.connectingGlow,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onReconnect) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(strings.reconnectNow, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        AnimatedVisibility(visible = privateDnsHost.isNotBlank() && isShroudlyMode) {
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
                        text = if (isFa) "تداخل Private DNS سیستم ($privateDnsHost) با DoH" else "Private DNS ($privateDnsHost) conflicts with DoH",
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

        AnimatedVisibility(
            visible = isShroudlyMode &&
                settings.shroudlyChainMode == ShroudlyChainMode.DIRECT &&
                telemetry.shroudlyIpBlockService.isNotBlank() &&
                isConnected
        ) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = aura.connectingGlow.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, aura.connectingGlow.copy(alpha = 0.42f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isFa) {
                                "مسدودیت IP شناسایی شد (${telemetry.shroudlyIpBlockService})"
                            } else {
                                "IP Block Detected (${telemetry.shroudlyIpBlockService})"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = aura.connectingGlow
                        )
                        if (telemetry.shroudlyIpBlockEndpoint.isNotBlank()) {
                            Text(
                                text = telemetry.shroudlyIpBlockEndpoint,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(onClick = onChainShroudlyExitNow) {
                            Text(if (isFa) "زنجیره IP" else "+ Relay", fontWeight = FontWeight.Bold)
                        }
                        TextButton(onClick = onSwitchToAetherNow) {
                            Text("Aether")
                        }
                    }
                }
            }
        }

        // 3. Obsidian Halo v2 Living Animated Connect Button (Pure Emblem Inside — Zero Inner Text)
        Spacer(modifier = Modifier.height(2.dp))
        ObsidianHaloCore(
            phase = telemetry.phase,
            orbStyle = settings.orbStyle,
            onToggle = {
                if (settings.hapticsEnabled) {
                    view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                }
                onToggleConnection()
            }
        )

        // Unified Framed Glass Status & Session Pod (Model 1: Headline + Bordered Timer & IP Chips)
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
            border = BorderStroke(1.dp, statusCardBorderColor),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.verticalGradient(
                            colors = listOf(
                                statusCardGlowTint,
                                Color.Transparent
                            )
                        )
                    )
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                // Top Row: Live Status Dot + Crisp Status Headline
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    val dotTint = when {
                        telemetry.phase == TunnelPhase.ERROR -> aura.errorGlow
                        isConnecting -> aura.connectingGlow
                        isConnected -> aura.connectedGlow
                        else -> aura.primary
                    }
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(dotTint)
                    )
                    Text(
                        text = underButtonTitle,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Bold,
                        color = underButtonTitleColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        textAlign = TextAlign.Center
                    )
                }

                // Bottom Row: Bordered Session Pills (Timer + Exit IP when Connected, or Stage/Error Pill)
                when {
                    telemetry.phase == TunnelPhase.ERROR && telemetry.lastError.isNotBlank() -> {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = aura.errorGlow.copy(alpha = 0.10f),
                            border = BorderStroke(1.dp, aura.errorGlow.copy(alpha = 0.28f))
                        ) {
                            Text(
                                text = humanizeTunnelError(telemetry.lastError, isFa),
                                style = MaterialTheme.typography.labelSmall,
                                color = aura.errorGlow.copy(alpha = 0.95f),
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                            )
                        }
                    }

                    isConnected -> {
                        val uptimeStr = FormatUtils.formatDuration(telemetry.uptimeSecs)
                        val copyableIp = telemetry.exitIp.ifBlank {
                            if (isVlessMode && activeCleanIp.isNotBlank()) activeCleanIp else ""
                        }
                        val flag = if (telemetry.exitCountry.length == 2) {
                            "${FormatUtils.countryFlag(telemetry.exitCountry)} "
                        } else {
                            "🌐 "
                        }
                        val coloSuffix = telemetry.exitColo.takeIf { it.isNotBlank() }?.let { " • $it" }.orEmpty()
                        val ipDisplay = "$flag${copyableIp.ifBlank { dockTitle }}$coloSuffix".trim()

                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                // Bordered Session Timer Badge
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = aura.connectedGlow.copy(alpha = 0.11f),
                                    border = BorderStroke(1.dp, aura.connectedGlow.copy(alpha = 0.30f))
                                ) {
                                    Text(
                                        text = "⏱ $uptimeStr",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = aura.connectedGlow,
                                        maxLines = 1,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                    )
                                }

                                // Bordered Exit IP Badge (Tappable to copy Exit IP)
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = aura.primary.copy(alpha = 0.09f),
                                    border = BorderStroke(1.dp, aura.primary.copy(alpha = 0.26f)),
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable(enabled = copyableIp.isNotBlank()) {
                                            if (settings.hapticsEnabled) {
                                                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                            }
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                            cm?.setPrimaryClip(ClipData.newPlainText("Exit IP", copyableIp))
                                            onShowMessage(
                                                if (isFa) "آی‌پی خروجی کپی شد: $copyableIp ✓"
                                                else "Copied Exit IP: $copyableIp ✓"
                                            )
                                        }
                                ) {
                                    Text(
                                        text = ipDisplay,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                    )
                                }
                            }
                        }
                    }

                    isConnecting -> {
                        val endpointHint = if (isVlessMode && activeCleanIp.isNotBlank()) activeCleanIp else dockTitle
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = aura.connectingGlow.copy(alpha = 0.10f),
                                border = BorderStroke(1.dp, aura.connectingGlow.copy(alpha = 0.28f))
                            ) {
                                Text(
                                    text = "⚡ $endpointHint",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }

                    else -> {
                        val readyChipText = if (isVlessMode && activeCleanIp.isNotBlank()) {
                            "⚡ Clean IP: $activeCleanIp"
                        } else {
                            "⚡ ${activeHopSteps.joinToString(" · ")}"
                        }
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.04f),
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.20f))
                            ) {
                                Text(
                                    text = readyChipText,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }
                }

                // Manual-scan policy: one quiet line showing scan status with a tap-through to
                // the scanner (product decision: scanning is user-initiated, never automatic).
                if (isVlessMode && settings.vlessScanPolicy == VlessCleanScanPolicy.MANUAL_ONLY) {
                    val lastScanEpoch = settings.lastVlessScanEpochMsForContext(vlessMode.hasPreVlessTunnel)
                    val scanHint = when {
                        vlessCleanScanState.running -> if (isFa) "🧹 در حال اسکن IP تمیز..." else "🧹 Scanning clean IPs..."
                        activeCleanIp.isBlank() ->
                            if (isFa) "✨ IP تمیز اسکن نشده — برای کیفیت بهتر اسکن کنید"
                            else "✨ No clean IP yet — tap to scan for better quality"
                        lastScanEpoch > 0L ->
                            (if (isFa) "🧹 آخرین اسکن IP تمیز: " else "🧹 Last clean-IP scan: ") +
                                formatRelativeScanAge(lastScanEpoch, isFa)
                        else ->
                            (if (isFa) "🧹 IP تمیز ذخیره‌شده: " else "🧹 Saved clean IP: ") + activeCleanIp
                    }
                    Text(
                        text = scanHint,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenVlessCleanScanner() }
                            .padding(top = 2.dp)
                    )
                }

                // Compact Live Protocol / IPv6 / Smart Sense / Watchdog / Auto-Heal Telemetry Strip
                val liveSense = telemetry.networkSense ?: currentSenseSnapshot
                val effectiveHomeSettings = remember(settings, liveSense) {
                    com.arena.vpn.service.SmartNetworkSense.applyTo(
                        settings = settings,
                        sense = liveSense,
                        isWifi = liveSense?.isWifi ?: false
                    ).effectiveSettings
                }
                Row(
                    modifier = Modifier
                        .padding(top = 4.dp)
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (isVlessMode && parsedActiveVless != null) {
                        val vlessProtoLabel = buildString {
                            append(if (parsedActiveVless.isJvless) "JVLESS 0x78" else "VLESS")
                            if (effectiveHomeSettings.vlessPreferIpv6) append(" • IPv6")
                        }
                        ArenaStatusPill(
                            text = vlessProtoLabel,
                            color = if (parsedActiveVless.isJvless) aura.connectedGlow else aura.primary
                        )
                    } else if (isShroudlyMode) {
                        val shLabel = buildString {
                            append(ShroudlyNativePresets.badgeFor(settings.shroudlyCustomStrategySpec, settings.shroudlyStrategy.badge))
                            if (!effectiveHomeSettings.shroudlyIpv4Only) append(" • IPv6")
                        }
                        ArenaStatusPill(text = shLabel, color = aura.primary)
                    }

                    if (settings.smartNetworkSenseEnabled && liveSense != null) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = aura.primary.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, aura.primary.copy(alpha = 0.30f)),
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .clickable { onOpenSmartSenseSubPage() }
                        ) {
                            Text(
                                text = "🧭 ${liveSense.shortBadge(strings.lang)}",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = aura.primary,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp)
                            )
                        }
                    }

                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = if (settings.deadTunnelWatchdog) {
                            aura.connectedGlow.copy(alpha = 0.12f)
                        } else {
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                        },
                        border = BorderStroke(
                            1.dp,
                            if (settings.deadTunnelWatchdog) aura.connectedGlow.copy(alpha = 0.32f)
                            else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                        ),
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .clickable { onToggleWatchdog() }
                    ) {
                        Text(
                            text = if (isFa) {
                                if (settings.deadTunnelWatchdog) "🛡 پایشگر: روشن" else "پایشگر: خاموش"
                            } else {
                                if (settings.deadTunnelWatchdog) "🛡 Watchdog: ON" else "Watchdog: OFF"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (settings.deadTunnelWatchdog) aura.connectedGlow else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }

                    if (telemetry.autoRecoveriesCount > 0) {
                        val heals = telemetry.autoRecoveriesCount
                        ArenaStatusPill(
                            text = if (isFa) "ترمیم خودکار: $heals" else "Auto-Heals: $heals",
                            color = aura.connectingGlow
                        )
                    }

                    if (isConnected && (telemetry.shroudlyDomesticBypassCount > 0L || telemetry.shroudlyAdBlockRules > 0L)) {
                        val rulesTag = buildList {
                            if (telemetry.shroudlyDomesticBypassCount > 0L) add("IR:${telemetry.shroudlyDomesticBypassCount}")
                            if (telemetry.shroudlyAdBlockRules > 0L) add("Ad:${telemetry.shroudlyAdBlockRules}")
                        }.joinToString(" ")
                        ArenaStatusPill(text = rulesTag, color = aura.secondary)
                    }
                }
            }
        }

        // 5. Unified Tactile Glass Dock Card (Engine + Server + Numbered Step-Path in ONE surface)
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
            border = BorderStroke(1.dp, aura.primary.copy(alpha = 0.22f)),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .clickable {
                    if (settings.hapticsEnabled) {
                        view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    }
                    showQuickSwitchSheet = true
                }
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.horizontalGradient(
                            colors = listOf(
                                aura.primary.copy(alpha = 0.06f),
                                Color.Transparent,
                                aura.secondary.copy(alpha = 0.04f)
                            )
                        )
                    )
                    .padding(horizontal = 15.dp, vertical = 13.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(aura.primary.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center
                    ) {
                        if (isConnected && telemetry.exitCountry.length == 2) {
                            Text(
                                text = FormatUtils.countryFlag(telemetry.exitCountry),
                                style = MaterialTheme.typography.titleMedium
                            )
                        } else {
                            Icon(
                                imageVector = when {
                                    isVlessMode -> Icons.Rounded.RocketLaunch
                                    isShroudlyMode -> Icons.Rounded.Shield
                                    else -> Icons.Rounded.Public
                                },
                                contentDescription = null,
                                tint = aura.primary,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }

                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = dockTitle,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        ArenaStepPath(
                            steps = activeHopSteps,
                            accentColor = aura.primary
                        )
                    }
                }

                Spacer(modifier = Modifier.width(8.dp))
                ArenaStatusPill(
                    text = if (isFa) "تغییر ▾" else "Switch ▾",
                    color = aura.primary
                )
            }
        }

        // 5. Rich Telemetry Card (Download + Upload Boxes + Dual Sparkline + Exit/1-RTT Ping)
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(13.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // Side-by-side Download & Upload live speed + cumulative bytes
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ObsidianTrafficBox(
                        headerText = if (isFa) "↓ دانلود" else "↓ Download",
                        speedText = if (isConnected) FormatUtils.formatSpeed(telemetry.downSpeedBps) else "0 B/s",
                        totalLabel = if (isFa) "کل دریافتی:" else "Total:",
                        totalBytesText = FormatUtils.formatBytes(telemetry.downBytes),
                        accentColor = aura.connectedGlow,
                        modifier = Modifier.weight(1f)
                    )
                    ObsidianTrafficBox(
                        headerText = if (isFa) "↑ آپلود" else "↑ Upload",
                        speedText = if (isConnected) FormatUtils.formatSpeed(telemetry.upSpeedBps) else "0 B/s",
                        totalLabel = if (isFa) "کل ارسالی:" else "Total:",
                        totalBytesText = FormatUtils.formatBytes(telemetry.upBytes),
                        accentColor = aura.primary,
                        modifier = Modifier.weight(1f)
                    )
                }

                // Dual-curve live traffic sparkline (Download emerald + Upload cyan, calm horizon when idle)
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.onSurface.copy(alpha = 0.03f))
                        .padding(horizontal = 6.dp, vertical = 3.dp)
                ) {
                    TrafficSparkline(
                        downHistory = downHistory,
                        upHistory = upHistory,
                        downColor = aura.connectedGlow,
                        upColor = aura.primary,
                        modifier = Modifier.fillMaxSize()
                    )
                }

                // Exit Node & Warm 1-RTT Real Ping row
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        val exitSummary = when {
                            isConnected -> {
                                val flag = if (telemetry.exitCountry.length == 2) "${FormatUtils.countryFlag(telemetry.exitCountry)} " else "🌐 "
                                val loc = telemetry.exitColo.ifBlank { telemetry.exitCountry }
                                val ipPart = telemetry.exitIp.ifBlank { dockTitle }
                                if (loc.isNotBlank()) "$flag$loc • $ipPart" else "$flag$ipPart"
                            }
                            isVlessMode && activeCleanIp.isNotBlank() -> "⚡ $activeCleanIp"
                            else -> if (isFa) "🌐 خروجی آماده اتصال" else "🌐 Exit node standby"
                        }
                        if (isConnected || (isVlessMode && activeCleanIp.isNotBlank())) {
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                Text(
                                    text = exitSummary,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        } else {
                            Text(
                                text = exitSummary,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Spacer(modifier = Modifier.width(8.dp))

                    val pingLabel = when {
                        probingExit -> if (isFa) "⚡ بررسی..." else "⚡ Probing..."
                        isConnected && telemetry.rttMs > 0L -> "⚡ ${telemetry.rttMs} ms"
                        isConnected -> if (isFa) "⚡ تست پینگ" else "⚡ Test Ping"
                        else -> "⚡ — ms"
                    }
                    Surface(
                        shape = RoundedCornerShape(9.dp),
                        color = aura.primary.copy(alpha = if (isConnected) 0.13f else 0.06f),
                        border = BorderStroke(1.dp, aura.primary.copy(alpha = if (isConnected) 0.34f else 0.16f)),
                        modifier = Modifier
                            .clip(RoundedCornerShape(9.dp))
                            .clickable(enabled = isConnected && !probingExit) {
                                if (settings.hapticsEnabled) {
                                    view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                }
                                onProbeExit()
                            }
                    ) {
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Text(
                                text = pingLabel,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = if (isConnected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp)
                            )
                        }
                    }
                }
            }
        }

        // 6. Compact Bottom Leak Tests Strip (Always visible at bottom — DNS / IPv4 / IPv6 + Re-test)
        val leakReport = telemetry.leakReport
        val leakRunning = testingLeaks || leakReport?.verdict == LeakVerdict.RUNNING
        val leakHasIssue = leakReport?.verdict == LeakVerdict.LEAK_DETECTED
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.90f),
            border = BorderStroke(
                width = 1.dp,
                color = when {
                    leakHasIssue -> aura.errorGlow.copy(alpha = 0.45f)
                    leakRunning -> aura.connectingGlow.copy(alpha = 0.38f)
                    else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.20f)
                }
            ),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .clickable { onOpenLeakSubPage() }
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
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = if (leakHasIssue) Icons.Rounded.GppMaybe else Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = when {
                            leakHasIssue -> aura.errorGlow
                            leakRunning -> aura.connectingGlow
                            isConnected -> aura.connectedGlow
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = if (isFa) "تست نشت:" else "Leak Tests:",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    if (leakRunning) {
                        ArenaStatusPill(
                            text = if (isFa) "در حال بررسی..." else "Checking...",
                            color = aura.connectingGlow
                        )
                    } else {
                        val hasResult = isConnected && leakReport != null && leakReport.verdict != LeakVerdict.IDLE
                        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                ObsidianLeakPill(
                                    name = "DNS",
                                    badge = if (hasResult) leakReport?.dnsBadge else null
                                )
                                ObsidianLeakPill(
                                    name = "IPv4",
                                    badge = if (hasResult) leakReport?.ipv4Badge else null
                                )
                                ObsidianLeakPill(
                                    name = "IPv6",
                                    badge = if (hasResult) leakReport?.ipv6Badge else null
                                )
                            }
                        }
                    }

                    // Compact ↻ Re-run Leak Test button
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)),
                        modifier = Modifier
                            .size(26.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                if (settings.hapticsEnabled) {
                                    view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                }
                                if (isConnected && !leakRunning) {
                                    onRunLeakTest()
                                } else {
                                    onOpenLeakSubPage()
                                }
                            }
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Refresh,
                                contentDescription = "Re-test leaks",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))
    }

    // ─── Unified Dock Quick-Switch Bottom Sheet (Engine + Server + Topology) ───
    if (showQuickSwitchSheet) {
        ModalBottomSheet(
            onDismissRequest = { showQuickSwitchSheet = false },
            containerColor = MaterialTheme.colorScheme.surface,
            shape = RoundedCornerShape(topStart = 26.dp, topEnd = 26.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 18.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // Sheet Header + Quick TUN/Proxy Run-Mode Toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (isFa) "تغییر موتور، سرور و مسیر تانل" else "Switch Engine, Server & Topology",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)),
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .clickable {
                                if (settings.hapticsEnabled) {
                                    view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                }
                                onToggleVpnMode()
                            }
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Icon(
                                imageVector = if (settings.vpnMode == VpnRunMode.TUN_VPN) Icons.Rounded.VpnLock else Icons.Rounded.SwapHoriz,
                                contentDescription = null,
                                tint = aura.primary,
                                modifier = Modifier.size(14.dp)
                            )
                            Text(
                                text = if (settings.vpnMode == VpnRunMode.TUN_VPN) "TUN" else if (isFa) "پراکسی" else "PROXY",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }

                // 3-Engine Segmented Selector inside Unified Dock Sheet
                Surface(
                    shape = RoundedCornerShape(15.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        listOf(
                            Triple(
                                CoreEngineMode.AETHER_TUNNEL,
                                "Aether",
                                !isVlessMode && settings.engineMode == CoreEngineMode.AETHER_TUNNEL
                            ),
                            Triple(
                                CoreEngineMode.SHROUDLY_DIRECT,
                                "Shroudly",
                                isShroudlyMode
                            ),
                            Triple(
                                CoreEngineMode.VLESS_ENGINE,
                                "VLESS",
                                isVlessMode
                            )
                        ).forEach { (mode, label, selected) ->
                            Surface(
                                shape = RoundedCornerShape(11.dp),
                                color = if (selected) aura.primary.copy(alpha = 0.18f) else Color.Transparent,
                                border = if (selected) BorderStroke(1.dp, aura.primary.copy(alpha = 0.50f)) else null,
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(11.dp))
                                    .clickable {
                                        if (settings.hapticsEnabled) {
                                            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                        }
                                        onSelectEngineMode(mode)
                                    }
                            ) {
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    color = if (selected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.padding(vertical = 8.dp)
                                )
                            }
                        }
                    }
                }

                when {
                    isVlessMode -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (isFa) "انتخاب سرور VLESS:" else "Active VLESS Server:",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            TextButton(
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                    val raw = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                                    if (raw.isBlank()) {
                                        onShowMessage(if (isFa) "کلیپ‌بورد خالی است" else "Clipboard is empty")
                                    } else {
                                        onImportVlessUri(raw).onSuccess { cfg ->
                                            onShowMessage(
                                                if (isFa) "کانفیگ «${cfg.remark}» اضافه و فعال شد ✓"
                                                else "Imported '${cfg.remark}' ✓"
                                            )
                                        }.onFailure { err ->
                                            onShowMessage(err.message ?: strings.invalidProfileData)
                                        }
                                    }
                                },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                            ) {
                                Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(if (isFa) "جای‌گذاری vless://" else "Paste vless://")
                            }
                        }

                        if (settings.vlessSavedProfiles.isNotEmpty()) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                settings.vlessSavedProfiles.forEach { prof ->
                                    val selected = prof.id == settings.vlessActiveProfileId
                                    val cleanEp = if (vlessMode.hasPreVlessTunnel) prof.tunnelCleanEndpoint else prof.cleanEndpoint
                                    Surface(
                                        shape = RoundedCornerShape(14.dp),
                                        color = if (selected) aura.primary.copy(alpha = 0.13f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
                                        border = BorderStroke(
                                            width = 1.dp,
                                            color = if (selected) aura.primary.copy(alpha = 0.50f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.20f)
                                        ),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(14.dp))
                                            .clickable {
                                                onSelectSavedVlessProfile(prof.id)
                                                showQuickSwitchSheet = false
                                            }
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
                                                    text = prof.name,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontWeight = FontWeight.Bold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                if (cleanEp.isNotBlank()) {
                                                    Text(
                                                        text = "Clean IP: $cleanEp",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }
                                            if (selected) {
                                                ArenaStatusPill(text = "✓", color = aura.connectedGlow)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        Text(
                            text = if (isFa) "معماری مسیر تانل (Topology):" else "Tunnel Chain Topology:",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                            VlessConnectionMode.entries.forEach { mode ->
                                val selected = vlessMode == mode
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (selected) aura.primary.copy(alpha = 0.13f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
                                    border = BorderStroke(
                                        width = if (selected) 1.2.dp else 1.dp,
                                        color = if (selected) aura.primary.copy(alpha = 0.55f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.20f)
                                    ),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(14.dp))
                                        .clickable { onSelectVlessConnectionMode(mode) }
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 12.dp, vertical = 10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(
                                            modifier = Modifier.weight(1f),
                                            verticalArrangement = Arrangement.spacedBy(4.dp)
                                        ) {
                                            Text(
                                                text = mode.displayTitle(isFa),
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.Bold
                                            )
                                            ArenaStepPath(
                                                steps = mode.hopSteps(),
                                                accentColor = if (selected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                            Text(
                                                text = mode.displaySubtitle(isFa),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        if (selected) {
                                            Spacer(modifier = Modifier.width(8.dp))
                                            ArenaStatusPill(text = "✓", color = aura.connectedGlow)
                                        }
                                    }
                                }
                            }
                        }

                        if (vlessMode.usesAether) {
                            Text(
                                text = if (isFa) "لایه تونل Aether همراه VLESS:" else "Aether Relay Hop:",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                VlessAetherHop.entries.forEach { hop ->
                                    FilterChip(
                                        selected = settings.vlessLabAetherHop == hop,
                                        onClick = {
                                            onUpdateVlessHopAndFallback(hop, settings.vlessLabAutoFallbackAether)
                                        },
                                        label = { Text(hop.displayTitle(isFa)) }
                                    )
                                }
                            }
                        } else {
                            ArenaSwitchRow(
                                title = if (isFa) "فالبک هوشمند به تانل Aether در صورت مسدودیت مستقیم" else "Smart Auto-Fallback to Aether Relay if Direct Fails",
                                checked = settings.vlessLabAutoFallbackAether,
                                onCheckedChange = { fb ->
                                    onUpdateVlessHopAndFallback(settings.vlessLabAetherHop, fb)
                                }
                            )
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = {
                                    showQuickSwitchSheet = false
                                    onOpenProfilesTab(true)
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(if (isFa) "مدیریت کانفیگ‌ها" else "Manage Configs")
                            }
                            OutlinedButton(
                                onClick = {
                                    showQuickSwitchSheet = false
                                    onOpenVlessCleanScanner()
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(if (isFa) "اسکنر آی‌پی تمیز" else "Clean IP Scanner")
                            }
                        }
                    }

                    isShroudlyMode -> {
                        Text(
                            text = if (isFa) "حالت خروج و استراتژی سپر Shroudly:" else "Shroudly Exit & Anti-DPI Strategy:",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            ShroudlyChainMode.entries.filter { it != ShroudlyChainMode.VLESS_WS }.forEach { cm ->
                                FilterChip(
                                    selected = settings.shroudlyChainMode == cm,
                                    onClick = { onSelectShroudlyChainMode(cm) },
                                    label = { Text(cm.displayTitle(isFa)) }
                                )
                            }
                        }

                        if (settings.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                ShroudlyDetourHelper.entries.forEach { helper ->
                                    FilterChip(
                                        selected = settings.shroudlyDetourHelper == helper,
                                        onClick = { onSelectShroudlyDetourHelper(helper) },
                                        label = { Text(helper.displayTitle(isFa)) }
                                    )
                                }
                            }
                            Text(
                                text = if (isConnected && telemetry.shroudlyDetourActive) {
                                    if (isFa) {
                                        "۹۵٪ ترافیک مستقیم • کمکی تحریم فعال: ${telemetry.shroudlyDetourLabel} (${telemetry.shroudlyDetourRoutedCount} اتصال)"
                                    } else {
                                        "95% direct speed • Detour active: ${telemetry.shroudlyDetourLabel} (${telemetry.shroudlyDetourRoutedCount} routed)"
                                    }
                                } else {
                                    if (isFa) "یوتیوب/اینستاگرام/وب مستقیم با سرعت بومی؛ فقط سایت‌های تحریمی از کمکی عبور می‌کنند"
                                    else "YouTube/Instagram/web stay direct at ISP speed; only sanctioned domains detour"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        if (settings.shroudlyChainMode == ShroudlyChainMode.GEPH) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    "" to "Auto",
                                    "NL" to "🇳🇱 NL",
                                    "FR" to "🇫🇷 FR",
                                    "DE" to "🇩🇪 DE",
                                    "PL" to "🇵🇱 PL",
                                    "CA" to "🇨🇦 CA"
                                ).forEach { (cc, lbl) ->
                                    FilterChip(
                                        selected = settings.shroudlyChainGephRegion.equals(cc, ignoreCase = true),
                                        onClick = { onSelectShroudlyGephRegion(cc) },
                                        label = { Text(lbl) }
                                    )
                                }
                            }
                            Text(
                                text = if (activeProfile.isGephFreeTier()) {
                                    if (isFa) "سطح رایگان نجات‌بخش (~۱.۵ مگابیت • TCP/DoH)"
                                    else "Free Lifeline Tier (~1.5 Mbps • TCP/DoH)"
                                } else {
                                    if (isFa) "سطح Plus / اختصاصی (سرعت کامل + UDP)"
                                    else "Plus / Direct Tier (Full Speed + UDP)"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        if (settings.shroudlyChainMode == ShroudlyChainMode.PSIPHON) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf("" to "Auto", "DE" to "🇩🇪 DE", "NL" to "🇳🇱 NL", "US" to "🇺🇸 US", "GB" to "🇬🇧 GB", "SG" to "🇸🇬 SG").forEach { (cc, lbl) ->
                                    FilterChip(
                                        selected = settings.shroudlyChainPsiphonRegion.equals(cc, ignoreCase = true),
                                        onClick = { onSelectShroudlyPsiphonRegion(cc) },
                                        label = { Text(lbl) }
                                    )
                                }
                            }
                        }

                        Text(
                            text = if (isFa) "تکنیک ضد-DPI:" else "DPI Bypass Preset:",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            ShroudlyStrategyPreset.entries.forEach { preset ->
                                FilterChip(
                                    selected = settings.shroudlyStrategy == preset && settings.shroudlyCustomStrategySpec.isBlank(),
                                    onClick = { onSelectShroudlyStrategy(preset) },
                                    label = { Text(preset.badge) }
                                )
                            }
                        }

                        Button(
                            onClick = {
                                showQuickSwitchSheet = false
                                onOpenShroudlySubPage()
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Rounded.Tune, contentDescription = null, modifier = Modifier.size(17.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (isFa) "تنظیمات کامل Shroudly و BlockCheck" else "Full Shroudly & BlockCheck")
                        }
                    }

                    else -> {
                        Text(
                            text = if (isFa) "انتخاب پروفایل Aether:" else "Active Aether Profile:",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            allAetherProfiles.forEach { prof ->
                                val selected = prof.id == activeProfile.id
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (selected) aura.primary.copy(alpha = 0.13f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
                                    border = BorderStroke(
                                        width = 1.dp,
                                        color = if (selected) aura.primary.copy(alpha = 0.50f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.20f)
                                    ),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(14.dp))
                                        .clickable {
                                            onSelectAetherProfile(prof.id)
                                            showQuickSwitchSheet = false
                                        }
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
                                                text = prof.name.ifBlank { "Profile" },
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.Bold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = prof.protocol.badge,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        if (selected) {
                                            ArenaStatusPill(text = "✓", color = aura.connectedGlow)
                                        }
                                    }
                                }
                            }
                        }

                        Text(
                            text = if (isFa) "تغییر سریع پروتکل پروفایل فعال:" else "Quick Protocol Switch:",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            AetherProtocol.entries.forEach { proto ->
                                FilterChip(
                                    selected = activeProfile.protocol == proto,
                                    onClick = { onQuickSelectProtocol(proto) },
                                    label = { Text(proto.badge) }
                                )
                            }
                        }

                        ArenaSwitchRow(
                            title = if (isFa) "خلبان خودکار آبشاری (AutoPilot)" else "Smart AutoPilot Cascade",
                            checked = settings.autoPilotEnabled,
                            onCheckedChange = onToggleAutoPilot
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = {
                                    showQuickSwitchSheet = false
                                    onEditActiveProfile()
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(if (isFa) "ویرایش پروفایل" else "Edit Profile")
                            }
                            Button(
                                onClick = {
                                    showQuickSwitchSheet = false
                                    onOpenProfilesTab(false)
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(if (isFa) "همه پروفایل‌ها" else "All Profiles")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ObsidianTrafficBox(
    headerText: String,
    speedText: String,
    totalLabel: String,
    totalBytesText: String,
    accentColor: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.03f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.16f)),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 11.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Text(
                text = headerText,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
                color = accentColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    text = speedText,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = totalLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1
                )
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Text(
                        text = totalBytesText,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun ObsidianLeakPill(
    name: String,
    badge: LeakCheckBadge?
) {
    val aura = LocalAuraColors.current
    val (symbol, tint, bgAlpha, borderAlpha) = when (badge) {
        LeakCheckBadge.PASS -> Quad("✓", aura.connectedGlow, 0.13f, 0.34f)
        LeakCheckBadge.INFO -> Quad("✓", aura.primary, 0.12f, 0.30f)
        LeakCheckBadge.WARN -> Quad("!", aura.connectingGlow, 0.14f, 0.36f)
        LeakCheckBadge.FAIL -> Quad("✕", aura.errorGlow, 0.16f, 0.42f)
        null -> Quad("—", MaterialTheme.colorScheme.onSurfaceVariant, 0.05f, 0.18f)
    }

    Surface(
        shape = RoundedCornerShape(7.dp),
        color = tint.copy(alpha = bgAlpha),
        border = BorderStroke(1.dp, tint.copy(alpha = borderAlpha))
    ) {
        Text(
            text = "$name $symbol",
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = tint,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

private data class Quad<A, B, C, D>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D
)

private fun humanizeTunnelError(raw: String, isFa: Boolean): String {
    val low = raw.lowercase()
    return when {
        low.contains("address already in use") ->
            if (isFa) "پورت محلی در حال آزادسازی است؛ یک‌بار دیگر لمس کنید"
            else "Local port was still releasing; tap Connect once more"
        low.contains("ech") && (low.contains("key") || low.contains("dns") || low.contains("doh")) ->
            if (isFa) "کلید ECH دریافت نشد (اختلال DoH)؛ حالت Auto-Pilot یا بدون ECH را امتحان کنید"
            else "Could not fetch ECH key over DoH; try Auto-Pilot or disable strict ECH"
        low.contains("blackholed") || low.contains("timed out") || low.contains("timeout") ->
            if (isFa) "پاسخی از گیت‌وی دریافت نشد (مسدودیت اپراتور)؛ اسکن خودکار یا پروفایل دیگر را تست کنید"
            else "Gateway timed out on this ISP; try rescanning or enabling Auto-Pilot"
        low.contains("network is unreachable") || low.contains("no route") || low.contains("offline") ->
            if (isFa) "اتصال اینترنت گوشی برقرار نیست (وای‌فای یا دیتای موبایل را بررسی کنید)"
            else "No active physical internet connection detected"
        low.contains("always-on") || low.contains("permission") ->
            if (isFa) "دسترسی VPN داده نشد یا برنامه VPN دیگری در حالت Always-On فعال است"
            else "VPN permission denied or blocked by another Always-On VPN"
        else -> raw
    }
}
