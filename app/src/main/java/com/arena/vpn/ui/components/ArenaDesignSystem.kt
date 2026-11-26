package com.arena.vpn.ui.components

import androidx.activity.compose.BackHandler
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.arena.vpn.model.ShroudlyChainMode
import com.arena.vpn.model.ShroudlyDetourHelper
import com.arena.vpn.model.VlessAetherHop
import com.arena.vpn.model.VlessConnectionMode
import com.arena.vpn.ui.theme.LocalAuraColors

fun VlessConnectionMode.displayTitle(isFa: Boolean): String = when (this) {
    VlessConnectionMode.DIRECT -> if (isFa) "اتصال مستقیم VLESS" else "Direct VLESS"
    VlessConnectionMode.AETHER_TO_VLESS -> if (isFa) "ورود Aether به خروج VLESS" else "Aether → VLESS"
    VlessConnectionMode.VLESS_TO_AETHER -> if (isFa) "ورود VLESS به خروج WARP" else "VLESS → Aether"
    VlessConnectionMode.SHROUDLY_TO_VLESS -> if (isFa) "سپر Shroudly به خروج VLESS" else "Shroudly → VLESS"
    VlessConnectionMode.SHROUDLY_AETHER_VLESS -> if (isFa) "سه‌لایه: خروج از VLESS" else "Shroudly → Aether → VLESS"
    VlessConnectionMode.SHROUDLY_VLESS_AETHER -> if (isFa) "سه‌لایه: خروج از WARP" else "Shroudly → VLESS → Aether"
}

fun VlessConnectionMode.hopSteps(): List<String> = when (this) {
    VlessConnectionMode.DIRECT -> listOf("VLESS")
    VlessConnectionMode.AETHER_TO_VLESS -> listOf("Aether", "VLESS")
    VlessConnectionMode.VLESS_TO_AETHER -> listOf("VLESS", "WARP")
    VlessConnectionMode.SHROUDLY_TO_VLESS -> listOf("Shroudly", "VLESS")
    VlessConnectionMode.SHROUDLY_AETHER_VLESS -> listOf("Shroudly", "Aether", "VLESS")
    VlessConnectionMode.SHROUDLY_VLESS_AETHER -> listOf("Shroudly", "VLESS", "WARP")
}

fun VlessConnectionMode.displaySubtitle(isFa: Boolean): String = when (this) {
    VlessConnectionMode.DIRECT ->
        if (isFa) "کمترین پینگ، سوکت مستقیم با DoH ضد-مسمومیت و تقسیم ClientHello"
        else "Lowest RTT • Direct socket with Clean DoH & ClientHello split"
    VlessConnectionMode.AETHER_TO_VLESS ->
        if (isFa) "عبور از فیلترینگ شدید با هسته Aether، آی‌پی خروجی سرور VLESS شما"
        else "Bypasses ISP blocks via Aether Core, exits with your VLESS IP"
    VlessConnectionMode.VLESS_TO_AETHER ->
        if (isFa) "دو-هاپ خصوصی: حامل VLESS + آی‌پی خروجی تمیز کلودفلر WARP"
        else "Double-VPN privacy: VLESS carrier exiting via clean WARP IP"
    VlessConnectionMode.SHROUDLY_TO_VLESS ->
        if (isFa) "سپر ضد-DPI سطح C11 در جلوی کانفیگ VLESS با کمترین سربار"
        else "C11 Fake-SNI / TLSRec anti-DPI shield in front of VLESS"
    VlessConnectionMode.SHROUDLY_AETHER_VLESS ->
        if (isFa) "حداکثر عبور در شرایط بحرانی، آی‌پی خروجی سرور VLESS"
        else "3-hop maximum resilience exiting via your VLESS IP"
    VlessConnectionMode.SHROUDLY_VLESS_AETHER ->
        if (isFa) "حداکثر عبور سه لایه با آی‌پی خروجی کلودفلر Aether/WARP"
        else "3-hop armor exiting via clean Cloudflare WARP IP"
}

fun ShroudlyChainMode.displayTitle(isFa: Boolean): String = when (this) {
    ShroudlyChainMode.DIRECT -> if (isFa) "مستقیم بدون سرور" else "Direct Serverless"
    ShroudlyChainMode.HYBRID_SMART -> if (isFa) "هیبرید هوشمند (Direct + Detour)" else "Hybrid Smart (Direct + Detour)"
    ShroudlyChainMode.VLESS_WS -> if (isFa) "+ سرور VLESS" else "+ VLESS WS"
    ShroudlyChainMode.WARP -> if (isFa) "+ کلودفلر WARP" else "+ WARP (Adaptive)"
    ShroudlyChainMode.GEPH -> if (isFa) "+ نجات‌بخش Geph5" else "+ Geph5 Lifeline"
    ShroudlyChainMode.PSIPHON -> if (isFa) "+ شبکه سایفون" else "+ Psiphon"
    ShroudlyChainMode.TOR -> if (isFa) "+ شبکه Tor" else "+ Tor"
    ShroudlyChainMode.ACTIVE_AETHER_PROFILE -> if (isFa) "+ پروفایل فعال Aether" else "+ Active Profile"
}

fun ShroudlyDetourHelper.displayTitle(isFa: Boolean): String = when (this) {
    ShroudlyDetourHelper.WARP_AUTO -> if (isFa) "WARP+ هوشمند" else "Smart WARP+"
    ShroudlyDetourHelper.GEPH_AUTO -> if (isFa) "نجات‌بخش Geph5" else "Geph5 Lifeline"
    ShroudlyDetourHelper.VLESS_ACTIVE -> if (isFa) "سرور VLESS فعال" else "Active VLESS WS"
}

fun ShroudlyChainMode.hopSteps(activeProfileName: String = "Aether"): List<String> = when (this) {
    ShroudlyChainMode.DIRECT -> listOf("Shroudly Direct")
    ShroudlyChainMode.HYBRID_SMART -> listOf("Shroudly Direct", "Selective Detour")
    ShroudlyChainMode.VLESS_WS -> listOf("Shroudly", "VLESS")
    ShroudlyChainMode.WARP -> listOf("Shroudly", "WARP H2")
    ShroudlyChainMode.GEPH -> listOf("Shroudly", "Geph5")
    ShroudlyChainMode.PSIPHON -> listOf("Shroudly", "Psiphon")
    ShroudlyChainMode.TOR -> listOf("Shroudly", "Tor")
    ShroudlyChainMode.ACTIVE_AETHER_PROFILE -> listOf("Shroudly", activeProfileName.ifBlank { "Aether" })
}

fun VlessAetherHop.displayTitle(isFa: Boolean): String = when (this) {
    VlessAetherHop.WARP_AUTO -> if (isFa) "کلودفلر هوشمند (WARP H2/H3)" else "Smart WARP (H2/H3)"
    VlessAetherHop.GEPH_AUTO -> if (isFa) "نجات‌بخش Geph5 (Sosistab3)" else "Geph5 Lifeline (Sosistab3)"
    VlessAetherHop.ACTIVE_PROFILE -> if (isFa) "پروفایل فعال Aether" else "Active Aether Profile"
}

/**
 * Obsidian Halo Design System — Minimalist dark glass surfaces, numbered step-path chips
 * (100% immune to RTL BiDi arrow inversion), status dot pills, and floating capsule nav.
 */

@Composable
fun ArenaStatusDotPill(
    text: String,
    dotColor: Color,
    isHighlighted: Boolean = false,
    pulsing: Boolean = false
) {
    val pulseScale = if (pulsing) {
        val inf = rememberInfiniteTransition(label = "statusDotPulse")
        val s by inf.animateFloat(
            initialValue = 0.88f,
            targetValue = 1.38f,
            animationSpec = infiniteRepeatable(
                animation = tween(750, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "dotScale"
        )
        s
    } else 1f

    val bg = if (isHighlighted) dotColor.copy(alpha = 0.12f)
    else MaterialTheme.colorScheme.surface.copy(alpha = 0.90f)
    val border = if (isHighlighted) dotColor.copy(alpha = 0.32f)
    else MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)
    val txtColor = if (isHighlighted) dotColor else MaterialTheme.colorScheme.onSurfaceVariant

    Surface(
        shape = CircleShape,
        color = bg,
        border = BorderStroke(1.dp, border)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .scale(pulseScale)
                    .clip(CircleShape)
                    .background(dotColor)
            )
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = txtColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun ArenaStepPath(
    steps: List<String>,
    accentColor: Color = LocalAuraColors.current.primary,
    modifier: Modifier = Modifier
) {
    val isRtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val chevron = if (isRtl) "◂" else "▸"

    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        steps.forEachIndexed { idx, label ->
            Surface(
                shape = RoundedCornerShape(7.dp),
                color = accentColor.copy(alpha = 0.12f)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(14.dp)
                            .clip(CircleShape)
                            .background(accentColor),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "${idx + 1}",
                            fontSize = 8.5.sp,
                            lineHeight = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF04131D)
                        )
                    }
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = accentColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (idx < steps.lastIndex) {
                Text(
                    text = chevron,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)
                )
            }
        }
    }
}

data class ArenaNavTabItem(
    val index: Int,
    val label: String,
    val icon: ImageVector
)

@Composable
fun ArenaFloatingNavBar(
    items: List<ArenaNavTabItem>,
    selectedTab: Int,
    onSelectTab: (Int) -> Unit
) {
    val aura = LocalAuraColors.current

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.24f)),
            shadowElevation = 14.dp,
            tonalElevation = 3.dp,
            modifier = Modifier
                .fillMaxWidth()
                .height(62.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 6.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                items.forEach { item ->
                    val selected = item.index == selectedTab
                    val itemBg = if (selected) aura.primary.copy(alpha = 0.13f) else Color.Transparent
                    val itemTint = if (selected) aura.primary else MaterialTheme.colorScheme.onSurfaceVariant

                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(16.dp))
                            .background(itemBg)
                            .clickable { onSelectTab(item.index) },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Icon(
                            imageVector = item.icon,
                            contentDescription = item.label,
                            tint = itemTint,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = item.label,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                            color = itemTint,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun ArenaSubPageScaffold(
    title: String,
    subtitle: String = "",
    onBack: () -> Unit,
    accentColor: Color = LocalAuraColors.current.primary,
    scrollable: Boolean = true,
    trailingAction: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val aura = LocalAuraColors.current
    BackHandler(onBack = onBack)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .drawBehind {
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            accentColor.copy(alpha = 0.13f),
                            aura.secondary.copy(alpha = 0.04f),
                            Color.Transparent
                        ),
                        center = Offset(size.width * 0.5f, size.height * 0.08f),
                        radius = size.maxDimension * 0.62f
                    ),
                    radius = size.maxDimension * 0.62f,
                    center = Offset(size.width * 0.5f, size.height * 0.08f)
                )
            }
    ) {
        Surface(
            color = MaterialTheme.colorScheme.background.copy(alpha = 0.88f),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.68f),
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .clickable(onClick = onBack)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                                contentDescription = "Back",
                                tint = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }

                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (subtitle.isNotBlank()) {
                            Text(
                                text = subtitle,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    if (trailingAction != null) {
                        trailingAction()
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.18f))
            }
        }

        if (scrollable) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
                content = content
            )
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                content = content
            )
        }
    }
}

@Composable
fun ArenaHubCard(
    title: String,
    subtitle: String,
    icon: ImageVector,
    badgeText: String = "",
    badgeColor: Color = LocalAuraColors.current.primary,
    accentColor: Color = LocalAuraColors.current.primary,
    onClick: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.24f)),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(13.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(13.dp))
                    .background(accentColor.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(22.dp)
                )
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (badgeText.isNotBlank()) {
                        Spacer(modifier = Modifier.width(8.dp))
                        ArenaStatusPill(text = badgeText, color = badgeColor)
                    }
                }

                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.50f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
fun ArenaStatusPill(
    text: String,
    color: Color = LocalAuraColors.current.primary
) {
    Surface(
        shape = RoundedCornerShape(9.dp),
        color = color.copy(alpha = 0.14f),
        border = BorderStroke(0.8.dp, color.copy(alpha = 0.35f))
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
fun ArenaSectionCard(
    title: String,
    icon: ImageVector? = null,
    subtitle: String = "",
    accentColor: Color = LocalAuraColors.current.primary,
    trailingHeader: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.22f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            if (title.isNotBlank() || icon != null || trailingHeader != null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(9.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        if (icon != null) {
                            Box(
                                modifier = Modifier
                                    .size(32.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(accentColor.copy(alpha = 0.14f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = icon,
                                    contentDescription = null,
                                    tint = accentColor,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            if (title.isNotBlank()) {
                                Text(
                                    text = title,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            if (subtitle.isNotBlank()) {
                                Text(
                                    text = subtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                    if (trailingHeader != null) {
                        Spacer(modifier = Modifier.width(8.dp))
                        trailingHeader()
                    }
                }
            }
            content()
        }
    }
}

@Composable
fun ArenaSwitchRow(
    title: String,
    subtitle: String = "",
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium
            )
            if (subtitle.isNotBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled
        )
    }
}

val LocalSubPageTracker = staticCompositionLocalOf<((key: Any, isOpen: Boolean) -> Unit)?> { null }

@Composable
fun <T> ArenaSubPageHost(
    currentPage: T?,
    hubContent: @Composable () -> Unit,
    pageContent: @Composable (T) -> Unit
) {
    val tracker = LocalSubPageTracker.current
    val hostKey = remember { Any() }
    DisposableEffect(tracker, currentPage != null) {
        tracker?.invoke(hostKey, currentPage != null)
        onDispose {
            tracker?.invoke(hostKey, false)
        }
    }

    AnimatedContent(
        targetState = currentPage,
        transitionSpec = {
            if (targetState != null && initialState == null) {
                (slideInHorizontally(tween(220)) { full -> full / 5 } + fadeIn(tween(180)))
                    .togetherWith(slideOutHorizontally(tween(200)) { full -> -full / 8 } + fadeOut(tween(150)))
            } else if (targetState == null && initialState != null) {
                (slideInHorizontally(tween(220)) { full -> -full / 8 } + fadeIn(tween(180)))
                    .togetherWith(slideOutHorizontally(tween(200)) { full -> full / 5 } + fadeOut(tween(150)))
            } else {
                fadeIn(tween(180)).togetherWith(fadeOut(tween(150)))
            }
        },
        label = "arenaSubPageTransition"
    ) { page ->
        if (page == null) {
            hubContent()
        } else {
            pageContent(page)
        }
    }
}
