package com.arena.vpn.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.unit.dp
import com.arena.vpn.model.OrbVisualStyle
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.ui.theme.LocalAuraColors
import kotlin.math.cos
import kotlin.math.sin

/**
 * Legacy Orbital Power Core kept for source compatibility.
 */
@Composable
fun OrbitalPowerCore(
    phase: TunnelPhase,
    uptimeSecs: Long,
    orbStyle: OrbVisualStyle,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier
) {
    ObsidianHaloCore(
        phase = phase,
        orbStyle = orbStyle,
        onToggle = onToggle,
        modifier = modifier
    )
}

/**
 * Obsidian Halo v2 Living Core — Hardware-accelerated 60/120fps animated Connect Button:
 * - Dual staggered expanding sonar ripples
 * - Counter-rotating luminous orbital arcs + orbiting satellite node (or plasma/pulse variants)
 * - Tactile 3D glass power disc with spring press physics
 * - Pure glowing emblem inside (ZERO operational text crammed inside the circle!)
 */
@Composable
fun ObsidianHaloCore(
    phase: TunnelPhase,
    orbStyle: OrbVisualStyle = OrbVisualStyle.ORBITAL_RINGS,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier
) {
    val aura = LocalAuraColors.current
    val isConnected = phase == TunnelPhase.CONNECTED
    val isConnecting = phase.isConnectingPhase

    val targetColor = when {
        isConnected -> aura.connectedGlow
        isConnecting -> aura.connectingGlow
        phase == TunnelPhase.ERROR -> aura.errorGlow
        else -> aura.primary
    }

    val targetSecondary = when {
        isConnected -> aura.primary
        isConnecting -> Color(0xFFFDE047)
        phase == TunnelPhase.ERROR -> aura.connectingGlow
        else -> aura.secondary
    }

    val coreColor by animateColorAsState(
        targetValue = targetColor,
        animationSpec = tween(durationMillis = 420),
        label = "haloV2CoreColor"
    )

    val secondaryColor by animateColorAsState(
        targetValue = targetSecondary,
        animationSpec = tween(durationMillis = 420),
        label = "haloV2SecondaryColor"
    )

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val pressScale by animateFloatAsState(
        targetValue = if (isPressed) 0.92f else 1f,
        animationSpec = spring(dampingRatio = 0.55f, stiffness = 450f),
        label = "haloPressScale"
    )

    // Continuous living motion while Home screen is visible (Compose pauses InfiniteTransition onStop)
    val infinite = rememberInfiniteTransition(label = "obsidianHaloV2Living")

    val outerOrbitDuration = when {
        isConnecting -> 1550
        isConnected -> 6400
        else -> 10800
    }
    val innerOrbitDuration = when {
        isConnecting -> 2200
        isConnected -> 9400
        else -> 14800
    }
    val sonarDuration = when {
        isConnecting -> 1350
        isConnected -> 3000
        else -> 3400
    }

    val spinOuter by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = outerOrbitDuration, easing = LinearEasing)
        ),
        label = "spinOuter"
    )
    val spinInner by infinite.animateFloat(
        initialValue = 360f,
        targetValue = 0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = innerOrbitDuration, easing = LinearEasing)
        ),
        label = "spinInner"
    )
    val sonarPhase by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = sonarDuration, easing = LinearEasing)
        ),
        label = "sonarPhase"
    )
    val breatheGlow by infinite.animateFloat(
        initialValue = 0.88f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "breatheGlow"
    )

    val surfaceBase = MaterialTheme.colorScheme.surface

    // Wave 1 perf: cache color lists that don't change per-frame (only on connect state)
    // so Canvas doesn't allocate new List<Color> + Brush every 16ms.
    val auraCoreAlpha = when {
        isConnected -> 0.30f
        isConnecting -> 0.28f
        else -> 0.19f
    }
    val auraColors = remember(coreColor, secondaryColor, auraCoreAlpha) {
        listOf(
            coreColor.copy(alpha = auraCoreAlpha),
            secondaryColor.copy(alpha = 0.07f),
            Color.Transparent
        )
    }
    val sweepColors = remember(coreColor, secondaryColor) {
        listOf(
            Color.Transparent,
            secondaryColor.copy(alpha = 0.45f),
            coreColor.copy(alpha = 0.95f),
            Color.Transparent
        )
    }

    Box(
        modifier = modifier
            .size(198.dp)
            .graphicsLayer {
                scaleX = pressScale
                scaleY = pressScale
            },
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val maxR = size.minDimension / 2f
            val discR = 61.dp.toPx()

            // 1. Living ambient cosmic aura bloom — uses cached auraColors
            drawCircle(
                brush = Brush.radialGradient(
                    colors = auraColors,
                    center = center,
                    radius = maxR * breatheGlow.coerceIn(0.86f, 1.04f)
                ),
                radius = maxR,
                center = center
            )

            // 2. Dual staggered expanding sonar ripples
            val sonar2 = (sonarPhase + 0.5f) % 1f
            for (p in listOf(sonarPhase, sonar2)) {
                val eased = 1f - (1f - p) * (1f - p)
                val r = discR + (maxR - discR) * eased
                val alpha = (1f - p) * when {
                    isConnecting -> 0.52f
                    isConnected -> 0.36f
                    else -> 0.26f
                }
                drawCircle(
                    color = coreColor.copy(alpha = alpha),
                    radius = r,
                    center = center,
                    style = Stroke(width = 1.4.dp.toPx())
                )
            }

            // 3. Style-aware animated orbital geometry
            when (orbStyle) {
                OrbVisualStyle.ORBITAL_RINGS -> {
                    val outerR = 87.dp.toPx()
                    rotate(degrees = spinOuter, pivot = center) {
                        drawArc(
                            brush = Brush.sweepGradient(
                                colors = sweepColors,
                                center = center
                            ),
                            startAngle = 15f,
                            sweepAngle = 215f,
                            useCenter = false,
                            topLeft = Offset(center.x - outerR, center.y - outerR),
                            size = Size(outerR * 2f, outerR * 2f),
                            style = Stroke(width = 2.6.dp.toPx(), cap = StrokeCap.Round)
                        )

                        // Glowing satellite comet head
                        val rad = Math.toRadians(230.0)
                        val sat = Offset(
                            x = center.x + (outerR * cos(rad)).toFloat(),
                            y = center.y + (outerR * sin(rad)).toFloat()
                        )
                        drawCircle(
                            color = coreColor.copy(alpha = 0.35f),
                            radius = 7.5.dp.toPx(),
                            center = sat
                        )
                        drawCircle(
                            color = coreColor,
                            radius = 4.2.dp.toPx(),
                            center = sat
                        )
                    }

                    val innerR = 73.dp.toPx()
                    rotate(degrees = spinInner, pivot = center) {
                        drawArc(
                            brush = Brush.sweepGradient(
                                colors = listOf(
                                    Color.Transparent,
                                    secondaryColor.copy(alpha = 0.72f),
                                    Color.Transparent
                                ),
                                center = center
                            ),
                            startAngle = 120f,
                            sweepAngle = 165f,
                            useCenter = false,
                            topLeft = Offset(center.x - innerR, center.y - innerR),
                            size = Size(innerR * 2f, innerR * 2f),
                            style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round)
                        )
                    }
                }

                OrbVisualStyle.MINIMAL_RING -> {
                    val plasmaR = 82.dp.toPx()
                    rotate(degrees = spinOuter, pivot = center) {
                        drawArc(
                            brush = Brush.sweepGradient(
                                colors = listOf(
                                    Color.Transparent,
                                    coreColor.copy(alpha = 0.90f),
                                    secondaryColor.copy(alpha = 0.88f),
                                    Color.Transparent
                                ),
                                center = center
                            ),
                            startAngle = 0f,
                            sweepAngle = 250f,
                            useCenter = false,
                            topLeft = Offset(center.x - plasmaR, center.y - plasmaR),
                            size = Size(plasmaR * 2f, plasmaR * 2f),
                            style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
                        )
                    }
                }

                OrbVisualStyle.PULSE_CORE -> {
                    val pulseR = 78.dp.toPx() * breatheGlow.coerceIn(0.92f, 1.04f)
                    drawCircle(
                        color = coreColor.copy(alpha = 0.28f),
                        radius = pulseR,
                        center = center,
                        style = Stroke(width = 2.dp.toPx())
                    )
                }
            }

            // 4. Tactile 3D Glass Core Disc (122dp diameter)
            drawCircle(
                color = surfaceBase,
                radius = discR,
                center = center
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        coreColor.copy(alpha = if (isConnected) 0.30f else 0.19f),
                        surfaceBase.copy(alpha = 0.96f)
                    ),
                    center = center,
                    radius = discR * 1.1f
                ),
                radius = discR,
                center = center
            )
            // Top-left 3D glass specular sheen
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        Color.White.copy(alpha = 0.11f),
                        Color.Transparent
                    ),
                    center = Offset(center.x - discR * 0.34f, center.y - discR * 0.38f),
                    radius = discR * 0.85f
                ),
                radius = discR,
                center = center
            )
            // Crisp luminous border
            drawCircle(
                brush = Brush.linearGradient(
                    colors = listOf(
                        coreColor,
                        secondaryColor.copy(alpha = 0.78f)
                    )
                ),
                radius = discR,
                center = center,
                style = Stroke(width = 2.2.dp.toPx())
            )
        }

        // Pure glowing icon inside the tactile disc — ZERO operational text inside!
        Box(
            modifier = Modifier
                .size(122.dp)
                .clip(CircleShape)
                .clickable(
                    interactionSource = interactionSource,
                    indication = null,
                    onClick = onToggle
                ),
            contentAlignment = Alignment.Center
        ) {
            val emblem = when {
                isConnected -> Icons.Rounded.VerifiedUser
                isConnecting -> Icons.Rounded.Sync
                else -> Icons.Rounded.PowerSettingsNew
            }
            Icon(
                imageVector = emblem,
                contentDescription = "Toggle VPN",
                tint = coreColor,
                modifier = Modifier
                    .size(42.dp)
                    .graphicsLayer {
                        if (isConnecting) {
                            rotationZ = spinOuter
                        }
                    }
            )
        }
    }
}

/**
 * Dual-Curve Smooth Bezier Sparkline (Download + Upload) with subtle idle horizon glow.
 */
@Composable
fun TrafficSparkline(
    downHistory: List<Long>,
    upHistory: List<Long>,
    downColor: Color,
    upColor: Color,
    modifier: Modifier = Modifier
) {
    val reusableLinePath = remember { Path() }
    val reusableFillPath = remember { Path() }

    Canvas(modifier = modifier) {
        val peak = maxOf(
            downHistory.maxOrNull() ?: 0L,
            upHistory.maxOrNull() ?: 0L
        )

        if (downHistory.size < 2 || peak <= 0L) {
            // Subtle calm baseline horizon when idle so the container feels alive
            val baseY = size.height * 0.82f
            drawLine(
                brush = Brush.horizontalGradient(
                    colors = listOf(
                        Color.Transparent,
                        upColor.copy(alpha = 0.32f),
                        downColor.copy(alpha = 0.42f),
                        Color.Transparent
                    )
                ),
                start = Offset(0f, baseY),
                end = Offset(size.width, baseY),
                strokeWidth = 1.6.dp.toPx(),
                cap = StrokeCap.Round
            )
            return@Canvas
        }

        val maxVal = maxOf(peak, 4096L).toFloat()

        fun drawSmoothSeries(values: List<Long>, color: Color, fillAlpha: Float) {
            if (values.size < 2) return
            val stepX = size.width / (values.size - 1).coerceAtLeast(1)
            reusableLinePath.reset()
            reusableFillPath.reset()

            var prevX = 0f
            var prevY = size.height

            values.forEachIndexed { idx, v ->
                val x = idx * stepX
                val norm = (v.toFloat() / maxVal).coerceIn(0f, 1f)
                val y = size.height - (norm * (size.height * 0.84f)) - (size.height * 0.08f)
                if (idx == 0) {
                    reusableLinePath.moveTo(x, y)
                    reusableFillPath.moveTo(x, size.height)
                    reusableFillPath.lineTo(x, y)
                } else {
                    val midX = (prevX + x) * 0.5f
                    reusableLinePath.cubicTo(midX, prevY, midX, y, x, y)
                    reusableFillPath.cubicTo(midX, prevY, midX, y, x, y)
                }
                prevX = x
                prevY = y
            }

            reusableFillPath.lineTo(size.width, size.height)
            reusableFillPath.close()

            if (fillAlpha > 0f) {
                drawPath(
                    path = reusableFillPath,
                    brush = Brush.verticalGradient(
                        colors = listOf(color.copy(alpha = fillAlpha), Color.Transparent)
                    )
                )
            }
            drawPath(
                path = reusableLinePath,
                color = color,
                style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            )
        }

        drawSmoothSeries(upHistory, upColor.copy(alpha = 0.85f), fillAlpha = 0.14f)
        drawSmoothSeries(downHistory, downColor, fillAlpha = 0.25f)
    }
}
