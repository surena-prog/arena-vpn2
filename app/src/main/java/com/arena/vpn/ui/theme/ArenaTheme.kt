package com.arena.vpn.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.sp
import com.arena.vpn.R
import com.arena.vpn.i18n.LocalArenaStrings
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.AccentPalette
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.ThemeMode

data class AuraColors(
    val primary: Color,
    val secondary: Color,
    val connectedGlow: Color = Color(0xFF10B981),
    val connectingGlow: Color = Color(0xFFF59E0B),
    val errorGlow: Color = Color(0xFFF43F5E)
)

val LocalAuraColors = staticCompositionLocalOf {
    AuraColors(primary = Color(0xFF38BDF8), secondary = Color(0xFF2DD4BF))
}

private val VazirmatnFontFamily = FontFamily(
    Font(R.font.vazirmatn_regular, FontWeight.Normal),
    Font(R.font.vazirmatn_medium, FontWeight.Medium),
    Font(R.font.vazirmatn_medium, FontWeight.SemiBold),
    Font(R.font.vazirmatn_bold, FontWeight.Bold)
)

fun auraForPalette(palette: AccentPalette): AuraColors = when (palette) {
    AccentPalette.AETHER_CYAN -> AuraColors(Color(0xFF38BDF8), Color(0xFF2DD4BF))
    AccentPalette.NEBULA_VIOLET -> AuraColors(Color(0xFFA855F7), Color(0xFFEC4899))
    AccentPalette.SOLAR_EMERALD -> AuraColors(Color(0xFF10B981), Color(0xFF84CC16))
    AccentPalette.CRIMSON_NOVA -> AuraColors(Color(0xFFF43F5E), Color(0xFFFB923C))
    AccentPalette.GOLD_HORIZON -> AuraColors(Color(0xFFF59E0B), Color(0xFFFACC15))
    AccentPalette.DYNAMIC_SYSTEM -> AuraColors(Color(0xFF60A5FA), Color(0xFF34D399))
}

private fun typographyFor(fontFamily: FontFamily): Typography = Typography(
    headlineLarge = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Bold, fontSize = 28.sp, lineHeight = 36.sp),
    headlineMedium = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Bold, fontSize = 22.sp, lineHeight = 30.sp),
    headlineSmall = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Bold, fontSize = 19.sp, lineHeight = 26.sp),
    titleLarge = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Bold, fontSize = 18.sp, lineHeight = 25.sp),
    titleMedium = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Medium, fontSize = 13.sp, lineHeight = 19.sp),
    bodyLarge = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Normal, fontSize = 15.sp, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Normal, fontSize = 11.5.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, lineHeight = 18.sp),
    labelMedium = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Medium, fontSize = 11.5.sp, lineHeight = 16.sp),
    labelSmall = TextStyle(fontFamily = fontFamily, fontWeight = FontWeight.Medium, fontSize = 10.sp, lineHeight = 14.sp)
)

@Composable
fun ArenaTheme(
    themeMode: ThemeMode,
    accentPalette: AccentPalette,
    language: AppLanguage,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val baseAura = auraForPalette(accentPalette)
    val isLight = themeMode == ThemeMode.LIGHT

    val colorScheme = if (accentPalette == AccentPalette.DYNAMIC_SYSTEM && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (isLight) {
            dynamicLightColorScheme(context)
        } else {
            val dyn = dynamicDarkColorScheme(context)
            if (themeMode == ThemeMode.PURE_AMOLED) {
                dyn.copy(
                    background = Color.Black,
                    surface = Color(0xFF07090E),
                    surfaceVariant = Color(0xFF101520)
                )
            } else dyn
        }
    } else if (isLight) {
        lightColorScheme(
            primary = baseAura.primary,
            onPrimary = Color.White,
            secondary = baseAura.secondary,
            background = Color(0xFFF3F6FC),
            onBackground = Color(0xFF0B1324),
            surface = Color(0xFFFFFFFF),
            onSurface = Color(0xFF0F172A),
            surfaceVariant = Color(0xFFE5ECF6),
            onSurfaceVariant = Color(0xFF334155),
            outline = Color(0xFFCBD5E1)
        )
    } else {
        val bg = if (themeMode == ThemeMode.PURE_AMOLED) Color(0xFF000000) else Color(0xFF060A15)
        val surf = if (themeMode == ThemeMode.PURE_AMOLED) Color(0xFF070A12) else Color(0xFF0D1426)
        val surfVar = if (themeMode == ThemeMode.PURE_AMOLED) Color(0xFF0F1523) else Color(0xFF152039)
        darkColorScheme(
            primary = baseAura.primary,
            onPrimary = Color(0xFF031121),
            secondary = baseAura.secondary,
            onSecondary = Color(0xFF031121),
            background = bg,
            onBackground = Color(0xFFF1F5F9),
            surface = surf,
            onSurface = Color(0xFFF1F5F9),
            surfaceVariant = surfVar,
            onSurfaceVariant = Color(0xFF94A3B8),
            outline = Color(0xFF283552)
        )
    }

    val effectiveAura = if (accentPalette == AccentPalette.DYNAMIC_SYSTEM) {
        baseAura.copy(primary = colorScheme.primary, secondary = colorScheme.secondary)
    } else {
        baseAura
    }

    val fontFamily = if (language == AppLanguage.PERSIAN) VazirmatnFontFamily else FontFamily.SansSerif
    val layoutDir = if (language.isRtl) LayoutDirection.Rtl else LayoutDirection.Ltr
    val strings = stringsFor(language)

    CompositionLocalProvider(
        LocalLayoutDirection provides layoutDir,
        LocalArenaStrings provides strings,
        LocalAuraColors provides effectiveAura
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = typographyFor(fontFamily),
            content = content
        )
    }
}
