package com.arena.vpn.service

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import com.arena.vpn.model.AppLanguage

enum class OemPowerProfile {
    XIAOMI_HYPEROS_MIUI,
    SAMSUNG_ONEUI,
    OPPO_COLOROS_OXYGENOS,
    HUAWEI_HONOR,
    VIVO_ORIGINOS,
    STANDARD_ANDROID
}

data class StandbyTickPlan(
    val isStandby: Boolean,
    val loopDelayMs: Long,
    val shroudlySettleDelayMs: Long,
    val pollC11Stats: Boolean,
    val allowUiBroadcast: Boolean,
    val allowDiskCheckpoint: Boolean,
    val widgetRefreshIntervalMs: Long,
    val pauseDohWarmProbes: Boolean
)

data class BatteryOptimizationStatus(
    val isUnrestricted: Boolean = true,
    val isPowerSaveMode: Boolean = false,
    val oemProfile: OemPowerProfile = OemPowerProfile.STANDARD_ANDROID,
    val manufacturerLabel: String = ""
) {
    fun oemGuidance(lang: AppLanguage): String {
        val isFa = lang == AppLanguage.PERSIAN
        return when (oemProfile) {
            OemPowerProfile.XIAOMI_HYPEROS_MIUI ->
                if (isFa) "در شیائومی (HyperOS / MIUI) گزینه Battery Saver برنامه را روی «No restrictions» بگذارید تا تونل در زمان قفل صفحه بسته نشود."
                else "On Xiaomi (HyperOS / MIUI), set Battery Saver to \"No restrictions\" so the VPN stays alive while locked."
            OemPowerProfile.SAMSUNG_ONEUI ->
                if (isFa) "در سامسونگ (One UI) بخش Battery برنامه را روی «Unrestricted» قرار دهید تا در حالت خواب عمیق (Deep Sleep) متوقف نشود."
                else "On Samsung (One UI), set App Battery usage to \"Unrestricted\" to prevent Deep Sleep disconnects."
            OemPowerProfile.OPPO_COLOROS_OXYGENOS ->
                if (isFa) "در ColorOS / OxygenOS گزینه «Allow background activity» را فعال کنید تا اتصال پس‌زمینه پایدار بماند."
                else "On ColorOS / OxygenOS, enable \"Allow background activity\" to prevent standby disconnects."
            OemPowerProfile.HUAWEI_HONOR ->
                if (isFa) "در هواوی / آنر بخش App Launch را روی «Manage manually» بگذارید تا سرویس در پس‌زمینه بسته نشود."
                else "On Huawei / Honor, switch App Launch to \"Manage manually\" so background VPN traffic continues."
            OemPowerProfile.VIVO_ORIGINOS ->
                if (isFa) "در Vivo اجازه مصرف پس‌زمینه (High background power usage) را برای پایداری تونل فعال کنید."
                else "On Vivo, enable background power allowance so the VPN is not terminated in standby."
            OemPowerProfile.STANDARD_ANDROID ->
                if (isFa) "حذف محدودیت باتری باعث می‌شود اندروید در حالت Doze پردازش تونل را متوقف نکند (مصرف استندبای Arena نزدیک به صفر است)."
                else "Unrestricted battery keeps Android Doze from killing the tunnel process (Arena uses near-zero CPU in standby)."
        }
    }
}

/**
 * P3-02: Screen-Aware Zero-Wakeup Standby Scheduler & OEM Battery Guard.
 *
 * Eliminates 1 Hz JNI/C11 stats wakeups, disk checkpoint writes, UI broadcasts,
 * 15s Home Widget/QS Tile IPC churn, and 120s cellular RRC DoH warm-up timers
 * whenever the screen is off (`!isScreenInteractive`), while instantly resuming
 * 1 Hz telemetry the millisecond `ACTION_SCREEN_ON` fires.
 */
object StandbyPowerController {

    const val INTERACTIVE_LOOP_MS = 1_000L
    const val INTERACTIVE_POWERSAVE_LOOP_MS = 2_500L
    const val STANDBY_WATCHDOG_LOOP_MS = 30_000L
    const val STANDBY_IDLE_LOOP_MS = 60_000L

    const val SHROUDLY_STATS_SETTLE_MS = 180L
    const val WIDGET_REFRESH_NORMAL_MS = 15_000L
    const val WIDGET_REFRESH_POWERSAVE_MS = 30_000L

    fun computeTickPlan(
        isScreenInteractive: Boolean,
        isPowerSaveMode: Boolean,
        deadTunnelWatchdogEnabled: Boolean,
        dataSaverEnabled: Boolean = false
    ): StandbyTickPlan {
        if (!isScreenInteractive) {
            return StandbyTickPlan(
                isStandby = true,
                // Data Saver: even with watchdog, stretch standby to 60s (was 30s) to cut ~50% wakeups
                loopDelayMs = if (deadTunnelWatchdogEnabled && !dataSaverEnabled) STANDBY_WATCHDOG_LOOP_MS else STANDBY_IDLE_LOOP_MS,
                shroudlySettleDelayMs = 0L,
                pollC11Stats = false,
                allowUiBroadcast = false,
                allowDiskCheckpoint = false,
                widgetRefreshIntervalMs = Long.MAX_VALUE,
                pauseDohWarmProbes = true
            )
        }
        if (isPowerSaveMode) {
            return StandbyTickPlan(
                isStandby = false,
                loopDelayMs = INTERACTIVE_POWERSAVE_LOOP_MS,
                shroudlySettleDelayMs = SHROUDLY_STATS_SETTLE_MS,
                pollC11Stats = true,
                allowUiBroadcast = true,
                allowDiskCheckpoint = true,
                widgetRefreshIntervalMs = WIDGET_REFRESH_POWERSAVE_MS,
                pauseDohWarmProbes = false
            )
        }
        return StandbyTickPlan(
            isStandby = false,
            loopDelayMs = INTERACTIVE_LOOP_MS,
            shroudlySettleDelayMs = SHROUDLY_STATS_SETTLE_MS,
            pollC11Stats = true,
            allowUiBroadcast = true,
            allowDiskCheckpoint = true,
            widgetRefreshIntervalMs = WIDGET_REFRESH_NORMAL_MS,
            pauseDohWarmProbes = false
        )
    }

    fun classifyOemProfile(manufacturer: String, brand: String = ""): OemPowerProfile {
        val combined = "${manufacturer.trim()} ${brand.trim()}".lowercase()
        return when {
            combined.contains("xiaomi") || combined.contains("redmi") || combined.contains("poco") ->
                OemPowerProfile.XIAOMI_HYPEROS_MIUI
            combined.contains("samsung") ->
                OemPowerProfile.SAMSUNG_ONEUI
            combined.contains("oppo") || combined.contains("realme") || combined.contains("oneplus") ->
                OemPowerProfile.OPPO_COLOROS_OXYGENOS
            combined.contains("huawei") || combined.contains("honor") ->
                OemPowerProfile.HUAWEI_HONOR
            combined.contains("vivo") || combined.contains("iqoo") ->
                OemPowerProfile.VIVO_ORIGINOS
            else ->
                OemPowerProfile.STANDARD_ANDROID
        }
    }

    fun inspectBatteryOptimization(context: Context): BatteryOptimizationStatus {
        val pm = runCatching { context.getSystemService(PowerManager::class.java) }.getOrNull()
        val unrestricted = runCatching {
            pm?.isIgnoringBatteryOptimizations(context.packageName) ?: true
        }.getOrDefault(true)
        val powerSave = runCatching { pm?.isPowerSaveMode ?: false }.getOrDefault(false)
        val mfg = Build.MANUFACTURER.orEmpty()
        val brand = Build.BRAND.orEmpty()
        return BatteryOptimizationStatus(
            isUnrestricted = unrestricted,
            isPowerSaveMode = powerSave,
            oemProfile = classifyOemProfile(mfg, brand),
            manufacturerLabel = mfg.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
        )
    }

    fun requestIgnoreBatteryOptimizations(context: Context): Boolean {
        val pkgUri = Uri.parse("package:${context.packageName}")
        val candidates = listOf(
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply { data = pkgUri },
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply { data = pkgUri },
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        )
        for (intent in candidates) {
            val launched = runCatching {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(intent)
                true
            }.getOrDefault(false)
            if (launched) return true
        }
        return false
    }
}
