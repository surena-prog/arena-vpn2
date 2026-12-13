package com.arena.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.ComponentName
import android.os.Build
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import android.content.pm.ServiceInfo
import com.arena.vpn.R
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.*
import com.arena.vpn.util.LogBuffer
import com.arena.vpn.util.FormatUtils

/**
 * Sprint 1 Slice 11 — notification/FGS helpers extracted 1:1.
 * Previously 4 private methods inline in ArenaVpnService (~85 lines).
 * Service keeps owner fields (lastNotifPhase etc.), manager does I/O.
 */
object ServiceNotificationManager {

    /** Notification channel id for the persistent VPN status notification. */
    const val CHANNEL_VPN_STATUS = "arena_vpn_tunnel_status"

    /**
     * Creates the status channel (idempotent per process). Memoized because it
     * now runs from two places: ArenaApplication's background initializer and
     * promoteToForeground's last-line guarantee.
     */
    @Volatile
    private var channelReady = false

    fun createChannel(context: Context) {
        if (channelReady) return
        // Everything that can block runs BEFORE the channel monitor. loadStore takes
        // the store's cross-process monitor, which connect-path writers hold for
        // seconds while they wait on the strict cross-process file lock (the other
        // process, `:vpn`, contends during connect — see withCrossProcessLock). The
        // previous order — monitor -> loadStore — let the daemon channel-init thread
        // (ArenaApplication) or promoteToForeground pin the notification monitor for
        // that whole window while the main thread was inside handleCreateService
        // creating the service, and the main thread ANR'd before any tun could come
        // up (netreg FAIL seq=5, no tun in 90s). Lock order is now: store monitor
        // (released) -> notification monitor -> binder call only.
        val isFa = runCatching {
            com.arena.vpn.data.ArenaRepository
                .loadStore(context).settings.language == AppLanguage.PERSIAN
        }.getOrDefault(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // null manager = transient system failure: do NOT memoize, retry next call.
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            // Localized + engine-agnostic: the channel name is user-visible in
            // system settings, and the tunnel may run Aether/Shroudly/Geph/Vless —
            // never promise one engine in system copy (UI↔backend consistency).
            val channel = NotificationChannel(
                CHANNEL_VPN_STATUS,
                if (isFa) "وضعیت تونل Arena" else "Arena Tunnel Status",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = if (isFa) {
                    "وضعیت پایدار و کنترل‌های سریع تونل VPN فعال"
                } else {
                    "Persistent status and quick controls for the active VPN tunnel"
                }
                setShowBadge(false)
            }
            synchronized(this) {
                if (channelReady) return
                nm.createNotificationChannel(channel)
                channelReady = true
            }
        } else {
            channelReady = true
        }
    }

    fun promoteToForeground(
        service: ArenaVpnService,
        telemetry: RuntimeTelemetry,
        getLastPhase: () -> TunnelPhase,
        setLastPhase: (TunnelPhase) -> Unit,
        getLastMs: () -> Long,
        setLastMs: (Long) -> Unit,
        getRefusalLogged: () -> Boolean,
        setRefusalLogged: (Boolean) -> Unit,
        buildNotif: (RuntimeTelemetry) -> Notification,
        stopSelf: () -> Unit
    ) {
        setLastPhase(telemetry.phase)
        setLastMs(System.currentTimeMillis())
        // Channel first: Application.onCreate no longer creates it synchronously
        // (netreg 4ccd722 — the binder call ANR'd handleBindApplication), so the
        // memoized call here is instant when the background initializer won the
        // race and only does the work itself when it lost.
        createChannel(service)
        val notif = buildNotif(telemetry)
        val typed = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceCompat.startForeground(
                    service, ArenaVpnService.NOTIFICATION_ID, notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                service.startForeground(ArenaVpnService.NOTIFICATION_ID, notif)
            }
        }
        if (typed.isSuccess) return
        val untyped = runCatching { service.startForeground(ArenaVpnService.NOTIFICATION_ID, notif) }
        if (untyped.isSuccess) return
        if (!getRefusalLogged()) {
            setRefusalLogged(true)
            val cause = typed.exceptionOrNull()
            LogBuffer.append("ERROR",
                "[Service] startForeground refused (${cause?.javaClass?.simpleName}: ${cause?.message}); stopping instead of waiting for the OS kill")
        }
        stopSelf()
    }

    fun updateForegroundNotification(
        service: ArenaVpnService,
        telemetry: RuntimeTelemetry,
        getLastPhase: () -> TunnelPhase,
        setLastPhase: (TunnelPhase) -> Unit,
        getLastMs: () -> Long,
        setLastMs: (Long) -> Unit,
        isInteractive: () -> Boolean,
        buildNotif: (RuntimeTelemetry) -> Notification
    ) {
        val now = System.currentTimeMillis()
        val phaseChanged = telemetry.phase != getLastPhase()
        if (!phaseChanged && (!isInteractive() || now - getLastMs() < 3_000L)) return
        setLastPhase(telemetry.phase)
        setLastMs(now)
        val nm = service.getSystemService(NotificationManager::class.java) ?: return
        nm.notify(ArenaVpnService.NOTIFICATION_ID, buildNotif(telemetry))
    }

    fun stopForegroundCompat(service: ArenaVpnService) {
        ServiceCompat.stopForeground(service, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }

    fun buildStatusNotification(service: ArenaVpnService, telemetry: RuntimeTelemetry, cachedLang: AppLanguage): Notification {
        val lang = cachedLang
        val strings = stringsFor(lang)
        val locBadge = if (telemetry.exitCountry.isNotBlank()) " • ${FormatUtils.countryFlag(telemetry.exitCountry)} ${telemetry.exitCountry}" else ""
        val title = "Arena • ${telemetry.protocolSummary}$locBadge"
        val body = when {
            telemetry.phase == TunnelPhase.CONNECTED && telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT && telemetry.shroudlyIpBlockService.isNotBlank() ->
                if (lang == AppLanguage.PERSIAN) "مسدودیت IP در «${telemetry.shroudlyIpBlockService}» — سوییچ به Aether را بزنید" else "IP block on ${telemetry.shroudlyIpBlockService} — tap Switch to Aether"
            telemetry.phase == TunnelPhase.CONNECTED ->
                "↓ ${FormatUtils.formatBytes(telemetry.downBytes)} (${FormatUtils.formatSpeed(telemetry.downSpeedBps)})  ↑ ${FormatUtils.formatBytes(telemetry.upBytes)} (${FormatUtils.formatSpeed(telemetry.upSpeedBps)})"
            telemetry.phase == TunnelPhase.ERROR -> telemetry.lastError.ifBlank { strings.statusError }
            telemetry.autoPilotStageLabel.isNotBlank() -> telemetry.autoPilotStageLabel
            else -> strings.phaseLabel(telemetry.phase)
        }
        val isShroudlyDirect = telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT && telemetry.shroudlyChainMode == ShroudlyChainMode.DIRECT
        val secondLabel = when {
            isShroudlyDirect -> if (lang == AppLanguage.PERSIAN) "+ تغییر IP (WARP)" else "+ Chain WARP"
            telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT || telemetry.engineMode == CoreEngineMode.VLESS_ENGINE -> if (lang == AppLanguage.PERSIAN) "سوییچ به Aether" else "Switch to Aether"
            else -> if (lang == AppLanguage.PERSIAN) "پروفایل بعدی" else "Next Profile"
        }
        val secondIntent = when {
            isShroudlyDirect -> service.chainShroudlyExitPendingIntent
            telemetry.engineMode == CoreEngineMode.SHROUDLY_DIRECT || telemetry.engineMode == CoreEngineMode.VLESS_ENGINE -> service.switchToAetherPendingIntent
            else -> service.switchProfilePendingIntent
        }
        return NotificationCompat.Builder(service, CHANNEL_VPN_STATUS)
            .setSmallIcon(R.drawable.ic_arena_tile)
            .setContentTitle(title)
            .setContentText(body)
            .setContentIntent(service.openAppPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, strings.widgetStop, service.stopTunnelPendingIntent)
            .addAction(0, secondLabel, secondIntent)
            .build()
    }
}
