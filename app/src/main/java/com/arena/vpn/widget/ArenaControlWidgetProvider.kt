package com.arena.vpn.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.RemoteViews
import com.arena.vpn.MainActivity
import com.arena.vpn.R
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.service.ArenaIpc
import com.arena.vpn.ui.VpnPermissionLaunchActivity
import com.arena.vpn.util.FormatUtils

class ArenaControlWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        for (id in appWidgetIds) {
            renderWidget(context, appWidgetManager, id)
        }
    }

    override fun onAppWidgetOptionsChanged(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetId: Int,
        newOptions: Bundle
    ) {
        super.onAppWidgetOptionsChanged(context, appWidgetManager, appWidgetId, newOptions)
        renderWidget(context, appWidgetManager, appWidgetId)
    }

    // BUG-2026-140: there is no `getBroadcast` left anywhere in the app -- every
    // click target is a PendingIntent.getActivity to VpnPermissionLaunchActivity
    // -- so legacy custom broadcast branches in `onReceive` were reachable only by
    // third-party broadcasts against this exported AppWidgetProvider. Removed.

    companion object {
        fun updateAllWidgets(context: Context) {
            runCatching {
                val mgr = AppWidgetManager.getInstance(context) ?: return
                val ids = mgr.getAppWidgetIds(ComponentName(context, ArenaControlWidgetProvider::class.java))
                for (id in ids) {
                    runCatching { renderWidget(context, mgr, id) }
                }
            }
        }

        fun renderWidget(context: Context, mgr: AppWidgetManager, widgetId: Int) {
            val store = ArenaRepository.loadStore(context)
            val settings = store.settings
            val strings = stringsFor(settings.language)
            val runtime = ArenaRepository.loadRuntime(context)

            val pinnedId = settings.widgetProfileOverrides[widgetId]
            val (surfaceTitle, surfaceBadge) = ArenaRepository.resolveIdleSurfaceSummary(store, pinnedId)

            val views = RemoteViews(context.packageName, R.layout.widget_arena_control)

            // Apply user-configured widget background alpha (40%..100%)
            val alpha = ((settings.widgetOpacityPercent.coerceIn(40, 100) / 100.0) * 255).toInt()
            views.setInt(R.id.widget_bg_layer, "setImageAlpha", alpha)

            views.setTextViewText(R.id.widget_btn_cycle_profile, "$surfaceBadge ⟳")

            when {
                runtime.phase == TunnelPhase.CONNECTED -> {
                    views.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_status_active)
                    views.setTextViewText(R.id.widget_status_title, strings.statusConnected)
                    val subtitle = buildString {
                        if (settings.widgetShowIpAndCountry && runtime.exitCountry.isNotBlank()) {
                            append(FormatUtils.countryDisplay(runtime.exitCountry, runtime.exitColo))
                            if (runtime.rttMs > 0L) append(" • ${runtime.rttMs}ms")
                        } else {
                            append("↓ ${FormatUtils.formatBytes(runtime.downBytes)}  ↑ ${FormatUtils.formatBytes(runtime.upBytes)}")
                        }
                    }
                    views.setTextViewText(R.id.widget_status_sub, subtitle)
                    views.setInt(R.id.widget_btn_toggle, "setBackgroundResource", R.drawable.bg_widget_btn_active)
                    views.setTextViewText(R.id.widget_btn_toggle, strings.widgetStop)
                }

                runtime.phase.isConnectingPhase -> {
                    views.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_status_connecting)
                    views.setTextViewText(R.id.widget_status_title, strings.phaseLabel(runtime.phase))
                    views.setTextViewText(
                        R.id.widget_status_sub,
                        runtime.activeProfileName.ifBlank { surfaceTitle }
                    )
                    views.setInt(R.id.widget_btn_toggle, "setBackgroundResource", R.drawable.bg_widget_btn_connecting)
                    views.setTextViewText(R.id.widget_btn_toggle, strings.widgetStop)
                }

                else -> {
                    views.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_status_idle)
                    views.setTextViewText(R.id.widget_status_title, strings.statusDisconnected)
                    val sub = if (runtime.phase == TunnelPhase.ERROR && runtime.lastError.isNotBlank()) {
                        runtime.lastError
                    } else {
                        surfaceTitle
                    }
                    views.setTextViewText(R.id.widget_status_sub, sub)
                    views.setInt(R.id.widget_btn_toggle, "setBackgroundResource", R.drawable.bg_widget_btn_idle)
                    views.setTextViewText(R.id.widget_btn_toggle, strings.widgetConnect)
                }
            }

            // Open App click on brand/header/status text
            val openIntent = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                data = Uri.parse("arena://widget/open/$widgetId")
            }
            val openPi = PendingIntent.getActivity(
                context,
                1000 + widgetId,
                openIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widget_brand, openPi)
            views.setOnClickPendingIntent(R.id.widget_logo, openPi)
            views.setOnClickPendingIntent(R.id.widget_status_title, openPi)
            views.setOnClickPendingIntent(R.id.widget_status_sub, openPi)

            // Toggle VPN click -> Zero-chrome foreground trampoline Activity (Android 12-15 & MIUI safe!)
            val toggleIntent = Intent(context, VpnPermissionLaunchActivity::class.java).apply {
                action = ArenaIpc.ACTION_SURFACE_TOGGLE
                data = Uri.parse("arena://widget/control/toggle/$widgetId")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(ArenaIpc.EXTRA_WIDGET_ID, widgetId)
            }
            val togglePi = PendingIntent.getActivity(
                context,
                2000 + widgetId,
                toggleIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widget_btn_toggle, togglePi)

            // Cycle Profile click -> Zero-chrome foreground trampoline Activity (handles pinned & live reconnect!)
            val cycleIntent = Intent(context, VpnPermissionLaunchActivity::class.java).apply {
                action = ArenaIpc.ACTION_SURFACE_CYCLE
                data = Uri.parse("arena://widget/control/cycle/$widgetId")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(ArenaIpc.EXTRA_WIDGET_ID, widgetId)
            }
            val cyclePi = PendingIntent.getActivity(
                context,
                3000 + widgetId,
                cycleIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widget_btn_cycle_profile, cyclePi)

            mgr.updateAppWidget(widgetId, views)
        }
    }
}
