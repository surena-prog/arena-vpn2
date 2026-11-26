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
import com.arena.vpn.R
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.service.ArenaIpc
import com.arena.vpn.ui.VpnPermissionLaunchActivity

class ArenaCompactWidgetProvider : AppWidgetProvider() {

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

    // BUG-2026-140: every click target uses PendingIntent.getActivity to
    // VpnPermissionLaunchActivity; custom broadcast actions on this exported
    // receiver are removed so third-party apps cannot toggle the VPN.

    companion object {
        fun updateAllWidgets(context: Context) {
            runCatching {
                val mgr = AppWidgetManager.getInstance(context) ?: return
                val ids = mgr.getAppWidgetIds(ComponentName(context, ArenaCompactWidgetProvider::class.java))
                for (id in ids) {
                    runCatching { renderWidget(context, mgr, id) }
                }
            }
        }

        private fun renderWidget(context: Context, mgr: AppWidgetManager, widgetId: Int) {
            val runtime = ArenaRepository.loadRuntime(context)
            val views = RemoteViews(context.packageName, R.layout.widget_arena_compact)

            when {
                runtime.phase == TunnelPhase.CONNECTED -> {
                    views.setInt(R.id.widget_compact_orb, "setBackgroundResource", R.drawable.bg_widget_orb_active)
                    val label = runtime.exitCountry.ifBlank { "ON" }
                    views.setTextViewText(R.id.widget_compact_label, label)
                }
                runtime.phase.isConnectingPhase -> {
                    views.setInt(R.id.widget_compact_orb, "setBackgroundResource", R.drawable.bg_widget_orb_connecting)
                    views.setTextViewText(R.id.widget_compact_label, "...")
                }
                else -> {
                    views.setInt(R.id.widget_compact_orb, "setBackgroundResource", R.drawable.bg_widget_orb_idle)
                    views.setTextViewText(R.id.widget_compact_label, "OFF")
                }
            }

            val toggleIntent = Intent(context, VpnPermissionLaunchActivity::class.java).apply {
                action = ArenaIpc.ACTION_SURFACE_TOGGLE
                data = Uri.parse("arena://widget/compact/toggle/$widgetId")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(ArenaIpc.EXTRA_WIDGET_ID, widgetId)
            }
            val togglePi = PendingIntent.getActivity(
                context,
                4000 + widgetId,
                toggleIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widget_compact_root, togglePi)
            views.setOnClickPendingIntent(R.id.widget_compact_orb, togglePi)
            mgr.updateAppWidget(widgetId, views)
        }
    }
}
