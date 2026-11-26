package com.arena.vpn.service

import android.content.ComponentName
import android.content.Context
import android.service.quicksettings.TileService
import com.arena.vpn.widget.ArenaCompactWidgetProvider
import com.arena.vpn.widget.ArenaControlWidgetProvider

/**
 * Sprint 1 Slice 7 — widget + QS tile refresh extracted 1:1.
 *
 * Previously inline in ArenaVpnService.refreshExternalSurfaces (8 lines).
 */
object WidgetRefreshManager {
    fun refresh(context: Context) {
        ArenaControlWidgetProvider.updateAllWidgets(context)
        ArenaCompactWidgetProvider.updateAllWidgets(context)
        runCatching {
            TileService.requestListeningState(
                context,
                ComponentName(context, ArenaTileService::class.java)
            )
        }
    }
}
