package com.arena.vpn.service

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.TileService
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.RuntimeTelemetry
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.model.VpnRunMode
import com.arena.vpn.widget.ArenaCompactWidgetProvider
import com.arena.vpn.widget.ArenaControlWidgetProvider

class ArenaBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            // Reset stale persisted runtime state after BOTH device reboot AND APK upgrade (`BUG-2026-005`)
            ArenaRepository.saveRuntime(
                context,
                RuntimeTelemetry(phase = TunnelPhase.DISCONNECTED)
            )
            ArenaControlWidgetProvider.updateAllWidgets(context)
            ArenaCompactWidgetProvider.updateAllWidgets(context)
            runCatching {
                TileService.requestListeningState(
                    context,
                    ComponentName(context, ArenaTileService::class.java)
                )
            }

            val store = ArenaRepository.loadStore(context)
            val consentReady = store.settings.vpnMode != VpnRunMode.TUN_VPN ||
                VpnService.prepare(context) == null
            if (action == Intent.ACTION_BOOT_COMPLETED && store.settings.autoConnectOnBoot && consentReady) {
                ArenaIpc.triggerConnect(context)
            }
        }
    }
}
