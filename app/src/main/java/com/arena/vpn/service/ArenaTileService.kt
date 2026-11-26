package com.arena.vpn.service

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.ui.VpnPermissionLaunchActivity
import com.arena.vpn.util.FormatUtils

class ArenaTileService : TileService() {

    private var liveReceiverRegistered = false

    private val liveStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            syncTileState()
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        registerLiveReceiver()
        syncTileState()
    }

    override fun onStopListening() {
        unregisterLiveReceiver()
        super.onStopListening()
    }

    override fun onDestroy() {
        unregisterLiveReceiver()
        super.onDestroy()
    }

    private fun registerLiveReceiver() {
        if (liveReceiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(ArenaIpc.BROADCAST_TELEMETRY)
            addAction(ArenaIpc.BROADCAST_STORE_UPDATED)
        }
        runCatching {
            ContextCompat.registerReceiver(
                this,
                liveStateReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            liveReceiverRegistered = true
        }
    }

    private fun unregisterLiveReceiver() {
        if (!liveReceiverRegistered) return
        liveReceiverRegistered = false
        runCatching { unregisterReceiver(liveStateReceiver) }
    }

    override fun onClick() {
        super.onClick()
        val runtime = ArenaRepository.loadRuntime(this)
        if (runtime.phase.isConnectedOrConnecting) {
            // Instant visual feedback + broadcast disconnect directly to live :vpn (no shade collapse needed!)
            syncTileState(optimisticPhase = TunnelPhase.DISCONNECTED)
            ArenaIpc.triggerDisconnect(this)
            return
        }

        if (isLocked) {
            unlockAndRun { launchConnectFromTile() }
        } else {
            launchConnectFromTile()
        }
    }

    private fun launchConnectFromTile() {
        val store = ArenaRepository.loadStore(this)
        syncTileState(optimisticPhase = TunnelPhase.STARTING)

        // Route all Quick Settings Tile connects through VpnPermissionLaunchActivity via
        // startActivityAndCollapse so Android 12–15 (targetSdk 35) & OEM ROMs (MIUI/HyperOS)
        // grant full foreground privilege to spawn the secondary :vpn process (and show VPN
        // consent dialog if needed) with zero screen flash!
        val intent = Intent(this, VpnPermissionLaunchActivity::class.java).apply {
            action = ArenaIpc.ACTION_SURFACE_CONNECT
            data = Uri.parse("arena://qs-tile/connect")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(ArenaIpc.EXTRA_ENGINE_MODE, store.settings.engineMode.name)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                5010,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun syncTileState(optimisticPhase: TunnelPhase? = null) {
        val tile = qsTile ?: return
        val store = ArenaRepository.loadStore(this)
        val strings = stringsFor(store.settings.language)
        val (_, surfaceBadge) = ArenaRepository.resolveIdleSurfaceSummary(store)
        val runtime = ArenaRepository.loadRuntime(this)
        val effectivePhase = optimisticPhase ?: runtime.phase

        tile.label = "Arena VPN"
        when {
            effectivePhase == TunnelPhase.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                val cc = if (runtime.exitCountry.isNotBlank()) {
                    " • ${FormatUtils.countryFlag(runtime.exitCountry)} ${runtime.exitCountry}"
                } else ""
                tile.subtitle = "${runtime.protocolSummary.ifBlank { surfaceBadge }}$cc"
            }
            effectivePhase.isConnectingPhase -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = strings.phaseLabel(effectivePhase)
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                tile.subtitle = surfaceBadge
            }
        }
        tile.updateTile()
    }
}
