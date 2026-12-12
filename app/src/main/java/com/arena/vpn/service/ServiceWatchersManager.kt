package com.arena.vpn.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.PowerManager
import androidx.core.content.ContextCompat
import com.arena.vpn.data.NetworkCacheStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Sprint 1 — God Object split (Slice 2: delegated).
 *
 * Extracted 1:1 from ArenaVpnService (9531 lines). Owns system watchers
 * and their mutable state (screenInteractive/powerSaveActive/lastSig).
 * Service keeps high-level policy (handlePhysicalNetworkChanged etc.)
 * and delegates via lambdas to avoid circular dependencies.
 */
internal class ServiceWatchersManager(
    private val service: Context,
    private val serviceScope: CoroutineScope,
    private val onRequestStop: () -> Unit,
    private val onSyncUnderlying: () -> Unit,
    private val onPhysicalChanged: suspend () -> Unit
) {
    private var screenPowerReceiver: BroadcastReceiver? = null
    private var controlCommandReceiver: BroadcastReceiver? = null
    private var physicalNetworkCallback: ConnectivityManager.NetworkCallback? = null

    // Registering a receiver / network callback is a binder transaction into
    // system_server. On congested systems the service main thread parked in
    // registerReceiver long enough to ANR the process before establish()
    // could ever run (netreg 2659ab4 ANR trace: main thread in
    // BinderProxy.transact -> registerReceiverWithFeature). All register
    // calls therefore run on serviceScope (IO); `closed` keeps a late launch
    // from re-registering after teardown.
    @Volatile
    private var closed = false
    private val physicalRequested = java.util.concurrent.atomic.AtomicBoolean(false)

    @Volatile
    var screenInteractive: Boolean = true
    @Volatile
    var powerSaveActive: Boolean = false

    @Volatile
    var lastObservedPhysicalSig: String = ""

    fun hasPhysicalWatcher(): Boolean = physicalRequested.get()

    fun registerScreenAndPowerWatcher(
        setStandby: (Boolean) -> Unit,
        wakeSignal: Channel<Unit>?,
        powerManager: PowerManager?,
        onScreenOn: (() -> Unit)? = null
    ) {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        screenInteractive = false
                        wakeSignal?.tryReceive()
                        setStandby(true)
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.appendRaw("INFO", "[STANDBY] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.SCREEN_OFF} standby=true")
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordStandbyTransition(entering = true, source = "screen_off")
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        screenInteractive = true
                        powerSaveActive = powerManager?.isPowerSaveMode ?: false
                        setStandby(false)
                        wakeSignal?.trySend(Unit)
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.appendRaw("INFO", "[STANDBY] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.SCREEN_ON} standby=false")
                        com.arena.vpn.diagnostics.ArenaFlightRecorder.recordStandbyTransition(entering = false, source = "screen_on")
                        runCatching { onScreenOn?.invoke() }
                    }
                    PowerManager.ACTION_POWER_SAVE_MODE_CHANGED -> {
                        powerSaveActive = powerManager?.isPowerSaveMode ?: false
                        if (screenInteractive) wakeSignal?.trySend(Unit)
                    }
                }
            }
        }
        serviceScope.launch {
            if (closed) return@launch
            runCatching {
                ContextCompat.registerReceiver(service, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                if (closed) runCatching { service.unregisterReceiver(receiver) } else screenPowerReceiver = receiver
            }
        }
    }

    fun registerControlCommandWatcher() {
        val filter = IntentFilter().apply { addAction(ArenaIpc.BROADCAST_CMD_DISCONNECT) }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action == ArenaIpc.BROADCAST_CMD_DISCONNECT) {
                    serviceScope.launch { onRequestStop() }
                }
            }
        }
        serviceScope.launch {
            if (closed) return@launch
            runCatching {
                ContextCompat.registerReceiver(service, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                if (closed) runCatching { service.unregisterReceiver(receiver) } else controlCommandReceiver = receiver
            }
        }
    }

    private fun observePrimaryPhysicalSignature(): String = runCatching {
        val primary = NetworkCacheStore.findPrimaryPhysicalNetwork(service) ?: return@runCatching "none"
        val id = NetworkCacheStore.identifyPhysicalNetwork(service)
        "${primary.networkHandle}:${id.networkHash}:${id.isWifi}"
    }.getOrDefault("none")

    private fun onPhysicalCallbackEvent(forceRoamCheck: Boolean) {
        val nextSig = observePrimaryPhysicalSignature()
        val prevSig = lastObservedPhysicalSig
        if (!forceRoamCheck && nextSig == prevSig && nextSig != "none") {
            onSyncUnderlying()
            return
        }
        lastObservedPhysicalSig = nextSig
        serviceScope.launch { onPhysicalChanged() }
        if (nextSig.contains("unknown") || nextSig == "none") {
            serviceScope.launch {
                delay(1_500L)
                val delayedSig = observePrimaryPhysicalSignature()
                if (delayedSig != lastObservedPhysicalSig && delayedSig != "none") {
                    lastObservedPhysicalSig = delayedSig
                    onPhysicalChanged()
                }
            }
        }
    }

    fun registerPhysicalNetworkWatcher() {
        val cm = service.getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        physicalRequested.set(true)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { onPhysicalCallbackEvent(false) }
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (!networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                    onPhysicalCallbackEvent(false)
            }
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) { onPhysicalCallbackEvent(false) }
            override fun onLost(network: Network) { onPhysicalCallbackEvent(true) }
        }
        serviceScope.launch {
            if (closed) return@launch
            runCatching {
                lastObservedPhysicalSig = observePrimaryPhysicalSignature()
                cm.registerNetworkCallback(req, cb)
                if (closed) runCatching { cm.unregisterNetworkCallback(cb) } else physicalNetworkCallback = cb
            }
        }
    }

    fun unregisterAll() {
        closed = true
        screenPowerReceiver?.let { runCatching { service.unregisterReceiver(it) } }
        controlCommandReceiver?.let { runCatching { service.unregisterReceiver(it) } }
        physicalNetworkCallback?.let { cb ->
            runCatching { service.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        screenPowerReceiver = null
        controlCommandReceiver = null
        physicalNetworkCallback = null
    }
}
