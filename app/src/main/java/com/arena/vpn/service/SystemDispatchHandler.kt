package com.arena.vpn.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.arena.vpn.ArenaApplication
import com.arena.vpn.MainActivity
import com.arena.vpn.R
import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.core.ArenaNative
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.geph.GephRelayEvent
import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.geph.GephRelaySnapshot
import com.arena.vpn.i18n.stringsFor
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyChainPlanner
import com.arena.vpn.shroudly.ShroudlyChainTarget
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlyIpBlockAlert
import com.arena.vpn.shroudly.VlessScanBudget
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import com.arena.vpn.shroudly.ShroudlyNative
import com.arena.vpn.shroudly.ShroudlySocksAuth
import com.arena.vpn.util.FormatUtils
import com.arena.vpn.vless.VlessCleanIpScanner
import com.arena.vpn.vless.VlessCleanEndpointMemory
import com.arena.vpn.vless.VlessNetworkScope
import com.arena.vpn.vless.VlessWsConfig
import com.arena.vpn.vless.VlessSessionWatchdog
import com.arena.vpn.vless.VlessStreamHealth
import com.arena.vpn.vless.VlessWsEngineSession
import com.arena.vpn.widget.ArenaCompactWidgetProvider
import com.arena.vpn.widget.ArenaControlWidgetProvider
import hev.htproxy.TProxyService
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.coroutineContext

internal fun ArenaVpnService.handleSystemAlwaysOnStartInternal() {
        idleRecycleJob?.cancel()
        if (isTunnelBusyOrActive()) {
            promoteToForeground(currentTelemetry)
            return
        }
        var store = ArenaRepository.loadStore(this)
        // Android OS Always-On VPN + Lockdown requires an established TUN interface (`tun0`)
        // so phone traffic is never locked out in Proxy-Only mode.
        if (store.settings.vpnMode != VpnRunMode.TUN_VPN) {
            val base = store
            store = store.copy(settings = store.settings.copy(vpnMode = VpnRunMode.TUN_VPN))
            ArenaRepository.saveStore(this, store, previous = base)
            sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
        }
        val engine = store.settings.engineMode
        val summary = when (engine) {
            CoreEngineMode.SHROUDLY_DIRECT -> "Shroudly Direct"
            CoreEngineMode.VLESS_ENGINE -> "VLESS + WS"
            CoreEngineMode.AETHER_TUNNEL -> "Arena Core"
        }
        promoteToForeground(
            RuntimeTelemetry(
                phase = TunnelPhase.STARTING,
                engineMode = engine,
                protocolSummary = summary
            )
        )
        launchFreshConnectSession(
            explicitProfileId = null,
            explicitEngineMode = engine,
            keepExistingTun = false
        )
    }
