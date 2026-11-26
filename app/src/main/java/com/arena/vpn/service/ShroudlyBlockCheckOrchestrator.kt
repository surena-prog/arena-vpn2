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

internal suspend fun ArenaVpnService.runShroudlyBlockCheckScanInternal(packRaw: String? = null, customHosts: String? = null) {
        if (!blockCheckInFlight.compareAndSet(false, true)) return
        val isWifiGuard = isWifiModemGuardActive(ArenaRepository.loadStore(this).settings)
        // `BUG-2026-252`: bounded governor. A refused permit must surface as "busy", never as a
        // silent no-op with the in-flight latch left set (which used to wedge every later check).
        try {
            val ran = ModemConcurrencyLimiter.withPermit(isWifiGuard) {
                runBlockCheckInternalLocked(packRaw, customHosts)
                true
            }
            if (ran != true) {
                blockCheckInFlight.set(false)
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[BlockCheck] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.CPE_GUARD_CAPPED} " +
                        "check skipped: heavy-probe permit not available within " +
                        "${ModemConcurrencyLimiter.PERMIT_WAIT_TIMEOUT_MS / 1000}s (another scan holds it)"
                )
                broadcastBlockCheckState(
                    ShroudlyBlockCheckState(
                        running = false,
                        completed = false,
                        error = "busy"
                    )
                )
            }
        } catch (t: Throwable) {
            blockCheckInFlight.set(false)
            throw t
        }
    }

    private suspend fun ArenaVpnService.runBlockCheckInternalLocked(packRaw: String?, customHosts: String?) {
        activeBackgroundOps++
        try {
            val store = ArenaRepository.loadStore(this)
            val isFa = store.settings.language == AppLanguage.PERSIAN
            val pack = packRaw?.let { raw ->
                ShroudlyBlockCheckPack.entries.firstOrNull { it.name == raw }
            } ?: store.settings.shroudlyBlockCheckPack
            val hostsCsv = if (customHosts != null) {
                val validated = ShroudlyEngineSession.validateCustomBlockCheckHosts(customHosts)
                if (validated.isFailure) {
                    broadcastBlockCheckState(ShroudlyBlockCheckState(pack = pack, error = validated.exceptionOrNull()?.message ?: "Invalid hostnames"))
                    return
                }
                validated.getOrThrow().joinToString(",")
            } else pack.hostsCsv
            val hostCount = hostsCsv.split(',').count { it.isNotBlank() }.coerceAtLeast(1)
            val token = synchronized(blockCheckValidityLock) {
                val id = blockCheckValidity.begin(blockCheckNetworkSignature())
                if (id.isNotBlank()) broadcastBlockCheckState(ShroudlyBlockCheckState(running = true, customTargets = customHosts != null, pack = pack, totalHosts = hostCount, validityToken = id))
                else broadcastBlockCheckState(ShroudlyBlockCheckState(pack = pack, error = "No observable physical network; scan unavailable"))
                id
            }
            if (token.isBlank()) return
            val isCurrent: () -> Boolean = { synchronized(blockCheckValidityLock) { blockCheckValidity.accepts(token, blockCheckNetworkSignature()) } }
            val publishProgress: (ShroudlyBlockCheckState) -> Unit = { progress ->
                synchronized(blockCheckValidityLock) {
                    if (!progress.completed && blockCheckValidity.accepts(token, blockCheckNetworkSignature()))
                        broadcastBlockCheckState(progress.copy(customTargets = customHosts != null, validityToken = token))
                }
            }

            val live = activeShroudlySession?.takeIf { it.isRunning }
            val res = if (live != null) {
                live.runBlockCheck(
                    hostsCsv = hostsCsv,
                    pack = pack,
                    onProgress = publishProgress,
                    isCurrent = isCurrent
                )
            } else {
                ShroudlyEngineSession.runStandaloneBlockCheck(
                    context = applicationContext,
                    settings = store.settings,
                    pack = pack,
                    hostsCsv = hostsCsv,
                    onProgress = publishProgress,
                    onSession = { temporaryBlockCheckSession = it },
                    isCurrent = isCurrent
                )
            }

            res.onSuccess { done ->
                if (done.openedCount <= 0) {
                    val zeroErr = if (isFa) {
                        "۰ از ${done.totalHosts} دامنه باز شد — آی‌پی مقصد در این اپراتور مسدود است؛ زنجیره‌سازی خروج (+WARP یا +VLESS) را روشن کنید"
                    } else {
                        "0/${done.totalHosts} hosts opened — destination IPs appear blocked on this ISP; enable Exit Chaining (+WARP / +VLESS)"
                    }
                    synchronized(blockCheckValidityLock) {
                        blockCheckValidity.invalidate()
                        broadcastBlockCheckState(done.copy(customTargets = customHosts != null, validityToken = "", error = zeroErr))
                    }
                    sendOpResult("shroudly_blockcheck", false, zeroErr)
                    return@onSuccess
                }
                val accepted = synchronized(blockCheckValidityLock) {
                    if (blockCheckValidity.complete(token, blockCheckNetworkSignature(), done.recommendedC11Strategy)) {
                        broadcastBlockCheckState(done.copy(customTargets = customHosts != null, validityToken = token))
                        true
                    } else {
                        if (blockCheckValidity.invalidate()) broadcastBlockCheckState(ShroudlyBlockCheckState(pack = pack, error = "Network changed; run BlockCheck again"))
                        false
                    }
                }
                if (!accepted) return@onSuccess
                val packTitle = if (isFa) pack.labelFa else pack.labelEn
                val msg = if (isFa) {
                    "اسکن ${if (customHosts != null) "دامنه‌های دلخواه" else packTitle} پایان یافت: ${done.openedCount}/${done.totalHosts} دامنه باز شد • پیشنهاد: ${done.recommendedPreset.badge}"
                } else {
                    "${if (customHosts != null) "Custom host" else packTitle} scan complete: ${done.openedCount}/${done.totalHosts} hosts opened • Recommended: ${done.recommendedPreset.badge}"
                }
                sendOpResult("shroudly_blockcheck", done.openedCount > 0, msg)
            }.onFailure { err ->
                val errMsg = err.message ?: "BlockCheck failed"
                synchronized(blockCheckValidityLock) {
                    if (blockCheckValidity.accepts(token, blockCheckNetworkSignature())) {
                        blockCheckValidity.invalidate()
                        broadcastBlockCheckState(ShroudlyBlockCheckState(pack = pack, error = errMsg))
                    }
                }
                val msg = if (isFa) {
                    "خطا در اسکن BlockCheck: $errMsg"
                } else {
                    "BlockCheck scan failed: $errMsg"
                }
                sendOpResult("shroudly_blockcheck", false, msg)
            }
        } finally {
            blockCheckInFlight.set(false)
            activeBackgroundOps--
        }
    }
