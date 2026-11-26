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


internal fun ArenaVpnService.handleShroudlyIpBlockAlertInternal(generation: Long, alert: ShroudlyIpBlockAlert) {
        if (sessionGeneration.get() != generation) return
        val store = ArenaRepository.loadStore(this)
        if (!store.settings.shroudlyDetectIpBlocks) return

        latestShroudlyBlockAlert = alert
        val isFa = store.settings.language == AppLanguage.PERSIAN

        if (store.settings.shroudlyAutoFallbackToAether) {
            val fallbackAction = store.settings.shroudlyFallbackAction
            val targetChain = fallbackAction.targetChainModeOrNull()
            sessionAutoRecoveries++
            if (targetChain != null) {
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[Smart Fallback] IP block detected for ${alert.serviceName} (${alert.sampleEndpoint}) — auto-chaining Shroudly -> ${targetChain.name}"
                )
                ArenaRepository.saveStore(
                    this,
                    store.copy(
                        settings = store.settings.copy(
                            engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                            shroudlyChainMode = targetChain
                        )
                    ),
                    previous = store
                )
                sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
                val msg = if (isFa) {
                    "مسدودیت IP در «${alert.serviceName}» تشخیص داده شد؛ ارتقای خودکار به Shroudly ${targetChain.shortBadge} انجام شد"
                } else {
                    "IP block detected on ${alert.serviceName}; auto-upgraded to Shroudly ${targetChain.shortBadge}"
                }
                sendOpResult("shroudly_fallback", true, msg)
                launchFreshConnectSession(
                    explicitProfileId = null,
                    explicitEngineMode = CoreEngineMode.SHROUDLY_DIRECT,
                    keepExistingTun = store.settings.vpnMode == VpnRunMode.TUN_VPN,
                    isWatchdogSoftRebind = true
                )
            } else {
                ShroudlyLogBuffer.append(
                    "WARN",
                    "[Smart Fallback] IP/Stateful block detected for ${alert.serviceName} (${alert.sampleEndpoint}) — auto-switching to Aether Tunnel"
                )
                ArenaRepository.saveStore(
                    this,
                    store.copy(settings = store.settings.copy(engineMode = CoreEngineMode.AETHER_TUNNEL)),
                    previous = store
                )
                sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))
                val msg = if (isFa) {
                    "مسدودیت IP در «${alert.serviceName}» تشخیص داده شد؛ سوییچ خودکار به تونل Aether انجام شد"
                } else {
                    "IP block detected on ${alert.serviceName}; auto-switched to Aether Tunnel"
                }
                sendOpResult("shroudly_fallback", true, msg)
                launchFreshConnectSession(
                    explicitProfileId = null,
                    explicitEngineMode = CoreEngineMode.AETHER_TUNNEL,
                    keepExistingTun = store.settings.vpnMode == VpnRunMode.TUN_VPN,
                    isWatchdogSoftRebind = true
                )
            }
        } else {
            val msg = if (isFa) {
                "سرویس «${alert.serviceName}» نیاز به تغییر IP دارد — از بنر صفحه اصلی لایه WARP/Aether را فعال کنید"
            } else {
                "${alert.serviceName} requires an IP-changing exit — tap +WARP or Use Aether on Home"
            }
            sendOpResult("shroudly_ip_block", false, msg)
        }
    }

    internal fun ArenaVpnService.probeShroudlyExit(
        session: ShroudlyEngineSession
    ): Result<ArenaVpnService.QuadExitInfo> = probeLocalSocksExit(

    port = session.boundSocksPort,
    auth = session.sessionAuth,
    timeoutMs = 3800
)

internal fun ArenaVpnService.probeLocalSocksExit(
    port: Int,
    auth: ShroudlySocksAuth?,
    timeoutMs: Int = 5500
): Result<ArenaVpnService.QuadExitInfo> = probeWarmSocksExitInternal(port, auth, timeoutMs)

internal fun ArenaVpnService.probeWarmSocksExitInternal(
    port: Int,
    auth: ShroudlySocksAuth?,
    timeoutMs: Int = 5500
): Result<ArenaVpnService.QuadExitInfo> = runCatching {
    require(port > 0) { "Local SOCKS5 port not bound" }
    // Primary: Cloudflare /cdn-cgi/trace over HTTP/1.1 Keep-Alive!
    // Request #1 warms up the full tunnel + TLS session and extracts ip/loc/colo/warp;
    // Request #2 & #3 measure pure 1-RTT first-byte latency on the already-warm open stream
    // (matching Speedtest / Real Delay instead of 6-8x cold TCP + TLS + WS handshake time!).
    val primary = runCatching {
        Socket(java.net.Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            raw.soTimeout = timeoutMs
            com.arena.vpn.shroudly.ShroudlySocks5Client.connect(raw, "1.1.1.1", 443, auth)
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(raw, "one.one.one.one", 443, true) as javax.net.ssl.SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                serverNames = listOf(javax.net.ssl.SNIHostName("one.one.one.one"))
            }
            ssl.startHandshake()
            WarmHttpProbe.executeKeepAliveTraceProbe(
                inp = ssl.inputStream,
                out = ssl.outputStream,
                hostHeader = "one.one.one.one"
            )
        }
    }
    if (primary.isSuccess) return@runCatching primary.getOrThrow()
    if (primary.exceptionOrNull() is java.net.ConnectException) {
        throw primary.exceptionOrNull() ?: IllegalStateException(primary.toString())
    }

    // Fallback #1 for Cloudflare Worker VLESS configs without ProxyIP (where 1.1.1.1 is CF-restricted):
    // ipinfo.io runs on Google Cloud so CF Workers can reach it directly!
    val ipinfoFallback = runCatching {
        Socket(java.net.Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            raw.soTimeout = timeoutMs
            com.arena.vpn.shroudly.ShroudlySocks5Client.connect(raw, "ipinfo.io", 443, auth)
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(raw, "ipinfo.io", 443, true) as javax.net.ssl.SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                serverNames = listOf(javax.net.ssl.SNIHostName("ipinfo.io"))
            }
            ssl.startHandshake()
            val out = ssl.outputStream
            val inp = ssl.inputStream
            val req1 = (
                "GET /json HTTP/1.1\r\n" +
                    "Host: ipinfo.io\r\n" +
                    "User-Agent: curl/8.5.0\r\n" +
                    "Connection: keep-alive\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            val tReq1 = System.nanoTime()
            out.write(req1)
            out.flush()
            val msg1 = WarmHttpProbe.readHttp11Response(inp, isHead = false)
            var bestRttMs = ((msg1.firstByteNano - tReq1) / 1_000_000L).coerceAtLeast(1L)

            if (msg1.canKeepAlive) {
                runCatching {
                    val reqWarm = (
                        "HEAD / HTTP/1.1\r\n" +
                            "Host: ipinfo.io\r\n" +
                            "User-Agent: curl/8.5.0\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.ISO_8859_1)
                    val tWarm = System.nanoTime()
                    out.write(reqWarm)
                    out.flush()
                    val msgWarm = WarmHttpProbe.readHttp11Response(inp, isHead = true)
                    val warmMs = ((msgWarm.firstByteNano - tWarm) / 1_000_000L).coerceAtLeast(1L)
                    bestRttMs = minOf(bestRttMs, warmMs)
                }
            }

            val jsonStart = msg1.body.indexOf('{')
            require(jsonStart >= 0) { "Invalid ipinfo response" }
            val obj = parseJsonObj(msg1.body.substring(jsonStart))
            val ip = obj?.get("ip")?.jsonPrimitive?.contentOrNull.orEmpty()
            require(ip.isNotBlank()) { "Empty ipinfo IP" }
            val cc = obj?.get("country")?.jsonPrimitive?.contentOrNull.orEmpty()
            ArenaVpnService.QuadExitInfo(ip = ip, country = cc, colo = "", rttMs = bestRttMs, warp = false)
        }
    }
    if (ipinfoFallback.isSuccess) return@runCatching ipinfoFallback.getOrThrow()

    // Fallback #2 (`BUG-2026-127`): `api.ipify.org` (AWS/Heroku) when `ipinfo.io` rate-limits shared Worker IPs
    val ipifyFallback = runCatching {
        Socket(java.net.Proxy.NO_PROXY).use { raw ->
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            raw.soTimeout = timeoutMs
            com.arena.vpn.shroudly.ShroudlySocks5Client.connect(raw, "api.ipify.org", 443, auth)
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(raw, "api.ipify.org", 443, true) as javax.net.ssl.SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                serverNames = listOf(javax.net.ssl.SNIHostName("api.ipify.org"))
            }
            ssl.startHandshake()
            val out = ssl.outputStream
            val inp = ssl.inputStream
            val req1 = (
                "GET /?format=json HTTP/1.1\r\n" +
                    "Host: api.ipify.org\r\n" +
                    "User-Agent: curl/8.5.0\r\n" +
                    "Connection: keep-alive\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            val tReq1 = System.nanoTime()
            out.write(req1)
            out.flush()
            val msg1 = WarmHttpProbe.readHttp11Response(inp, isHead = false)
            var bestRttMs = ((msg1.firstByteNano - tReq1) / 1_000_000L).coerceAtLeast(1L)
            if (msg1.canKeepAlive) {
                runCatching {
                    val req2 = (
                        "GET /?format=json HTTP/1.1\r\n" +
                            "Host: api.ipify.org\r\n" +
                            "User-Agent: curl/8.5.0\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.ISO_8859_1)
                    val t2 = System.nanoTime()
                    out.write(req2)
                    out.flush()
                    val msg2 = WarmHttpProbe.readHttp11Response(inp, isHead = false)
                    val warmMs = ((msg2.firstByteNano - t2) / 1_000_000L).coerceAtLeast(1L)
                    bestRttMs = minOf(bestRttMs, warmMs)
                }
            }
            val ip = Regex(""""ip"\s*:\s*"([^"]+)"""").find(msg1.body)?.groupValues?.getOrNull(1).orEmpty()
            require(ip.isNotBlank()) { "Empty ipify IP" }
            ArenaVpnService.QuadExitInfo(ip = ip, country = "", colo = "", rttMs = bestRttMs, warp = false)
        }
    }
    if (ipifyFallback.isSuccess) return@runCatching ipifyFallback.getOrThrow()

    // Fallback #3: Google `www.gstatic.com` `/generate_204` warm 1-RTT HTTP/1.1 Keep-Alive latency probe
    // (guaranteed unthrottled on 100% of Cloudflare Workers & VPSes even when IP-lookup APIs 429)
    Socket(java.net.Proxy.NO_PROXY).use { raw ->
        raw.tcpNoDelay = true
        raw.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
        raw.soTimeout = timeoutMs
        com.arena.vpn.shroudly.ShroudlySocks5Client.connect(raw, "www.gstatic.com", 443, auth)
        val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
            .createSocket(raw, "www.gstatic.com", 443, true) as javax.net.ssl.SSLSocket
        ssl.sslParameters = ssl.sslParameters.apply {
            serverNames = listOf(javax.net.ssl.SNIHostName("www.gstatic.com"))
        }
        ssl.startHandshake()
        val out = ssl.outputStream
        val inp = ssl.inputStream
        val reqKeep = (
            "GET /generate_204 HTTP/1.1\r\n" +
                "Host: www.gstatic.com\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: keep-alive\r\n\r\n"
            ).toByteArray(Charsets.ISO_8859_1)
        val reqClose = (
            "GET /generate_204 HTTP/1.1\r\n" +
                "Host: www.gstatic.com\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.ISO_8859_1)
        val t1 = System.nanoTime()
        out.write(reqKeep)
        out.flush()
        val m1 = WarmHttpProbe.readHttp11Response(inp, isHead = false)
        require(m1.statusCode in 200..299) { "HTTP ${m1.statusCode} from gstatic" }
        var bestRttMs = ((m1.firstByteNano - t1) / 1_000_000L).coerceAtLeast(1L)
        if (m1.canKeepAlive) {
            runCatching {
                val t2 = System.nanoTime()
                out.write(reqClose)
                out.flush()
                val m2 = WarmHttpProbe.readHttp11Response(inp, isHead = false)
                if (m2.statusCode in 200..299) {
                    val ms2 = ((m2.firstByteNano - t2) / 1_000_000L).coerceAtLeast(1L)
                    bestRttMs = minOf(bestRttMs, ms2)
                }
            }
        }
        ArenaVpnService.QuadExitInfo(ip = "", country = "", colo = "", rttMs = bestRttMs, warp = false)
    }
}

