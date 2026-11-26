package com.arena.vpn.service

import android.content.Intent
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.vless.VlessCleanIpScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Sprint 1 Slice 21 — VLESS cloud pool sync extracted 1:1 from ArenaVpnService.
 *
 * Owns `scheduleSilentVlessPoolSyncIfDue` + `runSyncVlessCleanPool`. Service keeps
 * orchestration and phase gating; this manager owns cloud-feed sync logic.
 */
object VlessPoolSyncManager {

    fun scheduleSilentVlessPoolSyncIfDue(service: ArenaVpnService) {
        service.serviceScope.launch(Dispatchers.IO) {
            delay(1_400L)
            if (service.currentTelemetry.phase != TunnelPhase.CONNECTED) return@launch
            val store = ArenaRepository.loadStore(service)
            if (!store.settings.vlessCloudFeedEnabled) return@launch
            val ageMs = System.currentTimeMillis() - store.settings.vlessPoolUpdatedAtEpochMs
            if (store.settings.vlessPoolUpdatedAtEpochMs > 0L &&
                ageMs in 0L until VlessCleanIpScanner.FEED_AUTO_SYNC_INTERVAL_MS
            ) {
                return@launch
            }
            runSyncVlessCleanPool(service, manualUserTrigger = false)
        }
    }

    suspend fun runSyncVlessCleanPool(service: ArenaVpnService, manualUserTrigger: Boolean) {
        if (!service.vlessPoolSyncInFlight.compareAndSet(false, true)) return
        service.activeBackgroundOps++
        try {
            val store = ArenaRepository.loadStore(service)
            val settings = store.settings
            val isFa = settings.language == AppLanguage.PERSIAN
            val connected = service.currentTelemetry.phase == TunnelPhase.CONNECTED

            val vlessLive = service.activeVlessSession?.takeIf { it.isRunning }
            val isVlessOuterExit = vlessLive != null && service.currentTunTargetPort == vlessLive.boundSocksPort
            val shroudlyLive = service.activeShroudlySession?.takeIf { it.isRunning }
            val isPureShroudlyDirect = shroudlyLive != null && service.activeJobId <= 0L && vlessLive == null
            val activeSocksPort = if (connected) {
                when {
                    isVlessOuterExit -> vlessLive?.boundSocksPort ?: 0
                    isPureShroudlyDirect -> shroudlyLive?.boundSocksPort ?: 0
                    else -> service.currentTunTargetPort.takeIf { it > 0 } ?: 0
                }
            } else 0
            val activeSocksAuth = if (connected) {
                SocksAuthResolver.socksAuthForActiveEndpoint(
                    activeSocksPort,
                    service.activeVlessSession,
                    service.activeGephSession,
                    service.activeShroudlySession
                )
            } else null

            val directProtectTcp: ((java.net.Socket) -> Unit)? = { sock ->
                service.protectTcpSocket(sock)
                Unit
            }
            val directProtectUdp: ((java.net.DatagramSocket) -> Unit)? = { dgram ->
                service.protectUdpSocket(dgram)
                Unit
            }

            var syncRes = VlessCleanIpScanner.syncPoolFromCloud(
                filesDir = service.filesDir,
                feedUrl = settings.vlessCloudFeedUrl,
                upstreamSocksPort = activeSocksPort,
                upstreamSocksAuth = activeSocksAuth,
                timeoutMs = if (activeSocksPort > 0) 5_500 else 4_200,
                protectSocket = if (activeSocksPort <= 0) directProtectTcp else null,
                protectDatagramSocket = if (activeSocksPort <= 0) directProtectUdp else null
            )
            if (syncRes.isFailure && activeSocksPort > 0 && manualUserTrigger) {
                syncRes = VlessCleanIpScanner.syncPoolFromCloud(
                    filesDir = service.filesDir,
                    feedUrl = settings.vlessCloudFeedUrl,
                    upstreamSocksPort = 0,
                    upstreamSocksAuth = null,
                    timeoutMs = 4_000,
                    protectSocket = directProtectTcp,
                    protectDatagramSocket = directProtectUdp
                )
            }

            if (syncRes.isSuccess) {
                val cache = syncRes.getOrThrow()
                ArenaRepository.recordVlessPoolSynced(service, cache)
                service.sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(service.packageName))
                if (manualUserTrigger) {
                    val msg = if (isFa) {
                        "استخر داخلی با آخرین آی‌پی‌ها بروز شد: ${cache.entries.size} سرور منتخب (از ${cache.totalSourceCount} آی‌پی فید) ✓"
                    } else {
                        "Internal pool synced: ${cache.entries.size} top nodes (from ${cache.totalSourceCount} feed IPs) ✓"
                    }
                    OpResultDispatcher.sendOpResult(service, service.packageName, "vless_pool_sync", true, msg) { service.sendBroadcast(it) }
                }
            } else {
                val fallbackCache = VlessCleanIpScanner.loadOrInitCachedPool(service.filesDir)
                if (settings.vlessPoolCachedCount <= 0 && fallbackCache.entries.isNotEmpty()) {
                    ArenaRepository.recordVlessPoolSynced(service, fallbackCache)
                    service.sendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(service.packageName))
                }
                if (manualUserTrigger) {
                    val msg = if (isFa) {
                        "فید گیت‌هاب در حال حاضر در دسترس نیست — استخر داخلی آماده به کار است و به محض اتصال تانل خودکار بروز می‌شود"
                    } else {
                        "Cloud feed currently unreachable — internal pool is ready and will auto-sync once connected"
                    }
                    OpResultDispatcher.sendOpResult(service, service.packageName, "vless_pool_sync", false, msg) { service.sendBroadcast(it) }
                }
            }
        } finally {
            service.vlessPoolSyncInFlight.set(false)
            service.activeBackgroundOps--
        }
    }
}
