package com.arena.vpn.service

import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.shroudly.ShroudlyLogBuffer
import hev.htproxy.TProxyService

/**
 * Wave 4 — TUN/HEV lifecycle extraction (slice 1+2+3).
 *
 * Owns `tunPfd` + HEV state + `currentTunSignature` that lived inline in
 * `ArenaVpnService` (9572 LOC). Slice 3 adds `syncUnderlying` and
 * `applySplitTunnel` (Slice 2 was signature + verified HEV stop).
 */
class TunManager(
    val tProxy: TProxyService = TProxyService()
) {
    @Volatile
    var tunPfd: ParcelFileDescriptor? = null
        private set

    @Volatile
    var currentHevSocksPort: Int = -1
    @Volatile
    var currentHevTcpOnly: Boolean = false
    @Volatile
    var currentHevAuthSig: String = ""

    @Volatile
    var currentTunSignature: String = ""
        private set

    fun bindPfd(pfd: ParcelFileDescriptor?) {
        tunPfd = pfd
    }

    fun setTunSignature(sig: String) {
        currentTunSignature = sig
    }

    fun clearTunSignature() {
        currentTunSignature = ""
    }

    fun clearHevState() {
        currentHevSocksPort = -1
        currentHevTcpOnly = false
        currentHevAuthSig = ""
    }

    fun isTunActive(): Boolean = tunPfd != null

    fun closeTunSilently() {
        val hadTun = tunPfd != null
        val sig = currentTunSignature
        tunPfd?.let { pfd ->
            runCatching { pfd.close() }
        }
        tunPfd = null
        clearHevState()
        clearTunSignature()
        if (hadTun) {
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTunEvent(
                eventId = com.arena.vpn.diagnostics.DiagnosticsLogIds.TUN_CLOSE,
                tunSig = sig,
                details = "closeTunSilently",
                level = "INFO"
            )
        }
    }

    fun needsTunRebuild(desiredSig: String): Boolean =
        tunPfd != null && currentTunSignature != desiredSig

    fun needsHevRestart(targetPort: Int, tcpOnly: Boolean, authSig: String): Boolean =
        !tProxy.TProxyIsRunning() ||
            currentHevSocksPort != targetPort ||
            currentHevTcpOnly != tcpOnly ||
            currentHevAuthSig != authSig

    fun stopHevVerified(stage: String): Boolean {
        if (!runCatching { TProxyService.ensureLoaded() }.getOrDefault(false)) return true
        if (!runCatching { tProxy.TProxyIsRunning() }.getOrDefault(false)) return true
        val accepted = runCatching { tProxy.TProxyStopService() }.getOrDefault(false)
        val stillRunning = runCatching { tProxy.TProxyIsRunning() }.getOrDefault(false)
        val outcome = HevStopGuard.evaluate(accepted = accepted, stillRunning = stillRunning)
        if (outcome.warn) {
            ShroudlyLogBuffer.append("WARN", "[HEV] id=${com.arena.vpn.diagnostics.DiagnosticsLogIds.FDSAN_GUARD} ${outcome.message} (stage=$stage)")
            com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTunEvent(
                eventId = com.arena.vpn.diagnostics.DiagnosticsLogIds.FDSAN_GUARD,
                tunSig = currentTunSignature,
                details = outcome.message.take(80),
                level = "WARN"
            )
        }
        return outcome.confirmed
    }

    suspend fun closeTunWithHevVerified(
        isWifiGuard: Boolean,
        detachUnderlying: () -> Unit,
        delayMs: suspend (Long) -> Unit
    ) {
        if (tunPfd == null) return
        stopHevVerified("teardown")
        clearHevState()
        clearTunSignature()
        val hadTun = tunPfd != null
        if (hadTun) {
            runCatching { detachUnderlying() }
            if (isWifiGuard) delayMs(220L)
        }
        tunPfd?.let { pfd -> runCatching { pfd.close() } }
        tunPfd = null
        if (hadTun) com.arena.vpn.diagnostics.ArenaFlightRecorder.recordTunEvent(
            eventId = com.arena.vpn.diagnostics.DiagnosticsLogIds.TUN_CLOSE,
            tunSig = "",
            details = "closeTunWithHevVerified",
            level = "INFO"
        )
    }

    /** Sprint 1 Slice 3 — moved 1:1 from ArenaVpnService.syncUnderlyingPhysicalNetwork (24 lines). */
    fun syncUnderlying(service: VpnService, optimizeStreaming: Boolean) {
        if (tunPfd == null) return
        val cm = service.getSystemService(ConnectivityManager::class.java)
        val primary = NetworkCacheStore.findPrimaryPhysicalNetwork(service)
        val caps = if (cm != null && primary != null) {
            runCatching { cm.getNetworkCapabilities(primary) }.getOrNull()
        } else null
        val isPrimaryUnmetered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
        val underlying = when {
            primary == null -> null
            optimizeStreaming && !isPrimaryUnmetered -> null
            else -> arrayOf(primary)
        }
        runCatching { service.setUnderlyingNetworks(underlying) }
    }

    /** Sprint 1 Slice 3 — moved 1:1 from ArenaVpnService.applySplitTunnelToBuilder (34 lines). */
    fun applySplitTunnel(
        builder: VpnService.Builder,
        settings: GlobalSettings,
        selfPackage: String,
        packageManager: PackageManager
    ) {
        val plan = AutoPilotSupervisor.resolveSplitTunnelPlan(
            mode = settings.splitTunnelMode,
            selfPackage = selfPackage,
            selectedApps = settings.selectedApps,
            isPackageInstalled = { pkg ->
                runCatching { packageManager.getApplicationInfo(pkg, 0); true }.getOrDefault(false)
            }
        )
        when (plan) {
            is AutoPilotSupervisor.SplitTunnelApplicationPlan.DisallowApps -> {
                var excludedSelf = false
                for (pkg in plan.packages) {
                    if (runCatching { builder.addDisallowedApplication(pkg) }.isSuccess && pkg == selfPackage) excludedSelf = true
                }
                if (!excludedSelf) builder.addDisallowedApplication(selfPackage)
            }
            is AutoPilotSupervisor.SplitTunnelApplicationPlan.AllowOnlyApps -> {
                var addedCount = 0
                for (pkg in plan.packages) {
                    if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) addedCount++
                }
                if (addedCount == 0) {
                    val fallbackErr = AutoPilotSupervisor.SplitTunnelApplicationPlan.InvalidEmptyAllowList(
                        messageFa = "در حالت «فقط برنامه‌های انتخابی» هیچ برنامه نصب‌شده‌ای یافت نشد.",
                        messageEn = "No installed apps matched 'Only Selected Apps' Split Tunnel."
                    )
                    error(fallbackErr.message(settings.language))
                }
            }
            is AutoPilotSupervisor.SplitTunnelApplicationPlan.InvalidEmptyAllowList -> error(plan.message(settings.language))
        }
    }
}
