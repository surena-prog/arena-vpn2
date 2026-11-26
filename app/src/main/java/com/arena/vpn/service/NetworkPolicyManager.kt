package com.arena.vpn.service

import android.content.Context
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.GlobalSettings

/**
 * Sprint 1 Slice 4+8 — Network policy helpers extracted 1:1 from ArenaVpnService.
 *
 * Owns `isWifiModemGuardActive` + wifiGuard propagation to live sessions.
 * Service keeps only high-level orchestration and session ownership.
 */
object NetworkPolicyManager {

    fun isWifiModemGuardActive(
        context: Context,
        settings: GlobalSettings,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity? = null
    ): Boolean {
        val onWifi = netIdentity?.isWifi ?: NetworkCacheStore.isPhysicalWifiActive(context)
        return settings.isWifiModemGuardEffective(onWifi)
    }

    /**
     * `BUG-2026-253`: the single source of truth for "does this engine start need a CPE guard?".
     *
     * Before this existed, each of the eighteen `ShroudlyEngineSession.start()` call sites was
     * individually responsible for passing `wifiModemGuard = isWifiModemGuardActive(...)`. Seven
     * of them had silently drifted out of sync — `HybridDetourHelper` (both hops),
     * `TunnelCascadeOrchestrator`'s rescue overlay, `TunnelOrchestrator`'s recovery hop,
     * `TunneledVlessRecovery`, and both repair paths in `VlessStandaloneOrchestrator`. On home
     * Wi-Fi those engines therefore started *without* `--router-safe`, i.e. with the full
     * 2048-connection / 48-extra-leg / 6-dial-try budget, which is exactly the shape that
     * saturates a consumer CPE's NAT table.
     *
     * Resolution is **fail-safe**: the guard is on unless the caller can prove it is not needed.
     * A settings read that fails, a network that cannot be classified, or an unknown transport all
     * resolve to `true`. Being over-cautious costs a little dial latency; being under-cautious
     * costs the household its internet.
     */
    fun cachedWifiGuard(
        context: Context,
        settings: GlobalSettings? = null,
        netIdentity: NetworkCacheStore.PhysicalNetworkIdentity? = null
    ): Boolean {
        // A manual pin always wins and needs no I/O.
        if (settings != null) {
            when (settings.routerSafeSensePolicy) {
                com.arena.vpn.model.AutoSenseToggleMode.FORCE_ON -> return true
                com.arena.vpn.model.AutoSenseToggleMode.FORCE_OFF -> return false
                com.arena.vpn.model.AutoSenseToggleMode.AUTO -> Unit
            }
        }
        val resolved = runCatching {
            val store = settings ?: com.arena.vpn.data.ArenaRepository.loadStore(context).settings
            val identity = netIdentity ?: runCatching {
                NetworkCacheStore.identifyPhysicalNetwork(context)
            }.getOrNull()
            isWifiModemGuardActive(context, store, identity)
        }.getOrNull()
        return resolved ?: true
    }

    /** Slice 8 — 1:1 from handlePhysicalNetworkChanged wifiGuard block (9 lines). */
    fun applyWifiGuardToSessions(
        wifiGuardNow: Boolean?,
        shroudlyOnChanged: (Boolean, String?) -> Unit,
        vlessGuard: (Boolean) -> Unit,
        gephGuard: (Boolean) -> Unit,
        temporaryOnChanged: (Boolean, String?) -> Unit,
        networkHash: String?
    ) {
        if (wifiGuardNow == null) return
        val scope = networkHash?.takeIf(NetworkCacheStore::isKnownNetworkHash)
        temporaryOnChanged(wifiGuardNow, scope)
        shroudlyOnChanged(wifiGuardNow, scope)
        vlessGuard(wifiGuardNow)
        gephGuard(wifiGuardNow)
    }
}
