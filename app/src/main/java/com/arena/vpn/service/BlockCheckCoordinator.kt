package com.arena.vpn.service

import android.content.Context
import com.arena.vpn.data.NetworkCacheStore

/**
 * Sprint 1 Slice 6+9 — BlockCheck network-change helpers extracted 1:1.
 *
 * Previously inline in ArenaVpnService (~14+10 lines). Service keeps
 * blockCheckValidity + lock owner, coordinator only computes signature
 * and invalidation policy (service supplies validity via lambdas).
 */
object BlockCheckCoordinator {

    internal fun networkSignature(context: Context, hasPhysicalWatcher: Boolean): String = runCatching {
        if (!hasPhysicalWatcher) return@runCatching ""
        val network = NetworkCacheStore.findPrimaryPhysicalNetwork(context) ?: return@runCatching ""
        val identity = NetworkCacheStore.identifyPhysicalNetwork(context)
        if (!NetworkCacheStore.isKnownNetworkHash(identity.networkHash)) return@runCatching ""
        "${network.networkHandle}:${identity.networkHash}"
    }.getOrDefault("")

    /** Slice 9 — 1:1 from invalidateBlockCheckForNetworkChange (10 lines). */
    internal fun invalidateForNetworkChange(
        lock: Any,
        validity: ShroudlyScanValidity,
        onBroadcast: (com.arena.vpn.model.ShroudlyBlockCheckState) -> Unit,
        onSessionsInvalidated: () -> Unit
    ) {
        val invalidated = synchronized(lock) {
            val changed = validity.invalidate()
            if (changed) onBroadcast(com.arena.vpn.model.ShroudlyBlockCheckState(error = "Network changed; run BlockCheck again"))
            changed
        }
        if (invalidated) onSessionsInvalidated()
    }
}
