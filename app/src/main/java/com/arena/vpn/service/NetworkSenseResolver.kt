package com.arena.vpn.service

import android.content.Context
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.util.LogBuffer
import java.net.DatagramSocket
import java.net.Socket

/**
 * Sprint 1 Slice 12 — Network sense helpers extracted 1:1 from ArenaVpnService.
 *
 * Owns `resolveEffectiveStoreForActiveNetwork`. Service keeps Tun/protect
 * plumbing plus `latestNetworkSense` ownership.
 */
object NetworkSenseResolver {

    fun resolveEffectiveStore(
        context: Context,
        rawStore: PersistedStore,
        identityOverride: NetworkCacheStore.PhysicalNetworkIdentity? = null,
        forceRefresh: Boolean = false,
        isTunActive: Boolean,
        protectTcp: (Socket) -> Result<Unit>,
        protectUdp: (DatagramSocket) -> Result<Unit>,
        onSenseCaptured: (NetworkSenseSnapshot) -> Unit
    ): Pair<PersistedStore, SmartNetworkSense.EffectiveSenseConfig> {
        val netIdentity = identityOverride ?: NetworkCacheStore.identifyPhysicalNetwork(context)
        val sense: NetworkSenseSnapshot? = if (rawStore.settings.smartNetworkSenseEnabled || forceRefresh) {
            val prevCached = if (!forceRefresh && NetworkCacheStore.isKnownNetworkHash(netIdentity.networkHash)) {
                NetworkCacheStore.slotFor(context.filesDir, netIdentity)?.lastSense
                    ?.takeIf { SmartNetworkSense.isSenseFresh(it) }
            } else {
                null
            }
            if (prevCached != null) {
                prevCached
            } else {
                val measured = SmartNetworkSense.resolveOrProbe(
                    filesDir = context.filesDir,
                    identity = netIdentity,
                    forceRefresh = forceRefresh,
                    protectTcp = { sock -> if (isTunActive) protectTcp(sock).getOrThrow() },
                    protectUdp = { dgram -> if (isTunActive) protectUdp(dgram).getOrThrow() }
                )
                LogBuffer.append("INFO", SmartNetworkSense.formatCompactLogSummary(measured))
                measured
            }
        } else {
            if (NetworkCacheStore.isKnownNetworkHash(netIdentity.networkHash)) {
                NetworkCacheStore.slotFor(context.filesDir, netIdentity)?.lastSense
            } else null
        }
        if (sense != null) {
            onSenseCaptured(sense)
        }
        return SmartNetworkSense.applyToStore(rawStore, sense, netIdentity.isWifi)
    }
}
