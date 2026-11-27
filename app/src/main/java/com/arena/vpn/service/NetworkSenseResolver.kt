package com.arena.vpn.service

import android.content.Context
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.model.SenseIpVerdict
import com.arena.vpn.shroudly.ShroudlyLogBuffer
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
            val prevCached = if (!forceRefresh) {
                NetworkCacheStore.slotFor(context.filesDir, netIdentity)?.lastSense
                    ?.takeIf { SmartNetworkSense.isSenseFresh(it) }
                    // An OFFLINE verdict is "probes failed, unknown", never a network property:
                    // never serve it as the authoritative cached sense (re-probe instead).
                    ?.takeIf { it.ipVerdict != SenseIpVerdict.OFFLINE }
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
                    protectTcp = { sock -> if (isTunActive) protectTcp(sock) else Result.success(Unit) },
                    protectUdp = { dgram -> if (isTunActive) protectUdp(dgram) else Result.success(Unit) }
                )
                ShroudlyLogBuffer.append("INFO", SmartNetworkSense.formatCompactLogSummary(measured))
                measured
            }
        } else {
            NetworkCacheStore.slotFor(context.filesDir, netIdentity)?.lastSense
        }
        if (sense != null) {
            onSenseCaptured(sense)
        }
        return SmartNetworkSense.applyToStore(rawStore, sense, netIdentity.isWifi)
    }
}
