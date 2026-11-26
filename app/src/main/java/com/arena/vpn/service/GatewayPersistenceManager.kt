package com.arena.vpn.service

import android.content.Context
import android.content.Intent
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.GephChainMode
import com.arena.vpn.model.PsiphonChainMode
import com.arena.vpn.model.TorChainMode

/**
 * Sprint 1 Slice 15 — Gateway persistence helper extracted 1:1 from ArenaVpnService.
 *
 * Persists a verified gateway endpoint into the base profile, respecting
 * lockPeerNoRescan, overlay protocols and chain modes. Returns whether a
 * store update was applied (for broadcast).
 */
object GatewayPersistenceManager {

    fun persistVerifiedGateway(
        context: Context,
        packageName: String,
        baseProfile: ArenaProfile,
        activeCandidate: ArenaProfile,
        endpoint: String,
        outerHop: String = "",
        innerHop: String = "",
        onBroadcast: (Intent) -> Unit
    ) {
        val sameLogicalProtocol = activeCandidate.protocol == baseProfile.protocol ||
            (baseProfile.usesWiwClassicEngine() && activeCandidate.protocol == AetherProtocol.GOOL_CLASSIC)
        if ((endpoint.isBlank() && outerHop.isBlank() && innerHop.isBlank()) ||
            baseProfile.lockPeerNoRescan ||
            baseProfile.protocol.usesStandaloneOverlay ||
            activeCandidate.torChainMode != TorChainMode.OFF ||
            activeCandidate.psiphonChainMode != PsiphonChainMode.OFF ||
            activeCandidate.gephChainMode != GephChainMode.OFF ||
            !sameLogicalProtocol
        ) {
            return
        }
        val updated = ArenaRepository.updateProfileGateway(
            context = context,
            profileId = baseProfile.id,
            newGateway = endpoint,
            outerHop = outerHop,
            innerHop = innerHop
        )
        if (updated) {
            val intent = Intent(ArenaIpc.BROADCAST_STORE_UPDATED).apply {
                setPackage(packageName)
            }
            onBroadcast(intent)
        }
    }
}
