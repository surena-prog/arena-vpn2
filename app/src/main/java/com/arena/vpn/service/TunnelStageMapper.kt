package com.arena.vpn.service

import com.arena.vpn.model.TunnelPhase

/**
 * Sprint 1 Slice 17 — Native → TunnelPhase mapping extracted 1:1 from ArenaVpnService.
 */
object TunnelStageMapper {

    fun mapNativeStage(stage: String): TunnelPhase = when (stage) {
        "registering" -> TunnelPhase.REGISTERING
        "scanning" -> TunnelPhase.SCANNING
        "bootstrapping_tor" -> TunnelPhase.BOOTSTRAPPING_TOR
        "starting_psiphon" -> TunnelPhase.STARTING_PSIPHON
        "pow", "solving_pow" -> TunnelPhase.SOLVING_GEPH_POW
        "starting_geph", "authenticating", "fetching_routes", "dialing_bridge" -> TunnelPhase.STARTING_GEPH
        "verifying" -> TunnelPhase.VERIFYING
        "connected", "ready" -> TunnelPhase.CONNECTED
        "reconnecting" -> TunnelPhase.RECONNECTING
        "stopping" -> TunnelPhase.DISCONNECTING
        else -> TunnelPhase.STARTING
    }
}
