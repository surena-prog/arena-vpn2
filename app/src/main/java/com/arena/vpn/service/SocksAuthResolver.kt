package com.arena.vpn.service

import com.arena.vpn.geph.GephRelaySession
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlySocksAuth
import com.arena.vpn.vless.VlessWsEngineSession

/**
 * Sprint 1 Slice 19 — SOCKS auth lookup extracted 1:1 from ArenaVpnService.
 *
 * Returns the session auth for the active endpoint bound to [port], checking
 * VLESS, Geph and Shroudly sessions in priority order.
 */
object SocksAuthResolver {

    fun socksAuthForActiveEndpoint(
        port: Int,
        activeVlessSession: VlessWsEngineSession?,
        activeGephSession: GephRelaySession?,
        activeShroudlySession: ShroudlyEngineSession?
    ): ShroudlySocksAuth? {
        if (port <= 0) return null
        activeVlessSession?.takeIf { it.isRunning && it.boundSocksPort == port }?.let { return it.sessionAuth }
        activeGephSession?.takeIf { it.isRunning && it.boundSocksPort == port }?.let { return it.sessionAuth }
        activeShroudlySession?.takeIf { it.isRunning && it.boundSocksPort == port }?.let { return it.sessionAuth }
        return null
    }
}
