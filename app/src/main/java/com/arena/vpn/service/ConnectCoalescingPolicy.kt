package com.arena.vpn.service

import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.TunnelPhase

/** Avoid repeating foreground/telemetry binder work for an identical in-flight connect. */
internal object ConnectCoalescingPolicy {
    fun target(
        profileId: String?,
        engineMode: CoreEngineMode?,
        keepExistingTun: Boolean
    ): Triple<String?, CoreEngineMode?, Boolean> = Triple(profileId, engineMode, keepExistingTun)

    fun canJoin(
        active: Boolean,
        phase: TunnelPhase,
        inFlightTarget: Triple<String?, CoreEngineMode?, Boolean>?,
        requestedTarget: Triple<String?, CoreEngineMode?, Boolean>,
        isWatchdogSoftRebind: Boolean = false
    ): Boolean = !isWatchdogSoftRebind && active && phase.isConnectingPhase &&
        inFlightTarget == requestedTarget
}
