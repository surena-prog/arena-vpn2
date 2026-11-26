package com.arena.vpn.service

import android.content.Context
import android.content.Intent
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.NetworkSenseSnapshot
import com.arena.vpn.model.RuntimeTelemetry
import com.arena.vpn.model.TunnelPhase

/**
 * Wave 5 — telemetry/notification manager (slice 1+2+3).
 *
 * Owns throttling + last-phase state and publish decision. Slice 3 adds
 * the I/O (disk + broadcast) so service only calls publish() with lambdas.
 */
class TelemetryManager {
    @Volatile
    var currentTelemetry: RuntimeTelemetry = RuntimeTelemetry()

    @Volatile
    var lastNotifUpdateMs: Long = 0L
    @Volatile
    var lastNotifPhase: TunnelPhase = TunnelPhase.DISCONNECTED

    @Volatile
    var lastRuntimeDiskSaveMs: Long = 0L
    @Volatile
    var lastSavedPhase: TunnelPhase = TunnelPhase.DISCONNECTED

    fun shouldPublish(
        rawTelemetry: RuntimeTelemetry,
        latestNetworkSense: NetworkSenseSnapshot?,
        isInteractive: Boolean,
        nowMs: Long = System.currentTimeMillis(),
        forceWidgetUpdate: Boolean
    ): PublishDecision {
        val telemetry = if (rawTelemetry.networkSense == null && latestNetworkSense != null) {
            rawTelemetry.copy(networkSense = latestNetworkSense)
        } else rawTelemetry
        val phaseChanged = telemetry.phase != lastSavedPhase
        val shouldPersistDisk = forceWidgetUpdate || phaseChanged || (isInteractive && nowMs - lastRuntimeDiskSaveMs >= 5_000L)
        val shouldBroadcastUi = forceWidgetUpdate || phaseChanged || isInteractive
        return PublishDecision(telemetry, phaseChanged, shouldPersistDisk, shouldBroadcastUi, nowMs)
    }

    fun onPublished(decision: PublishDecision) {
        currentTelemetry = decision.telemetry
        if (decision.phaseChanged) {
            lastSavedPhase = decision.telemetry.phase
        }
        if (decision.shouldPersistDisk) {
            lastRuntimeDiskSaveMs = decision.nowMs
        }
    }

    /** Slice 3 — 1:1 from ArenaVpnService.publishTelemetry I/O (encode + save + broadcast). */
    fun publish(
        context: Context,
        rawTelemetry: RuntimeTelemetry,
        latestNetworkSense: NetworkSenseSnapshot?,
        isInteractive: Boolean,
        forceWidgetUpdate: Boolean,
        onPhaseConnected: () -> Unit,
        onSurfacesRefresh: () -> Unit
    ) {
        val decision = shouldPublish(rawTelemetry, latestNetworkSense, isInteractive, forceWidgetUpdate = forceWidgetUpdate)
        if (decision.phaseChanged && decision.telemetry.phase == TunnelPhase.CONNECTED) {
            onPhaseConnected()
        }
        if (decision.shouldPersistDisk || decision.shouldBroadcastUi) {
            val encodedJson = ArenaRepository.json.encodeToString(RuntimeTelemetry.serializer(), decision.telemetry)
            if (decision.shouldPersistDisk) {
                ArenaRepository.saveRuntimeEncoded(context, encodedJson)
            }
            if (decision.shouldBroadcastUi) {
                val broadcast = Intent(ArenaIpc.BROADCAST_TELEMETRY).apply {
                    setPackage(context.packageName)
                    putExtra(ArenaIpc.EXTRA_TELEMETRY_JSON, encodedJson)
                }
                context.sendBroadcast(broadcast)
            }
        }
        onPublished(decision)
        if (forceWidgetUpdate || decision.phaseChanged) {
            onSurfacesRefresh()
        }
    }

    data class PublishDecision(
        val telemetry: RuntimeTelemetry,
        val phaseChanged: Boolean,
        val shouldPersistDisk: Boolean,
        val shouldBroadcastUi: Boolean,
        val nowMs: Long
    )

    /** Slice 10 — 1:1 from awaitNextTelemetryTick (7 lines). */
    suspend fun awaitNextTick(
        delayMs: Long,
        isInteractive: Boolean,
        wakeSignal: kotlinx.coroutines.channels.Channel<Unit>
    ) {
        if (isInteractive) {
            kotlinx.coroutines.delay(delayMs)
        } else {
            kotlinx.coroutines.withTimeoutOrNull(delayMs) { wakeSignal.receive() }
        }
    }
}
