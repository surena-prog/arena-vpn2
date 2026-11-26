package com.arena.vpn.service

import android.content.Context
import android.content.Intent
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.RuntimeTelemetry
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.model.VlessScanBinding
import com.arena.vpn.vless.VlessWsEngineSession

/**
 * Sprint 1 Slice 13 — VLESS Clean-IP endpoint applier extracted 1:1 from ArenaVpnService.
 *
 * Owns `applySelectedVlessCleanEndpoint`. Service keeps session ownership and telemetry publishing.
 */
object VlessEndpointApplier {

    fun apply(
        context: Context,
        packageName: String,
        endpoint: String,
        rttMs: Long,
        viaTunnel: Boolean,
        silentToast: Boolean = false,
        expectedBinding: VlessScanBinding? = null,
        backupEndpoints: List<String> = emptyList(),
        activeVlessSession: VlessWsEngineSession?,
        activePreVlessUpstreamPort: Int,
        currentTelemetry: RuntimeTelemetry,
        onPublishTelemetry: (RuntimeTelemetry, Boolean) -> Unit,
        onSendBroadcast: (Intent) -> Unit,
        onSendOpResult: (String, Boolean, String) -> Unit
    ): Boolean {
        val updatedStore = if (expectedBinding == null) {
            ArenaRepository.recordVlessCleanEndpoint(
                context = context,
                endpoint = endpoint,
                viaTunnel = viaTunnel,
                rttMs = rttMs
            )
        } else {
            ArenaRepository.recordVlessCleanEndpointIfCurrent(
                context = context,
                endpoint = endpoint,
                viaTunnel = viaTunnel,
                rttMs = rttMs,
                expectedBinding = expectedBinding
            ) ?: return false
        }
        onSendBroadcast(Intent(ArenaIpc.BROADCAST_STORE_UPDATED).setPackage(packageName))

        val liveVless = activeVlessSession?.takeIf { it.isRunning }
        val activeViaTunnel = activePreVlessUpstreamPort > 0
        val liveMatchesBinding = expectedBinding == null ||
            liveVless?.config?.rawUri?.trim() == expectedBinding.uri.trim()
        if (liveVless != null && activeViaTunnel == viaTunnel && liveMatchesBinding) {
            liveVless.updateCleanEndpointOverride(endpoint, backupEndpoints)
            if (currentTelemetry.phase == TunnelPhase.CONNECTED && updatedStore.settings.isVlessEngineSelected()) {
                val (dh, dp) = liveVless.resolvedDialTarget()
                val suffix = currentTelemetry.activeEndpoint.substringAfter(" • ", "")
                val nextEpLabel = if (suffix.isNotEmpty()) "$dh:$dp • $suffix" else "$dh:$dp"
                onPublishTelemetry(
                    currentTelemetry.copy(
                        activeEndpoint = nextEpLabel,
                        rttMs = if (rttMs > 0L) rttMs else currentTelemetry.rttMs
                    ),
                    false
                )
            }
        }

        if (!silentToast) {
            val isFa = updatedStore.settings.language == AppLanguage.PERSIAN
            val msg = if (isFa) {
                "آی‌پی تمیز $endpoint جایگذاری و فعال شد ✓"
            } else {
                "Clean IP $endpoint applied & activated ✓"
            }
            onSendOpResult("vless_apply_clean", true, msg)
        }
        return true
    }
}
