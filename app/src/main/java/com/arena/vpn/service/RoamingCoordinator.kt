package com.arena.vpn.service

import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.data.NetworkCacheStore
import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.ShroudlyChainMode
import com.arena.vpn.model.TunnelPhase
import com.arena.vpn.model.VpnRunMode
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import com.arena.vpn.data.NetworkPolicyManager

/**
 * Sprint 1 Slice 22 — Physical network roaming & rebind coordinator extracted 1:1 from ArenaVpnService.
 *
 * Handles Wi-Fi ↔ mobile handover: wifi-modem guard propagation, SmartNetworkSense
 * async re-probe, and 3-case roaming (pure Shroudly, VLESS, Geph, Aether).
 */
object RoamingCoordinator {

    internal fun shouldAdoptNetworkIdentity(
        previous: String,
        identity: NetworkCacheStore.PhysicalNetworkIdentity,
        previousHandle: Long = 0L
    ): Boolean = if (NetworkCacheStore.isKnownNetworkHash(identity.networkHash)) {
        identity.networkHash != previous
    } else {
        identity.physicalNetworkHandle != 0L && (previous != identity.networkHash || previousHandle != identity.physicalNetworkHandle)
    }

    fun handle(service: ArenaVpnService) {
        service.syncUnderlyingPhysicalNetwork()
        val genAtChange = service.sessionGeneration.get()
        val storeSnapshot = runCatching { ArenaRepository.loadStore(service) }.getOrNull()
        val newIdentity = NetworkCacheStore.identifyPhysicalNetwork(service)

        val wifiGuardNow = storeSnapshot?.settings?.let { service.isWifiModemGuardActive(it, newIdentity) }
        NetworkPolicyManager.applyWifiGuardToSessions(
            wifiGuardNow = wifiGuardNow,
            temporaryOnChanged = { guard, scope -> service.temporaryBlockCheckSession?.onPhysicalNetworkChanged(guard, scope) },
            shroudlyOnChanged = { guard, scope -> service.activeShroudlySession?.takeIf { it.isRunning }?.onPhysicalNetworkChanged(guard, scope) },
            vlessGuard = { guard -> service.activeVlessSession?.takeIf { it.isRunning }?.let { it.wifiModemGuardActive = guard } },
            gephGuard = { guard -> service.activeGephSession?.takeIf { it.isRunning }?.let { it.wifiModemGuardActive = guard } },
            networkHash = newIdentity.networkHash
        )

        if (storeSnapshot?.settings?.smartNetworkSenseEnabled == true) {
            val knownNetwork = NetworkCacheStore.isKnownNetworkHash(newIdentity.networkHash)
            service.serviceScope.launch(Dispatchers.IO) {
                val (_, resolved) = service.resolveEffectiveStoreForActiveNetwork(storeSnapshot, newIdentity)
                if (knownNetwork || newIdentity.physicalNetworkHandle != 0L) {
                    val eff = resolved.effectiveSettings
                    val effGuard = resolved.wifiModemGuardEffective
                    val scopeVal = newIdentity.networkHash
                    service.activeShroudlySession?.takeIf { it.isRunning }?.onPhysicalNetworkChanged(
                        wifiModemGuard = effGuard,
                        scope = scopeVal,
                        ipv4Only = eff.shroudlyIpv4Only
                    )
                    service.activeVlessSession?.takeIf { it.isRunning }?.let { vless ->
                        vless.wifiModemGuardActive = effGuard
                        vless.preferIpv6 = eff.effectiveVlessPreferIpv6()
                        vless.allowIpv6Fallback = eff.effectiveVlessAllowIpv6Fallback()
                    }
                    service.activeGephSession?.takeIf { it.isRunning }?.let { geph ->
                        geph.wifiModemGuardActive = effGuard
                    }
                }
                resolved.sense?.let {
                    service.publishTelemetry(service.currentTelemetry.copy(networkSense = it), forceWidgetUpdate = false)
                }
            }
        }

        val phase = service.currentTelemetry.phase
        if (phase != TunnelPhase.CONNECTED) return

        val liveVless = service.activeVlessSession?.takeIf { it.isRunning }
        val liveGeph = service.activeGephSession?.takeIf { it.isRunning }
        val liveShroudly = service.activeShroudlySession?.takeIf { it.isRunning }
        val expectedJobId = service.activeJobId

        if (liveShroudly != null && liveVless == null && liveGeph == null && expectedJobId <= 0L) {
            if (shouldAdoptNetworkIdentity(service.activeNetworkHash, newIdentity, service.activeNetworkHandle)) {
                service.activeNetworkHash = newIdentity.networkHash
                service.activeNetworkHandle = newIdentity.physicalNetworkHandle
                service.activeNetworkLabel = newIdentity.displayLabel
                service.publishTelemetry(
                    service.currentTelemetry.copy(networkLabel = newIdentity.displayLabel),
                    forceWidgetUpdate = false
                )
                service.serviceScope.launch {
                    delay(500L)
                    if (service.sessionGeneration.get() == genAtChange && service.activeShroudlySession === liveShroudly) {
                        service.runExitProbe(silent = true)
                        if (storeSnapshot?.settings?.autoLeakTestOnConnect == true && service.isDeviceInteractive()) {
                            service.runTunnelLeakSelfTest(genAtChange, manualTrigger = false)
                        }
                    }
                }
            }
            return
        }

        val prevHash = service.activeNetworkHash
        if (prevHash.isBlank() || !shouldAdoptNetworkIdentity(prevHash, newIdentity, service.activeNetworkHandle)) {
            return
        }

        val now = System.currentTimeMillis()
        if (now - service.lastRoamingRebindMs < 2_500L || !service.roamingProbeInFlight.compareAndSet(false, true)) {
            return
        }
        service.lastRoamingRebindMs = now

        if (liveVless != null && expectedJobId <= 0L) {
            service.serviceScope.launch {
                try {
                    liveVless.onPhysicalNetworkChanged()
                    val probeRtt = withTimeoutOrNull(2_600L) {
                        withContext(Dispatchers.IO) { liveVless.verifyHandshakeRttMs() }
                    }
                    if (service.sessionGeneration.get() != genAtChange || service.activeVlessSession !== liveVless) return@launch
                    service.activeNetworkHash = newIdentity.networkHash
                    service.activeNetworkHandle = newIdentity.physicalNetworkHandle
                    service.activeNetworkLabel = newIdentity.displayLabel
                    if (probeRtt != null && probeRtt.isSuccess) {
                        val rtt = probeRtt.getOrDefault(service.currentTelemetry.rttMs)
                        if (rtt > 0L) service.latestWarmProbeRttMs = rtt
                        service.publishTelemetry(
                            service.currentTelemetry.copy(
                                networkLabel = newIdentity.displayLabel,
                                rttMs = if (rtt > 0L) rtt else service.currentTelemetry.rttMs
                            ),
                            forceWidgetUpdate = false
                        )
                        service.runExitProbe(silent = true)
                        if (storeSnapshot?.settings?.autoLeakTestOnConnect == true && service.isDeviceInteractive()) {
                            service.runTunnelLeakSelfTest(genAtChange, manualTrigger = false)
                        }
                    } else {
                        service.sessionAutoRecoveries++
                        service.launchFreshConnectSession(
                            explicitProfileId = null,
                            explicitEngineMode = CoreEngineMode.VLESS_ENGINE,
                            keepExistingTun = service.currentTelemetry.vpnMode == VpnRunMode.TUN_VPN,
                            isWatchdogSoftRebind = true
                        )
                    }
                } finally {
                    service.roamingProbeInFlight.set(false)
                }
            }
            return
        }

        if (liveGeph != null && expectedJobId <= 0L) {
            service.serviceScope.launch {
                try {
                    liveVless?.onPhysicalNetworkChanged()
                    val probeRes = withTimeoutOrNull(3_200L) {
                        withContext(Dispatchers.IO) {
                            service.probeLocalSocksExit(liveGeph.boundSocksPort, liveGeph.sessionAuth, timeoutMs = 3000)
                        }
                    }
                    if (service.sessionGeneration.get() != genAtChange || service.activeGephSession !== liveGeph) return@launch
                    service.activeNetworkHash = newIdentity.networkHash
                    service.activeNetworkHandle = newIdentity.physicalNetworkHandle
                    service.activeNetworkLabel = newIdentity.displayLabel
                    if (probeRes != null && probeRes.isSuccess) {
                        val (ip, cc, colo, rtt, _) = probeRes.getOrThrow()
                        if (rtt > 0L) service.latestWarmProbeRttMs = rtt
                        service.publishTelemetry(
                            service.currentTelemetry.copy(
                                networkLabel = newIdentity.displayLabel,
                                exitIp = ip.ifBlank { service.currentTelemetry.exitIp },
                                exitCountry = cc.ifBlank { service.currentTelemetry.exitCountry },
                                exitColo = colo.ifBlank { service.currentTelemetry.exitColo },
                                rttMs = if (rtt > 0L) rtt else service.currentTelemetry.rttMs
                            ),
                            forceWidgetUpdate = false
                        )
                        if (storeSnapshot?.settings?.autoLeakTestOnConnect == true && service.isDeviceInteractive()) {
                            service.runTunnelLeakSelfTest(genAtChange, manualTrigger = false)
                        }
                    } else {
                        service.sessionAutoRecoveries++
                        service.launchFreshConnectSession(
                            explicitProfileId = service.currentTelemetry.activeProfileId.takeIf { it.isNotBlank() && !it.startsWith("shroudly-") },
                            explicitEngineMode = service.currentTelemetry.engineMode,
                            keepExistingTun = service.currentTelemetry.vpnMode == VpnRunMode.TUN_VPN,
                            isWatchdogSoftRebind = true
                        )
                    }
                } finally {
                    service.roamingProbeInFlight.set(false)
                }
            }
            return
        }

        if (expectedJobId <= 0L) {
            service.roamingProbeInFlight.set(false)
            return
        }
        val probePort = service.activeHybridDetourPort.takeIf {
            it > 0 && service.currentTelemetry.shroudlyChainMode == ShroudlyChainMode.HYBRID_SMART
        } ?: service.currentTunTargetPort.takeIf { it > 0 } ?: 1819
        service.serviceScope.launch {
            try {
                liveVless?.onPhysicalNetworkChanged()
                val migratedOk = when {
                    liveVless != null && service.currentTelemetry.engineMode == CoreEngineMode.VLESS_ENGINE -> {
                        withTimeoutOrNull(2_600L) {
                            withContext(Dispatchers.IO) { liveVless.verifyHandshakeRttMs().isSuccess }
                        } == true
                    }
                    liveGeph != null && probePort == liveGeph.boundSocksPort -> {
                        withTimeoutOrNull(3_000L) {
                            withContext(Dispatchers.IO) {
                                service.probeLocalSocksExit(liveGeph.boundSocksPort, liveGeph.sessionAuth, timeoutMs = 2800).isSuccess
                            }
                        } == true
                    }
                    else -> {
                        withTimeoutOrNull(2_200L) {
                            val raw = com.arena.vpn.core.ArenaNative.nativeProbeExit("127.0.0.1:$probePort")
                            service.parseJsonObj(raw)?.get("ok")?.jsonPrimitive?.booleanOrNull == true
                        } == true
                    }
                }

                if (service.sessionGeneration.get() != genAtChange || service.activeJobId != expectedJobId) return@launch
                service.activeNetworkHash = newIdentity.networkHash
                service.activeNetworkHandle = newIdentity.physicalNetworkHandle
                service.activeNetworkLabel = newIdentity.displayLabel
                if (migratedOk) {
                    service.publishTelemetry(
                        service.currentTelemetry.copy(networkLabel = newIdentity.displayLabel),
                        forceWidgetUpdate = false
                    )
                    if (storeSnapshot?.settings?.autoLeakTestOnConnect == true && service.isDeviceInteractive()) {
                        service.runTunnelLeakSelfTest(genAtChange, manualTrigger = false)
                    }
                } else {
                    service.sessionAutoRecoveries++
                    val explicitProf = service.currentTelemetry.activeProfileId.takeIf {
                        it.isNotBlank() && !it.startsWith("shroudly-") && !it.startsWith("vless-")
                    }
                    service.launchFreshConnectSession(
                        explicitProfileId = explicitProf,
                        explicitEngineMode = service.currentTelemetry.engineMode,
                        keepExistingTun = service.currentTelemetry.vpnMode == VpnRunMode.TUN_VPN,
                        isWatchdogSoftRebind = true
                    )
                }
            } finally {
                service.roamingProbeInFlight.set(false)
            }
        }
    }
}
