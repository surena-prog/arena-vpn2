package com.arena.vpn.service

import com.arena.vpn.model.CoreEngineMode
import com.arena.vpn.model.TunnelPhase
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectCoalescingPolicyTest {
    private val target = ConnectCoalescingPolicy.target(null, CoreEngineMode.AETHER_TUNNEL, false)

    @Test
    fun identicalActiveConnectJoinsAcrossBuildingPhases() {
        for (phase in TunnelPhase.entries.filter { it.isConnectingPhase }) {
            assertTrue(phase.name, ConnectCoalescingPolicy.canJoin(true, phase, target, target))
        }
    }

    @Test
    fun terminalOrInactiveSessionsNeverJoin() {
        for (phase in listOf(TunnelPhase.DISCONNECTED, TunnelPhase.CONNECTED, TunnelPhase.DISCONNECTING, TunnelPhase.ERROR)) {
            assertFalse(phase.name, ConnectCoalescingPolicy.canJoin(true, phase, target, target))
        }
        assertFalse(ConnectCoalescingPolicy.canJoin(false, TunnelPhase.STARTING, target, target))
        assertFalse(ConnectCoalescingPolicy.canJoin(true, TunnelPhase.STARTING, null, target))
    }

    @Test
    fun serviceJoinsBeforeRepeatingForegroundOrTelemetryBinderWork() {
        val root = generateSequence(java.io.File(System.getProperty("user.dir")!!)) { it.parentFile }
            .first { java.io.File(it, "app/src/main/java/com/arena/vpn/service/ArenaVpnService.kt").isFile }
        val source = java.io.File(root, "app/src/main/java/com/arena/vpn/service/ArenaVpnService.kt").readText()
        val action = source.substringAfter("ArenaIpc.ACTION_CONNECT -> {").substringBefore("ArenaIpc.ACTION_RECONNECT -> {")
        val join = action.indexOf("if (canJoinConnectSession")
        val foreground = action.indexOf("promoteToForeground(initialBootTel)")
        val telemetry = action.indexOf("publishTelemetry(initialBootTel")
        assertTrue(join >= 0 && foreground > join && telemetry > join)
        assertTrue(action.substring(join, foreground).contains("return START_STICKY"))
    }

    @Test
    fun aDifferentTargetOrWatchdogRebindCannotJoin() {
        val different = listOf(
            ConnectCoalescingPolicy.target("other", CoreEngineMode.AETHER_TUNNEL, false),
            ConnectCoalescingPolicy.target(null, CoreEngineMode.SHROUDLY_DIRECT, false),
            ConnectCoalescingPolicy.target(null, null, false),
            ConnectCoalescingPolicy.target(null, CoreEngineMode.AETHER_TUNNEL, true)
        )
        for (requested in different) {
            assertFalse(requested.toString(), ConnectCoalescingPolicy.canJoin(true, TunnelPhase.STARTING, target, requested))
        }
        assertFalse(ConnectCoalescingPolicy.canJoin(true, TunnelPhase.STARTING, target, target, true))
    }
}
