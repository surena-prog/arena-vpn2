package com.arena.vpn.service

/** Traffic-only warning, not a reachability test or permission to reconnect.
 * Reset on network/standby/counter changes so intervals cannot span different paths. */
internal class ShroudlyDirectStallMonitor {
    private val tracker = AutoPilotSupervisor.SilentBlackholeTracker()
    private var lastNetwork: String? = null
    private var lastUp: Long? = null
    private var lastDown: Long? = null
    private var lastKernelStalls: Long? = null
    private var suspected = false

    fun tick(
        enabled: Boolean,
        network: String,
        up: Long,
        down: Long,
        connectedMs: Long,
        nowMs: Long,
        kernelStalls: Long = 0L
    ): Boolean {
        if (!enabled || network.isBlank() || up < 0 || down < 0 || kernelStalls < 0 || network != lastNetwork ||
            (lastUp != null && up < lastUp!!) ||
            (lastDown != null && down < lastDown!!) ||
            (lastKernelStalls != null && kernelStalls < lastKernelStalls!!)) {
            tracker.resetWindow()
            suspected = false
            lastNetwork = if (enabled && network.isNotBlank()) network else null
            lastUp = if (enabled && network.isNotBlank()) up else null
            lastDown = if (enabled && network.isNotBlank()) down else null
            lastKernelStalls = if (enabled && network.isNotBlank()) kernelStalls else null
            return false
        }
        val upDelta = up - (lastUp ?: up)
        val downDelta = down - (lastDown ?: down)
        val kernelStallDelta = kernelStalls - (lastKernelStalls ?: kernelStalls)
        lastUp = up
        lastDown = down
        lastKernelStalls = kernelStalls
        if (downDelta >= 4096L) suspected = false
        if (kernelStallDelta > 0L && downDelta < 4096L) {
            suspected = true
        }
        if (tracker.onTick(true, connectedMs, upDelta, downDelta, nowMs) ==
            AutoPilotSupervisor.WatchdogAction.VERIFY_WITH_PROBE) {
            suspected = true
        }
        return suspected
    }
}
