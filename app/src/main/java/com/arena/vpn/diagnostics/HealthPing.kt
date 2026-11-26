package com.arena.vpn.diagnostics

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Wave 3 — opt-in anonymous health telemetry.
 *
 * Counts events that previously stayed invisible for 3 months:
 *  - H2 keepalive timeout (15s/20s PING stuck behind bulk)
 *  - connect-ip 400 lease still held
 *  - TURBO rescan storm (2079 candidates)
 *
 * All counters are in-memory, opt-in via [GlobalSettings.healthTelemetryEnabled],
 * never contain IPs/URLs, and reset on app restart or manual clear.
 * Shown in System → Developer Options → Health.
 */
object HealthPing {

    private val keepaliveTimeouts = AtomicInteger(0)
    private val lease400s = AtomicInteger(0)
    private val turboRescans = AtomicInteger(0)
    private val turboCandidates = AtomicInteger(0)
    private val modemReboots = AtomicInteger(0)
    private val gatewayTimeouts = AtomicInteger(0)
    private val cpeGuardActivations = AtomicInteger(0)
    private val vlessStaggeredWins = AtomicInteger(0)
    private val vlessStaggeredTimeouts = AtomicInteger(0)
    private val screenOnProbes = AtomicInteger(0)
    private val tunCreates = AtomicInteger(0)
    private val tunCloses = AtomicInteger(0)
    private val tunMtuUpdates = AtomicInteger(0)
    private val fdsanGuards = AtomicInteger(0)
    private val gephPowMilestones = AtomicInteger(0)
    private val gephFrontingRaces = AtomicInteger(0)
    private val gephTokenMints = AtomicInteger(0)
    private val vlessWarmDrains = AtomicInteger(0)
    private val vlessWarmReplenishes = AtomicInteger(0)
    private val turboGuards = AtomicInteger(0)
    private val modemFingerprintChanges = AtomicInteger(0)
    private val vlessScannerWave2s = AtomicInteger(0)
    private val standbyTransitions = AtomicInteger(0)
    private val dpiFingerprints = AtomicInteger(0)
    private val dpiFingerprintMerges = AtomicInteger(0)
    private val lastResetMs = AtomicLong(System.currentTimeMillis())
    private val lastEventMs = AtomicLong(0L)

    data class Snapshot(
        val keepaliveTimeouts: Int,
        val lease400s: Int,
        val turboRescans: Int,
        val turboCandidatesTotal: Int,
        val modemReboots: Int,
        val gatewayTimeouts: Int,
        val cpeGuardActivations: Int,
        val vlessStaggeredWins: Int,
        val vlessStaggeredTimeouts: Int,
        val screenOnProbes: Int,
        val tunCreates: Int,
        val tunCloses: Int,
        val tunMtuUpdates: Int,
        val fdsanGuards: Int,
        val gephPowMilestones: Int,
        val gephFrontingRaces: Int,
        val gephTokenMints: Int,
        val vlessWarmDrains: Int,
        val vlessWarmReplenishes: Int,
        val turboGuards: Int,
        val modemFingerprintChanges: Int,
        val vlessScannerWave2s: Int,
        val standbyTransitions: Int,
        val dpiFingerprints: Int,
        val dpiFingerprintMerges: Int,
        val lastEventMs: Long,
        val lastResetMs: Long,
        val uptimeMs: Long
    )

    fun recordKeepaliveTimeout() {
        keepaliveTimeouts.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordLease400() {
        lease400s.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordTurboRescan(candidates: Int) {
        turboRescans.incrementAndGet()
        turboCandidates.addAndGet(candidates.coerceAtLeast(0))
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordModemReboot() {
        modemReboots.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordGatewayTimeout() {
        gatewayTimeouts.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordCpeGuardActivation() {
        cpeGuardActivations.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordVlessStaggeredWin() {
        vlessStaggeredWins.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordVlessStaggeredTimeout() {
        vlessStaggeredTimeouts.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordScreenOnProbe() {
        screenOnProbes.incrementAndGet()
        lastEventMs.set(System.currentTimeMillis())
    }

    fun recordTunCreate() { tunCreates.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordTunClose() { tunCloses.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordTunMtuUpdate() { tunMtuUpdates.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordFdsanGuard() { fdsanGuards.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordGephPowMilestone() { gephPowMilestones.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordGephFrontingRace() { gephFrontingRaces.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordGephTokenMint() { gephTokenMints.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordVlessWarmDrain() { vlessWarmDrains.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordVlessWarmReplenish() { vlessWarmReplenishes.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordTurboGuard() { turboGuards.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordModemFingerprintChanged() { modemFingerprintChanges.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordVlessScannerWave2() { vlessScannerWave2s.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordStandbyTransition() { standbyTransitions.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordDpiFingerprint() { dpiFingerprints.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }
    fun recordDpiFingerprintMerge() { dpiFingerprintMerges.incrementAndGet(); lastEventMs.set(System.currentTimeMillis()) }

    fun snapshot(): Snapshot = Snapshot(
        keepaliveTimeouts = keepaliveTimeouts.get(),
        lease400s = lease400s.get(),
        turboRescans = turboRescans.get(),
        turboCandidatesTotal = turboCandidates.get(),
        modemReboots = modemReboots.get(),
        gatewayTimeouts = gatewayTimeouts.get(),
        cpeGuardActivations = cpeGuardActivations.get(),
        vlessStaggeredWins = vlessStaggeredWins.get(),
        vlessStaggeredTimeouts = vlessStaggeredTimeouts.get(),
        screenOnProbes = screenOnProbes.get(),
        tunCreates = tunCreates.get(),
        tunCloses = tunCloses.get(),
        tunMtuUpdates = tunMtuUpdates.get(),
        fdsanGuards = fdsanGuards.get(),
        gephPowMilestones = gephPowMilestones.get(),
        gephFrontingRaces = gephFrontingRaces.get(),
        gephTokenMints = gephTokenMints.get(),
        vlessWarmDrains = vlessWarmDrains.get(),
        vlessWarmReplenishes = vlessWarmReplenishes.get(),
        turboGuards = turboGuards.get(),
        modemFingerprintChanges = modemFingerprintChanges.get(),
        vlessScannerWave2s = vlessScannerWave2s.get(),
        standbyTransitions = standbyTransitions.get(),
        dpiFingerprints = dpiFingerprints.get(),
        dpiFingerprintMerges = dpiFingerprintMerges.get(),
        lastEventMs = lastEventMs.get(),
        lastResetMs = lastResetMs.get(),
        uptimeMs = System.currentTimeMillis() - lastResetMs.get()
    )

    fun formatForLog(d: Snapshot = snapshot()): String =
        "[HealthPing] keepalive=${d.keepaliveTimeouts} lease400=${d.lease400s} turbo=${d.turboRescans} cand=${d.turboCandidatesTotal} turboGuard=${d.turboGuards} " +
            "modemReboot=${d.modemReboots} modemFp=${d.modemFingerprintChanges} gwTimeout=${d.gatewayTimeouts} cpeGuard=${d.cpeGuardActivations} " +
            "staggeredWin=${d.vlessStaggeredWins} staggeredTimeout=${d.vlessStaggeredTimeouts} screenProbe=${d.screenOnProbes} standby=${d.standbyTransitions} " +
            "tun=${d.tunCreates}/${d.tunCloses}/${d.tunMtuUpdates} fdsan=${d.fdsanGuards} geph=${d.gephPowMilestones}/${d.gephFrontingRaces}/${d.gephTokenMints} warmDrain=${d.vlessWarmDrains} warmRepl=${d.vlessWarmReplenishes} wave2=${d.vlessScannerWave2s} dpiFp=${d.dpiFingerprints}/${d.dpiFingerprintMerges} " +
            // `BUG-2026-252`: live modem-governor evidence, so a field report can show whether
            // Arena was actually pacing itself when the CPE fell over.
            com.arena.vpn.service.ModemConcurrencyLimiter.snapshot().let {
                "dialPace=${it.pacedDials} cpeThrottle=${it.throttledEvents} cpeOpenSockets=${it.openSockets}/${it.socketHighWater} "
            } +
            "uptime=${d.uptimeMs / 1000}s"

    fun reset() {
        keepaliveTimeouts.set(0)
        lease400s.set(0)
        turboRescans.set(0)
        turboCandidates.set(0)
        modemReboots.set(0)
        gatewayTimeouts.set(0)
        cpeGuardActivations.set(0)
        vlessStaggeredWins.set(0)
        vlessStaggeredTimeouts.set(0)
        screenOnProbes.set(0)
        tunCreates.set(0)
        tunCloses.set(0)
        tunMtuUpdates.set(0)
        fdsanGuards.set(0)
        gephPowMilestones.set(0)
        gephFrontingRaces.set(0)
        gephTokenMints.set(0)
        vlessWarmDrains.set(0)
        vlessWarmReplenishes.set(0)
        turboGuards.set(0)
        modemFingerprintChanges.set(0)
        vlessScannerWave2s.set(0)
        standbyTransitions.set(0)
        dpiFingerprints.set(0)
        dpiFingerprintMerges.set(0)
        lastResetMs.set(System.currentTimeMillis())
        lastEventMs.set(0L)
    }
}
