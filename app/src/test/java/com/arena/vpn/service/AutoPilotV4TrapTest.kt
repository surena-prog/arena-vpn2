package com.arena.vpn.service

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.CachedNetworkSlot
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.IpStackMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Fix-27: the Aether carrier must honour the IPv4-trap learning.
 *
 * `NetworkCacheStore` already holds the analogous UDP-degradation memory and
 * `buildCascadeStepsInternal` already consults it (`isTcpPreferredForSlot`), but the
 * family memory had no consumer on this path at all. So a profile left on the default
 * `IpStackMode.AUTO`/`DUAL` kept dialling IPv4 first on the carrier leg even after real
 * VLESS traffic had proved IPv4 carries no body on that network — the learner armed,
 * and nothing on the Aether side ever read it.
 *
 * These assertions pin the two halves that matter: an *automatic* stack choice is moved
 * to IPv6 while the window is armed, and a stack the user pinned by hand is left alone.
 */
class AutoPilotV4TrapTest {

    private val baseProfile = ArenaProfile(
        name = "Trap Test",
        protocol = AetherProtocol.MASQUE_H2,
        ipStack = IpStackMode.AUTO
    )

    private val settings = GlobalSettings(autoPilotEnabled = true)

    private fun slotWithTrap(untilEpochMs: Long) = CachedNetworkSlot(
        networkHash = "abcd1234abcd1234",
        networkLabel = "MCI",
        v4TrapUntilEpochMs = untilEpochMs
    )

    private fun firstIpStack(
        profile: ArenaProfile,
        slot: CachedNetworkSlot?,
        nowMs: Long
    ): IpStackMode? {
        val steps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = profile,
            settings = settings,
            diagnosis = null,
            cachedSlot = slot,
            nowMs = nowMs
        )
        return steps.firstOrNull()?.candidateProfile?.ipStack
    }

    @Test
    fun `an armed trap moves an automatic stack choice to ipv6`() {
        val now = 1_000_000L
        val stack = firstIpStack(baseProfile, slotWithTrap(now + 60_000L), now)
        assertEquals(IpStackMode.IPV6, stack)
    }

    @Test
    fun `dual is an automatic choice too and is also moved`() {
        val now = 1_000_000L
        val dual = baseProfile.copy(ipStack = IpStackMode.DUAL)
        assertEquals(IpStackMode.IPV6, firstIpStack(dual, slotWithTrap(now + 60_000L), now))
    }

    @Test
    fun `a pinned ipv4 stack is never overridden`() {
        // Explicit user intent. Overriding it here would be exactly the "automatic
        // changed something I chose" complaint this line of fixes exists to end.
        val now = 1_000_000L
        val pinned = baseProfile.copy(ipStack = IpStackMode.IPV4)
        assertEquals(IpStackMode.IPV4, firstIpStack(pinned, slotWithTrap(now + 60_000L), now))
    }

    @Test
    fun `a pinned ipv6 stack stays ipv6`() {
        val now = 1_000_000L
        val pinned = baseProfile.copy(ipStack = IpStackMode.IPV6)
        assertEquals(IpStackMode.IPV6, firstIpStack(pinned, slotWithTrap(now + 60_000L), now))
    }

    @Test
    fun `an expired window does not change the stack`() {
        val now = 1_000_000L
        // Until is in the past: the network recovered, and automatic choices must
        // return to what the profile asked for without the user doing anything.
        assertEquals(IpStackMode.AUTO, firstIpStack(baseProfile, slotWithTrap(now - 1L), now))
    }

    @Test
    fun `a slot with no trap recorded does not change the stack`() {
        val now = 1_000_000L
        assertEquals(IpStackMode.AUTO, firstIpStack(baseProfile, slotWithTrap(0L), now))
        assertEquals(IpStackMode.AUTO, firstIpStack(baseProfile, null, now))
    }

    @Test
    fun `the vless-to-aether bridge leg honours the trap as well`() {
        // Fix-27 covers two paths, because they choose `ipStack` independently:
        // `AutoPilotSupervisor.buildCascadeSteps` (standalone carrier) and
        // `ShroudlyChainPlanner.buildAetherBridgeStepsForVless` (the carrier behind a
        // VLESS exit). Testing only one would let the other keep dialling the trap.
        //
        // The carrier steps are `direct_aether_wg_noize` / `_masque_h3` / `_masque_h2`,
        // all built from `baseNativeWg`, which is the profile that receives the computed
        // `ipStack`. (`direct-aether-bridge-vless` is the *profile's* id, not the step's —
        // matching on it finds nothing.) They are not necessarily first: with `GEPH_AUTO`
        // a Geph5 lifeline goes first and carries no family at all.
        val now = 1_000_000L
        val bridge = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slotWithTrap(now + 60_000L),
            nowMs = now
        )
        val aether = bridge.firstOrNull { it.id == "direct_aether_wg_noize" }
        assertTrue("the bridge must produce its Aether step", aether != null)
        assertEquals(IpStackMode.IPV6, aether!!.candidateProfile.ipStack)
    }

    @Test
    fun `the bridge leg leaves an explicit ipv4-only pin alone`() {
        val now = 1_000_000L
        val bridge = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(
                engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE,
                shroudlyIpv4Only = true
            ),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slotWithTrap(now + 60_000L),
            nowMs = now
        )
        val aether = bridge.firstOrNull { it.id == "direct_aether_wg_noize" }
        assertTrue("the bridge must produce its Aether step", aether != null)
        assertEquals(IpStackMode.IPV4, aether!!.candidateProfile.ipStack)
    }

    @Test
    fun `the bridge leg also leaves an explicit IPV4_STRICT policy alone`() {
        // IPV4_STRICT is a user decision, and it is precisely what makes the sense
        // layer report IpStackMode.IPV4. A learned measurement must not overrule it.
        val now = 1_000_000L
        val bridge = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(
                engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE,
                globalIpFamilyPolicy = com.arena.vpn.model.GlobalIpFamilyPolicy.IPV4_STRICT
            ),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slotWithTrap(now + 60_000L),
            nowMs = now
        )
        val aether = bridge.firstOrNull { it.id == "direct_aether_wg_noize" }
        assertTrue("the bridge must produce its Aether step", aether != null)
        assertEquals(IpStackMode.IPV4, aether!!.candidateProfile.ipStack)
    }

    @Test
    fun `the bridge leg is unchanged when no trap is recorded`() {
        val now = 1_000_000L
        val bridge = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slotWithTrap(0L),
            nowMs = now
        )
        val aether = bridge.firstOrNull { it.id == "direct_aether_wg_noize" }
        assertTrue("the bridge must produce its Aether step", aether != null)
        // No trap and no smart stack: the pre-existing `else -> DUAL` branch applies.
        assertEquals(IpStackMode.DUAL, aether!!.candidateProfile.ipStack)
    }

    @Test
    fun `the active-profile carrier path honours the trap too`() {
        // `VlessAetherHop.ACTIVE_PROFILE` builds its stack from the active profile, not
        // from the `ipStack` computed for the default path, so it needed asking again.
        val now = 1_000_000L
        val bridge = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(
                engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE,
                vlessLabAetherHop = com.arena.vpn.model.VlessAetherHop.ACTIVE_PROFILE
            ),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slotWithTrap(now + 60_000L),
            nowMs = now
        )
        val aether = bridge.firstOrNull { it.id == "direct_aether_active" }
        assertTrue("the active-profile carrier must be produced", aether != null)
        assertEquals(IpStackMode.IPV6, aether!!.candidateProfile.ipStack)
    }

    @Test
    fun `the active-profile carrier respects the ipv4-only pin`() {
        // Pre-existing gap found while fixing the trap on this path: the branch built
        // its stack from the active profile and never looked at `shroudlyIpv4Only`.
        val now = 1_000_000L
        val bridge = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(
                engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE,
                vlessLabAetherHop = com.arena.vpn.model.VlessAetherHop.ACTIVE_PROFILE,
                shroudlyIpv4Only = true
            ),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slotWithTrap(now + 60_000L),
            nowMs = now
        )
        val aether = bridge.firstOrNull { it.id == "direct_aether_active" }
        assertTrue("the active-profile carrier must be produced", aether != null)
        assertEquals(IpStackMode.IPV4, aether!!.candidateProfile.ipStack)
    }

    @Test
    fun `the bridge takes its clock as a parameter, not from the wall`() {
        // Before this, the planner called System.currentTimeMillis() directly. Every
        // test above passes a synthetic `v4TrapUntilEpochMs` (1_000_000 + 60_000) and
        // the real clock is ~1.7e12, so `until > now` was false and the trap read as
        // "not armed" -- the tests failed with DUAL instead of IPV6. Pinning the
        // injection here so the seam cannot be closed again.
        val now = 1_000_000L
        val slot = slotWithTrap(now + 60_000L)
        val injected = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slot,
            nowMs = now
        )
        assertEquals(
            IpStackMode.IPV6,
            injected.firstOrNull { it.id == "direct_aether_wg_noize" }?.candidateProfile?.ipStack
        )

        // Same slot, and a clock past the window: the trap must be expired, so the
        // decision falls back to the pre-existing rule. If `nowMs` were ignored, this
        // would still return IPV6 and the assertion below would fail.
        val expired = com.arena.vpn.shroudly.ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = settings.copy(engineMode = com.arena.vpn.model.CoreEngineMode.VLESS_ENGINE),
            activeProfile = baseProfile,
            shroudlyFrontPort = 0,
            cachedSlot = slot,
            nowMs = now + 120_000L
        )
        assertEquals(
            IpStackMode.DUAL,
            expired.firstOrNull { it.id == "direct_aether_wg_noize" }?.candidateProfile?.ipStack
        )
    }

    @Test
    fun `the boundary is strict - the window is dead exactly at its end instant`() {
        val until = 2_000_000L
        assertEquals(IpStackMode.IPV6, firstIpStack(baseProfile, slotWithTrap(until), until - 1L))
        // At `until` the window is no longer in the future; isV4TrapForSlot is strict (>).
        assertEquals(IpStackMode.AUTO, firstIpStack(baseProfile, slotWithTrap(until), until))
    }

    /**
     * BUG-2026-150: the end-to-end gap, and the reason the old `else IPV4` had to go.
     *
     * A profile made by the scan is *saved* and used later. If the scan pinned `IPV4` -- which
     * it did whenever the IPv6 probe failed, whether because the network has no IPv6 or because
     * the probe's path was filtered -- then `buildCascadeSteps` would leave it alone, because a
     * pin is read as the user's decision. The trap learner could arm all it liked and the
     * automatic path had no exit. That is the field complaint this work started from.
     *
     * This drives the whole chain rather than either end of it: scan report -> saved profile ->
     * cascade step -> family actually dialled. A test of `synthesizeSmartProfiles` alone would
     * pass while the profile was still stuck, and a test of `buildCascadeSteps` alone (the other
     * thirteen here) starts from a profile that was never produced by the object under test.
     */
    @Test
    fun `a profile made by the scan can still be moved off the trap`() {
        val now = 1_000_000L
        // The exact report shape the scanner emits on a carrier where the IPv6 probe failed.
        val report = """
            {
              "udp_ok": true,
              "tcp_ok": true,
              "ipv6_e2e": false,
              "safe_mtu": 1280,
              "masque_peers": [{"endpoint": "162.159.198.183:443", "rtt_ms": 88}],
              "wg_peers": [{"endpoint": "162.159.195.11:946", "rtt_ms": 91}],
              "tcp_peers": [{"endpoint": "162.159.198.2:443", "rtt_ms": 102}]
            }
        """.trimIndent()

        val synthesized = AutoPilotSupervisor.synthesizeSmartProfiles(
            rawReportJson = report,
            networkLabel = "Mobile • MCI",
            packMode = false
        )
        assertTrue("the scan must produce a profile", synthesized.completed)
        val saved = synthesized.candidates.first().profile

        // A failed probe is not a network verdict, so it must not become a pin.
        assertEquals(IpStackMode.AUTO, saved.ipStack)

        // And because it is not pinned, the learner can act on it: with the window armed the
        // first cascade step leaves the trapped family instead of inheriting the pin.
        val armed = slotWithTrap(now + 60_000L)
        assertEquals(
            IpStackMode.IPV6,
            firstIpStack(saved, armed, now)
        )

        // Guard against the earlier shape of this bug: `IPV4` would still *look* right here.
        assertTrue(
            "a saved IPV4 pin could never have reached this state",
            saved.ipStack != IpStackMode.IPV4
        )
    }
}
