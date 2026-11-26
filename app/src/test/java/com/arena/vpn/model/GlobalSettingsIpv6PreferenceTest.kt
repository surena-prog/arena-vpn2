package com.arena.vpn.model

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `BUG-2026-233`: which IPv6 mode a scan should use.
 *
 * Two separate questions live here and conflating them is what left the Clean IP scanner
 * ignoring the user's choice:
 *
 *  - [GlobalSettings.effectiveVlessAllowIpv6Fallback] — may IPv6 be used at all?
 *  - [GlobalSettings.effectiveVlessPreferIpv6] — should a comparable IPv6 edge be *ranked* first?
 *
 * The scan honoured neither, so on a healthy dual-stack wire IPv4 won on millisecond jitter and
 * a manual `FORCE_ON` pin was the only way to obtain a v6 clean endpoint.
 */
class GlobalSettingsIpv6PreferenceTest {

    private fun settings(
        pin: AutoSenseToggleMode = AutoSenseToggleMode.AUTO,
        preferV6: Boolean = true,
        ipv4Only: Boolean = false
    ) = GlobalSettings(
        vlessIpv6Pin = pin,
        vlessPreferIpv6 = preferV6,
        shroudlyIpv4Only = ipv4Only
    )

    @Test
    fun `FORCE_OFF disables the preference in every combination`() {
        for (prefer in listOf(true, false)) {
            for (ipv4Only in listOf(true, false)) {
                val s = settings(AutoSenseToggleMode.FORCE_OFF, prefer, ipv4Only)
                assertFalse(
                    "FORCE_OFF must win over prefer=$prefer ipv4Only=$ipv4Only",
                    s.effectiveVlessPreferIpv6()
                )
                // and it must still forbid v6 outright, which is the older contract
                assertFalse(s.effectiveVlessAllowIpv6Fallback())
            }
        }
    }

    @Test
    fun `AUTO defers to the user's own preference`() {
        // The reported field configuration: AUTO + vlessPreferIpv6 (the default) on a dual-stack
        // wire. This is the case that used to produce an IPv4 clean endpoint.
        assertTrue(settings().effectiveVlessPreferIpv6())
        // ...and it now, deliberately, ranks v6 first rather than merely allowing it.
        assertTrue(settings().effectiveVlessAllowIpv6Fallback())

        assertFalse(
            "AUTO with the user turning vlessPreferIpv6 off must not prefer v6",
            settings(AutoSenseToggleMode.AUTO, preferV6 = false).effectiveVlessPreferIpv6()
        )
        assertFalse(
            "AUTO on a genuinely IPv4-only link must not prefer v6",
            settings(AutoSenseToggleMode.AUTO, ipv4Only = true).effectiveVlessPreferIpv6()
        )
    }

    @Test
    fun `FORCE_ON turns the preference on without overriding an IPv4-only stack`() {
        assertTrue(
            "FORCE_ON is an explicit instruction, so it wins over vlessPreferIpv6=false",
            settings(AutoSenseToggleMode.FORCE_ON, preferV6 = false).effectiveVlessPreferIpv6()
        )
        assertFalse(
            "but a stack pinned IPv4-only has no v6 route to prefer",
            settings(AutoSenseToggleMode.FORCE_ON, ipv4Only = true).effectiveVlessPreferIpv6()
        )
    }
}
