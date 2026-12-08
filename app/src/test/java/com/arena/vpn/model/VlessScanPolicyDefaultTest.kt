package com.arena.vpn.model

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Locks the product decision that VLESS Clean-IP scanning is user-initiated: fresh installs
 * ship MANUAL_ONLY, and the pre-connect "scan now?" prompt only fires when the manual policy
 * is active, the VLESS engine is selected, and no Clean IP is saved in either context.
 */
class VlessScanPolicyDefaultTest {
    private val vless = GlobalSettings(engineMode = CoreEngineMode.VLESS_ENGINE)

    @Test
    fun freshInstallDefaultsToManualOnly() {
        assertTrue(GlobalSettings().vlessScanPolicy == VlessCleanScanPolicy.MANUAL_ONLY)
    }

    @Test
    fun promptFiresWhenManualVlessWithoutAnySavedCleanIp() {
        assertTrue(vless.vlessCleanScanPromptNeeded())
    }

    @Test
    fun autoPoliciesNeverPrompt() {
        assertFalse(
            vless.copy(vlessScanPolicy = VlessCleanScanPolicy.SMART_AUTO).vlessCleanScanPromptNeeded()
        )
        assertFalse(
            vless.copy(vlessScanPolicy = VlessCleanScanPolicy.ALWAYS_FRESH).vlessCleanScanPromptNeeded()
        )
    }

    @Test
    @Suppress("DEPRECATION") // lab fields are deprecated but still feed effectiveVlessCleanEndpoint
    fun savedDirectCleanIpSuppressesPrompt() {
        assertFalse(
            vless.copy(vlessLabCleanEndpoint = "203.0.113.5:443").vlessCleanScanPromptNeeded()
        )
    }

    @Test
    @Suppress("DEPRECATION") // lab fields are deprecated but still feed effectiveVlessTunnelCleanEndpoint
    fun savedTunnelCleanIpSuppressesPrompt() {
        assertFalse(
            vless.copy(vlessLabTunnelCleanEndpoint = "203.0.113.6:443").vlessCleanScanPromptNeeded()
        )
    }

    @Test
    fun nonVlessEngineNeverPrompts() {
        // Fresh default engine is AETHER_TUNNEL: the scan prompt is VLESS-specific.
        assertFalse(GlobalSettings().vlessCleanScanPromptNeeded())
        assertFalse(
            vless.copy(engineMode = CoreEngineMode.AETHER_TUNNEL).vlessCleanScanPromptNeeded()
        )
    }

    @Test
    fun manualPolicyWithSavedProfileCleanIpDoesNotPrompt() {
        val prof = SavedVlessProfile(
            id = "p1",
            name = "test",
            uri = "vless://uuid@example.com:443?type=ws",
            cleanEndpoint = "198.51.100.7:443"
        )
        val withProfile = vless.copy(
            vlessActiveProfileId = "p1",
            vlessSavedProfiles = listOf(prof)
        )
        assertFalse(withProfile.vlessCleanScanPromptNeeded())
    }
}
