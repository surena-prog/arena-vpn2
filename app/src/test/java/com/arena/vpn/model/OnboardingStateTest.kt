package com.arena.vpn.model

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Locks the one-time onboarding default: fresh installs (and stores written before the field
 * existed) show the welcome sheet exactly once, until the flow flips `onboardingDone`.
 */
class OnboardingStateTest {
    @Test
    fun freshInstallHasNotSeenOnboarding() {
        assertFalse(GlobalSettings().onboardingDone)
    }

    @Test
    fun completingOnboardingSticks() {
        val done = GlobalSettings().copy(onboardingDone = true)
        assertTrue(done.onboardingDone)
        // The flag survives unrelated settings updates (it is carried by copy).
        assertTrue(done.copy(themeMode = ThemeMode.COSMIC_DARK).onboardingDone)
    }
}
