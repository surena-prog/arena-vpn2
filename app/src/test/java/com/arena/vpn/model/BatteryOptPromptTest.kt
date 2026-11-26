package com.arena.vpn.model

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BatteryOptPromptTest {
    @Test
    fun `prompt requires connection and restricted battery`() {
        val settings = GlobalSettings()
        assertTrue(settings.shouldShowBatteryOptPrompt(true, false, 100))
        assertFalse(settings.shouldShowBatteryOptPrompt(false, false, 100))
        assertFalse(settings.shouldShowBatteryOptPrompt(true, true, 100))
        assertFalse(settings.copy(batteryOptPromptEnabled = false).shouldShowBatteryOptPrompt(true, false, 100))
        assertFalse(settings.copy(batteryOptPromptDismissed = true).shouldShowBatteryOptPrompt(true, false, 100))
    }

    @Test
    fun `cooldown and dismissal survive serialization`() {
        val settings = GlobalSettings(batteryOptPromptSuppressedUntilEpochMs = 700)
        val restored = Json.decodeFromString<GlobalSettings>(Json.encodeToString(settings))
        assertFalse(restored.shouldShowBatteryOptPrompt(true, false, 699))
        assertTrue(restored.shouldShowBatteryOptPrompt(true, false, 700))
        val dismissed = Json.decodeFromString<GlobalSettings>(Json.encodeToString(settings.copy(batteryOptPromptDismissed = true)))
        assertFalse(dismissed.shouldShowBatteryOptPrompt(true, false, 701))
    }

    @Test
    fun `older settings use safe prompt defaults`() {
        val settings = Json.decodeFromString<GlobalSettings>("{}")
        assertTrue(settings.shouldShowBatteryOptPrompt(true, false, 1))
    }
}
