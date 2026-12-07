package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.model.TlsFingerprintPreset
import com.arena.vpn.model.TorBridgeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StoreMigrationPolicyTest {

    @Test
    fun `legacy starter migrations are non-destructive and idempotent`() {
        val factoryCalls = mutableListOf<AppLanguage>()
        val starter = ArenaRepository.createStarterStore(AppLanguage.PERSIAN)
        val custom = ArenaProfile(
            id = "custom-profile",
            name = "My profile",
            protocol = AetherProtocol.MASQUE_H3,
            ipStack = IpStackMode.IPV4,
            tlsPreset = TlsFingerprintPreset.POST_QUANTUM
        )
        val legacy = starter.copy(
            profiles = starter.profiles
                .filterNot { it.id == "preset-geph5-lifeline" }
                .map { profile ->
                    when (profile.id) {
                        "preset-masque-h3" -> profile.copy(
                            ipStack = IpStackMode.IPV4,
                            tlsPreset = TlsFingerprintPreset.POST_QUANTUM
                        )
                        "preset-tor-bridges" -> profile.copy(
                            ipStack = IpStackMode.IPV4,
                            torBridgeMode = TorBridgeMode.AUTO,
                            startupSecs = 1
                        )
                        "preset-gool" -> profile.copy(exitLocSpec = "!IR,RU")
                        "preset-psiphon-rev" -> profile.copy(startupSecs = 1)
                        else -> profile
                    }
                } + custom,
            settings = starter.settings.copy(
                languageInitialized = false,
                starterPresetsMigratedToAutoIp = false,
                starterTorPresetMigratedToForcedBridges = false,
                starterGoolAndOverlayBudgetsMigrated = false
            )
        )

        fun migrate(store: PersistedStore) = StoreMigrationPolicy.migrate(store) { language ->
            factoryCalls += language
            ArenaProfile(
                id = "preset-geph5-lifeline",
                name = "Geph5 Lifeline",
                protocol = AetherProtocol.GEPH_ONLY
            )
        }

        val first = migrate(legacy)
        assertTrue(first.changed)
        assertEquals(legacy.activeProfileId, first.store.activeProfileId)
        assertTrue(first.store.settings.languageInitialized)
        assertTrue(first.store.settings.starterPresetsMigratedToAutoIp)
        assertTrue(first.store.settings.starterTorPresetMigratedToForcedBridges)
        assertTrue(first.store.settings.starterGoolAndOverlayBudgetsMigrated)

        val migratedProfiles = first.store.profiles.associateBy { it.id }
        assertEquals(IpStackMode.AUTO, migratedProfiles.getValue("preset-masque-h3").ipStack)
        assertEquals(
            TlsFingerprintPreset.CHROME_DEFAULT,
            migratedProfiles.getValue("preset-masque-h3").tlsPreset
        )
        assertEquals(IpStackMode.AUTO, migratedProfiles.getValue("preset-tor-bridges").ipStack)
        assertEquals(
            TorBridgeMode.FORCED_BRIDGES,
            migratedProfiles.getValue("preset-tor-bridges").torBridgeMode
        )
        assertEquals(55, migratedProfiles.getValue("preset-tor-bridges").startupSecs)
        assertEquals("", migratedProfiles.getValue("preset-gool").exitLocSpec)
        assertEquals(42, migratedProfiles.getValue("preset-psiphon-rev").startupSecs)
        assertEquals(IpStackMode.IPV4, migratedProfiles.getValue(custom.id).ipStack)
        assertEquals(TlsFingerprintPreset.POST_QUANTUM, migratedProfiles.getValue(custom.id).tlsPreset)
        assertEquals(1, first.store.profiles.count { it.protocol == AetherProtocol.GEPH_ONLY })
        assertEquals(listOf(AppLanguage.PERSIAN), factoryCalls)

        val second = migrate(first.store)
        assertFalse(second.changed)
        assertEquals(first.store, second.store)
        assertEquals(listOf(AppLanguage.PERSIAN), factoryCalls)
    }

    @Test
    fun `custom-only stores do not receive starter presets`() {
        val profile = ArenaProfile(id = "only-custom", name = "Only custom")
        val store = PersistedStore(
            activeProfileId = profile.id,
            profiles = listOf(profile),
            settings = GlobalSettings(
                languageInitialized = true,
                starterPresetsMigratedToAutoIp = true,
                starterTorPresetMigratedToForcedBridges = true,
                starterGoolAndOverlayBudgetsMigrated = true
            )
        )

        val result = StoreMigrationPolicy.migrate(store) {
            error("custom-only stores must not acquire built-in profiles")
        }

        assertFalse(result.changed)
        assertEquals(store, result.store)
    }
}
