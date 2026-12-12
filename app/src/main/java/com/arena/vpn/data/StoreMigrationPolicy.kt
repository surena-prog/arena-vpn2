package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.model.TlsFingerprintPreset
import com.arena.vpn.model.TorBridgeMode

/** Pure result of applying the one-time, non-destructive persisted-store migrations. */
internal data class StoreMigrationResult(
    val store: PersistedStore,
    val changed: Boolean
)

/**
 * Versioned starter-profile migrations kept separate from file I/O and Android framework code.
 *
 * Each migration is guarded by a persisted flag so it is safe to retry after a failed write. Custom
 * profiles are left alone; only the explicitly named built-in presets are transformed.
 */
internal object StoreMigrationPolicy {

    fun migrate(
        store: PersistedStore,
        gephPresetFactory: (AppLanguage) -> ArenaProfile
    ): StoreMigrationResult {
        var updated = store
        var changed = false

        if (!updated.settings.languageInitialized) {
            updated = updated.copy(settings = updated.settings.copy(languageInitialized = true))
            changed = true
        }

        // Add Geph5 only to stores that already contain the built-in starter profile family.
        val hasStarterPresets = updated.profiles.any { it.id.startsWith("preset-") }
        val hasGephProfile = updated.profiles.any {
            it.id == "preset-geph5-lifeline" || it.protocol == AetherProtocol.GEPH_ONLY
        }
        if (hasStarterPresets && !hasGephProfile) {
            updated = updated.copy(
                profiles = updated.profiles + gephPresetFactory(updated.settings.language)
            )
            changed = true
        }

        // Move built-in Aether presets off the legacy IPv4-only default and avoid the old
        // post-quantum ClientHello fragmentation on the built-in MASQUE H3 profile.
        if (!updated.settings.starterPresetsMigratedToAutoIp) {
            val migratedProfiles = updated.profiles.map { profile ->
                if (profile.id.startsWith("preset-") && !profile.protocol.usesStandaloneOverlay) {
                    var next = if (profile.ipStack == IpStackMode.IPV4) {
                        profile.copy(ipStack = IpStackMode.AUTO)
                    } else {
                        profile
                    }
                    if (next.id == "preset-masque-h3" && next.tlsPreset == TlsFingerprintPreset.POST_QUANTUM) {
                        next = next.copy(tlsPreset = TlsFingerprintPreset.CHROME_DEFAULT)
                    }
                    next
                } else {
                    profile
                }
            }
            updated = updated.copy(
                profiles = migratedProfiles,
                settings = updated.settings.copy(starterPresetsMigratedToAutoIp = true)
            )
            changed = true
        }

        // Start the built-in Tor bridge preset directly with Pluggable Transports and auto IP.
        if (!updated.settings.starterTorPresetMigratedToForcedBridges) {
            val migratedProfiles = updated.profiles.map { profile ->
                if (profile.id == "preset-tor-bridges" && profile.protocol == AetherProtocol.TOR_ONLY) {
                    var next = profile
                    if (next.torBridgeMode == TorBridgeMode.AUTO) {
                        next = next.copy(torBridgeMode = TorBridgeMode.FORCED_BRIDGES)
                    }
                    if (next.ipStack == IpStackMode.IPV4) {
                        next = next.copy(ipStack = IpStackMode.AUTO)
                    }
                    next
                } else {
                    profile
                }
            }
            updated = updated.copy(
                profiles = migratedProfiles,
                settings = updated.settings.copy(starterTorPresetMigratedToForcedBridges = true)
            )
            changed = true
        }

        // Clear the obsolete Gool exit-country deny-list and give built-in long-chain presets a
        // startup budget large enough for their bridge/fronting bootstrap.
        if (!updated.settings.starterGoolAndOverlayBudgetsMigrated) {
            val migratedProfiles = updated.profiles.map { profile ->
                when {
                    profile.id == "preset-gool" && profile.exitLocSpec == "!IR,RU" ->
                        profile.copy(exitLocSpec = "")
                    profile.id == "preset-psiphon-rev" && profile.startupSecs < 42 ->
                        profile.copy(startupSecs = 42)
                    profile.id == "preset-tor-bridges" && profile.startupSecs < 55 ->
                        profile.copy(startupSecs = 55)
                    else -> profile
                }
            }
            updated = updated.copy(
                profiles = migratedProfiles,
                settings = updated.settings.copy(starterGoolAndOverlayBudgetsMigrated = true)
            )
            changed = true
        }

        return StoreMigrationResult(updated, changed)
    }
}
