package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.ArenaProfile
import com.arena.vpn.model.GlobalSettings
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.NoizeProfile
import com.arena.vpn.model.PersistedStore
import com.arena.vpn.model.PsiphonChainMode
import com.arena.vpn.model.ScanMode
import com.arena.vpn.model.TlsFingerprintPreset
import com.arena.vpn.model.TorBridgeMode

/** Pure construction of the built-in profiles and their initial settings. */
internal object StarterProfileFactory {

    fun createStore(initialLanguage: AppLanguage = AppLanguage.PERSIAN): PersistedStore {
        val isFa = initialLanguage == AppLanguage.PERSIAN
        val profiles = listOf(
            ArenaProfile(
                id = "preset-masque-h3",
                name = if (isFa) "⚡ MASQUE Turbo (پیشنهادی)" else "⚡ MASQUE Turbo (Recommended)",
                protocol = AetherProtocol.MASQUE_H3,
                quicV2Opener = true,
                scanMode = ScanMode.BALANCED,
                ipStack = IpStackMode.AUTO,
                noizeProfile = NoizeProfile.FIREWALL,
                tlsPreset = TlsFingerprintPreset.CHROME_DEFAULT
            ),
            ArenaProfile(
                id = "preset-masque-h2-frag",
                name = if (isFa) "🛡️ ضد فیلترینگ شدید (HTTP/2 + Fragment)" else "🛡️ Heavy Anti-DPI (HTTP/2 + Fragment)",
                protocol = AetherProtocol.MASQUE_H2,
                scanMode = ScanMode.BALANCED,
                ipStack = IpStackMode.AUTO,
                noizeProfile = NoizeProfile.GFW,
                fragmentEnabled = true,
                fragmentSize = "8-16",
                fragmentDelay = "2-10",
                tlsPreset = TlsFingerprintPreset.CHROME_DEFAULT
            ),
            ArenaProfile(
                id = "preset-gool",
                name = if (isFa) "🌀 Gool (تغییر IP خروج دو مرحله‌ای)" else "🌀 Gool (Two-Hop Exit Relay)",
                protocol = AetherProtocol.GOOL,
                scanMode = ScanMode.VERIFIED,
                ipStack = IpStackMode.AUTO,
                noizeProfile = NoizeProfile.FIREWALL
            ),
            ArenaProfile(
                id = "preset-mim",
                name = if (isFa) "🔗 MASQUE-in-MASQUE (دو هاپ مجزا)" else "🔗 MASQUE-in-MASQUE (Dual-Hop)",
                protocol = AetherProtocol.MASQUE_IN_MASQUE,
                scanMode = ScanMode.VERIFIED,
                ipStack = IpStackMode.AUTO,
                noizeProfile = NoizeProfile.FIREWALL
            ),
            ArenaProfile(
                id = "preset-wireguard",
                name = if (isFa) "🚀 WireGuard خالص (پینگ پایین گیمینگ)" else "🚀 Pure WireGuard (Low-Ping Gaming)",
                protocol = AetherProtocol.WIREGUARD,
                scanMode = ScanMode.BALANCED,
                ipStack = IpStackMode.AUTO,
                noizeProfile = NoizeProfile.BALANCED,
                wgKeepaliveSecs = 15
            ),
            ArenaProfile(
                id = "preset-gool-classic",
                name = "🧱 Gool Classic (WARP-in-WARP)",
                protocol = AetherProtocol.GOOL_CLASSIC,
                scanMode = ScanMode.BALANCED,
                ipStack = IpStackMode.AUTO,
                noizeProfile = NoizeProfile.AGGRESSIVE
            ),
            ArenaProfile(
                id = "preset-psiphon-rev",
                name = "🌐 MASQUE → Psiphon CDN",
                protocol = AetherProtocol.MASQUE_H2,
                ipStack = IpStackMode.AUTO,
                psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL,
                psiphonFrontingMode = "auto",
                fragmentEnabled = true,
                startupSecs = 42
            ),
            ArenaProfile(
                id = "preset-tor-bridges",
                name = if (isFa) "🧅 شبکه Tor با پل‌های خودکار obfs4" else "🧅 Tor Network (Auto obfs4 Bridges)",
                protocol = AetherProtocol.TOR_ONLY,
                ipStack = IpStackMode.AUTO,
                torBridgeMode = TorBridgeMode.FORCED_BRIDGES,
                startupSecs = 55
            ),
            createGephLifelinePreset(initialLanguage)
        )

        return PersistedStore(
            activeProfileId = profiles.first().id,
            profiles = profiles,
            settings = GlobalSettings(
                language = initialLanguage,
                languageInitialized = true,
                starterPresetsMigratedToAutoIp = true,
                starterTorPresetMigratedToForcedBridges = true,
                starterGoolAndOverlayBudgetsMigrated = true
            )
        )
    }

    fun createGephLifelinePreset(language: AppLanguage = AppLanguage.PERSIAN): ArenaProfile {
        val isFa = language == AppLanguage.PERSIAN
        return ArenaProfile(
            id = "preset-geph5-lifeline",
            name = if (isFa) "🛡️ Geph5 Lifeline (نجات‌بخش شرایط ملی)" else "🛡️ Geph5 Lifeline (Sosistab3 Multi-Front)",
            protocol = AetherProtocol.GEPH_ONLY,
            domesticIrDirect = true
        )
    }
}
