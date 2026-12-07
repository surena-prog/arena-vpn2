package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.NoizeProfile
import com.arena.vpn.model.PsiphonChainMode
import com.arena.vpn.model.ScanMode
import com.arena.vpn.model.TlsFingerprintPreset
import com.arena.vpn.model.TorBridgeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StarterProfileFactoryTest {

    @Test
    fun `starter store has stable profile ids and localized presentation`() {
        val persian = StarterProfileFactory.createStore(AppLanguage.PERSIAN)
        val english = StarterProfileFactory.createStore(AppLanguage.ENGLISH)

        assertEquals(9, persian.profiles.size)
        assertEquals(persian.profiles.map { it.id }, english.profiles.map { it.id })
        assertEquals("preset-masque-h3", persian.activeProfileId)
        assertEquals(persian.activeProfileId, english.activeProfileId)
        assertNotEquals(persian.profiles[0].name, english.profiles[0].name)
        assertNotEquals(persian.profiles[1].name, english.profiles[1].name)
        assertNotEquals(persian.profiles[7].name, english.profiles[7].name)
        assertEquals(persian.profiles[6].name, english.profiles[6].name)
        assertEquals(AppLanguage.PERSIAN, persian.settings.language)
        assertEquals(AppLanguage.ENGLISH, english.settings.language)
        assertTrue(persian.settings.languageInitialized)
        assertTrue(english.settings.languageInitialized)
    }

    @Test
    fun `built in profile contracts remain explicit`() {
        val store = StarterProfileFactory.createStore(AppLanguage.ENGLISH)
        val profiles = store.profiles.associateBy { it.id }
        assertEquals(
            listOf(
                AetherProtocol.MASQUE_H3,
                AetherProtocol.MASQUE_H2,
                AetherProtocol.GOOL,
                AetherProtocol.MASQUE_IN_MASQUE,
                AetherProtocol.WIREGUARD,
                AetherProtocol.GOOL_CLASSIC,
                AetherProtocol.MASQUE_H2,
                AetherProtocol.TOR_ONLY,
                AetherProtocol.GEPH_ONLY
            ),
            store.profiles.map { it.protocol }
        )

        val masque = profiles.getValue("preset-masque-h3")
        assertTrue(masque.quicV2Opener)
        assertEquals(ScanMode.BALANCED, masque.scanMode)
        assertEquals(IpStackMode.AUTO, masque.ipStack)
        assertEquals(NoizeProfile.FIREWALL, masque.noizeProfile)
        assertEquals(TlsFingerprintPreset.CHROME_DEFAULT, masque.tlsPreset)

        val fragmented = profiles.getValue("preset-masque-h2-frag")
        assertTrue(fragmented.fragmentEnabled)
        assertEquals("8-16", fragmented.fragmentSize)
        assertEquals("2-10", fragmented.fragmentDelay)
        assertEquals(NoizeProfile.GFW, fragmented.noizeProfile)
        assertEquals(TlsFingerprintPreset.CHROME_DEFAULT, fragmented.tlsPreset)

        val gool = profiles.getValue("preset-gool")
        assertEquals(ScanMode.VERIFIED, gool.scanMode)
        assertEquals(IpStackMode.AUTO, gool.ipStack)
        assertEquals(NoizeProfile.FIREWALL, gool.noizeProfile)

        val masqueInMasque = profiles.getValue("preset-mim")
        assertEquals(ScanMode.VERIFIED, masqueInMasque.scanMode)
        assertEquals(IpStackMode.AUTO, masqueInMasque.ipStack)

        val wireguard = profiles.getValue("preset-wireguard")
        assertEquals(NoizeProfile.BALANCED, wireguard.noizeProfile)
        assertEquals(15, wireguard.wgKeepaliveSecs)
        assertEquals(NoizeProfile.AGGRESSIVE, profiles.getValue("preset-gool-classic").noizeProfile)

        val psiphon = profiles.getValue("preset-psiphon-rev")
        assertEquals(PsiphonChainMode.CHAIN_INSIDE_TUNNEL, psiphon.psiphonChainMode)
        assertEquals("auto", psiphon.psiphonFrontingMode)
        assertTrue(psiphon.fragmentEnabled)
        assertEquals(42, psiphon.startupSecs)

        val tor = profiles.getValue("preset-tor-bridges")
        assertEquals(TorBridgeMode.FORCED_BRIDGES, tor.torBridgeMode)
        assertEquals(55, tor.startupSecs)

        val geph = profiles.getValue("preset-geph5-lifeline")
        assertTrue(geph.domesticIrDirect)
        assertTrue(store.settings.starterPresetsMigratedToAutoIp)
        assertTrue(store.settings.starterTorPresetMigratedToForcedBridges)
        assertTrue(store.settings.starterGoolAndOverlayBudgetsMigrated)
    }

    @Test
    fun `geph preset localization retains a stable id and engine contract`() {
        val persian = StarterProfileFactory.createGephLifelinePreset(AppLanguage.PERSIAN)
        val english = StarterProfileFactory.createGephLifelinePreset(AppLanguage.ENGLISH)

        assertEquals("preset-geph5-lifeline", persian.id)
        assertEquals(persian.id, english.id)
        assertNotEquals(persian.name, english.name)
        assertEquals(AetherProtocol.GEPH_ONLY, persian.protocol)
        assertTrue(persian.domesticIrDirect)
        assertTrue(english.domesticIrDirect)
    }
}
