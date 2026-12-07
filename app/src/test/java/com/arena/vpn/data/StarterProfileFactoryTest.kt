package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.AppLanguage
import com.arena.vpn.model.IpStackMode
import com.arena.vpn.model.TlsFingerprintPreset
import com.arena.vpn.model.TorBridgeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

        val masque = profiles.getValue("preset-masque-h3")
        assertEquals(AetherProtocol.MASQUE_H3, masque.protocol)
        assertEquals(IpStackMode.AUTO, masque.ipStack)
        assertEquals(TlsFingerprintPreset.CHROME_DEFAULT, masque.tlsPreset)

        val tor = profiles.getValue("preset-tor-bridges")
        assertEquals(AetherProtocol.TOR_ONLY, tor.protocol)
        assertEquals(TorBridgeMode.FORCED_BRIDGES, tor.torBridgeMode)
        assertEquals(55, tor.startupSecs)

        val geph = profiles.getValue("preset-geph5-lifeline")
        assertEquals(AetherProtocol.GEPH_ONLY, geph.protocol)
        assertTrue(geph.domesticIrDirect)
        assertFalse(geph.id.isBlank())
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
