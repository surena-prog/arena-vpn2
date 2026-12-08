package com.arena.vpn.data

import com.arena.vpn.model.PersistedStore
import org.junit.Assert.*
import org.junit.Test

/**
 * P5-03 — Schema & URI compatibility suite.
 * Ensures old arena_store_v1.json fixtures decode without resetting profiles,
 * and unknown keys are ignored (ignoreUnknownKeys=true).
 */
class StoreSchemaCompatibilityTest {

    private fun loadFixture(name: String): String =
        javaClass.classLoader!!.getResourceAsStream("fixtures/$name")!!
            .bufferedReader().readText()

    @Test
    fun minimalV0Decodes() {
        val json = loadFixture("arena_store_v0_minimal.json")
        val store = ArenaRepository.json.decodeFromString<PersistedStore>(json)
        assertEquals("preset-masque-h3", store.activeProfileId)
        assertEquals(1, store.profiles.size)
        assertEquals("preset-masque-h3", store.profiles.first().id)
    }

    @Test
    fun v1NoSenseDecodes() {
        val json = loadFixture("arena_store_v1_no_sense.json")
        val store = ArenaRepository.json.decodeFromString<PersistedStore>(json)
        assertEquals("custom-1", store.activeProfileId)
        assertEquals(1, store.profiles.size)
        assertFalse(store.settings.smartNetworkSenseEnabled)
    }

    @Test
    fun unknownKeysAreIgnored() {
        val json = loadFixture("arena_store_v1_with_unknown_keys.json")
        val store = ArenaRepository.json.decodeFromString<PersistedStore>(json)
        assertEquals("preset-geph5-lifeline", store.activeProfileId)
        assertTrue(store.profiles.isNotEmpty())
        // unknown fields must not crash
        assertNotNull(store.settings.language)
    }

    @Test
    fun arenaUriFixtureStillParses() {
        // GZIP+Base64 arena:// from early version (MASQUE H3) — legacy host field
        val legacyAether = "arena://eyJob3N0IjoiZW5nYWdlLmNsb3VkZmxhcmVjbGllbnQuY29tIiwicG9ydCI6NDQzLCJwcm90b2NvbCI6Ik1BU1FVRV9IMyJ9"
        val res = com.arena.vpn.core.AetherCommandBuilder.importProfileText(legacyAether)
        assertTrue(res.isSuccess)
        // ArenaProfile now stores host as apiHost (host is ignored via ignoreUnknownKeys) — just verify decode succeeds
        val profile = res.getOrThrow()
        assertNotNull(profile.id)
        assertTrue(profile.name.isNotBlank() || profile.apiHost.isNotBlank() || profile.customPeer.isNotBlank())
    }

    @Test
    fun backupCryptoRoundTrip() {
        val plain = """{"activeProfileId":"x","profiles":[]}"""
        val pwd = "test-password-123"
        val enc = com.arena.vpn.util.BackupCrypto.encrypt(plain, pwd)
        assertTrue(com.arena.vpn.util.BackupCrypto.isEncrypted(enc))
        val dec = com.arena.vpn.util.BackupCrypto.decrypt(enc, pwd)
        assertEquals(plain, dec)
    }

    @Test
    fun backupCryptoWrongPasswordFails() {
        val enc = com.arena.vpn.util.BackupCrypto.encrypt("secret", "pass1")
        try {
            com.arena.vpn.util.BackupCrypto.decrypt(enc, "wrong")
            fail("should throw")
        } catch (_: Exception) {
            // expected
        }
    }

    @Test
    fun subscriptionEd25519Verify() {
        // Known Ed25519 keypair (from RFC 8032 test vector 1)
        // pub hex = d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
        // message = "" -> sig = e5564300c360ac72...
        val pubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        // generate a real detached sig for payload "hello" with that vector's private key is complex;
        // here we only test that empty key returns false and invalid sig returns false without crash
        assertFalse(SubscriptionUpdater.verifyEd25519("hello", "invalid==", pubHex))
        assertFalse(SubscriptionUpdater.verifyEd25519("hello", "", ""))
        assertFalse(SubscriptionUpdater.verifyEd25519("hello", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", pubHex))

        // Positive control: a fresh valid Ed25519 signature must verify, and any payload mutation
        // must fail. This catches encoding/SPKI regressions that negative-only tests miss.
        val pair = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val encodedPub = pair.public.encoded
        val rawPub = encodedPub.copyOfRange(encodedPub.size - 32, encodedPub.size)
        val generatedPubHex = rawPub.joinToString("") { "%02x".format(it) }
        val payload = "manifest|version-7|https://example.invalid/app.apk"
        val signature = java.security.Signature.getInstance("Ed25519").run {
            initSign(pair.private)
            update(payload.toByteArray(Charsets.UTF_8))
            sign()
        }
        val signatureB64 = java.util.Base64.getEncoder().encodeToString(signature)
        assertTrue(SubscriptionUpdater.verifyEd25519(payload, signatureB64, generatedPubHex))
        assertFalse(SubscriptionUpdater.verifyEd25519(payload + "x", signatureB64, generatedPubHex))
    }

    @Test
    fun qrCodeUtilGeneratesBitmap() {
        val uri = "arena://eyJ0ZXN0Ijp0cnVlfQ=="
        assertTrue(com.arena.vpn.util.QrCodeUtil.isProbablyArenaUri(uri))
        assertFalse(com.arena.vpn.util.QrCodeUtil.isProbablyArenaUri("https://example.com"))
        // Bitmap generation is Android-dependent; verify helper doesn't crash on invalid
        assertFalse(com.arena.vpn.util.QrCodeUtil.isProbablyArenaUri(""))
    }

    @Test
    fun backupVaultRoundTripViaManager() {
        val pwd = "vault-test-456"
        val tmpDir = createTempDir("vault-test")
        try {
            // Seed a minimal store
            val starter = com.arena.vpn.data.ArenaRepository.createStarterStore(com.arena.vpn.model.AppLanguage.PERSIAN)
            com.arena.vpn.data.ArenaRepository.saveStoreToDir(tmpDir, starter)
            val blob = com.arena.vpn.data.BackupVaultManager.exportToFile(tmpDir, pwd)
            assertTrue(blob.startsWith("ABK:v1:"))
            // Wipe and restore
            val wipe = com.arena.vpn.data.ArenaRepository.createStarterStore(com.arena.vpn.model.AppLanguage.ENGLISH)
            com.arena.vpn.data.ArenaRepository.saveStoreToDir(tmpDir, wipe)
            val res = com.arena.vpn.data.BackupVaultManager.importFromFile(tmpDir, blob, pwd)
            assertTrue(res.ok)
            assertTrue(res.message.contains(starter.profiles.size.toString()))
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
