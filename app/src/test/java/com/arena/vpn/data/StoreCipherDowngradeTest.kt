package com.arena.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `StoreCipher` degrades to plaintext when AndroidKeyStore is unavailable, which is a deliberate
 * tradeoff (a store that cannot be read is worse than one that is not encrypted). What was *not*
 * deliberate is that the degradation was invisible and indistinguishable from corruption:
 *
 *  - `decrypt()` returned the raw `ENC:v1:...` text on failure, so a lost key produced a JSON
 *    parse error — the same shape as a damaged file (`BUG-2026-258`);
 *  - `ArenaRepository` answered that with "create a starter store and save it", which re-encrypted
 *    the starter under the *new* key and overwrote the one copy the old key might still open.
 *
 * These cases pin the contract that makes the caller's decision possible: "cannot read this"
 * must be a distinct, non-throwing answer rather than the ciphertext echoed back.
 *
 * On the JVM `AndroidKeyStore` does not exist, which is exactly the unavailable-key case, so this
 * suite exercises the fallback path for real instead of mocking it.
 */
class StoreCipherDowngradeTest {

    @Test
    fun `plaintext is not mistaken for ciphertext`() {
        assertFalse(StoreCipher.isEncrypted("{\"version\":1}"))
        assertTrue(StoreCipher.isEncrypted("ENC:v1:AAAA"))
        // Leading whitespace must not turn a ciphertext into an accepted plaintext.
        assertTrue(StoreCipher.isEncrypted("   ENC:v1:AAAA"))
    }

    @Test
    fun `legacy plaintext passes through untouched`() {
        val json = "{\"profiles\":[]}"
        assertEquals(json, StoreCipher.decryptOrNull(json))
        assertEquals(json, StoreCipher.decrypt(json))
    }

    @Test
    fun `an unreadable ciphertext is null, never the raw blob`() {
        val encoded = "ENC:v1:" + java.util.Base64.getEncoder().encodeToString(ByteArray(40) { 7 })
        assertNull(StoreCipher.decryptOrNull(encoded))
    }

    @Test
    fun `a corrupt body is null instead of an exception`() {
        assertNull(StoreCipher.decryptOrNull("ENC:v1:!!!not-base64!!!"))
        assertNull(StoreCipher.decryptOrNull("ENC:v1:"))
    }

    @Test
    fun `availability is false when the platform keystore is missing`() {
        assertFalse(StoreCipher.isAvailable())
    }
}
