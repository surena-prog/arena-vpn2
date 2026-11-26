package com.arena.vpn.util

import java.util.Base64 as JvmBase64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * P4-02 — Encrypted .arena-backup vault.
 *
 * PBKDF2-HMAC-SHA256 (120k iterations, 16B salt) + AES-256-GCM (12B IV, 128b tag).
 * Format on disk: `ABK:v1:<b64(salt||iv||ciphertext)>` — no plaintext header leaks.
 * Uses only `javax.crypto` (no extra dep, < 500KB APK impact when stripped).
 */
object BackupCrypto {
    private const val PREFIX = "ABK:v1:"
    private const val PBKDF2_ITERS = 120_000
    private const val KEY_BITS = 256
    private const val SALT_LEN = 16
    private const val IV_LEN = 12
    private const val GCM_TAG_BITS = 128

    fun isEncrypted(blob: String): Boolean = blob.startsWith(PREFIX)

    fun encrypt(plaintext: String, password: String): String {
        require(password.isNotEmpty()) { "password required" }
        val salt = ByteArray(SALT_LEN).also { SecureRandom().nextBytes(it) }
        val iv = ByteArray(IV_LEN).also { SecureRandom().nextBytes(it) }
        val key = deriveKey(password, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(salt.size + iv.size + ct.size)
        System.arraycopy(salt, 0, combined, 0, salt.size)
        System.arraycopy(iv, 0, combined, salt.size, iv.size)
        System.arraycopy(ct, 0, combined, salt.size + iv.size, ct.size)
        return PREFIX + JvmBase64.getEncoder().encodeToString(combined)
    }

    fun decrypt(blob: String, password: String): String {
        require(blob.startsWith(PREFIX)) { "not a BackupCrypto blob" }
        require(password.isNotEmpty()) { "password required" }
        val combined = JvmBase64.getDecoder().decode(blob.removePrefix(PREFIX))
        require(combined.size > SALT_LEN + IV_LEN) { "truncated backup" }
        val salt = combined.copyOfRange(0, SALT_LEN)
        val iv = combined.copyOfRange(SALT_LEN, SALT_LEN + IV_LEN)
        val ct = combined.copyOfRange(SALT_LEN + IV_LEN, combined.size)
        val key = deriveKey(password, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    private fun deriveKey(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERS, KEY_BITS)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(spec).encoded
    }
}
