package com.arena.vpn.data

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import android.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Sprint 1 — StoreCipher (LN-33 skeleton).
 *
 * Encrypts `arena_store_v1.json` at rest with AndroidKeyStore.
 * Plaintext legacy stores are still readable (migration path).
 *
 * Security properties:
 * - AES-256-GCM, 12-byte IV, 128-bit tag
 * - Key lives in AndroidKeyStore (hardware-backed if available), never leaves TEE
 * - `setUserAuthenticationRequired(false)` — so background `:vpn` process can read
 *   without biometric prompt (tradeoff: device-unlock is the boundary).
 * - On API <23 or KeyStore failure → falls back to plaintext (no crash).
 *
 * File format (when encrypted):
 *   ENC:v1:<base64(iv+ ciphertext+tag)>
 * Plaintext files (starting with `{`) are accepted and will be re-saved encrypted
 * on next write (lazy migration).
 */
internal object StoreCipher {

    private const val KEY_ALIAS = "arena_store_key"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val ENC_PREFIX = "ENC:v1:"
    private const val GCM_TAG_BITS = 128
    private const val IV_BYTES = 12

    private fun getOrCreateKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).also { it.load(null) }
        (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
            ?: run {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return null
                val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
                val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    // Store must be readable by :vpn process without user auth
                    .setUserAuthenticationRequired(false)
                    .build()
                keyGen.init(spec)
                keyGen.generateKey()
            }
    }.getOrNull()

    fun isEncrypted(raw: String): Boolean = raw.trimStart().startsWith(ENC_PREFIX)

    fun encrypt(plaintext: String): String {
        val key = getOrCreateKey() ?: run {
            warnOnce("encrypt-unavailable", "[StoreCipher] Fallback plaintext – AndroidKeyStore unavailable (no encryption)")
            return plaintext
        }
        return runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv // 12 bytes GCM IV, auto-generated
            require(iv.size == IV_BYTES) { "Unexpected GCM IV length ${iv.size}" }
            val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
            // Store iv + ciphertext together
            val combined = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
            ENC_PREFIX + Base64.encodeToString(combined, Base64.NO_WRAP)
        }.getOrElse {
            warnOnce("encrypt-failed", "[StoreCipher] Encryption failed (${it.javaClass.simpleName}) – store written as plaintext")
            plaintext
        }
    }

    /**
     * Returns `null` when the text could not be decrypted.
     *
     * It used to return the raw `ENC:v1:...` string, which the JSON decoder then rejected; that
     * looked like harmless corruption and silently triggered backup recovery. The caller now gets
     * a distinct "cannot read this" signal, so a *key* problem is never mistaken for a *bad file*.
     */
    fun decryptOrNull(raw: String): String? {
        if (!isEncrypted(raw)) return raw // legacy plaintext
        val key = getOrCreateKey() ?: run {
            warnOnce("decrypt-no-key", "[StoreCipher] Cannot decrypt: AndroidKeyStore unavailable – store is unreadable, not corrupt")
            return null
        }
        return runCatching {
            val b64 = raw.trim().removePrefix(ENC_PREFIX).trim()
            val combined = Base64.decode(b64, Base64.NO_WRAP)
            require(combined.size > IV_BYTES) { "Ciphertext too short" }
            val iv = combined.copyOfRange(0, IV_BYTES)
            val ciphertext = combined.copyOfRange(IV_BYTES, combined.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }.getOrElse {
            // A wrong or rotated key and a corrupted file land here together, and nothing can tell
            // them apart from the ciphertext alone. Say that instead of implying the file is fine.
            warnOnce("decrypt-failed", "[StoreCipher] Decrypt failed (${it.javaClass.simpleName}) – wrong key or damaged file")
            null
        }
    }

    /**
     * Kept for the length-checking callers. Prefer [decryptOrNull]: on failure this returns the
     * raw ciphertext, which a JSON parser rejects, so "the key is gone" reads exactly like
     * "the file is damaged" (see [decryptOrNull]).
     */
    fun decrypt(raw: String): String {
        if (!isEncrypted(raw)) return raw // legacy plaintext
        return decryptOrNull(raw) ?: raw
    }

    // For tests / diagnostics: does this device support hardware-backed encryption?
    fun isAvailable(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && getOrCreateKey() != null

    /**
     * The store is saved on every settings change, so an unconditional log line here would push
     * everything else out of the 600-entry ring buffer within one session and bury the very
     * warning it is trying to raise. Each distinct degradation is reported once per process.
     */
    private val reported = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    private fun warnOnce(tag: String, message: String) {
        if (reported.add(tag)) {
            com.arena.vpn.shroudly.ShroudlyLogBuffer.append("WARN", message)
        }
    }
}
