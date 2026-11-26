package com.arena.vpn.util

import android.content.Context
import android.net.Uri
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.PersistedStore
import java.io.File

/**
 * P4-02 — Encrypted .arena-backup vault manager.
 *
 * Exports the full PersistedStore (profiles + settings) as an encrypted
 * blob via BackupCrypto, and restores it via Storage Access Framework URIs.
 * No extra dependency — uses ArenaRepository.json + BackupCrypto.
 */
object BackupVaultManager {
    const val BACKUP_MIME = "application/octet-stream"
    const val BACKUP_EXT = ".arena-backup"

    fun exportToFile(filesDir: File, password: String): String {
        val store = ArenaRepository.loadStoreFromDir(filesDir)
        val json = ArenaRepository.json.encodeToString(PersistedStore.serializer(), store)
        return BackupCrypto.encrypt(json, password)
    }

    fun importFromFile(filesDir: File, encryptedBlob: String, password: String): ImportResult {
        return try {
            val json = BackupCrypto.decrypt(encryptedBlob.trim(), password)
            val store = ArenaRepository.json.decodeFromString(PersistedStore.serializer(), json)
            if (store.profiles.isEmpty()) return ImportResult(false, "No profiles in backup")
            // Non-destructive: save via repository (creates .bak automatically)
            ArenaRepository.saveStoreToDir(filesDir, store)
            ImportResult(true, "Imported ${store.profiles.size} profiles")
        } catch (e: Exception) {
            ImportResult(false, "Import failed: ${e.message}")
        }
    }

    fun exportToUri(context: Context, uri: Uri, password: String): ExportResult {
        return try {
            val blob = exportToFile(context.filesDir, password)
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(blob.toByteArray(Charsets.UTF_8))
            } ?: return ExportResult(false, "Cannot open output")
            ExportResult(true, "Exported ${blob.length} bytes")
        } catch (e: Exception) {
            ExportResult(false, "Export failed: ${e.message}")
        }
    }

    fun importFromUri(context: Context, uri: Uri, password: String): ImportResult {
        return try {
            val blob = context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                ?: return ImportResult(false, "Cannot open input")
            importFromFile(context.filesDir, blob, password)
        } catch (e: Exception) {
            ImportResult(false, "Import failed: ${e.message}")
        }
    }

    data class ExportResult(val ok: Boolean, val message: String)
    data class ImportResult(val ok: Boolean, val message: String)
}
