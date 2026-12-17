package com.arena.vpn.data

import com.arena.vpn.model.AppLanguage
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The foreground notification must not decode the full model or take the store lock. */
class NotificationLanguageReadTest {
    private fun withDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("arena-notification-language").toFile()
        try { block(dir) } finally { dir.deleteRecursively() }
    }

    private fun primary(dir: File) = File(dir, "arena_store_v1.json")
    private fun backup(dir: File) = File(dir, "arena_store_v1.json.bak")

    @Test
    fun `stored enum names and legacy language codes are accepted`() = withDir { dir ->
        for ((raw, expected) in listOf(
            "PERSIAN" to AppLanguage.PERSIAN,
            "ENGLISH" to AppLanguage.ENGLISH,
            "fa" to AppLanguage.PERSIAN,
            "en" to AppLanguage.ENGLISH,
            "prs" to AppLanguage.PERSIAN
        )) {
            primary(dir).writeText("""{"settings":{"language":"$raw"}}""")
            assertEquals(raw, expected, ArenaRepository.readSettingsLanguageFromDir(dir) { AppLanguage.ENGLISH })
        }
    }

    @Test
    fun `unrelated invalid model fields are skipped without initializing the full store`() = withDir { dir ->
        primary(dir).writeText(
            """
            {"profiles":[{"id":7,"protocol":"NOT_A_REAL_PROTOCOL","nested":{"x":[1,2]}}],
             "settings":{"vpnMode":"NOT_A_REAL_MODE","language":"PERSIAN","future":{"a":true}}}
            """.trimIndent()
        )
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.readSettingsLanguageFromDir(dir) { AppLanguage.ENGLISH })
    }

    @Test
    fun `corrupt primary and absent language fall back without writing or taking a lock`() = withDir { dir ->
        primary(dir).writeText("not-json")
        backup(dir).writeText("""{"settings":{"language":"ENGLISH"}}""")
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.readSettingsLanguageFromDir(dir) { AppLanguage.PERSIAN })
        assertEquals("not-json", primary(dir).readText())
        assertFalse(File(dir, "arena_store_v1.lock").exists())
        primary(dir).writeText("""{"settings":{"language":"unrecognized"}}""")
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.readSettingsLanguageFromDir(dir) { AppLanguage.PERSIAN })
        assertEquals(2, dir.listFiles()!!.size)
    }

    @Test
    fun `primary wins and missing store uses the system fallback without creating files`() = withDir { dir ->
        var fallbackCalls = 0
        fun fallback(): AppLanguage { fallbackCalls++; return AppLanguage.PERSIAN }
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.readSettingsLanguageFromDir(dir, ::fallback))
        assertEquals(1, fallbackCalls)
        assertTrue(dir.listFiles()!!.isEmpty())
        primary(dir).writeText("""{"settings":{"language":"ENGLISH"}}""")
        backup(dir).writeText("""{"settings":{"language":"PERSIAN"}}""")
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.readSettingsLanguageFromDir(dir, ::fallback))
        assertEquals(1, fallbackCalls)
    }
}
