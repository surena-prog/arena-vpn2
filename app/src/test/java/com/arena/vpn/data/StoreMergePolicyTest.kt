package com.arena.vpn.data

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the three-way store merge (`BUG-2026-050`).
 *
 * The scenario that matters: the `:vpn` process records a verified gateway into `settings` while
 * the UI still holds an older snapshot and saves its own change to `activeProfileId`. Before the
 * merge, the UI's full snapshot silently reverted the gateway. Every case below is that shape with
 * one field moved.
 */
class StoreMergePolicyTest {

    private fun obj(raw: String): JsonObject = Json.parseToJsonElement(raw).jsonObject

    private val base = obj(
        """
        {
          "activeProfileId": "p1",
          "profiles": [{"id": "p1", "gateway": "1.1.1.1"}],
          "settings": {"language": "en", "socksPort": 1819}
        }
        """.trimIndent()
    )

    @Test
    fun `a field the caller did not touch keeps the newer on-disk value`() {
        val updated = obj(
            """
            {
              "activeProfileId": "p2",
              "profiles": [{"id": "p1", "gateway": "1.1.1.1"}],
              "settings": {"language": "en", "socksPort": 1819}
            }
            """.trimIndent()
        )
        val disk = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "9.9.9.9"}],
              "settings": {"language": "en", "socksPort": 1819}
            }
            """.trimIndent()
        )

        val outcome = StoreMergePolicy.merge(base, updated, disk)

        assertEquals("p2", outcome.merged["activeProfileId"]!!.jsonPrimitive.content)
        assertTrue(
            "the gateway written by the other process must survive",
            outcome.merged.toString().contains("9.9.9.9")
        )
        assertEquals(listOf("profiles"), outcome.keptFromDisk)
        assertTrue(outcome.isConflict)
        assertTrue(outcome.message.contains("profiles"))
    }

    @Test
    fun `a settings value the caller did not touch survives a different settings change`() {
        val updated = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "1.1.1.1"}],
              "settings": {"language": "fa", "socksPort": 1819}
            }
            """.trimIndent()
        )
        val disk = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "1.1.1.1"}],
              "settings": {"language": "en", "socksPort": 2000}
            }
            """.trimIndent()
        )

        val outcome = StoreMergePolicy.merge(base, updated, disk)
        val settings = outcome.merged["settings"]!!.jsonObject

        assertEquals("fa", settings["language"]!!.jsonPrimitive.content)
        assertEquals("2000", settings["socksPort"]!!.jsonPrimitive.content)
        assertEquals(listOf("settings.socksPort"), outcome.keptFromDisk)
    }

    @Test
    fun `when nothing moved on disk the caller's store is written verbatim`() {
        val updated = base.deepCopyWithSettings(language = "fa", socksPort = 1819)

        val outcome = StoreMergePolicy.merge(base, updated, base)

        assertEquals(updated, outcome.merged)
        assertFalse(outcome.isConflict)
        assertTrue(outcome.message.isEmpty())
    }

    @Test
    fun `a key the caller deleted is not resurrected by the merge`() {
        val disk = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "1.1.1.1"}],
              "settings": {"language": "en", "socksPort": 1819}
            }
            """.trimIndent()
        )
        val updated = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "1.1.1.1"}]
            }
            """.trimIndent()
        )

        val outcome = StoreMergePolicy.merge(base, updated, disk)
        assertFalse(outcome.merged.containsKey("settings"))
    }

    @Test
    fun `a nested list is merged as one value, never element by element`() {
        val disk = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "9.9.9.9"}, {"id": "p2", "gateway": "8.8.8.8"}],
              "settings": {"language": "en", "socksPort": 1819}
            }
            """.trimIndent()
        )
        val updated = obj(
            """
            {
              "activeProfileId": "p1",
              "profiles": [{"id": "p1", "gateway": "1.1.1.1"}, {"id": "p9", "gateway": "7.7.7.7"}],
              "settings": {"language": "en", "socksPort": 1819}
            }
            """.trimIndent()
        )

        val outcome = StoreMergePolicy.merge(base, updated, disk)

        // The caller edited `profiles`, so its list wins wholesale; the merge must not invent a
        // mixture of the two lists (p1 from disk, p9 from the caller, …).
        assertEquals(updated["profiles"], outcome.merged["profiles"])
    }

    private fun JsonObject.deepCopyWithSettings(language: String, socksPort: Int): JsonObject =
        obj(
            """
            {
              "activeProfileId": "${this["activeProfileId"]!!.jsonPrimitive.content}",
              "profiles": ${this["profiles"]},
              "settings": {"language": "$language", "socksPort": $socksPort}
            }
            """.trimIndent()
        )
}
