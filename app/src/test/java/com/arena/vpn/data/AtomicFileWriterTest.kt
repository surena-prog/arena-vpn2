package com.arena.vpn.data

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AtomicFileWriterTest {

    @Test
    fun `UTF-8 write replaces a target and cleans its staging file`() {
        val dir = tempDir()
        try {
            val target = File(dir, "arena_store.json")
            target.writeText("old value", Charsets.UTF_8)

            assertTrue(AtomicFileWriter().writeUtf8(target, "دادهٔ تازه"))

            assertEquals("دادهٔ تازه", target.readText(Charsets.UTF_8))
            assertEquals(listOf(target.name), dir.listFiles()?.map { it.name }?.sorted())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `byte write preserves exact bytes`() {
        val dir = tempDir()
        try {
            val target = File(dir, "payload.bin")
            val expected = byteArrayOf(0, 1, 127, -1)

            assertTrue(AtomicFileWriter().write(target, expected))
            assertArrayEquals(expected, target.readBytes())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `failed publication preserves the previous target and removes the temp file`() {
        val dir = tempDir()
        try {
            val target = File(dir, "arena_store.json")
            target.writeText("known-good", Charsets.UTF_8)
            val writer = AtomicFileWriter(publish = { _, _ -> false })

            assertFalse(writer.writeUtf8(target, "new but unpublished"))

            assertEquals("known-good", target.readText(Charsets.UTF_8))
            assertEquals(listOf(target.name), dir.listFiles()?.map { it.name }?.sorted())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `publisher exception is reported as failure and leaves the prior file untouched`() {
        val dir = tempDir()
        try {
            val target = File(dir, "arena_store.json")
            target.writeText("known-good", Charsets.UTF_8)
            val writer = AtomicFileWriter(publish = { _, _ -> error("simulated rename failure") })

            assertFalse(writer.writeUtf8(target, "unpublished"))

            assertEquals("known-good", target.readText(Charsets.UTF_8))
            assertEquals(listOf(target.name), dir.listFiles()?.map { it.name }?.sorted())
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun tempDir(): File = Files.createTempDirectory("arena-atomic-file").toFile()
}
