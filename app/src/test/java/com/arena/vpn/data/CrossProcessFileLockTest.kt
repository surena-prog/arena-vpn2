package com.arena.vpn.data

import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class CrossProcessFileLockTest {

    @Test
    fun `failed acquisition is bounded and never executes the block unlocked`() {
        val dir = tempDir()
        try {
            var attempts = 0
            val pauses = mutableListOf<Long>()
            val lock = CrossProcessFileLock(
                acquire = {
                    attempts++
                    null
                },
                pause = { pauses += it }
            )

            val result = lock.withLock(Any(), File(dir, "store.lock")) {
                error("block must not run without a file lock")
            }

            assertNull(result)
            assertEquals(StoreLockPolicy.ATTEMPTS, attempts)
            assertEquals(List(StoreLockPolicy.ATTEMPTS - 1) { StoreLockPolicy.RETRY_DELAY_MS }, pauses)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `held file lock refuses work without blocking or running unlocked`() {
        val dir = tempDir()
        try {
            val lockFile = File(dir, "store.lock")
            RandomAccessFile(lockFile, "rw").use { holder ->
                val held = runCatching { holder.channel.lock() }.getOrNull()
                assumeTrue("filesystem did not grant a file lock", held != null)
                held!!.use {
                    var blockRan = false
                    val lock = CrossProcessFileLock(pause = { })
                    val result = lock.withLock(Any(), lockFile) {
                        blockRan = true
                        "unlocked"
                    }
                    assertNull(result)
                    assertFalse(blockRan)
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `lease is released after the protected block returns`() {
        val dir = tempDir()
        try {
            val lockFile = File(dir, "store.lock")
            assertEquals("first", CrossProcessFileLock().withLock(Any(), lockFile) { "first" })
            assertEquals("second", CrossProcessFileLock().withLock(Any(), lockFile) { "second" })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `lease is released when the protected block throws`() {
        val dir = tempDir()
        try {
            val lockFile = File(dir, "store.lock")
            assertThrows(IllegalStateException::class.java) {
                CrossProcessFileLock().withLock(Any(), lockFile) {
                    throw IllegalStateException("expected test failure")
                }
            }
            assertEquals("after failure", CrossProcessFileLock().withLock(Any(), lockFile) { "after failure" })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `interrupted retry preserves the thread interrupt flag`() {
        val dir = tempDir()
        try {
            val lock = CrossProcessFileLock(
                acquire = { null },
                pause = { throw InterruptedException("test interruption") }
            )

            try {
                assertNull(lock.withLock(Any(), File(dir, "store.lock")) { "unlocked" })
                assertTrue(Thread.currentThread().isInterrupted)
            } finally {
                Thread.interrupted()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun tempDir(): File = Files.createTempDirectory("arena-file-lock").toFile()
}
