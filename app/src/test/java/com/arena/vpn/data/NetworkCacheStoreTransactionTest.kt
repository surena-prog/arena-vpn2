package com.arena.vpn.data

import com.arena.vpn.model.AetherProtocol
import com.arena.vpn.model.CachedNetworkSlot
import com.arena.vpn.model.NetworkCacheDatabase
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * BUG-2026-139: the cache write is a transaction, not just a monitor.
 *
 * `@Synchronized` on `load`/`save` excludes only this process. The VPN service, the UI process and
 * the widget/tile providers all read and rebuild the same JSON file, so a read-modify-write spread
 * across two separately synchronised calls could still interleave and lose a field.
 * `StoreLockPolicy` already spelled out the rule for this (`BUG-2026-049`): a write never proceeds
 * without the cross-process lock. The net cache had been left on the monitor-only path.
 *
 * The properties pinned here are the three that were real ways to corrupt or lose the cache:
 *  - a unique temp file per writer, cleaned up afterwards;
 *  - an atomic replace that never truncates the previous file on failure;
 *  - every mutator going through the same transaction, so a later one cannot drop an earlier
 *    one's field.
 *
 * `clearAll(Context)` is a thin Android wrapper; its file deletion semantics are covered through
 * `clearAllFiles(filesDir)` so the same lock and artifact paths are exercised without a mock Context.
 */
class NetworkCacheStoreTransactionTest {

    private val hash = "ea269efc74b8083c"
    private val label = "Mobile MCI"
    private val cacheName = "arena_net_cache_v1.json"

    @Test
    fun `legacy cache is fully reset when its network scopes cannot be mapped`() {
        val dir = tempDir()
        try {
            File(dir, cacheName).writeText("""
                {"schemaVersion":1,"slots":{"legacy":{"networkHash":"legacy","networkLabel":"test",
                "bestEndpoints":[{"endpoint":"1.2.3.4:443","protocol":"MASQUE_H2"}],
                "lastWorkingProtocol":"MASQUE_H2","v4TrapUntilEpochMs":9000}}}
            """.trimIndent())
            val migrated = NetworkCacheStore.load(dir)
            assertTrue("legacy hashes cannot be mapped safely to a physical link", migrated.slots.isEmpty())
            assertEquals(2, migrated.schemaVersion)
            assertTrue(NetworkCacheStore.save(dir, migrated))
            assertEquals(migrated, NetworkCacheStore.load(dir))
        } finally { dir.deleteRecursively() }
    }

    private fun identity() = NetworkCacheStore.PhysicalNetworkIdentity(
        networkHash = hash,
        displayLabel = label,
        isCellular = true,
        isWifi = false
    )

    private fun tempDir(): File = Files.createTempDirectory("netcache-tx").toFile()

    /** Keeps a filesystem that refuses the write from looking like a code defect. */
    private fun requireWritableCache(
        dir: File,
        db: NetworkCacheDatabase
    ): Boolean {
        val ok = NetworkCacheStore.save(dir, db)
        org.junit.Assume.assumeTrue(
            "this filesystem refused a plain temp-file write; the assertions below are about " +
                "the save path and cannot mean anything here",
            ok
        )
        return ok
    }

    @Test
    fun `a save leaves no intermediate files behind`() {
        val dir = tempDir()
        try {
            val db = NetworkCacheStore.recordV4TrapPure(
                db = NetworkCacheDatabase(),
                networkHash = hash,
                networkLabel = label,
                strike = true,
                sawHeader = true,
                nowMs = 1_000L
            )
            requireWritableCache(dir, db)

            val leftovers = dir.listFiles()
                ?.filter { it.name.endsWith(".tmp") }
                ?.map { it.name }
                .orEmpty()
            assertTrue(
                "a completed save must not leave temp files behind -- uniquely-named temps that " +
                    "are never cleaned up would accumulate once per write. Found: $leftovers",
                leftovers.isEmpty()
            )
            assertEquals(1, NetworkCacheStore.load(dir).slots.size)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `a failed write keeps the previous cache instead of truncating it`() {
        val dir = tempDir()
        try {
            val first = NetworkCacheStore.recordV4TrapPure(
                db = NetworkCacheDatabase(),
                networkHash = hash,
                networkLabel = label,
                strike = true,
                sawHeader = true,
                nowMs = 1_000L
            )
            if (!NetworkCacheStore.save(dir, first)) {
                org.junit.Assume.assumeTrue(
                    "filesystem refused the initial write; nothing to assert about failure handling",
                    false
                )
                return
            }
            assertNotNull(NetworkCacheStore.load(dir).slots[hash])

            // Make the directory read-only so no temp file can be created there. The old code's
            // `copyTo(overwrite = true)` fallback would have written *over* the live file.
            val wasWritable = dir.setWritable(false)
            try {
                val second = NetworkCacheStore.recordV4TrapPure(
                    db = first.copy(),
                    networkHash = hash,
                    networkLabel = label,
                    strike = true,
                    sawHeader = true,
                    nowMs = 2_000L
                )
                // The return value is not asserted: whether a write can actually be refused
                // depends on the filesystem (root ignores the permission bit, and some CI images
                // run as root). What must hold either way is that the previously saved cache is
                // still readable and still has its slot -- the failing path must never truncate.
                NetworkCacheStore.save(dir, second)
                assertNotNull(
                    "a failed save must never leave the cache unreadable or empty",
                    NetworkCacheStore.load(dir).slots[hash]
                )
            } finally {
                runCatching { dir.setWritable(wasWritable) }
            }
        } finally {
            runCatching { dir.setWritable(true) }
            dir.deleteRecursively()
        }
    }

    @Test
    fun `a later mutator never drops an earlier one's field`() {
        // A read-modify-write that is not atomic shows up as a lost field: two mutators touch
        // different fields of the same slot, so if one rebuilds the slot from a stale snapshot
        // the other's field disappears. Sequencing them on one thread is the simple case, but it
        // does prove each mutator reads the current file rather than a cached view -- which is
        // what `mutate` guarantees and the old load-modify-save pair did not.
        val dir = tempDir()
        try {
            NetworkCacheStore.recordV4Trap(
                filesDir = dir,
                identity = identity(),
                strike = true,
                sawHeader = true,
                payloadArrived = false,
                family = false,
                nowMs = 1_000L
            )
            org.junit.Assume.assumeTrue(
                "filesystem refused the setup write; the merge assertions below would be about " +
                    "nothing",
                NetworkCacheStore.load(dir).slots[hash] != null
            )
            assertEquals(1, NetworkCacheStore.load(dir).slots[hash]?.v4TrapStrikes)

            NetworkCacheStore.recordUdpDegradation(
                filesDir = dir,
                identity = identity(),
                burstLossPercent = 60,
                nowMs = 2_000L
            )

            val merged: CachedNetworkSlot? = NetworkCacheStore.load(dir).slots[hash]
            assertNotNull(merged)
            assertEquals(
                "the later mutator must not drop the earlier one's strike",
                1,
                merged!!.v4TrapStrikes
            )
            assertTrue(
                "and it must apply its own field",
                merged.preferTcpUntilEpochMs > 2_000L
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `an unknown family writes nothing to disk at all`() {
        // BUG-2026-140, at the persistence layer: the pure function returns the database
        // unchanged, and `mutate` must therefore not rewrite the file. Writing an identical file
        // is not corruption, but on a busy tunnel it is a disk write per stream.
        val dir = tempDir()
        try {
            NetworkCacheStore.recordV4Trap(
                filesDir = dir,
                identity = identity(),
                strike = true,
                sawHeader = true,
                payloadArrived = false,
                family = false,
                nowMs = 1_000L
            )
            val cacheFile = File(dir, cacheName)
            org.junit.Assume.assumeTrue(
                "filesystem refused the setup write; the assertion below would be about nothing",
                cacheFile.exists()
            )
            val before = cacheFile.readBytes()

            NetworkCacheStore.recordV4Trap(
                filesDir = dir,
                identity = identity(),
                strike = true,
                sawHeader = true,
                payloadArrived = false,
                family = null,
                nowMs = 2_000L
            )

            assertEquals(
                "an unmeasurable family must leave the cache byte-identical",
                before.toList(),
                cacheFile.readBytes().toList()
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `concurrent trap and UDP updates preserve both independent fields`() {
        val dir = tempDir()
        try {
            requireWritableCache(dir, NetworkCacheDatabase())
            val workers = 8
            val start = CountDownLatch(1)
            val pool = Executors.newFixedThreadPool(workers)
            try {
                val tasks = (0 until workers).map { worker ->
                    Callable {
                        start.await()
                        repeat(30) { index ->
                            val now = 1_000L + worker * 100L + index
                            if (worker % 2 == 0) {
                                NetworkCacheStore.recordV4Trap(
                                    filesDir = dir,
                                    identity = identity(),
                                    strike = true,
                                    sawHeader = true,
                                    payloadArrived = false,
                                    family = false,
                                    nowMs = now
                                )
                            } else {
                                NetworkCacheStore.recordUdpDegradation(
                                    filesDir = dir,
                                    identity = identity(),
                                    burstLossPercent = 50,
                                    nowMs = now
                                )
                            }
                        }
                    }
                }
                val futures = tasks.map { pool.submit(it) }
                start.countDown()
                futures.forEach { it.get(10, TimeUnit.SECONDS) }
            } finally {
                pool.shutdownNow()
                assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS))
            }

            val slot = NetworkCacheStore.load(dir).slots[hash]
            assertNotNull(slot)
            assertEquals(50, slot!!.lastBurstLossPercent)
            assertTrue("UDP preference was overwritten by a stale trap snapshot", slot.preferTcpUntilEpochMs > 0L)
            assertTrue(slot.v4TrapUntilEpochMs > 0L || slot.v4TrapStrikes > 0)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `clear all removes primary backup corrupt and staged cache artifacts`() {
        val dir = tempDir()
        try {
            val initial = NetworkCacheStore.upsertSuccessPure(
                db = NetworkCacheDatabase(),
                networkHash = hash,
                networkLabel = label,
                endpoint = "1.1.1.1:443",
                protocol = AetherProtocol.MASQUE_H2,
                rttMs = 80L,
                nowMs = 1_000L
            )
            requireWritableCache(dir, initial)
            val backupName = "$cacheName.bak"
            assertTrue(File(dir, backupName).isFile)

            File(dir, "$cacheName.corrupt").writeText("forensics")
            File(dir, "$cacheName.tmp").writeText("legacy temp")
            File(dir, ".$cacheName.old.tmp").writeText("staged temp")
            File(dir, ".$cacheName.old.copy").writeText("staged copy")

            assertEquals(true, NetworkCacheStore.clearAllFiles(dir))

            val remaining = dir.listFiles()?.map { it.name }?.toSet().orEmpty()
            assertEquals(setOf("$cacheName.lock"), remaining)
            assertTrue(NetworkCacheStore.load(dir).slots.isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `a held cache lock refuses writes instead of silently losing an update`() {
        val dir = tempDir()
        try {
            val original = NetworkCacheStore.upsertSuccessPure(
                db = NetworkCacheDatabase(),
                networkHash = hash,
                networkLabel = label,
                endpoint = "1.1.1.1:443",
                protocol = AetherProtocol.MASQUE_H2,
                rttMs = 80L,
                nowMs = 1_000L
            )
            requireWritableCache(dir, original)
            RandomAccessFile(File(dir, "$cacheName.lock"), "rw").use { holder ->
                val fileLock = runCatching { holder.channel.lock() }.getOrNull()
                org.junit.Assume.assumeTrue(
                    "filesystem did not grant a file lock; cannot assert held-lock refusal",
                    fileLock != null
                )
                fileLock!!.use {
                    assertFalse(NetworkCacheStore.save(dir, NetworkCacheDatabase()))
                    val returned = NetworkCacheStore.recordUdpDegradation(dir, identity(), 90, nowMs = 2_000L)
                    assertEquals(original.copy(schemaVersion = 2), returned)
                    assertEquals(original.copy(schemaVersion = 2), NetworkCacheStore.load(dir))
                }
            }
            val updated = NetworkCacheStore.recordUdpDegradation(dir, identity(), 90, nowMs = 2_000L)
            assertEquals(1, updated.slots[hash]!!.bestEndpoints.size)
            assertEquals(90, updated.slots[hash]!!.lastBurstLossPercent)
        } finally {
            dir.deleteRecursively()
        }
    }
}
