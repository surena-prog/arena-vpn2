package com.arena.vpn.data

import java.io.Closeable
import java.io.File
import java.io.RandomAccessFile

private fun openFileLock(file: File): Closeable? {
    val handle = runCatching { RandomAccessFile(file, "rw") }.getOrNull() ?: return null
    val lock = runCatching { handle.channel.tryLock() }.getOrNull()
    if (lock == null) {
        runCatching { handle.close() }
        return null
    }
    return Closeable {
        try {
            runCatching { lock.release() }
        } finally {
            runCatching { handle.close() }
        }
    }
}

/**
 * Bounded JVM + OS file locking shared by the app's multi-process JSON stores.
 *
 * Use `FileChannel.tryLock()` instead of `lock()`: the blocking API can wait indefinitely when
 * another live process is stuck inside a transaction, which bypasses [StoreLockPolicy]'s bounded
 * retry contract. A missing lock must be handled by the caller according to the read/write policy;
 * the protected operation is never run without a lock.
 */
internal class CrossProcessFileLock(
    private val acquire: (File) -> Closeable? = ::openFileLock,
    private val pause: (Long) -> Unit = { Thread.sleep(it) }
) {
    /** Returns `null` after bounded contention or interruption; [block] is never run unlocked. */
    fun <T> withLock(jvmMonitor: Any, lockFile: File, block: () -> T): T? =
        synchronized(jvmMonitor) {
            lockFile.parentFile?.let { parent -> runCatching { parent.mkdirs() } }

            for (attempt in 1..StoreLockPolicy.ATTEMPTS) {
                val lease = runCatching { acquire(lockFile) }.getOrNull()
                if (lease != null) {
                    try {
                        return@synchronized block()
                    } finally {
                        runCatching { lease.close() }
                    }
                }

                if (!StoreLockPolicy.shouldRetry(attempt)) return@synchronized null
                try {
                    pause(StoreLockPolicy.RETRY_DELAY_MS)
                } catch (_: InterruptedException) {
                    // Do not erase cancellation while translating the interrupted wait into the
                    // same explicit lock-unavailable result used for other failed acquisitions.
                    Thread.currentThread().interrupt()
                    return@synchronized null
                }
            }
            null
        }
}

/** One stateless implementation keeps lock semantics identical across the app and cache stores. */
internal object CrossProcessFileLocks {
    private val locker = CrossProcessFileLock()

    fun <T> withLock(jvmMonitor: Any, lockFile: File, block: () -> T): T? =
        locker.withLock(jvmMonitor, lockFile, block)
}
