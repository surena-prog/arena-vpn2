package com.arena.vpn.util

import com.arena.vpn.model.CoreLogItem
import java.util.concurrent.atomic.AtomicLong

/**
 * Thread-safe sequence-numbered ring buffer allowing engine logs (Shroudly C11,
 * VLESS, Geph5, Aether) to stream into Arena's Live Logs UI.
 *
 * Lives in `util` because every engine and the VPN service append to it; keeping
 * it inside the Shroudly package forced data/vless/geph/service to import the
 * engine package just for logging.
 */
object LogBuffer {
    /**
     * Crash-guard file written by ArenaApplication's uncaught-exception handler
     * and read by the diagnostics screen (ui). Lives here so neither layer has
     * to import the root application class for a filename.
     */
    const val LAST_CRASH_FILE = "arena_last_crash.log"
    private const val MAX_ITEMS = 600
    private val seqGen = AtomicLong(500_000L)
    private val items = ArrayDeque<CoreLogItem>()

    @Synchronized
    fun append(level: String, message: String) {
        if (items.size >= MAX_ITEMS) items.removeFirst()
        items.addLast(
            CoreLogItem(
                seq = seqGen.incrementAndGet(),
                tsMs = System.currentTimeMillis(),
                level = level,
                message = message
            )
        )
    }

    @Synchronized
    fun snapshotSince(sinceSeq: Long): Pair<Long, List<CoreLogItem>> {
        val latest = items.lastOrNull()?.seq ?: sinceSeq
        val filtered = items.filter { it.seq > sinceSeq }
        return latest to filtered
    }

    @Synchronized
    fun clear() {
        items.clear()
    }
}
