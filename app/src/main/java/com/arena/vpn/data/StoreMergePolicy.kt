package com.arena.vpn.data

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * Three-way merge for `PersistedStore` writes (`BUG-2026-050`).
 *
 * `saveStore()` used to write a whole snapshot under the file lock. The lock serialises the
 * *writes*, but not their freshness: the UI keeps a `PersistedStore` in memory, the `:vpn` process
 * writes small field-level updates (verified gateway, pool counters, engine fallback) through
 * `updateProfileGateway()` / `recordVlessPoolSynced()`, and the next UI save would put the older
 * snapshot back and silently undo them.
 *
 * The merge is deliberately conservative and deterministic:
 *
 *  - objects are merged key by key up to [MAX_DEPTH] levels — `settings` gets one extra level — so
 *    editing one setting never hands the caller the whole object;
 *  - at that level a field the caller **changed** (its value differs from the snapshot the edit was
 *    based on) is taken from the caller, and a field the caller did **not** change is taken from
 *    disk when disk moved on;
 *  - anything deeper (lists such as `profiles` or `vlessSavedProfiles`) is atomic: the caller's
 *    version wins if the caller touched it, otherwise disk's.
 *
 * The outcome reports which paths came from disk, so the caller can log one line instead of
 * pretending nothing happened.
 */
internal object StoreMergePolicy {

    /**
     * How many levels below the root are merged key by key. `0` is the store itself, `1` is
     * `settings.*`. Deeper structures are compared as whole values.
     */
    const val MAX_DEPTH: Int = 1

    data class Outcome(
        val merged: JsonObject,
        val keptFromDisk: List<String>
    ) {
        val isConflict: Boolean get() = keptFromDisk.isNotEmpty()

        /** One-line diagnostic for the `WARN` written by the caller; empty when there is none. */
        val message: String
            get() = if (!isConflict) {
                ""
            } else {
                "store write merged a concurrent change; kept the on-disk value for " +
                    keptFromDisk.joinToString(", ")
            }
    }

    /**
     * @param previous the store the caller based its edit on (its last loaded copy).
     * @param updated what the caller wants to write.
     * @param disk what is on disk right now, read under the same lock.
     */
    fun merge(
        previous: JsonObject,
        updated: JsonObject,
        disk: JsonObject
    ): Outcome {
        val kept = mutableListOf<String>()
        val merged = mergeObject(previous, updated, disk, prefix = "", depth = 0, kept = kept)
        return Outcome(merged = merged, keptFromDisk = kept.sorted())
    }

    private fun mergeObject(
        previous: JsonObject,
        updated: JsonObject,
        disk: JsonObject,
        prefix: String,
        depth: Int,
        kept: MutableList<String>
    ): JsonObject {
        val keys = LinkedHashSet<String>()
        keys.addAll(disk.keys)
        keys.addAll(updated.keys)
        keys.addAll(previous.keys)

        val out = LinkedHashMap<String, JsonElement>(keys.size)
        for (key in keys) {
            val prev = previous[key]
            val upd = updated[key]
            val dsk = disk[key]
            val path = if (prefix.isEmpty()) key else "$prefix.$key"

            val node: JsonElement? = when {
                // Objects are merged one level down *before* the caller-changed shortcut, so editing
                // one field of `settings` does not hand the caller the whole object (and with it
                // every other field the other process may have just written).
                depth < MAX_DEPTH && upd is JsonObject && dsk is JsonObject && prev is JsonObject ->
                    mergeObject(prev, upd, dsk, path, depth + 1, kept)
                // The caller changed (or removed) this atomic value: its intent wins.
                upd != prev -> upd
                // Gone from disk, or nobody disagrees: nothing newer to preserve.
                dsk == null || dsk == upd -> upd
                // Someone else moved this value on: keep theirs and say so.
                else -> {
                    kept.add(path)
                    dsk
                }
            }
            if (node != null) out[key] = node
        }
        return JsonObject(out)
    }
}
