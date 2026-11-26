package com.arena.vpn.service

import com.arena.vpn.core.ArenaNative
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Sprint 1 Slice 16 — Core session snapshot helpers extracted 1:1 from ArenaVpnService.
 *
 * Reads `nativeGetSessionSnapshot(jobId)` with fallback to `nativeGetTelemetry +
 * nativePollJob` for older native libs, and pure JSON parsing.
 */
object CoreSessionSnapshotReader {

    fun readCoreSessionSnapshot(jobId: Long): JsonObject? {
        return try {
            parseJsonObj(ArenaNative.nativeGetSessionSnapshot(jobId))
        } catch (_: UnsatisfiedLinkError) {
            val tel = parseJsonObj(ArenaNative.nativeGetTelemetry()) ?: JsonObject(emptyMap())
            val poll = if (jobId > 0L) parseJsonObj(ArenaNative.nativePollJob(jobId)) else null
            val state = poll?.get("state")?.jsonPrimitive?.contentOrNull ?: "running"
            val resObj = poll?.get("result")?.jsonObject
            val resOk = resObj?.get("ok")?.jsonPrimitive?.booleanOrNull ?: true
            val err = resObj?.get("error")?.jsonPrimitive?.contentOrNull.orEmpty()
            JsonObject(
                tel + mapOf(
                    "job_state" to kotlinx.serialization.json.JsonPrimitive(state),
                    "job_ok" to kotlinx.serialization.json.JsonPrimitive(resOk),
                    "job_error" to kotlinx.serialization.json.JsonPrimitive(err)
                )
            )
        }
    }

    fun parseJsonObj(raw: String): JsonObject? =
        runCatching { Json.parseToJsonElement(raw).jsonObject }.getOrNull()
}
