package com.arena.vpn.service

import java.util.UUID

/** Called under the service's scan lock. Unknown network fails closed. */
internal class ShroudlyScanValidity {
    private var token = ""
    private var network = ""
    private var recommendation = ""

    fun begin(signature: String): String {
        token = if (signature.isBlank()) "" else UUID.randomUUID().toString()
        network = signature
        recommendation = ""
        return token
    }

    fun accepts(id: String, signature: String): Boolean =
        id.isNotBlank() && id == token && signature.isNotBlank() && network == signature

    fun complete(id: String, signature: String, measured: String): Boolean {
        if (!accepts(id, signature) || measured.isBlank()) return false
        recommendation = measured
        return true
    }

    fun canApply(id: String, signature: String, measured: String): Boolean =
        accepts(id, signature) && recommendation.isNotBlank() && recommendation == measured

    fun invalidate(): Boolean {
        val wasActive = token.isNotEmpty()
        token = ""
        network = ""
        recommendation = ""
        return wasActive
    }
}
