package com.arena.vpn.data

import kotlinx.serialization.Serializable

/**
 * P4-01 — Censorship-resistant subscription.
 *
 * A single subscription is a URL that returns a list of `arena://` profile
 * URIs or a JSON array. The URL may be IP-filtered, so fetches go through
 * the current tunnel's SOCKS5 (127.0.0.1:1819) when available and fall back
 * to anti-DPI TLS. Optional Ed25519 public key pins the publisher — if set,
 * a missing/invalid signature is rejected and personal profiles are never
 * overwritten (see SubscriptionUpdater).
 */
@Serializable
data class ProfileSubscription(
    val id: String,
    val name: String,
    val url: String,
    val autoUpdateHours: Int = 24,
    val lastUpdatedAt: Long = 0L,
    val lastError: String = "",
    /** Hex-encoded Ed25519 public key (32 bytes = 64 hex chars). Empty = no pin. */
    val publicKeyHex: String = "",
    /** Last successfully verified signature (base64) for replay protection/debug. */
    val lastVerifiedSignature: String = "",
    /**
     * Ids this subscription last imported into the store. A refresh replaces exactly these, which
     * is what keeps a re-sync idempotent without deleting profiles the user made by hand.
     */
    val importedProfileIds: List<String> = emptyList()
)

@Serializable
data class SubscriptionFetchResult(
    val subscriptionId: String,
    val importedProfileIds: List<String> = emptyList(),
    val skippedPersonalIds: List<String> = emptyList(),
    val verified: Boolean = false,
    val error: String = ""
)
