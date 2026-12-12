package com.arena.vpn.data

/** Input to the deterministic ranking of eligible physical Android networks. */
internal data class PhysicalNetworkCandidate<T>(
    val value: T,
    val isValidated: Boolean,
    val transportPriority: Int,
    val isActive: Boolean,
    val networkHandle: Long
) {
    val score: Int
        get() = (if (isValidated) 1_000 else 0) + transportPriority + if (isActive) 20 else 0
}

/** Pure ranking policy: validation, transport, and active-link preference, then stable handle. */
internal object PhysicalNetworkSelectionPolicy {

    /**
     * Select the highest-scoring candidate. Equal scores use the lowest stable network handle,
     * so discovery order from ConnectivityManager cannot silently change the selected ISP.
     */
    fun <T> select(candidates: Iterable<PhysicalNetworkCandidate<T>>): T? =
        candidates.minWithOrNull(
            compareByDescending<PhysicalNetworkCandidate<T>> { it.score }
                .thenBy { it.networkHandle }
        )?.value
}
