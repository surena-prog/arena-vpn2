package com.arena.vpn.shroudly

import com.arena.vpn.model.AetherProtocol

/**
 * How long the silent pre-VLESS scanner may wait for one Aether bridge step, and which steps it
 * may attempt at all.
 *
 * ## Why this exists
 *
 * `startSilentTempAetherForScanner` used to inline both answers in eight lines, and both were
 * wrong in a way no assertion could see:
 *
 * ```
 * var deadline = now + step.connectBudgetMs.coerceAtMost(22_000L)
 * ...
 * if (!extended && (candidatesFound > 0 || ep.isNotBlank()) && (deadline - now) < 18_000L) {
 *     extended = true
 *     deadline = now + 18_000L          // <- measured from *now*, not from the step's start
 * }
 * ```
 *
 * ### Defect 1 -- the extension could exceed the declaration
 *
 * `remaining < 18_000` is *always* true for a step declaring less than 18 s, so every cheap step
 * was extended -- and extended to more than it asked for. A step declaring **9 500 ms ran for
 * 18 060 ms**, 8.5 s longer than its own budget. The intent ("a step actively finding candidates
 * gets a little more time") is sound. The arithmetic was not: an extension is only an extension
 * if it is bounded by the budget being extended.
 *
 * ### Defect 2 -- the cap silently truncated overlay bootstraps
 *
 * `28_000`..`42_000` all became `22_000`. For a step that can connect in 22 s that is a shorter
 * wait; for `GEPH_ONLY` / `PSIPHON_ONLY` / `TOR_ONLY` it is an impossible one, because those
 * protocols need a separate process bootstrapped first and a Geph5 provider handshake does not
 * finish in 22 s.
 *
 * ### Defect 3 -- and this is the one that mattered
 *
 * The scanner never examined `candidateProfile.protocol`. It iterated the same step list as the
 * real cascade, called `nativeStartCore` for each, and waited. For an overlay step that means
 * launching an Aether core whose transport does not exist yet, then burning the whole cap
 * waiting for a connection that cannot be made. `carrierProfile()` does not help: it strips
 * domain routing and deliberately keeps the protocol.
 *
 * Measured consequence: up to three cap-sized waits (66 s at the old value) on steps whose only
 * possible outcome is failure -- and if such a step is the last one, the scanner returns
 * `failure` and the entire pre-VLESS scan reports that no tunnel could be established.
 *
 * ## What this deliberately does not change
 *
 * The real cascade (`runPreparedTunnelCascade`) is untouched. It *does* bootstrap overlays, so a
 * `GEPH_ONLY` step there is legitimate and its declared budget is honoured. Only the scanner's
 * short-lived probe is restricted, because only it lacks the bootstrap.
 *
 * ## Why this holds primitives rather than `CascadeStep`
 *
 * Taking `(protocol, declaredMs)` instead of the step type keeps this object compilable and
 * testable on its own -- the tests are a measurement of the arithmetic, and they should not need
 * the cascade builder's whole dependency graph to run. The call sites pass the two fields.
 */
object VlessScanBudget {

    /**
     * Ceiling for any step the scanner attempts, in ms.
     *
     * 24 000 is `BRIDGE_HOP`'s ceiling and the dearest *non-overlay* bridge declaration in
     * `ShroudlyChainPlanner` (`aether_bridge_active`). The predecessor cap of 22 000 cost that
     * step 2 s of a budget it had a reason to ask for, for no stated reason.
     */
    const val CAP_MS: Long = 24_000L

    /**
     * The most extra time a step that is actively producing candidates may gain, in ms.
     *
     * A **bound**, not an amount: [deadlineAfterExtension] decides how much of it applies.
     */
    const val EXTENSION_MS: Long = 18_000L

    /**
     * Whether a step with this protocol cannot connect without a separate bootstrap process.
     *
     * `usesStandaloneOverlay` is the tree's existing expression of exactly this set
     * (`TOR_ONLY`, `PSIPHON_ONLY`, `GEPH_ONLY`) and is what `AetherCommandBuilder` branches on,
     * so it is used rather than restated -- a second copy of the list is a second place for it
     * to drift. `VlessScanBudgetTest` asserts the two agree over every enum entry.
     */
    fun requiresOverlayBootstrap(protocol: AetherProtocol): Boolean = protocol.usesStandaloneOverlay

    /** Whether the scanner should attempt a step with this protocol at all. */
    fun shouldAttempt(protocol: AetherProtocol): Boolean = !requiresOverlayBootstrap(protocol)

    /** The time the scanner grants a step before any extension, in ms. */
    fun initialBudgetMs(declaredMs: Long): Long =
        if (declaredMs <= 0L) 0L else minOf(declaredMs, CAP_MS)

    /**
     * The deadline after a possible extension, in ms **from the step's start**.
     *
     * The contract, and why each term is there:
     *
     *  - `>= initialBudgetMs` -- an extension must never shorten a wait;
     *  - `<= declaredMs` -- **the defect that was here**; the old code set `now + 18_000`, which
     *    for a step declaring 9 500 produced 18 060 ms;
     *  - `<= initial + EXTENSION_MS` -- a step cannot gain more than the cap allows, so a late
     *    candidate sighting cannot buy unbounded time.
     *
     * @param declaredMs what the planner declared for this step
     * @param elapsedMs time already spent in the step's wait loop
     * @param sawProgress whether a candidate or an endpoint has been observed
     */
    fun deadlineAfterExtension(declaredMs: Long, elapsedMs: Long, sawProgress: Boolean): Long {
        val initial = initialBudgetMs(declaredMs)
        if (!sawProgress) return initial
        val remaining = initial - elapsedMs
        // The predecessor tested only `remaining < EXTENSION_MS` and put no bound on the result.
        // Extending makes sense only when there is something left to extend.
        if (remaining <= 0L) return initial
        val fromNow = elapsedMs + EXTENSION_MS
        return minOf(maxOf(initial, fromNow), declaredMs, initial + EXTENSION_MS)
    }
}
