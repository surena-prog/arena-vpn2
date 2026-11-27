package com.arena.vpn.service

/**
 * Names for the connect budgets scattered across the cascade and chain planners.
 *
 * ## What this is, and what it deliberately is not
 *
 * `connectBudgetMs` appears at 60 sites across `AutoPilotSupervisor`,
 * `ShroudlyChainPlanner` and `SmartNetworkSense`, carrying 23 distinct values with no names
 * attached. The obvious "improvement" is to replace them with constants. Measuring first says
 * that would be wrong:
 *
 *  - The values are not arbitrary. They cluster by what a step actually pays for: a cached
 *    endpoint answers in single-digit seconds, a direct hop in the low teens, a Tor bootstrap
 *    needs tens.
 *  - The clusters **overlap in the table**. `direct_aether_gool` declares 20 s while
 *    `vless_to_gool_h2` declares 9.5 s, because the second is the *cached* variant despite its
 *    name. A table keyed on the step id would collapse that distinction, and a table keyed on
 *    the value would be the same magic numbers wearing different clothes.
 *
 * So this file does not own the numbers. It owns the *vocabulary*: it says which band a declared
 * budget lands in, and it lets a test state the property that actually matters — that no step
 * declares a budget below the floor its own family needs. Renaming the numbers to these
 * constants is then a mechanical change a reviewer can check against the bands, rather than
 * sixty independent judgement calls.
 *
 * ## Bands are disjoint, and that is a deliberate simplification
 *
 * The first draft of this file let the bands overlap, mirroring the table. A test caught what
 * that costs: Geph5 is declared at 28-38 s and Psiphon at 40-42 s, but a band wide enough to
 * cover Psiphon's *ceiling* also covers every Geph value, so `kindOf(38_000)` answered
 * "Psiphon" and `kindOf(16_000)` answered "bridge" -- whichever band a tie-break happened to
 * prefer. The honest statement is that **a bare number cannot identify a family whose values
 * another family also uses**. So the bands stop where the declarations they can separate end,
 * leave real gaps, and return `null` for a value they cannot place. A caller that knows the
 * step id is the one that should name the family; this file only answers "does this number look
 * cached, ordinary, or expensive".
 *
 * ## Why a band rather than a fixed value per kind
 *
 * Two `OVERLAY_GEPH` steps legitimately differ (28 s vs 38 s) because one is a fallback after a
 * failure and the other is a first attempt. The band is what must hold; the exact value inside it
 * is a per-step decision.
 */
object ConnectBudgets {

    /**
     * What a step's budget pays for. Ordered by expected cost, so [ordinal] comparisons are
     * meaningful for a step that should not be cheaper than its predecessor.
     */
    enum class Kind(
        /** Lowest budget this kind may declare, in ms. */
        val floorMs: Long,
        /** Highest budget this kind may declare before it needs justifying, in ms. */
        val ceilingMs: Long,
        /** Persian label for the log line. */
        val labelFa: String,
        /** English label for the log line. */
        val labelEn: String
    ) {
        /** A saved endpoint from a previous session: it is expected to answer at once. */
        CACHED_HIT(8_000L, 10_499L, "نقطهٔ ذخیره‌شده", "cached endpoint"),

        /** One direct hop with no overlay behind it. */
        SINGLE_HOP(10_500L, 21_999L, "تک‌هپ مستقیم", "single hop"),

        /** Two hops, or a leg that bridges one engine to another. */
        BRIDGE_HOP(22_000L, 24_999L, "پل بین دو موتور", "bridge leg"),

        /**
         * A Geph5 overlay has to come up before the tunnel can.
         *
         * 28 000-38 999 holds every Geph declaration in the tree (28, 34, 36, 38). The ceiling is
         * 38 999 rather than a round 38 000 because the boundary has to be a *cut*, not a value
         * that belongs to two bands -- see the header note on disjointness.
         */
        OVERLAY_GEPH(28_000L, 38_999L, "bootstrap Geph5", "Geph5 overlay"),

        /**
         * Psiphon's bootstrap is slower and less predictable than Geph5's.
         *
         * The floor is 39 000 because that is where the *declarations* start: Psiphon steps are
         * written as 40 000 and 42 000. An earlier draft gave this band 26 000-42 000, which
         * swallowed the whole Geph band and made `kindOf(38_000)` answer "Psiphon" -- the number
         * cannot identify a family it is shared with, so the band had to stop overlapping.
         */
        OVERLAY_PSIPHON(39_000L, 42_999L, "bootstrap Psiphon", "Psiphon overlay"),

        /** Tor's bootstrap is the slowest thing this app starts; measured around 164 s in a field
         *  log, so even the ceiling here is a *sub-bootstrap* wait, not the full bring-up. */
        OVERLAY_TOR(43_000L, 48_999L, "bootstrap Tor", "Tor overlay")
    }

    /**
     * The band a declared budget falls in, or `null` when it falls in none.
     *
     * `null` is not an error: the bands deliberately leave gaps, and a value in a gap is a step
     * that has not been classified yet. Returned rather than thrown so a test can enumerate the
     * unclassified values instead of failing on the first one.
     */
    fun kindOf(budgetMs: Long): Kind? =
        // Bands are disjoint (asserted by a test), so declaration order cannot affect the answer.
        Kind.entries.firstOrNull { budgetMs in it.floorMs..it.ceilingMs }

    /**
     * True when `budgetMs` is inside its kind's band. A step whose declared budget sits above its
     * ceiling is not necessarily wrong -- it needs a comment saying why -- but it should be
     * visible rather than implied.
     */
    fun isWithinBand(budgetMs: Long): Boolean {
        val kind = kindOf(budgetMs) ?: return false
        return budgetMs in kind.floorMs..kind.ceilingMs
    }

    /**
     * A call site that consumes a declared budget, and whether its clamp can ever fire.
     *
     * Five sites read `step.connectBudgetMs`. Two of them (`MAIN_CASCADE`, `BRIDGE_LEG`) use the
     * number directly. The other three rewrite it, and **which steps can reach them decides
     * whether the rewrite is real or decoration**. That question was answered by reading the
     * planner branches rather than by inspecting the clamps, because a clamp is only a defect if
     * a declared value can arrive at it -- see [clampFires].
     */
    enum class Path(
        val floorMs: Long,
        val ceilingMs: Long,
        /** Where this path is, for the failure message. */
        val site: String
    ) {
        /**
         * `TunnelCascadeOrchestrator.runPreparedTunnelCascadeInternal` (entered from
         * `ArenaVpnService.runPreparedTunnelCascade`): the number runs unchanged.
         */
        MAIN_CASCADE(
            0L,
            Long.MAX_VALUE,
            "TunnelCascadeOrchestrator.runPreparedTunnelCascadeInternal (via ArenaVpnService.runPreparedTunnelCascade)"
        ),

        /**
         * `AetherBridgeOrchestrator.startAetherBridgeLegInternal` (entered from
         * `ArenaVpnService.startAetherBridgeLeg`): the number runs unchanged.
         */
        BRIDGE_LEG(
            0L,
            Long.MAX_VALUE,
            "AetherBridgeOrchestrator.startAetherBridgeLegInternal (via ArenaVpnService.startAetherBridgeLeg)"
        ),

        /**
         * `AetherBridgeOrchestrator.startAetherBridgeLegInternal`, inside the `GEPH_ONLY` branch.
         *
         * The clamp is `coerceIn(15_000, 50_000)` -- both ends. **Neither end has ever fired, and
         * that is the finding.** The only steps that can reach it are the `GEPH_ONLY` entries of
         * `ShroudlyChainPlanner.buildAetherBridgeStepsForVless`, and all three of them
         * (`direct_aether_geph_selected`, `direct_aether_geph`, `aether_bridge_geph`) declare
         * 36 000, which is inside the band. The `15_000` floor cannot be reached because the
         * cheapest `GEPH_ONLY` bridge step is 36 000; the `50_000` ceiling cannot be reached
         * because the dearest is 36 000 too. The clamp is a guard against a future edit, not a
         * rewrite of anything that exists today.
         */
        SHROUDLY_CARRIER(
            15_000L,
            50_000L,
            "AetherBridgeOrchestrator.startAetherBridgeLegInternal (GEPH_ONLY branch)"
        ),

        /**
         * `TunnelCascadeOrchestrator.runPreparedTunnelCascadeInternal`, inside the `GEPH_ONLY`
         * branch.
         *
         * Clamp is `coerceIn(25_000, 60_000)`. This is the **only** clamp in the tree that
         * rewrites a declared value today, and it does so exactly once:
         * `step0_selected_saved_peer` declares 13 000 and is raised to 25 000. That step is
         * `AutoPilotSupervisor`'s fast path for a saved gateway -- for a `GEPH_ONLY` profile with
         * a saved gateway it is reachable, and the declaration understates the wait by 12 s. The
         * other reachable `GEPH_ONLY` cascade step, `step5_geph_lifeline`, declares 45 000 and is
         * inside the band.
         *
         * Raising 13 000 to 25 000 is defensible -- a Geph5 bootstrap does not answer in 13 s --
         * but the *declaration* should say 25 000 so the number and the behaviour agree. That is
         * a planner edit, not a clamp edit, and it is left for the planner's own review.
         */
        GEPH_ONLY_CARRIER(
            25_000L,
            60_000L,
            "TunnelCascadeOrchestrator.runPreparedTunnelCascadeInternal (GEPH_ONLY branch)"
        ),

        /**
         * `ArenaVpnService.startSilentTempAetherForScanner`: a ceiling, on the scanner's
         * temporary Aether only. The clamp lives in `VlessScanBudget.initialBudgetMs`, which is
         * `minOf(declared, CAP_MS)` with `CAP_MS = 24_000` -- so the scanner grants at most 24 s
         * (its `deadlineAfterExtension` can then buy `EXTENSION_MS = 18_000` more, still bounded
         * by the declaration and `initial + EXTENSION_MS`).
         */
        SCANNER_TEMP_AETHER(0L, 24_000L, "ArenaVpnService.startSilentTempAetherForScanner (via VlessScanBudget.initialBudgetMs)")
    }

    /** What a path does to a declared budget. */
    fun effective(budgetMs: Long, path: Path): Long =
        budgetMs.coerceIn(path.floorMs, path.ceilingMs)

    /** True when `path` changes `budgetMs` at all -- i.e. the declaration is not what runs. */
    fun isRewritten(budgetMs: Long, path: Path): Boolean = effective(budgetMs, path) != budgetMs

    /**
     * The budgets that can actually arrive at [path] today -- **not** every budget in the tree.
     *
     * The distinction is the whole reason this file exists, and the first version of the test
     * below got it wrong. `SHROUDLY_CARRIER`'s 15 000 floor *would* rewrite the 8 000 declared by
     * `manual_isp_cache`, but `manual_isp_cache` cannot reach it: that clamp sits in the
     * `GEPH_ONLY` branch of `startAetherBridgeLeg`, which only ever iterates
     * `buildAetherBridgeStepsForVless`, whose three `GEPH_ONLY` steps all declare 36 000.
     *
     * "Does this clamp ever fire?" is therefore a question about the *reachable* set, not the
     * declared set. Answering it from the declared set is how a harmless guard gets filed as a
     * 180-second regression.
     */
    fun reachableTo(path: Path): List<Long> = when (path) {
        // Every cascade step, because the cascade loop reads whichever step it was handed.
        Path.MAIN_CASCADE -> DECLARED_TODAY
        // Every bridge step, same reason.
        Path.BRIDGE_LEG -> DECLARED_TODAY
        // Only the GEPH_ONLY entries of buildAetherBridgeStepsForVless: 36 000 three times.
        Path.SHROUDLY_CARRIER -> listOf(36_000L, 36_000L, 36_000L)
        // Only GEPH_ONLY cascade steps: the saved-peer fast path and the lifeline.
        Path.GEPH_ONLY_CARRIER -> listOf(13_000L, 45_000L)
        // The scanner iterates the same bridge steps, so it sees their full budget range.
        Path.SCANNER_TEMP_AETHER -> listOf(
            9_500L, 16_000L, 17_000L, 18_000L, 20_000L, 22_000L, 24_000L, 36_000L, 36_000L, 40_000L, 42_000L
        )
    }

    /** Whether [path]'s clamp changes any budget that can actually reach it today. */
    fun clampFires(path: Path): Boolean = reachableTo(path).any { effective(it, path) != it }

    /** Every distinct budget the planners declare, measured from the tree. */
    val DECLARED_TODAY: List<Long> = listOf(
        8_000L, 8_500L, 9_500L, 10_000L, 11_000L, 12_000L, 13_000L, 16_000L, 17_000L,
        18_000L, 20_000L, 22_000L, 24_000L, 28_000L, 30_000L, 34_000L, 36_000L, 38_000L,
        40_000L, 42_000L, 45_000L, 48_000L, 52_000L, 180_000L
    )

    /** One line for the log, naming the kind and whether the path will honour it. */
    fun describe(budgetMs: Long, path: Path, isFa: Boolean): String {
        val kind = kindOf(budgetMs)
        val effective = effective(budgetMs, path)
        val rewritten = effective != budgetMs
        if (isFa) {
            val kindFa = kind?.labelFa ?: "طبقه‌بندی‌نشده"
            return if (rewritten) {
                "بودجهٔ $kindFa: اعلام ${budgetMs}ms → اجرا ${effective}ms (بازنویسی‌شده)"
            } else {
                "بودجهٔ $kindFa: ${budgetMs}ms"
            }
        }
        val kindEn = kind?.labelEn ?: "unclassified"
        return if (rewritten) {
            "budget $kindEn: declared ${budgetMs}ms -> runs ${effective}ms (rewritten)"
        } else {
            "budget $kindEn: ${budgetMs}ms"
        }
    }
}
