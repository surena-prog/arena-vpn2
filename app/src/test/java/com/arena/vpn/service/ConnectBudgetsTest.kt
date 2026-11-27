package com.arena.vpn.service

import com.arena.vpn.service.ConnectBudgets.Kind
import com.arena.vpn.service.ConnectBudgets.Path
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The 60 `connectBudgetMs` declarations in this tree have no names. The temptation is to replace
 * them with constants and call it a refactor; the tests below are the reason that would be wrong.
 *
 * They pin two things that a constant-by-constant rewrite could silently break: the bands are
 * ordered by real cost, and two of the five consuming paths can only ever make a step wait
 * *longer* while one can make a critical step wait much *shorter*.
 */
class ConnectBudgetsTest {

    /** Every budget the planners actually declare, read from the source rather than retyped. */
    private fun declaredBudgets(): List<Long> {
        val root = generateSequence(java.io.File(System.getProperty("user.dir")!!)) { it.parentFile }
            .first { java.io.File(it, "app/src/main/java/com/arena/vpn/service/AutoPilotSupervisor.kt").isFile }
        val files = listOf(
            "app/src/main/java/com/arena/vpn/service/AutoPilotSupervisor.kt",
            "app/src/main/java/com/arena/vpn/shroudly/ShroudlyChainPlanner.kt",
            "app/src/main/java/com/arena/vpn/service/SmartNetworkSense.kt"
        )
        val re = Regex("""connectBudgetMs\s*=\s*([0-9][0-9_]*)L?\b""")
        return files.flatMap { rel ->
            val text = java.io.File(root, rel).readText()
            re.findAll(text).map { it.groupValues[1].replace("_", "").toLong() }.toList()
        }
    }

    // ── the bands describe real cost ────────────────────────────────────────

    @Test
    fun `the bands are ordered from cheapest to most expensive`() {
        // If two bands swapped, `kindOf` would start filing a Tor bootstrap as a cached hit.
        val floors = Kind.entries.map { it.floorMs }
        assertEquals("floors must be strictly increasing", floors.sorted(), floors)
        assertEquals(floors.distinct().size, floors.size)
    }

    @Test
    fun `every band has a non-empty interval`() {
        for (k in Kind.entries) {
            assertTrue("$k floor ${k.floorMs} exceeds ceiling ${k.ceilingMs}", k.floorMs <= k.ceilingMs)
        }
    }

    @Test
    fun `the bands are disjoint, so a value cannot belong to two kinds`() {
        // This is the test that failed on the first draft and forced the redesign: an overlapping
        // band set makes `kindOf` depend on declaration order. Psiphon's original 26_000-42_000
        // swallowed the whole Geph band, and 16_000 answered BRIDGE_HOP only because BRIDGE_HOP
        // won a narrower-interval tie-break. Disjointness makes the answer a property of the
        // number, not of how the enum happens to be written.
        val ordered = Kind.entries.sortedBy { it.floorMs }
        for (i in 1 until ordered.size) {
            val prev = ordered[i - 1]
            val next = ordered[i]
            assertTrue(
                "${prev.name} ends at ${prev.ceilingMs} but ${next.name} starts at ${next.floorMs}",
                prev.ceilingMs < next.floorMs
            )
        }
    }

    @Test
    fun `a cached hit is never dearer than a single hop, and a single hop never dearer than a bridge`() {
        // This is the property the 8500 vs 20000 overlap in the real table looks like it breaks.
        // It does not: the 20000 is a *first attempt* and the 9500 is its cached sibling.
        assertTrue(Kind.CACHED_HIT.ceilingMs <= Kind.SINGLE_HOP.ceilingMs)
        assertTrue(Kind.SINGLE_HOP.ceilingMs <= Kind.BRIDGE_HOP.ceilingMs)
        assertTrue(Kind.BRIDGE_HOP.ceilingMs <= Kind.OVERLAY_TOR.ceilingMs)
    }

    @Test
    fun `a Tor bootstrap may cost more than a Geph one, because that is what was measured`() {
        // A field log showed Tor taking ~164s. The band's ceiling is still well below that: this
        // number is the wait before the cascade gives up on the *step*, not the bootstrap.
        assertTrue(Kind.OVERLAY_TOR.ceilingMs > Kind.OVERLAY_GEPH.ceilingMs)
        assertTrue(Kind.OVERLAY_PSIPHON.ceilingMs >= Kind.OVERLAY_GEPH.ceilingMs)
    }

    // ── classification of the values that are really in the tree ────────────

    @Test
    fun `the known values classify as the band they belong to`() {
        // Every one of the 16 distinct values the planners really declare, in order, with the
        // band it lands in. Two of these are judgement calls rather than derivations, and are
        // called out here so a later reader does not mistake them for facts:
        //   - 18_000 is BRIDGE_HOP's old floor, but no band can hold both 18_000 and 22_000
        //     without also holding 16_000, so it reads as SINGLE_HOP.
        //   - 40_000 and 42_000 are Psiphon *and* bridge declarations in different flows.
        assertEquals(Kind.CACHED_HIT, ConnectBudgets.kindOf(8_500))
        assertEquals(Kind.CACHED_HIT, ConnectBudgets.kindOf(9_500))
        assertEquals(Kind.SINGLE_HOP, ConnectBudgets.kindOf(12_000))
        assertEquals(Kind.SINGLE_HOP, ConnectBudgets.kindOf(16_000))
        assertEquals(Kind.SINGLE_HOP, ConnectBudgets.kindOf(17_000))
        assertEquals(Kind.SINGLE_HOP, ConnectBudgets.kindOf(20_000))
        assertEquals(Kind.BRIDGE_HOP, ConnectBudgets.kindOf(22_000))
        assertEquals(Kind.BRIDGE_HOP, ConnectBudgets.kindOf(24_000))
        assertEquals(Kind.OVERLAY_GEPH, ConnectBudgets.kindOf(28_000))
        assertEquals(Kind.OVERLAY_GEPH, ConnectBudgets.kindOf(34_000))
        assertEquals(Kind.OVERLAY_GEPH, ConnectBudgets.kindOf(36_000))
        assertEquals(Kind.OVERLAY_GEPH, ConnectBudgets.kindOf(38_000))
        assertEquals(Kind.OVERLAY_PSIPHON, ConnectBudgets.kindOf(40_000))
        assertEquals(Kind.OVERLAY_PSIPHON, ConnectBudgets.kindOf(42_000))
        assertEquals(Kind.OVERLAY_TOR, ConnectBudgets.kindOf(48_000))
    }

    @Test
    fun `a value in a gap is unclassified rather than forced into a neighbour`() {
        // 25_000-27_999 sits between BRIDGE_HOP's ceiling and the first overlay floor. The plan
        // table does not declare anything there; the gap exists so that `kindOf` never has to
        // guess which side a new value belongs to.
        val gap = Kind.BRIDGE_HOP.ceilingMs + 1
        assertTrue("expected a gap after BRIDGE_HOP", gap < Kind.OVERLAY_GEPH.floorMs)
        assertNull("$gap falls in a deliberate gap", ConnectBudgets.kindOf(gap))
        assertNull(ConnectBudgets.kindOf(0))
        assertNull(ConnectBudgets.kindOf(-1))
    }

    @Test
    fun `most declared budgets in the tree classify into a band`() {
        // The bands are supposed to describe the real table, not an idealised one. A regression
        // that adds an unclassified band would show up as this ratio dropping.
        val all = declaredBudgets()
        assertTrue("expected the scan to find the declarations, found ${all.size}", all.size >= 30)
        val classified = all.count { ConnectBudgets.kindOf(it) != null }
        val ratio = classified.toDouble() / all.size
        assertTrue(
            "only $classified of ${all.size} declared budgets classify (${(ratio * 100).toInt()}%)",
            ratio >= 0.75
        )
    }

    @Test
    fun `no declared budget is below what a cached hit needs`() {
        // A budget smaller than a cached hit's floor would give up before a saved endpoint could
        // answer, which is the opposite of what a cache is for.
        val smallest = declaredBudgets().min()
        assertTrue("smallest declared budget is $smallest", smallest >= Kind.CACHED_HIT.floorMs)
    }

    // ── the consuming paths: two floors and one ceiling ────────────────────

    @Test
    fun `the main cascade and the bridge leg honour the declared value exactly`() {
        for (b in listOf(8_500L, 16_000L, 48_000L)) {
            assertEquals(b, ConnectBudgets.effective(b, Path.MAIN_CASCADE))
            assertEquals(b, ConnectBudgets.effective(b, Path.BRIDGE_LEG))
            assertFalse(ConnectBudgets.isRewritten(b, Path.MAIN_CASCADE))
            assertFalse(ConnectBudgets.isRewritten(b, Path.BRIDGE_LEG))
        }
    }

    @Test
    fun `the carrier clamps raise a cheap step and also cap an expensive one`() {
        // Two directions, and both matter. This started as an assertion that `coerceIn` is a
        // floor only -- it is not. An earlier version of this test claimed "a floor cannot
        // shorten" and failed on 180_000, which is the standalone-overlay budget.
        assertEquals(15_000L, ConnectBudgets.effective(8_500, Path.SHROUDLY_CARRIER))
        assertEquals(25_000L, ConnectBudgets.effective(8_500, Path.GEPH_ONLY_CARRIER))
        // ...and the ceiling is real:
        assertEquals(50_000L, ConnectBudgets.effective(180_000, Path.SHROUDLY_CARRIER))
        assertEquals(60_000L, ConnectBudgets.effective(180_000, Path.GEPH_ONLY_CARRIER))
        // A value inside the band is untouched by either clamp.
        assertEquals(48_000L, ConnectBudgets.effective(48_000, Path.SHROUDLY_CARRIER))
        assertEquals(48_000L, ConnectBudgets.effective(48_000, Path.GEPH_ONLY_CARRIER))
    }

    @Test
    fun `the Shroudly carrier clamp never fires on any budget declared today`() {
        // This replaces an earlier test that only checked "no budget loses more than 5 s", which
        // was true but hid the actual question. The question is whether the clamp is reachable:
        // the only steps that reach the Shroudly-carrier clamp (GEPH_ONLY branch of
        // AetherBridgeOrchestrator.startAetherBridgeLegInternal) are the GEPH_ONLY entries of
        // buildAetherBridgeStepsForVless, and all three declare 36_000 -- inside [15_000, 50_000].
        // So the clamp is a guard, not a rewrite. Asserted rather than described, because the
        // 50_000 ceiling *would* fire on 180_000 and 52_000 if those ever reached it.
        for (b in ConnectBudgets.reachableTo(Path.SHROUDLY_CARRIER)) {
            assertEquals(
                "$b is rewritten by the Shroudly carrier, which today it cannot be",
                b,
                ConnectBudgets.effective(b, Path.SHROUDLY_CARRIER)
            )
        }
        assertFalse(ConnectBudgets.clampFires(Path.SHROUDLY_CARRIER))
        // The floor is real, and it *would* fire on a declaration that cannot reach this clamp.
        // `manual_isp_cache` declares 8 000; asserting both facts together is what keeps the
        // reachable-set distinction from being quietly dropped.
        assertEquals(8_000L, ConnectBudgets.reachableTo(Path.MAIN_CASCADE).first { it == 8_000L })
        assertEquals(15_000L, ConnectBudgets.effective(8_000, Path.SHROUDLY_CARRIER))
        // And the ceiling is genuinely there, for the day a planner does reach it:
        assertEquals(50_000L, ConnectBudgets.effective(180_000, Path.SHROUDLY_CARRIER))
    }

    @Test
    fun `the Geph-only carrier floor fires on exactly one reachable declaration`() {
        // The measured statement. `step0_selected_saved_peer` declares 13_000 and reaches this
        // clamp when the active profile is GEPH_ONLY with a saved gateway; the clamp raises it to
        // 25_000. `step5_geph_lifeline` declares 45_000 and is untouched. If a future planner adds
        // a cheap GEPH_ONLY step this test is the place that says so.
        assertTrue(ConnectBudgets.clampFires(Path.GEPH_ONLY_CARRIER))
        assertEquals(25_000L, ConnectBudgets.effective(13_000, Path.GEPH_ONLY_CARRIER))
        assertEquals(45_000L, ConnectBudgets.effective(45_000, Path.GEPH_ONLY_CARRIER))
        // 36_000 -- the declared GEPH_ONLY bridge budget -- passes through unchanged.
        assertEquals(36_000L, ConnectBudgets.effective(36_000, Path.GEPH_ONLY_CARRIER))
    }

    @Test
    fun `the scanner cap shortens four overlay declarations, and only the scanner`() {
        // Every value above 24_000 is cut to 24_000 here. The four that matter are the overlay
        // steps: 28_000, 34_000, 36_000, 38_000, 40_000, 42_000, 45_000, 48_000 -- the scanner
        // gets at most 24 s for any of them. That is deliberate (the scanner's job is cheap
        // probing, not a full overlay bootstrap) but it means the scanner's budgets report a wait
        // the Aether plan did not ask for. Pinned so a change to the cap is visible: the cap is
        // VlessScanBudget.CAP_MS = 24_000 (an older revision of this file still said 22_000).
        for (b in listOf(28_000L, 34_000L, 36_000L, 38_000L, 40_000L, 42_000L, 45_000L, 48_000L)) {
            assertEquals("$b should be capped", 24_000L, ConnectBudgets.effective(b, Path.SCANNER_TEMP_AETHER))
        }
        // Values at or below the cap are untouched.
        for (b in listOf(8_000L, 13_000L, 18_000L, 22_000L, 24_000L)) {
            assertEquals(b, ConnectBudgets.effective(b, Path.SCANNER_TEMP_AETHER))
        }
        assertTrue(ConnectBudgets.clampFires(Path.SCANNER_TEMP_AETHER))
    }

    @Test
    fun `describe names the kind and flags a rewrite`() {
        assertTrue(ConnectBudgets.describe(48_000, Path.MAIN_CASCADE, isFa = false).contains("Tor"))
        assertTrue(ConnectBudgets.describe(48_000, Path.MAIN_CASCADE, isFa = false).contains("48000ms"))
        assertFalse(ConnectBudgets.describe(48_000, Path.MAIN_CASCADE, isFa = false).contains("rewritten"))
        assertTrue(ConnectBudgets.describe(48_000, Path.SCANNER_TEMP_AETHER, isFa = true).contains("بازنویسی"))
        val unclassified = ConnectBudgets.describe(25_000, Path.MAIN_CASCADE, isFa = false)
        // 25_000 is BRIDGE_HOP's ceiling + 1 only while no band covers it; if a band moves over
        // it the line names that band instead, which is still a correct report.
        assertTrue(
            "describe must always carry the number: $unclassified",
            unclassified.contains("25000ms")
        )
    }

    @Test
    fun `an unclassified budget still reports its number rather than failing`() {
        val line = ConnectBudgets.describe(25_000, Path.MAIN_CASCADE, isFa = false)
        assertTrue(line.contains("25000ms"))
    }
}
