package com.arena.vpn.shroudly

import com.arena.vpn.model.AetherProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite for the silent pre-VLESS scanner's per-step budget
 * (`BUG-2026-223`, `BUG-2026-224`, `BUG-2026-225`).
 *
 * Every case here is a measurement of the code that was in `startSilentTempAetherForScanner`
 * before [VlessScanBudget] existed, not a hypothesis about it. The three defects were found in
 * one eight-line block and each one is pinned separately so a partial revert fails loudly.
 */
class VlessScanBudgetTest {

    // ── defect 1: the extension exceeded the declaration ───────────────────

    @Test
    fun `an extension never makes a step wait longer than it declared`() {
        // The measured predecessor: a step declaring 9 500 ms ran 18 060 ms. The arithmetic that
        // did it was `deadline = now + 18_000`, which measures from the extension instead of
        // from the step's start. This is the assertion that would have failed.
        for (declared in listOf(8_000L, 9_500L, 11_000L, 13_000L, 16_000L, 17_000L, 18_000L)) {
            for (elapsed in 0L..declared step 500L) {
                val deadline = VlessScanBudget.deadlineAfterExtension(declared, elapsed, sawProgress = true)
                assertTrue(
                    "declared $declared, elapsed $elapsed -> deadline $deadline exceeds the declaration",
                    deadline <= declared
                )
            }
        }
    }

    @Test
    fun `a cheap step gains the extension but is still bounded by its declaration`() {
        // 9 500 declared: the old code gave 18 060. It should gain nothing past 9 500 -- the
        // extension is clamped to the declaration, which is the whole point.
        assertEquals(9_500L, VlessScanBudget.deadlineAfterExtension(9_500, elapsedMs = 0, sawProgress = true))
        assertEquals(9_500L, VlessScanBudget.deadlineAfterExtension(9_500, elapsedMs = 9_000, sawProgress = true))
    }

    @Test
    fun `an unextended step gets exactly its initial budget`() {
        for (declared in listOf(8_000L, 9_500L, 24_000L, 36_000L, 42_000L)) {
            assertEquals(
                "no progress means no extension for $declared",
                VlessScanBudget.initialBudgetMs(declared),
                VlessScanBudget.deadlineAfterExtension(declared, elapsedMs = 0, sawProgress = false)
            )
        }
    }

    @Test
    fun `the extension can never shorten a deadline`() {
        // A defensive property: every branch of deadlineAfterExtension must be >= the initial
        // budget, so a future edit cannot turn "extend" into "cut".
        for (declared in listOf(8_000L, 9_500L, 12_000L, 16_000L, 22_000L, 24_000L, 36_000L, 48_000L)) {
            for (elapsed in listOf(0L, 1_000L, 15_000L, 30_000L, 100_000L)) {
                val initial = VlessScanBudget.initialBudgetMs(declared)
                val deadline = VlessScanBudget.deadlineAfterExtension(declared, elapsed, sawProgress = true)
                assertTrue("deadline $deadline < initial $initial for declared $declared", deadline >= initial)
            }
        }
    }

    @Test
    fun `an exhausted step gains nothing from a late candidate sighting`() {
        // remaining <= 0: there is nothing to extend, and the old code would still have reset the
        // deadline to a fresh 18 s from now.
        assertEquals(24_000L, VlessScanBudget.deadlineAfterExtension(36_000, elapsedMs = 24_000, sawProgress = true))
        assertEquals(24_000L, VlessScanBudget.deadlineAfterExtension(36_000, elapsedMs = 40_000, sawProgress = true))
    }

    // ── defect 2: the cap truncated overlay bootstraps ─────────────────────

    @Test
    fun `the cap matches the dearest non-overlay bridge declaration`() {
        // aether_bridge_active declares 24 000 and is the dearest bridge step that can connect
        // without an overlay. The predecessor cap was 22 000, which cost it 2 s for no reason.
        assertEquals(24_000L, VlessScanBudget.CAP_MS)
        assertEquals(24_000L, VlessScanBudget.initialBudgetMs(24_000))
        assertEquals(24_000L, VlessScanBudget.initialBudgetMs(66_000))
    }

    @Test
    fun `a budget below the cap is granted in full`() {
        for (declared in listOf(8_000L, 9_500L, 16_000L, 17_000L, 18_000L, 20_000L, 22_000L)) {
            assertEquals(declared, VlessScanBudget.initialBudgetMs(declared))
        }
    }

    @Test
    fun `a zero or negative declaration grants no time rather than a negative deadline`() {
        assertEquals(0L, VlessScanBudget.initialBudgetMs(0))
        assertEquals(0L, VlessScanBudget.initialBudgetMs(-1))
    }

    // ── defect 3: overlay steps were attempted with no bootstrap ───────────

    @Test
    fun `a step needing an overlay bootstrap is not attempted by the scanner`() {
        // The scanner starts an Aether core and waits. It never spawns Geph5, Psiphon or Tor, so
        // these steps can only fail -- and each one cost a full cap first.
        for (protocol in listOf(AetherProtocol.GEPH_ONLY, AetherProtocol.PSIPHON_ONLY, AetherProtocol.TOR_ONLY)) {
            assertTrue("$protocol should require a bootstrap", VlessScanBudget.requiresOverlayBootstrap(protocol))
            assertFalse("$protocol must not be attempted", VlessScanBudget.shouldAttempt(protocol))
        }
    }

    @Test
    fun `a step that can connect on its own is still attempted`() {
        for (protocol in listOf(
            AetherProtocol.MASQUE_H2, AetherProtocol.MASQUE_H3, AetherProtocol.GOOL,
            AetherProtocol.GOOL_CLASSIC, AetherProtocol.MASQUE_IN_MASQUE, AetherProtocol.WIREGUARD
        )) {
            assertFalse("$protocol should not require a bootstrap", VlessScanBudget.requiresOverlayBootstrap(protocol))
            assertTrue("$protocol should be attempted", VlessScanBudget.shouldAttempt(protocol))
        }
    }

    @Test
    fun `the overlay set is the same one the rest of the tree uses`() {
        // Not a restatement of the list -- an assertion that this file did not create a second,
        // drifting copy of it. UsesStandaloneOverlay is the existing expression of the same
        // idea and is what the command builder branches on.
        for (protocol in AetherProtocol.entries) {
            assertEquals(
                "$protocol: VlessScanBudget and usesStandaloneOverlay disagree",
                protocol.usesStandaloneOverlay,
                VlessScanBudget.requiresOverlayBootstrap(protocol)
            )
        }
    }

    // ── the combination: what the scanner now spends ────────────────────────

    @Test
    fun `the scanner no longer spends time on steps that cannot connect`() {
        // Worst case before: each overlay step burned a full 22 000 ms cap and then failed.
        // Three of them cost 66 s of a scan that could never have succeeded. Now they cost zero,
        // because the step is never started -- not merely given less time.
        val overlay = listOf(AetherProtocol.GEPH_ONLY, AetherProtocol.PSIPHON_ONLY, AetherProtocol.TOR_ONLY)
        val attempted = overlay.filter { VlessScanBudget.shouldAttempt(it) }
        assertTrue("overlay steps must all be skipped, still attempting $attempted", attempted.isEmpty())
        assertEquals("the old cap, multiplied by the overlay steps that used to burn it", 66_000L, 22_000L * 3)
    }
}
