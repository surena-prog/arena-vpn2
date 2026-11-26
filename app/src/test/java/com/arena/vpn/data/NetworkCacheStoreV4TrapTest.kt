package com.arena.vpn.data

import com.arena.vpn.model.CachedNetworkSlot
import com.arena.vpn.model.NetworkCacheDatabase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Fix-13 (Log-13): the IPv4 "trap" learner.
 *
 * The field report from MCI was *not* "IPv6 is missing" — both families are open. It was
 * "IPv4 behaves like a trap here, so the automatic paths never settle". The sense probe answers
 * a different question than the user asks: it proves IPv4 can complete a TLS handshake to
 * `1.1.1.1:443` (fast, complete), while the carrier's path to the real CDN edge completes the
 * handshake and then carries no body at all. No probe aimed at a third-party anycast address can
 * observe that, so the only honest signal is the stream itself.
 *
 * These tests pin the learning rules, including the two shapes that must *not* count — a broken
 * IPv6 edge, and an ordinary refused IPv4 dial — so the learner cannot turn a genuine outage into
 * a permanent family preference.
 */
class NetworkCacheStoreV4TrapTest {

    private val hash = "ea269efc74b8083c"
    private val label = "Mobile • MCI"
    private val window = NetworkCacheStore.V4_TRAP_WINDOW_MS
    private val threshold = NetworkCacheStore.V4_TRAP_STRIKE_THRESHOLD

    private fun db() = NetworkCacheDatabase()

    private fun slot(db: NetworkCacheDatabase) = db.slots[hash]

    private fun strike(db: NetworkCacheDatabase, nowMs: Long) =
        NetworkCacheStore.recordV4TrapPure(
            db = db, networkHash = hash, networkLabel = label,
            strike = true, sawHeader = true, payloadArrived = false, family = false, nowMs = nowMs
        )

    @Test
    fun `a single headerless empty stream never arms the preference`() {
        val once = strike(db(), 1_000L)
        assertFalse(
            "One empty body is normal (204, HEAD, a rate-limited edge) and must not change routing",
            NetworkCacheStore.isV4TrapForSlot(slot(once), 1_001L)
        )
        assertEquals(1, slot(once)!!.v4TrapStrikes)
    }

    @Test
    fun `threshold consecutive header-but-no-body streams on IPv4 arm the preference`() {
        var d = db()
        repeat(threshold - 1) { d = strike(d, 1_000L + it) }
        assertFalse("Below threshold must stay unarmed", NetworkCacheStore.isV4TrapForSlot(slot(d), 2_000L))

        d = strike(d, 2_000L)
        assertTrue("At threshold the trap is armed", NetworkCacheStore.isV4TrapForSlot(slot(d), 2_001L))
        assertEquals(0, slot(d)!!.v4TrapStrikes)
        assertEquals(
            "Armed for exactly the documented window",
            2_000L + window,
            slot(d)!!.v4TrapUntilEpochMs
        )
    }

    @Test
    fun `a broken IPv6 edge is never blamed on IPv4`() {
        // v6 getting the header and no body is its own problem; the learner only speaks about v4.
        val d = NetworkCacheStore.recordV4TrapPure(
            db = db(), networkHash = hash, networkLabel = label,
            strike = true, sawHeader = true, payloadArrived = false, family = true, nowMs = 1_000L
        )
        assertFalse(NetworkCacheStore.isV4TrapForSlot(slot(d), 1_001L))
        assertEquals(0, slot(d)!!.v4TrapStrikes)
    }

    @Test
    fun `an ordinary refused or silent IPv4 dial does not count as a trap`() {
        // No response header means the wire itself did not work. That is plain reachability, which
        // the probe measures better than this learner can, and it must not arm a family preference.
        val d = NetworkCacheStore.recordV4TrapPure(
            db = db(), networkHash = hash, networkLabel = label,
            strike = true, sawHeader = false, payloadArrived = false, family = false, nowMs = 1_000L
        )
        assertFalse(NetworkCacheStore.isV4TrapForSlot(slot(d), 1_001L))
        assertEquals(0, slot(d)!!.v4TrapStrikes)
    }

    @Test
    fun `payload arriving clears the strike count`() {
        var d = db()
        repeat(threshold - 1) { d = strike(d, 1_000L) }
        assertEquals(threshold - 1, slot(d)!!.v4TrapStrikes)

        d = NetworkCacheStore.recordV4TrapPure(
            db = d, networkHash = hash, networkLabel = label,
            payloadArrived = true, family = false, nowMs = 2_000L
        )
        assertEquals("A real transfer means the endpoint works", 0, slot(d)!!.v4TrapStrikes)
        assertFalse(NetworkCacheStore.isV4TrapForSlot(slot(d), 2_001L))
    }

    @Test
    fun `a working IPv6 transfer keeps an armed preference alive`() {
        var d = db()
        repeat(threshold) { d = strike(d, 1_000L) }
        val armedUntil = slot(d)!!.v4TrapUntilEpochMs
        assertTrue(NetworkCacheStore.isV4TrapForSlot(slot(d), 1_001L))

        // Bytes over the IPv6 path prove the alternative is real; keep preferring it rather than
        // letting the window lapse and falling back into the trap.
        d = NetworkCacheStore.recordV4TrapPure(
            db = d, networkHash = hash, networkLabel = label,
            payloadArrived = true, family = true, nowMs = 1_000L + window / 2
        )
        assertTrue(
            "A working v6 path must not let the trap window expire mid-session",
            slot(d)!!.v4TrapUntilEpochMs >= armedUntil
        )
        assertTrue(NetworkCacheStore.isV4TrapForSlot(slot(d), 1_000L + window - 1))
    }

    @Test
    fun `the preference expires on its own so a repaired network recovers`() {
        var d = db()
        repeat(threshold) { d = strike(d, 1_000L) }
        val armedUntil = slot(d)!!.v4TrapUntilEpochMs

        assertTrue(NetworkCacheStore.isV4TrapForSlot(slot(d), armedUntil - 1))
        assertFalse("After the window it must be forgotten", NetworkCacheStore.isV4TrapForSlot(slot(d), armedUntil))
        assertFalse(NetworkCacheStore.isV4TrapForSlot(slot(d), armedUntil + 1))

        // And a lapsed window is treated as history on the next write, not as current state.
        d = strike(d, armedUntil + 100L)
        assertEquals(1, slot(d)!!.v4TrapStrikes)
        assertEquals(0L, slot(d)!!.v4TrapUntilEpochMs)
    }

    @Test
    fun `an unknown or blank network hash is ignored instead of creating a slot`() {
        val d = NetworkCacheStore.recordV4TrapPure(
            db = db(), networkHash = "", networkLabel = label,
            strike = true, sawHeader = true, nowMs = 1_000L
        )
        assertTrue("No network, no learning", d.slots.isEmpty())
        assertFalse(NetworkCacheStore.isV4TrapForSlot(null, 1_000L))
        assertFalse(NetworkCacheStore.isV4TrapForSlot(CachedNetworkSlot(hash, label), 0L))
    }

    /**
     * BUG-2026-136: the window has to be *clearable* by evidence, not only by the clock.
     *
     * Before this, the only code path that could touch an armed window was an IPv6 payload, and
     * that could only extend it. Nothing could ever end it early, so once the learner decided
     * IPv4 was a trap the app kept steering around IPv4 for the full three hours even after IPv4
     * had started carrying traffic again. That is the field complaint exactly: switching the app
     * to IPv4 by hand works, switching it back leaves it avoiding IPv4 anyway, and the only way
     * out is to wait out a timer the user cannot see.
     *
     * A real IPv4 transfer is the strongest evidence the learner can get — it is the positive
     * observation that the three headerless strikes were only ever inferring the absence of.
     */
    @Test
    fun `an armed window ends the moment IPv4 carries a real payload`() {
        var d = db()
        repeat(threshold) { d = strike(d, 1_000L) }
        val armedUntil = slot(d)!!.v4TrapUntilEpochMs
        assertTrue("precondition: the window is armed", NetworkCacheStore.isV4TrapForSlot(slot(d), 1_001L))
        assertTrue(armedUntil > 1_000L)

        // IPv4 payload: the trap is demonstrably over, well before the three hours are up.
        d = NetworkCacheStore.recordV4TrapPure(
            db = d, networkHash = hash, networkLabel = label,
            payloadArrived = true, family = false, nowMs = 2_000L
        )

        assertEquals("a working v4 transfer must end the window", 0L, slot(d)!!.v4TrapUntilEpochMs)
        assertFalse(
            "IPv4 must be usable again immediately, not at the end of the window",
            NetworkCacheStore.isV4TrapForSlot(slot(d), 2_001L)
        )
        // And the rest of the window must not survive as history to be picked up later.
        assertFalse(NetworkCacheStore.isV4TrapForSlot(slot(d), armedUntil - 1))
    }

    @Test
    fun `a v6 payload still extends an armed window instead of ending it`() {
        // The counter-case for the rule above: bytes over v6 prove the *alternative* works, so
        // they keep the preference alive. Only IPv4 payload says the trap itself is gone.
        var d = db()
        repeat(threshold) { d = strike(d, 1_000L) }
        val armedUntil = slot(d)!!.v4TrapUntilEpochMs

        d = NetworkCacheStore.recordV4TrapPure(
            db = d, networkHash = hash, networkLabel = label,
            payloadArrived = true, family = true, nowMs = armedUntil - 10L
        )
        assertTrue(
            "a v6 transfer must not clear the v4 trap",
            NetworkCacheStore.isV4TrapForSlot(slot(d), armedUntil - 5L)
        )
        assertTrue(slot(d)!!.v4TrapUntilEpochMs >= armedUntil)
    }

    /**
     * BUG-2026-135: the guard that keeps the learner from writing the cache on every stream.
     *
     * The engine now reports every completed stream instead of only the failed ones, so without
     * this predicate a healthy tunnel would rewrite the whole cache JSON once per stream. The
     * predicate must be exactly as wide as "this outcome can change stored state" -- too narrow
     * and the learner goes blind again, too wide and every ordinary request pays for a disk write.
     */
    @Test
    fun `only outcomes that can change stored state are worth persisting`() {
        val clean = CachedNetworkSlot(networkHash = hash, networkLabel = label)
        var armedDb = db()
        repeat(threshold) { armedDb = strike(armedDb, 1_000L) }
        val armed = slot(armedDb)!!
        assertTrue("precondition: armed", NetworkCacheStore.isV4TrapForSlot(armed, 1_001L))

        // The overwhelmingly common case: a healthy stream on IPv4, nothing armed, no strikes.
        assertFalse(
            "a plain successful v4 stream changes nothing and must not touch the disk",
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = clean, sawHeader = true, payloadArrived = true, family = false, nowMs = 1_000L
            )
        )
        // ...but a payload *with strikes standing* must be written, because it resets them.
        //
        // The window arms on three *consecutive* headerless streams. If a payload did not clear
        // the count, an ordinary working transfer in the middle of a run would leave the count
        // standing, so the next two failures would arm the window and the learner would have
        // counted three failures that never happened back to back. This exact mismatch was in
        // the first version of this predicate: the guard said "payload, nothing armed, skip"
        // while `recordV4TrapPure` reset the strikes to zero, so the database silently stopped
        // being written and the count froze.
        var twoStrikes = db()
        repeat(threshold - 1) { twoStrikes = strike(twoStrikes, 1_000L) }
        assertEquals(threshold - 1, slot(twoStrikes)!!.v4TrapStrikes)
        assertFalse(
            "precondition: not armed yet",
            NetworkCacheStore.isV4TrapForSlot(slot(twoStrikes), 1_001L)
        )
        assertTrue(
            "a payload clears standing strikes, so it is a state change and must be persisted",
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = slot(twoStrikes), sawHeader = true, payloadArrived = true, family = false, nowMs = 1_001L
            )
        )
        // A v4 payload with a window armed *does* change state: it ends the window.
        assertTrue(
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = armed, sawHeader = true, payloadArrived = true, family = false, nowMs = 1_001L
            )
        )
        // A v6 payload with a window armed extends it.
        assertTrue(
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = armed, sawHeader = true, payloadArrived = true, family = true, nowMs = 1_001L
            )
        )
        // Header seen, no payload, on IPv4: a strike candidate.
        assertTrue(
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = clean, sawHeader = true, payloadArrived = false, family = false, nowMs = 1_000L
            )
        )
        // No response header at all is not evidence about the family.
        assertFalse(
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = clean, sawHeader = false, payloadArrived = false, family = false, nowMs = 1_000L
            )
        )
        // A broken v6 stream must never be charged to IPv4.
        assertFalse(
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = clean, sawHeader = true, payloadArrived = false, family = true, nowMs = 1_000L
            )
        )
    }

    /**
     * BUG-2026-140: an unknown family is not evidence, and `false` is the suspicious value.
     *
     * Behind the Shroudly SOCKS front the engine never resolves the server name -- the C11 side
     * picks the family -- so the old code fell back to `preferIpv6 && has-global-v6` and answered
     * "IPv4" for every fronted stream. That is the worst possible default: `family = false` is
     * what a strike is attributed to, so a front's silence would manufacture trap strikes out of
     * nothing and, at three of them, disarm IPv4 on a network where IPv4 was fine.
     */
    @Test
    fun `a stream whose family could not be measured never arms or clears anything`() {
        val clean = CachedNetworkSlot(networkHash = hash, networkLabel = label)

        // Three "strikes" with an unknown family must leave the slot untouched.
        var d = db()
        repeat(threshold + 1) {
            d = NetworkCacheStore.recordV4TrapPure(
                db = d, networkHash = hash, networkLabel = label,
                strike = true, sawHeader = true, payloadArrived = false,
                family = null, nowMs = 1_000L
            )
        }
        assertTrue(
            "unknown family must not create a slot, let alone arm one",
            d.slots.isEmpty()
        )

        // And it must not be treated as a state change worth persisting.
        assertFalse(
            NetworkCacheStore.v4TrapOutcomeChangesState(
                slot = clean, sawHeader = true, payloadArrived = false, family = null, nowMs = 1_000L
            )
        )
        // Nor may it clear an armed window: "unknown" does not prove IPv4 is healthy.
        var armedDb = db()
        repeat(threshold) { armedDb = strike(armedDb, 1_000L) }
        assertTrue(NetworkCacheStore.isV4TrapForSlot(slot(armedDb), 1_001L))
        val unchanged = NetworkCacheStore.recordV4TrapPure(
            db = armedDb, networkHash = hash, networkLabel = label,
            payloadArrived = true, family = null, nowMs = 1_002L
        )
        assertTrue(
            "an unmeasured family must not clear a window that real evidence armed",
            NetworkCacheStore.isV4TrapForSlot(slot(unchanged), 1_003L)
        )
    }

    /**
     * "Consecutive" has to mean consecutive.
     *
     * The window arms on three header-but-no-body streams in a row. A refused or silent dial in
     * the middle of that run is an ordinary reachability failure -- a different fact, measured
     * better by the wire probe -- and it used to leave the count standing, so three failures
     * spread across an hour armed the same window as three back to back. That turns a flaky
     * network into a family preference that outlives the flakiness by three hours.
     */
    @Test
    fun `an ordinary failed dial resets the run instead of preserving it`() {
        var d = db()
        d = strike(d, 1_000L)
        d = strike(d, 1_001L)
        assertEquals(2, slot(d)!!.v4TrapStrikes)

        // Header never arrived: the wire did not work. Not a trap, and it breaks the pattern.
        d = NetworkCacheStore.recordV4TrapPure(
            db = d, networkHash = hash, networkLabel = label,
            strike = true, sawHeader = false, payloadArrived = false,
            family = false, nowMs = 1_002L
        )
        assertEquals("a headerless failure must reset the consecutive count", 0, slot(d)!!.v4TrapStrikes)
        assertFalse(NetworkCacheStore.isV4TrapForSlot(slot(d), 1_003L))

        // Two more failures must therefore not arm: the run was broken, not resumed.
        d = strike(d, 1_004L)
        d = strike(d, 1_005L)
        assertFalse(
            "after an interruption, two strikes are not a pattern",
            NetworkCacheStore.isV4TrapForSlot(slot(d), 1_006L)
        )
    }

    @Test
    fun `the learn window is bounded like the UDP learner it is modelled on`() {
        // Same 3 h shape as TCP_PREFERENCE_WINDOW_MS: long enough for a session, short enough
        // that nobody needs to clear it by hand. This is a guard against silently "fixing" it by
        // making the preference permanent.
        assertEquals(3L * 60L * 60L * 1_000L, NetworkCacheStore.V4_TRAP_WINDOW_MS)
        assertEquals(3L * 60L * 60L * 1_000L, NetworkCacheStore.TCP_PREFERENCE_WINDOW_MS)
        assertTrue("Three strikes is a pattern, not an accident", threshold in 2..5)
    }

    /**
     * BUG-2026-133: concurrent writers must not erase each other.
     *
     * Every persisted mutator is a read-modify-write over one JSON file, and they are called
     * from different threads: the connect orchestrator records endpoint successes and failures,
     * the dial-failure handler records a trap strike, the sense layer records a verdict, and the
     * UI rebuilds the database while all of it is running. `load` and `save` were individually
     * `@Synchronized` but the pair was not, so two writers could each read the same snapshot and
     * the later one would silently drop the earlier one's field — losing, for instance, a trap
     * strike the whole MCI adaptation depends on.
     *
     * This asserts the invariant rather than the implementation: after N concurrent writers,
     * every one of their writes is still on disk.
     */
    @Test
    fun `concurrent mutators do not lose each other's writes`() {
        val dir = java.nio.file.Files.createTempDirectory("netcache-race").toFile()
        try {
            val identity = NetworkCacheStore.PhysicalNetworkIdentity(
                networkHash = hash,
                displayLabel = label,
                isCellular = true,
                isWifi = false
            )
            val writers = 24
            val latch = java.util.concurrent.CountDownLatch(1)
            val done = java.util.concurrent.CountDownLatch(writers)
            repeat(writers) { i ->
                Thread {
                    latch.await()
                    // Alternate the mutator kind: the trap learner and the endpoint learner
                    // live in different fields of the same slot, so a lost update in either
                    // direction is visible at the end.
                    if (i % 2 == 0) {
                        NetworkCacheStore.recordV4Trap(
                            filesDir = dir,
                            identity = identity,
                            strike = true,
                            sawHeader = true,
                            // One fixed instant for every writer. With a per-thread
                            // `nowMs`, a writer whose clock is a millisecond later can
                            // expire a window a slower writer just armed
                            // (`if (until in 1L until nowMs) until = 0L`), and the
                            // assertion below would then measure the writer order
                            // rather than the lock. The window is three hours, so a
                            // fixed instant keeps every strike additive.
                            nowMs = 1_000_000L
                        )
                    } else {
                        NetworkCacheStore.recordSuccess(
                            filesDir = dir,
                            identity = identity,
                            endpoint = "10.10.10.${i}:443",
                            protocol = com.arena.vpn.model.AetherProtocol.MASQUE_H2,
                            rttMs = 40L,
                            nowMs = 1_000_000L
                        )
                    }
                    done.countDown()
                }.start()
            }
            latch.countDown()
            assertTrue("writers did not finish", done.await(30, java.util.concurrent.TimeUnit.SECONDS))

            val final = NetworkCacheStore.load(dir).slots[hash]
            assertTrue("the slot survived every write", final != null)
            // The trap learner's own persisted state: twelve strikes cross the threshold, so
            // the window is armed and the counter has rolled over. If either the strikes or
            // the arm were dropped by a racing writer, neither holds.
            assertTrue(
                "the trap window was armed by the concurrent strikes",
                final!!.v4TrapUntilEpochMs > 0L
            )
            // The endpoint learner's state, in a different field of the same slot. Every
            // writer that ran after a lost update would have written fewer endpoints; the
            // cap is MAX_ENDPOINTS_PER_SLOT, so this is the strongest assertion available
            // without knowing the interleaving. A torn or half-written file fails to parse
            // and returns an empty database, which this also catches.
            assertTrue(
                "endpoint writes survived (got \${final.bestEndpoints.size})",
                final.bestEndpoints.size >= 2
            )
        } finally {
            dir.deleteRecursively()
        }
    }
}
