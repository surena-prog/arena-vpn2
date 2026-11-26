package com.arena.vpn.shroudly

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `DohRouteCandidate` is the record that decides how a DoH endpoint is addressed and how a
 * failing one recovers. It had no test, and two of its fields are load-bearing in a way that is
 * easy to break silently:
 *
 *  - `isV6` is `ip.contains(':')`, which brackets the address into a URL host. An IPv4 address
 *    carrying a port would therefore be bracketed into `[1.1.1.1:443]`, a URL that is not an
 *    address at all. Nothing prevented that, so the constructor now asserts it.
 *  - `recordFailure`'s backoff has to stay bounded. An unbounded shift would mean a route that
 *    never comes back, which on a censored network is a permanently dead DNS path.
 *
 * The backoff numbers are pinned as a table rather than recomputed, because the property that
 * matters is "the sequence is what was intended", not "the formula matches itself".
 */
class DohRouteCandidateTest {

    private fun route(ip: String = "1.1.1.1", sni: String? = null) =
        DohRouteCandidate("t", "test", ip, listOf("example.com"), sni)

    // ── addressing ──────────────────────────────────────────────────────────

    @Test
    fun `an IPv4 route is not bracketed`() {
        val r = route("1.1.1.1")
        assertFalse(r.isV6)
        assertEquals("1.1.1.1", r.urlHost)
    }

    @Test
    fun `an IPv6 route is bracketed, because a URL host must be`() {
        val r = route("2606:4700:4700::1111")
        assertTrue(r.isV6)
        assertEquals("[2606:4700:4700::1111]", r.urlHost)
    }

    @Test
    fun `the unspecified and loopback IPv6 addresses are handled`() {
        assertEquals("[::1]", route("::1").urlHost)
        assertEquals("[::]", route("::").urlHost)
    }

    @Test
    fun `a host-colon-port is refused, because isV6 would bracket it into nonsense`() {
        // The whole reason for the contract: `contains(':')` cannot tell "1.1.1.1:443" from an
        // IPv6 literal, and the resulting urlHost would be "[1.1.1.1:443]".
        for (bad in listOf("1.1.1.1:443", "8.8.8.8:53", "")) {
            try {
                route(bad)
                throw AssertionError("expected '$bad' to be rejected")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun `every shipped default route is a bare literal`() {
        // The contract above is only worth having if the real table satisfies it; if this ever
        // fails, a default route would crash the DNS stack at construction time.
        val routes = MultiRaceDohForwarder.defaultRoutes()
        assertTrue("expected default routes to exist", routes.isNotEmpty())
        for (r in routes) {
            assertTrue("route ${r.id} has a blank ip", r.ip.isNotBlank())
            // Re-constructing proves the init block accepts it.
            DohRouteCandidate(r.id, r.op, r.ip, r.certNames, r.sni)
        }
    }

    @Test
    fun `viaEngine distinguishes an engine-fronted route from a direct one`() {
        assertFalse(route(sni = null).viaEngine)
        assertTrue(route(sni = "one.one.one.one").viaEngine)
    }

    // ── failure recovery ───────────────────────────────────────────────────

    @Test
    fun `the backoff sequence grows then flattens at the ceiling`() {
        val r = route()
        val seen = mutableListOf<Long>()
        var now = 0L
        repeat(8) {
            r.recordFailure(now)
            seen += r.restUntilMs - now
            now = r.restUntilMs
        }
        // 2s, 4s, 8s, 16s, 32s, then capped at 45s -- never 5 minutes, so a cellular handover
        // heals at once instead of parking the route.
        assertEquals(listOf(2_000L, 4_000L, 8_000L, 16_000L, 32_000L, 45_000L, 45_000L, 45_000L), seen)
    }

    @Test
    fun `the backoff never exceeds the documented ceiling`() {
        val r = route()
        var now = 0L
        repeat(100) {
            r.recordFailure(now)
            assertTrue("backoff exceeded 45s", r.restUntilMs - now <= 45_000L)
            now = r.restUntilMs
        }
    }

    @Test
    fun `a failure count starts at one, so the negative-shift case is unreachable`() {
        val r = route()
        assertEquals(0, r.fails)
        r.recordFailure(0L)
        assertEquals(1, r.fails)
        // `2000 shl (fails - 1)` with fails == 1 is `2000 shl 0`, not `shl -1`.
        assertEquals(2_000L, r.restUntilMs)
    }

    @Test
    fun `success clears the failure state and the rest window`() {
        val r = route()
        r.recordFailure(1_000L)
        r.recordFailure(2_000L)
        assertTrue(r.fails > 0)
        r.recordSuccess(50L)
        assertEquals(0, r.fails)
        assertEquals(0L, r.restUntilMs)
    }

    @Test
    fun `the success EWMA weights the newest sample at three tenths`() {
        val r = route()
        assertEquals(0L, r.ewmaMs)
        r.recordSuccess(100L)   // first sample seeds directly
        assertEquals(100L, r.ewmaMs)
        r.recordSuccess(200L)   // (100*7 + 200*3) / 10 = 130
        assertEquals(130L, r.ewmaMs)
        r.recordSuccess(200L)   // (130*7 + 200*3) / 10 = 151
        assertEquals(151L, r.ewmaMs)
    }

    @Test
    fun `a network change resets the failure state and the EWMA is kept`() {
        // `resetForNetwork` clears what is network-specific. The EWMA is deliberately not
        // cleared here: it is a property of the route's distance, not of this Wi-Fi.
        val r = route()
        r.recordFailure(1_000L)
        r.recordSuccess(80L)
        val ewmaBefore = r.ewmaMs
        r.recordFailure(2_000L)
        r.resetForNetwork()
        assertEquals(0, r.fails)
        assertEquals(0L, r.restUntilMs)
        assertEquals(ewmaBefore, r.ewmaMs)
    }

    // ── the shipped table ──────────────────────────────────────────────────

    @Test
    fun `the two base operators each have an IPv4 and an IPv6 route`() {
        // These are the routes a plain network dials first. `google` and `quad9` both carry an
        // IPv4 and an IPv6 literal, so neither family can strand the operator outright.
        val routes = MultiRaceDohForwarder.defaultRoutes()
        for (op in listOf("cloudflare", "google", "quad9")) {
            val forOp = routes.filter { it.op == op }
            assertTrue("$op has no IPv4 route", forOp.any { !it.isV6 })
            assertTrue("$op has no IPv6 route", forOp.any { it.isV6 })
        }
    }

    @Test
    fun `the engine-fronted routes are not all IPv6, because IPv6 is the family that fails`() {
        // A finding, pinned so it cannot get worse silently: `cloudflare-front` has three IPv4
        // candidates and one IPv6, but `google-front` has exactly one candidate and it is IPv6.
        // On a network without usable IPv6 (CGNAT, which is the common case on Iranian mobile)
        // the Google front route cannot be dialled at all, so a DoH race that loses Cloudflare
        // has one fewer engine-fronted option than the table implies. This asserts the table
        // still offers *some* IPv4 engine-fronted route, not that every operator has one.
        val front = MultiRaceDohForwarder.defaultRoutes().filter { it.op.endsWith("-front") }
        assertTrue("expected engine-fronted routes", front.isNotEmpty())
        assertTrue(
            "no engine-fronted route has an IPv4 address, so an IPv4-only network has none",
            front.any { !it.isV6 }
        )
    }

    @Test
    fun `every route carries cert names, or every certificate would be rejected`() {
        for (r in MultiRaceDohForwarder.defaultRoutes()) {
            assertTrue("route ${r.id} has no cert names", r.certNames.isNotEmpty())
        }
    }

    @Test
    fun `route ids are unique, because they are used to key the report`() {
        val ids = MultiRaceDohForwarder.defaultRoutes().map { it.id }
        assertEquals(ids.size, ids.toSet().size)
    }
}
