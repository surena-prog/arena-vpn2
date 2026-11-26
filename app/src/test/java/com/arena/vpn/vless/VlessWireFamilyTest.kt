package com.arena.vpn.vless

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Fix-26: a name must never be read as "IPv4".
 *
 * `literalFamilyIsIpv6` exists because the IPv4-trap learner (Fix-13) asked
 *
 *     VlessWire.isIpLiteral(host) && !VlessWire.isIpv4Literal(host)
 *
 * which is `false` for *every domain* — the common case for a VLESS server. So a
 * v6-only CDN reached through a name was recorded as a v4 stream, and a silent
 * drop over v6 could arm "IPv4 is a trap here" while IPv4 was fine.
 *
 * The fix is to make "I don't know" a distinct answer (`null`) instead of letting
 * it collapse into `false` ("IPv4"). These assertions pin that, and pin the
 * literal cases so the change cannot alter them.
 */
class VlessWireFamilyTest {

    @Test
    fun `ipv4 literals are ipv4`() {
        assertEquals(false, VlessWire.literalFamilyIsIpv6("1.1.1.1"))
        assertEquals(false, VlessWire.literalFamilyIsIpv6("104.18.2.161"))
        assertEquals(false, VlessWire.literalFamilyIsIpv6("8.8.8.8"))
    }

    @Test
    fun `ipv6 literals are ipv6`() {
        assertEquals(true, VlessWire.literalFamilyIsIpv6("2606:4700:4700::1111"))
        assertEquals(true, VlessWire.literalFamilyIsIpv6("2001:4860:4860::8888"))
        assertEquals(true, VlessWire.literalFamilyIsIpv6("::1"))
    }

    @Test
    fun `bracketed ipv6 literals are ipv6`() {
        // A URL-style host keeps its brackets in some paths; the answer must not
        // depend on who stripped them.
        assertEquals(true, VlessWire.literalFamilyIsIpv6("[2606:4700:4700::1111]"))
        assertEquals(true, VlessWire.literalFamilyIsIpv6("[::1]"))
        assertEquals(true, VlessWire.literalFamilyIsIpv6(" [2001:db8::1] "))
    }

    @Test
    fun `a name is unknown, not ipv4`() {
        // This is the regression. Before Fix-26 every one of these came back as
        // "not IPv6", i.e. IPv4, for a server that may well be v6-only.
        assertNull(VlessWire.literalFamilyIsIpv6("v6.example.com"))
        assertNull(VlessWire.literalFamilyIsIpv6("cdn.example.com"))
        assertNull(VlessWire.literalFamilyIsIpv6("edge"))
        assertNull(VlessWire.literalFamilyIsIpv6(""))
    }

    @Test
    fun `an out of range dotted quad is a name, not ipv4`() {
        // isIpv4Literal validates 0..255 per octet, so this is not an address; it
        // must fall through to unknown rather than being mistaken for one.
        assertNull(VlessWire.literalFamilyIsIpv6("999.1.1.1"))
        assertNull(VlessWire.literalFamilyIsIpv6("1.2.3"))
    }

    @Test
    fun `the old predicate and the new one agree on literals`() {
        // The learner's previous expression, kept here so the difference is only
        // ever the name case: for any literal, old and new must match.
        val literals = listOf(
            "1.1.1.1", "104.18.2.161", "2606:4700:4700::1111", "::1", "[::1]"
        )
        for (h in literals) {
            val old = VlessWire.isIpLiteral(h) && !VlessWire.isIpv4Literal(h)
            assertEquals("literal '$h'", old, VlessWire.literalFamilyIsIpv6(h))
        }
    }
}
