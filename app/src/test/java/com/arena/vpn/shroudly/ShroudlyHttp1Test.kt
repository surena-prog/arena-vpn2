package com.arena.vpn.shroudly

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * `ShroudlyHttp1` is the only HTTP/1.1 parser in the tree — it reads DoH responses and the
 * leak-tester's `/cdn-cgi/trace` answers — and it had no test. It is hand-written, which is
 * exactly the kind of code where the defects are invisible until a hostile server sends
 * something the author did not picture.
 *
 * Three of the cases below were **proven against the shipped code first** and only then fixed.
 * The measurements, before the fix:
 *
 * ```
 * Content-Length: 18446744073709551616   -> status=200 bodyLen=6   (read to EOF)
 * chunked + two trailers                 -> bodyLen=4  leftover=16 (trailers left in stream)
 * Content-Length: 2 then 6               -> bodyLen=6              (last one silently won)
 * ```
 *
 * Each of those is a defect in a parser that a censored network's middlebox, or a merely
 * broken DoH endpoint, can trigger. The `leftover` figures are the interesting ones: they are
 * bytes that stayed in the stream, which is harmless today only because all six call sites send
 * `Connection: close` and never read a second response from the same socket.
 */
class ShroudlyHttp1Test {

    private fun bytes(s: String) = s.toByteArray(Charsets.ISO_8859_1)

    private fun response(raw: String, maxBody: Int = 65535): ShroudlyHttp1.Response =
        ShroudlyHttp1.read(bytes(raw).inputStream(), maxBody)

    // ── framing: the cases that decide where one response ends ───────────────

    @Test
    fun `a Content-Length body is read exactly and nothing beyond it is consumed`() {
        val input = bytes("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nABC-DEF").inputStream()
        val r = ShroudlyHttp1.read(input)
        assertEquals(200, r.status)
        assertEquals("ABC", String(r.body, Charsets.ISO_8859_1))
        assertEquals("-DEF", String(input.readBytes(), Charsets.ISO_8859_1))
    }

    @Test
    fun `an unparseable Content-Length is a protocol error, not an absent header`() {
        // Measured before the fix: this returned status=200 with the whole remaining stream as
        // the body. On a `Connection: close` socket that means "read until the peer hangs up",
        // so a response could hold the caller until the socket timeout expired.
        try {
            response("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\nABCDEF")
            fail("an unparseable Content-Length must throw, not fall back to read-to-EOF")
        } catch (e: IOException) {
            assertTrue("message should name the offending value: ${e.message}", e.message!!.contains("Content-Length"))
        }
    }

    @Test
    fun `a Content-Length above the body cap is refused rather than truncated`() {
        try {
            response("HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n", maxBody = 1024)
            fail("oversized Content-Length must throw")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("Content-Length"))
        }
    }

    @Test
    fun `conflicting duplicate Content-Length headers are refused`() {
        // Measured before the fix: `bodyLen=6`, i.e. the *last* header silently won and the body
        // was framed by a value the peer sent second. Two different values is the classic
        // request-smuggling shape (RFC 9112 6.3) and there is no safe way to choose.
        try {
            response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 6\r\n\r\nABCDEF")
            fail("conflicting Content-Length must throw")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("Conflicting Content-Length"))
        }
    }

    @Test
    fun `identical duplicate Content-Length headers are accepted`() {
        // Duplicating the *same* value is legal and some servers do it; only a conflict is a
        // protocol error. Rejecting both would break innocuous responses.
        val r = response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nABC")
        assertEquals("ABC", String(r.body, Charsets.ISO_8859_1))
    }

    // ── chunked, including the trailer section ──────────────────────────────

    @Test
    fun `a chunked body is reassembled`() {
        val r = response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                "5\r\nHELLO\r\n6\r\n WORLD\r\n0\r\n\r\n"
        )
        assertEquals("HELLO WORLD", String(r.body, Charsets.ISO_8859_1))
    }

    @Test
    fun `chunk extensions are ignored`() {
        val r = response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;name=value\r\nHELLO\r\n0\r\n\r\n"
        )
        assertEquals("HELLO", String(r.body, Charsets.ISO_8859_1))
    }

    @Test
    fun `every trailer line is consumed, not just the first`() {
        // Measured before the fix: `leftover=16` -- the second trailer and the terminating blank
        // line stayed in the stream. One-line consumption is right only for a one-shot fetch.
        val input = bytes(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                "4\r\nBODY\r\n0\r\nTrailer-A: 1\r\nTrailer-B: 2\r\n\r\n"
        ).inputStream()
        val r = ShroudlyHttp1.read(input)
        assertEquals("BODY", String(r.body, Charsets.ISO_8859_1))
        assertEquals("trailers must not be left in the stream", 0, input.available())
    }

    @Test
    fun `a chunked body with no trailers is consumed cleanly`() {
        val input = bytes(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nBODY\r\n0\r\n\r\n"
        ).inputStream()
        ShroudlyHttp1.read(input)
        assertEquals(0, input.available())
    }

    @Test
    fun `Transfer-Encoding wins over Content-Length, which is what RFC 9112 requires`() {
        // Both present: TE must win. The response is suspect, but framing it by TE is the
        // mandated behaviour and the only safe reading of a chunked body.
        val r = response(
            "HTTP/1.1 200 OK\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n" +
                "4\r\nBODY\r\n0\r\n\r\n"
        )
        assertEquals("BODY", String(r.body, Charsets.ISO_8859_1))
    }

    @Test
    fun `a chunked body exceeding the cap is refused`() {
        try {
            response(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                    "5\r\nHELLO\r\n5\r\nWORLD\r\n0\r\n\r\n",
                maxBody = 6
            )
            fail("oversized chunked body must throw")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("too large"))
        }
    }

    @Test
    fun `a malformed chunk header is refused`() {
        try {
            response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nBODY\r\n0\r\n\r\n")
            fail("a non-hex chunk size must throw")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("chunk header"))
        }
    }

    // ── the parts that were already correct, pinned so they stay correct ────

    @Test
    fun `header names are lowercased and values trimmed`() {
        val r = response("HTTP/1.1 204 No Content\r\nContent-Type:   text/plain  \r\nContent-Length: 0\r\n\r\n")
        assertEquals("text/plain", r.headers["content-type"])
        assertEquals("0", r.headers["content-length"])
    }

    @Test
    fun `a header line without a colon is ignored rather than fatal`() {
        val r = response("HTTP/1.1 200 OK\r\nnonsense\r\nContent-Length: 2\r\n\r\nOK")
        assertEquals("OK", String(r.body, Charsets.ISO_8859_1))
    }

    @Test
    fun `LF-only line endings are accepted`() {
        // readLine tolerates a bare \n, which matters when a middlebox rewrites CRLF.
        val r = response("HTTP/1.1 200 OK\nContent-Length: 2\n\nOK")
        assertEquals("OK", String(r.body, Charsets.ISO_8859_1))
    }

    @Test
    fun `an empty stream and a bad status line are both refused`() {
        try { response(""); fail("empty response must throw") } catch (_: IOException) {}
        try { response("GARBAGE\r\n\r\n"); fail("bad status line must throw") } catch (_: IOException) {}
        try { response("HTTP/2 200\r\n\r\n"); fail("HTTP/2 must not parse as HTTP/1") } catch (_: IOException) {}
    }

    @Test
    fun `an over-long header line is refused instead of growing without bound`() {
        val huge = "X-Pad: " + "a".repeat(9000)
        try {
            response("HTTP/1.1 200 OK\r\n$huge\r\nContent-Length: 0\r\n\r\n")
            fail("a header line past the cap must throw")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("too long"))
        }
    }
}
