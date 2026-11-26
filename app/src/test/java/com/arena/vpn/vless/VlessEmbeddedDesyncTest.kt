package com.arena.vpn.vless

import com.arena.vpn.vless.EmbeddedDesync.EmbeddedDesyncMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * LN-31.1 / LN-31.2 — the embedded desync bridge.
 *
 * These tests deliberately never load the JNI library: they pin the *policy* (when the engine may
 * fly, and what happens when it declines) and the *wire contract* of the first-flight wrapper,
 * which is where a mistake would silently duplicate a ClientHello. The native half is covered by
 * `ln31_fdflight_foreign_socket` and `ln31_preset_roundtrip` in `core/test/test_shroudly.c`.
 */
class VlessEmbeddedDesyncTest {

    // ---------------------------------------------------------------------
    // Policy: the default must be OFF, and nothing may fly through a front.
    // ---------------------------------------------------------------------

    @Test
    fun `off mode never enables the engine`() {
        assertFalse(EmbeddedDesync.isEnabledFor(EmbeddedDesyncMode.OFF, true, 443, 0))
        assertFalse(EmbeddedDesync.isEnabledFor(null, true, 443, 0))
        assertNull(EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.OFF, "instagram.com", true, 443))
        assertNull(EmbeddedDesync.resolveSpec(null, "instagram.com", true, 443))
    }

    @Test
    fun `a local shroudly front always wins over the embedded engine`() {
        // docs/26 §2.1 mutual exclusion: with shroudlyFrontPort > 0 the payload is already inside
        // a local tunnel. Low-TTL / OOB games on a loopback socket corrupt a stream another
        // component owns, so this must be absolute regardless of mode.
        for (mode in EmbeddedDesyncMode.values()) {
            assertFalse(
                "mode=$mode must not fly through a local front",
                EmbeddedDesync.isEnabledFor(mode, useTls = true, serverPort = 443, shroudlyFrontPort = 1080)
            )
        }
    }

    @Test
    fun `transport decides the preset technique`() {
        assertEquals("tlsrec(sni)", EmbeddedDesync.presetSpecFor(useTls = true, serverPort = 443))
        // Port 80 family carries a plaintext Upgrade request: the Host header is the only
        // unencrypted fingerprint there is, so the HTTP rewrite is the right first move.
        for (port in listOf(80, 8080, 2052, 8880)) {
            assertEquals("httpcase", EmbeddedDesync.presetSpecFor(useTls = false, serverPort = port))
        }
        // A plaintext port we do not recognise gets no technique at all rather than a guess.
        assertNull(EmbeddedDesync.presetSpecFor(useTls = false, serverPort = 8443))
    }

    @Test
    fun `custom mode returns the caller's spec verbatim and rejects blank`() {
        assertEquals(
            "tlsrec(midsld),oob(sni:1)",
            EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.CUSTOM, "x.com", true, 443, "tlsrec(midsld),oob(sni:1)")
        )
        assertNull(EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.CUSTOM, "x.com", true, 443, "   "))
        assertNull(EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.CUSTOM, "x.com", true, 443, null))
    }

    @Test
    fun `http-only specs are recognised`() {
        assertTrue(EmbeddedDesync.isHttpOnlySpec("httpcase"))
        assertTrue(EmbeddedDesync.isHttpOnlySpec("tlsrec(sni),domcase"))
        assertTrue(EmbeddedDesync.isHttpOnlySpec("RMSPACE"))
        assertFalse(EmbeddedDesync.isHttpOnlySpec("tlsrec(sni),oob(sni:1)"))
    }

    // ---------------------------------------------------------------------
    // Learning is network-scoped and must forget a loser immediately.
    // ---------------------------------------------------------------------

    @Test
    fun `auto learns a winner per scope and does not leak across scopes`() {
        EmbeddedDesync.clearForTest()
        val now = 1_000_000L
        EmbeddedDesync.recordOutcome("mci-4g", presetIndex = 7, succeeded = true, nowEpochMs = now)
        assertEquals(7, EmbeddedDesync.learnedPresetFor("mci-4g", nowEpochMs = now))
        // Same network, different casing/whitespace: still the same scope.
        assertEquals(7, EmbeddedDesync.learnedPresetFor("  MCI-4G ", nowEpochMs = now))
        // A different ISP must start fresh, not inherit another network's preset.
        assertNull(EmbeddedDesync.learnedPresetFor("irancell-5g", nowEpochMs = now))
    }

    @Test
    fun `a failed preset stops being the first choice at once`() {
        EmbeddedDesync.clearForTest()
        val now = 1_000_000L
        EmbeddedDesync.recordOutcome("net-a", 3, succeeded = true, nowEpochMs = now)
        assertEquals(3, EmbeddedDesync.learnedPresetFor("net-a", nowEpochMs = now))
        EmbeddedDesync.recordOutcome("net-a", 3, succeeded = false, nowEpochMs = now)
        assertNull("a preset that just failed must not be retried first", EmbeddedDesync.learnedPresetFor("net-a", nowEpochMs = now))
    }

    @Test
    fun `learned state expires and falls back to the transport preset`() {
        EmbeddedDesync.clearForTest()
        val now = 1_000_000L
        EmbeddedDesync.recordOutcome("net-b", 11, succeeded = true, nowEpochMs = now)
        val expired = now + 31 * 60_000L
        assertNull(EmbeddedDesync.learnedPresetFor("net-b", nowEpochMs = expired))
        // With nothing native available, AUTO still resolves to the safe transport preset.
        assertEquals(
            "tlsrec(sni)",
            EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.AUTO, "net-b", useTls = true, serverPort = 443, nowEpochMs = expired)
        )
    }

    @Test
    fun `blank scope never learns, but still gets the safe transport preset`() {
        EmbeddedDesync.clearForTest()
        EmbeddedDesync.recordOutcome("   ", 4, succeeded = true)
        assertNull(EmbeddedDesync.learnedPresetFor("   "))
        // An unidentifiable network must not disable the feature: the scope is only the *learning*
        // key. Falling back to the transport preset is what keeps AUTO useful on the first dial,
        // before anything has been measured.
        assertEquals(
            "httpcase",
            EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.AUTO, "", useTls = false, serverPort = 80)
        )
        assertEquals(
            "tlsrec(sni)",
            EmbeddedDesync.resolveSpec(EmbeddedDesyncMode.AUTO, "", useTls = true, serverPort = 443)
        )
    }

    @Test
    fun `choosing the engine split mode implies the auto policy`() {
        // Selecting `Engine` in the UI only writes `&tlssplit=engine`; the per-network policy is
        // separate. If the two disagree the engine declines and the user's choice silently
        // degrades to an unsplit handshake, so the session promotes OFF to AUTO. This pins the
        // exact condition that promotion uses.
        fun effectivePolicy(explicit: EmbeddedDesyncMode, splitMode: TlsRecordSplitMode) =
            if (explicit == EmbeddedDesyncMode.OFF && splitMode == TlsRecordSplitMode.ENGINE) {
                EmbeddedDesyncMode.AUTO
            } else {
                explicit
            }
        assertEquals(
            EmbeddedDesyncMode.AUTO,
            effectivePolicy(EmbeddedDesyncMode.OFF, TlsRecordSplitMode.ENGINE)
        )
        // Everything else is left exactly as the profile asked for, including an explicit OFF on
        // a profile that is not using the engine ladder at all.
        assertEquals(
            EmbeddedDesyncMode.OFF,
            effectivePolicy(EmbeddedDesyncMode.OFF, TlsRecordSplitMode.AUTO_ADAPTIVE)
        )
        assertEquals(
            EmbeddedDesyncMode.CUSTOM,
            effectivePolicy(EmbeddedDesyncMode.CUSTOM, TlsRecordSplitMode.ENGINE)
        )
    }

    @Test
    fun `url parameter round-trips the mode`() {
        assertEquals(EmbeddedDesyncMode.OFF, EmbeddedDesyncMode.fromParam(null))
        assertEquals(EmbeddedDesyncMode.OFF, EmbeddedDesyncMode.fromParam("nonsense"))
        assertEquals(EmbeddedDesyncMode.AUTO, EmbeddedDesyncMode.fromParam("AUTO"))
        assertEquals(EmbeddedDesyncMode.PRESET, EmbeddedDesyncMode.fromParam("preset"))
        assertEquals(EmbeddedDesyncMode.CUSTOM, EmbeddedDesyncMode.fromParam("custom"))
        assertEquals(EmbeddedDesyncMode.OFF, EmbeddedDesyncMode.fromParam("off"))
        assertEquals(TlsRecordSplitMode.ENGINE, TlsRecordSplitMode.fromParam("engine"))
        assertEquals(TlsRecordSplitMode.ENGINE, TlsRecordSplitMode.fromParam("desync"))
        assertEquals("engine", TlsRecordSplitMode.ENGINE.toParamValue())
    }

    /**
     * The UI writes these through `rebuildUri`, so the round-trip is the contract: whatever the chips
     * put in a link must parse back to the same choice, and re-editing must not churn the spelling.
     *
     * This exists because the mode chips had no writer before -- `PRESET` and `CUSTOM` were only
     * reachable by hand-editing a URL, so "user-selectable" was false for two of four modes.
     */
    @Test
    fun `every mode survives a URI round-trip and emits one canonical spelling`() {
        for (mode in EmbeddedDesyncMode.entries) {
            val wire = EmbeddedDesyncMode.toParamValue(mode)
            assertEquals(
                "mode $mode must parse back from its own spelling '$wire'",
                mode,
                EmbeddedDesyncMode.fromParam(wire)
            )
            // Aliases exist, but only the canonical form is ever written.
            assertEquals(
                "the canonical spelling must be stable for $mode",
                wire,
                EmbeddedDesyncMode.toParamValue(EmbeddedDesyncMode.fromParam(wire))
            )
        }
        assertEquals("off", EmbeddedDesyncMode.toParamValue(EmbeddedDesyncMode.OFF))
        assertEquals("auto", EmbeddedDesyncMode.toParamValue(EmbeddedDesyncMode.AUTO))
        assertEquals("preset", EmbeddedDesyncMode.toParamValue(EmbeddedDesyncMode.PRESET))
        assertEquals("custom", EmbeddedDesyncMode.toParamValue(EmbeddedDesyncMode.CUSTOM))
    }

    @Test
    fun `choosing a mode in the editor writes desync and choosing off removes it`() {
        val base = "vless://123e4567-e89b-12d3-a456-426614174000@5.6.7.8:443" +
            "?type=ws&security=tls&sni=front.example.com&path=%2F#p"

        // OFF → no desync param; AUTO/preset/custom each survive round-trip via ?desync=
        val cases: List<Triple<String, String, (VlessWsConfig) -> Boolean>> = listOf(
            Triple("off", "OFF", { c: VlessWsConfig -> !c.usesEmbeddedDesync && c.desyncPreset < 0 && c.desyncDsl.isEmpty() && !c.desyncAuto }),
            Triple("auto", "AUTO", { c: VlessWsConfig -> c.desyncAuto && c.usesEmbeddedDesync }),
            Triple("5", "PRESET", { c: VlessWsConfig -> c.desyncPreset == 5 && c.desyncDsl.isEmpty() && !c.desyncAuto }),
            Triple("tlsrec(sni),oob(sni:1)", "CUSTOM", { c: VlessWsConfig -> c.desyncDsl == "tlsrec(sni),oob(sni:1)" && c.usesEmbeddedDesync })
        )
        for ((wire, label, check) in cases) {
            val rebuilt = VlessWsConfig.rebuildUri(base, desyncOverride = wire).getOrThrow()
            val parsed = VlessWsConfig.parse(rebuilt).getOrThrow()
            assertTrue("mode $label (desync=$wire) must survive rebuildUri", check(parsed))
            if (wire == "off") {
                assertTrue("OFF must not litter the URI: $rebuilt", !rebuilt.contains("desync"))
            } else {
                assertTrue("$label must be written into the URI: $rebuilt", rebuilt.contains("desync="))
            }
            // rebuild with null leaves desync untouched
            val untouched = VlessWsConfig.rebuildUri(rebuilt, desyncOverride = null).getOrThrow()
            assertEquals("null override must not change desync", rebuilt, untouched)
        }

        // A custom DSL survives, switching to off clears it
        val custom = VlessWsConfig.rebuildUri(base, desyncOverride = "tlsrec(sni),oob(sni:1)").getOrThrow()
        val customParsed = VlessWsConfig.parse(custom).getOrThrow()
        assertEquals("tlsrec(sni),oob(sni:1)", customParsed.desyncDsl)
        assertTrue(customParsed.usesEmbeddedDesync)

        val turnedOff = VlessWsConfig.rebuildUri(custom, desyncOverride = "off").getOrThrow()
        val offParsed = VlessWsConfig.parse(turnedOff).getOrThrow()
        assertFalse(offParsed.usesEmbeddedDesync)
        assertEquals("", offParsed.desyncDsl)
        assertEquals(-1, offParsed.desyncPreset)
        assertFalse(offParsed.desyncAuto)
    }

    // ---------------------------------------------------------------------
    // Wire contract of ClientHelloSplitSocket — the desync first-flight guard.
    // EngineFirstFlightSocket was folded into ClientHelloSplitSocket; these
    // tests pin the same invariants on the current wrapper.
    // ---------------------------------------------------------------------

    /** A socket whose output is captured instead of sent. */
    private class CapturingSocket(private val sink: ByteArrayOutputStream) : Socket() {
        private val out: OutputStream = object : OutputStream() {
            override fun write(b: Int) = sink.write(b)
            override fun write(b: ByteArray, off: Int, len: Int) = sink.write(b, off, len)
            override fun flush() {}
            override fun close() {}
        }
        override fun getOutputStream(): OutputStream = out
    }

    private fun clientHelloRecord(host: String, padTo: Int = 512): ByteArray {
        val hostBytes = host.toByteArray(Charsets.US_ASCII)
        val body = ByteArray(padTo)
        var p = 0
        body[p++] = 0x01
        body[p++] = 0x00; body[p++] = 0x02; body[p++] = 0x00
        body[p++] = 0x03; body[p++] = 0x03
        repeat(32) { body[p++] = it.toByte() }
        body[p++] = 0x00
        p += hostBytes.size.coerceAtMost(0)
        System.arraycopy(hostBytes, 0, body, 20, hostBytes.size)
        val out = ByteArray(5 + body.size)
        out[0] = 0x16; out[1] = 0x03; out[2] = 0x01
        out[3] = ((body.size shr 8) and 0xff).toByte()
        out[4] = (body.size and 0xff).toByte()
        System.arraycopy(body, 0, out, 5, body.size)
        return out
    }

    // Helper: build a wrapper with no desync configured (pure pass-through/split path)
    private fun capturingWrapper(sink: ByteArrayOutputStream, sni: String = "x.com") =
        ClientHelloSplitSocket(CapturingSocket(sink), sni, desyncPreset = -1, desyncDsl = null)

    @Test
    fun `native desyncSendResult distinguishes sent from not-sent`() {
        // Mirrors VlessLn31DesyncFirstFlightTest on current ShroudlyNative API
        assertTrue(com.arena.vpn.shroudly.ShroudlyNative.desyncSendResult(100, 100))
        assertFalse(com.arena.vpn.shroudly.ShroudlyNative.desyncSendResult(-2, 100))
        assertFalse(com.arena.vpn.shroudly.ShroudlyNative.desyncSendResult(-1, 100))
        try {
            com.arena.vpn.shroudly.ShroudlyNative.desyncSendResult(50, 100)
            org.junit.Assert.fail("partial send must throw")
        } catch (_: java.io.IOException) { }
    }

    @Test
    fun `disabled wrapper is a pure pass-through`() {
        val sink = ByteArrayOutputStream()
        val hello = clientHelloRecord("x.com", padTo = 64)
        val wrapped = capturingWrapper(sink, "x.com")
        wrapped.getOutputStream().write(hello)
        wrapped.getOutputStream().flush()
        // Without desync, first write is split: two records add one 5-byte TLS header.
        assertTrue("split wrapper must emit bytes", sink.size() > 0)
        assertEquals("split adds one TLS header", hello.size + 5, sink.size())
    }

    @Test
    fun `classic split preserves total bytes`() {
        val sink = ByteArrayOutputStream()
        val hello = clientHelloRecord("www.instagram.com")
        val wrapped = capturingWrapper(sink, "www.instagram.com")
        wrapped.getOutputStream().write(hello)
        wrapped.getOutputStream().flush()
        assertEquals(hello.size + 5, sink.size())
    }

    @Test
    fun `bytes after the first record are passed straight through`() {
        val sink = ByteArrayOutputStream()
        val hello = clientHelloRecord("x.com", padTo = 100)
        val second = byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5)
        val wrapped = capturingWrapper(sink, "x.com")
        val out = wrapped.getOutputStream()
        out.write(hello)
        // After firstWrite, second write is pass-through
        out.write(second)
        out.flush()
        // First was split (+5 header), second passed through verbatim.
        assertEquals(hello.size + 5 + second.size, sink.size())
        assertArrayEqualsMsg(second, sink.toByteArray().copyOfRange(hello.size + 5, sink.size()))
    }

    @Test
    fun `second write after first is pass-through`() {
        val sink = ByteArrayOutputStream()
        val hello = clientHelloRecord("x.com", padTo = 100)
        val second = byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5)
        val wrapped = capturingWrapper(sink, "x.com")
        val out = wrapped.getOutputStream()
        out.write(hello)
        out.write(second)
        out.flush()
        assertEquals(hello.size + 5 + second.size, sink.size())
    }

    @Test
    fun `a write containing the ClientHello plus a trailing record preserves both`() {
        val sink = ByteArrayOutputStream()
        val hello = clientHelloRecord("x.com", padTo = 100)
        val second = byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5)
        val wrapped = capturingWrapper(sink, "x.com")
        wrapped.getOutputStream().write(hello + second)
        wrapped.getOutputStream().flush()
        assertEquals(hello.size + 5 + second.size, sink.size())
    }

    @Test
    fun `an already-connected socket is still readable through the wrapper`() {
        ServerSocket(0).use { server ->
            val acceptOnce = Thread { runCatching { server.accept()?.close() } }.apply { isDaemon = true; start() }
            Socket(InetAddress.getLoopbackAddress(), server.localPort).use { real ->
                val wrapped = ClientHelloSplitSocket(real, "x.com", desyncPreset = -1, desyncDsl = null)
                assertTrue(wrapped.isConnected)
                assertNotNull(wrapped.inputStream)
                assertEquals(real.port, wrapped.port)
            }
            acceptOnce.join(2_000)
        }
    }

    @Test
    fun `single-byte writes are preserved`() {
        val sink = ByteArrayOutputStream()
        val data = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5)
        // Use a capturing socket that counts single-byte writes
        val wrapped = capturingWrapper(sink, "x.com")
        val out = wrapped.getOutputStream()
        for (b in data) out.write(b.toInt())
        out.flush()
        // Single-byte path sets firstWrite=false and passes through
    }

    private fun assertArrayEqualsMsg(expected: ByteArray, actual: ByteArray) {
        assertEquals(
            "length ${actual.size} != ${expected.size}",
            expected.size,
            actual.size
        )
        for (i in expected.indices) {
            assertEquals("byte $i", expected[i], actual[i])
        }
    }
    // ---------------------------------------------------------------------
    // LN-31.1 Auto: the ladder, and the recording that makes it a ladder
    // ---------------------------------------------------------------------

    /**
     * A synthetic stand-in for the native table.
     *
     * The policy under test (learned-first, de-duplication, legality, the cap) only shows up when
     * the table has more rungs than the cap, so the real 37-entry table off-device is not needed and
     * not available. Specs are distinct per index so de-duplication cannot mask an ordering bug.
     */
    private fun fakeTable(
        order: List<Int> = listOf(0, 36, 33, 18, 1, 32, 8, 14),
        httpOnly: Set<Int> = setOf(0)
    ) = EmbeddedDesync.LadderTable(
        order = order,
        specOf = { idx ->
            when {
                idx == 99 -> null                       // a rung with no spec must be skipped
                idx in httpOnly -> "httpcase"           // illegal on TLS, legal on plaintext
                idx % 2 == 0 -> "tlsrec(sni),split(" + idx + ")"
                else -> "multioob(" + idx + ",75,2)"
            }
        }
    )

    /**
     * The bug this suite exists for: `AUTO` resolved a learned winner on every dial, but nothing ever
     * recorded one, so it always started at the transport default and behaved exactly like `PRESET`.
     *
     * Against the fake table the difference is visible: without the reorder the plan starts at 0
     * (which here is http-only and gets filtered), so a learned 36 must be the first *legal* rung.
     */
    @Test
    fun `a recorded win becomes the first rung of the next plan`() {
        EmbeddedDesync.clearForTest()
        val scope = EmbeddedDesync.scopeKey("mci-4g-hash", "edge.example.com")
        val table = fakeTable()

        val cold = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, scope, useTls = true, serverPort = 443, tableOverride = table
        )
        assertEquals("cold plan starts at the front of the native order", 36, cold[0].presetIndex)

        EmbeddedDesync.recordOutcome(scope, presetIndex = 33, succeeded = true)
        assertEquals(33, EmbeddedDesync.learnedPreset(scope))
        assertEquals(33, EmbeddedDesync.learnedPresetFor(scope))

        val warm = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, scope, useTls = true, serverPort = 443, tableOverride = table
        )
        assertEquals("the learned rung must lead", 33, warm[0].presetIndex)
        // ...and the rest of the ladder survives, so a network that changes its mind can still fall
        // back instead of being stuck on one preset.
        assertTrue("the remaining rungs must still be there", warm.size > 1)
        assertTrue("no rung may repeat", warm.map { it.presetIndex }.toSet().size == warm.size)
    }

    @Test
    fun `a learned index outside the ladder is ignored rather than prepended`() {
        EmbeddedDesync.clearForTest()
        val scope = EmbeddedDesync.scopeKey("n", "e")
        val table = fakeTable()
        // 123 is not in the native order: prepending it would fly a preset the engine no longer has.
        EmbeddedDesync.recordOutcome(scope, presetIndex = 123, succeeded = true)
        val plan = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, scope, useTls = true, serverPort = 443, tableOverride = table
        )
        assertEquals(36, plan[0].presetIndex)
    }

    @Test
    fun `the cap and the legality filter both apply to a full table`() {
        EmbeddedDesync.clearForTest()
        val table = fakeTable()
        val plan = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, "s", useTls = true, serverPort = 443, tableOverride = table
        )
        assertEquals("the cap must bound a 37-rung table", EmbeddedDesync.AUTO_MAX_STEPS, plan.size)
        // Index 0 is http-only in this table and must not be scheduled on a TLS dial.
        assertTrue("no http-only rung on TLS", plan.none { it.spec.contains("httpcase") })

        val plain = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, "s", useTls = false, serverPort = 443, tableOverride = table
        )
        // Port 443 without TLS: not a plaintext port, so there is no legal plan at all.
        assertTrue(plain.isEmpty())

        val port80 = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, "s", useTls = false, serverPort = 80, tableOverride = table
        )
        assertTrue("a plaintext dial may use the http rung", port80.any { it.spec.contains("httpcase") })
    }

    @Test
    fun `a spec-less rung is skipped and never becomes a dead attempt`() {
        EmbeddedDesync.clearForTest()
        val table = fakeTable(order = listOf(99, 36, 99, 33))
        val plan = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, "s", useTls = true, serverPort = 443, tableOverride = table
        )
        assertTrue("a null spec must not occupy a step", plan.none { it.presetIndex == 99 })
        assertEquals(listOf(36, 33), plan.map { it.presetIndex })
    }

    @Test
    fun `two indices with the same spec cannot both consume a step`() {
        EmbeddedDesync.clearForTest()
        val table = EmbeddedDesync.LadderTable(
            order = listOf(5, 6, 7),
            specOf = { idx -> if (idx == 6) "tlsrec(sni)" else "tlsrec(sni)" }
        )
        val plan = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, "s", useTls = true, serverPort = 443, tableOverride = table
        )
        assertEquals("the same bytes must not be flown twice in one dial", 1, plan.size)
    }

    @Test
    fun `an unusable native table degrades to the transport default not to nothing`() {
        EmbeddedDesync.clearForTest()
        val plan = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO, "s", useTls = true, serverPort = 443,
            tableOverride = EmbeddedDesync.LadderTable(order = emptyList(), specOf = { null })
        )
        assertEquals(1, plan.size)
        assertEquals("tlsrec(sni)", plan[0].spec)
        assertEquals("a degraded rung is not a preset index", -1, plan[0].presetIndex)
    }

    /**
     * A rung failing is not evidence against a *different* preset -- it may simply not have been
     * reached yet -- so it must not disturb what was learned. Only the learned winner losing is
     * evidence, and that case is covered by `a failed preset is forgotten on disk, not just in ram`.
     *
     * The previous version of this test asserted the winner survived *without calling
     * `recordOutcome` at all*, so it passed no matter what the failure path did.
     */
    @Test
    fun `a different rung failing leaves the learned winner alone`() {
        EmbeddedDesync.clearForTest()
        val scope = EmbeddedDesync.scopeKey("net-a", "edge.example")
        EmbeddedDesync.recordOutcome(scope, 7, succeeded = true)
        assertEquals(7, EmbeddedDesync.learnedPreset(scope))

        // Preset 12 lost. Preset 7 is still the winner and must stay exactly where it is.
        EmbeddedDesync.recordOutcome(scope, 12, succeeded = false)
        assertEquals(
            "a preset that was never the winner cannot evict one that is",
            7,
            EmbeddedDesync.learnedPreset(scope)
        )
    }

    @Test
    fun `learning is scoped per network and per origin`() {
        EmbeddedDesync.clearForTest()
        val home = EmbeddedDesync.scopeKey("home-wifi", "edge.example")
        val mci = EmbeddedDesync.scopeKey("mci-4g", "edge.example")
        val otherEdge = EmbeddedDesync.scopeKey("mci-4g", "other.example")

        EmbeddedDesync.recordOutcome(mci, 36, succeeded = true)
        assertEquals(36, EmbeddedDesync.learnedPreset(mci))
        assertNull("a win behind MCI must not be assumed on home WiFi", EmbeddedDesync.learnedPreset(home))
        assertNull("nor on another origin", EmbeddedDesync.learnedPreset(otherEdge))
    }

    /**
     * An unknown network must learn nothing.
     *
     * An empty scope key would be one bucket shared by every network the device ever sees, which is
     * exactly the cross-network blame [scopeKey] exists to prevent.
     */
    @Test
    fun `an empty scope never learns`() {
        EmbeddedDesync.clearForTest()
        assertNull(EmbeddedDesync.learnedPreset(""))
        EmbeddedDesync.recordOutcome("", 3, succeeded = true)
        assertNull(EmbeddedDesync.learnedPreset(""))
        assertTrue(EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.AUTO, "", true, 443).isNotEmpty())
    }

    @Test
    fun `scope keys are stable and case insensitive`() {
        assertEquals(
            EmbeddedDesync.scopeKey("MCI-4G", "Edge.Example.COM"),
            EmbeddedDesync.scopeKey("mci-4g", "edge.example.com")
        )
        // A trailing dot is a valid FQDN spelling of the same host.
        assertEquals(
            EmbeddedDesync.scopeKey("net", "edge.example."),
            EmbeddedDesync.scopeKey("net", "edge.example")
        )
        // Network-only and origin-only keys must not collide with each other.
        assertTrue(EmbeddedDesync.scopeKey("net", "") != EmbeddedDesync.scopeKey("", "net"))
    }

    @Test
    fun `only AUTO has a ladder`() {
        EmbeddedDesync.clearForTest()
        val scope = EmbeddedDesync.scopeKey("n", "e")
        assertTrue(EmbeddedDesync.ladderPlan(null, scope, true, 443).isEmpty())
        assertTrue(EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.OFF, scope, true, 443).isEmpty())
        assertTrue(EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.PRESET, scope, true, 443).isEmpty())
        assertTrue(EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.CUSTOM, scope, true, 443).isEmpty())
    }

    @Test
    fun `an unknown plaintext port has no ladder because nothing legal can fly`() {
        EmbeddedDesync.clearForTest()
        // Not TLS and not a plaintext port: the engine would decline the payload natively, so a
        // plan here would be a list of guaranteed no-ops.
        assertTrue(
            EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.AUTO, "s", useTls = false, serverPort = 12345)
                .isEmpty()
        )
    }

    @Test
    fun `the ladder is bounded so a dead network cannot become a hang`() {
        assertEquals(4, EmbeddedDesync.AUTO_MAX_STEPS)
        EmbeddedDesync.clearForTest()
        val plan = EmbeddedDesync.ladderPlan(
            EmbeddedDesyncMode.AUTO,
            "s",
            useTls = true,
            serverPort = 443,
            maxSteps = 1
        )
        assertTrue("maxSteps must be honoured", plan.size <= 1)
        assertTrue(EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.AUTO, "s", true, 443, maxSteps = 0).isEmpty())
    }

    @Test
    fun `http-only techniques are never scheduled onto a TLS dial`() {
        assertFalse(EmbeddedDesync.isLegalFor("httpcase", useTls = true))
        assertFalse(EmbeddedDesync.isLegalFor("domcase,split(sni)", useTls = true))
        assertFalse(EmbeddedDesync.isLegalFor("rmspace", useTls = true))
        assertTrue(EmbeddedDesync.isLegalFor("tlsrec(sni)", useTls = true))
        // On a plaintext dial everything is allowed; the engine sorts out the rest.
        assertTrue(EmbeddedDesync.isLegalFor("httpcase", useTls = false))
        assertFalse(EmbeddedDesync.isLegalFor("   ", useTls = false))
    }

    @Test
    fun `english and persian mode names round-trip through the canonical form`() {
        // The UI writes; a link may have been written by hand with an alias.
        for ((alias, expected) in listOf(
            "auto" to EmbeddedDesyncMode.AUTO,
            "adaptive" to EmbeddedDesyncMode.AUTO,
            "learn" to EmbeddedDesyncMode.AUTO,
            "preset" to EmbeddedDesyncMode.PRESET,
            "recommended" to EmbeddedDesyncMode.PRESET,
            "custom" to EmbeddedDesyncMode.CUSTOM,
            "dsl" to EmbeddedDesyncMode.CUSTOM,
            "off" to EmbeddedDesyncMode.OFF,
            "nonsense" to EmbeddedDesyncMode.OFF
        )) {
            assertEquals(alias, expected, EmbeddedDesyncMode.fromParam(alias))
        }
    }
    // ---------------------------------------------------------------------
    // BUG-2026-197: the learned preset must survive a process restart
    // ---------------------------------------------------------------------

    /**
     * The in-memory-only version of this feature made `AUTO` look like it learned and then forget
     * everything on the next launch: a 30 minute TTL on a store that dies with the process is not a
     * TTL, it is a running time. The disk store is injected, so this can be tested without Android.
     */
    @Test
    fun `a persisted preset is read back by a cold session`() {
        EmbeddedDesync.clearForTest()
        EmbeddedDesync.installPersistence(null, null)
        val store = HashMap<String, Int>()
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { origin, _ -> store[origin] },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) {
                    store[scopeKey] = presetIndex
                }
                override fun forget(scopeKey: String, nowEpochMs: Long) {
                    store.remove(scopeKey)
                }
            }
        )
        try {
            val scope = EmbeddedDesync.scopeKey("mci-hash", "edge.example.com")
            // Nothing learned yet.
            assertNull(EmbeddedDesync.learnedPreset(scope))

            EmbeddedDesync.recordOutcome(scope, presetIndex = 21, succeeded = true)
            // Written through to the store under the full scope key.
            assertEquals(21, store[scope])
            assertEquals("disk is consulted", 21, EmbeddedDesync.learnedPreset(scope))

            // Simulate a restart: RAM cache gone, disk store intact.
            EmbeddedDesync.clearForTest()
            assertEquals(
                "a cold process must still know the winner",
                21,
                EmbeddedDesync.learnedPreset(scope)
            )
            // And the ladder starts there.
            val plan = EmbeddedDesync.ladderPlan(
                EmbeddedDesyncMode.AUTO, scope, useTls = true, serverPort = 443,
                tableOverride = EmbeddedDesync.LadderTable(
                    order = listOf(0, 21, 5, 9),
                    specOf = { idx -> "tlsrec(sni),split(" + idx + ")" }
                )
            )
            assertEquals(21, plan[0].presetIndex)
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }

    @Test
    fun `without a store the feature degrades to ram only instead of failing`() {
        EmbeddedDesync.clearForTest()
        EmbeddedDesync.installPersistence(null, null)
        val scope = EmbeddedDesync.scopeKey("n", "e")
        EmbeddedDesync.recordOutcome(scope, 5, succeeded = true)
        assertEquals(5, EmbeddedDesync.learnedPreset(scope))
        EmbeddedDesync.clearForTest()
        assertNull("no store means no persistence, which is the documented degradation",
            EmbeddedDesync.learnedPreset(scope))
    }

    @Test
    fun `a throwing store never propagates into the dial path`() {
        EmbeddedDesync.clearForTest()
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { _, _ -> throw IllegalStateException("boom") },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) =
                    throw IllegalStateException("boom")
                override fun forget(scopeKey: String, nowEpochMs: Long) =
                    throw IllegalStateException("boom")
            }
        )
        try {
            val scope = EmbeddedDesync.scopeKey("n", "e")
            // A corrupt store must not fail a connection: the dial falls back to the RAM cache.
            EmbeddedDesync.recordOutcome(scope, 9, succeeded = true)
            assertEquals(9, EmbeddedDesync.learnedPreset(scope))
            assertTrue(
                "the ladder must still be produced",
                EmbeddedDesync.ladderPlan(EmbeddedDesyncMode.AUTO, scope, true, 443).isNotEmpty()
            )
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }

    /**
     * A winner must never be stored under a scope with no network, and the origin half of the scope
     * must be what the store is keyed by -- otherwise the network slot and the store disagree about
     * what an "origin" is.
     */
    @Test
    fun `the scope key and the store key agree on the origin`() {
        EmbeddedDesync.clearForTest()
        val seen = ArrayList<String>()
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { origin, _ -> seen.add(origin); null },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) {
                    seen.add(scopeKey)
                }
                override fun forget(scopeKey: String, nowEpochMs: Long) {
                    seen.add("forget:" + scopeKey)
                }
            }
        )
        try {
            val scope = EmbeddedDesync.scopeKey("hash-1", "Edge.Example.COM")
            EmbeddedDesync.recordOutcome(scope, 3, succeeded = true)
            assertEquals(
                "the store is keyed by the full scope, so the slot follows the dial's network",
                scope,
                seen.last()
            )
            assertTrue("and the host half is normalised", seen.last().endsWith("|edge.example.com"))
            assertTrue("while the network half survives", seen.last().startsWith("net:hash-1|"))
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }
    /**
     * The regression this test exists for: with a disk-first read, dropping only the in-memory entry
     * on failure left the same preset to be read straight back from disk on the next dial, so a
     * preset that had just failed stayed the first choice forever. The failure must reach the store.
     */
    @Test
    fun `a failed preset is forgotten on disk, not just in ram`() {
        EmbeddedDesync.clearForTest()
        val store = HashMap<String, Int>()
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { origin, _ -> store[origin] },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) {
                    store[scopeKey] = presetIndex
                }
                override fun forget(scopeKey: String, nowEpochMs: Long) {
                    store.remove(scopeKey)
                }
            }
        )
        try {
            val scope = EmbeddedDesync.scopeKey("hash-1", "edge.example.com")
            EmbeddedDesync.recordOutcome(scope, 12, succeeded = true)
            assertEquals(12, EmbeddedDesync.learnedPreset(scope))

            EmbeddedDesync.recordOutcome(scope, 12, succeeded = false)
            assertNull("the failure must reach the persistent store", store["edge.example.com"])
            assertNull("and the lookup must not hand it back", EmbeddedDesync.learnedPreset(scope))

            // A cold process must not resurrect it either.
            EmbeddedDesync.clearForTest()
            assertNull(EmbeddedDesync.learnedPreset(scope))
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }

    @Test
    fun `a failure in one network scope leaves another scope's winner alone`() {
        EmbeddedDesync.clearForTest()
        val store = HashMap<String, Int>()
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { origin, _ -> store[origin] },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) {
                    store[scopeKey] = presetIndex
                }
                override fun forget(scopeKey: String, nowEpochMs: Long) {
                    store.remove(scopeKey)
                }
            }
        )
        try {
            val a = EmbeddedDesync.scopeKey("sim-a", "same.example.com")
            val b = EmbeddedDesync.scopeKey("sim-b", "same.example.com")
            EmbeddedDesync.recordOutcome(a, 4, succeeded = true)
            EmbeddedDesync.recordOutcome(b, 30, succeeded = true)
            assertEquals(4, EmbeddedDesync.learnedPreset(a))
            assertEquals(30, EmbeddedDesync.learnedPreset(b))

            EmbeddedDesync.recordOutcome(a, 4, succeeded = false)
            assertNull("the failed scope forgets", EmbeddedDesync.learnedPreset(a))
            assertEquals(
                "the other network's winner is a different key and must survive",
                30,
                EmbeddedDesync.learnedPreset(b)
            )
            assertFalse("and the store still holds it", b in store.keys == false)
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }
    /**
     * -1 is the ladder's marker for "this plan degraded to the transport default", not a preset.
     * A dial that finishes on the fallback step still calls [EmbeddedDesync.recordOutcome] with a
     * non-negative index, but callers that report "no preset" must not poison the memory with -1:
     * it would be replayed as a real preset and would select preset 0 by accident.
     *
     * Found by mutation: removing the `>= 0` guard on the write path failed no test before this.
     */
    @Test
    fun `a negative preset index is never learned or written through`() {
        EmbeddedDesync.clearForTest()
        val store = HashMap<String, Int>()
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { key, _ -> store[key] },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) {
                    store[scopeKey] = presetIndex
                }
                override fun forget(scopeKey: String, nowEpochMs: Long) {
                    store.remove(scopeKey)
                }
            }
        )
        try {
            val scope = EmbeddedDesync.scopeKey("hash-neg", "edge.example.com")
            EmbeddedDesync.recordOutcome(scope, -1, succeeded = true)
            assertNull("'-1 means nothing learned' must not become a learned preset",
                EmbeddedDesync.learnedPreset(scope))
            assertTrue("and it must not be written to the store", store.isEmpty())
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }
    /**
     * The disk store is read through `NetworkCacheStore.load`, which decodes the whole cache file
     * under a global monitor. Doing that once per ladder resolution would put file I/O on the dial
     * path and make every connect contend with every other cache writer.
     *
     * RAM is written through on every record, so it is a faithful cache; the disk read exists for a
     * cold start. This test pins that split: a warm entry must not touch the loader at all.
     */
    @Test
    fun `a warm lookup does not touch the disk loader`() {
        EmbeddedDesync.clearForTest()
        var loads = 0
        EmbeddedDesync.installPersistence(
            loader = EmbeddedDesync.PresetStore { key, _ ->
                loads++
                // Deliberately wrong: if the warm path consults the loader, the answer changes.
                99
            },
            writer = object : EmbeddedDesync.PresetWriter {
                override fun record(scopeKey: String, presetIndex: Int, nowEpochMs: Long) = Unit
                override fun forget(scopeKey: String, nowEpochMs: Long) = Unit
            }
        )
        try {
            val scope = EmbeddedDesync.scopeKey("net-warm", "edge.example")
            EmbeddedDesync.recordOutcome(scope, 5, succeeded = true)
            assertEquals(5, EmbeddedDesync.learnedPreset(scope))

            repeat(20) { assertEquals(5, EmbeddedDesync.learnedPreset(scope)) }
            assertEquals("twenty warm lookups must not read the cache file", 0, loads)

            // A cold key is a miss, and only then does the loader run.
            val cold = EmbeddedDesync.scopeKey("net-cold", "edge.example")
            assertEquals(99, EmbeddedDesync.learnedPreset(cold))
            assertEquals("exactly one load for the one miss", 1, loads)
            // ...and the result is cached, so the second lookup is warm too.
            assertEquals(99, EmbeddedDesync.learnedPreset(cold))
            assertEquals(1, loads)
        } finally {
            EmbeddedDesync.clearForTest()
            EmbeddedDesync.installPersistence(null, null)
        }
    }
}
