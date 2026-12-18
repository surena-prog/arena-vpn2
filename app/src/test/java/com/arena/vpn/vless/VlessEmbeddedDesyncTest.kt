package com.arena.vpn.vless

import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * LN-31 / LN-31.1 — the embedded Shroudly desync bridge on the VLESS socket.
 *
 * These tests deliberately never load the JNI library: they pin the *policy* (when the engine may
 * fly, and what happens when it declines) and the *wire contract* of the first-flight wrapper,
 * which is where a mistake would silently duplicate a ClientHello. The native half is covered by
 * `ln31_fdflight_foreign_socket` and `ln31_preset_roundtrip` in `core/test/test_shroudly.c`.
 *
 * The suite used to also cover an abandoned parallel implementation (`EmbeddedDesync`, a 523-line
 * ladder/persistence object no dial path ever consulted); its disk-persistence coverage now pins
 * the wiring the live learner (`VlessDesyncAutoMemory`) actually reaches, and the engine-mode
 * coverage pins production parse behaviour instead of a helper defined inside the test.
 */
class VlessEmbeddedDesyncTest {

    @After
    fun tearDown() {
        VlessDesyncAutoMemory.clearForTests()
        VlessDesyncAutoMemory.installDisk(null, null)
    }

    // ---------------------------------------------------------------------
    // Policy: `tlssplit=engine` is a standalone request for the engine.
    // ---------------------------------------------------------------------

    private fun parseWithSplit(mode: String): VlessWsConfig {
        val uri = "vless://123e4567-e89b-12d3-a456-426614174000@5.6.7.8:443" +
            "?type=ws&security=tls&sni=front.example.com&path=%2F&tlssplit=$mode#p"
        return VlessWsConfig.parse(uri).getOrThrow()
    }

    @Test
    fun `engine split mode alone arms the embedded engine`() {
        // Selecting/importing Engine writes only `&tlssplit=engine`; the per-network desync fields
        // stay empty. Before LN-31.1 was completed this parsed into the enum and then died at the
        // ladder (ENGINE -> UNSPLIT with no desync fields), so the link silently degraded to an
        // unsplit handshake. usesEmbeddedDesync must now treat it exactly like `desync=auto`.
        for (alias in listOf("engine", "embedded", "desync", "l31")) {
            val cfg = parseWithSplit(alias)
            assertEquals("alias=$alias", TlsRecordSplitMode.ENGINE, cfg.tlsRecordSplitMode)
            assertTrue("alias=$alias must arm the engine", cfg.usesEmbeddedDesync)
            assertFalse("engine is not the auto flag itself", cfg.desyncAuto)
            assertEquals(-1, cfg.desyncPreset)
            assertEquals("", cfg.desyncDsl)
            assertFalse("no deception implied", cfg.usesDeception)
        }
    }

    @Test
    fun `a profile that does not ask for the engine stays off`() {
        val uri = "vless://123e4567-e89b-12d3-a456-426614174000@5.6.7.8:443" +
            "?type=ws&security=tls&sni=front.example.com&path=%2F#p"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        assertFalse(cfg.usesEmbeddedDesync)
        assertFalse(cfg.desyncAuto)
        assertEquals(TlsRecordSplitMode.AUTO_ADAPTIVE, cfg.tlsRecordSplitMode)
    }

    @Test
    fun `engine plus an explicit desync choice coexist without conflict`() {
        val uri = "vless://123e4567-e89b-12d3-a456-426614174000@5.6.7.8:443" +
            "?type=ws&security=tls&sni=front.example.com&path=%2F&tlssplit=engine&desync=auto#p"
        val cfg = VlessWsConfig.parse(uri).getOrThrow()
        assertTrue(cfg.usesEmbeddedDesync)
        assertTrue(cfg.desyncAuto)
        assertEquals(TlsRecordSplitMode.ENGINE, cfg.tlsRecordSplitMode)
    }

    @Test
    fun `deception still refuses legacy desync fields`() {
        val uri = "vless://123e4567-e89b-12d3-a456-426614174000@5.6.7.8:443" +
            "?type=ws&security=tls&sni=front.example.com&path=%2F&deception=on&desync=5#p"
        val err = VlessWsConfig.parse(uri).exceptionOrNull()
        assertNotNull("independent deception OR embedded desync, not both", err)
    }

    // ---------------------------------------------------------------------
    // URI round-trips: whatever the chips or an import put in a link must
    // parse back to the same choice, and re-editing must not churn spelling.
    // ---------------------------------------------------------------------

    @Test
    fun `url parameter round-trips the mode`() {
        assertEquals(TlsRecordSplitMode.AUTO_ADAPTIVE, TlsRecordSplitMode.fromParam(null))
        assertEquals(TlsRecordSplitMode.NEVER_SPLIT, TlsRecordSplitMode.fromParam("never"))
        assertEquals(TlsRecordSplitMode.ALWAYS_SPLIT, TlsRecordSplitMode.fromParam("always"))
        assertEquals(TlsRecordSplitMode.OOB_SLICE, TlsRecordSplitMode.fromParam("oob"))
        assertEquals(TlsRecordSplitMode.ENGINE, TlsRecordSplitMode.fromParam("engine"))
        assertEquals(TlsRecordSplitMode.ENGINE, TlsRecordSplitMode.fromParam("embedded"))
        assertEquals(TlsRecordSplitMode.ENGINE, TlsRecordSplitMode.fromParam("desync"))
        assertEquals(TlsRecordSplitMode.ENGINE, TlsRecordSplitMode.fromParam("l31"))
        assertEquals("engine", TlsRecordSplitMode.ENGINE.toParamValue())
        assertEquals(
            TlsRecordSplitMode.ENGINE,
            TlsRecordSplitMode.fromParam(TlsRecordSplitMode.ENGINE.toParamValue())
        )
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
        val serverName = ByteArrayOutputStream().apply {
            write(0) // host_name
            write((hostBytes.size ushr 8) and 0xff)
            write(hostBytes.size and 0xff)
            write(hostBytes)
        }.toByteArray()
        val serverNames = ByteArrayOutputStream().apply {
            write((serverName.size ushr 8) and 0xff)
            write(serverName.size and 0xff)
            write(serverName)
        }.toByteArray()
        val sniExtension = ByteArrayOutputStream().apply {
            write(0); write(0) // server_name extension
            write((serverNames.size ushr 8) and 0xff)
            write(serverNames.size and 0xff)
            write(serverNames)
        }.toByteArray()
        val fixedClientHello = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x03, 0x03)) // legacy_version
            write(ByteArray(32) { (it + 1).toByte() })
            write(0) // session_id length
            write(byteArrayOf(0x00, 0x02, 0x00, 0x2f)) // cipher_suites
            write(byteArrayOf(0x01, 0x00)) // compression_methods
        }.toByteArray()
        val extensions = ByteArrayOutputStream().apply { write(sniExtension) }
        val minimumRecordPayload = 4 + fixedClientHello.size + 2 + sniExtension.size
        val targetRecordPayload = maxOf(padTo, minimumRecordPayload)
        val remaining = targetRecordPayload - minimumRecordPayload
        if (remaining >= 4) {
            val paddingLength = remaining - 4
            extensions.write(0x00); extensions.write(0x15) // padding extension
            extensions.write((paddingLength ushr 8) and 0xff)
            extensions.write(paddingLength and 0xff)
            extensions.write(ByteArray(paddingLength))
        }

        val body = ByteArrayOutputStream().apply {
            write(fixedClientHello)
            val extensionBytes = extensions.toByteArray()
            write((extensionBytes.size ushr 8) and 0xff)
            write(extensionBytes.size and 0xff)
            write(extensionBytes)
        }.toByteArray()
        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((body.size ushr 16) and 0xff)
            write((body.size ushr 8) and 0xff)
            write(body.size and 0xff)
            write(body)
        }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(0x16) // handshake record
            write(0x03); write(0x01)
            write((handshake.size ushr 8) and 0xff)
            write(handshake.size and 0xff)
            write(handshake)
        }.toByteArray()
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
            fail("partial send must throw")
        } catch (_: java.io.IOException) { }
    }

    @Test
    fun `unconfigured wrapper applies only the classic record split`() {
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
        // Once the complete ClientHello record is framed, later TLS records pass through verbatim.
        out.write(second)
        out.flush()
        // First was split (+5 header), second passed through verbatim.
        assertEquals(hello.size + 5 + second.size, sink.size())
        assertArrayEquals(second, sink.toByteArray().copyOfRange(hello.size + 5, sink.size()))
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
        val wrapped = capturingWrapper(sink, "x.com")
        val out = wrapped.getOutputStream()
        for (b in data) out.write(b.toInt())
        out.flush()
        assertArrayEquals("malformed/non-ClientHello bytes are released verbatim", data, sink.toByteArray())
    }

    // ---------------------------------------------------------------------
    // Disk persistence for the LIVE learner (BUG-2026-197).
    //
    // The store (`NetworkCacheStore.enginePresets`, scope `net:<hash>|<origin>`, 24 h TTL) was
    // previously wired into the abandoned EmbeddedDesync object, which no dial path consulted, so
    // learned winners still died with the process. These tests pin the wiring VlessDesyncAutoMemory
    // actually reaches: seed-on-cold-start, write-through on a new winner, forget on demotion,
    // warm lookups never touching disk, and a throwing store never failing a dial.
    // ---------------------------------------------------------------------

    private val order = intArrayOf(3, 7, 11)

    private fun configFor(sni: String = "front.example.com"): VlessWsConfig {
        val uri = "vless://123e4567-e89b-12d3-a456-426614174000@5.6.7.8:443" +
            "?type=ws&security=tls&sni=$sni&path=%2F#p"
        return VlessWsConfig.parse(uri).getOrThrow()
    }

    @Test
    fun `disk key is net-hash-origin and refuses unknown networks`() {
        val cfg = configFor()
        assertEquals("net:isp-1|front.example.com", VlessDesyncAutoMemory.diskKeyFor("ISP-1", cfg))
        assertNull(
            VlessDesyncAutoMemory.diskKeyFor(com.arena.vpn.data.NetworkCacheStore.UNKNOWN_NETWORK_HASH, cfg)
        )
        assertNull(VlessDesyncAutoMemory.diskKeyFor("", cfg))
        assertNull(VlessDesyncAutoMemory.diskKeyFor("  ", cfg))
    }

    @Test
    fun `cold start seeds the winner from disk before the first trial`() {
        var loads = 0
        VlessDesyncAutoMemory.installDisk(
            VlessDesyncAutoMemory.DiskLoader { _, _ -> loads++; 7 },
            VlessDesyncAutoMemory.DiskWriter { _, _, _ -> }
        )
        val key = "net:isp-1|front.example.com"
        val preset = VlessDesyncAutoMemory.beginTrial(
            key = key, order = order, preferLearned = true, diskKey = "net:isp-1|front.example.com"
        )
        assertEquals("the seeded disk winner must be the first trial", 7, preset)
        assertEquals(1, loads)
        // The seed lives in RAM now: a second warm trial must not touch the disk again.
        VlessDesyncAutoMemory.finishTrial(
            key = key, preset = 7, order = order,
            firstFlightApplied = true, verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false, diskKey = "net:isp-1|front.example.com"
        )
        val warm = VlessDesyncAutoMemory.beginTrial(
            key = key, order = order, preferLearned = true, diskKey = "net:isp-1|front.example.com"
        )
        assertEquals(7, warm)
        assertEquals("warm lookups never touch the loader", 1, loads)
    }

    @Test
    fun `a new winner is written through and a demoted winner is forgotten`() {
        val saved = mutableListOf<Pair<String, Int>>()
        val forgotten = mutableListOf<String>()
        VlessDesyncAutoMemory.installDisk(
            VlessDesyncAutoMemory.DiskLoader { _, _ -> null },
            VlessDesyncAutoMemory.DiskWriter { scopeKey, preset, _ ->
                if (preset == null) forgotten += scopeKey else saved += scopeKey to preset
            }
        )
        val key = "net:isp-1|front.example.com"
        val disk = "net:isp-1|front.example.com"
        VlessDesyncAutoMemory.beginTrial(key, order, preferLearned = true, diskKey = disk)
        VlessDesyncAutoMemory.finishTrial(
            key = key, preset = 3, order = order,
            firstFlightApplied = true, verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false, diskKey = disk
        )
        assertEquals(listOf(disk to 3), saved)
        assertTrue(forgotten.isEmpty())

        // Two retryable first-flight failures demote the winner (threshold = 2) and must be
        // forgotten on disk too — otherwise the next cold start reads the bad winner back.
        repeat(2) {
            VlessDesyncAutoMemory.beginTrial(key, order, preferLearned = true, diskKey = disk)
            VlessDesyncAutoMemory.finishTrial(
                key = key, preset = 3, order = order,
                firstFlightApplied = true, verifiedWebSocketUpgrade = false,
                retryableTransportFailure = true, diskKey = disk
            )
        }
        assertNull(VlessDesyncAutoMemory.learnedPreset(key))
        assertEquals(listOf(disk), forgotten)
    }

    @Test
    fun `a possibly partial native send advances Auto to a fresh preset without learning it`() {
        val store = VlessDesyncAutoMemoryStore()
        val key = "network:origin"
        val first = store.beginTrial(key, order, preferLearned = false)
        assertEquals(3, first)

        store.finishTrial(
            key = key,
            preset = requireNotNull(first),
            strategyOrder = order,
            firstFlightApplied = false,
            verifiedWebSocketUpgrade = false,
            retryableTransportFailure = true,
            firstFlightAttempted = true
        )

        assertNull("a partial/failed write is not a proven winner", store.learnedPreset(key))
        assertEquals(
            "Auto must try another preset on a new socket instead of replaying the first one",
            7,
            store.beginTrial(key, order, preferLearned = false)
        )
    }

    @Test
    fun `a throwing store never propagates into the dial path`() {
        VlessDesyncAutoMemory.installDisk(
            VlessDesyncAutoMemory.DiskLoader { _, _ -> error("disk exploded") },
            VlessDesyncAutoMemory.DiskWriter { _, _, _ -> error("disk exploded") }
        )
        val key = "net:isp-1|front.example.com"
        val preset = VlessDesyncAutoMemory.beginTrial(
            key = key, order = order, preferLearned = true, diskKey = "net:isp-1|front.example.com"
        )
        assertNotNull("loader failure must fall back to the ladder", preset)
        // Writer failure must not escape finishTrial either.
        VlessDesyncAutoMemory.finishTrial(
            key = key, preset = preset!!, order = order,
            firstFlightApplied = true, verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false, diskKey = "net:isp-1|front.example.com"
        )
        assertEquals(preset, VlessDesyncAutoMemory.learnedPreset(key))
    }

    @Test
    fun `without a store the feature degrades to ram only instead of failing`() {
        VlessDesyncAutoMemory.installDisk(null, null)
        val key = "net:isp-1|front.example.com"
        val preset = VlessDesyncAutoMemory.beginTrial(
            key = key, order = order, preferLearned = true, diskKey = "net:isp-1|front.example.com"
        )
        assertEquals(3, preset)
        VlessDesyncAutoMemory.finishTrial(
            key = key, preset = 3, order = order,
            firstFlightApplied = true, verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false, diskKey = "net:isp-1|front.example.com"
        )
        assertEquals(3, VlessDesyncAutoMemory.learnedPreset(key))
    }

    @Test
    fun `seed never overwrites a fresher ram winner`() {
        VlessDesyncAutoMemory.installDisk(
            VlessDesyncAutoMemory.DiskLoader { _, _ -> 11 },
            VlessDesyncAutoMemory.DiskWriter { _, _, _ -> }
        )
        val key = "net:isp-1|front.example.com"
        VlessDesyncAutoMemory.beginTrial(key, order, preferLearned = true, diskKey = "net:isp-1|front.example.com")
        VlessDesyncAutoMemory.finishTrial(
            key = key, preset = 3, order = order,
            firstFlightApplied = true, verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false, diskKey = "net:isp-1|front.example.com"
        )
        // RAM says 3 (just proven); disk still says 11 (stale). The RAM winner must survive a
        // subsequent seed attempt — the seed only fills an empty slot.
        VlessDesyncAutoMemory.beginTrial(key, order, preferLearned = false, diskKey = "net:isp-1|front.example.com")
        assertEquals(3, VlessDesyncAutoMemory.learnedPreset(key))
    }

    @Test
    fun `a negative preset index is never learned or written through`() {
        val saved = mutableListOf<Pair<String, Int>>()
        VlessDesyncAutoMemory.installDisk(
            VlessDesyncAutoMemory.DiskLoader { _, _ -> null },
            VlessDesyncAutoMemory.DiskWriter { key, preset, _ ->
                preset?.let { saved += key to it }
            }
        )
        val key = "net:isp-1|front.example.com"
        VlessDesyncAutoMemory.finishTrial(
            key = key, preset = -1, order = order,
            firstFlightApplied = true, verifiedWebSocketUpgrade = true,
            retryableTransportFailure = false, diskKey = "net:isp-1|front.example.com"
        )
        assertNull(VlessDesyncAutoMemory.learnedPreset(key))
        assertTrue("a negative index must never reach disk", saved.isEmpty())
    }
}
