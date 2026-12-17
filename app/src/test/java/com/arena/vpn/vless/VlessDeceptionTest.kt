package com.arena.vpn.vless

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Socket
import org.junit.Assert.*
import org.junit.Test

class VlessDeceptionTest {
    private class Peer : Socket() {
        val received = ByteArrayOutputStream()
        var closedByOwner = false
        override fun getOutputStream() = received
        override fun close() { closedByOwner = true }
    }
    private val record = byteArrayOf(22, 3, 1, 0, 8, 1, 0, 0, 4, 11, 12, 13, 14)
    private val base = "vless://00112233-4455-6677-8899-aabbccddeeff@origin.example.org:443?type=ws&security=tls&sni=tls.example.org&host=ws.example.org&path=%2Fvless"

    @Test fun collectsCompleteRecordAcrossWritesAndDoesNotPlainWriteIt() {
        val peer = Peer()
        val calls = mutableListOf<ByteArray>()
        val socket = VlessDeceptionSocket(peer) { calls += it }
        val out = socket.getOutputStream()
        record.dropLast(1).forEach { byte -> out.write(byte.toInt()); out.flush() }
        assertTrue(calls.isEmpty())
        assertEquals(0, peer.received.size())
        out.write(record.last().toInt())
        assertEquals(1, calls.size)
        socket.requireReleased()
        assertArrayEquals(record, calls.single())
        assertEquals(0, peer.received.size()) // transaction, not wrapper, owns the send
        out.write(byteArrayOf(20, 3, 3, 0, 1, 1))
        assertEquals(1, calls.size)
        assertArrayEquals(byteArrayOf(20, 3, 3, 0, 1, 1), peer.received.toByteArray())
    }

    @Test fun fragmentedProviderClientHelloIsCollectedWithoutChangingWireFraming() {
        val peer = Peer()
        val calls = mutableListOf<ByteArray>()
        val socket = VlessDeceptionSocket(peer) { calls += it }
        val fragmented = byteArrayOf(22, 3, 1, 0, 2, 1, 0, 22, 3, 1, 0, 6, 0, 4, 11, 12, 13, 14)
        fragmented.dropLast(1).forEach { socket.getOutputStream().write(it.toInt()) }
        assertTrue(calls.isEmpty())
        socket.getOutputStream().write(fragmented.last().toInt())
        socket.requireReleased()
        assertEquals(1, calls.size)
        assertArrayEquals(fragmented, calls.single())
        assertEquals(0, peer.received.size())
    }

    @Test fun rejectsCoalescedTrailingHandshakeInsteadOfLeakingIt() {
        val coalesced = byteArrayOf(22, 3, 1, 0, 9, 1, 0, 0, 4, 11, 12, 13, 14, 99)
        for (split in listOf(false, true)) {
            val peer = Peer()
            val socket = VlessDeceptionSocket(peer) { fail("A coalesced trailing message must not be sent") }
            try {
                if (split) coalesced.forEach { socket.getOutputStream().write(it.toInt()) }
                else socket.getOutputStream().write(coalesced)
                fail("Trailing handshake was accepted")
            } catch (_: IllegalArgumentException) { }
            assertTrue(peer.closedByOwner)
            assertEquals(0, peer.received.size())
        }
    }

    @Test fun autoCoverUsesWireSizedSentinelAndExplicitDefaultRemainsPinned() {
        val implicit = VlessWsConfig.parse("$base&deception=on").getOrThrow()
        assertFalse(implicit.desyncFakeSniExplicit)
        assertEquals("", implicit.deceptionCoverSni())
        val explicit = VlessWsConfig.parse("$base&deception=on&desync_sni=www.wikipedia.org").getOrThrow()
        assertTrue(explicit.desyncFakeSniExplicit)
        assertEquals(VlessWsConfig.DEFAULT_DECOY_SNI, explicit.deceptionCoverSni())
        val edited = VlessWsConfig.parse(VlessWsConfig.rebuildUri(explicit.rawUri).getOrThrow()).getOrThrow()
        assertTrue(edited.desyncFakeSniExplicit)
        assertEquals(VlessWsConfig.DEFAULT_DECOY_SNI, edited.deceptionCoverSni())
        assertEquals("", VlessWsConfig.parse(VlessWsConfig.rebuildUri(implicit.rawUri).getOrThrow()).getOrThrow().deceptionCoverSni())
    }

    private fun hello(host: String): ByteArray {
        fun u16(out: ByteArrayOutputStream, value: Int) { out.write(value ushr 8); out.write(value and 255) }
        val name = host.toByteArray(Charsets.US_ASCII)
        val ext = ByteArrayOutputStream().apply {
            u16(this, 0); u16(this, 5 + name.size); u16(this, 3 + name.size)
            write(0); u16(this, name.size); write(name)
        }.toByteArray()
        val body = ByteArrayOutputStream().apply {
            write(byteArrayOf(3, 3)); write(ByteArray(32) { 1 }); write(0)
            u16(this, 2); u16(this, 0x1301); write(1); write(0); u16(this, ext.size); write(ext)
        }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(byteArrayOf(22, 3, 1)); u16(this, 4 + body.size); write(1)
            write(0); u16(this, body.size); write(body)
        }.toByteArray()
    }

    @Test fun parsesRealWireSniAcrossRecordBoundariesAndRejectsOnlyExplicitMismatches() {
        val wire = hello("origin.example.org")
        assertEquals("origin.example.org", VlessDeceptionSocket.clientHelloSni(wire))
        assertEquals(18, requireNotNull(VlessDeceptionSocket.clientHelloSniLength(wire)))
        val split = wire.size - 8
        val fragmented = wire.copyOfRange(0, split) + byteArrayOf(22, 3, 1,
            ((wire.size - split) ushr 8).toByte(), (wire.size - split).toByte()) + wire.copyOfRange(split, wire.size)
        fragmented[3] = ((split - 5) ushr 8).toByte(); fragmented[4] = (split - 5).toByte()
        assertEquals("origin.example.org", VlessDeceptionSocket.clientHelloSni(fragmented))
        VlessDeceptionSocket.validateCoverSni(fragmented, "")
        VlessDeceptionSocket.validateCoverSni(fragmented, "cover.example.org")
        try { VlessDeceptionSocket.validateCoverSni(fragmented, "origin.example.org"); fail("same cover accepted") } catch (e: java.net.SocketException) { assertTrue(e.message!!.contains("equals")) }
        try { VlessDeceptionSocket.validateCoverSni(fragmented, "this-cover-is-too-long.example.org"); fail("long cover accepted") } catch (e: java.net.SocketException) { assertTrue(e.message!!.contains("too long")) }
    }

    @Test fun onlyTopLevelMssRequiresNativeBeforeSynAndStatusesRemainDistinct() {
        assertFalse(VlessDesyncEngine.deceptionNeedsMss("fake,split(midsld)"))
        assertFalse(VlessDesyncEngine.deceptionNeedsMss("fake(ttl=5,mss(88)),split(sni)"))
        assertTrue(VlessDesyncEngine.deceptionNeedsMss("fake,split(sni),mss(512)"))
        assertTrue(VlessDesyncEngine.deceptionNeedsMss("MSS (88),fake"))
        val native = com.arena.vpn.shroudly.ShroudlyNative
        assertTrue(native.deceptionFailureMessage(-2, "fake").contains("unsupported recipe"))
        assertTrue(native.deceptionFailureMessage(-1, "fake", true).contains("private/loopback"))
        assertTrue(native.deceptionFailureMessage(-1, "fake(md5)").contains("TCP_MD5SIG"))
        assertTrue(native.deceptionFailureMessage(-3, "fake").contains("never replayed"))
    }

    @Test fun providerCannotSilentlyBypassTheTransaction() {
        val peer = Peer()
        val socket = VlessDeceptionSocket(peer) { fail("No write was requested") }
        try { socket.requireReleased(); fail("Unexecuted transaction was accepted") } catch (_: IOException) { }
        assertTrue(peer.closedByOwner)
    }

    @Test fun preservesTrailingRecordsAndExactSourceRange() {
        val peer = Peer()
        var observed: ByteArray? = null
        val socket = VlessDeceptionSocket(peer) { observed = it }
        val source = byteArrayOf(9, 9) + record + byteArrayOf(40, 41) + byteArrayOf(8, 8)
        socket.getOutputStream().write(source, 2, record.size + 2)
        assertArrayEquals(record, observed)
        assertArrayEquals(byteArrayOf(40, 41), peer.received.toByteArray())
        assertArrayEquals(byteArrayOf(9, 9) + record + byteArrayOf(40, 41, 8, 8), source)
    }

    @Test fun failureClosesTransportWithoutReplayOrSendingTail() {
        val peer = Peer()
        var calls = 0
        val socket = VlessDeceptionSocket(peer) { calls++; throw IOException("Partial native send") }
        try { socket.getOutputStream().write(record + byteArrayOf(99)); fail("Accepted failed transaction") } catch (_: IOException) { }
        assertTrue(peer.closedByOwner)
        assertEquals(0, peer.received.size())
        try { socket.getOutputStream().write(record); fail("Replayed failed transaction") } catch (_: IOException) { }
        assertEquals(1, calls)
    }

    @Test fun invalidFirstRecordClosesBeforeAnySend() {
        listOf(byteArrayOf(71, 69, 84, 32, 47), byteArrayOf(22, 3, 1, 0, 0)).forEach { bytes ->
            val peer = Peer()
            val socket = VlessDeceptionSocket(peer) { fail("Invalid input reached native transaction") }
            try { socket.getOutputStream().write(bytes); fail("Accepted invalid TLS") } catch (_: IllegalArgumentException) { }
            assertTrue(peer.closedByOwner)
            assertEquals(0, peer.received.size())
        }
    }

    @Test fun explicitUriPreservesIdentityAndLeavesBaseDefaultOff() {
        val original = VlessWsConfig.parse(base).getOrThrow()
        assertFalse(original.usesDeception)
        val uri = VlessWsConfig.rebuildUri(base, deceptionDslOverride = "fake,split(midsld),mss(512)").getOrThrow()
        val selected = VlessWsConfig.parse(uri).getOrThrow()
        assertTrue(selected.usesDeception)
        assertEquals("fake,split(midsld),mss(512)", selected.deceptionDsl)
        assertEquals(original.effectiveSni(), selected.effectiveSni())
        assertEquals(original.effectiveHostHeader(), selected.effectiveHostHeader())
        assertEquals(original.uuidHex, selected.uuidHex)
        assertEquals(original.wsPath, selected.wsPath)
        assertFalse(selected.allowInsecure)
        assertFalse(VlessWsConfig.parse(VlessWsConfig.rebuildUri(uri, deceptionDslOverride = "").getOrThrow()).getOrThrow().usesDeception)
    }

    @Test fun copiedConfigAndTlsLadderDoNotSilentlyReuseClassicState() {
        val original = VlessWsConfig.parse(base).getOrThrow()
        val selected = original.copy(deceptionDsl = "fake")
        assertNotEquals(original, selected)
        assertEquals(selected, original.copy(deceptionDsl = "fake"))
        assertEquals(selected.hashCode(), original.copy(deceptionDsl = "fake").hashCode())
        TlsRecordSplitMode.entries.forEach { mode ->
            assertEquals(listOf(TlsHandshakeFlavor.RECORD_SPLIT),
                VlessWsEngineSession.buildTlsFlavorLadder("deception-test", mode, embeddedDesyncEnabled = selected.usesEmbeddedDesync))
        }
        assertEquals(listOf(TlsHandshakeFlavor.UNSPLIT),
            VlessWsEngineSession.buildTlsFlavorLadder("base-test", TlsRecordSplitMode.NEVER_SPLIT))
    }

    @Test fun ordinarySocksListenerLifecycleStillWorksInEachMode() {
        listOf(base, "$base&desync=auto", "$base&deception=on").forEach { uri ->
            val engine = VlessWsEngineSession(VlessWsConfig.parse(uri).getOrThrow(), warmPoolEnabled = false)
            try {
                val port = engine.start(preferredPort = 0).getOrThrow()
                assertTrue(port > 0)
                assertEquals(port, engine.boundSocksPort)
                assertEquals(0, engine.boundHttpPort)
            } finally { engine.stop() }
            assertEquals(0, engine.boundSocksPort)
            assertEquals(0, engine.boundHttpPort)
        }
    }

    @Test fun retiredRelayLinksFailExplicitlyWithoutChangingTopology() {
        listOf("18443", "80", "abc", "off", "-1").forEach { port ->
            listOf("", "&deception=on").forEach { mode ->
                val result = VlessWsConfig.parse("$base&sni_forwarder=$port$mode")
                assertTrue(result.isFailure)
                assertTrue(result.exceptionOrNull()!!.message!!.contains("removed"))
            }
        }
        val inactive = "$base&sni_forwarder=0"
        assertFalse(VlessWsConfig.parse(inactive).getOrThrow().usesDeception)
        assertFalse(VlessWsConfig.rebuildUri(inactive).getOrThrow().contains("sni_forwarder"))
        assertFalse(VlessWsConfig.rewriteUriWithCleanEndpoint(inactive, "192.0.2.1:443").getOrThrow().contains("sni_forwarder"))
    }

    @Test fun oldFrontAliasIsImportOnlyAndKeepsRealIdentityOnEdit() {
        val oldUri = "$base&front_sni=front.example.org&sni_forwarder=0&desync_sni=cover.example.org&desync_ttl=4"
        val old = VlessWsConfig.parse(oldUri).getOrThrow()
        assertEquals("front.example.org", old.effectiveSni())
        listOf(VlessWsConfig.rebuildUri(oldUri).getOrThrow(),
            VlessWsConfig.rewriteUriWithCleanEndpoint(oldUri, "192.0.2.1:443").getOrThrow()).forEach { uri ->
            assertFalse(uri.contains("front_sni"))
            assertFalse(uri.contains("sni_forwarder"))
            val edited = VlessWsConfig.parse(uri).getOrThrow()
            assertEquals(old.effectiveSni(), edited.effectiveSni())
            assertEquals(old.effectiveHostHeader(), edited.effectiveHostHeader())
            assertEquals(old.uuidHex, edited.uuidHex)
            assertEquals(old.wsPath, edited.wsPath)
            assertEquals("cover.example.org", edited.desyncFakeSni)
            assertEquals(4, edited.desyncFakeTtl)
            assertFalse(edited.allowInsecure)
            assertFalse(edited.usesDeception)
        }
        assertEquals("new.example.org", VlessWsConfig.parse(VlessWsConfig.rebuildUri(oldUri,
            sniOverride = "new.example.org").getOrThrow()).getOrThrow().effectiveSni())
        listOf("&desync_ttl=1", "&desync_ttl=garbage", "&desync_sni=bad%0Dhost").forEach {
            assertTrue(VlessWsConfig.parse(base + it).isFailure)
        }
    }

    @Test fun conflictsAreRefusedInsteadOfSilentlyChainingOrFallingBack() {
        listOf("&desync=auto", "&desync=7", "&tlssplit=engine", "&sni_forwarder=18443", "&security=none").forEach { conflict ->
            assertTrue(conflict, VlessWsConfig.parse("$base&deception=on$conflict").isFailure)
        }
        val selected = VlessWsConfig.parse("$base&deception=on").getOrThrow()
        assertTrue(VlessWsConfig.rebuildUri(selected.rawUri, desyncOverride = "auto").isFailure)
        assertTrue(VlessWsConfig.rebuildUri(selected.rawUri, tlsRecordSplitOverride = TlsRecordSplitMode.ENGINE).isFailure)
        try {
            VlessWsEngineSession(selected, shroudlyFrontPort = 19090)
            fail("Independent transaction silently became a SOCKS chain")
        } catch (_: IllegalArgumentException) { }
        // Existing topology still constructs normally when the new mode is absent.
        VlessWsEngineSession(VlessWsConfig.parse(base).getOrThrow(), shroudlyFrontPort = 19090).stop()
    }
}
