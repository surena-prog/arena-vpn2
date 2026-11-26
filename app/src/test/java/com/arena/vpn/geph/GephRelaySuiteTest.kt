package com.arena.vpn.geph

import com.arena.vpn.core.AetherCommandBuilder
import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.*
import com.arena.vpn.service.AutoPilotSupervisor
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyChainPlanner
import com.arena.vpn.shroudly.ShroudlyChainTarget
import com.arena.vpn.shroudly.ShroudlySocksAuth
import org.junit.Assert.*
import org.junit.Test
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class GephRelaySuiteTest {

    @Test
    fun `GP-03 CLI args and URI roundtrip preserve Geph5 topology while strictly redacting Plus secret`() {
        val argsWithUpstream = GephRelaySession.buildCliArgs(
            binaryPath = "/data/app/lib/arm64/libgeph5.so",
            socks5Listen = "127.0.0.1:1824",
            httpListen = "127.0.0.1:1820",
            stateDirPath = "/tmp/arena-geph-state-test",
            region = "NL",
            directExit = "",
            upstreamSocksPort = 10808,
            forceTcpBridges = true
        )

        assertTrue(argsWithUpstream.contains("--socks5-listen"))
        assertTrue(argsWithUpstream.contains("127.0.0.1:1824"))
        assertTrue(argsWithUpstream.contains("--http-listen"))
        assertTrue(argsWithUpstream.contains("127.0.0.1:1820"))
        assertTrue(argsWithUpstream.contains("--region"))
        assertTrue(argsWithUpstream.contains("NL"))
        assertTrue(argsWithUpstream.contains("--upstream-socks5"))
        assertTrue(argsWithUpstream.contains("127.0.0.1:10808"))
        assertTrue(argsWithUpstream.contains("--country-hint"))
        assertTrue(argsWithUpstream.contains("auto"))
        assertTrue(argsWithUpstream.contains("--force-tcp-bridges"))

        val argsDirectIr = GephRelaySession.buildCliArgs(
            binaryPath = "/data/app/lib/arm64/libgeph5.so",
            socks5Listen = "127.0.0.1:1824",
            stateDirPath = "/tmp/arena-geph-state-test",
            wifiModemGuard = true
        )
        assertTrue(argsDirectIr.contains("IR"))
        assertTrue(argsDirectIr.contains("--region"))
        assertTrue(argsDirectIr.contains("auto"))
        val argsPinnedExit = GephRelaySession.buildCliArgs(
            binaryPath = "geph5-relay",
            socks5Listen = "127.0.0.1:1824",
            stateDirPath = "/tmp/arena-geph-state-test",
            region = "NL",
            directExit = "example.com:443"
        )
        assertTrue(argsPinnedExit.contains("--direct-exit"))
        assertTrue(argsPinnedExit.contains("example.com:443"))
        assertFalse(argsPinnedExit.contains("--region"))
        assertTrue("Direct Wi-Fi must pass --wifi-modem-guard", argsDirectIr.contains("--wifi-modem-guard"))
        assertFalse(
            "Chained upstream SOCKS5 must not throttle via --wifi-modem-guard",
            GephRelaySession.buildCliArgs(
                binaryPath = "/data/app/lib/arm64/libgeph5.so",
                socks5Listen = "127.0.0.1:1824",
                stateDirPath = "/tmp/arena-geph-state-test",
                upstreamSocksPort = 10808,
                wifiModemGuard = true
            ).contains("--wifi-modem-guard")
        )

        // Standalone Geph5 profile with sensitive Plus secret
        val secret = "SUPER_SECRET_GEPH_PLUS_TOKEN_998877"
        val standalone = ArenaProfile(
            name = "Geph5 NL Plus",
            protocol = AetherProtocol.GEPH_ONLY,
            gephRegion = "NL",
            gephPlusSecret = secret,
            gephForceTcpBridges = true,
            domesticIrDirect = true
        )
        assertFalse("Plus secret makes profile full-speed tier", standalone.isGephFreeTier())
        assertTrue("Empty secret & directExit means Free Lifeline tier", standalone.copy(gephPlusSecret = "").isGephFreeTier())

        val exportedUri = AetherCommandBuilder.exportProfileUri(standalone)
        val exportedCli = AetherCommandBuilder.exportPortableCliCommand(standalone)
        val exportedLegacy = AetherCommandBuilder.exportLegacyArenaUri(standalone)

        assertFalse("aether:// URI must never leak gephPlusSecret", exportedUri.contains(secret))
        assertFalse("CLI command must never leak gephPlusSecret", exportedCli.contains(secret))
        assertFalse("Legacy arena:// URI must never leak gephPlusSecret", exportedLegacy.contains(secret))

        val importedFromUri = AetherCommandBuilder.importProfileText(exportedUri).getOrThrow()
        assertEquals(AetherProtocol.GEPH_ONLY, importedFromUri.protocol)
        assertEquals("NL", importedFromUri.gephRegion)
        assertTrue(importedFromUri.gephForceTcpBridges)
        assertEquals("", importedFromUri.gephPlusSecret)

        val importedFromCli = AetherCommandBuilder.importProfileText(exportedCli).getOrThrow()
        assertEquals(AetherProtocol.GEPH_ONLY, importedFromCli.protocol)
        assertEquals("NL", importedFromCli.gephRegion)
        assertTrue(importedFromCli.gephForceTcpBridges)
        assertEquals("", importedFromCli.gephPlusSecret)

        val importedLegacy = AetherCommandBuilder.importProfileText(exportedLegacy).getOrThrow()
        assertEquals("", importedLegacy.gephPlusSecret)

        // Reverse Geph5 -> MASQUE must coerce MASQUE_H3 to --h2 over TCP SOCKS5 carrier
        val reverseProfile = ArenaProfile(
            name = "Geph5 Reverse MASQUE",
            protocol = AetherProtocol.MASQUE_H3,
            gephChainMode = GephChainMode.REVERSE_OUTSIDE_TUNNEL,
            gephRegion = "FR"
        )
        val tmpDir = Files.createTempDirectory("arena-geph-plan").toFile()
        try {
            val plan = AetherCommandBuilder.build(
                profile = reverseProfile,
                settings = GlobalSettings(),
                filesDir = tmpDir,
                nativeLibDir = "/data/local/tmp",
                writeSideEffects = false
            )
            assertTrue("Reverse Geph5 overlay must force --h2 for MASQUE", plan.cliArgs.contains("--h2"))
            assertFalse("Reverse Geph5 -> WARP exits via full WARP UDP/TCP", plan.exitIsTcpOnlyOverlay)

            // Inside chain WARP -> Geph5 (Free tier) targets gephBindPort (1824) and sets tcpOnlyOverlay = true
            val insideChainFree = ArenaProfile(
                name = "WARP to Geph5",
                protocol = AetherProtocol.MASQUE_H3,
                gephChainMode = GephChainMode.CHAIN_INSIDE_TUNNEL,
                gephRegion = "DE"
            )
            val insidePlan = AetherCommandBuilder.build(
                profile = insideChainFree,
                settings = GlobalSettings(gephBindPort = 1824),
                filesDir = tmpDir,
                nativeLibDir = "/data/local/tmp",
                writeSideEffects = false
            )
            assertEquals(1824, insidePlan.tunTargetSocksPort)
            assertFalse("Geph5 uses unified SOCKS5 UDP ASSOCIATE + MapDNS on both tiers", insidePlan.exitIsTcpOnlyOverlay)

            // Verify hev-socks5-tunnel YAML uses isolated RFC 2544 198.19.0.0/16 (never ISP CGNAT 100.64.0.0/10!)
            val auth = ShroudlySocksAuth.random()
            val tcpOverlayYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
                socksPort = 1824,
                mtu = 1360,
                enableIpv6 = false,
                enableMapDns = true,
                tcpOnlyOverlay = true,
                socksAuth = auth
            )
            assertTrue(tcpOverlayYaml.contains("udp: 'tcp'"))
            assertTrue(tcpOverlayYaml.contains("username: '${auth.user}'"))
            assertTrue(tcpOverlayYaml.contains("password: '${auth.pass}'"))
            assertTrue(tcpOverlayYaml.contains("network: 198.19.0.0"))
            assertTrue(tcpOverlayYaml.contains("netmask: 255.255.0.0"))
            assertFalse("mapdns must never collide with ISP CGNAT 100.64.0.0/10", tcpOverlayYaml.contains("100.64.0.0"))

            val gephYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
                socksPort = 1824,
                mtu = 1360,
                enableIpv6 = true,
                enableMapDns = true,
                tcpOnlyOverlay = false,
                socksAuth = auth
            )
            assertTrue(gephYaml.contains("udp: 'udp'"))
            assertTrue(gephYaml.contains("network: 198.19.0.0"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `GP-03 JSON event parser decodes stage pow connected stats warn and error accurately`() {
        val pow = GephRelayEvent.parseLine(
            """{"event":"pow","difficulty":18,"progress":0.625,"elapsed_ms":420}"""
        ) as GephRelayEvent.Pow
        assertEquals(18, pow.difficulty)
        assertEquals(0.625, pow.progress, 0.0001)
        assertEquals(420L, pow.elapsedMs)

        val stage = GephRelayEvent.parseLine(
            """{"event":"stage","phase":"fetching_routes","detail":"Racing 4 broker fronts"}"""
        ) as GephRelayEvent.Stage
        assertEquals("fetching_routes", stage.phase)
        assertEquals("Racing 4 broker fronts", stage.detail)

        val connFree = GephRelayEvent.parseLine(
            """{"event":"connected","socks5":"127.0.0.1:1824","http":"","exit_country":"nl","exit_city":"Amsterdam","bridge_proto":"ObfsTls","bridge_addr":"198.51.100.44:443","tier":"free"}"""
        ) as GephRelayEvent.Connected
        assertEquals("NL", connFree.exitCountry)
        assertEquals("Amsterdam", connFree.exitCity)
        assertEquals("free", connFree.tier)

        val stats = GephRelayEvent.parseLine(
            """{"event":"stats","tx_bytes":65536,"rx_bytes":524288,"ping_ms":94,"active_sessions":3,"tier":"plus"}"""
        ) as GephRelayEvent.Stats
        assertEquals(65536L, stats.txBytes)
        assertEquals(524288L, stats.rxBytes)
        assertEquals(94L, stats.pingMs)
        assertEquals(3, stats.activeSessions)
        assertEquals("plus", stats.tier)

        val warn = GephRelayEvent.parseLine(
            """{"event":"warn","code":"bridge_redial","msg":"re-dialing bridge"}"""
        ) as GephRelayEvent.Warn
        assertEquals("re-dialing bridge", warn.msg)

        val err = GephRelayEvent.parseLine(
            """{"event":"error","code":"pow_failed","msg":"puzzle rejected"}"""
        ) as GephRelayEvent.Error
        assertEquals("puzzle rejected", err.msg)

        val snap = GephRelaySnapshot(
            connected = true,
            exitCountry = "NL",
            exitCity = "Amsterdam",
            pingMs = 94L,
            tier = "plus"
        )
        assertTrue(snap.isFullSpeedTier)
        assertEquals("NL • Amsterdam", snap.exitRelay)
        assertEquals(94L, snap.rttMs)

        assertNull(GephRelayEvent.parseLine("not-json-at-all"))
    }

    @Test
    fun `GP-03 8-topology planner AutoPilot and non-destructive starter migration cover all Geph5 paths`() {
        val baseSettings = GlobalSettings(
            shroudlyChainMode = ShroudlyChainMode.GEPH,
            shroudlyChainGephRegion = "fr",
            gephBindPort = 1824
        )
        assertTrue(ShroudlyChainPlanner.reservedPortsFor(baseSettings).contains(1824))

        // 1. Shroudly -> Geph5
        val shroudlyGephPlan = ShroudlyChainPlanner.buildForShroudlyMode(
            settings = baseSettings,
            activeProfile = ArenaProfile(gephPlusSecret = "plus-xyz"),
            shroudlyPort = 10999
        )
        assertEquals(ShroudlyChainMode.GEPH, shroudlyGephPlan.chainMode)
        assertTrue(shroudlyGephPlan.chainTarget is ShroudlyChainTarget.GephRelay)
        assertEquals(AetherProtocol.GEPH_ONLY, shroudlyGephPlan.baseProfile.protocol)
        assertEquals("FR", shroudlyGephPlan.baseProfile.gephRegion)
        assertEquals("plus-xyz", shroudlyGephPlan.baseProfile.gephPlusSecret)
        assertEquals("socks5://127.0.0.1:10999", shroudlyGephPlan.baseProfile.upstreamProxy)

        // 2. VLESS -> Geph5 & Aether(Geph5) -> VLESS (`VlessAetherHop.GEPH_AUTO`)
        val vlessGephSettings = baseSettings.copy(vlessLabAetherHop = VlessAetherHop.GEPH_AUTO)
        val vlessToGeph = ShroudlyChainPlanner.buildForVlessToAether(
            settings = vlessGephSettings,
            activeProfile = ArenaProfile(),
            vlessLocalSocksPort = 11001,
            vlessRemark = "Worker-1"
        )
        assertEquals(AetherProtocol.GEPH_ONLY, vlessToGeph.steps.first().candidateProfile.protocol)

        val directGephToVless = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = vlessGephSettings,
            activeProfile = ArenaProfile(),
            shroudlyFrontPort = 0
        )
        assertEquals(AetherProtocol.GEPH_ONLY, directGephToVless.single().candidateProfile.protocol)

        val shroudlyGephToVless = ShroudlyChainPlanner.buildAetherBridgeStepsForVless(
            settings = vlessGephSettings,
            activeProfile = ArenaProfile(),
            shroudlyFrontPort = 10999
        )
        assertEquals(AetherProtocol.GEPH_ONLY, shroudlyGephToVless.single().candidateProfile.protocol)
        assertEquals("socks5://127.0.0.1:10999", shroudlyGephToVless.single().candidateProfile.upstreamProxy)

        // 3. Auto-Pilot includes Geph5 Lifeline fallback & honors explicit GEPH_ONLY
        val autoCascade = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = ArenaProfile(name = "Default MASQUE"),
            settings = GlobalSettings(autoPilotEnabled = true),
            diagnosis = null,
            cachedSlot = null
        )
        assertTrue(autoCascade.any { it.candidateProfile.protocol == AetherProtocol.GEPH_ONLY })

        val explicitGeph = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = ArenaProfile(name = "My Geph5", protocol = AetherProtocol.GEPH_ONLY),
            settings = GlobalSettings(autoPilotEnabled = true),
            diagnosis = NetworkDiagnosisResult(
                udpQuicReachable = false,
                tcpTlsFragmentReachable = false,
                cloudflareEdgeReachable = false,
                recommendedStrategy = RecommendedStrategy.EMERGENCY_OVERLAY
            ),
            cachedSlot = null
        )
        assertEquals(AetherProtocol.GEPH_ONLY, explicitGeph.first().candidateProfile.protocol)

        // 4. Starter store & non-destructive upgrade migration
        val starter = ArenaRepository.createStarterStore(AppLanguage.PERSIAN)
        assertEquals("preset-masque-h3", starter.activeProfileId)
        assertTrue(starter.profiles.any { it.id == "preset-geph5-lifeline" && it.protocol == AetherProtocol.GEPH_ONLY })

        val upgradeDir = Files.createTempDirectory("arena-geph-upgrade").toFile()
        try {
            val preGephStore = starter.copy(
                activeProfileId = "preset-wireguard",
                profiles = starter.profiles.filterNot { it.id == "preset-geph5-lifeline" }
            )
            ArenaRepository.saveStoreToDir(upgradeDir, preGephStore)
            val migrated = ArenaRepository.loadStoreFromDir(upgradeDir)
            assertEquals("Active profile ID must never change during migration", "preset-wireguard", migrated.activeProfileId)
            assertTrue(migrated.profiles.any { it.id == "preset-geph5-lifeline" })
        } finally {
            upgradeDir.deleteRecursively()
        }
    }

    @Test
    fun `GP-03 Edge router enforces SOCKS5 auth excludes mapdns CGNAT blocks ads and tunnels foreign hosts`() {
        // Verify mapdns 100.64.0.0/10 and TUN 198.18.0.0/15 are NEVER treated as private/loopback bypass!
        assertFalse(GephRelaySession.isPrivateOrLoopbackHost("100.64.0.42"))
        assertFalse(GephRelaySession.isPrivateOrLoopbackHost("100.127.255.1"))
        assertFalse(GephRelaySession.isPrivateOrLoopbackHost("198.18.0.2"))
        assertTrue(GephRelaySession.isPrivateOrLoopbackHost("192.168.1.1"))
        assertTrue(GephRelaySession.isPrivateOrLoopbackHost("127.0.0.1"))

        val echoServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val upstreamSocks = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val upstreamHit = AtomicBoolean(false)
        val running = AtomicBoolean(true)

        val echoThread = Thread {
            while (running.get()) {
                val s = runCatching { echoServer.accept() }.getOrNull() ?: break
                Thread {
                    s.use { sock ->
                        val inp = sock.getInputStream()
                        val out = sock.getOutputStream()
                        val buf = ByteArray(64)
                        val n = inp.read(buf)
                        if (n > 0) {
                            out.write("GEPH-ECHO:".toByteArray() + buf.copyOf(n))
                            out.flush()
                        }
                    }
                }.start()
            }
        }
        echoThread.isDaemon = true
        echoThread.start()

        val upstreamThread = Thread {
            while (running.get()) {
                val s = runCatching { upstreamSocks.accept() }.getOrNull() ?: break
                Thread {
                    s.use { client ->
                        val inp = client.getInputStream()
                        val out = client.getOutputStream()
                        val ver = inp.read()
                        if (ver != 0x05) return@use
                        val nMethods = inp.read()
                        readExact(inp, nMethods)
                        out.write(byteArrayOf(0x05, 0x00))
                        out.flush()

                        val reqHdr = readExact(inp, 4)
                        if (reqHdr[1].toInt() != 0x01) return@use
                        val host = when (reqHdr[3].toInt() and 0xFF) {
                            0x01 -> InetAddress.getByAddress(readExact(inp, 4)).hostAddress!!
                            0x03 -> {
                                val len = inp.read()
                                String(readExact(inp, len), Charsets.UTF_8)
                            }
                            else -> return@use
                        }
                        val portBytes = readExact(inp, 2)
                        val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
                        upstreamHit.set(true)
                        // Resolve mock foreign domain `echo.foreign-test.example` to 127.0.0.1 inside mock exit
                        val connectHost = if (host == "echo.foreign-test.example") "127.0.0.1" else host
                        Socket().use { remote ->
                            remote.connect(InetSocketAddress(connectHost, port), 3000)
                            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                            out.flush()
                            val downDone = CountDownLatch(1)
                            Thread {
                                runCatching { remote.getInputStream().copyTo(out); out.flush() }
                                downDone.countDown()
                            }.start()
                            runCatching {
                                val b = ByteArray(64)
                                val r = inp.read(b)
                                if (r > 0) {
                                    remote.getOutputStream().write(b, 0, r)
                                    remote.getOutputStream().flush()
                                }
                                remote.shutdownOutput()
                            }
                            downDone.await(2, TimeUnit.SECONDS)
                        }
                    }
                }.start()
            }
        }
        upstreamThread.isDaemon = true
        upstreamThread.start()

        val tmpDir = Files.createTempDirectory("arena-geph-edge").toFile()
        val matcher = ShroudlyAdBlocker.buildMatcherFromLines(sequenceOf("||ads.blocked-test.example^"))
        val session = GephRelaySession(
            nativeLibDir = tmpDir.absolutePath,
            stateDir = tmpDir,
            enableEdgeRouting = true,
            bypassDomesticIr = true,
            blockAds = true,
            adBlockMatcher = matcher
        )

        try {
            val edgePort = session.startEdgeRouterOnlyForTest(
                upstreamTestSocksPort = upstreamSocks.localPort,
                requireSocksAuth = true
            )
            val auth = session.sessionAuth!!

            // 1. Unauthenticated client must be rejected (0xFF)
            Socket("127.0.0.1", edgePort).use { unauth ->
                unauth.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                val reply = readExact(unauth.getInputStream(), 2)
                assertEquals(0xFF, reply[1].toInt() and 0xFF)
            }

            // 2. Authenticated client to blocked ad domain must receive non-zero REP and increment adsBlocked
            Socket("127.0.0.1", edgePort).use { adSock ->
                socks5AuthHandshake(adSock, auth)
                val domain = "ads.blocked-test.example".toByteArray(Charsets.UTF_8)
                val req = ByteArray(4 + 1 + domain.size + 2)
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
                req[4] = domain.size.toByte()
                System.arraycopy(domain, 0, req, 5, domain.size)
                req[5 + domain.size] = 0x01; req[6 + domain.size] = 0xBB.toByte() // 443
                adSock.getOutputStream().write(req)
                val rep = readExact(adSock.getInputStream(), 4)
                assertNotEquals(0x00, rep[1].toInt() and 0xFF)
            }
            assertEquals(1L, session.snapshot().adsBlocked)

            // 3. Authenticated client to foreign domain tunnels through upstream libgeph5 SOCKS5 -> echoServer
            Socket("127.0.0.1", edgePort).use { tunSock ->
                socks5AuthHandshake(tunSock, auth)
                val pHi = ((echoServer.localPort ushr 8) and 0xFF).toByte()
                val pLo = (echoServer.localPort and 0xFF).toByte()
                val hostBytes = "echo.foreign-test.example".toByteArray(Charsets.UTF_8)
                val req = byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) + hostBytes + byteArrayOf(pHi, pLo)
                tunSock.getOutputStream().write(req)
                val rep = readExact(tunSock.getInputStream(), 10)
                assertEquals(0x00, rep[1].toInt() and 0xFF)
                tunSock.getOutputStream().write("PING".toByteArray())
                tunSock.getOutputStream().flush()
                val echoed = ByteArray(32)
                val n = tunSock.getInputStream().read(echoed)
                assertEquals("GEPH-ECHO:PING", String(echoed, 0, n))
            }
            assertTrue("Upstream libgeph5 SOCKS5 must carry foreign hostname traffic", upstreamHit.get())
            assertTrue(session.snapshot().downBytes > 0L)
        } finally {
            running.set(false)
            val t0 = System.currentTimeMillis()
            session.stop()
            val stopElapsed = System.currentTimeMillis() - t0
            assertTrue("Edge router stop must complete cleanly in <1000ms (was ${stopElapsed}ms)", stopElapsed < 1000L)
            runCatching { echoServer.close() }
            runCatching { upstreamSocks.close() }
            tmpDir.deleteRecursively()
        }
    }

    private fun socks5AuthHandshake(sock: Socket, auth: ShroudlySocksAuth) {
        val out = sock.getOutputStream()
        val inp = sock.getInputStream()
        out.write(byteArrayOf(0x05, 0x01, 0x02))
        out.flush()
        val methodReply = readExact(inp, 2)
        assertEquals(0x02, methodReply[1].toInt() and 0xFF)
        val u = auth.user.toByteArray(Charsets.UTF_8)
        val p = auth.pass.toByteArray(Charsets.UTF_8)
        val authReq = ByteArray(3 + u.size + p.size)
        authReq[0] = 0x01
        authReq[1] = u.size.toByte()
        System.arraycopy(u, 0, authReq, 2, u.size)
        authReq[2 + u.size] = p.size.toByte()
        System.arraycopy(p, 0, authReq, 3 + u.size, p.size)
        out.write(authReq)
        out.flush()
        val authReply = readExact(inp, 2)
        assertEquals(0x00, authReply[1].toInt() and 0xFF)
    }

    private fun readExact(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(buf, off, n - off)
            if (r < 0) error("Unexpected EOF")
            off += r
        }
        return buf
    }

    @Test
    fun `BUG-2026-025 edge router swallows abrupt client EOFs without leaking to UncaughtExceptionHandler`() {
        val tmpDir = Files.createTempDirectory("arena-geph-eof-guard").toFile()
        val prevHandler = Thread.getDefaultUncaughtExceptionHandler()
        val uncaught = java.util.Collections.synchronizedList(mutableListOf<Throwable>())
        Thread.setDefaultUncaughtExceptionHandler { _, t -> uncaught.add(t) }

        val session = GephRelaySession(
            nativeLibDir = "/data/local/tmp",
            stateDir = tmpDir,
            enableEdgeRouting = true
        )
        try {
            val edgePort = session.startEdgeRouterOnlyForTest(
                upstreamTestSocksPort = 65500,
                requireSocksAuth = true
            )
            val auth = session.sessionAuth!!

            // Rapidly fire truncated / abrupt-EOF client sockets reproducing hot-switch port collisions
            repeat(12) { idx ->
                Socket("127.0.0.1", edgePort).use { s ->
                    s.setSoLinger(true, 0)
                    val out = s.getOutputStream()
                    when (idx % 4) {
                        0 -> Unit // immediate close before greeting
                        1 -> out.write(byteArrayOf(0x05, 0x03, 0x02)) // claims 3 methods, sends 1 -> EOF in readFullyExact
                        2 -> {
                            out.write(byteArrayOf(0x05, 0x01, 0x02))
                            out.flush()
                            readExact(s.getInputStream(), 2)
                            out.write(byteArrayOf(0x01, 0x10, 0x41)) // claims 16-byte username, sends 1 -> EOF
                        }
                        else -> {
                            socks5AuthHandshake(s, auth)
                            out.write(byteArrayOf(0x05, 0x01)) // truncated 4-byte SOCKS5 request header -> EOF
                        }
                    }
                    out.flush()
                }
            }
            Thread.sleep(200L)
            assertTrue(
                "Zero uncaught exceptions may escape geph5-edge-* threads (got: $uncaught)",
                uncaught.isEmpty()
            )
        } finally {
            session.stop()
            Thread.setDefaultUncaughtExceptionHandler(prevHandler)
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `GP-04 readCachedFreeSecret safely parses state_json for 24-digit account backup UI`() {
        val tmpDir = Files.createTempDirectory("arena-geph-secret-backup").toFile()
        try {
            assertEquals("", GephRelaySession.readCachedFreeSecret(tmpDir))

            val gephDir = java.io.File(tmpDir, "geph5").apply { mkdirs() }
            val stateFile = java.io.File(gephDir, "state.json")

            stateFile.writeText("""{"free_secret":null,"auth_tokens":{}}""")
            assertEquals("", GephRelaySession.readCachedFreeSecret(tmpDir))

            stateFile.writeText("""{corrupt json""")
            assertEquals("", GephRelaySession.readCachedFreeSecret(tmpDir))

            val expected24 = "482910375648291037564829"
            stateFile.writeText("""{"free_secret":"  $expected24  ","auth_tokens":{}}""")
            assertEquals(expected24, GephRelaySession.readCachedFreeSecret(tmpDir))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `BUG-2026-027 and BUG-2026-028 handles 24 simultaneous bidirectional TCP streams without deadlock and accepts port-0 UDP ASSOCIATE`() {
        val tmpDir = Files.createTempDirectory("arena-geph-concurrency").toFile()
        val mockUpstream = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
        val mockAlive = AtomicBoolean(true)

        val mockAccept = Thread({
            while (mockAlive.get() && !mockUpstream.isClosed) {
                val up = runCatching { mockUpstream.accept() }.getOrNull() ?: break
                Thread({
                    up.use { sock ->
                        sock.soTimeout = 6_000
                        val inp = sock.getInputStream()
                        val out = sock.getOutputStream()
                        val greet = ByteArray(2)
                        readExact(inp, greet.size).let { System.arraycopy(it, 0, greet, 0, 2) }
                        readExact(inp, greet[1].toInt() and 0xFF)
                        out.write(byteArrayOf(0x05, 0x00))
                        out.flush()

                        val hdr = readExact(inp, 4)
                        val cmd = hdr[1].toInt() and 0xFF
                        when (hdr[3].toInt() and 0xFF) {
                            0x01 -> readExact(inp, 6)
                            0x03 -> {
                                val dLen = inp.read()
                                readExact(inp, dLen + 2)
                            }
                            0x04 -> readExact(inp, 18)
                        }

                        if (cmd == 0x03) {
                            // Bind ephemeral UDP echo socket simulating libgeph5.so UDP ASSOCIATE
                            java.net.DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { udpEcho ->
                                udpEcho.soTimeout = 3_000
                                val p = udpEcho.localPort
                                out.write(
                                    byteArrayOf(
                                        0x05, 0x00, 0x00, 0x01,
                                        127, 0, 0, 1,
                                        ((p ushr 8) and 0xFF).toByte(),
                                        (p and 0xFF).toByte()
                                    )
                                )
                                out.flush()
                                val buf = ByteArray(2048)
                                val pkt = java.net.DatagramPacket(buf, buf.size)
                                if (runCatching { udpEcho.receive(pkt) }.isSuccess) {
                                    udpEcho.send(java.net.DatagramPacket(pkt.data, pkt.offset, pkt.length, pkt.socketAddress))
                                }
                            }
                            return@use
                        }

                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        val buf = ByteArray(4096)
                        while (true) {
                            val n = runCatching { inp.read(buf) }.getOrDefault(-1)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            out.flush()
                        }
                    }
                }, "mock-geph5-conn").apply { isDaemon = true; start() }
            }
        }, "mock-geph5-accept").apply { isDaemon = true; start() }

        val session = GephRelaySession(
            nativeLibDir = "/data/local/tmp",
            stateDir = tmpDir,
            enableEdgeRouting = true
        )
        try {
            val edgePort = session.startEdgeRouterOnlyForTest(
                upstreamTestSocksPort = mockUpstream.localPort,
                requireSocksAuth = true
            )
            val auth = session.sessionAuth!!

            // 1. Hold 24 simultaneous open connections in parallel before ANY socket closes (`BUG-2026-027` reproduction!)
            val concurrency = 24
            val allOpened = CountDownLatch(concurrency)
            val allEchoed = CountDownLatch(concurrency)
            val failures = java.util.Collections.synchronizedList(mutableListOf<Throwable>())

            repeat(concurrency) { idx ->
                Thread({
                    try {
                        Socket("127.0.0.1", edgePort).use { s ->
                            s.soTimeout = 5_000
                            socks5AuthHandshake(s, auth)
                            val domain = "stream-$idx.example.org".toByteArray(Charsets.UTF_8)
                            val out = s.getOutputStream()
                            val inp = s.getInputStream()
                            out.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, domain.size.toByte()))
                            out.write(domain)
                            out.write(byteArrayOf(0x01, 0xBB.toByte()))
                            out.flush()
                            val rep = readExact(inp, 10)
                            assertEquals(0x00, rep[1].toInt() and 0xFF)

                            allOpened.countDown()
                            assertTrue("Timed out opening all 24 simultaneous streams", allOpened.await(4, TimeUnit.SECONDS))

                            // All 24 clients stay open simultaneously waiting for downlink ServerHello echo!
                            val msg = "PING-$idx-PAYLOAD".toByteArray(Charsets.UTF_8)
                            out.write(msg)
                            out.flush()
                            val echoed = readExact(inp, msg.size)
                            assertArrayEquals(msg, echoed)
                            allEchoed.countDown()
                        }
                    } catch (t: Throwable) {
                        failures.add(t)
                        allOpened.countDown()
                        allEchoed.countDown()
                    }
                }, "conc-client-$idx").start()
            }

            assertTrue("Deadlock detected: not all 24 simultaneous streams echoed!", allEchoed.await(6, TimeUnit.SECONDS))
            assertTrue("Stream errors during 24-way concurrency: $failures", failures.isEmpty())

            // 2. Verify RFC 1928 UDP ASSOCIATE (`CMD = 0x03`) with `DST.PORT = 0` succeeds & echoes non-443 UDP (`BUG-2026-028`)
            Socket("127.0.0.1", edgePort).use { ctrl ->
                ctrl.soTimeout = 4_000
                socks5AuthHandshake(ctrl, auth)
                val out = ctrl.getOutputStream()
                val inp = ctrl.getInputStream()
                out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                val udpRep = readExact(inp, 10)
                assertEquals("UDP ASSOCIATE with port=0 must return REP=0x00", 0x00, udpRep[1].toInt() and 0xFF)
                val relayPort = ((udpRep[8].toInt() and 0xFF) shl 8) or (udpRep[9].toInt() and 0xFF)
                assertTrue("UDP relay port must be > 0", relayPort in 1..65535)

                java.net.DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { clientUdp ->
                    clientUdp.soTimeout = 3_000
                    // STUN port 3478 (0x0D96) frame: RSV(2) + FRAG(0) + ATYP=IPv4(1) + 93.184.216.34 + 3478 + payload
                    val stunPayload = "STUN-VOIP-OK".toByteArray(Charsets.UTF_8)
                    val frame = byteArrayOf(
                        0x00, 0x00, 0x00, 0x01,
                        93, 184.toByte(), 216.toByte(), 34,
                        0x0D, 0x96.toByte()
                    ) + stunPayload
                    clientUdp.send(java.net.DatagramPacket(frame, frame.size, InetSocketAddress("127.0.0.1", relayPort)))
                    val rbuf = ByteArray(256)
                    val rpkt = java.net.DatagramPacket(rbuf, rbuf.size)
                    clientUdp.receive(rpkt)
                    val echoedPayload = rbuf.copyOfRange(10, rpkt.length)
                    assertArrayEquals(stunPayload, echoedPayload)
                }
            }

            // 3. Verify CMD = 0x04 (`hev-socks5` FWD_UDP) with `DST.PORT = 0` cleanly returns 0x07 CommandNotSupported
            Socket("127.0.0.1", edgePort).use { s ->
                s.soTimeout = 3_000
                socks5AuthHandshake(s, auth)
                s.getOutputStream().write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                s.getOutputStream().flush()
                val rep = readExact(s.getInputStream(), 10)
                assertEquals(0x07, rep[1].toInt() and 0xFF)
            }
        } finally {
            mockAlive.set(false)
            runCatching { mockUpstream.close() }
            mockAccept.join(500L)
            session.stop()
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `LN-11 CLI override-dns and account rotation JSON parser work deterministically`() {
        val overrides = listOf(
            "fonts.bunny.net=89.187.162.242,185.152.67.159",
            "gcore.com=92.223.84.84"
        )
        val directArgs = GephRelaySession.buildCliArgs(
            binaryPath = "/data/app/lib/arm64/libgeph5.so",
            socks5Listen = "127.0.0.1:1824",
            stateDirPath = "/tmp/geph-state",
            upstreamSocksPort = 0,
            overrideDns = overrides
        )
        val overrideIndices = directArgs.mapIndexedNotNull { i, s -> if (s == "--override-dns") i else null }
        assertEquals(2, overrideIndices.size)
        assertEquals("fonts.bunny.net=89.187.162.242,185.152.67.159", directArgs[overrideIndices[0] + 1])
        assertEquals("gcore.com=92.223.84.84", directArgs[overrideIndices[1] + 1])

        // Chained mode (`upstreamSocksPort > 0`) uses `socks5h://` remote DNS and must NOT inject direct `--override-dns`
        val chainedArgs = GephRelaySession.buildCliArgs(
            binaryPath = "/data/app/lib/arm64/libgeph5.so",
            socks5Listen = "127.0.0.1:1824",
            stateDirPath = "/tmp/geph-state",
            upstreamSocksPort = 10808,
            overrideDns = overrides
        )
        assertFalse(chainedArgs.contains("--override-dns"))

        // Verify structured rotation output line parser
        assertNull(GephRelaySession.parseRotationOutputLine("{\"type\":\"stage\",\"phase\":\"rotate_account\"}"))
        val sampleLine =
            """ARENA_GEPH5_ROTATION_JSON:{"rotated":true,"active_secret":"812345678901234567890123","previous_secret":"998877665544332211009988","user_id":4242,"plus_expires_unix":1800604800,"status_summary":"rotated"}"""
        val parsed = GephRelaySession.parseRotationOutputLine(sampleLine)
        assertNotNull(parsed)
        assertTrue(parsed!!.rotated)
        assertEquals("812345678901234567890123", parsed.activeSecret)
        assertEquals("998877665544332211009988", parsed.previousSecret)
        assertEquals(4242L, parsed.userId)
        assertEquals(1_800_604_800L, parsed.plusExpiresUnix)
        assertEquals("rotated", parsed.statusSummary)
    }

    @Test
    fun `BUG-2026-138 awaitConnected uses monotonic clockMs and extends deadline during active MelPoW`() {
        val tmpDir = Files.createTempDirectory("geph5-clock-test").toFile()
        val mockUpstream = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val session = GephRelaySession(
            nativeLibDir = tmpDir.absolutePath,
            stateDir = tmpDir,
            enableEdgeRouting = true
        )
        try {
            var fakeMonotonicMs = 10_000L
            session.clockMs = {
                fakeMonotonicMs += 400L
                fakeMonotonicMs
            }
            session.startEdgeRouterOnlyForTest(
                upstreamTestSocksPort = mockUpstream.localPort,
                listenHost = "127.0.0.1",
                preferredPort = 0
            )
            session.handleRelayEvent(
                GephRelayEvent.Pow(difficulty = 23, progress = 0.5, elapsedMs = 2_000L)
            )
            val snap = session.awaitConnected(timeoutMs = 2_000L).getOrThrow()
            assertTrue(snap.connected)
        } finally {
            session.stop()
            runCatching { mockUpstream.close() }
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `completed or registering puzzle does not keep PoW deadline alive`() {
        val dir = Files.createTempDirectory("geph-pow-activity").toFile()
        val session = GephRelaySession(nativeLibDir = dir.absolutePath, stateDir = dir)
        try {
            session.clockMs = { 42_000L }
            val field = GephRelaySession::class.java.getDeclaredField("lastPowActivityMs")
            field.isAccessible = true
            val activity = field.get(session) as java.util.concurrent.atomic.AtomicLong
            session.handleRelayEvent(GephRelayEvent.Pow(23, 0.5, 1000L))
            assertEquals(42_000L, activity.get())
            session.handleRelayEvent(GephRelayEvent.Pow(23, 1.0, 2000L))
            session.handleRelayEvent(GephRelayEvent.Pow(23, 1.0, 3000L))
            assertEquals(0L, activity.get())
            session.handleRelayEvent(GephRelayEvent.Pow(23, 0.5, 1000L))
            session.handleRelayEvent(GephRelayEvent.Stage("broker_auth", "Registering solved puzzle"))
            assertEquals(0L, activity.get())
            val registration = GephRelaySession::class.java.getDeclaredField("registrationStartedMs")
            registration.isAccessible = true
            val started = registration.get(session) as java.util.concurrent.atomic.AtomicLong
            assertEquals(42_000L, started.get())
            session.clockMs = { 60_000L }
            session.handleRelayEvent(GephRelayEvent.Stage("broker_auth", "Registering solved puzzle"))
            assertEquals("Repeated registration stages must not renew the deadline", 42_000L, started.get())
        } finally {
            dir.deleteRecursively()
        }
    }

}
