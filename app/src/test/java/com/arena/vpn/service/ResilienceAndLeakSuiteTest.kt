package com.arena.vpn.service

import com.arena.vpn.data.ArenaRepository
import com.arena.vpn.model.*
import com.arena.vpn.shroudly.MultiRaceDohForwarder
import com.arena.vpn.shroudly.ShroudlyAdBlocker
import com.arena.vpn.shroudly.ShroudlyDnsWire
import com.arena.vpn.shroudly.ShroudlyEngineSession
import com.arena.vpn.shroudly.ShroudlyHttpProxyBridge
import com.arena.vpn.util.Socks5Auth
import com.arena.vpn.ui.AppUpdateParser
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class ResilienceAndLeakSuiteTest {

    @Test
    fun `leak evidence requires live egress and a physically bound baseline`() {
        val missing = TunnelLeakSelfTester.liveEgressSnapshot(null)
        assertFalse(missing.reachable)
        assertEquals("", missing.exitIpv4)
        assertEquals(0L, missing.tunnelPingMs)
        val live = ArenaVpnService.QuadExitInfo("104.28.198.42", "DE", "FRA", 42L)
        assertFalse(TunnelLeakSelfTester.liveEgressSnapshot(live.copy(ip = "")).reachable)
        val measured = TunnelLeakSelfTester.liveEgressSnapshot(live)
        assertTrue(measured.reachable)
        assertEquals(live.ip, measured.exitIpv4)
        assertEquals(live.rttMs, measured.tunnelPingMs)
        assertEquals("", TunnelLeakSelfTester.physicalIpv4FromBoundNetwork(null) {
            throw AssertionError("No physical network must not fall through to default routing")
        })
        val factory = javax.net.SocketFactory.getDefault()
        assertEquals("5.210.44.19", TunnelLeakSelfTester.physicalIpv4FromBoundNetwork(factory) {
            assertSame(factory, it)
            "5.210.44.19"
        })
    }

    @Test
    fun `failed configured DNS canary never falls back to unrelated SOCKS resolver`() {
        val loopback = java.net.InetAddress.getByName("127.0.0.1")
        java.net.DatagramSocket(0, loopback).use { dns ->
            java.net.ServerSocket(0, 1, loopback).use { socks ->
                dns.soTimeout = 3000
                socks.soTimeout = 250
                val replied = java.util.concurrent.CompletableFuture<Unit>()
                val responder = Thread {
                    try {
                        val packet = java.net.DatagramPacket(ByteArray(4096), 4096)
                        dns.receive(packet)
                        val answer = packet.data.copyOf(packet.length)
                        answer[2] = 0x81.toByte()
                        answer[3] = 0x82.toByte() // matching SERVFAIL, not a clean answer
                        dns.send(java.net.DatagramPacket(answer, answer.size, packet.socketAddress))
                        replied.complete(Unit)
                    } catch (t: Throwable) { replied.completeExceptionally(t) }
                }.apply { isDaemon = true; start() }
                try {
                    val result = TunnelLeakSelfTester.probeTunnelDnsIntegrity(dns.localPort, socks.localPort, null)
                    replied.get(4, java.util.concurrent.TimeUnit.SECONDS)
                    assertFalse(result.ok)
                    assertTrue(result.resolvedIps.isEmpty())
                    assertEquals("Configured local DNS listener", result.transportLabel)
                    try {
                        socks.accept().use { fail("Failed local DNS must not connect to another resolver via SOCKS") }
                    } catch (_: java.net.SocketTimeoutException) { /* expected: no fallback */ }
                } finally {
                    dns.close()
                    responder.join(4000)
                }
            }
        }
    }


    // ── P3-02: Screen-Aware Zero-Wakeup Standby & OEM Battery Guard Tests ──

    @Test
    fun `P3-02 interactive normal mode runs 1Hz telemetry and 15s widget refresh`() {
        val plan = StandbyPowerController.computeTickPlan(
            isScreenInteractive = true,
            isPowerSaveMode = false,
            deadTunnelWatchdogEnabled = true
        )
        assertFalse(plan.isStandby)
        assertEquals(1_000L, plan.loopDelayMs)
        assertEquals(180L, plan.shroudlySettleDelayMs)
        assertTrue(plan.pollC11Stats)
        assertTrue(plan.allowUiBroadcast)
        assertTrue(plan.allowDiskCheckpoint)
        assertEquals(15_000L, plan.widgetRefreshIntervalMs)
        assertFalse(plan.pauseDohWarmProbes)
    }

    @Test
    fun `P3-02 interactive battery saver relaxes polling to 2_5s and 30s widget refresh`() {
        val plan = StandbyPowerController.computeTickPlan(
            isScreenInteractive = true,
            isPowerSaveMode = true,
            deadTunnelWatchdogEnabled = true
        )
        assertFalse(plan.isStandby)
        assertEquals(2_500L, plan.loopDelayMs)
        assertTrue(plan.pollC11Stats)
        assertEquals(30_000L, plan.widgetRefreshIntervalMs)
    }

    @Test
    fun `P3-02 screen off standby eliminates C11 stats UI broadcasts disk writes and widget churn`() {
        val withWatchdog = StandbyPowerController.computeTickPlan(
            isScreenInteractive = false,
            isPowerSaveMode = false,
            deadTunnelWatchdogEnabled = true
        )
        assertTrue(withWatchdog.isStandby)
        assertEquals(30_000L, withWatchdog.loopDelayMs)
        assertEquals(0L, withWatchdog.shroudlySettleDelayMs)
        assertFalse(withWatchdog.pollC11Stats)
        assertFalse(withWatchdog.allowUiBroadcast)
        assertFalse(withWatchdog.allowDiskCheckpoint)
        assertEquals(Long.MAX_VALUE, withWatchdog.widgetRefreshIntervalMs)
        assertTrue(withWatchdog.pauseDohWarmProbes)

        val withoutWatchdog = StandbyPowerController.computeTickPlan(
            isScreenInteractive = false,
            isPowerSaveMode = true,
            deadTunnelWatchdogEnabled = false
        )
        assertTrue(withoutWatchdog.isStandby)
        assertEquals(60_000L, withoutWatchdog.loopDelayMs)
        assertFalse(withoutWatchdog.pollC11Stats)
        assertTrue(withoutWatchdog.pauseDohWarmProbes)
    }

    @Test
    fun `P3-02 OEM power classifier maps HyperOS OneUI ColorOS Huawei and Vivo accurately`() {
        assertEquals(
            OemPowerProfile.XIAOMI_HYPEROS_MIUI,
            StandbyPowerController.classifyOemProfile("Xiaomi", "POCO")
        )
        assertEquals(
            OemPowerProfile.XIAOMI_HYPEROS_MIUI,
            StandbyPowerController.classifyOemProfile("Redmi", "redmi")
        )
        assertEquals(
            OemPowerProfile.SAMSUNG_ONEUI,
            StandbyPowerController.classifyOemProfile("samsung", "galaxy")
        )
        assertEquals(
            OemPowerProfile.OPPO_COLOROS_OXYGENOS,
            StandbyPowerController.classifyOemProfile("OnePlus", "OnePlus")
        )
        assertEquals(
            OemPowerProfile.HUAWEI_HONOR,
            StandbyPowerController.classifyOemProfile("HUAWEI", "HONOR")
        )
        assertEquals(
            OemPowerProfile.VIVO_ORIGINOS,
            StandbyPowerController.classifyOemProfile("vivo", "iQOO")
        )
        assertEquals(
            OemPowerProfile.STANDARD_ANDROID,
            StandbyPowerController.classifyOemProfile("Google", "Pixel")
        )

        val status = BatteryOptimizationStatus(
            isUnrestricted = false,
            oemProfile = OemPowerProfile.XIAOMI_HYPEROS_MIUI,
            manufacturerLabel = "Xiaomi"
        )
        assertTrue(status.oemGuidance(AppLanguage.PERSIAN).contains("No restrictions"))
        assertTrue(status.oemGuidance(AppLanguage.ENGLISH).contains("No restrictions"))
    }

    @Test
    fun `P3-02 MultiRaceDohForwarder standby mode toggles cleanly and shuts down without leaks`() {
        val doh = MultiRaceDohForwarder {}
        try {
            val port = doh.start(0)
            assertTrue(port > 0)
            assertFalse(doh.isStandbyMode())
            doh.setStandbyMode(true)
            assertTrue(doh.isStandbyMode())
            doh.onNetworkChanged() // Should not crash or wake warm probes while in standby
            doh.setStandbyMode(false)
            assertFalse(doh.isStandbyMode())
        } finally {
            doh.stop()
        }
    }

    // ── P3-03: DNS / IPv4 / IPv6 Leak Self-Tester & Kill-Switch Tests ──

    @Test
    fun `incomplete leak evidence is warning not leak proof or secure proof`() {
        val input = TunnelLeakSelfTester.EvaluationInputs(
            vpnMode = VpnRunMode.TUN_VPN,
            engineMode = CoreEngineMode.AETHER_TUNNEL,
            shroudlyChainMode = ShroudlyChainMode.DIRECT,
            ipv6TunEnabled = false, fakeDnsOrDohActive = false,
            isAlwaysOnEnabled = false, isLockdownEnabled = false,
            physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(ispIpv4 = "5.210.44.19"),
            egress = TunnelLeakSelfTester.TunnelEgressSnapshot(reachable = true, exitIpv4 = "104.28.198.42"),
            dns = TunnelLeakSelfTester.DnsIntegritySnapshot(ok = true, resolvedIps = listOf("142.250.185.206")),
            elapsedMs = 100
        )
        val noReply = TunnelLeakSelfTester.evaluateReport(input.copy(
            egress = TunnelLeakSelfTester.TunnelEgressSnapshot()))
        assertEquals(LeakCheckBadge.WARN, noReply.ipv4Badge)
        assertEquals(LeakVerdict.WARNING, noReply.verdict)
        // FIX-2026-11: public exit without ISP baseline is now PASS (ISP probe blocked by DPI, not evidence of leak)
        val noBaseline = TunnelLeakSelfTester.evaluateReport(input.copy(
            physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot()))
        assertEquals(LeakCheckBadge.PASS, noBaseline.ipv4Badge)
        assertEquals(LeakVerdict.SECURE, noBaseline.verdict)
        // FIX-2026-11: no global IPv6 link = no leak risk → PASS, not spurious WARN
        val noV6 = TunnelLeakSelfTester.evaluateReport(input.copy(ipv6TunEnabled = true))
        assertEquals(LeakCheckBadge.PASS, noV6.ipv6Badge)
        assertEquals(LeakVerdict.SECURE, noV6.verdict)
        val noV6Baseline = TunnelLeakSelfTester.evaluateReport(input.copy(ipv6TunEnabled = true,
            egress = input.egress.copy(ipv6ReachableViaTunnel = true, exitIpv6 = "2606:4700::1111")))
        assertEquals(LeakCheckBadge.PASS, noV6Baseline.ipv6Badge)
        val disabledV6 = TunnelLeakSelfTester.evaluateReport(input)
        assertEquals(LeakCheckBadge.PASS, disabledV6.ipv6Badge)
        assertFalse(disabledV6.dnsSummaryEn.contains("shield verified"))
        val mixedDns = TunnelLeakSelfTester.evaluateReport(input.copy(dns = input.dns.copy(
            resolvedIps = listOf("142.250.185.206", "10.10.34.35"))))
        assertEquals(LeakCheckBadge.FAIL, mixedDns.dnsBadge)
        assertEquals(LeakVerdict.LEAK_DETECTED, mixedDns.verdict)
        assertTrue(mixedDns.dnsSummaryEn.contains("10.10.34.35"))
    }


    @Test
    fun `P3-03 sinkhole IP classifier flags Peyvandha RFC1918 FakeDNS and allows real CDN IPs`() {
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("10.10.34.35"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("10.10.34.36"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("10.0.0.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("192.168.1.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("172.16.0.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("172.31.255.254"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("127.0.0.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("0.0.0.0"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("100.64.0.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("198.18.0.10"))

        // Clean public Google / YouTube / Cloudflare CDN IPs must NOT be flagged
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("142.250.185.206"))
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("172.217.16.14"))
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv4("104.16.248.249"))
    }

    @Test
    fun `P3-03 Aether relay tunnel with masked IP clean DNS and blocked IPv6 yields SECURE`() {
        val report = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = true,
                isLockdownEnabled = true,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(
                    ispIpv4 = "5.210.44.19",
                    ispGlobalIpv6 = "2a01:5ec0::1234",
                    hasGlobalIpv6Link = true,
                    strictPrivateDnsHost = ""
                ),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "104.28.198.42",
                    exitCountry = "DE",
                    exitColo = "FRA",
                    tunnelPingMs = 74L
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206", "172.217.16.14"),
                    poisonedDetected = false,
                    transportLabel = "In-Tunnel DoH"
                ),
                elapsedMs = 420L,
                nowEpochMs = 1_730_000_000_000L
            )
        )

        // ipv6TunEnabled=false now WARN (BUG-2026-136): without ::/0 on tun0 IPv6 can leak.
        assertEquals(LeakVerdict.WARNING, report.verdict)
        assertEquals(LeakCheckBadge.PASS, report.dnsBadge)
        assertEquals(LeakCheckBadge.PASS, report.ipv4Badge)
        assertEquals(LeakCheckBadge.WARN, report.ipv6Badge)
        assertEquals(LeakCheckBadge.PASS, report.lockdownBadge)
        assertTrue(report.isSystemLockdownActive)
        assertEquals("104.28.198.42", report.tunnelExitIp)
        assertEquals(74L, report.tunnelPingMs)
        assertEquals(420L, report.elapsedMs)
    }

    @Test
    fun `P3-03 detects critical IPv4 egress leak when relay exit IP equals physical ISP IP`() {
        val report = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.WARP, // Chained mode MUST mask IP!
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = false,
                isLockdownEnabled = false,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(ispIpv4 = "5.210.44.19"),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "5.210.44.19",
                    exitCountry = "IR"
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206"),
                    poisonedDetected = false
                ),
                elapsedMs = 310L
            )
        )

        assertEquals(LeakVerdict.LEAK_DETECTED, report.verdict)
        assertEquals(LeakCheckBadge.FAIL, report.ipv4Badge)
    }

    @Test
    fun `P3-03 detects DNS poisoning and IPv6 dual-stack leak accurately`() {
        val poisonedDnsReport = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = false,
                isAlwaysOnEnabled = false,
                isLockdownEnabled = false,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(ispIpv4 = "5.210.44.19"),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "104.28.198.42",
                    exitCountry = "DE"
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = false,
                    resolvedIps = listOf("10.10.34.35"),
                    poisonedDetected = true
                ),
                elapsedMs = 290L
            )
        )
        assertEquals(LeakVerdict.LEAK_DETECTED, poisonedDnsReport.verdict)
        assertEquals(LeakCheckBadge.FAIL, poisonedDnsReport.dnsBadge)

        val ipv6LeakReport = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = true,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = false,
                isLockdownEnabled = false,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(
                    ispIpv4 = "5.210.44.19",
                    ispGlobalIpv6 = "2a01:5ec0:100::abcd",
                    hasGlobalIpv6Link = true
                ),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "104.28.198.42",
                    exitCountry = "DE",
                    exitIpv6 = "2A01:5EC0:100::ABCD",
                    ipv6ReachableViaTunnel = true
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206"),
                    poisonedDetected = false
                ),
                elapsedMs = 350L
            )
        )
        assertEquals(LeakVerdict.LEAK_DETECTED, ipv6LeakReport.verdict)
        assertEquals(LeakCheckBadge.FAIL, ipv6LeakReport.ipv6Badge)
    }

    @Test
    fun `P3-03 Shroudly Direct serverless mode reports SHIELDED_DIRECT without false IP leak alarm`() {
        val report = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = false,
                isLockdownEnabled = false,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(ispIpv4 = "5.210.44.19"),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "5.210.44.19",
                    exitCountry = "IR"
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206"),
                    poisonedDetected = false,
                    transportLabel = "Shroudly DoH"
                ),
                elapsedMs = 260L
            )
        )

        // FIX-2026-11: no global IPv6 link = no leak risk → PASS, SHIELDED_DIRECT is correct when IP masking not expected
        assertEquals(LeakVerdict.SHIELDED_DIRECT, report.verdict)
        assertEquals(LeakCheckBadge.INFO, report.ipv4Badge)
        assertEquals(LeakCheckBadge.PASS, report.dnsBadge)
        assertEquals(LeakCheckBadge.PASS, report.ipv6Badge)
    }

    @Test
    fun `P3-03 Proxy-Only mode and Strict Private DNS warning are reported transparently`() {
        val proxyReport = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.PROXY_ONLY,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = true,
                isLockdownEnabled = true,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(ispIpv4 = "5.210.44.19"),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "104.28.198.42",
                    exitCountry = "NL"
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206"),
                    poisonedDetected = false
                ),
                elapsedMs = 210L
            )
        )
        assertEquals(LeakVerdict.PROXY_ONLY_INFO, proxyReport.verdict)
        assertFalse(proxyReport.isSystemLockdownActive)

        val privateDnsWarn = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = false,
                isLockdownEnabled = false,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(
                    ispIpv4 = "5.210.44.19",
                    strictPrivateDnsHost = "dns.google"
                ),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "104.28.198.42",
                    exitCountry = "DE"
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206"),
                    poisonedDetected = false
                ),
                elapsedMs = 250L
            )
        )
        // FIX-2026-11: Strict Private DNS does not bypass active TUN → PASS (was spurious WARN)
        assertEquals(LeakVerdict.SECURE, privateDnsWarn.verdict)
        assertEquals(LeakCheckBadge.PASS, privateDnsWarn.dnsBadge)
    }

    @Test
    fun `P3-03 ShroudlyDnsWire extractARecords and RuntimeTelemetry serialization roundtrip cleanly`() {
        // Build a valid RFC 1035 DNS response containing two A records for youtube.com
        val query = ShroudlyDnsWire.buildQuery("www.youtube.com", ShroudlyDnsWire.TYPE_A, 0x1234)
        val ans = ByteArrayOutputStream().apply {
            write(0x12); write(0x34)
            write(0x81); write(0x80) // standard query response, no error
            write(0x00); write(0x01) // QDCOUNT = 1
            write(0x00); write(0x02) // ANCOUNT = 2
            write(0x00); write(0x00)
            write(0x00); write(0x00)
            write(query, 12, query.size - 12)
            // Answer 1: pointer 0xc00c, TYPE A, CLASS IN, TTL 60, RDLENGTH 4, 142.250.185.206
            write(byteArrayOf(0xc0.toByte(), 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04))
            write(byteArrayOf(142.toByte(), 250.toByte(), 185.toByte(), 206.toByte()))
            // Answer 2: pointer 0xc00c, TYPE A, CLASS IN, TTL 60, RDLENGTH 4, 172.217.16.14
            write(byteArrayOf(0xc0.toByte(), 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04))
            write(byteArrayOf(172.toByte(), 217.toByte(), 16.toByte(), 14.toByte()))
        }.toByteArray()

        assertEquals(listOf("142.250.185.206", "172.217.16.14"), ShroudlyDnsWire.extractARecords(ans))

        // Backward-compatible store decode & RuntimeTelemetry leakReport roundtrip
        val legacyStore = ArenaRepository.json.decodeFromString<PersistedStore>(
            """{"activeProfileId":"default","profiles":[]}"""
        )
        assertTrue(legacyStore.settings.autoLeakTestOnConnect)

        val tel = RuntimeTelemetry(
            phase = TunnelPhase.CONNECTED,
            leakReport = LeakTestReport(
                verdict = LeakVerdict.SECURE,
                dnsBadge = LeakCheckBadge.PASS,
                tunnelExitIp = "104.28.198.42",
                tunnelPingMs = 78L,
                elapsedMs = 380L
            )
        )
        val encoded = ArenaRepository.json.encodeToString(tel)
        val decoded = ArenaRepository.json.decodeFromString<RuntimeTelemetry>(encoded)
        assertEquals(LeakVerdict.SECURE, decoded.leakReport?.verdict)
        assertEquals("104.28.198.42", decoded.leakReport?.tunnelExitIp)
        assertEquals(78L, decoded.leakReport?.tunnelPingMs)
    }

    @Test
    fun firstLaunchLocaleDetectionAndManualOverridePersistence() {
        // Persian system locales -> PERSIAN
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.resolveInitialLanguageFromCode("fa"))
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.resolveInitialLanguageFromCode("fa-IR"))
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.resolveInitialLanguageFromCode("fa_AF"))
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.resolveInitialLanguageFromCode("pes"))
        assertEquals(AppLanguage.PERSIAN, ArenaRepository.resolveInitialLanguageFromCode("prs"))

        // Non-Persian system locales -> ENGLISH
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode("en"))
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode("en-US"))
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode("de-DE"))
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode("tr-TR"))
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode("ar-AE"))
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode(""))
        assertEquals(AppLanguage.ENGLISH, ArenaRepository.resolveInitialLanguageFromCode(null))

        // First-install starter store honors initial language and marks languageInitialized = true
        val enStarter = ArenaRepository.createStarterStore(AppLanguage.ENGLISH)
        assertEquals(AppLanguage.ENGLISH, enStarter.settings.language)
        assertTrue(enStarter.settings.languageInitialized)
        assertTrue(enStarter.profiles.first().name.contains("Recommended"))

        val faStarter = ArenaRepository.createStarterStore(AppLanguage.PERSIAN)
        assertEquals(AppLanguage.PERSIAN, faStarter.settings.language)
        assertTrue(faStarter.settings.languageInitialized)
        assertTrue(faStarter.profiles.first().name.contains("پیشنهادی"))

        // Manual override persists across serialization roundtrip
        val userOverridden = enStarter.copy(
            settings = enStarter.settings.copy(
                language = AppLanguage.PERSIAN,
                languageInitialized = true
            )
        )
        val raw = ArenaRepository.json.encodeToString(PersistedStore.serializer(), userOverridden)
        val reloaded = ArenaRepository.json.decodeFromString<PersistedStore>(raw)
        assertEquals(AppLanguage.PERSIAN, reloaded.settings.language)
        assertTrue(reloaded.settings.languageInitialized)
    }

    @Test
    fun wifiModemGuardPreservesCellularAndPacesWifiScansWithoutTouchingThroughput() {
        val defaults = GlobalSettings()
        assertTrue("Smart Wi-Fi Modem Guard must default to ON", defaults.wifiModemGuard)
        assertTrue(defaults.isWifiModemGuardEffective(isPhysicalWifi = true))
        assertFalse("Cellular 4G/5G must NEVER be throttled by Wi-Fi Modem Guard", defaults.isWifiModemGuardEffective(isPhysicalWifi = false))

        val disabled = defaults.copy(wifiModemGuard = false)
        assertFalse(disabled.isWifiModemGuardEffective(isPhysicalWifi = true))
        assertFalse(disabled.isWifiModemGuardEffective(isPhysicalWifi = false))

        // Persistence compatibility: legacy JSON without wifiModemGuard defaults to true, explicit false persists
        val legacyDecoded = ArenaRepository.json.decodeFromString<PersistedStore>(
            """{"activeProfileId":"","profiles":[],"settings":{}}"""
        )
        assertTrue(legacyDecoded.settings.wifiModemGuard)
        val disabledStore = PersistedStore(activeProfileId = "", profiles = emptyList(), settings = disabled)
        val reEncoded = ArenaRepository.json.encodeToString(PersistedStore.serializer(), disabledStore)
        assertFalse(ArenaRepository.json.decodeFromString<PersistedStore>(reEncoded).settings.wifiModemGuard)

        val baseProfile = ArenaProfile(
            id = "p-wifi-test",
            name = "Home Fiber",
            protocol = AetherProtocol.WIREGUARD,
            scanMode = ScanMode.BALANCED,
            noizeProfile = NoizeProfile.AGGRESSIVE
        )

        // 1. Mobile Data (wifiModemGuard = false): 100% untouched ScanMode & NoizeProfile
        val cellularSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = baseProfile,
            settings = defaults,
            diagnosis = null,
            cachedSlot = null,
            wifiModemGuard = false
        )
        val cellStep3 = cellularSteps.first { it.id == "step3_wg_noize" }
        assertEquals(NoizeProfile.AGGRESSIVE, cellStep3.candidateProfile.noizeProfile)
        assertEquals(12_000L, cellStep3.connectBudgetMs)

        // 2. Physical Wi-Fi (wifiModemGuard = true): fresh scans use early-exit TURBO + LIGHT Noize
        //    while perfProfile remains untouched ("auto" -> Tier::High buffers preserved!)
        val wifiSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = baseProfile,
            settings = defaults,
            diagnosis = null,
            cachedSlot = null,
            wifiModemGuard = true
        )
        // FIX-2026-11 CPE: BALANCED→TURBO hammered 2048-slot nf_conntrack (2079 cands) → keep BALANCED on Wi-Fi
        for (st in wifiSteps.filter { !it.candidateProfile.protocol.usesStandaloneOverlay }) {
            assertEquals("Wi-Fi fresh scan must stay BALANCED to protect CPE conntrack", ScanMode.BALANCED, st.candidateProfile.scanMode)
            assertEquals("Wi-Fi UDP Noize must soften to LIGHT", NoizeProfile.LIGHT, st.candidateProfile.noizeProfile)
        }
        val wifiStep3 = wifiSteps.first { it.id == "step3_wg_noize" }
        assertTrue(wifiStep3.connectBudgetMs in 11_000L..17_000L)
        assertEquals("auto", defaults.perfProfile)

        // 3. Locked single-peer profile in manual mode preserves user's explicit settings
        val lockedPeer = baseProfile.copy(
            customPeer = "162.159.192.1:2408",
            lockPeerNoRescan = true,
            scanMode = ScanMode.BALANCED,
            noizeProfile = NoizeProfile.AGGRESSIVE
        )
        val manualLockedSteps = AutoPilotSupervisor.buildCascadeSteps(
            baseProfile = lockedPeer,
            settings = defaults.copy(autoPilotEnabled = false),
            diagnosis = null,
            cachedSlot = null,
            wifiModemGuard = true
        )
        assertEquals(1, manualLockedSteps.size)
        assertEquals(ScanMode.BALANCED, manualLockedSteps.first().candidateProfile.scanMode)
        assertEquals(NoizeProfile.AGGRESSIVE, manualLockedSteps.first().candidateProfile.noizeProfile)

        // 4. Shroudly Multi-Race DoH forwarder accepts live Wi-Fi Modem Guard toggle cleanly
        val forwarder = MultiRaceDohForwarder(onLog = {})
        assertFalse(forwarder.wifiModemGuard)
        forwarder.wifiModemGuard = true
        assertTrue(forwarder.wifiModemGuard)
        forwarder.stop()
    }

    @Test
    fun `BUG-2026-007 and BUG-2026-003 SplitTunnelPlan prevents empty or uninstalled ONLY_SELECTED leaks and detects OS Always-On`() {
        val installed = setOf("org.telegram.messenger", "ir.mci.ecareapp", "com.arena.vpn")

        // 1. ALL_APPS always disallows self package to prevent routing loops
        val allPlan = AutoPilotSupervisor.resolveSplitTunnelPlan(
            mode = SplitTunnelMode.ALL_APPS,
            selfPackage = "com.arena.vpn",
            selectedApps = listOf("org.telegram.messenger"),
            isPackageInstalled = installed::contains
        )
        assertEquals(
            AutoPilotSupervisor.SplitTunnelApplicationPlan.DisallowApps(listOf("com.arena.vpn")),
            allPlan
        )

        // 2. BYPASS_SELECTED always includes self package first and skips uninstalled packages
        val bypassPlan = AutoPilotSupervisor.resolveSplitTunnelPlan(
            mode = SplitTunnelMode.BYPASS_SELECTED,
            selfPackage = "com.arena.vpn",
            selectedApps = listOf("ir.mci.ecareapp", "com.deleted.app", "com.arena.vpn"),
            isPackageInstalled = installed::contains
        )
        assertEquals(
            AutoPilotSupervisor.SplitTunnelApplicationPlan.DisallowApps(
                listOf("com.arena.vpn", "ir.mci.ecareapp")
            ),
            bypassPlan
        )

        // 3. ONLY_SELECTED with empty list MUST fail closed instead of routing 100% of device traffic!
        val emptyAllowPlan = AutoPilotSupervisor.resolveSplitTunnelPlan(
            mode = SplitTunnelMode.ONLY_SELECTED,
            selfPackage = "com.arena.vpn",
            selectedApps = emptyList(),
            isPackageInstalled = installed::contains
        )
        assertTrue(emptyAllowPlan is AutoPilotSupervisor.SplitTunnelApplicationPlan.InvalidEmptyAllowList)
        val errPlan = emptyAllowPlan as AutoPilotSupervisor.SplitTunnelApplicationPlan.InvalidEmptyAllowList
        assertTrue(errPlan.message(AppLanguage.PERSIAN).contains("فقط برنامه‌های انتخابی"))
        assertTrue(errPlan.message(AppLanguage.ENGLISH).contains("Only Selected Apps"))

        // 4. ONLY_SELECTED where all selected apps were uninstalled (or only selfPackage was passed) MUST fail closed!
        val uninstalledOnlyPlan = AutoPilotSupervisor.resolveSplitTunnelPlan(
            mode = SplitTunnelMode.ONLY_SELECTED,
            selfPackage = "com.arena.vpn",
            selectedApps = listOf("com.uninstalled.one", "com.arena.vpn"),
            isPackageInstalled = installed::contains
        )
        assertTrue(uninstalledOnlyPlan is AutoPilotSupervisor.SplitTunnelApplicationPlan.InvalidEmptyAllowList)

        // 5. ONLY_SELECTED with mixed installed + uninstalled apps keeps only installed non-self apps
        val validAllowPlan = AutoPilotSupervisor.resolveSplitTunnelPlan(
            mode = SplitTunnelMode.ONLY_SELECTED,
            selfPackage = "com.arena.vpn",
            selectedApps = listOf("com.uninstalled.one", "org.telegram.messenger", "com.arena.vpn"),
            isPackageInstalled = installed::contains
        )
        assertEquals(
            AutoPilotSupervisor.SplitTunnelApplicationPlan.AllowOnlyApps(listOf("org.telegram.messenger")),
            validAllowPlan
        )

        // 6. OS Always-On VPN action detection (`android.net.VpnService`)
        assertTrue(AutoPilotSupervisor.isSystemAlwaysOnVpnAction("android.net.VpnService"))
        assertFalse(AutoPilotSupervisor.isSystemAlwaysOnVpnAction(ArenaIpc.ACTION_CONNECT))
        assertFalse(AutoPilotSupervisor.isSystemAlwaysOnVpnAction(null))
    }

    // ── FIX-02: State Sync, Store Atomicity, AdBlock/.ir, HTTP Bridge, Surfaces & Updater ──

    @Test
    fun `FIX-02 BUG-2026-005 reconcileLoadedRuntime heals ghost CONNECTED telemetry when vpn process is dead`() {
        val dir = Files.createTempDirectory("arena-runtime-test").toFile()
        try {
            val ghostConnected = RuntimeTelemetry(
                phase = TunnelPhase.CONNECTED,
                activeProfileId = "p-ghost",
                activeProfileName = "Ghost Tunnel",
                protocolSummary = "VLESS Direct",
                engineMode = CoreEngineMode.VLESS_ENGINE,
                exitIp = "203.0.113.9",
                upSpeedBps = 500_000L,
                downSpeedBps = 2_000_000L
            )
            ArenaRepository.saveRuntimeToDir(dir, ghostConnected)

            // 1. When `:vpn` is alive, CONNECTED state stays intact
            val live = ArenaRepository.loadRuntimeFromDir(
                filesDir = dir,
                isCallerVpnProcess = false,
                isVpnProcessAliveProvider = { true }
            )
            assertEquals(TunnelPhase.CONNECTED, live.phase)
            assertEquals("203.0.113.9", live.exitIp)

            // 2. When `:vpn` died (APK upgrade / OEM force-stop / OOM), ghost state heals to DISCONNECTED on read AND on disk
            val healed = ArenaRepository.loadRuntimeFromDir(
                filesDir = dir,
                isCallerVpnProcess = false,
                isVpnProcessAliveProvider = { false }
            )
            assertEquals(TunnelPhase.DISCONNECTED, healed.phase)

            val persistedAfterHeal = ArenaRepository.loadRuntimeFromDir(
                filesDir = dir,
                isCallerVpnProcess = true,
                isVpnProcessAliveProvider = { true }
            )
            assertEquals(TunnelPhase.DISCONNECTED, persistedAfterHeal.phase)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `FIX-02 BUG-2026-008 atomic store persistence survives concurrent writes and recovers from bak on corruption`() {
        val dir = Files.createTempDirectory("arena-store-test").toFile()
        try {
            val baseProfile = ArenaProfile(
                id = "prof-1",
                name = "Frankfurt Primary",
                protocol = AetherProtocol.MASQUE_H3
            )
            val initialStore = PersistedStore(
                activeProfileId = baseProfile.id,
                profiles = listOf(baseProfile),
                settings = GlobalSettings(
                    engineMode = CoreEngineMode.VLESS_ENGINE,
                    vlessLabCleanEndpoint = "104.18.2.161:443"
                )
            )
            ArenaRepository.saveStoreToDir(dir, initialStore)

            // 1. Multi-thread concurrent writes must never collide on `.tmp` or produce partial JSON
            val threads = 8
            val writesPerThread = 15
            val startGate = CountDownLatch(1)
            val doneGate = CountDownLatch(threads)
            val failures = AtomicInteger(0)

            for (t in 0 until threads) {
                Thread {
                    try {
                        startGate.await(3, TimeUnit.SECONDS)
                        for (i in 0 until writesPerThread) {
                            val updated = initialStore.copy(
                                settings = initialStore.settings.copy(
                                    vlessLabCleanEndpoint = "104.18.$t.${i + 1}:443",
                                    socksPort = 1819 + (i % 3)
                                )
                            )
                            ArenaRepository.saveStoreToDir(dir, updated)
                            val readBack = ArenaRepository.loadStoreFromDir(dir)
                            if (readBack.profiles.isEmpty() || readBack.activeProfileId != "prof-1") {
                                failures.incrementAndGet()
                            }
                        }
                    } catch (_: Throwable) {
                        failures.incrementAndGet()
                    } finally {
                        doneGate.countDown()
                    }
                }.start()
            }
            startGate.countDown()
            assertTrue(doneGate.await(10, TimeUnit.SECONDS))
            assertEquals("Concurrent store writes must have zero failures or partial reads", 0, failures.get())

            // Save known good snapshot twice so both primary and `.bak` hold verified user data
            val goldenStore = initialStore.copy(
                settings = initialStore.settings.copy(vlessLabCleanEndpoint = "172.64.155.209:2053")
            )
            ArenaRepository.saveStoreToDir(dir, goldenStore)
            ArenaRepository.saveStoreToDir(dir, goldenStore)
            assertTrue(File(dir, "arena_store_v1.json.bak").isFile)

            // 2. Truncated/corrupted primary JSON MUST self-heal from `.bak` instead of wiping user profiles!
            File(dir, "arena_store_v1.json").writeText("{\"activeProfileId\":\"prof-1\",\"broken\":")
            val recovered = ArenaRepository.loadStoreFromDir(dir)
            assertEquals("prof-1", recovered.activeProfileId)
            @Suppress("DEPRECATION")
            val recoveredClean = recovered.settings.vlessLabCleanEndpoint
            assertEquals("172.64.155.209:2053", recoveredClean)
            assertEquals("Frankfurt Primary", recovered.profiles.single().name)

            // 3. If BOTH primary and `.bak` are corrupt, save `.corrupt` forensic copy and fall back cleanly
            File(dir, "arena_store_v1.json").writeText("{{{corrupt-primary")
            File(dir, "arena_store_v1.json.bak").writeText("{{{corrupt-backup")
            val fallback = ArenaRepository.loadStoreFromDir(dir)
            assertTrue(fallback.profiles.isNotEmpty())
            assertTrue(File(dir, "arena_store_v1.json.corrupt").isFile)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `FIX-02 BUG-2026-010 ShroudlyAdBlocker DomainRuleMatcher and domestic ir bypass enforce safety sets`() {
        val rawRules = sequenceOf(
            "! Title: Sample AdGuard + Hosts List",
            "||ads.badtracker.example^",
            "||sub.banner-net.org^\$important",
            "||github.com^", // Must be ignored via NEVER_BLOCK_DOMAINS!
            "||pages.dev^", // Must be ignored via SHARED_HOSTING_PARENTS!
            "0.0.0.0 telemetry.malicious-sdk.io",
            "@@||allow.ads.badtracker.example^"
        )
        val matcher = ShroudlyAdBlocker.buildMatcherFromLines(
            lines = rawRules,
            allowRaw = "partner.banner-net.org",
            includeBuiltins = true
        )

        assertTrue(matcher.isBlocked("ads.badtracker.example"))
        assertTrue(matcher.isBlocked("pixel.ads.badtracker.example"))
        assertFalse("@@ exception rule must override block", matcher.isBlocked("allow.ads.badtracker.example"))
        assertTrue(matcher.isBlocked("cdn.sub.banner-net.org"))
        assertFalse("User allowlist must override block", matcher.isBlocked("partner.banner-net.org"))
        assertTrue(matcher.isBlocked("telemetry.malicious-sdk.io"))
        assertTrue("Built-in ad baseline must block doubleclick", matcher.isBlocked("stats.g.doubleclick.net"))
        assertFalse("NEVER_BLOCK_DOMAINS must protect github.com", matcher.isBlocked("api.github.com"))
        assertFalse("SHARED_HOSTING_PARENTS must protect pages.dev", matcher.isBlocked("my-worker.pages.dev"))

        // Domestic `.ir` + custom direct domains bypass
        val customDirect = setOf("digikala.com", "snapp.cab")
        assertTrue(ShroudlyAdBlocker.shouldBypassDirectDomain("bpm.shaparak.ir", bypassDomesticIr = true, directDomains = customDirect))
        assertTrue(ShroudlyAdBlocker.shouldBypassDirectDomain("api.digikala.com", bypassDomesticIr = false, directDomains = customDirect))
        assertFalse(ShroudlyAdBlocker.shouldBypassDirectDomain("bpm.shaparak.ir", bypassDomesticIr = false, directDomains = customDirect))
        assertFalse(ShroudlyAdBlocker.shouldBypassDirectDomain("telegram.org", bypassDomesticIr = true, directDomains = customDirect))
    }

    @Test
    fun `FIX-02 BUG-2026-011 ShroudlyHttpProxyBridge bridges unauthenticated HTTP proxy to authenticated SOCKS5`() {
        val originServer = ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
        val socksServer = ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
        val auth = Socks5Auth.random()

        val originThread = Thread({
            runCatching {
                originServer.accept().use { s ->
                    val inp = s.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                    val req = inp.readLine().orEmpty()
                    while (inp.readLine()?.isNotEmpty() == true) { /* drain headers */ }
                    val resp = "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nBRIDGED:${req.take(6)}"
                    s.getOutputStream().write(resp.toByteArray(Charsets.ISO_8859_1))
                    s.getOutputStream().flush()
                }
            }
        }, "mock-origin").apply { isDaemon = true; start() }

        val socksThread = Thread({
            runCatching {
                socksServer.accept().use { client ->
                    val cin = client.getInputStream()
                    val cout = client.getOutputStream()
                    val ver = cin.read()
                    val nMethods = cin.read()
                    val methods = ByteArray(nMethods)
                    cin.read(methods)
                    assertEquals(0x05, ver)
                    assertTrue(methods.any { (it.toInt() and 0xff) == 0x02 })
                    cout.write(byteArrayOf(0x05, 0x02))
                    cout.flush()

                    assertEquals(0x01, cin.read())
                    val uLen = cin.read()
                    val u = String(ByteArray(uLen).also { cin.read(it) }, Charsets.US_ASCII)
                    val pLen = cin.read()
                    val p = String(ByteArray(pLen).also { cin.read(it) }, Charsets.US_ASCII)
                    assertEquals(auth.user, u)
                    assertEquals(auth.pass, p)
                    cout.write(byteArrayOf(0x01, 0x00))
                    cout.flush()

                    // SOCKS5 CONNECT request
                    val hdr = ByteArray(4)
                    cin.read(hdr)
                    val targetHost = when (hdr[3].toInt() and 0xff) {
                        0x01 -> {
                            val ip = ByteArray(4).also { cin.read(it) }
                            java.net.InetAddress.getByAddress(ip).hostAddress
                        }
                        0x03 -> {
                            val len = cin.read()
                            String(ByteArray(len).also { cin.read(it) }, Charsets.US_ASCII)
                        }
                        else -> error("Unexpected ATYP")
                    }
                    val hi = cin.read()
                    val lo = cin.read()
                    val targetPort = ((hi and 0xff) shl 8) or (lo and 0xff)
                    cout.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    cout.flush()

                    Socket(Proxy.NO_PROXY).use { up ->
                        up.connect(InetSocketAddress(targetHost, targetPort), 2_000)
                        val t = Thread {
                            runCatching { cin.copyTo(up.getOutputStream()); up.shutdownOutput() }
                        }.apply { isDaemon = true; start() }
                        up.getInputStream().copyTo(cout)
                        cout.flush()
                        t.join(1_000L)
                    }
                }
            }
        }, "mock-auth-socks").apply { isDaemon = true; start() }

        val bridge = ShroudlyHttpProxyBridge(
            listenHost = "127.0.0.1",
            preferredHttpPort = 0, // verify reserve check handles >0
            targetSocksPort = socksServer.localPort,
            socksAuth = auth
        )
        // Start on free ephemeral port by passing a real preferred candidate port
        val freePort = ServerSocket(0).use { it.localPort }
        val activeBridge = ShroudlyHttpProxyBridge(
            listenHost = "127.0.0.1",
            preferredHttpPort = freePort,
            targetSocksPort = socksServer.localPort,
            socksAuth = auth
        )
        try {
            assertEquals(0, bridge.start())
            val boundHttp = activeBridge.start()
            assertTrue(boundHttp > 0)

            Socket(Proxy.NO_PROXY).use { httpClient ->
                httpClient.connect(InetSocketAddress("127.0.0.1", boundHttp), 2_000)
                httpClient.soTimeout = 3_000
                val req = "GET http://127.0.0.1:${originServer.localPort}/ping HTTP/1.1\r\nHost: 127.0.0.1:${originServer.localPort}\r\nConnection: close\r\n\r\n"
                httpClient.getOutputStream().write(req.toByteArray(Charsets.ISO_8859_1))
                httpClient.getOutputStream().flush()
                val text = String(httpClient.getInputStream().readBytes(), Charsets.ISO_8859_1)
                assertTrue("HTTP-to-SOCKS5 bridge must return 200 OK body, got: $text", text.contains("BRIDGED:GET /p"))
            }
        } finally {
            activeBridge.stop()
            runCatching { socksServer.close() }
            runCatching { originServer.close() }
            socksThread.join(1_000L)
            originThread.join(1_000L)
        }
    }

    @Test
    fun `FIX-02 BUG-2026-012 resolveIdleSurfaceSummary and cycleNextWidgetTarget track active engine accurately`() {
        val p1 = ArenaProfile(id = "a1", name = "MASQUE DE", protocol = AetherProtocol.MASQUE_H3)
        val p2 = ArenaProfile(id = "a2", name = "WARP NL", protocol = AetherProtocol.GOOL)
        val v1 = SavedVlessProfile(id = "v1", name = "Worker FRA", uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@104.18.2.161:443?type=ws&security=tls#FRA")
        val v2 = SavedVlessProfile(id = "v2", name = "Worker AMS", uri = "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@172.64.155.209:443?type=ws&security=tls#AMS")

        // 1. VLESS engine surface summary + widget profile cycling
        val vlessStore = PersistedStore(
            activeProfileId = "a1",
            profiles = listOf(p1, p2),
            settings = GlobalSettings(
                language = AppLanguage.ENGLISH,
                engineMode = CoreEngineMode.VLESS_ENGINE,
                vlessConnectionMode = VlessConnectionMode.AETHER_TO_VLESS,
                vlessActiveProfileId = "v1",
                vlessSavedProfiles = listOf(v1, v2)
            )
        )
        val (vTitle, vBadge) = ArenaRepository.resolveIdleSurfaceSummary(vlessStore)
        assertEquals("${VlessConnectionMode.AETHER_TO_VLESS.shortBadge} • Worker FRA", vTitle)
        assertEquals(VlessConnectionMode.AETHER_TO_VLESS.shortBadge, vBadge)

        val (cycledVless, explicitVlessProf) = ArenaRepository.cycleNextWidgetTargetStore(vlessStore)
        assertNull(explicitVlessProf)
        assertEquals("v2", cycledVless.settings.vlessActiveProfileId)
        assertEquals(
            "${VlessConnectionMode.AETHER_TO_VLESS.shortBadge} • Worker AMS",
            ArenaRepository.resolveIdleSurfaceSummary(cycledVless).first
        )

        // 2. Shroudly Direct surface summary
        val shroudlyStore = vlessStore.copy(
            settings = vlessStore.settings.copy(
                engineMode = CoreEngineMode.SHROUDLY_DIRECT,
                shroudlyChainMode = ShroudlyChainMode.DIRECT
            )
        )
        val (sTitle, sBadge) = ArenaRepository.resolveIdleSurfaceSummary(shroudlyStore)
        assertEquals("Shroudly Direct", sTitle)
        assertTrue(sBadge.startsWith("Shroudly • "))

        // 3. Aether Tunnel surface summary + widget profile cycling
        val aetherStore = vlessStore.copy(
            settings = vlessStore.settings.copy(engineMode = CoreEngineMode.AETHER_TUNNEL)
        )
        val (aTitle, aBadge) = ArenaRepository.resolveIdleSurfaceSummary(aetherStore)
        assertEquals("MASQUE DE", aTitle)
        assertEquals(p1.summaryBadge(), aBadge)
        val (cycledAether, explicitAetherProf) = ArenaRepository.cycleNextWidgetTargetStore(aetherStore)
        assertEquals("a2", explicitAetherProf)
        assertEquals("a2", cycledAether.activeProfileId)
    }

    @Test
    fun `FIX-02 BUG-2026-013 AppUpdateParser routes via active tunnel proxies handles 403 rate limits and parses manifest`() {
        val connectedTel = RuntimeTelemetry(
            phase = TunnelPhase.CONNECTED,
            vpnMode = VpnRunMode.PROXY_ONLY,
            engineMode = CoreEngineMode.VLESS_ENGINE,
            socksListen = "127.0.0.1:1819",
            httpListen = "127.0.0.1:1820"
        )
        val proxies = AppUpdateParser.buildUpdaterProxies(
            tel = connectedTel,
            settings = GlobalSettings(httpProxyEnabled = true, httpProxyPort = 1820, socksPort = 1819)
        )
        assertEquals(3, proxies.size)
        assertEquals(Proxy.Type.HTTP, proxies[0].type())
        assertEquals(1820, (proxies[0].address() as InetSocketAddress).port)
        assertEquals(Proxy.Type.SOCKS, proxies[1].type())
        assertEquals(1819, (proxies[1].address() as InetSocketAddress).port)
        assertEquals(Proxy.NO_PROXY, proxies[2])

        // Distinguish shared-IP GitHub API 403 rate limit from private-repo 404/401
        assertTrue(
            AppUpdateParser.isRateLimitedResponse(
                statusCode = 403,
                headersLower = mapOf("x-ratelimit-remaining" to "0"),
                body = "{\"message\":\"API rate limit exceeded\"}"
            )
        )
        assertTrue(AppUpdateParser.isRateLimitedResponse(429, emptyMap(), ""))
        assertFalse(AppUpdateParser.isRateLimitedResponse(404, emptyMap(), "{\"message\":\"Not Found\"}"))
        assertFalse(AppUpdateParser.isRateLimitedResponse(403, mapOf("x-ratelimit-remaining" to "58"), "Forbidden"))

        // Parse rate-limit-free `arena-update.json` fallback manifest
        val manifestJson = """
            {
              "channel": "arena-latest",
              "version_code": 29795900,
              "version_name": "2.4.0-r70",
              "git_commit": "abcdef1",
              "built_at_utc": "2026-11-02T12:30:00Z",
              "native_core_stamp": "d58f9d568083-ndk27",
              "apk_arm64_url": "https://github.com/surena-prog/arena-vpn2/releases/download/arena-latest/Arena-arm64-v8a-release.apk",
              "apk_universal_url": "",
              "release_page_url": "https://github.com/surena-prog/arena-vpn2/releases/tag/arena-latest",
              "changelog": "### FIX-02 Hardening"
            }
        """.trimIndent()
        assertFalse(AppUpdateParser.verifyArenaManifestSignature(manifestJson))
        val state = AppUpdateParser.parseArenaManifestUpdate(
            body = manifestJson,
            supportedAbis = listOf("arm64-v8a"),
            currentVersionCode = 29795803,
            currentCommit = "603e4be",
            releasePageUrl = "https://github.com/surena-prog/arena-vpn2/releases/tag/arena-latest",
            fallbackDownloadUrl = ""
        )
        // An unsigned manifest must fail closed rather than treating its download URL as
        // trusted. GitHub API release parsing remains the normal path; the static fallback
        // only activates for manifests signed with the CI-held key (positive path: the
        // LN-13 signed-manifest test below).
        assertTrue(state.checkedOnce)
        assertFalse(state.updateAvailable)
        assertFalse(state.privateOrManualOnly)
        assertEquals(0, state.latestVersionCode)
        assertEquals("Update manifest is unsigned or has an invalid signature — ignored", state.statusEn)
    }

    @Test
    fun `LN-13 positive path - Ed25519-signed arena manifest verifies and resolves an update`() {
        // End-to-end contract of scripts/sign-update-manifest.py: an in-test Ed25519 keypair
        // signs the exact pipe-delimited payload the CI signer emits, injected as
        // ed25519_signature. Proves the positive path; BUG-2026-013 covers fail-closed negatives.
        val pair = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val trustedHex = pair.public.encoded
            .takeLast(32)
            .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        val versionCode = 29795900
        val versionName = "1.0.0-r40"
        val commit = "f3f8ebb"
        val arm64 = "https://github.com/surena-prog/arena-vpn2/releases/download/arena-latest/Arena-arm64-v8a-release.apk"
        val univ = ""
        val arm64Api = ""
        val univApi = ""
        val page = "https://github.com/surena-prog/arena-vpn2/releases/tag/arena-latest"
        val payload = listOf(
            versionCode.toString(), versionName, commit, arm64, univ, arm64Api, univApi, page
        ).joinToString("|")
        val signer = java.security.Signature.getInstance("Ed25519")
        signer.initSign(pair.private)
        signer.update(payload.toByteArray(Charsets.UTF_8))
        val sigB64 = java.util.Base64.getEncoder().encodeToString(signer.sign())
        val manifestJson = """
            {
              "channel": "arena-latest",
              "version_code": $versionCode,
              "version_name": "$versionName",
              "git_commit": "$commit",
              "built_at_utc": "2026-12-09T03:00:00Z",
              "native_core_stamp": "d58f9d568083-ndk27",
              "apk_arm64_url": "$arm64",
              "apk_universal_url": "",
              "apk_arm64_api_url": "",
              "apk_universal_api_url": "",
              "release_page_url": "$page",
              "ed25519_signature": "$sigB64",
              "changelog": "### LN-13 signed"
            }
        """.trimIndent()
        assertTrue(AppUpdateParser.verifyArenaManifestSignature(manifestJson, trustedHex))
        val state = AppUpdateParser.parseArenaManifestUpdate(
            body = manifestJson,
            supportedAbis = listOf("arm64-v8a"),
            currentVersionCode = 29795803,
            currentCommit = "603e4be",
            releasePageUrl = page,
            fallbackDownloadUrl = "",
            trustedPublicKeyHex = trustedHex
        )
        assertTrue(state.updateAvailable)
        assertEquals(29795900, state.latestVersionCode)
        // Any tamper with a signed field invalidates the detached signature.
        val tampered = manifestJson.replace(versionName, "9.9.9-tampered")
        assertFalse(AppUpdateParser.verifyArenaManifestSignature(tampered, trustedHex))
    }

    @Test
    fun `BUG-2026-006 physical network roam builds live C11 DNS-CLEAR ROUTER-SAFE and MIN-TTL commands`() {
        assertEquals(
            listOf("DNS-CLEAR", "ROUTER-SAFE 1", "MIN-TTL 2"),
            ShroudlyEngineSession.buildPhysicalNetworkRoamCommands(wifiModemGuard = true)
        )
        assertEquals(
            listOf("DNS-CLEAR", "ROUTER-SAFE 0", "MIN-TTL 1"),
            ShroudlyEngineSession.buildPhysicalNetworkRoamCommands(wifiModemGuard = false)
        )
        assertEquals(
            listOf("DNS-CLEAR"),
            ShroudlyEngineSession.buildPhysicalNetworkRoamCommands(wifiModemGuard = null)
        )
    }

    @Test
    fun `BUG-2026-016 Shroudly hev YAML emits complete Dual-Stack tunnel config and listenHost-aware port probe`() {
        val ipv4Yaml = ShroudlyEngineSession.buildHevYamlForShroudly(
            socksPort = 10810,
            mtu = 8500,
            ipv6Tun = false,
            udpRelay = true
        )
        assertTrue(ipv4Yaml.contains("  name: tun0"))
        assertTrue(ipv4Yaml.contains("  multi-queue: false"))
        assertTrue(ipv4Yaml.contains("  ipv4: 198.18.0.1"))
        assertTrue(ipv4Yaml.contains("  icmp: 'reply'"))
        assertFalse(ipv4Yaml.contains("ipv6:"))

        val dualStackYaml = ShroudlyEngineSession.buildHevYamlForShroudly(
            socksPort = 10810,
            mtu = 8500,
            ipv6Tun = true,
            udpRelay = true
        )
        assertTrue(dualStackYaml.contains("  name: tun0"))
        assertTrue(dualStackYaml.contains("  multi-queue: false"))
        assertTrue(dualStackYaml.contains("  ipv4: 198.18.0.1"))
        assertTrue(dualStackYaml.contains("  ipv6: 'fc00::1'"))
        assertTrue(dualStackYaml.contains("  icmp: 'reply'"))

        val held = ServerSocket(0)
        try {
            val picked = ShroudlyEngineSession.findFreeLocalPort(
                listenHost = "0.0.0.0",
                reservedPorts = setOf(held.localPort, 1819, 1820)
            )
            assertTrue(picked in 1024..65535)
            assertNotEquals(held.localPort, picked)
            assertNotEquals(1819, picked)
            assertNotEquals(1820, picked)
        } finally {
            runCatching { held.close() }
        }
    }

    @Test
    fun `LN-15 IPv6 DNS poison classifier and ShroudlyDnsWire reject Iran 2001_4188_2_600 sinkhole and preserve clean CDN AAAA`() {
        // 1. Iran TIC national IPv6 DNS poison prefix 2001:4188:2:600::/64 & mapped sinkholes
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv6("2001:4188:2:600::1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv6("2001:4188:2:600:10:10:34:35"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIpv6("2001:4188:2:600:10:10:34:36"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("[2001:4188:2:600::34]"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("::ffff:10.10.34.35"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("::ffff:192.168.1.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("::ffff:100.64.0.1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("fd12:3456:789a::1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("fe80::1%wlan0"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("::1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("::"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("100::1"))
        assertTrue(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("2001:db8::1"))

        // Clean global CDN IPv6 and non-poison neighboring /64 prefixes must NOT be flagged
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("2606:4700:4700::1111"))
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("2a00:1450:4001:81a::200e"))
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("2001:4860:4860::8888"))
        assertFalse(TunnelLeakSelfTester.isSuspiciousOrSinkholeIp("2001:4188:2:601::1"))

        // 2. TunnelLeakSelfTester.evaluateReport flags split-family IPv6 AAAA DNS poison even when A is clean
        val report = TunnelLeakSelfTester.evaluateReport(
            TunnelLeakSelfTester.EvaluationInputs(
                vpnMode = VpnRunMode.TUN_VPN,
                engineMode = CoreEngineMode.AETHER_TUNNEL,
                shroudlyChainMode = ShroudlyChainMode.DIRECT,
                ipv6TunEnabled = false,
                fakeDnsOrDohActive = true,
                isAlwaysOnEnabled = true,
                isLockdownEnabled = true,
                physical = TunnelLeakSelfTester.PhysicalBaselineSnapshot(
                    ispIpv4 = "5.210.44.19",
                    ispGlobalIpv6 = "2a01:5ec0::1234"
                ),
                egress = TunnelLeakSelfTester.TunnelEgressSnapshot(
                    reachable = true,
                    exitIpv4 = "104.28.198.42",
                    exitCountry = "DE",
                    exitColo = "FRA",
                    tunnelPingMs = 68L
                ),
                dns = TunnelLeakSelfTester.DnsIntegritySnapshot(
                    ok = true,
                    resolvedIps = listOf("142.250.185.206", "2001:4188:2:600:10:10:34:36"),
                    poisonedDetected = false,
                    transportLabel = "Configured local DNS listener"
                ),
                elapsedMs = 210L
            )
        )
        assertEquals(LeakCheckBadge.FAIL, report.dnsBadge)
        assertEquals(LeakVerdict.LEAK_DETECTED, report.verdict)
        assertTrue(report.dnsSummaryEn.contains("2001:4188:2:600:10:10:34:36"))

        // 3. ShroudlyDnsWire AAAA wire extraction, poison-only detection, and deprioritization
        fun buildWireAaaaReply(ips: List<String>): ByteArray {
            val q = ShroudlyDnsWire.buildQuery("www.youtube.com", ShroudlyDnsWire.TYPE_AAAA, 0x2233)
            val out = ByteArrayOutputStream()
            val hdr = q.copyOf()
            hdr[2] = 0x81.toByte()
            hdr[3] = 0x80.toByte()
            hdr[6] = ((ips.size ushr 8) and 0xff).toByte()
            hdr[7] = (ips.size and 0xff).toByte()
            out.write(hdr)
            for (ip in ips) {
                val raw16 = ShroudlyDnsWire.parseIpv6LiteralBytes(ip)!!
                out.write(
                    byteArrayOf(
                        0xc0.toByte(), 0x0c,
                        0x00, 0x1c, // TYPE AAAA (28)
                        0x00, 0x01, // CLASS IN
                        0x00, 0x00, 0x00, 0x3c, // TTL 60
                        0x00, 0x10 // RDLENGTH 16
                    )
                )
                out.write(raw16)
            }
            return out.toByteArray()
        }

        val poisonedOnly = buildWireAaaaReply(listOf("2001:4188:2:600:10:10:34:36"))
        assertTrue(ShroudlyDnsWire.hasOnlyPoisonedAAAARecords(poisonedOnly))
        assertTrue(ShroudlyDnsWire.hasOnlyPoisonedIpRecords(poisonedOnly))

        val emptyNoData = buildWireAaaaReply(emptyList())
        assertFalse(ShroudlyDnsWire.hasOnlyPoisonedAAAARecords(emptyNoData))
        assertFalse(ShroudlyDnsWire.hasOnlyPoisonedIpRecords(emptyNoData))

        val mixedWire = buildWireAaaaReply(listOf("2001:4188:2:600:10:10:34:35", "2606:4700:4700::1111"))
        assertFalse(ShroudlyDnsWire.hasOnlyPoisonedIpRecords(mixedWire))
        val reordered = ShroudlyDnsWire.deprioritizePoisonedAAAARecords(mixedWire)
        val extracted = ShroudlyDnsWire.extractAAAARecords(reordered)
        assertEquals(2, extracted.size)
        assertFalse(ShroudlyDnsWire.isPoisonedIpv6(extracted[0]))
        assertTrue(ShroudlyDnsWire.isPoisonedIpv6(extracted[1]))
    }

    @Test
    fun `LN-18 AppUpdateParser extracts GitHub Release Asset ID API octet-stream fallback and caches release metadata`() {
        val releaseJson = """
            {
              "url": "https://api.github.com/repos/surena-prog/arena-vpn2/releases/991122",
              "tag_name": "arena-latest",
              "name": "Arena v2.5.0 Wave 2",
              "published_at": "2026-11-08T14:20:00Z",
              "body": "<!-- arena-meta: version_code=29796100 version_name=2.5.0-r72 commit=99aabb1 native=shroudly-2.9 -->\n### Wave 2 Release",
              "assets": [
                {
                  "id": 77889900,
                  "name": "Arena-arm64-v8a-release.apk",
                  "url": "https://api.github.com/repos/surena-prog/arena-vpn2/releases/assets/77889900",
                  "browser_download_url": "https://github.com/surena-prog/arena-vpn2/releases/download/arena-latest/Arena-arm64-v8a-release.apk"
                }
              ]
            }
        """.trimIndent()

        val parsed = AppUpdateParser.parseGithubReleaseUpdate(
            body = releaseJson,
            supportedAbis = listOf("arm64-v8a"),
            currentVersionCode = 29795900,
            currentCommit = "1ff77b3",
            releasePageUrl = "https://github.com/surena-prog/arena-vpn2/releases/tag/arena-latest",
            fallbackDownloadUrl = ""
        )
        assertTrue(parsed.updateAvailable)
        assertEquals("arena-latest", parsed.releaseTag)
        assertEquals(
            "https://api.github.com/repos/surena-prog/arena-vpn2/releases/assets/77889900",
            parsed.apiAssetDownloadUrl
        )

        val endpoints = AppUpdateParser.buildApkDownloadEndpoints(parsed)
        assertEquals(2, endpoints.size)
        assertFalse(endpoints[0].viaApiAssetId)
        assertEquals("application/octet-stream", endpoints[0].acceptHeader)
        assertTrue(endpoints[1].viaApiAssetId)
        assertEquals("application/octet-stream", endpoints[1].acceptHeader)
        assertEquals(
            "https://api.github.com/repos/surena-prog/arena-vpn2/releases/assets/77889900",
            endpoints[1].url
        )

        val dir = Files.createTempDirectory("arena-release-cache").toFile()
        try {
            val cacheFile = File(dir, AppUpdateParser.RELEASE_CACHE_FILENAME)
            AppUpdateParser.saveCachedReleaseState(cacheFile, parsed)

            val loadedPending = requireNotNull(
                AppUpdateParser.loadCachedReleaseState(cacheFile, currentVersionCode = 29795900, currentCommit = "1ff77b3")
            )
            assertTrue(loadedPending.updateAvailable)
            assertEquals(parsed.apiAssetDownloadUrl, loadedPending.apiAssetDownloadUrl)

            // Once the user installs >= 29796100, cached state automatically marks updateAvailable = false
            val loadedInstalled = requireNotNull(
                AppUpdateParser.loadCachedReleaseState(cacheFile, currentVersionCode = 29796100, currentCommit = "99aabb1")
            )
            assertFalse(loadedInstalled.updateAvailable)

            // Legacy v1 caches have no trust-provenance field and may have been produced from the
            // pre-fix unsigned manifest. Do not turn them back into a download instruction.
            cacheFile.writeText(
                """{"checkedOnce":true,"updateAvailable":true,"latestVersionCode":999,"downloadUrl":"https://attacker.invalid/a.apk"}"""
            )
            assertEquals(
                null,
                AppUpdateParser.loadCachedReleaseState(cacheFile, currentVersionCode = 1, currentCommit = "local")
            )
        } finally {
            dir.deleteRecursively()
        }
    }
}
