package com.arena.vpn.core

import com.arena.vpn.model.*
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class AetherCommandBuilderTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    /**
     * BUG-2026-142: what goes on `tun0` as a DNS server.
     *
     * The old path split the setting on commas and spaces and handed every non-empty token to
     * `addDnsServer` inside a `runCatching`. A typo, a hostname, or an IPv6 literal on an
     * IPv4-only tunnel was dropped silently, one entry at a time, so a bad setting could leave the
     * TUN with no resolver at all -- and Android then resolves through the physical network, which
     * is a DNS leak caused by a configuration mistake. The two rules below are what prevent that.
     */
    @Test
    fun `a hostname is never accepted as a tunnel DNS server`() {
        // Accepting one would mean calling InetAddress.getByName on it, which is itself a lookup
        // on the physical interface -- the exact leak this is guarding against.
        val resolved = AetherCommandBuilder.resolveTunnelDnsServers(
            "dns.example.com, 9.9.9.9",
            enableIpv6 = false
        )
        assertEquals(
            "the hostname must be dropped and the literal kept",
            listOf("9.9.9.9"),
            resolved
        )
    }

    @Test
    fun `an unusable setting falls back to IPv4 resolvers instead of none`() {
        // Zero DNS servers is not a neutral default: it silently means "ask the carrier".
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1"),
            AetherCommandBuilder.resolveTunnelDnsServers("not-an-ip, 999.1.1.1, ::1", enableIpv6 = false)
        )
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1"),
            AetherCommandBuilder.resolveTunnelDnsServers("", enableIpv6 = true)
        )
    }

    @Test
    fun `IPv6 resolvers are excluded when the tunnel has no IPv6 address`() {
        val setting = "1.1.1.1, 2606:4700:4700::1111, 8.8.8.8"
        assertEquals(
            "without tun0 IPv6, an AAAA resolver has no route and must not be installed",
            listOf("1.1.1.1", "8.8.8.8"),
            AetherCommandBuilder.resolveTunnelDnsServers(setting, enableIpv6 = false)
        )
        assertEquals(
            "with tun0 IPv6, both families are usable",
            listOf("1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"),
            AetherCommandBuilder.resolveTunnelDnsServers(setting, enableIpv6 = true)
        )
    }

    @Test
    fun `duplicate and separator-heavy DNS settings collapse to a clean list`() {
        assertEquals(
            listOf("1.1.1.1", "8.8.8.8"),
            AetherCommandBuilder.resolveTunnelDnsServers(
                " 1.1.1.1 ; 1.1.1.1 , 8.8.8.8\n1.1.1.1 ",
                enableIpv6 = false
            )
        )
    }
    @Test
    fun `masque h3 default profile builds clean quic v2 plan with udp tun`() {
        val filesDir = tempFolder.newFolder("files")
        val nativeDir = tempFolder.newFolder("native")

        val profile = ArenaProfile(
            name = "MASQUE Turbo",
            protocol = AetherProtocol.MASQUE_H3,
            quicV2Opener = true,
            scanMode = ScanMode.BALANCED,
            domesticIrDirect = true
        )
        val settings = GlobalSettings(socksPort = 1819, httpProxyEnabled = true, httpProxyPort = 1820)

        val plan = AetherCommandBuilder.build(profile, settings, filesDir, nativeDir.absolutePath)
        val hevYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = plan.tunTargetSocksPort,
            mtu = settings.tunMtu,
            enableIpv6 = settings.enableIpv6Tun,
            enableMapDns = settings.fakeDnsEnabled,
            tcpOnlyOverlay = plan.exitIsTcpOnlyOverlay
        )

        assertTrue(plan.cliArgs.contains("--masque"))
        assertTrue(plan.cliArgs.contains("--h3"))
        assertFalse(plan.cliArgs.contains("--no-quic-v2"))
        assertFalse(plan.cliArgs.contains("--h2"))
        assertFalse(plan.cliArgs.contains("--wg"))

        val noQuicV2Plan = AetherCommandBuilder.build(
            profile.copy(quicV2Opener = false),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        assertTrue(noQuicV2Plan.cliArgs.contains("--no-quic-v2"))
        assertEquals(1819, plan.tunTargetSocksPort)
        assertFalse(plan.exitIsTcpOnlyOverlay)
        assertTrue(hevYaml.contains("port: 1819"))
        assertTrue(hevYaml.contains("udp: 'udp'"))
        assertTrue(hevYaml.contains("address: 198.18.0.2"))

        val directIdx = plan.cliArgs.indexOf("--route-direct")
        assertTrue(directIdx >= 0)
        assertTrue(plan.cliArgs[directIdx + 1].split(",").contains("ir"))
    }

    @Test
    fun `multi-hop gool, gool classic and mim emit exact core flags`() {
        val filesDir = tempFolder.newFolder("files2")
        val nativeDir = tempFolder.newFolder("native2")
        val settings = GlobalSettings()

        val goolH2 = AetherCommandBuilder.build(
            ArenaProfile(
                protocol = AetherProtocol.GOOL,
                masqueUseH2ForMultiHop = true,
                fragmentEnabled = true,
                fragmentSize = "6-14",
                fragmentDelay = "2-8",
                goolInnerPeer = "162.159.192.1:2408"
            ),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        assertTrue(goolH2.cliArgs.contains("--gool"))
        assertTrue(goolH2.cliArgs.contains("--h2"))
        assertTrue(goolH2.cliArgs.contains("--fragment"))
        assertTrue(goolH2.cliArgs.contains("--fragment-size"))
        assertTrue(goolH2.cliArgs.contains("6-14"))
        assertTrue(goolH2.cliArgs.contains("--fragment-delay"))
        assertTrue(goolH2.cliArgs.contains("2-8"))
        assertTrue(goolH2.cliArgs.contains("--gool-peer"))

        val wiw = AetherCommandBuilder.build(
            ArenaProfile(
                protocol = AetherProtocol.GOOL_CLASSIC,
                wiwOuterPeer = "162.159.192.1:2408",
                wiwInnerPeer = "188.114.96.1:2408"
            ),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        assertTrue(wiw.cliArgs.contains("--gool-classic"))
        assertTrue(wiw.cliArgs.contains("--wiw-outer"))
        assertTrue(wiw.cliArgs.contains("--wiw-inner"))

        val mim = AetherCommandBuilder.build(
            ArenaProfile(
                protocol = AetherProtocol.MASQUE_IN_MASQUE,
                mimOuterPeer = "162.159.196.1:443",
                mimInnerPeer = "162.159.197.2:443"
            ),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        assertTrue(mim.cliArgs.contains("--mim"))
        assertTrue(mim.cliArgs.contains("--mim-outer"))
        assertTrue(mim.cliArgs.contains("--mim-inner"))
    }

    @Test
    fun `tor and psiphon chains route tun to exit proxy and wire native binaries`() {
        val filesDir = tempFolder.newFolder("files3")
        val nativeDir = tempFolder.newFolder("native3")
        val fakeLyrebird = File(nativeDir, "liblyrebird.so").apply { writeText("stub") }
        val fakePsiphon = File(nativeDir, "libpsiphon.so").apply { writeText("stub") }
        val settings = GlobalSettings(socksPort = 1819, torBindPort = 1822, psiphonBindPort = 1823)

        // 1. WARP -> Tor (--tor): TUN must target Tor listener 1822 with TCP-encapsulated UDP
        val torInside = AetherCommandBuilder.build(
            ArenaProfile(
                protocol = AetherProtocol.MASQUE_H3,
                torChainMode = TorChainMode.CHAIN_INSIDE_TUNNEL,
                torBridgeMode = TorBridgeMode.FORCED_BRIDGES
            ),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        val torInsideYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = torInside.tunTargetSocksPort,
            mtu = settings.tunMtu,
            enableIpv6 = settings.enableIpv6Tun,
            enableMapDns = settings.fakeDnsEnabled,
            tcpOnlyOverlay = torInside.exitIsTcpOnlyOverlay
        )
        assertTrue(torInside.cliArgs.contains("--tor"))
        assertTrue(torInside.cliArgs.contains("--tor-bridges"))
        assertTrue(torInside.cliArgs.contains("obfs4=${fakeLyrebird.absolutePath}"))
        assertEquals(1822, torInside.tunTargetSocksPort)
        assertTrue(torInside.exitIsTcpOnlyOverlay)
        assertTrue(torInsideYaml.contains("udp: 'tcp'"))

        // 2. Tor -> MASQUE (--tor-reverse): forces --h2 TCP carrier, TUN targets Aether 1819
        val torReverse = AetherCommandBuilder.build(
            ArenaProfile(
                protocol = AetherProtocol.MASQUE_H3,
                torChainMode = TorChainMode.REVERSE_OUTSIDE_TUNNEL
            ),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        val torReverseYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = torReverse.tunTargetSocksPort,
            mtu = settings.tunMtu,
            enableIpv6 = settings.enableIpv6Tun,
            enableMapDns = settings.fakeDnsEnabled,
            tcpOnlyOverlay = torReverse.exitIsTcpOnlyOverlay
        )
        assertTrue(torReverse.cliArgs.contains("--tor-reverse"))
        assertTrue(torReverse.cliArgs.contains("--h2"))
        assertEquals(1819, torReverse.tunTargetSocksPort)
        assertFalse(torReverse.exitIsTcpOnlyOverlay)
        assertTrue(torReverseYaml.contains("udp: 'udp'"))

        // 3. WARP -> Psiphon (--psiphon): TUN targets Psiphon listener 1823
        val psiphonInside = AetherCommandBuilder.build(
            ArenaProfile(
                protocol = AetherProtocol.MASQUE_H3,
                psiphonChainMode = PsiphonChainMode.CHAIN_INSIDE_TUNNEL,
                psiphonRegion = "DE"
            ),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        val psiphonInsideYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = psiphonInside.tunTargetSocksPort,
            mtu = settings.tunMtu,
            enableIpv6 = settings.enableIpv6Tun,
            enableMapDns = settings.fakeDnsEnabled,
            tcpOnlyOverlay = psiphonInside.exitIsTcpOnlyOverlay
        )
        assertTrue(psiphonInside.cliArgs.contains("--psiphon"))
        assertTrue(psiphonInside.cliArgs.contains("--psiphon-bin"))
        assertTrue(psiphonInside.cliArgs.contains(fakePsiphon.absolutePath))
        assertTrue(psiphonInside.cliArgs.contains("DE"))
        assertEquals(1823, psiphonInside.tunTargetSocksPort)
        assertTrue(psiphonInside.exitIsTcpOnlyOverlay)
        assertTrue(psiphonInsideYaml.contains("udp: 'tcp'"))
    }

    @Test
    fun `zero trust, ech and profile uri roundtrip sanitize secrets`() {
        val filesDir = tempFolder.newFolder("files4")
        val nativeDir = tempFolder.newFolder("native4")

        val profile = ArenaProfile(
            name = "Enterprise ECH",
            protocol = AetherProtocol.MASQUE_H2,
            echMode = EchMode.AUTO,
            tlsPreset = TlsFingerprintPreset.POST_QUANTUM,
            exitLocSpec = "!IR,RU",
            ztEnabled = true,
            ztTeamName = "acme",
            ztAuthMode = ZeroTrustAuthMode.TOKEN,
            ztAccessToken = "secret-jwt-token",
            ztGateway = true
        )

        val plan = AetherCommandBuilder.build(profile, GlobalSettings(), filesDir, nativeDir.absolutePath)
        assertTrue(plan.cliArgs.contains("--ech"))
        assertTrue(plan.cliArgs.contains("auto"))
        assertTrue(plan.cliArgs.contains("--team"))
        assertTrue(plan.cliArgs.contains("acme"))
        assertTrue(plan.cliArgs.contains("--access-token"))
        assertTrue(plan.cliArgs.contains("secret-jwt-token"))
        assertTrue(plan.cliArgs.contains("--gateway"))
        assertTrue(plan.cliArgs.contains("--exit-loc"))
        assertTrue(plan.cliArgs.contains("!IR,RU"))

        val uri = AetherCommandBuilder.exportProfileUri(profile)
        assertTrue(uri.startsWith("aether://auto?"))
        assertTrue(uri.endsWith("#Enterprise%20ECH"))

        val imported = AetherCommandBuilder.importProfileText(uri).getOrThrow()
        assertEquals("Enterprise ECH", imported.name)
        assertEquals(AetherProtocol.MASQUE_H2, imported.protocol)
        assertEquals(EchMode.AUTO, imported.echMode)
        assertEquals(TlsFingerprintPreset.POST_QUANTUM, imported.tlsPreset)
        assertEquals("!IR,RU", imported.exitLocSpec)
        assertEquals("acme", imported.ztTeamName)
        assertTrue(imported.ztGateway)
        // Sensitive enrollment token is intentionally stripped from shared links
        assertEquals("", imported.ztAccessToken)
        assertNotEquals(profile.id, imported.id)

        // Legacy arena://profile/<b64> links continue to import cleanly
        val legacyUri = AetherCommandBuilder.exportLegacyArenaUri(profile)
        assertTrue(legacyUri.startsWith("arena://profile/"))
        val importedLegacy = AetherCommandBuilder.importProfileText(legacyUri).getOrThrow()
        assertEquals("Enterprise ECH", importedLegacy.name)
        assertEquals("", importedLegacy.ztAccessToken)
    }

    @Test
    fun `smart gateway seeds lastconn for rescan fallback while lockPeerNoRescan emits --peer`() {
        val filesDir = tempFolder.newFolder("files5")
        val nativeDir = tempFolder.newFolder("native5")

        val smartWg = ArenaProfile(
            name = "Smart WireGuard Gateway",
            protocol = AetherProtocol.WIREGUARD,
            customPeer = "162.159.195.11:946",
            lockPeerNoRescan = false,
            wgPeer = "162.159.193.1:2408",
            noizeProfile = NoizeProfile.AGGRESSIVE,
            exitLocSpec = "DE,NL",
            exitLocSecs = 120
        )
        val settings = GlobalSettings(perfProfile = "high", socksPort = 1819)

        // Default (lockPeerNoRescan = false): writes aether-wg-lastconn.toml + --quick-reconnect + --scan balanced (no --peer!)
        val smartPlan = AetherCommandBuilder.build(smartWg, settings, filesDir, nativeDir.absolutePath)
        assertTrue(smartPlan.cliArgs.contains("--wg"))
        assertFalse(smartPlan.cliArgs.contains("--peer"))
        assertTrue(smartPlan.cliArgs.contains("--quick-reconnect"))
        assertTrue(smartPlan.cliArgs.contains("--scan"))
        assertTrue(smartPlan.cliArgs.contains("balanced"))
        assertTrue(smartPlan.cliArgs.contains("--wg-peer"))
        assertTrue(smartPlan.cliArgs.contains("162.159.193.1:2408"))
        assertTrue(smartPlan.cliArgs.contains("--noize"))
        assertTrue(smartPlan.cliArgs.contains("aggressive"))
        assertTrue(smartPlan.cliArgs.contains("--exit-loc-secs"))
        assertTrue(smartPlan.cliArgs.contains("120"))
        assertTrue(smartPlan.cliArgs.contains("--perf"))
        assertTrue(smartPlan.cliArgs.contains("high"))

        val wgLastConn = File(File(filesDir, "identities"), "aether-wg-lastconn.toml")
        assertTrue(wgLastConn.exists())
        val lastConnText = wgLastConn.readText()
        assertTrue(lastConnText.contains("peer = \"162.159.195.11:946\""))
        assertTrue(lastConnText.contains("carrier = \"wireguard\""))

        // Locked mode (lockPeerNoRescan = true): emits hard --peer
        val lockedPlan = AetherCommandBuilder.build(
            smartWg.copy(lockPeerNoRescan = true),
            settings,
            filesDir,
            nativeDir.absolutePath
        )
        assertTrue(lockedPlan.cliArgs.contains("--peer"))
        assertTrue(lockedPlan.cliArgs.contains("162.159.195.11:946"))
    }

    @Test
    fun `aether uri format and direct cli command parser match exact specification`() {
        // 1. Exact aether:// URI export & import (including HTML &amp; entities)
        val tyProfile = ArenaProfile(
            name = "ty",
            protocol = AetherProtocol.WIREGUARD,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.IPV4,
            customPeer = "162.159.195.11:946",
            quickReconnect = true
        )
        val exported = AetherCommandBuilder.exportProfileUri(tyProfile)
        assertEquals("aether://162.159.195.11:946?protocol=wg&scan=balanced&ip=v4#ty", exported)

        val importedFromHtml = AetherCommandBuilder.importProfileText(
            "aether://162.159.195.11:946?protocol=wg&amp;scan=balanced&amp;ip=v4#ty"
        ).getOrThrow()
        assertEquals("ty", importedFromHtml.name)
        assertEquals(AetherProtocol.WIREGUARD, importedFromHtml.protocol)
        assertEquals(ScanMode.BALANCED, importedFromHtml.scanMode)
        assertEquals(IpStackMode.IPV4, importedFromHtml.ipStack)
        assertEquals("162.159.195.11:946", importedFromHtml.customPeer)
        assertFalse(importedFromHtml.lockPeerNoRescan)

        // 2. Direct CLI command parsing -> profile creation
        val fromCli = AetherCommandBuilder.importProfileText(
            "aether --protocol wg --scan balanced --ip v4 --peer 162.159.195.11:946 --quick-reconnect",
            customName = "My CLI WG"
        ).getOrThrow()
        assertEquals("My CLI WG", fromCli.name)
        assertEquals(AetherProtocol.WIREGUARD, fromCli.protocol)
        assertEquals(ScanMode.BALANCED, fromCli.scanMode)
        assertEquals(IpStackMode.IPV4, fromCli.ipStack)
        assertEquals("162.159.195.11:946", fromCli.customPeer)
        assertTrue(fromCli.quickReconnect)
        assertFalse(fromCli.lockPeerNoRescan)
    }

    @Test
    fun `preview mode avoids disk side effects and hev yaml uses upgraded buffers`() {
        val filesDir = tempFolder.newFolder("files_preview")
        val nativeDir = tempFolder.newFolder("native_preview")

        val profile = ArenaProfile(
            name = "Preview Test",
            protocol = AetherProtocol.WIREGUARD,
            customPeer = "162.159.195.11:946",
            domesticIrDirect = true,
            torChainMode = TorChainMode.CHAIN_INSIDE_TUNNEL,
            torBridgeMode = TorBridgeMode.MANUAL,
            torManualBridges = "obfs4 198.51.100.1:443 FINGERPRINT cert=xyz iat-mode=0"
        )
        val previewPlan = AetherCommandBuilder.build(
            profile = profile,
            settings = GlobalSettings(),
            filesDir = filesDir,
            nativeLibDir = nativeDir.absolutePath,
            writeSideEffects = false
        )
        assertTrue(previewPlan.cliArgs.contains("--quick-reconnect"))
        assertFalse(File(filesDir, "identities/aether-wg-lastconn.toml").exists())
        assertFalse(File(filesDir, "routing").exists())

        val yaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = 1819,
            mtu = 1280,
            enableIpv6 = false,
            enableMapDns = true,
            tcpOnlyOverlay = false
        )
        assertTrue(yaml.contains("tcp-buffer-size: 262144"))
        assertTrue(yaml.contains("udp-recv-buffer-size: 2097152"))
    }

    @Test
    fun `hd streaming boost aligns multi-hop inner mtu and emits jni hint cleanly`() {
        val filesDir = tempFolder.newFolder("files_hd")
        val nativeDir = tempFolder.newFolder("native_hd")

        val goolProfile = ArenaProfile(protocol = AetherProtocol.GOOL)
        val mimProfile = ArenaProfile(protocol = AetherProtocol.MASQUE_IN_MASQUE)
        val h3Profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H3)

        val defaultSettings = GlobalSettings(tunMtu = 1280, enableIpv6Tun = false, optimizeStreamingQuality = true)
        val goolPlan = AetherCommandBuilder.build(goolProfile, defaultSettings, filesDir, nativeDir.absolutePath, false)
        val mimPlan = AetherCommandBuilder.build(mimProfile, defaultSettings, filesDir, nativeDir.absolutePath, false)
        val h3Plan = AetherCommandBuilder.build(h3Profile, defaultSettings, filesDir, nativeDir.absolutePath, false)

        assertEquals(1160, goolPlan.effectiveTunMtu)
        assertEquals(1160, mimPlan.effectiveTunMtu)
        assertEquals(1280, h3Plan.effectiveTunMtu)
        assertTrue(goolPlan.argsJson.contains("--arena-hd-stream"))
        assertFalse(goolPlan.cliArgs.contains("--arena-hd-stream"))

        val goolYaml = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = goolPlan.tunTargetSocksPort,
            mtu = goolPlan.effectiveTunMtu,
            enableIpv6 = false,
            enableMapDns = true,
            tcpOnlyOverlay = false
        )
        assertTrue(goolYaml.contains("mtu: 1160"))

        // IPv6 TUN enforces RFC 8200 minimum 1280 MTU
        val ipv6Plan = AetherCommandBuilder.build(
            goolProfile,
            defaultSettings.copy(enableIpv6Tun = true),
            filesDir,
            nativeDir.absolutePath,
            false
        )
        assertEquals(1280, ipv6Plan.effectiveTunMtu)

        // Turning off streaming boost preserves manual MTU and omits JNI hint
        val unboostedPlan = AetherCommandBuilder.build(
            goolProfile,
            defaultSettings.copy(tunMtu = 1360, optimizeStreamingQuality = false),
            filesDir,
            nativeDir.absolutePath,
            false
        )
        assertEquals(1360, unboostedPlan.effectiveTunMtu)
        assertFalse(unboostedPlan.argsJson.contains("--arena-hd-stream"))
    }

    @Test
    fun `VLESS MTU honors user bounds and optional mapdns YAML`() {
        val direct = GlobalSettings(tunMtu = 1400, enableIpv6Tun = false)
        assertEquals(1360, AetherCommandBuilder.computeVlessTunMtu(direct, chainedWithAether = false))
        assertEquals(1280, AetherCommandBuilder.computeVlessTunMtu(direct, chainedWithAether = true))
        assertEquals(
            1200,
            AetherCommandBuilder.computeVlessTunMtu(
                direct.copy(tunMtu = 1200),
                chainedWithAether = false
            )
        )
        assertEquals(
            1280,
            AetherCommandBuilder.computeVlessTunMtu(
                direct.copy(tunMtu = 1200, enableIpv6Tun = true),
                chainedWithAether = false
            )
        )

        val withoutMapDns = AetherCommandBuilder.buildHevSocks5TunnelYaml(
            socksPort = 1819,
            mtu = 1200,
            enableIpv6 = false,
            enableMapDns = false,
            tcpOnlyOverlay = false,
            udpRecvBufferSize = 1_048_576,
            udpReadWriteTimeoutMs = 30_000
        )
        assertFalse(withoutMapDns.contains("mapdns:"))
        assertTrue(withoutMapDns.contains("mtu: 1200"))
        assertTrue(withoutMapDns.contains("udp-recv-buffer-size: 1048576"))
        assertTrue(withoutMapDns.contains("udp-read-write-timeout: 30000"))
    }

    @Test
    fun `two-hop gool outer and inner gateways round-trip across uri, cli and core args`() {
        val filesDir = tempFolder.newFolder("files_gool")
        val nativeDir = tempFolder.newFolder("native_gool")
        val settings = GlobalSettings()

        // 1. Canonical WiW Gool URI with HTML &amp; entities (WireGuard ports :890 and :859)
        val rawUri = "aether://?protocol=gool&amp;scan=balanced&amp;ip=v4&amp;outer=188.114.98.137%3A890&amp;inner=162.159.192.149%3A859#Gool%20%28balanced%29"
        val importedUri = AetherCommandBuilder.importProfileText(rawUri).getOrThrow()
        assertEquals("Gool (balanced)", importedUri.name)
        assertTrue(importedUri.usesWiwClassicEngine())
        assertEquals("188.114.98.137:890", importedUri.resolvedOuterHop())
        assertEquals("162.159.192.149:859", importedUri.resolvedInnerHop())
        assertEquals("188.114.98.137:890 → 162.159.192.149:859", importedUri.effectiveGatewayDisplay())

        val reExportedUri = AetherCommandBuilder.exportProfileUri(importedUri)
        assertEquals(
            "aether://?protocol=gool&scan=balanced&ip=v4&outer=188.114.98.137%3A890&inner=162.159.192.149%3A859#Gool%20%28balanced%29",
            reExportedUri
        )

        val exportedCli = AetherCommandBuilder.exportPortableCliCommand(importedUri)
        assertEquals(
            "aether --protocol gool --scan balanced --ip v4 --wiw-outer 188.114.98.137:890 --wiw-inner 162.159.192.149:859 --quick-reconnect",
            exportedCli
        )

        // 2. Direct CLI import with --protocol gool --wiw-outer ... --wiw-inner ...
        val importedCli = AetherCommandBuilder.importProfileText(exportedCli, "Gool CLI").getOrThrow()
        assertTrue(importedCli.usesWiwClassicEngine())
        assertEquals("188.114.98.137:890", importedCli.resolvedOuterHop())
        assertEquals("162.159.192.149:859", importedCli.resolvedInnerHop())

        val corePlan = AetherCommandBuilder.build(importedCli, settings, filesDir, nativeDir.absolutePath, false)
        assertTrue(corePlan.cliArgs.contains("--gool-classic"))
        assertTrue(corePlan.cliArgs.contains("--wiw-outer"))
        assertTrue(corePlan.cliArgs.contains("188.114.98.137:890"))
        assertTrue(corePlan.cliArgs.contains("--wiw-inner"))
        assertTrue(corePlan.cliArgs.contains("162.159.192.149:859"))
        assertFalse(corePlan.cliArgs.contains("--peer"))

        // 3. WG-over-MASQUE Gool (MASQUE outer :443 + WireGuard inner :2408)
        val masqueGool = ArenaProfile(
            name = "Gool MASQUE",
            protocol = AetherProtocol.GOOL,
            scanMode = ScanMode.BALANCED,
            ipStack = IpStackMode.IPV4,
            customPeer = "162.159.198.183:443",
            goolInnerPeer = "162.159.192.149:2408"
        )
        assertFalse(masqueGool.usesWiwClassicEngine())
        val masqueGoolUri = AetherCommandBuilder.exportProfileUri(masqueGool)
        assertEquals(
            "aether://?protocol=gool&scan=balanced&ip=v4&outer=162.159.198.183%3A443&inner=162.159.192.149%3A2408#Gool%20MASQUE",
            masqueGoolUri
        )
        val reImportedMasqueGool = AetherCommandBuilder.importProfileText(masqueGoolUri).getOrThrow()
        assertEquals(AetherProtocol.GOOL, reImportedMasqueGool.protocol)
        assertFalse(reImportedMasqueGool.usesWiwClassicEngine())
        assertEquals("162.159.198.183:443", reImportedMasqueGool.resolvedOuterHop())
        assertEquals("162.159.192.149:2408", reImportedMasqueGool.resolvedInnerHop())

        val masqueGoolPlan = AetherCommandBuilder.build(reImportedMasqueGool, settings, filesDir, nativeDir.absolutePath)
        assertTrue(masqueGoolPlan.cliArgs.contains("--gool"))
        assertTrue(masqueGoolPlan.cliArgs.contains("--gool-peer"))
        assertTrue(masqueGoolPlan.cliArgs.contains("162.159.192.149:2408"))
        assertFalse(masqueGoolPlan.cliArgs.contains("--router-safe"))

        val routerSafePlan = AetherCommandBuilder.build(
            reImportedMasqueGool,
            settings,
            filesDir,
            nativeDir.absolutePath,
            wifiModemGuard = true
        )
        assertTrue(routerSafePlan.cliArgs.contains("--router-safe"))
    }

    @Test
    fun `fresh-install WARP identity bootstrapper detects missing single and multi-hop identities`() {
        val filesDir = tempFolder.newFolder("fresh-install-identities")
        val idDir = java.io.File(filesDir, "identities").apply { mkdirs() }
        val dummyToml = "device_id = \"01234567-89ab-cdef\"\naccess_token = \"secret-token-value\"\n"

        // 1. Fresh install (empty identities dir): every WARP/MASQUE protocol reports its exact --register target
        assertEquals("wg", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.WIREGUARD), filesDir))
        assertEquals("masque", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.MASQUE_H3), filesDir))
        assertEquals("masque", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.MASQUE_H2), filesDir))
        assertEquals("gool", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.GOOL), filesDir))
        assertEquals("gool-classic", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.GOOL_CLASSIC), filesDir))
        assertEquals("mim", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.MASQUE_IN_MASQUE), filesDir))
        // Standalone overlays & Zero-Trust profiles never trigger consumer --register
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.GEPH_ONLY), filesDir))
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.MASQUE_H3, ztEnabled = true), filesDir))

        // 2. WireGuard with reverse TCP overlay upgrades to MASQUE H2 and requires masque identity
        val wgReverse = ArenaProfile(protocol = AetherProtocol.WIREGUARD, psiphonChainMode = PsiphonChainMode.REVERSE_OUTSIDE_TUNNEL)
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(wgReverse, filesDir))
        val torReverse = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, torChainMode = TorChainMode.REVERSE_OUTSIDE_TUNNEL)
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(torReverse, filesDir))

        // 3. Provisioning single-hop masque + wg still detects missing inner 2-hop gool / mim identities!
        java.io.File(idDir, "aether-masque.toml").writeText(dummyToml)
        java.io.File(idDir, "aether-wg.toml").writeText(dummyToml)
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.MASQUE_H2), filesDir))
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.WIREGUARD), filesDir))
        assertEquals("gool", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.GOOL), filesDir))
        assertEquals("mim", AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.MASQUE_IN_MASQUE), filesDir))

        java.io.File(idDir, "aether-masque-gool.toml").writeText(dummyToml)
        assertNull(AetherCommandBuilder.missingIdentityRegisterTarget(ArenaProfile(protocol = AetherProtocol.GOOL), filesDir))

        // 4. Shroudly-fronted registration vs direct Anycast + Fragment registration CLI args
        val shroudlyArgs = AetherCommandBuilder.buildIdentityRegisterArgs(
            which = "masque",
            filesDir = filesDir,
            upstreamSocksUrl = "socks5://127.0.0.1:41920"
        )
        assertTrue(shroudlyArgs.contains("--register"))
        assertTrue(shroudlyArgs.contains("masque"))
        assertTrue(shroudlyArgs.contains("--upstream"))
        assertTrue(shroudlyArgs.contains("socks5://127.0.0.1:41920"))
        assertFalse(shroudlyArgs.contains("--fragment"))

        val v6Edges = AetherCommandBuilder.fallbackWarpApiEdges(preferIpv6 = true)
        assertTrue(v6Edges.first().startsWith("[2606:4700:"))
        val directArgs = AetherCommandBuilder.buildIdentityRegisterArgs(
            which = "wg",
            filesDir = filesDir,
            apiAddressOverride = v6Edges.first()
        )
        assertTrue(directArgs.contains("--fragment"))
        assertTrue(directArgs.contains("--api-address"))
        assertTrue(directArgs.contains(v6Edges.first()))
    }

    @Test
    fun `direct registration rotates bounded API edges without inheriting a failed upstream`() {
        val dir = tempFolder.newFolder("warp-registration-routing")
        val profile = ArenaProfile(upstreamProxy = "socks5://127.0.0.1:1888", apiAddress = "162.159.137.105:443")
        val edges = AetherCommandBuilder.registrationWarpApiEdges(profile, preferIpv6 = false)
        assertEquals("162.159.137.105:443", edges.first())
        assertTrue(edges.size <= 4)
        assertTrue(edges.any { it.startsWith("[") })
        assertEquals(edges.size, edges.distinct().size)
        val args = AetherCommandBuilder.buildIdentityRegisterArgs("masque", dir, profile, apiAddressOverride = edges.first())
        assertFalse(args.contains("--upstream"))
        assertTrue(args.contains("--fragment"))
        assertEquals(edges.first(), args[args.indexOf("--api-address") + 1])
        val proxied = AetherCommandBuilder.buildIdentityRegisterArgs("masque", dir, profile,
            upstreamSocksUrl = "socks5://127.0.0.1:1999", apiAddressOverride = edges.first())
        assertEquals("socks5://127.0.0.1:1999", proxied[proxied.indexOf("--upstream") + 1])
        val private = profile.copy(apiHost = "private.example.com", apiAddress = "")
        assertEquals(listOf("private.example.com"), AetherCommandBuilder.registrationWarpApiEdges(private, true))
        assertEquals(listOf("192.0.2.10:443"), AetherCommandBuilder.registrationWarpApiEdges(private.copy(apiAddress = "192.0.2.10:443"), true))
        assertEquals("", AetherCommandBuilder.directRegistrationProfile(profile).upstreamProxy)
    }

    @Test
    fun `unlocked H2 peer is verified first without becoming a global scan override`() {
        val dir = tempFolder.newFolder("h2-selected-peer")
        val native = tempFolder.newFolder("h2-selected-native")
        val profile = ArenaProfile(protocol = AetherProtocol.MASQUE_H2, h2Peer = "162.159.199.2:443")
        val args = AetherCommandBuilder.build(profile, GlobalSettings(), dir, native.absolutePath).cliArgs
        assertFalse(args.contains("--h2-peer"))
        assertTrue(args.contains("--quick-reconnect"))
        assertTrue(java.io.File(dir, "identities/aether-masque-lastconn.toml").readText().contains("162.159.199.2:443"))
        val locked = AetherCommandBuilder.build(profile.copy(lockPeerNoRescan = true), GlobalSettings(), dir, native.absolutePath).cliArgs
        assertTrue(locked.contains("--h2-peer"))
        assertTrue(locked.contains("--peer"))
    }

    /**
     * `routeSniff` / `routeSniffMs` / `torCountry` / `autoReprovision` were shown by the profile
     * editor, stored with the profile, exported in `aether://` — and read by nothing. The four
     * tests below pin the plumbing end to end: editor value -> command line -> core flag, and
     * editor value -> URI -> editor value, so the controls cannot go inert again silently.
     */
    @Test
    fun `route sniff controls reach the command line`() {
        val filesDir = tempFolder.newFolder("files_sniff")
        val nativeDir = tempFolder.newFolder("native_sniff")
        val settings = GlobalSettings()

        fun argsFor(profile: ArenaProfile) = AetherCommandBuilder
            .build(profile, settings, filesDir, nativeDir.absolutePath, false)
            .cliArgs

        // Default (sniff on, window untouched): nothing is emitted, so the core's own default
        // and the JNI HD-boost window keep applying.
        val defaults = argsFor(ArenaProfile(protocol = AetherProtocol.MASQUE_H3))
        assertFalse(defaults.contains("--no-route-sniff"))
        assertFalse(defaults.contains("--route-sniff-ms"))

        // Switched off: the core must be told.
        val off = argsFor(ArenaProfile(protocol = AetherProtocol.MASQUE_H3, routeSniff = false))
        assertTrue(off.contains("--no-route-sniff"))

        // A customised window is forwarded, and only then.
        val custom = argsFor(ArenaProfile(protocol = AetherProtocol.MASQUE_H3, routeSniffMs = 320))
        assertTrue(custom.contains("--route-sniff-ms"))
        assertEquals("320", custom[custom.indexOf("--route-sniff-ms") + 1])

        // Out-of-range values are clamped rather than handed to the core verbatim.
        val clamped = argsFor(ArenaProfile(protocol = AetherProtocol.MASQUE_H3, routeSniffMs = 0))
        assertEquals("50", clamped[clamped.indexOf("--route-sniff-ms") + 1])
    }

    @Test
    fun `auto reprovision and tor country reach the command line`() {
        val filesDir = tempFolder.newFolder("files_repro")
        val nativeDir = tempFolder.newFolder("native_repro")
        val settings = GlobalSettings()

        val defaults = AetherCommandBuilder
            .build(ArenaProfile(protocol = AetherProtocol.MASQUE_H3), settings, filesDir, nativeDir.absolutePath, false)
            .cliArgs
        assertFalse("the core reprovisions by default; the flag is only for opting out", defaults.contains("--no-reprovision"))

        val optedOut = AetherCommandBuilder
            .build(
                ArenaProfile(protocol = AetherProtocol.MASQUE_H3, autoReprovision = false),
                settings, filesDir, nativeDir.absolutePath, false
            )
            .cliArgs
        assertTrue(optedOut.contains("--no-reprovision"))

        // `--tor-country` only travels with a Tor leg, and is upper-cased for bridgedb.
        val torProfile = ArenaProfile(
            protocol = AetherProtocol.TOR_ONLY,
            torCountry = "de,nl"
        )
        val torArgs = AetherCommandBuilder
            .build(torProfile, settings, filesDir, nativeDir.absolutePath, false)
            .cliArgs
        assertTrue(torArgs.contains("--tor-country"))
        assertEquals("DE,NL", torArgs[torArgs.indexOf("--tor-country") + 1])

        val noTor = AetherCommandBuilder
            .build(ArenaProfile(protocol = AetherProtocol.MASQUE_H3, torCountry = "DE"), settings, filesDir, nativeDir.absolutePath, false)
            .cliArgs
        assertFalse("a country with no Tor leg is not a Tor option", noTor.contains("--tor-country"))
    }

    @Test
    fun `a CLI line that names the flags the editor prints is accepted, not forwarded blindly`() {
        // These are the exact spellings the profile editor shows. Before the core learned them,
        // an unknown flag fell through to `extraCliFlags`, was replayed verbatim, and the core
        // answered `unknown option` — the session never started.
        val parsed = AetherCommandBuilder.parseCliCommand(
            "aether --masque --h3 --no-route-sniff --route-sniff-ms 250 --tor-country ir " +
                "--no-reprovision --tls12-ciphers ECDHE-ECDSA-AES128-GCM-SHA256"
        ).getOrThrow()

        assertFalse("--no-route-sniff must set the field, not become an extra flag", parsed.routeSniff)
        assertEquals(250, parsed.routeSniffMs)
        assertEquals("IR", parsed.torCountry)
        assertFalse(parsed.autoReprovision)
        assertEquals("ECDHE-ECDSA-AES128-GCM-SHA256", parsed.tls12Ciphers)
        assertFalse(
            "a recognised flag must not be replayed verbatim to the core",
            parsed.extraCliFlags.contains("--no-route-sniff") ||
                parsed.extraCliFlags.contains("--route-sniff-ms") ||
                parsed.extraCliFlags.contains("--tor-country") ||
                parsed.extraCliFlags.contains("--tls12-ciphers")
        )
    }

    @Test
    fun `the sniff window and the sniff switch are independent settings`() {
        // CI caught this: `--no-route-sniff --route-sniff-ms 250` came back with routeSniff=true,
        // because `--route-sniff-ms` also set the switch. The editor emits exactly that pair when
        // the user turns sniffing off but leaves a window configured, so an exported profile
        // disagreed with itself. Order must not matter for the switch, and the window must
        // survive either way.
        val offThenWindow = AetherCommandBuilder
            .parseCliCommand("aether --masque --h3 --no-route-sniff --route-sniff-ms 250").getOrThrow()
        assertFalse("--no-route-sniff must not be undone by a later --route-sniff-ms", offThenWindow.routeSniff)
        assertEquals(250, offThenWindow.routeSniffMs)

        val windowThenOff = AetherCommandBuilder
            .parseCliCommand("aether --masque --h3 --route-sniff-ms 250 --no-route-sniff").getOrThrow()
        assertFalse(windowThenOff.routeSniff)
        assertEquals(250, windowThenOff.routeSniffMs)

        // And the behaviour that must not regress: a window on its own leaves sniffing on,
        // because the default is on and `--route-sniff-ms` says nothing about the switch.
        val windowOnly = AetherCommandBuilder
            .parseCliCommand("aether --masque --h3 --route-sniff-ms 400").getOrThrow()
        assertTrue("a window alone must not disable sniffing", windowOnly.routeSniff)
        assertEquals(400, windowOnly.routeSniffMs)
    }

    @Test
    fun `a disabled feature still keeps its configuration through a round trip`() {
        // The complement of the test above, on the export side: `route_sniff=0` was written but
        // `route_sniff_ms` was not, so a profile with a 900 ms window came back reading the 150 ms
        // default. Re-enabling sniffing after an export/import would then silently use a
        // different number.
        val original = ArenaProfile(
            protocol = AetherProtocol.MASQUE_H3,
            routeSniff = false,
            routeSniffMs = 900
        )
        val restored = AetherCommandBuilder.parseAetherUri(AetherCommandBuilder.exportProfileUri(original)).getOrThrow()
        assertFalse(restored.routeSniff)
        assertEquals("the window must survive even while sniffing is off", 900, restored.routeSniffMs)
    }

    @Test
    fun `aether uri round trips the sniff, country and reprovision fields`() {
        val original = ArenaProfile(
            name = "Sniff Round Trip",
            protocol = AetherProtocol.MASQUE_H3,
            routeSniff = false,
            routeSniffMs = 900,
            torCountry = "NL",
            autoReprovision = false
        )
        val uri = AetherCommandBuilder.exportProfileUri(original)
        val restored = AetherCommandBuilder.parseAetherUri(uri).getOrThrow()

        assertFalse(restored.routeSniff)
        assertEquals(900, restored.routeSniffMs)
        assertEquals("NL", restored.torCountry)
        assertFalse(restored.autoReprovision)
    }

    /**
     * v2.5.0 `--handshake-via <CC|url>` exposure (LN review): ArenaProfile.h3HandshakeVia must
     * reach the argv only on a command that really selects HTTP/3 — upstream rejects the flag on
     * --h2 / reverse overlays, and a blank value means the upstream default (off).
     */
    @Test
    fun `handshake-via is emitted only for a real h3 command`() {
        val filesDir = tempFolder.newFolder("files-hv")
        val nativeDir = tempFolder.newFolder("native-hv")
        val settings = GlobalSettings()

        val h3 = AetherCommandBuilder.build(
            ArenaProfile(protocol = AetherProtocol.MASQUE_H3, h3HandshakeVia = "DE"),
            settings, filesDir, nativeDir.absolutePath
        )
        val idx = h3.cliArgs.indexOf("--handshake-via")
        assertTrue("h3 must carry --handshake-via", idx >= 0)
        assertEquals("DE", h3.cliArgs[idx + 1])

        val blank = AetherCommandBuilder.build(
            ArenaProfile(protocol = AetherProtocol.MASQUE_H3, h3HandshakeVia = "   "),
            settings, filesDir, nativeDir.absolutePath
        )
        assertFalse("blank means off", blank.cliArgs.contains("--handshake-via"))

        val h2 = AetherCommandBuilder.build(
            ArenaProfile(protocol = AetherProtocol.MASQUE_H2, h3HandshakeVia = "DE"),
            settings, filesDir, nativeDir.absolutePath
        )
        assertFalse("h2 must never receive it", h2.cliArgs.contains("--handshake-via"))

        val gool = AetherCommandBuilder.build(
            ArenaProfile(protocol = AetherProtocol.GOOL, h3HandshakeVia = "socks5://127.0.0.1:1080"),
            settings, filesDir, nativeDir.absolutePath
        )
        val gIdx = gool.cliArgs.indexOf("--handshake-via")
        assertTrue("gool-over-h3 must carry it", gIdx >= 0)
        assertEquals("socks5://127.0.0.1:1080", gool.cliArgs[gIdx + 1])
    }
}
